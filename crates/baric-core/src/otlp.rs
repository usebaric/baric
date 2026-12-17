use crate::EvidenceReport;
use serde_json::{Value, json};

pub const OTEL_SCHEMA_URL: &str = "https://opentelemetry.io/schemas/1.29.0";

fn kv_str(key: &str, val: impl AsRef<str>) -> Value {
    json!({
        "key": key,
        "value": { "stringValue": val.as_ref() }
    })
}

fn kv_int(key: &str, val: i64) -> Value {
    // OTLP Protobuf-JSON encodes int64 values as decimal strings
    json!({
        "key": key,
        "value": { "intValue": val.to_string() }
    })
}

fn kv_bool(key: &str, val: bool) -> Value {
    json!({
        "key": key,
        "value": { "boolValue": val }
    })
}

fn build_resource_attributes(report: &EvidenceReport) -> Vec<Value> {
    let inv = &report.inventory;
    let mut attrs = vec![
        kv_str("service.name", "baric"),
        kv_str("service.version", env!("CARGO_PKG_VERSION")),
        kv_str("host.id", &report.node_id),
        kv_str("host.arch", &inv.cpu.arch),
        kv_str("host.type", inv.virt.virt_kind.as_str()),
        kv_str("host.cpu.model.name", &inv.cpu.model_name),
        kv_str("os.type", "linux"),
        kv_str("os.description", &inv.os.distro_pretty_name),
        kv_str("os.kernel.release", &inv.os.kernel_release),
        kv_bool("baric.unprivileged", inv.os.running_unprivileged),
        kv_bool("baric.virt.lxcfs_remount", inv.virt.lxcfs_remount_detected),
    ];
    if inv.cpu.logical_cores > 0 {
        attrs.push(kv_int(
            "host.cpu.logical.count",
            inv.cpu.logical_cores as i64,
        ));
    }
    if let Some(cc) = inv.network.tcp_congestion_control.as_observed() {
        attrs.push(kv_str("baric.net.tcp_congestion_control", cc));
    }
    if let Some(sb) = &inv.runtime_sandbox {
        if let Some(&Some(abi)) = sb.landlock_abi_version.as_observed() {
            attrs.push(kv_int("baric.sandbox.landlock_abi", abi as i64));
        }
        if let Some(userns) = sb.unprivileged_userns.as_observed() {
            attrs.push(kv_str("baric.sandbox.userns", userns.short_label()));
        }
    }
    attrs
}

fn dp_double(ts_ns: &str, val: f64, attrs: Vec<Value>) -> Value {
    json!({
        "attributes": attrs,
        "timeUnixNano": ts_ns,
        "asDouble": val
    })
}

fn dp_int(ts_ns: &str, val: u64, attrs: Vec<Value>) -> Value {
    json!({
        "attributes": attrs,
        "timeUnixNano": ts_ns,
        "asInt": val.to_string()
    })
}

fn gauge_metric(name: &str, description: &str, unit: &str, data_points: Vec<Value>) -> Value {
    json!({
        "name": name,
        "description": description,
        "unit": unit,
        "gauge": {
            "dataPoints": data_points
        }
    })
}

/// Builds an OpenTelemetry OTLP/HTTP JSON `ExportMetricsServiceRequest` (`POST /v1/metrics`).
/// Unobserved `TriState` metrics (`Unknown` / `Unsupported`) are omitted rather than faked as `0`.
pub fn build_otlp_metrics_payload(report: &EvidenceReport) -> Value {
    let ts_ns = (report.generated_at_unix as u128)
        .saturating_mul(1_000_000_000)
        .to_string();
    let inv = &report.inventory;
    let tel = &report.telemetry;
    let mut metrics = Vec::new();

    // 1. CPU logical count & observed load averages (OTel SemConv system.cpu.*)
    if inv.cpu.logical_cores > 0 {
        metrics.push(gauge_metric(
            "system.cpu.logical.count",
            "Number of logical CPU cores available to the host or slice",
            "{cpu}",
            vec![dp_int(&ts_ns, inv.cpu.logical_cores as u64, vec![])],
        ));
    }
    if let Some(&l1) = tel.cpu_thermal.loadavg_1m.as_observed() {
        metrics.push(gauge_metric(
            "system.cpu.load_average.1m",
            "1-minute load average",
            "1",
            vec![dp_double(&ts_ns, l1 as f64, vec![])],
        ));
    }
    if let Some(&l5) = tel.cpu_thermal.loadavg_5m.as_observed() {
        metrics.push(gauge_metric(
            "system.cpu.load_average.5m",
            "5-minute load average",
            "1",
            vec![dp_double(&ts_ns, l5 as f64, vec![])],
        ));
    }
    if let Some(&l15) = tel.cpu_thermal.loadavg_15m.as_observed() {
        metrics.push(gauge_metric(
            "system.cpu.load_average.15m",
            "15-minute load average",
            "1",
            vec![dp_double(&ts_ns, l15 as f64, vec![])],
        ));
    }

    // 2. CPU utilization states (busy, iowait, steal) as [0.0..1.0] ratio per OTel SemConv
    let mut cpu_dps = Vec::new();
    if let Some(&busy) = tel.cpu_thermal.cpu_busy_pct.as_observed() {
        cpu_dps.push(dp_double(
            &ts_ns,
            (busy as f64 / 100.0).clamp(0.0, 1.0),
            vec![kv_str("state", "busy")],
        ));
    }
    if let Some(&iow) = tel.cpu_thermal.cpu_iowait_pct.as_observed() {
        cpu_dps.push(dp_double(
            &ts_ns,
            (iow as f64 / 100.0).clamp(0.0, 1.0),
            vec![kv_str("state", "wait")],
        ));
    }
    if let Some(&steal) = tel.cpu_thermal.cpu_steal_pct.as_observed() {
        cpu_dps.push(dp_double(
            &ts_ns,
            (steal as f64 / 100.0).clamp(0.0, 1.0),
            vec![kv_str("state", "steal")],
        ));
    }
    if !cpu_dps.is_empty() {
        metrics.push(gauge_metric(
            "system.cpu.utilization",
            "CPU time utilization ratio by state",
            "1",
            cpu_dps,
        ));
    }

    // 3. Dedicated / VDS CPU frequency scaling ratio & thermal throttle events
    if let Some(&freq_pct) = tel.cpu_thermal.freq_ratio_pct.as_observed() {
        metrics.push(gauge_metric(
            "baric.cpu.frequency.ratio",
            "Current scaling_cur_freq ratio relative to scaling_max_freq",
            "1",
            vec![dp_double(
                &ts_ns,
                (freq_pct as f64 / 100.0).clamp(0.0, 2.0),
                vec![],
            )],
        ));
    }
    if let Some(&throt_ev) = tel.cpu_thermal.thermal_throttle_events.as_observed() {
        metrics.push(gauge_metric(
            "baric.cpu.thermal_throttle.events",
            "Kernel thermal throttle events observed during sample window",
            "{events}",
            vec![dp_int(&ts_ns, throt_ev, vec![])],
        ));
    }

    // 4. Memory & swap usage in bytes
    if let Some(&mem_total_kib) = inv.memory.mem_total_kib.as_observed() {
        let mem_total_b = mem_total_kib.saturating_mul(1024);
        metrics.push(gauge_metric(
            "system.memory.limit",
            "Total physical memory visible to guest",
            "By",
            vec![dp_int(&ts_ns, mem_total_b, vec![])],
        ));
        if let Some(&mem_avail_kib) = inv.memory.mem_available_kib.as_observed() {
            let mem_avail_b = mem_avail_kib.saturating_mul(1024);
            let mem_used_b = mem_total_b.saturating_sub(mem_avail_b);
            metrics.push(gauge_metric(
                "system.memory.usage",
                "Physical memory usage in bytes",
                "By",
                vec![
                    dp_int(&ts_ns, mem_used_b, vec![kv_str("state", "used")]),
                    dp_int(&ts_ns, mem_avail_b, vec![kv_str("state", "available")]),
                ],
            ));
        }
    }

    if let (Some(&swap_total_kib), Some(&swap_free_kib)) = (
        inv.memory.swap_total_kib.as_observed(),
        inv.memory.swap_free_kib.as_observed(),
    ) {
        let swap_total_b = swap_total_kib.saturating_mul(1024);
        let swap_free_b = swap_free_kib.saturating_mul(1024);
        metrics.push(gauge_metric(
            "system.paging.usage",
            "Swap space usage in bytes",
            "By",
            vec![
                dp_int(
                    &ts_ns,
                    swap_total_b.saturating_sub(swap_free_b),
                    vec![kv_str("state", "used")],
                ),
                dp_int(&ts_ns, swap_free_b, vec![kv_str("state", "free")]),
            ],
        ));
    }

    // 5. Filesystem mounts
    let mut fs_dps = Vec::new();
    for m in &inv.mounts {
        if m.total_bytes > 0 {
            let base_attrs = vec![
                kv_str("system.filesystem.mountpoint", &m.mount_point),
                kv_str("system.filesystem.type", &m.fs_type),
                kv_bool("baric.db_unsafe_fs", m.is_network_or_fuse),
            ];
            let mut free_attrs = base_attrs.clone();
            free_attrs.push(kv_str("system.filesystem.state", "free"));
            fs_dps.push(dp_int(&ts_ns, m.avail_bytes, free_attrs));

            let mut used_attrs = base_attrs;
            used_attrs.push(kv_str("system.filesystem.state", "used"));
            fs_dps.push(dp_int(
                &ts_ns,
                m.total_bytes.saturating_sub(m.avail_bytes),
                used_attrs,
            ));
        }
    }
    if !fs_dps.is_empty() {
        metrics.push(gauge_metric(
            "system.filesystem.usage",
            "Filesystem storage bytes by mountpoint",
            "By",
            fs_dps,
        ));
    }

    // 6. Linux PSI stall ratios (only Observed entries)
    let mut psi_dps = Vec::new();
    let mut push_psi = |res: &str, scope: &str, tri: &crate::TriState<crate::PsiMetric>| {
        if let Some(m) = tri.as_observed() {
            psi_dps.push(dp_double(
                &ts_ns,
                (m.avg10 as f64 / 100.0).clamp(0.0, 1.0),
                vec![
                    kv_str("resource", res),
                    kv_str("scope", scope),
                    kv_str("window", "avg10"),
                ],
            ));
            if let Some(win) = m.window_stall_pct {
                psi_dps.push(dp_double(
                    &ts_ns,
                    (win as f64 / 100.0).clamp(0.0, 1.0),
                    vec![
                        kv_str("resource", res),
                        kv_str("scope", scope),
                        kv_str("window", "monotonic_delta"),
                    ],
                ));
            }
        }
    };
    push_psi("cpu", "some", &tel.psi.cpu_some);
    push_psi("memory", "some", &tel.psi.mem_some);
    push_psi("memory", "full", &tel.psi.mem_full);
    push_psi("io", "some", &tel.psi.io_some);
    push_psi("io", "full", &tel.psi.io_full);
    if !psi_dps.is_empty() {
        metrics.push(gauge_metric(
            "baric.psi.stall.ratio",
            "Linux Pressure Stall Information ratio [0..1]",
            "1",
            psi_dps,
        ));
    }

    // 7. cgroup v2 & balloon counters
    if let Some(&cg_pct) = tel.cgroup.cpu_throttled_pct.as_observed() {
        metrics.push(gauge_metric(
            "baric.cgroup.cpu.throttled.ratio",
            "Local cgroup v2 CPU period throttled ratio [0..1]",
            "1",
            vec![dp_double(
                &ts_ns,
                (cg_pct as f64 / 100.0).clamp(0.0, 1.0),
                vec![kv_str("cgroup_path", &tel.cgroup.cgroup_path)],
            )],
        ));
    }
    if let Some(&net_mib) = tel.balloon.net_ballooned_mib.as_observed() {
        metrics.push(gauge_metric(
            "baric.vm.balloon.net_mib",
            "Net memory reclaimed via virtio_balloon in MiB",
            "MiBy",
            vec![dp_double(&ts_ns, net_mib as f64, vec![])],
        ));
    }

    // 8. Active micro-benchmark & BaricBench-26 metrics (when a sweep was executed)
    if let Some(suite) = &report.benchmarks {
        if let Some(wdl) = &suite.wdl_compute {
            metrics.push(gauge_metric(
                "baric.bench.wdl.throughput_mib_s",
                "Tier-1 Datacenter Tax (WDL) throughput across memory copy, keyed hash, LZ compression, and ChaCha20",
                "MiBy/s",
                vec![
                    dp_double(
                        &ts_ns,
                        wdl.memcpy_mib_s as f64,
                        vec![kv_str("operation", "memcpy")],
                    ),
                    dp_double(
                        &ts_ns,
                        wdl.keyed_hash_mib_s as f64,
                        vec![kv_str("operation", "keyed_hash")],
                    ),
                    dp_double(
                        &ts_ns,
                        wdl.lz_compress_mib_s as f64,
                        vec![kv_str("operation", "lz_compress")],
                    ),
                    dp_double(
                        &ts_ns,
                        wdl.chacha20_mib_s as f64,
                        vec![kv_str("operation", "chacha20")],
                    ),
                ],
            ));
        }
        if let Some(tx) = &suite.tx_storage {
            metrics.push(gauge_metric(
                "baric.bench.tx_storage.fdatasync_latency_us",
                "4K fdatasync transactional write latency percentiles",
                "us",
                vec![
                    dp_int(
                        &ts_ns,
                        tx.fdatasync_4k.p50_us,
                        vec![kv_str("quantile", "p50")],
                    ),
                    dp_int(
                        &ts_ns,
                        tx.fdatasync_4k.p95_us,
                        vec![kv_str("quantile", "p95")],
                    ),
                    dp_int(
                        &ts_ns,
                        tx.fdatasync_4k.p99_us,
                        vec![kv_str("quantile", "p99")],
                    ),
                ],
            ));
            metrics.push(gauge_metric(
                "baric.bench.tx_storage.sync_iops",
                "4K synchronous fdatasync writes per second",
                "{ops}/s",
                vec![dp_double(&ts_ns, tx.sync_writes_per_sec as f64, vec![])],
            ));

            let mut read_dps = vec![
                dp_int(
                    &ts_ns,
                    tx.rand_read_4k_qd1.p50_us,
                    vec![kv_str("mode", "idle_qd1"), kv_str("quantile", "p50")],
                ),
                dp_int(
                    &ts_ns,
                    tx.rand_read_4k_qd1.p99_us,
                    vec![kv_str("mode", "idle_qd1"), kv_str("quantile", "p99")],
                ),
            ];
            let ruw_overlap_ok = tx.has_verified_ruw_overlap();
            if ruw_overlap_ok
                && let Some(ruw) = tx
                    .read_under_write_4k_qd1
                    .as_ref()
                    .filter(|r| r.samples > 0)
            {
                read_dps.push(dp_int(
                    &ts_ns,
                    ruw.p50_us,
                    vec![kv_str("mode", "under_write_qd1"), kv_str("quantile", "p50")],
                ));
                read_dps.push(dp_int(
                    &ts_ns,
                    ruw.p99_us,
                    vec![kv_str("mode", "under_write_qd1"), kv_str("quantile", "p99")],
                ));
            }
            metrics.push(gauge_metric(
                "baric.bench.tx_storage.read_latency_us",
                "4K QD1 random read latency in idle vs concurrent synchronous-write conditions",
                "us",
                read_dps,
            ));

            if ruw_overlap_ok
                && let Some(ratio) = tx
                    .raw_read_p99_interference_ratio
                    .or(tx.read_p99_interference_ratio)
                    .filter(|r| r.is_finite())
            {
                metrics.push(gauge_metric(
                    "baric.bench.tx_storage.read_interference_ratio",
                    "Ratio of 4K QD1 read p99 latency under concurrent synchronous writes to idle read p99",
                    "1",
                    vec![dp_double(&ts_ns, ratio as f64, vec![])],
                ));
            }

            if let Some(qos) = &tx.qos_ceiling {
                metrics.push(gauge_metric(
                    "baric.bench.tx_storage.high_qd_iops",
                    "High-queue 4K random read IOPS ceiling exposing storage QoS throttling",
                    "{ops}/s",
                    vec![dp_double(
                        &ts_ns,
                        qos.rand_read_4k_high_qd_iops as f64,
                        vec![kv_int("queue_depth", qos.queue_depth as i64)],
                    )],
                ));
                metrics.push(gauge_metric(
                    "baric.bench.tx_storage.seq_read_1m_mib_s",
                    "Sequential 1M-class storage read pipe width",
                    "MiBy/s",
                    vec![dp_double(&ts_ns, qos.seq_read_1m_mib_s as f64, vec![])],
                ));
            }
        }
        if let Some(vfs) = &suite.vfs_meta {
            metrics.push(gauge_metric(
                "baric.bench.vfs_meta.ops_per_sec",
                "Track B VFS small-file metadata operations per second",
                "{ops}/s",
                vec![dp_double(&ts_ns, vfs.metadata_ops_per_sec as f64, vec![])],
            ));
            metrics.push(gauge_metric(
                "baric.bench.vfs_meta.latency_us",
                "Track B VFS small-file metadata latency percentiles",
                "us",
                vec![
                    dp_int(
                        &ts_ns,
                        vfs.stat_lat.p50_us,
                        vec![kv_str("op", "fstatat"), kv_str("quantile", "p50")],
                    ),
                    dp_int(
                        &ts_ns,
                        vfs.stat_lat.p99_us,
                        vec![kv_str("op", "fstatat"), kv_str("quantile", "p99")],
                    ),
                    dp_int(
                        &ts_ns,
                        vfs.create_lat.p99_us,
                        vec![kv_str("op", "create"), kv_str("quantile", "p99")],
                    ),
                ],
            ));
        }
        if let Some(bb) = &suite.bundler_burst {
            metrics.push(gauge_metric(
                "baric.bench.bundler_burst.barrier_latency_us",
                "Track B multi-core bundler burst futex barrier latency",
                "us",
                vec![
                    dp_int(
                        &ts_ns,
                        bb.single_worker_round.p50_us,
                        vec![kv_str("phase", "single_worker"), kv_str("quantile", "p50")],
                    ),
                    dp_int(
                        &ts_ns,
                        bb.barrier_round.p99_us,
                        vec![kv_str("phase", "futex_barrier"), kv_str("quantile", "p99")],
                    ),
                ],
            ));
            metrics.push(gauge_metric(
                "baric.bench.bundler_burst.amplification_ratio",
                "Ratio of multi-core futex barrier p99 latency to single-worker round p50",
                "1",
                vec![dp_double(
                    &ts_ns,
                    bb.barrier_amplification_ratio as f64,
                    vec![],
                )],
            ));
        }
        if let Some(bb26) = &suite.baricbench {
            let mut idx_dps = Vec::new();
            if let Some(c) = bb26.compute_1c_index {
                idx_dps.push(dp_int(
                    &ts_ns,
                    c as u64,
                    vec![
                        kv_str("edition", &bb26.edition),
                        kv_str("track", "compute_1c"),
                    ],
                ));
            }
            if let Some(tb) = bb26.track_b_dev_hmr_index {
                idx_dps.push(dp_int(
                    &ts_ns,
                    tb as u64,
                    vec![
                        kv_str("edition", &bb26.edition),
                        kv_str("track", "track_b_dev_hmr"),
                    ],
                ));
            }
            if let Some(tc) = bb26.track_c_edge_http3_index {
                idx_dps.push(dp_int(
                    &ts_ns,
                    tc as u64,
                    vec![
                        kv_str("edition", &bb26.edition),
                        kv_str("track", "track_c_edge_http3"),
                    ],
                ));
            }
            if bb26
                .track_d_score_meta
                .as_ref()
                .is_none_or(|m| m.comparable)
                && let Some(td) = bb26.track_d_storage_index
            {
                idx_dps.push(dp_int(
                    &ts_ns,
                    td as u64,
                    vec![
                        kv_str("edition", &bb26.edition),
                        kv_str("track", "track_d_storage"),
                    ],
                ));
            }
            if !idx_dps.is_empty() {
                metrics.push(gauge_metric(
                    "baric.bench.bb26.index",
                    "BaricBench-26 reference-normalized track indices (1000 = 1 Dedicated Zen 4 EPYC vCPU + Local NVMe)",
                    "1",
                    idx_dps,
                ));
            }
        }
        if let Some(edge) = &suite.edge_tls_static {
            metrics.push(gauge_metric(
                "baric.bench.edge.x25519_handshakes_per_sec",
                "TLS 1.3 X25519 ECDHE key-exchange rate",
                "{handshakes}/s",
                vec![dp_double(
                    &ts_ns,
                    edge.x25519_handshakes_per_sec as f64,
                    vec![],
                )],
            ));
            metrics.push(gauge_metric(
                "baric.bench.edge.aead_throughput",
                "TLS 1.3 AEAD 16KiB record encryption throughput in MiB/s",
                "MiBy/s",
                vec![
                    dp_double(
                        &ts_ns,
                        edge.aes_128_gcm_mib_s as f64,
                        vec![kv_str("cipher", "aes_128_gcm")],
                    ),
                    dp_double(
                        &ts_ns,
                        edge.chacha20_poly1305_mib_s as f64,
                        vec![kv_str("cipher", "chacha20_poly1305")],
                    ),
                ],
            ));
            metrics.push(gauge_metric(
                "baric.bench.edge.sendfile_throughput",
                "Listener-free socketpair + sendfile zero-copy static serving throughput in MiB/s",
                "MiBy/s",
                vec![dp_double(&ts_ns, edge.sendfile_mib_s as f64, vec![])],
            ));
        }
        if let Some(sb) = &suite.sustained_burst {
            metrics.push(gauge_metric(
                "baric.bench.sustained.retention_ratio",
                "Sustained-to-burst throughput retention ratio",
                "1",
                vec![
                    dp_double(
                        &ts_ns,
                        sb.disk_retention_ratio as f64,
                        vec![kv_str("resource", "disk")],
                    ),
                    dp_double(
                        &ts_ns,
                        sb.cpu_retention_ratio as f64,
                        vec![kv_str("resource", "cpu")],
                    ),
                ],
            ));
        }
        if let Some(sj) = &suite.sched_jitter {
            metrics.push(gauge_metric(
                "baric.bench.sched.wakeup_jitter_us",
                "1ms timer wakeup jitter under single vs multi-thread load",
                "us",
                vec![
                    dp_int(
                        &ts_ns,
                        sj.single_thread_jitter.p99_us,
                        vec![kv_str("mode", "single_thread"), kv_str("quantile", "p99")],
                    ),
                    dp_int(
                        &ts_ns,
                        sj.multi_thread_jitter.p99_us,
                        vec![kv_str("mode", "multi_thread"), kv_str("quantile", "p99")],
                    ),
                ],
            ));
        }
        if let Some(md) = &suite.media {
            metrics.push(gauge_metric(
                "baric.bench.media.audio_aac_realtime_x",
                "Estimated stereo 48kHz AAC encode real-time multiplier",
                "1",
                vec![dp_double(&ts_ns, md.audio_aac_realtime_x as f64, vec![])],
            ));
            metrics.push(gauge_metric(
                "baric.bench.media.video_1080p_sw_fps",
                "Estimated 1080p software video transcode FPS",
                "{frames}/s",
                vec![dp_double(&ts_ns, md.video_1080p_sw_fps_est as f64, vec![])],
            ));
        }
        if let Some(np) = &suite.net_path {
            let mut rtt_dps = Vec::new();
            let mut fail_pct_dps = Vec::new();
            for t in &np.targets {
                if let Some(rtt) = &t.tcp_rtt {
                    rtt_dps.push(dp_int(
                        &ts_ns,
                        rtt.p50_us,
                        vec![kv_str("target", &t.name), kv_str("quantile", "p50")],
                    ));
                    rtt_dps.push(dp_int(
                        &ts_ns,
                        rtt.p95_us,
                        vec![kv_str("target", &t.name), kv_str("quantile", "p95")],
                    ));
                }
                if let Some(fail_pct) = t.tcp_connect_failure_pct {
                    fail_pct_dps.push(dp_double(
                        &ts_ns,
                        fail_pct as f64,
                        vec![kv_str("target", &t.name)],
                    ));
                }
            }
            if !rtt_dps.is_empty() {
                metrics.push(gauge_metric(
                    "baric.bench.net.tcp_rtt_us",
                    "Bounded TCP handshake RTT to developer infrastructure anchors",
                    "us",
                    rtt_dps,
                ));
            }
            if !fail_pct_dps.is_empty() {
                metrics.push(gauge_metric(
                    "baric.bench.net.tcp_connect_failure_pct",
                    "TCP connect() handshake failure percentage across attempted handshakes (excludes DNS failures and unattempted targets)",
                    "%",
                    fail_pct_dps,
                ));
            }
        }
    }

    json!({
        "resourceMetrics": [
            {
                "resource": {
                    "attributes": build_resource_attributes(report)
                },
                "scopeMetrics": [
                    {
                        "scope": {
                            "name": "baric.probe",
                            "version": env!("CARGO_PKG_VERSION")
                        },
                        "metrics": metrics
                    }
                ],
                "schemaUrl": OTEL_SCHEMA_URL
            }
        ]
    })
}

/// Builds an OpenTelemetry OTLP/HTTP JSON `ExportLogsServiceRequest` (`POST /v1/logs`)
/// carrying deterministic diagnostic findings and resource budget receipts.
pub fn build_otlp_logs_payload(report: &EvidenceReport) -> Value {
    let ts_ns = (report.generated_at_unix as u128)
        .saturating_mul(1_000_000_000)
        .to_string();
    let mut records = Vec::new();

    for f in &report.findings {
        let (sev_num, sev_txt) = f.severity.as_otel_severity();
        let mut attrs = vec![
            kv_str("baric.rule_id", &f.rule_id),
            kv_str("baric.scope", &f.scope),
            kv_str("baric.reversible_next_step", &f.reversible_next_step),
            kv_str("baric.observed_evidence", f.observed_evidence.join("; ")),
            kv_bool("baric.evidence_complete", f.missing_evidence.is_empty()),
        ];
        if !f.missing_evidence.is_empty() {
            attrs.push(kv_str(
                "baric.missing_evidence",
                f.missing_evidence.join("; "),
            ));
        }
        records.push(json!({
            "timeUnixNano": ts_ns,
            "observedTimeUnixNano": ts_ns,
            "severityNumber": sev_num,
            "severityText": sev_txt,
            "body": { "stringValue": f.title },
            "attributes": attrs
        }));
    }

    if let Some(suite) = &report.benchmarks {
        let r = &suite.receipt;
        let mut rattrs = vec![
            kv_str("baric.event", "resource_budget_receipt"),
            kv_int("baric.wall_time_ms", r.wall_time_ms as i64),
            kv_int(
                "baric.temp_disk_bytes_written",
                r.temp_disk_bytes_written as i64,
            ),
            kv_bool("baric.temp_files_unlinked", r.temp_files_unlinked),
            kv_int(
                "baric.outbound_net_bytes_est",
                r.outbound_net_bytes_est as i64,
            ),
            kv_int("baric.peak_rss_kib", r.peak_rss_kib as i64),
        ];
        if let Some(dig) = &r.execution_digest {
            rattrs.push(kv_str("baric.bb26.edition", &dig.edition));
            rattrs.push(kv_str("baric.bb26.seed_hex", &dig.seed_hex));
            rattrs.push(kv_str(
                "baric.bb26.execution_digest",
                &dig.chained_state_hex,
            ));
            rattrs.push(kv_int(
                "baric.bb26.primitives_executed",
                dig.primitives_executed as i64,
            ));
            if let Some(cpu_ms) = dig.proc_cpu_time_ms_delta {
                rattrs.push(kv_int("baric.bb26.proc_cpu_time_ms", cpu_ms as i64));
            }
        }
        if let Some(cb) = &r.circuit_breaker_tripped {
            rattrs.push(kv_str("baric.circuit_breaker_tripped", cb));
        }
        if !suite.primitive_errors.is_empty() {
            rattrs.push(kv_str(
                "baric.primitive_errors",
                suite.primitive_errors.join("; "),
            ));
        }
        records.push(json!({
            "timeUnixNano": ts_ns,
            "observedTimeUnixNano": ts_ns,
            "severityNumber": 9,
            "severityText": "INFO",
            "body": {
                "stringValue": format!(
                    "Baric sweep completed in {}ms (disk_written={}B, unlinked={}, net={}B, peak_rss={}KiB)",
                    r.wall_time_ms,
                    r.temp_disk_bytes_written,
                    r.temp_files_unlinked,
                    r.outbound_net_bytes_est,
                    r.peak_rss_kib
                )
            },
            "attributes": rattrs
        }));
    }

    json!({
        "resourceLogs": [
            {
                "resource": {
                    "attributes": build_resource_attributes(report)
                },
                "scopeLogs": [
                    {
                        "scope": {
                            "name": "baric.attribution",
                            "version": env!("CARGO_PKG_VERSION")
                        },
                        "logRecords": records
                    }
                ],
                "schemaUrl": OTEL_SCHEMA_URL
            }
        ]
    })
}
