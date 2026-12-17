//! Offline regression test suite for Baric v0.1.2 maintainer feedback (`F01`–`F05`, `F09`–`F11`, `F13`, `F15`).
//! Strictly Zero-IO: uses deterministic in-memory fixtures and counterfactual mutations only.

use baric_core::{
    AiApiEgressVerdict, BalloonAndVmstatTelemetry, BaricBundleV1, BenchmarkSuiteResult,
    BundlerBurstBench, CapabilityGateStatus, CgroupGeneration, CgroupV2Telemetry,
    CpuAndThermalTelemetry, CpuInventory, CpuIsaFlags, DevLimitsInventory, DirectIoMode,
    EdgeTlsStaticBench, EdgeTransportInventory, EvidenceReport, FamilyEndpointProbe,
    FindingSeverity, HostInventory, IpFamily, JournalFramePayloadV1, JournalFrameV1,
    LatencyPercentiles, MediaAcceleratorInventory, MediaCapabilityBench, MediaCapabilityTier,
    MemoryInventory, NetPathBench, NetPostureReport, NetQualityEvaluationSummary,
    NetQualityReplayPosture, NetQualityRunReceiptV1, NetQualityVerdictKind, NetworkPosture,
    OsPosture, PressureTelemetry, PsiMetric, PsiTelemetry, RedditAnonVerdict,
    ResourceBudgetReceipt, RuntimeSandboxInventory, SchedJitterBench, StorageMountInfo,
    StorageQosCeilingBench, SustainedBurstBench, TriState, TxStorageBench, UserNsPosture,
    VfsMetadataBench, VirtDetectionEvidence, VirtKind, WdlComputeBench, WireHttpObservation,
    WireQuicUdpObservation, YoutubeInnertubeVerdict, classify_anthropic_api_http,
    classify_chatgpt_codex_http, classify_gemini_api_http, classify_http3_quic_udp,
    classify_openai_api_http, classify_reddit_anon_http, classify_youtube_innertube_http,
    evaluate_baricbench_26, evaluate_evidence,
    net_measure::{BodyCoverage, HttpProtocol, budget::BudgetLedger, quality::ContentRangeResp},
    synthesize_bundle_from_frames_with_tz, synthesize_reddit_dual_stack,
    synthesize_youtube_dual_stack,
};

fn sample_inventory() -> HostInventory {
    HostInventory {
        os: OsPosture {
            distro_pretty_name: "Debian GNU/Linux 13 (trixie)".to_string(),
            kernel_release: "6.12.5-amd64".to_string(),
            uptime_secs: TriState::observed(86_400),
            running_unprivileged: true,
        },
        virt: VirtDetectionEvidence {
            virt_kind: VirtKind::Kvm,
            dmi_product: Some("Standard PC (Q35 + ICH9)".to_string()),
            dmi_vendor: Some("QEMU".to_string()),
            hypervisor_source: Some("dmi".to_string()),
            cpuinfo_hypervisor_flag: true,
            lxcfs_remount_detected: false,
            cgroup_generation: CgroupGeneration::V2Unified,
        },
        cpu: CpuInventory {
            model_name: "AMD EPYC 9654".to_string(),
            vendor_id: "AuthenticAMD".to_string(),
            arch: "x86_64".to_string(),
            logical_cores: 4,
            physical_cores: Some(4),
            cache_size_kib: Some(16_384),
            cpuinfo_mhz: Some(2400.0),
            scaling_cur_mhz: TriState::unknown("guest"),
            scaling_max_mhz: TriState::unknown("guest"),
            scaling_governor: TriState::unknown("guest"),
            isa_flags: CpuIsaFlags {
                aes_ni: true,
                avx: true,
                avx2: true,
                sse4_2: true,
                popcnt: true,
                bmi2: true,
                fma: true,
                x86_abi_flags_captured: true,
                ..Default::default()
            },
        },
        memory: MemoryInventory {
            mem_total_kib: TriState::observed(8 * 1024 * 1024),
            mem_available_kib: TriState::observed(6 * 1024 * 1024),
            swap_total_kib: TriState::observed(1024 * 1024),
            swap_free_kib: TriState::observed(1024 * 1024),
            zram_devices_present: false,
            swappiness: TriState::observed(60),
            transparent_hugepage: TriState::observed("madvise".to_string()),
        },
        mounts: vec![StorageMountInfo {
            mount_point: "/".to_string(),
            device: "/dev/vda1".to_string(),
            fs_type: "ext4".to_string(),
            total_bytes: 80 * 1024 * 1024 * 1024,
            avail_bytes: 60 * 1024 * 1024 * 1024,
            inodes_total: 5_000_000,
            inodes_avail: 4_800_000,
            rotational: TriState::observed(false),
            is_network_or_fuse: false,
        }],
        media: MediaAcceleratorInventory::default(),
        network: NetworkPosture {
            ipv4_present: true,
            ipv6_global_present: true,
            default_mtu: Some(1500),
            tcp_congestion_control: TriState::observed("cubic".to_string()),
            default_qdisc: TriState::observed("fq_codel".to_string()),
            tcp_fastopen: TriState::observed(1),
            conntrack_utilization_pct: TriState::unsupported("stateless"),
            configured_dns_count: TriState::observed(2),
        },
        runtime_sandbox: Some(RuntimeSandboxInventory {
            landlock_abi_version: TriState::observed(Some(3)),
            unprivileged_userns: TriState::observed(UserNsPosture::Allowed),
            seccomp_mode: TriState::observed(0),
            seccomp_filter_supported: TriState::observed(true),
            ptmx_accessible: TriState::observed(true),
            cgroup_pids_max: TriState::observed(Some(4096)),
            cgroup_pids_current: TriState::observed(24),
            rlimit_nproc_soft: TriState::observed(Some(32_768)),
            vm_overcommit_memory: TriState::observed(0),
        }),
        dev_limits: Some(DevLimitsInventory {
            inotify_max_user_watches: TriState::observed(524_288),
            inotify_max_user_instances: TriState::observed(512),
            aio_max_nr: TriState::observed(65_536),
        }),
        edge_transport: Some(EdgeTransportInventory {
            udp_rmem_max_bytes: TriState::observed(212_992),
            udp_wmem_max_bytes: TriState::observed(212_992),
            udp_rmem_default_bytes: TriState::observed(212_992),
            effective_udp_rcvbuf_bytes: TriState::observed(212_992),
            somaxconn: TriState::observed(4096),
            netdev_max_backlog: TriState::observed(1000),
            ephemeral_port_span: TriState::observed(28_232),
            nf_conntrack_max: TriState::unsupported("stateless"),
            nf_conntrack_count: TriState::unsupported("stateless"),
        }),
    }
}

fn sample_telemetry(steal_pct: Option<f32>, io_full_pct: f32) -> PressureTelemetry {
    let psi_m = |pct: f32| {
        TriState::observed(PsiMetric {
            avg10: pct,
            avg60: pct,
            avg300: pct,
            total_us: (pct * 1_000.0) as u64,
            window_stall_pct: Some(pct),
        })
    };
    PressureTelemetry {
        sample_window_ms: 120,
        psi: PsiTelemetry {
            cpu_some: psi_m(0.1),
            mem_some: psi_m(0.0),
            mem_full: psi_m(0.0),
            io_some: psi_m(io_full_pct),
            io_full: psi_m(io_full_pct),
        },
        cgroup: CgroupV2Telemetry {
            cgroup_path: "/user.slice".to_string(),
            cpu_quota_cores: TriState::observed(None),
            cpu_nr_periods: TriState::observed(100),
            cpu_nr_throttled: TriState::observed(0),
            cpu_throttled_pct: TriState::observed(0.0),
            memory_max_bytes: TriState::observed(None),
            memory_high_events_local: TriState::observed(0),
            memory_oom_kill_local: TriState::observed(0),
            effective_ancestor_cpu_quota_cores: None,
            effective_ancestor_memory_max_bytes: None,
            cpuset_effective_cpus: None,
            ancestor_hierarchy_complete: None,
            memory_high_events_window_delta: None,
            memory_oom_kill_window_delta: None,
        },
        balloon: BalloonAndVmstatTelemetry {
            virtio_balloon_driver_present: false,
            balloon_inflate_pages: TriState::unsupported("none"),
            balloon_deflate_pages: TriState::unsupported("none"),
            net_ballooned_mib: TriState::unsupported("none"),
            pgmajfault: TriState::observed(0),
            allocstall_total: TriState::observed(0),
            oom_kill_host: TriState::observed(0),
        },
        cpu_thermal: CpuAndThermalTelemetry {
            loadavg_1m: TriState::observed(0.1),
            loadavg_5m: TriState::observed(0.1),
            loadavg_15m: TriState::observed(0.1),
            cpu_busy_pct: TriState::observed(1.5),
            cpu_iowait_pct: TriState::observed(0.0),
            cpu_steal_pct: match steal_pct {
                Some(v) => TriState::observed(v),
                None => TriState::unknown("synthetic missing sample"),
            },
            freq_ratio_pct: TriState::unknown("guest"),
            thermal_throttle_events: TriState::unknown("guest"),
        },
        primary_disk: None,
    }
}

fn sample_completed_benchmarks(
    inv: &HostInventory,
    tel: &PressureTelemetry,
) -> BenchmarkSuiteResult {
    // Mirrors the offline/completed.report.json ratios where sync_writes_per_sec & fdatasync_4k hit 10x cap
    // while high-QD IOPS (~95,500 -> 2.122x) and seq_read (~910 MiB/s -> 0.758x) yield Track D ~4609.
    let mut suite = BenchmarkSuiteResult {
        wdl_compute: Some(WdlComputeBench {
            memcpy_mib_s: 9_300.0,
            keyed_hash_mib_s: 5_750.0,
            lz_compress_mib_s: 1_055.0,
            chacha20_mib_s: 830.0,
        }),
        tx_storage: Some(TxStorageBench {
            fdatasync_4k: LatencyPercentiles {
                samples: 48,
                p50_us: 52,
                p95_us: 88,
                p99_us: 97,
                max_us: 97,
                mean_us: 56,
            },
            sync_writes_per_sec: 18_800.0,
            rand_read_4k_qd1: LatencyPercentiles {
                samples: 48,
                p50_us: 148,
                p95_us: 410,
                p99_us: 2_514,
                max_us: 2_514,
                mean_us: 190,
            },
            read_io_mode: DirectIoMode::ODirect,
            read_under_write_4k_qd1: Some(LatencyPercentiles {
                samples: 24,
                p50_us: 144,
                p95_us: 185,
                p99_us: 196,
                max_us: 196,
                mean_us: 150,
            }),
            read_p99_interference_ratio: Some(0.1),
            ruw_audit: Some(baric_core::RuwOverlapAuditV1 {
                eligible_overlapping_reads: 24,
                excluded_non_overlapping_reads: 0,
                completed_sync_writes_in_window: 2,
                inflight_sync_writes_at_close: 0,
                failed_sync_writes: 0,
                synced_bytes_in_window: 8_192,
                idle_read_p99_us: 2_514,
                loaded_read_p99_us: Some(196),
                writer_exit_reason: "completed".to_string(),
                overlap_verified: true,
                exclusion_reasons: vec![],
            }),
            qos_ceiling: Some(StorageQosCeilingBench {
                queue_depth: 16,
                rand_read_4k_high_qd_iops: 95_490.0,
                rand_read_4k_high_qd: LatencyPercentiles {
                    samples: 1536,
                    p50_us: 140,
                    p95_us: 260,
                    p99_us: 410,
                    max_us: 520,
                    mean_us: 165,
                },
                seq_read_1m_mib_s: 910.0,
                io_mode: DirectIoMode::ODirect,
                ..Default::default()
            }),
            ..Default::default()
        }),
        vfs_meta: Some(VfsMetadataBench {
            file_count: 128,
            dir_count: 16,
            create_lat: LatencyPercentiles::from_samples_us(vec![90, 110, 140]),
            stat_lat: LatencyPercentiles::from_samples_us(vec![35, 45, 85]),
            unlink_lat: LatencyPercentiles::from_samples_us(vec![45, 55, 95]),
            readdir_us: 220,
            rename_ops_per_sec: 22_000.0,
            metadata_ops_per_sec: 26_500.0,
            backing_fs_type: Some("ext4".to_string()),
        }),
        bundler_burst: Some(BundlerBurstBench {
            worker_threads: 4,
            rounds: 24,
            single_worker_round: LatencyPercentiles::from_samples_us(vec![110, 120, 150]),
            barrier_round: LatencyPercentiles::from_samples_us(vec![240, 310, 413]),
            barrier_amplification_ratio: 3.75,
            transform_mib_s: 1_950.0,
            observed_steal_pct: Some(0.0),
            cgroup_throttled_delta: Some(0),
            same_quantile_p99_ratio: None,
            during_burst_steal_pct: None,
            post_burst_steal_pct: None,
            elapsed_us: None,
        }),
        edge_tls_static: Some(EdgeTlsStaticBench {
            x25519_handshakes_per_sec: 21_500.0,
            p256_handshakes_per_sec: 9_400.0,
            aes_128_gcm_mib_s: 4_300.0,
            chacha20_poly1305_mib_s: 1_850.0,
            aead_aes_over_chacha_ratio: 2.32,
            sendfile_mib_s: 4_850.0,
            sendfile_burst_lat: LatencyPercentiles::from_samples_us(vec![60, 75, 110]),
            udp_dgram_burst_sent: 64,
            udp_dgram_burst_delivered: 64,
            udp_dgram_drop_pct: 0.0,
        }),
        sustained_burst: Some(SustainedBurstBench {
            disk_burst_mib_s: 880.0,
            disk_sustained_mib_s: 985.0,
            disk_retention_ratio: 1.12,
            cpu_burst_mops_s: 520.0,
            cpu_sustained_mops_s: 518.0,
            cpu_retention_ratio: 0.996,
            disk_burst_elapsed_us: None,
            disk_sustained_elapsed_us: None,
            cpu_burst_elapsed_us: None,
            cpu_sustained_elapsed_us: None,
            budget_truncated: false,
        }),
        sched_jitter: Some(SchedJitterBench {
            concurrency_threads: 4,
            single_thread_jitter: LatencyPercentiles::from_samples_us(vec![18, 22, 35]),
            multi_thread_jitter: LatencyPercentiles::from_samples_us(vec![25, 38, 65]),
            observed_steal_pct: Some(0.0),
            cgroup_throttled_delta: Some(0),
        }),
        media: Some(MediaCapabilityBench {
            hw_accel_available: false,
            hw_accel_summary: "software CPU only".to_string(),
            audio_aac_realtime_x: 112.0,
            video_1080p_sw_fps_est: 105.0,
            tier: MediaCapabilityTier::SoftwareVideo1080pCapable,
            model_estimated: true,
            model_version: None,
            hw_encode_verified: None,
        }),
        net_path: Some(NetPathBench {
            offline_mode: true,
            dns_resolve_us: None,
            targets: vec![],
        }),
        baricbench: None,
        primitive_errors: vec![],
        receipt: ResourceBudgetReceipt {
            wall_time_ms: 1_420,
            temp_disk_bytes_written: 11_108_352,
            temp_files_unlinked: true,
            outbound_net_bytes_est: 0,
            peak_rss_kib: 18_432,
            inbound_ports_opened: 0,
            circuit_breaker_tripped: None,
            execution_digest: None,
            ..Default::default()
        },
        ..Default::default()
    };
    suite.baricbench = Some(evaluate_baricbench_26(inv, tel, Some(&suite)));
    suite
}

/// F02: Later I/O PSI (`t=60s`, `io_full=15%`) MUST NOT misattribute an unchanged `t=0` `97 µs`
/// `fdatasync` sweep as `ATTR-STORAGE-FSYNC-TAIL` ("Elevated 4K fdatasync transactional write tail latency"),
/// while a genuine `p99=30ms, io_full=0%` sweep MUST still trigger `ATTR-STORAGE-FSYNC-TAIL`.
#[test]
fn f02_later_io_pressure_does_not_misattribute_earlier_97us_fdatasync_sweep() {
    let inv = sample_inventory();
    let sweep_tel = sample_telemetry(Some(0.0), 0.146);
    let suite = sample_completed_benchmarks(&inv, &sweep_tel);

    let later_tel = sample_telemetry(Some(0.0), 15.0);
    let start = 1_797_336_000_u64;
    let frames = vec![
        JournalFrameV1::new(
            "trace",
            1,
            start,
            "demo",
            Some("demo-boot".into()),
            JournalFramePayloadV1::InventorySnapshot(inv.clone()),
        ),
        JournalFrameV1::new(
            "trace",
            2,
            start,
            "demo",
            Some("demo-boot".into()),
            JournalFramePayloadV1::BenchmarkSweep {
                telemetry: sweep_tel.clone(),
                benchmarks: suite,
            },
        ),
        JournalFrameV1::new(
            "trace",
            3,
            start + 60,
            "demo",
            Some("demo-boot".into()),
            JournalFramePayloadV1::PressureSample(later_tel),
        ),
    ];

    let bundle = synthesize_bundle_from_frames_with_tz("trace", start + 65, None, &frames, 0)
        .expect("synthesize timeline bundle");
    let storage_findings: Vec<&str> = bundle
        .latest_report
        .findings
        .iter()
        .filter(|f| f.rule_id.starts_with("ATTR-STORAGE-"))
        .map(|f| f.rule_id.as_str())
        .collect();
    assert!(
        storage_findings.is_empty(),
        "97us fdatasync sweep must NEVER trigger ATTR-STORAGE-FSYNC-TAIL from later 60s PSI: got {storage_findings:?}"
    );
    assert!(
        bundle
            .latest_report
            .findings
            .iter()
            .any(|f| f.rule_id == "ATTR-IO-PRESSURE-FULL"),
        "later 15% io_full pressure should emit independent ATTR-IO-PRESSURE-FULL finding"
    );

    // Reverse counterfactual: p99 = 30ms (30_000us) with io_full = 0% MUST still emit ATTR-STORAGE-FSYNC-TAIL!
    let zero_io_tel = sample_telemetry(Some(0.0), 0.0);
    let mut slow_suite = sample_completed_benchmarks(&inv, &zero_io_tel);
    slow_suite
        .tx_storage
        .as_mut()
        .expect("tx_storage")
        .fdatasync_4k
        .p99_us = 30_000;
    let slow_report = EvidenceReport::new("demo", start, inv, zero_io_tel, Some(slow_suite));
    assert!(
        slow_report
            .findings
            .iter()
            .any(|f| f.rule_id == "ATTR-STORAGE-FSYNC-TAIL"),
        "genuine 30ms fdatasync p99 with 0% io_full must emit ATTR-STORAGE-FSYNC-TAIL"
    );
}

/// F03: 3 points over 2s (`[30, 0, 0]` or `[30, unknown, 0]`), cross-boot spikes, and cross-node
/// journals MUST NOT emit `Critical` `ATTR-WATCH-EVENING-DEGRADATION` or non-provisional prime-time contention claims;
/// `N=1` MUST NOT emit `peak_to_baseline_fsync_ratio = Some(1.0)`.
#[test]
fn f03_short_window_cross_boot_and_cross_node_journals_never_trigger_evening_degradation() {
    let inv = sample_inventory();
    let base_ts = 1_797_336_000_u64;

    let build_watch_frames = |case: &str, rows: &[(&str, Option<&str>, Option<f32>)]| {
        let mut frames = Vec::new();
        let mut prev = None;
        for (i, (node, boot, steal)) in rows.iter().enumerate() {
            let boot_opt = boot.map(str::to_string);
            if prev != Some((*node, *boot)) {
                frames.push(JournalFrameV1::new(
                    case,
                    (frames.len() + 1) as u64,
                    base_ts + i as u64,
                    *node,
                    boot_opt.clone(),
                    JournalFramePayloadV1::InventorySnapshot(inv.clone()),
                ));
                prev = Some((*node, *boot));
            }
            frames.push(JournalFrameV1::new(
                case,
                (frames.len() + 1) as u64,
                base_ts + i as u64,
                *node,
                boot_opt,
                JournalFramePayloadV1::PressureSample(sample_telemetry(*steal, 0.0)),
            ));
        }
        frames
    };

    // 1. 3 points over 2s `[30, 0, 0]` -> NO `ATTR-WATCH-EVENING-DEGRADATION`
    let spike_2s = build_watch_frames(
        "spike",
        &[
            ("b", Some("boot2"), Some(30.0)),
            ("b", Some("boot2"), Some(0.0)),
            ("b", Some("boot2"), Some(0.0)),
        ],
    );
    let b_spike = synthesize_bundle_from_frames_with_tz("spike", base_ts + 5, None, &spike_2s, 0)
        .expect("synthesize spike");
    assert!(
        !b_spike
            .longitudinal_findings
            .iter()
            .any(|f| f.rule_id == "ATTR-WATCH-EVENING-DEGRADATION"),
        "2-second 3-sample burst must NEVER claim evening degradation: {:?}",
        b_spike.longitudinal_findings
    );

    // 2. `[30, None, 0]` (only 2 valid samples over 2s) -> NO `ATTR-WATCH-EVENING-DEGRADATION`
    let partial_2s = build_watch_frames(
        "partial",
        &[
            ("b", Some("boot2"), Some(30.0)),
            ("b", Some("boot2"), None),
            ("b", Some("boot2"), Some(0.0)),
        ],
    );
    let b_partial =
        synthesize_bundle_from_frames_with_tz("partial", base_ts + 5, None, &partial_2s, 0)
            .expect("synthesize partial");
    assert!(
        !b_partial
            .longitudinal_findings
            .iter()
            .any(|f| f.rule_id == "ATTR-WATCH-EVENING-DEGRADATION")
    );

    // 3. Cross-boot `[("b","boot1",30), ("b","boot2",0), ("b","boot2",0)]` -> reboot notice ONLY, never pooling boot1 spike into boot2!
    let across_boot = build_watch_frames(
        "reboot",
        &[
            ("b", Some("boot1"), Some(30.0)),
            ("b", Some("boot2"), Some(0.0)),
            ("b", Some("boot2"), Some(0.0)),
        ],
    );
    let b_reboot =
        synthesize_bundle_from_frames_with_tz("reboot", base_ts + 5, None, &across_boot, 0)
            .expect("synthesize reboot");
    assert!(
        b_reboot
            .longitudinal_findings
            .iter()
            .any(|f| f.rule_id == "ATTR-WATCH-REBOOT-OBSERVED")
    );
    assert!(
        !b_reboot
            .longitudinal_findings
            .iter()
            .any(|f| f.rule_id == "ATTR-WATCH-EVENING-DEGRADATION"),
        "cross-boot spike from boot1 must not trigger contention on boot2"
    );

    // 4. Cross-node `[("a","boot1",30), ("b","boot2",0), ("b","boot2",0)]` MUST be rejected!
    let across_node = build_watch_frames(
        "mixed",
        &[
            ("a", Some("boot1"), Some(30.0)),
            ("b", Some("boot2"), Some(0.0)),
            ("b", Some("boot2"), Some(0.0)),
        ],
    );
    assert!(
        synthesize_bundle_from_frames_with_tz("mixed", base_ts + 5, None, &across_node, 0).is_err(),
        "mixed-node journal must fail closed rather than polluting node b with node a"
    );

    // 5. Single sweep (`N=1`) MUST have `peak_to_baseline_fsync_ratio == None` and `peak_to_baseline_steal_delta_pct == None`
    let tel0 = sample_telemetry(Some(0.0), 0.0);
    let suite0 = sample_completed_benchmarks(&inv, &tel0);
    let single_sweep_frames = vec![
        JournalFrameV1::new(
            "single",
            1,
            base_ts,
            "b",
            Some("boot2".into()),
            JournalFramePayloadV1::InventorySnapshot(inv),
        ),
        JournalFrameV1::new(
            "single",
            2,
            base_ts,
            "b",
            Some("boot2".into()),
            JournalFramePayloadV1::BenchmarkSweep {
                telemetry: tel0,
                benchmarks: suite0,
            },
        ),
    ];
    let b_single =
        synthesize_bundle_from_frames_with_tz("single", base_ts + 1, None, &single_sweep_frames, 0)
            .expect("single sweep");
    assert_eq!(b_single.watch_summary.peak_to_baseline_fsync_ratio, None);
    assert_eq!(
        b_single.watch_summary.peak_to_baseline_steal_delta_pct,
        None
    );
}

/// F04: Removing `qos_ceiling` (or degrading to `PageCacheFallback` or missing `RuW`) MUST NOT
/// inflate `track_d_storage_index` from `~4609` to `10000` — incomplete Track D evidence must return `None`.
#[test]
fn f04_missing_qos_ceiling_or_page_cache_fallback_never_inflates_track_d_storage_index() {
    let inv = sample_inventory();
    let tel = sample_telemetry(Some(0.0), 0.0);
    let full_suite = sample_completed_benchmarks(&inv, &tel);
    let full_bb = evaluate_baricbench_26(&inv, &tel, Some(&full_suite));
    let full_d = full_bb
        .track_d_storage_index
        .expect("complete O_DIRECT Track D must produce rankable index");
    assert!(
        (4500..=4700).contains(&full_d),
        "expected ~4609, got {full_d}"
    );

    // 1. Missing `qos_ceiling` -> `track_d_storage_index` MUST be `None` (NEVER 10000!)
    let mut no_qos = full_suite.clone();
    no_qos.tx_storage.as_mut().expect("tx").qos_ceiling = None;
    let bb_no_qos = evaluate_baricbench_26(&inv, &tel, Some(&no_qos));
    assert_eq!(
        bb_no_qos.track_d_storage_index, None,
        "missing qos_ceiling must return None rather than inflated 10000"
    );

    // 2. `qos_ceiling` in `PageCacheFallback` -> `None`
    let mut cache_qos = full_suite.clone();
    cache_qos
        .tx_storage
        .as_mut()
        .expect("tx")
        .qos_ceiling
        .as_mut()
        .expect("qos")
        .io_mode = DirectIoMode::PageCacheFallback {
        reason: "tmpfs EINVAL".into(),
    };
    let bb_cache = evaluate_baricbench_26(&inv, &tel, Some(&cache_qos));
    assert_eq!(bb_cache.track_d_storage_index, None);

    // 3. Missing `read_under_write_4k_qd1` / `read_p99_interference_ratio` -> `None`
    let mut no_ruw = full_suite;
    no_ruw
        .tx_storage
        .as_mut()
        .expect("tx")
        .read_p99_interference_ratio = None;
    let bb_no_ruw = evaluate_baricbench_26(&inv, &tel, Some(&no_ruw));
    assert_eq!(bb_no_ruw.track_d_storage_index, None);
}

/// F05: `prepare_for_replay()` MUST recompute `BB-26` when missing AND fail closed when a cached
/// `BB-26` summary contradicts the report's primitive measurements (`stale.json`).
#[test]
fn f05_prepare_for_replay_rejects_stale_cached_baricbench_summary_and_recomputes_when_absent() {
    let inv = sample_inventory();
    let tel = sample_telemetry(Some(0.0), 0.0);
    let full_suite = sample_completed_benchmarks(&inv, &tel);

    // 1. Missing `baricbench` -> recomputed deterministically during `prepare_for_replay()`
    let mut missing_bb_suite = full_suite.clone();
    missing_bb_suite.baricbench = None;
    let mut rep_missing = EvidenceReport::new(
        "n1",
        1_797_336_000,
        inv.clone(),
        tel.clone(),
        Some(missing_bb_suite),
    );
    rep_missing
        .prepare_for_replay()
        .expect("recompute missing bb26");
    assert_eq!(
        rep_missing
            .benchmarks
            .as_ref()
            .and_then(|b| b.baricbench.as_ref())
            .and_then(|bb| bb.track_d_storage_index),
        full_suite
            .baricbench
            .as_ref()
            .and_then(|bb| bb.track_d_storage_index)
    );

    // 2. Stale cached `baricbench` from an Idle-Guard-skipped run pasted onto completed primitives -> MUST fail closed!
    let skipped_bb = evaluate_baricbench_26(&inv, &tel, None);
    let mut stale_suite = full_suite;
    stale_suite.baricbench = Some(skipped_bb);
    let mut rep_stale = EvidenceReport::new("n1", 1_797_336_000, inv, tel, Some(stale_suite));
    let err = rep_stale
        .prepare_for_replay()
        .expect_err("stale cached baricbench contradicting completed primitives must fail closed");
    assert!(
        err.contains("baricbench"),
        "expected baricbench mismatch error, got: {err}"
    );
}

/// F09, F10, F11: Service & QUIC adapters must never overclaim region support, full-body Reddit JSON
/// from truncated prefixes, PO-token attribution on empty YouTube 403s, or 1200B PMTU when `df=None`.
#[test]
fn f09_f10_f11_service_and_quic_adapters_preserve_epistemic_boundaries() {
    // F09.1: Gemini 403 valid unauthenticated RPC error -> AUTH_GATE_REACHED (NOT REGION_SUPPORTED!)
    let gemini_403_auth = WireHttpObservation {
        status_code: Some(403),
        content_type: Some("application/json".into()),
        body_snippet: r#"{"error":{"code":403,"status":"PERMISSION_DENIED","message":"Method doesn't allow unregistered callers"}}"#.into(),
        body_coverage: Some(BodyCoverage::Complete),
        ..Default::default()
    };
    assert_eq!(
        classify_gemini_api_http(&gemini_403_auth).badge(),
        "AUTH_GATE_REACHED"
    );

    // F09.2: Gemini 403 wrong shape `{"note":"api key"}` -> UNEXPECTED_RESPONSE
    let gemini_wrong_shape = WireHttpObservation {
        status_code: Some(403),
        content_type: Some("application/json".into()),
        body_snippet: r#"{"note":"api key"}"#.into(),
        body_coverage: Some(BodyCoverage::Complete),
        ..Default::default()
    };
    assert_eq!(
        classify_gemini_api_http(&gemini_wrong_shape).badge(),
        "UNEXPECTED_RESPONSE"
    );

    // F09.3: Gemini 403 truncated `PrefixOnly` + interrupted -> distinct non-passing badges
    let gemini_cut = WireHttpObservation {
        status_code: Some(403),
        content_type: Some("application/json".into()),
        body_snippet: r#"{"error":{"message":"api key"#.into(),
        body_coverage: Some(BodyCoverage::PrefixOnly),
        ..Default::default()
    };
    assert_eq!(
        classify_gemini_api_http(&gemini_cut).badge(),
        "INSUFFICIENT_EVIDENCE"
    );
    let gemini_interrupted = WireHttpObservation {
        body_interrupted: true,
        ..gemini_cut
    };
    assert_eq!(
        classify_gemini_api_http(&gemini_interrupted).badge(),
        "INTERRUPTED_RESPONSE"
    );

    // F09.4: Gemini 429 `{}` -> RATE_LIMITED_429 (distinct from HTML 403 UNEXPECTED_RESPONSE)
    let gemini_429 = WireHttpObservation {
        status_code: Some(429),
        content_type: Some("application/json".into()),
        body_snippet: "{}".into(),
        body_coverage: Some(BodyCoverage::Complete),
        ..Default::default()
    };
    assert_eq!(
        classify_gemini_api_http(&gemini_429).badge(),
        "RATE_LIMITED_429"
    );

    // F09.5: OpenAI 401 with BOTH missing bearer AND unsupported_country_region_territory -> CONFLICTING_EVIDENCE
    let openai_conflict = WireHttpObservation {
        status_code: Some(401),
        content_type: Some("application/json".into()),
        body_snippet: r#"{"error":{"message":"missing bearer","code":"unsupported_country_region_territory"}}"#.into(),
        body_coverage: Some(BodyCoverage::Complete),
        ..Default::default()
    };
    assert_eq!(
        classify_openai_api_http(&openai_conflict).badge(),
        "CONFLICTING_EVIDENCE"
    );

    // F09.6: Clean OpenAI / Codex / Anthropic 401 auth error -> AUTH_GATE_REACHED (not API_REACHABLE_OK)
    let openai_auth = WireHttpObservation {
        status_code: Some(401),
        content_type: Some("application/json".into()),
        body_snippet: r#"{"error":{"message":"You didn't provide an API key.","type":"invalid_request_error"}}"#.into(),
        body_coverage: Some(BodyCoverage::Complete),
        ..Default::default()
    };
    assert_eq!(
        classify_openai_api_http(&openai_auth).badge(),
        "AUTH_GATE_REACHED"
    );
    let codex_auth = WireHttpObservation {
        status_code: Some(401),
        content_type: Some("application/json".into()),
        body_snippet: r#"{"detail":"Missing bearer or basic authentication in header"}"#.into(),
        body_coverage: Some(BodyCoverage::Complete),
        ..Default::default()
    };
    assert_eq!(
        classify_chatgpt_codex_http(&codex_auth).badge(),
        "AUTH_GATE_REACHED"
    );
    let anthropic_auth = WireHttpObservation {
        status_code: Some(401),
        content_type: Some("application/json".into()),
        body_snippet: r#"{"type":"error","error":{"type":"authentication_error","message":"x-api-key header is required"}}"#.into(),
        body_coverage: Some(BodyCoverage::Complete),
        ..Default::default()
    };
    assert_eq!(
        classify_anthropic_api_http(&anthropic_auth).badge(),
        "AUTH_GATE_REACHED"
    );
    let _ = AiApiEgressVerdict::RateLimited;

    // F10.1: Reddit `PrefixOnly` truncated Listing MUST NOT upgrade to ALLOWED_ANON_JSON!
    for prefix in [
        r#"{"kind":"Listing","data":{"children":[{"#,
        r#"{"kind":"Listing","data":{"other":{"children":[{"#,
    ] {
        let obs = WireHttpObservation {
            status_code: Some(200),
            content_type: Some("application/json".into()),
            body_snippet: prefix.into(),
            body_coverage: Some(BodyCoverage::PrefixOnly),
            ..Default::default()
        };
        assert_eq!(
            classify_reddit_anon_http(&obs).badge(),
            "INCOMPLETE_RESPONSE",
            "truncated Reddit PrefixOnly must never upgrade to ALLOWED_ANON_JSON"
        );
    }

    // F10.2: WireHttpObservation with `body_coverage: None` MUST NOT guess `Complete` from short length!
    let obs_unknown_cov = WireHttpObservation {
        status_code: Some(200),
        content_type: Some("application/json".into()),
        body_snippet: r#"{"kind":"Listing","data":{"children":[]}}"#.into(),
        body_coverage: None,
        ..Default::default()
    };
    assert_ne!(
        classify_reddit_anon_http(&obs_unknown_cov).badge(),
        "ALLOWED_ANON_JSON"
    );

    // F10.3: YouTube HTTP 403 empty `{}` MUST NOT guess CLIENT_OR_POTOKEN_GATED!
    let yt_403_empty = WireHttpObservation {
        status_code: Some(403),
        content_type: Some("application/json".into()),
        body_snippet: "{}".into(),
        body_coverage: Some(BodyCoverage::Complete),
        ..Default::default()
    };
    assert_eq!(
        classify_youtube_innertube_http(&yt_403_empty).badge(),
        "HTTP_REFUSAL_UNATTRIBUTED"
    );

    // F11: QUIC VN with `df_enforced: None` MUST map to `QUIC_V1_OK_PMTU_UNVERIFIED`, NOT `QUIC_V1_OK_1200B`!
    let (dcid, scid) = ([1_u8; 8], [2_u8; 8]);
    let mut reply = vec![0x80, 0, 0, 0, 0, 8];
    reply.extend(scid);
    reply.push(8);
    reply.extend(dcid);
    reply.extend(1_u32.to_be_bytes());
    let v_df_none = classify_http3_quic_udp(&WireQuicUdpObservation {
        datagram_size_sent: 1200,
        df_enforced: None,
        sent_dcid: dcid.to_vec(),
        sent_scid: scid.to_vec(),
        response_bytes: reply.clone(),
        ..Default::default()
    });
    assert_eq!(v_df_none.badge(), "QUIC_V1_OK_PMTU_UNVERIFIED");

    let v_df_true = classify_http3_quic_udp(&WireQuicUdpObservation {
        datagram_size_sent: 1200,
        df_enforced: Some(true),
        sent_dcid: dcid.to_vec(),
        sent_scid: scid.to_vec(),
        response_bytes: reply,
        ..Default::default()
    });
    assert_eq!(v_df_true.badge(), "QUIC_V1_OK_1200B");
}

/// F01: Bundle synthesis + projection + repeated `prepare_for_replay()` / `recompute_findings()`
/// MUST preserve all 4 findings (`ATTR-EDGE-QUIC-UDP-BUFFER-LOW`, `ATTR-NET-TCP-CONGESTION`,
/// `ATTR-NET-REDDIT-ANON-BLOCKED`, `ATTR-NET-YOUTUBE-BOT-WALL`) and both download receipts idempotently.
#[test]
fn f01_bundle_replay_and_report_projection_preserve_service_findings_idempotently() {
    let inv = sample_inventory();
    let tel = sample_telemetry(Some(0.0), 0.1);
    let suite = sample_completed_benchmarks(&inv, &tel);

    let net_posture = NetPostureReport {
        schema_version: NetPostureReport::SCHEMA_VERSION.to_string(),
        node_id: "node-net".to_string(),
        captured_at_unix: 1_797_323_640,
        reddit_anon: Some(synthesize_reddit_dual_stack(
            Some(FamilyEndpointProbe::new(
                IpFamily::Ipv4,
                Some(45_000),
                Some(403),
                RedditAnonVerdict::BlockedNetworkSecurityOAuthRequired {
                    edge_hint: "snooserv 403".into(),
                },
            )),
            Some(FamilyEndpointProbe::new(
                IpFamily::Ipv6,
                None,
                None,
                RedditAnonVerdict::Unreachable {
                    reason: "no AAAA record".into(),
                },
            )),
        )),
        gemini_api: None,
        openai_api: None,
        chatgpt_codex: None,
        anthropic_api: None,
        youtube_innertube: Some(synthesize_youtube_dual_stack(
            Some(FamilyEndpointProbe::new(
                IpFamily::Ipv4,
                Some(62_000),
                Some(200),
                YoutubeInnertubeVerdict::BotCheckLoginRequired {
                    reason: "Sign in to confirm you're not a bot".into(),
                },
            )),
            Some(FamilyEndpointProbe::new(
                IpFamily::Ipv6,
                Some(59_000),
                Some(200),
                YoutubeInnertubeVerdict::BotCheckLoginRequired {
                    reason: "Sign in to confirm you're not a bot".into(),
                },
            )),
        )),
        http3_quic_targets: vec![],
        cn_return_routes: vec![],
        active_feature_flags: vec!["net.youtube_innertube".into()],
        gated_probes: vec![],
        outbound_net_bytes_est: 41_624,
    };

    let frames = vec![
        JournalFrameV1::new(
            "s1",
            1,
            1_797_323_624,
            "node-net",
            Some("b1".into()),
            JournalFramePayloadV1::InventorySnapshot(inv),
        ),
        JournalFrameV1::new(
            "s1",
            2,
            1_797_323_625,
            "node-net",
            Some("b1".into()),
            JournalFramePayloadV1::BenchmarkSweep {
                telemetry: tel.clone(),
                benchmarks: suite,
            },
        ),
        JournalFrameV1::new(
            "s1",
            3,
            1_797_323_640,
            "node-net",
            Some("b1".into()),
            JournalFramePayloadV1::NetPosture(net_posture),
        ),
        JournalFrameV1::new(
            "s1",
            4,
            1_797_323_672,
            "node-net",
            Some("b1".into()),
            JournalFramePayloadV1::PressureSample(tel),
        ),
    ];

    let bundle: BaricBundleV1 =
        synthesize_bundle_from_frames_with_tz("s1", 1_797_323_675, None, &frames, 0)
            .expect("synthesize bundle");
    assert_eq!(bundle.latest_report.findings.len(), 4);

    // Simulating `baric replay --evidence bundle.json --json`: taking `latest_report` and running
    // `prepare_for_replay()` + `recompute_findings()` twice MUST retain all 4 findings without duplication!
    let mut replayed_report = bundle.latest_report.clone();
    replayed_report.prepare_for_replay().expect("replay 1");
    replayed_report.recompute_findings();
    assert!(
        replayed_report
            .findings
            .iter()
            .any(|f| f.rule_id == "ATTR-NET-REDDIT-ANON-BLOCKED"),
        "Reddit service finding must survive report replay: {:?}",
        replayed_report.findings
    );
    assert!(
        replayed_report
            .findings
            .iter()
            .any(|f| f.rule_id == "ATTR-NET-YOUTUBE-BOT-WALL"),
        "YouTube service finding must survive report replay"
    );
    assert_eq!(replayed_report.findings.len(), 4);

    // Second replay must be strictly idempotent (still 4 findings, not 6!)
    replayed_report.prepare_for_replay().expect("replay 2");
    replayed_report.recompute_findings();
    assert_eq!(replayed_report.findings.len(), 4);
}

/// F13: `ATTR-EDGE-QUIC-UDP-BUFFER-LOW` must state configuration risk rather than claiming active throttling.
#[test]
fn f13_udp_buffer_finding_states_configuration_risk_without_claiming_active_throttling() {
    let inv = sample_inventory();
    let tel = sample_telemetry(Some(0.0), 0.0);
    let report = EvidenceReport::new("n1", 1_797_336_000, inv, tel, None);
    let f = evaluate_evidence(&report)
        .into_iter()
        .find(|f| f.rule_id == "ATTR-EDGE-QUIC-UDP-BUFFER-LOW")
        .expect("expected UDP buffer finding");
    assert_eq!(f.severity, FindingSeverity::Warning);
    assert!(
        !f.title.to_ascii_lowercase().contains("throttles"),
        "static sysctl ceiling must be framed as configuration risk, not proven active throttling: '{}'",
        f.title
    );
}

/// F15 (Single-Variable Range Contradiction Regression):
/// Keep `target_exact_bytes = 1024`, `requested_range_inclusive = (0, 1023)`, `complete_length = Some(2048)`,
/// and mutate ONLY `response_content_range` from `0..1023` to `1024..2047` -> MUST fail specifically with
/// `"response_content_range contradicts requested_range_inclusive"` (not length mismatch!).
#[test]
fn f15_single_variable_mismatched_range_bounds_hits_contradicts_requested_range_branch() {
    let inv = sample_inventory();
    let tel = sample_telemetry(Some(0.0), 0.0);
    let mut rep = EvidenceReport::new("n1", 1_797_336_000, inv, tel, None);

    rep.attach_net_quality_evaluation(NetQualityEvaluationSummary {
        receipt_id: Some("rcpt-range-1".into()),
        label: "range-1k".into(),
        method_id: "http.download_goodput.v1".into(),
        direction: "down".into(),
        verdict: NetQualityVerdictKind::VerifiedWindowGoodput,
        proof_grade: "integrity_verified".into(),
        observed_bytes: 1024,
        credited_bytes: 1024,
        elapsed_ms: Some(100),
        verified_goodput_mbps: Some(0.08192),
        length_checked_call_mbps: None,
        non_claim_or_rejection_reason: None,
        serving_pop: Some("SIN".into()),
        tcp_info: None,
        replay_posture: None,
    });

    let valid_rcpt = NetQualityRunReceiptV1 {
        receipt_id: Some("rcpt-range-1".into()),
        label: Some("range-1k".into()),
        url: "https://cdn.example.invalid/2kb.bin".into(),
        family: IpFamily::Ipv4,
        observed_peer: None,
        observed_http: Some(HttpProtocol::H2),
        streams: 1,
        independent_digest_supplied: true,
        requested_range_inclusive: Some((0, 1023)),
        response_content_range: Some(ContentRangeResp::new(0, 1023, Some(2048))),
        target_exact_bytes: Some(1024),
        configured_expected_total_bytes: None,
        configured_expected_sha256_hex: None,
        payload_identity: None,
        observed_sha256_hex: Some(
            "5f70bf18a086007016e948b04aed3b82103a36bea41755b6cddfaf10ace3c6ef".into(),
        ),
        serving_pop: Some("SIN".into()),
        server_timing: None,
        budget_receipt: {
            let mut l = BudgetLedger::new(4096, 4, 5_000);
            let r = l.try_reserve(1024).expect("reserve");
            l.settle(r, 1024).expect("settle");
            l.into_receipt()
        },
        idle_http_latency: None,
        loaded_http_coverage: None,
        loaded_http_latency: None,
        concurrent_probes_descriptive_latency: None,
    };

    // Positive control passes and classifies as Reverified
    let mut pos = rep.clone();
    pos.attach_net_quality_receipt(valid_rcpt.clone());
    let postures = pos
        .validate_and_classify_net_quality()
        .expect("positive range control must pass");
    assert_eq!(postures, vec![Some(NetQualityReplayPosture::Reverified)]);
    let _ = CapabilityGateStatus::Pass;

    // Single-variable mutation: ONLY change response_content_range bounds to 1024..2047
    let mut bad_rcpt = valid_rcpt;
    bad_rcpt.response_content_range = Some(ContentRangeResp::new(1024, 2047, Some(2048)));
    rep.attach_net_quality_receipt(bad_rcpt);
    let err = rep
        .validate_and_classify_net_quality()
        .expect_err("shifted Content-Range bounds must fail closed");
    assert!(
        err.contains("response_content_range contradicts requested_range_inclusive"),
        "expected exact range-bounds contradiction branch, got: {err}"
    );
}

/// F13 & F17: Skipped sweep MUST render `Dev/HMR=UNMEASURED` (never `READY`), missing catalog
/// MUST NOT default `Edge/H3` to `READY`, ancestor cgroup limits tighten effective capacity,
/// and `oom_kill` `1 -> 1` (`window_delta = 0`) emits `Notice` while `1 -> 2` (`window_delta = 1`) emits `Critical`.
#[test]
fn f13_f17_four_pillar_readiness_ancestor_cgroups_and_oom_window_delta() {
    let inv = sample_inventory();
    let mut tel = sample_telemetry(Some(0.0), 0.0);

    // 1. Skipped sweep (Idle Guard tripped, 0 active benchmarks): Dev/HMR & Tx-DB MUST be UNMEASURED!
    let skipped_suite = BenchmarkSuiteResult {
        receipt: ResourceBudgetReceipt {
            circuit_breaker_tripped: Some("CPU PSI 3.44% > 2.00%".into()),
            ..Default::default()
        },
        ..Default::default()
    };
    let skipped_rep = EvidenceReport::new(
        "n-skip",
        1_797_336_000,
        inv.clone(),
        tel.clone(),
        Some(skipped_suite),
    );
    let cat = baric_core::SelfHostedCatalog::embedded().expect("embedded catalog");
    let pillars = baric_core::evaluate_four_pillar_readiness(&skipped_rep, Some(&cat));
    assert_eq!(pillars.dev_hmr.headline_badge(), "UNMEASURED");
    assert_eq!(pillars.tx_db.headline_badge(), "UNMEASURED");
    // Observed static 208 KiB UDP buffer ceiling risk still surfaces on Edge/H3 (`DEGRADED`)
    assert_eq!(pillars.edge_h3.headline_badge(), "DEGRADED");

    // 2. Missing catalog (`None`) on a clean UDP-buffer completed report MUST NOT default Edge/H3 or Tx-DB to READY!
    let mut clean_inv = inv.clone();
    if let Some(et) = clean_inv.edge_transport.as_mut() {
        et.udp_rmem_max_bytes = TriState::observed(7_500_000);
        et.udp_wmem_max_bytes = TriState::observed(7_500_000);
        et.effective_udp_rcvbuf_bytes = TriState::observed(7_500_000);
    }
    let full_suite = sample_completed_benchmarks(&clean_inv, &tel);
    let completed_rep = EvidenceReport::new(
        "n-ok",
        1_797_336_000,
        clean_inv.clone(),
        tel.clone(),
        Some(full_suite),
    );
    let pillars_no_cat = baric_core::evaluate_four_pillar_readiness(&completed_rep, None);
    assert_eq!(pillars_no_cat.edge_h3.headline_badge(), "UNMEASURED");
    assert_eq!(pillars_no_cat.tx_db.headline_badge(), "UNMEASURED");

    // 3. OOM window delta: `1 -> 1` (`Some(0)`) = historical `Notice`; `1 -> 2` (`Some(1)`) = active `Critical`!
    tel.cgroup.memory_oom_kill_local = TriState::observed(1);
    tel.cgroup.memory_oom_kill_window_delta = Some(0);
    let rep_hist_oom = EvidenceReport::new(
        "n-oom0",
        1_797_336_000,
        clean_inv.clone(),
        tel.clone(),
        None,
    );
    let f_hist = rep_hist_oom
        .findings
        .iter()
        .find(|f| f.rule_id == "ATTR-MEM-LOCAL-LIMIT")
        .expect("historical oom finding");
    assert_eq!(f_hist.severity, FindingSeverity::Notice);

    tel.cgroup.memory_oom_kill_local = TriState::observed(2);
    tel.cgroup.memory_oom_kill_window_delta = Some(1);
    let rep_active_oom = EvidenceReport::new(
        "n-oom1",
        1_797_336_000,
        clean_inv.clone(),
        tel.clone(),
        None,
    );
    let f_active = rep_active_oom
        .findings
        .iter()
        .find(|f| f.rule_id == "ATTR-MEM-LOCAL-LIMIT")
        .expect("active oom finding");
    assert_eq!(f_active.severity, FindingSeverity::Critical);

    // 4. Ancestor cgroup limit (leaf unlimited `None`, parent capped at 512 MiB) tightens effective capacity!
    let mut anc_tel = sample_telemetry(Some(0.0), 0.0);
    anc_tel.cgroup.memory_max_bytes = TriState::observed(None);
    anc_tel.cgroup.effective_ancestor_memory_max_bytes = Some(512 * 1024 * 1024);
    let rep_anc = EvidenceReport::new("n-anc", 1_797_336_000, clean_inv, anc_tel, None);
    let pg = cat.find_app("immich-full-ml").expect("immich-full-ml");
    let rule = cat.archetypes.get(&pg.archetype);
    let verdict = baric_core::evaluate_app_fit(&rep_anc, pg, rule);
    assert_eq!(verdict.status, baric_core::FitStatus::Incompatible);
}

#[test]
fn f01_f03_f06_projection_rejects_arbitrary_findings_handles_compaction_clock_and_ruw_unverified_overlap()
 {
    let inv = sample_inventory();
    let tel = sample_telemetry(Some(0.0), 0.0);

    // F01: Arbitrary user-supplied finding in `report.findings` is NOT retained by `recompute_findings()`!
    let mut forged_rep =
        EvidenceReport::new("n-forge", 1_797_336_000, inv.clone(), tel.clone(), None);
    forged_rep.findings.push(baric_core::Finding {
        rule_id: "ATTR-FORGED-USER-CLAIM".into(),
        severity: FindingSeverity::Critical,
        scope: "forged".into(),
        title: "Forged finding not backed by raw evidence".into(),
        observed_evidence: vec!["fake=1".into()],
        missing_evidence: vec![],
        reversible_next_step: "none".into(),
    });
    forged_rep.recompute_findings();
    assert!(
        !forged_rep
            .findings
            .iter()
            .any(|f| f.rule_id == "ATTR-FORGED-USER-CLAIM"),
        "recompute_findings must never blindly keep arbitrary unbacked findings"
    );

    // F03: Clock regression (`seq` increases while `captured_at_unix` moves backward), journal compaction (`seq` starts at 50),
    // constant all-day high load (`[25, 25, 25, 25]` over 8h), and skipped sweeps excluded from `sweep_samples`.
    let base_ts = 1_797_336_000_u64;
    let skipped_sweep = BenchmarkSuiteResult {
        receipt: ResourceBudgetReceipt {
            circuit_breaker_tripped: Some("CPU PSI 4.0% > 2.0%".into()),
            ..Default::default()
        },
        ..Default::default()
    };
    let compacted_frames = vec![
        JournalFrameV1::new(
            "comp",
            50,
            base_ts,
            "n-comp",
            Some("b1".into()),
            JournalFramePayloadV1::InventorySnapshot(inv.clone()),
        ),
        JournalFrameV1::new(
            "comp",
            51,
            base_ts,
            "n-comp",
            Some("b1".into()),
            JournalFramePayloadV1::BenchmarkSweep {
                telemetry: sample_telemetry(Some(0.5), 0.0),
                benchmarks: skipped_sweep,
            },
        ),
        JournalFrameV1::new(
            "comp",
            52,
            base_ts + 7_200,
            "n-comp",
            Some("b1".into()),
            JournalFramePayloadV1::PressureSample(sample_telemetry(Some(28.0), 0.0)),
        ),
        // Clock regression on seq 53 (`base_ts + 3_600 < base_ts + 7_200`)
        JournalFrameV1::new(
            "comp",
            53,
            base_ts + 3_600,
            "n-comp",
            Some("b1".into()),
            JournalFramePayloadV1::PressureSample(sample_telemetry(Some(0.5), 0.0)),
        ),
    ];
    let b_comp =
        synthesize_bundle_from_frames_with_tz("comp", base_ts + 8_000, None, &compacted_frames, 0)
            .expect("compacted journal synthesizes");
    assert!(b_comp.watch_summary.journal_compacted);
    assert!(b_comp.watch_summary.clock_regression_observed);
    assert_eq!(b_comp.watch_summary.sweep_samples, 0);
    assert_eq!(b_comp.watch_summary.skipped_sweep_samples, 1);
    assert!(
        !b_comp
            .longitudinal_findings
            .iter()
            .any(|f| f.rule_id == "ATTR-WATCH-EVENING-DEGRADATION"),
        "compacted + clock-regressed journal must not claim multi-window evening degradation"
    );

    // Constant all-day high steal `[25, 25, 25, 25]` across 9 hours has 0 peak-over-baseline delta -> NO evening degradation!
    let steady_high_frames = vec![
        JournalFrameV1::new(
            "steady-high",
            1,
            base_ts,
            "n-high",
            Some("b1".into()),
            JournalFramePayloadV1::InventorySnapshot(inv.clone()),
        ),
        JournalFrameV1::new(
            "steady-high",
            2,
            base_ts,
            "n-high",
            Some("b1".into()),
            JournalFramePayloadV1::PressureSample(sample_telemetry(Some(25.0), 0.0)),
        ),
        JournalFrameV1::new(
            "steady-high",
            3,
            base_ts + 10_800,
            "n-high",
            Some("b1".into()),
            JournalFramePayloadV1::PressureSample(sample_telemetry(Some(25.0), 0.0)),
        ),
        JournalFrameV1::new(
            "steady-high",
            4,
            base_ts + 21_600,
            "n-high",
            Some("b1".into()),
            JournalFramePayloadV1::PressureSample(sample_telemetry(Some(25.0), 0.0)),
        ),
        JournalFrameV1::new(
            "steady-high",
            5,
            base_ts + 32_400,
            "n-high",
            Some("b1".into()),
            JournalFramePayloadV1::PressureSample(sample_telemetry(Some(25.0), 0.0)),
        ),
    ];
    let b_high = synthesize_bundle_from_frames_with_tz(
        "steady-high",
        base_ts + 33_000,
        None,
        &steady_high_frames,
        0,
    )
    .expect("steady high");
    assert!(
        !b_high
            .longitudinal_findings
            .iter()
            .any(|f| f.rule_id == "ATTR-WATCH-EVENING-DEGRADATION")
    );

    // F06: Unverified RuW overlap (`overlap_verified: false`) suppresses rankable Track D score,
    // prevents `ATTR-STORAGE-WRITE-INTERFERENCE`, and omits `baric.bench.tx_storage.read_interference_ratio` from OTLP!
    let mut unverified_ruw_suite = sample_completed_benchmarks(&inv, &tel);
    {
        let tx = unverified_ruw_suite.tx_storage.as_mut().expect("tx");
        tx.read_under_write_4k_qd1 = Some(LatencyPercentiles::from_samples_us(vec![35_000; 12]));
        tx.read_p99_interference_ratio = Some(14.0);
        tx.raw_read_p99_interference_ratio = Some(14.0);
        tx.ruw_audit = Some(baric_core::RuwOverlapAuditV1 {
            eligible_overlapping_reads: 0,
            excluded_non_overlapping_reads: 12,
            completed_sync_writes_in_window: 0,
            inflight_sync_writes_at_close: 0,
            failed_sync_writes: 0,
            synced_bytes_in_window: 0,
            idle_read_p99_us: 2_514,
            loaded_read_p99_us: None,
            writer_exit_reason: "writer_exited_before_read_window".into(),
            overlap_verified: false,
            exclusion_reasons: vec!["no_in_window_sync_overlap".into()],
        });
    }
    unverified_ruw_suite.baricbench = Some(evaluate_baricbench_26(
        &inv,
        &tel,
        Some(&unverified_ruw_suite),
    ));
    assert_eq!(
        unverified_ruw_suite
            .baricbench
            .as_ref()
            .and_then(|bb| bb.track_d_storage_index),
        None
    );
    let rep_ruw = EvidenceReport::new("n-ruw", base_ts, inv, tel, Some(unverified_ruw_suite));
    assert!(
        !rep_ruw
            .findings
            .iter()
            .any(|f| f.rule_id == "ATTR-STORAGE-WRITE-INTERFERENCE")
    );
    let otlp_json = serde_json::to_string(&baric_core::build_otlp_metrics_payload(&rep_ruw))
        .expect("serialize otlp");
    assert!(!otlp_json.contains("baric.bench.tx_storage.read_interference_ratio"));
}

#[test]
fn f03_deployment_quality_keeps_insufficiently_covered_evenings_provisional_never_baseline_consistent()
 {
    use baric_core::{DeploymentAssessmentCoverageV1, DeploymentQualityPostureV1};

    let inv = sample_inventory();
    let day1_00_utc = 1_765_324_800_u64;

    let no_baseline_frames = vec![
        JournalFrameV1::new(
            "no-base",
            1,
            day1_00_utc + 20 * 3600 + 1800,
            "n-nobase",
            Some("b1".into()),
            JournalFramePayloadV1::InventorySnapshot(inv.clone()),
        ),
        JournalFrameV1::new(
            "no-base",
            2,
            day1_00_utc + 20 * 3600 + 1800,
            "n-nobase",
            Some("b1".into()),
            JournalFramePayloadV1::PressureSample(sample_telemetry(Some(26.0), 0.0)),
        ),
        JournalFrameV1::new(
            "no-base",
            3,
            day1_00_utc + 22 * 3600,
            "n-nobase",
            Some("b1".into()),
            JournalFramePayloadV1::PressureSample(sample_telemetry(Some(27.0), 0.0)),
        ),
        JournalFrameV1::new(
            "no-base",
            4,
            day1_00_utc + 44 * 3600 + 1800,
            "n-nobase",
            Some("b1".into()),
            JournalFramePayloadV1::PressureSample(sample_telemetry(Some(25.5), 0.0)),
        ),
        JournalFrameV1::new(
            "no-base",
            5,
            day1_00_utc + 46 * 3600,
            "n-nobase",
            Some("b1".into()),
            JournalFramePayloadV1::PressureSample(sample_telemetry(Some(28.0), 0.0)),
        ),
    ];
    let b_no_base = synthesize_bundle_from_frames_with_tz(
        "no-base",
        day1_00_utc + 47 * 3600,
        None,
        &no_baseline_frames,
        0,
    )
    .expect("no-baseline bundle");
    let dqa_no_base = b_no_base
        .deployment_quality
        .expect("deployment_quality present");
    assert_eq!(dqa_no_base.consecutive_contended_evenings, 0);
    assert_eq!(
        dqa_no_base.posture,
        DeploymentQualityPostureV1::InsufficientCoverage
    );
    assert!(
        dqa_no_base.provisional,
        "two evenings lacking off-peak baseline must remain provisional/inconclusive"
    );
    assert_eq!(
        dqa_no_base.coverage,
        DeploymentAssessmentCoverageV1::InsufficientPrimeTimeWindows
    );
    assert!(
        !dqa_no_base
            .rationale
            .iter()
            .any(|r| r.contains("Consistent with off-peak baseline")),
        "unverified baseline-less evenings must never claim baseline consistency: {:?}",
        dqa_no_base.rationale
    );

    let undersampled_n2_frames = vec![
        JournalFrameV1::new(
            "under-n2",
            1,
            day1_00_utc + 12 * 3600,
            "n-under",
            Some("b1".into()),
            JournalFramePayloadV1::InventorySnapshot(inv),
        ),
        JournalFrameV1::new(
            "under-n2",
            2,
            day1_00_utc + 12 * 3600,
            "n-under",
            Some("b1".into()),
            JournalFramePayloadV1::PressureSample(sample_telemetry(Some(0.6), 0.0)),
        ),
        JournalFrameV1::new(
            "under-n2",
            3,
            day1_00_utc + 21 * 3600,
            "n-under",
            Some("b1".into()),
            JournalFramePayloadV1::PressureSample(sample_telemetry(Some(1.1), 0.0)),
        ),
        JournalFrameV1::new(
            "under-n2",
            4,
            day1_00_utc + 22 * 3600,
            "n-under",
            Some("b1".into()),
            JournalFramePayloadV1::PressureSample(sample_telemetry(Some(1.0), 0.0)),
        ),
        JournalFrameV1::new(
            "under-n2",
            5,
            day1_00_utc + 45 * 3600,
            "n-under",
            Some("b1".into()),
            JournalFramePayloadV1::PressureSample(sample_telemetry(Some(26.0), 0.0)),
        ),
    ];
    let b_under = synthesize_bundle_from_frames_with_tz(
        "under-n2",
        day1_00_utc + 48 * 3600,
        None,
        &undersampled_n2_frames,
        0,
    )
    .expect("undersampled night 2 bundle");
    let dqa_under = b_under
        .deployment_quality
        .expect("deployment_quality present");
    assert!(
        dqa_under.provisional,
        "undersampled second evening must remain provisional"
    );
    assert_eq!(
        dqa_under.posture,
        DeploymentQualityPostureV1::InsufficientCoverage
    );
    assert_eq!(
        dqa_under.coverage,
        DeploymentAssessmentCoverageV1::SinglePrimeTimeWindow
    );
}
