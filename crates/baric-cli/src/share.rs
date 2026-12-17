use baric_core::{
    AiApiEgressVerdict, BaricBundleV1, DirectIoMode, DualStackEndpointReport, EvidenceReport,
    FindingSeverity, FitStatus, HostInventory, NetPostureReport, SelfHostedCatalog, TriState,
    VirtKind, evaluate_full_catalog,
};
use baric_probe::CloudShareReceipt;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShareFormat {
    Terminal,
    Markdown,
    NodeSeek,
    LowEndTalk,
    Json,
}

impl ShareFormat {
    pub fn parse(s: &str) -> Result<Self, String> {
        match s.to_ascii_lowercase().as_str() {
            "terminal" | "term" | "text" => Ok(Self::Terminal),
            "markdown" | "md" | "reddit" => Ok(Self::Markdown),
            "nodeseek" | "ns" => Ok(Self::NodeSeek),
            "let" | "les" | "lowendtalk" | "bbcode" => Ok(Self::LowEndTalk),
            "json" => Ok(Self::Json),
            other => Err(format!(
                "unsupported --share format '{other}' (expected: terminal|markdown|nodeseek|let|json)"
            )),
        }
    }
}

fn scrub_user_paths(input: &str) -> String {
    let mut current = input.to_string();
    // Match `/<root>/<username>` by root name without embedding adjacent `"/home/"` + `"/Users/"`
    // string literals in `.rodata` (which static binary `strings` scanners otherwise concatenate).
    for root_dir in ["home", "Users"] {
        let mut out = String::with_capacity(current.len());
        let mut rest = current.as_str();
        while let Some(slash_pos) = rest.find('/') {
            let after_first_slash = &rest[slash_pos + 1..];
            if let Some(after_root) = after_first_slash.strip_prefix(root_dir)
                && let Some(after_second_slash) = after_root.strip_prefix('/')
            {
                let prefix_end = slash_pos + 1 + root_dir.len() + 1;
                out.push_str(&rest[..prefix_end]);
                let end = after_second_slash
                    .find(|c: char| {
                        c == '/'
                            || c.is_whitespace()
                            || matches!(c, '\'' | '"' | '`' | ')' | ']' | '}' | ';' | ',' | '|')
                    })
                    .unwrap_or(after_second_slash.len());
                let username = &after_second_slash[..end];
                if username.is_empty() || username == "[REDACTED-USER]" {
                    out.push_str(username);
                } else {
                    out.push_str("[REDACTED-USER]");
                }
                rest = &after_second_slash[end..];
            } else {
                out.push_str(&rest[..slash_pos + 1]);
                rest = after_first_slash;
            }
        }
        out.push_str(rest);
        current = out;
    }
    current
}

fn is_ipv4_literal(token: &str) -> bool {
    let parts: Vec<&str> = token.split('.').collect();
    parts.len() == 4
        && parts
            .iter()
            .all(|p| !p.is_empty() && p.parse::<u8>().is_ok())
}

fn scrub_ipv4_literals(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i].is_ascii_digit() {
            let start = i;
            while i < bytes.len() && (bytes[i].is_ascii_digit() || bytes[i] == b'.') {
                i += 1;
            }
            let raw_span = &input[start..i];
            let trimmed = raw_span.trim_end_matches('.');
            let trailing_dots = &raw_span[trimmed.len()..];
            if is_ipv4_literal(trimmed) {
                out.push_str("[REDACTED-IP]");
                out.push_str(trailing_dots);
            } else {
                out.push_str(raw_span);
            }
        } else {
            let ch = input[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    out
}

fn is_ipv6_literal(token: &str) -> bool {
    let colon_count = token.bytes().filter(|&b| b == b':').count();
    if colon_count < 2 {
        return false;
    }
    let has_hex = token.bytes().any(|b| b.is_ascii_hexdigit());
    if !has_hex {
        return false;
    }
    token
        .split(':')
        .all(|seg| seg.is_empty() || (seg.len() <= 4 && seg.bytes().all(|b| b.is_ascii_hexdigit())))
}

fn scrub_ipv6_literals(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i].is_ascii_hexdigit() || bytes[i] == b':' {
            let start = i;
            while i < bytes.len() && (bytes[i].is_ascii_hexdigit() || bytes[i] == b':') {
                i += 1;
            }
            let span = &input[start..i];
            if is_ipv6_literal(span) {
                out.push_str("[REDACTED-IPV6]");
            } else {
                out.push_str(span);
            }
        } else {
            let ch = input[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    out
}

/// Unified public-output redaction sink preserving multiline formatting while scrubbing
/// user home directories (`/home/<user>`, `/data/home/<user>`, `/Users/<user>`), email addresses, IPv4, and IPv6 literals.
pub fn redact_public_text(raw: &str) -> String {
    let _ = (scrub_user_paths, scrub_ipv4_literals, scrub_ipv6_literals);
    baric_core::redact_yabs_public_text(raw)
}

/// Scrubs single-line node labels while providing a non-empty fallback.
pub fn redact_public_label(raw: &str) -> String {
    let cleaned = redact_public_text(raw.trim());
    if cleaned.is_empty() {
        "anonymous-node".to_string()
    } else {
        cleaned
    }
}

/// Formats microsecond storage latencies with sub-millisecond (`us`) precision below `50us` (`0.05ms`)
/// so ultra-fast NVMe / RAM-backed / page-cache storage never rounds down to `0.00ms`.
pub fn fmt_storage_latency_us(us: u64) -> String {
    if us < 50 {
        format!("{us}us")
    } else {
        format!("{:.2}ms", us as f64 / 1000.0)
    }
}

/// Formats floating-point millisecond latencies with microsecond (`us`) precision below `0.05ms` (`50us`).
pub fn fmt_storage_latency_ms(ms: f32) -> String {
    if !ms.is_finite() || ms < 0.0 {
        return format!("{ms:.2}ms");
    }
    let us = (ms as f64 * 1000.0).round() as u64;
    if us < 50 {
        format!("{us}us")
    } else {
        format!("{ms:.2}ms")
    }
}

fn fmt_tristate_pct(t: &TriState<f32>) -> String {
    match t {
        TriState::Observed { value } => format!("{value:.1}%"),
        TriState::Unknown { .. } => "unknown".to_string(),
        TriState::Unsupported { .. } => "unsupported".to_string(),
    }
}

fn fmt_tristate_kib_as_mib(t: &TriState<u64>, suffix: &str) -> String {
    match t {
        TriState::Observed { value } => format!("{} MiB {suffix}", value / 1024),
        TriState::Unknown { .. } => format!("unknown {suffix}"),
        TriState::Unsupported { .. } => format!("unsupported {suffix}"),
    }
}

fn summarize_sandbox_and_dev_posture(inv: &HostInventory) -> Option<String> {
    if inv.runtime_sandbox.is_none() && inv.dev_limits.is_none() && inv.edge_transport.is_none() {
        return None;
    }
    let mut parts = Vec::new();
    if let Some(sb) = &inv.runtime_sandbox {
        let ll = match sb.landlock_abi_version.as_observed() {
            Some(Some(abi)) => format!("v{abi}"),
            Some(None) => "unsupported".to_string(),
            None => "unknown".to_string(),
        };
        parts.push(format!("Landlock={ll}"));

        let uns = match sb.unprivileged_userns.as_observed() {
            Some(u) => u.short_label(),
            None => "unknown".to_string(),
        };
        parts.push(format!("userns={uns}"));

        let ptmx = match sb.ptmx_accessible.as_observed() {
            Some(true) => "ok",
            Some(false) => "denied",
            None => "unknown",
        };
        parts.push(format!("ptmx={ptmx}"));

        let pids = match sb.cgroup_pids_max.as_observed() {
            Some(Some(max_p)) => max_p.to_string(),
            Some(None) => "max".to_string(),
            None => "unknown".to_string(),
        };
        parts.push(format!("pids.max={pids}"));
    }
    if let Some(dl) = &inv.dev_limits
        && let Some(&watches) = dl.inotify_max_user_watches.as_observed()
    {
        parts.push(format!("inotify_watches={watches}"));
    }
    if let Some(et) = &inv.edge_transport {
        if let Some(&rcv_b) = et.resolved_udp_rcvbuf_ceiling_bytes().as_observed() {
            parts.push(format!("udp_rcvbuf_max={}KiB", rcv_b / 1024));
        }
        if let Some(&sc) = et.somaxconn.as_observed() {
            parts.push(format!("somaxconn={sc}"));
        }
    }
    if parts.is_empty() {
        None
    } else {
        Some(parts.join(" | "))
    }
}

fn format_vcpu_spec(report: &EvidenceReport) -> String {
    let host_cores = report.inventory.cpu.logical_cores;
    let cg_quota = report.telemetry.cgroup.resolved_effective_cpu_quota_cores();
    match (host_cores, cg_quota) {
        (hc, Some(q)) if hc > 0 && q > 0.0 && (q + 1e-4) < (hc as f32) => {
            format!("{hc} vCPU (cgroup cap: {q:.2}c)")
        }
        (hc, _) if hc > 0 => format!("{hc} vCPU"),
        (0, Some(q)) if q > 0.0 => format!("cgroup cap: {q:.2}c"),
        _ => "unknown vCPU".to_string(),
    }
}

fn format_ram_spec(report: &EvidenceReport) -> String {
    let base = fmt_tristate_kib_as_mib(&report.inventory.memory.mem_total_kib, "RAM");
    let host_bytes = report
        .inventory
        .memory
        .mem_total_kib
        .as_observed()
        .copied()
        .map(|k| k.saturating_mul(1024));
    let cg_bytes = report
        .telemetry
        .cgroup
        .resolved_effective_memory_max_bytes();
    match (host_bytes, cg_bytes) {
        (Some(hb), Some(cb)) if cb > 0 && cb < hb => {
            format!("{base} (cgroup cap: {} MiB)", cb / (1024 * 1024))
        }
        (None, Some(cb)) if cb > 0 => format!("cgroup cap: {} MiB RAM", cb / (1024 * 1024)),
        _ => base,
    }
}

fn summarize_can_it_run_four_pillars(report: &EvidenceReport) -> String {
    let cat = SelfHostedCatalog::embedded().ok();
    baric_core::evaluate_four_pillar_readiness(report, cat.as_ref()).summary_line()
}

fn summarize_bb26_physical_scale(report: &EvidenceReport) -> String {
    let idx = report
        .benchmarks
        .as_ref()
        .and_then(|b| b.baricbench.as_ref())
        .and_then(|bb| bb.compute_1c_index);
    match idx {
        Some(score) => format!(
            "BB-26 1C={score}  [scale: ~350 Pi5/1C1G · 1000 1C-Zen4+NVMe · ~1650 Ryzen9950X]"
        ),
        None => {
            "BB-26 1C=unmeasured  [scale: ~350 Pi5/1C1G · 1000 1C-Zen4+NVMe · ~1650 Ryzen9950X]"
                .to_string()
        }
    }
}

fn summarize_selfhosted_fits(report: &EvidenceReport) -> Option<String> {
    let cat = SelfHostedCatalog::embedded().ok()?;
    let verdicts = evaluate_full_catalog(report, &cat);
    let ready = verdicts
        .iter()
        .filter(|v| v.status == FitStatus::Ready)
        .count();
    let cond = verdicts
        .iter()
        .filter(|v| v.status == FitStatus::Conditional)
        .count();
    let spotlights = [
        "vaultwarden",
        "jellyfin-direct-audio",
        "jellyfin-1080p-transcode",
        "immich-lite-external-ml",
        "immich-full-ml",
        "coding-agent-devbox",
    ];
    let tags: Vec<String> = spotlights
        .iter()
        .filter_map(|slug| {
            let v = verdicts.iter().find(|x| x.slug == *slug)?;
            Some(format!("{}={}", slug, v.status.as_badge()))
        })
        .collect();
    Some(format!(
        "{}/{} READY (+{} CONDITIONAL) · {}",
        ready,
        verdicts.len(),
        cond,
        tags.join(", ")
    ))
}

pub fn render_report(report: &EvidenceReport, format: ShareFormat) -> String {
    // Raw JSON mode intentionally retains unredacted local evidence (`oss/AGENTS.md`).
    if format == ShareFormat::Json {
        return serde_json::to_string_pretty(report).unwrap_or_default();
    }

    let safe_node = redact_public_label(&report.node_id);
    let inv = &report.inventory;
    let tel = &report.telemetry;

    let mut isa = Vec::new();
    if inv.cpu.is_x86_64() {
        if inv.cpu.x86_64_v3_support() == Some(true) {
            isa.push("x86-64-v3");
        } else if inv.cpu.x86_64_v2_support() == Some(true) {
            isa.push("x86-64-v2");
        } else if inv.cpu.x86_64_v2_support() == Some(false) {
            isa.push("x86-64-v1");
        }
    }
    if inv.cpu.isa_flags.aes_ni {
        isa.push("AES-NI");
    }
    if inv.cpu.isa_flags.avx2 {
        isa.push("AVX2");
    }
    if inv.cpu.isa_flags.avx512 {
        isa.push("AVX-512");
    }
    if inv.cpu.isa_flags.neon {
        isa.push("NEON");
    }
    if inv.cpu.isa_flags.nested_virt_vmx_svm {
        isa.push("Nested-Virt");
    }
    let isa_str = if isa.is_empty() {
        "basic".to_string()
    } else {
        isa.join(", ")
    };

    let vcpu_str = format_vcpu_spec(report);
    let ram_str = format_ram_spec(report);
    let swap_str = fmt_tristate_kib_as_mib(&inv.memory.swap_total_kib, "Swap");
    let tcp_cc = inv
        .network
        .tcp_congestion_control
        .as_observed()
        .cloned()
        .unwrap_or_else(|| "unknown".to_string());
    let stack_str = match (inv.network.ipv4_present, inv.network.ipv6_global_present) {
        (true, true) => "IPv4 + IPv6",
        (true, false) => "IPv4-only",
        (false, true) => "IPv6-only",
        (false, false) => "offline/isolated",
    };

    let psi_cpu = tel
        .psi
        .cpu_some
        .as_observed()
        .map(|m| format!("{:.2}% (avg10={:.2}%)", m.effective_pct(), m.avg10))
        .unwrap_or_else(|| "unsupported/masked".to_string());
    let psi_io = tel
        .psi
        .io_full
        .as_observed()
        .map(|m| format!("{:.2}% (avg10={:.2}%)", m.effective_pct(), m.avg10))
        .unwrap_or_else(|| "unsupported/masked".to_string());

    let is_virtualized_guest = inv.virt.virt_kind != VirtKind::DedicatedBareMetal;
    let fmt_mount_tag = |m: &baric_core::StorageMountInfo| -> String {
        let is_virt_dev = m.device.starts_with("/dev/vd") || m.device.starts_with("/dev/xvd");
        let media_tag = match m.rotational.as_observed() {
            Some(false) if is_virtualized_guest || is_virt_dev => "non-rotational queue",
            Some(false) => "SSD/NVMe",
            Some(true) if is_virt_dev => "VirtIO-Block",
            Some(true) => "Rotational-HDD",
            None => "Virt-Block",
        };
        let gib = m.avail_bytes as f64 / (1024.0 * 1024.0 * 1024.0);
        if m.total_bytes > 0 {
            format!("{} ({media_tag}, {gib:.1} GiB free)", m.fs_type)
        } else {
            format!("{} ({media_tag})", m.fs_type)
        }
    };
    let root_mount = inv.mounts.iter().find(|m| m.mount_point == "/");
    let largest_block_mount = inv
        .mounts
        .iter()
        .filter(|m| m.mount_point != "/" && m.device.starts_with("/dev/"))
        .max_by_key(|m| m.total_bytes);
    let primary_fs = match (root_mount, largest_block_mount) {
        (Some(rm), Some(bm)) if rm.fs_type == "overlay" && bm.total_bytes > rm.total_bytes => {
            format!("root={} + data={}", fmt_mount_tag(rm), fmt_mount_tag(bm))
        }
        (Some(rm), _) => fmt_mount_tag(rm),
        (None, Some(bm)) => fmt_mount_tag(bm),
        (None, None) => inv
            .mounts
            .first()
            .map(fmt_mount_tag)
            .or_else(|| {
                report
                    .yabs_compat
                    .as_ref()
                    .and_then(|y| y.disk_total_bytes)
                    .map(|tot| {
                        format!(
                            "YABS total {:.1} GiB (free avail_bytes unmeasured)",
                            tot as f64 / (1024.0 * 1024.0 * 1024.0)
                        )
                    })
            })
            .unwrap_or_else(|| "unknown".to_string()),
    };

    let sandbox_dev_line = summarize_sandbox_and_dev_posture(inv);

    let mut bench_lines = Vec::new();
    if let Some(suite) = &report.benchmarks {
        if let Some(bb26) = &suite.baricbench {
            let fmt_idx = |v: Option<u32>| -> String {
                v.map(|n| n.to_string())
                    .unwrap_or_else(|| "unmeasured".to_string())
            };
            let gates_str: Vec<String> = bb26
                .capability_gates
                .iter()
                .map(|g| format!("{}={}", g.track, g.status.as_badge()))
                .collect();
            bench_lines.push(format!(
                "{} (ref={}): 1C={} | Dev/HMR={} | Edge/H3={} | Storage={} | Gates: {}",
                bb26.edition,
                bb26.reference_anchor,
                fmt_idx(bb26.compute_1c_index),
                fmt_idx(bb26.track_b_dev_hmr_index),
                fmt_idx(bb26.track_c_edge_http3_index),
                fmt_idx(bb26.track_d_storage_index),
                gates_str.join(", ")
            ));
        }

        if let Some(reason) = &suite.receipt.circuit_breaker_tripped {
            let force_hint = if reason.contains("--force") {
                ""
            } else {
                " (pass --force to override on active hosts)"
            };
            bench_lines.push(format!(
                "Active Benchmarks Skipped (Idle Guard): {reason}{force_hint}"
            ));
        } else {
            if let Some(wdl) = &suite.wdl_compute {
                bench_lines.push(format!(
                    "WDL Datacenter Tax: memcpy={:.0} MiB/s | keyed_hash={:.0} MiB/s | lz_compress={:.0} MiB/s | chacha20={:.0} MiB/s",
                    wdl.memcpy_mib_s,
                    wdl.keyed_hash_mib_s,
                    wdl.lz_compress_mib_s,
                    wdl.chacha20_mib_s,
                ));
            }
            if let Some(tx) = &suite.tx_storage {
                let io_tag = match &tx.read_io_mode {
                    DirectIoMode::ODirect => "O_DIRECT",
                    DirectIoMode::PageCacheFallback { .. } => "page-cache-fallback",
                };
                let ruw_suffix = match (&tx.read_under_write_4k_qd1, tx.read_p99_interference_ratio)
                {
                    (Some(ruw), Some(ratio)) => {
                        format!(
                            " | RuW p99={} ({ratio:.1}x)",
                            fmt_storage_latency_us(ruw.p99_us)
                        )
                    }
                    _ => String::new(),
                };
                let qos_suffix = match &tx.qos_ceiling {
                    Some(qos) => {
                        let q_io = match &qos.io_mode {
                            DirectIoMode::ODirect => "O_DIRECT",
                            DirectIoMode::PageCacheFallback { .. } => "page-cache-fallback",
                        };
                        format!(
                            " | QD{}({q_io})={:.0} IOPS, Seq1M={:.0} MiB/s",
                            qos.queue_depth, qos.rand_read_4k_high_qd_iops, qos.seq_read_1m_mib_s
                        )
                    }
                    None => String::new(),
                };
                bench_lines.push(format!(
                    "4K fdatasync: p50={}, p99={} ({:.0} sync/s) | 4K QD1 Read ({io_tag}): p50={}, p99={}{ruw_suffix}{qos_suffix}",
                    fmt_storage_latency_us(tx.fdatasync_4k.p50_us),
                    fmt_storage_latency_us(tx.fdatasync_4k.p99_us),
                    tx.sync_writes_per_sec,
                    fmt_storage_latency_us(tx.rand_read_4k_qd1.p50_us),
                    fmt_storage_latency_us(tx.rand_read_4k_qd1.p99_us),
                ));
            }
            if let Some(vfs) = &suite.vfs_meta {
                bench_lines.push(format!(
                    "Track B VFS Metadata ({} files/{} dirs): {:.0} meta ops/s | fstatat p50={}, p99={} | create p99={} | rename {:.0}/s",
                    vfs.file_count,
                    vfs.dir_count,
                    vfs.metadata_ops_per_sec,
                    fmt_storage_latency_us(vfs.stat_lat.p50_us),
                    fmt_storage_latency_us(vfs.stat_lat.p99_us),
                    fmt_storage_latency_us(vfs.create_lat.p99_us),
                    vfs.rename_ops_per_sec,
                ));
            }
            if let Some(bb) = &suite.bundler_burst {
                bench_lines.push(format!(
                    "Track B Bundler Burst ({}T x {}r): {:.0} MiB/s | 1T p50={} -> futex barrier p99={} ({:.2}x straggler)",
                    bb.worker_threads,
                    bb.rounds,
                    bb.transform_mib_s,
                    fmt_storage_latency_us(bb.single_worker_round.p50_us),
                    fmt_storage_latency_us(bb.barrier_round.p99_us),
                    bb.barrier_amplification_ratio,
                ));
            }
            if let Some(edge) = &suite.edge_tls_static {
                bench_lines.push(format!(
                    "Track C Edge HTTPS/H3: X25519={:.0} hs/s, P-256={:.0} hs/s | AES-128-GCM={:.0} MiB/s, ChaCha20-Poly1305={:.0} MiB/s | sendfile={:.0} MiB/s (p99={}) | 1200B IPC dgram backpressure={:.1}%",
                    edge.x25519_handshakes_per_sec,
                    edge.p256_handshakes_per_sec,
                    edge.aes_128_gcm_mib_s,
                    edge.chacha20_poly1305_mib_s,
                    edge.sendfile_mib_s,
                    fmt_storage_latency_us(edge.sendfile_burst_lat.p99_us),
                    edge.udp_dgram_drop_pct,
                ));
            }
            if let Some(sb) = &suite.sustained_burst {
                bench_lines.push(format!(
                    "Burst->Sustained Retention: Disk {:.0}->{:.0} MiB/s ({:.0}%) | CPU {:.0}->{:.0} Mops/s ({:.0}%)",
                    sb.disk_burst_mib_s,
                    sb.disk_sustained_mib_s,
                    sb.disk_retention_ratio * 100.0,
                    sb.cpu_burst_mops_s,
                    sb.cpu_sustained_mops_s,
                    sb.cpu_retention_ratio * 100.0,
                ));
            }
            if let Some(sj) = &suite.sched_jitter {
                bench_lines.push(format!(
                    "Wakeup Jitter (p99): 1T={}us vs {}T={}us",
                    sj.single_thread_jitter.p99_us,
                    sj.concurrency_threads,
                    sj.multi_thread_jitter.p99_us,
                ));
            }
            if let Some(md) = &suite.media {
                bench_lines.push(format!(
                    "Media Capability: {:?} | Audio AAC {:.1}x realtime | 1080p SW ~{:.1} fps | HW: {}",
                    md.tier, md.audio_aac_realtime_x, md.video_1080p_sw_fps_est, md.hw_accel_summary
                ));
            }
            if let Some(np) = &suite.net_path {
                if np.offline_mode {
                    bench_lines.push("Network Path Probe: offline mode (0 bytes sent)".to_string());
                } else {
                    let target_summaries: Vec<String> = np
                        .targets
                        .iter()
                        .map(|t| {
                            if t.effective_dns_resolved() == Some(false) {
                                format!("{} DNS_UNRESOLVED (0 TCP attempts)", t.name)
                            } else if t.effective_tcp_connect_attempts() == Some(0)
                                && t.tcp_rtt.is_none()
                            {
                                format!("{} NOT_ATTEMPTED (0 TCP attempts)", t.name)
                            } else if let Some(r) = &t.tcp_rtt {
                                let fail_note = match t.tcp_connect_failure_pct {
                                    Some(p) if p > 0.0 => format!(" [tcp_fail={p:.0}%]"),
                                    _ => String::new(),
                                };
                                let tcpi_note = match &t.tcp_info {
                                    Some(info) if info.rtt_us > 0 => {
                                        format!(
                                            " (tcpi_rtt={:.1}ms, retrans={})",
                                            info.rtt_us as f32 / 1000.0,
                                            info.total_retrans
                                        )
                                    }
                                    _ => String::new(),
                                };
                                format!(
                                    "{} {:.1}ms{fail_note}{tcpi_note}",
                                    t.name,
                                    r.p50_us as f32 / 1000.0
                                )
                            } else if let (Some(fails), Some(attempts)) =
                                (t.tcp_connect_failures, t.tcp_connect_attempts)
                            {
                                format!("{} TCP_CONNECT_FAILED ({fails}/{attempts})", t.name)
                            } else {
                                format!("{} UNREACHABLE (legacy phase unrecorded)", t.name)
                            }
                        })
                        .collect();
                    let dns_str = np
                        .dns_resolve_us
                        .map(|u| format!("{u}us"))
                        .unwrap_or_else(|| "unresolved".to_string());
                    bench_lines.push(format!(
                        "TCP Connect RTT (p50): DNS={dns_str} | {}",
                        if target_summaries.is_empty() {
                            "no external targets probed".to_string()
                        } else {
                            target_summaries.join(", ")
                        }
                    ));
                }
            }
            for perr in &suite.primitive_errors {
                bench_lines.push(format!("Primitive Error/Timeout: {perr}"));
            }
        }
    }

    if let Some(yabs) = &report.yabs_compat {
        let mut yparts = vec![format!("version={}", yabs.yabs_version)];
        if let Some(i4k) = yabs.fio_4k_rw_iops {
            yparts.push(format!(
                "fio 4K(QD64)={i4k} IOPS{}",
                if yabs.fio_iops_qos_flatline_suspected {
                    " [QoS-cap flatline]"
                } else {
                    ""
                }
            ));
        }
        if let Some(m1) = yabs.fio_1m_rw_mib_s {
            yparts.push(format!("fio 1M(QD64)={m1:.1} MiB/s"));
        }
        for gb in &yabs.geekbench {
            yparts.push(format!(
                "GB{}={}/{}",
                gb.version,
                gb.single.map_or_else(|| "-".to_string(), |v| v.to_string()),
                gb.multi.map_or_else(|| "-".to_string(), |v| v.to_string())
            ));
        }
        if yabs.peak_iperf_send_mbps.is_some() || yabs.peak_iperf_recv_mbps.is_some() {
            let tx_str = yabs
                .peak_iperf_send_mbps
                .map_or_else(|| "unmeasured".to_string(), |v| format!("{v:.0} Mbps"));
            let rx_str = yabs
                .peak_iperf_recv_mbps
                .map_or_else(|| "unmeasured".to_string(), |v| format!("{v:.0} Mbps"));
            yparts.push(format!("iperf3 peak tx={tx_str} / rx={rx_str}"));
        }
        bench_lines.push(format!("YABS Compat Bridge: {}", yparts.join(" | ")));
    }

    let resolved_nq_receipts = report
        .resolve_net_quality_receipt_links()
        .unwrap_or_else(|_| vec![None; report.net_quality_evaluations.len()]);

    for (nq_idx, nq) in report.net_quality_evaluations.iter().enumerate() {
        let matched_rcpt = resolved_nq_receipts.get(nq_idx).copied().flatten();
        let effective_posture = nq.replay_posture.or_else(|| {
            matched_rcpt.map(|r| {
                if r.requested_range_inclusive.is_some() && r.response_content_range.is_none() {
                    baric_core::NetQualityReplayPosture::HistoricalUnreverified
                } else {
                    baric_core::NetQualityReplayPosture::Reverified
                }
            })
        });
        let posture_str = match effective_posture {
            Some(baric_core::NetQualityReplayPosture::Reverified) => "reverified",
            Some(baric_core::NetQualityReplayPosture::HistoricalUnreverified) => {
                "historical_unreverified"
            }
            None => "unverified",
        };
        let fam_http_note = matched_rcpt.map_or_else(String::new, |r| {
            let http_s = r
                .observed_http
                .map_or_else(|| "http=unknown".to_string(), |h| format!("http={h:?}"));
            format!(
                ", family={}, {}, streams={}",
                r.family.as_str(),
                http_s,
                r.streams
            )
        });
        let rid_note = nq
            .receipt_id
            .as_deref()
            .or_else(|| matched_rcpt.and_then(|r| r.receipt_id.as_deref()))
            .map_or_else(String::new, |rid| format!(", receipt_id={rid}"));
        let elapsed_note = nq
            .elapsed_ms
            .map_or_else(String::new, |ms| format!(", window={ms}ms"));
        let pop_note = nq
            .serving_pop
            .as_deref()
            .map_or_else(String::new, |p| format!(", pop={p}"));
        let tcpi_note = nq.tcp_info.map_or_else(String::new, |ti| {
            format!(", tcpi_rtt={}us, retrans={}", ti.rtt_us, ti.total_retrans)
        });
        let detail = match nq.verdict {
            baric_core::NetQualityVerdictKind::VerifiedWindowGoodput
            | baric_core::NetQualityVerdictKind::VerifiedSingleTransfer => {
                match nq
                    .verified_goodput_mbps
                    .filter(|v| v.is_finite() && *v > 0.0 && nq.credited_bytes > 0)
                {
                    Some(mbps)
                        if effective_posture
                            == Some(
                                baric_core::NetQualityReplayPosture::HistoricalUnreverified,
                            ) =>
                    {
                        let unrev_reason = if matched_rcpt.is_some_and(|r| {
                            r.requested_range_inclusive.is_some()
                                && r.response_content_range.is_none()
                        }) {
                            "missing_response_content_range_evidence"
                        } else {
                            "missing_backing_run_receipt"
                        };
                        format!(
                            "HISTORICAL_UNREVERIFIED_RECORD [posture={posture_str}, historical_claimed_goodput={mbps:.2} Mbps (unreverified: {unrev_reason}); method={}, proof={}, credited={} B / observed={} B{fam_http_note}{rid_note}{elapsed_note}{pop_note}{tcpi_note}]",
                            nq.method_id, nq.proof_grade, nq.credited_bytes, nq.observed_bytes,
                        )
                    }
                    Some(mbps) => format!(
                        "{} {mbps:.2} Mbps [posture={posture_str}, method={}, proof={}, credited={} B / observed={} B{fam_http_note}{rid_note}{elapsed_note}{pop_note}{tcpi_note}]",
                        nq.verdict.badge(),
                        nq.method_id,
                        nq.proof_grade,
                        nq.credited_bytes,
                        nq.observed_bytes,
                    ),
                    None => format!(
                        "INVALID_VERIFIED_CARD [missing or non-positive verified_goodput_mbps / credited_bytes; method={}, proof={}, credited={} B / observed={} B{elapsed_note}]",
                        nq.method_id, nq.proof_grade, nq.credited_bytes, nq.observed_bytes,
                    ),
                }
            }
            baric_core::NetQualityVerdictKind::UnverifiedLengthCheckedCall => {
                let lcc_str = nq
                    .length_checked_call_mbps
                    .filter(|v| v.is_finite() && *v >= 0.0)
                    .map_or_else(|| "unmeasured".to_string(), |v| format!("{v:.2} Mbps"));
                let reason = nq
                    .non_claim_or_rejection_reason
                    .as_deref()
                    .unwrap_or("no_independent_digest");
                format!(
                    "{} [posture={posture_str}, verified_goodput=unverified ({reason}); length_checked_call={lcc_str}, method={}, proof={}, credited={} B / observed={} B{fam_http_note}{rid_note}{elapsed_note}{pop_note}{tcpi_note}]",
                    nq.verdict.badge(),
                    nq.method_id,
                    nq.proof_grade,
                    nq.credited_bytes,
                    nq.observed_bytes,
                )
            }
            baric_core::NetQualityVerdictKind::ProofRejected => {
                let reason = nq
                    .non_claim_or_rejection_reason
                    .as_deref()
                    .unwrap_or("proof_rejected");
                format!(
                    "{} [posture={posture_str}, verified_goodput=rejected ({reason}); method={}, proof={}, credited={} B / observed={} B{fam_http_note}{rid_note}{elapsed_note}]",
                    nq.verdict.badge(),
                    nq.method_id,
                    nq.proof_grade,
                    nq.credited_bytes,
                    nq.observed_bytes,
                )
            }
        };
        bench_lines.push(format!(
            "Net Quality [{}] ({}): {detail}",
            nq.label, nq.direction
        ));

        if let Some(rcpt) = matched_rcpt {
            let stop_str = rcpt
                .budget_receipt
                .stop_reason
                .map_or("none", |s| s.as_str());
            let sha_note = rcpt
                .observed_sha256_hex
                .as_deref()
                .filter(|h| h.len() >= 12)
                .map_or_else(String::new, |h| format!(", sha256={}..", &h[..12]));
            let loaded_note = match (&rcpt.loaded_http_coverage, &rcpt.loaded_http_latency) {
                (Some(cov), Some(ser)) => format!(
                    ", loaded_probes={}/{} eligible (publish_tail={})",
                    cov.eligible, cov.scheduled, ser.publish_tail_claim
                ),
                _ => String::new(),
            };
            let rcpt_id_str = rcpt.receipt_id.as_deref().unwrap_or("legacy-untagged");
            let http_str = rcpt
                .observed_http
                .map_or_else(|| "unknown".to_string(), |h| format!("{h:?}"));
            bench_lines.push(format!(
                "Net Quality Receipt [{}]: receipt_id={rcpt_id_str}, posture={posture_str}, family={}, http={http_str}, streams={}, target={}, calls={}/{}, settled_body={}/{} B, stop={stop_str}, independent_digest={}{sha_note}{loaded_note}",
                nq.label,
                rcpt.family.as_str(),
                rcpt.streams,
                baric_core::NetQualityRunReceiptV1::sanitize_url_for_persistence(&rcpt.url),
                rcpt.budget_receipt.dispatched_calls,
                rcpt.budget_receipt.call_cap,
                rcpt.budget_receipt.settled_body_bytes,
                rcpt.budget_receipt.body_cap_bytes,
                rcpt.independent_digest_supplied,
            ));
        }
    }

    let rendered = match format {
        ShareFormat::Json => unreachable!(),
        ShareFormat::NodeSeek | ShareFormat::Markdown => {
            let mut out = String::new();
            let has_temp_writes = report
                .benchmarks
                .as_ref()
                .is_some_and(|s| s.receipt.temp_disk_bytes_written > 0);
            let header_badge = if format == ShareFormat::NodeSeek {
                if has_temp_writes {
                    "### Baric 气压验机报告 · Zero-Shell 无特权隔离临时 I/O (已校验清理)"
                } else {
                    "### Baric 气压验机报告 · Zero-Shell 纯只读探针"
                }
            } else {
                "### Baric Host Pressure & Application Capability Report"
            };
            out.push_str(&format!("{header_badge}\n\n"));
            out.push_str("| 维度 (Dimension) | 实测结果 (Observed) |\n| --- | --- |\n");
            out.push_str(&format!(
                "| **Node / Virt** | `{safe_node}` · `{}` (cgroup `{:?}`) |\n",
                inv.virt.virt_kind.as_str().to_uppercase(),
                inv.virt.cgroup_generation
            ));
            out.push_str(&format!(
                "| **CPU & ISA** | {} ({vcpu_str}) · `{isa_str}` |\n",
                inv.cpu.model_name
            ));
            out.push_str(&format!(
                "| **Memory & Storage** | {ram_str} / {swap_str} (zram={}) · `{primary_fs}` |\n",
                inv.memory.zram_devices_present
            ));
            out.push_str(&format!(
                "| **Network Stack** | `{stack_str}` · TCP `{tcp_cc}` |\n"
            ));
            if let Some(sb_line) = &sandbox_dev_line {
                out.push_str(&format!("| **Agent Sandbox & Dev** | `{sb_line}` |\n"));
            }
            let pillars_str = summarize_can_it_run_four_pillars(report);
            let scale_str = summarize_bb26_physical_scale(report);
            out.push_str(&format!("| **Can-It-Run (5s)** | `{pillars_str}` |\n"));
            out.push_str(&format!("| **Physical Anchor** | `{scale_str}` |\n"));
            if let Some(fit_line) = summarize_selfhosted_fits(report) {
                out.push_str(&format!("| **Self-Hosted Fit** | {fit_line} |\n"));
            }
            out.push_str(&format!(
                "| **Kernel Pressure** | CPU Steal `{}` · CPU PSI `{psi_cpu}` · I/O PSI `{psi_io}` |\n",
                fmt_tristate_pct(&tel.cpu_thermal.cpu_steal_pct)
            ));
            out.push('\n');

            if !bench_lines.is_empty() {
                out.push_str("**Micro-Benchmark Gates:**\n");
                for b in &bench_lines {
                    out.push_str(&format!("- {b}\n"));
                }
                out.push('\n');
            }

            if !report.findings.is_empty() {
                out.push_str("**Deterministic Attribution Findings:**\n");
                for f in &report.findings {
                    let icon = match f.severity {
                        FindingSeverity::Critical => "[CRIT]",
                        FindingSeverity::Warning => "[WARN]",
                        FindingSeverity::Notice => "[NOTE]",
                        FindingSeverity::Info => "[INFO]",
                    };
                    out.push_str(&format!(
                        "- `{icon}` **{}** (`{}`) — {}\n",
                        f.title, f.rule_id, f.reversible_next_step
                    ));
                }
                out.push('\n');
            }

            if let Some(suite) = &report.benchmarks {
                let r = &suite.receipt;
                let dig_suffix = r
                    .execution_digest
                    .as_ref()
                    .map(|d| format!(" · `{}:{}`", d.edition, d.chained_state_hex))
                    .unwrap_or_default();
                out.push_str(&format!(
                    "> **Resource Receipt**: `{}ms` wall · `{:.2} MiB` temp disk written (`unlinked={}`) · `{} B` net · `{} KiB` peak RSS · `0` inbound ports{}\n",
                    r.wall_time_ms,
                    r.temp_disk_bytes_written as f64 / (1024.0 * 1024.0),
                    r.temp_files_unlinked,
                    r.outbound_net_bytes_est,
                    r.peak_rss_kib,
                    dig_suffix
                ));
            }
            out
        }
        ShareFormat::LowEndTalk => {
            let mut out = String::new();
            let has_temp_writes = report
                .benchmarks
                .as_ref()
                .is_some_and(|s| s.receipt.temp_disk_bytes_written > 0);
            if has_temp_writes {
                out.push_str("[b]Baric Pressure & Capability Audit (Zero-Shell Unprivileged · Unlinked Temp-I/O)[/b]\n");
            } else {
                out.push_str("[b]Baric Pressure & Capability Audit (Zero-Shell Read-Only)[/b]\n");
            }
            out.push_str("[code]\n");
            out.push_str(&format!(
                "Node / Virt : {} | {} ({})\n",
                safe_node,
                inv.virt.virt_kind.as_str().to_uppercase(),
                inv.os.distro_pretty_name
            ));
            out.push_str(&format!(
                "CPU         : {} ({vcpu_str}) [{}]\n",
                inv.cpu.model_name, isa_str
            ));
            out.push_str(&format!(
                "Memory / FS : {ram_str}, {swap_str} (zram={}) | {}\n",
                inv.memory.zram_devices_present, primary_fs
            ));
            out.push_str(&format!(
                "Net / Press : {} (TCP {}) | Steal={} | CPU PSI={} | IO PSI={}\n",
                stack_str,
                tcp_cc,
                fmt_tristate_pct(&tel.cpu_thermal.cpu_steal_pct),
                psi_cpu,
                psi_io
            ));
            let pillars_str = summarize_can_it_run_four_pillars(report);
            let scale_str = summarize_bb26_physical_scale(report);
            out.push_str(&format!("Can-It-Run  : {pillars_str}\n"));
            out.push_str(&format!("BB-26 Scale : {scale_str}\n"));
            if let Some(sb_line) = &sandbox_dev_line {
                out.push_str(&format!("Agent / Dev : {sb_line}\n"));
            }
            for b in &bench_lines {
                out.push_str(&format!("Bench       : {b}\n"));
            }
            for f in &report.findings {
                out.push_str(&format!("Finding     : [{}] {}\n", f.rule_id, f.title));
            }
            if let Some(suite) = &report.benchmarks {
                let r = &suite.receipt;
                let dig_suffix = r
                    .execution_digest
                    .as_ref()
                    .map(|d| format!(" | {}:{}", d.edition, d.chained_state_hex))
                    .unwrap_or_default();
                out.push_str(&format!(
                    "Receipt     : {}ms | {:.2} MiB written (cleaned={}) | {}B net | {} KiB RSS{}\n",
                    r.wall_time_ms,
                    r.temp_disk_bytes_written as f64 / (1024.0 * 1024.0),
                    r.temp_files_unlinked,
                    r.outbound_net_bytes_est,
                    r.peak_rss_kib,
                    dig_suffix
                ));
            }
            out.push_str("[/code]\n");
            out
        }
        ShareFormat::Terminal => {
            let mut out = String::new();
            out.push_str(&format!(
                "Baric v{} · {} [{}]\n",
                env!("CARGO_PKG_VERSION"),
                safe_node,
                inv.virt.virt_kind.as_str().to_uppercase()
            ));
            out.push_str(&format!(
                "  OS / Kernel : {} ({}, unprivileged={})\n",
                inv.os.distro_pretty_name, inv.os.kernel_release, inv.os.running_unprivileged
            ));
            out.push_str(&format!(
                "  CPU         : {} ({vcpu_str}) [{}]\n",
                inv.cpu.model_name, isa_str
            ));
            out.push_str(&format!(
                "  Memory / FS : {ram_str}, {swap_str} (zram={}) | {}\n",
                inv.memory.zram_devices_present, primary_fs
            ));
            out.push_str(&format!(
                "  Network     : {} | TCP congestion={}\n",
                stack_str, tcp_cc
            ));
            let pillars_str = summarize_can_it_run_four_pillars(report);
            let scale_str = summarize_bb26_physical_scale(report);
            out.push_str(&format!("  Can-It-Run  : {pillars_str}\n"));
            out.push_str(&format!("  BB-26 Scale : {scale_str}\n"));
            if let Some(sb_line) = &sandbox_dev_line {
                out.push_str(&format!("  Agent / Dev : {sb_line}\n"));
            }
            out.push_str(&format!(
                "  Pressure    : steal={} | CPU PSI={} | I/O PSI={}\n",
                fmt_tristate_pct(&tel.cpu_thermal.cpu_steal_pct),
                psi_cpu,
                psi_io
            ));
            if !bench_lines.is_empty() {
                out.push_str("  Benchmarks  :\n");
                for b in &bench_lines {
                    out.push_str(&format!("    - {b}\n"));
                }
            }
            if !report.findings.is_empty() {
                out.push_str("  Findings    :\n");
                for f in &report.findings {
                    out.push_str(&format!(
                        "    * [{}] {} -> {}\n",
                        f.rule_id, f.title, f.reversible_next_step
                    ));
                }
            }
            if let Some(suite) = &report.benchmarks {
                let r = &suite.receipt;
                let dig_suffix = r
                    .execution_digest
                    .as_ref()
                    .map(|d| format!(", digest={}:{}", d.edition, d.chained_state_hex))
                    .unwrap_or_default();
                out.push_str(&format!(
                    "  Receipt     : wall={}ms, disk_written={:.2}MiB (unlinked={}), net={}B, peak_rss={}KiB, inbound_ports={}{}\n",
                    r.wall_time_ms,
                    r.temp_disk_bytes_written as f64 / (1024.0 * 1024.0),
                    r.temp_files_unlinked,
                    r.outbound_net_bytes_est,
                    r.peak_rss_kib,
                    r.inbound_ports_opened,
                    dig_suffix
                ));
            }
            out
        }
    };

    redact_public_text(&rendered)
}

fn fmt_endpoint_probe_latency<V>(p: &baric_core::FamilyEndpointProbe<V>) -> String {
    match (
        p.header_latency_us.or(p.latency_us),
        p.total_body_latency_us,
    ) {
        (Some(h), Some(b)) if b > h.saturating_add(250) => {
            format!(
                "hdr={:.1}ms, body={:.1}ms",
                h as f32 / 1000.0,
                b as f32 / 1000.0
            )
        }
        (Some(h), _) => format!("{:.1}ms", h as f32 / 1000.0),
        (None, Some(b)) => format!("body={:.1}ms", b as f32 / 1000.0),
        (None, None) => "-".to_string(),
    }
}

fn render_ai_dual_stack_line(
    out: &mut String,
    label: &str,
    rep: &DualStackEndpointReport<AiApiEgressVerdict>,
) {
    let v4_str = rep
        .ipv4
        .as_ref()
        .map(|p| {
            let lat = fmt_endpoint_probe_latency(p);
            format!("{} ({lat})", p.verdict.badge())
        })
        .unwrap_or_else(|| "skipped".to_string());
    let v6_str = rep
        .ipv6
        .as_ref()
        .map(|p| {
            let lat = fmt_endpoint_probe_latency(p);
            format!("{} ({lat})", p.verdict.badge())
        })
        .unwrap_or_else(|| "skipped".to_string());
    out.push_str(&format!("  {label:<19} : IPv4={v4_str} | IPv6={v6_str}\n"));
    if let Some(hint) = &rep.split_stack_hint {
        out.push_str(&format!("    -> Dual-Stack Tip : {hint}\n"));
    }
}

pub fn render_net_posture(report: &NetPostureReport, format: ShareFormat) -> String {
    if format == ShareFormat::Json {
        return serde_json::to_string_pretty(report).unwrap_or_default();
    }

    let safe_node = redact_public_label(&report.node_id);
    let mut out = String::new();
    out.push_str(&format!(
        "Baric Modular Network & Endpoint Posture · {safe_node}\n"
    ));

    if let Some(red) = &report.reddit_anon {
        let v4_str = red
            .ipv4
            .as_ref()
            .map(|p| {
                let lat = p
                    .latency_us
                    .map(|u| format!("{:.1}ms", u as f32 / 1000.0))
                    .unwrap_or_else(|| "-".to_string());
                format!("{} ({lat})", p.verdict.badge())
            })
            .unwrap_or_else(|| "skipped".to_string());
        let v6_str = red
            .ipv6
            .as_ref()
            .map(|p| {
                let lat = p
                    .latency_us
                    .map(|u| format!("{:.1}ms", u as f32 / 1000.0))
                    .unwrap_or_else(|| "-".to_string());
                format!("{} ({lat})", p.verdict.badge())
            })
            .unwrap_or_else(|| "skipped".to_string());
        out.push_str(&format!(
            "  Reddit Anon (.json) : IPv4={v4_str} | IPv6={v6_str}\n"
        ));
        if let Some(hint) = &red.split_stack_hint {
            out.push_str(&format!("    -> Dual-Stack Tip : {hint}\n"));
        }
    }

    if let Some(gem) = &report.gemini_api {
        let v4_str = gem
            .ipv4
            .as_ref()
            .map(|p| {
                let lat = p
                    .latency_us
                    .map(|u| format!("{:.1}ms", u as f32 / 1000.0))
                    .unwrap_or_else(|| "-".to_string());
                let badge = if p.verdict == baric_core::GeminiApiVerdict::RegionSupported
                    && p.http_status != Some(200)
                {
                    "AUTH_GATE_HISTORICAL_UNVERIFIED"
                } else {
                    p.verdict.badge()
                };
                format!("{badge} ({lat})")
            })
            .unwrap_or_else(|| "skipped".to_string());
        let v6_str = gem
            .ipv6
            .as_ref()
            .map(|p| {
                let lat = p
                    .latency_us
                    .map(|u| format!("{:.1}ms", u as f32 / 1000.0))
                    .unwrap_or_else(|| "-".to_string());
                let badge = if p.verdict == baric_core::GeminiApiVerdict::RegionSupported
                    && p.http_status != Some(200)
                {
                    "AUTH_GATE_HISTORICAL_UNVERIFIED"
                } else {
                    p.verdict.badge()
                };
                format!("{badge} ({lat})")
            })
            .unwrap_or_else(|| "skipped".to_string());
        out.push_str(&format!(
            "  Gemini API (Geo-IP) : IPv4={v4_str} | IPv6={v6_str}\n"
        ));
        if let Some(hint) = &gem.split_stack_hint {
            out.push_str(&format!("    -> Dual-Stack Tip : {hint}\n"));
        }
    }

    if let Some(oa) = &report.openai_api {
        render_ai_dual_stack_line(&mut out, "OpenAI API (/v1)", oa);
    }
    if let Some(cx) = &report.chatgpt_codex {
        render_ai_dual_stack_line(&mut out, "ChatGPT / Codex", cx);
    }
    if let Some(an) = &report.anthropic_api {
        render_ai_dual_stack_line(&mut out, "Anthropic (Claude)", an);
    }

    for q in &report.http3_quic_targets {
        let v4_str = q
            .ipv4
            .as_ref()
            .map(|p| {
                let lat = p
                    .latency_us
                    .map(|u| format!("{:.1}ms", u as f32 / 1000.0))
                    .unwrap_or_else(|| "-".to_string());
                format!("{} ({lat})", p.verdict.badge())
            })
            .unwrap_or_else(|| "skipped".to_string());
        let v6_str = q
            .ipv6
            .as_ref()
            .map(|p| {
                let lat = p
                    .latency_us
                    .map(|u| format!("{:.1}ms", u as f32 / 1000.0))
                    .unwrap_or_else(|| "-".to_string());
                format!("{} ({lat})", p.verdict.badge())
            })
            .unwrap_or_else(|| "skipped".to_string());
        out.push_str(&format!(
            "  HTTP/3 QUIC ({:<16}): IPv4={v4_str} | IPv6={v6_str}\n",
            q.endpoint_id
        ));
        if let Some(hint) = &q.split_stack_hint {
            out.push_str(&format!("    -> Dual-Stack Tip : {hint}\n"));
        }
    }

    if let Some(yt) = &report.youtube_innertube {
        let v4_str = yt
            .ipv4
            .as_ref()
            .map(|p| {
                let lat = p
                    .latency_us
                    .map(|u| format!("{:.1}ms", u as f32 / 1000.0))
                    .unwrap_or_else(|| "-".to_string());
                format!("{} ({lat})", p.verdict.badge())
            })
            .unwrap_or_else(|| "skipped".to_string());
        let v6_str = yt
            .ipv6
            .as_ref()
            .map(|p| {
                let lat = p
                    .latency_us
                    .map(|u| format!("{:.1}ms", u as f32 / 1000.0))
                    .unwrap_or_else(|| "-".to_string());
                format!("{} ({lat})", p.verdict.badge())
            })
            .unwrap_or_else(|| "skipped".to_string());
        out.push_str(&format!(
            "  YouTube Player Pre  : IPv4={v4_str} | IPv6={v6_str}\n"
        ));
        if let Some(hint) = &yt.split_stack_hint {
            out.push_str(&format!("    -> Dual-Stack Tip : {hint}\n"));
        }
    }

    if !report.cn_return_routes.is_empty() {
        out.push_str("  CN Return Backbone  :\n");
        for r in &report.cn_return_routes {
            let v_str = match &r.verdict {
                TriState::Observed { value } => {
                    let rtt = value
                        .border_rtt_us
                        .map(|u| format!(", {:.1}ms", u as f32 / 1000.0))
                        .unwrap_or_default();
                    format!("{} [{}]{rtt}", value.tier.label(), value.matched_signature)
                }
                TriState::Unknown { reason } | TriState::Unsupported { reason } => {
                    format!("unknown ({reason})")
                }
            };
            out.push_str(&format!(
                "    - {} ({:<20}) : {v_str}\n",
                r.carrier.code(),
                r.target_label
            ));
        }
    }

    for gated in &report.gated_probes {
        out.push_str(&format!("  Feature Flag Gate   : {gated}\n"));
    }

    out.push_str(&format!(
        "  Net Receipt         : outbound_est={} B, inbound_ports=0\n",
        report.outbound_net_bytes_est
    ));

    redact_public_text(&out)
}

pub fn render_bundle(bundle: &BaricBundleV1, format: ShareFormat) -> String {
    if format == ShareFormat::Json {
        return serde_json::to_string_pretty(bundle).unwrap_or_default();
    }

    let ws = &bundle.watch_summary;
    let mut out = String::new();
    out.push_str(&format!(
        "=== Baric Longitudinal Bundle ({}) · session='{}' · digest={} ===\n",
        bundle.schema_version, bundle.session_id, bundle.bundle_digest_fnv64
    ));
    out.push_str(&format!(
        "  Watch Window : {} frames ({} pressure, {} sweeps) across {}s (distinct_boot_ids={})\n",
        ws.total_frames, ws.pressure_samples, ws.sweep_samples, ws.span_secs, ws.distinct_boot_ids
    ));
    if let Some(st) = ws.cpu_steal_pct {
        out.push_str(&format!(
            "  CPU Steal    : median={:.1}% · p95={:.1}% · max={:.1}%\n",
            st.median, st.p95, st.max
        ));
    }
    if let Some(cp) = ws.cpu_psi_pct {
        out.push_str(&format!(
            "  CPU PSI      : median={:.1}% · p95={:.1}% · max={:.1}%\n",
            cp.median, cp.p95, cp.max
        ));
    }
    if let Some(io) = ws.io_psi_full_pct {
        out.push_str(&format!(
            "  I/O PSI Full : median={:.1}% · p95={:.1}% · max={:.1}%\n",
            io.median, io.p95, io.max
        ));
    }
    if let Some(fs) = ws.fdatasync_p99_ms {
        out.push_str(&format!(
            "  4K fdatasync : p99 median={} · p95={} · max={}\n",
            fmt_storage_latency_ms(fs.median),
            fmt_storage_latency_ms(fs.p95),
            fmt_storage_latency_ms(fs.max)
        ));
    }
    if let Some(dqa) = &bundle.deployment_quality {
        let prov_tag = if dqa.provisional {
            " (PROVISIONAL)"
        } else {
            ""
        };
        out.push_str(&format!(
            "  Deploy QA    : {}{} · prime-time {} {} ({} consec evenings, {} contended) · digest={}\n",
            dqa.posture.as_str(),
            prov_tag,
            dqa.prime_time_window_local,
            dqa.timezone_label,
            dqa.max_consecutive_evening_windows,
            dqa.consecutive_contended_evenings,
            dqa.assessment_digest_fnv64
        ));
        for ew in &dqa.evening_windows {
            let st_s = ew
                .cpu_steal_pct
                .map(|s| format!("steal_p95={:.1}%", s.p95))
                .unwrap_or_else(|| "steal=n/a".to_string());
            let fs_s = ew
                .fdatasync_p99_ms
                .map(|s| {
                    let ratio = ew
                        .fdatasync_spike_ratio_vs_baseline
                        .map(|r| format!(" ({r:.1}x)"))
                        .unwrap_or_default();
                    format!("fsync_p99={}{ratio}", fmt_storage_latency_ms(s.p95))
                })
                .unwrap_or_else(|| "fsync=n/a".to_string());
            out.push_str(&format!(
                "    - {} [{}]: {} · {}\n",
                ew.local_date,
                if ew.contended {
                    "CONTENDED"
                } else {
                    "BASELINE"
                },
                st_s,
                fs_s
            ));
        }
        let diag = &dqa.diagnostic_summary;
        if let Some(obs) = diag.what_was_observed.first() {
            out.push_str(&format!("    1. Observed  : {obs}\n"));
        }
        if let Some(chg) = diag.baseline_and_reference_changes.first() {
            out.push_str(&format!("    2. Delta     : {chg}\n"));
        }
        if let Some(nxt) = diag.technical_next_steps.first() {
            out.push_str(&format!("    3. Verify    : {nxt}\n"));
        }
    }
    out.push('\n');

    if let Some(np) = &bundle.latest_net_posture {
        out.push_str(&render_net_posture(np, ShareFormat::Terminal));
        out.push('\n');
    }

    out.push_str(&render_report(&bundle.latest_report, format));
    redact_public_text(&out)
}

/// Renders a ready-to-paste SRE Share Wall receipt (`Shortlink`, `SVG Benchmark Card`, Markdown & LET BBCode)
/// while redacting IPv4/IPv6/username literals from the node badge label without mangling local dev URLs.
pub fn render_cloud_share_receipt(
    receipt: &CloudShareReceipt,
    cloud_base: &str,
    node_id: &str,
) -> String {
    let safe_node = redact_public_label(node_id);
    let shortlink = receipt.resolved_shortlink(cloud_base);
    let html_url = receipt.resolved_html_url(cloud_base);
    let svg_url = receipt.resolved_card_svg_url(cloud_base);
    let mut out = String::new();
    out.push_str(&format!(
        "Baric Share Wall Published · {safe_node} [Grade {}] (id={})\n",
        receipt.grade, receipt.share_id
    ));
    out.push_str(&format!("  Shortlink      : {shortlink}\n"));
    if html_url != shortlink {
        out.push_str(&format!("  Web Report     : {html_url}\n"));
    }
    out.push_str(&format!("  SVG Card       : {svg_url}\n"));
    out.push_str(&format!(
        "  Markdown Embed : [![Baric {safe_node} ({})]({svg_url})]({shortlink})\n",
        receipt.grade
    ));
    out.push_str(&format!(
        "  BBCode (LET)   : [url={shortlink}][img]{svg_url}[/img][/url]\n"
    ));
    if let Some(note) = receipt.grade_note.as_deref().filter(|s| !s.is_empty()) {
        out.push_str(&format!(
            "  Grade Note     : {}\n",
            redact_public_text(note)
        ));
    }
    if let Some(prompt) = receipt.upgrade_prompt.as_deref().filter(|s| !s.is_empty()) {
        out.push_str(&format!(
            "  Upgrade Notice : {}\n",
            redact_public_text(prompt)
        ));
    }
    if let Some(cmds) = &receipt.upgrade_commands {
        if !cmds.quick_bb26_sweep.is_empty() {
            out.push_str(&format!("  Verify BB-26   : {}\n", cmds.quick_bb26_sweep));
        }
        if !cmds.prime_time_48h_watch.is_empty() {
            out.push_str(&format!(
                "  48h Peak Watch : {}\n",
                cmds.prime_time_48h_watch
            ));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use baric_core::{
        BenchmarkSuiteResult, LatencyPercentiles, ResourceBudgetReceipt, TxStorageBench,
    };
    use baric_probe::collect_passive_evidence;

    #[test]
    fn redacts_ipv4_ipv6_and_embedded_home_paths_across_multiline_findings() {
        let dirty = "vps-198.51.100.42\nFinding: Network/FUSE filesystem 'nfs4' mounted at '/data/home/alice/pg' via 10.0.0.2 and 2001:db8:85a3::8a2e:370:7334";
        let clean = redact_public_text(dirty);
        assert!(!clean.contains("198.51.100.42"));
        assert!(!clean.contains("10.0.0.2"));
        assert!(!clean.contains("2001:db8"));
        assert!(!clean.contains("alice"), "leaked username in: {clean}");
        assert!(clean.contains("/data/home/[REDACTED-USER]/pg"));
        assert!(clean.contains("[REDACTED-IP]"));
        assert!(clean.contains("[REDACTED-IPV6]"));
        let ver = redact_public_text("Baric v0.1.0 p99=1.85ms");
        assert_eq!(ver, "Baric v0.1.0 p99=1.85ms");
    }

    #[test]
    fn formats_sub_50us_storage_latencies_in_microseconds_never_zero_ms() {
        assert_eq!(fmt_storage_latency_us(0), "0us");
        assert_eq!(fmt_storage_latency_us(4), "4us");
        assert_eq!(fmt_storage_latency_us(38), "38us");
        assert_eq!(fmt_storage_latency_us(49), "49us");
        assert_eq!(fmt_storage_latency_us(50), "0.05ms");
        assert_eq!(fmt_storage_latency_us(750), "0.75ms");
        assert_eq!(fmt_storage_latency_us(1850), "1.85ms");

        assert_eq!(fmt_storage_latency_ms(0.004), "4us");
        assert_eq!(fmt_storage_latency_ms(0.049), "49us");
        assert_eq!(fmt_storage_latency_ms(0.05), "0.05ms");
        assert_eq!(fmt_storage_latency_ms(1.62), "1.62ms");

        let mut rep = collect_passive_evidence("nvme-ram-node", 5);
        let mut fsync = LatencyPercentiles::from_samples_us(vec![4; 16]);
        fsync.p99_us = 14;
        let mut qd1 = LatencyPercentiles::from_samples_us(vec![2; 16]);
        qd1.p99_us = 8;
        let mut ruw = LatencyPercentiles::from_samples_us(vec![3; 16]);
        ruw.p99_us = 19;

        rep.benchmarks = Some(BenchmarkSuiteResult {
            wdl_compute: None,
            tx_storage: Some(TxStorageBench {
                fdatasync_4k: fsync,
                sync_writes_per_sec: 120_000.0,
                rand_read_4k_qd1: qd1,
                read_under_write_4k_qd1: Some(ruw),
                read_p99_interference_ratio: Some(2.4),
                read_io_mode: DirectIoMode::PageCacheFallback {
                    reason: "tmpfs".to_string(),
                },
                qos_ceiling: None,
                ..Default::default()
            }),
            vfs_meta: None,
            bundler_burst: None,
            edge_tls_static: None,
            sustained_burst: None,
            sched_jitter: None,
            media: None,
            net_path: None,
            baricbench: None,
            primitive_errors: Vec::new(),
            receipt: ResourceBudgetReceipt {
                wall_time_ms: 120,
                temp_disk_bytes_written: 1024,
                temp_files_unlinked: true,
                outbound_net_bytes_est: 0,
                peak_rss_kib: 4096,
                inbound_ports_opened: 0,
                circuit_breaker_tripped: None,
                execution_digest: None,
                ..Default::default()
            },
            captured_at_unix: None,
            source_frame_seq: None,
            telemetry_during_sweep: None,
            execution_state: None,
        });
        let rendered = render_report(&rep, ShareFormat::Terminal);
        assert!(
            rendered.contains("4K fdatasync: p50=4us, p99=14us"),
            "expected microsecond formatting, got:\n{rendered}"
        );
        assert!(
            rendered.contains("4K QD1 Read (page-cache-fallback): p50=2us, p99=8us | RuW p99=19us"),
            "expected microsecond QD1/RuW formatting, got:\n{rendered}"
        );
        assert!(
            !rendered.contains("0.00ms"),
            "must never round <50us to 0.00ms"
        );
    }

    #[test]
    fn renders_actionable_force_hint_when_idle_guard_circuit_breaker_trips() {
        let mut rep = collect_passive_evidence("busy-vps-node", 5);
        rep.benchmarks = Some(BenchmarkSuiteResult {
            wdl_compute: None,
            tx_storage: None,
            vfs_meta: None,
            bundler_burst: None,
            edge_tls_static: None,
            sustained_burst: None,
            sched_jitter: None,
            media: None,
            net_path: None,
            baricbench: None,
            primitive_errors: Vec::new(),
            receipt: ResourceBudgetReceipt {
                wall_time_ms: 12,
                temp_disk_bytes_written: 0,
                temp_files_unlinked: true,
                outbound_net_bytes_est: 0,
                peak_rss_kib: 2048,
                inbound_ports_opened: 0,
                circuit_breaker_tripped: Some("CPU PSI 18.40% > idle ceiling 15.00%".to_string()),
                execution_digest: None,
                ..Default::default()
            },
            captured_at_unix: None,
            source_frame_seq: None,
            telemetry_during_sweep: None,
            execution_state: None,
        });
        for fmt in [
            ShareFormat::Terminal,
            ShareFormat::Markdown,
            ShareFormat::LowEndTalk,
        ] {
            let out = render_report(&rep, fmt);
            assert!(
                out.contains("Active Benchmarks Skipped (Idle Guard): CPU PSI 18.40% > idle ceiling 15.00% (pass --force to override on active hosts)"),
                "missing --force guidance in {fmt:?}:\n{out}"
            );
        }
    }

    #[test]
    fn renders_five_second_can_it_run_pillars_and_physical_hardware_scale_across_formats() {
        let rep = collect_passive_evidence("editorial-card-node", 5);
        for fmt in [
            ShareFormat::Terminal,
            ShareFormat::Markdown,
            ShareFormat::NodeSeek,
            ShareFormat::LowEndTalk,
        ] {
            let out = render_report(&rep, fmt);
            assert!(
                out.contains("AI-CLI=") && out.contains("Dev/HMR=") && out.contains("Tx-DB="),
                "missing 4-pillar Can-It-Run summary in {fmt:?}:\n{out}"
            );
            assert!(
                out.contains("1000 1C-Zen4+NVMe") && out.contains("~1650 Ryzen9950X"),
                "missing BB-26 physical hardware landmark scale in {fmt:?}:\n{out}"
            );
        }

        // Sub-2-core cgroup CPU quota (0.5 cores on a 4-logical-core host) must prevent Dev/HMR=READY
        let mut throttled = collect_passive_evidence("cgroup-capped-node", 5);
        throttled.inventory.cpu.logical_cores = 4;
        let four_gib_kib = 4 * 1024 * 1024;
        throttled.inventory.memory.mem_total_kib = TriState::Observed {
            value: four_gib_kib,
        };
        throttled.telemetry.cpu_thermal.cpu_steal_pct = TriState::Observed { value: 0.2 };
        throttled.telemetry.cgroup.cpu_quota_cores = TriState::Observed { value: Some(0.5) };
        let capped_out = render_report(&throttled, ShareFormat::Terminal);
        assert!(
            !capped_out.contains("Dev/HMR=READY"),
            "passive or 0.5-core cgroup quota must never claim Dev/HMR=READY, got:\n{capped_out}"
        );
        if let Some(ref mut dl) = throttled.inventory.dev_limits {
            dl.inotify_max_user_watches = TriState::observed(524_288);
            dl.inotify_max_user_instances = TriState::observed(512);
        }
        let clean_lat = LatencyPercentiles::from_samples_us(vec![50; 16]);
        throttled.benchmarks = Some(BenchmarkSuiteResult {
            wdl_compute: None,
            tx_storage: None,
            vfs_meta: Some(baric_core::VfsMetadataBench {
                file_count: 64,
                dir_count: 8,
                create_lat: clean_lat,
                stat_lat: clean_lat,
                unlink_lat: clean_lat,
                readdir_us: 120,
                rename_ops_per_sec: 25_000.0,
                metadata_ops_per_sec: 40_000.0,
                backing_fs_type: Some("xfs".to_string()),
            }),
            bundler_burst: Some(baric_core::BundlerBurstBench {
                worker_threads: 2,
                rounds: 8,
                single_worker_round: clean_lat,
                barrier_round: clean_lat,
                barrier_amplification_ratio: 1.1,
                transform_mib_s: 300.0,
                observed_steal_pct: Some(0.2),
                cgroup_throttled_delta: Some(0),
                same_quantile_p99_ratio: Some(1.1),
                during_burst_steal_pct: Some(0.2),
                post_burst_steal_pct: Some(0.2),
                elapsed_us: Some(4_000),
            }),
            edge_tls_static: None,
            sustained_burst: None,
            sched_jitter: None,
            media: None,
            net_path: None,
            baricbench: None,
            primitive_errors: Vec::new(),
            receipt: ResourceBudgetReceipt {
                wall_time_ms: 40,
                temp_disk_bytes_written: 4096,
                temp_files_unlinked: true,
                outbound_net_bytes_est: 0,
                peak_rss_kib: 2048,
                inbound_ports_opened: 0,
                circuit_breaker_tripped: None,
                execution_digest: None,
                ..Default::default()
            },
            captured_at_unix: None,
            source_frame_seq: None,
            telemetry_during_sweep: None,
            execution_state: None,
        });
        let measured_capped_out = render_report(&throttled, ShareFormat::Terminal);
        assert!(
            measured_capped_out.contains("Dev/HMR=CONDITIONAL"),
            "0.5-core cgroup quota with measured Track B must keep Dev/HMR CONDITIONAL, got:\n{measured_capped_out}"
        );
    }

    #[test]
    fn renders_three_synthetic_net_quality_proof_tiers_and_unidirectional_yabs_unmistakably() {
        use baric_core::{
            NetQualityEvaluationSummary,
            net_measure::{
                ExecutionScope, IpFamily as NmIpFamily, TransferDirection, UrlScheme,
                method::ids,
                quality::{
                    DigestVerdict, MeasurementIdentity, TransferNonce, TransferPhase,
                    TransferTiming, UploadReceipt, VerifiedTransfer, evaluate_directional_window,
                    evaluate_download_transfer, evaluate_upload_transfer,
                },
            },
            translate_yabs_json,
        };

        let mut rep = collect_passive_evidence("net-quality-card-node", 5);

        // 1. `concurrent-calls-one-clock`: 4.00 Mbps integrity-verified window goodput
        let ident = MeasurementIdentity::new(
            ids::HTTP_DOWNLOAD_GOODPUT_V1,
            ExecutionScope::HostDirect,
            UrlScheme::Https,
            NmIpFamily::Ipv4,
            "fixture-500k",
        )
        .with_observed_family(Some(NmIpFamily::Ipv4))
        .with_expected_bytes(Some(500_000))
        .with_serving_pop(Some("SIN"));
        let win = evaluate_directional_window(
            TransferDirection::Down,
            0,
            2_000,
            &ident,
            &ident,
            &[
                VerifiedTransfer::verify_download(
                    "w",
                    TransferPhase::Warmup,
                    TransferTiming::new(-400, -100),
                    200,
                    true,
                    100_000,
                    100_000,
                    DigestVerdict::Match,
                ),
                VerifiedTransfer::verify_download(
                    "a",
                    TransferPhase::Measured,
                    TransferTiming::new(0, 2_000),
                    200,
                    true,
                    500_000,
                    500_000,
                    DigestVerdict::Match,
                ),
                VerifiedTransfer::verify_download(
                    "b",
                    TransferPhase::Measured,
                    TransferTiming::new(0, 2_000),
                    200,
                    true,
                    500_000,
                    500_000,
                    DigestVerdict::Match,
                ),
            ],
        );
        rep.attach_net_quality_evaluation(NetQualityEvaluationSummary::from_directional_window(
            "concurrent-calls-one-clock",
            &win,
            None,
        ));

        // 2. `length-only-is-useful`: 33.554432 Mbps diagnostic single-call rate, unverified goodput
        let lcc_eval = evaluate_download_transfer(
            200,
            true,
            1_048_576,
            1_048_576,
            DigestVerdict::Unavailable,
            Some(250),
        );
        rep.attach_net_quality_evaluation(NetQualityEvaluationSummary::from_single_transfer(
            "length-only-is-useful",
            &lcc_eval,
            Some(250),
            None,
        ));

        // 3. `receiver-reports-less`: 0 B credited, rejected upload receipt mismatch
        let nonce = TransferNonce::new("up-less-01");
        let short_receipt =
            UploadReceipt::bound(nonce.clone(), 3_145_728, DigestVerdict::Unavailable);
        let rej_eval = evaluate_upload_transfer(&nonce, 200, 4_194_304, Some(&short_receipt), None);
        rep.attach_net_quality_evaluation(NetQualityEvaluationSummary::from_single_transfer(
            "receiver-reports-less",
            &rej_eval,
            None,
            Some("sent=4194304 B vs receipt=3145728 B".to_string()),
        ));

        // 4. Unidirectional YABS iperf3 (tx=940 Mbps, rx="busy" -> None) must NEVER render rx=0 Mbps
        let (_, yabs_unidir) = translate_yabs_json(
            r#"{"version":"v2025-04-20","iperf":[{"loc":"Clouvider London","send":"940 Mbits/sec","recv":"busy"}]}"#,
            None,
            1_735_000_000,
        )
        .unwrap();
        assert_eq!(yabs_unidir.peak_iperf_send_mbps, Some(940.0));
        assert_eq!(yabs_unidir.peak_iperf_recv_mbps, None);
        rep.attach_yabs_compat(yabs_unidir);

        for fmt in [
            ShareFormat::Markdown,
            ShareFormat::NodeSeek,
            ShareFormat::LowEndTalk,
            ShareFormat::Terminal,
        ] {
            let rendered = render_report(&rep, fmt);
            assert!(
                rendered.contains("concurrent-calls-one-clock")
                    && rendered.contains("VERIFIED_WINDOW_GOODPUT 4.00 Mbps")
                    && rendered.contains("credited=1000000 B / observed=1100000 B"),
                "missing verified window goodput card in {fmt:?}:
{rendered}"
            );
            assert!(
                rendered.contains("length-only-is-useful")
                    && rendered.contains("UNVERIFIED_LENGTH_CHECKED_CALL")
                    && rendered.contains("verified_goodput=unverified (no_independent_digest)")
                    && rendered.contains("length_checked_call=33.55 Mbps")
                    && rendered.contains("credited=0 B / observed=1048576 B"),
                "missing unverified length-checked call distinction in {fmt:?}:
{rendered}"
            );
            assert!(
                rendered.contains("receiver-reports-less")
                    && rendered.contains("PROOF_REJECTED")
                    && rendered.contains("receiver_length_mismatch")
                    && rendered.contains("credited=0 B / observed=4194304 B"),
                "missing rejected partial upload card in {fmt:?}:
{rendered}"
            );
            assert!(
                rendered.contains("iperf3 peak tx=940 Mbps / rx=unmeasured")
                    && !rendered.contains("rx=0 Mbps"),
                "unidirectional YABS iperf3 must never render 0 Mbps in {fmt:?}:
{rendered}"
            );
        }
    }
}
