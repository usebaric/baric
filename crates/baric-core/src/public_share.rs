//! Client-side public share field allowlist and PII/IP/path/hostname scrubber (`ADR-0004 §2.4`).
//!
//! Applied BEFORE any TLS serialization on Plane D (`baric publish` / `--publish`) so raw
//! `node_id` / FQDNs, kernel `boot_id` UUIDs, user home/project mount paths (`/home/<user>/...`),
//! device-mapper/LUKS volume names, container cgroup hashes (both top-level `telemetry` and nested
//! `benchmarks.telemetry_during_sweep`), and IPv4/IPv6 literals (including nested
//! `net_posture.cn_return_routes[*].hops[*].hop_ip` and transport error details) never leave
//! the user's machine.

use crate::attribution::Finding;
use crate::bench::DirectIoMode;
use crate::inventory::{HostInventory, StorageMountInfo};
use crate::net_posture::NetPostureReport;
use crate::protocol::{BaricBundleV1, fnv1a64_hex};
use crate::telemetry::PressureTelemetry;
use crate::yabs::redact_yabs_public_text;
use crate::{EvidenceReport, TriState};

pub const PUBLIC_SHARE_ALLOWLIST_VERSION: &str = "baric.public_share.v1";
pub const PUBLIC_REDACTED_HOST_ID: &str = "redacted-host";
pub const PUBLIC_REDACTED_SESSION_ID: &str = "public-share";
pub const PUBLIC_REDACTED_BOOT_ID: &str = "boot-redacted";

const SAFE_SYSTEM_MOUNT_POINTS: &[&str] = &[
    "/",
    "/var",
    "/var/lib",
    "/var/lib/docker",
    "/var/lib/containers",
    "/var/lib/postgresql",
    "/var/lib/mysql",
    "/var/lib/mariadb",
    "/var/lib/redis",
    "/srv",
    "/opt",
    "/data",
    "/tmp",
    "/run",
    "/boot",
];

/// Enum discriminant and schema identifier object keys whose values must not be altered when
/// recursively scrubbing arbitrary nested JSON text leaves.
const PROTECTED_JSON_ENUM_KEYS: &[&str] = &[
    "schema_version",
    "status",
    "state",
    "family",
    "carrier",
    "tier",
    "body_coverage",
    "method_id",
    "rule_version",
    "execution_phase",
    "playability_status",
];

fn is_safe_system_mount_point(mp: &str) -> bool {
    let trimmed = mp.trim();
    if trimmed == "/" {
        return true;
    }
    let norm = trimmed.trim_end_matches('/');
    SAFE_SYSTEM_MOUNT_POINTS.contains(&norm)
}

fn has_dir_prefix(path: &str, prefix: &str) -> bool {
    let norm = path.trim().trim_end_matches('/');
    norm == prefix || (norm.starts_with(prefix) && norm.as_bytes().get(prefix.len()) == Some(&b'/'))
}

fn collect_sensitive_host_tokens(
    node_id: &str,
    inv: &HostInventory,
    extra_tokens: &mut Vec<String>,
) {
    let nid = node_id.trim();
    if !nid.is_empty() && nid != "local-node" && nid != PUBLIC_REDACTED_HOST_ID {
        extra_tokens.push(nid.to_string());
    }
    for m in &inv.mounts {
        let mp = m.mount_point.trim();
        if !mp.is_empty() && !is_safe_system_mount_point(mp) {
            extra_tokens.push(mp.to_string());
            for seg in mp.split('/') {
                let s = seg.trim();
                if s.len() >= 4
                    && !matches!(
                        s,
                        "home"
                            | "Users"
                            | "data"
                            | "mnt"
                            | "media"
                            | "var"
                            | "lib"
                            | "srv"
                            | "opt"
                            | "root"
                    )
                {
                    extra_tokens.push(s.to_string());
                }
            }
        }
        let dev = m.device.trim();
        if !dev.is_empty()
            && !matches!(
                dev,
                "overlay" | "tmpfs" | "ramfs" | "devtmpfs" | "zfs" | "sysfs" | "proc"
            )
        {
            extra_tokens.push(dev.to_string());
            if let Some(last) = dev.rsplit('/').next()
                && last.len() >= 4
                && !last.starts_with("vda")
                && !last.starts_with("sda")
                && !last.starts_with("nvme0n1")
            {
                extra_tokens.push(last.to_string());
            }
        }
    }
    extra_tokens.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
    extra_tokens.dedup();
}

fn scrub_string_with_tokens(raw: &str, tokens: &[String]) -> String {
    let mut out = redact_yabs_public_text(raw);
    for tok in tokens {
        if !tok.is_empty() && out.contains(tok) {
            out = out.replace(tok, "[REDACTED]");
        }
    }
    out
}

fn scrub_json_value_strings(val: &mut serde_json::Value, tokens: &[String]) {
    match val {
        serde_json::Value::String(s) => {
            *s = scrub_string_with_tokens(s, tokens);
        }
        serde_json::Value::Array(arr) => {
            for item in arr {
                scrub_json_value_strings(item, tokens);
            }
        }
        serde_json::Value::Object(map) => {
            for (k, v) in map.iter_mut() {
                if PROTECTED_JSON_ENUM_KEYS.contains(&k.as_str()) {
                    continue;
                }
                scrub_json_value_strings(v, tokens);
            }
        }
        _ => {}
    }
}

fn sanitize_mounts_allowlist(mounts: &[StorageMountInfo]) -> Vec<StorageMountInfo> {
    mounts
        .iter()
        .enumerate()
        .map(|(idx, m)| {
            let safe_mp = if is_safe_system_mount_point(&m.mount_point) {
                let trimmed = m.mount_point.trim();
                if trimmed == "/" {
                    "/".to_string()
                } else {
                    trimmed.trim_end_matches('/').to_string()
                }
            } else if StorageMountInfo::is_non_persistent_mount_point(&m.mount_point) {
                format!("/run/redacted-ephemeral-{idx}")
            } else if has_dir_prefix(&m.mount_point, "/var/lib") {
                format!("/var/lib/redacted-mount-{idx}")
            } else if has_dir_prefix(&m.mount_point, "/data")
                || has_dir_prefix(&m.mount_point, "/srv")
            {
                format!("/data/redacted-mount-{idx}")
            } else {
                format!("/mnt/redacted-mount-{idx}")
            };

            let dev_lower = m.device.trim().to_ascii_lowercase();
            let safe_dev = if StorageMountInfo::is_ephemeral_or_memory_fs(&m.fs_type)
                || dev_lower == "overlay"
                || dev_lower == "tmpfs"
            {
                "virtual-fs".to_string()
            } else if m.is_network_or_fuse || StorageMountInfo::is_db_unsafe_fs(&m.fs_type) {
                format!("remote-fs-{idx}")
            } else {
                format!("/dev/block-{idx}")
            };

            StorageMountInfo {
                mount_point: safe_mp,
                device: safe_dev,
                fs_type: m.fs_type.clone(),
                total_bytes: m.total_bytes,
                avail_bytes: m.avail_bytes,
                inodes_total: m.inodes_total,
                inodes_avail: m.inodes_avail,
                rotational: m.rotational.clone(),
                is_network_or_fuse: m.is_network_or_fuse,
            }
        })
        .collect()
}

fn sanitize_inventory_allowlist(inv: &HostInventory, tokens: &[String]) -> HostInventory {
    let mut out = inv.clone();
    out.os.distro_pretty_name = scrub_string_with_tokens(&out.os.distro_pretty_name, tokens);
    out.os.kernel_release = scrub_string_with_tokens(&out.os.kernel_release, tokens);
    if let Some(ref mut prod) = out.virt.dmi_product {
        *prod = scrub_string_with_tokens(prod, tokens);
    }
    if let Some(ref mut vend) = out.virt.dmi_vendor {
        *vend = scrub_string_with_tokens(vend, tokens);
    }
    out.mounts = sanitize_mounts_allowlist(&inv.mounts);
    out
}

fn sanitize_telemetry(tel: &mut PressureTelemetry) {
    tel.cgroup.cgroup_path = "/redacted.slice".to_string();
    if let Some(ref mut disk) = tel.primary_disk {
        disk.device = "block0".to_string();
    }
}

fn sanitize_direct_io_mode(mode: &mut DirectIoMode, tokens: &[String]) {
    if let DirectIoMode::PageCacheFallback { reason } = mode {
        *reason = scrub_string_with_tokens(reason, tokens);
    }
}

fn sanitize_net_posture(np: &mut NetPostureReport, tokens: &[String]) {
    np.node_id = PUBLIC_REDACTED_HOST_ID.to_string();
    for route in &mut np.cn_return_routes {
        route.target_label = scrub_string_with_tokens(&route.target_label, tokens);
        if let Some(ref mut status) = route.execution_status {
            *status = scrub_string_with_tokens(status, tokens);
        }
        // Strip raw traceroute/ICMP hop IPs (including private gateway and transit router addresses)
        // before public upload; only hop TTL, RTT, ASN, and redacted backbone tier signature remain.
        for hop in &mut route.hops {
            hop.hop_ip = None;
        }
        match &mut route.verdict {
            TriState::Observed { value } => {
                value.matched_signature =
                    scrub_string_with_tokens(&value.matched_signature, tokens);
            }
            TriState::Unknown { reason } | TriState::Unsupported { reason } => {
                *reason = scrub_string_with_tokens(reason, tokens);
            }
        }
    }

    // Scrub any free-text transport error / detail / hint strings inside dual-stack endpoint probes
    if let Ok(mut as_val) = serde_json::to_value(&*np) {
        scrub_json_value_strings(&mut as_val, tokens);
        if let Ok(mut scrubbed_np) = serde_json::from_value::<NetPostureReport>(as_val) {
            scrubbed_np.node_id = PUBLIC_REDACTED_HOST_ID.to_string();
            for route in &mut scrubbed_np.cn_return_routes {
                for hop in &mut route.hops {
                    hop.hop_ip = None;
                }
            }
            *np = scrubbed_np;
        }
    }
}

/// Replaces a free-text benchmark primitive error (`"<primitive>: <raw detail>"`) with its stable
/// reason code for the public projection: the failing primitive name is diagnostic-safe and
/// preserved, while raw detail (which may embed serials, presigned URLs, or host paths) is omitted.
fn public_primitive_error_code(raw: &str) -> String {
    let head = raw.split(':').next().unwrap_or("").trim();
    let code = if head.len() <= 32
        && head.bytes().next().is_some_and(|b| b.is_ascii_lowercase())
        && head
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
    {
        head
    } else {
        "error"
    };
    format!("{code}: [detail redacted for public share]")
}

fn sanitize_finding(f: &Finding, tokens: &[String]) -> Finding {
    let is_primitive_failed = f.rule_id == "ATTR-BENCH-PRIMITIVE-FAILED";
    Finding {
        rule_id: f.rule_id.clone(),
        severity: f.severity,
        scope: f.scope.clone(),
        title: scrub_string_with_tokens(&f.title, tokens),
        observed_evidence: f
            .observed_evidence
            .iter()
            .map(|s| {
                if is_primitive_failed {
                    public_primitive_error_code(s)
                } else {
                    scrub_string_with_tokens(s, tokens)
                }
            })
            .collect(),
        missing_evidence: f
            .missing_evidence
            .iter()
            .map(|s| scrub_string_with_tokens(s, tokens))
            .collect(),
        reversible_next_step: scrub_string_with_tokens(&f.reversible_next_step, tokens),
    }
}

/// Applies client-side public share field allowlist and PII/IP/path/hostname scrubbing to a `report.v1`.
#[must_use]
pub fn sanitize_report_for_public_share(report: &EvidenceReport) -> EvidenceReport {
    let mut tokens = Vec::new();
    collect_sensitive_host_tokens(&report.node_id, &report.inventory, &mut tokens);
    sanitize_report_with_tokens(report, &tokens)
}

fn sanitize_report_with_tokens(report: &EvidenceReport, tokens: &[String]) -> EvidenceReport {
    let mut out = report.clone();
    out.node_id = PUBLIC_REDACTED_HOST_ID.to_string();
    out.inventory = sanitize_inventory_allowlist(&report.inventory, tokens);
    sanitize_telemetry(&mut out.telemetry);

    if let Some(ref mut bm) = out.benchmarks {
        if let Some(ref mut sweep_tel) = bm.telemetry_during_sweep {
            sanitize_telemetry(sweep_tel);
        }
        if let Some(ref mut tx) = bm.tx_storage {
            sanitize_direct_io_mode(&mut tx.read_io_mode, tokens);
            if let Some(ref mut qos) = tx.qos_ceiling {
                sanitize_direct_io_mode(&mut qos.io_mode, tokens);
            }
            if let Some(ref mut audit) = tx.ruw_audit {
                audit.writer_exit_reason =
                    scrub_string_with_tokens(&audit.writer_exit_reason, tokens);
                for reason in &mut audit.exclusion_reasons {
                    *reason = scrub_string_with_tokens(reason, tokens);
                }
            }
        }
        if let Some(ref mut md) = bm.media {
            md.hw_accel_summary = scrub_string_with_tokens(&md.hw_accel_summary, tokens);
        }
        if let Some(ref mut np_bench) = bm.net_path {
            for target in &mut np_bench.targets {
                target.name = scrub_string_with_tokens(&target.name, tokens);
                target.endpoint = scrub_string_with_tokens(&target.endpoint, tokens);
            }
        }
        for val in bm.primitive_errors.iter_mut() {
            *val = public_primitive_error_code(val);
        }
        if let Some(ref mut cb) = bm.receipt.circuit_breaker_tripped {
            *cb = scrub_string_with_tokens(cb, tokens);
        }
        if let Some(ref mut bb) = bm.baricbench {
            for gate in &mut bb.capability_gates {
                gate.summary = scrub_string_with_tokens(&gate.summary, tokens);
                gate.observed_evidence = gate
                    .observed_evidence
                    .iter()
                    .map(|e| scrub_string_with_tokens(e, tokens))
                    .collect();
            }
        }
    }

    if let Some(ref mut np) = out.net_posture {
        sanitize_net_posture(np, tokens);
    }

    if let Some(ref mut prov) = out.section_provenance {
        for entry in [
            &mut prov.inventory,
            &mut prov.telemetry,
            &mut prov.benchmarks,
            &mut prov.net_posture,
        ]
        .into_iter()
        .flatten()
        {
            entry.node_id = PUBLIC_REDACTED_HOST_ID.to_string();
            if entry.boot_id.is_some() {
                entry.boot_id = Some(PUBLIC_REDACTED_BOOT_ID.to_string());
            }
        }
    }

    out.findings = out
        .findings
        .iter()
        .map(|f| sanitize_finding(f, tokens))
        .collect();

    if let Some(ref mut origin) = out.projection_origin {
        origin.session_id = PUBLIC_REDACTED_SESSION_ID.to_string();
        origin.historical_longitudinal_findings = origin
            .historical_longitudinal_findings
            .iter()
            .map(|f| sanitize_finding(f, tokens))
            .collect();
    }

    for eval in &mut out.net_quality_evaluations {
        eval.label = scrub_string_with_tokens(&eval.label, tokens);
        if let Some(ref mut reason) = eval.non_claim_or_rejection_reason {
            *reason = scrub_string_with_tokens(reason, tokens);
        }
        if let Some(ref mut pop) = eval.serving_pop {
            *pop = scrub_string_with_tokens(pop, tokens);
        }
    }

    out.net_quality_receipts = out
        .net_quality_receipts
        .iter()
        .map(|r| r.redacted_for_persistence())
        .collect();

    if let Some(ref mut yabs) = out.yabs_compat {
        if let Some(ref mut ts) = yabs.captured_time_raw {
            *ts = scrub_string_with_tokens(ts, tokens);
        }
        for tgt in &mut yabs.iperf_targets {
            tgt.provider = scrub_string_with_tokens(&tgt.provider, tokens);
            tgt.location = scrub_string_with_tokens(&tgt.location, tokens);
        }
    }

    out
}

/// Applies client-side public share field allowlist and PII/IP/path/hostname scrubbing to a `baric.bundle.v1`,
/// recomputing canonical `bundle_digest_fnv64` so the redacted snapshot remains independently verifiable.
pub fn sanitize_bundle_for_public_share(bundle: &BaricBundleV1) -> Result<BaricBundleV1, String> {
    let mut tokens = Vec::new();
    collect_sensitive_host_tokens(&bundle.node_id, &bundle.fingerprint.inventory, &mut tokens);
    collect_sensitive_host_tokens(
        &bundle.latest_report.node_id,
        &bundle.latest_report.inventory,
        &mut tokens,
    );
    if !bundle.session_id.trim().is_empty() && bundle.session_id != "default" {
        tokens.push(bundle.session_id.clone());
    }
    if let Some(ref bid) = bundle.fingerprint.boot_id
        && !bid.trim().is_empty()
    {
        tokens.push(bid.clone());
    }
    tokens.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
    tokens.dedup();

    let mut out = bundle.clone();
    out.node_id = PUBLIC_REDACTED_HOST_ID.to_string();
    out.session_id = PUBLIC_REDACTED_SESSION_ID.to_string();
    out.fingerprint.node_id = PUBLIC_REDACTED_HOST_ID.to_string();
    if out.fingerprint.boot_id.is_some() {
        out.fingerprint.boot_id = Some(PUBLIC_REDACTED_BOOT_ID.to_string());
    }
    out.fingerprint.inventory = sanitize_inventory_allowlist(&out.fingerprint.inventory, &tokens);
    if out.watch_summary.active_boot_id.is_some() {
        out.watch_summary.active_boot_id = Some(PUBLIC_REDACTED_BOOT_ID.to_string());
    }

    out.latest_report = sanitize_report_with_tokens(&out.latest_report, &tokens);
    if let Some(ref mut np) = out.latest_net_posture {
        sanitize_net_posture(np, &tokens);
    }
    out.longitudinal_findings = out
        .longitudinal_findings
        .iter()
        .map(|f| sanitize_finding(f, &tokens))
        .collect();

    if let Some(ref mut dqa) = out.deployment_quality {
        dqa.rationale = dqa
            .rationale
            .iter()
            .map(|s| scrub_string_with_tokens(s, &tokens))
            .collect();
        dqa.diagnostic_summary.what_was_observed = dqa
            .diagnostic_summary
            .what_was_observed
            .iter()
            .map(|s| scrub_string_with_tokens(s, &tokens))
            .collect();
        dqa.diagnostic_summary.baseline_and_reference_changes = dqa
            .diagnostic_summary
            .baseline_and_reference_changes
            .iter()
            .map(|s| scrub_string_with_tokens(s, &tokens))
            .collect();
        dqa.diagnostic_summary.technical_next_steps = dqa
            .diagnostic_summary
            .technical_next_steps
            .iter()
            .map(|s| scrub_string_with_tokens(s, &tokens))
            .collect();
    }

    out.source_bundle_digest_fnv64 = None;
    out.bundle_digest_fnv64.clear();
    let canonical_bytes = serde_json::to_vec(&out)
        .map_err(|e| format!("failed to serialize redacted public share bundle: {e}"))?;
    out.bundle_digest_fnv64 = fnv1a64_hex(&canonical_bytes);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bench::BenchmarkSuiteResult;
    use crate::inventory::{
        CgroupGeneration, CpuInventory, CpuIsaFlags, MediaAcceleratorInventory, MemoryInventory,
        NetworkPosture, OsPosture, VirtDetectionEvidence, VirtKind,
    };
    use crate::net_posture::{
        CnBackboneVerdict, CnCarrier, CnCarrierRouteProbe, CnRouteTier, DualStackEndpointReport,
        FamilyEndpointProbe, IpFamily, RedditAnonVerdict, RouteHopObservation,
    };
    use crate::protocol::{HostFingerprintV1, WatchWindowSummary};
    use crate::telemetry::DiskDeviceCounters;

    fn build_fixture_report() -> EvidenceReport {
        let inv = HostInventory {
            os: OsPosture {
                distro_pretty_name: "Ubuntu 24.04 on db01.alice.corp".to_string(),
                kernel_release: "6.8.0-generic".to_string(),
                uptime_secs: TriState::observed(3600),
                running_unprivileged: true,
            },
            virt: VirtDetectionEvidence {
                virt_kind: VirtKind::Kvm,
                dmi_product: Some("QEMU".to_string()),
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
                cache_size_kib: Some(32768),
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
                    x86_abi_flags_captured: true,
                    ..Default::default()
                },
            },
            memory: MemoryInventory {
                mem_total_kib: TriState::observed(4 * 1024 * 1024),
                mem_available_kib: TriState::observed(3 * 1024 * 1024),
                swap_total_kib: TriState::observed(1024 * 1024),
                swap_free_kib: TriState::observed(1024 * 1024),
                zram_devices_present: false,
                swappiness: TriState::observed(60),
                transparent_hugepage: TriState::observed("madvise".to_string()),
            },
            mounts: vec![
                StorageMountInfo {
                    mount_point: "/".to_string(),
                    device: "/dev/vda1".to_string(),
                    fs_type: "ext4".to_string(),
                    total_bytes: 80 * 1024 * 1024 * 1024,
                    avail_bytes: 50 * 1024 * 1024 * 1024,
                    inodes_total: 1_000_000,
                    inodes_avail: 900_000,
                    rotational: TriState::observed(false),
                    is_network_or_fuse: false,
                },
                StorageMountInfo {
                    mount_point: "/home/alice_sre/secret_pg".to_string(),
                    device: "/dev/mapper/luks-alice-secret".to_string(),
                    fs_type: "ext4".to_string(),
                    total_bytes: 40 * 1024 * 1024 * 1024,
                    avail_bytes: 20 * 1024 * 1024 * 1024,
                    inodes_total: 1_000_000,
                    inodes_avail: 900_000,
                    rotational: TriState::observed(false),
                    is_network_or_fuse: false,
                },
            ],
            media: MediaAcceleratorInventory::default(),
            network: NetworkPosture {
                ipv4_present: true,
                ipv6_global_present: false,
                default_mtu: Some(1500),
                tcp_congestion_control: TriState::observed("bbr".to_string()),
                default_qdisc: TriState::observed("fq".to_string()),
                tcp_fastopen: TriState::unknown("guest"),
                conntrack_utilization_pct: TriState::unknown("guest"),
                configured_dns_count: TriState::observed(1),
            },
            runtime_sandbox: None,
            dev_limits: None,
            edge_transport: None,
        };

        let mut tel = PressureTelemetry::unmeasured("fixture");
        tel.cgroup.cgroup_path =
            "/user.slice/user-1000.slice/docker-secret-cnt99.scope".to_string();
        tel.primary_disk = Some(DiskDeviceCounters {
            device: "dm-alice-luks99".to_string(),
            reads_completed: 10,
            writes_completed: 20,
            read_bytes: 40960,
            write_bytes: 81920,
            io_in_progress: 0,
            io_time_ms: 5,
            weighted_io_time_ms: 5,
        });

        let suite = BenchmarkSuiteResult {
            telemetry_during_sweep: Some(tel.clone()),
            ..Default::default()
        };

        let mut rep = EvidenceReport::new("db01.alice.corp", 1_765_548_000, inv, tel, Some(suite));
        rep.net_posture = Some(NetPostureReport {
            schema_version: NetPostureReport::SCHEMA_VERSION.to_string(),
            node_id: "db01.alice.corp".to_string(),
            captured_at_unix: 1_765_548_000,
            reddit_anon: Some(DualStackEndpointReport {
                endpoint_id: "reddit_anon".to_string(),
                ipv4: Some(FamilyEndpointProbe::new(
                    IpFamily::Ipv4,
                    None,
                    None,
                    RedditAnonVerdict::Unreachable {
                        reason: "connect from 10.0.0.12 to 151.101.1.140 failed".to_string(),
                    },
                )),
                ipv6: None,
                split_stack_hint: None,
            }),
            gemini_api: None,
            openai_api: None,
            chatgpt_codex: None,
            anthropic_api: None,
            youtube_innertube: None,
            http3_quic_targets: vec![],
            cn_return_routes: vec![CnCarrierRouteProbe {
                carrier: CnCarrier::ChinaTelecom,
                target_label: "CT Shanghai".to_string(),
                execution_status: Some("probed via 10.77.66.1".to_string()),
                hops: vec![
                    RouteHopObservation {
                        ttl: 1,
                        hop_ip: Some("10.0.0.1".to_string()),
                        rtt_us: Some(450),
                        asn: None,
                    },
                    RouteHopObservation {
                        ttl: 7,
                        hop_ip: Some("59.43.187.21".to_string()),
                        rtt_us: Some(34_200),
                        asn: Some(4809),
                    },
                ],
                verdict: TriState::observed(CnBackboneVerdict {
                    tier: CnRouteTier::Cn2Gia,
                    matched_signature: "AS4809 (59.43.x.x) at TTL 7".to_string(),
                    border_ttl: 7,
                    border_rtt_us: Some(34_200),
                }),
            }],
            active_feature_flags: vec![],
            gated_probes: vec![],
            outbound_net_bytes_est: 512,
        });
        rep
    }

    #[test]
    fn redacts_nested_sweep_telemetry_and_cn_route_hop_ips_in_report_and_bundle() {
        let rep = build_fixture_report();
        let clean_rep = sanitize_report_for_public_share(&rep);
        let serialized_rep = serde_json::to_string(&clean_rep).expect("serialize clean report");

        for forbidden in [
            "db01.alice.corp",
            "alice_sre",
            "secret_pg",
            "luks-alice-secret",
            "docker-secret-cnt99",
            "dm-alice-luks99",
            "10.0.0.1",
            "10.0.0.12",
            "151.101.1.140",
            "59.43.187.21",
            "10.77.66.1",
        ] {
            assert!(
                !serialized_rep.contains(forbidden),
                "sanitized report leaked '{forbidden}' in: {serialized_rep}"
            );
        }

        let sweep_tel = clean_rep
            .benchmarks
            .as_ref()
            .and_then(|b| b.telemetry_during_sweep.as_ref())
            .expect("sweep telemetry preserved");
        assert_eq!(sweep_tel.cgroup.cgroup_path, "/redacted.slice");
        assert_eq!(
            sweep_tel.primary_disk.as_ref().map(|d| d.device.as_str()),
            Some("block0")
        );

        let route_hops = &clean_rep.net_posture.as_ref().unwrap().cn_return_routes[0].hops;
        assert!(route_hops.iter().all(|h| h.hop_ip.is_none()));
        assert_eq!(route_hops[1].asn, Some(4809));

        // Bundle sanitizer must also scrub `latest_net_posture` and recompute canonical digest
        let bundle = BaricBundleV1 {
            schema_version: BaricBundleV1::SCHEMA_VERSION.to_string(),
            session_id: "alice-priv-sess-01".to_string(),
            node_id: "db01.alice.corp".to_string(),
            synthesized_at_unix: 1_765_548_100,
            source_bundle_digest_fnv64: None,
            bundle_digest_fnv64: "0000000000000000".to_string(),
            fingerprint: HostFingerprintV1 {
                schema_version: HostFingerprintV1::SCHEMA_VERSION.to_string(),
                node_id: "db01.alice.corp".to_string(),
                captured_at_unix: 1_765_548_000,
                boot_id: Some("boot-secret-uuid-9988".to_string()),
                inventory: rep.inventory.clone(),
            },
            watch_summary: WatchWindowSummary {
                total_frames: 1,
                pressure_samples: 1,
                sweep_samples: 1,
                skipped_sweep_samples: 0,
                first_unix: 1_765_548_000,
                last_unix: 1_765_548_000,
                span_secs: 0,
                distinct_boot_ids: 1,
                retained_first_seq: 1,
                retained_last_seq: 1,
                journal_compacted: false,
                dropped_seq_frames: 0,
                clock_regression_observed: false,
                boot_continuity_unknown: false,
                active_boot_id: Some("boot-secret-uuid-9988".to_string()),
                active_boot_first_unix: Some(1_765_548_000),
                active_boot_last_unix: Some(1_765_548_000),
                steal_coverage: None,
                io_psi_coverage: None,
                fdatasync_coverage: None,
                cpu_steal_pct: None,
                cpu_psi_pct: None,
                io_psi_full_pct: None,
                fdatasync_p99_ms: None,
                active_boot_cpu_steal_pct: None,
                active_boot_cpu_psi_pct: None,
                active_boot_io_psi_full_pct: None,
                active_boot_fdatasync_p99_ms: None,
                peak_to_baseline_steal_delta_pct: None,
                peak_to_baseline_fsync_ratio: None,
            },
            deployment_quality: None,
            latest_report: rep.clone(),
            latest_net_posture: rep.net_posture.clone(),
            longitudinal_findings: vec![],
        };

        let clean_bundle = sanitize_bundle_for_public_share(&bundle).expect("sanitize bundle");
        let serialized_bun = serde_json::to_string(&clean_bundle).expect("serialize clean bundle");
        for forbidden in [
            "db01.alice.corp",
            "alice-priv-sess-01",
            "boot-secret-uuid-9988",
            "docker-secret-cnt99",
            "dm-alice-luks99",
            "10.0.0.1",
            "59.43.187.21",
            "10.77.66.1",
        ] {
            assert!(
                !serialized_bun.contains(forbidden),
                "sanitized bundle leaked '{forbidden}'"
            );
        }
        assert!(
            clean_bundle
                .latest_net_posture
                .as_ref()
                .unwrap()
                .cn_return_routes[0]
                .hops
                .iter()
                .all(|h| h.hop_ip.is_none())
        );
    }

    #[test]
    fn replaces_primitive_error_details_with_reason_codes_and_scrubs_serial_query_markers() {
        let mut rep = build_fixture_report();
        let bm = rep.benchmarks.as_mut().unwrap();
        bm.primitive_errors = vec![
            "tx_storage: adapter serial=DEMO016LAB008 offline".to_string(),
            "net_path: download https://example.invalid/data?token=example-only-016 failed"
                .to_string(),
            "Opaque non-prefixed failure blob".to_string(),
        ];
        rep.findings.push(Finding {
            rule_id: "ATTR-BENCH-PRIMITIVE-FAILED".to_string(),
            severity: crate::attribution::FindingSeverity::Warning,
            scope: "benchmark_execution".to_string(),
            title: "3 active micro-benchmark primitive(s) failed".to_string(),
            observed_evidence: vec![
                "tx_storage: adapter serial=DEMO016LAB008 offline".to_string(),
                "net_path: download https://example.invalid/data?token=example-only-016 failed"
                    .to_string(),
            ],
            missing_evidence: vec![],
            reversible_next_step: "inspect dmesg".to_string(),
        });
        rep.findings.push(Finding {
            rule_id: "ATTR-TEST-FREETEXT".to_string(),
            severity: crate::attribution::FindingSeverity::Notice,
            scope: "diag".to_string(),
            title: "diag serial DEMO016LAB008 seen".to_string(),
            observed_evidence: vec![
                "probe https://example.invalid/p?token=example-only-016".to_string(),
            ],
            missing_evidence: vec![],
            reversible_next_step: "none".to_string(),
        });

        let clean = sanitize_report_for_public_share(&rep);
        let bm_clean = clean.benchmarks.as_ref().unwrap();
        assert_eq!(
            bm_clean.primitive_errors,
            vec![
                "tx_storage: [detail redacted for public share]".to_string(),
                "net_path: [detail redacted for public share]".to_string(),
                "error: [detail redacted for public share]".to_string(),
            ]
        );

        let failed_finding = clean
            .findings
            .iter()
            .find(|f| f.rule_id == "ATTR-BENCH-PRIMITIVE-FAILED")
            .expect("primitive-failed finding preserved");
        assert_eq!(
            failed_finding.observed_evidence,
            vec![
                "tx_storage: [detail redacted for public share]".to_string(),
                "net_path: [detail redacted for public share]".to_string(),
            ]
        );

        // Generic free-text findings are scrubbed by the shared text rules (serial-like
        // uppercase tokens & URL query values never survive), not structurally rewritten.
        let freetext = clean
            .findings
            .iter()
            .find(|f| f.rule_id == "ATTR-TEST-FREETEXT")
            .expect("freetext finding preserved");
        assert!(!freetext.title.contains("DEMO016LAB008"));
        assert!(!freetext.observed_evidence[0].contains("example-only-016"));
        assert!(freetext.observed_evidence[0].contains("https://example.invalid/p"));

        let serialized = serde_json::to_string(&clean).expect("serialize clean report");
        for forbidden in ["DEMO016LAB008", "example-only-016", "?token="] {
            assert!(
                !serialized.contains(forbidden),
                "sanitized report leaked '{forbidden}' in: {serialized}"
            );
        }
    }
}
