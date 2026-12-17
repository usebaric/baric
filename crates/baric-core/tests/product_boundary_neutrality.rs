//! Product-Boundary Neutrality Regression Suite (`P0` Product Direction Realignment).
//!
//! Invariant: Baric is an independent, neutral, reproducible server performance and operational
//! quality measurement tool — NEVER a consumer dispute/advocacy platform or commercial transaction
//! arbitration tool. Regardless of how severe host degradation is, how long the observation window
//! spans, or how complete the telemetry dataset is, Baric MUST NEVER emit commercial transaction
//! verdicts (`KEEP`, `REQUEST_MIGRATION`, `REFUND_NOW`, `KEEP_RENEW`, `CANCEL_DO_NOT_RENEW`, etc.),
//! refund applications, migration demands, contract-termination advice, or auto-generated dispute
//! support tickets.
//!
//! Instead, `DeploymentQualityAssessmentV1` (`baric.deployment_quality.v1`) strictly answers:
//!   1. What was empirically observed (`what_was_observed`)?
//!   2. What changed relative to historical baseline, reference environment, or target (`baseline_and_reference_changes`)?
//!   3. What technical methods can further verify, isolate, or improve behavior (`technical_next_steps`)?
//!
//! And historical `baric.bundle.v1` artifacts carrying legacy `refund_window_audit` / `ATTR-REFUND-AUDIT-*`
//! fields MUST deserialize cleanly while stripping legacy commercial verdicts and tickets on replay.

use baric_core::{
    BalloonAndVmstatTelemetry, BaricBundleV1, BenchmarkSuiteResult, CgroupGeneration,
    CgroupV2Telemetry, CpuAndThermalTelemetry, CpuInventory, CpuIsaFlags, DirectIoMode,
    HostInventory, JournalFramePayloadV1, JournalFrameV1, LatencyPercentiles,
    MediaAcceleratorInventory, MemoryInventory, NetworkPosture, OsPosture, PressureTelemetry,
    PsiMetric, PsiTelemetry, ResourceBudgetReceipt, StorageMountInfo, TriState, TxStorageBench,
    VirtDetectionEvidence, VirtKind, synthesize_bundle_from_frames_with_tz,
};

const BANNED_COMMERCIAL_SUBSTRINGS: &[&str] = &[
    "REFUND_NOW",
    "REQUEST_MIGRATION",
    "KEEP_RENEW",
    "KEEP_AND_RENEW",
    "REQUEST_MIGRATION_BEFORE_RENEWAL",
    "CANCEL_DO_NOT_RENEW",
    "CANCEL_BEFORE_RENEWAL",
    "DEMOTE_TO_EDGE_PROXY_OR_CANCEL",
    "ATTR-REFUND-AUDIT",
    "refund_window_audit",
    "baric.refund_audit.v1",
    "baric.renewal_radar.v1",
    "evidence_packet",
    "refund window",
    "full refund",
    "pro-rata refund",
    "process a refund",
    "file an immediate refund",
    "request host migration",
    "requesting node migration",
    "requesting host-node migration",
    "open a host-node migration ticket",
    "hello support team",
    "hello billing",
    "cancel instance",
    "do not renew",
    "退款",
    "退货",
    "维权",
    "客服团队您好",
    "财务与客服",
    "客服工单",
    "解约",
    "不建议续费",
    "申请迁移",
    "申请协助迁移",
    "热迁移更换母鸡",
    "更换母鸡",
];

fn assert_zero_commercial_disposition(serialized: &str, context: &str) {
    let lower = serialized.to_lowercase();
    for banned in BANNED_COMMERCIAL_SUBSTRINGS {
        let needle = banned.to_lowercase();
        assert!(
            !lower.contains(&needle),
            "[{context}] product-boundary violation: found banned commercial disposition token '{banned}' in:\n{serialized}"
        );
    }
}

fn catastrophic_host_inventory_with_nfs_root() -> HostInventory {
    HostInventory {
        os: OsPosture {
            distro_pretty_name: "Debian GNU/Linux 13 (trixie)".to_string(),
            kernel_release: "6.12.4-generic".to_string(),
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
            model_name: "AMD EPYC 7763 64-Core Processor".to_string(),
            vendor_id: "AuthenticAMD".to_string(),
            arch: "x86_64".to_string(),
            logical_cores: 2,
            physical_cores: Some(2),
            cache_size_kib: Some(16_384),
            cpuinfo_mhz: Some(2_450.0),
            scaling_cur_mhz: TriState::unknown("guest"),
            scaling_max_mhz: TriState::unknown("guest"),
            scaling_governor: TriState::unknown("guest"),
            isa_flags: CpuIsaFlags {
                aes_ni: false,
                avx: true,
                avx2: false,
                sse4_2: true,
                popcnt: true,
                bmi2: false,
                fma: false,
                x86_abi_flags_captured: true,
                cpu_features_captured: true,
                ..Default::default()
            },
        },
        memory: MemoryInventory {
            mem_total_kib: TriState::observed(2 * 1024 * 1024),
            mem_available_kib: TriState::observed(190 * 1024),
            swap_total_kib: TriState::observed(0),
            swap_free_kib: TriState::observed(0),
            zram_devices_present: false,
            swappiness: TriState::observed(60),
            transparent_hugepage: TriState::observed("madvise".to_string()),
        },
        mounts: vec![StorageMountInfo {
            mount_point: "/".to_string(),
            device: "10.0.0.5:/export/root".to_string(),
            fs_type: "nfs4".to_string(),
            total_bytes: 40 * 1024 * 1024 * 1024,
            avail_bytes: 8 * 1024 * 1024 * 1024,
            inodes_total: 2_000_000,
            inodes_avail: 1_500_000,
            rotational: TriState::unknown("nfs"),
            is_network_or_fuse: true,
        }],
        media: MediaAcceleratorInventory::default(),
        network: NetworkPosture {
            ipv4_present: true,
            ipv6_global_present: true,
            default_mtu: Some(1500),
            tcp_congestion_control: TriState::observed("bbr".to_string()),
            default_qdisc: TriState::observed("fq".to_string()),
            tcp_fastopen: TriState::observed(3),
            conntrack_utilization_pct: TriState::observed(2.0),
            configured_dns_count: TriState::observed(2),
        },
        runtime_sandbox: None,
        dev_limits: None,
        edge_transport: None,
    }
}

fn pressure_sample(steal_pct: f32, cpu_psi: f32, io_psi_full: f32) -> PressureTelemetry {
    PressureTelemetry {
        sample_window_ms: 500,
        psi: PsiTelemetry {
            cpu_some: TriState::observed(PsiMetric {
                avg10: cpu_psi,
                avg60: cpu_psi,
                avg300: cpu_psi,
                total_us: 100_000,
                window_stall_pct: Some(cpu_psi),
            }),
            mem_some: TriState::observed(PsiMetric::default()),
            mem_full: TriState::observed(PsiMetric::default()),
            io_some: TriState::observed(PsiMetric {
                avg10: io_psi_full,
                avg60: io_psi_full,
                avg300: io_psi_full,
                total_us: 200_000,
                window_stall_pct: Some(io_psi_full),
            }),
            io_full: TriState::observed(PsiMetric {
                avg10: io_psi_full,
                avg60: io_psi_full,
                avg300: io_psi_full,
                total_us: 180_000,
                window_stall_pct: Some(io_psi_full),
            }),
        },
        cgroup: CgroupV2Telemetry {
            cgroup_path: "/user.slice".to_string(),
            cpu_quota_cores: TriState::observed(None),
            cpu_nr_periods: TriState::observed(200),
            cpu_nr_throttled: TriState::observed(0),
            cpu_throttled_pct: TriState::observed(0.0),
            memory_max_bytes: TriState::observed(None),
            memory_high_events_local: TriState::observed(0),
            memory_oom_kill_local: TriState::observed(3),
            effective_ancestor_cpu_quota_cores: None,
            effective_ancestor_memory_max_bytes: None,
            cpuset_effective_cpus: None,
            ancestor_hierarchy_complete: Some(true),
            memory_high_events_window_delta: Some(0),
            memory_oom_kill_window_delta: Some(2),
        },
        balloon: BalloonAndVmstatTelemetry {
            virtio_balloon_driver_present: false,
            balloon_inflate_pages: TriState::unsupported("absent"),
            balloon_deflate_pages: TriState::unsupported("absent"),
            net_ballooned_mib: TriState::unsupported("absent"),
            pgmajfault: TriState::observed(0),
            allocstall_total: TriState::observed(0),
            oom_kill_host: TriState::observed(0),
        },
        cpu_thermal: CpuAndThermalTelemetry {
            loadavg_1m: TriState::observed(0.35),
            loadavg_5m: TriState::observed(0.35),
            loadavg_15m: TriState::observed(0.35),
            cpu_busy_pct: TriState::observed(4.0),
            cpu_iowait_pct: TriState::observed(io_psi_full * 0.8),
            cpu_steal_pct: TriState::observed(steal_pct),
            freq_ratio_pct: TriState::unknown("guest"),
            thermal_throttle_events: TriState::unsupported("guest"),
        },
        primary_disk: None,
    }
}

fn sweep_with_fsync_p99(p99_ms: f32, steal_pct: f32, io_psi_full: f32) -> BenchmarkSuiteResult {
    let p99_us = (p99_ms * 1000.0).round() as u64;
    let mut lat = LatencyPercentiles::from_samples_us(vec![p99_us / 2; 16]);
    lat.p99_us = p99_us;
    lat.max_us = p99_us + 2_000;
    BenchmarkSuiteResult {
        wdl_compute: None,
        tx_storage: Some(TxStorageBench {
            fdatasync_4k: lat,
            sync_writes_per_sec: 100.0,
            rand_read_4k_qd1: lat,
            read_under_write_4k_qd1: None,
            read_p99_interference_ratio: Some(12.0),
            raw_read_p99_interference_ratio: Some(12.0),
            ruw_audit: None,
            read_io_mode: DirectIoMode::ODirect,
            qos_ceiling: None,
            fdatasync_elapsed_us: None,
            qd1_read_elapsed_us: None,
            working_set_bytes: None,
            backing_fs_type: None,
        }),
        telemetry_during_sweep: Some(pressure_sample(steal_pct, 18.0, io_psi_full)),
        receipt: ResourceBudgetReceipt {
            wall_time_ms: 250,
            temp_disk_bytes_written: 65536,
            temp_files_unlinked: true,
            outbound_net_bytes_est: 0,
            peak_rss_kib: 4096,
            inbound_ports_opened: 0,
            circuit_breaker_tripped: None,
            execution_digest: None,
            ..Default::default()
        },
        ..Default::default()
    }
}

#[test]
fn extreme_7d_multi_evening_collapse_never_emits_commercial_verdicts_or_dispute_tickets() {
    // 7 full days across 4 distinct boot_ids + NFS root DB hazard + 48% prime-time CPU steal
    // + 140ms 4K fdatasync p99 (56x Day-0 baseline) + chronic 22% off-peak CPU steal on active boot.
    let day0 = 1_765_324_800u64;
    let inv = catastrophic_host_inventory_with_nfs_root();
    let mut frames = Vec::new();
    let mut seq = 1u64;

    for (b_idx, boot) in ["boot-e1", "boot-e2", "boot-e3"].iter().enumerate() {
        let ts = day0 + (b_idx as u64) * 6 * 3600 + 3600;
        frames.push(JournalFrameV1::new(
            "dqa-7d",
            seq,
            ts,
            "node-extreme",
            Some((*boot).to_string()),
            JournalFramePayloadV1::InventorySnapshot(inv.clone()),
        ));
        seq += 1;
        frames.push(JournalFrameV1::new(
            "dqa-7d",
            seq,
            ts + 300,
            "node-extreme",
            Some((*boot).to_string()),
            JournalFramePayloadV1::PressureSample(pressure_sample(30.0, 25.0, 28.0)),
        ));
        seq += 1;
    }

    let active_boot = Some("boot-e4".to_string());
    let base_start = day0 + 24 * 3600;
    frames.push(JournalFrameV1::new(
        "dqa-7d",
        seq,
        base_start + 2 * 3600,
        "node-extreme",
        active_boot.clone(),
        JournalFramePayloadV1::InventorySnapshot(inv),
    ));
    seq += 1;

    frames.push(JournalFrameV1::new(
        "dqa-7d",
        seq,
        base_start + 2 * 3600 + 60,
        "node-extreme",
        active_boot.clone(),
        JournalFramePayloadV1::BenchmarkSweep {
            telemetry: pressure_sample(1.2, 0.8, 0.5),
            benchmarks: sweep_with_fsync_p99(2.5, 1.2, 0.5),
        },
    ));
    seq += 1;

    for d in 0..4u64 {
        let day_anchor = base_start + d * 86_400;
        for h in [4u64, 7, 8] {
            frames.push(JournalFrameV1::new(
                "dqa-7d",
                seq,
                day_anchor + h * 3600,
                "node-extreme",
                active_boot.clone(),
                JournalFramePayloadV1::PressureSample(pressure_sample(22.5, 24.0, 30.0)),
            ));
            seq += 1;
        }
        frames.push(JournalFrameV1::new(
            "dqa-7d",
            seq,
            day_anchor + 9 * 3600,
            "node-extreme",
            active_boot.clone(),
            JournalFramePayloadV1::BenchmarkSweep {
                telemetry: pressure_sample(22.5, 24.0, 30.0),
                benchmarks: sweep_with_fsync_p99(55.0, 22.5, 30.0),
            },
        ));
        seq += 1;

        for offset in [12 * 3600 + 1800, 13 * 3600 + 1800, 14 * 3600 + 2700] {
            frames.push(JournalFrameV1::new(
                "dqa-7d",
                seq,
                day_anchor + offset,
                "node-extreme",
                active_boot.clone(),
                JournalFramePayloadV1::PressureSample(pressure_sample(48.5, 42.0, 46.0)),
            ));
            seq += 1;
        }
        frames.push(JournalFrameV1::new(
            "dqa-7d",
            seq,
            day_anchor + 15 * 3600,
            "node-extreme",
            active_boot.clone(),
            JournalFramePayloadV1::BenchmarkSweep {
                telemetry: pressure_sample(48.5, 42.0, 46.0),
                benchmarks: sweep_with_fsync_p99(140.0, 48.5, 46.0),
            },
        ));
        seq += 1;
    }

    let bundle = synthesize_bundle_from_frames_with_tz(
        "dqa-7d",
        base_start + 4 * 86_400 + 3600,
        None,
        &frames,
        480,
    )
    .expect("bundle synthesis must succeed");

    let bundle_json_str = serde_json::to_string_pretty(&bundle).unwrap();
    assert_zero_commercial_disposition(&bundle_json_str, "extreme_7d_bundle_json");

    let bundle_val: serde_json::Value = serde_json::from_str(&bundle_json_str).unwrap();
    assert!(
        bundle_val.get("refund_window_audit").is_none(),
        "refund_window_audit field must not exist on serialized BaricBundleV1"
    );
    let dqa = bundle_val
        .get("deployment_quality")
        .expect("deployment_quality assessment must be present");
    assert_eq!(dqa["schema_version"], "baric.deployment_quality.v1");
    assert_eq!(dqa["provisional"], false);
    assert_eq!(dqa["posture"], "persistent_degradation_or_hazard");

    let diag = dqa
        .get("diagnostic_summary")
        .expect("3-question diagnostic_summary must be present");
    let q1 = diag["what_was_observed"]
        .as_array()
        .expect("what_was_observed array");
    let q2 = diag["baseline_and_reference_changes"]
        .as_array()
        .expect("baseline_and_reference_changes array");
    let q3 = diag["technical_next_steps"]
        .as_array()
        .expect("technical_next_steps array");
    assert!(
        !q1.is_empty() && !q2.is_empty() && !q3.is_empty(),
        "all 3 technical diagnostic sections must be populated"
    );

    let projected = bundle.project_to_report_v1().expect("project_to_report_v1");
    let projected_str = serde_json::to_string_pretty(&projected).unwrap();
    assert_zero_commercial_disposition(&projected_str, "projected_report_v1_json");
}

#[test]
fn legacy_v014_bundle_with_refund_window_audit_deserializes_and_strips_commercial_decisions() {
    let ts = 1_765_400_000u64;
    let inv = catastrophic_host_inventory_with_nfs_root();
    let frames = vec![
        JournalFrameV1::new(
            "legacy-s1",
            1,
            ts,
            "legacy-node",
            Some("b1".to_string()),
            JournalFramePayloadV1::InventorySnapshot(inv),
        ),
        JournalFrameV1::new(
            "legacy-s1",
            2,
            ts + 60,
            "legacy-node",
            Some("b1".to_string()),
            JournalFramePayloadV1::PressureSample(pressure_sample(25.0, 20.0, 15.0)),
        ),
    ];
    let base_bundle =
        synthesize_bundle_from_frames_with_tz("legacy-s1", ts + 120, None, &frames, 0).unwrap();
    let mut raw: serde_json::Value = serde_json::to_value(&base_bundle).unwrap();
    raw.as_object_mut().unwrap().remove("deployment_quality");
    raw["refund_window_audit"] = serde_json::json!({
        "schema_version": "baric.refund_audit.v1",
        "verdict": "REFUND_NOW",
        "provisional": false,
        "completeness": "complete_48h_two_evenings",
        "timezone_label": "UTC+08:00",
        "tz_offset_mins": 480,
        "prime_time_window_local": "20:00-23:30",
        "span_hours": 49.5,
        "distinct_evening_windows": 2,
        "max_consecutive_evening_windows": 2,
        "consecutive_contended_evenings": 2,
        "initial_sweep": {
            "captured_at_unix": ts,
            "idle_gated": true,
            "cpu_steal_pct": 1.1,
            "cpu_psi_pct": 0.4,
            "io_psi_full_pct": 0.1,
            "fdatasync_p99_ms": 2.2
        },
        "off_peak_pressure_samples": 12,
        "off_peak_idle_gated_sweeps": 2,
        "off_peak_cpu_steal_pct": { "samples": 12, "min": 0.8, "median": 1.1, "p95": 1.6, "max": 2.0 },
        "off_peak_cpu_psi_pct": null,
        "off_peak_io_psi_full_pct": null,
        "off_peak_fdatasync_p99_ms": { "samples": 2, "min": 2.0, "median": 2.2, "p95": 2.4, "max": 2.4 },
        "evening_windows": [
            {
                "local_date": "2026-12-10",
                "local_day_index": 20797,
                "pressure_samples": 6,
                "idle_gated_sweeps": 1,
                "first_unix": ts + 3600,
                "last_unix": ts + 7200,
                "cpu_steal_pct": { "samples": 6, "min": 20.0, "median": 28.0, "p95": 35.0, "max": 38.0 },
                "cpu_psi_pct": null,
                "io_psi_full_pct": null,
                "fdatasync_p99_ms": { "samples": 1, "min": 18.0, "median": 18.0, "p95": 18.0, "max": 18.0 },
                "steal_delta_vs_baseline_pct": 33.9,
                "fdatasync_spike_ratio_vs_baseline": 8.18,
                "contended": true,
                "severe_collapse": false,
                "breach_reasons": ["2026-12-10 prime-time CPU steal p95=35.0%"]
            }
        ],
        "rationale": ["2026-12-10 prime-time CPU steal p95=35.0%"],
        "audit_digest_fnv64": "deadbeefcafe1234",
        "evidence_packet": {
            "verdict": "REFUND_NOW",
            "audit_digest_fnv64": "deadbeefcafe1234",
            "recommended_action_en": "File an immediate refund request before the refund window closes.",
            "recommended_action_zh": "建议在退款窗口关闭前立即提交全额退款申请。",
            "subject_en": "[Refund Window Request] Severe Degradation",
            "body_en": "Hello Billing & Support Team, please cancel instance and process a full refund.",
            "subject_zh": "[退款窗口申请] 申请退款",
            "body_zh": "客服团队您好，烦请办理全额退款。"
        }
    });
    let legacy_finding = serde_json::json!({
        "rule_id": "ATTR-REFUND-AUDIT-REFUND-NOW",
        "severity": "critical",
        "scope": "refund_window_audit",
        "title": "48h Refund-Window Evening Audit: REFUND_NOW",
        "observed_evidence": ["2026-12-10 prime-time CPU steal p95=35.0%"],
        "missing_evidence": [],
        "reversible_next_step": "Submit the generated bilingual refund evidence packet immediately before your provider's 3-7 day refund window closes."
    });
    raw["longitudinal_findings"]
        .as_array_mut()
        .unwrap()
        .push(legacy_finding.clone());
    raw["latest_report"]["findings"]
        .as_array_mut()
        .unwrap()
        .push(legacy_finding);

    let mut loaded: BaricBundleV1 =
        serde_json::from_value(raw).expect("legacy v0.1.4 bundle must deserialize cleanly");
    loaded
        .prepare_for_replay()
        .expect("prepare_for_replay must normalize legacy bundle cleanly");

    let reserialized = serde_json::to_string_pretty(&loaded).unwrap();
    assert_zero_commercial_disposition(&reserialized, "replayed_legacy_bundle_json");

    let re_val: serde_json::Value = serde_json::from_str(&reserialized).unwrap();
    assert!(re_val.get("refund_window_audit").is_none());
    let dqa = re_val
        .get("deployment_quality")
        .expect("legacy refund_window_audit telemetry migrated into deployment_quality");
    assert_eq!(dqa["evening_windows"].as_array().unwrap().len(), 1);
    assert_eq!(dqa["tz_offset_mins"], 480);

    let projected = loaded.project_to_report_v1().unwrap();
    let proj_str = serde_json::to_string_pretty(&projected).unwrap();
    assert_zero_commercial_disposition(&proj_str, "replayed_legacy_projected_report_v1");
}

#[test]
fn legacy_projected_report_v1_strips_retired_commercial_findings_from_projection_origin_provenance()
{
    let ts = 1_765_400_000u64;
    let inv = catastrophic_host_inventory_with_nfs_root();
    let base_rep = baric_core::EvidenceReport::new(
        "legacy-proj-node",
        ts,
        inv,
        pressure_sample(22.0, 18.0, 15.0),
        None,
    );
    let mut raw: serde_json::Value = serde_json::to_value(&base_rep).unwrap();
    let retired_finding = serde_json::json!({
        "rule_id": "ATTR-REFUND-AUDIT-REFUND-NOW",
        "severity": "critical",
        "scope": "refund_window_audit",
        "title": "48h Refund-Window Evening Audit: REFUND_NOW",
        "observed_evidence": ["2026-12-10 prime-time CPU steal p95=35.0%"],
        "missing_evidence": [],
        "reversible_next_step": "Submit the generated bilingual refund evidence packet immediately before your provider's refund window closes."
    });
    raw["projection_origin"] = serde_json::json!({
        "source_schema": "baric.bundle.v1",
        "session_id": "legacy-s1",
        "bundle_digest_fnv64": "deadbeefcafe1234",
        "historical_longitudinal_findings": [
            retired_finding.clone(),
            {
                "rule_id": "ATTR-WATCH-EVENING-DEGRADATION",
                "severity": "warning",
                "scope": "longitudinal_watch",
                "title": "Multi-window contention spike observed relative to baseline window",
                "observed_evidence": ["prime-time steal p95=35.0%"],
                "missing_evidence": [],
                "reversible_next_step": "Inspect guest scheduled jobs across 20:00-23:30 windows."
            }
        ]
    });
    raw["findings"]
        .as_array_mut()
        .unwrap()
        .push(retired_finding);

    let mut loaded: baric_core::EvidenceReport =
        serde_json::from_value(raw).expect("legacy projected report.v1 must deserialize cleanly");
    assert_zero_commercial_disposition(
        &serde_json::to_string_pretty(&loaded).unwrap(),
        "deserialized_legacy_projected_report_v1",
    );
    loaded
        .prepare_for_replay()
        .expect("prepare_for_replay must succeed");
    let reserialized = serde_json::to_string_pretty(&loaded).unwrap();
    assert_zero_commercial_disposition(&reserialized, "replayed_legacy_projected_report_v1");
    assert!(
        loaded
            .findings
            .iter()
            .any(|f| f.rule_id == "ATTR-WATCH-EVENING-DEGRADATION"),
        "legitimate longitudinal_watch findings must be preserved"
    );
}
