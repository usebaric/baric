//! CLI & Local `stdio` MCP Product-Boundary Neutrality Regression Suite (`P0`).

use std::fs;
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

use baric_core::{
    BalloonAndVmstatTelemetry, BenchmarkSuiteResult, CgroupGeneration, CgroupV2Telemetry,
    CpuAndThermalTelemetry, CpuInventory, CpuIsaFlags, DirectIoMode, HostInventory,
    JournalFramePayloadV1, JournalFrameV1, LatencyPercentiles, MediaAcceleratorInventory,
    MemoryInventory, NetworkPosture, OsPosture, PressureTelemetry, PsiMetric, PsiTelemetry,
    ResourceBudgetReceipt, StorageMountInfo, TriState, TxStorageBench, VirtDetectionEvidence,
    VirtKind,
};

static TMP_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(prefix: &str) -> Self {
        let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "baric-cli-boundary-{prefix}-{}-{seq}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("create temp dir");
        Self { path }
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn baric_bin() -> &'static str {
    env!("CARGO_BIN_EXE_baric")
}

const BANNED_COMMERCIAL_SUBSTRINGS: &[&str] = &[
    "REFUND_NOW",
    "REQUEST_MIGRATION",
    "KEEP_RENEW",
    "CANCEL_DO_NOT_RENEW",
    "ATTR-REFUND-AUDIT",
    "refund_window_audit",
    "baric.refund_audit.v1",
    "evidence_packet",
    "ENGLISH SUPPORT",
    "REFUND EVIDENCE",
    "refund window",
    "full refund",
    "pro-rata refund",
    "request host migration",
    "requesting node migration",
    "requesting host-node migration",
    "hello support team",
    "hello billing",
    "退款",
    "维权",
    "客服团队您好",
    "客服工单",
    "解约",
    "申请迁移",
    "热迁移更换母鸡",
];

fn assert_zero_commercial_disposition(text: &str, context: &str) {
    let lower = text.to_lowercase();
    for banned in BANNED_COMMERCIAL_SUBSTRINGS {
        let needle = banned.to_lowercase();
        assert!(
            !lower.contains(&needle),
            "[{context}] found banned commercial disposition token '{banned}' in:\n{text}"
        );
    }
}

fn build_contended_48h_ndjson(session_id: &str, node_id: &str) -> Vec<u8> {
    let day1 = 1_765_324_800u64;
    let boot = Some("boot-dqa".to_string());
    let inv = HostInventory {
        os: OsPosture {
            distro_pretty_name: "Ubuntu 24.04.2 LTS".to_string(),
            kernel_release: "6.12.4-generic".to_string(),
            uptime_secs: TriState::observed(86_400),
            running_unprivileged: true,
        },
        virt: VirtDetectionEvidence {
            virt_kind: VirtKind::Kvm,
            dmi_product: Some("Standard PC".to_string()),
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
            logical_cores: 2,
            physical_cores: Some(2),
            cache_size_kib: Some(16_384),
            cpuinfo_mhz: Some(2_500.0),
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
                cpu_features_captured: true,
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
        mounts: vec![StorageMountInfo {
            mount_point: "/".to_string(),
            device: "/dev/vda1".to_string(),
            fs_type: "ext4".to_string(),
            total_bytes: 60 * 1024 * 1024 * 1024,
            avail_bytes: 40 * 1024 * 1024 * 1024,
            inodes_total: 2_000_000,
            inodes_avail: 1_800_000,
            rotational: TriState::observed(false),
            is_network_or_fuse: false,
        }],
        media: MediaAcceleratorInventory::default(),
        network: NetworkPosture {
            ipv4_present: true,
            ipv6_global_present: true,
            default_mtu: Some(1500),
            tcp_congestion_control: TriState::observed("bbr".to_string()),
            default_qdisc: TriState::observed("fq".to_string()),
            tcp_fastopen: TriState::observed(3),
            conntrack_utilization_pct: TriState::observed(1.5),
            configured_dns_count: TriState::observed(2),
        },
        runtime_sandbox: None,
        dev_limits: None,
        edge_transport: None,
    };

    let mk_tel = |steal: f32| PressureTelemetry {
        sample_window_ms: 500,
        psi: PsiTelemetry {
            cpu_some: TriState::observed(PsiMetric {
                avg10: steal * 0.7,
                avg60: steal * 0.7,
                avg300: steal * 0.7,
                total_us: 50_000,
                window_stall_pct: Some(steal * 0.7),
            }),
            mem_some: TriState::observed(PsiMetric::default()),
            mem_full: TriState::observed(PsiMetric::default()),
            io_some: TriState::observed(PsiMetric::default()),
            io_full: TriState::observed(PsiMetric::default()),
        },
        cgroup: CgroupV2Telemetry {
            cgroup_path: "/user.slice".to_string(),
            cpu_quota_cores: TriState::observed(None),
            cpu_nr_periods: TriState::observed(200),
            cpu_nr_throttled: TriState::observed(0),
            cpu_throttled_pct: TriState::observed(0.0),
            memory_max_bytes: TriState::observed(None),
            memory_high_events_local: TriState::observed(0),
            memory_oom_kill_local: TriState::observed(0),
            effective_ancestor_cpu_quota_cores: None,
            effective_ancestor_memory_max_bytes: None,
            cpuset_effective_cpus: None,
            ancestor_hierarchy_complete: Some(true),
            memory_high_events_window_delta: Some(0),
            memory_oom_kill_window_delta: Some(0),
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
            loadavg_1m: TriState::observed(0.2),
            loadavg_5m: TriState::observed(0.2),
            loadavg_15m: TriState::observed(0.2),
            cpu_busy_pct: TriState::observed(2.5),
            cpu_iowait_pct: TriState::observed(1.0),
            cpu_steal_pct: TriState::observed(steal),
            freq_ratio_pct: TriState::unknown("guest"),
            thermal_throttle_events: TriState::unsupported("guest"),
        },
        primary_disk: None,
    };

    let mk_sweep = |p99_ms: f32, steal: f32| {
        let p99_us = (p99_ms * 1000.0).round() as u64;
        let mut lat = LatencyPercentiles::from_samples_us(vec![p99_us / 2; 16]);
        lat.p99_us = p99_us;
        lat.max_us = p99_us + 200;
        BenchmarkSuiteResult {
            wdl_compute: None,
            tx_storage: Some(TxStorageBench {
                fdatasync_4k: lat,
                sync_writes_per_sec: 1000.0,
                rand_read_4k_qd1: lat,
                read_under_write_4k_qd1: None,
                read_p99_interference_ratio: Some(9.0),
                raw_read_p99_interference_ratio: Some(9.0),
                ruw_audit: None,
                read_io_mode: DirectIoMode::ODirect,
                qos_ceiling: None,
                fdatasync_elapsed_us: None,
                qd1_read_elapsed_us: None,
                working_set_bytes: None,
                backing_fs_type: None,
            }),
            telemetry_during_sweep: Some(mk_tel(steal)),
            receipt: ResourceBudgetReceipt {
                wall_time_ms: 150,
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
    };

    let mut frames = vec![
        JournalFrameV1::new(
            session_id,
            1,
            day1 + 3 * 3600,
            node_id,
            boot.clone(),
            JournalFramePayloadV1::InventorySnapshot(inv),
        ),
        JournalFrameV1::new(
            session_id,
            2,
            day1 + 3 * 3600 + 60,
            node_id,
            boot.clone(),
            JournalFramePayloadV1::BenchmarkSweep {
                telemetry: mk_tel(0.7),
                benchmarks: mk_sweep(2.0, 0.7),
            },
        ),
    ];
    let mut seq = 3u64;
    for (ts, steal, fsync_opt) in [
        (day1 + 5 * 3600, 0.8, None),
        (day1 + 8 * 3600, 0.9, None),
        (day1 + 12 * 3600 + 1200, 28.5, Some(24.0)),
        (day1 + 13 * 3600 + 1800, 31.0, None),
        (day1 + 29 * 3600, 0.85, None),
        (day1 + 37 * 3600, 29.5, Some(26.0)),
        (day1 + 38 * 3600 + 600, 33.0, None),
    ] {
        frames.push(JournalFrameV1::new(
            session_id,
            seq,
            ts,
            node_id,
            boot.clone(),
            JournalFramePayloadV1::PressureSample(mk_tel(steal)),
        ));
        seq += 1;
        if let Some(fs_ms) = fsync_opt {
            frames.push(JournalFrameV1::new(
                session_id,
                seq,
                ts + 30,
                node_id,
                boot.clone(),
                JournalFramePayloadV1::BenchmarkSweep {
                    telemetry: mk_tel(steal),
                    benchmarks: mk_sweep(fs_ms, steal),
                },
            ));
            seq += 1;
        }
    }

    let mut out = Vec::new();
    for f in frames {
        out.extend_from_slice(&serde_json::to_vec(&f).unwrap());
        out.push(b'\n');
    }
    out
}

#[test]
fn cli_rejects_removed_ticket_flags_and_emits_neutral_deployment_quality_across_all_formats_and_mcp()
 {
    let tmp = TempDir::new("dqa-cli");
    let sessions_dir = tmp.path.join("sessions");
    fs::create_dir_all(&sessions_dir).unwrap();
    fs::write(
        sessions_dir.join("dqa48h.ndjson"),
        build_contended_48h_ndjson("dqa48h", "sgp-kvm-01"),
    )
    .unwrap();

    for removed_args in [
        vec!["analyze", "--session", "dqa48h", "--print-ticket"],
        vec![
            "analyze",
            "--session",
            "dqa48h",
            "--ticket-out",
            "/tmp/t.md",
        ],
        vec!["analyze", "--session", "dqa48h", "--ticket-lang", "en"],
    ] {
        let bad = Command::new(baric_bin())
            .args(&removed_args)
            .arg("--state-dir")
            .arg(&tmp.path)
            .output()
            .expect("run baric analyze with removed flag");
        assert!(
            !bad.status.success(),
            "removed commercial ticket flag {:?} must be rejected",
            removed_args
        );
    }

    let help = Command::new(baric_bin())
        .arg("--help")
        .output()
        .expect("baric --help");
    assert!(help.status.success());
    let help_txt = String::from_utf8_lossy(&help.stdout);
    assert!(!help_txt.contains("--print-ticket"));
    assert!(!help_txt.contains("--ticket-out"));
    assert!(!help_txt.contains("--ticket-lang"));
    assert_zero_commercial_disposition(&help_txt, "cli_help");

    for fmt in ["json", "terminal", "markdown", "let"] {
        let out = Command::new(baric_bin())
            .args([
                "analyze",
                "--session",
                "dqa48h",
                "--tz-offset",
                "+08:00",
                "--share",
                fmt,
                "--state-dir",
            ])
            .arg(&tmp.path)
            .output()
            .expect("run baric analyze");
        assert!(
            out.status.success(),
            "analyze --share {fmt} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert_zero_commercial_disposition(&stdout, &format!("analyze_share_{fmt}"));
    }

    let mut child = Command::new(baric_bin())
        .arg("mcp")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn baric mcp");
    {
        let stdin = child.stdin.as_mut().unwrap();
        let req = serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "baric_analyze_session",
                "arguments": {
                    "session_id": "dqa48h",
                    "state_dir": tmp.path.to_str().unwrap(),
                    "tz_offset": "+08:00"
                }
            }
        });
        writeln!(stdin, "{}", serde_json::to_string(&req).unwrap()).unwrap();
    }
    let mcp_out = child.wait_with_output().expect("wait baric mcp");
    assert!(mcp_out.status.success());
    let mcp_stdout = String::from_utf8_lossy(&mcp_out.stdout);
    assert_zero_commercial_disposition(&mcp_stdout, "mcp_stdio_analyze_session");
    assert!(mcp_stdout.contains("baric.deployment_quality.v1"));

    // Verify `baric replay --evidence old-projected-report.json --json` strips retired commercial findings from projection_origin
    let sample_bundle_out = Command::new(baric_bin())
        .args([
            "analyze",
            "--session",
            "dqa48h",
            "--tz-offset",
            "+08:00",
            "--json",
            "--state-dir",
        ])
        .arg(&tmp.path)
        .output()
        .expect("analyze json");
    let bundle_val: serde_json::Value = serde_json::from_slice(&sample_bundle_out.stdout).unwrap();
    let mut old_rep = bundle_val["latest_report"].clone();
    old_rep["projection_origin"] = serde_json::json!({
        "source_schema": "baric.bundle.v1",
        "session_id": "legacy-s1",
        "bundle_digest_fnv64": "0123456789abcdef",
        "historical_longitudinal_findings": [
            {
                "rule_id": "ATTR-REFUND-AUDIT-MIGRATION",
                "severity": "warning",
                "scope": "refund_window_audit",
                "title": "48h Refund-Window Evening Audit: REQUEST_MIGRATION",
                "observed_evidence": ["steal=28%"],
                "missing_evidence": [],
                "reversible_next_step": "Open a host-node migration ticket within the refund window."
            }
        ]
    });
    let old_rep_path = tmp.path.join("old-projected-report.json");
    fs::write(&old_rep_path, serde_json::to_vec_pretty(&old_rep).unwrap()).unwrap();
    let replay_out = Command::new(baric_bin())
        .args(["replay", "--evidence"])
        .arg(&old_rep_path)
        .arg("--json")
        .output()
        .expect("baric replay old projected report");
    assert!(replay_out.status.success());
    assert_zero_commercial_disposition(
        &String::from_utf8_lossy(&replay_out.stdout),
        "cli_replay_old_projected_report_json",
    );
}
