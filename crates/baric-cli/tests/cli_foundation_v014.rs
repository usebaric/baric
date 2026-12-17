use baric_core::{
    BalloonAndVmstatTelemetry, BaricBundleV1, CgroupGeneration, CgroupV2Telemetry,
    CpuAndThermalTelemetry, CpuInventory, CpuIsaFlags, DeploymentQualityPostureV1, EvidenceReport,
    HostInventory, JournalFramePayloadV1, JournalFrameV1, MediaAcceleratorInventory,
    MemoryInventory, NetworkPosture, OsPosture, PressureTelemetry, PsiMetric, PsiTelemetry,
    StorageMountInfo, TriState, VirtDetectionEvidence, VirtKind, fnv1a64_hex,
    synthesize_bundle_from_frames_with_tz,
};
use std::fs;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc;
use std::thread;

static CLI_V014_SEQ: AtomicU64 = AtomicU64::new(0);

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> Self {
        let id = CLI_V014_SEQ.fetch_add(1, Ordering::Relaxed);
        let p = std::env::temp_dir().join(format!(
            "baric-cli-v014-{}-{}-{}",
            label,
            std::process::id(),
            id
        ));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).expect("create temp dir");
        Self(p)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn baric_bin() -> &'static str {
    env!("CARGO_BIN_EXE_baric")
}

fn synthetic_inv(cores: usize, ram_mib: u64) -> HostInventory {
    HostInventory {
        os: OsPosture {
            distro_pretty_name: "Debian GNU/Linux 13".to_string(),
            kernel_release: "6.12.5-amd64".to_string(),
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
            logical_cores: cores,
            physical_cores: Some(cores),
            cache_size_kib: Some(32_768),
            cpuinfo_mhz: Some(2_400.0),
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
            mem_total_kib: TriState::observed(ram_mib * 1024),
            mem_available_kib: TriState::observed((ram_mib * 3 / 4) * 1024),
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
            inodes_total: 2_000_000,
            inodes_avail: 1_900_000,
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
            conntrack_utilization_pct: TriState::observed(1.2),
            configured_dns_count: TriState::observed(2),
        },
        runtime_sandbox: None,
        dev_limits: None,
        edge_transport: None,
    }
}

fn synthetic_tel(steal_pct: f32) -> PressureTelemetry {
    PressureTelemetry {
        sample_window_ms: 200,
        psi: PsiTelemetry {
            cpu_some: TriState::observed(PsiMetric {
                avg10: steal_pct.max(0.5),
                window_stall_pct: Some(steal_pct.max(0.5)),
                ..Default::default()
            }),
            mem_some: TriState::observed(PsiMetric::default()),
            mem_full: TriState::observed(PsiMetric::default()),
            io_some: TriState::observed(PsiMetric::default()),
            io_full: TriState::observed(PsiMetric::default()),
        },
        cgroup: CgroupV2Telemetry {
            cgroup_path: "/".to_string(),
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
            cpu_busy_pct: TriState::observed(4.0),
            cpu_iowait_pct: TriState::observed(0.2),
            cpu_steal_pct: TriState::observed(steal_pct),
            freq_ratio_pct: TriState::unknown("guest"),
            thermal_throttle_events: TriState::unsupported("guest"),
        },
        primary_disk: None,
    }
}

fn build_48h_sgt_contended_frames(session: &str, node: &str) -> Vec<JournalFrameV1> {
    let day1 = 1_765_324_800u64; // 2026-12-10 00:00:00 UTC
    let boot = Some("boot-sgt-1".to_string());
    let mut frames = vec![JournalFrameV1::new(
        session,
        1,
        day1 + 4 * 3600,
        node,
        boot.clone(),
        JournalFramePayloadV1::InventorySnapshot(synthetic_inv(4, 4096)),
    )];
    // Daytime off-peak (clean ~0.9%) + 2 consecutive SGT evenings (12:30-14:30 UTC = 20:30-22:30 UTC+08:00, steal ~24%)
    for (seq, ts, steal) in [
        (2u64, day1 + 4 * 3600, 0.8f32),
        (3, day1 + 7 * 3600, 0.9),
        (4, day1 + 10 * 3600, 0.85),
        (5, day1 + 12 * 3600 + 1800, 23.4),
        (6, day1 + 13 * 3600 + 1800, 24.2),
        (7, day1 + 14 * 3600 + 1800, 23.8),
        (8, day1 + 28 * 3600, 1.0),
        (9, day1 + 31 * 3600, 0.9),
        (10, day1 + 34 * 3600, 0.95),
        (11, day1 + 37 * 3600, 24.5),
        (12, day1 + 38 * 3600, 25.1),
        (13, day1 + 39 * 3600 + 900, 24.0),
        (14, day1 + 52 * 3600, 0.9),
    ] {
        frames.push(JournalFrameV1::new(
            session,
            seq,
            ts,
            node,
            boot.clone(),
            JournalFramePayloadV1::PressureSample(synthetic_tel(steal)),
        ));
    }
    frames
}

#[test]
fn h06_replay_bundle_with_yabs_preserves_longitudinal_findings_and_updates_canonical_digest() {
    let tmp = TempDir::new("h06-replay-bundle");
    let frames = build_48h_sgt_contended_frames("s48", "sgp-node");
    let bundle =
        synthesize_bundle_from_frames_with_tz("s48", 1_765_520_000, None, &frames, 480).unwrap();
    let orig_digest = bundle.bundle_digest_fnv64.clone();

    let bundle_path = tmp.path().join("bundle.json");
    fs::write(&bundle_path, serde_json::to_vec_pretty(&bundle).unwrap()).unwrap();

    let yabs_path = tmp.path().join("yabs.json");
    fs::write(
        &yabs_path,
        serde_json::to_vec_pretty(&serde_json::json!({
            "yabs_version": "v2025-04-20",
            "cpu": { "model": "AMD EPYC 9654", "cores": 4, "aes": true, "virt": true },
            "mem": { "ram": 4096, "swap": 1024, "disk": 85899345920u64 },
            "fio": [
                { "bs": "4k", "speed_r": 20000, "iops_r": 5000, "speed_w": 20000, "iops_w": 5000, "speed_rw": 40000, "iops_rw": 10000 },
                { "bs": "64k", "speed_r": 320000, "iops_r": 5000, "speed_w": 320000, "iops_w": 5000, "speed_rw": 640000, "iops_rw": 10000 }
            ]
        }))
        .unwrap(),
    )
    .unwrap();

    let out = Command::new(baric_bin())
        .args([
            "replay",
            "--evidence",
            bundle_path.to_str().unwrap(),
            "--with-yabs",
            yabs_path.to_str().unwrap(),
            "--bundle",
            "--json",
        ])
        .output()
        .expect("run baric replay");
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );

    let replayed: BaricBundleV1 =
        serde_json::from_slice(&out.stdout).expect("valid BaricBundleV1 JSON");
    assert_ne!(
        replayed.bundle_digest_fnv64, orig_digest,
        "bundle_digest_fnv64 must update after attaching --with-yabs"
    );
    let mut check = replayed.clone();
    check.bundle_digest_fnv64.clear();
    let expected = fnv1a64_hex(&serde_json::to_vec(&check).unwrap());
    assert_eq!(replayed.bundle_digest_fnv64, expected);
    assert!(
        replayed
            .latest_report
            .findings
            .iter()
            .any(|f| f.rule_id == "ATTR-WATCH-EVENING-DEGRADATION"),
        "latest_report must retain ATTR-WATCH-EVENING-DEGRADATION after --with-yabs"
    );
    assert!(
        replayed
            .latest_report
            .findings
            .iter()
            .any(|f| f.rule_id == "ATTR-DQA-PRIME-TIME-CONTENTION"),
        "latest_report must retain ATTR-DQA-PRIME-TIME-CONTENTION after --with-yabs"
    );
}

#[test]
fn h07_publish_session_honors_tz_offset_and_env_matching_analyze_deployment_quality_posture() {
    let tmp = TempDir::new("h07-publish-tz");
    let sessions_dir = tmp.path().join("sessions");
    fs::create_dir_all(&sessions_dir).unwrap();
    let frames = build_48h_sgt_contended_frames("dqa48h", "sgp-node");
    let mut ndjson = Vec::new();
    for f in &frames {
        ndjson.extend_from_slice(&serde_json::to_vec(f).unwrap());
        ndjson.push(b'\n');
    }
    fs::write(sessions_dir.join("dqa48h.ndjson"), ndjson).unwrap();

    // Local 1-shot loopback HTTP server capturing POST /v1/reports body
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = mpsc::channel();
    let srv = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut buf = Vec::new();
        let mut chunk = [0u8; 8192];
        let mut header_end = None;
        let mut content_len = 0usize;
        loop {
            let n = stream.read(&mut chunk).unwrap_or(0);
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&chunk[..n]);
            if header_end.is_none()
                && let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n")
            {
                header_end = Some(pos + 4);
                let hdrs = String::from_utf8_lossy(&buf[..pos]);
                for line in hdrs.lines() {
                    if let Some((k, v)) = line.split_once(':')
                        && k.trim().eq_ignore_ascii_case("content-length")
                    {
                        content_len = v.trim().parse().unwrap_or(0);
                    }
                }
            }
            if let Some(hend) = header_end
                && buf.len() >= hend + content_len
            {
                break;
            }
        }
        let body = if let Some(hend) = header_end {
            buf[hend..hend + content_len].to_vec()
        } else {
            Vec::new()
        };
        tx.send(body).unwrap();

        let resp_body = r#"{"share_id":"s_test123","grade":"C","html_share_url":"https://usebaric.com/b/s_test123","shortlink_url":"https://baric.app/b/s_test123"}"#;
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            resp_body.len(),
            resp_body
        );
        let _ = stream.write_all(resp.as_bytes());
    });

    let cloud_url = format!("http://{addr}");
    let out = Command::new(baric_bin())
        .args([
            "publish",
            "--session",
            "dqa48h",
            "--tz-offset",
            "+08:00",
            "--state-dir",
            tmp.path().to_str().unwrap(),
            "--cloud-url",
            &cloud_url,
            "--json",
        ])
        .output()
        .expect("run baric publish");
    assert!(
        out.status.success(),
        "baric publish --tz-offset failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    srv.join().unwrap();

    let posted_bytes = rx.recv().unwrap();
    let posted_json: serde_json::Value = serde_json::from_slice(&posted_bytes).unwrap();
    let bundle: BaricBundleV1 = serde_json::from_value(posted_json["bundle"].clone()).unwrap();
    let dqa = bundle
        .deployment_quality
        .expect("deployment_quality present");
    assert_eq!(dqa.timezone_label, "UTC+08:00");
    assert_eq!(dqa.distinct_evening_windows, 2);
    assert_eq!(
        dqa.posture,
        DeploymentQualityPostureV1::PrimeTimeContentionObserved,
        "baric publish --tz-offset +08:00 must match baric analyze PrimeTimeContentionObserved instead of UTC+00:00 PersistentDegradationOrHazard"
    );
}

#[test]
fn h08_help_is_zero_io_infallible_ff_file_equals_and_double_dash_work_and_ff_init_repairs_corrupt_manifest()
 {
    let xdg = TempDir::new("h08-xdg");
    let cfg_dir = xdg.path().join("baric");
    fs::create_dir_all(&cfg_dir).unwrap();
    let flags_path = cfg_dir.join("flags.json");
    fs::write(&flags_path, "{ corrupt json manifest !!!").unwrap();

    // 1. `--help` and `-h` must succeed even with corrupt default flags.json, invalid BARIC_FF, and missing `--ff-file=`
    for help_args in [
        &["--help"][..],
        &["sweep", "-h"][..],
        &["--ff-file=/nonexistent/missing.json", "--help"][..],
    ] {
        let out = Command::new(baric_bin())
            .args(help_args)
            .env("XDG_CONFIG_HOME", xdg.path())
            .env("BARIC_FF", "+unknown.broken_flag")
            .output()
            .expect("run baric help");
        assert!(
            out.status.success(),
            "help invocation {:?} must be zero-I/O and infallible, stderr={}",
            help_args,
            String::from_utf8_lossy(&out.stderr)
        );
    }

    // 2. `baric ff init --out <corrupt flags.json>` must repair the corrupt default manifest without crashing on pre-read!
    let repair = Command::new(baric_bin())
        .args(["ff", "init", "--out", flags_path.to_str().unwrap()])
        .env("XDG_CONFIG_HOME", xdg.path())
        .env_remove("BARIC_FF")
        .output()
        .expect("run baric ff init");
    assert!(
        repair.status.success(),
        "baric ff init must repair corrupt default flags.json, stderr={}",
        String::from_utf8_lossy(&repair.stderr)
    );

    // 3. `--ff-file=<PATH>` `=` syntax must work cleanly
    let chk = Command::new(baric_bin())
        .arg(format!("--ff-file={}", flags_path.display()))
        .args(["ff", "check", "net.youtube_innertube", "--json"])
        .env_remove("BARIC_FF")
        .output()
        .expect("run baric --ff-file=...");
    assert!(
        chk.status.success(),
        "--ff-file= syntax must succeed, stderr={}",
        String::from_utf8_lossy(&chk.stderr)
    );
}

#[test]
fn h09_fit_accepts_work_dir_node_id_fast_share_and_share_card_discloses_cgroup_caps() {
    let work = TempDir::new("h09-fit-work");
    let fit_out = Command::new(baric_bin())
        .args([
            "fit",
            "--app",
            "vaultwarden",
            "--sweep",
            "--fast",
            "--force",
            "--work-dir",
            work.path().to_str().unwrap(),
            "--node-id",
            "fit-custom-node",
            "--json",
        ])
        .output()
        .expect("run baric fit --sweep --work-dir");
    assert!(
        fit_out.status.success(),
        "baric fit --sweep --fast --work-dir --node-id must succeed, stderr={}",
        String::from_utf8_lossy(&fit_out.stderr)
    );
    let fit_val: serde_json::Value = serde_json::from_slice(&fit_out.stdout).unwrap();
    assert_eq!(fit_val["slug"].as_str(), Some("vaultwarden"));

    // Verify rendered share card discloses cgroup CPU/RAM caps on a 32-vCPU / 64 GiB host node
    let inv = synthetic_inv(32, 65_536);
    let mut tel = synthetic_tel(0.4);
    tel.cgroup.effective_ancestor_cpu_quota_cores = Some(2.0);
    tel.cgroup.effective_ancestor_memory_max_bytes = Some(2048 * 1024 * 1024);
    let rep = EvidenceReport::new("lxc-2c2g-slice", 1_765_000_000, inv, tel, None);
    let rep_path = work.path().join("capped-report.json");
    fs::write(&rep_path, serde_json::to_vec_pretty(&rep).unwrap()).unwrap();

    let card_out = Command::new(baric_bin())
        .args([
            "replay",
            "--evidence",
            rep_path.to_str().unwrap(),
            "--share",
            "markdown",
        ])
        .output()
        .expect("run baric replay --share markdown");
    assert!(card_out.status.success());
    let rendered = String::from_utf8_lossy(&card_out.stdout);
    assert!(
        rendered.contains("cgroup cap: 2.00c") && rendered.contains("cgroup cap: 2048 MiB"),
        "rendered share card must disclose finite cgroup CPU/RAM caps on sliced hosts, got:\n{rendered}"
    );
}

#[test]
fn h10_local_agent_dx_baric_skill_install_and_stdio_mcp_2026_07_28_work_offline() {
    // 1. `baric skill print` & `baric skill install --dir`
    let skill_print = Command::new(baric_bin())
        .args(["skill", "print"])
        .output()
        .expect("run baric skill print");
    assert!(
        skill_print.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&skill_print.stderr)
    );
    let skill_md = String::from_utf8_lossy(&skill_print.stdout);
    assert!(skill_md.contains("name: baric-diagnostics"));

    let skills_root = TempDir::new("h10-skills");
    let skill_install = Command::new(baric_bin())
        .args([
            "skill",
            "install",
            "--dir",
            skills_root.path().to_str().unwrap(),
            "--json",
        ])
        .output()
        .expect("run baric skill install");
    assert!(
        skill_install.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&skill_install.stderr)
    );
    let installed_file = skills_root
        .path()
        .join("baric-diagnostics")
        .join("SKILL.md");
    assert!(installed_file.is_file());
    assert_eq!(
        fs::read_to_string(&installed_file).unwrap(),
        skill_md.as_ref()
    );

    // 2. `baric mcp` read-only stdio JSON-RPC 2.0 MCP (`2026-07-28`)
    let mut child = Command::new(baric_bin())
        .args(["mcp"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn baric mcp");

    {
        let stdin = child.stdin.as_mut().expect("open stdin");
        let requests = [
            r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2026-07-28"}}"#,
            r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
            r#"{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}"#,
            r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"baric_check_host","arguments":{"node_id":"mcp-local","window_ms":15}}}"#,
            r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"baric_evaluate_fit","arguments":{"stack":"caddy,vaultwarden"}}}"#,
        ];
        for req in requests {
            writeln!(stdin, "{req}").unwrap();
        }
    }

    let out = child.wait_with_output().expect("wait baric mcp");
    assert!(
        out.status.success(),
        "baric mcp failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let stdout_txt = String::from_utf8_lossy(&out.stdout);
    let lines: Vec<&str> = stdout_txt
        .lines()
        .filter(|l| !l.trim().is_empty())
        .collect();
    assert_eq!(
        lines.len(),
        4,
        "4 requests with id + 1 notification without id must yield exactly 4 JSON-RPC responses, got:\n{stdout_txt}"
    );

    let r1: serde_json::Value = serde_json::from_str(lines[0]).unwrap();
    assert_eq!(r1["id"], 1);
    assert_eq!(r1["result"]["protocolVersion"], "2026-07-28");

    let r2: serde_json::Value = serde_json::from_str(lines[1]).unwrap();
    assert_eq!(r2["id"], 2);
    let tool_names: Vec<&str> = r2["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|t| t["name"].as_str())
        .collect();
    assert!(tool_names.contains(&"baric_check_host"));
    assert!(tool_names.contains(&"baric_evaluate_fit"));
    assert!(tool_names.contains(&"baric_analyze_session"));
    assert!(tool_names.contains(&"baric_list_catalog"));

    let r3: serde_json::Value = serde_json::from_str(lines[2]).unwrap();
    assert_eq!(r3["id"], 3);
    assert_eq!(r3["result"]["isError"], false);
    let rep_json: serde_json::Value =
        serde_json::from_str(r3["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(rep_json["schema_version"], "report.v1");
    assert_eq!(rep_json["node_id"], "mcp-local");

    let r4: serde_json::Value = serde_json::from_str(lines[3]).unwrap();
    assert_eq!(r4["id"], 4);
    assert_eq!(r4["result"]["isError"], false);
    let stack_json: serde_json::Value =
        serde_json::from_str(r4["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(stack_json["requested_slugs"].as_array().unwrap().len(), 2);
}
