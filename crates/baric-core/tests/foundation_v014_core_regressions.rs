use baric_core::{
    BalloonAndVmstatTelemetry, CgroupGeneration, CgroupV2Telemetry, CpuAndThermalTelemetry,
    CpuInventory, CpuIsaFlags, EvidenceReport, HostInventory, JournalFramePayloadV1,
    JournalFrameV1, MediaAcceleratorInventory, MemoryInventory, NetworkPosture, OsPosture,
    PressureTelemetry, PsiMetric, PsiTelemetry, StorageMountInfo, TriState, VirtDetectionEvidence,
    VirtKind, fnv1a64_hex, synthesize_bundle_from_frames_with_tz, translate_yabs_value,
};

fn sample_inventory(arch: &str, isa_flags: CpuIsaFlags, mem_total_mib: u64) -> HostInventory {
    HostInventory {
        os: OsPosture {
            distro_pretty_name: "Debian GNU/Linux 13".to_string(),
            kernel_release: "6.12.5-cloud".to_string(),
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
            model_name: "Test Processor".to_string(),
            vendor_id: arch.to_string(),
            arch: arch.to_string(),
            logical_cores: 4,
            physical_cores: Some(4),
            cache_size_kib: Some(16_384),
            cpuinfo_mhz: Some(2_500.0),
            scaling_cur_mhz: TriState::unknown("guest"),
            scaling_max_mhz: TriState::unknown("guest"),
            scaling_governor: TriState::unknown("guest"),
            isa_flags,
        },
        memory: MemoryInventory {
            mem_total_kib: TriState::observed(mem_total_mib * 1024),
            mem_available_kib: TriState::observed((mem_total_mib * 3 / 4) * 1024),
            swap_total_kib: TriState::observed(0),
            swap_free_kib: TriState::observed(0),
            zram_devices_present: false,
            swappiness: TriState::observed(60),
            transparent_hugepage: TriState::observed("madvise".to_string()),
        },
        mounts: vec![StorageMountInfo {
            mount_point: "/".to_string(),
            device: "/dev/vda1".to_string(),
            fs_type: "ext4".to_string(),
            total_bytes: 40 * 1024 * 1024 * 1024,
            avail_bytes: 30 * 1024 * 1024 * 1024,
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
    }
}

fn sample_telemetry(steal_pct: f32, cg: CgroupV2Telemetry) -> PressureTelemetry {
    PressureTelemetry {
        sample_window_ms: 200,
        psi: PsiTelemetry {
            cpu_some: TriState::observed(PsiMetric {
                avg10: steal_pct.max(1.0),
                window_stall_pct: Some(steal_pct.max(1.0)),
                ..Default::default()
            }),
            mem_some: TriState::observed(PsiMetric::default()),
            mem_full: TriState::observed(PsiMetric::default()),
            io_some: TriState::observed(PsiMetric::default()),
            io_full: TriState::observed(PsiMetric::default()),
        },
        cgroup: cg,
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
            cpu_busy_pct: TriState::observed(5.0),
            cpu_iowait_pct: TriState::observed(0.1),
            cpu_steal_pct: TriState::observed(steal_pct),
            freq_ratio_pct: TriState::unknown("guest"),
            thermal_throttle_events: TriState::unsupported("guest"),
        },
        primary_disk: None,
    }
}

fn default_cgroup() -> CgroupV2Telemetry {
    CgroupV2Telemetry {
        cgroup_path: "/user.slice/app.scope".to_string(),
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
    }
}

#[test]
fn h01_aarch64_cpu_features_captured_evaluates_hw_aes_without_polluting_x86_abi_flag() {
    // Non-x86_64 host with captured `/proc/cpuinfo` Features lacking `aes`/`pmull` (even without `neon`)
    // must report `hw_aes_support() == Some(false)` while keeping `x86_abi_flags_captured == false`.
    let flags_no_aes = CpuIsaFlags {
        cpu_features_captured: true,
        x86_abi_flags_captured: false,
        aes_ni: false,
        neon: false,
        ..Default::default()
    };
    let inv = sample_inventory("aarch64", flags_no_aes, 4096);
    assert!(!inv.cpu.is_x86_64());
    assert!(!inv.cpu.isa_flags.x86_abi_flags_captured);
    assert_eq!(inv.cpu.hw_aes_support(), Some(false));

    let rep = EvidenceReport::new(
        "arm64-no-aes",
        1_765_000_000,
        inv,
        sample_telemetry(0.2, default_cgroup()),
        None,
    );
    assert!(
        !rep.findings
            .iter()
            .any(|f| f.rule_id == "ATTR-CPU-ISA-X86-ABI-MASKED"),
        "ARM64 CPU must never emit x86-64 ABI SIGILL finding"
    );
    assert!(
        rep.findings
            .iter()
            .any(|f| f.rule_id == "ATTR-EDGE-TLS-HW-CRYPTO-MASKED"),
        "ARM64 CPU with captured Features lacking aes/pmull must flag missing HW AES"
    );
}

#[test]
fn h06_bundle_attach_yabs_compat_preserves_longitudinal_findings_and_recomputes_canonical_digest() {
    let day1 = 1_765_324_800u64;
    let boot = Some("boot-h06".to_string());
    let inv = sample_inventory(
        "x86_64",
        CpuIsaFlags {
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
        4096,
    );
    let mut frames = vec![JournalFrameV1::new(
        "s-h06",
        1,
        day1 + 4 * 3600,
        "node-h06",
        boot.clone(),
        JournalFramePayloadV1::InventorySnapshot(inv),
    )];
    // Off-peak clean baseline + two consecutive contended UTC+08:00 evenings
    for (seq, ts, steal) in [
        (2u64, day1 + 4 * 3600, 0.8f32),
        (3, day1 + 7 * 3600, 0.9),
        (4, day1 + 10 * 3600, 0.85),
        (5, day1 + 12 * 3600 + 1800, 22.5),
        (6, day1 + 13 * 3600 + 1800, 24.0),
        (7, day1 + 28 * 3600, 1.0),
        (8, day1 + 31 * 3600, 0.95),
        (9, day1 + 37 * 3600, 23.0),
        (10, day1 + 38 * 3600, 25.0),
    ] {
        frames.push(JournalFrameV1::new(
            "s-h06",
            seq,
            ts,
            "node-h06",
            boot.clone(),
            JournalFramePayloadV1::PressureSample(sample_telemetry(steal, default_cgroup())),
        ));
    }

    let mut bundle =
        synthesize_bundle_from_frames_with_tz("s-h06", day1 + 40 * 3600, None, &frames, 480)
            .expect("bundle synthesis succeeds");
    let pre_digest = bundle.bundle_digest_fnv64.clone();
    assert!(
        bundle
            .latest_report
            .findings
            .iter()
            .any(|f| f.rule_id == "ATTR-WATCH-EVENING-DEGRADATION")
    );
    assert!(
        bundle
            .latest_report
            .findings
            .iter()
            .any(|f| f.rule_id == "ATTR-DQA-PRIME-TIME-CONTENTION")
    );

    let yabs_json = serde_json::json!({
        "yabs_version": "v2025-04-20",
        "cpu": { "model": "AMD EPYC 9654", "cores": 4, "aes": true, "virt": true },
        "mem": { "ram": 4096, "swap": 0, "disk": 41943040 },
        "fio": [
            { "bs": "4k", "speed_r": 20000, "iops_r": 5000, "speed_w": 20000, "iops_w": 5000, "speed_rw": 40000, "iops_rw": 10000 },
            { "bs": "64k", "speed_r": 320000, "iops_r": 5000, "speed_w": 320000, "iops_w": 5000, "speed_rw": 640000, "iops_rw": 10000 }
        ]
    });
    let (_, yabs_summary) = translate_yabs_value(&yabs_json, Some("node-h06"), day1 + 40 * 3600)
        .expect("valid yabs payload");

    bundle
        .attach_yabs_compat(yabs_summary)
        .expect("attach_yabs_compat must update bundle cleanly");

    // 1. Longitudinal & deployment-quality findings MUST still be present on `bundle.latest_report.findings`!
    assert!(
        bundle
            .latest_report
            .findings
            .iter()
            .any(|f| f.rule_id == "ATTR-WATCH-EVENING-DEGRADATION"),
        "attaching YABS to BaricBundleV1 must not wipe longitudinal watch findings from latest_report"
    );
    assert!(
        bundle
            .latest_report
            .findings
            .iter()
            .any(|f| f.rule_id == "ATTR-DQA-PRIME-TIME-CONTENTION"),
        "attaching YABS to BaricBundleV1 must not wipe deployment-quality findings from latest_report"
    );
    assert!(
        bundle
            .latest_report
            .findings
            .iter()
            .any(|f| f.rule_id == "ATTR-COMPAT-YABS-FIO-QOS-CAP"),
        "YABS QoS flatline finding must be added to latest_report"
    );

    // 2. `bundle_digest_fnv64` MUST change and match canonical empty-digest FNV-1a serialization!
    assert_ne!(bundle.bundle_digest_fnv64, pre_digest);
    let mut verify_clone = bundle.clone();
    verify_clone.bundle_digest_fnv64 = String::new();
    let expected_digest = fnv1a64_hex(&serde_json::to_vec(&verify_clone).unwrap());
    assert_eq!(bundle.bundle_digest_fnv64, expected_digest);
}

#[test]
fn h09_attribution_discloses_measured_ancestor_cpu_quota_and_container_memory_max_no_swap_guard() {
    // Host has 64 GiB RAM (`65536 MiB`), 0 swap, leaf `cpu.max = "max"` and leaf `memory.max = "max"`,
    // while parent cgroup slice enforces `cpu.max = 1.50 cores` and `memory.max = 1024 MiB`!
    let inv = sample_inventory(
        "x86_64",
        CpuIsaFlags {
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
        65_536,
    );
    let mut cg = default_cgroup();
    cg.cpu_nr_throttled = TriState::observed(30);
    cg.cpu_throttled_pct = TriState::observed(15.0);
    cg.effective_ancestor_cpu_quota_cores = Some(1.50);
    cg.effective_ancestor_memory_max_bytes = Some(1024 * 1024 * 1024);

    let rep = EvidenceReport::new(
        "sliced-container",
        1_765_000_000,
        inv,
        sample_telemetry(0.3, cg),
        None,
    );

    let cpu_finding = rep
        .findings
        .iter()
        .find(|f| f.rule_id == "ATTR-CGROUP-CPU-QUOTA")
        .expect("ATTR-CGROUP-CPU-QUOTA must fire");
    assert!(
        cpu_finding
            .observed_evidence
            .iter()
            .any(|e| e.contains("1.50 cores")),
        "ATTR-CGROUP-CPU-QUOTA must disclose measured ancestor cpu.max (got {:?})",
        cpu_finding.observed_evidence
    );

    let no_swap_finding = rep
        .findings
        .iter()
        .find(|f| f.rule_id == "ATTR-MEM-NO-SWAP-GUARD")
        .expect("1 GiB cgroup-capped container without swap cushion on 64 GiB host must trigger ATTR-MEM-NO-SWAP-GUARD");
    assert!(
        no_swap_finding
            .observed_evidence
            .iter()
            .any(|e| e.contains("1024 MiB")),
        "ATTR-MEM-NO-SWAP-GUARD must reflect effective 1024 MiB cgroup memory ceiling (got {:?})",
        no_swap_finding.observed_evidence
    );
}
