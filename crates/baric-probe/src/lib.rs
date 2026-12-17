pub mod bench;
pub mod inventory;
pub mod journal;
pub mod net_posture;
pub mod net_quality;
pub mod otlp;
pub mod sysroot;
pub mod telemetry;
pub mod virt;

pub use bench::{
    BenchBudgetConfig, DEFAULT_IDLE_PSI_CEILING_PCT, check_circuit_breaker, current_peak_rss_kib,
    effective_available_cpus, enter_idle_nice_19, media_scaling_multiplier,
    run_bundler_burst_bench, run_edge_tls_static_bench, run_full_sweep, run_media_capability_bench,
    run_net_path_bench, run_sched_jitter_bench, run_sustained_burst_bench, run_tx_storage_bench,
    run_vfs_meta_bench, run_wdl_compute_bench, snapshot_linux_tcp_info,
};
pub use inventory::{
    collect_dev_limits_inventory, collect_edge_transport_inventory, collect_host_inventory,
    collect_runtime_sandbox_inventory,
};
pub use journal::{
    DEFAULT_MAX_SESSION_JOURNAL_BYTES, StagedJournalStore, detect_local_utc_offset_mins,
    read_kernel_boot_id, render_systemd_user_units, render_systemd_user_units_with_opts,
    render_user_crontab_line, render_user_crontab_line_with_opts, resolve_state_dir,
    validate_safe_token,
};
pub use net_posture::{
    BARIC_DIAGNOSTIC_USER_AGENT, DEFAULT_ANTHROPIC_MODELS_URL, DEFAULT_CHATGPT_CODEX_URL,
    DEFAULT_CLOUDFLARE_HTTP3_TARGET, DEFAULT_GEMINI_MODELS_URL, DEFAULT_GOOGLE_HTTP3_TARGET,
    DEFAULT_OPENAI_MODELS_URL, DEFAULT_REDDIT_ANON_URL, DEFAULT_YOUTUBE_INNERTUBE_URL,
    DEFAULT_YOUTUBE_TEST_VIDEO_ID, NetPostureConfig, collect_net_posture, probe_http_family_once,
    probe_http_post_json_family_once, probe_http3_quic_udp_family_once, read_bounded_http_body,
    trace_udp_return_hops_ipv4,
};
pub use net_quality::{
    HttpTransferPhaseTimings, LiveDownloadMeasurementConfig, LiveWanDownloadReport,
    measure_http_download_with_config, qualify_and_measure_https_download_live, sha256_hex,
};
pub use otlp::{
    CloudBundleIngestReceipt, CloudPublishRequest, CloudShareReceipt, CloudUpgradeCommands,
    CloudYabsCompatPublishRequest, DEFAULT_BARIC_CLOUD_URL, OtlpExportConfig, OtlpExportReceipt,
    OtlpSignalReceipt, export_evidence_otlp, extract_url_origin, ingest_cloud_bundle,
    normalize_cloud_base_url, publish_cloud_share, publish_yabs_compat_share,
    resolve_baric_cloud_token_header, resolve_cloud_auth_from_env, sanitize_cloud_publish_request,
    sanitize_yabs_compat_publish_request, send_liveness_heartbeat,
    send_liveness_heartbeat_with_auth, url_matches_cloud_origin,
};
pub use sysroot::SysRoot;
pub use telemetry::{
    collect_live_telemetry, collect_telemetry_from_pair, parse_psi_line, read_psi_from_root,
};
pub use virt::{detect_cgroup_generation, detect_lxcfs_remount, detect_virt_evidence};

use baric_core::{EvidenceReport, PsiTelemetry, VirtKind};
use std::time::{SystemTime, UNIX_EPOCH};

pub fn detect_virt_kind() -> VirtKind {
    detect_virt_evidence(&SysRoot::live()).virt_kind
}

pub fn read_psi_snapshot() -> PsiTelemetry {
    read_psi_from_root(&SysRoot::live())
}

pub fn is_safe_for_active_probe(psi: &PsiTelemetry, cpu_steal_pct: Option<f32>) -> bool {
    let cfg = BenchBudgetConfig::standard();
    check_circuit_breaker(&cfg, psi, cpu_steal_pct).is_none()
}

/// Collects a passive, zero-write `EvidenceReport` on the live Linux host.
pub fn collect_passive_evidence(node_id: &str, sample_window_ms: u64) -> EvidenceReport {
    let root = SysRoot::live();
    let inv = collect_host_inventory(&root);
    let tel = collect_live_telemetry(sample_window_ms);
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    EvidenceReport::new(node_id, now, inv, tel, None)
}

#[cfg(test)]
mod tests {
    use super::*;
    use baric_core::{
        JournalFramePayloadV1, PsiMetric, TriState, UserNsPosture, build_otlp_metrics_payload,
    };
    use std::fs;
    use std::net::{Ipv4Addr, SocketAddrV4, UdpSocket};
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicU64, Ordering};

    static COUNTER: AtomicU64 = AtomicU64::new(0);

    struct TempRoot(PathBuf);

    impl TempRoot {
        fn new(label: &str) -> Self {
            let id = COUNTER.fetch_add(1, Ordering::Relaxed);
            let dir = std::env::temp_dir().join(format!(
                "baric-test-sysroot-{}-{}-{}",
                label,
                std::process::id(),
                id
            ));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }

        fn write(&self, rel: &str, content: &str) {
            let full = self.0.join(rel.trim_start_matches('/'));
            if let Some(parent) = full.parent() {
                fs::create_dir_all(parent).unwrap();
            }
            fs::write(full, content).unwrap();
        }

        fn mkdir(&self, rel: &str) {
            fs::create_dir_all(self.0.join(rel.trim_start_matches('/'))).unwrap();
        }

        fn sysroot(&self) -> SysRoot {
            SysRoot::from_dir(&self.0)
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TempRoot {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn detects_all_virtualization_and_bare_metal_variants() {
        let ovz = TempRoot::new("openvz");
        ovz.mkdir("/proc/vz");
        assert_eq!(
            detect_virt_evidence(&ovz.sysroot()).virt_kind,
            VirtKind::OpenVz
        );

        let lxc = TempRoot::new("lxc");
        lxc.write("/proc/1/environ", "PATH=/bin\0container=lxc\0");
        lxc.write(
            "/proc/mounts",
            "lxcfs /proc/meminfo fuse.lxcfs rw,nosuid,nodev,relatime 0 0\n",
        );
        let lxc_ev = detect_virt_evidence(&lxc.sysroot());
        assert_eq!(lxc_ev.virt_kind, VirtKind::Lxc);
        assert!(lxc_ev.lxcfs_remount_detected);

        let vmw = TempRoot::new("vmware");
        vmw.write(
            "/sys/class/dmi/id/product_name",
            "VMware Virtual Platform\n",
        );
        assert_eq!(
            detect_virt_evidence(&vmw.sysroot()).virt_kind,
            VirtKind::Vmware
        );

        let hv = TempRoot::new("hyperv");
        hv.write("/sys/class/dmi/id/product_name", "Virtual Machine\n");
        hv.write("/sys/class/dmi/id/sys_vendor", "Microsoft Corporation\n");
        assert_eq!(
            detect_virt_evidence(&hv.sysroot()).virt_kind,
            VirtKind::HyperV
        );

        let xen = TempRoot::new("xen");
        xen.write("/sys/hypervisor/type", "xen\n");
        assert_eq!(
            detect_virt_evidence(&xen.sysroot()).virt_kind,
            VirtKind::Xen
        );

        let vds = TempRoot::new("vds");
        vds.write("/sys/class/dmi/id/product_name", "Netcup KVM VDS Slice\n");
        assert_eq!(
            detect_virt_evidence(&vds.sysroot()).virt_kind,
            VirtKind::Vds
        );

        let kvm = TempRoot::new("kvm");
        kvm.write(
            "/sys/class/dmi/id/product_name",
            "Standard PC (Q35 + ICH9, 2009)\n",
        );
        kvm.write("/sys/class/dmi/id/sys_vendor", "QEMU\n");
        kvm.write(
            "/proc/cpuinfo",
            "processor : 0\nflags : fpu aes avx2 hypervisor\n",
        );
        assert_eq!(
            detect_virt_evidence(&kvm.sysroot()).virt_kind,
            VirtKind::Kvm
        );

        let bare = TempRoot::new("bare");
        bare.write("/sys/class/dmi/id/board_vendor", "Supermicro\n");
        bare.write(
            "/proc/cpuinfo",
            "processor : 0\nflags : fpu aes avx avx2 vmx\n",
        );
        bare.write(
            "/sys/devices/system/cpu/cpu0/cpufreq/scaling_cur_freq",
            "3600000\n",
        );
        assert_eq!(
            detect_virt_evidence(&bare.sysroot()).virt_kind,
            VirtKind::DedicatedBareMetal
        );
    }

    #[test]
    fn two_sample_delta_computes_exact_steal_psi_balloon_and_cgroup_throttling() {
        let t0 = TempRoot::new("t0");
        let t1 = TempRoot::new("t1");
        assert_ne!(t0.path(), t1.path());

        t0.write("/proc/stat", "cpu  100 0 50 800 20 0 0 30 0 0\n");
        t0.write(
            "/proc/pressure/cpu",
            "some avg10=2.50 avg60=1.20 avg300=0.80 total=100000\nfull avg10=0.00 avg60=0.00 avg300=0.00 total=0\n",
        );
        t0.write(
            "/proc/pressure/io",
            "some avg10=1.00 avg60=1.00 avg300=1.00 total=50000\nfull avg10=0.50 avg60=0.50 avg300=0.50 total=20000\n",
        );
        t0.write("/proc/self/cgroup", "0::/docker/app1\n");
        t0.write(
            "/sys/fs/cgroup/docker/app1/cpu.stat",
            "nr_periods 100\nnr_throttled 10\n",
        );

        t1.write("/proc/stat", "cpu  300 0 100 1270 50 0 0 280 0 0\n");
        t1.write("/proc/loadavg", "2.15 1.80 1.25 3/210 999\n");
        t1.write(
            "/proc/pressure/cpu",
            "some avg10=8.50 avg60=4.20 avg300=1.80 total=140000\nfull avg10=0.00 avg60=0.00 avg300=0.00 total=0\n",
        );
        t1.write(
            "/proc/pressure/io",
            "some avg10=2.00 avg60=1.00 avg300=1.00 total=55000\nfull avg10=1.00 avg60=0.50 avg300=0.50 total=30000\n",
        );
        t1.write("/proc/self/cgroup", "0::/docker/app1\n");
        t1.write("/sys/fs/cgroup/docker/app1/cpu.max", "150000 100000\n");
        t1.write(
            "/sys/fs/cgroup/docker/app1/cpu.stat",
            "nr_periods 200\nnr_throttled 45\n",
        );
        t1.write("/sys/fs/cgroup/docker/app1/memory.max", "4294967296\n");
        t1.write(
            "/sys/fs/cgroup/docker/app1/memory.events.local",
            "low 0\nhigh 12\nmax 1\noom 0\noom_kill 0\n",
        );
        t1.mkdir("/sys/bus/virtio/drivers/virtio_balloon");
        t1.write(
            "/proc/vmstat",
            "pgmajfault 420\nballoon_inflate 131072\nballoon_deflate 65536\nallocstall_normal 7\noom_kill 0\n",
        );

        let tel = collect_telemetry_from_pair(&t0.sysroot(), &t1.sysroot(), 200_000);
        assert_eq!(
            tel.cpu_thermal.loadavg_1m.as_observed().copied(),
            Some(2.15)
        );
        assert_eq!(
            tel.cpu_thermal.loadavg_5m.as_observed().copied(),
            Some(1.80)
        );
        assert_eq!(
            tel.cpu_thermal.loadavg_15m.as_observed().copied(),
            Some(1.25)
        );

        let steal = tel
            .cpu_thermal
            .cpu_steal_pct
            .as_observed()
            .copied()
            .unwrap();
        assert!((steal - 25.0).abs() < 0.05, "steal was {steal}");

        let cpu_psi = tel.psi.cpu_some.as_observed().unwrap();
        assert!((cpu_psi.window_stall_pct.unwrap() - 20.0).abs() < 0.05);
        assert!(!tel.psi.mem_full.is_observed());

        assert_eq!(
            tel.cgroup.cpu_quota_cores.as_observed().copied().unwrap(),
            Some(1.5)
        );
        let cg_throt = tel.cgroup.cpu_throttled_pct.as_observed().copied().unwrap();
        assert!((cg_throt - 35.0).abs() < 0.05);
        assert_eq!(
            tel.cgroup.memory_high_events_local.as_observed().copied(),
            Some(12)
        );
        assert_eq!(
            tel.balloon.net_ballooned_mib.as_observed().copied(),
            Some(256)
        );
    }

    #[test]
    fn missing_loadavg_is_preserved_as_unknown_and_omitted_from_otlp() {
        let t0 = TempRoot::new("noload-t0");
        let t1 = TempRoot::new("noload-t1");
        let inv = collect_host_inventory(&t1.sysroot());
        let tel = collect_telemetry_from_pair(&t0.sysroot(), &t1.sysroot(), 100_000);

        assert!(!tel.cpu_thermal.loadavg_1m.is_observed());
        assert!(!tel.cpu_thermal.loadavg_5m.is_observed());
        assert!(!tel.cpu_thermal.loadavg_15m.is_observed());

        let report = EvidenceReport::new("masked-loadavg-node", 1_765_000_000, inv, tel, None);
        let payload = build_otlp_metrics_payload(&report);
        let metrics = payload["resourceMetrics"][0]["scopeMetrics"][0]["metrics"]
            .as_array()
            .unwrap();
        assert!(
            !metrics.iter().any(|m| m["name"]
                .as_str()
                .unwrap_or("")
                .starts_with("system.cpu.load_average.")),
            "unavailable /proc/loadavg must not be exported as 0.0"
        );
    }

    #[test]
    fn quiet_cgroup_window_with_historical_throttling_distinguishes_zero_periods_from_unthrottled_periods()
     {
        let t0 = TempRoot::new("quiet-t0");
        let t1 = TempRoot::new("quiet-t1");
        t0.write("/proc/self/cgroup", "0::/docker/idle\n");
        t1.write("/proc/self/cgroup", "0::/docker/idle\n");
        t0.write(
            "/sys/fs/cgroup/docker/idle/cpu.stat",
            "nr_periods 1000\nnr_throttled 500\n",
        );
        t1.write(
            "/sys/fs/cgroup/docker/idle/cpu.stat",
            "nr_periods 1000\nnr_throttled 500\n",
        );

        // Zero elapsed periods (`1000 -> 1000`) has an undefined 0/0 denominator (`F07`): Unknown, not 50% or fake 0%.
        let tel_zero_dp = collect_telemetry_from_pair(&t0.sysroot(), &t1.sysroot(), 200_000);
        assert!(matches!(
            tel_zero_dp.cgroup.cpu_throttled_pct,
            TriState::Unknown { .. }
        ));

        // Positive elapsed periods (`1000 -> 1005`) with zero new throttling (`500 -> 500`) reports `Observed(0.0)`.
        t1.write(
            "/sys/fs/cgroup/docker/idle/cpu.stat",
            "nr_periods 1005\nnr_throttled 500\n",
        );
        let tel_unthrottled = collect_telemetry_from_pair(&t0.sysroot(), &t1.sysroot(), 200_000);
        assert_eq!(
            tel_unthrottled
                .cgroup
                .cpu_throttled_pct
                .as_observed()
                .copied(),
            Some(0.0)
        );
    }

    #[test]
    fn enforces_2_percent_psi_idle_circuit_breaker_and_nice_19() {
        let idle_psi = PsiTelemetry {
            cpu_some: TriState::observed(PsiMetric {
                avg10: 1.8,
                window_stall_pct: Some(1.9),
                ..Default::default()
            }),
            mem_some: TriState::observed(PsiMetric::default()),
            mem_full: TriState::observed(PsiMetric::default()),
            io_some: TriState::observed(PsiMetric::default()),
            io_full: TriState::observed(PsiMetric {
                avg10: 2.0,
                window_stall_pct: Some(1.5),
                ..Default::default()
            }),
        };
        assert!(is_safe_for_active_probe(&idle_psi, Some(1.0)));

        let busy_cpu_psi = PsiTelemetry {
            cpu_some: TriState::observed(PsiMetric {
                avg10: 2.3,
                window_stall_pct: Some(2.3),
                ..Default::default()
            }),
            ..idle_psi.clone()
        };
        assert!(!is_safe_for_active_probe(&busy_cpu_psi, Some(0.0)));

        let busy_io_psi = PsiTelemetry {
            io_full: TriState::observed(PsiMetric {
                avg10: 3.1,
                window_stall_pct: Some(0.5),
                ..Default::default()
            }),
            ..idle_psi
        };
        assert!(!is_safe_for_active_probe(&busy_io_psi, Some(0.0)));

        let observed_nice = std::thread::spawn(enter_idle_nice_19).join().unwrap();
        assert_eq!(observed_nice, 19);
    }

    #[test]
    fn failed_storage_benchmark_preserves_partial_bytes_written_in_accounting() {
        let work = TempRoot::new("partial-accounting");
        let mut cfg = BenchBudgetConfig::fast();
        cfg.work_dir = work.path().to_path_buf();
        cfg.offline = true;
        cfg.force_when_busy = true;
        cfg.max_primitive_wall_ms = 50;
        cfg.cpu_phase_ms = 500;

        let (res, bytes_written, unlinked) = run_sustained_burst_bench(&cfg);
        assert!(
            res.is_err(),
            "expected deadline expiration during CPU phase"
        );
        assert!(
            bytes_written >= 256 * 1024,
            "partial disk writes ({bytes_written} B) must be retained even when benchmark fails"
        );
        assert!(unlinked);
        assert_eq!(fs::read_dir(work.path()).unwrap().count(), 0);
    }

    #[test]
    fn collects_live_host_passive_evidence_without_panicking() {
        let report = collect_passive_evidence("sandbox-live-test", 25);
        assert_eq!(report.schema_version, "report.v1");
        assert!(report.inventory.cpu.logical_cores >= 1);
        assert!(
            report
                .inventory
                .memory
                .mem_total_kib
                .as_observed()
                .copied()
                .unwrap_or(0)
                > 0
        );
        let sb = report
            .inventory
            .runtime_sandbox
            .as_ref()
            .expect("live runtime_sandbox must be populated");
        assert!(
            sb.landlock_abi_version.is_observed()
                || sb.landlock_abi_version.missing_reason().is_some()
        );
        assert!(sb.unprivileged_userns.is_observed());
        assert!(sb.ptmx_accessible.is_observed());
        assert!(report.inventory.dev_limits.is_some());
        let et = report
            .inventory
            .edge_transport
            .as_ref()
            .expect("edge_transport populated");
        assert!(et.effective_udp_rcvbuf_bytes.is_observed());
    }

    #[test]
    fn synthetic_track_a_sandbox_and_dev_limits_parse_hierarchical_pids_apparmor_and_cpuid() {
        let root = TempRoot::new("track-a-sandbox");
        root.write(
            "/proc/cpuinfo",
            "processor : 0\nmodel name : AMD EPYC 9654\nvendor_id : AuthenticAMD\nflags : fpu aes sse4_2 popcnt avx avx2 bmi2 fma\n",
        );
        root.write("/sys/kernel/security/baric_mock_landlock_abi", "4\n");
        root.write(
            "/proc/sys/kernel/apparmor_restrict_unprivileged_userns",
            "1\n",
        );
        root.write("/proc/self/status", "Name:\tbaric\nSeccomp:\t2\n");
        root.write("/dev/ptmx", "");
        root.write("/proc/self/cgroup", "0::/user.slice/session-1.scope\n");
        // Tight parent `user.slice` limit (96) must override leaf `"max"`!
        root.write("/sys/fs/cgroup/user.slice/pids.max", "96\n");
        root.write(
            "/sys/fs/cgroup/user.slice/session-1.scope/pids.max",
            "max\n",
        );
        root.write(
            "/sys/fs/cgroup/user.slice/session-1.scope/pids.current",
            "14\n",
        );
        root.write("/proc/self/baric_mock_rlimit_nproc", "4096\n");
        root.write("/proc/sys/vm/overcommit_memory", "2\n");
        root.write("/proc/sys/fs/inotify/max_user_watches", "16384\n");
        root.write("/proc/sys/fs/inotify/max_user_instances", "128\n");
        root.write("/proc/sys/fs/aio-max-nr", "65536\n");
        root.write("/proc/sys/net/core/rmem_max", "212992\n");
        root.write("/proc/sys/net/core/wmem_max", "212992\n");
        root.write("/proc/sys/net/core/rmem_default", "212992\n");
        root.write("/proc/sys/net/core/somaxconn", "4096\n");
        root.write("/proc/sys/net/core/netdev_max_backlog", "1000\n");
        root.write("/proc/sys/net/ipv4/ip_local_port_range", "32768\t60999\n");

        let inv = collect_host_inventory(&root.sysroot());
        assert!(inv.cpu.isa_flags.sse4_2);
        assert!(inv.cpu.isa_flags.popcnt);
        assert!(inv.cpu.isa_flags.bmi2);
        assert!(inv.cpu.isa_flags.fma);
        assert!(inv.cpu.supports_x86_64_v2());
        assert!(inv.cpu.supports_x86_64_v3());

        let sb = inv.runtime_sandbox.unwrap();
        assert_eq!(sb.landlock_abi_version.as_observed(), Some(&Some(4)));
        assert!(matches!(
            sb.unprivileged_userns.as_observed(),
            Some(UserNsPosture::RestrictedAppArmor { .. })
        ));
        assert_eq!(sb.seccomp_mode.as_observed(), Some(&2));
        assert_eq!(sb.seccomp_filter_supported.as_observed(), Some(&true));
        assert_eq!(sb.ptmx_accessible.as_observed(), Some(&true));
        assert_eq!(
            sb.cgroup_pids_max.as_observed(),
            Some(&Some(96)),
            "hierarchical parent cgroup pids.max must bound leaf 'max'"
        );
        assert_eq!(sb.cgroup_pids_current.as_observed(), Some(&14));
        assert_eq!(sb.rlimit_nproc_soft.as_observed(), Some(&Some(4096)));
        assert_eq!(sb.vm_overcommit_memory.as_observed(), Some(&2));

        let dl = inv.dev_limits.unwrap();
        assert_eq!(dl.inotify_max_user_watches.as_observed(), Some(&16_384));
        assert_eq!(dl.inotify_max_user_instances.as_observed(), Some(&128));
        assert_eq!(dl.aio_max_nr.as_observed(), Some(&65_536));

        let et = inv.edge_transport.unwrap();
        assert_eq!(et.udp_rmem_max_bytes.as_observed(), Some(&212_992));
        assert_eq!(et.somaxconn.as_observed(), Some(&4_096));
        assert_eq!(et.ephemeral_port_span.as_observed(), Some(&28_232));
        assert!(
            matches!(et.nf_conntrack_max, baric_core::TriState::Unknown { .. }),
            "container hiding nf_conntrack sysctls without /sys/module & /proc/modules proof must preserve Unknown"
        );
        assert!(
            matches!(et.nf_conntrack_count, baric_core::TriState::Unknown { .. }),
            "container hiding nf_conntrack_count must preserve Unknown"
        );

        // Even when /sys/module/kernel exists, if /sys/module/nf_conntrack ALSO exists (loaded on host),
        // missing /proc/sys/net/netfilter/nf_conntrack_* in a container netns must stay Unknown!
        root.write("/sys/module/kernel/uevent", "");
        root.write("/sys/module/nf_conntrack/uevent", "");
        root.write(
            "/proc/modules",
            "nf_conntrack 176128 1 - Live 0x0000000000000000
",
        );
        let et_hidden = collect_edge_transport_inventory(&root.sysroot());
        assert!(matches!(
            et_hidden.nf_conntrack_max,
            baric_core::TriState::Unknown { .. }
        ));

        // Only when /sys/module/kernel is accessible, /sys/module/nf_conntrack is NotFound, and
        // /proc/modules omits nf_conntrack do we report Unsupported (provably unloaded).
        let stateless = TempRoot::new("stateless-no-conntrack");
        stateless.write(
            "/proc/sys/net/core/rmem_max",
            "7500000
",
        );
        stateless.write("/sys/module/kernel/uevent", "");
        stateless.write(
            "/proc/modules",
            "tcp_bbr 20480 0 - Live 0x0000000000000000
",
        );
        let et_stateless = collect_edge_transport_inventory(&stateless.sysroot());
        assert!(matches!(
            et_stateless.nf_conntrack_max,
            baric_core::TriState::Unsupported { .. }
        ));
        assert!(matches!(
            et_stateless.nf_conntrack_count,
            baric_core::TriState::Unsupported { .. }
        ));
    }

    #[test]
    fn full_fast_offline_sweep_leaves_zero_named_temp_files_and_respects_deadlines() {
        let work = TempRoot::new("bench-work");
        let mut cfg = BenchBudgetConfig::fast();
        cfg.work_dir = work.path().to_path_buf();
        cfg.offline = true;
        cfg.force_when_busy = true;

        let report = run_full_sweep("sandbox-sweep-node", &cfg);
        let suite = report.benchmarks.expect("benchmarks must be populated");

        let wdl = suite
            .wdl_compute
            .expect("wdl_compute must run in full sweep");
        assert!(wdl.memcpy_mib_s > 0.0);
        assert!(wdl.keyed_hash_mib_s > 0.0);
        assert!(wdl.lz_compress_mib_s > 0.0);
        assert!(wdl.chacha20_mib_s > 0.0);

        let tx = suite.tx_storage.expect("tx_storage must run in full sweep");
        assert!(
            tx.read_under_write_4k_qd1.is_some(),
            "ruw_audit={:?}",
            tx.ruw_audit
        );
        assert!(tx.read_p99_interference_ratio.unwrap_or(0.0) > 0.0);
        let qos = tx
            .qos_ceiling
            .expect("tx_storage.qos_ceiling must run in full sweep");
        assert_eq!(qos.queue_depth, 16);
        assert!(qos.rand_read_4k_high_qd_iops > 0.0);
        assert!(qos.seq_read_1m_mib_s > 0.0);

        let vfs = suite.vfs_meta.expect("vfs_meta must run in full sweep");
        assert_eq!(vfs.file_count, cfg.vfs_meta_files);
        assert!(vfs.metadata_ops_per_sec > 0.0);
        assert!(vfs.stat_lat.samples == cfg.vfs_meta_files);

        let bb = suite
            .bundler_burst
            .expect("bundler_burst must run in full sweep");
        assert!(bb.worker_threads >= 2);
        assert!(bb.transform_mib_s > 0.0);
        assert!(bb.barrier_amplification_ratio > 0.0);

        let edge = suite
            .edge_tls_static
            .expect("edge_tls_static must run in full sweep");
        assert!(edge.x25519_handshakes_per_sec > 0.0);
        assert!(edge.p256_handshakes_per_sec > 0.0);
        assert!(edge.aes_128_gcm_mib_s > 0.0);
        assert!(edge.chacha20_poly1305_mib_s > 0.0);
        assert!(edge.sendfile_mib_s > 0.0);
        assert!(edge.udp_dgram_burst_sent > 0);
        assert!(edge.udp_dgram_burst_delivered <= edge.udp_dgram_burst_sent);

        let bb26 = suite
            .baricbench
            .expect("BaricBench-26 summary must be populated");
        assert_eq!(bb26.edition, "BB-26");
        assert!(bb26.compute_1c_index.unwrap_or(0) > 0);
        assert!(bb26.track_b_dev_hmr_index.unwrap_or(0) > 0);
        assert!(bb26.track_c_edge_http3_index.unwrap_or(0) > 0);
        assert!(bb26.track_d_storage_index.unwrap_or(0) > 0);
        assert_eq!(bb26.capability_gates.len(), 4);

        let dig = suite
            .receipt
            .execution_digest
            .expect("execution_digest must be populated");
        assert_eq!(dig.edition, "BB-26");
        assert_eq!(dig.seed_hex.len(), 16);
        assert_eq!(dig.chained_state_hex.len(), 16);
        assert_ne!(dig.seed_hex, dig.chained_state_hex);
        assert!(dig.primitives_executed >= 7);

        assert!(suite.sustained_burst.is_some());
        assert!(suite.sched_jitter.is_some());
        assert!(suite.media.is_some());
        assert!(suite.net_path.as_ref().unwrap().offline_mode);

        assert_eq!(fs::read_dir(work.path()).unwrap().count(), 0);
        assert!(suite.receipt.temp_files_unlinked);
        assert!(suite.receipt.temp_disk_bytes_written <= cfg.max_planned_disk_bytes());
        assert_eq!(suite.receipt.outbound_net_bytes_est, 0);
        assert_eq!(suite.receipt.inbound_ports_opened, 0);
        assert!(suite.receipt.peak_rss_kib > 0);
    }

    #[test]
    fn vfs_meta_and_bundler_burst_clean_up_zero_residue_even_under_tight_timeout() {
        let work = TempRoot::new("vfs-timeout-clean");
        let mut cfg = BenchBudgetConfig::fast();
        cfg.work_dir = work.path().to_path_buf();
        cfg.vfs_meta_files = 1024;
        cfg.max_primitive_wall_ms = 120;

        let (_res, bytes_written, unlinked) = run_vfs_meta_bench(&cfg);
        assert!(
            unlinked,
            "vfs_meta scratch tree must be removed even on tight timeout"
        );
        assert_eq!(
            fs::read_dir(work.path()).unwrap().count(),
            0,
            "work_dir must contain zero leftover .baric-vfs-* entries"
        );
        assert!(bytes_written <= (32 * 4096));

        let mut bb_cfg = BenchBudgetConfig::fast();
        bb_cfg.bundler_rounds = 48;
        bb_cfg.max_primitive_wall_ms = 25;
        // Must return promptly without deadlocking even if deadline expires mid-barrier
        let _ = run_bundler_burst_bench(&bb_cfg, 4);
    }

    #[test]
    fn hierarchical_memory_events_without_local_file_is_not_misattributed_as_local() {
        let t0 = TempRoot::new("hier-mem-t0");
        let t1 = TempRoot::new("hier-mem-t1");
        t1.write("/proc/self/cgroup", "0::/docker/parent\n");
        t1.write(
            "/sys/fs/cgroup/docker/parent/memory.events",
            "low 0\nhigh 99\nmax 4\noom 2\noom_kill 2\n",
        );

        let tel = collect_telemetry_from_pair(&t0.sysroot(), &t1.sysroot(), 100_000);
        assert!(!tel.cgroup.memory_high_events_local.is_observed());
        assert!(!tel.cgroup.memory_oom_kill_local.is_observed());
    }

    #[test]
    fn requires_accessible_dev_nodes_for_hw_accel_and_skips_network_mount_statvfs() {
        let root = TempRoot::new("container-no-gpu-passthrough");
        root.write("/sys/class/drm/card0/device/vendor", "0x8086\n");
        root.write("/proc/driver/nvidia/version", "NVRM version: 565.57\n");
        root.write(
            "/proc/mounts",
            "10.0.0.9:/vol /mnt/nas nfs4 rw,relatime 0 0\n",
        );

        let inv = collect_host_inventory(&root.sysroot());
        assert!(inv.media.intel_qsv_or_vaapi_hint);
        assert!(inv.media.nvidia_device_present);
        assert!(
            !inv.media.has_any_hw_accel(),
            "sysfs hints without /dev passthrough must not claim HW accel"
        );
        assert!(inv.media.has_unexposed_host_gpu_hint());
        assert_eq!(inv.mounts.len(), 1);
        assert!(inv.mounts[0].is_network_or_fuse);
        assert_eq!(inv.mounts[0].total_bytes, 0);

        root.write("/dev/dri/renderD128", "");
        let inv_with_dev = collect_host_inventory(&root.sysroot());
        assert!(inv_with_dev.media.has_any_hw_accel());
    }

    #[test]
    fn thermal_throttle_uses_window_delta_so_historical_events_do_not_false_positive() {
        let t0 = TempRoot::new("therm-t0");
        let t1 = TempRoot::new("therm-t1");
        t0.write("/sys/class/dmi/id/board_vendor", "Supermicro\n");
        t1.write("/sys/class/dmi/id/board_vendor", "Supermicro\n");
        t0.write("/proc/stat", "cpu  100 0 10 890 0 0 0 0 0 0\n");
        t1.write("/proc/stat", "cpu  105 0 10 985 0 0 0 0 0 0\n");
        t0.write(
            "/sys/devices/system/cpu/cpu0/thermal_throttle/package_throttle_count",
            "42\n",
        );
        t1.write(
            "/sys/devices/system/cpu/cpu0/thermal_throttle/package_throttle_count",
            "42\n",
        );
        t1.write(
            "/sys/devices/system/cpu/cpu0/cpufreq/scaling_cur_freq",
            "1600000\n",
        );
        t1.write(
            "/sys/devices/system/cpu/cpu0/cpufreq/scaling_max_freq",
            "3600000\n",
        );

        let inv = collect_host_inventory(&t1.sysroot());
        let tel = collect_telemetry_from_pair(&t0.sysroot(), &t1.sysroot(), 100_000);
        assert_eq!(
            tel.cpu_thermal
                .thermal_throttle_events
                .as_observed()
                .copied(),
            Some(0)
        );

        let rep = EvidenceReport::new("recovered-dedi", 1_765_000_000, inv, tel, None);
        assert!(
            !rep.findings
                .iter()
                .any(|f| f.rule_id == "ATTR-DEDICATED-FREQ-THERMAL"),
            "historical thermal counter with zero window delta must not trigger active warning"
        );
    }

    #[test]
    fn partial_meminfo_and_cgroup_cpu_quota_preserve_tristate_and_cap_media_scaling() {
        let root = TempRoot::new("partial-meminfo");
        root.write("/proc/meminfo", "MemTotal: 1048576 kB\n");
        let inv = collect_host_inventory(&root.sysroot());
        assert_eq!(
            inv.memory.mem_total_kib.as_observed().copied(),
            Some(1_048_576)
        );
        assert!(!inv.memory.mem_available_kib.is_observed());
        assert!(!inv.memory.swap_total_kib.is_observed());
        assert!(!inv.memory.swap_free_kib.is_observed());

        let eff = effective_available_cpus(8, Some(1.0));
        assert!((eff - 1.0).abs() < 1e-4);
        assert!((media_scaling_multiplier(eff) - 1.0).abs() < 1e-4);
    }

    #[test]
    fn staged_journal_validates_boot_id_compacts_ring_preserving_inventory_and_purges_cleanly() {
        let sys = TempRoot::new("journal-sys");
        sys.write("/proc/sys/kernel/random/boot_id", "boot-alpha-001\n");
        sys.write("/proc/meminfo", "MemTotal: 2097152 kB\nSwapTotal: 0 kB\n");

        let state = TempRoot::new("journal-state");
        let store =
            StagedJournalStore::new(state.path().to_path_buf()).with_max_session_bytes(8192);

        // Path traversal must be rejected
        assert!(store.session_path("../passwd").is_err());
        assert!(
            render_user_crontab_line(Path::new("/usr/local/bin/baric"), "s1", "bad;rm -rf", 15)
                .is_err()
        );

        let (fp1, refreshed1) = store
            .load_or_refresh_fingerprint(&sys.sysroot(), "node-a", 1_765_000_000)
            .unwrap();
        assert!(refreshed1);
        let (_, refreshed2) = store
            .load_or_refresh_fingerprint(&sys.sysroot(), "node-a", 1_765_000_010)
            .unwrap();
        assert!(!refreshed2, "matching boot_id must hit cached fingerprint");

        assert!(
            store
                .ensure_session_inventory("sess-a", &fp1, 1_765_000_001)
                .unwrap()
        );
        assert!(
            store
                .ensure_session_inventory("sess-b", &fp1, 1_765_000_002)
                .unwrap()
        );

        // Changing boot_id invalidates global cache on sess-a AND still appends fresh inventory to sess-b!
        sys.write("/proc/sys/kernel/random/boot_id", "boot-beta-002\n");
        let (fp3, refreshed3) = store
            .load_or_refresh_fingerprint(&sys.sysroot(), "node-a", 1_765_000_020)
            .unwrap();
        assert!(refreshed3);
        assert_eq!(fp3.boot_id.as_deref(), Some("boot-beta-002"));
        assert!(
            store
                .ensure_session_inventory("sess-a", &fp3, 1_765_000_021)
                .unwrap()
        );
        let (_, refreshed_b) = store
            .load_or_refresh_fingerprint(&sys.sysroot(), "node-a", 1_765_000_022)
            .unwrap();
        assert!(!refreshed_b, "global cache already refreshed by sess-a");
        assert!(
            store
                .ensure_session_inventory("sess-b", &fp3, 1_765_000_022)
                .unwrap(),
            "sess-b must still record a fresh post-reboot InventorySnapshot"
        );

        // Append initial boot-alpha InventorySnapshot, then refresh to boot-beta + 15 PressureSamples
        // so journal exceeds 6 KiB and compacts while pinning newest boot-beta InventorySnapshot
        store
            .ensure_session_inventory("peak24h", &fp1, 1_765_000_000)
            .unwrap();
        store
            .ensure_session_inventory("peak24h", &fp3, 1_765_000_030)
            .unwrap();

        let sample_tel = collect_live_telemetry(5);
        for step in 1..=15 {
            store
                .append_frame(
                    "peak24h",
                    "node-a",
                    fp3.boot_id.clone(),
                    1_765_000_000 + step * 60,
                    JournalFramePayloadV1::PressureSample(sample_tel.clone()),
                )
                .unwrap();
        }

        let jpath = store.session_path("peak24h").unwrap();
        let jlen = fs::metadata(&jpath).unwrap().len() as usize;
        assert!(jlen <= 8192, "ring journal size {jlen} exceeded 8192 cap");

        let frames = store.read_session_frames("peak24h").unwrap();
        assert!(
            frames
                .iter()
                .any(|f| matches!(f.frame, JournalFramePayloadV1::InventorySnapshot(_))),
            "ring compaction must pin newest InventorySnapshot"
        );

        let bundle = store
            .synthesize_session_bundle("peak24h", 1_765_002_000)
            .unwrap();
        assert_eq!(bundle.schema_version, "baric.bundle.v1");

        let reclaimed = store.purge().unwrap();
        assert!(reclaimed > 0);
        assert!(!store.fingerprint_path().exists());
    }

    #[test]
    fn torn_trailing_ndjson_line_self_heals_on_read_and_append() {
        let sys = TempRoot::new("journal-torn-sys");
        sys.write("/proc/sys/kernel/random/boot_id", "boot-torn-001\n");
        sys.write("/proc/meminfo", "MemTotal: 2097152 kB\nSwapTotal: 0 kB\n");
        let state = TempRoot::new("journal-torn-state");
        let store =
            StagedJournalStore::new(state.path().to_path_buf()).with_max_session_bytes(65536);
        let (fp, _) = store
            .load_or_refresh_fingerprint(&sys.sysroot(), "node-torn", 1_765_010_000)
            .unwrap();
        store
            .ensure_session_inventory("torn", &fp, 1_765_010_000)
            .unwrap();

        let jpath = store.session_path("torn").unwrap();
        // Simulate SIGKILL / ENOSPC partial tail line with no trailing newline
        {
            use std::io::Write;
            let mut f = fs::OpenOptions::new().append(true).open(&jpath).unwrap();
            f.write_all(br#"{"schema_version":"baric.journal.v1","broken_tail"#)
                .unwrap();
        }

        // read_session_frames must ignore the incomplete tail while preserving the committed frame
        let frames_before = store.read_session_frames("torn").unwrap();
        assert_eq!(frames_before.len(), 1);

        // Next append_frame must truncate the incomplete tail before appending cleanly
        let sample_tel = collect_live_telemetry(5);
        store
            .append_frame(
                "torn",
                "node-torn",
                fp.boot_id.clone(),
                1_765_010_060,
                JournalFramePayloadV1::PressureSample(sample_tel),
            )
            .unwrap();

        let raw = fs::read_to_string(&jpath).unwrap();
        assert!(!raw.contains("broken_tail"));
        let frames_after = store.read_session_frames("torn").unwrap();
        assert_eq!(frames_after.len(), 2);

        // Corrupt complete line WITH trailing newline must still error rather than silently drop
        {
            use std::io::Write;
            let mut f = fs::OpenOptions::new().append(true).open(&jpath).unwrap();
            f.write_all(b"{corrupt_complete_line}\n").unwrap();
        }
        assert!(store.read_session_frames("torn").is_err());
    }

    #[test]
    fn unprivileged_ip_recverr_captures_loopback_icmp_offender_without_root() {
        // Pick a guaranteed-closed ephemeral port by binding and immediately dropping a UDP socket
        let ephemeral = UdpSocket::bind("127.0.0.1:0").unwrap();
        let closed_port = ephemeral.local_addr().unwrap().port();
        drop(ephemeral);

        let net_bytes = AtomicU64::new(0);
        let hops = trace_udp_return_hops_ipv4(
            SocketAddrV4::new(Ipv4Addr::LOCALHOST, closed_port),
            4,
            100,
            &net_bytes,
        );
        assert!(!hops.is_empty());
        assert_eq!(hops[0].hop_ip.as_deref(), Some("127.0.0.1"));
        assert!(hops[0].rtt_us.is_some());
        assert!(net_bytes.load(Ordering::Acquire) >= 40);
    }
}
