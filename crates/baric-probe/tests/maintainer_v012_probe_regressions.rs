use baric_core::{
    CnCarrier, IpFamily, LatencyPercentiles, PsiTelemetry, SweepExecutionStateV1, TriState,
    WireHttpObservation, WireQuicUdpObservation,
    net_measure::{BodyCoverage, target::AutomationRights},
};
use baric_probe::{
    LiveDownloadMeasurementConfig, NetPostureConfig, SysRoot,
    bench::{
        RuwReadInterval, RuwSyncWriteInterval, evaluate_ruw_read_write_overlap,
        run_nice19_with_deadline_state, unverified_idle_guard_signals,
    },
    collect_telemetry_from_pair, measure_http_download_with_config,
    net_posture::{NetPostureTransport, collect_net_posture_with_transport},
    parse_psi_line, read_psi_from_root,
};
use std::fs;
use std::net::SocketAddrV4;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

static TMP_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempSysRoot(PathBuf);

impl TempSysRoot {
    fn new(tag: &str) -> Self {
        let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "baric-v012-probe-reg-{tag}-{}-{seq}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp sysroot");
        Self(dir)
    }

    fn write(&self, rel: &str, content: &str) {
        let p = self.0.join(rel.trim_start_matches('/'));
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent).expect("mkdir parent");
        }
        fs::write(p, content).expect("write virtual sysroot file");
    }

    fn root(&self) -> SysRoot {
        SysRoot::from_dir(&self.0)
    }
}

impl Drop for TempSysRoot {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn seed_baseline_sysroot(t: &TempSysRoot, jiffies_line: &str) {
    t.write("/proc/stat", &format!("{jiffies_line}\n"));
    t.write("/proc/loadavg", "0.10 0.12 0.15 1/128 999\n");
    t.write(
        "/proc/pressure/cpu",
        "some avg10=0.20 avg60=0.15 avg300=0.10 total=1000\n",
    );
    t.write(
        "/proc/pressure/memory",
        "some avg10=0.00 avg60=0.00 avg300=0.00 total=0\nfull avg10=0.00 avg60=0.00 avg300=0.00 total=0\n",
    );
    t.write(
        "/proc/pressure/io",
        "some avg10=0.10 avg60=0.05 avg300=0.02 total=500\nfull avg10=0.00 avg60=0.00 avg300=0.00 total=0\n",
    );
    t.write("/proc/self/cgroup", "0::/\n");
    t.write("/sys/fs/cgroup/cpu.max", "max 100000\n");
    t.write(
        "/sys/fs/cgroup/cpu.stat",
        "nr_periods 100\nnr_throttled 2\n",
    );
    t.write("/sys/fs/cgroup/memory.max", "max\n");
    t.write(
        "/sys/fs/cgroup/memory.events.local",
        "low 0\nhigh 0\nmax 0\noom 0\noom_kill 0\n",
    );
}

#[test]
fn f06_ruw_seven_fake_clock_overlap_scenarios_enforce_completed_sync_proof() {
    let idle = LatencyPercentiles::from_samples_us(vec![100, 110, 120, 130, 140, 150]);
    let make_reads =
        |count: usize, start_ns: u64, step_ns: u64, lat_us: u64| -> Vec<RuwReadInterval> {
            (0..count)
                .map(|i| {
                    let s = start_ns + (i as u64) * step_ns;
                    RuwReadInterval {
                        read_start_ns: s,
                        read_end_ns: s + 400_000,
                        latency_us: lat_us,
                    }
                })
                .collect()
        };

    // 1. Writer exits after first write before read window opens -> overlap_verified = false
    let reads = make_reads(8, 10_000_000, 1_000_000, 900);
    let writes_exit_early = vec![RuwSyncWriteInterval {
        write_start_ns: 1_000_000,
        sync_end_ns: Some(2_000_000),
        sync_ok: true,
        bytes_written: 65536,
    }];
    let (ruw_lat, verified_ratio, raw_ratio, audit) =
        evaluate_ruw_read_write_overlap(idle, &writes_exit_early, &reads, "exit_after_first_write");
    assert!(!audit.overlap_verified);
    assert_eq!(audit.eligible_overlapping_reads, 0);
    assert_eq!(audit.completed_sync_writes_in_window, 0);
    assert!(ruw_lat.is_none());
    assert!(verified_ratio.is_none());
    assert!(raw_ratio.is_some());

    // 2. All writes finish before read window -> overlap_verified = false
    let writes_finished_before = vec![
        RuwSyncWriteInterval {
            write_start_ns: 2_000_000,
            sync_end_ns: Some(4_000_000),
            sync_ok: true,
            bytes_written: 65536,
        },
        RuwSyncWriteInterval {
            write_start_ns: 5_000_000,
            sync_end_ns: Some(8_000_000),
            sync_ok: true,
            bytes_written: 65536,
        },
    ];
    let (_, verified_ratio, _, audit) = evaluate_ruw_read_write_overlap(
        idle,
        &writes_finished_before,
        &reads,
        "finished_before_read_window",
    );
    assert!(!audit.overlap_verified);
    assert!(verified_ratio.is_none());

    // 3. Single hung sync across entire read window (no completed sync inside window) -> false
    let writes_hung = vec![RuwSyncWriteInterval {
        write_start_ns: 9_000_000,
        sync_end_ns: None,
        sync_ok: false,
        bytes_written: 65536,
    }];
    let (_, verified_ratio, _, audit) =
        evaluate_ruw_read_write_overlap(idle, &writes_hung, &reads, "hung_sync_across_window");
    assert!(!audit.overlap_verified);
    assert_eq!(audit.completed_sync_writes_in_window, 0);
    assert_eq!(audit.inflight_sync_writes_at_close, 1);
    assert!(verified_ratio.is_none());

    // 4. Sync returns non-zero failure -> overlap_verified = false
    let writes_failed = vec![RuwSyncWriteInterval {
        write_start_ns: 9_500_000,
        sync_end_ns: Some(16_000_000),
        sync_ok: false,
        bytes_written: 65536,
    }];
    let (_, verified_ratio, _, audit) =
        evaluate_ruw_read_write_overlap(idle, &writes_failed, &reads, "sync_failed");
    assert!(!audit.overlap_verified);
    assert_eq!(audit.failed_sync_writes, 1);
    assert!(verified_ratio.is_none());

    // 5. Tail-only overlap (< 4 eligible reads) -> overlap_verified = false
    let writes_tail_only = vec![RuwSyncWriteInterval {
        write_start_ns: 15_500_000,
        sync_end_ns: Some(18_000_000),
        sync_ok: true,
        bytes_written: 65536,
    }];
    let (_, verified_ratio, _, audit) =
        evaluate_ruw_read_write_overlap(idle, &writes_tail_only, &reads, "tail_only_overlap");
    assert!(!audit.overlap_verified);
    assert!(audit.eligible_overlapping_reads < 4);
    assert!(verified_ratio.is_none());

    // 6. Cancellation / timeout before sufficient eligible reads -> overlap_verified = false
    let short_reads = make_reads(2, 10_000_000, 1_000_000, 1_200);
    let writes_cancelled = vec![RuwSyncWriteInterval {
        write_start_ns: 9_500_000,
        sync_end_ns: Some(12_000_000),
        sync_ok: true,
        bytes_written: 65536,
    }];
    let (_, verified_ratio, _, audit) = evaluate_ruw_read_write_overlap(
        idle,
        &writes_cancelled,
        &short_reads,
        "cancelled_or_timeout",
    );
    assert!(!audit.overlap_verified);
    assert!(verified_ratio.is_none());

    // 7. Sustained in-window completed sync writes overlapping >= 4 reads -> overlap_verified = true
    let writes_sustained = vec![
        RuwSyncWriteInterval {
            write_start_ns: 9_800_000,
            sync_end_ns: Some(13_600_000),
            sync_ok: true,
            bytes_written: 65536,
        },
        RuwSyncWriteInterval {
            write_start_ns: 13_700_000,
            sync_end_ns: Some(17_350_000),
            sync_ok: true,
            bytes_written: 65536,
        },
    ];
    let (ruw_lat, verified_ratio, raw_ratio, audit) = evaluate_ruw_read_write_overlap(
        idle,
        &writes_sustained,
        &reads,
        "sustained_in_window_progress",
    );
    assert!(audit.overlap_verified);
    assert!(audit.eligible_overlapping_reads >= 4);
    assert_eq!(audit.completed_sync_writes_in_window, 2);
    assert!(ruw_lat.is_some());
    assert!(verified_ratio.expect("verified ratio") > 5.0);
    assert!(raw_ratio.expect("raw ratio") > 5.0);
}

#[test]
fn f07_telemetry_parsers_reject_column_shift_missing_steal_psi_defaults_and_zero_periods() {
    // 1. Malformed token in /proc/stat must NOT left-shift later columns into idle/steal
    let t0 = TempSysRoot::new("stat-bad-0");
    let t1 = TempSysRoot::new("stat-bad-1");
    seed_baseline_sysroot(&t0, "cpu  100 0 50 1000 10 0 0 5");
    seed_baseline_sysroot(&t1, "cpu  120 XX 60 1200 12 0 0 99");
    let tel_bad = collect_telemetry_from_pair(&t0.root(), &t1.root(), 100_000);
    assert!(!tel_bad.cpu_thermal.cpu_busy_pct.is_observed());
    assert!(!tel_bad.cpu_thermal.cpu_steal_pct.is_observed());

    // 2. 4-column /proc/stat (kernel without steal column 8) -> cpu_steal_pct is Unsupported, NOT Observed(0.0)
    let s0 = TempSysRoot::new("stat-4col-0");
    let s1 = TempSysRoot::new("stat-4col-1");
    seed_baseline_sysroot(&s0, "cpu  100 0 50 1000");
    seed_baseline_sysroot(&s1, "cpu  150 0 70 1200");
    let tel_4col = collect_telemetry_from_pair(&s0.root(), &s1.root(), 100_000);
    assert!(tel_4col.cpu_thermal.cpu_busy_pct.is_observed());
    assert!(matches!(
        tel_4col.cpu_thermal.cpu_steal_pct,
        TriState::Unsupported { .. }
    ));

    // 3. PSI malformed token & partial avg-only / total-only lines must NOT silently default to 0.0
    assert!(parse_psi_line("some avg10=bad avg60=0.10 avg300=0.10 total=100\n", "some ").is_none());
    assert!(parse_psi_line("some avg10=0.50 avg60=0.20 avg300=0.10\n", "some ").is_none());
    assert!(parse_psi_line("some total=99999\n", "some ").is_none());
    let p_root = TempSysRoot::new("psi-malformed");
    p_root.write(
        "/proc/pressure/cpu",
        "some avg10=oops avg60=0.00 avg300=0.00 total=10\n",
    );
    let psi = read_psi_from_root(&p_root.root());
    assert!(matches!(psi.cpu_some, TriState::Unknown { .. }));

    // 4. cgroup cpu.stat missing nr_throttled or zero elapsed periods (p1 == p0) -> Unknown, NOT Observed(0.0)
    let c0 = TempSysRoot::new("cg-stat-0");
    let c1 = TempSysRoot::new("cg-stat-1");
    seed_baseline_sysroot(&c0, "cpu  100 0 50 1000 10 0 0 0");
    seed_baseline_sysroot(&c1, "cpu  120 0 60 1100 10 0 0 0");
    c0.write("/sys/fs/cgroup/cpu.stat", "nr_periods 5\n");
    c1.write("/sys/fs/cgroup/cpu.stat", "nr_periods 6\n");
    let tel_no_throt = collect_telemetry_from_pair(&c0.root(), &c1.root(), 100_000);
    assert_eq!(tel_no_throt.cgroup.cpu_nr_periods.as_observed(), Some(&6));
    assert!(matches!(
        tel_no_throt.cgroup.cpu_nr_throttled,
        TriState::Unknown { .. }
    ));
    assert!(matches!(
        tel_no_throt.cgroup.cpu_throttled_pct,
        TriState::Unknown { .. }
    ));

    c0.write("/sys/fs/cgroup/cpu.stat", "nr_periods 42\nnr_throttled 7\n");
    c1.write("/sys/fs/cgroup/cpu.stat", "nr_periods 42\nnr_throttled 7\n");
    let tel_zero_dp = collect_telemetry_from_pair(&c0.root(), &c1.root(), 100_000);
    assert!(matches!(
        tel_zero_dp.cgroup.cpu_throttled_pct,
        TriState::Unknown { .. }
    ));

    // 5. Idle Guard surfaces unverified PSI / steal signals explicitly
    let blind_psi = PsiTelemetry {
        cpu_some: TriState::unsupported("CONFIG_PSI=n"),
        mem_some: TriState::unsupported("CONFIG_PSI=n"),
        mem_full: TriState::unsupported("CONFIG_PSI=n"),
        io_some: TriState::unsupported("CONFIG_PSI=n"),
        io_full: TriState::unsupported("CONFIG_PSI=n"),
    };
    let blind = unverified_idle_guard_signals(&blind_psi, &TriState::unsupported("steal absent"));
    assert_eq!(blind.len(), 6);
}

#[test]
fn f17_cgroup_ancestor_walk_cpuset_and_oom_kill_window_delta_are_verified() {
    let t0 = TempSysRoot::new("cg-anc-0");
    let t1 = TempSysRoot::new("cg-anc-1");
    seed_baseline_sysroot(&t0, "cpu  100 0 50 1000 10 0 0 0");
    seed_baseline_sysroot(&t1, "cpu  140 0 70 1200 10 0 0 0");

    // Parent slice caps CPU to 1.5 cores & RAM to 1 GiB while leaf says "max"
    for t in [&t0, &t1] {
        t.write("/proc/self/cgroup", "0::/tenant.slice/app.service\n");
        t.write("/sys/fs/cgroup/tenant.slice/cpu.max", "150000 100000\n");
        t.write(
            "/sys/fs/cgroup/tenant.slice/memory.max",
            &(1024u64 * 1024 * 1024).to_string(),
        );
        t.write(
            "/sys/fs/cgroup/tenant.slice/app.service/cpu.max",
            "max 100000\n",
        );
        t.write(
            "/sys/fs/cgroup/tenant.slice/app.service/memory.max",
            "max\n",
        );
        t.write(
            "/sys/fs/cgroup/tenant.slice/app.service/cpuset.cpus.effective",
            "0,2-3\n",
        );
        t.write(
            "/sys/fs/cgroup/tenant.slice/app.service/cpu.stat",
            "nr_periods 10\nnr_throttled 0\n",
        );
    }
    t0.write(
        "/sys/fs/cgroup/tenant.slice/app.service/memory.events.local",
        "high 4\noom_kill 1\n",
    );
    t1.write(
        "/sys/fs/cgroup/tenant.slice/app.service/cpu.stat",
        "nr_periods 20\nnr_throttled 0\n",
    );
    t1.write(
        "/sys/fs/cgroup/tenant.slice/app.service/memory.events.local",
        "high 6\noom_kill 1\n",
    );

    let tel_hist = collect_telemetry_from_pair(&t0.root(), &t1.root(), 100_000);
    assert_eq!(tel_hist.cgroup.ancestor_hierarchy_complete, Some(true));
    assert_eq!(tel_hist.cgroup.cpuset_effective_cpus, Some(3));
    assert_eq!(
        tel_hist.cgroup.effective_ancestor_memory_max_bytes,
        Some(1024 * 1024 * 1024)
    );
    assert!(
        (tel_hist
            .cgroup
            .resolved_effective_cpu_quota_cores()
            .expect("ancestor quota")
            - 1.5)
            .abs()
            < 0.01
    );
    // Historical 1 -> 1 OOM counter has window delta 0
    assert_eq!(tel_hist.cgroup.memory_oom_kill_window_delta, Some(0));
    assert_eq!(tel_hist.cgroup.memory_high_events_window_delta, Some(2));

    // Active 1 -> 2 OOM kill in window produces delta 1
    t1.write(
        "/sys/fs/cgroup/tenant.slice/app.service/memory.events.local",
        "high 6\noom_kill 2\n",
    );
    let tel_active = collect_telemetry_from_pair(&t0.root(), &t1.root(), 100_000);
    assert_eq!(tel_active.cgroup.memory_oom_kill_window_delta, Some(1));

    // Hidden namespace path (`0::/hidden/leaf` absent under /sys/fs/cgroup) must NOT silently claim root "max"
    let h0 = TempSysRoot::new("cg-hidden-0");
    let h1 = TempSysRoot::new("cg-hidden-1");
    seed_baseline_sysroot(&h0, "cpu  100 0 50 1000 10 0 0 0");
    seed_baseline_sysroot(&h1, "cpu  120 0 60 1100 10 0 0 0");
    h0.write("/proc/self/cgroup", "0::/hidden.slice/container\n");
    h1.write("/proc/self/cgroup", "0::/hidden.slice/container\n");
    let tel_hidden = collect_telemetry_from_pair(&h0.root(), &h1.root(), 100_000);
    assert_eq!(tel_hidden.cgroup.ancestor_hierarchy_complete, Some(false));
    assert!(tel_hidden.cgroup.ceiling_visibility_incomplete());
    assert!(!tel_hidden.cgroup.memory_max_bytes.is_observed());
}

struct CountingFakeNetTransport {
    ipv4_calls: AtomicUsize,
    ipv6_calls: AtomicUsize,
    cn_ipv4_trace_calls: AtomicUsize,
}

impl CountingFakeNetTransport {
    fn new() -> Self {
        Self {
            ipv4_calls: AtomicUsize::new(0),
            ipv6_calls: AtomicUsize::new(0),
            cn_ipv4_trace_calls: AtomicUsize::new(0),
        }
    }
}

impl NetPostureTransport for CountingFakeNetTransport {
    fn http_get(
        &self,
        _url: &str,
        family: IpFamily,
        _timeout_ms: u64,
        net_bytes: &AtomicU64,
    ) -> WireHttpObservation {
        match family {
            IpFamily::Ipv4 => self.ipv4_calls.fetch_add(1, Ordering::Relaxed),
            IpFamily::Ipv6 => self.ipv6_calls.fetch_add(1, Ordering::Relaxed),
        };
        net_bytes.fetch_add(512, Ordering::Relaxed);
        WireHttpObservation {
            status_code: Some(200),
            content_type: Some("application/json".to_string()),
            body_snippet: r#"{"kind":"t5","data":{"display_name":"selfhosted"}}"#.to_string(),
            latency_us: Some(1_200),
            header_latency_us: Some(1_200),
            total_body_latency_us: Some(3_400),
            body_coverage: Some(BodyCoverage::Complete),
            ..Default::default()
        }
    }

    fn http_post_json(
        &self,
        _url: &str,
        _json_body: &str,
        family: IpFamily,
        _timeout_ms: u64,
        _net_bytes: &AtomicU64,
    ) -> WireHttpObservation {
        match family {
            IpFamily::Ipv4 => self.ipv4_calls.fetch_add(1, Ordering::Relaxed),
            IpFamily::Ipv6 => self.ipv6_calls.fetch_add(1, Ordering::Relaxed),
        };
        WireHttpObservation::default()
    }

    fn quic_udp_1200(
        &self,
        _netloc: &str,
        family: IpFamily,
        _timeout_ms: u64,
        _net_bytes: &AtomicU64,
    ) -> WireQuicUdpObservation {
        match family {
            IpFamily::Ipv4 => self.ipv4_calls.fetch_add(1, Ordering::Relaxed),
            IpFamily::Ipv6 => self.ipv6_calls.fetch_add(1, Ordering::Relaxed),
        };
        WireQuicUdpObservation::default()
    }

    fn trace_cn_ipv4(
        &self,
        _target: SocketAddrV4,
        _max_ttl: u8,
        _hop_timeout_ms: u64,
        net_bytes: &AtomicU64,
    ) -> Vec<baric_core::RouteHopObservation> {
        self.ipv4_calls.fetch_add(1, Ordering::Relaxed);
        self.cn_ipv4_trace_calls.fetch_add(1, Ordering::Relaxed);
        net_bytes.fetch_add(400, Ordering::Relaxed);
        Vec::new()
    }
}

#[test]
fn f08_and_f14_ipv6_only_dispatches_zero_ipv4_cn_packets_and_preserves_header_vs_body_latency() {
    let mut cfg = NetPostureConfig {
        probe_reddit: true,
        probe_gemini: false,
        probe_ai_apis: false,
        probe_http3: false,
        probe_youtube: false,
        probe_cn_routes: true,
        probe_ipv4: false,
        probe_ipv6: true,
        ..NetPostureConfig::default()
    };
    cfg.cn_anchors = vec![(
        CnCarrier::ChinaTelecom,
        "Shanghai-CT-Anchor".to_string(),
        "202.96.209.133:33434".parse().expect("valid v4"),
    )];

    let fake = CountingFakeNetTransport::new();
    let report = collect_net_posture_with_transport("node-v6-only", &cfg, &fake);

    assert_eq!(fake.ipv4_calls.load(Ordering::Relaxed), 0);
    assert_eq!(fake.cn_ipv4_trace_calls.load(Ordering::Relaxed), 0);
    assert_eq!(fake.ipv6_calls.load(Ordering::Relaxed), 1);
    assert_eq!(report.cn_return_routes.len(), 1);
    assert_eq!(
        report.cn_return_routes[0].execution_status.as_deref(),
        Some("not_run: family_excluded")
    );
    assert!(matches!(
        report.cn_return_routes[0].verdict,
        TriState::Unsupported { .. }
    ));
    assert!(
        report
            .gated_probes
            .iter()
            .any(|g| g.contains("family_excluded"))
    );

    let v6_reddit = report
        .reddit_anon
        .as_ref()
        .and_then(|r| r.ipv6.as_ref())
        .expect("ipv6 reddit probe");
    assert_eq!(v6_reddit.header_latency_us, Some(1_200));
    assert_eq!(v6_reddit.total_body_latency_us, Some(3_400));
    assert!(v6_reddit.evidence.is_some());
}

#[test]
fn f12_pre_dispatch_range_overflow_and_exact_bytes_contradiction_fail_closed_offline() {
    let mut overflow_cfg = LiveDownloadMeasurementConfig::new(
        "http://127.0.0.1:9/slice.bin",
        IpFamily::Ipv4,
        1,
        1024 * 1024,
        1500,
    )
    .with_user_opt_in(true)
    .with_automation_rights(AutomationRights::Verified);
    overflow_cfg.requested_range_inclusive = Some((0, u64::MAX));
    let err_overflow = measure_http_download_with_config(&overflow_cfg)
        .expect_err("0..=u64::MAX must fail closed");
    assert!(err_overflow.contains("overflow"));

    let mut mismatch_cfg = LiveDownloadMeasurementConfig::new(
        "http://127.0.0.1:9/slice.bin",
        IpFamily::Ipv4,
        1,
        1024 * 1024,
        1500,
    )
    .with_user_opt_in(true)
    .with_automation_rights(AutomationRights::Verified)
    .with_expected_bytes(Some(4096));
    mismatch_cfg.requested_range_inclusive = Some((0, 1023));
    let err_mismatch = measure_http_download_with_config(&mismatch_cfg)
        .expect_err("contradictory expected_exact_bytes vs range must fail before dispatch");
    assert!(err_mismatch.contains("contradicts requested_range_inclusive"));
}

#[test]
fn f18_deadline_runner_distinguishes_cooperative_join_from_blocked_worker() {
    // 1. Cooperative worker observing cancel flag joins cleanly within grace window
    let cancel_coop = Arc::new(AtomicBool::new(false));
    let dl_coop = Instant::now() + Duration::from_millis(20);
    let (res_coop, state_coop) =
        run_nice19_with_deadline_state(dl_coop, cancel_coop, "coop_test", |_dl, cancel| {
            while !cancel.load(Ordering::Relaxed) {
                std::thread::sleep(Duration::from_millis(2));
            }
            Err::<u32, String>("cancelled cooperatively".to_string())
        });
    assert!(res_coop.is_err());
    assert!(state_coop.cancel_requested);
    assert!(state_coop.worker_joined);

    // 2. Uncooperative worker stuck past grace window reports worker_joined = false without hanging caller
    let cancel_stuck = Arc::new(AtomicBool::new(false));
    let dl_stuck = Instant::now() + Duration::from_millis(15);
    let caller_t0 = Instant::now();
    let (res_stuck, state_stuck) =
        run_nice19_with_deadline_state(dl_stuck, cancel_stuck, "stuck_test", |_dl, _cancel| {
            std::thread::sleep(Duration::from_millis(150));
            Ok::<u32, String>(1)
        });
    assert!(caller_t0.elapsed() < Duration::from_millis(120));
    assert!(res_stuck.is_err());
    assert!(state_stuck.cancel_requested);
    assert!(!state_stuck.worker_joined);
    assert_eq!(SweepExecutionStateV1::Failed.as_str(), "failed");
}

#[test]
fn f12_range_download_receipt_persists_object_total_not_slice_length_loopback() {
    use std::io::{Read, Write};
    use std::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
    let addr = listener.local_addr().expect("local addr");
    let stop = Arc::new(AtomicBool::new(false));
    let stop_srv = Arc::clone(&stop);

    let full_object: Vec<u8> = (0..16_384_u32).map(|i| (i % 251) as u8).collect();
    let srv_obj = full_object.clone();

    let srv = std::thread::spawn(move || {
        listener.set_nonblocking(true).expect("nonblocking");
        while !stop_srv.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    stream
                        .set_read_timeout(Some(Duration::from_millis(500)))
                        .ok();
                    let mut req_buf = [0_u8; 2048];
                    let n = stream.read(&mut req_buf).unwrap_or(0);
                    let req = String::from_utf8_lossy(&req_buf[..n]);
                    if req.contains("bytes=0-1023") {
                        let slice = &srv_obj[0..1024];
                        let hdr = format!(
                            "HTTP/1.1 206 Partial Content\r\nContent-Type: application/octet-stream\r\nAccept-Ranges: bytes\r\nContent-Range: bytes 0-1023/{}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            srv_obj.len(),
                            slice.len()
                        );
                        let _ = stream.write_all(hdr.as_bytes());
                        let _ = stream.write_all(slice);
                    } else {
                        let hdr = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nAccept-Ranges: bytes\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            srv_obj.len()
                        );
                        let _ = stream.write_all(hdr.as_bytes());
                        let _ = stream.write_all(&srv_obj);
                    }
                    let _ = stream.flush();
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(2));
                }
                Err(_) => break,
            }
        }
    });

    // 1. Pre-dispatch guard: configured total object bytes (512) smaller than requested range (0..=1023) MUST fail closed
    let too_small_total_cfg = LiveDownloadMeasurementConfig::new(
        format!("http://{addr}/16k.bin"),
        IpFamily::Ipv4,
        1,
        1024 * 1024,
        2_000,
    )
    .with_user_opt_in(true)
    .with_automation_rights(AutomationRights::Verified)
    .with_requested_range(Some((0, 1023)))
    .with_expected_bytes(Some(1024))
    .with_expected_total_object_bytes(Some(512));
    let pre_err = measure_http_download_with_config(&too_small_total_cfg)
        .expect_err("expected_total_object_bytes < range end must fail closed pre-dispatch");
    assert!(pre_err.contains("expected_total_object_bytes"));

    // 2. Range measurement with slice length `expected_exact_bytes = 1024` and unconfigured `expected_total_object_bytes = None`
    // MUST persist `configured_expected_total_bytes = None` (not 1024!) and pass `receipt.validate_invariants()`.
    let range_cfg_no_tot = LiveDownloadMeasurementConfig::new(
        format!("http://{addr}/16k.bin"),
        IpFamily::Ipv4,
        1,
        1024 * 1024,
        2_000,
    )
    .with_user_opt_in(true)
    .with_automation_rights(AutomationRights::Verified)
    .with_requested_range(Some((0, 1023)))
    .with_expected_bytes(Some(1024));
    let rep_no_tot =
        measure_http_download_with_config(&range_cfg_no_tot).expect("range download succeeds");
    assert_eq!(rep_no_tot.configured_expected_total_bytes, None);
    let rcpt_no_tot = rep_no_tot.to_run_receipt().redacted_for_persistence();
    assert_eq!(rcpt_no_tot.target_exact_bytes, Some(1024));
    assert_eq!(rcpt_no_tot.configured_expected_total_bytes, None);
    rcpt_no_tot
        .validate_invariants()
        .expect("range receipt without configured total object size must pass invariants");

    // 3. Range measurement with BOTH slice length `1024` and complete object total `16384`
    // MUST persist `configured_expected_total_bytes = Some(16384)` and pass `validate_invariants()`.
    let range_cfg_with_tot = range_cfg_no_tot.with_expected_total_object_bytes(Some(16_384));
    let rep_with_tot = measure_http_download_with_config(&range_cfg_with_tot)
        .expect("range download with total succeeds");
    assert_eq!(rep_with_tot.configured_expected_total_bytes, Some(16_384));
    let rcpt_with_tot = rep_with_tot.to_run_receipt().redacted_for_persistence();
    assert_eq!(rcpt_with_tot.target_exact_bytes, Some(1024));
    assert_eq!(rcpt_with_tot.configured_expected_total_bytes, Some(16_384));
    rcpt_with_tot
        .validate_invariants()
        .expect("range receipt with matching 16384 object total must pass invariants");

    stop.store(true, Ordering::Relaxed);
    let _ = srv.join();
}

#[test]
fn f17_deadline_runner_reserves_soft_deadline_wrapup_cushion_so_full_window_workers_succeed() {
    // A worker that consumes its entire cooperative `soft_dl` measurement window and then
    // spends ~25ms joining sub-threads / synthesizing percentiles MUST succeed (`Ok`) rather
    // than racing the outer `hard_dl` watchdog (`soft_dl == hard_dl` bug caught on 1-vCPU ubuntu-slim).
    let cancel = Arc::new(AtomicBool::new(false));
    let hard_dl = Instant::now() + Duration::from_millis(200);
    let (res, state) =
        run_nice19_with_deadline_state(hard_dl, cancel, "full_window_tx_sim", |soft_dl, cancel| {
            while Instant::now() < soft_dl && !cancel.load(Ordering::Relaxed) {
                std::thread::sleep(Duration::from_millis(4));
            }
            // Simulate post-loop sub-worker join + percentile synthesis wrap-up (25ms)
            std::thread::sleep(Duration::from_millis(25));
            Ok::<u32, String>(42)
        });
    assert_eq!(
        res,
        Ok(42),
        "worker stopping at soft_dl with 25ms wrap-up must not be killed by outer hard_dl"
    );
    assert!(!state.cancel_requested);
    assert!(state.worker_joined);
}
