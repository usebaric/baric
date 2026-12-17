use baric_core::{
    AiApiEgressVerdict, FeatureFlagSet, FlagSource, GeminiApiVerdict, IpFamily,
    JournalFramePayloadV1, RedditAnonVerdict, TriState, YoutubeInnertubeVerdict,
    classify_gemini_api_http, classify_reddit_anon_http, synthesize_reddit_dual_stack,
};
use baric_probe::{
    BARIC_DIAGNOSTIC_USER_AGENT, BenchBudgetConfig, NetPostureConfig, OtlpExportConfig,
    StagedJournalStore, SysRoot, collect_net_posture, export_evidence_otlp, probe_http_family_once,
    run_full_sweep,
};
use serde_json::Value;
use std::fs;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::AtomicU64;
use std::thread;
use std::time::{Duration, Instant};

struct SingleShotHttpServer {
    url: String,
    handle: Option<thread::JoinHandle<String>>,
}

impl SingleShotHttpServer {
    fn spawn_v4(
        status_line: &'static str,
        headers: &'static [(&'static str, &'static str)],
        body: &'static str,
    ) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind v4 mock server");
        let port = listener.local_addr().unwrap().port();
        let handle = thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept v4 request");
            let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
            let mut all_bytes = Vec::with_capacity(2048);
            let mut chunk = [0u8; 1024];
            loop {
                let n = stream.read(&mut chunk).unwrap_or(0);
                if n == 0 {
                    break;
                }
                all_bytes.extend_from_slice(&chunk[..n]);
                let cur = String::from_utf8_lossy(&all_bytes);
                if let Some((hdrs, body_so_far)) = cur.split_once("\r\n\r\n") {
                    let expected_len = hdrs
                        .lines()
                        .find_map(|l| {
                            let (k, v) = l.split_once(':')?;
                            if k.eq_ignore_ascii_case("content-length") {
                                v.trim().parse::<usize>().ok()
                            } else {
                                None
                            }
                        })
                        .unwrap_or(0);
                    if body_so_far.len() >= expected_len {
                        break;
                    }
                }
            }
            let raw_req = String::from_utf8_lossy(&all_bytes).into_owned();

            let mut resp = format!(
                "HTTP/1.1 {status_line}\r\nContent-Length: {}\r\nConnection: close\r\n",
                body.len()
            );
            for (k, v) in headers {
                resp.push_str(&format!("{k}: {v}\r\n"));
            }
            resp.push_str("\r\n");
            resp.push_str(body);
            let _ = stream.write_all(resp.as_bytes());
            let _ = stream.flush();
            raw_req
        });
        Self {
            url: format!("http://127.0.0.1:{port}/probe"),
            handle: Some(handle),
        }
    }

    fn try_spawn_v6(
        status_line: &'static str,
        headers: &'static [(&'static str, &'static str)],
        body: &'static str,
    ) -> Option<Self> {
        let listener = TcpListener::bind("[::1]:0").ok()?;
        let port = listener.local_addr().ok()?.port();
        let handle = thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept v6 request");
            let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
            let mut all_bytes = Vec::with_capacity(2048);
            let mut chunk = [0u8; 1024];
            loop {
                let n = stream.read(&mut chunk).unwrap_or(0);
                if n == 0 {
                    break;
                }
                all_bytes.extend_from_slice(&chunk[..n]);
                let cur = String::from_utf8_lossy(&all_bytes);
                if let Some((hdrs, body_so_far)) = cur.split_once("\r\n\r\n") {
                    let expected_len = hdrs
                        .lines()
                        .find_map(|l| {
                            let (k, v) = l.split_once(':')?;
                            if k.eq_ignore_ascii_case("content-length") {
                                v.trim().parse::<usize>().ok()
                            } else {
                                None
                            }
                        })
                        .unwrap_or(0);
                    if body_so_far.len() >= expected_len {
                        break;
                    }
                }
            }
            let raw_req = String::from_utf8_lossy(&all_bytes).into_owned();

            let mut resp = format!(
                "HTTP/1.1 {status_line}\r\nContent-Length: {}\r\nConnection: close\r\n",
                body.len()
            );
            for (k, v) in headers {
                resp.push_str(&format!("{k}: {v}\r\n"));
            }
            resp.push_str("\r\n");
            resp.push_str(body);
            let _ = stream.write_all(resp.as_bytes());
            let _ = stream.flush();
            raw_req
        });
        Some(Self {
            url: format!("http://[::1]:{port}/probe"),
            handle: Some(handle),
        })
    }

    fn join_request(&mut self) -> String {
        self.handle.take().unwrap().join().unwrap()
    }
}

struct MockOtelCol {
    child: Child,
    base_url: String,
    port_file: PathBuf,
}

impl MockOtelCol {
    fn spawn() -> Self {
        let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let script = manifest_dir
            .parent()
            .unwrap()
            .parent()
            .unwrap()
            .join("scripts/mock-otelcol.py");
        let port_file = std::env::temp_dir().join(format!(
            "baric-mock-otelcol-proto-{}.txt",
            std::process::id()
        ));
        let _ = fs::remove_file(&port_file);

        let child = Command::new("python3")
            .arg(&script)
            .arg("--host")
            .arg("127.0.0.1")
            .arg("--port")
            .arg("0")
            .arg("--port-file")
            .arg(&port_file)
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .expect("failed to spawn scripts/mock-otelcol.py");

        let deadline = Instant::now() + Duration::from_secs(5);
        let mut port: Option<u16> = None;
        while Instant::now() < deadline {
            if let Ok(txt) = fs::read_to_string(&port_file)
                && let Ok(p) = txt.trim().parse::<u16>()
            {
                port = Some(p);
                break;
            }
            thread::sleep(Duration::from_millis(25));
        }
        let actual_port = port.expect("mock-otelcol did not write bound port in time");
        let base_url = format!("http://127.0.0.1:{actual_port}");
        for _ in 0..30 {
            if ureq::get(&format!("{base_url}/healthz")).call().is_ok() {
                break;
            }
            thread::sleep(Duration::from_millis(25));
        }
        Self {
            child,
            base_url,
            port_file,
        }
    }

    fn inspect(&self) -> Value {
        let txt = ureq::get(&format!("{}/_inspect", self.base_url))
            .call()
            .unwrap()
            .into_body()
            .read_to_string()
            .unwrap();
        serde_json::from_str(&txt).unwrap()
    }
}

impl Drop for MockOtelCol {
    fn drop(&mut self) {
        let _ = ureq::post(&format!("{}/_shutdown", self.base_url)).send_empty();
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = fs::remove_file(&self.port_file);
    }
}

#[test]
fn wire_probes_verify_reddit_snooserv_403_vs_json_and_gemini_geo_preconditions() {
    let bytes = AtomicU64::new(0);

    // 1. Verbatim Reddit `snooserv` 403 network security block over IPv4 + User-Agent wire check
    let mut s_reddit_403 = SingleShotHttpServer::spawn_v4(
        "403 Blocked",
        &[
            ("Content-Type", "text/html; charset=UTF-8"),
            ("Server", "snooserv"),
        ],
        "<html><head><title>Blocked</title></head><body><h1>whoa there, pardner!</h1><p>You've been blocked by network security. To continue, log in to your Reddit account or use developer token.</p></body></html>",
    );
    let obs_403 = probe_http_family_once(&s_reddit_403.url, IpFamily::Ipv4, 1500, &bytes);
    let sent_req = s_reddit_403.join_request();
    assert!(
        sent_req
            .to_ascii_lowercase()
            .contains(&BARIC_DIAGNOSTIC_USER_AGENT.to_ascii_lowercase()),
        "probe must send compliant structured User-Agent, saw: {sent_req}"
    );
    let v4_verdict = classify_reddit_anon_http(&obs_403);
    assert!(matches!(
        v4_verdict,
        RedditAnonVerdict::BlockedNetworkSecurityOAuthRequired { .. }
    ));

    // 2. If IPv6 loopback is enabled, test real IPv6 wire probe returning valid `t5` JSON
    // and verify dual-stack split synthesis!
    if let Some(mut s_reddit_v6_ok) = SingleShotHttpServer::try_spawn_v6(
        "200 OK",
        &[
            ("Content-Type", "application/json; charset=UTF-8"),
            ("Server", "snooserv"),
        ],
        r#"{"kind":"t5","data":{"display_name":"selfhosted","public_traffic":true}}"#,
    ) {
        let obs_v6 = probe_http_family_once(&s_reddit_v6_ok.url, IpFamily::Ipv6, 1500, &bytes);
        let _ = s_reddit_v6_ok.join_request();
        let v6_verdict = classify_reddit_anon_http(&obs_v6);
        assert_eq!(v6_verdict, RedditAnonVerdict::AllowedAnonymousJson);

        let dual = synthesize_reddit_dual_stack(
            Some(baric_core::FamilyEndpointProbe {
                family: IpFamily::Ipv4,
                latency_us: obs_403.latency_us,
                header_latency_us: obs_403.header_latency_us,
                total_body_latency_us: obs_403.total_body_latency_us,
                http_status: obs_403.status_code,
                verdict: v4_verdict,
                evidence: None,
            }),
            Some(baric_core::FamilyEndpointProbe {
                family: IpFamily::Ipv6,
                latency_us: obs_v6.latency_us,
                header_latency_us: obs_v6.header_latency_us,
                total_body_latency_us: obs_v6.total_body_latency_us,
                http_status: obs_v6.status_code,
                verdict: v6_verdict,
                evidence: None,
            }),
        );
        assert!(
            dual.split_stack_hint
                .as_deref()
                .unwrap_or("")
                .contains("IPv6 egress passes anonymously")
        );
    }

    // 3. Gemini API EEA/UK paid-billing-required 400 vs supported 403 RPC JSON
    let mut s_gem_eea = SingleShotHttpServer::spawn_v4(
        "400 Bad Request",
        &[("Content-Type", "application/json; charset=UTF-8")],
        r#"{"error":{"code":400,"message":"User location is not supported for the API use without a billing account linked.","status":"FAILED_PRECONDITION"}}"#,
    );
    let obs_gem_eea = probe_http_family_once(&s_gem_eea.url, IpFamily::Ipv4, 1500, &bytes);
    let _ = s_gem_eea.join_request();
    assert_eq!(
        classify_gemini_api_http(&obs_gem_eea),
        GeminiApiVerdict::PaidBillingRequiredRegion
    );

    let mut s_gem_ok = SingleShotHttpServer::spawn_v4(
        "403 Forbidden",
        &[("Content-Type", "application/json; charset=UTF-8")],
        r#"{"error":{"code":403,"message":"Method doesn't allow unregistered callers (callers without established identity). Please use API Key or other form of API consumer identity to call this API.","status":"PERMISSION_DENIED"}}"#,
    );
    let obs_gem_ok = probe_http_family_once(&s_gem_ok.url, IpFamily::Ipv4, 1500, &bytes);
    let _ = s_gem_ok.join_request();
    assert_eq!(
        classify_gemini_api_http(&obs_gem_ok),
        GeminiApiVerdict::AuthGateReachedRegionUnverified
    );
}

#[test]
fn ai_api_wire_probes_classify_openai_codex_turnstile_and_anthropic_egress_with_flag_gating() {
    // 1. Kill-switching `-net.ai_apis` skips wire probes cleanly and records gated_probes
    let mut ff_off = FeatureFlagSet::defaults();
    ff_off.apply_expr("-net.ai_apis", FlagSource::Cli).unwrap();
    let mut gated_cfg = NetPostureConfig {
        probe_reddit: false,
        probe_gemini: false,
        probe_ai_apis: true,
        probe_cn_routes: false,
        ..Default::default()
    };
    gated_cfg.apply_feature_flags(&ff_off, false);
    let gated_rep = collect_net_posture("ai-gated-node", &gated_cfg);
    assert!(gated_rep.openai_api.is_none());
    assert!(gated_rep.chatgpt_codex.is_none());
    assert!(gated_rep.anthropic_api.is_none());
    assert!(
        gated_rep
            .gated_probes
            .iter()
            .any(|g| g.contains("net.ai_apis"))
    );

    // 2. Live loopback HTTP wire test for OpenAI 401 JSON + Codex Cloudflare Turnstile 403 + Anthropic 403 Geo block
    let mut s_openai = SingleShotHttpServer::spawn_v4(
        "401 Unauthorized",
        &[
            ("Content-Type", "application/json; charset=utf-8"),
            ("Server", "cloudflare"),
        ],
        r#"{"error":{"message":"You didn't provide an API key.","type":"invalid_request_error"}}"#,
    );
    let mut s_codex = SingleShotHttpServer::spawn_v4(
        "403 Forbidden",
        &[
            ("Content-Type", "text/html; charset=UTF-8"),
            ("Server", "cloudflare"),
        ],
        "<!DOCTYPE html><html><head><title>Just a moment...</title></head><body><script>window._cf_chl_opt={};</script></body></html>",
    );
    let mut s_anthropic = SingleShotHttpServer::spawn_v4(
        "403 Forbidden",
        &[
            ("Content-Type", "application/json"),
            ("Server", "cloudflare"),
        ],
        r#"{"error":{"type":"forbidden","message":"Request not allowed"}}"#,
    );

    let mut active_cfg = NetPostureConfig {
        probe_reddit: false,
        probe_gemini: false,
        probe_ai_apis: true,
        probe_cn_routes: false,
        probe_ipv4: true,
        probe_ipv6: false,
        openai_url: s_openai.url.clone(),
        chatgpt_codex_url: s_codex.url.clone(),
        anthropic_url: s_anthropic.url.clone(),
        http_timeout_ms: 1500,
        ..Default::default()
    };
    active_cfg.apply_feature_flags(&FeatureFlagSet::defaults(), false);

    let rep = collect_net_posture("ai-wire-node", &active_cfg);
    let _ = s_openai.join_request();
    let _ = s_codex.join_request();
    let _ = s_anthropic.join_request();

    assert_eq!(
        rep.openai_api
            .as_ref()
            .unwrap()
            .ipv4
            .as_ref()
            .unwrap()
            .verdict,
        AiApiEgressVerdict::ApiReachableAuthRequired
    );
    assert!(matches!(
        rep.chatgpt_codex
            .as_ref()
            .unwrap()
            .ipv4
            .as_ref()
            .unwrap()
            .verdict,
        AiApiEgressVerdict::CloudflareChallengeOrWafBlock { .. }
    ));
    assert!(matches!(
        rep.anthropic_api
            .as_ref()
            .unwrap()
            .ipv4
            .as_ref()
            .unwrap()
            .verdict,
        AiApiEgressVerdict::GeoOrAsnRestricted { .. }
    ));

    let findings = rep.evaluate_findings();
    assert!(
        findings
            .iter()
            .any(|f| f.rule_id == "ATTR-NET-AI-CLOUDFLARE-CHALLENGE")
    );
    assert!(
        findings
            .iter()
            .any(|f| f.rule_id == "ATTR-NET-AI-GEO-RESTRICTED")
    );
}

#[test]
fn staged_journal_to_bundle_and_otlp_pipeline_captures_evening_degradation_and_endpoint_blocks() {
    let collector = MockOtelCol::spawn();
    let state_dir = std::env::temp_dir().join(format!("baric-e2e-stage-{}", std::process::id()));
    let _ = fs::remove_dir_all(&state_dir);
    let store = StagedJournalStore::new(state_dir.clone());

    // Step 1: Run a fast offline Tier-1 sweep (14:00 daytime baseline) and stage into journal
    let mut sweep_cfg = BenchBudgetConfig::fast();
    sweep_cfg.offline = true;
    sweep_cfg.force_when_busy = true;
    let sweep_rep = run_full_sweep("sgp-kvm-canary", &sweep_cfg);
    let suite = sweep_rep.benchmarks.clone().unwrap();

    let (fp, _) = store
        .load_or_refresh_fingerprint(&SysRoot::live(), "sgp-kvm-canary", 1_765_500_000)
        .unwrap();
    store
        .append_frame(
            "watch-sgp",
            "sgp-kvm-canary",
            fp.boot_id.clone(),
            1_765_500_000,
            JournalFramePayloadV1::InventorySnapshot(sweep_rep.inventory.clone()),
        )
        .unwrap();

    let mut daytime_tel = sweep_rep.telemetry.clone();
    daytime_tel.cpu_thermal.cpu_steal_pct = TriState::observed(1.1);
    store
        .append_frame(
            "watch-sgp",
            "sgp-kvm-canary",
            fp.boot_id.clone(),
            1_765_500_060,
            JournalFramePayloadV1::BenchmarkSweep {
                telemetry: daytime_tel.clone(),
                benchmarks: suite,
            },
        )
        .unwrap();
    store
        .append_frame(
            "watch-sgp",
            "sgp-kvm-canary",
            fp.boot_id.clone(),
            1_765_503_600,
            JournalFramePayloadV1::PressureSample(daytime_tel),
        )
        .unwrap();

    // Step 2: Evening peak (21:30) noisy-neighbor CPU steal spike
    let mut evening_tel = sweep_rep.telemetry.clone();
    evening_tel.cpu_thermal.cpu_steal_pct = TriState::observed(27.4);
    store
        .append_frame(
            "watch-sgp",
            "sgp-kvm-canary",
            fp.boot_id.clone(),
            1_765_543_200,
            JournalFramePayloadV1::PressureSample(evening_tel),
        )
        .unwrap();

    // Step 3: Modular `baric net` check against mock Reddit 403 + Gemini 400 geo block
    let mut s_red = SingleShotHttpServer::spawn_v4(
        "403 Blocked",
        &[("Content-Type", "text/html"), ("Server", "snooserv")],
        "<html><body>You've been blocked by network security.</body></html>",
    );
    let mut s_gem = SingleShotHttpServer::spawn_v4(
        "400 Bad Request",
        &[("Content-Type", "application/json")],
        r#"{"error":{"code":400,"message":"User location is not supported for the API use.","status":"FAILED_PRECONDITION"}}"#,
    );
    let net_cfg = NetPostureConfig {
        probe_reddit: true,
        probe_gemini: true,
        probe_cn_routes: false,
        probe_ipv4: true,
        probe_ipv6: false,
        reddit_url: s_red.url.clone(),
        gemini_url: s_gem.url.clone(),
        http_timeout_ms: 1500,
        ..Default::default()
    };
    let net_rep = collect_net_posture("sgp-kvm-canary", &net_cfg);
    let _ = s_red.join_request();
    let _ = s_gem.join_request();

    store
        .append_frame(
            "watch-sgp",
            "sgp-kvm-canary",
            fp.boot_id,
            1_765_543_300,
            JournalFramePayloadV1::NetPosture(net_rep),
        )
        .unwrap();

    // Step 4: Synthesize `baric.bundle.v1` and verify Dual-Protocol projection to `mock-otelcol`
    let bundle = store
        .synthesize_session_bundle("watch-sgp", 1_765_543_400)
        .unwrap();
    assert_eq!(bundle.schema_version, "baric.bundle.v1");
    assert_eq!(bundle.watch_summary.pressure_samples, 3);
    assert_eq!(bundle.watch_summary.sweep_samples, 1);

    let rule_ids: Vec<&str> = bundle
        .latest_report
        .findings
        .iter()
        .map(|f| f.rule_id.as_str())
        .collect();
    assert!(rule_ids.contains(&"ATTR-WATCH-EVENING-DEGRADATION"));
    assert!(rule_ids.contains(&"ATTR-NET-REDDIT-ANON-BLOCKED"));
    assert!(rule_ids.contains(&"ATTR-NET-GEMINI-GEO-RESTRICTED"));

    let otlp_cfg = OtlpExportConfig::new(&collector.base_url);
    let receipt = export_evidence_otlp(&bundle.latest_report, &otlp_cfg).unwrap();
    assert_eq!(receipt.metrics.status_code, 200);
    assert_eq!(receipt.logs.status_code, 200);

    let snap = collector.inspect();
    assert_eq!(snap["validation_errors"].as_array().unwrap().len(), 0);
    let metric_names: Vec<&str> = snap["metric_names"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert!(metric_names.contains(&"baric.bench.wdl.throughput_mib_s"));
    assert!(metric_names.contains(&"baric.bench.tx_storage.read_interference_ratio"));
    assert!(metric_names.contains(&"baric.bench.tx_storage.high_qd_iops"));
    assert!(metric_names.contains(&"baric.bench.vfs_meta.ops_per_sec"));
    assert!(metric_names.contains(&"baric.bench.bundler_burst.amplification_ratio"));
    assert!(metric_names.contains(&"baric.bench.bb26.index"));

    let _ = store.purge().unwrap();
}

#[test]
fn youtube_innertube_probe_respects_feature_flag_gate_and_classifies_post_wire_response() {
    // 1. Default FeatureFlagSet gates `net.youtube_innertube` OFF and records transparent gated_probes
    let ff_default = FeatureFlagSet::defaults();
    let mut gated_cfg = NetPostureConfig {
        probe_reddit: false,
        probe_gemini: false,
        probe_cn_routes: false,
        ..NetPostureConfig::default()
    };
    gated_cfg.apply_feature_flags(&ff_default, true);
    let gated_rep = collect_net_posture("ff-gated-node", &gated_cfg);
    assert!(gated_rep.youtube_innertube.is_none());
    assert_eq!(gated_rep.gated_probes.len(), 1);
    assert!(gated_rep.gated_probes[0].contains("net.youtube_innertube"));

    // 2. Enabling `+net.youtube_innertube` sends bounded POST /youtubei/v1/player and classifies BOT_WALL
    let mut ff_on = FeatureFlagSet::defaults();
    ff_on
        .apply_expr("+net.youtube_innertube", FlagSource::Cli)
        .unwrap();

    let mut s_yt_bot = SingleShotHttpServer::spawn_v4(
        "200 OK",
        &[
            ("Content-Type", "application/json; charset=UTF-8"),
            ("Server", "ESF"),
        ],
        r#"{"playabilityStatus":{"status":"LOGIN_REQUIRED","reason":"Sign in to confirm you're not a bot"}}"#,
    );
    let mut active_cfg = NetPostureConfig {
        probe_reddit: false,
        probe_gemini: false,
        probe_cn_routes: false,
        probe_ipv4: true,
        probe_ipv6: false,
        youtube_url: s_yt_bot.url.clone(),
        ..NetPostureConfig::default()
    };
    active_cfg.apply_feature_flags(&ff_on, true);

    let active_rep = collect_net_posture("ff-enabled-node", &active_cfg);
    let raw_post = s_yt_bot.join_request();
    assert!(raw_post.starts_with("POST /probe HTTP/1.1"));
    assert!(raw_post.contains("jNQXAC9IVRw"));
    let yt = active_rep
        .youtube_innertube
        .as_ref()
        .expect("youtube_innertube probed");
    assert!(matches!(
        yt.ipv4.as_ref().map(|p| &p.verdict),
        Some(YoutubeInnertubeVerdict::BotCheckLoginRequired { .. })
    ));
    let findings = active_rep.evaluate_findings();
    assert!(
        findings
            .iter()
            .any(|f| f.rule_id == "ATTR-NET-YOUTUBE-BOT-WALL")
    );
}

#[test]
fn http3_quic_udp_wire_probe_verifies_rfc9000_1200b_version_negotiation_and_detects_blackhole() {
    use baric_core::{Http3QuicVerdict, QUIC_RFC9000_MIN_INITIAL_DATAGRAM_BYTES};
    use std::net::UdpSocket;
    use std::time::Duration;

    // 1. Feature-flag kill-switch (`-net.http3_quic`) skips UDP probes cleanly
    let mut ff_off = FeatureFlagSet::defaults();
    ff_off
        .apply_expr("-net.http3_quic", FlagSource::Cli)
        .unwrap();
    let mut gated_cfg = NetPostureConfig {
        probe_reddit: false,
        probe_gemini: false,
        probe_http3: true,
        probe_cn_routes: false,
        ..Default::default()
    };
    gated_cfg.apply_feature_flags(&ff_off, false);
    let gated_rep = collect_net_posture("http3-gated-node", &gated_cfg);
    assert!(gated_rep.http3_quic_targets.is_empty());
    assert!(
        gated_rep
            .gated_probes
            .iter()
            .any(|g| g.contains("net.http3_quic"))
    );

    // 2. Local RFC 9000 QUIC Version Negotiation responder + silent UDP blackhole socket
    let quic_srv = UdpSocket::bind("127.0.0.1:0").unwrap();
    quic_srv
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let quic_addr = quic_srv.local_addr().unwrap();

    let blackhole_srv = UdpSocket::bind("127.0.0.1:0").unwrap();
    let blackhole_addr = blackhole_srv.local_addr().unwrap();

    let srv_handle = std::thread::spawn(move || -> usize {
        let mut buf = [0u8; 1600];
        let (n, peer) = quic_srv.recv_from(&mut buf).unwrap();
        assert_eq!(n, QUIC_RFC9000_MIN_INITIAL_DATAGRAM_BYTES);
        assert_eq!(buf[0], 0xc0);
        assert_eq!(&buf[1..5], &[0x0a, 0x0a, 0x0a, 0x0a]);
        let dcil = buf[5] as usize;
        let client_dcid = &buf[6..6 + dcil];
        let scil = buf[6 + dcil] as usize;
        let client_scid = &buf[7 + dcil..7 + dcil + scil];

        let mut resp = Vec::with_capacity(32);
        resp.push(0x80); // Long header form=1
        resp.extend_from_slice(&0x0000_0000u32.to_be_bytes()); // Version Negotiation
        resp.push(client_scid.len() as u8);
        resp.extend_from_slice(client_scid);
        resp.push(client_dcid.len() as u8);
        resp.extend_from_slice(client_dcid);
        resp.extend_from_slice(&0x0000_0001u32.to_be_bytes()); // QUIC v1
        resp.extend_from_slice(&0x6b33_43cfu32.to_be_bytes()); // QUIC v2
        quic_srv.send_to(&resp, peer).unwrap();
        n
    });

    let mut active_cfg = NetPostureConfig {
        probe_reddit: false,
        probe_gemini: false,
        probe_http3: true,
        probe_cn_routes: false,
        probe_ipv4: true,
        probe_ipv6: false,
        http3_targets: vec![
            ("mock_quic_ok".to_string(), quic_addr.to_string()),
            (
                "mock_quic_blackhole".to_string(),
                blackhole_addr.to_string(),
            ),
        ],
        http_timeout_ms: 240,
        ..Default::default()
    };
    active_cfg.apply_feature_flags(&FeatureFlagSet::defaults(), false);

    let rep = collect_net_posture("http3-wire-node", &active_cfg);
    let rx_len = srv_handle.join().unwrap();
    drop(blackhole_srv);
    assert_eq!(rx_len, 1200);
    assert_eq!(rep.http3_quic_targets.len(), 2);

    assert_eq!(
        rep.http3_quic_targets[0].ipv4.as_ref().unwrap().verdict,
        Http3QuicVerdict::QuicReachableV1 {
            supports_quic_v2: true,
            pmtu_1200_verified: true,
        }
    );
    assert!(matches!(
        rep.http3_quic_targets[1].ipv4.as_ref().unwrap().verdict,
        Http3QuicVerdict::Udp443TimeoutOrBlackholed { .. }
    ));
    let findings = rep.evaluate_findings();
    assert!(
        findings
            .iter()
            .any(|f| f.rule_id == "ATTR-NET-UDP443-QUIC-BLOCKED")
    );
}
