use std::fs;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::thread;

#[derive(Debug, Clone)]
struct RecordedHttpCall {
    method: String,
    path: String,
    auth: Option<String>,
    user_agent: Option<String>,
    body: String,
}

fn spawn_mock_cloud_server(
    expected_requests: usize,
) -> (
    String,
    Arc<Mutex<Vec<RecordedHttpCall>>>,
    thread::JoinHandle<()>,
) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock cloud server");
    listener
        .set_nonblocking(true)
        .expect("set mock cloud listener nonblocking");
    let addr = listener.local_addr().unwrap();
    let calls = Arc::new(Mutex::new(Vec::new()));
    let calls_bg = Arc::clone(&calls);

    let handle = thread::spawn(move || {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(8);
        for _ in 0..expected_requests {
            let mut stream = loop {
                match listener.accept() {
                    Ok((s, _)) => {
                        let _ = s.set_nonblocking(false);
                        let _ = s.set_read_timeout(Some(std::time::Duration::from_secs(3)));
                        break s;
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        if std::time::Instant::now() >= deadline {
                            return;
                        }
                        thread::sleep(std::time::Duration::from_millis(5));
                    }
                    Err(_) => return,
                }
            };
            let mut buf = Vec::new();
            let mut chunk = [0u8; 4096];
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
                    let end = pos + 4;
                    header_end = Some(end);
                    let hdr_str = String::from_utf8_lossy(&buf[..pos]);
                    for line in hdr_str.lines() {
                        if let Some((k, v)) = line.split_once(':')
                            && k.trim().eq_ignore_ascii_case("content-length")
                        {
                            content_len = v.trim().parse::<usize>().unwrap_or(0);
                        }
                    }
                }
                if let Some(end) = header_end
                    && buf.len() >= end + content_len
                {
                    break;
                }
            }

            let end = header_end.unwrap_or(buf.len());
            let hdr_str = String::from_utf8_lossy(&buf[..end.saturating_sub(4)]);
            let mut lines = hdr_str.lines();
            let req_line = lines.next().unwrap_or("");
            let mut parts = req_line.split_whitespace();
            let method = parts.next().unwrap_or("").to_string();
            let path = parts.next().unwrap_or("").to_string();
            let mut auth = None;
            let mut user_agent = None;
            for line in lines {
                if let Some((k, v)) = line.split_once(':') {
                    if k.trim().eq_ignore_ascii_case("authorization") {
                        auth = Some(v.trim().to_string());
                    } else if k.trim().eq_ignore_ascii_case("user-agent") {
                        user_agent = Some(v.trim().to_string());
                    }
                }
            }
            let body = if end <= buf.len() {
                String::from_utf8_lossy(&buf[end..]).to_string()
            } else {
                String::new()
            };

            calls_bg.lock().unwrap().push(RecordedHttpCall {
                method: method.clone(),
                path: path.clone(),
                auth,
                user_agent,
                body,
            });

            let (status_line, resp_json) = if path.starts_with("/v1/compat/yabs") {
                (
                    "HTTP/1.1 201 Created",
                    r#"{"share_id":"sh_yabs98765432","grade":"B","source_format":"yabs_v1","grade_note":"Capped at Grade B: YABS leaves PSI, %st, and 4K QD1 fdatasync unmeasured.","share_url":"/v1/share/sh_yabs98765432","html_share_url":"/share/sh_yabs98765432","shortlink_url":"https://baric.app/r/sh_yabs98765432","shortlink_card_svg_url":"https://baric.app/r/sh_yabs98765432/card.svg","card_svg_url":"/v1/share/sh_yabs98765432/card.svg","redacted_r2_key":"shares/sh_yabs98765432/redacted.json","upgrade_prompt":"Upgrade to BB-26 sweep & 48h watch to verify WAL fsync & evening-peak steal.","upgrade_commands":{"quick_bb26_sweep":"curl -fsSL https://baric.app/sh | sh -s -- sweep --publish","prime_time_48h_watch":"curl -fsSL https://baric.app/sh | sh -s -- schedule --mode systemd-user --session dqa48h --interval-mins 15 --install-user-systemd && systemctl --user daemon-reload && systemctl --user enable --now baric-watch-dqa48h.timer"}}"#,
                )
            } else if path.starts_with("/v1/share/bundles") {
                (
                    "HTTP/1.1 201 Created",
                    r#"{"share_id":"sh_demo12345678","grade":"A+","share_url":"/v1/share/sh_demo12345678","html_share_url":"/share/sh_demo12345678","shortlink_url":"https://baric.app/r/sh_demo12345678","shortlink_card_svg_url":"https://baric.app/r/sh_demo12345678/card.svg","card_svg_url":"/v1/share/sh_demo12345678/card.svg","redacted_r2_key":"public/shares/sh_demo12345678.json"}"#,
                )
            } else if path.starts_with("/v1/ingest/bundle") {
                (
                    "HTTP/1.1 202 Accepted",
                    r#"{"accepted":true,"deduplicated":false,"grade":"A","bundle_digest_fnv64":"0123456789abcdef","r2_key":"bundles/demo.json"}"#,
                )
            } else if path.contains("/heartbeat") {
                ("HTTP/1.1 200 OK", r#"{"ok":true}"#)
            } else {
                ("HTTP/1.1 200 OK", r#"{"partialSuccess":{}}"#)
            };

            let resp = format!(
                "{status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_json}",
                resp_json.len()
            );
            let _ = stream.write_all(resp.as_bytes());
        }
    });

    (format!("http://{addr}"), calls, handle)
}

#[test]
fn cli_watch_analyze_schedule_and_purge_enforce_redaction_and_zero_invasion() {
    let bin = env!("CARGO_BIN_EXE_baric");
    let state_dir = std::env::temp_dir().join(format!("baric-cli-test-{}", std::process::id()));
    let _ = fs::remove_dir_all(&state_dir);

    // 1. `baric watch` records staged frames while scrubbing IPv4 literals in terminal output
    let watch_out = Command::new(bin)
        .args([
            "watch",
            "--session",
            "smoke24h",
            "--node-id",
            "vps-198.51.100.88",
            "--samples",
            "2",
            "--interval-secs",
            "0",
            "--window-ms",
            "15",
            "--state-dir",
        ])
        .arg(&state_dir)
        .output()
        .expect("run baric watch");
    assert!(watch_out.status.success());

    // 2. `baric analyze --share markdown` synthesizes `baric.bundle.v1` and scrubs IPv4 node_id
    let analyze_md = Command::new(bin)
        .args([
            "analyze",
            "--session",
            "smoke24h",
            "--share",
            "markdown",
            "--state-dir",
        ])
        .arg(&state_dir)
        .output()
        .expect("run baric analyze markdown");
    assert!(analyze_md.status.success());
    let md_txt = String::from_utf8_lossy(&analyze_md.stdout);
    assert!(md_txt.contains("baric.bundle.v1"));
    assert!(
        !md_txt.contains("198.51.100.88"),
        "IP literal must be redacted in share output"
    );
    assert!(md_txt.contains("[REDACTED-IP]"));

    // 3. `baric analyze --json` outputs valid lossless `baric.bundle.v1` JSON
    let analyze_json = Command::new(bin)
        .args(["analyze", "--session", "smoke24h", "--json", "--state-dir"])
        .arg(&state_dir)
        .output()
        .expect("run baric analyze json");
    assert!(analyze_json.status.success());
    let parsed: serde_json::Value =
        serde_json::from_slice(&analyze_json.stdout).expect("valid bundle JSON");
    assert_eq!(parsed["schema_version"].as_str(), Some("baric.bundle.v1"));
    assert_eq!(
        parsed["watch_summary"]["pressure_samples"].as_u64(),
        Some(2)
    );

    // 4. `baric schedule` prints hardened read-only user templates without touching /etc
    let sched_sysd = Command::new(bin)
        .args([
            "schedule",
            "--mode",
            "systemd-user",
            "--session",
            "smoke24h",
            "--node-id",
            "hk-canary-1",
            "--interval-mins",
            "15",
        ])
        .output()
        .expect("run baric schedule systemd-user");
    assert!(sched_sysd.status.success());
    let sysd_txt = String::from_utf8_lossy(&sched_sysd.stdout);
    assert!(sysd_txt.contains("Nice=19"));
    assert!(sysd_txt.contains("ProtectSystem=strict"));

    let sched_cron = Command::new(bin)
        .args([
            "schedule",
            "--mode",
            "cron",
            "--session",
            "smoke24h",
            "--node-id",
            "hk-canary-1",
            "--interval-mins",
            "10",
        ])
        .output()
        .expect("run baric schedule cron");
    assert!(sched_cron.status.success());
    let cron_txt = String::from_utf8_lossy(&sched_cron.stdout);
    assert!(cron_txt.contains("*/10 * * * *"));
    assert!(cron_txt.contains("nice -n 19"));

    // 5. `baric purge` reclaims staged files cleanly
    let purge_out = Command::new(bin)
        .args(["purge", "--json", "--state-dir"])
        .arg(&state_dir)
        .output()
        .expect("run baric purge");
    assert!(purge_out.status.success());
    let purge_json: serde_json::Value = serde_json::from_slice(&purge_out.stdout).unwrap();
    assert_eq!(purge_json["purged"].as_bool(), Some(true));
    assert!(purge_json["reclaimed_bytes"].as_u64().unwrap_or(0) > 0);

    // 6. `baric ff` inspects, initializes baric.flags.v1 manifest, and respects --ff / BARIC_FF
    let ff_default = Command::new(bin)
        .args(["ff", "check", "net.youtube_innertube", "--json"])
        .output()
        .expect("run baric ff check");
    assert!(ff_default.status.success());
    let ff_def_json: serde_json::Value = serde_json::from_slice(&ff_default.stdout).unwrap();
    assert_eq!(ff_def_json["enabled"].as_bool(), Some(false));
    assert_eq!(ff_def_json["stage"].as_str(), Some("volatile_upstream"));

    let ff_cli_on = Command::new(bin)
        .args([
            "--ff",
            "+net.youtube_innertube",
            "ff",
            "check",
            "net.youtube_innertube",
            "--json",
        ])
        .output()
        .expect("run baric --ff +net.youtube_innertube ff check");
    assert!(ff_cli_on.status.success());
    let ff_on_json: serde_json::Value = serde_json::from_slice(&ff_cli_on.stdout).unwrap();
    assert_eq!(ff_on_json["enabled"].as_bool(), Some(true));
    assert_eq!(ff_on_json["source"].as_str(), Some("cli"));

    let manifest_path =
        std::env::temp_dir().join(format!("baric-flags-{}.json", std::process::id()));
    let ff_init = Command::new(bin)
        .args(["ff", "init", "--out"])
        .arg(&manifest_path)
        .output()
        .expect("run baric ff init");
    assert!(ff_init.status.success());
    let ff_from_file = Command::new(bin)
        .args(["--ff-file"])
        .arg(&manifest_path)
        .args(["ff", "list", "--json"])
        .output()
        .expect("run baric --ff-file ff list");
    assert!(ff_from_file.status.success());
    let ff_list_json: serde_json::Value = serde_json::from_slice(&ff_from_file.stdout).unwrap();
    assert_eq!(
        ff_list_json["schema_version"].as_str(),
        Some("baric.flags.v1")
    );
    let _ = fs::remove_file(&manifest_path);
}

#[test]
fn cli_cloud_url_otlp_env_parity_and_one_step_publish_shortlinks() {
    let bin = env!("CARGO_BIN_EXE_baric");
    let state_dir = std::env::temp_dir().join(format!("baric-cloud-dx-{}", std::process::id()));
    let _ = fs::remove_dir_all(&state_dir);

    // 1. Guardrails: `--offline` + `--publish` and `--billing-cycle monthly` must fail fast
    let bad_offline_pub = Command::new(bin)
        .args(["sweep", "--offline", "--publish"])
        .output()
        .expect("run sweep --offline --publish");
    assert!(!bad_offline_pub.status.success());
    assert!(
        String::from_utf8_lossy(&bad_offline_pub.stderr)
            .contains("cannot combine --offline with --publish")
    );

    let bad_monthly = Command::new(bin)
        .args(["publish", "--billing-cycle", "monthly"])
        .output()
        .expect("run publish --billing-cycle monthly");
    assert!(!bad_monthly.status.success());
    assert!(String::from_utf8_lossy(&bad_monthly.stderr).contains("non-monthly cycles"));

    // 2. `baric check --cloud-url` auto-derives `/v1/otlp/v1/metrics`, `/v1/otlp/v1/logs`, and `/v1/nodes/<id>/heartbeat`
    //    and forwards `BARIC_CLOUD_TOKEN` + WAF-compatible User-Agent headers!
    let (base1, calls1, h1) = spawn_mock_cloud_server(3);
    let snap_file = std::env::temp_dir().join(format!("baric-snap-{}.json", std::process::id()));
    let check_out = Command::new(bin)
        .env("BARIC_CLOUD_TOKEN", "edge-tok-123")
        .args([
            "check",
            "--node-id",
            "nrt-canary-01",
            "--window-ms",
            "15",
            "--record-session",
            "dx24h",
            "--state-dir",
        ])
        .arg(&state_dir)
        .args(["--cloud-url", &format!("{base1}/v1"), "--json"])
        .output()
        .expect("run baric check --cloud-url");
    assert!(
        check_out.status.success(),
        "check failed: {}",
        String::from_utf8_lossy(&check_out.stderr)
    );
    fs::write(&snap_file, &check_out.stdout).unwrap();
    h1.join().unwrap();

    let rec1 = calls1.lock().unwrap().clone();
    assert_eq!(rec1.len(), 3);
    assert_eq!(rec1[0].method, "POST");
    assert_eq!(rec1[0].path, "/v1/otlp/v1/metrics");
    assert_eq!(rec1[1].path, "/v1/otlp/v1/logs");
    assert_eq!(rec1[2].path, "/v1/nodes/nrt-canary-01/heartbeat");
    assert_eq!(rec1[0].auth.as_deref(), Some("Bearer edge-tok-123"));
    assert_eq!(rec1[2].auth.as_deref(), Some("Bearer edge-tok-123"));
    assert!(
        rec1[0]
            .user_agent
            .as_deref()
            .unwrap_or("")
            .starts_with("Baric-OTLP/")
    );
    assert!(
        rec1[2]
            .user_agent
            .as_deref()
            .unwrap_or("")
            .starts_with("baric-cli/")
    );

    // 3. ADR-0004: `OTEL_EXPORTER_OTLP_ENDPOINT` + `BARIC_CLOUD_URL` provide config ONLY when `--export-otlp` / `--publish` are explicitly passed!
    let (base2, calls2, h2) = spawn_mock_cloud_server(3);
    let silent_replay = Command::new(bin)
        .env("OTEL_EXPORTER_OTLP_ENDPOINT", format!("{base2}/v1/otlp"))
        .env("BARIC_CLOUD_URL", &base2)
        .args(["replay", "--evidence"])
        .arg(&snap_file)
        .arg("--json")
        .output()
        .expect("run silent baric replay with env vars only");
    assert!(silent_replay.status.success());
    assert_eq!(
        calls2.lock().unwrap().len(),
        0,
        "ambient OTEL/BARIC_CLOUD_URL env vars must trigger 0 wire calls without explicit CLI export flags"
    );

    let replay_out = Command::new(bin)
        .env("OTEL_EXPORTER_OTLP_ENDPOINT", format!("{base2}/v1/otlp"))
        .env("BARIC_CLOUD_URL", &base2)
        .args(["replay", "--evidence"])
        .arg(&snap_file)
        .args([
            "--export-otlp",
            "--publish",
            "--provider",
            "hetzner",
            "--region",
            "nrt",
            "--billing-cycle",
            "annual",
            "--annual-cost-cents",
            "1900",
            "--json",
        ])
        .output()
        .expect("run baric replay --publish --json");
    assert!(
        replay_out.status.success(),
        "replay failed: {}",
        String::from_utf8_lossy(&replay_out.stderr)
    );
    h2.join().unwrap();
    // stdout must remain pure valid report.v1 JSON even when --publish is active!
    let replay_json: serde_json::Value =
        serde_json::from_slice(&replay_out.stdout).expect("stdout must remain pure JSON");
    assert_eq!(replay_json["schema_version"].as_str(), Some("report.v1"));
    let replay_stderr = String::from_utf8_lossy(&replay_out.stderr);
    assert!(replay_stderr.contains("https://baric.app/r/sh_demo12345678"));
    assert!(replay_stderr.contains("https://baric.app/r/sh_demo12345678/card.svg"));

    let rec2 = calls2.lock().unwrap().clone();
    assert_eq!(rec2[0].path, "/v1/otlp/v1/metrics");
    assert_eq!(rec2[1].path, "/v1/otlp/v1/logs");
    assert_eq!(rec2[2].path, "/v1/share/bundles");
    let pub_body: serde_json::Value = serde_json::from_str(&rec2[2].body).unwrap();
    assert_eq!(pub_body["provider_slug"].as_str(), Some("hetzner"));
    assert_eq!(pub_body["region_code"].as_str(), Some("nrt"));
    assert_eq!(pub_body["billing_cycle"].as_str(), Some("annual"));
    assert_eq!(pub_body["annual_cost_cents"].as_u64(), Some(1900));

    // 4a. ADR-0004 Plane C/D separation: `baric analyze --cloud-url ... --publish` WITHOUT `--sync-cloud`
    //     uses `--cloud-url` strictly as the Plane D Share Wall endpoint (`/v1/share/bundles` only)!
    let (base3a, calls3a, h3a) = spawn_mock_cloud_server(1);
    let analyze_pub_only = Command::new(bin)
        .args(["analyze", "--session", "dx24h", "--state-dir"])
        .arg(&state_dir)
        .args(["--cloud-url", &base3a, "--publish", "--json"])
        .output()
        .expect("run baric analyze --cloud-url --publish --json");
    assert!(
        analyze_pub_only.status.success(),
        "analyze --publish failed: {}",
        String::from_utf8_lossy(&analyze_pub_only.stderr)
    );
    h3a.join().unwrap();
    let rec3a = calls3a.lock().unwrap().clone();
    assert_eq!(rec3a.len(), 1);
    assert_eq!(rec3a[0].path, "/v1/share/bundles");

    // 4b. `baric analyze --sync-cloud --cloud-url ... --publish` explicitly authorizes BOTH Plane C
    //     (`/v1/ingest/bundle`) AND Plane D (`/v1/share/bundles`)!
    let (base3, calls3, h3) = spawn_mock_cloud_server(2);
    let analyze_out = Command::new(bin)
        .args(["analyze", "--session", "dx24h", "--state-dir"])
        .arg(&state_dir)
        .args(["--sync-cloud", "--cloud-url", &base3, "--publish", "--json"])
        .output()
        .expect("run baric analyze --sync-cloud --cloud-url --publish --json");
    assert!(
        analyze_out.status.success(),
        "analyze failed: {}",
        String::from_utf8_lossy(&analyze_out.stderr)
    );
    h3.join().unwrap();
    let bundle_json: serde_json::Value =
        serde_json::from_slice(&analyze_out.stdout).expect("pure bundle JSON on stdout");
    assert_eq!(
        bundle_json["schema_version"].as_str(),
        Some("baric.bundle.v1")
    );
    let rec3 = calls3.lock().unwrap().clone();
    assert_eq!(rec3.len(), 2);
    assert_eq!(rec3[0].path, "/v1/ingest/bundle");
    assert_eq!(rec3[1].path, "/v1/share/bundles");

    // 5. Standalone `baric publish --session dx24h` & `baric publish --session dx24h --json`
    let (base4, calls4, h4) = spawn_mock_cloud_server(2);
    let pub_term = Command::new(bin)
        .args([
            "publish",
            "--session",
            "dx24h",
            "--provider",
            "netcup",
            "--region",
            "nue",
            "--cloud-url",
            &base4,
            "--state-dir",
        ])
        .arg(&state_dir)
        .output()
        .expect("run baric publish terminal");
    assert!(pub_term.status.success());
    let pub_stdout = String::from_utf8_lossy(&pub_term.stdout);
    assert!(pub_stdout.contains("Shortlink      : https://baric.app/r/sh_demo12345678"));
    assert!(pub_stdout.contains("Markdown Embed : [![Baric nrt-canary-01 (A+)]"));

    let pub_json_cmd = Command::new(bin)
        .args(["publish", "--evidence"])
        .arg(&snap_file)
        .args(["--cloud-url", &base4, "--json"])
        .output()
        .expect("run baric publish --json");
    assert!(pub_json_cmd.status.success());
    h4.join().unwrap();
    let receipt_json: serde_json::Value = serde_json::from_slice(&pub_json_cmd.stdout).unwrap();
    assert_eq!(receipt_json["share_id"].as_str(), Some("sh_demo12345678"));
    assert_eq!(calls4.lock().unwrap().len(), 2);

    // 6. Security boundary: external `--heartbeat-url` and external `--otlp-endpoint` on a distinct origin
    //    must NEVER receive `BARIC_CLOUD_TOKEN`!
    let (ext_base, ext_calls, ext_h) = spawn_mock_cloud_server(3);
    let ext_check = Command::new(bin)
        .env("BARIC_CLOUD_TOKEN", "secret-cloud-only-token")
        .env("BARIC_CLOUD_URL", "https://api.usebaric.com")
        .args([
            "check",
            "--node-id",
            "nrt-canary-01",
            "--window-ms",
            "10",
            "--otlp-endpoint",
            &ext_base,
            "--heartbeat-url",
            &format!("{ext_base}/deadman-ping"),
            "--json",
        ])
        .output()
        .expect("run check with external otlp & heartbeat");
    assert!(ext_check.status.success());
    ext_h.join().unwrap();
    let ext_rec = ext_calls.lock().unwrap().clone();
    assert_eq!(ext_rec.len(), 3);
    assert_eq!(
        ext_rec[0].auth, None,
        "external --otlp-endpoint must NOT receive BARIC_CLOUD_TOKEN"
    );
    assert_eq!(
        ext_rec[2].auth, None,
        "external --heartbeat-url must NOT receive BARIC_CLOUD_TOKEN"
    );

    let _ = fs::remove_file(&snap_file);
    let _ = fs::remove_dir_all(&state_dir);
}

#[test]
fn cli_export_otlp_requires_explicit_collector_and_never_falls_back_to_baric_cloud() {
    let bin = env!("CARGO_BIN_EXE_baric");
    let state_dir = std::env::temp_dir().join(format!("baric-otlp-plane-{}", std::process::id()));
    let _ = fs::remove_dir_all(&state_dir);

    // Capture a local evidence file for `replay --evidence` cases.
    let snap_file =
        std::env::temp_dir().join(format!("baric-otlp-snap-{}.json", std::process::id()));
    let snap_out = Command::new(bin)
        .args(["check", "--window-ms", "10", "--json"])
        .output()
        .expect("run baric check --json for evidence capture");
    assert!(snap_out.status.success());
    fs::write(&snap_file, &snap_out.stdout).unwrap();

    // Seed one watch frame so `analyze` reaches the OTLP plane check with a real session.
    let watch_out = Command::new(bin)
        .args([
            "watch",
            "--session",
            "ot",
            "--samples",
            "1",
            "--interval-secs",
            "0",
            "--window-ms",
            "10",
            "--state-dir",
        ])
        .arg(&state_dir)
        .output()
        .expect("run baric watch to seed session");
    assert!(watch_out.status.success());

    // ADR-0004 Plane B vs C: `BARIC_CLOUD_URL` is endpoint CONFIG only. `--export-otlp`
    // without `--otlp-endpoint` / `OTEL_EXPORTER_OTLP_ENDPOINT` must fail closed BEFORE
    // opening any socket — it must never fall back to the private Cloud OTLP receiver
    // (which would enroll Fleet node state behind a third-party-export flag).
    let (base, cloud_calls, _cloud_thread) = spawn_mock_cloud_server(1);
    let negative_cases: Vec<Vec<String>> = vec![
        vec![
            "check".into(),
            "--window-ms".into(),
            "10".into(),
            "--export-otlp".into(),
        ],
        vec!["sweep".into(), "--fast".into(), "--export-otlp".into()],
        vec![
            "watch".into(),
            "--session".into(),
            "ot".into(),
            "--samples".into(),
            "1".into(),
            "--state-dir".into(),
            state_dir.to_string_lossy().to_string(),
            "--export-otlp".into(),
        ],
        vec![
            "analyze".into(),
            "--session".into(),
            "ot".into(),
            "--state-dir".into(),
            state_dir.to_string_lossy().to_string(),
            "--export-otlp".into(),
        ],
        vec![
            "replay".into(),
            "--evidence".into(),
            snap_file.to_string_lossy().to_string(),
            "--export-otlp".into(),
        ],
    ];
    for case in &negative_cases {
        let out = Command::new(bin)
            .env("BARIC_CLOUD_URL", &base)
            .env_remove("OTEL_EXPORTER_OTLP_ENDPOINT")
            .args(case.iter().map(String::as_str))
            .output()
            .unwrap_or_else(|_| panic!("run baric {}", case.join(" ")));
        assert!(
            !out.status.success(),
            "`baric {}` must fail without an explicit OTLP collector",
            case.join(" ")
        );
        assert!(
            String::from_utf8_lossy(&out.stderr).contains(
                "--export-otlp requires --otlp-endpoint <URL> or OTEL_EXPORTER_OTLP_ENDPOINT"
            ),
            "`baric {}` stderr: {}",
            case.join(" "),
            String::from_utf8_lossy(&out.stderr)
        );
    }
    thread::sleep(std::time::Duration::from_millis(60));
    assert!(
        cloud_calls.lock().unwrap().is_empty(),
        "no request may be emitted to BARIC_CLOUD_URL when --export-otlp lacks a collector"
    );

    // Offline veto stays fail-closed (exit 2) even before collector validation.
    let veto = Command::new(bin)
        .env("BARIC_CLOUD_URL", &base)
        .args(["replay", "--offline", "--export-otlp", "--evidence"])
        .arg(&snap_file)
        .output()
        .expect("run replay --offline --export-otlp");
    assert_eq!(veto.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&veto.stderr).contains("[offline-veto]"));

    // Positive control: an explicitly passed `--otlp-endpoint` on a DISTINCT collector origin
    // still receives metrics + logs on `replay --export-otlp`, while the ambient
    // `BARIC_CLOUD_URL` fleet plane stays untouched and receives no bearer token.
    let (otlp_base, otlp_calls, _otlp_thread) = spawn_mock_cloud_server(2);
    let replay_otlp = Command::new(bin)
        .env("BARIC_CLOUD_URL", &base)
        .env("BARIC_CLOUD_TOKEN", "secret-cloud-only-token")
        .args(["replay", "--evidence"])
        .arg(&snap_file)
        .args([
            "--export-otlp",
            "--otlp-endpoint",
            &format!("{otlp_base}/v1/otlp"),
            "--json",
        ])
        .output()
        .expect("run replay --export-otlp --otlp-endpoint");
    assert!(
        replay_otlp.status.success(),
        "replay --export-otlp --otlp-endpoint failed: {}",
        String::from_utf8_lossy(&replay_otlp.stderr)
    );
    _otlp_thread.join().unwrap();
    let recorded = otlp_calls.lock().unwrap().clone();
    assert_eq!(recorded.len(), 2);
    assert_eq!(recorded[0].path, "/v1/otlp/v1/metrics");
    assert_eq!(recorded[1].path, "/v1/otlp/v1/logs");
    assert_eq!(
        recorded[0].auth, None,
        "distinct-origin OTLP collector must NOT receive BARIC_CLOUD_TOKEN"
    );
    thread::sleep(std::time::Duration::from_millis(60));
    assert!(
        cloud_calls.lock().unwrap().is_empty(),
        "Fleet plane must stay at 0 requests for OTLP-only operation"
    );

    let _ = fs::remove_file(&snap_file);
    let _ = fs::remove_dir_all(&state_dir);
}

#[test]
fn cli_net_record_session_can_synthesize_analyze_bundle_without_pressure_samples() {
    let bin = env!("CARGO_BIN_EXE_baric");
    let state_dir = std::env::temp_dir().join(format!("baric-cli-netonly-{}", std::process::id()));
    let _ = fs::remove_dir_all(&state_dir);

    let net_cmd = Command::new(bin)
        .args([
            "--ff",
            "-net.reddit_anon,-net.gemini_api,-net.cn_return_hops,-net.youtube_innertube",
            "net",
            "--node-id",
            "nrt-net-only-01",
            "--record-session",
            "net-diag",
            "--state-dir",
        ])
        .arg(&state_dir)
        .output()
        .expect("run baric net --record-session");
    assert!(
        net_cmd.status.success(),
        "baric net failed: {}",
        String::from_utf8_lossy(&net_cmd.stderr)
    );

    let analyze_cmd = Command::new(bin)
        .args(["analyze", "--session", "net-diag", "--json", "--state-dir"])
        .arg(&state_dir)
        .output()
        .expect("run baric analyze --session net-diag --json");
    assert!(
        analyze_cmd.status.success(),
        "baric analyze on network-only session failed: {}",
        String::from_utf8_lossy(&analyze_cmd.stderr)
    );
    let bundle: serde_json::Value = serde_json::from_slice(&analyze_cmd.stdout).unwrap();
    assert_eq!(bundle["schema_version"].as_str(), Some("baric.bundle.v1"));
    assert_eq!(
        bundle["watch_summary"]["pressure_samples"].as_u64(),
        Some(0)
    );
    assert_eq!(
        bundle["latest_report"]["telemetry"]["sample_window_ms"].as_u64(),
        Some(0)
    );
    assert_eq!(
        bundle["latest_report"]["telemetry"]["cpu_thermal"]["cpu_steal_pct"]["state"].as_str(),
        Some("unknown")
    );
    assert_eq!(
        bundle["latest_net_posture"]["schema_version"].as_str(),
        Some("baric.net_posture.v1")
    );

    let _ = fs::remove_dir_all(&state_dir);
}

#[test]
fn cli_sweep_bb26_and_net_ai_flag_execute_offline_and_populate_contracts() {
    let bin = env!("CARGO_BIN_EXE_baric");
    let work_dir = std::env::temp_dir().join(format!("baric-cli-bb26-{}", std::process::id()));
    let _ = fs::remove_dir_all(&work_dir);
    fs::create_dir_all(&work_dir).unwrap();

    // 1. `baric sweep --fast --offline --force --json` emits BB-26 gates, indices, digest, Track A/B/D
    let sweep_cmd = Command::new(bin)
        .args([
            "sweep",
            "--node-id",
            "bb26-smoke-01",
            "--fast",
            "--offline",
            "--force",
            "--work-dir",
        ])
        .arg(&work_dir)
        .arg("--json")
        .output()
        .expect("run baric sweep --fast --offline --force --json");
    assert!(
        sweep_cmd.status.success(),
        "baric sweep failed: {}",
        String::from_utf8_lossy(&sweep_cmd.stderr)
    );
    let rep: serde_json::Value = serde_json::from_slice(&sweep_cmd.stdout).unwrap();
    assert_eq!(
        rep["benchmarks"]["baricbench"]["edition"].as_str(),
        Some("BB-26")
    );
    assert_eq!(
        rep["benchmarks"]["baricbench"]["reference_anchor"].as_u64(),
        Some(1000)
    );
    assert!(
        rep["benchmarks"]["vfs_meta"]["metadata_ops_per_sec"]
            .as_f64()
            .unwrap_or(0.0)
            > 0.0
    );
    assert!(
        rep["benchmarks"]["bundler_burst"]["transform_mib_s"]
            .as_f64()
            .unwrap_or(0.0)
            > 0.0
    );
    assert!(
        rep["benchmarks"]["edge_tls_static"]["x25519_handshakes_per_sec"]
            .as_f64()
            .unwrap_or(0.0)
            > 0.0
    );
    assert!(
        rep["benchmarks"]["edge_tls_static"]["sendfile_mib_s"]
            .as_f64()
            .unwrap_or(0.0)
            > 0.0
    );
    assert!(
        rep["benchmarks"]["baricbench"]["track_c_edge_http3_index"]
            .as_u64()
            .unwrap_or(0)
            > 0
    );
    assert!(
        rep["benchmarks"]["tx_storage"]["qos_ceiling"]["rand_read_4k_high_qd_iops"]
            .as_f64()
            .unwrap_or(0.0)
            > 0.0
    );
    assert_eq!(
        rep["benchmarks"]["receipt"]["execution_digest"]["edition"].as_str(),
        Some("BB-26")
    );
    assert!(rep["inventory"]["runtime_sandbox"].is_object());
    assert!(rep["inventory"]["dev_limits"].is_object());
    assert!(rep["inventory"]["edge_transport"].is_object());
    assert_eq!(fs::read_dir(&work_dir).unwrap().count(), 0);
    let _ = fs::remove_dir_all(&work_dir);

    // 2. `baric net --ai` respects `-net.ai_apis,-net.gemini_api` kill-switch cleanly offline
    let net_ai_cmd = Command::new(bin)
        .args([
            "--ff",
            "-net.ai_apis,-net.gemini_api",
            "net",
            "--ai",
            "--json",
        ])
        .output()
        .expect("run baric net --ai");
    assert!(
        net_ai_cmd.status.success(),
        "baric net --ai failed: {}",
        String::from_utf8_lossy(&net_ai_cmd.stderr)
    );
    let net_ai_json: serde_json::Value = serde_json::from_slice(&net_ai_cmd.stdout).unwrap();
    assert_eq!(net_ai_json["outbound_net_bytes_est"].as_u64(), Some(0));
    let gated = net_ai_json["gated_probes"].as_array().unwrap();
    assert!(
        gated
            .iter()
            .any(|v| v.as_str().unwrap_or("").contains("net.ai_apis"))
    );

    // 3. `baric net --http3` respects `-net.http3_quic` kill-switch cleanly offline
    let net_h3_cmd = Command::new(bin)
        .args(["--ff", "-net.http3_quic", "net", "--http3", "--json"])
        .output()
        .expect("run baric net --http3");
    assert!(
        net_h3_cmd.status.success(),
        "baric net --http3 failed: {}",
        String::from_utf8_lossy(&net_h3_cmd.stderr)
    );
    let net_h3_json: serde_json::Value = serde_json::from_slice(&net_h3_cmd.stdout).unwrap();
    assert_eq!(net_h3_json["outbound_net_bytes_est"].as_u64(), Some(0));
    let h3_gated = net_h3_json["gated_probes"].as_array().unwrap();
    assert!(
        h3_gated
            .iter()
            .any(|v| v.as_str().unwrap_or("").contains("net.http3_quic"))
    );
}

#[test]
fn cli_publish_with_yabs_and_fit_replay_from_yabs_scrub_pii_before_wire_and_render_upgrade() {
    let bin = env!("CARGO_BIN_EXE_baric");
    let tmp_dir = std::env::temp_dir().join(format!("baric-cli-yabs-{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp_dir);
    fs::create_dir_all(&tmp_dir).unwrap();
    let yabs_file = tmp_dir.join("sample_yabs.json");

    let dirty_yabs = r#"{
        "version": "v2026-10-31",
        "time": "20261031-142210",
        "os": { "arch": "aarch64", "distro": "Ubuntu 24.04 LTS (/home/carol/box)", "kernel": "6.8.0-arm64", "uptime": 7200, "vm": "kvm" },
        "net": { "ipv4": true, "ipv6": true },
        "cpu": { "model": "Neoverse-N1", "cores": 4, "freq": "3.00 GHz", "aes": true, "virt": false },
        "mem": { "ram": 8388608, "swap": 1048576, "disk": 62914560, "size_units": "KB" },
        "ip_info": {
            "protocol": "IPv4",
            "ip": "198.51.100.77",
            "isp": "Oracle Cloud",
            "asn": "AS31898 Oracle Corporation",
            "org": "Carol Personal Org carol@secret-domain.org",
            "city": "Singapore"
        },
        "fio": [
            { "speed_units": "KBps" },
            { "bs": "4k", "speed_r": 90000, "iops_r": 22500, "speed_w": 92000, "iops_w": 23000, "speed_rw": 182000, "iops_rw": 45500 },
            { "bs": "1m", "speed_r": 650000, "iops_r": 634, "speed_w": 670000, "iops_w": 654, "speed_rw": 1320000, "iops_rw": 1288 }
        ],
        "iperf": [
            { "mode": "IPv4", "provider": "Clouvider", "loc": "London, UK (10G)", "send": "2.10 Gbits/sec", "recv": "4.50 Gbits/sec" }
        ],
        "geekbench": [
            { "version": 6, "single": 1150, "multi": 3920, "url": "https://browser.geekbench.com/v6/cpu/88776655/claim?key=TOP_SECRET_GB_KEY" }
        ]
    }"#;
    fs::write(&yabs_file, dirty_yabs).unwrap();

    // 1. Offline `baric fit --from-yabs` evaluates all 46 apps without touching local `/proc`
    let fit_cmd = Command::new(bin)
        .args(["fit", "--from-yabs"])
        .arg(&yabs_file)
        .arg("--json")
        .output()
        .expect("run baric fit --from-yabs");
    assert!(
        fit_cmd.status.success(),
        "baric fit --from-yabs failed: {}",
        String::from_utf8_lossy(&fit_cmd.stderr)
    );
    let verdicts: serde_json::Value = serde_json::from_slice(&fit_cmd.stdout).unwrap();
    let arr = verdicts.as_array().unwrap();
    assert_eq!(arr.len(), 46);
    assert!(
        arr.iter().all(|v| v["status"].as_str() != Some("ready")),
        "pure YABS fit must mark unverified fsync/steal/free-disk apps Conditional rather than Ready"
    );

    // 2. Offline `baric replay --from-yabs --share let` renders YABS Compat Bridge summary & redacts PII
    let replay_cmd = Command::new(bin)
        .args(["replay", "--from-yabs"])
        .arg(&yabs_file)
        .args(["--share", "let"])
        .output()
        .expect("run baric replay --from-yabs");
    assert!(replay_cmd.status.success());
    let let_out = String::from_utf8_lossy(&replay_cmd.stdout);
    assert!(let_out.contains("YABS Compat Bridge: version=v2026-10-31"));
    assert!(let_out.contains("GB6=1150/3920"));
    assert!(!let_out.contains("carol"));
    assert!(!let_out.contains("TOP_SECRET_GB_KEY"));
    assert!(!let_out.contains("198.51.100.77"));

    // 3. `baric publish --with-yabs` posts to `/v1/compat/yabs` with PII & claim keys already scrubbed client-side
    let (mock_url, calls, handle) = spawn_mock_cloud_server(1);
    let pub_cmd = Command::new(bin)
        .args(["publish", "--with-yabs"])
        .arg(&yabs_file)
        .args([
            "--provider",
            "oracle",
            "--region",
            "sin",
            "--billing-cycle",
            "annual",
            "--annual-cost-cents",
            "1500",
            "--cloud-url",
            &mock_url,
        ])
        .output()
        .expect("run baric publish --with-yabs");
    assert!(
        pub_cmd.status.success(),
        "baric publish --with-yabs failed: {}",
        String::from_utf8_lossy(&pub_cmd.stderr)
    );
    handle.join().unwrap();

    let recorded = calls.lock().unwrap().clone();
    assert_eq!(recorded.len(), 1);
    assert_eq!(recorded[0].method, "POST");
    assert_eq!(recorded[0].path, "/v1/compat/yabs");
    assert!(
        !recorded[0].body.contains("TOP_SECRET_GB_KEY"),
        "leaked Geekbench claim secret over wire!"
    );
    assert!(
        !recorded[0].body.contains("198.51.100.77"),
        "leaked raw IPv4 over wire!"
    );
    assert!(
        !recorded[0].body.contains("carol"),
        "leaked username/email over wire!"
    );
    let wire_json: serde_json::Value = serde_json::from_str(&recorded[0].body).unwrap();
    assert_eq!(wire_json["node_id"].as_str(), Some("yabs-aarch64-4c-8192m"));
    assert_eq!(
        wire_json["yabs"]["geekbench"][0]["url"].as_str(),
        Some("https://browser.geekbench.com/v6/cpu/88776655")
    );

    let pub_out = String::from_utf8_lossy(&pub_cmd.stdout);
    assert!(pub_out.contains("Shortlink      : https://baric.app/r/sh_yabs98765432"));
    assert!(
        pub_out.contains(
            "Verify BB-26   : curl -fsSL https://baric.app/sh | sh -s -- sweep --publish"
        )
    );
    assert!(
        pub_out.contains("48h Peak Watch : curl -fsSL https://baric.app/sh | sh -s -- schedule")
    );
    assert!(pub_out.contains("systemctl --user enable --now baric-watch-dqa48h.timer"));

    let _ = fs::remove_dir_all(&tmp_dir);
}

#[test]
fn cli_net_download_emits_report_v1_replays_cleanly_and_preserves_legacy_net_probes() {
    use std::io::{BufRead, BufReader, Write};
    use std::net::TcpListener;
    use std::sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    };
    use std::thread;
    use std::time::Duration;

    let bin = env!("CARGO_BIN_EXE_baric");
    let work_dir = std::env::temp_dir().join(format!("baric-cli-issue5-{}", std::process::id()));
    let _ = fs::remove_dir_all(&work_dir);
    fs::create_dir_all(&work_dir).unwrap();
    let state_dir = work_dir.join("state");

    let payload = vec![0x42_u8; 8_192];
    let expected_sha = baric_probe::sha256_hex(&payload);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let _ = listener.set_nonblocking(true);
    let addr = listener.local_addr().unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let req_count = Arc::new(AtomicU64::new(0));
    let warm206_count = Arc::new(AtomicU64::new(0));

    let srv_stop = Arc::clone(&stop);
    let srv_cnt = Arc::clone(&req_count);
    let srv_warm = Arc::clone(&warm206_count);
    let srv_body = payload.clone();
    let srv = thread::spawn(move || {
        while !srv_stop.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((mut sock, _)) => {
                    srv_cnt.fetch_add(1, Ordering::SeqCst);
                    let mut rdr = BufReader::new(sock.try_clone().unwrap());
                    let mut first_line = String::new();
                    let _ = rdr.read_line(&mut first_line);
                    loop {
                        let mut ln = String::new();
                        if rdr.read_line(&mut ln).unwrap_or(0) == 0 || ln == "\r\n" || ln == "\n" {
                            break;
                        }
                    }
                    let path = first_line.split_whitespace().nth(1).unwrap_or("/");
                    let hdr = if path.starts_with("/warmup206")
                        && srv_warm.fetch_add(1, Ordering::SeqCst) == 0
                    {
                        format!(
                            "HTTP/1.1 206 Partial Content\r\nContent-Type: application/octet-stream\r\nContent-Range: bytes 0-{}/{}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            srv_body.len() - 1,
                            srv_body.len(),
                            srv_body.len()
                        )
                    } else {
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            srv_body.len()
                        )
                    };
                    let _ = sock.write_all(hdr.as_bytes());
                    let _ = sock.write_all(&srv_body);
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(2));
                }
                Err(_) => break,
            }
        }
    });

    let dl_url = format!("http://{addr}/fixture8k");

    // 1. Omitting `--automation-rights verified` fails closed before sending a single request
    let unapproved = Command::new(bin)
        .args([
            "net",
            "--node-id",
            "issue5-node",
            "--qualify-download-url",
            &dl_url,
            "--json",
        ])
        .output()
        .expect("run unapproved baric net");
    assert!(!unapproved.status.success());
    assert_eq!(req_count.load(Ordering::SeqCst), 0);

    // 2. Authorized run with `--out`, `--record-session`, `--expected-bytes`, and `--expected-sha256`
    //    emits valid `report.v1` JSON that round-trips through `baric replay --evidence` AND `baric analyze`!
    let out_report = work_dir.join("net_dl_report.v1.json");
    let approved = Command::new(bin)
        .args([
            "net",
            "--node-id",
            "issue5-node",
            "--qualify-download-url",
            &dl_url,
            "--automation-rights",
            "verified",
            "--streams",
            "2",
            "--max-bytes",
            "65536",
            "--expected-bytes",
            "8192",
            "--expected-sha256",
            &expected_sha,
            "--record-session",
            "dl-sess",
            "--state-dir",
        ])
        .arg(&state_dir)
        .arg("--out")
        .arg(&out_report)
        .arg("--json")
        .output()
        .expect("run approved baric net");
    assert!(
        approved.status.success(),
        "approved baric net failed: {}",
        String::from_utf8_lossy(&approved.stderr)
    );

    let rep_val: serde_json::Value = serde_json::from_slice(&approved.stdout).unwrap();
    assert_eq!(rep_val["schema_version"].as_str(), Some("report.v1"));
    assert_eq!(
        rep_val["net_quality_evaluations"][0]["verdict"].as_str(),
        Some("verified_window_goodput")
    );
    assert_eq!(
        rep_val["net_quality_receipts"][0]["budget_receipt"]["unsettled_reservations"].as_u64(),
        Some(0)
    );

    let replay_ok = Command::new(bin)
        .args(["replay", "--evidence"])
        .arg(&out_report)
        .args(["--share", "markdown"])
        .output()
        .expect("run baric replay on net download report.v1");
    assert!(
        replay_ok.status.success(),
        "baric replay failed: {}",
        String::from_utf8_lossy(&replay_ok.stderr)
    );
    let replay_md = String::from_utf8_lossy(&replay_ok.stdout);
    assert!(replay_md.contains("VERIFIED_WINDOW_GOODPUT"));

    // Record a second FAILED (`PROOF_REJECTED` due to `--max-bytes 12288` byte cap) run into the SAME session
    // with secret query parameters (`?token=TOP_SECRET_PRESIGNED`) to verify RC Item #1 (both succeeded &
    // failed runs persist sanitized receipts through `baric analyze`!).
    let dl_url_with_secret = format!("{dl_url}?token=TOP_SECRET_PRESIGNED#frag");
    let rejected_run = Command::new(bin)
        .args([
            "net",
            "--node-id",
            "issue5-node",
            "--qualify-download-url",
            &dl_url_with_secret,
            "--automation-rights",
            "verified",
            "--streams",
            "2",
            "--max-bytes",
            "12288",
            "--record-session",
            "dl-sess",
            "--state-dir",
        ])
        .arg(&state_dir)
        .arg("--json")
        .output()
        .expect("run byte-capped baric net");
    assert!(rejected_run.status.success());

    let analyze_ok = Command::new(bin)
        .args(["analyze", "--session", "dl-sess", "--json", "--state-dir"])
        .arg(&state_dir)
        .output()
        .expect("run baric analyze on dl-sess");
    assert!(analyze_ok.status.success());
    let analyze_raw = String::from_utf8_lossy(&analyze_ok.stdout);
    assert!(
        !analyze_raw.contains("TOP_SECRET_PRESIGNED") && !analyze_raw.contains("127.0.0.1"),
        "analyze session output leaked raw IP or URL query token: {analyze_raw}"
    );
    let bundle_val: serde_json::Value = serde_json::from_slice(&analyze_ok.stdout).unwrap();
    assert_eq!(
        bundle_val["latest_report"]["net_quality_evaluations"][0]["verdict"].as_str(),
        Some("verified_window_goodput")
    );
    assert_eq!(
        bundle_val["latest_report"]["net_quality_evaluations"][1]["verdict"].as_str(),
        Some("proof_rejected")
    );
    assert_eq!(
        bundle_val["latest_report"]["net_quality_receipts"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
    assert_eq!(
        bundle_val["latest_report"]["net_quality_receipts"][0]["independent_digest_supplied"]
            .as_bool(),
        Some(true)
    );
    assert_eq!(
        bundle_val["latest_report"]["net_quality_receipts"][1]["budget_receipt"]["stop_reason"]
            .as_str(),
        Some("byte_cap")
    );

    // Bundle saved by `baric analyze --out` re-verifies cleanly through `baric replay --evidence`!
    let bundle_path = work_dir.join("analyzed_bundle.v1.json");
    fs::write(
        &bundle_path,
        serde_json::to_string_pretty(&bundle_val).unwrap(),
    )
    .unwrap();
    let replay_bundle = Command::new(bin)
        .args(["replay", "--evidence"])
        .arg(&bundle_path)
        .args(["--share", "markdown"])
        .output()
        .expect("replay analyzed bundle");
    assert!(replay_bundle.status.success());
    let replay_bundle_md = String::from_utf8_lossy(&replay_bundle.stdout);
    assert!(replay_bundle_md.contains("VERIFIED_WINDOW_GOODPUT"));
    assert!(replay_bundle_md.contains("Net Quality Receipt [live-wan-download]"));

    // 3. RC Review Item #2: Tampered/malformed VerifiedWindowGoodput cards MUST fail closed on replay:
    //    - `verified_goodput_mbps: null`
    //    - `verified_goodput_mbps: 999.0` (arithmetic mismatch)
    //    - `elapsed_ms: 0`
    //    - `proof_grade: "length_matched"`
    //    - `net_quality_receipts[0].independent_digest_supplied: false`
    let mut tamper_cases: Vec<(&str, serde_json::Value)> = Vec::new();
    {
        let mut c = rep_val.clone();
        c["net_quality_evaluations"][0]["verified_goodput_mbps"] = serde_json::Value::Null;
        tamper_cases.push(("null_mbps", c));
    }
    {
        let mut c = rep_val.clone();
        c["net_quality_evaluations"][0]["verified_goodput_mbps"] = serde_json::json!(999.0);
        tamper_cases.push(("forged_999_mbps", c));
    }
    {
        let mut c = rep_val.clone();
        c["net_quality_evaluations"][0]["elapsed_ms"] = serde_json::json!(0);
        tamper_cases.push(("zero_elapsed_ms", c));
    }
    {
        let mut c = rep_val.clone();
        c["net_quality_evaluations"][0]["proof_grade"] = serde_json::json!("length_matched");
        tamper_cases.push(("wrong_proof_grade", c));
    }
    {
        let mut c = rep_val.clone();
        c["net_quality_receipts"][0]["independent_digest_supplied"] = serde_json::json!(false);
        tamper_cases.push(("false_independent_digest", c));
    }
    {
        // Stripping `net_quality_receipts` from a v0.1.2+ report while leaving `receipt_id` intact
        // leaves a dangling receipt reference and MUST fail closed!
        let mut c = rep_val.clone();
        c.as_object_mut().unwrap().remove("net_quality_receipts");
        tamper_cases.push(("stripped_receipt_dangling_id", c));
    }

    for (case_name, bad_doc) in tamper_cases {
        let p = work_dir.join(format!("tampered_{case_name}.v1.json"));
        fs::write(&p, serde_json::to_string_pretty(&bad_doc).unwrap()).unwrap();
        let out = Command::new(bin)
            .args(["replay", "--evidence"])
            .arg(&p)
            .output()
            .expect("run baric replay on tampered card");
        assert!(
            !out.status.success(),
            "tamper case '{case_name}' should have failed replay!"
        );
    }

    // 3C. v0.1.2 Item #1: Warm-up returning unrequested HTTP 206 + Content-Range followed by valid
    //     measured HTTP 200 downloads emits a clean verified report that passes `baric replay`!
    let warm206_report_path = work_dir.join("warmup206_measured200.v1.json");
    let warm206_url = format!("http://{addr}/warmup206");
    let warm206_run = Command::new(bin)
        .args([
            "net",
            "--node-id",
            "issue5-node",
            "--qualify-download-url",
            &warm206_url,
            "--automation-rights",
            "verified",
            "--streams",
            "2",
            "--max-bytes",
            "65536",
            "--expected-bytes",
            "8192",
            "--expected-sha256",
            &expected_sha,
            "--out",
        ])
        .arg(&warm206_report_path)
        .arg("--json")
        .output()
        .expect("run warmup-206 -> measured-200 baric net");
    assert!(
        warm206_run.status.success(),
        "warmup206 baric net failed: {}",
        String::from_utf8_lossy(&warm206_run.stderr)
    );
    let warm206_replay = Command::new(bin)
        .args(["replay", "--evidence"])
        .arg(&warm206_report_path)
        .args(["--share", "markdown"])
        .output()
        .expect("replay warmup206 report");
    assert!(
        warm206_replay.status.success(),
        "warmup206 report failed replay: {}",
        String::from_utf8_lossy(&warm206_replay.stderr)
    );
    assert!(String::from_utf8_lossy(&warm206_replay.stdout).contains("VERIFIED_WINDOW_GOODPUT"));

    // 3D. v0.1.2 Item #3: Legacy Range report missing `response_content_range` downgrades to
    //     `HISTORICAL_UNREVERIFIED_RECORD` (`missing_response_content_range_evidence`)!
    let mut legacy_range = rep_val.clone();
    legacy_range["net_quality_receipts"][0]["requested_range_inclusive"] =
        serde_json::json!([0, 8191]);
    let leg_rcpt_obj = legacy_range["net_quality_receipts"][0]
        .as_object_mut()
        .unwrap();
    leg_rcpt_obj.remove("response_content_range");
    leg_rcpt_obj.remove("payload_identity");
    let legacy_range_path = work_dir.join("legacy_range_no_cr.v1.json");
    fs::write(
        &legacy_range_path,
        serde_json::to_string_pretty(&legacy_range).unwrap(),
    )
    .unwrap();
    let replay_leg_range = Command::new(bin)
        .args(["replay", "--evidence"])
        .arg(&legacy_range_path)
        .args(["--share", "markdown"])
        .output()
        .expect("replay legacy range report without response_content_range");
    assert!(
        replay_leg_range.status.success(),
        "legacy range report failed replay: {}",
        String::from_utf8_lossy(&replay_leg_range.stderr)
    );
    let leg_range_md = String::from_utf8_lossy(&replay_leg_range.stdout);
    assert!(leg_range_md.contains("HISTORICAL_UNREVERIFIED_RECORD"));
    assert!(leg_range_md.contains("missing_response_content_range_evidence"));
    assert!(!leg_range_md.contains("VERIFIED_WINDOW_GOODPUT"));

    // 3B. Genuine v0.1.0 historical arithmetically consistent report (lacking both `net_quality_receipts`
    //     and `receipt_id`) replays cleanly as `HISTORICAL_UNREVERIFIED_RECORD`!
    let mut historical = rep_val.clone();
    historical
        .as_object_mut()
        .unwrap()
        .remove("net_quality_receipts");
    historical["net_quality_evaluations"][0]
        .as_object_mut()
        .unwrap()
        .remove("receipt_id");
    let hist_path = work_dir.join("historical_no_receipt.v1.json");
    fs::write(
        &hist_path,
        serde_json::to_string_pretty(&historical).unwrap(),
    )
    .unwrap();
    let replay_hist = Command::new(bin)
        .args(["replay", "--evidence"])
        .arg(&hist_path)
        .args(["--share", "markdown"])
        .output()
        .expect("replay historical unbacked report");
    assert!(
        replay_hist.status.success(),
        "historical unbacked report failed replay: {}",
        String::from_utf8_lossy(&replay_hist.stderr)
    );
    let hist_md = String::from_utf8_lossy(&replay_hist.stdout);
    assert!(hist_md.contains("HISTORICAL_UNREVERIFIED_RECORD"));
    assert!(!hist_md.contains("VERIFIED_WINDOW_GOODPUT"));

    // 4. Legacy v0.1.0 report.v1 `NetTargetProbe` (`reachable: true`, `tcp_rtt` present, no `dns_resolved`
    //    or `tcp_connect_attempts` keys) replays accurately without printing `DNS_UNRESOLVED`!
    let sweep_base = Command::new(bin)
        .args([
            "sweep",
            "--node-id",
            "legacy-node",
            "--fast",
            "--offline",
            "--force",
            "--json",
        ])
        .output()
        .expect("run fast offline sweep for base report.v1");
    assert!(sweep_base.status.success());
    let mut legacy: serde_json::Value = serde_json::from_slice(&sweep_base.stdout).unwrap();
    legacy["benchmarks"]["net_path"] = serde_json::json!({
        "offline_mode": false,
        "dns_resolve_us": 850,
        "targets": [{
            "name": "cloudflare_legacy",
            "endpoint": "1.1.1.1:443",
            "reachable": true,
            "loss_pct": 0.0,
            "tcp_rtt": {
                "samples": 3,
                "p50_us": 1200,
                "p95_us": 1500,
                "p99_us": 1600,
                "max_us": 1600,
                "mean_us": 1350
            }
        }]
    });
    let legacy_path = work_dir.join("legacy.v1.json");
    fs::write(&legacy_path, serde_json::to_string_pretty(&legacy).unwrap()).unwrap();
    let replay_legacy = Command::new(bin)
        .args(["replay", "--evidence"])
        .arg(&legacy_path)
        .args(["--share", "markdown"])
        .output()
        .expect("run baric replay on legacy report.v1");
    assert!(
        replay_legacy.status.success(),
        "legacy replay failed: {}",
        String::from_utf8_lossy(&replay_legacy.stderr)
    );
    let legacy_md = String::from_utf8_lossy(&replay_legacy.stdout);
    assert!(legacy_md.contains("cloudflare_legacy 1.2ms"));
    assert!(!legacy_md.contains("DNS_UNRESOLVED"));

    stop.store(true, Ordering::Relaxed);
    let _ = srv.join();
    let _ = fs::remove_dir_all(&work_dir);
}

#[test]
fn cli_analyze_48h_deployment_quality_assessment_and_schedule_with_sweep_e2e() {
    let bin = env!("CARGO_BIN_EXE_baric");
    let state_dir = std::env::temp_dir().join(format!("baric-dqa-cli-{}", std::process::id()));
    let _ = fs::remove_dir_all(&state_dir);
    fs::create_dir_all(state_dir.join("sessions")).unwrap();

    let base_out = Command::new(bin)
        .args([
            "sweep",
            "--node-id",
            "dqa-vps-203.0.113.42",
            "--fast",
            "--offline",
            "--force",
            "--json",
        ])
        .output()
        .expect("run fast sweep");
    assert!(base_out.status.success());
    let base_rep: serde_json::Value = serde_json::from_slice(&base_out.stdout).unwrap();

    let day1_00_utc = 1_765_324_800u64;
    let inv_frame = serde_json::json!({
        "schema_version": "baric.journal.v1",
        "session_id": "dqa48h",
        "seq": 1,
        "captured_at_unix": day1_00_utc + 4 * 3600,
        "node_id": "dqa-vps-203.0.113.42",
        "boot_id": "boot-dqa",
        "frame": {
            "frame_kind": "inventory_snapshot",
            "payload": base_rep["inventory"]
        }
    });

    let make_sweep_frame = |seq: u64, ts: u64, steal: f64, fsync_us: u64| -> serde_json::Value {
        let mut tel = base_rep["telemetry"].clone();
        tel["cpu_thermal"]["cpu_steal_pct"] =
            serde_json::json!({ "state": "observed", "value": steal });
        tel["cgroup"]["cpu_throttled_pct"] =
            serde_json::json!({ "state": "observed", "value": 0.0 });
        let mut bench = base_rep["benchmarks"].clone();
        if let Some(obj) = bench.as_object_mut() {
            obj.remove("baricbench");
        }
        bench["receipt"]["circuit_breaker_tripped"] = serde_json::Value::Null;
        bench["tx_storage"]["fdatasync_4k"]["p99_us"] = serde_json::json!(fsync_us);
        bench["tx_storage"]["fdatasync_4k"]["max_us"] = serde_json::json!(fsync_us + 200);
        serde_json::json!({
            "schema_version": "baric.journal.v1",
            "session_id": "dqa48h",
            "seq": seq,
            "captured_at_unix": ts,
            "node_id": "dqa-vps-203.0.113.42",
            "boot_id": "boot-dqa",
            "frame": {
                "frame_kind": "benchmark_sweep",
                "payload": {
                    "telemetry": tel,
                    "benchmarks": bench
                }
            }
        })
    };

    let frames = vec![
        inv_frame,
        make_sweep_frame(2, day1_00_utc + 4 * 3600, 0.8, 2500),
        make_sweep_frame(3, day1_00_utc + 7 * 3600, 0.9, 2500),
        make_sweep_frame(4, day1_00_utc + 13 * 3600, 23.6, 10_000),
        make_sweep_frame(5, day1_00_utc + 14 * 3600 + 1800, 24.1, 10_200),
        make_sweep_frame(6, day1_00_utc + 28 * 3600, 1.0, 2500),
        make_sweep_frame(7, day1_00_utc + 37 * 3600 + 900, 25.2, 10_400),
        make_sweep_frame(8, day1_00_utc + 39 * 3600, 22.9, 10_000),
        make_sweep_frame(9, day1_00_utc + 52 * 3600, 0.8, 2450),
    ];

    let ndjson: String = frames
        .iter()
        .map(|f| serde_json::to_string(f).unwrap() + "\n")
        .collect();
    fs::write(state_dir.join("sessions/dqa48h.ndjson"), ndjson).unwrap();

    let analyze_out = Command::new(bin)
        .args(["analyze", "--session", "dqa48h", "--state-dir"])
        .arg(&state_dir)
        .args(["--tz-offset", "+08:00", "--json"])
        .output()
        .expect("run baric analyze --tz-offset +08:00");
    assert!(
        analyze_out.status.success(),
        "analyze failed: {}",
        String::from_utf8_lossy(&analyze_out.stderr)
    );
    let bundle_json: serde_json::Value = serde_json::from_slice(&analyze_out.stdout).unwrap();
    assert!(bundle_json.get("refund_window_audit").is_none());
    assert_eq!(
        bundle_json["deployment_quality"]["posture"],
        "prime_time_contention_observed"
    );
    assert_eq!(bundle_json["deployment_quality"]["provisional"], false);
    assert_eq!(
        bundle_json["deployment_quality"]["consecutive_contended_evenings"],
        2
    );
    let diag = &bundle_json["deployment_quality"]["diagnostic_summary"];
    assert!(!diag["what_was_observed"].as_array().unwrap().is_empty());
    assert!(
        !diag["baseline_and_reference_changes"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    assert!(!diag["technical_next_steps"].as_array().unwrap().is_empty());
    let diag_str = serde_json::to_string(diag).unwrap();
    assert!(
        !diag_str.contains("203.0.113.42"),
        "IPv4 literal must be redacted in diagnostic_summary"
    );

    let sched_sys = Command::new(bin)
        .args([
            "schedule",
            "--mode",
            "systemd-user",
            "--session",
            "dqa48h",
            "--node-id",
            "node1",
            "--with-sweep",
            "--binary",
            "/usr/local/bin/baric",
        ])
        .output()
        .unwrap();
    assert!(sched_sys.status.success());
    assert!(String::from_utf8_lossy(&sched_sys.stdout).contains("--with-sweep --fast --quiet"));

    let _ = fs::remove_dir_all(&state_dir);
}

#[test]
fn cli_v012_maintainer_feedback_f01_f08_f13_f14_f16_f18_regressions() {
    let bin = env!("CARGO_BIN_EXE_baric");
    let scratch = std::env::temp_dir().join(format!("baric-v012-cli-reg-{}", std::process::id()));
    let _ = fs::remove_dir_all(&scratch);
    fs::create_dir_all(&scratch).expect("create cli regression scratch");

    // 1. F18: Every subcommand accepts `--help` / `-h` and `baric help <subcommand>` exiting 0 without probing
    for sub in [
        "check", "sweep", "bench", "watch", "net", "analyze", "publish", "schedule", "purge",
        "replay", "catalog", "fit", "ff",
    ] {
        for flag in ["--help", "-h"] {
            let out = Command::new(bin)
                .args([sub, flag])
                .output()
                .expect("run subcommand --help");
            assert!(
                out.status.success(),
                "`baric {sub} {flag}` failed: {}",
                String::from_utf8_lossy(&out.stderr)
            );
            let combined = format!(
                "{}{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
            assert!(
                combined.contains("USAGE") || combined.contains(&format!("baric {sub}")),
                "missing usage text for `baric {sub} {flag}`:\n{combined}"
            );
        }
        let help_sub = Command::new(bin)
            .args(["help", sub])
            .output()
            .expect("run help <subcommand>");
        assert!(help_sub.status.success(), "`baric help {sub}` failed");
    }

    // 2. F08: `baric net --cn-routes --ipv6-only` fails closed pre-dispatch with 0 IPv4 traffic
    let bad_cn_v6 = Command::new(bin)
        .args(["net", "--cn-routes", "--ipv6-only"])
        .output()
        .expect("run baric net --cn-routes --ipv6-only");
    assert!(
        !bad_cn_v6.status.success(),
        "`baric net --cn-routes --ipv6-only` must reject family contradiction pre-dispatch"
    );
    let bad_cn_err = String::from_utf8_lossy(&bad_cn_v6.stderr);
    assert!(
        bad_cn_err.contains("--cn-routes") && bad_cn_err.contains("--ipv6-only"),
        "unexpected error message: {bad_cn_err}"
    );

    // 3. F18: `sweep --dry-run --offline` omits external DNS/TCP probe and reflects disabled feature flags
    let dry_off = Command::new(bin)
        .args(["sweep", "--dry-run", "--offline", "--ff", "-bench.vfs_meta"])
        .output()
        .expect("run sweep --dry-run --offline");
    assert!(dry_off.status.success());
    let dry_json: serde_json::Value =
        serde_json::from_slice(&dry_off.stdout).expect("valid dry-run json");
    assert_eq!(dry_json["max_outbound_net_bytes"], 0);
    let prims: Vec<String> = dry_json["primitives"]
        .as_array()
        .expect("primitives array")
        .iter()
        .filter_map(|v| v.as_str().map(str::to_string))
        .collect();
    assert!(
        !prims.iter().any(|p| p.starts_with("vfs_meta")),
        "disabled bench.vfs_meta must not appear as active primitive in --dry-run: {prims:?}"
    );
    assert!(
        !prims.iter().any(|p| p.contains("DNS + bounded TCP")),
        "--offline --dry-run must not advertise outbound DNS/TCP probes: {prims:?}"
    );

    // 4. F18: `baric fit --all --app caddy` rejects conflicting target selection flags
    let conflict_fit = Command::new(bin)
        .args(["fit", "--all", "--app", "caddy"])
        .output()
        .expect("run fit --all --app caddy");
    assert!(
        !conflict_fit.status.success(),
        "`baric fit --all --app` must reject conflicting target flags"
    );

    // 5. Capture a baseline sweep JSON to construct offline F01/F13/F14/F16/F18 fixtures
    let sweep_out = Command::new(bin)
        .args([
            "sweep",
            "--node-id",
            "reg-node",
            "--fast",
            "--offline",
            "--force",
            "--json",
        ])
        .output()
        .expect("run fast offline sweep");
    assert!(sweep_out.status.success());
    let base_rep: serde_json::Value =
        serde_json::from_slice(&sweep_out.stdout).expect("parse sweep report");

    // 5a. F18 & F16: Active sweep share headers must NOT claim "纯只读探针" / "Read-Only" when temp disk I/O ran,
    // and virtualized guest disks with rotational=false must not claim physical host SSD/NVMe
    let mut virt_rep = base_rep.clone();
    virt_rep["inventory"]["virt"]["virt_kind"] = serde_json::json!("kvm");
    if let Some(mounts) = virt_rep["inventory"]["mounts"].as_array_mut()
        && let Some(m0) = mounts.first_mut()
    {
        m0["rotational"] = serde_json::json!({ "state": "observed", "value": false });
    }
    let virt_rep_path = scratch.join("virt-active-report.json");
    fs::write(
        &virt_rep_path,
        serde_json::to_string_pretty(&virt_rep).unwrap(),
    )
    .unwrap();
    for fmt in ["nodeseek", "let"] {
        let sh_out = Command::new(bin)
            .args(["replay", "--evidence"])
            .arg(&virt_rep_path)
            .args(["--share", fmt])
            .output()
            .expect("replay share format");
        assert!(sh_out.status.success());
        let txt = String::from_utf8_lossy(&sh_out.stdout);
        assert!(
            !txt.contains("纯只读探针") && !txt.contains("Read-Only"),
            "active temp-writing sweep in {fmt} must not claim Read-Only:\n{txt}"
        );
        assert!(
            !txt.contains("(SSD/NVMe"),
            "virtualized guest rotational=0 must not claim physical SSD/NVMe in {fmt}:\n{txt}"
        );
    }

    // 5b. F13: Skipped Idle Guard report renders `Dev/HMR=UNMEASURED` (never `READY`)
    let mut skipped_rep = base_rep.clone();
    skipped_rep["inventory"]["dev_limits"]["inotify_max_user_watches"] =
        serde_json::json!({ "state": "observed", "value": 524288 });
    skipped_rep["inventory"]["dev_limits"]["inotify_max_user_instances"] =
        serde_json::json!({ "state": "observed", "value": 512 });
    skipped_rep["benchmarks"] = serde_json::json!({
        "wdl_compute": null,
        "tx_storage": null,
        "vfs_meta": null,
        "bundler_burst": null,
        "edge_tls_static": null,
        "sustained_burst": null,
        "sched_jitter": null,
        "media": null,
        "net_path": null,
        "primitive_errors": [],
        "execution_state": "skipped_idle_guard",
        "receipt": {
            "wall_time_ms": 10,
            "temp_disk_bytes_written": 0,
            "temp_files_unlinked": true,
            "outbound_net_bytes_est": 0,
            "peak_rss_kib": 2048,
            "inbound_ports_opened": 0,
            "circuit_breaker_tripped": "CPU PSI 12.00% > idle ceiling 2.00%"
        }
    });
    let skipped_path = scratch.join("skipped-report.json");
    fs::write(
        &skipped_path,
        serde_json::to_string_pretty(&skipped_rep).unwrap(),
    )
    .unwrap();
    let skip_replay = Command::new(bin)
        .args(["replay", "--evidence"])
        .arg(&skipped_path)
        .output()
        .expect("replay skipped report");
    assert!(skip_replay.status.success());
    let skip_txt = String::from_utf8_lossy(&skip_replay.stdout);
    assert!(
        skip_txt.contains("Dev/HMR=UNMEASURED"),
        "skipped sweep must report Dev/HMR=UNMEASURED:\n{skip_txt}"
    );

    // 5c. F14: Net Quality & Receipt lines expose family, http protocol, streams, receipt_id, and replay_posture
    let mut nq_rep = base_rep.clone();
    nq_rep["net_quality_evaluations"] = serde_json::json!([{
        "receipt_id": "nqrcpt-abcd1234ef567890-1",
        "label": "live-wan-download",
        "method_id": "http.download_goodput.v1",
        "direction": "down",
        "verdict": "verified_window_goodput",
        "proof_grade": "integrity_verified",
        "observed_bytes": 16384,
        "credited_bytes": 16384,
        "elapsed_ms": 100,
        "verified_goodput_mbps": 1.31072,
        "serving_pop": "SIN"
    }]);
    nq_rep["net_quality_receipts"] = serde_json::json!([{
        "receipt_id": "nqrcpt-abcd1234ef567890-1",
        "label": "live-wan-download",
        "url": "https://static.crates.io/crates/itoa/itoa-1.0.19.crate",
        "family": "ipv6",
        "observed_http": "h2",
        "streams": 2,
        "independent_digest_supplied": true,
        "target_exact_bytes": 8192,
        "observed_sha256_hex": "3bd1574e617a9a6c1f8f8181bd7e841e1f20e4277607ef28945765188d6284d4",
        "serving_pop": "SIN",
        "budget_receipt": {
            "body_cap_bytes": 65536,
            "call_cap": 16,
            "wall_deadline_ms": 6000,
            "settled_body_bytes": 16384,
            "reserved_inflight_bytes": 0,
            "unsettled_reservations": 0,
            "dispatched_calls": 3,
            "elapsed_ms": 102,
            "wire_observed_bytes": { "state": "unknown", "reason": "wire_counter_not_sampled" },
            "estimated_overhead_bytes": { "state": "unknown", "reason": "no_overhead_estimate_recorded" },
            "temp_disk_bytes_written": 0,
            "peak_rss_kib": { "state": "observed", "value": 4096 },
            "cleanup_verified": { "state": "observed", "value": true },
            "stop_reason": null
        }
    }]);
    let nq_path = scratch.join("nq-v6-report.json");
    fs::write(&nq_path, serde_json::to_string_pretty(&nq_rep).unwrap()).unwrap();
    let nq_replay = Command::new(bin)
        .args(["replay", "--evidence"])
        .arg(&nq_path)
        .output()
        .expect("replay nq report");
    assert!(
        nq_replay.status.success(),
        "nq replay failed: {}",
        String::from_utf8_lossy(&nq_replay.stderr)
    );
    let nq_txt = String::from_utf8_lossy(&nq_replay.stdout);
    assert!(
        nq_txt.to_ascii_lowercase().contains("ipv6")
            && nq_txt.contains("streams=2")
            && nq_txt.contains("nqrcpt-abcd1234ef567890-1")
            && nq_txt.contains("reverified"),
        "missing family/streams/receipt_id/posture in rendered Net Quality output:\n{nq_txt}"
    );

    // 5d. F01 & F18: Bundle replay preserves service findings across human, `--bundle --json`, and projected `--json`,
    // and `baric fit --evidence <bundle.json>` accepts `baric.bundle.v1` directly!
    let state_dir = scratch.join("state");
    fs::create_dir_all(state_dir.join("sessions")).unwrap();
    let t0 = 1_765_400_000u64;
    let bundle_frames = [
        serde_json::json!({
            "schema_version": "baric.journal.v1",
            "session_id": "netonly",
            "seq": 1,
            "captured_at_unix": t0,
            "node_id": "reg-node",
            "boot_id": "boot-1",
            "frame": { "frame_kind": "inventory_snapshot", "payload": base_rep["inventory"] }
        }),
        serde_json::json!({
            "schema_version": "baric.journal.v1",
            "session_id": "netonly",
            "seq": 2,
            "captured_at_unix": t0 + 10,
            "node_id": "reg-node",
            "boot_id": "boot-1",
            "frame": {
                "frame_kind": "net_posture",
                "payload": {
                    "schema_version": "baric.net_posture.v1",
                    "node_id": "reg-node",
                    "captured_at_unix": t0 + 10,
                    "reddit_anon": {
                        "endpoint_id": "reddit_anon",
                        "ipv4": {
                            "family": "ipv4",
                            "latency_us": 25000,
                            "http_status": 403,
                            "verdict": {
                                "status": "blocked_network_security_o_auth_required",
                                "edge_hint": "snooserv 403"
                            }
                        },
                        "ipv6": null,
                        "split_stack_hint": null
                    },
                    "http3_quic_targets": [],
                    "cn_return_routes": [],
                    "active_feature_flags": [],
                    "gated_probes": [],
                    "outbound_net_bytes_est": 512
                }
            }
        }),
    ];
    let ndjson: String = bundle_frames
        .iter()
        .map(|f| serde_json::to_string(f).unwrap() + "\n")
        .collect();
    fs::write(state_dir.join("sessions/netonly.ndjson"), ndjson).unwrap();

    let bundle_path = scratch.join("netonly.bundle.json");
    let an_out = Command::new(bin)
        .args(["analyze", "--session", "netonly", "--state-dir"])
        .arg(&state_dir)
        .args(["--out"])
        .arg(&bundle_path)
        .output()
        .expect("analyze netonly bundle");
    assert!(
        an_out.status.success(),
        "analyze netonly failed: {}",
        String::from_utf8_lossy(&an_out.stderr)
    );

    let rep_human = Command::new(bin)
        .args(["replay", "--evidence"])
        .arg(&bundle_path)
        .output()
        .expect("replay bundle human");
    assert!(rep_human.status.success());
    let human_txt = String::from_utf8_lossy(&rep_human.stdout);
    assert!(
        human_txt.contains("ATTR-NET-REDDIT-ANON-BLOCKED")
            && human_txt.contains("Baric Longitudinal Bundle"),
        "bundle replay must preserve bundle header & service findings:\n{human_txt}"
    );

    let rep_proj = Command::new(bin)
        .args(["replay", "--evidence"])
        .arg(&bundle_path)
        .args(["--json"])
        .output()
        .expect("replay bundle projected report.v1");
    assert!(rep_proj.status.success());
    let proj_path = scratch.join("projected.report.json");
    fs::write(&proj_path, &rep_proj.stdout).unwrap();
    let proj_val: serde_json::Value = serde_json::from_slice(&rep_proj.stdout).unwrap();
    assert_eq!(proj_val["schema_version"], "report.v1");
    let proj_rules: Vec<&str> = proj_val["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|f| f["rule_id"].as_str())
        .collect();
    assert!(
        proj_rules.contains(&"ATTR-NET-REDDIT-ANON-BLOCKED"),
        "projected report.v1 lost Reddit finding: {proj_rules:?}"
    );

    // Second replay of projected report.v1 must remain idempotent!
    let rep_proj2 = Command::new(bin)
        .args(["replay", "--evidence"])
        .arg(&proj_path)
        .args(["--json"])
        .output()
        .expect("second replay of projected report");
    assert!(rep_proj2.status.success());
    let proj_val2: serde_json::Value = serde_json::from_slice(&rep_proj2.stdout).unwrap();
    assert_eq!(proj_val["findings"], proj_val2["findings"]);

    // `baric fit --evidence <bundle.json>` must work directly on `baric.bundle.v1`
    let fit_bundle = Command::new(bin)
        .args(["fit", "--app", "vaultwarden", "--evidence"])
        .arg(&bundle_path)
        .args(["--json"])
        .output()
        .expect("fit --evidence bundle.json");
    assert!(
        fit_bundle.status.success(),
        "`baric fit --evidence bundle.json` failed: {}",
        String::from_utf8_lossy(&fit_bundle.stderr)
    );

    let _ = fs::remove_dir_all(&scratch);
}
