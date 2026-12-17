//! Independent Technical Acceptance CLI Regression Suite (`T01`, `T02`, `T04`, `T07`, `T08`, Legacy Badge).

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

static CLI_ACC_SEQ: AtomicU64 = AtomicU64::new(0);
const START_UNIX: u64 = 1_797_066_000;

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> Self {
        let id = CLI_ACC_SEQ.fetch_add(1, Ordering::Relaxed);
        let p = std::env::temp_dir().join(format!(
            "baric-cli-acc-{}-{}-{}",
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

fn run_cli(dir: &Path, args: &[&str], stdin_data: Option<&str>) -> Output {
    let mut cmd = Command::new(baric_bin());
    cmd.args(args)
        .current_dir(dir)
        .env_clear()
        .env("HOME", dir)
        .env("TMPDIR", dir)
        .env("PATH", "/usr/bin:/bin")
        .env("TZ", "UTC");
    if stdin_data.is_some() {
        cmd.stdin(Stdio::piped());
    }
    cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child = cmd.spawn().expect("spawn baric");
    if let Some(input) = stdin_data {
        child
            .stdin
            .take()
            .expect("stdin")
            .write_all(input.as_bytes())
            .expect("write stdin");
    }
    child.wait_with_output().expect("wait baric")
}

fn verify_bundle_json_digest(raw_json: &str) -> (String, String, bool) {
    let val: serde_json::Value = serde_json::from_str(raw_json).expect("parse bundle json");
    let printed = val["bundle_digest_fnv64"]
        .as_str()
        .expect("bundle_digest_fnv64")
        .to_string();
    // Compact JSON outside string literals identically to the acceptance observer (`bundles.py:digest`)
    let mut compact = String::with_capacity(raw_json.len());
    let mut in_str = false;
    let mut esc = false;
    for ch in raw_json.chars() {
        if in_str {
            compact.push(ch);
            if esc {
                esc = false;
            } else if ch == '\\' {
                esc = true;
            } else if ch == '"' {
                in_str = false;
            }
        } else if ch == '"' {
            in_str = true;
            compact.push(ch);
        } else if !ch.is_whitespace() {
            compact.push(ch);
        }
    }
    let needle = format!("\"bundle_digest_fnv64\":\"{printed}\"");
    assert!(
        compact.ends_with(&format!("{needle}}}")),
        "bundle_digest_fnv64 must remain the trailing canonical field: {compact}"
    );
    let empty_digest_json = compact.replacen(&needle, "\"bundle_digest_fnv64\":\"\"", 1);
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in empty_digest_json.as_bytes() {
        h ^= u64::from(*b);
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    let calc = format!("{h:016x}");
    let ok = printed == calc;
    (printed, calc, ok)
}

#[test]
fn t01_t02_t04_t07_t08_cli_acceptance_regressions() {
    let dir = TempDir::new("cli-suite");
    let base_raw = include_str!("../../../fixtures/lab-4c8g-agent-devbox.json");
    let mut base: serde_json::Value = serde_json::from_str(base_raw).expect("parse base");
    base["node_id"] = serde_json::json!("demo");

    // 1. T02: `different_slice` must exit nonzero on `baric replay --evidence - --json`
    let sha = "56e147db975bb990f6551ba56b4a631a692419d75cc2c12c83c65203bdd9240c";
    let mut range_control = base.clone();
    range_control.as_object_mut().unwrap().remove("benchmarks");
    range_control["net_quality_evaluations"] = serde_json::json!([{
        "receipt_id": "nqrcpt-0000000000000001-1",
        "label": "live-wan-download",
        "method_id": "http.download_goodput.v1",
        "direction": "down",
        "verdict": "verified_window_goodput",
        "proof_grade": "integrity_verified",
        "observed_bytes": 2048,
        "credited_bytes": 1024,
        "elapsed_ms": 1,
        "verified_goodput_mbps": 8.192,
        "serving_pop": "LOCAL-FIXTURE"
    }]);
    range_control["net_quality_receipts"] = serde_json::json!([{
        "receipt_id": "nqrcpt-0000000000000001-1",
        "label": "live-wan-download",
        "url": "http://fixture.invalid/fixture16k",
        "family": "ipv4",
        "observed_http": "http/1.1",
        "streams": 1,
        "independent_digest_supplied": true,
        "requested_range_inclusive": [0, 1023],
        "response_content_range": { "start": 0, "end": 1023, "complete_length": 16384 },
        "target_exact_bytes": 1024,
        "configured_expected_total_bytes": 16384,
        "configured_expected_sha256_hex": sha,
        "payload_identity": {
            "stable_object_id": "http://fixture.invalid/fixture16k",
            "representation": {
                "kind": "byte_range",
                "start": 0,
                "end_inclusive": 1023,
                "total_object_bytes": 16384
            },
            "expected_sha256_hex": sha
        },
        "observed_sha256_hex": sha,
        "serving_pop": "LOCAL-FIXTURE",
        "budget_receipt": {
            "body_cap_bytes": 65536,
            "call_cap": 67,
            "wall_deadline_ms": 7500,
            "settled_body_bytes": 2048,
            "reserved_inflight_bytes": 0,
            "unsettled_reservations": 0,
            "dispatched_calls": 2,
            "elapsed_ms": 4,
            "wire_observed_bytes": { "state": "unknown", "reason": "wire_counter_not_sampled" },
            "estimated_overhead_bytes": { "state": "unknown", "reason": "no_overhead_estimate_recorded" },
            "temp_disk_bytes_written": 0,
            "peak_rss_kib": { "state": "observed", "value": 23092 },
            "cleanup_verified": { "state": "observed", "value": true },
            "stop_reason": null
        }
    }]);

    let pos_path = dir.path().join("range_control.json");
    fs::write(&pos_path, serde_json::to_string(&range_control).unwrap()).unwrap();
    let pos_out = run_cli(
        dir.path(),
        &["replay", "--evidence", pos_path.to_str().unwrap(), "--json"],
        None,
    );
    assert!(pos_out.status.success(), "range_control must pass");

    let mut different_slice = range_control.clone();
    different_slice["net_quality_receipts"][0]["payload_identity"]["representation"]["start"] =
        serde_json::json!(1024);
    different_slice["net_quality_receipts"][0]["payload_identity"]["representation"]["end_inclusive"] =
        serde_json::json!(2047);
    let diff_slice_path = dir.path().join("different_slice.json");
    fs::write(
        &diff_slice_path,
        serde_json::to_string(&different_slice).unwrap(),
    )
    .unwrap();
    let diff_out = run_cli(
        dir.path(),
        &[
            "replay",
            "--evidence",
            diff_slice_path.to_str().unwrap(),
            "--json",
        ],
        None,
    );
    assert!(
        !diff_out.status.success(),
        "T02: different_slice must exit nonzero rather than receiving reverified posture"
    );

    // 2. T07: `uncached-sweep` bundle replay digest invariant on first and second replay
    let sess_dir = dir.path().join("state/sessions");
    fs::create_dir_all(&sess_dir).unwrap();
    let mut zero_tel = base["telemetry"].clone();
    zero_tel["cpu_thermal"]["cpu_steal_pct"] =
        serde_json::json!({"state": "observed", "value": 0.0});
    let frames = [
        serde_json::json!({
            "schema_version": "baric.journal.v1",
            "session_id": "uncached-sweep",
            "node_id": "test-uncached-sweep",
            "seq": 1,
            "boot_id": "boot-b",
            "captured_at_unix": START_UNIX + 1800,
            "frame": { "frame_kind": "inventory_snapshot", "payload": base["inventory"] }
        }),
        serde_json::json!({
            "schema_version": "baric.journal.v1",
            "session_id": "uncached-sweep",
            "node_id": "test-uncached-sweep",
            "seq": 2,
            "boot_id": "boot-b",
            "captured_at_unix": START_UNIX + 1800,
            "frame": { "frame_kind": "pressure_sample", "payload": zero_tel }
        }),
        serde_json::json!({
            "schema_version": "baric.journal.v1",
            "session_id": "uncached-sweep",
            "node_id": "test-uncached-sweep",
            "seq": 3,
            "boot_id": "boot-b",
            "captured_at_unix": START_UNIX + 3600,
            "frame": {
                "frame_kind": "benchmark_sweep",
                "payload": { "telemetry": zero_tel, "benchmarks": base["benchmarks"] }
            }
        }),
    ];
    let ndjson: String = frames
        .iter()
        .map(|f| format!("{}\n", serde_json::to_string(f).unwrap()))
        .collect();
    fs::write(sess_dir.join("uncached-sweep.ndjson"), ndjson).unwrap();

    let state_path = dir.path().join("state");
    let analyzed = run_cli(
        dir.path(),
        &[
            "analyze",
            "--session",
            "uncached-sweep",
            "--state-dir",
            state_path.to_str().unwrap(),
            "--tz-offset",
            "UTC",
            "--json",
        ],
        None,
    );
    assert!(analyzed.status.success());
    let analyzed_txt = String::from_utf8(analyzed.stdout).unwrap();
    let (_, _, ok0) = verify_bundle_json_digest(&analyzed_txt);
    assert!(ok0, "analyze bundle digest must match");

    let b1_path = dir.path().join("bundle0.json");
    fs::write(&b1_path, &analyzed_txt).unwrap();
    let replayed1 = run_cli(
        dir.path(),
        &[
            "replay",
            "--bundle",
            "--json",
            "--evidence",
            b1_path.to_str().unwrap(),
        ],
        None,
    );
    assert!(replayed1.status.success());
    let r1_txt = String::from_utf8(replayed1.stdout).unwrap();
    let (p1, c1, ok1) = verify_bundle_json_digest(&r1_txt);
    assert!(
        ok1,
        "T07: first replay printed digest {p1} != computed {c1}"
    );

    let b2_path = dir.path().join("bundle1.json");
    fs::write(&b2_path, &r1_txt).unwrap();
    let replayed2 = run_cli(
        dir.path(),
        &[
            "replay",
            "--bundle",
            "--json",
            "--evidence",
            b2_path.to_str().unwrap(),
        ],
        None,
    );
    assert!(replayed2.status.success());
    let r2_txt = String::from_utf8(replayed2.stdout).unwrap();
    let (p2, c2, ok2) = verify_bundle_json_digest(&r2_txt);
    assert!(
        ok2,
        "T07: second replay printed digest {p2} != computed {c2}"
    );
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&r1_txt).unwrap(),
        serde_json::from_str::<serde_json::Value>(&r2_txt).unwrap()
    );

    // 3. T08: `baric check --record-session a --node-id node-a`, then `b` (`node-b`), then `analyze --session a`
    let cache_state = dir.path().join("cache-state");
    for key in ["a", "b"] {
        let chk = run_cli(
            dir.path(),
            &[
                "check",
                "--record-session",
                key,
                "--node-id",
                &format!("node-{key}"),
                "--window-ms",
                "20",
                "--state-dir",
                cache_state.to_str().unwrap(),
                "--json",
            ],
            None,
        );
        assert!(chk.status.success(), "check {key} failed");
    }
    let analyze_a = run_cli(
        dir.path(),
        &[
            "analyze",
            "--session",
            "a",
            "--state-dir",
            cache_state.to_str().unwrap(),
            "--json",
        ],
        None,
    );
    assert!(
        analyze_a.status.success(),
        "T08: analyze session a failed after recording b: {}",
        String::from_utf8_lossy(&analyze_a.stderr)
    );
    let parsed_a: serde_json::Value = serde_json::from_slice(&analyze_a.stdout).unwrap();
    assert_eq!(parsed_a["node_id"], "node-a");

    // 4. Legacy Gemini `403 / region_supported` without response body must NOT render bare `REGION_SUPPORTED`
    let mut legacy_gem = base.clone();
    legacy_gem["net_posture"] = serde_json::json!({
        "node_id": "demo",
        "captured_at_unix": START_UNIX,
        "schema_version": "baric.net_posture.v1",
        "outbound_net_bytes_est": 100,
        "gemini_api": {
            "endpoint_id": "gemini_api",
            "ipv4": {
                "family": "ipv4",
                "http_status": 403,
                "latency_us": 20000,
                "verdict": { "status": "region_supported" }
            }
        },
        "cn_return_routes": []
    });
    let gem_frames = [
        serde_json::json!({
            "schema_version": "baric.journal.v1",
            "session_id": "gem-legacy",
            "node_id": "demo",
            "seq": 1,
            "boot_id": "boot-b",
            "captured_at_unix": START_UNIX,
            "frame": { "frame_kind": "inventory_snapshot", "payload": base["inventory"] }
        }),
        serde_json::json!({
            "schema_version": "baric.journal.v1",
            "session_id": "gem-legacy",
            "node_id": "demo",
            "seq": 2,
            "boot_id": "boot-b",
            "captured_at_unix": START_UNIX,
            "frame": { "frame_kind": "pressure_sample", "payload": zero_tel }
        }),
        serde_json::json!({
            "schema_version": "baric.journal.v1",
            "session_id": "gem-legacy",
            "node_id": "demo",
            "seq": 3,
            "boot_id": "boot-b",
            "captured_at_unix": START_UNIX,
            "frame": { "frame_kind": "net_posture", "payload": legacy_gem["net_posture"] }
        }),
    ];
    let gem_ndjson: String = gem_frames
        .iter()
        .map(|f| format!("{}\n", serde_json::to_string(f).unwrap()))
        .collect();
    fs::write(sess_dir.join("gem-legacy.ndjson"), gem_ndjson).unwrap();
    let gem_bundle = run_cli(
        dir.path(),
        &[
            "analyze",
            "--session",
            "gem-legacy",
            "--state-dir",
            state_path.to_str().unwrap(),
            "--tz-offset",
            "UTC",
            "--share",
            "terminal",
        ],
        None,
    );
    assert!(gem_bundle.status.success());
    let gem_card = String::from_utf8(gem_bundle.stdout).unwrap();
    assert!(
        !gem_card.contains("IPv4=REGION_SUPPORTED"),
        "historical HTTP 403 without body must not display as current REGION_SUPPORTED: {gem_card}"
    );
}
