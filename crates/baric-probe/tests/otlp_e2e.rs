use baric_probe::{
    BenchBudgetConfig, OtlpExportConfig, export_evidence_otlp, run_full_sweep,
    send_liveness_heartbeat,
};
use serde_json::Value;
use std::fs;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

struct MockOtelCol {
    child: Child,
    base_url: String,
    port_file: PathBuf,
}

impl MockOtelCol {
    fn spawn(expect_auth: Option<&str>, partial_reject: usize) -> Self {
        let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let script = manifest_dir
            .parent()
            .unwrap()
            .parent()
            .unwrap()
            .join("scripts/mock-otelcol.py");
        let port_file = std::env::temp_dir().join(format!(
            "baric-mock-otelcol-port-{}-{}.txt",
            std::process::id(),
            partial_reject
        ));
        let _ = fs::remove_file(&port_file);

        let mut cmd = Command::new("python3");
        cmd.arg(&script)
            .arg("--host")
            .arg("127.0.0.1")
            .arg("--port")
            .arg("0")
            .arg("--port-file")
            .arg(&port_file)
            .arg("--simulate-partial-reject")
            .arg(partial_reject.to_string())
            .stdout(Stdio::null())
            .stderr(Stdio::piped());

        if let Some(auth) = expect_auth {
            cmd.arg("--expect-auth").arg(auth);
        }

        let child = cmd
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

        // Wait until /healthz responds 200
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
            .expect("GET /_inspect failed")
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
fn exports_otlp_metrics_logs_and_heartbeat_to_mock_otelcol_cleanly() {
    let collector = MockOtelCol::spawn(Some("Basic YmFyaWM6c2VjcmV0"), 0);

    let mut bench_cfg = BenchBudgetConfig::fast();
    bench_cfg.offline = true;
    bench_cfg.force_when_busy = true;
    let report = run_full_sweep("lab-canary-otlp", &bench_cfg);
    assert!(
        report
            .benchmarks
            .as_ref()
            .and_then(|b| b.tx_storage.as_ref())
            .is_some(),
        "tx_storage missing in OTLP sweep: {:?}",
        report.benchmarks.as_ref().map(|b| &b.primitive_errors)
    );

    // 1. Verify unauthorized request is rejected (non-retryable 401)
    let bad_cfg = OtlpExportConfig::new(&collector.base_url);
    let err = export_evidence_otlp(&report, &bad_cfg).expect_err("missing auth must fail 401");
    assert!(err.contains("401"), "unexpected error: {err}");

    // 2. Verify authenticated OTLP/HTTP export succeeds with zero schema violations
    let mut good_cfg = OtlpExportConfig::new(&collector.base_url);
    good_cfg.authorization = Some("Basic YmFyaWM6c2VjcmV0".to_string());
    let receipt = export_evidence_otlp(&report, &good_cfg).expect("OTLP export failed");
    assert_eq!(receipt.metrics.status_code, 200);
    assert_eq!(receipt.metrics.rejected_items, 0);
    assert_eq!(receipt.logs.status_code, 200);

    // 3. Verify liveness heartbeat ping
    let hb_code = send_liveness_heartbeat(&format!("{}/heartbeat", collector.base_url), 2000)
        .expect("heartbeat failed");
    assert_eq!(hb_code, 200);

    // 4. Inspect mock-otelcol state and assert full OTel SemConv compliance
    let snap = collector.inspect();
    assert_eq!(snap["validation_errors"].as_array().unwrap().len(), 0);
    assert_eq!(snap["metrics_requests"].as_u64(), Some(1));
    assert_eq!(snap["logs_requests"].as_u64(), Some(1));
    assert_eq!(snap["heartbeats"].as_u64(), Some(1));
    assert_eq!(
        snap["resource_attrs"]["host.id"].as_str(),
        Some("lab-canary-otlp")
    );

    let names: Vec<&str> = snap["metric_names"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert!(names.contains(&"system.cpu.logical.count"));
    assert!(names.contains(&"system.memory.usage"));
    assert!(names.contains(&"baric.bench.tx_storage.fdatasync_latency_us"));
    assert!(names.contains(&"baric.bench.media.audio_aac_realtime_x"));
}

#[test]
fn parses_otelcol_partial_success_rejected_datapoints() {
    let collector = MockOtelCol::spawn(None, 3);
    let report = baric_probe::collect_passive_evidence("partial-node", 20);

    let otlp_cfg = OtlpExportConfig::new(&collector.base_url);
    let receipt =
        export_evidence_otlp(&report, &otlp_cfg).expect("partialSuccess is still HTTP 200");
    assert_eq!(receipt.metrics.rejected_items, 3);
    assert_eq!(
        receipt.metrics.collector_warning.as_deref(),
        Some("simulated collector rate cap")
    );
}
