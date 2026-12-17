//! Offline fixture integrity and safety-policy smoke tests for `baric-net-measure`.

use std::collections::BTreeSet;

use baric_net_measure::MethodId;
use serde_json::Value;

const TARGET_CATALOG_JSON: &str = include_str!("../fixtures/01-target-catalog.research.json");
const OFFLINE_CASES_JSON: &str = include_str!("../fixtures/02-offline-cases.json");

#[test]
fn target_catalog_enforces_non_executable_policy_and_four_research_subjects() {
    let parsed: Result<Value, _> = serde_json::from_str(TARGET_CATALOG_JSON);
    assert!(
        parsed.is_ok(),
        "01-target-catalog.research.json must parse as valid JSON"
    );
    let Some(root) = parsed.ok() else {
        panic!("parsed JSON missing");
    };

    assert_eq!(
        root.get("format").and_then(Value::as_str),
        Some("baric.net.research-catalog.draft.1")
    );
    assert_eq!(
        root.get("live_execution").and_then(Value::as_bool),
        Some(false),
        "default catalog live_execution must be false"
    );

    let Some(review_policy) = root.get("review_policy").and_then(Value::as_object) else {
        panic!("review_policy object must exist");
    };
    assert_eq!(
        review_policy
            .get("unknown_permission_means_do_not_dispatch")
            .and_then(Value::as_bool),
        Some(true),
        "unknown_permission_means_do_not_dispatch must be true"
    );
    assert_eq!(
        review_policy
            .get("published_does_not_mean_qualified")
            .and_then(Value::as_bool),
        Some(true)
    );
    assert_eq!(
        review_policy
            .get("never_infer_capabilities_by_hostname_pattern")
            .and_then(Value::as_bool),
        Some(true)
    );

    let Some(subjects) = root.get("subjects").and_then(Value::as_array) else {
        panic!("subjects array must exist");
    };

    let mut subject_ids = Vec::with_capacity(subjects.len());
    for subject in subjects {
        let Some(id) = subject.get("id").and_then(Value::as_str) else {
            panic!("every subject must declare a string id");
        };
        assert_eq!(
            subject.get("live_execution").and_then(Value::as_bool),
            Some(false),
            "subject {id} must keep live_execution == false"
        );
        subject_ids.push(id);
    }

    assert_eq!(
        subject_ids,
        vec![
            "ovhcloud.proof",
            "leaseweb.speedtest",
            "cloudflare.network_quality",
            "fastly.howfastly",
        ]
    );
}

#[test]
fn offline_cases_cover_budget_goodput_latency_target_policy_service_quic_and_routes() {
    let parsed: Result<Value, _> = serde_json::from_str(OFFLINE_CASES_JSON);
    assert!(
        parsed.is_ok(),
        "02-offline-cases.json must parse as valid JSON"
    );
    let Some(root) = parsed.ok() else {
        panic!("parsed JSON missing");
    };

    assert_eq!(
        root.get("format").and_then(Value::as_str),
        Some("baric.net.offline-examples.draft.1")
    );
    assert_eq!(
        root.get("requires_network").and_then(Value::as_bool),
        Some(false)
    );

    let Some(plan_arithmetic) = root
        .get("published_plan_arithmetic_not_defaults_for_baric")
        .and_then(Value::as_array)
    else {
        panic!("published_plan_arithmetic_not_defaults_for_baric array must exist");
    };
    assert_eq!(plan_arithmetic.len(), 2);

    let expected_sections: &[(&str, usize)] = &[
        ("budget_cases", 5),
        ("target_cases", 12),
        ("transfer_cases", 8),
        ("window_cases", 10),
        ("latency_cases", 4),
        ("service_cases", 21),
    ];

    let mut all_ids = BTreeSet::new();
    let mut total_named_cases = 0usize;

    for &(section_name, expected_len) in expected_sections {
        let Some(cases) = root.get(section_name).and_then(Value::as_array) else {
            panic!("missing offline conformance section: {section_name}");
        };
        assert_eq!(
            cases.len(),
            expected_len,
            "unexpected case count in {section_name}"
        );

        let mut section_ids = BTreeSet::new();
        for case in cases {
            let Some(id) = case.get("id").and_then(Value::as_str) else {
                panic!("case in {section_name} missing string id");
            };
            assert!(
                !id.is_empty(),
                "case id in {section_name} must not be empty"
            );
            assert!(
                section_ids.insert(id.to_owned()),
                "duplicate case id {id} in {section_name}"
            );
            assert!(
                case.get("expect").is_some_and(Value::is_object),
                "case {id} in {section_name} must contain an expect object"
            );
            all_ids.insert(id.to_owned());
            total_named_cases += 1;
        }
    }

    assert_eq!(total_named_cases, 60);

    // Verify anchor cases spanning budget, goodput, latency, target_policy, service, quic, and routes.
    let required_domain_anchors = [
        // Budget & reservations
        "preview-sizes-not-a-world-tour",
        "inflight-reservation",
        "wall-deadline-includes-failures",
        // Goodput (transfer + common monotonic window)
        "length-only-is-useful",
        "receiver-reports-less",
        "bound-upload-receipt",
        "concurrent-calls-one-clock",
        "partial-and-late",
        // Latency & loaded slot coverage
        "time-order-not-sorted-order",
        "no-bridge-across-missed-slot",
        "loaded-coverage",
        // Target policy
        "operator-approval-missing",
        "requested-range-ignored",
        // QUIC / HTTP/3 probe vs negotiated protocol
        "h3-probe-is-not-h3-delivery",
        // Route / serving-site / address-family comparability
        "same-area-unlike-methods",
        "edge-moved",
        "ipv6-request-fell-back",
        // Service capability (YouTube, Reddit, API auth precheck)
        "player-is-not-playback",
        "attributed-content",
        "empty-listing",
        "auth-gate-not-eligibility",
    ];
    for anchor in required_domain_anchors {
        assert!(
            all_ids.contains(anchor),
            "missing required offline conformance anchor case: {anchor}"
        );
    }

    // Verify every service case binds to a non-empty canonical MethodId.
    let Some(service_cases) = root.get("service_cases").and_then(Value::as_array) else {
        panic!("service_cases array missing");
    };
    for case in service_cases {
        let Some(raw_method) = case.get("method").and_then(Value::as_str) else {
            panic!("service case missing method string");
        };
        let method_id = MethodId::new(raw_method);
        assert!(!method_id.as_str().is_empty());
        assert!(
            method_id.as_str().contains(".v1"),
            "service method {} should carry an explicit semantics version",
            method_id
        );
    }

    assert!(
        root.get("calibration_example")
            .is_some_and(Value::is_object),
        "calibration_example must exist"
    );
}
