//! Exhaustive zero-network offline conformance suite replaying all 63 items in
//! `fixtures/01-target-catalog.research.json` and `fixtures/02-offline-cases.json`
//! against `baric-net-measure` `v0.1.0-alpha.3`'s hardened Sans-I/O engines.

#![allow(clippy::unwrap_used)]

use baric_net_measure::{
    BodyCoverage, ExecutionScope, FailureLayer, Field, HttpHeadersRef, HttpObservationRef,
    HttpProtocol, IpFamily, ReasonCode, TransferDirection, TransportOutcome, UrlScheme,
    budget::{
        BudgetLedger, BudgetStopReason, PhasedBlockPlan, TransferPlanStep,
        compute_directional_ladder_totals, evaluate_plan_caps, expand_matrix_plan,
    },
    method::ids,
    quality::{
        ByteProofGrade, ComparisonSpec, DigestVerdict, IncomparabilityReason, LoadedProbeSlot,
        LoadedSlotOutcome, MeasurementIdentity, TransferNonce, TransferPhase, TransferTiming,
        UploadReceipt, VerifiedTransfer, WindowGoodputReport, WindowInstabilityReason,
        evaluate_bidirectional_overlap, evaluate_directional_window, evaluate_download_transfer,
        evaluate_loaded_latency_coverage, evaluate_monotonic_counter_delta,
        evaluate_paired_throughput, evaluate_scheduled_latency_series, evaluate_upload_transfer,
    },
    service::{
        ApiEndpointFamily, ApiPrecheckSignal, BrowserPathAttribution, PrecheckCalibrationCounts,
        YoutubeEmbedAttemptEvidence, YoutubePlayerPrecheck, YoutubeWatchPrecheck,
        evaluate_precheck_calibration, evaluate_youtube_embed_start,
        extract_api_auth_precheck_facts, extract_reddit_json_facts, extract_youtube_player_facts,
        extract_youtube_watch_page_facts,
    },
    target::{
        AutomationRights, QualityApiStage, ResearchCatalog, TargetCellDescriptor,
        TargetExecutionPolicy, evaluate_cell_pair_compatibility, evaluate_http_protocol_delivery,
        evaluate_network_quality_api_failure, evaluate_range_response,
        evaluate_target_dispatch_policy, verify_observed_family,
    },
};
use serde_json::Value;

const TARGET_CATALOG_JSON: &str = include_str!("../fixtures/01-target-catalog.research.json");
const OFFLINE_CASES_JSON: &str = include_str!("../fixtures/02-offline-cases.json");

fn parse_steps(arr: &Value) -> Vec<TransferPlanStep> {
    arr.as_array()
        .unwrap()
        .iter()
        .map(|pair| {
            let tuple = pair.as_array().unwrap();
            TransferPlanStep::new(tuple[0].as_u64().unwrap(), tuple[1].as_u64().unwrap())
        })
        .collect()
}

fn parse_single_step(pair: &Value) -> Vec<TransferPlanStep> {
    let tuple = pair.as_array().unwrap();
    vec![TransferPlanStep::new(
        tuple[0].as_u64().unwrap(),
        tuple[1].as_u64().unwrap(),
    )]
}

fn assert_f64_close(actual: f64, expected: f64, label: &str) {
    assert!(
        (actual - expected).abs() < 1e-6,
        "{label}: actual {actual} != expected {expected}"
    );
}

fn window_identity(binding: &str, expected_bytes: Option<u64>) -> MeasurementIdentity {
    MeasurementIdentity::new(
        ids::HTTP_DOWNLOAD_GOODPUT_V1,
        ExecutionScope::NamedPath(binding.to_owned()),
        UrlScheme::Https,
        IpFamily::Ipv4,
        "fixture-target",
    )
    .with_observed_family(Some(IpFamily::Ipv4))
    .with_observed_http(Some(HttpProtocol::H2))
    .with_expected_bytes(expected_bytes)
}

fn download_window_with_mbps(ident: &MeasurementIdentity, target_mbps: f64) -> WindowGoodputReport {
    // 1_000 ms window: bytes = target_mbps * 125_000
    let bytes = (target_mbps * 125_000.0).round() as u64;
    let bound_ident = ident.clone().with_expected_bytes(Some(bytes));
    evaluate_directional_window(
        TransferDirection::Down,
        0,
        1_000,
        &bound_ident,
        &bound_ident,
        &[VerifiedTransfer::verify_download(
            "t-synth",
            TransferPhase::Measured,
            TransferTiming::new(0, 1_000),
            200,
            true,
            bytes,
            bytes,
            DigestVerdict::Match,
        )],
    )
}

#[test]
fn replays_published_ladder_arithmetic_and_all_budget_cases() {
    let root: Value = serde_json::from_str(OFFLINE_CASES_JSON).unwrap();

    let ladders = root["published_plan_arithmetic_not_defaults_for_baric"]
        .as_array()
        .unwrap();
    assert_eq!(ladders.len(), 2);
    for item in ladders {
        let subj = item["subject"].as_str().unwrap();
        let down = parse_steps(&item["down"]);
        let up = parse_steps(&item["up"]);
        let totals = compute_directional_ladder_totals(&down, &up).unwrap();
        let exp = &item["expected_if_all_listed_bulk_requests_run"];
        assert_eq!(totals.requests, exp["requests"].as_u64().unwrap(), "{subj}");
        assert_eq!(totals.down_bytes, exp["down_B"].as_u64().unwrap(), "{subj}");
        assert_eq!(totals.up_bytes, exp["up_B"].as_u64().unwrap(), "{subj}");
        assert_eq!(totals.sum_bytes, exp["sum_B"].as_u64().unwrap(), "{subj}");
    }

    let cases = root["budget_cases"].as_array().unwrap();
    assert_eq!(cases.len(), 5);
    for case in cases {
        let id = case["id"].as_str().unwrap();
        let exp = &case["expect"];
        match id {
            "preview-sizes-not-a-world-tour" => {
                let per_cell = parse_steps(&case["per_cell"]);
                let res = expand_matrix_plan(
                    &per_cell,
                    case["targets"].as_u64().unwrap(),
                    case["families"].as_u64().unwrap(),
                    case["windows"].as_u64().unwrap(),
                )
                .unwrap();
                assert_eq!(res.cells, exp["cells"].as_u64().unwrap());
                assert_eq!(res.requests, exp["requests"].as_u64().unwrap());
                assert_eq!(res.body_bytes, exp["body_B"].as_u64().unwrap());
            }
            "owned-pilot-with-metadata-verification" => {
                let parts = &case["parts"];
                let phased = PhasedBlockPlan {
                    warmup: parse_single_step(&parts["warmup"]),
                    measured: parse_single_step(&parts["measured"]),
                    probe: parse_single_step(&parts["probe"]),
                    metadata: parse_single_step(&parts["metadata"]),
                    cleanup: parse_single_step(&parts["cleanup"]),
                };
                let (reqs, bytes) = phased.checked_totals().unwrap();
                let eval = evaluate_plan_caps(
                    reqs,
                    bytes,
                    &[],
                    case["body_cap_B"].as_u64().unwrap(),
                    case["call_cap"].as_u64().unwrap(),
                );
                assert!(eval.dispatch);
                assert_eq!(eval.requests, exp["requests"].as_u64().unwrap());
                assert_eq!(eval.body_bytes, exp["body_B"].as_u64().unwrap());
                assert_eq!(
                    eval.remaining_body_bytes,
                    Some(exp["remaining_body_B"].as_u64().unwrap())
                );
                assert_eq!(
                    eval.remaining_calls,
                    Some(exp["remaining_calls"].as_u64().unwrap())
                );
                assert!(eval.wire_cost_bytes.is_unsupported());
            }
            "readback-cannot-be-added-for-free" => {
                let add = parse_steps(&case["additional_readback"]);
                let eval = evaluate_plan_caps(
                    case["already_planned_calls"].as_u64().unwrap(),
                    case["already_planned_B"].as_u64().unwrap(),
                    &add,
                    case["body_cap_B"].as_u64().unwrap(),
                    case["call_cap"].as_u64().unwrap(),
                );
                assert_eq!(eval.requests, exp["requests"].as_u64().unwrap());
                assert_eq!(eval.body_bytes, exp["body_B"].as_u64().unwrap());
                assert_eq!(eval.dispatch, exp["dispatch"].as_bool().unwrap());
                assert_eq!(
                    eval.reasons,
                    vec![BudgetStopReason::ByteCap, BudgetStopReason::CallCap]
                );
            }
            "inflight-reservation" => {
                let mut ledger = BudgetLedger::with_state(
                    case["body_cap_B"].as_u64().unwrap(),
                    100,
                    60_000,
                    case["settled_B"].as_u64().unwrap(),
                    case["reserved_inflight_B"].as_u64().unwrap(),
                    2,
                    500,
                );
                let rej = ledger
                    .try_reserve(case["next_B"].as_u64().unwrap())
                    .unwrap_err();
                assert_eq!(
                    rej.exposure_if_dispatched_bytes,
                    Some(exp["exposure_if_dispatched_B"].as_u64().unwrap())
                );
                assert_eq!(Some(rej.reason.as_str()), exp["reason"].as_str());
            }
            "wall-deadline-includes-failures" => {
                let mut ledger =
                    BudgetLedger::new(100_000_000, 100, case["deadline_ms"].as_u64().unwrap());
                ledger
                    .record_elapsed_delta_ms(case["successful_request_ms"].as_u64().unwrap())
                    .unwrap();
                ledger
                    .record_elapsed_delta_ms(case["failed_request_ms"].as_u64().unwrap())
                    .unwrap();
                ledger
                    .record_elapsed_delta_ms(case["other_elapsed_ms"].as_u64().unwrap())
                    .unwrap();
                let rej = ledger.try_reserve(1024).unwrap_err();
                assert_eq!(rej.elapsed_ms, exp["elapsed_ms"].as_u64().unwrap());
                assert_eq!(Some(rej.reason.as_str()), exp["reason"].as_str());
            }
            other => panic!("unhandled budget case: {other}"),
        }
    }
}

#[test]
fn replays_all_twelve_target_policy_and_protocol_cases() {
    let catalog = ResearchCatalog::from_json_str(TARGET_CATALOG_JSON).unwrap();
    let root: Value = serde_json::from_str(OFFLINE_CASES_JSON).unwrap();
    let cases = root["target_cases"].as_array().unwrap();
    assert_eq!(cases.len(), 12);

    for case in cases {
        let id = case["id"].as_str().unwrap();
        let exp = &case["expect"];
        match id {
            "network-quality-issuance" => {
                let out = evaluate_network_quality_api_failure(
                    QualityApiStage::Issuance,
                    None,
                    case["http_status"].as_u64().unwrap() as u16,
                );
                assert_eq!(
                    out.measurement_attempted,
                    exp["measurement_attempted"].as_bool().unwrap()
                );
                assert!(out.verified_mbps.is_not_run());
                assert_eq!(out.reason.as_str(), exp["reason"].as_str().unwrap());
            }
            "network-quality-expiry" => {
                let out = evaluate_network_quality_api_failure(
                    QualityApiStage::Measurement,
                    Some(TransferDirection::Up),
                    case["http_status"].as_u64().unwrap() as u16,
                );
                assert!(out.verified_mbps.is_insufficient_evidence());
                assert_eq!(out.credit_bytes, exp["credit_B"].as_u64().unwrap());
                assert_eq!(out.reason.as_str(), exp["reason"].as_str().unwrap());
            }
            "ovh-historical-name" => {
                let proof = catalog
                    .lookup_directory_object_proof(
                        case["subject"].as_str().unwrap(),
                        case["object"].as_str().unwrap(),
                    )
                    .unwrap();
                assert_eq!(
                    proof.published_bytes,
                    Some(exp["published_B"].as_u64().unwrap())
                );
                assert!(proof.verified_bytes.is_insufficient_evidence());
                assert_eq!(proof.verified_bytes.reason(), exp["reason"].as_str());
            }
            "leaseweb-label-is-not-a-byte-counter" => {
                let proof = catalog
                    .lookup_directory_object_proof(
                        case["subject"].as_str().unwrap(),
                        case["object"].as_str().unwrap(),
                    )
                    .unwrap();
                assert!(proof.published_bytes.is_none());
                assert!(proof.verified_bytes.is_insufficient_evidence());
                assert_eq!(proof.verified_bytes.reason(), exp["reason"].as_str());
            }
            "requested-range-ignored" => {
                let req = case["requested_range_inclusive"].as_array().unwrap();
                let dec = evaluate_range_response(
                    (req[0].as_u64().unwrap(), req[1].as_u64().unwrap()),
                    case["status"].as_u64().unwrap() as u16,
                    None,
                    case["declared_B"].as_u64().unwrap(),
                );
                assert_eq!(
                    dec.continue_bulk_read,
                    exp["continue_bulk_read"].as_bool().unwrap()
                );
                assert_eq!(dec.credit_bytes, exp["credit_B"].as_u64().unwrap());
                assert_eq!(dec.reason.as_deref(), exp["reason"].as_str());
            }
            "partial-content-wrong-offset" => {
                let req = case["requested_range_inclusive"].as_array().unwrap();
                let rcv = case["received_range_inclusive"].as_array().unwrap();
                let dec = evaluate_range_response(
                    (req[0].as_u64().unwrap(), req[1].as_u64().unwrap()),
                    case["status"].as_u64().unwrap() as u16,
                    Some((rcv[0].as_u64().unwrap(), rcv[1].as_u64().unwrap())),
                    case["read_B"].as_u64().unwrap(),
                );
                assert_eq!(dec.credit_bytes, exp["credit_B"].as_u64().unwrap());
                assert_eq!(dec.reason.as_deref(), exp["reason"].as_str());
            }
            "same-area-unlike-methods" => {
                let left = TargetCellDescriptor {
                    area: case["left"]["area"].as_str().unwrap().to_owned(),
                    scheme: UrlScheme::Https,
                    family: IpFamily::Ipv4,
                    expected_bytes: case["left"]["expected_B"].as_u64(),
                    serving_pop: None,
                };
                let right = TargetCellDescriptor {
                    area: case["right"]["area"].as_str().unwrap().to_owned(),
                    scheme: UrlScheme::Http,
                    family: IpFamily::Ipv4,
                    expected_bytes: case["right"]["expected_B"].as_u64(),
                    serving_pop: None,
                };
                let cmp = evaluate_cell_pair_compatibility(&left, &right, false);
                assert_eq!(cmp.paired, exp["paired"].as_bool().unwrap());
                assert_eq!(
                    cmp.keep_individual_rows,
                    exp["keep_individual_rows"].as_bool().unwrap()
                );
                assert_eq!(
                    cmp.reasons,
                    vec![
                        IncomparabilityReason::SchemeMismatch,
                        IncomparabilityReason::SizeUnverified
                    ]
                );
            }
            "edge-moved" => {
                let left = TargetCellDescriptor {
                    area: "Anycast".to_owned(),
                    scheme: UrlScheme::Https,
                    family: IpFamily::Ipv4,
                    expected_bytes: Some(1_048_576),
                    serving_pop: case["earlier_pop"].as_str().map(ToOwned::to_owned),
                };
                let right = TargetCellDescriptor {
                    area: "Anycast".to_owned(),
                    scheme: UrlScheme::Https,
                    family: IpFamily::Ipv4,
                    expected_bytes: Some(1_048_576),
                    serving_pop: case["later_pop"].as_str().map(ToOwned::to_owned),
                };
                let cmp = evaluate_cell_pair_compatibility(&left, &right, true);
                assert_eq!(cmp.paired, exp["paired"].as_bool().unwrap());
                assert_eq!(
                    cmp.keep_individual_rows,
                    exp["keep_individual_rows"].as_bool().unwrap()
                );
                assert_eq!(
                    cmp.reasons.iter().map(|r| r.as_str()).collect::<Vec<_>>(),
                    vec![exp["reason"].as_str().unwrap()]
                );
            }
            "ipv6-request-fell-back" => {
                let fam = verify_observed_family(IpFamily::Ipv6, Some(IpFamily::Ipv4), true);
                assert!(fam.is_insufficient_evidence());
                assert_eq!(fam.reason(), exp["reason"].as_str());
            }
            "h3-probe-is-not-h3-delivery" => {
                let fact = evaluate_http_protocol_delivery(HttpProtocol::H2);
                assert_eq!(
                    fact.observed_http.as_str(),
                    exp["observed_http"].as_str().unwrap()
                );
                assert_eq!(fact.credit_h3, exp["credit_h3"].as_bool().unwrap());
            }
            "operator-approval-missing" => {
                let policy = TargetExecutionPolicy {
                    published: case["published"].as_bool().unwrap(),
                    live_execution_enabled: true,
                    user_opt_in: case["user_opt_in"].as_bool().unwrap(),
                    commercial_automation_rights: AutomationRights::from_policy_token(
                        case["commercial_automation_rights"].as_str().unwrap(),
                    ),
                    retired: false,
                };
                let gate = evaluate_target_dispatch_policy(&policy, None, 10);
                assert!(!gate.allow_dispatch);
                assert_eq!(gate.permitted_requests, exp["requests"].as_u64().unwrap());
                assert_eq!(gate.execution.reason(), exp["reason"].as_str());
            }
            "network-quality-budget" => {
                let out = evaluate_network_quality_api_failure(
                    QualityApiStage::Measurement,
                    None,
                    case["http_status"].as_u64().unwrap() as u16,
                );
                assert!(out.verified_mbps.is_insufficient_evidence());
                assert_eq!(out.reason.as_str(), exp["reason"].as_str().unwrap());
                assert_eq!(
                    out.anonymous_fallback_permitted,
                    exp["anonymous_fallback"].as_bool().unwrap()
                );
            }
            other => panic!("unhandled target case: {other}"),
        }
    }
}

#[test]
fn replays_all_eight_transfer_cases_and_ten_window_cases() {
    let root: Value = serde_json::from_str(OFFLINE_CASES_JSON).unwrap();

    let transfers = root["transfer_cases"].as_array().unwrap();
    assert_eq!(transfers.len(), 8);
    for case in transfers {
        let id = case["id"].as_str().unwrap();
        let exp = &case["expect"];
        let dir = case["direction"].as_str().unwrap();
        if dir == "down" {
            let digest = case
                .get("digest")
                .and_then(Value::as_str)
                .map_or(DigestVerdict::Unavailable, DigestVerdict::from_token);
            let eval = evaluate_download_transfer(
                case["status"].as_u64().unwrap() as u16,
                case["complete"].as_bool().unwrap(),
                case["expected_B"].as_u64().unwrap(),
                case["read_B"].as_u64().unwrap(),
                digest,
                case.get("whole_call_ms").and_then(Value::as_u64),
            );
            if let Some(expected_lcc) = exp.get("length_checked_call_mbps").and_then(Value::as_f64)
            {
                assert_f64_close(
                    *eval.length_checked_call_mbps.as_observed().unwrap(),
                    expected_lcc,
                    id,
                );
            }
            if let Some(obs_b) = exp.get("observed_B").and_then(Value::as_u64) {
                assert_eq!(eval.observed_bytes, obs_b, "{id}");
            }
            if let Some(cred_b) = exp.get("credit_B").and_then(Value::as_u64) {
                assert_eq!(eval.credit_bytes, cred_b, "{id}");
            }
            assert!(eval.verified_mbps.is_insufficient_evidence(), "{id}");
            assert_eq!(eval.verified_mbps.reason(), exp["reason"].as_str(), "{id}");
        } else {
            let expected_nonce = TransferNonce::new(format!("upload-{id}"));
            let receipt = case.get("receipt").and_then(|r| {
                if r.is_null() {
                    None
                } else {
                    let digest = DigestVerdict::from_token(r["digest"].as_str().unwrap());
                    let received = r["received_B"].as_u64().unwrap();
                    if r["same_transfer"].as_bool().unwrap() {
                        Some(UploadReceipt::bound(
                            expected_nonce.clone(),
                            received,
                            digest,
                        ))
                    } else {
                        Some(UploadReceipt::bound(
                            TransferNonce::new("different-upload-nonce"),
                            received,
                            digest,
                        ))
                    }
                }
            });
            let eval = evaluate_upload_transfer(
                &expected_nonce,
                case["status"].as_u64().unwrap() as u16,
                case["sent_B"].as_u64().unwrap(),
                receipt.as_ref(),
                case.get("window_ms").and_then(Value::as_u64),
            );
            if let Some(expected_proof) = exp.get("proof").and_then(Value::as_str) {
                assert_eq!(eval.proof.as_str(), expected_proof, "{id}");
            }
            if let Some(cred_b) = exp.get("credit_B").and_then(Value::as_u64) {
                assert_eq!(eval.credit_bytes, cred_b, "{id}");
            }
            if let Some(v_mbps) = exp.get("verified_mbps").and_then(Value::as_f64) {
                assert_f64_close(*eval.verified_mbps.as_observed().unwrap(), v_mbps, id);
                assert_eq!(eval.proof, ByteProofGrade::ReceiverIntegrityVerified);
            } else {
                assert!(eval.verified_mbps.is_insufficient_evidence(), "{id}");
                assert_eq!(eval.verified_mbps.reason(), exp["reason"].as_str(), "{id}");
            }
        }
    }

    let windows = root["window_cases"].as_array().unwrap();
    assert_eq!(windows.len(), 10);
    for case in windows {
        let id = case["id"].as_str().unwrap();
        let exp = &case["expect"];
        match id {
            "same-scope-pair" => {
                let ref_mbps = case["reference"]["mbps"].as_f64().unwrap();
                let cand_mbps = case["candidate"]["mbps"].as_f64().unwrap();
                let ref_id = window_identity(case["reference"]["binding"].as_str().unwrap(), None);
                let cand_id = window_identity(case["candidate"]["binding"].as_str().unwrap(), None);
                // Equal expected_bytes (10_000_000 B) across differing durations (1_000 ms vs 800 ms)
                let shared_bytes = 10_000_000_u64;
                let ref_dur_ms =
                    ((shared_bytes as f64 * 8.0) / (ref_mbps * 1_000.0)).round() as i64;
                let cand_dur_ms =
                    ((shared_bytes as f64 * 8.0) / (cand_mbps * 1_000.0)).round() as i64;
                let ref_bound = ref_id.with_expected_bytes(Some(shared_bytes));
                let cand_bound = cand_id.with_expected_bytes(Some(shared_bytes));
                let ref_win = evaluate_directional_window(
                    TransferDirection::Down,
                    0,
                    ref_dur_ms,
                    &ref_bound,
                    &ref_bound,
                    &[VerifiedTransfer::verify_download(
                        "r1",
                        TransferPhase::Measured,
                        TransferTiming::new(0, ref_dur_ms),
                        200,
                        true,
                        shared_bytes,
                        shared_bytes,
                        DigestVerdict::Match,
                    )],
                );
                let cand_win = evaluate_directional_window(
                    TransferDirection::Down,
                    0,
                    cand_dur_ms,
                    &cand_bound,
                    &cand_bound,
                    &[VerifiedTransfer::verify_download(
                        "c1",
                        TransferPhase::Measured,
                        TransferTiming::new(0, cand_dur_ms),
                        200,
                        true,
                        shared_bytes,
                        shared_bytes,
                        DigestVerdict::Match,
                    )],
                );
                let cmp = evaluate_paired_throughput(
                    &ComparisonSpec::same_identity(),
                    &ref_win,
                    &cand_win,
                );
                assert!(cmp.paired);
                assert_f64_close(
                    *cmp.candidate_over_reference.as_observed().unwrap(),
                    exp["candidate_over_reference"].as_f64().unwrap(),
                    id,
                );
            }
            "failed-member-of-pair" => {
                let ref_mbps = case["reference"]["mbps"].as_f64().unwrap();
                let ref_bytes = (ref_mbps * 125_000.0).round() as u64;
                let ref_id = window_identity(
                    case["reference"]["binding"].as_str().unwrap(),
                    Some(ref_bytes),
                );
                let cand_id = window_identity(
                    case["candidate"]["binding"].as_str().unwrap(),
                    Some(ref_bytes),
                );
                let ref_win = download_window_with_mbps(&ref_id, ref_mbps);
                let cand_win = WindowGoodputReport::failed_attempt(
                    TransferDirection::Down,
                    (0, 1_000),
                    cand_id,
                    ReasonCode::from_token(case["candidate"]["outcome"].as_str().unwrap()),
                );
                let cmp = evaluate_paired_throughput(
                    &ComparisonSpec::same_identity(),
                    &ref_win,
                    &cand_win,
                );
                assert!(!cmp.paired);
                assert!(cmp.keep_reference);
                assert_eq!(
                    cmp.candidate_over_reference.reason(),
                    exp["reason"].as_str()
                );
            }
            "binding-changed-mid-window" => {
                let bytes = case["otherwise_verified_B"].as_u64().unwrap();
                let start_id =
                    window_identity(case["binding_start"].as_str().unwrap(), Some(bytes));
                let end_id = window_identity(case["binding_end"].as_str().unwrap(), Some(bytes));
                let elapsed = case["elapsed_ms"].as_i64().unwrap();
                let rep = evaluate_directional_window(
                    TransferDirection::Down,
                    0,
                    elapsed,
                    &start_id,
                    &end_id,
                    &[VerifiedTransfer::verify_download(
                        "t1",
                        TransferPhase::Measured,
                        TransferTiming::new(0, elapsed),
                        200,
                        true,
                        bytes,
                        bytes,
                        DigestVerdict::Match,
                    )],
                );
                assert!(rep.verified_mbps().is_insufficient_evidence());
                assert_eq!(rep.verified_mbps().reason(), exp["reason"].as_str());
                assert_eq!(
                    rep.window_instability(),
                    &[WindowInstabilityReason::ScopeChanged]
                );
                assert_eq!(
                    rep.preserve_receipt(),
                    exp["preserve_receipt"].as_bool().unwrap()
                );
            }
            "masked-telemetry" => {
                let delta = evaluate_monotonic_counter_delta(
                    case["cpu_usage_start_us"].as_u64(),
                    case["cpu_usage_end_us"].as_u64(),
                    case["visibility"].as_str(),
                );
                assert!(delta.is_unsupported());
                assert_eq!(delta.reason(), exp["reason"].as_str());
            }
            "concurrent-calls-one-clock" | "partial-and-late" => {
                let win = case["window_ms"].as_array().unwrap();
                let samples: Vec<VerifiedTransfer> = case["transfers"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|t| {
                        let phase = if t["phase"].as_str() == Some("warmup") {
                            TransferPhase::Warmup
                        } else {
                            TransferPhase::Measured
                        };
                        VerifiedTransfer::verify_download(
                            t["id"].as_str().unwrap(),
                            phase,
                            TransferTiming::new(
                                t["start_ms"].as_i64().unwrap(),
                                t["end_ms"].as_i64().unwrap(),
                            ),
                            200,
                            t["complete"].as_bool().unwrap(),
                            t["expected_B"].as_u64().unwrap(),
                            t["read_B"].as_u64().unwrap(),
                            DigestVerdict::from_token(t["digest"].as_str().unwrap()),
                        )
                    })
                    .collect();
                let ident = window_identity("scope-A", Some(500_000));
                let rep = evaluate_directional_window(
                    TransferDirection::Down,
                    win[0].as_i64().unwrap(),
                    win[1].as_i64().unwrap(),
                    &ident,
                    &ident,
                    &samples,
                );
                assert_eq!(
                    rep.all_observed_bytes(),
                    exp["all_observed_B"].as_u64().unwrap(),
                    "{id}"
                );
                assert_eq!(
                    rep.credit_bytes(),
                    exp["credit_B"].as_u64().unwrap(),
                    "{id}"
                );
                assert_eq!(
                    rep.elapsed_ms(),
                    Some(exp["elapsed_ms"].as_u64().unwrap()),
                    "{id}"
                );
                if let Some(expected_mbps) = exp["verified_mbps"].as_f64() {
                    assert_f64_close(
                        *rep.verified_mbps().as_observed().unwrap(),
                        expected_mbps,
                        id,
                    );
                } else {
                    assert!(rep.verified_mbps().is_insufficient_evidence(), "{id}");
                    let excl = exp["excluded"].as_object().unwrap();
                    for (k, v) in excl {
                        assert_eq!(
                            rep.excluded_transfers().get(k).map(ReasonCode::as_str),
                            v.as_str(),
                            "{id}:{k}"
                        );
                    }
                }
            }
            "zero-duration" => {
                let win = case["window_ms"].as_array().unwrap();
                let ident = window_identity("scope-A", Some(500_000));
                let rep = evaluate_directional_window(
                    TransferDirection::Down,
                    win[0].as_i64().unwrap(),
                    win[1].as_i64().unwrap(),
                    &ident,
                    &ident,
                    &[],
                );
                assert!(rep.verified_mbps().is_insufficient_evidence());
                assert_eq!(rep.verified_mbps().reason(), exp["reason"].as_str());
            }
            "not-duplex" => {
                let up_req = case["up_request_ms"].as_array().unwrap();
                let dn_req = case["down_request_ms"].as_array().unwrap();
                let up_prog: Vec<(i64, i64)> = case["up_progress_ms"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|p| (p[0].as_i64().unwrap(), p[1].as_i64().unwrap()))
                    .collect();
                let dn_prog: Vec<(i64, i64)> = case["down_progress_ms"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|p| (p[0].as_i64().unwrap(), p[1].as_i64().unwrap()))
                    .collect();
                let rep = evaluate_bidirectional_overlap(
                    (up_req[0].as_i64().unwrap(), up_req[1].as_i64().unwrap()),
                    (dn_req[0].as_i64().unwrap(), dn_req[1].as_i64().unwrap()),
                    &up_prog,
                    &dn_prog,
                );
                assert_eq!(
                    rep.concurrent_requests,
                    exp["concurrent_requests"].as_bool().unwrap()
                );
                assert_eq!(
                    rep.observed_payload_overlap_ms,
                    exp["observed_payload_overlap_ms"].as_u64().unwrap()
                );
                assert_eq!(rep.duplex_proven, exp["duplex_proven"].as_bool().unwrap());
            }
            "undefined-comparison" => {
                let ident = window_identity("scope-A", None);
                let base_bytes = (case["baseline"].as_f64().unwrap() * 125_000.0).round() as u64;
                let cand_bytes = (case["candidate"].as_f64().unwrap() * 125_000.0).round() as u64;
                let base_win = evaluate_directional_window(
                    TransferDirection::Down,
                    0,
                    1_000,
                    &ident,
                    &ident,
                    &[VerifiedTransfer::verify_download(
                        "b0",
                        TransferPhase::Measured,
                        TransferTiming::new(0, 1_000),
                        200,
                        true,
                        base_bytes,
                        base_bytes,
                        DigestVerdict::Match,
                    )],
                );
                let cand_win = evaluate_directional_window(
                    TransferDirection::Down,
                    0,
                    1_000,
                    &ident,
                    &ident,
                    &[VerifiedTransfer::verify_download(
                        "c0",
                        TransferPhase::Measured,
                        TransferTiming::new(0, 1_000),
                        200,
                        true,
                        cand_bytes,
                        cand_bytes,
                        DigestVerdict::Match,
                    )],
                );
                let cmp = evaluate_paired_throughput(
                    &ComparisonSpec::same_identity().with_verified_size_required(false),
                    &base_win,
                    &cand_win,
                );
                assert!(!cmp.paired);
                assert!(cmp.candidate_over_reference.is_insufficient_evidence());
                assert_eq!(
                    cmp.candidate_over_reference.reason(),
                    exp["reason"].as_str()
                );
            }
            "counter-reset" => {
                let delta = evaluate_monotonic_counter_delta(
                    case["cpu_usage_start_us"].as_u64(),
                    case["cpu_usage_end_us"].as_u64(),
                    None,
                );
                assert!(delta.is_insufficient_evidence());
                assert_eq!(delta.reason(), exp["reason"].as_str());
            }
            other => panic!("unhandled window case: {other}"),
        }
    }
}

#[test]
fn replays_all_four_latency_cases_and_twenty_two_service_and_calibration_cases() {
    let root: Value = serde_json::from_str(OFFLINE_CASES_JSON).unwrap();
    let scope = ExecutionScope::HostDirect;

    let latency_cases = root["latency_cases"].as_array().unwrap();
    assert_eq!(latency_cases.len(), 4);
    for case in latency_cases {
        let id = case["id"].as_str().unwrap();
        let exp = &case["expect"];
        if id == "loaded-coverage" {
            let prog: Vec<(i64, i64)> = case["progress_intervals_ms"]
                .as_array()
                .unwrap()
                .iter()
                .map(|p| (p[0].as_i64().unwrap(), p[1].as_i64().unwrap()))
                .collect();
            let slots: Vec<LoadedProbeSlot> = case["slots"]
                .as_array()
                .unwrap()
                .iter()
                .map(|s| {
                    let scheduled_ms = s["scheduled"].as_i64().unwrap();
                    let outcome = match s["outcome"].as_str().unwrap() {
                        "completed" => LoadedSlotOutcome::Completed {
                            start_ms: s["start"].as_i64().unwrap(),
                            end_ms: s["end"].as_i64().unwrap(),
                        },
                        "dropped" => LoadedSlotOutcome::Dropped,
                        "failed" => LoadedSlotOutcome::Failed {
                            start_ms: s.get("start").and_then(Value::as_i64),
                            end_ms: s.get("end").and_then(Value::as_i64),
                        },
                        other => panic!("unknown slot outcome {other}"),
                    };
                    LoadedProbeSlot {
                        scheduled_ms,
                        outcome,
                    }
                })
                .collect();
            let rep = evaluate_loaded_latency_coverage(&prog, &slots);
            assert_eq!(rep.scheduled, exp["scheduled"].as_u64().unwrap() as usize);
            assert_eq!(rep.dropped, exp["dropped"].as_u64().unwrap() as usize);
            assert_eq!(rep.failed, exp["failed"].as_u64().unwrap() as usize);
            assert_eq!(
                rep.completed_outside_load,
                exp["completed_outside_load"].as_u64().unwrap() as usize
            );
            assert_eq!(rep.eligible, exp["eligible"].as_u64().unwrap() as usize);
            let exp_ms: Vec<f64> = exp["eligible_ms"]
                .as_array()
                .unwrap()
                .iter()
                .map(|v| v.as_f64().unwrap())
                .collect();
            assert_eq!(rep.eligible_ms, exp_ms);
            assert_eq!(
                rep.compare_loaded_p95,
                exp["compare_loaded_p95"].as_bool().unwrap()
            );
        } else {
            let series: Vec<Option<f64>> = case["scheduled_samples_ms"]
                .as_array()
                .unwrap()
                .iter()
                .map(Value::as_f64)
                .collect();
            let rep = evaluate_scheduled_latency_series(&series);
            assert_eq!(
                rep.adjacent_pairs,
                exp["adjacent_pairs"].as_u64().unwrap() as usize,
                "{id}"
            );
            assert_eq!(
                rep.publish_tail_claim,
                exp["publish_tail_claim"].as_bool().unwrap(),
                "{id}"
            );
            if let Some(p50) = exp.get("p50_ms").and_then(Value::as_f64) {
                assert_f64_close(*rep.p50_ms.as_observed().unwrap(), p50, id);
            }
            if let Some(p95) = exp.get("interpolated_p95_ms").and_then(Value::as_f64) {
                assert_f64_close(*rep.interpolated_p95_ms.as_observed().unwrap(), p95, id);
            }
            if let Some(var) = exp.get("variation_ms").and_then(Value::as_f64) {
                assert_f64_close(*rep.variation_ms.as_observed().unwrap(), var, id);
            } else {
                assert!(rep.variation_ms.is_insufficient_evidence(), "{id}");
            }
        }
    }

    let service_cases = root["service_cases"].as_array().unwrap();
    assert_eq!(service_cases.len(), 21);
    for case in service_cases {
        let id = case["id"].as_str().unwrap();
        let inp = &case["input"];
        let exp = &case["expect"];
        match id {
            "inactive-consent-copy" => {
                let obs = HttpObservationRef::completed(
                    &scope,
                    200,
                    br#"<html>Before you continue to YouTube {"playabilityStatus":{"status":"OK"}}</html>"#,
                    BodyCoverage::PrefixOnly,
                )
                .with_headers(HttpHeadersRef::new().with_content_type(Some("text/html")));
                let facts = extract_youtube_watch_page_facts(obs);
                assert_eq!(facts.precheck, Field::observed(YoutubeWatchPrecheck::Ok));
                assert_eq!(facts.consent_wall.reason(), exp["consent_wall"].as_str());
                assert!(facts.embed_start.is_unsupported());
            }
            "active-consent-redirect" => {
                let obs = HttpObservationRef::completed(
                    &scope,
                    inp["http"].as_u64().unwrap() as u16,
                    &[],
                    BodyCoverage::Complete,
                )
                .with_headers(
                    HttpHeadersRef::new()
                        .with_content_type(Some("text/html"))
                        .with_location(Some("https://consent.youtube.com/m?continue=...")),
                );
                let facts = extract_youtube_watch_page_facts(obs);
                assert_eq!(facts.consent_wall, Field::observed(true));
                assert!(facts.embed_start.is_unsupported());
            }
            "ambiguous-html-refusal" => {
                let obs = HttpObservationRef::completed(
                    &scope,
                    403,
                    b"<html>Forbidden</html>",
                    BodyCoverage::Complete,
                )
                .with_headers(HttpHeadersRef::new().with_content_type(Some("text/html")));
                let facts = extract_youtube_player_facts(obs);
                assert_eq!(facts.http_refusal, Field::observed(true));
                assert!(facts.cause.is_unknown());
                assert_eq!(facts.rate_limited.reason(), exp["rate_limited"].as_str());
            }
            "no-response" => {
                let obs = HttpObservationRef::transport_failed(
                    &scope,
                    TransportOutcome::Timeout {
                        layer: FailureLayer::Tls,
                    },
                );
                let facts = extract_youtube_player_facts(obs);
                assert_eq!(facts.diagnostic_reason.as_deref(), exp["reason"].as_str());
                assert!(facts.embed_start.is_unsupported());
                assert_eq!(
                    facts.service_refusal.reason(),
                    exp["service_refusal"].as_str()
                );
            }
            "autoplay-policy" => {
                let facts = evaluate_youtube_embed_start(&YoutubeEmbedAttemptEvidence {
                    eligible_public_fixture: true,
                    visible_viewport: true,
                    user_click: false,
                    autoplay_blocked: true,
                    path: BrowserPathAttribution::PlayerAndMediaBound,
                    player_error_code: None,
                    playing_state_observed: false,
                    content_progress: false,
                    seek_occurred: false,
                    ad_playing: false,
                });
                assert_eq!(
                    facts.reason.as_ref().map(ReasonCode::as_str),
                    exp["reason"].as_str()
                );
                assert!(facts.embed_start_on_vps.is_insufficient_evidence());
            }
            "html-not-a-listing" => {
                let obs = HttpObservationRef::completed(
                    &scope,
                    200,
                    b"<html>login interstitial</html>",
                    BodyCoverage::Complete,
                )
                .with_headers(HttpHeadersRef::new().with_content_type(Some("text/html")));
                let facts = extract_reddit_json_facts(obs);
                assert_eq!(facts.recognized_listing, Field::observed(false));
                assert!(facts.nonempty_listing.is_unknown());
                assert_eq!(facts.reason.as_deref(), exp["reason"].as_str());
            }
            "player-is-not-playback" => {
                let obs = HttpObservationRef::completed(
                    &scope,
                    200,
                    br#"{"playabilityStatus":{"status":"OK"}}"#,
                    BodyCoverage::Complete,
                )
                .with_headers(HttpHeadersRef::new().with_content_type(Some("application/json")));
                let facts = extract_youtube_player_facts(obs);
                assert_eq!(facts.precheck, Field::observed(YoutubePlayerPrecheck::Ok));
                assert!(facts.embed_start.is_unsupported());
            }
            "offline-is-not-playable" => {
                let obs = HttpObservationRef::completed(
                    &scope,
                    200,
                    br#"{"playabilityStatus":{"status":"LIVE_STREAM_OFFLINE"}}"#,
                    BodyCoverage::Complete,
                )
                .with_headers(HttpHeadersRef::new().with_content_type(Some("application/json")));
                let facts = extract_youtube_player_facts(obs);
                assert_eq!(
                    facts.precheck,
                    Field::observed(YoutubePlayerPrecheck::Offline)
                );
                assert!(facts.embed_start.is_unsupported());
            }
            "login-only" => {
                let obs = HttpObservationRef::completed(
                    &scope,
                    200,
                    br#"{"playabilityStatus":{"status":"LOGIN_REQUIRED","reason":"Please sign in"}}"#,
                    BodyCoverage::Complete,
                )
                .with_headers(HttpHeadersRef::new().with_content_type(Some("application/json")));
                let facts = extract_youtube_player_facts(obs);
                assert_eq!(facts.login_required, Field::observed(true));
                assert_eq!(
                    facts.raw_playability_reason.as_deref(),
                    Some("Please sign in")
                );
                assert_eq!(facts.bot_challenge.reason(), exp["bot_challenge"].as_str());
            }
            "explicit-challenge" => {
                let obs = HttpObservationRef::completed(
                    &scope,
                    200,
                    br#"{"playabilityStatus":{"status":"LOGIN_REQUIRED","reason":"Sign in to confirm you're not a bot"}}"#,
                    BodyCoverage::Complete,
                )
                .with_headers(HttpHeadersRef::new().with_content_type(Some("application/json")));
                let facts = extract_youtube_player_facts(obs);
                assert_eq!(facts.login_required, Field::observed(true));
                assert_eq!(facts.bot_challenge, Field::observed(true));
                assert!(facts.cause.is_unknown());
            }
            "limited-without-body" => {
                let obs = HttpObservationRef::completed_status_only(&scope, 429);
                let facts = extract_youtube_player_facts(obs);
                assert_eq!(facts.rate_limited, Field::observed(true));
                assert!(facts.embed_start.is_unsupported());
            }
            "missing-in-prefix" => {
                let obs = HttpObservationRef::completed(
                    &scope,
                    200,
                    br#"{"responseContext":{"visitorData":"abc""#,
                    BodyCoverage::PrefixOnly,
                )
                .with_headers(HttpHeadersRef::new().with_content_type(Some("application/json")));
                let facts = extract_youtube_player_facts(obs);
                assert!(facts.player_status.is_insufficient_evidence());
                assert_eq!(facts.diagnostic_reason.as_deref(), exp["reason"].as_str());
                assert!(facts.embed_start.is_unsupported());
            }
            "missing-in-complete-response" => {
                let obs = HttpObservationRef::completed(
                    &scope,
                    200,
                    br#"{"unexpectedNewRoot":{}}"#,
                    BodyCoverage::Complete,
                )
                .with_headers(HttpHeadersRef::new().with_content_type(Some("application/json")));
                let facts = extract_youtube_player_facts(obs);
                assert!(facts.player_status.is_unknown());
                assert_eq!(facts.diagnostic_reason.as_deref(), exp["reason"].as_str());
                assert!(facts.embed_start.is_unsupported());
            }
            "embed-forbidden" => {
                let facts = evaluate_youtube_embed_start(&YoutubeEmbedAttemptEvidence {
                    eligible_public_fixture: true,
                    visible_viewport: true,
                    user_click: true,
                    autoplay_blocked: false,
                    path: BrowserPathAttribution::PlayerAndMediaBound,
                    player_error_code: Some(inp["player_error"].as_u64().unwrap() as u16),
                    playing_state_observed: false,
                    content_progress: false,
                    seek_occurred: false,
                    ad_playing: false,
                });
                assert_eq!(
                    facts.reason.as_ref().map(ReasonCode::as_str),
                    exp["reason"].as_str()
                );
                assert!(facts.vps_capability.is_insufficient_evidence());
            }
            "browser-wrong-path" => {
                let facts = evaluate_youtube_embed_start(&YoutubeEmbedAttemptEvidence {
                    eligible_public_fixture: true,
                    visible_viewport: true,
                    user_click: true,
                    autoplay_blocked: false,
                    path: BrowserPathAttribution::OtherOrUnattributed,
                    player_error_code: None,
                    playing_state_observed: true,
                    content_progress: true,
                    seek_occurred: false,
                    ad_playing: false,
                });
                assert!(facts.embed_start_on_vps.is_insufficient_evidence());
                assert_eq!(
                    facts.reason.as_ref().map(ReasonCode::as_str),
                    exp["reason"].as_str()
                );
            }
            "attributed-content" => {
                let facts = evaluate_youtube_embed_start(&YoutubeEmbedAttemptEvidence {
                    eligible_public_fixture: true,
                    visible_viewport: true,
                    user_click: true,
                    autoplay_blocked: false,
                    path: BrowserPathAttribution::PlayerAndMediaBound,
                    player_error_code: None,
                    playing_state_observed: true,
                    content_progress: true,
                    seek_occurred: false,
                    ad_playing: false,
                });
                assert_eq!(facts.embed_start_on_vps, Field::observed(true));
                assert!(facts.sustained_playback.is_unsupported());
            }
            "community-metadata" => {
                let body = serde_json::to_vec(&inp["json"]).unwrap();
                let obs = HttpObservationRef::completed(&scope, 200, &body, BodyCoverage::Complete)
                    .with_headers(
                        HttpHeadersRef::new().with_content_type(Some("application/json")),
                    );
                let facts = extract_reddit_json_facts(obs);
                assert_eq!(facts.recognized_metadata, Field::observed(true));
                assert!(facts.nonempty_listing.is_unsupported());
            }
            "empty-listing" => {
                let body = serde_json::to_vec(&inp["json"]).unwrap();
                let obs = HttpObservationRef::completed(&scope, 200, &body, BodyCoverage::Complete)
                    .with_headers(
                        HttpHeadersRef::new().with_content_type(Some("application/json")),
                    );
                let facts = extract_reddit_json_facts(obs);
                assert_eq!(facts.recognized_listing, Field::observed(true));
                assert_eq!(facts.nonempty_listing, Field::observed(false));
                assert_eq!(
                    facts.network_refusal.reason(),
                    exp["network_refusal"].as_str()
                );
            }
            "nonempty-listing" => {
                let body = serde_json::to_vec(&inp["json"]).unwrap();
                let obs = HttpObservationRef::completed(&scope, 200, &body, BodyCoverage::Complete)
                    .with_headers(
                        HttpHeadersRef::new().with_content_type(Some("application/json")),
                    );
                let facts = extract_reddit_json_facts(obs);
                assert_eq!(facts.recognized_listing, Field::observed(true));
                assert_eq!(facts.nonempty_listing, Field::observed(true));
            }
            "auth-gate-not-eligibility" => {
                let obs = HttpObservationRef::completed(
                    &scope,
                    403,
                    br#"{"error":{"status":"PERMISSION_DENIED","message":"Method doesn't allow unregistered callers ( callers without established identity ). Please use API Key"}}"#,
                    BodyCoverage::Complete,
                )
                .with_headers(HttpHeadersRef::new().with_content_type(Some("application/json")));
                let facts = extract_api_auth_precheck_facts(ApiEndpointFamily::GoogleGemini, obs);
                assert_eq!(facts.http_reached, Field::observed(true));
                assert_eq!(facts.auth_gate_reached, Field::observed(true));
                assert_eq!(facts.edge_challenge_or_waf, Field::observed(false));
                assert_eq!(
                    facts.signal,
                    Field::observed(ApiPrecheckSignal::AuthenticationGateReached)
                );
                assert!(facts.account_eligibility.is_unsupported());
                assert!(facts.successful_workload.is_unsupported());
            }
            "feature-disabled" => {
                let obs = HttpObservationRef::not_run(&scope, ReasonCode::Disabled);
                let facts = extract_youtube_player_facts(obs);
                assert_eq!(facts.requests_dispatched, exp["requests"].as_u64().unwrap());
                assert!(facts.service_capability.is_not_run());
            }
            other => panic!("unhandled service case: {other}"),
        }
    }

    let cal = &root["calibration_example"];
    let cal_rep = evaluate_precheck_calibration(PrecheckCalibrationCounts {
        attempts: cal["attempts"].as_u64().unwrap(),
        unjudgeable: cal["unjudgeable"].as_u64().unwrap(),
        true_positive: cal["true_positive"].as_u64().unwrap(),
        false_positive: cal["false_positive"].as_u64().unwrap(),
        false_negative: cal["false_negative"].as_u64().unwrap(),
        true_negative: cal["true_negative"].as_u64().unwrap(),
    });
    assert_f64_close(
        *cal_rep.judgeable_fraction.as_observed().unwrap(),
        cal["expect"]["judgeable_fraction"].as_f64().unwrap(),
        "judgeable_fraction",
    );
    assert_f64_close(
        *cal_rep.precision.as_observed().unwrap(),
        cal["expect"]["precision"].as_f64().unwrap(),
        "precision",
    );
    assert_f64_close(
        *cal_rep.recall.as_observed().unwrap(),
        cal["expect"]["recall"].as_f64().unwrap(),
        "recall",
    );
}

#[test]
fn content_range_total_length_shorter_than_slice_end_fails_closed_even_with_matching_digest() {
    use baric_net_measure::quality::{
        ByteProofGrade, ContentRangeResp, DigestVerdict, TransferPhase, TransferTiming,
        VerifiedTransfer, evaluate_directional_window, evaluate_range_download_transfer_with_total,
    };

    // Counterexample: Request `bytes=0-1023`, response `Content-Range: bytes 0-1023/512`
    // with matching 1024-byte slice SHA-256 MUST fail closed (`0 B` credit, no integrity proof).
    let parsed_bad = ContentRangeResp::parse_bytes_header("bytes 0-1023/512")
        .expect("syntactically parseable header must be classified by total-length check");
    assert!(!parsed_bad.has_valid_total_length(None));

    let single = evaluate_range_download_transfer_with_total(
        (0, 1_023),
        None,
        206,
        Some(parsed_bad),
        true,
        1_024,
        DigestVerdict::Match,
        Some(100),
    );
    assert_eq!(single.proof, ByteProofGrade::ClientObserved);
    assert_eq!(single.credit_bytes, 0);
    assert_eq!(
        single.verified_mbps.reason(),
        Some("content_range_total_length_invalid")
    );

    // Also reject when Content-Range total (2048) mismatches independently known object size (4096),
    // or when known object size (512) <= slice end (1023) despite wildcard `bytes 0-1023/*`.
    let mismatch_known = evaluate_range_download_transfer_with_total(
        (0, 1_023),
        Some(4_096),
        206,
        ContentRangeResp::parse_bytes_header("bytes 0-1023/2048"),
        true,
        1_024,
        DigestVerdict::Match,
        Some(100),
    );
    assert_eq!(mismatch_known.credit_bytes, 0);
    assert_eq!(
        mismatch_known.verified_mbps.reason(),
        Some("content_range_total_length_invalid")
    );

    let wildcard_too_small_known = evaluate_range_download_transfer_with_total(
        (0, 1_023),
        Some(512),
        206,
        ContentRangeResp::parse_bytes_header("bytes 0-1023/*"),
        true,
        1_024,
        DigestVerdict::Match,
        Some(100),
    );
    assert_eq!(wildcard_too_small_known.credit_bytes, 0);
    assert_eq!(
        wildcard_too_small_known.verified_mbps.reason(),
        Some("content_range_total_length_invalid")
    );

    // Window-level verification also fails closed
    let id = MeasurementIdentity::new(
        ids::HTTP_DOWNLOAD_GOODPUT_V1,
        ExecutionScope::HostDirect,
        UrlScheme::Https,
        IpFamily::Ipv4,
        "range-target",
    )
    .with_observed_family(Some(IpFamily::Ipv4))
    .with_observed_http(Some(HttpProtocol::Http1_1))
    .with_expected_bytes(Some(1_024));
    let vt_bad = VerifiedTransfer::verify_range_download_with_total(
        "s0",
        TransferPhase::Measured,
        TransferTiming::new(0, 100),
        (0, 1_023),
        None,
        206,
        Some(parsed_bad),
        true,
        1_024,
        DigestVerdict::Match,
    );
    let win = evaluate_directional_window(TransferDirection::Down, 0, 100, &id, &id, &[vt_bad]);
    assert_eq!(win.credit_bytes(), 0);
    assert_eq!(
        win.verified_mbps().reason(),
        Some("incomplete_required_set")
    );
    assert_eq!(
        win.excluded_transfers().get("s0"),
        Some(&ReasonCode::ContentRangeTotalLengthInvalid)
    );

    // Control: valid `bytes 0-1023/2048` with matching known total `2048` and matching digest succeeds!
    let parsed_ok = ContentRangeResp::parse_bytes_header("bytes 0-1023/2048").unwrap();
    let vt_ok = VerifiedTransfer::verify_range_download_with_total(
        "s0",
        TransferPhase::Measured,
        TransferTiming::new(0, 100),
        (0, 1_023),
        Some(2_048),
        206,
        Some(parsed_ok),
        true,
        1_024,
        DigestVerdict::Match,
    );
    let win_ok = evaluate_directional_window(TransferDirection::Down, 0, 100, &id, &id, &[vt_ok]);
    assert_eq!(win_ok.credit_bytes(), 1_024);
    assert!(win_ok.verified_mbps().is_observed());
}

#[test]
fn loaded_latency_series_separates_pre_body_scheduled_probes_from_load_eligible_tail_claims() {
    use baric_net_measure::quality::{
        LoadedProbeSlot, LoadedSlotOutcome, evaluate_loaded_latency_series,
    };

    // Counterexample: 20 probes complete across [0..200 ms] BEFORE measured body arrives at [250..600 ms].
    // `eligible` is 0 and `compare_loaded_p95` is false -> `loaded_eligible_series.publish_tail_claim`
    // and `all_scheduled_descriptive_series.publish_tail_claim` MUST BOTH be `false`!
    let pre_body_slots: Vec<LoadedProbeSlot> = (0..20)
        .map(|i| {
            let s = i * 10;
            LoadedProbeSlot {
                scheduled_ms: s,
                outcome: LoadedSlotOutcome::Completed {
                    start_ms: s,
                    end_ms: s + 8,
                },
            }
        })
        .collect();
    let stalled_bundle = evaluate_loaded_latency_series(&[(250, 600)], &pre_body_slots);
    assert_eq!(stalled_bundle.coverage.eligible, 0);
    assert_eq!(stalled_bundle.coverage.completed_outside_load, 20);
    assert!(!stalled_bundle.coverage.compare_loaded_p95);
    assert_eq!(stalled_bundle.loaded_eligible_series.valid_samples, 0);
    assert!(!stalled_bundle.loaded_eligible_series.publish_tail_claim);
    assert!(
        !stalled_bundle
            .loaded_eligible_series
            .publish_variation_claim
    );
    assert_eq!(
        stalled_bundle
            .all_scheduled_descriptive_series
            .valid_samples,
        20
    );
    assert!(
        stalled_bundle
            .all_scheduled_descriptive_series
            .p50_ms
            .is_observed()
    );
    assert!(
        !stalled_bundle
            .all_scheduled_descriptive_series
            .publish_tail_claim
    );
    assert!(
        !stalled_bundle
            .all_scheduled_descriptive_series
            .publish_variation_claim
    );

    // Positive control: all 20 probes strictly contained inside active payload progress [0..1000 ms]
    let contained_bundle = evaluate_loaded_latency_series(&[(0, 1_000)], &pre_body_slots);
    assert_eq!(contained_bundle.coverage.eligible, 20);
    assert!(contained_bundle.coverage.compare_loaded_p95);
    assert!(contained_bundle.loaded_eligible_series.publish_tail_claim);
    assert!(
        contained_bundle
            .loaded_eligible_series
            .publish_variation_claim
    );
    assert!(
        !contained_bundle
            .all_scheduled_descriptive_series
            .publish_tail_claim
    );
}
