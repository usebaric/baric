//! Zero-network runnable offline conformance & external consumer integration showcase
//! (`cargo run --example offline_conformance`).

use baric_net_measure::{
    BodyCoverage, ExecutionScope, HttpHeadersRef, HttpObservationRef, HttpProtocol, IpFamily,
    PersistedEvaluation, TransferDirection, UrlScheme,
    budget::{BudgetLedger, TransferPlanStep, expand_matrix_plan},
    method::{builtin_method_specs, ids},
    quality::{
        ComparisonSpec, ConnectionReusePolicy, ContentRangeResp, DigestVerdict,
        IncomparabilityReason, LoadedProbeSlot, LoadedSlotOutcome, MeasurementIdentity,
        PopComparisonPolicy, TransferNonce, TransferPhase, TransferTiming, UploadReceipt, VaryAxis,
        VerifiedTransfer, evaluate_directional_window, evaluate_loaded_latency_series,
        evaluate_paired_throughput, evaluate_range_download_transfer_with_total,
    },
    service::{extract_reddit_json_facts, extract_youtube_player_facts},
};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let plan = expand_matrix_plan(
        &[
            TransferPlanStep::new(1_048_576, 1),
            TransferPlanStep::new(10_485_760, 1),
        ],
        2,
        2,
        2,
    )?;

    // Linear budget reservation & settlement lifecycle
    let mut ledger = BudgetLedger::new(2_500_000, 8, 10_000);
    let r_warm = ledger.try_reserve(100_000)?;
    let r_a = ledger.try_reserve(500_000)?;
    let r_b = ledger.try_reserve(500_000)?;
    let r_wg_a = ledger.try_reserve(500_000)?;
    let r_wg_b = ledger.try_reserve(500_000)?;
    ledger.settle(r_warm, 100_000)?;
    ledger.settle(r_a, 500_000)?;
    ledger.settle(r_b, 500_000)?;
    ledger.settle(r_wg_a, 500_000)?;
    ledger.settle(r_wg_b, 500_000)?;
    ledger.record_elapsed_delta_ms(4_000)?;
    let budget_receipt = ledger.into_receipt();

    let masque_scope = ExecutionScope::NamedPath("lane-masque+ipv4".to_owned());
    let wg_scope = ExecutionScope::NamedPath("lane-wireguard+ipv4".to_owned());

    let masque_down_id = MeasurementIdentity::new(
        ids::HTTP_DOWNLOAD_GOODPUT_V1,
        masque_scope.clone(),
        UrlScheme::Https,
        IpFamily::Ipv4,
        "r2-fixture-500k",
    )
    .with_observed_family(Some(IpFamily::Ipv4))
    .with_observed_http(Some(HttpProtocol::H2))
    .with_expected_bytes(Some(500_000))
    .with_serving_pop(Some("SIN"))
    .with_connection_reuse(Some(ConnectionReusePolicy::MultiplexedSharedConnection))
    .with_planned_concurrency(Some(2));

    let wg_down_id = MeasurementIdentity::new(
        ids::HTTP_DOWNLOAD_GOODPUT_V1,
        wg_scope.clone(),
        UrlScheme::Https,
        IpFamily::Ipv4,
        "r2-fixture-500k",
    )
    .with_observed_family(Some(IpFamily::Ipv4))
    .with_observed_http(Some(HttpProtocol::H2))
    .with_expected_bytes(Some(500_000))
    .with_serving_pop(Some("SIN"))
    .with_connection_reuse(Some(ConnectionReusePolicy::MultiplexedSharedConnection))
    .with_planned_concurrency(Some(2));

    let wg_up_id = MeasurementIdentity::new(
        ids::HTTP_UPLOAD_GOODPUT_V1,
        wg_scope,
        UrlScheme::Https,
        IpFamily::Ipv4,
        "r2-fixture-500k",
    )
    .with_observed_family(Some(IpFamily::Ipv4))
    .with_observed_http(Some(HttpProtocol::H2))
    .with_expected_bytes(Some(500_000))
    .with_serving_pop(Some("SIN"))
    .with_connection_reuse(Some(ConnectionReusePolicy::MultiplexedSharedConnection))
    .with_planned_concurrency(Some(2));

    let masque_download_win = evaluate_directional_window(
        TransferDirection::Down,
        0,
        2_000,
        &masque_down_id,
        &masque_down_id,
        &[
            VerifiedTransfer::verify_download(
                "warmup",
                TransferPhase::Warmup,
                TransferTiming::new(-400, -100),
                200,
                true,
                100_000,
                100_000,
                DigestVerdict::Match,
            ),
            VerifiedTransfer::verify_download(
                "stream-a",
                TransferPhase::Measured,
                TransferTiming::new(0, 2_000),
                200,
                true,
                500_000,
                500_000,
                DigestVerdict::Match,
            ),
            VerifiedTransfer::verify_download(
                "stream-b",
                TransferPhase::Measured,
                TransferTiming::new(0, 2_000),
                200,
                true,
                500_000,
                500_000,
                DigestVerdict::Match,
            ),
        ],
    );

    let wg_download_win = evaluate_directional_window(
        TransferDirection::Down,
        0,
        2_000,
        &wg_down_id,
        &wg_down_id,
        &[
            VerifiedTransfer::verify_download(
                "wg-down-a",
                TransferPhase::Measured,
                TransferTiming::new(0, 2_000),
                200,
                true,
                500_000,
                500_000,
                DigestVerdict::Match,
            ),
            VerifiedTransfer::verify_download(
                "wg-down-b",
                TransferPhase::Measured,
                TransferTiming::new(0, 2_000),
                200,
                true,
                500_000,
                500_000,
                DigestVerdict::Match,
            ),
        ],
    );

    // Same-direction WireGuard vs MASQUE download A/B comparison (both 4.0 Mbps -> ratio 1.0)
    let ab_spec = ComparisonSpec::vary(VaryAxis::ExecutionScope)
        .with_pop_policy(PopComparisonPolicy::RequireObservedIdentical)
        .with_verified_size_required(true);
    let ab_download_comparison =
        evaluate_paired_throughput(&ab_spec, &wg_download_win, &masque_download_win);
    assert!(ab_download_comparison.paired);

    // Nonce-bound upload window + proof that cross-direction (Up vs Down) pairing is rejected
    let nonce_a = TransferNonce::new("upload-req-01");
    let receipt_a = UploadReceipt::bound(nonce_a.clone(), 500_000, DigestVerdict::Match);
    let nonce_b = TransferNonce::new("upload-req-02");
    let receipt_b = UploadReceipt::bound(nonce_b.clone(), 500_000, DigestVerdict::Match);
    let wg_upload_win = evaluate_directional_window(
        TransferDirection::Up,
        0,
        2_000,
        &wg_up_id,
        &wg_up_id,
        &[
            VerifiedTransfer::verify_upload(
                "up-a",
                TransferPhase::Measured,
                TransferTiming::new(0, 2_000),
                &nonce_a,
                200,
                500_000,
                Some(&receipt_a),
            ),
            VerifiedTransfer::verify_upload(
                "up-b",
                TransferPhase::Measured,
                TransferTiming::new(0, 2_000),
                &nonce_b,
                200,
                500_000,
                Some(&receipt_b),
            ),
        ],
    );
    let cross_direction_rejected =
        evaluate_paired_throughput(&ab_spec, &wg_upload_win, &masque_download_win);
    assert!(!cross_direction_rejected.paired);
    assert_eq!(
        cross_direction_rejected.incomparability_reasons,
        vec![
            IncomparabilityReason::DirectionMismatch,
            IncomparabilityReason::MethodMismatch,
        ]
    );

    let loaded_bundle = evaluate_loaded_latency_series(
        &[(200, 1_350)],
        &[
            LoadedProbeSlot {
                scheduled_ms: 0,
                outcome: LoadedSlotOutcome::Completed {
                    start_ms: 0,
                    end_ms: 12,
                },
            },
            LoadedProbeSlot {
                scheduled_ms: 250,
                outcome: LoadedSlotOutcome::Completed {
                    start_ms: 250,
                    end_ms: 272,
                },
            },
            LoadedProbeSlot {
                scheduled_ms: 1_000,
                outcome: LoadedSlotOutcome::Dropped,
            },
        ],
    );
    assert!(!loaded_bundle.loaded_eligible_series.publish_tail_claim);

    let invalid_range_total = evaluate_range_download_transfer_with_total(
        (0, 1_023),
        None,
        206,
        ContentRangeResp::parse_bytes_header("bytes 0-1023/512"),
        true,
        1_024,
        DigestVerdict::Match,
        Some(100),
    );
    assert_eq!(invalid_range_total.credit_bytes, 0);

    // Zero-copy HttpObservationRef classification + PersistedEvaluation deterministic replay
    let yt_429_ref = HttpObservationRef::completed_status_only(&masque_scope, 429);
    let yt_429 = extract_youtube_player_facts(&yt_429_ref);

    let reddit_bytes = br#"{"kind":"Listing","data":{"children":[{"kind":"t3","data":{}}]}}"#;
    let reddit_ref =
        HttpObservationRef::completed(&masque_scope, 200, reddit_bytes, BodyCoverage::Complete)
            .with_headers(HttpHeadersRef::new().with_content_type(Some("application/json")));
    let reddit_listing = extract_reddit_json_facts(&reddit_ref);
    let persisted = PersistedEvaluation::record(
        ids::REDDIT_PUBLIC_LISTING_V1,
        reddit_ref.to_owned_observation(),
        reddit_listing.clone(),
    );
    let replay_check = persisted.replay_with(extract_reddit_json_facts);
    assert!(replay_check.matches_recorded);

    let summary = serde_json::json!({
        "crate": "baric-net-measure",
        "version": env!("CARGO_PKG_VERSION"),
        "registered_methods": builtin_method_specs().iter().map(|m| m.id).collect::<Vec<_>>(),
        "matrix_plan_example": plan,
        "budget_receipt_example": budget_receipt,
        "window_goodput_example": masque_download_win,
        "ab_download_comparison_example": ab_download_comparison,
        "cross_direction_rejection_example": cross_direction_rejected,
        "loaded_latency_example": loaded_bundle,
        "invalid_content_range_total_rejected_example": invalid_range_total,
        "youtube_player_429_skipped_body": yt_429,
        "reddit_nonempty_listing": reddit_listing,
        "persisted_replay_verified": replay_check.matches_recorded,
    });

    println!("{}", serde_json::to_string_pretty(&summary)?);
    Ok(())
}
