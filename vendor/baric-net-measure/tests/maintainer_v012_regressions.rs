use baric_net_measure::{
    BodyCoverage, ExecutionScope, Field, HttpHeadersRef, HttpObservationRef, HttpProtocol,
    IpFamily, ReasonCode, TransferDirection, UrlScheme,
    method::ids,
    quality::{
        ComparisonSpec, ConnectionReusePolicy, ContentRangeResp, DigestVerdict,
        IncomparabilityReason, MeasurementIdentity, PayloadRepresentation, PayloadSliceIdentity,
        PopComparisonPolicy, TransferPhase, TransferTiming, VaryAxis, VerifiedTransfer,
        WindowGoodputReport, evaluate_directional_window, evaluate_paired_throughput,
    },
    quic::{QuicUdpObservationRef, extract_quic_version_negotiation_facts},
    service::{
        ApiEndpointFamily, ApiPrecheckSignal, SignalConflictKind, YoutubePlayerPrecheck,
        extract_api_auth_precheck_facts, extract_reddit_json_facts, extract_youtube_player_facts,
    },
};

#[test]
fn f09_api_auth_precheck_enforces_complete_root_json_schema_and_conflict_preservation() {
    let scope = ExecutionScope::HostDirect;

    // 1. Valid Google RPC error object (`{"error":{"code":403,"status":"PERMISSION_DENIED","message":...}}`)
    //    establishes AuthenticationGateReached while keeping account_eligibility & workload Unsupported.
    let valid_gemini_auth = HttpObservationRef::completed(
        &scope,
        403,
        br#"{"error":{"code":403,"status":"PERMISSION_DENIED","message":"Method doesn't allow unregistered callers"}}"#,
        BodyCoverage::Complete,
    )
    .with_headers(HttpHeadersRef::new().with_content_type(Some("application/json")));
    let f_auth =
        extract_api_auth_precheck_facts(ApiEndpointFamily::GoogleGemini, valid_gemini_auth);
    assert_eq!(
        f_auth.signal,
        Field::observed(ApiPrecheckSignal::AuthenticationGateReached)
    );
    assert_eq!(f_auth.auth_gate_reached, Field::observed(true));
    assert!(f_auth.account_eligibility.is_unsupported());
    assert!(f_auth.successful_workload.is_unsupported());

    // 2. Wrong JSON root shape (`{"note":"api key"}`) MUST NOT pass as AuthenticationGateReached!
    let wrong_shape = HttpObservationRef::completed(
        &scope,
        403,
        br#"{"note":"api key"}"#,
        BodyCoverage::Complete,
    )
    .with_headers(HttpHeadersRef::new().with_content_type(Some("application/json")));
    let f_wrong = extract_api_auth_precheck_facts(ApiEndpointFamily::GoogleGemini, wrong_shape);
    assert_eq!(f_wrong.auth_gate_reached, Field::observed(false));
    assert_eq!(
        f_wrong.signal,
        Field::observed(ApiPrecheckSignal::UnexpectedRepresentation)
    );

    // 3. Truncated `PrefixOnly` JSON (`{"error":{"message":"api key`) MUST yield InsufficientEvidence(IncompleteInput),
    //    NEVER Observed(AuthenticationGateReached)!
    let cut_json = HttpObservationRef::completed(
        &scope,
        403,
        br#"{"error":{"message":"api key"#,
        BodyCoverage::PrefixOnly,
    )
    .with_headers(HttpHeadersRef::new().with_content_type(Some("application/json")));
    let f_cut = extract_api_auth_precheck_facts(ApiEndpointFamily::GoogleGemini, cut_json);
    assert_eq!(
        f_cut.auth_gate_reached,
        Field::insufficient_evidence(ReasonCode::IncompleteInput)
    );
    assert_eq!(
        f_cut.signal,
        Field::insufficient_evidence(ReasonCode::IncompleteInput)
    );

    // 4. Mid-body stream interruption on the same truncated JSON prefix also yields InsufficientEvidence(IncompleteInput)
    let cut_interrupted = HttpObservationRef::interrupted_response(
        &scope,
        403,
        br#"{"error":{"message":"api key"#,
        BodyCoverage::PrefixOnly,
        ReasonCode::TransportIncomplete,
    )
    .with_headers(HttpHeadersRef::new().with_content_type(Some("application/json")));
    let f_intr = extract_api_auth_precheck_facts(ApiEndpointFamily::GoogleGemini, cut_interrupted);
    assert_eq!(
        f_intr.auth_gate_reached,
        Field::insufficient_evidence(ReasonCode::IncompleteInput)
    );
    assert_eq!(
        f_intr.signal,
        Field::insufficient_evidence(ReasonCode::IncompleteInput)
    );

    // 5. Plain HTML 403 (`UnexpectedRepresentation`) vs HTTP 429 `{}` (`RateLimited`) stay distinct
    let html_403 = HttpObservationRef::completed(
        &scope,
        403,
        b"<html>Forbidden</html>",
        BodyCoverage::Complete,
    )
    .with_headers(HttpHeadersRef::new().with_content_type(Some("text/html")));
    let f_html = extract_api_auth_precheck_facts(ApiEndpointFamily::GoogleGemini, html_403);
    assert_eq!(
        f_html.signal,
        Field::observed(ApiPrecheckSignal::UnexpectedRepresentation)
    );

    let limit_429 = HttpObservationRef::completed(&scope, 429, b"{}", BodyCoverage::Complete)
        .with_headers(HttpHeadersRef::new().with_content_type(Some("application/json")));
    let f_lim = extract_api_auth_precheck_facts(ApiEndpointFamily::GoogleGemini, limit_429);
    assert_eq!(f_lim.rate_limited, Field::observed(true));
    assert_eq!(
        f_lim.signal,
        Field::observed(ApiPrecheckSignal::RateLimited)
    );

    // 6. OpenAI 401 carrying BOTH missing-bearer auth text AND unsupported_country_region_territory code
    //    preserves both observed signals and emits ConflictingEvidence.
    let mixed_401 = HttpObservationRef::completed(
        &scope,
        401,
        br#"{"error":{"message":"missing bearer","code":"unsupported_country_region_territory"}}"#,
        BodyCoverage::Complete,
    )
    .with_headers(HttpHeadersRef::new().with_content_type(Some("application/json")));
    let f_mix = extract_api_auth_precheck_facts(ApiEndpointFamily::OpenAiPlatform, mixed_401);
    assert_eq!(f_mix.auth_gate_reached, Field::observed(true));
    assert_eq!(f_mix.policy_or_region_refusal, Field::observed(true));
    assert_eq!(
        f_mix.signal,
        Field::conflicting_evidence(ReasonCode::ConflictingProtocolSignals)
    );
    assert_eq!(f_mix.conflicts.len(), 1);
    assert_eq!(
        f_mix.conflicts[0].kind,
        SignalConflictKind::CompetingApiSignals
    );
}

#[test]
fn f10_reddit_and_youtube_incomplete_or_unattributed_responses_do_not_overclaim() {
    let scope = ExecutionScope::HostDirect;

    for body in [
        r#"{"kind":"Listing","data":{"children":[{"#,
        r#"{"kind":"Listing","data":{"other":{"children":[{"#,
    ] {
        let obs =
            HttpObservationRef::completed(&scope, 200, body.as_bytes(), BodyCoverage::PrefixOnly)
                .with_headers(HttpHeadersRef::new().with_content_type(Some("application/json")));
        let facts = extract_reddit_json_facts(obs);
        assert_eq!(
            facts.recognized_metadata,
            Field::insufficient_evidence(ReasonCode::IncompleteInput)
        );
        assert_eq!(
            facts.nonempty_listing,
            Field::insufficient_evidence(ReasonCode::IncompleteInput)
        );
    }

    // Complete empty Listing vs non-empty Listing
    let empty_listing = HttpObservationRef::completed(
        &scope,
        200,
        br#"{"kind":"Listing","data":{"children":[]}}"#,
        BodyCoverage::Complete,
    )
    .with_headers(HttpHeadersRef::new().with_content_type(Some("application/json")));
    let f_empty = extract_reddit_json_facts(empty_listing);
    assert_eq!(f_empty.recognized_listing, Field::observed(true));
    assert_eq!(f_empty.listing_children_count, Field::observed(0));
    assert_eq!(f_empty.nonempty_listing, Field::observed(false));

    // YouTube HTTP 403 empty `{}` has no structured playabilityStatus or bot challenge
    let yt_403_empty = HttpObservationRef::completed(&scope, 403, b"{}", BodyCoverage::Complete)
        .with_headers(HttpHeadersRef::new().with_content_type(Some("application/json")));
    let yf = extract_youtube_player_facts(yt_403_empty);
    assert_eq!(
        yf.precheck,
        Field::observed(YoutubePlayerPrecheck::Restricted)
    );
    assert!(yf.player_status.as_observed().is_none());
    assert_eq!(yf.bot_challenge, Field::unknown(ReasonCode::NotEstablished));
}

#[test]
fn f11_quic_vn_requires_explicit_df_true_and_never_claims_h3_delivery() {
    let scope = ExecutionScope::HostDirect;
    let (dcid, scid) = ([1_u8; 8], [2_u8; 8]);
    let mut reply = vec![0x80, 0, 0, 0, 0, 8];
    reply.extend(scid);
    reply.push(8);
    reply.extend(dcid);
    reply.extend(1_u32.to_be_bytes());

    let f_true = extract_quic_version_negotiation_facts(QuicUdpObservationRef::completed_datagram(
        &scope,
        IpFamily::Ipv4,
        1200,
        Some(true),
        &dcid,
        &scid,
        &reply,
    ));
    assert_eq!(f_true.pmtu_1200_df_verified, Field::observed(true));
    assert_eq!(
        f_true.http3_application_delivery,
        Field::unsupported(ReasonCode::QuicVnProbeIsNotH3Delivery)
    );

    let f_none = extract_quic_version_negotiation_facts(QuicUdpObservationRef::completed_datagram(
        &scope,
        IpFamily::Ipv4,
        1200,
        None,
        &dcid,
        &scid,
        &reply,
    ));
    assert_eq!(
        f_none.pmtu_1200_df_verified,
        Field::insufficient_evidence(ReasonCode::DfStateUnrecorded)
    );
    assert_eq!(
        f_none.http3_application_delivery,
        Field::unsupported(ReasonCode::QuicVnProbeIsNotH3Delivery)
    );
}

fn make_range_window(
    lane: &str,
    target_id: &str,
    start: u64,
    payload_id: Option<PayloadSliceIdentity>,
) -> WindowGoodputReport {
    let identity = MeasurementIdentity::new(
        ids::HTTP_DOWNLOAD_GOODPUT_V1,
        ExecutionScope::NamedPath(lane.into()),
        UrlScheme::Https,
        IpFamily::Ipv4,
        target_id,
    )
    .with_observed_family(Some(IpFamily::Ipv4))
    .with_observed_http(Some(HttpProtocol::H2))
    .with_connection_reuse(Some(ConnectionReusePolicy::FreshPerTransfer))
    .with_planned_concurrency(Some(1))
    .with_target_area(Some("area"))
    .with_serving_pop(Some("TEST"))
    .with_expected_bytes(Some(1024))
    .with_payload_identity(payload_id);

    let transfer = VerifiedTransfer::verify_range_download_with_total(
        lane,
        TransferPhase::Measured,
        TransferTiming::new(0, 1000),
        (start, start + 1023),
        Some(2048),
        206,
        Some(ContentRangeResp::new(start, start + 1023, Some(2048))),
        true,
        1024,
        DigestVerdict::Match,
    );
    evaluate_directional_window(
        TransferDirection::Down,
        0,
        1000,
        &identity,
        &identity,
        &[transfer],
    )
}

#[test]
fn f12_paired_throughput_rejects_disjoint_slices_full_vs_range_and_version_mismatch_while_preserving_individual_windows()
 {
    let spec = ComparisonSpec::vary(VaryAxis::ExecutionScope)
        .with_connection_policy_required(true)
        .with_pop_policy(PopComparisonPolicy::RequireObservedIdentical);

    // 1. Even when caller only sets `target_id = "obj"`, `0..1023` vs `1024..2047` MUST NOT pair!
    let left_0 = make_range_window("a", "obj", 0, None);
    let right_1024 = make_range_window("b", "obj", 1024, None);
    assert_eq!(left_0.credit_bytes(), 1024);
    assert_eq!(right_1024.credit_bytes(), 1024);
    let p_disjoint = evaluate_paired_throughput(&spec, &left_0, &right_1024);
    assert!(!p_disjoint.paired);
    assert!(p_disjoint.keep_reference);
    assert!(p_disjoint.keep_candidate);
    assert!(
        p_disjoint
            .incomparability_reasons
            .contains(&IncomparabilityReason::PayloadSliceMismatch)
    );
    assert!(
        p_disjoint
            .candidate_over_reference
            .is_insufficient_evidence()
    );

    // 2. FullObject(1024) vs ByteRange(0..1023 of 2048) MUST NOT implicitly pair!
    let full_id = MeasurementIdentity::new(
        ids::HTTP_DOWNLOAD_GOODPUT_V1,
        ExecutionScope::NamedPath("a".into()),
        UrlScheme::Https,
        IpFamily::Ipv4,
        "obj",
    )
    .with_observed_family(Some(IpFamily::Ipv4))
    .with_observed_http(Some(HttpProtocol::H2))
    .with_connection_reuse(Some(ConnectionReusePolicy::FreshPerTransfer))
    .with_planned_concurrency(Some(1))
    .with_target_area(Some("area"))
    .with_serving_pop(Some("TEST"))
    .with_expected_bytes(Some(1024));
    let full_tx = VerifiedTransfer::verify_download(
        "a",
        TransferPhase::Measured,
        TransferTiming::new(0, 1000),
        200,
        true,
        1024,
        1024,
        DigestVerdict::Match,
    );
    let full_win = evaluate_directional_window(
        TransferDirection::Down,
        0,
        1000,
        &full_id,
        &full_id,
        &[full_tx],
    );
    let p_full_vs_range = evaluate_paired_throughput(&spec, &full_win, &left_0);
    assert!(!p_full_vs_range.paired);
    assert!(p_full_vs_range.keep_reference);
    assert!(p_full_vs_range.keep_candidate);
    assert!(
        p_full_vs_range
            .incomparability_reasons
            .contains(&IncomparabilityReason::PayloadSliceMismatch)
    );

    // 3. Strongly-typed PayloadSliceIdentity: canonical key strips query/signature tokens,
    //    pairs identical (object, version, slice, digest), and rejects version mismatch or missing binding when required.
    let pid_v1 = PayloadSliceIdentity::new(
        "https://cdn.example.invalid/Test/2KB.bin?sig=SECRET_TOKEN_123#frag",
        PayloadRepresentation::ByteRange {
            start: 0,
            end_inclusive: 1023,
            total_object_bytes: Some(2048),
        },
    )
    .with_immutable_version(Some("etag-v1"))
    .with_expected_sha256_hex(Some(
        "5f70bf18a086007016e948b04aed3b82103a36bea41755b6cddfaf10ace3c6ef",
    ));
    assert!(!pid_v1.canonical_target_key().contains("SECRET_TOKEN_123"));

    let pid_v2 = pid_v1.clone().with_immutable_version(Some("etag-v2"));
    let strict_spec = spec.clone().with_payload_binding_required(true);

    let w_v1_a = make_range_window("a", &pid_v1.canonical_target_key(), 0, Some(pid_v1.clone()));
    let w_v1_b = make_range_window("b", &pid_v1.canonical_target_key(), 0, Some(pid_v1));
    let p_ok = evaluate_paired_throughput(&strict_spec, &w_v1_a, &w_v1_b);
    assert!(p_ok.paired);
    assert_eq!(p_ok.candidate_over_reference, Field::observed(1.0));

    let w_v2_b = make_range_window(
        "b",
        &w_v1_a.identity().expect("valid identity").target_id,
        0,
        Some(pid_v2),
    );
    let p_ver = evaluate_paired_throughput(&strict_spec, &w_v1_a, &w_v2_b);
    assert!(!p_ver.paired);
    assert!(
        p_ver
            .incomparability_reasons
            .contains(&IncomparabilityReason::PayloadSliceMismatch)
    );

    // Missing payload binding when strict_spec requires it
    let p_missing_binding = evaluate_paired_throughput(&strict_spec, &left_0, &left_0);
    assert!(!p_missing_binding.paired);
    assert!(
        p_missing_binding
            .incomparability_reasons
            .contains(&IncomparabilityReason::PayloadBindingMissing)
    );
}

#[test]
fn f12_payload_slice_identity_sanitizes_on_deserialization_and_userinfo_urls() {
    let raw_json = r#"{
        "stable_object_id": "https://user:TOP_SECRET_PASS@cdn.example.invalid:8443/pkg/@scope/2KB.bin?X-Amz-Signature=SECRET_SIG#frag",
        "immutable_version": "  etag-v9  ",
        "representation": { "kind": "full_object", "total_bytes": 2048 },
        "expected_sha256_hex": "  5F70BF18A086007016E948B04AED3B82103A36BEA41755B6CDDFAF10ACE3C6EF  "
    }"#;
    let deserialized: PayloadSliceIdentity =
        serde_json::from_str(raw_json).expect("deserialize PayloadSliceIdentity");
    assert_eq!(
        deserialized.stable_object_id(),
        "https://cdn.example.invalid:8443/pkg/@scope/2KB.bin"
    );
    assert_eq!(deserialized.immutable_version(), Some("etag-v9"));
    assert_eq!(
        deserialized.expected_sha256_hex(),
        Some("5f70bf18a086007016e948b04aed3b82103a36bea41755b6cddfaf10ace3c6ef")
    );

    let key = deserialized.canonical_target_key();
    assert!(!key.contains("TOP_SECRET_PASS"));
    assert!(!key.contains("SECRET_SIG"));
    assert!(!key.contains("#frag"));
    assert!(key.contains("/pkg/@scope/2KB.bin"));

    let reserialized = serde_json::to_string(&deserialized).expect("reserialize");
    assert!(!reserialized.contains("TOP_SECRET_PASS"));
    assert!(!reserialized.contains("SECRET_SIG"));

    let refreshed_sig = PayloadSliceIdentity::new(
        "https://cdn.example.invalid:8443/pkg/@scope/2KB.bin?X-Amz-Signature=NEW_ROTATED_SIG",
        PayloadRepresentation::FullObject { total_bytes: 2048 },
    )
    .with_immutable_version(Some("etag-v9"))
    .with_expected_sha256_hex(Some(
        "5f70bf18a086007016e948b04aed3b82103a36bea41755b6cddfaf10ace3c6ef",
    ));
    assert!(deserialized.matches_comparably(&refreshed_sig, false));
    assert_eq!(
        deserialized.canonical_target_key(),
        refreshed_sig.canonical_target_key()
    );
}

#[test]
fn f12_unmatched_workload_opt_out_allows_repetition_of_same_object_while_rejecting_mismatched_slices()
 {
    let base_id = |lane: &str, concurrency: u32| {
        MeasurementIdentity::new(
            ids::HTTP_DOWNLOAD_GOODPUT_V1,
            ExecutionScope::NamedPath(lane.into()),
            UrlScheme::Https,
            IpFamily::Ipv4,
            "obj-1k",
        )
        .with_observed_family(Some(IpFamily::Ipv4))
        .with_observed_http(Some(HttpProtocol::H2))
        .with_connection_reuse(Some(ConnectionReusePolicy::FreshPerTransfer))
        .with_planned_concurrency(Some(concurrency))
        .with_target_area(Some("area"))
        .with_serving_pop(Some("TEST"))
        .with_expected_bytes(Some(1024))
    };

    let id_1x = base_id("1x", 1);
    let tx_1 = VerifiedTransfer::verify_download(
        "t1",
        TransferPhase::Measured,
        TransferTiming::new(0, 1000),
        200,
        true,
        1024,
        1024,
        DigestVerdict::Match,
    );
    let win_1x =
        evaluate_directional_window(TransferDirection::Down, 0, 1000, &id_1x, &id_1x, &[tx_1]);

    let id_2x = base_id("2x", 2);
    let tx_2a = VerifiedTransfer::verify_download(
        "t2a",
        TransferPhase::Measured,
        TransferTiming::new(0, 1000),
        200,
        true,
        1024,
        1024,
        DigestVerdict::Match,
    );
    let tx_2b = VerifiedTransfer::verify_download(
        "t2b",
        TransferPhase::Measured,
        TransferTiming::new(0, 1000),
        200,
        true,
        1024,
        1024,
        DigestVerdict::Match,
    );
    let win_2x = evaluate_directional_window(
        TransferDirection::Down,
        0,
        1000,
        &id_2x,
        &id_2x,
        &[tx_2a.clone(), tx_2b],
    );

    // Default `require_matched_workload = true` rejects 1x vs 2x with ONLY WorkloadPlanMismatch (not PayloadSliceMismatch)
    let strict_workload_spec = ComparisonSpec::vary(VaryAxis::ExecutionScope)
        .with_connection_policy_required(true)
        .with_pop_policy(PopComparisonPolicy::RequireObservedIdentical);
    let p_strict = evaluate_paired_throughput(&strict_workload_spec, &win_1x, &win_2x);
    assert!(!p_strict.paired);
    assert_eq!(
        p_strict.incomparability_reasons,
        vec![IncomparabilityReason::WorkloadPlanMismatch]
    );

    // Explicit `with_matched_workload_required(false)` allows 1x vs 2x of the exact same FullObject(1024)
    let relaxed_workload_spec = strict_workload_spec
        .clone()
        .with_matched_workload_required(false);
    let p_relaxed = evaluate_paired_throughput(&relaxed_workload_spec, &win_1x, &win_2x);
    assert!(p_relaxed.paired);
    assert_eq!(p_relaxed.candidate_over_reference, Field::observed(2.0));

    // Even with `with_matched_workload_required(false)`, mixing FullObject(1024) with ByteRange(0..1023) fails!
    let tx_range = VerifiedTransfer::verify_range_download_with_total(
        "tr",
        TransferPhase::Measured,
        TransferTiming::new(0, 1000),
        (0, 1023),
        Some(2048),
        206,
        Some(ContentRangeResp::new(0, 1023, Some(2048))),
        true,
        1024,
        DigestVerdict::Match,
    );
    let win_mixed = evaluate_directional_window(
        TransferDirection::Down,
        0,
        1000,
        &id_2x,
        &id_2x,
        &[tx_2a, tx_range],
    );
    let p_mixed = evaluate_paired_throughput(&relaxed_workload_spec, &win_1x, &win_mixed);
    assert!(!p_mixed.paired);
    assert!(
        p_mixed
            .incomparability_reasons
            .contains(&IncomparabilityReason::PayloadSliceMismatch)
    );
}

#[test]
fn f12_bipartite_slice_matching_is_permutation_invariant_with_unknown_content_range_totals() {
    let mk_id = |lane: &str| {
        MeasurementIdentity::new(
            ids::HTTP_DOWNLOAD_GOODPUT_V1,
            ExecutionScope::NamedPath(lane.into()),
            UrlScheme::Https,
            IpFamily::Ipv4,
            "multi-slice",
        )
        .with_observed_family(Some(IpFamily::Ipv4))
        .with_observed_http(Some(HttpProtocol::H2))
        .with_connection_reuse(Some(ConnectionReusePolicy::FreshPerTransfer))
        .with_planned_concurrency(Some(2))
        .with_target_area(Some("area"))
        .with_serving_pop(Some("TEST"))
        .with_expected_bytes(Some(1024))
    };
    let mk_tx = |id: &str, total: Option<u64>| {
        VerifiedTransfer::verify_range_download_with_total(
            id,
            TransferPhase::Measured,
            TransferTiming::new(0, 1000),
            (0, 1023),
            total,
            206,
            Some(ContentRangeResp::new(0, 1023, total)),
            true,
            1024,
            DigestVerdict::Match,
        )
    };

    let id_ref = mk_id("ref");
    let win_ref = evaluate_directional_window(
        TransferDirection::Down,
        0,
        1000,
        &id_ref,
        &id_ref,
        &[mk_tx("r1", None), mk_tx("r2", Some(2048))],
    );

    let id_cand = mk_id("cand");
    let win_cand_a = evaluate_directional_window(
        TransferDirection::Down,
        0,
        1000,
        &id_cand,
        &id_cand,
        &[mk_tx("c1", Some(2048)), mk_tx("c2", Some(4096))],
    );
    let win_cand_b = evaluate_directional_window(
        TransferDirection::Down,
        0,
        1000,
        &id_cand,
        &id_cand,
        &[mk_tx("c1", Some(4096)), mk_tx("c2", Some(2048))],
    );

    let spec = ComparisonSpec::vary(VaryAxis::ExecutionScope)
        .with_connection_policy_required(true)
        .with_pop_policy(PopComparisonPolicy::RequireObservedIdentical);

    let res_a = evaluate_paired_throughput(&spec, &win_ref, &win_cand_a);
    let res_b = evaluate_paired_throughput(&spec, &win_ref, &win_cand_b);
    assert!(
        res_a.paired,
        "greedy trap order must still pair via complete matching"
    );
    assert!(res_b.paired);
    assert_eq!(
        res_a.candidate_over_reference,
        res_b.candidate_over_reference
    );
}
