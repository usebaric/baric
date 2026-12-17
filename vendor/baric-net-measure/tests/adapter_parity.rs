//! Cross-adapter parity suite (host-direct + named tunnel adapters) and Tier-A Public API Hardening tests:
//! - Zero-copy `HttpObservationRef` / `QuicUdpObservationRef` parity with owned `PersistedEvaluation` replay;
//! - Linear `BudgetReservation` ownership, wrong-ledger rejection, and unsettled leak audit;
//! - `VerifiedTransfer` + `TransferNonce` upload window gate & cross-direction rejection;
//! - `MeasurementIdentity` intra-window stability vs. `ComparisonSpec` (`WireGuard` vs. `MASQUE`, `IPv4` vs. `IPv6`);
//! - Orthogonal `SignalConflict` preservation without lossy early-return short-circuiting.

#![allow(clippy::unwrap_used)]

use baric_net_measure::{
    BodyCoverage, EVIDENCE_SCHEMA_V1, ExecutionScope, FailureLayer, Field, HttpHeadersRef,
    HttpObservationRef, HttpProtocol, IpFamily, PersistedEvaluation, ReasonCode, TransferDirection,
    TransportOutcome, UrlScheme,
    budget::{BudgetLedger, BudgetSettleError},
    method::ids,
    quality::{
        ByteProofGrade, ComparisonSpec, DigestVerdict, IncomparabilityReason, LoadedProbeSlot,
        LoadedSlotOutcome, MeasurementIdentity, PopComparisonPolicy, TransferNonce, TransferPhase,
        TransferTiming, UploadReceipt, VaryAxis, VerifiedTransfer, WindowInstabilityReason,
        evaluate_bidirectional_overlap, evaluate_directional_window,
        evaluate_loaded_latency_coverage, evaluate_paired_throughput,
        evaluate_scheduled_latency_series,
    },
    quic::{
        QUIC_RFC9000_MIN_INITIAL_DATAGRAM_BYTES, QuicUdpObservationRef,
        build_rfc9000_quic_grease_initial_1200, extract_quic_version_negotiation_facts,
    },
    route::{CnCarrier, CnRouteTier, RouteHopSample, classify_cn_return_route_hops},
    service::{
        ApiEndpointFamily, ApiPrecheckSignal, BrowserPathAttribution, SignalConflictKind,
        YoutubeEmbedAttemptEvidence, YoutubeWatchPrecheck, evaluate_youtube_embed_start,
        extract_api_auth_precheck_facts, extract_reddit_json_facts, extract_youtube_player_facts,
        extract_youtube_watch_page_facts,
    },
    target::{
        AutomationRights, TargetExecutionPolicy, TargetQualification,
        evaluate_target_dispatch_policy,
    },
};

#[test]
fn adapter_zero_copy_and_persisted_replay_yield_identical_facts_across_scopes() {
    let mut truncated_64k_body = br#"{"responseContext":{"serviceTrackingParams":[]},"playabilityStatus":{"status":"OK","playableInEmbed":true},"streamingData":{"adaptiveFormats":[{"url":"https://example.invalid/"#.to_vec();
    truncated_64k_body.resize(16 * 1024, b'x');

    let host_scope = ExecutionScope::HostDirect;
    let socks_scope = ExecutionScope::NamedPath("adapter-masque-socks5+ipv6".to_owned());

    let host_ref = HttpObservationRef::completed(
        &host_scope,
        200,
        &truncated_64k_body,
        BodyCoverage::PrefixOnly,
    )
    .with_headers(HttpHeadersRef::new().with_content_type(Some("application/json; charset=UTF-8")));

    let socks_ref = HttpObservationRef::completed(
        &socks_scope,
        200,
        &truncated_64k_body,
        BodyCoverage::PrefixOnly,
    )
    .with_headers(HttpHeadersRef::new().with_content_type(Some("application/json; charset=UTF-8")));

    let host_facts = extract_youtube_player_facts(&host_ref);
    let socks_facts = extract_youtube_player_facts(&socks_ref);
    assert_eq!(host_facts, socks_facts);
    assert!(host_facts.precheck.is_observed());
    assert!(host_facts.embed_start.is_unsupported());

    // Promote to owned observation, wrap in PersistedEvaluation, serialize to JSON, and replay
    let envelope = PersistedEvaluation::record(
        ids::YOUTUBE_PLAYER_V1,
        socks_ref.to_owned_observation(),
        socks_facts,
    );
    assert_eq!(envelope.provenance.schema_version, EVIDENCE_SCHEMA_V1);
    let serialized = serde_json::to_string(&envelope).unwrap();
    let restored: PersistedEvaluation<baric_net_measure::HttpObservation, _> =
        serde_json::from_str(&serialized).unwrap();
    let replay = restored.replay_with(extract_youtube_player_facts);
    assert!(replay.matches_recorded);

    // Late playability marker at 900 KiB inside a 2 MiB watch page
    let mut late_watch = vec![b' '; 900 * 1024];
    late_watch.extend_from_slice(
        br#"Before you continue to YouTube {"playabilityStatus":{"status":"OK"}}"#,
    );
    let watch_obs =
        HttpObservationRef::completed(&host_scope, 200, &late_watch, BodyCoverage::PrefixOnly)
            .with_headers(
                HttpHeadersRef::new().with_content_type(Some("text/html; charset=utf-8")),
            );
    let watch_facts = extract_youtube_watch_page_facts(watch_obs);
    assert!(watch_facts.precheck.is_observed());
    assert!(watch_facts.consent_wall.is_unknown());

    // Reddit snooserv 403 vs application JSON 403 (private subreddit)
    let snooserv_403 = HttpObservationRef::completed(
        &host_scope,
        403,
        b"<html><title>Blocked</title><body>You've been blocked by network security.</body></html>",
        BodyCoverage::Complete,
    )
    .with_headers(
        HttpHeadersRef::new()
            .with_content_type(Some("text/html"))
            .with_server(Some("snooserv")),
    );
    let snoo_facts = extract_reddit_json_facts(snooserv_403);
    assert_eq!(snoo_facts.network_refusal, Field::observed(true));

    let private_sub_403 = HttpObservationRef::completed(
        &host_scope,
        403,
        br#"{"reason":"private","message":"Forbidden","error":403}"#,
        BodyCoverage::Complete,
    )
    .with_headers(HttpHeadersRef::new().with_content_type(Some("application/json")));
    let priv_facts = extract_reddit_json_facts(private_sub_403);
    assert_eq!(priv_facts.network_refusal, Field::observed(false));
}

#[test]
fn tier_a_linear_budget_reservation_prevents_wrong_ledger_and_tracks_leaked_inflight() {
    let mut ledger_a = BudgetLedger::new(1_000_000, 3, 10_000);
    let mut ledger_b = BudgetLedger::new(1_000_000, 3, 10_000);

    let res1 = ledger_a.try_reserve(600_000).unwrap();
    let res2 = ledger_a.try_reserve(400_000).unwrap();
    assert_eq!(ledger_a.reserved_inflight_bytes(), 1_000_000);
    assert_eq!(ledger_a.active_reservation_count(), 2);

    // Next reservation exceeds 1_000_000 cap while res1 + res2 are active
    assert!(ledger_a.try_reserve(1).is_err());

    // Attempting to settle res1 on ledger_b fails deterministically without corrupting ledger_b
    let wrong_err = ledger_b.settle(res1, 600_000).unwrap_err();
    assert_eq!(wrong_err, BudgetSettleError::WrongLedger);
    assert_eq!(ledger_b.settled_body_bytes(), 0);

    // Note: res1 was consumed in the failed wrong-ledger attempt (simulating a leaked/dropped token),
    // so ledger_a keeps res1's 600_000 B locked in-flight!
    // Cancel res2 before wire dispatch -> releases 400_000 B and recovers its call slot
    ledger_a.cancel_unstarted(res2).unwrap();
    assert_eq!(ledger_a.reserved_inflight_bytes(), 600_000);

    // Settle a fresh 300_000 B reservation that only transferred 120_000 B before aborting
    let res3 = ledger_a.try_reserve(300_000).unwrap();
    ledger_a.settle(res3, 120_000).unwrap();

    let receipt = ledger_a.into_receipt();
    assert_eq!(receipt.settled_body_bytes, 120_000);
    assert_eq!(receipt.reserved_inflight_bytes, 600_000);
    assert_eq!(receipt.unsettled_reservations, 1);
    assert_eq!(receipt.dispatched_calls, 2);
}

#[test]
fn tier_a_verified_transfer_enforces_upload_nonce_direction_and_ab_comparison_spec() {
    let wg_scope = ExecutionScope::NamedPath("adapter-wireguard".to_owned());
    let masque_scope = ExecutionScope::NamedPath("adapter-masque-socks5".to_owned());

    let wg_id = MeasurementIdentity::new(
        ids::HTTP_UPLOAD_GOODPUT_V1,
        wg_scope.clone(),
        UrlScheme::Https,
        IpFamily::Ipv4,
        "r2-upload-fixture-1mib",
    )
    .with_observed_family(Some(IpFamily::Ipv4))
    .with_observed_http(Some(HttpProtocol::H2))
    .with_expected_bytes(Some(500_000))
    .with_serving_pop(Some("SIN"));

    let masque_id = MeasurementIdentity::new(
        ids::HTTP_UPLOAD_GOODPUT_V1,
        masque_scope,
        UrlScheme::Https,
        IpFamily::Ipv4,
        "r2-upload-fixture-1mib",
    )
    .with_observed_family(Some(IpFamily::Ipv4))
    .with_observed_http(Some(HttpProtocol::H2))
    .with_expected_bytes(Some(500_000))
    .with_serving_pop(Some("HKG"));

    // 1. Valid nonce-bound upload window on WireGuard
    let nonce_ok = TransferNonce::new("up-001");
    let rcpt_ok = UploadReceipt::bound(nonce_ok.clone(), 500_000, DigestVerdict::Match);
    let up_valid = VerifiedTransfer::verify_upload(
        "u1",
        TransferPhase::Measured,
        TransferTiming::new(0, 1_000),
        &nonce_ok,
        200,
        500_000,
        Some(&rcpt_ok),
    );
    assert_eq!(up_valid.proof(), ByteProofGrade::ReceiverIntegrityVerified);

    let nonce_wg2 = TransferNonce::new("up-002");
    let rcpt_wg2 = UploadReceipt::bound(nonce_wg2.clone(), 500_000, DigestVerdict::Match);
    let up_valid2 = VerifiedTransfer::verify_upload(
        "u2",
        TransferPhase::Measured,
        TransferTiming::new(1_000, 2_000),
        &nonce_wg2,
        200,
        500_000,
        Some(&rcpt_wg2),
    );
    let nonce_wg3 = TransferNonce::new("up-003");
    let rcpt_wg3 = UploadReceipt::bound(nonce_wg3.clone(), 500_000, DigestVerdict::Match);
    let up_valid3 = VerifiedTransfer::verify_upload(
        "u3",
        TransferPhase::Measured,
        TransferTiming::new(2_000, 3_000),
        &nonce_wg3,
        200,
        500_000,
        Some(&rcpt_wg3),
    );
    let wg_win = evaluate_directional_window(
        TransferDirection::Up,
        0,
        3_000,
        &wg_id,
        &wg_id,
        &[up_valid.clone(), up_valid2, up_valid3],
    );
    assert_eq!(wg_win.verified_mbps(), &Field::observed(4.0));

    let nonce_masque = TransferNonce::new("up-masque-001");
    let rcpt_masque = UploadReceipt::bound(nonce_masque.clone(), 500_000, DigestVerdict::Match);
    let masque_up = VerifiedTransfer::verify_upload(
        "u-masque-1",
        TransferPhase::Measured,
        TransferTiming::new(0, 667),
        &nonce_masque,
        200,
        500_000,
        Some(&rcpt_masque),
    );
    // 500_000 B over 666.666... ms; use 2 * 500_000 = 1_000_000 B over 1_333 ms or 3 * 500_000 B over 2_000 ms = 6.0 Mbps!
    let nonce_m2 = TransferNonce::new("up-masque-002");
    let rcpt_m2 = UploadReceipt::bound(nonce_m2.clone(), 500_000, DigestVerdict::Match);
    let masque_up2 = VerifiedTransfer::verify_upload(
        "u-masque-2",
        TransferPhase::Measured,
        TransferTiming::new(667, 1_334),
        &nonce_m2,
        200,
        500_000,
        Some(&rcpt_m2),
    );
    let nonce_m3 = TransferNonce::new("up-masque-003");
    let rcpt_m3 = UploadReceipt::bound(nonce_m3.clone(), 500_000, DigestVerdict::Match);
    let masque_up3 = VerifiedTransfer::verify_upload(
        "u-masque-3",
        TransferPhase::Measured,
        TransferTiming::new(1_334, 2_000),
        &nonce_m3,
        200,
        500_000,
        Some(&rcpt_m3),
    );
    let masque_win = evaluate_directional_window(
        TransferDirection::Up,
        0,
        2_000,
        &masque_id,
        &masque_id,
        &[masque_up, masque_up2, masque_up3],
    );
    assert_eq!(masque_win.verified_mbps(), &Field::observed(6.0));

    // 2. Sneaking a verified DOWNLOAD transfer into an UPLOAD window is caught by DirectionMismatch
    let sneaky_down = VerifiedTransfer::verify_download(
        "d1",
        TransferPhase::Measured,
        TransferTiming::new(0, 1_000),
        200,
        true,
        500_000,
        500_000,
        DigestVerdict::Match,
    );
    let mixed_win = evaluate_directional_window(
        TransferDirection::Up,
        0,
        1_000,
        &wg_id,
        &wg_id,
        &[up_valid.clone(), sneaky_down],
    );
    assert!(mixed_win.verified_mbps().is_insufficient_evidence());
    assert_eq!(
        mixed_win.excluded_transfers().get("d1"),
        Some(&ReasonCode::DirectionMismatch)
    );

    // 3. Cross-window WireGuard vs MASQUE comparison fails under default `same_identity()`
    //    but succeeds cleanly when `VaryAxis::ExecutionScope` + `RecordShiftAllowed` is declared!
    let strict_cmp =
        evaluate_paired_throughput(&ComparisonSpec::same_identity(), &wg_win, &masque_win);
    assert!(!strict_cmp.paired);
    assert!(
        strict_cmp
            .incomparability_reasons
            .contains(&IncomparabilityReason::ScopeMismatch)
    );

    let ab_spec = ComparisonSpec::vary(VaryAxis::ExecutionScope)
        .with_pop_policy(PopComparisonPolicy::RecordShiftAllowed)
        .with_verified_size_required(true);
    let ab_cmp = evaluate_paired_throughput(&ab_spec, &wg_win, &masque_win);
    assert!(ab_cmp.paired);
    assert_eq!(
        ab_cmp.pop_shifted,
        Some(("SIN".to_owned(), "HKG".to_owned()))
    );
    assert_eq!(ab_cmp.candidate_over_reference, Field::observed(1.5));

    // 4. Happy Eyeballs IPv6->IPv4 silent fallback is rejected both intra-window and cross-window
    let fallback_v6 = MeasurementIdentity::new(
        ids::HTTP_UPLOAD_GOODPUT_V1,
        wg_scope.clone(),
        UrlScheme::Https,
        IpFamily::Ipv6,
        "r2-upload-fixture-1mib",
    )
    .with_observed_family(Some(IpFamily::Ipv4))
    .with_observed_http(Some(HttpProtocol::H2))
    .with_expected_bytes(Some(500_000));

    let v4_clean = MeasurementIdentity::new(
        ids::HTTP_UPLOAD_GOODPUT_V1,
        wg_scope,
        UrlScheme::Https,
        IpFamily::Ipv4,
        "r2-upload-fixture-1mib",
    )
    .with_observed_family(Some(IpFamily::Ipv4))
    .with_observed_http(Some(HttpProtocol::H2))
    .with_expected_bytes(Some(500_000));

    let v4_win = evaluate_directional_window(
        TransferDirection::Up,
        0,
        1_000,
        &v4_clean,
        &v4_clean,
        std::slice::from_ref(&up_valid),
    );
    let fallback_win = evaluate_directional_window(
        TransferDirection::Up,
        0,
        1_000,
        &fallback_v6,
        &fallback_v6,
        &[],
    );
    assert_eq!(
        fallback_win.window_instability(),
        &[WindowInstabilityReason::ObservedFamilyFellBack]
    );
    let (compat_reasons, _) =
        ComparisonSpec::vary(VaryAxis::IpFamily).check_compatibility(&v4_clean, &fallback_v6);
    assert_eq!(
        compat_reasons,
        vec![IncomparabilityReason::ObservedFamilyFallback]
    );
    let dualstack_cmp = evaluate_paired_throughput(
        &ComparisonSpec::vary(VaryAxis::IpFamily),
        &v4_win,
        &fallback_win,
    );
    assert!(!dualstack_cmp.paired);
}

#[test]
fn tier_a_orthogonal_facts_preserve_cooccurring_and_conflicting_protocol_signals() {
    let scope = ExecutionScope::HostDirect;

    // 1. YouTube watch page returning 429 WITH Location: /sorry/ preserves BOTH rate_limited AND bot_challenge
    let watch_429_sorry = HttpObservationRef::completed(&scope, 429, &[], BodyCoverage::Skipped)
        .with_headers(
            HttpHeadersRef::new().with_location(Some("https://www.google.com/sorry/index")),
        );
    let wf = extract_youtube_watch_page_facts(watch_429_sorry);
    assert_eq!(wf.rate_limited, Field::observed(true));
    assert_eq!(wf.bot_challenge, Field::observed(true));
    assert_eq!(wf.conflicts.len(), 1);
    assert_eq!(
        wf.conflicts[0].kind,
        SignalConflictKind::RateLimitWithChallengeSignal
    );

    // 2. YouTube player returning HTTP 403 WITH `"playabilityStatus":{"status":"OK"}` flags ConflictingEvidence
    let conflicting_player = HttpObservationRef::completed(
        &scope,
        403,
        br#"{"playabilityStatus":{"status":"OK"}}"#,
        BodyCoverage::Complete,
    )
    .with_headers(HttpHeadersRef::new().with_content_type(Some("application/json")));
    let pf = extract_youtube_player_facts(conflicting_player);
    assert!(pf.precheck.is_conflicting_evidence());
    assert_eq!(pf.http_refusal, Field::observed(true));
    assert_eq!(pf.conflicts.len(), 1);
    assert_eq!(
        pf.conflicts[0].kind,
        SignalConflictKind::HttpRefusalWithPlayablePayload
    );

    // 3. OpenAI API precheck containing BOTH region refusal AND missing-bearer auth text records conflict
    let dual_api = HttpObservationRef::completed(
        &scope,
        403,
        br#"{"error":{"code":"unsupported_country_region_territory","message":"Missing bearer authentication in unsupported_country_region_territory"}}"#,
        BodyCoverage::Complete,
    )
    .with_headers(HttpHeadersRef::new().with_content_type(Some("application/json")));
    let af = extract_api_auth_precheck_facts(ApiEndpointFamily::OpenAiPlatform, dual_api);
    assert_eq!(af.policy_or_region_refusal, Field::observed(true));
    assert_eq!(af.auth_gate_reached, Field::observed(true));
    assert!(af.signal.is_conflicting_evidence());
    assert_eq!(af.conflicts.len(), 1);
    assert_eq!(
        af.conflicts[0].kind,
        SignalConflictKind::CompetingApiSignals
    );
}

#[test]
fn llm_api_prechecks_separate_turnstile_waf_geo_billing_and_auth_gates() {
    let scope = ExecutionScope::HostDirect;
    let cf_wall = HttpObservationRef::completed(
        &scope,
        403,
        b"<html><head><title>Just a moment...</title></head><body>_cf_chl_opt</body></html>",
        BodyCoverage::Complete,
    )
    .with_headers(
        HttpHeadersRef::new()
            .with_content_type(Some("text/html; charset=UTF-8"))
            .with_server(Some("cloudflare")),
    );

    for family in [
        ApiEndpointFamily::OpenAiPlatform,
        ApiEndpointFamily::ChatGptCodexBackend,
        ApiEndpointFamily::AnthropicMessages,
    ] {
        let facts = extract_api_auth_precheck_facts(family, &cf_wall);
        assert_eq!(facts.edge_challenge_or_waf, Field::observed(true));
        assert_eq!(facts.auth_gate_reached, Field::observed(false));
        assert_eq!(
            facts.signal,
            Field::observed(ApiPrecheckSignal::EdgeChallengeOrWafWall)
        );
        assert!(facts.account_eligibility.is_unsupported());
    }

    let gemini_billing = HttpObservationRef::completed(
        &scope,
        400,
        br#"{"error":{"status":"FAILED_PRECONDITION","message":"User location is not supported for the API use without a billing account linked."}}"#,
        BodyCoverage::Complete,
    )
    .with_headers(HttpHeadersRef::new().with_content_type(Some("application/json")));
    let gem_facts =
        extract_api_auth_precheck_facts(ApiEndpointFamily::GoogleGemini, gemini_billing);
    assert_eq!(
        gem_facts.billing_precondition_required,
        Field::observed(true)
    );
    assert_eq!(gem_facts.policy_or_region_refusal, Field::observed(false));
    assert_eq!(
        gem_facts.signal,
        Field::observed(ApiPrecheckSignal::PaidBillingPreconditionRequired)
    );

    let anthropic_ok_gate = HttpObservationRef::completed(
        &scope,
        401,
        br#"{"type":"error","error":{"type":"authentication_error","message":"x-api-key header is required"}}"#,
        BodyCoverage::Complete,
    )
    .with_headers(HttpHeadersRef::new().with_content_type(Some("application/json")));
    let ant_facts =
        extract_api_auth_precheck_facts(ApiEndpointFamily::AnthropicMessages, anthropic_ok_gate);
    assert_eq!(ant_facts.auth_gate_reached, Field::observed(true));
    assert_eq!(
        ant_facts.signal,
        Field::observed(ApiPrecheckSignal::AuthenticationGateReached)
    );
    assert!(ant_facts.account_eligibility.is_unsupported());
}

#[test]
fn rfc9000_quic_grease_1200_and_version_negotiation_verify_cid_echo_and_pmtu() {
    let scope = ExecutionScope::HostDirect;
    let dcid = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
    let scid = [0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x01];
    let pkt = build_rfc9000_quic_grease_initial_1200(dcid, scid);
    assert_eq!(pkt.len(), QUIC_RFC9000_MIN_INITIAL_DATAGRAM_BYTES);
    assert_eq!(pkt[0], 0xc0);
    assert_eq!(&pkt[1..5], &0x0a0a_0a0a_u32.to_be_bytes());

    let mut vn_reply = Vec::new();
    vn_reply.push(0x80 | 0x2a);
    vn_reply.extend_from_slice(&0x0000_0000_u32.to_be_bytes());
    vn_reply.push(8);
    vn_reply.extend_from_slice(&scid);
    vn_reply.push(8);
    vn_reply.extend_from_slice(&dcid);
    vn_reply.extend_from_slice(&0x0000_0001_u32.to_be_bytes());
    vn_reply.extend_from_slice(&0x6b33_43cf_u32.to_be_bytes());

    let obs = QuicUdpObservationRef::completed_datagram(
        &scope,
        IpFamily::Ipv4,
        pkt.len(),
        Some(true),
        &dcid,
        &scid,
        &vn_reply,
    )
    .with_rtt_us(Some(3_400));
    let facts = extract_quic_version_negotiation_facts(&obs);
    assert_eq!(facts.quic_v1_supported, Field::observed(true));
    assert_eq!(facts.quic_v2_supported, Field::observed(true));
    assert_eq!(facts.pmtu_1200_df_verified, Field::observed(true));
    assert!(facts.http3_application_delivery.is_unsupported());

    // Round-trip owned QuicUdpObservation parity
    let owned = obs.to_owned_observation();
    assert_eq!(extract_quic_version_negotiation_facts(&owned), facts);

    // EMSGSIZE (< 1200B local tunnel MTU)
    let mtu_obs = QuicUdpObservationRef::transport_failed(
        &scope,
        IpFamily::Ipv6,
        1200,
        Some(true),
        TransportOutcome::MtuExceeded {
            detail: "EMSGSIZE".to_owned(),
        },
    );
    let mtu_facts = extract_quic_version_negotiation_facts(mtu_obs);
    assert_eq!(mtu_facts.local_mtu_insufficient, Field::observed(true));
    assert_eq!(mtu_facts.pmtu_1200_df_verified, Field::observed(false));

    // Firewall / ICMP UDP 443 refusal
    let refused_obs = QuicUdpObservationRef::transport_failed(
        &scope,
        IpFamily::Ipv4,
        1200,
        Some(true),
        TransportOutcome::Refused {
            layer: FailureLayer::Tunnel,
            detail: "ECONNREFUSED".to_owned(),
        },
    );
    let ref_facts = extract_quic_version_negotiation_facts(refused_obs);
    assert_eq!(ref_facts.udp_blocked_or_refused, Field::observed(true));
}

#[test]
fn cn_return_route_classifier_identifies_backbone_tiers_and_preserves_insufficient_when_filtered() {
    let gia_hops = vec![
        RouteHopSample {
            ttl: 4,
            hop_ip: Some("59.43.182.1".to_owned()),
            rtt_us: Some(42_000),
            asn: None,
        },
        RouteHopSample {
            ttl: 5,
            hop_ip: Some("59.43.246.10".to_owned()),
            rtt_us: Some(138_000),
            asn: None,
        },
    ];
    let gia = classify_cn_return_route_hops(CnCarrier::ChinaTelecom, &gia_hops);
    assert_eq!(gia.as_observed().unwrap().tier, CnRouteTier::Cn2Gia);

    let gt_hops = vec![
        RouteHopSample {
            ttl: 4,
            hop_ip: Some("202.97.50.1".to_owned()),
            rtt_us: Some(40_000),
            asn: None,
        },
        RouteHopSample {
            ttl: 6,
            hop_ip: Some("59.43.130.9".to_owned()),
            rtt_us: Some(155_000),
            asn: None,
        },
    ];
    let gt = classify_cn_return_route_hops(CnCarrier::ChinaTelecom, &gt_hops);
    assert_eq!(gt.as_observed().unwrap().tier, CnRouteTier::Cn2Gt);

    let cu_hops = vec![RouteHopSample {
        ttl: 7,
        hop_ip: Some("218.105.2.1".to_owned()),
        rtt_us: Some(148_000),
        asn: Some(9929),
    }];
    let cu = classify_cn_return_route_hops(CnCarrier::ChinaUnicom, &cu_hops);
    assert_eq!(cu.as_observed().unwrap().tier, CnRouteTier::Cu9929);

    let cm_hops = vec![RouteHopSample {
        ttl: 8,
        hop_ip: None,
        rtt_us: Some(152_000),
        asn: Some(58807),
    }];
    let cm = classify_cn_return_route_hops(CnCarrier::ChinaMobile, &cm_hops);
    assert_eq!(cm.as_observed().unwrap().tier, CnRouteTier::CmCmin2);

    let filtered_hops = vec![RouteHopSample {
        ttl: 1,
        hop_ip: None,
        rtt_us: None,
        asn: None,
    }];
    let unknown = classify_cn_return_route_hops(CnCarrier::ChinaTelecom, &filtered_hops);
    assert!(unknown.is_insufficient_evidence());
}

#[test]
fn regression_codex_prior_rounds_preserved_under_v0_1_0_alpha_2() {
    let scope = ExecutionScope::HostDirect;

    // 1. Duplicate transfer IDs in a window must never double-credit bytes or publish inflated Mbps
    let dup_sample = VerifiedTransfer::verify_download(
        "dup-1",
        TransferPhase::Measured,
        TransferTiming::new(0, 2_000),
        200,
        true,
        500_000,
        500_000,
        DigestVerdict::Match,
    );
    let ident = MeasurementIdentity::new(
        ids::HTTP_DOWNLOAD_GOODPUT_V1,
        scope.clone(),
        UrlScheme::Https,
        IpFamily::Ipv4,
        "fixture",
    );
    let dup_win = evaluate_directional_window(
        TransferDirection::Down,
        0,
        2_000,
        &ident,
        &ident,
        &[dup_sample.clone(), dup_sample],
    );
    assert_eq!(dup_win.credit_bytes(), 0);
    assert_eq!(dup_win.all_observed_bytes(), 500_000);
    assert!(dup_win.verified_mbps().is_insufficient_evidence());
    assert_eq!(
        dup_win.excluded_transfers().get("dup-1"),
        Some(&ReasonCode::DuplicateTransferId)
    );

    // 2. >= 20 eligible loaded probes + >= 1 outside-load completion must suppress compare_loaded_p95
    let mut slots: Vec<LoadedProbeSlot> = (0..20)
        .map(|i| LoadedProbeSlot {
            scheduled_ms: 100 + i * 50,
            outcome: LoadedSlotOutcome::Completed {
                start_ms: 100 + i * 50,
                end_ms: 115 + i * 50,
            },
        })
        .collect();
    assert!(evaluate_loaded_latency_coverage(&[(50, 1_500)], &slots).compare_loaded_p95);
    slots.push(LoadedProbeSlot {
        scheduled_ms: 1_600,
        outcome: LoadedSlotOutcome::Completed {
            start_ms: 1_600,
            end_ms: 1_620,
        },
    });
    assert!(!evaluate_loaded_latency_coverage(&[(50, 1_500)], &slots).compare_loaded_p95);

    // 3. Verified rights + live_execution without TargetQualification must fail closed
    let approved_policy = TargetExecutionPolicy {
        published: true,
        live_execution_enabled: true,
        user_opt_in: true,
        commercial_automation_rights: AutomationRights::Verified,
        retired: false,
    };
    let missing_qual_gate = evaluate_target_dispatch_policy(&approved_policy, None, 8);
    assert!(!missing_qual_gate.allow_dispatch);
    assert_eq!(
        missing_qual_gate.execution.reason_code(),
        Some(&ReasonCode::QualificationMissing)
    );

    let valid_qual = TargetQualification {
        scheme: UrlScheme::Https,
        family: IpFamily::Ipv4,
        verified_exact_bytes: Some(1_048_576),
        expected_sha256_hex: None,
        supports_inclusive_range: true,
        review_expired: false,
    };
    assert!(evaluate_target_dispatch_policy(&approved_policy, Some(&valid_qual), 8).allow_dispatch);

    // 4. GenericJsonApi plain-text 403 or skipped-body 403 must never claim AuthenticationGateReached
    let plain_403 = HttpObservationRef::completed(
        &scope,
        403,
        b"Access denied by edge firewall",
        BodyCoverage::Complete,
    )
    .with_headers(HttpHeadersRef::new().with_content_type(Some("text/plain")));
    let plain_facts = extract_api_auth_precheck_facts(ApiEndpointFamily::GenericJsonApi, plain_403);
    assert_eq!(plain_facts.auth_gate_reached, Field::observed(false));
    assert_eq!(
        plain_facts.signal,
        Field::observed(ApiPrecheckSignal::UnexpectedRepresentation)
    );

    let skipped_403 = HttpObservationRef::completed_status_only(&scope, 403);
    let skipped_facts =
        extract_api_auth_precheck_facts(ApiEndpointFamily::GenericJsonApi, skipped_403);
    assert!(skipped_facts.auth_gate_reached.is_unknown());

    // 5. Watch page playabilityStatus with extra fields + playable title containing "not a bot"
    let titled_watch = HttpObservationRef::completed(
        &scope,
        200,
        br#"<html><title>Why I am not a bot - Tech Talk</title>Before you continue to YouTube <script>var yt = {"playabilityStatus": {"playableInEmbed": true, "status":"OK"}};</script></html>"#,
        BodyCoverage::PrefixOnly,
    )
    .with_headers(HttpHeadersRef::new().with_content_type(Some("text/html")));
    let w_facts = extract_youtube_watch_page_facts(titled_watch);
    assert_eq!(w_facts.precheck, Field::observed(YoutubeWatchPrecheck::Ok));
    assert!(w_facts.bot_challenge.is_unknown());
    assert!(w_facts.consent_wall.is_unknown());

    // 6. `"playabilityStatus": null` followed by unrelated `{"status": "OK"}` stays InsufficientEvidence
    let null_ps = HttpObservationRef::completed(
        &scope,
        200,
        br#"{"playabilityStatus":null,"unrelated":{"status":"OK"},"tail":"#,
        BodyCoverage::PrefixOnly,
    )
    .with_headers(HttpHeadersRef::new().with_content_type(Some("application/json")));
    assert!(
        extract_youtube_player_facts(null_ps)
            .precheck
            .is_insufficient_evidence()
    );

    // 7. Truncated Reddit JSON with embedded HTML selftext stays IncompleteInput
    let truncated_reddit = HttpObservationRef::completed(
        &scope,
        200,
        br#"{"kind":"Listing","data":{"children":[{"kind":"t3","data":{"selftext":"<html><body>example"#,
        BodyCoverage::PrefixOnly,
    )
    .with_headers(HttpHeadersRef::new().with_content_type(Some("application/json; charset=UTF-8")));
    let rf = extract_reddit_json_facts(truncated_reddit);
    assert!(rf.recognized_listing.is_insufficient_evidence());
    assert_eq!(rf.reason.as_deref(), Some("incomplete_input"));

    // 8. YouTube IFrame errors 100 / 153 / 2 / 5 keep vps_capability InsufficientEvidence
    for (code, expected_reason) in [
        (100_u16, ReasonCode::FixtureVideoUnavailable),
        (153_u16, ReasonCode::ClientIdentificationMissing),
        (2_u16, ReasonCode::InvalidPlayerParameter),
        (5_u16, ReasonCode::Html5PlayerError),
    ] {
        let ef = evaluate_youtube_embed_start(&YoutubeEmbedAttemptEvidence {
            eligible_public_fixture: true,
            visible_viewport: true,
            user_click: true,
            autoplay_blocked: false,
            path: BrowserPathAttribution::PlayerAndMediaBound,
            player_error_code: Some(code),
            playing_state_observed: false,
            content_progress: false,
            seek_occurred: false,
            ad_playing: false,
        });
        assert!(ef.vps_capability.is_insufficient_evidence());
        assert_eq!(ef.reason, Some(expected_reason));
    }

    // 9. Filtered hop + AS4809 59.43.x.x returns InsufficientEvidence rather than pure CN2 GIA
    let partial_ct_hops = vec![
        RouteHopSample {
            ttl: 4,
            hop_ip: None,
            rtt_us: None,
            asn: None,
        },
        RouteHopSample {
            ttl: 6,
            hop_ip: Some("59.43.130.9".to_owned()),
            rtt_us: Some(155_000),
            asn: None,
        },
    ];
    let res = classify_cn_return_route_hops(CnCarrier::ChinaTelecom, &partial_ct_hops);
    assert!(res.is_insufficient_evidence());
    assert_eq!(
        res.reason_code(),
        Some(&ReasonCode::As4809ObservedWithFilteredHopsGiaVsGtAmbiguous)
    );
}

#[test]
fn regression_alpha2_round1_sealed_transfer_truncated_api_negatives_and_player_messages_bot() {
    let scope = ExecutionScope::HostDirect;

    // 1. VerifiedTransfer intentionally omits Deserialize so callers cannot forge proofs from JSON
    fn assert_serialize_only<T: serde::Serialize>() {}
    assert_serialize_only::<VerifiedTransfer>();

    // 2. Truncated PrefixOnly API 403 body (`{"error":`) must NOT emit Observed(false) for uninspected signals
    let truncated_openai_403 =
        HttpObservationRef::completed(&scope, 403, br#"{"error":"#, BodyCoverage::PrefixOnly)
            .with_headers(HttpHeadersRef::new().with_content_type(Some("application/json")));
    let trunc_facts =
        extract_api_auth_precheck_facts(ApiEndpointFamily::OpenAiPlatform, truncated_openai_403);
    assert!(
        trunc_facts
            .policy_or_region_refusal
            .is_insufficient_evidence()
    );
    assert!(trunc_facts.auth_gate_reached.is_insufficient_evidence());

    // 3. YouTube player LOGIN_REQUIRED with bot text in `playabilityStatus.messages` (no `reason` key)
    let messages_bot = HttpObservationRef::completed(
        &scope,
        200,
        br#"{"playabilityStatus":{"status":"LOGIN_REQUIRED","messages":["Sign in to confirm you're not a bot"]}}"#,
        BodyCoverage::Complete,
    )
    .with_headers(HttpHeadersRef::new().with_content_type(Some("application/json")));
    let p_facts = extract_youtube_player_facts(messages_bot);
    assert_eq!(p_facts.login_required, Field::observed(true));
    assert_eq!(p_facts.bot_challenge, Field::observed(true));
    assert_eq!(p_facts.diagnostic_reason.as_deref(), Some("bot_challenge"));
}

#[test]
fn regression_alpha3_proof_chain_prevents_cross_direction_pairing_and_checks_missing_evidence() {
    let scope = ExecutionScope::HostDirect;

    // 1. Declaring download_goodput on an Upload window fails closed at window evaluation
    let mismatched_up_id = MeasurementIdentity::new(
        ids::HTTP_DOWNLOAD_GOODPUT_V1,
        scope.clone(),
        UrlScheme::Https,
        IpFamily::Ipv4,
        "fixture-500k",
    )
    .with_observed_family(Some(IpFamily::Ipv4))
    .with_expected_bytes(Some(500_000));

    let nonce = TransferNonce::new("up-bad-method");
    let receipt = UploadReceipt::bound(nonce.clone(), 500_000, DigestVerdict::Match);
    let bad_method_win = evaluate_directional_window(
        TransferDirection::Up,
        0,
        1_000,
        &mismatched_up_id,
        &mismatched_up_id,
        &[VerifiedTransfer::verify_upload(
            "u1",
            TransferPhase::Measured,
            TransferTiming::new(0, 1_000),
            &nonce,
            200,
            500_000,
            Some(&receipt),
        )],
    );
    assert!(bad_method_win.identity().is_none());
    assert_eq!(
        bad_method_win.window_instability(),
        &[WindowInstabilityReason::MethodDirectionMismatch]
    );
    assert_eq!(
        bad_method_win.verified_mbps().reason_code(),
        Some(&ReasonCode::MethodDirectionMismatch)
    );

    // 2. Properly typed Upload (4 Mbps) vs Download (4 Mbps) windows CANNOT pair
    let up_id = MeasurementIdentity::new(
        ids::HTTP_UPLOAD_GOODPUT_V1,
        scope.clone(),
        UrlScheme::Https,
        IpFamily::Ipv4,
        "fixture-500k",
    )
    .with_observed_family(Some(IpFamily::Ipv4))
    .with_observed_http(Some(HttpProtocol::H2))
    .with_expected_bytes(Some(500_000));
    let down_id = MeasurementIdentity::new(
        ids::HTTP_DOWNLOAD_GOODPUT_V1,
        scope.clone(),
        UrlScheme::Https,
        IpFamily::Ipv4,
        "fixture-500k",
    )
    .with_observed_family(Some(IpFamily::Ipv4))
    .with_observed_http(Some(HttpProtocol::H2))
    .with_expected_bytes(Some(500_000));

    let up_win = evaluate_directional_window(
        TransferDirection::Up,
        0,
        1_000,
        &up_id,
        &up_id,
        &[VerifiedTransfer::verify_upload(
            "u-ok",
            TransferPhase::Measured,
            TransferTiming::new(0, 1_000),
            &nonce,
            200,
            500_000,
            Some(&receipt),
        )],
    );
    let down_win = evaluate_directional_window(
        TransferDirection::Down,
        0,
        1_000,
        &down_id,
        &down_id,
        &[VerifiedTransfer::verify_download(
            "d-ok",
            TransferPhase::Measured,
            TransferTiming::new(0, 1_000),
            200,
            true,
            500_000,
            500_000,
            DigestVerdict::Match,
        )],
    );
    assert_eq!(up_win.verified_mbps(), &Field::observed(4.0));
    assert_eq!(down_win.verified_mbps(), &Field::observed(4.0));

    let cross_cmp =
        evaluate_paired_throughput(&ComparisonSpec::same_identity(), &up_win, &down_win);
    assert!(!cross_cmp.paired);
    assert_eq!(
        cross_cmp.incomparability_reasons,
        vec![
            IncomparabilityReason::DirectionMismatch,
            IncomparabilityReason::MethodMismatch,
        ]
    );

    // 3. Missing comparison evidence (AreaUnknown, ObservedFamilyUnknown, HttpProtocolUnknown,
    //    SizeUnverified, ServingSiteUnknown) is surfaced explicitly instead of silently passing
    let incomplete_a = MeasurementIdentity::new(
        ids::HTTP_DOWNLOAD_GOODPUT_V1,
        scope.clone(),
        UrlScheme::Https,
        IpFamily::Ipv4,
        "target-a",
    );
    let incomplete_b = MeasurementIdentity::new(
        ids::HTTP_DOWNLOAD_GOODPUT_V1,
        scope,
        UrlScheme::Https,
        IpFamily::Ipv4,
        "target-b",
    );
    let strict_ab = ComparisonSpec::vary(VaryAxis::TargetInSameArea)
        .allow_varying(VaryAxis::HttpProtocol)
        .with_pop_policy(PopComparisonPolicy::RequireObservedIdentical);
    let (missing_reasons, _) = strict_ab.check_compatibility(&incomplete_a, &incomplete_b);
    assert_eq!(
        missing_reasons,
        vec![
            IncomparabilityReason::AreaUnknown,
            IncomparabilityReason::ObservedFamilyUnknown,
            IncomparabilityReason::HttpProtocolUnknown,
            IncomparabilityReason::SizeUnverified,
            IncomparabilityReason::ServingSiteUnknown,
        ]
    );
}

#[test]
fn regression_alpha3_upload_receipt_replay_rejected_and_duplicates_are_permutation_invariant() {
    let scope = ExecutionScope::HostDirect;
    let up_id = MeasurementIdentity::new(
        ids::HTTP_UPLOAD_GOODPUT_V1,
        scope.clone(),
        UrlScheme::Https,
        IpFamily::Ipv4,
        "upload-fixture-500k",
    )
    .with_observed_family(Some(IpFamily::Ipv4))
    .with_expected_bytes(Some(500_000));

    // 1. Replaying the same 500,000 B UploadReceipt across distinct transfer IDs ("u1", "u2")
    //    must NEVER sum to 1,000,000 B of credited payload!
    let shared_nonce = TransferNonce::new("replayed-nonce-001");
    let shared_receipt = UploadReceipt::bound(shared_nonce.clone(), 500_000, DigestVerdict::Match);
    let u1 = VerifiedTransfer::verify_upload(
        "u1",
        TransferPhase::Measured,
        TransferTiming::new(0, 1_000),
        &shared_nonce,
        200,
        500_000,
        Some(&shared_receipt),
    );
    let u2 = VerifiedTransfer::verify_upload(
        "u2",
        TransferPhase::Measured,
        TransferTiming::new(0, 1_000),
        &shared_nonce,
        200,
        500_000,
        Some(&shared_receipt),
    );

    let replay_win =
        evaluate_directional_window(TransferDirection::Up, 0, 1_000, &up_id, &up_id, &[u1, u2]);
    assert_eq!(replay_win.credit_bytes(), 0);
    assert_eq!(replay_win.all_observed_bytes(), 1_000_000);
    assert!(replay_win.verified_mbps().is_insufficient_evidence());
    assert_eq!(
        replay_win.excluded_transfers().get("u1"),
        Some(&ReasonCode::DuplicateUploadReceipt)
    );
    assert_eq!(
        replay_win.excluded_transfers().get("u2"),
        Some(&ReasonCode::DuplicateUploadReceipt)
    );

    // 2. Contradictory duplicate records yield identical reports under all input permutations
    let down_id = MeasurementIdentity::new(
        ids::HTTP_DOWNLOAD_GOODPUT_V1,
        scope,
        UrlScheme::Https,
        IpFamily::Ipv4,
        "download-fixture-500k",
    )
    .with_observed_family(Some(IpFamily::Ipv4))
    .with_expected_bytes(Some(500_000));

    let rec_ok = VerifiedTransfer::verify_download(
        "dup-x",
        TransferPhase::Measured,
        TransferTiming::new(0, 1_000),
        200,
        true,
        500_000,
        500_000,
        DigestVerdict::Match,
    );
    let rec_fail = VerifiedTransfer::verify_download(
        "dup-x",
        TransferPhase::Measured,
        TransferTiming::new(0, 1_000),
        500,
        false,
        500_000,
        120_000,
        DigestVerdict::Unavailable,
    );
    let rec_other = VerifiedTransfer::verify_download(
        "clean-y",
        TransferPhase::Measured,
        TransferTiming::new(0, 1_000),
        200,
        true,
        500_000,
        500_000,
        DigestVerdict::Match,
    );

    let win_ab = evaluate_directional_window(
        TransferDirection::Down,
        0,
        1_000,
        &down_id,
        &down_id,
        &[rec_ok.clone(), rec_fail.clone(), rec_other.clone()],
    );
    let win_ba = evaluate_directional_window(
        TransferDirection::Down,
        0,
        1_000,
        &down_id,
        &down_id,
        &[rec_other, rec_fail, rec_ok],
    );
    assert_eq!(win_ab, win_ba);
    assert_eq!(win_ab.all_observed_bytes(), 1_000_000);
    assert_eq!(win_ab.credit_bytes(), 500_000);
    assert!(win_ab.verified_mbps().is_insufficient_evidence());
    assert_eq!(
        win_ab.excluded_transfers().get("dup-x"),
        Some(&ReasonCode::ConflictingDuplicateTransferId)
    );
}

#[test]
fn regression_alpha3_duplex_lifetime_containment_and_loaded_latency_slot_uniqueness() {
    // 1. Disjoint upload [0, 100] and download [200, 300] requests claiming [10, 90] progress
    let disjoint = evaluate_bidirectional_overlap((0, 100), (200, 300), &[(10, 90)], &[(10, 90)]);
    assert!(!disjoint.concurrent_requests);
    assert_eq!(disjoint.invalid_progress_intervals, 1);
    assert_eq!(disjoint.observed_payload_overlap_ms, 0);
    assert!(!disjoint.duplex_proven);

    // Overlapping requests [0, 200] & [100, 300] where download progress [10, 90] precedes down start
    let out_of_bounds =
        evaluate_bidirectional_overlap((0, 200), (100, 300), &[(10, 180)], &[(10, 90)]);
    assert!(out_of_bounds.concurrent_requests);
    assert_eq!(out_of_bounds.invalid_progress_intervals, 1);
    assert_eq!(out_of_bounds.observed_payload_overlap_ms, 0);
    assert!(!out_of_bounds.duplex_proven);

    // Valid contained progress earns duplex_proven = true
    let valid_duplex =
        evaluate_bidirectional_overlap((0, 200), (100, 300), &[(20, 180)], &[(120, 260)]);
    assert!(valid_duplex.concurrent_requests);
    assert_eq!(valid_duplex.invalid_progress_intervals, 0);
    assert_eq!(valid_duplex.observed_payload_overlap_ms, 60);
    assert!(valid_duplex.duplex_proven);

    // 2. Repeating the same scheduled latency slot 20 times must NEVER earn compare_loaded_p95
    let repeated_slot = LoadedProbeSlot {
        scheduled_ms: 200,
        outcome: LoadedSlotOutcome::Completed {
            start_ms: 200,
            end_ms: 215,
        },
    };
    let repeated_20 = vec![repeated_slot; 20];
    let dup_cov = evaluate_loaded_latency_coverage(&[(100, 1_500)], &repeated_20);
    assert_eq!(dup_cov.scheduled, 20);
    assert_eq!(dup_cov.unique_scheduled_slots, 1);
    assert_eq!(dup_cov.duplicate_slots, 20);
    assert_eq!(dup_cov.eligible, 0);
    assert!(!dup_cov.compare_loaded_p95);

    // Out-of-order unique slots and pre-schedule starts (start_ms < scheduled_ms) are rejected
    let mut reversed_slots: Vec<LoadedProbeSlot> = (0..20)
        .rev()
        .map(|i| LoadedProbeSlot {
            scheduled_ms: 100 + i * 50,
            outcome: LoadedSlotOutcome::Completed {
                start_ms: 100 + i * 50,
                end_ms: 112 + i * 50,
            },
        })
        .collect();
    let ooo_cov = evaluate_loaded_latency_coverage(&[(50, 1_500)], &reversed_slots);
    assert!(ooo_cov.out_of_order_slots > 0);
    assert!(!ooo_cov.compare_loaded_p95);

    reversed_slots.reverse();
    reversed_slots[3] = LoadedProbeSlot {
        scheduled_ms: 250,
        outcome: LoadedSlotOutcome::Completed {
            start_ms: 240,
            end_ms: 255,
        },
    };
    let causal_cov = evaluate_loaded_latency_coverage(&[(50, 1_500)], &reversed_slots);
    assert_eq!(causal_cov.invalid_timing_slots, 1);
    assert!(!causal_cov.compare_loaded_p95);

    // 3. Single adjacent valid pair computes descriptive variation_ms without formal publication claim
    let one_pair = evaluate_scheduled_latency_series(&[Some(10.0), None, Some(40.0), Some(42.0)]);
    assert_eq!(one_pair.adjacent_pairs, 1);
    assert_eq!(one_pair.variation_ms, Field::observed(2.0));
    assert!(!one_pair.publish_tail_claim);
    assert!(!one_pair.publish_variation_claim);

    let full_clean: Vec<Option<f64>> = (0..20).map(|i| Some(15.0 + (i % 2) as f64 * 2.0)).collect();
    let full_rep = evaluate_scheduled_latency_series(&full_clean);
    assert_eq!(full_rep.adjacent_pairs, 19);
    assert_eq!(full_rep.variation_ms, Field::observed(2.0));
    assert!(full_rep.publish_tail_claim);
    assert!(full_rep.publish_variation_claim);
}

#[test]
fn regression_alpha3_youtube_player_rejects_html_and_nested_prefix_playability_markers() {
    let scope = ExecutionScope::HostDirect;

    // 1. Complete HTML document containing nested `playabilityStatus.status = OK` must NOT pass youtube.player.v1
    let html_with_nested_ok = HttpObservationRef::completed(
        &scope,
        200,
        br#"<!doctype html><html><body><script>var ytInitialPlayerResponse = {"playabilityStatus":{"status":"OK"}};</script></body></html>"#,
        BodyCoverage::Complete,
    )
    .with_headers(HttpHeadersRef::new().with_content_type(Some("text/html; charset=utf-8")));
    let pf_html = extract_youtube_player_facts(html_with_nested_ok);
    assert!(pf_html.precheck.is_unknown());
    assert_eq!(
        pf_html.precheck.reason_code(),
        Some(&ReasonCode::UnexpectedRepresentation)
    );

    // Even if Content-Type is omitted, an HTML body is rejected by representation sniff
    let unlabeled_html = HttpObservationRef::completed(
        &scope,
        200,
        br#"<html><script>{"playabilityStatus":{"status":"OK"}}</script></html>"#,
        BodyCoverage::PrefixOnly,
    );
    let pf_unlabeled = extract_youtube_player_facts(unlabeled_html);
    assert_eq!(
        pf_unlabeled.precheck.reason_code(),
        Some(&ReasonCode::UnexpectedRepresentation)
    );

    // 2. PrefixOnly JSON where `playabilityStatus` only appears nested inside a wrapper object
    //    must NOT match root-level InnerTube schema
    let nested_prefix_json = HttpObservationRef::completed(
        &scope,
        200,
        br#"{"wrapper":{"playabilityStatus":{"status":"OK"}},"streamingData":"#,
        BodyCoverage::PrefixOnly,
    )
    .with_headers(HttpHeadersRef::new().with_content_type(Some("application/json")));
    let pf_nested = extract_youtube_player_facts(nested_prefix_json);
    assert!(pf_nested.precheck.is_insufficient_evidence());
    assert_eq!(
        pf_nested.precheck.reason_code(),
        Some(&ReasonCode::IncompleteInput)
    );

    // 3. Interrupted mid-body read (even AFTER root playabilityStatus closed!) and BodyCoverage::Unknown
    //    stay InsufficientEvidence, never Observed(Ok/false)
    for cov in [BodyCoverage::PrefixOnly, BodyCoverage::Unknown] {
        let interrupted = HttpObservationRef::interrupted_response(
            &scope,
            200,
            br#"{"playabilityStatus":{"status":"OK"},"streamingData":"#,
            cov,
            ReasonCode::IncompleteInput,
        )
        .with_headers(HttpHeadersRef::new().with_content_type(Some("application/json")));
        let pf_int = extract_youtube_player_facts(interrupted);
        assert!(pf_int.precheck.is_insufficient_evidence());
        assert!(pf_int.login_required.is_insufficient_evidence());
        assert!(pf_int.bot_challenge.is_insufficient_evidence());
    }

    let unknown_cov = HttpObservationRef::completed(
        &scope,
        200,
        br#"{"playabilityStatus":{"status":"OK"}}"#,
        BodyCoverage::Unknown,
    )
    .with_headers(HttpHeadersRef::new().with_content_type(Some("application/json")));
    let pf_unk = extract_youtube_player_facts(unknown_cov);
    assert!(pf_unk.precheck.is_insufficient_evidence());
    assert_eq!(
        pf_unk.precheck.reason_code(),
        Some(&ReasonCode::IncompleteInput)
    );
}

#[test]
fn regression_alpha4_unrequested_206_rejected_and_explicit_range_validated_separately() {
    use baric_net_measure::quality::evaluate_range_download_transfer;

    // 1. Unrequested HTTP 206 on a full-object download MUST NOT earn IntegrityVerified or LengthMatched
    let unrequested_206 = baric_net_measure::quality::evaluate_download_transfer(
        206,
        true,
        1_024,
        1_024,
        DigestVerdict::Match,
        Some(100),
    );
    assert_eq!(unrequested_206.proof, ByteProofGrade::ClientObserved);
    assert_eq!(unrequested_206.credit_bytes, 0);
    assert_eq!(
        unrequested_206.verified_mbps.reason_code(),
        Some(&ReasonCode::UnexpectedPartialContent)
    );

    let win_id = MeasurementIdentity::new(
        ids::HTTP_DOWNLOAD_GOODPUT_V1,
        ExecutionScope::HostDirect,
        UrlScheme::Https,
        IpFamily::Ipv4,
        "fixture-partial",
    )
    .with_observed_family(Some(IpFamily::Ipv4))
    .with_observed_http(Some(HttpProtocol::Http1_1))
    .with_expected_bytes(Some(1_024));
    let partial_win = evaluate_directional_window(
        TransferDirection::Down,
        0,
        1_000,
        &win_id,
        &win_id,
        &[VerifiedTransfer::verify_download(
            "unreq-206",
            TransferPhase::Measured,
            TransferTiming::new(0, 1_000),
            206,
            true,
            1_024,
            1_024,
            DigestVerdict::Match,
        )],
    );
    assert_eq!(partial_win.credit_bytes(), 0);
    assert!(partial_win.verified_mbps().is_insufficient_evidence());
    assert_eq!(
        partial_win.excluded_transfers().get("unreq-206"),
        Some(&ReasonCode::UnexpectedPartialContent)
    );

    // 2. Explicitly requested inclusive Range download requires HTTP 206 + exact Content-Range + independent slice digest
    let valid_range = evaluate_range_download_transfer(
        (0, 1_023),
        206,
        Some((0, 1_023)),
        true,
        1_024,
        DigestVerdict::Match,
        Some(100),
    );
    assert_eq!(valid_range.proof, ByteProofGrade::IntegrityVerified);
    assert_eq!(valid_range.credit_bytes, 1_024);

    let wrong_offset = evaluate_range_download_transfer(
        (0, 1_023),
        206,
        Some((1_024, 2_047)),
        true,
        1_024,
        DigestVerdict::Match,
        Some(100),
    );
    assert_eq!(wrong_offset.proof, ByteProofGrade::ClientObserved);
    assert_eq!(wrong_offset.credit_bytes, 0);
    assert_eq!(
        wrong_offset.verified_mbps.reason_code(),
        Some(&ReasonCode::RangeVerificationFailed)
    );

    let range_win = evaluate_directional_window(
        TransferDirection::Down,
        0,
        1_000,
        &win_id,
        &win_id,
        &[VerifiedTransfer::verify_range_download(
            "range-ok",
            TransferPhase::Measured,
            TransferTiming::new(0, 1_000),
            (0, 1_023),
            206,
            Some((0, 1_023)),
            true,
            1_024,
            DigestVerdict::Match,
        )],
    );
    assert_eq!(range_win.credit_bytes(), 1_024);
    assert!(range_win.verified_mbps().is_observed());
}

#[test]
fn regression_alpha4_cross_window_receipt_replay_workload_mismatch_and_unknown_http_rejected() {
    use baric_net_measure::quality::ConnectionReusePolicy;

    let lane_a = ExecutionScope::NamedPath("lane-a".to_owned());
    let lane_b = ExecutionScope::NamedPath("lane-b".to_owned());

    // 1. Replaying the exact same UploadReceipt across two separate lane windows under VaryAxis::ExecutionScope
    //    must FAIL CLOSED in evaluate_paired_throughput with ReplayedReceiptAcrossWindows!
    let up_id_a = MeasurementIdentity::new(
        ids::HTTP_UPLOAD_GOODPUT_V1,
        lane_a.clone(),
        UrlScheme::Https,
        IpFamily::Ipv4,
        "upload-500k",
    )
    .with_observed_family(Some(IpFamily::Ipv4))
    .with_observed_http(Some(HttpProtocol::H2))
    .with_expected_bytes(Some(500_000));
    let up_id_b = MeasurementIdentity::new(
        ids::HTTP_UPLOAD_GOODPUT_V1,
        lane_b.clone(),
        UrlScheme::Https,
        IpFamily::Ipv4,
        "upload-500k",
    )
    .with_observed_family(Some(IpFamily::Ipv4))
    .with_observed_http(Some(HttpProtocol::H2))
    .with_expected_bytes(Some(500_000));

    let nonce = TransferNonce::new("shared-receipt-across-windows");
    let receipt = UploadReceipt::bound(nonce.clone(), 500_000, DigestVerdict::Match);
    let win_a = evaluate_directional_window(
        TransferDirection::Up,
        0,
        1_000,
        &up_id_a,
        &up_id_a,
        &[VerifiedTransfer::verify_upload(
            "u-a",
            TransferPhase::Measured,
            TransferTiming::new(0, 1_000),
            &nonce,
            200,
            500_000,
            Some(&receipt),
        )],
    );
    let win_b = evaluate_directional_window(
        TransferDirection::Up,
        0,
        1_000,
        &up_id_b,
        &up_id_b,
        &[VerifiedTransfer::verify_upload(
            "u-b",
            TransferPhase::Measured,
            TransferTiming::new(0, 1_000),
            &nonce,
            200,
            500_000,
            Some(&receipt),
        )],
    );
    let replayed_cmp = evaluate_paired_throughput(
        &ComparisonSpec::vary(VaryAxis::ExecutionScope),
        &win_a,
        &win_b,
    );
    assert!(!replayed_cmp.paired);
    assert!(
        replayed_cmp
            .incomparability_reasons
            .contains(&IncomparabilityReason::ReplayedReceiptAcrossWindows)
    );

    // Scope-bound UploadReceipt also fails immediately inside evaluate_directional_window when replayed on lane_b
    let scope_bound_rcpt = UploadReceipt::bound(nonce.clone(), 500_000, DigestVerdict::Match)
        .with_scope(lane_a.clone());
    let wrong_lane_win = evaluate_directional_window(
        TransferDirection::Up,
        0,
        1_000,
        &up_id_b,
        &up_id_b,
        &[VerifiedTransfer::verify_upload(
            "u-wrong-lane",
            TransferPhase::Measured,
            TransferTiming::new(0, 1_000),
            &nonce,
            200,
            500_000,
            Some(&scope_bound_rcpt),
        )],
    );
    assert!(wrong_lane_win.verified_mbps().is_insufficient_evidence());
    assert_eq!(
        wrong_lane_win.excluded_transfers().get("u-wrong-lane"),
        Some(&ReasonCode::ReceiptBindingMismatch)
    );

    // 2. 1 call vs 2 concurrently completed calls (identical per-call 4 Mbps rate) MUST NOT pair at 2.0!
    let down_id = MeasurementIdentity::new(
        ids::HTTP_DOWNLOAD_GOODPUT_V1,
        lane_a.clone(),
        UrlScheme::Https,
        IpFamily::Ipv4,
        "down-500k",
    )
    .with_observed_family(Some(IpFamily::Ipv4))
    .with_observed_http(Some(HttpProtocol::H2))
    .with_connection_reuse(Some(ConnectionReusePolicy::ReusedKeepAlive))
    .with_expected_bytes(Some(500_000));

    let one_call_win = evaluate_directional_window(
        TransferDirection::Down,
        0,
        1_000,
        &down_id,
        &down_id,
        &[VerifiedTransfer::verify_download(
            "c1",
            TransferPhase::Measured,
            TransferTiming::new(0, 1_000),
            200,
            true,
            500_000,
            500_000,
            DigestVerdict::Match,
        )],
    );
    let two_concurrent_win = evaluate_directional_window(
        TransferDirection::Down,
        0,
        1_000,
        &down_id,
        &down_id,
        &[
            VerifiedTransfer::verify_download(
                "c1",
                TransferPhase::Measured,
                TransferTiming::new(0, 1_000),
                200,
                true,
                500_000,
                500_000,
                DigestVerdict::Match,
            ),
            VerifiedTransfer::verify_download(
                "c2",
                TransferPhase::Measured,
                TransferTiming::new(0, 1_000),
                200,
                true,
                500_000,
                500_000,
                DigestVerdict::Match,
            ),
        ],
    );
    assert_eq!(one_call_win.measured_transfer_count(), 1);
    assert_eq!(one_call_win.observed_peak_concurrency(), 1);
    assert_eq!(two_concurrent_win.measured_transfer_count(), 2);
    assert_eq!(two_concurrent_win.observed_peak_concurrency(), 2);

    let mismatched_workload = evaluate_paired_throughput(
        &ComparisonSpec::same_identity(),
        &one_call_win,
        &two_concurrent_win,
    );
    assert!(!mismatched_workload.paired);
    assert!(
        mismatched_workload
            .incomparability_reasons
            .contains(&IncomparabilityReason::WorkloadPlanMismatch)
    );

    // 3. Both observed_http unknown `(None, None)` fails closed with HttpProtocolUnknown by default
    let no_http_a = MeasurementIdentity::new(
        ids::HTTP_DOWNLOAD_GOODPUT_V1,
        lane_a,
        UrlScheme::Https,
        IpFamily::Ipv4,
        "down-500k",
    )
    .with_observed_family(Some(IpFamily::Ipv4))
    .with_expected_bytes(Some(500_000));
    let no_http_b = MeasurementIdentity::new(
        ids::HTTP_DOWNLOAD_GOODPUT_V1,
        lane_b,
        UrlScheme::Https,
        IpFamily::Ipv4,
        "down-500k",
    )
    .with_observed_family(Some(IpFamily::Ipv4))
    .with_expected_bytes(Some(500_000));
    let (reasons, _) =
        ComparisonSpec::vary(VaryAxis::ExecutionScope).check_compatibility(&no_http_a, &no_http_b);
    assert!(reasons.contains(&IncomparabilityReason::HttpProtocolUnknown));
}

#[test]
fn regression_alpha4_youtube_status_syntax_and_reddit_schema_hardening() {
    use baric_net_measure::service::YoutubePlayerPrecheck;

    let scope = ExecutionScope::HostDirect;

    // 1. HTTP 302 + `playabilityStatus.status = "OK"` MUST NOT earn YoutubePlayerPrecheck::Ok
    let redirect_with_ok = HttpObservationRef::completed(
        &scope,
        302,
        br#"{"playabilityStatus":{"status":"OK"}}"#,
        BodyCoverage::Complete,
    )
    .with_headers(HttpHeadersRef::new().with_content_type(Some("application/json")));
    let pf_302 = extract_youtube_player_facts(redirect_with_ok);
    assert_ne!(pf_302.precheck, Field::observed(YoutubePlayerPrecheck::Ok));
    assert_eq!(
        pf_302.precheck.reason_code(),
        Some(&ReasonCode::UnexpectedHttpStatus)
    );
    assert_eq!(pf_302.conflicts.len(), 1);

    // 2. Syntactically invalid JSON PrefixOnly before OR after `playabilityStatus` fails as UnexpectedRepresentation
    for malformed in [
        &br#"{"playabilityStatus":{"status":"OK"} GARBAGE_AFTER_OBJECT"#[..],
        &br#"{"playabilityStatus":{"status":"OK"}, ???"#[..],
        &br#"{"bad": ???, "playabilityStatus":{"status":"OK"}}"#[..],
    ] {
        let obs = HttpObservationRef::completed(&scope, 200, malformed, BodyCoverage::PrefixOnly)
            .with_headers(HttpHeadersRef::new().with_content_type(Some("application/json")));
        let pf = extract_youtube_player_facts(obs);
        assert_ne!(pf.precheck, Field::observed(YoutubePlayerPrecheck::Ok));
        assert_eq!(
            pf.precheck.reason_code(),
            Some(&ReasonCode::UnexpectedRepresentation)
        );
    }

    // 3. HTTP 403 + `LIVE_STREAM_OFFLINE` sets `http_refusal = Observed(true)` and flags conflict
    let refused_offline = HttpObservationRef::completed(
        &scope,
        403,
        br#"{"playabilityStatus":{"status":"LIVE_STREAM_OFFLINE"}}"#,
        BodyCoverage::Complete,
    )
    .with_headers(HttpHeadersRef::new().with_content_type(Some("application/json")));
    let pf_403_off = extract_youtube_player_facts(refused_offline);
    assert_eq!(pf_403_off.http_refusal, Field::observed(true));
    assert!(pf_403_off.precheck.is_conflicting_evidence());
    assert_eq!(pf_403_off.conflicts.len(), 1);

    // 4. Reddit PrefixOnly `{"kind":"t5"` (no data schema) and Complete unknown `"kind": "foo"`
    //    must NEVER get `recognized_metadata = Observed(true)`!
    let reddit_prefix_t5 =
        HttpObservationRef::completed(&scope, 200, br#"{"kind":"t5""#, BodyCoverage::PrefixOnly)
            .with_headers(HttpHeadersRef::new().with_content_type(Some("application/json")));
    let rf_prefix = extract_reddit_json_facts(reddit_prefix_t5);
    assert!(rf_prefix.recognized_metadata.is_insufficient_evidence());
    assert_eq!(
        rf_prefix.recognized_metadata.reason_code(),
        Some(&ReasonCode::IncompleteInput)
    );

    let reddit_unknown_kind = HttpObservationRef::completed(
        &scope,
        200,
        br#"{"kind":"foo","data":{}}"#,
        BodyCoverage::Complete,
    )
    .with_headers(HttpHeadersRef::new().with_content_type(Some("application/json")));
    let rf_foo = extract_reddit_json_facts(reddit_unknown_kind);
    assert_eq!(rf_foo.recognized_metadata, Field::observed(false));
    assert_eq!(rf_foo.recognized_listing, Field::observed(false));
    assert_eq!(rf_foo.reason.as_deref(), Some("unexpected_schema"));
}
