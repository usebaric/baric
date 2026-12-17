//! Independent Technical Acceptance Regression Suite (`T02`, `T04`, `T05`, `T07`, `T08` + Historical Controls).
//!
//! Converts every `baric-core` counterexample from the v0.1.4 independent acceptance pack
//! into deterministic Zero-IO regression tests while retaining positive & historical controls.

use baric_core::net_measure::{
    HttpProtocol,
    budget::BudgetLedger,
    quality::{ContentRangeResp, PayloadRepresentation, PayloadSliceIdentity},
};
use baric_core::{
    BaricBundleV1, BenchmarkSuiteResult, DirectIoMode, EvidenceReport, HostFingerprintV1,
    HostInventory, IpFamily, JournalFramePayloadV1, JournalFrameV1, LatencyPercentiles,
    NetQualityEvaluationSummary, NetQualityReplayPosture, NetQualityRunReceiptV1,
    NetQualityVerdictKind, PressureTelemetry, RuwOverlapAuditV1, StorageQosCeilingBench, TriState,
    TxStorageBench, build_otlp_metrics_payload, evaluate_baricbench_26, fnv1a64_hex,
    synthesize_bundle_from_frames_with_tz,
};

const START_UNIX: u64 = 1_797_066_000; // 09:00 UTC

fn fixture_base_report() -> EvidenceReport {
    let raw = include_str!("../../../fixtures/lab-4c8g-agent-devbox.json");
    serde_json::from_str(raw).expect("parse lab-4c8g-agent-devbox.json")
}

fn fixture_range_report() -> EvidenceReport {
    let mut base = fixture_base_report();
    base.node_id = "demo".to_string();
    base.benchmarks = None;

    let sha_hex = "56e147db975bb990f6551ba56b4a631a692419d75cc2c12c83c65203bdd9240c";
    base.attach_net_quality_evaluation(NetQualityEvaluationSummary {
        receipt_id: Some("nqrcpt-0000000000000001-1".to_string()),
        label: "live-wan-download".to_string(),
        method_id: "http.download_goodput.v1".to_string(),
        direction: "down".to_string(),
        verdict: NetQualityVerdictKind::VerifiedWindowGoodput,
        proof_grade: "integrity_verified".to_string(),
        observed_bytes: 2_048,
        credited_bytes: 1_024,
        elapsed_ms: Some(1),
        verified_goodput_mbps: Some(8.192),
        length_checked_call_mbps: None,
        non_claim_or_rejection_reason: None,
        serving_pop: Some("LOCAL-FIXTURE".to_string()),
        tcp_info: None,
        replay_posture: None,
    });

    let mut ledger = BudgetLedger::new(65_536, 67, 7_500);
    let r1 = ledger.try_reserve(1_024).expect("r1");
    let r2 = ledger.try_reserve(1_024).expect("r2");
    ledger.settle(r1, 1_024).expect("s1");
    ledger.settle(r2, 1_024).expect("s2");

    base.attach_net_quality_receipt(NetQualityRunReceiptV1 {
        receipt_id: Some("nqrcpt-0000000000000001-1".to_string()),
        label: Some("live-wan-download".to_string()),
        url: "http://fixture.invalid/fixture16k".to_string(),
        family: IpFamily::Ipv4,
        observed_peer: None,
        observed_http: Some(HttpProtocol::Http1_1),
        streams: 1,
        independent_digest_supplied: true,
        requested_range_inclusive: Some((0, 1023)),
        response_content_range: Some(ContentRangeResp::new(0, 1023, Some(16_384))),
        target_exact_bytes: Some(1_024),
        configured_expected_total_bytes: Some(16_384),
        configured_expected_sha256_hex: Some(sha_hex.to_string()),
        payload_identity: Some(
            PayloadSliceIdentity::new(
                "http://fixture.invalid/fixture16k",
                PayloadRepresentation::ByteRange {
                    start: 0,
                    end_inclusive: 1023,
                    total_object_bytes: Some(16_384),
                },
            )
            .with_expected_sha256_hex(Some(sha_hex.to_string())),
        ),
        observed_sha256_hex: Some(sha_hex.to_string()),
        serving_pop: Some("LOCAL-FIXTURE".to_string()),
        server_timing: None,
        budget_receipt: ledger.into_receipt(),
        idle_http_latency: None,
        loaded_http_coverage: None,
        loaded_http_latency: None,
        concurrent_probes_descriptive_latency: None,
    });
    base
}

fn fixture_track_d_tx(audit: Option<RuwOverlapAuditV1>) -> TxStorageBench {
    TxStorageBench {
        fdatasync_4k: LatencyPercentiles {
            samples: 48,
            p50_us: 48,
            p95_us: 67,
            p99_us: 97,
            max_us: 97,
            mean_us: 50,
        },
        sync_writes_per_sec: 18_800.764,
        rand_read_4k_qd1: LatencyPercentiles {
            samples: 48,
            p50_us: 148,
            p95_us: 2_496,
            p99_us: 2_514,
            max_us: 2_514,
            mean_us: 342,
        },
        read_io_mode: DirectIoMode::ODirect,
        read_under_write_4k_qd1: Some(LatencyPercentiles {
            samples: 24,
            p50_us: 144,
            p95_us: 194,
            p99_us: 196,
            max_us: 196,
            mean_us: 130,
        }),
        read_p99_interference_ratio: Some(0.1),
        raw_read_p99_interference_ratio: None,
        ruw_audit: audit,
        qos_ceiling: Some(StorageQosCeilingBench {
            queue_depth: 16,
            rand_read_4k_high_qd_iops: 95_486.19,
            rand_read_4k_high_qd: LatencyPercentiles {
                samples: 1_536,
                p50_us: 142,
                p95_us: 267,
                p99_us: 491,
                max_us: 1_382,
                mean_us: 146,
            },
            seq_read_1m_mib_s: 909.6984,
            io_mode: DirectIoMode::ODirect,
            ..Default::default()
        }),
        ..Default::default()
    }
}

/// T02: `payload_identity` slice representation, inclusive bounds, total bytes, and expected SHA-256
/// MUST agree with `requested_range_inclusive`, `response_content_range`, `configured_expected_total_bytes`,
/// `configured_expected_sha256_hex`, and `observed_sha256_hex`.
#[test]
fn t02_payload_identity_slice_bounds_total_and_digest_must_bind_to_receipt() {
    // 1. Positive control passes as Reverified
    let mut pos = fixture_range_report();
    pos.prepare_for_replay()
        .expect("range_control positive case must pass");
    assert_eq!(
        pos.net_quality_evaluations[0].replay_posture,
        Some(NetQualityReplayPosture::Reverified)
    );

    // 2. Historical legacy_no_response without Content-Range stays HistoricalUnreverified
    let mut legacy = fixture_range_report();
    legacy.net_quality_receipts[0].response_content_range = None;
    legacy
        .prepare_for_replay()
        .expect("legacy_no_response must downgrade to historical_unreverified");
    assert_eq!(
        legacy.net_quality_evaluations[0].replay_posture,
        Some(NetQualityReplayPosture::HistoricalUnreverified)
    );

    // 3. T02 counterexample (`different_slice`): payload_identity claims 1024..=2047 while transfer is 0..=1023
    let mut diff_slice = fixture_range_report();
    let sha = diff_slice.net_quality_receipts[0]
        .configured_expected_sha256_hex
        .clone();
    diff_slice.net_quality_receipts[0].payload_identity = Some(
        PayloadSliceIdentity::new(
            "http://fixture.invalid/fixture16k",
            PayloadRepresentation::ByteRange {
                start: 1024,
                end_inclusive: 2047,
                total_object_bytes: Some(16_384),
            },
        )
        .with_expected_sha256_hex(sha.clone()),
    );
    let err = diff_slice
        .prepare_for_replay()
        .expect_err("different_slice payload_identity mismatch must NOT be reverified");
    assert!(
        err.contains("payload_identity"),
        "expected payload_identity mismatch error, got: {err}"
    );

    // 4. payload_identity claims FullObject on a Range transfer -> rejected
    let mut wrong_repr = fixture_range_report();
    wrong_repr.net_quality_receipts[0].payload_identity = Some(
        PayloadSliceIdentity::new(
            "http://fixture.invalid/fixture16k",
            PayloadRepresentation::FullObject { total_bytes: 1_024 },
        )
        .with_expected_sha256_hex(sha.clone()),
    );
    assert!(wrong_repr.prepare_for_replay().is_err());

    // 5. payload_identity total_object_bytes contradicts configured/response total -> rejected
    let mut wrong_id_total = fixture_range_report();
    wrong_id_total.net_quality_receipts[0].payload_identity = Some(
        PayloadSliceIdentity::new(
            "http://fixture.invalid/fixture16k",
            PayloadRepresentation::ByteRange {
                start: 0,
                end_inclusive: 1023,
                total_object_bytes: Some(32_768),
            },
        )
        .with_expected_sha256_hex(sha),
    );
    assert!(wrong_id_total.prepare_for_replay().is_err());

    // 6. payload_identity expected_sha256_hex contradicts observed_sha256_hex -> rejected
    let mut wrong_id_sha = fixture_range_report();
    wrong_id_sha.net_quality_receipts[0].payload_identity = Some(
        PayloadSliceIdentity::new(
            "http://fixture.invalid/fixture16k",
            PayloadRepresentation::ByteRange {
                start: 0,
                end_inclusive: 1023,
                total_object_bytes: Some(16_384),
            },
        )
        .with_expected_sha256_hex(Some("f".repeat(64))),
    );
    assert!(wrong_id_sha.prepare_for_replay().is_err());
}

/// T04: Shared Read-under-Write (RuW) eligibility check across BB-26 Track D score,
/// `ATTR-STORAGE-WRITE-INTERFERENCE` attribution, and OTLP export, plus historical `legacy_track_d` replay.
#[test]
fn t04_shared_ruw_eligibility_governs_score_attribution_otlp_and_historical_replay() {
    let base = fixture_base_report();

    let positive_audit = RuwOverlapAuditV1 {
        eligible_overlapping_reads: 24,
        excluded_non_overlapping_reads: 0,
        completed_sync_writes_in_window: 1,
        inflight_sync_writes_at_close: 0,
        failed_sync_writes: 0,
        synced_bytes_in_window: 4_096,
        idle_read_p99_us: 2_514,
        loaded_read_p99_us: Some(196),
        writer_exit_reason: "synthetic".to_string(),
        overlap_verified: true,
        exclusion_reasons: vec![],
    };
    let flag_only_audit = RuwOverlapAuditV1 {
        overlap_verified: true,
        ..Default::default()
    };
    let explicit_false_audit = RuwOverlapAuditV1 {
        overlap_verified: false,
        writer_exit_reason: "no_writer".to_string(),
        ..Default::default()
    };

    // 1. Positive control -> rankable 4609, comparable=true
    let mut rep_pos = base.clone();
    rep_pos.benchmarks.as_mut().unwrap().tx_storage =
        Some(fixture_track_d_tx(Some(positive_audit.clone())));
    rep_pos.prepare_for_replay().expect("positive storage");
    let bb_pos = rep_pos
        .benchmarks
        .as_ref()
        .unwrap()
        .baricbench
        .as_ref()
        .unwrap();
    assert_eq!(bb_pos.track_d_storage_index, Some(4_609));
    assert_eq!(
        bb_pos.track_d_score_meta.as_ref().map(|m| m.comparable),
        Some(true)
    );

    // 2. Absent audit (`storage_no_audit`) -> NOT rankable (`None`, `comparable=false`),
    //    even though historical arithmetic is preserved in metadata.
    let mut rep_no_audit = base.clone();
    rep_no_audit.benchmarks.as_mut().unwrap().tx_storage = Some(fixture_track_d_tx(None));
    rep_no_audit.prepare_for_replay().expect("no_audit storage");
    let bb_no_audit = rep_no_audit
        .benchmarks
        .as_ref()
        .unwrap()
        .baricbench
        .as_ref()
        .unwrap();
    assert_eq!(bb_no_audit.track_d_storage_index, None);
    assert_eq!(
        bb_no_audit
            .track_d_score_meta
            .as_ref()
            .map(|m| m.comparable),
        Some(false)
    );

    // 3. Flag-only (`overlap_verified=true` with 0 eligible reads & 0 completed syncs) -> NOT rankable
    let mut rep_flag_only = base.clone();
    rep_flag_only.benchmarks.as_mut().unwrap().tx_storage =
        Some(fixture_track_d_tx(Some(flag_only_audit.clone())));
    rep_flag_only
        .prepare_for_replay()
        .expect("flag_only storage");
    let bb_flag = rep_flag_only
        .benchmarks
        .as_ref()
        .unwrap()
        .baricbench
        .as_ref()
        .unwrap();
    assert_eq!(bb_flag.track_d_storage_index, None);
    assert_eq!(
        bb_flag.track_d_score_meta.as_ref().map(|m| m.comparable),
        Some(false)
    );

    // 4. Explicit false (`storage_no_overlap`) -> NOT rankable
    let mut rep_false = base.clone();
    rep_false.benchmarks.as_mut().unwrap().tx_storage =
        Some(fixture_track_d_tx(Some(explicit_false_audit.clone())));
    rep_false.prepare_for_replay().expect("no_overlap storage");
    assert_eq!(
        rep_false
            .benchmarks
            .as_ref()
            .unwrap()
            .baricbench
            .as_ref()
            .unwrap()
            .track_d_storage_index,
        None
    );

    // 5. Attribution & OTLP on 8x amplification (`idle=2000us -> loaded=16000us`):
    //    only verified audit emits `ATTR-STORAGE-WRITE-INTERFERENCE`, `under_write_qd1`, and `read_interference_ratio`.
    let high_amp_verified = RuwOverlapAuditV1 {
        eligible_overlapping_reads: 4,
        excluded_non_overlapping_reads: 0,
        completed_sync_writes_in_window: 1,
        inflight_sync_writes_at_close: 0,
        failed_sync_writes: 0,
        synced_bytes_in_window: 4_096,
        idle_read_p99_us: 2_000,
        loaded_read_p99_us: Some(16_000),
        writer_exit_reason: "finished".to_string(),
        overlap_verified: true,
        exclusion_reasons: vec![],
    };
    let mut failed_sync_audit = high_amp_verified.clone();
    failed_sync_audit.failed_sync_writes = 1;

    for (case_label, audit_opt, expect_eligible) in [
        ("verified", Some(high_amp_verified), true),
        ("not_verified", Some(explicit_false_audit), false),
        ("missing", None, false),
        ("flag_only", Some(flag_only_audit), false),
        ("failed_sync", Some(failed_sync_audit), false),
    ] {
        let suite = BenchmarkSuiteResult {
            tx_storage: Some(TxStorageBench {
                fdatasync_4k: LatencyPercentiles::from_samples_us(vec![1_000; 8]),
                sync_writes_per_sec: 1_000.0,
                rand_read_4k_qd1: LatencyPercentiles::from_samples_us(vec![2_000; 8]),
                read_io_mode: DirectIoMode::ODirect,
                read_under_write_4k_qd1: Some(LatencyPercentiles::from_samples_us(vec![16_000; 4])),
                read_p99_interference_ratio: Some(8.0),
                ruw_audit: audit_opt,
                ..Default::default()
            }),
            ..Default::default()
        };
        let mut rep = EvidenceReport::new(
            "demo",
            START_UNIX,
            base.inventory.clone(),
            PressureTelemetry::unmeasured("synthetic"),
            Some(suite),
        );
        rep.prepare_for_replay().expect("prepare 8x case");
        let has_finding = rep
            .findings
            .iter()
            .any(|f| f.rule_id == "ATTR-STORAGE-WRITE-INTERFERENCE");
        let otlp = build_otlp_metrics_payload(&rep).to_string();
        assert_eq!(
            has_finding, expect_eligible,
            "case {case_label}: ATTR-STORAGE-WRITE-INTERFERENCE mismatch"
        );
        assert_eq!(
            otlp.contains("baric.bench.tx_storage.read_interference_ratio"),
            expect_eligible,
            "case {case_label}: OTLP read_interference_ratio mismatch"
        );
        assert_eq!(
            otlp.contains("under_write_qd1"),
            expect_eligible,
            "case {case_label}: OTLP under_write_qd1 mismatch"
        );
    }

    // 6. Historical `legacy_track_d` summary replay (v0.1.2 cached 4609 with absent `ruw_audit`):
    //    must replay without crashing, preserve original `tx_storage`, and NOT claim comparable/verified RuW!
    let mut legacy_v012 = base.clone();
    legacy_v012.benchmarks.as_mut().unwrap().tx_storage = Some(fixture_track_d_tx(None));
    let mut seeded_bb = evaluate_baricbench_26(
        &legacy_v012.inventory,
        &legacy_v012.telemetry,
        rep_pos.benchmarks.as_ref(),
    );
    assert_eq!(seeded_bb.track_d_storage_index, Some(4_609));
    seeded_bb.replay_verification = None;
    legacy_v012.benchmarks.as_mut().unwrap().baricbench = Some(seeded_bb);
    legacy_v012
        .prepare_for_replay()
        .expect("genuine v0.1.2 legacy_track_d report must replay cleanly");
    let legacy_bb = legacy_v012
        .benchmarks
        .as_ref()
        .unwrap()
        .baricbench
        .as_ref()
        .unwrap();
    assert_eq!(legacy_bb.track_d_storage_index, None);
    assert_eq!(
        legacy_bb.track_d_score_meta.as_ref().map(|m| m.comparable),
        Some(false)
    );
    assert_ne!(
        legacy_bb.replay_verification.as_deref(),
        Some("reverified_exact"),
        "legacy_track_d without ruw_audit must never claim reverified_exact"
    );
}

/// T05: Internal sequence gaps caused by pinned-inventory journal compaction (`seq = [1, 4, 5, 6]`)
/// MUST set `journal_compacted = true`, surface missing coverage, and withhold `ATTR-WATCH-EVENING-DEGRADATION`.
#[test]
fn t05_pinned_inventory_internal_sequence_gap_marks_compacted_and_withholds_degradation() {
    let base = fixture_base_report();
    let mk_sample = |seq: u64, offset: u64, steal: f32| {
        let mut t = PressureTelemetry::unmeasured("synthetic");
        t.cpu_thermal.cpu_steal_pct = TriState::observed(steal);
        t.sample_window_ms = 100;
        JournalFrameV1::new(
            "compact",
            seq,
            START_UNIX + offset,
            "demo",
            Some("boot".to_string()),
            JournalFramePayloadV1::PressureSample(t),
        )
    };
    let inv_frame = JournalFrameV1::new(
        "compact",
        1,
        START_UNIX,
        "demo",
        Some("boot".to_string()),
        JournalFramePayloadV1::InventorySnapshot(base.inventory.clone()),
    );

    // Intact control: seq [1, 2, 3, 4, 5, 6]
    let intact_frames = vec![
        inv_frame.clone(),
        mk_sample(2, 0, 0.0),
        mk_sample(3, 1_800, 0.0),
        mk_sample(4, 3_600, 0.0),
        mk_sample(5, 5_400, 0.0),
        mk_sample(6, 14_400, 30.0),
    ];
    let intact = synthesize_bundle_from_frames_with_tz(
        "intact",
        START_UNIX + 14_400,
        None,
        &intact_frames,
        0,
    )
    .expect("intact bundle");
    assert!(!intact.watch_summary.journal_compacted);
    assert!(
        intact
            .longitudinal_findings
            .iter()
            .any(|f| f.rule_id == "ATTR-WATCH-EVENING-DEGRADATION")
    );

    // Compacted ring retaining pinned inventory seq 1 + suffix [4, 5, 6]
    let compacted_frames = vec![
        inv_frame,
        mk_sample(4, 3_600, 0.0),
        mk_sample(5, 5_400, 0.0),
        mk_sample(6, 14_400, 30.0),
    ];
    let compacted = synthesize_bundle_from_frames_with_tz(
        "compact",
        START_UNIX + 14_400,
        None,
        &compacted_frames,
        0,
    )
    .expect("compacted bundle");
    assert!(
        compacted.watch_summary.journal_compacted,
        "internal sequence gap [1, 4, 5, 6] must set journal_compacted = true"
    );
    assert!(
        compacted
            .watch_summary
            .steal_coverage
            .is_some_and(|c| c.missing_samples >= 2),
        "compacted coverage must report missing dropped frames"
    );
    assert!(
        !compacted
            .longitudinal_findings
            .iter()
            .any(|f| f.rule_id == "ATTR-WATCH-EVENING-DEGRADATION"
                || f.rule_id == "ATTR-WATCH-MULTI-WINDOW-CONTENTION"),
        "compacted sequence gap must withhold continuity-dependent multi-window degradation"
    );
}

/// T07: Replaying a bundle synthesized from an uncached benchmark sweep MUST keep `bundle_digest_fnv64`
/// equal to the empty-digest FNV-1a hash of the emitted JSON across first and repeated replay.
#[test]
fn t07_bundle_replay_preserves_canonical_digest_invariant_across_first_and_repeated_replay() {
    let base = fixture_base_report();
    assert!(base.benchmarks.as_ref().unwrap().baricbench.is_none());

    let mut tel = base.telemetry.clone();
    tel.cpu_thermal.cpu_steal_pct = TriState::observed(0.0);

    let frames = vec![
        JournalFrameV1::new(
            "uncached-sweep",
            1,
            START_UNIX + 1_800,
            "test-uncached-sweep",
            Some("boot-b".to_string()),
            JournalFramePayloadV1::InventorySnapshot(base.inventory.clone()),
        ),
        JournalFrameV1::new(
            "uncached-sweep",
            2,
            START_UNIX + 1_800,
            "test-uncached-sweep",
            Some("boot-b".to_string()),
            JournalFramePayloadV1::PressureSample(tel.clone()),
        ),
        JournalFrameV1::new(
            "uncached-sweep",
            3,
            START_UNIX + 3_600,
            "test-uncached-sweep",
            Some("boot-b".to_string()),
            JournalFramePayloadV1::BenchmarkSweep {
                telemetry: tel,
                benchmarks: base.benchmarks.clone().unwrap(),
            },
        ),
    ];

    let check_canonical_digest = |b: &BaricBundleV1| -> (String, String) {
        let mut copy = b.clone();
        let printed = copy.bundle_digest_fnv64.clone();
        copy.bundle_digest_fnv64.clear();
        let bytes = serde_json::to_vec(&copy).expect("serialize empty-digest bundle");
        (printed, fnv1a64_hex(&bytes))
    };

    let original = synthesize_bundle_from_frames_with_tz(
        "uncached-sweep",
        START_UNIX + 4_000,
        None,
        &frames,
        0,
    )
    .expect("synthesize uncached-sweep");
    let (orig_printed, orig_calc) = check_canonical_digest(&original);
    assert_eq!(orig_printed, orig_calc, "fresh analyze digest must match");

    // First replay
    let wire1 = serde_json::to_string(&original).expect("serialize original");
    let mut replay1: BaricBundleV1 = serde_json::from_str(&wire1).expect("parse replay1");
    replay1.prepare_for_replay().expect("prepare replay1");
    let (r1_printed, r1_calc) = check_canonical_digest(&replay1);
    assert_eq!(
        r1_printed, r1_calc,
        "T07: first replay bundle_digest_fnv64 ({r1_printed}) must match emitted JSON ({r1_calc})"
    );

    // Second (repeated) replay must be completely idempotent
    let wire2 = serde_json::to_string(&replay1).expect("serialize replay1");
    let mut replay2: BaricBundleV1 = serde_json::from_str(&wire2).expect("parse replay2");
    replay2.prepare_for_replay().expect("prepare replay2");
    let (r2_printed, r2_calc) = check_canonical_digest(&replay2);
    assert_eq!(r2_printed, r2_calc, "repeated replay digest must match");
    assert_eq!(replay1, replay2, "repeated replay must be idempotent");
}

/// T08: A cached `fallback_fingerprint` from a different session (`node-b`) MUST NOT poison
/// synthesis of an intact session (`node-a`) that already carries its own `InventorySnapshot`,
/// while genuine mixed journals and missing-inventory + wrong-cache cases still fail closed.
#[test]
fn t08_fallback_fingerprint_consulted_only_when_inventory_is_needed() {
    let base = fixture_base_report();
    let inv: HostInventory = base.inventory.clone();
    let tel = base.telemetry.clone();

    let session_a = vec![
        JournalFrameV1::new(
            "a",
            1,
            START_UNIX,
            "node-a",
            Some("boot-1".to_string()),
            JournalFramePayloadV1::InventorySnapshot(inv.clone()),
        ),
        JournalFrameV1::new(
            "a",
            2,
            START_UNIX,
            "node-a",
            Some("boot-1".to_string()),
            JournalFramePayloadV1::PressureSample(tel.clone()),
        ),
    ];
    let other_cache = HostFingerprintV1::new(
        "node-b".to_string(),
        Some("boot-1".to_string()),
        START_UNIX + 60,
        inv.clone(),
    );

    // 1. Intact session `a` with unrelated `node-b` fallback cache MUST succeed as `node-a`!
    let bundle_a = synthesize_bundle_from_frames_with_tz(
        "a",
        START_UNIX + 120,
        Some(other_cache.clone()),
        &session_a,
        0,
    )
    .expect("T08: intact session A must ignore unrelated node-b fallback cache");
    assert_eq!(bundle_a.node_id, "node-a");

    // 2. Genuinely mixed journal (`node-a` + `node-b` frames) MUST still be rejected!
    let mixed = vec![
        session_a[0].clone(),
        JournalFrameV1::new(
            "mixed",
            2,
            START_UNIX + 30,
            "node-b",
            Some("boot-1".to_string()),
            JournalFramePayloadV1::PressureSample(tel.clone()),
        ),
    ];
    let mixed_err =
        synthesize_bundle_from_frames_with_tz("mixed", START_UNIX + 120, None, &mixed, 0)
            .expect_err("genuinely mixed journal must fail closed");
    assert!(mixed_err.contains("multiple node_ids"));

    // 3. Missing in-session inventory + wrong-node fallback cache MUST fail closed!
    let no_inv_session = vec![JournalFrameV1::new(
        "no-inv",
        2,
        START_UNIX + 30,
        "node-a",
        Some("boot-1".to_string()),
        JournalFramePayloadV1::PressureSample(tel),
    )];
    let wrong_cache_err = synthesize_bundle_from_frames_with_tz(
        "no-inv",
        START_UNIX + 120,
        Some(other_cache),
        &no_inv_session,
        0,
    )
    .expect_err("missing-inventory session with wrong-node fallback cache must fail closed");
    assert!(wrong_cache_err.contains("multiple node_ids"));
}
