pub use baric_net_measure as net_measure;

pub mod attribution;
pub mod bench;
pub mod catalog;
pub mod flags;
pub mod inventory;
pub mod net_posture;
pub mod otlp;
pub mod protocol;
pub mod public_share;
pub mod telemetry;
pub mod tristate;
pub mod yabs;

pub use attribution::{Finding, FindingSeverity, evaluate_evidence, merge_findings_dedup};
pub use bench::{
    BARICBENCH_EDITION_26, BARICBENCH_REFERENCE_BASELINE, BARICBENCH_REFERENCE_INDEX,
    BaricBenchSummaryV1, BenchmarkSuiteResult, BundlerBurstBench, CapabilityGateReport,
    CapabilityGateStatus, DirectIoMode, EdgeTlsStaticBench, ExecutionProofDigestV1,
    LatencyPercentiles, MediaCapabilityBench, MediaCapabilityTier, NetPathBench,
    NetQualityEvaluationSummary, NetQualityReplayPosture, NetQualityRunReceiptV1,
    NetQualityVerdictKind, NetTargetProbe, ResourceBudgetReceipt, RuwOverlapAuditV1,
    SchedJitterBench, StorageQosCeilingBench, SustainedBurstBench, SweepExecutionStateV1,
    TcpSocketInfoSnapshot, TrackScoreMetadataV1, TxStorageBench, VfsMetadataBench, WdlComputeBench,
    chain_execution_digest_step, evaluate_baricbench_26,
};
pub use catalog::{
    AppFitVerdict, ArchetypePackFile, ArchetypeRulePack, CatalogAppEntry, CatalogFile, FitStatus,
    FourPillarReadinessReportV1, PillarReadinessV1, STACK_FIT_MODEL_V1, SelfHostedCatalog,
    StackFitReport, WorkloadVerificationStatus, canonicalize_catalog_slug, evaluate_app_fit,
    evaluate_combo_stack, evaluate_combo_stack_with_concurrency, evaluate_four_pillar_readiness,
    evaluate_full_catalog, format_avail_gib_below,
};
pub use flags::{
    EvaluatedFeatureFlag, FeatureFlagId, FeatureFlagSet, FlagManifestV1, FlagSource, FlagStage,
};
pub use inventory::{
    CgroupGeneration, CpuInventory, CpuIsaFlags, DevLimitsInventory, EdgeTransportInventory,
    HostInventory, MediaAcceleratorInventory, MemoryInventory, NetworkPosture, OsPosture,
    QUIC_GO_MIN_UDP_BUFFER_BYTES, QUIC_GO_TARGET_UDP_BUFFER_BYTES, RuntimeSandboxInventory,
    StorageMountInfo, UserNsPosture, VirtDetectionEvidence, VirtKind,
};
pub use net_posture::{
    AiApiEgressVerdict, CnBackboneVerdict, CnCarrier, CnCarrierRouteProbe, CnRouteTier,
    DualStackEndpointReport, EndpointProbeEvidenceV1, FamilyEndpointProbe, GeminiApiVerdict,
    Http3QuicVerdict, IpFamily, NetPostureReport, QUIC_RFC9000_MIN_INITIAL_DATAGRAM_BYTES,
    RedditAnonVerdict, RouteHopObservation, WireHttpObservation, WireQuicUdpObservation,
    YoutubeInnertubeVerdict, build_rfc9000_quic_grease_initial_1200, classify_anthropic_api_http,
    classify_chatgpt_codex_http, classify_cn_return_hops, classify_gemini_api_http,
    classify_http3_quic_udp, classify_openai_api_http, classify_reddit_anon_http,
    classify_youtube_innertube_http, synthesize_ai_api_dual_stack, synthesize_gemini_dual_stack,
    synthesize_http3_quic_dual_stack, synthesize_reddit_dual_stack, synthesize_youtube_dual_stack,
};
pub use otlp::{OTEL_SCHEMA_URL, build_otlp_logs_payload, build_otlp_metrics_payload};
pub use protocol::{
    BaricBundleV1, DeploymentAssessmentCoverageV1, DeploymentDiagnosticSummaryV1,
    DeploymentQualityAssessmentV1, DeploymentQualityPostureV1, HostFingerprintV1,
    InitialSweepBaselineV1, JournalFramePayloadV1, JournalFrameV1, MetricCoverageStats,
    MetricWindowStats, PrimeTimeWindowReportV1, WatchWindowSummary, civil_ymd_from_unix_days,
    classify_local_prime_time, fnv1a64_hex, format_tz_offset_mins, parse_tz_offset_mins,
    synthesize_bundle_from_frames, synthesize_bundle_from_frames_with_tz,
};
pub use public_share::{
    PUBLIC_REDACTED_BOOT_ID, PUBLIC_REDACTED_HOST_ID, PUBLIC_REDACTED_SESSION_ID,
    PUBLIC_SHARE_ALLOWLIST_VERSION, sanitize_bundle_for_public_share,
    sanitize_report_for_public_share,
};
pub use telemetry::{
    BalloonAndVmstatTelemetry, CgroupV2Telemetry, CpuAndThermalTelemetry, DiskDeviceCounters,
    PressureTelemetry, PsiMetric, PsiTelemetry,
};
pub use tristate::TriState;
pub use yabs::{
    YABS_COMPAT_SCHEMA_VERSION, YABS_UNMEASURED_BARIC_GATES, YabsCompatSummaryV1,
    YabsFioBlockPointV1, YabsGeekbenchRunV1, YabsIperfTargetV1, parse_yabs_iperf_mbps,
    parse_yabs_timestamp_utc, redact_yabs_public_text, sanitize_geekbench_public_url,
    sanitize_raw_yabs_json_for_transport, translate_yabs_json, translate_yabs_value,
};

use serde::{Deserialize, Serialize};

/// Standardized workload archetypes mapping `awesome-selfhosted` projects
/// into deterministic hardware & pressure profiles.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkloadArchetype {
    LightweightEdgeProxy,
    PasswordAndIdentity,
    MediaStreamingAudioDirect,
    MediaTranscodeVideo,
    PhotoAiIndexing,
    SyncDocsKnowledge,
    GitCiDevtools,
    DatabaseCacheSearch,
    AutomationIotFeeds,
    CodingAgentSandbox,
}

impl WorkloadArchetype {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::LightweightEdgeProxy => "lightweight_edge_proxy",
            Self::PasswordAndIdentity => "password_and_identity",
            Self::MediaStreamingAudioDirect => "media_streaming_audio_direct",
            Self::MediaTranscodeVideo => "media_transcode_video",
            Self::PhotoAiIndexing => "photo_ai_indexing",
            Self::SyncDocsKnowledge => "sync_docs_knowledge",
            Self::GitCiDevtools => "git_ci_devtools",
            Self::DatabaseCacheSearch => "database_cache_search",
            Self::AutomationIotFeeds => "automation_iot_feeds",
            Self::CodingAgentSandbox => "coding_agent_sandbox",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s.to_ascii_lowercase().as_str() {
            "lightweight_edge_proxy" | "proxy" | "edge" => Some(Self::LightweightEdgeProxy),
            "password_and_identity" | "identity" | "auth" => Some(Self::PasswordAndIdentity),
            "media_streaming_audio_direct" | "media_audio" | "audio" => {
                Some(Self::MediaStreamingAudioDirect)
            }
            "media_transcode_video" | "media_video" | "video" => Some(Self::MediaTranscodeVideo),
            "photo_ai_indexing" | "photos" | "photo_ai" => Some(Self::PhotoAiIndexing),
            "sync_docs_knowledge" | "docs" | "sync" => Some(Self::SyncDocsKnowledge),
            "git_ci_devtools" | "git" | "ci" => Some(Self::GitCiDevtools),
            "database_cache_search" | "db" | "database" => Some(Self::DatabaseCacheSearch),
            "automation_iot_feeds" | "automation" | "feeds" => Some(Self::AutomationIotFeeds),
            "coding_agent_sandbox" | "agent" | "devbox" => Some(Self::CodingAgentSandbox),
            _ => None,
        }
    }
}

/// Per-section capture provenance preventing silent mixing of observations across timestamps/epochs (`F02`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SectionProvenanceEntryV1 {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_frame_seq: Option<u64>,
    pub node_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub boot_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub captured_at_unix: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub window_ms: Option<u64>,
    pub phase: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReportSectionProvenanceV1 {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inventory: Option<SectionProvenanceEntryV1>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub telemetry: Option<SectionProvenanceEntryV1>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub benchmarks: Option<SectionProvenanceEntryV1>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub net_posture: Option<SectionProvenanceEntryV1>,
}

fn is_retired_commercial_finding(f: &Finding) -> bool {
    f.rule_id.starts_with("ATTR-REFUND-") || f.scope == "refund_window_audit"
}

fn deserialize_sanitized_findings<'de, D>(deserializer: D) -> Result<Vec<Finding>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let mut raw = Vec::<Finding>::deserialize(deserializer)?;
    raw.retain(|f| !is_retired_commercial_finding(f));
    Ok(raw)
}

/// Explicit projection provenance attached when a `baric.bundle.v1` is projected to `report.v1` (`F01`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReportProjectionOriginV1 {
    pub source_schema: String,
    pub session_id: String,
    pub bundle_digest_fnv64: String,
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "deserialize_sanitized_findings"
    )]
    pub historical_longitudinal_findings: Vec<Finding>,
}

/// Top-level versioned diagnostic artifact (`report.v1.json`) shared across CLI,
/// deterministic `baric replay`, OTLP export, and forum share cards.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EvidenceReport {
    pub schema_version: String,
    pub node_id: String,
    pub generated_at_unix: u64,
    pub inventory: HostInventory,
    pub telemetry: PressureTelemetry,
    pub benchmarks: Option<BenchmarkSuiteResult>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub net_posture: Option<NetPostureReport>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub section_provenance: Option<ReportSectionProvenanceV1>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub projection_origin: Option<ReportProjectionOriginV1>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub yabs_compat: Option<YabsCompatSummaryV1>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub net_quality_evaluations: Vec<NetQualityEvaluationSummary>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub net_quality_receipts: Vec<NetQualityRunReceiptV1>,
    #[serde(default, deserialize_with = "deserialize_sanitized_findings")]
    pub findings: Vec<Finding>,
}

impl EvidenceReport {
    pub const SCHEMA_VERSION: &'static str = "report.v1";

    pub fn new(
        node_id: impl Into<String>,
        generated_at_unix: u64,
        inventory: HostInventory,
        telemetry: PressureTelemetry,
        benchmarks: Option<BenchmarkSuiteResult>,
    ) -> Self {
        let mut report = Self {
            schema_version: Self::SCHEMA_VERSION.to_string(),
            node_id: node_id.into(),
            generated_at_unix,
            inventory,
            telemetry,
            benchmarks,
            net_posture: None,
            section_provenance: None,
            projection_origin: None,
            yabs_compat: None,
            net_quality_evaluations: Vec::new(),
            net_quality_receipts: Vec::new(),
            findings: Vec::new(),
        };
        report.recompute_findings();
        report
    }

    pub fn attach_yabs_compat(&mut self, yabs: YabsCompatSummaryV1) {
        self.yabs_compat = Some(yabs);
        self.recompute_findings();
    }

    pub fn attach_net_quality_evaluation(&mut self, item: NetQualityEvaluationSummary) {
        self.net_quality_evaluations.push(item);
    }

    pub fn attach_net_quality_receipt(&mut self, receipt: NetQualityRunReceiptV1) {
        self.net_quality_receipts.push(receipt);
    }

    /// Resolve a strict 1-to-1 non-reusable bijection between `self.net_quality_evaluations` and
    /// `self.net_quality_receipts`.
    ///
    /// - Explicit `receipt_id` bindings match uniquely by `receipt_id` (rejecting duplicate receipt
    ///   IDs, dangling references, reused receipts, or mismatched labels).
    /// - Legacy receipt-ID-free reports match positionally (`eval_idx == rcpt_idx`) **only** when
    ///   `net_quality_receipts.len() == net_quality_evaluations.len()`, `rcpt.receipt_id.is_none()`,
    ///   and labels are compatible — never via unindexed label fallback across mixed historical
    ///   sessions.
    /// - Every attached receipt must bind to exactly one evaluation (orphan receipts fail closed).
    pub fn resolve_net_quality_receipt_links(
        &self,
    ) -> Result<Vec<Option<&NetQualityRunReceiptV1>>, String> {
        let mut seen_rcpt_ids = std::collections::BTreeSet::new();
        for rcpt in &self.net_quality_receipts {
            if let Some(rid) = rcpt.receipt_id.as_deref()
                && !seen_rcpt_ids.insert(rid)
            {
                return Err(format!(
                    "duplicate receipt_id '{rid}' in net_quality_receipts (1-to-1 uniqueness required)"
                ));
            }
        }

        let mut used_rcpts = vec![false; self.net_quality_receipts.len()];
        let mut links = Vec::with_capacity(self.net_quality_evaluations.len());
        let equal_len = self.net_quality_receipts.len() == self.net_quality_evaluations.len();

        for (eval_idx, item) in self.net_quality_evaluations.iter().enumerate() {
            if let Some(eid) = item.receipt_id.as_deref() {
                let Some(r_idx) = self
                    .net_quality_receipts
                    .iter()
                    .position(|r| r.receipt_id.as_deref() == Some(eid))
                else {
                    return Err(format!(
                        "invalid net_quality_evaluations entry '{}': dangling receipt_id '{eid}' not found in net_quality_receipts",
                        item.label
                    ));
                };
                if used_rcpts[r_idx] {
                    return Err(format!(
                        "invalid net_quality_evaluations entry '{}': receipt_id '{eid}' is already bound to another evaluation (receipt reuse prohibited)",
                        item.label
                    ));
                }
                let rcpt = &self.net_quality_receipts[r_idx];
                if let Some(rl) = rcpt.label.as_deref()
                    && rl != item.label
                {
                    return Err(format!(
                        "invalid net_quality_evaluations entry '{}': receipt_id '{eid}' has conflicting receipt label '{rl}'",
                        item.label
                    ));
                }
                used_rcpts[r_idx] = true;
                links.push(Some(rcpt));
            } else if equal_len
                && let Some(pos_rcpt) = self.net_quality_receipts.get(eval_idx)
                && pos_rcpt.receipt_id.is_none()
                && !used_rcpts[eval_idx]
                && pos_rcpt.label.as_deref().is_none_or(|l| l == item.label)
            {
                used_rcpts[eval_idx] = true;
                links.push(Some(pos_rcpt));
            } else {
                links.push(None);
            }
        }

        for (r_idx, used) in used_rcpts.iter().copied().enumerate() {
            if !used {
                let rcpt = &self.net_quality_receipts[r_idx];
                let r_desc = rcpt
                    .receipt_id
                    .as_deref()
                    .or(rcpt.label.as_deref())
                    .unwrap_or("unlabeled");
                return Err(format!(
                    "unpaired net_quality_receipts entry '{r_desc}' at index {r_idx}: every receipt must associate 1-to-1 with an evaluation"
                ));
            }
        }

        Ok(links)
    }

    /// Validate structural, arithmetic, and cross-receipt invariants across attached report cards.
    ///
    /// Returns the resolved [`NetQualityReplayPosture`] for each entry in
    /// `self.net_quality_evaluations` (`Some(Reverified)` when backed by a complete, consistent
    /// receipt, `Some(HistoricalUnreverified)` when an older record lacks a backing receipt or
    /// required legacy Range `response_content_range` evidence, and `None` for non-verified
    /// descriptive/rejected cards).
    pub fn validate_and_classify_net_quality(
        &self,
    ) -> Result<Vec<Option<NetQualityReplayPosture>>, String> {
        for rcpt in &self.net_quality_receipts {
            rcpt.validate_invariants()?;
        }
        for item in &self.net_quality_evaluations {
            item.validate_invariants()?;
        }
        let resolved_links = self.resolve_net_quality_receipt_links()?;

        let mut postures = Vec::with_capacity(self.net_quality_evaluations.len());
        for (item, matched_rcpt) in self.net_quality_evaluations.iter().zip(resolved_links) {
            if let Some(rcpt) = matched_rcpt
                && item.verdict != NetQualityVerdictKind::ProofRejected
            {
                if let Some(cr) = rcpt.response_content_range {
                    if !cr.has_valid_total_length(None) {
                        return Err(format!(
                            "invalid net_quality_evaluations entry '{}': receipt response_content_range ({}-{}/{:?}) has invalid total length <= slice end",
                            item.label, cr.start, cr.end, cr.complete_length
                        ));
                    }
                    if let (Some(cfg_tot), Some(cr_tot)) =
                        (rcpt.configured_expected_total_bytes, cr.complete_length)
                        && cfg_tot != cr_tot
                    {
                        return Err(format!(
                            "invalid net_quality_evaluations entry '{}': receipt response_content_range complete_length ({cr_tot}) != configured_expected_total_bytes ({cfg_tot})",
                            item.label
                        ));
                    }
                }
                if let Some(pid) = &rcpt.payload_identity
                    && let baric_net_measure::quality::PayloadRepresentation::ByteRange {
                        start,
                        end_inclusive,
                        total_object_bytes: Some(pid_tot),
                    } = pid.representation()
                {
                    let pid_span = (end_inclusive - start).saturating_add(1);
                    if pid_tot <= end_inclusive || pid_tot < pid_span {
                        return Err(format!(
                            "invalid net_quality_evaluations entry '{}': payload_identity total_object_bytes ({pid_tot}) <= slice end ({end_inclusive})",
                            item.label
                        ));
                    }
                    if let Some(cfg_tot) = rcpt.configured_expected_total_bytes
                        && pid_tot != cfg_tot
                    {
                        return Err(format!(
                            "invalid net_quality_evaluations entry '{}': payload_identity total_object_bytes ({pid_tot}) != configured_expected_total_bytes ({cfg_tot})",
                            item.label
                        ));
                    }
                }
            }

            match item.verdict {
                NetQualityVerdictKind::VerifiedWindowGoodput
                | NetQualityVerdictKind::VerifiedSingleTransfer => {
                    if let Some(rcpt) = matched_rcpt {
                        if item.direction == "down" {
                            if !rcpt.independent_digest_supplied {
                                return Err(format!(
                                    "invalid net_quality_evaluations entry '{}': {} contradicts backing receipt independent_digest_supplied=false",
                                    item.label,
                                    item.verdict.badge()
                                ));
                            }
                            let valid_sha = rcpt.observed_sha256_hex.as_deref().is_some_and(|h| {
                                h.len() == 64 && h.bytes().all(|b| b.is_ascii_hexdigit())
                            });
                            if !valid_sha {
                                return Err(format!(
                                    "invalid net_quality_evaluations entry '{}': {} backing receipt missing 64-hex observed_sha256_hex",
                                    item.label,
                                    item.verdict.badge()
                                ));
                            }
                            if let (Some(exp_sha), Some(obs_sha)) = (
                                rcpt.configured_expected_sha256_hex.as_deref(),
                                rcpt.observed_sha256_hex.as_deref(),
                            ) && !exp_sha.eq_ignore_ascii_case(obs_sha)
                            {
                                return Err(format!(
                                    "invalid net_quality_evaluations entry '{}': observed_sha256_hex contradicts configured_expected_sha256_hex",
                                    item.label
                                ));
                            }
                            if let (Some(pid_sha), Some(obs_sha)) = (
                                rcpt.payload_identity
                                    .as_ref()
                                    .and_then(|p| p.expected_sha256_hex()),
                                rcpt.observed_sha256_hex.as_deref(),
                            ) && !pid_sha.eq_ignore_ascii_case(obs_sha)
                            {
                                return Err(format!(
                                    "invalid net_quality_evaluations entry '{}': observed_sha256_hex contradicts payload_identity.expected_sha256_hex",
                                    item.label
                                ));
                            }
                        }
                        if let Some(pid) = &rcpt.payload_identity {
                            match pid.representation() {
                                baric_net_measure::quality::PayloadRepresentation::ByteRange {
                                    start,
                                    end_inclusive,
                                    total_object_bytes,
                                } => {
                                    if let Some(cr) = rcpt.response_content_range {
                                        if (cr.start, cr.end) != (start, end_inclusive) {
                                            return Err(format!(
                                                "invalid net_quality_evaluations entry '{}': payload_identity byte_range contradicts response_content_range",
                                                item.label
                                            ));
                                        }
                                        if let (Some(pid_tot), Some(cr_tot)) =
                                            (total_object_bytes, cr.complete_length)
                                            && pid_tot != cr_tot
                                        {
                                            return Err(format!(
                                                "invalid net_quality_evaluations entry '{}': payload_identity total_object_bytes ({pid_tot}) != response_content_range complete_length ({cr_tot})",
                                                item.label
                                            ));
                                        }
                                    }
                                }
                                baric_net_measure::quality::PayloadRepresentation::FullObject {
                                    total_bytes,
                                } => {
                                    if rcpt.response_content_range.is_some() {
                                        return Err(format!(
                                            "invalid net_quality_evaluations entry '{}': payload_identity full_object contradicts response_content_range",
                                            item.label
                                        ));
                                    }
                                    if item.credited_bytes % total_bytes != 0 {
                                        return Err(format!(
                                            "invalid net_quality_evaluations entry '{}': credited_bytes ({}) is not a multiple of payload_identity full_object total_bytes ({total_bytes})",
                                            item.label, item.credited_bytes
                                        ));
                                    }
                                }
                            }
                        }
                        if let Some(stop) = rcpt.budget_receipt.stop_reason {
                            return Err(format!(
                                "invalid net_quality_evaluations entry '{}': {} contradicts backing receipt budget stop_reason '{}'",
                                item.label,
                                item.verdict.badge(),
                                stop.as_str()
                            ));
                        }
                        if rcpt.budget_receipt.settled_body_bytes < item.credited_bytes
                            || rcpt.budget_receipt.settled_body_bytes < item.observed_bytes
                        {
                            return Err(format!(
                                "invalid net_quality_evaluations entry '{}': credited_bytes ({}) / observed_bytes ({}) exceeds receipt settled_body_bytes ({})",
                                item.label,
                                item.credited_bytes,
                                item.observed_bytes,
                                rcpt.budget_receipt.settled_body_bytes
                            ));
                        }
                        if let Some(exact) = rcpt.target_exact_bytes
                            && (exact == 0 || item.credited_bytes % exact != 0)
                        {
                            return Err(format!(
                                "invalid net_quality_evaluations entry '{}': credited_bytes ({}) is not a positive multiple of receipt target_exact_bytes ({exact})",
                                item.label, item.credited_bytes
                            ));
                        }
                        if let Some((rs, re)) = rcpt.requested_range_inclusive {
                            let span = re.saturating_sub(rs).saturating_add(1);
                            if let Some(exact) = rcpt.target_exact_bytes
                                && exact != span
                            {
                                return Err(format!(
                                    "invalid net_quality_evaluations entry '{}': receipt target_exact_bytes ({exact}) != requested_range_inclusive span ({span})",
                                    item.label
                                ));
                            }
                            if let Some(cr) = rcpt.response_content_range {
                                if (cr.start, cr.end) != (rs, re)
                                    || !cr.has_valid_total_length(None)
                                {
                                    return Err(format!(
                                        "invalid net_quality_evaluations entry '{}': receipt response_content_range contradicts requested_range_inclusive",
                                        item.label
                                    ));
                                }
                                postures.push(Some(NetQualityReplayPosture::Reverified));
                            } else {
                                if item.replay_posture == Some(NetQualityReplayPosture::Reverified)
                                {
                                    return Err(format!(
                                        "invalid net_quality_evaluations entry '{}': claims replay_posture='reverified' on Range measurement missing response_content_range evidence",
                                        item.label
                                    ));
                                }
                                postures
                                    .push(Some(NetQualityReplayPosture::HistoricalUnreverified));
                            }
                        } else if rcpt.response_content_range.is_some() {
                            return Err(format!(
                                "invalid net_quality_evaluations entry '{}': unrequested response_content_range on full-object download",
                                item.label
                            ));
                        } else {
                            postures.push(Some(NetQualityReplayPosture::Reverified));
                        }
                    } else {
                        if item.replay_posture == Some(NetQualityReplayPosture::Reverified) {
                            return Err(format!(
                                "invalid net_quality_evaluations entry '{}': claims replay_posture='reverified' without a backing net_quality_receipts record",
                                item.label
                            ));
                        }
                        postures.push(Some(NetQualityReplayPosture::HistoricalUnreverified));
                    }
                }
                NetQualityVerdictKind::UnverifiedLengthCheckedCall
                | NetQualityVerdictKind::ProofRejected => {
                    postures.push(None);
                }
            }
        }
        Ok(postures)
    }

    /// Validate structural, arithmetic, and cross-receipt invariants across attached report cards.
    pub fn validate_invariants(&self) -> Result<(), String> {
        let _ = self.validate_and_classify_net_quality()?;
        Ok(())
    }

    /// Validate invariants for `baric replay` / Cloud ingestion:
    /// 1. Validates and classifies 1-to-1 `NetQualityRunReceiptV1` links (`Reverified` vs `HistoricalUnreverified`).
    /// 2. Recomputes `BaricBench-26 (BB-26)` when absent, and field-compares any cached `BB-26` summary
    ///    against primitive benchmark inputs (`F05`), failing closed on stale/contradictory cached scores
    ///    while preserving unknown future editions with explicit provenance.
    /// 3. Re-derives findings deterministically from raw report + structured `net_posture` + verified
    ///    `projection_origin` longitudinal context (`F01`).
    pub fn prepare_for_replay(&mut self) -> Result<(), String> {
        let postures = self.validate_and_classify_net_quality()?;
        for (item, posture) in self.net_quality_evaluations.iter_mut().zip(postures) {
            item.replay_posture = posture;
        }

        if let Some(suite) = self.benchmarks.as_mut() {
            let telemetry_aligned = suite.telemetry_during_sweep.is_some()
                || suite
                    .captured_at_unix
                    .is_none_or(|ts| ts == self.generated_at_unix);
            let eval_tel = suite
                .telemetry_during_sweep
                .as_ref()
                .unwrap_or(&self.telemetry);
            let mut fresh = evaluate_baricbench_26(&self.inventory, eval_tel, Some(suite));

            match suite.baricbench.as_mut() {
                None => {
                    fresh.replay_verification = Some("recomputed_from_primitives".to_string());
                    suite.baricbench = Some(fresh);
                }
                Some(cached) => {
                    if cached.edition != BARICBENCH_EDITION_26 {
                        cached.replay_verification =
                            Some(format!("historical_unknown_edition:{}", cached.edition));
                    } else {
                        let cached_indices = (
                            cached.compute_1c_index,
                            cached.track_b_dev_hmr_index,
                            cached.track_c_edge_http3_index,
                            cached.track_d_storage_index,
                        );
                        let fresh_indices = (
                            fresh.compute_1c_index,
                            fresh.track_b_dev_hmr_index,
                            fresh.track_c_edge_http3_index,
                            fresh.track_d_storage_index,
                        );
                        let hist_track_d = fresh
                            .track_d_score_meta
                            .as_ref()
                            .and_then(|m| m.historical_unverified_index);
                        let is_legacy_unverified_ruw = (
                            cached.compute_1c_index,
                            cached.track_b_dev_hmr_index,
                            cached.track_c_edge_http3_index,
                        ) == (
                            fresh.compute_1c_index,
                            fresh.track_b_dev_hmr_index,
                            fresh.track_c_edge_http3_index,
                        ) && hist_track_d.is_some()
                            && (cached.track_d_storage_index == hist_track_d
                                || (cached.track_d_storage_index.is_none()
                                    && cached.replay_verification.as_deref()
                                        == Some("historical_unverified_ruw_overlap")));
                        if is_legacy_unverified_ruw {
                            if telemetry_aligned {
                                let cached_abc_gates: Vec<(&str, CapabilityGateStatus)> = cached
                                    .capability_gates
                                    .iter()
                                    .filter(|g| g.track != "track_d")
                                    .map(|g| (g.gate_id.as_str(), g.status))
                                    .collect();
                                let fresh_abc_gates: Vec<(&str, CapabilityGateStatus)> = fresh
                                    .capability_gates
                                    .iter()
                                    .filter(|g| g.track != "track_d")
                                    .map(|g| (g.gate_id.as_str(), g.status))
                                    .collect();
                                if cached_abc_gates != fresh_abc_gates {
                                    return Err(format!(
                                        "stale or inconsistent cached benchmarks.baricbench capability_gates: cached {cached_abc_gates:?} != recomputed {fresh_abc_gates:?}"
                                    ));
                                }
                                cached.capability_gates = fresh.capability_gates;
                            }
                            cached.track_d_storage_index = None;
                            cached.track_d_score_meta = fresh.track_d_score_meta;
                            cached.replay_verification =
                                Some("historical_unverified_ruw_overlap".to_string());
                        } else {
                            if cached_indices != fresh_indices {
                                return Err(format!(
                                    "stale or inconsistent cached benchmarks.baricbench: cached indices {cached_indices:?} != recomputed {fresh_indices:?} from primitive measurements"
                                ));
                            }
                            if telemetry_aligned {
                                let cached_gates: Vec<(&str, CapabilityGateStatus)> = cached
                                    .capability_gates
                                    .iter()
                                    .map(|g| (g.gate_id.as_str(), g.status))
                                    .collect();
                                let fresh_gates: Vec<(&str, CapabilityGateStatus)> = fresh
                                    .capability_gates
                                    .iter()
                                    .map(|g| (g.gate_id.as_str(), g.status))
                                    .collect();
                                if cached_gates != fresh_gates {
                                    return Err(format!(
                                        "stale or inconsistent cached benchmarks.baricbench capability_gates: cached {cached_gates:?} != recomputed {fresh_gates:?}"
                                    ));
                                }
                                cached.track_d_score_meta = fresh.track_d_score_meta;
                                cached.replay_verification = Some("reverified_exact".to_string());
                            } else {
                                cached.track_d_score_meta = fresh.track_d_score_meta;
                                cached.replay_verification = Some(
                                    "reverified_indices_historical_sweep_telemetry".to_string(),
                                );
                            }
                        }
                    }
                }
            }
        }

        self.recompute_findings();
        Ok(())
    }

    pub fn recompute_findings(&mut self) {
        let mut out = evaluate_evidence(self);
        if let Some(np) = &self.net_posture {
            merge_findings_dedup(&mut out, np.evaluate_findings());
        }
        if let Some(proj) = self.projection_origin.as_mut() {
            proj.historical_longitudinal_findings.retain(|f| {
                !is_retired_commercial_finding(f)
                    && matches!(
                        f.scope.as_str(),
                        "longitudinal_watch" | "deployment_quality"
                    )
            });
            merge_findings_dedup(
                &mut out,
                proj.historical_longitudinal_findings.iter().cloned(),
            );
        }
        self.findings = out;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_report(virt_kind: VirtKind) -> EvidenceReport {
        let inv = HostInventory {
            os: OsPosture {
                distro_pretty_name: "Debian GNU/Linux 13 (trixie)".to_string(),
                kernel_release: "6.12.5-amd64".to_string(),
                uptime_secs: TriState::observed(86_400),
                running_unprivileged: true,
            },
            virt: VirtDetectionEvidence {
                virt_kind,
                dmi_product: Some("Standard PC (Q35 + ICH9)".to_string()),
                dmi_vendor: Some("QEMU".to_string()),
                hypervisor_source: Some("dmi".to_string()),
                cpuinfo_hypervisor_flag: virt_kind.is_shared_virtualized(),
                lxcfs_remount_detected: false,
                cgroup_generation: CgroupGeneration::V2Unified,
            },
            cpu: CpuInventory {
                model_name: "AMD EPYC 7763 64-Core Processor".to_string(),
                vendor_id: "AuthenticAMD".to_string(),
                arch: "x86_64".to_string(),
                logical_cores: 4,
                physical_cores: Some(4),
                cache_size_kib: Some(32768),
                cpuinfo_mhz: Some(2450.0),
                scaling_cur_mhz: TriState::unknown("guest virtualized"),
                scaling_max_mhz: TriState::unknown("guest virtualized"),
                scaling_governor: TriState::unknown("guest virtualized"),
                isa_flags: CpuIsaFlags {
                    aes_ni: true,
                    avx: true,
                    avx2: true,
                    sse4_2: true,
                    popcnt: true,
                    bmi2: true,
                    fma: true,
                    x86_abi_flags_captured: true,
                    ..Default::default()
                },
            },
            memory: MemoryInventory {
                mem_total_kib: TriState::observed(8 * 1024 * 1024),
                mem_available_kib: TriState::observed(6 * 1024 * 1024),
                swap_total_kib: TriState::observed(2 * 1024 * 1024),
                swap_free_kib: TriState::observed(2 * 1024 * 1024),
                zram_devices_present: true,
                swappiness: TriState::observed(60),
                transparent_hugepage: TriState::observed("madvise".to_string()),
            },
            mounts: vec![StorageMountInfo {
                mount_point: "/".to_string(),
                device: "/dev/vda1".to_string(),
                fs_type: "ext4".to_string(),
                total_bytes: 80 * 1024 * 1024 * 1024,
                avail_bytes: 60 * 1024 * 1024 * 1024,
                inodes_total: 5_000_000,
                inodes_avail: 4_800_000,
                rotational: TriState::observed(false),
                is_network_or_fuse: false,
            }],
            media: MediaAcceleratorInventory::default(),
            network: NetworkPosture {
                ipv4_present: true,
                ipv6_global_present: true,
                default_mtu: Some(1500),
                tcp_congestion_control: TriState::observed("bbr".to_string()),
                default_qdisc: TriState::observed("fq".to_string()),
                tcp_fastopen: TriState::observed(3),
                conntrack_utilization_pct: TriState::observed(2.5),
                configured_dns_count: TriState::observed(2),
            },
            runtime_sandbox: None,
            dev_limits: None,
            edge_transport: None,
        };

        let tel = PressureTelemetry {
            sample_window_ms: 200,
            psi: PsiTelemetry {
                cpu_some: TriState::observed(PsiMetric {
                    avg10: 1.2,
                    avg60: 1.0,
                    avg300: 0.8,
                    total_us: 100_000,
                    window_stall_pct: Some(1.5),
                }),
                mem_some: TriState::observed(PsiMetric::default()),
                mem_full: TriState::observed(PsiMetric::default()),
                io_some: TriState::observed(PsiMetric::default()),
                io_full: TriState::observed(PsiMetric::default()),
            },
            cgroup: CgroupV2Telemetry {
                cgroup_path: "/".to_string(),
                cpu_quota_cores: TriState::observed(None),
                cpu_nr_periods: TriState::observed(1000),
                cpu_nr_throttled: TriState::observed(0),
                cpu_throttled_pct: TriState::observed(0.0),
                memory_max_bytes: TriState::observed(None),
                memory_high_events_local: TriState::observed(0),
                memory_oom_kill_local: TriState::observed(0),
                effective_ancestor_cpu_quota_cores: None,
                effective_ancestor_memory_max_bytes: None,
                cpuset_effective_cpus: None,
                ancestor_hierarchy_complete: None,
                memory_high_events_window_delta: None,
                memory_oom_kill_window_delta: None,
            },
            balloon: BalloonAndVmstatTelemetry {
                virtio_balloon_driver_present: false,
                balloon_inflate_pages: TriState::unsupported("virtio_balloon absent"),
                balloon_deflate_pages: TriState::unsupported("virtio_balloon absent"),
                net_ballooned_mib: TriState::unsupported("virtio_balloon absent"),
                pgmajfault: TriState::observed(12),
                allocstall_total: TriState::observed(0),
                oom_kill_host: TriState::observed(0),
            },
            cpu_thermal: CpuAndThermalTelemetry {
                loadavg_1m: TriState::observed(0.35),
                loadavg_5m: TriState::observed(0.40),
                loadavg_15m: TriState::observed(0.38),
                cpu_busy_pct: TriState::observed(12.0),
                cpu_iowait_pct: TriState::observed(0.5),
                cpu_steal_pct: TriState::observed(0.4),
                freq_ratio_pct: TriState::unknown("guest"),
                thermal_throttle_events: TriState::unsupported("guest"),
            },
            primary_disk: None,
        };

        EvidenceReport::new("canary-node", 1_765_000_000, inv, tel, None)
    }

    #[test]
    fn psi_window_math_clamps_and_rejects_zero_window() {
        assert_eq!(PsiMetric::compute_window_pct(100, 100, 0), None);
        let pct = PsiMetric::compute_window_pct(1_000, 26_000, 100_000).unwrap();
        assert!((pct - 25.0).abs() < 0.01);
    }

    #[test]
    fn nearest_rank_percentiles_preserve_small_sample_upper_tail() {
        let mut samples = vec![1_000u64; 19];
        samples.push(100_000);
        let pcts = LatencyPercentiles::from_samples_us(samples);
        assert_eq!(pcts.samples, 20);
        assert_eq!(pcts.p50_us, 1_000);
        assert_eq!(pcts.p95_us, 1_000);
        assert_eq!(pcts.p99_us, 100_000);
    }

    #[test]
    fn distinguishes_cgroup_quota_from_hypervisor_steal() {
        let mut local_quota = sample_report(VirtKind::Kvm);
        local_quota.telemetry.cgroup.cpu_quota_cores = TriState::observed(Some(1.0));
        local_quota.telemetry.cgroup.cpu_throttled_pct = TriState::observed(32.5);
        local_quota.telemetry.cpu_thermal.cpu_steal_pct = TriState::observed(0.5);
        local_quota.recompute_findings();
        assert!(
            local_quota
                .findings
                .iter()
                .any(|f| f.rule_id == "ATTR-CGROUP-CPU-QUOTA")
        );
        assert!(
            !local_quota
                .findings
                .iter()
                .any(|f| f.rule_id == "ATTR-HYPERVISOR-CPU-STEAL")
        );

        let mut noisy_host = sample_report(VirtKind::Kvm);
        noisy_host.telemetry.cgroup.cpu_throttled_pct = TriState::observed(0.0);
        noisy_host.telemetry.cpu_thermal.cpu_steal_pct = TriState::observed(28.0);
        noisy_host.recompute_findings();
        assert!(
            noisy_host
                .findings
                .iter()
                .any(|f| f.rule_id == "ATTR-HYPERVISOR-CPU-STEAL")
        );
        assert!(
            !noisy_host
                .findings
                .iter()
                .any(|f| f.rule_id == "ATTR-CGROUP-CPU-QUOTA")
        );
    }

    #[test]
    fn dedicated_bare_metal_ignores_idle_power_saving_and_flags_loaded_downclock_or_thermal() {
        let mut idle_bare = sample_report(VirtKind::DedicatedBareMetal);
        idle_bare.telemetry.cpu_thermal.cpu_busy_pct = TriState::observed(4.0);
        idle_bare.telemetry.cpu_thermal.loadavg_1m = TriState::observed(0.15);
        idle_bare.telemetry.cpu_thermal.freq_ratio_pct = TriState::observed(45.0);
        idle_bare.telemetry.cpu_thermal.thermal_throttle_events = TriState::observed(0);
        idle_bare.recompute_findings();
        assert!(
            !idle_bare
                .findings
                .iter()
                .any(|f| f.rule_id == "ATTR-DEDICATED-FREQ-THERMAL"),
            "idle P-state downclocking must not emit a warning"
        );

        let mut loaded_bare = sample_report(VirtKind::DedicatedBareMetal);
        loaded_bare.telemetry.cpu_thermal.cpu_busy_pct = TriState::observed(72.0);
        loaded_bare.telemetry.cpu_thermal.freq_ratio_pct = TriState::observed(58.0);
        loaded_bare.telemetry.cpu_thermal.thermal_throttle_events = TriState::observed(0);
        loaded_bare.recompute_findings();
        assert!(
            loaded_bare
                .findings
                .iter()
                .any(|f| f.rule_id == "ATTR-DEDICATED-FREQ-THERMAL")
        );
    }

    #[test]
    fn masked_lxc_psi_emits_honest_boundary_notice_not_fake_zero() {
        let mut lxc = sample_report(VirtKind::Lxc);
        lxc.inventory.virt.lxcfs_remount_detected = true;
        lxc.telemetry.psi.cpu_some = TriState::unsupported("/proc/pressure masked in LXC");
        lxc.recompute_findings();
        let notice = lxc
            .findings
            .iter()
            .find(|f| f.rule_id == "ATTR-OBSERVABILITY-MASKED")
            .expect("should disclose masked observability");
        assert!(notice.missing_evidence.iter().any(|m| m.contains("lxcfs")));
    }

    #[test]
    fn detects_network_fs_database_hazard() {
        let mut r = sample_report(VirtKind::Kvm);
        r.inventory.mounts.push(StorageMountInfo {
            mount_point: "/var/lib/postgresql".to_string(),
            device: "10.0.0.2:/exports/pg".to_string(),
            fs_type: "nfs4".to_string(),
            total_bytes: 100,
            avail_bytes: 50,
            inodes_total: 100,
            inodes_avail: 50,
            rotational: TriState::unknown("network"),
            is_network_or_fuse: StorageMountInfo::is_db_unsafe_fs("nfs4"),
        });
        r.recompute_findings();
        assert!(
            r.findings
                .iter()
                .any(|f| f.rule_id == "ATTR-STORAGE-NETFS-DB-HAZARD")
        );
    }

    #[test]
    fn otlp_builder_omits_unobserved_balloon_and_loadavg_and_encodes_int64_as_strings() {
        let mut r = sample_report(VirtKind::Kvm);
        r.telemetry.cpu_thermal.loadavg_1m = TriState::unknown("/proc/loadavg masked");
        r.telemetry.cpu_thermal.loadavg_5m = TriState::unknown("/proc/loadavg masked");
        r.telemetry.cpu_thermal.loadavg_15m = TriState::unknown("/proc/loadavg masked");

        let payload = build_otlp_metrics_payload(&r);
        let metrics = payload["resourceMetrics"][0]["scopeMetrics"][0]["metrics"]
            .as_array()
            .unwrap();
        assert!(
            !metrics
                .iter()
                .any(|m| m["name"] == "baric.vm.balloon.net_mib")
        );
        assert!(
            !metrics.iter().any(|m| m["name"]
                .as_str()
                .unwrap_or("")
                .starts_with("system.cpu.load_average.")),
            "unavailable loadavg must never be exported as synthetic zero"
        );
        let cpu_cnt = metrics
            .iter()
            .find(|m| m["name"] == "system.cpu.logical.count")
            .unwrap();
        assert_eq!(
            cpu_cnt["gauge"]["dataPoints"][0]["asInt"].as_str(),
            Some("4")
        );
    }

    #[test]
    fn hypervisor_steal_finding_preserves_missing_cgroup_and_psi_without_fabricated_zeros() {
        let mut r = sample_report(VirtKind::Kvm);
        r.telemetry.cpu_thermal.cpu_steal_pct = TriState::observed(22.0);
        r.telemetry.cgroup.cpu_throttled_pct =
            TriState::unsupported("cgroup v2 cpu.stat unavailable");
        r.telemetry.psi.cpu_some = TriState::unsupported("/proc/pressure/cpu unavailable");
        r.recompute_findings();

        let steal_finding = r
            .findings
            .iter()
            .find(|f| f.rule_id == "ATTR-HYPERVISOR-CPU-STEAL")
            .expect("steal finding must fire");
        assert!(
            !steal_finding
                .observed_evidence
                .iter()
                .any(|e| e.contains("0.0%")),
            "must never fabricate 0.0% for unavailable counters: {:?}",
            steal_finding.observed_evidence
        );
        assert_eq!(steal_finding.missing_evidence.len(), 2);
    }

    #[test]
    fn missing_swap_in_meminfo_omits_otlp_paging_and_suppresses_false_no_swap_finding() {
        let mut r = sample_report(VirtKind::Kvm);
        r.inventory.memory.mem_total_kib = TriState::observed(1024 * 1024);
        r.inventory.memory.swap_total_kib = TriState::unknown("SwapTotal absent in /proc/meminfo");
        r.inventory.memory.swap_free_kib = TriState::unknown("SwapFree absent in /proc/meminfo");
        r.inventory.memory.zram_devices_present = false;
        r.recompute_findings();

        assert!(
            !r.findings
                .iter()
                .any(|f| f.rule_id == "ATTR-MEM-NO-SWAP-GUARD"),
            "must not diagnose zero-swap host when swap counters were unobserved"
        );

        let payload = build_otlp_metrics_payload(&r);
        let metrics = payload["resourceMetrics"][0]["scopeMetrics"][0]["metrics"]
            .as_array()
            .unwrap();
        assert!(!metrics.iter().any(|m| m["name"] == "system.paging.usage"));
    }

    #[test]
    fn otlp_finding_logs_preserve_missing_evidence_qualifiers() {
        let mut r = sample_report(VirtKind::Kvm);
        r.telemetry.cpu_thermal.cpu_steal_pct = TriState::observed(22.0);
        r.telemetry.cgroup.cpu_throttled_pct =
            TriState::unsupported("cgroup v2 cpu.stat unavailable");
        r.recompute_findings();

        let logs = build_otlp_logs_payload(&r);
        let records = logs["resourceLogs"][0]["scopeLogs"][0]["logRecords"]
            .as_array()
            .unwrap();
        let steal_rec = records
            .iter()
            .find(|rec| {
                rec["attributes"].as_array().unwrap().iter().any(|kv| {
                    kv["key"] == "baric.rule_id"
                        && kv["value"]["stringValue"] == "ATTR-HYPERVISOR-CPU-STEAL"
                })
            })
            .expect("steal finding log record must exist");
        let attrs = steal_rec["attributes"].as_array().unwrap();
        assert!(
            attrs
                .iter()
                .any(|kv| kv["key"] == "baric.evidence_complete"
                    && kv["value"]["boolValue"] == false)
        );
        assert!(attrs.iter().any(|kv| {
            kv["key"] == "baric.missing_evidence"
                && kv["value"]["stringValue"]
                    .as_str()
                    .unwrap_or("")
                    .contains("local cgroup quota absence unverified")
        }));
    }

    #[test]
    fn combo_stack_detects_cumulative_ram_exhaustion_and_marks_unmeasured_benchmarks_conditional() {
        let arch_toml = r#"
schema_version = "archetypes.v1"
[[archetypes]]
archetype = "password_and_identity"
title = "Password & Identity"
summary = "Vaults & SSO"
primary_bottleneck = "SQLite fsync & RAM"
max_fdatasync_p99_ms = 35.0
max_cpu_steal_pct = 20.0
min_sustained_retention_ratio = 0.65
"#;
        let cat_toml = r#"
schema_version = "catalog.v1"
[[apps]]
slug = "vaultwarden"
display_name = "Vaultwarden"
archetype = "password_and_identity"
category = "Password Managers"
upstream_repo = "https://github.com/dani-garcia/vaultwarden"
popularity_tier = "tier_1_ubiquitous"
idle_ram_mib = 55
burst_ram_mib = 140
recommended_ram_mib = 256
min_vcpus = 1
min_disk_gib = 2
uses_transactional_db = true
vps_pitfall = "Back up SQLite db via `.backup`, never raw cp while active."

[[apps]]
slug = "authentik"
display_name = "Authentik"
archetype = "password_and_identity"
category = "Identity & SSO"
upstream_repo = "https://github.com/goauthentik/authentik"
popularity_tier = "tier_1_ubiquitous"
idle_ram_mib = 850
burst_ram_mib = 1500
recommended_ram_mib = 2048
min_vcpus = 2
min_disk_gib = 10
uses_transactional_db = true
vps_pitfall = "Python worker + Postgres + Redis easily OOMs <=1GB VPSes; consider Pocket ID or Authelia."
"#;
        let cat = SelfHostedCatalog::from_toml_strs(arch_toml, cat_toml).unwrap();
        let mut tiny_1g = sample_report(VirtKind::Kvm);
        tiny_1g.inventory.memory.mem_total_kib = TriState::observed(1024 * 1024);
        tiny_1g.inventory.memory.swap_total_kib = TriState::observed(0);
        tiny_1g.inventory.memory.zram_devices_present = false;

        let vw_passive = evaluate_combo_stack(&tiny_1g, &["vaultwarden"], &cat).unwrap();
        assert_eq!(vw_passive.overall_status, FitStatus::Conditional);

        tiny_1g.benchmarks = Some(BenchmarkSuiteResult {
            wdl_compute: Some(WdlComputeBench {
                memcpy_mib_s: 9_800.0,
                keyed_hash_mib_s: 6_400.0,
                lz_compress_mib_s: 1_150.0,
                chacha20_mib_s: 920.0,
            }),
            tx_storage: Some(TxStorageBench {
                fdatasync_4k: LatencyPercentiles::from_samples_us(vec![1_800; 16]),
                sync_writes_per_sec: 550.0,
                rand_read_4k_qd1: LatencyPercentiles::from_samples_us(vec![200; 16]),
                read_io_mode: DirectIoMode::ODirect,
                read_under_write_4k_qd1: Some(LatencyPercentiles::from_samples_us(vec![450; 16])),
                read_p99_interference_ratio: Some(2.25),
                qos_ceiling: None,
                ..Default::default()
            }),
            vfs_meta: None,
            bundler_burst: None,
            edge_tls_static: None,
            sustained_burst: Some(SustainedBurstBench {
                disk_burst_mib_s: 320.0,
                disk_sustained_mib_s: 290.0,
                disk_retention_ratio: 0.90,
                cpu_burst_mops_s: 450.0,
                cpu_sustained_mops_s: 430.0,
                cpu_retention_ratio: 0.95,
                disk_burst_elapsed_us: None,
                disk_sustained_elapsed_us: None,
                cpu_burst_elapsed_us: None,
                cpu_sustained_elapsed_us: None,
                budget_truncated: false,
            }),
            sched_jitter: None,
            media: None,
            net_path: None,
            baricbench: None,
            primitive_errors: vec![],
            receipt: ResourceBudgetReceipt {
                wall_time_ms: 120,
                temp_disk_bytes_written: 1_048_576,
                temp_files_unlinked: true,
                outbound_net_bytes_est: 0,
                peak_rss_kib: 4096,
                inbound_ports_opened: 0,
                circuit_breaker_tripped: None,
                execution_digest: None,
                ..Default::default()
            },
            ..Default::default()
        });
        let vw_measured = evaluate_combo_stack(&tiny_1g, &["vaultwarden"], &cat).unwrap();
        assert_eq!(vw_measured.overall_status, FitStatus::Ready);

        let overloaded =
            evaluate_combo_stack(&tiny_1g, &["vaultwarden", "authentik"], &cat).unwrap();
        assert_eq!(overloaded.overall_status, FitStatus::Incompatible);
    }

    #[test]
    fn enforces_cgroup_ram_and_cpu_limits_and_rejects_sub_1gib_free_disk() {
        let cat = SelfHostedCatalog::embedded().unwrap();

        let mut capped = sample_report(VirtKind::Lxc);
        capped.inventory.cpu.logical_cores = 8;
        capped.inventory.memory.mem_total_kib = TriState::observed(32 * 1024 * 1024);
        capped.inventory.memory.swap_total_kib = TriState::observed(4 * 1024 * 1024);
        capped.telemetry.cgroup.memory_max_bytes = TriState::observed(Some(1024 * 1024 * 1024));
        capped.telemetry.cgroup.cpu_quota_cores = TriState::observed(Some(1.0));

        let authentik = cat.find_app("authentik").unwrap();
        let auth_verdict =
            evaluate_app_fit(&capped, authentik, cat.archetypes.get(&authentik.archetype));
        assert_eq!(auth_verdict.status, FitStatus::Incompatible);

        let stack_verdict =
            evaluate_combo_stack(&capped, &["caddy", "nextcloud-aio", "paperless-ngx"], &cat)
                .unwrap();
        assert_eq!(stack_verdict.host_ram_mib, 1024);
        assert_eq!(stack_verdict.host_swap_mib, 0);
        assert_eq!(stack_verdict.overall_status, FitStatus::Incompatible);

        let mut almost_full_disk = sample_report(VirtKind::Kvm);
        almost_full_disk.inventory.mounts[0].total_bytes = 40 * 1024 * 1024 * 1024;
        almost_full_disk.inventory.mounts[0].avail_bytes = 900 * 1024 * 1024;
        let vw = cat.find_app("vaultwarden").unwrap();
        let vw_disk_verdict =
            evaluate_app_fit(&almost_full_disk, vw, cat.archetypes.get(&vw.archetype));
        assert_eq!(vw_disk_verdict.status, FitStatus::Incompatible);
    }

    #[test]
    fn embedded_awesome_selfhosted_catalog_validates_all_46_apps_and_10_archetypes() {
        let cat = SelfHostedCatalog::embedded().expect("embedded catalog TOMLs must parse cleanly");
        assert_eq!(cat.archetypes.len(), 10);
        assert!(cat.apps.len() >= 45);
    }

    #[test]
    fn storage_write_interference_triggers_finding_and_exports_wdl_and_interference_otlp_metrics() {
        let mut r = sample_report(VirtKind::Kvm);
        r.telemetry.psi.io_full = TriState::unsupported("/proc/pressure/io masked");
        r.benchmarks = Some(BenchmarkSuiteResult {
            wdl_compute: Some(WdlComputeBench {
                memcpy_mib_s: 11_200.0,
                keyed_hash_mib_s: 7_100.0,
                lz_compress_mib_s: 1_320.0,
                chacha20_mib_s: 1_050.0,
            }),
            tx_storage: Some(TxStorageBench {
                fdatasync_4k: LatencyPercentiles::from_samples_us(vec![4_000; 16]),
                sync_writes_per_sec: 250.0,
                rand_read_4k_qd1: LatencyPercentiles::from_samples_us(vec![800; 16]),
                read_io_mode: DirectIoMode::ODirect,
                read_under_write_4k_qd1: Some(LatencyPercentiles::from_samples_us(vec![
                    24_000;
                    16
                ])),
                read_p99_interference_ratio: Some(30.0),
                ruw_audit: Some(RuwOverlapAuditV1 {
                    eligible_overlapping_reads: 16,
                    excluded_non_overlapping_reads: 0,
                    completed_sync_writes_in_window: 3,
                    inflight_sync_writes_at_close: 0,
                    failed_sync_writes: 0,
                    synced_bytes_in_window: 12_288,
                    idle_read_p99_us: 800,
                    loaded_read_p99_us: Some(24_000),
                    writer_exit_reason: "completed".to_string(),
                    overlap_verified: true,
                    exclusion_reasons: vec![],
                }),
                qos_ceiling: None,
                ..Default::default()
            }),
            vfs_meta: None,
            bundler_burst: None,
            edge_tls_static: None,
            sustained_burst: None,
            sched_jitter: None,
            media: None,
            net_path: None,
            baricbench: None,
            primitive_errors: vec![],
            receipt: ResourceBudgetReceipt {
                wall_time_ms: 150,
                temp_disk_bytes_written: 2_097_152,
                temp_files_unlinked: true,
                outbound_net_bytes_est: 0,
                peak_rss_kib: 8192,
                inbound_ports_opened: 0,
                circuit_breaker_tripped: None,
                execution_digest: None,
                ..Default::default()
            },
            ..Default::default()
        });
        r.recompute_findings();

        let f = r
            .findings
            .iter()
            .find(|x| x.rule_id == "ATTR-STORAGE-WRITE-INTERFERENCE")
            .expect("interference rule must fire on 24ms / 30x read stall");
        assert_eq!(f.severity, FindingSeverity::Critical);
        assert!(f.missing_evidence.iter().any(|m| m.contains("psi.io_full")));

        let metrics_payload = build_otlp_metrics_payload(&r);
        let metrics = metrics_payload["resourceMetrics"][0]["scopeMetrics"][0]["metrics"]
            .as_array()
            .unwrap();
        assert!(
            metrics
                .iter()
                .any(|m| m["name"] == "baric.bench.wdl.throughput_mib_s")
        );
        assert!(
            metrics
                .iter()
                .any(|m| m["name"] == "baric.bench.tx_storage.read_interference_ratio")
        );
    }

    #[test]
    fn reddit_anon_classifier_distinguishes_valid_json_snooserv_403_html_wall_and_private_json_403()
    {
        let valid_json = WireHttpObservation {
            status_code: Some(200),
            content_type: Some("application/json; charset=UTF-8".to_string()),
            server_header: Some("snooserv".to_string()),
            ratelimit_remaining: Some("9.0".to_string()),
            body_snippet:
                r#"{"kind": "t5", "data": {"display_name": "selfhosted", "subscribers": 480000}}"#
                    .to_string(),
            transport_error: None,
            latency_us: Some(42_000),
            body_coverage: Some(net_measure::BodyCoverage::Complete),
            ..Default::default()
        };
        assert_eq!(
            classify_reddit_anon_http(&valid_json),
            RedditAnonVerdict::AllowedAnonymousJson
        );

        let snooserv_block = WireHttpObservation {
            status_code: Some(403),
            content_type: Some("text/html; charset=UTF-8".to_string()),
            server_header: Some("snooserv".to_string()),
            ratelimit_remaining: None,
            body_snippet: "<html><head><title>Blocked</title></head><body><h1>whoa there, pardner!</h1><p>You've been blocked by network security. To continue, log in to your Reddit account or use developer token.</p></body></html>".to_string(),
            transport_error: None,
            latency_us: Some(18_000),
            body_coverage: Some(net_measure::BodyCoverage::Complete),
            ..Default::default()
        };
        assert!(matches!(
            classify_reddit_anon_http(&snooserv_block),
            RedditAnonVerdict::BlockedNetworkSecurityOAuthRequired { .. }
        ));

        // HTML login interstitial returning HTTP 200 must NEVER false-positive as AllowedAnonymousJson!
        let html_200_wall = WireHttpObservation {
            status_code: Some(200),
            content_type: Some("text/html; charset=utf-8".to_string()),
            server_header: Some("snooserv".to_string()),
            ratelimit_remaining: None,
            body_snippet: "<!DOCTYPE html><html><body>Log in to continue</body></html>".to_string(),
            transport_error: None,
            latency_us: Some(25_000),
            body_coverage: Some(net_measure::BodyCoverage::Complete),
            ..Default::default()
        };
        assert!(matches!(
            classify_reddit_anon_http(&html_200_wall),
            RedditAnonVerdict::UnexpectedResponse {
                status_code: 200,
                ..
            }
        ));

        // Application-level JSON 403 (`{"reason":"private","error":403}`) must NOT be misclassified as ASN block!
        let private_sub_403 = WireHttpObservation {
            status_code: Some(403),
            content_type: Some("application/json; charset=UTF-8".to_string()),
            server_header: Some("snooserv".to_string()),
            ratelimit_remaining: None,
            body_snippet: r#"{"reason": "private", "message": "Forbidden", "error": 403}"#
                .to_string(),
            transport_error: None,
            latency_us: Some(20_000),
            body_coverage: Some(net_measure::BodyCoverage::Complete),
            ..Default::default()
        };
        assert!(matches!(
            classify_reddit_anon_http(&private_sub_403),
            RedditAnonVerdict::UnexpectedResponse {
                status_code: 403,
                ..
            }
        ));
    }

    #[test]
    fn gemini_api_and_cn_return_route_classifiers_enforce_exact_protocol_signatures() {
        let supported_403 = WireHttpObservation {
            status_code: Some(403),
            content_type: Some("application/json; charset=UTF-8".to_string()),
            server_header: Some("ESF".to_string()),
            ratelimit_remaining: None,
            body_snippet: r#"{"error":{"code":403,"message":"Method doesn't allow unregistered callers (callers without established identity). Please use API Key or other form of API consumer identity to call this API.","status":"PERMISSION_DENIED"}}"#.to_string(),
            transport_error: None,
            latency_us: Some(30_000),
            body_coverage: Some(net_measure::BodyCoverage::Complete),
            ..Default::default()
        };
        assert_eq!(
            classify_gemini_api_http(&supported_403),
            GeminiApiVerdict::AuthGateReachedRegionUnverified
        );

        // Middlebox HTML 403 must NOT false-positive as RegionSupported!
        let middlebox_403 = WireHttpObservation {
            status_code: Some(403),
            content_type: Some("text/html".to_string()),
            server_header: Some("squid".to_string()),
            ratelimit_remaining: None,
            body_snippet: "<html><body>403 Forbidden by proxy</body></html>".to_string(),
            transport_error: None,
            latency_us: Some(5_000),
            body_coverage: Some(net_measure::BodyCoverage::Complete),
            ..Default::default()
        };
        assert!(matches!(
            classify_gemini_api_http(&middlebox_403),
            GeminiApiVerdict::UnexpectedResponse {
                status_code: 403,
                ..
            }
        ));

        let eea_billing = WireHttpObservation {
            status_code: Some(400),
            content_type: Some("application/json; charset=UTF-8".to_string()),
            server_header: Some("ESF".to_string()),
            ratelimit_remaining: None,
            body_snippet: r#"{"error":{"code":400,"message":"User location is not supported for the API use without a billing account linked.","status":"FAILED_PRECONDITION"}}"#.to_string(),
            transport_error: None,
            latency_us: Some(28_000),
            body_coverage: Some(net_measure::BodyCoverage::Complete),
            ..Default::default()
        };
        assert_eq!(
            classify_gemini_api_http(&eea_billing),
            GeminiApiVerdict::PaidBillingRequiredRegion
        );

        let hard_geo_block = WireHttpObservation {
            status_code: Some(400),
            content_type: Some("application/json; charset=UTF-8".to_string()),
            server_header: Some("ESF".to_string()),
            ratelimit_remaining: None,
            body_snippet: r#"{"error":{"code":400,"message":"User location is not supported for the API use.","status":"FAILED_PRECONDITION"}}"#.to_string(),
            transport_error: None,
            latency_us: Some(28_000),
            body_coverage: Some(net_measure::BodyCoverage::Complete),
            ..Default::default()
        };
        assert_eq!(
            classify_gemini_api_http(&hard_geo_block),
            GeminiApiVerdict::UnsupportedRegionOrFlaggedIp
        );

        let dual = synthesize_gemini_dual_stack(
            Some(FamilyEndpointProbe {
                family: IpFamily::Ipv4,
                latency_us: Some(30_000),
                http_status: Some(403),
                verdict: GeminiApiVerdict::RegionSupported,
                header_latency_us: None,
                total_body_latency_us: None,
                evidence: None,
            }),
            Some(FamilyEndpointProbe {
                family: IpFamily::Ipv6,
                latency_us: Some(35_000),
                http_status: Some(400),
                verdict: GeminiApiVerdict::UnsupportedRegionOrFlaggedIp,
                header_latency_us: None,
                total_body_latency_us: None,
                evidence: None,
            }),
        );
        assert!(
            dual.split_stack_hint
                .as_deref()
                .unwrap_or("")
                .contains("gai.conf")
        );

        // China Telecom CN2 GIA vs CN2 GT vs filtered unknown
        let gia_hops = vec![
            RouteHopObservation {
                ttl: 1,
                hop_ip: Some("198.51.100.1".to_string()),
                rtt_us: Some(500),
                asn: None,
            },
            RouteHopObservation {
                ttl: 7,
                hop_ip: Some("59.43.246.9".to_string()),
                rtt_us: Some(138_000),
                asn: None,
            },
        ];
        assert_eq!(
            classify_cn_return_hops(CnCarrier::ChinaTelecom, &gia_hops)
                .as_observed()
                .unwrap()
                .tier,
            CnRouteTier::Cn2Gia
        );

        let gt_hops = vec![
            RouteHopObservation {
                ttl: 6,
                hop_ip: Some("202.97.94.1".to_string()),
                rtt_us: Some(150_000),
                asn: None,
            },
            RouteHopObservation {
                ttl: 8,
                hop_ip: Some("59.43.130.2".to_string()),
                rtt_us: Some(165_000),
                asn: None,
            },
        ];
        assert_eq!(
            classify_cn_return_hops(CnCarrier::ChinaTelecom, &gt_hops)
                .as_observed()
                .unwrap()
                .tier,
            CnRouteTier::Cn2Gt
        );

        let filtered_hops = vec![RouteHopObservation {
            ttl: 1,
            hop_ip: Some("198.51.100.1".to_string()),
            rtt_us: Some(400),
            asn: None,
        }];
        assert!(!classify_cn_return_hops(CnCarrier::ChinaUnicom, &filtered_hops).is_observed());
    }

    #[test]
    fn synthesize_bundle_excludes_stale_pre_reboot_benchmarks_from_latest_report() {
        let rep = sample_report(VirtKind::Kvm);
        let old_bench = BenchmarkSuiteResult {
            wdl_compute: None,
            tx_storage: Some(TxStorageBench {
                fdatasync_4k: LatencyPercentiles::from_samples_us(vec![45_000; 16]),
                sync_writes_per_sec: 22.0,
                rand_read_4k_qd1: LatencyPercentiles::from_samples_us(vec![500; 16]),
                read_io_mode: DirectIoMode::ODirect,
                read_under_write_4k_qd1: None,
                read_p99_interference_ratio: None,
                qos_ceiling: None,
                ..Default::default()
            }),
            vfs_meta: None,
            bundler_burst: None,
            edge_tls_static: None,
            sustained_burst: None,
            sched_jitter: None,
            media: None,
            net_path: None,
            baricbench: None,
            primitive_errors: vec![],
            receipt: ResourceBudgetReceipt {
                wall_time_ms: 100,
                temp_disk_bytes_written: 65536,
                temp_files_unlinked: true,
                outbound_net_bytes_est: 0,
                peak_rss_kib: 4096,
                inbound_ports_opened: 0,
                circuit_breaker_tripped: None,
                execution_digest: None,
                ..Default::default()
            },
            ..Default::default()
        };

        let frames = vec![
            JournalFrameV1::new(
                "resize-session",
                1,
                1_765_000_000,
                "node-1",
                Some("boot-old".to_string()),
                JournalFramePayloadV1::InventorySnapshot(rep.inventory.clone()),
            ),
            JournalFrameV1::new(
                "resize-session",
                2,
                1_765_000_060,
                "node-1",
                Some("boot-old".to_string()),
                JournalFramePayloadV1::BenchmarkSweep {
                    telemetry: rep.telemetry.clone(),
                    benchmarks: old_bench,
                },
            ),
            JournalFrameV1::new(
                "resize-session",
                3,
                1_765_010_000,
                "node-1",
                Some("boot-new-after-resize".to_string()),
                JournalFramePayloadV1::InventorySnapshot(rep.inventory.clone()),
            ),
            JournalFrameV1::new(
                "resize-session",
                4,
                1_765_010_060,
                "node-1",
                Some("boot-new-after-resize".to_string()),
                JournalFramePayloadV1::PressureSample(rep.telemetry),
            ),
        ];

        let bundle =
            synthesize_bundle_from_frames("resize-session", 1_765_010_100, None, &frames).unwrap();
        assert_eq!(
            bundle.watch_summary.sweep_samples, 1,
            "historical sweep retained in longitudinal summary"
        );
        assert!(
            bundle.latest_report.benchmarks.is_none(),
            "stale pre-reboot benchmark must not pollute post-reboot latest_report"
        );
    }

    #[test]
    fn protocol_synthesizes_evening_peak_degradation_and_deterministic_fnv64_digest() {
        let base_rep = sample_report(VirtKind::Kvm);
        let fp = HostFingerprintV1::new(
            "tokyo-kvm-1",
            Some("boot-1111".to_string()),
            1_765_000_000,
            base_rep.inventory.clone(),
        );

        let mut daytime_tel = base_rep.telemetry.clone();
        daytime_tel.cpu_thermal.cpu_steal_pct = TriState::observed(1.2);
        let mut evening_tel = base_rep.telemetry.clone();
        evening_tel.cpu_thermal.cpu_steal_pct = TriState::observed(24.5);

        let frames = vec![
            JournalFrameV1::new(
                "evening-watch",
                1,
                1_765_010_000,
                "tokyo-kvm-1",
                Some("boot-1111".to_string()),
                JournalFramePayloadV1::PressureSample(daytime_tel.clone()),
            ),
            JournalFrameV1::new(
                "evening-watch",
                2,
                1_765_020_000,
                "tokyo-kvm-1",
                Some("boot-1111".to_string()),
                JournalFramePayloadV1::PressureSample(daytime_tel),
            ),
            JournalFrameV1::new(
                "evening-watch",
                3,
                1_765_040_000,
                "tokyo-kvm-1",
                Some("boot-1111".to_string()),
                JournalFramePayloadV1::PressureSample(evening_tel),
            ),
        ];

        let b1 = synthesize_bundle_from_frames(
            "evening-watch",
            1_765_040_100,
            Some(fp.clone()),
            &frames,
        )
        .unwrap();
        let b2 = synthesize_bundle_from_frames("evening-watch", 1_765_040_100, Some(fp), &frames)
            .unwrap();

        assert_eq!(b1.schema_version, "baric.bundle.v1");
        assert_eq!(b1.bundle_digest_fnv64.len(), 16);
        assert_eq!(b1.bundle_digest_fnv64, b2.bundle_digest_fnv64);
        assert!(
            b1.longitudinal_findings
                .iter()
                .any(|f| f.rule_id == "ATTR-WATCH-EVENING-DEGRADATION")
        );
        assert!(
            b1.latest_report
                .findings
                .iter()
                .any(|f| f.rule_id == "ATTR-WATCH-EVENING-DEGRADATION"),
            "longitudinal findings must project into latest_report for OTLP log export"
        );
    }

    #[test]
    fn feature_flag_registry_enforces_volatile_defaults_kill_switch_and_cli_precedence() {
        let mut ff = FeatureFlagSet::defaults();
        assert!(ff.is_enabled(FeatureFlagId::NetRedditAnon));
        assert!(ff.is_enabled(FeatureFlagId::BenchWdlCompute));
        assert!(ff.is_enabled(FeatureFlagId::BenchVfsMeta));
        assert!(ff.is_enabled(FeatureFlagId::BenchBundlerBurst));
        assert!(ff.is_enabled(FeatureFlagId::BenchStorageQos));
        assert!(ff.is_enabled(FeatureFlagId::NetAiApis));
        assert!(
            !ff.is_enabled(FeatureFlagId::NetYoutubeInnertube),
            "volatile_upstream flags must default to OFF"
        );

        // Apply manifest enabling youtube_innertube, but also placing a kill_switch on it
        let mut manifest = FlagManifestV1::default_template(1_765_050_000);
        manifest
            .overrides
            .insert("net.youtube_innertube".to_string(), true);
        manifest
            .kill_switches
            .push("net.youtube_innertube".to_string());
        ff.apply_manifest(&manifest).unwrap();
        assert!(!ff.is_enabled(FeatureFlagId::NetYoutubeInnertube));
        assert_eq!(
            ff.source_of(FeatureFlagId::NetYoutubeInnertube),
            FlagSource::KillSwitch
        );

        // Ambient BARIC_FF env must NOT bypass an active manifest kill_switch
        ff.apply_expr(
            "+net.youtube_innertube,-net.cn_return_hops",
            FlagSource::Env,
        )
        .unwrap();
        assert!(
            !ff.is_enabled(FeatureFlagId::NetYoutubeInnertube),
            "ambient BARIC_FF must respect active kill_switch"
        );
        assert!(!ff.is_enabled(FeatureFlagId::NetCnReturnHops));

        // Explicit CLI --ff overrides kill_switch for intentional interactive diagnosis
        ff.apply_expr("+net.youtube_innertube", FlagSource::Cli)
            .unwrap();
        assert!(ff.is_enabled(FeatureFlagId::NetYoutubeInnertube));
        assert_eq!(
            ff.source_of(FeatureFlagId::NetYoutubeInnertube),
            FlagSource::Cli
        );
    }

    #[test]
    fn youtube_innertube_classifier_handles_truncated_16k_ok_bot_wall_and_schema_drift() {
        // 1. Truncated 16 KiB HTTP 200 payload where streamingData was cut mid-JSON
        let truncated_ok = WireHttpObservation {
            status_code: Some(200),
            content_type: Some("application/json; charset=UTF-8".to_string()),
            server_header: Some("ESF".to_string()),
            ratelimit_remaining: None,
            body_snippet: r#"{"responseContext":{"visitorData":"abc"},"playabilityStatus":{"status":"OK","playableInEmbed":true},"streamingData":{"expiresInSeconds":"21540","formats":[{"itag":18,"url":"https://rr1---sn-truncated"#.to_string(),
            transport_error: None,
            latency_us: Some(180_000),
            body_coverage: Some(net_measure::BodyCoverage::PrefixOnly),
            body_interrupted: false,
            ..Default::default()
        };
        assert_eq!(
            classify_youtube_innertube_http(&truncated_ok),
            YoutubeInnertubeVerdict::PlayabilityOk
        );

        // 2. Datacenter IP bot check (LOGIN_REQUIRED + "Sign in to confirm you're not a bot")
        let bot_wall = WireHttpObservation {
            status_code: Some(200),
            content_type: Some("application/json; charset=UTF-8".to_string()),
            server_header: Some("ESF".to_string()),
            ratelimit_remaining: None,
            body_snippet: r#"{"playabilityStatus":{"status":"LOGIN_REQUIRED","reason":"Sign in to confirm you’re not a bot","errorScreen":{}}}"#.to_string(),
            transport_error: None,
            latency_us: Some(140_000),
            body_coverage: Some(net_measure::BodyCoverage::Complete),
            ..Default::default()
        };
        assert!(matches!(
            classify_youtube_innertube_http(&bot_wall),
            YoutubeInnertubeVerdict::BotCheckLoginRequired { .. }
        ));

        // 3. Upstream schema drift degrades safely without panic or false OK
        let drifted = WireHttpObservation {
            status_code: Some(200),
            content_type: Some("application/json".to_string()),
            server_header: Some("ESF".to_string()),
            ratelimit_remaining: None,
            body_snippet: r#"{"unexpectedFutureRoot":{"v2":true}}"#.to_string(),
            transport_error: None,
            latency_us: Some(90_000),
            body_coverage: Some(net_measure::BodyCoverage::Complete),
            ..Default::default()
        };
        assert!(matches!(
            classify_youtube_innertube_http(&drifted),
            YoutubeInnertubeVerdict::UpstreamSchemaChanged { .. }
        ));
    }

    #[test]
    fn disk_capacity_excludes_tmpfs_and_ephemeral_mounts_in_app_and_stack_fit() {
        let catalog = SelfHostedCatalog::embedded().unwrap();
        let vw = catalog.find_app("vaultwarden").unwrap();
        let rule = catalog.archetypes.get(&vw.archetype);

        let mut r = sample_report(VirtKind::Kvm);
        // Nearly full persistent root (900 MiB free < Vaultwarden's min_disk_gib), plus an 8 GiB tmpfs at /tmp
        r.inventory.mounts = vec![
            StorageMountInfo {
                mount_point: "/".to_string(),
                device: "/dev/vda1".to_string(),
                fs_type: "ext4".to_string(),
                total_bytes: 20 * 1024 * 1024 * 1024,
                avail_bytes: 900 * 1024 * 1024,
                inodes_total: 1_000_000,
                inodes_avail: 900_000,
                rotational: TriState::observed(false),
                is_network_or_fuse: false,
            },
            StorageMountInfo {
                mount_point: "/tmp".to_string(),
                device: "tmpfs".to_string(),
                fs_type: "tmpfs".to_string(),
                total_bytes: 8 * 1024 * 1024 * 1024,
                avail_bytes: 8 * 1024 * 1024 * 1024,
                inodes_total: 500_000,
                inodes_avail: 499_000,
                rotational: TriState::unknown("tmpfs"),
                is_network_or_fuse: false,
            },
        ];

        let verdict = evaluate_app_fit(&r, vw, rule);
        assert_eq!(
            verdict.status,
            FitStatus::Incompatible,
            "tmpfs free space must never satisfy persistent app disk requirements"
        );

        let stack = evaluate_combo_stack(&r, &["vaultwarden"], &catalog).unwrap();
        assert_eq!(stack.overall_status, FitStatus::Incompatible);
    }

    #[test]
    fn netfs_db_rejection_ignores_var_backups_and_respects_local_var_lib_override() {
        let catalog = SelfHostedCatalog::embedded().unwrap();
        let vw = catalog.find_app("vaultwarden").unwrap();
        let rule = catalog.archetypes.get(&vw.archetype);

        let with_clean_bench = |mut rep: EvidenceReport| -> EvidenceReport {
            rep.benchmarks = Some(BenchmarkSuiteResult {
                wdl_compute: None,
                tx_storage: Some(TxStorageBench {
                    fdatasync_4k: LatencyPercentiles::from_samples_us(vec![1_500; 16]),
                    sync_writes_per_sec: 600.0,
                    rand_read_4k_qd1: LatencyPercentiles::from_samples_us(vec![180; 16]),
                    read_io_mode: DirectIoMode::ODirect,
                    read_under_write_4k_qd1: Some(LatencyPercentiles::from_samples_us(vec![
                        320;
                        16
                    ])),
                    read_p99_interference_ratio: Some(1.7),
                    qos_ceiling: None,
                    ..Default::default()
                }),
                vfs_meta: None,
                bundler_burst: None,
                edge_tls_static: None,
                sustained_burst: Some(SustainedBurstBench {
                    disk_burst_mib_s: 300.0,
                    disk_sustained_mib_s: 280.0,
                    disk_retention_ratio: 0.93,
                    cpu_burst_mops_s: 420.0,
                    cpu_sustained_mops_s: 405.0,
                    cpu_retention_ratio: 0.96,
                    disk_burst_elapsed_us: None,
                    disk_sustained_elapsed_us: None,
                    cpu_burst_elapsed_us: None,
                    cpu_sustained_elapsed_us: None,
                    budget_truncated: false,
                }),
                sched_jitter: Some(SchedJitterBench {
                    concurrency_threads: 2,
                    single_thread_jitter: LatencyPercentiles::from_samples_us(vec![60; 16]),
                    multi_thread_jitter: LatencyPercentiles::from_samples_us(vec![95; 16]),
                    observed_steal_pct: Some(0.2),
                    cgroup_throttled_delta: Some(0),
                }),
                media: None,
                net_path: None,
                baricbench: None,
                primitive_errors: vec![],
                receipt: ResourceBudgetReceipt {
                    wall_time_ms: 100,
                    temp_disk_bytes_written: 1048576,
                    temp_files_unlinked: true,
                    outbound_net_bytes_est: 0,
                    peak_rss_kib: 4096,
                    inbound_ports_opened: 0,
                    circuit_breaker_tripped: None,
                    execution_digest: None,
                    ..Default::default()
                },
                ..Default::default()
            });
            rep
        };

        // Case 1: Local ext4 root + NFS backup mount at /var/backups and /variable -> Ready, 0 netfs findings
        let mut r = with_clean_bench(sample_report(VirtKind::Kvm));
        r.inventory.mounts.push(StorageMountInfo {
            mount_point: "/var/backups".to_string(),
            device: "10.0.0.9:/backups".to_string(),
            fs_type: "nfs4".to_string(),
            total_bytes: 100 * 1024 * 1024 * 1024,
            avail_bytes: 80 * 1024 * 1024 * 1024,
            inodes_total: 1000,
            inodes_avail: 900,
            rotational: TriState::unknown("network"),
            is_network_or_fuse: true,
        });
        r.inventory.mounts.push(StorageMountInfo {
            mount_point: "/variable".to_string(),
            device: "10.0.0.9:/variable".to_string(),
            fs_type: "nfs4".to_string(),
            total_bytes: 100 * 1024 * 1024 * 1024,
            avail_bytes: 80 * 1024 * 1024 * 1024,
            inodes_total: 1000,
            inodes_avail: 900,
            rotational: TriState::unknown("network"),
            is_network_or_fuse: true,
        });
        r.recompute_findings();
        assert!(
            !r.findings
                .iter()
                .any(|f| f.rule_id == "ATTR-STORAGE-NETFS-DB-HAZARD"),
            "unrelated /var/backups or /variable NFS mount must not trigger DB hazard"
        );
        let verdict = evaluate_app_fit(&r, vw, rule);
        assert_eq!(verdict.status, FitStatus::Ready);

        // Case 2: NFS root overridden by local ext4 on /var/lib -> Ready!
        let mut r_override = with_clean_bench(sample_report(VirtKind::Kvm));
        r_override.inventory.mounts = vec![
            StorageMountInfo {
                mount_point: "/".to_string(),
                device: "10.0.0.2:/root".to_string(),
                fs_type: "nfs4".to_string(),
                total_bytes: 40 * 1024 * 1024 * 1024,
                avail_bytes: 30 * 1024 * 1024 * 1024,
                inodes_total: 1000,
                inodes_avail: 900,
                rotational: TriState::unknown("network"),
                is_network_or_fuse: true,
            },
            StorageMountInfo {
                mount_point: "/var/lib".to_string(),
                device: "/dev/nvme0n1p2".to_string(),
                fs_type: "ext4".to_string(),
                total_bytes: 60 * 1024 * 1024 * 1024,
                avail_bytes: 45 * 1024 * 1024 * 1024,
                inodes_total: 1_000_000,
                inodes_avail: 950_000,
                rotational: TriState::observed(false),
                is_network_or_fuse: false,
            },
        ];
        r_override.recompute_findings();
        assert!(
            !r_override
                .findings
                .iter()
                .any(|f| f.rule_id == "ATTR-STORAGE-NETFS-DB-HAZARD")
        );
        assert_eq!(
            evaluate_app_fit(&r_override, vw, rule).status,
            FitStatus::Ready
        );

        // Case 3: Local ext4 root + NFS secondary data mount at /srv/compose -> Conditional placement warning
        let mut r_sec = with_clean_bench(sample_report(VirtKind::Kvm));
        r_sec.inventory.mounts.push(StorageMountInfo {
            mount_point: "/srv/compose".to_string(),
            device: "10.0.0.8:/srv".to_string(),
            fs_type: "nfs4".to_string(),
            total_bytes: 100 * 1024 * 1024 * 1024,
            avail_bytes: 80 * 1024 * 1024 * 1024,
            inodes_total: 1000,
            inodes_avail: 900,
            rotational: TriState::unknown("network"),
            is_network_or_fuse: true,
        });
        let sec_verdict = evaluate_app_fit(&r_sec, vw, rule);
        assert_eq!(sec_verdict.status, FitStatus::Conditional);
        assert!(
            sec_verdict
                .reasons
                .iter()
                .any(|s| s.contains("/srv/compose"))
        );
    }

    #[test]
    fn network_only_session_synthesizes_bundle_with_explicit_unknown_pressure_and_enforces_epoch() {
        let base_rep = sample_report(VirtKind::Kvm);
        let net_rep = NetPostureReport {
            schema_version: NetPostureReport::SCHEMA_VERSION.to_string(),
            node_id: "net-node-01".to_string(),
            captured_at_unix: 1_765_100_050,
            reddit_anon: None,
            gemini_api: None,
            openai_api: None,
            chatgpt_codex: None,
            anthropic_api: None,
            youtube_innertube: None,
            http3_quic_targets: vec![],
            cn_return_routes: vec![],
            active_feature_flags: vec![],
            gated_probes: vec!["net.youtube_innertube".to_string()],
            outbound_net_bytes_est: 0,
        };
        let frames = vec![
            JournalFrameV1::new(
                "net-only-sess",
                1,
                1_765_100_000,
                "net-node-01",
                Some("boot-a".to_string()),
                JournalFramePayloadV1::InventorySnapshot(base_rep.inventory.clone()),
            ),
            JournalFrameV1::new(
                "net-only-sess",
                2,
                1_765_100_050,
                "net-node-01",
                Some("boot-a".to_string()),
                JournalFramePayloadV1::NetPosture(net_rep.clone()),
            ),
        ];

        let bundle = synthesize_bundle_from_frames("net-only-sess", 1_765_100_060, None, &frames)
            .expect("network-only session must synthesize a valid bundle");
        assert_eq!(bundle.watch_summary.pressure_samples, 0);
        assert_eq!(bundle.latest_report.telemetry.sample_window_ms, 0);
        assert!(
            bundle
                .latest_report
                .telemetry
                .psi
                .cpu_some
                .as_observed()
                .is_none()
        );
        assert!(
            bundle
                .latest_report
                .telemetry
                .cpu_thermal
                .cpu_steal_pct
                .as_observed()
                .is_none()
        );
        assert_eq!(bundle.latest_net_posture, Some(net_rep));

        // Stale pre-reboot NetPosture without any current-boot frame must still be rejected
        let stale_frames = vec![
            frames[1].clone(),
            JournalFrameV1::new(
                "net-only-sess",
                3,
                1_765_100_100,
                "net-node-01",
                Some("boot-b".to_string()),
                JournalFramePayloadV1::InventorySnapshot(base_rep.inventory),
            ),
        ];
        assert!(
            synthesize_bundle_from_frames("net-only-sess", 1_765_100_120, None, &stale_frames)
                .is_err(),
            "stale pre-reboot NetPosture without current-epoch evidence must remain rejected"
        );
    }

    #[test]
    fn baricbench_26_evaluates_reference_1000_anchor_capability_gates_and_execution_digest() {
        let mut r = sample_report(VirtKind::Kvm);
        r.inventory.runtime_sandbox = Some(RuntimeSandboxInventory {
            landlock_abi_version: TriState::observed(Some(4)),
            unprivileged_userns: TriState::observed(UserNsPosture::Allowed),
            seccomp_mode: TriState::observed(0),
            seccomp_filter_supported: TriState::observed(true),
            ptmx_accessible: TriState::observed(true),
            cgroup_pids_max: TriState::observed(None),
            cgroup_pids_current: TriState::observed(18),
            rlimit_nproc_soft: TriState::observed(Some(32_768)),
            vm_overcommit_memory: TriState::observed(0),
        });
        r.inventory.dev_limits = Some(DevLimitsInventory {
            inotify_max_user_watches: TriState::observed(524_288),
            inotify_max_user_instances: TriState::observed(512),
            aio_max_nr: TriState::observed(65_536),
        });
        r.inventory.edge_transport = Some(EdgeTransportInventory {
            udp_rmem_max_bytes: TriState::observed(8_388_608),
            udp_wmem_max_bytes: TriState::observed(8_388_608),
            udp_rmem_default_bytes: TriState::observed(212_992),
            effective_udp_rcvbuf_bytes: TriState::observed(7_500_000),
            somaxconn: TriState::observed(4_096),
            netdev_max_backlog: TriState::observed(4_096),
            ephemeral_port_span: TriState::observed(28_232),
            nf_conntrack_max: TriState::observed(262_144),
            nf_conntrack_count: TriState::observed(1_024),
        });

        let s0 = 0xB260_0000_CAFE_BEEFu64;
        let s1 = chain_execution_digest_step(s0, "wdl_compute", 11_000);
        let s2 = chain_execution_digest_step(s1, "vfs_meta", 28_000);
        assert_ne!(s0, s1);
        assert_ne!(s1, s2);
        assert_eq!(s2, chain_execution_digest_step(s1, "vfs_meta", 28_000));

        let mut suite = BenchmarkSuiteResult {
            wdl_compute: Some(WdlComputeBench {
                memcpy_mib_s: 11_000.0,
                keyed_hash_mib_s: 6_800.0,
                lz_compress_mib_s: 1_250.0,
                chacha20_mib_s: 980.0,
            }),
            tx_storage: Some(TxStorageBench {
                fdatasync_4k: LatencyPercentiles::from_samples_us(vec![1_800; 20]),
                sync_writes_per_sec: 1_200.0,
                rand_read_4k_qd1: LatencyPercentiles::from_samples_us(vec![120; 20]),
                read_io_mode: DirectIoMode::ODirect,
                read_under_write_4k_qd1: Some(LatencyPercentiles::from_samples_us(vec![200; 20])),
                read_p99_interference_ratio: Some(1.67),
                ruw_audit: Some(RuwOverlapAuditV1 {
                    eligible_overlapping_reads: 20,
                    excluded_non_overlapping_reads: 0,
                    completed_sync_writes_in_window: 4,
                    inflight_sync_writes_at_close: 0,
                    failed_sync_writes: 0,
                    synced_bytes_in_window: 16_384,
                    idle_read_p99_us: 120,
                    loaded_read_p99_us: Some(200),
                    writer_exit_reason: "completed".to_string(),
                    overlap_verified: true,
                    exclusion_reasons: vec![],
                }),
                qos_ceiling: Some(StorageQosCeilingBench {
                    queue_depth: 16,
                    rand_read_4k_high_qd_iops: 45_000.0,
                    rand_read_4k_high_qd: LatencyPercentiles::from_samples_us(vec![350; 32]),
                    seq_read_1m_mib_s: 1_200.0,
                    io_mode: DirectIoMode::ODirect,
                    achieved_concurrency: None,
                    high_qd_elapsed_us: None,
                    seq_read_elapsed_us: None,
                    working_set_bytes: None,
                }),
                ..Default::default()
            }),
            vfs_meta: Some(VfsMetadataBench {
                file_count: 400,
                dir_count: 16,
                create_lat: LatencyPercentiles::from_samples_us(vec![80; 32]),
                stat_lat: LatencyPercentiles::from_samples_us(vec![140; 32]),
                unlink_lat: LatencyPercentiles::from_samples_us(vec![65; 32]),
                readdir_us: 450,
                rename_ops_per_sec: 18_000.0,
                metadata_ops_per_sec: 28_000.0,
                backing_fs_type: Some("ext4".to_string()),
            }),
            bundler_burst: Some(BundlerBurstBench {
                worker_threads: 4,
                rounds: 16,
                single_worker_round: LatencyPercentiles::from_samples_us(vec![1_200; 16]),
                barrier_round: LatencyPercentiles::from_samples_us(vec![1_500; 16]),
                barrier_amplification_ratio: 1.25,
                transform_mib_s: 1_600.0,
                observed_steal_pct: Some(0.2),
                cgroup_throttled_delta: Some(0),
                same_quantile_p99_ratio: None,
                during_burst_steal_pct: None,
                post_burst_steal_pct: None,
                elapsed_us: None,
            }),
            edge_tls_static: Some(EdgeTlsStaticBench {
                x25519_handshakes_per_sec: 14_000.0,
                p256_handshakes_per_sec: 5_200.0,
                aes_128_gcm_mib_s: 2_800.0,
                chacha20_poly1305_mib_s: 1_150.0,
                aead_aes_over_chacha_ratio: 2.43,
                sendfile_mib_s: 3_200.0,
                sendfile_burst_lat: LatencyPercentiles::from_samples_us(vec![80; 16]),
                udp_dgram_burst_sent: 256,
                udp_dgram_burst_delivered: 256,
                udp_dgram_drop_pct: 0.0,
            }),
            sustained_burst: Some(SustainedBurstBench {
                disk_burst_mib_s: 900.0,
                disk_sustained_mib_s: 880.0,
                disk_retention_ratio: 0.98,
                cpu_burst_mops_s: 520.0,
                cpu_sustained_mops_s: 520.0,
                cpu_retention_ratio: 1.0,
                disk_burst_elapsed_us: None,
                disk_sustained_elapsed_us: None,
                cpu_burst_elapsed_us: None,
                cpu_sustained_elapsed_us: None,
                budget_truncated: false,
            }),
            sched_jitter: None,
            media: None,
            net_path: None,
            baricbench: None,
            primitive_errors: vec![],
            receipt: ResourceBudgetReceipt {
                wall_time_ms: 950,
                temp_disk_bytes_written: 4_194_304,
                temp_files_unlinked: true,
                outbound_net_bytes_est: 0,
                peak_rss_kib: 12_288,
                inbound_ports_opened: 0,
                circuit_breaker_tripped: None,
                execution_digest: Some(ExecutionProofDigestV1 {
                    edition: BARICBENCH_EDITION_26.to_string(),
                    seed_hex: format!("{s0:016x}"),
                    chained_state_hex: format!("{s2:016x}"),
                    primitives_executed: 5,
                    proc_cpu_time_ms_delta: Some(610),
                }),
                ..Default::default()
            },
            ..Default::default()
        };

        let bb26 = evaluate_baricbench_26(&r.inventory, &r.telemetry, Some(&suite));
        assert_eq!(bb26.edition, "BB-26");
        assert_eq!(bb26.reference_anchor, 1_000);
        assert_eq!(bb26.compute_1c_index, Some(1_000));
        assert_eq!(bb26.track_b_dev_hmr_index, Some(1_000));
        assert_eq!(bb26.track_c_edge_http3_index, Some(1_000));
        assert_eq!(bb26.track_d_storage_index, Some(1_000));
        assert_eq!(bb26.capability_gates.len(), 4);
        assert!(
            bb26.capability_gates
                .iter()
                .all(|g| g.status == CapabilityGateStatus::Pass)
        );

        suite.baricbench = Some(bb26);
        r.benchmarks = Some(suite);
        r.recompute_findings();

        let otlp_m = build_otlp_metrics_payload(&r);
        let metrics = otlp_m["resourceMetrics"][0]["scopeMetrics"][0]["metrics"]
            .as_array()
            .unwrap();
        assert!(
            metrics
                .iter()
                .any(|m| m["name"] == "baric.bench.bb26.index")
        );
        assert!(
            metrics
                .iter()
                .any(|m| m["name"] == "baric.bench.vfs_meta.ops_per_sec")
        );
        assert!(
            metrics
                .iter()
                .any(|m| m["name"] == "baric.bench.bundler_burst.amplification_ratio")
        );
        assert!(
            metrics
                .iter()
                .any(|m| m["name"] == "baric.bench.tx_storage.high_qd_iops")
        );

        let otlp_l = build_otlp_logs_payload(&r);
        let logs_str = serde_json::to_string(&otlp_l).unwrap();
        assert!(logs_str.contains("baric.bb26.execution_digest"));
    }

    #[test]
    fn track_a_and_track_b_attribution_rules_detect_sandbox_cpuid_vfs_and_futex_bottlenecks() {
        let mut r = sample_report(VirtKind::Lxc);
        r.inventory.cpu.isa_flags = CpuIsaFlags {
            aes_ni: true,
            sse4_2: false,
            popcnt: false,
            avx: false,
            avx2: false,
            bmi2: false,
            fma: false,
            x86_abi_flags_captured: true,
            ..Default::default()
        };
        r.inventory.runtime_sandbox = Some(RuntimeSandboxInventory {
            landlock_abi_version: TriState::observed(None),
            unprivileged_userns: TriState::observed(UserNsPosture::RestrictedAppArmor {
                detail: "apparmor_restrict_unprivileged_userns=1".to_string(),
            }),
            seccomp_mode: TriState::observed(2),
            seccomp_filter_supported: TriState::observed(true),
            ptmx_accessible: TriState::observed(true),
            cgroup_pids_max: TriState::observed(Some(64)),
            cgroup_pids_current: TriState::observed(12),
            rlimit_nproc_soft: TriState::observed(Some(64)),
            vm_overcommit_memory: TriState::observed(2),
        });
        r.inventory.dev_limits = Some(DevLimitsInventory {
            inotify_max_user_watches: TriState::observed(8_192),
            inotify_max_user_instances: TriState::observed(64),
            aio_max_nr: TriState::observed(65_536),
        });
        r.benchmarks = Some(BenchmarkSuiteResult {
            wdl_compute: None,
            tx_storage: None,
            vfs_meta: Some(VfsMetadataBench {
                file_count: 200,
                dir_count: 8,
                create_lat: LatencyPercentiles::from_samples_us(vec![4_500; 20]),
                stat_lat: LatencyPercentiles::from_samples_us(vec![3_800; 20]),
                unlink_lat: LatencyPercentiles::from_samples_us(vec![2_200; 20]),
                readdir_us: 6_500,
                rename_ops_per_sec: 410.0,
                metadata_ops_per_sec: 680.0,
                backing_fs_type: Some("ceph".to_string()),
            }),
            bundler_burst: Some(BundlerBurstBench {
                worker_threads: 4,
                rounds: 16,
                single_worker_round: LatencyPercentiles::from_samples_us(vec![2_000; 16]),
                barrier_round: LatencyPercentiles::from_samples_us(vec![42_000; 16]),
                barrier_amplification_ratio: 21.0,
                transform_mib_s: 310.0,
                observed_steal_pct: Some(19.5),
                cgroup_throttled_delta: Some(4),
                same_quantile_p99_ratio: None,
                during_burst_steal_pct: None,
                post_burst_steal_pct: None,
                elapsed_us: None,
            }),
            edge_tls_static: None,
            sustained_burst: None,
            sched_jitter: None,
            media: None,
            net_path: None,
            baricbench: None,
            primitive_errors: vec![],
            receipt: ResourceBudgetReceipt {
                wall_time_ms: 420,
                temp_disk_bytes_written: 819_200,
                temp_files_unlinked: true,
                outbound_net_bytes_est: 0,
                peak_rss_kib: 6144,
                inbound_ports_opened: 0,
                circuit_breaker_tripped: None,
                execution_digest: None,
                ..Default::default()
            },
            ..Default::default()
        });
        r.recompute_findings();

        assert!(
            r.findings
                .iter()
                .any(|f| f.rule_id == "ATTR-CPU-ISA-X86-ABI-MASKED")
        );
        assert!(
            r.findings
                .iter()
                .any(|f| f.rule_id == "ATTR-AGENT-SANDBOX-RESTRICTED")
        );
        assert!(
            r.findings
                .iter()
                .any(|f| f.rule_id == "ATTR-DEV-INOTIFY-LIMIT-LOW")
        );
        assert!(
            r.findings
                .iter()
                .any(|f| f.rule_id == "ATTR-DEV-VFS-METADATA-BOTTLENECK")
        );
        assert!(
            r.findings
                .iter()
                .any(|f| f.rule_id == "ATTR-DEV-BUNDLER-BARRIER-STALL")
        );

        let bb26 = evaluate_baricbench_26(&r.inventory, &r.telemetry, r.benchmarks.as_ref());
        let gate_a = bb26
            .capability_gates
            .iter()
            .find(|g| g.gate_id == "track_a.agent_cli")
            .unwrap();
        assert_eq!(gate_a.status, CapabilityGateStatus::Blocked);
        let gate_b = bb26
            .capability_gates
            .iter()
            .find(|g| g.gate_id == "track_b.modern_dev_hmr")
            .unwrap();
        assert_eq!(gate_b.status, CapabilityGateStatus::Degraded);
    }

    #[test]
    fn ai_api_egress_classifiers_distinguish_json_auth_cloudflare_turnstile_and_geo_blocks() {
        let openai_ok = WireHttpObservation {
            status_code: Some(401),
            content_type: Some("application/json; charset=utf-8".to_string()),
            server_header: Some("cloudflare".to_string()),
            ratelimit_remaining: None,
            body_snippet: r#"{"error":{"message":"You didn't provide an API key.","type":"invalid_request_error"}}"#.to_string(),
            transport_error: None,
            latency_us: Some(22_000),
            body_coverage: Some(net_measure::BodyCoverage::Complete),
            ..Default::default()
        };
        assert_eq!(
            classify_openai_api_http(&openai_ok),
            AiApiEgressVerdict::ApiReachableAuthRequired
        );

        let codex_cf_wall = WireHttpObservation {
            status_code: Some(403),
            content_type: Some("text/html; charset=UTF-8".to_string()),
            server_header: Some("cloudflare".to_string()),
            ratelimit_remaining: None,
            body_snippet: "<!DOCTYPE html><html><head><title>Just a moment...</title></head><body><script>window._cf_chl_opt={};</script></body></html>".to_string(),
            transport_error: None,
            latency_us: Some(15_000),
            body_coverage: Some(net_measure::BodyCoverage::Complete),
            ..Default::default()
        };
        assert!(matches!(
            classify_chatgpt_codex_http(&codex_cf_wall),
            AiApiEgressVerdict::CloudflareChallengeOrWafBlock { .. }
        ));

        let anthropic_ok = WireHttpObservation {
            status_code: Some(401),
            content_type: Some("application/json".to_string()),
            server_header: Some("cloudflare".to_string()),
            ratelimit_remaining: None,
            body_snippet: r#"{"type":"error","error":{"type":"authentication_error","message":"x-api-key header is required"}}"#.to_string(),
            transport_error: None,
            latency_us: Some(25_000),
            body_coverage: Some(net_measure::BodyCoverage::Complete),
            ..Default::default()
        };
        assert_eq!(
            classify_anthropic_api_http(&anthropic_ok),
            AiApiEgressVerdict::ApiReachableAuthRequired
        );

        let anthropic_geo = WireHttpObservation {
            status_code: Some(403),
            content_type: Some("application/json".to_string()),
            server_header: Some("cloudflare".to_string()),
            ratelimit_remaining: None,
            body_snippet: r#"{"error":{"type":"forbidden","message":"Request not allowed"}}"#
                .to_string(),
            transport_error: None,
            latency_us: Some(19_000),
            body_coverage: Some(net_measure::BodyCoverage::Complete),
            ..Default::default()
        };
        assert!(matches!(
            classify_anthropic_api_http(&anthropic_geo),
            AiApiEgressVerdict::GeoOrAsnRestricted { .. }
        ));

        let net_rep = NetPostureReport {
            schema_version: NetPostureReport::SCHEMA_VERSION.to_string(),
            node_id: "ai-test-node".to_string(),
            captured_at_unix: 1_765_200_000,
            reddit_anon: None,
            gemini_api: None,
            openai_api: Some(synthesize_ai_api_dual_stack(
                "openai_api",
                "api.openai.com",
                Some(FamilyEndpointProbe {
                    family: IpFamily::Ipv4,
                    latency_us: Some(20_000),
                    http_status: Some(401),
                    verdict: AiApiEgressVerdict::ApiReachableAuthRequired,
                    header_latency_us: None,
                    total_body_latency_us: None,
                    evidence: None,
                }),
                None,
            )),
            chatgpt_codex: Some(synthesize_ai_api_dual_stack(
                "chatgpt_codex",
                "chatgpt.com",
                Some(FamilyEndpointProbe {
                    family: IpFamily::Ipv4,
                    latency_us: Some(15_000),
                    http_status: Some(403),
                    verdict: classify_chatgpt_codex_http(&codex_cf_wall),
                    header_latency_us: None,
                    total_body_latency_us: None,
                    evidence: None,
                }),
                None,
            )),
            anthropic_api: Some(synthesize_ai_api_dual_stack(
                "anthropic_api",
                "api.anthropic.com",
                Some(FamilyEndpointProbe {
                    family: IpFamily::Ipv4,
                    latency_us: Some(19_000),
                    http_status: Some(403),
                    verdict: classify_anthropic_api_http(&anthropic_geo),
                    header_latency_us: None,
                    total_body_latency_us: None,
                    evidence: None,
                }),
                None,
            )),
            youtube_innertube: None,
            http3_quic_targets: vec![],
            cn_return_routes: vec![],
            active_feature_flags: vec!["net.ai_apis".to_string()],
            gated_probes: vec![],
            outbound_net_bytes_est: 2048,
        };
        let findings = net_rep.evaluate_findings();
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
    fn baricbench_26_preserves_unmeasured_gate_when_sandbox_or_track_b_evidence_is_unknown() {
        let mut r = sample_report(VirtKind::Kvm);
        // Landlock returns unexpected EPERM -> Unknown while userns & ptmx pass: must NOT claim Pass!
        r.inventory.runtime_sandbox = Some(RuntimeSandboxInventory {
            landlock_abi_version: TriState::unknown("landlock_create_ruleset errno=1"),
            unprivileged_userns: TriState::observed(UserNsPosture::Allowed),
            seccomp_mode: TriState::observed(2),
            seccomp_filter_supported: TriState::observed(true),
            ptmx_accessible: TriState::observed(true),
            cgroup_pids_max: TriState::observed(None),
            cgroup_pids_current: TriState::observed(10),
            rlimit_nproc_soft: TriState::observed(Some(4096)),
            vm_overcommit_memory: TriState::observed(0),
        });
        let bb26 = evaluate_baricbench_26(&r.inventory, &r.telemetry, None);
        let gate_a = bb26
            .capability_gates
            .iter()
            .find(|g| g.gate_id == "track_a.agent_cli")
            .unwrap();
        assert_eq!(
            gate_a.status,
            CapabilityGateStatus::Unmeasured,
            "unknown required sandbox capability must remain Unmeasured rather than Pass"
        );
        assert!(
            gate_a
                .missing_evidence
                .iter()
                .any(|m| m.contains("landlock_abi_version"))
        );

        // Unobserved RAM with vm.overcommit_memory=2 must also preserve Unmeasured rather than assuming <=4 GiB!
        let mut r_unobs_ram = sample_report(VirtKind::Kvm);
        r_unobs_ram.inventory.memory.mem_total_kib = TriState::unknown("masked meminfo");
        r_unobs_ram.telemetry.cgroup.memory_max_bytes = TriState::unknown("no cgroup");
        r_unobs_ram.inventory.runtime_sandbox = Some(RuntimeSandboxInventory {
            landlock_abi_version: TriState::observed(Some(3)),
            unprivileged_userns: TriState::observed(UserNsPosture::Allowed),
            seccomp_mode: TriState::observed(2),
            seccomp_filter_supported: TriState::observed(true),
            ptmx_accessible: TriState::observed(true),
            cgroup_pids_max: TriState::observed(None),
            cgroup_pids_current: TriState::observed(10),
            rlimit_nproc_soft: TriState::observed(Some(4096)),
            vm_overcommit_memory: TriState::observed(2),
        });
        let bb26_unobs_ram =
            evaluate_baricbench_26(&r_unobs_ram.inventory, &r_unobs_ram.telemetry, None);
        let gate_a_unobs_ram = bb26_unobs_ram
            .capability_gates
            .iter()
            .find(|g| g.gate_id == "track_a.agent_cli")
            .unwrap();
        assert_eq!(gate_a_unobs_ram.status, CapabilityGateStatus::Unmeasured);

        // If another observed check IS degraded/blocked while Landlock is Unknown, preserve Degraded/Blocked!
        r.inventory
            .runtime_sandbox
            .as_mut()
            .unwrap()
            .ptmx_accessible = TriState::observed(false);
        let bb26_blocked = evaluate_baricbench_26(&r.inventory, &r.telemetry, None);
        let gate_a_blocked = bb26_blocked
            .capability_gates
            .iter()
            .find(|g| g.gate_id == "track_a.agent_cli")
            .unwrap();
        assert_eq!(gate_a_blocked.status, CapabilityGateStatus::Blocked);

        // Container capped at cgroup memory.max = 256 MiB must NOT inherit host swap/zram exemption!
        let mut r_cg_cap = sample_report(VirtKind::Lxc);
        r_cg_cap.telemetry.cgroup.memory_max_bytes = TriState::observed(Some(256 * 1024 * 1024));
        r_cg_cap.inventory.runtime_sandbox = Some(RuntimeSandboxInventory {
            landlock_abi_version: TriState::observed(Some(3)),
            unprivileged_userns: TriState::observed(UserNsPosture::Allowed),
            seccomp_mode: TriState::observed(2),
            seccomp_filter_supported: TriState::observed(true),
            ptmx_accessible: TriState::observed(true),
            cgroup_pids_max: TriState::observed(None),
            cgroup_pids_current: TriState::observed(10),
            rlimit_nproc_soft: TriState::observed(Some(4096)),
            vm_overcommit_memory: TriState::observed(0),
        });
        let bb26_cg = evaluate_baricbench_26(&r_cg_cap.inventory, &r_cg_cap.telemetry, None);
        assert_eq!(
            bb26_cg
                .capability_gates
                .iter()
                .find(|g| g.gate_id == "track_a.agent_cli")
                .unwrap()
                .status,
            CapabilityGateStatus::Blocked
        );
        assert_eq!(
            bb26_cg
                .capability_gates
                .iter()
                .find(|g| g.gate_id == "track_b.modern_dev_hmr")
                .unwrap()
                .status,
            CapabilityGateStatus::Blocked
        );

        // Track B with healthy VFS/bundler + watches must stay Unmeasured if inotify_max_user_instances or RAM is Unknown!
        let mut r_tb = sample_report(VirtKind::Kvm);
        r_tb.inventory.dev_limits = Some(DevLimitsInventory {
            inotify_max_user_watches: TriState::observed(524_288),
            inotify_max_user_instances: TriState::unknown("sysctl unreadable"),
            aio_max_nr: TriState::observed(65_536),
        });
        let suite_tb = BenchmarkSuiteResult {
            wdl_compute: None,
            tx_storage: None,
            vfs_meta: Some(VfsMetadataBench {
                file_count: 160,
                dir_count: 8,
                create_lat: LatencyPercentiles::from_samples_us(vec![90; 16]),
                stat_lat: LatencyPercentiles::from_samples_us(vec![50; 16]),
                unlink_lat: LatencyPercentiles::from_samples_us(vec![70; 16]),
                readdir_us: 200,
                rename_ops_per_sec: 12_000.0,
                metadata_ops_per_sec: 25_000.0,
                backing_fs_type: Some("ext4".to_string()),
            }),
            bundler_burst: Some(BundlerBurstBench {
                worker_threads: 4,
                rounds: 12,
                single_worker_round: LatencyPercentiles::from_samples_us(vec![400; 12]),
                barrier_round: LatencyPercentiles::from_samples_us(vec![480; 12]),
                barrier_amplification_ratio: 1.2,
                transform_mib_s: 1_500.0,
                observed_steal_pct: Some(0.0),
                cgroup_throttled_delta: Some(0),
                same_quantile_p99_ratio: None,
                during_burst_steal_pct: None,
                post_burst_steal_pct: None,
                elapsed_us: None,
            }),
            edge_tls_static: None,
            sustained_burst: None,
            sched_jitter: None,
            media: None,
            net_path: None,
            baricbench: None,
            primitive_errors: vec![],
            receipt: ResourceBudgetReceipt {
                wall_time_ms: 100,
                temp_disk_bytes_written: 0,
                temp_files_unlinked: true,
                outbound_net_bytes_est: 0,
                peak_rss_kib: 1024,
                inbound_ports_opened: 0,
                circuit_breaker_tripped: None,
                execution_digest: None,
                ..Default::default()
            },
            ..Default::default()
        };
        let bb26_tb = evaluate_baricbench_26(&r_tb.inventory, &r_tb.telemetry, Some(&suite_tb));
        let gate_b_tb = bb26_tb
            .capability_gates
            .iter()
            .find(|g| g.gate_id == "track_b.modern_dev_hmr")
            .unwrap();
        assert_eq!(gate_b_tb.status, CapabilityGateStatus::Unmeasured);
        assert!(
            gate_b_tb
                .missing_evidence
                .iter()
                .any(|m| m.contains("inotify_max_user_instances"))
        );

        // PageCacheFallback QoS numbers reflect warm RAM rather than disk QoS and must not inflate Track D index or pass gate_d!
        let mut suite_pc = suite_tb.clone();
        suite_pc.tx_storage = Some(TxStorageBench {
            fdatasync_4k: LatencyPercentiles::from_samples_us(vec![1_800; 20]),
            sync_writes_per_sec: 1_200.0,
            rand_read_4k_qd1: LatencyPercentiles::from_samples_us(vec![15; 20]),
            read_io_mode: DirectIoMode::PageCacheFallback {
                reason: "EINVAL".to_string(),
            },
            read_under_write_4k_qd1: Some(LatencyPercentiles::from_samples_us(vec![20; 20])),
            read_p99_interference_ratio: Some(1.33),
            qos_ceiling: Some(StorageQosCeilingBench {
                queue_depth: 16,
                rand_read_4k_high_qd_iops: 450_000.0,
                rand_read_4k_high_qd: LatencyPercentiles::from_samples_us(vec![12; 32]),
                seq_read_1m_mib_s: 9_600.0,
                io_mode: DirectIoMode::PageCacheFallback {
                    reason: "EINVAL".to_string(),
                },
                ..Default::default()
            }),
            ..Default::default()
        });
        let bb26_pc = evaluate_baricbench_26(&r_tb.inventory, &r_tb.telemetry, Some(&suite_pc));
        assert_eq!(bb26_pc.track_d_storage_index, None);
        assert_eq!(
            bb26_pc
                .track_d_score_meta
                .as_ref()
                .and_then(|m| m.partial_wal_sync_subindex),
            Some(1_000)
        );
        let gate_d_pc = bb26_pc
            .capability_gates
            .iter()
            .find(|g| g.gate_id == "track_d.transactional_db")
            .unwrap();
        assert_eq!(gate_d_pc.status, CapabilityGateStatus::Unmeasured);
        assert!(
            gate_d_pc
                .missing_evidence
                .iter()
                .any(|m| m.contains("O_DIRECT unavailable"))
        );
    }

    #[test]
    fn legacy_pre_bb26_report_without_avx_preserves_unknown_x86_abi_without_false_sigill() {
        let mut legacy = sample_report(VirtKind::Kvm);
        legacy.inventory.cpu.model_name = "Intel(R) Xeon(R) CPU E5645 @ 2.40GHz".to_string();
        legacy.inventory.cpu.isa_flags = CpuIsaFlags {
            aes_ni: true,
            avx: false,
            avx2: false,
            ..Default::default()
        };
        let mut json_val = serde_json::to_value(&legacy).unwrap();
        let isa_obj = json_val["inventory"]["cpu"]["isa_flags"]
            .as_object_mut()
            .unwrap();
        isa_obj.remove("sse4_2");
        isa_obj.remove("popcnt");
        isa_obj.remove("bmi2");
        isa_obj.remove("fma");
        isa_obj.remove("x86_abi_flags_captured");

        let mut replayed: EvidenceReport = serde_json::from_value(json_val).unwrap();
        assert_eq!(replayed.inventory.cpu.x86_64_v2_support(), None);

        // When extended flags ARE captured, independently masked POPCNT/SSE4.2 must return Some(false) even if AVX is exposed!
        let mut masked_popcnt = sample_report(VirtKind::Kvm);
        masked_popcnt.inventory.cpu.isa_flags = CpuIsaFlags {
            aes_ni: true,
            avx: true,
            avx2: true,
            sse4_2: true,
            popcnt: false,
            x86_abi_flags_captured: true,
            ..Default::default()
        };
        assert_eq!(masked_popcnt.inventory.cpu.x86_64_v2_support(), Some(false));
        assert_eq!(replayed.inventory.cpu.x86_64_v3_support(), Some(false));

        replayed.recompute_findings();
        assert!(
            !replayed
                .findings
                .iter()
                .any(|f| f.rule_id == "ATTR-CPU-ISA-X86-ABI-MASKED"),
            "legacy report without captured sse4_2/popcnt must not emit false SIGILL critical finding"
        );

        let cat = SelfHostedCatalog::embedded().unwrap();
        let agent_app = cat.find_app("coding-agent-devbox").unwrap();
        let fit = evaluate_app_fit(
            &replayed,
            agent_app,
            cat.archetypes.get(&agent_app.archetype),
        );
        assert_eq!(
            fit.status,
            FitStatus::Conditional,
            "unmeasured x86-64-v2 in legacy report must degrade to Conditional rather than Incompatible"
        );

        replayed.inventory.runtime_sandbox = Some(RuntimeSandboxInventory {
            landlock_abi_version: TriState::observed(Some(3)),
            unprivileged_userns: TriState::observed(UserNsPosture::Allowed),
            seccomp_mode: TriState::observed(2),
            seccomp_filter_supported: TriState::observed(true),
            ptmx_accessible: TriState::observed(true),
            cgroup_pids_max: TriState::observed(None),
            cgroup_pids_current: TriState::observed(10),
            rlimit_nproc_soft: TriState::observed(Some(4096)),
            vm_overcommit_memory: TriState::observed(0),
        });
        let bb26 = evaluate_baricbench_26(&replayed.inventory, &replayed.telemetry, None);
        let gate_a = bb26
            .capability_gates
            .iter()
            .find(|g| g.gate_id == "track_a.agent_cli")
            .unwrap();
        assert_eq!(gate_a.status, CapabilityGateStatus::Unmeasured);
    }

    #[test]
    fn track_c_edge_http3_gates_attribution_and_rfc9000_quic_classifier_work_end_to_end() {
        // 1. RFC 9000 §6 1200-byte grease Initial -> Version Negotiation verification
        let dcid = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
        let scid = [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x01, 0x02];
        let pkt = build_rfc9000_quic_grease_initial_1200(dcid, scid);
        assert_eq!(pkt.len(), QUIC_RFC9000_MIN_INITIAL_DATAGRAM_BYTES);
        assert_eq!(pkt[0], 0xc0);
        assert_eq!(&pkt[1..5], &[0x0a, 0x0a, 0x0a, 0x0a]);

        // Valid RFC 9000 Version Negotiation response (Fixed Bit 0x40 intentionally 0 to test RFC 9000 §17.2.1 unused bits!)
        let mut vn_resp = Vec::new();
        vn_resp.push(0x80); // Form=1, unused=0
        vn_resp.extend_from_slice(&0x0000_0000u32.to_be_bytes());
        vn_resp.push(8);
        vn_resp.extend_from_slice(&scid); // echoed client SCID as server DCID
        vn_resp.push(8);
        vn_resp.extend_from_slice(&dcid); // echoed client DCID as server SCID
        vn_resp.extend_from_slice(&0x0000_0001u32.to_be_bytes()); // QUIC v1
        vn_resp.extend_from_slice(&0x6b33_43cfu32.to_be_bytes()); // QUIC v2

        let obs_ok = WireQuicUdpObservation {
            datagram_size_sent: pkt.len(),
            df_enforced: Some(true),
            sent_dcid: dcid.to_vec(),
            sent_scid: scid.to_vec(),
            response_bytes: vn_resp.clone(),
            transport_error_kind: None,
            transport_error_detail: None,
            latency_us: Some(4_200),
        };
        assert_eq!(
            classify_http3_quic_udp(&obs_ok),
            Http3QuicVerdict::QuicReachableV1 {
                supports_quic_v2: true,
                pmtu_1200_verified: true,
            }
        );
        assert_eq!(
            classify_http3_quic_udp(&obs_ok).badge(),
            "QUIC_V1_V2_OK_1200B"
        );
        let obs_no_df = WireQuicUdpObservation {
            df_enforced: Some(false),
            ..obs_ok.clone()
        };
        let v_no_df = classify_http3_quic_udp(&obs_no_df);
        assert_eq!(
            v_no_df,
            Http3QuicVerdict::QuicReachableV1 {
                supports_quic_v2: true,
                pmtu_1200_verified: false,
            }
        );
        assert_eq!(v_no_df.badge(), "QUIC_V1_V2_OK_PMTU_UNVERIFIED");

        // Spoofed/mismatched CID must be rejected as MalformedNonQuicDatagram
        let mut bad_cid = vn_resp;
        bad_cid[7] ^= 0xFF;
        let obs_spoof = WireQuicUdpObservation {
            response_bytes: bad_cid,
            ..obs_ok.clone()
        };
        assert!(matches!(
            classify_http3_quic_udp(&obs_spoof),
            Http3QuicVerdict::MalformedNonQuicDatagram { .. }
        ));

        // Timeout -> Udp443TimeoutOrBlackholed & dual-stack split attribution
        let obs_timeout = WireQuicUdpObservation {
            datagram_size_sent: 1200,
            df_enforced: Some(true),
            sent_dcid: dcid.to_vec(),
            sent_scid: scid.to_vec(),
            response_bytes: vec![],
            transport_error_kind: Some("timeout".to_string()),
            transport_error_detail: Some("UDP 443 timed out after 900ms".to_string()),
            latency_us: None,
        };
        assert!(matches!(
            classify_http3_quic_udp(&obs_timeout),
            Http3QuicVerdict::Udp443TimeoutOrBlackholed { .. }
        ));

        let ds_split = synthesize_http3_quic_dual_stack(
            "cloudflare_http3",
            Some(FamilyEndpointProbe {
                family: IpFamily::Ipv4,
                latency_us: None,
                http_status: None,
                verdict: classify_http3_quic_udp(&obs_timeout),
                header_latency_us: None,
                total_body_latency_us: None,
                evidence: None,
            }),
            Some(FamilyEndpointProbe {
                family: IpFamily::Ipv6,
                latency_us: Some(4_200),
                http_status: None,
                verdict: classify_http3_quic_udp(&obs_ok),
                header_latency_us: None,
                total_body_latency_us: None,
                evidence: None,
            }),
        );
        assert!(ds_split.split_stack_hint.is_some());

        let net_rep = NetPostureReport {
            schema_version: NetPostureReport::SCHEMA_VERSION.to_string(),
            node_id: "edge-node".to_string(),
            captured_at_unix: 1_765_300_000,
            reddit_anon: None,
            gemini_api: None,
            openai_api: None,
            chatgpt_codex: None,
            anthropic_api: None,
            youtube_innertube: None,
            http3_quic_targets: vec![ds_split],
            cn_return_routes: vec![],
            active_feature_flags: vec!["net.http3_quic".to_string()],
            gated_probes: vec![],
            outbound_net_bytes_est: 2_400,
        };
        let net_findings = net_rep.evaluate_findings();
        assert!(
            net_findings
                .iter()
                .any(|f| f.rule_id == "ATTR-NET-UDP443-DUALSTACK-SPLIT")
        );

        // 2. Track C host attribution (`212 KiB` default rmem_max + masked AES-NI + tight conntrack)
        let mut r = sample_report(VirtKind::Kvm);
        r.inventory.cpu.isa_flags.aes_ni = false;
        r.inventory.edge_transport = Some(EdgeTransportInventory {
            udp_rmem_max_bytes: TriState::observed(212_992),
            udp_wmem_max_bytes: TriState::observed(212_992),
            udp_rmem_default_bytes: TriState::observed(212_992),
            effective_udp_rcvbuf_bytes: TriState::observed(212_992),
            somaxconn: TriState::observed(128),
            netdev_max_backlog: TriState::observed(1_000),
            ephemeral_port_span: TriState::observed(28_232),
            nf_conntrack_max: TriState::observed(8_192),
            nf_conntrack_count: TriState::observed(7_200),
        });
        r.recompute_findings();
        assert!(
            r.findings
                .iter()
                .any(|f| f.rule_id == "ATTR-EDGE-TLS-HW-CRYPTO-MASKED")
        );
        assert!(
            r.findings
                .iter()
                .any(|f| f.rule_id == "ATTR-EDGE-QUIC-UDP-BUFFER-LOW")
        );
        assert!(
            r.findings
                .iter()
                .any(|f| f.rule_id == "ATTR-EDGE-CONNTRACK-BACKLOG-TIGHT")
        );

        let bb26 = evaluate_baricbench_26(&r.inventory, &r.telemetry, None);
        let gate_c = bb26
            .capability_gates
            .iter()
            .find(|g| g.gate_id == "track_c.edge_http3_static")
            .unwrap();
        assert_eq!(gate_c.status, CapabilityGateStatus::Degraded);

        // 3. Partial conntrack (one Unsupported, one Unknown) must stay Unmeasured (never Pass),
        // and AF_UNIX IPC dgram backpressure must NOT penalize track_c_edge_http3_index or trigger QUIC buffer low!
        let mut r_clean = sample_report(VirtKind::Kvm);
        r_clean.inventory.edge_transport = Some(EdgeTransportInventory {
            udp_rmem_max_bytes: TriState::observed(7_500_000),
            udp_wmem_max_bytes: TriState::observed(7_500_000),
            udp_rmem_default_bytes: TriState::observed(212_992),
            effective_udp_rcvbuf_bytes: TriState::observed(7_500_000),
            somaxconn: TriState::observed(4_096),
            netdev_max_backlog: TriState::observed(4_096),
            ephemeral_port_span: TriState::observed(28_232),
            nf_conntrack_max: TriState::unsupported("nf_conntrack unloaded"),
            nf_conntrack_count: TriState::unknown("hidden in netns"),
        });
        let suite_ipc = BenchmarkSuiteResult {
            wdl_compute: None,
            tx_storage: None,
            vfs_meta: None,
            bundler_burst: None,
            edge_tls_static: Some(EdgeTlsStaticBench {
                x25519_handshakes_per_sec: 14_000.0,
                p256_handshakes_per_sec: 5_200.0,
                aes_128_gcm_mib_s: 2_800.0,
                chacha20_poly1305_mib_s: 1_200.0,
                aead_aes_over_chacha_ratio: 2.33,
                sendfile_mib_s: 3_200.0,
                sendfile_burst_lat: LatencyPercentiles::from_samples_us(vec![45; 16]),
                udp_dgram_burst_sent: 160,
                udp_dgram_burst_delivered: 88,
                udp_dgram_drop_pct: 45.0,
            }),
            sustained_burst: None,
            sched_jitter: None,
            media: None,
            net_path: None,
            baricbench: None,
            primitive_errors: vec![],
            receipt: ResourceBudgetReceipt {
                wall_time_ms: 120,
                temp_disk_bytes_written: 262_144,
                temp_files_unlinked: true,
                outbound_net_bytes_est: 0,
                peak_rss_kib: 4_096,
                inbound_ports_opened: 0,
                circuit_breaker_tripped: None,
                execution_digest: None,
                ..Default::default()
            },
            ..Default::default()
        };
        let bb26_partial =
            evaluate_baricbench_26(&r_clean.inventory, &r_clean.telemetry, Some(&suite_ipc));
        assert_eq!(
            bb26_partial.track_c_edge_http3_index,
            Some(1_000),
            "AF_UNIX IPC backpressure must not penalize Track C index"
        );
        let gate_c_partial = bb26_partial
            .capability_gates
            .iter()
            .find(|g| g.gate_id == "track_c.edge_http3_static")
            .unwrap();
        assert_eq!(
            gate_c_partial.status,
            CapabilityGateStatus::Unmeasured,
            "mixed Unsupported + Unknown conntrack must stay Unmeasured"
        );

        // When both conntrack counters are provably Unsupported (or Observed healthy), gate_c passes despite AF_UNIX IPC backpressure
        r_clean
            .inventory
            .edge_transport
            .as_mut()
            .unwrap()
            .nf_conntrack_count = TriState::unsupported("nf_conntrack unloaded");
        r_clean.benchmarks = Some(suite_ipc);
        r_clean.recompute_findings();
        assert!(
            !r_clean
                .findings
                .iter()
                .any(|f| f.rule_id == "ATTR-EDGE-QUIC-UDP-BUFFER-LOW"),
            "AF_UNIX IPC backpressure must not trigger ATTR-EDGE-QUIC-UDP-BUFFER-LOW when UDP buffers >= 2.5 MiB"
        );
        let bb26_pass = evaluate_baricbench_26(
            &r_clean.inventory,
            &r_clean.telemetry,
            r_clean.benchmarks.as_ref(),
        );
        let gate_c_pass = bb26_pass
            .capability_gates
            .iter()
            .find(|g| g.gate_id == "track_c.edge_http3_static")
            .unwrap();
        assert_eq!(gate_c_pass.status, CapabilityGateStatus::Pass);

        // When setsockopt(SO_RCVBUF) is denied by seccomp (effective_udp_rcvbuf_bytes = Unknown),
        // resolved_udp_rcvbuf_ceiling_bytes() falls back cleanly to observed healthy rmem_max!
        let et_seccomp = EdgeTransportInventory {
            udp_rmem_max_bytes: TriState::observed(7_500_000),
            udp_wmem_max_bytes: TriState::observed(7_500_000),
            udp_rmem_default_bytes: TriState::observed(212_992),
            effective_udp_rcvbuf_bytes: TriState::unknown("setsockopt(SO_RCVBUF) failed errno=1"),
            somaxconn: TriState::observed(4_096),
            netdev_max_backlog: TriState::observed(4_096),
            ephemeral_port_span: TriState::observed(28_232),
            nf_conntrack_max: TriState::observed(262_144),
            nf_conntrack_count: TriState::observed(512),
        };
        assert_eq!(
            et_seccomp.resolved_udp_rcvbuf_ceiling_bytes(),
            TriState::observed(7_500_000)
        );
    }

    #[test]
    fn youtube_innertube_geo_restriction_maps_upstream_cause_and_preserves_reason() {
        let obs = crate::net_posture::WireHttpObservation {
            status_code: Some(200),
            content_type: Some("application/json".to_string()),
            server_header: None,
            ratelimit_remaining: None,
            body_snippet: r#"{"playabilityStatus":{"status":"UNPLAYABLE","reason":"The uploader has not made this video available in your country"}}"#.to_string(),
            transport_error: None,
            latency_us: Some(42_000),
            body_coverage: Some(net_measure::BodyCoverage::Complete),
            ..Default::default()
        };
        assert_eq!(
            crate::net_posture::classify_youtube_innertube_http(&obs),
            crate::net_posture::YoutubeInnertubeVerdict::GeoOrConsentRestricted {
                detail: "The uploader has not made this video available in your country"
                    .to_string(),
            }
        );
    }

    #[test]
    fn codex_detail_geo_restriction_preserves_blocked_verdict_over_orthogonal_facts() {
        let obs = crate::net_posture::WireHttpObservation {
            status_code: Some(403),
            content_type: Some("application/json".to_string()),
            server_header: Some("cloudflare".to_string()),
            ratelimit_remaining: None,
            body_snippet: r#"{"detail":{"code":"unsupported_country_region_territory"}}"#
                .to_string(),
            transport_error: None,
            latency_us: Some(25_000),
            body_coverage: Some(net_measure::BodyCoverage::Complete),
            ..Default::default()
        };
        let verdict = crate::net_posture::classify_chatgpt_codex_http(&obs);
        assert!(
            verdict.is_blocked(),
            "expected GeoOrAsnRestricted, got {verdict:?}"
        );
    }

    #[test]
    fn shared_baric_net_measure_registry_exposes_all_13_methods() {
        let specs = net_measure::method::builtin_method_specs();
        assert_eq!(specs.len(), 13);
        assert!(net_measure::method::lookup_method_spec("quic.version_negotiation.v1").is_some());
        assert!(net_measure::method::lookup_method_spec("route.cn_return_hops.v1").is_some());
        assert!(net_measure::method::lookup_method_spec("youtube.player.v1").is_some());
    }

    #[test]
    fn youtube_adapter_preserves_offline_conflicting_html_and_complete_malformed_facts() {
        // 1. LIVE_STREAM_OFFLINE must NEVER map to PlayabilityOk
        let offline_obs = WireHttpObservation {
            status_code: Some(200),
            content_type: Some("application/json".to_string()),
            body_snippet: r#"{"playabilityStatus":{"status":"LIVE_STREAM_OFFLINE","reason":"This live event has ended."}}"#.to_string(),
            body_coverage: Some(net_measure::BodyCoverage::Complete),
            ..Default::default()
        };
        assert_eq!(
            classify_youtube_innertube_http(&offline_obs),
            YoutubeInnertubeVerdict::TargetStreamOffline {
                reason: "This live event has ended.".to_string(),
            }
        );

        // 2. HTTP 403 + JSON playabilityStatus=OK must surface ConflictingWireEvidence, NEVER PlayabilityOk
        let conflict_obs = WireHttpObservation {
            status_code: Some(403),
            content_type: Some("application/json".to_string()),
            body_snippet: r#"{"playabilityStatus":{"status":"OK"}}"#.to_string(),
            body_coverage: Some(net_measure::BodyCoverage::Complete),
            ..Default::default()
        };
        assert!(matches!(
            classify_youtube_innertube_http(&conflict_obs),
            YoutubeInnertubeVerdict::ConflictingWireEvidence {
                status_code: 403,
                ..
            }
        ));

        // 3. Complete HTML containing nested playabilityStatus=OK must return UnexpectedRepresentation
        let html_nested_ok = WireHttpObservation {
            status_code: Some(200),
            content_type: Some("text/html; charset=utf-8".to_string()),
            body_snippet: r#"<!doctype html><html><body><script>var yt = {"playabilityStatus":{"status":"OK"}};</script></body></html>"#.to_string(),
            body_coverage: Some(net_measure::BodyCoverage::Complete),
            ..Default::default()
        };
        assert!(matches!(
            classify_youtube_innertube_http(&html_nested_ok),
            YoutubeInnertubeVerdict::UnexpectedRepresentation {
                status_code: 200,
                ..
            }
        ));

        // 4. Malformed JSON with BodyCoverage::Complete (true EOF reached) must NOT flip to PrefixOnly!
        let malformed_complete = WireHttpObservation {
            status_code: Some(200),
            content_type: Some("application/json".to_string()),
            body_snippet: r#"{"playabilityStatus":{"status":"OK"},"broken_eof_without_close"#
                .to_string(),
            body_coverage: Some(net_measure::BodyCoverage::Complete),
            ..Default::default()
        };
        assert!(matches!(
            classify_youtube_innertube_http(&malformed_complete),
            YoutubeInnertubeVerdict::UnexpectedRepresentation {
                status_code: 200,
                ..
            }
        ));

        // 5. Interrupted stream even after playabilityStatus closed returns IncompleteResponse
        let interrupted_obs = WireHttpObservation {
            status_code: Some(200),
            content_type: Some("application/json".to_string()),
            body_snippet: r#"{"playabilityStatus":{"status":"OK"},"streamingData":"#.to_string(),
            body_coverage: Some(net_measure::BodyCoverage::PrefixOnly),
            body_interrupted: true,
            ..Default::default()
        };
        assert!(matches!(
            classify_youtube_innertube_http(&interrupted_obs),
            YoutubeInnertubeVerdict::IncompleteResponse {
                status_code: 200,
                ..
            }
        ));
    }

    #[test]
    fn net_target_probe_separates_dns_failure_zero_attempts_connect_failures_and_spread() {
        // 1. DNS failure -> 0 TCP attempts, tcp_connect_failure_pct == None (never 100% packet loss!)
        let dns_fail = NetTargetProbe::from_dns_and_tcp_samples(
            "github",
            "api.github.com:443",
            false,
            vec![],
            0,
            None,
        );
        assert_eq!(dns_fail.dns_resolved, Some(false));
        assert!(!dns_fail.reachable);
        assert_eq!(dns_fail.tcp_connect_attempts, Some(0));
        assert_eq!(dns_fail.tcp_connect_failure_pct, None);

        // 2. DNS resolved, 0 TCP connect attempts (deadline expired) -> tcp_connect_failure_pct == None
        let zero_attempts = NetTargetProbe::from_dns_and_tcp_samples(
            "cloudflare",
            "1.1.1.1:443",
            true,
            vec![],
            0,
            None,
        );
        assert_eq!(zero_attempts.dns_resolved, Some(true));
        assert!(!zero_attempts.reachable);
        assert_eq!(zero_attempts.tcp_connect_attempts, Some(0));
        assert_eq!(zero_attempts.tcp_connect_failure_pct, None);

        // 3. Single TCP sample -> spread is None (never 0us jitter from n=1)
        let one_sample = NetTargetProbe::from_dns_and_tcp_samples(
            "cloudflare",
            "1.1.1.1:443",
            true,
            vec![1_850],
            1,
            None,
        );
        assert!(one_sample.reachable);
        assert_eq!(one_sample.tcp_connect_attempts, Some(2));
        assert_eq!(one_sample.tcp_connect_failures, Some(1));

        // 5. Legacy v0.1.0 report.v1 JSON without `dns_resolved` or `tcp_connect_attempts` preserves reachability
        let legacy_ok: NetTargetProbe = serde_json::from_value(serde_json::json!({
            "name": "cloudflare_1_1_1_1",
            "endpoint": "1.1.1.1:443",
            "reachable": true,
            "loss_pct": 0.0,
            "tcp_rtt": {"samples": 3, "mean_us": 1350, "p50_us": 1200, "p95_us": 1500, "p99_us": 1600, "max_us": 1600},
            "jitter_p95_minus_p50_us": 300
        }))
        .unwrap();
        assert_eq!(legacy_ok.dns_resolved, None);
        assert_eq!(legacy_ok.effective_dns_resolved(), Some(true));
        assert_eq!(legacy_ok.effective_tcp_connect_attempts(), None);

        let legacy_fail: NetTargetProbe = serde_json::from_value(serde_json::json!({
            "name": "offline_target",
            "endpoint": "203.0.113.1:443",
            "reachable": false,
            "loss_pct": 100.0,
            "tcp_rtt": null
        }))
        .unwrap();
        assert_eq!(legacy_fail.effective_dns_resolved(), None);

        // 6. Malformed VerifiedWindowGoodput card lacking verified_goodput_mbps fails validate_invariants()
        let bad_card = NetQualityEvaluationSummary {
            receipt_id: None,
            label: "forged".to_string(),
            method_id: "http.download_goodput.v1".to_string(),
            direction: "down".to_string(),
            verdict: NetQualityVerdictKind::VerifiedWindowGoodput,
            proof_grade: "integrity_verified".to_string(),
            observed_bytes: 1024,
            credited_bytes: 1024,
            elapsed_ms: Some(100),
            verified_goodput_mbps: None,
            length_checked_call_mbps: None,
            non_claim_or_rejection_reason: None,
            serving_pop: None,
            tcp_info: None,
            replay_posture: None,
        };
        assert!(bad_card.validate_invariants().is_err());

        // 7. Bare HTTP 429 YouTube player response maps to RateLimited (never ATTR-NET-YOUTUBE-BOT-WALL),
        //    and PrefixOnly Reddit `{"kind":"t5"` without `data` schema is rejected.
        let yt_bare_429 = WireHttpObservation {
            status_code: Some(429),
            content_type: Some("text/plain".to_string()),
            server_header: None,
            ratelimit_remaining: None,
            body_snippet: String::new(),
            transport_error: None,
            latency_us: Some(50_000),
            body_coverage: Some(baric_net_measure::BodyCoverage::Skipped),
            body_interrupted: false,
            ..Default::default()
        };
        let v429 = classify_youtube_innertube_http(&yt_bare_429);
        assert_eq!(
            v429,
            YoutubeInnertubeVerdict::RateLimited { status_code: 429 }
        );
        assert_eq!(v429.badge(), "RATE_LIMITED_429");

        let mut np_rep = NetPostureReport {
            schema_version: NetPostureReport::SCHEMA_VERSION.to_string(),
            node_id: "n1".to_string(),
            captured_at_unix: 1,
            reddit_anon: None,
            gemini_api: None,
            openai_api: None,
            chatgpt_codex: None,
            anthropic_api: None,
            youtube_innertube: Some(synthesize_youtube_dual_stack(
                Some(FamilyEndpointProbe {
                    family: IpFamily::Ipv4,
                    latency_us: Some(50_000),
                    http_status: Some(429),
                    verdict: v429,
                    header_latency_us: None,
                    total_body_latency_us: None,
                    evidence: None,
                }),
                None,
            )),
            http3_quic_targets: vec![],
            cn_return_routes: vec![],
            active_feature_flags: vec![],
            gated_probes: vec![],
            outbound_net_bytes_est: 128,
        };
        assert!(
            !np_rep
                .evaluate_findings()
                .iter()
                .any(|f| f.rule_id == "ATTR-NET-YOUTUBE-BOT-WALL")
        );
        np_rep.youtube_innertube = None;

        let reddit_bare_t5_prefix = WireHttpObservation {
            status_code: Some(200),
            content_type: Some("application/json".to_string()),
            server_header: None,
            ratelimit_remaining: None,
            body_snippet: r#"{"kind":"t5""#.to_string(),
            transport_error: None,
            latency_us: Some(20_000),
            body_coverage: Some(baric_net_measure::BodyCoverage::PrefixOnly),
            body_interrupted: false,
            ..Default::default()
        };
        assert!(matches!(
            classify_reddit_anon_http(&reddit_bare_t5_prefix),
            RedditAnonVerdict::IncompleteResponse {
                status_code: 200,
                ..
            }
        ));

        let reddit_unknown_foo = WireHttpObservation {
            status_code: Some(200),
            content_type: Some("application/json".to_string()),
            server_header: None,
            ratelimit_remaining: None,
            body_snippet: r#"{"kind":"foo","data":{}}"#.to_string(),
            transport_error: None,
            latency_us: Some(20_000),
            body_coverage: Some(baric_net_measure::BodyCoverage::Complete),
            body_interrupted: false,
            ..Default::default()
        };
        assert!(matches!(
            classify_reddit_anon_http(&reddit_unknown_foo),
            RedditAnonVerdict::UnexpectedResponse {
                status_code: 200,
                ..
            }
        ));
        assert_eq!(one_sample.tcp_connect_failure_pct, Some(50.0));
        assert_eq!(one_sample.tcp_rtt_spread_p95_minus_p50_us, None);

        // 4. >= 2 TCP samples -> tcp_rtt_spread_p95_minus_p50_us populated
        let multi_sample = NetTargetProbe::from_dns_and_tcp_samples(
            "cloudflare",
            "1.1.1.1:443",
            true,
            vec![1_500, 1_800, 2_400],
            0,
            None,
        );
        assert_eq!(multi_sample.tcp_connect_failure_pct, Some(0.0));
        assert_eq!(multi_sample.tcp_rtt_spread_p95_minus_p50_us, Some(600));
    }

    #[test]
    fn mixed_session_enforces_strict_one_to_one_receipt_bijection_and_legacy_range_downgrade() {
        let base = sample_report(VirtKind::Kvm);
        let inv = base.inventory.clone();
        let boot = Some("boot-bijection-1".to_string());

        let old_summary_only = NetQualityEvaluationSummary {
            receipt_id: None,
            label: "live-wan-download".to_string(),
            method_id: "http.download_goodput.v1".to_string(),
            direction: "down".to_string(),
            verdict: NetQualityVerdictKind::VerifiedWindowGoodput,
            proof_grade: "integrity_verified".to_string(),
            observed_bytes: 16_384,
            credited_bytes: 16_384,
            elapsed_ms: Some(100),
            verified_goodput_mbps: Some(1.310_72),
            length_checked_call_mbps: None,
            non_claim_or_rejection_reason: None,
            serving_pop: Some("OLD-POP".to_string()),
            tcp_info: None,
            replay_posture: None,
        };

        let new_eval = NetQualityEvaluationSummary {
            receipt_id: None, // Simulates a v0.1.1 NetQualityRun frame recorded before receipt_id
            label: "live-wan-download".to_string(),
            method_id: "http.download_goodput.v1".to_string(),
            direction: "down".to_string(),
            verdict: NetQualityVerdictKind::VerifiedWindowGoodput,
            proof_grade: "integrity_verified".to_string(),
            observed_bytes: 32_768,
            credited_bytes: 16_384,
            elapsed_ms: Some(50),
            verified_goodput_mbps: Some(2.621_44),
            length_checked_call_mbps: None,
            non_claim_or_rejection_reason: None,
            serving_pop: Some("NEW-POP".to_string()),
            tcp_info: None,
            replay_posture: None,
        };

        let mut ledger = baric_net_measure::budget::BudgetLedger::new(65_536, 8, 5_000);
        let r1 = ledger.try_reserve(16_384).unwrap();
        let r2 = ledger.try_reserve(16_384).unwrap();
        ledger.settle(r1, 16_384).unwrap();
        ledger.settle(r2, 16_384).unwrap();
        let new_rcpt = NetQualityRunReceiptV1 {
            receipt_id: None,
            label: Some("live-wan-download".to_string()),
            url: "https://example.com/16k.bin".to_string(),
            family: IpFamily::Ipv4,
            observed_peer: Some("198.51.100.12:443".to_string()),
            observed_http: Some(baric_net_measure::HttpProtocol::Http1_1),
            streams: 1,
            independent_digest_supplied: true,
            requested_range_inclusive: None,
            response_content_range: None,
            target_exact_bytes: Some(16_384),
            configured_expected_total_bytes: None,
            configured_expected_sha256_hex: None,
            payload_identity: None,
            observed_sha256_hex: Some("a".repeat(64)),
            serving_pop: Some("NEW-POP".to_string()),
            server_timing: None,
            budget_receipt: ledger.into_receipt(),
            idle_http_latency: None,
            loaded_http_coverage: None,
            loaded_http_latency: None,
            concurrent_probes_descriptive_latency: None,
        };

        let frames = vec![
            JournalFrameV1::new(
                "mixed-sess",
                1,
                1_765_000_001,
                "canary-node",
                boot.clone(),
                JournalFramePayloadV1::InventorySnapshot(inv),
            ),
            JournalFrameV1::new(
                "mixed-sess",
                2,
                1_765_000_002,
                "canary-node",
                boot.clone(),
                JournalFramePayloadV1::NetQualityEvaluation(old_summary_only),
            ),
            JournalFrameV1::new(
                "mixed-sess",
                3,
                1_765_000_003,
                "canary-node",
                boot,
                JournalFramePayloadV1::NetQualityRun {
                    evaluation: new_eval,
                    receipt: Box::new(new_rcpt.clone()),
                },
            ),
        ];

        let mut bundle = synthesize_bundle_from_frames("mixed-sess", 1_765_000_010, None, &frames)
            .expect("mixed historical session should synthesize cleanly");
        assert_eq!(bundle.latest_report.net_quality_evaluations.len(), 2);
        assert_eq!(bundle.latest_report.net_quality_receipts.len(), 1);
        // Old summary-only evaluation MUST NOT borrow the newer run's receipt!
        assert_eq!(
            bundle.latest_report.net_quality_evaluations[0].receipt_id,
            None
        );
        assert_eq!(
            bundle.latest_report.net_quality_evaluations[0].replay_posture,
            Some(NetQualityReplayPosture::HistoricalUnreverified)
        );
        assert!(
            bundle.latest_report.net_quality_evaluations[1]
                .receipt_id
                .is_some()
        );
        assert_eq!(
            bundle.latest_report.net_quality_evaluations[1].receipt_id,
            bundle.latest_report.net_quality_receipts[0].receipt_id
        );
        assert_eq!(
            bundle.latest_report.net_quality_evaluations[1].replay_posture,
            Some(NetQualityReplayPosture::Reverified)
        );

        // Replay preserves identical grading
        bundle.latest_report.prepare_for_replay().unwrap();
        assert_eq!(
            bundle.latest_report.net_quality_evaluations[0].replay_posture,
            Some(NetQualityReplayPosture::HistoricalUnreverified)
        );
        assert_eq!(
            bundle.latest_report.net_quality_evaluations[1].replay_posture,
            Some(NetQualityReplayPosture::Reverified)
        );

        // Attempting to reuse the same receipt_id across two evaluations MUST fail closed!
        let mut reused = bundle.latest_report.clone();
        reused.net_quality_evaluations[0].receipt_id =
            reused.net_quality_evaluations[1].receipt_id.clone();
        assert!(reused.prepare_for_replay().is_err());

        // Dangling receipt_id MUST fail closed!
        let mut dangling = bundle.latest_report.clone();
        dangling.net_quality_evaluations[0].receipt_id = Some("nqrcpt-missing".to_string());
        assert!(dangling.prepare_for_replay().is_err());

        // Orphan unpaired receipt MUST fail closed!
        let mut orphan = bundle.latest_report.clone();
        let mut extra_rcpt = new_rcpt.clone();
        extra_rcpt.receipt_id = Some("nqrcpt-orphan".to_string());
        orphan.attach_net_quality_receipt(extra_rcpt);
        assert!(orphan.prepare_for_replay().is_err());

        // Reviewer Item #3: Legacy Range report with requested_range_inclusive=Some((0, 1023))
        // but missing response_content_range=None MUST downgrade to HistoricalUnreverified
        // (and reject forged replay_posture=Reverified)!
        let mut legacy_range_rep = sample_report(VirtKind::Kvm);
        let range_eval = NetQualityEvaluationSummary {
            receipt_id: Some("nqrcpt-legacy-range".to_string()),
            label: "live-wan-download".to_string(),
            method_id: "http.download_goodput.v1".to_string(),
            direction: "down".to_string(),
            verdict: NetQualityVerdictKind::VerifiedWindowGoodput,
            proof_grade: "integrity_verified".to_string(),
            observed_bytes: 2_048,
            credited_bytes: 1_024,
            elapsed_ms: Some(10),
            verified_goodput_mbps: Some(0.819_2),
            length_checked_call_mbps: None,
            non_claim_or_rejection_reason: None,
            serving_pop: None,
            tcp_info: None,
            replay_posture: None,
        };
        let mut range_rcpt = new_rcpt;
        range_rcpt.receipt_id = Some("nqrcpt-legacy-range".to_string());
        range_rcpt.requested_range_inclusive = Some((0, 1_023));
        range_rcpt.target_exact_bytes = Some(1_024);
        range_rcpt.response_content_range = None;
        legacy_range_rep.attach_net_quality_evaluation(range_eval);
        legacy_range_rep.attach_net_quality_receipt(range_rcpt);
        legacy_range_rep.prepare_for_replay().unwrap();
        assert_eq!(
            legacy_range_rep.net_quality_evaluations[0].replay_posture,
            Some(NetQualityReplayPosture::HistoricalUnreverified)
        );

        legacy_range_rep.net_quality_evaluations[0].replay_posture =
            Some(NetQualityReplayPosture::Reverified);
        assert!(
            legacy_range_rep
                .validate_and_classify_net_quality()
                .is_err()
        );
    }
}
