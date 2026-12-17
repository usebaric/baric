use crate::{
    BenchmarkSuiteResult, EvidenceReport, Finding, FindingSeverity, HostInventory,
    NetPostureReport, PressureTelemetry, ReportProjectionOriginV1, ReportSectionProvenanceV1,
    SectionProvenanceEntryV1, attribution::merge_findings_dedup, redact_yabs_public_text,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// Boot-scoped static hardware & virtualization cache (`host-fingerprint.v1.json`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HostFingerprintV1 {
    pub schema_version: String,
    pub node_id: String,
    pub boot_id: Option<String>,
    pub captured_at_unix: u64,
    pub inventory: HostInventory,
}

impl HostFingerprintV1 {
    pub const SCHEMA_VERSION: &'static str = "baric.fingerprint.v1";

    pub fn new(
        node_id: impl Into<String>,
        boot_id: Option<String>,
        captured_at_unix: u64,
        inventory: HostInventory,
    ) -> Self {
        Self {
            schema_version: Self::SCHEMA_VERSION.to_string(),
            node_id: node_id.into(),
            boot_id: boot_id
                .map(|b| b.trim().to_string())
                .filter(|b| !b.is_empty()),
            captured_at_unix,
            inventory,
        }
    }

    pub fn matches_boot_id(&self, current_boot_id: Option<&str>) -> bool {
        match (self.boot_id.as_deref(), current_boot_id.map(str::trim)) {
            (Some(a), Some(b)) if !a.is_empty() && !b.is_empty() => a == b,
            _ => false,
        }
    }
}

/// Staged event payloads written incrementally to `sessions/<session_id>.ndjson`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "frame_kind", content = "payload", rename_all = "snake_case")]
#[allow(clippy::large_enum_variant)]
pub enum JournalFramePayloadV1 {
    InventorySnapshot(HostInventory),
    PressureSample(PressureTelemetry),
    BenchmarkSweep {
        telemetry: PressureTelemetry,
        benchmarks: BenchmarkSuiteResult,
    },
    NetPosture(NetPostureReport),
    NetQualityEvaluation(crate::NetQualityEvaluationSummary),
    NetQualityRun {
        evaluation: crate::NetQualityEvaluationSummary,
        receipt: Box<crate::NetQualityRunReceiptV1>,
    },
}

/// Single newline-delimited JSON record in `baric.journal.v1`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct JournalFrameV1 {
    pub schema_version: String,
    pub session_id: String,
    pub seq: u64,
    pub captured_at_unix: u64,
    pub node_id: String,
    pub boot_id: Option<String>,
    pub frame: JournalFramePayloadV1,
}

impl JournalFrameV1 {
    pub const SCHEMA_VERSION: &'static str = "baric.journal.v1";

    pub fn new(
        session_id: impl Into<String>,
        seq: u64,
        captured_at_unix: u64,
        node_id: impl Into<String>,
        boot_id: Option<String>,
        frame: JournalFramePayloadV1,
    ) -> Self {
        Self {
            schema_version: Self::SCHEMA_VERSION.to_string(),
            session_id: session_id.into(),
            seq,
            captured_at_unix,
            node_id: node_id.into(),
            boot_id: boot_id
                .map(|b| b.trim().to_string())
                .filter(|b| !b.is_empty()),
            frame,
        }
    }
}

/// Nearest-rank longitudinal summary statistics across a `watch` / `schedule` session.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct MetricWindowStats {
    pub samples: usize,
    pub median: f32,
    pub p95: f32,
    pub max: f32,
}

impl MetricWindowStats {
    pub fn from_values(mut vals: Vec<f32>) -> Option<Self> {
        vals.retain(|v| v.is_finite());
        if vals.is_empty() {
            return None;
        }
        vals.sort_by(|a, b| a.total_cmp(b));
        let n = vals.len();
        let idx = |pct: usize| -> usize { (n * pct).div_ceil(100).saturating_sub(1).min(n - 1) };
        Some(Self {
            samples: n,
            median: vals[idx(50)],
            p95: vals[idx(95)],
            max: vals[n - 1],
        })
    }
}

/// Per-metric longitudinal coverage diagnostics (`F03`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MetricCoverageStats {
    pub valid_samples: usize,
    pub missing_samples: usize,
    pub max_gap_secs: u64,
    pub effective_span_secs: u64,
}

impl MetricCoverageStats {
    fn from_timed_samples(total_attempts: usize, mut timestamps: Vec<u64>) -> Self {
        timestamps.sort_unstable();
        let valid_samples = timestamps.len();
        let missing_samples = total_attempts.saturating_sub(valid_samples);
        if timestamps.len() < 2 {
            return Self {
                valid_samples,
                missing_samples,
                max_gap_secs: 0,
                effective_span_secs: 0,
            };
        }
        let mut max_gap_secs = 0u64;
        for pair in timestamps.windows(2) {
            max_gap_secs = max_gap_secs.max(pair[1].saturating_sub(pair[0]));
        }
        let effective_span_secs = timestamps
            .last()
            .copied()
            .unwrap_or(0)
            .saturating_sub(timestamps.first().copied().unwrap_or(0));
        Self {
            valid_samples,
            missing_samples,
            max_gap_secs,
            effective_span_secs,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct WatchWindowSummary {
    pub total_frames: usize,
    pub pressure_samples: usize,
    pub sweep_samples: usize,
    #[serde(default)]
    pub skipped_sweep_samples: usize,
    pub first_unix: u64,
    pub last_unix: u64,
    pub span_secs: u64,
    pub distinct_boot_ids: usize,
    #[serde(default)]
    pub retained_first_seq: u64,
    #[serde(default)]
    pub retained_last_seq: u64,
    #[serde(default)]
    pub journal_compacted: bool,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub dropped_seq_frames: u64,
    #[serde(default)]
    pub clock_regression_observed: bool,
    #[serde(default)]
    pub boot_continuity_unknown: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub steal_coverage: Option<MetricCoverageStats>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub io_psi_coverage: Option<MetricCoverageStats>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fdatasync_coverage: Option<MetricCoverageStats>,
    pub cpu_steal_pct: Option<MetricWindowStats>,
    pub cpu_psi_pct: Option<MetricWindowStats>,
    pub io_psi_full_pct: Option<MetricWindowStats>,
    pub fdatasync_p99_ms: Option<MetricWindowStats>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_boot_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_boot_first_unix: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_boot_last_unix: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_boot_cpu_steal_pct: Option<MetricWindowStats>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_boot_cpu_psi_pct: Option<MetricWindowStats>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_boot_io_psi_full_pct: Option<MetricWindowStats>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_boot_fdatasync_p99_ms: Option<MetricWindowStats>,
    pub peak_to_baseline_steal_delta_pct: Option<f32>,
    pub peak_to_baseline_fsync_ratio: Option<f32>,
}

fn is_zero_u64(v: &u64) -> bool {
    *v == 0
}

/// Neutral, strictly technical operational quality posture for Deployment Quality Assessment (`baric.deployment_quality.v1`).
/// Never emits commercial transaction advice (keep/migrate/refund/cancel).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeploymentQualityPostureV1 {
    BaselineConsistent,
    PrimeTimeContentionObserved,
    PersistentDegradationOrHazard,
    InsufficientCoverage,
}

impl DeploymentQualityPostureV1 {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::BaselineConsistent => "baseline_consistent",
            Self::PrimeTimeContentionObserved => "prime_time_contention_observed",
            Self::PersistentDegradationOrHazard => "persistent_degradation_or_hazard",
            Self::InsufficientCoverage => "insufficient_coverage",
        }
    }
}

/// Multi-window prime-time (`20:00-23:30` local timezone) coverage classification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeploymentAssessmentCoverageV1 {
    TwoConsecutivePrimeTimeWindows,
    SinglePrimeTimeWindow,
    InsufficientPrimeTimeWindows,
}

impl DeploymentAssessmentCoverageV1 {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::TwoConsecutivePrimeTimeWindows => "two_consecutive_prime_time_windows",
            Self::SinglePrimeTimeWindow => "single_prime_time_window",
            Self::InsufficientPrimeTimeWindows => "insufficient_prime_time_windows",
        }
    }
}

/// Day-0 / first-sample baseline snapshot used to anchor longitudinal drift and evening spikes.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct InitialSweepBaselineV1 {
    pub captured_at_unix: u64,
    pub idle_gated: bool,
    pub cpu_steal_pct: Option<f32>,
    pub cpu_psi_pct: Option<f32>,
    pub io_psi_full_pct: Option<f32>,
    pub fdatasync_p99_ms: Option<f32>,
}

/// Per-evening prime-time (`20:00–23:30` local node/user timezone) contention scorecard.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PrimeTimeWindowReportV1 {
    pub local_date: String,
    pub local_day_index: i64,
    pub pressure_samples: usize,
    pub idle_gated_sweeps: usize,
    pub first_unix: u64,
    pub last_unix: u64,
    pub cpu_steal_pct: Option<MetricWindowStats>,
    pub cpu_psi_pct: Option<MetricWindowStats>,
    pub io_psi_full_pct: Option<MetricWindowStats>,
    pub fdatasync_p99_ms: Option<MetricWindowStats>,
    pub steal_delta_vs_baseline_pct: Option<f32>,
    pub fdatasync_spike_ratio_vs_baseline: Option<f32>,
    pub contended: bool,
    pub severe_collapse: bool,
    pub breach_reasons: Vec<String>,
}

/// Structured three-question technical diagnostic summary mandated for neutral operational evaluation:
///   1. `what_was_observed` — Empirical measurements, quantiles, sample counts, and coverage.
///   2. `baseline_and_reference_changes` — Quantitative deltas/ratios vs Day-0/off-peak baseline & BB-26 reference.
///   3. `technical_next_steps` — Concrete engineering verification, isolation, and tuning techniques.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeploymentDiagnosticSummaryV1 {
    pub what_was_observed: Vec<String>,
    pub baseline_and_reference_changes: Vec<String>,
    pub technical_next_steps: Vec<String>,
}

/// Canonical neutral Deployment Quality Assessment report (`baric.deployment_quality.v1`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DeploymentQualityAssessmentV1 {
    pub schema_version: String,
    pub posture: DeploymentQualityPostureV1,
    pub provisional: bool,
    pub coverage: DeploymentAssessmentCoverageV1,
    pub timezone_label: String,
    pub tz_offset_mins: i32,
    pub prime_time_window_local: String,
    pub span_hours: f32,
    pub distinct_evening_windows: usize,
    pub max_consecutive_evening_windows: usize,
    pub consecutive_contended_evenings: usize,
    pub initial_sweep: Option<InitialSweepBaselineV1>,
    pub off_peak_pressure_samples: usize,
    pub off_peak_idle_gated_sweeps: usize,
    pub off_peak_cpu_steal_pct: Option<MetricWindowStats>,
    pub off_peak_cpu_psi_pct: Option<MetricWindowStats>,
    pub off_peak_io_psi_full_pct: Option<MetricWindowStats>,
    pub off_peak_fdatasync_p99_ms: Option<MetricWindowStats>,
    pub evening_windows: Vec<PrimeTimeWindowReportV1>,
    pub rationale: Vec<String>,
    pub assessment_digest_fnv64: String,
    pub diagnostic_summary: DeploymentDiagnosticSummaryV1,
}

impl DeploymentQualityAssessmentV1 {
    pub const SCHEMA_VERSION: &'static str = "baric.deployment_quality.v1";
}

#[derive(Debug, Deserialize)]
struct LegacyPrimeTimeAssessmentWireV1 {
    #[serde(default)]
    verdict: Option<String>,
    #[serde(default)]
    provisional: bool,
    #[serde(default)]
    completeness: Option<String>,
    timezone_label: String,
    tz_offset_mins: i32,
    prime_time_window_local: String,
    span_hours: f32,
    distinct_evening_windows: usize,
    max_consecutive_evening_windows: usize,
    consecutive_contended_evenings: usize,
    #[serde(default)]
    initial_sweep: Option<InitialSweepBaselineV1>,
    #[serde(default)]
    off_peak_pressure_samples: usize,
    #[serde(default)]
    off_peak_idle_gated_sweeps: usize,
    #[serde(default)]
    off_peak_cpu_steal_pct: Option<MetricWindowStats>,
    #[serde(default)]
    off_peak_cpu_psi_pct: Option<MetricWindowStats>,
    #[serde(default)]
    off_peak_io_psi_full_pct: Option<MetricWindowStats>,
    #[serde(default)]
    off_peak_fdatasync_p99_ms: Option<MetricWindowStats>,
    #[serde(default)]
    evening_windows: Vec<PrimeTimeWindowReportV1>,
    #[serde(default)]
    rationale: Vec<String>,
}

fn is_legacy_commercial_finding(f: &Finding) -> bool {
    f.rule_id.starts_with("ATTR-REFUND-") || f.scope == "refund_window_audit"
}

fn sanitize_legacy_rationale(lines: Vec<String>) -> Vec<String> {
    lines
        .into_iter()
        .map(|l| l.replace("during audit window", "during assessment window"))
        .filter(|l| {
            let low = l.to_ascii_lowercase();
            !low.contains("refund")
                && !low.contains("migration")
                && !low.contains("cancel")
                && !l.contains("退款")
                && !l.contains("迁移")
                && !l.contains("解约")
        })
        .collect()
}

fn dqa_longitudinal_finding(dqa: &DeploymentQualityAssessmentV1) -> Option<Finding> {
    match dqa.posture {
        DeploymentQualityPostureV1::PrimeTimeContentionObserved if !dqa.provisional => {
            Some(Finding {
                rule_id: "ATTR-DQA-PRIME-TIME-CONTENTION".to_string(),
                severity: FindingSeverity::Warning,
                scope: "deployment_quality".to_string(),
                title: format!(
                    "Recurring prime-time contention observed across {} consecutive evening ({}) windows",
                    dqa.consecutive_contended_evenings, dqa.timezone_label
                ),
                observed_evidence: dqa.rationale.clone(),
                missing_evidence: vec![],
                reversible_next_step: "Correlate guest cron/systemd timers against 20:00-23:30 local windows, bound worker concurrency to off-peak headroom, and share the reproducible baric.bundle.v1 telemetry receipt for hypervisor scheduler or storage queue isolation.".to_string(),
            })
        }
        DeploymentQualityPostureV1::PersistentDegradationOrHazard => Some(Finding {
            rule_id: "ATTR-DQA-PERSISTENT-DEGRADATION".to_string(),
            severity: FindingSeverity::Critical,
            scope: "deployment_quality".to_string(),
            title: "Persistent multi-window performance degradation or storage durability hazard observed".to_string(),
            observed_evidence: dqa.rationale.clone(),
            missing_evidence: vec![],
            reversible_next_step: "Inspect backing storage mount topology, off-peak hypervisor CPU steal/I/O PSI baselines, and kernel boot_id stability (`journalctl --list-boots`); isolate latency-sensitive WAL/database workloads onto local block storage with verified fdatasync latency.".to_string(),
        }),
        _ => None,
    }
}

/// Canonical lossless exchange bundle (`baric.bundle.v1`) synthesized by `baric analyze`
/// for Share Wall ingestion, D1/R2 archival, and longitudinal evening-peak attribution.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct BaricBundleV1 {
    pub schema_version: String,
    pub session_id: String,
    pub node_id: String,
    pub synthesized_at_unix: u64,
    pub fingerprint: HostFingerprintV1,
    pub watch_summary: WatchWindowSummary,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deployment_quality: Option<DeploymentQualityAssessmentV1>,
    pub latest_report: EvidenceReport,
    pub latest_net_posture: Option<NetPostureReport>,
    pub longitudinal_findings: Vec<Finding>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_bundle_digest_fnv64: Option<String>,
    pub bundle_digest_fnv64: String,
}

impl<'de> Deserialize<'de> for BaricBundleV1 {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        #[derive(Deserialize)]
        struct BaricBundleWireV1 {
            schema_version: String,
            session_id: String,
            node_id: String,
            synthesized_at_unix: u64,
            fingerprint: HostFingerprintV1,
            watch_summary: WatchWindowSummary,
            #[serde(default)]
            deployment_quality: Option<DeploymentQualityAssessmentV1>,
            #[serde(default, rename = "refund_window_audit")]
            legacy_prime_time_audit: Option<LegacyPrimeTimeAssessmentWireV1>,
            latest_report: EvidenceReport,
            #[serde(default)]
            latest_net_posture: Option<NetPostureReport>,
            #[serde(default)]
            longitudinal_findings: Vec<Finding>,
            #[serde(default)]
            source_bundle_digest_fnv64: Option<String>,
            #[serde(default)]
            bundle_digest_fnv64: String,
        }

        let mut wire = BaricBundleWireV1::deserialize(deserializer)?;
        wire.longitudinal_findings
            .retain(|f| !is_legacy_commercial_finding(f));
        wire.latest_report
            .findings
            .retain(|f| !is_legacy_commercial_finding(f));
        if let Some(proj) = wire.latest_report.projection_origin.as_mut() {
            proj.historical_longitudinal_findings
                .retain(|f| !is_legacy_commercial_finding(f));
        }

        let deployment_quality = match (wire.deployment_quality, wire.legacy_prime_time_audit) {
            (Some(dqa), _) => Some(dqa),
            (None, Some(legacy)) => {
                let coverage = match legacy.completeness.as_deref() {
                    Some("complete48h_two_evenings" | "complete_48h_two_evenings") => {
                        DeploymentAssessmentCoverageV1::TwoConsecutivePrimeTimeWindows
                    }
                    Some("partial_single_evening" | "single_prime_time_window") => {
                        DeploymentAssessmentCoverageV1::SinglePrimeTimeWindow
                    }
                    _ => DeploymentAssessmentCoverageV1::InsufficientPrimeTimeWindows,
                };
                let has_netfs_hazard = wire
                    .latest_report
                    .findings
                    .iter()
                    .any(|f| f.rule_id == "ATTR-STORAGE-NETFS-DB-HAZARD")
                    || wire
                        .fingerprint
                        .inventory
                        .mounts
                        .iter()
                        .any(|m| m.mount_point == "/" && m.is_network_or_fuse);
                let chronic_off_peak = legacy
                    .off_peak_cpu_steal_pct
                    .is_some_and(|s| s.median >= 15.0)
                    || legacy
                        .off_peak_io_psi_full_pct
                        .is_some_and(|s| s.p95 >= 25.0)
                    || legacy
                        .off_peak_fdatasync_p99_ms
                        .is_some_and(|s| s.median >= 40.0)
                    || wire.watch_summary.distinct_boot_ids >= 3;
                let posture = if legacy.verdict.as_deref() == Some("REFUND_NOW")
                    || has_netfs_hazard
                    || chronic_off_peak
                {
                    DeploymentQualityPostureV1::PersistentDegradationOrHazard
                } else if legacy.consecutive_contended_evenings > 0
                    || legacy.evening_windows.iter().any(|w| w.contended)
                {
                    DeploymentQualityPostureV1::PrimeTimeContentionObserved
                } else if !legacy.provisional
                    && coverage == DeploymentAssessmentCoverageV1::TwoConsecutivePrimeTimeWindows
                {
                    DeploymentQualityPostureV1::BaselineConsistent
                } else {
                    DeploymentQualityPostureV1::InsufficientCoverage
                };
                let provisional = match posture {
                    DeploymentQualityPostureV1::PersistentDegradationOrHazard => false,
                    DeploymentQualityPostureV1::PrimeTimeContentionObserved => {
                        legacy.consecutive_contended_evenings < 2
                    }
                    DeploymentQualityPostureV1::BaselineConsistent => false,
                    DeploymentQualityPostureV1::InsufficientCoverage => true,
                };
                let rationale = sanitize_legacy_rationale(legacy.rationale);
                let base_steal = legacy
                    .off_peak_cpu_steal_pct
                    .map(|s| s.median)
                    .or_else(|| legacy.initial_sweep.as_ref().and_then(|s| s.cpu_steal_pct));
                let base_fsync = legacy
                    .off_peak_fdatasync_p99_ms
                    .map(|s| s.median)
                    .or_else(|| {
                        legacy
                            .initial_sweep
                            .as_ref()
                            .filter(|s| s.idle_gated)
                            .and_then(|s| s.fdatasync_p99_ms)
                    });
                let digest_seed = format!(
                    "baric.deployment_quality.v1|{}|{}|{}|{}|{}|{:.2}|{}|{}|{:?}",
                    wire.session_id,
                    wire.node_id,
                    posture.as_str(),
                    provisional,
                    legacy.tz_offset_mins,
                    legacy.span_hours,
                    legacy.max_consecutive_evening_windows,
                    legacy.consecutive_contended_evenings,
                    rationale
                );
                let assessment_digest_fnv64 = fnv1a64_hex(digest_seed.as_bytes());
                let diagnostic_summary = build_deployment_diagnostic_summary(
                    &wire.node_id,
                    &wire.session_id,
                    &wire.fingerprint.inventory,
                    posture,
                    provisional,
                    coverage,
                    &legacy.timezone_label,
                    legacy.span_hours,
                    wire.watch_summary.distinct_boot_ids,
                    legacy.off_peak_pressure_samples,
                    legacy.off_peak_idle_gated_sweeps,
                    base_steal,
                    base_fsync,
                    &legacy.evening_windows,
                    &rationale,
                    &assessment_digest_fnv64,
                );
                let migrated = DeploymentQualityAssessmentV1 {
                    schema_version: DeploymentQualityAssessmentV1::SCHEMA_VERSION.to_string(),
                    posture,
                    provisional,
                    coverage,
                    timezone_label: legacy.timezone_label,
                    tz_offset_mins: legacy.tz_offset_mins,
                    prime_time_window_local: legacy.prime_time_window_local,
                    span_hours: legacy.span_hours,
                    distinct_evening_windows: legacy.distinct_evening_windows,
                    max_consecutive_evening_windows: legacy.max_consecutive_evening_windows,
                    consecutive_contended_evenings: legacy.consecutive_contended_evenings,
                    initial_sweep: legacy.initial_sweep,
                    off_peak_pressure_samples: legacy.off_peak_pressure_samples,
                    off_peak_idle_gated_sweeps: legacy.off_peak_idle_gated_sweeps,
                    off_peak_cpu_steal_pct: legacy.off_peak_cpu_steal_pct,
                    off_peak_cpu_psi_pct: legacy.off_peak_cpu_psi_pct,
                    off_peak_io_psi_full_pct: legacy.off_peak_io_psi_full_pct,
                    off_peak_fdatasync_p99_ms: legacy.off_peak_fdatasync_p99_ms,
                    evening_windows: legacy.evening_windows,
                    rationale,
                    assessment_digest_fnv64,
                    diagnostic_summary,
                };
                if let Some(f) = dqa_longitudinal_finding(&migrated) {
                    merge_findings_dedup(&mut wire.longitudinal_findings, [f.clone()]);
                    merge_findings_dedup(&mut wire.latest_report.findings, [f]);
                }
                Some(migrated)
            }
            (None, None) => None,
        };

        Ok(BaricBundleV1 {
            schema_version: wire.schema_version,
            session_id: wire.session_id,
            node_id: wire.node_id,
            synthesized_at_unix: wire.synthesized_at_unix,
            fingerprint: wire.fingerprint,
            watch_summary: wire.watch_summary,
            deployment_quality,
            latest_report: wire.latest_report,
            latest_net_posture: wire.latest_net_posture,
            longitudinal_findings: wire.longitudinal_findings,
            source_bundle_digest_fnv64: wire.source_bundle_digest_fnv64,
            bundle_digest_fnv64: wire.bundle_digest_fnv64,
        })
    }
}

impl BaricBundleV1 {
    pub const SCHEMA_VERSION: &'static str = "baric.bundle.v1";

    /// Validate and prepare a `BaricBundleV1` for lossless `baric replay` or Cloud ingestion (`F01`, `F05`).
    /// Preserves structured `latest_net_posture` service findings and longitudinal findings idempotently,
    /// while verifying `latest_report` receipts and cached `BB-26` summaries against primitive inputs.
    pub fn prepare_for_replay(&mut self) -> Result<(), String> {
        if self.latest_report.net_posture.is_none() {
            self.latest_report.net_posture = self.latest_net_posture.clone();
        }
        if self.latest_report.section_provenance.is_none()
            && let Some(suite) = &self.latest_report.benchmarks
            && suite.telemetry_during_sweep.is_none()
        {
            self.latest_report.section_provenance = Some(ReportSectionProvenanceV1 {
                inventory: None,
                telemetry: Some(SectionProvenanceEntryV1 {
                    source_frame_seq: None,
                    node_id: self.node_id.clone(),
                    boot_id: self.fingerprint.boot_id.clone(),
                    captured_at_unix: Some(self.latest_report.generated_at_unix),
                    window_ms: Some(self.latest_report.telemetry.sample_window_ms),
                    phase: "legacy_bundle_latest_snapshot".to_string(),
                }),
                benchmarks: Some(SectionProvenanceEntryV1 {
                    source_frame_seq: suite.source_frame_seq,
                    node_id: self.node_id.clone(),
                    boot_id: self.fingerprint.boot_id.clone(),
                    captured_at_unix: suite.captured_at_unix,
                    window_ms: Some(suite.receipt.wall_time_ms),
                    phase: "legacy_bundle_sweep_origin_unspecified".to_string(),
                }),
                net_posture: self
                    .latest_net_posture
                    .as_ref()
                    .map(|np| SectionProvenanceEntryV1 {
                        source_frame_seq: None,
                        node_id: np.node_id.clone(),
                        boot_id: self.fingerprint.boot_id.clone(),
                        captured_at_unix: Some(np.captured_at_unix),
                        window_ms: None,
                        phase: "legacy_bundle_net_posture".to_string(),
                    }),
            });
        }

        self.latest_report.prepare_for_replay()?;

        // Rebuild `longitudinal_findings`: re-derive service findings from structured `latest_net_posture`,
        // and preserve verified/historical longitudinal watch & deployment-quality findings without duplication.
        let mut rebuilt_longitudinal: Vec<Finding> = self
            .longitudinal_findings
            .iter()
            .filter(|f| {
                !is_legacy_commercial_finding(f)
                    && matches!(
                        f.scope.as_str(),
                        "longitudinal_watch" | "deployment_quality"
                    )
            })
            .cloned()
            .collect();
        if let Some(dqa) = &self.deployment_quality
            && let Some(dqa_f) = dqa_longitudinal_finding(dqa)
        {
            merge_findings_dedup(&mut rebuilt_longitudinal, [dqa_f]);
        }
        if let Some(np) = &self.latest_net_posture {
            merge_findings_dedup(&mut rebuilt_longitudinal, np.evaluate_findings());
        } else {
            // Historical service findings on a legacy bundle lacking `latest_net_posture`
            for f in &self.longitudinal_findings {
                if f.rule_id.starts_with("ATTR-NET-") && f.scope.starts_with("network_") {
                    let mut hist = f.clone();
                    if !hist
                        .missing_evidence
                        .iter()
                        .any(|m| m.contains("historical_unreverified"))
                    {
                        hist.missing_evidence.push(
                            "net_posture: historical_unreverified (raw service posture absent)"
                                .to_string(),
                        );
                    }
                    merge_findings_dedup(&mut rebuilt_longitudinal, [hist]);
                }
            }
        }
        self.longitudinal_findings = rebuilt_longitudinal;

        merge_findings_dedup(
            &mut self.latest_report.findings,
            self.longitudinal_findings.iter().cloned(),
        );

        let incoming_digest = std::mem::take(&mut self.bundle_digest_fnv64);
        let current_bytes = serde_json::to_vec(self)
            .map_err(|e| format!("failed to serialize bundle for replay digest check: {e}"))?;
        let current_fnv64 = fnv1a64_hex(&current_bytes);
        if incoming_digest.is_empty() {
            self.bundle_digest_fnv64 = current_fnv64;
        } else if incoming_digest == current_fnv64 {
            self.bundle_digest_fnv64 = incoming_digest;
        } else {
            if self.source_bundle_digest_fnv64.is_none() {
                self.source_bundle_digest_fnv64 = Some(incoming_digest);
            }
            self.recompute_digest()?;
        }
        Ok(())
    }

    /// Project a `BaricBundleV1` into a `report.v1` [`EvidenceReport`] with explicit projection
    /// provenance (`projection_origin`) and `net_posture` so `baric replay --evidence bundle.json --json`
    /// keeps `report.v1` wire compatibility without dropping service or longitudinal findings (`F01`).
    /// Recomputes `self.bundle_digest_fnv64` canonically by serializing the bundle with an empty
    /// digest string and hashing with 64-bit FNV-1a (`H06`).
    pub fn recompute_digest(&mut self) -> Result<(), String> {
        self.bundle_digest_fnv64.clear();
        let canonical_bytes = serde_json::to_vec(self)
            .map_err(|e| format!("failed to serialize bundle for digest computation: {e}"))?;
        self.bundle_digest_fnv64 = fnv1a64_hex(&canonical_bytes);
        Ok(())
    }

    /// Attaches a `YabsCompatSummaryV1` to `self.latest_report` while preserving all bundle-level
    /// `longitudinal_findings` (watch contention & deployment quality findings) and recomputing
    /// `self.bundle_digest_fnv64` canonically (`H06`).
    pub fn attach_yabs_compat(&mut self, yabs: crate::YabsCompatSummaryV1) -> Result<(), String> {
        if self.latest_report.net_posture.is_none() {
            self.latest_report.net_posture = self.latest_net_posture.clone();
        }
        self.latest_report.attach_yabs_compat(yabs);
        merge_findings_dedup(
            &mut self.latest_report.findings,
            self.longitudinal_findings.iter().cloned(),
        );
        self.recompute_digest()
    }

    pub fn project_to_report_v1(&self) -> Result<EvidenceReport, String> {
        let mut copy = self.clone();
        copy.prepare_for_replay()?;
        let hist_longitudinal: Vec<Finding> = copy
            .longitudinal_findings
            .iter()
            .filter(|f| {
                !is_legacy_commercial_finding(f)
                    && matches!(
                        f.scope.as_str(),
                        "longitudinal_watch" | "deployment_quality"
                    )
            })
            .cloned()
            .collect();
        let mut report = copy.latest_report;
        if report.net_posture.is_none() {
            report.net_posture = copy.latest_net_posture;
        }
        report.projection_origin = Some(ReportProjectionOriginV1 {
            source_schema: Self::SCHEMA_VERSION.to_string(),
            session_id: copy.session_id,
            bundle_digest_fnv64: copy.bundle_digest_fnv64,
            historical_longitudinal_findings: hist_longitudinal,
        });
        report.recompute_findings();
        Ok(report)
    }
}

/// Deterministic 64-bit FNV-1a lowercase hex digest (16 hex characters, Zero-IO, no external deps).
pub fn fnv1a64_hex(bytes: &[u8]) -> String {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in bytes {
        hash ^= b as u64;
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    format!("{hash:016x}")
}

/// Parses a UTC timezone offset string (`"UTC"`, `"Z"`, `"+08:00"`, `"-05:00"`, `"+0800"`,
/// `"UTC+8"`, `"UTC-04:30"`, or integer minutes `"-300"`..`"480"`) into bounded minutes `[-840, 840]`.
pub fn parse_tz_offset_mins(raw: &str) -> Result<i32, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("timezone offset cannot be empty".to_string());
    }
    if trimmed.eq_ignore_ascii_case("utc")
        || trimmed.eq_ignore_ascii_case("z")
        || trimmed.eq_ignore_ascii_case("gmt")
    {
        return Ok(0);
    }
    let body = if trimmed.len() >= 3
        && (trimmed[..3].eq_ignore_ascii_case("utc") || trimmed[..3].eq_ignore_ascii_case("gmt"))
    {
        trimmed[3..].trim()
    } else {
        trimmed
    };
    if body.is_empty() {
        return Ok(0);
    }

    let (sign, rest) = if let Some(r) = body.strip_prefix('+') {
        (1i32, r)
    } else if let Some(r) = body.strip_prefix('-') {
        (-1i32, r)
    } else {
        // Bare integer: treat `-24..=24`? No, bare unsigned integer like `"0"` -> 0, otherwise require +/- or parse mins
        if body == "0" {
            return Ok(0);
        }
        return Err(format!(
            "invalid timezone offset '{raw}' (expected 'UTC', '+08:00', '-05:00', or 'UTC+8')"
        ));
    };

    let total_mins = if let Some((h_str, m_str)) = rest.split_once(':') {
        if h_str.is_empty() || h_str.len() > 2 || m_str.len() != 2 {
            return Err(format!(
                "invalid HH:MM timezone offset '{raw}' (expected '+HH:MM' or '-HH:MM')"
            ));
        }
        let hrs: i32 = h_str
            .parse()
            .map_err(|_| format!("invalid hour in timezone offset '{raw}'"))?;
        let mins: i32 = m_str
            .parse()
            .map_err(|_| format!("invalid minute in timezone offset '{raw}'"))?;
        if hrs > 14 || mins > 59 {
            return Err(format!(
                "timezone offset '{raw}' out of range [-14:00, +14:00]"
            ));
        }
        sign * (hrs * 60 + mins)
    } else if rest.len() == 4 && rest.bytes().all(|b| b.is_ascii_digit()) {
        let hrs: i32 = rest[..2]
            .parse()
            .map_err(|_| format!("invalid hour in timezone offset '{raw}'"))?;
        let mins: i32 = rest[2..]
            .parse()
            .map_err(|_| format!("invalid minute in timezone offset '{raw}'"))?;
        if hrs > 14 || mins > 59 {
            return Err(format!(
                "timezone offset '{raw}' out of range [-14:00, +14:00]"
            ));
        }
        sign * (hrs * 60 + mins)
    } else if rest.len() <= 2 && rest.bytes().all(|b| b.is_ascii_digit()) {
        let hrs: i32 = rest
            .parse()
            .map_err(|_| format!("invalid hour in timezone offset '{raw}'"))?;
        if hrs > 14 {
            return Err(format!(
                "timezone offset '{raw}' out of range [-14:00, +14:00]"
            ));
        }
        sign * hrs * 60
    } else {
        return Err(format!(
            "invalid timezone offset '{raw}' (expected 'UTC', '+08:00', '-05:00', or 'UTC+8')"
        ));
    };

    if !(-840..=840).contains(&total_mins) {
        return Err(format!(
            "timezone offset '{raw}' out of range [-14:00, +14:00]"
        ));
    }
    Ok(total_mins)
}

/// Formats bounded UTC offset minutes into `"UTC+HH:MM"` or `"UTC-HH:MM"`.
pub fn format_tz_offset_mins(tz_offset_mins: i32) -> String {
    let clamped = tz_offset_mins.clamp(-840, 840);
    let sign = if clamped < 0 { '-' } else { '+' };
    let abs = clamped.unsigned_abs();
    format!("UTC{sign}{:02}:{:02}", abs / 60, abs % 60)
}

/// Proleptic Gregorian civil calendar date `(year, month, day)` from days since `1970-01-01`
/// (Howard Hinnant's algorithm, 100% Zero-IO).
pub fn civil_ymd_from_unix_days(days_since_epoch: i64) -> (i32, u32, u32) {
    let z = days_since_epoch + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u32; // [0, 146096]
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365; // [0, 399]
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
    let mp = (5 * doy + 2) / 153; // [0, 11]
    let d = doy - (153 * mp + 2) / 5 + 1; // [1, 31]
    let m = if mp < 10 { mp + 3 } else { mp - 9 }; // [1, 12]
    let year = (y + if m <= 2 { 1 } else { 0 }) as i32;
    (year, m, d)
}

/// Returns `(local_day_index, "YYYY-MM-DD", is_prime_time_2000_2330)` for `ts_unix` at `tz_offset_mins`.
pub fn classify_local_prime_time(ts_unix: u64, tz_offset_mins: i32) -> (i64, String, bool) {
    let offset_secs = (tz_offset_mins.clamp(-840, 840) as i64) * 60;
    let local_secs = (ts_unix as i64).saturating_add(offset_secs);
    let day_index = local_secs.div_euclid(86_400);
    let sec_of_day = local_secs.rem_euclid(86_400);
    let (y, m, d) = civil_ymd_from_unix_days(day_index);
    let date_str = format!("{y:04}-{m:02}-{d:02}");
    // Prime-time window: 20:00:00 ..= 23:30:59 local time
    let prime_start = 20 * 3600;
    let prime_end = 23 * 3600 + 30 * 60 + 59;
    let is_prime = (prime_start..=prime_end).contains(&sec_of_day);
    (day_index, date_str, is_prime)
}

struct AuditSamplePoint {
    captured_at_unix: u64,
    cpu_steal_pct: Option<f32>,
    cpu_psi_pct: Option<f32>,
    io_psi_full_pct: Option<f32>,
    cgroup_throttled_pct: Option<f32>,
    idle_gated_fdatasync_p99_ms: Option<f32>,
    is_sweep: bool,
    sweep_idle_gated: bool,
}

#[derive(Default)]
struct WindowAccumulator {
    local_date: String,
    local_day_index: i64,
    first_unix: Option<u64>,
    last_unix: Option<u64>,
    pressure_samples: usize,
    idle_gated_sweeps: usize,
    steal_vals: Vec<f32>,
    host_cpu_psi_vals: Vec<f32>,
    io_psi_vals: Vec<f32>,
    fsync_vals: Vec<f32>,
}

impl WindowAccumulator {
    fn push(&mut self, pt: &AuditSamplePoint) {
        self.first_unix = Some(
            self.first_unix
                .map_or(pt.captured_at_unix, |cur| cur.min(pt.captured_at_unix)),
        );
        self.last_unix = Some(
            self.last_unix
                .map_or(pt.captured_at_unix, |cur| cur.max(pt.captured_at_unix)),
        );
        self.pressure_samples += 1;
        if let Some(st) = pt.cpu_steal_pct {
            self.steal_vals.push(st);
        }
        // Only attribute CPU PSI stall to host contention when the guest cgroup was NOT locally throttled
        let locally_throttled = pt.cgroup_throttled_pct.is_some_and(|cg| cg >= 5.0)
            && pt.cpu_steal_pct.unwrap_or(0.0) < 5.0;
        if !locally_throttled && let Some(cp) = pt.cpu_psi_pct {
            self.host_cpu_psi_vals.push(cp);
        }
        if let Some(io) = pt.io_psi_full_pct {
            self.io_psi_vals.push(io);
        }
        if let Some(fs) = pt.idle_gated_fdatasync_p99_ms {
            self.idle_gated_sweeps += 1;
            self.fsync_vals.push(fs);
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn build_deployment_diagnostic_summary(
    node_id: &str,
    session_id: &str,
    inv: &HostInventory,
    posture: DeploymentQualityPostureV1,
    provisional: bool,
    coverage: DeploymentAssessmentCoverageV1,
    tz_label: &str,
    span_hours: f32,
    distinct_boot_ids: usize,
    off_peak_pressure_samples: usize,
    off_peak_idle_gated_sweeps: usize,
    base_steal: Option<f32>,
    base_fsync: Option<f32>,
    evening_windows: &[PrimeTimeWindowReportV1],
    rationale: &[String],
    assessment_digest_fnv64: &str,
) -> DeploymentDiagnosticSummaryV1 {
    let safe_node = {
        let cleaned = redact_yabs_public_text(node_id.trim());
        if cleaned.is_empty() {
            "host-instance".to_string()
        } else {
            cleaned
        }
    };
    let safe_session = redact_yabs_public_text(session_id.trim());
    let ram_mib = inv
        .memory
        .mem_total_kib
        .as_observed()
        .map(|k| format!("{} MiB", k / 1024))
        .unwrap_or_else(|| "unobserved RAM".to_string());

    let mut what_was_observed = vec![redact_yabs_public_text(&format!(
        "Host '{safe_node}' (session '{safe_session}', {} {} vCPU, {}, CPU: {}) sampled across {span_hours:.1}h ({} boot epoch(s), coverage={}, posture={}, provisional={}).",
        inv.virt.virt_kind.as_str().to_uppercase(),
        inv.cpu.logical_cores,
        ram_mib,
        inv.cpu.model_name,
        distinct_boot_ids.max(1),
        coverage.as_str(),
        posture.as_str(),
        provisional
    ))];

    what_was_observed.push(format!(
        "Off-peak / initial baseline telemetry ({off_peak_pressure_samples} pressure sample(s), {off_peak_idle_gated_sweeps} idle-gated sweep(s)): CPU steal={}, 4K QD1 fdatasync p99={}.",
        base_steal
            .map(|v| format!("{v:.1}%"))
            .unwrap_or_else(|| "unobserved".to_string()),
        base_fsync
            .map(|v| format!("{v:.2} ms"))
            .unwrap_or_else(|| "unmeasured".to_string())
    ));

    if evening_windows.is_empty() {
        what_was_observed.push(format!(
            "No local prime-time (20:00-23:30 {tz_label}) samples have been recorded in this session yet."
        ));
    } else {
        for ew in evening_windows {
            let st_str = ew
                .cpu_steal_pct
                .map(|s| format!("p95={:.1}% (max={:.1}%)", s.p95, s.max))
                .unwrap_or_else(|| "unobserved".to_string());
            let fs_str = ew
                .fdatasync_p99_ms
                .map(|s| format!("p95={:.2} ms (max={:.2} ms)", s.p95, s.max))
                .unwrap_or_else(|| "unmeasured".to_string());
            let io_str = ew
                .io_psi_full_pct
                .map(|s| format!("p95={:.1}%", s.p95))
                .unwrap_or_else(|| "n/a".to_string());
            what_was_observed.push(format!(
                "Prime-time window {} (20:00-23:30 {tz_label}, {} sample(s), {} idle-gated sweep(s)): CPU steal {st_str}, 4K fdatasync p99 {fs_str}, I/O PSI full {io_str} [status={}].",
                ew.local_date,
                ew.pressure_samples,
                ew.idle_gated_sweeps,
                if ew.contended { "contended" } else { "within_baseline" }
            ));
        }
    }

    let mut baseline_and_reference_changes = Vec::new();
    if let Some(bs) = base_steal {
        baseline_and_reference_changes.push(format!(
            "Off-peak CPU steal baseline is {bs:.1}% (BB-26 reference uncontended target < 5.0%, prime-time contention threshold >= 12.0%)."
        ));
    }
    if let Some(bf) = base_fsync {
        baseline_and_reference_changes.push(format!(
            "Off-peak idle-gated 4K QD1 fdatasync p99 baseline is {bf:.2} ms (transactional WAL low-jitter reference < 10.00 ms, chronic stall threshold >= 40.00 ms)."
        ));
    }
    for ew in evening_windows {
        if ew.steal_delta_vs_baseline_pct.is_some()
            || ew.fdatasync_spike_ratio_vs_baseline.is_some()
        {
            let d_steal = ew
                .steal_delta_vs_baseline_pct
                .map(|d| format!("{d:+.1} pct-pts CPU steal vs off-peak baseline"))
                .unwrap_or_else(|| "CPU steal delta unavailable".to_string());
            let r_fsync = ew
                .fdatasync_spike_ratio_vs_baseline
                .map(|r| format!("{r:.2}x 4K fdatasync p99 vs off-peak baseline"))
                .unwrap_or_else(|| "fdatasync baseline ratio unavailable".to_string());
            baseline_and_reference_changes.push(format!(
                "{} prime-time shift: {d_steal}; {r_fsync}.",
                ew.local_date
            ));
        }
    }
    for r in rationale {
        let cleaned = redact_yabs_public_text(r);
        if !cleaned.is_empty() && !baseline_and_reference_changes.contains(&cleaned) {
            baseline_and_reference_changes.push(cleaned);
        }
    }
    if baseline_and_reference_changes.is_empty() {
        baseline_and_reference_changes.push(
            "Insufficient baseline or prime-time comparative points to quantify multi-window drift yet."
                .to_string(),
        );
    }

    let mut technical_next_steps = Vec::new();
    if provisional || coverage != DeploymentAssessmentCoverageV1::TwoConsecutivePrimeTimeWindows {
        technical_next_steps.push(format!(
            "Extend `baric watch --with-sweep --fast` across daytime off-peak and two consecutive 20:00-23:30 {tz_label} windows (`baric analyze --local-tz`) to complete multi-window variance verification."
        ));
    }
    match posture {
        DeploymentQualityPostureV1::PersistentDegradationOrHazard => {
            technical_next_steps.push(
                "Inspect storage mount topology (`findmnt -T .`), device queue depth (`iostat -xz 1`), and kernel boot continuity (`journalctl --list-boots`); place transactional WAL/SQLite files on local block storage and tune group-commit intervals."
                    .to_string(),
            );
            technical_next_steps.push(format!(
                "Export the sanitized `baric.bundle.v1` diagnostic receipt (`fnv64:{assessment_digest_fnv64}`) to verify off-peak hypervisor scheduler steal and block I/O token-bucket limits across the host node."
            ));
        }
        DeploymentQualityPostureV1::PrimeTimeContentionObserved => {
            technical_next_steps.push(format!(
                "Audit guest cron/systemd timers overlapping 20:00-23:30 {tz_label}, cap burst worker concurrency (`GOMAXPROCS`, `RAYON_NUM_THREADS`) to uncontended vCPU headroom, and buffer synchronous disk writes."
            ));
            technical_next_steps.push(format!(
                "Use the reproducible `baric.bundle.v1` telemetry receipt (`fnv64:{assessment_digest_fnv64}`) to correlate evening vCPU run-queue steal and storage queue latency with infrastructure telemetry."
            ));
        }
        DeploymentQualityPostureV1::BaselineConsistent => {
            technical_next_steps.push(format!(
                "Retain `baric.bundle.v1` (`fnv64:{assessment_digest_fnv64}`) as the verified Day-0 reference baseline for periodic longitudinal drift checks (`baric watch` / `baric fit`)."
            ));
        }
        DeploymentQualityPostureV1::InsufficientCoverage => {
            technical_next_steps.push(
                "Ensure at least one daytime off-peak baseline sample and >= 2 idle-gated samples spanning >= 15 minutes inside each 20:00-23:30 local evening window."
                    .to_string(),
            );
        }
    }

    DeploymentDiagnosticSummaryV1 {
        what_was_observed,
        baseline_and_reference_changes,
        technical_next_steps,
    }
}

#[allow(clippy::too_many_arguments)]
fn evaluate_deployment_quality_internal(
    session_id: &str,
    node_id: &str,
    inv: &HostInventory,
    latest_report_findings: &[Finding],
    distinct_boot_ids: usize,
    journal_compacted: bool,
    clock_regression_observed: bool,
    first_unix: u64,
    last_unix: u64,
    tz_offset_mins: i32,
    samples: &[AuditSamplePoint],
) -> DeploymentQualityAssessmentV1 {
    let clamped_tz = tz_offset_mins.clamp(-840, 840);
    let tz_label = format_tz_offset_mins(clamped_tz);
    let span_secs = last_unix.saturating_sub(first_unix);
    let span_hours = ((span_secs as f64 / 3600.0) * 100.0).round() as f32 / 100.0;

    let initial_sweep = samples
        .iter()
        .find(|s| s.is_sweep)
        .or_else(|| samples.first())
        .map(|s| InitialSweepBaselineV1 {
            captured_at_unix: s.captured_at_unix,
            idle_gated: !s.is_sweep || s.sweep_idle_gated,
            cpu_steal_pct: s.cpu_steal_pct,
            cpu_psi_pct: s.cpu_psi_pct,
            io_psi_full_pct: s.io_psi_full_pct,
            fdatasync_p99_ms: s.idle_gated_fdatasync_p99_ms,
        });

    let mut off_peak_acc = WindowAccumulator::default();
    let mut evening_by_day: BTreeMap<i64, WindowAccumulator> = BTreeMap::new();

    for pt in samples {
        let (day_idx, date_str, is_prime) =
            classify_local_prime_time(pt.captured_at_unix, clamped_tz);
        if is_prime {
            let entry = evening_by_day
                .entry(day_idx)
                .or_insert_with(|| WindowAccumulator {
                    local_date: date_str,
                    local_day_index: day_idx,
                    ..Default::default()
                });
            entry.push(pt);
        } else {
            off_peak_acc.push(pt);
        }
    }

    let off_peak_cpu_steal_pct = MetricWindowStats::from_values(off_peak_acc.steal_vals);
    let off_peak_cpu_psi_pct = MetricWindowStats::from_values(off_peak_acc.host_cpu_psi_vals);
    let off_peak_io_psi_full_pct = MetricWindowStats::from_values(off_peak_acc.io_psi_vals);
    let off_peak_fdatasync_p99_ms = MetricWindowStats::from_values(off_peak_acc.fsync_vals);

    let base_steal = off_peak_cpu_steal_pct
        .map(|s| s.median)
        .or_else(|| initial_sweep.as_ref().and_then(|s| s.cpu_steal_pct));
    let base_cpu_psi = off_peak_cpu_psi_pct
        .map(|s| s.median)
        .or_else(|| initial_sweep.as_ref().and_then(|s| s.cpu_psi_pct));
    let base_io_psi = off_peak_io_psi_full_pct
        .map(|s| s.median)
        .or_else(|| initial_sweep.as_ref().and_then(|s| s.io_psi_full_pct));
    let base_fsync = off_peak_fdatasync_p99_ms.map(|s| s.median).or_else(|| {
        initial_sweep
            .as_ref()
            .filter(|s| s.idle_gated)
            .and_then(|s| s.fdatasync_p99_ms)
    });

    let mut evening_windows = Vec::with_capacity(evening_by_day.len());
    let mut evening_coverage_ok = Vec::with_capacity(evening_by_day.len());
    let mut any_suppressed_unverified_breach = false;
    for (_day_idx, acc) in evening_by_day {
        let st_stats = MetricWindowStats::from_values(acc.steal_vals);
        let cp_stats = MetricWindowStats::from_values(acc.host_cpu_psi_vals);
        let io_stats = MetricWindowStats::from_values(acc.io_psi_vals);
        let fs_stats = MetricWindowStats::from_values(acc.fsync_vals);

        let steal_delta = match (st_stats, base_steal) {
            (Some(st), Some(b)) => Some(st.p95 - b),
            _ => None,
        };
        let fsync_ratio = match (fs_stats, base_fsync) {
            (Some(fs), Some(b)) if b > 0.001 => Some(fs.p95 / b.max(0.05)),
            _ => None,
        };

        let mut breaches = Vec::new();
        let mut severe_collapse = false;

        if let Some(st) = st_stats {
            let delta_ok = steal_delta.is_none_or(|d| d >= 8.0) || st.p95 >= 20.0;
            if st.p95 >= 12.0 && delta_ok {
                breaches.push(format!(
                    "{} prime-time CPU steal p95={:.1}% (max={:.1}%{})",
                    acc.local_date,
                    st.p95,
                    st.max,
                    base_steal
                        .map(|b| format!(", off-peak baseline={b:.1}%"))
                        .unwrap_or_default()
                ));
            }
            if st.p95 >= 40.0 {
                severe_collapse = true;
            }
        }

        if let Some(cp) = cp_stats {
            let delta_ok = base_cpu_psi.is_none_or(|b| (cp.p95 - b) >= 8.0) || cp.p95 >= 25.0;
            if cp.p95 >= 15.0 && delta_ok {
                breaches.push(format!(
                    "{} prime-time CPU PSI some p95={:.1}%",
                    acc.local_date, cp.p95
                ));
            }
        }

        if let Some(io) = io_stats {
            let delta_ok = base_io_psi.is_none_or(|b| (io.p95 - b) >= 6.0) || io.p95 >= 20.0;
            if io.p95 >= 12.0 && delta_ok {
                breaches.push(format!(
                    "{} prime-time I/O PSI full p95={:.1}%",
                    acc.local_date, io.p95
                ));
            }
            if io.p95 >= 35.0 {
                severe_collapse = true;
            }
        }

        if let Some(fs) = fs_stats {
            let ratio_spike = fsync_ratio.is_some_and(|r| r >= 3.0) && fs.p95 >= 4.0;
            let abs_spike = fs.p95 >= 25.0 && base_fsync.is_none_or(|b| fs.p95 >= b * 2.0);
            if ratio_spike || abs_spike {
                breaches.push(format!(
                    "{} idle-gated 4K fdatasync p99 p95={:.2}ms (max={:.2}ms{})",
                    acc.local_date,
                    fs.p95,
                    fs.max,
                    fsync_ratio
                        .map(|r| format!(", {r:.1}x off-peak baseline"))
                        .unwrap_or_default()
                ));
            }
            if fs.p95 >= 100.0 || (fsync_ratio.is_some_and(|r| r >= 12.0) && fs.p95 >= 50.0) {
                severe_collapse = true;
            }
        }

        let ew_first = acc.first_unix.unwrap_or(first_unix);
        let ew_last = acc.last_unix.unwrap_or(last_unix);
        let ew_span_secs = ew_last.saturating_sub(ew_first);
        // F03: Require off-peak baseline presence, no clock regression, and >= 2 samples spanning >= 15m (900s)
        // in the evening window before certifying prime-time contention (`contended = true`).
        let window_coverage_sufficient = !clock_regression_observed
            && !journal_compacted
            && off_peak_acc.pressure_samples >= 1
            && acc.pressure_samples >= 2
            && ew_span_secs >= 900;
        if !breaches.is_empty() && !window_coverage_sufficient {
            any_suppressed_unverified_breach = true;
            breaches.clear();
            severe_collapse = false;
        }
        evening_coverage_ok.push(window_coverage_sufficient);

        evening_windows.push(PrimeTimeWindowReportV1 {
            local_date: acc.local_date,
            local_day_index: acc.local_day_index,
            pressure_samples: acc.pressure_samples,
            idle_gated_sweeps: acc.idle_gated_sweeps,
            first_unix: ew_first,
            last_unix: ew_last,
            cpu_steal_pct: st_stats,
            cpu_psi_pct: cp_stats,
            io_psi_full_pct: io_stats,
            fdatasync_p99_ms: fs_stats,
            steal_delta_vs_baseline_pct: steal_delta,
            fdatasync_spike_ratio_vs_baseline: fsync_ratio,
            contended: !breaches.is_empty(),
            severe_collapse,
            breach_reasons: breaches,
        });
    }

    let mut max_consec_evenings = if evening_windows.is_empty() { 0 } else { 1 };
    let mut cur_consec_evenings = max_consec_evenings;
    let mut max_consec_verified_evenings = 0usize;
    let mut cur_consec_verified_evenings = 0usize;
    let mut max_consec_contended = 0usize;
    let mut cur_consec_contended = 0usize;
    let mut has_two_consec_severe_collapse = false;

    for (idx, ew) in evening_windows.iter().enumerate() {
        let is_next_day =
            idx > 0 && ew.local_day_index - evening_windows[idx - 1].local_day_index == 1;
        if idx > 0 {
            if is_next_day {
                cur_consec_evenings += 1;
            } else {
                cur_consec_evenings = 1;
            }
            max_consec_evenings = max_consec_evenings.max(cur_consec_evenings);
        }

        if evening_coverage_ok[idx] {
            if idx > 0 && is_next_day && evening_coverage_ok[idx - 1] {
                cur_consec_verified_evenings += 1;
            } else {
                cur_consec_verified_evenings = 1;
            }
            max_consec_verified_evenings =
                max_consec_verified_evenings.max(cur_consec_verified_evenings);
        } else {
            cur_consec_verified_evenings = 0;
        }

        if ew.contended {
            if idx > 0 && is_next_day && evening_windows[idx - 1].contended {
                cur_consec_contended += 1;
            } else {
                cur_consec_contended = 1;
            }
            max_consec_contended = max_consec_contended.max(cur_consec_contended);
        } else {
            cur_consec_contended = 0;
        }

        if idx > 0 && is_next_day && ew.severe_collapse && evening_windows[idx - 1].severe_collapse
        {
            has_two_consec_severe_collapse = true;
        }
    }

    let coverage = if max_consec_verified_evenings >= 2
        && !clock_regression_observed
        && !any_suppressed_unverified_breach
    {
        DeploymentAssessmentCoverageV1::TwoConsecutivePrimeTimeWindows
    } else if max_consec_verified_evenings >= 1 || evening_coverage_ok.iter().any(|&ok| ok) {
        DeploymentAssessmentCoverageV1::SinglePrimeTimeWindow
    } else {
        DeploymentAssessmentCoverageV1::InsufficientPrimeTimeWindows
    };

    let mut rationale = Vec::new();
    let mut persistent_reasons = Vec::new();

    if latest_report_findings
        .iter()
        .any(|f| f.rule_id == "ATTR-STORAGE-NETFS-DB-HAZARD")
    {
        persistent_reasons.push(
            "Database-unsafe network/FUSE filesystem backing primary storage (ATTR-STORAGE-NETFS-DB-HAZARD)"
                .to_string(),
        );
    }
    if off_peak_acc.pressure_samples >= 2 {
        if let Some(st) = off_peak_cpu_steal_pct
            && st.median >= 15.0
        {
            persistent_reasons.push(format!(
                "Persistent off-peak CPU steal median={:.1}% observed outside prime-time windows",
                st.median
            ));
        }
        if let Some(io) = off_peak_io_psi_full_pct
            && io.p95 >= 25.0
        {
            persistent_reasons.push(format!(
                "Persistent off-peak I/O PSI full p95={:.1}% observed outside prime-time windows",
                io.p95
            ));
        }
    }
    if off_peak_acc.idle_gated_sweeps >= 1
        && let Some(fs) = off_peak_fdatasync_p99_ms
        && fs.median >= 40.0
    {
        persistent_reasons.push(format!(
            "Persistent off-peak idle-gated 4K fdatasync p99 median={:.2}ms (>= 40ms WAL stall threshold)",
            fs.median
        ));
    }
    if distinct_boot_ids >= 3 {
        persistent_reasons.push(format!(
            "Multiple kernel boot_id resets observed ({} distinct boot epochs during assessment window)",
            distinct_boot_ids
        ));
    }
    if has_two_consec_severe_collapse {
        persistent_reasons.push(
            "Two consecutive prime-time windows exhibited severe degradation (CPU steal >= 40% or 4K fdatasync p99 >= 100ms)"
                .to_string(),
        );
    }

    let coverage_incomplete = clock_regression_observed
        || journal_compacted
        || any_suppressed_unverified_breach
        || (!evening_windows.is_empty() && off_peak_acc.pressure_samples == 0)
        || max_consec_verified_evenings < max_consec_evenings;

    let (posture, provisional) = if !persistent_reasons.is_empty() {
        rationale.extend(persistent_reasons);
        for ew in &evening_windows {
            rationale.extend(ew.breach_reasons.iter().cloned());
        }
        (
            DeploymentQualityPostureV1::PersistentDegradationOrHazard,
            false,
        )
    } else if max_consec_contended >= 2 {
        for ew in evening_windows.iter().filter(|w| w.contended) {
            rationale.extend(ew.breach_reasons.iter().cloned());
        }
        (
            DeploymentQualityPostureV1::PrimeTimeContentionObserved,
            false,
        )
    } else if evening_windows.iter().any(|w| w.contended) {
        for ew in evening_windows.iter().filter(|w| w.contended) {
            rationale.extend(ew.breach_reasons.iter().cloned());
        }
        rationale.push(
            "Provisional single-evening contention observed (1 of 2 verified consecutive prime-time windows sampled)"
                .to_string(),
        );
        (
            DeploymentQualityPostureV1::PrimeTimeContentionObserved,
            true,
        )
    } else if max_consec_verified_evenings >= 2
        && !clock_regression_observed
        && !any_suppressed_unverified_breach
    {
        rationale.push(format!(
            "Consistent with off-peak baseline across {} consecutive prime-time (20:00-23:30 {}) windows",
            max_consec_verified_evenings, tz_label
        ));
        (DeploymentQualityPostureV1::BaselineConsistent, false)
    } else if coverage_incomplete {
        rationale.push(format!(
            "Provisional: prime-time coverage insufficient ({} of 2 verified consecutive 20:00-23:30 {} windows; requires off-peak baseline, monotonic clock, and >= 2 samples spanning >= 15m per evening)",
            max_consec_verified_evenings, tz_label
        ));
        (DeploymentQualityPostureV1::InsufficientCoverage, true)
    } else {
        rationale.push(format!(
            "Provisional baseline observation ({} of 2 verified consecutive prime-time 20:00-23:30 {} windows sampled)",
            max_consec_verified_evenings, tz_label
        ));
        (DeploymentQualityPostureV1::InsufficientCoverage, true)
    };

    let digest_seed = format!(
        "baric.deployment_quality.v1|{}|{}|{}|{}|{}|{:.2}|{}|{}|{:?}",
        session_id,
        node_id,
        posture.as_str(),
        provisional,
        clamped_tz,
        span_hours,
        max_consec_evenings,
        max_consec_contended,
        rationale
    );
    let assessment_digest_fnv64 = fnv1a64_hex(digest_seed.as_bytes());

    let diagnostic_summary = build_deployment_diagnostic_summary(
        node_id,
        session_id,
        inv,
        posture,
        provisional,
        coverage,
        &tz_label,
        span_hours,
        distinct_boot_ids,
        off_peak_acc.pressure_samples,
        off_peak_acc.idle_gated_sweeps,
        base_steal,
        base_fsync,
        &evening_windows,
        &rationale,
        &assessment_digest_fnv64,
    );

    DeploymentQualityAssessmentV1 {
        schema_version: DeploymentQualityAssessmentV1::SCHEMA_VERSION.to_string(),
        posture,
        provisional,
        coverage,
        timezone_label: tz_label,
        tz_offset_mins: clamped_tz,
        prime_time_window_local: "20:00-23:30".to_string(),
        span_hours,
        distinct_evening_windows: evening_windows.len(),
        max_consecutive_evening_windows: max_consec_evenings,
        consecutive_contended_evenings: max_consec_contended,
        initial_sweep,
        off_peak_pressure_samples: off_peak_acc.pressure_samples,
        off_peak_idle_gated_sweeps: off_peak_acc.idle_gated_sweeps,
        off_peak_cpu_steal_pct,
        off_peak_cpu_psi_pct,
        off_peak_io_psi_full_pct,
        off_peak_fdatasync_p99_ms,
        evening_windows,
        rationale,
        assessment_digest_fnv64,
        diagnostic_summary,
    }
}

/// Pure Zero-IO synthesis engine aggregating staged `JournalFrameV1` events into a `BaricBundleV1`
/// using UTC (`tz_offset_mins = 0`) as the default prime-time clock.
pub fn synthesize_bundle_from_frames(
    session_id: &str,
    synthesized_at_unix: u64,
    fallback_fingerprint: Option<HostFingerprintV1>,
    frames: &[JournalFrameV1],
) -> Result<BaricBundleV1, String> {
    synthesize_bundle_from_frames_with_tz(
        session_id,
        synthesized_at_unix,
        fallback_fingerprint,
        frames,
        0,
    )
}

/// Pure Zero-IO synthesis engine aggregating staged `JournalFrameV1` events into a `BaricBundleV1`
/// with an explicit local timezone offset (`tz_offset_mins` in `[-840, 840]`) for Deployment
/// Quality Assessment across `20:00–23:30` local prime-time windows.
pub fn synthesize_bundle_from_frames_with_tz(
    session_id: &str,
    synthesized_at_unix: u64,
    fallback_fingerprint: Option<HostFingerprintV1>,
    frames: &[JournalFrameV1],
    tz_offset_mins: i32,
) -> Result<BaricBundleV1, String> {
    if frames.is_empty() {
        return Err(format!(
            "cannot synthesize bundle for session '{session_id}': journal has 0 frames"
        ));
    }

    // F03 & T08: Strictly isolate journals per node_id — only consult `fallback_fingerprint`
    // when the session journal lacks its own `InventorySnapshot` frame!
    let has_in_session_inventory = frames
        .iter()
        .any(|f| matches!(f.frame, JournalFramePayloadV1::InventorySnapshot(_)));
    let mut distinct_nodes = BTreeSet::new();
    for f in frames {
        distinct_nodes.insert(f.node_id.trim().to_string());
    }
    if !has_in_session_inventory && let Some(fp) = &fallback_fingerprint {
        distinct_nodes.insert(fp.node_id.trim().to_string());
    }
    if distinct_nodes.len() > 1 {
        let joined: Vec<String> = distinct_nodes.into_iter().collect();
        return Err(format!(
            "cannot synthesize bundle for session '{session_id}': journal mixes multiple node_ids ({}) — isolate sessions per node",
            joined.join(", ")
        ));
    }

    // F03 & T05: Detect both prefix compaction (`retained_first_seq > 1`) and internal sequence gaps
    // (such as pinned `InventorySnapshot` at seq=1 followed by suffix [4, 5, 6]), plus wall-clock regression.
    let mut by_seq: Vec<&JournalFrameV1> = frames.iter().collect();
    by_seq.sort_by_key(|f| f.seq);
    let retained_first_seq = by_seq.first().map(|f| f.seq).unwrap_or(0);
    let retained_last_seq = by_seq.last().map(|f| f.seq).unwrap_or(0);
    let internal_dropped_seqs: u64 = by_seq
        .windows(2)
        .map(|w| w[1].seq.saturating_sub(w[0].seq).saturating_sub(1))
        .sum();
    let dropped_seq_frames = retained_first_seq
        .saturating_sub(1)
        .saturating_add(internal_dropped_seqs);
    let journal_compacted = dropped_seq_frames > 0;
    let clock_regression_observed = by_seq
        .windows(2)
        .any(|w| w[1].seq > w[0].seq && w[1].captured_at_unix < w[0].captured_at_unix);
    let boot_continuity_unknown = frames.iter().any(|f| f.boot_id.is_none());

    let mut ordered: Vec<&JournalFrameV1> = frames.iter().collect();
    ordered.sort_by_key(|f| (f.captured_at_unix, f.seq));

    let first_unix = ordered.first().map(|f| f.captured_at_unix).unwrap_or(0);
    let last_unix = ordered.last().map(|f| f.captured_at_unix).unwrap_or(0);
    let node_id = ordered
        .last()
        .map(|f| f.node_id.clone())
        .unwrap_or_else(|| "local-node".to_string());

    let mut boot_ids = BTreeSet::new();
    let mut latest_inv: Option<(u64, u64, String, Option<String>, HostInventory)> = None;
    let mut latest_tel: Option<(u64, u64, String, Option<String>, PressureTelemetry)> = None;
    let mut latest_bench: Option<(u64, u64, String, Option<String>, BenchmarkSuiteResult)> = None;
    let mut latest_net: Option<(u64, u64, String, Option<String>, NetPostureReport)> = None;
    struct EpochNetQualityFrame {
        captured_at_unix: u64,
        node_id: String,
        boot_id: Option<String>,
        evaluation: crate::NetQualityEvaluationSummary,
        receipt: Option<crate::NetQualityRunReceiptV1>,
    }
    let mut epoch_nq_frames: Vec<EpochNetQualityFrame> = Vec::new();
    struct RawSampleRecord {
        node_id: String,
        boot_id: Option<String>,
        point: AuditSamplePoint,
    }
    let mut all_sample_records: Vec<RawSampleRecord> = Vec::new();

    let mut pressure_samples = 0usize;
    let mut sweep_samples = 0usize;
    let mut skipped_sweep_samples = 0usize;
    let mut steal_vals = Vec::new();
    let mut cpu_psi_vals = Vec::new();
    let mut io_psi_vals = Vec::new();
    let mut fsync_p99_vals = Vec::new();

    let mut record_tel = |tel: &PressureTelemetry| {
        pressure_samples += 1;
        if let Some(&st) = tel.cpu_thermal.cpu_steal_pct.as_observed() {
            steal_vals.push(st);
        }
        if let Some(m) = tel.psi.cpu_some.as_observed() {
            cpu_psi_vals.push(m.effective_pct());
        }
        if let Some(m) = tel.psi.io_full.as_observed() {
            io_psi_vals.push(m.effective_pct());
        }
    };

    for f in &ordered {
        if let Some(b) = &f.boot_id {
            boot_ids.insert(b.clone());
        }
        match &f.frame {
            JournalFramePayloadV1::InventorySnapshot(inv) => {
                latest_inv = Some((
                    f.seq,
                    f.captured_at_unix,
                    f.node_id.clone(),
                    f.boot_id.clone(),
                    inv.clone(),
                ));
            }
            JournalFramePayloadV1::PressureSample(tel) => {
                record_tel(tel);
                all_sample_records.push(RawSampleRecord {
                    node_id: f.node_id.clone(),
                    boot_id: f.boot_id.clone(),
                    point: AuditSamplePoint {
                        captured_at_unix: f.captured_at_unix,
                        cpu_steal_pct: tel.cpu_thermal.cpu_steal_pct.as_observed().copied(),
                        cpu_psi_pct: tel.psi.cpu_some.as_observed().map(|m| m.effective_pct()),
                        io_psi_full_pct: tel.psi.io_full.as_observed().map(|m| m.effective_pct()),
                        cgroup_throttled_pct: tel.cgroup.cpu_throttled_pct.as_observed().copied(),
                        idle_gated_fdatasync_p99_ms: None,
                        is_sweep: false,
                        sweep_idle_gated: true,
                    },
                });
                latest_tel = Some((
                    f.seq,
                    f.captured_at_unix,
                    f.node_id.clone(),
                    f.boot_id.clone(),
                    tel.clone(),
                ));
            }
            JournalFramePayloadV1::BenchmarkSweep {
                telemetry,
                benchmarks,
            } => {
                record_tel(telemetry);
                let sweep_idle_gated = benchmarks.receipt.circuit_breaker_tripped.is_none();
                let executed_active = benchmarks.has_any_active_primitive();
                if executed_active {
                    sweep_samples += 1;
                } else {
                    skipped_sweep_samples += 1;
                }
                let mut idle_gated_fsync = None;
                if let Some(tx) = &benchmarks.tx_storage
                    && tx.fdatasync_4k.samples > 0
                {
                    let p99 = tx.fdatasync_4k.p99_ms();
                    fsync_p99_vals.push(p99);
                    if sweep_idle_gated {
                        idle_gated_fsync = Some(p99);
                    }
                }
                all_sample_records.push(RawSampleRecord {
                    node_id: f.node_id.clone(),
                    boot_id: f.boot_id.clone(),
                    point: AuditSamplePoint {
                        captured_at_unix: f.captured_at_unix,
                        cpu_steal_pct: telemetry.cpu_thermal.cpu_steal_pct.as_observed().copied(),
                        cpu_psi_pct: telemetry
                            .psi
                            .cpu_some
                            .as_observed()
                            .map(|m| m.effective_pct()),
                        io_psi_full_pct: telemetry
                            .psi
                            .io_full
                            .as_observed()
                            .map(|m| m.effective_pct()),
                        cgroup_throttled_pct: telemetry
                            .cgroup
                            .cpu_throttled_pct
                            .as_observed()
                            .copied(),
                        idle_gated_fdatasync_p99_ms: idle_gated_fsync,
                        is_sweep: executed_active,
                        sweep_idle_gated,
                    },
                });
                latest_tel = Some((
                    f.seq,
                    f.captured_at_unix,
                    f.node_id.clone(),
                    f.boot_id.clone(),
                    telemetry.clone(),
                ));
                let mut stamped_bench = benchmarks.clone();
                stamped_bench.captured_at_unix = Some(f.captured_at_unix);
                stamped_bench.source_frame_seq = Some(f.seq);
                if stamped_bench.telemetry_during_sweep.is_none() {
                    stamped_bench.telemetry_during_sweep = Some(telemetry.clone());
                }
                latest_bench = Some((
                    f.seq,
                    f.captured_at_unix,
                    f.node_id.clone(),
                    f.boot_id.clone(),
                    stamped_bench,
                ));
            }
            JournalFramePayloadV1::NetPosture(np) => {
                latest_net = Some((
                    f.seq,
                    f.captured_at_unix,
                    f.node_id.clone(),
                    f.boot_id.clone(),
                    np.clone(),
                ));
            }
            JournalFramePayloadV1::NetQualityEvaluation(nq) => {
                if let Some(forged_id) = &nq.receipt_id {
                    return Err(format!(
                        "invalid journal frame seq {}: summary-only net_quality_evaluation must not carry receipt_id '{forged_id}'",
                        f.seq
                    ));
                }
                epoch_nq_frames.push(EpochNetQualityFrame {
                    captured_at_unix: f.captured_at_unix,
                    node_id: f.node_id.clone(),
                    boot_id: f.boot_id.clone(),
                    evaluation: nq.clone(),
                    receipt: None,
                });
            }
            JournalFramePayloadV1::NetQualityRun {
                evaluation,
                receipt,
            } => {
                let mut eval_item = evaluation.clone();
                let mut rcpt_item = receipt.redacted_for_persistence();
                match (&eval_item.receipt_id, &rcpt_item.receipt_id) {
                    (Some(eid), Some(rid)) if eid != rid => {
                        return Err(format!(
                            "invalid journal frame seq {}: evaluation.receipt_id ('{eid}') != receipt.receipt_id ('{rid}')",
                            f.seq
                        ));
                    }
                    (Some(eid), None) => {
                        rcpt_item.receipt_id = Some(eid.clone());
                    }
                    (None, Some(rid)) => {
                        eval_item.receipt_id = Some(rid.clone());
                    }
                    (None, None) => {
                        let synth_id = format!(
                            "jseq-{}-{}-{}",
                            epoch_nq_frames.len(),
                            f.captured_at_unix,
                            f.seq
                        );
                        eval_item.receipt_id = Some(synth_id.clone());
                        rcpt_item.receipt_id = Some(synth_id);
                    }
                    (Some(_), Some(_)) => {}
                }
                epoch_nq_frames.push(EpochNetQualityFrame {
                    captured_at_unix: f.captured_at_unix,
                    node_id: f.node_id.clone(),
                    boot_id: f.boot_id.clone(),
                    evaluation: eval_item,
                    receipt: Some(rcpt_item),
                });
            }
        }
    }

    let inv_prov: Option<SectionProvenanceEntryV1>;
    let fingerprint = if let Some((seq, ts, inv_node, b_id, inv)) = latest_inv {
        inv_prov = Some(SectionProvenanceEntryV1 {
            source_frame_seq: Some(seq),
            node_id: inv_node.clone(),
            boot_id: b_id.clone(),
            captured_at_unix: Some(ts),
            window_ms: None,
            phase: "inventory_snapshot".to_string(),
        });
        HostFingerprintV1::new(inv_node, b_id, ts, inv)
    } else if let Some(fp) = fallback_fingerprint {
        if let Some(b) = &fp.boot_id {
            boot_ids.insert(b.clone());
        }
        inv_prov = Some(SectionProvenanceEntryV1 {
            source_frame_seq: None,
            node_id: fp.node_id.clone(),
            boot_id: fp.boot_id.clone(),
            captured_at_unix: Some(fp.captured_at_unix),
            window_ms: None,
            phase: "cached_host_fingerprint".to_string(),
        });
        fp
    } else {
        return Err(format!(
            "cannot synthesize bundle for session '{session_id}': no HostInventory snapshot or cached host-fingerprint.v1.json available"
        ));
    };

    let same_epoch = |frame_node: &str, frame_boot: &Option<String>| -> bool {
        frame_node == fingerprint.node_id && *frame_boot == fingerprint.boot_id
    };

    // F03: Filter time-series contention & deployment quality samples strictly to the active boot epoch
    // so pre-reboot spikes never pollute post-reboot evaluations.
    let audit_samples: Vec<AuditSamplePoint> = all_sample_records
        .into_iter()
        .filter(|r| same_epoch(&r.node_id, &r.boot_id))
        .map(|r| r.point)
        .collect();

    let active_epoch_dropped_seqs: usize = {
        let mut dropped = 0u64;
        if boot_ids.len() <= 1 {
            dropped = dropped.saturating_add(retained_first_seq.saturating_sub(1));
        }
        for pair in by_seq.windows(2) {
            let gap = pair[1].seq.saturating_sub(pair[0].seq).saturating_sub(1);
            if gap > 0
                && (same_epoch(&pair[0].node_id, &pair[0].boot_id)
                    || same_epoch(&pair[1].node_id, &pair[1].boot_id))
            {
                dropped = dropped.saturating_add(gap);
            }
        }
        dropped as usize
    };
    let active_pressure_attempts = audit_samples
        .len()
        .saturating_add(active_epoch_dropped_seqs);
    let active_sweep_attempts = audit_samples.iter().filter(|s| s.is_sweep).count();
    let steal_cov = MetricCoverageStats::from_timed_samples(
        active_pressure_attempts,
        audit_samples
            .iter()
            .filter(|s| s.cpu_steal_pct.is_some())
            .map(|s| s.captured_at_unix)
            .collect(),
    );
    let io_cov = MetricCoverageStats::from_timed_samples(
        active_pressure_attempts,
        audit_samples
            .iter()
            .filter(|s| s.io_psi_full_pct.is_some())
            .map(|s| s.captured_at_unix)
            .collect(),
    );
    let fsync_cov = MetricCoverageStats::from_timed_samples(
        active_sweep_attempts,
        audit_samples
            .iter()
            .filter(|s| s.idle_gated_fdatasync_p99_ms.is_some())
            .map(|s| s.captured_at_unix)
            .collect(),
    );

    let active_steal_stats = MetricWindowStats::from_values(
        audit_samples
            .iter()
            .filter_map(|s| s.cpu_steal_pct)
            .collect(),
    );
    let active_io_stats = MetricWindowStats::from_values(
        audit_samples
            .iter()
            .filter_map(|s| s.io_psi_full_pct)
            .collect(),
    );
    let active_cpu_psi_stats = MetricWindowStats::from_values(
        audit_samples.iter().filter_map(|s| s.cpu_psi_pct).collect(),
    );
    let active_fsync_stats = MetricWindowStats::from_values(
        audit_samples
            .iter()
            .filter_map(|s| s.idle_gated_fdatasync_p99_ms)
            .collect(),
    );
    let active_boot_first_unix = audit_samples.first().map(|s| s.captured_at_unix);
    let active_boot_last_unix = audit_samples.last().map(|s| s.captured_at_unix);

    let current_epoch_bench_entry = latest_bench.filter(|(_, _, n, b, _)| same_epoch(n, b));
    let bench_prov = current_epoch_bench_entry
        .as_ref()
        .map(|(seq, ts, n, b, bench)| SectionProvenanceEntryV1 {
            source_frame_seq: Some(*seq),
            node_id: n.clone(),
            boot_id: b.clone(),
            captured_at_unix: Some(*ts),
            window_ms: Some(bench.receipt.wall_time_ms),
            phase: "benchmark_sweep".to_string(),
        });
    let current_epoch_bench = current_epoch_bench_entry.map(|(_, _, _, _, bench)| bench);

    let current_epoch_net_entry = latest_net.filter(|(_, _, n, b, _)| same_epoch(n, b));
    let net_prov =
        current_epoch_net_entry
            .as_ref()
            .map(|(seq, ts, n, b, _)| SectionProvenanceEntryV1 {
                source_frame_seq: Some(*seq),
                node_id: n.clone(),
                boot_id: b.clone(),
                captured_at_unix: Some(*ts),
                window_ms: None,
                phase: "net_posture".to_string(),
            });

    let (report_ts, report_tel, tel_prov) = match latest_tel
        .filter(|(_, _, n, b, _)| same_epoch(n, b))
    {
        Some((seq, ts, n, b, tel)) => {
            let prov = SectionProvenanceEntryV1 {
                source_frame_seq: Some(seq),
                node_id: n,
                boot_id: b,
                captured_at_unix: Some(ts),
                window_ms: Some(tel.sample_window_ms),
                phase: "latest_pressure_snapshot".to_string(),
            };
            (ts, tel, Some(prov))
        }
        None => match &current_epoch_net_entry {
            Some((_, net_ts, _, _, _)) => (
                *net_ts,
                PressureTelemetry::unmeasured("network-only session (no pressure sample recorded)"),
                None,
            ),
            None => {
                if let Some(nq_f) = epoch_nq_frames
                    .iter()
                    .rev()
                    .find(|f| same_epoch(&f.node_id, &f.boot_id))
                {
                    (
                        nq_f.captured_at_unix,
                        PressureTelemetry::unmeasured(
                            "network-quality-only session (no pressure sample recorded)",
                        ),
                        None,
                    )
                } else {
                    return Err(format!(
                        "cannot synthesize bundle for session '{session_id}': no current-boot PressureSample, BenchmarkSweep, NetPosture, or NetQualityEvaluation frames recorded for active inventory epoch"
                    ));
                }
            }
        },
    };
    let current_epoch_net = current_epoch_net_entry.map(|(_, _, _, _, np)| np);

    let cpu_steal_stats = MetricWindowStats::from_values(steal_vals);
    let cpu_psi_stats = MetricWindowStats::from_values(cpu_psi_vals);
    let io_psi_stats = MetricWindowStats::from_values(io_psi_vals);
    let fsync_stats = MetricWindowStats::from_values(fsync_p99_vals);

    // F03: Never report peak-to-baseline delta/ratio when valid samples in the active boot epoch < 2!
    let peak_to_baseline_steal_delta_pct = active_steal_stats
        .filter(|s| s.samples >= 2 && !boot_continuity_unknown)
        .map(|s| s.p95 - s.median);
    let peak_to_baseline_fsync_ratio = active_fsync_stats
        .filter(|s| s.samples >= 2 && !boot_continuity_unknown)
        .and_then(|s| (s.median > 0.001).then_some(s.max / s.median));

    let watch_summary = WatchWindowSummary {
        total_frames: ordered.len(),
        pressure_samples,
        sweep_samples,
        skipped_sweep_samples,
        first_unix,
        last_unix,
        span_secs: last_unix.saturating_sub(first_unix),
        distinct_boot_ids: boot_ids.len(),
        retained_first_seq,
        retained_last_seq,
        journal_compacted,
        dropped_seq_frames,
        clock_regression_observed,
        boot_continuity_unknown,
        steal_coverage: Some(steal_cov),
        io_psi_coverage: Some(io_cov),
        fdatasync_coverage: Some(fsync_cov),
        cpu_steal_pct: cpu_steal_stats,
        cpu_psi_pct: cpu_psi_stats,
        io_psi_full_pct: io_psi_stats,
        fdatasync_p99_ms: fsync_stats,
        active_boot_id: fingerprint.boot_id.clone(),
        active_boot_first_unix,
        active_boot_last_unix,
        active_boot_cpu_steal_pct: active_steal_stats,
        active_boot_cpu_psi_pct: active_cpu_psi_stats,
        active_boot_io_psi_full_pct: active_io_stats,
        active_boot_fdatasync_p99_ms: active_fsync_stats,
        peak_to_baseline_steal_delta_pct,
        peak_to_baseline_fsync_ratio,
    };

    let mut longitudinal_findings = Vec::new();

    // F03: Separate genuine multi-window longitudinal degradation (`>= 3600s` effective span across
    // disjoint `>= 1800s` buckets within a single verified boot, without compaction/clock-regression ambiguity)
    // from short-window transient spikes (`ATTR-WATCH-TRANSIENT-SPIKE`).
    let can_claim_multi_window =
        !clock_regression_observed && !boot_continuity_unknown && !journal_compacted;
    let has_disjoint_steal_buckets = {
        let mut buckets = BTreeSet::new();
        for s in &audit_samples {
            if s.cpu_steal_pct.is_some() {
                buckets.insert(s.captured_at_unix / 1_800);
            }
        }
        buckets.len() >= 2
    };
    let has_disjoint_io_buckets = {
        let mut buckets = BTreeSet::new();
        for s in &audit_samples {
            if s.io_psi_full_pct.is_some() {
                buckets.insert(s.captured_at_unix / 1_800);
            }
        }
        buckets.len() >= 2
    };
    let has_disjoint_fsync_buckets = {
        let mut buckets = BTreeSet::new();
        for s in &audit_samples {
            if s.idle_gated_fdatasync_p99_ms.is_some() {
                buckets.insert(s.captured_at_unix / 1_800);
            }
        }
        buckets.len() >= 2
    };

    let mut deg_evidence = Vec::new();
    let mut deg_critical = false;
    let mut transient_evidence = Vec::new();

    if let Some(st) = active_steal_stats
        && st.p95 >= 15.0
        && (st.p95 - st.median) >= 8.0
    {
        if can_claim_multi_window
            && steal_cov.valid_samples >= 3
            && steal_cov.effective_span_secs >= 3_600
            && has_disjoint_steal_buckets
        {
            if st.p95 >= 25.0 {
                deg_critical = true;
            }
            deg_evidence.push(format!(
                "cpu_steal baseline median={:.1}% -> peak p95={:.1}% (max={:.1}%, delta=+{:.1}%, span={}s, n={})",
                st.median,
                st.p95,
                st.max,
                st.p95 - st.median,
                steal_cov.effective_span_secs,
                steal_cov.valid_samples
            ));
        } else if steal_cov.valid_samples >= 2 && !boot_continuity_unknown {
            transient_evidence.push(format!(
                "cpu_steal transient max={:.1}% vs median={:.1}% over {}s (n={} valid samples)",
                st.max, st.median, steal_cov.effective_span_secs, steal_cov.valid_samples
            ));
        }
    }

    if let Some(io) = active_io_stats
        && io.p95 >= 12.0
        && (io.p95 - io.median) >= 6.0
    {
        if can_claim_multi_window
            && io_cov.valid_samples >= 3
            && io_cov.effective_span_secs >= 3_600
            && has_disjoint_io_buckets
        {
            if io.p95 >= 25.0 {
                deg_critical = true;
            }
            deg_evidence.push(format!(
                "io_psi_full baseline median={:.1}% -> peak p95={:.1}% (max={:.1}%, span={}s, n={})",
                io.median, io.p95, io.max, io_cov.effective_span_secs, io_cov.valid_samples
            ));
        } else if io_cov.valid_samples >= 2 && !boot_continuity_unknown {
            transient_evidence.push(format!(
                "io_psi_full transient max={:.1}% vs median={:.1}% over {}s (n={} valid samples)",
                io.max, io.median, io_cov.effective_span_secs, io_cov.valid_samples
            ));
        }
    }

    if let (Some(fs), Some(ratio)) = (active_fsync_stats, peak_to_baseline_fsync_ratio)
        && fs.max >= 25.0
        && ratio >= 2.5
    {
        if can_claim_multi_window
            && fsync_cov.valid_samples >= 2
            && fsync_cov.effective_span_secs >= 3_600
            && has_disjoint_fsync_buckets
        {
            if fs.max >= 60.0 {
                deg_critical = true;
            }
            deg_evidence.push(format!(
                "4K fdatasync p99 baseline median={:.2}ms -> peak max={:.2}ms ({ratio:.1}x degradation, span={}s)",
                fs.median, fs.max, fsync_cov.effective_span_secs
            ));
        } else if fsync_cov.valid_samples >= 2 && !boot_continuity_unknown {
            transient_evidence.push(format!(
                "4K fdatasync p99 transient max={:.2}ms vs median={:.2}ms over {}s",
                fs.max, fs.median, fsync_cov.effective_span_secs
            ));
        }
    }

    if !deg_evidence.is_empty() {
        let clamped_tz = tz_offset_mins.clamp(-840, 840);
        let is_evening_sample = |ts: u64| -> bool {
            if clamped_tz == 0 {
                let utc_hour = (ts % 86_400) / 3_600;
                (12..=16).contains(&utc_hour) || classify_local_prime_time(ts, 0).2
            } else {
                classify_local_prime_time(ts, clamped_tz).2
            }
        };
        let has_evening_peak_sample = audit_samples
            .iter()
            .any(|s| is_evening_sample(s.captured_at_unix));
        let has_offpeak_baseline_sample = audit_samples
            .iter()
            .any(|s| !is_evening_sample(s.captured_at_unix));

        let (rule_id, title, missing_ev) = if has_evening_peak_sample && has_offpeak_baseline_sample
        {
            (
                "ATTR-WATCH-EVENING-DEGRADATION".to_string(),
                "Evening prime-time contention spike observed relative to off-peak baseline window"
                    .to_string(),
                vec![],
            )
        } else {
            (
                "ATTR-WATCH-MULTI-WINDOW-CONTENTION".to_string(),
                "Multi-window off-peak contention spike observed (evening prime-time window unsampled)"
                    .to_string(),
                vec!["evening_prime_time_window: no degraded/baseline split across evening peak window".to_string()],
            )
        };

        longitudinal_findings.push(Finding {
            rule_id,
            severity: if deg_critical {
                FindingSeverity::Critical
            } else {
                FindingSeverity::Warning
            },
            scope: "longitudinal_watch".to_string(),
            title,
            observed_evidence: deg_evidence,
            missing_evidence: missing_ev,
            reversible_next_step: "Inspect guest scheduled jobs and continue sampling across two local prime-time (20:00–23:30) windows (`baric analyze --local-tz`) to confirm recurring noisy-neighbor contention.".to_string(),
        });
    } else if !transient_evidence.is_empty() {
        let mut missing_ev = vec![
            "multi_window_baseline: requires >=1h span across disjoint baseline and target windows"
                .to_string(),
        ];
        if journal_compacted {
            missing_ev.push(format!(
                "journal_compacted: {} dropped sequence frame(s) in retained session ring prevent continuity attribution",
                dropped_seq_frames
            ));
        }
        longitudinal_findings.push(Finding {
            rule_id: "ATTR-WATCH-TRANSIENT-SPIKE".to_string(),
            severity: FindingSeverity::Notice,
            scope: "longitudinal_watch".to_string(),
            title: "Short-window transient spike observed (insufficient multi-window baseline for longitudinal attribution)".to_string(),
            observed_evidence: transient_evidence,
            missing_evidence: missing_ev,
            reversible_next_step: "Run `baric watch` across daytime baseline and evening prime-time windows before attributing variance to recurring host contention.".to_string(),
        });
    }

    if boot_ids.len() > 1 {
        longitudinal_findings.push(Finding {
            rule_id: "ATTR-WATCH-REBOOT-OBSERVED".to_string(),
            severity: FindingSeverity::Notice,
            scope: "longitudinal_watch".to_string(),
            title: format!(
                "Kernel boot_id changed {} times during watch session",
                boot_ids.len() - 1
            ),
            observed_evidence: vec![format!("distinct_boot_ids={}", boot_ids.len())],
            missing_evidence: vec![],
            reversible_next_step: "Check `last -x` / `journalctl -b -1` for unannounced host hypervisor reboots or kernel panics.".to_string(),
        });
    }

    if let Some(np) = &current_epoch_net {
        merge_findings_dedup(&mut longitudinal_findings, np.evaluate_findings());
    }

    let mut latest_report = EvidenceReport::new(
        fingerprint.node_id.clone(),
        report_ts,
        fingerprint.inventory.clone(),
        report_tel,
        current_epoch_bench,
    );
    latest_report.net_posture = current_epoch_net.clone();
    latest_report.section_provenance = Some(ReportSectionProvenanceV1 {
        inventory: inv_prov,
        telemetry: tel_prov,
        benchmarks: bench_prov,
        net_posture: net_prov,
    });
    for nq_f in epoch_nq_frames {
        if same_epoch(&nq_f.node_id, &nq_f.boot_id) {
            latest_report.attach_net_quality_evaluation(nq_f.evaluation);
            if let Some(rcpt) = nq_f.receipt {
                latest_report.attach_net_quality_receipt(rcpt);
            }
        }
    }
    latest_report.prepare_for_replay()?;

    let deployment_quality = evaluate_deployment_quality_internal(
        session_id,
        &node_id,
        &fingerprint.inventory,
        &latest_report.findings,
        boot_ids.len(),
        journal_compacted,
        clock_regression_observed,
        first_unix,
        last_unix,
        tz_offset_mins,
        &audit_samples,
    );

    if let Some(dqa_f) = dqa_longitudinal_finding(&deployment_quality) {
        merge_findings_dedup(&mut longitudinal_findings, [dqa_f]);
    }

    merge_findings_dedup(
        &mut latest_report.findings,
        longitudinal_findings.iter().cloned(),
    );

    let mut bundle = BaricBundleV1 {
        schema_version: BaricBundleV1::SCHEMA_VERSION.to_string(),
        session_id: session_id.to_string(),
        node_id,
        synthesized_at_unix,
        fingerprint,
        watch_summary,
        deployment_quality: Some(deployment_quality),
        latest_report,
        latest_net_posture: current_epoch_net,
        longitudinal_findings,
        source_bundle_digest_fnv64: None,
        bundle_digest_fnv64: String::new(),
    };

    let canonical_bytes = serde_json::to_vec(&bundle)
        .map_err(|e| format!("failed to serialize bundle for digest computation: {e}"))?;
    bundle.bundle_digest_fnv64 = fnv1a64_hex(&canonical_bytes);

    Ok(bundle)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        BalloonAndVmstatTelemetry, CgroupGeneration, CgroupV2Telemetry, CpuAndThermalTelemetry,
        CpuInventory, CpuIsaFlags, DirectIoMode, LatencyPercentiles, MediaAcceleratorInventory,
        MemoryInventory, NetworkPosture, OsPosture, PsiMetric, PsiTelemetry, ResourceBudgetReceipt,
        StorageMountInfo, TriState, TxStorageBench, VirtDetectionEvidence, VirtKind,
    };

    fn test_inventory(netfs_root: bool) -> HostInventory {
        HostInventory {
            os: OsPosture {
                distro_pretty_name: "Debian GNU/Linux 13".to_string(),
                kernel_release: "6.12.5-amd64".to_string(),
                uptime_secs: TriState::observed(172_800),
                running_unprivileged: true,
            },
            virt: VirtDetectionEvidence {
                virt_kind: VirtKind::Kvm,
                dmi_product: Some("Standard PC (Q35)".to_string()),
                dmi_vendor: Some("QEMU".to_string()),
                hypervisor_source: Some("dmi".to_string()),
                cpuinfo_hypervisor_flag: true,
                lxcfs_remount_detected: false,
                cgroup_generation: CgroupGeneration::V2Unified,
            },
            cpu: CpuInventory {
                model_name: "AMD EPYC 9654".to_string(),
                vendor_id: "AuthenticAMD".to_string(),
                arch: "x86_64".to_string(),
                logical_cores: 2,
                physical_cores: Some(2),
                cache_size_kib: Some(16384),
                cpuinfo_mhz: Some(2400.0),
                scaling_cur_mhz: TriState::unknown("guest"),
                scaling_max_mhz: TriState::unknown("guest"),
                scaling_governor: TriState::unknown("guest"),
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
                mem_total_kib: TriState::observed(4 * 1024 * 1024),
                mem_available_kib: TriState::observed(3 * 1024 * 1024),
                swap_total_kib: TriState::observed(1024 * 1024),
                swap_free_kib: TriState::observed(1024 * 1024),
                zram_devices_present: false,
                swappiness: TriState::observed(60),
                transparent_hugepage: TriState::observed("madvise".to_string()),
            },
            mounts: vec![StorageMountInfo {
                mount_point: "/".to_string(),
                device: if netfs_root {
                    "10.10.0.5:/vol/root".to_string()
                } else {
                    "/dev/vda1".to_string()
                },
                fs_type: if netfs_root {
                    "nfs4".to_string()
                } else {
                    "ext4".to_string()
                },
                total_bytes: 60 * 1024 * 1024 * 1024,
                avail_bytes: 45 * 1024 * 1024 * 1024,
                inodes_total: 2_000_000,
                inodes_avail: 1_900_000,
                rotational: TriState::observed(false),
                is_network_or_fuse: netfs_root,
            }],
            media: MediaAcceleratorInventory::default(),
            network: NetworkPosture {
                ipv4_present: true,
                ipv6_global_present: true,
                default_mtu: Some(1500),
                tcp_congestion_control: TriState::observed("bbr".to_string()),
                default_qdisc: TriState::observed("fq".to_string()),
                tcp_fastopen: TriState::observed(3),
                conntrack_utilization_pct: TriState::observed(1.2),
                configured_dns_count: TriState::observed(2),
            },
            runtime_sandbox: None,
            dev_limits: None,
            edge_transport: None,
        }
    }

    fn make_telemetry(
        steal_pct: f32,
        cpu_psi_pct: f32,
        io_psi_pct: f32,
        cg_throttled: f32,
    ) -> PressureTelemetry {
        PressureTelemetry {
            sample_window_ms: 200,
            psi: PsiTelemetry {
                cpu_some: TriState::observed(PsiMetric {
                    avg10: cpu_psi_pct,
                    window_stall_pct: Some(cpu_psi_pct),
                    ..Default::default()
                }),
                mem_some: TriState::observed(PsiMetric::default()),
                mem_full: TriState::observed(PsiMetric::default()),
                io_some: TriState::observed(PsiMetric::default()),
                io_full: TriState::observed(PsiMetric {
                    avg10: io_psi_pct,
                    window_stall_pct: Some(io_psi_pct),
                    ..Default::default()
                }),
            },
            cgroup: CgroupV2Telemetry {
                cgroup_path: "/".to_string(),
                cpu_quota_cores: TriState::observed(None),
                cpu_nr_periods: TriState::observed(100),
                cpu_nr_throttled: TriState::observed(0),
                cpu_throttled_pct: TriState::observed(cg_throttled),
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
                balloon_inflate_pages: TriState::unsupported("absent"),
                balloon_deflate_pages: TriState::unsupported("absent"),
                net_ballooned_mib: TriState::unsupported("absent"),
                pgmajfault: TriState::observed(0),
                allocstall_total: TriState::observed(0),
                oom_kill_host: TriState::observed(0),
            },
            cpu_thermal: CpuAndThermalTelemetry {
                loadavg_1m: TriState::observed(0.2),
                loadavg_5m: TriState::observed(0.2),
                loadavg_15m: TriState::observed(0.2),
                cpu_busy_pct: TriState::observed(4.0),
                cpu_iowait_pct: TriState::observed(0.4),
                cpu_steal_pct: TriState::observed(steal_pct),
                freq_ratio_pct: TriState::unknown("guest"),
                thermal_throttle_events: TriState::unsupported("guest"),
            },
            primary_disk: None,
        }
    }

    fn make_sweep(fsync_p99_ms: f32, breaker_tripped: Option<&str>) -> BenchmarkSuiteResult {
        let p99_us = (fsync_p99_ms * 1000.0).round() as u64;
        let mut lat = LatencyPercentiles::from_samples_us(vec![p99_us / 2; 16]);
        lat.p99_us = p99_us;
        lat.max_us = p99_us + 200;
        BenchmarkSuiteResult {
            wdl_compute: None,
            tx_storage: Some(TxStorageBench {
                fdatasync_4k: lat,
                sync_writes_per_sec: 1000.0,
                rand_read_4k_qd1: lat,
                read_under_write_4k_qd1: None,
                read_p99_interference_ratio: Some(1.5),
                raw_read_p99_interference_ratio: Some(1.5),
                ruw_audit: None,
                read_io_mode: DirectIoMode::ODirect,
                qos_ceiling: None,
                fdatasync_elapsed_us: None,
                qd1_read_elapsed_us: None,
                working_set_bytes: None,
                backing_fs_type: None,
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
                temp_disk_bytes_written: 65536,
                temp_files_unlinked: true,
                outbound_net_bytes_est: 0,
                peak_rss_kib: 4096,
                inbound_ports_opened: 0,
                circuit_breaker_tripped: breaker_tripped.map(str::to_string),
                execution_digest: None,
                ..Default::default()
            },
            ..Default::default()
        }
    }

    #[test]
    fn parses_timezone_offsets_strictly_and_formats_labels() {
        assert_eq!(parse_tz_offset_mins("UTC").unwrap(), 0);
        assert_eq!(parse_tz_offset_mins("z").unwrap(), 0);
        assert_eq!(parse_tz_offset_mins("+08:00").unwrap(), 480);
        assert_eq!(parse_tz_offset_mins("UTC+8").unwrap(), 480);
        assert_eq!(parse_tz_offset_mins("-05:00").unwrap(), -300);
        assert_eq!(parse_tz_offset_mins("+0530").unwrap(), 330);
        assert_eq!(format_tz_offset_mins(480), "UTC+08:00");
        assert_eq!(format_tz_offset_mins(-300), "UTC-05:00");
        assert!(parse_tz_offset_mins("+15:00").is_err());
        assert!(parse_tz_offset_mins("+08:75").is_err());
        assert!(parse_tz_offset_mins("invalid").is_err());
    }

    #[test]
    fn dod_48h_evening_steal_gt_20_and_fdatasync_4x_spike_emits_neutral_prime_time_contention_and_3q_summary()
     {
        // Anchor: 2026-12-10 00:00:00 UTC = 1765324800.
        // In UTC+08:00 (+480m), local 12:00 is 04:00 UTC, and local 21:00 (prime-time 20:00-23:30) is 13:00 UTC.
        let day1_00_utc = 1_765_324_800u64;
        let node = "sgp-kvm-198.51.100.77"; // includes IPv4 literal to verify redaction in diagnostic_summary
        let boot = Some("boot-1".to_string());
        let mut seq = 1u64;
        let mut frames = vec![JournalFrameV1::new(
            "dqa48h",
            seq,
            day1_00_utc + 4 * 3600,
            node,
            boot.clone(),
            JournalFramePayloadV1::InventorySnapshot(test_inventory(false)),
        )];

        for hr_utc in [4u64, 7u64] {
            seq += 1;
            frames.push(JournalFrameV1::new(
                "dqa48h",
                seq,
                day1_00_utc + hr_utc * 3600,
                node,
                boot.clone(),
                JournalFramePayloadV1::BenchmarkSweep {
                    telemetry: make_telemetry(0.9, 0.8, 0.2, 0.0),
                    benchmarks: make_sweep(2.4, None),
                },
            ));
        }

        for mins_utc in [12 * 60 + 30, 13 * 60 + 30, 14 * 60 + 30] {
            seq += 1;
            frames.push(JournalFrameV1::new(
                "dqa48h",
                seq,
                day1_00_utc + mins_utc * 60,
                node,
                boot.clone(),
                JournalFramePayloadV1::BenchmarkSweep {
                    telemetry: make_telemetry(23.4, 16.5, 4.0, 0.0),
                    benchmarks: make_sweep(9.6, None),
                },
            ));
        }

        for hr_utc in [28u64, 32u64] {
            seq += 1;
            frames.push(JournalFrameV1::new(
                "dqa48h",
                seq,
                day1_00_utc + hr_utc * 3600,
                node,
                boot.clone(),
                JournalFramePayloadV1::BenchmarkSweep {
                    telemetry: make_telemetry(1.1, 0.9, 0.3, 0.0),
                    benchmarks: make_sweep(2.4, None),
                },
            ));
        }

        for mins_utc in [37 * 60, 38 * 60, 39 * 60 + 15] {
            seq += 1;
            frames.push(JournalFrameV1::new(
                "dqa48h",
                seq,
                day1_00_utc + mins_utc * 60,
                node,
                boot.clone(),
                JournalFramePayloadV1::BenchmarkSweep {
                    telemetry: make_telemetry(24.8, 17.2, 5.0, 0.0),
                    benchmarks: make_sweep(9.8, None),
                },
            ));
        }

        seq += 1;
        frames.push(JournalFrameV1::new(
            "dqa48h",
            seq,
            day1_00_utc + 52 * 3600,
            node,
            boot.clone(),
            JournalFramePayloadV1::PressureSample(make_telemetry(1.0, 0.7, 0.2, 0.0)),
        ));

        let bundle_sgt = synthesize_bundle_from_frames_with_tz(
            "dqa48h",
            day1_00_utc + 52 * 3600 + 60,
            None,
            &frames,
            480,
        )
        .expect("48h bundle synthesis must succeed");
        let dqa = bundle_sgt
            .deployment_quality
            .as_ref()
            .expect("deployment_quality populated");

        assert_eq!(
            dqa.posture,
            DeploymentQualityPostureV1::PrimeTimeContentionObserved
        );
        assert!(!dqa.provisional);
        assert_eq!(
            dqa.coverage,
            DeploymentAssessmentCoverageV1::TwoConsecutivePrimeTimeWindows
        );
        assert_eq!(dqa.distinct_evening_windows, 2);
        assert_eq!(dqa.max_consecutive_evening_windows, 2);
        assert_eq!(dqa.consecutive_contended_evenings, 2);
        assert!((dqa.span_hours - 48.0).abs() < 0.05);
        assert!(
            bundle_sgt
                .longitudinal_findings
                .iter()
                .any(|f| f.rule_id == "ATTR-DQA-PRIME-TIME-CONTENTION")
        );

        let diag = &dqa.diagnostic_summary;
        let joined_diag = format!(
            "{}
{}
{}",
            diag.what_was_observed.join(
                "
"
            ),
            diag.baseline_and_reference_changes.join(
                "
"
            ),
            diag.technical_next_steps.join(
                "
"
            )
        );
        assert!(!joined_diag.contains("198.51.100.77"));
        assert!(joined_diag.contains("20:00-23:30 UTC+08:00"));
        assert!(joined_diag.contains(&format!("fnv64:{}", dqa.assessment_digest_fnv64)));

        let mut check_clone = bundle_sgt.clone();
        check_clone.bundle_digest_fnv64 = String::new();
        let expected_hash = fnv1a64_hex(&serde_json::to_vec(&check_clone).unwrap());
        assert_eq!(bundle_sgt.bundle_digest_fnv64, expected_hash);

        let bundle_utc = synthesize_bundle_from_frames_with_tz(
            "dqa48h",
            day1_00_utc + 52 * 3600 + 60,
            None,
            &frames,
            0,
        )
        .unwrap();
        let dqa_utc = bundle_utc.deployment_quality.unwrap();
        assert_eq!(dqa_utc.distinct_evening_windows, 0);
        assert_eq!(
            dqa_utc.coverage,
            DeploymentAssessmentCoverageV1::InsufficientPrimeTimeWindows
        );
        assert_eq!(
            dqa_utc.posture,
            DeploymentQualityPostureV1::PersistentDegradationOrHazard
        );
    }

    #[test]
    fn clean_48h_two_evenings_yields_baseline_consistent_while_netfs_hazard_yields_persistent_degradation()
     {
        let base_ts = 1_765_324_800u64;
        let boot = Some("boot-clean".to_string());
        let mut frames = vec![JournalFrameV1::new(
            "clean48h",
            1,
            base_ts + 10 * 3600,
            "clean-kvm",
            boot.clone(),
            JournalFramePayloadV1::InventorySnapshot(test_inventory(false)),
        )];
        for (seq, offset_h, steal, fsync_ms, breaker) in [
            (2u64, 12u64, 0.5f32, 1.8f32, None),
            (3, 21, 1.4, 2.1, None),
            (4, 22, 1.2, 45.0, Some("CPU PSI 9.1% > 2.0%")),
            (5, 36, 0.6, 1.9, None),
            (6, 45, 1.6, 2.2, None),
            (7, 46, 1.5, 2.1, None),
            (8, 58, 0.5, 1.8, None),
        ] {
            frames.push(JournalFrameV1::new(
                "clean48h",
                seq,
                base_ts + offset_h * 3600,
                "clean-kvm",
                boot.clone(),
                JournalFramePayloadV1::BenchmarkSweep {
                    telemetry: make_telemetry(steal, 0.9, 0.2, 0.0),
                    benchmarks: make_sweep(fsync_ms, breaker),
                },
            ));
        }

        let clean_bundle =
            synthesize_bundle_from_frames("clean48h", base_ts + 59 * 3600, None, &frames).unwrap();
        let clean_dqa = clean_bundle.deployment_quality.unwrap();
        assert_eq!(
            clean_dqa.posture,
            DeploymentQualityPostureV1::BaselineConsistent
        );
        assert!(!clean_dqa.provisional);
        assert_eq!(clean_dqa.consecutive_contended_evenings, 0);

        let bad_frames = vec![
            JournalFrameV1::new(
                "netfs-node",
                1,
                base_ts,
                "nfs-host",
                boot.clone(),
                JournalFramePayloadV1::InventorySnapshot(test_inventory(true)),
            ),
            JournalFrameV1::new(
                "netfs-node",
                2,
                base_ts + 600,
                "nfs-host",
                boot,
                JournalFramePayloadV1::PressureSample(make_telemetry(2.0, 1.0, 0.5, 0.0)),
            ),
        ];
        let hazard_bundle =
            synthesize_bundle_from_frames("netfs-node", base_ts + 900, None, &bad_frames).unwrap();
        let hazard_dqa = hazard_bundle.deployment_quality.unwrap();
        assert_eq!(
            hazard_dqa.posture,
            DeploymentQualityPostureV1::PersistentDegradationOrHazard
        );
        assert!(!hazard_dqa.provisional);
        assert!(
            hazard_bundle
                .longitudinal_findings
                .iter()
                .any(|f| f.rule_id == "ATTR-DQA-PERSISTENT-DEGRADATION")
        );
    }
}
