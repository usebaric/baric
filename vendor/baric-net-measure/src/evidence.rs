//! Foundational Sans-I/O evidence state, reason codes, zero-copy observations, and replay envelopes.
//!
//! ## Architectural Boundary
//! - **Owns**:
//!   - Orthogonal epistemic representation separating positive evidence (`Field::Observed`)
//!     from distinct non-observation states (`NotRun`, `Unsupported`, `InsufficientEvidence`,
//!     `ConflictingEvidence`, `Unknown`) backed by machine-readable [`ReasonCode`] tokens.
//!   - Zero-copy borrowed HTTP observations ([`HttpObservationRef`], [`HttpHeadersRef`]) sharing
//!     identical classification logic with owned persistable [`HttpObservation`] records via
//!     [`AsHttpObservation`], with explicit [`ExecutionScope`] required at construction.
//!   - Versioned replay provenance envelopes ([`PersistedEvaluation`], [`EVIDENCE_SCHEMA_V1`])
//!     distinguishing persistable raw observations from in-process calculation views.
//! - **Does not own**: Reading system clocks, sockets, filesystems, cgroups, or environment variables.

use std::fmt;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::method::MethodId;

/// Wire schema version identifier for long-lived persisted observations and replay envelopes.
pub const EVIDENCE_SCHEMA_V1: &str = "baric.net_measure.evidence.v1";

/// Distinct epistemic reason category explaining why a [`Field`] does not carry an `Observed` value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AbsenceKind {
    /// Measurement or probe was intentionally skipped before network I/O.
    NotRun,
    /// Platform, environment, or method scope cannot supply this signal by design.
    Unsupported,
    /// Attempt ran, but captured payload, sample count, or proof was incomplete.
    InsufficientEvidence,
    /// Multiple contradictory protocol signals were observed in the same exchange.
    ConflictingEvidence,
    /// Fact was simply not established by the available protocol evidence.
    Unknown,
}

/// Stable, machine-readable reason identifier for non-observed [`Field`] and [`ExecutionState`] values.
///
/// Serializes and deserializes transparently as a canonical `snake_case` string on the wire.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ReasonCode {
    // Lifecycle & admission
    Disabled,
    NotRun,
    TargetRetired,
    UserOptInMissing,
    PermissionUnverified,
    PermissionProhibited,
    LiveExecutionDisabled,
    QualificationMissing,
    QualificationExpired,
    IssuanceRateLimited,
    IssuanceUnauthorized,
    IssuanceHttpError,
    UploadExpiryGraceExceeded,
    MeasurementQuota,
    MeasurementHttpError,

    // Transport & framing
    TransportIncomplete,
    TransportTimeout,
    TransportRefused,
    MtuExceeded,
    TransportUnreachable,
    NoHttpStatus,

    // Budget & telemetry counters
    WireOverheadUnobservedInPlan,
    WireCounterNotSampled,
    NoOverheadEstimateRecorded,
    PeakRssNotSampled,
    CleanupNotApplicable,
    CounterMissing,
    CounterMaskedInContainer,
    CounterResetOrScopeChanged,

    // Byte proof, timing, windows & comparison
    DirectoryOnly,
    DurationMissing,
    InvalidWindow,
    InvalidTransferTimestamps,
    StartedBeforeWindow,
    FinishedAfterWindow,
    NonFiniteRate,
    NonFiniteRatio,
    HttpStatusNotSuccess,
    UnexpectedPartialContent,
    RangeVerificationFailed,
    ContentRangeTotalLengthInvalid,
    ShortBody,
    OversizedBody,
    IntegrityFailed,
    NoIndependentDigest,
    MissingReceiverEvidence,
    ReceiptBindingMismatch,
    ReceiverLengthMismatch,
    MissingReceiverDigest,
    BindingChanged,
    BindingMismatch,
    IncomparablePair,
    DirectionMismatch,
    MethodDirectionMismatch,
    ExpectedSizeMismatch,
    PayloadSliceMismatch,
    PayloadBindingMissing,
    DuplicateTransferId,
    ConflictingDuplicateTransferId,
    DuplicateUploadReceipt,
    ReplayedReceiptAcrossWindows,
    WorkloadPlanMismatch,
    ConcurrencyPlanMismatch,
    ConnectionPolicyMismatch,
    ConnectionPolicyUnknown,
    NoMeasuredTransfers,
    IncompleteRequiredSet,
    ReferenceFailed,
    CandidateFailed,
    ZeroDenominator,
    NoValidSamples,
    InsufficientAdjacentPairs,
    FamilyMismatch,
    ObservedFamilyMissing,

    // Protocol & service capability
    NotEstablished,
    NoneObserved,
    IncompleteInput,
    UnexpectedSchema,
    UnexpectedRepresentation,
    UnexpectedWatchRepresentation,
    UnexpectedHttpStatus,
    ConflictingProtocolSignals,
    RateLimited,
    HttpRefusal,
    HttpRefusalCauseUnproven,
    WatchPageIsNotEmbedPlayback,
    PlayerPrecheckIsNotEmbedPlayback,
    PrecheckOnly,
    TargetStreamOffline,
    LoginRequired,
    LoginOrChallengeOriginUnproven,
    Restricted,
    ClientOrContentRestrictionCauseUnproven,
    SingleStartDoesNotProveSustainedPlayback,
    VideoEmbedRestricted,
    FixtureVideoUnavailable,
    ClientIdentificationMissing,
    InvalidPlayerParameter,
    Html5PlayerError,
    UnclassifiedPlayerError,
    UnrecognizedErrorCode,
    BrowserPolicy,
    BrowserPathUnattributed,
    IneligibleOrHiddenFixture,
    AdOrSeekConfounded,
    NoForwardContentProgress,
    NotAListingObject,
    SubredditPolicy403,
    NetworkSecurityRefusal,
    AuthPrecheckCannotVerifyAccountEligibility,
    AuthPrecheckCannotVerifyWorkloadExecution,

    // QUIC & return route
    QuicVnProbeIsNotH3Delivery,
    LocalMtuLt1200,
    Udp443Refused,
    Udp443Timeout,
    TimeoutVsBlackholeAmbiguous,
    Unreachable,
    DfNotEnforced,
    DfStateUnrecorded,
    DatagramSmallerThan1200,
    InvalidQuicLongHeader,
    TruncatedDcid,
    DcidEchoMismatch,
    UnexpectedQuicVersion,
    TruncatedScid,
    ScidEchoMismatch,
    MissingVersionList,
    MalformedVersionListLength,
    QuicV1OmittedInVn,
    NoReturnRouteHopsCollected,
    As4809ObservedWithFilteredHopsGiaVsGtAmbiguous,
    NoCtBackboneBorderHopObserved,
    NoCuBackboneBorderHopObserved,
    NoCmBackboneBorderHopObserved,

    // Calibration & external tokens
    CountOverflow,
    InconsistentAttemptTotals,
    ZeroAttempts,
    ZeroPredictedPositives,
    ZeroActualPositives,
    ZeroActualNegatives,
    Masked,
    NotABrowserObservation,
    /// Unrecognized or caller-supplied custom reason token preserved verbatim across serde round-trips.
    Custom(String),
}

impl ReasonCode {
    /// Canonical `snake_case` wire representation.
    #[must_use]
    pub fn as_str(&self) -> &str {
        match self {
            Self::Disabled => "disabled",
            Self::NotRun => "not_run",
            Self::TargetRetired => "target_retired",
            Self::UserOptInMissing => "user_opt_in_missing",
            Self::PermissionUnverified => "permission_unverified",
            Self::PermissionProhibited => "permission_prohibited",
            Self::LiveExecutionDisabled => "live_execution_disabled",
            Self::QualificationMissing => "qualification_missing",
            Self::QualificationExpired => "qualification_expired",
            Self::IssuanceRateLimited => "issuance_rate_limited",
            Self::IssuanceUnauthorized => "issuance_unauthorized",
            Self::IssuanceHttpError => "issuance_http_error",
            Self::UploadExpiryGraceExceeded => "upload_expiry_grace_exceeded",
            Self::MeasurementQuota => "measurement_quota",
            Self::MeasurementHttpError => "measurement_http_error",
            Self::TransportIncomplete => "transport_incomplete",
            Self::TransportTimeout => "transport_timeout",
            Self::TransportRefused => "transport_refused",
            Self::MtuExceeded => "mtu_exceeded",
            Self::TransportUnreachable => "transport_unreachable",
            Self::NoHttpStatus => "no_http_status",
            Self::WireOverheadUnobservedInPlan => "wire_overhead_unobserved_in_plan",
            Self::WireCounterNotSampled => "wire_counter_not_sampled",
            Self::NoOverheadEstimateRecorded => "no_overhead_estimate_recorded",
            Self::PeakRssNotSampled => "peak_rss_not_sampled",
            Self::CleanupNotApplicable => "cleanup_not_applicable",
            Self::CounterMissing => "counter_missing",
            Self::CounterMaskedInContainer => "masked_in_container",
            Self::CounterResetOrScopeChanged => "counter_reset_or_scope_changed",
            Self::DirectoryOnly => "directory_only",
            Self::DurationMissing => "duration_missing",
            Self::InvalidWindow => "invalid_window",
            Self::InvalidTransferTimestamps => "invalid_transfer_timestamps",
            Self::StartedBeforeWindow => "started_before_window",
            Self::FinishedAfterWindow => "finished_after_window",
            Self::NonFiniteRate => "non_finite_rate",
            Self::NonFiniteRatio => "non_finite_ratio",
            Self::HttpStatusNotSuccess => "http_status_not_success",
            Self::UnexpectedPartialContent => "unexpected_partial_content",
            Self::RangeVerificationFailed => "range_verification_failed",
            Self::ContentRangeTotalLengthInvalid => "content_range_total_length_invalid",
            Self::ShortBody => "short_body",
            Self::OversizedBody => "oversized_body",
            Self::IntegrityFailed => "integrity_failed",
            Self::NoIndependentDigest => "no_independent_digest",
            Self::MissingReceiverEvidence => "missing_receiver_evidence",
            Self::ReceiptBindingMismatch => "receipt_binding_mismatch",
            Self::ReceiverLengthMismatch => "receiver_length_mismatch",
            Self::MissingReceiverDigest => "missing_receiver_digest",
            Self::BindingChanged => "binding_changed",
            Self::BindingMismatch => "binding_mismatch",
            Self::IncomparablePair => "incomparable_pair",
            Self::DirectionMismatch => "direction_mismatch",
            Self::MethodDirectionMismatch => "method_direction_mismatch",
            Self::ExpectedSizeMismatch => "expected_size_mismatch",
            Self::PayloadSliceMismatch => "payload_slice_mismatch",
            Self::PayloadBindingMissing => "payload_binding_missing",
            Self::DuplicateTransferId => "duplicate_transfer_id",
            Self::ConflictingDuplicateTransferId => "conflicting_duplicate_transfer_id",
            Self::DuplicateUploadReceipt => "duplicate_upload_receipt",
            Self::ReplayedReceiptAcrossWindows => "replayed_receipt_across_windows",
            Self::WorkloadPlanMismatch => "workload_plan_mismatch",
            Self::ConcurrencyPlanMismatch => "concurrency_plan_mismatch",
            Self::ConnectionPolicyMismatch => "connection_policy_mismatch",
            Self::ConnectionPolicyUnknown => "connection_policy_unknown",
            Self::NoMeasuredTransfers => "no_measured_transfers",
            Self::IncompleteRequiredSet => "incomplete_required_set",
            Self::ReferenceFailed => "reference_failed",
            Self::CandidateFailed => "candidate_failed",
            Self::ZeroDenominator => "zero_denominator",
            Self::NoValidSamples => "no_valid_samples",
            Self::InsufficientAdjacentPairs => "insufficient_adjacent_pairs",
            Self::FamilyMismatch => "family_mismatch",
            Self::ObservedFamilyMissing => "observed_family_missing",
            Self::NotEstablished => "not_established",
            Self::NoneObserved => "none_observed",
            Self::IncompleteInput => "incomplete_input",
            Self::UnexpectedSchema => "unexpected_schema",
            Self::UnexpectedRepresentation => "unexpected_representation",
            Self::UnexpectedWatchRepresentation => "unexpected_watch_representation",
            Self::UnexpectedHttpStatus => "unexpected_http_status",
            Self::ConflictingProtocolSignals => "conflicting_protocol_signals",
            Self::RateLimited => "rate_limited",
            Self::HttpRefusal => "http_refusal",
            Self::HttpRefusalCauseUnproven => "http_refusal_cause_unproven",
            Self::WatchPageIsNotEmbedPlayback => "watch_page_is_not_embed_playback",
            Self::PlayerPrecheckIsNotEmbedPlayback => "player_precheck_is_not_embed_playback",
            Self::PrecheckOnly => "precheck_only",
            Self::TargetStreamOffline => "target_stream_offline",
            Self::LoginRequired => "login_required",
            Self::LoginOrChallengeOriginUnproven => "login_or_challenge_origin_unproven",
            Self::Restricted => "restricted",
            Self::ClientOrContentRestrictionCauseUnproven => {
                "client_or_content_restriction_cause_unproven"
            }
            Self::SingleStartDoesNotProveSustainedPlayback => {
                "single_start_does_not_prove_sustained_playback"
            }
            Self::VideoEmbedRestricted => "video_embed_restricted",
            Self::FixtureVideoUnavailable => "fixture_video_unavailable",
            Self::ClientIdentificationMissing => "client_identification_missing",
            Self::InvalidPlayerParameter => "invalid_player_parameter",
            Self::Html5PlayerError => "html5_player_error",
            Self::UnclassifiedPlayerError => "unclassified_player_error",
            Self::UnrecognizedErrorCode => "unrecognized_error_code",
            Self::BrowserPolicy => "browser_policy",
            Self::BrowserPathUnattributed => "browser_path_unattributed",
            Self::IneligibleOrHiddenFixture => "ineligible_or_hidden_fixture",
            Self::AdOrSeekConfounded => "ad_or_seek_confounded",
            Self::NoForwardContentProgress => "no_forward_content_progress",
            Self::NotAListingObject => "not_a_listing_object",
            Self::SubredditPolicy403 => "subreddit_policy_403",
            Self::NetworkSecurityRefusal => "network_security_refusal",
            Self::AuthPrecheckCannotVerifyAccountEligibility => {
                "auth_precheck_cannot_verify_account_eligibility"
            }
            Self::AuthPrecheckCannotVerifyWorkloadExecution => {
                "auth_precheck_cannot_verify_workload_execution"
            }
            Self::QuicVnProbeIsNotH3Delivery => "quic_vn_probe_is_not_h3_delivery",
            Self::LocalMtuLt1200 => "local_mtu_lt_1200",
            Self::Udp443Refused => "udp_443_refused",
            Self::Udp443Timeout => "udp_443_timeout",
            Self::TimeoutVsBlackholeAmbiguous => "timeout_vs_blackhole_ambiguous",
            Self::Unreachable => "unreachable",
            Self::DfNotEnforced => "df_not_enforced",
            Self::DfStateUnrecorded => "df_state_unrecorded",
            Self::DatagramSmallerThan1200 => "datagram_smaller_than_1200",
            Self::InvalidQuicLongHeader => "invalid_quic_long_header",
            Self::TruncatedDcid => "truncated_dcid",
            Self::DcidEchoMismatch => "dcid_echo_mismatch",
            Self::UnexpectedQuicVersion => "unexpected_quic_version",
            Self::TruncatedScid => "truncated_scid",
            Self::ScidEchoMismatch => "scid_echo_mismatch",
            Self::MissingVersionList => "missing_version_list",
            Self::MalformedVersionListLength => "malformed_version_list_length",
            Self::QuicV1OmittedInVn => "quic_v1_omitted_in_vn",
            Self::NoReturnRouteHopsCollected => "no_return_route_hops_collected",
            Self::As4809ObservedWithFilteredHopsGiaVsGtAmbiguous => {
                "as4809_observed_with_filtered_hops_gia_vs_gt_ambiguous"
            }
            Self::NoCtBackboneBorderHopObserved => "no_ct_backbone_border_hop_observed",
            Self::NoCuBackboneBorderHopObserved => "no_cu_backbone_border_hop_observed",
            Self::NoCmBackboneBorderHopObserved => "no_cm_backbone_border_hop_observed",
            Self::CountOverflow => "count_overflow",
            Self::InconsistentAttemptTotals => "inconsistent_attempt_totals",
            Self::ZeroAttempts => "zero_attempts",
            Self::ZeroPredictedPositives => "zero_predicted_positives",
            Self::ZeroActualPositives => "zero_actual_positives",
            Self::ZeroActualNegatives => "zero_actual_negatives",
            Self::Masked => "masked",
            Self::NotABrowserObservation => "not_a_browser_observation",
            Self::Custom(s) => s.as_str(),
        }
    }

    /// Parse a wire reason token into its typed [`ReasonCode`], falling back to [`ReasonCode::Custom`].
    #[must_use]
    pub fn from_token(token: &str) -> Self {
        match token {
            "disabled" => Self::Disabled,
            "not_run" => Self::NotRun,
            "target_retired" => Self::TargetRetired,
            "user_opt_in_missing" => Self::UserOptInMissing,
            "permission_unverified" => Self::PermissionUnverified,
            "permission_prohibited" => Self::PermissionProhibited,
            "live_execution_disabled" => Self::LiveExecutionDisabled,
            "qualification_missing" => Self::QualificationMissing,
            "qualification_expired" => Self::QualificationExpired,
            "issuance_rate_limited" => Self::IssuanceRateLimited,
            "issuance_unauthorized" => Self::IssuanceUnauthorized,
            "issuance_http_error" => Self::IssuanceHttpError,
            "upload_expiry_grace_exceeded" => Self::UploadExpiryGraceExceeded,
            "measurement_quota" => Self::MeasurementQuota,
            "measurement_http_error" => Self::MeasurementHttpError,
            "transport_incomplete" => Self::TransportIncomplete,
            "transport_timeout" => Self::TransportTimeout,
            "transport_refused" => Self::TransportRefused,
            "mtu_exceeded" => Self::MtuExceeded,
            "transport_unreachable" => Self::TransportUnreachable,
            "no_http_status" => Self::NoHttpStatus,
            "wire_overhead_unobserved_in_plan" => Self::WireOverheadUnobservedInPlan,
            "wire_counter_not_sampled" => Self::WireCounterNotSampled,
            "no_overhead_estimate_recorded" => Self::NoOverheadEstimateRecorded,
            "peak_rss_not_sampled" => Self::PeakRssNotSampled,
            "cleanup_not_applicable" => Self::CleanupNotApplicable,
            "counter_missing" => Self::CounterMissing,
            "masked_in_container" => Self::CounterMaskedInContainer,
            "counter_reset_or_scope_changed" => Self::CounterResetOrScopeChanged,
            "directory_only" => Self::DirectoryOnly,
            "duration_missing" => Self::DurationMissing,
            "invalid_window" => Self::InvalidWindow,
            "invalid_transfer_timestamps" => Self::InvalidTransferTimestamps,
            "started_before_window" => Self::StartedBeforeWindow,
            "finished_after_window" => Self::FinishedAfterWindow,
            "non_finite_rate" => Self::NonFiniteRate,
            "non_finite_ratio" => Self::NonFiniteRatio,
            "http_status_not_success" => Self::HttpStatusNotSuccess,
            "unexpected_partial_content" => Self::UnexpectedPartialContent,
            "range_verification_failed" => Self::RangeVerificationFailed,
            "content_range_total_length_invalid" => Self::ContentRangeTotalLengthInvalid,
            "short_body" => Self::ShortBody,
            "oversized_body" => Self::OversizedBody,
            "integrity_failed" => Self::IntegrityFailed,
            "no_independent_digest" => Self::NoIndependentDigest,
            "missing_receiver_evidence" => Self::MissingReceiverEvidence,
            "receipt_binding_mismatch" => Self::ReceiptBindingMismatch,
            "receiver_length_mismatch" => Self::ReceiverLengthMismatch,
            "missing_receiver_digest" => Self::MissingReceiverDigest,
            "binding_changed" => Self::BindingChanged,
            "binding_mismatch" => Self::BindingMismatch,
            "incomparable_pair" => Self::IncomparablePair,
            "direction_mismatch" => Self::DirectionMismatch,
            "method_direction_mismatch" => Self::MethodDirectionMismatch,
            "expected_size_mismatch" => Self::ExpectedSizeMismatch,
            "payload_slice_mismatch" => Self::PayloadSliceMismatch,
            "payload_binding_missing" => Self::PayloadBindingMissing,
            "duplicate_transfer_id" => Self::DuplicateTransferId,
            "conflicting_duplicate_transfer_id" => Self::ConflictingDuplicateTransferId,
            "duplicate_upload_receipt" => Self::DuplicateUploadReceipt,
            "replayed_receipt_across_windows" => Self::ReplayedReceiptAcrossWindows,
            "workload_plan_mismatch" => Self::WorkloadPlanMismatch,
            "concurrency_plan_mismatch" => Self::ConcurrencyPlanMismatch,
            "connection_policy_mismatch" => Self::ConnectionPolicyMismatch,
            "connection_policy_unknown" => Self::ConnectionPolicyUnknown,
            "no_measured_transfers" => Self::NoMeasuredTransfers,
            "incomplete_required_set" => Self::IncompleteRequiredSet,
            "reference_failed" => Self::ReferenceFailed,
            "candidate_failed" => Self::CandidateFailed,
            "zero_denominator" => Self::ZeroDenominator,
            "no_valid_samples" => Self::NoValidSamples,
            "insufficient_adjacent_pairs" => Self::InsufficientAdjacentPairs,
            "family_mismatch" => Self::FamilyMismatch,
            "observed_family_missing" => Self::ObservedFamilyMissing,
            "not_established" => Self::NotEstablished,
            "none_observed" => Self::NoneObserved,
            "incomplete_input" => Self::IncompleteInput,
            "unexpected_schema" => Self::UnexpectedSchema,
            "unexpected_representation" => Self::UnexpectedRepresentation,
            "unexpected_watch_representation" => Self::UnexpectedWatchRepresentation,
            "unexpected_http_status" => Self::UnexpectedHttpStatus,
            "conflicting_protocol_signals" => Self::ConflictingProtocolSignals,
            "rate_limited" => Self::RateLimited,
            "http_refusal" => Self::HttpRefusal,
            "http_refusal_cause_unproven" => Self::HttpRefusalCauseUnproven,
            "watch_page_is_not_embed_playback" => Self::WatchPageIsNotEmbedPlayback,
            "player_precheck_is_not_embed_playback" => Self::PlayerPrecheckIsNotEmbedPlayback,
            "precheck_only" => Self::PrecheckOnly,
            "target_stream_offline" => Self::TargetStreamOffline,
            "login_required" => Self::LoginRequired,
            "login_or_challenge_origin_unproven" => Self::LoginOrChallengeOriginUnproven,
            "restricted" => Self::Restricted,
            "client_or_content_restriction_cause_unproven" => {
                Self::ClientOrContentRestrictionCauseUnproven
            }
            "single_start_does_not_prove_sustained_playback" => {
                Self::SingleStartDoesNotProveSustainedPlayback
            }
            "video_embed_restricted" => Self::VideoEmbedRestricted,
            "fixture_video_unavailable" => Self::FixtureVideoUnavailable,
            "client_identification_missing" => Self::ClientIdentificationMissing,
            "invalid_player_parameter" => Self::InvalidPlayerParameter,
            "html5_player_error" => Self::Html5PlayerError,
            "unclassified_player_error" => Self::UnclassifiedPlayerError,
            "unrecognized_error_code" => Self::UnrecognizedErrorCode,
            "browser_policy" => Self::BrowserPolicy,
            "browser_path_unattributed" => Self::BrowserPathUnattributed,
            "ineligible_or_hidden_fixture" => Self::IneligibleOrHiddenFixture,
            "ad_or_seek_confounded" => Self::AdOrSeekConfounded,
            "no_forward_content_progress" => Self::NoForwardContentProgress,
            "not_a_listing_object" => Self::NotAListingObject,
            "subreddit_policy_403" => Self::SubredditPolicy403,
            "network_security_refusal" => Self::NetworkSecurityRefusal,
            "auth_precheck_cannot_verify_account_eligibility" => {
                Self::AuthPrecheckCannotVerifyAccountEligibility
            }
            "auth_precheck_cannot_verify_workload_execution" => {
                Self::AuthPrecheckCannotVerifyWorkloadExecution
            }
            "quic_vn_probe_is_not_h3_delivery" => Self::QuicVnProbeIsNotH3Delivery,
            "local_mtu_lt_1200" => Self::LocalMtuLt1200,
            "udp_443_refused" => Self::Udp443Refused,
            "udp_443_timeout" => Self::Udp443Timeout,
            "timeout_vs_blackhole_ambiguous" => Self::TimeoutVsBlackholeAmbiguous,
            "unreachable" => Self::Unreachable,
            "df_not_enforced" => Self::DfNotEnforced,
            "df_state_unrecorded" => Self::DfStateUnrecorded,
            "datagram_smaller_than_1200" => Self::DatagramSmallerThan1200,
            "invalid_quic_long_header" => Self::InvalidQuicLongHeader,
            "truncated_dcid" => Self::TruncatedDcid,
            "dcid_echo_mismatch" => Self::DcidEchoMismatch,
            "unexpected_quic_version" => Self::UnexpectedQuicVersion,
            "truncated_scid" => Self::TruncatedScid,
            "scid_echo_mismatch" => Self::ScidEchoMismatch,
            "missing_version_list" => Self::MissingVersionList,
            "malformed_version_list_length" => Self::MalformedVersionListLength,
            "quic_v1_omitted_in_vn" => Self::QuicV1OmittedInVn,
            "no_return_route_hops_collected" => Self::NoReturnRouteHopsCollected,
            "as4809_observed_with_filtered_hops_gia_vs_gt_ambiguous" => {
                Self::As4809ObservedWithFilteredHopsGiaVsGtAmbiguous
            }
            "no_ct_backbone_border_hop_observed" => Self::NoCtBackboneBorderHopObserved,
            "no_cu_backbone_border_hop_observed" => Self::NoCuBackboneBorderHopObserved,
            "no_cm_backbone_border_hop_observed" => Self::NoCmBackboneBorderHopObserved,
            "count_overflow" => Self::CountOverflow,
            "inconsistent_attempt_totals" => Self::InconsistentAttemptTotals,
            "zero_attempts" => Self::ZeroAttempts,
            "zero_predicted_positives" => Self::ZeroPredictedPositives,
            "zero_actual_positives" => Self::ZeroActualPositives,
            "zero_actual_negatives" => Self::ZeroActualNegatives,
            "masked" => Self::Masked,
            "not_a_browser_observation" => Self::NotABrowserObservation,
            other => Self::Custom(other.to_owned()),
        }
    }
}

impl fmt::Display for ReasonCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl From<&str> for ReasonCode {
    fn from(value: &str) -> Self {
        Self::from_token(value)
    }
}

impl From<String> for ReasonCode {
    fn from(value: String) -> Self {
        Self::from_token(&value)
    }
}

impl Serialize for ReasonCode {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for ReasonCode {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        Ok(Self::from_token(&s))
    }
}

/// Epistemic observation field separating positive evidence (`Observed`) from explicit
/// `NotRun`, `Unsupported`, `InsufficientEvidence`, `ConflictingEvidence`, and `Unknown` states.
///
/// `Field::Observed { value: false }` is positive evidence of a negative fact and is never
/// emitted for unexecuted, unsupported, truncated, or inconclusive measurements.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum Field<T> {
    /// Concrete value positively established from bounded protocol or counter evidence.
    Observed { value: T },
    /// Probe or step was skipped prior to execution.
    NotRun { reason: ReasonCode },
    /// Environment, platform, or method scope cannot provide this observation.
    Unsupported { reason: ReasonCode },
    /// Measurement ran, but sample count, payload completeness, or proof tier was insufficient.
    InsufficientEvidence { reason: ReasonCode },
    /// Contradictory signals co-occurred, preventing single-valued attribution.
    ConflictingEvidence { reason: ReasonCode },
    /// Fact was not established by the available observation.
    Unknown { reason: ReasonCode },
}

impl<T> Field<T> {
    /// Construct an observed evidence field.
    #[must_use]
    pub const fn observed(value: T) -> Self {
        Self::Observed { value }
    }

    /// Construct a `NotRun` field with a structured [`ReasonCode`].
    #[must_use]
    pub fn not_run(reason: impl Into<ReasonCode>) -> Self {
        Self::NotRun {
            reason: reason.into(),
        }
    }

    /// Construct an `Unsupported` field with a structured [`ReasonCode`].
    #[must_use]
    pub fn unsupported(reason: impl Into<ReasonCode>) -> Self {
        Self::Unsupported {
            reason: reason.into(),
        }
    }

    /// Construct an `InsufficientEvidence` field with a structured [`ReasonCode`].
    #[must_use]
    pub fn insufficient_evidence(reason: impl Into<ReasonCode>) -> Self {
        Self::InsufficientEvidence {
            reason: reason.into(),
        }
    }

    /// Construct a `ConflictingEvidence` field with a structured [`ReasonCode`].
    #[must_use]
    pub fn conflicting_evidence(reason: impl Into<ReasonCode>) -> Self {
        Self::ConflictingEvidence {
            reason: reason.into(),
        }
    }

    /// Construct an `Unknown` field with a structured [`ReasonCode`].
    #[must_use]
    pub fn unknown(reason: impl Into<ReasonCode>) -> Self {
        Self::Unknown {
            reason: reason.into(),
        }
    }

    /// Borrow the inner value if `Observed`.
    #[must_use]
    pub const fn as_observed(&self) -> Option<&T> {
        match self {
            Self::Observed { value } => Some(value),
            Self::NotRun { .. }
            | Self::Unsupported { .. }
            | Self::InsufficientEvidence { .. }
            | Self::ConflictingEvidence { .. }
            | Self::Unknown { .. } => None,
        }
    }

    /// Return the structured [`AbsenceKind`] when not `Observed`.
    #[must_use]
    pub const fn absence_kind(&self) -> Option<AbsenceKind> {
        match self {
            Self::Observed { .. } => None,
            Self::NotRun { .. } => Some(AbsenceKind::NotRun),
            Self::Unsupported { .. } => Some(AbsenceKind::Unsupported),
            Self::InsufficientEvidence { .. } => Some(AbsenceKind::InsufficientEvidence),
            Self::ConflictingEvidence { .. } => Some(AbsenceKind::ConflictingEvidence),
            Self::Unknown { .. } => Some(AbsenceKind::Unknown),
        }
    }

    /// Borrow the typed [`ReasonCode`] when not `Observed`.
    #[must_use]
    pub const fn reason_code(&self) -> Option<&ReasonCode> {
        match self {
            Self::Observed { .. } => None,
            Self::NotRun { reason }
            | Self::Unsupported { reason }
            | Self::InsufficientEvidence { reason }
            | Self::ConflictingEvidence { reason }
            | Self::Unknown { reason } => Some(reason),
        }
    }

    /// Return the canonical `snake_case` reason token when not `Observed`.
    #[must_use]
    pub fn reason(&self) -> Option<&str> {
        self.reason_code().map(ReasonCode::as_str)
    }

    /// Transform an `Observed` value while preserving any non-observed kind and [`ReasonCode`].
    #[must_use]
    pub fn map<U, F>(self, f: F) -> Field<U>
    where
        F: FnOnce(T) -> U,
    {
        match self {
            Self::Observed { value } => Field::Observed { value: f(value) },
            Self::NotRun { reason } => Field::NotRun { reason },
            Self::Unsupported { reason } => Field::Unsupported { reason },
            Self::InsufficientEvidence { reason } => Field::InsufficientEvidence { reason },
            Self::ConflictingEvidence { reason } => Field::ConflictingEvidence { reason },
            Self::Unknown { reason } => Field::Unknown { reason },
        }
    }

    /// Returns `true` when this field holds `Observed` evidence.
    #[must_use]
    pub const fn is_observed(&self) -> bool {
        matches!(self, Self::Observed { .. })
    }

    /// Returns `true` for any non-observed epistemic state (`NotRun`, `Unsupported`,
    /// `InsufficientEvidence`, `ConflictingEvidence`, or `Unknown`).
    #[must_use]
    pub const fn is_unobserved(&self) -> bool {
        !self.is_observed()
    }

    /// Returns `true` when this field is [`Field::NotRun`].
    #[must_use]
    pub const fn is_not_run(&self) -> bool {
        matches!(self, Self::NotRun { .. })
    }

    /// Returns `true` when this field is [`Field::Unsupported`].
    #[must_use]
    pub const fn is_unsupported(&self) -> bool {
        matches!(self, Self::Unsupported { .. })
    }

    /// Returns `true` when this field is [`Field::InsufficientEvidence`].
    #[must_use]
    pub const fn is_insufficient_evidence(&self) -> bool {
        matches!(self, Self::InsufficientEvidence { .. })
    }

    /// Returns `true` when this field is [`Field::ConflictingEvidence`].
    #[must_use]
    pub const fn is_conflicting_evidence(&self) -> bool {
        matches!(self, Self::ConflictingEvidence { .. })
    }

    /// Returns `true` strictly when this field is [`Field::Unknown`].
    #[must_use]
    pub const fn is_unknown(&self) -> bool {
        matches!(self, Self::Unknown { .. })
    }
}

/// Completeness of a captured response body passed to a Sans-I/O parser.
///
/// If a bounded reader fills its byte cap without observing end-of-stream, the
/// adapter must report [`BodyCoverage::PrefixOnly`], never [`BodyCoverage::Complete`].
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BodyCoverage {
    /// Complete representation read through verified end-of-stream.
    Complete,
    /// Bounded prefix captured; trailing bytes were not read.
    PrefixOnly,
    /// Body was intentionally not read (e.g., status-only `429` handling).
    Skipped,
    /// Body completeness was not established by the caller.
    Unknown,
}

/// Lifecycle state of a planned measurement or precheck attempt.
///
/// `NotRun` records an admission, policy, or feature-flag decision before network I/O
/// and must never be conflated with a zero-throughput sample or `Field::Observed(false)`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum ExecutionState {
    /// Dispatch was intentionally skipped prior to network traffic.
    NotRun { reason: ReasonCode },
    /// Dispatch began; final completion or interruption was not yet settled.
    Attempted,
    /// Dispatch started but terminated before satisfying its completion contract.
    Interrupted { reason: ReasonCode },
    /// Dispatch finished and produced an observation record for classification.
    Completed,
}

impl ExecutionState {
    /// Construct a `NotRun` state with a structured [`ReasonCode`].
    #[must_use]
    pub fn not_run(reason: impl Into<ReasonCode>) -> Self {
        Self::NotRun {
            reason: reason.into(),
        }
    }

    /// Construct an `Interrupted` state with a structured [`ReasonCode`].
    #[must_use]
    pub fn interrupted(reason: impl Into<ReasonCode>) -> Self {
        Self::Interrupted {
            reason: reason.into(),
        }
    }

    /// Returns `true` only if execution reached [`ExecutionState::Completed`].
    #[must_use]
    pub const fn is_completed(&self) -> bool {
        matches!(self, Self::Completed)
    }

    /// Borrow the structured [`ReasonCode`] when `NotRun` or `Interrupted`.
    #[must_use]
    pub const fn reason_code(&self) -> Option<&ReasonCode> {
        match self {
            Self::NotRun { reason } | Self::Interrupted { reason } => Some(reason),
            Self::Attempted | Self::Completed => None,
        }
    }

    /// Returns the canonical `snake_case` reason token when `NotRun` or `Interrupted`.
    #[must_use]
    pub fn reason(&self) -> Option<&str> {
        self.reason_code().map(ReasonCode::as_str)
    }
}

/// Network-layer IP address family requested or observed at the transport peer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum IpFamily {
    /// IPv4 transport peer.
    Ipv4,
    /// IPv6 transport peer.
    Ipv6,
}

impl IpFamily {
    /// Canonical lowercase token (`"ipv4"` or `"ipv6"`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ipv4 => "ipv4",
            Self::Ipv6 => "ipv6",
        }
    }
}

/// Egress execution scope binding an observation to a direct host socket, proxy lane, or browser.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExecutionScope {
    /// Direct host network egress (`baric` default posture).
    HostDirect,
    /// Named adapter-managed egress path (e.g., WireGuard or MASQUE SOCKS5 tunnel).
    NamedPath(String),
    /// Browser execution explicitly bound to an attributed egress path identifier.
    BrowserAttributed(String),
}

/// URL scheme used for an HTTP measurement or target qualification check.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum UrlScheme {
    /// Cleartext HTTP (never silently paired with or downgraded from HTTPS).
    Http,
    /// TLS-verified HTTPS.
    Https,
}

/// Payload transfer direction for directional byte accounting and goodput windows.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TransferDirection {
    /// Inbound server-to-client payload (`GET`).
    Down,
    /// Outbound client-to-server payload (`POST` / `PUT`).
    Up,
}

/// Negotiated HTTP application protocol observed on the connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum HttpProtocol {
    /// HTTP/1.1 over TCP/TLS.
    #[serde(rename = "http/1.1")]
    Http1_1,
    /// HTTP/2 over TCP/TLS.
    H2,
    /// HTTP/3 over QUIC/UDP.
    H3,
}

impl HttpProtocol {
    /// Canonical protocol wire label (`"http/1.1"`, `"h2"`, `"h3"`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Http1_1 => "http/1.1",
            Self::H2 => "h2",
            Self::H3 => "h3",
        }
    }
}

/// Attribution layer where an unsuccessful measurement or precheck terminated.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FailureLayer {
    Preflight,
    Listener,
    Dns,
    Proxy,
    Tunnel,
    Tls,
    Http,
    Target,
    Quota,
    Host,
    Generator,
    Orchestration,
    Unknown,
}

/// Transport-level outcome captured prior to or during an HTTP/UDP exchange.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum TransportOutcome {
    /// Transport exchange completed far enough to yield a protocol response.
    Connected,
    /// Operation timed out at the indicated layer.
    Timeout { layer: FailureLayer },
    /// Connection or datagram was actively refused or rejected (`ECONNREFUSED`, ICMP, proxy reject).
    Refused { layer: FailureLayer, detail: String },
    /// Outbound datagram exceeded path/interface MTU (`EMSGSIZE` with DF enforced).
    MtuExceeded { detail: String },
    /// Destination family or route was unreachable (`ENETUNREACH`, `EADDRNOTAVAIL`, DNS NXDOMAIN).
    Unreachable { layer: FailureLayer, detail: String },
}

impl TransportOutcome {
    /// Map a failed or incomplete transport outcome to its canonical [`ReasonCode`].
    #[must_use]
    pub const fn failure_reason_code(&self) -> ReasonCode {
        match self {
            Self::Connected => ReasonCode::NoHttpStatus,
            Self::Timeout { .. } => ReasonCode::TransportTimeout,
            Self::Refused { .. } => ReasonCode::TransportRefused,
            Self::MtuExceeded { .. } => ReasonCode::MtuExceeded,
            Self::Unreachable { .. } => ReasonCode::TransportUnreachable,
        }
    }
}

/// Zero-copy view over allowlisted HTTP response headers.
///
/// Excludes cookies, bearer tokens, signed URLs, and raw exit IP headers by construction.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct HttpHeadersRef<'a> {
    pub content_type: Option<&'a str>,
    pub server: Option<&'a str>,
    pub location: Option<&'a str>,
    pub ratelimit_remaining: Option<&'a str>,
    /// Server-side processing duration (e.g. Cloudflare `Server-Timing: cfReqDur`), never network RTT.
    pub server_timing_ms: Option<f64>,
    /// Edge PoP or site identifier reported by response headers when trustworthy.
    pub serving_pop: Option<&'a str>,
}

impl<'a> HttpHeadersRef<'a> {
    /// Create an empty allowlisted header view.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            content_type: None,
            server: None,
            location: None,
            ratelimit_remaining: None,
            server_timing_ms: None,
            serving_pop: None,
        }
    }

    #[must_use]
    pub const fn with_content_type(mut self, content_type: Option<&'a str>) -> Self {
        self.content_type = content_type;
        self
    }

    #[must_use]
    pub const fn with_server(mut self, server: Option<&'a str>) -> Self {
        self.server = server;
        self
    }

    #[must_use]
    pub const fn with_location(mut self, location: Option<&'a str>) -> Self {
        self.location = location;
        self
    }

    #[must_use]
    pub const fn with_ratelimit_remaining(mut self, ratelimit_remaining: Option<&'a str>) -> Self {
        self.ratelimit_remaining = ratelimit_remaining;
        self
    }

    #[must_use]
    pub const fn with_server_timing_ms(mut self, server_timing_ms: Option<f64>) -> Self {
        self.server_timing_ms = server_timing_ms;
        self
    }

    #[must_use]
    pub const fn with_serving_pop(mut self, serving_pop: Option<&'a str>) -> Self {
        self.serving_pop = serving_pop;
        self
    }
}

/// Zero-copy borrowed HTTP wire observation for direct in-process classification without copying
/// response body buffers or header strings.
///
/// Validated constructors require an explicit [`ExecutionScope`] and coherent lifecycle fields so
/// scope, transport outcome, HTTP status, and [`BodyCoverage`] cannot silently disagree.
#[derive(Debug, Clone, PartialEq)]
pub struct HttpObservationRef<'a> {
    execution: ExecutionState,
    scope: &'a ExecutionScope,
    requested_family: Option<IpFamily>,
    observed_family: Option<IpFamily>,
    observed_http: Option<HttpProtocol>,
    transport: TransportOutcome,
    http_status: Option<u16>,
    headers: HttpHeadersRef<'a>,
    body: &'a [u8],
    body_coverage: BodyCoverage,
    whole_call_duration_us: Option<u64>,
}

impl<'a> HttpObservationRef<'a> {
    /// Construct a completed HTTP response observation borrowing an existing `&[u8]` buffer.
    ///
    /// If `body_coverage` is [`BodyCoverage::Skipped`], `body` is normalized to `&[]`.
    #[must_use]
    pub const fn completed(
        scope: &'a ExecutionScope,
        status: u16,
        body: &'a [u8],
        body_coverage: BodyCoverage,
    ) -> Self {
        let normalized_body = match body_coverage {
            BodyCoverage::Skipped => &[],
            _ => body,
        };
        Self {
            execution: ExecutionState::Completed,
            scope,
            requested_family: None,
            observed_family: None,
            observed_http: None,
            transport: TransportOutcome::Connected,
            http_status: Some(status),
            headers: HttpHeadersRef::new(),
            body: normalized_body,
            body_coverage,
            whole_call_duration_us: None,
        }
    }

    /// Construct a status-only completed HTTP response where the body was intentionally skipped.
    #[must_use]
    pub const fn completed_status_only(scope: &'a ExecutionScope, status: u16) -> Self {
        Self::completed(scope, status, &[], BodyCoverage::Skipped)
    }

    /// Construct an HTTP response whose status headers arrived, but whose body stream terminated
    /// abnormally mid-read (e.g. socket read timeout/reset before EOF).
    ///
    /// [`BodyCoverage::Complete`] is downgraded to [`BodyCoverage::PrefixOnly`] when `body` is
    /// non-empty (or [`BodyCoverage::Unknown`] when `body` is empty) so an interrupted stream
    /// can never masquerade as a verified EOF body.
    #[must_use]
    pub fn interrupted_response(
        scope: &'a ExecutionScope,
        status: u16,
        body: &'a [u8],
        body_coverage: BodyCoverage,
        reason: impl Into<ReasonCode>,
    ) -> Self {
        let safe_coverage = match body_coverage {
            BodyCoverage::Complete => {
                if body.is_empty() {
                    BodyCoverage::Unknown
                } else {
                    BodyCoverage::PrefixOnly
                }
            }
            other => other,
        };
        let normalized_body = match safe_coverage {
            BodyCoverage::Skipped => &[],
            _ => body,
        };
        Self {
            execution: ExecutionState::Interrupted {
                reason: reason.into(),
            },
            scope,
            requested_family: None,
            observed_family: None,
            observed_http: None,
            transport: TransportOutcome::Connected,
            http_status: Some(status),
            headers: HttpHeadersRef::new(),
            body: normalized_body,
            body_coverage: safe_coverage,
            whole_call_duration_us: None,
        }
    }

    /// Construct a `NotRun` HTTP observation with an explicit [`ExecutionScope`] and [`ReasonCode`].
    #[must_use]
    pub fn not_run(scope: &'a ExecutionScope, reason: impl Into<ReasonCode>) -> Self {
        let code = reason.into();
        let detail = code.as_str().to_owned();
        Self {
            execution: ExecutionState::NotRun { reason: code },
            scope,
            requested_family: None,
            observed_family: None,
            observed_http: None,
            transport: TransportOutcome::Unreachable {
                layer: FailureLayer::Preflight,
                detail,
            },
            http_status: None,
            headers: HttpHeadersRef::new(),
            body: &[],
            body_coverage: BodyCoverage::Skipped,
            whole_call_duration_us: None,
        }
    }

    /// Construct a transport-failure HTTP observation with explicit [`ExecutionScope`] and layer attribution.
    #[must_use]
    pub fn transport_failed(scope: &'a ExecutionScope, transport: TransportOutcome) -> Self {
        let code = match &transport {
            TransportOutcome::Connected => ReasonCode::TransportIncomplete,
            other => other.failure_reason_code(),
        };
        Self {
            execution: ExecutionState::Interrupted { reason: code },
            scope,
            requested_family: None,
            observed_family: None,
            observed_http: None,
            transport,
            http_status: None,
            headers: HttpHeadersRef::new(),
            body: &[],
            body_coverage: BodyCoverage::Skipped,
            whole_call_duration_us: None,
        }
    }

    /// Attach allowlisted borrowed response headers.
    #[must_use]
    pub const fn with_headers(mut self, headers: HttpHeadersRef<'a>) -> Self {
        self.headers = headers;
        self
    }

    /// Record requested and observed transport peer IP address families.
    #[must_use]
    pub const fn with_families(
        mut self,
        requested: Option<IpFamily>,
        observed: Option<IpFamily>,
    ) -> Self {
        self.requested_family = requested;
        self.observed_family = observed;
        self
    }

    /// Record the negotiated HTTP application protocol (`HTTP/1.1`, `H2`, or `H3`).
    #[must_use]
    pub const fn with_protocol(mut self, observed_http: Option<HttpProtocol>) -> Self {
        self.observed_http = observed_http;
        self
    }

    /// Record caller-measured monotonic exchange duration in microseconds.
    #[must_use]
    pub const fn with_duration_us(mut self, duration_us: Option<u64>) -> Self {
        self.whole_call_duration_us = duration_us;
        self
    }

    #[must_use]
    pub const fn execution(&self) -> &ExecutionState {
        &self.execution
    }

    #[must_use]
    pub const fn scope(&self) -> &'a ExecutionScope {
        self.scope
    }

    #[must_use]
    pub const fn requested_family(&self) -> Option<IpFamily> {
        self.requested_family
    }

    #[must_use]
    pub const fn observed_family(&self) -> Option<IpFamily> {
        self.observed_family
    }

    #[must_use]
    pub const fn observed_http(&self) -> Option<HttpProtocol> {
        self.observed_http
    }

    #[must_use]
    pub const fn transport(&self) -> &TransportOutcome {
        &self.transport
    }

    #[must_use]
    pub const fn http_status(&self) -> Option<u16> {
        self.http_status
    }

    #[must_use]
    pub const fn headers(&self) -> HttpHeadersRef<'a> {
        self.headers
    }

    #[must_use]
    pub const fn body(&self) -> &'a [u8] {
        self.body
    }

    #[must_use]
    pub const fn body_coverage(&self) -> BodyCoverage {
        self.body_coverage
    }

    #[must_use]
    pub const fn whole_call_duration_us(&self) -> Option<u64> {
        self.whole_call_duration_us
    }

    /// Promote this borrowed view into an owned, serializable [`HttpObservation`] for persistence or replay.
    #[must_use]
    pub fn to_owned_observation(&self) -> HttpObservation {
        HttpObservation::from_ref(self)
    }
}

/// Owned, persistable Sans-I/O HTTP wire observation suitable for serialization and offline replay.
///
/// Shares 100% of its classification logic with [`HttpObservationRef`] via [`AsHttpObservation`].
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HttpObservation {
    pub execution: ExecutionState,
    pub scope: ExecutionScope,
    pub requested_family: Option<IpFamily>,
    pub observed_family: Option<IpFamily>,
    pub observed_http: Option<HttpProtocol>,
    pub transport: TransportOutcome,
    pub http_status: Option<u16>,
    pub content_type: Option<String>,
    pub server_header: Option<String>,
    pub location_header: Option<String>,
    pub ratelimit_remaining: Option<String>,
    pub server_timing_ms: Option<f64>,
    pub serving_pop: Option<String>,
    pub body: Vec<u8>,
    pub body_coverage: BodyCoverage,
    pub whole_call_duration_us: Option<u64>,
}

impl HttpObservation {
    /// Construct an owned completed HTTP observation with an explicit [`ExecutionScope`] and [`BodyCoverage`].
    #[must_use]
    pub fn completed(
        scope: ExecutionScope,
        status: u16,
        content_type: Option<&str>,
        body: impl Into<Vec<u8>>,
        body_coverage: BodyCoverage,
    ) -> Self {
        let raw_body = match body_coverage {
            BodyCoverage::Skipped => Vec::new(),
            _ => body.into(),
        };
        Self {
            execution: ExecutionState::Completed,
            scope,
            requested_family: None,
            observed_family: None,
            observed_http: None,
            transport: TransportOutcome::Connected,
            http_status: Some(status),
            content_type: content_type.map(ToOwned::to_owned),
            server_header: None,
            location_header: None,
            ratelimit_remaining: None,
            server_timing_ms: None,
            serving_pop: None,
            body: raw_body,
            body_coverage,
            whole_call_duration_us: None,
        }
    }

    /// Construct a status-only owned HTTP observation where the body was intentionally skipped.
    #[must_use]
    pub fn completed_status_only(scope: ExecutionScope, status: u16) -> Self {
        Self::completed(scope, status, None, Vec::new(), BodyCoverage::Skipped)
    }

    /// Construct an owned HTTP observation whose body stream encountered a read error/interruption
    /// after receiving `status`.
    #[must_use]
    pub fn interrupted_response(
        scope: ExecutionScope,
        status: u16,
        content_type: Option<&str>,
        body: impl Into<Vec<u8>>,
        body_coverage: BodyCoverage,
        reason: impl Into<ReasonCode>,
    ) -> Self {
        let raw_vec = body.into();
        let safe_coverage = match body_coverage {
            BodyCoverage::Complete => {
                if raw_vec.is_empty() {
                    BodyCoverage::Unknown
                } else {
                    BodyCoverage::PrefixOnly
                }
            }
            other => other,
        };
        let normalized_body = match safe_coverage {
            BodyCoverage::Skipped => Vec::new(),
            _ => raw_vec,
        };
        Self {
            execution: ExecutionState::Interrupted {
                reason: reason.into(),
            },
            scope,
            requested_family: None,
            observed_family: None,
            observed_http: None,
            transport: TransportOutcome::Connected,
            http_status: Some(status),
            content_type: content_type.map(ToOwned::to_owned),
            server_header: None,
            location_header: None,
            ratelimit_remaining: None,
            server_timing_ms: None,
            serving_pop: None,
            body: normalized_body,
            body_coverage: safe_coverage,
            whole_call_duration_us: None,
        }
    }

    /// Construct a `NotRun` owned HTTP observation with an explicit [`ExecutionScope`].
    #[must_use]
    pub fn not_run(scope: ExecutionScope, reason: impl Into<ReasonCode>) -> Self {
        let code = reason.into();
        let detail = code.as_str().to_owned();
        Self {
            execution: ExecutionState::NotRun { reason: code },
            scope,
            requested_family: None,
            observed_family: None,
            observed_http: None,
            transport: TransportOutcome::Unreachable {
                layer: FailureLayer::Preflight,
                detail,
            },
            http_status: None,
            content_type: None,
            server_header: None,
            location_header: None,
            ratelimit_remaining: None,
            server_timing_ms: None,
            serving_pop: None,
            body: Vec::new(),
            body_coverage: BodyCoverage::Skipped,
            whole_call_duration_us: None,
        }
    }

    /// Construct a transport-failure owned HTTP observation with an explicit [`ExecutionScope`].
    #[must_use]
    pub fn transport_failed(scope: ExecutionScope, transport: TransportOutcome) -> Self {
        let code = match &transport {
            TransportOutcome::Connected => ReasonCode::TransportIncomplete,
            other => other.failure_reason_code(),
        };
        Self {
            execution: ExecutionState::Interrupted { reason: code },
            scope,
            requested_family: None,
            observed_family: None,
            observed_http: None,
            transport,
            http_status: None,
            content_type: None,
            server_header: None,
            location_header: None,
            ratelimit_remaining: None,
            server_timing_ms: None,
            serving_pop: None,
            body: Vec::new(),
            body_coverage: BodyCoverage::Skipped,
            whole_call_duration_us: None,
        }
    }

    /// Materialize an owned [`HttpObservation`] from a borrowed [`HttpObservationRef`].
    #[must_use]
    pub fn from_ref(obs: &HttpObservationRef<'_>) -> Self {
        let h = obs.headers();
        Self {
            execution: obs.execution().clone(),
            scope: obs.scope().clone(),
            requested_family: obs.requested_family(),
            observed_family: obs.observed_family(),
            observed_http: obs.observed_http(),
            transport: obs.transport().clone(),
            http_status: obs.http_status(),
            content_type: h.content_type.map(ToOwned::to_owned),
            server_header: h.server.map(ToOwned::to_owned),
            location_header: h.location.map(ToOwned::to_owned),
            ratelimit_remaining: h.ratelimit_remaining.map(ToOwned::to_owned),
            server_timing_ms: h.server_timing_ms,
            serving_pop: h.serving_pop.map(ToOwned::to_owned),
            body: obs.body().to_vec(),
            body_coverage: obs.body_coverage(),
            whole_call_duration_us: obs.whole_call_duration_us(),
        }
    }

    /// Borrow a zero-copy [`HttpObservationRef`] view over this owned record.
    #[must_use]
    pub fn as_ref(&self) -> HttpObservationRef<'_> {
        let normalized_body = match self.body_coverage {
            BodyCoverage::Skipped => &[][..],
            _ => self.body.as_slice(),
        };
        HttpObservationRef {
            execution: self.execution.clone(),
            scope: &self.scope,
            requested_family: self.requested_family,
            observed_family: self.observed_family,
            observed_http: self.observed_http,
            transport: self.transport.clone(),
            http_status: self.http_status,
            headers: HttpHeadersRef {
                content_type: self.content_type.as_deref(),
                server: self.server_header.as_deref(),
                location: self.location_header.as_deref(),
                ratelimit_remaining: self.ratelimit_remaining.as_deref(),
                server_timing_ms: self.server_timing_ms,
                serving_pop: self.serving_pop.as_deref(),
            },
            body: normalized_body,
            body_coverage: self.body_coverage,
            whole_call_duration_us: self.whole_call_duration_us,
        }
    }
}

/// Conversion trait allowing every service-capability classifier to accept either a zero-copy
/// [`HttpObservationRef`] or an owned [`HttpObservation`] without code duplication or cloning.
pub trait AsHttpObservation {
    fn as_http_observation(&self) -> HttpObservationRef<'_>;
}

impl<'a> AsHttpObservation for HttpObservationRef<'a> {
    fn as_http_observation(&self) -> HttpObservationRef<'_> {
        self.clone()
    }
}

impl<'a> AsHttpObservation for &HttpObservationRef<'a> {
    fn as_http_observation(&self) -> HttpObservationRef<'_> {
        (*self).clone()
    }
}

impl AsHttpObservation for HttpObservation {
    fn as_http_observation(&self) -> HttpObservationRef<'_> {
        self.as_ref()
    }
}

impl AsHttpObservation for &HttpObservation {
    fn as_http_observation(&self) -> HttpObservationRef<'_> {
        (*self).as_ref()
    }
}

/// Provenance header stamped onto persisted evaluations so offline replays across newer
/// crate or method revisions remain auditable.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvaluationProvenance {
    pub schema_version: String,
    pub method_id: MethodId,
    pub evaluator_crate_version: String,
}

impl EvaluationProvenance {
    /// Stamp provenance for `method_id` using [`EVIDENCE_SCHEMA_V1`] and the current crate version.
    #[must_use]
    pub fn current(method_id: impl Into<MethodId>) -> Self {
        Self {
            schema_version: EVIDENCE_SCHEMA_V1.to_owned(),
            method_id: method_id.into(),
            evaluator_crate_version: env!("CARGO_PKG_VERSION").to_owned(),
        }
    }
}

/// Persistable evidence envelope pairing a raw replayable observation `O` with its recorded
/// facts `F` and [`EvaluationProvenance`].
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersistedEvaluation<O, F> {
    pub provenance: EvaluationProvenance,
    pub observation: O,
    pub recorded_facts: F,
}

/// Outcome of deterministically replaying a [`PersistedEvaluation`] under the current crate logic.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplayOutcome<F> {
    pub matches_recorded: bool,
    pub recorded_provenance: EvaluationProvenance,
    pub replayed_provenance: EvaluationProvenance,
    pub replayed_facts: F,
}

impl<O, F> PersistedEvaluation<O, F> {
    /// Wrap a persistable raw observation and its extracted facts in a versioned replay envelope.
    #[must_use]
    pub fn record(method_id: impl Into<MethodId>, observation: O, recorded_facts: F) -> Self {
        Self {
            provenance: EvaluationProvenance::current(method_id),
            observation,
            recorded_facts,
        }
    }

    /// Re-evaluate `self.observation` using `evaluator` and compare against `self.recorded_facts`.
    #[must_use]
    pub fn replay_with<'a, E>(&'a self, evaluator: E) -> ReplayOutcome<F>
    where
        F: PartialEq,
        E: FnOnce(&'a O) -> F,
    {
        let replayed_facts = evaluator(&self.observation);
        let matches_recorded = replayed_facts == self.recorded_facts;
        ReplayOutcome {
            matches_recorded,
            recorded_provenance: self.provenance.clone(),
            replayed_provenance: EvaluationProvenance::current(self.provenance.method_id.clone()),
            replayed_facts,
        }
    }
}
