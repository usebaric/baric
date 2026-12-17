//! Target catalog descriptors, qualification records, and execution-policy gates.
//!
//! ## Architectural Boundary
//! - **Owns**: Pure data structures and compatibility predicates separating the
//!   three catalog layers:
//!   1. `published`: operator directory facts (`fixtures/01-target-catalog.research.json`),
//!   2. `qualification`: observed scheme/TLS, address family, range handling, object byte
//!      identity, digest provenance, and review expiry,
//!   3. `execution_policy`: explicit operator permission, user opt-in, traffic/time caps,
//!      and retirement status (`live_execution = false` and
//!      `unknown_permission_means_do_not_dispatch = true` by default).
//! - **Does not own**: Live DNS/HTTP probing, silent `https` -> `http` or IPv6 -> IPv4
//!   fallback, automatic endpoint scraping, or any IP reputation database.

use serde::{Deserialize, Serialize};

use crate::evidence::{
    ExecutionScope, ExecutionState, Field, HttpProtocol, IpFamily, ReasonCode, TransferDirection,
    UrlScheme,
};
use crate::method::ids;
use crate::quality::{
    ComparisonSpec, IncomparabilityReason, MeasurementIdentity, PopComparisonPolicy, VaryAxis,
};

/// Root structure of `fixtures/01-target-catalog.research.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResearchCatalog {
    pub format: String,
    pub as_of: String,
    pub purpose: String,
    pub live_execution: bool,
    pub review_policy: ReviewPolicy,
    pub subjects: Vec<ResearchSubject>,
    #[serde(default)]
    pub geography_candidates_not_matched_experiments: Vec<GeographyCandidate>,
    pub qualification_note: Option<String>,
}

impl ResearchCatalog {
    /// Parse and validate a research target catalog JSON document.
    pub fn from_json_str(json: &str) -> Result<Self, serde_json::Error> {
        serde_json::from_str(json)
    }

    /// Find a research subject by canonical ID (e.g. `"ovhcloud.proof"`).
    #[must_use]
    pub fn subject(&self, id: &str) -> Option<&ResearchSubject> {
        self.subjects.iter().find(|s| s.id == id)
    }

    /// Look up directory-only byte evidence for a named static object on a subject.
    ///
    /// Directory listings never establish verified integrity bytes: OVH Proof exposes
    /// `published_bytes` (`10Mb.dat` = `10,485,760` B) with
    /// `verified_bytes = InsufficientEvidence(DirectoryOnly)`, whereas Leaseweb labels
    /// (`10mb.bin` = `"10 MB"`) leave both published exact bytes and verified bytes unestablished.
    #[must_use]
    pub fn lookup_directory_object_proof(
        &self,
        subject_id: &str,
        object_name: &str,
    ) -> Option<DirectoryObjectProof> {
        let subj = self.subject(subject_id)?;
        let obj = subj
            .directory_objects
            .iter()
            .find(|o| o.name == object_name)?;
        Some(DirectoryObjectProof {
            subject_id: subj.id.clone(),
            object_name: obj.name.clone(),
            published_bytes: obj.published_bytes,
            published_label: obj.label.clone(),
            verified_bytes: match obj.verified_bytes {
                Some(v) => Field::observed(v),
                None => Field::insufficient_evidence(ReasonCode::DirectoryOnly),
            },
        })
    }
}

/// Fail-closed review policy governing target qualification and dispatch admission.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReviewPolicy {
    pub unspecified_is_unknown: bool,
    pub published_does_not_mean_qualified: bool,
    pub unknown_permission_means_do_not_dispatch: bool,
    pub new_sites_require_new_review: bool,
    pub never_infer_capabilities_by_hostname_pattern: bool,
    #[serde(default)]
    pub separate_checks_before_use: Vec<String>,
}

/// Layer-1 published operator or reference-implementation subject entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResearchSubject {
    pub id: String,
    pub role: String,
    pub placement: String,
    pub live_execution: bool,
    pub rights_for_baric_automation: String,
    #[serde(default)]
    pub sources: Vec<String>,
    #[serde(default)]
    pub published_facilities: Vec<String>,
    #[serde(default)]
    pub not_established: Vec<String>,
    #[serde(default)]
    pub site_labels: Vec<SiteLabel>,
    #[serde(default)]
    pub directory_objects: Vec<DirectoryObject>,
    pub proof_ceiling_from_directory_alone: Option<String>,
    pub published_token_constraints_not_user_budgets: Option<PublishedTokenConstraints>,
    pub reference_implementation: Option<ReferenceImplementation>,
    pub special_caution: Option<String>,
}

/// Published operator site metadata (never an automatic healthy/symmetric endpoint guarantee).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SiteLabel {
    pub id: String,
    pub area: String,
    pub site_link_gbps: Option<u64>,
    #[serde(default)]
    pub directory_labels: Vec<String>,
}

/// Static file entry listed in an operator directory.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirectoryObject {
    pub name: String,
    pub published_bytes: Option<u64>,
    pub label: Option<String>,
    pub verified_bytes: Option<u64>,
}

/// Directory-derived object size proof showing published vs. verified byte distinction.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirectoryObjectProof {
    pub subject_id: String,
    pub object_name: String,
    pub published_bytes: Option<u64>,
    pub published_label: Option<String>,
    pub verified_bytes: Field<u64>,
}

/// Token constraints documented for Cloudflare Network Quality (`private_beta` review snapshot).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublishedTokenConstraints {
    pub access_at_review: String,
    pub lifetime_seconds: u64,
    pub combined_min_bytes: u64,
    pub combined_max_bytes: u64,
    pub reserve_before_request: bool,
    pub download_without_size: String,
    pub upload_without_size: String,
    pub active_transfer_grace_seconds: u64,
    pub max_source_entries: u64,
    pub optional_source_restrictions: bool,
}

/// External open-source reference implementation audited in the research report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReferenceImplementation {
    pub name: String,
    pub version: Option<String>,
    pub revision: String,
    pub license: String,
    pub official_fastly_product: Option<bool>,
    #[serde(default)]
    pub review_before_reuse: Vec<String>,
}

/// Geographic metro/regional candidate requiring full qualification before pairing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GeographyCandidate {
    pub area: String,
    pub ovhcloud: String,
    pub leaseweb: String,
    #[serde(rename = "match")]
    pub match_granularity: String,
}

/// Explicit commercial/automation rights state required by Layer-3 execution policy.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AutomationRights {
    /// Owned infrastructure or explicit written/contractual operator permission verified.
    Verified,
    /// Rights have not been verified (`"unknown"` / `"unverified"` -> fail closed).
    Unknown,
    /// Operator terms prohibit automated or commercial benchmarking.
    Prohibited,
}

impl AutomationRights {
    /// Parse a catalog or policy string token, failing closed to [`AutomationRights::Unknown`].
    #[must_use]
    pub fn from_policy_token(token: &str) -> Self {
        match token.trim().to_ascii_lowercase().as_str() {
            "verified" | "approved" | "owned" => Self::Verified,
            "prohibited" | "denied" | "forbidden" => Self::Prohibited,
            _ => Self::Unknown,
        }
    }
}

/// Layer-2 technical qualification record for a specific target object/endpoint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TargetQualification {
    pub scheme: UrlScheme,
    pub family: IpFamily,
    pub verified_exact_bytes: Option<u64>,
    pub expected_sha256_hex: Option<String>,
    pub supports_inclusive_range: bool,
    pub review_expired: bool,
}

/// Layer-3 local execution policy governing whether live network traffic may be dispatched.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TargetExecutionPolicy {
    pub published: bool,
    pub live_execution_enabled: bool,
    pub user_opt_in: bool,
    pub commercial_automation_rights: AutomationRights,
    pub retired: bool,
}

impl Default for TargetExecutionPolicy {
    fn default() -> Self {
        Self {
            published: false,
            live_execution_enabled: false,
            user_opt_in: false,
            commercial_automation_rights: AutomationRights::Unknown,
            retired: false,
        }
    }
}

/// Result of evaluating Layer-2 + Layer-3 target dispatch eligibility prior to network I/O.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TargetDispatchGate {
    pub allow_dispatch: bool,
    pub execution: ExecutionState,
    pub permitted_requests: u64,
}

/// Evaluate fail-closed target execution policy (`unknown_permission_means_do_not_dispatch = true`).
#[must_use]
pub fn evaluate_target_dispatch_policy(
    policy: &TargetExecutionPolicy,
    qualification: Option<&TargetQualification>,
    planned_requests: u64,
) -> TargetDispatchGate {
    if policy.retired {
        return TargetDispatchGate {
            allow_dispatch: false,
            execution: ExecutionState::not_run(ReasonCode::TargetRetired),
            permitted_requests: 0,
        };
    }
    if !policy.user_opt_in {
        return TargetDispatchGate {
            allow_dispatch: false,
            execution: ExecutionState::not_run(ReasonCode::UserOptInMissing),
            permitted_requests: 0,
        };
    }
    match policy.commercial_automation_rights {
        AutomationRights::Verified => {}
        AutomationRights::Unknown => {
            return TargetDispatchGate {
                allow_dispatch: false,
                execution: ExecutionState::not_run(ReasonCode::PermissionUnverified),
                permitted_requests: 0,
            };
        }
        AutomationRights::Prohibited => {
            return TargetDispatchGate {
                allow_dispatch: false,
                execution: ExecutionState::not_run(ReasonCode::PermissionProhibited),
                permitted_requests: 0,
            };
        }
    }
    if !policy.live_execution_enabled {
        return TargetDispatchGate {
            allow_dispatch: false,
            execution: ExecutionState::not_run(ReasonCode::LiveExecutionDisabled),
            permitted_requests: 0,
        };
    }
    let Some(qual) = qualification else {
        return TargetDispatchGate {
            allow_dispatch: false,
            execution: ExecutionState::not_run(ReasonCode::QualificationMissing),
            permitted_requests: 0,
        };
    };
    if qual.review_expired {
        return TargetDispatchGate {
            allow_dispatch: false,
            execution: ExecutionState::not_run(ReasonCode::QualificationExpired),
            permitted_requests: 0,
        };
    }

    TargetDispatchGate {
        allow_dispatch: true,
        execution: ExecutionState::Attempted,
        permitted_requests: planned_requests,
    }
}

/// Decision for an HTTP `Range` request after inspecting status and `Content-Range` bounds.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RangeHandlingDecision {
    pub continue_bulk_read: bool,
    pub credit_bytes: u64,
    pub reason: Option<String>,
}

/// Validate an HTTP response to an inclusive byte-range request (`Range: bytes=start-end`).
#[must_use]
pub fn evaluate_range_response(
    requested_inclusive: (u64, u64),
    http_status: u16,
    received_inclusive: Option<(u64, u64)>,
    read_bytes: u64,
) -> RangeHandlingDecision {
    if http_status == 200 {
        return RangeHandlingDecision {
            continue_bulk_read: false,
            credit_bytes: 0,
            reason: Some("range_ignored".to_owned()),
        };
    }
    if http_status != 206 {
        return RangeHandlingDecision {
            continue_bulk_read: false,
            credit_bytes: 0,
            reason: Some("unexpected_range_status".to_owned()),
        };
    }
    if received_inclusive != Some(requested_inclusive) {
        return RangeHandlingDecision {
            continue_bulk_read: false,
            credit_bytes: 0,
            reason: Some("range_mismatch".to_owned()),
        };
    }
    let Some(span) = requested_inclusive
        .1
        .checked_sub(requested_inclusive.0)
        .and_then(|d| d.checked_add(1))
    else {
        return RangeHandlingDecision {
            continue_bulk_read: false,
            credit_bytes: 0,
            reason: Some("invalid_requested_range".to_owned()),
        };
    };
    if read_bytes != span {
        return RangeHandlingDecision {
            continue_bulk_read: false,
            credit_bytes: 0,
            reason: Some("short_range_body".to_owned()),
        };
    }
    RangeHandlingDecision {
        continue_bulk_read: true,
        credit_bytes: read_bytes,
        reason: None,
    }
}

/// API lifecycle stage for token-gated edge quality services (e.g. Cloudflare Network Quality).
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QualityApiStage {
    Issuance,
    Measurement,
}

/// Classification of non-2xx responses from a token-gated edge quality endpoint.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QualityApiFailureOutcome {
    pub measurement_attempted: bool,
    pub credit_bytes: u64,
    pub verified_mbps: Field<()>,
    pub anonymous_fallback_permitted: bool,
    pub reason: ReasonCode,
}

/// Classify issuance/quota/grace failures on token-gated quality endpoints without falling back
/// to unapproved anonymous consumer endpoints.
#[must_use]
pub fn evaluate_network_quality_api_failure(
    stage: QualityApiStage,
    direction: Option<TransferDirection>,
    http_status: u16,
) -> QualityApiFailureOutcome {
    match (stage, direction, http_status) {
        (QualityApiStage::Issuance, _, 429) => QualityApiFailureOutcome {
            measurement_attempted: false,
            credit_bytes: 0,
            verified_mbps: Field::not_run(ReasonCode::IssuanceRateLimited),
            anonymous_fallback_permitted: false,
            reason: ReasonCode::IssuanceRateLimited,
        },
        (QualityApiStage::Issuance, _, 401 | 403) => QualityApiFailureOutcome {
            measurement_attempted: false,
            credit_bytes: 0,
            verified_mbps: Field::not_run(ReasonCode::IssuanceUnauthorized),
            anonymous_fallback_permitted: false,
            reason: ReasonCode::IssuanceUnauthorized,
        },
        (QualityApiStage::Measurement, Some(TransferDirection::Up), 408) => {
            QualityApiFailureOutcome {
                measurement_attempted: true,
                credit_bytes: 0,
                verified_mbps: Field::insufficient_evidence(ReasonCode::UploadExpiryGraceExceeded),
                anonymous_fallback_permitted: false,
                reason: ReasonCode::UploadExpiryGraceExceeded,
            }
        }
        (QualityApiStage::Measurement, _, 429) => QualityApiFailureOutcome {
            measurement_attempted: true,
            credit_bytes: 0,
            verified_mbps: Field::insufficient_evidence(ReasonCode::MeasurementQuota),
            anonymous_fallback_permitted: false,
            reason: ReasonCode::MeasurementQuota,
        },
        (QualityApiStage::Measurement, _, _) => QualityApiFailureOutcome {
            measurement_attempted: true,
            credit_bytes: 0,
            verified_mbps: Field::insufficient_evidence(ReasonCode::MeasurementHttpError),
            anonymous_fallback_permitted: false,
            reason: ReasonCode::MeasurementHttpError,
        },
        (QualityApiStage::Issuance, _, _) => QualityApiFailureOutcome {
            measurement_attempted: false,
            credit_bytes: 0,
            verified_mbps: Field::not_run(ReasonCode::IssuanceHttpError),
            anonymous_fallback_permitted: false,
            reason: ReasonCode::IssuanceHttpError,
        },
    }
}

/// Candidate cell attributes used to decide whether two target observations are pairable.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TargetCellDescriptor {
    pub area: String,
    pub scheme: UrlScheme,
    pub family: IpFamily,
    pub expected_bytes: Option<u64>,
    pub serving_pop: Option<String>,
}

impl TargetCellDescriptor {
    /// Convert this target cell descriptor into a [`MeasurementIdentity`] for [`ComparisonSpec`].
    #[must_use]
    pub fn to_measurement_identity(
        &self,
        method_id: &str,
        scope: ExecutionScope,
        target_id: &str,
    ) -> MeasurementIdentity {
        let non_empty_area = (!self.area.trim().is_empty()).then(|| self.area.clone());
        let non_empty_pop = self
            .serving_pop
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned);
        MeasurementIdentity::new(method_id, scope, self.scheme, self.family, target_id)
            .with_target_area(non_empty_area)
            .with_expected_bytes(self.expected_bytes)
            .with_serving_pop(non_empty_pop)
    }
}

/// Pairing verdict checking whether two target cells can be compared directly while keeping
/// individual rows intact when incompatible.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PairCompatibility {
    pub paired: bool,
    pub keep_individual_rows: bool,
    pub reasons: Vec<IncomparabilityReason>,
}

/// Verify whether two target cells share compatible area, scheme (no HTTP vs HTTPS mixing),
/// IP family, verified payload size, and (when required) serving edge PoP via [`ComparisonSpec`].
#[must_use]
pub fn evaluate_cell_pair_compatibility(
    left: &TargetCellDescriptor,
    right: &TargetCellDescriptor,
    require_same_pop: bool,
) -> PairCompatibility {
    let left_id = left.to_measurement_identity(
        ids::HTTP_DOWNLOAD_GOODPUT_V1,
        ExecutionScope::HostDirect,
        "cell-left",
    );
    let right_id = right.to_measurement_identity(
        ids::HTTP_DOWNLOAD_GOODPUT_V1,
        ExecutionScope::HostDirect,
        "cell-right",
    );
    let pop_policy = if require_same_pop {
        PopComparisonPolicy::RequireObservedIdentical
    } else {
        PopComparisonPolicy::RecordShiftAllowed
    };
    let spec = ComparisonSpec::vary(VaryAxis::TargetInSameArea)
        .with_verified_size_required(true)
        .with_observed_family_required(false)
        .with_observed_http_required(false)
        .with_matched_workload_required(false)
        .with_pop_policy(pop_policy);
    let (reasons, _) = spec.check_compatibility(&left_id, &right_id);

    PairCompatibility {
        paired: reasons.is_empty(),
        keep_individual_rows: true,
        reasons,
    }
}

/// Verify that an observed transport peer family matches the requested IP family without
/// silent Happy Eyeballs fallback (`ipv6-request-fell-back`).
#[must_use]
pub fn verify_observed_family(
    requested: IpFamily,
    observed: Option<IpFamily>,
    transport_succeeded: bool,
) -> Field<bool> {
    match observed {
        Some(actual) if actual == requested => Field::observed(transport_succeeded),
        Some(_) => Field::insufficient_evidence(ReasonCode::FamilyMismatch),
        None => Field::insufficient_evidence(ReasonCode::ObservedFamilyMissing),
    }
}

/// Outcome of HTTP version negotiation ensuring H3->H2 fallback is never credited as H3 delivery.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct NegotiatedHttpFact {
    pub observed_http: HttpProtocol,
    pub credit_h3: bool,
}

/// Record actual negotiated HTTP protocol (`h3-probe-is-not-h3-delivery`).
#[must_use]
pub const fn evaluate_http_protocol_delivery(negotiated: HttpProtocol) -> NegotiatedHttpFact {
    NegotiatedHttpFact {
        observed_http: negotiated,
        credit_h3: matches!(negotiated, HttpProtocol::H3),
    }
}
