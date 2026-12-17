//! Deterministic, Sans-I/O network quality and service capability measurement core.
//!
//! `baric-net-measure` provides a small, misuse-resistant evidence and calculation core for
//! Rust services, diagnostics tools, and benchmark runners:
//!
//! - **Zero ambient I/O or clocks**: Pure functions accept zero-copy borrowed observations
//!   ([`HttpObservationRef`], [`quic::QuicUdpObservationRef`]) or owned replayable records
//!   ([`HttpObservation`], [`quic::QuicUdpObservation`]) plus caller-supplied monotonic timestamps.
//! - **Orthogonal facts & machine-readable absence states**: [`Field<T>`] separates positive
//!   evidence (`Observed(false)` is proof of absence) from `NotRun`, `Unsupported`,
//!   `InsufficientEvidence`, `ConflictingEvidence`, and `Unknown` backed by [`ReasonCode`].
//! - **Compile-time proof & budget invariants**: Linear [`budget::BudgetReservation`] tokens
//!   prevent double-settlement, and [`quality::VerifiedTransfer`] prevents directional window
//!   aggregation from bypassing single-transfer byte/receipt verification.
//! - **Intra-window stability vs. cross-window comparability**: [`quality::MeasurementIdentity`]
//!   separates single-window path invariance from controlled A/B experiments
//!   ([`quality::ComparisonSpec`], [`quality::VaryAxis`]).
//! - **Zero async runtime in defaults**: Default dependencies are strictly `serde` + `serde_json`.
//! - **Explicit non-goal**: IP quality, IP reputation, fraud scoring, and third-party blocklist
//!   lookups are strictly excluded from this crate.

#![cfg_attr(test, allow(clippy::unwrap_used))]

pub mod budget;
pub mod evidence;
pub mod method;
pub mod quality;
pub mod quic;
pub mod route;
pub mod service;
pub mod target;

pub use evidence::{
    AbsenceKind, AsHttpObservation, BodyCoverage, EVIDENCE_SCHEMA_V1, EvaluationProvenance,
    ExecutionScope, ExecutionState, FailureLayer, Field, HttpHeadersRef, HttpObservation,
    HttpObservationRef, HttpProtocol, IpFamily, PersistedEvaluation, ReasonCode, ReplayOutcome,
    TransferDirection, TransportOutcome, UrlScheme,
};
pub use method::{MethodId, MethodMaturity, MethodSpec, RequiredProofFloor, TargetClass};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn field_epistemic_states_and_reason_codes_round_trip_cleanly() {
        let observed_false = Field::observed(false);
        let not_run: Field<bool> = Field::not_run(ReasonCode::Disabled);
        let unsupported: Field<bool> = Field::unsupported(ReasonCode::Masked);
        let insufficient: Field<bool> = Field::insufficient_evidence(ReasonCode::IncompleteInput);
        let conflicting: Field<bool> =
            Field::conflicting_evidence(ReasonCode::ConflictingProtocolSignals);
        let unknown: Field<bool> = Field::unknown(ReasonCode::NotABrowserObservation);

        assert_eq!(observed_false.as_observed(), Some(&false));
        assert!(observed_false.is_observed());
        assert!(!observed_false.is_unobserved());

        assert!(not_run.is_not_run());
        assert_eq!(not_run.absence_kind(), Some(AbsenceKind::NotRun));
        assert_eq!(not_run.reason(), Some("disabled"));

        assert!(unsupported.is_unsupported());
        assert_eq!(unsupported.reason_code(), Some(&ReasonCode::Masked));

        assert!(insufficient.is_insufficient_evidence());
        assert!(conflicting.is_conflicting_evidence());
        assert!(unknown.is_unknown());

        let json = serde_json::to_value(&insufficient).unwrap();
        assert_eq!(
            json,
            serde_json::json!({
                "state": "insufficient_evidence",
                "reason": "incomplete_input"
            })
        );
        let round_trip: Field<bool> = serde_json::from_value(json).unwrap();
        assert_eq!(round_trip, insufficient);
    }

    #[test]
    fn foundational_enums_and_method_id_round_trip_json() {
        let coverage = BodyCoverage::PrefixOnly;
        let family = IpFamily::Ipv6;
        let scope = ExecutionScope::HostDirect;
        let exec = ExecutionState::not_run(ReasonCode::PermissionUnverified);
        let method = MethodId::new(method::ids::YOUTUBE_PLAYER_V1);

        assert_eq!(serde_json::to_string(&coverage).unwrap(), "\"prefix_only\"");
        assert_eq!(serde_json::to_string(&family).unwrap(), "\"ipv6\"");
        assert_eq!(serde_json::to_string(&scope).unwrap(), "\"host_direct\"");
        assert_eq!(
            serde_json::to_string(&method).unwrap(),
            "\"youtube.player.v1\""
        );
        assert_eq!(method.as_str(), "youtube.player.v1");
        assert!(!exec.is_completed());
        assert_eq!(exec.reason_code(), Some(&ReasonCode::PermissionUnverified));
        assert!(method::lookup_method_spec(method.as_str()).is_some());
    }
}
