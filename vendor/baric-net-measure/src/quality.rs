//! Byte-proof transfer verification, monotonic window goodput, measurement identity,
//! cross-window experimental comparison, and loaded latency rules.
//!
//! ## Architectural Boundary
//! - **Owns**:
//!   - Five-tier byte proof classification and nonce-bound upload receipt verification
//!     ([`TransferNonce`], [`UploadReceipt`], [`VerifiedTransfer`]), ensuring directional
//!     window aggregation ([`evaluate_directional_window`]) cannot bypass single-transfer
//!     verification, double-count replayed upload receipts, depend on input record order,
//!     or mix directions/methods.
//!   - End-to-end proof-chain binding from [`VerifiedTransfer`] through sealed
//!     [`WindowGoodputReport`] into [`evaluate_paired_throughput`], separating intra-window
//!     [`MeasurementIdentity`] invariance ([`verify_window_identity_stability`]) from
//!     cross-window experimental comparability ([`ComparisonSpec`], [`VaryAxis`],
//!     [`IncomparabilityReason`]).
//!   - Common monotonic window goodput (`8 * sum(verified_payload_bytes) / (1_000_000 * window_seconds)`),
//!     parent-lifetime-bounded duplex overlap, scheduled probe slot identity/uniqueness/order
//!     and containment inside evidenced bulk payload progress, linear-interpolated quantiles
//!     (`r = (n - 1) * p`), and time-ordered adjacent valid latency variation.
//! - **Does not own**: Issuing HTTP/TCP/QUIC traffic, disk I/O, or collapsing orthogonal
//!   observations into a single blended "Internet speed score".

use std::collections::BTreeMap;
use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use crate::evidence::{
    ExecutionScope, Field, HttpProtocol, IpFamily, ReasonCode, TransferDirection, UrlScheme,
};
use crate::method::{MethodId, ids};

/// Minimum clean, full-schedule sample count required before publishing a `p95` tail claim.
pub const MIN_SAMPLES_FOR_P95_CLAIM: usize = 20;

/// Minimum clean, full-schedule adjacent pair count required before publishing a formal
/// latency-variation comparison claim (corresponding to a full `>= 20`-slot clean schedule).
pub const MIN_ADJACENT_PAIRS_FOR_VARIATION_CLAIM: usize = MIN_SAMPLES_FOR_P95_CLAIM - 1;

/// Minimum clean, full-schedule sample count required before publishing a `p99` tail claim.
pub const MIN_SAMPLES_FOR_P99_CLAIM: usize = 100;

/// Verification result comparing observed payload digest against an independently known digest.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DigestVerdict {
    /// Observed payload digest matched the independently expected fixture digest.
    Match,
    /// Observed payload digest differed from the independently expected fixture digest.
    Mismatch,
    /// No independent expected digest was available for this transfer/target.
    Unavailable,
}

impl DigestVerdict {
    /// Parse `"match"`, `"mismatch"`, or `"unavailable"` tokens from fixtures.
    #[must_use]
    pub fn from_token(token: &str) -> Self {
        match token.trim().to_ascii_lowercase().as_str() {
            "match" => Self::Match,
            "mismatch" => Self::Mismatch,
            _ => Self::Unavailable,
        }
    }
}

/// Five-tier byte-proof hierarchy distinguishing planned, estimated, client-side, length-only,
/// and integrity-verified payload bytes across download and upload directions.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ByteProofGrade {
    /// Pre-dispatch budget reservation before network settlement.
    PlannedReserved,
    /// Wire counter or heuristic estimate (e.g. browser `transferSize / 1.005`), never verified payload.
    WireOrEstimated,
    /// Client read bytes on download without satisfying full length + digest verification.
    ClientObserved,
    /// Client wrote bytes to socket on upload without a bound receiver receipt.
    ClientSent,
    /// Download completed with exact expected byte length, without independent digest proof.
    LengthMatched,
    /// Bound upload receipt confirmed exact received byte count, without receiver digest proof.
    ReceiverLengthMatched,
    /// Download completed with exact expected byte length AND matched independent digest.
    IntegrityVerified,
    /// Bound upload receipt confirmed exact received byte count AND matched digest.
    ReceiverIntegrityVerified,
}

impl ByteProofGrade {
    /// Canonical snake_case label matching offline conformance fixtures.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PlannedReserved => "planned_reserved",
            Self::WireOrEstimated => "wire_or_estimated",
            Self::ClientObserved => "client_observed",
            Self::ClientSent => "client_sent",
            Self::LengthMatched => "length_matched",
            Self::ReceiverLengthMatched => "receiver_length_matched",
            Self::IntegrityVerified => "integrity_verified",
            Self::ReceiverIntegrityVerified => "receiver_integrity_verified",
        }
    }
}

/// Unique per-transfer correlation nonce/object token binding an outbound upload to its
/// receiver acknowledgment receipt.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct TransferNonce(String);

impl TransferNonce {
    #[must_use]
    pub fn new(nonce: impl Into<String>) -> Self {
        Self(nonce.into())
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Receiver-side acknowledgment receipt for an upload transfer.
///
/// Constructed via [`UploadReceipt::bound`] (echoing the exact [`TransferNonce`] of the upload)
/// or [`UploadReceipt::unattributed`] (when the target failed to echo a per-transfer binding token).
/// Optional attempt bindings ([`UploadReceipt::with_scope`], [`UploadReceipt::with_target_id`],
/// [`UploadReceipt::with_window_id`]) pin a receipt to its specific execution lane, target, and
/// directional window attempt, and [`WindowGoodputReport`] also retains every referenced nonce to
/// reject cross-window receipt replay inside [`evaluate_paired_throughput`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UploadReceipt {
    echoed_nonce: Option<TransferNonce>,
    received_bytes: u64,
    digest: DigestVerdict,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    bound_scope: Option<ExecutionScope>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    bound_target_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    bound_window_id: Option<String>,
}

impl UploadReceipt {
    /// Construct a receiver receipt carrying the echoed [`TransferNonce`] for correlation checks.
    #[must_use]
    pub const fn bound(
        echoed_nonce: TransferNonce,
        received_bytes: u64,
        digest: DigestVerdict,
    ) -> Self {
        Self {
            echoed_nonce: Some(echoed_nonce),
            received_bytes,
            digest,
            bound_scope: None,
            bound_target_id: None,
            bound_window_id: None,
        }
    }

    /// Construct a receiver receipt lacking a transfer-specific correlation nonce (will fail
    /// binding verification with [`ReasonCode::ReceiptBindingMismatch`]).
    #[must_use]
    pub const fn unattributed(received_bytes: u64, digest: DigestVerdict) -> Self {
        Self {
            echoed_nonce: None,
            received_bytes,
            digest,
            bound_scope: None,
            bound_target_id: None,
            bound_window_id: None,
        }
    }

    /// Pin this upload receipt to a specific [`ExecutionScope`] so replaying it on another lane fails.
    #[must_use]
    pub fn with_scope(mut self, scope: ExecutionScope) -> Self {
        self.bound_scope = Some(scope);
        self
    }

    /// Pin this upload receipt to a specific target identifier.
    #[must_use]
    pub fn with_target_id(mut self, target_id: impl Into<String>) -> Self {
        let tid = target_id.into();
        if !tid.trim().is_empty() {
            self.bound_target_id = Some(tid);
        }
        self
    }

    /// Pin this upload receipt to a specific window/attempt identifier.
    #[must_use]
    pub fn with_window_id(mut self, window_id: impl Into<String>) -> Self {
        let wid = window_id.into();
        if !wid.trim().is_empty() {
            self.bound_window_id = Some(wid);
        }
        self
    }

    #[must_use]
    pub const fn echoed_nonce(&self) -> Option<&TransferNonce> {
        self.echoed_nonce.as_ref()
    }

    #[must_use]
    pub const fn received_bytes(&self) -> u64 {
        self.received_bytes
    }

    #[must_use]
    pub const fn digest(&self) -> DigestVerdict {
        self.digest
    }

    #[must_use]
    pub const fn bound_scope(&self) -> Option<&ExecutionScope> {
        self.bound_scope.as_ref()
    }

    #[must_use]
    pub fn bound_target_id(&self) -> Option<&str> {
        self.bound_target_id.as_deref()
    }

    #[must_use]
    pub fn bound_window_id(&self) -> Option<&str> {
        self.bound_window_id.as_deref()
    }
}

/// Single-transfer byte-proof and rate evaluation.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TransferEvaluation {
    pub direction: TransferDirection,
    pub proof: ByteProofGrade,
    pub observed_bytes: u64,
    pub credit_bytes: u64,
    /// Diagnostic single-call rate (`http.length_checked_call.v1`) when exact length matched.
    pub length_checked_call_mbps: Field<f64>,
    /// Strict integrity-verified payload goodput in decimal Mbps (`1e6` bits/s).
    pub verified_mbps: Field<f64>,
}

/// Convert `verified_payload_bytes` over `duration_ms` into decimal Mbps
/// (`8 * bytes / (1_000_000 * seconds)` = `bytes * 8 / (duration_ms * 1_000)`).
#[must_use]
pub fn compute_decimal_mbps(payload_bytes: u64, duration_ms: Option<u64>) -> Field<f64> {
    let Some(ms) = duration_ms else {
        return Field::insufficient_evidence(ReasonCode::DurationMissing);
    };
    if ms == 0 {
        return Field::insufficient_evidence(ReasonCode::InvalidWindow);
    }
    let mbps = (payload_bytes as f64 * 8.0) / (ms as f64 * 1_000.0);
    if mbps.is_finite() {
        Field::observed(mbps)
    } else {
        Field::insufficient_evidence(ReasonCode::NonFiniteRate)
    }
}

fn evaluate_download_core(
    http_status: u16,
    complete: bool,
    expected_bytes: u64,
    read_bytes: u64,
    digest: DigestVerdict,
    whole_call_ms: Option<u64>,
) -> (TransferEvaluation, Option<ReasonCode>) {
    // Full-object downloads strictly require HTTP 200 OK; an unrequested HTTP 206 Partial Content
    // (or 204/202) must NEVER earn full-object length or integrity credit.
    if http_status == 206 {
        return (
            TransferEvaluation {
                direction: TransferDirection::Down,
                proof: ByteProofGrade::ClientObserved,
                observed_bytes: read_bytes,
                credit_bytes: 0,
                length_checked_call_mbps: Field::insufficient_evidence(
                    ReasonCode::UnexpectedPartialContent,
                ),
                verified_mbps: Field::insufficient_evidence(ReasonCode::UnexpectedPartialContent),
            },
            Some(ReasonCode::UnexpectedPartialContent),
        );
    }
    if http_status != 200 {
        return (
            TransferEvaluation {
                direction: TransferDirection::Down,
                proof: ByteProofGrade::ClientObserved,
                observed_bytes: read_bytes,
                credit_bytes: 0,
                length_checked_call_mbps: Field::insufficient_evidence(
                    ReasonCode::HttpStatusNotSuccess,
                ),
                verified_mbps: Field::insufficient_evidence(ReasonCode::HttpStatusNotSuccess),
            },
            Some(ReasonCode::HttpStatusNotSuccess),
        );
    }

    if !complete || read_bytes < expected_bytes {
        return (
            TransferEvaluation {
                direction: TransferDirection::Down,
                proof: ByteProofGrade::ClientObserved,
                observed_bytes: read_bytes,
                credit_bytes: 0,
                length_checked_call_mbps: Field::insufficient_evidence(ReasonCode::ShortBody),
                verified_mbps: Field::insufficient_evidence(ReasonCode::ShortBody),
            },
            Some(ReasonCode::ShortBody),
        );
    }

    if read_bytes > expected_bytes {
        return (
            TransferEvaluation {
                direction: TransferDirection::Down,
                proof: ByteProofGrade::ClientObserved,
                observed_bytes: read_bytes,
                credit_bytes: 0,
                length_checked_call_mbps: Field::insufficient_evidence(ReasonCode::OversizedBody),
                verified_mbps: Field::insufficient_evidence(ReasonCode::OversizedBody),
            },
            Some(ReasonCode::OversizedBody),
        );
    }

    match digest {
        DigestVerdict::Mismatch => (
            TransferEvaluation {
                direction: TransferDirection::Down,
                proof: ByteProofGrade::ClientObserved,
                observed_bytes: read_bytes,
                credit_bytes: 0,
                length_checked_call_mbps: Field::insufficient_evidence(ReasonCode::IntegrityFailed),
                verified_mbps: Field::insufficient_evidence(ReasonCode::IntegrityFailed),
            },
            Some(ReasonCode::IntegrityFailed),
        ),
        DigestVerdict::Unavailable => (
            TransferEvaluation {
                direction: TransferDirection::Down,
                proof: ByteProofGrade::LengthMatched,
                observed_bytes: read_bytes,
                credit_bytes: 0,
                length_checked_call_mbps: compute_decimal_mbps(read_bytes, whole_call_ms),
                verified_mbps: Field::insufficient_evidence(ReasonCode::NoIndependentDigest),
            },
            Some(ReasonCode::NoIndependentDigest),
        ),
        DigestVerdict::Match => {
            let rate = compute_decimal_mbps(read_bytes, whole_call_ms);
            (
                TransferEvaluation {
                    direction: TransferDirection::Down,
                    proof: ByteProofGrade::IntegrityVerified,
                    observed_bytes: read_bytes,
                    credit_bytes: read_bytes,
                    length_checked_call_mbps: rate.clone(),
                    verified_mbps: rate,
                },
                None,
            )
        }
    }
}

fn evaluate_upload_core(
    expected_nonce: &TransferNonce,
    http_status: u16,
    sent_bytes: u64,
    receipt: Option<&UploadReceipt>,
    window_ms: Option<u64>,
) -> (TransferEvaluation, Option<ReasonCode>) {
    if !(200..300).contains(&http_status) {
        return (
            TransferEvaluation {
                direction: TransferDirection::Up,
                proof: ByteProofGrade::ClientSent,
                observed_bytes: sent_bytes,
                credit_bytes: 0,
                length_checked_call_mbps: Field::insufficient_evidence(
                    ReasonCode::HttpStatusNotSuccess,
                ),
                verified_mbps: Field::insufficient_evidence(ReasonCode::HttpStatusNotSuccess),
            },
            Some(ReasonCode::HttpStatusNotSuccess),
        );
    }

    let Some(rcpt) = receipt else {
        return (
            TransferEvaluation {
                direction: TransferDirection::Up,
                proof: ByteProofGrade::ClientSent,
                observed_bytes: sent_bytes,
                credit_bytes: 0,
                length_checked_call_mbps: Field::insufficient_evidence(
                    ReasonCode::MissingReceiverEvidence,
                ),
                verified_mbps: Field::insufficient_evidence(ReasonCode::MissingReceiverEvidence),
            },
            Some(ReasonCode::MissingReceiverEvidence),
        );
    };

    if expected_nonce.as_str().trim().is_empty()
        || rcpt.echoed_nonce.as_ref() != Some(expected_nonce)
    {
        return (
            TransferEvaluation {
                direction: TransferDirection::Up,
                proof: ByteProofGrade::ClientSent,
                observed_bytes: sent_bytes,
                credit_bytes: 0,
                length_checked_call_mbps: Field::insufficient_evidence(
                    ReasonCode::ReceiptBindingMismatch,
                ),
                verified_mbps: Field::insufficient_evidence(ReasonCode::ReceiptBindingMismatch),
            },
            Some(ReasonCode::ReceiptBindingMismatch),
        );
    }

    if rcpt.received_bytes != sent_bytes {
        return (
            TransferEvaluation {
                direction: TransferDirection::Up,
                proof: ByteProofGrade::ClientSent,
                observed_bytes: sent_bytes,
                credit_bytes: 0,
                length_checked_call_mbps: Field::insufficient_evidence(
                    ReasonCode::ReceiverLengthMismatch,
                ),
                verified_mbps: Field::insufficient_evidence(ReasonCode::ReceiverLengthMismatch),
            },
            Some(ReasonCode::ReceiverLengthMismatch),
        );
    }

    match rcpt.digest {
        DigestVerdict::Mismatch => (
            TransferEvaluation {
                direction: TransferDirection::Up,
                proof: ByteProofGrade::ClientSent,
                observed_bytes: sent_bytes,
                credit_bytes: 0,
                length_checked_call_mbps: Field::insufficient_evidence(ReasonCode::IntegrityFailed),
                verified_mbps: Field::insufficient_evidence(ReasonCode::IntegrityFailed),
            },
            Some(ReasonCode::IntegrityFailed),
        ),
        DigestVerdict::Unavailable => (
            TransferEvaluation {
                direction: TransferDirection::Up,
                proof: ByteProofGrade::ReceiverLengthMatched,
                observed_bytes: sent_bytes,
                credit_bytes: 0,
                length_checked_call_mbps: compute_decimal_mbps(rcpt.received_bytes, window_ms),
                verified_mbps: Field::insufficient_evidence(ReasonCode::MissingReceiverDigest),
            },
            Some(ReasonCode::MissingReceiverDigest),
        ),
        DigestVerdict::Match => {
            let rate = compute_decimal_mbps(rcpt.received_bytes, window_ms);
            (
                TransferEvaluation {
                    direction: TransferDirection::Up,
                    proof: ByteProofGrade::ReceiverIntegrityVerified,
                    observed_bytes: sent_bytes,
                    credit_bytes: rcpt.received_bytes,
                    length_checked_call_mbps: rate.clone(),
                    verified_mbps: rate,
                },
                None,
            )
        }
    }
}

/// Parsed RFC 9110 `Content-Range: bytes <start>-<end>/<complete_length|*>` byte-range response header.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContentRangeResp {
    pub start: u64,
    pub end: u64,
    pub complete_length: Option<u64>,
}

impl ContentRangeResp {
    /// Construct a parsed byte-range response observation.
    #[must_use]
    pub const fn new(start: u64, end: u64, complete_length: Option<u64>) -> Self {
        Self {
            start,
            end,
            complete_length,
        }
    }

    /// Parse a raw `Content-Range` HTTP response header (`bytes <start>-<end>/<total|*>`).
    ///
    /// Preserves contradictory `complete_length <= end` values (such as `bytes 0-1023/512`) so
    /// range verification rejects them explicitly with [`ReasonCode::ContentRangeTotalLengthInvalid`].
    #[must_use]
    pub fn parse_bytes_header(raw: &str) -> Option<Self> {
        let trimmed = raw.trim();
        let (unit, rest) = trimmed.split_once(|c: char| c.is_ascii_whitespace())?;
        if !unit.eq_ignore_ascii_case("bytes") {
            return None;
        }
        let rest = rest.trim();
        let (span_part, total_part) = rest.split_once('/')?;
        let (start_s, end_s) = span_part.trim().split_once('-')?;
        let start = start_s.trim().parse::<u64>().ok()?;
        let end = end_s.trim().parse::<u64>().ok()?;
        if end < start {
            return None;
        }
        let total_trimmed = total_part.trim();
        let complete_length = if total_trimmed == "*" {
            None
        } else {
            Some(total_trimmed.parse::<u64>().ok()?)
        };
        Some(Self {
            start,
            end,
            complete_length,
        })
    }

    /// Check RFC 9110 total-length invariants (`complete_length > end`) and optional known total
    /// object size equality (`expected_total == complete_length` and `expected_total > end`).
    #[must_use]
    pub const fn has_valid_total_length(&self, expected_total_bytes: Option<u64>) -> bool {
        if self.end < self.start {
            return false;
        }
        if let Some(tot) = self.complete_length
            && tot <= self.end
        {
            return false;
        }
        if let Some(exp_tot) = expected_total_bytes {
            if exp_tot <= self.end {
                return false;
            }
            if let Some(tot) = self.complete_length
                && tot != exp_tot
            {
                return false;
            }
        }
        true
    }
}

#[allow(clippy::too_many_arguments)]
fn evaluate_range_download_core(
    requested_inclusive: (u64, u64),
    expected_total_bytes: Option<u64>,
    http_status: u16,
    received_range: Option<ContentRangeResp>,
    complete: bool,
    read_bytes: u64,
    slice_digest: DigestVerdict,
    whole_call_ms: Option<u64>,
) -> (TransferEvaluation, Option<ReasonCode>, u64) {
    let expected_span = requested_inclusive
        .1
        .checked_sub(requested_inclusive.0)
        .and_then(|d| d.checked_add(1))
        .unwrap_or(0);

    let fail = |code: ReasonCode| -> (TransferEvaluation, Option<ReasonCode>, u64) {
        (
            TransferEvaluation {
                direction: TransferDirection::Down,
                proof: ByteProofGrade::ClientObserved,
                observed_bytes: read_bytes,
                credit_bytes: 0,
                length_checked_call_mbps: Field::insufficient_evidence(code.clone()),
                verified_mbps: Field::insufficient_evidence(code.clone()),
            },
            Some(code),
            expected_span,
        )
    };

    if !(200..300).contains(&http_status) {
        return fail(ReasonCode::HttpStatusNotSuccess);
    }
    if http_status == 200 || expected_span == 0 {
        return fail(ReasonCode::RangeVerificationFailed);
    }
    if http_status != 206 {
        return fail(ReasonCode::HttpStatusNotSuccess);
    }
    let Some(cr) = received_range else {
        return fail(ReasonCode::RangeVerificationFailed);
    };
    if (cr.start, cr.end) != requested_inclusive {
        return fail(ReasonCode::RangeVerificationFailed);
    }
    if !cr.has_valid_total_length(expected_total_bytes) {
        return fail(ReasonCode::ContentRangeTotalLengthInvalid);
    }

    let (eval, reason) = evaluate_download_core(
        200,
        complete,
        expected_span,
        read_bytes,
        slice_digest,
        whole_call_ms,
    );
    (eval, reason, expected_span)
}

/// Evaluate a standalone full-object inbound HTTP download transfer (`HTTP 200` required;
/// unrequested `HTTP 206` responses fail closed with [`ReasonCode::UnexpectedPartialContent`]).
#[must_use]
pub fn evaluate_download_transfer(
    http_status: u16,
    complete: bool,
    expected_bytes: u64,
    read_bytes: u64,
    digest: DigestVerdict,
    whole_call_ms: Option<u64>,
) -> TransferEvaluation {
    evaluate_download_core(
        http_status,
        complete,
        expected_bytes,
        read_bytes,
        digest,
        whole_call_ms,
    )
    .0
}

/// Evaluate a standalone explicitly requested inclusive `Range` download (`HTTP 206` + exact
/// `Content-Range` match + exact slice length + independent slice [`DigestVerdict`]).
#[must_use]
pub fn evaluate_range_download_transfer(
    requested_inclusive: (u64, u64),
    http_status: u16,
    received_inclusive: Option<(u64, u64)>,
    complete: bool,
    read_bytes: u64,
    slice_digest: DigestVerdict,
    whole_call_ms: Option<u64>,
) -> TransferEvaluation {
    evaluate_range_download_core(
        requested_inclusive,
        None,
        http_status,
        received_inclusive.map(|(s, e)| ContentRangeResp::new(s, e, None)),
        complete,
        read_bytes,
        slice_digest,
        whole_call_ms,
    )
    .0
}

/// Evaluate a standalone explicitly requested inclusive `Range` download with full RFC 9110
/// `Content-Range` total-length validation (`complete_length > end`, e.g. rejecting
/// `bytes 0-1023/512` even when slice digest matches) and optional known total object size.
#[allow(clippy::too_many_arguments)]
#[must_use]
pub fn evaluate_range_download_transfer_with_total(
    requested_inclusive: (u64, u64),
    expected_total_bytes: Option<u64>,
    http_status: u16,
    received_range: Option<ContentRangeResp>,
    complete: bool,
    read_bytes: u64,
    slice_digest: DigestVerdict,
    whole_call_ms: Option<u64>,
) -> TransferEvaluation {
    evaluate_range_download_core(
        requested_inclusive,
        expected_total_bytes,
        http_status,
        received_range,
        complete,
        read_bytes,
        slice_digest,
        whole_call_ms,
    )
    .0
}

/// Evaluate a standalone outbound HTTP upload transfer requiring a nonce-bound [`UploadReceipt`].
#[must_use]
pub fn evaluate_upload_transfer(
    expected_nonce: &TransferNonce,
    http_status: u16,
    sent_bytes: u64,
    receipt: Option<&UploadReceipt>,
    window_ms: Option<u64>,
) -> TransferEvaluation {
    evaluate_upload_core(expected_nonce, http_status, sent_bytes, receipt, window_ms).0
}

/// Phase membership of a transfer inside or adjacent to a timed measurement block.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TransferPhase {
    /// Unscored warm-up transfer: consumes budget/observed bytes, earns zero speed credit.
    Warmup,
    /// Required measured transfer within the shared monotonic window.
    Measured,
}

/// Monotonic `[start_ms, end_ms]` timestamps of a transfer relative to the measurement epoch.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransferTiming {
    pub start_ms: i64,
    pub end_ms: i64,
}

impl TransferTiming {
    #[must_use]
    pub const fn new(start_ms: i64, end_ms: i64) -> Self {
        Self { start_ms, end_ms }
    }

    #[must_use]
    pub fn duration_ms(self) -> Option<u64> {
        if self.end_ms < self.start_ms {
            None
        } else {
            u64::try_from(self.end_ms.saturating_sub(self.start_ms)).ok()
        }
    }
}

/// Validated single-transfer record whose byte-proof tier, direction, expected size, and upload
/// receipt nonce binding have already been checked.
///
/// Fields are private and `Deserialize` is omitted so [`evaluate_directional_window`] can never
/// be fed raw unverified byte counters, cross-direction records, or replayed upload receipts.
/// Payload representation verified by a single transfer (`FullObject` vs. explicit inclusive `ByteRange`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum PayloadRepresentation {
    FullObject {
        total_bytes: u64,
    },
    ByteRange {
        start: u64,
        end_inclusive: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        total_object_bytes: Option<u64>,
    },
}

impl PayloadRepresentation {
    /// Expected payload byte count for this representation (`None` on inverted range or u64 overflow).
    #[must_use]
    pub const fn expected_slice_bytes(self) -> Option<u64> {
        match self {
            Self::FullObject { total_bytes } => Some(total_bytes),
            Self::ByteRange {
                start,
                end_inclusive,
                ..
            } => {
                if end_inclusive < start {
                    None
                } else {
                    (end_inclusive - start).checked_add(1)
                }
            }
        }
    }

    /// Check whether two representations refer to the exact same object bytes (`FullObject` and
    /// `ByteRange` are never implicitly equivalent).
    #[must_use]
    pub const fn matches_comparably(self, other: Self) -> bool {
        match (self, other) {
            (Self::FullObject { total_bytes: a }, Self::FullObject { total_bytes: b }) => a == b,
            (
                Self::ByteRange {
                    start: s1,
                    end_inclusive: e1,
                    total_object_bytes: t1,
                },
                Self::ByteRange {
                    start: s2,
                    end_inclusive: e2,
                    total_object_bytes: t2,
                },
            ) => {
                let totals_ok = match (t1, t2) {
                    (Some(a), Some(b)) => a == b,
                    _ => true,
                };
                s1 == s2 && e1 == e2 && totals_ok
            }
            _ => false,
        }
    }
}

fn sanitize_stable_object_id(raw: &str) -> String {
    let trimmed = raw.trim();
    let without_frag = trimmed.split('#').next().unwrap_or(trimmed);
    let without_query = without_frag.split('?').next().unwrap_or(without_frag);
    let cleaned = without_query.trim();
    if let Some((scheme, rest)) = cleaned.split_once("://") {
        let (authority, path_suffix) = match rest.find('/') {
            Some(idx) => (&rest[..idx], &rest[idx..]),
            None => (rest, ""),
        };
        if let Some((_, host_port)) = authority.rsplit_once('@') {
            return format!("{scheme}://{host_port}{path_suffix}");
        }
    }
    cleaned.to_owned()
}

#[derive(Deserialize)]
struct PayloadSliceIdentityWire {
    stable_object_id: String,
    #[serde(default)]
    immutable_version: Option<String>,
    representation: PayloadRepresentation,
    #[serde(default)]
    expected_sha256_hex: Option<String>,
}

/// Strongly-typed object, version, representation, and digest binding for cross-window comparability (`F12`).
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(from = "PayloadSliceIdentityWire")]
pub struct PayloadSliceIdentity {
    stable_object_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    immutable_version: Option<String>,
    representation: PayloadRepresentation,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    expected_sha256_hex: Option<String>,
}

impl From<PayloadSliceIdentityWire> for PayloadSliceIdentity {
    fn from(wire: PayloadSliceIdentityWire) -> Self {
        Self::new(wire.stable_object_id, wire.representation)
            .with_immutable_version(wire.immutable_version)
            .with_expected_sha256_hex(wire.expected_sha256_hex)
    }
}

impl PayloadSliceIdentity {
    /// Construct a [`PayloadSliceIdentity`], automatically stripping URL userinfo/query/signature/fragment
    /// components from `object_id_or_url` so presigned tokens never leak or skew target bindings.
    #[must_use]
    pub fn new(object_id_or_url: impl Into<String>, representation: PayloadRepresentation) -> Self {
        let raw = object_id_or_url.into();
        Self {
            stable_object_id: sanitize_stable_object_id(&raw),
            immutable_version: None,
            representation,
            expected_sha256_hex: None,
        }
    }

    #[must_use]
    pub fn stable_object_id(&self) -> &str {
        &self.stable_object_id
    }

    #[must_use]
    pub fn immutable_version(&self) -> Option<&str> {
        self.immutable_version.as_deref()
    }

    #[must_use]
    pub const fn representation(&self) -> PayloadRepresentation {
        self.representation
    }

    #[must_use]
    pub fn expected_sha256_hex(&self) -> Option<&str> {
        self.expected_sha256_hex.as_deref()
    }

    #[must_use]
    pub fn with_immutable_version(mut self, version: Option<impl Into<String>>) -> Self {
        self.immutable_version = version
            .map(Into::into)
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty());
        self
    }

    #[must_use]
    pub fn with_expected_sha256_hex(mut self, sha256_hex: Option<impl Into<String>>) -> Self {
        self.expected_sha256_hex = sha256_hex
            .map(Into::into)
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty());
        self
    }

    /// Deterministic canonical comparison key free of userinfo/query/presigned/fragment tokens.
    #[must_use]
    pub fn canonical_target_key(&self) -> String {
        let clean_id = sanitize_stable_object_id(&self.stable_object_id);
        let ver = self
            .immutable_version
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("unversioned");
        let rep = match self.representation {
            PayloadRepresentation::FullObject { total_bytes } => format!("full:{total_bytes}"),
            PayloadRepresentation::ByteRange {
                start,
                end_inclusive,
                total_object_bytes: Some(tot),
            } => format!("range:{start}-{end_inclusive}/{tot}"),
            PayloadRepresentation::ByteRange {
                start,
                end_inclusive,
                total_object_bytes: None,
            } => format!("range:{start}-{end_inclusive}/*"),
        };
        let dig = self
            .expected_sha256_hex
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_ascii_lowercase);
        let dig_str = dig.as_deref().unwrap_or("no_independent_sha256");
        format!("{clean_id}|v={ver}|{rep}|sha256={dig_str}")
    }

    #[must_use]
    pub fn matches_comparably(&self, other: &Self, allow_target_vary: bool) -> bool {
        if !allow_target_vary
            && sanitize_stable_object_id(&self.stable_object_id)
                != sanitize_stable_object_id(&other.stable_object_id)
        {
            return false;
        }
        if self.immutable_version != other.immutable_version {
            return false;
        }
        if !self.representation.matches_comparably(other.representation) {
            return false;
        }
        match (&self.expected_sha256_hex, &other.expected_sha256_hex) {
            (Some(a), Some(b)) => a.eq_ignore_ascii_case(b),
            (None, None) => true,
            _ => false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct VerifiedTransfer {
    id: String,
    phase: TransferPhase,
    timing: TransferTiming,
    expected_payload_bytes: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    payload_representation: Option<PayloadRepresentation>,
    upload_expected_nonce: Option<TransferNonce>,
    upload_receipt_nonce: Option<TransferNonce>,
    #[serde(skip_serializing_if = "Option::is_none")]
    upload_bound_scope: Option<ExecutionScope>,
    #[serde(skip_serializing_if = "Option::is_none")]
    upload_bound_target_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    upload_bound_window_id: Option<String>,
    evaluation: TransferEvaluation,
    proof_failure_reason: Option<ReasonCode>,
}

impl VerifiedTransfer {
    /// Verify a full-object download transfer (`HTTP 200` required) and seal it for directional
    /// window aggregation.
    #[allow(clippy::too_many_arguments)]
    #[must_use]
    pub fn verify_download(
        id: impl Into<String>,
        phase: TransferPhase,
        timing: TransferTiming,
        http_status: u16,
        complete: bool,
        expected_bytes: u64,
        read_bytes: u64,
        digest: DigestVerdict,
    ) -> Self {
        let (evaluation, proof_failure_reason) = evaluate_download_core(
            http_status,
            complete,
            expected_bytes,
            read_bytes,
            digest,
            timing.duration_ms(),
        );
        Self {
            id: id.into(),
            phase,
            timing,
            expected_payload_bytes: expected_bytes,
            payload_representation: Some(PayloadRepresentation::FullObject {
                total_bytes: expected_bytes,
            }),
            upload_expected_nonce: None,
            upload_receipt_nonce: None,
            upload_bound_scope: None,
            upload_bound_target_id: None,
            upload_bound_window_id: None,
            evaluation,
            proof_failure_reason,
        }
    }

    /// Verify an explicitly requested inclusive `Range` download (`HTTP 206` + matching
    /// `Content-Range` + independent slice digest) and seal it for directional window aggregation.
    #[allow(clippy::too_many_arguments)]
    #[must_use]
    pub fn verify_range_download(
        id: impl Into<String>,
        phase: TransferPhase,
        timing: TransferTiming,
        requested_inclusive: (u64, u64),
        http_status: u16,
        received_inclusive: Option<(u64, u64)>,
        complete: bool,
        read_bytes: u64,
        slice_digest: DigestVerdict,
    ) -> Self {
        Self::verify_range_download_with_total(
            id,
            phase,
            timing,
            requested_inclusive,
            None,
            http_status,
            received_inclusive.map(|(s, e)| ContentRangeResp::new(s, e, None)),
            complete,
            read_bytes,
            slice_digest,
        )
    }

    /// Verify an explicitly requested inclusive `Range` download with RFC 9110 `Content-Range`
    /// total-length validation (`complete_length > end`, rejecting contradictory headers such as
    /// `bytes 0-1023/512` even if `slice_digest` matches) and optional known total object bytes.
    #[allow(clippy::too_many_arguments)]
    #[must_use]
    pub fn verify_range_download_with_total(
        id: impl Into<String>,
        phase: TransferPhase,
        timing: TransferTiming,
        requested_inclusive: (u64, u64),
        expected_total_bytes: Option<u64>,
        http_status: u16,
        received_range: Option<ContentRangeResp>,
        complete: bool,
        read_bytes: u64,
        slice_digest: DigestVerdict,
    ) -> Self {
        let (evaluation, proof_failure_reason, expected_span) = evaluate_range_download_core(
            requested_inclusive,
            expected_total_bytes,
            http_status,
            received_range,
            complete,
            read_bytes,
            slice_digest,
            timing.duration_ms(),
        );
        Self {
            id: id.into(),
            phase,
            timing,
            expected_payload_bytes: expected_span,
            payload_representation: Some(PayloadRepresentation::ByteRange {
                start: requested_inclusive.0,
                end_inclusive: requested_inclusive.1,
                total_object_bytes: expected_total_bytes
                    .or_else(|| received_range.and_then(|r| r.complete_length)),
            }),
            upload_expected_nonce: None,
            upload_receipt_nonce: None,
            upload_bound_scope: None,
            upload_bound_target_id: None,
            upload_bound_window_id: None,
            evaluation,
            proof_failure_reason,
        }
    }

    /// Verify an upload transfer against its expected [`TransferNonce`] and [`UploadReceipt`],
    /// sealing its receipt identity and attempt bindings for uniqueness enforcement across
    /// intra-window and cross-window aggregation.
    #[must_use]
    pub fn verify_upload(
        id: impl Into<String>,
        phase: TransferPhase,
        timing: TransferTiming,
        expected_nonce: &TransferNonce,
        http_status: u16,
        sent_bytes: u64,
        receipt: Option<&UploadReceipt>,
    ) -> Self {
        let (evaluation, proof_failure_reason) = evaluate_upload_core(
            expected_nonce,
            http_status,
            sent_bytes,
            receipt,
            timing.duration_ms(),
        );
        let echoed = receipt.and_then(|r| r.echoed_nonce().cloned());
        let bound_scope = receipt.and_then(|r| r.bound_scope().cloned());
        let bound_target_id = receipt
            .and_then(UploadReceipt::bound_target_id)
            .map(ToOwned::to_owned);
        let bound_window_id = receipt
            .and_then(UploadReceipt::bound_window_id)
            .map(ToOwned::to_owned);
        Self {
            id: id.into(),
            phase,
            timing,
            expected_payload_bytes: sent_bytes,
            payload_representation: Some(PayloadRepresentation::FullObject {
                total_bytes: sent_bytes,
            }),
            upload_expected_nonce: Some(expected_nonce.clone()),
            upload_receipt_nonce: echoed,
            upload_bound_scope: bound_scope,
            upload_bound_target_id: bound_target_id,
            upload_bound_window_id: bound_window_id,
            evaluation,
            proof_failure_reason,
        }
    }

    #[must_use]
    pub fn id(&self) -> &str {
        &self.id
    }

    #[must_use]
    pub const fn direction(&self) -> TransferDirection {
        self.evaluation.direction
    }

    #[must_use]
    pub const fn phase(&self) -> TransferPhase {
        self.phase
    }

    #[must_use]
    pub const fn timing(&self) -> TransferTiming {
        self.timing
    }

    #[must_use]
    pub const fn expected_payload_bytes(&self) -> u64 {
        self.expected_payload_bytes
    }

    /// Expected per-transfer correlation nonce for upload transfers (`None` for downloads).
    #[must_use]
    pub const fn upload_nonce(&self) -> Option<&TransferNonce> {
        self.upload_expected_nonce.as_ref()
    }

    #[must_use]
    pub const fn evaluation(&self) -> &TransferEvaluation {
        &self.evaluation
    }

    #[must_use]
    pub const fn proof(&self) -> ByteProofGrade {
        self.evaluation.proof
    }

    #[must_use]
    pub const fn observed_bytes(&self) -> u64 {
        self.evaluation.observed_bytes
    }

    #[must_use]
    pub const fn credit_bytes(&self) -> u64 {
        self.evaluation.credit_bytes
    }

    fn referenced_nonce_tokens(&self) -> BTreeSet<&str> {
        let mut out = BTreeSet::new();
        if let Some(exp) = &self.upload_expected_nonce {
            let s = exp.as_str().trim();
            if !s.is_empty() {
                out.insert(s);
            }
        }
        if let Some(rcpt) = &self.upload_receipt_nonce {
            let s = rcpt.as_str().trim();
            if !s.is_empty() {
                out.insert(s);
            }
        }
        out
    }
}

/// Socket / connection reuse discipline applied across transfers inside a measurement window.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConnectionReusePolicy {
    /// Each transfer establishes a fresh TCP/TLS/QUIC connection (setup-inclusive or isolated sockets).
    FreshPerTransfer,
    /// Sequential transfers reuse a warm keep-alive connection after connection establishment.
    ReusedKeepAlive,
    /// Concurrent streams multiplex over a shared HTTP/2 or HTTP/3 connection.
    MultiplexedSharedConnection,
}

/// Structured identity of a single measurement window, separating path/protocol/target/workload axes
/// so intra-window stability and cross-window experimental comparability never rely on an
/// opaque concatenated binding string.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MeasurementIdentity {
    pub method_id: MethodId,
    pub scope: ExecutionScope,
    pub scheme: UrlScheme,
    pub requested_family: IpFamily,
    pub observed_family: Option<IpFamily>,
    pub observed_http: Option<HttpProtocol>,
    pub target_id: String,
    pub target_area: Option<String>,
    pub expected_bytes: Option<u64>,
    pub serving_pop: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub connection_reuse: Option<ConnectionReusePolicy>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub planned_concurrency: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub payload_identity: Option<PayloadSliceIdentity>,
}

impl MeasurementIdentity {
    /// Construct a [`MeasurementIdentity`] with required core axes.
    #[must_use]
    pub fn new(
        method_id: impl Into<MethodId>,
        scope: ExecutionScope,
        scheme: UrlScheme,
        requested_family: IpFamily,
        target_id: impl Into<String>,
    ) -> Self {
        Self {
            method_id: method_id.into(),
            scope,
            scheme,
            requested_family,
            observed_family: None,
            observed_http: None,
            target_id: target_id.into(),
            target_area: None,
            expected_bytes: None,
            serving_pop: None,
            connection_reuse: None,
            planned_concurrency: None,
            payload_identity: None,
        }
    }

    #[must_use]
    pub const fn with_observed_family(mut self, observed_family: Option<IpFamily>) -> Self {
        self.observed_family = observed_family;
        self
    }

    #[must_use]
    pub const fn with_observed_http(mut self, observed_http: Option<HttpProtocol>) -> Self {
        self.observed_http = observed_http;
        self
    }

    #[must_use]
    pub fn with_target_area(mut self, target_area: Option<impl Into<String>>) -> Self {
        self.target_area = target_area.map(Into::into).filter(|s| !s.trim().is_empty());
        self
    }

    #[must_use]
    pub const fn with_expected_bytes(mut self, expected_bytes: Option<u64>) -> Self {
        self.expected_bytes = expected_bytes;
        self
    }

    #[must_use]
    pub fn with_serving_pop(mut self, serving_pop: Option<impl Into<String>>) -> Self {
        self.serving_pop = serving_pop.map(Into::into).filter(|s| !s.trim().is_empty());
        self
    }

    #[must_use]
    pub const fn with_connection_reuse(
        mut self,
        connection_reuse: Option<ConnectionReusePolicy>,
    ) -> Self {
        self.connection_reuse = connection_reuse;
        self
    }

    #[must_use]
    pub const fn with_planned_concurrency(mut self, planned_concurrency: Option<u32>) -> Self {
        self.planned_concurrency = planned_concurrency;
        self
    }

    #[must_use]
    pub fn with_payload_identity(mut self, payload_identity: Option<PayloadSliceIdentity>) -> Self {
        self.payload_identity = payload_identity;
        self
    }

    fn normalized_area(&self) -> Option<&str> {
        self.target_area
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
    }

    fn normalized_pop(&self) -> Option<&str> {
        self.serving_pop
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
    }
}

/// Returns `true` when `method_id` is the canonical directional goodput method for `direction`
/// (`http.download_goodput.v1` <-> `Down`, `http.upload_goodput.v1` <-> `Up`).
#[must_use]
pub fn method_matches_window_direction(method_id: &MethodId, direction: TransferDirection) -> bool {
    match direction {
        TransferDirection::Down => method_id.as_str() == ids::HTTP_DOWNLOAD_GOODPUT_V1,
        TransferDirection::Up => method_id.as_str() == ids::HTTP_UPLOAD_GOODPUT_V1,
    }
}

/// Structured reason explaining why a single measurement window lost identity invariance or
/// violated method-to-direction binding.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WindowInstabilityReason {
    MethodChanged,
    MethodDirectionMismatch,
    ScopeChanged,
    SchemeChanged,
    RequestedFamilyChanged,
    ObservedFamilyChanged,
    ObservedFamilyFellBack,
    HttpProtocolChanged,
    TargetChanged,
    TargetAreaChanged,
    ExpectedSizeChanged,
    ServingPopChanged,
    ConnectionPolicyChanged,
    ConcurrencyPlanChanged,
}

/// Check that a measurement window maintained invariant identity from `start` to `end`.
#[must_use]
pub fn verify_window_identity_stability(
    start: &MeasurementIdentity,
    end: &MeasurementIdentity,
) -> Vec<WindowInstabilityReason> {
    let mut out = Vec::new();
    if start.method_id != end.method_id {
        out.push(WindowInstabilityReason::MethodChanged);
    }
    if start.scope != end.scope {
        out.push(WindowInstabilityReason::ScopeChanged);
    }
    if start.scheme != end.scheme {
        out.push(WindowInstabilityReason::SchemeChanged);
    }
    if start.requested_family != end.requested_family {
        out.push(WindowInstabilityReason::RequestedFamilyChanged);
    }
    if start
        .observed_family
        .is_some_and(|obs| obs != start.requested_family)
        || end
            .observed_family
            .is_some_and(|obs| obs != end.requested_family)
    {
        out.push(WindowInstabilityReason::ObservedFamilyFellBack);
    }
    if start.observed_family != end.observed_family {
        out.push(WindowInstabilityReason::ObservedFamilyChanged);
    }
    if start.observed_http != end.observed_http {
        out.push(WindowInstabilityReason::HttpProtocolChanged);
    }
    if start.target_id != end.target_id {
        out.push(WindowInstabilityReason::TargetChanged);
    }
    if start.normalized_area() != end.normalized_area() {
        out.push(WindowInstabilityReason::TargetAreaChanged);
    }
    if start.expected_bytes != end.expected_bytes {
        out.push(WindowInstabilityReason::ExpectedSizeChanged);
    }
    if start.normalized_pop() != end.normalized_pop() {
        out.push(WindowInstabilityReason::ServingPopChanged);
    }
    if start.connection_reuse != end.connection_reuse {
        out.push(WindowInstabilityReason::ConnectionPolicyChanged);
    }
    if start.planned_concurrency != end.planned_concurrency {
        out.push(WindowInstabilityReason::ConcurrencyPlanChanged);
    }
    if start.payload_identity != end.payload_identity {
        out.push(WindowInstabilityReason::TargetChanged);
    }
    out
}

fn compute_peak_measured_concurrency(intervals: &[(i64, i64)]) -> usize {
    if intervals.is_empty() {
        return 0;
    }
    let mut events: Vec<(i64, i32)> = Vec::with_capacity(intervals.len() * 2);
    let mut has_point_interval = false;
    for &(s, e) in intervals {
        if e > s {
            events.push((s, 1));
            events.push((e, -1));
        } else if e == s {
            has_point_interval = true;
        }
    }
    // At equal boundary timestamps, process `-1` (completion) before `+1` (next start) so
    // back-to-back sequential calls `[0, 500]` and `[500, 1000]` report peak concurrency `1`.
    events.sort_by_key(|&(t, delta)| (t, delta));
    let mut active = 0_i32;
    let mut peak = i32::from(has_point_interval);
    for (_, delta) in events {
        active += delta;
        if active > peak {
            peak = active;
        }
    }
    usize::try_from(peak.max(0)).unwrap_or(0)
}

/// Sealed, proof-carrying aggregated result for a directional measurement window
/// (`http.download_goodput.v1` or `http.upload_goodput.v1`).
///
/// Only constructible via [`evaluate_directional_window`] (from verified [`VerifiedTransfer`]
/// inputs) or [`WindowGoodputReport::failed_attempt`] (which never emits `Field::Observed`),
/// preventing [`evaluate_paired_throughput`] callers from detaching [`MeasurementIdentity`],
/// [`TransferDirection`], or [`ByteProofGrade`] from the measured throughput value.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct WindowGoodputReport {
    direction: TransferDirection,
    window_ms: (i64, i64),
    identity: Option<MeasurementIdentity>,
    proof_grade: Option<ByteProofGrade>,
    measured_transfer_count: usize,
    observed_peak_concurrency: usize,
    all_observed_bytes: u64,
    credit_bytes: u64,
    elapsed_ms: Option<u64>,
    verified_mbps: Field<f64>,
    window_instability: Vec<WindowInstabilityReason>,
    excluded_transfers: BTreeMap<String, ReasonCode>,
    #[serde(skip_serializing_if = "BTreeSet::is_empty")]
    used_upload_nonces: BTreeSet<TransferNonce>,
    #[serde(skip_serializing_if = "Option::is_none")]
    bound_window_id: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    observed_representations: Vec<PayloadRepresentation>,
    preserve_receipt: bool,
}

impl WindowGoodputReport {
    /// Record an unsuccessful/aborted directional window attempt for a predeclared
    /// [`MeasurementIdentity`] (`verified_mbps` is guaranteed to be [`Field::InsufficientEvidence`],
    /// preserving failed-member diagnostics during [`evaluate_paired_throughput`]).
    #[must_use]
    pub fn failed_attempt(
        direction: TransferDirection,
        window_ms: (i64, i64),
        identity: MeasurementIdentity,
        reason: impl Into<ReasonCode>,
    ) -> Self {
        let elapsed_ms = (window_ms.1 > window_ms.0)
            .then(|| u64::try_from(window_ms.1.saturating_sub(window_ms.0)).ok())
            .flatten();
        let mut window_instability = Vec::new();
        let (stored_identity, failure_code) =
            if method_matches_window_direction(&identity.method_id, direction) {
                (Some(identity), reason.into())
            } else {
                window_instability.push(WindowInstabilityReason::MethodDirectionMismatch);
                (None, ReasonCode::MethodDirectionMismatch)
            };
        Self {
            direction,
            window_ms,
            identity: stored_identity,
            proof_grade: None,
            measured_transfer_count: 0,
            observed_peak_concurrency: 0,
            all_observed_bytes: 0,
            credit_bytes: 0,
            elapsed_ms,
            verified_mbps: Field::insufficient_evidence(failure_code),
            window_instability,
            excluded_transfers: BTreeMap::new(),
            used_upload_nonces: BTreeSet::new(),
            bound_window_id: None,
            observed_representations: Vec::new(),
            preserve_receipt: true,
        }
    }

    #[must_use]
    pub const fn direction(&self) -> TransferDirection {
        self.direction
    }

    #[must_use]
    pub const fn window_ms(&self) -> (i64, i64) {
        self.window_ms
    }

    /// Validated window [`MeasurementIdentity`], or `None` if intra-window drift or
    /// method-direction mismatch invalidated the window's identity.
    #[must_use]
    pub const fn identity(&self) -> Option<&MeasurementIdentity> {
        self.identity.as_ref()
    }

    /// Verified payload [`ByteProofGrade`] achieved by the window (`Some` iff `verified_mbps` is `Observed`).
    #[must_use]
    pub const fn proof_grade(&self) -> Option<ByteProofGrade> {
        self.proof_grade
    }

    #[must_use]
    pub const fn all_observed_bytes(&self) -> u64 {
        self.all_observed_bytes
    }

    #[must_use]
    pub const fn credit_bytes(&self) -> u64 {
        self.credit_bytes
    }

    #[must_use]
    pub const fn elapsed_ms(&self) -> Option<u64> {
        self.elapsed_ms
    }

    #[must_use]
    pub const fn verified_mbps(&self) -> &Field<f64> {
        &self.verified_mbps
    }

    #[must_use]
    pub fn window_instability(&self) -> &[WindowInstabilityReason] {
        &self.window_instability
    }

    #[must_use]
    pub const fn excluded_transfers(&self) -> &BTreeMap<String, ReasonCode> {
        &self.excluded_transfers
    }

    #[must_use]
    pub const fn measured_transfer_count(&self) -> usize {
        self.measured_transfer_count
    }

    #[must_use]
    pub const fn observed_peak_concurrency(&self) -> usize {
        self.observed_peak_concurrency
    }

    #[must_use]
    pub const fn used_upload_nonces(&self) -> &BTreeSet<TransferNonce> {
        &self.used_upload_nonces
    }

    #[must_use]
    pub const fn preserve_receipt(&self) -> bool {
        self.preserve_receipt
    }
}

/// Evaluate directional goodput across one shared monotonic interval `[window_start_ms, window_end_ms]`
/// using pre-verified [`VerifiedTransfer`] records and structured [`MeasurementIdentity`] bounds.
///
/// - Concurrent transfers are credited against the single shared window duration, never the sum
///   of per-request elapsed times.
/// - Warm-ups contribute to `all_observed_bytes` (budget receipt) without earning `credit_bytes`.
/// - Input order invariance: grouping by transfer ID and upload receipt nonce makes
///   `all_observed_bytes`, `credit_bytes`, and `excluded_transfers` 100% invariant under any
///   permutation of `transfers`—even when duplicate IDs or replayed receipts carry contradictory
///   statuses or byte counts.
/// - Any method-direction mismatch, mid-window identity drift, cross-direction transfer, duplicate
///   transfer ID, replayed upload receipt nonce, declared size mismatch, out-of-window timestamp,
///   or failed length/digest/receipt proof suppresses `verified_mbps` while preserving audit counters.
#[must_use]
pub fn evaluate_directional_window(
    direction: TransferDirection,
    window_start_ms: i64,
    window_end_ms: i64,
    identity_start: &MeasurementIdentity,
    identity_end: &MeasurementIdentity,
    transfers: &[VerifiedTransfer],
) -> WindowGoodputReport {
    let mut by_id: BTreeMap<&str, Vec<&VerifiedTransfer>> = BTreeMap::new();
    let mut nonce_counts: BTreeMap<&str, usize> = BTreeMap::new();
    let mut used_upload_nonces: BTreeSet<TransferNonce> = BTreeSet::new();
    let mut distinct_window_ids: BTreeSet<&str> = BTreeSet::new();

    for t in transfers {
        by_id.entry(t.id()).or_default().push(t);
        for tok in t.referenced_nonce_tokens() {
            let entry = nonce_counts.entry(tok).or_insert(0);
            *entry = entry.saturating_add(1);
            used_upload_nonces.insert(TransferNonce::new(tok));
        }
        if let Some(wid) = t.upload_bound_window_id.as_deref() {
            distinct_window_ids.insert(wid);
        }
    }

    let bound_window_id = (distinct_window_ids.len() == 1)
        .then(|| {
            distinct_window_ids
                .iter()
                .next()
                .copied()
                .map(ToOwned::to_owned)
        })
        .flatten();

    // Commutative per-ID max guarantees permutation-invariant budget accounting even on
    // contradictory duplicate transfer IDs.
    let mut all_observed_bytes = 0_u64;
    for group in by_id.values() {
        let max_obs = group.iter().map(|t| t.observed_bytes()).max().unwrap_or(0);
        all_observed_bytes = all_observed_bytes.saturating_add(max_obs);
    }

    let mut instability = verify_window_identity_stability(identity_start, identity_end);
    if !method_matches_window_direction(&identity_start.method_id, direction)
        || !method_matches_window_direction(&identity_end.method_id, direction)
    {
        instability.push(WindowInstabilityReason::MethodDirectionMismatch);
    }

    if window_end_ms <= window_start_ms {
        return WindowGoodputReport {
            direction,
            window_ms: (window_start_ms, window_end_ms),
            identity: instability.is_empty().then(|| identity_start.clone()),
            proof_grade: None,
            measured_transfer_count: 0,
            observed_peak_concurrency: 0,
            all_observed_bytes,
            credit_bytes: 0,
            elapsed_ms: None,
            verified_mbps: Field::insufficient_evidence(ReasonCode::InvalidWindow),
            window_instability: instability,
            excluded_transfers: BTreeMap::new(),
            used_upload_nonces,
            bound_window_id,
            observed_representations: Vec::new(),
            preserve_receipt: true,
        };
    }

    let Ok(elapsed_ms) = u64::try_from(window_end_ms.saturating_sub(window_start_ms)) else {
        return WindowGoodputReport {
            direction,
            window_ms: (window_start_ms, window_end_ms),
            identity: None,
            proof_grade: None,
            measured_transfer_count: 0,
            observed_peak_concurrency: 0,
            all_observed_bytes,
            credit_bytes: 0,
            elapsed_ms: None,
            verified_mbps: Field::insufficient_evidence(ReasonCode::InvalidWindow),
            window_instability: instability,
            excluded_transfers: BTreeMap::new(),
            used_upload_nonces,
            bound_window_id,
            observed_representations: Vec::new(),
            preserve_receipt: true,
        };
    };

    if !instability.is_empty() {
        let failure_reason = if instability == [WindowInstabilityReason::MethodDirectionMismatch] {
            ReasonCode::MethodDirectionMismatch
        } else {
            ReasonCode::BindingChanged
        };
        return WindowGoodputReport {
            direction,
            window_ms: (window_start_ms, window_end_ms),
            identity: None,
            proof_grade: None,
            measured_transfer_count: 0,
            observed_peak_concurrency: 0,
            all_observed_bytes,
            credit_bytes: 0,
            elapsed_ms: Some(elapsed_ms),
            verified_mbps: Field::insufficient_evidence(failure_reason),
            window_instability: instability,
            excluded_transfers: BTreeMap::new(),
            used_upload_nonces,
            bound_window_id,
            observed_representations: Vec::new(),
            preserve_receipt: true,
        };
    }

    let required_grade = match direction {
        TransferDirection::Down => ByteProofGrade::IntegrityVerified,
        TransferDirection::Up => ByteProofGrade::ReceiverIntegrityVerified,
    };

    let mut credit_bytes = 0_u64;
    let mut measured_count = 0_usize;
    let mut measured_intervals: Vec<(i64, i64)> = Vec::new();
    let mut observed_representations: Vec<PayloadRepresentation> = Vec::new();
    let mut excluded_transfers = BTreeMap::new();

    for (id, group) in by_id {
        if group.len() > 1 {
            if group.iter().any(|t| t.phase() == TransferPhase::Measured) {
                measured_count = measured_count.saturating_add(1);
            }
            let all_identical = group.windows(2).all(|pair| pair[0] == pair[1]);
            let dup_reason = if all_identical {
                ReasonCode::DuplicateTransferId
            } else {
                ReasonCode::ConflictingDuplicateTransferId
            };
            excluded_transfers.insert(id.to_owned(), dup_reason);
            continue;
        }

        let t = group[0];
        if t.direction() != direction {
            if t.phase() == TransferPhase::Measured {
                measured_count = measured_count.saturating_add(1);
            }
            excluded_transfers.insert(id.to_owned(), ReasonCode::DirectionMismatch);
            continue;
        }

        let has_replayed_nonce = t
            .referenced_nonce_tokens()
            .into_iter()
            .any(|tok| nonce_counts.get(tok).copied().unwrap_or(0) > 1);
        if has_replayed_nonce {
            if t.phase() == TransferPhase::Measured {
                measured_count = measured_count.saturating_add(1);
            }
            excluded_transfers.insert(id.to_owned(), ReasonCode::DuplicateUploadReceipt);
            continue;
        }

        let scope_mismatch = t
            .upload_bound_scope
            .as_ref()
            .is_some_and(|s| s != &identity_start.scope);
        let target_mismatch = t
            .upload_bound_target_id
            .as_deref()
            .is_some_and(|tid| tid != identity_start.target_id);
        let window_id_conflict =
            t.upload_bound_window_id.is_some() && distinct_window_ids.len() > 1;
        if scope_mismatch || target_mismatch || window_id_conflict {
            if t.phase() == TransferPhase::Measured {
                measured_count = measured_count.saturating_add(1);
            }
            excluded_transfers.insert(id.to_owned(), ReasonCode::ReceiptBindingMismatch);
            continue;
        }

        if t.phase() == TransferPhase::Warmup {
            continue;
        }
        measured_count = measured_count.saturating_add(1);

        let timing = t.timing();
        if timing.end_ms < timing.start_ms {
            excluded_transfers.insert(id.to_owned(), ReasonCode::InvalidTransferTimestamps);
            continue;
        }
        measured_intervals.push((timing.start_ms, timing.end_ms));

        if timing.start_ms < window_start_ms {
            excluded_transfers.insert(id.to_owned(), ReasonCode::StartedBeforeWindow);
            continue;
        }
        if timing.end_ms > window_end_ms {
            excluded_transfers.insert(id.to_owned(), ReasonCode::FinishedAfterWindow);
            continue;
        }

        if let Some(reason) = &t.proof_failure_reason {
            excluded_transfers.insert(id.to_owned(), reason.clone());
            continue;
        }

        if let Some(declared_bytes) = identity_start.expected_bytes
            && t.expected_payload_bytes() != declared_bytes
        {
            excluded_transfers.insert(id.to_owned(), ReasonCode::ExpectedSizeMismatch);
            continue;
        }

        if let (Some(pid), Some(rep)) = (&identity_start.payload_identity, t.payload_representation)
            && !pid.representation.matches_comparably(rep)
        {
            excluded_transfers.insert(id.to_owned(), ReasonCode::PayloadSliceMismatch);
            continue;
        }

        if let Some(rep) = t.payload_representation {
            observed_representations.push(rep);
        }

        if t.proof() == required_grade {
            credit_bytes = credit_bytes.saturating_add(t.credit_bytes());
        } else {
            excluded_transfers.insert(id.to_owned(), ReasonCode::NoIndependentDigest);
        }
    }

    let observed_peak_concurrency = compute_peak_measured_concurrency(&measured_intervals);
    let concurrency_plan_violated = identity_start
        .planned_concurrency
        .is_some_and(|pc| (pc as usize) != observed_peak_concurrency && measured_count > 0);

    let verified_mbps = if measured_count == 0 {
        Field::insufficient_evidence(ReasonCode::NoMeasuredTransfers)
    } else if !excluded_transfers.is_empty() {
        Field::insufficient_evidence(ReasonCode::IncompleteRequiredSet)
    } else if concurrency_plan_violated {
        Field::insufficient_evidence(ReasonCode::ConcurrencyPlanMismatch)
    } else {
        compute_decimal_mbps(credit_bytes, Some(elapsed_ms))
    };

    let proof_grade = verified_mbps.is_observed().then_some(required_grade);

    WindowGoodputReport {
        direction,
        window_ms: (window_start_ms, window_end_ms),
        identity: Some(identity_start.clone()),
        proof_grade,
        measured_transfer_count: measured_count,
        observed_peak_concurrency,
        all_observed_bytes,
        credit_bytes,
        elapsed_ms: Some(elapsed_ms),
        verified_mbps,
        window_instability: Vec::new(),
        excluded_transfers,
        used_upload_nonces,
        bound_window_id,
        observed_representations,
        preserve_receipt: true,
    }
}

/// Experimental variable axis intentionally allowed to differ across a cross-window comparison.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VaryAxis {
    /// Vary egress path/tunnel (`ExecutionScope`, e.g., WireGuard vs. MASQUE SOCKS5 vs. HostDirect).
    ExecutionScope,
    /// Vary IP address family (`IpFamily`, e.g., IPv4 vs. IPv6 on the same egress & target;
    /// requires both runs to record `observed_family`).
    IpFamily,
    /// Vary negotiated HTTP protocol (`HttpProtocol`, e.g., H2 vs. H3 on the same egress & target;
    /// requires both runs to record `observed_http`).
    HttpProtocol,
    /// Vary target endpoint ID within the same verified geographic area, scheme, family, and size.
    TargetInSameArea,
}

/// Policy governing how serving edge PoP headers are compared across two measurement windows.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PopComparisonPolicy {
    /// Default for regional unicast targets: require equality when PoP headers are observed,
    /// reject asymmetric `(Some, None)` evidence, and allow `(None, None)` when neither endpoint
    /// emits an anycast PoP header.
    MatchWhenObserved,
    /// Strict anycast edge policy: require both runs to observe an identical non-empty PoP.
    RequireObservedIdentical,
    /// Cross-egress experiment policy: permit PoP shifts (recording `(reference_pop, candidate_pop)`).
    RecordShiftAllowed,
}

/// Structured reason explaining why two measurement windows cannot be validly compared.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IncomparabilityReason {
    DirectionMismatch,
    MethodMismatch,
    ScopeMismatch,
    SchemeMismatch,
    AreaMismatch,
    AreaUnknown,
    TargetMismatch,
    FamilyMismatch,
    ObservedFamilyFallback,
    ObservedFamilyUnknown,
    HttpProtocolMismatch,
    HttpProtocolUnknown,
    SizeUnverified,
    SizeMismatch,
    ServingSiteChanged,
    ServingSiteUnknown,
    ReplayedReceiptAcrossWindows,
    WorkloadPlanMismatch,
    ConnectionPolicyMismatch,
    ConnectionPolicyUnknown,
    PayloadSliceMismatch,
    PayloadBindingMissing,
}

impl IncomparabilityReason {
    /// Canonical `snake_case` token matching research conformance fixtures.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::DirectionMismatch => "direction_mismatch",
            Self::MethodMismatch => "method_mismatch",
            Self::ScopeMismatch => "scope_mismatch",
            Self::SchemeMismatch => "scheme_mismatch",
            Self::AreaMismatch => "area_mismatch",
            Self::AreaUnknown => "area_unknown",
            Self::TargetMismatch => "target_mismatch",
            Self::FamilyMismatch => "family_mismatch",
            Self::ObservedFamilyFallback => "observed_family_fallback",
            Self::ObservedFamilyUnknown => "observed_family_unknown",
            Self::HttpProtocolMismatch => "http_protocol_mismatch",
            Self::HttpProtocolUnknown => "http_protocol_unknown",
            Self::SizeUnverified => "size_unverified",
            Self::SizeMismatch => "size_mismatch",
            Self::ServingSiteChanged => "serving_site_changed",
            Self::ServingSiteUnknown => "serving_site_unknown",
            Self::ReplayedReceiptAcrossWindows => "replayed_receipt_across_windows",
            Self::WorkloadPlanMismatch => "workload_plan_mismatch",
            Self::ConnectionPolicyMismatch => "connection_policy_mismatch",
            Self::ConnectionPolicyUnknown => "connection_policy_unknown",
            Self::PayloadSliceMismatch => "payload_slice_mismatch",
            Self::PayloadBindingMissing => "payload_binding_missing",
        }
    }
}

/// Declarative specification of controlled vs. varied axes for cross-window A/B comparisons.
///
/// By default (`same_identity` and `vary`), verified payload size (`expected_bytes: Some(N)`),
/// observed peer IP family (`observed_family: Some(_)`), observed negotiated HTTP version
/// (`observed_http: Some(_)`), and matched window workload (`measured_transfer_count` +
/// `observed_peak_concurrency`) are all required so missing evidence or unmatched stream counts
/// fail closed instead of pairing silently.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ComparisonSpec {
    varied_axes: BTreeSet<VaryAxis>,
    pop_policy: PopComparisonPolicy,
    require_verified_size: bool,
    require_observed_family: bool,
    require_observed_http: bool,
    require_matched_workload: bool,
    require_connection_policy: bool,
    require_payload_binding: bool,
}

impl ComparisonSpec {
    /// Baseline repeat-run comparison requiring all identity axes, observed IP family,
    /// observed HTTP version, matched workload plan, and verified payload size to match.
    #[must_use]
    pub const fn same_identity() -> Self {
        Self {
            varied_axes: BTreeSet::new(),
            pop_policy: PopComparisonPolicy::MatchWhenObserved,
            require_verified_size: true,
            require_observed_family: true,
            require_observed_http: true,
            require_matched_workload: true,
            require_connection_policy: false,
            require_payload_binding: false,
        }
    }

    /// Controlled A/B comparison allowing `axis` to vary while holding all other axes invariant.
    #[must_use]
    pub fn vary(axis: VaryAxis) -> Self {
        let mut s = Self::same_identity();
        s.varied_axes.insert(axis);
        s
    }

    /// Permit an additional experimental variable axis.
    #[must_use]
    pub fn allow_varying(mut self, axis: VaryAxis) -> Self {
        self.varied_axes.insert(axis);
        self
    }

    /// Configure serving-PoP comparison policy.
    #[must_use]
    pub const fn with_pop_policy(mut self, pop_policy: PopComparisonPolicy) -> Self {
        self.pop_policy = pop_policy;
        self
    }

    /// Configure whether both windows must declare an identical `Some(expected_bytes)` payload size
    /// (enabled by default).
    #[must_use]
    pub const fn with_verified_size_required(mut self, required: bool) -> Self {
        self.require_verified_size = required;
        self
    }

    /// Configure whether both windows must record an observed socket peer IP family
    /// (`Some(IpFamily)`, enabled by default for runtime comparisons; disable only for
    /// static pre-dispatch target-cell compatibility checks).
    #[must_use]
    pub const fn with_observed_family_required(mut self, required: bool) -> Self {
        self.require_observed_family = required;
        self
    }

    /// Configure whether both windows must record an observed negotiated HTTP version
    /// (`Some(HttpProtocol)`, enabled by default for runtime comparisons; disable only for
    /// static pre-dispatch target-cell compatibility checks).
    #[must_use]
    pub const fn with_observed_http_required(mut self, required: bool) -> Self {
        self.require_observed_http = required;
        self
    }

    /// Configure whether both windows must execute an identical workload shape
    /// (`measured_transfer_count`, `observed_peak_concurrency`, and `planned_concurrency`;
    /// enabled by default).
    #[must_use]
    pub const fn with_matched_workload_required(mut self, required: bool) -> Self {
        self.require_matched_workload = required;
        self
    }

    /// Configure whether both windows must explicitly declare a [`ConnectionReusePolicy`].
    /// Asymmetric `(Some, None)` or differing `(Some(a), Some(b))` policies are always rejected.
    #[must_use]
    pub const fn with_connection_policy_required(mut self, required: bool) -> Self {
        self.require_connection_policy = required;
        self
    }

    /// Configure whether both windows must carry an explicit [`PayloadSliceIdentity`] binding
    /// (object ID, immutable version, exact full/range representation, and expected digest).
    #[must_use]
    pub const fn with_payload_binding_required(mut self, required: bool) -> Self {
        self.require_payload_binding = required;
        self
    }

    /// Evaluate whether `reference` and `candidate` satisfy this [`ComparisonSpec`], distinguishing
    /// legal experimental variables, required controlled variables, and missing comparison evidence.
    #[must_use]
    pub fn check_compatibility(
        &self,
        reference: &MeasurementIdentity,
        candidate: &MeasurementIdentity,
    ) -> (Vec<IncomparabilityReason>, Option<(String, String)>) {
        let mut reasons = Vec::new();

        if reference.method_id != candidate.method_id {
            reasons.push(IncomparabilityReason::MethodMismatch);
        }
        if !self.varied_axes.contains(&VaryAxis::ExecutionScope)
            && reference.scope != candidate.scope
        {
            reasons.push(IncomparabilityReason::ScopeMismatch);
        }
        if reference.scheme != candidate.scheme {
            reasons.push(IncomparabilityReason::SchemeMismatch);
        }

        match (reference.normalized_area(), candidate.normalized_area()) {
            (Some(a), Some(b)) => {
                if a != b {
                    reasons.push(IncomparabilityReason::AreaMismatch);
                }
            }
            (Some(_), None) | (None, Some(_)) => {
                reasons.push(IncomparabilityReason::AreaUnknown);
            }
            (None, None) => {
                if self.varied_axes.contains(&VaryAxis::TargetInSameArea) {
                    reasons.push(IncomparabilityReason::AreaUnknown);
                }
            }
        }

        if !self.varied_axes.contains(&VaryAxis::TargetInSameArea)
            && reference.target_id != candidate.target_id
        {
            reasons.push(IncomparabilityReason::TargetMismatch);
        }

        if !self.varied_axes.contains(&VaryAxis::IpFamily)
            && reference.requested_family != candidate.requested_family
        {
            reasons.push(IncomparabilityReason::FamilyMismatch);
        }
        if reference
            .observed_family
            .is_some_and(|obs| obs != reference.requested_family)
            || candidate
                .observed_family
                .is_some_and(|obs| obs != candidate.requested_family)
        {
            reasons.push(IncomparabilityReason::ObservedFamilyFallback);
        }
        match (reference.observed_family, candidate.observed_family) {
            (Some(_), Some(_)) => {}
            (Some(_), None) | (None, Some(_)) => {
                reasons.push(IncomparabilityReason::ObservedFamilyUnknown);
            }
            (None, None) => {
                if self.require_observed_family || self.varied_axes.contains(&VaryAxis::IpFamily) {
                    reasons.push(IncomparabilityReason::ObservedFamilyUnknown);
                }
            }
        }

        match (reference.observed_http, candidate.observed_http) {
            (Some(a), Some(b)) => {
                if !self.varied_axes.contains(&VaryAxis::HttpProtocol) && a != b {
                    reasons.push(IncomparabilityReason::HttpProtocolMismatch);
                }
            }
            (Some(_), None) | (None, Some(_)) => {
                reasons.push(IncomparabilityReason::HttpProtocolUnknown);
            }
            (None, None) => {
                if self.require_observed_http || self.varied_axes.contains(&VaryAxis::HttpProtocol)
                {
                    reasons.push(IncomparabilityReason::HttpProtocolUnknown);
                }
            }
        }

        match (reference.connection_reuse, candidate.connection_reuse) {
            (Some(a), Some(b)) if a == b => {}
            (Some(_), Some(_)) => reasons.push(IncomparabilityReason::ConnectionPolicyMismatch),
            (Some(_), None) | (None, Some(_)) => {
                reasons.push(IncomparabilityReason::ConnectionPolicyUnknown);
            }
            (None, None) => {
                if self.require_connection_policy {
                    reasons.push(IncomparabilityReason::ConnectionPolicyUnknown);
                }
            }
        }

        if self.require_matched_workload {
            match (reference.planned_concurrency, candidate.planned_concurrency) {
                (Some(a), Some(b)) if a != b => {
                    reasons.push(IncomparabilityReason::WorkloadPlanMismatch);
                }
                (Some(_), None) | (None, Some(_)) => {
                    reasons.push(IncomparabilityReason::WorkloadPlanMismatch);
                }
                _ => {}
            }
        }

        match (reference.expected_bytes, candidate.expected_bytes) {
            (Some(a), Some(b)) if a == b => {}
            (Some(_), Some(_)) => reasons.push(IncomparabilityReason::SizeMismatch),
            (None, None) if !self.require_verified_size => {}
            _ => reasons.push(IncomparabilityReason::SizeUnverified),
        }

        let allow_target_vary = self.varied_axes.contains(&VaryAxis::TargetInSameArea);
        match (&reference.payload_identity, &candidate.payload_identity) {
            (Some(a), Some(b)) => {
                if !a.matches_comparably(b, allow_target_vary) {
                    reasons.push(IncomparabilityReason::PayloadSliceMismatch);
                }
            }
            (Some(_), None) | (None, Some(_)) => {
                reasons.push(IncomparabilityReason::PayloadBindingMissing);
            }
            (None, None) => {
                if self.require_payload_binding {
                    reasons.push(IncomparabilityReason::PayloadBindingMissing);
                }
            }
        }

        let mut pop_shifted = None;
        match (reference.normalized_pop(), candidate.normalized_pop()) {
            (Some(a), Some(b)) if a == b => {}
            (Some(a), Some(b)) => match self.pop_policy {
                PopComparisonPolicy::MatchWhenObserved
                | PopComparisonPolicy::RequireObservedIdentical => {
                    reasons.push(IncomparabilityReason::ServingSiteChanged);
                }
                PopComparisonPolicy::RecordShiftAllowed => {
                    pop_shifted = Some((a.to_owned(), b.to_owned()));
                }
            },
            (Some(_), None) | (None, Some(_)) => match self.pop_policy {
                PopComparisonPolicy::MatchWhenObserved
                | PopComparisonPolicy::RequireObservedIdentical => {
                    reasons.push(IncomparabilityReason::ServingSiteUnknown);
                }
                PopComparisonPolicy::RecordShiftAllowed => {}
            },
            (None, None) => {
                if self.pop_policy == PopComparisonPolicy::RequireObservedIdentical {
                    reasons.push(IncomparabilityReason::ServingSiteUnknown);
                }
            }
        }

        (reasons, pop_shifted)
    }
}

/// Paired candidate-vs-reference throughput comparison (`B / A`) preserving valid members on failure.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PairedThroughputComparison {
    pub paired: bool,
    pub keep_reference: bool,
    pub keep_candidate: bool,
    pub incomparability_reasons: Vec<IncomparabilityReason>,
    pub pop_shifted: Option<(String, String)>,
    pub candidate_over_reference: Field<f64>,
}

/// Compare candidate vs. reference directional goodput windows under an explicit [`ComparisonSpec`].
///
/// Consumes sealed [`WindowGoodputReport`] outcomes directly so [`MeasurementIdentity`],
/// [`TransferDirection`], window conditions, and [`ByteProofGrade`] stay bound end-to-end.
fn try_augment_slice_match<F>(
    ref_idx: usize,
    reference: &[PayloadRepresentation],
    candidate: &[PayloadRepresentation],
    compatible: &F,
    visited_cand: &mut [bool],
    cand_assigned_to_ref: &mut [Option<usize>],
) -> bool
where
    F: Fn(PayloadRepresentation, PayloadRepresentation) -> bool,
{
    for (cand_idx, cand_rep) in candidate.iter().copied().enumerate() {
        if visited_cand[cand_idx] || !compatible(reference[ref_idx], cand_rep) {
            continue;
        }
        visited_cand[cand_idx] = true;
        let can_take = match cand_assigned_to_ref[cand_idx] {
            None => true,
            Some(prev_ref_idx) => try_augment_slice_match(
                prev_ref_idx,
                reference,
                candidate,
                compatible,
                visited_cand,
                cand_assigned_to_ref,
            ),
        };
        if can_take {
            cand_assigned_to_ref[cand_idx] = Some(ref_idx);
            return true;
        }
    }
    false
}

fn has_complete_bipartite_slice_match<F>(
    reference: &[PayloadRepresentation],
    candidate: &[PayloadRepresentation],
    compatible: &F,
) -> bool
where
    F: Fn(PayloadRepresentation, PayloadRepresentation) -> bool,
{
    if reference.len() != candidate.len() {
        return false;
    }
    let mut cand_assigned_to_ref: Vec<Option<usize>> = vec![None; candidate.len()];
    let mut visited_cand = vec![false; candidate.len()];
    for ref_idx in 0..reference.len() {
        visited_cand.fill(false);
        if !try_augment_slice_match(
            ref_idx,
            reference,
            candidate,
            compatible,
            &mut visited_cand,
            &mut cand_assigned_to_ref,
        ) {
            return false;
        }
    }
    true
}

#[must_use]
pub fn evaluate_paired_throughput(
    spec: &ComparisonSpec,
    reference: &WindowGoodputReport,
    candidate: &WindowGoodputReport,
) -> PairedThroughputComparison {
    let mut incomparability_reasons = Vec::new();
    if reference.direction() != candidate.direction() {
        incomparability_reasons.push(IncomparabilityReason::DirectionMismatch);
    }

    let reused_upload_receipt = !reference
        .used_upload_nonces
        .is_disjoint(&candidate.used_upload_nonces)
        || (reference.direction() == TransferDirection::Up
            && candidate.direction() == TransferDirection::Up
            && reference.bound_window_id.is_some()
            && reference.bound_window_id == candidate.bound_window_id);
    if reused_upload_receipt {
        incomparability_reasons.push(IncomparabilityReason::ReplayedReceiptAcrossWindows);
    }

    let pop_shifted = match (reference.identity(), candidate.identity()) {
        (Some(ref_id), Some(cand_id)) => {
            let (mut reasons, shifted) = spec.check_compatibility(ref_id, cand_id);
            incomparability_reasons.append(&mut reasons);
            shifted
        }
        (None, _) => {
            if !incomparability_reasons.is_empty() {
                return PairedThroughputComparison {
                    paired: false,
                    keep_reference: false,
                    keep_candidate: candidate.verified_mbps().is_observed(),
                    incomparability_reasons,
                    pop_shifted: None,
                    candidate_over_reference: Field::insufficient_evidence(
                        ReasonCode::IncomparablePair,
                    ),
                };
            }
            return PairedThroughputComparison {
                paired: false,
                keep_reference: false,
                keep_candidate: candidate.verified_mbps().is_observed(),
                incomparability_reasons: Vec::new(),
                pop_shifted: None,
                candidate_over_reference: Field::insufficient_evidence(ReasonCode::ReferenceFailed),
            };
        }
        (Some(_), None) => {
            if !incomparability_reasons.is_empty() {
                return PairedThroughputComparison {
                    paired: false,
                    keep_reference: reference.verified_mbps().is_observed(),
                    keep_candidate: false,
                    incomparability_reasons,
                    pop_shifted: None,
                    candidate_over_reference: Field::insufficient_evidence(
                        ReasonCode::IncomparablePair,
                    ),
                };
            }
            return PairedThroughputComparison {
                paired: false,
                keep_reference: reference.verified_mbps().is_observed(),
                keep_candidate: false,
                incomparability_reasons: Vec::new(),
                pop_shifted: None,
                candidate_over_reference: Field::insufficient_evidence(ReasonCode::CandidateFailed),
            };
        }
    };

    if spec.require_matched_workload
        && reference.measured_transfer_count > 0
        && candidate.measured_transfer_count > 0
        && (reference.measured_transfer_count != candidate.measured_transfer_count
            || reference.observed_peak_concurrency != candidate.observed_peak_concurrency)
        && !incomparability_reasons.contains(&IncomparabilityReason::WorkloadPlanMismatch)
    {
        incomparability_reasons.push(IncomparabilityReason::WorkloadPlanMismatch);
    }

    if !reference.observed_representations.is_empty()
        && !candidate.observed_representations.is_empty()
    {
        let representations_compatible =
            |a: PayloadRepresentation, b: PayloadRepresentation| match (a, b) {
                (
                    PayloadRepresentation::FullObject { total_bytes: ta },
                    PayloadRepresentation::FullObject { total_bytes: tb },
                ) => !spec.require_verified_size || ta == tb,
                _ => a.matches_comparably(b),
            };

        let slices_match = if spec.require_matched_workload
            && reference.observed_representations.len() == candidate.observed_representations.len()
        {
            // Complete Kuhn augmenting-path bipartite matching so non-transitive wildcard totals
            // (e.g. `total_object_bytes: None` alongside `Some(2048)`) are 100% permutation-invariant.
            has_complete_bipartite_slice_match(
                &reference.observed_representations,
                &candidate.observed_representations,
                &representations_compatible,
            )
        } else {
            // When `require_matched_workload` is disabled (or multiplicity mismatch is already reported as
            // `WorkloadPlanMismatch`), allow 1x vs Nx repetitions of the same payload representation(s) while
            // rejecting any distinct or unrepresented slice.
            reference.observed_representations.iter().all(|r| {
                candidate
                    .observed_representations
                    .iter()
                    .any(|c| representations_compatible(*r, *c))
            }) && candidate.observed_representations.iter().all(|c| {
                reference
                    .observed_representations
                    .iter()
                    .any(|r| representations_compatible(*r, *c))
            })
        };

        if !slices_match
            && !incomparability_reasons.contains(&IncomparabilityReason::PayloadSliceMismatch)
        {
            incomparability_reasons.push(IncomparabilityReason::PayloadSliceMismatch);
        }
    }

    if !incomparability_reasons.is_empty() {
        let reason_code = if incomparability_reasons == [IncomparabilityReason::ScopeMismatch] {
            ReasonCode::BindingMismatch
        } else {
            ReasonCode::IncomparablePair
        };
        return PairedThroughputComparison {
            paired: false,
            keep_reference: reference.verified_mbps().is_observed(),
            keep_candidate: candidate.verified_mbps().is_observed(),
            incomparability_reasons,
            pop_shifted,
            candidate_over_reference: Field::insufficient_evidence(reason_code),
        };
    }

    let Some(&ref_val) = reference.verified_mbps().as_observed() else {
        return PairedThroughputComparison {
            paired: false,
            keep_reference: false,
            keep_candidate: candidate.verified_mbps().is_observed(),
            incomparability_reasons: Vec::new(),
            pop_shifted,
            candidate_over_reference: Field::insufficient_evidence(ReasonCode::ReferenceFailed),
        };
    };

    let Some(&cand_val) = candidate.verified_mbps().as_observed() else {
        return PairedThroughputComparison {
            paired: false,
            keep_reference: true,
            keep_candidate: false,
            incomparability_reasons: Vec::new(),
            pop_shifted,
            candidate_over_reference: Field::insufficient_evidence(ReasonCode::CandidateFailed),
        };
    };

    if reference.proof_grade().is_none() || candidate.proof_grade().is_none() {
        return PairedThroughputComparison {
            paired: false,
            keep_reference: reference.proof_grade().is_some(),
            keep_candidate: candidate.proof_grade().is_some(),
            incomparability_reasons: Vec::new(),
            pop_shifted,
            candidate_over_reference: Field::insufficient_evidence(ReasonCode::IncomparablePair),
        };
    }

    if !ref_val.is_finite() || ref_val <= 0.0 {
        return PairedThroughputComparison {
            paired: false,
            keep_reference: true,
            keep_candidate: true,
            incomparability_reasons: Vec::new(),
            pop_shifted,
            candidate_over_reference: Field::insufficient_evidence(ReasonCode::ZeroDenominator),
        };
    }

    let ratio = cand_val / ref_val;
    if !ratio.is_finite() {
        return PairedThroughputComparison {
            paired: false,
            keep_reference: true,
            keep_candidate: true,
            incomparability_reasons: Vec::new(),
            pop_shifted,
            candidate_over_reference: Field::insufficient_evidence(ReasonCode::NonFiniteRatio),
        };
    }

    PairedThroughputComparison {
        paired: true,
        keep_reference: true,
        keep_candidate: true,
        incomparability_reasons: Vec::new(),
        pop_shifted,
        candidate_over_reference: Field::observed(ratio),
    }
}

/// Compute a monotonic counter delta (such as cgroup `cpu.stat` `usage_usec`), rejecting masked
/// visibility or counter resets instead of emitting `0`.
#[must_use]
pub fn evaluate_monotonic_counter_delta(
    start: Option<u64>,
    end: Option<u64>,
    missing_reason: Option<&str>,
) -> Field<u64> {
    let (Some(s), Some(e)) = (start, end) else {
        return match missing_reason {
            Some(token) if token.contains("masked") || token.contains("unsupported") => {
                Field::unsupported(ReasonCode::from_token(token))
            }
            Some(token) => Field::insufficient_evidence(ReasonCode::from_token(token)),
            None => Field::insufficient_evidence(ReasonCode::CounterMissing),
        };
    };
    let Some(delta) = e.checked_sub(s) else {
        return Field::insufficient_evidence(ReasonCode::CounterResetOrScopeChanged);
    };
    Field::observed(delta)
}

/// Simultaneous upload/download overlap proof distinguishing concurrent HTTP calls from
/// concurrent payload progress strictly bounded by each parent request's active lifetime.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct BidirectionalOverlapReport {
    pub concurrent_requests: bool,
    pub invalid_progress_intervals: usize,
    pub observed_payload_overlap_ms: u64,
    pub duplex_proven: bool,
}

fn normalize_intervals(raw: &[(i64, i64)]) -> Vec<(i64, i64)> {
    let mut valid: Vec<(i64, i64)> = raw.iter().copied().filter(|&(s, e)| e > s).collect();
    valid.sort_by_key(|&(s, e)| (s, e));

    let mut merged: Vec<(i64, i64)> = Vec::with_capacity(valid.len());
    for (s, e) in valid {
        if let Some(last) = merged.last_mut()
            && s <= last.1
        {
            if e > last.1 {
                last.1 = e;
            }
            continue;
        }
        merged.push((s, e));
    }
    merged
}

fn filter_lifetime_bounded_progress(
    request_ms: (i64, i64),
    progress_ms: &[(i64, i64)],
) -> (Vec<(i64, i64)>, usize) {
    if request_ms.1 <= request_ms.0 {
        return (Vec::new(), progress_ms.len());
    }
    let mut valid = Vec::with_capacity(progress_ms.len());
    let mut invalid = 0_usize;
    for &(ps, pe) in progress_ms {
        if pe > ps && ps >= request_ms.0 && pe <= request_ms.1 {
            valid.push((ps, pe));
        } else {
            invalid = invalid.saturating_add(1);
        }
    }
    (normalize_intervals(&valid), invalid)
}

/// Evaluate whether upload and download requests merely overlapped in lifetime or achieved
/// provable simultaneous payload progress (`not-duplex`).
///
/// Every payload progress interval must be strictly well-formed (`end > start`) and contained
/// within its parent request's `[request_start_ms, request_end_ms]` lifetime; out-of-lifetime
/// progress intervals are rejected and invalidate `duplex_proven`.
#[must_use]
pub fn evaluate_bidirectional_overlap(
    up_request_ms: (i64, i64),
    down_request_ms: (i64, i64),
    up_progress_ms: &[(i64, i64)],
    down_progress_ms: &[(i64, i64)],
) -> BidirectionalOverlapReport {
    let up_valid_req = up_request_ms.1 > up_request_ms.0;
    let down_valid_req = down_request_ms.1 > down_request_ms.0;
    let req_start = up_request_ms.0.max(down_request_ms.0);
    let req_end = up_request_ms.1.min(down_request_ms.1);
    let concurrent_requests = up_valid_req && down_valid_req && req_end > req_start;

    let (up_norm, up_invalid) = filter_lifetime_bounded_progress(up_request_ms, up_progress_ms);
    let (down_norm, down_invalid) =
        filter_lifetime_bounded_progress(down_request_ms, down_progress_ms);
    let invalid_progress_intervals = up_invalid.saturating_add(down_invalid);

    let mut overlap_ms = 0_u64;
    if concurrent_requests && invalid_progress_intervals == 0 {
        for &(us, ue) in &up_norm {
            for &(ds, de) in &down_norm {
                let start = us.max(ds);
                let end = ue.min(de);
                if end > start
                    && let Ok(span) = u64::try_from(end.saturating_sub(start))
                {
                    overlap_ms = overlap_ms.saturating_add(span);
                }
            }
        }
    }

    BidirectionalOverlapReport {
        concurrent_requests,
        invalid_progress_intervals,
        observed_payload_overlap_ms: overlap_ms,
        duplex_proven: concurrent_requests && invalid_progress_intervals == 0 && overlap_ms > 0,
    }
}

/// Compute a quantile using sorted linear interpolation `r = (n - 1) * p`.
///
/// Requires `sorted` to be non-empty, ascending, finite, and `p` in `0.0..=1.0`.
#[must_use]
pub fn linear_interpolated_quantile(sorted: &[f64], p: f64) -> Option<f64> {
    if sorted.is_empty() || !p.is_finite() || !(0.0..=1.0).contains(&p) {
        return None;
    }
    if sorted.iter().any(|v| !v.is_finite()) {
        return None;
    }
    if sorted.len() == 1 {
        return Some(sorted[0]);
    }

    let max_index = (sorted.len() - 1) as f64;
    let rank = max_index * p;
    let lo = rank.floor() as usize;
    let hi = rank.ceil() as usize;
    let lo_val = *sorted.get(lo)?;
    let hi_val = *sorted.get(hi)?;
    let frac = rank - (lo as f64);
    Some(lo_val + frac * (hi_val - lo_val))
}

/// Statistical summary of a time-ordered scheduled HTTP latency probe series.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ScheduledLatencySeriesReport {
    pub scheduled_slots: usize,
    pub valid_samples: usize,
    pub missing_slots: usize,
    pub adjacent_pairs: usize,
    pub p50_ms: Field<f64>,
    pub interpolated_p95_ms: Field<f64>,
    pub variation_ms: Field<f64>,
    pub publish_tail_claim: bool,
    pub publish_variation_claim: bool,
}

/// Evaluate quantiles and chronological adjacent-slot latency variation over a scheduled slot series.
///
/// - **Descriptive `variation_ms`**: Averages `|d[i] - d[i - 1]|` strictly across consecutive
///   valid scheduled slots in chronological order (never sorting first, never bridging across a
///   `None` missed/dropped slot). Requires **at least `1` adjacent valid pair** (i.e. `>= 2`
///   consecutive valid scheduled slots, as in `[10, null, 40, 42]` -> `adjacent_pairs = 1`,
///   `variation_ms = Observed(2.0)`). With `0` adjacent valid pairs (`[11]` or `[10, null, 40]`),
///   returns `variation_ms = Field::InsufficientEvidence(ReasonCode::InsufficientAdjacentPairs)`,
///   never `0.0`.
/// - **Formal publication / comparison gates**: Separated from descriptive sample arithmetic:
///   `publish_tail_claim` requires `missing_slots == 0 && valid_samples >= MIN_SAMPLES_FOR_P95_CLAIM`
///   (`20`), and `publish_variation_claim` requires `missing_slots == 0 && adjacent_pairs >= MIN_ADJACENT_PAIRS_FOR_VARIATION_CLAIM` (`19`).
#[must_use]
pub fn evaluate_scheduled_latency_series(
    scheduled_samples_ms: &[Option<f64>],
) -> ScheduledLatencySeriesReport {
    let scheduled_slots = scheduled_samples_ms.len();
    let mut valid_values = Vec::with_capacity(scheduled_slots);
    let mut missing_slots = 0_usize;
    let mut adjacent_pairs = 0_usize;
    let mut abs_diff_sum = 0.0_f64;
    let mut prev_valid: Option<f64> = None;

    for slot in scheduled_samples_ms {
        match slot {
            Some(v) if v.is_finite() && *v >= 0.0 => {
                valid_values.push(*v);
                if let Some(prev) = prev_valid {
                    adjacent_pairs = adjacent_pairs.saturating_add(1);
                    abs_diff_sum += (*v - prev).abs();
                }
                prev_valid = Some(*v);
            }
            _ => {
                missing_slots = missing_slots.saturating_add(1);
                prev_valid = None;
            }
        }
    }

    valid_values.sort_by(f64::total_cmp);

    let p50_ms = match linear_interpolated_quantile(&valid_values, 0.50) {
        Some(v) => Field::observed(v),
        None => Field::insufficient_evidence(ReasonCode::NoValidSamples),
    };
    let interpolated_p95_ms = match linear_interpolated_quantile(&valid_values, 0.95) {
        Some(v) => Field::observed(v),
        None => Field::insufficient_evidence(ReasonCode::NoValidSamples),
    };
    let variation_ms = if adjacent_pairs >= 1 {
        Field::observed(abs_diff_sum / (adjacent_pairs as f64))
    } else {
        Field::insufficient_evidence(ReasonCode::InsufficientAdjacentPairs)
    };

    let publish_tail_claim = missing_slots == 0 && valid_values.len() >= MIN_SAMPLES_FOR_P95_CLAIM;
    let publish_variation_claim =
        missing_slots == 0 && adjacent_pairs >= MIN_ADJACENT_PAIRS_FOR_VARIATION_CLAIM;

    ScheduledLatencySeriesReport {
        scheduled_slots,
        valid_samples: valid_values.len(),
        missing_slots,
        adjacent_pairs,
        p50_ms,
        interpolated_p95_ms,
        variation_ms,
        publish_tail_claim,
        publish_variation_claim,
    }
}

/// Outcome of an individual constant-arrival-rate probe slot during a loaded latency run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum LoadedSlotOutcome {
    /// Probe request completed across monotonic offsets `[start_ms, end_ms]`.
    Completed { start_ms: i64, end_ms: i64 },
    /// Probe generator could not launch the scheduled arrival on time (`dropped_iterations`).
    Dropped,
    /// Probe request launched across `[start_ms, end_ms]` but failed transport or HTTP check.
    Failed {
        start_ms: Option<i64>,
        end_ms: Option<i64>,
    },
}

/// Single scheduled probe arrival slot in `http.loaded_latency.v1`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct LoadedProbeSlot {
    pub scheduled_ms: i64,
    pub outcome: LoadedSlotOutcome,
}

/// Coverage and eligibility report for `http.loaded_latency.v1`.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LoadedLatencyCoverageReport {
    pub scheduled: usize,
    pub unique_scheduled_slots: usize,
    pub duplicate_slots: usize,
    pub out_of_order_slots: usize,
    pub invalid_timing_slots: usize,
    pub dropped: usize,
    pub failed: usize,
    pub completed_outside_load: usize,
    pub eligible: usize,
    pub eligible_ms: Vec<f64>,
    pub compare_loaded_p95: bool,
}

/// Evaluate scheduled latency probes against evidenced bulk payload progress intervals.
///
/// Enforces:
/// 1. **Slot uniqueness**: Duplicate `scheduled_ms` observations are rejected into
///    `duplicate_slots` and can never inflate `eligible` sample counts.
/// 2. **Chronological schedule order**: Out-of-order `scheduled_ms` arrivals increment
///    `out_of_order_slots` and disqualify `compare_loaded_p95`.
/// 3. **Dispatch causality & interval validity**: Completed probes with `start_ms < scheduled_ms`
///    or `end_ms < start_ms` increment `invalid_timing_slots` and never count as `eligible`.
/// 4. **Load containment**: Only completed probes whose entire `[start_ms, end_ms]` interval is
///    strictly contained inside an active bulk payload progress interval count as `eligible`.
#[must_use]
pub fn evaluate_loaded_latency_coverage(
    progress_intervals_ms: &[(i64, i64)],
    slots: &[LoadedProbeSlot],
) -> LoadedLatencyCoverageReport {
    let merged_progress = normalize_intervals(progress_intervals_ms);

    let mut slot_counts: BTreeMap<i64, usize> = BTreeMap::new();
    let mut prev_scheduled: Option<i64> = None;
    let mut out_of_order_slots = 0_usize;

    for slot in slots {
        let count = slot_counts.entry(slot.scheduled_ms).or_insert(0);
        *count = count.saturating_add(1);
        if let Some(prev) = prev_scheduled
            && slot.scheduled_ms < prev
        {
            out_of_order_slots = out_of_order_slots.saturating_add(1);
        }
        prev_scheduled = Some(slot.scheduled_ms);
    }

    let unique_scheduled_slots = slot_counts.len();
    let mut duplicate_slots = 0_usize;
    let mut invalid_timing_slots = 0_usize;
    let mut dropped = 0_usize;
    let mut failed = 0_usize;
    let mut completed_outside_load = 0_usize;
    let mut eligible_ms = Vec::new();

    for slot in slots {
        if slot_counts.get(&slot.scheduled_ms).copied().unwrap_or(0) > 1 {
            duplicate_slots = duplicate_slots.saturating_add(1);
            continue;
        }

        match slot.outcome {
            LoadedSlotOutcome::Dropped => {
                dropped = dropped.saturating_add(1);
            }
            LoadedSlotOutcome::Failed { start_ms, end_ms } => {
                if start_ms.is_some_and(|s| s < slot.scheduled_ms)
                    || matches!((start_ms, end_ms), (Some(s), Some(e)) if e < s)
                {
                    invalid_timing_slots = invalid_timing_slots.saturating_add(1);
                }
                failed = failed.saturating_add(1);
            }
            LoadedSlotOutcome::Completed { start_ms, end_ms } => {
                if start_ms < slot.scheduled_ms || end_ms < start_ms {
                    invalid_timing_slots = invalid_timing_slots.saturating_add(1);
                    failed = failed.saturating_add(1);
                    continue;
                }
                let contained = merged_progress
                    .iter()
                    .any(|&(ps, pe)| start_ms >= ps && end_ms <= pe);
                if contained {
                    eligible_ms.push((end_ms.saturating_sub(start_ms)) as f64);
                } else {
                    completed_outside_load = completed_outside_load.saturating_add(1);
                }
            }
        }
    }

    let eligible = eligible_ms.len();
    let compare_loaded_p95 = duplicate_slots == 0
        && out_of_order_slots == 0
        && invalid_timing_slots == 0
        && dropped == 0
        && failed == 0
        && completed_outside_load == 0
        && eligible >= MIN_SAMPLES_FOR_P95_CLAIM;

    LoadedLatencyCoverageReport {
        scheduled: slots.len(),
        unique_scheduled_slots,
        duplicate_slots,
        out_of_order_slots,
        invalid_timing_slots,
        dropped,
        failed,
        completed_outside_load,
        eligible,
        eligible_ms,
        compare_loaded_p95,
    }
}

/// Paired statistical evaluation of scheduled latency probes during a bulk transfer window,
/// strictly separating true load-contained probe statistics (eligible for tail/variation claims)
/// from descriptive statistics across all scheduled concurrent-phase probes.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LoadedLatencySeriesBundle {
    pub coverage: LoadedLatencyCoverageReport,
    /// Latency series restricted strictly to unique, causally valid, load-contained slots;
    /// non-contained slots are treated as missing (`None`), so `publish_tail_claim` and
    /// `publish_variation_claim` are `false` whenever any slot finishes outside active load or
    /// `coverage.compare_loaded_p95` is `false`.
    pub loaded_eligible_series: ScheduledLatencySeriesReport,
    /// Descriptive quantiles across all valid completed probes scheduled during the concurrent
    /// phase (including probes outside active payload progress). Formal publication claims
    /// (`publish_tail_claim`, `publish_variation_claim`) are unconditionally `false`.
    pub all_scheduled_descriptive_series: ScheduledLatencySeriesReport,
}

/// Evaluate scheduled latency probes against evidenced bulk payload progress intervals, producing
/// both the load-gated [`LoadedLatencySeriesBundle::loaded_eligible_series`] and the descriptive
/// [`LoadedLatencySeriesBundle::all_scheduled_descriptive_series`].
#[must_use]
pub fn evaluate_loaded_latency_series(
    progress_intervals_ms: &[(i64, i64)],
    slots: &[LoadedProbeSlot],
) -> LoadedLatencySeriesBundle {
    let coverage = evaluate_loaded_latency_coverage(progress_intervals_ms, slots);
    let merged_progress = normalize_intervals(progress_intervals_ms);

    let mut slot_counts: BTreeMap<i64, usize> = BTreeMap::new();
    for slot in slots {
        let count = slot_counts.entry(slot.scheduled_ms).or_insert(0);
        *count = count.saturating_add(1);
    }

    let mut eligible_samples = Vec::with_capacity(slots.len());
    let mut all_descriptive_samples = Vec::with_capacity(slots.len());

    for slot in slots {
        let is_unique = slot_counts.get(&slot.scheduled_ms).copied().unwrap_or(0) == 1;
        match slot.outcome {
            LoadedSlotOutcome::Completed { start_ms, end_ms }
                if is_unique && start_ms >= slot.scheduled_ms && end_ms >= start_ms =>
            {
                let dur = (end_ms.saturating_sub(start_ms)) as f64;
                all_descriptive_samples.push(Some(dur));
                let contained = merged_progress
                    .iter()
                    .any(|&(ps, pe)| start_ms >= ps && end_ms <= pe);
                if contained {
                    eligible_samples.push(Some(dur));
                } else {
                    eligible_samples.push(None);
                }
            }
            _ => {
                all_descriptive_samples.push(None);
                eligible_samples.push(None);
            }
        }
    }

    let mut loaded_eligible_series = evaluate_scheduled_latency_series(&eligible_samples);
    if !coverage.compare_loaded_p95 {
        loaded_eligible_series.publish_tail_claim = false;
        loaded_eligible_series.publish_variation_claim = false;
    }

    let mut all_scheduled_descriptive_series =
        evaluate_scheduled_latency_series(&all_descriptive_samples);
    all_scheduled_descriptive_series.publish_tail_claim = false;
    all_scheduled_descriptive_series.publish_variation_claim = false;

    LoadedLatencySeriesBundle {
        coverage,
        loaded_eligible_series,
        all_scheduled_descriptive_series,
    }
}
