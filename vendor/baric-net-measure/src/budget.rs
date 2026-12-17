//! Execution budget expansion, linear in-flight byte reservations, and resource receipts.
//!
//! ## Architectural Boundary
//! - **Owns**: Checked integer plan multiplication across `(targets, families, windows)`,
//!   pre-dispatch admission checks (`settled + reserved_inflight + next <= cap`),
//!   linear/affine [`BudgetReservation`] tokens preventing double-settlement or mismatched
//!   byte release, independent monotonic deadline accounting (including failed and warm-up
//!   attempts), stop reasons, and deterministic resource receipts.
//! - **Does not own**: Spawning async/thread workers, sleeping, cancelling OS sockets,
//!   or reading wall clocks directly.

use std::collections::BTreeMap;
use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};

use serde::{Deserialize, Serialize};

use crate::evidence::{Field, ReasonCode};

static NEXT_LEDGER_ID: AtomicU64 = AtomicU64::new(1);

/// Error returned when checked integer plan expansion or byte accounting overflows `u64`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct BudgetOverflowError;

impl fmt::Display for BudgetOverflowError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("checked 64-bit integer overflow in budget calculation")
    }
}

impl std::error::Error for BudgetOverflowError {}

/// Canonical `(body_bytes_per_transfer, transfer_count)` tuple used in plan schedules.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransferPlanStep {
    pub body_bytes_per_transfer: u64,
    pub transfer_count: u64,
}

impl TransferPlanStep {
    /// Construct a plan step for `transfer_count` transfers of `body_bytes_per_transfer` bytes each.
    #[must_use]
    pub const fn new(body_bytes_per_transfer: u64, transfer_count: u64) -> Self {
        Self {
            body_bytes_per_transfer,
            transfer_count,
        }
    }

    /// Checked total body bytes (`body_bytes_per_transfer * transfer_count`).
    pub fn checked_body_bytes(self) -> Result<u64, BudgetOverflowError> {
        self.body_bytes_per_transfer
            .checked_mul(self.transfer_count)
            .ok_or(BudgetOverflowError)
    }
}

/// Sum `(requests, body_bytes)` across a slice of [`TransferPlanStep`] items using checked integer math.
pub fn sum_plan_steps(steps: &[TransferPlanStep]) -> Result<(u64, u64), BudgetOverflowError> {
    let mut total_requests = 0_u64;
    let mut total_bytes = 0_u64;
    for step in steps {
        total_requests = total_requests
            .checked_add(step.transfer_count)
            .ok_or(BudgetOverflowError)?;
        let step_bytes = step.checked_body_bytes()?;
        total_bytes = total_bytes
            .checked_add(step_bytes)
            .ok_or(BudgetOverflowError)?;
    }
    Ok((total_requests, total_bytes))
}

/// Summary of a directional bulk transfer ladder (e.g. `@cloudflare/speedtest` or `HowFastly`).
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirectionalLadderTotals {
    pub requests: u64,
    pub down_bytes: u64,
    pub up_bytes: u64,
    pub sum_bytes: u64,
}

/// Compute exact request and payload byte totals across download and upload ladders.
pub fn compute_directional_ladder_totals(
    down: &[TransferPlanStep],
    up: &[TransferPlanStep],
) -> Result<DirectionalLadderTotals, BudgetOverflowError> {
    let (down_reqs, down_bytes) = sum_plan_steps(down)?;
    let (up_reqs, up_bytes) = sum_plan_steps(up)?;
    let requests = down_reqs.checked_add(up_reqs).ok_or(BudgetOverflowError)?;
    let sum_bytes = down_bytes
        .checked_add(up_bytes)
        .ok_or(BudgetOverflowError)?;
    Ok(DirectionalLadderTotals {
        requests,
        down_bytes,
        up_bytes,
        sum_bytes,
    })
}

/// Expanded request and payload totals across a `(targets * families * windows)` experiment grid.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct MatrixPlanTotals {
    pub cells: u64,
    pub requests: u64,
    pub body_bytes: u64,
}

/// Multiply a per-cell transfer schedule across `(targets, families, windows)` using checked math.
pub fn expand_matrix_plan(
    per_cell: &[TransferPlanStep],
    targets: u64,
    families: u64,
    windows: u64,
) -> Result<MatrixPlanTotals, BudgetOverflowError> {
    let cells = targets
        .checked_mul(families)
        .and_then(|v| v.checked_mul(windows))
        .ok_or(BudgetOverflowError)?;
    let (cell_reqs, cell_bytes) = sum_plan_steps(per_cell)?;
    let requests = cell_reqs.checked_mul(cells).ok_or(BudgetOverflowError)?;
    let body_bytes = cell_bytes.checked_mul(cells).ok_or(BudgetOverflowError)?;
    Ok(MatrixPlanTotals {
        cells,
        requests,
        body_bytes,
    })
}

/// Structured stop or rejection reason emitted by budget planning and runtime ledgers.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BudgetStopReason {
    ByteCap,
    CallCap,
    WallDeadline,
    ArithmeticOverflow,
}

impl BudgetStopReason {
    /// Canonical snake_case reason code matching offline conformance fixtures.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ByteCap => "byte_cap",
            Self::CallCap => "call_cap",
            Self::WallDeadline => "wall_deadline",
            Self::ArithmeticOverflow => "arithmetic_overflow",
        }
    }
}

/// Explicit phase breakdown for an owned pilot or bounded campaign block.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PhasedBlockPlan {
    pub warmup: Vec<TransferPlanStep>,
    pub measured: Vec<TransferPlanStep>,
    pub probe: Vec<TransferPlanStep>,
    pub metadata: Vec<TransferPlanStep>,
    pub cleanup: Vec<TransferPlanStep>,
}

impl PhasedBlockPlan {
    /// Sum all five phases (warm-up, measured, probe, metadata, and cleanup) together.
    pub fn checked_totals(&self) -> Result<(u64, u64), BudgetOverflowError> {
        let mut reqs = 0_u64;
        let mut bytes = 0_u64;
        for phase in [
            &self.warmup,
            &self.measured,
            &self.probe,
            &self.metadata,
            &self.cleanup,
        ] {
            let (r, b) = sum_plan_steps(phase)?;
            reqs = reqs.checked_add(r).ok_or(BudgetOverflowError)?;
            bytes = bytes.checked_add(b).ok_or(BudgetOverflowError)?;
        }
        Ok((reqs, bytes))
    }
}

/// Offline admission verdict comparing planned requests and payload bytes against hard caps.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlanCapEvaluation {
    pub requests: u64,
    pub body_bytes: u64,
    pub remaining_body_bytes: Option<u64>,
    pub remaining_calls: Option<u64>,
    /// Wire/transport overhead cannot be inferred from application body sizes alone.
    pub wire_cost_bytes: Field<u64>,
    pub dispatch: bool,
    pub reasons: Vec<BudgetStopReason>,
}

/// Evaluate base planned `(requests, body_bytes)` plus optional additional steps (such as
/// verification readbacks) against `body_cap_bytes` and `call_cap`.
#[must_use]
pub fn evaluate_plan_caps(
    already_planned_requests: u64,
    already_planned_bytes: u64,
    additional_steps: &[TransferPlanStep],
    body_cap_bytes: u64,
    call_cap: u64,
) -> PlanCapEvaluation {
    let wire_unobserved = Field::unsupported(ReasonCode::WireOverheadUnobservedInPlan);

    let Ok((add_reqs, add_bytes)) = sum_plan_steps(additional_steps) else {
        return PlanCapEvaluation {
            requests: u64::MAX,
            body_bytes: u64::MAX,
            remaining_body_bytes: None,
            remaining_calls: None,
            wire_cost_bytes: wire_unobserved,
            dispatch: false,
            reasons: vec![BudgetStopReason::ArithmeticOverflow],
        };
    };

    let Some(total_requests) = already_planned_requests.checked_add(add_reqs) else {
        return PlanCapEvaluation {
            requests: u64::MAX,
            body_bytes: u64::MAX,
            remaining_body_bytes: None,
            remaining_calls: None,
            wire_cost_bytes: wire_unobserved,
            dispatch: false,
            reasons: vec![BudgetStopReason::ArithmeticOverflow],
        };
    };
    let Some(total_bytes) = already_planned_bytes.checked_add(add_bytes) else {
        return PlanCapEvaluation {
            requests: total_requests,
            body_bytes: u64::MAX,
            remaining_body_bytes: None,
            remaining_calls: None,
            wire_cost_bytes: wire_unobserved,
            dispatch: false,
            reasons: vec![BudgetStopReason::ArithmeticOverflow],
        };
    };

    let mut reasons = Vec::new();
    if total_bytes > body_cap_bytes {
        reasons.push(BudgetStopReason::ByteCap);
    }
    if total_requests > call_cap {
        reasons.push(BudgetStopReason::CallCap);
    }

    PlanCapEvaluation {
        requests: total_requests,
        body_bytes: total_bytes,
        remaining_body_bytes: body_cap_bytes.checked_sub(total_bytes),
        remaining_calls: call_cap.checked_sub(total_requests),
        wire_cost_bytes: wire_unobserved,
        dispatch: reasons.is_empty(),
        reasons,
    }
}

/// Linear, non-cloneable pre-dispatch reservation token issued by [`BudgetLedger::try_reserve`].
///
/// Consumed by value in [`BudgetLedger::settle`] or [`BudgetLedger::cancel_unstarted`], making
/// double-settlement or mismatched byte release impossible by construction.
#[must_use = "a BudgetReservation locks in-flight bytes until settled or cancelled on its BudgetLedger"]
#[derive(Debug, PartialEq, Eq)]
pub struct BudgetReservation {
    ledger_id: u64,
    reservation_id: u64,
    reserved_bytes: u64,
    exposure_if_dispatched_bytes: u64,
    elapsed_ms_at_reserve: u64,
}

impl BudgetReservation {
    /// Unique monotonic reservation identifier within the issuing [`BudgetLedger`].
    #[must_use]
    pub const fn reservation_id(&self) -> u64 {
        self.reservation_id
    }

    /// Exact application payload bytes locked by this reservation.
    #[must_use]
    pub const fn reserved_bytes(&self) -> u64 {
        self.reserved_bytes
    }

    /// Total `(settled + reserved_inflight)` byte exposure immediately after this reservation.
    #[must_use]
    pub const fn exposure_if_dispatched_bytes(&self) -> u64 {
        self.exposure_if_dispatched_bytes
    }

    /// Ledger elapsed milliseconds recorded when this reservation was granted.
    #[must_use]
    pub const fn elapsed_ms_at_reserve(&self) -> u64 {
        self.elapsed_ms_at_reserve
    }
}

/// Structured rejection returned when [`BudgetLedger::try_reserve`] denies a dispatch.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BudgetRejection {
    pub reason: BudgetStopReason,
    pub exposure_if_dispatched_bytes: Option<u64>,
    pub elapsed_ms: u64,
}

impl fmt::Display for BudgetRejection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "budget reservation denied ({}, elapsed_ms={})",
            self.reason.as_str(),
            self.elapsed_ms
        )
    }
}

impl std::error::Error for BudgetRejection {}

/// Error returned when settling or cancelling a [`BudgetReservation`] fails validation.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BudgetSettleError {
    /// Reservation token was issued by a different [`BudgetLedger`] instance.
    WrongLedger,
    /// Reservation identifier was not active in the ledger.
    InactiveReservation,
    /// Settled byte counter overflowed `u64`.
    ArithmeticOverflow,
}

impl fmt::Display for BudgetSettleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::WrongLedger => f.write_str("reservation belongs to a different BudgetLedger"),
            Self::InactiveReservation => f.write_str("reservation is no longer active in ledger"),
            Self::ArithmeticOverflow => f.write_str("settled byte counter overflowed u64"),
        }
    }
}

impl std::error::Error for BudgetSettleError {}

/// Auditable resource receipt separating planned, settled, leaked in-flight, wire-observed, and
/// estimated counters.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResourceReceipt {
    pub body_cap_bytes: u64,
    pub call_cap: u64,
    pub wall_deadline_ms: u64,
    pub settled_body_bytes: u64,
    pub reserved_inflight_bytes: u64,
    /// Count of [`BudgetReservation`] tokens that were never settled or cancelled before receipt generation.
    pub unsettled_reservations: usize,
    pub dispatched_calls: u64,
    pub elapsed_ms: u64,
    pub wire_observed_bytes: Field<u64>,
    pub estimated_overhead_bytes: Field<u64>,
    pub temp_disk_bytes_written: u64,
    pub peak_rss_kib: Field<u64>,
    pub cleanup_verified: Field<bool>,
    pub stop_reason: Option<BudgetStopReason>,
}

/// Deterministic Sans-I/O budget ledger enforcing linear in-flight reservations, call caps,
/// and monotonic elapsed-time deadlines (including failed requests and warm-ups).
///
/// Intentionally in-process (`!Clone`, `!Deserialize`); serialize its finalized [`ResourceReceipt`].
#[derive(Debug)]
pub struct BudgetLedger {
    ledger_id: u64,
    next_reservation_id: u64,
    active_reservations: BTreeMap<u64, u64>,
    body_cap_bytes: u64,
    call_cap: u64,
    wall_deadline_ms: u64,
    settled_body_bytes: u64,
    reserved_inflight_bytes: u64,
    dispatched_calls: u64,
    elapsed_ms: u64,
    temp_disk_bytes_written: u64,
    wire_observed_bytes: Field<u64>,
    estimated_overhead_bytes: Field<u64>,
    peak_rss_kib: Field<u64>,
    cleanup_verified: Field<bool>,
    stop_reason: Option<BudgetStopReason>,
}

impl BudgetLedger {
    /// Create a fresh ledger with hard application-payload, call-count, and monotonic wall limits.
    #[must_use]
    pub fn new(body_cap_bytes: u64, call_cap: u64, wall_deadline_ms: u64) -> Self {
        Self {
            ledger_id: NEXT_LEDGER_ID.fetch_add(1, Ordering::Relaxed),
            next_reservation_id: 1,
            active_reservations: BTreeMap::new(),
            body_cap_bytes,
            call_cap,
            wall_deadline_ms,
            settled_body_bytes: 0,
            reserved_inflight_bytes: 0,
            dispatched_calls: 0,
            elapsed_ms: 0,
            temp_disk_bytes_written: 0,
            wire_observed_bytes: Field::unknown(ReasonCode::WireCounterNotSampled),
            estimated_overhead_bytes: Field::unknown(ReasonCode::NoOverheadEstimateRecorded),
            peak_rss_kib: Field::unknown(ReasonCode::PeakRssNotSampled),
            cleanup_verified: Field::unknown(ReasonCode::CleanupNotApplicable),
            stop_reason: None,
        }
    }

    /// Construct a ledger seeded with pre-existing settled and in-flight byte totals (for offline
    /// conformance replay of mid-campaign states).
    #[must_use]
    pub fn with_state(
        body_cap_bytes: u64,
        call_cap: u64,
        wall_deadline_ms: u64,
        settled_body_bytes: u64,
        reserved_inflight_bytes: u64,
        dispatched_calls: u64,
        elapsed_ms: u64,
    ) -> Self {
        let mut ledger = Self::new(body_cap_bytes, call_cap, wall_deadline_ms);
        ledger.settled_body_bytes = settled_body_bytes;
        ledger.reserved_inflight_bytes = reserved_inflight_bytes;
        if reserved_inflight_bytes > 0 {
            ledger
                .active_reservations
                .insert(0, reserved_inflight_bytes);
        }
        ledger.dispatched_calls = dispatched_calls;
        ledger.elapsed_ms = elapsed_ms;
        ledger
    }

    /// Charge monotonic elapsed milliseconds (whether from successful transfers, failed attempts,
    /// warm-ups, or inter-phase drains).
    pub fn record_elapsed_delta_ms(&mut self, delta_ms: u64) -> Result<u64, BudgetOverflowError> {
        self.elapsed_ms = self
            .elapsed_ms
            .checked_add(delta_ms)
            .ok_or(BudgetOverflowError)?;
        Ok(self.elapsed_ms)
    }

    /// Check limits and issue an affine [`BudgetReservation`] locking `next_body_bytes` + `1` call
    /// prior to dispatching network I/O.
    ///
    /// Wall-deadline expiry is checked first (`elapsed_ms >= wall_deadline_ms`), followed by
    /// `settled_body_bytes + reserved_inflight_bytes + next_body_bytes <= body_cap_bytes` and
    /// `dispatched_calls + 1 <= call_cap`.
    pub fn try_reserve(
        &mut self,
        next_body_bytes: u64,
    ) -> Result<BudgetReservation, BudgetRejection> {
        if self.elapsed_ms >= self.wall_deadline_ms {
            self.stop_reason = Some(BudgetStopReason::WallDeadline);
            return Err(BudgetRejection {
                reason: BudgetStopReason::WallDeadline,
                exposure_if_dispatched_bytes: self
                    .settled_body_bytes
                    .checked_add(self.reserved_inflight_bytes)
                    .and_then(|v| v.checked_add(next_body_bytes)),
                elapsed_ms: self.elapsed_ms,
            });
        }

        let Some(next_calls) = self.dispatched_calls.checked_add(1) else {
            self.stop_reason = Some(BudgetStopReason::ArithmeticOverflow);
            return Err(BudgetRejection {
                reason: BudgetStopReason::ArithmeticOverflow,
                exposure_if_dispatched_bytes: None,
                elapsed_ms: self.elapsed_ms,
            });
        };

        let Some(exposure) = self
            .settled_body_bytes
            .checked_add(self.reserved_inflight_bytes)
            .and_then(|v| v.checked_add(next_body_bytes))
        else {
            self.stop_reason = Some(BudgetStopReason::ArithmeticOverflow);
            return Err(BudgetRejection {
                reason: BudgetStopReason::ArithmeticOverflow,
                exposure_if_dispatched_bytes: None,
                elapsed_ms: self.elapsed_ms,
            });
        };

        if exposure > self.body_cap_bytes {
            self.stop_reason = Some(BudgetStopReason::ByteCap);
            return Err(BudgetRejection {
                reason: BudgetStopReason::ByteCap,
                exposure_if_dispatched_bytes: Some(exposure),
                elapsed_ms: self.elapsed_ms,
            });
        }

        if next_calls > self.call_cap {
            self.stop_reason = Some(BudgetStopReason::CallCap);
            return Err(BudgetRejection {
                reason: BudgetStopReason::CallCap,
                exposure_if_dispatched_bytes: Some(exposure),
                elapsed_ms: self.elapsed_ms,
            });
        }

        let Some(reservation_id) = self.next_reservation_id.checked_add(0) else {
            self.stop_reason = Some(BudgetStopReason::ArithmeticOverflow);
            return Err(BudgetRejection {
                reason: BudgetStopReason::ArithmeticOverflow,
                exposure_if_dispatched_bytes: None,
                elapsed_ms: self.elapsed_ms,
            });
        };
        let Some(next_id) = reservation_id.checked_add(1) else {
            self.stop_reason = Some(BudgetStopReason::ArithmeticOverflow);
            return Err(BudgetRejection {
                reason: BudgetStopReason::ArithmeticOverflow,
                exposure_if_dispatched_bytes: None,
                elapsed_ms: self.elapsed_ms,
            });
        };
        self.next_reservation_id = next_id;
        self.active_reservations
            .insert(reservation_id, next_body_bytes);
        self.reserved_inflight_bytes = self.reserved_inflight_bytes.saturating_add(next_body_bytes);
        self.dispatched_calls = next_calls;

        Ok(BudgetReservation {
            ledger_id: self.ledger_id,
            reservation_id,
            reserved_bytes: next_body_bytes,
            exposure_if_dispatched_bytes: exposure,
            elapsed_ms_at_reserve: self.elapsed_ms,
        })
    }

    /// Consume an active [`BudgetReservation`], releasing its exact reserved bytes from in-flight
    /// exposure and charging `actual_consumed_bytes` (including partial writes/reads on failure).
    pub fn settle(
        &mut self,
        reservation: BudgetReservation,
        actual_consumed_bytes: u64,
    ) -> Result<(), BudgetSettleError> {
        if reservation.ledger_id != self.ledger_id {
            return Err(BudgetSettleError::WrongLedger);
        }
        let Some(&locked_bytes) = self.active_reservations.get(&reservation.reservation_id) else {
            return Err(BudgetSettleError::InactiveReservation);
        };
        let next_settled = self
            .settled_body_bytes
            .checked_add(actual_consumed_bytes)
            .ok_or(BudgetSettleError::ArithmeticOverflow)?;

        self.active_reservations.remove(&reservation.reservation_id);
        self.reserved_inflight_bytes = self.reserved_inflight_bytes.saturating_sub(locked_bytes);
        self.settled_body_bytes = next_settled;
        Ok(())
    }

    /// Cancel an active [`BudgetReservation`] when local pre-wire setup aborted before any call
    /// was dispatched on the network, releasing both the reserved bytes and the call slot.
    pub fn cancel_unstarted(
        &mut self,
        reservation: BudgetReservation,
    ) -> Result<(), BudgetSettleError> {
        if reservation.ledger_id != self.ledger_id {
            return Err(BudgetSettleError::WrongLedger);
        }
        let Some(locked_bytes) = self.active_reservations.remove(&reservation.reservation_id)
        else {
            return Err(BudgetSettleError::InactiveReservation);
        };
        self.reserved_inflight_bytes = self.reserved_inflight_bytes.saturating_sub(locked_bytes);
        self.dispatched_calls = self.dispatched_calls.saturating_sub(1);
        Ok(())
    }

    /// Current settled payload bytes.
    #[must_use]
    pub const fn settled_body_bytes(&self) -> u64 {
        self.settled_body_bytes
    }

    /// Current locked in-flight payload bytes across active reservations.
    #[must_use]
    pub const fn reserved_inflight_bytes(&self) -> u64 {
        self.reserved_inflight_bytes
    }

    /// Count of currently active (unsettled) reservations.
    #[must_use]
    pub fn active_reservation_count(&self) -> usize {
        self.active_reservations.len()
    }

    /// Record temporary scratch disk writes, peak RSS, and cleanup verification evidence.
    pub fn record_host_footprint(
        &mut self,
        temp_disk_bytes_written: u64,
        peak_rss_kib: Field<u64>,
        cleanup_verified: Field<bool>,
    ) {
        self.temp_disk_bytes_written = temp_disk_bytes_written;
        self.peak_rss_kib = peak_rss_kib;
        self.cleanup_verified = cleanup_verified;
    }

    /// Record optional wire-level byte counters separately from application payload bytes.
    pub fn record_wire_counters(
        &mut self,
        wire_observed_bytes: Field<u64>,
        estimated_overhead_bytes: Field<u64>,
    ) {
        self.wire_observed_bytes = wire_observed_bytes;
        self.estimated_overhead_bytes = estimated_overhead_bytes;
    }

    /// Finalize into a serializable [`ResourceReceipt`], preserving any leaked/unsettled
    /// reservation count and locked bytes for deterministic audit.
    #[must_use]
    pub fn into_receipt(self) -> ResourceReceipt {
        ResourceReceipt {
            body_cap_bytes: self.body_cap_bytes,
            call_cap: self.call_cap,
            wall_deadline_ms: self.wall_deadline_ms,
            settled_body_bytes: self.settled_body_bytes,
            reserved_inflight_bytes: self.reserved_inflight_bytes,
            unsettled_reservations: self.active_reservations.len(),
            dispatched_calls: self.dispatched_calls,
            elapsed_ms: self.elapsed_ms,
            wire_observed_bytes: self.wire_observed_bytes,
            estimated_overhead_bytes: self.estimated_overhead_bytes,
            temp_disk_bytes_written: self.temp_disk_bytes_written,
            peak_rss_kib: self.peak_rss_kib,
            cleanup_verified: self.cleanup_verified,
            stop_reason: self.stop_reason,
        }
    }
}
