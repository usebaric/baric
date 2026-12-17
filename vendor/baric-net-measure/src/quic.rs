//! Pure Sans-I/O RFC 9000 `1200`-byte QUIC grease Initial datagram builder and Version Negotiation classifier.
//!
//! ## Architectural Boundary
//! - **Owns**: Constructing deterministic `1200`-byte RFC 9000 §6 / §14.1 grease (`0x0a0a0a0a`)
//!   Initial UDP datagrams and validating CID-echoing Version Negotiation replies
//!   (`quic.version_negotiation.v1`) over zero-copy [`QuicUdpObservationRef`] or owned
//!   [`QuicUdpObservation`] records.
//! - **Does not own**: Opening UDP sockets, setting `IP_PMTUDISC_DO` / `IPV6_PMTUDISC_DO`, or
//!   claiming HTTP/3 application-layer payload delivery (`h3-probe-is-not-h3-delivery`).

use serde::{Deserialize, Serialize};

use crate::evidence::{
    ExecutionScope, ExecutionState, FailureLayer, Field, IpFamily, ReasonCode, TransportOutcome,
};

/// Minimum UDP payload size (`1200` bytes) mandated by RFC 9000 §14.1 for QUIC Initial datagrams.
pub const QUIC_RFC9000_MIN_INITIAL_DATAGRAM_BYTES: usize = 1200;

/// Build a `1200`-byte RFC 9000 §6 / §14.1 QUIC Long Header packet using reserved IETF grease
/// version `0x0a0a0a0a`, eliciting an immediate RFC 9000 Version Negotiation packet echoing
/// `scid` and `dcid` from any compliant QUIC server.
#[must_use]
pub fn build_rfc9000_quic_grease_initial_1200(
    dcid: [u8; 8],
    scid: [u8; 8],
) -> [u8; QUIC_RFC9000_MIN_INITIAL_DATAGRAM_BYTES] {
    let mut pkt = [0_u8; QUIC_RFC9000_MIN_INITIAL_DATAGRAM_BYTES];
    // Long Header Form (1) | Fixed Bit (1) | Initial Type (00)
    pkt[0] = 0xc0;
    // Reserved IETF grease version 0x0a0a0a0a
    pkt[1..5].copy_from_slice(&0x0a0a_0a0a_u32.to_be_bytes());
    pkt[5] = 8;
    pkt[6..14].copy_from_slice(&dcid);
    pkt[14] = 8;
    pkt[15..23].copy_from_slice(&scid);
    // Token Length = 0 (1-byte varint), Packet Length = remaining bytes (2-byte varint `0x4000 | rem`)
    pkt[23] = 0x00;
    let rem_len = (QUIC_RFC9000_MIN_INITIAL_DATAGRAM_BYTES - 26) as u16;
    let varint_len = 0x4000_u16 | rem_len;
    pkt[24..26].copy_from_slice(&varint_len.to_be_bytes());

    let mut state =
        u64::from_le_bytes(dcid) ^ u64::from_le_bytes(scid).rotate_left(17) ^ 0x9E37_79B9_7F4A_7C15;
    for byte in &mut pkt[26..] {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        *byte = (state & 0xFF) as u8;
    }
    pkt
}

/// Zero-copy borrowed UDP 443 QUIC Version Negotiation probe observation.
///
/// Requires an explicit [`ExecutionScope`] and [`IpFamily`] at construction and borrows CID and
/// datagram buffers directly without heap allocation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuicUdpObservationRef<'a> {
    execution: ExecutionState,
    scope: &'a ExecutionScope,
    family: IpFamily,
    datagram_size_sent: usize,
    df_enforced: Option<bool>,
    sent_dcid: &'a [u8],
    sent_scid: &'a [u8],
    response_bytes: &'a [u8],
    transport: TransportOutcome,
    rtt_us: Option<u64>,
}

impl<'a> QuicUdpObservationRef<'a> {
    /// Construct a completed QUIC UDP datagram exchange borrowing stack/socket buffers.
    #[must_use]
    pub const fn completed_datagram(
        scope: &'a ExecutionScope,
        family: IpFamily,
        datagram_size_sent: usize,
        df_enforced: Option<bool>,
        sent_dcid: &'a [u8],
        sent_scid: &'a [u8],
        response_bytes: &'a [u8],
    ) -> Self {
        Self {
            execution: ExecutionState::Completed,
            scope,
            family,
            datagram_size_sent,
            df_enforced,
            sent_dcid,
            sent_scid,
            response_bytes,
            transport: TransportOutcome::Connected,
            rtt_us: None,
        }
    }

    /// Construct a `NotRun` QUIC observation with explicit [`ExecutionScope`] and [`ReasonCode`].
    #[must_use]
    pub fn not_run(
        scope: &'a ExecutionScope,
        family: IpFamily,
        reason: impl Into<ReasonCode>,
    ) -> Self {
        let code = reason.into();
        let detail = code.as_str().to_owned();
        Self {
            execution: ExecutionState::NotRun { reason: code },
            scope,
            family,
            datagram_size_sent: 0,
            df_enforced: None,
            sent_dcid: &[],
            sent_scid: &[],
            response_bytes: &[],
            transport: TransportOutcome::Unreachable {
                layer: FailureLayer::Preflight,
                detail,
            },
            rtt_us: None,
        }
    }

    /// Construct a failed QUIC UDP exchange (timeout, ICMP refusal, or local `EMSGSIZE` MTU failure).
    #[must_use]
    pub fn transport_failed(
        scope: &'a ExecutionScope,
        family: IpFamily,
        datagram_size_sent: usize,
        df_enforced: Option<bool>,
        transport: TransportOutcome,
    ) -> Self {
        let code = match &transport {
            TransportOutcome::Connected => ReasonCode::TransportIncomplete,
            other => other.failure_reason_code(),
        };
        Self {
            execution: ExecutionState::Interrupted { reason: code },
            scope,
            family,
            datagram_size_sent,
            df_enforced,
            sent_dcid: &[],
            sent_scid: &[],
            response_bytes: &[],
            transport,
            rtt_us: None,
        }
    }

    #[must_use]
    pub const fn with_rtt_us(mut self, rtt_us: Option<u64>) -> Self {
        self.rtt_us = rtt_us;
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
    pub const fn family(&self) -> IpFamily {
        self.family
    }

    #[must_use]
    pub const fn datagram_size_sent(&self) -> usize {
        self.datagram_size_sent
    }

    #[must_use]
    pub const fn df_enforced(&self) -> Option<bool> {
        self.df_enforced
    }

    #[must_use]
    pub const fn sent_dcid(&self) -> &'a [u8] {
        self.sent_dcid
    }

    #[must_use]
    pub const fn sent_scid(&self) -> &'a [u8] {
        self.sent_scid
    }

    #[must_use]
    pub const fn response_bytes(&self) -> &'a [u8] {
        self.response_bytes
    }

    #[must_use]
    pub const fn transport(&self) -> &TransportOutcome {
        &self.transport
    }

    #[must_use]
    pub const fn rtt_us(&self) -> Option<u64> {
        self.rtt_us
    }

    #[must_use]
    pub fn to_owned_observation(&self) -> QuicUdpObservation {
        QuicUdpObservation::from_ref(self)
    }
}

/// Owned, persistable Sans-I/O observation captured from a UDP 443 QUIC Version Negotiation probe.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuicUdpObservation {
    pub execution: ExecutionState,
    pub scope: ExecutionScope,
    pub family: IpFamily,
    pub datagram_size_sent: usize,
    /// Whether `IP_PMTUDISC_DO` / `IPV6_PMTUDISC_DO` (`DON'T FRAGMENT`) was verified on the socket.
    pub df_enforced: Option<bool>,
    pub sent_dcid: Vec<u8>,
    pub sent_scid: Vec<u8>,
    pub response_bytes: Vec<u8>,
    pub transport: TransportOutcome,
    pub rtt_us: Option<u64>,
}

impl QuicUdpObservation {
    /// Materialize an owned [`QuicUdpObservation`] from a borrowed [`QuicUdpObservationRef`].
    #[must_use]
    pub fn from_ref(obs: &QuicUdpObservationRef<'_>) -> Self {
        Self {
            execution: obs.execution().clone(),
            scope: obs.scope().clone(),
            family: obs.family(),
            datagram_size_sent: obs.datagram_size_sent(),
            df_enforced: obs.df_enforced(),
            sent_dcid: obs.sent_dcid().to_vec(),
            sent_scid: obs.sent_scid().to_vec(),
            response_bytes: obs.response_bytes().to_vec(),
            transport: obs.transport().clone(),
            rtt_us: obs.rtt_us(),
        }
    }

    /// Borrow a zero-copy [`QuicUdpObservationRef`] view over this owned record.
    #[must_use]
    pub fn as_ref(&self) -> QuicUdpObservationRef<'_> {
        QuicUdpObservationRef {
            execution: self.execution.clone(),
            scope: &self.scope,
            family: self.family,
            datagram_size_sent: self.datagram_size_sent,
            df_enforced: self.df_enforced,
            sent_dcid: self.sent_dcid.as_slice(),
            sent_scid: self.sent_scid.as_slice(),
            response_bytes: self.response_bytes.as_slice(),
            transport: self.transport.clone(),
            rtt_us: self.rtt_us,
        }
    }
}

/// Conversion trait allowing [`extract_quic_version_negotiation_facts`] to accept either
/// [`QuicUdpObservationRef`] or [`QuicUdpObservation`].
pub trait AsQuicUdpObservation {
    fn as_quic_observation(&self) -> QuicUdpObservationRef<'_>;
}

impl<'a> AsQuicUdpObservation for QuicUdpObservationRef<'a> {
    fn as_quic_observation(&self) -> QuicUdpObservationRef<'_> {
        self.clone()
    }
}

impl<'a> AsQuicUdpObservation for &QuicUdpObservationRef<'a> {
    fn as_quic_observation(&self) -> QuicUdpObservationRef<'_> {
        (*self).clone()
    }
}

impl AsQuicUdpObservation for QuicUdpObservation {
    fn as_quic_observation(&self) -> QuicUdpObservationRef<'_> {
        self.as_ref()
    }
}

impl AsQuicUdpObservation for &QuicUdpObservation {
    fn as_quic_observation(&self) -> QuicUdpObservationRef<'_> {
        (*self).as_ref()
    }
}

/// Multi-fact extraction output for `quic.version_negotiation.v1`.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuicVersionNegotiationFacts {
    pub execution: ExecutionState,
    pub quic_v1_supported: Field<bool>,
    pub quic_v2_supported: Field<bool>,
    pub pmtu_1200_df_verified: Field<bool>,
    pub local_mtu_insufficient: Field<bool>,
    pub udp_blocked_or_refused: Field<bool>,
    /// A UDP 443 QUIC Version Negotiation reply never proves HTTP/3 application payload delivery.
    pub http3_application_delivery: Field<bool>,
    pub reason: Option<ReasonCode>,
}

/// Classify a bounded RFC 9000 UDP 443 QUIC Version Negotiation probe observation.
#[must_use]
pub fn extract_quic_version_negotiation_facts<O: AsQuicUdpObservation>(
    observation: O,
) -> QuicVersionNegotiationFacts {
    let obs = observation.as_quic_observation();
    let h3_delivery_unsupported = Field::unsupported(ReasonCode::QuicVnProbeIsNotH3Delivery);

    if let ExecutionState::NotRun { reason } = obs.execution() {
        let code = reason.clone();
        return QuicVersionNegotiationFacts {
            execution: obs.execution().clone(),
            quic_v1_supported: Field::not_run(code.clone()),
            quic_v2_supported: Field::not_run(code.clone()),
            pmtu_1200_df_verified: Field::not_run(code.clone()),
            local_mtu_insufficient: Field::not_run(code.clone()),
            udp_blocked_or_refused: Field::not_run(code.clone()),
            http3_application_delivery: h3_delivery_unsupported,
            reason: Some(code),
        };
    }

    if obs.response_bytes().is_empty() {
        return match obs.transport() {
            TransportOutcome::MtuExceeded { .. } => QuicVersionNegotiationFacts {
                execution: obs.execution().clone(),
                quic_v1_supported: Field::insufficient_evidence(ReasonCode::LocalMtuLt1200),
                quic_v2_supported: Field::insufficient_evidence(ReasonCode::LocalMtuLt1200),
                pmtu_1200_df_verified: Field::observed(false),
                local_mtu_insufficient: Field::observed(true),
                udp_blocked_or_refused: Field::observed(false),
                http3_application_delivery: h3_delivery_unsupported,
                reason: Some(ReasonCode::MtuExceeded),
            },
            TransportOutcome::Refused { .. } => QuicVersionNegotiationFacts {
                execution: obs.execution().clone(),
                quic_v1_supported: Field::insufficient_evidence(ReasonCode::Udp443Refused),
                quic_v2_supported: Field::insufficient_evidence(ReasonCode::Udp443Refused),
                pmtu_1200_df_verified: Field::insufficient_evidence(ReasonCode::Udp443Refused),
                local_mtu_insufficient: Field::observed(false),
                udp_blocked_or_refused: Field::observed(true),
                http3_application_delivery: h3_delivery_unsupported,
                reason: Some(ReasonCode::Udp443Refused),
            },
            TransportOutcome::Timeout { .. } => QuicVersionNegotiationFacts {
                execution: obs.execution().clone(),
                quic_v1_supported: Field::insufficient_evidence(ReasonCode::Udp443Timeout),
                quic_v2_supported: Field::insufficient_evidence(ReasonCode::Udp443Timeout),
                pmtu_1200_df_verified: Field::insufficient_evidence(ReasonCode::Udp443Timeout),
                local_mtu_insufficient: Field::unknown(ReasonCode::NotEstablished),
                udp_blocked_or_refused: Field::unknown(ReasonCode::TimeoutVsBlackholeAmbiguous),
                http3_application_delivery: h3_delivery_unsupported,
                reason: Some(ReasonCode::Udp443Timeout),
            },
            TransportOutcome::Unreachable { .. } | TransportOutcome::Connected => {
                QuicVersionNegotiationFacts {
                    execution: obs.execution().clone(),
                    quic_v1_supported: Field::insufficient_evidence(ReasonCode::Unreachable),
                    quic_v2_supported: Field::insufficient_evidence(ReasonCode::Unreachable),
                    pmtu_1200_df_verified: Field::insufficient_evidence(ReasonCode::Unreachable),
                    local_mtu_insufficient: Field::unknown(ReasonCode::Unreachable),
                    udp_blocked_or_refused: Field::unknown(ReasonCode::Unreachable),
                    http3_application_delivery: h3_delivery_unsupported,
                    reason: Some(ReasonCode::Unreachable),
                }
            }
        };
    }

    let pkt = obs.response_bytes();
    if pkt.len() < 11 || (pkt[0] & 0x80) == 0 {
        return malformed_quic_facts(obs.execution(), ReasonCode::InvalidQuicLongHeader);
    }

    let version = u32::from_be_bytes([pkt[1], pkt[2], pkt[3], pkt[4]]);
    let dcil = usize::from(pkt[5]);
    let Some(dcid_end) = 6_usize.checked_add(dcil) else {
        return malformed_quic_facts(obs.execution(), ReasonCode::TruncatedDcid);
    };
    let Some(echoed_dcid) = pkt.get(6..dcid_end) else {
        return malformed_quic_facts(obs.execution(), ReasonCode::TruncatedDcid);
    };
    if echoed_dcid != obs.sent_scid() {
        return malformed_quic_facts(obs.execution(), ReasonCode::DcidEchoMismatch);
    }

    let pmtu_field = if obs.datagram_size_sent() >= QUIC_RFC9000_MIN_INITIAL_DATAGRAM_BYTES {
        match obs.df_enforced() {
            Some(true) => Field::observed(true),
            Some(false) => Field::insufficient_evidence(ReasonCode::DfNotEnforced),
            None => Field::insufficient_evidence(ReasonCode::DfStateUnrecorded),
        }
    } else {
        Field::insufficient_evidence(ReasonCode::DatagramSmallerThan1200)
    };

    if version != 0x0000_0000 {
        return malformed_quic_facts(obs.execution(), ReasonCode::UnexpectedQuicVersion);
    }

    let Some(&scil_byte) = pkt.get(dcid_end) else {
        return malformed_quic_facts(obs.execution(), ReasonCode::TruncatedScid);
    };
    let scil = usize::from(scil_byte);
    let Some(scid_start) = dcid_end.checked_add(1) else {
        return malformed_quic_facts(obs.execution(), ReasonCode::TruncatedScid);
    };
    let Some(ver_start) = scid_start.checked_add(scil) else {
        return malformed_quic_facts(obs.execution(), ReasonCode::TruncatedScid);
    };
    let Some(echoed_scid) = pkt.get(scid_start..ver_start) else {
        return malformed_quic_facts(obs.execution(), ReasonCode::TruncatedScid);
    };
    if echoed_scid != obs.sent_dcid() {
        return malformed_quic_facts(obs.execution(), ReasonCode::ScidEchoMismatch);
    }

    let Some(ver_bytes) = pkt.get(ver_start..) else {
        return malformed_quic_facts(obs.execution(), ReasonCode::MissingVersionList);
    };
    if ver_bytes.len() < 4 || !ver_bytes.len().is_multiple_of(4) {
        return malformed_quic_facts(obs.execution(), ReasonCode::MalformedVersionListLength);
    }

    let mut has_v1 = false;
    let mut has_v2 = false;
    for &chunk in ver_bytes.as_chunks::<4>().0 {
        let v = u32::from_be_bytes(chunk);
        if v == 0x0000_0001 {
            has_v1 = true;
        } else if v == 0x6b33_43cf {
            has_v2 = true;
        }
    }

    if !has_v1 {
        return malformed_quic_facts(obs.execution(), ReasonCode::QuicV1OmittedInVn);
    }

    QuicVersionNegotiationFacts {
        execution: obs.execution().clone(),
        quic_v1_supported: Field::observed(true),
        quic_v2_supported: Field::observed(has_v2),
        pmtu_1200_df_verified: pmtu_field,
        local_mtu_insufficient: Field::observed(false),
        udp_blocked_or_refused: Field::observed(false),
        http3_application_delivery: h3_delivery_unsupported,
        reason: None,
    }
}

fn malformed_quic_facts(
    execution: &ExecutionState,
    reason: ReasonCode,
) -> QuicVersionNegotiationFacts {
    QuicVersionNegotiationFacts {
        execution: execution.clone(),
        quic_v1_supported: Field::insufficient_evidence(reason.clone()),
        quic_v2_supported: Field::insufficient_evidence(reason.clone()),
        pmtu_1200_df_verified: Field::insufficient_evidence(reason.clone()),
        local_mtu_insufficient: Field::observed(false),
        udp_blocked_or_refused: Field::unknown(reason.clone()),
        http3_application_delivery: Field::unsupported(ReasonCode::QuicVnProbeIsNotH3Delivery),
        reason: Some(reason),
    }
}
