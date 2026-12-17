//! Versioned measurement method identifiers and declarative specification registry.
//!
//! ## Architectural Boundary
//! - **Owns**: Stable method identifiers (`MethodId`, e.g., `http.download_goodput.v1`,
//!   `http.loaded_latency.v1`, `youtube.player.v1`, `reddit.public_listing.v1`) and
//!   declarative `MethodSpec` contracts (question answered, target class, required
//!   proof floor, maturity, and explicit non-claims).
//! - **Does not own**: Scheduling loops, provider credentials, CLI flags, or
//!   marketing score weights.

use std::fmt;

use serde::{Deserialize, Serialize};

/// Canonical method IDs shared across Baric, downstream path adapters, and offline conformance suites.
pub mod ids {
    pub const HTTP_PREFIX_TIME_V1: &str = "http.prefix_time.v1";
    pub const HTTP_LENGTH_CHECKED_CALL_V1: &str = "http.length_checked_call.v1";
    pub const HTTP_DOWNLOAD_GOODPUT_V1: &str = "http.download_goodput.v1";
    pub const HTTP_UPLOAD_GOODPUT_V1: &str = "http.upload_goodput.v1";
    pub const HTTP_LOADED_LATENCY_V1: &str = "http.loaded_latency.v1";
    pub const YOUTUBE_WATCH_PAGE_V1: &str = "youtube.watch_page.v1";
    pub const YOUTUBE_PLAYER_V1: &str = "youtube.player.v1";
    pub const YOUTUBE_EMBED_START_V1: &str = "youtube.embed_start.v1";
    pub const REDDIT_ANONYMOUS_JSON_V1: &str = "reddit.anonymous_json.v1";
    pub const REDDIT_PUBLIC_LISTING_V1: &str = "reddit.public_listing.v1";
    pub const API_AUTH_PRECHECK_V1: &str = "api.auth_precheck.v1";
    pub const QUIC_VERSION_NEGOTIATION_V1: &str = "quic.version_negotiation.v1";
    pub const ROUTE_CN_RETURN_HOPS_V1: &str = "route.cn_return_hops.v1";
}

/// Canonical versioned identifier for a measurement or service-capability method.
///
/// A method version pins the question and evidence obligations (for example,
/// `"http.length_checked_call.v1"` vs. `"http.download_goodput.v1"`), independent
/// of crate release numbers and serialized evidence schema versions.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct MethodId(String);

impl MethodId {
    /// Create a [`MethodId`] from a canonical dotted identifier string.
    #[must_use]
    pub fn new(id: impl Into<String>) -> Self {
        Self(id.into())
    }

    /// Borrow the underlying method identifier slice.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for MethodId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl AsRef<str> for MethodId {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl From<&str> for MethodId {
    fn from(value: &str) -> Self {
        Self(value.to_owned())
    }
}

impl From<String> for MethodId {
    fn from(value: String) -> Self {
        Self(value)
    }
}

/// Class of target endpoint against which a method may be executed.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TargetClass {
    /// Owned or explicitly authorized object store / fixture with known digests.
    AuthorizedBulkFixture,
    /// Operator-published static download reference (e.g., OVH Proof, Leaseweb).
    RegionalReferenceFile,
    /// Token-authorized or rate-guarded anycast edge quality endpoint.
    AnycastQualityEndpoint,
    /// Public third-party service endpoint probed with bounded, non-abusive single calls.
    PublicServiceEndpoint,
    /// Outbound UDP 443 RFC 9000 QUIC endpoint.
    QuicUdpEndpoint,
    /// Outbound unprivileged TTL-limited return-route trace anchor.
    RouteTraceAnchor,
    /// External browser session with explicit exit/family traffic attribution.
    AttributedBrowserSession,
}

/// Minimum byte-proof floor required for a method to emit its primary credited output.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RequiredProofFloor {
    /// Protocol-fact or timing method that does not emit a bulk throughput figure.
    ProtocolFactOnly,
    /// Bounded prefix read timing (includes setup when connection reuse is disabled).
    PrefixRead,
    /// Exact payload byte count matched expected length (`200`/`206`), without independent digest.
    LengthMatched,
    /// Exact payload byte count AND independent expected digest matched on download.
    IntegrityVerified,
    /// Bound receiver receipt confirming exact received byte count AND digest on upload.
    ReceiverIntegrityVerified,
}

/// Operational stability tier of a measurement method.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MethodMaturity {
    /// Deterministic wire/math contract over controlled or standard RFC endpoints.
    Stable,
    /// Bounded protocol precheck that narrows failure modes without proving end-user playback.
    Precheck,
    /// Targets an upstream proprietary schema subject to unannounced drift (feature-gated).
    VolatileUpstream,
    /// Evaluates structured evidence supplied by an external runner (e.g., browser harness).
    ExternalEvidence,
}

/// Declarative specification of a single versioned measurement or service-capability method.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MethodSpec {
    pub id: &'static str,
    pub question: &'static str,
    pub target_class: TargetClass,
    pub required_proof: RequiredProofFloor,
    pub maturity: MethodMaturity,
    pub max_response_body_bytes: Option<usize>,
    pub non_claims: &'static [&'static str],
}

const BUILTIN_SPECS: &[MethodSpec] = &[
    MethodSpec {
        id: ids::HTTP_PREFIX_TIME_V1,
        question: "How long does a bounded prefix transfer take (including connection setup when unpooled)?",
        target_class: TargetClass::RegionalReferenceFile,
        required_proof: RequiredProofFloor::PrefixRead,
        maturity: MethodMaturity::Stable,
        max_response_body_bytes: Some(16 * 1024 * 1024),
        non_claims: &[
            "not_sustained_steady_state_goodput",
            "not_integrity_verified_payload",
            "not_upload_or_bidirectional_capacity",
        ],
    },
    MethodSpec {
        id: ids::HTTP_LENGTH_CHECKED_CALL_V1,
        question: "What single-call application rate was achieved for a complete length-matched download without an independent digest?",
        target_class: TargetClass::RegionalReferenceFile,
        required_proof: RequiredProofFloor::LengthMatched,
        maturity: MethodMaturity::Stable,
        max_response_body_bytes: None,
        non_claims: &[
            "not_digest_verified_goodput",
            "not_multi_stream_window_goodput",
        ],
    },
    MethodSpec {
        id: ids::HTTP_DOWNLOAD_GOODPUT_V1,
        question: "What verified inbound payload goodput (decimal Mbps) completed within one shared monotonic window?",
        target_class: TargetClass::AuthorizedBulkFixture,
        required_proof: RequiredProofFloor::IntegrityVerified,
        maturity: MethodMaturity::Stable,
        max_response_body_bytes: None,
        non_claims: &[
            "not_physical_link_ceiling",
            "not_upload_or_duplex_proof",
            "not_packet_mtu_or_ptb_proof",
        ],
    },
    MethodSpec {
        id: ids::HTTP_UPLOAD_GOODPUT_V1,
        question: "What receiver-acknowledged, digest-verified outbound payload goodput (decimal Mbps) completed within one shared monotonic window?",
        target_class: TargetClass::AuthorizedBulkFixture,
        required_proof: RequiredProofFloor::ReceiverIntegrityVerified,
        maturity: MethodMaturity::Stable,
        max_response_body_bytes: Some(64 * 1024),
        non_claims: &[
            "client_socket_write_alone_never_qualifies",
            "not_simultaneous_duplex_proof",
        ],
    },
    MethodSpec {
        id: ids::HTTP_LOADED_LATENCY_V1,
        question: "How do scheduled HTTP probe latencies and adjacent-slot variation behave strictly inside evidenced bulk payload progress?",
        target_class: TargetClass::AuthorizedBulkFixture,
        required_proof: RequiredProofFloor::ProtocolFactOnly,
        maturity: MethodMaturity::Stable,
        max_response_body_bytes: Some(16 * 1024),
        non_claims: &[
            "not_icmp_or_pure_transport_rtt",
            "incomplete_or_dropped_schedule_invalidates_tail_comparison",
        ],
    },
    MethodSpec {
        id: ids::YOUTUBE_WATCH_PAGE_V1,
        question: "Does an anonymous YouTube watch-page fetch encounter an active consent/bot wall or expose an embedded playability OK marker?",
        target_class: TargetClass::PublicServiceEndpoint,
        required_proof: RequiredProofFloor::ProtocolFactOnly,
        maturity: MethodMaturity::Precheck,
        max_response_body_bytes: Some(2 * 1024 * 1024),
        non_claims: &[
            "does_not_prove_embedded_browser_playback",
            "does_not_prove_caption_or_media_segment_delivery",
            "not_ip_reputation_score",
        ],
    },
    MethodSpec {
        id: ids::YOUTUBE_PLAYER_V1,
        question: "What structured playabilityStatus and challenge/restriction signals appear in a bounded YouTube player JSON response?",
        target_class: TargetClass::PublicServiceEndpoint,
        required_proof: RequiredProofFloor::ProtocolFactOnly,
        maturity: MethodMaturity::VolatileUpstream,
        max_response_body_bytes: Some(512 * 1024),
        non_claims: &[
            "does_not_prove_embedded_browser_playback",
            "live_stream_offline_is_not_playable",
            "client_or_potoken_restriction_does_not_prove_ip_cause",
        ],
    },
    MethodSpec {
        id: ids::YOUTUBE_EMBED_START_V1,
        question: "Did a user-initiated embedded public video achieve forward content progress without seeking over an attributed exit and IP family?",
        target_class: TargetClass::AttributedBrowserSession,
        required_proof: RequiredProofFloor::ProtocolFactOnly,
        maturity: MethodMaturity::ExternalEvidence,
        max_response_body_bytes: None,
        non_claims: &[
            "does_not_prove_sustained_long_form_streaming",
            "video_embed_error_101_150_is_not_exit_failure",
        ],
    },
    MethodSpec {
        id: ids::REDDIT_ANONYMOUS_JSON_V1,
        question: "Does an anonymous structured-UA Reddit JSON request return recognized Reddit object metadata (`t5`/`Listing`) or a snooserv block?",
        target_class: TargetClass::PublicServiceEndpoint,
        required_proof: RequiredProofFloor::ProtocolFactOnly,
        maturity: MethodMaturity::Precheck,
        max_response_body_bytes: Some(32 * 1024),
        non_claims: &[
            "t5_metadata_does_not_prove_nonempty_public_listing",
            "not_oauth_authenticated_capability",
        ],
    },
    MethodSpec {
        id: ids::REDDIT_PUBLIC_LISTING_V1,
        question: "Does an anonymous Reddit listing endpoint return a recognized `Listing` JSON document containing at least one child entry?",
        target_class: TargetClass::PublicServiceEndpoint,
        required_proof: RequiredProofFloor::ProtocolFactOnly,
        maturity: MethodMaturity::Precheck,
        max_response_body_bytes: Some(32 * 1024),
        non_claims: &[
            "empty_listing_does_not_satisfy_nonempty_commitment",
            "not_ip_reputation_score",
        ],
    },
    MethodSpec {
        id: ids::API_AUTH_PRECHECK_V1,
        question: "Does an unauthenticated LLM/API endpoint reach the upstream structured authentication gate rather than an edge WAF/Turnstile or regional refusal?",
        target_class: TargetClass::PublicServiceEndpoint,
        required_proof: RequiredProofFloor::ProtocolFactOnly,
        maturity: MethodMaturity::Precheck,
        max_response_body_bytes: Some(16 * 1024),
        non_claims: &[
            "reaching_auth_gate_does_not_prove_account_or_billing_eligibility",
            "does_not_prove_authenticated_inference_completion",
        ],
    },
    MethodSpec {
        id: ids::QUIC_VERSION_NEGOTIATION_V1,
        question: "Does a 1200-byte DF-enforced RFC 9000 grease Initial UDP 443 datagram elicit a valid CID-echoing QUIC v1 Version Negotiation packet?",
        target_class: TargetClass::QuicUdpEndpoint,
        required_proof: RequiredProofFloor::ProtocolFactOnly,
        maturity: MethodMaturity::Stable,
        max_response_body_bytes: Some(1536),
        non_claims: &[
            "quic_reachability_probe_is_not_http3_application_delivery",
            "does_not_prove_sustained_udp_throughput",
        ],
    },
    MethodSpec {
        id: ids::ROUTE_CN_RETURN_HOPS_V1,
        question: "Which carrier backbone tier (e.g. CN2 GIA, CUII 9929, CMIN2) is positively evidenced in return-route TTL hops toward Mainland anchors?",
        target_class: TargetClass::RouteTraceAnchor,
        required_proof: RequiredProofFloor::ProtocolFactOnly,
        maturity: MethodMaturity::Precheck,
        max_response_body_bytes: None,
        non_claims: &[
            "filtered_icmp_hops_yield_unknown_not_degraded_tier",
            "return_route_does_not_prove_forward_route_symmetry",
        ],
    },
];

/// Return all built-in declarative [`MethodSpec`] definitions.
#[must_use]
pub const fn builtin_method_specs() -> &'static [MethodSpec] {
    BUILTIN_SPECS
}

/// Look up a built-in [`MethodSpec`] by its canonical dotted method identifier.
#[must_use]
pub fn lookup_method_spec(method_id: &str) -> Option<&'static MethodSpec> {
    BUILTIN_SPECS.iter().find(|spec| spec.id == method_id)
}
