use crate::{Finding, FindingSeverity, TriState};
use baric_net_measure::{
    BodyCoverage as NmBodyCoverage, ExecutionScope as NmExecutionScope,
    FailureLayer as NmFailureLayer, Field as NmField, HttpHeadersRef as NmHttpHeadersRef,
    HttpObservationRef as NmHttpObservationRef, IpFamily as NmIpFamily, ReasonCode as NmReasonCode,
    TransportOutcome as NmTransportOutcome,
    quic::{
        QuicUdpObservationRef as NmQuicUdpObservationRef,
        build_rfc9000_quic_grease_initial_1200 as nm_build_quic_grease_1200,
        extract_quic_version_negotiation_facts,
    },
    route::{
        CnCarrier as NmCnCarrier, CnRouteTier as NmCnRouteTier, RouteHopSample as NmRouteHopSample,
        classify_cn_return_route_hops,
    },
    service::{
        ApiEndpointFamily, ApiPrecheckSignal, YoutubePlayerPrecheck, YoutubePlayerStatus,
        extract_api_auth_precheck_facts, extract_reddit_json_facts, extract_youtube_player_facts,
    },
};

const HOST_DIRECT_SCOPE: NmExecutionScope = NmExecutionScope::HostDirect;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IpFamily {
    Ipv4,
    Ipv6,
}

impl IpFamily {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Ipv4 => "ipv4",
            Self::Ipv6 => "ipv6",
        }
    }
}

/// Pure Zero-IO HTTP wire observation captured from a single bounded probe request.
///
/// `body_coverage` and `body_interrupted` are derived strictly from the bounded wire reader's
/// EOF, read-cap (`max_bytes + 1`), and `io::Error` outcomes—never reverse-inferred from whether
/// `serde_json` succeeded or failed.
/// Redacted, non-payload protocol evidence metadata persisted alongside [`FamilyEndpointProbe`] (`F10`, `F14`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EndpointProbeEvidenceV1 {
    pub method_id: String,
    pub rule_version: String,
    pub execution_phase: String,
    pub body_coverage: NmBodyCoverage,
    pub body_interrupted: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub matched_structure: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason_code: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WireHttpObservation {
    pub status_code: Option<u16>,
    pub content_type: Option<String>,
    pub server_header: Option<String>,
    pub ratelimit_remaining: Option<String>,
    pub body_snippet: String,
    pub transport_error: Option<String>,
    /// Response header arrival latency (or legacy single-phase latency).
    pub latency_us: Option<u64>,
    /// Explicit response-header arrival latency (`F14`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub header_latency_us: Option<u64>,
    /// Bounded response-body read completion latency (`F14`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub total_body_latency_us: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body_coverage: Option<NmBodyCoverage>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub body_interrupted: bool,
}

impl WireHttpObservation {
    /// Body coverage is determined strictly by the wire reader (`EOF` vs `max_bytes + 1` cap vs `io::Error`),
    /// never guessed as `Complete` from a short string length when `body_coverage` was omitted (`F10`).
    #[must_use]
    pub fn effective_body_coverage(&self) -> NmBodyCoverage {
        self.body_coverage.unwrap_or(NmBodyCoverage::Unknown)
    }

    #[must_use]
    pub fn build_redacted_evidence(
        &self,
        method_id: &str,
        matched_structure: Vec<String>,
        reason_code: Option<String>,
    ) -> EndpointProbeEvidenceV1 {
        let phase = if self.status_code.is_none() {
            "transport_connect"
        } else if self.body_interrupted {
            "body_read_interrupted"
        } else {
            "http_response_completed"
        };
        EndpointProbeEvidenceV1 {
            method_id: method_id.to_string(),
            rule_version: "baric-net-measure/0.1.0-alpha.7".to_string(),
            execution_phase: phase.to_string(),
            body_coverage: self.effective_body_coverage(),
            body_interrupted: self.body_interrupted,
            matched_structure,
            reason_code,
        }
    }

    fn as_net_measure_ref(&self) -> NmHttpObservationRef<'_> {
        match self.status_code {
            Some(code) => {
                let coverage = self.effective_body_coverage();
                let base = if self.body_interrupted {
                    NmHttpObservationRef::interrupted_response(
                        &HOST_DIRECT_SCOPE,
                        code,
                        self.body_snippet.as_bytes(),
                        coverage,
                        NmReasonCode::IncompleteInput,
                    )
                } else {
                    NmHttpObservationRef::completed(
                        &HOST_DIRECT_SCOPE,
                        code,
                        self.body_snippet.as_bytes(),
                        coverage,
                    )
                };
                base.with_headers(
                    NmHttpHeadersRef::new()
                        .with_content_type(self.content_type.as_deref())
                        .with_server(self.server_header.as_deref())
                        .with_ratelimit_remaining(self.ratelimit_remaining.as_deref()),
                )
                .with_duration_us(self.latency_us)
            }
            None => NmHttpObservationRef::transport_failed(
                &HOST_DIRECT_SCOPE,
                NmTransportOutcome::Unreachable {
                    layer: NmFailureLayer::Unknown,
                    detail: self
                        .transport_error
                        .clone()
                        .unwrap_or_else(|| "no HTTP status received".to_string()),
                },
            ),
        }
    }
}

/// Protocol-accurate Reddit anonymous JSON/RSS accessibility verdict (`snooserv` edge aware, `F10`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum RedditAnonVerdict {
    /// Complete `HTTP 200` + `application/json` + verified Reddit subreddit metadata (`kind: "t5"`)
    /// or non-empty `Listing` (`children.len() > 0`).
    AllowedAnonymousJson,
    /// Complete `HTTP 200` + `application/json` + valid `Listing` whose `children` array is empty (`[]`).
    AllowedEmptyListingJson,
    /// `HTTP 403` HTML block from `snooserv` ("You've been blocked by network security" /
    /// "whoa there, pardner"); requires Reddit OAuth2 token or alternate IP family.
    BlockedNetworkSecurityOAuthRequired { edge_hint: String },
    /// `HTTP 429` or `x-ratelimit-remaining == 0` on non-200 response.
    RateLimited,
    /// Truncated `PrefixOnly`, `Unknown` body coverage, or mid-body `Interrupted` read (`F10`).
    IncompleteResponse { status_code: u16, detail: String },
    /// Non-JSON `200` interstitial/login wall, application-level `403` JSON error, or `5xx`.
    UnexpectedResponse { status_code: u16, detail: String },
    /// DNS, TCP connect, or TLS handshake failure on this address family.
    Unreachable { reason: String },
}

impl RedditAnonVerdict {
    pub fn badge(&self) -> &'static str {
        match self {
            Self::AllowedAnonymousJson => "ALLOWED_ANON_JSON",
            Self::AllowedEmptyListingJson => "ALLOWED_EMPTY_LISTING_JSON",
            Self::BlockedNetworkSecurityOAuthRequired { .. } => "BLOCKED_SNOOSERV_OAUTH_REQ",
            Self::RateLimited => "RATE_LIMITED",
            Self::IncompleteResponse { .. } => "INCOMPLETE_RESPONSE",
            Self::UnexpectedResponse { .. } => "UNEXPECTED_RESPONSE",
            Self::Unreachable { .. } => "UNREACHABLE",
        }
    }

    #[must_use]
    pub fn is_allowed(&self) -> bool {
        matches!(
            self,
            Self::AllowedAnonymousJson | Self::AllowedEmptyListingJson
        )
    }
}

/// Classifies a single unauthenticated Reddit `.json` probe strictly from complete wire evidence (`F10`).
/// Truncated `PrefixOnly` or `Unknown`-coverage JSON prefixes are never upgraded to `AllowedAnonymousJson`.
pub fn classify_reddit_anon_http(obs: &WireHttpObservation) -> RedditAnonVerdict {
    let Some(status) = obs.status_code else {
        return RedditAnonVerdict::Unreachable {
            reason: obs
                .transport_error
                .clone()
                .unwrap_or_else(|| "no HTTP status received".to_string()),
        };
    };

    let facts = extract_reddit_json_facts(obs.as_net_measure_ref());
    if facts.rate_limited.as_observed() == Some(&true) {
        return RedditAnonVerdict::RateLimited;
    }

    if status == 403 {
        if facts.reason.as_deref() == Some("application_json_403") {
            return RedditAnonVerdict::UnexpectedResponse {
                status_code: 403,
                detail: "application-level Reddit JSON 403 (target subreddit private/quarantined, not ASN block)"
                    .to_string(),
            };
        }
        if facts.network_refusal.as_observed() == Some(&true) {
            let body_lower = obs.body_snippet.to_ascii_lowercase();
            let edge_hint = if body_lower.contains("blocked by network security") {
                "snooserv 403: blocked by network security".to_string()
            } else if body_lower.contains("whoa there, pardner") {
                "snooserv 403: network policy block".to_string()
            } else {
                "snooserv 403: anonymous datacenter ASN blocked".to_string()
            };
            return RedditAnonVerdict::BlockedNetworkSecurityOAuthRequired { edge_hint };
        }
    }

    if obs.body_interrupted
        || facts.reason.as_deref() == Some("incomplete_input")
        || (status == 200 && obs.effective_body_coverage() != NmBodyCoverage::Complete)
    {
        return RedditAnonVerdict::IncompleteResponse {
            status_code: status,
            detail: format!(
                "HTTP {status} Reddit body coverage={:?} interrupted={} cannot verify complete root JSON schema",
                obs.effective_body_coverage(),
                obs.body_interrupted
            ),
        };
    }

    if facts.recognized_listing.as_observed() == Some(&true) {
        if facts.nonempty_listing.as_observed() == Some(&false) {
            return RedditAnonVerdict::AllowedEmptyListingJson;
        }
        if facts.nonempty_listing.as_observed() == Some(&true) {
            return RedditAnonVerdict::AllowedAnonymousJson;
        }
    }
    if facts.recognized_metadata.as_observed() == Some(&true) {
        return RedditAnonVerdict::AllowedAnonymousJson;
    }

    if status == 200 {
        return RedditAnonVerdict::UnexpectedResponse {
            status_code: 200,
            detail: format!(
                "HTTP 200 did not return valid Reddit JSON (content_type='{}')",
                obs.content_type.as_deref().unwrap_or("missing")
            ),
        };
    }

    RedditAnonVerdict::UnexpectedResponse {
        status_code: status,
        detail: format!(
            "HTTP {status} (content_type='{}', server='{}')",
            obs.content_type.as_deref().unwrap_or("unknown"),
            obs.server_header.as_deref().unwrap_or("unknown")
        ),
    }
}

/// Zero-API-key Google Gemini API (`generativelanguage.googleapis.com`) unauthenticated precheck verdict (`F09`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum GeminiApiVerdict {
    /// Structured Google RPC `HTTP 401/403` missing-API-key error reached upstream auth gate;
    /// regional eligibility, account billing status, and model execution remain unverified without credentials (`F09`).
    AuthGateReachedRegionUnverified,
    /// Legacy or positive `HTTP 200` region-verified variant retained for historical deserialization compatibility.
    RegionSupported,
    /// `HTTP 400 FAILED_PRECONDITION`: `"User location is not supported for the API use without a billing account linked."`
    PaidBillingRequiredRegion,
    /// `HTTP 400 FAILED_PRECONDITION`: `"User location is not supported for the API use."`
    UnsupportedRegionOrFlaggedIp,
    /// `HTTP 429` shared-IP or edge rate limiting (`F09`).
    RateLimited,
    /// Competing auth and regional/policy signals observed in the same response (`F09`).
    ConflictingEvidence { status_code: u16, detail: String },
    /// Truncated `PrefixOnly` or `Unknown` body coverage could not establish complete error JSON (`F09`).
    InsufficientEvidence { status_code: u16, detail: String },
    /// Mid-body stream read interruption (`F09`).
    InterruptedResponse { status_code: u16, detail: String },
    /// Middlebox HTML interception, corporate proxy error, wrong JSON root shape, or `5xx`.
    UnexpectedResponse { status_code: u16, detail: String },
    /// DNS, TCP connect, or TLS failure.
    Unreachable { reason: String },
}

impl GeminiApiVerdict {
    pub fn badge(&self) -> &'static str {
        match self {
            Self::AuthGateReachedRegionUnverified => "AUTH_GATE_REACHED",
            Self::RegionSupported => "REGION_SUPPORTED",
            Self::PaidBillingRequiredRegion => "PAID_BILLING_ONLY_REGION",
            Self::UnsupportedRegionOrFlaggedIp => "UNSUPPORTED_GEO_OR_IP",
            Self::RateLimited => "RATE_LIMITED_429",
            Self::ConflictingEvidence { .. } => "CONFLICTING_EVIDENCE",
            Self::InsufficientEvidence { .. } => "INSUFFICIENT_EVIDENCE",
            Self::InterruptedResponse { .. } => "INTERRUPTED_RESPONSE",
            Self::UnexpectedResponse { .. } => "UNEXPECTED_RESPONSE",
            Self::Unreachable { .. } => "UNREACHABLE",
        }
    }

    #[must_use]
    pub fn reached_auth_or_ok(&self) -> bool {
        matches!(
            self,
            Self::AuthGateReachedRegionUnverified | Self::RegionSupported
        )
    }
}

/// Classifies an unauthenticated `GET /v1beta/models` response from `generativelanguage.googleapis.com` (`F09`).
/// Preserves conflicting, interrupted, incomplete, rate-limited, and unexpected-representation signals
/// before mapping `AuthenticationGateReached` (`AUTH_GATE_REACHED`).
pub fn classify_gemini_api_http(obs: &WireHttpObservation) -> GeminiApiVerdict {
    let Some(status) = obs.status_code else {
        return GeminiApiVerdict::Unreachable {
            reason: obs
                .transport_error
                .clone()
                .unwrap_or_else(|| "no HTTP status received".to_string()),
        };
    };

    let facts =
        extract_api_auth_precheck_facts(ApiEndpointFamily::GoogleGemini, obs.as_net_measure_ref());
    if facts.signal.is_conflicting_evidence() || !facts.conflicts.is_empty() {
        let detail = facts
            .conflicts
            .iter()
            .map(|c| c.detail.as_str())
            .collect::<Vec<_>>()
            .join("; ");
        return GeminiApiVerdict::ConflictingEvidence {
            status_code: status,
            detail: if detail.is_empty() {
                format!("HTTP {status} carried competing Gemini API precheck signals")
            } else {
                detail
            },
        };
    }
    if obs.body_interrupted {
        return GeminiApiVerdict::InterruptedResponse {
            status_code: status,
            detail: format!("HTTP {status} response stream interrupted before EOF"),
        };
    }
    if facts.signal.reason_code() == Some(&NmReasonCode::IncompleteInput) {
        return GeminiApiVerdict::InsufficientEvidence {
            status_code: status,
            detail: format!(
                "HTTP {status} body coverage={:?} insufficient to verify root Google RPC JSON error schema",
                obs.effective_body_coverage()
            ),
        };
    }

    match facts.signal.as_observed() {
        Some(ApiPrecheckSignal::PaidBillingPreconditionRequired) => {
            GeminiApiVerdict::PaidBillingRequiredRegion
        }
        Some(ApiPrecheckSignal::ExplicitPolicyOrRegionRefusal) => {
            GeminiApiVerdict::UnsupportedRegionOrFlaggedIp
        }
        Some(ApiPrecheckSignal::RateLimited) => GeminiApiVerdict::RateLimited,
        Some(ApiPrecheckSignal::AuthenticationGateReached) => {
            if status == 200 {
                GeminiApiVerdict::RegionSupported
            } else {
                GeminiApiVerdict::AuthGateReachedRegionUnverified
            }
        }
        _ => GeminiApiVerdict::UnexpectedResponse {
            status_code: status,
            detail: format!(
                "HTTP {status} (content_type='{}')",
                obs.content_type.as_deref().unwrap_or("unknown")
            ),
        },
    }
}

/// Track A: Zero-credential AI Coding Agent & LLM API egress precheck verdict (`F09`) covering
/// `api.openai.com`, `chatgpt.com` (`codex` OAuth backend), and `api.anthropic.com` (`Claude Code`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum AiApiEgressVerdict {
    /// Upstream API authentication gate reached cleanly (`HTTP 401`/`403` structured auth error JSON);
    /// account eligibility, billing, and authenticated model execution remain unverified without credentials (`F09`).
    ApiReachableAuthRequired,
    /// Cloudflare Turnstile / Managed Challenge or WAF HTML block (`HTTP 403` HTML `Just a moment...`,
    /// `challenge-platform`, `_cf_chl_opt`, or `Attention Required`).
    CloudflareChallengeOrWafBlock { detail: String },
    /// Explicit provider regional or datacenter-ISP block (`unsupported_country_region_territory`,
    /// Anthropic `Request not allowed`, or ChatGPT disallowed VPN/ISP notice).
    GeoOrAsnRestricted { detail: String },
    /// `HTTP 429` shared-IP rate limiting at the API edge.
    RateLimited,
    /// Competing auth and regional/policy signals observed in the same response (`F09`).
    ConflictingEvidence { status_code: u16, detail: String },
    /// Truncated `PrefixOnly` or `Unknown` body coverage could not establish complete error JSON (`F09`).
    InsufficientEvidence { status_code: u16, detail: String },
    /// Mid-body stream read interruption (`F09`).
    InterruptedResponse { status_code: u16, detail: String },
    /// Middlebox proxy HTML interception, wrong JSON root shape, or `5xx` upstream failure.
    UnexpectedResponse { status_code: u16, detail: String },
    /// DNS, TCP connect, or TLS failure on this IP family.
    Unreachable { reason: String },
}

impl AiApiEgressVerdict {
    pub fn badge(&self) -> &'static str {
        match self {
            Self::ApiReachableAuthRequired => "AUTH_GATE_REACHED",
            Self::CloudflareChallengeOrWafBlock { .. } => "CF_CHALLENGE_403_WALL",
            Self::GeoOrAsnRestricted { .. } => "GEO_OR_ASN_BLOCKED",
            Self::RateLimited => "RATE_LIMITED_429",
            Self::ConflictingEvidence { .. } => "CONFLICTING_EVIDENCE",
            Self::InsufficientEvidence { .. } => "INSUFFICIENT_EVIDENCE",
            Self::InterruptedResponse { .. } => "INTERRUPTED_RESPONSE",
            Self::UnexpectedResponse { .. } => "UNEXPECTED_RESPONSE",
            Self::Unreachable { .. } => "UNREACHABLE",
        }
    }

    pub fn is_clean(&self) -> bool {
        matches!(self, Self::ApiReachableAuthRequired)
    }

    pub fn is_blocked(&self) -> bool {
        matches!(
            self,
            Self::CloudflareChallengeOrWafBlock { .. } | Self::GeoOrAsnRestricted { .. }
        )
    }
}

fn map_ai_precheck_facts(
    family: ApiEndpointFamily,
    policy_label: &str,
    obs: &WireHttpObservation,
) -> AiApiEgressVerdict {
    let Some(status) = obs.status_code else {
        return AiApiEgressVerdict::Unreachable {
            reason: obs
                .transport_error
                .clone()
                .unwrap_or_else(|| "no HTTP status received".to_string()),
        };
    };

    let facts = extract_api_auth_precheck_facts(family, obs.as_net_measure_ref());
    if facts.signal.is_conflicting_evidence() || !facts.conflicts.is_empty() {
        let detail = facts
            .conflicts
            .iter()
            .map(|c| c.detail.as_str())
            .collect::<Vec<_>>()
            .join("; ");
        return AiApiEgressVerdict::ConflictingEvidence {
            status_code: status,
            detail: if detail.is_empty() {
                format!("HTTP {status} carried competing API precheck signals")
            } else {
                detail
            },
        };
    }
    if obs.body_interrupted {
        return AiApiEgressVerdict::InterruptedResponse {
            status_code: status,
            detail: format!("HTTP {status} response stream interrupted before EOF"),
        };
    }
    if facts.signal.reason_code() == Some(&NmReasonCode::IncompleteInput) {
        return AiApiEgressVerdict::InsufficientEvidence {
            status_code: status,
            detail: format!(
                "HTTP {status} body coverage={:?} insufficient to verify root API error JSON schema",
                obs.effective_body_coverage()
            ),
        };
    }

    match facts.signal.as_observed() {
        Some(ApiPrecheckSignal::EdgeChallengeOrWafWall) => {
            AiApiEgressVerdict::CloudflareChallengeOrWafBlock {
                detail: format!("Cloudflare challenge or WAF HTML ({status})"),
            }
        }
        Some(ApiPrecheckSignal::ExplicitPolicyOrRegionRefusal) => {
            AiApiEgressVerdict::GeoOrAsnRestricted {
                detail: policy_label.to_string(),
            }
        }
        Some(ApiPrecheckSignal::RateLimited) => AiApiEgressVerdict::RateLimited,
        Some(ApiPrecheckSignal::AuthenticationGateReached) => {
            AiApiEgressVerdict::ApiReachableAuthRequired
        }
        _ => AiApiEgressVerdict::UnexpectedResponse {
            status_code: status,
            detail: format!(
                "HTTP {status} (content_type='{}')",
                obs.content_type.as_deref().unwrap_or("unknown")
            ),
        },
    }
}

/// Classifies an unauthenticated `GET https://api.openai.com/v1/models` probe.
pub fn classify_openai_api_http(obs: &WireHttpObservation) -> AiApiEgressVerdict {
    map_ai_precheck_facts(
        ApiEndpointFamily::OpenAiPlatform,
        "OpenAI unsupported_country_region_territory",
        obs,
    )
}

/// Classifies an unauthenticated `GET https://chatgpt.com/backend-api/me` probe (`codex` ChatGPT OAuth backend).
pub fn classify_chatgpt_codex_http(obs: &WireHttpObservation) -> AiApiEgressVerdict {
    map_ai_precheck_facts(
        ApiEndpointFamily::ChatGptCodexBackend,
        "ChatGPT/Codex backend Geo-IP or datacenter ASN restriction",
        obs,
    )
}

/// Classifies an unauthenticated `GET https://api.anthropic.com/v1/models` probe (`Claude Code`).
pub fn classify_anthropic_api_http(obs: &WireHttpObservation) -> AiApiEgressVerdict {
    map_ai_precheck_facts(
        ApiEndpointFamily::AnthropicMessages,
        "Anthropic API 403 forbidden (Request not allowed / regional or ASN policy)",
        obs,
    )
}

pub fn synthesize_ai_api_dual_stack(
    endpoint_id: &str,
    host_label: &str,
    ipv4: Option<FamilyEndpointProbe<AiApiEgressVerdict>>,
    ipv6: Option<FamilyEndpointProbe<AiApiEgressVerdict>>,
) -> DualStackEndpointReport<AiApiEgressVerdict> {
    let split_stack_hint = match (
        ipv4.as_ref().map(|p| &p.verdict),
        ipv6.as_ref().map(|p| &p.verdict),
    ) {
        (Some(v4), Some(v6)) if v4.is_clean() && v6.is_blocked() => Some(format!(
            "IPv4 reaches {host_label} cleanly while IPv6 hits {}; prefer IPv4 in /etc/gai.conf for AI CLI stability.",
            v6.badge()
        )),
        (Some(v4), Some(v6)) if v4.is_blocked() && v6.is_clean() => Some(format!(
            "IPv6 reaches {host_label} cleanly while IPv4 hits {}; route {host_label} over IPv6.",
            v4.badge()
        )),
        _ => None,
    };

    DualStackEndpointReport {
        endpoint_id: endpoint_id.to_string(),
        ipv4,
        ipv6,
        split_stack_hint,
    }
}

/// Zero-stream-download YouTube `innertube` (`/youtubei/v1/player`) **Player API Precheck** verdict
/// (`youtube.player.v1` — strictly distinct from `youtube.watch_page.v1` and `youtube.embed_start.v1`).
///
/// Gated behind `volatile_upstream` feature flag `net.youtube_innertube` because upstream
/// client/PO-token enforcement evolves frequently.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum YoutubeInnertubeVerdict {
    /// `HTTP 200` + root JSON `playabilityStatus.status == "OK"` without conflicting refusal headers.
    /// Establishes Player API precheck only (`embed_start` remains `Unsupported`).
    PlayabilityOk,
    /// `HTTP 200` + `playabilityStatus.status == "LIVE_STREAM_OFFLINE"` (fixture stream is offline,
    /// NOT playable).
    TargetStreamOffline { reason: String },
    /// Conflicting protocol signals on wire (e.g. `HTTP 403` with `playabilityStatus.status == "OK"`).
    ConflictingWireEvidence { status_code: u16, detail: String },
    /// `HTTP 200` + `playabilityStatus.status == "LOGIN_REQUIRED"` bot check
    /// (`"Sign in to confirm you're not a bot"` — Google ESF flagged this datacenter IP/subnet).
    BotCheckLoginRequired { reason: String },
    /// `HTTP 200/403` + `UNPLAYABLE` / `ERROR` / `CONTENT_CHECK_REQUIRED` or PO-Token client restriction.
    PoTokenOrClientRestricted {
        playability_status: String,
        reason: String,
    },
    /// Country geo-block or explicit `consent.youtube.com` gate.
    GeoOrConsentRestricted { detail: String },
    /// Bare `HTTP 429` shared-IP / quota rate limit without an explicit bot/CAPTCHA challenge signal
    /// (`bot_challenge` remains `Unknown`; distinct from proven ESF bot walls).
    RateLimited { status_code: u16 },
    /// `HTTP 403` / `HTTP 429` carrying an explicit Google `/sorry/` CAPTCHA or bot-challenge marker.
    EdgeHttpBlocked { status_code: u16 },
    /// `HTTP 401/403/451` refusal without a structured `playabilityStatus` or bot-challenge marker (`F10`).
    HttpRefusalUnattributed { status_code: u16, detail: String },
    /// Wrong media type (e.g. `text/html` watch page or proxy HTML, even with nested scripts) or
    /// malformed complete response body.
    UnexpectedRepresentation { status_code: u16, detail: String },
    /// Truncated `PrefixOnly` before root `playabilityStatus` closed, mid-body `Interrupted` read,
    /// `Skipped`, or `Unknown` body coverage.
    IncompleteResponse { status_code: u16, detail: String },
    /// Complete valid JSON object missing `playabilityStatus` or carrying an unrecognized status token.
    UpstreamSchemaChanged { status_code: u16, detail: String },
    /// DNS, TCP connect, or TLS failure on this address family.
    Unreachable { reason: String },
}

impl YoutubeInnertubeVerdict {
    pub fn badge(&self) -> &'static str {
        match self {
            Self::PlayabilityOk => "PLAYER_PRECHECK_OK",
            Self::TargetStreamOffline { .. } => "TARGET_STREAM_OFFLINE",
            Self::ConflictingWireEvidence { .. } => "CONFLICTING_WIRE_EVIDENCE",
            Self::BotCheckLoginRequired { .. } => "BOT_WALL_LOGIN_REQUIRED",
            Self::PoTokenOrClientRestricted { .. } => "CLIENT_OR_POTOKEN_GATED",
            Self::GeoOrConsentRestricted { .. } => "GEO_OR_CONSENT_GATED",
            Self::RateLimited { .. } => "RATE_LIMITED_429",
            Self::EdgeHttpBlocked { .. } => "EDGE_HTTP_CAPTCHA_BLOCK",
            Self::HttpRefusalUnattributed { .. } => "HTTP_REFUSAL_UNATTRIBUTED",
            Self::UnexpectedRepresentation { .. } => "UNEXPECTED_REPRESENTATION",
            Self::IncompleteResponse { .. } => "INCOMPLETE_RESPONSE",
            Self::UpstreamSchemaChanged { .. } => "UPSTREAM_SCHEMA_DRIFT",
            Self::Unreachable { .. } => "UNREACHABLE",
        }
    }
}

/// Classifies a bounded `16 KiB` `POST /youtubei/v1/player` response via `baric-net-measure`
/// (`youtube.player.v1`) without losing underlying conflict, offline, representation, or
/// body-coverage facts.
pub fn classify_youtube_innertube_http(obs: &WireHttpObservation) -> YoutubeInnertubeVerdict {
    let Some(status) = obs.status_code else {
        return YoutubeInnertubeVerdict::Unreachable {
            reason: obs
                .transport_error
                .clone()
                .unwrap_or_else(|| "no HTTP status received".to_string()),
        };
    };

    let facts = extract_youtube_player_facts(obs.as_net_measure_ref());
    let raw_playability_reason = facts.raw_playability_reason.clone();
    let body_lower = obs.body_snippet.to_ascii_lowercase();

    // 1. Preserve conflicting wire evidence (e.g., HTTP 403 + JSON playabilityStatus.status = "OK")
    if facts.precheck.is_conflicting_evidence() || !facts.conflicts.is_empty() {
        let detail = facts
            .conflicts
            .iter()
            .map(|c| c.detail.as_str())
            .collect::<Vec<_>>()
            .join("; ");
        return YoutubeInnertubeVerdict::ConflictingWireEvidence {
            status_code: status,
            detail: if detail.is_empty() {
                format!("HTTP {status} returned conflicting YouTube player signals")
            } else {
                detail
            },
        };
    }

    // 2. Rate limiting (HTTP 429) without explicit bot-challenge evidence
    //    (429 + explicit bot marker already populates `facts.conflicts` above)
    if facts.rate_limited.as_observed() == Some(&true) {
        if facts.bot_challenge.as_observed() == Some(&true) {
            return YoutubeInnertubeVerdict::EdgeHttpBlocked {
                status_code: status,
            };
        }
        return YoutubeInnertubeVerdict::RateLimited {
            status_code: status,
        };
    }

    // 3. Structured `youtube.player.v1` precheck outcomes
    match facts.precheck.as_observed() {
        Some(YoutubePlayerPrecheck::Ok) => {
            return YoutubeInnertubeVerdict::PlayabilityOk;
        }
        Some(YoutubePlayerPrecheck::Offline) => {
            return YoutubeInnertubeVerdict::TargetStreamOffline {
                reason: raw_playability_reason
                    .unwrap_or_else(|| "target live stream is offline".to_string()),
            };
        }
        Some(YoutubePlayerPrecheck::Restricted) => match facts.player_status.as_observed() {
            Some(YoutubePlayerStatus::LoginRequired) => {
                let reason = raw_playability_reason
                    .or_else(|| facts.diagnostic_reason.clone())
                    .unwrap_or_default();
                if facts.bot_challenge.as_observed() == Some(&true) {
                    return YoutubeInnertubeVerdict::BotCheckLoginRequired {
                        reason: if reason.is_empty() {
                            "Sign in to confirm you're not a bot".to_string()
                        } else {
                            reason
                        },
                    };
                }
                return YoutubeInnertubeVerdict::PoTokenOrClientRestricted {
                    playability_status: "LOGIN_REQUIRED".to_string(),
                    reason: if reason.is_empty() {
                        "account login or PO token required".to_string()
                    } else {
                        reason
                    },
                };
            }
            Some(
                st @ (YoutubePlayerStatus::Unplayable
                | YoutubePlayerStatus::ContentCheckRequired
                | YoutubePlayerStatus::AgeVerificationRequired
                | YoutubePlayerStatus::Error),
            ) => {
                let reason = raw_playability_reason
                    .or_else(|| facts.diagnostic_reason.clone())
                    .unwrap_or_default();
                if facts.geo_or_policy_restricted.as_observed() == Some(&true) {
                    return YoutubeInnertubeVerdict::GeoOrConsentRestricted { detail: reason };
                }
                let status_token = match st {
                    YoutubePlayerStatus::Unplayable => "UNPLAYABLE",
                    YoutubePlayerStatus::ContentCheckRequired => "CONTENT_CHECK_REQUIRED",
                    YoutubePlayerStatus::AgeVerificationRequired => "AGE_VERIFICATION_REQUIRED",
                    YoutubePlayerStatus::Error => "ERROR",
                    _ => "RESTRICTED",
                };
                return YoutubeInnertubeVerdict::PoTokenOrClientRestricted {
                    playability_status: status_token.to_string(),
                    reason: if reason.is_empty() {
                        "client or PO-token enforcement triggered".to_string()
                    } else {
                        reason
                    },
                };
            }
            None => {
                // HTTP 401/403/451 refusal without structured JSON playabilityStatus
                if status == 403
                    && (facts.bot_challenge.as_observed() == Some(&true)
                        || body_lower.contains("google.com/sorry"))
                {
                    return YoutubeInnertubeVerdict::EdgeHttpBlocked {
                        status_code: status,
                    };
                }
                return YoutubeInnertubeVerdict::HttpRefusalUnattributed {
                    status_code: status,
                    detail: format!(
                        "innertube HTTP {status} refusal without structured playabilityStatus or bot marker (content_type='{}')",
                        obs.content_type.as_deref().unwrap_or("unknown")
                    ),
                };
            }
            Some(_) => {}
        },
        Some(_) | None => {}
    }

    if let Some(YoutubePlayerStatus::Unrecognized(other)) = facts.player_status.as_observed() {
        return YoutubeInnertubeVerdict::UpstreamSchemaChanged {
            status_code: status,
            detail: format!("unrecognized playabilityStatus.status='{other}'"),
        };
    }

    match facts.precheck.reason_code() {
        Some(code) if *code == NmReasonCode::UnexpectedRepresentation => {
            if body_lower.contains("consent.youtube.com") {
                return YoutubeInnertubeVerdict::GeoOrConsentRestricted {
                    detail: "consent.youtube.com interstitial returned instead of player JSON"
                        .to_string(),
                };
            }
            YoutubeInnertubeVerdict::UnexpectedRepresentation {
                status_code: status,
                detail: format!(
                    "HTTP {status} returned non-JSON or malformed representation (content_type='{}')",
                    obs.content_type.as_deref().unwrap_or("missing")
                ),
            }
        }
        Some(code) if *code == NmReasonCode::IncompleteInput => {
            YoutubeInnertubeVerdict::IncompleteResponse {
                status_code: status,
                detail: format!(
                    "HTTP {status} body coverage={:?} interrupted={} did not yield root playabilityStatus",
                    obs.effective_body_coverage(),
                    obs.body_interrupted
                ),
            }
        }
        _ => YoutubeInnertubeVerdict::UpstreamSchemaChanged {
            status_code: status,
            detail: format!(
                "HTTP {status} JSON object missing expected innertube playabilityStatus (content_type='{}')",
                obs.content_type
                    .as_deref()
                    .unwrap_or("")
                    .to_ascii_lowercase()
            ),
        },
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FamilyEndpointProbe<V> {
    pub family: IpFamily,
    pub latency_us: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub header_latency_us: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub total_body_latency_us: Option<u64>,
    pub http_status: Option<u16>,
    pub verdict: V,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evidence: Option<EndpointProbeEvidenceV1>,
}

impl<V> FamilyEndpointProbe<V> {
    #[must_use]
    pub fn new(
        family: IpFamily,
        latency_us: Option<u64>,
        http_status: Option<u16>,
        verdict: V,
    ) -> Self {
        Self {
            family,
            latency_us,
            header_latency_us: None,
            total_body_latency_us: None,
            http_status,
            verdict,
            evidence: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DualStackEndpointReport<V> {
    pub endpoint_id: String,
    pub ipv4: Option<FamilyEndpointProbe<V>>,
    pub ipv6: Option<FamilyEndpointProbe<V>>,
    pub split_stack_hint: Option<String>,
}

pub fn synthesize_reddit_dual_stack(
    ipv4: Option<FamilyEndpointProbe<RedditAnonVerdict>>,
    ipv6: Option<FamilyEndpointProbe<RedditAnonVerdict>>,
) -> DualStackEndpointReport<RedditAnonVerdict> {
    let split_stack_hint = match (
        ipv4.as_ref().map(|p| &p.verdict),
        ipv6.as_ref().map(|p| &p.verdict),
    ) {
        (
            Some(RedditAnonVerdict::BlockedNetworkSecurityOAuthRequired { .. }),
            Some(RedditAnonVerdict::AllowedAnonymousJson | RedditAnonVerdict::AllowedEmptyListingJson),
        ) => Some(
            "IPv4 egress is blocked by Reddit snooserv while IPv6 egress passes anonymously; prefer IPv6 or configure Reddit OAuth2 credentials."
                .to_string(),
        ),
        (
            Some(RedditAnonVerdict::AllowedAnonymousJson | RedditAnonVerdict::AllowedEmptyListingJson),
            Some(RedditAnonVerdict::BlockedNetworkSecurityOAuthRequired { .. }),
        ) => Some(
            "IPv6 egress is blocked by Reddit snooserv while IPv4 passes anonymously; pin IPv4 in /etc/gai.conf for unauthenticated Reddit RSS/JSON clients."
                .to_string(),
        ),
        _ => None,
    };

    DualStackEndpointReport {
        endpoint_id: "reddit_anon".to_string(),
        ipv4,
        ipv6,
        split_stack_hint,
    }
}

pub fn synthesize_gemini_dual_stack(
    ipv4: Option<FamilyEndpointProbe<GeminiApiVerdict>>,
    ipv6: Option<FamilyEndpointProbe<GeminiApiVerdict>>,
) -> DualStackEndpointReport<GeminiApiVerdict> {
    let split_stack_hint = match (
        ipv4.as_ref().map(|p| &p.verdict),
        ipv6.as_ref().map(|p| &p.verdict),
    ) {
        (
            Some(GeminiApiVerdict::AuthGateReachedRegionUnverified | GeminiApiVerdict::RegionSupported),
            Some(
                GeminiApiVerdict::UnsupportedRegionOrFlaggedIp
                | GeminiApiVerdict::PaidBillingRequiredRegion,
            ),
        ) => Some(
            "IPv4 passes Gemini API Geo-IP check while IPv6 prefix is geo-restricted; prefer IPv4 for generativelanguage.googleapis.com in /etc/gai.conf."
                .to_string(),
        ),
        (
            Some(
                GeminiApiVerdict::UnsupportedRegionOrFlaggedIp
                | GeminiApiVerdict::PaidBillingRequiredRegion,
            ),
            Some(GeminiApiVerdict::AuthGateReachedRegionUnverified | GeminiApiVerdict::RegionSupported),
        ) => Some(
            "IPv6 passes Gemini API Geo-IP check while IPv4 is geo-restricted; route Gemini API traffic over IPv6."
                .to_string(),
        ),
        _ => None,
    };

    DualStackEndpointReport {
        endpoint_id: "gemini_api".to_string(),
        ipv4,
        ipv6,
        split_stack_hint,
    }
}

pub fn synthesize_youtube_dual_stack(
    ipv4: Option<FamilyEndpointProbe<YoutubeInnertubeVerdict>>,
    ipv6: Option<FamilyEndpointProbe<YoutubeInnertubeVerdict>>,
) -> DualStackEndpointReport<YoutubeInnertubeVerdict> {
    let split_stack_hint = match (
        ipv4.as_ref().map(|p| &p.verdict),
        ipv6.as_ref().map(|p| &p.verdict),
    ) {
        (
            Some(YoutubeInnertubeVerdict::PlayabilityOk),
            Some(
                YoutubeInnertubeVerdict::BotCheckLoginRequired { .. }
                | YoutubeInnertubeVerdict::EdgeHttpBlocked { .. },
            ),
        ) => Some(
            "IPv4 passes YouTube innertube cleanly while IPv6 /64 triggers Google ESF bot check; pass `-4` / `--force-ipv4` to yt-dlp or prefer IPv4 in /etc/gai.conf."
                .to_string(),
        ),
        (
            Some(
                YoutubeInnertubeVerdict::BotCheckLoginRequired { .. }
                | YoutubeInnertubeVerdict::EdgeHttpBlocked { .. },
            ),
            Some(YoutubeInnertubeVerdict::PlayabilityOk),
        ) => Some(
            "IPv6 passes YouTube innertube cleanly while IPv4 datacenter address hits Google ESF bot check; prefer IPv6 (`yt-dlp -6`) for media extraction."
                .to_string(),
        ),
        _ => None,
    };

    DualStackEndpointReport {
        endpoint_id: "youtube_innertube".to_string(),
        ipv4,
        ipv6,
        split_stack_hint,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CnCarrier {
    ChinaTelecom,
    ChinaUnicom,
    ChinaMobile,
}

impl CnCarrier {
    pub fn code(&self) -> &'static str {
        match self {
            Self::ChinaTelecom => "CT",
            Self::ChinaUnicom => "CU",
            Self::ChinaMobile => "CM",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CnRouteTier {
    /// China Telecom AS4809 pure `59.43.x.x` premium backbone
    Cn2Gia,
    /// China Telecom mixed `202.97.x.x` + `59.43.x.x`
    Cn2Gt,
    /// China Telecom AS4134 `202.97.x.x` standard ChinaNet 163
    Ct163,
    /// China Telecom Global AS23764 premium international transit
    CtgNet,
    /// China Unicom AS9929 (`218.105.x.x` / `210.51.x.x`) CUII premium
    Cu9929,
    /// China Unicom AS4837 (`219.158.x.x`) China169 standard
    Cu4837,
    /// China Unicom Global AS10099 international transit
    Cug10099,
    /// China Mobile AS58807 CMIN2 premium international backbone
    CmCmin2,
    /// China Mobile International AS58453 (`223.120.x.x` / `223.118.x.x` / `223.119.x.x`)
    CmCmi,
    /// China Mobile domestic AS9808 (`221.183.x.x` / `221.176.x.x`) CMNET
    CmCmnet,
}

impl CnRouteTier {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Cn2Gia => "CN2_GIA (AS4809)",
            Self::Cn2Gt => "CN2_GT (AS4134+AS4809)",
            Self::Ct163 => "ChinaNet_163 (AS4134)",
            Self::CtgNet => "CTGNet (AS23764)",
            Self::Cu9929 => "CUII_9929 (AS9929)",
            Self::Cu4837 => "China169_4837 (AS4837)",
            Self::Cug10099 => "CUG_10099 (AS10099)",
            Self::CmCmin2 => "CMIN2 (AS58807)",
            Self::CmCmi => "CMI (AS58453)",
            Self::CmCmnet => "CMNET (AS9808)",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteHopObservation {
    pub ttl: u8,
    pub hop_ip: Option<String>,
    pub rtt_us: Option<u64>,
    #[serde(default)]
    pub asn: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CnBackboneVerdict {
    pub tier: CnRouteTier,
    /// Redaction-safe backbone signature (e.g. `AS4809 (59.43.x.x) at TTL 9`)
    pub matched_signature: String,
    pub border_ttl: u8,
    pub border_rtt_us: Option<u64>,
}

/// Pure classifier delegating return-route (`VPS -> Mainland anchor`) hop classification to
/// `baric_net_measure::route::classify_cn_return_route_hops`.
pub fn classify_cn_return_hops(
    carrier: CnCarrier,
    hops: &[RouteHopObservation],
) -> TriState<CnBackboneVerdict> {
    let nm_carrier = match carrier {
        CnCarrier::ChinaTelecom => NmCnCarrier::ChinaTelecom,
        CnCarrier::ChinaUnicom => NmCnCarrier::ChinaUnicom,
        CnCarrier::ChinaMobile => NmCnCarrier::ChinaMobile,
    };
    let nm_hops: Vec<NmRouteHopSample> = hops
        .iter()
        .map(|h| NmRouteHopSample {
            ttl: h.ttl,
            hop_ip: h.hop_ip.clone(),
            rtt_us: h.rtt_us,
            asn: h.asn,
        })
        .collect();

    match classify_cn_return_route_hops(nm_carrier, &nm_hops) {
        NmField::Observed { value } => {
            let tier = match value.tier {
                NmCnRouteTier::Cn2Gia => CnRouteTier::Cn2Gia,
                NmCnRouteTier::Cn2Gt => CnRouteTier::Cn2Gt,
                NmCnRouteTier::Ct163 => CnRouteTier::Ct163,
                NmCnRouteTier::CtgNet => CnRouteTier::CtgNet,
                NmCnRouteTier::Cu9929 => CnRouteTier::Cu9929,
                NmCnRouteTier::Cu4837 => CnRouteTier::Cu4837,
                NmCnRouteTier::Cug10099 => CnRouteTier::Cug10099,
                NmCnRouteTier::CmCmin2 => CnRouteTier::CmCmin2,
                NmCnRouteTier::CmCmi => CnRouteTier::CmCmi,
                NmCnRouteTier::CmCmnet => CnRouteTier::CmCmnet,
                _ => return TriState::unknown("unrecognized_cn_backbone_tier"),
            };
            TriState::observed(CnBackboneVerdict {
                tier,
                matched_signature: value.matched_signature,
                border_ttl: value.border_ttl,
                border_rtt_us: value.border_rtt_us,
            })
        }
        NmField::Unsupported { reason } => TriState::unsupported(reason.as_str()),
        NmField::NotRun { reason }
        | NmField::InsufficientEvidence { reason }
        | NmField::ConflictingEvidence { reason }
        | NmField::Unknown { reason } => TriState::unknown(reason.as_str()),
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CnCarrierRouteProbe {
    pub carrier: CnCarrier,
    pub target_label: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub execution_status: Option<String>,
    pub hops: Vec<RouteHopObservation>,
    pub verdict: TriState<CnBackboneVerdict>,
}

pub use baric_net_measure::quic::QUIC_RFC9000_MIN_INITIAL_DATAGRAM_BYTES;

/// Pure Zero-IO UDP 443 QUIC probe observation (Track C `baric net --http3`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WireQuicUdpObservation {
    pub datagram_size_sent: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub df_enforced: Option<bool>,
    pub sent_dcid: Vec<u8>,
    pub sent_scid: Vec<u8>,
    pub response_bytes: Vec<u8>,
    /// Normalized socket error class when no response arrived:
    /// `"timeout"`, `"emsgsize"`, `"icmp_rejected"`, `"unreachable"`.
    pub transport_error_kind: Option<String>,
    pub transport_error_detail: Option<String>,
    pub latency_us: Option<u64>,
}

/// Protocol-exact RFC 9000 UDP 443 HTTP/3 (QUIC) reachability & 1200B PMTU verdict.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum Http3QuicVerdict {
    QuicReachableV1 {
        supports_quic_v2: bool,
        pmtu_1200_verified: bool,
    },
    LocalMtuTooSmallForQuic {
        detail: String,
    },
    BlockedIcmpOrFirewall {
        detail: String,
    },
    Udp443TimeoutOrBlackholed {
        detail: String,
    },
    MalformedNonQuicDatagram {
        detail: String,
    },
    Unreachable {
        reason: String,
    },
}

impl Http3QuicVerdict {
    pub fn is_clean(&self) -> bool {
        matches!(self, Self::QuicReachableV1 { .. })
    }

    pub fn is_udp443_impairment(&self) -> bool {
        matches!(
            self,
            Self::LocalMtuTooSmallForQuic { .. }
                | Self::BlockedIcmpOrFirewall { .. }
                | Self::Udp443TimeoutOrBlackholed { .. }
                | Self::MalformedNonQuicDatagram { .. }
        )
    }

    pub fn badge(&self) -> &'static str {
        match self {
            Self::QuicReachableV1 {
                supports_quic_v2: true,
                pmtu_1200_verified: true,
            } => "QUIC_V1_V2_OK_1200B",
            Self::QuicReachableV1 {
                supports_quic_v2: false,
                pmtu_1200_verified: true,
            } => "QUIC_V1_OK_1200B",
            Self::QuicReachableV1 {
                supports_quic_v2: true,
                pmtu_1200_verified: false,
            } => "QUIC_V1_V2_OK_PMTU_UNVERIFIED",
            Self::QuicReachableV1 {
                supports_quic_v2: false,
                pmtu_1200_verified: false,
            } => "QUIC_V1_OK_PMTU_UNVERIFIED",
            Self::LocalMtuTooSmallForQuic { .. } => "MTU_LT_1200_QUIC_BROKEN",
            Self::BlockedIcmpOrFirewall { .. } => "UDP443_REJECTED_FIREWALL",
            Self::Udp443TimeoutOrBlackholed { .. } => "UDP443_BLACKHOLED_TIMEOUT",
            Self::MalformedNonQuicDatagram { .. } => "UDP443_NON_QUIC_HIJACK",
            Self::Unreachable { .. } => "UNREACHABLE",
        }
    }
}

/// Delegates `1200`-byte RFC 9000 §6 / §14.1 QUIC grease Long Header construction to `baric-net-measure`.
pub fn build_rfc9000_quic_grease_initial_1200(dcid: [u8; 8], scid: [u8; 8]) -> Vec<u8> {
    nm_build_quic_grease_1200(dcid, scid).to_vec()
}

/// Classifies a single RFC 9000 UDP 443 QUIC Version Negotiation probe observation via `baric-net-measure`.
pub fn classify_http3_quic_udp(obs: &WireQuicUdpObservation) -> Http3QuicVerdict {
    let detail = obs
        .transport_error_detail
        .clone()
        .unwrap_or_else(|| "no UDP 443 response received".to_string());
    let transport = if !obs.response_bytes.is_empty() {
        NmTransportOutcome::Connected
    } else {
        match obs.transport_error_kind.as_deref().unwrap_or("unreachable") {
            "timeout" => NmTransportOutcome::Timeout {
                layer: NmFailureLayer::Target,
            },
            "emsgsize" => NmTransportOutcome::MtuExceeded {
                detail: detail.clone(),
            },
            "icmp_rejected" => NmTransportOutcome::Refused {
                layer: NmFailureLayer::Target,
                detail: detail.clone(),
            },
            _ => NmTransportOutcome::Unreachable {
                layer: NmFailureLayer::Unknown,
                detail: detail.clone(),
            },
        }
    };

    let nm_obs = if !obs.response_bytes.is_empty() {
        NmQuicUdpObservationRef::completed_datagram(
            &HOST_DIRECT_SCOPE,
            NmIpFamily::Ipv4,
            obs.datagram_size_sent,
            obs.df_enforced,
            &obs.sent_dcid,
            &obs.sent_scid,
            &obs.response_bytes,
        )
        .with_rtt_us(obs.latency_us)
    } else {
        NmQuicUdpObservationRef::transport_failed(
            &HOST_DIRECT_SCOPE,
            NmIpFamily::Ipv4,
            obs.datagram_size_sent,
            obs.df_enforced,
            transport,
        )
        .with_rtt_us(obs.latency_us)
    };
    let facts = extract_quic_version_negotiation_facts(nm_obs);

    if obs.response_bytes.is_empty() {
        if facts.local_mtu_insufficient.as_observed() == Some(&true) {
            return Http3QuicVerdict::LocalMtuTooSmallForQuic { detail };
        }
        if facts.udp_blocked_or_refused.as_observed() == Some(&true) {
            return Http3QuicVerdict::BlockedIcmpOrFirewall { detail };
        }
        if facts.reason == Some(NmReasonCode::Udp443Timeout) {
            return Http3QuicVerdict::Udp443TimeoutOrBlackholed { detail };
        }
        return Http3QuicVerdict::Unreachable { reason: detail };
    }

    if facts.quic_v1_supported.as_observed() == Some(&true) {
        return Http3QuicVerdict::QuicReachableV1 {
            supports_quic_v2: facts
                .quic_v2_supported
                .as_observed()
                .copied()
                .unwrap_or(false),
            pmtu_1200_verified: facts.pmtu_1200_df_verified.as_observed() == Some(&true),
        };
    }

    Http3QuicVerdict::MalformedNonQuicDatagram {
        detail: facts
            .reason
            .as_ref()
            .map(|r| r.as_str().to_string())
            .unwrap_or_else(|| "invalid QUIC Version Negotiation response".to_string()),
    }
}

pub fn synthesize_http3_quic_dual_stack(
    endpoint_id: &str,
    ipv4: Option<FamilyEndpointProbe<Http3QuicVerdict>>,
    ipv6: Option<FamilyEndpointProbe<Http3QuicVerdict>>,
) -> DualStackEndpointReport<Http3QuicVerdict> {
    let split_stack_hint = match (&ipv4, &ipv6) {
        (Some(v4), Some(v6)) => {
            if v4.verdict.is_clean() && v6.verdict.is_udp443_impairment() {
                Some(format!(
                    "{endpoint_id}: UDP 443 QUIC v1 works over IPv4 but fails over IPv6 ({}) — check ip6tables/nftables UDP 443 rules or IPv6 tunnel 1280B MTU.",
                    v6.verdict.badge()
                ))
            } else if v6.verdict.is_clean() && v4.verdict.is_udp443_impairment() {
                Some(format!(
                    "{endpoint_id}: UDP 443 QUIC v1 works over IPv6 but is blocked/blackholed over IPv4 ({}) — provider IPv4 DDoS filter may drop QUIC UDP 443.",
                    v4.verdict.badge()
                ))
            } else {
                None
            }
        }
        _ => None,
    };

    DualStackEndpointReport {
        endpoint_id: endpoint_id.to_string(),
        ipv4,
        ipv6,
        split_stack_hint,
    }
}

/// Modular opt-in network & endpoint posture report (`baric.net_posture.v1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetPostureReport {
    pub schema_version: String,
    pub node_id: String,
    pub captured_at_unix: u64,
    pub reddit_anon: Option<DualStackEndpointReport<RedditAnonVerdict>>,
    pub gemini_api: Option<DualStackEndpointReport<GeminiApiVerdict>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub openai_api: Option<DualStackEndpointReport<AiApiEgressVerdict>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chatgpt_codex: Option<DualStackEndpointReport<AiApiEgressVerdict>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub anthropic_api: Option<DualStackEndpointReport<AiApiEgressVerdict>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub youtube_innertube: Option<DualStackEndpointReport<YoutubeInnertubeVerdict>>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub http3_quic_targets: Vec<DualStackEndpointReport<Http3QuicVerdict>>,
    pub cn_return_routes: Vec<CnCarrierRouteProbe>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub active_feature_flags: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub gated_probes: Vec<String>,
    pub outbound_net_bytes_est: u64,
}

impl NetPostureReport {
    pub const SCHEMA_VERSION: &'static str = "baric.net_posture.v1";

    /// Converts actionable endpoint blocks or dual-stack split-brain observations into
    /// deterministic `Finding` records for `BaricBundleV1` and OTLP log export.
    pub fn evaluate_findings(&self) -> Vec<Finding> {
        let mut out = Vec::new();

        if let Some(red) = &self.reddit_anon {
            let v4_blocked = matches!(
                red.ipv4.as_ref().map(|p| &p.verdict),
                Some(RedditAnonVerdict::BlockedNetworkSecurityOAuthRequired { .. })
            );
            let v6_blocked = matches!(
                red.ipv6.as_ref().map(|p| &p.verdict),
                Some(RedditAnonVerdict::BlockedNetworkSecurityOAuthRequired { .. })
            );

            if let Some(hint) = &red.split_stack_hint {
                out.push(Finding {
                    rule_id: "ATTR-NET-REDDIT-DUALSTACK-SPLIT".to_string(),
                    severity: FindingSeverity::Notice,
                    scope: "network_endpoint_reddit".to_string(),
                    title: "Reddit anonymous access differs between IPv4 and IPv6 egress"
                        .to_string(),
                    observed_evidence: vec![
                        format!(
                            "ipv4={}",
                            red.ipv4
                                .as_ref()
                                .map(|p| p.verdict.badge())
                                .unwrap_or("UNPROBED")
                        ),
                        format!(
                            "ipv6={}",
                            red.ipv6
                                .as_ref()
                                .map(|p| p.verdict.badge())
                                .unwrap_or("UNPROBED")
                        ),
                    ],
                    missing_evidence: vec![],
                    reversible_next_step: hint.clone(),
                });
            } else if v4_blocked || v6_blocked {
                out.push(Finding {
                    rule_id: "ATTR-NET-REDDIT-ANON-BLOCKED".to_string(),
                    severity: FindingSeverity::Notice,
                    scope: "network_endpoint_reddit".to_string(),
                    title: "Reddit snooserv blocks anonymous requests from this datacenter IP/ASN".to_string(),
                    observed_evidence: vec![
                        format!(
                            "ipv4={}",
                            red.ipv4
                                .as_ref()
                                .map(|p| p.verdict.badge())
                                .unwrap_or("UNPROBED")
                        ),
                        format!(
                            "ipv6={}",
                            red.ipv6
                                .as_ref()
                                .map(|p| p.verdict.badge())
                                .unwrap_or("UNPROBED")
                        ),
                    ],
                    missing_evidence: vec![],
                    reversible_next_step: "Configure Reddit OAuth2 app credentials (`client_id`/`client_secret`) for RSS bridges, Redlib, or research agents running on this node.".to_string(),
                });
            }
        }

        if let Some(gem) = &self.gemini_api {
            if let Some(hint) = &gem.split_stack_hint {
                out.push(Finding {
                    rule_id: "ATTR-NET-GEMINI-DUALSTACK-SPLIT".to_string(),
                    severity: FindingSeverity::Warning,
                    scope: "network_endpoint_gemini".to_string(),
                    title: "Gemini API Geo-IP eligibility differs between IPv4 and IPv6 egress"
                        .to_string(),
                    observed_evidence: vec![
                        format!(
                            "ipv4={}",
                            gem.ipv4
                                .as_ref()
                                .map(|p| p.verdict.badge())
                                .unwrap_or("UNPROBED")
                        ),
                        format!(
                            "ipv6={}",
                            gem.ipv6
                                .as_ref()
                                .map(|p| p.verdict.badge())
                                .unwrap_or("UNPROBED")
                        ),
                    ],
                    missing_evidence: vec![],
                    reversible_next_step: hint.clone(),
                });
            } else {
                let any_supported = matches!(
                    gem.ipv4.as_ref().map(|p| &p.verdict),
                    Some(GeminiApiVerdict::RegionSupported)
                ) || matches!(
                    gem.ipv6.as_ref().map(|p| &p.verdict),
                    Some(GeminiApiVerdict::RegionSupported)
                );
                let any_restricted = matches!(
                    gem.ipv4.as_ref().map(|p| &p.verdict),
                    Some(
                        GeminiApiVerdict::UnsupportedRegionOrFlaggedIp
                            | GeminiApiVerdict::PaidBillingRequiredRegion
                    )
                ) || matches!(
                    gem.ipv6.as_ref().map(|p| &p.verdict),
                    Some(
                        GeminiApiVerdict::UnsupportedRegionOrFlaggedIp
                            | GeminiApiVerdict::PaidBillingRequiredRegion
                    )
                );

                if !any_supported && any_restricted {
                    out.push(Finding {
                        rule_id: "ATTR-NET-GEMINI-GEO-RESTRICTED".to_string(),
                        severity: FindingSeverity::Warning,
                        scope: "network_endpoint_gemini".to_string(),
                        title: "Google Gemini API Geo-IP restriction detected on host egress".to_string(),
                        observed_evidence: vec![
                            format!(
                                "ipv4={}",
                                gem.ipv4
                                    .as_ref()
                                    .map(|p| p.verdict.badge())
                                    .unwrap_or("UNPROBED")
                            ),
                            format!(
                                "ipv6={}",
                                gem.ipv6
                                    .as_ref()
                                    .map(|p| p.verdict.badge())
                                    .unwrap_or("UNPROBED")
                            ),
                        ],
                        missing_evidence: vec![],
                        reversible_next_step: "Link a Paid Billing account if in EEA/UK/CH (`PAID_BILLING_ONLY_REGION`), or route AI SDK calls through Vertex AI / an eligible egress region.".to_string(),
                    });
                }
            }
        }

        // Track A AI Coding Agent & LLM API egress diagnostics
        let mut cf_challenged_targets = Vec::new();
        let mut geo_blocked_targets = Vec::new();
        for (label, rep_opt) in [
            ("api.openai.com", &self.openai_api),
            ("chatgpt.com (Codex)", &self.chatgpt_codex),
            ("api.anthropic.com (Claude Code)", &self.anthropic_api),
        ] {
            let Some(rep) = rep_opt else { continue };
            let v4_b = rep
                .ipv4
                .as_ref()
                .map(|p| p.verdict.badge())
                .unwrap_or("UNPROBED");
            let v6_b = rep
                .ipv6
                .as_ref()
                .map(|p| p.verdict.badge())
                .unwrap_or("UNPROBED");

            if let Some(hint) = &rep.split_stack_hint {
                out.push(Finding {
                    rule_id: "ATTR-NET-AI-DUALSTACK-SPLIT".to_string(),
                    severity: FindingSeverity::Warning,
                    scope: "network_endpoint_ai".to_string(),
                    title: format!("{label} egress reachability differs between IPv4 and IPv6"),
                    observed_evidence: vec![format!("{label}: ipv4={v4_b}, ipv6={v6_b}")],
                    missing_evidence: vec![],
                    reversible_next_step: hint.clone(),
                });
                continue;
            }

            let any_clean = rep.ipv4.as_ref().is_some_and(|p| p.verdict.is_clean())
                || rep.ipv6.as_ref().is_some_and(|p| p.verdict.is_clean());
            if any_clean {
                continue;
            }

            let any_cf = matches!(
                rep.ipv4.as_ref().map(|p| &p.verdict),
                Some(AiApiEgressVerdict::CloudflareChallengeOrWafBlock { .. })
            ) || matches!(
                rep.ipv6.as_ref().map(|p| &p.verdict),
                Some(AiApiEgressVerdict::CloudflareChallengeOrWafBlock { .. })
            );
            let any_geo = matches!(
                rep.ipv4.as_ref().map(|p| &p.verdict),
                Some(AiApiEgressVerdict::GeoOrAsnRestricted { .. })
            ) || matches!(
                rep.ipv6.as_ref().map(|p| &p.verdict),
                Some(AiApiEgressVerdict::GeoOrAsnRestricted { .. })
            );

            if any_cf {
                cf_challenged_targets.push(format!("{label} (ipv4={v4_b}, ipv6={v6_b})"));
            } else if any_geo {
                geo_blocked_targets.push(format!("{label} (ipv4={v4_b}, ipv6={v6_b})"));
            }
        }

        if !cf_challenged_targets.is_empty() {
            out.push(Finding {
                rule_id: "ATTR-NET-AI-CLOUDFLARE-CHALLENGE".to_string(),
                severity: FindingSeverity::Warning,
                scope: "network_endpoint_ai".to_string(),
                title: "Cloudflare Managed Challenge / WAF 403 intercepts AI CLI egress on this IP".to_string(),
                observed_evidence: cf_challenged_targets,
                missing_evidence: vec![],
                reversible_next_step: "For Codex CLI use direct API key auth (`OPENAI_API_KEY` against `api.openai.com`) instead of `chatgpt.com` browser OAuth, or route LLM API calls via an unflagged egress gateway.".to_string(),
            });
        }
        if !geo_blocked_targets.is_empty() {
            out.push(Finding {
                rule_id: "ATTR-NET-AI-GEO-RESTRICTED".to_string(),
                severity: FindingSeverity::Warning,
                scope: "network_endpoint_ai".to_string(),
                title: "Upstream LLM provider Geo-IP or datacenter-ASN restriction on host egress".to_string(),
                observed_evidence: geo_blocked_targets,
                missing_evidence: vec![],
                reversible_next_step: "Configure `OPENAI_BASE_URL` / `ANTHROPIC_BASE_URL` through an authorized API gateway (e.g. Cloudflare AI Gateway, Bedrock, or Vertex AI) or deploy API client workloads in a supported egress region.".to_string(),
            });
        }

        if let Some(yt) = &self.youtube_innertube {
            if let Some(hint) = &yt.split_stack_hint {
                out.push(Finding {
                    rule_id: "ATTR-NET-YOUTUBE-DUALSTACK-SPLIT".to_string(),
                    severity: FindingSeverity::Notice,
                    scope: "network_endpoint_youtube".to_string(),
                    title:
                        "YouTube innertube bot-wall posture differs between IPv4 and IPv6 egress"
                            .to_string(),
                    observed_evidence: vec![
                        format!(
                            "ipv4={}",
                            yt.ipv4
                                .as_ref()
                                .map(|p| p.verdict.badge())
                                .unwrap_or("UNPROBED")
                        ),
                        format!(
                            "ipv6={}",
                            yt.ipv6
                                .as_ref()
                                .map(|p| p.verdict.badge())
                                .unwrap_or("UNPROBED")
                        ),
                    ],
                    missing_evidence: vec![],
                    reversible_next_step: hint.clone(),
                });
            } else {
                let any_ok = matches!(
                    yt.ipv4.as_ref().map(|p| &p.verdict),
                    Some(YoutubeInnertubeVerdict::PlayabilityOk)
                ) || matches!(
                    yt.ipv6.as_ref().map(|p| &p.verdict),
                    Some(YoutubeInnertubeVerdict::PlayabilityOk)
                );
                let any_bot = matches!(
                    yt.ipv4.as_ref().map(|p| &p.verdict),
                    Some(
                        YoutubeInnertubeVerdict::BotCheckLoginRequired { .. }
                            | YoutubeInnertubeVerdict::EdgeHttpBlocked { .. }
                    )
                ) || matches!(
                    yt.ipv6.as_ref().map(|p| &p.verdict),
                    Some(
                        YoutubeInnertubeVerdict::BotCheckLoginRequired { .. }
                            | YoutubeInnertubeVerdict::EdgeHttpBlocked { .. }
                    )
                );
                if !any_ok && any_bot {
                    out.push(Finding {
                        rule_id: "ATTR-NET-YOUTUBE-BOT-WALL".to_string(),
                        severity: FindingSeverity::Notice,
                        scope: "network_endpoint_youtube".to_string(),
                        title: "YouTube innertube triggers Google ESF datacenter bot verification on egress".to_string(),
                        observed_evidence: vec![
                            format!(
                                "ipv4={}",
                                yt.ipv4
                                    .as_ref()
                                    .map(|p| p.verdict.badge())
                                    .unwrap_or("UNPROBED")
                            ),
                            format!(
                                "ipv6={}",
                                yt.ipv6
                                    .as_ref()
                                    .map(|p| p.verdict.badge())
                                    .unwrap_or("UNPROBED")
                            ),
                        ],
                        missing_evidence: vec![],
                        reversible_next_step: "Configure a BotGuard PO-Token provider or authenticated session for yt-dlp / Invidious / Piped workloads on this datacenter IP.".to_string(),
                    });
                }
            }
        }

        if !self.http3_quic_targets.is_empty() {
            let mut split_ev = Vec::new();
            let mut split_hint: Option<String> = None;
            let mut blocked_ev = Vec::new();

            for rep in &self.http3_quic_targets {
                let v4_b = rep
                    .ipv4
                    .as_ref()
                    .map(|p| p.verdict.badge())
                    .unwrap_or("UNPROBED");
                let v6_b = rep
                    .ipv6
                    .as_ref()
                    .map(|p| p.verdict.badge())
                    .unwrap_or("UNPROBED");
                if let Some(h) = &rep.split_stack_hint {
                    split_ev.push(format!("{} (ipv4={v4_b}, ipv6={v6_b})", rep.endpoint_id));
                    if split_hint.is_none() {
                        split_hint = Some(h.clone());
                    }
                    continue;
                }
                let any_clean = rep.ipv4.as_ref().is_some_and(|p| p.verdict.is_clean())
                    || rep.ipv6.as_ref().is_some_and(|p| p.verdict.is_clean());
                let any_impaired = rep
                    .ipv4
                    .as_ref()
                    .is_some_and(|p| p.verdict.is_udp443_impairment())
                    || rep
                        .ipv6
                        .as_ref()
                        .is_some_and(|p| p.verdict.is_udp443_impairment());
                if !any_clean && any_impaired {
                    blocked_ev.push(format!("{} (ipv4={v4_b}, ipv6={v6_b})", rep.endpoint_id));
                }
            }

            if let Some(hint) = split_hint {
                out.push(Finding {
                    rule_id: "ATTR-NET-UDP443-DUALSTACK-SPLIT".to_string(),
                    severity: FindingSeverity::Notice,
                    scope: "network_transport_http3".to_string(),
                    title: "UDP 443 HTTP/3 (QUIC) reachability differs between IPv4 and IPv6"
                        .to_string(),
                    observed_evidence: split_ev,
                    missing_evidence: vec![],
                    reversible_next_step: hint,
                });
            }
            if !blocked_ev.is_empty() {
                out.push(Finding {
                    rule_id: "ATTR-NET-UDP443-QUIC-BLOCKED".to_string(),
                    severity: FindingSeverity::Warning,
                    scope: "network_transport_http3".to_string(),
                    title: "UDP 443 HTTP/3 (QUIC v1 / 1200B PMTU) packets are blocked or blackholed".to_string(),
                    observed_evidence: blocked_ev,
                    missing_evidence: vec![],
                    reversible_next_step: "Verify host firewall (`nftables`/`ufw`) allows UDP 443, check tunnel MTU >= 1280, or disable HTTP/3 `Alt-Svc` advertisement if the provider's DDoS scrubber drops UDP 443.".to_string(),
                });
            }
        }

        out
    }
}
