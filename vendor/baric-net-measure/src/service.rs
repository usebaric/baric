//! Orthogonal, zero-copy protocol fact extractors for service capability and precheck calibration.
//!
//! ## Architectural Boundary
//! - **Owns**: Pure, bounded protocol-observation contracts and multi-fact extractors over
//!   [`AsHttpObservation`] (zero-copy [`crate::HttpObservationRef`] or owned [`crate::HttpObservation`]):
//!   - YouTube 3-method split (`youtube.watch_page.v1`, `youtube.player.v1`,
//!     `youtube.embed_start.v1`),
//!   - Reddit anonymous JSON vs. public listing (`reddit.anonymous_json.v1`,
//!     `reddit.public_listing.v1`),
//!   - LLM / API orthogonal authentication-gate prechecks (`api.auth_precheck.v1`),
//!   - Structured co-occurring/conflicting protocol signal retention ([`SignalConflict`]),
//!   - Precheck-vs-truth calibration confusion-matrix metrics.
//! - **Does not own**: Headless browser orchestration, session/cookie management,
//!   downstream caption/timedtext scenarios, automatic unlocking or tunnel switching,
//!   or **any IP quality / IP reputation / abuse-list classification**.

use serde::{Deserialize, Serialize};

use crate::evidence::{AsHttpObservation, BodyCoverage, ExecutionState, Field, ReasonCode};

/// Structured record retained whenever multiple competing or contradictory protocol signals
/// co-occur in the same observation, preventing arbitrary branch order from hiding evidence.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SignalConflictKind {
    /// Response carried `HTTP 429` alongside an explicit bot-challenge or consent redirect/body.
    RateLimitWithChallengeSignal,
    /// Non-2xx HTTP refusal status co-occurred with an embedded `"playabilityStatus":{"status":"OK"}`.
    HttpRefusalWithPlayablePayload,
    /// Both a bot challenge and a consent wall signal appeared in the same response.
    ChallengeAndConsentCoOccurred,
    /// Multiple competing API refusal signals (e.g. edge challenge, region block, auth gate) co-occurred.
    CompetingApiSignals,
    /// Non-200 HTTP status (e.g. 3xx redirect or 4xx/5xx refusal) co-occurred with a structured player payload.
    UnexpectedStatusWithPlayerPayload,
}

/// Co-occurring or conflicting protocol evidence preserved alongside orthogonal fact fields.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignalConflict {
    pub kind: SignalConflictKind,
    pub detail: String,
}

/// High-level watch-page precheck state (`youtube.watch_page.v1`).
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum YoutubeWatchPrecheck {
    Ok,
    ConsentWall,
    BotChallenge,
    LoginRequired,
    Unplayable,
    RateLimited,
    HttpRefusal,
}

/// Orthogonal multi-fact protocol extraction output for `youtube.watch_page.v1`.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct YoutubeWatchPageFacts {
    pub execution: ExecutionState,
    pub requests_dispatched: u64,
    pub http_status: Option<u16>,
    pub body_coverage: BodyCoverage,
    pub precheck: Field<YoutubeWatchPrecheck>,
    pub playability_status: Field<YoutubePlayerStatus>,
    pub consent_wall: Field<bool>,
    pub bot_challenge: Field<bool>,
    pub rate_limited: Field<bool>,
    /// A watch-page precheck can never establish embedded browser video playback.
    pub embed_start: Field<bool>,
    pub conflicts: Vec<SignalConflict>,
}

/// Extract pure `youtube.watch_page.v1` facts from a zero-copy or owned HTTP watch-page response
/// without discarding co-occurring rate-limit, redirect, or body signals.
#[must_use]
pub fn extract_youtube_watch_page_facts<O: AsHttpObservation>(
    observation: O,
) -> YoutubeWatchPageFacts {
    let obs = observation.as_http_observation();
    let embed_unsupported = Field::unsupported(ReasonCode::WatchPageIsNotEmbedPlayback);

    if let ExecutionState::NotRun { reason } = obs.execution() {
        let code = reason.clone();
        return YoutubeWatchPageFacts {
            execution: obs.execution().clone(),
            requests_dispatched: 0,
            http_status: None,
            body_coverage: obs.body_coverage(),
            precheck: Field::not_run(code.clone()),
            playability_status: Field::not_run(code.clone()),
            consent_wall: Field::not_run(code.clone()),
            bot_challenge: Field::not_run(code.clone()),
            rate_limited: Field::not_run(code),
            embed_start: embed_unsupported,
            conflicts: Vec::new(),
        };
    }

    let Some(status) = obs.http_status() else {
        let code = obs.transport().failure_reason_code();
        return YoutubeWatchPageFacts {
            execution: obs.execution().clone(),
            requests_dispatched: 1,
            http_status: None,
            body_coverage: obs.body_coverage(),
            precheck: Field::insufficient_evidence(code.clone()),
            playability_status: Field::insufficient_evidence(code),
            consent_wall: Field::unknown(ReasonCode::NotEstablished),
            bot_challenge: Field::unknown(ReasonCode::NotEstablished),
            rate_limited: Field::unknown(ReasonCode::NotEstablished),
            embed_start: embed_unsupported,
            conflicts: Vec::new(),
        };
    };

    let headers = obs.headers();
    let location = headers.location.unwrap_or("");
    let coverage = obs.body_coverage();
    let is_interrupted = matches!(obs.execution(), ExecutionState::Interrupted { .. });
    let text = if coverage == BodyCoverage::Skipped {
        std::borrow::Cow::Borrowed("")
    } else {
        String::from_utf8_lossy(obs.body())
    };

    // Only extract embedded watch-page JSON markers when coverage is Complete or an explicit
    // bounded PrefixOnly read (never when Skipped or Unknown).
    let watch_playability_obj = if !is_interrupted
        && matches!(coverage, BodyCoverage::Complete | BodyCoverage::PrefixOnly)
    {
        extract_balanced_json_object(&text, "\"playabilityStatus\"")
            .and_then(|sub| serde_json::from_str::<serde_json::Value>(sub).ok())
    } else {
        None
    };
    let parsed_playability = watch_playability_obj
        .as_ref()
        .and_then(|ps| ps.get("status").and_then(serde_json::Value::as_str))
        .map(YoutubePlayerStatus::from_wire_token);
    let watch_playability_reason = watch_playability_obj
        .as_ref()
        .and_then(|ps| ps.get("reason").and_then(serde_json::Value::as_str))
        .unwrap_or("");

    let is_200_playable_ok =
        status == 200 && matches!(parsed_playability, Some(YoutubePlayerStatus::Ok));
    let is_rate_limited = status == 429;
    let inspectable_body =
        !is_interrupted && !matches!(coverage, BodyCoverage::Skipped | BodyCoverage::Unknown);
    let has_bot_signal = location.contains("/sorry/")
        || contains_explicit_youtube_bot_text(watch_playability_reason)
        || (!is_200_playable_ok && inspectable_body && contains_explicit_youtube_bot_text(&text));
    let has_consent_signal = location.contains("consent.youtube.com")
        || (!is_200_playable_ok
            && inspectable_body
            && (text.contains("Before you continue to YouTube")
                || text.contains("consent.youtube.com")));

    let mut conflicts = Vec::new();
    if is_rate_limited && (has_bot_signal || has_consent_signal) {
        conflicts.push(SignalConflict {
            kind: SignalConflictKind::RateLimitWithChallengeSignal,
            detail: "HTTP 429 co-occurred with explicit challenge or consent redirect/markup"
                .to_owned(),
        });
    }
    if has_bot_signal && has_consent_signal {
        conflicts.push(SignalConflict {
            kind: SignalConflictKind::ChallengeAndConsentCoOccurred,
            detail: "both bot-challenge and consent-wall markers appeared in watch response"
                .to_owned(),
        });
    }
    if status >= 400 && matches!(parsed_playability, Some(YoutubePlayerStatus::Ok)) {
        conflicts.push(SignalConflict {
            kind: SignalConflictKind::HttpRefusalWithPlayablePayload,
            detail: format!("HTTP {status} co-occurred with playabilityStatus.status=OK"),
        });
    }

    let rate_limited = if is_rate_limited {
        Field::observed(true)
    } else if is_200_playable_ok {
        Field::observed(false)
    } else {
        Field::unknown(ReasonCode::NotEstablished)
    };

    let bot_challenge = if has_bot_signal {
        Field::observed(true)
    } else {
        Field::unknown(ReasonCode::NotEstablished)
    };

    let consent_wall = if has_consent_signal {
        Field::observed(true)
    } else {
        Field::unknown(ReasonCode::NotEstablished)
    };

    let playability_field = match parsed_playability.clone() {
        Some(st) => Field::observed(st),
        None if is_interrupted
            || matches!(
                coverage,
                BodyCoverage::PrefixOnly | BodyCoverage::Skipped | BodyCoverage::Unknown
            ) =>
        {
            Field::insufficient_evidence(ReasonCode::IncompleteInput)
        }
        None => Field::unknown(ReasonCode::NotEstablished),
    };

    let precheck = if conflicts
        .iter()
        .any(|c| c.kind == SignalConflictKind::HttpRefusalWithPlayablePayload)
    {
        Field::conflicting_evidence(ReasonCode::ConflictingProtocolSignals)
    } else if is_rate_limited {
        Field::observed(YoutubeWatchPrecheck::RateLimited)
    } else if is_200_playable_ok {
        Field::observed(YoutubeWatchPrecheck::Ok)
    } else if has_bot_signal && has_consent_signal {
        Field::conflicting_evidence(ReasonCode::ConflictingProtocolSignals)
    } else if has_bot_signal {
        Field::observed(YoutubeWatchPrecheck::BotChallenge)
    } else if has_consent_signal {
        Field::observed(YoutubeWatchPrecheck::ConsentWall)
    } else if matches!(parsed_playability, Some(YoutubePlayerStatus::LoginRequired)) {
        Field::observed(YoutubeWatchPrecheck::LoginRequired)
    } else if matches!(
        parsed_playability,
        Some(
            YoutubePlayerStatus::Unplayable
                | YoutubePlayerStatus::ContentCheckRequired
                | YoutubePlayerStatus::AgeVerificationRequired
                | YoutubePlayerStatus::Error
        )
    ) {
        Field::observed(YoutubeWatchPrecheck::Unplayable)
    } else if matches!(status, 401 | 403 | 404 | 451) {
        Field::observed(YoutubeWatchPrecheck::HttpRefusal)
    } else if is_interrupted
        || matches!(
            coverage,
            BodyCoverage::PrefixOnly | BodyCoverage::Skipped | BodyCoverage::Unknown
        )
    {
        Field::insufficient_evidence(ReasonCode::IncompleteInput)
    } else {
        Field::unknown(ReasonCode::UnexpectedWatchRepresentation)
    };

    YoutubeWatchPageFacts {
        execution: obs.execution().clone(),
        requests_dispatched: 1,
        http_status: Some(status),
        body_coverage: coverage,
        precheck,
        playability_status: playability_field,
        consent_wall,
        bot_challenge,
        rate_limited,
        embed_start: embed_unsupported,
        conflicts,
    }
}

/// Raw `playabilityStatus.status` token observed in `youtube.player.v1`.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum YoutubePlayerStatus {
    Ok,
    LiveStreamOffline,
    LoginRequired,
    Unplayable,
    ContentCheckRequired,
    AgeVerificationRequired,
    Error,
    Unrecognized(String),
}

impl YoutubePlayerStatus {
    /// Parse a YouTube `playabilityStatus.status` wire token without folding offline into `Ok`.
    #[must_use]
    pub fn from_wire_token(token: &str) -> Self {
        match token.trim() {
            "OK" => Self::Ok,
            "LIVE_STREAM_OFFLINE" => Self::LiveStreamOffline,
            "LOGIN_REQUIRED" => Self::LoginRequired,
            "UNPLAYABLE" => Self::Unplayable,
            "CONTENT_CHECK_REQUIRED" => Self::ContentCheckRequired,
            "AGE_VERIFICATION_REQUIRED" => Self::AgeVerificationRequired,
            "ERROR" => Self::Error,
            other => Self::Unrecognized(other.to_owned()),
        }
    }
}

/// Normalized player precheck outcome separating `Ok`, `Offline`, and `Restricted`.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum YoutubePlayerPrecheck {
    Ok,
    Offline,
    Restricted,
}

/// Orthogonal multi-fact protocol extraction output for `youtube.player.v1`.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct YoutubePlayerFacts {
    pub execution: ExecutionState,
    pub requests_dispatched: u64,
    pub http_status: Option<u16>,
    pub body_coverage: BodyCoverage,
    pub player_status: Field<YoutubePlayerStatus>,
    pub precheck: Field<YoutubePlayerPrecheck>,
    pub login_required: Field<bool>,
    pub bot_challenge: Field<bool>,
    pub geo_or_policy_restricted: Field<bool>,
    pub rate_limited: Field<bool>,
    pub http_refusal: Field<bool>,
    pub service_refusal: Field<bool>,
    /// Attribution cause remains unestablished unless explicitly stated by protocol text.
    pub cause: Field<String>,
    pub service_capability: Field<bool>,
    /// A player JSON reply never establishes browser embedded playback.
    pub embed_start: Field<bool>,
    /// Verbatim `playabilityStatus.reason` text when present in the player payload.
    pub raw_playability_reason: Option<String>,
    pub diagnostic_reason: Option<String>,
    pub conflicts: Vec<SignalConflict>,
}

/// Extract a balanced `{ ... }` JSON sub-object immediately following `"field_token":` inside
/// bounded HTML watch-page script snippets (`youtube.watch_page.v1`).
#[must_use]
pub fn extract_balanced_json_object<'a>(snippet: &'a str, field_token: &str) -> Option<&'a str> {
    let mut search_from = 0_usize;
    let obj_slice = loop {
        let rest = snippet.get(search_from..)?;
        let rel_idx = rest.find(field_token)?;
        let after_key_idx = search_from + rel_idx + field_token.len();
        search_from = after_key_idx;
        let after_key = snippet.get(after_key_idx..)?.trim_start();
        let Some(after_colon) = after_key.strip_prefix(':') else {
            continue;
        };
        let trimmed_val = after_colon.trim_start();
        if trimmed_val.starts_with('{') {
            break trimmed_val;
        }
    };

    extract_leading_balanced_braces(obj_slice)
}

fn extract_leading_balanced_braces(obj_slice: &str) -> Option<&str> {
    if !obj_slice.starts_with('{') {
        return None;
    }
    let mut depth = 0_usize;
    let mut in_str = false;
    let mut escaped = false;
    for (pos, ch) in obj_slice.char_indices() {
        if in_str {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_str = false;
            }
            continue;
        }
        match ch {
            '"' => in_str = true,
            '{' => depth = depth.saturating_add(1),
            '}' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return obj_slice.get(..=pos);
                }
            }
            _ => {}
        }
    }
    None
}

const MAX_JSON_PREFIX_DEPTH: usize = 128;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PrefixScan<T> {
    Complete(T),
    Truncated,
    Invalid,
}

struct Rfc8259PrefixScanner<'a, 'b> {
    input: &'a str,
    bytes: &'a [u8],
    idx: usize,
    target_root_field: Option<&'b str>,
    captured_root_object: Option<&'a str>,
}

impl<'a, 'b> Rfc8259PrefixScanner<'a, 'b> {
    fn new(input: &'a str, target_root_field: Option<&'b str>) -> Self {
        Self {
            input,
            bytes: input.as_bytes(),
            idx: 0,
            target_root_field,
            captured_root_object: None,
        }
    }

    fn skip_ws(&mut self) {
        while self.idx < self.bytes.len()
            && matches!(self.bytes[self.idx], b' ' | b'\t' | b'\r' | b'\n')
        {
            self.idx += 1;
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.idx).copied()
    }

    fn scan_string(&mut self) -> PrefixScan<&'a str> {
        let start = self.idx;
        self.idx += 1; // opening `"`
        while self.idx < self.bytes.len() {
            let b = self.bytes[self.idx];
            if b == b'"' {
                let end = self.idx;
                self.idx += 1;
                let Some(slice) = self.input.get(start..=end) else {
                    return PrefixScan::Invalid;
                };
                return if serde_json::from_str::<serde::de::IgnoredAny>(slice).is_ok() {
                    PrefixScan::Complete(slice)
                } else {
                    PrefixScan::Invalid
                };
            }
            if b < 0x20 {
                return PrefixScan::Invalid;
            }
            if b == b'\\' {
                self.idx += 1;
                let Some(esc) = self.peek() else {
                    return PrefixScan::Truncated;
                };
                match esc {
                    b'"' | b'\\' | b'/' | b'b' | b'f' | b'n' | b'r' | b't' => {
                        self.idx += 1;
                    }
                    b'u' => {
                        self.idx += 1;
                        for _ in 0..4 {
                            let Some(hb) = self.peek() else {
                                return PrefixScan::Truncated;
                            };
                            if !hb.is_ascii_hexdigit() {
                                return PrefixScan::Invalid;
                            }
                            self.idx += 1;
                        }
                    }
                    _ => return PrefixScan::Invalid,
                }
                continue;
            }
            self.idx += 1;
        }
        PrefixScan::Truncated
    }

    fn scan_literal(&mut self, expected: &[u8]) -> PrefixScan<()> {
        for &eb in expected {
            let Some(b) = self.peek() else {
                return PrefixScan::Truncated;
            };
            if b != eb {
                return PrefixScan::Invalid;
            }
            self.idx += 1;
        }
        PrefixScan::Complete(())
    }

    fn scan_number(&mut self) -> PrefixScan<()> {
        if self.peek() == Some(b'-') {
            self.idx += 1;
            if self.peek().is_none() {
                return PrefixScan::Truncated;
            }
        }
        match self.peek() {
            Some(b'0') => {
                self.idx += 1;
                if self.peek().is_some_and(|b| b.is_ascii_digit()) {
                    return PrefixScan::Invalid;
                }
            }
            Some(b'1'..=b'9') => {
                self.idx += 1;
                while self.peek().is_some_and(|b| b.is_ascii_digit()) {
                    self.idx += 1;
                }
            }
            Some(_) => return PrefixScan::Invalid,
            None => return PrefixScan::Truncated,
        }
        if self.peek() == Some(b'.') {
            self.idx += 1;
            match self.peek() {
                Some(b) if b.is_ascii_digit() => {
                    self.idx += 1;
                    while self.peek().is_some_and(|d| d.is_ascii_digit()) {
                        self.idx += 1;
                    }
                }
                Some(_) => return PrefixScan::Invalid,
                None => return PrefixScan::Truncated,
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.idx += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.idx += 1;
            }
            match self.peek() {
                Some(b) if b.is_ascii_digit() => {
                    self.idx += 1;
                    while self.peek().is_some_and(|d| d.is_ascii_digit()) {
                        self.idx += 1;
                    }
                }
                Some(_) => return PrefixScan::Invalid,
                None => return PrefixScan::Truncated,
            }
        }
        PrefixScan::Complete(())
    }

    fn scan_array(&mut self, depth: usize) -> PrefixScan<()> {
        if depth > MAX_JSON_PREFIX_DEPTH {
            return PrefixScan::Invalid;
        }
        self.idx += 1; // `[`
        self.skip_ws();
        let Some(first) = self.peek() else {
            return PrefixScan::Truncated;
        };
        if first == b']' {
            self.idx += 1;
            return PrefixScan::Complete(());
        }
        loop {
            match self.scan_value(depth + 1) {
                PrefixScan::Complete(_) => {}
                PrefixScan::Truncated => return PrefixScan::Truncated,
                PrefixScan::Invalid => return PrefixScan::Invalid,
            }
            self.skip_ws();
            match self.peek() {
                None => return PrefixScan::Truncated,
                Some(b',') => {
                    self.idx += 1;
                    self.skip_ws();
                    if self.peek().is_none() {
                        return PrefixScan::Truncated;
                    }
                }
                Some(b']') => {
                    self.idx += 1;
                    return PrefixScan::Complete(());
                }
                Some(_) => return PrefixScan::Invalid,
            }
        }
    }

    fn scan_object(&mut self, depth: usize) -> PrefixScan<&'a str> {
        if depth > MAX_JSON_PREFIX_DEPTH {
            return PrefixScan::Invalid;
        }
        let obj_start = self.idx;
        self.idx += 1; // `{`
        self.skip_ws();
        let Some(first) = self.peek() else {
            return PrefixScan::Truncated;
        };
        if first == b'}' {
            let end = self.idx;
            self.idx += 1;
            return self
                .input
                .get(obj_start..=end)
                .map_or(PrefixScan::Invalid, PrefixScan::Complete);
        }
        loop {
            if self.peek() != Some(b'"') {
                return PrefixScan::Invalid;
            }
            let key_raw = match self.scan_string() {
                PrefixScan::Complete(s) => s,
                PrefixScan::Truncated => return PrefixScan::Truncated,
                PrefixScan::Invalid => return PrefixScan::Invalid,
            };
            let matches_root_target = depth == 1
                && self.target_root_field.is_some_and(|want| {
                    serde_json::from_str::<String>(key_raw)
                        .ok()
                        .is_some_and(|k| k == want)
                });

            self.skip_ws();
            match self.peek() {
                None => return PrefixScan::Truncated,
                Some(b':') => self.idx += 1,
                Some(_) => return PrefixScan::Invalid,
            }
            self.skip_ws();
            if self.peek().is_none() {
                return PrefixScan::Truncated;
            }

            match self.scan_value(depth + 1) {
                PrefixScan::Complete(maybe_obj_slice) => {
                    if matches_root_target {
                        self.captured_root_object = maybe_obj_slice;
                    }
                }
                PrefixScan::Truncated => return PrefixScan::Truncated,
                PrefixScan::Invalid => return PrefixScan::Invalid,
            }

            self.skip_ws();
            match self.peek() {
                None => return PrefixScan::Truncated,
                Some(b',') => {
                    self.idx += 1;
                    self.skip_ws();
                    if self.peek().is_none() {
                        return PrefixScan::Truncated;
                    }
                }
                Some(b'}') => {
                    let end = self.idx;
                    self.idx += 1;
                    return self
                        .input
                        .get(obj_start..=end)
                        .map_or(PrefixScan::Invalid, PrefixScan::Complete);
                }
                Some(_) => return PrefixScan::Invalid,
            }
        }
    }

    fn scan_value(&mut self, depth: usize) -> PrefixScan<Option<&'a str>> {
        let Some(b) = self.peek() else {
            return PrefixScan::Truncated;
        };
        match b {
            b'{' => match self.scan_object(depth) {
                PrefixScan::Complete(obj_slice) => PrefixScan::Complete(Some(obj_slice)),
                PrefixScan::Truncated => PrefixScan::Truncated,
                PrefixScan::Invalid => PrefixScan::Invalid,
            },
            b'[' => match self.scan_array(depth) {
                PrefixScan::Complete(()) => PrefixScan::Complete(None),
                PrefixScan::Truncated => PrefixScan::Truncated,
                PrefixScan::Invalid => PrefixScan::Invalid,
            },
            b'"' => match self.scan_string() {
                PrefixScan::Complete(_) => PrefixScan::Complete(None),
                PrefixScan::Truncated => PrefixScan::Truncated,
                PrefixScan::Invalid => PrefixScan::Invalid,
            },
            b't' => match self.scan_literal(b"true") {
                PrefixScan::Complete(()) => PrefixScan::Complete(None),
                PrefixScan::Truncated => PrefixScan::Truncated,
                PrefixScan::Invalid => PrefixScan::Invalid,
            },
            b'f' => match self.scan_literal(b"false") {
                PrefixScan::Complete(()) => PrefixScan::Complete(None),
                PrefixScan::Truncated => PrefixScan::Truncated,
                PrefixScan::Invalid => PrefixScan::Invalid,
            },
            b'n' => match self.scan_literal(b"null") {
                PrefixScan::Complete(()) => PrefixScan::Complete(None),
                PrefixScan::Truncated => PrefixScan::Truncated,
                PrefixScan::Invalid => PrefixScan::Invalid,
            },
            b'-' | b'0'..=b'9' => match self.scan_number() {
                PrefixScan::Complete(()) => PrefixScan::Complete(None),
                PrefixScan::Truncated => PrefixScan::Truncated,
                PrefixScan::Invalid => PrefixScan::Invalid,
            },
            _ => PrefixScan::Invalid,
        }
    }
}

fn validate_and_extract_root_json_object_field<'a>(
    json_prefix: &'a str,
    target_field: Option<&str>,
) -> Result<Option<&'a str>, ()> {
    let mut scanner = Rfc8259PrefixScanner::new(json_prefix, target_field);
    scanner.skip_ws();
    match scanner.peek() {
        None => return Ok(None),
        Some(b'{') => {}
        Some(_) => return Err(()),
    }
    match scanner.scan_object(1) {
        PrefixScan::Complete(_) => {
            scanner.skip_ws();
            if scanner.idx < scanner.bytes.len() {
                return Err(());
            }
            Ok(scanner.captured_root_object)
        }
        PrefixScan::Truncated => Ok(scanner.captured_root_object),
        PrefixScan::Invalid => Err(()),
    }
}

/// Extract a **top-level** (`depth == 1`) `{ ... }` JSON object field from a bounded `PrefixOnly`
/// JSON document (`youtube.player.v1`) while strictly validating RFC 8259 JSON token syntax across
/// the entire captured prefix (before, inside, and after `field_name`).
///
/// Rejects HTML documents (`<html>...`), non-object JSON roots, string-literal occurrences,
/// nested objects (`{"wrapper":{"playabilityStatus":...}}`), and malformed JSON prefixes with
/// invalid tokens or trailing garbage after `field_name`.
#[must_use]
pub fn extract_top_level_json_object_field<'a>(
    json_prefix: &'a str,
    field_name: &str,
) -> Option<&'a str> {
    validate_and_extract_root_json_object_field(json_prefix, Some(field_name))
        .ok()
        .flatten()
}

fn contains_explicit_youtube_bot_text(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    lower.contains("confirm you're not a bot")
        || text.contains("confirm you’re not a bot")
        || lower.contains("google.com/sorry")
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PlayerParseAbsence {
    IncompleteInput,
    UnexpectedRepresentation,
    UnexpectedSchema,
}

/// Extract pure `youtube.player.v1` facts from a zero-copy or owned HTTP player observation.
///
/// Strictly separates:
/// - `UnexpectedRepresentation`: wrong media type (e.g. `text/html` watch page or proxy HTML, even
///   if it contains an embedded `"playabilityStatus":{"status":"OK"}` substring) or non-object syntax;
/// - `UnexpectedSchema`: complete valid JSON object lacking `playabilityStatus` or carrying an
///   unrecognized status token;
/// - `IncompleteInput`: `Skipped`, `Unknown`, `Interrupted`, or `PrefixOnly` JSON truncated before
///   top-level `playabilityStatus` closed;
/// - `HttpRefusal` / `RateLimited` vs. `ConflictingProtocolSignals`.
#[must_use]
pub fn extract_youtube_player_facts<O: AsHttpObservation>(observation: O) -> YoutubePlayerFacts {
    let obs = observation.as_http_observation();
    let embed_unsupported = Field::unsupported(ReasonCode::PlayerPrecheckIsNotEmbedPlayback);

    if let ExecutionState::NotRun { reason } = obs.execution() {
        let code = reason.clone();
        let diag = code.as_str().to_owned();
        return YoutubePlayerFacts {
            execution: obs.execution().clone(),
            requests_dispatched: 0,
            http_status: None,
            body_coverage: obs.body_coverage(),
            player_status: Field::not_run(code.clone()),
            precheck: Field::not_run(code.clone()),
            login_required: Field::not_run(code.clone()),
            bot_challenge: Field::not_run(code.clone()),
            geo_or_policy_restricted: Field::not_run(code.clone()),
            rate_limited: Field::not_run(code.clone()),
            http_refusal: Field::not_run(code.clone()),
            service_refusal: Field::not_run(code.clone()),
            cause: Field::not_run(code.clone()),
            service_capability: Field::not_run(code),
            embed_start: embed_unsupported,
            raw_playability_reason: None,
            diagnostic_reason: Some(diag),
            conflicts: Vec::new(),
        };
    }

    let Some(status) = obs.http_status() else {
        let code = obs.transport().failure_reason_code();
        let diag = code.as_str().to_owned();
        return YoutubePlayerFacts {
            execution: obs.execution().clone(),
            requests_dispatched: 1,
            http_status: None,
            body_coverage: obs.body_coverage(),
            player_status: Field::insufficient_evidence(code.clone()),
            precheck: Field::insufficient_evidence(code.clone()),
            login_required: Field::unknown(ReasonCode::NotEstablished),
            bot_challenge: Field::unknown(ReasonCode::NotEstablished),
            geo_or_policy_restricted: Field::unknown(ReasonCode::NotEstablished),
            rate_limited: Field::unknown(ReasonCode::NotEstablished),
            http_refusal: Field::unknown(ReasonCode::NotEstablished),
            service_refusal: Field::unknown(ReasonCode::NotEstablished),
            cause: Field::insufficient_evidence(code.clone()),
            service_capability: Field::insufficient_evidence(code),
            embed_start: embed_unsupported,
            raw_playability_reason: None,
            diagnostic_reason: Some(diag),
            conflicts: Vec::new(),
        };
    };

    let coverage = obs.body_coverage();
    let is_interrupted = matches!(obs.execution(), ExecutionState::Interrupted { .. });
    let ct_lower = obs
        .headers()
        .content_type
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    let has_non_json_content_type = !ct_lower.is_empty() && !ct_lower.contains("json");

    let body_text = if coverage == BodyCoverage::Skipped {
        std::borrow::Cow::Borrowed("")
    } else {
        String::from_utf8_lossy(obs.body())
    };
    let trimmed_body = body_text.trim_start();
    let location = obs.headers().location.unwrap_or("");
    let explicit_bot_wire = (coverage != BodyCoverage::Skipped
        && contains_explicit_youtube_bot_text(&body_text))
        || location.contains("/sorry/");

    let (playability_value, parse_absence): (Option<serde_json::Value>, PlayerParseAbsence) =
        if is_interrupted || coverage == BodyCoverage::Skipped {
            (None, PlayerParseAbsence::IncompleteInput)
        } else if has_non_json_content_type {
            (None, PlayerParseAbsence::UnexpectedRepresentation)
        } else if coverage == BodyCoverage::Complete {
            match serde_json::from_slice::<serde_json::Value>(obs.body()) {
                Ok(serde_json::Value::Object(map)) => (
                    map.get("playabilityStatus").cloned(),
                    PlayerParseAbsence::UnexpectedSchema,
                ),
                Ok(_) | Err(_) => (None, PlayerParseAbsence::UnexpectedRepresentation),
            }
        } else if coverage == BodyCoverage::PrefixOnly {
            if trimmed_body.is_empty() {
                (None, PlayerParseAbsence::IncompleteInput)
            } else {
                match validate_and_extract_root_json_object_field(
                    &body_text,
                    Some("playabilityStatus"),
                ) {
                    Err(()) => (None, PlayerParseAbsence::UnexpectedRepresentation),
                    Ok(Some(sub)) => match serde_json::from_str::<serde_json::Value>(sub) {
                        Ok(val @ serde_json::Value::Object(_)) => {
                            (Some(val), PlayerParseAbsence::IncompleteInput)
                        }
                        Ok(_) => (None, PlayerParseAbsence::IncompleteInput),
                        Err(_) => (None, PlayerParseAbsence::UnexpectedRepresentation),
                    },
                    Ok(None) => (None, PlayerParseAbsence::IncompleteInput),
                }
            }
        } else {
            // BodyCoverage::Unknown: caller did not establish body coverage, so never claim
            // positive playability from unverified buffers; reject obvious non-JSON (`<html`)
            // and otherwise report IncompleteInput.
            if trimmed_body.is_empty() {
                (None, PlayerParseAbsence::IncompleteInput)
            } else if !trimmed_body.starts_with('{') {
                (None, PlayerParseAbsence::UnexpectedRepresentation)
            } else {
                (None, PlayerParseAbsence::IncompleteInput)
            }
        };

    let raw_playability_reason = playability_value
        .as_ref()
        .and_then(|ps| ps.get("reason").and_then(serde_json::Value::as_str))
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned);

    if status == 429 {
        let mut conflicts = Vec::new();
        let bot_field = if explicit_bot_wire {
            conflicts.push(SignalConflict {
                kind: SignalConflictKind::RateLimitWithChallengeSignal,
                detail: "HTTP 429 co-occurred with explicit YouTube bot-challenge marker"
                    .to_owned(),
            });
            Field::observed(true)
        } else {
            Field::unknown(ReasonCode::NotEstablished)
        };
        return YoutubePlayerFacts {
            execution: obs.execution().clone(),
            requests_dispatched: 1,
            http_status: Some(status),
            body_coverage: coverage,
            player_status: Field::insufficient_evidence(ReasonCode::RateLimited),
            precheck: Field::insufficient_evidence(ReasonCode::RateLimited),
            login_required: Field::unknown(ReasonCode::NotEstablished),
            bot_challenge: bot_field,
            geo_or_policy_restricted: Field::unknown(ReasonCode::NotEstablished),
            rate_limited: Field::observed(true),
            http_refusal: Field::observed(true),
            service_refusal: Field::observed(true),
            cause: Field::observed("http_429_rate_limit".to_owned()),
            service_capability: Field::insufficient_evidence(ReasonCode::RateLimited),
            embed_start: embed_unsupported,
            raw_playability_reason,
            diagnostic_reason: Some("rate_limited".to_owned()),
            conflicts,
        };
    }

    if let Some(ps_obj) = playability_value
        && let Some(raw_status) = ps_obj.get("status").and_then(serde_json::Value::as_str)
    {
        let parsed_status = YoutubePlayerStatus::from_wire_token(raw_status);
        let ps_serialized = ps_obj.to_string();
        let ps_lower = ps_serialized.to_ascii_lowercase();
        let bot_in_playability =
            contains_explicit_youtube_bot_text(&ps_serialized) || location.contains("/sorry/");
        let geo_in_playability =
            ps_lower.contains("country") || ps_lower.contains("uploader has not made");
        let mut conflicts = Vec::new();

        let is_http_refusal = status >= 400;

        if is_http_refusal
            && matches!(
                parsed_status,
                YoutubePlayerStatus::Ok | YoutubePlayerStatus::LiveStreamOffline
            )
        {
            let kind = if parsed_status == YoutubePlayerStatus::Ok {
                SignalConflictKind::HttpRefusalWithPlayablePayload
            } else {
                SignalConflictKind::UnexpectedStatusWithPlayerPayload
            };
            conflicts.push(SignalConflict {
                kind,
                detail: format!(
                    "HTTP {status} co-occurred with playabilityStatus.status={raw_status}"
                ),
            });
            return YoutubePlayerFacts {
                execution: obs.execution().clone(),
                requests_dispatched: 1,
                http_status: Some(status),
                body_coverage: coverage,
                player_status: Field::observed(parsed_status),
                precheck: Field::conflicting_evidence(ReasonCode::ConflictingProtocolSignals),
                login_required: Field::observed(false),
                bot_challenge: Field::unknown(ReasonCode::NotEstablished),
                geo_or_policy_restricted: Field::unknown(ReasonCode::NotEstablished),
                rate_limited: Field::unknown(ReasonCode::NotEstablished),
                http_refusal: Field::observed(true),
                service_refusal: Field::conflicting_evidence(
                    ReasonCode::ConflictingProtocolSignals,
                ),
                cause: Field::conflicting_evidence(ReasonCode::ConflictingProtocolSignals),
                service_capability: Field::conflicting_evidence(
                    ReasonCode::ConflictingProtocolSignals,
                ),
                embed_start: embed_unsupported,
                raw_playability_reason,
                diagnostic_reason: Some("conflicting_protocol_signals".to_owned()),
                conflicts,
            };
        }

        if status != 200 && !is_http_refusal {
            conflicts.push(SignalConflict {
                kind: SignalConflictKind::UnexpectedStatusWithPlayerPayload,
                detail: format!(
                    "Non-200 HTTP {status} co-occurred with playabilityStatus.status={raw_status}"
                ),
            });
            return YoutubePlayerFacts {
                execution: obs.execution().clone(),
                requests_dispatched: 1,
                http_status: Some(status),
                body_coverage: coverage,
                player_status: Field::observed(parsed_status),
                precheck: Field::unknown(ReasonCode::UnexpectedHttpStatus),
                login_required: Field::unknown(ReasonCode::NotEstablished),
                bot_challenge: Field::unknown(ReasonCode::NotEstablished),
                geo_or_policy_restricted: Field::unknown(ReasonCode::NotEstablished),
                rate_limited: Field::unknown(ReasonCode::NotEstablished),
                http_refusal: Field::observed(false),
                service_refusal: Field::unknown(ReasonCode::NotEstablished),
                cause: Field::unknown(ReasonCode::UnexpectedHttpStatus),
                service_capability: Field::unknown(ReasonCode::UnexpectedHttpStatus),
                embed_start: embed_unsupported,
                raw_playability_reason,
                diagnostic_reason: Some("unexpected_http_status".to_owned()),
                conflicts,
            };
        }

        match parsed_status.clone() {
            YoutubePlayerStatus::Ok => {
                return YoutubePlayerFacts {
                    execution: obs.execution().clone(),
                    requests_dispatched: 1,
                    http_status: Some(status),
                    body_coverage: coverage,
                    player_status: Field::observed(parsed_status),
                    precheck: Field::observed(YoutubePlayerPrecheck::Ok),
                    login_required: Field::observed(false),
                    bot_challenge: Field::unknown(ReasonCode::NotEstablished),
                    geo_or_policy_restricted: Field::observed(false),
                    rate_limited: Field::unknown(ReasonCode::NotEstablished),
                    http_refusal: Field::observed(false),
                    service_refusal: Field::observed(false),
                    cause: Field::unknown(ReasonCode::NoneObserved),
                    service_capability: Field::unknown(ReasonCode::PrecheckOnly),
                    embed_start: embed_unsupported,
                    raw_playability_reason,
                    diagnostic_reason: None,
                    conflicts,
                };
            }
            YoutubePlayerStatus::LiveStreamOffline => {
                return YoutubePlayerFacts {
                    execution: obs.execution().clone(),
                    requests_dispatched: 1,
                    http_status: Some(status),
                    body_coverage: coverage,
                    player_status: Field::observed(parsed_status),
                    precheck: Field::observed(YoutubePlayerPrecheck::Offline),
                    login_required: Field::observed(false),
                    bot_challenge: Field::unknown(ReasonCode::NotEstablished),
                    geo_or_policy_restricted: Field::observed(false),
                    rate_limited: Field::unknown(ReasonCode::NotEstablished),
                    http_refusal: Field::observed(false),
                    service_refusal: Field::observed(false),
                    cause: Field::observed("live_stream_offline".to_owned()),
                    service_capability: Field::unknown(ReasonCode::TargetStreamOffline),
                    embed_start: embed_unsupported,
                    raw_playability_reason,
                    diagnostic_reason: Some("live_stream_offline".to_owned()),
                    conflicts,
                };
            }
            YoutubePlayerStatus::LoginRequired => {
                let bot_field = if bot_in_playability {
                    Field::observed(true)
                } else {
                    Field::unknown(ReasonCode::NotEstablished)
                };
                return YoutubePlayerFacts {
                    execution: obs.execution().clone(),
                    requests_dispatched: 1,
                    http_status: Some(status),
                    body_coverage: coverage,
                    player_status: Field::observed(parsed_status),
                    precheck: Field::observed(YoutubePlayerPrecheck::Restricted),
                    login_required: Field::observed(true),
                    bot_challenge: bot_field,
                    geo_or_policy_restricted: if geo_in_playability {
                        Field::observed(true)
                    } else {
                        Field::unknown(ReasonCode::NotEstablished)
                    },
                    rate_limited: Field::unknown(ReasonCode::NotEstablished),
                    http_refusal: Field::observed(is_http_refusal),
                    service_refusal: Field::observed(true),
                    cause: Field::unknown(ReasonCode::LoginOrChallengeOriginUnproven),
                    service_capability: Field::unknown(ReasonCode::LoginRequired),
                    embed_start: embed_unsupported,
                    raw_playability_reason,
                    diagnostic_reason: Some(if bot_in_playability {
                        "bot_challenge".to_owned()
                    } else {
                        "login_required".to_owned()
                    }),
                    conflicts,
                };
            }
            YoutubePlayerStatus::Unplayable
            | YoutubePlayerStatus::ContentCheckRequired
            | YoutubePlayerStatus::AgeVerificationRequired
            | YoutubePlayerStatus::Error => {
                let cause = if geo_in_playability {
                    Field::observed("country_or_uploader_geo_policy".to_owned())
                } else {
                    Field::unknown(ReasonCode::ClientOrContentRestrictionCauseUnproven)
                };
                return YoutubePlayerFacts {
                    execution: obs.execution().clone(),
                    requests_dispatched: 1,
                    http_status: Some(status),
                    body_coverage: coverage,
                    player_status: Field::observed(parsed_status),
                    precheck: Field::observed(YoutubePlayerPrecheck::Restricted),
                    login_required: Field::observed(false),
                    bot_challenge: if bot_in_playability {
                        Field::observed(true)
                    } else {
                        Field::unknown(ReasonCode::NotEstablished)
                    },
                    geo_or_policy_restricted: if geo_in_playability {
                        Field::observed(true)
                    } else {
                        Field::unknown(ReasonCode::NotEstablished)
                    },
                    rate_limited: Field::unknown(ReasonCode::NotEstablished),
                    http_refusal: Field::observed(is_http_refusal),
                    service_refusal: Field::observed(true),
                    cause,
                    service_capability: Field::unknown(ReasonCode::Restricted),
                    embed_start: embed_unsupported,
                    raw_playability_reason,
                    diagnostic_reason: Some("player_restricted".to_owned()),
                    conflicts,
                };
            }
            YoutubePlayerStatus::Unrecognized(_) => {
                return YoutubePlayerFacts {
                    execution: obs.execution().clone(),
                    requests_dispatched: 1,
                    http_status: Some(status),
                    body_coverage: coverage,
                    player_status: Field::observed(parsed_status),
                    precheck: Field::unknown(ReasonCode::UnexpectedSchema),
                    login_required: Field::unknown(ReasonCode::NotEstablished),
                    bot_challenge: Field::unknown(ReasonCode::NotEstablished),
                    geo_or_policy_restricted: Field::unknown(ReasonCode::NotEstablished),
                    rate_limited: Field::unknown(ReasonCode::NotEstablished),
                    http_refusal: Field::observed(is_http_refusal),
                    service_refusal: Field::unknown(ReasonCode::NotEstablished),
                    cause: Field::unknown(ReasonCode::UnexpectedSchema),
                    service_capability: Field::unknown(ReasonCode::UnexpectedSchema),
                    embed_start: embed_unsupported,
                    raw_playability_reason,
                    diagnostic_reason: Some("unexpected_schema".to_owned()),
                    conflicts,
                };
            }
        }
    }

    if matches!(status, 401 | 403 | 451) {
        let bot_field = if explicit_bot_wire {
            Field::observed(true)
        } else {
            Field::unknown(ReasonCode::NotEstablished)
        };
        return YoutubePlayerFacts {
            execution: obs.execution().clone(),
            requests_dispatched: 1,
            http_status: Some(status),
            body_coverage: coverage,
            player_status: Field::insufficient_evidence(ReasonCode::HttpRefusal),
            precheck: Field::observed(YoutubePlayerPrecheck::Restricted),
            login_required: Field::unknown(ReasonCode::NotEstablished),
            bot_challenge: bot_field,
            geo_or_policy_restricted: Field::unknown(ReasonCode::NotEstablished),
            rate_limited: Field::unknown(ReasonCode::NotEstablished),
            http_refusal: Field::observed(true),
            service_refusal: Field::observed(true),
            cause: Field::unknown(ReasonCode::HttpRefusalCauseUnproven),
            service_capability: Field::insufficient_evidence(ReasonCode::HttpRefusal),
            embed_start: embed_unsupported,
            raw_playability_reason: None,
            diagnostic_reason: Some("http_refusal".to_owned()),
            conflicts: Vec::new(),
        };
    }

    let (missing_field_player, missing_field_precheck, missing_field_str, missing_cap, diag_token) =
        match parse_absence {
            PlayerParseAbsence::IncompleteInput => (
                Field::insufficient_evidence(ReasonCode::IncompleteInput),
                Field::insufficient_evidence(ReasonCode::IncompleteInput),
                Field::insufficient_evidence(ReasonCode::IncompleteInput),
                Field::insufficient_evidence(ReasonCode::IncompleteInput),
                "incomplete_input",
            ),
            PlayerParseAbsence::UnexpectedRepresentation => (
                Field::unknown(ReasonCode::UnexpectedRepresentation),
                Field::unknown(ReasonCode::UnexpectedRepresentation),
                Field::unknown(ReasonCode::UnexpectedRepresentation),
                Field::unknown(ReasonCode::UnexpectedRepresentation),
                "unexpected_representation",
            ),
            PlayerParseAbsence::UnexpectedSchema => (
                Field::unknown(ReasonCode::UnexpectedSchema),
                Field::unknown(ReasonCode::UnexpectedSchema),
                Field::unknown(ReasonCode::UnexpectedSchema),
                Field::unknown(ReasonCode::UnexpectedSchema),
                "unexpected_schema",
            ),
        };

    let secondary_bool_absence = match parse_absence {
        PlayerParseAbsence::IncompleteInput => {
            Field::insufficient_evidence(ReasonCode::IncompleteInput)
        }
        PlayerParseAbsence::UnexpectedRepresentation | PlayerParseAbsence::UnexpectedSchema => {
            Field::unknown(ReasonCode::NotEstablished)
        }
    };

    YoutubePlayerFacts {
        execution: obs.execution().clone(),
        requests_dispatched: 1,
        http_status: Some(status),
        body_coverage: coverage,
        player_status: missing_field_player,
        precheck: missing_field_precheck,
        login_required: secondary_bool_absence.clone(),
        bot_challenge: secondary_bool_absence.clone(),
        geo_or_policy_restricted: secondary_bool_absence.clone(),
        rate_limited: Field::unknown(ReasonCode::NotEstablished),
        http_refusal: Field::observed(status >= 400),
        service_refusal: secondary_bool_absence,
        cause: missing_field_str,
        service_capability: missing_cap,
        embed_start: embed_unsupported,
        raw_playability_reason: None,
        diagnostic_reason: Some(diag_token.to_owned()),
        conflicts: Vec::new(),
    }
}

/// Attribution state of an external browser runner's player + media requests (`youtube.embed_start.v1`).
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BrowserPathAttribution {
    /// Both YouTube player control calls and media segment fetches were proven to traverse the tested exit & family.
    PlayerAndMediaBound,
    /// Browser traffic escaped via another path, split family, or direct ISP route.
    OtherOrUnattributed,
    /// Path attribution was not verified.
    Unknown,
}

/// External browser evidence input evaluated by `youtube.embed_start.v1` (zero browser engine in crate).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct YoutubeEmbedAttemptEvidence {
    pub eligible_public_fixture: bool,
    pub visible_viewport: bool,
    pub user_click: bool,
    pub autoplay_blocked: bool,
    pub path: BrowserPathAttribution,
    pub player_error_code: Option<u16>,
    pub playing_state_observed: bool,
    pub content_progress: bool,
    pub seek_occurred: bool,
    pub ad_playing: bool,
}

/// Multi-fact playback attribution result for `youtube.embed_start.v1`.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct YoutubeEmbedStartFacts {
    pub embed_start_on_vps: Field<bool>,
    pub vps_capability: Field<bool>,
    pub video_embed_restricted: Field<bool>,
    /// One confirmed playback start never establishes sustained streaming or account access.
    pub sustained_playback: Field<bool>,
    pub reason: Option<ReasonCode>,
}

/// Evaluate structured external browser playback evidence under `youtube.embed_start.v1`.
#[must_use]
pub fn evaluate_youtube_embed_start(ev: &YoutubeEmbedAttemptEvidence) -> YoutubeEmbedStartFacts {
    let sustained_unsupported =
        Field::unsupported(ReasonCode::SingleStartDoesNotProveSustainedPlayback);

    if let Some(code) = ev.player_error_code {
        let (reason, embed_restricted) = match code {
            101 | 150 => (ReasonCode::VideoEmbedRestricted, Field::observed(true)),
            100 => (ReasonCode::FixtureVideoUnavailable, Field::observed(false)),
            153 => (
                ReasonCode::ClientIdentificationMissing,
                Field::observed(false),
            ),
            2 => (ReasonCode::InvalidPlayerParameter, Field::observed(false)),
            5 => (ReasonCode::Html5PlayerError, Field::observed(false)),
            _ => (
                ReasonCode::UnclassifiedPlayerError,
                Field::unknown(ReasonCode::UnrecognizedErrorCode),
            ),
        };
        return YoutubeEmbedStartFacts {
            embed_start_on_vps: Field::insufficient_evidence(reason.clone()),
            vps_capability: Field::insufficient_evidence(reason.clone()),
            video_embed_restricted: embed_restricted,
            sustained_playback: sustained_unsupported,
            reason: Some(reason),
        };
    }

    if ev.autoplay_blocked || !ev.user_click {
        return YoutubeEmbedStartFacts {
            embed_start_on_vps: Field::insufficient_evidence(ReasonCode::BrowserPolicy),
            vps_capability: Field::insufficient_evidence(ReasonCode::BrowserPolicy),
            video_embed_restricted: Field::observed(false),
            sustained_playback: sustained_unsupported,
            reason: Some(ReasonCode::BrowserPolicy),
        };
    }

    if ev.path != BrowserPathAttribution::PlayerAndMediaBound {
        return YoutubeEmbedStartFacts {
            embed_start_on_vps: Field::insufficient_evidence(ReasonCode::BrowserPathUnattributed),
            vps_capability: Field::insufficient_evidence(ReasonCode::BrowserPathUnattributed),
            video_embed_restricted: Field::observed(false),
            sustained_playback: sustained_unsupported,
            reason: Some(ReasonCode::BrowserPathUnattributed),
        };
    }

    if !ev.eligible_public_fixture || !ev.visible_viewport {
        return YoutubeEmbedStartFacts {
            embed_start_on_vps: Field::insufficient_evidence(ReasonCode::IneligibleOrHiddenFixture),
            vps_capability: Field::insufficient_evidence(ReasonCode::IneligibleOrHiddenFixture),
            video_embed_restricted: Field::observed(false),
            sustained_playback: sustained_unsupported,
            reason: Some(ReasonCode::IneligibleOrHiddenFixture),
        };
    }

    if ev.ad_playing || ev.seek_occurred {
        return YoutubeEmbedStartFacts {
            embed_start_on_vps: Field::insufficient_evidence(ReasonCode::AdOrSeekConfounded),
            vps_capability: Field::insufficient_evidence(ReasonCode::AdOrSeekConfounded),
            video_embed_restricted: Field::observed(false),
            sustained_playback: sustained_unsupported,
            reason: Some(ReasonCode::AdOrSeekConfounded),
        };
    }

    if ev.playing_state_observed && ev.content_progress {
        return YoutubeEmbedStartFacts {
            embed_start_on_vps: Field::observed(true),
            vps_capability: Field::observed(true),
            video_embed_restricted: Field::observed(false),
            sustained_playback: sustained_unsupported,
            reason: None,
        };
    }

    YoutubeEmbedStartFacts {
        embed_start_on_vps: Field::observed(false),
        vps_capability: Field::observed(false),
        video_embed_restricted: Field::observed(false),
        sustained_playback: sustained_unsupported,
        reason: Some(ReasonCode::NoForwardContentProgress),
    }
}

/// Top-level Reddit JSON `kind` discriminator.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RedditJsonKind {
    /// `"t5"` subreddit metadata (`about.json`).
    SubredditT5,
    /// `"Listing"` feed with `data.children` array (`popular.json`).
    Listing,
    /// `"t3"` link/post or `"more"` object.
    OtherRedditKind(String),
}

/// Shared multi-fact output covering both `reddit.anonymous_json.v1` and `reddit.public_listing.v1`.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RedditJsonFacts {
    pub execution: ExecutionState,
    pub http_status: Option<u16>,
    pub body_coverage: BodyCoverage,
    pub kind: Field<RedditJsonKind>,
    pub recognized_metadata: Field<bool>,
    pub recognized_listing: Field<bool>,
    pub listing_children_count: Field<usize>,
    pub nonempty_listing: Field<bool>,
    pub network_refusal: Field<bool>,
    pub rate_limited: Field<bool>,
    pub reason: Option<String>,
}

/// Extract pure Reddit anonymous JSON / public listing facts from a zero-copy or owned HTTP observation.
#[must_use]
pub fn extract_reddit_json_facts<O: AsHttpObservation>(observation: O) -> RedditJsonFacts {
    let obs = observation.as_http_observation();

    if let ExecutionState::NotRun { reason } = obs.execution() {
        let code = reason.clone();
        let diag = code.as_str().to_owned();
        return RedditJsonFacts {
            execution: obs.execution().clone(),
            http_status: None,
            body_coverage: obs.body_coverage(),
            kind: Field::not_run(code.clone()),
            recognized_metadata: Field::not_run(code.clone()),
            recognized_listing: Field::not_run(code.clone()),
            listing_children_count: Field::not_run(code.clone()),
            nonempty_listing: Field::not_run(code.clone()),
            network_refusal: Field::not_run(code.clone()),
            rate_limited: Field::not_run(code),
            reason: Some(diag),
        };
    }

    let Some(status) = obs.http_status() else {
        let code = obs.transport().failure_reason_code();
        let diag = code.as_str().to_owned();
        return RedditJsonFacts {
            execution: obs.execution().clone(),
            http_status: None,
            body_coverage: obs.body_coverage(),
            kind: Field::insufficient_evidence(code.clone()),
            recognized_metadata: Field::insufficient_evidence(code.clone()),
            recognized_listing: Field::insufficient_evidence(code.clone()),
            listing_children_count: Field::insufficient_evidence(code.clone()),
            nonempty_listing: Field::insufficient_evidence(code),
            network_refusal: Field::unknown(ReasonCode::NotEstablished),
            rate_limited: Field::unknown(ReasonCode::NotEstablished),
            reason: Some(diag),
        };
    };

    let coverage = obs.body_coverage();
    let is_interrupted = matches!(obs.execution(), ExecutionState::Interrupted { .. });
    let headers = obs.headers();
    let rl_zero = headers
        .ratelimit_remaining
        .and_then(|s| s.trim().parse::<f32>().ok())
        .is_some_and(|v| v <= 0.0);

    let ct_lower = headers
        .content_type
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    let server_lower = headers.server.unwrap_or("").to_ascii_lowercase();
    let body_text = if coverage == BodyCoverage::Skipped {
        std::borrow::Cow::Borrowed("")
    } else {
        String::from_utf8_lossy(obs.body())
    };
    let body_lower = body_text.to_ascii_lowercase();

    let explicit_snooserv_block = (coverage != BodyCoverage::Skipped
        && (body_lower.contains("blocked by network security")
            || body_lower.contains("whoa there, pardner")
            || body_lower.contains("blocked due to a network policy")
            || body_lower.contains("<title>blocked</title>")))
        || (server_lower.contains("snooserv") && !ct_lower.contains("json") && status == 403);

    if status == 429 || (status != 200 && rl_zero) {
        let refusal_field = if explicit_snooserv_block {
            Field::observed(true)
        } else {
            Field::unknown(ReasonCode::NotEstablished)
        };
        return RedditJsonFacts {
            execution: obs.execution().clone(),
            http_status: Some(status),
            body_coverage: coverage,
            kind: Field::insufficient_evidence(ReasonCode::RateLimited),
            recognized_metadata: Field::insufficient_evidence(ReasonCode::RateLimited),
            recognized_listing: Field::insufficient_evidence(ReasonCode::RateLimited),
            listing_children_count: Field::insufficient_evidence(ReasonCode::RateLimited),
            nonempty_listing: Field::insufficient_evidence(ReasonCode::RateLimited),
            network_refusal: refusal_field,
            rate_limited: Field::observed(true),
            reason: Some("rate_limited".to_owned()),
        };
    }

    if status == 200 {
        let looks_json = ct_lower.is_empty() || ct_lower.contains("json");
        if coverage == BodyCoverage::Complete
            && !is_interrupted
            && looks_json
            && let Ok(serde_json::Value::Object(root)) =
                serde_json::from_slice::<serde_json::Value>(obs.body())
        {
            if let Some(kind_str) = root.get("kind").and_then(serde_json::Value::as_str)
                && let Some(data) = root.get("data")
                && data.is_object()
            {
                match kind_str {
                    "Listing" => {
                        if let Some(children) =
                            data.get("children").and_then(serde_json::Value::as_array)
                        {
                            let count = children.len();
                            return RedditJsonFacts {
                                execution: obs.execution().clone(),
                                http_status: Some(200),
                                body_coverage: coverage,
                                kind: Field::observed(RedditJsonKind::Listing),
                                recognized_metadata: Field::observed(true),
                                recognized_listing: Field::observed(true),
                                listing_children_count: Field::observed(count),
                                nonempty_listing: Field::observed(count > 0),
                                network_refusal: Field::unknown(ReasonCode::NotEstablished),
                                rate_limited: Field::unknown(ReasonCode::NotEstablished),
                                reason: None,
                            };
                        }
                    }
                    "t5" => {
                        return RedditJsonFacts {
                            execution: obs.execution().clone(),
                            http_status: Some(200),
                            body_coverage: coverage,
                            kind: Field::observed(RedditJsonKind::SubredditT5),
                            recognized_metadata: Field::observed(true),
                            recognized_listing: Field::observed(false),
                            listing_children_count: Field::unsupported(
                                ReasonCode::NotAListingObject,
                            ),
                            nonempty_listing: Field::unsupported(ReasonCode::NotAListingObject),
                            network_refusal: Field::unknown(ReasonCode::NotEstablished),
                            rate_limited: Field::unknown(ReasonCode::NotEstablished),
                            reason: None,
                        };
                    }
                    other => {
                        return RedditJsonFacts {
                            execution: obs.execution().clone(),
                            http_status: Some(200),
                            body_coverage: coverage,
                            kind: Field::observed(RedditJsonKind::OtherRedditKind(
                                other.to_owned(),
                            )),
                            recognized_metadata: Field::observed(false),
                            recognized_listing: Field::observed(false),
                            listing_children_count: Field::unknown(ReasonCode::UnexpectedSchema),
                            nonempty_listing: Field::unknown(ReasonCode::UnexpectedSchema),
                            network_refusal: Field::unknown(ReasonCode::NotEstablished),
                            rate_limited: Field::unknown(ReasonCode::NotEstablished),
                            reason: Some("unexpected_schema".to_owned()),
                        };
                    }
                }
            }

            return RedditJsonFacts {
                execution: obs.execution().clone(),
                http_status: Some(200),
                body_coverage: coverage,
                kind: Field::unknown(ReasonCode::UnexpectedSchema),
                recognized_metadata: Field::observed(false),
                recognized_listing: Field::observed(false),
                listing_children_count: Field::unknown(ReasonCode::UnexpectedSchema),
                nonempty_listing: Field::unknown(ReasonCode::UnexpectedSchema),
                network_refusal: Field::unknown(ReasonCode::NotEstablished),
                rate_limited: Field::unknown(ReasonCode::NotEstablished),
                reason: Some("unexpected_schema".to_owned()),
            };
        }

        let starts_like_markup = body_lower.trim_start().starts_with('<');
        let valid_prefix_syntax = if coverage == BodyCoverage::PrefixOnly && !is_interrupted {
            validate_and_extract_root_json_object_field(&body_text, None).is_ok()
        } else {
            !starts_like_markup
        };

        if (is_interrupted
            || matches!(
                coverage,
                BodyCoverage::PrefixOnly | BodyCoverage::Skipped | BodyCoverage::Unknown
            ))
            && looks_json
            && valid_prefix_syntax
        {
            return RedditJsonFacts {
                execution: obs.execution().clone(),
                http_status: Some(200),
                body_coverage: coverage,
                kind: Field::insufficient_evidence(ReasonCode::IncompleteInput),
                recognized_metadata: Field::insufficient_evidence(ReasonCode::IncompleteInput),
                recognized_listing: Field::insufficient_evidence(ReasonCode::IncompleteInput),
                listing_children_count: Field::insufficient_evidence(ReasonCode::IncompleteInput),
                nonempty_listing: Field::insufficient_evidence(ReasonCode::IncompleteInput),
                network_refusal: Field::unknown(ReasonCode::NotEstablished),
                rate_limited: Field::unknown(ReasonCode::NotEstablished),
                reason: Some("incomplete_input".to_owned()),
            };
        }

        return RedditJsonFacts {
            execution: obs.execution().clone(),
            http_status: Some(200),
            body_coverage: coverage,
            kind: Field::unknown(ReasonCode::UnexpectedRepresentation),
            recognized_metadata: Field::observed(false),
            recognized_listing: Field::observed(false),
            listing_children_count: Field::unknown(ReasonCode::UnexpectedRepresentation),
            nonempty_listing: Field::unknown(ReasonCode::UnexpectedRepresentation),
            network_refusal: Field::unknown(ReasonCode::NotEstablished),
            rate_limited: Field::unknown(ReasonCode::NotEstablished),
            reason: Some("unexpected_representation".to_owned()),
        };
    }

    if status == 403 {
        let app_json_403 = coverage == BodyCoverage::Complete
            && !is_interrupted
            && ct_lower.contains("json")
            && serde_json::from_slice::<serde_json::Value>(obs.body())
                .ok()
                .is_some_and(|v| v.get("reason").is_some() || v.get("error").is_some())
            && !body_lower.contains("network security")
            && !body_lower.contains("network policy");

        if app_json_403 {
            return RedditJsonFacts {
                execution: obs.execution().clone(),
                http_status: Some(403),
                body_coverage: coverage,
                kind: Field::unknown(ReasonCode::SubredditPolicy403),
                recognized_metadata: Field::observed(false),
                recognized_listing: Field::observed(false),
                listing_children_count: Field::unknown(ReasonCode::SubredditPolicy403),
                nonempty_listing: Field::unknown(ReasonCode::SubredditPolicy403),
                network_refusal: Field::observed(false),
                rate_limited: Field::unknown(ReasonCode::NotEstablished),
                reason: Some("application_json_403".to_owned()),
            };
        }

        if explicit_snooserv_block {
            return RedditJsonFacts {
                execution: obs.execution().clone(),
                http_status: Some(403),
                body_coverage: coverage,
                kind: Field::unknown(ReasonCode::NetworkSecurityRefusal),
                recognized_metadata: Field::observed(false),
                recognized_listing: Field::observed(false),
                listing_children_count: Field::unknown(ReasonCode::NetworkSecurityRefusal),
                nonempty_listing: Field::unknown(ReasonCode::NetworkSecurityRefusal),
                network_refusal: Field::observed(true),
                rate_limited: Field::unknown(ReasonCode::NotEstablished),
                reason: Some("snooserv_network_security_block".to_owned()),
            };
        }
    }

    RedditJsonFacts {
        execution: obs.execution().clone(),
        http_status: Some(status),
        body_coverage: coverage,
        kind: Field::unknown(ReasonCode::UnexpectedHttpStatus),
        recognized_metadata: Field::unknown(ReasonCode::UnexpectedHttpStatus),
        recognized_listing: Field::unknown(ReasonCode::UnexpectedHttpStatus),
        listing_children_count: Field::unknown(ReasonCode::UnexpectedHttpStatus),
        nonempty_listing: Field::unknown(ReasonCode::UnexpectedHttpStatus),
        network_refusal: Field::unknown(ReasonCode::NotEstablished),
        rate_limited: Field::unknown(ReasonCode::NotEstablished),
        reason: Some("unexpected_http_status".to_owned()),
    }
}

/// Target API family evaluated by `api.auth_precheck.v1`.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApiEndpointFamily {
    GoogleGemini,
    OpenAiPlatform,
    ChatGptCodexBackend,
    AnthropicMessages,
    GenericJsonApi,
}

/// Primary protocol gate summary observed when an API precheck yields a single unambiguous signal.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApiPrecheckSignal {
    /// Upstream application server returned structured missing-credential JSON (or `200`).
    AuthenticationGateReached,
    /// Upstream required a paid billing linkage for the caller's region (e.g. Gemini EEA/UK/CH).
    PaidBillingPreconditionRequired,
    /// Edge WAF or Cloudflare Turnstile HTML challenge intercepted the request before API JSON.
    EdgeChallengeOrWafWall,
    /// Upstream explicitly rejected the request due to region/territory/network policy.
    ExplicitPolicyOrRegionRefusal,
    /// HTTP 429 rate limit at edge.
    RateLimited,
    /// Unrecognized status or non-JSON middlebox response.
    UnexpectedRepresentation,
}

/// Orthogonal multi-fact output for `api.auth_precheck.v1` (`auth-gate-not-eligibility`).
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApiAuthPrecheckFacts {
    pub execution: ExecutionState,
    pub http_status: Option<u16>,
    pub http_reached: Field<bool>,
    pub rate_limited: Field<bool>,
    pub edge_challenge_or_waf: Field<bool>,
    pub auth_gate_reached: Field<bool>,
    pub billing_precondition_required: Field<bool>,
    pub policy_or_region_refusal: Field<bool>,
    /// Unambiguous summary signal, or [`Field::ConflictingEvidence`] when multiple competing
    /// signals co-occurred in the same response.
    pub signal: Field<ApiPrecheckSignal>,
    /// Reaching an unauthenticated 401/403 API JSON gate never establishes account/tier eligibility.
    pub account_eligibility: Field<bool>,
    /// Precheck never proves authenticated workload/inference completion.
    pub successful_workload: Field<bool>,
    pub conflicts: Vec<SignalConflict>,
}

fn detect_cloudflare_challenge_or_waf(
    status: u16,
    ct_lower: &str,
    server_lower: &str,
    body_lower: &str,
) -> bool {
    if !matches!(status, 403 | 429 | 503) {
        return false;
    }
    if ct_lower.contains("json") && !body_lower.trim_start().starts_with('<') {
        return false;
    }
    let turnstile = body_lower.contains("just a moment...")
        || body_lower.contains("challenge-platform")
        || body_lower.contains("_cf_chl_opt")
        || body_lower.contains("__cf_chl_")
        || body_lower.contains("enable javascript and cookies to continue");
    if turnstile {
        return true;
    }
    body_lower.contains("attention required! | cloudflare")
        || body_lower.contains("sorry, you have been blocked")
        || (server_lower.contains("cloudflare")
            && body_lower.contains("<html")
            && (body_lower.contains("ray id") || body_lower.contains("cf-error-details")))
}

/// Extract orthogonal `api.auth_precheck.v1` facts from a zero-copy or owned API endpoint probe.
#[must_use]
pub fn extract_api_auth_precheck_facts<O: AsHttpObservation>(
    endpoint: ApiEndpointFamily,
    observation: O,
) -> ApiAuthPrecheckFacts {
    let obs = observation.as_http_observation();
    let elig_unsupported =
        Field::unsupported(ReasonCode::AuthPrecheckCannotVerifyAccountEligibility);
    let work_unsupported =
        Field::unsupported(ReasonCode::AuthPrecheckCannotVerifyWorkloadExecution);

    if let ExecutionState::NotRun { reason } = obs.execution() {
        let code = reason.clone();
        return ApiAuthPrecheckFacts {
            execution: obs.execution().clone(),
            http_status: None,
            http_reached: Field::not_run(code.clone()),
            rate_limited: Field::not_run(code.clone()),
            edge_challenge_or_waf: Field::not_run(code.clone()),
            auth_gate_reached: Field::not_run(code.clone()),
            billing_precondition_required: Field::not_run(code.clone()),
            policy_or_region_refusal: Field::not_run(code.clone()),
            signal: Field::not_run(code),
            account_eligibility: elig_unsupported,
            successful_workload: work_unsupported,
            conflicts: Vec::new(),
        };
    }

    let Some(status) = obs.http_status() else {
        let code = obs.transport().failure_reason_code();
        return ApiAuthPrecheckFacts {
            execution: obs.execution().clone(),
            http_status: None,
            http_reached: Field::observed(false),
            rate_limited: Field::unknown(ReasonCode::NotEstablished),
            edge_challenge_or_waf: Field::unknown(ReasonCode::NotEstablished),
            auth_gate_reached: Field::unknown(ReasonCode::NotEstablished),
            billing_precondition_required: Field::unknown(ReasonCode::NotEstablished),
            policy_or_region_refusal: Field::unknown(ReasonCode::NotEstablished),
            signal: Field::insufficient_evidence(code),
            account_eligibility: elig_unsupported,
            successful_workload: work_unsupported,
            conflicts: Vec::new(),
        };
    };

    let coverage = obs.body_coverage();
    let is_interrupted = matches!(obs.execution(), ExecutionState::Interrupted { .. });
    let headers = obs.headers();
    let ct_lower = headers
        .content_type
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    let server_lower = headers.server.unwrap_or("").to_ascii_lowercase();
    let body_lower = if coverage == BodyCoverage::Skipped {
        String::new()
    } else {
        String::from_utf8_lossy(obs.body()).to_ascii_lowercase()
    };

    let is_rate_limited = status == 429;
    let body_coverage_trusted =
        !is_interrupted && !matches!(coverage, BodyCoverage::Skipped | BodyCoverage::Unknown);
    let is_edge_challenge = body_coverage_trusted
        && detect_cloudflare_challenge_or_waf(status, &ct_lower, &server_lower, &body_lower);

    let complete_json_root = if !is_interrupted
        && coverage == BodyCoverage::Complete
        && (ct_lower.contains("json") || status == 200)
        && !body_lower.trim_start().starts_with('<')
    {
        serde_json::from_slice::<serde_json::Value>(obs.body())
            .ok()
            .and_then(|v| match v {
                serde_json::Value::Object(map) => Some(map),
                _ => None,
            })
    } else {
        None
    };

    let (is_billing, is_region_policy, is_auth_gate) = if is_interrupted
        || coverage != BodyCoverage::Complete
    {
        (false, false, false)
    } else {
        match endpoint {
            ApiEndpointFamily::GoogleGemini => {
                if let Some(root) = &complete_json_root {
                    if status == 200 && root.get("models").is_some_and(serde_json::Value::is_array)
                    {
                        (false, false, true)
                    } else if let Some(err_obj) =
                        root.get("error").and_then(serde_json::Value::as_object)
                    {
                        let err_status = err_obj
                            .get("status")
                            .and_then(serde_json::Value::as_str)
                            .unwrap_or("")
                            .to_ascii_lowercase();
                        let err_msg = err_obj
                            .get("message")
                            .and_then(serde_json::Value::as_str)
                            .unwrap_or("")
                            .to_ascii_lowercase();
                        let code_matches = err_obj
                            .get("code")
                            .and_then(serde_json::Value::as_u64)
                            .is_none_or(|c| c == u64::from(status));
                        let billing = status == 400
                            && code_matches
                            && err_msg.contains("without a billing account linked")
                            && (err_status.is_empty() || err_status == "failed_precondition");
                        let region = !billing
                            && status == 400
                            && code_matches
                            && (err_msg.contains("user location is not supported")
                                || (err_status == "failed_precondition"
                                    && err_msg.contains("location")));
                        let auth = status == 403
                            && code_matches
                            && (err_status == "permission_denied"
                                || err_status == "unauthenticated"
                                || err_msg.contains("unregistered callers")
                                || (!err_status.is_empty() && err_msg.contains("api key")));
                        (billing, region, auth)
                    } else {
                        (false, false, false)
                    }
                } else {
                    (false, false, false)
                }
            }
            ApiEndpointFamily::OpenAiPlatform => {
                if let Some(root) = &complete_json_root {
                    if status == 200 && root.get("data").is_some_and(serde_json::Value::is_array) {
                        (false, false, true)
                    } else if let Some(err_obj) =
                        root.get("error").and_then(serde_json::Value::as_object)
                    {
                        let err_code = err_obj
                            .get("code")
                            .and_then(serde_json::Value::as_str)
                            .unwrap_or("")
                            .to_ascii_lowercase();
                        let err_type = err_obj
                            .get("type")
                            .and_then(serde_json::Value::as_str)
                            .unwrap_or("")
                            .to_ascii_lowercase();
                        let err_msg = err_obj
                            .get("message")
                            .and_then(serde_json::Value::as_str)
                            .unwrap_or("")
                            .to_ascii_lowercase();
                        let region = err_code == "unsupported_country_region_territory"
                            || err_msg.contains("unsupported_country_region_territory")
                            || err_msg.contains("country, region, or territory not supported");
                        let explicit_auth_msg = err_msg.contains("missing bearer")
                            || err_msg.contains("incorrect api key")
                            || err_msg.contains("didn't provide an api key")
                            || err_msg.contains("provide an api key");
                        let auth = ((status == 401 || (region && status == 403))
                            && explicit_auth_msg)
                            || (!region
                                && status == 401
                                && (explicit_auth_msg
                                    || err_type == "invalid_request_error"
                                    || err_code == "invalid_api_key"));
                        (false, region, auth)
                    } else {
                        (false, false, false)
                    }
                } else {
                    (false, false, false)
                }
            }
            ApiEndpointFamily::ChatGptCodexBackend => {
                if let Some(root) = &complete_json_root {
                    let detail_str = root
                        .get("detail")
                        .map(|v| v.to_string().to_ascii_lowercase())
                        .unwrap_or_default();
                    let err_str = root
                        .get("error")
                        .map(|v| v.to_string().to_ascii_lowercase())
                        .unwrap_or_default();
                    let combined = format!("{detail_str} {err_str}");
                    let region = combined.contains("unsupported_country_region_territory")
                        || combined.contains("disallowed isp")
                        || combined.contains("unable to load site")
                        || (combined.contains("vpn") && combined.contains("access denied"));
                    let auth = (status == 401 || status == 403)
                        && (!detail_str.is_empty() || !err_str.is_empty())
                        && (combined.contains("unauthorized")
                            || combined.contains("unauthenticated")
                            || combined.contains("authentication")
                            || combined.contains("credentials")
                            || combined.contains("token")
                            || combined.contains("not authenticated"));
                    (false, region, auth)
                } else if !ct_lower.contains("json") && !is_edge_challenge {
                    let region = body_lower.contains("unsupported_country_region_territory")
                        || body_lower.contains("disallowed isp")
                        || body_lower.contains("unable to load site")
                        || (body_lower.contains("vpn") && body_lower.contains("access denied"));
                    (false, region, false)
                } else {
                    (false, false, false)
                }
            }
            ApiEndpointFamily::AnthropicMessages => {
                if let Some(root) = &complete_json_root {
                    if status == 200 && root.get("data").is_some_and(serde_json::Value::is_array) {
                        (false, false, true)
                    } else if let Some(err_obj) =
                        root.get("error").and_then(serde_json::Value::as_object)
                    {
                        let err_type = err_obj
                            .get("type")
                            .and_then(serde_json::Value::as_str)
                            .unwrap_or("")
                            .to_ascii_lowercase();
                        let err_msg = err_obj
                            .get("message")
                            .and_then(serde_json::Value::as_str)
                            .unwrap_or("")
                            .to_ascii_lowercase();
                        let region = status == 403
                            && (err_type == "forbidden"
                                || err_msg.contains("request not allowed")
                                || err_msg.contains("region"));
                        let auth = (status == 401 || status == 400)
                            && (err_type == "authentication_error"
                                || err_msg.contains("x-api-key")
                                || err_msg.contains("anthropic-version")
                                || (err_type == "invalid_request_error"
                                    && err_msg.contains("api key")));
                        (false, region, auth)
                    } else {
                        (false, false, false)
                    }
                } else {
                    (false, false, false)
                }
            }
            ApiEndpointFamily::GenericJsonApi => {
                let structured_auth_json = matches!(status, 401 | 403)
                    && complete_json_root.as_ref().is_some_and(|root| {
                        let auth_text = ["error", "message", "detail", "status"]
                            .into_iter()
                            .filter_map(|k| root.get(k))
                            .map(|v| v.to_string().to_ascii_lowercase())
                            .collect::<Vec<_>>()
                            .join(" ");
                        !auth_text.is_empty()
                            && (auth_text.contains("unauthorized")
                                || auth_text.contains("unauthenticated")
                                || auth_text.contains("authentication")
                                || auth_text.contains("api key")
                                || auth_text.contains("api_key")
                                || auth_text.contains("bearer")
                                || auth_text.contains("permission_denied"))
                    });
                (false, false, structured_auth_json)
            }
        }
    };

    let mut matched_signals = Vec::new();
    if is_rate_limited {
        matched_signals.push(ApiPrecheckSignal::RateLimited);
    }
    if is_edge_challenge {
        matched_signals.push(ApiPrecheckSignal::EdgeChallengeOrWafWall);
    }
    if is_billing {
        matched_signals.push(ApiPrecheckSignal::PaidBillingPreconditionRequired);
    }
    if is_region_policy {
        matched_signals.push(ApiPrecheckSignal::ExplicitPolicyOrRegionRefusal);
    }
    if is_auth_gate {
        matched_signals.push(ApiPrecheckSignal::AuthenticationGateReached);
    }

    let mut conflicts = Vec::new();
    let signal = match matched_signals.as_slice() {
        [only] => Field::observed(*only),
        [] => {
            if is_interrupted
                || coverage == BodyCoverage::Skipped
                || (matches!(coverage, BodyCoverage::PrefixOnly | BodyCoverage::Unknown)
                    && (obs.body().is_empty() || ct_lower.is_empty() || ct_lower.contains("json"))
                    && !body_lower.trim_start().starts_with('<'))
            {
                Field::insufficient_evidence(ReasonCode::IncompleteInput)
            } else {
                Field::observed(ApiPrecheckSignal::UnexpectedRepresentation)
            }
        }
        many => {
            conflicts.push(SignalConflict {
                kind: SignalConflictKind::CompetingApiSignals,
                detail: format!("co-occurring API precheck signals: {many:?}"),
            });
            Field::conflicting_evidence(ReasonCode::ConflictingProtocolSignals)
        }
    };

    let bool_or_unestablished = |flag: bool| {
        if flag {
            Field::observed(true)
        } else if is_interrupted {
            Field::insufficient_evidence(ReasonCode::IncompleteInput)
        } else {
            match coverage {
                BodyCoverage::Complete => Field::observed(false),
                BodyCoverage::PrefixOnly => {
                    Field::insufficient_evidence(ReasonCode::IncompleteInput)
                }
                BodyCoverage::Skipped | BodyCoverage::Unknown => {
                    Field::unknown(ReasonCode::NotEstablished)
                }
            }
        }
    };

    ApiAuthPrecheckFacts {
        execution: obs.execution().clone(),
        http_status: Some(status),
        http_reached: Field::observed(true),
        rate_limited: Field::observed(is_rate_limited),
        edge_challenge_or_waf: bool_or_unestablished(is_edge_challenge),
        auth_gate_reached: bool_or_unestablished(is_auth_gate),
        billing_precondition_required: bool_or_unestablished(is_billing),
        policy_or_region_refusal: bool_or_unestablished(is_region_policy),
        signal,
        account_eligibility: elig_unsupported,
        successful_workload: work_unsupported,
        conflicts,
    }
}

/// Confusion-matrix counts comparing a lightweight HTTP precheck against ground-truth outcomes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrecheckCalibrationCounts {
    pub attempts: u64,
    pub unjudgeable: u64,
    pub true_positive: u64,
    pub false_positive: u64,
    pub false_negative: u64,
    pub true_negative: u64,
}

/// Evaluated accuracy ratios for a calibrated precheck (`calibration_example`).
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PrecheckCalibrationReport {
    pub judgeable: u64,
    pub judgeable_fraction: Field<f64>,
    pub precision: Field<f64>,
    pub recall: Field<f64>,
    pub false_positive_rate: Field<f64>,
}

/// Compute judgeable fraction, precision, recall, and false-positive rate from confusion counts.
#[must_use]
pub fn evaluate_precheck_calibration(
    counts: PrecheckCalibrationCounts,
) -> PrecheckCalibrationReport {
    let Some(judgeable) = counts
        .true_positive
        .checked_add(counts.false_positive)
        .and_then(|v| v.checked_add(counts.false_negative))
        .and_then(|v| v.checked_add(counts.true_negative))
    else {
        return PrecheckCalibrationReport {
            judgeable: 0,
            judgeable_fraction: Field::insufficient_evidence(ReasonCode::CountOverflow),
            precision: Field::insufficient_evidence(ReasonCode::CountOverflow),
            recall: Field::insufficient_evidence(ReasonCode::CountOverflow),
            false_positive_rate: Field::insufficient_evidence(ReasonCode::CountOverflow),
        };
    };

    let Some(sum_all) = judgeable.checked_add(counts.unjudgeable) else {
        return PrecheckCalibrationReport {
            judgeable,
            judgeable_fraction: Field::insufficient_evidence(ReasonCode::CountOverflow),
            precision: Field::insufficient_evidence(ReasonCode::CountOverflow),
            recall: Field::insufficient_evidence(ReasonCode::CountOverflow),
            false_positive_rate: Field::insufficient_evidence(ReasonCode::CountOverflow),
        };
    };

    if sum_all != counts.attempts {
        return PrecheckCalibrationReport {
            judgeable,
            judgeable_fraction: Field::insufficient_evidence(ReasonCode::InconsistentAttemptTotals),
            precision: Field::insufficient_evidence(ReasonCode::InconsistentAttemptTotals),
            recall: Field::insufficient_evidence(ReasonCode::InconsistentAttemptTotals),
            false_positive_rate: Field::insufficient_evidence(
                ReasonCode::InconsistentAttemptTotals,
            ),
        };
    }

    let judgeable_fraction = if counts.attempts > 0 {
        Field::observed((judgeable as f64) / (counts.attempts as f64))
    } else {
        Field::insufficient_evidence(ReasonCode::ZeroAttempts)
    };

    let pred_pos = counts.true_positive.saturating_add(counts.false_positive);
    let precision = if pred_pos > 0 {
        Field::observed((counts.true_positive as f64) / (pred_pos as f64))
    } else {
        Field::insufficient_evidence(ReasonCode::ZeroPredictedPositives)
    };

    let actual_pos = counts.true_positive.saturating_add(counts.false_negative);
    let recall = if actual_pos > 0 {
        Field::observed((counts.true_positive as f64) / (actual_pos as f64))
    } else {
        Field::insufficient_evidence(ReasonCode::ZeroActualPositives)
    };

    let actual_neg = counts.false_positive.saturating_add(counts.true_negative);
    let false_positive_rate = if actual_neg > 0 {
        Field::observed((counts.false_positive as f64) / (actual_neg as f64))
    } else {
        Field::insufficient_evidence(ReasonCode::ZeroActualNegatives)
    };

    PrecheckCalibrationReport {
        judgeable,
        judgeable_fraction,
        precision,
        recall,
        false_positive_rate,
    }
}
