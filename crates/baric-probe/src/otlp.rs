use baric_core::{
    BaricBundleV1, EvidenceReport, build_otlp_logs_payload, build_otlp_metrics_payload,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::thread;
use std::time::Duration;

pub const DEFAULT_BARIC_CLOUD_URL: &str = "https://api.usebaric.com";

const BARIC_OTLP_USER_AGENT: &str = concat!("Baric-OTLP/", env!("CARGO_PKG_VERSION"));
const BARIC_CLI_USER_AGENT: &str = concat!("baric-cli/", env!("CARGO_PKG_VERSION"));

/// Normalizes a Baric Cloud base URL (stripping trailing `/`, `/v1/otlp`, or `/v1`)
/// so `https://api.usebaric.com`, `https://api.usebaric.com/v1`, and `http://127.0.0.1:8787`
/// all derive clean `/v1/...` endpoints without duplicate `/v1/v1` segments.
pub fn normalize_cloud_base_url(raw: &str) -> String {
    let mut s = raw.trim().trim_end_matches('/');
    if let Some(stripped) = s.strip_suffix("/v1/otlp") {
        s = stripped.trim_end_matches('/');
    } else if let Some(stripped) = s.strip_suffix("/v1") {
        s = stripped.trim_end_matches('/');
    }
    s.to_string()
}

/// Extracts canonical lowercase `scheme://authority` (stripping default `:80`/`:443`) for strict credential origin scoping.
pub fn extract_url_origin(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    let (scheme_raw, rest) = trimmed.split_once("://")?;
    let scheme = scheme_raw.to_ascii_lowercase();
    let authority_raw = rest
        .split(['/', '?', '#'])
        .next()?
        .trim()
        .to_ascii_lowercase();
    if scheme.is_empty() || authority_raw.is_empty() {
        return None;
    }
    let authority = match scheme.as_str() {
        "http" => authority_raw.strip_suffix(":80").unwrap_or(&authority_raw),
        "https" => authority_raw.strip_suffix(":443").unwrap_or(&authority_raw),
        _ => authority_raw.as_str(),
    };
    Some(format!("{scheme}://{authority}"))
}

/// Returns true only when `target_url` shares the exact `scheme://authority` origin with
/// the configured `cloud_url` (or canonical Baric Cloud `https://api.usebaric.com` / `https://stg.usebaric.com`).
pub fn url_matches_cloud_origin(target_url: &str, configured_cloud_url: Option<&str>) -> bool {
    let Some(target_origin) = extract_url_origin(target_url) else {
        return false;
    };
    if let Some(cfg_cloud) = configured_cloud_url
        && let Some(cloud_origin) = extract_url_origin(cfg_cloud)
        && target_origin == cloud_origin
    {
        return true;
    }
    matches!(
        target_origin.as_str(),
        "https://api.usebaric.com" | "https://usebaric.com" | "https://stg.usebaric.com"
    )
}

/// Resolves Baric Cloud bearer credentials strictly from `BARIC_CLOUD_TOKEN` or `BARIC_API_TOKEN`
/// (never from generic `OTEL_EXPORTER_OTLP_HEADERS`).
pub fn resolve_baric_cloud_token_header() -> Option<String> {
    for env_key in ["BARIC_CLOUD_TOKEN", "BARIC_API_TOKEN"] {
        if let Ok(raw) = std::env::var(env_key) {
            let trimmed = raw.trim();
            if !trimmed.is_empty() {
                let lower = trimmed.to_ascii_lowercase();
                if lower.starts_with("bearer ") || lower.starts_with("basic ") {
                    return Some(trimmed.to_string());
                }
                return Some(format!("Bearer {trimmed}"));
            }
        }
    }
    None
}

/// Resolves an optional HTTP `Authorization` header for Baric Cloud API endpoints (`BARIC_CLOUD_TOKEN`
/// or `BARIC_API_TOKEN`; only falls back to `OTEL_EXPORTER_OTLP_HEADERS` when `OTEL_EXPORTER_OTLP_ENDPOINT`
/// is unset or targets the exact same origin as `target_cloud_url`).
pub fn resolve_cloud_auth_for_url(target_cloud_url: &str) -> Option<String> {
    if let Some(tok) = resolve_baric_cloud_token_header() {
        return Some(tok);
    }
    if let Ok(otlp_ep) = std::env::var("OTEL_EXPORTER_OTLP_ENDPOINT") {
        let ep_trim = otlp_ep.trim();
        if !ep_trim.is_empty()
            && extract_url_origin(ep_trim) != extract_url_origin(target_cloud_url)
        {
            return None;
        }
    }
    if let Ok(raw_headers) = std::env::var("OTEL_EXPORTER_OTLP_HEADERS") {
        for pair in raw_headers.split(',') {
            if let Some((k, v)) = pair.split_once('=') {
                let key = k.trim();
                let val = v.trim();
                if key.eq_ignore_ascii_case("authorization") && !val.is_empty() {
                    return Some(val.to_string());
                }
            }
        }
    }
    None
}

pub fn resolve_cloud_auth_from_env() -> Option<String> {
    resolve_cloud_auth_for_url(DEFAULT_BARIC_CLOUD_URL)
}

#[derive(Debug, Clone)]
pub struct OtlpExportConfig {
    /// Base OTLP/HTTP collector URL, e.g. `http://127.0.0.1:4318` or `https://api.usebaric.com/v1/otlp`.
    pub endpoint: String,
    /// Optional `Authorization` header value (e.g. `Basic ...` or `Bearer ...`).
    pub authorization: Option<String>,
    /// Additional `k=v` headers (compatible with `OTEL_EXPORTER_OTLP_HEADERS`).
    pub extra_headers: Vec<(String, String)>,
    pub timeout_ms: u64,
    pub max_retries: usize,
}

impl OtlpExportConfig {
    pub fn new(endpoint: impl Into<String>) -> Self {
        Self {
            endpoint: endpoint.into(),
            authorization: None,
            extra_headers: Vec::new(),
            timeout_ms: 5_000,
            max_retries: 2,
        }
    }

    pub fn from_env_or(endpoint: impl Into<String>) -> Self {
        let mut cfg = Self::new(endpoint);
        if let Ok(raw_headers) = std::env::var("OTEL_EXPORTER_OTLP_HEADERS") {
            for pair in raw_headers.split(',') {
                if let Some((k, v)) = pair.split_once('=') {
                    let key = k.trim();
                    let val = v.trim();
                    if key.eq_ignore_ascii_case("authorization") {
                        if !val.is_empty() {
                            cfg.authorization = Some(val.to_string());
                        }
                    } else if !key.is_empty() {
                        cfg.extra_headers.push((key.to_string(), val.to_string()));
                    }
                }
            }
        }
        if cfg.authorization.is_none() && url_matches_cloud_origin(&cfg.endpoint, None) {
            cfg.authorization = resolve_baric_cloud_token_header();
        }
        cfg
    }

    pub fn from_env_with_cloud_origin(
        endpoint: impl Into<String>,
        configured_cloud_url: Option<&str>,
    ) -> Self {
        let ep_str = endpoint.into();
        let mut cfg = Self::from_env_or(ep_str.clone());
        if cfg.authorization.is_none() && url_matches_cloud_origin(&ep_str, configured_cloud_url) {
            cfg.authorization = resolve_baric_cloud_token_header();
        }
        cfg
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OtlpSignalReceipt {
    pub status_code: u16,
    pub rejected_items: u64,
    pub collector_warning: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OtlpExportReceipt {
    pub metrics: OtlpSignalReceipt,
    pub logs: OtlpSignalReceipt,
}

#[derive(Debug, Clone, Serialize)]
pub struct CloudPublishRequest {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub node_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub provider_slug: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub region_code: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub billing_cycle: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub annual_cost_cents: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bundle: Option<BaricBundleV1>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub report: Option<EvidenceReport>,
}

#[derive(Debug, Clone, Serialize)]
pub struct CloudYabsCompatPublishRequest {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub node_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub provider_slug: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub region_code: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub billing_cycle: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub annual_cost_cents: Option<u64>,
    pub yabs: Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bundle: Option<BaricBundleV1>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub report: Option<EvidenceReport>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CloudUpgradeCommands {
    #[serde(default)]
    pub quick_bb26_sweep: String,
    #[serde(default, alias = "refund_window_48h_watch")]
    pub prime_time_48h_watch: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CloudShareReceipt {
    pub share_id: String,
    pub grade: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_format: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grade_note: Option<String>,
    #[serde(default)]
    pub share_url: String,
    #[serde(default)]
    pub html_share_url: String,
    #[serde(default)]
    pub shortlink_url: String,
    #[serde(default)]
    pub shortlink_card_svg_url: String,
    #[serde(default)]
    pub card_svg_url: String,
    #[serde(default)]
    pub redacted_r2_key: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upgrade_prompt: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upgrade_commands: Option<CloudUpgradeCommands>,
}

impl CloudShareReceipt {
    fn resolve_against_base(base: &str, raw: &str) -> String {
        let clean_base = normalize_cloud_base_url(base);
        if raw.starts_with("http://") || raw.starts_with("https://") {
            raw.to_string()
        } else if raw.starts_with('/') {
            format!("{clean_base}{raw}")
        } else {
            format!("{clean_base}/{raw}")
        }
    }

    pub fn resolved_shortlink(&self, cloud_base: &str) -> String {
        if !self.shortlink_url.is_empty() {
            Self::resolve_against_base(cloud_base, &self.shortlink_url)
        } else if !self.html_share_url.is_empty() {
            Self::resolve_against_base(cloud_base, &self.html_share_url)
        } else {
            format!(
                "{}/r/{}",
                normalize_cloud_base_url(cloud_base),
                self.share_id
            )
        }
    }

    pub fn resolved_html_url(&self, cloud_base: &str) -> String {
        if !self.html_share_url.is_empty() {
            Self::resolve_against_base(cloud_base, &self.html_share_url)
        } else {
            self.resolved_shortlink(cloud_base)
        }
    }

    pub fn resolved_card_svg_url(&self, cloud_base: &str) -> String {
        if !self.shortlink_card_svg_url.is_empty() {
            Self::resolve_against_base(cloud_base, &self.shortlink_card_svg_url)
        } else if !self.card_svg_url.is_empty() {
            Self::resolve_against_base(cloud_base, &self.card_svg_url)
        } else {
            format!(
                "{}/v1/share/{}/card.svg",
                normalize_cloud_base_url(cloud_base),
                self.share_id
            )
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CloudBundleIngestReceipt {
    pub status_code: u16,
    #[serde(default)]
    pub deduplicated: bool,
    #[serde(default)]
    pub grade: String,
    #[serde(default)]
    pub bundle_digest_fnv64: String,
    #[serde(default)]
    pub r2_key: String,
}

fn parse_partial_success(resp_json: &Value, field: &str) -> (u64, Option<String>) {
    let Some(ps) = resp_json.get("partialSuccess") else {
        return (0, None);
    };
    let rejected = match ps.get(field) {
        Some(Value::Number(n)) => n.as_u64().unwrap_or(0),
        Some(Value::String(s)) => s.parse::<u64>().unwrap_or(0),
        _ => 0,
    };
    let msg = ps
        .get("errorMessage")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);
    (rejected, msg)
}

fn is_retryable_status(code: u16) -> bool {
    matches!(code, 429 | 502 | 503 | 504)
}

fn resolve_host_or_webpki_root_certs() -> ureq::tls::RootCerts {
    use std::sync::{Arc, OnceLock};
    static CACHED_ROOTS: OnceLock<ureq::tls::RootCerts> = OnceLock::new();
    CACHED_ROOTS
        .get_or_init(|| {
            let mut candidates = Vec::new();
            if let Ok(env_path) = std::env::var("SSL_CERT_FILE") {
                let trimmed = env_path.trim();
                if !trimmed.is_empty() {
                    candidates.push(trimmed.to_string());
                }
            }
            for sys_path in [
                "/etc/ssl/certs/ca-certificates.crt",
                "/etc/pki/tls/certs/ca-bundle.crt",
                "/etc/ssl/ca-bundle.pem",
                "/etc/ssl/cert.pem",
            ] {
                candidates.push(sys_path.to_string());
            }
            for path in candidates {
                if let Ok(pem_bytes) = std::fs::read(&path) {
                    let certs: Vec<ureq::tls::Certificate<'static>> =
                        ureq::tls::parse_pem(&pem_bytes)
                            .filter_map(|item| match item {
                                Ok(ureq::tls::PemItem::Certificate(c)) => Some(c),
                                _ => None,
                            })
                            .collect();
                    if !certs.is_empty() {
                        return ureq::tls::RootCerts::Specific(Arc::new(certs));
                    }
                }
            }
            ureq::tls::RootCerts::WebPki
        })
        .clone()
}

// Intentional reuse of `ring` (avoiding `aws-lc-rs` C++/CMake bloat) to keep static musl < 3 MiB,
// loading `$SSL_CERT_FILE` / Linux OS CA trust bundle when present with a `WebPki` fallback for
// distroless/scratch environments.
#[allow(deprecated)]
pub(crate) fn ring_tls_config() -> ureq::tls::TlsConfig {
    use std::sync::Arc;
    ureq::tls::TlsConfig::builder()
        .root_certs(resolve_host_or_webpki_root_certs())
        .unversioned_rustls_crypto_provider(Arc::new(rustls::crypto::ring::default_provider()))
        .build()
}

fn post_otlp_signal(
    cfg: &OtlpExportConfig,
    path_suffix: &str,
    payload: &Value,
    rejected_field: &str,
) -> Result<OtlpSignalReceipt, String> {
    let base = cfg.endpoint.trim_end_matches('/');
    let url = if base.ends_with(path_suffix) {
        base.to_string()
    } else {
        format!("{base}{path_suffix}")
    };

    let body =
        serde_json::to_string(payload).map_err(|e| format!("OTLP JSON encode error: {e}"))?;
    let agent = ureq::Agent::config_builder()
        .http_status_as_error(false)
        .timeout_global(Some(Duration::from_millis(cfg.timeout_ms)))
        .user_agent(BARIC_OTLP_USER_AGENT)
        .tls_config(ring_tls_config())
        .build()
        .new_agent();

    let mut attempt = 0usize;
    loop {
        let mut req = agent
            .post(&url)
            .header("Content-Type", "application/json")
            .header("Accept", "application/json");
        if let Some(auth) = &cfg.authorization {
            req = req.header("Authorization", auth);
        }
        for (k, v) in &cfg.extra_headers {
            req = req.header(k, v);
        }

        match req.send(body.as_str()) {
            Ok(mut resp) => {
                let status_code = resp.status().as_u16();
                let txt = resp.body_mut().read_to_string().unwrap_or_default();
                if status_code >= 400 {
                    if attempt < cfg.max_retries && is_retryable_status(status_code) {
                        attempt += 1;
                        thread::sleep(Duration::from_millis(120 * attempt as u64));
                        continue;
                    }
                    return Err(format!(
                        "OTLP collector {url} returned HTTP {status_code}: {txt}"
                    ));
                }
                let parsed: Value = serde_json::from_str(&txt)
                    .unwrap_or_else(|_| Value::Object(Default::default()));
                let (rejected_items, collector_warning) =
                    parse_partial_success(&parsed, rejected_field);
                return Ok(OtlpSignalReceipt {
                    status_code,
                    rejected_items,
                    collector_warning,
                });
            }
            Err(t) => {
                if attempt < cfg.max_retries {
                    attempt += 1;
                    thread::sleep(Duration::from_millis(120 * attempt as u64));
                    continue;
                }
                return Err(format!("OTLP transport error for {url}: {t}"));
            }
        }
    }
}

/// Exports both OTLP `/v1/metrics` and `/v1/logs` to an OpenTelemetry Collector (`otelcol`) or Baric Cloud.
pub fn export_evidence_otlp(
    report: &EvidenceReport,
    cfg: &OtlpExportConfig,
) -> Result<OtlpExportReceipt, String> {
    let metrics_payload = build_otlp_metrics_payload(report);
    let logs_payload = build_otlp_logs_payload(report);

    let metrics = post_otlp_signal(cfg, "/v1/metrics", &metrics_payload, "rejectedDataPoints")?;
    let logs = post_otlp_signal(cfg, "/v1/logs", &logs_payload, "rejectedLogRecords")?;

    Ok(OtlpExportReceipt { metrics, logs })
}

/// Sends a lightweight unauthenticated external dead-man's-switch liveness ping (never forwards cloud tokens).
pub fn send_liveness_heartbeat(heartbeat_url: &str, timeout_ms: u64) -> Result<u16, String> {
    send_liveness_heartbeat_with_auth(heartbeat_url, None, timeout_ms)
}

/// Sends a liveness heartbeat with an explicit optional `Authorization` header (used only when
/// `heartbeat_url` matches the configured Baric Cloud origin).
pub fn send_liveness_heartbeat_with_auth(
    heartbeat_url: &str,
    authorization: Option<&str>,
    timeout_ms: u64,
) -> Result<u16, String> {
    let agent = ureq::Agent::config_builder()
        .http_status_as_error(false)
        .timeout_global(Some(Duration::from_millis(timeout_ms.max(500))))
        .user_agent(BARIC_CLI_USER_AGENT)
        .tls_config(ring_tls_config())
        .build()
        .new_agent();
    let mut req = agent.get(heartbeat_url);
    if let Some(auth) = authorization {
        req = req.header("Authorization", auth);
    }
    match req.call() {
        Ok(resp) => {
            let code = resp.status().as_u16();
            if code >= 400 {
                Err(format!("heartbeat HTTP {code}"))
            } else {
                Ok(code)
            }
        }
        Err(t) => Err(format!("heartbeat transport error: {t}")),
    }
}

fn post_cloud_json(url: &str, body_json: &str, timeout_ms: u64) -> Result<(u16, String), String> {
    let agent = ureq::Agent::config_builder()
        .http_status_as_error(false)
        .timeout_global(Some(Duration::from_millis(timeout_ms.max(1_000))))
        .user_agent(BARIC_CLI_USER_AGENT)
        .tls_config(ring_tls_config())
        .build()
        .new_agent();
    let auth = resolve_cloud_auth_for_url(url);
    let max_retries = 2usize;
    let mut attempt = 0usize;
    loop {
        let mut req = agent
            .post(url)
            .header("Content-Type", "application/json")
            .header("Accept", "application/json");
        if let Some(a) = &auth {
            req = req.header("Authorization", a);
        }
        match req.send(body_json) {
            Ok(mut resp) => {
                let code = resp.status().as_u16();
                let txt = resp.body_mut().read_to_string().unwrap_or_default();
                if code >= 400 {
                    if attempt < max_retries && is_retryable_status(code) {
                        attempt += 1;
                        thread::sleep(Duration::from_millis(150 * attempt as u64));
                        continue;
                    }
                    return Err(format!("Baric Cloud {url} returned HTTP {code}: {txt}"));
                }
                return Ok((code, txt));
            }
            Err(t) => {
                if attempt < max_retries {
                    attempt += 1;
                    thread::sleep(Duration::from_millis(150 * attempt as u64));
                    continue;
                }
                return Err(format!("Baric Cloud transport error for {url}: {t}"));
            }
        }
    }
}

/// Archives a lossless longitudinal `BaricBundleV1` to `POST {cloud_url}/v1/ingest/bundle`.
pub fn ingest_cloud_bundle(
    cloud_url: &str,
    bundle: &BaricBundleV1,
    timeout_ms: u64,
) -> Result<CloudBundleIngestReceipt, String> {
    let base = normalize_cloud_base_url(cloud_url);
    let url = format!("{base}/v1/ingest/bundle");
    let body = serde_json::to_string(bundle)
        .map_err(|e| format!("failed to encode BaricBundleV1 JSON: {e}"))?;
    let (status_code, txt) = post_cloud_json(&url, &body, timeout_ms)?;
    let parsed: Value = serde_json::from_str(&txt)
        .map_err(|e| format!("invalid JSON from {url} (HTTP {status_code}): {e}"))?;
    Ok(CloudBundleIngestReceipt {
        status_code,
        deduplicated: parsed
            .get("deduplicated")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        grade: parsed
            .get("grade")
            .and_then(Value::as_str)
            .unwrap_or("B")
            .to_string(),
        bundle_digest_fnv64: parsed
            .get("bundle_digest_fnv64")
            .and_then(Value::as_str)
            .unwrap_or(&bundle.bundle_digest_fnv64)
            .to_string(),
        r2_key: parsed
            .get("r2_key")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string(),
    })
}

/// Applies client-side public-share field allowlist & PII/IP/path/hostname redaction (`ADR-0004 §2.4`)
/// prior to wire serialization or `--dry-run` / `--preview-upload` display.
pub fn sanitize_cloud_publish_request(
    req: &CloudPublishRequest,
) -> Result<CloudPublishRequest, String> {
    if req.bundle.is_none() && req.report.is_none() {
        return Ok(req.clone());
    }
    let clean_bundle = req
        .bundle
        .as_ref()
        .map(baric_core::sanitize_bundle_for_public_share)
        .transpose()?;
    let clean_report = req
        .report
        .as_ref()
        .map(baric_core::sanitize_report_for_public_share);
    Ok(CloudPublishRequest {
        node_id: None,
        provider_slug: req.provider_slug.clone(),
        region_code: req.region_code.clone(),
        billing_cycle: req.billing_cycle.clone(),
        annual_cost_cents: req.annual_cost_cents,
        bundle: clean_bundle,
        report: clean_report,
    })
}

/// Applies client-side public-share field allowlist & PII/IP/path/hostname redaction to YABS compat uploads.
pub fn sanitize_yabs_compat_publish_request(
    req: &CloudYabsCompatPublishRequest,
) -> Result<CloudYabsCompatPublishRequest, String> {
    let clean_bundle = req
        .bundle
        .as_ref()
        .map(baric_core::sanitize_bundle_for_public_share)
        .transpose()?;
    let clean_report = req
        .report
        .as_ref()
        .map(baric_core::sanitize_report_for_public_share);
    Ok(CloudYabsCompatPublishRequest {
        node_id: Some(match req.node_id.as_deref() {
            Some(id) if id.starts_with("yabs-") => id.to_string(),
            _ => baric_core::PUBLIC_REDACTED_HOST_ID.to_string(),
        }),
        provider_slug: req.provider_slug.clone(),
        region_code: req.region_code.clone(),
        billing_cycle: req.billing_cycle.clone(),
        annual_cost_cents: req.annual_cost_cents,
        yabs: baric_core::sanitize_raw_yabs_json_for_transport(&req.yabs)?,
        bundle: clean_bundle,
        report: clean_report,
    })
}

/// Publishes a client-redacted Share Wall snapshot & SVG Benchmark Card via `POST {cloud_url}/v1/share/bundles`.
pub fn publish_cloud_share(
    cloud_url: &str,
    req: &CloudPublishRequest,
    timeout_ms: u64,
) -> Result<CloudShareReceipt, String> {
    let base = normalize_cloud_base_url(cloud_url);
    let url = format!("{base}/v1/share/bundles");
    let sanitized = sanitize_cloud_publish_request(req)?;
    let body = serde_json::to_string(&sanitized)
        .map_err(|e| format!("failed to encode publish request JSON: {e}"))?;
    let (status_code, txt) = post_cloud_json(&url, &body, timeout_ms)?;
    serde_json::from_str::<CloudShareReceipt>(&txt)
        .map_err(|e| format!("invalid share receipt JSON from {url} (HTTP {status_code}): {e}"))
}

/// Publishes a client-redacted YABS Compatibility Bridge payload (pure YABS JSON or hybrid Baric+YABS)
/// via `POST {cloud_url}/v1/compat/yabs`.
pub fn publish_yabs_compat_share(
    cloud_url: &str,
    req: &CloudYabsCompatPublishRequest,
    timeout_ms: u64,
) -> Result<CloudShareReceipt, String> {
    let base = normalize_cloud_base_url(cloud_url);
    let url = format!("{base}/v1/compat/yabs");
    let sanitized = sanitize_yabs_compat_publish_request(req)?;
    let body = serde_json::to_string(&sanitized)
        .map_err(|e| format!("failed to encode YABS compat publish request JSON: {e}"))?;
    let (status_code, txt) = post_cloud_json(&url, &body, timeout_ms)?;
    serde_json::from_str::<CloudShareReceipt>(&txt).map_err(|e| {
        format!("invalid YABS compat share receipt JSON from {url} (HTTP {status_code}): {e}")
    })
}
