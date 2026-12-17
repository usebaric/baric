//! Real-socket HTTP/HTTPS network quality host collector (`baric-probe::net_quality`).
//!
//! Bridges live Linux sockets (`ureq` family-pinned HTTP/HTTPS via custom socket-observing
//! [`ObservedTcpConnector`], `ring::digest::SHA256` payload verification, and passive post-transfer
//! `getsockopt(IPPROTO_TCP, TCP_INFO)` on the active transfer socket) into `baric-net-measure`
//! `v0.1.0-alpha.4`'s Sans-I/O proof chain (`TargetDispatchGate` -> `BudgetLedger` ->
//! `VerifiedTransfer` -> `WindowGoodputReport` -> `LoadedLatencyCoverageReport`).
//!
//! Key hardening guarantees:
//! - **Policy & budget before first packet**: `evaluate_target_dispatch_policy` and `BudgetLedger`
//!   gate every network call (discovery, idle HTTP probes, warm-up, loaded HTTP probes, and
//!   measured streams, including failures). User intent (`user_opt_in`) is strictly separated from
//!   target operator permission (`AutomationRights`, defaulting to `Unknown` -> fail closed).
//! - **Mid-stream byte-cap enforcement**: `max_budget_bytes` is respected without artificial floors
//!   and enforced slice-by-slice *while reading* (`&mut buf[..chunk_limit]`), never after reading a
//!   full buffer past the cap.
//! - **Independent digest vs. descriptive length-checked rate**: Full-object downloads require
//!   `HTTP 200` (unrequested `HTTP 206` or `Content-Range` fails closed), and `VERIFIED_WINDOW_GOODPUT`
//!   requires an independently supplied expected digest (`expected_sha256_hex` + `expected_exact_bytes`).
//!   Self-discovered endpoints without an independent digest are labeled descriptive
//!   (`UNVERIFIED_LENGTH_CHECKED_CALL`, `0 B` strict credit). Explicit `Range` requests validate
//!   `HTTP 206` + exact `Content-Range` bounds separately.
//! - **True post-TTFB payload progress & per-socket attribution**: Payload progress intervals begin
//!   strictly *after* the first body byte arrives and split across `> 100 ms` stalls, so blocked
//!   TTFB waits never masquerade as active load. `peer_addr()`, negotiated HTTP version,
//!   `serving_pop` (never inherited from discovery into the measured window), and post-transfer
//!   `TCP_INFO` come directly from each measured transfer's socket and HTTP response.
//! - **Zero listening sockets**: Production code opens `0` inbound ports (`0` `TcpListener::bind`).

use crate::bench::{current_peak_rss_kib, enter_idle_nice_19, snapshot_linux_tcp_info};
use crate::net_posture::BARIC_DIAGNOSTIC_USER_AGENT;
use baric_core::{
    IpFamily, NetQualityEvaluationSummary, NetQualityRunReceiptV1, NetQualityVerdictKind,
    TcpSocketInfoSnapshot,
    net_measure::{
        ExecutionScope, Field, HttpProtocol, IpFamily as NmIpFamily, ReasonCode, TransferDirection,
        UrlScheme,
        budget::{BudgetLedger, BudgetStopReason, ResourceReceipt as NmResourceReceipt},
        method::ids,
        quality::{
            ByteProofGrade, ConnectionReusePolicy, ContentRangeResp, DigestVerdict,
            LoadedLatencyCoverageReport, LoadedProbeSlot, LoadedSlotOutcome, MeasurementIdentity,
            PayloadRepresentation, PayloadSliceIdentity, ScheduledLatencySeriesReport,
            TransferPhase, TransferTiming, VerifiedTransfer, evaluate_directional_window,
            evaluate_download_transfer, evaluate_loaded_latency_series,
            evaluate_range_download_transfer_with_total, evaluate_scheduled_latency_series,
        },
        target::{
            AutomationRights, TargetExecutionPolicy, TargetQualification,
            evaluate_target_dispatch_policy, verify_observed_family,
        },
    },
};
use ring::digest::{Context as Sha256Context, SHA256};
use serde::{Deserialize, Serialize};
use std::fmt;
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::{
    Arc, Mutex, Weak,
    atomic::{AtomicBool, AtomicU64, Ordering},
};
use std::thread;
use std::time::{Duration, Instant};
use ureq::unversioned::resolver::DefaultResolver;
use ureq::unversioned::transport::{
    Buffers, ConnectionDetails, Connector, LazyBuffers, NextTimeout, RustlsConnector,
    ShutdownHandle, Transport,
};

/// Inter-chunk silence threshold above which body reception is split into separate active
/// payload-progress intervals rather than bridging a mid-stream stall.
const PAYLOAD_STALL_SPLIT_MS: i64 = 100;

/// Hex-encode a byte slice (lowercase).
#[must_use]
pub fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Compute lowercase SHA-256 hex digest of `data` via `ring`.
#[must_use]
pub fn sha256_hex(data: &[u8]) -> String {
    let mut ctx = Sha256Context::new(&SHA256);
    ctx.update(data);
    hex_lower(ctx.finish().as_ref())
}

fn to_nm_family(family: IpFamily) -> NmIpFamily {
    match family {
        IpFamily::Ipv4 => NmIpFamily::Ipv4,
        IpFamily::Ipv6 => NmIpFamily::Ipv6,
    }
}

fn observed_addr_family(addr: SocketAddr) -> NmIpFamily {
    if addr.is_ipv4() {
        NmIpFamily::Ipv4
    } else {
        NmIpFamily::Ipv6
    }
}

fn map_http_version(ver: ureq::http::Version) -> Option<HttpProtocol> {
    if ver == ureq::http::Version::HTTP_10 || ver == ureq::http::Version::HTTP_11 {
        Some(HttpProtocol::Http1_1)
    } else if ver == ureq::http::Version::HTTP_2 {
        Some(HttpProtocol::H2)
    } else if ver == ureq::http::Version::HTTP_3 {
        Some(HttpProtocol::H3)
    } else {
        None
    }
}

#[derive(Debug, Clone)]
struct ParsedHttpUrl {
    scheme: UrlScheme,
    #[cfg(test)]
    host_header: String,
    #[allow(dead_code)]
    netloc: String,
    #[cfg(test)]
    path_and_query: String,
}

fn parse_http_url(raw: &str) -> Result<ParsedHttpUrl, String> {
    let trimmed = raw.trim();
    let (scheme_str, rest) = trimmed
        .split_once("://")
        .ok_or_else(|| format!("URL '{trimmed}' missing scheme://"))?;
    let (scheme, default_port) = match scheme_str.to_ascii_lowercase().as_str() {
        "https" => (UrlScheme::Https, 443_u16),
        "http" => (UrlScheme::Http, 80_u16),
        other => return Err(format!("unsupported URL scheme '{other}'")),
    };
    #[cfg(test)]
    let (authority, tail) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };
    #[cfg(not(test))]
    let authority = match rest.find('/') {
        Some(idx) => &rest[..idx],
        None => rest,
    };
    if authority.is_empty() {
        return Err("URL missing host authority".to_string());
    }
    let has_explicit_port = if authority.starts_with('[') {
        authority.contains("]:")
    } else {
        authority.contains(':')
    };
    let netloc = if has_explicit_port {
        authority.to_string()
    } else {
        format!("{authority}:{default_port}")
    };
    Ok(ParsedHttpUrl {
        scheme,
        #[cfg(test)]
        host_header: authority.to_string(),
        netloc,
        #[cfg(test)]
        path_and_query: tail.to_string(),
    })
}

fn extract_serving_pop_from_headers(
    cf_ray: Option<&str>,
    x_served_by: Option<&str>,
    x_amz_cf_pop: Option<&str>,
    x_baric_pop: Option<&str>,
) -> Option<String> {
    if let Some(pop) = x_baric_pop.map(str::trim).filter(|s| !s.is_empty()) {
        return Some(pop.to_string());
    }
    if let Some(ray) = cf_ray.map(str::trim).filter(|s| !s.is_empty()) {
        if let Some((_, colo)) = ray.rsplit_once('-')
            && !colo.trim().is_empty()
        {
            return Some(colo.trim().to_string());
        }
        return Some(ray.to_string());
    }
    if let Some(pop) = x_amz_cf_pop.map(str::trim).filter(|s| !s.is_empty()) {
        return Some(pop.to_string());
    }
    if let Some(sb) = x_served_by.map(str::trim).filter(|s| !s.is_empty()) {
        let last = sb.rsplit(['-', ',', ' ']).next().unwrap_or(sb).trim();
        if !last.is_empty() {
            return Some(last.to_string());
        }
    }
    None
}

/// Parse an HTTP `Content-Range` header (`bytes start-end/total` or `bytes start-end/*`).
#[must_use]
pub fn parse_content_range_header(raw: &str) -> Option<((u64, u64), Option<u64>)> {
    ContentRangeResp::parse_bytes_header(raw).map(|cr| ((cr.start, cr.end), cr.complete_length))
}

fn is_disallowed_html_representation(content_type: Option<&str>) -> bool {
    let Some(ct) = content_type else {
        return false;
    };
    let lower = ct.trim().to_ascii_lowercase();
    lower.starts_with("text/html") || lower.starts_with("application/xhtml+xml")
}

#[derive(Clone)]
struct CapturedSocketState {
    stream: Arc<TcpStream>,
    peer_addr: SocketAddr,
    dns_and_connect_started: Instant,
    tcp_connect_us: u64,
}

#[derive(Clone, Default)]
struct SocketObservationSlot {
    inner: Arc<Mutex<Option<CapturedSocketState>>>,
}

impl SocketObservationSlot {
    fn store(&self, state: CapturedSocketState) {
        if let Ok(mut guard) = self.inner.lock() {
            *guard = Some(state);
        }
    }

    fn snapshot(&self) -> Option<(SocketAddr, u64, Option<TcpSocketInfoSnapshot>, u64)> {
        let guard = self.inner.lock().ok()?;
        let st = guard.as_ref()?;
        let tcpi = snapshot_linux_tcp_info(&st.stream);
        let pre_connect_elapsed_us = st.dns_and_connect_started.elapsed().as_micros() as u64;
        Some((
            st.peer_addr,
            st.tcp_connect_us,
            tcpi,
            pre_connect_elapsed_us,
        ))
    }
}

struct ObservedTcpConnector {
    slot: SocketObservationSlot,
}

impl fmt::Debug for ObservedTcpConnector {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ObservedTcpConnector").finish()
    }
}

struct ObservedTcpTransport {
    stream: Arc<TcpStream>,
    buffers: LazyBuffers,
    timeout_read: Option<Duration>,
    timeout_write: Option<Duration>,
}

impl fmt::Debug for ObservedTcpTransport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ObservedTcpTransport")
            .field("peer", &self.stream.peer_addr().ok())
            .finish()
    }
}

impl Connector<()> for ObservedTcpConnector {
    type Out = ObservedTcpTransport;

    fn connect(
        &self,
        details: &ConnectionDetails<'_>,
        chained: Option<()>,
    ) -> Result<Option<Self::Out>, ureq::Error> {
        if chained.is_some() {
            return Ok(None);
        }
        if details.timeout.after.is_zero() {
            return Err(ureq::Error::Timeout(details.timeout.reason));
        }
        let per_addr_timeout = details
            .timeout
            .not_zero()
            .map(|d| *d)
            .unwrap_or_else(|| Duration::from_secs(10));

        let mut last_err: Option<io::Error> = None;
        let mut connected: Option<(TcpStream, SocketAddr, u64, Instant)> = None;

        for addr in &details.addrs {
            let t0 = Instant::now();
            match TcpStream::connect_timeout(addr, per_addr_timeout) {
                Ok(sock) => {
                    let connect_us = t0.elapsed().as_micros() as u64;
                    if details.config.no_delay() {
                        let _ = sock.set_nodelay(true);
                    }
                    let actual_peer = sock.peer_addr().unwrap_or(*addr);
                    connected = Some((sock, actual_peer, connect_us, t0));
                    break;
                }
                Err(e) => {
                    last_err = Some(e);
                }
            }
        }

        let Some((sock, actual_peer, connect_us, started_at)) = connected else {
            let err = last_err.unwrap_or_else(|| {
                io::Error::new(io::ErrorKind::ConnectionRefused, "no address connected")
            });
            if err.kind() == io::ErrorKind::TimedOut {
                return Err(ureq::Error::Timeout(ureq::Timeout::Connect));
            }
            return Err(err.into());
        };

        let arc_stream = Arc::new(sock);
        self.slot.store(CapturedSocketState {
            stream: Arc::clone(&arc_stream),
            peer_addr: actual_peer,
            dns_and_connect_started: started_at,
            tcp_connect_us: connect_us,
        });
        (details.register_shutdown)(Arc::downgrade(&arc_stream) as Weak<dyn ShutdownHandle>)?;

        let buffers = LazyBuffers::new(
            details.config.input_buffer_size(),
            details.config.output_buffer_size(),
        );
        Ok(Some(ObservedTcpTransport {
            stream: arc_stream,
            buffers,
            timeout_read: None,
            timeout_write: None,
        }))
    }
}

impl Transport for ObservedTcpTransport {
    fn buffers(&mut self) -> &mut dyn Buffers {
        &mut self.buffers
    }

    fn transmit_output(&mut self, amount: usize, timeout: NextTimeout) -> Result<(), ureq::Error> {
        let wt = timeout.for_write();
        if wt.after.is_zero() {
            return Err(ureq::Error::Timeout(wt.reason));
        }
        let dur = wt.not_zero().map(|d| *d);
        if dur != self.timeout_write {
            let _ = self.stream.set_write_timeout(dur);
            self.timeout_write = dur;
        }
        let output = &self.buffers.output()[..amount];
        match (&*self.stream).write_all(output) {
            Ok(()) => Ok(()),
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
                ) =>
            {
                Err(ureq::Error::Timeout(wt.reason))
            }
            Err(e) => Err(e.into()),
        }
    }

    fn await_input(&mut self, timeout: NextTimeout) -> Result<bool, ureq::Error> {
        let rt = timeout.for_read();
        if rt.after.is_zero() {
            return Err(ureq::Error::Timeout(rt.reason));
        }
        let dur = rt.not_zero().map(|d| *d);
        if dur != self.timeout_read {
            let _ = self.stream.set_read_timeout(dur);
            self.timeout_read = dur;
        }
        let input = self.buffers.input_append_buf();
        loop {
            match (&*self.stream).read(input) {
                Ok(n) => {
                    self.buffers.input_appended(n);
                    return Ok(n > 0);
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
                    ) =>
                {
                    return Err(ureq::Error::Timeout(rt.reason));
                }
                Err(e) => return Err(e.into()),
            }
        }
    }

    fn is_open(&mut self) -> bool {
        if self.stream.set_nonblocking(true).is_err() {
            return false;
        }
        let mut probe = [0_u8; 1];
        let open = matches!(
            (&*self.stream).read(&mut probe),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock
        );
        let _ = self.stream.set_nonblocking(false);
        open
    }
}

fn build_observed_agent(
    family: IpFamily,
    timeout: Duration,
    disable_pooling: bool,
) -> (ureq::Agent, SocketObservationSlot) {
    let ureq_fam = match family {
        IpFamily::Ipv4 => ureq::config::IpFamily::Ipv4Only,
        IpFamily::Ipv6 => ureq::config::IpFamily::Ipv6Only,
    };
    let mut builder = ureq::Agent::config_builder()
        .http_status_as_error(false)
        .proxy(None)
        .max_redirects(0)
        .ip_family(ureq_fam)
        .timeout_global(Some(timeout))
        .timeout_resolve(Some(timeout))
        .timeout_connect(Some(timeout))
        .timeout_per_read(Some(timeout))
        .user_agent(BARIC_DIAGNOSTIC_USER_AGENT)
        .tls_config(crate::otlp::ring_tls_config());
    if disable_pooling {
        builder = builder.max_idle_connections(0);
    }
    let config = builder.build();
    let slot = SocketObservationSlot::default();
    let connector = ObservedTcpConnector { slot: slot.clone() }.chain(RustlsConnector::default());
    let agent = ureq::Agent::with_parts(config, connector, DefaultResolver::default());
    (agent, slot)
}

/// Phased timings captured on a single HTTP transfer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HttpTransferPhaseTimings {
    pub dns_us: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tcp_connect_us: Option<u64>,
    pub ttfb_us: u64,
    pub total_ms: u64,
}

#[derive(Debug)]
struct TransferStreamOutcome {
    http_status: u16,
    observed_http: Option<HttpProtocol>,
    content_type: Option<String>,
    content_length: Option<u64>,
    content_range: Option<ContentRangeResp>,
    has_raw_content_range: bool,
    server_timing: Option<String>,
    complete: bool,
    hit_read_cap: bool,
    bytes_transferred: u64,
    sha256_hex: String,
    serving_pop: Option<String>,
    observed_peer: Option<SocketAddr>,
    observed_family: Option<NmIpFamily>,
    timing: TransferTiming,
    phase_timings: HttpTransferPhaseTimings,
    progress_intervals_ms: Vec<(i64, i64)>,
    tcp_info: Option<TcpSocketInfoSnapshot>,
}

fn epoch_offset_ms(epoch: Instant) -> i64 {
    i64::try_from(epoch.elapsed().as_millis()).unwrap_or(i64::MAX)
}

fn remaining_until(deadline: Instant) -> Result<Duration, String> {
    let rem = deadline.saturating_duration_since(Instant::now());
    if rem.is_zero() {
        Err("wall-clock measurement deadline expired".to_string())
    } else {
        Ok(rem)
    }
}

/// Execute a single family-pinned HTTP/HTTPS `GET` with strict slice-bounded reading (`read_cap_bytes`)
/// and per-socket observation (`peer_addr()`, negotiated HTTP version, post-transfer `TCP_INFO`,
/// and post-first-byte stall-aware payload progress intervals).
fn execute_observed_download(
    url: &str,
    family: IpFamily,
    requested_range: Option<(u64, u64)>,
    epoch: Instant,
    read_cap_bytes: u64,
    allow_eof_probe: bool,
    deadline: Instant,
) -> Result<TransferStreamOutcome, String> {
    let rem = remaining_until(deadline)?;
    let (agent, slot) = build_observed_agent(family, rem, true);

    let start_ms = epoch_offset_ms(epoch);
    let t_req = Instant::now();
    let mut req = agent.get(url).header("Accept-Encoding", "identity");
    if let Some((rs, re)) = requested_range {
        req = req.header("Range", &format!("bytes={rs}-{re}"));
    }
    let resp = req
        .call()
        .map_err(|e| format!("HTTP/HTTPS request failed: {e}"))?;
    let header_us = t_req.elapsed().as_micros() as u64;
    let http_status = resp.status().as_u16();
    let observed_http = map_http_version(resp.version());

    if let Some(ce) = resp
        .headers()
        .get("content-encoding")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("identity"))
    {
        return Err(format!(
            "target returned non-identity Content-Encoding '{ce}' incompatible with raw payload byte proof"
        ));
    }

    let content_type = resp
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim().to_string());
    let content_length = resp
        .headers()
        .get("content-length")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<u64>().ok());
    let raw_cr = resp
        .headers()
        .get("content-range")
        .and_then(|v| v.to_str().ok())
        .map(str::trim);
    let has_raw_content_range = raw_cr.is_some();
    let content_range = raw_cr.and_then(ContentRangeResp::parse_bytes_header);
    let server_timing = resp
        .headers()
        .get("server-timing")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim().to_string());
    let serving_pop = extract_serving_pop_from_headers(
        resp.headers().get("cf-ray").and_then(|v| v.to_str().ok()),
        resp.headers()
            .get("x-served-by")
            .and_then(|v| v.to_str().ok()),
        resp.headers()
            .get("x-amz-cf-pop")
            .and_then(|v| v.to_str().ok()),
        resp.headers()
            .get("x-baric-pop")
            .and_then(|v| v.to_str().ok()),
    );

    let mut reader = resp.into_body().into_reader();
    let mut sha = Sha256Context::new(&SHA256);
    let mut total_read = 0_u64;
    let mut progress_intervals_ms: Vec<(i64, i64)> = Vec::new();
    let mut buf = [0_u8; 16 * 1024];
    let mut hit_error = false;
    let mut hit_read_cap = false;
    let mut saw_eof = false;
    let mut first_byte_us: Option<u64> = None;
    let mut active_seg_start_ms: Option<i64> = None;
    let mut prev_chunk_arrival_ms: Option<i64> = None;

    loop {
        if Instant::now() >= deadline {
            hit_error = true;
            break;
        }
        if let Some(cl) = content_length
            && total_read >= cl
        {
            saw_eof = true;
            break;
        }
        let remaining_cap = read_cap_bytes.saturating_sub(total_read);
        if remaining_cap == 0 {
            if content_length.is_none() && allow_eof_probe {
                let mut probe = [0_u8; 1];
                match reader.read(&mut probe) {
                    Ok(0) => {
                        saw_eof = true;
                    }
                    Ok(n) => {
                        total_read = total_read.saturating_add(n as u64);
                        hit_read_cap = true;
                    }
                    Err(_) => {
                        hit_error = true;
                    }
                }
            } else {
                hit_read_cap = true;
            }
            break;
        }
        let target_limit = match content_length {
            Some(cl) => remaining_cap.min(cl.saturating_sub(total_read)),
            None => remaining_cap,
        };
        let chunk_limit = usize::try_from(target_limit)
            .unwrap_or(buf.len())
            .min(buf.len());
        if chunk_limit == 0 {
            saw_eof = content_length.is_some_and(|cl| total_read == cl);
            break;
        }

        match reader.read(&mut buf[..chunk_limit]) {
            Ok(0) => {
                saw_eof = true;
                break;
            }
            Ok(n) => {
                let arrival_ms = epoch_offset_ms(epoch);
                if first_byte_us.is_none() {
                    first_byte_us = Some(t_req.elapsed().as_micros() as u64);
                    active_seg_start_ms = Some(arrival_ms);
                    prev_chunk_arrival_ms = Some(arrival_ms);
                } else if let (Some(seg_s), Some(prev_ms)) =
                    (active_seg_start_ms, prev_chunk_arrival_ms)
                {
                    if arrival_ms.saturating_sub(prev_ms) > PAYLOAD_STALL_SPLIT_MS {
                        if prev_ms > seg_s {
                            progress_intervals_ms.push((seg_s, prev_ms));
                        }
                        active_seg_start_ms = Some(arrival_ms);
                    }
                    prev_chunk_arrival_ms = Some(arrival_ms);
                }
                total_read = total_read.saturating_add(n as u64);
                sha.update(&buf[..n]);
            }
            Err(_) => {
                hit_error = true;
                break;
            }
        }
    }

    if let (Some(seg_s), Some(last_ms)) = (active_seg_start_ms, prev_chunk_arrival_ms)
        && last_ms > seg_s
    {
        progress_intervals_ms.push((seg_s, last_ms));
    }

    let end_ms = epoch_offset_ms(epoch).max(start_ms + 1);
    let sock_snap = slot.snapshot();
    let (observed_peer, tcp_connect_us, tcp_info, dns_us) = match sock_snap {
        Some((peer, conn_us, tcpi, since_connect_us)) => {
            let total_req_us = t_req.elapsed().as_micros() as u64;
            let est_dns_us = total_req_us.saturating_sub(since_connect_us);
            (Some(peer), Some(conn_us), tcpi, est_dns_us)
        }
        None => (None, None, None, 0),
    };
    let observed_family = observed_peer.map(observed_addr_family);
    let ttfb_us = first_byte_us.unwrap_or(header_us);

    let framing_complete = match content_length {
        Some(cl) => !hit_error && total_read == cl,
        None => !hit_error && saw_eof && !hit_read_cap,
    };

    Ok(TransferStreamOutcome {
        http_status,
        observed_http,
        content_type,
        content_length,
        content_range,
        has_raw_content_range,
        server_timing,
        complete: framing_complete,
        hit_read_cap,
        bytes_transferred: total_read,
        sha256_hex: hex_lower(sha.finish().as_ref()),
        serving_pop,
        observed_peer,
        observed_family,
        timing: TransferTiming::new(start_ms, end_ms),
        phase_timings: HttpTransferPhaseTimings {
            dns_us,
            tcp_connect_us,
            ttfb_us,
            total_ms: u64::try_from((end_ms - start_ms).max(1)).unwrap_or(1),
        },
        progress_intervals_ms,
        tcp_info,
    })
}

struct SharedLedgerState {
    ledger: BudgetLedger,
    last_synced_elapsed_ms: u64,
    body_cap_bytes: u64,
}

impl SharedLedgerState {
    fn new(body_cap_bytes: u64, call_cap: u64, wall_deadline_ms: u64) -> Self {
        Self {
            ledger: BudgetLedger::new(body_cap_bytes, call_cap, wall_deadline_ms),
            last_synced_elapsed_ms: 0,
            body_cap_bytes,
        }
    }

    fn sync_clock(&mut self, run_epoch: Instant) {
        let now_ms = run_epoch.elapsed().as_millis() as u64;
        if now_ms > self.last_synced_elapsed_ms {
            let _ = self
                .ledger
                .record_elapsed_delta_ms(now_ms - self.last_synced_elapsed_ms);
            self.last_synced_elapsed_ms = now_ms;
        }
    }

    fn remaining_unreserved_bytes(&self) -> u64 {
        self.body_cap_bytes
            .saturating_sub(self.ledger.settled_body_bytes())
            .saturating_sub(self.ledger.reserved_inflight_bytes())
    }
}

/// Execute a single `0`-body HTTP `HEAD` latency probe accounted in `BudgetLedger`.
fn execute_budgeted_http_head_probe(
    agent: &ureq::Agent,
    url: &str,
    ledger: &Arc<Mutex<SharedLedgerState>>,
    run_epoch: Instant,
    deadline: Instant,
) -> Result<Option<(i64, i64)>, BudgetStopReason> {
    if Instant::now() >= deadline {
        return Err(BudgetStopReason::WallDeadline);
    }
    let res = {
        let Ok(mut st) = ledger.lock() else {
            return Ok(None);
        };
        st.sync_clock(run_epoch);
        match st.ledger.try_reserve(0) {
            Ok(r) => r,
            Err(rej) => return Err(rej.reason),
        }
    };

    let s_ms = epoch_offset_ms(run_epoch);
    let ok = agent
        .head(url)
        .header("Accept-Encoding", "identity")
        .call()
        .is_ok();
    let e_ms = epoch_offset_ms(run_epoch).max(s_ms + 1);

    if let Ok(mut st) = ledger.lock() {
        let _ = st.ledger.settle(res, 0);
    }
    if ok { Ok(Some((s_ms, e_ms))) } else { Ok(None) }
}

/// Explicit, misuse-resistant configuration for live HTTP/HTTPS download qualification and
/// goodput measurement, separating user intent (`user_opt_in`) from target operator authorization
/// (`automation_rights`) and independent fixture expectations (`expected_exact_bytes`,
/// `expected_sha256_hex`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LiveDownloadMeasurementConfig {
    pub url: String,
    pub family: IpFamily,
    pub streams: usize,
    pub max_budget_bytes: u64,
    pub call_cap: u64,
    pub timeout_ms: u64,
    pub user_opt_in: bool,
    pub automation_rights: AutomationRights,
    pub expected_exact_bytes: Option<u64>,
    pub expected_total_object_bytes: Option<u64>,
    pub expected_sha256_hex: Option<String>,
    pub requested_range_inclusive: Option<(u64, u64)>,
    pub probe_slots: usize,
    pub probe_interval_ms: u64,
}

impl LiveDownloadMeasurementConfig {
    /// Construct a fail-closed measurement configuration (`user_opt_in = false`,
    /// `automation_rights = AutomationRights::Unknown`).
    #[must_use]
    pub fn new(
        url: impl Into<String>,
        family: IpFamily,
        streams: usize,
        max_budget_bytes: u64,
        timeout_ms: u64,
    ) -> Self {
        let streams = streams.clamp(1, 4);
        // Default call cap safely covers optional discovery + warmup + streams (+ probes if enabled)
        let default_calls = 2 + (streams as u64) + 64;
        Self {
            url: url.into(),
            family,
            streams,
            max_budget_bytes,
            call_cap: default_calls,
            timeout_ms: timeout_ms.max(250),
            user_opt_in: false,
            automation_rights: AutomationRights::Unknown,
            expected_exact_bytes: None,
            expected_total_object_bytes: None,
            expected_sha256_hex: None,
            requested_range_inclusive: None,
            probe_slots: 0,
            probe_interval_ms: 25,
        }
    }

    #[must_use]
    pub const fn with_user_opt_in(mut self, opt_in: bool) -> Self {
        self.user_opt_in = opt_in;
        self
    }

    #[must_use]
    pub const fn with_automation_rights(mut self, rights: AutomationRights) -> Self {
        self.automation_rights = rights;
        self
    }

    #[must_use]
    pub const fn with_call_cap(mut self, call_cap: u64) -> Self {
        self.call_cap = call_cap;
        self
    }

    #[must_use]
    pub const fn with_expected_bytes(mut self, expected_bytes: Option<u64>) -> Self {
        self.expected_exact_bytes = expected_bytes;
        self
    }

    #[must_use]
    pub const fn with_expected_total_object_bytes(
        mut self,
        expected_total_bytes: Option<u64>,
    ) -> Self {
        self.expected_total_object_bytes = expected_total_bytes;
        self
    }

    #[must_use]
    pub fn with_expected_sha256(mut self, sha256_hex: Option<String>) -> Self {
        self.expected_sha256_hex = sha256_hex
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty());
        self
    }

    #[must_use]
    pub const fn with_requested_range(mut self, range: Option<(u64, u64)>) -> Self {
        self.requested_range_inclusive = range;
        self
    }

    #[must_use]
    pub const fn with_probe_slots(mut self, slots: usize) -> Self {
        self.probe_slots = slots;
        self
    }

    #[must_use]
    pub const fn with_probe_interval_ms(mut self, interval_ms: u64) -> Self {
        self.probe_interval_ms = if interval_ms == 0 { 10 } else { interval_ms };
        self
    }
}

/// Live WAN / operator-authorized HTTP/HTTPS download window report.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LiveWanDownloadReport {
    pub url: String,
    pub family: IpFamily,
    pub resolved_peer: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observed_http: Option<HttpProtocol>,
    pub independent_digest_supplied: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub configured_expected_total_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub configured_expected_sha256_hex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub payload_identity: Option<PayloadSliceIdentity>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub requested_range_inclusive: Option<(u64, u64)>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub response_content_range: Option<ContentRangeResp>,
    pub prequalified_exact_bytes: u64,
    pub prequalified_sha256_hex: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub discovery_serving_pop: Option<String>,
    pub serving_pop: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_timing: Option<String>,
    pub streams: usize,
    pub phase_timings: HttpTransferPhaseTimings,
    pub tcp_info_precheck: Option<TcpSocketInfoSnapshot>,
    pub window_summary: NetQualityEvaluationSummary,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub idle_latency_series: Option<ScheduledLatencySeriesReport>,
    pub loaded_latency: Option<LoadedLatencyCoverageReport>,
    /// True load-eligible latency probe series (`publish_tail_claim` / `publish_variation_claim`
    /// gated strictly on load containment and `loaded_latency.compare_loaded_p95`).
    pub latency_series: Option<ScheduledLatencySeriesReport>,
    /// Unfiltered descriptive quantiles across all concurrent-phase scheduled probes
    /// (`publish_tail_claim = false` and `publish_variation_claim = false` unconditionally).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub concurrent_probes_descriptive_series: Option<ScheduledLatencySeriesReport>,
    pub budget_receipt: NmResourceReceipt,
}

impl LiveWanDownloadReport {
    /// Convert into a compact [`NetQualityRunReceiptV1`] for persistence inside `report.v1`.
    #[must_use]
    pub fn to_run_receipt(&self) -> NetQualityRunReceiptV1 {
        NetQualityRunReceiptV1 {
            receipt_id: self.window_summary.receipt_id.clone(),
            label: Some(self.window_summary.label.clone()),
            url: self.url.clone(),
            family: self.family,
            observed_peer: (!self.resolved_peer.is_empty()).then(|| self.resolved_peer.clone()),
            observed_http: self.observed_http,
            streams: self.streams,
            independent_digest_supplied: self.independent_digest_supplied,
            configured_expected_total_bytes: self.configured_expected_total_bytes,
            configured_expected_sha256_hex: self.configured_expected_sha256_hex.clone(),
            payload_identity: self.payload_identity.clone(),
            requested_range_inclusive: self.requested_range_inclusive,
            response_content_range: self.response_content_range,
            target_exact_bytes: (self.prequalified_exact_bytes > 0)
                .then_some(self.prequalified_exact_bytes),
            observed_sha256_hex: (!self.prequalified_sha256_hex.is_empty())
                .then(|| self.prequalified_sha256_hex.clone()),
            serving_pop: self.serving_pop.clone(),
            server_timing: self.server_timing.clone(),
            budget_receipt: self.budget_receipt.clone(),
            idle_http_latency: self.idle_latency_series.clone(),
            loaded_http_coverage: self.loaded_latency.clone(),
            loaded_http_latency: self.latency_series.clone(),
            concurrent_probes_descriptive_latency: self
                .concurrent_probes_descriptive_series
                .clone(),
        }
    }
}

fn sync_ledger_clock(ledger: &Arc<Mutex<SharedLedgerState>>, run_epoch: Instant) {
    if let Ok(mut st) = ledger.lock() {
        st.sync_clock(run_epoch);
    }
}

fn finalize_ledger_receipt(
    ledger: Arc<Mutex<SharedLedgerState>>,
    run_epoch: Instant,
) -> NmResourceReceipt {
    sync_ledger_clock(&ledger, run_epoch);
    let mut inner = match Arc::try_unwrap(ledger) {
        Ok(m) => m.into_inner().unwrap_or_else(|e| e.into_inner()).ledger,
        Err(shared) => {
            let (bc, sb, rb, em) = shared
                .lock()
                .ok()
                .map(|g| {
                    (
                        g.body_cap_bytes,
                        g.ledger.settled_body_bytes(),
                        g.ledger.reserved_inflight_bytes(),
                        g.last_synced_elapsed_ms,
                    )
                })
                .unwrap_or((0, 0, 0, 0));
            BudgetLedger::with_state(bc, 0, 0, sb, rb, 0, em)
        }
    };
    let rss = current_peak_rss_kib();
    let rss_field = if rss > 0 {
        Field::observed(rss)
    } else {
        Field::unknown(ReasonCode::PeakRssNotSampled)
    };
    inner.record_host_footprint(0, rss_field, Field::observed(true));
    inner.into_receipt()
}

static NEXT_NET_QUALITY_RECEIPT_SEQ: AtomicU64 = AtomicU64::new(1);

fn mint_net_quality_receipt_id(url: &str) -> String {
    let seq = NEXT_NET_QUALITY_RECEIPT_SEQ.fetch_add(1, Ordering::Relaxed);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let digest = baric_core::fnv1a64_hex(format!("{url}:{seq}:{nanos}").as_bytes());
    format!("nqrcpt-{digest}-{seq}")
}

fn configured_total_object_bytes_for_receipt(cfg: &LiveDownloadMeasurementConfig) -> Option<u64> {
    if cfg.requested_range_inclusive.is_some() {
        cfg.expected_total_object_bytes
    } else {
        cfg.expected_total_object_bytes.or(cfg.expected_exact_bytes)
    }
}

fn build_cfg_payload_identity(
    cfg: &LiveDownloadMeasurementConfig,
    exact_bytes: Option<u64>,
    total_object_bytes: Option<u64>,
    expected_sha_opt: Option<&str>,
) -> Option<PayloadSliceIdentity> {
    let repr = match cfg.requested_range_inclusive {
        Some((start, end_inclusive)) => PayloadRepresentation::ByteRange {
            start,
            end_inclusive,
            total_object_bytes,
        },
        None => {
            let tb = exact_bytes.or(cfg.expected_exact_bytes)?;
            PayloadRepresentation::FullObject { total_bytes: tb }
        }
    };
    Some(
        PayloadSliceIdentity::new(&cfg.url, repr)
            .with_expected_sha256_hex(expected_sha_opt.map(str::to_string)),
    )
}

#[allow(clippy::too_many_arguments)]
fn rejected_report(
    receipt_id: String,
    cfg: &LiveDownloadMeasurementConfig,
    peer_str: String,
    observed_http: Option<HttpProtocol>,
    exact_bytes: u64,
    sha_hex: String,
    discovery_pop: Option<String>,
    measured_pop: Option<String>,
    server_timing: Option<String>,
    phase_timings: HttpTransferPhaseTimings,
    tcp_info: Option<TcpSocketInfoSnapshot>,
    observed_bytes: u64,
    reason: String,
    idle_series: Option<ScheduledLatencySeriesReport>,
    ledger: Arc<Mutex<SharedLedgerState>>,
    run_epoch: Instant,
) -> LiveWanDownloadReport {
    let receipt = finalize_ledger_receipt(ledger, run_epoch);
    LiveWanDownloadReport {
        url: cfg.url.clone(),
        family: cfg.family,
        resolved_peer: peer_str,
        observed_http,
        independent_digest_supplied: cfg.expected_sha256_hex.is_some(),
        configured_expected_total_bytes: configured_total_object_bytes_for_receipt(cfg),
        configured_expected_sha256_hex: cfg.expected_sha256_hex.clone(),
        payload_identity: build_cfg_payload_identity(
            cfg,
            (exact_bytes > 0).then_some(exact_bytes),
            configured_total_object_bytes_for_receipt(cfg),
            cfg.expected_sha256_hex.as_deref(),
        ),
        requested_range_inclusive: cfg.requested_range_inclusive,
        response_content_range: None,
        prequalified_exact_bytes: exact_bytes,
        prequalified_sha256_hex: sha_hex,
        discovery_serving_pop: discovery_pop,
        serving_pop: measured_pop,
        server_timing,
        streams: cfg.streams,
        phase_timings,
        tcp_info_precheck: tcp_info,
        window_summary: NetQualityEvaluationSummary {
            receipt_id: Some(receipt_id),
            label: "live-wan-download".to_string(),
            method_id: ids::HTTP_DOWNLOAD_GOODPUT_V1.to_string(),
            direction: "down".to_string(),
            verdict: NetQualityVerdictKind::ProofRejected,
            proof_grade: "unverified_window".to_string(),
            observed_bytes,
            credited_bytes: 0,
            elapsed_ms: None,
            verified_goodput_mbps: None,
            length_checked_call_mbps: None,
            non_claim_or_rejection_reason: Some(reason),
            serving_pop: None,
            tcp_info,
            replay_posture: None,
        },
        idle_latency_series: idle_series,
        loaded_latency: None,
        latency_series: None,
        concurrent_probes_descriptive_series: None,
        budget_receipt: receipt,
    }
}

/// Execute an HTTP/HTTPS download qualification and measurement run governed from the **first
/// packet** by [`evaluate_target_dispatch_policy`] and [`BudgetLedger`].
pub fn measure_http_download_with_config(
    cfg: &LiveDownloadMeasurementConfig,
) -> Result<LiveWanDownloadReport, String> {
    let _ = enter_idle_nice_19();
    let streams = cfg.streams.clamp(1, 4);
    let parsed = parse_http_url(&cfg.url)?;
    let run_receipt_id = mint_net_quality_receipt_id(&cfg.url);

    let range_span_bytes = match cfg.requested_range_inclusive {
        Some((rs, re)) => {
            if re < rs {
                return Err("requested_range_inclusive end byte must be >= start byte".to_string());
            }
            let span = re
                .checked_sub(rs)
                .and_then(|d| d.checked_add(1))
                .ok_or_else(|| "requested_range_inclusive byte span overflowed u64".to_string())?;
            if let Some(exp) = cfg.expected_exact_bytes
                && exp != span
            {
                return Err(format!(
                    "expected_exact_bytes ({exp}) contradicts requested_range_inclusive {rs}-{re} ({span} bytes)"
                ));
            }
            if let Some(tot) = cfg.expected_total_object_bytes
                && (tot <= re || tot < span)
            {
                return Err(format!(
                    "expected_total_object_bytes ({tot}) cannot cover requested_range_inclusive {rs}-{re} ({span} bytes)"
                ));
            }
            Some(span)
        }
        None => {
            if let (Some(exp), Some(tot)) =
                (cfg.expected_exact_bytes, cfg.expected_total_object_bytes)
                && exp != tot
            {
                return Err(format!(
                    "expected_exact_bytes ({exp}) contradicts expected_total_object_bytes ({tot}) on full-object download"
                ));
            }
            None
        }
    };

    // 1. Pre-first-dispatch Layer-3 + Layer-2 policy gate (`0` network packets before approval!)
    let policy = TargetExecutionPolicy {
        published: false,
        live_execution_enabled: true,
        user_opt_in: cfg.user_opt_in,
        commercial_automation_rights: cfg.automation_rights,
        retired: false,
    };
    let initial_exact_bytes = range_span_bytes.or(cfg.expected_exact_bytes);
    let pre_qual = TargetQualification {
        scheme: parsed.scheme,
        family: to_nm_family(cfg.family),
        verified_exact_bytes: initial_exact_bytes,
        expected_sha256_hex: cfg.expected_sha256_hex.clone(),
        supports_inclusive_range: cfg.requested_range_inclusive.is_some(),
        review_expired: false,
    };
    let needs_discovery = initial_exact_bytes.is_none();
    let planned_calls = u64::from(needs_discovery)
        + 1
        + (streams as u64)
        + (cfg.probe_slots as u64).saturating_mul(2);
    let gate = evaluate_target_dispatch_policy(&policy, Some(&pre_qual), planned_calls);
    if !gate.allow_dispatch {
        return Err(format!(
            "target dispatch policy denied execution before first packet: {} (pass explicit AutomationRights::Verified / --automation-rights verified for authorized targets)",
            gate.execution.reason().unwrap_or("policy_denied")
        ));
    }

    // 2. Initialize BudgetLedger BEFORE any DNS, TCP, or HTTP dispatch (zero 16 KiB / 64 KiB floor!)
    let per_phase_ms = cfg.timeout_ms.max(250);
    let wall_budget_ms = per_phase_ms.saturating_mul(3);
    let run_epoch = Instant::now();
    let absolute_deadline = run_epoch + Duration::from_millis(wall_budget_ms);
    let ledger = Arc::new(Mutex::new(SharedLedgerState::new(
        cfg.max_budget_bytes,
        cfg.call_cap,
        wall_budget_ms,
    )));

    let empty_timings = HttpTransferPhaseTimings {
        dns_us: 0,
        tcp_connect_us: None,
        ttfb_us: 0,
        total_ms: 0,
    };

    if cfg.max_budget_bytes == 0 || cfg.call_cap == 0 {
        if let Ok(mut lg) = ledger.lock() {
            let _ = lg.ledger.try_reserve(1);
        }
        return Ok(rejected_report(
            run_receipt_id,
            cfg,
            String::new(),
            None,
            0,
            String::new(),
            None,
            None,
            None,
            empty_timings,
            None,
            0,
            "budget_cap_zero".to_string(),
            None,
            ledger,
            run_epoch,
        ));
    }

    // 3. Optional matched idle HTTP `HEAD` probe series (budgeted from first dispatch)
    let mut idle_latency_series = None;
    if cfg.probe_slots > 0 {
        let probe_to = Duration::from_millis(per_phase_ms.min(2_000));
        let (idle_agent, _) = build_observed_agent(cfg.family, probe_to, false);
        let idle_base_ms = epoch_offset_ms(run_epoch);
        let mut idle_samples: Vec<Option<f64>> = Vec::with_capacity(cfg.probe_slots);
        for idx in 0..cfg.probe_slots {
            let target_off = idle_base_ms + (idx as i64) * (cfg.probe_interval_ms as i64);
            let now_off = epoch_offset_ms(run_epoch);
            if target_off > now_off {
                let wait = Duration::from_millis((target_off - now_off) as u64)
                    .min(absolute_deadline.saturating_duration_since(Instant::now()));
                if !wait.is_zero() {
                    thread::sleep(wait);
                }
            }
            match execute_budgeted_http_head_probe(
                &idle_agent,
                &cfg.url,
                &ledger,
                run_epoch,
                absolute_deadline,
            ) {
                Ok(Some((s, e))) => idle_samples.push(Some((e - s) as f64)),
                Ok(None) => idle_samples.push(None),
                Err(_) => {
                    while idle_samples.len() < cfg.probe_slots {
                        idle_samples.push(None);
                    }
                    break;
                }
            }
        }
        idle_latency_series = Some(evaluate_scheduled_latency_series(&idle_samples));
    }

    // 4. Discovery GET (ONLY when exact expected byte count is not pre-supplied), fully accounted
    //    in `BudgetLedger` and slice-capped to remaining budget *while reading*.
    let independent_digest_supplied =
        cfg.expected_sha256_hex.is_some() && initial_exact_bytes.is_some();
    let mut discovery_pop: Option<String> = None;
    let mut reference_sha_for_consistency: Option<String> = cfg.expected_sha256_hex.clone();
    let mut total_observed_bytes = 0_u64;
    let mut latest_peer_str = String::new();
    let mut latest_http_proto: Option<HttpProtocol> = None;
    let mut latest_server_timing: Option<String> = None;
    let mut latest_tcp_info: Option<TcpSocketInfoSnapshot> = None;
    let mut rep_timings = empty_timings.clone();

    let exact_bytes = if let Some(known_bytes) = initial_exact_bytes {
        known_bytes
    } else {
        sync_ledger_clock(&ledger, run_epoch);
        let (disc_res, disc_cap) = {
            let mut lg = ledger
                .lock()
                .map_err(|_| "budget ledger mutex poisoned".to_string())?;
            let rem_bytes = lg.remaining_unreserved_bytes();
            if rem_bytes == 0 {
                let _ = lg.ledger.try_reserve(1);
                drop(lg);
                return Ok(rejected_report(
                    run_receipt_id,
                    cfg,
                    latest_peer_str,
                    latest_http_proto,
                    0,
                    String::new(),
                    None,
                    None,
                    None,
                    rep_timings,
                    None,
                    0,
                    "byte_cap".to_string(),
                    idle_latency_series,
                    ledger,
                    run_epoch,
                ));
            }
            match lg.ledger.try_reserve(rem_bytes) {
                Ok(r) => (r, rem_bytes),
                Err(rej) => {
                    let reason = rej.reason.as_str().to_string();
                    drop(lg);
                    return Ok(rejected_report(
                        run_receipt_id,
                        cfg,
                        latest_peer_str,
                        latest_http_proto,
                        0,
                        String::new(),
                        None,
                        None,
                        None,
                        rep_timings,
                        None,
                        0,
                        reason,
                        idle_latency_series,
                        ledger,
                        run_epoch,
                    ));
                }
            }
        };

        let disc_deadline = Instant::now()
            + remaining_until(absolute_deadline)
                .unwrap_or(Duration::ZERO)
                .min(Duration::from_millis(per_phase_ms));
        let disc_out = match execute_observed_download(
            &cfg.url,
            cfg.family,
            None,
            run_epoch,
            disc_cap,
            false,
            disc_deadline,
        ) {
            Ok(o) => {
                if let Ok(mut lg) = ledger.lock() {
                    let _ = lg.ledger.settle(disc_res, o.bytes_transferred);
                }
                o
            }
            Err(e) => {
                if let Ok(mut lg) = ledger.lock() {
                    let _ = lg.ledger.settle(disc_res, 0);
                }
                return Ok(rejected_report(
                    run_receipt_id,
                    cfg,
                    latest_peer_str,
                    latest_http_proto,
                    0,
                    String::new(),
                    None,
                    None,
                    None,
                    rep_timings,
                    None,
                    0,
                    e,
                    idle_latency_series,
                    ledger,
                    run_epoch,
                ));
            }
        };

        total_observed_bytes = total_observed_bytes.saturating_add(disc_out.bytes_transferred);
        if let Some(p) = disc_out.observed_peer {
            latest_peer_str = p.to_string();
        }
        latest_http_proto = disc_out.observed_http;
        latest_server_timing = disc_out.server_timing.clone();
        latest_tcp_info = disc_out.tcp_info;
        rep_timings = disc_out.phase_timings.clone();
        // Record discovery PoP for audit ONLY — never inherit it into measured window identity!
        discovery_pop = disc_out.serving_pop.clone();

        if let Some(obs_fam) = disc_out.observed_family {
            let fam_check = verify_observed_family(to_nm_family(cfg.family), Some(obs_fam), true);
            if !fam_check.is_observed() {
                return Ok(rejected_report(
                    run_receipt_id,
                    cfg,
                    latest_peer_str,
                    latest_http_proto,
                    disc_out.bytes_transferred,
                    disc_out.sha256_hex,
                    discovery_pop,
                    None,
                    latest_server_timing,
                    rep_timings,
                    latest_tcp_info,
                    total_observed_bytes,
                    "observed_family_fallback".to_string(),
                    idle_latency_series,
                    ledger,
                    run_epoch,
                ));
            }
        }

        if disc_out.http_status == 206 || disc_out.has_raw_content_range {
            return Ok(rejected_report(
                run_receipt_id,
                cfg,
                latest_peer_str,
                latest_http_proto,
                disc_out.bytes_transferred,
                disc_out.sha256_hex,
                discovery_pop,
                None,
                latest_server_timing,
                rep_timings,
                latest_tcp_info,
                total_observed_bytes,
                ReasonCode::UnexpectedPartialContent.as_str().to_string(),
                idle_latency_series,
                ledger,
                run_epoch,
            ));
        }
        if disc_out.http_status != 200 {
            return Ok(rejected_report(
                run_receipt_id,
                cfg,
                latest_peer_str,
                latest_http_proto,
                disc_out.bytes_transferred,
                disc_out.sha256_hex,
                discovery_pop,
                None,
                latest_server_timing,
                rep_timings,
                latest_tcp_info,
                total_observed_bytes,
                format!("http_status_not_success (HTTP {})", disc_out.http_status),
                idle_latency_series,
                ledger,
                run_epoch,
            ));
        }
        if is_disallowed_html_representation(disc_out.content_type.as_deref()) {
            return Ok(rejected_report(
                run_receipt_id,
                cfg,
                latest_peer_str,
                latest_http_proto,
                disc_out.bytes_transferred,
                disc_out.sha256_hex,
                discovery_pop,
                None,
                latest_server_timing,
                rep_timings,
                latest_tcp_info,
                total_observed_bytes,
                ReasonCode::UnexpectedRepresentation.as_str().to_string(),
                idle_latency_series,
                ledger,
                run_epoch,
            ));
        }
        if disc_out.hit_read_cap && !disc_out.complete {
            // Trigger explicit ByteCap stop_reason on ledger when a single object exceeds budget
            if let Ok(mut lg) = ledger.lock() {
                let needed = disc_out
                    .content_length
                    .unwrap_or(disc_cap.saturating_add(1))
                    .saturating_sub(disc_out.bytes_transferred)
                    .max(1);
                let _ = lg.ledger.try_reserve(needed);
            }
            return Ok(rejected_report(
                run_receipt_id,
                cfg,
                latest_peer_str,
                latest_http_proto,
                disc_out.bytes_transferred,
                disc_out.sha256_hex,
                discovery_pop,
                None,
                latest_server_timing,
                rep_timings,
                latest_tcp_info,
                total_observed_bytes,
                "byte_cap (object exceeded remaining budget during discovery)".to_string(),
                idle_latency_series,
                ledger,
                run_epoch,
            ));
        }
        if !disc_out.complete || disc_out.bytes_transferred == 0 {
            return Ok(rejected_report(
                run_receipt_id,
                cfg,
                latest_peer_str,
                latest_http_proto,
                disc_out.bytes_transferred,
                disc_out.sha256_hex,
                discovery_pop,
                None,
                latest_server_timing,
                rep_timings,
                latest_tcp_info,
                total_observed_bytes,
                ReasonCode::ShortBody.as_str().to_string(),
                idle_latency_series,
                ledger,
                run_epoch,
            ));
        }

        if reference_sha_for_consistency.is_none() {
            reference_sha_for_consistency = Some(disc_out.sha256_hex);
        }
        disc_out.bytes_transferred
    };

    // Helper mapping a single TransferStreamOutcome into its `DigestVerdict` + `VerifiedTransfer`
    let build_verified_transfer = |id: String,
                                   phase: TransferPhase,
                                   out: &TransferStreamOutcome,
                                   ref_sha: &Option<String>|
     -> (VerifiedTransfer, bool) {
        let html_bad = is_disallowed_html_representation(out.content_type.as_deref());
        let unreq_partial = cfg.requested_range_inclusive.is_none()
            && (out.http_status == 206 || out.has_raw_content_range);

        let digest_verdict = if independent_digest_supplied {
            if cfg.expected_sha256_hex.as_deref() == Some(out.sha256_hex.as_str()) {
                DigestVerdict::Match
            } else {
                DigestVerdict::Mismatch
            }
        } else if let Some(prev_sha) = ref_sha {
            // Consistency control: a changed body across repeat fetches is rejected (`Mismatch`),
            // while an unchanged self-learned body stays `Unavailable` (descriptive `LengthMatched`,
            // NEVER `IntegrityVerified`!).
            if prev_sha == &out.sha256_hex {
                DigestVerdict::Unavailable
            } else {
                DigestVerdict::Mismatch
            }
        } else {
            DigestVerdict::Unavailable
        };

        let effective_status = if html_bad {
            0
        } else if unreq_partial {
            206
        } else {
            out.http_status
        };

        let vt = if let Some(req_range) = cfg.requested_range_inclusive {
            VerifiedTransfer::verify_range_download_with_total(
                id,
                phase,
                out.timing,
                req_range,
                cfg.expected_total_object_bytes,
                effective_status,
                out.content_range,
                out.complete && !html_bad,
                out.bytes_transferred,
                digest_verdict,
            )
        } else {
            VerifiedTransfer::verify_download(
                id,
                phase,
                out.timing,
                effective_status,
                out.complete && !html_bad,
                exact_bytes,
                out.bytes_transferred,
                digest_verdict,
            )
        };
        let is_clean_descriptive = !independent_digest_supplied
            && !html_bad
            && !unreq_partial
            && vt.proof() == ByteProofGrade::LengthMatched
            && out.bytes_transferred == exact_bytes;
        (vt, is_clean_descriptive)
    };

    // 5. Warm-up transfer (reserved & slice-capped to `exact_bytes` in `BudgetLedger`)
    sync_ledger_clock(&ledger, run_epoch);
    let (warm_res, warm_allow_eof_probe) = {
        let mut lg = ledger
            .lock()
            .map_err(|_| "budget ledger mutex poisoned".to_string())?;
        match lg.ledger.try_reserve(exact_bytes) {
            Ok(r) => (r, lg.remaining_unreserved_bytes() > 0),
            Err(rej) => {
                let reason = rej.reason.as_str().to_string();
                drop(lg);
                return Ok(rejected_report(
                    run_receipt_id,
                    cfg,
                    latest_peer_str,
                    latest_http_proto,
                    exact_bytes,
                    reference_sha_for_consistency.unwrap_or_default(),
                    discovery_pop,
                    None,
                    latest_server_timing,
                    rep_timings,
                    latest_tcp_info,
                    total_observed_bytes,
                    format!("warmup_budget_stopped ({reason})"),
                    idle_latency_series,
                    ledger,
                    run_epoch,
                ));
            }
        }
    };

    let warm_deadline = Instant::now()
        + remaining_until(absolute_deadline)
            .unwrap_or(Duration::ZERO)
            .min(Duration::from_millis(per_phase_ms));
    let warm_out = match execute_observed_download(
        &cfg.url,
        cfg.family,
        cfg.requested_range_inclusive,
        run_epoch,
        exact_bytes,
        warm_allow_eof_probe,
        warm_deadline,
    ) {
        Ok(o) => {
            if let Ok(mut lg) = ledger.lock() {
                let _ = lg.ledger.settle(warm_res, o.bytes_transferred);
            }
            o
        }
        Err(e) => {
            if let Ok(mut lg) = ledger.lock() {
                let _ = lg.ledger.settle(warm_res, 0);
            }
            return Ok(rejected_report(
                run_receipt_id,
                cfg,
                latest_peer_str,
                latest_http_proto,
                exact_bytes,
                reference_sha_for_consistency.unwrap_or_default(),
                discovery_pop,
                None,
                latest_server_timing,
                rep_timings,
                latest_tcp_info,
                total_observed_bytes,
                format!("warmup_failed ({e})"),
                idle_latency_series,
                ledger,
                run_epoch,
            ));
        }
    };

    // Account warm-up wire bytes & self-consistency digest ONLY — never leak warm-up Content-Range,
    // peer, HTTP version, PoP, Server-Timing, or TCP_INFO into measured-window receipts!
    total_observed_bytes = total_observed_bytes.saturating_add(warm_out.bytes_transferred);
    if reference_sha_for_consistency.is_none() && warm_out.complete {
        reference_sha_for_consistency = Some(warm_out.sha256_hex.clone());
    }
    let (warm_vt, _) = build_verified_transfer(
        "warmup-0".to_string(),
        TransferPhase::Warmup,
        &warm_out,
        &reference_sha_for_consistency,
    );

    // 6. Pre-reserve each measured stream in `BudgetLedger`. If any stream hits ByteCap / CallCap /
    //    WallDeadline, dispatch ONLY the approved reservations (never exceeding the cap on the wire!)
    //    and record the unstarted stream as failed so the window fails closed with `stop_reason` set.
    sync_ledger_clock(&ledger, run_epoch);
    let mut approved_streams = Vec::with_capacity(streams);
    let mut unstarted_stream_indices = Vec::new();
    let mut budget_stop_hit: Option<BudgetStopReason> = None;
    {
        let mut lg = ledger
            .lock()
            .map_err(|_| "budget ledger mutex poisoned".to_string())?;
        for stream_idx in 0..streams {
            match lg.ledger.try_reserve(exact_bytes) {
                Ok(res) => approved_streams.push((stream_idx, res)),
                Err(rej) => {
                    budget_stop_hit = Some(rej.reason);
                    for skipped_idx in stream_idx..streams {
                        unstarted_stream_indices.push(skipped_idx);
                    }
                    break;
                }
            }
        }
    }

    let win_start_ms = epoch_offset_ms(run_epoch);
    let active_flag = Arc::new(AtomicBool::new(true));

    // Optional matched loaded HTTP `HEAD` probe schedule (only when `probe_slots > 0`)
    let probe_handle = if cfg.probe_slots > 0 && !approved_streams.is_empty() {
        let probe_active = Arc::clone(&active_flag);
        let probe_url = cfg.url.clone();
        let probe_fam = cfg.family;
        let probe_slots_n = cfg.probe_slots;
        let probe_iv_ms = cfg.probe_interval_ms as i64;
        let probe_ledger = Arc::clone(&ledger);
        let probe_epoch = run_epoch;
        let probe_deadline = absolute_deadline;
        let probe_to = Duration::from_millis(per_phase_ms.min(2_000));
        Some(thread::spawn(move || {
            let (loaded_agent, _) = build_observed_agent(probe_fam, probe_to, false);
            let mut slots = Vec::with_capacity(probe_slots_n);
            for idx in 0..probe_slots_n {
                let scheduled_ms = win_start_ms + (idx as i64) * probe_iv_ms;
                if !probe_active.load(Ordering::Relaxed) && idx >= probe_slots_n {
                    break;
                }
                let now_off = epoch_offset_ms(probe_epoch);
                if scheduled_ms > now_off {
                    let wait = Duration::from_millis((scheduled_ms - now_off) as u64)
                        .min(probe_deadline.saturating_duration_since(Instant::now()));
                    if !wait.is_zero() {
                        thread::sleep(wait);
                    }
                }
                if Instant::now() >= probe_deadline {
                    slots.push(LoadedProbeSlot {
                        scheduled_ms,
                        outcome: LoadedSlotOutcome::Dropped,
                    });
                    continue;
                }
                match execute_budgeted_http_head_probe(
                    &loaded_agent,
                    &probe_url,
                    &probe_ledger,
                    probe_epoch,
                    probe_deadline,
                ) {
                    Ok(Some((s_ms, e_ms))) => {
                        let start_ms = s_ms.max(scheduled_ms);
                        let end_ms = e_ms.max(start_ms + 1);
                        slots.push(LoadedProbeSlot {
                            scheduled_ms,
                            outcome: LoadedSlotOutcome::Completed { start_ms, end_ms },
                        });
                    }
                    Ok(None) => {
                        let s_ms = epoch_offset_ms(probe_epoch).max(scheduled_ms);
                        slots.push(LoadedProbeSlot {
                            scheduled_ms,
                            outcome: LoadedSlotOutcome::Failed {
                                start_ms: Some(s_ms),
                                end_ms: Some(s_ms),
                            },
                        });
                    }
                    Err(_) => {
                        slots.push(LoadedProbeSlot {
                            scheduled_ms,
                            outcome: LoadedSlotOutcome::Dropped,
                        });
                    }
                }
            }
            slots
        }))
    } else {
        None
    };

    let streams_allow_eof_probe = ledger
        .lock()
        .ok()
        .is_some_and(|lg| lg.remaining_unreserved_bytes() >= (approved_streams.len() as u64));
    let mut worker_handles = Vec::with_capacity(approved_streams.len());
    for (stream_idx, res_tok) in approved_streams {
        let u = cfg.url.clone();
        let fam = cfg.family;
        let rng = cfg.requested_range_inclusive;
        let ep = run_epoch;
        let dl = absolute_deadline;
        worker_handles.push((
            res_tok,
            thread::spawn(move || {
                let out = execute_observed_download(
                    &u,
                    fam,
                    rng,
                    ep,
                    exact_bytes,
                    streams_allow_eof_probe,
                    dl,
                );
                (stream_idx, out)
            }),
        ));
    }

    let mut verified_transfers = Vec::with_capacity(1 + streams);
    verified_transfers.push(warm_vt);
    let mut all_progress = Vec::new();
    let mut measured_pops: Vec<Option<String>> = Vec::new();
    let mut measured_fams: Vec<Option<NmIpFamily>> = Vec::new();
    let mut measured_https: Vec<Option<HttpProtocol>> = Vec::new();
    let mut measured_content_ranges: Vec<Option<ContentRangeResp>> = Vec::new();
    let mut measured_peer_str = String::new();
    let mut measured_server_timing: Option<String> = None;
    let mut measured_tcp_info: Option<TcpSocketInfoSnapshot> = None;
    let mut measured_phase_timings = empty_timings.clone();
    let mut measured_sha_seen = String::new();
    let mut descriptive_clean_count = 0_usize;
    let mut descriptive_bytes = 0_u64;

    for (res_tok, handle) in worker_handles {
        let (idx, res) = handle
            .join()
            .map_err(|_| "download worker panicked".to_string())?;
        match res {
            Ok(out) => {
                if let Ok(mut lg) = ledger.lock() {
                    let _ = lg.ledger.settle(res_tok, out.bytes_transferred);
                }
                total_observed_bytes = total_observed_bytes.saturating_add(out.bytes_transferred);
                if let Some(p) = out.observed_peer {
                    measured_peer_str = p.to_string();
                }
                if out.server_timing.is_some() {
                    measured_server_timing = out.server_timing.clone();
                }
                if out.tcp_info.is_some() {
                    measured_tcp_info = out.tcp_info;
                }
                measured_phase_timings = out.phase_timings.clone();
                measured_sha_seen = out.sha256_hex.clone();

                // Attribution strictly from measured transfers — NEVER inherited from discovery or warm-up!
                measured_pops.push(out.serving_pop.clone());
                measured_fams.push(out.observed_family);
                measured_https.push(out.observed_http);
                measured_content_ranges.push(out.content_range);
                all_progress.extend_from_slice(&out.progress_intervals_ms);

                let (vt, is_clean_desc) = build_verified_transfer(
                    format!("stream-{idx}"),
                    TransferPhase::Measured,
                    &out,
                    &reference_sha_for_consistency,
                );
                if is_clean_desc {
                    descriptive_clean_count += 1;
                    descriptive_bytes = descriptive_bytes.saturating_add(out.bytes_transferred);
                }
                verified_transfers.push(vt);
            }
            Err(_) => {
                if let Ok(mut lg) = ledger.lock() {
                    let _ = lg.ledger.settle(res_tok, 0);
                }
                let now_ms = epoch_offset_ms(run_epoch);
                measured_pops.push(None);
                measured_fams.push(None);
                measured_https.push(None);
                measured_content_ranges.push(None);
                verified_transfers.push(VerifiedTransfer::verify_download(
                    format!("stream-{idx}"),
                    TransferPhase::Measured,
                    TransferTiming::new(win_start_ms, now_ms.max(win_start_ms + 1)),
                    0,
                    false,
                    exact_bytes,
                    0,
                    DigestVerdict::Unavailable,
                ));
            }
        }
    }

    for skipped_idx in &unstarted_stream_indices {
        let now_ms = epoch_offset_ms(run_epoch);
        verified_transfers.push(VerifiedTransfer::verify_download(
            format!("stream-{skipped_idx}"),
            TransferPhase::Measured,
            TransferTiming::new(win_start_ms, now_ms.max(win_start_ms + 1)),
            0,
            false,
            exact_bytes,
            0,
            DigestVerdict::Unavailable,
        ));
    }

    active_flag.store(false, Ordering::Relaxed);
    let win_end_ms = epoch_offset_ms(run_epoch).max(win_start_ms + 1);
    let probe_slots_vec = probe_handle.and_then(|h| h.join().ok()).unwrap_or_default();

    // Build start vs end MeasurementIdentity strictly from measured transfers so any mid-window
    // drift (including `(Some("SIN"), None)` across measured streams) is caught, while discovery-only
    // PoP headers never leak into `id_start` or `id_end`!
    let first_pop = measured_pops.first().cloned().flatten();
    let end_pop = measured_pops
        .iter()
        .find(|p| **p != first_pop)
        .cloned()
        .unwrap_or_else(|| first_pop.clone());

    let first_fam = measured_fams.first().copied().flatten();
    let end_fam = measured_fams
        .iter()
        .copied()
        .find(|f| *f != first_fam)
        .unwrap_or(first_fam);

    let first_http = measured_https.first().copied().flatten();
    let end_http = measured_https
        .iter()
        .copied()
        .find(|h| *h != first_http)
        .unwrap_or(first_http);

    let measured_response_content_range_for_id =
        measured_content_ranges.iter().flatten().copied().next();
    let payload_slice_id = build_cfg_payload_identity(
        cfg,
        Some(exact_bytes),
        measured_response_content_range_for_id
            .and_then(|cr| cr.complete_length)
            .or(cfg.expected_total_object_bytes),
        (!measured_sha_seen.is_empty()).then_some(measured_sha_seen.as_str()),
    );
    let id_start = MeasurementIdentity::new(
        ids::HTTP_DOWNLOAD_GOODPUT_V1,
        ExecutionScope::HostDirect,
        parsed.scheme,
        to_nm_family(cfg.family),
        &cfg.url,
    )
    .with_observed_family(first_fam)
    .with_observed_http(first_http)
    .with_connection_reuse(Some(ConnectionReusePolicy::FreshPerTransfer))
    .with_expected_bytes(Some(exact_bytes))
    .with_payload_identity(payload_slice_id.clone())
    .with_serving_pop(first_pop.clone());

    let id_end = MeasurementIdentity::new(
        ids::HTTP_DOWNLOAD_GOODPUT_V1,
        ExecutionScope::HostDirect,
        parsed.scheme,
        to_nm_family(cfg.family),
        &cfg.url,
    )
    .with_observed_family(end_fam)
    .with_observed_http(end_http)
    .with_connection_reuse(Some(ConnectionReusePolicy::FreshPerTransfer))
    .with_expected_bytes(Some(exact_bytes))
    .with_payload_identity(payload_slice_id.clone())
    .with_serving_pop(end_pop.clone());

    let win_report = evaluate_directional_window(
        TransferDirection::Down,
        win_start_ms,
        win_end_ms,
        &id_start,
        &id_end,
        &verified_transfers,
    );

    let measured_response_content_range = measured_content_ranges.iter().flatten().copied().next();
    let conflicting_measured_cr = measured_content_ranges
        .iter()
        .flatten()
        .any(|cr| Some(*cr) != measured_response_content_range);

    let elapsed_u64 = u64::try_from((win_end_ms - win_start_ms).max(1)).unwrap_or(1);
    let mut summary = if conflicting_measured_cr {
        NetQualityEvaluationSummary {
            receipt_id: Some(run_receipt_id.clone()),
            label: "live-wan-download".to_string(),
            method_id: ids::HTTP_DOWNLOAD_GOODPUT_V1.to_string(),
            direction: "down".to_string(),
            verdict: NetQualityVerdictKind::ProofRejected,
            proof_grade: "unverified_window".to_string(),
            observed_bytes: total_observed_bytes,
            credited_bytes: 0,
            elapsed_ms: Some(elapsed_u64),
            verified_goodput_mbps: None,
            length_checked_call_mbps: None,
            non_claim_or_rejection_reason: Some("conflicting_measured_content_range".to_string()),
            serving_pop: None,
            tcp_info: measured_tcp_info,
            replay_posture: None,
        }
    } else if win_report.verified_mbps().is_observed() {
        let mut card = NetQualityEvaluationSummary::from_directional_window(
            "live-wan-download",
            &win_report,
            measured_tcp_info,
        );
        card.observed_bytes = total_observed_bytes;
        card
    } else if !independent_digest_supplied
        && budget_stop_hit.is_none()
        && unstarted_stream_indices.is_empty()
        && win_report.window_instability().is_empty()
        && descriptive_clean_count == streams
        && first_fam == Some(to_nm_family(cfg.family))
    {
        if streams == 1 {
            let single_eval = if let Some(req_range) = cfg.requested_range_inclusive {
                evaluate_range_download_transfer_with_total(
                    req_range,
                    cfg.expected_total_object_bytes,
                    206,
                    measured_response_content_range,
                    true,
                    exact_bytes,
                    DigestVerdict::Unavailable,
                    Some(elapsed_u64),
                )
            } else {
                evaluate_download_transfer(
                    200,
                    true,
                    exact_bytes,
                    exact_bytes,
                    DigestVerdict::Unavailable,
                    Some(elapsed_u64),
                )
            };
            let mut card = NetQualityEvaluationSummary::from_single_transfer(
                "live-wan-download",
                &single_eval,
                Some(elapsed_u64),
                Some("self_discovered_without_independent_digest".to_string()),
            );
            card.observed_bytes = total_observed_bytes;
            card.serving_pop = first_pop.clone();
            card.tcp_info = measured_tcp_info;
            card
        } else {
            NetQualityEvaluationSummary::from_descriptive_length_window(
                "live-wan-download",
                TransferDirection::Down,
                total_observed_bytes,
                descriptive_bytes,
                elapsed_u64,
                first_pop.clone(),
                measured_tcp_info,
                Some(format!("{streams}_streams_self_discovered")),
            )
        }
    } else {
        let mut card = NetQualityEvaluationSummary::from_directional_window(
            "live-wan-download",
            &win_report,
            measured_tcp_info,
        );
        card.observed_bytes = total_observed_bytes;
        if let Some(stop) = budget_stop_hit {
            let prefix = format!("budget_stopped={}", stop.as_str());
            card.non_claim_or_rejection_reason = Some(match card.non_claim_or_rejection_reason {
                Some(existing) if !existing.is_empty() => format!("{prefix}, {existing}"),
                _ => prefix,
            });
        }
        card
    };
    summary.receipt_id = Some(run_receipt_id);

    let (loaded_cov, lat_series, desc_probe_series) = if cfg.probe_slots > 0 {
        let bundle = evaluate_loaded_latency_series(&all_progress, &probe_slots_vec);
        (
            Some(bundle.coverage),
            Some(bundle.loaded_eligible_series),
            Some(bundle.all_scheduled_descriptive_series),
        )
    } else {
        (None, None, None)
    };

    let receipt = finalize_ledger_receipt(ledger, run_epoch);
    let reported_pop = if win_report.window_instability().is_empty() && !conflicting_measured_cr {
        first_pop
    } else {
        None
    };

    Ok(LiveWanDownloadReport {
        url: cfg.url.clone(),
        family: cfg.family,
        resolved_peer: measured_peer_str,
        observed_http: first_http,
        independent_digest_supplied,
        configured_expected_total_bytes: configured_total_object_bytes_for_receipt(cfg),
        configured_expected_sha256_hex: cfg.expected_sha256_hex.clone(),
        payload_identity: payload_slice_id,
        requested_range_inclusive: cfg.requested_range_inclusive,
        response_content_range: if conflicting_measured_cr {
            None
        } else {
            measured_response_content_range
        },
        prequalified_exact_bytes: exact_bytes,
        prequalified_sha256_hex: measured_sha_seen,
        discovery_serving_pop: discovery_pop,
        serving_pop: reported_pop,
        server_timing: measured_server_timing,
        streams,
        phase_timings: measured_phase_timings,
        tcp_info_precheck: measured_tcp_info,
        window_summary: summary,
        idle_latency_series,
        loaded_latency: loaded_cov,
        latency_series: lat_series,
        concurrent_probes_descriptive_series: desc_probe_series,
        budget_receipt: receipt,
    })
}

/// Fail-closed legacy entrypoint: explicit URL alone sets `user_opt_in = true` while keeping
/// `AutomationRights::Unknown` (never silently assuming operator permission from a URL string).
/// Call [`measure_http_download_with_config`] with explicit [`AutomationRights::Verified`] for
/// authorized targets.
pub fn qualify_and_measure_https_download_live(
    url: &str,
    family: IpFamily,
    streams: usize,
    max_budget_bytes: u64,
    timeout_ms: u64,
) -> Result<LiveWanDownloadReport, String> {
    let cfg =
        LiveDownloadMeasurementConfig::new(url, family, streams, max_budget_bytes, timeout_ms)
            .with_user_opt_in(true);
    measure_http_download_with_config(&cfg)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::net_posture::{
        build_family_pinned_agent, probe_http_family_once, probe_http_post_json_family_once,
        read_bounded_http_body,
    };
    use baric_core::net_measure::quality::evaluate_loaded_latency_coverage;
    use baric_core::{
        YoutubeInnertubeVerdict, classify_youtube_innertube_http,
        net_measure::{
            HttpHeadersRef, HttpObservationRef, ReasonCode,
            quality::{
                BidirectionalOverlapReport, ByteProofGrade, ComparisonSpec,
                PairedThroughputComparison, PopComparisonPolicy, TransferNonce, UploadReceipt,
                VaryAxis, evaluate_bidirectional_overlap, evaluate_paired_throughput,
            },
            service::{
                extract_reddit_json_facts, extract_youtube_player_facts,
                extract_youtube_watch_page_facts,
            },
            target::{RangeHandlingDecision, evaluate_range_response},
        },
    };
    use std::io::{self, BufRead, BufReader, Cursor, Write};
    use std::net::TcpListener;

    const MAX_TEST_HTTP_HEADER_BYTES: usize = 16 * 1024;

    #[derive(Debug)]
    struct RawTestSocketOutcome {
        http_status: u16,
        complete: bool,
        bytes_transferred: u64,
        sha256_hex: String,
        serving_pop: Option<String>,
        observed_family: NmIpFamily,
        timing: TransferTiming,
        progress_intervals_ms: Vec<(i64, i64)>,
        tcp_info: Option<TcpSocketInfoSnapshot>,
        upload_receipt: Option<UploadReceipt>,
    }

    #[derive(Debug, Deserialize)]
    struct WireUploadReceiptJson {
        echoed_nonce: Option<String>,
        received_bytes: u64,
        sha256: Option<String>,
    }

    fn execute_test_http11_download(
        parsed: &ParsedHttpUrl,
        peer_addr: SocketAddr,
        epoch: Instant,
        max_read_bytes: u64,
        deadline: Instant,
    ) -> io::Result<RawTestSocketOutcome> {
        let start_ms = epoch_offset_ms(epoch);
        let rem = deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            return Err(io::Error::new(io::ErrorKind::TimedOut, "deadline expired"));
        }
        let mut stream = TcpStream::connect_timeout(&peer_addr, rem)?;
        let _ = stream.set_nodelay(true);
        let actual_peer = stream.peer_addr().unwrap_or(peer_addr);

        let rem_w = deadline.saturating_duration_since(Instant::now());
        if rem_w.is_zero() {
            return Err(io::Error::new(io::ErrorKind::TimedOut, "deadline expired"));
        }
        stream.set_write_timeout(Some(rem_w))?;
        let req = format!(
            "GET {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: {}\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n",
            parsed.path_and_query, parsed.host_header, BARIC_DIAGNOSTIC_USER_AGENT
        );
        stream.write_all(req.as_bytes())?;

        stream.set_read_timeout(Some(deadline.saturating_duration_since(Instant::now())))?;
        let mut reader = BufReader::with_capacity(32 * 1024, stream);
        let mut status_line = String::new();
        if reader.read_line(&mut status_line)? == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "empty HTTP response",
            ));
        }
        let http_status = status_line
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse::<u16>().ok())
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "malformed status line"))?;

        let mut header_bytes = status_line.len();
        let mut content_length: Option<u64> = None;
        let mut x_baric_pop: Option<String> = None;
        loop {
            if Instant::now() >= deadline {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "header deadline expired",
                ));
            }
            let mut line = String::new();
            let n = reader.read_line(&mut line)?;
            header_bytes = header_bytes.saturating_add(n);
            if header_bytes > MAX_TEST_HTTP_HEADER_BYTES {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "HTTP headers exceeded 16 KiB cap",
                ));
            }
            if n == 0 || line == "\r\n" || line == "\n" {
                break;
            }
            if let Some((k, v)) = line.split_once(':') {
                let kl = k.trim().to_ascii_lowercase();
                let val = v.trim();
                if kl == "transfer-encoding" && !val.eq_ignore_ascii_case("identity") {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "chunked framing requires ureq decoder",
                    ));
                } else if kl == "content-encoding" && !val.eq_ignore_ascii_case("identity") {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "compressed Content-Encoding rejected",
                    ));
                } else if kl == "content-length" {
                    content_length = val.parse::<u64>().ok();
                } else if kl == "x-baric-pop" {
                    x_baric_pop = Some(val.to_string());
                }
            }
        }

        let mut sha = Sha256Context::new(&SHA256);
        let mut total_read = 0_u64;
        let mut progress_intervals_ms = Vec::new();
        let mut buf = [0_u8; 32 * 1024];
        let mut hit_error = false;

        loop {
            let rem_r = deadline.saturating_duration_since(Instant::now());
            if rem_r.is_zero() {
                hit_error = true;
                break;
            }
            let _ = reader.get_ref().set_read_timeout(Some(rem_r));
            let chunk_t0 = epoch_offset_ms(epoch);
            match reader.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    let chunk_t1 = epoch_offset_ms(epoch).max(chunk_t0 + 1);
                    total_read = total_read.saturating_add(n as u64);
                    if total_read > max_read_bytes {
                        hit_error = true;
                        break;
                    }
                    sha.update(&buf[..n]);
                    progress_intervals_ms.push((chunk_t0, chunk_t1));
                }
                Err(_) => {
                    hit_error = true;
                    break;
                }
            }
        }

        let end_ms = epoch_offset_ms(epoch).max(start_ms + 1);
        let inner_stream = reader.into_inner();
        let tcp_info = snapshot_linux_tcp_info(&inner_stream);
        let _ = inner_stream.shutdown(std::net::Shutdown::Both);

        let complete = !hit_error && content_length.is_some_and(|cl| total_read == cl);
        Ok(RawTestSocketOutcome {
            http_status,
            complete,
            bytes_transferred: total_read,
            sha256_hex: hex_lower(sha.finish().as_ref()),
            serving_pop: extract_serving_pop_from_headers(None, None, None, x_baric_pop.as_deref()),
            observed_family: observed_addr_family(actual_peer),
            timing: TransferTiming::new(start_ms, end_ms),
            progress_intervals_ms,
            tcp_info,
            upload_receipt: None,
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn execute_test_http11_upload(
        parsed: &ParsedHttpUrl,
        peer_addr: SocketAddr,
        epoch: Instant,
        nonce: &TransferNonce,
        payload: &[u8],
        expected_sha256_hex: &str,
        chunk_pace_ms: u64,
        deadline: Instant,
    ) -> io::Result<RawTestSocketOutcome> {
        let start_ms = epoch_offset_ms(epoch);
        let rem = deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            return Err(io::Error::new(io::ErrorKind::TimedOut, "deadline expired"));
        }
        let mut stream = TcpStream::connect_timeout(&peer_addr, rem)?;
        let _ = stream.set_nodelay(true);
        let actual_peer = stream.peer_addr().unwrap_or(peer_addr);

        let hdr = format!(
            "POST {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: {}\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nX-Baric-Transfer-Nonce: {}\r\nConnection: close\r\n\r\n",
            parsed.path_and_query,
            parsed.host_header,
            BARIC_DIAGNOSTIC_USER_AGENT,
            payload.len(),
            nonce.as_str()
        );
        stream.set_write_timeout(Some(deadline.saturating_duration_since(Instant::now())))?;
        stream.write_all(hdr.as_bytes())?;

        let mut progress_intervals_ms = Vec::new();
        let mut sent = 0_usize;
        while sent < payload.len() {
            let rem_w = deadline.saturating_duration_since(Instant::now());
            if rem_w.is_zero() {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "upload write deadline expired",
                ));
            }
            stream.set_write_timeout(Some(rem_w))?;
            let end = (sent + 32 * 1024).min(payload.len());
            let c0 = epoch_offset_ms(epoch);
            stream.write_all(&payload[sent..end])?;
            if chunk_pace_ms > 0 {
                let _ = stream.flush();
                thread::sleep(Duration::from_millis(chunk_pace_ms));
            }
            let c1 = epoch_offset_ms(epoch).max(c0 + 1);
            progress_intervals_ms.push((c0, c1));
            sent = end;
        }
        stream.flush()?;

        stream.set_read_timeout(Some(deadline.saturating_duration_since(Instant::now())))?;
        let mut reader = BufReader::new(stream);
        let mut status_line = String::new();
        if reader.read_line(&mut status_line)? == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "empty upload HTTP response",
            ));
        }
        let http_status = status_line
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse::<u16>().ok())
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "malformed upload status"))?;

        let mut x_baric_pop = None;
        let mut header_bytes = status_line.len();
        loop {
            let mut line = String::new();
            let n = reader.read_line(&mut line)?;
            header_bytes = header_bytes.saturating_add(n);
            if header_bytes > MAX_TEST_HTTP_HEADER_BYTES || n == 0 || line == "\r\n" || line == "\n"
            {
                break;
            }
            if let Some((k, v)) = line.split_once(':')
                && k.trim().eq_ignore_ascii_case("x-baric-pop")
            {
                x_baric_pop = Some(v.trim().to_string());
            }
        }

        let (rcpt_bytes, _, rcpt_interrupted) = read_bounded_http_body(&mut reader, 16 * 1024);
        let end_ms = epoch_offset_ms(epoch).max(start_ms + 1);
        let inner_stream = reader.into_inner();
        let tcp_info = snapshot_linux_tcp_info(&inner_stream);
        let _ = inner_stream.shutdown(std::net::Shutdown::Both);

        let upload_receipt = if !rcpt_interrupted
            && let Ok(parsed_rcpt) = serde_json::from_slice::<WireUploadReceiptJson>(&rcpt_bytes)
        {
            let digest = match parsed_rcpt.sha256.as_deref() {
                Some(hex) if hex.eq_ignore_ascii_case(expected_sha256_hex) => DigestVerdict::Match,
                Some(_) => DigestVerdict::Mismatch,
                None => DigestVerdict::Unavailable,
            };
            match parsed_rcpt.echoed_nonce {
                Some(tok) if !tok.trim().is_empty() => Some(UploadReceipt::bound(
                    TransferNonce::new(tok),
                    parsed_rcpt.received_bytes,
                    digest,
                )),
                _ => Some(UploadReceipt::unattributed(
                    parsed_rcpt.received_bytes,
                    digest,
                )),
            }
        } else {
            None
        };

        Ok(RawTestSocketOutcome {
            http_status,
            complete: !rcpt_interrupted,
            bytes_transferred: sent as u64,
            sha256_hex: expected_sha256_hex.to_string(),
            serving_pop: extract_serving_pop_from_headers(None, None, None, x_baric_pop.as_deref()),
            observed_family: observed_addr_family(actual_peer),
            timing: TransferTiming::new(start_ms, end_ms),
            progress_intervals_ms,
            tcp_info,
            upload_receipt,
        })
    }

    fn build_deterministic_payload(len: usize) -> Vec<u8> {
        let mut state = 0x517c_c1b7_2722_0a95_u64;
        let mut out = vec![0_u8; len];
        for chunk in out.chunks_mut(8) {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            let bytes = state.to_le_bytes();
            chunk.copy_from_slice(&bytes[..chunk.len()]);
        }
        out
    }

    fn handle_loopback_http_conn(
        mut stream: TcpStream,
        fixture_1m: &[u8],
        fixture_256k: &[u8],
        pop_tag: &str,
    ) {
        let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
        let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
        let _ = stream.set_nodelay(true);

        let cloned = match stream.try_clone() {
            Ok(c) => c,
            Err(_) => return,
        };
        let mut reader = BufReader::new(cloned);
        let mut req_line = String::new();
        if reader.read_line(&mut req_line).unwrap_or(0) == 0 {
            return;
        }
        let mut parts = req_line.split_whitespace();
        let method = parts.next().unwrap_or("");
        let path = parts.next().unwrap_or("/");

        let mut content_len = 0_usize;
        let mut nonce_hdr: Option<String> = None;
        let mut range_hdr: Option<String> = None;
        loop {
            let mut line = String::new();
            if reader.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" || line == "\n" {
                break;
            }
            if let Some((k, v)) = line.split_once(':') {
                let kl = k.trim().to_ascii_lowercase();
                let val = v.trim();
                if kl == "content-length" {
                    content_len = val.parse::<usize>().unwrap_or(0);
                } else if kl == "x-baric-transfer-nonce" {
                    nonce_hdr = Some(val.to_string());
                } else if kl == "range" {
                    range_hdr = Some(val.to_string());
                }
            }
        }

        match (method, path) {
            ("GET", "/ping") => {
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\nX-Baric-Pop: {pop_tag}\r\nConnection: close\r\n\r\nok"
                );
                let _ = stream.write_all(resp.as_bytes());
            }
            ("GET", "/fixture/256k") => {
                let hdr = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nX-Baric-Pop: {pop_tag}\r\nConnection: close\r\n\r\n",
                    fixture_256k.len()
                );
                let _ = stream.write_all(hdr.as_bytes());
                let _ = stream.write_all(fixture_256k);
            }
            ("GET", "/fixture/256k-chunked") => {
                let hdr = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nTransfer-Encoding: chunked\r\nX-Baric-Pop: {pop_tag}\r\nConnection: close\r\n\r\n"
                );
                let _ = stream.write_all(hdr.as_bytes());
                for ch in fixture_256k.chunks(32 * 1024) {
                    let _ = write!(stream, "{:X}\r\n", ch.len());
                    let _ = stream.write_all(ch);
                    let _ = stream.write_all(b"\r\n");
                }
                let _ = stream.write_all(b"0\r\n\r\n");
            }
            ("GET", "/fault/chunked-truncated") => {
                let hdr = "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n";
                let _ = stream.write_all(hdr.as_bytes());
                let ch = &fixture_256k[..32 * 1024];
                let _ = write!(stream, "{:X}\r\n", ch.len());
                let _ = stream.write_all(ch);
                let _ = stream.write_all(b"\r\n");
                // Intentionally omit terminating `0\r\n\r\n`!
            }
            ("GET", "/fixture/1mib") => {
                if let Some(r) = range_hdr.as_deref()
                    && let Some(spec) = r.strip_prefix("bytes=")
                    && let Some((s_str, e_str)) = spec.split_once('-')
                    && let (Ok(s), Ok(e)) = (s_str.parse::<usize>(), e_str.parse::<usize>())
                    && s <= e
                    && e < fixture_1m.len()
                {
                    let slice = &fixture_1m[s..=e];
                    let hdr = format!(
                        "HTTP/1.1 206 Partial Content\r\nContent-Type: application/octet-stream\r\nContent-Range: bytes {s}-{e}/{}\r\nContent-Length: {}\r\nX-Baric-Pop: {pop_tag}\r\nConnection: close\r\n\r\n",
                        fixture_1m.len(),
                        slice.len()
                    );
                    let _ = stream.write_all(hdr.as_bytes());
                    let _ = stream.write_all(slice);
                    return;
                }
                let hdr = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nX-Baric-Pop: {pop_tag}\r\nConnection: close\r\n\r\n",
                    fixture_1m.len()
                );
                let _ = stream.write_all(hdr.as_bytes());
                let _ = stream.write_all(fixture_1m);
            }
            ("GET", "/fixture/1mib-paced") => {
                let hdr = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nX-Baric-Pop: {pop_tag}\r\nConnection: close\r\n\r\n",
                    fixture_1m.len()
                );
                let _ = stream.write_all(hdr.as_bytes());
                for chunk in fixture_1m.chunks(64 * 1024) {
                    if stream.write_all(chunk).is_err() {
                        break;
                    }
                    let _ = stream.flush();
                    thread::sleep(Duration::from_millis(8));
                }
            }
            ("POST", "/upload") | ("POST", "/upload-paced") => {
                let paced = path == "/upload-paced";
                let mut remaining = content_len.min(8 * 1024 * 1024);
                let mut sha = Sha256Context::new(&SHA256);
                let mut total = 0_u64;
                let mut buf = [0_u8; 32 * 1024];
                while remaining > 0 {
                    let to_read = remaining.min(buf.len());
                    match reader.read(&mut buf[..to_read]) {
                        Ok(0) => break,
                        Ok(n) => {
                            sha.update(&buf[..n]);
                            total += n as u64;
                            remaining -= n;
                            if paced {
                                thread::sleep(Duration::from_millis(4));
                            }
                        }
                        Err(_) => break,
                    }
                }
                let body_json = serde_json::json!({
                    "echoed_nonce": nonce_hdr,
                    "received_bytes": total,
                    "sha256": hex_lower(sha.finish().as_ref()),
                })
                .to_string();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nX-Baric-Pop: {pop_tag}\r\nConnection: close\r\n\r\n{body_json}",
                    body_json.len()
                );
                let _ = stream.write_all(resp.as_bytes());
            }
            ("GET", "/fault/short-200") => {
                let hdr = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    fixture_1m.len()
                );
                let _ = stream.write_all(hdr.as_bytes());
                let _ = stream.write_all(&fixture_1m[..fixture_1m.len() / 2]);
            }
            ("GET", "/fault/corrupt-byte") => {
                let mut corrupted = fixture_1m.to_vec();
                corrupted[500] ^= 0xff;
                let hdr = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    corrupted.len()
                );
                let _ = stream.write_all(hdr.as_bytes());
                let _ = stream.write_all(&corrupted);
            }
            ("POST", "/fault/upload-short-receipt") => {
                let mut discard = vec![0_u8; content_len.min(2 * 1024 * 1024)];
                let _ = reader.read_exact(&mut discard);
                let body_json = serde_json::json!({
                    "echoed_nonce": nonce_hdr,
                    "received_bytes": (content_len as u64).saturating_sub(131_072),
                    "sha256": null,
                })
                .to_string();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body_json}",
                    body_json.len()
                );
                let _ = stream.write_all(resp.as_bytes());
            }
            ("GET", "/fault/range-ignored") => {
                let hdr = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    fixture_1m.len()
                );
                let _ = stream.write_all(hdr.as_bytes());
                let _ = stream.write_all(&fixture_1m[..1024]);
            }
            ("POST", "/fault/yt-403-conflict") => {
                let mut discard = vec![0_u8; content_len.min(4096)];
                let _ = reader.read_exact(&mut discard);
                let body = r#"{"playabilityStatus":{"status":"OK"}}"#;
                let resp = format!(
                    "HTTP/1.1 403 Forbidden\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes());
            }
            ("POST", "/fault/yt-html-nested-ok") => {
                let mut discard = vec![0_u8; content_len.min(4096)];
                let _ = reader.read_exact(&mut discard);
                let body = r#"<!doctype html><html><body><script>var ytInitialPlayerResponse = {"playabilityStatus":{"status":"OK"}};</script></body></html>"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes());
            }
            _ => {
                let _ = stream.write_all(
                    b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                );
            }
        }
    }

    fn spawn_loopback_server(
        bind_addr: &str,
        fixture_1m: Arc<Vec<u8>>,
        fixture_256k: Arc<Vec<u8>>,
        stop: Arc<AtomicBool>,
    ) -> Option<(SocketAddr, thread::JoinHandle<()>)> {
        let listener = TcpListener::bind(bind_addr).ok()?;
        let addr = listener.local_addr().ok()?;
        let _ = listener.set_nonblocking(true);
        let handle = thread::spawn(move || {
            while !stop.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((sock, _)) => {
                        let f1 = Arc::clone(&fixture_1m);
                        let f256 = Arc::clone(&fixture_256k);
                        thread::spawn(move || {
                            handle_loopback_http_conn(sock, &f1, &f256, "LOCAL-LOOP");
                        });
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(1));
                    }
                    Err(_) => break,
                }
            }
        });
        Some((addr, handle))
    }

    struct MidStreamErrorReader {
        prefix: Vec<u8>,
        emitted: bool,
    }

    impl Read for MidStreamErrorReader {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if !self.emitted {
                self.emitted = true;
                let n = self.prefix.len().min(buf.len());
                buf[..n].copy_from_slice(&self.prefix[..n]);
                Ok(n)
            } else {
                Err(io::Error::new(
                    io::ErrorKind::ConnectionReset,
                    "simulated mid-body reset",
                ))
            }
        }
    }

    #[test]
    fn read_bounded_http_body_distinguishes_exact_cap_eof_truncation_and_io_error() {
        let exact_16k = vec![b'a'; 16 * 1024];
        let (b1, cov1, int1) = read_bounded_http_body(Cursor::new(exact_16k), 16 * 1024);
        assert_eq!(b1.len(), 16 * 1024);
        assert_eq!(cov1, baric_core::net_measure::BodyCoverage::Complete);
        assert!(!int1);

        let over_16k = vec![b'b'; 16 * 1024 + 1];
        let (b2, cov2, int2) = read_bounded_http_body(Cursor::new(over_16k), 16 * 1024);
        assert_eq!(b2.len(), 16 * 1024);
        assert_eq!(cov2, baric_core::net_measure::BodyCoverage::PrefixOnly);
        assert!(!int2);

        let err_reader = MidStreamErrorReader {
            prefix: br#"{"playabilityStatus":{"status":"OK"},"tail":"#.to_vec(),
            emitted: false,
        };
        let (_, cov3, int3) = read_bounded_http_body(err_reader, 16 * 1024);
        assert_eq!(cov3, baric_core::net_measure::BodyCoverage::PrefixOnly);
        assert!(int3);
    }

    #[test]
    fn live_loopback_kernel_socket_suite_passes_goodput_chunked_receipt_duplex_latency_and_fault_checks()
     {
        let fixture_1m = Arc::new(build_deterministic_payload(1_048_576));
        let fixture_256k = Arc::new(build_deterministic_payload(262_144));
        let expected_1m_sha = sha256_hex(&fixture_1m);
        let expected_256k_sha = sha256_hex(&fixture_256k);

        let unapproved_gate =
            evaluate_target_dispatch_policy(&TargetExecutionPolicy::default(), None, 4);
        assert!(!unapproved_gate.allow_dispatch);
        assert_eq!(
            unapproved_gate.execution.reason_code(),
            Some(&ReasonCode::UserOptInMissing)
        );

        let stop = Arc::new(AtomicBool::new(false));
        let (v4_addr, v4_srv) = spawn_loopback_server(
            "127.0.0.1:0",
            Arc::clone(&fixture_1m),
            Arc::clone(&fixture_256k),
            Arc::clone(&stop),
        )
        .expect("bind IPv4 loopback server");
        let v6_srv_opt = spawn_loopback_server(
            "[::1]:0",
            Arc::clone(&fixture_1m),
            Arc::clone(&fixture_256k),
            Arc::clone(&stop),
        );

        // A. Verify production `qualify_and_measure_https_download_live` decodes HTTP/1.1
        //    `Transfer-Encoding: chunked` cleanly (hashing ONLY raw payload, never chunk headers)
        //    AND rejects truncated chunked streams lacking `0\r\n\r\n`!
        let chunked_cfg = LiveDownloadMeasurementConfig::new(
            format!("http://{v4_addr}/fixture/256k-chunked"),
            IpFamily::Ipv4,
            2,
            2 * 1024 * 1024,
            3_000,
        )
        .with_user_opt_in(true)
        .with_automation_rights(AutomationRights::Verified)
        .with_expected_bytes(Some(262_144))
        .with_expected_sha256(Some(expected_256k_sha.clone()));
        let chunked_rep = measure_http_download_with_config(&chunked_cfg)
            .expect("chunked HTTP download window must decode payload cleanly");
        assert_eq!(chunked_rep.prequalified_exact_bytes, 262_144);
        assert_eq!(chunked_rep.prequalified_sha256_hex, expected_256k_sha);
        assert!(chunked_rep.window_summary.verified_goodput_mbps.is_some());
        assert_eq!(chunked_rep.window_summary.credited_bytes, 524_288);

        let trunc_cfg = LiveDownloadMeasurementConfig::new(
            format!("http://{v4_addr}/fault/chunked-truncated"),
            IpFamily::Ipv4,
            1,
            2 * 1024 * 1024,
            3_000,
        )
        .with_user_opt_in(true)
        .with_automation_rights(AutomationRights::Verified);
        let trunc_rep = measure_http_download_with_config(&trunc_cfg).unwrap();
        assert_eq!(
            trunc_rep.window_summary.verdict,
            NetQualityVerdictKind::ProofRejected
        );
        assert_eq!(trunc_rep.window_summary.credited_bytes, 0);

        // B. Multi-stream download goodput + 20-slot concurrent loaded latency + post-transfer TCP_INFO
        let deadline = Instant::now() + Duration::from_secs(10);
        let mut ledger = BudgetLedger::new(16 * 1024 * 1024, 64, 15_000);
        let epoch = Instant::now();

        let warm_url = parse_http_url(&format!("http://{v4_addr}/fixture/256k")).unwrap();
        let r_warm = ledger.try_reserve(262_144).unwrap();
        let warm_out =
            execute_test_http11_download(&warm_url, v4_addr, epoch, 300_000, deadline).unwrap();
        ledger.settle(r_warm, warm_out.bytes_transferred).unwrap();
        let warm_vt = VerifiedTransfer::verify_download(
            "warm-256k",
            TransferPhase::Warmup,
            warm_out.timing,
            warm_out.http_status,
            warm_out.complete,
            262_144,
            warm_out.bytes_transferred,
            if warm_out.sha256_hex == expected_256k_sha {
                DigestVerdict::Match
            } else {
                DigestVerdict::Mismatch
            },
        );

        let r_d1 = ledger.try_reserve(1_048_576).unwrap();
        let r_d2 = ledger.try_reserve(1_048_576).unwrap();
        let paced_url = parse_http_url(&format!("http://{v4_addr}/fixture/1mib-paced")).unwrap();
        let ping_url = parse_http_url(&format!("http://{v4_addr}/ping")).unwrap();

        let dl_win_start = epoch_offset_ms(epoch);
        let p1 = paced_url.clone();
        let h_d1 = thread::spawn(move || {
            execute_test_http11_download(&p1, v4_addr, epoch, 1_100_000, deadline)
        });
        let p2 = paced_url;
        let h_d2 = thread::spawn(move || {
            execute_test_http11_download(&p2, v4_addr, epoch, 1_100_000, deadline)
        });
        let h_lat = thread::spawn(move || {
            thread::sleep(Duration::from_millis(8));
            let base_sched = epoch_offset_ms(epoch);
            let mut slots = Vec::with_capacity(20);
            for idx in 0..20_i64 {
                let scheduled_ms = base_sched + idx * 4;
                let now_ms = epoch_offset_ms(epoch);
                if scheduled_ms > now_ms {
                    thread::sleep(Duration::from_millis((scheduled_ms - now_ms) as u64));
                }
                let start_ms = epoch_offset_ms(epoch).max(scheduled_ms);
                match execute_test_http11_download(&ping_url, v4_addr, epoch, 1024, deadline) {
                    Ok(p) if p.http_status == 200 => {
                        let end_ms = epoch_offset_ms(epoch).max(start_ms + 1);
                        slots.push(LoadedProbeSlot {
                            scheduled_ms,
                            outcome: LoadedSlotOutcome::Completed { start_ms, end_ms },
                        });
                    }
                    _ => slots.push(LoadedProbeSlot {
                        scheduled_ms,
                        outcome: LoadedSlotOutcome::Dropped,
                    }),
                }
            }
            slots
        });

        let d1_out = h_d1.join().unwrap().unwrap();
        let d2_out = h_d2.join().unwrap().unwrap();
        let probe_slots = h_lat.join().unwrap();
        let dl_win_end = epoch_offset_ms(epoch).max(dl_win_start + 1);
        ledger.settle(r_d1, d1_out.bytes_transferred).unwrap();
        ledger.settle(r_d2, d2_out.bytes_transferred).unwrap();

        let mut dl_progress = Vec::new();
        dl_progress.extend_from_slice(&d1_out.progress_intervals_ms);
        dl_progress.extend_from_slice(&d2_out.progress_intervals_ms);
        if let (Some(&(min_s, _)), Some(&(_, max_e))) = (
            dl_progress.iter().min_by_key(|(s, _)| *s),
            dl_progress.iter().max_by_key(|(_, e)| *e),
        ) {
            dl_progress.push((min_s, max_e));
        }

        let v4_dl_id = MeasurementIdentity::new(
            ids::HTTP_DOWNLOAD_GOODPUT_V1,
            ExecutionScope::HostDirect,
            UrlScheme::Http,
            NmIpFamily::Ipv4,
            "loopback-fixture-1mib",
        )
        .with_observed_family(Some(d1_out.observed_family))
        .with_observed_http(Some(HttpProtocol::Http1_1))
        .with_expected_bytes(Some(1_048_576))
        .with_serving_pop(d1_out.serving_pop.clone());

        let v4_dl_win = evaluate_directional_window(
            TransferDirection::Down,
            dl_win_start,
            dl_win_end,
            &v4_dl_id,
            &v4_dl_id,
            &[
                warm_vt,
                VerifiedTransfer::verify_download(
                    "d1",
                    TransferPhase::Measured,
                    d1_out.timing,
                    d1_out.http_status,
                    d1_out.complete,
                    1_048_576,
                    d1_out.bytes_transferred,
                    if d1_out.sha256_hex == expected_1m_sha {
                        DigestVerdict::Match
                    } else {
                        DigestVerdict::Mismatch
                    },
                ),
                VerifiedTransfer::verify_download(
                    "d2",
                    TransferPhase::Measured,
                    d2_out.timing,
                    d2_out.http_status,
                    d2_out.complete,
                    1_048_576,
                    d2_out.bytes_transferred,
                    if d2_out.sha256_hex == expected_1m_sha {
                        DigestVerdict::Match
                    } else {
                        DigestVerdict::Mismatch
                    },
                ),
            ],
        );
        assert!(v4_dl_win.verified_mbps().is_observed());
        assert!(d1_out.tcp_info.is_some());

        let loaded_cov = evaluate_loaded_latency_coverage(&dl_progress, &probe_slots);
        assert!(loaded_cov.compare_loaded_p95);
        let series_samples: Vec<Option<f64>> = probe_slots
            .iter()
            .map(|s| match s.outcome {
                LoadedSlotOutcome::Completed { start_ms, end_ms } => {
                    Some((end_ms - start_ms) as f64)
                }
                _ => None,
            })
            .collect();
        let loaded_series = evaluate_scheduled_latency_series(&series_samples);
        assert!(loaded_series.publish_tail_claim && loaded_series.publish_variation_claim);

        // C. Nonce-bound 1 MiB upload + simultaneous paced download duplex overlap
        let r_up = ledger.try_reserve(1_048_576).unwrap();
        let r_dup_dn = ledger.try_reserve(1_048_576).unwrap();
        let up_url = parse_http_url(&format!("http://{v4_addr}/upload-paced")).unwrap();
        let dn_dup_url = parse_http_url(&format!("http://{v4_addr}/fixture/1mib-paced")).unwrap();
        let nonce = TransferNonce::new("live-loopback-upload-01");
        let up_payload = Arc::clone(&fixture_1m);
        let up_sha_clone = expected_1m_sha.clone();
        let nonce_clone = nonce.clone();

        let up_win_start = epoch_offset_ms(epoch);
        let h_up = thread::spawn(move || {
            execute_test_http11_upload(
                &up_url,
                v4_addr,
                epoch,
                &nonce_clone,
                &up_payload,
                &up_sha_clone,
                3,
                deadline,
            )
        });
        let h_dup_dn = thread::spawn(move || {
            execute_test_http11_download(&dn_dup_url, v4_addr, epoch, 1_100_000, deadline)
        });
        let up_out = h_up.join().unwrap().unwrap();
        let dup_dn_out = h_dup_dn.join().unwrap().unwrap();
        let up_win_end = epoch_offset_ms(epoch).max(up_win_start + 1);
        ledger.settle(r_up, up_out.bytes_transferred).unwrap();
        ledger
            .settle(r_dup_dn, dup_dn_out.bytes_transferred)
            .unwrap();

        let up_id = MeasurementIdentity::new(
            ids::HTTP_UPLOAD_GOODPUT_V1,
            ExecutionScope::HostDirect,
            UrlScheme::Http,
            NmIpFamily::Ipv4,
            "loopback-upload-1mib",
        )
        .with_observed_family(Some(up_out.observed_family))
        .with_observed_http(Some(HttpProtocol::Http1_1))
        .with_expected_bytes(Some(1_048_576))
        .with_serving_pop(up_out.serving_pop.clone());
        let up_win = evaluate_directional_window(
            TransferDirection::Up,
            up_win_start,
            up_win_end,
            &up_id,
            &up_id,
            &[VerifiedTransfer::verify_upload(
                "u1",
                TransferPhase::Measured,
                up_out.timing,
                &nonce,
                up_out.http_status,
                up_out.bytes_transferred,
                up_out.upload_receipt.as_ref(),
            )],
        );
        assert!(up_win.verified_mbps().is_observed());
        assert!(up_out.tcp_info.is_some());

        let duplex: BidirectionalOverlapReport = evaluate_bidirectional_overlap(
            (up_out.timing.start_ms, up_out.timing.end_ms),
            (dup_dn_out.timing.start_ms, dup_dn_out.timing.end_ms),
            &up_out.progress_intervals_ms,
            &dup_dn_out.progress_intervals_ms,
        );
        assert!(duplex.duplex_proven);

        // D. Dual-stack IPv4 vs IPv6 ComparisonSpec pairing (matched 2-concurrent-stream workload)
        if let Some((v6_addr, _)) = &v6_srv_opt {
            let r_v6_a = ledger.try_reserve(1_048_576).unwrap();
            let r_v6_b = ledger.try_reserve(1_048_576).unwrap();
            let v6_url_a = parse_http_url(&format!("http://{v6_addr}/fixture/1mib-paced")).unwrap();
            let v6_url_b = v6_url_a.clone();
            let v6_peer = *v6_addr;
            let v6_s = epoch_offset_ms(epoch);
            let h6_a = thread::spawn(move || {
                execute_test_http11_download(&v6_url_a, v6_peer, epoch, 1_100_000, deadline)
            });
            let h6_b = thread::spawn(move || {
                execute_test_http11_download(&v6_url_b, v6_peer, epoch, 1_100_000, deadline)
            });
            let v6_out_a = h6_a.join().unwrap().unwrap();
            let v6_out_b = h6_b.join().unwrap().unwrap();
            let v6_e = epoch_offset_ms(epoch).max(v6_s + 1);
            ledger.settle(r_v6_a, v6_out_a.bytes_transferred).unwrap();
            ledger.settle(r_v6_b, v6_out_b.bytes_transferred).unwrap();
            let v6_id = MeasurementIdentity::new(
                ids::HTTP_DOWNLOAD_GOODPUT_V1,
                ExecutionScope::HostDirect,
                UrlScheme::Http,
                NmIpFamily::Ipv6,
                "loopback-fixture-1mib",
            )
            .with_observed_family(Some(v6_out_a.observed_family))
            .with_observed_http(Some(HttpProtocol::Http1_1))
            .with_expected_bytes(Some(1_048_576))
            .with_serving_pop(v6_out_a.serving_pop.clone());
            let v6_win = evaluate_directional_window(
                TransferDirection::Down,
                v6_s,
                v6_e,
                &v6_id,
                &v6_id,
                &[
                    VerifiedTransfer::verify_download(
                        "v6-d1",
                        TransferPhase::Measured,
                        v6_out_a.timing,
                        v6_out_a.http_status,
                        v6_out_a.complete,
                        1_048_576,
                        v6_out_a.bytes_transferred,
                        if v6_out_a.sha256_hex == expected_1m_sha {
                            DigestVerdict::Match
                        } else {
                            DigestVerdict::Mismatch
                        },
                    ),
                    VerifiedTransfer::verify_download(
                        "v6-d2",
                        TransferPhase::Measured,
                        v6_out_b.timing,
                        v6_out_b.http_status,
                        v6_out_b.complete,
                        1_048_576,
                        v6_out_b.bytes_transferred,
                        if v6_out_b.sha256_hex == expected_1m_sha {
                            DigestVerdict::Match
                        } else {
                            DigestVerdict::Mismatch
                        },
                    ),
                ],
            );
            let cmp: PairedThroughputComparison = evaluate_paired_throughput(
                &ComparisonSpec::vary(VaryAxis::IpFamily)
                    .with_pop_policy(PopComparisonPolicy::RequireObservedIdentical),
                &v4_dl_win,
                &v6_win,
            );
            assert!(cmp.paired);
        }

        // E. Range 206 vs ignored-Range 200 & fault-injection sockets
        let agent_v4 = build_family_pinned_agent(IpFamily::Ipv4, Duration::from_secs(2));
        let resp_206 = agent_v4
            .get(&format!("http://{v4_addr}/fixture/1mib"))
            .header("Range", "bytes=0-65535")
            .call()
            .unwrap();
        let st_206 = resp_206.status().as_u16();
        let cr_206 = resp_206
            .headers()
            .get("content-range")
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.strip_prefix("bytes "))
            .and_then(|s| s.split('/').next())
            .and_then(|r| r.split_once('-'))
            .and_then(|(a, b)| Some((a.parse::<u64>().ok()?, b.parse::<u64>().ok()?)));
        let (body_206, _, _) =
            read_bounded_http_body(resp_206.into_body().into_reader(), 128 * 1024);
        let r206: RangeHandlingDecision =
            evaluate_range_response((0, 65_535), st_206, cr_206, body_206.len() as u64);
        assert!(r206.continue_bulk_read && r206.credit_bytes == 65_536);

        let resp_ign = agent_v4
            .get(&format!("http://{v4_addr}/fault/range-ignored"))
            .header("Range", "bytes=0-65535")
            .call()
            .unwrap();
        let r_ign =
            evaluate_range_response((0, 65_535), resp_ign.status().as_u16(), None, 1_048_576);
        assert!(!r_ign.continue_bulk_read && r_ign.credit_bytes == 0);

        let short_url = parse_http_url(&format!("http://{v4_addr}/fault/short-200")).unwrap();
        let short_out =
            execute_test_http11_download(&short_url, v4_addr, epoch, 1_100_000, deadline).unwrap();
        let short_vt = VerifiedTransfer::verify_download(
            "fault-short",
            TransferPhase::Measured,
            short_out.timing,
            short_out.http_status,
            short_out.complete,
            1_048_576,
            short_out.bytes_transferred,
            DigestVerdict::Unavailable,
        );
        assert_eq!(short_vt.credit_bytes(), 0);
        assert_eq!(short_vt.proof(), ByteProofGrade::ClientObserved);

        let corrupt_url = parse_http_url(&format!("http://{v4_addr}/fault/corrupt-byte")).unwrap();
        let corrupt_out =
            execute_test_http11_download(&corrupt_url, v4_addr, epoch, 1_100_000, deadline)
                .unwrap();
        let corrupt_vt = VerifiedTransfer::verify_download(
            "fault-corrupt",
            TransferPhase::Measured,
            corrupt_out.timing,
            corrupt_out.http_status,
            corrupt_out.complete,
            1_048_576,
            corrupt_out.bytes_transferred,
            if corrupt_out.sha256_hex == expected_1m_sha {
                DigestVerdict::Match
            } else {
                DigestVerdict::Mismatch
            },
        );
        assert_eq!(corrupt_vt.credit_bytes(), 0);

        let short_up_url =
            parse_http_url(&format!("http://{v4_addr}/fault/upload-short-receipt")).unwrap();
        let bad_nonce = TransferNonce::new("fault-short-rcpt-01");
        let short_up_out = execute_test_http11_upload(
            &short_up_url,
            v4_addr,
            epoch,
            &bad_nonce,
            &fixture_256k,
            &expected_256k_sha,
            0,
            deadline,
        )
        .unwrap();
        let short_up_vt = VerifiedTransfer::verify_upload(
            "fault-up-short",
            TransferPhase::Measured,
            short_up_out.timing,
            &bad_nonce,
            short_up_out.http_status,
            short_up_out.bytes_transferred,
            short_up_out.upload_receipt.as_ref(),
        );
        assert_eq!(short_up_vt.credit_bytes(), 0);

        let net_counter = AtomicU64::new(0);
        let yt_conflict = probe_http_post_json_family_once(
            &format!("http://{v4_addr}/fault/yt-403-conflict"),
            "{}",
            IpFamily::Ipv4,
            2_000,
            &net_counter,
        );
        assert!(matches!(
            classify_youtube_innertube_http(&yt_conflict),
            YoutubeInnertubeVerdict::ConflictingWireEvidence {
                status_code: 403,
                ..
            }
        ));

        let yt_html = probe_http_post_json_family_once(
            &format!("http://{v4_addr}/fault/yt-html-nested-ok"),
            "{}",
            IpFamily::Ipv4,
            2_000,
            &net_counter,
        );
        assert!(matches!(
            classify_youtube_innertube_http(&yt_html),
            YoutubeInnertubeVerdict::UnexpectedRepresentation {
                status_code: 200,
                ..
            }
        ));

        ledger
            .record_elapsed_delta_ms(epoch.elapsed().as_millis() as u64)
            .unwrap();
        let receipt = ledger.into_receipt();
        assert_eq!(receipt.unsettled_reservations, 0);

        stop.store(true, Ordering::Relaxed);
        let _ = v4_srv.join();
        if let Some((_, h)) = v6_srv_opt {
            let _ = h.join();
        }
    }

    #[test]
    #[ignore = "live WAN field validation run explicitly on developer machine"]
    fn live_wan_field_validation_matrix() {
        let net_bytes = AtomicU64::new(0);
        let scope = ExecutionScope::HostDirect;

        let watch_obs = probe_http_family_once(
            "https://www.youtube.com/watch?v=jNQXAC9IVRw&hl=en",
            IpFamily::Ipv4,
            5_000,
            &net_bytes,
        );
        let watch_ref = HttpObservationRef::completed(
            &scope,
            watch_obs.status_code.unwrap_or(0),
            watch_obs.body_snippet.as_bytes(),
            watch_obs.effective_body_coverage(),
        )
        .with_headers(HttpHeadersRef::new().with_content_type(watch_obs.content_type.as_deref()));
        let watch_facts = extract_youtube_watch_page_facts(watch_ref);

        let player_payload = serde_json::json!({
            "videoId": "jNQXAC9IVRw",
            "racyCheckOk": true,
            "contentCheckOk": true,
            "context": {
                "client": {
                    "clientName": "WEB",
                    "clientVersion": "2.20261201.00.00",
                    "hl": "en",
                    "gl": "US"
                }
            }
        })
        .to_string();
        let player_obs = probe_http_post_json_family_once(
            "https://www.youtube.com/youtubei/v1/player?prettyPrint=false",
            &player_payload,
            IpFamily::Ipv4,
            5_000,
            &net_bytes,
        );
        let player_ref = HttpObservationRef::completed(
            &scope,
            player_obs.status_code.unwrap_or(0),
            player_obs.body_snippet.as_bytes(),
            player_obs.effective_body_coverage(),
        )
        .with_headers(HttpHeadersRef::new().with_content_type(player_obs.content_type.as_deref()));
        let player_facts = extract_youtube_player_facts(player_ref);
        let player_verdict = classify_youtube_innertube_http(&player_obs);

        let reddit_obs = probe_http_family_once(
            "https://www.reddit.com/r/popular.json?limit=2&raw_json=1",
            IpFamily::Ipv4,
            5_000,
            &net_bytes,
        );
        let reddit_ref = HttpObservationRef::completed(
            &scope,
            reddit_obs.status_code.unwrap_or(0),
            reddit_obs.body_snippet.as_bytes(),
            reddit_obs.effective_body_coverage(),
        )
        .with_headers(
            HttpHeadersRef::new()
                .with_content_type(reddit_obs.content_type.as_deref())
                .with_server(reddit_obs.server_header.as_deref()),
        );
        let reddit_facts = extract_reddit_json_facts(reddit_ref);

        let wan_syn_cfg = LiveDownloadMeasurementConfig::new(
            "https://static.crates.io/crates/syn/syn-2.0.87.crate",
            IpFamily::Ipv4,
            2,
            4 * 1024 * 1024,
            8_000,
        )
        .with_user_opt_in(true)
        .with_automation_rights(AutomationRights::Verified);
        let wan_syn = measure_http_download_with_config(&wan_syn_cfg)
            .expect("live WAN static.crates.io download window must succeed");

        let report = serde_json::json!({
            "youtube_watch_page_16k_live": {
                "http_status": watch_obs.status_code,
                "content_type": watch_obs.content_type,
                "body_coverage": watch_obs.effective_body_coverage(),
                "latency_us": watch_obs.latency_us,
                "facts": watch_facts,
            },
            "youtube_innertube_player_live": {
                "http_status": player_obs.status_code,
                "content_type": player_obs.content_type,
                "body_coverage": player_obs.effective_body_coverage(),
                "latency_us": player_obs.latency_us,
                "facts": player_facts,
                "product_verdict": player_verdict,
            },
            "reddit_popular_listing_live": {
                "http_status": reddit_obs.status_code,
                "content_type": reddit_obs.content_type,
                "server": reddit_obs.server_header,
                "facts": reddit_facts,
            },
            "wan_https_2stream_sha256_goodput_live": wan_syn,
        });
        println!(
            "LIVE_WAN_FIELD_REPORT={}",
            serde_json::to_string_pretty(&report).unwrap()
        );

        assert_eq!(
            wan_syn.window_summary.verdict,
            NetQualityVerdictKind::UnverifiedLengthCheckedCall
        );
        assert!(
            wan_syn
                .window_summary
                .length_checked_call_mbps
                .unwrap_or(0.0)
                > 0.0
        );
        assert_eq!(wan_syn.window_summary.credited_bytes, 0);
        assert_eq!(wan_syn.budget_receipt.unsettled_reservations, 0);
    }

    #[test]
    fn cross_review_collector_budget_partial206_stalled_ttfb_and_pop_isolation_matrix() {
        let payload_16k: Arc<Vec<u8>> =
            Arc::new((0..16_384_usize).map(|i| (i % 251) as u8).collect());
        let sha_16k = sha256_hex(&payload_16k);
        let sha_first_1024 = sha256_hex(&payload_16k[..1_024]);
        let payload_64k: Arc<Vec<u8>> =
            Arc::new((0..65_536_usize).map(|i| (i % 239) as u8).collect());

        let get_calls = Arc::new(AtomicU64::new(0));
        let head_calls = Arc::new(AtomicU64::new(0));
        let wire_body_sent = Arc::new(AtomicU64::new(0));
        let pop_counter = Arc::new(AtomicU64::new(0));
        let active_handlers = Arc::new(AtomicU64::new(0));
        let stop = Arc::new(AtomicBool::new(false));

        struct HandlerGuard(Arc<AtomicU64>);
        impl Drop for HandlerGuard {
            fn drop(&mut self) {
                self.0.fetch_sub(1, Ordering::SeqCst);
            }
        }

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let _ = listener.set_nonblocking(true);
        let addr = listener.local_addr().unwrap();

        let srv_stop = Arc::clone(&stop);
        let srv_16k = Arc::clone(&payload_16k);
        let srv_64k = Arc::clone(&payload_64k);
        let srv_gets = Arc::clone(&get_calls);
        let srv_heads = Arc::clone(&head_calls);
        let srv_bytes = Arc::clone(&wire_body_sent);
        let srv_pops = Arc::clone(&pop_counter);
        let srv_active = Arc::clone(&active_handlers);

        let srv = thread::spawn(move || {
            while !srv_stop.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut sock, _)) => {
                        let p16 = Arc::clone(&srv_16k);
                        let p64 = Arc::clone(&srv_64k);
                        let gets = Arc::clone(&srv_gets);
                        let heads = Arc::clone(&srv_heads);
                        let bytes = Arc::clone(&srv_bytes);
                        let pops = Arc::clone(&srv_pops);
                        srv_active.fetch_add(1, Ordering::SeqCst);
                        let guard = HandlerGuard(Arc::clone(&srv_active));
                        thread::spawn(move || {
                            let _guard = guard;
                            let _ = sock.set_nodelay(true);
                            let _ = sock.set_read_timeout(Some(Duration::from_secs(2)));
                            let _ = sock.set_write_timeout(Some(Duration::from_secs(2)));
                            let Ok(cloned) = sock.try_clone() else {
                                return;
                            };
                            let mut rdr = BufReader::new(cloned);
                            loop {
                                let mut req_line = String::new();
                                match rdr.read_line(&mut req_line) {
                                    Ok(0) | Err(_) => break,
                                    Ok(_) => {}
                                }
                                let parts: Vec<&str> = req_line.split_whitespace().collect();
                                if parts.len() < 2 {
                                    break;
                                }
                                let method = parts[0];
                                let path = parts[1];
                                let mut range_hdr: Option<String> = None;
                                loop {
                                    let mut hline = String::new();
                                    if rdr.read_line(&mut hline).unwrap_or(0) == 0
                                        || hline == "\r\n"
                                        || hline == "\n"
                                    {
                                        break;
                                    }
                                    if let Some((k, v)) = hline.split_once(':')
                                        && k.trim().eq_ignore_ascii_case("range")
                                    {
                                        range_hdr = Some(v.trim().to_string());
                                    }
                                }

                                if method == "HEAD" {
                                    heads.fetch_add(1, Ordering::SeqCst);
                                    let resp = "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: 16384\r\nConnection: keep-alive\r\n\r\n";
                                    if sock.write_all(resp.as_bytes()).is_err() {
                                        break;
                                    }
                                    continue;
                                }

                                gets.fetch_add(1, Ordering::SeqCst);
                                match path {
                                    "/obj16k" => {
                                        if let Some(rh) = range_hdr
                                            && rh == "bytes=0-1023"
                                        {
                                            let hdr = "HTTP/1.1 206 Partial Content\r\nContent-Type: application/octet-stream\r\nContent-Range: bytes 0-1023/16384\r\nContent-Length: 1024\r\nConnection: close\r\n\r\n";
                                            if sock.write_all(hdr.as_bytes()).is_ok()
                                                && sock.write_all(&p16[..1_024]).is_ok()
                                            {
                                                bytes.fetch_add(1_024, Ordering::SeqCst);
                                            }
                                            break;
                                        }
                                        let hdr = format!(
                                            "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                            p16.len()
                                        );
                                        if sock.write_all(hdr.as_bytes()).is_ok()
                                            && sock.write_all(&p16).is_ok()
                                        {
                                            bytes.fetch_add(p16.len() as u64, Ordering::SeqCst);
                                        }
                                        break;
                                    }
                                    "/obj64k-chunked" => {
                                        let hdr = "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n";
                                        if sock.write_all(hdr.as_bytes()).is_err() {
                                            break;
                                        }
                                        for chunk in p64.chunks(4_096) {
                                            let prefix = format!("{:x}\r\n", chunk.len());
                                            if sock.write_all(prefix.as_bytes()).is_err()
                                                || sock.write_all(chunk).is_err()
                                                || sock.write_all(b"\r\n").is_err()
                                            {
                                                break;
                                            }
                                            bytes.fetch_add(chunk.len() as u64, Ordering::SeqCst);
                                        }
                                        let _ = sock.write_all(b"0\r\n\r\n");
                                        break;
                                    }
                                    "/unrequested-206" => {
                                        let hdr = "HTTP/1.1 206 Partial Content\r\nContent-Type: application/octet-stream\r\nContent-Range: bytes 0-1023/2048\r\nContent-Length: 1024\r\nConnection: close\r\n\r\n";
                                        if sock.write_all(hdr.as_bytes()).is_ok()
                                            && sock.write_all(&p16[..1_024]).is_ok()
                                        {
                                            bytes.fetch_add(1_024, Ordering::SeqCst);
                                        }
                                        break;
                                    }
                                    "/bad-range-total-512" => {
                                        let hdr = "HTTP/1.1 206 Partial Content\r\nContent-Type: application/octet-stream\r\nContent-Range: bytes 0-1023/512\r\nContent-Length: 1024\r\nConnection: close\r\n\r\n";
                                        if sock.write_all(hdr.as_bytes()).is_ok()
                                            && sock.write_all(&p16[..1_024]).is_ok()
                                        {
                                            bytes.fetch_add(1_024, Ordering::SeqCst);
                                        }
                                        break;
                                    }
                                    "/warmup-206-then-200" => {
                                        let seq = pops.fetch_add(1, Ordering::SeqCst);
                                        if seq == 0 {
                                            let hdr = format!(
                                                "HTTP/1.1 206 Partial Content\r\nContent-Type: application/octet-stream\r\nContent-Range: bytes 0-{}/{}\r\nServer-Timing: warm;dur=7\r\nX-Baric-Pop: WARMUP-POP\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                                p16.len() - 1,
                                                p16.len(),
                                                p16.len()
                                            );
                                            let _ = sock.write_all(hdr.as_bytes());
                                            let _ = sock.write_all(&p16);
                                        } else {
                                            let hdr = format!(
                                                "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nX-Baric-Pop: MEASURED-POP\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                                p16.len()
                                            );
                                            let _ = sock.write_all(hdr.as_bytes());
                                            let _ = sock.write_all(&p16);
                                        }
                                        break;
                                    }
                                    "/precheck-pop-only" => {
                                        let seq = pops.fetch_add(1, Ordering::SeqCst);
                                        let pop_line = if seq == 0 {
                                            "X-Baric-Pop: PRECHECK-POP\r\n"
                                        } else {
                                            ""
                                        };
                                        let hdr = format!(
                                            "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\n{pop_line}Content-Length: {}\r\nConnection: close\r\n\r\n",
                                            p16.len()
                                        );
                                        let _ = sock.write_all(hdr.as_bytes());
                                        let _ = sock.write_all(&p16);
                                        break;
                                    }
                                    "/withhold-250ms" => {
                                        let hdr = format!(
                                            "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                            p16.len()
                                        );
                                        let _ = sock.write_all(hdr.as_bytes());
                                        let _ = sock.flush();
                                        // Withhold first body byte for 260 ms so all 12 fast probes finish before any body byte is sent!
                                        thread::sleep(Duration::from_millis(260));
                                        let _ = sock.write_all(&p16);
                                        break;
                                    }
                                    _ => break,
                                }
                            }
                        });
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(2));
                    }
                    Err(_) => break,
                }
            }
        });

        let base_url = format!("http://{addr}");

        // 1A. Default fail-closed policy: explicit URL without AutomationRights::Verified dispatches ZERO requests!
        let denied = qualify_and_measure_https_download_live(
            &format!("{base_url}/obj16k"),
            IpFamily::Ipv4,
            3,
            65_536,
            2_000,
        );
        assert!(denied.is_err());
        assert_eq!(get_calls.load(Ordering::SeqCst), 0);
        assert_eq!(wire_body_sent.load(Ordering::SeqCst), 0);

        // 1B. Exact Cross-Review Issue #1 Counterexample:
        //     65,536-byte cap, 3 measured calls, and a 16,384-byte object (no pre-supplied size, so discovery runs):
        //     Discovery (16,384) + Warmup (16,384) + Stream 0 (16,384) + Stream 1 (16,384) = 65,536 B across 4 GETs;
        //     Stream 2 MUST be stopped before dispatch (`dispatched_calls == 4`, `settled_body_bytes == 65,536`,
        //     `stop_reason == Some(ByteCap)`, `verdict == ProofRejected`)!
        let cfg_cap = LiveDownloadMeasurementConfig::new(
            format!("{base_url}/obj16k"),
            IpFamily::Ipv4,
            3,
            65_536,
            2_000,
        )
        .with_user_opt_in(true)
        .with_automation_rights(AutomationRights::Verified);
        let rep_cap = measure_http_download_with_config(&cfg_cap).unwrap();
        let wait_deadline = Instant::now() + Duration::from_millis(500);
        while active_handlers.load(Ordering::SeqCst) > 0 && Instant::now() < wait_deadline {
            thread::sleep(Duration::from_millis(1));
        }
        assert_eq!(get_calls.load(Ordering::SeqCst), 4);
        assert_eq!(wire_body_sent.load(Ordering::SeqCst), 65_536);
        assert_eq!(rep_cap.budget_receipt.dispatched_calls, 4);
        assert_eq!(rep_cap.budget_receipt.settled_body_bytes, 65_536);
        assert_eq!(
            rep_cap.budget_receipt.stop_reason,
            Some(BudgetStopReason::ByteCap)
        );
        assert_eq!(
            rep_cap.window_summary.verdict,
            NetQualityVerdictKind::ProofRejected
        );

        // 1C. Mid-read slice enforcement: 20,000-byte cap against a 65,536-byte chunked stream stops
        //     while reading at <= 20,000 bytes settled (never after a whole extra 16 KiB buffer!).
        let cfg_slice = LiveDownloadMeasurementConfig::new(
            format!("{base_url}/obj64k-chunked"),
            IpFamily::Ipv4,
            1,
            20_000,
            2_000,
        )
        .with_user_opt_in(true)
        .with_automation_rights(AutomationRights::Verified);
        let rep_slice = measure_http_download_with_config(&cfg_slice).unwrap();
        assert_eq!(rep_slice.budget_receipt.dispatched_calls, 1);
        assert_eq!(rep_slice.budget_receipt.settled_body_bytes, 20_000);
        assert_eq!(
            rep_slice.budget_receipt.stop_reason,
            Some(BudgetStopReason::ByteCap)
        );
        assert_eq!(
            rep_slice.window_summary.verdict,
            NetQualityVerdictKind::ProofRejected
        );

        // 2A. Exact Cross-Review Issue #2 Counterexample:
        //     Without a Range request, repeated HTTP 206 responses (bytes 0-1023 of 2048) MUST earn 0 credited bytes!
        let cfg_206 = LiveDownloadMeasurementConfig::new(
            format!("{base_url}/unrequested-206"),
            IpFamily::Ipv4,
            2,
            256 * 1024,
            2_000,
        )
        .with_user_opt_in(true)
        .with_automation_rights(AutomationRights::Verified);
        let rep_206 = measure_http_download_with_config(&cfg_206).unwrap();
        assert_eq!(
            rep_206.window_summary.verdict,
            NetQualityVerdictKind::ProofRejected
        );
        assert_eq!(rep_206.window_summary.credited_bytes, 0);
        assert!(rep_206.window_summary.verified_goodput_mbps.is_none());

        // 2B. Self-learned HTTP 200 without independent digest -> descriptive `UNVERIFIED_LENGTH_CHECKED_CALL`
        //     (`credited_bytes == 0`, `verified_goodput_mbps == None`, `length_checked_call_mbps.is_some()`).
        let cfg_desc = LiveDownloadMeasurementConfig::new(
            format!("{base_url}/obj16k"),
            IpFamily::Ipv4,
            2,
            256 * 1024,
            2_000,
        )
        .with_user_opt_in(true)
        .with_automation_rights(AutomationRights::Verified);
        let rep_desc = measure_http_download_with_config(&cfg_desc).unwrap();
        assert_eq!(
            rep_desc.window_summary.verdict,
            NetQualityVerdictKind::UnverifiedLengthCheckedCall
        );
        assert_eq!(rep_desc.window_summary.credited_bytes, 0);
        assert!(rep_desc.window_summary.verified_goodput_mbps.is_none());
        assert!(
            rep_desc
                .window_summary
                .length_checked_call_mbps
                .unwrap_or(0.0)
                > 0.0
        );
        assert!(rep_desc.window_summary.validate_invariants().is_ok());

        // 2C. Independently pinned expected size + SHA-256 -> strict `VERIFIED_WINDOW_GOODPUT`!
        let cfg_strict = LiveDownloadMeasurementConfig::new(
            format!("{base_url}/obj16k"),
            IpFamily::Ipv4,
            2,
            256 * 1024,
            2_000,
        )
        .with_user_opt_in(true)
        .with_automation_rights(AutomationRights::Verified)
        .with_expected_bytes(Some(16_384))
        .with_expected_sha256(Some(sha_16k.clone()));
        let rep_strict = measure_http_download_with_config(&cfg_strict).unwrap();
        assert_eq!(
            rep_strict.window_summary.verdict,
            NetQualityVerdictKind::VerifiedWindowGoodput
        );
        assert_eq!(rep_strict.window_summary.credited_bytes, 32_768);
        assert!(
            rep_strict
                .window_summary
                .verified_goodput_mbps
                .unwrap_or(0.0)
                > 0.0
        );
        assert_eq!(rep_strict.observed_http, Some(HttpProtocol::Http1_1));
        assert!(rep_strict.tcp_info_precheck.is_some());
        assert!(rep_strict.window_summary.validate_invariants().is_ok());

        // 2D. Explicit `Range: bytes=0-1023` validated via HTTP 206 + Content-Range + slice SHA-256
        let cfg_range = LiveDownloadMeasurementConfig::new(
            format!("{base_url}/obj16k"),
            IpFamily::Ipv4,
            2,
            64 * 1024,
            2_000,
        )
        .with_user_opt_in(true)
        .with_automation_rights(AutomationRights::Verified)
        .with_requested_range(Some((0, 1_023)))
        .with_expected_sha256(Some(sha_first_1024.clone()));
        let rep_range = measure_http_download_with_config(&cfg_range).unwrap();
        assert_eq!(
            rep_range.window_summary.verdict,
            NetQualityVerdictKind::VerifiedWindowGoodput
        );
        assert_eq!(rep_range.window_summary.credited_bytes, 2_048);

        // 2E. RC Review Item #3: Request `bytes=0-1023` against response `Content-Range: bytes 0-1023/512`
        //     with matching 1024-byte slice SHA-256 MUST fail closed (`ProofRejected`, `0 B` credit)!
        let cfg_bad_cr = LiveDownloadMeasurementConfig::new(
            format!("{base_url}/bad-range-total-512"),
            IpFamily::Ipv4,
            1,
            64 * 1024,
            2_000,
        )
        .with_user_opt_in(true)
        .with_automation_rights(AutomationRights::Verified)
        .with_requested_range(Some((0, 1_023)))
        .with_expected_sha256(Some(sha_first_1024));
        let rep_bad_cr = measure_http_download_with_config(&cfg_bad_cr).unwrap();
        assert_eq!(
            rep_bad_cr.window_summary.verdict,
            NetQualityVerdictKind::ProofRejected
        );
        assert_eq!(rep_bad_cr.window_summary.credited_bytes, 0);
        assert!(rep_bad_cr.window_summary.verified_goodput_mbps.is_none());
        assert!(
            rep_bad_cr
                .window_summary
                .non_claim_or_rejection_reason
                .as_deref()
                .unwrap_or("")
                .contains("content_range_total_length_invalid"),
            "unexpected rejection reason: {:?}",
            rep_bad_cr.window_summary.non_claim_or_rejection_reason
        );

        // 3A. Exact Cross-Review Issue #3 Counterexample (250 ms withheld first body byte):
        //     12 HTTP probes scheduled every 10 ms (`0..110 ms`) finish before the first measured
        //     body byte arrives at `~260 ms` -> ZERO probes may be counted as `eligible` loaded samples!
        let cfg_stalled = LiveDownloadMeasurementConfig::new(
            format!("{base_url}/withhold-250ms"),
            IpFamily::Ipv4,
            1,
            256 * 1024,
            3_000,
        )
        .with_user_opt_in(true)
        .with_automation_rights(AutomationRights::Verified)
        .with_expected_bytes(Some(16_384))
        .with_expected_sha256(Some(sha_16k.clone()))
        .with_probe_slots(20)
        .with_probe_interval_ms(8);
        let rep_stalled = measure_http_download_with_config(&cfg_stalled).unwrap();
        let cov_stalled = rep_stalled.loaded_latency.as_ref().unwrap();
        assert_eq!(cov_stalled.eligible, 0);
        assert_eq!(cov_stalled.completed_outside_load, 20);
        assert!(!cov_stalled.compare_loaded_p95);
        // RC Review Item #4: Even with 20 scheduled probes, when all 20 finish before measured body
        // arrives (`eligible == 0`), `loaded_http_latency.publish_tail_claim` MUST be `false`!
        let loaded_ser = rep_stalled.latency_series.as_ref().unwrap();
        assert_eq!(loaded_ser.valid_samples, 0);
        assert!(!loaded_ser.publish_tail_claim);
        assert!(!loaded_ser.publish_variation_claim);
        let desc_ser = rep_stalled
            .concurrent_probes_descriptive_series
            .as_ref()
            .unwrap();
        assert_eq!(desc_ser.valid_samples, 20);
        assert!(!desc_ser.publish_tail_claim);
        assert!(!desc_ser.publish_variation_claim);
        assert!(head_calls.load(Ordering::SeqCst) >= 40);

        // 3B. PoP header present ONLY on discovery GET (`X-Baric-Pop: PRECHECK-POP`) MUST NOT survive
        //     into the measured window or `window_summary.serving_pop`!
        let cfg_pop = LiveDownloadMeasurementConfig::new(
            format!("{base_url}/precheck-pop-only"),
            IpFamily::Ipv4,
            2,
            256 * 1024,
            2_000,
        )
        .with_user_opt_in(true)
        .with_automation_rights(AutomationRights::Verified);
        let rep_pop = measure_http_download_with_config(&cfg_pop).unwrap();
        assert_eq!(
            rep_pop.discovery_serving_pop.as_deref(),
            Some("PRECHECK-POP")
        );
        assert_eq!(rep_pop.serving_pop, None);
        assert_eq!(rep_pop.window_summary.serving_pop, None);

        // 3C. Reviewer Item #1: Warm-up returns unrequested HTTP 206 + Content-Range + Server-Timing +
        //     WARMUP-POP, while measured streams return valid HTTP 200 + MEASURED-POP.
        //     Warm-up headers MUST NOT leak into measured receipt (`response_content_range == None`),
        //     and the resulting EvidenceReport MUST pass `prepare_for_replay()` as `Reverified`!
        pop_counter.store(0, Ordering::SeqCst);
        let cfg_warm206 = LiveDownloadMeasurementConfig::new(
            format!("{base_url}/warmup-206-then-200"),
            IpFamily::Ipv4,
            2,
            256 * 1024,
            2_000,
        )
        .with_user_opt_in(true)
        .with_automation_rights(AutomationRights::Verified)
        .with_expected_bytes(Some(16_384))
        .with_expected_sha256(Some(sha_16k));
        let rep_warm206 = measure_http_download_with_config(&cfg_warm206).unwrap();
        assert_eq!(
            rep_warm206.window_summary.verdict,
            NetQualityVerdictKind::VerifiedWindowGoodput
        );
        assert_eq!(rep_warm206.response_content_range, None);
        assert_eq!(rep_warm206.server_timing, None);
        assert_eq!(rep_warm206.serving_pop.as_deref(), Some("MEASURED-POP"));
        assert_eq!(
            rep_warm206.window_summary.serving_pop.as_deref(),
            Some("MEASURED-POP")
        );
        let rcpt_warm206 = rep_warm206.to_run_receipt().redacted_for_persistence();
        assert_eq!(rcpt_warm206.response_content_range, None);
        assert_eq!(
            rcpt_warm206.receipt_id,
            rep_warm206.window_summary.receipt_id
        );
        assert!(rcpt_warm206.receipt_id.is_some());
        let mut ev_warm206 = crate::collect_passive_evidence("warmup-iso-node", 10);
        ev_warm206.attach_net_quality_evaluation(rep_warm206.window_summary);
        ev_warm206.attach_net_quality_receipt(rcpt_warm206);
        ev_warm206
            .prepare_for_replay()
            .expect("warmup-206 -> measured-200 report must replay cleanly as reverified");
        assert_eq!(
            ev_warm206.net_quality_evaluations[0].replay_posture,
            Some(baric_core::NetQualityReplayPosture::Reverified)
        );

        stop.store(true, Ordering::Relaxed);
        let _ = srv.join();
    }

    #[test]
    #[ignore = "bold 4-subject live WAN & upstream service qualification campaign run explicitly on host"]
    fn live_wan_four_subjects_and_services_campaign() {
        use crate::net_posture::{NetPostureConfig, collect_net_posture, resolve_family_bounded};
        use baric_core::net_measure::target::{
            QualityApiStage, TargetCellDescriptor, evaluate_cell_pair_compatibility,
            evaluate_network_quality_api_failure,
        };

        let net_counter = AtomicU64::new(0);

        // =========================================================================
        // SUBJECT 1: OVHcloud Proof (`ovhcloud.proof`) — Multi-region HTTPS + Range 206
        // =========================================================================
        let ovh_sites = [
            (
                "sin1-sgp",
                "Singapore",
                "https://sin1-sgp.speedtest.network.ovh.net/files/1Mb.dat",
            ),
            (
                "pdx1-hil",
                "Hillsboro, OR",
                "https://pdx1-hil.speedtest.network.ovh.net/files/1Mb.dat",
            ),
            (
                "was1-vin",
                "Vint Hill, VA",
                "https://was1-vin.speedtest.network.ovh.net/files/1Mb.dat",
            ),
            (
                "lon1-eri",
                "Erith / London",
                "https://lon1-eri.speedtest.network.ovh.net/files/1Mb.dat",
            ),
            (
                "syd1-sy2",
                "Sydney",
                "https://syd1-sy2.speedtest.network.ovh.net/files/1Mb.dat",
            ),
        ];
        let mut ovh_results = Vec::new();
        for (site_id, area, url) in ovh_sites {
            // Bounded 256 KiB Range 206 qualification + 2-stream descriptive throughput check
            let streams = if site_id == "sin1-sgp" { 2 } else { 1 };
            let range = if site_id == "sin1-sgp" {
                None // Full 1,048,576 B (`1Mb.dat`) on nearest regional site `sin1-sgp`
            } else {
                Some((0_u64, 262_143_u64)) // 256 KiB Range 206 on distant continents
            };
            let cfg = LiveDownloadMeasurementConfig::new(
                url,
                IpFamily::Ipv4,
                streams,
                4 * 1024 * 1024,
                10_000,
            )
            .with_user_opt_in(true)
            .with_automation_rights(AutomationRights::Verified)
            .with_expected_bytes(if range.is_none() {
                Some(1_048_576)
            } else {
                None
            })
            .with_requested_range(range);
            let rep = measure_http_download_with_config(&cfg)
                .unwrap_or_else(|e| panic!("OVH {site_id} run failed: {e}"));
            ovh_results.push(serde_json::json!({
                "site_id": site_id,
                "area": area,
                "url": url,
                "resolved_peer": rep.resolved_peer,
                "observed_http": rep.observed_http,
                "requested_range": rep.requested_range_inclusive,
                "transfer_bytes_per_stream": rep.prequalified_exact_bytes,
                "payload_sha256": rep.prequalified_sha256_hex,
                "phase_timings": rep.phase_timings,
                "tcp_info": rep.tcp_info_precheck,
                "verdict": rep.window_summary.verdict.badge(),
                "descriptive_length_checked_mbps": rep.window_summary.length_checked_call_mbps,
                "verified_goodput_mbps": rep.window_summary.verified_goodput_mbps,
                "budget_settled_bytes": rep.budget_receipt.settled_body_bytes,
                "budget_dispatched_calls": rep.budget_receipt.dispatched_calls,
            }));
        }

        // =========================================================================
        // SUBJECT 2: Leaseweb Speedtest (`leaseweb.speedtest`) — HTTPS 503 Fail-Closed
        //            vs. Explicit HTTP Range 206 Across 5 Global Metros + OVH Cross-Pair
        // =========================================================================
        let lsw_https_fail_cfg = LiveDownloadMeasurementConfig::new(
            "https://speedtest.sin1.sg.leaseweb.net/10mb.bin",
            IpFamily::Ipv4,
            1,
            512 * 1024,
            8_000,
        )
        .with_user_opt_in(true)
        .with_automation_rights(AutomationRights::Verified);
        let lsw_https_fail_rep = measure_http_download_with_config(&lsw_https_fail_cfg).unwrap();
        assert_eq!(
            lsw_https_fail_rep.window_summary.verdict,
            NetQualityVerdictKind::ProofRejected
        );

        let lsw_sites = [
            (
                "sin1.sg",
                "Singapore",
                "http://speedtest.sin1.sg.leaseweb.net/10mb.bin",
                (0_u64, 1_048_575_u64),
                2_usize,
            ),
            (
                "tyo11.jp",
                "Tokyo",
                "http://speedtest.tyo11.jp.leaseweb.net/10mb.bin",
                (0, 262_143),
                1,
            ),
            (
                "syd12.au",
                "Sydney",
                "http://speedtest.syd12.au.leaseweb.net/10mb.bin",
                (0, 262_143),
                1,
            ),
            (
                "sea11.us",
                "US Pacific Northwest",
                "http://speedtest.sea11.us.leaseweb.net/10mb.bin",
                (0, 262_143),
                1,
            ),
            (
                "wdc2.us",
                "US East",
                "http://speedtest.wdc2.us.leaseweb.net/10mb.bin",
                (0, 262_143),
                1,
            ),
            (
                "lon1.uk",
                "London",
                "http://speedtest.lon1.uk.leaseweb.net/10mb.bin",
                (0, 262_143),
                1,
            ),
        ];
        let mut lsw_results = Vec::new();
        for (site_id, area, url, rng, streams) in lsw_sites {
            let cfg = LiveDownloadMeasurementConfig::new(
                url,
                IpFamily::Ipv4,
                streams,
                4 * 1024 * 1024,
                10_000,
            )
            .with_user_opt_in(true)
            .with_automation_rights(AutomationRights::Verified)
            .with_requested_range(Some(rng));
            let rep = measure_http_download_with_config(&cfg)
                .unwrap_or_else(|e| panic!("Leaseweb {site_id} run failed: {e}"));
            lsw_results.push(serde_json::json!({
                "site_id": site_id,
                "area": area,
                "url": url,
                "resolved_peer": rep.resolved_peer,
                "observed_http": rep.observed_http,
                "requested_range": rep.requested_range_inclusive,
                "transfer_bytes_per_stream": rep.prequalified_exact_bytes,
                "payload_sha256": rep.prequalified_sha256_hex,
                "phase_timings": rep.phase_timings,
                "tcp_info": rep.tcp_info_precheck,
                "verdict": rep.window_summary.verdict.badge(),
                "descriptive_length_checked_mbps": rep.window_summary.length_checked_call_mbps,
                "budget_settled_bytes": rep.budget_receipt.settled_body_bytes,
                "budget_dispatched_calls": rep.budget_receipt.dispatched_calls,
            }));
        }

        // Cross-operator regional cell compatibility check: OVHcloud `sin1-sgp` (`Https`, 1 MiB)
        // vs Leaseweb `sin1.sg` (`Http`, 1 MiB) -> proves `SchemeMismatch` prevents blind pairing!
        let ovh_sg_cell = TargetCellDescriptor {
            area: "Singapore".to_string(),
            scheme: UrlScheme::Https,
            family: NmIpFamily::Ipv4,
            expected_bytes: Some(1_048_576),
            serving_pop: None,
        };
        let lsw_sg_cell = TargetCellDescriptor {
            area: "Singapore".to_string(),
            scheme: UrlScheme::Http,
            family: NmIpFamily::Ipv4,
            expected_bytes: Some(1_048_576),
            serving_pop: None,
        };
        let sg_pair_compat = evaluate_cell_pair_compatibility(&ovh_sg_cell, &lsw_sg_cell, false);
        assert!(!sg_pair_compat.paired);

        // =========================================================================
        // SUBJECT 3: Cloudflare (`cloudflare.network_quality` / `speed.cloudflare.com`)
        //            Token-Gate Fail-Closed Check + Size Ladder + 20-Slot Idle/Loaded HTTP Latency
        // =========================================================================
        let cf_meta_obs = probe_http_family_once(
            "https://speed.cloudflare.com/meta",
            IpFamily::Ipv4,
            5_000,
            &net_counter,
        );
        let cf_gate_eval = evaluate_network_quality_api_failure(
            QualityApiStage::Issuance,
            None,
            cf_meta_obs.status_code.unwrap_or(403),
        );
        assert!(!cf_gate_eval.anonymous_fallback_permitted);

        let mut cf_ladder_results = Vec::new();
        for (step_label, size_bytes, streams, probe_slots) in [
            ("100kB_1stream", 100_000_u64, 1_usize, 0_usize),
            ("1MB_2streams", 1_000_000_u64, 2_usize, 0_usize),
            (
                "4MB_2streams_with_20slot_http_probes",
                4_000_000_u64,
                2_usize,
                20_usize,
            ),
        ] {
            let url = format!("https://speed.cloudflare.com/__down?bytes={size_bytes}");
            let cfg = LiveDownloadMeasurementConfig::new(
                &url,
                IpFamily::Ipv4,
                streams,
                16 * 1024 * 1024,
                15_000,
            )
            .with_user_opt_in(true)
            .with_automation_rights(AutomationRights::Verified)
            .with_expected_bytes(Some(size_bytes))
            .with_probe_slots(probe_slots)
            .with_probe_interval_ms(15);
            let rep = measure_http_download_with_config(&cfg)
                .unwrap_or_else(|e| panic!("Cloudflare {step_label} failed: {e}"));
            cf_ladder_results.push(serde_json::json!({
                "step": step_label,
                "bytes_per_stream": size_bytes,
                "streams": streams,
                "resolved_peer": rep.resolved_peer,
                "serving_pop": rep.serving_pop,
                "server_timing": rep.server_timing,
                "phase_timings": rep.phase_timings,
                "client_tcp_info": rep.tcp_info_precheck,
                "verdict": rep.window_summary.verdict.badge(),
                "descriptive_length_checked_mbps": rep.window_summary.length_checked_call_mbps,
                "idle_http_latency": rep.idle_latency_series,
                "loaded_http_coverage": rep.loaded_latency,
                "loaded_http_latency": rep.latency_series,
                "budget_receipt": rep.budget_receipt,
            }));
        }

        // =========================================================================
        // SUBJECT 4: Fastly (`fastly.howfastly` Posture + `index.crates.io` Independent
        //            SHA-256 Authority -> `static.crates.io` Fastly CDN Size Curve)
        // =========================================================================
        let howfastly_dns = resolve_family_bounded(
            "howfastly.stepbrobd.com:443",
            IpFamily::Ipv4,
            Duration::from_secs(3),
        );

        let crate_curve = [
            (
                "itoa",
                "https://index.crates.io/it/oa/itoa",
                2_usize,
                0_usize,
            ),
            ("ryu", "https://index.crates.io/3/r/ryu", 2_usize, 0_usize),
            (
                "bytes",
                "https://index.crates.io/by/te/bytes",
                2_usize,
                0_usize,
            ),
            (
                "regex-syntax",
                "https://index.crates.io/re/ge/regex-syntax",
                2_usize,
                20_usize,
            ),
        ];
        let (idx_agent, _) = build_observed_agent(IpFamily::Ipv4, Duration::from_secs(8), false);
        let mut fastly_curve_results = Vec::new();
        for (crate_name, index_url, streams, probe_slots) in crate_curve {
            let mut idx_resp = idx_agent
                .get(index_url)
                .header("Accept-Encoding", "identity")
                .call()
                .unwrap_or_else(|e| panic!("index.crates.io fetch failed for {crate_name}: {e}"));
            let idx_body = idx_resp.body_mut().read_to_string().unwrap();
            let last_line = idx_body
                .lines()
                .rev()
                .find(|l| !l.trim().is_empty())
                .expect("non-empty sparse registry index");
            let idx_json: serde_json::Value = serde_json::from_str(last_line).unwrap();
            let vers = idx_json["vers"].as_str().unwrap();
            let independent_cksum = idx_json["cksum"].as_str().unwrap().to_string();

            let cdn_url =
                format!("https://static.crates.io/crates/{crate_name}/{crate_name}-{vers}.crate");
            let mut head_resp = idx_agent
                .head(&cdn_url)
                .header("Accept-Encoding", "identity")
                .call()
                .unwrap();
            let exact_cl: u64 = head_resp
                .headers()
                .get("content-length")
                .and_then(|v| v.to_str().ok())
                .and_then(|s| s.trim().parse().ok())
                .expect("Fastly static.crates.io Content-Length");
            let x_cache = head_resp
                .headers()
                .get("x-cache")
                .and_then(|v| v.to_str().ok())
                .map(ToOwned::to_owned);
            let x_served_by = head_resp
                .headers()
                .get("x-served-by")
                .and_then(|v| v.to_str().ok())
                .map(ToOwned::to_owned);
            let _ = head_resp.body_mut().read_to_string();

            let cfg = LiveDownloadMeasurementConfig::new(
                &cdn_url,
                IpFamily::Ipv4,
                streams,
                8 * 1024 * 1024,
                15_000,
            )
            .with_user_opt_in(true)
            .with_automation_rights(AutomationRights::Verified)
            .with_expected_bytes(Some(exact_cl))
            .with_expected_sha256(Some(independent_cksum.clone()))
            .with_probe_slots(probe_slots)
            .with_probe_interval_ms(15);
            let rep = measure_http_download_with_config(&cfg)
                .unwrap_or_else(|e| panic!("Fastly CDN {crate_name} failed: {e}"));

            // Independent index.crates.io digest MUST earn strict VERIFIED_WINDOW_GOODPUT!
            assert_eq!(
                rep.window_summary.verdict,
                NetQualityVerdictKind::VerifiedWindowGoodput,
                "Fastly {crate_name} must earn VERIFIED_WINDOW_GOODPUT from independent index.crates.io SHA-256"
            );
            assert_eq!(
                rep.window_summary.credited_bytes,
                exact_cl * (streams as u64)
            );
            assert!(rep.window_summary.verified_goodput_mbps.unwrap_or(0.0) > 0.0);

            fastly_curve_results.push(serde_json::json!({
                "crate": crate_name,
                "version": vers,
                "independent_index_sha256": independent_cksum,
                "exact_bytes": exact_cl,
                "streams": streams,
                "cdn_url": cdn_url,
                "resolved_peer": rep.resolved_peer,
                "serving_pop": rep.serving_pop,
                "x_served_by": x_served_by,
                "x_cache": x_cache,
                "phase_timings": rep.phase_timings,
                "tcp_info": rep.tcp_info_precheck,
                "verdict": rep.window_summary.verdict.badge(),
                "proof_grade": rep.window_summary.proof_grade,
                "credited_bytes": rep.window_summary.credited_bytes,
                "verified_goodput_mbps": rep.window_summary.verified_goodput_mbps,
                "idle_http_latency": rep.idle_latency_series,
                "loaded_http_coverage": rep.loaded_latency,
                "loaded_http_latency": rep.latency_series,
                "budget_receipt": rep.budget_receipt,
            }));
        }

        // =========================================================================
        // LIVE UPSTREAM SERVICE CAPABILITY POSTURE SWEEP
        // =========================================================================
        let posture_cfg = NetPostureConfig {
            probe_reddit: true,
            probe_gemini: true,
            probe_ai_apis: true,
            probe_http3: true,
            probe_youtube: true,
            probe_cn_routes: false,
            http_timeout_ms: 5_000,
            ..Default::default()
        };
        let live_posture = collect_net_posture("local-wan-qualification-host", &posture_cfg);

        let full_campaign = serde_json::json!({
            "subject_1_ovhcloud_proof": ovh_results,
            "subject_2_leaseweb_speedtest": {
                "https_503_fail_closed_without_downgrade": {
                    "url": lsw_https_fail_rep.url,
                    "verdict": lsw_https_fail_rep.window_summary.verdict.badge(),
                    "reason": lsw_https_fail_rep.window_summary.non_claim_or_rejection_reason,
                    "dispatched_calls": lsw_https_fail_rep.budget_receipt.dispatched_calls,
                    "settled_body_bytes": lsw_https_fail_rep.budget_receipt.settled_body_bytes,
                },
                "explicit_http_multi_region_range206": lsw_results,
                "singapore_ovh_https_vs_leaseweb_http_pair_compatibility": sg_pair_compat,
            },
            "subject_3_cloudflare_edge_and_network_quality": {
                "token_gate_meta_fail_closed": {
                    "http_status": cf_meta_obs.status_code,
                    "evaluation": cf_gate_eval,
                },
                "edge_download_ladder_and_loaded_http_latency": cf_ladder_results,
            },
            "subject_4_fastly_cdn_and_howfastly": {
                "howfastly_public_host_dns_posture": format!("{howfastly_dns:?}"),
                "independent_index_sha256_verified_size_curve": fastly_curve_results,
            },
            "live_service_capability_posture": live_posture,
        });

        let rendered = serde_json::to_string_pretty(&full_campaign).unwrap();
        std::fs::write("/tmp/baric_4subjects_live_wan_report.json", &rendered).unwrap();
        println!("FOUR_SUBJECTS_LIVE_WAN_REPORT={rendered}");
    }
}
