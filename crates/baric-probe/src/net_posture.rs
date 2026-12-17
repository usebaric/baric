use crate::bench::enter_idle_nice_19;
use baric_core::{
    AiApiEgressVerdict, CnCarrier, CnCarrierRouteProbe, DualStackEndpointReport,
    FamilyEndpointProbe, FeatureFlagId, FeatureFlagSet, Http3QuicVerdict, IpFamily,
    NetPostureReport, RouteHopObservation, WireHttpObservation, WireQuicUdpObservation,
    build_rfc9000_quic_grease_initial_1200, classify_anthropic_api_http,
    classify_chatgpt_codex_http, classify_cn_return_hops, classify_gemini_api_http,
    classify_http3_quic_udp, classify_openai_api_http, classify_reddit_anon_http,
    classify_youtube_innertube_http, synthesize_ai_api_dual_stack, synthesize_gemini_dual_stack,
    synthesize_http3_quic_dual_stack, synthesize_reddit_dual_stack, synthesize_youtube_dual_stack,
};
use std::io::{self, Read};
use std::mem::size_of;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, ToSocketAddrs, UdpSocket};
use std::os::unix::io::AsRawFd;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Compliant, non-spoofed structured User-Agent per Reddit API conventions
/// (`<platform>:<app ID>:<version>`), avoiding false-positive UA blocks from `snooserv`.
pub const BARIC_DIAGNOSTIC_USER_AGENT: &str = concat!(
    "linux:com.usebaric.probe:v",
    env!("CARGO_PKG_VERSION"),
    " (unprivileged server connectivity check)"
);

pub const DEFAULT_REDDIT_ANON_URL: &str =
    "https://www.reddit.com/r/selfhosted/about.json?raw_json=1";
pub const DEFAULT_GEMINI_MODELS_URL: &str =
    "https://generativelanguage.googleapis.com/v1beta/models";
pub const DEFAULT_OPENAI_MODELS_URL: &str = "https://api.openai.com/v1/models";
pub const DEFAULT_CHATGPT_CODEX_URL: &str = "https://chatgpt.com/backend-api/me";
pub const DEFAULT_ANTHROPIC_MODELS_URL: &str = "https://api.anthropic.com/v1/models";
pub const DEFAULT_YOUTUBE_INNERTUBE_URL: &str =
    "https://www.youtube.com/youtubei/v1/player?prettyPrint=false";
pub const DEFAULT_YOUTUBE_TEST_VIDEO_ID: &str = "jNQXAC9IVRw";
pub const DEFAULT_CLOUDFLARE_HTTP3_TARGET: &str = "cloudflare-quic.com:443";
pub const DEFAULT_GOOGLE_HTTP3_TARGET: &str = "www.google.com:443";

#[derive(Debug, Clone)]
pub struct NetPostureConfig {
    pub probe_reddit: bool,
    pub probe_gemini: bool,
    pub probe_ai_apis: bool,
    pub probe_http3: bool,
    pub probe_youtube: bool,
    pub probe_cn_routes: bool,
    pub probe_ipv4: bool,
    pub probe_ipv6: bool,
    pub reddit_url: String,
    pub gemini_url: String,
    pub openai_url: String,
    pub chatgpt_codex_url: String,
    pub anthropic_url: String,
    pub youtube_url: String,
    pub youtube_video_id: String,
    /// `(endpoint_id, host:port)` UDP 443 QUIC targets for `baric net --http3`.
    pub http3_targets: Vec<(String, String)>,
    pub http_timeout_ms: u64,
    pub max_ttl: u8,
    pub route_hop_timeout_ms: u64,
    /// `(Carrier, human_label, target_udp_sockaddr_v4)`
    pub cn_anchors: Vec<(CnCarrier, String, SocketAddrV4)>,
    pub active_feature_flags: Vec<String>,
    pub gated_probes: Vec<String>,
}

impl Default for NetPostureConfig {
    fn default() -> Self {
        Self {
            probe_reddit: true,
            probe_gemini: true,
            probe_ai_apis: false,
            probe_http3: false,
            probe_youtube: false,
            probe_cn_routes: false,
            probe_ipv4: true,
            probe_ipv6: true,
            reddit_url: DEFAULT_REDDIT_ANON_URL.to_string(),
            gemini_url: DEFAULT_GEMINI_MODELS_URL.to_string(),
            openai_url: DEFAULT_OPENAI_MODELS_URL.to_string(),
            chatgpt_codex_url: DEFAULT_CHATGPT_CODEX_URL.to_string(),
            anthropic_url: DEFAULT_ANTHROPIC_MODELS_URL.to_string(),
            youtube_url: DEFAULT_YOUTUBE_INNERTUBE_URL.to_string(),
            youtube_video_id: DEFAULT_YOUTUBE_TEST_VIDEO_ID.to_string(),
            http3_targets: vec![
                (
                    "cloudflare_http3".to_string(),
                    DEFAULT_CLOUDFLARE_HTTP3_TARGET.to_string(),
                ),
                (
                    "google_http3".to_string(),
                    DEFAULT_GOOGLE_HTTP3_TARGET.to_string(),
                ),
            ],
            http_timeout_ms: 2_500,
            max_ttl: 18,
            route_hop_timeout_ms: 100,
            cn_anchors: vec![
                (
                    CnCarrier::ChinaTelecom,
                    "Shanghai-CT-Anchor".to_string(),
                    SocketAddrV4::new(Ipv4Addr::new(202, 96, 209, 133), 33434),
                ),
                (
                    CnCarrier::ChinaUnicom,
                    "Beijing-CU-Anchor".to_string(),
                    SocketAddrV4::new(Ipv4Addr::new(202, 106, 0, 20), 33434),
                ),
                (
                    CnCarrier::ChinaMobile,
                    "Guangzhou-CM-Anchor".to_string(),
                    SocketAddrV4::new(Ipv4Addr::new(211, 136, 192, 6), 33434),
                ),
            ],
            active_feature_flags: Vec::new(),
            gated_probes: Vec::new(),
        }
    }
}

impl NetPostureConfig {
    /// Enforces `FeatureFlagSet` gates across modular network probes, recording any skipped
    /// `volatile_upstream` or kill-switched probes transparently in `gated_probes`.
    pub fn apply_feature_flags(&mut self, ff: &FeatureFlagSet, youtube_requested: bool) {
        self.active_feature_flags = ff.enabled_keys();
        self.gated_probes.clear();

        if self.probe_reddit && !ff.is_enabled(FeatureFlagId::NetRedditAnon) {
            self.probe_reddit = false;
            self.gated_probes.push(format!(
                "reddit_anon (disabled by feature flag {} via {})",
                FeatureFlagId::NetRedditAnon.key(),
                ff.source_of(FeatureFlagId::NetRedditAnon).label()
            ));
        }
        if self.probe_gemini && !ff.is_enabled(FeatureFlagId::NetGeminiApi) {
            self.probe_gemini = false;
            self.gated_probes.push(format!(
                "gemini_api (disabled by feature flag {} via {})",
                FeatureFlagId::NetGeminiApi.key(),
                ff.source_of(FeatureFlagId::NetGeminiApi).label()
            ));
        }
        if self.probe_ai_apis && !ff.is_enabled(FeatureFlagId::NetAiApis) {
            self.probe_ai_apis = false;
            self.gated_probes.push(format!(
                "ai_apis (disabled by feature flag {} via {})",
                FeatureFlagId::NetAiApis.key(),
                ff.source_of(FeatureFlagId::NetAiApis).label()
            ));
        }
        if self.probe_http3 && !ff.is_enabled(FeatureFlagId::NetHttp3Quic) {
            self.probe_http3 = false;
            self.gated_probes.push(format!(
                "http3_quic (disabled by feature flag {} via {})",
                FeatureFlagId::NetHttp3Quic.key(),
                ff.source_of(FeatureFlagId::NetHttp3Quic).label()
            ));
        }
        if self.probe_cn_routes && !ff.is_enabled(FeatureFlagId::NetCnReturnHops) {
            self.probe_cn_routes = false;
            self.gated_probes.push(format!(
                "cn_return_routes (disabled by feature flag {} via {})",
                FeatureFlagId::NetCnReturnHops.key(),
                ff.source_of(FeatureFlagId::NetCnReturnHops).label()
            ));
        }

        if ff.is_enabled(FeatureFlagId::NetYoutubeInnertube) {
            if youtube_requested {
                self.probe_youtube = true;
            }
        } else if self.probe_youtube || youtube_requested {
            self.probe_youtube = false;
            self.gated_probes.push(format!(
                "youtube_innertube (gated by volatile_upstream flag {}=off; pass `--ff +net.youtube_innertube` to enable)",
                FeatureFlagId::NetYoutubeInnertube.key()
            ));
        }
    }
}

pub(crate) fn resolve_family_bounded(
    netloc: &str,
    family: IpFamily,
    timeout: Duration,
) -> io::Result<Vec<SocketAddr>> {
    if let Ok(lit) = netloc.parse::<SocketAddr>() {
        let matches = match family {
            IpFamily::Ipv4 => lit.is_ipv4(),
            IpFamily::Ipv6 => lit.is_ipv6(),
        };
        return if matches {
            Ok(vec![lit])
        } else {
            Err(io::Error::new(
                io::ErrorKind::AddrNotAvailable,
                format!(
                    "literal address {lit} does not match requested family {}",
                    family.as_str()
                ),
            ))
        };
    }

    let owned = netloc.to_string();
    let (tx, rx) = mpsc::sync_channel(1);
    if let Err(e) = thread::Builder::new().spawn(move || {
        let _ = enter_idle_nice_19();
        let res = owned.to_socket_addrs().map(|iter| {
            iter.filter(|a| match family {
                IpFamily::Ipv4 => a.is_ipv4(),
                IpFamily::Ipv6 => a.is_ipv6(),
            })
            .collect::<Vec<_>>()
        });
        let _ = tx.send(res);
    }) {
        return Err(io::Error::other(format!("DNS worker spawn failed: {e}")));
    }

    match rx.recv_timeout(timeout) {
        Ok(Ok(addrs)) if !addrs.is_empty() => Ok(addrs),
        Ok(Ok(_)) => Err(io::Error::new(
            io::ErrorKind::AddrNotAvailable,
            format!("no {} DNS records for {netloc}", family.as_str()),
        )),
        Ok(Err(e)) => Err(e),
        Err(_) => Err(io::Error::new(
            io::ErrorKind::TimedOut,
            format!("DNS lookup timed out for {netloc}"),
        )),
    }
}

pub(crate) fn build_family_pinned_agent(family: IpFamily, timeout: Duration) -> ureq::Agent {
    let ureq_family = match family {
        IpFamily::Ipv4 => ureq::config::IpFamily::Ipv4Only,
        IpFamily::Ipv6 => ureq::config::IpFamily::Ipv6Only,
    };
    ureq::Agent::config_builder()
        .http_status_as_error(false)
        .proxy(None)
        .max_redirects(2)
        .ip_family(ureq_family)
        .timeout_global(Some(timeout))
        .timeout_resolve(Some(timeout))
        .timeout_connect(Some(timeout))
        .timeout_per_read(Some(timeout))
        .timeout_per_write(Some(timeout))
        .user_agent(BARIC_DIAGNOSTIC_USER_AGENT)
        .tls_config(crate::otlp::ring_tls_config())
        .build()
        .new_agent()
}

fn header_str(resp: &ureq::http::Response<ureq::Body>, name: &str) -> Option<String> {
    resp.headers()
        .get(name)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string)
}

/// Bounded HTTP body reader reading up to `max_bytes + 1` bytes so wire EOF (`Complete`),
/// byte-cap truncation (`PrefixOnly`), and mid-body `io::Error` (`body_interrupted = true`)
/// are established directly from the stream rather than guessed from JSON parse failure.
pub fn read_bounded_http_body<R: Read>(
    reader: R,
    max_bytes: usize,
) -> (Vec<u8>, baric_core::net_measure::BodyCoverage, bool) {
    let cap_plus_one = max_bytes.saturating_add(1);
    let mut body_buf = Vec::with_capacity(max_bytes.min(2048));
    let mut limited = reader.take(cap_plus_one as u64);
    match limited.read_to_end(&mut body_buf) {
        Ok(_) => {
            if body_buf.len() > max_bytes {
                body_buf.truncate(max_bytes);
                (
                    body_buf,
                    baric_core::net_measure::BodyCoverage::PrefixOnly,
                    false,
                )
            } else {
                (
                    body_buf,
                    baric_core::net_measure::BodyCoverage::Complete,
                    false,
                )
            }
        }
        Err(_) => {
            if body_buf.len() > max_bytes {
                body_buf.truncate(max_bytes);
            }
            let cov = if body_buf.is_empty() {
                baric_core::net_measure::BodyCoverage::Unknown
            } else {
                baric_core::net_measure::BodyCoverage::PrefixOnly
            };
            (body_buf, cov, true)
        }
    }
}

fn extract_ureq_observation(
    resp: ureq::http::Response<ureq::Body>,
    t0: Instant,
    header_latency_us: u64,
    net_bytes: &AtomicU64,
) -> WireHttpObservation {
    let status = resp.status().as_u16();
    let content_type = header_str(&resp, "content-type");
    let server_header = header_str(&resp, "server");
    let ratelimit_remaining = header_str(&resp, "x-ratelimit-remaining");

    let (body_buf, coverage, body_interrupted) =
        read_bounded_http_body(resp.into_body().into_reader(), 16 * 1024);
    let total_body_latency_us = t0.elapsed().as_micros() as u64;
    net_bytes.fetch_add((body_buf.len() + 256) as u64, Ordering::Release);

    WireHttpObservation {
        status_code: Some(status),
        content_type,
        server_header,
        ratelimit_remaining,
        body_snippet: String::from_utf8_lossy(&body_buf).into_owned(),
        transport_error: None,
        latency_us: Some(header_latency_us),
        header_latency_us: Some(header_latency_us),
        total_body_latency_us: Some(total_body_latency_us.max(header_latency_us)),
        body_coverage: Some(coverage),
        body_interrupted,
    }
}

/// Performs a single bounded HTTP GET strictly pinned to `family` (`IPv4` or `IPv6`),
/// reading at most `16 KiB` and bypassing environment proxy variables so the host's own
/// egress posture is measured accurately.
pub fn probe_http_family_once(
    url: &str,
    family: IpFamily,
    timeout_ms: u64,
    net_bytes: &AtomicU64,
) -> WireHttpObservation {
    let timeout = Duration::from_millis(timeout_ms.max(150));
    let agent = build_family_pinned_agent(family, timeout);

    let t0 = Instant::now();
    net_bytes.fetch_add(384, Ordering::Release);
    match agent
        .get(url)
        .header("Accept", "application/json, text/plain;q=0.8, */*;q=0.5")
        .call()
    {
        Ok(resp) => {
            let hdr_us = t0.elapsed().as_micros() as u64;
            extract_ureq_observation(resp, t0, hdr_us, net_bytes)
        }
        Err(tr) => WireHttpObservation {
            transport_error: Some(tr.to_string()),
            ..Default::default()
        },
    }
}

/// Performs a single bounded HTTP POST with a tiny JSON payload (`<= 512 B`) strictly pinned to
/// `family`, reading at most `16 KiB` and zero media stream bytes.
pub fn probe_http_post_json_family_once(
    url: &str,
    json_body: &str,
    family: IpFamily,
    timeout_ms: u64,
    net_bytes: &AtomicU64,
) -> WireHttpObservation {
    let timeout = Duration::from_millis(timeout_ms.max(150));
    let agent = build_family_pinned_agent(family, timeout);

    let t0 = Instant::now();
    net_bytes.fetch_add((384 + json_body.len()) as u64, Ordering::Release);
    match agent
        .post(url)
        .header("Content-Type", "application/json")
        .header("Accept", "application/json")
        .send(json_body)
    {
        Ok(resp) => {
            let hdr_us = t0.elapsed().as_micros() as u64;
            extract_ureq_observation(resp, t0, hdr_us, net_bytes)
        }
        Err(tr) => WireHttpObservation {
            transport_error: Some(tr.to_string()),
            ..Default::default()
        },
    }
}

#[inline]
fn cmsg_align(len: usize) -> usize {
    let align = size_of::<usize>();
    (len + align - 1) & !(align - 1)
}

/// Parses a kernel `MSG_ERRQUEUE` ancillary control buffer for `SOL_IP` / `IP_RECVERR`
/// (`SO_EE_ORIGIN_ICMP`) and returns `(offender_ipv4, icmp_type)` using bounds-checked
/// unaligned reads portable across `glibc` and `musl`.
fn parse_ip_recverr_offender(ctrl: &[u8]) -> Option<(Ipv4Addr, u8)> {
    let hdr_size = cmsg_align(size_of::<libc::cmsghdr>());
    let ee_size = size_of::<libc::sock_extended_err>();
    let sin_size = size_of::<libc::sockaddr_in>();
    let mut offset = 0usize;

    while offset + hdr_size <= ctrl.len() {
        // SAFETY: `offset + size_of::<libc::cmsghdr>() <= ctrl.len()` verified above;
        // `read_unaligned` avoids any alignment assumptions on `ctrl`.
        let hdr =
            unsafe { std::ptr::read_unaligned(ctrl[offset..].as_ptr() as *const libc::cmsghdr) };
        let cmsg_len = hdr.cmsg_len as usize;
        if cmsg_len < hdr_size || offset + cmsg_len > ctrl.len() {
            break;
        }

        if hdr.cmsg_level == libc::SOL_IP && hdr.cmsg_type == libc::IP_RECVERR {
            let data = &ctrl[offset + hdr_size..offset + cmsg_len];
            if data.len() >= ee_size + sin_size {
                // SAFETY: `data.len() >= ee_size + sin_size` verified above.
                let ee = unsafe {
                    std::ptr::read_unaligned(data.as_ptr() as *const libc::sock_extended_err)
                };
                if ee.ee_origin == libc::SO_EE_ORIGIN_ICMP {
                    let sin = unsafe {
                        std::ptr::read_unaligned(
                            data[ee_size..].as_ptr() as *const libc::sockaddr_in
                        )
                    };
                    if sin.sin_family == libc::AF_INET as u16 {
                        let ip = Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr));
                        return Some((ip, ee.ee_type));
                    }
                }
            }
        }

        let step = cmsg_align(cmsg_len);
        if step == 0 {
            break;
        }
        offset = offset.saturating_add(step);
    }
    None
}

/// Unprivileged Linux return-route collector using `SOCK_DGRAM` + `setsockopt(SOL_IP, IP_RECVERR, 1)`
/// + `IP_TTL` (`1..=max_ttl`) + `recvmsg(MSG_ERRQUEUE)` (`0` root, `0` `CAP_NET_RAW`, `0` listening wildcard ports).
pub fn trace_udp_return_hops_ipv4(
    target: SocketAddrV4,
    max_ttl: u8,
    hop_timeout_ms: u64,
    net_bytes: &AtomicU64,
) -> Vec<RouteHopObservation> {
    let Ok(sock) = UdpSocket::bind("0.0.0.0:0") else {
        return Vec::new();
    };
    if sock.connect(target).is_err() {
        return Vec::new();
    }
    let _ = sock.set_nonblocking(true);
    let fd = sock.as_raw_fd();

    let enable: libc::c_int = 1;
    // SAFETY: `fd` is a valid open IPv4 UDP socket owned by `sock`.
    let rc = unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_IP,
            libc::IP_RECVERR,
            &enable as *const _ as *const libc::c_void,
            size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if rc != 0 {
        return Vec::new();
    }

    let capped_ttl = max_ttl.clamp(1, 30);
    let mut hops = Vec::with_capacity(capped_ttl as usize);
    let payload = *b"baric-route\0";

    for ttl in 1..=capped_ttl {
        let ttl_val: libc::c_int = ttl as libc::c_int;
        // SAFETY: `fd` is a valid open IPv4 UDP socket.
        if unsafe {
            libc::setsockopt(
                fd,
                libc::SOL_IP,
                libc::IP_TTL,
                &ttl_val as *const _ as *const libc::c_void,
                size_of::<libc::c_int>() as libc::socklen_t,
            )
        } != 0
        {
            break;
        }

        // Drain any stale queued error from previous TTL step before sending
        drain_errqueue(fd);

        let t0 = Instant::now();
        let sent_ok = if sock.send(&payload).is_ok() {
            true
        } else {
            drain_errqueue(fd);
            sock.send(&payload).is_ok()
        };
        if !sent_ok {
            hops.push(RouteHopObservation {
                ttl,
                hop_ip: None,
                rtt_us: None,
                asn: None,
            });
            continue;
        }
        net_bytes.fetch_add(40, Ordering::Release);

        let mut pfd = libc::pollfd {
            fd,
            events: libc::POLLERR,
            revents: 0,
        };
        // SAFETY: `pfd` is a single stack-allocated `pollfd`.
        let poll_rc = unsafe { libc::poll(&mut pfd, 1, hop_timeout_ms.clamp(10, 1000) as i32) };

        if poll_rc > 0
            && let Some((hop_ip, icmp_type)) = recv_one_errqueue_hop(fd)
        {
            let rtt_us = t0.elapsed().as_micros() as u64;
            hops.push(RouteHopObservation {
                ttl,
                hop_ip: Some(hop_ip.to_string()),
                rtt_us: Some(rtt_us),
                asn: None,
            });
            // ICMP Type 3 = Destination Unreachable (e.g. Port Unreachable from target itself)
            if hop_ip == *target.ip() || icmp_type == 3 {
                break;
            }
            continue;
        }

        hops.push(RouteHopObservation {
            ttl,
            hop_ip: None,
            rtt_us: None,
            asn: None,
        });
    }

    hops
}

fn recv_one_errqueue_hop(fd: i32) -> Option<(Ipv4Addr, u8)> {
    let mut data_buf = [0u8; 64];
    let mut ctrl_buf = [0u8; 512];
    let mut name_buf: libc::sockaddr_in = unsafe { std::mem::zeroed() };
    let mut iov = libc::iovec {
        iov_base: data_buf.as_mut_ptr() as *mut libc::c_void,
        iov_len: data_buf.len(),
    };
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_name = &mut name_buf as *mut _ as *mut libc::c_void;
    msg.msg_namelen = size_of::<libc::sockaddr_in>() as libc::socklen_t;
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = ctrl_buf.as_mut_ptr() as *mut libc::c_void;
    msg.msg_controllen = ctrl_buf.len() as _;

    // SAFETY: all pointers in `msg` reference stack buffers alive for the duration of `recvmsg`.
    let n = unsafe { libc::recvmsg(fd, &mut msg, libc::MSG_ERRQUEUE | libc::MSG_DONTWAIT) };
    if n < 0 {
        return None;
    }
    let controllen = (msg.msg_controllen as usize).min(ctrl_buf.len());
    parse_ip_recverr_offender(&ctrl_buf[..controllen])
}

fn drain_errqueue(fd: i32) {
    while recv_one_errqueue_hop(fd).is_some() {}
}

static QUIC_CID_SEQ: AtomicU64 = AtomicU64::new(1);

fn generate_probe_quic_cids() -> ([u8; 8], [u8; 8]) {
    let seq = QUIC_CID_SEQ.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0xBA21_C026);
    let pid = std::process::id() as u64;
    let mut s1 = nanos ^ pid.rotate_left(19) ^ seq.wrapping_mul(0x9E37_79B9_7F4A_7C15);
    s1 ^= s1 >> 30;
    s1 = s1.wrapping_mul(0xBF58_476D_1CE4_E5B9);
    s1 ^= s1 >> 27;
    let mut s2 = s1.rotate_left(23) ^ 0x94D0_49BB_1331_11EB;
    s2 ^= s2 >> 31;
    (s1.to_le_bytes(), s2.to_le_bytes())
}

/// Sends an unprivileged, outbound-only `1200`-byte RFC 9000 §6 / §14.1 QUIC grease Long Header
/// datagram (`0x0a0a0a0a`, DF/PMTU discovery enabled) over `family` to `netloc` (`host:443`) and
/// awaits a single RFC 9000 Version Negotiation packet (`0` inbound listening sockets).
pub fn probe_http3_quic_udp_family_once(
    netloc: &str,
    family: IpFamily,
    timeout_ms: u64,
    net_bytes: &AtomicU64,
) -> WireQuicUdpObservation {
    let timeout = Duration::from_millis(timeout_ms.clamp(120, 8_000));
    let addrs = match resolve_family_bounded(netloc, family, timeout) {
        Ok(a) => a,
        Err(e) => {
            return WireQuicUdpObservation {
                transport_error_kind: Some("unreachable".to_string()),
                transport_error_detail: Some(format!("{e}")),
                ..Default::default()
            };
        }
    };

    let target = addrs[0];
    let bind_addr = match family {
        IpFamily::Ipv4 => "0.0.0.0:0",
        IpFamily::Ipv6 => "[::]:0",
    };
    let sock = match UdpSocket::bind(bind_addr) {
        Ok(s) => s,
        Err(e) => {
            return WireQuicUdpObservation {
                transport_error_kind: Some("unreachable".to_string()),
                transport_error_detail: Some(format!("UDP client socket bind failed: {e}")),
                ..Default::default()
            };
        }
    };

    if let Err(e) = sock.connect(target) {
        let kind = match e.raw_os_error() {
            Some(libc::EACCES | libc::EPERM) => "icmp_rejected",
            _ => "unreachable",
        };
        return WireQuicUdpObservation {
            transport_error_kind: Some(kind.to_string()),
            transport_error_detail: Some(format!("UDP connect failed: {e}")),
            ..Default::default()
        };
    }

    // Enable `DON'T FRAGMENT` (`PMTUDISC_DO`) to verify true unfragmented 1200B QUIC PMTU per RFC 9000 §14.
    let df_enforced = unsafe {
        let rc = if target.is_ipv4() {
            let val: libc::c_int = libc::IP_PMTUDISC_DO;
            libc::setsockopt(
                sock.as_raw_fd(),
                libc::IPPROTO_IP,
                libc::IP_MTU_DISCOVER,
                (&val as *const libc::c_int).cast(),
                size_of::<libc::c_int>() as libc::socklen_t,
            )
        } else {
            let val: libc::c_int = libc::IPV6_PMTUDISC_DO;
            libc::setsockopt(
                sock.as_raw_fd(),
                libc::IPPROTO_IPV6,
                libc::IPV6_MTU_DISCOVER,
                (&val as *const libc::c_int).cast(),
                size_of::<libc::c_int>() as libc::socklen_t,
            )
        };
        rc == 0
    };

    let (dcid, scid) = generate_probe_quic_cids();
    let pkt = build_rfc9000_quic_grease_initial_1200(dcid, scid);
    let per_try = Duration::from_millis((timeout_ms / 2).clamp(90, 1_500));
    let _ = sock.set_read_timeout(Some(per_try));
    let _ = sock.set_write_timeout(Some(per_try));

    let mut rx_buf = [0u8; 1536];
    let mut last_err_kind = "timeout";
    let mut last_err_detail = format!("UDP 443 QUIC timed out after {timeout_ms}ms");

    for _ in 0..2 {
        let t0 = Instant::now();
        if let Err(e) = sock.send(&pkt) {
            let raw = e.raw_os_error();
            if raw == Some(libc::EMSGSIZE) {
                return WireQuicUdpObservation {
                    datagram_size_sent: pkt.len(),
                    df_enforced: Some(df_enforced),
                    sent_dcid: dcid.to_vec(),
                    sent_scid: scid.to_vec(),
                    transport_error_kind: Some("emsgsize".to_string()),
                    transport_error_detail: Some(format!(
                        "1200B DF datagram rejected (EMSGSIZE): {e}"
                    )),
                    ..Default::default()
                };
            }
            let kind = match raw {
                Some(libc::EACCES | libc::EPERM | libc::ECONNREFUSED) => "icmp_rejected",
                Some(libc::ENETUNREACH | libc::EHOSTUNREACH | libc::EADDRNOTAVAIL) => "unreachable",
                _ => "icmp_rejected",
            };
            return WireQuicUdpObservation {
                datagram_size_sent: pkt.len(),
                sent_dcid: dcid.to_vec(),
                sent_scid: scid.to_vec(),
                transport_error_kind: Some(kind.to_string()),
                transport_error_detail: Some(format!("UDP 443 send failed: {e}")),
                ..Default::default()
            };
        }
        net_bytes.fetch_add((pkt.len() + 48) as u64, Ordering::Relaxed);

        match sock.recv(&mut rx_buf) {
            Ok(n) if n > 0 => {
                let lat = t0.elapsed().as_micros() as u64;
                net_bytes.fetch_add((n + 48) as u64, Ordering::Relaxed);
                return WireQuicUdpObservation {
                    datagram_size_sent: pkt.len(),
                    df_enforced: Some(df_enforced),
                    sent_dcid: dcid.to_vec(),
                    sent_scid: scid.to_vec(),
                    response_bytes: rx_buf[..n].to_vec(),
                    transport_error_kind: None,
                    transport_error_detail: None,
                    latency_us: Some(lat),
                };
            }
            Ok(_) => {}
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) =>
            {
                last_err_kind = "timeout";
                last_err_detail = format!("UDP 443 QUIC timed out ({e})");
            }
            Err(e) => {
                let raw = e.raw_os_error();
                if raw == Some(libc::EMSGSIZE) {
                    return WireQuicUdpObservation {
                        datagram_size_sent: pkt.len(),
                        sent_dcid: dcid.to_vec(),
                        sent_scid: scid.to_vec(),
                        transport_error_kind: Some("emsgsize".to_string()),
                        transport_error_detail: Some(format!("PMTU < 1200B (EMSGSIZE): {e}")),
                        ..Default::default()
                    };
                }
                if matches!(raw, Some(libc::ENETUNREACH | libc::EHOSTUNREACH)) {
                    last_err_kind = "unreachable";
                    last_err_detail = format!("UDP 443 network unreachable: {e}");
                    break;
                }
                return WireQuicUdpObservation {
                    datagram_size_sent: pkt.len(),
                    df_enforced: Some(df_enforced),
                    sent_dcid: dcid.to_vec(),
                    sent_scid: scid.to_vec(),
                    transport_error_kind: Some("icmp_rejected".to_string()),
                    transport_error_detail: Some(format!("UDP 443 ICMP/socket rejection: {e}")),
                    ..Default::default()
                };
            }
        }
    }

    WireQuicUdpObservation {
        datagram_size_sent: pkt.len(),
        df_enforced: Some(df_enforced),
        sent_dcid: dcid.to_vec(),
        sent_scid: scid.to_vec(),
        response_bytes: Vec::new(),
        transport_error_kind: Some(last_err_kind.to_string()),
        transport_error_detail: Some(last_err_detail),
        latency_us: None,
    }
}

/// Abstract transport dispatcher enabling deterministic zero-network unit & regression testing (`F08`).
pub trait NetPostureTransport {
    fn http_get(
        &self,
        url: &str,
        family: IpFamily,
        timeout_ms: u64,
        net_bytes: &AtomicU64,
    ) -> WireHttpObservation;

    fn http_post_json(
        &self,
        url: &str,
        json_body: &str,
        family: IpFamily,
        timeout_ms: u64,
        net_bytes: &AtomicU64,
    ) -> WireHttpObservation;

    fn quic_udp_1200(
        &self,
        netloc: &str,
        family: IpFamily,
        timeout_ms: u64,
        net_bytes: &AtomicU64,
    ) -> WireQuicUdpObservation;

    fn trace_cn_ipv4(
        &self,
        target: SocketAddrV4,
        max_ttl: u8,
        hop_timeout_ms: u64,
        net_bytes: &AtomicU64,
    ) -> Vec<RouteHopObservation>;
}

#[derive(Debug, Clone, Copy, Default)]
pub struct LiveNetPostureTransport;

impl NetPostureTransport for LiveNetPostureTransport {
    fn http_get(
        &self,
        url: &str,
        family: IpFamily,
        timeout_ms: u64,
        net_bytes: &AtomicU64,
    ) -> WireHttpObservation {
        probe_http_family_once(url, family, timeout_ms, net_bytes)
    }

    fn http_post_json(
        &self,
        url: &str,
        json_body: &str,
        family: IpFamily,
        timeout_ms: u64,
        net_bytes: &AtomicU64,
    ) -> WireHttpObservation {
        probe_http_post_json_family_once(url, json_body, family, timeout_ms, net_bytes)
    }

    fn quic_udp_1200(
        &self,
        netloc: &str,
        family: IpFamily,
        timeout_ms: u64,
        net_bytes: &AtomicU64,
    ) -> WireQuicUdpObservation {
        probe_http3_quic_udp_family_once(netloc, family, timeout_ms, net_bytes)
    }

    fn trace_cn_ipv4(
        &self,
        target: SocketAddrV4,
        max_ttl: u8,
        hop_timeout_ms: u64,
        net_bytes: &AtomicU64,
    ) -> Vec<RouteHopObservation> {
        trace_udp_return_hops_ipv4(target, max_ttl, hop_timeout_ms, net_bytes)
    }
}

fn build_http_family_probe<V>(
    family: IpFamily,
    method_id: &str,
    obs: &WireHttpObservation,
    verdict: V,
    badge: &str,
) -> FamilyEndpointProbe<V> {
    let mut matched = Vec::new();
    if let Some(code) = obs.status_code {
        matched.push(format!("http_status:{code}"));
    }
    if let Some(ct) = &obs.content_type {
        matched.push(format!("content_type:{ct}"));
    }
    let evidence = Some(obs.build_redacted_evidence(method_id, matched, Some(badge.to_string())));
    FamilyEndpointProbe {
        family,
        latency_us: obs.header_latency_us.or(obs.latency_us),
        header_latency_us: obs.header_latency_us.or(obs.latency_us),
        total_body_latency_us: obs.total_body_latency_us.or(obs.latency_us),
        http_status: obs.status_code,
        verdict,
        evidence,
    }
}

fn probe_ai_target_dual_stack<T: NetPostureTransport>(
    endpoint_id: &str,
    host_label: &str,
    url: &str,
    cfg: &NetPostureConfig,
    transport: &T,
    net_bytes: &AtomicU64,
    classify: fn(&WireHttpObservation) -> AiApiEgressVerdict,
) -> DualStackEndpointReport<AiApiEgressVerdict> {
    let method_id = format!("net_posture.{endpoint_id}.v1");
    let v4 = cfg.probe_ipv4.then(|| {
        let obs = transport.http_get(url, IpFamily::Ipv4, cfg.http_timeout_ms, net_bytes);
        let verdict = classify(&obs);
        let badge = verdict.badge();
        build_http_family_probe(IpFamily::Ipv4, &method_id, &obs, verdict, badge)
    });
    let v6 = cfg.probe_ipv6.then(|| {
        let obs = transport.http_get(url, IpFamily::Ipv6, cfg.http_timeout_ms, net_bytes);
        let verdict = classify(&obs);
        let badge = verdict.badge();
        build_http_family_probe(IpFamily::Ipv6, &method_id, &obs, verdict, badge)
    });
    synthesize_ai_api_dual_stack(endpoint_id, host_label, v4, v6)
}

fn probe_http3_target_dual_stack<T: NetPostureTransport>(
    endpoint_id: &str,
    netloc: &str,
    cfg: &NetPostureConfig,
    transport: &T,
    net_bytes: &AtomicU64,
) -> DualStackEndpointReport<Http3QuicVerdict> {
    let build_q =
        |family: IpFamily, obs: WireQuicUdpObservation| -> FamilyEndpointProbe<Http3QuicVerdict> {
            let verdict = classify_http3_quic_udp(&obs);
            let badge = verdict.badge().to_string();
            FamilyEndpointProbe {
                family,
                latency_us: obs.latency_us,
                header_latency_us: obs.latency_us,
                total_body_latency_us: None,
                http_status: None,
                verdict,
                evidence: Some(baric_core::EndpointProbeEvidenceV1 {
                    method_id: "net_posture.quic_udp_1200.v1".to_string(),
                    rule_version: "baric-net-measure/0.1.0-alpha.7".to_string(),
                    execution_phase: if obs.response_bytes.is_empty() {
                        "udp_datagram_no_reply".to_string()
                    } else {
                        "quic_version_negotiation_received".to_string()
                    },
                    body_coverage: baric_core::net_measure::BodyCoverage::Complete,
                    body_interrupted: false,
                    matched_structure: vec![
                        format!("datagram_sent:{}", obs.datagram_size_sent),
                        format!("df_enforced:{:?}", obs.df_enforced),
                    ],
                    reason_code: Some(badge),
                }),
            }
        };
    let v4 = cfg.probe_ipv4.then(|| {
        build_q(
            IpFamily::Ipv4,
            transport.quic_udp_1200(netloc, IpFamily::Ipv4, cfg.http_timeout_ms, net_bytes),
        )
    });
    let v6 = cfg.probe_ipv6.then(|| {
        build_q(
            IpFamily::Ipv6,
            transport.quic_udp_1200(netloc, IpFamily::Ipv6, cfg.http_timeout_ms, net_bytes),
        )
    });
    synthesize_http3_quic_dual_stack(endpoint_id, v4, v6)
}

/// Runs modular Tier-2 network & endpoint diagnostics using an injectable [`NetPostureTransport`].
pub fn collect_net_posture_with_transport<T: NetPostureTransport>(
    node_id: &str,
    cfg: &NetPostureConfig,
    transport: &T,
) -> NetPostureReport {
    let _ = enter_idle_nice_19();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let net_bytes = AtomicU64::new(0);
    let mut gated_probes = cfg.gated_probes.clone();

    let reddit_anon = if cfg.probe_reddit {
        let v4 = cfg.probe_ipv4.then(|| {
            let obs = transport.http_get(
                &cfg.reddit_url,
                IpFamily::Ipv4,
                cfg.http_timeout_ms,
                &net_bytes,
            );
            let verdict = classify_reddit_anon_http(&obs);
            let badge = verdict.badge();
            build_http_family_probe(
                IpFamily::Ipv4,
                "net_posture.reddit_anon.v1",
                &obs,
                verdict,
                badge,
            )
        });
        let v6 = cfg.probe_ipv6.then(|| {
            let obs = transport.http_get(
                &cfg.reddit_url,
                IpFamily::Ipv6,
                cfg.http_timeout_ms,
                &net_bytes,
            );
            let verdict = classify_reddit_anon_http(&obs);
            let badge = verdict.badge();
            build_http_family_probe(
                IpFamily::Ipv6,
                "net_posture.reddit_anon.v1",
                &obs,
                verdict,
                badge,
            )
        });
        Some(synthesize_reddit_dual_stack(v4, v6))
    } else {
        None
    };

    let gemini_api = if cfg.probe_gemini {
        let v4 = cfg.probe_ipv4.then(|| {
            let obs = transport.http_get(
                &cfg.gemini_url,
                IpFamily::Ipv4,
                cfg.http_timeout_ms,
                &net_bytes,
            );
            let verdict = classify_gemini_api_http(&obs);
            let badge = verdict.badge();
            build_http_family_probe(
                IpFamily::Ipv4,
                "net_posture.gemini_api.v1",
                &obs,
                verdict,
                badge,
            )
        });
        let v6 = cfg.probe_ipv6.then(|| {
            let obs = transport.http_get(
                &cfg.gemini_url,
                IpFamily::Ipv6,
                cfg.http_timeout_ms,
                &net_bytes,
            );
            let verdict = classify_gemini_api_http(&obs);
            let badge = verdict.badge();
            build_http_family_probe(
                IpFamily::Ipv6,
                "net_posture.gemini_api.v1",
                &obs,
                verdict,
                badge,
            )
        });
        Some(synthesize_gemini_dual_stack(v4, v6))
    } else {
        None
    };

    let (openai_api, chatgpt_codex, anthropic_api) = if cfg.probe_ai_apis {
        (
            Some(probe_ai_target_dual_stack(
                "openai_api",
                "api.openai.com",
                &cfg.openai_url,
                cfg,
                transport,
                &net_bytes,
                classify_openai_api_http,
            )),
            Some(probe_ai_target_dual_stack(
                "chatgpt_codex",
                "chatgpt.com",
                &cfg.chatgpt_codex_url,
                cfg,
                transport,
                &net_bytes,
                classify_chatgpt_codex_http,
            )),
            Some(probe_ai_target_dual_stack(
                "anthropic_api",
                "api.anthropic.com",
                &cfg.anthropic_url,
                cfg,
                transport,
                &net_bytes,
                classify_anthropic_api_http,
            )),
        )
    } else {
        (None, None, None)
    };

    let youtube_innertube = if cfg.probe_youtube {
        let payload = serde_json::json!({
            "videoId": cfg.youtube_video_id,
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
        let v4 = cfg.probe_ipv4.then(|| {
            let obs = transport.http_post_json(
                &cfg.youtube_url,
                &payload,
                IpFamily::Ipv4,
                cfg.http_timeout_ms,
                &net_bytes,
            );
            let verdict = classify_youtube_innertube_http(&obs);
            let badge = verdict.badge();
            build_http_family_probe(
                IpFamily::Ipv4,
                "net_posture.youtube_innertube.v1",
                &obs,
                verdict,
                badge,
            )
        });
        let v6 = cfg.probe_ipv6.then(|| {
            let obs = transport.http_post_json(
                &cfg.youtube_url,
                &payload,
                IpFamily::Ipv6,
                cfg.http_timeout_ms,
                &net_bytes,
            );
            let verdict = classify_youtube_innertube_http(&obs);
            let badge = verdict.badge();
            build_http_family_probe(
                IpFamily::Ipv6,
                "net_posture.youtube_innertube.v1",
                &obs,
                verdict,
                badge,
            )
        });
        Some(synthesize_youtube_dual_stack(v4, v6))
    } else {
        None
    };

    let http3_quic_targets = if cfg.probe_http3 {
        cfg.http3_targets
            .iter()
            .map(|(ep_id, netloc)| {
                probe_http3_target_dual_stack(ep_id, netloc, cfg, transport, &net_bytes)
            })
            .collect()
    } else {
        Vec::new()
    };

    let mut cn_return_routes = Vec::new();
    if cfg.probe_cn_routes {
        if !cfg.probe_ipv4 {
            gated_probes.push("cn_return_routes: not_run (family_excluded: ipv6_only)".to_string());
            for (carrier, label, _target) in &cfg.cn_anchors {
                cn_return_routes.push(CnCarrierRouteProbe {
                    carrier: *carrier,
                    target_label: label.clone(),
                    execution_status: Some("not_run: family_excluded".to_string()),
                    hops: Vec::new(),
                    verdict: baric_core::TriState::unsupported(
                        "not_run: family_excluded (ipv6_only)",
                    ),
                });
            }
        } else {
            for (carrier, label, target) in &cfg.cn_anchors {
                let hops = transport.trace_cn_ipv4(
                    *target,
                    cfg.max_ttl,
                    cfg.route_hop_timeout_ms,
                    &net_bytes,
                );
                let verdict = classify_cn_return_hops(*carrier, &hops);
                cn_return_routes.push(CnCarrierRouteProbe {
                    carrier: *carrier,
                    target_label: label.clone(),
                    execution_status: Some("executed_ipv4".to_string()),
                    hops,
                    verdict,
                });
            }
        }
    }

    NetPostureReport {
        schema_version: NetPostureReport::SCHEMA_VERSION.to_string(),
        node_id: node_id.to_string(),
        captured_at_unix: now,
        reddit_anon,
        gemini_api,
        openai_api,
        chatgpt_codex,
        anthropic_api,
        youtube_innertube,
        http3_quic_targets,
        cn_return_routes,
        active_feature_flags: cfg.active_feature_flags.clone(),
        gated_probes,
        outbound_net_bytes_est: net_bytes.load(Ordering::Acquire),
    }
}

/// Runs the requested modular Tier-2 network & endpoint diagnostics on the live Linux host.
pub fn collect_net_posture(node_id: &str, cfg: &NetPostureConfig) -> NetPostureReport {
    collect_net_posture_with_transport(node_id, cfg, &LiveNetPostureTransport)
}
