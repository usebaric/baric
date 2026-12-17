use crate::EvidenceReport;
use crate::inventory::{
    CgroupGeneration, CpuInventory, CpuIsaFlags, HostInventory, MediaAcceleratorInventory,
    MemoryInventory, NetworkPosture, OsPosture, VirtDetectionEvidence, VirtKind,
};
use crate::telemetry::{
    BalloonAndVmstatTelemetry, CgroupV2Telemetry, CpuAndThermalTelemetry, PressureTelemetry,
    PsiTelemetry,
};
use crate::tristate::TriState;
use serde::{Deserialize, Serialize};
use serde_json::Value;

pub const YABS_COMPAT_SCHEMA_VERSION: &str = "baric.yabs_compat.v1";

pub const YABS_UNMEASURED_BARIC_GATES: &[&str] = &[
    "tx_storage.fdatasync_4k (4K QD1 synchronous WAL commit p99 latency)",
    "tx_storage.read_under_write_4k_qd1 (neighbor write-contention tail amplification)",
    "telemetry.psi & cpu_steal_pct (Linux kernel PSI & hypervisor %st)",
    "telemetry.cgroup (container cgroup v2 cpu.max & memory.max ceilings)",
    "inventory.mounts.avail_bytes (free persistent disk capacity; YABS reports total disk only)",
    "track_a.runtime_sandbox (Landlock ABI, unprivileged CLONE_NEWUSER, x86-64-v2/v3 CPUID)",
    "track_b.vfs_meta & bundler_burst (small-file metadata IOPS & futex straggler barrier)",
    "track_c.edge_transport (HTTP/3 QUIC UDP rmem_max/wmem_max & zero-copy sendfile)",
];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct YabsGeekbenchRunV1 {
    pub version: u8,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub single: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub multi: Option<u32>,
    /// Strictly validated public `https://browser.geekbench.com/v<4..7>/cpu/<id>` URL
    /// with `/claim` suffixes, query tokens, and fragments stripped.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_url: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct YabsFioBlockPointV1 {
    pub block_size: String,
    pub read_kib_s: u64,
    pub write_kib_s: u64,
    pub total_rw_kib_s: u64,
    pub read_iops: u64,
    pub write_iops: u64,
    pub total_rw_iops: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct YabsIperfTargetV1 {
    pub mode: String,
    pub provider: String,
    pub location: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub send_mbps: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recv_mbps: Option<f64>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct YabsCompatSummaryV1 {
    pub schema_version: String,
    pub yabs_version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub captured_time_raw: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runtime_elapsed_secs: Option<u64>,
    /// Total filesystem capacity reported by YABS `df -k` (`mem.disk` converted to bytes).
    /// Explicitly distinct from `avail_bytes` free space, which YABS does not measure.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disk_total_bytes: Option<u64>,
    /// Coarse ASN identifier (`AS<digits>` only; free-text ISP/org/city fields are dropped for PII safety).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub asn_code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub country_code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub region_code: Option<String>,
    #[serde(default)]
    pub fio_iodepth64: Vec<YabsFioBlockPointV1>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fio_4k_rw_iops: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fio_1m_rw_mib_s: Option<f64>,
    #[serde(default)]
    pub fio_iops_qos_flatline_suspected: bool,
    #[serde(default)]
    pub geekbench: Vec<YabsGeekbenchRunV1>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peak_iperf_send_mbps: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peak_iperf_recv_mbps: Option<f64>,
    #[serde(default)]
    pub iperf_targets: Vec<YabsIperfTargetV1>,
    pub unmeasured_baric_gates: Vec<String>,
}

fn scrub_user_paths(input: &str) -> String {
    let mut current = input.to_string();
    for root_dir in ["home", "Users"] {
        let mut out = String::with_capacity(current.len());
        let mut rest = current.as_str();
        while let Some(slash_pos) = rest.find('/') {
            let after_first_slash = &rest[slash_pos + 1..];
            if let Some(after_root) = after_first_slash.strip_prefix(root_dir)
                && let Some(after_second_slash) = after_root.strip_prefix('/')
            {
                let prefix_end = slash_pos + 1 + root_dir.len() + 1;
                out.push_str(&rest[..prefix_end]);
                let end = after_second_slash
                    .find(|c: char| {
                        c == '/'
                            || c.is_whitespace()
                            || matches!(
                                c,
                                '\\' | '\''
                                    | '"'
                                    | '<'
                                    | '>'
                                    | '`'
                                    | ')'
                                    | ']'
                                    | '}'
                                    | ';'
                                    | ','
                                    | '|'
                            )
                    })
                    .unwrap_or(after_second_slash.len());
                let username = &after_second_slash[..end];
                if username.is_empty() || username == "[REDACTED-USER]" {
                    out.push_str(username);
                } else {
                    out.push_str("[REDACTED-USER]");
                }
                rest = &after_second_slash[end..];
            } else {
                out.push_str(&rest[..slash_pos + 1]);
                rest = after_first_slash;
            }
        }
        out.push_str(rest);
        current = out;
    }
    current
}

fn is_ipv4_literal(token: &str) -> bool {
    let parts: Vec<&str> = token.split('.').collect();
    parts.len() == 4
        && parts
            .iter()
            .all(|p| !p.is_empty() && p.parse::<u8>().is_ok())
}

fn scrub_ipv4_literals(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i].is_ascii_digit() {
            let start = i;
            while i < bytes.len() && (bytes[i].is_ascii_digit() || bytes[i] == b'.') {
                i += 1;
            }
            let raw_span = &input[start..i];
            let trimmed = raw_span.trim_end_matches('.');
            let trailing_dots = &raw_span[trimmed.len()..];
            if is_ipv4_literal(trimmed) {
                out.push_str("[REDACTED-IP]");
                out.push_str(trailing_dots);
            } else {
                out.push_str(raw_span);
            }
        } else {
            let ch = input[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    out
}

fn is_ipv6_literal(token: &str) -> bool {
    let colon_count = token.bytes().filter(|&b| b == b':').count();
    if colon_count < 2 {
        return false;
    }
    if !token.bytes().any(|b| b.is_ascii_hexdigit()) {
        return false;
    }
    token
        .split(':')
        .all(|seg| seg.is_empty() || (seg.len() <= 4 && seg.bytes().all(|b| b.is_ascii_hexdigit())))
}

fn scrub_ipv6_literals(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i].is_ascii_hexdigit() || bytes[i] == b':' {
            let start = i;
            while i < bytes.len() && (bytes[i].is_ascii_hexdigit() || bytes[i] == b':') {
                i += 1;
            }
            let span = &input[start..i];
            if is_ipv6_literal(span) {
                out.push_str("[REDACTED-IPV6]");
            } else {
                out.push_str(span);
            }
        } else {
            let ch = input[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    out
}

fn is_email_local_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'%' | b'+' | b'-')
}

fn is_email_domain_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-')
}

fn scrub_email_literals(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut cursor = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'@' {
            let mut l = i;
            while l > cursor && is_email_local_byte(bytes[l - 1]) {
                l -= 1;
            }
            let mut r = i + 1;
            while r < bytes.len() && is_email_domain_byte(bytes[r]) {
                r += 1;
            }
            let domain_raw = &input[i + 1..r];
            let domain = domain_raw.trim_end_matches(['.', '-']);
            let r_eff = i + 1 + domain.len();
            let local = &input[l..i];
            let valid_domain = domain.contains('.')
                && !domain.starts_with('.')
                && !domain.starts_with('-')
                && domain.split('.').all(|part| !part.is_empty())
                && domain.rsplit('.').next().is_some_and(|tld| {
                    tld.len() >= 2 && tld.bytes().all(|b| b.is_ascii_alphabetic())
                })
                && bytes.get(r_eff) != Some(&b':');
            if !local.is_empty() && valid_domain {
                out.push_str(&input[cursor..l]);
                out.push_str("[REDACTED-EMAIL]");
                cursor = r_eff;
                i = r_eff;
                continue;
            }
        }
        i += 1;
    }
    out.push_str(&input[cursor..]);
    out
}

fn is_url_tail_byte(b: u8) -> bool {
    !(b.is_ascii_whitespace()
        || matches!(
            b,
            b'"' | b'\'' | b'<' | b'>' | b'\\' | b'`' | b')' | b']' | b'}' | b';' | b',' | b'|'
        ))
}

/// Strips `?query` / `#fragment` suffixes from `http(s)://` URLs so bearer tokens,
/// presigned URL signatures, and tracking parameters never leave public text.
fn scrub_url_query_fragments(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut cursor = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        let scheme_len = if bytes[i..].starts_with(b"https://") {
            Some(8)
        } else if bytes[i..].starts_with(b"http://") {
            Some(7)
        } else {
            None
        };
        if let Some(prefix) = scheme_len {
            i += prefix;
            while i < bytes.len()
                && is_url_tail_byte(bytes[i])
                && bytes[i] != b'?'
                && bytes[i] != b'#'
            {
                i += 1;
            }
            let keep_end = i;
            while i < bytes.len() && is_url_tail_byte(bytes[i]) {
                i += 1;
            }
            out.push_str(&input[cursor..keep_end]);
            cursor = i;
        } else {
            i += 1;
        }
    }
    out.push_str(&input[cursor..]);
    out
}

/// Scrubs serial-like opaque tokens: runs of >=10 ASCII uppercase letters/digits containing
/// at least one letter and one digit (disk/NVMe serials, WWNs, activation keys, opaque IDs)
/// that carry no diagnostic value in public text. Lowercase/mixed-case hex digests
/// (fnv1a64, SHA-256) are untouched so public receipts stay independently verifiable.
fn scrub_serial_like_tokens(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i].is_ascii_alphanumeric() {
            let start = i;
            while i < bytes.len() && bytes[i].is_ascii_alphanumeric() {
                i += 1;
            }
            let tok = &input[start..i];
            if tok.len() >= 10
                && !tok.bytes().any(|b| b.is_ascii_lowercase())
                && tok.bytes().any(|b| b.is_ascii_uppercase())
                && tok.bytes().any(|b| b.is_ascii_digit())
            {
                out.push_str("[REDACTED-TOKEN]");
            } else {
                out.push_str(tok);
            }
        } else {
            let ch = input[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    out
}

/// Pure Zero-IO PII/IP/path/email redactor used on untrusted YABS string fields.
pub fn redact_yabs_public_text(raw: &str) -> String {
    let u = scrub_url_query_fragments(raw);
    let t = scrub_serial_like_tokens(&u);
    let p = scrub_user_paths(&t);
    let e = scrub_email_literals(&p);
    let v4 = scrub_ipv4_literals(&e);
    scrub_ipv6_literals(&v4)
}

/// Validates and normalizes a Geekbench result URL strictly to its public read-only receipt
/// (`https://browser.geekbench.com/v<4..7>/cpu/<id>` or `/geekbench<4..7>/<id>`),
/// stripping `/claim` secret paths, query strings, and non-Geekbench URLs.
pub fn sanitize_geekbench_public_url(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    let rest = trimmed
        .strip_prefix("https://browser.geekbench.com/")
        .or_else(|| trimmed.strip_prefix("http://browser.geekbench.com/"))?;
    let path_only = rest
        .split(['?', '#'])
        .next()
        .unwrap_or("")
        .trim_matches('/');
    let without_claim = match path_only.split_once("/claim") {
        Some((prefix, _)) => prefix.trim_matches('/'),
        None => path_only,
    };
    let segs: Vec<&str> = without_claim.split('/').collect();
    match segs.as_slice() {
        [ver, "cpu", id]
            if matches!(*ver, "v4" | "v5" | "v6" | "v7")
                && !id.is_empty()
                && id.len() <= 12
                && id.bytes().all(|b| b.is_ascii_digit()) =>
        {
            Some(format!("https://browser.geekbench.com/{ver}/cpu/{id}"))
        }
        [gb_ver, id]
            if matches!(
                *gb_ver,
                "geekbench4" | "geekbench5" | "geekbench6" | "geekbench7"
            ) && !id.is_empty()
                && id.len() <= 12
                && id.bytes().all(|b| b.is_ascii_digit()) =>
        {
            Some(format!("https://browser.geekbench.com/{gb_ver}/{id}"))
        }
        _ => None,
    }
}

fn extract_coarse_asn_code(raw: &str) -> Option<String> {
    for tok in raw.split(|c: char| !c.is_ascii_alphanumeric()) {
        if tok.len() >= 3
            && tok.len() <= 12
            && tok[..2].eq_ignore_ascii_case("as")
            && tok[2..].bytes().all(|b| b.is_ascii_digit())
        {
            return Some(format!("AS{}", &tok[2..]));
        }
    }
    None
}

fn sanitize_coarse_geo_code(raw: &str, max_len: usize) -> Option<String> {
    let cleaned = redact_yabs_public_text(raw.trim());
    if cleaned.is_empty() || cleaned.contains("[REDACTED") {
        return None;
    }
    let filtered: String = cleaned
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, ' ' | '-' | '_'))
        .take(max_len)
        .collect();
    let trimmed = filtered.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

/// Parses YABS `"YYYYMMDD-HHMMSS"` UTC timestamp deterministically without OS clock or tz dependencies.
pub fn parse_yabs_timestamp_utc(raw: &str) -> Option<u64> {
    let trimmed = raw.trim();
    let core = trimmed.split_whitespace().next()?;
    let (date_part, time_part) = core.split_once('-')?;
    if date_part.len() != 8
        || time_part.len() < 6
        || !date_part.bytes().all(|b| b.is_ascii_digit())
        || !time_part.as_bytes()[..6].iter().all(u8::is_ascii_digit)
    {
        return None;
    }
    let year: i64 = date_part[0..4].parse().ok()?;
    let month: u32 = date_part[4..6].parse().ok()?;
    let day: u32 = date_part[6..8].parse().ok()?;
    let hour: u64 = time_part[0..2].parse().ok()?;
    let min: u64 = time_part[2..4].parse().ok()?;
    let sec: u64 = time_part[4..6].parse().ok()?;

    if !(1970..=2100).contains(&year)
        || !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || hour > 23
        || min > 59
        || sec > 60
    {
        return None;
    }

    // Howard Hinnant civil-from-epoch days formula
    let y = year - if month <= 2 { 1 } else { 0 };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u32;
    let m_adj = if month > 2 { month - 3 } else { month + 9 };
    let doy = (153 * m_adj + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + (doe as i64) - 719_468;
    if days < 0 {
        return None;
    }
    Some((days as u64) * 86_400 + hour * 3_600 + min * 60 + sec.min(59))
}

fn parse_json_f64(val: Option<&Value>) -> Option<f64> {
    match val? {
        Value::Number(n) => n.as_f64().filter(|x| x.is_finite()),
        Value::String(s) => s.trim().parse::<f64>().ok().filter(|x| x.is_finite()),
        _ => None,
    }
}

fn parse_json_u64(val: Option<&Value>) -> Option<u64> {
    let f = parse_json_f64(val)?;
    if f < 0.0 {
        None
    } else {
        Some(f.round() as u64)
    }
}

fn normalize_yabs_arch(raw: &str) -> String {
    match raw.trim().to_ascii_lowercase().as_str() {
        "x64" | "x86_64" | "amd64" => "x86_64".to_string(),
        "aarch64" | "arm64" => "aarch64".to_string(),
        "x86" | "i686" | "i386" => "x86".to_string(),
        "arm" | "armv7l" | "armhf" => "armv7l".to_string(),
        "riscv64" => "riscv64".to_string(),
        "" => "unknown".to_string(),
        other => redact_yabs_public_text(other),
    }
}

fn map_yabs_virt_kind(raw: Option<&str>) -> VirtKind {
    let Some(vm) = raw else {
        return VirtKind::Unknown;
    };
    match vm.trim().to_ascii_lowercase().as_str() {
        "kvm" | "qemu" | "bochs" => VirtKind::Kvm,
        "vmware" => VirtKind::Vmware,
        "xen" => VirtKind::Xen,
        "microsoft" | "hyperv" | "hyper-v" | "hyper_v" => VirtKind::HyperV,
        "lxc" | "lxc-libvirt" | "systemd-nspawn" | "docker" | "podman" | "container"
        | "container-other" => VirtKind::Lxc,
        "openvz" | "open_vz" => VirtKind::OpenVz,
        "vds" => VirtKind::Vds,
        "none" | "dedicated" | "bare_metal" | "dedicated_bare_metal" => {
            VirtKind::DedicatedBareMetal
        }
        _ => VirtKind::Unknown,
    }
}

fn parse_cpu_freq_mhz(val: Option<&Value>) -> Option<f32> {
    let v = val?;
    if let Some(n) = v.as_f64()
        && n.is_finite()
        && n > 0.0
    {
        return Some(n as f32);
    }
    let s = v.as_str()?.trim();
    if s.is_empty() {
        return None;
    }
    let lower = s.to_ascii_lowercase();
    let num_part: String = lower
        .chars()
        .take_while(|c| c.is_ascii_digit() || *c == '.')
        .collect();
    let parsed: f32 = num_part.parse().ok()?;
    if !parsed.is_finite() || parsed <= 0.0 {
        return None;
    }
    if lower.contains("ghz") {
        Some(parsed * 1000.0)
    } else {
        Some(parsed)
    }
}

/// Converts YABS `mem` values to KiB. Note from YABS Wiki Glossary: `"KB"` in `yabs.sh`
/// is populated from `free -k` and `df -k` (binary KiB).
fn size_unit_to_kib_factor(unit: Option<&str>) -> f64 {
    match unit.unwrap_or("KB").trim().to_ascii_uppercase().as_str() {
        "B" | "BYTES" => 1.0 / 1024.0,
        "KB" | "KIB" | "K" => 1.0,
        "MB" | "MIB" | "M" => 1024.0,
        "GB" | "GIB" | "G" => 1024.0 * 1024.0,
        "TB" | "TIB" | "T" => 1024.0 * 1024.0 * 1024.0,
        _ => 1.0,
    }
}

/// Converts YABS `fio` `speed_units` (`"KBps"` from `fio --minimal` KiB/s) to KiB/s.
fn fio_speed_unit_to_kib_s_factor(unit: Option<&str>) -> f64 {
    match unit.unwrap_or("KBps").trim().to_ascii_uppercase().as_str() {
        "BPS" | "B/S" => 1.0 / 1024.0,
        "KBPS" | "KIB/S" | "KB/S" | "KIBPS" => 1.0,
        "MBPS" | "MIB/S" | "MB/S" | "MIBPS" => 1024.0,
        "GBPS" | "GIB/S" | "GB/S" | "GIBPS" => 1024.0 * 1024.0,
        _ => 1.0,
    }
}

/// Parses YABS `iperf` throughput strings such as `"1.02 Gbits/sec"`, `"658 Mbits/sec"`,
/// `"420 Kbits/sec"`, or `"busy"` into `Option<f64>` Mbps.
pub fn parse_yabs_iperf_mbps(raw: Option<&Value>) -> Option<f64> {
    let v = raw?;
    if let Some(n) = v.as_f64()
        && n.is_finite()
        && n > 0.0
    {
        return Some(n);
    }
    let s = v.as_str()?.trim();
    if s.is_empty() {
        return None;
    }
    let lower = s.to_ascii_lowercase();
    if lower.contains("busy") || lower.contains("err") || lower == "n/a" {
        return None;
    }
    let first_tok = lower.split_whitespace().next()?;
    let val: f64 = first_tok.parse().ok()?;
    if !val.is_finite() || val <= 0.0 {
        return None;
    }
    let mult = if lower.contains("gbit") || lower.contains("gbps") {
        1000.0
    } else if lower.contains("kbit") || lower.contains("kbps") {
        0.001
    } else if lower.contains("tbit") || lower.contains("tbps") {
        1_000_000.0
    } else {
        1.0
    };
    Some(((val * mult) * 100.0).round() / 100.0)
}

fn sanitize_safe_node_id(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 96 || trimmed.contains("..") {
        return None;
    }
    if trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'-'))
    {
        let redacted = redact_yabs_public_text(trimmed);
        if redacted.contains('[') {
            None
        } else {
            Some(redacted)
        }
    } else {
        None
    }
}

/// Parses a raw YABS JSON `serde_json::Value` (`v2022`..`v2026+`) into a PII-sanitized
/// `YabsCompatSummaryV1` and a partial `EvidenceReport` that strictly preserves `TriState::Unknown`
/// for unmeasured kernel pressure, steal, cgroup, sandbox, and `QD1 fdatasync` gates.
pub fn translate_yabs_value(
    root: &Value,
    node_id_override: Option<&str>,
    fallback_now_unix: u64,
) -> Result<(EvidenceReport, YabsCompatSummaryV1), String> {
    let obj = root
        .as_object()
        .ok_or_else(|| "Invalid YABS payload: expected top-level JSON object".to_string())?;

    if let Some(sv) = obj.get("schema_version").and_then(Value::as_str) {
        return Err(format!(
            "Invalid YABS payload: received Baric '{sv}' artifact instead of YABS JSON"
        ));
    }

    let has_yabs_ver = obj
        .get("version")
        .and_then(Value::as_str)
        .is_some_and(|v| v.trim().starts_with('v') || v.trim().starts_with("20"));
    let section_hits = ["os", "cpu", "mem", "fio", "iperf", "geekbench"]
        .iter()
        .filter(|&&k| obj.contains_key(k))
        .count();
    if !has_yabs_ver && section_hits < 2 {
        return Err(
            "Invalid YABS payload: missing YABS 'version' and hardware/benchmark sections ('os', 'cpu', 'mem', 'fio', 'geekbench')"
                .to_string(),
        );
    }

    let yabs_version = obj
        .get("version")
        .and_then(Value::as_str)
        .map(|s| redact_yabs_public_text(s.trim()))
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "v2022+".to_string());

    let captured_time_raw = obj
        .get("time")
        .and_then(Value::as_str)
        .map(|s| redact_yabs_public_text(s.trim()))
        .filter(|s| !s.is_empty());
    let runtime_obj = obj.get("runtime").and_then(Value::as_object);
    let runtime_epoch = runtime_obj
        .and_then(|rt| parse_json_u64(rt.get("start")).or_else(|| parse_json_u64(rt.get("end"))))
        .filter(|&ep| (946_684_800..=4_102_444_800).contains(&ep));
    let runtime_elapsed_secs = runtime_obj
        .and_then(|rt| parse_json_u64(rt.get("elapsed")))
        .filter(|&el| el <= 86_400 * 7);
    let generated_at_unix = runtime_epoch
        .or_else(|| {
            captured_time_raw
                .as_deref()
                .and_then(parse_yabs_timestamp_utc)
        })
        .unwrap_or(fallback_now_unix);

    // 1. OS & Virtualization
    let os_obj = obj.get("os").and_then(Value::as_object);
    let arch = normalize_yabs_arch(
        os_obj
            .and_then(|o| o.get("arch"))
            .and_then(Value::as_str)
            .unwrap_or(""),
    );
    let distro = os_obj
        .and_then(|o| o.get("distro"))
        .and_then(Value::as_str)
        .map(|s| redact_yabs_public_text(s.trim()))
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "Linux (YABS Unreported Distro)".to_string());
    let kernel = os_obj
        .and_then(|o| o.get("kernel"))
        .and_then(Value::as_str)
        .map(|s| redact_yabs_public_text(s.trim()))
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "Linux (YABS Unreported Kernel)".to_string());
    let uptime_secs = match parse_json_u64(os_obj.and_then(|o| o.get("uptime"))) {
        Some(u) => TriState::observed(u),
        None => TriState::unknown("os.uptime absent in YABS JSON"),
    };
    let vm_raw = os_obj.and_then(|o| o.get("vm")).and_then(Value::as_str);
    let virt_kind = map_yabs_virt_kind(vm_raw);

    // 2. Network dual-stack booleans & PII-scrubbed coarse ASN/region
    let net_obj = obj.get("net").and_then(Value::as_object);
    let mut ipv4_present = net_obj
        .and_then(|n| n.get("ipv4"))
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let mut ipv6_present = net_obj
        .and_then(|n| n.get("ipv6"))
        .and_then(Value::as_bool)
        .unwrap_or(false);

    let ip_info = obj.get("ip_info").and_then(Value::as_object);
    if net_obj.is_none()
        && let Some(proto) = ip_info
            .and_then(|i| i.get("protocol"))
            .and_then(Value::as_str)
    {
        if proto.eq_ignore_ascii_case("ipv4") {
            ipv4_present = true;
        } else if proto.eq_ignore_ascii_case("ipv6") {
            ipv6_present = true;
        }
    }
    let asn_code = ip_info
        .and_then(|i| i.get("asn"))
        .and_then(Value::as_str)
        .and_then(extract_coarse_asn_code);
    let country_code = ip_info
        .and_then(|i| i.get("country"))
        .and_then(Value::as_str)
        .and_then(|s| sanitize_coarse_geo_code(s, 48));
    let region_code = ip_info
        .and_then(|i| i.get("region_code").or_else(|| i.get("region")))
        .and_then(Value::as_str)
        .and_then(|s| sanitize_coarse_geo_code(s, 24));

    // 3. CPU model, core count & partial ISA (`aes` + `virt` only; never fabricate AVX2 / x86-64-v2/v3)
    let cpu_obj = obj.get("cpu").and_then(Value::as_object);
    let cpu_model = cpu_obj
        .and_then(|c| c.get("model"))
        .and_then(Value::as_str)
        .map(|s| redact_yabs_public_text(s.trim()))
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| {
            if arch == "aarch64" {
                "ARM64 Processor (YABS)".to_string()
            } else {
                "Unknown CPU (YABS)".to_string()
            }
        });
    let logical_cores = parse_json_u64(cpu_obj.and_then(|c| c.get("cores")))
        .map(|n| n as usize)
        .unwrap_or(0);
    let cpuinfo_mhz = parse_cpu_freq_mhz(cpu_obj.and_then(|c| c.get("freq")));
    let aes_opt = cpu_obj.and_then(|c| c.get("aes")).and_then(Value::as_bool);
    let virt_opt = cpu_obj.and_then(|c| c.get("virt")).and_then(Value::as_bool);

    let vendor_id = {
        let low = cpu_model.to_ascii_lowercase();
        if low.contains("amd") || low.contains("epyc") || low.contains("ryzen") {
            "AuthenticAMD".to_string()
        } else if low.contains("intel") || low.contains("xeon") || low.contains("core") {
            "GenuineIntel".to_string()
        } else if arch == "aarch64" || arch == "armv7l" {
            "ARM".to_string()
        } else {
            "unknown".to_string()
        }
    };

    let isa_flags = CpuIsaFlags {
        aes_ni: aes_opt.unwrap_or(false),
        nested_virt_vmx_svm: virt_opt.unwrap_or(false),
        neon: arch == "aarch64", // ARMv8-A AArch64 mandates ASIMD/NEON baseline
        hw_aes_only_captured: aes_opt.is_some(),
        partial_external_isa: true,
        x86_abi_flags_captured: false,
        ..Default::default()
    };

    // 4. Memory & Total Disk (`mem.disk` is total capacity, NOT free `avail_bytes`!)
    let mem_obj = obj.get("mem").and_then(Value::as_object);
    let kib_factor = size_unit_to_kib_factor(
        mem_obj
            .and_then(|m| m.get("size_units"))
            .and_then(Value::as_str),
    );
    let ram_kib_opt = parse_json_f64(mem_obj.and_then(|m| m.get("ram")))
        .filter(|&v| v > 0.0)
        .map(|v| (v * kib_factor).round() as u64);
    let swap_kib_opt = parse_json_f64(mem_obj.and_then(|m| m.get("swap")))
        .filter(|&v| v >= 0.0)
        .map(|v| (v * kib_factor).round() as u64);
    let disk_total_bytes = parse_json_f64(mem_obj.and_then(|m| m.get("disk")))
        .filter(|&v| v > 0.0)
        .map(|v| ((v * kib_factor) * 1024.0).round() as u64);

    // 5. FIO (`iodepth=64` 50/50 randrw; never mapped to `tx_storage` QD1 `fdatasync`)
    let mut fio_points = Vec::new();
    let mut default_fio_factor = 1.0f64;
    let fio_items_slice: Option<&[Value]> = match obj.get("fio") {
        Some(Value::Array(arr)) => Some(arr.as_slice()),
        Some(Value::Object(map)) => {
            if let Some(u) = map
                .get("speed_units")
                .or_else(|| map.get("speed_unit"))
                .and_then(Value::as_str)
            {
                default_fio_factor = fio_speed_unit_to_kib_s_factor(Some(u));
            }
            map.get("results")
                .and_then(Value::as_array)
                .map(Vec::as_slice)
        }
        _ => None,
    };

    if let Some(items) = fio_items_slice {
        for item in items {
            let Some(m) = item.as_object() else {
                continue;
            };
            if let Some(u) = m
                .get("speed_units")
                .or_else(|| m.get("speed_unit"))
                .and_then(Value::as_str)
            {
                default_fio_factor = fio_speed_unit_to_kib_s_factor(Some(u));
            }
            let Some(bs_raw) = m.get("bs").and_then(Value::as_str) else {
                continue;
            };
            let bs = bs_raw.trim().to_ascii_lowercase();
            if bs.is_empty() {
                continue;
            }
            let row_factor = m
                .get("speed_units")
                .or_else(|| m.get("speed_unit"))
                .and_then(Value::as_str)
                .map(|u| fio_speed_unit_to_kib_s_factor(Some(u)))
                .unwrap_or(default_fio_factor);

            let read_kib_s = parse_json_f64(m.get("speed_r"))
                .map(|v| (v * row_factor).round() as u64)
                .unwrap_or(0);
            let write_kib_s = parse_json_f64(m.get("speed_w"))
                .map(|v| (v * row_factor).round() as u64)
                .unwrap_or(0);
            let total_rw_kib_s = parse_json_f64(m.get("speed_rw"))
                .map(|v| (v * row_factor).round() as u64)
                .unwrap_or_else(|| read_kib_s.saturating_add(write_kib_s));
            let read_iops = parse_json_u64(m.get("iops_r")).unwrap_or(0);
            let write_iops = parse_json_u64(m.get("iops_w")).unwrap_or(0);
            let total_rw_iops = parse_json_u64(m.get("iops_rw"))
                .unwrap_or_else(|| read_iops.saturating_add(write_iops));

            fio_points.push(YabsFioBlockPointV1 {
                block_size: bs,
                read_kib_s,
                write_kib_s,
                total_rw_kib_s,
                read_iops,
                write_iops,
                total_rw_iops,
            });
        }
    }

    let fio_4k_rw_iops = fio_points
        .iter()
        .find(|p| p.block_size == "4k")
        .map(|p| p.total_rw_iops)
        .filter(|&v| v > 0);
    let fio_64k_rw_iops = fio_points
        .iter()
        .find(|p| p.block_size == "64k")
        .map(|p| p.total_rw_iops)
        .filter(|&v| v > 0);
    let fio_1m_rw_mib_s = fio_points
        .iter()
        .find(|p| p.block_size == "1m")
        .or_else(|| fio_points.iter().find(|p| p.block_size == "512k"))
        .filter(|p| p.total_rw_kib_s > 0)
        .map(|p| ((p.total_rw_kib_s as f64 / 1024.0) * 10.0).round() / 10.0);

    // Cloud-disk flatline IOPS QoS cap heuristic: 4k and 64k total IOPS flatline within 12%
    // at <= 30,000 total IOPS (avoiding false positives on 5+ GB/s local PCIe 4.0/5.0 NVMe).
    let fio_iops_qos_flatline_suspected = match (fio_4k_rw_iops, fio_64k_rw_iops) {
        (Some(i4), Some(i64)) if (100..=30_000).contains(&i4) => {
            let r4 = i4 as f64;
            let r64 = i64 as f64;
            r64 >= r4 * 0.88 && r64 <= r4 * 1.12
        }
        _ => false,
    };

    // 6. Geekbench 4 / 5 / 6 / 7 runs (absent or empty on `--nya`, `-g`, IPv6-only, RISC-V)
    let mut geekbench = Vec::new();
    if let Some(gb_arr) = obj.get("geekbench").and_then(Value::as_array) {
        for item in gb_arr {
            let Some(m) = item.as_object() else {
                continue;
            };
            let Some(ver_u64) = parse_json_u64(m.get("version")) else {
                continue;
            };
            if !(4..=9).contains(&ver_u64) {
                continue;
            }
            let single = parse_json_u64(m.get("single"))
                .filter(|&s| s > 0 && s <= 1_000_000)
                .map(|s| s as u32);
            let multi = parse_json_u64(m.get("multi"))
                .filter(|&s| s > 0 && s <= 10_000_000)
                .map(|s| s as u32);
            let public_url = m
                .get("url")
                .and_then(Value::as_str)
                .and_then(sanitize_geekbench_public_url);
            if single.is_some() || multi.is_some() || public_url.is_some() {
                geekbench.push(YabsGeekbenchRunV1 {
                    version: ver_u64 as u8,
                    single,
                    multi,
                    public_url,
                });
            }
        }
    }

    // 7. iperf3 targets
    let mut iperf_targets = Vec::new();
    let mut peak_send: Option<f64> = None;
    let mut peak_recv: Option<f64> = None;
    if let Some(ip_arr) = obj.get("iperf").and_then(Value::as_array) {
        for item in ip_arr {
            let Some(m) = item.as_object() else {
                continue;
            };
            let loc_raw = m
                .get("loc")
                .and_then(Value::as_str)
                .unwrap_or("unknown")
                .trim();
            let mode = m
                .get("mode")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToString::to_string)
                .unwrap_or_else(|| {
                    if ipv6_present && !ipv4_present {
                        "IPv6".to_string()
                    } else {
                        "IPv4".to_string()
                    }
                });
            if mode.eq_ignore_ascii_case("ipv6") {
                ipv6_present = true;
            } else if mode.eq_ignore_ascii_case("ipv4") {
                ipv4_present = true;
            }
            let provider = redact_yabs_public_text(
                m.get("provider")
                    .and_then(Value::as_str)
                    .unwrap_or("iperf3")
                    .trim(),
            );
            let location = redact_yabs_public_text(loc_raw);
            let send_mbps = parse_yabs_iperf_mbps(m.get("send"));
            let recv_mbps = parse_yabs_iperf_mbps(m.get("recv"));
            if let Some(s) = send_mbps {
                peak_send = Some(peak_send.map_or(s, |cur| cur.max(s)));
            }
            if let Some(r) = recv_mbps {
                peak_recv = Some(peak_recv.map_or(r, |cur| cur.max(r)));
            }
            iperf_targets.push(YabsIperfTargetV1 {
                mode,
                provider,
                location,
                send_mbps,
                recv_mbps,
            });
        }
    }

    let ram_mib_tag = ram_kib_opt.map(|k| k / 1024).unwrap_or(0);
    let resolved_node_id = node_id_override
        .and_then(sanitize_safe_node_id)
        .unwrap_or_else(|| format!("yabs-{arch}-{logical_cores}c-{ram_mib_tag}m"));

    let summary = YabsCompatSummaryV1 {
        schema_version: YABS_COMPAT_SCHEMA_VERSION.to_string(),
        yabs_version: yabs_version.clone(),
        captured_time_raw,
        runtime_elapsed_secs,
        disk_total_bytes,
        asn_code,
        country_code,
        region_code,
        fio_iodepth64: fio_points,
        fio_4k_rw_iops,
        fio_1m_rw_mib_s,
        fio_iops_qos_flatline_suspected,
        geekbench,
        peak_iperf_send_mbps: peak_send,
        peak_iperf_recv_mbps: peak_recv,
        iperf_targets,
        unmeasured_baric_gates: YABS_UNMEASURED_BARIC_GATES
            .iter()
            .map(|s| (*s).to_string())
            .collect(),
    };

    let inventory = HostInventory {
        os: OsPosture {
            distro_pretty_name: distro,
            kernel_release: kernel,
            uptime_secs,
            running_unprivileged: true,
        },
        virt: VirtDetectionEvidence {
            virt_kind,
            dmi_product: None,
            dmi_vendor: None,
            hypervisor_source: vm_raw
                .filter(|s| !s.trim().is_empty())
                .map(|_| "yabs:os.vm".to_string()),
            cpuinfo_hypervisor_flag: virt_kind.is_shared_virtualized(),
            lxcfs_remount_detected: false,
            cgroup_generation: CgroupGeneration::Unknown,
        },
        cpu: CpuInventory {
            model_name: cpu_model,
            vendor_id,
            arch,
            logical_cores,
            physical_cores: None,
            cache_size_kib: None,
            cpuinfo_mhz,
            scaling_cur_mhz: TriState::unknown("not captured by YABS"),
            scaling_max_mhz: TriState::unknown("not captured by YABS"),
            scaling_governor: TriState::unknown("not captured by YABS"),
            isa_flags,
        },
        memory: MemoryInventory {
            mem_total_kib: match ram_kib_opt {
                Some(k) => TriState::observed(k),
                None => TriState::unknown("mem.ram absent in YABS JSON"),
            },
            mem_available_kib: TriState::unknown("MemAvailable not captured by YABS"),
            swap_total_kib: match swap_kib_opt {
                Some(k) => TriState::observed(k),
                None => TriState::unknown("mem.swap absent in YABS JSON"),
            },
            swap_free_kib: TriState::unknown("SwapFree not captured by YABS"),
            zram_devices_present: false,
            swappiness: TriState::unknown("vm.swappiness not captured by YABS"),
            transparent_hugepage: TriState::unknown("THP not captured by YABS"),
        },
        // Intentionally empty: YABS `mem.disk` reports TOTAL capacity, never free `avail_bytes`.
        mounts: Vec::new(),
        media: MediaAcceleratorInventory::default(),
        network: NetworkPosture {
            ipv4_present,
            ipv6_global_present: ipv6_present,
            default_mtu: None,
            tcp_congestion_control: TriState::unknown(
                "tcp_congestion_control not captured by YABS",
            ),
            default_qdisc: TriState::unknown("default_qdisc not captured by YABS"),
            tcp_fastopen: TriState::unknown("tcp_fastopen not captured by YABS"),
            conntrack_utilization_pct: TriState::unknown("nf_conntrack not captured by YABS"),
            configured_dns_count: TriState::unknown("resolv.conf not captured by YABS"),
        },
        runtime_sandbox: None,
        dev_limits: None,
        edge_transport: None,
    };

    let telemetry = PressureTelemetry {
        // `sample_window_ms = 0` indicates static external translation without live `/proc` sampling.
        sample_window_ms: 0,
        psi: PsiTelemetry {
            cpu_some: TriState::unknown("PSI not captured by YABS"),
            mem_some: TriState::unknown("PSI not captured by YABS"),
            mem_full: TriState::unknown("PSI not captured by YABS"),
            io_some: TriState::unknown("PSI not captured by YABS"),
            io_full: TriState::unknown("PSI not captured by YABS"),
        },
        cgroup: CgroupV2Telemetry {
            cgroup_path: "unknown".to_string(),
            cpu_quota_cores: TriState::unknown("cgroup v2 cpu.max not captured by YABS"),
            cpu_nr_periods: TriState::unknown("cgroup v2 cpu.stat not captured by YABS"),
            cpu_nr_throttled: TriState::unknown("cgroup v2 cpu.stat not captured by YABS"),
            cpu_throttled_pct: TriState::unknown("cgroup v2 cpu.stat not captured by YABS"),
            memory_max_bytes: TriState::unknown("cgroup v2 memory.max not captured by YABS"),
            memory_high_events_local: TriState::unknown(
                "cgroup v2 memory.events not captured by YABS",
            ),
            memory_oom_kill_local: TriState::unknown(
                "cgroup v2 memory.events not captured by YABS",
            ),
            effective_ancestor_cpu_quota_cores: None,
            effective_ancestor_memory_max_bytes: None,
            cpuset_effective_cpus: None,
            ancestor_hierarchy_complete: None,
            memory_high_events_window_delta: None,
            memory_oom_kill_window_delta: None,
        },
        balloon: BalloonAndVmstatTelemetry {
            virtio_balloon_driver_present: false,
            balloon_inflate_pages: TriState::unknown("virtio_balloon not captured by YABS"),
            balloon_deflate_pages: TriState::unknown("virtio_balloon not captured by YABS"),
            net_ballooned_mib: TriState::unknown("virtio_balloon not captured by YABS"),
            pgmajfault: TriState::unknown("vmstat not captured by YABS"),
            allocstall_total: TriState::unknown("vmstat not captured by YABS"),
            oom_kill_host: TriState::unknown("vmstat not captured by YABS"),
        },
        cpu_thermal: CpuAndThermalTelemetry {
            loadavg_1m: TriState::unknown("loadavg not captured by YABS"),
            loadavg_5m: TriState::unknown("loadavg not captured by YABS"),
            loadavg_15m: TriState::unknown("loadavg not captured by YABS"),
            cpu_busy_pct: TriState::unknown("CPU utilization not captured by YABS"),
            cpu_iowait_pct: TriState::unknown("CPU iowait not captured by YABS"),
            cpu_steal_pct: TriState::unknown("CPU steal (%st) not captured by YABS"),
            freq_ratio_pct: TriState::unknown("cpufreq not captured by YABS"),
            thermal_throttle_events: TriState::unknown("thermal throttle not captured by YABS"),
        },
        primary_disk: None,
    };

    let mut report = EvidenceReport {
        schema_version: EvidenceReport::SCHEMA_VERSION.to_string(),
        node_id: resolved_node_id,
        generated_at_unix,
        inventory,
        telemetry,
        benchmarks: None,
        net_posture: None,
        section_provenance: None,
        projection_origin: None,
        yabs_compat: Some(summary.clone()),
        net_quality_evaluations: Vec::new(),
        net_quality_receipts: Vec::new(),
        findings: Vec::new(),
    };
    report.recompute_findings();

    Ok((report, summary))
}

fn redact_json_value_strings(val: &Value) -> Value {
    match val {
        Value::String(s) => Value::String(redact_yabs_public_text(s)),
        Value::Array(arr) => Value::Array(arr.iter().map(redact_json_value_strings).collect()),
        Value::Object(map) => {
            let mut out = serde_json::Map::with_capacity(map.len());
            for (k, v) in map {
                out.insert(k.clone(), redact_json_value_strings(v));
            }
            Value::Object(out)
        }
        other => other.clone(),
    }
}

/// Validates and scrubs a raw YABS JSON object for outbound network transport (`baric publish --with-yabs`),
/// stripping `ip_info.{ip,query,hostname,isp,org,city}`, Geekbench `/claim?key=` URLs, emails, IPs, and user paths.
pub fn sanitize_raw_yabs_json_for_transport(raw: &Value) -> Result<Value, String> {
    let _ = translate_yabs_value(raw, None, 0)?;
    let mut scrubbed = redact_json_value_strings(raw);
    if let Some(obj) = scrubbed.as_object_mut() {
        obj.remove("geekbench_claim");
        obj.remove("claim_url");
        if let Some(ip_obj) = obj.get_mut("ip_info").and_then(Value::as_object_mut) {
            for sensitive_key in ["ip", "query", "hostname", "isp", "org", "city", "region"] {
                ip_obj.remove(sensitive_key);
            }
            if let Some(asn_raw) = ip_obj.get("asn").and_then(Value::as_str) {
                match extract_coarse_asn_code(asn_raw) {
                    Some(code) => {
                        ip_obj.insert("asn".to_string(), Value::String(code));
                    }
                    None => {
                        ip_obj.remove("asn");
                    }
                }
            }
        }
        if let Some(gb_arr) = obj.get_mut("geekbench").and_then(Value::as_array_mut) {
            for item in gb_arr {
                if let Some(m) = item.as_object_mut() {
                    m.remove("claim_url");
                    m.remove("claim");
                    if let Some(u) = m.get("url").and_then(Value::as_str) {
                        match sanitize_geekbench_public_url(u) {
                            Some(clean) => {
                                m.insert("url".to_string(), Value::String(clean));
                            }
                            None => {
                                m.remove("url");
                            }
                        }
                    }
                }
            }
        }
    }
    Ok(scrubbed)
}

/// Zero-IO JSON string entrypoint translating a raw YABS `-j` / `-w` / `-s` JSON payload.
pub fn translate_yabs_json(
    raw_json: &str,
    node_id_override: Option<&str>,
    fallback_now_unix: u64,
) -> Result<(EvidenceReport, YabsCompatSummaryV1), String> {
    let val: Value =
        serde_json::from_str(raw_json).map_err(|e| format!("Invalid YABS JSON syntax: {e}"))?;
    translate_yabs_value(&val, node_id_override, fallback_now_unix)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{FitStatus, SelfHostedCatalog, evaluate_app_fit, evaluate_full_catalog};

    #[test]
    fn translates_yabs_gb6_x64_kvm_without_fabricating_psi_steal_fsync_or_avx2() {
        let raw = r#"{
            "version": "v2026-10-31",
            "time": "20261031-142210",
            "os": {
                "arch": "x64",
                "distro": "Debian GNU/Linux 12 (bookworm)",
                "kernel": "6.1.0-28-amd64",
                "uptime": 864120.5,
                "vm": "kvm"
            },
            "net": { "ipv4": true, "ipv6": true },
            "cpu": {
                "model": "AMD EPYC 9654 96-Core Processor",
                "cores": 4,
                "freq": "2400.000 MHz",
                "aes": true,
                "virt": false
            },
            "mem": {
                "ram": 8192000,
                "swap": 1048576,
                "disk": 83886080,
                "size_units": "KB"
            },
            "ip_info": {
                "protocol": "IPv4",
                "isp": "Hetzner Online GmbH",
                "asn": "AS24940 Hetzner Online GmbH",
                "org": "Alice Private Lab 203.0.113.42 alice@example.com",
                "city": "Falkenstein",
                "region": "Saxony",
                "region_code": "SN",
                "country": "Germany"
            },
            "fio": [
                { "speed_units": "KBps" },
                { "bs": "4k", "speed_r": 244040, "iops_r": 61000, "speed_w": 244685, "iops_w": 61100, "speed_rw": 488725, "iops_rw": 122100 },
                { "bs": "64k", "speed_r": 1450000, "iops_r": 22656, "speed_w": 1460000, "iops_w": 22812, "speed_rw": 2910000, "iops_rw": 45468 },
                { "bs": "512k", "speed_r": 2100000, "iops_r": 4101, "speed_w": 2210000, "iops_w": 4316, "speed_rw": 4310000, "iops_rw": 8417 },
                { "bs": "1m", "speed_r": 2350000, "iops_r": 2294, "speed_w": 2480000, "iops_w": 2421, "speed_rw": 4830000, "iops_rw": 4715 }
            ],
            "iperf": [
                { "mode": "IPv4", "provider": "Clouvider", "loc": "London, UK (10G)", "send": "4.25 Gbits/sec", "recv": "6.80 Gbits/sec" },
                { "mode": "IPv6", "provider": "Hybula", "loc": "The Netherlands (40G)", "send": "busy", "recv": "812 Mbits/sec" }
            ],
            "geekbench": [
                {
                    "version": 6,
                    "single": 2115,
                    "multi": 6480,
                    "url": "https://browser.geekbench.com/v6/cpu/9876543/claim?key=SUPER_SECRET_CLAIM_KEY"
                }
            ]
        }"#;

        let (rep, summary) =
            translate_yabs_json(raw, None, 1_700_000_000).expect("must translate GB6 YABS JSON");
        assert_eq!(rep.inventory.virt.virt_kind, VirtKind::Kvm);
        assert_eq!(rep.inventory.cpu.arch, "x86_64");
        assert_eq!(rep.inventory.cpu.logical_cores, 4);
        assert_eq!(rep.inventory.cpu.hw_aes_support(), Some(true));
        // Partial YABS flags must NEVER falsely report x86-64-v2/v3 or AVX2 as Some(false)!
        assert_eq!(rep.inventory.cpu.x86_64_v2_support(), None);
        assert_eq!(rep.inventory.cpu.x86_64_v3_support(), None);
        assert_eq!(rep.inventory.cpu.avx2_support(), None);

        // Zero fabricated telemetry or QD1 fdatasync
        assert!(
            rep.benchmarks.is_none(),
            "must never fabricate tx_storage from fio iodepth=64"
        );
        assert!(
            rep.telemetry
                .cpu_thermal
                .cpu_steal_pct
                .as_observed()
                .is_none()
        );
        assert!(rep.telemetry.psi.cpu_some.as_observed().is_none());
        assert!(rep.telemetry.psi.io_full.as_observed().is_none());
        assert!(
            rep.inventory.mounts.is_empty(),
            "YABS total disk must not masquerade as avail_bytes"
        );

        // Summary extraction & PII/claim-token scrubbing
        assert_eq!(summary.asn_code.as_deref(), Some("AS24940"));
        assert_eq!(summary.fio_4k_rw_iops, Some(122_100));
        assert!((summary.fio_1m_rw_mib_s.unwrap() - 4716.8).abs() < 0.2);
        assert!(!summary.fio_iops_qos_flatline_suspected);
        assert_eq!(summary.peak_iperf_send_mbps, Some(4250.0));
        assert_eq!(summary.peak_iperf_recv_mbps, Some(6800.0));
        assert_eq!(summary.geekbench.len(), 1);
        assert_eq!(
            summary.geekbench[0].public_url.as_deref(),
            Some("https://browser.geekbench.com/v6/cpu/9876543"),
            "claim token must be stripped from Geekbench URL"
        );
        let serialized = serde_json::to_string(&rep).unwrap();
        assert!(!serialized.contains("SUPER_SECRET_CLAIM_KEY"));
        assert!(!serialized.contains("203.0.113.42"));
        assert!(!serialized.contains("alice@example.com"));
        assert!(!serialized.contains("Alice Private Lab"));

        // 46-app catalog evaluation: Immich Full ML must be Conditional (AVX2 unmeasured), NOT Incompatible!
        let cat = SelfHostedCatalog::embedded().unwrap();
        let immich = cat.find_app("immich-full-ml").unwrap();
        let immich_verdict = evaluate_app_fit(&rep, immich, cat.archetypes.get(&immich.archetype));
        assert_eq!(
            immich_verdict.status,
            FitStatus::Conditional,
            "unmeasured AVX2 on YABS report must be Conditional, got: {:?}",
            immich_verdict
        );

        let all = evaluate_full_catalog(&rep, &cat);
        assert_eq!(
            all.iter().filter(|v| v.status == FitStatus::Ready).count(),
            0,
            "pure YABS report without measured free disk/steal/fsync must never falsely certify apps as Ready"
        );
        assert!(
            rep.findings
                .iter()
                .any(|f| f.rule_id == "ATTR-COMPAT-YABS-SNAPSHOT")
        );
    }

    #[test]
    fn handles_gb5_nya_no_gb_ipv6_only_and_arm64_variants_with_disk_and_aes_accuracy() {
        let cat = SelfHostedCatalog::embedded().unwrap();

        // Variant 2: GB5 legacy Xeon with `aes: false` and tiny 4 GiB total disk
        let gb5_raw = r#"{
            "version": "v2024-06-09",
            "time": "20240609-081500",
            "os": { "arch": "x86_64", "distro": "Ubuntu 22.04 LTS", "kernel": "5.15.0-112-generic", "uptime": 3600, "vm": "kvm" },
            "net": { "ipv4": true, "ipv6": false },
            "cpu": { "model": "Common KVM processor (/home/bob/custom)", "cores": 1, "freq": "2200.0 MHz", "aes": false, "virt": false },
            "mem": { "ram": 1024000, "swap": 0, "disk": 4194304, "size_units": "KB" },
            "geekbench": [
                { "version": 5, "single": 580, "multi": 595, "url": "https://browser.geekbench.com/v5/cpu/21445566" }
            ]
        }"#;
        let (gb5_rep, gb5_sum) = translate_yabs_json(gb5_raw, None, 1_700_000_000).unwrap();
        assert_eq!(gb5_rep.inventory.cpu.hw_aes_support(), Some(false));
        assert_eq!(gb5_rep.inventory.cpu.x86_64_v2_support(), None);
        assert_eq!(gb5_sum.geekbench[0].version, 5);
        assert!(
            gb5_rep
                .findings
                .iter()
                .any(|f| f.rule_id == "ATTR-EDGE-TLS-HW-CRYPTO-MASKED")
        );
        assert!(!gb5_rep.inventory.cpu.model_name.contains("bob"));
        // Nextcloud AIO requires > 4 GiB disk & > 1 GiB RAM -> must be Incompatible!
        let nc = cat.find_app("nextcloud-aio").unwrap();
        let nc_fit = evaluate_app_fit(&gb5_rep, nc, cat.archetypes.get(&nc.archetype));
        assert_eq!(nc_fit.status, FitStatus::Incompatible);

        // Variant 3: `--nya` (no Geekbench) + cloud-disk IOPS QoS flatline (3000 IOPS @ 4k & 64k)
        let nya_raw = r#"{
            "version": "v2025-04-20",
            "time": "20250420-193000",
            "os": { "arch": "x64", "distro": "Alpine Linux v3.20", "kernel": "6.6.54-0-virt", "uptime": 120, "vm": "lxc" },
            "net": { "ipv4": true, "ipv6": true },
            "cpu": { "model": "Intel(R) Xeon(R) Gold 6248", "cores": 2, "freq": "2500 MHz", "aes": true, "virt": false },
            "mem": { "ram": 2097152, "swap": 524288, "disk": 20971520, "size_units": "KB" },
            "fio": [
                { "speed_units": "KBps" },
                { "bs": "4k", "speed_r": 6000, "iops_r": 1500, "speed_w": 6000, "iops_w": 1500, "speed_rw": 12000, "iops_rw": 3000 },
                { "bs": "64k", "speed_r": 96000, "iops_r": 1500, "speed_w": 96000, "iops_w": 1500, "speed_rw": 192000, "iops_rw": 3000 }
            ],
            "iperf": [],
            "geekbench": []
        }"#;
        let (nya_rep, nya_sum) =
            translate_yabs_json(nya_raw, Some("nya-lxc-01"), 1_700_000_000).unwrap();
        assert_eq!(nya_rep.node_id, "nya-lxc-01");
        assert_eq!(nya_rep.inventory.virt.virt_kind, VirtKind::Lxc);
        assert!(nya_sum.geekbench.is_empty());
        assert!(nya_sum.fio_iops_qos_flatline_suspected);
        assert!(
            nya_rep
                .findings
                .iter()
                .any(|f| f.rule_id == "ATTR-COMPAT-YABS-FIO-QOS-CAP")
        );

        // Variant 4: IPv6-only VPS with embedded IPv6 PII
        let v6_raw = r#"{
            "version": "v2026-10-31",
            "time": "20261031-235959",
            "os": { "arch": "x64", "distro": "Debian 13", "kernel": "6.12.5-amd64", "uptime": 900, "vm": "kvm" },
            "net": { "ipv4": false, "ipv6": true },
            "cpu": { "model": "AMD EPYC 7763", "cores": 2, "freq": "2450 MHz", "aes": true, "virt": true },
            "mem": { "ram": 4194304, "swap": 1048576, "disk": 41943040, "size_units": "KB" },
            "ip_info": {
                "protocol": "IPv6",
                "asn": "AS212238 Datacamp",
                "city": "2001:db8:abcd::42",
                "country": "Netherlands"
            },
            "iperf": [
                { "mode": "IPv6", "provider": "Clouvider", "loc": "Amsterdam, NL (10G) 2a01:4f8:c010::1", "send": "2.40 Gbits/sec", "recv": "3.10 Gbits/sec" }
            ],
            "geekbench": []
        }"#;
        let (v6_rep, v6_sum) = translate_yabs_json(v6_raw, None, 1_700_000_000).unwrap();
        assert!(!v6_rep.inventory.network.ipv4_present);
        assert!(v6_rep.inventory.network.ipv6_global_present);
        assert_eq!(v6_sum.peak_iperf_recv_mbps, Some(3100.0));
        let v6_json = serde_json::to_string(&v6_rep).unwrap();
        assert!(!v6_json.contains("2001:db8"));
        assert!(!v6_json.contains("2a01:4f8"));

        // Variant 5: ARM64 (`aarch64`) Oracle Ampere / Hetzner CAX
        let arm_raw = r#"{
            "version": "v2026-10-31",
            "time": "20261015-190000",
            "runtime": { "start": 1760526000, "end": 1760526240, "elapsed": 240 },
            "os": { "arch": "aarch64", "distro": "Ubuntu 24.04.1 LTS", "kernel": "6.8.0-45-generic", "uptime": 42000, "vm": "kvm" },
            "net": { "ipv4": true, "ipv6": true },
            "cpu": { "model": "Neoverse-N1", "cores": 4, "freq": "3.00 GHz", "aes": true, "virt": false },
            "mem": { "ram": 25165824, "swap": 0, "disk": 104857600, "size_units": "KB" },
            "geekbench": [
                { "version": 6, "single": 1120, "multi": 3890, "url": "https://browser.geekbench.com/v6/cpu/55667788" }
            ]
        }"#;
        let (arm_rep, arm_sum) = translate_yabs_json(arm_raw, None, 1_700_000_000).unwrap();
        assert_eq!(
            arm_rep.generated_at_unix, 1_760_526_000,
            "must prefer unambiguous runtime.start UTC epoch over local-timezone time string"
        );
        assert_eq!(arm_sum.runtime_elapsed_secs, Some(240));
        assert_eq!(arm_rep.inventory.cpu.arch, "aarch64");
        assert!(arm_rep.inventory.cpu.isa_flags.neon);
        assert_eq!(arm_rep.inventory.cpu.cpuinfo_mhz, Some(3000.0));
        assert_eq!(arm_rep.inventory.cpu.hw_aes_support(), Some(true));
        let immich_arm = cat.find_app("immich-full-ml").unwrap();
        let immich_arm_fit = evaluate_app_fit(
            &arm_rep,
            immich_arm,
            cat.archetypes.get(&immich_arm.archetype),
        );
        assert_eq!(immich_arm_fit.status, FitStatus::Conditional);

        // Variant 6: Partial x86_64 YABS with `cpu.virt: true` and omitted `cpu.aes` must keep
        // both AVX2 and AES `None` (`Conditional`, never false `Some(false)` / `Incompatible`)!
        let virt_only_x64 = r#"{
            "version": "v2025-05-01",
            "os": { "arch": "x64", "distro": "Debian 12", "kernel": "6.1.0", "vm": "kvm" },
            "cpu": { "model": "AMD EPYC 7763", "cores": 4, "virt": true },
            "mem": { "ram": 8388608, "swap": 1048576, "disk": 83886080, "size_units": "KB" },
            "geekbench": [{ "version": 6, "single": 1450, "multi": 4800 }]
        }"#;
        let (vo_rep, _) = translate_yabs_json(virt_only_x64, None, 1_700_000_000).unwrap();
        assert_eq!(vo_rep.inventory.cpu.avx2_support(), None);
        assert_eq!(vo_rep.inventory.cpu.hw_aes_support(), None);
        assert_eq!(vo_rep.inventory.cpu.x86_64_v3_support(), None);
        let vo_immich = evaluate_app_fit(
            &vo_rep,
            immich_arm,
            cat.archetypes.get(&immich_arm.archetype),
        );
        assert_eq!(vo_immich.status, FitStatus::Conditional);

        // Non-flatline jump (4k=1000 IOPS, 64k=10000 IOPS) must NOT trigger flatline QoS cap
        let jump_fio = r#"{
            "version": "v2026-10-31",
            "os": { "arch": "x64", "distro": "Debian 12", "kernel": "6.1.0", "vm": "kvm" },
            "fio": [
                { "bs": "4k", "speed_rw": 4000, "iops_rw": 1000, "speed_units": "KBps" },
                { "bs": "64k", "speed_rw": 640000, "iops_rw": 10000, "speed_units": "KBps" }
            ]
        }"#;
        let (jf_rep, jf_sum) = translate_yabs_json(jump_fio, None, 1_700_000_000).unwrap();
        assert!(!jf_sum.fio_iops_qos_flatline_suspected);
        assert!(
            !jf_rep
                .findings
                .iter()
                .any(|f| f.rule_id == "ATTR-COMPAT-YABS-FIO-QOS-CAP")
        );

        // Malformed multibyte UTF-8 `time` string without runtime.start must fall back cleanly without panicking
        let bad_utf8_time = r#"{
            "version": "v2025-05-01",
            "time": "20261é1-000000",
            "os": { "arch": "x64", "distro": "Debian 12", "kernel": "6.1.0" },
            "geekbench": [{ "version": 6, "single": 1400, "multi": 4200 }]
        }"#;
        let (utf8_rep, _) = translate_yabs_json(bad_utf8_time, None, 1_777_000_000).unwrap();
        assert_eq!(utf8_rep.generated_at_unix, 1_777_000_000);
    }

    #[test]
    fn redacts_url_query_values_and_serial_like_tokens_but_preserves_digests() {
        // URL query/fragment tails are stripped while the public base URL survives.
        let url_case = redact_yabs_public_text(
            "fetch https://example.invalid/data?token=example-only-016&sig=abc#frag and http://a.invalid/x",
        );
        assert_eq!(
            url_case,
            "fetch https://example.invalid/data and http://a.invalid/x"
        );

        // Serial-like uppercase tokens (>=10 chars, letters+digits) are scrubbed;
        // lowercase hex digests & sha256 stay intact for public re-verification.
        let serial_case = redact_yabs_public_text(
            "adapter MAC=02:00:00:00:16:01 serial=DEMO016LAB008 digest=33e2403ca43654eef54f96f9215c161bd0d6f2a1f47f9b32a636ccdbfb0e495a",
        );
        assert!(!serial_case.contains("DEMO016LAB008"));
        assert!(serial_case.contains("[REDACTED-TOKEN]"));
        assert!(
            serial_case
                .contains("33e2403ca43654eef54f96f9215c161bd0d6f2a1f47f9b32a636ccdbfb0e495a")
        );
        // MAC-style literals still collapse via the IPv6-shaped hex scrubber.
        assert!(!serial_case.contains("02:00:00:00:16:01"));

        // Mixed-case and short tokens are not treated as serials.
        assert_eq!(
            redact_yabs_public_text("model AMD EPYC 9654 CN2GIA"),
            "model AMD EPYC 9654 CN2GIA"
        );
        assert_eq!(
            redact_yabs_public_text("id xDEMO016LAB008 tail"),
            "id xDEMO016LAB008 tail"
        );
    }
}
