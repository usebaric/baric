use crate::TriState;
use crate::inventory::{
    HostInventory, QUIC_GO_MIN_UDP_BUFFER_BYTES, StorageMountInfo, UserNsPosture,
};
use crate::telemetry::PressureTelemetry;
use serde::{Deserialize, Serialize};

pub const BARICBENCH_EDITION_26: &str = "BB-26";
pub const BARICBENCH_REFERENCE_INDEX: u32 = 1_000;
pub const BARICBENCH_REFERENCE_BASELINE: &str =
    "1 Dedicated AMD EPYC Zen 4 vCPU + Local PCIe 4.0 NVMe SSD";

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LatencyPercentiles {
    pub samples: usize,
    pub p50_us: u64,
    pub p95_us: u64,
    pub p99_us: u64,
    pub max_us: u64,
    pub mean_us: u64,
}

impl LatencyPercentiles {
    /// Computes nearest-rank latency percentiles (`ceil(P/100 * N) - 1`) so upper-tail
    /// stalls in bounded 20–48 sample sweeps are preserved rather than truncated away.
    pub fn from_samples_us(mut values: Vec<u64>) -> Self {
        if values.is_empty() {
            return Self::default();
        }
        values.sort_unstable();
        let n = values.len();
        let idx = |pct: usize| -> usize { (n * pct).div_ceil(100).saturating_sub(1).min(n - 1) };
        let sum: u128 = values.iter().map(|&v| v as u128).sum();
        Self {
            samples: n,
            p50_us: values[idx(50)],
            p95_us: values[idx(95)],
            p99_us: values[idx(99)],
            max_us: values[n - 1],
            mean_us: (sum / n as u128) as u64,
        }
    }

    pub fn p99_ms(&self) -> f32 {
        self.p99_us as f32 / 1000.0
    }

    /// 1-based nearest-rank order statistic index (`1..=samples`) used for `p99_us` (`F16`).
    #[must_use]
    pub const fn p99_order_rank(&self) -> Option<usize> {
        if self.samples == 0 {
            None
        } else {
            let r = (self.samples * 99).div_ceil(100);
            Some(if r > self.samples { self.samples } else { r })
        }
    }
}

/// Explicit tag preventing silent conflation of O_DIRECT storage reads with RAM page-cache reads.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum DirectIoMode {
    #[default]
    ODirect,
    PageCacheFallback {
        reason: String,
    },
}

/// Tier-1 "Datacenter Tax" micro-probe (inspired by Meta DCPerf / WDLBench):
/// Measures memory copy bandwidth, 64-bit keyed hashing, LZ dictionary compression on
/// structured server payloads, and RFC 8439 ChaCha20 stream encryption.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct WdlComputeBench {
    pub memcpy_mib_s: f32,
    pub keyed_hash_mib_s: f32,
    pub lz_compress_mib_s: f32,
    pub chacha20_mib_s: f32,
}

fn default_true_bool() -> bool {
    true
}

/// Monotonic overlap proof and exclusion accounting for Read-under-Write (`F06`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuwOverlapAuditV1 {
    pub eligible_overlapping_reads: usize,
    pub excluded_non_overlapping_reads: usize,
    pub completed_sync_writes_in_window: u64,
    pub inflight_sync_writes_at_close: u64,
    pub failed_sync_writes: u64,
    pub synced_bytes_in_window: u64,
    pub idle_read_p99_us: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub loaded_read_p99_us: Option<u64>,
    pub writer_exit_reason: String,
    pub overlap_verified: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exclusion_reasons: Vec<String>,
}

/// Track D: Bounded `< 400ms` Multi-Worker High-Queue (`QD16`) `4K` Random Read IOPS
/// Ceiling and `1M`-class Sequential Read Pipe Width probe exposing cloud-disk IOPS/MBps QoS caps.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct StorageQosCeilingBench {
    pub queue_depth: usize,
    pub rand_read_4k_high_qd_iops: f32,
    pub rand_read_4k_high_qd: LatencyPercentiles,
    pub seq_read_1m_mib_s: f32,
    pub io_mode: DirectIoMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub achieved_concurrency: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub high_qd_elapsed_us: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seq_read_elapsed_us: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub working_set_bytes: Option<u64>,
}

/// Primitive 1 & Track D: Transactional 4K fdatasync write tail latency, QD=1 4K random read latency,
/// Meta `resctl-bench`-style Read-under-Write tail amplification ratio, and High-Queue QoS ceiling.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct TxStorageBench {
    pub fdatasync_4k: LatencyPercentiles,
    pub sync_writes_per_sec: f32,
    pub rand_read_4k_qd1: LatencyPercentiles,
    pub read_io_mode: DirectIoMode,
    #[serde(default)]
    pub read_under_write_4k_qd1: Option<LatencyPercentiles>,
    #[serde(default)]
    pub read_p99_interference_ratio: Option<f32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub raw_read_p99_interference_ratio: Option<f32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ruw_audit: Option<RuwOverlapAuditV1>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub qos_ceiling: Option<StorageQosCeilingBench>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fdatasync_elapsed_us: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub qd1_read_elapsed_us: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub working_set_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backing_fs_type: Option<String>,
}

impl TxStorageBench {
    /// Single shared Read-under-Write (`RuW`) verification contract (`T04`) governing
    /// BB-26 Track D comparability, `ATTR-STORAGE-WRITE-INTERFERENCE` attribution, and OTLP export.
    #[must_use]
    pub fn has_verified_ruw_overlap(&self) -> bool {
        if self.rand_read_4k_qd1.samples == 0 {
            return false;
        }
        let Some(ruw) = self.read_under_write_4k_qd1.as_ref() else {
            return false;
        };
        if ruw.samples < 4
            || !(ruw.p50_us <= ruw.p95_us && ruw.p95_us <= ruw.p99_us && ruw.p99_us <= ruw.max_us)
        {
            return false;
        }
        let Some(ratio) = self
            .read_p99_interference_ratio
            .filter(|r| r.is_finite() && *r > 0.0)
        else {
            return false;
        };
        let Some(audit) = self.ruw_audit.as_ref() else {
            return false;
        };
        if !audit.overlap_verified
            || audit.eligible_overlapping_reads < 4
            || audit.completed_sync_writes_in_window < 1
            || audit.failed_sync_writes > 0
            || audit.synced_bytes_in_window == 0
            || !audit.exclusion_reasons.is_empty()
        {
            return false;
        }
        if ruw.samples != audit.eligible_overlapping_reads
            || audit.idle_read_p99_us != self.rand_read_4k_qd1.p99_us
            || audit.loaded_read_p99_us != Some(ruw.p99_us)
        {
            return false;
        }
        let base_p99 = self.rand_read_4k_qd1.p99_us.max(1) as f64;
        let raw_expected = (ruw.p99_us as f64) / base_p99;
        let clamped_expected = raw_expected.clamp(0.1, 10_000.0);
        let ratio_tol = (clamped_expected.abs() * 0.02).max(0.015);
        if ((ratio as f64) - clamped_expected).abs() > ratio_tol {
            return false;
        }
        if let Some(raw_r) = self.raw_read_p99_interference_ratio
            && (!raw_r.is_finite()
                || ((raw_r as f64) - raw_expected).abs() > (raw_expected.abs() * 0.02).max(0.015))
        {
            return false;
        }
        true
    }

    /// Reproduces pre-`v0.1.3` Track D historical arithmetic ONLY when `ruw_audit` was not yet
    /// recorded (`None`), without granting comparable/verified status (`T04`).
    #[must_use]
    pub fn historical_unverified_track_d_index(&self) -> Option<u32> {
        if self.ruw_audit.is_some() {
            return None;
        }
        if self.fdatasync_4k.samples == 0
            || self.sync_writes_per_sec <= 0.0
            || self.read_io_mode != DirectIoMode::ODirect
            || !self
                .read_under_write_4k_qd1
                .as_ref()
                .is_some_and(|r| r.samples > 0)
        {
            return None;
        }
        let ratio = self
            .read_p99_interference_ratio
            .filter(|r| r.is_finite() && *r > 0.0)?;
        let qos = self.qos_ceiling.as_ref().filter(|q| {
            q.io_mode == DirectIoMode::ODirect
                && q.rand_read_4k_high_qd.samples > 0
                && q.seq_read_1m_mib_s > 0.0
        })?;
        let r_fsync_iops = (self.sync_writes_per_sec as f64 / 1_200.0).clamp(0.01, 10.0);
        let r_fsync_p99 = (1_800.0 / (self.fdatasync_4k.p99_us.max(150) as f64)).clamp(0.01, 10.0);
        let ruw_penalty = (2.0 / (ratio as f64).max(2.0)).clamp(0.25, 1.0);
        let r_hq_iops = (qos.rand_read_4k_high_qd_iops as f64 / 45_000.0).clamp(0.01, 10.0);
        let r_seq = (qos.seq_read_1m_mib_s as f64 / 1_200.0).clamp(0.01, 10.0);
        let combined = (r_fsync_iops.powf(0.30)
            * r_fsync_p99.powf(0.30)
            * r_hq_iops.powf(0.25)
            * r_seq.powf(0.15))
            * ruw_penalty;
        clamp_bb26_index(combined)
    }
}

/// Track B: VFS Small-File Metadata Storm (`openat` + `fstatat` + `getdents64` +
/// `rename` + `unlink` + unlinked 4 KiB module payload I/O), exposing distributed network block
/// storage (Ceph RBD / SAN / heavy `overlayfs`) metadata RTT hidden by single-file `fio`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct VfsMetadataBench {
    pub file_count: usize,
    pub dir_count: usize,
    pub create_lat: LatencyPercentiles,
    pub stat_lat: LatencyPercentiles,
    pub unlink_lat: LatencyPercentiles,
    pub readdir_us: u64,
    pub rename_ops_per_sec: f32,
    pub metadata_ops_per_sec: f32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backing_fs_type: Option<String>,
}

/// Track B: Multi-Core Bundler Transform Burst & `futex` Synchronization Barrier probe
/// simulating SWC / Turbopack / esbuild parallel AST bursts to measure straggler tail amplification.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct BundlerBurstBench {
    pub worker_threads: usize,
    pub rounds: usize,
    pub single_worker_round: LatencyPercentiles,
    pub barrier_round: LatencyPercentiles,
    pub barrier_amplification_ratio: f32,
    pub transform_mib_s: f32,
    pub observed_steal_pct: Option<f32>,
    pub cgroup_throttled_delta: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub same_quantile_p99_ratio: Option<f32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub during_burst_steal_pct: Option<f32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub post_burst_steal_pct: Option<f32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub elapsed_us: Option<u64>,
}

/// Primitive 2: Short burst vs sustained disk & CPU throughput retention (detects short-window burst decay).
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct SustainedBurstBench {
    pub disk_burst_mib_s: f32,
    pub disk_sustained_mib_s: f32,
    pub disk_retention_ratio: f32,
    pub cpu_burst_mops_s: f32,
    pub cpu_sustained_mops_s: f32,
    pub cpu_retention_ratio: f32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disk_burst_elapsed_us: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disk_sustained_elapsed_us: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpu_burst_elapsed_us: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpu_sustained_elapsed_us: Option<u64>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub budget_truncated: bool,
}

/// Primitive 3: Single-thread vs multi-thread scheduling wakeup jitter under concurrent load.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct SchedJitterBench {
    pub concurrency_threads: usize,
    pub single_thread_jitter: LatencyPercentiles,
    pub multi_thread_jitter: LatencyPercentiles,
    pub observed_steal_pct: Option<f32>,
    pub cgroup_throttled_delta: Option<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MediaCapabilityTier {
    HardwareVideoTranscode,
    SoftwareVideo1080pCapable,
    DirectPlayAndAudioTranscodeOnly,
    ConstrainedDirectPlayOnly,
}

/// Primitive 4: Media capability model separating Audio AAC soft-transcode from 1080p Video transcode & HW device presence (`F17`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MediaCapabilityBench {
    pub hw_accel_available: bool,
    pub hw_accel_summary: String,
    pub audio_aac_realtime_x: f32,
    pub video_1080p_sw_fps_est: f32,
    pub tier: MediaCapabilityTier,
    #[serde(default = "default_true_bool")]
    pub model_estimated: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hw_encode_verified: Option<bool>,
}

/// Passive per-socket kernel `TCP_INFO` snapshot captured directly via `getsockopt(IPPROTO_TCP, TCP_INFO)`
/// on an established socket (zero extra packets, zero host-wide `nstat` counter cross-talk).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct TcpSocketInfoSnapshot {
    pub rtt_us: u32,
    pub rttvar_us: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_rtt_us: Option<u32>,
    pub pmtu: u32,
    pub snd_mss: u32,
    pub snd_cwnd: u32,
    pub total_retrans: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub segs_out: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct NetTargetProbe {
    pub name: String,
    pub endpoint: String,
    /// `None` when replaying a legacy `report.v1` payload generated prior to phased DNS/TCP tracking.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dns_resolved: Option<bool>,
    pub reachable: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tcp_connect_attempts: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tcp_connect_successes: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tcp_connect_failures: Option<u32>,
    /// Percentage of attempted TCP `connect()` calls that failed (`failures / attempts * 100.0`),
    /// or `None` when `tcp_connect_attempts == 0` (e.g. DNS failed or deadline expired prior to
    /// connect). Strictly represents TCP handshake failure rate, never IP packet loss.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tcp_connect_failure_pct: Option<f32>,
    pub tcp_rtt: Option<LatencyPercentiles>,
    /// Small-sample TCP handshake spread (`p95_us - p50_us`), populated only when `>= 2`
    /// handshakes succeeded. Descriptive spread only—never labeled as RFC 3393/3550 packet jitter.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tcp_rtt_spread_p95_minus_p50_us: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tcp_info: Option<TcpSocketInfoSnapshot>,
}

impl NetTargetProbe {
    /// Construct a semantically accurate phased DNS + TCP connect probe summary.
    #[must_use]
    pub fn from_dns_and_tcp_samples(
        name: impl Into<String>,
        endpoint: impl Into<String>,
        dns_resolved: bool,
        rtt_samples_us: Vec<u64>,
        connect_failures: u32,
        tcp_info: Option<TcpSocketInfoSnapshot>,
    ) -> Self {
        let name = name.into();
        let endpoint = endpoint.into();
        if !dns_resolved {
            return Self {
                name,
                endpoint,
                dns_resolved: Some(false),
                reachable: false,
                tcp_connect_attempts: Some(0),
                tcp_connect_successes: Some(0),
                tcp_connect_failures: Some(0),
                tcp_connect_failure_pct: None,
                tcp_rtt: None,
                tcp_rtt_spread_p95_minus_p50_us: None,
                tcp_info: None,
            };
        }

        let successes = rtt_samples_us.len() as u32;
        let attempts = successes.saturating_add(connect_failures);
        let tcp_connect_failure_pct = if attempts == 0 {
            None
        } else {
            Some((connect_failures as f32 / attempts as f32) * 100.0)
        };

        if rtt_samples_us.is_empty() {
            Self {
                name,
                endpoint,
                dns_resolved: Some(true),
                reachable: false,
                tcp_connect_attempts: Some(attempts),
                tcp_connect_successes: Some(0),
                tcp_connect_failures: Some(connect_failures),
                tcp_connect_failure_pct,
                tcp_rtt: None,
                tcp_rtt_spread_p95_minus_p50_us: None,
                tcp_info,
            }
        } else {
            let sample_count = rtt_samples_us.len();
            let pcts = LatencyPercentiles::from_samples_us(rtt_samples_us);
            let spread = (sample_count >= 2).then(|| pcts.p95_us.saturating_sub(pcts.p50_us));
            Self {
                name,
                endpoint,
                dns_resolved: Some(true),
                reachable: true,
                tcp_connect_attempts: Some(attempts),
                tcp_connect_successes: Some(successes),
                tcp_connect_failures: Some(connect_failures),
                tcp_connect_failure_pct,
                tcp_rtt: Some(pcts),
                tcp_rtt_spread_p95_minus_p50_us: spread,
                tcp_info,
            }
        }
    }

    /// Resolve DNS status while preserving legacy `report.v1` payloads that omitted `dns_resolved`:
    /// if a legacy payload recorded `reachable: true` or `tcp_rtt: Some(...)`, DNS resolution had
    /// succeeded (`Some(true)`); if a legacy payload failed without `dns_resolved`, return `None`
    /// rather than falsely attributing the failure to DNS.
    #[must_use]
    pub fn effective_dns_resolved(&self) -> Option<bool> {
        match self.dns_resolved {
            Some(v) => Some(v),
            None if self.reachable || self.tcp_rtt.is_some() => Some(true),
            None => None,
        }
    }

    /// Return recorded TCP connect attempts (`None` on legacy `report.v1` records).
    #[must_use]
    pub const fn effective_tcp_connect_attempts(&self) -> Option<u32> {
        self.tcp_connect_attempts
    }
}

/// Primitive 5: Non-abusive developer & self-host DNS resolution + bounded TCP handshake RTT probe.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct NetPathBench {
    pub offline_mode: bool,
    pub dns_resolve_us: Option<u64>,
    pub targets: Vec<NetTargetProbe>,
}

/// Product-level report card entry preserving `baric-net-measure` byte-proof hierarchy so
/// integrity-verified window goodput (`concurrent-calls-one-clock`), unverified length-matched
/// single-call rates (`length-only-is-useful`), and rejected partial/unverified transfers
/// (`receiver-reports-less`) never collapse into indistinguishable "Mbps" numbers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NetQualityVerdictKind {
    VerifiedWindowGoodput,
    VerifiedSingleTransfer,
    UnverifiedLengthCheckedCall,
    ProofRejected,
}

impl NetQualityVerdictKind {
    #[must_use]
    pub const fn badge(self) -> &'static str {
        match self {
            Self::VerifiedWindowGoodput => "VERIFIED_WINDOW_GOODPUT",
            Self::VerifiedSingleTransfer => "VERIFIED_SINGLE_TRANSFER",
            Self::UnverifiedLengthCheckedCall => "UNVERIFIED_LENGTH_CHECKED_CALL",
            Self::ProofRejected => "PROOF_REJECTED",
        }
    }
}

/// Replay verification classification distinguishing freshly receipt-reverified goodput proofs
/// from arithmetically valid historical records lacking a backing `NetQualityRunReceiptV1`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NetQualityReplayPosture {
    /// Re-verified against a backing `NetQualityRunReceiptV1` (independent digest, budget ledger,
    /// range bounds, proof grade, and rate arithmetic all consistent).
    Reverified,
    /// Structurally & arithmetically consistent historical record lacking a backing run receipt;
    /// displayed as a historical record, never equated with a re-verified goodput proof.
    HistoricalUnreverified,
}

/// Validate a 1-to-1 `receipt_id` token (`1..=96` ASCII `[A-Za-z0-9._:-]`, no `".."`).
#[must_use]
pub fn is_valid_net_quality_receipt_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 96
        && !id.contains("..")
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'-'))
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct NetQualityEvaluationSummary {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub receipt_id: Option<String>,
    pub label: String,
    pub method_id: String,
    pub direction: String,
    pub verdict: NetQualityVerdictKind,
    pub proof_grade: String,
    pub observed_bytes: u64,
    pub credited_bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub elapsed_ms: Option<u64>,
    /// Populated ONLY when integrity-verified payload bytes (and nonce-bound upload receipt on `up`)
    /// satisfied the method's `RequiredProofFloor`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verified_goodput_mbps: Option<f64>,
    /// Diagnostic single-call length-matched rate (`http.length_checked_call.v1`); never mixed with
    /// `verified_goodput_mbps` when `verified_goodput_mbps` is `None`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub length_checked_call_mbps: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub non_claim_or_rejection_reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub serving_pop: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tcp_info: Option<TcpSocketInfoSnapshot>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replay_posture: Option<NetQualityReplayPosture>,
}

impl NetQualityEvaluationSummary {
    /// Project a sealed [`baric_net_measure::quality::WindowGoodputReport`] into a product report card row.
    #[must_use]
    pub fn from_directional_window(
        label: impl Into<String>,
        win: &baric_net_measure::quality::WindowGoodputReport,
        tcp_info: Option<TcpSocketInfoSnapshot>,
    ) -> Self {
        let dir_str = match win.direction() {
            baric_net_measure::TransferDirection::Down => "down",
            baric_net_measure::TransferDirection::Up => "up",
        };
        let default_method = match win.direction() {
            baric_net_measure::TransferDirection::Down => {
                baric_net_measure::method::ids::HTTP_DOWNLOAD_GOODPUT_V1
            }
            baric_net_measure::TransferDirection::Up => {
                baric_net_measure::method::ids::HTTP_UPLOAD_GOODPUT_V1
            }
        };
        let method_id = win.identity().map_or_else(
            || default_method.to_string(),
            |id| id.method_id.as_str().to_string(),
        );
        let serving_pop = win.identity().and_then(|id| id.serving_pop.clone());

        if let Some(&mbps) = win.verified_mbps().as_observed() {
            let proof = win
                .proof_grade()
                .map_or("integrity_verified", |g| g.as_str())
                .to_string();
            Self {
                receipt_id: None,
                label: label.into(),
                method_id,
                direction: dir_str.to_string(),
                verdict: NetQualityVerdictKind::VerifiedWindowGoodput,
                proof_grade: proof,
                observed_bytes: win.all_observed_bytes(),
                credited_bytes: win.credit_bytes(),
                elapsed_ms: win.elapsed_ms(),
                verified_goodput_mbps: Some(mbps),
                length_checked_call_mbps: None,
                non_claim_or_rejection_reason: None,
                serving_pop,
                tcp_info,
                replay_posture: None,
            }
        } else {
            let mut reasons = Vec::new();
            if let Some(r) = win.verified_mbps().reason() {
                reasons.push(r.to_string());
            }
            for (tid, code) in win.excluded_transfers() {
                reasons.push(format!("{tid}={}", code.as_str()));
            }
            Self {
                receipt_id: None,
                label: label.into(),
                method_id,
                direction: dir_str.to_string(),
                verdict: NetQualityVerdictKind::ProofRejected,
                proof_grade: "unverified_window".to_string(),
                observed_bytes: win.all_observed_bytes(),
                credited_bytes: win.credit_bytes(),
                elapsed_ms: win.elapsed_ms(),
                verified_goodput_mbps: None,
                length_checked_call_mbps: None,
                non_claim_or_rejection_reason: Some(reasons.join(", ")),
                serving_pop,
                tcp_info,
                replay_posture: None,
            }
        }
    }

    /// Project a single-transfer [`baric_net_measure::quality::TransferEvaluation`] into a product
    /// report card row without inflating length-only or rejected transfers into verified goodput.
    #[must_use]
    pub fn from_single_transfer(
        label: impl Into<String>,
        eval: &baric_net_measure::quality::TransferEvaluation,
        elapsed_ms: Option<u64>,
        extra_context: Option<String>,
    ) -> Self {
        let dir_str = match eval.direction {
            baric_net_measure::TransferDirection::Down => "down",
            baric_net_measure::TransferDirection::Up => "up",
        };
        if let Some(&v_mbps) = eval.verified_mbps.as_observed() {
            let method_id = match eval.direction {
                baric_net_measure::TransferDirection::Down => {
                    baric_net_measure::method::ids::HTTP_DOWNLOAD_GOODPUT_V1
                }
                baric_net_measure::TransferDirection::Up => {
                    baric_net_measure::method::ids::HTTP_UPLOAD_GOODPUT_V1
                }
            };
            Self {
                receipt_id: None,
                label: label.into(),
                method_id: method_id.to_string(),
                direction: dir_str.to_string(),
                verdict: NetQualityVerdictKind::VerifiedSingleTransfer,
                proof_grade: eval.proof.as_str().to_string(),
                observed_bytes: eval.observed_bytes,
                credited_bytes: eval.credit_bytes,
                elapsed_ms,
                verified_goodput_mbps: Some(v_mbps),
                length_checked_call_mbps: eval.length_checked_call_mbps.as_observed().copied(),
                non_claim_or_rejection_reason: extra_context,
                serving_pop: None,
                tcp_info: None,
                replay_posture: None,
            }
        } else if let Some(&lcc_mbps) = eval.length_checked_call_mbps.as_observed() {
            let base_reason = eval
                .verified_mbps
                .reason()
                .unwrap_or("no_independent_digest")
                .to_string();
            let reason = match extra_context {
                Some(ctx) if !ctx.is_empty() => format!("{base_reason} ({ctx})"),
                _ => base_reason,
            };
            Self {
                receipt_id: None,
                label: label.into(),
                method_id: baric_net_measure::method::ids::HTTP_LENGTH_CHECKED_CALL_V1.to_string(),
                direction: dir_str.to_string(),
                verdict: NetQualityVerdictKind::UnverifiedLengthCheckedCall,
                proof_grade: eval.proof.as_str().to_string(),
                observed_bytes: eval.observed_bytes,
                credited_bytes: eval.credit_bytes,
                elapsed_ms,
                verified_goodput_mbps: None,
                length_checked_call_mbps: Some(lcc_mbps),
                non_claim_or_rejection_reason: Some(reason),
                serving_pop: None,
                tcp_info: None,
                replay_posture: None,
            }
        } else {
            let method_id = match eval.direction {
                baric_net_measure::TransferDirection::Down => {
                    baric_net_measure::method::ids::HTTP_DOWNLOAD_GOODPUT_V1
                }
                baric_net_measure::TransferDirection::Up => {
                    baric_net_measure::method::ids::HTTP_UPLOAD_GOODPUT_V1
                }
            };
            let base_reason = eval
                .verified_mbps
                .reason()
                .unwrap_or("proof_rejected")
                .to_string();
            let reason = match extra_context {
                Some(ctx) if !ctx.is_empty() => format!("{base_reason} ({ctx})"),
                _ => base_reason,
            };
            Self {
                receipt_id: None,
                label: label.into(),
                method_id: method_id.to_string(),
                direction: dir_str.to_string(),
                verdict: NetQualityVerdictKind::ProofRejected,
                proof_grade: eval.proof.as_str().to_string(),
                observed_bytes: eval.observed_bytes,
                credited_bytes: eval.credit_bytes,
                elapsed_ms,
                verified_goodput_mbps: None,
                length_checked_call_mbps: None,
                non_claim_or_rejection_reason: Some(reason),
                serving_pop: None,
                tcp_info: None,
                replay_posture: None,
            }
        }
    }

    /// Project a length-checked multi-transfer window lacking an independent expected digest into
    /// a descriptive `UNVERIFIED_LENGTH_CHECKED_CALL` report card (`credited_bytes = 0`,
    /// `verified_goodput_mbps = None`).
    #[allow(clippy::too_many_arguments)]
    #[must_use]
    pub fn from_descriptive_length_window(
        label: impl Into<String>,
        direction: baric_net_measure::TransferDirection,
        observed_bytes: u64,
        measured_length_matched_bytes: u64,
        elapsed_ms: u64,
        serving_pop: Option<String>,
        tcp_info: Option<TcpSocketInfoSnapshot>,
        reason_detail: Option<String>,
    ) -> Self {
        let dir_str = match direction {
            baric_net_measure::TransferDirection::Down => "down",
            baric_net_measure::TransferDirection::Up => "up",
        };
        let rate = baric_net_measure::quality::compute_decimal_mbps(
            measured_length_matched_bytes,
            Some(elapsed_ms),
        )
        .as_observed()
        .copied();
        let reason = match reason_detail {
            Some(extra) if !extra.trim().is_empty() => format!("no_independent_digest ({extra})"),
            _ => "no_independent_digest".to_string(),
        };
        match rate {
            Some(lcc) if lcc.is_finite() && measured_length_matched_bytes > 0 => Self {
                receipt_id: None,
                label: label.into(),
                method_id: baric_net_measure::method::ids::HTTP_LENGTH_CHECKED_CALL_V1.to_string(),
                direction: dir_str.to_string(),
                verdict: NetQualityVerdictKind::UnverifiedLengthCheckedCall,
                proof_grade: "length_matched".to_string(),
                observed_bytes,
                credited_bytes: 0,
                elapsed_ms: Some(elapsed_ms),
                verified_goodput_mbps: None,
                length_checked_call_mbps: Some(lcc),
                non_claim_or_rejection_reason: Some(reason),
                serving_pop,
                tcp_info,
                replay_posture: None,
            },
            _ => Self {
                receipt_id: None,
                label: label.into(),
                method_id: baric_net_measure::method::ids::HTTP_LENGTH_CHECKED_CALL_V1.to_string(),
                direction: dir_str.to_string(),
                verdict: NetQualityVerdictKind::ProofRejected,
                proof_grade: "unverified_window".to_string(),
                observed_bytes,
                credited_bytes: 0,
                elapsed_ms: Some(elapsed_ms),
                verified_goodput_mbps: None,
                length_checked_call_mbps: None,
                non_claim_or_rejection_reason: Some("invalid_descriptive_window".to_string()),
                serving_pop,
                tcp_info,
                replay_posture: None,
            },
        }
    }

    /// Validate structural, method-proof association, and rate-arithmetic invariants of a
    /// serialized/replayed [`NetQualityEvaluationSummary`] so tampered or inconsistent cards
    /// (such as `999 Mbps`, `elapsed_ms == 0`, or `proof_grade == "length_matched"` paired with
    /// `VerifiedWindowGoodput`) fail closed.
    #[must_use]
    pub fn with_receipt_id(mut self, receipt_id: Option<String>) -> Self {
        self.receipt_id = receipt_id;
        self
    }

    pub fn validate_invariants(&self) -> Result<(), String> {
        if let Some(rid) = &self.receipt_id
            && !is_valid_net_quality_receipt_id(rid)
        {
            return Err(format!(
                "invalid net_quality_evaluations entry '{}': malformed receipt_id '{rid}'",
                self.label
            ));
        }
        if self.direction != "down" && self.direction != "up" {
            return Err(format!(
                "invalid net_quality_evaluations entry '{}': unsupported direction '{}' (expected 'down' or 'up')",
                self.label, self.direction
            ));
        }

        match self.verdict {
            NetQualityVerdictKind::VerifiedWindowGoodput
            | NetQualityVerdictKind::VerifiedSingleTransfer => {
                let (expected_method, expected_proof) = if self.direction == "down" {
                    (
                        baric_net_measure::method::ids::HTTP_DOWNLOAD_GOODPUT_V1,
                        "integrity_verified",
                    )
                } else {
                    (
                        baric_net_measure::method::ids::HTTP_UPLOAD_GOODPUT_V1,
                        "receiver_integrity_verified",
                    )
                };
                if self.method_id != expected_method {
                    return Err(format!(
                        "invalid net_quality_evaluations entry '{}': {} on direction '{}' requires method_id '{}', got '{}'",
                        self.label,
                        self.verdict.badge(),
                        self.direction,
                        expected_method,
                        self.method_id
                    ));
                }
                if self.proof_grade != expected_proof {
                    return Err(format!(
                        "invalid net_quality_evaluations entry '{}': {} on direction '{}' requires proof_grade '{}', got '{}'",
                        self.label,
                        self.verdict.badge(),
                        self.direction,
                        expected_proof,
                        self.proof_grade
                    ));
                }
                if self.credited_bytes == 0 {
                    return Err(format!(
                        "invalid net_quality_evaluations entry '{}': {} requires credited_bytes > 0",
                        self.label,
                        self.verdict.badge()
                    ));
                }
                if self.observed_bytes < self.credited_bytes {
                    return Err(format!(
                        "invalid net_quality_evaluations entry '{}': observed_bytes ({}) < credited_bytes ({})",
                        self.label, self.observed_bytes, self.credited_bytes
                    ));
                }
                let Some(ms) = self.elapsed_ms.filter(|&m| m > 0) else {
                    return Err(format!(
                        "invalid net_quality_evaluations entry '{}': {} requires elapsed_ms > 0",
                        self.label,
                        self.verdict.badge()
                    ));
                };
                let Some(mbps) = self.verified_goodput_mbps else {
                    return Err(format!(
                        "invalid net_quality_evaluations entry '{}': {} missing verified_goodput_mbps",
                        self.label,
                        self.verdict.badge()
                    ));
                };
                if !mbps.is_finite() || mbps <= 0.0 {
                    return Err(format!(
                        "invalid net_quality_evaluations entry '{}': {} has non-positive or non-finite verified_goodput_mbps ({mbps})",
                        self.label,
                        self.verdict.badge()
                    ));
                }
                let expected_mbps = (self.credited_bytes as f64 * 8.0) / (ms as f64 * 1_000.0);
                let tol = (expected_mbps.abs() * 1e-4).max(1e-4);
                if (mbps - expected_mbps).abs() > tol {
                    return Err(format!(
                        "invalid net_quality_evaluations entry '{}': verified_goodput_mbps ({mbps:.6}) mismatches arithmetic rate ({expected_mbps:.6}) for credited_bytes={} over elapsed_ms={ms}",
                        self.label, self.credited_bytes
                    ));
                }
            }
            NetQualityVerdictKind::UnverifiedLengthCheckedCall => {
                if self.replay_posture.is_some() {
                    return Err(format!(
                        "invalid net_quality_evaluations entry '{}': UNVERIFIED_LENGTH_CHECKED_CALL must not carry replay_posture",
                        self.label
                    ));
                }
                if self.verified_goodput_mbps.is_some() {
                    return Err(format!(
                        "invalid net_quality_evaluations entry '{}': UNVERIFIED_LENGTH_CHECKED_CALL must not carry verified_goodput_mbps",
                        self.label
                    ));
                }
                if self.credited_bytes != 0 {
                    return Err(format!(
                        "invalid net_quality_evaluations entry '{}': UNVERIFIED_LENGTH_CHECKED_CALL must have credited_bytes == 0",
                        self.label
                    ));
                }
                if self.method_id != baric_net_measure::method::ids::HTTP_LENGTH_CHECKED_CALL_V1 {
                    return Err(format!(
                        "invalid net_quality_evaluations entry '{}': UNVERIFIED_LENGTH_CHECKED_CALL requires method_id '{}', got '{}'",
                        self.label,
                        baric_net_measure::method::ids::HTTP_LENGTH_CHECKED_CALL_V1,
                        self.method_id
                    ));
                }
                if self.proof_grade != "length_matched" {
                    return Err(format!(
                        "invalid net_quality_evaluations entry '{}': UNVERIFIED_LENGTH_CHECKED_CALL requires proof_grade 'length_matched', got '{}'",
                        self.label, self.proof_grade
                    ));
                }
                if self.observed_bytes == 0 {
                    return Err(format!(
                        "invalid net_quality_evaluations entry '{}': UNVERIFIED_LENGTH_CHECKED_CALL requires observed_bytes > 0",
                        self.label
                    ));
                }
                let Some(ms) = self.elapsed_ms.filter(|&m| m > 0) else {
                    return Err(format!(
                        "invalid net_quality_evaluations entry '{}': UNVERIFIED_LENGTH_CHECKED_CALL requires elapsed_ms > 0",
                        self.label
                    ));
                };
                let Some(lcc) = self.length_checked_call_mbps else {
                    return Err(format!(
                        "invalid net_quality_evaluations entry '{}': UNVERIFIED_LENGTH_CHECKED_CALL missing length_checked_call_mbps",
                        self.label
                    ));
                };
                if !lcc.is_finite() || lcc <= 0.0 {
                    return Err(format!(
                        "invalid net_quality_evaluations entry '{}': invalid length_checked_call_mbps ({lcc})",
                        self.label
                    ));
                }
                let upper_bound_mbps = (self.observed_bytes as f64 * 8.0) / (ms as f64 * 1_000.0);
                if lcc > upper_bound_mbps * 1.0002 + 1e-3 {
                    return Err(format!(
                        "invalid net_quality_evaluations entry '{}': length_checked_call_mbps ({lcc:.6}) exceeds observed_bytes={} over elapsed_ms={ms} ceiling ({upper_bound_mbps:.6})",
                        self.label, self.observed_bytes
                    ));
                }
            }
            NetQualityVerdictKind::ProofRejected => {
                if self.replay_posture.is_some() {
                    return Err(format!(
                        "invalid net_quality_evaluations entry '{}': PROOF_REJECTED must not carry replay_posture",
                        self.label
                    ));
                }
                if self.verified_goodput_mbps.is_some() {
                    return Err(format!(
                        "invalid net_quality_evaluations entry '{}': PROOF_REJECTED must not carry verified_goodput_mbps",
                        self.label
                    ));
                }
                if self.credited_bytes != 0 {
                    return Err(format!(
                        "invalid net_quality_evaluations entry '{}': PROOF_REJECTED must have credited_bytes == 0",
                        self.label
                    ));
                }
            }
        }
        Ok(())
    }
}

/// Persistable execution receipt attached to `report.v1` `EvidenceReport` and staged session
/// journals when running `baric net --qualify-download-url`, preserving sanitized target identity,
/// budget accounting, HTTP negotiation, `Content-Range` bounds, and matched idle/loaded HTTP probe
/// telemetry across `baric analyze` and `baric replay`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct NetQualityRunReceiptV1 {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub receipt_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    pub url: String,
    pub family: crate::IpFamily,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observed_peer: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observed_http: Option<baric_net_measure::HttpProtocol>,
    pub streams: usize,
    pub independent_digest_supplied: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub requested_range_inclusive: Option<(u64, u64)>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub response_content_range: Option<baric_net_measure::quality::ContentRangeResp>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_exact_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub configured_expected_total_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub configured_expected_sha256_hex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub payload_identity: Option<baric_net_measure::quality::PayloadSliceIdentity>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observed_sha256_hex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub serving_pop: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_timing: Option<String>,
    pub budget_receipt: baric_net_measure::budget::ResourceReceipt,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub idle_http_latency: Option<baric_net_measure::quality::ScheduledLatencySeriesReport>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub loaded_http_coverage: Option<baric_net_measure::quality::LoadedLatencyCoverageReport>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub loaded_http_latency: Option<baric_net_measure::quality::ScheduledLatencySeriesReport>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub concurrent_probes_descriptive_latency:
        Option<baric_net_measure::quality::ScheduledLatencySeriesReport>,
}

impl NetQualityRunReceiptV1 {
    /// Sanitize a target URL before persisting into session journals, `report.v1`, or Share Wall
    /// bundles: strips `userinfo@`, fragments, and secret query tokens while preserving safe
    /// numeric `bytes=<N>` parameters and scrubbing raw IPv4/IPv6/home-path literals.
    #[must_use]
    pub fn sanitize_url_for_persistence(raw_url: &str) -> String {
        let trimmed = raw_url.trim();
        let without_frag = trimmed.split('#').next().unwrap_or(trimmed);
        let (base_part, query_opt) = match without_frag.split_once('?') {
            Some((b, q)) => (b, Some(q)),
            None => (without_frag, None),
        };
        let clean_base = if let Some((scheme, rest)) = base_part.split_once("://") {
            let (authority, path) = match rest.find('/') {
                Some(idx) => (&rest[..idx], &rest[idx..]),
                None => (rest, ""),
            };
            let host_port = authority.rsplit_once('@').map_or(authority, |(_, hp)| hp);
            format!("{scheme}://{host_port}{path}")
        } else {
            base_part.to_string()
        };
        let rebuilt = if let Some(q) = query_opt {
            let mut safe_pairs = Vec::new();
            for pair in q.split('&').filter(|p| !p.is_empty()) {
                if let Some((k, v)) = pair.split_once('=') {
                    if k.eq_ignore_ascii_case("bytes")
                        && !v.is_empty()
                        && v.bytes().all(|b| b.is_ascii_digit())
                    {
                        safe_pairs.push(format!("{k}={v}"));
                    } else {
                        safe_pairs.push(format!("{k}=[REDACTED]"));
                    }
                } else {
                    safe_pairs.push("[REDACTED]".to_string());
                }
            }
            if safe_pairs.is_empty() {
                clean_base
            } else {
                format!("{clean_base}?{}", safe_pairs.join("&"))
            }
        } else {
            clean_base
        };
        crate::redact_yabs_public_text(&rebuilt)
    }

    /// Return a redacted copy suitable for persistence in staged session journals, `baric.bundle.v1`,
    /// `report.v1`, and Cloud Share Wall storage.
    #[must_use]
    pub fn redacted_for_persistence(&self) -> Self {
        let mut out = self.clone();
        out.url = Self::sanitize_url_for_persistence(&self.url);
        out.observed_peer = self
            .observed_peer
            .as_deref()
            .map(crate::redact_yabs_public_text);
        if let Some(pid) = &self.payload_identity {
            let clean_obj = Self::sanitize_url_for_persistence(pid.stable_object_id());
            out.payload_identity = Some(
                baric_net_measure::quality::PayloadSliceIdentity::new(
                    clean_obj,
                    pid.representation(),
                )
                .with_immutable_version(pid.immutable_version().map(crate::redact_yabs_public_text))
                .with_expected_sha256_hex(pid.expected_sha256_hex().map(str::to_string)),
            );
        }
        out
    }

    /// Validate structural invariants of a persisted run receipt.
    pub fn validate_invariants(&self) -> Result<(), String> {
        let lbl = self.label.as_deref().unwrap_or("net-quality-receipt");
        if let Some(rid) = &self.receipt_id
            && !is_valid_net_quality_receipt_id(rid)
        {
            return Err(format!(
                "invalid net_quality_receipts entry '{lbl}': malformed receipt_id '{rid}'"
            ));
        }
        if self.streams == 0 {
            return Err(format!(
                "invalid net_quality_receipts entry '{lbl}': streams must be >= 1"
            ));
        }
        if let Some((rs, re)) = self.requested_range_inclusive {
            if re < rs {
                return Err(format!(
                    "invalid net_quality_receipts entry '{lbl}': requested_range_inclusive end ({re}) < start ({rs})"
                ));
            }
            let Some(span) = (re - rs).checked_add(1) else {
                return Err(format!(
                    "invalid net_quality_receipts entry '{lbl}': requested_range_inclusive ({rs}..={re}) byte length overflows u64"
                ));
            };
            if let Some(tot) = self.configured_expected_total_bytes
                && (tot <= re || tot < span)
            {
                return Err(format!(
                    "invalid net_quality_receipts entry '{lbl}': configured_expected_total_bytes ({tot}) cannot cover requested_range_inclusive ({rs}..={re})"
                ));
            }
        }
        if let Some(exp_sha) = &self.configured_expected_sha256_hex {
            let valid_hex = exp_sha.len() == 64 && exp_sha.bytes().all(|b| b.is_ascii_hexdigit());
            if !valid_hex {
                return Err(format!(
                    "invalid net_quality_receipts entry '{lbl}': configured_expected_sha256_hex must be 64 hex chars"
                ));
            }
        }
        if let (Some(tot), Some(cr)) = (
            self.configured_expected_total_bytes,
            self.response_content_range,
        ) && let Some(resp_tot) = cr.complete_length
            && resp_tot != tot
        {
            return Err(format!(
                "invalid net_quality_receipts entry '{lbl}': response_content_range complete_length ({resp_tot}) != configured_expected_total_bytes ({tot})"
            ));
        }
        if let Some(loaded) = &self.loaded_http_latency
            && (loaded.publish_tail_claim || loaded.publish_variation_claim)
        {
            let cov_ok = self.loaded_http_coverage.as_ref().is_some_and(|cov| {
                cov.compare_loaded_p95
                    && cov.eligible >= baric_net_measure::quality::MIN_SAMPLES_FOR_P95_CLAIM
                    && cov.completed_outside_load == 0
                    && cov.duplicate_slots == 0
                    && cov.out_of_order_slots == 0
                    && cov.invalid_timing_slots == 0
                    && cov.dropped == 0
                    && cov.failed == 0
            });
            if !cov_ok {
                return Err(format!(
                    "invalid net_quality_receipts entry '{lbl}': loaded_http_latency asserts publication claim while loaded_http_coverage.compare_loaded_p95 is false"
                ));
            }
        }
        if let Some(pid) = &self.payload_identity {
            if let Some(pid_sha) = pid.expected_sha256_hex() {
                let valid_hex =
                    pid_sha.len() == 64 && pid_sha.bytes().all(|b| b.is_ascii_hexdigit());
                if !valid_hex {
                    return Err(format!(
                        "invalid net_quality_receipts entry '{lbl}': payload_identity expected_sha256_hex must be 64 hex chars"
                    ));
                }
                if let Some(cfg_sha) = &self.configured_expected_sha256_hex
                    && !pid_sha.eq_ignore_ascii_case(cfg_sha)
                {
                    return Err(format!(
                        "invalid net_quality_receipts entry '{lbl}': payload_identity expected_sha256_hex contradicts configured_expected_sha256_hex"
                    ));
                }
            }
            match pid.representation() {
                baric_net_measure::quality::PayloadRepresentation::ByteRange {
                    start,
                    end_inclusive,
                    total_object_bytes: _,
                } => {
                    if end_inclusive < start {
                        return Err(format!(
                            "invalid net_quality_receipts entry '{lbl}': payload_identity byte_range end ({end_inclusive}) < start ({start})"
                        ));
                    }
                    let Some(pid_span) = (end_inclusive - start).checked_add(1) else {
                        return Err(format!(
                            "invalid net_quality_receipts entry '{lbl}': payload_identity byte_range ({start}..={end_inclusive}) overflows u64"
                        ));
                    };
                    match self.requested_range_inclusive {
                        Some((rs, re)) if (rs, re) == (start, end_inclusive) => {}
                        Some((rs, re)) => {
                            return Err(format!(
                                "invalid net_quality_receipts entry '{lbl}': payload_identity byte_range ({start}..={end_inclusive}) contradicts requested_range_inclusive ({rs}..={re})"
                            ));
                        }
                        None => {
                            return Err(format!(
                                "invalid net_quality_receipts entry '{lbl}': payload_identity byte_range ({start}..={end_inclusive}) contradicts full-object transfer without requested_range_inclusive"
                            ));
                        }
                    }
                    if let Some(exact) = self.target_exact_bytes
                        && exact != pid_span
                    {
                        return Err(format!(
                            "invalid net_quality_receipts entry '{lbl}': payload_identity byte_range span ({pid_span}) != target_exact_bytes ({exact})"
                        ));
                    }
                }
                baric_net_measure::quality::PayloadRepresentation::FullObject { total_bytes } => {
                    if self.requested_range_inclusive.is_some() {
                        return Err(format!(
                            "invalid net_quality_receipts entry '{lbl}': payload_identity full_object contradicts requested_range_inclusive"
                        ));
                    }
                    if total_bytes == 0 {
                        return Err(format!(
                            "invalid net_quality_receipts entry '{lbl}': payload_identity full_object total_bytes must be > 0"
                        ));
                    }
                    if let Some(exact) = self.target_exact_bytes
                        && total_bytes != exact
                    {
                        return Err(format!(
                            "invalid net_quality_receipts entry '{lbl}': payload_identity full_object total_bytes ({total_bytes}) != target_exact_bytes ({exact})"
                        ));
                    }
                    if let Some(cfg_tot) = self.configured_expected_total_bytes
                        && total_bytes != cfg_tot
                    {
                        return Err(format!(
                            "invalid net_quality_receipts entry '{lbl}': payload_identity full_object total_bytes ({total_bytes}) != configured_expected_total_bytes ({cfg_tot})"
                        ));
                    }
                }
            }
        }
        if let Some(desc) = &self.concurrent_probes_descriptive_latency
            && (desc.publish_tail_claim || desc.publish_variation_claim)
        {
            return Err(format!(
                "invalid net_quality_receipts entry '{lbl}': concurrent_probes_descriptive_latency must never assert publication claims"
            ));
        }
        Ok(())
    }
}

/// Seed-chained execution state digest cross-checked against monotonic wall time
/// and process CPU time deltas to deter forged static JSON benchmark submissions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecutionProofDigestV1 {
    pub edition: String,
    pub seed_hex: String,
    pub chained_state_hex: String,
    pub primitives_executed: u8,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proc_cpu_time_ms_delta: Option<u64>,
}

/// Deterministic 64-bit SplitMix/FNV-class state mixer chaining each executed primitive's
/// runtime output state into `ExecutionProofDigestV1`.
pub fn chain_execution_digest_step(prev_state: u64, primitive_tag: &str, observed_mix: u64) -> u64 {
    let mut h = prev_state ^ 0x9E37_79B9_7F4A_7C15;
    for &b in primitive_tag.as_bytes() {
        h ^= b as u64;
        h = h.wrapping_mul(0x0100_0000_01B3).rotate_left(13);
    }
    let mut z = h ^ observed_mix.wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

/// Verifiable post-run resource consumption receipt proving TOS safety and SSD wear restraint (`F18`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResourceBudgetReceipt {
    pub wall_time_ms: u64,
    pub temp_disk_bytes_written: u64,
    pub temp_files_unlinked: bool,
    pub outbound_net_bytes_est: u64,
    pub peak_rss_kib: u64,
    pub inbound_ports_opened: u16,
    pub circuit_breaker_tripped: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub execution_digest: Option<ExecutionProofDigestV1>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub cancel_requested: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workers_joined: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cleanup_verified: Option<bool>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub idle_guard_unverified_signals: Vec<String>,
}

/// Machine-readable benchmark sweep completion state decoupled from CLI exit code `0` (`F13`, `F18`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SweepExecutionStateV1 {
    Completed,
    SkippedIdleGuard,
    Partial,
    Failed,
}

impl SweepExecutionStateV1 {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Completed => "completed",
            Self::SkippedIdleGuard => "skipped_idle_guard",
            Self::Partial => "partial",
            Self::Failed => "failed",
        }
    }
}

/// Non-rankable coverage & variant metadata attached when a BB-26 track lacks full comparable evidence (`F04`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrackScoreMetadataV1 {
    pub comparable: bool,
    pub score_variant: String,
    pub method_version: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub coverage_mask: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub partial_wal_sync_subindex: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub historical_unverified_index: Option<u32>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CapabilityGateStatus {
    Pass,
    Degraded,
    Blocked,
    Unmeasured,
}

impl CapabilityGateStatus {
    pub fn as_badge(&self) -> &'static str {
        match self {
            Self::Pass => "PASS",
            Self::Degraded => "DEGRADED",
            Self::Blocked => "BLOCKED",
            Self::Unmeasured => "UNMEASURED",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapabilityGateReport {
    pub gate_id: String,
    pub track: String,
    pub title: String,
    pub status: CapabilityGateStatus,
    pub summary: String,
    pub observed_evidence: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub missing_evidence: Vec<String>,
}

/// Track C: TLS 1.3 ECDHE/AEAD crypto, listener-free `socketpair` + `sendfile`
/// zero-copy static serving, and listener-free `AF_UNIX` `SOCK_DGRAM` (`1200B`) IPC burst pacing
/// telemetry (`0` bound IP ports; excluded from UDP/QUIC loss scoring & buffer attribution).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EdgeTlsStaticBench {
    pub x25519_handshakes_per_sec: f32,
    pub p256_handshakes_per_sec: f32,
    pub aes_128_gcm_mib_s: f32,
    pub chacha20_poly1305_mib_s: f32,
    pub aead_aes_over_chacha_ratio: f32,
    pub sendfile_mib_s: f32,
    pub sendfile_burst_lat: LatencyPercentiles,
    pub udp_dgram_burst_sent: u32,
    pub udp_dgram_burst_delivered: u32,
    pub udp_dgram_drop_pct: f32,
}

/// Two-layer `BaricBench-26 (BB-26)` open evaluation summary:
/// 1. Explicit real-world Capability Gates (`PASS | DEGRADED | BLOCKED | UNMEASURED`)
/// 2. Reference-Normalized Track Indices (`1000 = 1 Dedicated AMD EPYC Zen 4 vCPU + Local NVMe SSD`)
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BaricBenchSummaryV1 {
    pub edition: String,
    pub reference_anchor: u32,
    pub reference_baseline: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compute_1c_index: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub track_b_dev_hmr_index: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub track_c_edge_http3_index: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub track_d_storage_index: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub track_d_score_meta: Option<TrackScoreMetadataV1>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replay_verification: Option<String>,
    pub capability_gates: Vec<CapabilityGateReport>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct BenchmarkSuiteResult {
    #[serde(default)]
    pub wdl_compute: Option<WdlComputeBench>,
    pub tx_storage: Option<TxStorageBench>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vfs_meta: Option<VfsMetadataBench>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bundler_burst: Option<BundlerBurstBench>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub edge_tls_static: Option<EdgeTlsStaticBench>,
    pub sustained_burst: Option<SustainedBurstBench>,
    pub sched_jitter: Option<SchedJitterBench>,
    pub media: Option<MediaCapabilityBench>,
    pub net_path: Option<NetPathBench>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub baricbench: Option<BaricBenchSummaryV1>,
    #[serde(default)]
    pub primitive_errors: Vec<String>,
    pub receipt: ResourceBudgetReceipt,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub captured_at_unix: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_frame_seq: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub telemetry_during_sweep: Option<PressureTelemetry>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub execution_state: Option<SweepExecutionStateV1>,
}

impl BenchmarkSuiteResult {
    #[must_use]
    pub fn has_any_active_primitive(&self) -> bool {
        self.wdl_compute.is_some()
            || self.tx_storage.is_some()
            || self.vfs_meta.is_some()
            || self.bundler_burst.is_some()
            || self.edge_tls_static.is_some()
            || self.sustained_burst.is_some()
            || self.sched_jitter.is_some()
            || self.media.is_some()
    }

    #[must_use]
    pub fn resolved_execution_state(&self) -> SweepExecutionStateV1 {
        if let Some(st) = self.execution_state {
            return st;
        }
        let any_active = self.has_any_active_primitive();
        if self.receipt.circuit_breaker_tripped.is_some() && !any_active {
            SweepExecutionStateV1::SkippedIdleGuard
        } else if !self.primitive_errors.is_empty() || self.receipt.cancel_requested {
            if any_active {
                SweepExecutionStateV1::Partial
            } else {
                SweepExecutionStateV1::Failed
            }
        } else if any_active || self.net_path.is_some() {
            SweepExecutionStateV1::Completed
        } else {
            SweepExecutionStateV1::SkippedIdleGuard
        }
    }
}

struct EffectiveMemoryPosture {
    eff_ram_mib: Option<u64>,
    ram_cgroup_capped: bool,
    /// `Some(true)` if usable swap/zram cushion (`>= 1 MiB` or zram) applies to the effective
    /// memory ceiling; `Some(false)` if cgroup `memory.max` caps the container below host RAM
    /// (aligning with `EffectiveCapacity::from_report` in `catalog.rs`) or zero swap is observed;
    /// `None` if swap capacity is unmeasured and no zram/cgroup-cap override applies.
    swap_cushion: Option<bool>,
}

fn effective_guest_memory_posture(
    inv: &HostInventory,
    tel: &PressureTelemetry,
) -> EffectiveMemoryPosture {
    let host_bytes = inv
        .memory
        .mem_total_kib
        .as_observed()
        .copied()
        .filter(|&k| k > 0)
        .map(|k| k.saturating_mul(1024));
    let cg_bytes = tel.cgroup.resolved_effective_memory_max_bytes();

    let (eff_ram_mib, ram_cgroup_capped) = match (host_bytes, cg_bytes) {
        (Some(hb), Some(cb)) => (Some(hb.min(cb) / (1024 * 1024)), cb < hb),
        (Some(hb), None) => (Some(hb / (1024 * 1024)), false),
        (None, Some(cb)) => (Some(cb / (1024 * 1024)), true),
        (None, None) => (None, false),
    };

    let swap_cushion = if ram_cgroup_capped {
        Some(false)
    } else if inv.memory.zram_devices_present {
        Some(true)
    } else {
        inv.memory
            .swap_total_kib
            .as_observed()
            .map(|&k| (k / 1024) >= 1)
    };

    EffectiveMemoryPosture {
        eff_ram_mib,
        ram_cgroup_capped,
        swap_cushion,
    }
}

fn push_missing_ram_reasons(
    inv: &HostInventory,
    tel: &PressureTelemetry,
    missing: &mut Vec<String>,
) {
    if let Some(r) = inv.memory.mem_total_kib.missing_reason() {
        missing.push(format!("memory.mem_total_kib: {r}"));
    } else {
        missing.push("memory.mem_total_kib: zero or unobserved".to_string());
    }
    if let Some(r) = tel.cgroup.memory_max_bytes.missing_reason() {
        missing.push(format!("cgroup.memory_max_bytes: {r}"));
    }
}

fn clamp_bb26_index(norm_ratio: f64) -> Option<u32> {
    if !norm_ratio.is_finite() || norm_ratio <= 0.0 {
        return None;
    }
    let idx = (norm_ratio * (BARICBENCH_REFERENCE_INDEX as f64)).round();
    Some(idx.clamp(10.0, 25_000.0) as u32)
}

/// Pure, deterministic `BaricBench-26 (BB-26)` evaluator.
/// Never fabricates scores or `0` counters when probes are unmeasured or masked (`TriState`).
pub fn evaluate_baricbench_26(
    inv: &HostInventory,
    tel: &PressureTelemetry,
    suite: Option<&BenchmarkSuiteResult>,
) -> BaricBenchSummaryV1 {
    let mem_posture = effective_guest_memory_posture(inv, tel);
    let eff_ram_mib = mem_posture.eff_ram_mib;

    // -------------------------------------------------------------------------
    // 1. Track A Capability Gate: AI Coding Agent & CLI (`Codex` / `Claude Code`)
    // -------------------------------------------------------------------------
    let mut a_status = CapabilityGateStatus::Pass;
    let mut a_reasons: Vec<String> = Vec::new();
    let mut a_observed: Vec<String> = Vec::new();
    let mut a_missing: Vec<String> = Vec::new();
    let mut a_isa_ready = !inv.cpu.is_x86_64();
    let mut a_ram_ready = false;
    let mut a_ptmx_ready = false;
    let mut a_pids_ready = false;
    let mut a_rlimit_ready = false;
    let mut a_landlock_ready = false;
    let mut a_userns_ready = false;
    let mut a_overcommit_ready = false;

    if inv.cpu.is_x86_64() {
        match inv.cpu.x86_64_v2_support() {
            Some(false) => {
                a_status = CapabilityGateStatus::Blocked;
                a_reasons.push("CPU lacks x86-64-v2 (SSE4.2/POPCNT), causing SIGILL in modern Node/Bun/Rust CLIs".to_string());
                a_observed.push("x86_64_abi=v1_only".to_string());
            }
            Some(true) => match inv.cpu.x86_64_v3_support() {
                Some(true) => {
                    a_isa_ready = true;
                    a_observed.push("x86_64_abi=v3_ready".to_string());
                }
                Some(false) => {
                    a_isa_ready = true;
                    a_status = CapabilityGateStatus::Degraded;
                    a_reasons.push("CPU masks x86-64-v3 (AVX2/BMI2/FMA); Bun requires baseline build and SIMD tokenizers fall back".to_string());
                    a_observed.push("x86_64_abi=v2_no_avx2_fma".to_string());
                }
                None => {
                    a_observed.push("x86_64_abi=v2_verified_v3_unmeasured".to_string());
                    a_missing.push(
                        "cpu.isa_flags.x86_64_v3: extended bmi2/fma flags not captured".to_string(),
                    );
                }
            },
            None => {
                a_missing.push(
                    "cpu.isa_flags.x86_64_v2: extended sse4_2/popcnt flags not captured"
                        .to_string(),
                );
            }
        }
    } else if inv.cpu.isa_flags.neon {
        a_observed.push("arm64_asimd=ready".to_string());
    }

    if let Some(ram_mib) = eff_ram_mib {
        a_observed.push(format!("effective_ram={ram_mib}MiB"));
        if ram_mib >= 512 {
            a_ram_ready = true;
        } else {
            match mem_posture.swap_cushion {
                Some(true) => {
                    a_ram_ready = true;
                }
                Some(false) => {
                    a_status = CapabilityGateStatus::Blocked;
                    let cap_note = if mem_posture.ram_cgroup_capped {
                        " (cgroup memory.max hard cap; host swap not credited)"
                    } else {
                        " without swap/zram"
                    };
                    a_reasons.push(format!(
                        "effective RAM {ram_mib} MiB{cap_note} cannot sustain Node/Bun/Rust agent CLI + MCP subprocesses"
                    ));
                }
                None => {
                    if let Some(r) = inv.memory.swap_total_kib.missing_reason() {
                        a_missing.push(format!("memory.swap_total_kib: {r}"));
                    }
                }
            }
        }
    } else {
        push_missing_ram_reasons(inv, tel, &mut a_missing);
    }

    if let Some(sb) = &inv.runtime_sandbox {
        match sb.ptmx_accessible.as_observed() {
            Some(true) => {
                a_ptmx_ready = true;
                a_observed.push("ptmx=accessible".to_string());
            }
            Some(false) => {
                a_status = CapabilityGateStatus::Blocked;
                a_reasons.push(
                    "/dev/ptmx inaccessible (PTY interactive CLI tool execution blocked)"
                        .to_string(),
                );
                a_observed.push("ptmx=denied".to_string());
            }
            None => {
                if let Some(r) = sb.ptmx_accessible.missing_reason() {
                    a_missing.push(format!("runtime_sandbox.ptmx_accessible: {r}"));
                }
            }
        }

        match &sb.cgroup_pids_max {
            TriState::Observed {
                value: Some(max_pids),
            } => {
                a_pids_ready = true;
                a_observed.push(format!("cgroup_pids_max={max_pids}"));
                if *max_pids < 32 {
                    a_status = CapabilityGateStatus::Blocked;
                    a_reasons.push(format!(
                        "cgroup pids.max={max_pids} (<32) blocks agent CLI + git/rg/MCP thread creation"
                    ));
                } else if *max_pids < 128 && a_status == CapabilityGateStatus::Pass {
                    a_status = CapabilityGateStatus::Degraded;
                    a_reasons.push(format!(
                        "tight cgroup pids.max={max_pids} (<128) constrains concurrent MCP server trees"
                    ));
                }
            }
            TriState::Observed { value: None } => {
                a_pids_ready = true;
                a_observed.push("cgroup_pids_max=unlimited".to_string());
            }
            TriState::Unsupported { .. } => {
                a_pids_ready = true;
            }
            TriState::Unknown { reason } => {
                a_missing.push(format!("runtime_sandbox.cgroup_pids_max: {reason}"));
            }
        }

        match sb.rlimit_nproc_soft.as_observed() {
            Some(Some(nproc)) => {
                a_rlimit_ready = true;
                a_observed.push(format!("rlimit_nproc={nproc}"));
                if *nproc < 128 && a_status == CapabilityGateStatus::Pass {
                    a_status = CapabilityGateStatus::Degraded;
                    a_reasons.push(format!("low RLIMIT_NPROC={nproc} (<128)"));
                }
            }
            Some(None) => {
                a_rlimit_ready = true;
                a_observed.push("rlimit_nproc=unlimited".to_string());
            }
            None => {
                if let Some(r) = sb.rlimit_nproc_soft.missing_reason() {
                    a_missing.push(format!("runtime_sandbox.rlimit_nproc_soft: {r}"));
                }
            }
        }

        match sb.landlock_abi_version.as_observed() {
            Some(Some(abi)) => {
                a_landlock_ready = true;
                a_observed.push(format!("landlock=v{abi}"));
            }
            Some(None) => {
                a_observed.push("landlock=unsupported".to_string());
                if a_status == CapabilityGateStatus::Pass {
                    a_status = CapabilityGateStatus::Degraded;
                }
                a_reasons.push("Landlock LSM unsupported by kernel (Codex native Linux filesystem sandbox unavailable)".to_string());
            }
            None => {
                if let Some(r) = sb.landlock_abi_version.missing_reason() {
                    a_missing.push(format!("runtime_sandbox.landlock_abi_version: {r}"));
                }
            }
        }

        match sb.unprivileged_userns.as_observed() {
            Some(UserNsPosture::Allowed) => {
                a_userns_ready = true;
                a_observed.push("userns=allowed".to_string());
            }
            Some(other) => {
                a_observed.push(format!("userns={}", other.short_label()));
                if a_status == CapabilityGateStatus::Pass {
                    a_status = CapabilityGateStatus::Degraded;
                }
                a_reasons.push(format!(
                    "unprivileged CLONE_NEWUSER restricted ({}); bubblewrap/Codex namespace sandbox requires host policy allowance",
                    other.short_label()
                ));
            }
            None => {
                if let Some(r) = sb.unprivileged_userns.missing_reason() {
                    a_missing.push(format!("runtime_sandbox.unprivileged_userns: {r}"));
                }
            }
        }

        match sb.vm_overcommit_memory.as_observed() {
            Some(&ov) => {
                a_overcommit_ready = true;
                if ov == 2 && eff_ram_mib.is_some_and(|ram_mib| ram_mib <= 4096) {
                    a_observed.push("vm.overcommit_memory=2".to_string());
                    if a_status == CapabilityGateStatus::Pass {
                        a_status = CapabilityGateStatus::Degraded;
                    }
                    a_reasons.push("vm.overcommit_memory=2 strict commit accounting risks V8/Bun mmap ENOMEM on <=4 GiB hosts".to_string());
                }
            }
            None => {
                if eff_ram_mib.is_some_and(|ram_mib| ram_mib > 4096) {
                    a_overcommit_ready = true;
                } else if let Some(r) = sb.vm_overcommit_memory.missing_reason() {
                    a_missing.push(format!("runtime_sandbox.vm_overcommit_memory: {r}"));
                }
            }
        }
    } else {
        a_missing
            .push("runtime_sandbox: passive sandbox syscall inventory not captured".to_string());
    }

    if a_status == CapabilityGateStatus::Pass
        && !(a_isa_ready
            && a_ram_ready
            && a_ptmx_ready
            && a_pids_ready
            && a_rlimit_ready
            && a_landlock_ready
            && a_userns_ready
            && a_overcommit_ready)
    {
        a_status = CapabilityGateStatus::Unmeasured;
    }

    let a_summary = if a_reasons.is_empty() {
        match a_status {
            CapabilityGateStatus::Pass => {
                "Landlock + unprivileged userns + PTY + CPU ABI ready for Codex & Claude Code"
                    .to_string()
            }
            _ if !a_missing.is_empty() => format!(
                "Inconclusive Track A sandbox checks ({})",
                a_missing.join(", ")
            ),
            _ => "Runtime sandbox inventory not yet captured".to_string(),
        }
    } else {
        a_reasons.join("; ")
    };

    let gate_a = CapabilityGateReport {
        gate_id: "track_a.agent_cli".to_string(),
        track: "track_a".to_string(),
        title: "Track A: AI Coding Agent & CLI Readiness (Codex / Claude Code)".to_string(),
        status: a_status,
        summary: a_summary,
        observed_evidence: a_observed,
        missing_evidence: a_missing,
    };

    // -------------------------------------------------------------------------
    // 2. Track B Capability Gate: Modern Dev & Monorepo HMR (`Next.js` / `Vite`)
    // -------------------------------------------------------------------------
    let mut b_status = CapabilityGateStatus::Pass;
    let mut b_reasons: Vec<String> = Vec::new();
    let mut b_observed: Vec<String> = Vec::new();
    let mut b_missing: Vec<String> = Vec::new();
    let mut b_ram_ready = false;
    let mut b_watches_ready = false;
    let mut b_instances_ready = false;

    if let Some(ram_mib) = eff_ram_mib {
        b_observed.push(format!("effective_ram={ram_mib}MiB"));
        if ram_mib >= 1024 {
            b_ram_ready = true;
        } else {
            match mem_posture.swap_cushion {
                Some(true) => {
                    b_ram_ready = true;
                }
                Some(false) => {
                    b_status = CapabilityGateStatus::Blocked;
                    let cap_note = if mem_posture.ram_cgroup_capped {
                        " (cgroup memory.max hard cap; host swap not credited)"
                    } else {
                        " without swap/zram"
                    };
                    b_reasons.push(format!(
                        "effective RAM {ram_mib} MiB{cap_note} cannot sustain Next.js / TypeScript dev server"
                    ));
                }
                None => {
                    if let Some(r) = inv.memory.swap_total_kib.missing_reason() {
                        b_missing.push(format!("memory.swap_total_kib: {r}"));
                    }
                }
            }
        }
    } else {
        push_missing_ram_reasons(inv, tel, &mut b_missing);
    }

    if let Some(dl) = &inv.dev_limits {
        match dl.inotify_max_user_watches.as_observed() {
            Some(&watches) => {
                b_watches_ready = true;
                b_observed.push(format!("inotify_watches={watches}"));
                if watches < 65_536 && b_status == CapabilityGateStatus::Pass {
                    b_status = CapabilityGateStatus::Degraded;
                    b_reasons.push(format!(
                        "fs.inotify.max_user_watches={watches} (<65536) risks ENOSPC watcher failure in Next.js/Vite monorepos"
                    ));
                }
            }
            None => {
                if let Some(r) = dl.inotify_max_user_watches.missing_reason() {
                    b_missing.push(format!("dev_limits.inotify_max_user_watches: {r}"));
                }
            }
        }
        match dl.inotify_max_user_instances.as_observed() {
            Some(&inst) => {
                b_instances_ready = true;
                b_observed.push(format!("inotify_instances={inst}"));
                if inst < 128 && b_status == CapabilityGateStatus::Pass {
                    b_status = CapabilityGateStatus::Degraded;
                    b_reasons.push(format!("fs.inotify.max_user_instances={inst} (<128)"));
                }
            }
            None => {
                if let Some(r) = dl.inotify_max_user_instances.missing_reason() {
                    b_missing.push(format!("dev_limits.inotify_max_user_instances: {r}"));
                }
            }
        }
    } else {
        b_missing.push("dev_limits: fs.inotify limits not captured".to_string());
    }

    let vfs_opt = suite.and_then(|s| s.vfs_meta.as_ref());
    let bundler_opt = suite.and_then(|s| s.bundler_burst.as_ref());

    if let Some(vfs) = vfs_opt {
        b_observed.push(format!(
            "vfs_meta_ops_s={:.0}, stat_p99={}us",
            vfs.metadata_ops_per_sec, vfs.stat_lat.p99_us
        ));
        if vfs.stat_lat.p99_us >= 2_000 || vfs.metadata_ops_per_sec < 1_500.0 {
            if b_status == CapabilityGateStatus::Pass {
                b_status = CapabilityGateStatus::Degraded;
            }
            b_reasons.push(format!(
                "high small-file VFS metadata latency (stat p99={:.2}ms, {:.0} meta ops/s) slows node_modules & git status",
                vfs.stat_lat.p99_ms(),
                vfs.metadata_ops_per_sec
            ));
        }
    } else {
        b_missing.push(
            "benchmarks.vfs_meta: run `baric sweep` to measure VFS metadata storm".to_string(),
        );
    }

    if let Some(bb) = bundler_opt {
        b_observed.push(format!(
            "bundler_barrier_p99={}us ({:.2}x straggler ratio)",
            bb.barrier_round.p99_us, bb.barrier_amplification_ratio
        ));
        if bb.barrier_amplification_ratio >= 3.5 && bb.barrier_round.p99_us >= 25_000 {
            if b_status == CapabilityGateStatus::Pass {
                b_status = CapabilityGateStatus::Degraded;
            }
            b_reasons.push(format!(
                "multi-core futex barrier tail amplification ({:.1}x, p99={:.1}ms) slows HMR rebuilds",
                bb.barrier_amplification_ratio,
                bb.barrier_round.p99_ms()
            ));
        }
    } else {
        b_missing.push(
            "benchmarks.bundler_burst: run `baric sweep` to measure futex barrier jitter"
                .to_string(),
        );
    }

    if b_status == CapabilityGateStatus::Pass
        && !(b_ram_ready
            && b_watches_ready
            && b_instances_ready
            && vfs_opt.is_some()
            && bundler_opt.is_some())
    {
        b_status = CapabilityGateStatus::Unmeasured;
    }

    let b_summary = if b_reasons.is_empty() {
        match b_status {
            CapabilityGateStatus::Pass => {
                "Low-latency VFS small-file metadata, crisp futex barrier sync, and healthy inotify headroom".to_string()
            }
            _ if !b_missing.is_empty() => format!(
                "Inconclusive Track B dev/HMR checks ({})",
                b_missing.join(", ")
            ),
            _ => "Active Track B VFS metadata & bundler barrier probes not yet executed".to_string(),
        }
    } else {
        b_reasons.join("; ")
    };

    let gate_b = CapabilityGateReport {
        gate_id: "track_b.modern_dev_hmr".to_string(),
        track: "track_b".to_string(),
        title: "Track B: Modern Dev & Monorepo HMR (Next.js / Vite / Bun)".to_string(),
        status: b_status,
        summary: b_summary,
        observed_evidence: b_observed,
        missing_evidence: b_missing,
    };

    // -------------------------------------------------------------------------
    // 3. Track C Capability Gate: Edge HTTPS, HTTP/3 (QUIC) & Static Delivery
    // -------------------------------------------------------------------------
    let mut c_status = CapabilityGateStatus::Pass;
    let mut c_reasons: Vec<String> = Vec::new();
    let mut c_observed: Vec<String> = Vec::new();
    let mut c_missing: Vec<String> = Vec::new();
    let mut c_crypto_hw_ready = false;
    let mut c_udp_rcvb_ready = false;
    let mut c_udp_sndb_ready = false;
    let mut c_somaxconn_ready = false;
    let mut c_conntrack_ready = false;
    let mut c_tcp_cc_ready = false;

    match inv.cpu.hw_aes_support() {
        Some(true) => {
            c_crypto_hw_ready = true;
            c_observed.push("hw_aes=ready".to_string());
        }
        Some(false) => {
            c_crypto_hw_ready = true;
            c_status = CapabilityGateStatus::Degraded;
            c_observed.push("hw_aes=masked".to_string());
            c_reasons.push(
                "CPU lacks hardware AES-NI / ARMv8 Crypto; TLS 1.3 AES-GCM falls back to software or ChaCha20-Poly1305"
                    .to_string(),
            );
        }
        None => {
            c_missing.push("cpu.isa_flags.aes_ni: CPU feature flags not captured".to_string());
        }
    }

    match inv.network.tcp_congestion_control.as_observed() {
        Some(cc) => {
            c_tcp_cc_ready = true;
            c_observed.push(format!("tcp_cc={cc}"));
        }
        None => {
            if let Some(r) = inv.network.tcp_congestion_control.missing_reason() {
                c_missing.push(format!("network.tcp_congestion_control: {r}"));
            }
        }
    }
    if let Some(qd) = inv.network.default_qdisc.as_observed() {
        c_observed.push(format!("qdisc={qd}"));
    }

    if let Some(et) = &inv.edge_transport {
        let rcv_ceiling = et.resolved_udp_rcvbuf_ceiling_bytes();
        match rcv_ceiling.as_observed() {
            Some(&bytes) => {
                c_udp_rcvb_ready = true;
                c_observed.push(format!("udp_rcvbuf_max={bytes}B"));
                if bytes < QUIC_GO_MIN_UDP_BUFFER_BYTES && c_status == CapabilityGateStatus::Pass {
                    c_status = CapabilityGateStatus::Degraded;
                }
                if bytes < QUIC_GO_MIN_UDP_BUFFER_BYTES {
                    c_reasons.push(format!(
                        "UDP receive buffer ceiling {} KiB (<2441 KiB quic-go threshold) risks high-BDP HTTP/3 (quic-go) receive pacing warnings",
                        bytes / 1024
                    ));
                }
            }
            None => {
                if let Some(r) = rcv_ceiling.missing_reason() {
                    c_missing.push(format!("edge_transport.udp_rmem_max_bytes: {r}"));
                }
            }
        }

        match et.udp_wmem_max_bytes.as_observed() {
            Some(&bytes) => {
                c_udp_sndb_ready = true;
                c_observed.push(format!("udp_sndbuf_max={bytes}B"));
                if bytes < QUIC_GO_MIN_UDP_BUFFER_BYTES {
                    if c_status == CapabilityGateStatus::Pass {
                        c_status = CapabilityGateStatus::Degraded;
                    }
                    c_reasons.push(format!(
                        "UDP send buffer ceiling {} KiB (<2441 KiB quic-go threshold) risks high-BDP outbound HTTP/3 (quic-go) pacing warnings",
                        bytes / 1024
                    ));
                }
            }
            None => {
                if let Some(r) = et.udp_wmem_max_bytes.missing_reason() {
                    c_missing.push(format!("edge_transport.udp_wmem_max_bytes: {r}"));
                }
            }
        }

        match et.somaxconn.as_observed() {
            Some(&sc) => {
                c_somaxconn_ready = true;
                c_observed.push(format!("somaxconn={sc}"));
                if sc < 512 {
                    if c_status == CapabilityGateStatus::Pass {
                        c_status = CapabilityGateStatus::Degraded;
                    }
                    c_reasons.push(format!(
                        "net.core.somaxconn={sc} (<512) constrains burst HTTPS accept queue"
                    ));
                }
            }
            None => {
                if let Some(r) = et.somaxconn.missing_reason() {
                    c_missing.push(format!("edge_transport.somaxconn: {r}"));
                }
            }
        }

        match (&et.nf_conntrack_max, &et.nf_conntrack_count) {
            (TriState::Observed { value: max_ct }, TriState::Observed { value: cur_ct })
                if *max_ct > 0 =>
            {
                c_conntrack_ready = true;
                let pct = ((*cur_ct as f64 / *max_ct as f64) * 100.0) as f32;
                c_observed.push(format!("nf_conntrack={cur_ct}/{max_ct} ({pct:.1}%)"));
                if *max_ct < 16_384 || pct >= 80.0 {
                    if c_status == CapabilityGateStatus::Pass {
                        c_status = CapabilityGateStatus::Degraded;
                    }
                    c_reasons.push(format!(
                        "tight or saturated nf_conntrack table ({cur_ct}/{max_ct}, {pct:.1}%) risks reverse-proxy packet drops"
                    ));
                }
            }
            (TriState::Observed { value: 0 }, TriState::Observed { .. }) => {
                c_conntrack_ready = true;
                if c_status == CapabilityGateStatus::Pass {
                    c_status = CapabilityGateStatus::Degraded;
                }
                c_observed.push("nf_conntrack_max=0".to_string());
                c_reasons.push(
                    "nf_conntrack_max=0 blocks tracked connections when netfilter is active"
                        .to_string(),
                );
            }
            (TriState::Unsupported { .. }, TriState::Unsupported { .. }) => {
                c_conntrack_ready = true;
                c_observed.push("nf_conntrack=stateless_unloaded".to_string());
            }
            _ => {
                if let Some(r) = et
                    .nf_conntrack_max
                    .missing_reason()
                    .or_else(|| et.nf_conntrack_count.missing_reason())
                {
                    c_missing.push(format!("edge_transport.nf_conntrack: {r}"));
                }
            }
        }
    } else {
        c_missing.push(
            "edge_transport: UDP/QUIC socket buffer & backlog sysctls not captured".to_string(),
        );
    }

    let edge_opt = suite.and_then(|s| s.edge_tls_static.as_ref());
    if let Some(edge) = edge_opt {
        c_observed.push(format!(
            "x25519_hs_s={:.0}, aes128gcm_mib_s={:.0}, sendfile_mib_s={:.0}, ipc_dgram_backpressure={:.1}%",
            edge.x25519_handshakes_per_sec,
            edge.aes_128_gcm_mib_s,
            edge.sendfile_mib_s,
            edge.udp_dgram_drop_pct
        ));
        if edge.sendfile_mib_s < 150.0 {
            if c_status == CapabilityGateStatus::Pass {
                c_status = CapabilityGateStatus::Degraded;
            }
            c_reasons.push(format!(
                "low zero-copy sendfile static delivery throughput ({:.0} MiB/s < 150 MiB/s)",
                edge.sendfile_mib_s
            ));
        }
        if edge.x25519_handshakes_per_sec < 600.0 {
            if c_status == CapabilityGateStatus::Pass {
                c_status = CapabilityGateStatus::Degraded;
            }
            c_reasons.push(format!(
                "sluggish X25519 TLS 1.3 ECDHE handshake rate ({:.0} hs/s)",
                edge.x25519_handshakes_per_sec
            ));
        }
    } else {
        c_missing.push(
            "benchmarks.edge_tls_static: run `baric sweep` to measure ECDHE/AEAD, sendfile & QUIC UDP burst pacing"
                .to_string(),
        );
    }

    if c_status == CapabilityGateStatus::Pass
        && !(c_crypto_hw_ready
            && c_udp_rcvb_ready
            && c_udp_sndb_ready
            && c_somaxconn_ready
            && c_conntrack_ready
            && c_tcp_cc_ready
            && edge_opt.is_some())
    {
        c_status = CapabilityGateStatus::Unmeasured;
    }

    let c_summary = if c_reasons.is_empty() {
        match c_status {
            CapabilityGateStatus::Pass => {
                "Hardware AEAD + >=2.5 MiB QUIC UDP buffers + fast zero-copy sendfile ready for Caddy & Traefik"
                    .to_string()
            }
            _ if !c_missing.is_empty() => format!(
                "Inconclusive Track C edge/HTTP3 checks ({})",
                c_missing.join(", ")
            ),
            _ => "Active Track C TLS/HTTP3 & sendfile probes not yet executed".to_string(),
        }
    } else {
        c_reasons.join("; ")
    };

    let gate_c = CapabilityGateReport {
        gate_id: "track_c.edge_http3_static".to_string(),
        track: "track_c".to_string(),
        title: "Track C: Edge HTTPS, HTTP/3 (QUIC) & Static Delivery (Caddy / Traefik)".to_string(),
        status: c_status,
        summary: c_summary,
        observed_evidence: c_observed,
        missing_evidence: c_missing,
    };

    // -------------------------------------------------------------------------
    // 4. Track D Capability Gate: Stateful Self-Hosted & Transactional Storage
    // -------------------------------------------------------------------------
    let mut d_status = CapabilityGateStatus::Pass;
    let mut d_reasons: Vec<String> = Vec::new();
    let mut d_observed: Vec<String> = Vec::new();
    let mut d_missing: Vec<String> = Vec::new();
    let d_mounts_ready = !inv.mounts.is_empty();
    let mut d_tx_ready = false;
    let mut d_ruw_ready = false;
    let mut d_qos_ready = false;

    if !d_mounts_ready {
        d_missing.push("mounts: persistent filesystem mount table not captured".to_string());
    }
    let netfs_db = StorageMountInfo::db_backing_netfs_mounts(&inv.mounts);
    if !netfs_db.is_empty() {
        d_status = CapabilityGateStatus::Blocked;
        d_reasons.push(format!(
            "network/FUSE filesystem '{}' backs persistent DB root '{}'",
            netfs_db[0].fs_type, netfs_db[0].mount_point
        ));
        d_observed.push(format!("db_mount_netfs={}", netfs_db[0].fs_type));
    }

    if let Some(tx) = suite.and_then(|s| s.tx_storage.as_ref()) {
        d_tx_ready = tx.fdatasync_4k.samples > 0 && tx.sync_writes_per_sec > 0.0;
        d_observed.push(format!(
            "fdatasync_4k_p99={:.2}ms ({:.0} sync/s)",
            tx.fdatasync_4k.p99_ms(),
            tx.sync_writes_per_sec
        ));
        if tx.fdatasync_4k.p99_ms() >= 25.0 && d_status == CapabilityGateStatus::Pass {
            d_status = CapabilityGateStatus::Degraded;
            d_reasons.push(format!(
                "elevated 4K QD1 fdatasync p99={:.2}ms (>=25ms)",
                tx.fdatasync_4k.p99_ms()
            ));
        }
        if tx.read_io_mode != DirectIoMode::ODirect {
            d_observed.push("qd1_read_io_mode=page_cache_fallback".to_string());
            d_missing.push(
                "benchmarks.tx_storage.read_io_mode: O_DIRECT unavailable for QD1 random read baseline"
                    .to_string(),
            );
        } else if !tx.has_verified_ruw_overlap() {
            if tx.read_under_write_4k_qd1.is_none() || tx.read_p99_interference_ratio.is_none() {
                d_missing.push(
                    "benchmarks.tx_storage.read_under_write_4k_qd1: RuW interference phase not captured"
                        .to_string(),
                );
            } else {
                d_missing.push(
                    "benchmarks.tx_storage.ruw_audit: concurrent sync-write overlap during read window not verified"
                        .to_string(),
                );
            }
        } else if let (Some(ratio), Some(ruw)) = (
            tx.read_p99_interference_ratio,
            tx.read_under_write_4k_qd1.as_ref(),
        ) {
            d_ruw_ready = true;
            d_observed.push(format!("ruw_ratio={ratio:.1}x"));
            if ratio >= 5.0 && ruw.p99_ms() >= 15.0 && d_status == CapabilityGateStatus::Pass {
                d_status = CapabilityGateStatus::Degraded;
                d_reasons.push(format!("Read-under-Write tail amplification {ratio:.1}x"));
            }
        }
        if let Some(qos) = &tx.qos_ceiling {
            if qos.io_mode == DirectIoMode::ODirect {
                d_qos_ready = true;
                d_observed.push(format!(
                    "qd{}_4k_iops={:.0}, seq_1m_mib_s={:.0} (o_direct)",
                    qos.queue_depth, qos.rand_read_4k_high_qd_iops, qos.seq_read_1m_mib_s
                ));
                if qos.rand_read_4k_high_qd_iops < 1_500.0 && d_status == CapabilityGateStatus::Pass
                {
                    d_status = CapabilityGateStatus::Degraded;
                    d_reasons.push(format!(
                        "strict storage IOPS QoS cap ({:.0} IOPS at QD{})",
                        qos.rand_read_4k_high_qd_iops, qos.queue_depth
                    ));
                }
            } else {
                d_observed.push("qos_io_mode=page_cache_fallback".to_string());
                d_missing.push(
                    "benchmarks.tx_storage.qos_ceiling: O_DIRECT unavailable (page-cache fallback excluded from disk IOPS ceiling)"
                        .to_string(),
                );
            }
        } else {
            d_missing.push(
                "benchmarks.tx_storage.qos_ceiling: high-QD IOPS ceiling not captured".to_string(),
            );
        }
    } else {
        d_missing.push(
            "benchmarks.tx_storage: run `baric sweep` to measure WAL fdatasync & IOPS QoS"
                .to_string(),
        );
    }

    if d_status == CapabilityGateStatus::Pass
        && !(d_mounts_ready && d_tx_ready && d_ruw_ready && d_qos_ready)
    {
        d_status = CapabilityGateStatus::Unmeasured;
    }

    let d_summary = if d_reasons.is_empty() {
        match d_status {
            CapabilityGateStatus::Pass => {
                "Local block filesystem with healthy QD1 WAL commit tail latency and IOPS headroom"
                    .to_string()
            }
            _ if !d_missing.is_empty() => format!(
                "Inconclusive Track D storage checks ({})",
                d_missing.join(", ")
            ),
            _ => "Transactional storage benchmark not yet executed".to_string(),
        }
    } else {
        d_reasons.join("; ")
    };

    let gate_d = CapabilityGateReport {
        gate_id: "track_d.transactional_db".to_string(),
        track: "track_d".to_string(),
        title: "Track D: Stateful Self-Hosted & Storage QoS (PostgreSQL / SQLite WAL)".to_string(),
        status: d_status,
        summary: d_summary,
        observed_evidence: d_observed,
        missing_evidence: d_missing,
    };

    // -------------------------------------------------------------------------
    // 4. Reference-Normalized Track Indices (`1000 = Zen 4 1C + Local NVMe`)
    // -------------------------------------------------------------------------
    let compute_1c_index = suite.and_then(|s| {
        let wdl = s.wdl_compute.as_ref()?;
        let r_mem = (wdl.memcpy_mib_s as f64 / 11_000.0).max(1e-3);
        let r_hash = (wdl.keyed_hash_mib_s as f64 / 6_800.0).max(1e-3);
        let r_lz = (wdl.lz_compress_mib_s as f64 / 1_250.0).max(1e-3);
        let r_cc = (wdl.chacha20_mib_s as f64 / 980.0).max(1e-3);
        let geomean = (r_mem * r_hash * r_lz * r_cc).powf(0.25);
        let retention_penalty = s
            .sustained_burst
            .as_ref()
            .map(|sb| (sb.cpu_retention_ratio as f64).clamp(0.4, 1.0))
            .unwrap_or(1.0);
        clamp_bb26_index(geomean * retention_penalty)
    });

    let track_b_dev_hmr_index = match (vfs_opt, bundler_opt) {
        (Some(vfs), Some(bb)) => {
            let r_meta_ops = (vfs.metadata_ops_per_sec as f64 / 28_000.0).clamp(0.01, 10.0);
            let r_stat_p99 = (140.0 / (vfs.stat_lat.p99_us.max(20) as f64)).clamp(0.01, 10.0);
            let r_transform = (bb.transform_mib_s as f64 / 1_600.0).clamp(0.01, 10.0);
            let barrier_penalty =
                (1.25 / (bb.barrier_amplification_ratio as f64).max(1.0)).clamp(0.25, 1.0);
            let combined = (r_meta_ops.powf(0.35) * r_stat_p99.powf(0.30) * r_transform.powf(0.35))
                * barrier_penalty;
            clamp_bb26_index(combined)
        }
        _ => None,
    };

    let track_c_edge_http3_index = edge_opt.and_then(|edge| {
        let r_x25519 = (edge.x25519_handshakes_per_sec as f64 / 14_000.0).clamp(0.01, 10.0);
        let best_aead_mib_s = edge.aes_128_gcm_mib_s.max(edge.chacha20_poly1305_mib_s) as f64;
        let r_aead = (best_aead_mib_s / 2_800.0).clamp(0.01, 10.0);
        let r_sendfile = (edge.sendfile_mib_s as f64 / 3_200.0).clamp(0.01, 10.0);
        let combined = r_x25519.powf(0.35) * r_aead.powf(0.35) * r_sendfile.powf(0.30);
        clamp_bb26_index(combined)
    });

    let (track_d_storage_index, track_d_score_meta) = match suite
        .and_then(|s| s.tx_storage.as_ref())
    {
        Some(tx) => {
            let mut coverage_mask = Vec::new();
            let partial_wal_sync_subindex = if d_tx_ready {
                coverage_mask.push("fdatasync_4k".to_string());
                let r_fsync_iops = (tx.sync_writes_per_sec as f64 / 1_200.0).clamp(0.01, 10.0);
                let r_fsync_p99 =
                    (1_800.0 / (tx.fdatasync_4k.p99_us.max(150) as f64)).clamp(0.01, 10.0);
                clamp_bb26_index((r_fsync_iops * r_fsync_p99).sqrt())
            } else {
                None
            };
            if tx.read_io_mode == DirectIoMode::ODirect && tx.rand_read_4k_qd1.samples > 0 {
                coverage_mask.push("rand_read_4k_qd1_odirect".to_string());
            }
            if d_ruw_ready {
                coverage_mask.push("ruw_qd1_odirect".to_string());
            }
            let valid_qos = tx.qos_ceiling.as_ref().filter(|q| {
                q.io_mode == DirectIoMode::ODirect
                    && q.rand_read_4k_high_qd.samples > 0
                    && q.seq_read_1m_mib_s > 0.0
            });
            if valid_qos.is_some() {
                coverage_mask.push("qos_high_qd_odirect".to_string());
                coverage_mask.push("seq_read_1m_odirect".to_string());
            }

            if d_tx_ready
                && d_ruw_ready
                && let (Some(qos), Some(ratio)) = (valid_qos, tx.read_p99_interference_ratio)
            {
                let r_fsync_iops = (tx.sync_writes_per_sec as f64 / 1_200.0).clamp(0.01, 10.0);
                let r_fsync_p99 =
                    (1_800.0 / (tx.fdatasync_4k.p99_us.max(150) as f64)).clamp(0.01, 10.0);
                let ruw_penalty = (2.0 / (ratio as f64).max(2.0)).clamp(0.25, 1.0);
                let r_hq_iops = (qos.rand_read_4k_high_qd_iops as f64 / 45_000.0).clamp(0.01, 10.0);
                let r_seq = (qos.seq_read_1m_mib_s as f64 / 1_200.0).clamp(0.01, 10.0);
                let combined = (r_fsync_iops.powf(0.30)
                    * r_fsync_p99.powf(0.30)
                    * r_hq_iops.powf(0.25)
                    * r_seq.powf(0.15))
                    * ruw_penalty;
                let idx = clamp_bb26_index(combined);
                (
                    idx,
                    Some(TrackScoreMetadataV1 {
                        comparable: idx.is_some(),
                        score_variant: "bb26.track_d.full_odirect.v1".to_string(),
                        method_version: "BB-26.v1".to_string(),
                        coverage_mask,
                        partial_wal_sync_subindex,
                        historical_unverified_index: None,
                    }),
                )
            } else {
                // F04 & T04: NEVER emit a rankable `track_d_storage_index` when QoS or verified RuW overlap proof is missing!
                let historical_unverified_index = tx.historical_unverified_track_d_index();
                (
                    None,
                    Some(TrackScoreMetadataV1 {
                        comparable: false,
                        score_variant: if historical_unverified_index.is_some() {
                            "bb26.track_d.historical_unverified_ruw.v1".to_string()
                        } else if partial_wal_sync_subindex.is_some() {
                            "bb26.track_d.partial_wal_sync_only.v1".to_string()
                        } else {
                            "bb26.track_d.incomplete.v1".to_string()
                        },
                        method_version: "BB-26.v1".to_string(),
                        coverage_mask,
                        partial_wal_sync_subindex,
                        historical_unverified_index,
                    }),
                )
            }
        }
        None => (None, None),
    };

    BaricBenchSummaryV1 {
        edition: BARICBENCH_EDITION_26.to_string(),
        reference_anchor: BARICBENCH_REFERENCE_INDEX,
        reference_baseline: BARICBENCH_REFERENCE_BASELINE.to_string(),
        compute_1c_index,
        track_b_dev_hmr_index,
        track_c_edge_http3_index,
        track_d_storage_index,
        track_d_score_meta,
        replay_verification: None,
        capability_gates: vec![gate_a, gate_b, gate_c, gate_d],
    }
}
