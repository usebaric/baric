#![allow(clippy::chunks_exact_to_as_chunks)]
use crate::inventory::collect_host_inventory;
use crate::sysroot::SysRoot;
use crate::telemetry::collect_live_telemetry;
use baric_core::{
    BARICBENCH_EDITION_26, BenchmarkSuiteResult, BundlerBurstBench, DirectIoMode,
    EdgeTlsStaticBench, EvidenceReport, ExecutionProofDigestV1, FeatureFlagId, FeatureFlagSet,
    LatencyPercentiles, MediaAcceleratorInventory, MediaCapabilityBench, MediaCapabilityTier,
    NetPathBench, NetTargetProbe, PsiTelemetry, QUIC_GO_MIN_UDP_BUFFER_BYTES,
    QUIC_RFC9000_MIN_INITIAL_DATAGRAM_BYTES, ResourceBudgetReceipt, RuwOverlapAuditV1,
    SchedJitterBench, StorageQosCeilingBench, SustainedBurstBench, SweepExecutionStateV1,
    TcpSocketInfoSnapshot, TriState, TxStorageBench, VfsMetadataBench, WdlComputeBench,
    chain_execution_digest_step, evaluate_baricbench_26,
};
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::hint::black_box;
use std::io::{Read, Seek, SeekFrom, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::os::unix::fs::{DirBuilderExt, FileExt, OpenOptionsExt};
use std::os::unix::io::AsRawFd;
use std::os::unix::net::{UnixDatagram, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, mpsc};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Documented default idle PSI ceiling (`oss/AGENTS.md`: `PSI <= 2%`, `nice 19`).
pub const DEFAULT_IDLE_PSI_CEILING_PCT: f32 = 2.0;

/// Maximum bounded background synchronous write budget during the Read-under-Write
/// interference sub-phase (`32 * 16 KiB = 512 KiB`).
const RUW_BG_WRITE_CHUNK_BYTES: usize = 16 * 1024;
const RUW_BG_MAX_CHUNKS: usize = 128;

/// Maximum bounded unlinked 4 KiB module payload writes in `vfs_meta` (`32 * 4 KiB = 128 KiB`).
const VFS_META_MAX_UNLINKED_CHUNKS: usize = 32;
/// Unlinked 256 KiB static asset payload streamed via zero-copy `sendfile` in `edge_tls_static`.
const EDGE_STATIC_ASSET_BYTES: usize = 256 * 1024;

static VFS_SCRATCH_SEQ: AtomicU64 = AtomicU64::new(0);
static TEMP_HANDLE_SEQ: AtomicU64 = AtomicU64::new(1);

/// Strict execution budget for active micro-benchmarks.
#[derive(Debug, Clone)]
pub struct BenchBudgetConfig {
    pub work_dir: PathBuf,
    pub tx_sync_samples: usize,
    pub arena_mib: usize,
    pub sustained_mib: usize,
    pub vfs_meta_files: usize,
    pub bundler_rounds: usize,
    pub cpu_phase_ms: u64,
    pub wdl_subphase_ms: u64,
    pub sched_samples: usize,
    pub net_samples_per_target: usize,
    pub net_connect_timeout_ms: u64,
    pub max_primitive_wall_ms: u64,
    pub max_total_sweep_wall_ms: u64,
    pub offline: bool,
    pub force_when_busy: bool,
    pub enable_wdl_compute: bool,
    pub enable_storage_interference: bool,
    pub enable_storage_qos: bool,
    pub enable_vfs_meta: bool,
    pub enable_bundler_burst: bool,
    pub enable_edge_tls_static: bool,
    pub max_safe_cpu_psi_pct: f32,
    pub max_safe_mem_psi_pct: f32,
    pub max_safe_io_psi_pct: f32,
    pub max_safe_steal_pct: f32,
}

fn mount_fs_type_for_path(target: &Path, mounts_txt: &str) -> Option<String> {
    let canon = fs::canonicalize(target).unwrap_or_else(|_| target.to_path_buf());
    let target_str = canon.to_str()?;
    let mut best: Option<(usize, String)> = None;
    for line in mounts_txt.lines() {
        let mut parts = line.split_whitespace();
        let _dev = parts.next()?;
        let mp = parts.next()?;
        let fstype = parts.next()?;
        let matches = mp == "/"
            || target_str == mp
            || (target_str.starts_with(mp) && target_str.as_bytes().get(mp.len()) == Some(&b'/'));
        if matches && best.as_ref().is_none_or(|(len, _)| mp.len() >= *len) {
            best = Some((mp.len(), fstype.to_string()));
        }
    }
    best.map(|(_, fs)| fs)
}

fn is_real_block_fs(fs_type: &str) -> bool {
    matches!(fs_type, "ext4" | "ext3" | "xfs" | "btrfs" | "f2fs" | "zfs")
}

/// Prefers `/var/tmp` when backed by a real block filesystem; if `/var/tmp` sits on `overlay`
/// (e.g. `fsync=volatile` container rootfs) or `tmpfs`, automatically checks `$PWD` and `$HOME`
/// for a writable persistent block mount (`ext4`/`xfs`/`btrfs`/`zfs`) so `tx_storage` measures
/// real disk I/O rather than a RAM/overlay no-op.
fn select_default_bench_work_dir() -> PathBuf {
    let fallback = if Path::new("/var/tmp").is_dir() {
        PathBuf::from("/var/tmp")
    } else {
        std::env::temp_dir()
    };
    let Ok(mounts_txt) = fs::read_to_string("/proc/mounts") else {
        return fallback;
    };
    if mount_fs_type_for_path(&fallback, &mounts_txt)
        .as_deref()
        .is_some_and(is_real_block_fs)
    {
        return fallback;
    }
    let mut candidates = Vec::new();
    if let Ok(cwd) = std::env::current_dir() {
        candidates.push(cwd);
    }
    if let Ok(home) = std::env::var("HOME")
        && !home.trim().is_empty()
    {
        candidates.push(PathBuf::from(home));
    }
    for cand in candidates {
        if cand.is_dir()
            && mount_fs_type_for_path(&cand, &mounts_txt)
                .as_deref()
                .is_some_and(is_real_block_fs)
            && let Ok(c_str) = std::ffi::CString::new(cand.to_string_lossy().as_bytes())
            && unsafe { libc::access(c_str.as_ptr(), libc::R_OK | libc::W_OK | libc::X_OK) == 0 }
        {
            return cand;
        }
    }
    fallback
}

impl BenchBudgetConfig {
    pub fn standard() -> Self {
        let work_dir = select_default_bench_work_dir();
        Self {
            work_dir,
            tx_sync_samples: 48,
            arena_mib: 2,
            sustained_mib: 8,
            vfs_meta_files: 400,
            bundler_rounds: 20,
            cpu_phase_ms: 140,
            wdl_subphase_ms: 25,
            sched_samples: 28,
            net_samples_per_target: 3,
            net_connect_timeout_ms: 900,
            max_primitive_wall_ms: 4_000,
            max_total_sweep_wall_ms: 15_000,
            offline: true,
            force_when_busy: false,
            enable_wdl_compute: true,
            enable_storage_interference: true,
            enable_storage_qos: true,
            enable_vfs_meta: true,
            enable_bundler_burst: true,
            enable_edge_tls_static: true,
            max_safe_cpu_psi_pct: DEFAULT_IDLE_PSI_CEILING_PCT,
            max_safe_mem_psi_pct: DEFAULT_IDLE_PSI_CEILING_PCT,
            max_safe_io_psi_pct: DEFAULT_IDLE_PSI_CEILING_PCT,
            max_safe_steal_pct: 5.0,
        }
    }

    pub fn fast() -> Self {
        let mut cfg = Self::standard();
        cfg.tx_sync_samples = 20;
        cfg.arena_mib = 1;
        cfg.sustained_mib = 4;
        cfg.vfs_meta_files = 160;
        cfg.bundler_rounds = 12;
        cfg.cpu_phase_ms = 60;
        cfg.wdl_subphase_ms = 12;
        cfg.sched_samples = 14;
        cfg.net_samples_per_target = 2;
        cfg.net_connect_timeout_ms = 600;
        cfg.max_primitive_wall_ms = 4_000;
        cfg.max_total_sweep_wall_ms = 14_000;
        cfg
    }

    pub fn apply_feature_flags(&mut self, ff: &FeatureFlagSet) {
        self.enable_wdl_compute = ff.is_enabled(FeatureFlagId::BenchWdlCompute);
        self.enable_storage_interference = ff.is_enabled(FeatureFlagId::BenchStorageInterference);
        self.enable_storage_qos = ff.is_enabled(FeatureFlagId::BenchStorageQos);
        self.enable_vfs_meta = ff.is_enabled(FeatureFlagId::BenchVfsMeta);
        self.enable_bundler_burst = ff.is_enabled(FeatureFlagId::BenchBundlerBurst);
        self.enable_edge_tls_static = ff.is_enabled(FeatureFlagId::BenchEdgeTlsStatic);
    }

    pub fn max_planned_disk_bytes(&self) -> u64 {
        let ruw = if self.enable_storage_interference {
            (RUW_BG_MAX_CHUNKS * RUW_BG_WRITE_CHUNK_BYTES) as u64
        } else {
            0
        };
        let vfs_payload = if self.enable_vfs_meta {
            let chunks = (self.vfs_meta_files / 8).clamp(4, VFS_META_MAX_UNLINKED_CHUNKS);
            (chunks * 4096) as u64
        } else {
            0
        };
        let edge_asset = if self.enable_edge_tls_static {
            EDGE_STATIC_ASSET_BYTES as u64
        } else {
            0
        };
        ((self.arena_mib + self.sustained_mib) as u64) * 1024 * 1024
            + (self.tx_sync_samples as u64) * 4096
            + ruw
            + vfs_payload
            + edge_asset
    }
}

/// Lowers the calling OS thread's scheduling priority to `nice 19` so active probes
/// yield immediately to normal application traffic (`oss/AGENTS.md`).
pub fn enter_idle_nice_19() -> i32 {
    // SAFETY: `setpriority(PRIO_PROCESS, 0, 19)` lowers the calling Linux thread's nice level
    // without requiring root or extra capabilities; `getpriority` reads it back.
    unsafe {
        let _ = libc::setpriority(libc::PRIO_PROCESS, 0, 19);
        libc::getpriority(libc::PRIO_PROCESS, 0)
    }
}

fn read_process_cpu_time_ms() -> Option<u64> {
    // SAFETY: zeroed `libc::timespec` populated by `clock_gettime(CLOCK_PROCESS_CPUTIME_ID, ...)`.
    unsafe {
        let mut ts: libc::timespec = std::mem::zeroed();
        if libc::clock_gettime(libc::CLOCK_PROCESS_CPUTIME_ID, &mut ts) == 0 && ts.tv_sec >= 0 {
            let secs_ms = (ts.tv_sec as u64).saturating_mul(1_000);
            let nsecs_ms = (ts.tv_nsec.max(0) as u64) / 1_000_000;
            Some(secs_ms.saturating_add(nsecs_ms))
        } else {
            None
        }
    }
}

/// Executes `f` inside a dedicated `nice 19` thread bounded by hard wall-clock `deadline`.
/// If a blocking syscall (`fdatasync`, `sync_all`, `getaddrinfo`) stalls beyond `deadline`,
/// sets `cancel = true` and returns `Err` on time without hanging the caller.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WorkerDeadlineOutcome {
    pub cancel_requested: bool,
    pub worker_joined: bool,
}

pub fn run_nice19_with_deadline_state<T, F>(
    deadline: Instant,
    cancel: Arc<AtomicBool>,
    label: &str,
    f: F,
) -> (Result<T, String>, WorkerDeadlineOutcome)
where
    T: Send + 'static,
    F: FnOnce(Instant, Arc<AtomicBool>) -> Result<T, String> + Send + 'static,
{
    let now = Instant::now();
    if now >= deadline {
        cancel.store(true, Ordering::Relaxed);
        return (
            Err(format!("{label} wall-clock budget expired before start")),
            WorkerDeadlineOutcome {
                cancel_requested: true,
                worker_joined: true,
            },
        );
    }
    let wait_dur = deadline.saturating_duration_since(now);
    let soft_deadline = if wait_dur < Duration::from_millis(80) {
        deadline
    } else {
        let reserve = (wait_dur / 5).clamp(Duration::from_millis(40), Duration::from_millis(650));
        deadline.checked_sub(reserve).unwrap_or(deadline)
    };
    let (tx, rx) = mpsc::sync_channel::<Result<T, String>>(1);
    let worker_done = Arc::new(AtomicBool::new(false));
    let wd_cl = Arc::clone(&worker_done);
    let worker_cancel = Arc::clone(&cancel);

    let handle = match thread::Builder::new().spawn(move || {
        let _ = enter_idle_nice_19();
        let res = f(soft_deadline, worker_cancel);
        wd_cl.store(true, Ordering::Release);
        let _ = tx.send(res);
    }) {
        Ok(h) => h,
        Err(e) => {
            cancel.store(true, Ordering::Relaxed);
            return (
                Err(format!("{label} worker spawn failed: {e}")),
                WorkerDeadlineOutcome {
                    cancel_requested: true,
                    worker_joined: true,
                },
            );
        }
    };

    match rx.recv_timeout(wait_dur) {
        Ok(res) => {
            let _ = handle.join();
            (
                res,
                WorkerDeadlineOutcome {
                    cancel_requested: cancel.load(Ordering::Acquire),
                    worker_joined: true,
                },
            )
        }
        Err(mpsc::RecvTimeoutError::Timeout) => {
            cancel.store(true, Ordering::Release);
            let grace_dl = Instant::now() + Duration::from_millis(25);
            while !worker_done.load(Ordering::Acquire) && Instant::now() < grace_dl {
                thread::sleep(Duration::from_millis(2));
            }
            let joined = if worker_done.load(Ordering::Acquire) {
                let _ = handle.join();
                true
            } else {
                false
            };
            (
                Err(format!("{label} exceeded strict wall-clock budget")),
                WorkerDeadlineOutcome {
                    cancel_requested: true,
                    worker_joined: joined,
                },
            )
        }
        Err(mpsc::RecvTimeoutError::Disconnected) => {
            cancel.store(true, Ordering::Release);
            let _ = handle.join();
            (
                Err(format!("{label} worker terminated unexpectedly")),
                WorkerDeadlineOutcome {
                    cancel_requested: true,
                    worker_joined: true,
                },
            )
        }
    }
}

fn run_nice19_with_deadline<T, F>(
    deadline: Instant,
    cancel: Arc<AtomicBool>,
    label: &str,
    f: F,
) -> Result<T, String>
where
    T: Send + 'static,
    F: FnOnce(Instant, Arc<AtomicBool>) -> Result<T, String> + Send + 'static,
{
    run_nice19_with_deadline_state(deadline, cancel, label, f).0
}

struct StopOnDrop(Arc<AtomicBool>);

impl Drop for StopOnDrop {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Release);
    }
}

/// Generates a realistic structured JSON/HTTP server payload (512 KiB) so WDL compression,
/// memory streaming, hashing, and ChaCha20 encryption reflect real datacenter workloads.
fn build_structured_wdl_corpus(len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(len);
    let mut seq = 0u64;
    while out.len() < len {
        let line = format!(
            "{{\"ts\":{},\"lvl\":\"INFO\",\"svc\":\"baric-wdl\",\"trace\":\"{:016x}\",\"route\":\"/api/v1/photos/search\",\"status\":200,\"lat_us\":{}}}\n",
            1_765_500_000 + (seq & 0xFFFF),
            seq.wrapping_mul(0x9E37_79B9_7F4A_7C15),
            120 + ((seq * 37) % 4200)
        );
        let rem = len - out.len();
        let bytes = line.as_bytes();
        out.extend_from_slice(&bytes[..bytes.len().min(rem)]);
        seq = seq.wrapping_add(1);
    }
    out
}

fn keyed_hash64_stripe(buf: &[u8], seed: u64) -> u64 {
    const P1: u64 = 0x9E37_79B1_85EB_CA87;
    const P2: u64 = 0xC2B2_AE3D_27D4_EB4F;
    const P3: u64 = 0x1656_67B1_9E37_79F9;
    let mut v1 = seed.wrapping_add(P1).wrapping_add(P2);
    let mut v2 = seed.wrapping_add(P2);
    let mut v3 = seed;
    let mut v4 = seed.wrapping_sub(P1);

    for chunk in buf.chunks_exact(32) {
        let w0 = u64::from_le_bytes(chunk[0..8].try_into().unwrap());
        let w1 = u64::from_le_bytes(chunk[8..16].try_into().unwrap());
        let w2 = u64::from_le_bytes(chunk[16..24].try_into().unwrap());
        let w3 = u64::from_le_bytes(chunk[24..32].try_into().unwrap());
        v1 = v1
            .wrapping_add(w0.wrapping_mul(P2))
            .rotate_left(31)
            .wrapping_mul(P1);
        v2 = v2
            .wrapping_add(w1.wrapping_mul(P2))
            .rotate_left(31)
            .wrapping_mul(P1);
        v3 = v3
            .wrapping_add(w2.wrapping_mul(P2))
            .rotate_left(31)
            .wrapping_mul(P1);
        v4 = v4
            .wrapping_add(w3.wrapping_mul(P2))
            .rotate_left(31)
            .wrapping_mul(P1);
    }
    v1.rotate_left(1)
        .wrapping_add(v2.rotate_left(7))
        .wrapping_add(v3.rotate_left(12))
        .wrapping_add(v4.rotate_left(18))
        .wrapping_mul(P3)
}

/// Fast LZ4-class 4-byte dictionary match compressor over a 64 KiB sliding window.
fn lz_fast_compress_block(src: &[u8], dst: &mut [u8], dict: &mut [u32; 4096]) -> usize {
    dict.fill(0);
    let n = src.len();
    if n < 16 || dst.len() < n {
        return 0;
    }
    let mut anchor = 0usize;
    let mut ip = 1usize;
    let mut op = 0usize;
    let limit = n - 12;

    while ip < limit {
        let seq = u32::from_le_bytes(src[ip..ip + 4].try_into().unwrap());
        let h = ((seq.wrapping_mul(2654435761)) >> 20) as usize;
        let cand = dict[h] as usize;
        dict[h] = ip as u32;

        if cand < ip && (ip - cand) < 65535 && src[cand..cand + 4] == src[ip..ip + 4] {
            let lit_len = ip - anchor;
            let mut match_len = 4usize;
            while ip + match_len < limit && src[cand + match_len] == src[ip + match_len] {
                match_len += 1;
            }
            if op + lit_len + 6 >= dst.len() {
                break;
            }
            dst[op] = ((lit_len.min(15) as u8) << 4) | ((match_len - 4).min(15) as u8);
            op += 1;
            dst[op..op + lit_len].copy_from_slice(&src[anchor..ip]);
            op += lit_len;
            let offset = (ip - cand) as u16;
            dst[op..op + 2].copy_from_slice(&offset.to_le_bytes());
            op += 2;
            ip += match_len;
            anchor = ip;
        } else {
            ip += 1 + ((ip - anchor) >> 5);
        }
    }
    if anchor < n && op + (n - anchor) < dst.len() {
        let tail = n - anchor;
        dst[op..op + tail].copy_from_slice(&src[anchor..]);
        op += tail;
    }
    op
}

#[inline(always)]
fn chacha_qr(s: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
    s[a] = s[a].wrapping_add(s[b]);
    s[d] = (s[d] ^ s[a]).rotate_left(16);
    s[c] = s[c].wrapping_add(s[d]);
    s[b] = (s[b] ^ s[c]).rotate_left(12);
    s[a] = s[a].wrapping_add(s[b]);
    s[d] = (s[d] ^ s[a]).rotate_left(8);
    s[c] = s[c].wrapping_add(s[d]);
    s[b] = (s[b] ^ s[c]).rotate_left(7);
}

/// RFC 8439 ChaCha20 20-round stream cipher pass over `buf`.
fn chacha20_xor_pass(buf: &mut [u8], mut counter: u32) {
    let base: [u32; 16] = [
        0x6170_7865,
        0x3320_646e,
        0x7962_2d32,
        0x6b20_6574,
        0x0302_0100,
        0x0706_0504,
        0x0b0a_0908,
        0x0f0e_0d0c,
        0x1312_1110,
        0x1716_1514,
        0x1b1a_1918,
        0x1f1e_1d1c,
        counter,
        0x0900_0000,
        0x4a00_0000,
        0x0000_0000,
    ];

    for block in buf.chunks_exact_mut(64) {
        let mut x = base;
        x[12] = counter;
        counter = counter.wrapping_add(1);
        for _ in 0..10 {
            chacha_qr(&mut x, 0, 4, 8, 12);
            chacha_qr(&mut x, 1, 5, 9, 13);
            chacha_qr(&mut x, 2, 6, 10, 14);
            chacha_qr(&mut x, 3, 7, 11, 15);
            chacha_qr(&mut x, 0, 5, 10, 15);
            chacha_qr(&mut x, 1, 6, 11, 12);
            chacha_qr(&mut x, 2, 7, 8, 13);
            chacha_qr(&mut x, 3, 4, 9, 14);
        }
        for (i, word_bytes) in block.chunks_exact_mut(4).enumerate() {
            let ks = x[i].wrapping_add(if i == 12 {
                counter.wrapping_sub(1)
            } else {
                base[i]
            });
            let cur = u32::from_le_bytes(word_bytes.try_into().unwrap());
            word_bytes.copy_from_slice(&(cur ^ ks).to_le_bytes());
        }
    }
}

fn wdl_compute_inner(
    cfg: &BenchBudgetConfig,
    deadline: Instant,
    cancel: &AtomicBool,
) -> Result<WdlComputeBench, String> {
    let _ = enter_idle_nice_19();
    const BUF_LEN: usize = 512 * 1024; // 512 KiB exceeds L1/per-core L2 slice while keeping RSS < 2 MiB
    let mut src = build_structured_wdl_corpus(BUF_LEN);
    let mut dst = vec![0u8; BUF_LEN];
    let sub_dur = Duration::from_millis(cfg.wdl_subphase_ms.max(8));

    // 1. Memory stream copy (`memcpy`)
    let t_mem = Instant::now();
    let mut mem_bytes = 0u64;
    while t_mem.elapsed() < sub_dur && Instant::now() < deadline && !cancel.load(Ordering::Relaxed)
    {
        src[0] = src[0].wrapping_add(1);
        dst.copy_from_slice(black_box(&src));
        black_box(dst[BUF_LEN - 1]);
        mem_bytes += BUF_LEN as u64;
    }
    if mem_bytes == 0 {
        return Err("wdl_compute deadline expired during memcpy sub-phase".to_string());
    }
    let memcpy_mib_s =
        ((mem_bytes as f64 / (1024.0 * 1024.0)) / t_mem.elapsed().as_secs_f64().max(1e-6)) as f32;

    // 2. 64-bit keyed multiply-rotate hash (`xxHash64`-class)
    let t_hash = Instant::now();
    let mut hash_bytes = 0u64;
    let mut acc = 0xBA21_C0DE_u64;
    while t_hash.elapsed() < sub_dur && Instant::now() < deadline && !cancel.load(Ordering::Relaxed)
    {
        acc ^= keyed_hash64_stripe(black_box(&src), acc);
        hash_bytes += BUF_LEN as u64;
    }
    black_box(acc);
    if hash_bytes == 0 {
        return Err("wdl_compute deadline expired during keyed_hash sub-phase".to_string());
    }
    let keyed_hash_mib_s =
        ((hash_bytes as f64 / (1024.0 * 1024.0)) / t_hash.elapsed().as_secs_f64().max(1e-6)) as f32;

    // 3. LZ dictionary byte compression on 64 KiB structured log slices
    let mut dict = Box::new([0u32; 4096]);
    let t_lz = Instant::now();
    let mut lz_bytes = 0u64;
    let mut comp_total = 0usize;
    while t_lz.elapsed() < sub_dur && Instant::now() < deadline && !cancel.load(Ordering::Relaxed) {
        for (s_chunk, d_chunk) in src.chunks_exact(65536).zip(dst.chunks_exact_mut(65536)) {
            comp_total =
                comp_total.wrapping_add(lz_fast_compress_block(s_chunk, d_chunk, &mut dict));
            lz_bytes += 65536;
            if Instant::now() >= deadline || cancel.load(Ordering::Relaxed) {
                break;
            }
        }
    }
    black_box(comp_total);
    if lz_bytes == 0 {
        return Err("wdl_compute deadline expired during lz_compress sub-phase".to_string());
    }
    let lz_compress_mib_s =
        ((lz_bytes as f64 / (1024.0 * 1024.0)) / t_lz.elapsed().as_secs_f64().max(1e-6)) as f32;

    // 4. RFC 8439 ChaCha20 20-round authenticated-class stream cipher
    let t_cc = Instant::now();
    let mut cc_bytes = 0u64;
    let mut ctr = 1u32;
    while t_cc.elapsed() < sub_dur && Instant::now() < deadline && !cancel.load(Ordering::Relaxed) {
        for sub in dst.chunks_exact_mut(128 * 1024) {
            chacha20_xor_pass(sub, ctr);
            ctr = ctr.wrapping_add(2048);
            cc_bytes += (128 * 1024) as u64;
            if Instant::now() >= deadline || cancel.load(Ordering::Relaxed) {
                break;
            }
        }
    }
    black_box(dst[0]);
    if cc_bytes == 0 {
        return Err("wdl_compute deadline expired during chacha20 sub-phase".to_string());
    }
    let chacha20_mib_s =
        ((cc_bytes as f64 / (1024.0 * 1024.0)) / t_cc.elapsed().as_secs_f64().max(1e-6)) as f32;

    Ok(WdlComputeBench {
        memcpy_mib_s,
        keyed_hash_mib_s,
        lz_compress_mib_s,
        chacha20_mib_s,
    })
}

/// Tier-1 "Datacenter Tax" (`WDLBench`-inspired) compute probe (`memcpy`, keyed hash, LZ compress, ChaCha20).
pub fn run_wdl_compute_bench(cfg: &BenchBudgetConfig) -> Result<WdlComputeBench, String> {
    let deadline = Instant::now() + Duration::from_millis(cfg.max_primitive_wall_ms.max(100));
    let cancel = Arc::new(AtomicBool::new(false));
    let cfg_clone = cfg.clone();
    run_nice19_with_deadline(deadline, cancel, "wdl_compute", move |dl, c| {
        wdl_compute_inner(&cfg_clone, dl, &c)
    })
}

/// Opens an unnamed/immediately-unlinked temporary file so even `SIGINT` (`Ctrl-C`) or `SIGKILL`
/// never leaves `.baric-probe-*.tmp` files in `dir` (independent of Rust `Drop` execution).
struct UnlinkedTxHandles {
    write_file: File,
    primary_read_file: File,
    fallback_read_file: Option<File>,
    initial_mode: DirectIoMode,
}

fn open_unlinked_write_only(
    dir: &Path,
    tag: &str,
    unlinked_ok: &AtomicBool,
) -> Result<File, String> {
    // 1. Prefer Linux `O_TMPFILE` (unnamed inode from creation; zero directory entry ever exists).
    if let Ok(f) = OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_TMPFILE)
        .open(dir)
    {
        return Ok(f);
    }

    // 2. Fallback for filesystems without `O_TMPFILE`: create_new + immediate unlink BEFORE any I/O.
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let seq = TEMP_HANDLE_SEQ.fetch_add(1, Ordering::Relaxed);
    let path = dir.join(format!(
        ".baric-probe-{}-{}-{}-{}.tmp",
        tag,
        std::process::id(),
        nanos,
        seq
    ));
    let f = OpenOptions::new()
        .create_new(true)
        .read(true)
        .write(true)
        .open(&path)
        .map_err(|e| format!("failed to open temp file in {dir:?}: {e}"))?;
    if let Err(e) = fs::remove_file(&path) {
        unlinked_ok.store(false, Ordering::Release);
        return Err(format!("failed immediate unlink of {path:?}: {e}"));
    }
    Ok(f)
}

fn open_unlinked_tx_handles(
    dir: &Path,
    tag: &str,
    unlinked_ok: &AtomicBool,
) -> Result<UnlinkedTxHandles, String> {
    // 1. Try `O_TMPFILE` + `/proc/self/fd/<fd>` reopen so zero named path ever hits `dir`.
    if let Ok(wf) = OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_TMPFILE)
        .open(dir)
    {
        let fd_link = PathBuf::from(format!("/proc/self/fd/{}", wf.as_raw_fd()));
        if let Ok(buffered_rf) = File::open(&fd_link) {
            return match OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_DIRECT)
                .open(&fd_link)
            {
                Ok(direct_rf) => Ok(UnlinkedTxHandles {
                    write_file: wf,
                    primary_read_file: direct_rf,
                    fallback_read_file: Some(buffered_rf),
                    initial_mode: DirectIoMode::ODirect,
                }),
                Err(e) => Ok(UnlinkedTxHandles {
                    write_file: wf,
                    primary_read_file: buffered_rf,
                    fallback_read_file: None,
                    initial_mode: DirectIoMode::PageCacheFallback {
                        reason: format!("O_DIRECT rejected by filesystem ({})", e.kind()),
                    },
                }),
            };
        }
    }

    // 2. Fallback: open write + read descriptors and immediately unlink `path` BEFORE writing 1 byte.
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let seq = TEMP_HANDLE_SEQ.fetch_add(1, Ordering::Relaxed);
    let path = dir.join(format!(
        ".baric-probe-{}-{}-{}-{}.tmp",
        tag,
        std::process::id(),
        nanos,
        seq
    ));
    let wf = OpenOptions::new()
        .create_new(true)
        .read(true)
        .write(true)
        .open(&path)
        .map_err(|e| format!("failed to create temp file in {dir:?}: {e}"))?;

    let buffered_res = File::open(&path);
    let direct_res = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECT)
        .open(&path);

    // Unlink unconditionally before inspecting open results or writing any bytes.
    if let Err(e) = fs::remove_file(&path) {
        unlinked_ok.store(false, Ordering::Release);
        return Err(format!("failed immediate unlink of {path:?}: {e}"));
    }
    let buffered_rf = buffered_res.map_err(|e| format!("fallback read open failed: {e}"))?;

    match direct_res {
        Ok(direct_rf) => Ok(UnlinkedTxHandles {
            write_file: wf,
            primary_read_file: direct_rf,
            fallback_read_file: Some(buffered_rf),
            initial_mode: DirectIoMode::ODirect,
        }),
        Err(e) => Ok(UnlinkedTxHandles {
            write_file: wf,
            primary_read_file: buffered_rf,
            fallback_read_file: None,
            initial_mode: DirectIoMode::PageCacheFallback {
                reason: format!("O_DIRECT rejected by filesystem ({})", e.kind()),
            },
        }),
    }
}

/// Page-aligned (`4096` B) buffer for `O_DIRECT` random and sequential `pread` probing.
struct AlignedBuf {
    ptr: *mut u8,
    len: usize,
}

// SAFETY: `AlignedBuf` exclusively owns its heap allocation from `posix_memalign` and frees on Drop.
unsafe impl Send for AlignedBuf {}

impl AlignedBuf {
    fn new_aligned_4k(len: usize) -> Option<Self> {
        let aligned_len = (len.max(4096) + 4095) & !4095;
        let mut raw: *mut libc::c_void = std::ptr::null_mut();
        // SAFETY: `posix_memalign` allocates `aligned_len` bytes aligned to `4096` and writes to `raw`.
        let rc = unsafe { libc::posix_memalign(&mut raw, 4096, aligned_len) };
        if rc != 0 || raw.is_null() {
            None
        } else {
            // SAFETY: initialize allocated bytes to zero before reading.
            unsafe {
                std::ptr::write_bytes(raw as *mut u8, 0, aligned_len);
            }
            Some(Self {
                ptr: raw as *mut u8,
                len: aligned_len,
            })
        }
    }

    fn new_4k() -> Option<Self> {
        Self::new_aligned_4k(4096)
    }

    fn as_mut_slice(&mut self) -> &mut [u8] {
        // SAFETY: `self.ptr` points to `self.len` valid initialized bytes owned exclusively by `self`.
        unsafe { std::slice::from_raw_parts_mut(self.ptr, self.len) }
    }
}

impl Drop for AlignedBuf {
    fn drop(&mut self) {
        if !self.ptr.is_null() {
            // SAFETY: allocated by `libc::posix_memalign`.
            unsafe { libc::free(self.ptr as *mut libc::c_void) };
        }
    }
}

pub fn current_peak_rss_kib() -> u64 {
    // SAFETY: zeroed `libc::rusage` populated by `getrusage(RUSAGE_SELF)`.
    unsafe {
        let mut usage: libc::rusage = std::mem::zeroed();
        if libc::getrusage(libc::RUSAGE_SELF, &mut usage) == 0 && usage.ru_maxrss > 0 {
            usage.ru_maxrss as u64
        } else {
            0
        }
    }
}

fn fill_noncompressible_pattern(buf: &mut [u8], mut seed: u64) {
    for chunk in buf.chunks_mut(8) {
        seed = seed.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = seed;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^= z >> 31;
        let bytes = z.to_le_bytes();
        let n = chunk.len();
        chunk.copy_from_slice(&bytes[..n]);
    }
}

pub fn check_circuit_breaker(
    cfg: &BenchBudgetConfig,
    psi: &PsiTelemetry,
    steal_pct: Option<f32>,
) -> Option<String> {
    if cfg.force_when_busy {
        return None;
    }
    if let Some(m) = psi.cpu_some.as_observed() {
        let observed = m.effective_pct().max(m.avg10);
        if observed > cfg.max_safe_cpu_psi_pct {
            return Some(format!(
                "CPU PSI {:.2}% > idle ceiling {:.2}%",
                observed, cfg.max_safe_cpu_psi_pct
            ));
        }
    }
    for (label, tri) in [
        ("Memory PSI some", &psi.mem_some),
        ("Memory PSI full", &psi.mem_full),
    ] {
        if let Some(m) = tri.as_observed() {
            let observed = m.effective_pct().max(m.avg10);
            if observed > cfg.max_safe_mem_psi_pct {
                return Some(format!(
                    "{label} {:.2}% > idle ceiling {:.2}%",
                    observed, cfg.max_safe_mem_psi_pct
                ));
            }
        }
    }
    for (label, tri) in [
        ("I/O PSI some", &psi.io_some),
        ("I/O PSI full", &psi.io_full),
    ] {
        if let Some(m) = tri.as_observed() {
            let observed = m.effective_pct().max(m.avg10);
            if observed > cfg.max_safe_io_psi_pct {
                return Some(format!(
                    "{label} {:.2}% > idle ceiling {:.2}%",
                    observed, cfg.max_safe_io_psi_pct
                ));
            }
        }
    }
    if let Some(st) = steal_pct
        && st > cfg.max_safe_steal_pct
    {
        return Some(format!(
            "CPU steal {:.2}% > idle ceiling {:.2}%",
            st, cfg.max_safe_steal_pct
        ));
    }
    None
}

pub fn unverified_idle_guard_signals(psi: &PsiTelemetry, steal: &TriState<f32>) -> Vec<String> {
    let mut missing = Vec::new();
    for (name, tri) in [
        ("psi.cpu_some", &psi.cpu_some),
        ("psi.mem_some", &psi.mem_some),
        ("psi.mem_full", &psi.mem_full),
        ("psi.io_some", &psi.io_some),
        ("psi.io_full", &psi.io_full),
    ] {
        if !tri.is_observed() {
            missing.push(format!(
                "{name}: {}",
                tri.missing_reason().unwrap_or("unobserved")
            ));
        }
    }
    if !steal.is_observed() {
        missing.push(format!(
            "cpu_steal_pct: {}",
            steal.missing_reason().unwrap_or("unobserved")
        ));
    }
    missing
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RuwSyncWriteInterval {
    pub write_start_ns: u64,
    pub sync_end_ns: Option<u64>,
    pub sync_ok: bool,
    pub bytes_written: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RuwReadInterval {
    pub read_start_ns: u64,
    pub read_end_ns: u64,
    pub latency_us: u64,
}

pub fn evaluate_ruw_read_write_overlap(
    idle_read_pcts: LatencyPercentiles,
    writes: &[RuwSyncWriteInterval],
    reads: &[RuwReadInterval],
    writer_exit_reason: &str,
) -> (
    Option<LatencyPercentiles>,
    Option<f32>,
    Option<f32>,
    RuwOverlapAuditV1,
) {
    let base_p99_us = idle_read_pcts.p99_us.max(1);
    if reads.is_empty() {
        return (
            None,
            None,
            None,
            RuwOverlapAuditV1 {
                eligible_overlapping_reads: 0,
                excluded_non_overlapping_reads: 0,
                completed_sync_writes_in_window: 0,
                inflight_sync_writes_at_close: 0,
                failed_sync_writes: writes
                    .iter()
                    .filter(|w| !w.sync_ok && w.sync_end_ns.is_some())
                    .count() as u64,
                synced_bytes_in_window: 0,
                idle_read_p99_us: idle_read_pcts.p99_us,
                loaded_read_p99_us: None,
                writer_exit_reason: writer_exit_reason.to_string(),
                overlap_verified: false,
                exclusion_reasons: vec!["no_read_samples_collected".to_string()],
            },
        );
    }

    let win_start_ns = reads.iter().map(|r| r.read_start_ns).min().unwrap_or(0);
    let win_end_ns = reads
        .iter()
        .map(|r| r.read_end_ns)
        .max()
        .unwrap_or(win_start_ns);

    let mut completed_in_window = 0u64;
    let mut synced_bytes_in_window = 0u64;
    let mut inflight_at_close = 0u64;
    let mut failed_sync_writes = 0u64;

    for w in writes {
        if !w.sync_ok {
            if w.sync_end_ns.is_some() {
                failed_sync_writes += 1;
            } else if w.write_start_ns <= win_end_ns {
                inflight_at_close += 1;
            }
            continue;
        }
        match w.sync_end_ns {
            Some(se) => {
                if se >= win_start_ns && se <= win_end_ns {
                    completed_in_window += 1;
                    synced_bytes_in_window = synced_bytes_in_window.saturating_add(w.bytes_written);
                } else if w.write_start_ns <= win_end_ns && se > win_end_ns {
                    inflight_at_close += 1;
                }
            }
            None => {
                if w.write_start_ns <= win_end_ns {
                    inflight_at_close += 1;
                }
            }
        }
    }

    let mut eligible_lats = Vec::with_capacity(reads.len());
    let mut excluded = 0usize;
    for r in reads {
        let overlapped_completed_sync = writes.iter().any(|w| {
            w.sync_ok
                && w.sync_end_ns
                    .is_some_and(|se| w.write_start_ns < r.read_end_ns && se > r.read_start_ns)
        });
        if overlapped_completed_sync {
            eligible_lats.push(r.latency_us);
        } else {
            excluded += 1;
        }
    }

    let raw_pcts = if !eligible_lats.is_empty() {
        Some(LatencyPercentiles::from_samples_us(eligible_lats.clone()))
    } else {
        Some(LatencyPercentiles::from_samples_us(
            reads.iter().map(|r| r.latency_us).collect(),
        ))
    };
    let raw_ratio = raw_pcts.map(|p| (p.p99_us as f32) / (base_p99_us as f32));

    let mut exclusion_reasons = Vec::new();
    if failed_sync_writes > 0 {
        exclusion_reasons.push(format!("failed_sync_writes={failed_sync_writes}"));
    }
    if completed_in_window == 0 {
        exclusion_reasons.push("zero_completed_sync_writes_in_read_window".to_string());
    }
    if eligible_lats.len() < 4 {
        exclusion_reasons.push(format!(
            "insufficient_eligible_overlapping_reads ({} < 4)",
            eligible_lats.len()
        ));
    }

    let overlap_verified =
        failed_sync_writes == 0 && completed_in_window >= 1 && eligible_lats.len() >= 4;

    if overlap_verified {
        let verified_pcts = LatencyPercentiles::from_samples_us(eligible_lats.clone());
        let unclamped = (verified_pcts.p99_us as f32) / (base_p99_us as f32);
        let audit = RuwOverlapAuditV1 {
            eligible_overlapping_reads: eligible_lats.len(),
            excluded_non_overlapping_reads: excluded,
            completed_sync_writes_in_window: completed_in_window,
            inflight_sync_writes_at_close: inflight_at_close,
            failed_sync_writes,
            synced_bytes_in_window,
            idle_read_p99_us: idle_read_pcts.p99_us,
            loaded_read_p99_us: Some(verified_pcts.p99_us),
            writer_exit_reason: writer_exit_reason.to_string(),
            overlap_verified: true,
            exclusion_reasons,
        };
        (
            Some(verified_pcts),
            Some(unclamped.clamp(0.1, 10_000.0)),
            Some(unclamped),
            audit,
        )
    } else {
        let audit = RuwOverlapAuditV1 {
            eligible_overlapping_reads: eligible_lats.len(),
            excluded_non_overlapping_reads: excluded,
            completed_sync_writes_in_window: completed_in_window,
            inflight_sync_writes_at_close: inflight_at_close,
            failed_sync_writes,
            synced_bytes_in_window,
            idle_read_p99_us: idle_read_pcts.p99_us,
            loaded_read_p99_us: raw_pcts.map(|p| p.p99_us),
            writer_exit_reason: writer_exit_reason.to_string(),
            overlap_verified: false,
            exclusion_reasons,
        };
        (None, None, raw_ratio, audit)
    }
}

/// Track D: Bounded `< 200ms` High-Queue (`QD16`) `4K` Random Read IOPS Ceiling
/// and `1M`-class Sequential Read Pipe Width probe (`0` extra disk writes; reuses `read_file`).
fn probe_storage_qos_ceiling(
    shared_rf: Arc<File>,
    arena_bytes: usize,
    blocks: usize,
    io_mode: DirectIoMode,
    is_fast: bool,
    deadline: Instant,
    cancel: &Arc<AtomicBool>,
) -> Option<StorageQosCeilingBench> {
    let now = Instant::now();
    if cancel.load(Ordering::Relaxed) || now + Duration::from_millis(20) >= deadline {
        return None;
    }

    let queue_depth = 16usize;
    let ops_per_worker = if is_fast { 32usize } else { 96usize };
    let hq_window = Duration::from_millis(if is_fast { 55 } else { 110 });
    let hq_deadline = (now + hq_window).min(deadline);

    let hq_t0 = Instant::now();
    let qos_abort = Arc::new(AtomicBool::new(false));
    let mut handles = Vec::with_capacity(queue_depth);
    let mut spawn_failed = false;
    for wid in 0..queue_depth {
        let rf = Arc::clone(&shared_rf);
        let worker_cancel = Arc::clone(cancel);
        let local_abort = Arc::clone(&qos_abort);
        match thread::Builder::new().spawn(move || -> Vec<u64> {
            let _ = enter_idle_nice_19();
            let Some(mut buf) = AlignedBuf::new_4k() else {
                return Vec::new();
            };
            let mut lats = Vec::with_capacity(ops_per_worker);
            let mut state = (wid as u64 + 1).wrapping_mul(0x9E37_79B9_7F4A_7C15);
            for _ in 0..ops_per_worker {
                if worker_cancel.load(Ordering::Relaxed)
                    || local_abort.load(Ordering::Relaxed)
                    || Instant::now() >= hq_deadline
                {
                    break;
                }
                state = state
                    .wrapping_mul(6364136223846793005)
                    .wrapping_add(1442695040888963407);
                let blk_idx = ((state >> 16) as usize % blocks) as u64;
                let op_t0 = Instant::now();
                if rf.read_exact_at(buf.as_mut_slice(), blk_idx * 4096).is_ok() {
                    black_box(buf.as_mut_slice()[0]);
                    lats.push(op_t0.elapsed().as_micros() as u64);
                } else {
                    break;
                }
            }
            lats
        }) {
            Ok(h) => handles.push(h),
            Err(_) => {
                qos_abort.store(true, Ordering::Release);
                spawn_failed = true;
                break;
            }
        }
    }
    if spawn_failed {
        for h in handles {
            let _ = h.join();
        }
        return None;
    }

    let mut all_hq_lats = Vec::with_capacity(queue_depth * ops_per_worker);
    let mut active_workers = 0usize;
    for h in handles {
        if let Ok(mut v) = h.join() {
            if !v.is_empty() {
                active_workers += 1;
            }
            all_hq_lats.append(&mut v);
        }
    }
    let hq_elapsed_dur = hq_t0.elapsed();
    let hq_elapsed_us = hq_elapsed_dur.as_micros() as u64;
    let hq_elapsed_s = hq_elapsed_dur.as_secs_f64().max(1e-6);
    if all_hq_lats.len() < queue_depth {
        return None;
    }
    let rand_read_4k_high_qd_iops = (all_hq_lats.len() as f64 / hq_elapsed_s) as f32;
    let rand_read_4k_high_qd = LatencyPercentiles::from_samples_us(all_hq_lats);

    // Sequential `1M`-class (`1 MiB` aligned, bounded by `arena_bytes`) read pipe width pass
    let seq_chunk_len = (arena_bytes.min(1024 * 1024) / 4096).max(1) * 4096;
    let mut seq_buf = AlignedBuf::new_aligned_4k(seq_chunk_len)?;
    let seq_window = Duration::from_millis(if is_fast { 40 } else { 80 });
    let seq_deadline = (Instant::now() + seq_window).min(deadline);
    let max_seq_passes = if is_fast { 6usize } else { 16usize };
    let seq_slots = (arena_bytes / seq_chunk_len).max(1);

    let seq_t0 = Instant::now();
    let mut seq_bytes = 0u64;
    for pass in 0..max_seq_passes {
        if cancel.load(Ordering::Relaxed) || Instant::now() >= seq_deadline {
            break;
        }
        let off = ((pass % seq_slots) * seq_chunk_len) as u64;
        if shared_rf.read_exact_at(seq_buf.as_mut_slice(), off).is_ok() {
            black_box(seq_buf.as_mut_slice()[seq_chunk_len - 1]);
            seq_bytes += seq_chunk_len as u64;
        } else {
            break;
        }
    }
    if seq_bytes == 0 {
        return None;
    }
    let seq_elapsed_dur = seq_t0.elapsed();
    let seq_elapsed_us = seq_elapsed_dur.as_micros() as u64;
    let seq_elapsed_s = seq_elapsed_dur.as_secs_f64().max(1e-6);
    let seq_read_1m_mib_s = ((seq_bytes as f64 / (1024.0 * 1024.0)) / seq_elapsed_s) as f32;

    Some(StorageQosCeilingBench {
        queue_depth,
        rand_read_4k_high_qd_iops,
        rand_read_4k_high_qd,
        seq_read_1m_mib_s,
        io_mode,
        achieved_concurrency: Some(active_workers),
        high_qd_elapsed_us: Some(hq_elapsed_us),
        seq_read_elapsed_us: Some(seq_elapsed_us),
        working_set_bytes: Some(arena_bytes as u64),
    })
}

fn tx_storage_inner(
    cfg: &BenchBudgetConfig,
    deadline: Instant,
    cancel: &Arc<AtomicBool>,
    disk_written: &Arc<AtomicU64>,
    unlinked_ok: &AtomicBool,
) -> Result<TxStorageBench, String> {
    let arena_bytes = cfg.arena_mib.max(1) * 1024 * 1024;
    let blocks = (arena_bytes / 4096).max(16);
    let handles = open_unlinked_tx_handles(&cfg.work_dir, "tx4k", unlinked_ok)?;

    let mut f = handles.write_file;

    // Initialize non-compressible backing arena with per-chunk deadline checks
    let mut block_buf = vec![0u8; 65536];
    let mut remaining = arena_bytes;
    let mut seed = 0xBA21_C001_u64;
    while remaining > 0 {
        if cancel.load(Ordering::Relaxed) || Instant::now() >= deadline {
            return Err("tx_storage deadline expired during arena initialization".to_string());
        }
        let step = remaining.min(block_buf.len());
        fill_noncompressible_pattern(&mut block_buf[..step], seed);
        seed = seed.wrapping_add(1);
        f.write_all(&block_buf[..step])
            .map_err(|e| format!("arena init write failed: {e}"))?;
        disk_written.fetch_add(step as u64, Ordering::Release);
        remaining -= step;
    }
    if cancel.load(Ordering::Relaxed) || Instant::now() >= deadline {
        return Err("tx_storage deadline expired before initial fsync".to_string());
    }
    f.sync_all()
        .map_err(|e| format!("arena initial fsync failed: {e}"))?;

    let now = Instant::now();
    if now >= deadline {
        return Err("tx_storage deadline expired after initial fsync".to_string());
    }
    let write_phase_deadline = now + (deadline.saturating_duration_since(now) * 7 / 20);

    let mut write_page = [0u8; 4096];
    let mut sync_latencies = Vec::with_capacity(cfg.tx_sync_samples);
    let tx_wall_start = Instant::now();
    let fd = f.as_raw_fd();

    for i in 0..cfg.tx_sync_samples {
        if cancel.load(Ordering::Relaxed)
            || Instant::now() >= deadline
            || (i >= 4 && Instant::now() >= write_phase_deadline)
        {
            break;
        }
        let blk_idx = ((i.wrapping_mul(2654435761)) % blocks) as u64;
        fill_noncompressible_pattern(&mut write_page, seed.wrapping_add(i as u64));
        let t0 = Instant::now();
        f.seek(SeekFrom::Start(blk_idx * 4096))
            .and_then(|_| f.write_all(&write_page))
            .map_err(|e| format!("4K tx write failed: {e}"))?;
        disk_written.fetch_add(4096, Ordering::Release);
        // SAFETY: `fd` is an open file descriptor owned by `f`.
        let rc = unsafe { libc::fdatasync(fd) };
        if rc != 0 {
            return Err("libc::fdatasync returned non-zero".to_string());
        }
        sync_latencies.push(t0.elapsed().as_micros() as u64);
    }
    if sync_latencies.is_empty() {
        return Err("tx_storage deadline expired before collecting fdatasync samples".to_string());
    }
    let tx_elapsed_dur = tx_wall_start.elapsed();
    let fdatasync_elapsed_us = tx_elapsed_dur.as_micros() as u64;
    let tx_elapsed_s = tx_elapsed_dur.as_secs_f32().max(1e-6);
    let sync_writes_per_sec = sync_latencies.len() as f32 / tx_elapsed_s;

    let mut read_file = handles.primary_read_file;
    let mut fallback_opt = handles.fallback_read_file;
    let mut actual_mode = handles.initial_mode;

    let mut aligned = AlignedBuf::new_4k().ok_or_else(|| "posix_memalign failed".to_string())?;
    let mut read_latencies = Vec::with_capacity(cfg.tx_sync_samples);

    let after_sync_now = Instant::now();
    let qd1_wall_start = after_sync_now;
    let idle_read_deadline =
        after_sync_now + (deadline.saturating_duration_since(after_sync_now) * 2 / 5);

    for i in 0..cfg.tx_sync_samples {
        if cancel.load(Ordering::Relaxed)
            || Instant::now() >= deadline
            || (i >= 6 && Instant::now() >= idle_read_deadline)
        {
            break;
        }
        let blk_idx = ((i.wrapping_mul(11400714819323198485)) % blocks) as u64;
        let _ = read_file.seek(SeekFrom::Start(blk_idx * 4096));
        let t0 = Instant::now();
        match read_file.read_exact(aligned.as_mut_slice()) {
            Ok(()) => {
                black_box(aligned.as_mut_slice()[0]);
                read_latencies.push(t0.elapsed().as_micros() as u64);
            }
            Err(e) => {
                let Some(fb) = fallback_opt.take() else {
                    return Err(format!("4K read failed: {e}"));
                };
                read_file = fb;
                actual_mode = DirectIoMode::PageCacheFallback {
                    reason: format!("O_DIRECT read EINVAL fallback ({})", e.kind()),
                };
                let _ = read_file.seek(SeekFrom::Start(blk_idx * 4096));
                let t_retry = Instant::now();
                read_file
                    .read_exact(aligned.as_mut_slice())
                    .map_err(|e3| format!("4K fallback read failed: {e3}"))?;
                read_latencies.push(t_retry.elapsed().as_micros() as u64);
            }
        }
    }
    if read_latencies.is_empty() {
        return Err("tx_storage deadline expired before collecting 4K read samples".to_string());
    }
    let qd1_read_elapsed_us = qd1_wall_start.elapsed().as_micros() as u64;
    let sync_pcts = LatencyPercentiles::from_samples_us(sync_latencies);
    let idle_read_pcts = LatencyPercentiles::from_samples_us(read_latencies);
    let ruw_min_headroom =
        Duration::from_micros(sync_pcts.p99_us.saturating_mul(2)).max(Duration::from_millis(120));

    // Phase 3 (`resctl-bench` Read-under-Write Interference with monotonic overlap proof `F06`):
    let mut read_under_write_4k_qd1 = None;
    let mut read_p99_interference_ratio = None;
    let mut raw_read_p99_interference_ratio = None;
    let mut ruw_audit = None;

    if cfg.enable_storage_interference
        && !cancel.load(Ordering::Relaxed)
        && Instant::now() + ruw_min_headroom < deadline
    {
        let ruw_epoch = Instant::now();
        let ruw_target_samples = (cfg.tx_sync_samples / 2).clamp(8, 24);
        let stop_bg = Arc::new(AtomicBool::new(false));
        let _bg_guard = StopOnDrop(Arc::clone(&stop_bg));
        let bg_stop_worker = Arc::clone(&stop_bg);
        let bg_cancel_worker = Arc::clone(cancel);
        let bg_disk_written = Arc::clone(disk_written);
        let (ready_tx, ready_rx) = mpsc::sync_channel::<()>(1);
        let (go_tx, go_rx) = mpsc::sync_channel::<()>(1);
        let writer_in_loop = Arc::new(AtomicBool::new(false));
        let wil_worker = Arc::clone(&writer_in_loop);
        let bg_completed_syncs = Arc::new(AtomicU64::new(0));
        let bcs_worker = Arc::clone(&bg_completed_syncs);
        let reader_step = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let rs_worker = Arc::clone(&reader_step);
        let max_offset_blocks = (arena_bytes.saturating_sub(RUW_BG_WRITE_CHUNK_BYTES)) / 4096;

        let bg_handle = thread::spawn(move || -> (Vec<RuwSyncWriteInterval>, String) {
            let _ = enter_idle_nice_19();
            let mut bg_file = f;
            let bg_fd = bg_file.as_raw_fd();
            let mut chunk = [0u8; RUW_BG_WRITE_CHUNK_BYTES];
            fill_noncompressible_pattern(&mut chunk, 0xCAFE_5150);
            let mut write_intervals = Vec::with_capacity(RUW_BG_MAX_CHUNKS);
            let _ = ready_tx.try_send(());
            let gate_wait = deadline
                .saturating_duration_since(Instant::now())
                .min(Duration::from_millis(250));
            if go_rx.recv_timeout(gate_wait).is_err() {
                return (write_intervals, "reader_gate_timeout".to_string());
            }
            let mut exit_reason = "max_chunks_completed".to_string();
            let mut last_seen_r = usize::MAX;
            let mut writes_on_same_r = 0usize;

            for step in 0..RUW_BG_MAX_CHUNKS {
                if bg_stop_worker.load(Ordering::Relaxed) {
                    exit_reason = "reader_closed_window".to_string();
                    break;
                }
                if bg_cancel_worker.load(Ordering::Relaxed) || Instant::now() >= deadline {
                    exit_reason = "cancelled_or_deadline".to_string();
                    break;
                }
                chunk[0] = (step & 0xFF) as u8;
                let blk = if max_offset_blocks > 0 {
                    ((step.wrapping_mul(40503)) % max_offset_blocks) as u64
                } else {
                    0
                };
                let write_start_ns = ruw_epoch.elapsed().as_nanos() as u64;
                wil_worker.store(true, Ordering::Release);
                if bg_file
                    .seek(SeekFrom::Start(blk * 4096))
                    .and_then(|_| bg_file.write_all(&chunk))
                    .is_err()
                {
                    exit_reason = "write_io_error".to_string();
                    break;
                }
                bg_disk_written.fetch_add(RUW_BG_WRITE_CHUNK_BYTES as u64, Ordering::Release);
                // SAFETY: `bg_fd` is owned exclusively by `bg_file` in this worker thread.
                let rc = unsafe { libc::fdatasync(bg_fd) };
                let sync_end_ns = ruw_epoch.elapsed().as_nanos() as u64;
                if rc != 0 {
                    write_intervals.push(RuwSyncWriteInterval {
                        write_start_ns,
                        sync_end_ns: Some(sync_end_ns),
                        sync_ok: false,
                        bytes_written: RUW_BG_WRITE_CHUNK_BYTES as u64,
                    });
                    exit_reason = "sync_failed".to_string();
                    break;
                }
                write_intervals.push(RuwSyncWriteInterval {
                    write_start_ns,
                    sync_end_ns: Some(sync_end_ns),
                    sync_ok: true,
                    bytes_written: RUW_BG_WRITE_CHUNK_BYTES as u64,
                });
                bcs_worker.fetch_add(1, Ordering::Release);
                let cur_r = rs_worker.load(Ordering::Acquire);
                if cur_r == last_seen_r {
                    writes_on_same_r += 1;
                } else {
                    last_seen_r = cur_r;
                    writes_on_same_r = 1;
                }
                while writes_on_same_r >= 4
                    && rs_worker.load(Ordering::Acquire) == cur_r
                    && !bg_stop_worker.load(Ordering::Relaxed)
                    && !bg_cancel_worker.load(Ordering::Relaxed)
                    && Instant::now() < deadline
                {
                    thread::yield_now();
                }
            }
            (write_intervals, exit_reason)
        });

        let wait_start = deadline
            .saturating_duration_since(Instant::now())
            .min(Duration::from_millis(250));
        let writer_ready = ready_rx.recv_timeout(wait_start).is_ok();

        let max_ruw_samples = ruw_target_samples.saturating_mul(4).max(48);
        let ruw_window_dl = (Instant::now() + Duration::from_millis(80)).min(deadline);
        let mut read_intervals = Vec::with_capacity(max_ruw_samples);
        if writer_ready {
            let _ = go_tx.try_send(());
            let spin_dl = (Instant::now() + Duration::from_millis(25)).min(ruw_window_dl);
            while !writer_in_loop.load(Ordering::Acquire) && Instant::now() < spin_dl {
                thread::yield_now();
            }
            let mut saw_post_sync_read = false;
            for i in 0..max_ruw_samples {
                reader_step.store(i, Ordering::Release);
                if cancel.load(Ordering::Relaxed) || Instant::now() >= ruw_window_dl {
                    break;
                }
                let syncs_done_before = bg_completed_syncs.load(Ordering::Acquire);
                let blk_idx =
                    ((i.wrapping_add(97).wrapping_mul(7046029254386353131)) % blocks) as u64;
                let _ = read_file.seek(SeekFrom::Start(blk_idx * 4096));
                let r_start_ns = ruw_epoch.elapsed().as_nanos() as u64;
                let t0 = Instant::now();
                if read_file.read_exact(aligned.as_mut_slice()).is_ok() {
                    black_box(aligned.as_mut_slice()[1]);
                    let lat_us = t0.elapsed().as_micros() as u64;
                    let r_end_ns = ruw_epoch.elapsed().as_nanos() as u64;
                    read_intervals.push(RuwReadInterval {
                        read_start_ns: r_start_ns,
                        read_end_ns: r_end_ns.max(r_start_ns + 1),
                        latency_us: lat_us,
                    });
                    let syncs_done_after = bg_completed_syncs.load(Ordering::Acquire);
                    if syncs_done_before >= 1 || syncs_done_after >= 1 {
                        saw_post_sync_read = true;
                    }
                    if read_intervals.len() >= ruw_target_samples && saw_post_sync_read {
                        break;
                    }
                    if read_intervals.len() >= ruw_target_samples && syncs_done_after == 0 {
                        thread::sleep(Duration::from_micros(250));
                    }
                } else {
                    break;
                }
            }
        }

        stop_bg.store(true, Ordering::Release);
        let (write_intervals, writer_exit) = bg_handle
            .join()
            .unwrap_or_else(|_| (Vec::new(), "writer_panicked".to_string()));
        let (v_pcts, v_ratio, raw_ratio, audit) = evaluate_ruw_read_write_overlap(
            idle_read_pcts,
            &write_intervals,
            &read_intervals,
            if writer_ready {
                &writer_exit
            } else {
                "writer_start_timeout"
            },
        );
        read_under_write_4k_qd1 = v_pcts;
        read_p99_interference_ratio = v_ratio;
        raw_read_p99_interference_ratio = raw_ratio;
        ruw_audit = Some(audit);
    } else {
        drop(f);
    }

    // Phase 4 (Track D): High-Queue (`QD16`) `4K` Random Read IOPS Ceiling & `1M` Pipe Width
    let qos_min_headroom = Duration::from_micros(idle_read_pcts.p99_us.saturating_mul(16))
        .max(Duration::from_millis(150));
    let shared_rf = Arc::new(read_file);
    let qos_ceiling = if cfg.enable_storage_qos && Instant::now() + qos_min_headroom < deadline {
        probe_storage_qos_ceiling(
            shared_rf,
            arena_bytes,
            blocks,
            actual_mode.clone(),
            cfg.arena_mib < 2,
            deadline,
            cancel,
        )
    } else {
        None
    };

    let backing_fs_type = fs::read_to_string("/proc/mounts")
        .ok()
        .and_then(|m| mount_fs_type_for_path(&cfg.work_dir, &m));
    Ok(TxStorageBench {
        fdatasync_4k: sync_pcts,
        sync_writes_per_sec,
        rand_read_4k_qd1: idle_read_pcts,
        read_io_mode: actual_mode,
        read_under_write_4k_qd1,
        read_p99_interference_ratio,
        raw_read_p99_interference_ratio,
        ruw_audit,
        qos_ceiling,
        fdatasync_elapsed_us: Some(fdatasync_elapsed_us),
        qd1_read_elapsed_us: Some(qd1_read_elapsed_us),
        working_set_bytes: Some(arena_bytes as u64),
        backing_fs_type,
    })
}

/// Primitive 1 & Track D: 4K `fdatasync` transactional write tail latency + QD=1 4K random read
/// + Read-under-Write interference amplification ratio + High-Queue (`QD16`) QoS IOPS/MBps ceiling.
pub fn run_tx_storage_bench(
    cfg: &BenchBudgetConfig,
) -> (Result<TxStorageBench, String>, u64, bool) {
    let deadline = Instant::now() + Duration::from_millis(cfg.max_primitive_wall_ms.max(50));
    let cancel = Arc::new(AtomicBool::new(false));
    let disk_written = Arc::new(AtomicU64::new(0));
    let unlinked_ok = Arc::new(AtomicBool::new(true));
    let cfg_clone = cfg.clone();
    let dw_worker = Arc::clone(&disk_written);
    let ul_worker = Arc::clone(&unlinked_ok);
    let res = run_nice19_with_deadline(deadline, cancel, "tx_storage", move |dl, c| {
        tx_storage_inner(&cfg_clone, dl, &c, &dw_worker, &ul_worker)
    });
    (
        res,
        disk_written.load(Ordering::Acquire),
        unlinked_ok.load(Ordering::Acquire),
    )
}

struct VfsScratchDirGuard {
    path: PathBuf,
    cleanup_tx: mpsc::SyncSender<bool>,
}

impl Drop for VfsScratchDirGuard {
    fn drop(&mut self) {
        let mut cleaned = false;
        for attempt in 0..3 {
            match fs::remove_dir_all(&self.path) {
                Ok(()) => {
                    cleaned = true;
                    break;
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    cleaned = true;
                    break;
                }
                Err(_) if attempt < 2 => {
                    thread::yield_now();
                }
                Err(_) => {}
            }
        }
        let _ = self.cleanup_tx.try_send(cleaned);
    }
}

fn allocate_vfs_scratch_path(work_dir: &Path) -> PathBuf {
    let seq = VFS_SCRATCH_SEQ.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    work_dir.join(format!(
        ".baric-vfs-{}-{}-{}",
        std::process::id(),
        nanos,
        seq
    ))
}

fn vfs_meta_inner(
    cfg: &BenchBudgetConfig,
    deadline: Instant,
    cancel: &AtomicBool,
    disk_written: &AtomicU64,
    scratch_created: &AtomicBool,
    cleanup_tx: mpsc::SyncSender<bool>,
    unlinked_ok: &AtomicBool,
) -> Result<VfsMetadataBench, String> {
    let _ = enter_idle_nice_19();
    let scratch_root = allocate_vfs_scratch_path(&cfg.work_dir);
    let backing_fs_type = fs::read_to_string("/proc/mounts")
        .ok()
        .and_then(|m| mount_fs_type_for_path(&cfg.work_dir, &m));

    scratch_created.store(true, Ordering::Release);
    if let Err(e) = DirBuilder::new().mode(0o700).create(&scratch_root) {
        scratch_created.store(false, Ordering::Release);
        return Err(format!(
            "failed to create VFS scratch dir {scratch_root:?}: {e}"
        ));
    }
    let _guard = VfsScratchDirGuard {
        path: scratch_root.clone(),
        cleanup_tx,
    };

    let target_files = cfg.vfs_meta_files.clamp(32, 1024);
    let dir_count = if target_files >= 256 { 16usize } else { 8usize };
    let mut subdirs = Vec::with_capacity(dir_count);

    let meta_t0 = Instant::now();
    for d in 0..dir_count {
        if cancel.load(Ordering::Relaxed) || Instant::now() >= deadline {
            return Err("vfs_meta deadline expired during subdir creation".to_string());
        }
        let sub = scratch_root.join(format!("pkg_{d:02}"));
        DirBuilder::new()
            .mode(0o700)
            .create(&sub)
            .map_err(|e| format!("vfs_meta mkdir failed: {e}"))?;
        subdirs.push(sub);
    }

    // 1. Named 0-byte inode creation storm (`openat(O_CREAT|O_EXCL)` — zero bytes written to named paths!)
    let mut paths = Vec::with_capacity(target_files);
    let mut create_lats = Vec::with_capacity(target_files);
    for i in 0..target_files {
        if cancel.load(Ordering::Relaxed) || Instant::now() >= deadline {
            break;
        }
        let p = subdirs[i % dir_count].join(format!("mod_{i:04}.ts"));
        let t0 = Instant::now();
        let f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&p)
            .map_err(|e| format!("vfs_meta 0-byte openat failed: {e}"))?;
        drop(f);
        create_lats.push(t0.elapsed().as_micros() as u64);
        paths.push(p);
    }
    if paths.len() < 16 {
        return Err("vfs_meta deadline expired before creating minimum file tree".to_string());
    }

    // 2. Unlinked 4 KiB module payload write/read simulation (`O_TMPFILE` / unlink-before-write)
    let payload_chunks = (paths.len() / 8).clamp(4, VFS_META_MAX_UNLINKED_CHUNKS);
    {
        let mut payload_file = open_unlinked_write_only(&cfg.work_dir, "vfs4k", unlinked_ok)?;
        let mut page = [0u8; 4096];
        fill_noncompressible_pattern(&mut page, 0xB260_4096);
        for c in 0..payload_chunks {
            if cancel.load(Ordering::Relaxed) || Instant::now() >= deadline {
                return Err("vfs_meta deadline expired during unlinked 4K payload I/O".to_string());
            }
            page[0] = (c & 0xFF) as u8;
            payload_file
                .write_all(&page)
                .map_err(|e| format!("vfs_meta unlinked write failed: {e}"))?;
            disk_written.fetch_add(4096, Ordering::Release);
        }
        payload_file
            .seek(SeekFrom::Start(0))
            .map_err(|e| format!("vfs_meta unlinked seek failed: {e}"))?;
        for _ in 0..payload_chunks {
            if cancel.load(Ordering::Relaxed) || Instant::now() >= deadline {
                return Err("vfs_meta deadline expired during unlinked 4K payload read".to_string());
            }
            payload_file
                .read_exact(&mut page)
                .map_err(|e| format!("vfs_meta unlinked read failed: {e}"))?;
            black_box(page[0]);
        }
    }

    // 3. `fstatat(AT_SYMLINK_NOFOLLOW)` resolution storm in non-linear stride order
    let count = paths.len();
    let stride = 7usize;
    let mut stat_lats = Vec::with_capacity(count);
    for i in 0..count {
        if cancel.load(Ordering::Relaxed) || Instant::now() >= deadline {
            return Err("vfs_meta deadline expired during fstatat storm".to_string());
        }
        let idx = (i.wrapping_mul(stride).wrapping_add(i / count)) % count;
        let t0 = Instant::now();
        let meta = fs::symlink_metadata(&paths[idx])
            .map_err(|e| format!("vfs_meta fstatat failed: {e}"))?;
        black_box(meta.len());
        stat_lats.push(t0.elapsed().as_micros() as u64);
    }

    // 4. `getdents64` (`read_dir`) directory traversal across package folders
    let rd_t0 = Instant::now();
    let mut entries_seen = 0usize;
    for sub in &subdirs {
        if cancel.load(Ordering::Relaxed) || Instant::now() >= deadline {
            return Err("vfs_meta deadline expired during getdents64 scan".to_string());
        }
        let rd = fs::read_dir(sub).map_err(|e| format!("vfs_meta read_dir failed: {e}"))?;
        for ent in rd {
            let ent = ent.map_err(|e| format!("vfs_meta dirent failed: {e}"))?;
            black_box(ent.file_name());
            entries_seen += 1;
        }
    }
    let readdir_us = rd_t0.elapsed().as_micros() as u64;

    // 5. Atomic cache/lockfile `rename` burst
    let rename_target = (count / 4).clamp(4, 64);
    let ren_t0 = Instant::now();
    let mut renamed = 0usize;
    for p in paths.iter_mut().take(rename_target) {
        if cancel.load(Ordering::Relaxed) || Instant::now() >= deadline {
            return Err("vfs_meta deadline expired during rename burst".to_string());
        }
        let dst = p.with_extension("mjs");
        fs::rename(&*p, &dst).map_err(|e| format!("vfs_meta rename failed: {e}"))?;
        *p = dst;
        renamed += 1;
    }
    let ren_secs = ren_t0.elapsed().as_secs_f64().max(1e-6);
    let rename_ops_per_sec = (renamed as f64 / ren_secs) as f32;

    // 6. `unlink` + `rmdir` teardown
    let mut unlink_lats = Vec::with_capacity(count);
    for p in &paths {
        if cancel.load(Ordering::Relaxed) || Instant::now() >= deadline {
            return Err("vfs_meta deadline expired during unlink storm".to_string());
        }
        let t0 = Instant::now();
        fs::remove_file(p).map_err(|e| format!("vfs_meta unlink failed: {e}"))?;
        unlink_lats.push(t0.elapsed().as_micros() as u64);
    }
    for sub in &subdirs {
        let _ = fs::remove_dir(sub);
    }
    let _ = fs::remove_dir_all(&scratch_root);

    let total_meta_ops = dir_count
        + count
        + stat_lats.len()
        + entries_seen
        + renamed
        + unlink_lats.len()
        + dir_count;
    let total_meta_secs = meta_t0.elapsed().as_secs_f64().max(1e-6);
    let metadata_ops_per_sec = (total_meta_ops as f64 / total_meta_secs) as f32;

    Ok(VfsMetadataBench {
        file_count: count,
        dir_count,
        create_lat: LatencyPercentiles::from_samples_us(create_lats),
        stat_lat: LatencyPercentiles::from_samples_us(stat_lats),
        unlink_lat: LatencyPercentiles::from_samples_us(unlink_lats),
        readdir_us,
        rename_ops_per_sec,
        metadata_ops_per_sec,
        backing_fs_type,
    })
}

/// Waits up to `cleanup_deadline` for the worker's own `VfsScratchDirGuard::drop` to confirm
/// scratch removal without executing any filesystem syscalls on the caller thread.
/// If the backing filesystem is hung past `cleanup_deadline`, marks `unlinked_ok = false`
/// immediately rather than blocking the sweep.
fn await_vfs_worker_cleanup_bounded(
    scratch_created: &AtomicBool,
    cleanup_rx: &mpsc::Receiver<bool>,
    unlinked_ok: &AtomicBool,
    cleanup_deadline: Instant,
) {
    if !scratch_created.load(Ordering::Acquire) {
        return;
    }
    if let Ok(cleaned) = cleanup_rx.try_recv() {
        if !cleaned {
            unlinked_ok.store(false, Ordering::Release);
        }
        return;
    }
    let wait_dur = cleanup_deadline.saturating_duration_since(Instant::now());
    match cleanup_rx.recv_timeout(wait_dur) {
        Ok(true) => {}
        Ok(false) | Err(_) => {
            unlinked_ok.store(false, Ordering::Release);
        }
    }
}

/// Track B: VFS Small-File Metadata Storm (`openat` + `fstatat` + `getdents64` +
/// `rename` + `unlink` + unlinked `4 KiB` module payload I/O) with deadline-bounded worker RAII cleanup.
pub fn run_vfs_meta_bench(
    cfg: &BenchBudgetConfig,
) -> (Result<VfsMetadataBench, String>, u64, bool) {
    let total_budget = Duration::from_millis(cfg.max_primitive_wall_ms.max(25));
    let hard_deadline = Instant::now() + total_budget;
    let cleanup_reserve = (total_budget / 3)
        .clamp(Duration::from_millis(60), Duration::from_millis(250))
        .min(total_budget / 2);
    let worker_deadline = hard_deadline
        .checked_sub(cleanup_reserve)
        .unwrap_or(hard_deadline)
        .max(Instant::now() + Duration::from_millis(5));

    let cancel = Arc::new(AtomicBool::new(false));
    let disk_written = Arc::new(AtomicU64::new(0));
    let scratch_created = Arc::new(AtomicBool::new(false));
    let unlinked_ok = Arc::new(AtomicBool::new(true));
    let (cleanup_tx, cleanup_rx) = mpsc::sync_channel::<bool>(1);

    let cfg_clone = cfg.clone();
    let dw_worker = Arc::clone(&disk_written);
    let sc_worker = Arc::clone(&scratch_created);
    let ul_worker = Arc::clone(&unlinked_ok);

    let res = run_nice19_with_deadline(worker_deadline, cancel, "vfs_meta", move |dl, c| {
        vfs_meta_inner(
            &cfg_clone, dl, &c, &dw_worker, &sc_worker, cleanup_tx, &ul_worker,
        )
    });
    await_vfs_worker_cleanup_bounded(&scratch_created, &cleanup_rx, &unlinked_ok, hard_deadline);

    (
        res,
        disk_written.load(Ordering::Acquire),
        unlinked_ok.load(Ordering::Acquire),
    )
}

/// Deadlock-free, deadline-cancellable epoch synchronization barrier backed by Linux `futex`
/// (`std::sync::Mutex` + `Condvar::wait_timeout`). If any worker aborts or `deadline` expires,
/// all waiting workers wake immediately rather than hanging as `std::sync::Barrier` would.
struct CancellableEpochBarrier {
    parties: usize,
    state: Mutex<(usize, usize, bool)>, // (generation, arrived, aborted)
    cvar: Condvar,
}

impl CancellableEpochBarrier {
    fn new(parties: usize) -> Self {
        Self {
            parties: parties.max(1),
            state: Mutex::new((0, 0, false)),
            cvar: Condvar::new(),
        }
    }

    fn abort_all(&self) {
        if let Ok(mut g) = self.state.lock() {
            g.2 = true;
            self.cvar.notify_all();
        }
    }

    fn wait_until(&self, deadline: Instant, cancel: &AtomicBool) -> Result<(), String> {
        let mut guard = self
            .state
            .lock()
            .map_err(|_| "barrier mutex poisoned".to_string())?;
        if guard.2 || cancel.load(Ordering::Relaxed) || Instant::now() >= deadline {
            guard.2 = true;
            self.cvar.notify_all();
            return Err("bundler_burst barrier cancelled or deadline expired".to_string());
        }

        let my_gen = guard.0;
        guard.1 += 1;
        if guard.1 >= self.parties {
            guard.0 = guard.0.wrapping_add(1);
            guard.1 = 0;
            self.cvar.notify_all();
            return Ok(());
        }

        loop {
            let now = Instant::now();
            if guard.2 || cancel.load(Ordering::Relaxed) || now >= deadline {
                guard.2 = true;
                self.cvar.notify_all();
                return Err(
                    "bundler_burst barrier deadline expired while waiting for straggler"
                        .to_string(),
                );
            }
            let step_wait = deadline
                .saturating_duration_since(now)
                .min(Duration::from_millis(20));
            let (next_guard, _) = self
                .cvar
                .wait_timeout(guard, step_wait)
                .map_err(|_| "barrier condvar poisoned".to_string())?;
            guard = next_guard;
            if guard.2 {
                return Err("bundler_burst barrier aborted".to_string());
            }
            if guard.0 != my_gen {
                return Ok(());
            }
        }
    }
}

fn build_typescript_jsx_corpus(len: usize) -> Vec<u8> {
    let snippet = br#"import { useMemo, useState } from "react";
export interface MetricCardProps { title: string; p99Us: number; gate: "PASS" | "DEGRADED" | "BLOCKED"; }
// Simulated SWC/Turbopack HMR module transform unit
export function BaricMetricCard(props: MetricCardProps) {
  const [expanded, setExpanded] = useState(false);
  const badge = useMemo(() => `${props.title}:${props.gate}:${(props.p99Us / 1000).toFixed(2)}ms`, [props]);
  return <section data-gate={props.gate} onClick={() => setExpanded(!expanded)}>{badge}</section>;
}
"#;
    let mut out = Vec::with_capacity(len);
    while out.len() < len {
        let take = (len - out.len()).min(snippet.len());
        out.extend_from_slice(&snippet[..take]);
    }
    out
}

/// Lexes, strips comments/whitespace, hashes identifier symbols into a 256-slot table, and emits
/// minified token bytes, exercising branch prediction + L1/L2 cache like SWC/esbuild AST passes.
fn transform_ts_ast_chunk(src: &[u8], out: &mut [u8], symtab: &mut [u64; 256], seed: u64) -> u64 {
    let mut ip = 0usize;
    let mut op = 0usize;
    let n = src.len();
    let mut digest = seed ^ 0x9E37_79B9_7F4A_7C15;

    while ip < n {
        let b = src[ip];
        // Skip `// ... \n` line comments
        if b == b'/' && ip + 1 < n && src[ip + 1] == b'/' {
            ip += 2;
            while ip < n && src[ip] != b'\n' {
                ip += 1;
            }
            continue;
        }
        // Collapse ASCII whitespace runs
        if b.is_ascii_whitespace() {
            ip += 1;
            if op > 0 && op < out.len() && out[op - 1] != b' ' {
                out[op] = b' ';
                op += 1;
            }
            continue;
        }
        // Identifier / keyword token hashing into symbol table
        if b.is_ascii_alphabetic() || b == b'_' || b == b'$' {
            let start = ip;
            let mut sym_h = 0xcbf2_9ce4_8422_2325u64 ^ seed;
            while ip < n && (src[ip].is_ascii_alphanumeric() || src[ip] == b'_' || src[ip] == b'$')
            {
                sym_h ^= src[ip] as u64;
                sym_h = sym_h.wrapping_mul(0x0100_0000_01b3);
                if op < out.len() {
                    out[op] = src[ip];
                    op += 1;
                }
                ip += 1;
            }
            let slot = ((sym_h >> 8) as usize) & 255;
            symtab[slot] = symtab[slot]
                .rotate_left(7)
                .wrapping_add(sym_h ^ ((ip - start) as u64));
            digest ^= symtab[slot];
            continue;
        }

        if op < out.len() {
            out[op] = b;
            op += 1;
        }
        digest = digest.rotate_left(5) ^ (b as u64);
        ip += 1;
    }
    black_box(op);
    digest
}

fn bundler_burst_inner(
    cfg: &BenchBudgetConfig,
    worker_threads: usize,
    deadline: Instant,
    cancel: &Arc<AtomicBool>,
) -> Result<BundlerBurstBench, String> {
    let _ = enter_idle_nice_19();
    const MODULE_BYTES: usize = 32 * 1024;
    let threads = worker_threads.clamp(2, 8);
    let rounds = cfg.bundler_rounds.clamp(6, 48);
    let corpus = Arc::new(build_typescript_jsx_corpus(MODULE_BYTES));

    // Phase 1: Single-worker uncontended transform round baseline (`single_worker_round`)
    let mut solo_out = vec![0u8; MODULE_BYTES];
    let mut solo_syms = [0u64; 256];
    let mut solo_lats = Vec::with_capacity(rounds);
    for r in 0..rounds {
        if cancel.load(Ordering::Relaxed) || Instant::now() >= deadline {
            return Err("bundler_burst deadline expired during single-worker baseline".to_string());
        }
        let t0 = Instant::now();
        let d = transform_ts_ast_chunk(&corpus, &mut solo_out, &mut solo_syms, r as u64);
        black_box(d);
        solo_lats.push(t0.elapsed().as_micros() as u64);
    }
    let single_worker_round = LatencyPercentiles::from_samples_us(solo_lats);

    // Phase 2: Multi-worker parallel AST burst synchronized at every round via `futex` epoch barrier
    let barrier = Arc::new(CancellableEpochBarrier::new(threads));
    let during_root_t0 = SysRoot::live();
    let tel_before = collect_live_telemetry(0);
    let multi_t0 = Instant::now();

    let mut handles = Vec::with_capacity(threads - 1);
    for wid in 1..threads {
        let b_cl = Arc::clone(&barrier);
        let c_cl = Arc::clone(cancel);
        let src_cl = Arc::clone(&corpus);
        match thread::Builder::new().spawn(move || -> Result<u64, String> {
            let _ = enter_idle_nice_19();
            let mut out_buf = vec![0u8; MODULE_BYTES];
            let mut syms = [0u64; 256];
            let mut acc = wid as u64;
            // Align all workers at initial start gate before round 0
            b_cl.wait_until(deadline, &c_cl)?;
            for r in 0..rounds {
                let d = transform_ts_ast_chunk(
                    &src_cl,
                    &mut out_buf,
                    &mut syms,
                    ((wid as u64) << 16) ^ (r as u64),
                );
                acc ^= d;
                b_cl.wait_until(deadline, &c_cl)?;
            }
            Ok(acc)
        }) {
            Ok(h) => handles.push(h),
            Err(e) => {
                barrier.abort_all();
                for h in handles {
                    let _ = h.join();
                }
                return Err(format!("bundler_burst worker {wid} spawn failed: {e}"));
            }
        }
    }

    let mut leader_lats = Vec::with_capacity(rounds);
    let leader_res: Result<(), String> = (|| {
        barrier.wait_until(deadline, cancel)?;
        for r in 0..rounds {
            let r_t0 = Instant::now();
            let d = transform_ts_ast_chunk(&corpus, &mut solo_out, &mut solo_syms, r as u64 ^ 0xA5);
            black_box(d);
            barrier.wait_until(deadline, cancel)?;
            leader_lats.push(r_t0.elapsed().as_micros() as u64);
        }
        Ok(())
    })();

    if leader_res.is_err() {
        barrier.abort_all();
    }
    for h in handles {
        match h.join() {
            Ok(Ok(acc)) => {
                black_box(acc);
            }
            Ok(Err(_)) | Err(_) => {
                barrier.abort_all();
            }
        }
    }
    leader_res?;

    let multi_dur = multi_t0.elapsed();
    let elapsed_us = multi_dur.as_micros() as u64;
    let multi_secs = multi_dur.as_secs_f64().max(1e-6);
    let during_root_t1 = SysRoot::live();
    let tel_during = crate::telemetry::collect_telemetry_from_pair(
        &during_root_t0,
        &during_root_t1,
        elapsed_us.max(1),
    );
    let tel_after = collect_live_telemetry(10);

    let barrier_round = LatencyPercentiles::from_samples_us(leader_lats);
    let base_p50 = single_worker_round.p50_us.max(1) as f32;
    let base_p99 = single_worker_round.p99_us.max(1) as f32;
    let barrier_amplification_ratio =
        ((barrier_round.p99_us as f32) / base_p50).clamp(0.1, 10_000.0);
    let same_quantile_p99_ratio =
        Some(((barrier_round.p99_us as f32) / base_p99).clamp(0.1, 10_000.0));
    let total_mib = ((threads * rounds * MODULE_BYTES) as f64) / (1024.0 * 1024.0);
    let transform_mib_s = (total_mib / multi_secs) as f32;

    let cgroup_throttled_delta = match (
        tel_before.cgroup.cpu_nr_throttled.as_observed(),
        tel_during.cgroup.cpu_nr_throttled.as_observed(),
    ) {
        (Some(&a), Some(&b)) => Some(b.saturating_sub(a)),
        _ => None,
    };
    let during_steal = tel_during.cpu_thermal.cpu_steal_pct.as_observed().copied();
    let post_steal = tel_after.cpu_thermal.cpu_steal_pct.as_observed().copied();

    Ok(BundlerBurstBench {
        worker_threads: threads,
        rounds,
        single_worker_round,
        barrier_round,
        barrier_amplification_ratio,
        transform_mib_s,
        observed_steal_pct: during_steal.or(post_steal),
        cgroup_throttled_delta,
        same_quantile_p99_ratio,
        during_burst_steal_pct: during_steal,
        post_burst_steal_pct: post_steal,
        elapsed_us: Some(elapsed_us),
    })
}

/// Track B: Multi-core bundler AST transform burst & `futex` barrier straggler probe.
pub fn run_bundler_burst_bench(
    cfg: &BenchBudgetConfig,
    logical_cores: usize,
) -> Result<BundlerBurstBench, String> {
    let deadline = Instant::now() + Duration::from_millis(cfg.max_primitive_wall_ms.max(25));
    let cancel = Arc::new(AtomicBool::new(false));
    let cfg_clone = cfg.clone();
    run_nice19_with_deadline(deadline, cancel, "bundler_burst", move |dl, c| {
        bundler_burst_inner(&cfg_clone, logical_cores, dl, &c)
    })
}

fn run_cpu_mix_mops(duration_ms: u64, deadline: Instant, cancel: &AtomicBool) -> f32 {
    let target = Duration::from_millis(duration_ms.max(10));
    let start = Instant::now();
    let mut ops = 0u64;
    let mut s0 = 0x243F_6A88_85A3_08D3_u64;
    let mut s1 = 0x1319_8A2E_0370_7344_u64;

    while start.elapsed() < target && Instant::now() < deadline && !cancel.load(Ordering::Relaxed) {
        for _ in 0..4096 {
            s0 = s0.wrapping_add(s1).rotate_left(17);
            s1 ^= s0.wrapping_mul(0x9E37_79B9_7F4A_7C15);
            s0 = s0.wrapping_mul(0xBF58_476D_1CE4_E5B9) ^ (s1 >> 23);
        }
        ops += 4096;
    }
    black_box(s0 ^ s1);
    if ops == 0 {
        return 0.0;
    }
    let secs = start.elapsed().as_secs_f64().max(1e-6);
    ((ops as f64 / 1_000_000.0) / secs) as f32
}

fn run_ecdhe_subphase(
    alg: &'static ring::agreement::Algorithm,
    rng: &ring::rand::SystemRandom,
    sub_budget: Duration,
    deadline: Instant,
    cancel: &AtomicBool,
) -> Result<f32, String> {
    use ring::agreement;

    let peer_priv = agreement::EphemeralPrivateKey::generate(alg, rng)
        .map_err(|_| "ring ECDHE peer keygen failed".to_string())?;
    let peer_pub_bytes = peer_priv
        .compute_public_key()
        .map_err(|_| "ring ECDHE peer pubkey failed".to_string())?;
    let peer_pub = agreement::UnparsedPublicKey::new(alg, peer_pub_bytes.as_ref());

    let sub_dl = (Instant::now() + sub_budget).min(deadline);
    let t0 = Instant::now();
    let mut ops = 0u64;
    loop {
        if (ops & 7) == 0 && (cancel.load(Ordering::Relaxed) || Instant::now() >= deadline) {
            break;
        }
        let eph_priv = agreement::EphemeralPrivateKey::generate(alg, rng)
            .map_err(|_| "ring ECDHE ephemeral keygen failed".to_string())?;
        let eph_pub = eph_priv
            .compute_public_key()
            .map_err(|_| "ring ECDHE ephemeral pubkey failed".to_string())?;
        black_box(eph_pub.as_ref()[0]);
        agreement::agree_ephemeral(eph_priv, &peer_pub, |shared| {
            black_box(shared[0]);
        })
        .map_err(|_| "ring ECDHE agree_ephemeral failed".to_string())?;
        ops += 1;
        if ops >= 8 && Instant::now() >= sub_dl {
            break;
        }
    }
    if ops == 0 {
        return Err("edge_tls_static deadline expired before ECDHE handshakes".to_string());
    }
    let secs = t0.elapsed().as_secs_f64().max(1e-6);
    Ok((ops as f64 / secs) as f32)
}

fn run_aead_subphase(
    alg: &'static ring::aead::Algorithm,
    key_bytes: &[u8],
    sub_budget: Duration,
    deadline: Instant,
    cancel: &AtomicBool,
) -> Result<f32, String> {
    use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey};

    const TLS_RECORD_BYTES: usize = 16 * 1024;
    let unbound = UnboundKey::new(alg, key_bytes)
        .map_err(|_| "ring AEAD UnboundKey init failed".to_string())?;
    let key = LessSafeKey::new(unbound);
    let mut record = vec![0u8; TLS_RECORD_BYTES];
    fill_noncompressible_pattern(&mut record, 0x7151_3001_AEAD_CAFE);

    let sub_dl = (Instant::now() + sub_budget).min(deadline);
    let t0 = Instant::now();
    let mut seq = 0u64;
    loop {
        if (seq & 15) == 0 && (cancel.load(Ordering::Relaxed) || Instant::now() >= deadline) {
            break;
        }
        let mut nonce_raw = [0u8; 12];
        nonce_raw[4..12].copy_from_slice(&seq.to_be_bytes());
        let nonce = Nonce::assume_unique_for_key(nonce_raw);
        let tag = key
            .seal_in_place_separate_tag(
                nonce,
                Aad::from(&[0x17, 0x03, 0x03, 0x40, 0x10]),
                &mut record,
            )
            .map_err(|_| "ring AEAD seal_in_place failed".to_string())?;
        black_box(tag.as_ref()[0]);
        seq += 1;
        if seq >= 16 && Instant::now() >= sub_dl {
            break;
        }
    }
    if seq == 0 {
        return Err("edge_tls_static deadline expired before AEAD encryption".to_string());
    }
    let total_mib = (seq as f64 * TLS_RECORD_BYTES as f64) / (1024.0 * 1024.0);
    let secs = t0.elapsed().as_secs_f64().max(1e-6);
    Ok((total_mib / secs) as f32)
}

fn edge_tls_static_inner(
    cfg: &BenchBudgetConfig,
    deadline: Instant,
    cancel: &Arc<AtomicBool>,
    disk_written: &AtomicU64,
    unlinked_ok: &AtomicBool,
) -> Result<EdgeTlsStaticBench, String> {
    let _ = enter_idle_nice_19();
    let sub_budget = Duration::from_millis(cfg.wdl_subphase_ms.clamp(10, 35));
    let rng = ring::rand::SystemRandom::new();

    // 1. TLS 1.3 ECDHE Handshakes (`X25519` & `P-256`)
    let x25519_handshakes_per_sec =
        run_ecdhe_subphase(&ring::agreement::X25519, &rng, sub_budget, deadline, cancel)?;
    let p256_handshakes_per_sec = run_ecdhe_subphase(
        &ring::agreement::ECDH_P256,
        &rng,
        sub_budget,
        deadline,
        cancel,
    )?;

    // 2. TLS 1.3 16 KiB Record AEAD (`AES-128-GCM` vs `ChaCha20-Poly1305`)
    let aes_128_gcm_mib_s = run_aead_subphase(
        &ring::aead::AES_128_GCM,
        &[0x5A; 16],
        sub_budget,
        deadline,
        cancel,
    )?;
    let chacha20_poly1305_mib_s = run_aead_subphase(
        &ring::aead::CHACHA20_POLY1305,
        &[0xA5; 32],
        sub_budget,
        deadline,
        cancel,
    )?;
    let aead_aes_over_chacha_ratio = aes_128_gcm_mib_s / chacha20_poly1305_mib_s.max(1e-3);

    // 3. Listener-free `socketpair(AF_UNIX, SOCK_STREAM)` + `sendfile` zero-copy static serving (`0` inbound ports)
    let mut asset_file = open_unlinked_write_only(&cfg.work_dir, "edge256k", unlinked_ok)?;
    {
        let mut chunk = vec![0u8; 64 * 1024];
        let mut rem = EDGE_STATIC_ASSET_BYTES;
        let mut seed = 0xED6E_2560_u64;
        while rem > 0 {
            if cancel.load(Ordering::Relaxed) || Instant::now() >= deadline {
                return Err("edge_tls_static deadline expired writing unlinked asset".to_string());
            }
            let step = rem.min(chunk.len());
            fill_noncompressible_pattern(&mut chunk[..step], seed);
            seed = seed.wrapping_add(1);
            asset_file
                .write_all(&chunk[..step])
                .map_err(|e| format!("edge_tls_static unlinked asset write failed: {e}"))?;
            disk_written.fetch_add(step as u64, Ordering::Release);
            rem -= step;
        }
    }

    let (tx_stream, mut rx_stream) =
        UnixStream::pair().map_err(|e| format!("edge_tls_static UnixStream::pair failed: {e}"))?;
    let _ = tx_stream.set_write_timeout(Some(Duration::from_millis(250)));
    let _ = rx_stream.set_read_timeout(Some(Duration::from_millis(250)));

    let drain_cancel = Arc::clone(cancel);
    let drainer = thread::Builder::new()
        .spawn(move || -> u64 {
            let _ = enter_idle_nice_19();
            let mut sink = vec![0u8; 64 * 1024];
            let mut drained = 0u64;
            while !drain_cancel.load(Ordering::Relaxed) && Instant::now() < deadline {
                match rx_stream.read(&mut sink) {
                    Ok(0) => break,
                    Ok(n) => {
                        black_box(sink[0]);
                        drained += n as u64;
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(_) => break,
                }
            }
            drained
        })
        .map_err(|e| format!("edge_tls_static drainer spawn failed: {e}"))?;

    let target_bursts = if cfg.tx_sync_samples <= 24 {
        16usize
    } else {
        32usize
    };
    let mut burst_lats = Vec::with_capacity(target_bursts);
    let mut total_sent = 0u64;
    let sf_t0 = Instant::now();
    let tx_fd = tx_stream.as_raw_fd();
    let asset_fd = asset_file.as_raw_fd();

    for _ in 0..target_bursts {
        if cancel.load(Ordering::Relaxed) || Instant::now() >= deadline {
            break;
        }
        let b_t0 = Instant::now();
        let mut off: libc::off_t = 0;
        let mut rem = EDGE_STATIC_ASSET_BYTES;
        let mut burst_ok = true;
        while rem > 0 {
            if cancel.load(Ordering::Relaxed) || Instant::now() >= deadline {
                burst_ok = false;
                break;
            }
            // SAFETY: `tx_fd` and `asset_fd` are valid open fds owned by `tx_stream` and `asset_file`.
            let rc = unsafe { libc::sendfile(tx_fd, asset_fd, &mut off, rem) };
            if rc > 0 {
                let n = rc as usize;
                rem = rem.saturating_sub(n);
                total_sent += n as u64;
            } else if rc < 0 {
                let err = std::io::Error::last_os_error();
                if err.kind() == std::io::ErrorKind::Interrupted {
                    continue;
                }
                burst_ok = false;
                break;
            } else {
                burst_ok = false;
                break;
            }
        }
        if !burst_ok {
            break;
        }
        burst_lats.push(b_t0.elapsed().as_micros() as u64);
    }
    let sf_secs = sf_t0.elapsed().as_secs_f64().max(1e-6);
    drop(tx_stream);
    let _ = drainer.join();

    if burst_lats.is_empty() || total_sent == 0 {
        return Err(
            "edge_tls_static deadline expired before completing sendfile bursts".to_string(),
        );
    }
    let sendfile_mib_s = ((total_sent as f64 / (1024.0 * 1024.0)) / sf_secs) as f32;
    let sendfile_burst_lat = LatencyPercentiles::from_samples_us(burst_lats);

    // 4. Listener-free `UnixDatagram::pair()` `1200`-byte QUIC datagram burst pacing (`0` inbound ports)
    let (tx_dgram, rx_dgram) = UnixDatagram::pair()
        .map_err(|e| format!("edge_tls_static UnixDatagram::pair failed: {e}"))?;
    let _ = tx_dgram.set_nonblocking(true);
    let _ = rx_dgram.set_read_timeout(Some(Duration::from_millis(35)));
    unsafe {
        let target_buf: libc::c_int = QUIC_GO_MIN_UDP_BUFFER_BYTES as libc::c_int;
        let _ = libc::setsockopt(
            rx_dgram.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_RCVBUF,
            (&target_buf as *const libc::c_int).cast(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
        let _ = libc::setsockopt(
            tx_dgram.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_SNDBUF,
            (&target_buf as *const libc::c_int).cast(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
    }

    let producer_done = Arc::new(AtomicBool::new(false));
    let expected_accepted = Arc::new(AtomicU64::new(0));
    let pd_cl = Arc::clone(&producer_done);
    let exp_cl = Arc::clone(&expected_accepted);
    let c_dgram = Arc::clone(cancel);

    let dgram_drainer = thread::Builder::new()
        .spawn(move || -> u32 {
            let _ = enter_idle_nice_19();
            let mut rx_pkt = [0u8; QUIC_RFC9000_MIN_INITIAL_DATAGRAM_BYTES + 64];
            let mut delivered = 0u32;
            while !c_dgram.load(Ordering::Relaxed) && Instant::now() < deadline {
                if pd_cl.load(Ordering::Acquire)
                    && (delivered as u64) >= exp_cl.load(Ordering::Acquire)
                {
                    break;
                }
                match rx_dgram.recv(&mut rx_pkt) {
                    Ok(n) if n > 0 => {
                        black_box(rx_pkt[0]);
                        delivered += 1;
                    }
                    Ok(_) => {}
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(_) => {
                        if pd_cl.load(Ordering::Acquire) {
                            break;
                        }
                    }
                }
            }
            delivered
        })
        .map_err(|e| format!("edge_tls_static dgram drainer spawn failed: {e}"))?;

    let mut quic_pkt = [0u8; QUIC_RFC9000_MIN_INITIAL_DATAGRAM_BYTES];
    fill_noncompressible_pattern(&mut quic_pkt, 0x0900_1200_CAFE_u64);
    let micro_bursts = if cfg.tx_sync_samples <= 24 {
        12u32
    } else {
        20u32
    };
    let per_burst = 8u32;
    let mut attempted = 0u32;
    let mut accepted = 0u32;

    for b in 0..micro_bursts {
        if cancel.load(Ordering::Relaxed) || Instant::now() >= deadline {
            break;
        }
        for p in 0..per_burst {
            quic_pkt[0] = ((b * per_burst + p) & 0xFF) as u8;
            attempted += 1;
            match tx_dgram.send(&quic_pkt) {
                Ok(_) => accepted += 1,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    // On 1-vCPU guests under nice 19 / SCHED_IDLE, yield_now() alone may not
                    // schedule the drainer before AF_UNIX max_dgram_qlen (10); sleep briefly once.
                    thread::sleep(Duration::from_micros(150));
                    if tx_dgram.send(&quic_pkt).is_ok() {
                        accepted += 1;
                    }
                }
                Err(_) => {}
            }
        }
        thread::yield_now();
    }
    expected_accepted.store(accepted as u64, Ordering::Release);
    producer_done.store(true, Ordering::Release);
    drop(tx_dgram);
    let delivered = dgram_drainer.join().unwrap_or(0).min(attempted);

    if attempted == 0 {
        return Err("edge_tls_static deadline expired before UDP burst pacing".to_string());
    }
    let lost = attempted.saturating_sub(delivered);
    let udp_dgram_drop_pct = ((lost as f64 / attempted as f64) * 100.0) as f32;

    Ok(EdgeTlsStaticBench {
        x25519_handshakes_per_sec,
        p256_handshakes_per_sec,
        aes_128_gcm_mib_s,
        chacha20_poly1305_mib_s,
        aead_aes_over_chacha_ratio,
        sendfile_mib_s,
        sendfile_burst_lat,
        udp_dgram_burst_sent: attempted,
        udp_dgram_burst_delivered: delivered,
        udp_dgram_drop_pct,
    })
}

/// Track C: Standalone runner for TLS 1.3 ECDHE/AEAD + listener-free `sendfile` +
/// `1200B` QUIC datagram burst pacing.
pub fn run_edge_tls_static_bench(
    cfg: &BenchBudgetConfig,
) -> (Result<EdgeTlsStaticBench, String>, u64, bool) {
    let dl = Instant::now() + Duration::from_millis(cfg.max_primitive_wall_ms.max(40));
    let cancel = Arc::new(AtomicBool::new(false));
    let disk_written = Arc::new(AtomicU64::new(0));
    let unlinked_ok = Arc::new(AtomicBool::new(true));
    let c_cfg = cfg.clone();
    let dw = Arc::clone(&disk_written);
    let ul = Arc::clone(&unlinked_ok);

    let res = run_nice19_with_deadline(dl, cancel, "edge_tls_static", move |d, c| {
        edge_tls_static_inner(&c_cfg, d, &c, &dw, &ul)
    });
    (
        res,
        disk_written.load(Ordering::Acquire),
        unlinked_ok.load(Ordering::Acquire),
    )
}

fn sustained_burst_inner(
    cfg: &BenchBudgetConfig,
    deadline: Instant,
    cancel: &AtomicBool,
    disk_written: &AtomicU64,
    unlinked_ok: &AtomicBool,
) -> Result<SustainedBurstBench, String> {
    let total_chunks = (cfg.sustained_mib.max(2) * 4).max(8); // 256 KiB chunks
    let chunk_size = 256 * 1024;
    let mut f = open_unlinked_write_only(&cfg.work_dir, "burst", unlinked_ok)?;

    let mut buf = vec![0u8; chunk_size];
    fill_noncompressible_pattern(&mut buf, 0x55AA_F00D);

    let cpu_reserve = Duration::from_millis(cfg.cpu_phase_ms.saturating_mul(3));
    let disk_deadline = deadline
        .checked_sub(cpu_reserve)
        .unwrap_or(deadline)
        .max(Instant::now() + Duration::from_millis(20));

    let mut chunk_durations = Vec::with_capacity(total_chunks);

    for idx in 0..total_chunks {
        if cancel.load(Ordering::Relaxed)
            || Instant::now() >= deadline
            || (chunk_durations.len() >= 4 && Instant::now() >= disk_deadline)
        {
            break;
        }
        buf[0] = (idx & 0xFF) as u8;
        let t0 = Instant::now();
        f.write_all(&buf)
            .map_err(|e| format!("burst write failed: {e}"))?;
        disk_written.fetch_add(chunk_size as u64, Ordering::Release);
        f.sync_data()
            .map_err(|e| format!("burst sync_data failed: {e}"))?;
        chunk_durations.push(t0.elapsed().as_secs_f64());
    }
    drop(f);

    if chunk_durations.len() < 2 {
        return Err("sustained_burst deadline expired before collecting disk samples".to_string());
    }

    let window = (chunk_durations.len() / 4).max(1);
    let burst_secs: f64 = chunk_durations[..window].iter().sum();
    let sustained_secs: f64 = chunk_durations[chunk_durations.len() - window..]
        .iter()
        .sum();
    let window_mib = (window * chunk_size) as f64 / (1024.0 * 1024.0);

    let disk_burst_mib_s = (window_mib / burst_secs.max(1e-6)) as f32;
    let disk_sustained_mib_s = (window_mib / sustained_secs.max(1e-6)) as f32;
    let disk_retention_ratio = if disk_burst_mib_s > 0.0 {
        (disk_sustained_mib_s / disk_burst_mib_s).clamp(0.0, 2.0)
    } else {
        1.0
    };

    let cb_t0 = Instant::now();
    let cpu_burst_mops_s = run_cpu_mix_mops(cfg.cpu_phase_ms, deadline, cancel);
    let cpu_burst_elapsed_us = cb_t0.elapsed().as_micros() as u64;
    let cs_t0 = Instant::now();
    let cpu_sustained_mops_s = run_cpu_mix_mops(cfg.cpu_phase_ms * 2, deadline, cancel);
    let cpu_sustained_elapsed_us = cs_t0.elapsed().as_micros() as u64;
    if cpu_burst_mops_s <= 0.0 || cpu_sustained_mops_s <= 0.0 {
        return Err("sustained_burst deadline expired during CPU retention phase".to_string());
    }
    let cpu_retention_ratio = (cpu_sustained_mops_s / cpu_burst_mops_s).clamp(0.0, 2.0);
    let budget_truncated = chunk_durations.len() < total_chunks;

    Ok(SustainedBurstBench {
        disk_burst_mib_s,
        disk_sustained_mib_s,
        disk_retention_ratio,
        cpu_burst_mops_s,
        cpu_sustained_mops_s,
        cpu_retention_ratio,
        disk_burst_elapsed_us: Some((burst_secs * 1_000_000.0) as u64),
        disk_sustained_elapsed_us: Some((sustained_secs * 1_000_000.0) as u64),
        cpu_burst_elapsed_us: Some(cpu_burst_elapsed_us),
        cpu_sustained_elapsed_us: Some(cpu_sustained_elapsed_us),
        budget_truncated,
    })
}

/// Primitive 2: Burst vs Sustained disk & CPU throughput retention.
/// Always returns `(result, disk_bytes_written, temp_files_unlinked)` independent of success.
pub fn run_sustained_burst_bench(
    cfg: &BenchBudgetConfig,
) -> (Result<SustainedBurstBench, String>, u64, bool) {
    let deadline = Instant::now() + Duration::from_millis(cfg.max_primitive_wall_ms.max(50));
    let cancel = Arc::new(AtomicBool::new(false));
    let disk_written = Arc::new(AtomicU64::new(0));
    let unlinked_ok = Arc::new(AtomicBool::new(true));
    let cfg_clone = cfg.clone();
    let dw_worker = Arc::clone(&disk_written);
    let ul_worker = Arc::clone(&unlinked_ok);
    let res = run_nice19_with_deadline(deadline, cancel, "sustained_burst", move |dl, c| {
        sustained_burst_inner(&cfg_clone, dl, &c, &dw_worker, &ul_worker)
    });
    (
        res,
        disk_written.load(Ordering::Acquire),
        unlinked_ok.load(Ordering::Acquire),
    )
}

fn sched_jitter_inner(
    cfg: &BenchBudgetConfig,
    logical_cores: usize,
    deadline: Instant,
    cancel: &Arc<AtomicBool>,
) -> Result<SchedJitterBench, String> {
    let _ = enter_idle_nice_19();
    let target_sleep = Duration::from_millis(1);
    let target_us = 1_000u64;

    let mut st_samples = Vec::with_capacity(cfg.sched_samples);
    for _ in 0..cfg.sched_samples {
        if cancel.load(Ordering::Relaxed) || Instant::now() >= deadline {
            break;
        }
        let t0 = Instant::now();
        thread::sleep(target_sleep);
        let actual_us = t0.elapsed().as_micros() as u64;
        st_samples.push(actual_us.saturating_sub(target_us));
    }

    let threads = logical_cores.clamp(2, 8);
    let stop = Arc::new(AtomicBool::new(false));
    let _stop_guard = StopOnDrop(Arc::clone(&stop));
    let mut handles = Vec::with_capacity(threads - 1);

    for tid in 0..(threads - 1) {
        let stop_flag = Arc::clone(&stop);
        let worker_cancel = Arc::clone(cancel);
        handles.push(thread::spawn(move || {
            let _ = enter_idle_nice_19();
            let mut arena = vec![tid as u64; 8192];
            let mut i = 0usize;
            while !stop_flag.load(Ordering::Relaxed)
                && !worker_cancel.load(Ordering::Relaxed)
                && Instant::now() < deadline
            {
                for _ in 0..2048 {
                    i = (i.wrapping_add(73)) & 8191;
                    arena[i] = arena[i].wrapping_mul(6364136223846793005).wrapping_add(1);
                }
                thread::yield_now();
            }
            black_box(arena[0]);
        }));
    }

    let tel_before = collect_live_telemetry(0);
    let mut mt_samples = Vec::with_capacity(cfg.sched_samples);
    for _ in 0..cfg.sched_samples {
        if cancel.load(Ordering::Relaxed) || Instant::now() >= deadline {
            break;
        }
        let t0 = Instant::now();
        thread::sleep(target_sleep);
        let actual_us = t0.elapsed().as_micros() as u64;
        mt_samples.push(actual_us.saturating_sub(target_us));
    }
    let tel_after = collect_live_telemetry(10);

    stop.store(true, Ordering::Relaxed);
    for h in handles {
        let _ = h.join();
    }

    if st_samples.is_empty() || mt_samples.is_empty() {
        return Err("sched_jitter deadline expired before collecting samples".to_string());
    }

    let cgroup_throttled_delta = match (
        tel_before.cgroup.cpu_nr_throttled.as_observed(),
        tel_after.cgroup.cpu_nr_throttled.as_observed(),
    ) {
        (Some(&a), Some(&b)) => Some(b.saturating_sub(a)),
        _ => None,
    };

    Ok(SchedJitterBench {
        concurrency_threads: threads,
        single_thread_jitter: LatencyPercentiles::from_samples_us(st_samples),
        multi_thread_jitter: LatencyPercentiles::from_samples_us(mt_samples),
        observed_steal_pct: tel_after.cpu_thermal.cpu_steal_pct.as_observed().copied(),
        cgroup_throttled_delta,
    })
}

/// Primitive 3: Single-thread vs Multi-thread wakeup jitter + concurrent steal/cgroup delta.
pub fn run_sched_jitter_bench(
    cfg: &BenchBudgetConfig,
    logical_cores: usize,
) -> Result<SchedJitterBench, String> {
    let deadline = Instant::now() + Duration::from_millis(cfg.max_primitive_wall_ms.max(100));
    let cancel = Arc::new(AtomicBool::new(false));
    let cfg_clone = cfg.clone();
    run_nice19_with_deadline(deadline, cancel, "sched_jitter", move |dl, c| {
        sched_jitter_inner(&cfg_clone, logical_cores, dl, &c)
    })
}

/// Computes effective CPU capacity available to this process by bounding `/proc/cpuinfo`
/// logical core count against OS CPU affinity (`available_parallelism`) and finite cgroup v2 `cpu.max`.
pub fn effective_available_cpus(logical_cores: usize, cpu_quota_cores: Option<f32>) -> f32 {
    let affinity = thread::available_parallelism().ok().map(|n| n.get() as f32);
    let base = match (logical_cores > 0, affinity) {
        (true, Some(aff)) => (logical_cores as f32).min(aff),
        (true, None) => logical_cores as f32,
        (false, Some(aff)) => aff,
        (false, None) => 1.0,
    };
    let quota_bounded = match cpu_quota_cores.filter(|&q| q.is_finite() && q > 0.0) {
        Some(q) => base.min(q),
        None => base,
    };
    quota_bounded.max(0.1)
}

pub fn media_scaling_multiplier(effective_cpus: f32) -> f32 {
    if effective_cpus <= 1.0 {
        effective_cpus.clamp(0.1, 1.0)
    } else {
        1.0 + (effective_cpus - 1.0).min(7.0) * 0.78
    }
}

fn media_capability_inner(
    media_inv: &MediaAcceleratorInventory,
    effective_cpus: f32,
    deadline: Instant,
    cancel: &AtomicBool,
) -> Result<MediaCapabilityBench, String> {
    let _ = enter_idle_nice_19();
    let hw_accel_available = media_inv.has_any_hw_accel();
    let hw_accel_summary = if hw_accel_available {
        let mut tags = Vec::new();
        if !media_inv.dri_render_nodes.is_empty() {
            tags.push(format!("DRI({})", media_inv.dri_render_nodes.join(",")));
        }
        if media_inv.intel_qsv_or_vaapi_hint {
            tags.push("Intel-VAAPI/QSV".to_string());
        }
        if media_inv.nvidia_dev_accessible {
            tags.push("NVIDIA-NVENC(/dev/nvidia0)".to_string());
        }
        if media_inv.amd_gpu_present && !media_inv.dri_render_nodes.is_empty() {
            tags.push("AMD-VCN".to_string());
        }
        tags.join(" + ")
    } else if media_inv.has_unexposed_host_gpu_hint() {
        "none (host GPU visible in sysfs, no accessible /dev/dri or /dev/nvidia0 passthrough)"
            .to_string()
    } else {
        "none (CPU software transcode only)".to_string()
    };

    let mut pcm = [0.25f32; 2048];
    let mut mdct_out = [0.0f32; 1024];
    let audio_start = Instant::now();
    let mut frames_processed = 0u64;
    while audio_start.elapsed() < Duration::from_millis(35)
        && Instant::now() < deadline
        && !cancel.load(Ordering::Relaxed)
    {
        for (k, mdct_slot) in mdct_out.iter_mut().enumerate().take(128) {
            let mut acc = 0.0f32;
            let base = k * 16;
            for n in 0..16 {
                let sample = pcm[base + n];
                let coeff = ((n as f32 + 0.5) * (k as f32 + 0.5) * 0.01963495).cos();
                acc += sample * coeff;
            }
            *mdct_slot = acc.abs().sqrt().sqrt() * acc.abs().sqrt();
            pcm[base] = *mdct_slot * 0.001 + 0.125;
        }
        frames_processed += 1;
    }
    black_box(mdct_out[0]);
    if frames_processed == 0 {
        return Err("media benchmark deadline expired during audio kernel".to_string());
    }
    let audio_secs = audio_start.elapsed().as_secs_f32().max(1e-5);
    let audio_fps = frames_processed as f32 / audio_secs;
    let audio_aac_realtime_x = ((audio_fps / 46.875) * 0.025).clamp(0.5, 500.0);

    let ref_mb = [128u8; 256];
    let mut cur_mb = [133u8; 256];
    let vid_start = Instant::now();
    let mut macroblocks = 0u64;
    while vid_start.elapsed() < Duration::from_millis(45)
        && Instant::now() < deadline
        && !cancel.load(Ordering::Relaxed)
    {
        let mut sad = 0u32;
        for i in 0..256 {
            let diff = (cur_mb[i] as i32 - ref_mb[i] as i32).unsigned_abs();
            sad = sad.wrapping_add(diff);
            cur_mb[i] = cur_mb[i].wrapping_add(((sad >> 4) & 3) as u8);
        }
        black_box(sad);
        macroblocks += 1;
    }
    if macroblocks == 0 {
        return Err("media benchmark deadline expired during video kernel".to_string());
    }
    let vid_secs = vid_start.elapsed().as_secs_f32().max(1e-5);
    let eff_cores = media_scaling_multiplier(effective_cpus);
    let single_core_fps = (macroblocks as f32 / vid_secs) / (8_160.0 * 14.0);
    let video_1080p_sw_fps_est = (single_core_fps * eff_cores).clamp(1.0, 240.0);

    let tier = if hw_accel_available {
        MediaCapabilityTier::HardwareVideoTranscode
    } else if video_1080p_sw_fps_est >= 30.0 {
        MediaCapabilityTier::SoftwareVideo1080pCapable
    } else if audio_aac_realtime_x >= 4.0 {
        MediaCapabilityTier::DirectPlayAndAudioTranscodeOnly
    } else {
        MediaCapabilityTier::ConstrainedDirectPlayOnly
    };

    Ok(MediaCapabilityBench {
        hw_accel_available,
        hw_accel_summary,
        audio_aac_realtime_x,
        video_1080p_sw_fps_est,
        tier,
        model_estimated: true,
        model_version: Some("bb26.media_proxy.v1".to_string()),
        hw_encode_verified: Some(false),
    })
}

/// Primitive 4: Media capability separating Audio AAC DSP from 1080p software video & HW passthrough.
pub fn run_media_capability_bench(
    media_inv: &MediaAcceleratorInventory,
    logical_cores: usize,
    cpu_quota_cores: Option<f32>,
) -> Result<MediaCapabilityBench, String> {
    let deadline = Instant::now() + Duration::from_millis(1_500);
    let cancel = Arc::new(AtomicBool::new(false));
    let inv_clone = media_inv.clone();
    let eff_cpus = effective_available_cpus(logical_cores, cpu_quota_cores);
    run_nice19_with_deadline(deadline, cancel, "media_capability", move |dl, c| {
        media_capability_inner(&inv_clone, eff_cpus, dl, &c)
    })
}

fn resolve_addr_bounded(endpoint: &str, timeout: Duration) -> Option<(SocketAddr, u64)> {
    if let Ok(ip_addr) = endpoint.parse::<SocketAddr>() {
        return Some((ip_addr, 0));
    }
    let owned = endpoint.to_string();
    let (tx, rx) = mpsc::sync_channel(1);
    thread::spawn(move || {
        let _ = enter_idle_nice_19();
        let t0 = Instant::now();
        let res = owned
            .to_socket_addrs()
            .ok()
            .and_then(|mut it| it.next())
            .map(|a| (a, t0.elapsed().as_micros() as u64));
        let _ = tx.send(res);
    });
    rx.recv_timeout(timeout).ok().flatten()
}

/// Passively snapshots Linux kernel `struct tcp_info` directly from an active socket file
/// descriptor (`getsockopt(fd, IPPROTO_TCP, TCP_INFO)`), adding zero network packets and avoiding
/// host-wide `/proc/net/netstat` (`nstat`) cross-process counter contamination.
#[cfg(target_os = "linux")]
pub fn snapshot_linux_tcp_info(stream: &TcpStream) -> Option<TcpSocketInfoSnapshot> {
    // Extended Linux 4.2+ `tcp_info` layout prefix (up through `tcpi_min_rtt` at byte offset 152)
    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct LinuxTcpInfoExt {
        tcpi_state: u8,
        tcpi_ca_state: u8,
        tcpi_retransmits: u8,
        tcpi_probes: u8,
        tcpi_backoff: u8,
        tcpi_options: u8,
        tcpi_snd_rcv_wscale: u8,
        tcpi_flags: u8,
        tcpi_rto: u32,
        tcpi_ato: u32,
        tcpi_snd_mss: u32,
        tcpi_rcv_mss: u32,
        tcpi_unacked: u32,
        tcpi_sacked: u32,
        tcpi_lost: u32,
        tcpi_retrans: u32,
        tcpi_fackets: u32,
        tcpi_last_data_sent: u32,
        tcpi_last_ack_sent: u32,
        tcpi_last_data_recv: u32,
        tcpi_last_ack_recv: u32,
        tcpi_pmtu: u32,
        tcpi_rcv_ssthresh: u32,
        tcpi_rtt: u32,
        tcpi_rttvar: u32,
        tcpi_snd_ssthresh: u32,
        tcpi_snd_cwnd: u32,
        tcpi_advmss: u32,
        tcpi_reordering: u32,
        tcpi_rcv_rtt: u32,
        tcpi_rcv_space: u32,
        tcpi_total_retrans: u32,
        // Linux 3.15+ / 4.2+ extended fields (64-bit aligned at offset 104):
        tcpi_pacing_rate: u64,
        tcpi_max_pacing_rate: u64,
        tcpi_bytes_acked: u64,
        tcpi_bytes_received: u64,
        tcpi_segs_out: u32,
        tcpi_segs_in: u32,
        tcpi_notsent_bytes: u32,
        tcpi_min_rtt: u32,
    }

    let mut info = LinuxTcpInfoExt::default();
    let mut len = std::mem::size_of::<LinuxTcpInfoExt>() as libc::socklen_t;
    // SAFETY: `info` is a plain-old-data `#[repr(C)]` buffer sized `len`, and `getsockopt`
    // writes at most `len` bytes into `&mut info` and updates `len` to the actual bytes written.
    let rc = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::IPPROTO_TCP,
            libc::TCP_INFO,
            (&raw mut info).cast::<libc::c_void>(),
            &raw mut len,
        )
    };
    if rc != 0 || (len as usize) < 104 {
        return None;
    }
    let has_ext_4_2 = (len as usize) >= std::mem::size_of::<LinuxTcpInfoExt>();
    Some(TcpSocketInfoSnapshot {
        rtt_us: info.tcpi_rtt,
        rttvar_us: info.tcpi_rttvar,
        min_rtt_us: has_ext_4_2
            .then_some(info.tcpi_min_rtt)
            .filter(|&v| v > 0 && v < u32::MAX),
        pmtu: info.tcpi_pmtu,
        snd_mss: info.tcpi_snd_mss,
        snd_cwnd: info.tcpi_snd_cwnd,
        total_retrans: info.tcpi_total_retrans,
        segs_out: has_ext_4_2.then_some(info.tcpi_segs_out),
    })
}

#[cfg(not(target_os = "linux"))]
pub fn snapshot_linux_tcp_info(_stream: &TcpStream) -> Option<TcpSocketInfoSnapshot> {
    None
}

fn net_path_inner(
    cfg: &BenchBudgetConfig,
    deadline: Instant,
    cancel: &AtomicBool,
    net_bytes: &AtomicU64,
) -> NetPathBench {
    if cfg.offline {
        return NetPathBench {
            offline_mode: true,
            dns_resolve_us: None,
            targets: Vec::new(),
        };
    }

    let per_op_timeout = Duration::from_millis(cfg.net_connect_timeout_ms);
    let rem = deadline
        .saturating_duration_since(Instant::now())
        .min(per_op_timeout);
    let dns_resolved = if rem.is_zero() || cancel.load(Ordering::Relaxed) {
        None
    } else {
        net_bytes.fetch_add(120, Ordering::Release);
        let res = resolve_addr_bounded("api.github.com:443", rem);
        if res.is_some() {
            net_bytes.fetch_add(120, Ordering::Release);
        }
        res
    };
    let dns_resolve_us = dns_resolved.map(|(_, us)| us);

    let specs = [
        ("cloudflare_anycast", "1.1.1.1:443"),
        ("google_anycast", "8.8.8.8:443"),
        ("github_api", "api.github.com:443"),
        ("crates_cdn", "static.crates.io:443"),
    ];

    let mut targets = Vec::with_capacity(specs.len());
    for (name, endpoint) in specs {
        if cancel.load(Ordering::Relaxed) || Instant::now() >= deadline {
            break;
        }
        let rem = deadline
            .saturating_duration_since(Instant::now())
            .min(per_op_timeout);
        let addr_opt = if endpoint == "api.github.com:443" {
            dns_resolved.map(|(a, _)| a)
        } else {
            if endpoint.parse::<SocketAddr>().is_err() && !rem.is_zero() {
                net_bytes.fetch_add(120, Ordering::Release);
            }
            resolve_addr_bounded(endpoint, rem).map(|(a, _)| a)
        };

        let Some(addr) = addr_opt else {
            targets.push(NetTargetProbe::from_dns_and_tcp_samples(
                name,
                endpoint,
                false,
                Vec::new(),
                0,
                None,
            ));
            continue;
        };

        let mut rtts = Vec::with_capacity(cfg.net_samples_per_target);
        let mut failures = 0_u32;
        let mut last_tcp_info = None;
        for _ in 0..cfg.net_samples_per_target {
            if cancel.load(Ordering::Relaxed) || Instant::now() >= deadline {
                break;
            }
            let step_timeout = deadline
                .saturating_duration_since(Instant::now())
                .min(per_op_timeout);
            if step_timeout.is_zero() {
                break;
            }
            let t0 = Instant::now();
            net_bytes.fetch_add(64, Ordering::Release);
            match TcpStream::connect_timeout(&addr, step_timeout) {
                Ok(stream) => {
                    rtts.push(t0.elapsed().as_micros() as u64);
                    if let Some(info) = snapshot_linux_tcp_info(&stream) {
                        last_tcp_info = Some(info);
                    }
                    let _ = stream.shutdown(std::net::Shutdown::Both);
                    net_bytes.fetch_add(128, Ordering::Release);
                }
                Err(_) => {
                    failures = failures.saturating_add(1);
                }
            }
        }

        targets.push(NetTargetProbe::from_dns_and_tcp_samples(
            name,
            endpoint,
            true,
            rtts,
            failures,
            last_tcp_info,
        ));
    }

    NetPathBench {
        offline_mode: false,
        dns_resolve_us,
        targets,
    }
}

/// Primitive 5: Bounded, non-abusive DNS + TCP handshake RTT/jitter probe (< 4 KiB total traffic).
/// Always returns `(result, outbound_net_bytes_est)` even if the probe deadline expires midway.
pub fn run_net_path_bench(cfg: &BenchBudgetConfig) -> (Result<NetPathBench, String>, u64) {
    let deadline = Instant::now() + Duration::from_millis(cfg.max_primitive_wall_ms.max(100));
    let cancel = Arc::new(AtomicBool::new(false));
    let net_bytes = Arc::new(AtomicU64::new(0));
    let nb_worker = Arc::clone(&net_bytes);
    let cfg_clone = cfg.clone();
    let res = run_nice19_with_deadline(deadline, cancel, "net_path", move |dl, c| {
        Ok(net_path_inner(&cfg_clone, dl, &c, &nb_worker))
    });
    (res, net_bytes.load(Ordering::Acquire))
}

/// Runs a complete, budget-guarded `EvidenceReport` sweep on the live Linux host.
/// Resource accounting (`temp_disk_bytes_written`, `temp_files_unlinked`, `outbound_net_bytes_est`),
/// seed-chained `ExecutionProofDigestV1`, and `BaricBench-26 (BB-26)` scoring are synthesized
/// deterministically into the returned `EvidenceReport`.
pub fn run_full_sweep(node_id: &str, cfg: &BenchBudgetConfig) -> EvidenceReport {
    let sweep_t0 = Instant::now();
    let sweep_deadline = sweep_t0 + Duration::from_millis(cfg.max_total_sweep_wall_ms.max(250));
    let root = SysRoot::live();
    let inv = collect_host_inventory(&root);
    let tel = collect_live_telemetry(120);
    let now_dur = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or(Duration::ZERO);
    let now = now_dur.as_secs();

    let idle_unverified = unverified_idle_guard_signals(&tel.psi, &tel.cpu_thermal.cpu_steal_pct);
    let steal = tel.cpu_thermal.cpu_steal_pct.as_observed().copied();
    if let Some(reason) = check_circuit_breaker(cfg, &tel.psi, steal) {
        let mut suite = BenchmarkSuiteResult {
            wdl_compute: None,
            tx_storage: None,
            vfs_meta: None,
            bundler_burst: None,
            edge_tls_static: None,
            sustained_burst: None,
            sched_jitter: None,
            media: None,
            net_path: None,
            baricbench: None,
            primitive_errors: Vec::new(),
            receipt: ResourceBudgetReceipt {
                wall_time_ms: sweep_t0.elapsed().as_millis() as u64,
                temp_disk_bytes_written: 0,
                temp_files_unlinked: true,
                outbound_net_bytes_est: 0,
                peak_rss_kib: current_peak_rss_kib(),
                inbound_ports_opened: 0,
                circuit_breaker_tripped: Some(reason),
                execution_digest: None,
                cancel_requested: false,
                workers_joined: Some(true),
                cleanup_verified: Some(true),
                idle_guard_unverified_signals: idle_unverified,
            },
            captured_at_unix: Some(now),
            source_frame_seq: None,
            telemetry_during_sweep: Some(tel.clone()),
            execution_state: Some(SweepExecutionStateV1::SkippedIdleGuard),
        };
        suite.baricbench = Some(evaluate_baricbench_26(&inv, &tel, Some(&suite)));
        return EvidenceReport::new(node_id, now, inv, tel, Some(suite));
    }

    let cap_deadline = |prim_ms: u64| -> Instant {
        (Instant::now() + Duration::from_millis(prim_ms)).min(sweep_deadline)
    };

    let cpu_time_before_ms = read_process_cpu_time_ms();
    let digest_seed: u64 = (now_dur.as_nanos() as u64)
        ^ ((std::process::id() as u64).rotate_left(32))
        ^ 0xBB26_0001_5EED_CAFE;
    let mut digest_state = digest_seed;
    let mut primitives_executed = 0u8;

    let total_disk_written = Arc::new(AtomicU64::new(0));
    let all_unlinked = Arc::new(AtomicBool::new(true));
    let total_net_bytes = Arc::new(AtomicU64::new(0));

    let mut primitive_errors = Vec::new();
    let mut any_cancel_requested = false;
    let mut all_workers_joined = true;

    let wdl_compute = if cfg.enable_wdl_compute {
        let dl = cap_deadline(cfg.max_primitive_wall_ms);
        let cancel = Arc::new(AtomicBool::new(false));
        let c_cfg = cfg.clone();
        let (p_res, w_state) =
            run_nice19_with_deadline_state(dl, cancel, "wdl_compute", move |d, c| {
                wdl_compute_inner(&c_cfg, d, &c)
            });
        any_cancel_requested |= w_state.cancel_requested;
        all_workers_joined &= w_state.worker_joined;
        match p_res {
            Ok(v) => {
                let mix = (v.memcpy_mib_s.to_bits() as u64)
                    ^ ((v.keyed_hash_mib_s.to_bits() as u64) << 16)
                    ^ ((v.chacha20_mib_s.to_bits() as u64) << 32);
                digest_state = chain_execution_digest_step(digest_state, "wdl_compute", mix);
                primitives_executed = primitives_executed.saturating_add(1);
                Some(v)
            }
            Err(e) => {
                primitive_errors.push(format!("wdl_compute: {e}"));
                None
            }
        }
    } else {
        None
    };

    let tx_storage = {
        let dl = cap_deadline(cfg.max_primitive_wall_ms);
        let cancel = Arc::new(AtomicBool::new(false));
        let c_cfg = cfg.clone();
        let dw = Arc::clone(&total_disk_written);
        let ul = Arc::clone(&all_unlinked);
        let (p_res, w_state) =
            run_nice19_with_deadline_state(dl, cancel, "tx_storage", move |d, c| {
                tx_storage_inner(&c_cfg, d, &c, &dw, &ul)
            });
        any_cancel_requested |= w_state.cancel_requested;
        all_workers_joined &= w_state.worker_joined;
        match p_res {
            Ok(v) => {
                let qos_mix = v
                    .qos_ceiling
                    .as_ref()
                    .map(|q| q.rand_read_4k_high_qd_iops.to_bits() as u64)
                    .unwrap_or(0);
                let mix = v.fdatasync_4k.p99_us ^ (v.rand_read_4k_qd1.p50_us << 16) ^ qos_mix;
                digest_state = chain_execution_digest_step(digest_state, "tx_storage", mix);
                primitives_executed = primitives_executed.saturating_add(1);
                Some(v)
            }
            Err(e) => {
                primitive_errors.push(format!("tx_storage: {e}"));
                None
            }
        }
    };

    let vfs_meta = if cfg.enable_vfs_meta {
        let hard_dl = cap_deadline(cfg.max_primitive_wall_ms);
        let rem_for_vfs = hard_dl.saturating_duration_since(Instant::now());
        let cleanup_reserve = (rem_for_vfs / 3)
            .clamp(Duration::from_millis(60), Duration::from_millis(250))
            .min(rem_for_vfs / 2);
        let worker_dl = hard_dl
            .checked_sub(cleanup_reserve)
            .unwrap_or(hard_dl)
            .min(hard_dl);
        let cancel = Arc::new(AtomicBool::new(false));
        let c_cfg = cfg.clone();
        let dw = Arc::clone(&total_disk_written);
        let sc_local = Arc::new(AtomicBool::new(false));
        let sc_worker = Arc::clone(&sc_local);
        let ul_local = Arc::new(AtomicBool::new(true));
        let ul_worker = Arc::clone(&ul_local);
        let (cleanup_tx, cleanup_rx) = mpsc::sync_channel::<bool>(1);
        let (res, w_state) =
            run_nice19_with_deadline_state(worker_dl, cancel, "vfs_meta", move |d, c| {
                vfs_meta_inner(&c_cfg, d, &c, &dw, &sc_worker, cleanup_tx, &ul_worker)
            });
        any_cancel_requested |= w_state.cancel_requested;
        all_workers_joined &= w_state.worker_joined;
        await_vfs_worker_cleanup_bounded(&sc_local, &cleanup_rx, &ul_local, hard_dl);
        if !ul_local.load(Ordering::Acquire) {
            all_unlinked.store(false, Ordering::Release);
        }
        match res {
            Ok(v) => {
                let mix = (v.metadata_ops_per_sec.to_bits() as u64) ^ (v.stat_lat.p99_us << 20);
                digest_state = chain_execution_digest_step(digest_state, "vfs_meta", mix);
                primitives_executed = primitives_executed.saturating_add(1);
                Some(v)
            }
            Err(e) => {
                primitive_errors.push(format!("vfs_meta: {e}"));
                None
            }
        }
    } else {
        None
    };

    let quota_cores = tel.cgroup.cpu_quota_cores.as_observed().copied().flatten();
    let eff_cpus = effective_available_cpus(inv.cpu.logical_cores, quota_cores);
    let sched_cores = (eff_cpus.ceil() as usize).max(2);

    let bundler_burst = if cfg.enable_bundler_burst {
        let dl = cap_deadline(cfg.max_primitive_wall_ms);
        let cancel = Arc::new(AtomicBool::new(false));
        let c_cfg = cfg.clone();
        let (p_res, w_state) =
            run_nice19_with_deadline_state(dl, cancel, "bundler_burst", move |d, c| {
                bundler_burst_inner(&c_cfg, sched_cores, d, &c)
            });
        any_cancel_requested |= w_state.cancel_requested;
        all_workers_joined &= w_state.worker_joined;
        match p_res {
            Ok(v) => {
                let mix = v.barrier_round.p99_us ^ ((v.transform_mib_s.to_bits() as u64) << 16);
                digest_state = chain_execution_digest_step(digest_state, "bundler_burst", mix);
                primitives_executed = primitives_executed.saturating_add(1);
                Some(v)
            }
            Err(e) => {
                primitive_errors.push(format!("bundler_burst: {e}"));
                None
            }
        }
    } else {
        None
    };

    let edge_tls_static = if cfg.enable_edge_tls_static {
        let dl = cap_deadline(cfg.max_primitive_wall_ms);
        let cancel = Arc::new(AtomicBool::new(false));
        let c_cfg = cfg.clone();
        let dw = Arc::clone(&total_disk_written);
        let ul = Arc::clone(&all_unlinked);
        let (p_res, w_state) =
            run_nice19_with_deadline_state(dl, cancel, "edge_tls_static", move |d, c| {
                edge_tls_static_inner(&c_cfg, d, &c, &dw, &ul)
            });
        any_cancel_requested |= w_state.cancel_requested;
        all_workers_joined &= w_state.worker_joined;
        match p_res {
            Ok(v) => {
                let mix = (v.x25519_handshakes_per_sec.to_bits() as u64)
                    ^ ((v.aes_128_gcm_mib_s.to_bits() as u64) << 16)
                    ^ ((v.sendfile_mib_s.to_bits() as u64) << 32);
                digest_state = chain_execution_digest_step(digest_state, "edge_tls_static", mix);
                primitives_executed = primitives_executed.saturating_add(1);
                Some(v)
            }
            Err(e) => {
                primitive_errors.push(format!("edge_tls_static: {e}"));
                None
            }
        }
    } else {
        None
    };

    let sustained_burst = {
        let dl = cap_deadline(cfg.max_primitive_wall_ms);
        let cancel = Arc::new(AtomicBool::new(false));
        let c_cfg = cfg.clone();
        let dw = Arc::clone(&total_disk_written);
        let ul = Arc::clone(&all_unlinked);
        let (p_res, w_state) =
            run_nice19_with_deadline_state(dl, cancel, "sustained_burst", move |d, c| {
                sustained_burst_inner(&c_cfg, d, &c, &dw, &ul)
            });
        any_cancel_requested |= w_state.cancel_requested;
        all_workers_joined &= w_state.worker_joined;
        match p_res {
            Ok(v) => {
                let mix = (v.disk_sustained_mib_s.to_bits() as u64)
                    ^ ((v.cpu_sustained_mops_s.to_bits() as u64) << 24);
                digest_state = chain_execution_digest_step(digest_state, "sustained_burst", mix);
                primitives_executed = primitives_executed.saturating_add(1);
                Some(v)
            }
            Err(e) => {
                primitive_errors.push(format!("sustained_burst: {e}"));
                None
            }
        }
    };

    let sched_jitter = {
        let dl = cap_deadline(cfg.max_primitive_wall_ms);
        let cancel = Arc::new(AtomicBool::new(false));
        let c_cfg = cfg.clone();
        let (p_res, w_state) =
            run_nice19_with_deadline_state(dl, cancel, "sched_jitter", move |d, c| {
                sched_jitter_inner(&c_cfg, sched_cores, d, &c)
            });
        any_cancel_requested |= w_state.cancel_requested;
        all_workers_joined &= w_state.worker_joined;
        match p_res {
            Ok(v) => {
                digest_state = chain_execution_digest_step(
                    digest_state,
                    "sched_jitter",
                    v.multi_thread_jitter.p99_us,
                );
                primitives_executed = primitives_executed.saturating_add(1);
                Some(v)
            }
            Err(e) => {
                primitive_errors.push(format!("sched_jitter: {e}"));
                None
            }
        }
    };

    let media = {
        let dl = cap_deadline(cfg.max_primitive_wall_ms);
        let cancel = Arc::new(AtomicBool::new(false));
        let m_inv = inv.media.clone();
        let (p_res, w_state) =
            run_nice19_with_deadline_state(dl, cancel, "media_capability", move |d, c| {
                media_capability_inner(&m_inv, eff_cpus, d, &c)
            });
        any_cancel_requested |= w_state.cancel_requested;
        all_workers_joined &= w_state.worker_joined;
        match p_res {
            Ok(v) => {
                digest_state = chain_execution_digest_step(
                    digest_state,
                    "media_capability",
                    v.video_1080p_sw_fps_est.to_bits() as u64,
                );
                primitives_executed = primitives_executed.saturating_add(1);
                Some(v)
            }
            Err(e) => {
                primitive_errors.push(format!("media_capability: {e}"));
                None
            }
        }
    };

    let net_path = {
        let dl = cap_deadline(cfg.max_primitive_wall_ms);
        let cancel = Arc::new(AtomicBool::new(false));
        let c_cfg = cfg.clone();
        let nb = Arc::clone(&total_net_bytes);
        let (p_res, w_state) =
            run_nice19_with_deadline_state(dl, cancel, "net_path", move |d, c| {
                Ok(net_path_inner(&c_cfg, d, &c, &nb))
            });
        any_cancel_requested |= w_state.cancel_requested;
        all_workers_joined &= w_state.worker_joined;
        match p_res {
            Ok(v) => Some(v),
            Err(e) => {
                primitive_errors.push(format!("net_path: {e}"));
                None
            }
        }
    };

    let proc_cpu_time_ms_delta = match (cpu_time_before_ms, read_process_cpu_time_ms()) {
        (Some(t0), Some(t1)) => Some(t1.saturating_sub(t0)),
        _ => None,
    };

    let unlinked_final = all_unlinked.load(Ordering::Acquire);
    let cleanup_verified = unlinked_final && all_workers_joined;
    let exec_state = if any_cancel_requested && primitives_executed == 0 {
        SweepExecutionStateV1::Failed
    } else if !primitive_errors.is_empty() {
        SweepExecutionStateV1::Partial
    } else {
        SweepExecutionStateV1::Completed
    };
    let mut suite = BenchmarkSuiteResult {
        wdl_compute,
        tx_storage,
        vfs_meta,
        bundler_burst,
        edge_tls_static,
        sustained_burst,
        sched_jitter,
        media,
        net_path,
        baricbench: None,
        primitive_errors,
        receipt: ResourceBudgetReceipt {
            wall_time_ms: sweep_t0.elapsed().as_millis() as u64,
            temp_disk_bytes_written: total_disk_written.load(Ordering::Acquire),
            temp_files_unlinked: unlinked_final,
            outbound_net_bytes_est: total_net_bytes.load(Ordering::Acquire),
            peak_rss_kib: current_peak_rss_kib(),
            inbound_ports_opened: 0,
            circuit_breaker_tripped: None,
            execution_digest: Some(ExecutionProofDigestV1 {
                edition: BARICBENCH_EDITION_26.to_string(),
                seed_hex: format!("{digest_seed:016x}"),
                chained_state_hex: format!("{digest_state:016x}"),
                primitives_executed,
                proc_cpu_time_ms_delta,
            }),
            cancel_requested: any_cancel_requested,
            workers_joined: Some(all_workers_joined),
            cleanup_verified: Some(cleanup_verified),
            idle_guard_unverified_signals: idle_unverified,
        },
        captured_at_unix: Some(now),
        source_frame_seq: None,
        telemetry_during_sweep: Some(tel.clone()),
        execution_state: Some(exec_state),
    };
    suite.baricbench = Some(evaluate_baricbench_26(&inv, &tel, Some(&suite)));

    EvidenceReport::new(node_id, now, inv, tel, Some(suite))
}
