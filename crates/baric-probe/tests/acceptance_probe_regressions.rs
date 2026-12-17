//! Independent Technical Acceptance Probe Regression Suite (`T04`, `T05`, `T08`, RISC-V ISA).
//!
//! Exercises real `StagedJournalStore` capped ring compaction (`T05`), multi-session state-dir
//! fingerprint isolation (`T08`), RuW interval evaluator (`T04`), and RISC-V `_zkne_zknd` parsing.

use baric_core::{
    HostFingerprintV1, JournalFramePayloadV1, LatencyPercentiles, PressureTelemetry, TriState,
};
use baric_probe::{
    StagedJournalStore, SysRoot,
    bench::{RuwReadInterval, RuwSyncWriteInterval, evaluate_ruw_read_write_overlap},
    collect_host_inventory,
};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

static PROBE_ACC_SEQ: AtomicU64 = AtomicU64::new(0);
const START_UNIX: u64 = 1_797_066_000;

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> Self {
        let id = PROBE_ACC_SEQ.fetch_add(1, Ordering::Relaxed);
        let p = std::env::temp_dir().join(format!(
            "baric-probe-acc-{}-{}-{}",
            label,
            std::process::id(),
            id
        ));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).expect("create temp dir");
        Self(p)
    }

    fn path(&self) -> &Path {
        &self.0
    }

    fn sysroot(&self) -> SysRoot {
        SysRoot::from_dir(&self.0)
    }

    fn write(&self, rel: &str, content: &str) {
        let dst = self.0.join(rel.trim_start_matches('/'));
        if let Some(parent) = dst.parent() {
            fs::create_dir_all(parent).expect("create parent");
        }
        fs::write(dst, content).expect("write file");
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// T05: Appending 6 frames through a byte-capped `StagedJournalStore` retains pinned inventory `seq=1`
/// and suffix `[4, 5, 6]`; synthesis MUST detect the internal gap (`journal_compacted=true`)
/// and withhold `ATTR-WATCH-EVENING-DEGRADATION`.
#[test]
fn t05_staged_journal_store_capped_compaction_detects_internal_gap() {
    let dir = TempDir::new("t05-capped");
    dir.write(
        "/proc/meminfo",
        "MemTotal: 8388608 kB\nMemAvailable: 6291456 kB\n",
    );
    dir.write(
        "/proc/cpuinfo",
        "processor: 0\nFeatures: fp asimd aes\nCPU architecture: 8\n",
    );
    dir.write("/proc/sys/kernel/random/boot_id", "boot-1\n");
    let inv = collect_host_inventory(&dir.sysroot());

    let store = StagedJournalStore::new(dir.path().join("compact"));
    let path = store.session_path("compact").expect("session path");
    store
        .append_frame(
            "compact",
            "demo",
            Some("boot".to_string()),
            START_UNIX,
            JournalFramePayloadV1::InventorySnapshot(inv),
        )
        .expect("append inv");
    let inv_len = fs::metadata(&path).expect("inv meta").len() as usize;

    let sample = |steal: f32| {
        let mut t = PressureTelemetry::unmeasured("synthetic");
        t.cpu_thermal.cpu_steal_pct = TriState::observed(steal);
        t.sample_window_ms = 100;
        JournalFramePayloadV1::PressureSample(t)
    };
    store
        .append_frame(
            "compact",
            "demo",
            Some("boot".to_string()),
            START_UNIX,
            sample(0.0),
        )
        .expect("append first sample");
    let frame_len = fs::metadata(&path).expect("frame meta").len() as usize - inv_len;
    let cap = inv_len + 3 * frame_len + 32;
    let store = store.with_max_session_bytes(cap);

    for (i, val) in [0.0f32, 0.0, 0.0, 30.0].into_iter().enumerate() {
        store
            .append_frame(
                "compact",
                "demo",
                Some("boot".to_string()),
                START_UNIX + (i as u64 + 1) * 1_800,
                sample(val),
            )
            .expect("append capped sample");
    }
    assert!(fs::metadata(&path).expect("capped meta").len() <= cap as u64);
    let retained: Vec<u64> = store
        .read_session_frames("compact")
        .expect("read frames")
        .into_iter()
        .map(|f| f.seq)
        .collect();
    assert_eq!(retained, vec![1, 4, 5, 6]);

    let bundle = store
        .synthesize_session_bundle_with_tz("compact", START_UNIX + 7_200, 0)
        .expect("synthesize compacted");
    assert!(
        bundle.watch_summary.journal_compacted,
        "T05: seq=[1, 4, 5, 6] after ring compaction must report journal_compacted=true"
    );
    assert!(
        !bundle
            .longitudinal_findings
            .iter()
            .any(|f| f.rule_id == "ATTR-WATCH-EVENING-DEGRADATION"),
        "T05: compacted ring with dropped frames must withhold ATTR-WATCH-EVENING-DEGRADATION"
    );
}

/// T08: Recording session A (`node-a`) then session B (`node-b`) in the same `StagedJournalStore`
/// state directory MUST NOT prevent re-analyzing unchanged session A.
#[test]
fn t08_multi_session_state_dir_fingerprint_cache_does_not_block_earlier_session() {
    let dir = TempDir::new("t08-cache");
    dir.write(
        "/proc/meminfo",
        "MemTotal: 4194304 kB\nMemAvailable: 3145728 kB\n",
    );
    dir.write(
        "/proc/cpuinfo",
        "processor: 0\nFeatures: fp asimd aes\nCPU architecture: 8\n",
    );
    dir.write("/proc/sys/kernel/random/boot_id", "boot-1\n");
    let inv = collect_host_inventory(&dir.sysroot());
    let store = StagedJournalStore::new(dir.path().join("state"));

    let fp_a = HostFingerprintV1::new(
        "node-a".to_string(),
        Some("boot-1".to_string()),
        START_UNIX,
        inv.clone(),
    );
    store
        .save_fingerprint(&dir.sysroot(), "node-a", START_UNIX, &inv)
        .expect("write fp_a");
    store
        .ensure_session_inventory("a", &fp_a, START_UNIX)
        .expect("inv a");
    store
        .append_frame(
            "a",
            "node-a",
            Some("boot-1".to_string()),
            START_UNIX,
            JournalFramePayloadV1::PressureSample(PressureTelemetry::unmeasured("synthetic")),
        )
        .expect("sample a");

    let before_b = store
        .synthesize_session_bundle("a", START_UNIX + 10)
        .expect("analyze a before b");
    assert_eq!(before_b.node_id, "node-a");

    let a_bytes_before = fs::read(store.session_path("a").unwrap()).unwrap();

    // Now record session B under `node-b` in the same state directory
    let fp_b = HostFingerprintV1::new(
        "node-b".to_string(),
        Some("boot-1".to_string()),
        START_UNIX + 20,
        inv.clone(),
    );
    store
        .save_fingerprint(&dir.sysroot(), "node-b", START_UNIX + 20, &inv)
        .expect("write fp_b");
    store
        .ensure_session_inventory("b", &fp_b, START_UNIX + 20)
        .expect("inv b");
    store
        .append_frame(
            "b",
            "node-b",
            Some("boot-1".to_string()),
            START_UNIX + 20,
            JournalFramePayloadV1::PressureSample(PressureTelemetry::unmeasured("synthetic")),
        )
        .expect("sample b");

    assert_eq!(
        fs::read(store.session_path("a").unwrap()).unwrap(),
        a_bytes_before
    );

    let after_b = store
        .synthesize_session_bundle("a", START_UNIX + 30)
        .expect("T08: analyzing session A after session B must still succeed");
    assert_eq!(after_b.node_id, "node-a");
    let b_bundle = store
        .synthesize_session_bundle("b", START_UNIX + 30)
        .expect("analyze b");
    assert_eq!(b_bundle.node_id, "node-b");
}

/// RISC-V `isa:` hardware AES extension parsing (`_zkne` + `_zknd` / `_zkn` / `_zvkned`) vs bare base ISA.
#[test]
fn riscv_isa_distinguishes_zkne_zknd_crypto_extensions_from_base_isa() {
    let root = TempDir::new("riscv-isa");
    root.write("/proc/meminfo", "MemTotal: 4194304 kB\n");

    // 1. Bare `rv64imafdc` without multi-letter `_z*` extension list does not assert absence (`None`)
    root.write("/proc/cpuinfo", "processor: 0\nisa: rv64imafdc\n");
    let plain = collect_host_inventory(&root.sysroot()).cpu;
    assert_eq!(plain.arch, "riscv64");
    assert_eq!(plain.hw_aes_support(), None);

    // 2. Explicit extension list without scalar/vector AES (`rv64imafdc_zicsr_zifencei`) -> `Some(false)`
    root.write(
        "/proc/cpuinfo",
        "processor: 0\nisa: rv64imafdc_zicsr_zifencei\n",
    );
    let no_aes = collect_host_inventory(&root.sysroot()).cpu;
    assert_eq!(no_aes.arch, "riscv64");
    assert_eq!(no_aes.hw_aes_support(), Some(false));

    // 3. Explicit scalar NIST AES encrypt + decrypt (`rv64imafdc_zkne_zknd`) -> `Some(true)`
    root.write("/proc/cpuinfo", "processor: 0\nisa: rv64imafdc_zkne_zknd\n");
    let with_aes = collect_host_inventory(&root.sysroot()).cpu;
    assert_eq!(with_aes.arch, "riscv64");
    assert_eq!(with_aes.hw_aes_support(), Some(true));

    // 4. Interval evaluator sanity check for T04
    let idle = LatencyPercentiles::from_samples_us(vec![2_000; 8]);
    let reads: Vec<_> = (0..4)
        .map(|i| RuwReadInterval {
            read_start_ns: i * 20_000_000,
            read_end_ns: i * 20_000_000 + 16_000_000,
            latency_us: 16_000,
        })
        .collect();
    let writes = [RuwSyncWriteInterval {
        write_start_ns: 1_000_000,
        sync_end_ns: Some(73_000_000),
        sync_ok: true,
        bytes_written: 4_096,
    }];
    let (_, ratio, _, good) = evaluate_ruw_read_write_overlap(idle, &writes, &reads, "finished");
    assert!(good.overlap_verified && ratio == Some(8.0));
}
