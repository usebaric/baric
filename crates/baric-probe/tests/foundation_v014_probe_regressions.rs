use baric_core::{EvidenceReport, StorageMountInfo, TriState};
use baric_probe::{
    StagedJournalStore, SysRoot, collect_host_inventory, collect_telemetry_from_pair,
};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;

static TEST_SEQ: AtomicU64 = AtomicU64::new(0);

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> Self {
        let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "baric-v014-probe-reg-{}-{}-{}",
            label,
            std::process::id(),
            seq
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp dir");
        Self(dir)
    }

    fn write(&self, rel: &str, content: &str) {
        let full = self.0.join(rel.trim_start_matches('/'));
        if let Some(parent) = full.parent() {
            fs::create_dir_all(parent).expect("create parent");
        }
        fs::write(full, content).expect("write fixture");
    }

    fn sysroot(&self) -> SysRoot {
        SysRoot::from_dir(&self.0)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn h01_aarch64_sysroot_cpuinfo_infers_arm64_arch_and_never_sets_x86_abi_flags_captured_or_sigill() {
    let root = TempDir::new("arm64-graviton");
    root.write(
        "/proc/cpuinfo",
        "processor\t: 0\n\
         BogoMIPS\t: 2000.00\n\
         Features\t: fp asimd evtstrm aes pmull sha1 sha2 crc32 atomics fphp asimdhp\n\
         CPU implementer\t: 0x41\n\
         CPU architecture: 8\n\
         CPU variant\t: 0x0\n\
         CPU part\t: 0xd4f\n\
         CPU revision\t: 1\n\n\
         processor\t: 1\n\
         Features\t: fp asimd evtstrm aes pmull sha1 sha2 crc32 atomics fphp asimdhp\n\
         CPU implementer\t: 0x41\n\
         CPU architecture: 8\n",
    );
    root.write(
        "/proc/meminfo",
        "MemTotal: 4194304 kB\nMemAvailable: 3145728 kB\nSwapTotal: 0 kB\nSwapFree: 0 kB\n",
    );

    let inv = collect_host_inventory(&root.sysroot());
    assert_eq!(inv.cpu.arch, "aarch64");
    assert_eq!(inv.cpu.logical_cores, 2);
    assert!(!inv.cpu.isa_flags.x86_abi_flags_captured);
    assert!(inv.cpu.isa_flags.cpu_features_captured);
    assert!(inv.cpu.isa_flags.aes_ni);
    assert!(inv.cpu.isa_flags.neon);
    assert_eq!(inv.cpu.hw_aes_support(), Some(true));

    let tel = collect_telemetry_from_pair(&root.sysroot(), &root.sysroot(), 100_000);
    let rep = EvidenceReport::new("graviton-arm64", 1_765_000_000, inv, tel, None);
    assert!(
        !rep.findings
            .iter()
            .any(|f| f.rule_id == "ATTR-CPU-ISA-X86-ABI-MASKED"),
        "aarch64 SysRoot inspected on x86_64 host must never emit ATTR-CPU-ISA-X86-ABI-MASKED"
    );

    // ARM64 without AES/PMULL and without ASIMD/NEON still knows Features were captured -> hw_aes_support == Some(false)
    let arm_no_aes = TempDir::new("arm64-no-aes");
    arm_no_aes.write(
        "/proc/cpuinfo",
        "processor\t: 0\nFeatures\t: fp evtstrm crc32\nCPU implementer\t: 0x41\nCPU architecture: 8\n",
    );
    let inv_no_aes = collect_host_inventory(&arm_no_aes.sysroot());
    assert_eq!(inv_no_aes.cpu.arch, "aarch64");
    assert!(!inv_no_aes.cpu.isa_flags.x86_abi_flags_captured);
    assert!(inv_no_aes.cpu.isa_flags.cpu_features_captured);
    assert_eq!(inv_no_aes.cpu.hw_aes_support(), Some(false));
}

#[test]
fn h02_block_rotational_resolves_dm_mapper_md_rbd_nbd_zd_nvme_and_partitions_accurately() {
    let root = TempDir::new("block-rotational");
    root.write(
        "/proc/mounts",
        "/dev/dm-0 / ext4 rw,relatime 0 0\n\
         /dev/mapper/vg_hdd-archive /data xfs rw,relatime 0 0\n\
         /dev/md0p1 /raid ext4 rw,relatime 0 0\n\
         /dev/rbd0 /ceph xfs rw,relatime 0 0\n\
         /dev/nbd0 /nbd ext4 rw,relatime 0 0\n\
         /dev/zd0 /zvol ext4 rw,relatime 0 0\n\
         /dev/nvme0n1 /nvme_whole ext4 rw,relatime 0 0\n\
         /dev/nvme1n1p2 /nvme_part ext4 rw,relatime 0 0\n\
         /dev/vda1 /virt ext4 rw,relatime 0 0\n",
    );
    root.write("/sys/block/dm-0/queue/rotational", "0\n");
    root.write("/sys/block/dm-1/dm/name", "vg_hdd-archive\n");
    root.write("/sys/block/dm-1/queue/rotational", "1\n");
    root.write("/sys/block/md0/queue/rotational", "0\n");
    root.write("/sys/block/rbd0/queue/rotational", "1\n");
    root.write("/sys/block/nbd0/queue/rotational", "1\n");
    root.write("/sys/block/zd0/queue/rotational", "0\n");
    root.write("/sys/block/nvme0n1/queue/rotational", "0\n");
    root.write("/sys/block/nvme1n1/queue/rotational", "0\n");
    root.write("/sys/block/vda/queue/rotational", "0\n");

    let inv = collect_host_inventory(&root.sysroot());
    let rot_for = |mp: &str| -> Option<bool> {
        inv.mounts
            .iter()
            .find(|m| m.mount_point == mp)
            .and_then(|m| m.rotational.as_observed().copied())
    };

    assert_eq!(rot_for("/"), Some(false), "dm-0 must not truncate to dm-");
    assert_eq!(
        rot_for("/data"),
        Some(true),
        "/dev/mapper/vg_hdd-archive must resolve via /sys/block/dm-1/dm/name"
    );
    assert_eq!(rot_for("/raid"), Some(false), "md0p1 must resolve to md0");
    assert_eq!(
        rot_for("/ceph"),
        Some(true),
        "rbd0 must not truncate to rbd"
    );
    assert_eq!(rot_for("/nbd"), Some(true), "nbd0 must not truncate to nbd");
    assert_eq!(rot_for("/zvol"), Some(false), "zd0 must not truncate to zd");
    assert_eq!(rot_for("/nvme_whole"), Some(false));
    assert_eq!(rot_for("/nvme_part"), Some(false));
    assert_eq!(rot_for("/virt"), Some(false));
}

#[test]
fn h03_proc_mounts_decodes_octal_escapes_and_filters_container_internal_submounts() {
    let root = TempDir::new("mounts-octal");
    root.write(
        "/proc/mounts",
        "/dev/vda1 / ext4 rw,relatime 0 0\n\
         /dev/vdb1 /mnt/Volume\\040Data\\0112\\134Backups ext4 rw,relatime 0 0\n\
         10.0.0.5:/Export\\040Share /var/lib/postgresql\\040data nfs4 rw,relatime 0 0\n\
         /dev/vda1 /var/snap/lxd/common/ns ext4 rw,relatime 0 0\n\
         overlay /var/lib/docker/overlay2/deadbeef/merged overlay rw,relatime 0 0\n\
         /dev/vda1 /var/lib/docker/containers/1234/hosts ext4 rw,relatime 0 0\n\
         /dev/vda1 /var/lib/kubelet/pods/abcd/volumes/subpath ext4 rw,relatime 0 0\n\
         /dev/vdc1 /var/lib/docker xfs rw,relatime 0 0\n",
    );

    let inv = collect_host_inventory(&root.sysroot());
    let mps: Vec<&str> = inv.mounts.iter().map(|m| m.mount_point.as_str()).collect();
    assert_eq!(
        mps,
        vec![
            "/",
            "/mnt/Volume Data\t2\\Backups",
            "/var/lib/postgresql data",
            "/var/lib/docker",
        ],
        "octal escapes must be decoded and internal snap/docker/kubelet submounts excluded while preserving /var/lib/docker"
    );

    let pg_mount = inv
        .mounts
        .iter()
        .find(|m| m.mount_point == "/var/lib/postgresql data")
        .unwrap();
    assert_eq!(pg_mount.device, "10.0.0.5:/Export Share");
    assert!(pg_mount.is_network_or_fuse);
    let db_netfs = StorageMountInfo::db_backing_netfs_mounts(&inv.mounts);
    assert!(
        db_netfs
            .iter()
            .any(|m| m.mount_point == "/var/lib/postgresql data"),
        "decoded /var/lib/postgresql data NFS mount must be caught as DB-backing netfs hazard"
    );
}

#[test]
fn h04_meminfo_without_memavailable_never_conflates_raw_memfree_and_diskstats_resolves_root_backing_disk()
 {
    let t0 = TempDir::new("mem-disk-t0");
    let t1 = TempDir::new("mem-disk-t1");

    t1.write(
        "/proc/meminfo",
        "MemTotal:        4194304 kB\n\
         MemFree:           51200 kB\n\
         Buffers:          204800 kB\n\
         Cached:          2800000 kB\n\
         SwapTotal:             0 kB\n\
         SwapFree:              0 kB\n",
    );
    t1.write("/proc/mounts", "/dev/mapper/vg0-root / ext4 rw 0 0\n");
    t1.write("/sys/block/dm-0/dm/name", "vg0-root\n");
    t1.write(
        "/proc/diskstats",
        " 253       0 dm-0 120 0 960 40 85 0 680 30 0 50 70\n",
    );

    let inv = collect_host_inventory(&t1.sysroot());
    assert!(
        matches!(inv.memory.mem_available_kib, TriState::Unknown { .. }),
        "missing MemAvailable must stay Unknown rather than conflating raw MemFree (51200 KiB excluding 2.8 GiB page cache) as MemAvailable"
    );

    let tel = collect_telemetry_from_pair(&t0.sysroot(), &t1.sysroot(), 100_000);
    let disk = tel
        .primary_disk
        .expect("root-backed dm-0 must resolve in primary_disk counters");
    assert_eq!(disk.device, "dm-0");
    assert_eq!(disk.reads_completed, 120);
    assert_eq!(disk.writes_completed, 85);
}

#[test]
fn h05_concurrent_multithread_journal_fingerprint_saves_never_race_and_purge_removes_all_dotfiles()
{
    let sys = TempDir::new("concurrent-fp-sys");
    sys.write("/proc/sys/kernel/random/boot_id", "boot-concurrent-1\n");
    sys.write(
        "/proc/meminfo",
        "MemTotal: 2097152 kB\nMemAvailable: 1048576 kB\nSwapTotal: 0 kB\nSwapFree: 0 kB\n",
    );
    let inv = Arc::new(collect_host_inventory(&sys.sysroot()));

    let state = TempDir::new("concurrent-fp-state");
    let store = Arc::new(StagedJournalStore::new(state.path().to_path_buf()));

    let mut handles = Vec::new();
    for tid in 0..12usize {
        let store_c = Arc::clone(&store);
        let root_path = sys.path().to_path_buf();
        let inv_c = Arc::clone(&inv);
        handles.push(thread::spawn(move || {
            let sroot = SysRoot::from_dir(&root_path);
            for round in 0..16u64 {
                let node = format!("node-{}", (tid + round as usize) % 3);
                store_c
                    .save_fingerprint(&sroot, &node, 1_765_000_000 + round, &inv_c)
                    .expect("concurrent save_fingerprint must not collide on temp file");
                store_c
                    .load_or_refresh_fingerprint(&sroot, &node, 1_765_000_000 + round)
                    .expect("concurrent load_or_refresh_fingerprint must succeed");
            }
        }));
    }
    for h in handles {
        h.join().expect("worker thread must not panic");
    }

    // Leave an orphaned `.tmp-*` file to simulate an interrupted atomic write, then verify `purge()` removes everything cleanly
    fs::write(state.path().join(".tmp-orphaned-write"), b"partial").unwrap();
    let _ = store.purge().expect("purge must succeed");
    assert!(
        !state.path().exists(),
        "purge() must clean .fingerprint.lock and .tmp-* dotfiles so state_dir is completely removed"
    );
}
