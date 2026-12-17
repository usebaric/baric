use crate::tristate::TriState;
use serde::{Deserialize, Serialize};

/// Virtualization or bare-metal execution environment detected on the host.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VirtKind {
    Kvm,
    Vmware,
    Xen,
    HyperV,
    Lxc,
    OpenVz,
    Vds,
    DedicatedBareMetal,
    Unknown,
}

impl VirtKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Kvm => "kvm",
            Self::Vmware => "vmware",
            Self::Xen => "xen",
            Self::HyperV => "hyper_v",
            Self::Lxc => "lxc",
            Self::OpenVz => "open_vz",
            Self::Vds => "vds",
            Self::DedicatedBareMetal => "dedicated_bare_metal",
            Self::Unknown => "unknown",
        }
    }

    pub fn is_shared_virtualized(&self) -> bool {
        matches!(
            self,
            Self::Kvm | Self::Vmware | Self::Xen | Self::HyperV | Self::Lxc | Self::OpenVz
        )
    }

    pub fn is_container_virtualized(&self) -> bool {
        matches!(self, Self::Lxc | Self::OpenVz)
    }

    pub fn is_dedicated_class(&self) -> bool {
        matches!(self, Self::Vds | Self::DedicatedBareMetal)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CgroupGeneration {
    V2Unified,
    V1Legacy,
    Hybrid,
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VirtDetectionEvidence {
    pub virt_kind: VirtKind,
    pub dmi_product: Option<String>,
    pub dmi_vendor: Option<String>,
    pub hypervisor_source: Option<String>,
    pub cpuinfo_hypervisor_flag: bool,
    pub lxcfs_remount_detected: bool,
    pub cgroup_generation: CgroupGeneration,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CpuIsaFlags {
    pub aes_ni: bool,
    pub avx: bool,
    pub avx2: bool,
    pub avx512: bool,
    pub sha_ni: bool,
    pub neon: bool,
    pub nested_virt_vmx_svm: bool,
    #[serde(default)]
    pub sse4_2: bool,
    #[serde(default)]
    pub popcnt: bool,
    #[serde(default)]
    pub bmi2: bool,
    #[serde(default)]
    pub fma: bool,
    /// `true` when BB-26+ observed a non-empty x86 `/proc/cpuinfo` `flags:` line so `false` on
    /// extended `x86-64-v2/v3` fields represents hardware absence rather than defaulted legacy JSON.
    #[serde(default)]
    pub x86_abi_flags_captured: bool,
    /// `true` when `/proc/cpuinfo` exposed a non-empty CPU feature/flag list on any architecture
    /// (x86 `flags:`, ARM64 `Features:`, RISC-V `isa:`), enabling `hw_aes_support()` without
    /// falsely marking non-x86 hosts as `x86_abi_flags_captured`.
    #[serde(default)]
    pub cpu_features_captured: bool,
    /// `true` when translated from an external benchmark (e.g. YABS `cpu.aes` + `cpu.virt`) that
    /// explicitly measured hardware AES/virt booleans without inspecting `SSE4.2`/`POPCNT`/`AVX2`.
    #[serde(default)]
    pub hw_aes_only_captured: bool,
    /// `true` when synthesized from an external partial benchmark (e.g. YABS) so observed
    /// `nested_virt_vmx_svm` or `neon` flags never imply that `AVX2` or omitted `AES` were absent.
    #[serde(default)]
    pub partial_external_isa: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CpuInventory {
    pub model_name: String,
    pub vendor_id: String,
    pub arch: String,
    pub logical_cores: usize,
    pub physical_cores: Option<usize>,
    pub cache_size_kib: Option<u64>,
    pub cpuinfo_mhz: Option<f32>,
    pub scaling_cur_mhz: TriState<f32>,
    pub scaling_max_mhz: TriState<f32>,
    pub scaling_governor: TriState<String>,
    pub isa_flags: CpuIsaFlags,
}

impl CpuInventory {
    pub fn is_x86_64(&self) -> bool {
        matches!(self.arch.as_str(), "x86_64" | "amd64")
    }

    /// Tri-state-aware `x86-64-v2` (`SSE4.2` + `POPCNT`) support evaluation:
    /// - `Some(true)`: non-`x86_64`, `sse4_2 && popcnt`, or `avx`/`avx2`/`avx512` (which
    ///   architecturally imply `SSE4.2` + `POPCNT` even in pre-BB-26 reports).
    /// - `Some(false)`: extended flags were actually captured (`x86_abi_flags_captured == true`)
    ///   and the guest CPU lacks `SSE4.2` or `POPCNT`.
    /// - `None`: pre-BB-26 report without `avx` or unreadable `/proc/cpuinfo` where `sse4_2` and
    ///   `popcnt` were never measured.
    pub fn x86_64_v2_support(&self) -> Option<bool> {
        if !self.is_x86_64() {
            return Some(true);
        }
        if self.isa_flags.x86_abi_flags_captured {
            Some(self.isa_flags.sse4_2 && self.isa_flags.popcnt)
        } else if self.isa_flags.partial_external_isa || self.isa_flags.hw_aes_only_captured {
            None
        } else if self.isa_flags.avx || self.isa_flags.avx2 || self.isa_flags.avx512 {
            Some(true)
        } else {
            None
        }
    }

    /// Tri-state-aware `x86-64-v3` (`SSE4.2` + `POPCNT` + `AVX` + `AVX2` + `BMI2` + `FMA`) check:
    /// - `Some(true)`: non-`x86_64` or all `x86-64-v3` flags observed.
    /// - `Some(false)`: `x86_abi_flags_captured == true` with missing `v3` flag(s), or legacy
    ///   report with observed x86 flags where `avx`/`avx2` is absent.
    /// - `None`: legacy report where `avx && avx2` are true (so `bmi2`/`fma` are unmeasured) or
    ///   unreadable `/proc/cpuinfo` with zero captured flags.
    pub fn x86_64_v3_support(&self) -> Option<bool> {
        if !self.is_x86_64() {
            return Some(true);
        }
        if self.isa_flags.sse4_2
            && self.isa_flags.popcnt
            && self.isa_flags.avx
            && self.isa_flags.avx2
            && self.isa_flags.bmi2
            && self.isa_flags.fma
        {
            return Some(true);
        }
        if self.isa_flags.x86_abi_flags_captured {
            return Some(false);
        }
        if self.isa_flags.partial_external_isa || self.isa_flags.hw_aes_only_captured {
            return None;
        }
        let any_legacy_x86_flag = self.isa_flags.aes_ni
            || self.isa_flags.avx
            || self.isa_flags.avx2
            || self.isa_flags.avx512
            || self.isa_flags.sha_ni
            || self.isa_flags.nested_virt_vmx_svm;
        if any_legacy_x86_flag && (!self.isa_flags.avx || !self.isa_flags.avx2) {
            Some(false)
        } else {
            None
        }
    }

    /// Tri-state-aware `AVX2` SIMD support check on `x86_64` (returns `Some(true)` on non-`x86_64`
    /// where `x86_64` AVX2 gates do not apply, `None` when only partial YABS `aes`/`virt` flags or
    /// empty `/proc/cpuinfo` flags were available).
    pub fn avx2_support(&self) -> Option<bool> {
        if !self.is_x86_64() {
            return Some(true);
        }
        if self.isa_flags.avx2 || self.isa_flags.avx512 {
            return Some(true);
        }
        if self.isa_flags.x86_abi_flags_captured {
            return Some(false);
        }
        if self.isa_flags.partial_external_isa || self.isa_flags.hw_aes_only_captured {
            return None;
        }
        let any_legacy_x86_flag = self.isa_flags.aes_ni
            || self.isa_flags.avx
            || self.isa_flags.sha_ni
            || self.isa_flags.nested_virt_vmx_svm;
        if any_legacy_x86_flag {
            Some(false)
        } else {
            None
        }
    }

    pub fn supports_x86_64_v2(&self) -> bool {
        self.x86_64_v2_support() == Some(true)
    }

    pub fn supports_x86_64_v3(&self) -> bool {
        self.x86_64_v3_support() == Some(true)
    }

    /// Tri-state-aware hardware AES/PMULL acceleration support (`AES-NI` on `x86_64`,
    /// `AES`/`PMULL` on `aarch64`):
    /// - `Some(true)`: hardware AES flag observed.
    /// - `Some(false)`: CPU feature flags were captured (`x86_abi_flags_captured`,
    ///   `hw_aes_only_captured`, or any legacy feature flag present) and hardware AES is absent.
    /// - `None`: `/proc/cpuinfo` feature flags were unreadable/empty.
    pub fn hw_aes_support(&self) -> Option<bool> {
        if self.isa_flags.aes_ni {
            return Some(true);
        }
        if self.isa_flags.partial_external_isa && !self.isa_flags.x86_abi_flags_captured {
            return if self.isa_flags.hw_aes_only_captured {
                Some(false)
            } else {
                None
            };
        }
        let any_captured = self.isa_flags.x86_abi_flags_captured
            || self.isa_flags.cpu_features_captured
            || self.isa_flags.hw_aes_only_captured
            || self.isa_flags.avx
            || self.isa_flags.avx2
            || self.isa_flags.avx512
            || self.isa_flags.sha_ni
            || self.isa_flags.neon
            || self.isa_flags.nested_virt_vmx_svm;
        if any_captured { Some(false) } else { None }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemoryInventory {
    pub mem_total_kib: TriState<u64>,
    pub mem_available_kib: TriState<u64>,
    pub swap_total_kib: TriState<u64>,
    pub swap_free_kib: TriState<u64>,
    pub zram_devices_present: bool,
    pub swappiness: TriState<u32>,
    pub transparent_hugepage: TriState<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StorageMountInfo {
    pub mount_point: String,
    pub device: String,
    pub fs_type: String,
    pub total_bytes: u64,
    pub avail_bytes: u64,
    pub inodes_total: u64,
    pub inodes_avail: u64,
    pub rotational: TriState<bool>,
    pub is_network_or_fuse: bool,
}

impl StorageMountInfo {
    pub const PRIMARY_DB_BACKING_PATHS: &'static [&'static str] = &[
        "/var/lib",
        "/var/lib/docker",
        "/var/lib/containers",
        "/var/lib/postgresql",
        "/var/lib/mysql",
        "/var/lib/mariadb",
        "/var/lib/redis",
    ];

    pub fn is_db_unsafe_fs(fs_type: &str) -> bool {
        let lower = fs_type.to_ascii_lowercase();
        matches!(
            lower.as_str(),
            "nfs"
                | "nfs4"
                | "cifs"
                | "smb"
                | "smbfs"
                | "9p"
                | "ceph"
                | "glusterfs"
                | "lustre"
                | "afs"
                | "sshfs"
                | "rclone"
                | "fuse"
        ) || lower.starts_with("fuse.")
    }

    /// Returns `true` for RAM-backed, pseudo, or read-only image filesystems that cannot
    /// provide persistent writable capacity for self-hosted applications.
    pub fn is_ephemeral_or_memory_fs(fs_type: &str) -> bool {
        let lower = fs_type.to_ascii_lowercase();
        matches!(
            lower.as_str(),
            "tmpfs"
                | "ramfs"
                | "devtmpfs"
                | "hugetlbfs"
                | "mqueue"
                | "efivarfs"
                | "pstore"
                | "proc"
                | "sysfs"
                | "cgroup"
                | "cgroup2"
                | "tracefs"
                | "debugfs"
                | "securityfs"
                | "configfs"
                | "fusectl"
                | "squashfs"
                | "iso9660"
                | "erofs"
                | "udf"
        )
    }

    fn normalize_mount_path(path: &str) -> &str {
        let trimmed = path.trim();
        if trimmed == "/" {
            "/"
        } else {
            trimmed.trim_end_matches('/')
        }
    }

    fn path_has_mount_prefix(target: &str, mount_point: &str) -> bool {
        let mp = Self::normalize_mount_path(mount_point);
        let tgt = Self::normalize_mount_path(target);
        if mp == "/" {
            tgt.starts_with('/')
        } else {
            tgt == mp || (tgt.starts_with(mp) && tgt.as_bytes().get(mp.len()) == Some(&b'/'))
        }
    }

    /// Excludes volatile scratch/runtime/bootloader mountpoints (`/tmp`, `/run`, `/dev`, `/boot`)
    /// from persistent application capacity sizing.
    pub fn is_non_persistent_mount_point(mount_point: &str) -> bool {
        ["/tmp", "/run", "/dev", "/proc", "/sys", "/boot"]
            .iter()
            .any(|prefix| Self::path_has_mount_prefix(mount_point, prefix))
    }

    /// Whether this mount represents measured, persistent, local writable storage eligible
    /// to satisfy application disk capacity requirements.
    pub fn is_persistent_local_storage(&self) -> bool {
        self.total_bytes > 0
            && !self.is_network_or_fuse
            && !Self::is_ephemeral_or_memory_fs(&self.fs_type)
            && !Self::is_non_persistent_mount_point(&self.mount_point)
    }

    /// Resolves which entry in `mounts` actually backs `target_path` using Linux VFS
    /// longest-prefix path-boundary matching.
    pub fn backing_mount_for_path<'a>(mounts: &'a [Self], target_path: &str) -> Option<&'a Self> {
        let mut best: Option<(usize, &'a Self)> = None;
        for m in mounts {
            let mp = Self::normalize_mount_path(&m.mount_point);
            if mp.is_empty() {
                continue;
            }
            if Self::path_has_mount_prefix(target_path, mp) {
                let specificity = if mp == "/" { 0 } else { mp.len() };
                if best.as_ref().is_none_or(|(len, _)| specificity >= *len) {
                    best = Some((specificity, m));
                }
            }
        }
        best.map(|(_, m)| m)
    }

    /// Returns unique network/FUSE mounts that actually back standard persistent DB/container
    /// state roots (`/var/lib` and `/var/lib/*`). Unrelated sibling mounts such as `/var/backups`
    /// or `/variable` are excluded, and a local block submount at `/var/lib` cleanly overrides
    /// a network root mount.
    pub fn db_backing_netfs_mounts(mounts: &[Self]) -> Vec<&Self> {
        let mut out: Vec<&Self> = Vec::new();
        let mut seen = std::collections::BTreeSet::new();
        for &dir in Self::PRIMARY_DB_BACKING_PATHS {
            if let Some(m) = Self::backing_mount_for_path(mounts, dir)
                && m.is_network_or_fuse
                && seen.insert(Self::normalize_mount_path(&m.mount_point).to_string())
            {
                out.push(m);
            }
        }
        for m in mounts {
            let mp = Self::normalize_mount_path(&m.mount_point);
            if Self::path_has_mount_prefix(mp, "/var/lib")
                && let Some(eff) = Self::backing_mount_for_path(mounts, mp)
                && eff.is_network_or_fuse
                && seen.insert(Self::normalize_mount_path(&eff.mount_point).to_string())
            {
                out.push(eff);
            }
        }
        out
    }

    /// Returns network/FUSE mounts mounted at optional application data roots (`/data`, `/srv`)
    /// when primary `/var/lib` DB storage is local. Callers surface a conditional placement
    /// warning rather than unconditionally marking transactional databases incompatible.
    pub fn secondary_data_netfs_mounts(mounts: &[Self]) -> Vec<&Self> {
        let primary: std::collections::BTreeSet<String> = Self::db_backing_netfs_mounts(mounts)
            .into_iter()
            .map(|m| Self::normalize_mount_path(&m.mount_point).to_string())
            .collect();
        let mut seen = primary;
        let mut out = Vec::new();
        for m in mounts {
            let mp = Self::normalize_mount_path(&m.mount_point);
            let is_secondary_root =
                Self::path_has_mount_prefix(mp, "/data") || Self::path_has_mount_prefix(mp, "/srv");
            if is_secondary_root && m.is_network_or_fuse && seen.insert(mp.to_string()) {
                out.push(m);
            }
        }
        out
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MediaAcceleratorInventory {
    /// Accessible `/dev/dri/renderD*` nodes verified for read/write device access.
    pub dri_render_nodes: Vec<String>,
    /// Whether `/dev/nvidia0` device node is accessible (`R_OK | W_OK`) to the current process.
    #[serde(default)]
    pub nvidia_dev_accessible: bool,
    /// Sysfs / driver inventory hints (may be visible in containers even without device passthrough).
    pub intel_qsv_or_vaapi_hint: bool,
    pub nvidia_device_present: bool,
    pub amd_gpu_present: bool,
}

impl MediaAcceleratorInventory {
    /// Requires an accessible device node (`/dev/dri/renderD*` or `/dev/nvidia0`);
    /// host-visible `/sys/class/drm` or `/proc/driver/nvidia` hints alone never count as usable HW accel.
    pub fn has_any_hw_accel(&self) -> bool {
        !self.dri_render_nodes.is_empty() || self.nvidia_dev_accessible
    }

    pub fn has_unexposed_host_gpu_hint(&self) -> bool {
        !self.has_any_hw_accel()
            && (self.intel_qsv_or_vaapi_hint || self.nvidia_device_present || self.amd_gpu_present)
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct NetworkPosture {
    pub ipv4_present: bool,
    pub ipv6_global_present: bool,
    pub default_mtu: Option<u32>,
    pub tcp_congestion_control: TriState<String>,
    pub default_qdisc: TriState<String>,
    pub tcp_fastopen: TriState<u32>,
    pub conntrack_utilization_pct: TriState<f32>,
    pub configured_dns_count: TriState<usize>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OsPosture {
    pub distro_pretty_name: String,
    pub kernel_release: String,
    pub uptime_secs: TriState<u64>,
    pub running_unprivileged: bool,
}

/// Unprivileged Linux user-namespace (`CLONE_NEWUSER`) availability posture required by
/// OpenAI `codex`, `bubblewrap`, and headless browser sandboxes (Track A).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum UserNsPosture {
    Allowed,
    BlockedSysctl { detail: String },
    RestrictedAppArmor { detail: String },
    BlockedContainerOrSeccomp { errno: i32 },
    UnsupportedKernel { errno: i32 },
}

impl UserNsPosture {
    pub fn is_allowed(&self) -> bool {
        matches!(self, Self::Allowed)
    }

    pub fn short_label(&self) -> String {
        match self {
            Self::Allowed => "allowed".to_string(),
            Self::BlockedSysctl { detail } => format!("blocked_sysctl({detail})"),
            Self::RestrictedAppArmor { .. } => "restricted_apparmor".to_string(),
            Self::BlockedContainerOrSeccomp { errno } => {
                format!("blocked_container_or_seccomp(errno={errno})")
            }
            Self::UnsupportedKernel { errno } => format!("unsupported_kernel(errno={errno})"),
        }
    }
}

/// Read-only AI Coding Agent & CLI runtime sandbox posture (Track A).
/// Captures Landlock LSM ABI, unprivileged `CLONE_NEWUSER`, `seccomp`, `/dev/ptmx`,
/// process-tree `pids.max` / `RLIMIT_NPROC`, and VM overcommit posture in `< 5ms`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuntimeSandboxInventory {
    /// `Observed(Some(abi))` when Landlock is active (`v1`..`v5+`), `Observed(None)` when kernel
    /// returns `ENOSYS` / `EOPNOTSUPP`.
    pub landlock_abi_version: TriState<Option<u32>>,
    pub unprivileged_userns: TriState<UserNsPosture>,
    /// `Seccomp:` mode from `/proc/self/status` (`0`=disabled, `1`=strict, `2`=filter)
    pub seccomp_mode: TriState<u8>,
    /// Whether kernel exposes `/proc/sys/kernel/seccomp` filter capability
    pub seccomp_filter_supported: TriState<bool>,
    /// Read/write accessibility of `/dev/ptmx` required for interactive CLI tool sessions
    pub ptmx_accessible: TriState<bool>,
    /// `Some(limit)` when `cgroup v2 pids.max` is finite, `None` when `"max"`
    pub cgroup_pids_max: TriState<Option<u64>>,
    pub cgroup_pids_current: TriState<u64>,
    /// Soft `RLIMIT_NPROC` ceiling (`None` when `RLIM_INFINITY`)
    pub rlimit_nproc_soft: TriState<Option<u64>>,
    /// `/proc/sys/vm/overcommit_memory` (`0`=heuristic, `1`=always, `2`=strict commit limit)
    pub vm_overcommit_memory: TriState<u8>,
}

/// Kernel file-watcher and async-IO limits governing `Next.js` / `Vite` / `Bun` HMR (Track B).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DevLimitsInventory {
    pub inotify_max_user_watches: TriState<u64>,
    pub inotify_max_user_instances: TriState<u64>,
    pub aio_max_nr: TriState<u64>,
}

/// Recommended minimum UDP socket buffer ceiling (`2.5 MiB`) required by `quic-go` (`Caddy v2` /
/// `Traefik`) to sustain high-BDP HTTP/3 QUIC streams without receive-window packet drops.
pub const QUIC_GO_MIN_UDP_BUFFER_BYTES: u64 = 2_500_000;
/// Target `SO_RCVBUF` request (`7.5 MiB`) probed against kernel clamping (`quic-go` target).
pub const QUIC_GO_TARGET_UDP_BUFFER_BYTES: u64 = 7_500_000;

/// Read-only HTTP/3 (QUIC), reverse-proxy socket buffer, accept-queue & conntrack posture (Track C).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EdgeTransportInventory {
    /// `/proc/sys/net/core/rmem_max` in bytes (Linux default `212992` throttles `quic-go`).
    pub udp_rmem_max_bytes: TriState<u64>,
    /// `/proc/sys/net/core/wmem_max` in bytes.
    pub udp_wmem_max_bytes: TriState<u64>,
    /// `/proc/sys/net/core/rmem_default` in bytes.
    pub udp_rmem_default_bytes: TriState<u64>,
    /// Live kernel-granted UDP `SO_RCVBUF` ceiling (halved from Linux `getsockopt` doubled `sk_rcvbuf`
    /// after requesting `7.5 MiB` on an unbound datagram socket; catches masked container sysctls).
    pub effective_udp_rcvbuf_bytes: TriState<u64>,
    /// `/proc/sys/net/core/somaxconn` accept queue backlog ceiling.
    pub somaxconn: TriState<u64>,
    /// `/proc/sys/net/core/netdev_max_backlog`.
    pub netdev_max_backlog: TriState<u64>,
    /// Available ephemeral local port span (`high - low + 1`) from `ip_local_port_range`.
    pub ephemeral_port_span: TriState<u32>,
    /// `/proc/sys/net/netfilter/nf_conntrack_max` (`Unsupported` when `nf_conntrack` is unloaded).
    pub nf_conntrack_max: TriState<u64>,
    /// `/proc/sys/net/netfilter/nf_conntrack_count`.
    pub nf_conntrack_count: TriState<u64>,
}

impl EdgeTransportInventory {
    /// Resolves the effective UDP receive buffer ceiling (`min` of active kernel `SO_RCVBUF` clamp
    /// when `< 7.5 MiB` and `rmem_max` sysctl), preserving `TriState` when neither is observed.
    pub fn resolved_udp_rcvbuf_ceiling_bytes(&self) -> TriState<u64> {
        match (
            self.effective_udp_rcvbuf_bytes.as_observed().copied(),
            self.udp_rmem_max_bytes.as_observed().copied(),
        ) {
            (Some(eff), Some(rmem)) => {
                if eff < QUIC_GO_TARGET_UDP_BUFFER_BYTES {
                    TriState::observed(eff.min(rmem))
                } else {
                    TriState::observed(rmem.max(eff))
                }
            }
            (Some(eff), None) => TriState::observed(eff),
            (None, Some(rmem)) => TriState::observed(rmem),
            (None, None) => self.udp_rmem_max_bytes.clone(),
        }
    }

    /// Resolves effective UDP send buffer ceiling (`wmem_max`).
    pub fn resolved_udp_sndbuf_ceiling_bytes(&self) -> TriState<u64> {
        self.udp_wmem_max_bytes.clone()
    }
}

/// Comprehensive NodeQuality-superset host inventory collected strictly read-only.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HostInventory {
    pub os: OsPosture,
    pub virt: VirtDetectionEvidence,
    pub cpu: CpuInventory,
    pub memory: MemoryInventory,
    pub mounts: Vec<StorageMountInfo>,
    pub media: MediaAcceleratorInventory,
    pub network: NetworkPosture,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runtime_sandbox: Option<RuntimeSandboxInventory>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dev_limits: Option<DevLimitsInventory>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub edge_transport: Option<EdgeTransportInventory>,
}
