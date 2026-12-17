use crate::sysroot::SysRoot;
use crate::virt::detect_virt_evidence;
use baric_core::{
    CpuInventory, CpuIsaFlags, DevLimitsInventory, EdgeTransportInventory, HostInventory,
    MediaAcceleratorInventory, MemoryInventory, NetworkPosture, OsPosture,
    QUIC_GO_TARGET_UDP_BUFFER_BYTES, RuntimeSandboxInventory, StorageMountInfo, TriState,
    UserNsPosture,
};
use std::ffi::CString;
use std::path::PathBuf;
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

const LANDLOCK_CREATE_RULESET_VERSION_FLAG: libc::c_uint = 1 << 0;

fn collect_os_posture(root: &SysRoot) -> OsPosture {
    let mut distro = "Linux".to_string();
    if let Ok(os_rel) = root.read_to_string("/etc/os-release") {
        for line in os_rel.lines() {
            if let Some(val) = line.strip_prefix("PRETTY_NAME=") {
                distro = val.trim_matches('"').to_string();
                break;
            }
        }
    }
    let kernel_release = root
        .read_trimmed("/proc/sys/kernel/osrelease")
        .unwrap_or_else(|_| "unknown".to_string());
    let uptime_secs = match root.read_trimmed("/proc/uptime") {
        Ok(s) => match s
            .split_whitespace()
            .next()
            .and_then(|v| v.parse::<f64>().ok())
        {
            Some(v) if v.is_finite() && v >= 0.0 => TriState::observed(v as u64),
            _ => TriState::unknown("invalid /proc/uptime format"),
        },
        Err(e) => TriState::unknown(format!("/proc/uptime unavailable: {}", e.kind())),
    };
    let running_unprivileged = if root.is_live() {
        // SAFETY: geteuid takes no arguments and is always thread-safe on POSIX.
        unsafe { libc::geteuid() != 0 }
    } else {
        true
    };

    OsPosture {
        distro_pretty_name: distro,
        kernel_release,
        uptime_secs,
        running_unprivileged,
    }
}

fn collect_cpu_inventory(root: &SysRoot) -> CpuInventory {
    let cpuinfo = root.read_to_string("/proc/cpuinfo").unwrap_or_default();
    let mut model_name = String::new();
    let mut vendor_id = String::new();
    let mut logical_cores = 0usize;
    let mut physical_cores: Option<usize> = None;
    let mut cache_size_kib: Option<u64> = None;
    let mut cpuinfo_mhz: Option<f32> = None;
    let mut flags = CpuIsaFlags::default();
    let mut saw_x86_flags_key = false;
    let mut saw_arm_cpuinfo = false;
    let mut arm_arch_level: Option<String> = None;
    let mut riscv_isa: Option<String> = None;

    for line in cpuinfo.lines() {
        let Some((raw_k, raw_v)) = line.split_once(':') else {
            continue;
        };
        let k = raw_k.trim();
        let v = raw_v.trim();
        match k {
            "processor" => logical_cores += 1,
            "model name" | "Model" | "Processor" if model_name.is_empty() => {
                model_name = v.to_string();
            }
            "vendor_id" if vendor_id.is_empty() => {
                vendor_id = v.to_string();
            }
            "CPU implementer" => {
                saw_arm_cpuinfo = true;
                if vendor_id.is_empty() {
                    vendor_id = v.to_string();
                }
            }
            "CPU architecture" if arm_arch_level.is_none() => {
                saw_arm_cpuinfo = true;
                arm_arch_level = Some(v.to_string());
            }
            "isa" if riscv_isa.is_none() => {
                let lower = v.to_ascii_lowercase();
                let mut ext_parts = lower
                    .split('_')
                    .skip(1)
                    .filter(|t| !t.is_empty())
                    .peekable();
                if ext_parts.peek().is_some() {
                    flags.cpu_features_captured = true;
                    let mut has_zkne = false;
                    let mut has_zknd = false;
                    let mut has_zkn_or_vec_aes = false;
                    for ext in ext_parts {
                        match ext {
                            "zkne" => has_zkne = true,
                            "zknd" => has_zknd = true,
                            "zkn" | "zvkned" | "zvkn" | "zvknc" | "zvkng" => {
                                has_zkn_or_vec_aes = true;
                            }
                            "zknh" | "zvknha" | "zvknhb" => flags.sha_ni = true,
                            _ => {}
                        }
                    }
                    if (has_zkne && has_zknd) || has_zkn_or_vec_aes {
                        flags.aes_ni = true;
                    }
                    if has_zkn_or_vec_aes {
                        flags.sha_ni = true;
                    }
                }
                riscv_isa = Some(v.to_string());
            }
            "cpu cores" if physical_cores.is_none() => {
                physical_cores = v.parse().ok();
            }
            "cache size" if cache_size_kib.is_none() => {
                cache_size_kib = v.split_whitespace().next().and_then(|n| n.parse().ok());
            }
            "cpu MHz" if cpuinfo_mhz.is_none() => {
                cpuinfo_mhz = v.parse().ok();
            }
            "flags" | "Features" => {
                let is_x86_flags = k == "flags";
                if is_x86_flags {
                    saw_x86_flags_key = true;
                } else {
                    saw_arm_cpuinfo = true;
                }
                if !v.is_empty() {
                    flags.cpu_features_captured = true;
                    if is_x86_flags {
                        flags.x86_abi_flags_captured = true;
                    }
                }
                for tok in v.split_whitespace() {
                    match tok {
                        "aes" | "pmull" => flags.aes_ni = true,
                        "sse4_2" => flags.sse4_2 = true,
                        "popcnt" => flags.popcnt = true,
                        "avx" => flags.avx = true,
                        "avx2" => flags.avx2 = true,
                        "bmi2" => flags.bmi2 = true,
                        "fma" => flags.fma = true,
                        "avx512f" => flags.avx512 = true,
                        "sha_ni" | "sha2" => flags.sha_ni = true,
                        "asimd" | "neon" => flags.neon = true,
                        "vmx" | "svm" => flags.nested_virt_vmx_svm = true,
                        _ => {}
                    }
                }
            }
            _ => {}
        }
    }

    let detected_arch = root
        .read_trimmed("/proc/sys/kernel/arch")
        .ok()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| {
            if saw_x86_flags_key
                || matches!(
                    vendor_id.as_str(),
                    "GenuineIntel" | "AuthenticAMD" | "CentaurHauls" | "HygonGenuine"
                )
            {
                "x86_64".to_string()
            } else if saw_arm_cpuinfo {
                if arm_arch_level.as_deref().is_some_and(|lvl| {
                    matches!(lvl, "4" | "5" | "6" | "7")
                        || lvl.starts_with('6')
                        || lvl.starts_with('7')
                }) {
                    "arm".to_string()
                } else {
                    "aarch64".to_string()
                }
            } else if let Some(isa_str) = &riscv_isa {
                if isa_str.contains("rv64") {
                    "riscv64".to_string()
                } else {
                    "riscv32".to_string()
                }
            } else {
                std::env::consts::ARCH.to_string()
            }
        });

    if logical_cores == 0 && root.is_live() {
        logical_cores = thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(0);
    }
    if model_name.is_empty() {
        model_name = "Generic Linux CPU".to_string();
    }
    if vendor_id.is_empty() {
        vendor_id = detected_arch.clone();
    }

    let read_khz_as_mhz = |rel: &str| -> TriState<f32> {
        match root.read_trimmed(rel) {
            Ok(s) => match s.parse::<f64>() {
                Ok(khz) => TriState::observed((khz / 1000.0) as f32),
                Err(_) => TriState::unknown(format!("unparseable {rel}")),
            },
            Err(_) => TriState::unsupported("cpufreq sysfs not exposed"),
        }
    };

    let scaling_governor =
        match root.read_trimmed("/sys/devices/system/cpu/cpu0/cpufreq/scaling_governor") {
            Ok(g) if !g.is_empty() => TriState::observed(g),
            _ => TriState::unsupported("cpufreq scaling_governor not exposed"),
        };

    CpuInventory {
        model_name,
        vendor_id,
        arch: detected_arch,
        logical_cores,
        physical_cores,
        cache_size_kib,
        cpuinfo_mhz,
        scaling_cur_mhz: read_khz_as_mhz("/sys/devices/system/cpu/cpu0/cpufreq/scaling_cur_freq"),
        scaling_max_mhz: read_khz_as_mhz("/sys/devices/system/cpu/cpu0/cpufreq/scaling_max_freq"),
        scaling_governor,
        isa_flags: flags,
    }
}

fn collect_memory_inventory(root: &SysRoot) -> MemoryInventory {
    let zram_devices_present = root.exists("/sys/block/zram0");
    let swappiness = match root.read_trimmed("/proc/sys/vm/swappiness") {
        Ok(s) => s
            .parse::<u32>()
            .map(TriState::observed)
            .unwrap_or_else(|_| TriState::unknown("invalid swappiness")),
        Err(_) => TriState::unknown("/proc/sys/vm/swappiness unreadable"),
    };

    let transparent_hugepage =
        match root.read_trimmed("/sys/kernel/mm/transparent_hugepage/enabled") {
            Ok(txt) => {
                let selected = txt
                    .split_whitespace()
                    .find(|w| w.starts_with('[') && w.ends_with(']'))
                    .map(|w| w.trim_matches(&['[', ']'][..]).to_string())
                    .unwrap_or(txt);
                TriState::observed(selected)
            }
            Err(_) => TriState::unsupported("THP sysfs unavailable"),
        };

    let (mem_total_kib, mem_available_kib, swap_total_kib, swap_free_kib) =
        match root.read_to_string("/proc/meminfo") {
            Ok(meminfo) => {
                let mut mem_total: Option<u64> = None;
                let mut mem_avail: Option<u64> = None;
                let mut swap_total: Option<u64> = None;
                let mut swap_free: Option<u64> = None;

                for line in meminfo.lines() {
                    let Some((k, rest)) = line.split_once(':') else {
                        continue;
                    };
                    let Some(val) = rest
                        .split_whitespace()
                        .next()
                        .and_then(|n| n.parse::<u64>().ok())
                    else {
                        continue;
                    };
                    match k.trim() {
                        "MemTotal" => mem_total = Some(val),
                        "MemAvailable" => mem_avail = Some(val),
                        "SwapTotal" => swap_total = Some(val),
                        "SwapFree" => swap_free = Some(val),
                        _ => {}
                    }
                }

                (
                    mem_total
                        .map(TriState::observed)
                        .unwrap_or_else(|| TriState::unknown("MemTotal absent in /proc/meminfo")),
                    mem_avail.map(TriState::observed).unwrap_or_else(|| {
                        TriState::unknown("MemAvailable absent in /proc/meminfo")
                    }),
                    swap_total
                        .map(TriState::observed)
                        .unwrap_or_else(|| TriState::unknown("SwapTotal absent in /proc/meminfo")),
                    swap_free
                        .map(TriState::observed)
                        .unwrap_or_else(|| TriState::unknown("SwapFree absent in /proc/meminfo")),
                )
            }
            Err(e) => {
                let reason = format!("/proc/meminfo unavailable: {}", e.kind());
                (
                    TriState::unknown(reason.clone()),
                    TriState::unknown(reason.clone()),
                    TriState::unknown(reason.clone()),
                    TriState::unknown(reason),
                )
            }
        };

    MemoryInventory {
        mem_total_kib,
        mem_available_kib,
        swap_total_kib,
        swap_free_kib,
        zram_devices_present,
        swappiness,
        transparent_hugepage,
    }
}

/// Reverses Linux kernel `mangle_path` octal escaping (`\040` -> `' '`, `\011` -> `'\t'`,
/// `\012` -> `'\n'`, `\134` -> `'\\'`) used in `/proc/mounts` fields (`H03`).
pub(crate) fn unescape_proc_mounts_field(raw: &str) -> String {
    if !raw.contains('\\') {
        return raw.to_string();
    }
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'\\'
            && i + 3 < bytes.len()
            && matches!(bytes[i + 1], b'0'..=b'3')
            && matches!(bytes[i + 2], b'0'..=b'7')
            && matches!(bytes[i + 3], b'0'..=b'7')
        {
            let val =
                ((bytes[i + 1] - b'0') << 6) | ((bytes[i + 2] - b'0') << 3) | (bytes[i + 3] - b'0');
            out.push(val);
            i += 4;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn is_ignored_pseudo_fs(fs_type: &str, mount_point: &str) -> bool {
    if mount_point.starts_with("/proc")
        || mount_point.starts_with("/sys")
        || mount_point.starts_with("/dev")
        || mount_point.starts_with("/run")
        || mount_point.starts_with("/etc/")
        || mount_point.starts_with("/usr/local/share/ca-certificates")
        || mount_point == "/snap"
        || mount_point.starts_with("/snap/")
        || mount_point == "/var/snap"
        || mount_point.starts_with("/var/snap/")
        || mount_point.starts_with("/var/lib/docker/overlay2/")
        || mount_point.starts_with("/var/lib/docker/containers/")
        || mount_point.starts_with("/var/lib/containers/storage/overlay")
        || mount_point.starts_with("/var/lib/kubelet/pods/")
    {
        return true;
    }
    matches!(
        fs_type,
        "proc"
            | "sysfs"
            | "devtmpfs"
            | "devpts"
            | "cgroup"
            | "cgroup2"
            | "pstore"
            | "securityfs"
            | "debugfs"
            | "tracefs"
            | "configfs"
            | "fusectl"
            | "mqueue"
            | "hugetlbfs"
            | "autofs"
            | "bpf"
            | "efivarfs"
            | "squashfs"
            | "nsfs"
            | "ramfs"
    )
}

/// Resolves a `/dev/...` block device or partition path to its top-level `/sys/block/<stem>`
/// directory name across `dm-N`, `/dev/mapper/*`, `mdN`, `mdNpM`, `rbdN`, `nbdN`, `zdN`,
/// `loopN`, `nvmeXnY`, `nvmeXnYpZ`, `mmcblkN`, and `vdX`/`sdX`/`xvdX` (`H02`, `H04`).
pub(crate) fn resolve_backing_block_stem(root: &SysRoot, device: &str) -> Option<String> {
    let rel_dev = device.strip_prefix("/dev/")?;
    if let Some(lv_name) = rel_dev.strip_prefix("mapper/") {
        if lv_name.is_empty() || lv_name.contains('/') {
            return None;
        }
        if let Ok(target) = std::fs::read_link(root.join(device))
            && let Some(fname) = target.file_name().and_then(|s| s.to_str())
            && !fname.is_empty()
        {
            return Some(fname.to_string());
        }
        for entry in root.read_dir_names("/sys/block") {
            if entry.starts_with("dm-")
                && root
                    .read_trimmed(&format!("/sys/block/{entry}/dm/name"))
                    .ok()
                    .as_deref()
                    == Some(lv_name)
            {
                return Some(entry);
            }
        }
        return None;
    }
    if rel_dev.is_empty() || rel_dev.contains('/') {
        return None;
    }

    // 1. Exact whole-device directory in `/sys/block` (covers `dm-0`, `md0`, `rbd0`, `nbd0`, `zd0`, `nvme0n1`, `vda`)
    if root.exists(&format!("/sys/block/{rel_dev}")) {
        return Some(rel_dev.to_string());
    }

    // 2. `<prefix><digit>p<digits>` partition naming (`nvme0n1p2`, `mmcblk0p1`, `md0p1`, `rbd0p1`, `nbd0p1`, `loop0p1`, `zd0p1`)
    let without_trailing_digits = rel_dev.trim_end_matches(|c: char| c.is_ascii_digit());
    if without_trailing_digits.len() < rel_dev.len()
        && let Some(before_p) = without_trailing_digits.strip_suffix('p')
        && before_p.as_bytes().last().is_some_and(u8::is_ascii_digit)
    {
        return Some(before_p.to_string());
    }

    // 3. Whole-device families whose partitions always use `p<digits>` (`nvme0n1`, `mmcblk0`,
    //    `dm-0`, `md0`, `rbd0`, `nbd0`, `zd0`, `loop0`, `zram0`): never strip trailing disk/namespace digits.
    if rel_dev.starts_with("nvme")
        || rel_dev.starts_with("mmcblk")
        || matches!(
            without_trailing_digits,
            "dm-" | "md" | "loop" | "nbd" | "rbd" | "zd" | "zram" | "ram" | "sr" | "scd"
        )
    {
        return Some(rel_dev.to_string());
    }

    // 4. Classic letter-suffixed SCSI / VirtIO / Xen disks (`sda1` -> `sda`, `vda1` -> `vda`, `xvda1` -> `xvda`)
    if !without_trailing_digits.is_empty() {
        Some(without_trailing_digits.to_string())
    } else {
        Some(rel_dev.to_string())
    }
}

fn detect_block_rotational(root: &SysRoot, device: &str) -> TriState<bool> {
    let Some(disk_stem) = resolve_backing_block_stem(root, device) else {
        return TriState::unknown("virtual or non-/dev backing device");
    };
    let rel = format!("/sys/block/{disk_stem}/queue/rotational");
    match root.read_trimmed(&rel) {
        Ok(v) if v == "0" => TriState::observed(false),
        Ok(v) if v == "1" => TriState::observed(true),
        _ => TriState::unknown(format!("{rel} unavailable")),
    }
}

fn raw_statvfs(c_path: &CString) -> (u64, u64, u64, u64) {
    // SAFETY: zero-initialized libc::statvfs passed to POSIX statvfs with NUL-terminated path.
    unsafe {
        let mut buf: libc::statvfs = std::mem::zeroed();
        if libc::statvfs(c_path.as_ptr(), &mut buf) == 0 {
            let frsize = if buf.f_frsize > 0 {
                buf.f_frsize as u64
            } else {
                buf.f_bsize as u64
            };
            let total = (buf.f_blocks as u64).saturating_mul(frsize);
            let avail = (buf.f_bavail as u64).saturating_mul(frsize);
            (total, avail, buf.f_files as u64, buf.f_favail as u64)
        } else {
            (0, 0, 0, 0)
        }
    }
}

/// Queries mount capacity only on local filesystems, wrapped in a strict 200ms timeout
/// so stalled network/FUSE or hung block mounts can never hang `baric check` or `baric sweep`.
fn statvfs_for_local_mount_bounded(
    root: &SysRoot,
    mount_point: &str,
    device: &str,
    is_network_or_fuse: bool,
) -> (u64, u64, u64, u64) {
    if !root.is_live() || is_network_or_fuse || device.contains(':') {
        return (0, 0, 0, 0);
    }
    let Ok(c_path) = CString::new(mount_point) else {
        return (0, 0, 0, 0);
    };
    let (tx, rx) = mpsc::sync_channel(1);
    thread::spawn(move || {
        let _ = tx.send(raw_statvfs(&c_path));
    });
    rx.recv_timeout(Duration::from_millis(200))
        .unwrap_or((0, 0, 0, 0))
}

fn collect_mounts(root: &SysRoot) -> Vec<StorageMountInfo> {
    let Ok(mounts_txt) = root.read_to_string("/proc/mounts") else {
        return Vec::new();
    };
    let mut results = Vec::new();
    for line in mounts_txt.lines() {
        let mut parts = line.split_whitespace();
        let Some(raw_device) = parts.next() else {
            continue;
        };
        let Some(raw_mount_point) = parts.next() else {
            continue;
        };
        let Some(fs_type) = parts.next() else {
            continue;
        };

        let device = unescape_proc_mounts_field(raw_device);
        let mount_point = unescape_proc_mounts_field(raw_mount_point);

        if is_ignored_pseudo_fs(fs_type, &mount_point) {
            continue;
        }

        let is_network_or_fuse = StorageMountInfo::is_db_unsafe_fs(fs_type);
        let (total_bytes, avail_bytes, inodes_total, inodes_avail) =
            statvfs_for_local_mount_bounded(root, &mount_point, &device, is_network_or_fuse);
        let rotational = detect_block_rotational(root, &device);

        results.push(StorageMountInfo {
            mount_point,
            device,
            fs_type: fs_type.to_string(),
            total_bytes,
            avail_bytes,
            inodes_total,
            inodes_avail,
            rotational,
            is_network_or_fuse,
        });
    }
    results
}

fn is_device_node_accessible(root: &SysRoot, rel_path: &str) -> bool {
    if !root.is_live() {
        return root.exists(rel_path);
    }
    let Ok(c_path) = CString::new(rel_path) else {
        return false;
    };
    // SAFETY: `c_path` is a valid NUL-terminated string; `access(..., R_OK | W_OK)` checks whether
    // the calling unprivileged process has read+write permission to the device node.
    unsafe { libc::access(c_path.as_ptr(), libc::R_OK | libc::W_OK) == 0 }
}

fn collect_media_accelerators(root: &SysRoot) -> MediaAcceleratorInventory {
    let dri_render_nodes: Vec<String> = root
        .read_dir_names("/dev/dri")
        .into_iter()
        .filter(|n| {
            n.starts_with("renderD") && is_device_node_accessible(root, &format!("/dev/dri/{n}"))
        })
        .collect();

    let nvidia_dev_accessible = is_device_node_accessible(root, "/dev/nvidia0");

    let mut intel_qsv_or_vaapi_hint = false;
    let mut nvidia_device_present = nvidia_dev_accessible
        || root.exists("/proc/driver/nvidia/version")
        || root.exists("/dev/nvidia0");
    let mut amd_gpu_present = root.exists("/dev/kfd");

    for entry in root.read_dir_names("/sys/class/drm") {
        if !entry.starts_with("card") || entry.contains('-') {
            continue;
        }
        if let Ok(vendor) = root.read_trimmed(&format!("/sys/class/drm/{entry}/device/vendor")) {
            match vendor.to_ascii_lowercase().as_str() {
                "0x8086" => intel_qsv_or_vaapi_hint = true,
                "0x10de" => nvidia_device_present = true,
                "0x1002" => amd_gpu_present = true,
                _ => {}
            }
        }
    }

    MediaAcceleratorInventory {
        dri_render_nodes,
        nvidia_dev_accessible,
        intel_qsv_or_vaapi_hint,
        nvidia_device_present,
        amd_gpu_present,
    }
}

fn collect_network_posture(root: &SysRoot) -> NetworkPosture {
    let mut ipv4_present = false;
    let mut default_iface: Option<String> = None;
    if let Ok(routes) = root.read_to_string("/proc/net/route") {
        for line in routes.lines().skip(1) {
            let cols: Vec<&str> = line.split_whitespace().collect();
            if cols.len() >= 2 {
                ipv4_present = true;
                if cols[1] == "00000000" && default_iface.is_none() {
                    default_iface = Some(cols[0].to_string());
                }
            }
        }
    }

    let ipv6_global_present = root
        .read_to_string("/proc/net/if_inet6")
        .map(|txt| {
            txt.lines().any(|line| {
                let cols: Vec<&str> = line.split_whitespace().collect();
                // Column 3 is scope; 00 == global unicast (excludes 20 link-local & 10 host loopback)
                cols.len() >= 4 && cols[3] == "00"
            })
        })
        .unwrap_or(false);

    let default_mtu = default_iface.and_then(|iface| {
        root.read_trimmed(&format!("/sys/class/net/{iface}/mtu"))
            .ok()?
            .parse::<u32>()
            .ok()
    });

    let tcp_congestion_control =
        match root.read_trimmed("/proc/sys/net/ipv4/tcp_congestion_control") {
            Ok(s) if !s.is_empty() => TriState::observed(s),
            _ => TriState::unknown("tcp_congestion_control unreadable"),
        };

    let default_qdisc = match root.read_trimmed("/proc/sys/net/core/default_qdisc") {
        Ok(s) if !s.is_empty() => TriState::observed(s),
        _ => TriState::unknown("default_qdisc unreadable"),
    };

    let tcp_fastopen = match root.read_trimmed("/proc/sys/net/ipv4/tcp_fastopen") {
        Ok(s) => s
            .parse::<u32>()
            .map(TriState::observed)
            .unwrap_or_else(|_| TriState::unknown("invalid tcp_fastopen")),
        Err(_) => TriState::unknown("tcp_fastopen unreadable"),
    };

    let conntrack_utilization_pct = match (
        read_nf_conntrack_counter(root, "/proc/sys/net/netfilter/nf_conntrack_count"),
        read_nf_conntrack_counter(root, "/proc/sys/net/netfilter/nf_conntrack_max"),
    ) {
        (TriState::Observed { value: cnt }, TriState::Observed { value: max }) if max > 0 => {
            TriState::observed(((cnt as f64 / max as f64) * 100.0) as f32)
        }
        (TriState::Unsupported { reason }, TriState::Unsupported { .. }) => {
            TriState::unsupported(reason)
        }
        (c, m) => TriState::unknown(
            c.missing_reason()
                .or_else(|| m.missing_reason())
                .unwrap_or("nf_conntrack counters unavailable"),
        ),
    };

    let configured_dns_count = match root.read_to_string("/etc/resolv.conf") {
        Ok(txt) => TriState::observed(
            txt.lines()
                .filter(|l| l.trim_start().starts_with("nameserver "))
                .count(),
        ),
        Err(e) => TriState::unknown(format!("/etc/resolv.conf unavailable: {}", e.kind())),
    };

    NetworkPosture {
        ipv4_present,
        ipv6_global_present,
        default_mtu,
        tcp_congestion_control,
        default_qdisc,
        tcp_fastopen,
        conntrack_utilization_pct,
        configured_dns_count,
    }
}

/// Queries the active kernel Landlock LSM ABI version (`v1`..`v5+`) strictly read-only via
/// `landlock_create_ruleset(NULL, 0, LANDLOCK_CREATE_RULESET_VERSION)` (`0` rulesets created).
fn probe_landlock_abi(root: &SysRoot) -> TriState<Option<u32>> {
    if !root.is_live() {
        return match root.read_trimmed("/sys/kernel/security/baric_mock_landlock_abi") {
            Ok(v) if v.eq_ignore_ascii_case("unsupported") => TriState::observed(None),
            Ok(v) => match v.parse::<u32>() {
                Ok(abi) if abi >= 1 => TriState::observed(Some(abi)),
                _ => TriState::unknown("invalid mock landlock abi"),
            },
            Err(_) => TriState::unknown("synthetic sysroot without live Landlock syscall"),
        };
    }

    // SAFETY: `landlock_create_ruleset(NULL, 0, LANDLOCK_CREATE_RULESET_VERSION)` is a pure
    // kernel query returning the supported Landlock ABI integer directly (no fd allocated).
    let rc = unsafe {
        libc::syscall(
            libc::SYS_landlock_create_ruleset,
            std::ptr::null::<libc::c_void>(),
            0usize,
            LANDLOCK_CREATE_RULESET_VERSION_FLAG,
        )
    };
    if rc >= 1 {
        return TriState::observed(Some(rc as u32));
    }
    let errno = std::io::Error::last_os_error()
        .raw_os_error()
        .unwrap_or(libc::ENOSYS);
    if errno == libc::ENOSYS || errno == libc::EOPNOTSUPP {
        TriState::observed(None)
    } else {
        TriState::unknown(format!("landlock_create_ruleset errno={errno}"))
    }
}

/// Performs a zero-mutation, async-signal-safe `CLONE_NEWUSER` capability probe without mutating
/// the calling `baric` process or touching Rust heap/locks in the child.
fn probe_live_clone_newuser(apparmor_restrict: bool) -> TriState<UserNsPosture> {
    let flags = (libc::CLONE_NEWUSER | libc::SIGCHLD) as libc::c_ulong;
    // SAFETY: Passing `flags = CLONE_NEWUSER | SIGCHLD` and zeros for args 2..=5 creates a
    // short-lived child process without `CLONE_VM` or glibc TLS mutation on both x86_64 and
    // aarch64. The child (`rc == 0`) immediately calls async-signal-safe `libc::_exit(0)`.
    let rc = unsafe { libc::syscall(libc::SYS_clone, flags, 0usize, 0usize, 0usize, 0usize) };
    if rc == 0 {
        unsafe { libc::_exit(0) };
    }
    if rc > 0 {
        let child_pid = rc as libc::pid_t;
        let mut status: libc::c_int = 0;
        loop {
            // SAFETY: waiting on our own direct child pid.
            let w = unsafe { libc::waitpid(child_pid, &mut status, 0) };
            if w >= 0 {
                break;
            }
            if std::io::Error::last_os_error().raw_os_error() != Some(libc::EINTR) {
                break;
            }
        }
        return TriState::observed(UserNsPosture::Allowed);
    }

    let errno = std::io::Error::last_os_error()
        .raw_os_error()
        .unwrap_or(libc::EPERM);
    if (errno == libc::EACCES || errno == libc::EPERM) && apparmor_restrict {
        TriState::observed(UserNsPosture::RestrictedAppArmor {
            detail: format!(
                "CLONE_NEWUSER denied (errno={errno}) with kernel.apparmor_restrict_unprivileged_userns=1"
            ),
        })
    } else if errno == libc::EINVAL || errno == libc::ENOSYS || errno == libc::EOPNOTSUPP {
        TriState::observed(UserNsPosture::UnsupportedKernel { errno })
    } else {
        TriState::observed(UserNsPosture::BlockedContainerOrSeccomp { errno })
    }
}

fn probe_unprivileged_userns(root: &SysRoot) -> TriState<UserNsPosture> {
    if let Ok(v) = root.read_trimmed("/proc/sys/user/max_user_namespaces")
        && v == "0"
    {
        return TriState::observed(UserNsPosture::BlockedSysctl {
            detail: "user.max_user_namespaces=0".to_string(),
        });
    }
    if let Ok(v) = root.read_trimmed("/proc/sys/kernel/unprivileged_userns_clone")
        && v == "0"
    {
        return TriState::observed(UserNsPosture::BlockedSysctl {
            detail: "kernel.unprivileged_userns_clone=0".to_string(),
        });
    }

    let apparmor_restrict = matches!(
        root.read_trimmed("/proc/sys/kernel/apparmor_restrict_unprivileged_userns")
            .as_deref(),
        Ok("1")
    );

    if !root.is_live() {
        if apparmor_restrict {
            return TriState::observed(UserNsPosture::RestrictedAppArmor {
                detail: "kernel.apparmor_restrict_unprivileged_userns=1".to_string(),
            });
        }
        return match root
            .read_trimmed("/proc/sys/kernel/baric_mock_userns")
            .as_deref()
        {
            Ok("allowed") => TriState::observed(UserNsPosture::Allowed),
            Ok("eperm") => {
                TriState::observed(UserNsPosture::BlockedContainerOrSeccomp { errno: libc::EPERM })
            }
            Ok("einval") => TriState::observed(UserNsPosture::UnsupportedKernel {
                errno: libc::EINVAL,
            }),
            _ => TriState::unknown("synthetic sysroot without live CLONE_NEWUSER probe"),
        };
    }

    // When `baric` runs as root on Ubuntu 24.04+, `CAP_SYS_ADMIN` bypasses AppArmor's
    // unprivileged userns block even though non-root `codex` / `bubblewrap` will fail with EACCES.
    let is_root = unsafe { libc::geteuid() == 0 };
    if is_root && apparmor_restrict {
        return TriState::observed(UserNsPosture::RestrictedAppArmor {
            detail:
                "kernel.apparmor_restrict_unprivileged_userns=1 (active for unprivileged CLI users)"
                    .to_string(),
        });
    }

    probe_live_clone_newuser(apparmor_restrict)
}

fn collect_cgroup_v2_pids(root: &SysRoot) -> (TriState<Option<u64>>, TriState<u64>) {
    let rel_cg = root
        .read_to_string("/proc/self/cgroup")
        .ok()
        .and_then(|txt| {
            txt.lines()
                .find_map(|line| line.strip_prefix("0::"))
                .map(|p| p.trim().to_string())
        })
        .unwrap_or_else(|| "/".to_string());

    let leaf_clean = rel_cg.trim_matches('/');
    let leaf_dir = if leaf_clean.is_empty() {
        "/sys/fs/cgroup".to_string()
    } else {
        format!("/sys/fs/cgroup/{leaf_clean}")
    };

    let pids_current = match root.read_trimmed(&format!("{leaf_dir}/pids.current")) {
        Ok(s) => s
            .parse::<u64>()
            .map(TriState::observed)
            .unwrap_or_else(|_| TriState::unknown("unparseable cgroup pids.current")),
        Err(_) => TriState::unsupported("cgroup v2 pids.current unavailable"),
    };

    // Walk ancestor cgroup slices from leaf up to `/sys/fs/cgroup` so tighter parent slice
    // `pids.max` caps (e.g. `user.slice` or `system.slice`) are never missed.
    let mut dirs_to_check = Vec::new();
    if leaf_clean.is_empty() {
        dirs_to_check.push(PathBuf::from("/sys/fs/cgroup"));
    } else {
        let mut cur = PathBuf::from("/sys/fs/cgroup").join(leaf_clean);
        loop {
            dirs_to_check.push(cur.clone());
            if cur == std::path::Path::new("/sys/fs/cgroup") {
                break;
            }
            let Some(parent) = cur.parent() else { break };
            cur = parent.to_path_buf();
            if !cur.starts_with("/sys/fs/cgroup") {
                break;
            }
        }
    }

    let mut any_observed = false;
    let mut min_finite_max: Option<u64> = None;
    for dir in dirs_to_check {
        let rel_file = format!("{}/pids.max", dir.to_string_lossy());
        if let Ok(raw) = root.read_trimmed(&rel_file) {
            if raw == "max" {
                any_observed = true;
            } else if let Ok(v) = raw.parse::<u64>() {
                any_observed = true;
                min_finite_max = Some(min_finite_max.map_or(v, |prev| prev.min(v)));
            }
        }
    }

    let pids_max = if any_observed {
        TriState::observed(min_finite_max)
    } else {
        TriState::unsupported("cgroup v2 pids.max unavailable")
    };

    (pids_max, pids_current)
}

/// Collects Track A AI Coding Agent & CLI runtime sandbox posture strictly read-only.
pub fn collect_runtime_sandbox_inventory(root: &SysRoot) -> RuntimeSandboxInventory {
    let landlock_abi_version = probe_landlock_abi(root);
    let unprivileged_userns = probe_unprivileged_userns(root);

    let seccomp_mode = match root.read_to_string("/proc/self/status") {
        Ok(txt) => txt
            .lines()
            .find_map(|l| l.strip_prefix("Seccomp:"))
            .and_then(|v| v.trim().parse::<u8>().ok())
            .map(TriState::observed)
            .unwrap_or_else(|| TriState::unsupported("Seccomp field absent in /proc/self/status")),
        Err(e) => TriState::unknown(format!("/proc/self/status unavailable: {}", e.kind())),
    };

    let seccomp_filter_supported = if root.exists("/proc/sys/kernel/seccomp/actions_avail")
        || seccomp_mode.as_observed().is_some_and(|&m| m >= 2)
    {
        TriState::observed(true)
    } else if seccomp_mode.is_observed() && root.exists("/proc/sys/kernel") {
        TriState::observed(false)
    } else {
        TriState::unknown("kernel seccomp sysctl unavailable")
    };

    let ptmx_accessible = if root.is_live() {
        // Open with `O_RDWR | O_NOCTTY | O_CLOEXEC` and immediately close so cgroup device-BPF
        // denials (`EPERM`) and devpts exhaustion (`ENOSPC`) are caught beyond VFS mode bits.
        // SAFETY: `c"/dev/ptmx"` is a static NUL-terminated path; any valid fd is closed immediately.
        unsafe {
            let fd = libc::open(
                c"/dev/ptmx".as_ptr(),
                libc::O_RDWR | libc::O_NOCTTY | libc::O_CLOEXEC,
            );
            if fd >= 0 {
                let _ = libc::close(fd);
                TriState::observed(true)
            } else {
                let err = std::io::Error::last_os_error()
                    .raw_os_error()
                    .unwrap_or(libc::EPERM);
                if matches!(err, libc::EMFILE | libc::ENFILE | libc::EINTR) {
                    TriState::unknown(format!("/dev/ptmx open transient errno={err}"))
                } else {
                    TriState::observed(false)
                }
            }
        }
    } else if root.exists("/dev") {
        TriState::observed(root.exists("/dev/ptmx"))
    } else {
        TriState::unknown("/dev absent in synthetic sysroot")
    };

    let (cgroup_pids_max, cgroup_pids_current) = collect_cgroup_v2_pids(root);

    let rlimit_nproc_soft = if root.is_live() {
        // SAFETY: zeroed `libc::rlimit` passed to POSIX `getrlimit(RLIMIT_NPROC, ...)`.
        unsafe {
            let mut rlim: libc::rlimit = std::mem::zeroed();
            if libc::getrlimit(libc::RLIMIT_NPROC, &mut rlim) == 0 {
                if rlim.rlim_cur == libc::RLIM_INFINITY {
                    TriState::observed(None)
                } else {
                    TriState::observed(Some(rlim.rlim_cur as u64))
                }
            } else {
                TriState::unknown("getrlimit(RLIMIT_NPROC) failed")
            }
        }
    } else {
        match root.read_trimmed("/proc/self/baric_mock_rlimit_nproc") {
            Ok(v) if v == "unlimited" => TriState::observed(None),
            Ok(v) => v
                .parse::<u64>()
                .map(|n| TriState::observed(Some(n)))
                .unwrap_or_else(|_| TriState::unknown("invalid mock rlimit_nproc")),
            Err(_) => TriState::unknown("synthetic sysroot without getrlimit"),
        }
    };

    let vm_overcommit_memory = match root.read_trimmed("/proc/sys/vm/overcommit_memory") {
        Ok(s) => s
            .parse::<u8>()
            .map(TriState::observed)
            .unwrap_or_else(|_| TriState::unknown("invalid /proc/sys/vm/overcommit_memory")),
        Err(_) => TriState::unknown("/proc/sys/vm/overcommit_memory unreadable"),
    };

    RuntimeSandboxInventory {
        landlock_abi_version,
        unprivileged_userns,
        seccomp_mode,
        seccomp_filter_supported,
        ptmx_accessible,
        cgroup_pids_max,
        cgroup_pids_current,
        rlimit_nproc_soft,
        vm_overcommit_memory,
    }
}

/// Collects Track B kernel file-watcher (`fs.inotify`) and async-IO limits read-only.
pub fn collect_dev_limits_inventory(root: &SysRoot) -> DevLimitsInventory {
    let read_u64 = |rel: &str| -> TriState<u64> {
        match root.read_trimmed(rel) {
            Ok(s) => s
                .parse::<u64>()
                .map(TriState::observed)
                .unwrap_or_else(|_| TriState::unknown(format!("unparseable {rel}"))),
            Err(_) => TriState::unknown(format!("{rel} unreadable")),
        }
    };

    DevLimitsInventory {
        inotify_max_user_watches: read_u64("/proc/sys/fs/inotify/max_user_watches"),
        inotify_max_user_instances: read_u64("/proc/sys/fs/inotify/max_user_instances"),
        aio_max_nr: read_u64("/proc/sys/fs/aio-max-nr"),
    }
}

/// Probes the active kernel UDP `SO_RCVBUF` ceiling using an unbound `SOCK_DGRAM | SOCK_CLOEXEC`
/// socket (`0` bound ports, `0` inbound listeners), requesting `7.5 MiB` (`quic-go` target) and
/// halving Linux's doubled `sk_rcvbuf` accounting.
fn probe_live_udp_rcvbuf_ceiling(root: &SysRoot) -> TriState<u64> {
    if !root.is_live() {
        return match root.read_trimmed("/proc/sys/net/core/baric_mock_effective_udp_rcvbuf") {
            Ok(v) => v
                .parse::<u64>()
                .map(TriState::observed)
                .unwrap_or_else(|_| TriState::unknown("invalid mock effective_udp_rcvbuf")),
            Err(_) => TriState::unknown("synthetic sysroot without live datagram socket"),
        };
    }

    // SAFETY: `socket`, `setsockopt`, `getsockopt`, and immediate `close` on a local unbound fd.
    unsafe {
        let mut fd = libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0);
        if fd < 0 {
            fd = libc::socket(libc::AF_INET6, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0);
        }
        if fd < 0 {
            let err = std::io::Error::last_os_error()
                .raw_os_error()
                .unwrap_or(libc::EPERM);
            return TriState::unknown(format!("unbound SOCK_DGRAM failed errno={err}"));
        }

        let desired: libc::c_int = QUIC_GO_TARGET_UDP_BUFFER_BYTES as libc::c_int;
        let set_rc = libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_RCVBUF,
            (&desired as *const libc::c_int).cast(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
        if set_rc != 0 {
            let err = std::io::Error::last_os_error()
                .raw_os_error()
                .unwrap_or(libc::EPERM);
            let _ = libc::close(fd);
            return TriState::unknown(format!("setsockopt(SO_RCVBUF) failed errno={err}"));
        }

        let mut actual: libc::c_int = 0;
        let expected_len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
        let mut len = expected_len;
        let rc = libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_RCVBUF,
            (&mut actual as *mut libc::c_int).cast(),
            &mut len,
        );
        let _ = libc::close(fd);

        if rc == 0 && len == expected_len && actual > 0 {
            // Linux doubles `SO_RCVBUF` in `sk_rcvbuf` for `sk_buff` bookkeeping and returns `sk_rcvbuf`.
            TriState::observed(((actual as u64) / 2).max(1))
        } else {
            TriState::unknown("getsockopt(SO_RCVBUF) failed")
        }
    }
}

/// Independently establishes whether `nf_conntrack` is absent from the running kernel (neither
/// built-in nor loaded as a module) before ever reporting `TriState::Unsupported`.
///
/// Containers (`Docker`, `LXC`, `Podman`) expose `/proc/sys/net/{core,ipv4}` in child network
/// namespaces while hiding `/proc/sys/net/netfilter/nf_conntrack_*` even when `nf_conntrack` IS
/// loaded and tracking connections in the kernel. Because `sysfs` `/sys/module` is global to the
/// kernel (`module_kset`, including built-in `CONFIG_NF_CONNTRACK=y` via `nf_conntrack` module
/// params), we require:
/// 1. Unmasked `/sys/module/kernel` metadata accessible (`Ok`),
/// 2. `/sys/module/nf_conntrack` metadata failing specifically with `ErrorKind::NotFound`, and
/// 3. `/proc/modules` either `NotFound` (`CONFIG_MODULES=n`) or readable with no `nf_conntrack` entry.
fn is_nf_conntrack_provably_unloaded(root: &SysRoot) -> bool {
    if std::fs::metadata(root.join("/sys/module/kernel")).is_err() {
        return false;
    }
    match std::fs::metadata(root.join("/sys/module/nf_conntrack")) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        _ => return false,
    }
    match root.read_to_string("/proc/modules") {
        Ok(mods) => !mods
            .lines()
            .any(|l| l.split_whitespace().next() == Some("nf_conntrack")),
        Err(e) => e.kind() == std::io::ErrorKind::NotFound,
    }
}

fn read_nf_conntrack_counter(root: &SysRoot, rel: &str) -> TriState<u64> {
    match root.read_trimmed(rel) {
        Ok(s) => s
            .parse::<u64>()
            .map(TriState::observed)
            .unwrap_or_else(|_| TriState::unknown(format!("unparseable {rel}"))),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            if is_nf_conntrack_provably_unloaded(root) {
                TriState::unsupported("nf_conntrack absent from /sys/module and /proc/modules")
            } else {
                TriState::unknown(format!(
                    "{rel} unavailable or hidden in container network namespace"
                ))
            }
        }
        Err(e) => TriState::unknown(format!("{rel} inaccessible: {}", e.kind())),
    }
}

/// Collects Track C HTTP/3 QUIC UDP socket buffer ceilings, accept backlog, ephemeral
/// port span, and `nf_conntrack` table posture strictly read-only.
pub fn collect_edge_transport_inventory(root: &SysRoot) -> EdgeTransportInventory {
    let read_u64 = |rel: &str| -> TriState<u64> {
        match root.read_trimmed(rel) {
            Ok(s) => s
                .parse::<u64>()
                .map(TriState::observed)
                .unwrap_or_else(|_| TriState::unknown(format!("unparseable {rel}"))),
            Err(_) => TriState::unknown(format!("{rel} unreadable")),
        }
    };

    let ephemeral_port_span = match root.read_trimmed("/proc/sys/net/ipv4/ip_local_port_range") {
        Ok(s) => {
            let mut parts = s.split_whitespace().filter_map(|p| p.parse::<u32>().ok());
            match (parts.next(), parts.next()) {
                (Some(lo), Some(hi)) if hi >= lo && hi <= 65_535 => {
                    TriState::observed((hi - lo) + 1)
                }
                _ => TriState::unknown("unparseable ip_local_port_range"),
            }
        }
        Err(_) => TriState::unknown("/proc/sys/net/ipv4/ip_local_port_range unreadable"),
    };

    EdgeTransportInventory {
        udp_rmem_max_bytes: read_u64("/proc/sys/net/core/rmem_max"),
        udp_wmem_max_bytes: read_u64("/proc/sys/net/core/wmem_max"),
        udp_rmem_default_bytes: read_u64("/proc/sys/net/core/rmem_default"),
        effective_udp_rcvbuf_bytes: probe_live_udp_rcvbuf_ceiling(root),
        somaxconn: read_u64("/proc/sys/net/core/somaxconn"),
        netdev_max_backlog: read_u64("/proc/sys/net/core/netdev_max_backlog"),
        ephemeral_port_span,
        nf_conntrack_max: read_nf_conntrack_counter(
            root,
            "/proc/sys/net/netfilter/nf_conntrack_max",
        ),
        nf_conntrack_count: read_nf_conntrack_counter(
            root,
            "/proc/sys/net/netfilter/nf_conntrack_count",
        ),
    }
}

pub fn collect_host_inventory(root: &SysRoot) -> HostInventory {
    HostInventory {
        os: collect_os_posture(root),
        virt: detect_virt_evidence(root),
        cpu: collect_cpu_inventory(root),
        memory: collect_memory_inventory(root),
        mounts: collect_mounts(root),
        media: collect_media_accelerators(root),
        network: collect_network_posture(root),
        runtime_sandbox: Some(collect_runtime_sandbox_inventory(root)),
        dev_limits: Some(collect_dev_limits_inventory(root)),
        edge_transport: Some(collect_edge_transport_inventory(root)),
    }
}
