use crate::sysroot::SysRoot;
use baric_core::{CgroupGeneration, VirtDetectionEvidence, VirtKind};

pub fn detect_cgroup_generation(root: &SysRoot) -> CgroupGeneration {
    if root.exists("/sys/fs/cgroup/cgroup.controllers") {
        CgroupGeneration::V2Unified
    } else if root.exists("/sys/fs/cgroup/unified/cgroup.controllers") {
        CgroupGeneration::Hybrid
    } else if root.exists("/sys/fs/cgroup/cpu") || root.exists("/sys/fs/cgroup/memory") {
        CgroupGeneration::V1Legacy
    } else {
        CgroupGeneration::Unknown
    }
}

pub fn detect_lxcfs_remount(root: &SysRoot) -> bool {
    let Ok(mounts) = root.read_to_string("/proc/mounts") else {
        return false;
    };
    for line in mounts.lines() {
        let mut parts = line.split_whitespace();
        let src = parts.next().unwrap_or("");
        let target = parts.next().unwrap_or("");
        let fstype = parts.next().unwrap_or("");
        if (src == "lxcfs" || fstype.contains("lxcfs")) && target.starts_with("/proc/") {
            return true;
        }
    }
    false
}

/// Industry-standard 8-way virtualization and bare-metal detector modeled on systemd `virt.c`.
pub fn detect_virt_evidence(root: &SysRoot) -> VirtDetectionEvidence {
    let dmi_product = root.read_trimmed("/sys/class/dmi/id/product_name").ok();
    let dmi_vendor = root
        .read_trimmed("/sys/class/dmi/id/sys_vendor")
        .ok()
        .or_else(|| root.read_trimmed("/sys/class/dmi/id/bios_vendor").ok());
    let board_vendor = root.read_trimmed("/sys/class/dmi/id/board_vendor").ok();
    let cpuinfo = root.read_to_string("/proc/cpuinfo").unwrap_or_default();
    let cpuinfo_hypervisor_flag = cpuinfo.lines().any(|line| {
        let lower = line.to_ascii_lowercase();
        (lower.starts_with("flags") || lower.starts_with("features"))
            && lower.split_whitespace().any(|t| t == "hypervisor")
    });

    let lxcfs_remount_detected = detect_lxcfs_remount(root);
    let cgroup_generation = detect_cgroup_generation(root);

    // 1. OpenVZ (/proc/vz present without host /proc/bc)
    if root.exists("/proc/vz") && !root.exists("/proc/bc") {
        return VirtDetectionEvidence {
            virt_kind: VirtKind::OpenVz,
            dmi_product,
            dmi_vendor,
            hypervisor_source: Some("/proc/vz".to_string()),
            cpuinfo_hypervisor_flag,
            lxcfs_remount_detected,
            cgroup_generation,
        };
    }

    // 2. LXC container (systemd container marker, PID 1 environ, or LXCFS overlay)
    let systemd_container = root
        .read_trimmed("/run/systemd/container")
        .unwrap_or_default()
        .to_ascii_lowercase();
    let pid1_env = root
        .read_to_string("/proc/1/environ")
        .unwrap_or_default()
        .replace('\0', "\n");
    if systemd_container == "lxc"
        || pid1_env.lines().any(|l| l == "container=lxc")
        || lxcfs_remount_detected
    {
        return VirtDetectionEvidence {
            virt_kind: VirtKind::Lxc,
            dmi_product,
            dmi_vendor,
            hypervisor_source: Some("container=lxc".to_string()),
            cpuinfo_hypervisor_flag,
            lxcfs_remount_detected,
            cgroup_generation,
        };
    }

    // 3. Xen sysfs hypervisor signature
    if let Ok(hv_type) = root.read_trimmed("/sys/hypervisor/type")
        && hv_type.eq_ignore_ascii_case("xen")
    {
        return VirtDetectionEvidence {
            virt_kind: VirtKind::Xen,
            dmi_product,
            dmi_vendor,
            hypervisor_source: Some("/sys/hypervisor/type".to_string()),
            cpuinfo_hypervisor_flag,
            lxcfs_remount_detected,
            cgroup_generation,
        };
    }

    // 4. DMI / SMBIOS product & vendor signatures
    let combined_dmi = format!(
        "{} {}",
        dmi_product.as_deref().unwrap_or(""),
        dmi_vendor.as_deref().unwrap_or("")
    )
    .to_ascii_lowercase();

    if combined_dmi.contains("vds") || combined_dmi.contains("dedicated virtual") {
        return VirtDetectionEvidence {
            virt_kind: VirtKind::Vds,
            dmi_product,
            dmi_vendor,
            hypervisor_source: Some("dmi:vds".to_string()),
            cpuinfo_hypervisor_flag,
            lxcfs_remount_detected,
            cgroup_generation,
        };
    }
    if combined_dmi.contains("vmware") {
        return VirtDetectionEvidence {
            virt_kind: VirtKind::Vmware,
            dmi_product,
            dmi_vendor,
            hypervisor_source: Some("dmi:vmware".to_string()),
            cpuinfo_hypervisor_flag,
            lxcfs_remount_detected,
            cgroup_generation,
        };
    }
    if combined_dmi.contains("hyper-v")
        || (combined_dmi.contains("virtual machine") && combined_dmi.contains("microsoft"))
    {
        return VirtDetectionEvidence {
            virt_kind: VirtKind::HyperV,
            dmi_product,
            dmi_vendor,
            hypervisor_source: Some("dmi:hyper-v".to_string()),
            cpuinfo_hypervisor_flag,
            lxcfs_remount_detected,
            cgroup_generation,
        };
    }
    if combined_dmi.contains("xen") || combined_dmi.contains("hvm domu") {
        return VirtDetectionEvidence {
            virt_kind: VirtKind::Xen,
            dmi_product,
            dmi_vendor,
            hypervisor_source: Some("dmi:xen".to_string()),
            cpuinfo_hypervisor_flag,
            lxcfs_remount_detected,
            cgroup_generation,
        };
    }
    if combined_dmi.contains("kvm")
        || combined_dmi.contains("qemu")
        || combined_dmi.contains("bochs")
        || combined_dmi.contains("google compute engine")
        || combined_dmi.contains("amazon ec2")
        || combined_dmi.contains("hetzner")
        || combined_dmi.contains("droplet")
        || combined_dmi.contains("openstack")
    {
        return VirtDetectionEvidence {
            virt_kind: VirtKind::Kvm,
            dmi_product,
            dmi_vendor,
            hypervisor_source: Some("dmi:kvm".to_string()),
            cpuinfo_hypervisor_flag,
            lxcfs_remount_detected,
            cgroup_generation,
        };
    }

    // 5. Fallback: CPUID hypervisor bit without vendor DMI => generic KVM guest
    if cpuinfo_hypervisor_flag {
        return VirtDetectionEvidence {
            virt_kind: VirtKind::Kvm,
            dmi_product,
            dmi_vendor,
            hypervisor_source: Some("cpuinfo:hypervisor".to_string()),
            cpuinfo_hypervisor_flag,
            lxcfs_remount_detected,
            cgroup_generation,
        };
    }

    // 6. Bare metal: no hypervisor CPUID bit + physical motherboard DMI or cpufreq scaling present
    if board_vendor.is_some()
        || root.exists("/sys/devices/system/cpu/cpu0/cpufreq/scaling_cur_freq")
    {
        return VirtDetectionEvidence {
            virt_kind: VirtKind::DedicatedBareMetal,
            dmi_product,
            dmi_vendor: dmi_vendor.or(board_vendor),
            hypervisor_source: Some("physical_dmi_no_hypervisor".to_string()),
            cpuinfo_hypervisor_flag: false,
            lxcfs_remount_detected,
            cgroup_generation,
        };
    }

    VirtDetectionEvidence {
        virt_kind: VirtKind::Unknown,
        dmi_product,
        dmi_vendor,
        hypervisor_source: None,
        cpuinfo_hypervisor_flag,
        lxcfs_remount_detected,
        cgroup_generation,
    }
}
