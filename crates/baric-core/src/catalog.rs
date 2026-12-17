use crate::{EvidenceReport, MediaCapabilityTier, WorkloadArchetype};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

const GIB_BYTES: u64 = 1024 * 1024 * 1024;
const MIB_BYTES: u64 = 1024 * 1024;

/// Archetype-level hardware & pressure gate thresholds loaded from `archetypes.toml`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ArchetypeRulePack {
    pub archetype: WorkloadArchetype,
    pub title: String,
    pub summary: String,
    pub primary_bottleneck: String,
    pub max_fdatasync_p99_ms: Option<f32>,
    pub max_cpu_steal_pct: f32,
    pub max_sched_jitter_p99_us: Option<u64>,
    pub min_sustained_retention_ratio: f32,
    pub min_audio_aac_realtime_x: Option<f32>,
    pub min_video_1080p_sw_fps: Option<f32>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ArchetypePackFile {
    pub schema_version: String,
    pub archetypes: Vec<ArchetypeRulePack>,
}

/// Curated self-hosted application definition mined from `awesome-selfhosted`,
/// `r/selfhosted`, LowEndTalk, and LowEndSpirit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CatalogAppEntry {
    pub slug: String,
    pub display_name: String,
    pub archetype: WorkloadArchetype,
    pub category: String,
    pub upstream_repo: String,
    pub popularity_tier: String,
    pub idle_ram_mib: u64,
    pub burst_ram_mib: u64,
    pub recommended_ram_mib: u64,
    pub min_vcpus: usize,
    pub min_disk_gib: u64,
    #[serde(default)]
    pub uses_transactional_db: bool,
    #[serde(default)]
    pub requires_aes_ni: bool,
    #[serde(default)]
    pub requires_avx2: bool,
    #[serde(default)]
    pub requires_hw_or_fast_video: bool,
    #[serde(default)]
    pub requires_audio_dsp: bool,
    #[serde(default)]
    pub container_lxc_caveat: Option<String>,
    #[serde(default)]
    pub lite_mode_tip: Option<String>,
    pub vps_pitfall: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CatalogFile {
    pub schema_version: String,
    pub apps: Vec<CatalogAppEntry>,
}

/// Complete loaded catalog + archetype rules registry (`baric-core` Zero-IO pure contract).
#[derive(Debug, Clone)]
pub struct SelfHostedCatalog {
    pub archetypes: HashMap<WorkloadArchetype, ArchetypeRulePack>,
    pub apps: Vec<CatalogAppEntry>,
}

impl SelfHostedCatalog {
    pub const EMBEDDED_ARCHETYPES_TOML: &'static str =
        include_str!("../../../profiles/archetypes.toml");
    pub const EMBEDDED_CATALOG_TOML: &'static str = include_str!("../../../profiles/catalog.toml");

    /// Loads the built-in 10-archetype, 46-app `awesome-selfhosted` catalog compiled into the binary.
    pub fn embedded() -> Result<Self, String> {
        Self::from_toml_strs(Self::EMBEDDED_ARCHETYPES_TOML, Self::EMBEDDED_CATALOG_TOML)
    }

    /// Pure Zero-IO parser accepting `archetypes.toml` and `catalog.toml` string slices.
    pub fn from_toml_strs(archetypes_toml: &str, catalog_toml: &str) -> Result<Self, String> {
        let pack_file: ArchetypePackFile = toml::from_str(archetypes_toml)
            .map_err(|e| format!("failed to parse archetypes TOML: {e}"))?;
        let cat_file: CatalogFile = toml::from_str(catalog_toml)
            .map_err(|e| format!("failed to parse catalog TOML: {e}"))?;

        let mut archetypes = HashMap::with_capacity(pack_file.archetypes.len());
        for rule in pack_file.archetypes {
            archetypes.insert(rule.archetype, rule);
        }

        Ok(Self {
            archetypes,
            apps: cat_file.apps,
        })
    }

    pub fn find_app(&self, slug: &str) -> Option<&CatalogAppEntry> {
        let canonical = canonicalize_catalog_slug(slug);
        self.apps
            .iter()
            .find(|a| a.slug.eq_ignore_ascii_case(canonical))
    }

    pub fn apps_by_archetype(&self, arch: WorkloadArchetype) -> Vec<&CatalogAppEntry> {
        self.apps.iter().filter(|a| a.archetype == arch).collect()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FitStatus {
    Ready,
    Conditional,
    Bottlenecked,
    Incompatible,
}

impl FitStatus {
    pub fn as_badge(&self) -> &'static str {
        match self {
            Self::Ready => "READY",
            Self::Conditional => "CONDITIONAL",
            Self::Bottlenecked => "BOTTLENECKED",
            Self::Incompatible => "INCOMPATIBLE",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppFitVerdict {
    pub slug: String,
    pub display_name: String,
    pub archetype: WorkloadArchetype,
    pub status: FitStatus,
    pub reasons: Vec<String>,
    pub tuning_advice: Vec<String>,
}

fn degrade(current: &mut FitStatus, next: FitStatus) {
    if next > *current {
        *current = next;
    }
}

/// Effective RAM, Swap, and vCPU allocation after bounding host `/proc` totals by finite cgroup v2 limits.
pub const STACK_FIT_MODEL_V1: &str = "baric.stack_fit_model.v1";

/// Canonicalizes common self-hosted shorthand aliases (`postgres`, `redis`, `immich`, `jellyfin`, `npm`)
/// to their exact `catalog.toml` / `catalog.v1.json` slugs across both OSS and Cloud (`ADR-0003 §5.2`).
#[must_use]
pub fn canonicalize_catalog_slug(raw: &str) -> &str {
    match raw.trim() {
        s if s.eq_ignore_ascii_case("postgres") => "postgresql",
        s if s.eq_ignore_ascii_case("redis") || s.eq_ignore_ascii_case("valkey") => "valkey-redis",
        s if s.eq_ignore_ascii_case("immich") || s.eq_ignore_ascii_case("immich-ml") => {
            "immich-full-ml"
        }
        s if s.eq_ignore_ascii_case("jellyfin") => "jellyfin-direct-audio",
        s if s.eq_ignore_ascii_case("npm") => "nginx-proxy-manager",
        other => other,
    }
}

/// Formats an available byte capacity that failed `< required_gib * 1024^3` using 2-decimal floor
/// plus exact MiB deficit when within `0.10 GiB` of the threshold so display rounding never produces
/// self-contradictory strings such as `"10.00 GiB < required 10 GiB"` (`ADR-0003 §4.1`).
#[must_use]
pub fn format_avail_gib_below(avail_bytes: u64, required_gib: u64) -> String {
    let req_bytes = required_gib.saturating_mul(GIB_BYTES);
    let deficit_bytes = req_bytes.saturating_sub(avail_bytes);
    let floored_hundredths = ((avail_bytes as u128) * 100) / (GIB_BYTES as u128);
    let whole = floored_hundredths / 100;
    let frac = floored_hundredths % 100;
    if deficit_bytes > 0 && deficit_bytes < (GIB_BYTES / 10) {
        let deficit_mib = deficit_bytes as f64 / MIB_BYTES as f64;
        format!("{whole}.{frac:02} GiB ({deficit_mib:.2} MiB below {required_gib} GiB)")
    } else {
        format!("{whole}.{frac:02} GiB")
    }
}

#[derive(Debug, Clone, Copy)]
struct EffectiveCapacity {
    ram_measured: bool,
    ram_bytes: u64,
    ram_mib: u64,
    swap_bytes: u64,
    swap_mib: u64,
    has_swap_cushion: bool,
    ram_cgroup_capped: bool,
    effective_vcpus: f32,
    vcpu_cgroup_capped: bool,
    ancestor_cgroup_hidden: bool,
}

impl EffectiveCapacity {
    fn from_report(report: &EvidenceReport) -> Self {
        let inv = &report.inventory;
        let tel = &report.telemetry;

        let host_ram_bytes = inv
            .memory
            .mem_total_kib
            .as_observed()
            .copied()
            .filter(|&k| k > 0)
            .map(|k| k.saturating_mul(1024));
        let finite_cg_ram_bytes = tel.cgroup.resolved_effective_memory_max_bytes();

        let (ram_measured, effective_ram_bytes, ram_cgroup_capped) =
            match (host_ram_bytes, finite_cg_ram_bytes) {
                (Some(hb), Some(cg_b)) => (true, hb.min(cg_b), cg_b < hb),
                (Some(hb), None) => (true, hb, false),
                (None, Some(cg_b)) => (true, cg_b, true),
                (None, None) => (false, 0, false),
            };

        let ram_mib = effective_ram_bytes / MIB_BYTES;
        // When a container is hard-capped by cgroup `memory.max` below host RAM, never credit
        // host-wide swap/zram cushion above the container's hard memory ceiling.
        let (swap_bytes, swap_mib, has_swap_cushion) = if ram_cgroup_capped {
            (0, 0, false)
        } else {
            let sw_bytes = inv
                .memory
                .swap_total_kib
                .as_observed()
                .copied()
                .map(|k| k.saturating_mul(1024))
                .unwrap_or(0);
            let sw_mib = sw_bytes / MIB_BYTES;
            (
                sw_bytes,
                sw_mib,
                sw_bytes >= 1024 * MIB_BYTES || inv.memory.zram_devices_present,
            )
        };

        let host_vcpus = inv.cpu.logical_cores as f32;
        let finite_cg_cores = tel.cgroup.resolved_effective_cpu_quota_cores();

        let (effective_vcpus, vcpu_cgroup_capped) = match finite_cg_cores {
            Some(q) if host_vcpus <= 0.0 || q < host_vcpus => (q, true),
            _ => (host_vcpus, false),
        };

        Self {
            ram_measured,
            ram_bytes: effective_ram_bytes,
            ram_mib,
            swap_bytes,
            swap_mib,
            has_swap_cushion,
            ram_cgroup_capped,
            effective_vcpus,
            vcpu_cgroup_capped,
            ancestor_cgroup_hidden: tel.cgroup.ancestor_hierarchy_complete == Some(false),
        }
    }
}

/// Returns the largest `avail_bytes` among persistent local mounts with measured capacity
/// (`total_bytes > 0`, excluding `tmpfs`/`ramfs`/`devtmpfs`, ephemeral `/tmp`/`/run`/`/boot` mounts,
/// and network/FUSE mounts), or `None` when persistent mount capacity was not measured.
fn max_measured_avail_disk_bytes(report: &EvidenceReport) -> Option<u64> {
    report
        .inventory
        .mounts
        .iter()
        .filter(|m| m.is_persistent_local_storage())
        .map(|m| m.avail_bytes)
        .max()
}

/// Evaluates whether a single `CatalogAppEntry` fits a host's measured `EvidenceReport`.
pub fn evaluate_app_fit(
    report: &EvidenceReport,
    app: &CatalogAppEntry,
    rule: Option<&ArchetypeRulePack>,
) -> AppFitVerdict {
    let inv = &report.inventory;
    let tel = &report.telemetry;
    let cap = EffectiveCapacity::from_report(report);
    let mut status = FitStatus::Ready;
    let mut reasons = Vec::new();
    let mut tuning = Vec::new();

    // 1. RAM & Swap cushion evaluation (bounded by cgroup memory.max)
    if !cap.ram_measured {
        degrade(&mut status, FitStatus::Conditional);
        reasons.push(format!(
            "RAM capacity unmeasured; verify >= {} MiB burst ({} MiB recommended)",
            app.burst_ram_mib, app.recommended_ram_mib
        ));
    } else {
        let swap_cushion_bytes = if cap.has_swap_cushion {
            512 * MIB_BYTES
        } else {
            0
        };
        let effective_ceiling_bytes = cap.ram_bytes.saturating_add(swap_cushion_bytes);
        let burst_req_bytes = app.burst_ram_mib.saturating_mul(MIB_BYTES);
        let rec_req_bytes = app.recommended_ram_mib.saturating_mul(MIB_BYTES);
        let ram_source = if cap.ram_cgroup_capped {
            "cgroup memory.max"
        } else {
            "RAM"
        };

        if effective_ceiling_bytes < burst_req_bytes {
            degrade(&mut status, FitStatus::Incompatible);
            reasons.push(format!(
                "{} {} MiB (swap={} MiB) below peak burst floor {} MiB",
                ram_source, cap.ram_mib, cap.swap_mib, app.burst_ram_mib
            ));
            if let Some(tip) = &app.lite_mode_tip {
                tuning.push(tip.clone());
            }
        } else if cap.ram_bytes < rec_req_bytes {
            degrade(&mut status, FitStatus::Conditional);
            if cap.has_swap_cushion {
                reasons.push(format!(
                    "{} {} MiB is tight vs recommended {} MiB (protected by swap/zram)",
                    ram_source, cap.ram_mib, app.recommended_ram_mib
                ));
            } else if cap.ram_cgroup_capped {
                reasons.push(format!(
                    "{} {} MiB < recommended {} MiB (hard container memory limit)",
                    ram_source, cap.ram_mib, app.recommended_ram_mib
                ));
            } else {
                reasons.push(format!(
                    "{} {} MiB < recommended {} MiB with zero swap/zram cushion",
                    ram_source, cap.ram_mib, app.recommended_ram_mib
                ));
                tuning.push(
                    "Enable zram or add a 2 GiB swapfile before starting containers to survive burst peaks."
                        .to_string(),
                );
            }
            if let Some(tip) = &app.lite_mode_tip {
                tuning.push(tip.clone());
            }
        }
    }

    // 2. Effective vCPU / cgroup CPU quota check
    if cap.effective_vcpus <= 0.0 {
        if cap.vcpu_cgroup_capped {
            degrade(&mut status, FitStatus::Incompatible);
            reasons.push("cgroup cpu.max quota is 0 cores".to_string());
        } else {
            degrade(&mut status, FitStatus::Conditional);
            reasons.push(format!(
                "CPU allocation unmeasured; verify >= {} vCPU",
                app.min_vcpus
            ));
        }
    } else if (cap.effective_vcpus + 1e-4) < (app.min_vcpus as f32) {
        degrade(&mut status, FitStatus::Conditional);
        if cap.vcpu_cgroup_capped {
            reasons.push(format!(
                "cgroup cpu.max {:.2} cores < recommended {} vCPU",
                cap.effective_vcpus, app.min_vcpus
            ));
        } else {
            reasons.push(format!(
                "{} vCPU < recommended {} vCPU",
                inv.cpu.logical_cores, app.min_vcpus
            ));
        }
    }

    // 3. Byte-accurate disk capacity & DB-unsafe network filesystem hazard
    let required_disk_bytes = app.min_disk_gib.saturating_mul(GIB_BYTES);
    let yabs_total_disk_bytes = report.yabs_compat.as_ref().and_then(|y| y.disk_total_bytes);
    match max_measured_avail_disk_bytes(report) {
        Some(avail_bytes) => {
            if avail_bytes < required_disk_bytes {
                degrade(&mut status, FitStatus::Incompatible);
                reasons.push(format!(
                    "Available disk {} < required {} GiB",
                    format_avail_gib_below(avail_bytes, app.min_disk_gib),
                    app.min_disk_gib
                ));
            }
        }
        None if yabs_total_disk_bytes.is_some_and(|tot| tot < required_disk_bytes) => {
            let tot = yabs_total_disk_bytes.unwrap_or(0);
            degrade(&mut status, FitStatus::Incompatible);
            reasons.push(format!(
                "Total disk {} (reported by YABS) < required {} GiB",
                format_avail_gib_below(tot, app.min_disk_gib),
                app.min_disk_gib
            ));
        }
        None if required_disk_bytes > 0 => {
            degrade(&mut status, FitStatus::Conditional);
            reasons.push(format!(
                "Available disk capacity unmeasured; verify >= {} GiB free",
                app.min_disk_gib
            ));
        }
        None => {}
    }

    if app.uses_transactional_db {
        let db_netfs = crate::inventory::StorageMountInfo::db_backing_netfs_mounts(&inv.mounts);
        if !db_netfs.is_empty() {
            let mounts_desc = db_netfs
                .iter()
                .map(|m| format!("{} ({})", m.mount_point, m.fs_type))
                .collect::<Vec<_>>()
                .join(", ");
            degrade(&mut status, FitStatus::Incompatible);
            reasons.push(format!(
                "Transactional SQLite/Postgres DB corrupted by network/FUSE DB backing mount: {mounts_desc}"
            ));
            tuning.push(
                "Mount local ext4/xfs block storage exclusively on /var/lib or the container DB WAL directory."
                    .to_string(),
            );
        } else {
            let sec_netfs =
                crate::inventory::StorageMountInfo::secondary_data_netfs_mounts(&inv.mounts);
            if !sec_netfs.is_empty() {
                let mounts_desc = sec_netfs
                    .iter()
                    .map(|m| format!("{} ({})", m.mount_point, m.fs_type))
                    .collect::<Vec<_>>()
                    .join(", ");
                degrade(&mut status, FitStatus::Conditional);
                reasons.push(format!(
                    "Secondary data mount uses network/FUSE storage ({mounts_desc}); keep DB WAL files on local /var/lib storage"
                ));
                tuning.push(
                    "Keep media/archive blobs on network storage, but bind SQLite WAL and PostgreSQL PGDATA to local block storage."
                        .to_string(),
                );
            }
        }
    }

    // 4. CPU ISA requirements (AVX2 for local ML/vector search, AES-NI for fast VPN/TLS)
    if app.requires_avx2 && inv.cpu.is_x86_64() {
        match inv.cpu.avx2_support() {
            Some(false) => {
                degrade(&mut status, FitStatus::Incompatible);
                reasons.push("x86_64 CPU lacks AVX2 required by local ML/ONNX runtime".to_string());
                if let Some(tip) = &app.lite_mode_tip {
                    tuning.push(tip.clone());
                }
            }
            None => {
                degrade(&mut status, FitStatus::Conditional);
                reasons.push(
                    "x86_64 AVX2 SIMD flag unmeasured in partial/YABS report; run `baric check` before enabling local ML/ONNX"
                        .to_string(),
                );
            }
            Some(true) => {}
        }
    }
    if app.requires_aes_ni {
        match inv.cpu.hw_aes_support() {
            Some(false) => {
                degrade(&mut status, FitStatus::Conditional);
                reasons.push(
                    "CPU lacks hardware AES acceleration; crypto throughput will rely on ChaCha20 software path"
                        .to_string(),
                );
            }
            None if inv.cpu.is_x86_64() => {
                degrade(&mut status, FitStatus::Conditional);
                reasons.push(
                    "Hardware AES-NI flag unmeasured; run `baric check` to verify hardware crypto acceleration"
                        .to_string(),
                );
            }
            _ => {}
        }
    }

    // 5. LXC / OpenVZ container virtualization caveats
    if inv.virt.virt_kind.is_container_virtualized()
        && let Some(caveat) = &app.container_lxc_caveat
    {
        degrade(&mut status, FitStatus::Conditional);
        reasons.push(format!(
            "Container VPS ({}) caveat: {}",
            inv.virt.virt_kind.as_str(),
            caveat
        ));
    }

    // 5b. Track A & Track B runtime sandbox & VFS metadata gates for agent/dev workloads
    if app.archetype == WorkloadArchetype::CodingAgentSandbox {
        if inv.cpu.is_x86_64() {
            match inv.cpu.x86_64_v2_support() {
                Some(false) => {
                    degrade(&mut status, FitStatus::Incompatible);
                    reasons.push(
                        "x86_64 CPU lacks x86-64-v2 (SSE4.2/POPCNT) required by prebuilt Node/Bun/Rust agent CLIs"
                            .to_string(),
                    );
                }
                None => {
                    degrade(&mut status, FitStatus::Conditional);
                    reasons.push(
                        "x86-64-v2 (SSE4.2/POPCNT) flags unmeasured in legacy report — re-run baric check to verify ABI support"
                            .to_string(),
                    );
                }
                Some(true) => {}
            }
        }
        if let Some(sb) = &inv.runtime_sandbox {
            if sb.ptmx_accessible.as_observed() == Some(&false) {
                degrade(&mut status, FitStatus::Incompatible);
                reasons.push(
                    "/dev/ptmx inaccessible (interactive PTY agent sessions blocked)".to_string(),
                );
            }
            if matches!(sb.cgroup_pids_max.as_observed(), Some(Some(p)) if *p < 32) {
                degrade(&mut status, FitStatus::Incompatible);
                reasons.push(
                    "cgroup pids.max < 32 blocks agent CLI + MCP subprocess creation".to_string(),
                );
            } else if sb.landlock_abi_version.as_observed() == Some(&None)
                || sb
                    .unprivileged_userns
                    .as_observed()
                    .is_some_and(|u| !u.is_allowed())
            {
                degrade(&mut status, FitStatus::Conditional);
                reasons.push(
                    "Kernel Landlock or unprivileged CLONE_NEWUSER restricted — native Codex Linux sandbox degraded"
                        .to_string(),
                );
            }
        }
    }
    if matches!(
        app.archetype,
        WorkloadArchetype::CodingAgentSandbox | WorkloadArchetype::GitCiDevtools
    ) && let Some(vfs) = report.benchmarks.as_ref().and_then(|b| b.vfs_meta.as_ref())
        && (vfs.stat_lat.p99_us >= 2_000 || vfs.metadata_ops_per_sec < 1_500.0)
    {
        degrade(&mut status, FitStatus::Bottlenecked);
        reasons.push(format!(
            "High small-file VFS metadata latency (fstatat p99={:.2}ms, {:.0} meta ops/s) slows git/HMR/node_modules",
            vfs.stat_lat.p99_ms(),
            vfs.metadata_ops_per_sec
        ));
    }

    // 5c. Track C Edge HTTPS / HTTP/3 QUIC tuning & zero-copy sendfile bottleneck check
    if app.archetype == WorkloadArchetype::LightweightEdgeProxy {
        if let Some(et) = &inv.edge_transport {
            if let Some(&rcv_b) = et.resolved_udp_rcvbuf_ceiling_bytes().as_observed()
                && rcv_b < crate::inventory::QUIC_GO_MIN_UDP_BUFFER_BYTES
            {
                tuning.push(format!(
                    "HTTP/3 QUIC tuning: raise `net.core.rmem_max=7500000` & `wmem_max=7500000` (current UDP rcvbuf ceiling {} KiB < 2441 KiB `quic-go` target).",
                    rcv_b / 1024
                ));
            }
            if let (Some(&max_ct), Some(&cur_ct)) = (
                et.nf_conntrack_max.as_observed(),
                et.nf_conntrack_count.as_observed(),
            ) && max_ct > 0
                && (max_ct < 8_192 || (cur_ct as f64 / max_ct as f64) >= 0.85)
            {
                degrade(&mut status, FitStatus::Bottlenecked);
                reasons.push(format!(
                    "nf_conntrack table ({cur_ct}/{max_ct}) near saturation for reverse-proxy / VPN traffic"
                ));
            }
        }
        if let Some(edge) = report
            .benchmarks
            .as_ref()
            .and_then(|b| b.edge_tls_static.as_ref())
            && edge.sendfile_mib_s < 100.0
        {
            degrade(&mut status, FitStatus::Bottlenecked);
            reasons.push(format!(
                "Zero-copy sendfile throughput ({:.0} MiB/s) severely constrained",
                edge.sendfile_mib_s
            ));
        }
    }

    // 6. Archetype pressure & micro-benchmark gates (unmeasured required gates degrade to Conditional)
    if let Some(r) = rule {
        let mut missing_gates = Vec::new();

        match tel.cpu_thermal.cpu_steal_pct.as_observed() {
            Some(&steal) => {
                if steal > r.max_cpu_steal_pct {
                    degrade(&mut status, FitStatus::Bottlenecked);
                    reasons.push(format!(
                        "Observed CPU steal {:.1}% exceeds archetype tolerance {:.1}%",
                        steal, r.max_cpu_steal_pct
                    ));
                }
            }
            None if inv.virt.virt_kind.is_shared_virtualized() => {
                missing_gates.push("cpu_steal_pct");
            }
            None => {}
        }

        if inv.virt.virt_kind.is_dedicated_class() {
            let busy_demand =
                matches!(tel.cpu_thermal.cpu_busy_pct.as_observed(), Some(&b) if b >= 40.0);
            let load_demand = matches!(
                tel.cpu_thermal.loadavg_1m.as_observed(),
                Some(&l1) if l1 >= (inv.cpu.logical_cores.max(1) as f32) * 0.5
            );
            let thermal_throttled = matches!(
                tel.cpu_thermal.thermal_throttle_events.as_observed(),
                Some(&ev) if ev > 0
            );
            let cpu_decay = report
                .benchmarks
                .as_ref()
                .and_then(|b| b.sustained_burst.as_ref())
                .is_some_and(|s| s.cpu_retention_ratio < 0.75);

            if (busy_demand || load_demand || thermal_throttled || cpu_decay)
                && let Some(&freq_ratio) = tel.cpu_thermal.freq_ratio_pct.as_observed()
                && freq_ratio > 0.0
                && freq_ratio < 70.0
            {
                degrade(&mut status, FitStatus::Conditional);
                reasons.push(format!(
                    "Dedicated/VDS CPU clock throttled to {:.0}% of max frequency under demand",
                    freq_ratio
                ));
            }
        }

        let suite = report.benchmarks.as_ref();
        let cb_reason = suite.and_then(|s| s.receipt.circuit_breaker_tripped.as_deref());

        if app.uses_transactional_db
            && let Some(max_fsync_ms) = r.max_fdatasync_p99_ms
        {
            if let Some(tx) = suite.and_then(|s| s.tx_storage.as_ref()) {
                let p99_ms = tx.fdatasync_4k.p99_ms();
                if p99_ms > max_fsync_ms {
                    degrade(&mut status, FitStatus::Bottlenecked);
                    reasons.push(format!(
                        "4K fdatasync p99 {:.1}ms exceeds DB latency gate {:.1}ms",
                        p99_ms, max_fsync_ms
                    ));
                }
            } else {
                missing_gates.push("tx_storage (4K fdatasync)");
            }
        }

        if r.min_sustained_retention_ratio > 0.0 {
            if let Some(sb) = suite.and_then(|s| s.sustained_burst.as_ref()) {
                if sb.cpu_retention_ratio < r.min_sustained_retention_ratio {
                    degrade(&mut status, FitStatus::Bottlenecked);
                    reasons.push(format!(
                        "Sustained CPU retention {:.0}% < required {:.0}% (burst token depletion)",
                        sb.cpu_retention_ratio * 100.0,
                        r.min_sustained_retention_ratio * 100.0
                    ));
                }
            } else {
                missing_gates.push("sustained_burst (CPU retention)");
            }
        }

        if let Some(max_jit) = r.max_sched_jitter_p99_us {
            if let Some(sj) = suite.and_then(|s| s.sched_jitter.as_ref()) {
                if sj.multi_thread_jitter.p99_us > max_jit {
                    degrade(&mut status, FitStatus::Conditional);
                    reasons.push(format!(
                        "Multi-thread wakeup jitter p99 {}us > {}us",
                        sj.multi_thread_jitter.p99_us, max_jit
                    ));
                }
            } else {
                missing_gates.push("sched_jitter (wakeup jitter)");
            }
        }

        let needs_video_gate = app.requires_hw_or_fast_video || r.min_video_1080p_sw_fps.is_some();
        let needs_audio_gate = app.requires_audio_dsp || r.min_audio_aac_realtime_x.is_some();

        if needs_video_gate || needs_audio_gate {
            if let Some(md) = suite.and_then(|s| s.media.as_ref()) {
                if needs_video_gate {
                    let min_fps = r.min_video_1080p_sw_fps.unwrap_or(28.0);
                    if !md.hw_accel_available && md.video_1080p_sw_fps_est < min_fps {
                        degrade(&mut status, FitStatus::Bottlenecked);
                        reasons.push(format!(
                            "No GPU/VAAPI/QSV passthrough and 1080p SW transcode ~{:.1} fps < {:.0} fps realtime",
                            md.video_1080p_sw_fps_est, min_fps
                        ));
                        tuning.push(
                            "Switch clients to Direct Play / Audio-only transcoding (`jellyfin-direct-audio`) or pick an Intel QSV mini-PC/VDS."
                                .to_string(),
                        );
                    }
                }
                if needs_audio_gate {
                    let min_aud = r.min_audio_aac_realtime_x.unwrap_or(4.0);
                    if md.tier == MediaCapabilityTier::ConstrainedDirectPlayOnly
                        || md.audio_aac_realtime_x < min_aud
                    {
                        degrade(&mut status, FitStatus::Bottlenecked);
                        reasons.push(format!(
                            "Audio AAC realtime speed {:.1}x < {:.1}x floor",
                            md.audio_aac_realtime_x, min_aud
                        ));
                    }
                }
            } else {
                if needs_video_gate {
                    missing_gates.push("media (1080p video transcode)");
                }
                if needs_audio_gate {
                    missing_gates.push("media (audio AAC DSP)");
                }
            }
        }

        if !missing_gates.is_empty() {
            degrade(&mut status, FitStatus::Conditional);
            if let Some(cb) = cb_reason {
                reasons.push(format!(
                    "Unmeasured capability gates (active sweep skipped by idle guard: {cb}; re-run with --force to override): {}",
                    missing_gates.join(", ")
                ));
            } else {
                reasons.push(format!(
                    "Unmeasured capability gates (run `baric fit --sweep`): {}",
                    missing_gates.join(", ")
                ));
            }
        }
    } else {
        degrade(&mut status, FitStatus::Conditional);
        reasons.push(format!(
            "Missing archetype rule pack for '{}'",
            app.archetype.as_str()
        ));
    }

    if reasons.is_empty() {
        reasons.push(format!(
            "Fits {} MiB RAM ({:.2} effective vCPU) within '{}' tolerances",
            cap.ram_mib,
            cap.effective_vcpus,
            app.archetype.as_str()
        ));
    }
    tuning.push(app.vps_pitfall.clone());

    if cap.ancestor_cgroup_hidden && status == FitStatus::Ready {
        status = FitStatus::Conditional;
        reasons.push(
            "Visible leaf cgroup v2 is uncapped, but ancestor cgroup limits are hidden by container namespace"
                .to_string(),
        );
    }

    AppFitVerdict {
        slug: app.slug.clone(),
        display_name: app.display_name.clone(),
        archetype: app.archetype,
        status,
        reasons,
        tuning_advice: tuning,
    }
}

/// Evaluates all apps in the catalog against `report`.
pub fn evaluate_full_catalog(
    report: &EvidenceReport,
    catalog: &SelfHostedCatalog,
) -> Vec<AppFitVerdict> {
    catalog
        .apps
        .iter()
        .map(|app| evaluate_app_fit(report, app, catalog.archetypes.get(&app.archetype)))
        .collect()
}

/// Multi-application co-location plan on a single VPS (`baric fit --stack a,b,c`, `baric.stack_fit_model.v1`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StackFitReport {
    pub resource_model_id: String,
    pub requested_slugs: Vec<String>,
    pub total_instances: usize,
    pub concurrency_burst_k: usize,
    pub overall_status: FitStatus,
    /// Effective RAM ceiling in MiB (bounded by finite `cgroup.memory_max_bytes` when present).
    pub host_ram_mib: u64,
    /// Effective swap total in MiB (`0` when container RAM is hard-capped below host RAM).
    pub host_swap_mib: u64,
    /// Usable transient burst swap cushion in MiB (`min(swap, 512 MiB, 0.25 * ram)` when `zram` or verified `fdatasync <= 12ms`).
    pub usable_burst_swap_mib: u64,
    pub effective_vcpus: f32,
    pub os_and_docker_overhead_mib: u64,
    pub cumulative_idle_ram_mib: u64,
    /// Realistic concurrent peak: OS/Docker overhead + sum(idle) + top-k burst deltas.
    pub estimated_peak_ram_mib: u64,
    pub base_disk_reserve_gib: u64,
    pub total_min_disk_gib: u64,
    pub transactional_db_apps: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unverified_gates: Vec<String>,
    pub stack_warnings: Vec<String>,
    pub app_verdicts: Vec<AppFitVerdict>,
}

fn parse_stack_slug_spec(raw: &str) -> Result<(&str, usize), String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("empty app slug in combo stack".to_string());
    }
    if let Some((slug_part, count_part)) = trimmed.split_once('*') {
        let s = slug_part.trim();
        if s.is_empty() {
            return Err(format!("missing app slug before '*' in '{trimmed}'"));
        }
        let count: usize = count_part.trim().parse().map_err(|_| {
            format!(
                "invalid instance multiplicity in '{trimmed}' (expected slug*N with 1 <= N <= 16)"
            )
        })?;
        if !(1..=16).contains(&count) {
            return Err(format!(
                "instance multiplicity out of range in '{trimmed}' (expected 1..=16)"
            ));
        }
        Ok((s, count))
    } else {
        Ok((trimmed, 1))
    }
}

pub fn evaluate_combo_stack(
    report: &EvidenceReport,
    slugs: &[&str],
    catalog: &SelfHostedCatalog,
) -> Result<StackFitReport, String> {
    evaluate_combo_stack_with_concurrency(report, slugs, catalog, None)
}

pub fn evaluate_combo_stack_with_concurrency(
    report: &EvidenceReport,
    slugs: &[&str],
    catalog: &SelfHostedCatalog,
    concurrency_k_override: Option<usize>,
) -> Result<StackFitReport, String> {
    if slugs.is_empty() {
        return Err("combo stack requires at least one app slug".to_string());
    }

    let mut seen_canonical = std::collections::BTreeSet::new();
    let mut expanded_entries: Vec<&CatalogAppEntry> = Vec::new();
    let mut distinct_entries: Vec<(&CatalogAppEntry, usize)> = Vec::new();
    let mut normalized_requested = Vec::with_capacity(slugs.len());

    for &raw in slugs {
        let (slug_token, count) = parse_stack_slug_spec(raw)?;
        let entry = catalog
            .find_app(slug_token)
            .ok_or_else(|| format!("unknown catalog app slug '{slug_token}'"))?;
        if !seen_canonical.insert(entry.slug.to_ascii_lowercase()) {
            return Err(format!(
                "duplicate app slug '{}' in stack; use '{}*2' for explicit multi-instance sizing",
                entry.slug, entry.slug
            ));
        }
        if count > 1 {
            normalized_requested.push(format!("{}*{}", entry.slug, count));
        } else {
            normalized_requested.push(entry.slug.clone());
        }
        distinct_entries.push((entry, count));
        for _ in 0..count {
            expanded_entries.push(entry);
        }
    }

    let total_instances = expanded_entries.len();
    let default_k = total_instances.clamp(1, 2);
    let concurrency_burst_k = concurrency_k_override
        .unwrap_or(default_k)
        .clamp(1, total_instances.max(1));

    let cap = EffectiveCapacity::from_report(report);
    let is_isolated_container_slice =
        cap.ram_cgroup_capped || report.inventory.virt.virt_kind.is_container_virtualized();
    let os_and_docker_overhead_mib = if is_isolated_container_slice {
        128u64
    } else {
        320u64
    };
    let os_overhead_bytes = os_and_docker_overhead_mib * MIB_BYTES;

    let sum_idle_mib: u64 = expanded_entries.iter().map(|e| e.idle_ram_mib).sum();
    let mut burst_deltas_mib: Vec<u64> = expanded_entries
        .iter()
        .map(|e| e.burst_ram_mib.saturating_sub(e.idle_ram_mib))
        .collect();
    burst_deltas_mib.sort_unstable_by(|a, b| b.cmp(a));
    let top_k_burst_mib: u64 = burst_deltas_mib.into_iter().take(concurrency_burst_k).sum();

    let cumulative_idle_ram_mib = os_and_docker_overhead_mib + sum_idle_mib;
    let estimated_peak_ram_mib = cumulative_idle_ram_mib + top_k_burst_mib;
    let idle_bytes = os_overhead_bytes.saturating_add(sum_idle_mib.saturating_mul(MIB_BYTES));
    let peak_bytes = estimated_peak_ram_mib.saturating_mul(MIB_BYTES);

    let base_disk_reserve_gib = if total_instances >= 2 { 2u64 } else { 0u64 };
    let app_disk_sum_gib: u64 = expanded_entries.iter().map(|e| e.min_disk_gib).sum();
    let total_min_disk_gib = base_disk_reserve_gib + app_disk_sum_gib;
    let transactional_db_apps = expanded_entries
        .iter()
        .filter(|e| e.uses_transactional_db)
        .count();

    let host_ram_mib = cap.ram_mib;
    let host_swap_mib = cap.swap_mib;

    let mut overall_status = FitStatus::Ready;
    let mut stack_warnings = Vec::new();
    let mut unverified_gates = Vec::new();
    let mut app_verdicts = Vec::with_capacity(distinct_entries.len());

    for (e, _count) in &distinct_entries {
        let v = evaluate_app_fit(report, e, catalog.archetypes.get(&e.archetype));
        degrade(&mut overall_status, v.status);
        app_verdicts.push(v);
    }

    let tx_opt = report
        .benchmarks
        .as_ref()
        .and_then(|b| b.tx_storage.as_ref());
    let zram_present = report.inventory.memory.zram_devices_present;
    let swap_storage_fast_verified =
        zram_present || tx_opt.is_some_and(|tx| tx.fdatasync_4k.p99_ms() <= 12.0);
    let swap_storage_unmeasured = !zram_present && tx_opt.is_none();

    let max_capped_swap_bytes = cap.swap_bytes.min(512 * MIB_BYTES).min(cap.ram_bytes / 4);
    let usable_swap_bytes = if cap.swap_bytes > 0 && swap_storage_fast_verified {
        max_capped_swap_bytes
    } else {
        0
    };
    let usable_burst_swap_mib = usable_swap_bytes / MIB_BYTES;

    let recommended_vcpus = if total_instances >= 3 {
        distinct_entries
            .iter()
            .map(|(e, _)| e.min_vcpus)
            .max()
            .unwrap_or(1)
            .max(2)
    } else {
        distinct_entries
            .iter()
            .map(|(e, _)| e.min_vcpus)
            .max()
            .unwrap_or(1)
    };
    if cap.effective_vcpus <= 0.0 {
        if cap.vcpu_cgroup_capped {
            degrade(&mut overall_status, FitStatus::Incompatible);
            stack_warnings.push("Container CPU quota is 0 cores".to_string());
        } else {
            degrade(&mut overall_status, FitStatus::Conditional);
            unverified_gates.push("stack.effective_vcpus".to_string());
            stack_warnings.push(format!(
                "Effective CPU capacity unmeasured; verify >= {} vCPU",
                recommended_vcpus
            ));
        }
    } else if (cap.effective_vcpus + 1e-4) < (recommended_vcpus as f32) {
        degrade(&mut overall_status, FitStatus::Conditional);
        stack_warnings.push(format!(
            "Effective CPU allocation ({:.2} vCPU) is below stack recommendation ({} vCPU)",
            cap.effective_vcpus, recommended_vcpus
        ));
    }

    if !cap.ram_measured {
        degrade(&mut overall_status, FitStatus::Conditional);
        unverified_gates.push("stack.effective_ram".to_string());
        stack_warnings.push(
            "Effective RAM capacity unmeasured; cannot verify cumulative stack memory footprint"
                .to_string(),
        );
    } else {
        let ram_label = if cap.ram_cgroup_capped {
            "cgroup memory.max"
        } else {
            "physical RAM"
        };
        if idle_bytes > cap.ram_bytes {
            degrade(&mut overall_status, FitStatus::Incompatible);
            stack_warnings.push(format!(
                "Cumulative steady-state RAM ({} MiB incl. {} MiB OS/runtime) exceeds {} ({} MiB); swap cannot host resident working set",
                cumulative_idle_ram_mib, os_and_docker_overhead_mib, ram_label, host_ram_mib
            ));
        } else if peak_bytes > cap.ram_bytes.saturating_add(usable_swap_bytes) {
            if cap.swap_bytes == 0 {
                degrade(&mut overall_status, FitStatus::Incompatible);
                stack_warnings.push(format!(
                    "Concurrent k={} burst peak ({} MiB) exceeds {} ({} MiB) with 0 MiB swap",
                    concurrency_burst_k, estimated_peak_ram_mib, ram_label, host_ram_mib
                ));
            } else {
                if swap_storage_unmeasured
                    && peak_bytes <= cap.ram_bytes.saturating_add(max_capped_swap_bytes)
                {
                    degrade(&mut overall_status, FitStatus::Conditional);
                    unverified_gates.push("stack.swap_backing_storage".to_string());
                    stack_warnings.push(format!(
                        "Concurrent k={} burst peak ({} MiB) exceeds {} ({} MiB) and relies on unmeasured swap storage; run `baric sweep --offline` to verify 4K fdatasync <= 12ms",
                        concurrency_burst_k, estimated_peak_ram_mib, ram_label, host_ram_mib
                    ));
                } else {
                    degrade(&mut overall_status, FitStatus::Bottlenecked);
                    stack_warnings.push(format!(
                        "Concurrent k={} burst peak ({} MiB) exceeds {} ({} MiB) + usable fast-swap cushion ({} MiB)",
                        concurrency_burst_k, estimated_peak_ram_mib, ram_label, host_ram_mib, usable_burst_swap_mib
                    ));
                }
            }
        } else if 100u128 * (peak_bytes as u128) > 85u128 * (cap.ram_bytes as u128) {
            degrade(&mut overall_status, FitStatus::Conditional);
            stack_warnings.push(format!(
                "Concurrent k={} burst peak ({} MiB) consumes >85% of {} ({} MiB); maintain zram/swap headroom",
                concurrency_burst_k, estimated_peak_ram_mib, ram_label, host_ram_mib
            ));
        }
    }

    if transactional_db_apps >= 2 {
        if let Some(tx) = tx_opt {
            let fsync_ms = tx.fdatasync_4k.p99_ms();
            let verified_ruw = if tx.has_verified_ruw_overlap() {
                tx.read_p99_interference_ratio
            } else {
                None
            };
            if fsync_ms > 10.0 {
                degrade(&mut overall_status, FitStatus::Bottlenecked);
                stack_warnings.push(format!(
                    "{} co-located transactional DB workloads contend on 4K fdatasync p99={:.2}ms (>10.0ms multi-WAL ceiling)",
                    transactional_db_apps, fsync_ms
                ));
            }
            if let Some(ruw) = verified_ruw {
                if ruw >= 4.0 {
                    degrade(&mut overall_status, FitStatus::Bottlenecked);
                    stack_warnings.push(format!(
                        "{} co-located transactional DB workloads face {:.1}x Read-under-Write tail amplification (>=4.0x multi-WAL ceiling)",
                        transactional_db_apps, ruw
                    ));
                }
            } else if tx.ruw_audit.is_some() || tx.read_under_write_4k_qd1.is_some() {
                degrade(&mut overall_status, FitStatus::Conditional);
                unverified_gates.push("stack.colocated_ruw_overlap".to_string());
                stack_warnings.push(format!(
                    "{} co-located transactional DB workloads lack verified Read-under-Write overlap evidence",
                    transactional_db_apps
                ));
            } else {
                unverified_gates.push("historical.pre_ruw_tx_storage".to_string());
            }
        } else {
            degrade(&mut overall_status, FitStatus::Conditional);
            unverified_gates.push("stack.colocated_tx_storage".to_string());
            stack_warnings.push(format!(
                "{} co-located transactional DB workloads lack 4K fdatasync & RuW benchmark evidence; run `baric sweep --offline`",
                transactional_db_apps
            ));
        }
    }

    let required_disk_bytes = total_min_disk_gib.saturating_mul(GIB_BYTES);
    let yabs_total_disk_bytes = report.yabs_compat.as_ref().and_then(|y| y.disk_total_bytes);
    match max_measured_avail_disk_bytes(report) {
        Some(avail_bytes) => {
            if avail_bytes < required_disk_bytes {
                degrade(&mut overall_status, FitStatus::Incompatible);
                stack_warnings.push(format!(
                    "Combined minimum disk footprint ({} GiB incl. {} GiB image/log reserve) exceeds free disk ({})",
                    total_min_disk_gib,
                    base_disk_reserve_gib,
                    format_avail_gib_below(avail_bytes, total_min_disk_gib)
                ));
            }
        }
        None if yabs_total_disk_bytes.is_some_and(|tot| tot < required_disk_bytes) => {
            let tot = yabs_total_disk_bytes.unwrap_or(0);
            degrade(&mut overall_status, FitStatus::Incompatible);
            stack_warnings.push(format!(
                "Combined minimum disk footprint ({} GiB) exceeds YABS total disk ({})",
                total_min_disk_gib,
                format_avail_gib_below(tot, total_min_disk_gib)
            ));
        }
        None if required_disk_bytes > 0 => {
            degrade(&mut overall_status, FitStatus::Conditional);
            unverified_gates.push("stack.persistent_disk_capacity".to_string());
            stack_warnings.push(format!(
                "Available disk capacity unmeasured; stack requires >= {} GiB free",
                total_min_disk_gib
            ));
        }
        None => {}
    }

    Ok(StackFitReport {
        resource_model_id: STACK_FIT_MODEL_V1.to_string(),
        requested_slugs: normalized_requested,
        total_instances,
        concurrency_burst_k,
        overall_status,
        host_ram_mib,
        host_swap_mib,
        usable_burst_swap_mib,
        effective_vcpus: cap.effective_vcpus,
        os_and_docker_overhead_mib,
        cumulative_idle_ram_mib,
        estimated_peak_ram_mib,
        base_disk_reserve_gib,
        total_min_disk_gib,
        transactional_db_apps,
        unverified_gates,
        stack_warnings,
        app_verdicts,
    })
}

/// Active micro-benchmark / workload proxy verification posture (`F13`).
/// Strictly separate from static resource model (`FitStatus`) and passive/active `CapabilityGateStatus`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkloadVerificationStatus {
    /// Active workload proxy micro-benchmark executed and met baseline latency/throughput thresholds.
    ProxyVerified,
    /// Active workload proxy micro-benchmark executed and revealed a bottleneck or degradation.
    ProxyDegraded,
    /// Active workload proxy has not been executed (e.g. passive-only run or skipped by Idle Guard).
    Unmeasured,
}

impl WorkloadVerificationStatus {
    #[must_use]
    pub const fn as_badge(self) -> &'static str {
        match self {
            Self::ProxyVerified => "PROXY_VERIFIED",
            Self::ProxyDegraded => "PROXY_DEGRADED",
            Self::Unmeasured => "UNMEASURED",
        }
    }
}

/// Three-axis single-pillar readiness assessment (`F13`) preventing silent conflation of
/// static resource fit (`fit`), measured capability prerequisites (`capability_gate`), and
/// active workload proxy execution (`workload_verified`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PillarReadinessV1 {
    pub pillar_id: String,
    pub label: String,
    /// Static/catalog resource fit (`None` when catalog is unavailable — never defaulted to `Ready`).
    pub resource_fit: Option<FitStatus>,
    pub capability_gate: crate::CapabilityGateStatus,
    pub workload_verified: WorkloadVerificationStatus,
    pub rationale: String,
}

impl PillarReadinessV1 {
    /// Conservative headline badge: never claims `"READY"` when required capability gates or
    /// active workload proxies were unmeasured (e.g. skipped by Idle Guard) or when catalog fit is missing,
    /// while still surfacing observed static risks (`BLOCKED` / `INCOMPATIBLE` / `DEGRADED`).
    #[must_use]
    pub fn headline_badge(&self) -> &'static str {
        use crate::CapabilityGateStatus as Gate;
        if self.capability_gate == Gate::Blocked {
            return "BLOCKED";
        }
        if self.resource_fit == Some(FitStatus::Incompatible) {
            return "INCOMPATIBLE";
        }
        if self.resource_fit == Some(FitStatus::Bottlenecked)
            || self.workload_verified == WorkloadVerificationStatus::ProxyDegraded
        {
            return "BOTTLENECKED";
        }
        if self.capability_gate == Gate::Degraded {
            return "DEGRADED";
        }
        if self.capability_gate == Gate::Unmeasured
            || (self.pillar_id != "ai_cli"
                && self.workload_verified == WorkloadVerificationStatus::Unmeasured)
            || self.resource_fit.is_none()
        {
            return "UNMEASURED";
        }
        if self.resource_fit == Some(FitStatus::Conditional) {
            return "CONDITIONAL";
        }
        "READY"
    }
}

/// Unified 4-pillar readiness report computed in `baric-core` (`F13`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FourPillarReadinessReportV1 {
    pub sweep_state: Option<crate::SweepExecutionStateV1>,
    pub ai_cli: PillarReadinessV1,
    pub dev_hmr: PillarReadinessV1,
    pub edge_h3: PillarReadinessV1,
    pub tx_db: PillarReadinessV1,
}

impl FourPillarReadinessReportV1 {
    #[must_use]
    pub fn summary_line(&self) -> String {
        format!(
            "AI-CLI={} · Dev/HMR={} · Edge/H3={} · Tx-DB={}",
            self.ai_cli.headline_badge(),
            self.dev_hmr.headline_badge(),
            self.edge_h3.headline_badge(),
            self.tx_db.headline_badge(),
        )
    }
}

/// Evaluates all 4 canonical Baric pillars (`AI-CLI`, `Dev/HMR`, `Edge/H3`, `Tx-DB`) in `baric-core`
/// with explicit separation between resource fit, capability gates, and active workload proxies (`F13`).
#[must_use]
pub fn evaluate_four_pillar_readiness(
    report: &EvidenceReport,
    catalog: Option<&SelfHostedCatalog>,
) -> FourPillarReadinessReportV1 {
    use crate::CapabilityGateStatus as Gate;
    let bb = report
        .benchmarks
        .as_ref()
        .and_then(|b| b.baricbench.clone())
        .unwrap_or_else(|| {
            let eval_tel = report
                .benchmarks
                .as_ref()
                .and_then(|s| s.telemetry_during_sweep.as_ref())
                .unwrap_or(&report.telemetry);
            crate::evaluate_baricbench_26(&report.inventory, eval_tel, report.benchmarks.as_ref())
        });
    let gate_for = |track: &str| -> (Gate, String) {
        bb.capability_gates
            .iter()
            .find(|g| g.track == track)
            .map(|g| (g.status, g.summary.clone()))
            .unwrap_or((Gate::Unmeasured, "gate not evaluated".to_string()))
    };

    let verdicts = catalog.map(|c| evaluate_full_catalog(report, c));
    let slug_fit = |slug: &str| -> Option<FitStatus> {
        verdicts
            .as_ref()
            .and_then(|vs| vs.iter().find(|v| v.slug == slug).map(|v| v.status))
    };

    let cap = EffectiveCapacity::from_report(report);
    let suite = report.benchmarks.as_ref();
    let sweep_state = suite.map(crate::BenchmarkSuiteResult::resolved_execution_state);

    // 1. AI-CLI (`track_a`)
    let (gate_a, sum_a) = gate_for("track_a");
    let ai_fit = slug_fit("coding-agent-devbox").or_else(|| {
        if !cap.ram_measured {
            None
        } else if report.inventory.virt.virt_kind == crate::VirtKind::OpenVz || cap.ram_mib < 512 {
            Some(FitStatus::Incompatible)
        } else if cap.ram_mib >= 1536 {
            Some(FitStatus::Ready)
        } else {
            Some(FitStatus::Conditional)
        }
    });
    let ai_workload = match suite.and_then(|s| s.wdl_compute.as_ref()) {
        Some(_) => WorkloadVerificationStatus::ProxyVerified,
        None => WorkloadVerificationStatus::Unmeasured,
    };

    // 2. Dev/HMR (`track_b`) — requires active `vfs_meta` & `bundler_burst` proxy verification!
    let (gate_b, sum_b) = gate_for("track_b");
    let dev_fit = if !cap.ram_measured {
        None
    } else if cap.ram_mib < 1024 && !cap.has_swap_cushion {
        Some(FitStatus::Incompatible)
    } else if cap.ram_mib >= 2560 && cap.effective_vcpus + 0.05 >= 2.0 {
        Some(FitStatus::Ready)
    } else {
        Some(FitStatus::Conditional)
    };
    let dev_workload = match (
        suite.and_then(|s| s.vfs_meta.as_ref()),
        suite.and_then(|s| s.bundler_burst.as_ref()),
    ) {
        (Some(vfs), Some(bb_b)) => {
            if vfs.stat_lat.p99_us > 1_500
                || vfs.metadata_ops_per_sec < 1_200.0
                || (bb_b.barrier_amplification_ratio >= 3.5 && bb_b.barrier_round.p99_us >= 25_000)
            {
                WorkloadVerificationStatus::ProxyDegraded
            } else {
                WorkloadVerificationStatus::ProxyVerified
            }
        }
        _ => WorkloadVerificationStatus::Unmeasured,
    };

    // 3. Edge/H3 (`track_c`) — never defaults to `READY` when catalog is missing!
    let (gate_c, sum_c) = gate_for("track_c");
    let edge_fit = slug_fit("caddy");
    let edge_workload = match suite.and_then(|s| s.edge_tls_static.as_ref()) {
        Some(e) => {
            if e.sendfile_mib_s < 150.0 || e.x25519_handshakes_per_sec < 600.0 {
                WorkloadVerificationStatus::ProxyDegraded
            } else {
                WorkloadVerificationStatus::ProxyVerified
            }
        }
        None => WorkloadVerificationStatus::Unmeasured,
    };

    // 4. Tx-DB (`track_d`) — never defaults when catalog is missing; requires active `tx_storage`!
    let (gate_d, sum_d) = gate_for("track_d");
    let db_fit = slug_fit("postgresql");
    let db_workload = match suite.and_then(|s| s.tx_storage.as_ref()) {
        Some(tx) if tx.fdatasync_4k.samples > 0 => {
            if tx.fdatasync_4k.p99_ms() >= 25.0
                || tx.read_p99_interference_ratio.is_some_and(|r| r >= 5.0)
            {
                WorkloadVerificationStatus::ProxyDegraded
            } else {
                WorkloadVerificationStatus::ProxyVerified
            }
        }
        _ => WorkloadVerificationStatus::Unmeasured,
    };

    FourPillarReadinessReportV1 {
        sweep_state,
        ai_cli: PillarReadinessV1 {
            pillar_id: "ai_cli".to_string(),
            label: "AI-CLI".to_string(),
            resource_fit: ai_fit,
            capability_gate: gate_a,
            workload_verified: ai_workload,
            rationale: sum_a,
        },
        dev_hmr: PillarReadinessV1 {
            pillar_id: "dev_hmr".to_string(),
            label: "Dev/HMR".to_string(),
            resource_fit: dev_fit,
            capability_gate: gate_b,
            workload_verified: dev_workload,
            rationale: sum_b,
        },
        edge_h3: PillarReadinessV1 {
            pillar_id: "edge_h3".to_string(),
            label: "Edge/H3".to_string(),
            resource_fit: edge_fit,
            capability_gate: gate_c,
            workload_verified: edge_workload,
            rationale: sum_c,
        },
        tx_db: PillarReadinessV1 {
            pillar_id: "tx_db".to_string(),
            label: "Tx-DB".to_string(),
            resource_fit: db_fit,
            capability_gate: gate_d,
            workload_verified: db_workload,
            rationale: sum_d,
        },
    }
}
