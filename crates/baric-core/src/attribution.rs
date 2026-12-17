use crate::inventory::UserNsPosture;
use crate::{DirectIoMode, EvidenceReport};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FindingSeverity {
    Info,
    Notice,
    Warning,
    Critical,
}

impl FindingSeverity {
    pub fn as_otel_severity(&self) -> (u8, &'static str) {
        match self {
            Self::Info => (9, "INFO"),
            Self::Notice => (10, "INFO2"),
            Self::Warning => (13, "WARN"),
            Self::Critical => (17, "ERROR"),
        }
    }
}

/// Deterministic, replayable diagnostic finding stamped with a stable `rule_id`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Finding {
    pub rule_id: String,
    pub severity: FindingSeverity,
    pub scope: String,
    pub title: String,
    pub observed_evidence: Vec<String>,
    pub missing_evidence: Vec<String>,
    pub reversible_next_step: String,
}

impl Finding {
    /// Deterministic deduplication key `(rule_id, scope, target_discriminator)` shared across
    /// bundle synthesis, replay, `report.v1` projection, and OTLP export (`F01`).
    #[must_use]
    pub fn dedup_key(&self) -> (String, String, String) {
        let target_disc = match self.rule_id.as_str() {
            "ATTR-STORAGE-NETFS-DB-HAZARD" => self
                .observed_evidence
                .first()
                .cloned()
                .unwrap_or_else(|| self.title.clone()),
            "ATTR-NET-AI-DUALSTACK-SPLIT" => self
                .observed_evidence
                .first()
                .and_then(|s| s.split_once(':').map(|(lhs, _)| lhs.trim().to_string()))
                .unwrap_or_else(|| self.title.clone()),
            _ => String::new(),
        };
        (self.rule_id.clone(), self.scope.clone(), target_disc)
    }
}

/// Merge `incoming` findings into `target` idempotently using [`Finding::dedup_key`].
pub fn merge_findings_dedup(
    target: &mut Vec<Finding>,
    incoming: impl IntoIterator<Item = Finding>,
) {
    for item in incoming {
        let key = item.dedup_key();
        if !target.iter().any(|existing| existing.dedup_key() == key) {
            target.push(item);
        }
    }
}

/// Pure, deterministic attribution engine. Given any live or saved `EvidenceReport`,
/// `evaluate_evidence` produces the exact same `Finding` list (`baric replay`).
/// Strictly preserves `TriState` semantics: unavailable telemetry is recorded in
/// `missing_evidence` and never fabricated as `0.0` in `observed_evidence`.
pub fn evaluate_evidence(report: &EvidenceReport) -> Vec<Finding> {
    let mut findings = Vec::new();
    let inv = &report.inventory;
    let tel = &report.telemetry;

    let cpu_psi_pct = tel.psi.cpu_some.as_observed().map(|m| m.effective_pct());
    let io_psi_full_pct = tel.psi.io_full.as_observed().map(|m| m.effective_pct());
    let mem_psi_full_pct = tel.psi.mem_full.as_observed().map(|m| m.effective_pct());
    let steal_pct = tel.cpu_thermal.cpu_steal_pct.as_observed().copied();
    let cg_throttled_pct = tel.cgroup.cpu_throttled_pct.as_observed().copied();

    // 1. Local cgroup CPU quota throttling vs host hypervisor steal
    if let Some(throt) = cg_throttled_pct
        && throt >= 5.0
    {
        let mut observed = Vec::new();
        let mut missing = Vec::new();
        let quota_desc = match tel.cgroup.cpu_quota_cores.as_observed() {
            Some(Some(cores)) => format!("cpu.max={cores:.2} cores"),
            Some(None) => match tel.cgroup.effective_ancestor_cpu_quota_cores {
                Some(anc) => format!("cpu.max=unlimited (ancestor slice cpu.max={anc:.2} cores)"),
                None => "cpu.max=unlimited (parent slice throttled)".to_string(),
            },
            None => {
                if let Some(r) = tel.cgroup.cpu_quota_cores.missing_reason() {
                    missing.push(format!("cgroup.cpu_quota_cores: {r}"));
                }
                "cpu.max unreadable".to_string()
            }
        };
        observed.push(format!(
            "cgroup '{}' throttled {:.1}% of periods ({})",
            tel.cgroup.cgroup_path, throt, quota_desc
        ));
        if let Some(psi) = cpu_psi_pct {
            observed.push(format!("CPU PSI some={psi:.1}%"));
        } else if let Some(r) = tel.psi.cpu_some.missing_reason() {
            missing.push(format!("psi.cpu_some: {r}"));
        }

        findings.push(Finding {
            rule_id: "ATTR-CGROUP-CPU-QUOTA".to_string(),
            severity: if throt >= 20.0 {
                FindingSeverity::Critical
            } else {
                FindingSeverity::Warning
            },
            scope: "container_cgroup".to_string(),
            title: "Local cgroup CPU quota throttling detected (not host overselling)".to_string(),
            observed_evidence: observed,
            missing_evidence: missing,
            reversible_next_step: "Raise container/slice CPU quota (e.g. `--cpus` / `CPUQuota=`) or lower concurrent build/worker threads to eliminate cgroup CFS throttling.".to_string(),
        });
    }

    // 2. Shared hypervisor vCPU scheduling contention (CPU steal without confirmed local throttling)
    if inv.virt.virt_kind.is_shared_virtualized() {
        let confirmed_locally_throttled = matches!(cg_throttled_pct, Some(t) if t >= 2.0);
        if let Some(st) = steal_pct
            && st >= 10.0
            && !confirmed_locally_throttled
        {
            let mut observed = vec![format!(
                "virt_kind={} with cpu_steal={:.1}%",
                inv.virt.virt_kind.as_str(),
                st
            )];
            let mut missing = Vec::new();

            match cg_throttled_pct {
                Some(cg) => observed.push(format!("local cgroup throttling={cg:.1}%")),
                None => {
                    let reason = tel
                        .cgroup
                        .cpu_throttled_pct
                        .missing_reason()
                        .unwrap_or("unavailable");
                    missing.push(format!(
                        "cgroup.cpu_throttled_pct: {reason} (local cgroup quota absence unverified)"
                    ));
                }
            }

            match cpu_psi_pct {
                Some(psi) => observed.push(format!("CPU PSI some={psi:.1}%")),
                None => {
                    let reason = tel.psi.cpu_some.missing_reason().unwrap_or("unavailable");
                    missing.push(format!("psi.cpu_some: {reason}"));
                }
            }

            findings.push(Finding {
                rule_id: "ATTR-HYPERVISOR-CPU-STEAL".to_string(),
                severity: if st >= 25.0 {
                    FindingSeverity::Critical
                } else {
                    FindingSeverity::Warning
                },
                scope: "hypervisor_cpu".to_string(),
                title: "Hypervisor vCPU scheduling wait (CPU steal) observed".to_string(),
                observed_evidence: observed,
                missing_evidence: missing,
                reversible_next_step: "Run `baric watch` across off-peak baseline and two 20:00–23:30 prime-time windows to quantify hypervisor `%st` distribution, cap latency-sensitive worker concurrency, or schedule batch jobs off peak.".to_string(),
            });
        }
    }

    // 3. Dedicated / VDS thermal or frequency downclocking
    if inv.virt.virt_kind.is_dedicated_class() {
        let busy_demand =
            matches!(tel.cpu_thermal.cpu_busy_pct.as_observed(), Some(&b) if b >= 40.0);
        let load_demand = matches!(
            tel.cpu_thermal.loadavg_1m.as_observed(),
            Some(&l1) if l1 >= (inv.cpu.logical_cores.max(1) as f32) * 0.5
        );
        let thermal_events = tel
            .cpu_thermal
            .thermal_throttle_events
            .as_observed()
            .copied()
            .filter(|&e| e > 0);
        let cpu_decay = report
            .benchmarks
            .as_ref()
            .and_then(|b| b.sustained_burst.as_ref())
            .filter(|s| s.cpu_retention_ratio < 0.75);

        let has_demand_or_throttle =
            busy_demand || load_demand || thermal_events.is_some() || cpu_decay.is_some();
        let freq_low = if has_demand_or_throttle {
            tel.cpu_thermal
                .freq_ratio_pct
                .as_observed()
                .copied()
                .filter(|&r| r > 0.0 && r < 70.0)
        } else {
            None
        };

        if freq_low.is_some() || thermal_events.is_some() || cpu_decay.is_some() {
            let mut ev = vec![format!("virt_kind={}", inv.virt.virt_kind.as_str())];
            let mut missing = Vec::new();
            if let Some(r) = freq_low {
                ev.push(format!(
                    "scaling_cur_freq at {:.1}% of max clock under demand",
                    r
                ));
            } else if let Some(r) = tel.cpu_thermal.freq_ratio_pct.missing_reason() {
                missing.push(format!("cpu_thermal.freq_ratio_pct: {r}"));
            }
            if let Some(b) = tel
                .cpu_thermal
                .cpu_busy_pct
                .as_observed()
                .filter(|&&b| b >= 40.0)
            {
                ev.push(format!("cpu_busy={b:.1}%"));
            }
            if let Some(t) = thermal_events {
                ev.push(format!("kernel thermal_throttle_events={t}"));
            } else if let Some(r) = tel.cpu_thermal.thermal_throttle_events.missing_reason() {
                missing.push(format!("cpu_thermal.thermal_throttle_events: {r}"));
            }
            if let Some(d) = cpu_decay {
                ev.push(format!(
                    "sustained CPU retention ratio={:.2}",
                    d.cpu_retention_ratio
                ));
            }
            findings.push(Finding {
                rule_id: "ATTR-DEDICATED-FREQ-THERMAL".to_string(),
                severity: FindingSeverity::Warning,
                scope: "dedicated_cpu_thermal".to_string(),
                title: "Dedicated/VDS clock downscaling under load or thermal throttling detected".to_string(),
                observed_evidence: ev,
                missing_evidence: missing,
                reversible_next_step: "Inspect `scaling_governor` (switch `powersave` -> `performance` if unintended) or request datacenter chassis cooling/PSU check.".to_string(),
            });
        }
    }

    // 4. Local cgroup memory limit squeeze (`memory.events.local`, separating window delta from historical counter — F17)
    let mem_high_opt = tel.cgroup.memory_high_events_local.as_observed().copied();
    let mem_oom_opt = tel.cgroup.memory_oom_kill_local.as_observed().copied();
    let oom_delta = tel.cgroup.memory_oom_kill_window_delta;
    let high_delta = tel.cgroup.memory_high_events_window_delta;
    let active_oom_in_window = matches!(oom_delta, Some(d) if d > 0);
    let historical_oom_only = matches!((mem_oom_opt, oom_delta), (Some(k), Some(0)) if k > 0);
    let unverified_delta_oom = matches!((mem_oom_opt, oom_delta), (Some(k), None) if k > 0);
    let high_active = high_delta.is_none_or(|d| d > 0);
    let high_triggered = matches!((mem_high_opt, mem_psi_full_pct), (Some(h), Some(p)) if h > 0 && high_active && p >= 2.0);

    if active_oom_in_window || historical_oom_only || unverified_delta_oom || high_triggered {
        let mut observed = Vec::new();
        let mut missing = Vec::new();
        if let Some(h) = mem_high_opt {
            if let Some(hd) = high_delta {
                observed.push(format!("memory.events.local high={h} (window_delta=+{hd})"));
            } else {
                observed.push(format!("memory.events.local high={h}"));
            }
        } else if let Some(r) = tel.cgroup.memory_high_events_local.missing_reason() {
            missing.push(format!("cgroup.memory_high_events_local: {r}"));
        }
        if let Some(k) = mem_oom_opt {
            match oom_delta {
                Some(d) => observed.push(format!(
                    "memory.events.local cumulative_oom_kill={k} (window_delta=+{d})"
                )),
                None => {
                    observed.push(format!("memory.events.local cumulative_oom_kill={k}"));
                    missing.push(
                        "cgroup.memory_oom_kill_window_delta: unverified (single snapshot or cgroup/boot reset)"
                            .to_string(),
                    );
                }
            }
        } else if let Some(r) = tel.cgroup.memory_oom_kill_local.missing_reason() {
            missing.push(format!("cgroup.memory_oom_kill_local: {r}"));
        }
        if let Some(p) = mem_psi_full_pct {
            observed.push(format!("Memory PSI full={p:.1}%"));
        } else if let Some(r) = tel.psi.mem_full.missing_reason() {
            missing.push(format!("psi.mem_full: {r}"));
        }
        let (severity, title) = if active_oom_in_window {
            (
                FindingSeverity::Critical,
                "New local cgroup OOM kill observed during sample window".to_string(),
            )
        } else if high_triggered || unverified_delta_oom {
            (
                FindingSeverity::Warning,
                if unverified_delta_oom && !high_triggered {
                    "Cumulative local cgroup OOM counter > 0 (occurrence window unverified)"
                        .to_string()
                } else {
                    "Local cgroup memory limit reclaim pressure detected".to_string()
                },
            )
        } else {
            (
                FindingSeverity::Notice,
                "Historical cumulative cgroup OOM counter > 0 (0 new OOM kills in sample window)"
                    .to_string(),
            )
        };
        findings.push(Finding {
            rule_id: "ATTR-MEM-LOCAL-LIMIT".to_string(),
            severity,
            scope: "container_memory".to_string(),
            title,
            observed_evidence: observed,
            missing_evidence: missing,
            reversible_next_step: "Increase container `mem_limit` / `MemoryHigh` or cap worker pool concurrency (e.g. Immich ML / Node `--max-old-space-size`).".to_string(),
        });
    }

    // 5. Hypervisor balloon reclaim or zero-swap low-memory OOM exposure
    if let Some(&balloon_mib) = tel.balloon.net_ballooned_mib.as_observed()
        && balloon_mib >= 128
    {
        findings.push(Finding {
            rule_id: "ATTR-MEM-BALLOON-RECLAIM".to_string(),
            severity: FindingSeverity::Warning,
            scope: "hypervisor_memory".to_string(),
            title: "Active virtio_balloon memory reclamation observed".to_string(),
            observed_evidence: vec![format!("net_ballooned_mib={balloon_mib} MiB reclaimed by host")],
            missing_evidence: vec![],
            reversible_next_step: "Monitor `MemTotal` and `allocstall` during peak hours; avoid sizing JVM/Postgres `shared_buffers` near 100% of nominal plan RAM.".to_string(),
        });
    } else {
        let host_mem_kib = inv
            .memory
            .mem_total_kib
            .as_observed()
            .copied()
            .filter(|&k| k > 0);
        let cg_mem_kib = tel
            .cgroup
            .resolved_effective_memory_max_bytes()
            .map(|b| b / 1024)
            .filter(|&k| k > 0);
        let (eff_mem_kib, cg_capped) = match (host_mem_kib, cg_mem_kib) {
            (Some(hk), Some(ck)) => (Some(hk.min(ck)), ck < hk),
            (Some(hk), None) => (Some(hk), false),
            (None, Some(ck)) => (Some(ck), true),
            (None, None) => (None, false),
        };
        let no_swap_cushion = if cg_capped {
            true
        } else {
            inv.memory.swap_total_kib.as_observed() == Some(&0) && !inv.memory.zram_devices_present
        };
        if let Some(eff_kib) = eff_mem_kib
            && eff_kib <= 2 * 1024 * 1024
            && no_swap_cushion
        {
            let ev_line = if cg_capped {
                format!(
                    "effective_cgroup_memory_max={} MiB (hard container ceiling without swap cushion)",
                    eff_kib / 1024
                )
            } else {
                format!("mem_total={} MiB, swap_total=0, zram=false", eff_kib / 1024)
            };
            findings.push(Finding {
                rule_id: "ATTR-MEM-NO-SWAP-GUARD".to_string(),
                severity: FindingSeverity::Notice,
                scope: if cg_capped {
                    "container_memory".to_string()
                } else {
                    "host_memory".to_string()
                },
                title: if cg_capped {
                    "Low-RAM container slice (<= 2 GiB cgroup memory.max) running without swap headroom"
                        .to_string()
                } else {
                    "Low-RAM host (<= 2 GiB) running without swap or zram cushion".to_string()
                },
                observed_evidence: vec![ev_line],
                missing_evidence: vec![],
                reversible_next_step: if cg_capped {
                    "Raise container/slice `memory.max` above 2 GiB or cap concurrent build/ML workers to avoid immediate cgroup OOM kills."
                        .to_string()
                } else {
                    "Enable `zram-tools` or allocate a 1–2 GiB swapfile to prevent burst OOM kills during `docker compose pull` or OCR/build spikes."
                        .to_string()
                },
            });
        }
    }

    // 6. Database-unsafe network/FUSE filesystem hazard
    for m in crate::inventory::StorageMountInfo::db_backing_netfs_mounts(&inv.mounts) {
        findings.push(Finding {
            rule_id: "ATTR-STORAGE-NETFS-DB-HAZARD".to_string(),
            severity: FindingSeverity::Critical,
            scope: "storage_filesystem".to_string(),
            title: format!(
                "Network/FUSE filesystem '{}' backs persistent DB storage at '{}'",
                m.fs_type, m.mount_point
            ),
            observed_evidence: vec![format!(
                "mount={} fs_type={} device={}",
                m.mount_point, m.fs_type, m.device
            )],
            missing_evidence: vec![],
            reversible_next_step: "Keep media blobs on network mounts if needed, but bind-mount SQLite WAL and PostgreSQL `PGDATA` strictly onto local ext4/xfs SSD storage.".to_string(),
        });
    }
    for m in crate::inventory::StorageMountInfo::secondary_data_netfs_mounts(&inv.mounts) {
        findings.push(Finding {
            rule_id: "ATTR-STORAGE-NETFS-DB-HAZARD".to_string(),
            severity: FindingSeverity::Warning,
            scope: "storage_filesystem".to_string(),
            title: format!(
                "Secondary data mount '{}' uses network/FUSE filesystem '{}' (keep DB state on local /var/lib)",
                m.mount_point, m.fs_type
            ),
            observed_evidence: vec![format!(
                "mount={} fs_type={} device={}",
                m.mount_point, m.fs_type, m.device
            )],
            missing_evidence: vec![],
            reversible_next_step: "Store media/archive files on this mount if desired, and keep transactional SQLite/PostgreSQL directories on local block storage.".to_string(),
        });
    }

    // 7a. Current-snapshot kernel I/O stall pressure (`ATTR-IO-PRESSURE-FULL`, F02):
    //     Evaluated strictly from current `report.telemetry` without attributing causal blame to
    //     an earlier `tx_storage` sweep captured at a different timestamp.
    if let Some(io_psi) = io_psi_full_pct
        && io_psi >= 10.0
    {
        let mut observed = vec![format!("current I/O PSI full={io_psi:.1}%")];
        if let Some(io_some) = tel.psi.io_some.as_observed().map(|m| m.effective_pct()) {
            observed.push(format!("current I/O PSI some={io_some:.1}%"));
        }
        findings.push(Finding {
            rule_id: "ATTR-IO-PRESSURE-FULL".to_string(),
            severity: if io_psi >= 25.0 {
                FindingSeverity::Critical
            } else {
                FindingSeverity::Warning
            },
            scope: "host_io_pressure".to_string(),
            title: "Elevated current kernel I/O stall pressure (PSI io.full)".to_string(),
            observed_evidence: observed,
            missing_evidence: vec![],
            reversible_next_step: "Inspect active block-device queue depth (`iostat -xz 1` / `iotop`) or run `baric watch --with-sweep` across prime-time windows to distinguish guest bursts from host storage contention.".to_string(),
        });
    }

    // 7. Transactional 4K fdatasync tail latency, Read-under-Write interference & Track B VFS/Bundler checks
    if let Some(suite) = report.benchmarks.as_ref()
        && let Some(tx) = suite.tx_storage.as_ref()
    {
        // F02: Use sweep-aligned telemetry (`telemetry_during_sweep`) when available; if the report's
        // top-level telemetry was captured at a later timestamp without `telemetry_during_sweep`, never
        // splice the later PSI onto the earlier sweep!
        let telemetry_temporally_aligned = suite.telemetry_during_sweep.is_some()
            || suite
                .captured_at_unix
                .is_none_or(|ts| ts == report.generated_at_unix);
        let sweep_io_psi_opt = if let Some(st) = &suite.telemetry_during_sweep {
            st.psi.io_full.as_observed().map(|m| m.effective_pct())
        } else if telemetry_temporally_aligned {
            io_psi_full_pct
        } else {
            None
        };

        let p99_ms = tx.fdatasync_4k.p99_ms();
        // F02: Trigger ATTR-STORAGE-FSYNC-TAIL strictly on measured `p99_ms >= 25.0`!
        if p99_ms >= 25.0 {
            let mut observed = vec![format!(
                "4K fdatasync p50={:.2}ms, p99={:.2}ms ({:.0} sync writes/s)",
                tx.fdatasync_4k.p50_us as f32 / 1000.0,
                p99_ms,
                tx.sync_writes_per_sec
            )];
            let mut missing = Vec::new();
            if let Some(io_psi) = sweep_io_psi_opt {
                observed.push(format!("sweep-window I/O PSI full={io_psi:.1}%"));
            } else if !telemetry_temporally_aligned {
                missing.push(
                    "sweep_telemetry.psi.io_full: report telemetry captured at a different timestamp"
                        .to_string(),
                );
            } else if let Some(r) = tel.psi.io_full.missing_reason() {
                missing.push(format!("psi.io_full: {r}"));
            }

            findings.push(Finding {
                rule_id: "ATTR-STORAGE-FSYNC-TAIL".to_string(),
                severity: if p99_ms >= 60.0 {
                    FindingSeverity::Critical
                } else {
                    FindingSeverity::Warning
                },
                scope: "storage_io".to_string(),
                title: "Elevated 4K fdatasync transactional write tail latency".to_string(),
                observed_evidence: observed,
                missing_evidence: missing,
                reversible_next_step: "Avoid write-heavy ClickHouse/GitLab runners on this disk; for SQLite/Postgres enable WAL batching (`synchronous_commit=off` for non-financial telemetry).".to_string(),
            });
        }

        let ruw_overlap_verified = tx.has_verified_ruw_overlap();
        if ruw_overlap_verified
            && let (Some(ruw), Some(ratio)) = (
                tx.read_under_write_4k_qd1
                    .as_ref()
                    .filter(|r| r.samples > 0),
                tx.read_p99_interference_ratio,
            )
        {
            let ruw_p99_ms = ruw.p99_ms();
            if ratio >= 5.0 && ruw_p99_ms >= 15.0 {
                let io_mode_tag = match &tx.read_io_mode {
                    DirectIoMode::ODirect => "O_DIRECT",
                    DirectIoMode::PageCacheFallback { .. } => "page_cache_fallback",
                };
                let mut observed = vec![format!(
                    "4K QD1 read ({io_mode_tag}) idle p99={:.2}ms -> under-write p99={:.2}ms ({ratio:.1}x tail amplification)",
                    tx.rand_read_4k_qd1.p99_ms(),
                    ruw_p99_ms,
                )];
                let mut missing = Vec::new();
                if let Some(io_psi) = sweep_io_psi_opt {
                    observed.push(format!("sweep-window I/O PSI full={io_psi:.1}%"));
                } else if !telemetry_temporally_aligned {
                    missing.push(
                        "sweep_telemetry.psi.io_full: report telemetry captured at a different timestamp"
                            .to_string(),
                    );
                } else if let Some(r) = tel.psi.io_full.missing_reason() {
                    missing.push(format!("psi.io_full: {r}"));
                }

                findings.push(Finding {
                    rule_id: "ATTR-STORAGE-WRITE-INTERFERENCE".to_string(),
                    severity: if ruw_p99_ms >= 50.0 || ratio >= 15.0 {
                        FindingSeverity::Critical
                    } else {
                        FindingSeverity::Warning
                    },
                    scope: "storage_io_isolation".to_string(),
                    title: "Severe 4K random-read tail latency amplification under concurrent synchronous writes".to_string(),
                    observed_evidence: observed,
                    missing_evidence: missing,
                    reversible_next_step: "Enable cgroup v2 `io.cost.qos` / `io.latency` protection for foreground DB/web services or cap background backup/compaction sync frequency.".to_string(),
                });
            }
        }
    }

    // 7b. Track B: VFS small-file metadata storm & multi-core futex barrier attribution
    if let Some(suite) = report.benchmarks.as_ref() {
        if let Some(vfs) = &suite.vfs_meta
            && (vfs.stat_lat.p99_us >= 2_000 || vfs.metadata_ops_per_sec < 1_500.0)
        {
            let mut observed = vec![format!(
                "vfs_meta ({} files across {} dirs): {:.0} meta ops/s, fstatat p99={:.2}ms, create p99={:.2}ms",
                vfs.file_count,
                vfs.dir_count,
                vfs.metadata_ops_per_sec,
                vfs.stat_lat.p99_ms(),
                vfs.create_lat.p99_ms(),
            )];
            if let Some(fs_tag) = &vfs.backing_fs_type {
                observed.push(format!("backing_fs={fs_tag}"));
            }
            if let Some(seq_mib) = suite
                .tx_storage
                .as_ref()
                .and_then(|tx| tx.qos_ceiling.as_ref())
                .map(|q| q.seq_read_1m_mib_s)
                .or_else(|| suite.sustained_burst.as_ref().map(|sb| sb.disk_burst_mib_s))
            {
                observed.push(format!("large_block_seq_mib_s={seq_mib:.0}"));
            }
            findings.push(Finding {
                rule_id: "ATTR-DEV-VFS-METADATA-BOTTLENECK".to_string(),
                severity: if vfs.stat_lat.p99_us >= 8_000 || vfs.metadata_ops_per_sec < 500.0 {
                    FindingSeverity::Critical
                } else {
                    FindingSeverity::Warning
                },
                scope: "storage_vfs_metadata".to_string(),
                title: "High small-file VFS metadata latency detected (slows Next.js/Vite HMR, node_modules & git status)".to_string(),
                observed_evidence: observed,
                missing_evidence: vec![],
                reversible_next_step: "Mount ephemeral `.next/cache`, `target/`, or `node_modules` build scratch onto tmpfs/local NVMe, or enable `fsmonitor` (`git config core.fsmonitor true`) on network-backed Ceph RBD disks.".to_string(),
            });
        }

        if let Some(bb) = &suite.bundler_burst
            && bb.barrier_amplification_ratio >= 3.5
            && bb.barrier_round.p99_us >= 25_000
        {
            let same_q = bb.same_quantile_p99_ratio.unwrap_or_else(|| {
                bb.barrier_round.p99_us as f32 / bb.single_worker_round.p99_us.max(1) as f32
            });
            let mut observed = vec![format!(
                "bundler_burst ({}T x {} rounds): single_worker p50={:.2}ms/p99={:.2}ms vs futex_barrier p99={:.2}ms ({:.1}x p99/p50 composite, {:.1}x p99/p99)",
                bb.worker_threads,
                bb.rounds,
                bb.single_worker_round.p50_us as f32 / 1000.0,
                bb.single_worker_round.p99_ms(),
                bb.barrier_round.p99_ms(),
                bb.barrier_amplification_ratio,
                same_q,
            )];
            let mut missing = Vec::new();
            if let Some(during_st) = bb.during_burst_steal_pct {
                observed.push(format!("during_burst_cpu_steal={during_st:.1}%"));
            } else if let Some(post_st) = bb.post_burst_steal_pct.or(bb.observed_steal_pct) {
                observed.push(format!(
                    "post_burst_cpu_steal={post_st:.1}% (post-window snapshot)"
                ));
            } else if let Some(r) = tel.cpu_thermal.cpu_steal_pct.missing_reason() {
                missing.push(format!("cpu_thermal.cpu_steal_pct: {r}"));
            }
            match bb.cgroup_throttled_delta {
                Some(d) => observed.push(format!("cgroup_throttled_delta={d}")),
                None => {
                    if let Some(r) = tel.cgroup.cpu_nr_throttled.missing_reason() {
                        missing.push(format!("cgroup.cpu_nr_throttled: {r}"));
                    }
                }
            }
            findings.push(Finding {
                rule_id: "ATTR-DEV-BUNDLER-BARRIER-STALL".to_string(),
                severity: FindingSeverity::Warning,
                scope: "scheduler_futex_barrier".to_string(),
                title: "Multi-core futex barrier straggler latency degrades parallel bundler/HMR bursts".to_string(),
                observed_evidence: observed,
                missing_evidence: missing,
                reversible_next_step: "Cap bundler worker threads (`RAYON_NUM_THREADS=2` / `UV_THREADPOOL_SIZE=2` / Next.js `cpus: 2`) below oversold vCPU count so one stolen vCPU does not stall every barrier round.".to_string(),
            });
        }

        if !suite.primitive_errors.is_empty() {
            findings.push(Finding {
                rule_id: "ATTR-BENCH-PRIMITIVE-FAILED".to_string(),
                severity: FindingSeverity::Warning,
                scope: "benchmark_execution".to_string(),
                title: format!(
                    "{} active micro-benchmark primitive(s) failed or exceeded wall-clock budget",
                    suite.primitive_errors.len()
                ),
                observed_evidence: suite.primitive_errors.clone(),
                missing_evidence: vec![],
                reversible_next_step: "Inspect `dmesg` / filesystem mount health or re-run `baric sweep` without `--fast`; timed-out `tx_storage` or `sustained_burst` probes indicate severe I/O stalls.".to_string(),
            });
        }
    }

    // 7c. Track A: AI Coding Agent & CLI Sandbox / CPUID ABI / PID ceiling attribution
    if inv.cpu.is_x86_64() && inv.cpu.x86_64_v2_support() == Some(false) {
        findings.push(Finding {
            rule_id: "ATTR-CPU-ISA-X86-ABI-MASKED".to_string(),
            severity: FindingSeverity::Critical,
            scope: "cpu_isa_abi".to_string(),
            title: "Guest x86_64 CPU lacks x86-64-v2 (SSE4.2/POPCNT) — modern prebuilt CLIs will crash with SIGILL".to_string(),
            observed_evidence: vec![format!("cpu_model='{}' missing sse4_2/popcnt", inv.cpu.model_name)],
            missing_evidence: vec![],
            reversible_next_step: "Configure QEMU/KVM CPU model from generic `kvm64` to `host` or `x86-64-v2`/`v3` on the hypervisor if configurable, or deploy baseline `x86_64` binaries without SSE4.2/POPCNT assumptions.".to_string(),
        });
    } else if inv.cpu.is_x86_64()
        && inv.runtime_sandbox.is_some()
        && inv.cpu.x86_64_v3_support() == Some(false)
    {
        findings.push(Finding {
            rule_id: "ATTR-CPU-ISA-X86-ABI-MASKED".to_string(),
            severity: FindingSeverity::Notice,
            scope: "cpu_isa_abi".to_string(),
            title: "Guest x86_64 CPU masks x86-64-v3 (AVX2/BMI2/FMA) instructions".to_string(),
            observed_evidence: vec![format!(
                "cpu_model='{}' avx2={} bmi2={} fma={}",
                inv.cpu.model_name,
                inv.cpu.isa_flags.avx2,
                inv.cpu.isa_flags.bmi2,
                inv.cpu.isa_flags.fma
            )],
            missing_evidence: vec![],
            reversible_next_step: "Install `bun-linux-x64-baseline` for Bun/MCP tools and avoid AVX2-only local ONNX wheels unless the host enables QEMU `-cpu host`.".to_string(),
        });
    }

    if let Some(sb) = &inv.runtime_sandbox {
        let mut sb_issues = Vec::new();
        let mut sb_missing = Vec::new();
        let mut critical_block = false;

        match sb.ptmx_accessible.as_observed() {
            Some(false) => {
                critical_block = true;
                sb_issues.push("/dev/ptmx inaccessible (PTY allocation blocked)".to_string());
            }
            None => {
                if let Some(r) = sb.ptmx_accessible.missing_reason() {
                    sb_missing.push(format!("ptmx_accessible: {r}"));
                }
            }
            Some(true) => {}
        }

        match sb.cgroup_pids_max.as_observed() {
            Some(Some(max_pids)) if *max_pids < 128 => {
                if *max_pids < 32 {
                    critical_block = true;
                }
                sb_issues.push(format!("cgroup pids.max={max_pids}"));
            }
            None => {
                if let Some(r) = sb.cgroup_pids_max.missing_reason() {
                    sb_missing.push(format!("cgroup_pids_max: {r}"));
                }
            }
            _ => {}
        }

        match sb.landlock_abi_version.as_observed() {
            Some(None) => {
                sb_issues.push("Landlock LSM unsupported (ENOSYS/EOPNOTSUPP)".to_string());
            }
            None => {
                if let Some(r) = sb.landlock_abi_version.missing_reason() {
                    sb_missing.push(format!("landlock_abi_version: {r}"));
                }
            }
            Some(Some(_)) => {}
        }

        match sb.unprivileged_userns.as_observed() {
            Some(UserNsPosture::Allowed) => {}
            Some(posture) => {
                sb_issues.push(format!(
                    "unprivileged CLONE_NEWUSER={}",
                    posture.short_label()
                ));
            }
            None => {
                if let Some(r) = sb.unprivileged_userns.missing_reason() {
                    sb_missing.push(format!("unprivileged_userns: {r}"));
                }
            }
        }

        if !sb_issues.is_empty() {
            let remedy = if matches!(
                sb.unprivileged_userns.as_observed(),
                Some(UserNsPosture::RestrictedAppArmor { .. })
            ) {
                "Configure an AppArmor userns profile on Ubuntu 24.04+ (`apparmor_restrict_unprivileged_userns`) or run Codex/Claude Code inside an isolated Docker container.".to_string()
            } else {
                "Enable container `nesting=1` / `kernel.unprivileged_userns_clone=1` and kernel `>= 5.13` Landlock LSM for native Codex CLI sandboxing, or raise cgroup `pids.max >= 512`.".to_string()
            };
            findings.push(Finding {
                rule_id: "ATTR-AGENT-SANDBOX-RESTRICTED".to_string(),
                severity: if critical_block {
                    FindingSeverity::Critical
                } else {
                    FindingSeverity::Warning
                },
                scope: "agent_runtime_sandbox".to_string(),
                title: "AI coding CLI sandbox or process-tree restriction detected (Codex / Claude Code / MCP)".to_string(),
                observed_evidence: sb_issues,
                missing_evidence: sb_missing,
                reversible_next_step: remedy,
            });
        }
    }

    // 7d. Track B: Low `fs.inotify` file-watcher ceiling
    if let Some(dl) = &inv.dev_limits {
        let low_watches = dl
            .inotify_max_user_watches
            .as_observed()
            .copied()
            .filter(|&w| w < 65_536);
        let low_instances = dl
            .inotify_max_user_instances
            .as_observed()
            .copied()
            .filter(|&i| i < 128);
        if low_watches.is_some() || low_instances.is_some() {
            let mut ev = Vec::new();
            if let Some(w) = low_watches {
                ev.push(format!("fs.inotify.max_user_watches={w}"));
            }
            if let Some(i) = low_instances {
                ev.push(format!("fs.inotify.max_user_instances={i}"));
            }
            findings.push(Finding {
                rule_id: "ATTR-DEV-INOTIFY-LIMIT-LOW".to_string(),
                severity: FindingSeverity::Notice,
                scope: "dev_file_watchers".to_string(),
                title: "Low kernel inotify watcher limit risks ENOSPC failures in Next.js / Vite HMR".to_string(),
                observed_evidence: ev,
                missing_evidence: vec![],
                reversible_next_step: "Raise `fs.inotify.max_user_watches=524288` and `fs.inotify.max_user_instances=512` via `/etc/sysctl.d/` (or on the LXC/Docker host node).".to_string(),
            });
        }
    }

    // 7e. Track C: Edge HTTPS, HTTP/3 (QUIC) UDP buffers, AEAD HW crypto & conntrack/backlog
    let edge_bench_opt = report
        .benchmarks
        .as_ref()
        .and_then(|b| b.edge_tls_static.as_ref());
    if inv.cpu.hw_aes_support() == Some(false)
        || edge_bench_opt
            .is_some_and(|e| e.aes_128_gcm_mib_s < 300.0 && e.aead_aes_over_chacha_ratio < 0.70)
    {
        let mut ev = Vec::new();
        if inv.cpu.hw_aes_support() == Some(false) {
            ev.push(format!("cpu_model='{}' hw_aes=false", inv.cpu.model_name));
        }
        if let Some(e) = edge_bench_opt {
            ev.push(format!(
                "aes_128_gcm={:.0} MiB/s vs chacha20_poly1305={:.0} MiB/s ({:.2}x)",
                e.aes_128_gcm_mib_s, e.chacha20_poly1305_mib_s, e.aead_aes_over_chacha_ratio
            ));
        }
        findings.push(Finding {
            rule_id: "ATTR-EDGE-TLS-HW-CRYPTO-MASKED".to_string(),
            severity: FindingSeverity::Warning,
            scope: "edge_tls_crypto".to_string(),
            title: "Hardware AES-GCM acceleration absent or masked — TLS 1.3 relies on software/ChaCha20".to_string(),
            observed_evidence: ev,
            missing_evidence: vec![],
            reversible_next_step: "Enable QEMU/KVM `-cpu host` (`+aes,+pclmulqdq`) on the hypervisor if configurable, or prioritize `TLS_CHACHA20_POLY1305_SHA256` cipher preference in Caddy/Nginx.".to_string(),
        });
    }

    if let Some(et) = &inv.edge_transport {
        let rcv_low = et
            .resolved_udp_rcvbuf_ceiling_bytes()
            .as_observed()
            .copied()
            .filter(|&b| b < crate::inventory::QUIC_GO_MIN_UDP_BUFFER_BYTES);
        let snd_low = et
            .udp_wmem_max_bytes
            .as_observed()
            .copied()
            .filter(|&b| b < crate::inventory::QUIC_GO_MIN_UDP_BUFFER_BYTES);
        if rcv_low.is_some() || snd_low.is_some() {
            let mut ev = Vec::new();
            if let Some(r) = rcv_low {
                ev.push(format!("udp_rcvbuf_ceiling={} KiB (<2441 KiB)", r / 1024));
            }
            if let Some(w) = snd_low {
                ev.push(format!("udp_wmem_max={} KiB (<2441 KiB)", w / 1024));
            }
            let severely_clamped =
                rcv_low.is_some_and(|b| b < 524_288) || snd_low.is_some_and(|b| b < 524_288);
            findings.push(Finding {
                rule_id: "ATTR-EDGE-QUIC-UDP-BUFFER-LOW".to_string(),
                severity: if severely_clamped {
                    FindingSeverity::Warning
                } else {
                    FindingSeverity::Notice
                },
                scope: "edge_http3_quic".to_string(),
                title: "Low kernel UDP socket buffer ceiling (<2441 KiB) risks high-BDP HTTP/3 (quic-go) pacing warnings".to_string(),
                observed_evidence: ev,
                missing_evidence: vec![],
                reversible_next_step: "Raise `net.core.rmem_max=7500000` and `net.core.wmem_max=7500000` via `/etc/sysctl.d/99-quic.conf` so `quic-go` can allocate 7 MiB HTTP/3 buffers.".to_string(),
            });
        }

        let low_somaxconn = et.somaxconn.as_observed().copied().filter(|&s| s < 512);
        let tight_ct = match (
            et.nf_conntrack_max.as_observed().copied(),
            et.nf_conntrack_count.as_observed().copied(),
        ) {
            (Some(max), Some(cnt)) if max > 0 => {
                let pct = ((cnt as f64 / max as f64) * 100.0) as f32;
                if max < 16_384 || pct >= 80.0 {
                    Some((cnt, max, pct))
                } else {
                    None
                }
            }
            _ => None,
        };

        if low_somaxconn.is_some() || tight_ct.is_some() {
            let mut ev = Vec::new();
            if let Some(sc) = low_somaxconn {
                ev.push(format!("net.core.somaxconn={sc}"));
            }
            if let Some((cnt, max, pct)) = tight_ct {
                ev.push(format!("nf_conntrack={cnt}/{max} ({pct:.1}%)"));
            }
            findings.push(Finding {
                rule_id: "ATTR-EDGE-CONNTRACK-BACKLOG-TIGHT".to_string(),
                severity: FindingSeverity::Warning,
                scope: "edge_connection_table".to_string(),
                title: "Tight socket accept backlog or nf_conntrack table ceiling risks burst connection drops".to_string(),
                observed_evidence: ev,
                missing_evidence: vec![],
                reversible_next_step: "Raise `net.core.somaxconn=4096` and `net.netfilter.nf_conntrack_max=262144` (or add `notrack` raw nftables rules for high-rate stateless reverse-proxy ports).".to_string(),
            });
        }
    }

    // 8. Network TCP congestion control posture
    if let Some(cc) = inv.network.tcp_congestion_control.as_observed()
        && cc != "bbr"
        && cc != "bbr2"
        && cc != "bbr3"
    {
        let mut observed = vec![format!("tcp_congestion_control={cc}")];
        let mut missing = Vec::new();
        if let Some(qd) = inv.network.default_qdisc.as_observed() {
            observed.push(format!("default_qdisc={qd}"));
        } else if let Some(r) = inv.network.default_qdisc.missing_reason() {
            missing.push(format!("network.default_qdisc: {r}"));
        }
        findings.push(Finding {
            rule_id: "ATTR-NET-TCP-CONGESTION".to_string(),
            severity: FindingSeverity::Info,
            scope: "network_stack".to_string(),
            title: format!("Kernel TCP congestion control is '{cc}' (BBR not active)"),
            observed_evidence: observed,
            missing_evidence: missing,
            reversible_next_step: "For cross-region HTTPS/reverse-proxy/media streaming, enabling `net.core.default_qdisc=fq` + `net.ipv4.tcp_congestion_control=bbr` improves lossy-path throughput.".to_string(),
        });
    }

    // 9. Honest disclosure when container runtime masks PSI or LXCFS remounts /proc
    let mut missing = Vec::new();
    if tel.sample_window_ms > 0 {
        if let Some(r) = tel.psi.cpu_some.missing_reason() {
            missing.push(format!("psi.cpu_some: {r}"));
        }
        if let Some(r) = tel.psi.io_full.missing_reason() {
            missing.push(format!("psi.io_full: {r}"));
        }
    }
    if inv.virt.lxcfs_remount_detected {
        missing.push("lxcfs overlay remount detected on /proc".to_string());
    }
    if !missing.is_empty() {
        findings.push(Finding {
            rule_id: "ATTR-OBSERVABILITY-MASKED".to_string(),
            severity: FindingSeverity::Notice,
            scope: "observability_boundary".to_string(),
            title: "Partial kernel pressure visibility (unobserved fields marked unknown, never faked as 0)".to_string(),
            observed_evidence: vec![format!("virt_kind={}", inv.virt.virt_kind.as_str())],
            missing_evidence: missing,
            reversible_next_step: "Rely on active micro-benchmark tail latencies (`tx_storage`, `vfs_meta`, `bundler_burst`, `sched_jitter`) rather than masked `/proc` pressure counters on container VPSes.".to_string(),
        });
    }

    // 10. YABS Compatibility Bridge: honest boundary disclosure & cloud-disk IOPS QoS flatline detection
    if let Some(yabs) = &report.yabs_compat {
        if report.benchmarks.is_none() {
            let mut ev = vec![format!("yabs_version={}", yabs.yabs_version)];
            if let Some(i4k) = yabs.fio_4k_rw_iops {
                ev.push(format!("fio_4k_iodepth64_rw_iops={i4k}"));
            }
            if let Some(m1) = yabs.fio_1m_rw_mib_s {
                ev.push(format!("fio_1m_iodepth64_rw_mib_s={m1:.1}"));
            }
            for gb in &yabs.geekbench {
                ev.push(format!(
                    "geekbench_v{}={}/{}",
                    gb.version,
                    gb.single
                        .map_or_else(|| "n/a".to_string(), |v| v.to_string()),
                    gb.multi
                        .map_or_else(|| "n/a".to_string(), |v| v.to_string()),
                ));
            }
            if let Some(rx) = yabs.peak_iperf_recv_mbps {
                ev.push(format!("peak_iperf_recv_mbps={rx:.1}"));
            }
            findings.push(Finding {
                rule_id: "ATTR-COMPAT-YABS-SNAPSHOT".to_string(),
                severity: FindingSeverity::Notice,
                scope: "benchmark_compat".to_string(),
                title: "Translated from legacy YABS snapshot — transactional WAL fsync, sandbox gates & evening-peak steal remain unmeasured".to_string(),
                observed_evidence: ev,
                missing_evidence: yabs.unmeasured_baric_gates.clone(),
                reversible_next_step: "Run `curl -fsSL https://baric.app/sh | sh -s -- sweep --publish` for <10s BB-26 transactional/sandbox verification, then run `baric watch` across off-peak baseline and two 20:00–23:30 prime-time windows for deployment quality assessment.".to_string(),
            });
        }

        let native_qos_present = report
            .benchmarks
            .as_ref()
            .and_then(|b| b.tx_storage.as_ref())
            .and_then(|tx| tx.qos_ceiling.as_ref())
            .is_some();
        if yabs.fio_iops_qos_flatline_suspected && !native_qos_present {
            let i4 = yabs.fio_4k_rw_iops.unwrap_or(0);
            let i64 = yabs
                .fio_iodepth64
                .iter()
                .find(|p| p.block_size == "64k")
                .map(|p| p.total_rw_iops)
                .unwrap_or(0);
            findings.push(Finding {
                rule_id: "ATTR-COMPAT-YABS-FIO-QOS-CAP".to_string(),
                severity: FindingSeverity::Notice,
                scope: "storage_qos".to_string(),
                title: "YABS fio 4k/64k IOPS flatline indicates provider cloud-disk IOPS QoS cap".to_string(),
                observed_evidence: vec![
                    format!("fio_4k_rw_iops={i4}"),
                    format!("fio_64k_rw_iops={i64}"),
                ],
                missing_evidence: vec![
                    "tx_storage.fdatasync_4k: run `baric sweep` to measure whether QD1 WAL commit p99 is also throttled".to_string(),
                ],
                reversible_next_step: "Run `baric sweep` to check 4K QD1 `fdatasync` p99 and Read-under-Write tail amplification under this IOPS ceiling.".to_string(),
            });
        }
    }

    findings
}
