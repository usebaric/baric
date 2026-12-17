use crate::tristate::TriState;
use serde::{Deserialize, Serialize};

/// Single PSI stall line (`some` or `full`) from `/proc/pressure/{cpu,memory,io}`.
/// Includes both kernel exponential averages and exact monotonic delta window stall %.
#[derive(Debug, Clone, Copy, Default, PartialEq, Serialize, Deserialize)]
pub struct PsiMetric {
    pub avg10: f32,
    pub avg60: f32,
    pub avg300: f32,
    pub total_us: u64,
    pub window_stall_pct: Option<f32>,
}

impl PsiMetric {
    /// Computes exact stall ratio (%) across a monotonic observation window `delta_window_us`.
    pub fn compute_window_pct(
        prev_total_us: u64,
        curr_total_us: u64,
        delta_window_us: u64,
    ) -> Option<f32> {
        if delta_window_us == 0 || curr_total_us < prev_total_us {
            return None;
        }
        let delta_stall = curr_total_us - prev_total_us;
        let pct = (delta_stall as f64 / delta_window_us as f64) * 100.0;
        Some(pct.clamp(0.0, 100.0) as f32)
    }

    pub fn effective_pct(&self) -> f32 {
        self.window_stall_pct.unwrap_or(self.avg10)
    }
}

/// System or cgroup PSI snapshot. Note: system-level `cpu.full` is intentionally omitted
/// because upstream Linux leaves it at zero for backwards compatibility.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PsiTelemetry {
    pub cpu_some: TriState<PsiMetric>,
    pub mem_some: TriState<PsiMetric>,
    pub mem_full: TriState<PsiMetric>,
    pub io_some: TriState<PsiMetric>,
    pub io_full: TriState<PsiMetric>,
}

/// Local container / slice cgroup v2 throttling, visible ancestor limits, CPU affinity, and memory pressure counters (`F07`, `F17`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CgroupV2Telemetry {
    pub cgroup_path: String,
    /// `Some(cores)` if leaf `cpu.max` enforces a quota, `None` if `max` (unlimited).
    pub cpu_quota_cores: TriState<Option<f32>>,
    pub cpu_nr_periods: TriState<u64>,
    pub cpu_nr_throttled: TriState<u64>,
    pub cpu_throttled_pct: TriState<f32>,
    /// `Some(bytes)` if leaf `memory.max` is finite, `None` if `max`.
    pub memory_max_bytes: TriState<Option<u64>>,
    /// Strictly from `memory.events.local` when available so parent hierarchy isn't conflated.
    pub memory_high_events_local: TriState<u64>,
    pub memory_oom_kill_local: TriState<u64>,
    /// Tightest finite `cpu.max` quota across visible ancestor cgroup v2 directories (`F17`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub effective_ancestor_cpu_quota_cores: Option<f32>,
    /// Tightest finite `memory.max` ceiling across visible ancestor cgroup v2 directories (`F17`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub effective_ancestor_memory_max_bytes: Option<u64>,
    /// Effective allowed logical CPUs from `cpuset.cpus.effective` (`F17`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpuset_effective_cpus: Option<usize>,
    /// `Some(true)` when every ancestor from leaf up to `/sys/fs/cgroup` root was readable;
    /// `Some(false)` when container namespace masking hid parent cgroups (`F17`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ancestor_hierarchy_complete: Option<bool>,
    /// Monotonic delta (`t1 - t0`) of `memory.events.local` `high` within the same cgroup & boot (`F17`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory_high_events_window_delta: Option<u64>,
    /// Monotonic delta (`t1 - t0`) of `memory.events.local` `oom_kill` within the same cgroup & boot (`F17`).
    /// Distinguishes `1 -> 1` historical cumulative counts (`Some(0)`) from `1 -> 2` active kills (`Some(1)`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory_oom_kill_window_delta: Option<u64>,
}

impl CgroupV2Telemetry {
    /// Tightest finite CPU ceiling combining leaf `cpu.max`, visible ancestor `cpu.max`, and `cpuset.cpus.effective`.
    #[must_use]
    pub fn resolved_effective_cpu_quota_cores(&self) -> Option<f32> {
        let mut best: Option<f32> = self
            .cpu_quota_cores
            .as_observed()
            .copied()
            .flatten()
            .filter(|&c| c.is_finite() && c >= 0.0);
        if let Some(anc) = self
            .effective_ancestor_cpu_quota_cores
            .filter(|&c| c.is_finite() && c >= 0.0)
        {
            best = Some(best.map_or(anc, |cur| cur.min(anc)));
        }
        if let Some(cpuset) = self.cpuset_effective_cpus.filter(|&n| n > 0) {
            let cs = cpuset as f32;
            best = Some(best.map_or(cs, |cur| cur.min(cs)));
        }
        best
    }

    /// Tightest finite memory ceiling combining leaf `memory.max` and visible ancestor `memory.max`.
    #[must_use]
    pub fn resolved_effective_memory_max_bytes(&self) -> Option<u64> {
        let leaf = self.memory_max_bytes.as_observed().copied().flatten();
        match (leaf, self.effective_ancestor_memory_max_bytes) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (Some(a), None) => Some(a),
            (None, Some(b)) => Some(b),
            (None, None) => None,
        }
    }

    /// Returns `true` when leaf or ancestor cgroup v2 ceilings could not be fully verified
    /// (so `"unlimited"` at the leaf does not prove full host resources are available).
    #[must_use]
    pub fn ceiling_visibility_incomplete(&self) -> bool {
        !self.memory_max_bytes.is_observed()
            || !self.cpu_quota_cores.is_observed()
            || self.ancestor_hierarchy_complete == Some(false)
    }
}

/// Hypervisor memory ballooning and indirect host memory reclaim telemetry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BalloonAndVmstatTelemetry {
    pub virtio_balloon_driver_present: bool,
    pub balloon_inflate_pages: TriState<u64>,
    pub balloon_deflate_pages: TriState<u64>,
    /// `(balloon_inflate - balloon_deflate) * 4096` converted to MiB.
    pub net_ballooned_mib: TriState<i64>,
    pub pgmajfault: TriState<u64>,
    pub allocstall_total: TriState<u64>,
    pub oom_kill_host: TriState<u64>,
}

/// CPU utilization, steal, frequency scaling, and thermal throttling counters.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CpuAndThermalTelemetry {
    pub loadavg_1m: TriState<f32>,
    pub loadavg_5m: TriState<f32>,
    pub loadavg_15m: TriState<f32>,
    pub cpu_busy_pct: TriState<f32>,
    pub cpu_iowait_pct: TriState<f32>,
    pub cpu_steal_pct: TriState<f32>,
    /// `scaling_cur_freq / scaling_max_freq * 100.0` for VDS / bare-metal downclock auditing.
    pub freq_ratio_pct: TriState<f32>,
    /// Monotonic sample-window delta (`t1 - t0`) of kernel thermal throttle events.
    pub thermal_throttle_events: TriState<u64>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiskDeviceCounters {
    pub device: String,
    pub reads_completed: u64,
    pub writes_completed: u64,
    pub read_bytes: u64,
    pub write_bytes: u64,
    pub io_in_progress: u64,
    pub io_time_ms: u64,
    pub weighted_io_time_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PressureTelemetry {
    pub sample_window_ms: u64,
    pub psi: PsiTelemetry,
    pub cgroup: CgroupV2Telemetry,
    pub balloon: BalloonAndVmstatTelemetry,
    pub cpu_thermal: CpuAndThermalTelemetry,
    pub primary_disk: Option<DiskDeviceCounters>,
}

impl PressureTelemetry {
    /// Explicit unmeasured telemetry placeholder (`sample_window_ms = 0`, all fields `TriState::Unknown`)
    /// used when synthesizing a `baric.bundle.v1` from a network-only diagnostic session.
    pub fn unmeasured(reason: impl Into<String>) -> Self {
        let r = reason.into();
        Self {
            sample_window_ms: 0,
            psi: PsiTelemetry {
                cpu_some: TriState::unknown(r.clone()),
                mem_some: TriState::unknown(r.clone()),
                mem_full: TriState::unknown(r.clone()),
                io_some: TriState::unknown(r.clone()),
                io_full: TriState::unknown(r.clone()),
            },
            cgroup: CgroupV2Telemetry {
                cgroup_path: String::new(),
                cpu_quota_cores: TriState::unknown(r.clone()),
                cpu_nr_periods: TriState::unknown(r.clone()),
                cpu_nr_throttled: TriState::unknown(r.clone()),
                cpu_throttled_pct: TriState::unknown(r.clone()),
                memory_max_bytes: TriState::unknown(r.clone()),
                memory_high_events_local: TriState::unknown(r.clone()),
                memory_oom_kill_local: TriState::unknown(r.clone()),
                effective_ancestor_cpu_quota_cores: None,
                effective_ancestor_memory_max_bytes: None,
                cpuset_effective_cpus: None,
                ancestor_hierarchy_complete: None,
                memory_high_events_window_delta: None,
                memory_oom_kill_window_delta: None,
            },
            balloon: BalloonAndVmstatTelemetry {
                virtio_balloon_driver_present: false,
                balloon_inflate_pages: TriState::unknown(r.clone()),
                balloon_deflate_pages: TriState::unknown(r.clone()),
                net_ballooned_mib: TriState::unknown(r.clone()),
                pgmajfault: TriState::unknown(r.clone()),
                allocstall_total: TriState::unknown(r.clone()),
                oom_kill_host: TriState::unknown(r.clone()),
            },
            cpu_thermal: CpuAndThermalTelemetry {
                loadavg_1m: TriState::unknown(r.clone()),
                loadavg_5m: TriState::unknown(r.clone()),
                loadavg_15m: TriState::unknown(r.clone()),
                cpu_busy_pct: TriState::unknown(r.clone()),
                cpu_iowait_pct: TriState::unknown(r.clone()),
                cpu_steal_pct: TriState::unknown(r.clone()),
                freq_ratio_pct: TriState::unknown(r.clone()),
                thermal_throttle_events: TriState::unknown(r),
            },
            primary_disk: None,
        }
    }
}
