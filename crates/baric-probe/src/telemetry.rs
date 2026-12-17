use crate::sysroot::SysRoot;
use baric_core::{
    BalloonAndVmstatTelemetry, CgroupV2Telemetry, CpuAndThermalTelemetry, DiskDeviceCounters,
    PressureTelemetry, PsiMetric, PsiTelemetry, TriState,
};
use std::thread;
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Copy, Default)]
struct CpuJiffies {
    user: u64,
    nice: u64,
    system: u64,
    idle: u64,
    iowait: u64,
    irq: u64,
    softirq: u64,
    steal: u64,
    has_iowait: bool,
    has_steal: bool,
}

impl CpuJiffies {
    fn total(&self) -> u64 {
        self.user
            .saturating_add(self.nice)
            .saturating_add(self.system)
            .saturating_add(self.idle)
            .saturating_add(self.iowait)
            .saturating_add(self.irq)
            .saturating_add(self.softirq)
            .saturating_add(self.steal)
    }

    fn busy(&self) -> u64 {
        self.user
            .saturating_add(self.nice)
            .saturating_add(self.system)
            .saturating_add(self.irq)
            .saturating_add(self.softirq)
    }

    fn counters_monotonic_since(&self, prev: &Self) -> bool {
        self.user >= prev.user
            && self.nice >= prev.nice
            && self.system >= prev.system
            && self.idle >= prev.idle
            && self.iowait >= prev.iowait
            && self.irq >= prev.irq
            && self.softirq >= prev.softirq
            && self.steal >= prev.steal
    }
}

#[derive(Debug, Clone, Copy)]
enum CpuStatRead {
    Unavailable,
    Malformed(&'static str),
    Valid(CpuJiffies),
}

fn read_cpu_jiffies(root: &SysRoot) -> CpuStatRead {
    let Ok(stat) = root.read_to_string("/proc/stat") else {
        return CpuStatRead::Unavailable;
    };
    let Some(cpu_line) = stat.lines().find(|l| l.starts_with("cpu ")) else {
        return CpuStatRead::Malformed("aggregate cpu line absent in /proc/stat");
    };
    let mut nums = Vec::with_capacity(10);
    for tok in cpu_line.split_whitespace().skip(1) {
        let Ok(v) = tok.parse::<u64>() else {
            return CpuStatRead::Malformed("malformed /proc/stat cpu counter token");
        };
        nums.push(v);
    }
    if nums.len() < 4 {
        return CpuStatRead::Malformed("/proc/stat cpu line has fewer than 4 columns");
    }
    CpuStatRead::Valid(CpuJiffies {
        user: nums[0],
        nice: nums[1],
        system: nums[2],
        idle: nums[3],
        iowait: nums.get(4).copied().unwrap_or(0),
        irq: nums.get(5).copied().unwrap_or(0),
        softirq: nums.get(6).copied().unwrap_or(0),
        steal: nums.get(7).copied().unwrap_or(0),
        has_iowait: nums.len() >= 5,
        has_steal: nums.len() >= 8,
    })
}

fn compute_cpu_jiffy_deltas(
    j0_read: Option<CpuStatRead>,
    j1_read: CpuStatRead,
) -> (TriState<f32>, TriState<f32>, TriState<f32>) {
    match (j0_read, j1_read) {
        (_, CpuStatRead::Unavailable) => (
            TriState::unknown("/proc/stat unavailable"),
            TriState::unknown("/proc/stat unavailable"),
            TriState::unknown("/proc/stat unavailable"),
        ),
        (_, CpuStatRead::Malformed(reason)) | (Some(CpuStatRead::Malformed(reason)), _) => (
            TriState::unknown(reason),
            TriState::unknown(reason),
            TriState::unknown(reason),
        ),
        (None | Some(CpuStatRead::Unavailable), CpuStatRead::Valid(_)) => (
            TriState::unknown("missing t0 /proc/stat baseline for window delta"),
            TriState::unknown("missing t0 /proc/stat baseline for window delta"),
            TriState::unknown("missing t0 /proc/stat baseline for window delta"),
        ),
        (Some(CpuStatRead::Valid(j0)), CpuStatRead::Valid(j1)) => {
            if !j1.counters_monotonic_since(&j0) {
                return (
                    TriState::unknown("/proc/stat counter regression in sample window"),
                    TriState::unknown("/proc/stat counter regression in sample window"),
                    TriState::unknown("/proc/stat counter regression in sample window"),
                );
            }
            if j1.total() <= j0.total() {
                return (
                    TriState::unknown("zero /proc/stat jiffy delta in sample window"),
                    TriState::unknown("zero /proc/stat jiffy delta in sample window"),
                    TriState::unknown("zero /proc/stat jiffy delta in sample window"),
                );
            }
            let dt = (j1.total() - j0.total()) as f64;
            let busy = ((j1.busy().saturating_sub(j0.busy()) as f64) / dt * 100.0) as f32;
            let iow = if j0.has_iowait && j1.has_iowait {
                TriState::observed(((j1.iowait - j0.iowait) as f64 / dt * 100.0) as f32)
            } else {
                TriState::unsupported("cpu iowait column absent in /proc/stat (<5 columns)")
            };
            let st = if j0.has_steal && j1.has_steal {
                TriState::observed(((j1.steal - j0.steal) as f64 / dt * 100.0) as f32)
            } else {
                TriState::unsupported("cpu steal column absent in /proc/stat (<8 columns)")
            };
            (TriState::observed(busy), iow, st)
        }
    }
}

fn read_load_averages(root: &SysRoot) -> (TriState<f32>, TriState<f32>, TriState<f32>) {
    match root.read_trimmed("/proc/loadavg") {
        Ok(s) => {
            let mut it = s.split_whitespace();
            let parse_col = |tok: Option<&str>, col: &str| -> TriState<f32> {
                match tok.and_then(|v| v.parse::<f32>().ok()) {
                    Some(v) if v.is_finite() && v >= 0.0 => TriState::observed(v),
                    _ => TriState::unknown(format!("{col} missing or invalid in /proc/loadavg")),
                }
            };
            let l1 = parse_col(it.next(), "loadavg_1m");
            let l5 = parse_col(it.next(), "loadavg_5m");
            let l15 = parse_col(it.next(), "loadavg_15m");
            (l1, l5, l15)
        }
        Err(e) => {
            let reason = format!("/proc/loadavg unavailable: {}", e.kind());
            (
                TriState::unknown(reason.clone()),
                TriState::unknown(reason.clone()),
                TriState::unknown(reason),
            )
        }
    }
}

fn parse_psi_line_strict(content: &str, prefix: &str) -> Result<Option<PsiMetric>, &'static str> {
    for line in content.lines() {
        if line.starts_with(prefix) {
            let mut avg10: Option<f32> = None;
            let mut avg60: Option<f32> = None;
            let mut avg300: Option<f32> = None;
            let mut total_us: Option<u64> = None;
            for token in line.split_whitespace().skip(1) {
                if let Some(v) = token.strip_prefix("avg10=") {
                    let parsed = v.parse::<f32>().map_err(|_| "malformed PSI avg10 token")?;
                    if !parsed.is_finite() || parsed < 0.0 {
                        return Err("non-finite or negative PSI avg10 token");
                    }
                    avg10 = Some(parsed);
                } else if let Some(v) = token.strip_prefix("avg60=") {
                    let parsed = v.parse::<f32>().map_err(|_| "malformed PSI avg60 token")?;
                    if !parsed.is_finite() || parsed < 0.0 {
                        return Err("non-finite or negative PSI avg60 token");
                    }
                    avg60 = Some(parsed);
                } else if let Some(v) = token.strip_prefix("avg300=") {
                    let parsed = v.parse::<f32>().map_err(|_| "malformed PSI avg300 token")?;
                    if !parsed.is_finite() || parsed < 0.0 {
                        return Err("non-finite or negative PSI avg300 token");
                    }
                    avg300 = Some(parsed);
                } else if let Some(v) = token.strip_prefix("total=") {
                    let parsed = v.parse::<u64>().map_err(|_| "malformed PSI total token")?;
                    total_us = Some(parsed);
                }
            }
            return match (avg10, avg60, avg300, total_us) {
                (Some(a10), Some(a60), Some(a300), Some(tot)) => Ok(Some(PsiMetric {
                    avg10: a10,
                    avg60: a60,
                    avg300: a300,
                    total_us: tot,
                    window_stall_pct: None,
                })),
                _ => Err("incomplete PSI line (requires avg10, avg60, avg300, and total)"),
            };
        }
    }
    Ok(None)
}

pub fn parse_psi_line(content: &str, prefix: &str) -> Option<PsiMetric> {
    parse_psi_line_strict(content, prefix).ok().flatten()
}

pub fn read_psi_from_root(root: &SysRoot) -> PsiTelemetry {
    let read_line = |path: &str, prefix: &str| -> TriState<PsiMetric> {
        match root.read_to_string(path) {
            Ok(txt) => match parse_psi_line_strict(&txt, prefix) {
                Ok(Some(m)) => TriState::observed(m),
                Ok(None) => TriState::unknown(format!("{prefix}absent in {path}")),
                Err(reason) => TriState::unknown(format!("{path} ({prefix}): {reason}")),
            },
            Err(e) => TriState::unsupported(format!("{path} unavailable: {}", e.kind())),
        }
    };

    PsiTelemetry {
        cpu_some: read_line("/proc/pressure/cpu", "some "),
        mem_some: read_line("/proc/pressure/memory", "some "),
        mem_full: read_line("/proc/pressure/memory", "full "),
        io_some: read_line("/proc/pressure/io", "some "),
        io_full: read_line("/proc/pressure/io", "full "),
    }
}

fn enrich_psi_delta(
    prev: &TriState<PsiMetric>,
    curr: TriState<PsiMetric>,
    elapsed_us: u64,
) -> TriState<PsiMetric> {
    match (prev.as_observed(), curr) {
        (Some(p), TriState::Observed { mut value }) => {
            value.window_stall_pct =
                PsiMetric::compute_window_pct(p.total_us, value.total_us, elapsed_us);
            TriState::Observed { value }
        }
        (_, other) => other,
    }
}

fn resolve_cgroup_v2_dir(root: &SysRoot) -> (String, String, bool) {
    let cg_path = root
        .read_to_string("/proc/self/cgroup")
        .ok()
        .and_then(|txt| {
            txt.lines()
                .find_map(|l| l.strip_prefix("0::").map(|p| p.trim().to_string()))
        })
        .unwrap_or_else(|| "/".to_string());

    let clean = cg_path.trim_start_matches('/').trim_end_matches('/');
    if clean.is_empty() {
        let visible = root.exists("/sys/fs/cgroup");
        ("/".to_string(), "/sys/fs/cgroup".to_string(), visible)
    } else {
        let candidate = format!("/sys/fs/cgroup/{clean}");
        let visible = root.exists(&candidate);
        (cg_path, candidate, visible)
    }
}

#[derive(Debug, Clone, Copy, Default)]
struct CgroupCpuStatSnapshot {
    file_present: bool,
    malformed: bool,
    nr_periods: Option<u64>,
    nr_throttled: Option<u64>,
}

fn read_cgroup_cpu_stat(root: &SysRoot, cg_dir: &str) -> CgroupCpuStatSnapshot {
    let Ok(txt) = root.read_to_string(&format!("{cg_dir}/cpu.stat")) else {
        return CgroupCpuStatSnapshot::default();
    };
    let mut snap = CgroupCpuStatSnapshot {
        file_present: true,
        ..Default::default()
    };
    for line in txt.lines() {
        let mut parts = line.split_whitespace();
        match (parts.next(), parts.next()) {
            (Some("nr_periods"), Some(raw)) => match raw.parse::<u64>() {
                Ok(v) => snap.nr_periods = Some(v),
                Err(_) => snap.malformed = true,
            },
            (Some("nr_throttled"), Some(raw)) => match raw.parse::<u64>() {
                Ok(v) => snap.nr_throttled = Some(v),
                Err(_) => snap.malformed = true,
            },
            (Some("nr_periods" | "nr_throttled"), None) => {
                snap.malformed = true;
            }
            _ => {}
        }
    }
    snap
}

#[derive(Debug, Clone, Copy, Default)]
struct CgroupMemEventsLocalSnapshot {
    file_present: bool,
    high: Option<u64>,
    oom_kill: Option<u64>,
}

fn read_cgroup_mem_events_local(root: &SysRoot, cg_dir: &str) -> CgroupMemEventsLocalSnapshot {
    let Ok(txt) = root.read_to_string(&format!("{cg_dir}/memory.events.local")) else {
        return CgroupMemEventsLocalSnapshot::default();
    };
    let mut snap = CgroupMemEventsLocalSnapshot {
        file_present: true,
        ..Default::default()
    };
    for line in txt.lines() {
        let mut parts = line.split_whitespace();
        match (
            parts.next(),
            parts.next().and_then(|v| v.parse::<u64>().ok()),
        ) {
            (Some("high"), Some(v)) => snap.high = Some(v),
            (Some("oom_kill"), Some(v)) => snap.oom_kill = Some(v),
            _ => {}
        }
    }
    snap
}

fn parse_cpu_max_file(root: &SysRoot, dir: &str) -> TriState<Option<f32>> {
    match root.read_trimmed(&format!("{dir}/cpu.max")) {
        Ok(line) => {
            let mut parts = line.split_whitespace();
            match (parts.next(), parts.next()) {
                (Some("max"), _) => TriState::observed(None),
                (Some(q), Some(p)) => match (q.parse::<f64>(), p.parse::<f64>()) {
                    (Ok(quota), Ok(period))
                        if quota.is_finite()
                            && period.is_finite()
                            && quota > 0.0
                            && period > 0.0 =>
                    {
                        TriState::observed(Some((quota / period) as f32))
                    }
                    _ => TriState::unknown("invalid cpu.max format"),
                },
                _ => TriState::unknown("invalid cpu.max format"),
            }
        }
        Err(_) => TriState::unsupported("cgroup v2 cpu.max unavailable"),
    }
}

fn parse_memory_max_file(root: &SysRoot, dir: &str) -> TriState<Option<u64>> {
    match root.read_trimmed(&format!("{dir}/memory.max")) {
        Ok(s) if s == "max" => TriState::observed(None),
        Ok(s) => s
            .parse::<u64>()
            .map(|b| TriState::observed(Some(b)))
            .unwrap_or_else(|_| TriState::unknown("invalid memory.max")),
        Err(_) => TriState::unsupported("cgroup v2 memory.max unavailable"),
    }
}

fn parse_cpuset_effective_count(raw: &str) -> Option<usize> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let mut total = 0usize;
    for part in trimmed.split(',') {
        let p = part.trim();
        if p.is_empty() {
            return None;
        }
        if let Some((a, b)) = p.split_once('-') {
            let start = a.trim().parse::<usize>().ok()?;
            let end = b.trim().parse::<usize>().ok()?;
            if end < start {
                return None;
            }
            total = total.checked_add(end - start + 1)?;
        } else {
            let _ = p.parse::<usize>().ok()?;
            total = total.checked_add(1)?;
        }
    }
    (total > 0).then_some(total)
}

fn walk_ancestor_cgroup_ceilings(
    root: &SysRoot,
    cg_path: &str,
) -> (Option<f32>, Option<u64>, Option<usize>, bool) {
    let clean = cg_path.trim_start_matches('/').trim_end_matches('/');
    let mut dirs = vec!["/sys/fs/cgroup".to_string()];
    if !clean.is_empty() {
        let mut acc = String::from("/sys/fs/cgroup");
        for seg in clean.split('/').filter(|s| !s.is_empty()) {
            acc.push('/');
            acc.push_str(seg);
            dirs.push(acc.clone());
        }
    }

    let mut all_complete = true;
    let mut best_cpu: Option<f32> = None;
    let mut best_mem: Option<u64> = None;
    let mut cpuset_cpus: Option<usize> = None;

    for (idx, d) in dirs.iter().enumerate() {
        if !root.exists(d) {
            all_complete = false;
            continue;
        }
        let is_root = idx == 0;
        let cpu_tri = parse_cpu_max_file(root, d);
        if let Some(opt_q) = cpu_tri.as_observed() {
            if let Some(q) = *opt_q {
                best_cpu = Some(best_cpu.map_or(q, |cur| cur.min(q)));
            }
        } else if !is_root {
            all_complete = false;
        }

        let mem_tri = parse_memory_max_file(root, d);
        if let Some(opt_m) = mem_tri.as_observed() {
            if let Some(m) = *opt_m {
                best_mem = Some(best_mem.map_or(m, |cur| cur.min(m)));
            }
        } else if !is_root {
            all_complete = false;
        }

        if let Ok(cs_raw) = root.read_trimmed(&format!("{d}/cpuset.cpus.effective"))
            && let Some(cnt) = parse_cpuset_effective_count(&cs_raw)
        {
            cpuset_cpus = Some(cpuset_cpus.map_or(cnt, |cur| cur.min(cnt)));
        }
    }

    (best_cpu, best_mem, cpuset_cpus, all_complete)
}

#[allow(clippy::too_many_arguments)]
fn build_cgroup_v2_from_snapshots(
    root_t1: &SysRoot,
    cg_path: String,
    cg_dir: &str,
    leaf_visible: bool,
    same_cgroup_window: bool,
    stat_t0: Option<CgroupCpuStatSnapshot>,
    stat_t1: CgroupCpuStatSnapshot,
    mem_ev_t0: Option<CgroupMemEventsLocalSnapshot>,
    mem_ev_t1: CgroupMemEventsLocalSnapshot,
) -> CgroupV2Telemetry {
    if !leaf_visible {
        let (anc_cpu, anc_mem, cpuset_cpus, _) = walk_ancestor_cgroup_ceilings(root_t1, &cg_path);
        return CgroupV2Telemetry {
            cgroup_path: cg_path,
            cpu_quota_cores: TriState::unknown("cgroup path not visible in namespace"),
            cpu_nr_periods: TriState::unknown("cgroup path not visible in namespace"),
            cpu_nr_throttled: TriState::unknown("cgroup path not visible in namespace"),
            cpu_throttled_pct: TriState::unknown("cgroup path not visible in namespace"),
            memory_max_bytes: TriState::unknown("cgroup path not visible in namespace"),
            memory_high_events_local: TriState::unknown("cgroup path not visible in namespace"),
            memory_oom_kill_local: TriState::unknown("cgroup path not visible in namespace"),
            effective_ancestor_cpu_quota_cores: anc_cpu,
            effective_ancestor_memory_max_bytes: anc_mem,
            cpuset_effective_cpus: cpuset_cpus,
            ancestor_hierarchy_complete: Some(false),
            memory_high_events_window_delta: None,
            memory_oom_kill_window_delta: None,
        };
    }

    let cpu_quota_cores = parse_cpu_max_file(root_t1, cg_dir);
    let memory_max_bytes = parse_memory_max_file(root_t1, cg_dir);
    let (anc_cpu, anc_mem, cpuset_cpus, anc_complete) =
        walk_ancestor_cgroup_ceilings(root_t1, &cg_path);

    let (cpu_nr_periods, cpu_nr_throttled, cpu_throttled_pct) = if !stat_t1.file_present {
        (
            TriState::unsupported("cgroup v2 cpu.stat unavailable"),
            TriState::unsupported("cgroup v2 cpu.stat unavailable"),
            TriState::unsupported("cgroup v2 cpu.stat unavailable"),
        )
    } else if stat_t1.malformed || stat_t0.is_some_and(|s| s.malformed) {
        (
            TriState::unknown("malformed token in cgroup v2 cpu.stat"),
            TriState::unknown("malformed token in cgroup v2 cpu.stat"),
            TriState::unknown("malformed token in cgroup v2 cpu.stat"),
        )
    } else {
        let p1_tri = stat_t1
            .nr_periods
            .map(TriState::observed)
            .unwrap_or_else(|| TriState::unknown("nr_periods missing in cpu.stat"));
        let t1_tri = stat_t1
            .nr_throttled
            .map(TriState::observed)
            .unwrap_or_else(|| TriState::unknown("nr_throttled missing in cpu.stat"));

        let pct_tri = match (
            same_cgroup_window,
            stat_t0,
            stat_t1.nr_periods,
            stat_t1.nr_throttled,
        ) {
            (false, _, _, _) => {
                TriState::unknown("cgroup path changed across telemetry sample window")
            }
            (true, None, _, _) => {
                TriState::unknown("single snapshot without t0 baseline for cpu.stat window")
            }
            (true, Some(s0), Some(p1), Some(t1)) => match (s0.nr_periods, s0.nr_throttled) {
                (Some(p0), Some(t0)) if p1 > p0 && t1 >= t0 => {
                    let dp = p1 - p0;
                    let dt = t1 - t0;
                    let pct = ((dt as f64 / dp as f64) * 100.0).clamp(0.0, 100.0) as f32;
                    TriState::observed(pct)
                }
                (Some(p0), Some(t0)) if p1 == p0 && t1 == t0 => {
                    TriState::unknown("zero elapsed cgroup CPU periods in sample window")
                }
                (Some(_), Some(_)) => {
                    TriState::unknown("cgroup cpu.stat counter reset during sample window")
                }
                _ => TriState::unknown("incomplete t0 cpu.stat counters for window delta"),
            },
            _ => TriState::unknown(
                "incomplete cpu.stat counters (requires nr_periods and nr_throttled)",
            ),
        };
        (p1_tri, t1_tri, pct_tri)
    };

    let (memory_high_events_local, memory_oom_kill_local) = if !mem_ev_t1.file_present {
        (
            TriState::unsupported("cgroup v2 memory.events.local unavailable"),
            TriState::unsupported("cgroup v2 memory.events.local unavailable"),
        )
    } else {
        (
            mem_ev_t1.high.map(TriState::observed).unwrap_or_else(|| {
                TriState::unknown("high counter missing in memory.events.local")
            }),
            mem_ev_t1
                .oom_kill
                .map(TriState::observed)
                .unwrap_or_else(|| {
                    TriState::unknown("oom_kill counter missing in memory.events.local")
                }),
        )
    };

    let memory_high_events_window_delta = match (
        same_cgroup_window,
        mem_ev_t0.and_then(|m| m.high),
        mem_ev_t1.high,
    ) {
        (true, Some(v0), Some(v1)) if v1 >= v0 => Some(v1 - v0),
        _ => None,
    };
    let memory_oom_kill_window_delta = match (
        same_cgroup_window,
        mem_ev_t0.and_then(|m| m.oom_kill),
        mem_ev_t1.oom_kill,
    ) {
        (true, Some(v0), Some(v1)) if v1 >= v0 => Some(v1 - v0),
        _ => None,
    };

    CgroupV2Telemetry {
        cgroup_path: cg_path,
        cpu_quota_cores,
        cpu_nr_periods,
        cpu_nr_throttled,
        cpu_throttled_pct,
        memory_max_bytes,
        memory_high_events_local,
        memory_oom_kill_local,
        effective_ancestor_cpu_quota_cores: anc_cpu,
        effective_ancestor_memory_max_bytes: anc_mem,
        cpuset_effective_cpus: cpuset_cpus,
        ancestor_hierarchy_complete: Some(anc_complete),
        memory_high_events_window_delta,
        memory_oom_kill_window_delta,
    }
}

fn collect_cgroup_v2_telemetry(root_t0: &SysRoot, root_t1: &SysRoot) -> CgroupV2Telemetry {
    let (cg_path_t0, cg_dir_t0, vis_t0) = resolve_cgroup_v2_dir(root_t0);
    let (cg_path_t1, cg_dir_t1, vis_t1) = resolve_cgroup_v2_dir(root_t1);
    let same_cg = vis_t0 && vis_t1 && cg_path_t0 == cg_path_t1;
    let stat_t0 = vis_t0.then(|| read_cgroup_cpu_stat(root_t0, &cg_dir_t0));
    let stat_t1 = read_cgroup_cpu_stat(root_t1, &cg_dir_t1);
    let mem_ev_t0 = vis_t0.then(|| read_cgroup_mem_events_local(root_t0, &cg_dir_t0));
    let mem_ev_t1 = read_cgroup_mem_events_local(root_t1, &cg_dir_t1);
    build_cgroup_v2_from_snapshots(
        root_t1, cg_path_t1, &cg_dir_t1, vis_t1, same_cg, stat_t0, stat_t1, mem_ev_t0, mem_ev_t1,
    )
}

fn collect_balloon_and_vmstat(root: &SysRoot) -> BalloonAndVmstatTelemetry {
    let virtio_balloon_driver_present = root.exists("/sys/bus/virtio/drivers/virtio_balloon");
    let Ok(vmstat) = root.read_to_string("/proc/vmstat") else {
        return BalloonAndVmstatTelemetry {
            virtio_balloon_driver_present,
            balloon_inflate_pages: TriState::unknown("/proc/vmstat unreadable"),
            balloon_deflate_pages: TriState::unknown("/proc/vmstat unreadable"),
            net_ballooned_mib: TriState::unknown("/proc/vmstat unreadable"),
            pgmajfault: TriState::unknown("/proc/vmstat unreadable"),
            allocstall_total: TriState::unknown("/proc/vmstat unreadable"),
            oom_kill_host: TriState::unknown("/proc/vmstat unreadable"),
        };
    };

    let mut inflate: Option<u64> = None;
    let mut deflate: Option<u64> = None;
    let mut pgmajfault: Option<u64> = None;
    let mut allocstall_sum = 0u64;
    let mut saw_allocstall = false;
    let mut oom_kill: Option<u64> = None;

    for line in vmstat.lines() {
        let mut parts = line.split_whitespace();
        let (Some(k), Some(v_str)) = (parts.next(), parts.next()) else {
            continue;
        };
        let Ok(v) = v_str.parse::<u64>() else {
            continue;
        };
        match k {
            "balloon_inflate" => inflate = Some(v),
            "balloon_deflate" => deflate = Some(v),
            "pgmajfault" => pgmajfault = Some(v),
            "oom_kill" => oom_kill = Some(v),
            _ if k.starts_with("allocstall") => {
                allocstall_sum = allocstall_sum.saturating_add(v);
                saw_allocstall = true;
            }
            _ => {}
        }
    }

    let (balloon_inflate_pages, balloon_deflate_pages, net_ballooned_mib) = match (inflate, deflate)
    {
        (Some(inf), Some(def)) => {
            let net_pages = inf as i64 - def as i64;
            let net_mib = (net_pages * 4096) / (1024 * 1024);
            (
                TriState::observed(inf),
                TriState::observed(def),
                TriState::observed(net_mib),
            )
        }
        _ => {
            let reason = if virtio_balloon_driver_present {
                "balloon counters missing in /proc/vmstat"
            } else {
                "virtio_balloon not exposed by hypervisor"
            };
            (
                TriState::unsupported(reason),
                TriState::unsupported(reason),
                TriState::unsupported(reason),
            )
        }
    };

    BalloonAndVmstatTelemetry {
        virtio_balloon_driver_present,
        balloon_inflate_pages,
        balloon_deflate_pages,
        net_ballooned_mib,
        pgmajfault: pgmajfault
            .map(TriState::observed)
            .unwrap_or_else(|| TriState::unknown("pgmajfault missing")),
        allocstall_total: if saw_allocstall {
            TriState::observed(allocstall_sum)
        } else {
            TriState::unknown("allocstall counters missing")
        },
        oom_kill_host: oom_kill
            .map(TriState::observed)
            .unwrap_or_else(|| TriState::unknown("oom_kill missing")),
    }
}

fn read_freq_ratio_pct(root: &SysRoot) -> TriState<f32> {
    match (
        root.read_trimmed("/sys/devices/system/cpu/cpu0/cpufreq/scaling_cur_freq")
            .ok()
            .and_then(|s| s.parse::<f64>().ok()),
        root.read_trimmed("/sys/devices/system/cpu/cpu0/cpufreq/scaling_max_freq")
            .ok()
            .and_then(|s| s.parse::<f64>().ok()),
    ) {
        (Some(cur), Some(max)) if max > 0.0 => TriState::observed(((cur / max) * 100.0) as f32),
        _ => TriState::unsupported("cpufreq scaling sysfs not exposed"),
    }
}

fn read_raw_thermal_throttle_total(root: &SysRoot) -> Option<u64> {
    let core_throt = root
        .read_trimmed("/sys/devices/system/cpu/cpu0/thermal_throttle/core_throttle_count")
        .ok()
        .and_then(|s| s.parse::<u64>().ok());
    let pkg_throt = root
        .read_trimmed("/sys/devices/system/cpu/cpu0/thermal_throttle/package_throttle_count")
        .ok()
        .and_then(|s| s.parse::<u64>().ok());

    match (core_throt, pkg_throt) {
        (Some(c), Some(p)) => Some(c.saturating_add(p)),
        (Some(c), None) => Some(c),
        (None, Some(p)) => Some(p),
        (None, None) => None,
    }
}

fn compute_thermal_throttle_delta(t0: Option<u64>, t1: Option<u64>) -> TriState<u64> {
    match (t0, t1) {
        (Some(v0), Some(v1)) if v1 >= v0 => TriState::observed(v1 - v0),
        (Some(_), Some(_)) => {
            TriState::unknown("CPU thermal_throttle counter reset during sample window")
        }
        (None, Some(_)) => {
            TriState::unknown("missing t0 baseline for CPU thermal_throttle window delta")
        }
        (_, None) => TriState::unsupported("CPU thermal_throttle sysfs not exposed"),
    }
}

fn resolve_root_mount_block_stem(root: &SysRoot) -> Option<String> {
    let mounts_txt = root.read_to_string("/proc/mounts").ok()?;
    let mut root_dev: Option<String> = None;
    for line in mounts_txt.lines() {
        let mut parts = line.split_whitespace();
        let Some(raw_dev) = parts.next() else {
            continue;
        };
        let Some(raw_mp) = parts.next() else {
            continue;
        };
        if crate::inventory::unescape_proc_mounts_field(raw_mp) == "/" {
            root_dev = Some(crate::inventory::unescape_proc_mounts_field(raw_dev));
        }
    }
    let dev = root_dev?;
    crate::inventory::resolve_backing_block_stem(root, &dev)
}

fn collect_primary_disk_counters(root: &SysRoot) -> Option<DiskDeviceCounters> {
    let txt = root.read_to_string("/proc/diskstats").ok()?;
    let preferred_root_stem = resolve_root_mount_block_stem(root);
    let mut fallback_match: Option<DiskDeviceCounters> = None;

    for line in txt.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 14 {
            continue;
        }
        let dev = cols[2];
        let matches_root = preferred_root_stem.as_deref() == Some(dev);
        let is_standard_candidate = matches!(
            dev,
            "vda"
                | "vdb"
                | "sda"
                | "sdb"
                | "xvda"
                | "nvme0n1"
                | "nvme1n1"
                | "mmcblk0"
                | "dm-0"
                | "md0"
                | "rbd0"
        );
        if !matches_root && !is_standard_candidate {
            continue;
        }
        let (
            Ok(reads_completed),
            Ok(sectors_read),
            Ok(writes_completed),
            Ok(sectors_written),
            Ok(io_in_progress),
            Ok(io_time_ms),
            Ok(weighted_io_time_ms),
        ) = (
            cols[3].parse::<u64>(),
            cols[5].parse::<u64>(),
            cols[7].parse::<u64>(),
            cols[9].parse::<u64>(),
            cols[11].parse::<u64>(),
            cols[12].parse::<u64>(),
            cols[13].parse::<u64>(),
        )
        else {
            continue;
        };

        let counters = DiskDeviceCounters {
            device: dev.to_string(),
            reads_completed,
            writes_completed,
            read_bytes: sectors_read.saturating_mul(512),
            write_bytes: sectors_written.saturating_mul(512),
            io_in_progress,
            io_time_ms,
            weighted_io_time_ms,
        };
        if matches_root {
            return Some(counters);
        }
        if fallback_match.is_none() {
            fallback_match = Some(counters);
        }
    }
    fallback_match
}

/// Computes `PressureTelemetry` across two `SysRoot` states separated by `elapsed_us`.
pub fn collect_telemetry_from_pair(
    root_t0: &SysRoot,
    root_t1: &SysRoot,
    elapsed_us: u64,
) -> PressureTelemetry {
    let psi_t0 = read_psi_from_root(root_t0);
    let psi_t1 = read_psi_from_root(root_t1);

    let psi = PsiTelemetry {
        cpu_some: enrich_psi_delta(&psi_t0.cpu_some, psi_t1.cpu_some, elapsed_us),
        mem_some: enrich_psi_delta(&psi_t0.mem_some, psi_t1.mem_some, elapsed_us),
        mem_full: enrich_psi_delta(&psi_t0.mem_full, psi_t1.mem_full, elapsed_us),
        io_some: enrich_psi_delta(&psi_t0.io_some, psi_t1.io_some, elapsed_us),
        io_full: enrich_psi_delta(&psi_t0.io_full, psi_t1.io_full, elapsed_us),
    };

    let cgroup = collect_cgroup_v2_telemetry(root_t0, root_t1);
    let balloon = collect_balloon_and_vmstat(root_t1);
    let (loadavg_1m, loadavg_5m, loadavg_15m) = read_load_averages(root_t1);

    let (cpu_busy_pct, cpu_iowait_pct, cpu_steal_pct) =
        compute_cpu_jiffy_deltas(Some(read_cpu_jiffies(root_t0)), read_cpu_jiffies(root_t1));

    let freq_ratio_pct = read_freq_ratio_pct(root_t1);
    let thermal_throttle_events = compute_thermal_throttle_delta(
        read_raw_thermal_throttle_total(root_t0),
        read_raw_thermal_throttle_total(root_t1),
    );

    PressureTelemetry {
        sample_window_ms: elapsed_us / 1000,
        psi,
        cgroup,
        balloon,
        cpu_thermal: CpuAndThermalTelemetry {
            loadavg_1m,
            loadavg_5m,
            loadavg_15m,
            cpu_busy_pct,
            cpu_iowait_pct,
            cpu_steal_pct,
            freq_ratio_pct,
            thermal_throttle_events,
        },
        primary_disk: collect_primary_disk_counters(root_t1),
    }
}

/// Live two-sample monotonic telemetry collection on the running Linux host.
pub fn collect_live_telemetry(window_ms: u64) -> PressureTelemetry {
    let live = SysRoot::live();
    let psi_t0 = read_psi_from_root(&live);
    let jiffies_t0 = read_cpu_jiffies(&live);
    let thermal_t0 = read_raw_thermal_throttle_total(&live);
    let (cg_path_t0, cg_dir_t0, vis_t0) = resolve_cgroup_v2_dir(&live);
    let cg_t0 = vis_t0.then(|| read_cgroup_cpu_stat(&live, &cg_dir_t0));
    let mem_ev_t0 = vis_t0.then(|| read_cgroup_mem_events_local(&live, &cg_dir_t0));
    let t0 = Instant::now();

    if window_ms > 0 {
        thread::sleep(Duration::from_millis(window_ms));
    }

    let elapsed_us = t0.elapsed().as_micros() as u64;
    let psi_t1 = read_psi_from_root(&live);
    let psi = PsiTelemetry {
        cpu_some: enrich_psi_delta(&psi_t0.cpu_some, psi_t1.cpu_some, elapsed_us),
        mem_some: enrich_psi_delta(&psi_t0.mem_some, psi_t1.mem_some, elapsed_us),
        mem_full: enrich_psi_delta(&psi_t0.mem_full, psi_t1.mem_full, elapsed_us),
        io_some: enrich_psi_delta(&psi_t0.io_some, psi_t1.io_some, elapsed_us),
        io_full: enrich_psi_delta(&psi_t0.io_full, psi_t1.io_full, elapsed_us),
    };

    let (cg_path_t1, cg_dir_t1, vis_t1) = resolve_cgroup_v2_dir(&live);
    let same_cg = window_ms > 0 && vis_t0 && vis_t1 && cg_path_t0 == cg_path_t1;
    let cg_t1 = read_cgroup_cpu_stat(&live, &cg_dir_t1);
    let mem_ev_t1 = read_cgroup_mem_events_local(&live, &cg_dir_t1);
    let cgroup = build_cgroup_v2_from_snapshots(
        &live,
        cg_path_t1,
        &cg_dir_t1,
        vis_t1,
        same_cg,
        if window_ms > 0 { cg_t0 } else { None },
        cg_t1,
        if window_ms > 0 { mem_ev_t0 } else { None },
        mem_ev_t1,
    );

    let balloon = collect_balloon_and_vmstat(&live);
    let (loadavg_1m, loadavg_5m, loadavg_15m) = read_load_averages(&live);

    let (cpu_busy_pct, cpu_iowait_pct, cpu_steal_pct) = compute_cpu_jiffy_deltas(
        if window_ms > 0 {
            Some(jiffies_t0)
        } else {
            None
        },
        read_cpu_jiffies(&live),
    );

    let freq_ratio_pct = read_freq_ratio_pct(&live);
    let thermal_throttle_events = compute_thermal_throttle_delta(
        if window_ms > 0 { thermal_t0 } else { None },
        read_raw_thermal_throttle_total(&live),
    );

    PressureTelemetry {
        sample_window_ms: elapsed_us / 1000,
        psi,
        cgroup,
        balloon,
        cpu_thermal: CpuAndThermalTelemetry {
            loadavg_1m,
            loadavg_5m,
            loadavg_15m,
            cpu_busy_pct,
            cpu_iowait_pct,
            cpu_steal_pct,
            freq_ratio_pct,
            thermal_throttle_events,
        },
        primary_disk: collect_primary_disk_counters(&live),
    }
}
