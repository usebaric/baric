use crate::inventory::collect_host_inventory;
use crate::sysroot::SysRoot;
use baric_core::{
    BaricBundleV1, HostFingerprintV1, HostInventory, JournalFramePayloadV1, JournalFrameV1,
    synthesize_bundle_from_frames, synthesize_bundle_from_frames_with_tz,
};
use std::fs::{self, DirBuilder, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

static ATOMIC_WRITE_SEQ: AtomicU64 = AtomicU64::new(0);

/// Hard ring-journal size ceiling per session (`8 MiB`), preventing unbounded disk growth
/// across multi-week `baric watch` or `baric schedule` runs (`ADR-0002`).
pub const DEFAULT_MAX_SESSION_JOURNAL_BYTES: usize = 8 * 1024 * 1024;

/// Resolves Baric's unprivileged, user-space staged persistence directory without
/// touching `/etc` or `/var/lib`:
/// `explicit` -> `BARIC_STATE_DIR` -> `$XDG_STATE_HOME/baric` -> `$HOME/.local/state/baric` -> `/var/tmp/baric-<euid>`.
pub fn resolve_state_dir(explicit: Option<&Path>) -> PathBuf {
    if let Some(p) = explicit {
        return p.to_path_buf();
    }
    if let Ok(v) = std::env::var("BARIC_STATE_DIR") {
        let trimmed = v.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed);
        }
    }
    if let Ok(xdg) = std::env::var("XDG_STATE_HOME") {
        let trimmed = xdg.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed).join("baric");
        }
    }
    if let Ok(home) = std::env::var("HOME") {
        let trimmed = home.trim();
        if !trimmed.is_empty() && Path::new(trimmed).is_dir() {
            return PathBuf::from(trimmed)
                .join(".local")
                .join("state")
                .join("baric");
        }
    }
    // SAFETY: `geteuid()` is always safe and side-effect-free on Unix.
    let euid = unsafe { libc::geteuid() };
    let base = if Path::new("/var/tmp").is_dir() {
        PathBuf::from("/var/tmp")
    } else {
        std::env::temp_dir()
    };
    base.join(format!("baric-{euid}"))
}

/// Validates user-supplied filename/command tokens (`[A-Za-z0-9._-]`, 1..=64 chars)
/// to block path traversal (`..`, `/`) and shell/systemd unit injection by construction.
pub fn validate_safe_token(label: &str, raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 64 {
        return Err(format!("{label} must be 1..=64 characters"));
    }
    if trimmed == "." || trimmed == ".." {
        return Err(format!("{label} cannot be '.' or '..'"));
    }
    if !trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(format!(
            "{label} '{trimmed}' contains disallowed characters (allowed: [A-Za-z0-9._-])"
        ));
    }
    Ok(trimmed.to_string())
}

fn validate_json_node_label(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 128 {
        return Err("node_id must be 1..=128 characters".to_string());
    }
    if trimmed.chars().any(char::is_control) {
        return Err("node_id cannot contain control characters".to_string());
    }
    Ok(trimmed.to_string())
}

pub fn read_kernel_boot_id(root: &SysRoot) -> Option<String> {
    root.read_trimmed("/proc/sys/kernel/random/boot_id")
        .ok()
        .filter(|s| !s.is_empty())
}

struct SessionFileLock {
    _file: fs::File,
}

impl SessionFileLock {
    fn acquire_path(dir: &Path, lock_filename: &str) -> Result<Self, String> {
        ensure_private_dir(dir)?;
        let lock_path = dir.join(lock_filename);
        let f = OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .mode(0o600)
            .open(&lock_path)
            .map_err(|e| format!("failed to open lock {lock_path:?}: {e}"))?;
        // SAFETY: `f.as_raw_fd()` is a valid open descriptor owned by `f`; `LOCK_EX` blocks
        // concurrent writers across threads/processes and auto-releases when `f` is closed on drop.
        let rc = unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX) };
        if rc != 0 {
            return Err(format!("flock(LOCK_EX) failed on {lock_path:?}"));
        }
        Ok(Self { _file: f })
    }

    fn acquire(sessions_dir: &Path, clean_session: &str) -> Result<Self, String> {
        Self::acquire_path(sessions_dir, &format!(".{clean_session}.lock"))
    }
}

fn ensure_private_dir(dir: &Path) -> Result<(), String> {
    if dir.is_dir() {
        return Ok(());
    }
    let mut builder = DirBuilder::new();
    builder.recursive(true).mode(0o700);
    builder
        .create(dir)
        .map_err(|e| format!("failed to create state dir {dir:?}: {e}"))
}

fn write_atomic_private(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let parent = path
        .parent()
        .ok_or_else(|| format!("missing parent directory for {path:?}"))?;
    ensure_private_dir(parent)?;
    let seq = ATOMIC_WRITE_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_path = parent.join(format!(
        ".tmp-{}-{}-{}",
        path.file_name().and_then(|n| n.to_str()).unwrap_or("baric"),
        std::process::id(),
        seq
    ));
    let mut f = OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .mode(0o600)
        .open(&tmp_path)
        .map_err(|e| format!("failed to open temp state file {tmp_path:?}: {e}"))?;
    if let Err(e) = f.write_all(bytes).and_then(|_| f.sync_data()) {
        drop(f);
        let _ = fs::remove_file(&tmp_path);
        return Err(format!("failed to write temp state file {tmp_path:?}: {e}"));
    }
    drop(f);
    if let Err(e) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!("failed to atomically commit {path:?}: {e}"));
    }
    Ok(())
}

/// Non-invasive user-space staged persistence manager (`host-fingerprint.v1.json` +
/// ring-bounded `sessions/<session_id>.ndjson`).
#[derive(Debug, Clone)]
pub struct StagedJournalStore {
    state_dir: PathBuf,
    max_session_bytes: usize,
}

impl StagedJournalStore {
    pub fn new(state_dir: PathBuf) -> Self {
        Self {
            state_dir,
            max_session_bytes: DEFAULT_MAX_SESSION_JOURNAL_BYTES,
        }
    }

    pub fn with_max_session_bytes(mut self, max_bytes: usize) -> Self {
        self.max_session_bytes = max_bytes.max(1024);
        self
    }

    pub fn state_dir(&self) -> &Path {
        &self.state_dir
    }

    pub fn fingerprint_path(&self) -> PathBuf {
        self.state_dir.join("host-fingerprint.v1.json")
    }

    pub fn sessions_dir(&self) -> PathBuf {
        self.state_dir.join("sessions")
    }

    pub fn session_path(&self, session_id: &str) -> Result<PathBuf, String> {
        let clean = validate_safe_token("session_id", session_id)?;
        Ok(self.sessions_dir().join(format!("{clean}.ndjson")))
    }

    pub fn read_cached_fingerprint(&self) -> Option<HostFingerprintV1> {
        let raw = fs::read_to_string(self.fingerprint_path()).ok()?;
        let fp: HostFingerprintV1 = serde_json::from_str(&raw).ok()?;
        if fp.schema_version == HostFingerprintV1::SCHEMA_VERSION {
            Some(fp)
        } else {
            None
        }
    }

    /// Loads `host-fingerprint.v1.json` if its `boot_id` and `node_id` match the running kernel;
    /// otherwise collects a fresh `HostInventory` and refreshes the cache atomically.
    /// Returns `(fingerprint, refreshed_now)`.
    fn cache_hit_valid(
        existing: &HostFingerprintV1,
        clean_node: &str,
        current_boot: Option<&str>,
        now_unix: u64,
    ) -> bool {
        if existing.node_id != clean_node {
            return false;
        }
        if existing.matches_boot_id(current_boot) {
            return true;
        }
        // Restricted containers (e.g. OpenVZ) that mask `boot_id` reuse cached fingerprint for up to 1h
        existing.boot_id.is_none()
            && current_boot.is_none()
            && now_unix.saturating_sub(existing.captured_at_unix) <= 3600
    }

    pub fn save_fingerprint(
        &self,
        root: &SysRoot,
        node_id: &str,
        now_unix: u64,
        inventory: &HostInventory,
    ) -> Result<(HostFingerprintV1, bool), String> {
        let clean_node = validate_json_node_label(node_id)?;
        let _guard = SessionFileLock::acquire_path(&self.state_dir, ".fingerprint.lock")?;
        let current_boot = read_kernel_boot_id(root);
        let refreshed = !self.read_cached_fingerprint().is_some_and(|ex| {
            Self::cache_hit_valid(&ex, &clean_node, current_boot.as_deref(), now_unix)
        });
        let fp = HostFingerprintV1::new(clean_node, current_boot, now_unix, inventory.clone());
        let encoded = serde_json::to_vec_pretty(&fp)
            .map_err(|e| format!("failed to serialize HostFingerprintV1: {e}"))?;
        write_atomic_private(&self.fingerprint_path(), &encoded)?;
        Ok((fp, refreshed))
    }

    pub fn load_or_refresh_fingerprint(
        &self,
        root: &SysRoot,
        node_id: &str,
        now_unix: u64,
    ) -> Result<(HostFingerprintV1, bool), String> {
        let clean_node = validate_json_node_label(node_id)?;
        let _guard = SessionFileLock::acquire_path(&self.state_dir, ".fingerprint.lock")?;
        let current_boot = read_kernel_boot_id(root);
        if let Some(existing) = self.read_cached_fingerprint()
            && Self::cache_hit_valid(&existing, &clean_node, current_boot.as_deref(), now_unix)
        {
            return Ok((existing, false));
        }

        let inv = collect_host_inventory(root);
        let fp = HostFingerprintV1::new(clean_node, current_boot, now_unix, inv);
        let encoded = serde_json::to_vec_pretty(&fp)
            .map_err(|e| format!("failed to serialize HostFingerprintV1: {e}"))?;
        write_atomic_private(&self.fingerprint_path(), &encoded)?;
        Ok((fp, true))
    }

    /// Appends a single `JournalFrameV1` record to `sessions/<session_id>.ndjson`.
    /// When appending would exceed `self.max_session_bytes` (default `8 MiB`), compacts the
    /// oldest frames while preserving the newest `InventorySnapshot` frame (when space permits)
    /// so the session remains self-contained for `baric analyze`.
    pub fn append_frame(
        &self,
        session_id: &str,
        node_id: &str,
        boot_id: Option<String>,
        captured_at_unix: u64,
        payload: JournalFramePayloadV1,
    ) -> Result<JournalFrameV1, String> {
        let clean_session = validate_safe_token("session_id", session_id)?;
        let _guard = SessionFileLock::acquire(&self.sessions_dir(), &clean_session)?;
        self.append_frame_locked(&clean_session, node_id, boot_id, captured_at_unix, payload)
    }

    fn append_frame_locked(
        &self,
        clean_session: &str,
        node_id: &str,
        boot_id: Option<String>,
        captured_at_unix: u64,
        payload: JournalFramePayloadV1,
    ) -> Result<JournalFrameV1, String> {
        let clean_node = validate_json_node_label(node_id)?;
        let path = self.session_path(clean_session)?;
        ensure_private_dir(&self.sessions_dir())?;

        let existing_frames = if path.is_file() {
            Self::truncate_incomplete_tail_locked(&path)?;
            self.read_session_frames(clean_session)?
        } else {
            Vec::new()
        };
        let next_seq = existing_frames
            .last()
            .map(|f| f.seq.saturating_add(1))
            .unwrap_or(1);

        let frame = JournalFrameV1::new(
            clean_session.to_string(),
            next_seq,
            captured_at_unix,
            clean_node,
            boot_id,
            payload,
        );
        let mut new_line = serde_json::to_vec(&frame)
            .map_err(|e| format!("failed to serialize JournalFrameV1: {e}"))?;
        new_line.push(b'\n');

        if new_line.len() > self.max_session_bytes {
            return Err(format!(
                "single journal frame ({} B) exceeds session journal cap ({} B)",
                new_line.len(),
                self.max_session_bytes
            ));
        }
        let cur_len = fs::metadata(&path).map(|m| m.len() as usize).unwrap_or(0);
        if cur_len + new_line.len() <= self.max_session_bytes {
            let mut f = OpenOptions::new()
                .create(true)
                .append(true)
                .mode(0o600)
                .open(&path)
                .map_err(|e| format!("failed to open journal {path:?}: {e}"))?;
            f.write_all(&new_line)
                .map_err(|e| format!("failed to append journal frame to {path:?}: {e}"))?;
            return Ok(frame);
        }

        // Ring compaction: retain suffix of frames fitting within `max_session_bytes`,
        // pinning the newest `InventorySnapshot` whenever `inv_len + new_len <= max_session_bytes`.
        let mut all_lines: Vec<(bool, Vec<u8>)> = Vec::with_capacity(existing_frames.len() + 1);
        for ef in &existing_frames {
            let is_inv = matches!(ef.frame, JournalFramePayloadV1::InventorySnapshot(_));
            if let Ok(mut b) = serde_json::to_vec(ef) {
                b.push(b'\n');
                all_lines.push((is_inv, b));
            }
        }
        let new_is_inv = matches!(frame.frame, JournalFramePayloadV1::InventorySnapshot(_));
        let new_line_len = new_line.len();
        all_lines.push((new_is_inv, new_line));

        let last_idx = all_lines.len() - 1;
        let pinned_inv_idx = all_lines
            .iter()
            .rposition(|(is_inv, _)| *is_inv)
            .filter(|&idx| {
                idx == last_idx
                    || all_lines[idx].1.len().saturating_add(new_line_len) <= self.max_session_bytes
            });

        let mut budget = self.max_session_bytes.saturating_sub(new_line_len);
        if let Some(inv_idx) = pinned_inv_idx
            && inv_idx != last_idx
        {
            budget = budget.saturating_sub(all_lines[inv_idx].1.len());
        }

        let mut keep_indices = vec![last_idx];
        if let Some(inv_idx) = pinned_inv_idx
            && inv_idx != last_idx
        {
            keep_indices.push(inv_idx);
        }

        for idx in (0..last_idx).rev() {
            if Some(idx) == pinned_inv_idx {
                continue;
            }
            let line_len = all_lines[idx].1.len();
            if line_len <= budget {
                budget -= line_len;
                keep_indices.push(idx);
            } else {
                break;
            }
        }
        keep_indices.sort_unstable();

        let mut compacted = Vec::with_capacity(self.max_session_bytes);
        for idx in keep_indices {
            compacted.extend_from_slice(&all_lines[idx].1);
        }
        write_atomic_private(&path, &compacted)?;
        Ok(frame)
    }

    /// Ensures `session_id` has an up-to-date `InventorySnapshot` matching `fp`'s `(node_id, boot_id)`
    /// (independent of whether another session already refreshed the global fingerprint cache).
    /// Returns `Ok(true)` when a fresh `InventorySnapshot` frame was appended to `session_id`.
    pub fn ensure_session_inventory(
        &self,
        session_id: &str,
        fp: &HostFingerprintV1,
        captured_at_unix: u64,
    ) -> Result<bool, String> {
        let clean_session = validate_safe_token("session_id", session_id)?;
        let _guard = SessionFileLock::acquire(&self.sessions_dir(), &clean_session)?;
        let path = self.session_path(&clean_session)?;
        let up_to_date = if path.is_file() {
            let frames = self.read_session_frames(&clean_session)?;
            frames
                .iter()
                .rev()
                .find(|f| matches!(f.frame, JournalFramePayloadV1::InventorySnapshot(_)))
                .is_some_and(|last_inv| {
                    if last_inv.node_id != fp.node_id {
                        return false;
                    }
                    match (last_inv.boot_id.as_deref(), fp.boot_id.as_deref()) {
                        (Some(a), Some(b)) => a == b,
                        (None, None) => {
                            captured_at_unix.saturating_sub(last_inv.captured_at_unix) <= 3600
                        }
                        _ => false,
                    }
                })
        } else {
            false
        };

        if up_to_date {
            return Ok(false);
        }

        self.append_frame_locked(
            &clean_session,
            &fp.node_id,
            fp.boot_id.clone(),
            captured_at_unix,
            JournalFramePayloadV1::InventorySnapshot(fp.inventory.clone()),
        )?;
        Ok(true)
    }

    /// Repairs an unterminated trailing line left by an interrupted append (`ENOSPC` / `SIGKILL`)
    /// while caller holds `SessionFileLock`.
    fn truncate_incomplete_tail_locked(path: &Path) -> Result<(), String> {
        let raw = fs::read(path).map_err(|e| format!("failed to read {path:?}: {e}"))?;
        if raw.is_empty() || raw.ends_with(b"\n") {
            return Ok(());
        }
        let valid_len = raw
            .iter()
            .rposition(|&b| b == b'\n')
            .map(|idx| idx + 1)
            .unwrap_or(0);
        let f = OpenOptions::new()
            .write(true)
            .open(path)
            .map_err(|e| format!("failed to open {path:?} for tail recovery: {e}"))?;
        f.set_len(valid_len as u64)
            .and_then(|_| f.sync_data())
            .map_err(|e| format!("failed to truncate torn journal tail on {path:?}: {e}"))
    }

    pub fn read_session_frames(&self, session_id: &str) -> Result<Vec<JournalFrameV1>, String> {
        let path = self.session_path(session_id)?;
        let raw = fs::read_to_string(&path)
            .map_err(|e| format!("failed to open session journal {path:?}: {e}"))?;
        let ends_with_nl = raw.ends_with('\n');
        let lines: Vec<&str> = raw.split('\n').collect();
        let mut out = Vec::new();
        for (idx, line) in lines.iter().enumerate() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let is_unterminated_tail = !ends_with_nl && idx + 1 == lines.len();
            match serde_json::from_str::<JournalFrameV1>(trimmed) {
                Ok(frame) => out.push(frame),
                Err(_) if is_unterminated_tail => {
                    // Ignore torn trailing write from interrupted process; complete lines remain strict.
                    break;
                }
                Err(e) => {
                    return Err(format!("corrupt journal JSON at line {}: {e}", idx + 1));
                }
            }
        }
        Ok(out)
    }

    pub fn list_sessions(&self) -> Result<Vec<String>, String> {
        let dir = self.sessions_dir();
        if !dir.is_dir() {
            return Ok(Vec::new());
        }
        let mut names = Vec::new();
        let entries =
            fs::read_dir(&dir).map_err(|e| format!("failed to list sessions in {dir:?}: {e}"))?;
        for ent in entries.flatten() {
            let path = ent.path();
            if path.extension().and_then(|e| e.to_str()) == Some("ndjson")
                && let Some(stem) = path.file_stem().and_then(|s| s.to_str())
            {
                names.push(stem.to_string());
            }
        }
        names.sort();
        Ok(names)
    }

    pub fn synthesize_session_bundle(
        &self,
        session_id: &str,
        now_unix: u64,
    ) -> Result<BaricBundleV1, String> {
        let frames = self.read_session_frames(session_id)?;
        let fallback_fp = self.read_cached_fingerprint();
        synthesize_bundle_from_frames(session_id, now_unix, fallback_fp, &frames)
    }

    pub fn synthesize_session_bundle_with_tz(
        &self,
        session_id: &str,
        now_unix: u64,
        tz_offset_mins: i32,
    ) -> Result<BaricBundleV1, String> {
        let frames = self.read_session_frames(session_id)?;
        let fallback_fp = self.read_cached_fingerprint();
        synthesize_bundle_from_frames_with_tz(
            session_id,
            now_unix,
            fallback_fp,
            &frames,
            tz_offset_mins,
        )
    }

    /// Cleanly removes Baric's staged `host-fingerprint.v1.json` and `sessions/` directory,
    /// returning total reclaimed bytes without touching unrelated parent paths.
    pub fn purge(&self) -> Result<u64, String> {
        let mut reclaimed = 0u64;
        let fp = self.fingerprint_path();
        if fp.is_file() {
            reclaimed += fs::metadata(&fp).map(|m| m.len()).unwrap_or(0);
            fs::remove_file(&fp).map_err(|e| format!("failed to remove {fp:?}: {e}"))?;
        }
        let sdir = self.sessions_dir();
        if sdir.is_dir() {
            if let Ok(entries) = fs::read_dir(&sdir) {
                for ent in entries.flatten() {
                    let p = ent.path();
                    if p.is_file() {
                        reclaimed += fs::metadata(&p).map(|m| m.len()).unwrap_or(0);
                        let _ = fs::remove_file(&p);
                    }
                }
            }
            let _ = fs::remove_dir(&sdir);
        }
        if self.state_dir.is_dir()
            && let Ok(entries) = fs::read_dir(&self.state_dir)
        {
            for ent in entries.flatten() {
                let p = ent.path();
                if let Some(name) = p.file_name().and_then(|n| n.to_str())
                    && (name == ".fingerprint.lock" || name.starts_with(".tmp-"))
                    && p.is_file()
                {
                    reclaimed += fs::metadata(&p).map(|m| m.len()).unwrap_or(0);
                    let _ = fs::remove_file(&p);
                }
            }
        }
        let _ = fs::remove_dir(&self.state_dir);
        Ok(reclaimed)
    }
}

fn validate_binary_path_for_template(bin_path: &Path) -> Result<String, String> {
    let s = bin_path
        .to_str()
        .ok_or_else(|| "binary path is not valid UTF-8".to_string())?;
    if s.is_empty()
        || !s.starts_with('/')
        || s.chars().any(|c| {
            c.is_control()
                || c.is_whitespace()
                || matches!(
                    c,
                    ';' | '&' | '|' | '$' | '`' | '\'' | '"' | '>' | '<' | '\\'
                )
        })
    {
        return Err(format!(
            "binary path '{s}' must be an absolute path without whitespace or shell metacharacters"
        ));
    }
    Ok(s.to_string())
}

/// Detects the host's local UTC offset in minutes (`[-840, 840]`) at `unix_secs` via `localtime_r`.
pub fn detect_local_utc_offset_mins(unix_secs: u64) -> i32 {
    let Ok(t) = unix_secs.try_into() else {
        return 0;
    };
    // SAFETY: `tm` is zero-initialized POD and `localtime_r` is thread-safe without mutating globals.
    unsafe {
        let mut tm: libc::tm = std::mem::zeroed();
        if libc::localtime_r(&t, &mut tm).is_null() {
            return 0;
        }
        ((tm.tm_gmtoff / 60) as i32).clamp(-840, 840)
    }
}

/// Renders non-invasive user-level `systemd --user` `.service` and `.timer` units (`0` `/etc` writes,
/// `Nice=19`, `IOSchedulingClass=idle`, `NoNewPrivileges=true`, `ProtectSystem=strict`).
pub fn render_systemd_user_units(
    binary_path: &Path,
    session_id: &str,
    node_id: &str,
    interval_minutes: u32,
) -> Result<(String, String), String> {
    render_systemd_user_units_with_opts(binary_path, session_id, node_id, interval_minutes, false)
}

pub fn render_systemd_user_units_with_opts(
    binary_path: &Path,
    session_id: &str,
    node_id: &str,
    interval_minutes: u32,
    with_sweep: bool,
) -> Result<(String, String), String> {
    let bin = validate_binary_path_for_template(binary_path)?;
    let sess = validate_safe_token("session_id", session_id)?;
    let node = validate_safe_token("node_id", node_id)?;
    let mins = interval_minutes.clamp(1, 1440);
    let sweep_flags = if with_sweep {
        " --with-sweep --fast"
    } else {
        ""
    };

    let service = format!(
        "[Unit]\n\
Description=Baric Unprivileged Read-Only Pressure Watch ({sess})\n\
Documentation=https://usebaric.com/docs/watch\n\
\n\
[Service]\n\
Type=oneshot\n\
Nice=19\n\
IOSchedulingClass=idle\n\
NoNewPrivileges=true\n\
ProtectSystem=strict\n\
ProtectHome=read-only\n\
PrivateTmp=true\n\
StateDirectory=baric\n\
ReadWritePaths=-%S/baric\n\
ExecStart={bin} watch --session {sess} --node-id {node} --samples 1 --window-ms 200 --offline{sweep_flags} --quiet\n"
    );

    let timer = format!(
        "[Unit]\n\
Description=Periodic timer for Baric Read-Only Pressure Watch ({sess})\n\
\n\
[Timer]\n\
OnBootSec=2m\n\
OnUnitActiveSec={mins}m\n\
RandomizedDelaySec=15s\n\
Persistent=true\n\
\n\
[Install]\n\
WantedBy=timers.target\n"
    );

    Ok((service, timer))
}

/// Renders a single-line unprivileged user `crontab` entry (`crontab -e`) running at `nice -n 19`.
pub fn render_user_crontab_line(
    binary_path: &Path,
    session_id: &str,
    node_id: &str,
    interval_minutes: u32,
) -> Result<String, String> {
    render_user_crontab_line_with_opts(binary_path, session_id, node_id, interval_minutes, false)
}

pub fn render_user_crontab_line_with_opts(
    binary_path: &Path,
    session_id: &str,
    node_id: &str,
    interval_minutes: u32,
    with_sweep: bool,
) -> Result<String, String> {
    let bin = validate_binary_path_for_template(binary_path)?;
    let sess = validate_safe_token("session_id", session_id)?;
    let node = validate_safe_token("node_id", node_id)?;
    let mins = interval_minutes.clamp(1, 59);
    let sweep_flags = if with_sweep {
        " --with-sweep --fast"
    } else {
        ""
    };
    Ok(format!(
        "*/{mins} * * * * /usr/bin/nice -n 19 {bin} watch --session {sess} --node-id {node} --samples 1 --window-ms 200 --offline{sweep_flags} --quiet >/dev/null 2>&1"
    ))
}
