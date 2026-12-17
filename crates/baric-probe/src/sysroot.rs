use std::fs;
use std::io;
use std::path::{Path, PathBuf};

/// Abstraction over `/` allowing deterministic synthetic testing of `/proc` and `/sys`
/// across KVM, VMware, Xen, Hyper-V, LXC/LXCFS, OpenVZ, VDS, and Bare-Metal snapshots.
#[derive(Debug, Clone)]
pub struct SysRoot {
    root: PathBuf,
    live: bool,
}

impl SysRoot {
    pub fn live() -> Self {
        Self {
            root: PathBuf::from("/"),
            live: true,
        }
    }

    pub fn from_dir(path: impl Into<PathBuf>) -> Self {
        Self {
            root: path.into(),
            live: false,
        }
    }

    pub fn is_live(&self) -> bool {
        self.live
    }

    pub fn join(&self, rel: &str) -> PathBuf {
        let clean = rel.trim_start_matches('/');
        if clean.is_empty() {
            self.root.clone()
        } else {
            self.root.join(clean)
        }
    }

    pub fn exists(&self, rel: &str) -> bool {
        self.join(rel).exists()
    }

    pub fn read_to_string(&self, rel: &str) -> io::Result<String> {
        fs::read_to_string(self.join(rel))
    }

    pub fn read_trimmed(&self, rel: &str) -> io::Result<String> {
        self.read_to_string(rel).map(|s| s.trim().to_string())
    }

    pub fn read_dir_names(&self, rel: &str) -> Vec<String> {
        let Ok(entries) = fs::read_dir(self.join(rel)) else {
            return Vec::new();
        };
        let mut names: Vec<String> = entries
            .flatten()
            .filter_map(|e| e.file_name().into_string().ok())
            .collect();
        names.sort();
        names
    }

    pub fn root_path(&self) -> &Path {
        &self.root
    }
}
