use serde::{Deserialize, Serialize};

/// Honest three-state representation for Linux kernel and hypervisor telemetry.
/// Never substitutes `0` when a container runtime (e.g. LXC/OpenVZ) or older kernel
/// hides `/proc/pressure/*`, cgroup limits, or hypervisor balloon counters.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum TriState<T> {
    Observed { value: T },
    Unknown { reason: String },
    Unsupported { reason: String },
}

impl<T> TriState<T> {
    pub fn observed(value: T) -> Self {
        Self::Observed { value }
    }

    pub fn unknown(reason: impl Into<String>) -> Self {
        Self::Unknown {
            reason: reason.into(),
        }
    }

    pub fn unsupported(reason: impl Into<String>) -> Self {
        Self::Unsupported {
            reason: reason.into(),
        }
    }

    pub fn as_observed(&self) -> Option<&T> {
        match self {
            Self::Observed { value } => Some(value),
            Self::Unknown { .. } | Self::Unsupported { .. } => None,
        }
    }

    pub fn is_observed(&self) -> bool {
        matches!(self, Self::Observed { .. })
    }

    pub fn missing_reason(&self) -> Option<&str> {
        match self {
            Self::Observed { .. } => None,
            Self::Unknown { reason } | Self::Unsupported { reason } => Some(reason.as_str()),
        }
    }

    pub fn map<U, F: FnOnce(T) -> U>(self, f: F) -> TriState<U> {
        match self {
            Self::Observed { value } => TriState::Observed { value: f(value) },
            Self::Unknown { reason } => TriState::Unknown { reason },
            Self::Unsupported { reason } => TriState::Unsupported { reason },
        }
    }
}
