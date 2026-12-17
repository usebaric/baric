use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Lifecycle stability tier of a Baric feature flag.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FlagStage {
    /// Production-vetted capability enabled by default.
    Stable,
    /// Stage-0 active rollout enabled by default, remotely kill-switchable.
    Beta,
    /// Probes targeting third-party non-contractual endpoints whose wire rules mutate
    /// frequently (e.g. YouTube `innertube` / `PO Token`); disabled by default so routine
    /// runs stay deterministic unless explicitly opted in.
    VolatileUpstream,
    /// Early preview capability; disabled by default.
    Experimental,
}

impl FlagStage {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Stable => "stable",
            Self::Beta => "beta",
            Self::VolatileUpstream => "volatile_upstream",
            Self::Experimental => "experimental",
        }
    }
}

/// Provenance showing which configuration layer decided a flag's effective state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FlagSource {
    Default,
    ManifestFile,
    KillSwitch,
    Env,
    Cli,
}

impl FlagSource {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Default => "default",
            Self::ManifestFile => "manifest",
            Self::KillSwitch => "kill_switch",
            Self::Env => "env:BARIC_FF",
            Self::Cli => "cli:--ff",
        }
    }
}

/// Canonical system-wide and CLI feature flags shared across `baric-core`, `baric-probe`,
/// `baric-cli`, and remote control planes (`baric.flags.v1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum FeatureFlagId {
    #[serde(rename = "net.reddit_anon")]
    NetRedditAnon,
    #[serde(rename = "net.gemini_api")]
    NetGeminiApi,
    #[serde(rename = "net.ai_apis")]
    NetAiApis,
    #[serde(rename = "net.youtube_innertube")]
    NetYoutubeInnertube,
    #[serde(rename = "net.http3_quic")]
    NetHttp3Quic,
    #[serde(rename = "net.cn_return_hops")]
    NetCnReturnHops,
    #[serde(rename = "bench.wdl_compute")]
    BenchWdlCompute,
    #[serde(rename = "bench.storage_interference")]
    BenchStorageInterference,
    #[serde(rename = "bench.storage_qos")]
    BenchStorageQos,
    #[serde(rename = "bench.vfs_meta")]
    BenchVfsMeta,
    #[serde(rename = "bench.bundler_burst")]
    BenchBundlerBurst,
    #[serde(rename = "bench.edge_tls_static")]
    BenchEdgeTlsStatic,
    #[serde(rename = "telemetry.otlp_export")]
    TelemetryOtlpExport,
}

impl FeatureFlagId {
    pub const ALL: &'static [FeatureFlagId] = &[
        Self::NetRedditAnon,
        Self::NetGeminiApi,
        Self::NetAiApis,
        Self::NetYoutubeInnertube,
        Self::NetHttp3Quic,
        Self::NetCnReturnHops,
        Self::BenchWdlCompute,
        Self::BenchStorageInterference,
        Self::BenchStorageQos,
        Self::BenchVfsMeta,
        Self::BenchBundlerBurst,
        Self::BenchEdgeTlsStatic,
        Self::TelemetryOtlpExport,
    ];

    pub fn key(&self) -> &'static str {
        match self {
            Self::NetRedditAnon => "net.reddit_anon",
            Self::NetGeminiApi => "net.gemini_api",
            Self::NetAiApis => "net.ai_apis",
            Self::NetYoutubeInnertube => "net.youtube_innertube",
            Self::NetHttp3Quic => "net.http3_quic",
            Self::NetCnReturnHops => "net.cn_return_hops",
            Self::BenchWdlCompute => "bench.wdl_compute",
            Self::BenchStorageInterference => "bench.storage_interference",
            Self::BenchStorageQos => "bench.storage_qos",
            Self::BenchVfsMeta => "bench.vfs_meta",
            Self::BenchBundlerBurst => "bench.bundler_burst",
            Self::BenchEdgeTlsStatic => "bench.edge_tls_static",
            Self::TelemetryOtlpExport => "telemetry.otlp_export",
        }
    }

    pub fn stage(&self) -> FlagStage {
        match self {
            Self::NetRedditAnon => FlagStage::Stable,
            Self::NetGeminiApi => FlagStage::Stable,
            Self::NetAiApis => FlagStage::Stable,
            Self::NetYoutubeInnertube => FlagStage::VolatileUpstream,
            Self::NetHttp3Quic => FlagStage::Stable,
            Self::NetCnReturnHops => FlagStage::Stable,
            Self::BenchWdlCompute => FlagStage::Stable,
            Self::BenchStorageInterference => FlagStage::Stable,
            Self::BenchStorageQos => FlagStage::Stable,
            Self::BenchVfsMeta => FlagStage::Stable,
            Self::BenchBundlerBurst => FlagStage::Stable,
            Self::BenchEdgeTlsStatic => FlagStage::Stable,
            Self::TelemetryOtlpExport => FlagStage::Stable,
        }
    }

    pub fn default_enabled(&self) -> bool {
        match self.stage() {
            FlagStage::Stable | FlagStage::Beta => true,
            FlagStage::VolatileUpstream | FlagStage::Experimental => false,
        }
    }

    pub fn owner(&self) -> &'static str {
        match self {
            Self::NetRedditAnon
            | Self::NetGeminiApi
            | Self::NetAiApis
            | Self::NetYoutubeInnertube
            | Self::NetHttp3Quic
            | Self::NetCnReturnHops => "net_posture",
            Self::BenchWdlCompute
            | Self::BenchStorageInterference
            | Self::BenchStorageQos
            | Self::BenchVfsMeta
            | Self::BenchBundlerBurst
            | Self::BenchEdgeTlsStatic => "bench",
            Self::TelemetryOtlpExport => "otlp",
        }
    }

    pub fn description(&self) -> &'static str {
        match self {
            Self::NetRedditAnon => {
                "Dual-stack Reddit snooserv anonymous JSON vs OAuth-wall classifier"
            }
            Self::NetGeminiApi => {
                "Dual-stack Google Gemini API zero-key Geo-IP & billing-tier classifier"
            }
            Self::NetAiApis => {
                "Dual-stack OpenAI API, ChatGPT/Codex backend & Anthropic API zero-key egress/Turnstile classifier"
            }
            Self::NetYoutubeInnertube => {
                "Dual-stack YouTube innertube/v1/player bot-wall (LOGIN_REQUIRED) & PO-token probe (volatile upstream rules)"
            }
            Self::NetHttp3Quic => {
                "Dual-stack RFC 9000 UDP 443 QUIC Version Negotiation & 1200B PMTU reachability probe"
            }
            Self::NetCnReturnHops => {
                "Unprivileged Linux IP_RECVERR CN return-route backbone tier classifier"
            }
            Self::BenchWdlCompute => {
                "WDL Datacenter Tax 4-kernel compute micro-benchmark (memcpy/hash/compress/ChaCha20)"
            }
            Self::BenchStorageInterference => {
                "Read-under-Write QD1 4K storage tail-latency interference probe"
            }
            Self::BenchStorageQos => {
                "Track D bounded High-Queue (QD16) 4K random IOPS ceiling & 1M sequential pipe width probe"
            }
            Self::BenchVfsMeta => {
                "Track B VFS small-file metadata storm probe (Next.js/node_modules/git status latency)"
            }
            Self::BenchBundlerBurst => {
                "Track B multi-core bundler AST burst & futex synchronization barrier straggler probe"
            }
            Self::BenchEdgeTlsStatic => {
                "Track C TLS 1.3 ECDHE/AEAD crypto, listener-free socketpair sendfile & UDP burst pacing probe"
            }
            Self::TelemetryOtlpExport => {
                "OTLP/HTTP JSON v1/metrics and v1/logs telemetry push exporter"
            }
        }
    }

    /// Parses canonical dot keys (`net.youtube_innertube`) and ergonomic CLI aliases (`youtube_innertube`, `youtube`).
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "net.reddit_anon" | "reddit_anon" | "reddit" => Some(Self::NetRedditAnon),
            "net.gemini_api" | "gemini_api" | "gemini" => Some(Self::NetGeminiApi),
            "net.ai_apis" | "ai_apis" | "ai" => Some(Self::NetAiApis),
            "net.youtube_innertube" | "youtube_innertube" | "youtube" => {
                Some(Self::NetYoutubeInnertube)
            }
            "net.http3_quic" | "http3_quic" | "http3" | "quic" => Some(Self::NetHttp3Quic),
            "net.cn_return_hops" | "cn_return_hops" | "cn_routes" => Some(Self::NetCnReturnHops),
            "bench.wdl_compute" | "wdl_compute" => Some(Self::BenchWdlCompute),
            "bench.storage_interference" | "storage_interference" => {
                Some(Self::BenchStorageInterference)
            }
            "bench.storage_qos" | "storage_qos" => Some(Self::BenchStorageQos),
            "bench.vfs_meta" | "vfs_meta" => Some(Self::BenchVfsMeta),
            "bench.bundler_burst" | "bundler_burst" => Some(Self::BenchBundlerBurst),
            "bench.edge_tls_static" | "edge_tls_static" | "edge_https" => {
                Some(Self::BenchEdgeTlsStatic)
            }
            "telemetry.otlp_export" | "otlp_export" => Some(Self::TelemetryOtlpExport),
            _ => None,
        }
    }
}

/// Wire contract (`baric.flags.v1`) shared between `$XDG_CONFIG_HOME/baric/flags.json`
/// and Cloud Worker `GET /v1/flags` for remote overrides and upstream kill-switches.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FlagManifestV1 {
    pub schema_version: String,
    pub updated_at_unix: u64,
    #[serde(default)]
    pub overrides: BTreeMap<String, bool>,
    #[serde(default)]
    pub kill_switches: Vec<String>,
    #[serde(default)]
    pub notes: BTreeMap<String, String>,
}

impl FlagManifestV1 {
    pub const SCHEMA_VERSION: &'static str = "baric.flags.v1";

    pub fn default_template(now_unix: u64) -> Self {
        let mut overrides = BTreeMap::new();
        for id in FeatureFlagId::ALL {
            overrides.insert(id.key().to_string(), id.default_enabled());
        }
        let mut notes = BTreeMap::new();
        notes.insert(
            FeatureFlagId::NetYoutubeInnertube.key().to_string(),
            "Disabled by default due to frequent upstream YouTube innertube client/PO-token rule changes; enable via --ff +net.youtube_innertube or overrides.".to_string(),
        );
        Self {
            schema_version: Self::SCHEMA_VERSION.to_string(),
            updated_at_unix: now_unix,
            overrides,
            kill_switches: Vec::new(),
            notes,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvaluatedFeatureFlag {
    pub key: String,
    pub stage: FlagStage,
    pub default_enabled: bool,
    pub enabled: bool,
    pub source: FlagSource,
    pub owner: String,
    pub description: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct FlagEntryState {
    enabled: bool,
    source: FlagSource,
    note: Option<String>,
}

/// Deterministic 4-layer feature flag resolver:
/// `Default < ManifestFile < KillSwitch (blocks ambient Env) < Explicit CLI (--ff)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FeatureFlagSet {
    entries: BTreeMap<FeatureFlagId, FlagEntryState>,
}

impl Default for FeatureFlagSet {
    fn default() -> Self {
        Self::defaults()
    }
}

impl FeatureFlagSet {
    pub fn defaults() -> Self {
        let mut entries = BTreeMap::new();
        for &id in FeatureFlagId::ALL {
            entries.insert(
                id,
                FlagEntryState {
                    enabled: id.default_enabled(),
                    source: FlagSource::Default,
                    note: None,
                },
            );
        }
        Self { entries }
    }

    pub fn is_enabled(&self, id: FeatureFlagId) -> bool {
        self.entries
            .get(&id)
            .map(|e| e.enabled)
            .unwrap_or_else(|| id.default_enabled())
    }

    pub fn source_of(&self, id: FeatureFlagId) -> FlagSource {
        self.entries
            .get(&id)
            .map(|e| e.source)
            .unwrap_or(FlagSource::Default)
    }

    /// Applies a `baric.flags.v1` JSON manifest. Unknown future flag keys are tolerated
    /// so older CLI binaries never crash when reading a newer Cloud flag manifest.
    pub fn apply_manifest(&mut self, manifest: &FlagManifestV1) -> Result<(), String> {
        if manifest.schema_version != FlagManifestV1::SCHEMA_VERSION {
            return Err(format!(
                "unsupported feature flag manifest schema '{}' (expected '{}')",
                manifest.schema_version,
                FlagManifestV1::SCHEMA_VERSION
            ));
        }

        for (raw_key, &val) in &manifest.overrides {
            if let Some(id) = FeatureFlagId::parse(raw_key)
                && let Some(entry) = self.entries.get_mut(&id)
            {
                let note = manifest
                    .notes
                    .get(id.key())
                    .or_else(|| manifest.notes.get(raw_key))
                    .cloned();
                if val != id.default_enabled() || note.is_some() {
                    entry.enabled = val;
                    entry.source = FlagSource::ManifestFile;
                    entry.note = note;
                }
            }
        }

        for raw_ks in &manifest.kill_switches {
            if let Some(id) = FeatureFlagId::parse(raw_ks)
                && let Some(entry) = self.entries.get_mut(&id)
            {
                entry.enabled = false;
                entry.source = FlagSource::KillSwitch;
                entry.note = manifest
                    .notes
                    .get(id.key())
                    .or_else(|| manifest.notes.get(raw_ks))
                    .cloned()
                    .or_else(|| Some("disabled by manifest kill_switch".to_string()));
            }
        }

        Ok(())
    }

    /// Applies a comma-separated feature-flag expression such as:
    /// `+net.youtube_innertube,-net.cn_return_hops` or `net.youtube_innertube=true` or `+all_volatile`.
    ///
    /// Safety invariant: an active `KillSwitch` blocks ambient `FlagSource::Env` overrides
    /// (protecting background `watch`/cron jobs), while explicit `FlagSource::Cli` (`--ff`)
    /// overrides everything for intentional interactive troubleshooting.
    pub fn apply_expr(&mut self, expr: &str, source: FlagSource) -> Result<(), String> {
        for raw_token in expr.split(',') {
            let token = raw_token.trim();
            if token.is_empty() {
                continue;
            }

            let (name_part, enabled) = if let Some(rest) = token.strip_prefix('+') {
                (rest.trim(), true)
            } else if let Some(rest) = token.strip_prefix('-').or_else(|| token.strip_prefix('!')) {
                (rest.trim(), false)
            } else if let Some((k, v)) = token.split_once('=') {
                let val = match v.trim().to_ascii_lowercase().as_str() {
                    "1" | "true" | "on" | "yes" | "enable" | "enabled" => true,
                    "0" | "false" | "off" | "no" | "disable" | "disabled" => false,
                    other => {
                        return Err(format!(
                            "invalid boolean value '{other}' in feature flag token '{token}'"
                        ));
                    }
                };
                (k.trim(), val)
            } else {
                (token, true)
            };

            if name_part.eq_ignore_ascii_case("all_volatile") {
                for &id in FeatureFlagId::ALL {
                    if id.stage() == FlagStage::VolatileUpstream {
                        self.set_with_source(id, enabled, source);
                    }
                }
                continue;
            }

            if name_part.eq_ignore_ascii_case("all") {
                for &id in FeatureFlagId::ALL {
                    self.set_with_source(id, enabled, source);
                }
                continue;
            }

            let id = FeatureFlagId::parse(name_part).ok_or_else(|| {
                let known: Vec<&str> = FeatureFlagId::ALL.iter().map(|f| f.key()).collect();
                format!(
                    "unknown feature flag '{name_part}' (registered flags: {})",
                    known.join(", ")
                )
            })?;
            self.set_with_source(id, enabled, source);
        }
        Ok(())
    }

    fn set_with_source(&mut self, id: FeatureFlagId, enabled: bool, source: FlagSource) {
        if let Some(entry) = self.entries.get_mut(&id) {
            if entry.source == FlagSource::KillSwitch && source == FlagSource::Env && enabled {
                // Keep kill-switch active against ambient env vars; CLI `--ff` can still override.
                return;
            }
            entry.enabled = enabled;
            entry.source = source;
        }
    }

    pub fn evaluate_all(&self) -> Vec<EvaluatedFeatureFlag> {
        FeatureFlagId::ALL
            .iter()
            .map(|&id| {
                let st = self.entries.get(&id);
                EvaluatedFeatureFlag {
                    key: id.key().to_string(),
                    stage: id.stage(),
                    default_enabled: id.default_enabled(),
                    enabled: st
                        .map(|s| s.enabled)
                        .unwrap_or_else(|| id.default_enabled()),
                    source: st.map(|s| s.source).unwrap_or(FlagSource::Default),
                    owner: id.owner().to_string(),
                    description: id.description().to_string(),
                    note: st.and_then(|s| s.note.clone()),
                }
            })
            .collect()
    }

    /// Canonical sorted list of currently enabled feature flag keys for self-describing reports & OTLP attributes.
    pub fn enabled_keys(&self) -> Vec<String> {
        FeatureFlagId::ALL
            .iter()
            .filter(|&&id| self.is_enabled(id))
            .map(|id| id.key().to_string())
            .collect()
    }

    /// Compact summary of flags differing from their compiled defaults (e.g. `+net.youtube_innertube (cli:--ff)`).
    pub fn non_default_deltas(&self) -> Vec<String> {
        FeatureFlagId::ALL
            .iter()
            .filter_map(|&id| {
                let st = self.entries.get(&id)?;
                if st.enabled != id.default_enabled() || st.source != FlagSource::Default {
                    let sign = if st.enabled { '+' } else { '-' };
                    Some(format!("{sign}{} ({})", id.key(), st.source.label()))
                } else {
                    None
                }
            })
            .collect()
    }
}
