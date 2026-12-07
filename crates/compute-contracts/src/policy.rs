//! Local device role, ceilings, live budgets, capabilities, and node status DTOs.

use serde::{Deserialize, Serialize};
use ts_rs::TS;

/// Default policy schema version in `node-policy.toml`.
pub const POLICY_SCHEMA_VERSION: u32 = 1;
/// Default per-node concurrent lease cap.
pub const DEFAULT_MAX_CONCURRENT_LEASES: u32 = 2;
/// Maximum configurable concurrent leases per node.
pub const MAX_CONCURRENT_LEASES_LIMIT: u32 = 64;

const GIB: u64 = 1024 * 1024 * 1024;

fn default_schema_version() -> u32 {
    POLICY_SCHEMA_VERSION
}

fn default_max_concurrent_leases() -> u32 {
    DEFAULT_MAX_CONCURRENT_LEASES
}

fn default_allowed_politeness_modes() -> Vec<PolitenessMode> {
    vec![PolitenessMode::Shared, PolitenessMode::IdleOnly]
}

/// Local-only machine role; never synced across devices or mutable by remote peers.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export)]
pub enum DeviceRole {
    /// Submits remote jobs and runs MCP; never shares local compute.
    #[default]
    Client,
    /// Shares local CPU/RAM/GPU/storage within local hard ceilings.
    Node,
    /// Workstation role: submits jobs and shares when `sharing_enabled` is true.
    Both,
}

impl DeviceRole {
    /// Returns true if this role is allowed to execute remote compute jobs.
    pub const fn can_share(self) -> bool {
        matches!(self, Self::Node | Self::Both)
    }
}

/// How aggressively a node shares host resources with remote jobs.
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize, TS,
)]
#[serde(rename_all = "snake_case")]
#[ts(export)]
pub enum PolitenessMode {
    /// Always accepts eligible work up to budget without user-idle throttling.
    Dedicated,
    /// Shares conservatively alongside interactive host use.
    #[default]
    Shared,
    /// Accepts work only while the local user is idle; drains on user return.
    IdleOnly,
}

/// Execution isolation boundary.
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize, TS,
)]
#[serde(rename_all = "snake_case")]
#[ts(export)]
pub enum SandboxKind {
    /// Docker or rootless Podman container with `--network=none` by default.
    #[default]
    Container,
    /// Native OS process inside an isolated scratch directory (explicit local opt-in).
    Process,
}

impl SandboxKind {
    /// Returns true if `self` is no wider than `ceiling`.
    /// `Process` is wider than `Container`, so `Process` is denied under a `Container` ceiling.
    pub const fn is_permitted_by(self, ceiling: Self) -> bool {
        match (self, ceiling) {
            (Self::Container, _) | (Self::Process, Self::Process) => true,
            (Self::Process, Self::Container) => false,
        }
    }

    /// Clamps `self` so it does not exceed `ceiling`.
    pub const fn clamp_to(self, ceiling: Self) -> Self {
        if self.is_permitted_by(ceiling) {
            self
        } else {
            ceiling
        }
    }
}

/// Hard local limits configured in `node-policy.toml`. Remote callers cannot raise these.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(default)]
#[ts(export)]
pub struct NodeCeiling {
    pub schema_version: u32,
    pub max_cpu_cores: u32,
    pub max_cpu_percent: u8,
    #[ts(type = "number")]
    pub max_memory_bytes: u64,
    pub gpu_enabled: bool,
    #[ts(type = "number")]
    pub max_vram_bytes: u64,
    #[ts(type = "number")]
    pub max_storage_bytes: u64,
    #[ts(type = "number")]
    pub min_free_disk_bytes: u64,
    #[ts(type = "number")]
    pub max_job_scratch_bytes: u64,
    pub allowed_politeness_modes: Vec<PolitenessMode>,
    pub max_sandbox: SandboxKind,
    pub allow_bridge_network: bool,
    #[ts(type = "number")]
    pub max_job_timeout_secs: u64,
    #[serde(default = "default_max_concurrent_leases")]
    pub max_concurrent_leases: u32,
    #[serde(default)]
    pub allow_shell: bool,
}

impl Default for NodeCeiling {
    fn default() -> Self {
        Self {
            schema_version: default_schema_version(),
            max_cpu_cores: 1,
            max_cpu_percent: 50,
            max_memory_bytes: 2 * GIB,
            gpu_enabled: false,
            max_vram_bytes: 0,
            max_storage_bytes: 20 * GIB,
            min_free_disk_bytes: 15 * GIB,
            max_job_scratch_bytes: 10 * GIB,
            allowed_politeness_modes: default_allowed_politeness_modes(),
            max_sandbox: SandboxKind::Container,
            allow_bridge_network: false,
            max_job_timeout_secs: 1800,
            max_concurrent_leases: default_max_concurrent_leases(),
            allow_shell: false,
        }
    }
}

/// Live active resource budget for a node, always clamped at or below [`NodeCeiling`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(default)]
#[ts(export)]
pub struct NodeBudget {
    pub sharing_enabled: bool,
    pub politeness_mode: PolitenessMode,
    pub max_cpu_cores: u32,
    pub max_cpu_percent: u8,
    #[ts(type = "number")]
    pub max_memory_bytes: u64,
    pub gpu_enabled: bool,
    #[ts(type = "number")]
    pub max_vram_bytes: u64,
    #[ts(type = "number")]
    pub max_storage_bytes: u64,
    #[ts(type = "number")]
    pub max_job_scratch_bytes: u64,
    pub sandbox: SandboxKind,
    pub allow_bridge_network: bool,
    #[ts(type = "number")]
    pub max_job_timeout_secs: u64,
    pub free_cpu_cores: u32,
    #[ts(type = "number")]
    pub free_memory_bytes: u64,
    #[ts(type = "number")]
    pub free_vram_bytes: u64,
    #[ts(type = "number")]
    pub free_storage_bytes: u64,
    #[serde(default = "default_max_concurrent_leases")]
    pub max_concurrent_leases: u32,
}

impl Default for NodeBudget {
    fn default() -> Self {
        Self {
            sharing_enabled: false,
            politeness_mode: PolitenessMode::Shared,
            max_cpu_cores: 1,
            max_cpu_percent: 50,
            max_memory_bytes: 2 * GIB,
            gpu_enabled: false,
            max_vram_bytes: 0,
            max_storage_bytes: 20 * GIB,
            max_job_scratch_bytes: 10 * GIB,
            sandbox: SandboxKind::Container,
            allow_bridge_network: false,
            max_job_timeout_secs: 1800,
            free_cpu_cores: 0,
            free_memory_bytes: 0,
            free_vram_bytes: 0,
            free_storage_bytes: 0,
            max_concurrent_leases: default_max_concurrent_leases(),
        }
    }
}

/// Hardware, runtime, and local state reported by a node.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(default)]
#[ts(export)]
pub struct NodeCapabilities {
    pub os: String,
    pub arch: String,
    pub runtimes: Vec<String>,
    pub cpu_cores: u32,
    #[ts(type = "number")]
    pub total_memory_bytes: u64,
    pub gpu_devices: Vec<String>,
    #[ts(type = "number")]
    pub total_vram_bytes: u64,
    pub on_battery: bool,
    pub user_idle: bool,
    pub disk_pressure: bool,
    pub has_container_runtime: bool,
    pub warm_cas_digests: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub lan_endpoint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub cpu_usage_percent: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional, type = "number")]
    pub memory_used_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub gpu_usage_percent: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional, type = "number")]
    pub vram_used_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub active_lease_count: Option<u32>,
    #[serde(default)]
    pub in_quiet_hours: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub wol_mac_address: Option<String>,
    #[serde(default)]
    pub allow_shell: bool,
    /// Manifest format versions supported by this node (empty on legacy nodes -> `[1]`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub supported_manifest_versions: Vec<u32>,
    /// Cumulative per-tier CAS hit/fetch/failure telemetry (counts & bytes only; omitted when unset).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub cache_tier_stats: Option<CacheTierStats>,
}

/// Cumulative per-tier CAS telemetry counters reported on node heartbeats (counts & bytes only;
/// never plaintext paths or digests).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(default)]
#[ts(export)]
pub struct CacheTierStats {
    #[ts(type = "number")]
    pub local_hits: u64,
    #[ts(type = "number")]
    pub lan_hits: u64,
    #[ts(type = "number")]
    pub hub_fetches: u64,
    #[ts(type = "number")]
    pub lan_failures: u64,
    #[ts(type = "number")]
    pub lan_circuit_opens: u64,
    #[ts(type = "number")]
    pub bytes_local: u64,
    #[ts(type = "number")]
    pub bytes_lan: u64,
    #[ts(type = "number")]
    pub bytes_hub: u64,
}

impl NodeCapabilities {
    /// Returns true if this node can execute jobs using `manifest_version`.
    /// Legacy nodes omitting `supported_manifest_versions` support v1 only.
    pub fn supports_manifest_version(&self, manifest_version: u32) -> bool {
        if self.supported_manifest_versions.is_empty() {
            manifest_version == crate::MANIFEST_VERSION_V1
        } else {
            self.supported_manifest_versions.contains(&manifest_version)
        }
    }
}

fn default_quiet_start() -> u8 {
    22
}

fn default_quiet_end() -> u8 {
    7
}

/// Local wall-clock quiet-hours schedule (`0..=23`) during which a node pauses compute sharing.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(default)]
#[ts(export)]
pub struct QuietHoursPolicy {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_quiet_start")]
    pub start_hour: u8,
    #[serde(default = "default_quiet_end")]
    pub end_hour: u8,
}

impl Default for QuietHoursPolicy {
    fn default() -> Self {
        Self {
            enabled: false,
            start_hour: default_quiet_start(),
            end_hour: default_quiet_end(),
        }
    }
}

/// Single sampled live host telemetry point for Desktop sparklines.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(default)]
#[ts(export)]
pub struct TelemetrySample {
    #[ts(type = "number")]
    pub timestamp_unix_ms: i64,
    pub cpu_usage_percent: u8,
    pub memory_usage_percent: u8,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub gpu_usage_percent: Option<u8>,
}

/// Lifecycle state of a worker node connection on the hub.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export)]
pub enum NodeStatus {
    #[default]
    Offline,
    Connecting,
    Ready,
    Paused,
    Draining,
    Revoked,
}

/// Combined node view used by the hub scheduler and status endpoints.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(default)]
#[ts(export)]
pub struct RegisteredNode {
    pub device_id: String,
    pub name: String,
    pub role: DeviceRole,
    pub status: NodeStatus,
    pub capabilities: NodeCapabilities,
    pub budget: NodeBudget,
}
