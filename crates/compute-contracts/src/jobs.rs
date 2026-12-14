//! Job, shard, DAG edge, and lease wire DTOs.

use serde::{Deserialize, Serialize};
use ts_rs::TS;

use crate::{CasDigest, SandboxKind};

/// Shape of a submitted compute job.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export)]
pub enum JobKind {
    #[default]
    Single,
    Fanout,
    Dag,
}

/// Queue scheduling priority.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export)]
pub enum JobPriority {
    Background,
    #[default]
    Batch,
    Interactive,
}

impl<'de> Deserialize<'de> for JobPriority {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        match raw.as_str() {
            "background" => Ok(Self::Background),
            "batch" | "normal" => Ok(Self::Batch),
            "interactive" | "urgent" => Ok(Self::Interactive),
            other => Err(serde::de::Error::unknown_variant(
                other,
                &["background", "batch", "interactive"],
            )),
        }
    }
}

impl JobPriority {
    /// Numeric queue rank (`0` = background, `1` = batch/normal, `2` = interactive/urgent).
    pub const fn rank(self) -> u8 {
        match self {
            Self::Background => 0,
            Self::Batch => 1,
            Self::Interactive => 2,
        }
    }

    /// Canonical wire string representation.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Background => "background",
            Self::Batch => "batch",
            Self::Interactive => "interactive",
        }
    }
}

/// Behavior when a worker lease is lost mid-execution.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export)]
pub enum RetryPolicy {
    /// Re-queue on transient lease loss up to `max_attempts`.
    #[default]
    Idempotent,
    /// Transition to `UnknownOutcome` if execution started and lease is lost; never auto-retry.
    AtMostOnce,
}

/// Behavior across remaining shards when one shard fails or has `UnknownOutcome`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export)]
pub enum FailurePolicy {
    /// Immediately cancel siblings and mark downstream DAG shards `Skipped`.
    #[default]
    FailFast,
    /// Let independent shards finish; mark only direct/transitive DAG dependents `Skipped`.
    ContinueOnError,
}

/// Aggregate job state derived from its shards.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export)]
pub enum JobState {
    WaitingForNode,
    #[default]
    Queued,
    Running,
    Completed,
    Failed,
    Cancelled,
    TimedOut,
}

/// Execution state of an individual shard.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export)]
pub enum ShardState {
    WaitingForNode,
    #[default]
    Queued,
    Leased,
    Staging,
    Running,
    Uploading,
    Completed,
    Failed,
    Skipped,
    UnknownOutcome,
    Cancelled,
    TimedOut,
}

impl ShardState {
    /// Returns true if no further state transitions are valid from `self`.
    pub const fn is_terminal(self) -> bool {
        matches!(
            self,
            Self::Completed
                | Self::Failed
                | Self::Skipped
                | Self::UnknownOutcome
                | Self::Cancelled
                | Self::TimedOut
        )
    }

    /// Returns true if the shard currently holds or is executing under a lease.
    pub const fn is_active_lease(self) -> bool {
        matches!(
            self,
            Self::Leased | Self::Staging | Self::Running | Self::Uploading
        )
    }
}

/// Ecosystem identifier for warm dependency/build cache mounts.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize, TS)]
#[serde(rename_all = "kebab-case")]
#[ts(export)]
pub enum CacheEcosystem {
    Rust,
    Node,
    Python,
    Go,
    Cxx,
    #[default]
    Custom,
}

impl CacheEcosystem {
    /// Canonical kebab-case identifier.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Rust => "rust",
            Self::Node => "node",
            Self::Python => "python",
            Self::Go => "go",
            Self::Cxx => "cxx",
            Self::Custom => "custom",
        }
    }
}

/// Access mode for a persistent node-local warm cache mount.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize, TS)]
#[serde(rename_all = "kebab-case")]
#[ts(export)]
pub enum CacheMode {
    #[default]
    ReadWrite,
    ReadOnly,
    WarmOnce,
}

/// Specification of a single warm cache directory mounted into a shard sandbox.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize, TS)]
#[serde(default)]
#[ts(export)]
pub struct CacheMountSpec {
    /// Logical cache key / profile identifier (e.g. `"cargo-target"`, `"npm-cache"`, `"uv-cache"`).
    pub key: String,
    pub ecosystem: CacheEcosystem,
    /// Target mount path inside the container (e.g. `"/cache/cargo-target"`).
    pub container_path: String,
    /// Optional environment variable pointing to the mounted/host cache directory.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub env_var: Option<String>,
    pub mode: CacheMode,
}

/// Job- or shard-level policy governing warm dependency/build cache mounts.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize, TS)]
#[serde(default)]
#[ts(export)]
pub struct CacheMountPolicy {
    pub enabled: bool,
    /// Normalized repository/project identifier for per-`(account, repo, toolchain, key)` scoping.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub scope_key: Option<String>,
    /// Toolchain and architecture tag (e.g. `"rustc-1.86-x86_64"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub toolchain_tag: Option<String>,
    #[serde(default)]
    pub mounts: Vec<CacheMountSpec>,
    pub read_only: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional, type = "number")]
    pub max_cache_bytes: Option<u64>,
}

/// Curated workload preset category (`build-test` for build/lint/test workflows, `ai-batch` for AI/GPU inference).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize, TS)]
#[serde(rename_all = "kebab-case")]
#[ts(export)]
pub enum PresetCategory {
    #[default]
    BuildTest,
    AiBatch,
}

/// Serialized UI/CLI/MCP view of a built-in curated workload preset.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(default)]
#[ts(export)]
pub struct WorkloadPresetView {
    pub id: String,
    #[serde(default)]
    pub aliases: Vec<String>,
    pub category: PresetCategory,
    pub title: String,
    pub description: String,
    pub command_template: String,
    pub default_image: String,
    pub recommended_shards: u32,
    pub supports_affected: bool,
    #[serde(default)]
    pub cache_ecosystems: Vec<CacheEcosystem>,
}

/// Placement and runtime constraints for a shard.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(default)]
#[ts(export)]
pub struct ShardConstraints {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub os: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub arch: Option<String>,
    pub required_runtimes: Vec<String>,
    pub gpu_required: bool,
    #[ts(type = "number")]
    pub min_vram_bytes: u64,
    #[ts(type = "number")]
    pub min_ram_bytes: u64,
    pub min_cpu_cores: u32,
    #[ts(type = "number")]
    pub min_storage_bytes: u64,
    pub sandbox: SandboxKind,
    pub network_bridge: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub pinned_node_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional, type = "number")]
    pub timeout_secs: Option<u64>,
    pub retry_on_exit_codes: Vec<i32>,
    pub cache_affinity_digests: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub cache_policy: Option<CacheMountPolicy>,
}

impl Default for ShardConstraints {
    fn default() -> Self {
        Self {
            os: None,
            arch: None,
            required_runtimes: Vec::new(),
            gpu_required: false,
            min_vram_bytes: 0,
            min_ram_bytes: 0,
            min_cpu_cores: 1,
            min_storage_bytes: 0,
            sandbox: SandboxKind::Container,
            network_bridge: false,
            pinned_node_id: None,
            timeout_secs: None,
            retry_on_exit_codes: Vec::new(),
            cache_affinity_digests: Vec::new(),
            cache_policy: None,
        }
    }
}

/// Specification of a single execution shard within a job.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(default)]
#[ts(export)]
pub struct ShardSpec {
    pub shard_id: String,
    pub shard_index: u32,
    pub shard_key_hash: String,
    #[ts(type = "number")]
    pub estimated_ms: u64,
    pub max_attempts: u32,
    pub constraints: ShardConstraints,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub use_action_cache: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub action_key_hash: String,
}

impl Default for ShardSpec {
    fn default() -> Self {
        Self {
            shard_id: String::new(),
            shard_index: 0,
            shard_key_hash: String::new(),
            estimated_ms: 0,
            max_attempts: 2,
            constraints: ShardConstraints::default(),
            use_action_cache: false,
            action_key_hash: String::new(),
        }
    }
}

/// Directed DAG dependency edge (`parent_shard_id` must complete before `child_shard_id`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize, TS)]
#[serde(default)]
#[ts(export)]
pub struct ShardEdge {
    pub parent_shard_id: String,
    pub child_shard_id: String,
}

fn default_manifest_version() -> u32 {
    crate::MANIFEST_VERSION_V1
}

fn is_default_manifest_version(v: &u32) -> bool {
    *v == crate::MANIFEST_VERSION_V1
}

/// Job submission descriptor.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(default)]
#[ts(export)]
pub struct JobSpec {
    pub job_id: String,
    pub account_id: String,
    pub submitter_device_id: String,
    pub kind: JobKind,
    pub priority: JobPriority,
    pub retry_policy: RetryPolicy,
    pub failure_policy: FailurePolicy,
    #[ts(type = "number")]
    pub queue_timeout_secs: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub manifest_digest: Option<CasDigest>,
    /// Manifest format version required by this job (`1` = inline v1, `2` = v2 CAS tree, `3` = v3 account-scoped objects).
    #[serde(
        default = "default_manifest_version",
        skip_serializing_if = "is_default_manifest_version"
    )]
    pub manifest_version: u32,
    pub wrapped_key_recipients: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub idempotency_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub cache_policy: Option<CacheMountPolicy>,
    pub shards: Vec<ShardSpec>,
    pub edges: Vec<ShardEdge>,
}

impl JobSpec {
    /// Returns the normalized manifest version (`1` when zero/unspecified).
    pub const fn effective_manifest_version(&self) -> u32 {
        if self.manifest_version == 0 {
            crate::MANIFEST_VERSION_V1
        } else {
            self.manifest_version
        }
    }
}

impl Default for JobSpec {
    fn default() -> Self {
        Self {
            job_id: String::new(),
            account_id: String::new(),
            submitter_device_id: String::new(),
            kind: JobKind::Single,
            priority: JobPriority::Batch,
            retry_policy: RetryPolicy::Idempotent,
            failure_policy: FailurePolicy::FailFast,
            queue_timeout_secs: 60,
            manifest_digest: None,
            manifest_version: crate::MANIFEST_VERSION_V1,
            wrapped_key_recipients: Vec::new(),
            idempotency_key: None,
            cache_policy: None,
            shards: Vec::new(),
            edges: Vec::new(),
        }
    }
}

/// Monotonically fenced shard execution lease issued by the hub.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(default)]
#[ts(export)]
pub struct LeaseGrant {
    #[ts(type = "number")]
    pub lease_id: u64,
    pub job_id: String,
    pub shard_id: String,
    pub device_id: String,
    pub attempt: u32,
    #[ts(type = "number")]
    pub ttl_secs: u64,
    #[ts(type = "number")]
    pub issued_at_unix_ms: u64,
    #[ts(type = "number")]
    pub expires_at_unix_ms: u64,
}

impl Default for LeaseGrant {
    fn default() -> Self {
        Self {
            lease_id: 0,
            job_id: String::new(),
            shard_id: String::new(),
            device_id: String::new(),
            attempt: 1,
            ttl_secs: 30,
            issued_at_unix_ms: 0,
            expires_at_unix_ms: 0,
        }
    }
}
