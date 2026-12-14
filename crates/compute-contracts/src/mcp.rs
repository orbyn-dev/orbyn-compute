//! MCP Task handle and shared API error wire DTOs.

use serde::{Deserialize, Serialize};
use ts_rs::TS;

use crate::{NodeStatus, SyncStats};

/// Status of an `io.modelcontextprotocol/tasks` task handle.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export)]
pub enum McpTaskStatus {
    #[default]
    Working,
    Completed,
    Failed,
    Cancelled,
}

/// Handle returned for asynchronous MCP compute tool calls (`compute_run`, `compute_fanout`, `compute_dag`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(default)]
#[ts(export)]
pub struct McpTaskHandle {
    pub task_id: String,
    pub job_id: String,
    pub status: McpTaskStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub status_message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional, type = "number")]
    pub ttl_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional, type = "number")]
    pub poll_interval_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub artifacts_manifest: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub sync_stats: Option<SyncStats>,
}

/// Standard error body returned by the Hub and local daemon HTTP/IPC endpoints.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(default)]
#[ts(export)]
pub struct ApiError {
    /// Stable, machine-readable error code (e.g. `no_capable_node`, `lease_superseded`).
    pub code: String,
    /// Human-readable summary sentence.
    pub message: String,
    /// Optional structured context items (e.g. matching offline node names/states).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub details: Option<Vec<String>>,
}

impl ApiError {
    pub fn new(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            code: code.into(),
            message: message.into(),
            details: None,
        }
    }

    pub fn with_details(
        code: impl Into<String>,
        message: impl Into<String>,
        details: Vec<String>,
    ) -> Self {
        Self {
            code: code.into(),
            message: message.into(),
            details: Some(details),
        }
    }
}

/// One affected test or lint target planned by `orbyn-compute test --affected` / `compute_affected_tests`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(default)]
#[ts(export)]
pub struct AffectedTarget {
    /// Toolchain runner identifier (e.g. `"cargo"`, `"vitest"`, `"pytest"`).
    pub runner: String,
    /// Target identifier (crate name, package directory, or test suite label).
    pub target: String,
    /// Optional workspace-relative manifest path (e.g. `"crates/compute-core/Cargo.toml"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub manifest_path: Option<String>,
    /// Exact command arguments to execute on the worker node.
    #[serde(default)]
    pub command: Vec<String>,
    /// Optional Cargo feature flags passed to the command.
    #[serde(default)]
    pub features: Vec<String>,
    /// Optional zero-based shard index when an affected target is split across shards.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub shard_index: Option<u32>,
    /// Optional total shard count when an affected target is split across shards.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub shard_count: Option<u32>,
}

/// Structured result returned by `orbyn-compute test --affected` and `compute_affected_tests`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(default)]
#[ts(export)]
pub struct AffectedTestsResult {
    pub base_ref: String,
    #[serde(default)]
    pub changed_files: Vec<String>,
    #[serde(default)]
    pub affected_targets: Vec<AffectedTarget>,
    pub fallback_full_suite: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub job_id: Option<String>,
    pub status: String,
}

/// Result of testing a single commit during parallel fleet bisect.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export)]
pub enum BisectCommitOutcome {
    #[default]
    Good,
    Bad,
    Skip,
    Error,
}

/// Per-commit execution record produced during parallel fleet bisect.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(default)]
#[ts(export)]
pub struct BisectTestedCommit {
    pub sha: String,
    pub outcome: BisectCommitOutcome,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub exit_code: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub job_id: Option<String>,
    pub attempts: u32,
}

/// First bad commit identified by parallel fleet bisect.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(default)]
#[ts(export)]
pub struct BisectFirstBad {
    pub sha: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub subject: Option<String>,
}

/// Structured result returned by `orbyn-compute bisect` and `compute_bisect`.
///
/// `suggested_revert_cmd` is strictly advisory; Orbyn Compute never executes `git revert` or pushes.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(default)]
#[ts(export)]
pub struct BisectResult {
    pub bisect_id: String,
    #[ts(type = "number")]
    pub commits_total: u64,
    pub rounds: u32,
    pub status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub first_bad_commit: Option<BisectFirstBad>,
    #[serde(default)]
    pub tested: Vec<BisectTestedCommit>,
    #[serde(default)]
    pub remaining_suspects: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub suggested_revert_cmd: Option<String>,
}

/// Read-only fleet, queue, and CAS cache-tier telemetry summary returned by
/// `compute_telemetry_summary`.
///
/// Strictly bounded to counts, hit rates, byte totals, queue timings, and opaque identifiers;
/// never carries plaintext paths, commands, logs, or secrets.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize, TS)]
#[serde(default)]
#[ts(export)]
pub struct TelemetrySummary {
    pub generated_at: String,
    #[ts(type = "number")]
    pub window_secs: u64,
    #[ts(type = "number")]
    pub queue_depth: u64,
    #[ts(type = "number")]
    pub oldest_queued_secs: u64,
    #[ts(type = "number")]
    pub queue_wait_p95_ms: u64,
    #[ts(type = "number")]
    pub active_leases: u64,
    #[serde(default)]
    pub nodes: Vec<TelemetryNodeSummary>,
    pub cache_tiers: TelemetryCacheTiers,
    #[serde(default)]
    pub recent_failures: Vec<TelemetryFailureItem>,
}

/// Per-node utilization and CAS cache hit-rate summary inside [`TelemetrySummary`].
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize, TS)]
#[serde(default)]
#[ts(export)]
pub struct TelemetryNodeSummary {
    pub node_id: String,
    pub display_name: String,
    pub status: NodeStatus,
    pub cpu_pct: f64,
    pub ram_pct: f64,
    pub disk_free_gb: f64,
    pub disk_free_pct: f64,
    pub cache_hit_rate_local: f64,
    pub cache_hit_rate_lan: f64,
    pub cache_hit_rate_hub: f64,
}

/// Aggregate CAS cache-tier hit/fetch/error counts and served bytes across the fleet.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(default)]
#[ts(export)]
pub struct TelemetryCacheTiers {
    #[ts(type = "number")]
    pub local_hits: u64,
    #[ts(type = "number")]
    pub lan_hits: u64,
    #[ts(type = "number")]
    pub hub_fetches: u64,
    /// Aggregate local+LAN cache misses requiring a Hub CAS fetch (`hub_fetches`).
    #[ts(type = "number")]
    pub misses: u64,
    /// Aggregate LAN peer fetch errors across the fleet (`lan_failures`).
    #[ts(type = "number")]
    pub errors: u64,
    #[ts(type = "number")]
    pub lan_circuit_open_count: u64,
    #[ts(type = "number")]
    pub bytes_local: u64,
    #[ts(type = "number")]
    pub bytes_lan: u64,
    #[ts(type = "number")]
    pub bytes_hub: u64,
}

/// Recent failed or timed-out job summary item inside [`TelemetrySummary`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(default)]
#[ts(export)]
pub struct TelemetryFailureItem {
    pub job_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub node_id: Option<String>,
    pub category: String,
    #[ts(type = "number")]
    pub age_secs: u64,
}
