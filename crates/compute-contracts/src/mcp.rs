//! MCP Task handle and shared API error wire DTOs.

use serde::{Deserialize, Serialize};
use ts_rs::TS;

use crate::SyncStats;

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
