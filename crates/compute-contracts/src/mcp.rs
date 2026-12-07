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
