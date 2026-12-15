//! MCP tool schemas and execution handlers (`compute_*`).

use std::collections::HashMap;
use std::fmt;
use std::path::Path;
use std::sync::Arc;
use std::time::Instant;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use chrono::{DateTime, Utc};
use compute_contracts::{
    AffectedTarget, CacheMountPolicy, DeviceRole, FailurePolicy, JobKind, JobPriority, JobSpec,
    JobState, JobStatusResponse, JobSummaryView, McpTaskHandle, McpTaskStatus, PresetCategory,
    QueueStatusResponse, RegisteredNode, RetryPolicy, SandboxKind, ShardConstraints, ShardEdge,
    ShardSpec, SyncStats, TelemetryCacheTiers, TelemetryFailureItem, TelemetryNodeSummary,
    TelemetrySummary,
};
use compute_core::cache_policy::{
    cache_policy_for_preset, default_mounts_for_ecosystems, detect_cache_ecosystems_from_command,
    normalize_and_validate_policy, normalize_scope_key,
};
use compute_core::dag::DagPlan;
use compute_core::scheduler::{AdmissionError, admit_job, order_shards_lpt, select_node};
use compute_core::workflows::{
    WorkloadPreset, find_workload_preset, plan_generic_shards, validate_container_image_name,
    validate_shard_count, workload_preset_views, workload_presets,
};
use compute_crypto::{JobKey, ManifestInputFile, SealedPayload, validate_relative_path};
use compute_node::affected::AffectedRunExtendedOptions;
use compute_node::client::FileJobKeyStore;
use compute_node::client_ops::detect_default_cache_policy;
use compute_node::worker::{
    EncryptedShardCommand, download_and_verify_artifacts_with_keys, is_no_capable_node_error,
    prepare_and_submit_with_v1_fallback, unwrap_envelope,
};
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::sync::RwLock;
use uuid::Uuid;

use crate::client::McpHubBackend;
use crate::error::McpError;
use crate::protocol::ToolDefinition;

/// Maximum decoded log bytes returned by a single `compute_logs` call (64 KiB).
pub const MAX_DECODED_LOG_BYTES: usize = 64 * 1024;
/// Maximum decoded log lines returned by a single `compute_logs` call.
pub const MAX_DECODED_LOG_LINES: usize = 400;

/// Default and allowed bounds for `compute_telemetry_summary.window_secs`.
pub const DEFAULT_TELEMETRY_WINDOW_SECS: u64 = 300;
pub const MIN_TELEMETRY_WINDOW_SECS: u64 = 10;
pub const MAX_TELEMETRY_WINDOW_SECS: u64 = 86_400;
const MAX_TELEMETRY_RECENT_FAILURES: usize = 20;
const TELEMETRY_JOBS_SCAN_LIMIT: usize = 100;
/// Default MCP Task TTL (1 hour) and poll interval (2s) matching `docs/architecture.md`.
pub const DEFAULT_TASK_TTL_MS: u64 = 3_600_000;
pub const DEFAULT_POLL_INTERVAL_MS: u64 = 2_000;

/// Thread-safe store for per-job symmetric keys with optional disk persistence and redacted `Debug`.
#[derive(Clone, Default)]
pub struct JobKeyStore {
    keys: Arc<RwLock<HashMap<String, JobKey>>>,
    disk: Option<FileJobKeyStore>,
    pub(crate) audit_dir: Option<std::path::PathBuf>,
}

impl fmt::Debug for JobKeyStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("JobKeyStore(..)")
    }
}

impl JobKeyStore {
    /// Creates a `JobKeyStore` backed by `FileJobKeyStore` under `dir` in addition to the in-memory cache.
    pub fn with_disk(dir: impl AsRef<Path>) -> Self {
        Self {
            keys: Arc::new(RwLock::new(HashMap::new())),
            disk: Some(FileJobKeyStore::new(dir.as_ref())),
            audit_dir: Some(dir.as_ref().to_owned()),
        }
    }

    pub async fn insert(&self, job_id: impl Into<String>, key: JobKey) {
        let id = job_id.into();
        if let Some(disk) = &self.disk
            && let Err(err) = disk.save_key(&id, &key)
        {
            tracing::warn!(job_id = %id, error = %err, "failed to persist job key to disk");
        }
        self.keys.write().await.insert(id, key);
    }

    pub async fn get(&self, job_id: &str) -> Option<JobKey> {
        if let Some(cached) = self.keys.read().await.get(job_id).cloned() {
            return Some(cached);
        }
        if let Some(disk) = &self.disk {
            match disk.load_key(job_id) {
                Ok(Some(loaded)) => {
                    self.keys
                        .write()
                        .await
                        .insert(job_id.to_owned(), loaded.clone());
                    return Some(loaded);
                }
                Ok(None) => {}
                Err(err) => {
                    tracing::warn!(job_id = %job_id, error = %err, "failed to load job key from disk");
                }
            }
        }
        None
    }
}

/// Thread-safe registry tracking MCP task handles created in this session.
#[derive(Clone, Default)]
pub struct TaskRegistry {
    tasks: Arc<RwLock<Vec<McpTaskHandle>>>,
}

impl TaskRegistry {
    pub async fn upsert(&self, handle: McpTaskHandle) {
        let mut guard = self.tasks.write().await;
        if let Some(existing) = guard.iter_mut().find(|h| h.task_id == handle.task_id) {
            *existing = handle;
        } else {
            guard.push(handle);
        }
    }

    pub async fn update_status(&self, task_id: &str, status: McpTaskStatus, msg: Option<String>) {
        let mut guard = self.tasks.write().await;
        if let Some(existing) = guard.iter_mut().find(|h| h.task_id == task_id) {
            existing.status = status;
            if msg.is_some() {
                existing.status_message = msg;
            }
        }
    }

    pub async fn list(&self, offset: usize, limit: usize) -> (Vec<McpTaskHandle>, Option<String>) {
        let guard = self.tasks.read().await;
        let total = guard.len();
        if offset >= total {
            return (Vec::new(), None);
        }
        let end = offset.saturating_add(limit).min(total);
        let slice = guard[offset..end].to_vec();
        let next = if end < total {
            Some(end.to_string())
        } else {
            None
        };
        (slice, next)
    }
}

/// Maps Hub [`JobState`] to MCP [`McpTaskStatus`].
pub fn map_job_state_to_task_status(state: JobState) -> McpTaskStatus {
    match state {
        JobState::WaitingForNode | JobState::Queued | JobState::Running => McpTaskStatus::Working,
        JobState::Completed => McpTaskStatus::Completed,
        JobState::Failed | JobState::TimedOut => McpTaskStatus::Failed,
        JobState::Cancelled => McpTaskStatus::Cancelled,
    }
}

/// Returns true if [`JobState`] is terminal and cannot be cancelled.
pub const fn is_terminal_job_state(state: JobState) -> bool {
    matches!(
        state,
        JobState::Completed | JobState::Failed | JobState::Cancelled | JobState::TimedOut
    )
}

/// Returns tool schemas exposed by `tools/list`.
pub fn tool_definitions() -> Vec<ToolDefinition> {
    let constraints_schema = json!({
        "type": "object",
        "properties": {
            "os": { "type": "string" },
            "arch": { "type": "string" },
            "required_runtimes": { "type": "array", "items": { "type": "string" } },
            "gpu_required": { "type": "boolean" },
            "min_vram_bytes": { "type": "integer", "minimum": 0 },
            "min_ram_bytes": { "type": "integer", "minimum": 0 },
            "min_cpu_cores": { "type": "integer", "minimum": 1 },
            "min_storage_bytes": { "type": "integer", "minimum": 0 },
            "sandbox": { "type": "string", "enum": ["container", "process"] },
            "network_bridge": { "type": "boolean" },
            "pinned_node_id": { "type": "string" },
            "timeout_secs": { "type": "integer", "minimum": 1 }
        }
    });

    let cache_mount_schema = json!({
        "type": "object",
        "required": ["key", "container_path"],
        "properties": {
            "key": { "type": "string" },
            "ecosystem": { "type": "string", "enum": ["rust", "node", "python", "go", "cxx", "custom"] },
            "container_path": { "type": "string" },
            "env_var": { "type": "string" },
            "mode": { "type": "string", "enum": ["read-write", "read-only", "warm-once"] }
        }
    });

    let cache_policy_schema = json!({
        "type": "object",
        "properties": {
            "enabled": { "type": "boolean" },
            "scope_key": { "type": "string" },
            "toolchain_tag": { "type": "string" },
            "mounts": { "type": "array", "items": cache_mount_schema },
            "read_only": { "type": "boolean" },
            "max_cache_bytes": { "type": "integer", "minimum": 0 }
        }
    });

    let shard_input_schema = json!({
        "type": "object",
        "required": ["id", "command"],
        "properties": {
            "id": { "type": "string" },
            "command": { "type": "array", "items": { "type": "string" }, "minItems": 1 },
            "image": { "type": "string" },
            "env": { "type": "object", "additionalProperties": { "type": "string" } },
            "estimated_ms": { "type": "integer", "minimum": 0 },
            "max_attempts": { "type": "integer", "minimum": 1 },
            "use_action_cache": { "type": "boolean" },
            "cache_policy": cache_policy_schema,
            "no_warm_cache": { "type": "boolean" },
            "constraints": constraints_schema
        }
    });

    let mut definitions = vec![
        ToolDefinition {
            name: "compute_nodes".into(),
            description: "List registered compute nodes, roles, live statuses, capabilities, and clamped budgets.".into(),
            input_schema: json!({
                "type": "object",
                "properties": {},
                "additionalProperties": false
            }),
        },
        ToolDefinition {
            name: "compute_presets".into(),
            description: "List curated build/test and AI batch workload presets (images, default commands, recommended shards, and warm cache ecosystems).".into(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "category": { "type": "string", "enum": ["build-test", "ai-batch"] }
                },
                "additionalProperties": false
            }),
        },
        ToolDefinition {
            name: "compute_cache_status".into(),
            description: "Inspect local CAS and persistent warm-cache usage (`warm_cache_bytes`, `warm_cache_entries`, `warm_cache_pinned`) and host disk pressure.".into(),
            input_schema: json!({
                "type": "object",
                "properties": {},
                "additionalProperties": false
            }),
        },
        ToolDefinition {
            name: "compute_telemetry_summary".into(),
            description: "Read-only fleet, queue, and CAS cache-tier telemetry summary (counts, hit rates, byte totals, and opaque failure IDs only; never exposes paths, commands, logs, or secrets).".into(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "window_secs": {
                        "type": "integer",
                        "minimum": MIN_TELEMETRY_WINDOW_SECS,
                        "maximum": MAX_TELEMETRY_WINDOW_SECS,
                        "default": DEFAULT_TELEMETRY_WINDOW_SECS
                    }
                },
                "additionalProperties": false
            }),
        },
        ToolDefinition {
            name: "compute_plan".into(),
            description: "Dry-run job admission, DAG validation, LPT shard ordering, and filter-then-score node placement without uploading or executing.".into(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "priority": { "type": "string", "enum": ["background", "batch", "interactive"] },
                    "queue_timeout_secs": { "type": "integer", "minimum": 0 },
                    "constraints": constraints_schema,
                    "shards": { "type": "array", "items": {
                        "type": "object",
                        "required": ["id"],
                        "properties": {
                            "id": { "type": "string" },
                            "estimated_ms": { "type": "integer", "minimum": 0 },
                            "constraints": constraints_schema
                        }
                    }},
                    "edges": { "type": "array", "items": {
                        "type": "object",
                        "required": ["parent_shard_id", "child_shard_id"],
                        "properties": {
                            "parent_shard_id": { "type": "string" },
                            "child_shard_id": { "type": "string" }
                        }
                    }}
                }
            }),
        },
        ToolDefinition {
            name: "compute_run".into(),
            description: "Encrypt workspace/command, upload missing <=8 MiB CAS chunks, and submit an asynchronous single- or multi-shard remote compute job (returns MCP Task handle).".into(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "command": { "type": "array", "items": { "type": "string" }, "minItems": 1 },
                    "preset": { "type": "string" },
                    "shards": { "type": "integer", "minimum": 1, "maximum": 64 },
                    "image": { "type": "string" },
                    "env": { "type": "object", "additionalProperties": { "type": "string" } },
                    "sync_root": { "type": "string" },
                    "constraints": constraints_schema,
                    "priority": { "type": "string", "enum": ["background", "batch", "interactive"] },
                    "retry_policy": { "type": "string", "enum": ["idempotent", "at_most_once"] },
                    "queue_timeout_secs": { "type": "integer", "minimum": 0 },
                    "idempotency_key": { "type": "string" },
                    "use_action_cache": { "type": "boolean" },
                    "cache_policy": cache_policy_schema,
                    "no_warm_cache": { "type": "boolean" }
                }
            }),
        },
        ToolDefinition {
            name: "compute_fanout".into(),
            description: "Submit an asynchronous multi-shard fan-out job scheduled dynamically via LPT work-stealing (returns MCP Task handle).".into(),
            input_schema: json!({
                "type": "object",
                "required": ["shards"],
                "properties": {
                    "shards": { "type": "array", "items": shard_input_schema, "minItems": 1 },
                    "preset": { "type": "string" },
                    "sync_root": { "type": "string" },
                    "constraints": constraints_schema,
                    "priority": { "type": "string", "enum": ["background", "batch", "interactive"] },
                    "failure_policy": { "type": "string", "enum": ["fail_fast", "continue_on_error"] },
                    "retry_policy": { "type": "string", "enum": ["idempotent", "at_most_once"] },
                    "queue_timeout_secs": { "type": "integer", "minimum": 0 },
                    "idempotency_key": { "type": "string" },
                    "use_action_cache": { "type": "boolean" },
                    "cache_policy": cache_policy_schema,
                    "no_warm_cache": { "type": "boolean" }
                }
            }),
        },
        ToolDefinition {
            name: "compute_dag".into(),
            description: "Validate and submit an asynchronous multi-stage DAG compute job over BLAKE3 CAS chunks (returns MCP Task handle).".into(),
            input_schema: json!({
                "type": "object",
                "required": ["shards", "edges"],
                "properties": {
                    "shards": { "type": "array", "items": shard_input_schema, "minItems": 1 },
                    "edges": { "type": "array", "items": {
                        "type": "object",
                        "required": ["parent_shard_id", "child_shard_id"],
                        "properties": {
                            "parent_shard_id": { "type": "string" },
                            "child_shard_id": { "type": "string" }
                        }
                    }},
                    "preset": { "type": "string" },
                    "sync_root": { "type": "string" },
                    "constraints": constraints_schema,
                    "priority": { "type": "string", "enum": ["background", "batch", "interactive"] },
                    "failure_policy": { "type": "string", "enum": ["fail_fast", "continue_on_error"] },
                    "retry_policy": { "type": "string", "enum": ["idempotent", "at_most_once"] },
                    "queue_timeout_secs": { "type": "integer", "minimum": 0 },
                    "idempotency_key": { "type": "string" },
                    "use_action_cache": { "type": "boolean" },
                    "cache_policy": cache_policy_schema,
                    "no_warm_cache": { "type": "boolean" }
                }
            }),
        },
        ToolDefinition {
            name: "compute_status".into(),
            description: "Fetch live job and per-shard execution status.".into(),
            input_schema: json!({
                "type": "object",
                "required": ["job_id"],
                "properties": {
                    "job_id": { "type": "string" }
                }
            }),
        },
        ToolDefinition {
            name: "compute_logs".into(),
            description: "Fetch and locally decrypt a bounded page of job logs (<= 64 KiB and <= 400 lines per call).".into(),
            input_schema: json!({
                "type": "object",
                "required": ["job_id"],
                "properties": {
                    "job_id": { "type": "string" },
                    "cursor": { "type": "integer", "minimum": 0 }
                }
            }),
        },
        ToolDefinition {
            name: "compute_artifacts".into(),
            description: "Download, decrypt, and BLAKE3-verify output artifacts for a completed job into output_dir.".into(),
            input_schema: json!({
                "type": "object",
                "required": ["job_id", "output_dir"],
                "properties": {
                    "job_id": { "type": "string" },
                    "output_dir": { "type": "string" }
                }
            }),
        },
        ToolDefinition {
            name: "compute_cancel".into(),
            description: "Cancel a waiting, queued, or running compute job.".into(),
            input_schema: json!({
                "type": "object",
                "required": ["job_id"],
                "properties": {
                    "job_id": { "type": "string" }
                }
            }),
        },
        ToolDefinition {
            name: "compute_affected_tests".into(),
            description: "Discover git changes against base_ref, plan affected targets across mixed toolchains (Cargo/Nextest, Vitest/tsc/tsgo/ESLint, Playwright, Pytest, Go), and submit a non-blocking fan-out test job (or dry_run plan).".into(),
            input_schema: json!({
                "type": "object",
                "required": ["sync_root"],
                "properties": {
                    "sync_root": { "type": "string" },
                    "base_ref": { "type": "string", "default": "origin/main" },
                    "runner": {
                        "type": "string",
                        "enum": [
                            "auto",
                            "cargo",
                            "cargo-nextest",
                            "vitest",
                            "web",
                            "tsc",
                            "tsgo",
                            "eslint",
                            "playwright",
                            "pytest",
                            "go",
                            "go-test"
                        ],
                        "default": "auto"
                    },
                    "features": { "type": "array", "items": { "type": "string" } },
                    "include_clippy": { "type": "boolean", "default": false },
                    "clippy": { "type": "boolean", "default": false },
                    "use_nextest": { "type": "boolean", "default": false },
                    "check_only": { "type": "boolean", "default": false },
                    "shards": { "type": "integer", "minimum": 1, "maximum": 64 },
                    "filter": {
                        "oneOf": [
                            { "type": "string" },
                            { "type": "array", "items": { "type": "string" } }
                        ]
                    },
                    "image": { "type": "string" },
                    "priority": { "type": "string", "enum": ["background", "batch", "interactive"] },
                    "dry_run": { "type": "boolean", "default": false },
                    "no_cache": { "type": "boolean", "default": false },
                    "no_warm_cache": { "type": "boolean" },
                    "cache_scope": { "type": "string" },
                    "cache_policy": cache_policy_schema,
                    "timeout_secs": { "type": "integer", "minimum": 10 }
                }
            }),
        },
        ToolDefinition {
            name: "compute_bisect".into(),
            description: "Run a parallel N-ary git bisect across good_rev..bad_rev on Compute Hub without mutating the working tree. Returns advisory suggested_revert_cmd only; never runs git revert or pushes.".into(),
            input_schema: json!({
                "type": "object",
                "required": ["sync_root", "good_rev", "bad_rev", "command"],
                "properties": {
                    "sync_root": { "type": "string" },
                    "good_rev": { "type": "string" },
                    "bad_rev": { "type": "string" },
                    "command": { "type": "array", "items": { "type": "string" }, "minItems": 1 },
                    "first_parent": { "type": "boolean", "default": false },
                    "max_parallel": { "type": "integer", "minimum": 1, "maximum": 16, "default": 4 },
                    "retries": { "type": "integer", "minimum": 0, "maximum": 5, "default": 1 },
                    "timeout_secs": { "type": "integer", "minimum": 10, "default": 600 },
                    "skip_exit_codes": { "type": "array", "items": { "type": "integer" }, "default": [125] },
                    "image": { "type": "string" },
                    "dry_run": { "type": "boolean", "default": false }
                }
            }),
        },
    ];
    definitions.extend(crate::agent::definitions());
    definitions
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct ConstraintsInput {
    os: Option<String>,
    arch: Option<String>,
    required_runtimes: Vec<String>,
    gpu_required: bool,
    min_vram_bytes: u64,
    min_ram_bytes: u64,
    min_cpu_cores: Option<u32>,
    min_storage_bytes: u64,
    sandbox: Option<SandboxKind>,
    network_bridge: bool,
    pinned_node_id: Option<String>,
    timeout_secs: Option<u64>,
}

impl ConstraintsInput {
    fn into_shard_constraints(self, fallback: &ShardConstraints) -> ShardConstraints {
        ShardConstraints {
            os: self.os.or_else(|| fallback.os.clone()),
            arch: self.arch.or_else(|| fallback.arch.clone()),
            required_runtimes: if self.required_runtimes.is_empty() {
                fallback.required_runtimes.clone()
            } else {
                self.required_runtimes
            },
            gpu_required: self.gpu_required || fallback.gpu_required,
            min_vram_bytes: self.min_vram_bytes.max(fallback.min_vram_bytes),
            min_ram_bytes: self.min_ram_bytes.max(fallback.min_ram_bytes),
            min_cpu_cores: self.min_cpu_cores.unwrap_or(fallback.min_cpu_cores),
            min_storage_bytes: self.min_storage_bytes.max(fallback.min_storage_bytes),
            sandbox: self.sandbox.unwrap_or(fallback.sandbox),
            network_bridge: self.network_bridge || fallback.network_bridge,
            pinned_node_id: self
                .pinned_node_id
                .or_else(|| fallback.pinned_node_id.clone()),
            timeout_secs: self.timeout_secs.or(fallback.timeout_secs),
            ..ShardConstraints::default()
        }
    }
}

#[derive(Deserialize)]
struct PlanInput {
    #[serde(default)]
    priority: Option<JobPriority>,
    #[serde(default)]
    queue_timeout_secs: Option<u64>,
    #[serde(default)]
    constraints: Option<ConstraintsInput>,
    #[serde(default)]
    shards: Vec<PlanShardInput>,
    #[serde(default)]
    edges: Vec<ShardEdge>,
}

#[derive(Deserialize)]
struct PlanShardInput {
    id: String,
    #[serde(default)]
    estimated_ms: u64,
    #[serde(default)]
    constraints: Option<ConstraintsInput>,
}

#[derive(Deserialize)]
struct RunInput {
    #[serde(default)]
    command: Vec<String>,
    #[serde(default)]
    preset: Option<String>,
    #[serde(default)]
    shards: Option<u32>,
    #[serde(default)]
    image: Option<String>,
    #[serde(default)]
    env: HashMap<String, String>,
    #[serde(default)]
    sync_root: Option<String>,
    #[serde(default)]
    constraints: Option<ConstraintsInput>,
    #[serde(default)]
    priority: Option<JobPriority>,
    #[serde(default)]
    retry_policy: Option<RetryPolicy>,
    #[serde(default)]
    queue_timeout_secs: Option<u64>,
    #[serde(default)]
    idempotency_key: Option<String>,
    #[serde(default)]
    use_action_cache: bool,
    #[serde(default)]
    cache_policy: Option<CacheMountPolicy>,
    #[serde(default)]
    no_warm_cache: Option<bool>,
}

#[derive(Deserialize)]
struct ShardInput {
    id: String,
    command: Vec<String>,
    #[serde(default)]
    image: Option<String>,
    #[serde(default)]
    env: HashMap<String, String>,
    #[serde(default)]
    estimated_ms: u64,
    #[serde(default = "default_max_attempts")]
    max_attempts: u32,
    #[serde(default)]
    use_action_cache: Option<bool>,
    #[serde(default)]
    cache_policy: Option<CacheMountPolicy>,
    #[serde(default)]
    no_warm_cache: Option<bool>,
    #[serde(default)]
    constraints: Option<ConstraintsInput>,
}

fn default_max_attempts() -> u32 {
    2
}

#[derive(Deserialize)]
struct FanoutInput {
    shards: Vec<ShardInput>,
    #[serde(default)]
    preset: Option<String>,
    #[serde(default)]
    sync_root: Option<String>,
    #[serde(default)]
    constraints: Option<ConstraintsInput>,
    #[serde(default)]
    priority: Option<JobPriority>,
    #[serde(default)]
    failure_policy: Option<FailurePolicy>,
    #[serde(default)]
    retry_policy: Option<RetryPolicy>,
    #[serde(default)]
    queue_timeout_secs: Option<u64>,
    #[serde(default)]
    idempotency_key: Option<String>,
    #[serde(default)]
    use_action_cache: bool,
    #[serde(default)]
    cache_policy: Option<CacheMountPolicy>,
    #[serde(default)]
    no_warm_cache: Option<bool>,
}

#[derive(Deserialize)]
struct DagInput {
    shards: Vec<ShardInput>,
    edges: Vec<ShardEdge>,
    #[serde(default)]
    preset: Option<String>,
    #[serde(default)]
    sync_root: Option<String>,
    #[serde(default)]
    constraints: Option<ConstraintsInput>,
    #[serde(default)]
    priority: Option<JobPriority>,
    #[serde(default)]
    failure_policy: Option<FailurePolicy>,
    #[serde(default)]
    retry_policy: Option<RetryPolicy>,
    #[serde(default)]
    queue_timeout_secs: Option<u64>,
    #[serde(default)]
    idempotency_key: Option<String>,
    #[serde(default)]
    use_action_cache: bool,
    #[serde(default)]
    cache_policy: Option<CacheMountPolicy>,
    #[serde(default)]
    no_warm_cache: Option<bool>,
}

#[derive(Deserialize)]
struct JobIdInput {
    job_id: String,
}

#[derive(Deserialize)]
struct LogsInput {
    job_id: String,
    #[serde(default)]
    cursor: Option<u64>,
}

#[derive(Deserialize)]
struct ArtifactsInput {
    job_id: String,
    output_dir: String,
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct TelemetrySummaryInput {
    window_secs: Option<u64>,
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct PresetsInput {
    category: Option<PresetCategory>,
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct EmptyInput {}

pub async fn handle_compute_nodes(backend: &dyn McpHubBackend) -> Result<Value, McpError> {
    let nodes = backend.list_nodes().await?;
    Ok(serde_json::to_value(nodes)?)
}

/// Handles `compute_presets`, returning curated [`WorkloadPresetView`] entries optionally filtered by category.
pub async fn handle_compute_presets(args: Value) -> Result<Value, McpError> {
    let input: PresetsInput =
        serde_json::from_value(args).map_err(|e| McpError::InvalidParams(e.to_string()))?;
    let mut presets = workload_preset_views();
    if let Some(cat) = input.category {
        presets.retain(|p| p.category == cat);
    }
    Ok(json!({ "presets": presets }))
}

/// Handles `compute_cache_status`, exposing local CAS and persistent warm-cache metrics.
pub async fn handle_compute_cache_status(
    backend: &dyn McpHubBackend,
    args: Value,
) -> Result<Value, McpError> {
    let _: EmptyInput =
        serde_json::from_value(args).map_err(|e| McpError::InvalidParams(e.to_string()))?;
    let status = backend.local_cache_status().await?;
    serde_json::to_value(status).map_err(|e| McpError::Internal(e.to_string()))
}

fn round_metric(value: f64, decimals: i32) -> f64 {
    let factor = 10f64.powi(decimals);
    (value * factor).round() / factor
}

/// Pure telemetry aggregator over live Hub node, queue, and job summary snapshots.
///
/// Emits strictly read-only counts, rates, byte totals, queue timings, and opaque identifiers.
pub fn compute_telemetry_summary_from_snapshots(
    now: DateTime<Utc>,
    window_secs: u64,
    nodes: &[RegisteredNode],
    queue: &QueueStatusResponse,
    jobs: &[JobSummaryView],
) -> TelemetrySummary {
    const GIB_F64: f64 = 1024.0 * 1024.0 * 1024.0;

    let mut total_local_hits = 0u64;
    let mut total_lan_hits = 0u64;
    let mut total_hub_fetches = 0u64;
    let mut total_lan_failures = 0u64;
    let mut total_lan_circuit_opens = 0u64;
    let mut total_bytes_local = 0u64;
    let mut total_bytes_lan = 0u64;
    let mut total_bytes_hub = 0u64;
    let mut node_active_leases = 0u64;

    let node_summaries: Vec<TelemetryNodeSummary> = nodes
        .iter()
        .map(|node| {
            node_active_leases = node_active_leases
                .saturating_add(u64::from(node.capabilities.active_lease_count.unwrap_or(0)));

            let cpu_pct = node
                .capabilities
                .cpu_usage_percent
                .map(|p| f64::from(p.min(100)))
                .unwrap_or(0.0);
            let ram_pct = match (
                node.capabilities.memory_used_bytes,
                node.capabilities.total_memory_bytes,
            ) {
                (Some(used), total) if total > 0 => {
                    round_metric(((used as f64 / total as f64) * 100.0).clamp(0.0, 100.0), 2)
                }
                _ => 0.0,
            };
            let disk_free_gb = round_metric(node.budget.free_storage_bytes as f64 / GIB_F64, 2);
            let disk_free_pct = if node.budget.max_storage_bytes > 0 {
                round_metric(
                    ((node.budget.free_storage_bytes as f64
                        / node.budget.max_storage_bytes as f64)
                        * 100.0)
                        .clamp(0.0, 100.0),
                    2,
                )
            } else {
                0.0
            };

            let (rate_local, rate_lan, rate_hub) =
                if let Some(stats) = node.capabilities.cache_tier_stats {
                    total_local_hits = total_local_hits.saturating_add(stats.local_hits);
                    total_lan_hits = total_lan_hits.saturating_add(stats.lan_hits);
                    total_hub_fetches = total_hub_fetches.saturating_add(stats.hub_fetches);
                    total_lan_failures = total_lan_failures.saturating_add(stats.lan_failures);
                    total_lan_circuit_opens =
                        total_lan_circuit_opens.saturating_add(stats.lan_circuit_opens);
                    total_bytes_local = total_bytes_local.saturating_add(stats.bytes_local);
                    total_bytes_lan = total_bytes_lan.saturating_add(stats.bytes_lan);
                    total_bytes_hub = total_bytes_hub.saturating_add(stats.bytes_hub);

                    let total_reads = stats
                        .local_hits
                        .saturating_add(stats.lan_hits)
                        .saturating_add(stats.hub_fetches);
                    if total_reads > 0 {
                        let denom = total_reads as f64;
                        (
                            round_metric(stats.local_hits as f64 / denom, 4),
                            round_metric(stats.lan_hits as f64 / denom, 4),
                            round_metric(stats.hub_fetches as f64 / denom, 4),
                        )
                    } else {
                        (0.0, 0.0, 0.0)
                    }
                } else {
                    (0.0, 0.0, 0.0)
                };

            TelemetryNodeSummary {
                node_id: node.device_id.clone(),
                display_name: node.name.clone(),
                status: node.status,
                cpu_pct,
                ram_pct,
                disk_free_gb,
                disk_free_pct,
                cache_hit_rate_local: rate_local,
                cache_hit_rate_lan: rate_lan,
                cache_hit_rate_hub: rate_hub,
            }
        })
        .collect();

    let mut oldest_queued_secs = 0u64;
    let mut queued_waits_ms: Vec<u64> = Vec::new();
    let mut recent_failures: Vec<TelemetryFailureItem> = Vec::new();

    for job in jobs {
        if matches!(job.state, JobState::Queued | JobState::WaitingForNode)
            && let Ok(created) = DateTime::parse_from_rfc3339(&job.created_at)
        {
            let wait_ms = u64::try_from(
                now.signed_duration_since(created.with_timezone(&Utc))
                    .num_milliseconds()
                    .max(0),
            )
            .unwrap_or(0);
            oldest_queued_secs = oldest_queued_secs.max(wait_ms / 1000);
            queued_waits_ms.push(wait_ms);
        }

        if matches!(job.state, JobState::Failed | JobState::TimedOut) || job.failed_shards > 0 {
            let ref_ts = job.completed_at.as_deref().unwrap_or(&job.created_at);
            if let Ok(parsed) = DateTime::parse_from_rfc3339(ref_ts) {
                let age_secs = u64::try_from(
                    now.signed_duration_since(parsed.with_timezone(&Utc))
                        .num_seconds()
                        .max(0),
                )
                .unwrap_or(u64::MAX);
                if age_secs <= window_secs {
                    let category = if job.state == JobState::TimedOut {
                        "timed_out"
                    } else {
                        "shard_failed"
                    };
                    recent_failures.push(TelemetryFailureItem {
                        job_id: job.job_id.clone(),
                        node_id: None,
                        category: category.to_owned(),
                        age_secs,
                    });
                }
            }
        }
    }

    queued_waits_ms.sort_unstable();
    let queue_wait_p95_ms = if queued_waits_ms.is_empty() {
        0
    } else {
        let idx = queued_waits_ms
            .len()
            .saturating_mul(95)
            .div_ceil(100)
            .saturating_sub(1)
            .min(queued_waits_ms.len() - 1);
        queued_waits_ms[idx]
    };

    recent_failures.sort_by(|a, b| {
        a.age_secs
            .cmp(&b.age_secs)
            .then_with(|| a.job_id.cmp(&b.job_id))
    });
    recent_failures.truncate(MAX_TELEMETRY_RECENT_FAILURES);

    TelemetrySummary {
        generated_at: now.to_rfc3339(),
        window_secs,
        queue_depth: u64::from(queue.queued_jobs),
        oldest_queued_secs,
        queue_wait_p95_ms,
        active_leases: u64::from(queue.running_shards).max(node_active_leases),
        nodes: node_summaries,
        cache_tiers: TelemetryCacheTiers {
            local_hits: total_local_hits,
            lan_hits: total_lan_hits,
            hub_fetches: total_hub_fetches,
            misses: total_hub_fetches,
            errors: total_lan_failures,
            lan_circuit_open_count: total_lan_circuit_opens,
            bytes_local: total_bytes_local,
            bytes_lan: total_bytes_lan,
            bytes_hub: total_bytes_hub,
        },
        recent_failures,
    }
}

/// Handles `compute_telemetry_summary` (`window_secs` in `10..=86_400`, default `300`).
pub async fn handle_compute_telemetry_summary(
    backend: &dyn McpHubBackend,
    args: Value,
) -> Result<Value, McpError> {
    let input: TelemetrySummaryInput =
        serde_json::from_value(args).map_err(|e| McpError::InvalidParams(e.to_string()))?;
    let window_secs = input.window_secs.unwrap_or(DEFAULT_TELEMETRY_WINDOW_SECS);
    if !(MIN_TELEMETRY_WINDOW_SECS..=MAX_TELEMETRY_WINDOW_SECS).contains(&window_secs) {
        return Err(McpError::InvalidParams(format!(
            "window_secs must be between {MIN_TELEMETRY_WINDOW_SECS} and {MAX_TELEMETRY_WINDOW_SECS}, got {window_secs}"
        )));
    }

    let (nodes_resp, queue_resp, jobs_resp) = tokio::try_join!(
        backend.list_nodes(),
        backend.get_queue_status(),
        backend.list_jobs(Some(TELEMETRY_JOBS_SCAN_LIMIT)),
    )?;

    let summary = compute_telemetry_summary_from_snapshots(
        Utc::now(),
        window_secs,
        &nodes_resp.nodes,
        &queue_resp,
        &jobs_resp.jobs,
    );
    serde_json::to_value(summary).map_err(|e| McpError::Internal(e.to_string()))
}

pub async fn handle_compute_plan(
    backend: &dyn McpHubBackend,
    args: Value,
) -> Result<Value, McpError> {
    let input: PlanInput =
        serde_json::from_value(args).map_err(|e| McpError::InvalidParams(e.to_string()))?;
    let default_c = input
        .constraints
        .map(|c| c.into_shard_constraints(&ShardConstraints::default()))
        .unwrap_or_default();

    let shards: Vec<ShardSpec> = if input.shards.is_empty() {
        vec![ShardSpec {
            shard_id: "shard-0".into(),
            shard_index: 0,
            constraints: default_c,
            ..ShardSpec::default()
        }]
    } else {
        input
            .shards
            .into_iter()
            .enumerate()
            .map(|(idx, s)| {
                let c = s
                    .constraints
                    .map(|sc| sc.into_shard_constraints(&default_c))
                    .unwrap_or_else(|| default_c.clone());
                ShardSpec {
                    shard_id: s.id,
                    shard_index: u32::try_from(idx).unwrap_or(0),
                    estimated_ms: s.estimated_ms,
                    constraints: c,
                    ..ShardSpec::default()
                }
            })
            .collect()
    };

    let dag = DagPlan::build(&shards, &input.edges)?;
    let nodes: Vec<RegisteredNode> = backend.list_nodes().await?.nodes;
    let eligible_recipients: Vec<String> = nodes
        .iter()
        .filter(|n| n.role != DeviceRole::Client)
        .map(|n| n.device_id.clone())
        .collect();

    let job = JobSpec {
        job_id: "dry-run".into(),
        kind: if !input.edges.is_empty() {
            JobKind::Dag
        } else if shards.len() > 1 {
            JobKind::Fanout
        } else {
            JobKind::Single
        },
        priority: input.priority.unwrap_or(JobPriority::Interactive),
        queue_timeout_secs: input.queue_timeout_secs.unwrap_or(60),
        wrapped_key_recipients: eligible_recipients,
        shards: shards.clone(),
        edges: input.edges,
        ..JobSpec::default()
    };

    match admit_job(&job, &nodes) {
        Ok(decision) => {
            let ordered = order_shards_lpt(&shards);
            let placements: Vec<Value> = ordered
                .iter()
                .map(|s| {
                    let picked = select_node(&job, s, &nodes);
                    json!({
                        "shard_id": s.shard_id,
                        "initial_state": decision.shard_states.get(&s.shard_id),
                        "deps_remaining": decision.dag.initial_deps_count(&s.shard_id),
                        "selected_device_id": picked.as_ref().map(|p| p.device_id.clone()),
                        "score_millis": picked.as_ref().map(|p| p.score_millis),
                        "warm_cache_hit": picked.as_ref().map(|p| p.warm_cache_hit),
                    })
                })
                .collect();

            Ok(json!({
                "dry_run": true,
                "admissible": true,
                "job_state": decision.job_state,
                "topological_order": dag.topological_order(),
                "placements": placements,
            }))
        }
        Err(
            err @ (AdmissionError::NoCapableNode { .. }
            | AdmissionError::MatchingNodesOffline { .. }),
        ) => Ok(json!({
            "dry_run": true,
            "admissible": false,
            "error": err.to_api_error(),
        })),
        Err(err) => Err(McpError::Admission(err)),
    }
}

fn resolve_preset_opt(preset: Option<&str>) -> Result<Option<&'static WorkloadPreset>, McpError> {
    let Some(raw) = preset.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    find_workload_preset(raw).map(Some).ok_or_else(|| {
        let valid: Vec<&str> = workload_presets().iter().map(|p| p.id).collect();
        McpError::InvalidParams(format!(
            "unknown preset `{raw}`; available presets: {}",
            valid.join(", ")
        ))
    })
}

fn split_command_template(raw: &str) -> Result<Vec<String>, McpError> {
    let mut words = Vec::new();
    let mut current = String::new();
    let mut in_token = false;
    let mut quote: Option<char> = None;
    let mut chars = raw.chars().peekable();

    while let Some(ch) = chars.next() {
        match quote {
            Some('\'') => {
                if ch == '\'' {
                    quote = None;
                } else {
                    current.push(ch);
                }
            }
            Some('"') => match ch {
                '"' => quote = None,
                '\\' => {
                    if let Some(&next) = chars.peek()
                        && matches!(next, '"' | '\\' | '$' | '`')
                    {
                        let _ = chars.next();
                        current.push(next);
                    } else {
                        current.push('\\');
                    }
                }
                _ => current.push(ch),
            },
            Some(_) => unreachable!(),
            None => match ch {
                '\'' | '"' => {
                    in_token = true;
                    quote = Some(ch);
                }
                '\\' => {
                    in_token = true;
                    if let Some(next) = chars.next() {
                        current.push(next);
                    } else {
                        return Err(McpError::InvalidParams(
                            "trailing backslash in command".into(),
                        ));
                    }
                }
                c if c.is_whitespace() => {
                    if in_token {
                        words.push(std::mem::take(&mut current));
                        in_token = false;
                    }
                }
                c => {
                    in_token = true;
                    current.push(c);
                }
            },
        }
    }
    if quote.is_some() {
        return Err(McpError::InvalidParams("unclosed quote in command".into()));
    }
    if in_token {
        words.push(current);
    }
    Ok(words)
}

fn command_has_shard_placeholders(command: &[String]) -> bool {
    command.iter().any(|tok| {
        tok.contains("{shard_index}")
            || tok.contains("{shard_zero_index}")
            || tok.contains("{shard_count}")
    })
}

fn sync_root_scope_key(sync_root: Option<&str>) -> Option<String> {
    sync_root
        .and_then(|s| Path::new(s).file_name())
        .and_then(|n| n.to_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(normalize_scope_key)
}

fn resolve_mcp_cache_policy(
    explicit: Option<CacheMountPolicy>,
    no_warm_cache: Option<bool>,
    preset: Option<&WorkloadPreset>,
    command: &[String],
    sync_root: Option<&str>,
) -> Result<Option<CacheMountPolicy>, McpError> {
    let validated_explicit = match explicit {
        Some(pol) => Some(
            normalize_and_validate_policy(&pol)
                .map_err(|e| McpError::InvalidParams(e.to_string()))?,
        ),
        None => None,
    };

    if no_warm_cache == Some(true) {
        return Ok(Some(CacheMountPolicy {
            enabled: false,
            ..CacheMountPolicy::default()
        }));
    }

    if let Some(mut pol) = validated_explicit {
        if pol.enabled && pol.mounts.is_empty() {
            let ecosystems = if let Some(p) = preset
                && !p.cache_ecosystems.is_empty()
            {
                p.cache_ecosystems.to_vec()
            } else {
                detect_cache_ecosystems_from_command(command)
            };
            if !ecosystems.is_empty() {
                let mut mounts = default_mounts_for_ecosystems(&ecosystems);
                if pol.read_only {
                    for m in &mut mounts {
                        m.mode = compute_contracts::CacheMode::ReadOnly;
                    }
                }
                pol.mounts = mounts;
                pol = normalize_and_validate_policy(&pol)
                    .map_err(|e| McpError::InvalidParams(e.to_string()))?;
            }
        }
        return Ok(Some(pol));
    }

    if let Some(p) = preset {
        let scope = sync_root_scope_key(sync_root);
        return cache_policy_for_preset(p.id, scope.as_deref(), None, false)
            .map_err(|e| McpError::InvalidParams(e.to_string()));
    }

    Ok(None)
}

pub async fn handle_compute_run(
    backend: &dyn McpHubBackend,
    key_store: &JobKeyStore,
    tasks: &TaskRegistry,
    args: Value,
) -> Result<(McpTaskHandle, usize), McpError> {
    let input: RunInput =
        serde_json::from_value(args).map_err(|e| McpError::InvalidParams(e.to_string()))?;
    let preset = resolve_preset_opt(input.preset.as_deref())?;

    let requested_shards = input
        .shards
        .or_else(|| preset.map(|p| p.recommended_shards))
        .unwrap_or(1);
    validate_shard_count(requested_shards as usize)
        .map_err(|e| McpError::InvalidParams(e.to_string()))?;

    let command: Vec<String> = if !input.command.is_empty() {
        input.command
    } else if let Some(p) = preset {
        if requested_shards > 1
            && (p.command_template.contains("{shard_index}")
                || p.command_template.contains("{shard_zero_index}"))
        {
            split_command_template(p.command_template)?
        } else {
            p.default_command.iter().map(|s| (*s).to_owned()).collect()
        }
    } else {
        return Err(McpError::InvalidParams(
            "command or preset is required".into(),
        ));
    };
    if command.is_empty() || command[0].trim().is_empty() {
        return Err(McpError::InvalidParams(
            "command must contain at least one non-empty argument".into(),
        ));
    }

    let image = input
        .image
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .or_else(|| preset.map(|p| p.image.to_owned()));
    if let Some(ref img) = image {
        validate_container_image_name(img).map_err(|e| McpError::InvalidParams(e.to_string()))?;
    }

    let mut c = input
        .constraints
        .map(|ci| ci.into_shard_constraints(&ShardConstraints::default()))
        .unwrap_or_default();
    if let Some(p) = preset {
        if p.requires_gpu {
            c.gpu_required = true;
        }
        if c.gpu_required && c.min_vram_bytes == 0 && p.min_vram_bytes > 0 {
            c.min_vram_bytes = p.min_vram_bytes;
        }
    }

    let cache_policy = resolve_mcp_cache_policy(
        input.cache_policy,
        input.no_warm_cache,
        preset,
        &command,
        input.sync_root.as_deref(),
    )?;

    let (kind, shards, cmds) = if requested_shards > 1 || command_has_shard_placeholders(&command) {
        let plan = plan_generic_shards(
            &command,
            requested_shards as usize,
            image.as_deref(),
            input.use_action_cache,
        )
        .map_err(|e| McpError::InvalidParams(e.to_string()))?;
        let kind = if plan.shards.len() > 1 {
            JobKind::Fanout
        } else {
            JobKind::Single
        };
        let mut shards = Vec::with_capacity(plan.shards.len());
        let mut cmds = HashMap::with_capacity(plan.shards.len());
        for s in plan.shards {
            let mut merged_env = input.env.clone();
            for (k, v) in s.env {
                merged_env.insert(k, v);
            }
            let mut env_pairs: Vec<(String, String)> = merged_env.into_iter().collect();
            env_pairs.sort_by(|a, b| a.0.cmp(&b.0));

            shards.push(ShardSpec {
                shard_id: s.shard_id.clone(),
                shard_index: s.shard_index,
                estimated_ms: s.estimated_ms,
                use_action_cache: s.use_action_cache,
                constraints: c.clone(),
                ..ShardSpec::default()
            });
            cmds.insert(
                s.shard_id,
                EncryptedShardCommand {
                    image: Some(s.image),
                    command: s.command,
                    env: env_pairs,
                    sparse_paths: Vec::new(),
                    cache_policy: cache_policy.clone(),
                },
            );
        }
        (kind, shards, cmds)
    } else {
        let shard_id = "shard-0".to_owned();
        let shard = ShardSpec {
            shard_id: shard_id.clone(),
            shard_index: 0,
            use_action_cache: input.use_action_cache,
            constraints: c,
            ..ShardSpec::default()
        };
        let mut env_pairs: Vec<(String, String)> = input.env.into_iter().collect();
        env_pairs.sort_by(|a, b| a.0.cmp(&b.0));

        let cmds = HashMap::from([(
            shard_id,
            EncryptedShardCommand {
                image,
                command,
                env: env_pairs,
                sparse_paths: Vec::new(),
                cache_policy,
            },
        )]);
        (JobKind::Single, vec![shard], cmds)
    };

    submit_prepared_job(
        backend,
        key_store,
        tasks,
        kind,
        input.priority.unwrap_or(JobPriority::Interactive),
        input.retry_policy.unwrap_or(RetryPolicy::Idempotent),
        FailurePolicy::FailFast,
        input.queue_timeout_secs.unwrap_or(60),
        input.idempotency_key,
        input.sync_root.as_deref(),
        shards,
        Vec::new(),
        cmds,
    )
    .await
}

pub async fn handle_compute_fanout(
    backend: &dyn McpHubBackend,
    key_store: &JobKeyStore,
    tasks: &TaskRegistry,
    args: Value,
) -> Result<(McpTaskHandle, usize), McpError> {
    let input: FanoutInput =
        serde_json::from_value(args).map_err(|e| McpError::InvalidParams(e.to_string()))?;
    let preset = resolve_preset_opt(input.preset.as_deref())?;
    let mut default_c = input
        .constraints
        .map(|c| c.into_shard_constraints(&ShardConstraints::default()))
        .unwrap_or_default();
    if let Some(p) = preset {
        if p.requires_gpu {
            default_c.gpu_required = true;
        }
        if default_c.gpu_required && default_c.min_vram_bytes == 0 && p.min_vram_bytes > 0 {
            default_c.min_vram_bytes = p.min_vram_bytes;
        }
    }
    let job_cache_policy = resolve_mcp_cache_policy(
        input.cache_policy,
        input.no_warm_cache,
        preset,
        &[],
        input.sync_root.as_deref(),
    )?;
    let (shards, cmds) = build_shard_specs_and_cmds(
        input.shards,
        &default_c,
        input.use_action_cache,
        preset.map(|p| p.image),
        job_cache_policy.as_ref(),
        input.sync_root.as_deref(),
    )?;

    submit_prepared_job(
        backend,
        key_store,
        tasks,
        JobKind::Fanout,
        input.priority.unwrap_or(JobPriority::Interactive),
        input.retry_policy.unwrap_or(RetryPolicy::Idempotent),
        input.failure_policy.unwrap_or(FailurePolicy::FailFast),
        input.queue_timeout_secs.unwrap_or(60),
        input.idempotency_key,
        input.sync_root.as_deref(),
        shards,
        Vec::new(),
        cmds,
    )
    .await
}

pub async fn handle_compute_dag(
    backend: &dyn McpHubBackend,
    key_store: &JobKeyStore,
    tasks: &TaskRegistry,
    args: Value,
) -> Result<(McpTaskHandle, usize), McpError> {
    let input: DagInput =
        serde_json::from_value(args).map_err(|e| McpError::InvalidParams(e.to_string()))?;
    let preset = resolve_preset_opt(input.preset.as_deref())?;
    let mut default_c = input
        .constraints
        .map(|c| c.into_shard_constraints(&ShardConstraints::default()))
        .unwrap_or_default();
    if let Some(p) = preset {
        if p.requires_gpu {
            default_c.gpu_required = true;
        }
        if default_c.gpu_required && default_c.min_vram_bytes == 0 && p.min_vram_bytes > 0 {
            default_c.min_vram_bytes = p.min_vram_bytes;
        }
    }
    let job_cache_policy = resolve_mcp_cache_policy(
        input.cache_policy,
        input.no_warm_cache,
        preset,
        &[],
        input.sync_root.as_deref(),
    )?;
    let (shards, cmds) = build_shard_specs_and_cmds(
        input.shards,
        &default_c,
        input.use_action_cache,
        preset.map(|p| p.image),
        job_cache_policy.as_ref(),
        input.sync_root.as_deref(),
    )?;

    // Validate DAG structure before sealing/uploading any CAS chunks.
    let _ = DagPlan::build(&shards, &input.edges)?;

    submit_prepared_job(
        backend,
        key_store,
        tasks,
        JobKind::Dag,
        input.priority.unwrap_or(JobPriority::Interactive),
        input.retry_policy.unwrap_or(RetryPolicy::Idempotent),
        input.failure_policy.unwrap_or(FailurePolicy::FailFast),
        input.queue_timeout_secs.unwrap_or(60),
        input.idempotency_key,
        input.sync_root.as_deref(),
        shards,
        input.edges,
        cmds,
    )
    .await
}

fn build_shard_specs_and_cmds(
    inputs: Vec<ShardInput>,
    default_c: &ShardConstraints,
    default_use_action_cache: bool,
    default_image: Option<&str>,
    job_cache_policy: Option<&CacheMountPolicy>,
    sync_root: Option<&str>,
) -> Result<(Vec<ShardSpec>, HashMap<String, EncryptedShardCommand>), McpError> {
    if inputs.is_empty() {
        return Err(McpError::InvalidParams(
            "shards must contain at least one entry".into(),
        ));
    }
    let mut shards = Vec::with_capacity(inputs.len());
    let mut cmds = HashMap::with_capacity(inputs.len());
    for (idx, item) in inputs.into_iter().enumerate() {
        if item.id.trim().is_empty() {
            return Err(McpError::InvalidParams("shard id cannot be empty".into()));
        }
        if cmds.contains_key(&item.id) {
            return Err(McpError::InvalidParams(format!(
                "duplicate shard id `{}`",
                item.id
            )));
        }
        if item.command.is_empty() {
            return Err(McpError::InvalidParams(format!(
                "shard `{}` command cannot be empty",
                item.id
            )));
        }
        let image = item
            .image
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .or_else(|| default_image.map(str::to_owned));
        if let Some(ref img) = image {
            validate_container_image_name(img)
                .map_err(|e| McpError::InvalidParams(e.to_string()))?;
        }
        let shard_cache_policy = if item.cache_policy.is_some() || item.no_warm_cache.is_some() {
            resolve_mcp_cache_policy(
                item.cache_policy,
                item.no_warm_cache,
                None,
                &item.command,
                sync_root,
            )?
        } else {
            job_cache_policy.cloned()
        };
        let c = item
            .constraints
            .map(|ci| ci.into_shard_constraints(default_c))
            .unwrap_or_else(|| default_c.clone());
        let mut env_pairs: Vec<(String, String)> = item.env.into_iter().collect();
        env_pairs.sort_by(|a, b| a.0.cmp(&b.0));
        cmds.insert(
            item.id.clone(),
            EncryptedShardCommand {
                image,
                command: item.command,
                env: env_pairs,
                sparse_paths: Vec::new(),
                cache_policy: shard_cache_policy,
            },
        );
        shards.push(ShardSpec {
            shard_id: item.id,
            shard_index: u32::try_from(idx).unwrap_or(0),
            estimated_ms: item.estimated_ms,
            max_attempts: item.max_attempts.max(1),
            use_action_cache: item.use_action_cache.unwrap_or(default_use_action_cache),
            constraints: c,
            ..ShardSpec::default()
        });
    }
    Ok((shards, cmds))
}

#[allow(clippy::too_many_arguments)]
async fn submit_prepared_job(
    backend: &dyn McpHubBackend,
    key_store: &JobKeyStore,
    tasks: &TaskRegistry,
    kind: JobKind,
    priority: JobPriority,
    retry_policy: RetryPolicy,
    failure_policy: FailurePolicy,
    queue_timeout_secs: u64,
    idempotency_key: Option<String>,
    sync_root: Option<&str>,
    shards: Vec<ShardSpec>,
    edges: Vec<ShardEdge>,
    cmds: HashMap<String, EncryptedShardCommand>,
) -> Result<(McpTaskHandle, usize), McpError> {
    let total_start = Instant::now();
    let shard_count = shards.len();
    let identity = backend.load_identity()?;
    let keys = identity.decode_keys()?;
    let recipients = backend.list_trusted_recipients().await?;

    let scan_start = Instant::now();
    let mut synced: Vec<(String, bool, Vec<u8>)> = Vec::new();
    if let Some(root) = sync_root {
        let root_path = Path::new(root);
        if !root_path.is_dir() {
            return Err(McpError::InvalidParams(format!(
                "sync_root `{root}` is not an existing directory"
            )));
        }
        collect_sync_dir(root_path, root_path, &mut synced)?;
    }
    let scan_ms = if sync_root.is_some() {
        u64::try_from(scan_start.elapsed().as_millis()).unwrap_or(u64::MAX)
    } else {
        0
    };
    let input_refs: Vec<ManifestInputFile<'_>> = synced
        .iter()
        .map(|(path, exec, bytes)| ManifestInputFile {
            path,
            executable: *exec,
            data: bytes,
        })
        .collect();
    let file_paths: Vec<String> = synced.iter().map(|(path, _, _)| path.clone()).collect();
    let default_scope = sync_root
        .and_then(|s| Path::new(s).file_name())
        .and_then(|n| n.to_str())
        .filter(|s| !s.trim().is_empty())
        .unwrap_or(&identity.account_id);

    let mut cmds = cmds;
    if sync_root.is_some() {
        for (shard_id, cmd) in &mut cmds {
            let constraint_disabled = shards
                .iter()
                .find(|s| &s.shard_id == shard_id)
                .and_then(|s| s.constraints.cache_policy.as_ref())
                .is_some_and(|p| !p.enabled);
            if cmd.cache_policy.is_none() && !constraint_disabled {
                cmd.cache_policy =
                    detect_default_cache_policy(&file_paths, &cmd.command, default_scope);
            }
        }
    }

    let job_id = format!("job_{}", Uuid::now_v7());
    let job = JobSpec {
        job_id: job_id.clone(),
        account_id: identity.account_id.clone(),
        submitter_device_id: identity.device_id.clone(),
        kind,
        priority,
        retry_policy,
        failure_policy,
        queue_timeout_secs,
        idempotency_key,
        shards,
        edges,
        ..JobSpec::default()
    };

    let cas = backend.cas_transport()?;
    let (resp, job_key, mut submit_stats) = prepare_and_submit_with_v1_fallback(
        &job,
        &keys,
        &recipients,
        &input_refs,
        &cmds,
        cas.as_ref(),
        || backend.list_nodes(),
        |req| async move { backend.submit_job(&req).await },
        |err| matches!(err, McpError::Node(node_err) if is_no_capable_node_error(node_err)),
        McpError::Node,
    )
    .await?;

    key_store.insert(&job.job_id, job_key).await;
    submit_stats.scan_ms = scan_ms;
    submit_stats.total_ms = u64::try_from(total_start.elapsed().as_millis()).unwrap_or(u64::MAX);

    let handle = McpTaskHandle {
        task_id: resp.job_id.clone(),
        job_id: resp.job_id.clone(),
        status: map_job_state_to_task_status(resp.state),
        status_message: Some(format!("job submitted ({:?})", resp.state)),
        ttl_ms: Some(DEFAULT_TASK_TTL_MS),
        poll_interval_ms: Some(DEFAULT_POLL_INTERVAL_MS),
        artifacts_manifest: None,
        sync_stats: Some(SyncStats {
            job_id: Some(resp.job_id.clone()),
            shard_id: None,
            submit: Some(submit_stats),
            materialize: None,
            snapshot: None,
        }),
    };
    tasks.upsert(handle.clone()).await;
    Ok((handle, shard_count))
}

pub async fn handle_compute_status(
    backend: &dyn McpHubBackend,
    tasks: &TaskRegistry,
    args: Value,
) -> Result<Value, McpError> {
    let input: JobIdInput =
        serde_json::from_value(args).map_err(|e| McpError::InvalidParams(e.to_string()))?;
    let status = backend.get_job(&input.job_id).await?;
    let task_status = map_job_state_to_task_status(status.state);
    tasks.update_status(&status.job_id, task_status, None).await;
    Ok(json!({
        "task_status": task_status,
        "job": status,
    }))
}

pub async fn handle_compute_logs(
    backend: &dyn McpHubBackend,
    key_store: &JobKeyStore,
    args: Value,
) -> Result<Value, McpError> {
    let input: LogsInput =
        serde_json::from_value(args).map_err(|e| McpError::InvalidParams(e.to_string()))?;
    let page = backend.get_logs(&input.job_id, input.cursor).await?;
    if page.frames.is_empty() {
        return Ok(json!({
            "job_id": page.job_id,
            "text": "",
            "line_count": 0,
            "byte_count": 0,
            "next_cursor": page.next_cursor,
            "has_more": page.has_more,
        }));
    }

    let job_key = resolve_job_key(backend, key_store, &input.job_id, None).await?;
    let mut output = String::new();
    let mut line_count: usize = 0;
    let mut truncated = false;
    let mut last_emitted_cursor: Option<u64> = None;

    for frame in &page.frames {
        let sealed_bytes = B64
            .decode(frame.sealed_frame_b64.trim())
            .map_err(|_| McpError::InvalidParams("invalid sealed_frame_b64".into()))?;
        let sealed = SealedPayload::from_bytes(&sealed_bytes)?;
        let plaintext = job_key.open_log_frame(
            &input.job_id,
            &frame.shard_id,
            frame.lease_id,
            frame.seq,
            &sealed,
        )?;
        let decoded = String::from_utf8_lossy(&plaintext);
        let frame_lines = decoded.split_inclusive('\n').count();

        // Stop cleanly at frame boundaries whenever at least one frame has been emitted
        // so the next page resumes at this exact frame with zero skipped or duplicated lines.
        if last_emitted_cursor.is_some()
            && (line_count.saturating_add(frame_lines) > MAX_DECODED_LOG_LINES
                || output.len().saturating_add(decoded.len()) > MAX_DECODED_LOG_BYTES)
        {
            truncated = true;
            break;
        }

        if frame_lines <= MAX_DECODED_LOG_LINES
            && output.len().saturating_add(decoded.len()) <= MAX_DECODED_LOG_BYTES
        {
            output.push_str(&decoded);
            line_count += frame_lines;
            last_emitted_cursor = Some(frame.cursor);
            continue;
        }

        // Very first frame on the page itself exceeds the cap; slice to fit and advance cursor.
        for segment in decoded.split_inclusive('\n') {
            if line_count >= MAX_DECODED_LOG_LINES {
                break;
            }
            let remaining = MAX_DECODED_LOG_BYTES.saturating_sub(output.len());
            if segment.len() > remaining {
                if output.is_empty() && remaining > 0 {
                    let cut = floor_char_boundary(segment, remaining);
                    output.push_str(&segment[..cut]);
                    line_count += 1;
                }
                break;
            }
            output.push_str(segment);
            line_count += 1;
        }
        last_emitted_cursor = Some(frame.cursor);
        truncated = true;
        break;
    }

    let (next_cursor, has_more) = if truncated {
        (last_emitted_cursor.or(input.cursor), true)
    } else {
        (page.next_cursor, page.has_more)
    };

    Ok(json!({
        "job_id": page.job_id,
        "text": output,
        "line_count": line_count,
        "byte_count": output.len(),
        "next_cursor": next_cursor,
        "has_more": has_more,
    }))
}

pub async fn handle_compute_artifacts(
    backend: &dyn McpHubBackend,
    key_store: &JobKeyStore,
    args: Value,
) -> Result<Value, McpError> {
    let input: ArtifactsInput =
        serde_json::from_value(args).map_err(|e| McpError::InvalidParams(e.to_string()))?;
    let status = backend.get_job(&input.job_id).await?;
    if status.state != JobState::Completed {
        return Err(McpError::InvalidParams(format!(
            "job `{}` is in state {:?}, not completed",
            input.job_id, status.state
        )));
    }

    let identity = backend.load_identity()?;
    let device_keys = identity.decode_keys()?;
    let job_key = resolve_job_key(backend, key_store, &input.job_id, Some(&status)).await?;
    let cas = backend.cas_transport()?;
    let peer_keys = backend.peer_key_resolver()?;
    let out_root = Path::new(&input.output_dir);

    let downloaded = download_and_verify_artifacts_with_keys(
        cas.as_ref(),
        &identity.account_id,
        &status,
        &job_key,
        out_root,
        Some((&identity.device_id, &device_keys, peer_keys.as_ref())),
    )
    .await?;

    let files_written: usize = downloaded.iter().map(|d| d.files_written.len()).sum();
    let bytes_written: u64 = downloaded
        .iter()
        .fold(0u64, |acc, d| acc.saturating_add(d.bytes_written));

    Ok(json!({
        "job_id": status.job_id,
        "output_dir": input.output_dir,
        "files_written": files_written,
        "bytes_written": bytes_written,
    }))
}

pub async fn handle_compute_cancel(
    backend: &dyn McpHubBackend,
    tasks: &TaskRegistry,
    args: Value,
) -> Result<Value, McpError> {
    let input: JobIdInput =
        serde_json::from_value(args).map_err(|e| McpError::InvalidParams(e.to_string()))?;
    let status = backend.get_job(&input.job_id).await?;
    if is_terminal_job_state(status.state) {
        return Err(McpError::InvalidParams(format!(
            "cannot cancel job `{}` in terminal state {:?}",
            input.job_id, status.state
        )));
    }
    backend.cancel_job(&input.job_id).await?;
    tasks
        .update_status(
            &input.job_id,
            McpTaskStatus::Cancelled,
            Some("cancelled".into()),
        )
        .await;
    Ok(json!({
        "job_id": input.job_id,
        "status": McpTaskStatus::Cancelled,
        "cancelled": true,
    }))
}

async fn resolve_job_key(
    backend: &dyn McpHubBackend,
    key_store: &JobKeyStore,
    job_id: &str,
    prefetched: Option<&JobStatusResponse>,
) -> Result<JobKey, McpError> {
    if let Some(cached) = key_store.get(job_id).await {
        return Ok(cached);
    }
    let identity = backend.load_identity()?;
    let device_keys = identity.decode_keys()?;
    let owned_status;
    let status = match prefetched {
        Some(s) => s,
        None => {
            owned_status = backend.get_job(job_id).await?;
            &owned_status
        }
    };
    let envelope = status
        .wrapped_keys
        .iter()
        .find(|w| w.device_id == identity.device_id)
        .ok_or_else(|| {
            McpError::InvalidParams(format!(
                "no wrapped job key for device `{}` on job `{job_id}`",
                identity.device_id
            ))
        })?;
    let peer_keys = backend.peer_key_resolver()?;
    let key = unwrap_envelope(
        &device_keys,
        job_id,
        &status.submitter_device_id,
        envelope,
        peer_keys.as_ref(),
    )
    .await?;
    key_store.insert(job_id, key.clone()).await;
    Ok(key)
}

fn floor_char_boundary(s: &str, max_bytes: usize) -> usize {
    let mut idx = max_bytes.min(s.len());
    while idx > 0 && !s.is_char_boundary(idx) {
        idx -= 1;
    }
    idx
}

fn collect_sync_dir(
    root: &Path,
    dir: &Path,
    out: &mut Vec<(String, bool, Vec<u8>)>,
) -> Result<(), McpError> {
    let mut entries: Vec<_> = std::fs::read_dir(dir)?.collect::<Result<Vec<_>, _>>()?;
    entries.sort_by_key(|e| e.file_name());
    for entry in entries {
        let path = entry.path();
        let name = entry.file_name();
        if name == ".git"
            || name == "target"
            || name == "node_modules"
            || name == ".orbyn"
            || name == ".orbyn-deps"
        {
            continue;
        }
        let meta = std::fs::symlink_metadata(&path)?;
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_dir() {
            collect_sync_dir(root, &path, out)?;
        } else if meta.is_file() {
            let rel = path
                .strip_prefix(root)
                .map_err(|e| McpError::Internal(e.to_string()))?;
            let rel_str = rel
                .components()
                .map(|c| c.as_os_str().to_string_lossy().into_owned())
                .collect::<Vec<_>>()
                .join("/");
            validate_relative_path(&rel_str)?;
            let data = std::fs::read(&path)?;
            #[cfg(unix)]
            let exec = {
                use std::os::unix::fs::PermissionsExt;
                meta.permissions().mode() & 0o111 != 0
            };
            #[cfg(not(unix))]
            let exec = false;
            out.push((rel_str, exec, data));
        }
    }
    Ok(())
}

#[derive(Deserialize)]
#[serde(untagged)]
enum StringOrVec {
    One(String),
    Many(Vec<String>),
}

#[derive(Deserialize)]
struct AffectedTestsInput {
    sync_root: String,
    #[serde(default = "default_base_ref")]
    base_ref: String,
    #[serde(default)]
    runner: Option<String>,
    #[serde(default)]
    features: Vec<String>,
    #[serde(default)]
    include_clippy: bool,
    #[serde(default)]
    clippy: bool,
    #[serde(default)]
    use_nextest: bool,
    #[serde(default)]
    check_only: bool,
    #[serde(default)]
    shards: Option<u32>,
    #[serde(default)]
    filter: Option<StringOrVec>,
    #[serde(default)]
    image: Option<String>,
    #[serde(default)]
    priority: Option<JobPriority>,
    #[serde(default)]
    dry_run: bool,
    #[serde(default)]
    no_cache: bool,
    #[serde(default)]
    no_warm_cache: Option<bool>,
    #[serde(default)]
    cache_scope: Option<String>,
    #[serde(default)]
    cache_policy: Option<CacheMountPolicy>,
    #[serde(default)]
    timeout_secs: Option<u64>,
}

fn default_base_ref() -> String {
    "origin/main".into()
}

#[derive(Deserialize)]
struct BisectInput {
    sync_root: String,
    good_rev: String,
    bad_rev: String,
    command: Vec<String>,
    #[serde(default)]
    first_parent: bool,
    #[serde(default = "default_bisect_parallel")]
    max_parallel: usize,
    #[serde(default = "default_bisect_retries")]
    retries: u32,
    #[serde(default = "default_bisect_timeout")]
    timeout_secs: u64,
    #[serde(default = "default_bisect_skip_codes")]
    skip_exit_codes: Vec<i32>,
    #[serde(default)]
    image: Option<String>,
    #[serde(default)]
    dry_run: bool,
}

fn default_bisect_parallel() -> usize {
    4
}

fn default_bisect_retries() -> u32 {
    1
}

fn default_bisect_timeout() -> u64 {
    600
}

fn default_bisect_skip_codes() -> Vec<i32> {
    vec![125]
}

fn parse_mcp_filter_tokens(raw: Option<StringOrVec>) -> Result<Vec<String>, McpError> {
    let Some(val) = raw else {
        return Ok(Vec::new());
    };
    let mut out = Vec::new();
    match val {
        StringOrVec::One(s) => {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                return Err(McpError::InvalidParams(
                    "filter expression cannot be empty".into(),
                ));
            }
            out.extend(split_command_template(trimmed)?);
        }
        StringOrVec::Many(items) => {
            for item in items {
                let trimmed = item.trim();
                if trimmed.is_empty() {
                    return Err(McpError::InvalidParams(
                        "filter expression cannot be empty".into(),
                    ));
                }
                out.extend(split_command_template(trimmed)?);
            }
        }
    }
    for tok in &out {
        if tok.is_empty() || tok.chars().any(|c| c.is_control() || c == '\0') {
            return Err(McpError::InvalidParams(format!(
                "unsafe filter token `{tok}`"
            )));
        }
    }
    Ok(out)
}

fn apply_mcp_filter_to_affected_targets(
    targets: &mut [AffectedTarget],
    filter_args: &[String],
) -> Result<(), McpError> {
    if filter_args.is_empty() {
        return Ok(());
    }
    for target in targets {
        if target.target.ends_with(":check") || target.target.ends_with(":clippy") {
            continue;
        }
        match target.runner.as_str() {
            "cargo" | "cargo-nextest" => {
                target.command.push("--".to_owned());
                target.command.extend(filter_args.iter().cloned());
            }
            "vitest" => {
                let expr = filter_args.join(" ");
                if expr.starts_with('-') {
                    return Err(McpError::InvalidParams(format!(
                        "unsafe vitest filter `{expr}`"
                    )));
                }
                target.command.push("-t".to_owned());
                target.command.push(expr);
            }
            "playwright" => {
                let expr = filter_args.join(" ");
                if expr.starts_with('-') {
                    return Err(McpError::InvalidParams(format!(
                        "unsafe playwright filter `{expr}`"
                    )));
                }
                target.command.push("--grep".to_owned());
                target.command.push(expr);
            }
            "pytest" => {
                let expr = filter_args.join(" ");
                if expr.starts_with('-') {
                    return Err(McpError::InvalidParams(format!(
                        "unsafe pytest filter `{expr}`"
                    )));
                }
                target.command.push("-k".to_owned());
                target.command.push(expr);
            }
            "go" | "go-test" => {
                let expr = filter_args.join(" ");
                if expr.starts_with('-') {
                    return Err(McpError::InvalidParams(format!(
                        "unsafe go filter `{expr}`"
                    )));
                }
                target.command.push("-run".to_owned());
                target.command.push(expr);
            }
            _ => {}
        }
    }
    Ok(())
}

/// Handles `compute_affected_tests` (dry-run planning or non-blocking fan-out submission).
pub async fn handle_compute_affected_tests(
    backend: &dyn McpHubBackend,
    key_store: &JobKeyStore,
    tasks: &TaskRegistry,
    args: Value,
) -> Result<Value, McpError> {
    let input: AffectedTestsInput =
        serde_json::from_value(args).map_err(|e| McpError::InvalidParams(e.to_string()))?;
    if let Some(img) = input.image.as_deref() {
        validate_container_image_name(img.trim())
            .map_err(|e| McpError::InvalidParams(e.to_string()))?;
    }
    if let Some(shards) = input.shards {
        validate_shard_count(shards as usize)
            .map_err(|e| McpError::InvalidParams(e.to_string()))?;
    }
    if let Some(ts) = input.timeout_secs
        && !(10..=86_400).contains(&ts)
    {
        return Err(McpError::InvalidParams(
            "timeout_secs must be between 10 and 86400".into(),
        ));
    }
    let validated_cache_policy = match input.cache_policy {
        Some(pol) => Some(
            normalize_and_validate_policy(&pol)
                .map_err(|e| McpError::InvalidParams(e.to_string()))?,
        ),
        None => None,
    };
    let filter_tokens = parse_mcp_filter_tokens(input.filter)?;
    let sync_root = Path::new(&input.sync_root);
    if !sync_root.is_dir() {
        return Err(McpError::InvalidParams(format!(
            "sync_root `{}` is not a directory",
            input.sync_root
        )));
    }
    let include_clippy = input.include_clippy || input.clippy;
    let runner_is_nextest = input
        .runner
        .as_deref()
        .is_some_and(|r| r.trim().eq_ignore_ascii_case("cargo-nextest"));
    let nextest_available = if input.use_nextest || runner_is_nextest {
        Some(true)
    } else {
        None
    };

    let cfg = compute_node::affected::AffectedRunConfig {
        base_ref: input.base_ref,
        runner_filter: input.runner,
        features: input.features,
        include_clippy,
        image: input.image,
        priority: input.priority.unwrap_or(JobPriority::Interactive),
        dry_run: input.dry_run,
        no_cache: input.no_cache,
        timeout_secs: input.timeout_secs,
    };
    let ext_opts = AffectedRunExtendedOptions {
        use_nextest: input.use_nextest || runner_is_nextest,
        nextest_available,
        check_only: input.check_only,
        shards: input.shards,
        ..AffectedRunExtendedOptions::default()
    };
    let root_owned = sync_root.to_path_buf();
    let cfg_plan = cfg.clone();
    let mut result = tokio::task::spawn_blocking(move || {
        compute_node::affected::plan_affected_tests_for_workspace_with_options(
            &root_owned,
            &cfg_plan,
            &ext_opts,
        )
    })
    .await
    .map_err(|e| McpError::Internal(format!("affected planner task failed: {e}")))?
    .map_err(|e| McpError::InvalidParams(e.to_string()))?;

    if !filter_tokens.is_empty() && !input.check_only {
        apply_mcp_filter_to_affected_targets(&mut result.affected_targets, &filter_tokens)?;
    }

    if !cfg.dry_run && !result.affected_targets.is_empty() {
        let default_scope = input
            .cache_scope
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
            .or_else(|| sync_root_scope_key(Some(&input.sync_root)));
        let (job, mut cmds) = compute_node::affected::build_affected_job_spec_with_scope(
            String::new(),
            String::new(),
            String::new(),
            &result.affected_targets,
            &cfg,
            default_scope.as_deref(),
        );
        if input.no_warm_cache == Some(true) || validated_cache_policy.is_some() {
            for cmd in cmds.values_mut() {
                if input.no_warm_cache == Some(true) {
                    cmd.cache_policy = Some(CacheMountPolicy {
                        enabled: false,
                        ..CacheMountPolicy::default()
                    });
                } else if let Some(ref pol) = validated_cache_policy {
                    let mut effective = pol.clone();
                    if effective.enabled && effective.mounts.is_empty() {
                        let ecosystems = detect_cache_ecosystems_from_command(&cmd.command);
                        if !ecosystems.is_empty() {
                            effective.mounts = default_mounts_for_ecosystems(&ecosystems);
                            effective = normalize_and_validate_policy(&effective)
                                .map_err(|e| McpError::InvalidParams(e.to_string()))?;
                        }
                    }
                    cmd.cache_policy = Some(effective);
                }
            }
        }
        let (handle, _) = submit_prepared_job(
            backend,
            key_store,
            tasks,
            job.kind,
            job.priority,
            job.retry_policy,
            job.failure_policy,
            job.queue_timeout_secs,
            None,
            Some(&input.sync_root),
            job.shards,
            Vec::new(),
            cmds,
        )
        .await?;
        result.job_id = Some(handle.job_id);
        result.status = "submitted".into();
    }

    serde_json::to_value(result).map_err(|e| McpError::Internal(e.to_string()))
}

/// Handles `compute_bisect` (dry-run planning or parallel fleet bisect with advisory-only revert).
pub async fn handle_compute_bisect<P>(
    backend: &dyn McpHubBackend,
    key_store: &JobKeyStore,
    tasks: &TaskRegistry,
    args: Value,
    on_round: P,
) -> Result<Value, McpError>
where
    P: FnMut(u32, usize),
{
    let input: BisectInput =
        serde_json::from_value(args).map_err(|e| McpError::InvalidParams(e.to_string()))?;
    if input.command.is_empty() {
        return Err(McpError::InvalidParams(
            "command must contain at least one argument".into(),
        ));
    }
    if !(1..=16).contains(&input.max_parallel) {
        return Err(McpError::InvalidParams(
            "max_parallel must be between 1 and 16".into(),
        ));
    }
    if input.retries > 5 {
        return Err(McpError::InvalidParams(
            "retries must be between 0 and 5".into(),
        ));
    }
    if !(10..=86_400).contains(&input.timeout_secs) {
        return Err(McpError::InvalidParams(
            "timeout_secs must be between 10 and 86400".into(),
        ));
    }
    if let Some(img) = input.image.as_deref() {
        compute_core::workflows::validate_container_image_name(img.trim())
            .map_err(|e| McpError::InvalidParams(e.to_string()))?;
    }
    let sync_root = Path::new(&input.sync_root);
    if !sync_root.is_dir() {
        return Err(McpError::InvalidParams(format!(
            "sync_root `{}` is not a directory",
            input.sync_root
        )));
    }
    let cfg = compute_node::bisect::BisectRunConfig {
        good_rev: input.good_rev,
        bad_rev: input.bad_rev,
        command: input.command.clone(),
        first_parent: input.first_parent,
        max_parallel: input.max_parallel,
        retries: input.retries,
        timeout_secs: input.timeout_secs,
        skip_exit_codes: input.skip_exit_codes,
        image: input.image.clone(),
        dry_run: input.dry_run,
    };

    if cfg.dry_run {
        let root_owned = sync_root.to_path_buf();
        let cfg_clone = cfg.clone();
        let res = tokio::task::spawn_blocking(move || {
            compute_node::bisect::plan_bisect_dry_run(&root_owned, &cfg_clone)
        })
        .await
        .map_err(|e| McpError::Internal(format!("bisect dry-run task failed: {e}")))?
        .map_err(|e| McpError::InvalidParams(e.to_string()))?;
        return serde_json::to_value(res).map_err(|e| McpError::Internal(e.to_string()));
    }

    let command_template = input.command;
    let image_override = input.image;
    let timeout_secs = input.timeout_secs;
    let res = compute_node::bisect::run_parallel_bisect_with_progress(
        sync_root,
        &cfg,
        |sha, archived_dir| {
            let cmd = command_template.clone();
            let image = image_override
                .clone()
                .unwrap_or_else(|| "rust:1.86-slim".into());
            async move {
                let shard_id = format!("bisect-{}", &sha[..sha.len().min(8)]);
                let shards = vec![ShardSpec {
                    shard_id: shard_id.clone(),
                    shard_index: 0,
                    constraints: ShardConstraints {
                        sandbox: SandboxKind::Container,
                        timeout_secs: Some(timeout_secs),
                        ..ShardConstraints::default()
                    },
                    estimated_ms: 15_000,
                    max_attempts: 1,
                    use_action_cache: false,
                    ..ShardSpec::default()
                }];
                let cmds = HashMap::from([(
                    shard_id,
                    EncryptedShardCommand {
                        image: Some(image),
                        command: cmd,
                        env: Vec::new(),
                        ..EncryptedShardCommand::default()
                    },
                )]);
                let dir_str = archived_dir.to_string_lossy().into_owned();
                let (handle, _) = submit_prepared_job(
                    backend,
                    key_store,
                    tasks,
                    JobKind::Single,
                    JobPriority::Interactive,
                    RetryPolicy::Idempotent,
                    FailurePolicy::FailFast,
                    60,
                    None,
                    Some(&dir_str),
                    shards,
                    Vec::new(),
                    cmds,
                )
                .await
                .map_err(|e| compute_node::NodeError::InvalidInput(e.to_string()))?;

                let poll_deadline = Instant::now()
                    + std::time::Duration::from_secs(timeout_secs.saturating_add(90));
                loop {
                    let status = backend
                        .get_job(&handle.job_id)
                        .await
                        .map_err(|e| compute_node::NodeError::Transport(e.to_string()))?;
                    if is_terminal_job_state(status.state) {
                        let exit_code = compute_node::bisect::classify_bisect_job_outcome(&status);
                        return Ok((exit_code, Some(handle.job_id)));
                    }
                    if Instant::now() >= poll_deadline {
                        let _ = backend.cancel_job(&handle.job_id).await;
                        return Ok((None, Some(handle.job_id)));
                    }
                    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
                }
            }
        },
        on_round,
    )
    .await
    .map_err(|e| McpError::InvalidParams(e.to_string()))?;

    serde_json::to_value(res).map_err(|e| McpError::Internal(e.to_string()))
}

#[cfg(test)]
mod tests {
    use super::collect_sync_dir;

    #[test]
    fn collect_sync_dir_skips_ignored_dirs_including_orbyn_and_deps() {
        let dir = std::env::temp_dir().join(format!("orbyn-mcp-sync-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(dir.join("src")).expect("src");
        std::fs::create_dir_all(dir.join(".git")).expect(".git");
        std::fs::create_dir_all(dir.join("target")).expect("target");
        std::fs::create_dir_all(dir.join("node_modules")).expect("node_modules");
        std::fs::create_dir_all(dir.join(".orbyn/shards")).expect(".orbyn");
        std::fs::create_dir_all(dir.join(".orbyn-deps/parent")).expect(".orbyn-deps");

        std::fs::write(dir.join("src/main.rs"), b"fn main() {}").expect("main");
        std::fs::write(dir.join(".git/HEAD"), b"ref").expect("git");
        std::fs::write(dir.join("target/bin"), b"bin").expect("target");
        std::fs::write(dir.join("node_modules/pkg"), b"pkg").expect("nm");
        std::fs::write(dir.join(".orbyn/shards/s0.json"), b"{}").expect("orbyn");
        std::fs::write(dir.join(".orbyn-deps/parent/out.txt"), b"out").expect("deps");

        let mut out = Vec::new();
        collect_sync_dir(&dir, &dir, &mut out).expect("collect");
        let paths: Vec<&str> = out.iter().map(|(p, _, _)| p.as_str()).collect();
        assert_eq!(paths, vec!["src/main.rs"]);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn compute_telemetry_summary_handles_empty_zero_capacity_and_failure_cap() {
        use chrono::{Duration as ChronoDuration, Utc};
        use compute_contracts::{
            CacheTierStats, JobKind, JobPriority, JobState, JobSummaryView, NodeBudget,
            NodeCapabilities, NodeStatus, QueueStatusResponse, RegisteredNode,
        };

        let now = Utc::now();

        // 1. Empty fleet / queue / jobs.
        let empty = super::compute_telemetry_summary_from_snapshots(
            now,
            300,
            &[],
            &QueueStatusResponse::default(),
            &[],
        );
        assert_eq!(empty.queue_depth, 0);
        assert_eq!(empty.oldest_queued_secs, 0);
        assert_eq!(empty.queue_wait_p95_ms, 0);
        assert_eq!(empty.active_leases, 0);
        assert!(empty.nodes.is_empty());
        assert!(empty.recent_failures.is_empty());

        // 2. Zero-capacity / zero-counter node produces finite 0.0 percentages and rates.
        let zero_node = RegisteredNode {
            device_id: "zero-1".into(),
            name: "Zero Box".into(),
            status: NodeStatus::Ready,
            capabilities: NodeCapabilities {
                total_memory_bytes: 0,
                memory_used_bytes: Some(0),
                cache_tier_stats: Some(CacheTierStats::default()),
                ..NodeCapabilities::default()
            },
            budget: NodeBudget {
                max_storage_bytes: 0,
                free_storage_bytes: 0,
                ..NodeBudget::default()
            },
            ..RegisteredNode::default()
        };

        // 3. 25 failed jobs within window truncate to 20 sorted by (age_secs, job_id).
        let mut jobs = Vec::new();
        for i in (0..25usize).rev() {
            jobs.push(JobSummaryView {
                job_id: format!("job-fail-{i:02}"),
                state: JobState::Failed,
                kind: JobKind::Single,
                priority: JobPriority::Batch,
                shard_count: 1,
                completed_shards: 0,
                failed_shards: 1,
                created_at: (now - ChronoDuration::seconds(30)).to_rfc3339(),
                // Group identical ages to verify secondary job_id tie-breaking.
                completed_at: Some((now - ChronoDuration::seconds((i / 3) as i64)).to_rfc3339()),
            });
        }

        let summary = super::compute_telemetry_summary_from_snapshots(
            now,
            300,
            &[zero_node],
            &QueueStatusResponse::default(),
            &jobs,
        );
        assert_eq!(summary.nodes.len(), 1);
        let n = &summary.nodes[0];
        assert!(n.cpu_pct.is_finite() && n.cpu_pct == 0.0);
        assert!(n.ram_pct.is_finite() && n.ram_pct == 0.0);
        assert!(n.disk_free_gb.is_finite() && n.disk_free_gb == 0.0);
        assert!(n.disk_free_pct.is_finite() && n.disk_free_pct == 0.0);
        assert!(n.cache_hit_rate_local.is_finite() && n.cache_hit_rate_local == 0.0);
        assert!(n.cache_hit_rate_lan.is_finite() && n.cache_hit_rate_lan == 0.0);
        assert!(n.cache_hit_rate_hub.is_finite() && n.cache_hit_rate_hub == 0.0);

        assert_eq!(summary.recent_failures.len(), 20);
        for pair in summary.recent_failures.windows(2) {
            assert!(
                (pair[0].age_secs, &pair[0].job_id) <= (pair[1].age_secs, &pair[1].job_id),
                "failures must be sorted by (age_secs, job_id): {:?}",
                pair
            );
        }
        assert_eq!(summary.recent_failures[0].job_id, "job-fail-00");
        assert_eq!(summary.recent_failures[1].job_id, "job-fail-01");
        assert_eq!(summary.recent_failures[2].job_id, "job-fail-02");
    }
}
