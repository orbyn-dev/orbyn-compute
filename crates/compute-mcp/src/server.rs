//! Core MCP JSON-RPC 2.0 server dispatcher (`initialize`, `tools/*`, `tasks/*`).

use std::path::Path;
use std::sync::Arc;

use compute_contracts::McpTaskHandle;
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::sync::mpsc;

use crate::client::McpHubBackend;
use crate::error::McpError;
use crate::protocol::{JsonRpcNotification, JsonRpcRequest, JsonRpcResponse, MCP_PROTOCOL_VERSION};
use crate::tools::{
    DEFAULT_POLL_INTERVAL_MS, DEFAULT_TASK_TTL_MS, JobKeyStore, TaskRegistry,
    handle_compute_affected_tests, handle_compute_artifacts, handle_compute_bisect,
    handle_compute_cache_status, handle_compute_cancel, handle_compute_dag, handle_compute_fanout,
    handle_compute_logs, handle_compute_nodes, handle_compute_plan, handle_compute_presets,
    handle_compute_run, handle_compute_status, handle_compute_telemetry_summary,
    is_terminal_job_state, map_job_state_to_task_status, tool_definitions,
};

/// Stateful MCP JSON-RPC server over a [`McpHubBackend`].
pub struct McpServer {
    backend: Arc<dyn McpHubBackend>,
    key_store: JobKeyStore,
    tasks: TaskRegistry,
    notifier: Option<mpsc::UnboundedSender<JsonRpcNotification>>,
}

impl McpServer {
    pub fn new(backend: Arc<dyn McpHubBackend>) -> Self {
        Self {
            backend,
            key_store: JobKeyStore::default(),
            tasks: TaskRegistry::default(),
            notifier: None,
        }
    }

    pub fn with_notifier(
        backend: Arc<dyn McpHubBackend>,
        notifier: mpsc::UnboundedSender<JsonRpcNotification>,
    ) -> Self {
        Self {
            backend,
            key_store: JobKeyStore::default(),
            tasks: TaskRegistry::default(),
            notifier: Some(notifier),
        }
    }

    /// Attaches disk-backed `FileJobKeyStore` persistence under `dir` so submitted job keys survive restarts.
    #[must_use]
    pub fn with_disk_key_store(mut self, dir: impl AsRef<Path>) -> Self {
        self.key_store = JobKeyStore::with_disk(dir);
        self
    }

    pub fn key_store(&self) -> &JobKeyStore {
        &self.key_store
    }

    fn emit_progress(
        &self,
        token: Option<Value>,
        progress: u64,
        total: Option<u64>,
        message: impl Into<String>,
    ) {
        if let (Some(tok), Some(tx)) = (token, &self.notifier) {
            let _ = tx.send(JsonRpcNotification::progress(tok, progress, total, message));
        }
    }

    /// Processes a single JSON-RPC 2.0 request line, returning `None` for notifications.
    pub async fn handle_json_line(&self, line: &str) -> Option<JsonRpcResponse> {
        let req: JsonRpcRequest = match serde_json::from_str(line) {
            Ok(r) => r,
            Err(err) => {
                return Some(JsonRpcResponse::err(
                    Value::Null,
                    -32700,
                    format!("Parse error: {err}"),
                ));
            }
        };
        self.handle_request(req).await
    }

    /// Processes a parsed [`JsonRpcRequest`], returning `None` for notifications (`id == None`).
    pub async fn handle_request(&self, req: JsonRpcRequest) -> Option<JsonRpcResponse> {
        if req.jsonrpc != "2.0" {
            return req.id.map(|id| {
                JsonRpcResponse::err(id, -32600, "Invalid Request: jsonrpc must be '2.0'")
            });
        }

        // Notifications have no `id`.
        let Some(id) = req.id else {
            if req.method == "notifications/initialized" || req.method == "notifications/cancelled"
            {
                return None;
            }
            return None;
        };

        let params = req.params.unwrap_or_else(|| json!({}));
        let res = match req.method.as_str() {
            "initialize" => Ok(handle_initialize()),
            "ping" => Ok(json!({})),
            "tools/list" => Ok(json!({ "tools": tool_definitions() })),
            "tools/call" => self.handle_tools_call(params).await,
            "tasks/get" => self.handle_tasks_get(params).await,
            "tasks/list" => self.handle_tasks_list(params).await,
            "tasks/cancel" => self.handle_tasks_cancel(params).await,
            other => Err(McpError::MethodNotFound(other.to_owned())),
        };

        Some(match res {
            Ok(value) => JsonRpcResponse::ok(id, value),
            Err(err) => JsonRpcResponse::err(id, err.json_rpc_code(), err.to_string()),
        })
    }

    async fn handle_tools_call(&self, params: Value) -> Result<Value, McpError> {
        #[derive(Deserialize)]
        struct CallParams {
            name: String,
            #[serde(default)]
            arguments: Value,
            #[serde(default)]
            _meta: Value,
        }

        let call: CallParams =
            serde_json::from_value(params).map_err(|e| McpError::InvalidParams(e.to_string()))?;
        let args = if call.arguments.is_null() {
            json!({})
        } else {
            call.arguments
        };
        let progress_token = call._meta.get("progressToken").cloned();

        match call.name.as_str() {
            name @ ("compute_change" | "compute_verify" | "compute_wait" | "compute_estimate"
            | "compute_optimize" | "compute_explain" | "compute_efficiency") => sync_tool_result(
                crate::agent::dispatch(
                    self.backend.as_ref(),
                    &self.key_store,
                    &self.tasks,
                    name,
                    args,
                )
                .await?,
            ),
            "compute_nodes" => sync_tool_result(handle_compute_nodes(self.backend.as_ref()).await?),
            "compute_presets" => sync_tool_result(handle_compute_presets(args).await?),
            "compute_cache_status" => {
                sync_tool_result(handle_compute_cache_status(self.backend.as_ref(), args).await?)
            }
            "compute_telemetry_summary" => sync_tool_result(
                handle_compute_telemetry_summary(self.backend.as_ref(), args).await?,
            ),
            "compute_plan" => {
                sync_tool_result(handle_compute_plan(self.backend.as_ref(), args).await?)
            }
            "compute_run" => {
                let (handle, shard_count) =
                    handle_compute_run(self.backend.as_ref(), &self.key_store, &self.tasks, args)
                        .await?;
                self.emit_progress(
                    progress_token,
                    0,
                    Some(shard_count as u64),
                    format!("submitted job {} ({:?})", handle.job_id, handle.status),
                );
                create_task_tool_result(&handle)
            }
            "compute_fanout" => {
                let (handle, shard_count) = handle_compute_fanout(
                    self.backend.as_ref(),
                    &self.key_store,
                    &self.tasks,
                    args,
                )
                .await?;
                self.emit_progress(
                    progress_token,
                    0,
                    Some(shard_count as u64),
                    format!(
                        "submitted fanout job {} ({shard_count} shards)",
                        handle.job_id
                    ),
                );
                create_task_tool_result(&handle)
            }
            "compute_dag" => {
                let (handle, shard_count) =
                    handle_compute_dag(self.backend.as_ref(), &self.key_store, &self.tasks, args)
                        .await?;
                self.emit_progress(
                    progress_token,
                    0,
                    Some(shard_count as u64),
                    format!("submitted DAG job {} ({shard_count} shards)", handle.job_id),
                );
                create_task_tool_result(&handle)
            }
            "compute_status" => sync_tool_result(
                handle_compute_status(self.backend.as_ref(), &self.tasks, args).await?,
            ),
            "compute_logs" => sync_tool_result(
                handle_compute_logs(self.backend.as_ref(), &self.key_store, args).await?,
            ),
            "compute_artifacts" => sync_tool_result(
                handle_compute_artifacts(self.backend.as_ref(), &self.key_store, args).await?,
            ),
            "compute_cancel" => sync_tool_result(
                handle_compute_cancel(self.backend.as_ref(), &self.tasks, args).await?,
            ),
            "compute_affected_tests" => sync_tool_result(
                handle_compute_affected_tests(
                    self.backend.as_ref(),
                    &self.key_store,
                    &self.tasks,
                    args,
                )
                .await?,
            ),
            "compute_bisect" => {
                let res = handle_compute_bisect(
                    self.backend.as_ref(),
                    &self.key_store,
                    &self.tasks,
                    args,
                    |round, tested| {
                        self.emit_progress(
                            progress_token.clone(),
                            u64::from(round),
                            None,
                            format!("bisect round {round} completed ({tested} commits tested)"),
                        );
                    },
                )
                .await?;
                sync_tool_result(res)
            }
            other => Err(McpError::InvalidParams(format!("unknown tool `{other}`"))),
        }
    }

    async fn handle_tasks_get(&self, params: Value) -> Result<Value, McpError> {
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct TaskIdParams {
            task_id: String,
        }
        let req: TaskIdParams =
            serde_json::from_value(params).map_err(|e| McpError::InvalidParams(e.to_string()))?;
        let job = self.backend.get_job(&req.task_id).await?;
        let status = map_job_state_to_task_status(job.state);
        self.tasks.update_status(&req.task_id, status, None).await;

        let artifacts_manifest = job
            .shards
            .iter()
            .find_map(|s| s.output_digest.as_ref().map(|d| d.to_prefixed_string()));
        let shard_outputs: Vec<Value> = job
            .shards
            .iter()
            .filter_map(|s| {
                s.output_digest.as_ref().map(|d| {
                    json!({
                        "shard_id": s.shard_id,
                        "output_digest": d.to_prefixed_string(),
                        "size_bytes": d.size_bytes,
                    })
                })
            })
            .collect();
        let completed_shards = job
            .shards
            .iter()
            .filter(|s| s.state == compute_contracts::ShardState::Completed)
            .count();
        let failed_shards = job
            .shards
            .iter()
            .filter(|s| {
                matches!(
                    s.state,
                    compute_contracts::ShardState::Failed
                        | compute_contracts::ShardState::UnknownOutcome
                        | compute_contracts::ShardState::TimedOut
                )
            })
            .count();

        Ok(json!({
            "taskId": job.job_id,
            "status": status,
            "statusMessage": format!("job state {:?} ({completed_shards}/{} shards completed)", job.state, job.shards.len()),
            "ttl": DEFAULT_TASK_TTL_MS,
            "pollInterval": DEFAULT_POLL_INTERVAL_MS,
            "artifacts_manifest": artifacts_manifest,
            "shard_outputs": shard_outputs,
            "summary": {
                "total_shards": job.shards.len(),
                "completed": completed_shards,
                "failed": failed_shards,
            },
            "result": job,
        }))
    }

    async fn handle_tasks_list(&self, params: Value) -> Result<Value, McpError> {
        #[derive(Default, Deserialize)]
        #[serde(default)]
        struct ListParams {
            cursor: Option<String>,
            limit: Option<usize>,
        }
        let req: ListParams =
            serde_json::from_value(params).map_err(|e| McpError::InvalidParams(e.to_string()))?;
        let offset = match req.cursor {
            Some(raw) => raw
                .parse::<usize>()
                .map_err(|_| McpError::InvalidParams("invalid task list cursor".into()))?,
            None => 0,
        };
        let limit = req.limit.unwrap_or(50).clamp(1, 200);
        let (items, next_cursor) = self.tasks.list(offset, limit).await;
        let tasks_json: Vec<Value> = items
            .into_iter()
            .map(|h| {
                json!({
                    "taskId": h.task_id,
                    "jobId": h.job_id,
                    "status": h.status,
                    "statusMessage": h.status_message,
                    "ttl": h.ttl_ms,
                    "pollInterval": h.poll_interval_ms,
                })
            })
            .collect();
        let mut resp = json!({ "tasks": tasks_json });
        if let Some(next) = next_cursor
            && let Some(obj) = resp.as_object_mut()
        {
            obj.insert("nextCursor".into(), Value::String(next));
        }
        Ok(resp)
    }

    async fn handle_tasks_cancel(&self, params: Value) -> Result<Value, McpError> {
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct TaskIdParams {
            task_id: String,
        }
        let req: TaskIdParams =
            serde_json::from_value(params).map_err(|e| McpError::InvalidParams(e.to_string()))?;
        let job = self.backend.get_job(&req.task_id).await?;
        if is_terminal_job_state(job.state) {
            return Err(McpError::InvalidParams(format!(
                "cannot cancel task `{}` already in terminal state {:?}",
                req.task_id, job.state
            )));
        }
        self.backend.cancel_job(&req.task_id).await?;
        self.tasks
            .update_status(
                &req.task_id,
                compute_contracts::McpTaskStatus::Cancelled,
                Some("cancelled".into()),
            )
            .await;
        Ok(json!({
            "taskId": req.task_id,
            "status": compute_contracts::McpTaskStatus::Cancelled,
            "statusMessage": "cancelled",
        }))
    }
}

fn handle_initialize() -> Value {
    json!({
        "protocolVersion": MCP_PROTOCOL_VERSION,
        "capabilities": {
            "tools": {
                "listChanged": false
            },
            "tasks": {
                "list": {},
                "cancel": {},
                "requests": {
                    "tools": {
                        "call": {}
                    }
                }
            },
            "experimental": {
                "io.modelcontextprotocol/tasks": {
                    "list": true,
                    "cancel": true
                }
            }
        },
        "serverInfo": {
            "name": "orbyn-compute-mcp",
            "version": env!("CARGO_PKG_VERSION")
        }
    })
}

fn sync_tool_result(value: Value) -> Result<Value, McpError> {
    let text = serde_json::to_string_pretty(&value)?;
    Ok(json!({
        "content": [{ "type": "text", "text": text }],
        "structuredContent": value,
        "isError": false,
    }))
}

fn create_task_tool_result(handle: &McpTaskHandle) -> Result<Value, McpError> {
    let text = serde_json::to_string_pretty(handle)?;
    Ok(json!({
        "task": {
            "taskId": handle.task_id,
            "status": handle.status,
            "statusMessage": handle.status_message,
            "ttl": handle.ttl_ms,
            "pollInterval": handle.poll_interval_ms,
        },
        "content": [{ "type": "text", "text": text }],
        "structuredContent": handle,
        "isError": false,
    }))
}
