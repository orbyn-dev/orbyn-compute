//! Protocol conformance tests for `compute-mcp` over `stdio` (`tokio::io::duplex`) and loopback HTTP.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use compute_contracts::{
    CacheStatusView, CacheTierStats, CasDigest, DeviceRole, JobListResponse, JobPriority, JobState,
    JobStatusResponse, JobSummaryView, LogsPageResponse, NodeBudget, NodeCapabilities,
    NodeListResponse, NodeStatus, PolitenessMode, QueueStatusResponse, RegisteredNode, SandboxKind,
    SealedLogFrameView, ShardState, ShardStatusView, SubmitJobRequest, SubmitJobResponse,
    TreeEntryKind, WrappedKeyEnvelope,
};
use compute_crypto::{
    CONTEXT_WRAP_V1, DeviceKeys, DevicePublic, JobKey, MAX_CHUNK_BYTES, ManifestInputFile,
    SealedPayload, build_merkle_manifest, validate_relative_path, wrap_job_key,
};
use compute_mcp::client::BoxFuture;
use compute_mcp::{
    McpError, McpHubBackend, McpServer, parse_loopback_addr, serve_stdio, validate_loopback_bind,
};
use compute_node::NodeError;
use compute_node::client::{CasTransport, StoredDeviceIdentity};
use compute_node::worker::{EncryptedShardCommand, PeerKeyResolver, StaticPeerResolver};
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::sync::mpsc;
use uuid::Uuid;

const GIB: u64 = 1024 * 1024 * 1024;

#[derive(Default)]
struct FakeHubState {
    fail_wait_and_cancel_at: Option<usize>,
    nodes: Vec<RegisteredNode>,
    jobs: HashMap<String, JobStatusResponse>,
    job_summaries: Vec<JobSummaryView>,
    queue_status: Option<QueueStatusResponse>,
    submitted_reqs: HashMap<String, SubmitJobRequest>,
    logs: HashMap<String, Vec<SealedLogFrameView>>,
    cas: HashMap<String, Vec<u8>>,
    peer_signing_keys: HashMap<String, [u8; 32]>,
    submitted_count: usize,
    cas_put_count: usize,
    bisect_outcomes: HashMap<String, (JobState, Option<i32>)>,
    cache_status: Option<CacheStatusView>,
}

#[derive(Clone)]
struct FakeCas {
    state: Arc<Mutex<FakeHubState>>,
}

impl CasTransport for FakeCas {
    fn missing_chunks<'a>(
        &'a self,
        digests: Vec<String>,
    ) -> compute_node::client::BoxFuture<'a, Result<Vec<String>, NodeError>> {
        Box::pin(async move {
            let guard = self.state.lock().expect("lock");
            Ok(digests
                .into_iter()
                .filter(|d| !guard.cas.contains_key(d))
                .collect())
        })
    }

    fn put_chunk<'a>(
        &'a self,
        blake3_hex: &'a str,
        ciphertext: Vec<u8>,
    ) -> compute_node::client::BoxFuture<'a, Result<(), NodeError>> {
        Box::pin(async move {
            let mut guard = self.state.lock().expect("lock");
            guard.cas_put_count += 1;
            guard.cas.insert(blake3_hex.to_owned(), ciphertext);
            Ok(())
        })
    }

    fn get_chunk<'a>(
        &'a self,
        blake3_hex: &'a str,
    ) -> compute_node::client::BoxFuture<'a, Result<Vec<u8>, NodeError>> {
        Box::pin(async move {
            let guard = self.state.lock().expect("lock");
            guard
                .cas
                .get(blake3_hex)
                .cloned()
                .ok_or_else(|| NodeError::Server {
                    status: 404,
                    code: "not_found".into(),
                    message: "chunk missing".into(),
                })
        })
    }
}

struct FakeBackend {
    identity: StoredDeviceIdentity,
    keys: DeviceKeys,
    state: Arc<Mutex<FakeHubState>>,
}

impl FakeBackend {
    fn new() -> Self {
        let keys = DeviceKeys::generate().expect("keys");
        let identity = StoredDeviceIdentity {
            account_id: "acct-1".into(),
            device_id: "laptop-1".into(),
            device_name: "Laptop".into(),
            email: "user@example.com".into(),
            engine_url: "https://api.orbyn.dev".into(),
            hub_url: "https://compute.orbyn.dev".into(),
            session_token: "tok-1".into(),
            device_keys_b64: B64.encode(keys.to_bytes().as_slice()),
        };
        let node = RegisteredNode {
            device_id: "linux-srv".into(),
            name: "Linux Server".into(),
            role: DeviceRole::Node,
            status: NodeStatus::Ready,
            capabilities: NodeCapabilities {
                os: "linux".into(),
                arch: "x86_64".into(),
                runtimes: vec!["docker".into(), "rust".into()],
                cpu_cores: 16,
                total_memory_bytes: 32 * GIB,
                has_container_runtime: true,
                supported_manifest_versions: vec![1, 2],
                ..NodeCapabilities::default()
            },
            budget: NodeBudget {
                sharing_enabled: true,
                politeness_mode: PolitenessMode::Dedicated,
                max_cpu_cores: 16,
                max_cpu_percent: 100,
                max_memory_bytes: 32 * GIB,
                max_storage_bytes: 100 * GIB,
                max_job_scratch_bytes: 20 * GIB,
                sandbox: SandboxKind::Container,
                max_job_timeout_secs: 3600,
                free_cpu_cores: 16,
                free_memory_bytes: 32 * GIB,
                free_storage_bytes: 100 * GIB,
                ..NodeBudget::default()
            },
        };
        let state = FakeHubState {
            nodes: vec![node],
            peer_signing_keys: HashMap::from([(identity.device_id.clone(), keys.public().signing)]),
            ..FakeHubState::default()
        };
        Self {
            identity,
            keys,
            state: Arc::new(Mutex::new(state)),
        }
    }
}

impl McpHubBackend for FakeBackend {
    fn load_identity(&self) -> Result<StoredDeviceIdentity, McpError> {
        Ok(self.identity.clone())
    }

    fn list_trusted_recipients(
        &self,
    ) -> BoxFuture<'_, Result<Vec<(String, DevicePublic)>, McpError>> {
        Box::pin(async move {
            let mut out = vec![(self.identity.device_id.clone(), self.keys.public())];
            let guard = self.state.lock().expect("lock");
            for n in &guard.nodes {
                let k = DeviceKeys::generate().expect("k");
                out.push((n.device_id.clone(), k.public()));
            }
            Ok(out)
        })
    }

    fn list_nodes(&self) -> BoxFuture<'_, Result<NodeListResponse, McpError>> {
        Box::pin(async move {
            let guard = self.state.lock().expect("lock");
            Ok(NodeListResponse {
                nodes: guard.nodes.clone(),
            })
        })
    }

    fn get_queue_status(&self) -> BoxFuture<'_, Result<QueueStatusResponse, McpError>> {
        Box::pin(async move {
            let guard = self.state.lock().expect("lock");
            if let Some(q) = &guard.queue_status {
                return Ok(q.clone());
            }
            let queued_jobs = u32::try_from(
                guard
                    .jobs
                    .values()
                    .filter(|j| matches!(j.state, JobState::Queued | JobState::WaitingForNode))
                    .count(),
            )
            .unwrap_or(0);
            Ok(QueueStatusResponse {
                paused: false,
                max_queued_jobs: 64,
                queued_jobs,
                queued_shards: queued_jobs,
                running_shards: 0,
                active_nodes: u32::try_from(
                    guard
                        .nodes
                        .iter()
                        .filter(|n| n.status == NodeStatus::Ready)
                        .count(),
                )
                .unwrap_or(0),
                total_node_slots: 16,
                used_node_slots: 0,
            })
        })
    }

    fn list_jobs(&self, limit: Option<usize>) -> BoxFuture<'_, Result<JobListResponse, McpError>> {
        Box::pin(async move {
            let guard = self.state.lock().expect("lock");
            let mut jobs = if guard.job_summaries.is_empty() {
                guard
                    .jobs
                    .values()
                    .map(|j| JobSummaryView {
                        job_id: j.job_id.clone(),
                        state: j.state,
                        kind: j.kind,
                        priority: j.priority,
                        shard_count: u32::try_from(j.shards.len()).unwrap_or(0),
                        completed_shards: u32::try_from(
                            j.shards
                                .iter()
                                .filter(|s| s.state == ShardState::Completed)
                                .count(),
                        )
                        .unwrap_or(0),
                        failed_shards: u32::try_from(
                            j.shards
                                .iter()
                                .filter(|s| {
                                    matches!(
                                        s.state,
                                        ShardState::Failed
                                            | ShardState::TimedOut
                                            | ShardState::UnknownOutcome
                                    )
                                })
                                .count(),
                        )
                        .unwrap_or(0),
                        created_at: j.created_at.clone(),
                        completed_at: j.completed_at.clone(),
                    })
                    .collect()
            } else {
                guard.job_summaries.clone()
            };
            if let Some(lim) = limit {
                jobs.truncate(lim);
            }
            Ok(JobListResponse { jobs })
        })
    }

    fn submit_job<'a>(
        &'a self,
        req: &'a SubmitJobRequest,
    ) -> BoxFuture<'a, Result<SubmitJobResponse, McpError>> {
        Box::pin(async move {
            let mut guard = self.state.lock().expect("lock");
            guard.submitted_count += 1;
            guard
                .submitted_reqs
                .insert(req.job.job_id.clone(), req.clone());
            let override_outcome = req
                .job
                .shards
                .first()
                .and_then(|s| guard.bisect_outcomes.get(&s.shard_id).copied());
            let (job_state, shard_state, shard_exit) = match override_outcome {
                Some((js, code)) => {
                    let ss = if js == JobState::Completed {
                        ShardState::Completed
                    } else {
                        ShardState::Failed
                    };
                    (js, ss, code)
                }
                None => (JobState::Queued, ShardState::Queued, None),
            };
            let shards: Vec<ShardStatusView> = req
                .job
                .shards
                .iter()
                .map(|s| ShardStatusView {
                    duration_ms: None,
                    shard_id: s.shard_id.clone(),
                    shard_index: s.shard_index,
                    state: shard_state,
                    attempt: 0,
                    max_attempts: s.max_attempts,
                    exit_code: shard_exit,
                    ..ShardStatusView::default()
                })
                .collect();
            let job_status = JobStatusResponse {
                job_id: req.job.job_id.clone(),
                submitter_device_id: req.job.submitter_device_id.clone(),
                state: job_state,
                kind: req.job.kind,
                priority: req.job.priority,
                retry_policy: req.job.retry_policy,
                failure_policy: req.job.failure_policy,
                manifest_digest: req.job.manifest_digest.clone(),
                sealed_manifest: req.sealed_manifest.clone(),
                manifest: req.manifest.clone(),
                wrapped_keys: req.wrapped_keys.clone(),
                shards: shards.clone(),
                created_at: "2026-12-06T00:00:00Z".into(),
                completed_at: None,
            };
            guard.jobs.insert(req.job.job_id.clone(), job_status);
            Ok(SubmitJobResponse {
                job_id: req.job.job_id.clone(),
                state: JobState::Queued,
                replayed: false,
                shards,
            })
        })
    }

    fn get_job<'a>(
        &'a self,
        job_id: &'a str,
    ) -> BoxFuture<'a, Result<JobStatusResponse, McpError>> {
        Box::pin(async move {
            let guard = self.state.lock().expect("lock");
            if guard.fail_wait_and_cancel_at == Some(guard.submitted_count) {
                return Err(McpError::Internal("offline".into()));
            }
            guard
                .jobs
                .get(job_id)
                .cloned()
                .ok_or_else(|| McpError::InvalidParams(format!("unknown job `{job_id}`")))
        })
    }

    fn cancel_job<'a>(&'a self, job_id: &'a str) -> BoxFuture<'a, Result<(), McpError>> {
        Box::pin(async move {
            let mut guard = self.state.lock().expect("lock");
            if guard.fail_wait_and_cancel_at == Some(guard.submitted_count) {
                return Err(McpError::Internal("offline".into()));
            }
            let job = guard
                .jobs
                .get_mut(job_id)
                .ok_or_else(|| McpError::InvalidParams(format!("unknown job `{job_id}`")))?;
            job.state = JobState::Cancelled;
            for s in &mut job.shards {
                if !s.state.is_terminal() {
                    s.state = ShardState::Cancelled;
                }
            }
            Ok(())
        })
    }

    fn get_logs<'a>(
        &'a self,
        job_id: &'a str,
        cursor: Option<u64>,
    ) -> BoxFuture<'a, Result<LogsPageResponse, McpError>> {
        Box::pin(async move {
            let guard = self.state.lock().expect("lock");
            let frames = guard.logs.get(job_id).cloned().unwrap_or_default();
            let sliced: Vec<SealedLogFrameView> = frames
                .into_iter()
                .filter(|f| cursor.is_none_or(|c| f.cursor > c))
                .collect();
            Ok(LogsPageResponse {
                job_id: job_id.to_owned(),
                frames: sliced,
                next_cursor: None,
                has_more: false,
            })
        })
    }

    fn cas_transport(&self) -> Result<Arc<dyn CasTransport>, McpError> {
        Ok(Arc::new(FakeCas {
            state: self.state.clone(),
        }))
    }

    fn peer_key_resolver(&self) -> Result<Arc<dyn PeerKeyResolver>, McpError> {
        let guard = self.state.lock().expect("lock");
        Ok(Arc::new(StaticPeerResolver::new(
            guard.peer_signing_keys.clone(),
        )))
    }

    fn local_cache_status(&self) -> BoxFuture<'_, Result<CacheStatusView, McpError>> {
        Box::pin(async move {
            let guard = self.state.lock().expect("lock");
            Ok(guard.cache_status.clone().unwrap_or_default())
        })
    }
}

async fn send_stdio_line(writer: &mut tokio::io::DuplexStream, msg: &Value) {
    let mut line = serde_json::to_vec(msg).expect("serialize");
    line.push(b'\n');
    writer.write_all(&line).await.expect("write");
    writer.flush().await.expect("flush");
}

async fn read_stdio_line(reader: &mut BufReader<tokio::io::DuplexStream>) -> Value {
    let mut line = String::new();
    let n = tokio::time::timeout(Duration::from_secs(5), reader.read_line(&mut line))
        .await
        .expect("timeout")
        .expect("read");
    assert!(n > 0, "unexpected EOF from MCP stdio server");
    serde_json::from_str(&line).expect("json line")
}

#[tokio::test]
async fn stdio_lifecycle_plan_run_tasks_cancel_and_dag_validation() {
    let backend = Arc::new(FakeBackend::new());
    let (tx, rx) = mpsc::unbounded_channel();
    let server = Arc::new(McpServer::with_notifier(backend.clone(), tx));

    let (client_write, server_read) = tokio::io::duplex(64 * 1024);
    let (server_write, client_read) = tokio::io::duplex(64 * 1024);
    let srv_task = tokio::spawn(async move {
        serve_stdio(BufReader::new(server_read), server_write, server, rx).await
    });

    let mut cw = client_write;
    let mut cr = BufReader::new(client_read);

    // 1. initialize & notifications/initialized
    send_stdio_line(
        &mut cw,
        &json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": { "protocolVersion": "2025-11-25", "capabilities": {}, "clientInfo": { "name": "test" } }
        }),
    )
    .await;
    let init = read_stdio_line(&mut cr).await;
    assert_eq!(init["id"], 1);
    assert!(init["result"]["capabilities"]["tasks"].is_object());
    assert!(init["result"]["capabilities"]["tools"].is_object());

    send_stdio_line(
        &mut cw,
        &json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }),
    )
    .await;

    // 2. tools/list
    send_stdio_line(
        &mut cw,
        &json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list" }),
    )
    .await;
    let list = read_stdio_line(&mut cr).await;
    let tools = list["result"]["tools"].as_array().expect("tools array");
    let names: Vec<&str> = tools
        .iter()
        .map(|t| t["name"].as_str().expect("name"))
        .collect();
    for expected in [
        "compute_nodes",
        "compute_plan",
        "compute_run",
        "compute_fanout",
        "compute_dag",
        "compute_status",
        "compute_logs",
        "compute_artifacts",
        "compute_cancel",
    ] {
        assert!(names.contains(&expected), "missing tool {expected}");
    }

    // 3. compute_plan dry-run does NOT submit or upload anything.
    send_stdio_line(
        &mut cw,
        &json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "compute_plan",
                "arguments": {
                    "constraints": { "os": "linux", "min_ram_bytes": 4 * 1024 * 1024 }
                }
            }
        }),
    )
    .await;
    let plan = read_stdio_line(&mut cr).await;
    let plan_sc = &plan["result"]["structuredContent"];
    assert_eq!(plan_sc["dry_run"], true);
    assert_eq!(plan_sc["admissible"], true);
    assert_eq!(plan_sc["placements"][0]["selected_device_id"], "linux-srv");
    {
        let st = backend.state.lock().expect("lock");
        assert_eq!(st.submitted_count, 0);
        assert_eq!(st.cas_put_count, 0);
    }

    // 4. compute_dag rejects cyclic DAG BEFORE uploading any CAS chunk.
    send_stdio_line(
        &mut cw,
        &json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "compute_dag",
                "arguments": {
                    "shards": [
                        { "id": "a", "command": ["echo", "a"] },
                        { "id": "b", "command": ["echo", "b"] }
                    ],
                    "edges": [
                        { "parent_shard_id": "a", "child_shard_id": "b" },
                        { "parent_shard_id": "b", "child_shard_id": "a" }
                    ]
                }
            }
        }),
    )
    .await;
    let dag_err = read_stdio_line(&mut cr).await;
    assert_eq!(dag_err["error"]["code"], -32602);
    assert_eq!(backend.state.lock().expect("lock").cas_put_count, 0);

    // 4b. compute_fanout rejects duplicate shard ids BEFORE uploading any CAS chunk.
    send_stdio_line(
        &mut cw,
        &json!({
            "jsonrpc": "2.0",
            "id": 402,
            "method": "tools/call",
            "params": {
                "name": "compute_fanout",
                "arguments": {
                    "shards": [
                        { "id": "dup", "command": ["echo", "1"] },
                        { "id": "dup", "command": ["echo", "2"] }
                    ]
                }
            }
        }),
    )
    .await;
    let dup_err = read_stdio_line(&mut cr).await;
    assert_eq!(dup_err["error"]["code"], -32602);
    assert_eq!(backend.state.lock().expect("lock").cas_put_count, 0);

    // 5. compute_run emits notifications/progress and returns CreateTaskResult immediately.
    send_stdio_line(
        &mut cw,
        &json!({
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": {
                "name": "compute_run",
                "arguments": {
                    "command": ["cargo", "test"],
                    "constraints": { "os": "linux" }
                },
                "_meta": {
                    "io.modelcontextprotocol/tasks": { "ttl": 3600000 },
                    "progressToken": "prog-run-5"
                }
            }
        }),
    )
    .await;
    let first = read_stdio_line(&mut cr).await;
    let second = read_stdio_line(&mut cr).await;
    let (notif, run_resp) = if first.get("method").is_some() {
        (first, second)
    } else {
        (second, first)
    };
    assert_eq!(notif["method"], "notifications/progress");
    assert_eq!(notif["params"]["progressToken"], "prog-run-5");
    let task_id = run_resp["result"]["task"]["taskId"]
        .as_str()
        .expect("taskId")
        .to_owned();
    assert_eq!(run_resp["result"]["task"]["status"], "working");
    let mcp_submit_stats = &run_resp["result"]["structuredContent"]["sync_stats"]["submit"];
    assert_eq!(mcp_submit_stats["chunks_total"], 1);
    assert_eq!(mcp_submit_stats["chunks_missing"], 1);
    assert_eq!(mcp_submit_stats["chunks_skipped"], 0);
    assert!(
        mcp_submit_stats["bytes_uploaded"]
            .as_u64()
            .expect("bytes_uploaded")
            > 0
    );

    // 6. tasks/get and tasks/list work.
    send_stdio_line(
        &mut cw,
        &json!({
            "jsonrpc": "2.0",
            "id": 6,
            "method": "tasks/get",
            "params": { "taskId": task_id }
        }),
    )
    .await;
    let task_get = read_stdio_line(&mut cr).await;
    assert_eq!(task_get["result"]["status"], "working");

    send_stdio_line(
        &mut cw,
        &json!({ "jsonrpc": "2.0", "id": 7, "method": "tasks/list", "params": {} }),
    )
    .await;
    let task_list = read_stdio_line(&mut cr).await;
    assert_eq!(
        task_list["result"]["tasks"].as_array().expect("arr").len(),
        1
    );

    // 7. tasks/cancel cancels active task, and repeating tasks/cancel returns -32602!
    send_stdio_line(
        &mut cw,
        &json!({
            "jsonrpc": "2.0",
            "id": 8,
            "method": "tasks/cancel",
            "params": { "taskId": task_id }
        }),
    )
    .await;
    let cancelled = read_stdio_line(&mut cr).await;
    assert_eq!(cancelled["result"]["status"], "cancelled");

    send_stdio_line(
        &mut cw,
        &json!({
            "jsonrpc": "2.0",
            "id": 9,
            "method": "tasks/cancel",
            "params": { "taskId": task_id }
        }),
    )
    .await;
    let terminal_err = read_stdio_line(&mut cr).await;
    assert_eq!(terminal_err["error"]["code"], -32602);

    drop(cw);
    let _ = srv_task.await;
}

#[tokio::test]
async fn compute_logs_decrypts_and_strictly_caps_64_kib_and_400_lines() {
    let backend = Arc::new(FakeBackend::new());
    let server = Arc::new(McpServer::new(backend.clone()));

    // Submit a job via compute_run so JobKey is wrapped to laptop-1 and stored.
    let resp = server
        .handle_request(compute_mcp::JsonRpcRequest {
            jsonrpc: "2.0".into(),
            id: Some(json!(1)),
            method: "tools/call".into(),
            params: Some(json!({
                "name": "compute_run",
                "arguments": { "command": ["echo", "hi"] }
            })),
        })
        .await
        .expect("resp");
    let job_id = resp.result.expect("res")["task"]["taskId"]
        .as_str()
        .expect("id")
        .to_owned();
    let job_key = server.key_store().get(&job_id).await.expect("stored key");

    // Seed 500 encrypted log lines (should cap at 400 lines).
    {
        let mut guard = backend.state.lock().expect("lock");
        let mut frames = Vec::new();
        for seq in 1..=500u64 {
            let line = format!("line-{seq:04}\n");
            let sealed = job_key
                .seal_log_frame(&job_id, "shard-0", 1, seq, line.as_bytes())
                .expect("seal");
            frames.push(SealedLogFrameView {
                cursor: 1000 + seq,
                shard_id: "shard-0".into(),
                lease_id: 1,
                seq,
                sealed_frame_b64: B64.encode(sealed.to_bytes()),
            });
        }
        guard.logs.insert(job_id.clone(), frames);
    }

    // Also verify a fresh McpServer with an empty JobKeyStore unwraps the key from wrapped_keys!
    let fresh_server = Arc::new(McpServer::new(backend.clone()));
    let logs_resp = fresh_server
        .handle_request(compute_mcp::JsonRpcRequest {
            jsonrpc: "2.0".into(),
            id: Some(json!(2)),
            method: "tools/call".into(),
            params: Some(json!({
                "name": "compute_logs",
                "arguments": { "job_id": job_id }
            })),
        })
        .await
        .expect("logs resp");
    let sc = &logs_resp.result.expect("res")["structuredContent"];
    assert_eq!(sc["line_count"], 400);
    assert_eq!(sc["has_more"], true);
    assert_eq!(sc["next_cursor"], 1400);
    assert!(
        sc["byte_count"].as_u64().expect("bytes") <= 64 * 1024,
        "must stay <= 64 KiB"
    );
    assert!(
        sc["text"]
            .as_str()
            .expect("text")
            .starts_with("line-0001\n")
    );
    assert!(sc["text"].as_str().expect("text").ends_with("line-0400\n"));

    // Fetching page 2 with returned next_cursor resumes at seq 401 with zero skipped frames.
    let page2_resp = fresh_server
        .handle_request(compute_mcp::JsonRpcRequest {
            jsonrpc: "2.0".into(),
            id: Some(json!(202)),
            method: "tools/call".into(),
            params: Some(json!({
                "name": "compute_logs",
                "arguments": { "job_id": job_id, "cursor": sc["next_cursor"] }
            })),
        })
        .await
        .expect("logs page 2");
    let sc2 = &page2_resp.result.expect("res2")["structuredContent"];
    assert_eq!(sc2["line_count"], 100);
    assert_eq!(sc2["has_more"], false);
    assert!(
        sc2["text"]
            .as_str()
            .expect("text2")
            .starts_with("line-0401\n")
    );
    assert!(
        sc2["text"]
            .as_str()
            .expect("text2")
            .ends_with("line-0500\n")
    );

    // Seed huge lines totaling > 64 KiB across only 10 lines -> capped at <= 64 KiB.
    {
        let mut guard = backend.state.lock().expect("lock");
        let mut frames = Vec::new();
        for seq in 1..=10u64 {
            let line = format!("{}\n", "X".repeat(10_000));
            let sealed = job_key
                .seal_log_frame(&job_id, "shard-0", 2, seq, line.as_bytes())
                .expect("seal");
            frames.push(SealedLogFrameView {
                cursor: 2000 + seq,
                shard_id: "shard-0".into(),
                lease_id: 2,
                seq,
                sealed_frame_b64: B64.encode(sealed.to_bytes()),
            });
        }
        guard.logs.insert(job_id.clone(), frames);
    }
    let big_resp = fresh_server
        .handle_request(compute_mcp::JsonRpcRequest {
            jsonrpc: "2.0".into(),
            id: Some(json!(3)),
            method: "tools/call".into(),
            params: Some(json!({
                "name": "compute_logs",
                "arguments": { "job_id": job_id }
            })),
        })
        .await
        .expect("big logs");
    let big_sc = &big_resp.result.expect("res")["structuredContent"];
    let bytes = big_sc["byte_count"].as_u64().expect("bytes");
    assert!(bytes <= 64 * 1024 && bytes > 0);
    assert_eq!(big_sc["has_more"], true);
    let big_cursor = big_sc["next_cursor"].as_u64().expect("big next_cursor");
    assert_eq!(big_cursor, 2006);
    let big_page2 = fresh_server
        .handle_request(compute_mcp::JsonRpcRequest {
            jsonrpc: "2.0".into(),
            id: Some(json!(302)),
            method: "tools/call".into(),
            params: Some(json!({
                "name": "compute_logs",
                "arguments": { "job_id": job_id, "cursor": big_cursor }
            })),
        })
        .await
        .expect("big page 2");
    let big_sc2 = &big_page2.result.expect("res")["structuredContent"];
    assert_eq!(big_sc2["line_count"], 4);
    assert_eq!(big_sc2["has_more"], false);
}

#[tokio::test]
async fn compute_artifacts_downloads_verifies_and_rejects_path_traversal() {
    let backend = Arc::new(FakeBackend::new());
    let server = Arc::new(McpServer::new(backend.clone()));

    let resp = server
        .handle_request(compute_mcp::JsonRpcRequest {
            jsonrpc: "2.0".into(),
            id: Some(json!(1)),
            method: "tools/call".into(),
            params: Some(json!({
                "name": "compute_run",
                "arguments": { "command": ["echo", "build"] }
            })),
        })
        .await
        .expect("resp");
    let job_id = resp.result.expect("res")["task"]["taskId"]
        .as_str()
        .expect("id")
        .to_owned();
    let job_key = server.key_store().get(&job_id).await.expect("key");

    // Build and seal output artifacts in FakeCas.
    let artifact_bytes = b"compiled binary output";
    let (manifest, chunks) = build_merkle_manifest(
        &[ManifestInputFile {
            path: "dist/out.txt",
            executable: false,
            data: artifact_bytes,
        }],
        MAX_CHUNK_BYTES,
    )
    .expect("manifest");
    {
        let mut guard = backend.state.lock().expect("lock");
        for c in chunks {
            let sealed = job_key
                .seal_chunk("acct-1", &job_id, &c.data)
                .expect("seal");
            guard
                .cas
                .insert(c.digest.blake3_hex, sealed.payload.to_bytes());
        }
        let sealed_manifest = job_key
            .seal_manifest("acct-1", &job_id, &manifest)
            .expect("seal manifest");
        guard
            .cas
            .insert(manifest.root_blake3_hex.clone(), sealed_manifest.to_bytes());
        let job = guard.jobs.get_mut(&job_id).expect("job");
        job.state = JobState::Completed;
        job.shards[0].state = ShardState::Completed;
        job.shards[0].output_digest = Some(CasDigest {
            blake3_hex: manifest.root_blake3_hex.clone(),
            size_bytes: manifest.total_bytes,
        });
    }

    let out_dir = std::env::temp_dir().join(format!("orbyn-mcp-artifacts-{}", Uuid::new_v4()));
    let art_resp = server
        .handle_request(compute_mcp::JsonRpcRequest {
            jsonrpc: "2.0".into(),
            id: Some(json!(2)),
            method: "tools/call".into(),
            params: Some(json!({
                "name": "compute_artifacts",
                "arguments": {
                    "job_id": job_id,
                    "output_dir": out_dir.to_string_lossy(),
                }
            })),
        })
        .await
        .expect("artifacts");
    let sc = &art_resp.result.expect("res")["structuredContent"];
    assert_eq!(sc["files_written"], 1);
    assert_eq!(
        std::fs::read(out_dir.join("dist/out.txt")).expect("read artifact"),
        artifact_bytes
    );

    // tasks/get exposes both artifacts_manifest and per-shard shard_outputs.
    let task_get_resp = server
        .handle_request(compute_mcp::JsonRpcRequest {
            jsonrpc: "2.0".into(),
            id: Some(json!(20)),
            method: "tasks/get".into(),
            params: Some(json!({ "taskId": job_id })),
        })
        .await
        .expect("tasks/get");
    let task_res = task_get_resp.result.expect("task get res");
    assert!(task_res["artifacts_manifest"].is_string());
    let shard_outputs = task_res["shard_outputs"].as_array().expect("shard_outputs");
    assert_eq!(shard_outputs.len(), 1);
    assert_eq!(shard_outputs[0]["shard_id"], "shard-0");
    assert_eq!(
        shard_outputs[0]["output_digest"],
        task_res["artifacts_manifest"]
    );

    // Path traversal rejection via validate_relative_path and multi-shard shard_id check.
    assert!(validate_relative_path("../escape.txt").is_err());
    assert!(validate_relative_path("/abs/path").is_err());
    assert!(validate_relative_path("a\\b").is_err());

    {
        let mut guard = backend.state.lock().expect("lock");
        let job = guard.jobs.get_mut(&job_id).expect("job");
        job.shards.push(ShardStatusView {
            duration_ms: None,
            shard_id: "../evil-shard".into(),
            shard_index: 1,
            state: ShardState::Completed,
            output_digest: Some(CasDigest {
                blake3_hex: manifest.root_blake3_hex.clone(),
                size_bytes: manifest.total_bytes,
            }),
            ..ShardStatusView::default()
        });
    }
    let bad_art = server
        .handle_request(compute_mcp::JsonRpcRequest {
            jsonrpc: "2.0".into(),
            id: Some(json!(3)),
            method: "tools/call".into(),
            params: Some(json!({
                "name": "compute_artifacts",
                "arguments": {
                    "job_id": job_id,
                    "output_dir": out_dir.to_string_lossy(),
                }
            })),
        })
        .await
        .expect("bad artifacts");
    assert_eq!(bad_art.error.expect("traversal err").code, -32602);
    let _ = std::fs::remove_dir_all(&out_dir);
}

#[tokio::test]
async fn loopback_http_transport_refuses_non_loopback_and_serves_mcp() {
    use tower::ServiceExt as _;

    assert!(parse_loopback_addr("127.0.0.1:8787").is_ok());
    assert!(parse_loopback_addr("[::1]:8787").is_ok());
    assert!(parse_loopback_addr("0.0.0.0:8787").is_err());
    assert!(parse_loopback_addr("[::]:8787").is_err());
    assert!(validate_loopback_bind("192.168.1.50:8787".parse().expect("ip")).is_err());

    let backend = Arc::new(FakeBackend::new());
    let server = Arc::new(McpServer::new(backend));

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("addr");
    let app = compute_mcp::http_router(server.clone(), addr);

    // Missing Host header is rejected with 403 Forbidden.
    let missing_host_resp = app
        .clone()
        .oneshot(
            axum::http::Request::builder()
                .method("POST")
                .uri("/mcp")
                .header(axum::http::header::CONTENT_TYPE, "application/json")
                .body(axum::body::Body::from(
                    r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#,
                ))
                .expect("req"),
        )
        .await
        .expect("oneshot");
    assert_eq!(
        missing_host_resp.status(),
        axum::http::StatusCode::FORBIDDEN
    );

    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let client = reqwest::Client::new();
    let health = client
        .get(format!("http://{addr}/health"))
        .send()
        .await
        .expect("health");
    assert_eq!(health.status(), reqwest::StatusCode::OK);

    // DNS rebinding: mismatched Host header -> 403 Forbidden.
    let bad_host = client
        .post(format!("http://{addr}/mcp"))
        .header(reqwest::header::HOST, "evil.com")
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .body(r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#)
        .send()
        .await
        .expect("bad host");
    assert_eq!(bad_host.status(), reqwest::StatusCode::FORBIDDEN);

    // Browser CSRF: Origin header -> 403 Forbidden.
    let bad_origin = client
        .post(format!("http://{addr}/mcp"))
        .header(reqwest::header::ORIGIN, "https://evil.com")
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .body(r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#)
        .send()
        .await
        .expect("bad origin");
    assert_eq!(bad_origin.status(), reqwest::StatusCode::FORBIDDEN);

    // Wrong Content-Type -> 415 Unsupported Media Type.
    let bad_ct = client
        .post(format!("http://{addr}/mcp"))
        .header(reqwest::header::CONTENT_TYPE, "text/plain")
        .body(r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#)
        .send()
        .await
        .expect("bad ct");
    assert_eq!(bad_ct.status(), reqwest::StatusCode::UNSUPPORTED_MEDIA_TYPE);

    // Missing Content-Type -> 415 Unsupported Media Type.
    let missing_ct = client
        .post(format!("http://{addr}/mcp"))
        .body(r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#)
        .send()
        .await
        .expect("missing ct");
    assert_eq!(
        missing_ct.status(),
        reqwest::StatusCode::UNSUPPORTED_MEDIA_TYPE
    );

    let init = client
        .post(format!("http://{addr}/mcp"))
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {}
        }))
        .send()
        .await
        .expect("init");
    assert_eq!(init.status(), reqwest::StatusCode::OK);
    let init_json: Value = init.json().await.expect("json");
    assert_eq!(
        init_json["result"]["serverInfo"]["name"],
        "orbyn-compute-mcp"
    );

    let notif = client
        .post(format!("http://{addr}/mcp"))
        .json(&json!({
            "jsonrpc": "2.0",
            "method": "notifications/initialized"
        }))
        .send()
        .await
        .expect("notif");
    assert_eq!(notif.status(), reqwest::StatusCode::ACCEPTED);
}

#[tokio::test]
async fn forged_sender_signing_key_is_rejected_on_logs_and_artifacts() {
    let backend = Arc::new(FakeBackend::new());
    let server = Arc::new(McpServer::new(backend.clone()));

    let resp = server
        .handle_request(compute_mcp::JsonRpcRequest {
            jsonrpc: "2.0".into(),
            id: Some(json!(1)),
            method: "tools/call".into(),
            params: Some(json!({
                "name": "compute_run",
                "arguments": { "command": ["echo", "secret"] }
            })),
        })
        .await
        .expect("resp");
    let job_id = resp.result.expect("res")["task"]["taskId"]
        .as_str()
        .expect("id")
        .to_owned();

    // Simulate a compromised Hub replacing the wrapped_keys envelope with one signed by an attacker key.
    let attacker_keys = DeviceKeys::generate().expect("attacker keys");
    let forged_job_key = JobKey::generate().expect("forged job key");
    let forged_wrap = wrap_job_key(
        &attacker_keys,
        &backend.keys.public(),
        CONTEXT_WRAP_V1,
        job_id.as_bytes(),
        &forged_job_key,
    )
    .expect("forged wrap");
    let forged_envelope = WrappedKeyEnvelope {
        device_id: backend.identity.device_id.clone(),
        ephemeral_public: B64.encode(forged_wrap.ephemeral),
        ciphertext: B64.encode(forged_wrap.sealed.to_bytes()),
        sender_signing_key: B64.encode(attacker_keys.public().signing),
        signature: B64.encode(forged_wrap.signature),
    };
    let sealed_log = forged_job_key
        .seal_log_frame(&job_id, "shard-0", 1, 1, b"forged\n")
        .expect("seal");
    {
        let mut guard = backend.state.lock().expect("lock");
        guard.logs.insert(
            job_id.clone(),
            vec![SealedLogFrameView {
                cursor: 3001,
                shard_id: "shard-0".into(),
                lease_id: 1,
                seq: 1,
                sealed_frame_b64: B64.encode(sealed_log.to_bytes()),
            }],
        );
        let job = guard.jobs.get_mut(&job_id).expect("job");
        job.state = JobState::Completed;
        job.wrapped_keys = vec![forged_envelope];
        job.shards[0].state = ShardState::Completed;
        job.shards[0].output_digest = Some(CasDigest {
            blake3_hex: "a".repeat(64),
            size_bytes: 12,
        });
    }

    // Fresh MCP server (empty JobKeyStore) must verify sender_signing_key against pinned submitter key.
    let fresh_server = Arc::new(McpServer::new(backend.clone()));
    let logs_err = fresh_server
        .handle_request(compute_mcp::JsonRpcRequest {
            jsonrpc: "2.0".into(),
            id: Some(json!(2)),
            method: "tools/call".into(),
            params: Some(json!({
                "name": "compute_logs",
                "arguments": { "job_id": job_id }
            })),
        })
        .await
        .expect("logs response");
    assert!(
        logs_err.error.is_some(),
        "forged sender_signing_key must be rejected on compute_logs"
    );

    let out_dir = std::env::temp_dir().join(format!("orbyn-forged-art-{}", Uuid::new_v4()));
    let art_err = fresh_server
        .handle_request(compute_mcp::JsonRpcRequest {
            jsonrpc: "2.0".into(),
            id: Some(json!(3)),
            method: "tools/call".into(),
            params: Some(json!({
                "name": "compute_artifacts",
                "arguments": {
                    "job_id": job_id,
                    "output_dir": out_dir.to_string_lossy(),
                }
            })),
        })
        .await
        .expect("artifacts response");
    assert!(
        art_err.error.is_some(),
        "forged sender_signing_key must be rejected on compute_artifacts"
    );
    let _ = std::fs::remove_dir_all(&out_dir);
}

#[tokio::test]
async fn mcp_action_cache_hashing_and_cached_artifacts_work() {
    let backend = Arc::new(FakeBackend::new());
    let server = Arc::new(McpServer::new(backend.clone()));

    let run_resp = server
        .handle_request(compute_mcp::JsonRpcRequest {
            jsonrpc: "2.0".into(),
            id: Some(json!(1)),
            method: "tools/call".into(),
            params: Some(json!({
                "name": "compute_run",
                "arguments": {
                    "command": ["echo", "cached"],
                    "use_action_cache": true
                }
            })),
        })
        .await
        .expect("run");
    let run_job_id = run_resp.result.expect("run res")["task"]["taskId"]
        .as_str()
        .expect("id")
        .to_owned();

    let fanout_resp = server
        .handle_request(compute_mcp::JsonRpcRequest {
            jsonrpc: "2.0".into(),
            id: Some(json!(2)),
            method: "tools/call".into(),
            params: Some(json!({
                "name": "compute_fanout",
                "arguments": {
                    "use_action_cache": true,
                    "shards": [
                        { "id": "s1", "command": ["echo", "one"] },
                        { "id": "s2", "command": ["echo", "two"], "use_action_cache": false }
                    ]
                }
            })),
        })
        .await
        .expect("fanout");
    let fanout_job_id = fanout_resp.result.expect("fanout res")["task"]["taskId"]
        .as_str()
        .expect("id")
        .to_owned();

    let dag_1_resp = server
        .handle_request(compute_mcp::JsonRpcRequest {
            jsonrpc: "2.0".into(),
            id: Some(json!(3)),
            method: "tools/call".into(),
            params: Some(json!({
                "name": "compute_dag",
                "arguments": {
                    "use_action_cache": true,
                    "shards": [
                        { "id": "A", "command": ["sh", "-c", "echo v1"] },
                        { "id": "B", "command": ["sh", "-c", "echo b"] },
                        { "id": "I", "command": ["sh", "-c", "echo indep"] }
                    ],
                    "edges": [
                        { "parent_shard_id": "A", "child_shard_id": "B" }
                    ]
                }
            })),
        })
        .await
        .expect("dag1");
    let dag_1_id = dag_1_resp.result.expect("dag1 res")["task"]["taskId"]
        .as_str()
        .expect("id")
        .to_owned();

    let dag_2_resp = server
        .handle_request(compute_mcp::JsonRpcRequest {
            jsonrpc: "2.0".into(),
            id: Some(json!(4)),
            method: "tools/call".into(),
            params: Some(json!({
                "name": "compute_dag",
                "arguments": {
                    "use_action_cache": true,
                    "shards": [
                        { "id": "A", "command": ["sh", "-c", "echo v2"] },
                        { "id": "B", "command": ["sh", "-c", "echo b"] },
                        { "id": "I", "command": ["sh", "-c", "echo indep"] }
                    ],
                    "edges": [
                        { "parent_shard_id": "A", "child_shard_id": "B" }
                    ]
                }
            })),
        })
        .await
        .expect("dag2");
    let dag_2_id = dag_2_resp.result.expect("dag2 res")["task"]["taskId"]
        .as_str()
        .expect("id")
        .to_owned();

    {
        let guard = backend.state.lock().expect("lock");
        let run_req = &guard.submitted_reqs[&run_job_id];
        assert!(run_req.job.shards[0].use_action_cache);
        assert_eq!(run_req.job.shards[0].action_key_hash.len(), 64);

        let fanout_req = &guard.submitted_reqs[&fanout_job_id];
        assert!(fanout_req.job.shards[0].use_action_cache);
        assert_eq!(fanout_req.job.shards[0].action_key_hash.len(), 64);
        assert!(!fanout_req.job.shards[1].use_action_cache);
        assert!(fanout_req.job.shards[1].action_key_hash.is_empty());

        let d1 = &guard.submitted_reqs[&dag_1_id].job.shards;
        let d2 = &guard.submitted_reqs[&dag_2_id].job.shards;
        let hash = |shards: &[compute_contracts::ShardSpec], id: &str| {
            shards
                .iter()
                .find(|s| s.shard_id == id)
                .expect("shard")
                .action_key_hash
                .clone()
        };
        assert_ne!(hash(d1, "A"), hash(d2, "A"));
        assert_ne!(hash(d1, "B"), hash(d2, "B"));
        assert_eq!(hash(d1, "I"), hash(d2, "I"));
    }

    // Verify compute_artifacts decrypts a cache-hit shard produced by another trusted device.
    let peer_keys = DeviceKeys::generate().expect("peer keys");
    let peer_device_id = "peer-submitter".to_owned();
    let source_job_id = "job-cached-origin".to_owned();
    let old_job_key = JobKey::generate().expect("old job key");
    let artifact_bytes = b"cached-mcp-output-bytes";
    let (manifest, plain_chunks) = build_merkle_manifest(
        &[ManifestInputFile {
            path: "out.bin",
            executable: false,
            data: artifact_bytes,
        }],
        MAX_CHUNK_BYTES,
    )
    .expect("manifest");
    let sealed_manifest = old_job_key
        .seal_manifest(&backend.identity.account_id, &source_job_id, &manifest)
        .expect("seal manifest");
    let wrapped = wrap_job_key(
        &peer_keys,
        &backend.keys.public(),
        CONTEXT_WRAP_V1,
        source_job_id.as_bytes(),
        &old_job_key,
    )
    .expect("wrap");
    let cached_env = WrappedKeyEnvelope {
        device_id: backend.identity.device_id.clone(),
        ephemeral_public: B64.encode(wrapped.ephemeral),
        ciphertext: B64.encode(wrapped.sealed.to_bytes()),
        sender_signing_key: B64.encode(peer_keys.public().signing),
        signature: B64.encode(wrapped.signature),
    };

    let target_job_id = "job-cache-consumer".to_owned();
    let new_job_key = JobKey::generate().expect("new job key");
    {
        let mut guard = backend.state.lock().expect("lock");
        guard
            .peer_signing_keys
            .insert(peer_device_id.clone(), peer_keys.public().signing);
        guard
            .cas
            .insert(manifest.root_blake3_hex.clone(), sealed_manifest.to_bytes());
        for chunk in &plain_chunks {
            let sealed_chunk = old_job_key
                .seal_chunk(&backend.identity.account_id, &source_job_id, &chunk.data)
                .expect("seal chunk");
            guard.cas.insert(
                chunk.digest.blake3_hex.clone(),
                sealed_chunk.payload.to_bytes(),
            );
        }
        guard.jobs.insert(
            target_job_id.clone(),
            JobStatusResponse {
                job_id: target_job_id.clone(),
                submitter_device_id: backend.identity.device_id.clone(),
                state: JobState::Completed,
                kind: compute_contracts::JobKind::Single,
                priority: compute_contracts::JobPriority::Interactive,
                retry_policy: compute_contracts::RetryPolicy::Idempotent,
                failure_policy: compute_contracts::FailurePolicy::FailFast,
                manifest_digest: Some(CasDigest {
                    blake3_hex: "b".repeat(64),
                    size_bytes: 1,
                }),
                sealed_manifest: String::new(),
                manifest: None,
                wrapped_keys: vec![],
                shards: vec![ShardStatusView {
                    duration_ms: None,
                    shard_id: "shard-0".into(),
                    shard_index: 0,
                    state: ShardState::Completed,
                    cache_hit: true,
                    cached_from_job_id: Some(source_job_id),
                    cached_submitter_device_id: Some(peer_device_id),
                    cached_wrapped_keys: vec![cached_env],
                    output_digest: Some(CasDigest {
                        blake3_hex: manifest.root_blake3_hex.clone(),
                        size_bytes: manifest.total_bytes,
                    }),
                    ..ShardStatusView::default()
                }],
                created_at: "2026-12-06T00:00:00Z".into(),
                completed_at: Some("2026-12-06T00:00:01Z".into()),
            },
        );
    }

    let fresh_server = Arc::new(McpServer::new(backend.clone()));
    // Pre-seed the outer job key so resolve_job_key succeeds while shard-0 exercises cached_from_job_id unwrap.
    // Call via compute_artifacts using JobKeyStore helper on fresh server? Let's attach an outer wrapped_key too:
    {
        let outer_wrap = wrap_job_key(
            &backend.keys,
            &backend.keys.public(),
            CONTEXT_WRAP_V1,
            target_job_id.as_bytes(),
            &new_job_key,
        )
        .expect("outer wrap");
        let mut guard = backend.state.lock().expect("lock");
        let j = guard.jobs.get_mut(&target_job_id).expect("job");
        j.wrapped_keys.push(WrappedKeyEnvelope {
            device_id: backend.identity.device_id.clone(),
            ephemeral_public: B64.encode(outer_wrap.ephemeral),
            ciphertext: B64.encode(outer_wrap.sealed.to_bytes()),
            sender_signing_key: B64.encode(backend.keys.public().signing),
            signature: B64.encode(outer_wrap.signature),
        });
    }

    let out_dir = std::env::temp_dir().join(format!("orbyn-cached-art-{}", Uuid::new_v4()));
    let art_resp = fresh_server
        .handle_request(compute_mcp::JsonRpcRequest {
            jsonrpc: "2.0".into(),
            id: Some(json!(5)),
            method: "tools/call".into(),
            params: Some(json!({
                "name": "compute_artifacts",
                "arguments": {
                    "job_id": target_job_id,
                    "output_dir": out_dir.to_string_lossy(),
                }
            })),
        })
        .await
        .expect("cached artifacts");
    assert!(
        art_resp.error.is_none(),
        "unexpected err: {:?}",
        art_resp.error
    );
    let sc = &art_resp.result.expect("res")["structuredContent"];
    assert_eq!(sc["files_written"], 1);
    assert_eq!(
        std::fs::read(out_dir.join("out.bin")).expect("read"),
        artifact_bytes
    );
    let _ = std::fs::remove_dir_all(&out_dir);
}

#[tokio::test]
async fn mcp_exposes_and_runs_compute_affected_tests_and_compute_bisect() {
    let backend = Arc::new(FakeBackend::new());
    let server = McpServer::new(backend.clone());

    // 1. tools/list advertises both new tools.
    let list_resp = server
        .handle_request(compute_mcp::JsonRpcRequest {
            jsonrpc: "2.0".into(),
            id: Some(json!(1)),
            method: "tools/list".into(),
            params: None,
        })
        .await
        .expect("tools/list");
    let tools = list_resp.result.expect("res")["tools"]
        .as_array()
        .expect("tools array")
        .clone();
    let names: Vec<&str> = tools.iter().filter_map(|t| t["name"].as_str()).collect();
    assert!(names.contains(&"compute_affected_tests"));
    assert!(names.contains(&"compute_bisect"));

    // Create a temporary git repo with 3 commits and a modified crate.
    let repo = std::env::temp_dir().join(format!("orbyn-mcp-phase5-{}", Uuid::new_v4()));
    std::fs::create_dir_all(repo.join("crates/demo/src")).expect("mkdir");
    std::fs::write(
        repo.join("crates/demo/Cargo.toml"),
        "[package]\nname = \"demo\"\nversion = \"0.1.0\"\n",
    )
    .expect("write cargo");
    std::fs::write(
        repo.join("crates/demo/src/lib.rs"),
        "pub fn v() -> i32 { 0 }\n",
    )
    .expect("lib");

    let git = |args: &[&str]| -> String {
        let out = std::process::Command::new("git")
            .arg("-C")
            .arg(&repo)
            .args(args)
            .output()
            .expect("git");
        assert!(out.status.success(), "git {args:?} failed");
        String::from_utf8_lossy(&out.stdout).trim().to_owned()
    };
    git(&["init", "-b", "main"]);
    git(&["config", "user.email", "test@orbyn.dev"]);
    git(&["config", "user.name", "Test"]);
    git(&["add", "."]);
    git(&["commit", "-m", "initial good"]);
    let good_sha = git(&["rev-parse", "HEAD"]);

    git(&["checkout", "-b", "feat/check"]);
    std::fs::write(
        repo.join("crates/demo/src/lib.rs"),
        "pub fn v() -> i32 { 1 }\n",
    )
    .expect("lib1");
    git(&["add", "."]);
    git(&["commit", "-m", "commit 1"]);
    std::fs::write(
        repo.join("crates/demo/src/lib.rs"),
        "pub fn v() -> i32 { 2 }\n",
    )
    .expect("lib2");
    git(&["add", "."]);
    git(&["commit", "-m", "commit 2"]);
    let bad_sha = git(&["rev-parse", "HEAD"]);

    // 2. compute_affected_tests (dry_run)
    let aff_dry = server
        .handle_request(compute_mcp::JsonRpcRequest {
            jsonrpc: "2.0".into(),
            id: Some(json!(2)),
            method: "tools/call".into(),
            params: Some(json!({
                "name": "compute_affected_tests",
                "arguments": {
                    "sync_root": repo.to_string_lossy(),
                    "base_ref": "main",
                    "dry_run": true,
                    "include_clippy": true
                }
            })),
        })
        .await
        .expect("affected dry_run");
    assert!(aff_dry.error.is_none(), "err: {:?}", aff_dry.error);
    let sc_dry = &aff_dry.result.expect("res")["structuredContent"];
    assert_eq!(sc_dry["status"], "dry_run");
    assert_eq!(sc_dry["fallback_full_suite"], false);
    assert_eq!(
        sc_dry["affected_targets"]
            .as_array()
            .expect("targets")
            .len(),
        2
    );

    // 3. compute_affected_tests (non-blocking submit)
    let aff_sub = server
        .handle_request(compute_mcp::JsonRpcRequest {
            jsonrpc: "2.0".into(),
            id: Some(json!(3)),
            method: "tools/call".into(),
            params: Some(json!({
                "name": "compute_affected_tests",
                "arguments": {
                    "sync_root": repo.to_string_lossy(),
                    "base_ref": "main",
                    "dry_run": false
                }
            })),
        })
        .await
        .expect("affected submit");
    assert!(aff_sub.error.is_none(), "err: {:?}", aff_sub.error);
    let sc_sub = &aff_sub.result.expect("res")["structuredContent"];
    assert_eq!(sc_sub["status"], "submitted");
    assert!(sc_sub["job_id"].as_str().is_some());

    // 4. compute_bisect (dry_run)
    let bis_dry = server
        .handle_request(compute_mcp::JsonRpcRequest {
            jsonrpc: "2.0".into(),
            id: Some(json!(4)),
            method: "tools/call".into(),
            params: Some(json!({
                "name": "compute_bisect",
                "arguments": {
                    "sync_root": repo.to_string_lossy(),
                    "good_rev": good_sha,
                    "bad_rev": bad_sha,
                    "command": ["cargo", "test"],
                    "max_parallel": 4,
                    "dry_run": true
                }
            })),
        })
        .await
        .expect("bisect dry_run");
    assert!(bis_dry.error.is_none(), "err: {:?}", bis_dry.error);
    let sc_bis = &bis_dry.result.expect("res")["structuredContent"];
    assert_eq!(sc_bis["status"], "dry_run");
    assert_eq!(sc_bis["commits_total"], 2);
    assert_eq!(sc_bis["suggested_revert_cmd"], Value::Null);

    // 5. Invalid-input rejections return JSON-RPC -32602 (InvalidParams).
    for bad_call in [
        json!({
            "name": "compute_affected_tests",
            "arguments": {
                "sync_root": repo.to_string_lossy(),
                "base_ref": "--exec=evil",
                "dry_run": true
            }
        }),
        json!({
            "name": "compute_affected_tests",
            "arguments": {
                "sync_root": repo.to_string_lossy(),
                "image": "--privileged",
                "dry_run": true
            }
        }),
        json!({
            "name": "compute_bisect",
            "arguments": {
                "sync_root": repo.to_string_lossy(),
                "good_rev": good_sha,
                "bad_rev": bad_sha,
                "command": ["cargo", "test"],
                "max_parallel": 99,
                "dry_run": true
            }
        }),
        json!({
            "name": "compute_bisect",
            "arguments": {
                "sync_root": repo.to_string_lossy(),
                "good_rev": good_sha,
                "bad_rev": bad_sha,
                "command": ["cargo", "test"],
                "timeout_secs": 1,
                "dry_run": true
            }
        }),
    ] {
        let resp = server
            .handle_request(compute_mcp::JsonRpcRequest {
                jsonrpc: "2.0".into(),
                id: Some(json!(5)),
                method: "tools/call".into(),
                params: Some(bad_call),
            })
            .await
            .expect("invalid params response");
        assert_eq!(
            resp.error.as_ref().map(|e| e.code),
            Some(-32602),
            "expected -32602 InvalidParams, got {:?}",
            resp.error
        );
    }

    // 6. Non-dry-run compute_bisect isolates exact first bad commit and emits advisory revert cmd.
    let c1_sha = git(&["rev-parse", "HEAD~1"]);
    {
        let mut guard = backend.state.lock().expect("lock");
        guard.bisect_outcomes.insert(
            format!("bisect-{}", &c1_sha[..8]),
            (JobState::Completed, Some(0)),
        );
        guard.bisect_outcomes.insert(
            format!("bisect-{}", &bad_sha[..8]),
            (JobState::Failed, Some(1)),
        );
    }
    let bis_live = server
        .handle_request(compute_mcp::JsonRpcRequest {
            jsonrpc: "2.0".into(),
            id: Some(json!(6)),
            method: "tools/call".into(),
            params: Some(json!({
                "name": "compute_bisect",
                "arguments": {
                    "sync_root": repo.to_string_lossy(),
                    "good_rev": good_sha,
                    "bad_rev": bad_sha,
                    "command": ["cargo", "test"],
                    "max_parallel": 2,
                    "retries": 0,
                    "dry_run": false
                },
                "_meta": { "progressToken": "bisect-tok-1" }
            })),
        })
        .await
        .expect("bisect live");
    assert!(bis_live.error.is_none(), "err: {:?}", bis_live.error);
    let sc_live = &bis_live.result.expect("res")["structuredContent"];
    assert_eq!(sc_live["status"], "found");
    assert_eq!(sc_live["first_bad_commit"]["sha"], bad_sha);
    assert_eq!(sc_live["first_bad_commit"]["subject"], "commit 2");
    assert_eq!(
        sc_live["suggested_revert_cmd"],
        format!("git revert --no-edit {bad_sha}")
    );

    let _ = std::fs::remove_dir_all(&repo);
}

#[tokio::test]
async fn compute_telemetry_summary_detects_cache_tier_regression_and_bounds_window() {
    use chrono::{Duration as ChronoDuration, Utc};

    let backend = Arc::new(FakeBackend::new());
    let now = Utc::now();

    {
        let mut guard = backend.state.lock().expect("lock");
        // Seed healthy node + degraded node experiencing LAN circuit opens and elevated errors.
        guard.nodes[0].name = "mac-studio".into();
        guard.nodes[0].capabilities.cpu_usage_percent = Some(28);
        guard.nodes[0].capabilities.memory_used_bytes = Some(16 * GIB);
        guard.nodes[0].capabilities.active_lease_count = Some(2);
        guard.nodes[0].capabilities.cache_tier_stats = Some(CacheTierStats {
            local_hits: 180,
            lan_hits: 15,
            hub_fetches: 5,
            lan_failures: 0,
            lan_circuit_opens: 0,
            bytes_local: 900 * 1024 * 1024,
            bytes_lan: 64 * 1024 * 1024,
            bytes_hub: 12 * 1024 * 1024,
        });

        let mut degraded = guard.nodes[0].clone();
        degraded.device_id = "linux-lan-degraded".into();
        degraded.name = "linux-worker-02".into();
        degraded.capabilities.cpu_usage_percent = Some(72);
        degraded.capabilities.memory_used_bytes = Some(24 * GIB);
        degraded.capabilities.active_lease_count = Some(1);
        degraded.capabilities.cache_tier_stats = Some(CacheTierStats {
            local_hits: 10,
            lan_hits: 2,
            hub_fetches: 18,
            lan_failures: 7,
            lan_circuit_opens: 3,
            bytes_local: 40 * 1024 * 1024,
            bytes_lan: 4 * 1024 * 1024,
            bytes_hub: 140 * 1024 * 1024,
        });
        guard.nodes.push(degraded);

        guard.queue_status = Some(QueueStatusResponse {
            paused: false,
            max_queued_jobs: 64,
            queued_jobs: 2,
            queued_shards: 3,
            running_shards: 3,
            active_nodes: 2,
            total_node_slots: 16,
            used_node_slots: 3,
        });

        guard.job_summaries = vec![
            JobSummaryView {
                job_id: "job-q-old".into(),
                state: JobState::Queued,
                kind: compute_contracts::JobKind::Fanout,
                priority: JobPriority::Interactive,
                shard_count: 4,
                completed_shards: 0,
                failed_shards: 0,
                created_at: (now - ChronoDuration::seconds(45)).to_rfc3339(),
                completed_at: None,
            },
            JobSummaryView {
                job_id: "job-q-new".into(),
                state: JobState::WaitingForNode,
                kind: compute_contracts::JobKind::Single,
                priority: JobPriority::Batch,
                shard_count: 1,
                completed_shards: 0,
                failed_shards: 0,
                created_at: (now - ChronoDuration::seconds(10)).to_rfc3339(),
                completed_at: None,
            },
            JobSummaryView {
                job_id: "job-fail-recent".into(),
                state: JobState::Failed,
                kind: compute_contracts::JobKind::Single,
                priority: JobPriority::Batch,
                shard_count: 1,
                completed_shards: 0,
                failed_shards: 1,
                created_at: (now - ChronoDuration::seconds(150)).to_rfc3339(),
                completed_at: Some((now - ChronoDuration::seconds(60)).to_rfc3339()),
            },
            JobSummaryView {
                job_id: "job-timeout-recent".into(),
                state: JobState::TimedOut,
                kind: compute_contracts::JobKind::Single,
                priority: JobPriority::Batch,
                shard_count: 1,
                completed_shards: 0,
                failed_shards: 1,
                created_at: (now - ChronoDuration::seconds(200)).to_rfc3339(),
                completed_at: Some((now - ChronoDuration::seconds(120)).to_rfc3339()),
            },
            JobSummaryView {
                job_id: "job-fail-stale".into(),
                state: JobState::Failed,
                kind: compute_contracts::JobKind::Single,
                priority: JobPriority::Background,
                shard_count: 1,
                completed_shards: 0,
                failed_shards: 1,
                created_at: (now - ChronoDuration::seconds(3600)).to_rfc3339(),
                completed_at: Some((now - ChronoDuration::seconds(3500)).to_rfc3339()),
            },
        ];
    }

    let server = McpServer::new(backend);

    // 1. tools/list includes read-only compute_telemetry_summary.
    let list_resp = server
        .handle_request(compute_mcp::JsonRpcRequest {
            jsonrpc: "2.0".into(),
            id: Some(json!(1)),
            method: "tools/list".into(),
            params: None,
        })
        .await
        .expect("tools/list");
    let tools = list_resp.result.expect("result")["tools"]
        .as_array()
        .expect("tools array")
        .clone();
    assert!(
        tools
            .iter()
            .any(|t| t["name"] == "compute_telemetry_summary")
    );

    // 2. Out-of-bounds window_secs and unknown fields return -32602.
    for bad_args in [
        json!({ "window_secs": 9 }),
        json!({ "window_secs": 86_401 }),
        json!({ "extra_field": true }),
    ] {
        let bad_resp = server
            .handle_request(compute_mcp::JsonRpcRequest {
                jsonrpc: "2.0".into(),
                id: Some(json!(2)),
                method: "tools/call".into(),
                params: Some(json!({
                    "name": "compute_telemetry_summary",
                    "arguments": bad_args
                })),
            })
            .await
            .expect("bad window response");
        assert_eq!(
            bad_resp.error.as_ref().map(|e| e.code),
            Some(-32602),
            "expected -32602 for {bad_args}"
        );
    }

    // 3. Default window (300s) returns full Eng 2 summary, detects degraded LAN tier, and excludes stale failure.
    let ok_resp = server
        .handle_request(compute_mcp::JsonRpcRequest {
            jsonrpc: "2.0".into(),
            id: Some(json!(3)),
            method: "tools/call".into(),
            params: Some(json!({
                "name": "compute_telemetry_summary",
                "arguments": {}
            })),
        })
        .await
        .expect("telemetry ok");
    assert!(ok_resp.error.is_none(), "err: {:?}", ok_resp.error);
    let sc = &ok_resp.result.expect("res")["structuredContent"];
    assert!(sc["generated_at"].as_str().is_some_and(|s| s.contains('T')));
    assert_eq!(sc["window_secs"], 300);
    assert_eq!(sc["queue_depth"], 2);
    assert!(sc["oldest_queued_secs"].as_u64().unwrap_or(0) >= 44);
    assert!(sc["queue_wait_p95_ms"].as_u64().unwrap_or(0) >= 44_000);
    assert_eq!(sc["active_leases"], 3);

    assert_eq!(sc["cache_tiers"]["local_hits"], 190);
    assert_eq!(sc["cache_tiers"]["lan_hits"], 17);
    assert_eq!(sc["cache_tiers"]["hub_fetches"], 23);
    assert_eq!(sc["cache_tiers"]["misses"], 23);
    assert_eq!(sc["cache_tiers"]["errors"], 7);
    assert_eq!(sc["cache_tiers"]["lan_circuit_open_count"], 3);
    assert_eq!(sc["cache_tiers"]["bytes_local"], 940 * 1024 * 1024);
    assert_eq!(sc["cache_tiers"]["bytes_lan"], 68 * 1024 * 1024);
    assert_eq!(sc["cache_tiers"]["bytes_hub"], 152 * 1024 * 1024);

    let nodes = sc["nodes"].as_array().expect("nodes array");
    assert_eq!(nodes.len(), 2);
    let degraded_node = nodes
        .iter()
        .find(|n| n["node_id"] == "linux-lan-degraded")
        .expect("degraded node");
    assert_eq!(degraded_node["display_name"], "linux-worker-02");
    assert_eq!(degraded_node["cpu_pct"], 72.0);
    assert_eq!(degraded_node["ram_pct"], 75.0);
    assert!(
        degraded_node["cache_hit_rate_lan"].as_f64().unwrap_or(1.0) < 0.1,
        "expected degraded LAN hit rate, got {}",
        degraded_node["cache_hit_rate_lan"]
    );

    let failures = sc["recent_failures"].as_array().expect("recent_failures");
    let failure_ids: Vec<&str> = failures
        .iter()
        .filter_map(|f| f["job_id"].as_str())
        .collect();
    assert_eq!(failure_ids, vec!["job-fail-recent", "job-timeout-recent"]);
    assert_eq!(failures[0]["category"], "shard_failed");
    assert_eq!(failures[1]["category"], "timed_out");
    assert!(!failure_ids.contains(&"job-fail-stale"));
}

fn decrypt_v2_shard_command(
    backend: &FakeBackend,
    job_id: &str,
    job_key: &JobKey,
    shard_id: &str,
) -> EncryptedShardCommand {
    let guard = backend.state.lock().expect("lock");
    let req = &guard.submitted_reqs[job_id];
    let root_digest = &req.manifest.as_ref().expect("v2 manifest ref").root_tree;
    let sealed_root =
        SealedPayload::from_bytes(&guard.cas[&root_digest.blake3_hex]).expect("sealed root");
    let (root_tree, _) = job_key
        .open_tree(
            &backend.identity.account_id,
            job_id,
            root_digest,
            &sealed_root,
        )
        .expect("open root tree");

    let orbyn_digest = root_tree
        .entries
        .iter()
        .find(|e| e.name == ".orbyn" && e.kind == TreeEntryKind::Dir)
        .and_then(|e| e.tree.as_ref())
        .expect(".orbyn dir");
    let sealed_orbyn =
        SealedPayload::from_bytes(&guard.cas[&orbyn_digest.blake3_hex]).expect("orbyn");
    let (orbyn_tree, _) = job_key
        .open_tree(
            &backend.identity.account_id,
            job_id,
            orbyn_digest,
            &sealed_orbyn,
        )
        .expect("open orbyn");

    let shards_digest = orbyn_tree
        .entries
        .iter()
        .find(|e| e.name == "shards" && e.kind == TreeEntryKind::Dir)
        .and_then(|e| e.tree.as_ref())
        .expect("shards dir");
    let sealed_shards =
        SealedPayload::from_bytes(&guard.cas[&shards_digest.blake3_hex]).expect("shards");
    let (shards_tree, _) = job_key
        .open_tree(
            &backend.identity.account_id,
            job_id,
            shards_digest,
            &sealed_shards,
        )
        .expect("open shards");

    let cmd_file = shards_tree
        .entries
        .iter()
        .find(|e| e.name == format!("{shard_id}.json"))
        .expect("shard cmd entry");
    let mut plain = Vec::new();
    for chunk_ref in &cmd_file.chunks {
        let sealed_chunk =
            SealedPayload::from_bytes(&guard.cas[&chunk_ref.blake3_hex]).expect("cmd chunk");
        let bytes = job_key
            .open_chunk(
                &backend.identity.account_id,
                job_id,
                &chunk_ref.blake3_hex,
                &sealed_chunk,
            )
            .expect("open cmd chunk");
        plain.extend_from_slice(&bytes);
    }
    serde_json::from_slice(&plain).expect("parse EncryptedShardCommand")
}

#[tokio::test]
async fn mcp_stage3_presets_cache_status_sharded_run_and_affected_options() {
    let backend = Arc::new(FakeBackend::new());
    {
        let mut guard = backend.state.lock().expect("lock");
        guard.cache_status = Some(CacheStatusView {
            data_dir: "/tmp/orbyn-cache".into(),
            used_bytes: 2048,
            max_storage_bytes: 1024 * 1024,
            host_free_bytes: 512 * 1024,
            min_free_disk_bytes: 128 * 1024,
            blob_count: 5,
            disk_pressure: false,
            warm_cache_bytes: 4096,
            warm_cache_entries: 3,
            warm_cache_pinned: 1,
        });
    }
    let server = McpServer::new(backend.clone());

    // 1. tools/list advertises compute_presets and compute_cache_status.
    let list_resp = server
        .handle_request(compute_mcp::JsonRpcRequest {
            jsonrpc: "2.0".into(),
            id: Some(json!(1)),
            method: "tools/list".into(),
            params: None,
        })
        .await
        .expect("tools/list");
    let tools = list_resp.result.expect("res")["tools"]
        .as_array()
        .expect("tools")
        .clone();
    let names: Vec<&str> = tools.iter().filter_map(|t| t["name"].as_str()).collect();
    assert!(names.contains(&"compute_presets"));
    assert!(names.contains(&"compute_cache_status"));

    // 2. compute_presets returns all 10 presets and filters by category cleanly.
    let all_presets = server
        .handle_request(compute_mcp::JsonRpcRequest {
            jsonrpc: "2.0".into(),
            id: Some(json!(2)),
            method: "tools/call".into(),
            params: Some(json!({ "name": "compute_presets", "arguments": {} })),
        })
        .await
        .expect("all presets");
    let all_arr = all_presets.result.expect("res")["structuredContent"]["presets"]
        .as_array()
        .expect("presets array")
        .clone();
    assert_eq!(all_arr.len(), 10);

    let ai_presets = server
        .handle_request(compute_mcp::JsonRpcRequest {
            jsonrpc: "2.0".into(),
            id: Some(json!(3)),
            method: "tools/call".into(),
            params: Some(json!({
                "name": "compute_presets",
                "arguments": { "category": "ai-batch" }
            })),
        })
        .await
        .expect("ai presets");
    let ai_arr = ai_presets.result.expect("res")["structuredContent"]["presets"]
        .as_array()
        .expect("ai array")
        .clone();
    assert_eq!(ai_arr.len(), 3);
    assert!(ai_arr.iter().any(|p| p["id"] == "pytorch-cuda"));

    // 3. compute_cache_status exposes warm_cache_bytes, warm_cache_entries, warm_cache_pinned.
    let cache_resp = server
        .handle_request(compute_mcp::JsonRpcRequest {
            jsonrpc: "2.0".into(),
            id: Some(json!(4)),
            method: "tools/call".into(),
            params: Some(json!({ "name": "compute_cache_status", "arguments": {} })),
        })
        .await
        .expect("cache status");
    let cache_sc = &cache_resp.result.expect("res")["structuredContent"];
    assert_eq!(cache_sc["warm_cache_bytes"], 4096);
    assert_eq!(cache_sc["warm_cache_entries"], 3);
    assert_eq!(cache_sc["warm_cache_pinned"], 1);

    // 4. compute_run with preset alias + shards=3 expands template and ORBYN_SHARD_* + cache_policy.
    let run_resp = server
        .handle_request(compute_mcp::JsonRpcRequest {
            jsonrpc: "2.0".into(),
            id: Some(json!(5)),
            method: "tools/call".into(),
            params: Some(json!({
                "name": "compute_run",
                "arguments": {
                    "preset": "node-vitest",
                    "shards": 3,
                    "cache_policy": {
                        "enabled": true,
                        "scope_key": "orbyn-web",
                        "read_only": true,
                        "mounts": [{
                            "key": "pnpm-store",
                            "ecosystem": "node",
                            "container_path": "/cache/pnpm-store",
                            "env_var": "PNPM_STORE_DIR"
                        }]
                    }
                }
            })),
        })
        .await
        .expect("run sharded preset");
    assert!(run_resp.error.is_none(), "err: {:?}", run_resp.error);
    let run_job_id = run_resp.result.expect("res")["task"]["taskId"]
        .as_str()
        .expect("taskId")
        .to_owned();
    let run_key = server.key_store().get(&run_job_id).await.expect("job key");
    {
        let guard = backend.state.lock().expect("lock");
        let req = &guard.submitted_reqs[&run_job_id];
        assert_eq!(req.job.shards.len(), 3);
        assert_eq!(req.job.kind, compute_contracts::JobKind::Fanout);
        // Hub remains blind to cache_policy.
        assert!(req.job.cache_policy.is_none());
    }
    let s1_cmd = decrypt_v2_shard_command(&backend, &run_job_id, &run_key, "shard-1");
    assert_eq!(s1_cmd.image.as_deref(), Some("node:22-alpine"));
    assert_eq!(s1_cmd.command, vec!["npx", "vitest", "run", "--shard=2/3"]);
    assert_eq!(
        s1_cmd.env,
        vec![
            ("ORBYN_SHARD_COUNT".to_owned(), "3".to_owned()),
            ("ORBYN_SHARD_INDEX".to_owned(), "2".to_owned()),
            ("ORBYN_SHARD_ZERO_INDEX".to_owned(), "1".to_owned()),
        ]
    );
    let pol = s1_cmd.cache_policy.expect("sealed cache_policy");
    assert!(pol.enabled);
    assert!(pol.read_only);
    assert_eq!(pol.scope_key.as_deref(), Some("orbyn-web"));

    // 5. compute_run with no_warm_cache=true disables warm cache mounts even with preset.
    let no_warm_resp = server
        .handle_request(compute_mcp::JsonRpcRequest {
            jsonrpc: "2.0".into(),
            id: Some(json!(6)),
            method: "tools/call".into(),
            params: Some(json!({
                "name": "compute_run",
                "arguments": {
                    "preset": "python-pytest",
                    "shards": 1,
                    "no_warm_cache": true
                }
            })),
        })
        .await
        .expect("run no_warm_cache");
    assert!(
        no_warm_resp.error.is_none(),
        "err: {:?}",
        no_warm_resp.error
    );
    let no_warm_id = no_warm_resp.result.expect("res")["task"]["taskId"]
        .as_str()
        .expect("taskId")
        .to_owned();
    let no_warm_key = server.key_store().get(&no_warm_id).await.expect("key");
    let nw_cmd = decrypt_v2_shard_command(&backend, &no_warm_id, &no_warm_key, "shard-0");
    assert_eq!(nw_cmd.command, vec!["pytest"]);
    assert_eq!(nw_cmd.cache_policy.map(|p| p.enabled), Some(false));

    // 6. compute_dag supports preset + cache_policy.
    let dag_resp = server
        .handle_request(compute_mcp::JsonRpcRequest {
            jsonrpc: "2.0".into(),
            id: Some(json!(7)),
            method: "tools/call".into(),
            params: Some(json!({
                "name": "compute_dag",
                "arguments": {
                    "preset": "rust-check",
                    "shards": [
                        { "id": "build", "command": ["cargo", "check"] },
                        { "id": "test", "command": ["cargo", "test"] }
                    ],
                    "edges": [{ "parent_shard_id": "build", "child_shard_id": "test" }]
                }
            })),
        })
        .await
        .expect("dag preset");
    assert!(dag_resp.error.is_none(), "err: {:?}", dag_resp.error);
    let dag_id = dag_resp.result.expect("res")["task"]["taskId"]
        .as_str()
        .expect("taskId")
        .to_owned();
    let dag_key = server.key_store().get(&dag_id).await.expect("dag key");
    let build_cmd = decrypt_v2_shard_command(&backend, &dag_id, &dag_key, "build");
    assert_eq!(build_cmd.image.as_deref(), Some("rust:1.86-slim"));
    assert!(
        build_cmd
            .cache_policy
            .as_ref()
            .is_some_and(|p| p.enabled && !p.mounts.is_empty())
    );

    // 7. compute_affected_tests supports use_nextest, check_only, clippy, filter, and shards.
    let repo = std::env::temp_dir().join(format!("orbyn-mcp-stage3-{}", Uuid::new_v4()));
    std::fs::create_dir_all(repo.join("crates/demo/src")).expect("mkdir");
    std::fs::write(
        repo.join("crates/demo/Cargo.toml"),
        "[package]\nname = \"demo\"\nversion = \"0.1.0\"\n",
    )
    .expect("cargo");
    std::fs::write(
        repo.join("crates/demo/src/lib.rs"),
        "pub fn x() -> i32 { 0 }\n",
    )
    .expect("lib");
    let git = |args: &[&str]| {
        let out = std::process::Command::new("git")
            .arg("-C")
            .arg(&repo)
            .args(args)
            .output()
            .expect("git");
        assert!(out.status.success(), "git {args:?} failed");
    };
    git(&["init", "-b", "main"]);
    git(&["config", "user.email", "test@orbyn.dev"]);
    git(&["config", "user.name", "Test"]);
    git(&["add", "."]);
    git(&["commit", "-m", "init"]);
    git(&["checkout", "-b", "feat/stage3"]);
    std::fs::write(
        repo.join("crates/demo/src/lib.rs"),
        "pub fn x() -> i32 { 1 }\n",
    )
    .expect("edit");
    git(&["add", "."]);
    git(&["commit", "-m", "change"]);

    let aff_nextest = server
        .handle_request(compute_mcp::JsonRpcRequest {
            jsonrpc: "2.0".into(),
            id: Some(json!(8)),
            method: "tools/call".into(),
            params: Some(json!({
                "name": "compute_affected_tests",
                "arguments": {
                    "sync_root": repo.to_string_lossy(),
                    "base_ref": "main",
                    "use_nextest": true,
                    "clippy": true,
                    "shards": 2,
                    "filter": "smoke",
                    "dry_run": true
                }
            })),
        })
        .await
        .expect("affected nextest");
    assert!(aff_nextest.error.is_none(), "err: {:?}", aff_nextest.error);
    let sc_aff = &aff_nextest.result.expect("res")["structuredContent"];
    let targets = sc_aff["affected_targets"].as_array().expect("targets");
    // 2 nextest shards + 1 clippy target = 3 targets
    assert_eq!(targets.len(), 3);
    assert!(targets.iter().any(|t| t["target"] == "demo:clippy"));
    let nextest_targets: Vec<&Value> = targets
        .iter()
        .filter(|t| t["runner"] == "cargo-nextest")
        .collect();
    assert_eq!(nextest_targets.len(), 2);
    assert_eq!(nextest_targets[0]["shard_index"], 0);
    assert_eq!(nextest_targets[0]["shard_count"], 2);
    assert_eq!(nextest_targets[1]["shard_index"], 1);
    assert_eq!(nextest_targets[1]["shard_count"], 2);
    assert!(
        nextest_targets[0]["command"]
            .as_array()
            .expect("cmd")
            .contains(&json!("smoke"))
    );

    let aff_check = server
        .handle_request(compute_mcp::JsonRpcRequest {
            jsonrpc: "2.0".into(),
            id: Some(json!(9)),
            method: "tools/call".into(),
            params: Some(json!({
                "name": "compute_affected_tests",
                "arguments": {
                    "sync_root": repo.to_string_lossy(),
                    "base_ref": "main",
                    "check_only": true,
                    "dry_run": true
                }
            })),
        })
        .await
        .expect("affected check_only");
    assert!(aff_check.error.is_none(), "err: {:?}", aff_check.error);
    let sc_chk = &aff_check.result.expect("res")["structuredContent"];
    assert_eq!(sc_chk["affected_targets"][0]["target"], "demo:check");

    // 8. Invalid shards, unknown presets, and invalid cache_policy return -32602 before CAS upload.
    let cas_puts_before = backend.state.lock().expect("lock").cas_put_count;
    for bad_call in [
        json!({ "name": "compute_run", "arguments": { "command": ["echo"], "shards": 0 } }),
        json!({ "name": "compute_run", "arguments": { "command": ["echo"], "shards": 65 } }),
        json!({ "name": "compute_run", "arguments": { "preset": "nonexistent-preset" } }),
        json!({
            "name": "compute_run",
            "arguments": {
                "command": ["cargo", "test"],
                "cache_policy": {
                    "enabled": true,
                    "mounts": [{
                        "key": "bad",
                        "ecosystem": "rust",
                        "container_path": "/cache/../etc"
                    }]
                }
            }
        }),
        json!({
            "name": "compute_fanout",
            "arguments": {
                "shards": [{ "id": "s1", "command": ["echo"] }],
                "cache_policy": {
                    "enabled": true,
                    "mounts": [{
                        "key": "bad",
                        "ecosystem": "custom",
                        "container_path": "/cache/a",
                        "env_var": "1BAD_ENV"
                    }]
                }
            }
        }),
        json!({
            "name": "compute_affected_tests",
            "arguments": {
                "sync_root": repo.to_string_lossy(),
                "base_ref": "main",
                "shards": 65,
                "dry_run": true
            }
        }),
    ] {
        let resp = server
            .handle_request(compute_mcp::JsonRpcRequest {
                jsonrpc: "2.0".into(),
                id: Some(json!(99)),
                method: "tools/call".into(),
                params: Some(bad_call),
            })
            .await
            .expect("error resp");
        assert_eq!(
            resp.error.as_ref().map(|e| e.code),
            Some(-32602),
            "expected -32602, got {:?}",
            resp.error
        );
    }
    assert_eq!(
        backend.state.lock().expect("lock").cas_put_count,
        cas_puts_before
    );

    let _ = std::fs::remove_dir_all(&repo);
}

mod agent_tools {
    use super::*;
    use std::{fs, path::PathBuf, process::Command};

    struct Workspace(PathBuf);
    impl Drop for Workspace {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    impl Workspace {
        fn new() -> Self {
            let path = std::env::temp_dir().join(format!("compute-agent-{}", Uuid::new_v4()));
            fs::create_dir(&path).expect("workspace");
            let dir = Self(path);
            fs::write(dir.0.join("input.txt"), "base").expect("base input");
            for args in [
                &["init", "--template=", "-b", "main"][..],
                &["add", "input.txt"],
                &["commit", "-m", "base"],
            ] {
                let output = Command::new("git")
                    .current_dir(&dir.0)
                    .args([
                        "-c",
                        "user.name=Test",
                        "-c",
                        "user.email=test@localhost",
                        "-c",
                        "commit.gpgSign=false",
                    ])
                    .args(args)
                    .output()
                    .expect("run git");
                assert!(
                    output.status.success(),
                    "{args:?}: {}",
                    String::from_utf8_lossy(&output.stderr)
                );
            }
            dir
        }
    }

    async fn call(server: &McpServer, name: &str, args: Value) -> Result<Value, String> {
        let reply = server
            .handle_request(compute_mcp::JsonRpcRequest {
                jsonrpc: "2.0".into(),
                id: Some(json!(100)),
                method: "tools/call".into(),
                params: Some(json!({"name":name,"arguments":args})),
            })
            .await
            .expect("JSON-RPC response");
        if let Some(error) = reply.error {
            return Err(error.message);
        }
        Ok(reply.result.expect("tool response")["structuredContent"].clone())
    }

    async fn pinned(server: &McpServer, dir: &Workspace) -> Value {
        pinned_revision(server, dir).await.0
    }

    async fn pinned_revision(server: &McpServer, dir: &Workspace) -> (Value, Value) {
        let opened = call(
            server,
            "compute_change",
            json!({"dir":dir.0,"request":{
            "op":"open","base":"HEAD","goal":"verify selected files","checks":["unit","lint"]}}),
        )
        .await
        .expect("open");
        let first = &opened["revision"];
        fs::write(dir.0.join("input.txt"), "pinned").expect("selected input");
        let updated = call(
            server,
            "compute_change",
            json!({"dir":dir.0,"request":{
            "op":"checkpoint","change_id":first["change_id"],"expected_tip":first["tip"],
            "paths":["input.txt"],"token":"checkpoint-1"}}),
        )
        .await
        .expect("checkpoint");
        let composed = call(
            server,
            "compute_change",
            json!({"dir":dir.0,"request":{
            "op":"compose","base":first["base"],"revisions":[updated["revision"]["tip"]]}}),
        )
        .await
        .expect("compose");
        fs::write(dir.0.join("input.txt"), "later").expect("live edit");
        (
            composed["candidate"]["id"].clone(),
            updated["revision"].clone(),
        )
    }

    fn plan(dir: &Workspace, candidate: &Value) -> Value {
        let image = format!("example/build@sha256:{}", "a".repeat(64));
        json!({"dir":dir.0,"candidate":candidate,"timeout_secs":20,"policy":{
            "unit":{"command":["cargo","test"],"image":image,"os":"linux","arch":"x86_64"},
            "lint":{"command":["cargo","clippy"],"image":image,"os":"linux","arch":"x86_64"}
        }})
    }

    #[tokio::test]
    async fn verify_uses_pinned_inputs_and_isolated_remote_policy() {
        let backend = Arc::new(FakeBackend::new());
        let server = McpServer::new(backend.clone());
        let dir = Workspace::new();
        let candidate = pinned(&server, &dir).await;
        let args = plan(&dir, &candidate);
        for bad in [
            json!({}),
            json!({"unit":{"image":"rust:latest","command":["cargo","test"],"os":"linux","arch":"x86_64"}}),
        ] {
            let mut rejected = args.clone();
            rejected["policy"] = bad;
            assert!(call(&server, "compute_verify", rejected).await.is_err());
        }
        {
            let mut state = backend.state.lock().expect("state");
            assert_eq!(state.submitted_count, 0);
            assert_eq!(state.cas_put_count, 0);
            state
                .bisect_outcomes
                .insert("check-0".to_owned(), (JobState::Completed, Some(0)));
        }
        let verified = call(&server, "compute_verify", args.clone())
            .await
            .expect("remote verification");
        assert_eq!(verified["passed"], true, "{verified}");
        assert_eq!(verified["advisory"], true);
        assert_eq!(verified["candidate"]["id"], candidate);
        assert_eq!(verified["policy"][1]["check"], "lint");
        let job = verified["remote"]["job_id"].as_str().expect("remote job");
        let key = server.key_store().get(job).await.expect("verification key");
        for (index, subcommand) in ["test", "clippy"].iter().enumerate() {
            let command = decrypt_v2_shard_command(&backend, job, &key, &format!("check-{index}"));
            assert_eq!(command.command, ["cargo", *subcommand]);
            assert_eq!(
                command.image.as_deref(),
                args["policy"]["unit"]["image"].as_str()
            );
            assert!(
                !command
                    .cache_policy
                    .expect("explicit no-warm-cache policy")
                    .enabled
            );
        }
        {
            let state = backend.state.lock().expect("state");
            let request = &state.submitted_reqs[job];
            assert_eq!(request.job.kind, compute_contracts::JobKind::Fanout);
            assert_eq!(request.job.shards.len(), 2);
            for shard in &request.job.shards {
                assert_eq!(shard.constraints.os.as_deref(), Some("linux"));
                assert_eq!(shard.constraints.arch.as_deref(), Some("x86_64"));
                assert_eq!(shard.constraints.sandbox, SandboxKind::Container);
                assert_eq!(shard.constraints.timeout_secs, Some(20));
                assert!(!shard.constraints.network_bridge);
                assert!(!shard.use_action_cache);
            }
            let root = &request.manifest.as_ref().expect("v2 manifest").root_tree;
            let sealed = SealedPayload::from_bytes(&state.cas[&root.blake3_hex]).expect("root");
            let (tree, _) = key
                .open_tree(&backend.identity.account_id, job, root, &sealed)
                .expect("root tree");
            let input = tree
                .entries
                .iter()
                .find(|entry| entry.name == "input.txt")
                .expect("selected file");
            let digest = &input.chunks[0].blake3_hex;
            let sealed = SealedPayload::from_bytes(&state.cas[digest]).expect("input chunk");
            assert_eq!(
                key.open_chunk(&backend.identity.account_id, job, digest, &sealed)
                    .expect("input bytes"),
                b"pinned"
            );
        }
        for exit in [Some(1), None] {
            backend
                .state
                .lock()
                .expect("state")
                .bisect_outcomes
                .insert("check-0".into(), (JobState::Completed, exit));
            let failed = call(&server, "compute_verify", args.clone())
                .await
                .expect("verification outcome");
            assert_eq!(failed["passed"], false, "exit {exit:?} cannot pass");
        }
    }

    #[tokio::test]
    async fn checkpoint_cancels_only_authenticated_subscriptions_for_the_superseded_tip() {
        let backend = Arc::new(FakeBackend::new());
        let store = Workspace::new();
        let server = McpServer::new(backend.clone()).with_disk_key_store(&store.0);
        let dir = Workspace::new();
        let (id, revision) = pinned_revision(&server, &dir).await;
        let other = pinned(&server, &dir).await;
        let mut ids = Vec::new();
        for candidate in [&id, &other] {
            let mut args = plan(&dir, candidate);
            args["detach"] = json!(true);
            let pending = call(&server, "compute_verify", args).await.expect("detach");
            ids.push(pending["job_id"].as_str().expect("job").to_owned());
            if candidate == &other {
                let saved = compute_node::changes::resume(
                    &dir.0,
                    other.as_str().expect("candidate"),
                    pending["subscription"].as_str().expect("key"),
                )
                .expect("resume");
                compute_node::changes::subscribe(&dir.0, id.as_str().expect("candidate"), &saved)
                    .expect("copy unrelated pin");
            }
        }
        let result = call(
            &server,
            "compute_change",
            json!({"dir":dir.0,"request":{
            "op":"checkpoint","change_id":revision["change_id"],"expected_tip":revision["tip"],
            "token":"second-edit","paths":["input.txt"]}}),
        )
        .await
        .expect("checkpoint");
        assert_eq!(result["unconfirmed_cancellations"], 1);
        let state = backend.state.lock().expect("state");
        assert_eq!(state.jobs[&ids[0]].state, JobState::Cancelled);
        assert_ne!(state.jobs[&ids[1]].state, JobState::Cancelled);
    }

    #[tokio::test]
    async fn expire_cancels_detached_verification_after_restart() {
        let backend = Arc::new(FakeBackend::new());
        let store = Workspace::new();
        let server = McpServer::new(backend.clone()).with_disk_key_store(&store.0);
        let dir = Workspace::new();
        let id = pinned(&server, &dir).await;
        let mut args = plan(&dir, &id);
        args["detach"] = json!(true);
        let pending = call(&server, "compute_verify", args).await.expect("detach");
        let job = pending["job_id"].as_str().expect("job");
        drop(server);
        let fresh = McpServer::new(backend.clone()).with_disk_key_store(&store.0);
        let result = call(
            &fresh,
            "compute_change",
            json!({"dir":dir.0,"request":{"op":"expire","id":id}}),
        )
        .await
        .expect("expire");
        assert_eq!(result["unconfirmed_cancellations"], 0);
        assert_eq!(
            backend.state.lock().expect("state").jobs[job].state,
            JobState::Cancelled
        );
    }

    #[tokio::test]
    async fn matching_base_exit_never_proves_a_matching_diagnostic_or_pass() {
        let backend = Arc::new(FakeBackend::new());
        let store = Workspace::new();
        let server = McpServer::new(backend.clone()).with_disk_key_store(&store.0);
        let dir = Workspace::new();
        let candidate = pinned(&server, &dir).await;
        let mut args = plan(&dir, &candidate);
        args["policy"]["unit"]["deterministic"] = json!(true);
        args["policy"]["lint"]["deterministic"] = json!(true);
        args["compare_base"] = json!(true);
        backend
            .state
            .lock()
            .expect("state")
            .bisect_outcomes
            .insert("check-0".into(), (JobState::Failed, Some(1)));
        let result = call(&server, "compute_verify", args)
            .await
            .expect("base comparison");
        assert_eq!(result["passed"], false);
        assert_eq!(
            result["base_comparison"]["same_check_failed"], true,
            "{result}"
        );
        assert!(result["base_comparison"]["same_rust_diagnostic"].is_null());
        let state = backend.state.lock().expect("state");
        assert_eq!(state.submitted_count, 3);
        let base = result["base_comparison"]["report"]["job_id"]
            .as_str()
            .expect("base");
        assert!(
            state.submitted_reqs[base]
                .job
                .shards
                .iter()
                .all(|s| !s.use_action_cache)
        );
    }

    #[tokio::test]
    async fn failed_cancellation_retains_the_exact_job_for_each_verification_stage() {
        for stage in 1..=3 {
            let backend = Arc::new(FakeBackend::new());
            let store = Workspace::new();
            let server = McpServer::new(backend.clone()).with_disk_key_store(&store.0);
            let dir = Workspace::new();
            let candidate = pinned(&server, &dir).await;
            let mut args = plan(&dir, &candidate);
            args["policy"]["unit"]["deterministic"] = json!(true);
            args["policy"]["lint"]["deterministic"] = json!(true);
            args["compare_base"] = json!(true);
            {
                let mut state = backend.state.lock().expect("state");
                state.fail_wait_and_cancel_at = Some(stage);
                state
                    .bisect_outcomes
                    .insert("check-0".into(), (JobState::Failed, Some(1)));
            }
            let result = call(&server, "compute_verify", args)
                .await
                .expect("unconfirmed cancellation");
            assert_eq!(result["passed"], false);
            let detail = if stage == 3 {
                &result["base_comparison"]
            } else {
                &result
            };
            assert_eq!(detail["cancellation_unconfirmed"], true, "{result}");
            let state = backend.state.lock().expect("state");
            assert_eq!(state.submitted_count, stage);
            assert!(
                state
                    .submitted_reqs
                    .contains_key(detail["job_id"].as_str().expect("job id"))
            );
        }
    }

    #[tokio::test]
    async fn mixed_policy_never_reuses_or_repeats_and_expired_verification_cannot_pass() {
        let backend = Arc::new(FakeBackend::new());
        let store = Workspace::new();
        let server = McpServer::new(backend.clone()).with_disk_key_store(&store.0);
        let dir = Workspace::new();
        let candidate = pinned(&server, &dir).await;
        let mut args = plan(&dir, &candidate);
        args["policy"]["unit"]["deterministic"] = json!(true);
        args["timeout_secs"] = json!(1);
        let result = call(&server, "compute_verify", args.clone())
            .await
            .expect("timed out");
        assert_eq!(result["passed"], false);
        assert_eq!(result["timed_out"], true);
        {
            let mut state = backend.state.lock().expect("state");
            assert_eq!(state.submitted_count, 1);
            assert!(
                state.submitted_reqs.values().all(|req| req
                    .job
                    .shards
                    .iter()
                    .all(|s| !s.use_action_cache))
            );
            let job = state.jobs.values_mut().next().expect("job");
            job.state = JobState::Completed;
            for shard in &mut job.shards {
                shard.state = ShardState::Completed;
                shard.exit_code = Some(0);
            }
            job.shards[0].cache_hit = true;
        }
        args["resume"] = result["subscription"].clone();
        let rejected = call(&server, "compute_verify", args.clone())
            .await
            .expect("unexpected cache");
        assert_eq!(rejected["passed"], false);
        assert!(rejected["audit"].is_null());
        let bad = store.0.join("file");
        fs::write(&bad, "occupied").expect("file");
        let denied = McpServer::new(backend.clone()).with_disk_key_store(&bad);
        args["policy"]["lint"]["deterministic"] = json!(true);
        args.as_object_mut().expect("args").remove("resume");
        assert!(
            call(&denied, "compute_verify", args)
                .await
                .expect_err("storage")
                .contains("storage")
        );
        assert_eq!(backend.state.lock().expect("state").submitted_count, 1);
    }

    #[tokio::test]
    async fn detached_verification_recovers_after_restart_and_binds_policy_origin_and_result() {
        let backend = Arc::new(FakeBackend::new());
        let store = Workspace::new();
        let server = McpServer::new(backend.clone()).with_disk_key_store(&store.0);
        let dir = Workspace::new();
        let candidate = pinned(&server, &dir).await;
        let mut args = plan(&dir, &candidate);
        args["detach"] = json!(true);
        args["policy"]["unit"]["deterministic"] = json!(true);
        args["policy"]["lint"]["deterministic"] = json!(true);
        let transient = McpServer::new(backend.clone());
        assert!(
            call(&transient, "compute_verify", args.clone())
                .await
                .expect_err("no persistent storage")
                .contains("storage")
        );
        let pending = call(&server, "compute_verify", args.clone())
            .await
            .expect("detach");
        assert_eq!(pending["pending"], true);
        assert_eq!(pending["passed"], false);
        let id = pending["job_id"].as_str().expect("job id");
        let subscription = pending["subscription"].as_str().expect("subscription");
        Uuid::parse_str(subscription).expect("opaque subscription UUID");
        drop(server);
        {
            let mut state = backend.state.lock().expect("state");
            let shards = &state.submitted_reqs[id].job.shards;
            assert!(shards[0].use_action_cache);
            assert!(!shards[0].action_key_hash.is_empty());
            assert!(shards[1].use_action_cache);
            let job = state.jobs.get_mut(id).expect("submitted job");
            job.shards[0].cache_hit = true;
            job.shards[0].cached_from_job_id = Some("prior".into());
            job.state = JobState::Completed;
            for shard in &mut job.shards {
                shard.state = ShardState::Completed;
                shard.exit_code = Some(0);
            }
        }
        let fresh = McpServer::new(backend.clone()).with_disk_key_store(&store.0);
        args["resume"] = json!(subscription);
        assert!(
            call(&fresh, "compute_verify", args.clone()).await.is_err(),
            "cannot resume and detach simultaneously"
        );
        args["detach"] = json!(false);
        let mut timeout = args.clone();
        timeout["timeout_secs"] = json!(21);
        assert!(
            call(&fresh, "compute_verify", timeout)
                .await
                .expect_err("changed execution timeout")
                .contains("policy")
        );
        let mut changed = args.clone();
        changed["policy"]["unit"]["command"] = json!(["cargo", "test", "--all-features"]);
        assert!(
            call(&fresh, "compute_verify", changed)
                .await
                .expect_err("changed policy")
                .contains("policy")
        );
        let mut other = FakeBackend::new();
        other.state = backend.state.clone();
        other.identity.hub_url = "https://other.invalid".into();
        let wrong_hub = McpServer::new(Arc::new(other)).with_disk_key_store(&store.0);
        assert!(
            call(&wrong_hub, "compute_verify", args.clone())
                .await
                .expect_err("changed origin")
                .contains("origin")
        );
        backend
            .state
            .lock()
            .expect("state")
            .bisect_outcomes
            .insert("check-0".to_owned(), (JobState::Completed, Some(0)));
        let success = call(&fresh, "compute_verify", args.clone())
            .await
            .expect("resume");
        assert_eq!(success["passed"], true);
        assert_eq!(success["remote"]["job_id"], id);
        assert_eq!(success["subscription"], subscription);
        assert_eq!(success["request_digest"], pending["request_digest"]);
        assert_eq!(
            success["request_digest"]
                .as_str()
                .expect("request digest")
                .len(),
            64
        );
        assert_eq!(
            success["evidence_digest"]
                .as_str()
                .expect("evidence digest")
                .len(),
            64
        );

        // Hold the job, candidate and request constant to isolate the result binding.
        backend
            .state
            .lock()
            .expect("state")
            .jobs
            .get_mut(id)
            .expect("job")
            .shards[1]
            .exit_code = Some(1);
        let failed = call(&fresh, "compute_verify", args.clone())
            .await
            .expect("changed evidence");
        assert_eq!(failed["passed"], false);
        assert_eq!(failed["request_digest"], success["request_digest"]);
        assert_ne!(failed["evidence_digest"], success["evidence_digest"]);
        assert_eq!(success["remote"]["shards"][0]["source"], "prior");
        assert_eq!(success["audit"]["matched"], true);
        assert_eq!(failed["audit"]["matched"], false);
        assert_eq!(failed["audit"]["independent"]["passed"], true);
        assert_eq!(failed["quarantined"], true);
        assert_eq!(failed["first_failed_check"], "lint");
        let restarted = McpServer::new(backend.clone()).with_disk_key_store(&store.0);
        assert!(
            call(&restarted, "compute_verify", args.clone())
                .await
                .is_err()
        );
        args.as_object_mut().expect("args").remove("resume");
        let recovery = call(&restarted, "compute_verify", args)
            .await
            .expect("uncached recovery");
        assert_eq!(recovery["passed"], true);
        assert_eq!(recovery["quarantined"], true);
        let state = backend.state.lock().expect("state");
        assert_eq!(state.submitted_count, 4);
        for (job, req) in &state.submitted_reqs {
            if job != id {
                assert!(req.job.shards.iter().all(|s| !s.use_action_cache));
            }
        }
    }

    #[tokio::test]
    async fn optimization_and_efficiency_exclude_unavailable_and_reused_work() {
        let backend = Arc::new(FakeBackend::new());
        let server = McpServer::new(backend.clone());
        {
            let mut state = backend.state.lock().expect("state");
            state.nodes[0].budget.max_concurrent_leases = 8;
            state.nodes[0].capabilities.active_lease_count = Some(4);
            state.jobs.insert(
                "metrics".into(),
                JobStatusResponse {
                    job_id: "metrics".into(),
                    state: JobState::Completed,
                    shards: vec![
                        ShardStatusView {
                            shard_id: "executed".into(),
                            duration_ms: Some(320),
                            state: ShardState::Completed,
                            exit_code: Some(0),
                            ..Default::default()
                        },
                        ShardStatusView {
                            shard_id: "cached".into(),
                            duration_ms: Some(5000),
                            state: ShardState::Completed,
                            exit_code: Some(0),
                            cache_hit: true,
                            cached_from_job_id: Some("earlier".into()),
                            ..Default::default()
                        },
                        ShardStatusView {
                            shard_id: "legacy".into(),
                            duration_ms: None,
                            state: ShardState::Completed,
                            exit_code: Some(0),
                            ..Default::default()
                        },
                    ],
                    ..Default::default()
                },
            );
        }
        for tool in ["compute_optimize", "compute_estimate"] {
            let report = call(&server,tool,json!({"work_ms":120000,"setup_ms":5000,"transfer_ms":1000,"queue_ms":1000,"target_ms":40000})).await.expect("plan");
            assert_eq!(report["available_slots"], 4);
            assert_eq!(
                report["selected"],
                json!({"shards":4,"worker_ms":144000,"latency_ms":37000})
            );
            let economy = call(
                &server,
                tool,
                json!({"work_ms":120000,"setup_ms":5000,"preference":"economy"}),
            )
            .await
            .expect("economy");
            assert_eq!(economy["selected"]["shards"], 1);
            assert!(
                call(
                    &server,
                    tool,
                    json!({"work_ms":200,"preference":"idle_only"})
                )
                .await
                .is_err()
            );
        }
        let costs = call(&server, "compute_efficiency", json!({"limit":1}))
            .await
            .expect("efficiency");
        assert_eq!(
            costs,
            json!({"jobs":1,"measured":1,"reused":1,"unmeasured":1,"worker_ms":320})
        );
        assert!(
            call(&server, "compute_efficiency", json!({"limit":101}))
                .await
                .is_err()
        );
        let explain = call(&server, "compute_explain", json!({"job_id":"metrics"}))
            .await
            .expect("explain");
        assert_eq!(explain["shards"][1]["source"], "earlier");
        assert_eq!(explain["worker_ms"], 320);
        let state = backend.state.lock().expect("state");
        assert_eq!(state.submitted_count, 0);
        assert_eq!(state.cas_put_count, 0);
    }

    #[tokio::test]
    async fn wait_times_out_without_cancelling_shared_work() {
        let backend = Arc::new(FakeBackend::new());
        let server = McpServer::new(backend.clone());
        backend.state.lock().expect("state").jobs.insert(
            "pending".into(),
            JobStatusResponse {
                job_id: "pending".into(),
                state: JobState::Running,
                ..Default::default()
            },
        );
        for seconds in [0, 3601] {
            assert!(
                call(
                    &server,
                    "compute_wait",
                    json!({"job_id":"pending","timeout_secs":seconds})
                )
                .await
                .is_err()
            );
        }
        let response = tokio::time::timeout(
            Duration::from_secs(4),
            call(
                &server,
                "compute_wait",
                json!({"job_id":"pending","timeout_secs":1}),
            ),
        )
        .await
        .expect("deadline respected")
        .expect("wait");
        assert_eq!(response["timed_out"], true);
        assert_eq!(response["passed"], false);
        assert_eq!(response["terminal"], false);
        assert_eq!(
            backend.state.lock().expect("state").jobs["pending"].state,
            JobState::Running
        );
    }
}
