//! Live end-to-end integration test driving `compute-mcp` (`LiveHubBackend` + `serve_stdio`)
//! against a real Postgres-backed `compute-hub` server, a mock Orbyn Engine `/v1/devices`
//! directory, and a live `compute-node` `WorkerRuntime`.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use axum::routing::get;
use axum::{Json, Router};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use compute_contracts::{
    DeviceRole, NodeBudget, NodeCeiling, NodePolicyFile, NodeStatus, POLICY_SCHEMA_VERSION,
    PolitenessMode, SandboxKind,
};
use compute_crypto::DeviceKeys;
use compute_hub::{DeviceState, HubConfig, HubState, MockSessionVerifier, VerifiedSession};
use compute_mcp::{LiveHubBackend, McpHubBackend, McpServer, serve_stdio};
use compute_node::cache::CasStore;
use compute_node::client::{
    EngineDeviceRecord, HubHttpClient, KeyStore as _, MemoryKeyStore, StoredDeviceIdentity,
};
use compute_node::policy::PolicyManager;
use compute_node::runner::{FakeRunPlan, FakeRunner, RunOutcome};
use compute_node::worker::{StaticPeerResolver, WorkerConfig, WorkerRuntime};
use serde_json::{Value, json};
use sqlx::PgPool;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tokio::sync::{mpsc, watch};
use uuid::Uuid;

const GIB: u64 = 1024 * 1024 * 1024;

fn make_identity(
    account_id: &str,
    device_id: &str,
    device_name: &str,
    engine_url: &str,
    hub_url: &str,
    token: &str,
    keys: &DeviceKeys,
) -> StoredDeviceIdentity {
    StoredDeviceIdentity {
        account_id: account_id.to_owned(),
        device_id: device_id.to_owned(),
        device_name: device_name.to_owned(),
        email: "mcp-e2e@orbyn.dev".to_owned(),
        engine_url: engine_url.to_owned(),
        hub_url: hub_url.to_owned(),
        session_token: token.to_owned(),
        device_keys_b64: B64.encode(keys.to_bytes().as_slice()),
    }
}

fn make_node_policy(data_dir: &Path) -> NodePolicyFile {
    let ceiling = NodeCeiling {
        schema_version: POLICY_SCHEMA_VERSION,
        max_cpu_cores: 4,
        max_cpu_percent: 100,
        max_memory_bytes: 4 * GIB,
        gpu_enabled: false,
        max_vram_bytes: 0,
        max_storage_bytes: 10 * GIB,
        min_free_disk_bytes: 64 * 1024 * 1024,
        max_job_scratch_bytes: 512 * 1024 * 1024,
        allowed_politeness_modes: vec![PolitenessMode::Dedicated, PolitenessMode::Shared],
        max_sandbox: SandboxKind::Container,
        allow_bridge_network: false,
        max_job_timeout_secs: 600,
    };
    let budget = NodeBudget {
        sharing_enabled: true,
        politeness_mode: PolitenessMode::Dedicated,
        max_cpu_cores: 4,
        max_cpu_percent: 100,
        max_memory_bytes: 4 * GIB,
        gpu_enabled: false,
        max_vram_bytes: 0,
        max_storage_bytes: 10 * GIB,
        max_job_scratch_bytes: 512 * 1024 * 1024,
        sandbox: SandboxKind::Container,
        allow_bridge_network: false,
        max_job_timeout_secs: 600,
        free_cpu_cores: 4,
        free_memory_bytes: 4 * GIB,
        free_vram_bytes: 0,
        free_storage_bytes: 10 * GIB,
    };
    NodePolicyFile {
        schema_version: POLICY_SCHEMA_VERSION,
        role: DeviceRole::Node,
        ceiling,
        active_budget: budget,
        sharing_enabled: true,
        data_dir: data_dir.to_string_lossy().into_owned(),
    }
}

async fn send_stdio_line(writer: &mut tokio::io::DuplexStream, msg: &Value) {
    let mut encoded = serde_json::to_vec(msg).expect("serialize");
    encoded.push(b'\n');
    writer.write_all(&encoded).await.expect("write");
    writer.flush().await.expect("flush");
}

async fn read_until_response(
    reader: &mut BufReader<tokio::io::DuplexStream>,
    expected_id: i64,
    notifs: &mut Vec<Value>,
) -> Value {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    loop {
        let mut line = String::new();
        let read = tokio::time::timeout_at(deadline, reader.read_line(&mut line))
            .await
            .expect("mcp response timeout")
            .expect("read line");
        assert!(read > 0, "unexpected EOF on MCP stdio stream");
        let parsed: Value = serde_json::from_str(line.trim()).expect("valid json line");
        if parsed.get("id").is_none() || parsed["id"].is_null() {
            notifs.push(parsed);
            continue;
        }
        assert_eq!(parsed["id"], expected_id);
        return parsed;
    }
}

#[tokio::test]
#[ignore = "needs DATABASE_URL"]
async fn live_stdio_mcp_submits_executes_streams_logs_and_downloads_artifacts() {
    let database_url =
        std::env::var("DATABASE_URL").expect("DATABASE_URL must be set for e2e_mcp_live");

    let run_id = Uuid::new_v4().simple().to_string();
    let temp_dir: PathBuf = std::env::temp_dir().join(format!("orbyn-mcp-live-{run_id}"));
    let hub_cas_dir = temp_dir.join("hub-cas");
    let mcp_data_dir = temp_dir.join("mcp-data");
    let out_dir = temp_dir.join("downloaded-artifacts");
    std::fs::create_dir_all(&hub_cas_dir).expect("create hub cas dir");
    std::fs::create_dir_all(&mcp_data_dir).expect("create mcp data dir");

    let account_id = format!("acct_{run_id}");
    let submitter_id = format!("dev_sub_{run_id}");
    let worker_id = format!("dev_worker_{run_id}");
    let submitter_keys = DeviceKeys::generate().expect("submitter keys");
    let worker_keys = DeviceKeys::generate().expect("worker keys");

    // 1. Mock Orbyn Engine `/v1/devices` directory for LiveHubBackend & EnginePeerResolver.
    let device_records = Arc::new(vec![
        EngineDeviceRecord {
            id: submitter_id.clone(),
            name: "mcp-submitter".into(),
            platform: "macos".into(),
            app: Some("compute".into()),
            state: "trusted".into(),
            signing_key: B64.encode(submitter_keys.public().signing),
            agreement_key: B64.encode(submitter_keys.public().agreement),
            current: true,
        },
        EngineDeviceRecord {
            id: worker_id.clone(),
            name: "live-worker".into(),
            platform: "linux".into(),
            app: Some("compute".into()),
            state: "trusted".into(),
            signing_key: B64.encode(worker_keys.public().signing),
            agreement_key: B64.encode(worker_keys.public().agreement),
            current: false,
        },
    ]);
    let engine_app = Router::new().route(
        "/v1/devices",
        get({
            let records = device_records.clone();
            move || {
                let records = records.clone();
                async move { Json(json!({ "devices": *records })) }
            }
        }),
    );
    let engine_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind engine mock");
    let engine_addr = engine_listener.local_addr().expect("engine addr");
    let engine_url = format!("http://{engine_addr}");

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let mut tasks = Vec::new();
    let mut eng_rx = shutdown_rx.clone();
    tasks.push(tokio::spawn(async move {
        let _ = axum::serve(engine_listener, engine_app)
            .with_graceful_shutdown(async move {
                let _ = eng_rx.wait_for(|done| *done).await;
            })
            .await;
    }));

    // 2. Real Postgres-backed compute-hub + background scheduler.
    let config = HubConfig {
        database_url,
        database_pool_size: 8,
        bind: "127.0.0.1:0".parse().expect("bind"),
        engine_internal_url: engine_url.clone(),
        engine_internal_token: None,
        cas_dir: hub_cas_dir,
        cas_max_bytes: 1024 * 1024 * 1024,
        cas_ttl_secs: 3600,
        allowed_origins: Vec::new(),
        client_ip_header: None,
        startup_grace_secs: 45,
        engine_outage_grace_secs: 120,
        lease_ttl_secs: 30,
        sweep_interval_ms: 150,
        ws_ping_secs: 30,
        ws_idle_secs: 90,
        session_recheck_secs: 30,
    };
    let pool: PgPool = compute_hub::connect_pool(&config)
        .await
        .expect("connect to Postgres");
    compute_hub::migrate(&pool).await.expect("run migrations");

    let sub_token = format!("tok-sub-{run_id}");
    let worker_token = format!("tok-worker-{run_id}");
    let verifier = Arc::new(MockSessionVerifier::new());
    verifier.insert(
        sub_token.clone(),
        VerifiedSession {
            account_id: account_id.clone(),
            device_id: submitter_id.clone(),
            device_state: DeviceState::Trusted,
            app: Some("compute".to_owned()),
            signing_key: submitter_keys.public().signing,
            agreement_key: submitter_keys.public().agreement,
        },
    );
    verifier.insert(
        worker_token.clone(),
        VerifiedSession {
            account_id: account_id.clone(),
            device_id: worker_id.clone(),
            device_state: DeviceState::Trusted,
            app: Some("compute".to_owned()),
            signing_key: worker_keys.public().signing,
            agreement_key: worker_keys.public().agreement,
        },
    );

    let hub_state = HubState::new(config, pool, verifier);
    let hub_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind hub");
    let hub_addr = hub_listener.local_addr().expect("hub addr");
    let hub_url = format!("http://{hub_addr}");
    let hub_app = compute_hub::router(hub_state.clone());

    let mut hub_rx = shutdown_rx.clone();
    tasks.push(tokio::spawn(async move {
        let _ = axum::serve(hub_listener, hub_app)
            .with_graceful_shutdown(async move {
                let _ = hub_rx.wait_for(|done| *done).await;
            })
            .await;
    }));
    tasks.push(tokio::spawn(compute_hub::scheduler::run_background(
        hub_state,
        shutdown_rx.clone(),
    )));

    // 3. Live WorkerRuntime (DeviceRole::Node) with FakeRunner producing stdout, stderr, and output file.
    let worker_dir = temp_dir.join("worker");
    let worker_policy = PolicyManager::from_policy(
        worker_dir.join("node-policy.toml"),
        make_node_policy(&worker_dir),
    )
    .expect("worker policy");
    let worker_cas = CasStore::open(&worker_dir).expect("worker cas");
    let worker_identity = make_identity(
        &account_id,
        &worker_id,
        "live-worker",
        &engine_url,
        &hub_url,
        &worker_token,
        &worker_keys,
    );
    let worker_hub =
        Arc::new(HubHttpClient::new(&hub_url, &worker_token).expect("worker hub client"));
    let peer_keys = Arc::new(StaticPeerResolver::from_public_keys([
        (submitter_id.clone(), submitter_keys.public()),
        (worker_id.clone(), worker_keys.public()),
    ]));
    let runner = Arc::new(FakeRunner::new(FakeRunPlan {
        stdout_lines: vec!["live-mcp-stdout\n".into()],
        stderr_lines: vec!["live-mcp-stderr\n".into()],
        write_outputs: vec![(
            "dist/report.txt".into(),
            b"verified-mcp-artifact\n".to_vec(),
        )],
        delay: Duration::from_millis(50),
        outcome: RunOutcome::Completed { exit_code: 0 },
    }));
    let worker_runtime = WorkerRuntime::new(
        worker_identity,
        worker_policy,
        worker_cas,
        worker_hub,
        peer_keys,
        runner,
        WorkerConfig {
            heartbeat_interval: Duration::from_secs(2),
            docker_available: true,
            ..WorkerConfig::default()
        },
        worker_dir.join("work"),
    );
    let worker_rx = shutdown_rx.clone();
    tasks.push(tokio::spawn(async move {
        let _ = worker_runtime.run_forever(worker_rx).await;
    }));

    // 4. Configure LiveHubBackend for the submitter & wait until the worker node is Ready.
    let sub_identity = make_identity(
        &account_id,
        &submitter_id,
        "mcp-submitter",
        &engine_url,
        &hub_url,
        &sub_token,
        &submitter_keys,
    );
    let keystore = Arc::new(MemoryKeyStore::default());
    keystore
        .save(&sub_identity)
        .expect("save submitter identity");
    let backend = Arc::new(LiveHubBackend::new(keystore));

    let ready_deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    loop {
        if let Ok(list) = backend.list_nodes().await
            && list
                .nodes
                .iter()
                .any(|n| n.device_id == worker_id && n.status == NodeStatus::Ready)
        {
            break;
        }
        assert!(
            tokio::time::Instant::now() < ready_deadline,
            "worker node failed to reach Ready on compute-hub"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    // 5. Drive compute-mcp over stdio (`tokio::io::duplex`) end-to-end.
    let (client_to_srv, srv_from_client) = tokio::io::duplex(64 * 1024);
    let (srv_to_client, client_from_srv) = tokio::io::duplex(64 * 1024);
    let (notif_tx, notif_rx) = mpsc::unbounded_channel();
    let server = Arc::new(
        McpServer::with_notifier(backend.clone(), notif_tx).with_disk_key_store(&mcp_data_dir),
    );
    let srv_handle = tokio::spawn(async move {
        serve_stdio(
            BufReader::new(srv_from_client),
            srv_to_client,
            server,
            notif_rx,
        )
        .await
    });

    let mut cw = client_to_srv;
    let mut cr = BufReader::new(client_from_srv);
    let mut notifs = Vec::new();

    // initialize
    send_stdio_line(
        &mut cw,
        &json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": { "clientInfo": { "name": "e2e-live-test" } }
        }),
    )
    .await;
    let init_resp = read_until_response(&mut cr, 1, &mut notifs).await;
    assert_eq!(
        init_resp["result"]["serverInfo"]["name"],
        "orbyn-compute-mcp"
    );

    // compute_nodes
    send_stdio_line(
        &mut cw,
        &json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": { "name": "compute_nodes", "arguments": {} }
        }),
    )
    .await;
    let nodes_resp = read_until_response(&mut cr, 2, &mut notifs).await;
    let nodes = nodes_resp["result"]["structuredContent"]["nodes"]
        .as_array()
        .expect("nodes array");
    assert!(nodes.iter().any(|n| n["device_id"] == worker_id));

    // compute_plan
    send_stdio_line(
        &mut cw,
        &json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "compute_plan",
                "arguments": {
                    "shards": [{ "id": "shard-0", "command": ["echo", "ok"] }]
                }
            }
        }),
    )
    .await;
    let plan_resp = read_until_response(&mut cr, 3, &mut notifs).await;
    assert_eq!(plan_resp["result"]["structuredContent"]["admissible"], true);
    assert_eq!(
        plan_resp["result"]["structuredContent"]["placements"][0]["selected_device_id"],
        worker_id
    );

    // compute_run (CreateTaskResult)
    send_stdio_line(
        &mut cw,
        &json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "compute_run",
                "_meta": { "progressToken": "live-tok-1" },
                "arguments": {
                    "command": ["sh", "-c", "echo live-mcp-stdout"]
                }
            }
        }),
    )
    .await;
    let run_resp = read_until_response(&mut cr, 4, &mut notifs).await;
    let task_id = run_resp["result"]["task"]["taskId"]
        .as_str()
        .expect("taskId")
        .to_owned();
    assert!(
        !notifs.is_empty(),
        "expected notifications/progress during compute_run"
    );

    // Poll tasks/get until completed.
    let mut rpc_id = 5i64;
    let poll_deadline = tokio::time::Instant::now() + Duration::from_secs(15);
    loop {
        send_stdio_line(
            &mut cw,
            &json!({
                "jsonrpc": "2.0",
                "id": rpc_id,
                "method": "tasks/get",
                "params": { "taskId": task_id }
            }),
        )
        .await;
        let poll_resp = read_until_response(&mut cr, rpc_id, &mut notifs).await;
        rpc_id += 1;
        let status = poll_resp["result"]["status"].as_str().expect("status");
        if status == "completed" {
            let shard_outputs = poll_resp["result"]["shard_outputs"]
                .as_array()
                .expect("shard_outputs");
            assert_eq!(shard_outputs.len(), 1);
            break;
        }
        assert!(
            status != "failed" && status != "cancelled",
            "unexpected terminal task status: {poll_resp}"
        );
        assert!(
            tokio::time::Instant::now() < poll_deadline,
            "timed out waiting for job {task_id} completion: {poll_resp}"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    // compute_logs via active stdio MCP server.
    send_stdio_line(
        &mut cw,
        &json!({
            "jsonrpc": "2.0",
            "id": rpc_id,
            "method": "tools/call",
            "params": {
                "name": "compute_logs",
                "arguments": { "job_id": task_id }
            }
        }),
    )
    .await;
    let logs_resp = read_until_response(&mut cr, rpc_id, &mut notifs).await;
    let logs_text = logs_resp["result"]["structuredContent"]["text"]
        .as_str()
        .expect("logs text");
    assert!(
        logs_text.contains("live-mcp-stdout"),
        "expected stdout in decrypted logs, got: {logs_text:?}"
    );
    assert!(
        logs_text.contains("live-mcp-stderr"),
        "expected stderr in decrypted logs, got: {logs_text:?}"
    );

    // Close stdio cleanly.
    drop(cw);
    let srv_res = tokio::time::timeout(Duration::from_secs(3), srv_handle)
        .await
        .expect("stdio server exit")
        .expect("stdio join");
    assert!(srv_res.is_ok(), "serve_stdio returned error: {srv_res:?}");

    // 6. Verify fresh McpServer (empty in-memory JobKeyStore, no disk store) unwraps job key
    //    using EnginePeerResolver pinned against mock Engine `/v1/devices`, then downloads &
    //    BLAKE3-verifies output artifacts via compute_artifacts.
    let fresh_server = Arc::new(McpServer::new(backend.clone()));
    let art_resp = fresh_server
        .handle_request(compute_mcp::JsonRpcRequest {
            jsonrpc: "2.0".into(),
            id: Some(json!(99)),
            method: "tools/call".into(),
            params: Some(json!({
                "name": "compute_artifacts",
                "arguments": {
                    "job_id": task_id,
                    "output_dir": out_dir.to_string_lossy(),
                }
            })),
        })
        .await
        .expect("compute_artifacts response");
    assert!(
        art_resp.error.is_none(),
        "unexpected compute_artifacts error: {:?}",
        art_resp.error
    );
    let art_sc = &art_resp.result.expect("art result")["structuredContent"];
    assert_eq!(art_sc["files_written"], 1);
    assert_eq!(
        std::fs::read(out_dir.join("dist/report.txt")).expect("read downloaded artifact"),
        b"verified-mcp-artifact\n"
    );

    // Clean shutdown.
    let _ = shutdown_tx.send(true);
    for task in tasks {
        let _ = tokio::time::timeout(Duration::from_secs(3), task).await;
    }
    let _ = std::fs::remove_dir_all(&temp_dir);
}
