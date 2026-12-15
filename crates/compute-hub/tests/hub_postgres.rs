//! Real Postgres integration tests for `compute-hub`.
//!
//! Run with:
//! `DATABASE_URL=postgres://orbyn:orbyn@127.0.0.1:15432/orbyn_compute_dev cargo test -p compute-hub --test hub_postgres -- --include-ignored`

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::Utc;
use compute_contracts::{
    ActiveLeaseRef, CasDigest, CasMissingRequest, CasMissingResponse, ClientShellMessage,
    CreatePairingCodeRequest, CreatePairingCodeResponse, DeviceRole, FailurePolicy,
    HubShellMessage, JobKind, JobListResponse, JobPriority, JobSpec, JobState, JobStatusResponse,
    LogsPageResponse, NodeBudget, NodeCapabilities, NodeClientMessage, NodeConnectProof,
    NodeControlAction, NodeListResponse, NodeServerMessage, NodeStatus, PolitenessMode,
    QueueStatusResponse, RedeemPairingCodeRequest, RedeemPairingCodeResponse,
    RemoteBudgetUpdateRequest, RemoteNodeControlRequest, RetryPolicy, SandboxKind,
    ShardConstraints, ShardEdge, ShardSpec, ShardState, SubmitJobRequest, SubmitJobResponse,
    UpdateJobPriorityRequest, WakeNodeResponse, WrappedKeyEnvelope,
};
use compute_crypto::{
    DeviceKeys, MAX_CHUNK_BYTES, ShellCipher, ShellEphemeralKeypair, ShellRole, sign_connect_proof,
    sign_shell_open, sign_shell_ready, verify_shell_open, verify_shell_ready,
};
use compute_hub::{
    DeviceState, HubConfig, HubError, HubState, MockSessionVerifier, VerifiedSession, connect_pool,
    db, migrate, router, scheduler,
};
use futures_util::{SinkExt, StreamExt};
use reqwest::StatusCode;
use sqlx::PgPool;
use tokio::sync::Mutex;
use tokio_tungstenite::tungstenite::Message;
use uuid::Uuid;

const GIB: u64 = 1024 * 1024 * 1024;
type WsSocket =
    tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>;

static DB_GUARD: OnceLock<Mutex<()>> = OnceLock::new();

fn db_guard() -> &'static Mutex<()> {
    DB_GUARD.get_or_init(|| Mutex::new(()))
}

struct TestHub {
    base_url: String,
    ws_base: String,
    state: HubState,
    verifier: Arc<MockSessionVerifier>,
    cas_dir: PathBuf,
    shutdown_tx: tokio::sync::watch::Sender<bool>,
}

impl Drop for TestHub {
    fn drop(&mut self) {
        let _ = self.shutdown_tx.send(true);
        let _ = std::fs::remove_dir_all(&self.cas_dir);
    }
}

fn test_config(database_url: String, cas_dir: PathBuf) -> HubConfig {
    let map: HashMap<&str, String> = HashMap::from([
        ("COMPUTE_DATABASE_URL", database_url),
        ("ORBYN_ENGINE_INTERNAL_URL", "http://127.0.0.1:18082".into()),
        ("COMPUTE_BIND", "127.0.0.1:0".into()),
        ("COMPUTE_CAS_DIR", cas_dir.to_string_lossy().into_owned()),
        ("COMPUTE_CAS_MAX_BYTES", (20 * 1024 * 1024).to_string()),
        ("COMPUTE_CAS_TTL_SECS", "604800".into()),
        ("COMPUTE_STARTUP_GRACE_SECS", "45".into()),
        ("COMPUTE_ENGINE_OUTAGE_GRACE_SECS", "1".into()),
        ("COMPUTE_LEASE_TTL_SECS", "30".into()),
        ("COMPUTE_SWEEP_INTERVAL_MS", "150".into()),
        ("COMPUTE_WS_PING_SECS", "30".into()),
        ("COMPUTE_WS_IDLE_SECS", "90".into()),
        ("COMPUTE_SESSION_RECHECK_SECS", "1".into()),
    ]);
    HubConfig::from_lookup(|k| map.get(k).cloned()).expect("test config")
}

async fn setup_clean_db() -> (String, PgPool) {
    let url = std::env::var("DATABASE_URL")
        .or_else(|_| std::env::var("COMPUTE_DATABASE_URL"))
        .expect("DATABASE_URL must be set for ignored Postgres tests");
    let cfg = test_config(url.clone(), std::env::temp_dir().join("unused"));
    let pool = connect_pool(&cfg).await.expect("connect pool");
    migrate(&pool).await.expect("migrate");
    sqlx::query(
        "TRUNCATE nodes, jobs, account_queue_state, cas_objects, cas_scoped_objects, account_objects, submitter_claims, compute_aok_head, shard_duration_stats, action_cache, pairing_codes, scoped_workers RESTART IDENTITY CASCADE",
    )
    .execute(&pool)
    .await
    .expect("truncate");
    (url, pool)
}

async fn start_hub_with_config(cfg: HubConfig, pool: PgPool) -> TestHub {
    let verifier = Arc::new(MockSessionVerifier::new());
    let state = HubState::new(cfg.clone(), pool, verifier.clone());
    let app = router(state.clone());

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("addr");
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);

    let bg_state = state.clone();
    tokio::spawn(scheduler::run_background(bg_state, shutdown_rx));

    let mut srv_rx = shutdown_tx.subscribe();
    tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
        )
        .with_graceful_shutdown(async move {
            let _ = srv_rx.wait_for(|d| *d).await;
        })
        .await;
    });

    TestHub {
        base_url: format!("http://{addr}"),
        ws_base: format!("ws://{addr}"),
        state,
        verifier,
        cas_dir: cfg.cas_dir,
        shutdown_tx,
    }
}

fn temp_cas_dir(tag: &str) -> PathBuf {
    std::env::temp_dir().join(format!("orbyn-compute-hub-test-{tag}-{}", Uuid::new_v4()))
}

fn ready_caps() -> NodeCapabilities {
    NodeCapabilities {
        os: "linux".into(),
        arch: "x86_64".into(),
        runtimes: vec!["docker".into(), "rust".into()],
        cpu_cores: 16,
        total_memory_bytes: 32 * GIB,
        gpu_devices: vec![],
        total_vram_bytes: 0,
        on_battery: false,
        user_idle: false,
        disk_pressure: false,
        has_container_runtime: true,
        warm_cas_digests: vec![],
        lan_endpoint: None,
        ..NodeCapabilities::default()
    }
}

fn ready_budget(sharing_enabled: bool) -> NodeBudget {
    NodeBudget {
        sharing_enabled,
        politeness_mode: PolitenessMode::Dedicated,
        max_cpu_cores: 16,
        max_cpu_percent: 100,
        max_memory_bytes: 32 * GIB,
        gpu_enabled: false,
        max_vram_bytes: 0,
        max_storage_bytes: 100 * GIB,
        max_job_scratch_bytes: 20 * GIB,
        sandbox: SandboxKind::Container,
        allow_bridge_network: false,
        max_job_timeout_secs: 1800,
        free_cpu_cores: 16,
        free_memory_bytes: 32 * GIB,
        free_vram_bytes: 0,
        free_storage_bytes: 100 * GIB,
        ..NodeBudget::default()
    }
}

fn register_device(
    verifier: &MockSessionVerifier,
    token: &str,
    account_id: &str,
    device_id: &str,
) -> DeviceKeys {
    let keys = DeviceKeys::generate().expect("keys");
    let pubk = keys.public();
    verifier.insert(
        token,
        VerifiedSession {
            account_id: account_id.into(),
            device_id: device_id.into(),
            device_state: DeviceState::Trusted,
            app: Some("compute".into()),
            signing_key: pubk.signing,
            agreement_key: pubk.agreement,
        },
    );
    keys
}

async fn next_ws_msg(socket: &mut WsSocket) -> NodeServerMessage {
    loop {
        let frame = tokio::time::timeout(Duration::from_secs(5), socket.next())
            .await
            .expect("ws timeout")
            .expect("ws stream open")
            .expect("ws ok");
        match frame {
            Message::Text(text) => {
                let msg: NodeServerMessage = serde_json::from_str(&text).expect("parse server msg");
                if matches!(msg, NodeServerMessage::Ping { .. }) {
                    let _ = send_ws_msg(socket, &NodeClientMessage::Pong { ts_unix_ms: 0 }).await;
                    continue;
                }
                return msg;
            }
            Message::Ping(p) => {
                let _ = socket.send(Message::Pong(p)).await;
            }
            other => panic!("unexpected ws frame: {other:?}"),
        }
    }
}

async fn send_ws_msg(socket: &mut WsSocket, msg: &NodeClientMessage) {
    let json = serde_json::to_string(msg).expect("serialize client msg");
    socket
        .send(Message::Text(json.into()))
        .await
        .expect("send ws");
}

#[allow(clippy::too_many_arguments)]
async fn connect_and_auth_node(
    hub: &TestHub,
    token: &str,
    account_id: &str,
    device_id: &str,
    keys: &DeviceKeys,
    role: DeviceRole,
    budget: NodeBudget,
    active_leases: Vec<ActiveLeaseRef>,
) -> (WsSocket, NodeStatus, Vec<ActiveLeaseRef>) {
    connect_and_auth_node_with_caps(
        hub,
        token,
        account_id,
        device_id,
        keys,
        role,
        ready_caps(),
        budget,
        active_leases,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn connect_and_auth_node_with_caps(
    hub: &TestHub,
    token: &str,
    account_id: &str,
    device_id: &str,
    keys: &DeviceKeys,
    role: DeviceRole,
    capabilities: NodeCapabilities,
    budget: NodeBudget,
    active_leases: Vec<ActiveLeaseRef>,
) -> (WsSocket, NodeStatus, Vec<ActiveLeaseRef>) {
    let (mut socket, _) = tokio_tungstenite::connect_async(format!("{}/v1/nodes/ws", hub.ws_base))
        .await
        .expect("ws connect");

    let challenge = match next_ws_msg(&mut socket).await {
        NodeServerMessage::Challenge { challenge } => challenge,
        other => panic!("expected Challenge, got {other:?}"),
    };
    let nonce_vec = URL_SAFE_NO_PAD
        .decode(challenge.nonce_b64.as_bytes())
        .expect("nonce b64");
    let nonce: [u8; 32] = nonce_vec.try_into().expect("nonce 32");
    let now = Utc::now().timestamp();
    let sig = sign_connect_proof(keys, account_id, device_id, &nonce, now).expect("sign");

    send_ws_msg(
        &mut socket,
        &NodeClientMessage::Authenticate {
            proof: NodeConnectProof {
                account_id: account_id.into(),
                device_id: device_id.into(),
                device_name: None,
                nonce_b64: challenge.nonce_b64,
                signed_at_unix: now,
                signature_b64: URL_SAFE_NO_PAD.encode(sig),
                bearer_token: Some(token.into()),
                scoped_cert: None,
                role,
                capabilities,
                active_budget: budget,
                active_leases,
            },
        },
    )
    .await;

    match next_ws_msg(&mut socket).await {
        NodeServerMessage::Authenticated {
            device_id: got_id,
            status,
            reattached_leases,
        } => {
            assert_eq!(got_id, device_id);
            (socket, status, reattached_leases)
        }
        other => panic!("expected Authenticated, got {other:?}"),
    }
}

fn sample_submit_request(
    recipients: Vec<String>,
    queue_timeout_secs: u64,
    idempotency_key: Option<String>,
    constraints: ShardConstraints,
    retry_policy: RetryPolicy,
) -> SubmitJobRequest {
    let wrapped_keys = recipients
        .iter()
        .map(|d| WrappedKeyEnvelope {
            device_id: d.clone(),
            ephemeral_public: "ZXBo".into(),
            ciphertext: "Y3Q".into(),
            sender_signing_key: "c2s".into(),
            signature: "c2ln".into(),
        })
        .collect();
    SubmitJobRequest {
        job: JobSpec {
            job_id: String::new(),
            account_id: String::new(),
            submitter_device_id: String::new(),
            kind: JobKind::Single,
            priority: JobPriority::Batch,
            retry_policy,
            failure_policy: FailurePolicy::FailFast,
            queue_timeout_secs,
            manifest_digest: None,
            manifest_version: 1,
            wrapped_key_recipients: recipients,
            idempotency_key,
            cache_policy: None,
            shards: vec![ShardSpec {
                shard_id: "s1".into(),
                shard_index: 0,
                shard_key_hash: "h1".into(),
                estimated_ms: 100,
                max_attempts: 2,
                constraints,
                ..ShardSpec::default()
            }],
            edges: vec![],
        },
        wrapped_keys,
        sealed_manifest: "bWFuaWZlc3Q".into(),
        manifest: None,
    }
}

#[tokio::test]
#[ignore = "needs DATABASE_URL"]
async fn successful_shard_durations_change_ready_order_across_submissions() {
    let _guard = db_guard().lock().await;
    let (_, pool) = setup_clean_db().await;
    db::upsert_connected_node(
        &pool,
        "acct",
        "n1",
        None,
        DeviceRole::Node,
        &ready_caps(),
        ready_budget(true),
    )
    .await
    .expect("register node");
    let mut request = sample_submit_request(
        vec!["n1".into()],
        60,
        None,
        ShardConstraints::default(),
        RetryPolicy::Idempotent,
    );
    let key = blake3::hash(b"learned").to_hex().to_string();
    request.job.shards[0].shard_key_hash = key.clone();
    request.job.shards[0].estimated_ms = 0;

    for (expected, observed) in [(15_000, 35_000), (35_000, 25_000)] {
        let (job, _) = db::submit_job(&pool, "acct", "client", request.clone())
            .await
            .expect("submit");
        let ready = db::load_ready_candidates(&pool, 1).await.expect("load");
        assert_eq!(ready[0].shard.shard_key_hash, key);
        assert_eq!(ready[0].shard.estimated_ms, expected);
        let lease = db::grant_lease_for_ready_shard(&pool, &job.job_id, "s1", "n1", 30)
            .await
            .expect("grant")
            .expect("lease");
        for state in [ShardState::Staging, ShardState::Running] {
            db::update_shard_progress(&pool, "n1", &job.job_id, "s1", lease.lease_id, state)
                .await
                .expect("advance shard");
        }
        db::complete_shard(
            &pool,
            "n1",
            &job.job_id,
            "s1",
            lease.lease_id,
            None,
            observed,
        )
        .await
        .expect("complete");
    }

    // The learned shard now has a different ID and follows a cold shard in the request.
    request.job.kind = JobKind::Fanout;
    let learned = ShardSpec {
        shard_id: "s2".into(),
        shard_index: 1,
        ..request.job.shards[0].clone()
    };
    request.job.shards[0].shard_key_hash = blake3::hash(b"cold").to_hex().to_string();
    request.job.shards.push(learned);
    db::submit_job(&pool, "acct", "client", request)
        .await
        .expect("submit fanout");
    let ready = db::load_ready_candidates(&pool, 2)
        .await
        .expect("load fanout");
    assert_eq!(ready.len(), 2);
    assert_eq!(ready[0].shard.shard_id, "s2");
    assert_eq!(ready[0].shard.estimated_ms, 32_000); // 70% of 35s + 30% of 25s.
    assert_eq!(ready[1].shard.estimated_ms, 15_000);
}

#[tokio::test]
#[ignore = "needs DATABASE_URL"]
async fn submission_admission_idempotency_and_waiting_for_node_wakeup() {
    let _guard = db_guard().lock().await;
    let (url, pool) = setup_clean_db().await;
    let hub = start_hub_with_config(test_config(url, temp_cas_dir("admit")), pool).await;
    let client = reqwest::Client::new();

    let submit_keys = register_device(&hub.verifier, "tok-laptop", "acct-1", "laptop-1");
    let node_keys = register_device(&hub.verifier, "tok-node", "acct-1", "node-1");

    // 1. No capable node -> 400 no_capable_node.
    let bad_req = sample_submit_request(
        vec!["node-1".into()],
        60,
        None,
        ShardConstraints {
            os: Some("linux".into()),
            ..ShardConstraints::default()
        },
        RetryPolicy::Idempotent,
    );
    let resp = client
        .post(format!("{}/v1/jobs", hub.base_url))
        .bearer_auth("tok-laptop")
        .json(&bad_req)
        .send()
        .await
        .expect("send");
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    let body: serde_json::Value = resp.json().await.expect("json");
    assert_eq!(body["code"], "no_capable_node");

    // Register node-1 via WS, then disconnect so it is Offline in Postgres.
    let (mut ws_node, st, _) = connect_and_auth_node(
        &hub,
        "tok-node",
        "acct-1",
        "node-1",
        &node_keys,
        DeviceRole::Node,
        ready_budget(true),
        vec![],
    )
    .await;
    assert_eq!(st, NodeStatus::Ready);
    let _ = ws_node.close(None).await;
    tokio::time::sleep(Duration::from_millis(100)).await;

    // 2. Offline node with queue_timeout_secs == 0 -> 503 matching_nodes_offline.
    let no_wait_req = sample_submit_request(
        vec!["node-1".into()],
        0,
        None,
        ShardConstraints {
            os: Some("linux".into()),
            ..ShardConstraints::default()
        },
        RetryPolicy::Idempotent,
    );
    let resp = client
        .post(format!("{}/v1/jobs", hub.base_url))
        .bearer_auth("tok-laptop")
        .json(&no_wait_req)
        .send()
        .await
        .expect("send");
    assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
    let err_body: serde_json::Value = resp.json().await.expect("json");
    assert_eq!(err_body["code"], "matching_nodes_offline");

    // 3. Offline node with queue_timeout_secs > 0 -> WaitingForNode + idempotency replay.
    let wait_req = sample_submit_request(
        vec!["node-1".into()],
        30,
        Some("idem-key-1".into()),
        ShardConstraints {
            os: Some("linux".into()),
            ..ShardConstraints::default()
        },
        RetryPolicy::Idempotent,
    );
    let resp1 = client
        .post(format!("{}/v1/jobs", hub.base_url))
        .bearer_auth("tok-laptop")
        .json(&wait_req)
        .send()
        .await
        .expect("send1");
    assert_eq!(resp1.status(), StatusCode::CREATED);
    let sub1: SubmitJobResponse = resp1.json().await.expect("sub1");
    assert!(!sub1.replayed);
    assert_eq!(sub1.state, JobState::WaitingForNode);
    assert_eq!(sub1.shards[0].state, ShardState::WaitingForNode);

    // Replay same idempotency_key -> replayed: true, same job_id.
    let resp2 = client
        .post(format!("{}/v1/jobs", hub.base_url))
        .bearer_auth("tok-laptop")
        .json(&wait_req)
        .send()
        .await
        .expect("send2");
    assert_eq!(resp2.status(), StatusCode::OK);
    let sub2: SubmitJobResponse = resp2.json().await.expect("sub2");
    assert!(sub2.replayed);
    assert_eq!(sub2.job_id, sub1.job_id);

    // 4. Node reconnects Ready -> WaitingForNode wakes up and leases shard!
    let (mut ws_node2, st2, _) = connect_and_auth_node(
        &hub,
        "tok-node",
        "acct-1",
        "node-1",
        &node_keys,
        DeviceRole::Node,
        ready_budget(true),
        vec![],
    )
    .await;
    assert_eq!(st2, NodeStatus::Ready);

    let assigned = next_ws_msg(&mut ws_node2).await;
    match assigned {
        NodeServerMessage::LeaseAssign { lease, shard, .. } => {
            assert_eq!(lease.job_id, sub1.job_id);
            assert_eq!(shard.shard_id, "s1");
            assert_eq!(lease.attempt, 1);
        }
        other => panic!("expected LeaseAssign after wake-up, got {other:?}"),
    }

    // Also confirm laptop-1 cannot enable sharing via PUT /v1/nodes/{id}/budget when role=client.
    let (mut ws_client, client_st, _) = connect_and_auth_node(
        &hub,
        "tok-laptop",
        "acct-1",
        "laptop-1",
        &submit_keys,
        DeviceRole::Client,
        ready_budget(true),
        vec![],
    )
    .await;
    assert_eq!(client_st, NodeStatus::Paused);
    let budget_resp = client
        .put(format!("{}/v1/nodes/laptop-1/budget", hub.base_url))
        .bearer_auth("tok-laptop")
        .json(&RemoteBudgetUpdateRequest {
            budget: ready_budget(true),
            max_concurrent_leases: None,
        })
        .send()
        .await
        .expect("budget");
    assert_eq!(budget_resp.status(), StatusCode::FORBIDDEN);
    let _ = ws_client.close(None).await;
    let _ = ws_node2.close(None).await;
}

#[tokio::test]
#[ignore = "needs DATABASE_URL"]
async fn lease_grant_stale_409_rejection_and_logs_pagination() {
    let _guard = db_guard().lock().await;
    let (url, pool) = setup_clean_db().await;
    let mut cfg = test_config(url, temp_cas_dir("lease"));
    cfg.lease_ttl_secs = 1; // fast 1s TTL to test expiry + reassignment
    let hub = start_hub_with_config(cfg, pool.clone()).await;
    let client = reqwest::Client::new();

    let _submit_keys = register_device(&hub.verifier, "tok-laptop", "acct-1", "laptop-1");
    let n1_keys = register_device(&hub.verifier, "tok-n1", "acct-1", "n1");
    let n2_keys = register_device(&hub.verifier, "tok-n2", "acct-1", "n2");

    let (mut ws1, _, _) = connect_and_auth_node(
        &hub,
        "tok-n1",
        "acct-1",
        "n1",
        &n1_keys,
        DeviceRole::Node,
        ready_budget(true),
        vec![],
    )
    .await;

    let req = sample_submit_request(
        vec!["n1".into(), "n2".into()],
        60,
        None,
        ShardConstraints::default(),
        RetryPolicy::Idempotent,
    );
    let sub: SubmitJobResponse = client
        .post(format!("{}/v1/jobs", hub.base_url))
        .bearer_auth("tok-laptop")
        .json(&req)
        .send()
        .await
        .expect("submit")
        .json()
        .await
        .expect("json");

    let l1 = match next_ws_msg(&mut ws1).await {
        NodeServerMessage::LeaseAssign { lease, .. } => lease,
        other => panic!("expected L1, got {other:?}"),
    };
    send_ws_msg(
        &mut ws1,
        &NodeClientMessage::ShardProgress {
            job_id: sub.job_id.clone(),
            shard_id: "s1".into(),
            lease_id: l1.lease_id,
            state: ShardState::Staging,
        },
    )
    .await;
    send_ws_msg(
        &mut ws1,
        &NodeClientMessage::ShardProgress {
            job_id: sub.job_id.clone(),
            shard_id: "s1".into(),
            lease_id: l1.lease_id,
            state: ShardState::Running,
        },
    )
    .await;
    tokio::time::sleep(Duration::from_millis(80)).await;

    // Sleep past 1s TTL + sweeper tick without heartbeat so L1 expires and re-queues.
    let _ = ws1.close(None).await;
    tokio::time::sleep(Duration::from_millis(1400)).await;

    let (mut ws2, _, _) = connect_and_auth_node(
        &hub,
        "tok-n2",
        "acct-1",
        "n2",
        &n2_keys,
        DeviceRole::Node,
        ready_budget(true),
        vec![],
    )
    .await;

    let l2 = match next_ws_msg(&mut ws2).await {
        NodeServerMessage::LeaseAssign { lease, .. } => lease,
        other => panic!("expected L2, got {other:?}"),
    };
    assert!(l2.lease_id > l1.lease_id);
    assert_eq!(l2.attempt, 2);

    // n1 reconnects and tries to commit stale L1 -> rejected with LeaseRevoked(lease_superseded)
    // and db::complete_shard returns HubError::LeaseSuperseded (HTTP 409).
    let stale_err = db::complete_shard(&pool, "n1", &sub.job_id, "s1", l1.lease_id, None, 10)
        .await
        .expect_err("stale lease must be rejected");
    assert!(matches!(stale_err, HubError::LeaseSuperseded { .. }));
    let resp = axum::response::IntoResponse::into_response(stale_err);
    assert_eq!(resp.status(), axum::http::StatusCode::CONFLICT);

    let (mut ws1_reconn, _, _) = connect_and_auth_node(
        &hub,
        "tok-n1",
        "acct-1",
        "n1",
        &n1_keys,
        DeviceRole::Node,
        ready_budget(true),
        vec![],
    )
    .await;
    send_ws_msg(
        &mut ws1_reconn,
        &NodeClientMessage::ShardCompleted {
            timings: None,
            job_id: sub.job_id.clone(),
            shard_id: "s1".into(),
            lease_id: l1.lease_id,
            output_digest: None,
            duration_ms: 50,
        },
    )
    .await;
    match next_ws_msg(&mut ws1_reconn).await {
        NodeServerMessage::LeaseRevoked {
            lease_id, reason, ..
        } => {
            assert_eq!(lease_id, l1.lease_id);
            assert_eq!(reason, "lease_superseded");
        }
        other => panic!("expected LeaseRevoked, got {other:?}"),
    }

    // L2 progresses, streams logs (>64 KiB total across 3 frames), and completes cleanly.
    send_ws_msg(
        &mut ws2,
        &NodeClientMessage::ShardProgress {
            job_id: sub.job_id.clone(),
            shard_id: "s1".into(),
            lease_id: l2.lease_id,
            state: ShardState::Staging,
        },
    )
    .await;
    send_ws_msg(
        &mut ws2,
        &NodeClientMessage::ShardProgress {
            job_id: sub.job_id.clone(),
            shard_id: "s1".into(),
            lease_id: l2.lease_id,
            state: ShardState::Running,
        },
    )
    .await;
    let big_frame = "A".repeat(30 * 1024);
    for seq in 1..=3 {
        send_ws_msg(
            &mut ws2,
            &NodeClientMessage::LogFrame {
                job_id: sub.job_id.clone(),
                shard_id: "s1".into(),
                lease_id: l2.lease_id,
                seq,
                sealed_frame_b64: big_frame.clone(),
            },
        )
        .await;
    }
    send_ws_msg(
        &mut ws2,
        &NodeClientMessage::ShardCompleted {
            timings: None,
            job_id: sub.job_id.clone(),
            shard_id: "s1".into(),
            lease_id: l2.lease_id,
            output_digest: Some(CasDigest {
                blake3_hex: "b".repeat(64),
                size_bytes: 123,
            }),
            duration_ms: 200,
        },
    )
    .await;
    tokio::time::sleep(Duration::from_millis(120)).await;

    let status: JobStatusResponse = client
        .get(format!("{}/v1/jobs/{}", hub.base_url, sub.job_id))
        .bearer_auth("tok-laptop")
        .send()
        .await
        .expect("get job")
        .json()
        .await
        .expect("json");
    assert_eq!(status.state, JobState::Completed);

    // Logs page 1 must enforce <= 64 KiB (2 frames * 30 KiB = 60 KiB <= 64 KiB; 3rd spills to page 2).
    let page1: LogsPageResponse = client
        .get(format!("{}/v1/jobs/{}/logs", hub.base_url, sub.job_id))
        .bearer_auth("tok-laptop")
        .send()
        .await
        .expect("logs1")
        .json()
        .await
        .expect("logs1 json");
    assert_eq!(page1.frames.len(), 2);
    assert!(page1.has_more);
    let cursor = page1.next_cursor.expect("cursor");

    let page2: LogsPageResponse = client
        .get(format!(
            "{}/v1/jobs/{}/logs?after={cursor}",
            hub.base_url, sub.job_id
        ))
        .bearer_auth("tok-laptop")
        .send()
        .await
        .expect("logs2")
        .json()
        .await
        .expect("logs2 json");
    assert_eq!(page2.frames.len(), 1);
    assert!(!page2.has_more);

    let _ = ws2.close(None).await;
    let _ = ws1_reconn.close(None).await;
}

#[tokio::test]
#[ignore = "needs DATABASE_URL"]
async fn startup_grace_45s_reattach_and_engine_outage_120s_vs_401_revoke() {
    let _guard = db_guard().lock().await;
    let (url, pool) = setup_clean_db().await;

    // Seed a pre-existing node, job, shard, and active lease created BEFORE Hub startup.
    let n1_keys = DeviceKeys::generate().expect("keys");
    db::upsert_connected_node(
        &pool,
        "acct-1",
        "n1",
        Some("node-1"),
        DeviceRole::Node,
        &ready_caps(),
        ready_budget(true),
    )
    .await
    .expect("upsert");

    let req = sample_submit_request(
        vec!["n1".into()],
        60,
        None,
        ShardConstraints::default(),
        RetryPolicy::Idempotent,
    );
    let (sub, _) = db::submit_job(&pool, "acct-1", "laptop-1", req)
        .await
        .expect("submit");
    let lease = db::grant_lease_for_ready_shard(&pool, &sub.job_id, "s1", "n1", 30)
        .await
        .expect("grant")
        .expect("lease");
    db::update_shard_progress(
        &pool,
        "n1",
        &sub.job_id,
        "s1",
        lease.lease_id,
        ShardState::Staging,
    )
    .await
    .expect("staging");
    db::update_shard_progress(
        &pool,
        "n1",
        &sub.job_id,
        "s1",
        lease.lease_id,
        ShardState::Running,
    )
    .await
    .expect("running");
    // Simulate lease expiry shortly before Hub restart so 45s startup grace protects it.
    sqlx::query("UPDATE leases SET expires_at = now() - interval '3 seconds' WHERE lease_id = $1")
        .bind(i64::try_from(lease.lease_id).expect("i64"))
        .execute(&pool)
        .await
        .expect("expire");

    // Boot Hub with 45s startup grace, 1s session recheck, 2s engine outage grace.
    let mut cfg = test_config(url, temp_cas_dir("grace"));
    cfg.startup_grace_secs = 45;
    cfg.session_recheck_secs = 1;
    cfg.engine_outage_grace_secs = 2;
    let hub = start_hub_with_config(cfg, pool.clone()).await;

    let pubk = n1_keys.public();
    hub.verifier.insert(
        "tok-n1",
        VerifiedSession {
            account_id: "acct-1".into(),
            device_id: "n1".into(),
            device_state: DeviceState::Trusted,
            app: Some("compute".into()),
            signing_key: pubk.signing,
            agreement_key: pubk.agreement,
        },
    );

    // Wait two sweep ticks to prove the 45s startup grace prevents sweeping the pre-existing lease.
    tokio::time::sleep(Duration::from_millis(350)).await;

    let active_ref = ActiveLeaseRef {
        job_id: sub.job_id.clone(),
        shard_id: "s1".into(),
        lease_id: lease.lease_id,
    };
    let (mut ws, _st, reattached) = connect_and_auth_node(
        &hub,
        "tok-n1",
        "acct-1",
        "n1",
        &n1_keys,
        DeviceRole::Node,
        ready_budget(true),
        vec![active_ref.clone()],
    )
    .await;
    assert_eq!(reattached, vec![active_ref]);

    // Test 5xx transient outage grace: keep existing WS alive during < 2s outage while blocking new handshakes.
    hub.verifier
        .set_transient_outage(Some("orbyn-engine 503".into()));
    let (mut blocked_ws, _) =
        tokio_tungstenite::connect_async(format!("{}/v1/nodes/ws", hub.ws_base))
            .await
            .expect("ws connect");
    let ch = match next_ws_msg(&mut blocked_ws).await {
        NodeServerMessage::Challenge { challenge } => challenge,
        other => panic!("expected challenge, got {other:?}"),
    };
    let nonce: [u8; 32] = URL_SAFE_NO_PAD
        .decode(ch.nonce_b64.as_bytes())
        .expect("b64")
        .try_into()
        .expect("32");
    let now = Utc::now().timestamp();
    let sig = sign_connect_proof(&n1_keys, "acct-1", "n1", &nonce, now).expect("sig");
    send_ws_msg(
        &mut blocked_ws,
        &NodeClientMessage::Authenticate {
            proof: NodeConnectProof {
                account_id: "acct-1".into(),
                device_id: "n1".into(),
                device_name: Some("node-1".into()),
                nonce_b64: ch.nonce_b64,
                signed_at_unix: now,
                signature_b64: URL_SAFE_NO_PAD.encode(sig),
                bearer_token: Some("tok-n1".into()),
                scoped_cert: None,
                role: DeviceRole::Node,
                capabilities: ready_caps(),
                active_budget: ready_budget(true),
                active_leases: vec![],
            },
        },
    )
    .await;
    match next_ws_msg(&mut blocked_ws).await {
        NodeServerMessage::Error { error } => assert_eq!(error.code, "engine_unavailable"),
        other => panic!("expected engine_unavailable, got {other:?}"),
    }

    // Recover engine before 2s grace expires -> existing ws survives!
    tokio::time::sleep(Duration::from_millis(1200)).await;
    hub.verifier.set_transient_outage(None);
    send_ws_msg(
        &mut ws,
        &NodeClientMessage::Heartbeat {
            capabilities: ready_caps(),
            active_budget: ready_budget(true),
            active_leases: vec![],
            device_name: None,
        },
    )
    .await;

    // Now test explicit 401 session revocation -> immediate WS close (1008), node Revoked, shard requeued!
    hub.verifier.revoke("tok-n1");
    let frame = tokio::time::timeout(Duration::from_secs(4), async {
        loop {
            match ws.next().await {
                Some(Ok(Message::Text(txt))) => {
                    let msg: NodeServerMessage = serde_json::from_str(&txt).expect("parse");
                    if let NodeServerMessage::Error { error } = msg {
                        return error.code;
                    }
                }
                Some(Ok(Message::Close(_))) => return "closed".into(),
                other => panic!("unexpected during revoke: {other:?}"),
            }
        }
    })
    .await
    .expect("revoke timeout");
    assert_eq!(frame, "unauthorized");

    tokio::time::sleep(Duration::from_millis(100)).await;
    let node = db::get_account_node(&pool, "acct-1", "n1")
        .await
        .expect("get node")
        .expect("node");
    assert_eq!(node.status, NodeStatus::Revoked);

    let status = db::get_job_status(&pool, "acct-1", &sub.job_id)
        .await
        .expect("job");
    assert_eq!(status.shards[0].state, ShardState::Queued);
}

#[tokio::test]
#[ignore = "needs DATABASE_URL"]
async fn cas_upload_missing_get_and_8_mib_limit() {
    let _guard = db_guard().lock().await;
    let (url, pool) = setup_clean_db().await;
    let hub = start_hub_with_config(test_config(url, temp_cas_dir("cas")), pool).await;
    let client = reqwest::Client::new();
    let _keys = register_device(&hub.verifier, "tok-1", "acct-1", "dev-1");

    let hash_small = blake3::hash(b"cipher-1").to_hex().to_string();
    let hash_max = blake3::hash(b"cipher-8mib").to_hex().to_string();
    let hash_over = blake3::hash(b"cipher-over").to_hex().to_string();

    // Missing check reports all digests initially.
    let missing: CasMissingResponse = client
        .post(format!("{}/v1/cas/missing", hub.base_url))
        .bearer_auth("tok-1")
        .json(&CasMissingRequest {
            digests: vec![hash_small.clone(), hash_max.clone()],
        })
        .send()
        .await
        .expect("missing")
        .json()
        .await
        .expect("json");
    assert_eq!(missing.missing, vec![hash_small.clone(), hash_max.clone()]);

    // Upload small chunk and exact 8 MiB chunk -> 204.
    let put_small = client
        .put(format!("{}/v1/cas/{hash_small}", hub.base_url))
        .bearer_auth("tok-1")
        .body(b"opaque-ciphertext-bytes".to_vec())
        .send()
        .await
        .expect("put small");
    assert_eq!(put_small.status(), StatusCode::NO_CONTENT);

    let exact_8mib = vec![0xABu8; MAX_CHUNK_BYTES];
    let put_8mib = client
        .put(format!("{}/v1/cas/{hash_max}", hub.base_url))
        .bearer_auth("tok-1")
        .body(exact_8mib.clone())
        .send()
        .await
        .expect("put 8mib");
    assert_eq!(put_8mib.status(), StatusCode::NO_CONTENT);

    // > 8 MiB chunk rejected with 413 payload_too_large.
    let over_8mib = vec![0xCDu8; MAX_CHUNK_BYTES + 1];
    let put_over = client
        .put(format!("{}/v1/cas/{hash_over}", hub.base_url))
        .bearer_auth("tok-1")
        .body(over_8mib)
        .send()
        .await
        .expect("put over");
    assert_eq!(put_over.status(), StatusCode::PAYLOAD_TOO_LARGE);

    // Missing check now returns empty.
    let missing_after: CasMissingResponse = client
        .post(format!("{}/v1/cas/missing", hub.base_url))
        .bearer_auth("tok-1")
        .json(&CasMissingRequest {
            digests: vec![hash_small.clone(), hash_max.clone()],
        })
        .send()
        .await
        .expect("missing after")
        .json()
        .await
        .expect("json");
    assert!(missing_after.missing.is_empty());

    // GET /v1/cas/{hash} returns exact ciphertext bytes.
    let got = client
        .get(format!("{}/v1/cas/{hash_small}", hub.base_url))
        .bearer_auth("tok-1")
        .send()
        .await
        .expect("get small");
    assert_eq!(got.status(), StatusCode::OK);
    assert_eq!(
        got.bytes().await.expect("bytes").as_ref(),
        b"opaque-ciphertext-bytes"
    );

    // GET /v1/nodes & POST /v1/nodes/{id}/control smoke check.
    let nodes: NodeListResponse = client
        .get(format!("{}/v1/nodes", hub.base_url))
        .bearer_auth("tok-1")
        .send()
        .await
        .expect("nodes")
        .json()
        .await
        .expect("json");
    assert!(nodes.nodes.is_empty());

    let ctrl = client
        .post(format!("{}/v1/nodes/missing-node/control", hub.base_url))
        .bearer_auth("tok-1")
        .json(&RemoteNodeControlRequest {
            action: NodeControlAction::Pause,
        })
        .send()
        .await
        .expect("ctrl");
    assert_eq!(ctrl.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
#[ignore = "needs DATABASE_URL"]
async fn health_ready_cancel_at_most_once_and_cas_quota_ttl() {
    let _guard = db_guard().lock().await;
    let (url, pool) = setup_clean_db().await;
    let mut cfg = test_config(url, temp_cas_dir("quota"));
    cfg.cas_max_bytes = 100;
    cfg.lease_ttl_secs = 1;
    let hub = start_hub_with_config(cfg, pool.clone()).await;
    let client = reqwest::Client::new();

    // /health & /ready return 200.
    let health = client
        .get(format!("{}/health", hub.base_url))
        .send()
        .await
        .expect("health");
    assert_eq!(health.status(), StatusCode::OK);
    let ready = client
        .get(format!("{}/ready", hub.base_url))
        .send()
        .await
        .expect("ready");
    assert_eq!(ready.status(), StatusCode::OK);

    let _submit_keys = register_device(&hub.verifier, "tok-laptop", "acct-1", "laptop-1");
    let n1_keys = register_device(&hub.verifier, "tok-n1", "acct-1", "n1");

    // Quota 100 bytes: 60 bytes succeeds, another 60 bytes fails with 507 cas_quota_exceeded.
    let h1 = blake3::hash(b"chunk-1").to_hex().to_string();
    let h2 = blake3::hash(b"chunk-2").to_hex().to_string();
    let put1 = client
        .put(format!("{}/v1/cas/{h1}", hub.base_url))
        .bearer_auth("tok-laptop")
        .body(vec![1u8; 60])
        .send()
        .await
        .expect("put1");
    assert_eq!(put1.status(), StatusCode::NO_CONTENT);
    let put2 = client
        .put(format!("{}/v1/cas/{h2}", hub.base_url))
        .bearer_auth("tok-laptop")
        .body(vec![2u8; 60])
        .send()
        .await
        .expect("put2");
    assert_eq!(put2.status(), StatusCode::INSUFFICIENT_STORAGE);

    // Expire chunk-1 and run sweep_once -> file & row removed, chunk-2 now fits!
    sqlx::query("UPDATE cas_objects SET expires_at = now() - interval '1 second'")
        .execute(&pool)
        .await
        .expect("expire cas");
    scheduler::sweep_once(&hub.state).await.expect("sweep");
    let put2_after = client
        .put(format!("{}/v1/cas/{h2}", hub.base_url))
        .bearer_auth("tok-laptop")
        .body(vec![2u8; 60])
        .send()
        .await
        .expect("put2 after");
    assert_eq!(put2_after.status(), StatusCode::NO_CONTENT);

    // AtMostOnce shard in Running -> lease loss moves to UnknownOutcome without retry.
    let (mut ws1, _, _) = connect_and_auth_node(
        &hub,
        "tok-n1",
        "acct-1",
        "n1",
        &n1_keys,
        DeviceRole::Node,
        ready_budget(true),
        vec![],
    )
    .await;
    let req = sample_submit_request(
        vec!["n1".into()],
        60,
        None,
        ShardConstraints::default(),
        RetryPolicy::AtMostOnce,
    );
    let sub: SubmitJobResponse = client
        .post(format!("{}/v1/jobs", hub.base_url))
        .bearer_auth("tok-laptop")
        .json(&req)
        .send()
        .await
        .expect("submit")
        .json()
        .await
        .expect("json");
    let l1 = match next_ws_msg(&mut ws1).await {
        NodeServerMessage::LeaseAssign { lease, .. } => lease,
        other => panic!("expected L1, got {other:?}"),
    };
    send_ws_msg(
        &mut ws1,
        &NodeClientMessage::ShardProgress {
            job_id: sub.job_id.clone(),
            shard_id: "s1".into(),
            lease_id: l1.lease_id,
            state: ShardState::Staging,
        },
    )
    .await;
    send_ws_msg(
        &mut ws1,
        &NodeClientMessage::ShardProgress {
            job_id: sub.job_id.clone(),
            shard_id: "s1".into(),
            lease_id: l1.lease_id,
            state: ShardState::Running,
        },
    )
    .await;
    tokio::time::sleep(Duration::from_millis(80)).await;
    let _ = ws1.close(None).await;
    tokio::time::sleep(Duration::from_millis(1400)).await;

    let status: JobStatusResponse = client
        .get(format!("{}/v1/jobs/{}", hub.base_url, sub.job_id))
        .bearer_auth("tok-laptop")
        .send()
        .await
        .expect("status")
        .json()
        .await
        .expect("json");
    assert_eq!(status.state, JobState::Failed);
    assert_eq!(status.shards[0].state, ShardState::UnknownOutcome);
    assert!(status.shards[0].first_failure_ms.is_some());

    // Submit another job and cancel it via POST /v1/jobs/{id}/cancel -> Cancelled.
    let (mut ws2, _, _) = connect_and_auth_node(
        &hub,
        "tok-n1",
        "acct-1",
        "n1",
        &n1_keys,
        DeviceRole::Node,
        ready_budget(true),
        vec![],
    )
    .await;
    let sub_cancel: SubmitJobResponse = client
        .post(format!("{}/v1/jobs", hub.base_url))
        .bearer_auth("tok-laptop")
        .json(&sample_submit_request(
            vec!["n1".into()],
            60,
            None,
            ShardConstraints::default(),
            RetryPolicy::Idempotent,
        ))
        .send()
        .await
        .expect("submit cancel")
        .json()
        .await
        .expect("json");
    let _l_cancel = next_ws_msg(&mut ws2).await;
    let cancelled: JobStatusResponse = client
        .post(format!(
            "{}/v1/jobs/{}/cancel",
            hub.base_url, sub_cancel.job_id
        ))
        .bearer_auth("tok-laptop")
        .send()
        .await
        .expect("cancel")
        .json()
        .await
        .expect("json");
    assert_eq!(cancelled.state, JobState::Cancelled);
    assert_eq!(cancelled.shards[0].state, ShardState::Cancelled);
    match next_ws_msg(&mut ws2).await {
        NodeServerMessage::CancelShard { job_id, .. } => assert_eq!(job_id, sub_cancel.job_id),
        other => panic!("expected CancelShard, got {other:?}"),
    }
    let _ = ws2.close(None).await;
}

#[tokio::test]
#[ignore = "needs DATABASE_URL"]
async fn reconnect_after_startup_grace_keeps_unexpired_lease_and_offline_budget_does_not_mutate_db()
{
    let _guard = db_guard().lock().await;
    let (url, pool) = setup_clean_db().await;
    let mut cfg = test_config(url, temp_cas_dir("reattach-after-grace"));
    cfg.startup_grace_secs = 0; // Startup grace already elapsed!
    cfg.lease_ttl_secs = 30;
    let hub = start_hub_with_config(cfg, pool.clone()).await;
    let client = reqwest::Client::new();

    let _sub = register_device(&hub.verifier, "tok-laptop", "acct-1", "laptop-1");
    let n1_keys = register_device(&hub.verifier, "tok-n1", "acct-1", "n1");

    let (mut ws1, _, _) = connect_and_auth_node(
        &hub,
        "tok-n1",
        "acct-1",
        "n1",
        &n1_keys,
        DeviceRole::Node,
        ready_budget(true),
        vec![],
    )
    .await;

    let sub: SubmitJobResponse = client
        .post(format!("{}/v1/jobs", hub.base_url))
        .bearer_auth("tok-laptop")
        .json(&sample_submit_request(
            vec!["n1".into()],
            60,
            None,
            ShardConstraints::default(),
            RetryPolicy::Idempotent,
        ))
        .send()
        .await
        .expect("submit")
        .json()
        .await
        .expect("json");

    let lease = match next_ws_msg(&mut ws1).await {
        NodeServerMessage::LeaseAssign { lease, .. } => lease,
        other => panic!("expected LeaseAssign, got {other:?}"),
    };

    // Transient WS disconnect while lease is still unexpired.
    let _ = ws1.close(None).await;
    tokio::time::sleep(Duration::from_millis(80)).await;

    // Offline PUT /v1/nodes/{id}/budget must return 409 NodeOffline and NOT mutate Postgres.
    let mut inflated = ready_budget(true);
    inflated.max_cpu_cores = 256;
    let budget_resp = client
        .put(format!("{}/v1/nodes/n1/budget", hub.base_url))
        .bearer_auth("tok-laptop")
        .json(&compute_contracts::RemoteBudgetUpdateRequest {
            budget: inflated,
            max_concurrent_leases: None,
        })
        .send()
        .await
        .expect("put budget");
    assert_eq!(budget_resp.status(), StatusCode::CONFLICT);
    let stored_node = compute_hub::db::get_account_node(&pool, "acct-1", "n1")
        .await
        .expect("get node")
        .expect("node exists");
    assert_ne!(stored_node.budget.max_cpu_cores, 256);

    // Reconnect after startup grace: unexpired lease MUST re-attach (plus stale lease is revoked).
    let active_ref = ActiveLeaseRef {
        job_id: sub.job_id.clone(),
        shard_id: "s1".into(),
        lease_id: lease.lease_id,
    };
    let stale_ref = ActiveLeaseRef {
        job_id: sub.job_id.clone(),
        shard_id: "s1".into(),
        lease_id: lease.lease_id + 999,
    };
    let (mut ws2, _, reattached) = connect_and_auth_node(
        &hub,
        "tok-n1",
        "acct-1",
        "n1",
        &n1_keys,
        DeviceRole::Node,
        ready_budget(true),
        vec![active_ref.clone(), stale_ref.clone()],
    )
    .await;
    assert_eq!(reattached, vec![active_ref]);
    match next_ws_msg(&mut ws2).await {
        NodeServerMessage::LeaseRevoked { lease_id, .. } => {
            assert_eq!(lease_id, stale_ref.lease_id)
        }
        other => panic!("expected LeaseRevoked for stale ref, got {other:?}"),
    }
    let _ = ws2.close(None).await;
}

#[tokio::test]
#[ignore = "needs DATABASE_URL"]
async fn list_jobs_action_cache_and_load_parent_outputs_enforce_e2e_invariants() {
    let _guard = db_guard().lock().await;
    let (url, pool) = setup_clean_db().await;
    let hub =
        start_hub_with_config(test_config(url, temp_cas_dir("unit4-hub")), pool.clone()).await;
    let client = reqwest::Client::new();

    let _sub1 = register_device(&hub.verifier, "tok-sub1", "acct-1", "laptop-1");
    let _sub2 = register_device(&hub.verifier, "tok-sub2", "acct-1", "laptop-2");
    let n1_keys = register_device(&hub.verifier, "tok-n1", "acct-1", "n1");
    let n2_keys = register_device(&hub.verifier, "tok-n2", "acct-1", "n2");

    let (mut ws1, _, _) = connect_and_auth_node(
        &hub,
        "tok-n1",
        "acct-1",
        "n1",
        &n1_keys,
        DeviceRole::Node,
        ready_budget(true),
        vec![],
    )
    .await;
    let (mut ws2, _, _) = connect_and_auth_node(
        &hub,
        "tok-n2",
        "acct-1",
        "n2",
        &n2_keys,
        DeviceRole::Node,
        ready_budget(true),
        vec![],
    )
    .await;

    let digest_hex = "c".repeat(64);
    hub.state
        .cas
        .put_chunk(&pool, "acct-1", &digest_hex, b"sealed-manifest-bytes")
        .await
        .expect("put cas");

    let make_dag_req = |recipients: Vec<String>, action_a: &str, action_b: &str| {
        let wrapped_keys = recipients
            .iter()
            .map(|d| WrappedKeyEnvelope {
                device_id: d.clone(),
                ephemeral_public: "ZXBo".into(),
                ciphertext: format!("ct-{d}"),
                sender_signing_key: "c2s".into(),
                signature: "c2ln".into(),
            })
            .collect();
        SubmitJobRequest {
            job: JobSpec {
                kind: JobKind::Dag,
                priority: JobPriority::Batch,
                queue_timeout_secs: 30,
                wrapped_key_recipients: recipients,
                shards: vec![
                    ShardSpec {
                        shard_id: "a".into(),
                        shard_index: 0,
                        use_action_cache: true,
                        action_key_hash: action_a.into(),
                        ..ShardSpec::default()
                    },
                    ShardSpec {
                        shard_id: "b".into(),
                        shard_index: 1,
                        use_action_cache: true,
                        action_key_hash: action_b.into(),
                        ..ShardSpec::default()
                    },
                ],
                edges: vec![ShardEdge {
                    parent_shard_id: "a".into(),
                    child_shard_id: "b".into(),
                }],
                ..JobSpec::default()
            },
            wrapped_keys,
            sealed_manifest: "bWFuaWZlc3Q".into(),
            manifest: None,
        }
    };

    // Job 1 wraps for laptop-1, laptop-2, n1, n2; executes shard a then b.
    let job1_req = make_dag_req(
        vec![
            "laptop-1".into(),
            "laptop-2".into(),
            "n1".into(),
            "n2".into(),
        ],
        "act-a-v1",
        "act-b-v1",
    );
    let sub1_resp: SubmitJobResponse = client
        .post(format!("{}/v1/jobs", hub.base_url))
        .bearer_auth("tok-sub1")
        .json(&job1_req)
        .send()
        .await
        .expect("submit job1")
        .json()
        .await
        .expect("json");
    assert_eq!(sub1_resp.state, JobState::Queued);

    // Wait for shard `a` to be leased on either ws1 or ws2.
    let (lease_a, active_ws_for_a) = tokio::select! {
        msg = next_ws_msg(&mut ws1) => match msg {
            NodeServerMessage::LeaseAssign { lease, .. } => (lease, 1),
            other => panic!("unexpected ws1 msg: {other:?}"),
        },
        msg = next_ws_msg(&mut ws2) => match msg {
            NodeServerMessage::LeaseAssign { lease, .. } => (lease, 2),
            other => panic!("unexpected ws2 msg: {other:?}"),
        },
    };
    assert_eq!(lease_a.shard_id, "a");
    let dev_a = if active_ws_for_a == 1 { "n1" } else { "n2" };
    db::update_shard_progress(
        &pool,
        dev_a,
        &sub1_resp.job_id,
        "a",
        lease_a.lease_id,
        ShardState::Staging,
    )
    .await
    .expect("staging a");
    db::update_shard_progress(
        &pool,
        dev_a,
        &sub1_resp.job_id,
        "a",
        lease_a.lease_id,
        ShardState::Running,
    )
    .await
    .expect("running a");
    db::complete_shard(
        &pool,
        dev_a,
        &sub1_resp.job_id,
        "a",
        lease_a.lease_id,
        Some(CasDigest {
            blake3_hex: digest_hex.clone(),
            size_bytes: 21,
        }),
        40,
    )
    .await
    .expect("complete a");
    hub.state.notify_scheduler();

    let (lease_b, active_ws_for_b) = tokio::select! {
        msg = next_ws_msg(&mut ws1) => match msg {
            NodeServerMessage::LeaseAssign { lease, parent_outputs, .. } => {
                assert_eq!(parent_outputs.len(), 1);
                assert_eq!(parent_outputs[0].parent_shard_id, "a");
                assert!(parent_outputs[0].source_job_id.is_none());
                (lease, 1)
            }
            other => panic!("unexpected ws1 b: {other:?}"),
        },
        msg = next_ws_msg(&mut ws2) => match msg {
            NodeServerMessage::LeaseAssign { lease, parent_outputs, .. } => {
                assert_eq!(parent_outputs.len(), 1);
                assert_eq!(parent_outputs[0].parent_shard_id, "a");
                assert!(parent_outputs[0].source_job_id.is_none());
                (lease, 2)
            }
            other => panic!("unexpected ws2 b: {other:?}"),
        },
    };
    assert_eq!(lease_b.shard_id, "b");
    let dev_b = if active_ws_for_b == 1 { "n1" } else { "n2" };
    db::update_shard_progress(
        &pool,
        dev_b,
        &sub1_resp.job_id,
        "b",
        lease_b.lease_id,
        ShardState::Staging,
    )
    .await
    .expect("staging b");
    db::update_shard_progress(
        &pool,
        dev_b,
        &sub1_resp.job_id,
        "b",
        lease_b.lease_id,
        ShardState::Running,
    )
    .await
    .expect("running b");
    db::complete_shard(
        &pool,
        dev_b,
        &sub1_resp.job_id,
        "b",
        lease_b.lease_id,
        None,
        30,
    )
    .await
    .expect("complete b");

    // Job 2 by laptop-2 (already covered by Job 1 wrapped_keys) -> fixed-point cache hit on BOTH a and b!
    let job2_req = make_dag_req(vec!["laptop-2".into(), "n1".into()], "act-a-v1", "act-b-v1");
    let sub2_resp: SubmitJobResponse = client
        .post(format!("{}/v1/jobs", hub.base_url))
        .bearer_auth("tok-sub2")
        .json(&job2_req)
        .send()
        .await
        .expect("submit job2")
        .json()
        .await
        .expect("json");
    assert_eq!(sub2_resp.state, JobState::Completed);
    assert!(sub2_resp.shards.iter().all(|s| s.cache_hit));
    assert!(
        sub2_resp
            .shards
            .iter()
            .all(|s| s.delivery == Some(compute_contracts::ShardDelivery::Reused))
    );
    assert_eq!(
        sub2_resp.shards[0].cached_from_job_id.as_deref(),
        Some(sub1_resp.job_id.as_str())
    );
    assert_eq!(
        sub2_resp.shards[0].cached_submitter_device_id.as_deref(),
        Some("laptop-1")
    );

    // Job 3: `a` hits cache, `b` misses (`act-b-v2`) -> load_parent_outputs gives ONLY target_device_id envelope!
    let job3_req = make_dag_req(vec!["laptop-2".into(), "n2".into()], "act-a-v1", "act-b-v2");
    let sub3_resp: SubmitJobResponse = client
        .post(format!("{}/v1/jobs", hub.base_url))
        .bearer_auth("tok-sub2")
        .json(&job3_req)
        .send()
        .await
        .expect("submit job3")
        .json()
        .await
        .expect("json");
    assert_eq!(sub3_resp.state, JobState::Queued);
    assert!(sub3_resp.shards[0].cache_hit);
    assert!(!sub3_resp.shards[1].cache_hit);

    let parent_refs = db::load_parent_outputs(&pool, &sub3_resp.job_id, "b", "n2")
        .await
        .expect("load parent outputs");
    assert_eq!(parent_refs.len(), 1);
    assert_eq!(
        parent_refs[0].source_job_id.as_deref(),
        Some(sub1_resp.job_id.as_str())
    );
    assert_eq!(
        parent_refs[0]
            .source_wrapped_key
            .as_ref()
            .expect("single wrapped key")
            .device_id,
        "n2"
    );

    // Job 4 includes uncovered recipient `n3` -> cache MISS!
    let mut n3_keys = register_device(&hub.verifier, "tok-n3", "acct-1", "n3");
    let _ = &mut n3_keys;
    db::upsert_connected_node(
        &pool,
        "acct-1",
        "n3",
        Some("node-3"),
        DeviceRole::Node,
        &ready_caps(),
        ready_budget(true),
    )
    .await
    .expect("upsert n3");
    let job4_req = make_dag_req(
        vec!["laptop-1".into(), "n1".into(), "n3".into()],
        "act-a-v1",
        "act-b-v2",
    );
    let sub4_resp: SubmitJobResponse = client
        .post(format!("{}/v1/jobs", hub.base_url))
        .bearer_auth("tok-sub1")
        .json(&job4_req)
        .send()
        .await
        .expect("submit job4")
        .json()
        .await
        .expect("json");
    assert_eq!(sub4_resp.state, JobState::Queued);
    assert!(!sub4_resp.shards[0].cache_hit);

    // Expire CAS blob -> Job 5 misses `a` (`output_digest_json` non-null requires unexpired CAS blob).
    sqlx::query(
        "UPDATE cas_objects SET expires_at = now() - interval '1 second' WHERE blake3_hash = $1",
    )
    .bind(&digest_hex)
    .execute(&pool)
    .await
    .expect("expire cas");
    let job5_req = make_dag_req(vec!["laptop-1".into(), "n1".into()], "act-a-v1", "act-b-v2");
    let sub5_resp: SubmitJobResponse = client
        .post(format!("{}/v1/jobs", hub.base_url))
        .bearer_auth("tok-sub1")
        .json(&job5_req)
        .send()
        .await
        .expect("submit job5")
        .json()
        .await
        .expect("json");
    assert!(!sub5_resp.shards[0].cache_hit);

    // GET /v1/jobs?limit=2 returns jobs ordered by created_at DESC.
    let list_resp: JobListResponse = client
        .get(format!("{}/v1/jobs?limit=2", hub.base_url))
        .bearer_auth("tok-sub1")
        .send()
        .await
        .expect("list jobs")
        .json()
        .await
        .expect("json");
    assert_eq!(list_resp.jobs.len(), 2);
    assert_eq!(list_resp.jobs[0].job_id, sub5_resp.job_id);
    assert_eq!(list_resp.jobs[1].job_id, sub4_resp.job_id);

    // sweep_expired_action_cache removes expired action_cache rows.
    sqlx::query("UPDATE action_cache SET expires_at = now() - interval '1 second'")
        .execute(&pool)
        .await
        .expect("expire action cache");
    let swept = db::sweep_expired_action_cache(&pool)
        .await
        .expect("sweep action cache");
    assert!(swept >= 1);

    let _ = ws1.close(None).await;
    let _ = ws2.close(None).await;
}

#[tokio::test]
#[ignore = "needs DATABASE_URL"]
async fn action_cache_hit_extends_ttl_on_all_scoped_chunks_and_expired_cas_is_skipped() {
    let _guard = db_guard().lock().await;
    let (url, pool) = setup_clean_db().await;
    let hub = start_hub_with_config(
        test_config(url, temp_cas_dir("unit4-scoped-ttl")),
        pool.clone(),
    )
    .await;
    let client = reqwest::Client::new();

    let _sub1 = register_device(&hub.verifier, "tok-sub1", "acct-1", "laptop-1");
    let n1_keys = register_device(&hub.verifier, "tok-n1", "acct-1", "n1");
    let (mut ws1, _, _) = connect_and_auth_node(
        &hub,
        "tok-n1",
        "acct-1",
        "n1",
        &n1_keys,
        DeviceRole::Node,
        ready_budget(true),
        vec![],
    )
    .await;

    let job1_id = "job-scoped-ttl-src".to_string();
    let manifest_hex = "d".repeat(64);
    let chunk_hex = "e".repeat(64);
    hub.state
        .cas
        .put_chunk_in_scope(&pool, "acct-1", Some(&job1_id), &manifest_hex, b"manifest")
        .await
        .expect("put scoped manifest");
    hub.state
        .cas
        .put_chunk_in_scope(&pool, "acct-1", Some(&job1_id), &chunk_hex, b"chunk-bytes")
        .await
        .expect("put scoped chunk");

    let make_req = |explicit_job_id: Option<&str>| SubmitJobRequest {
        job: JobSpec {
            job_id: explicit_job_id.unwrap_or_default().to_owned(),
            kind: JobKind::Single,
            priority: JobPriority::Batch,
            queue_timeout_secs: 30,
            wrapped_key_recipients: vec!["laptop-1".into(), "n1".into()],
            shards: vec![ShardSpec {
                shard_id: "s1".into(),
                shard_index: 0,
                use_action_cache: true,
                action_key_hash: "act-scoped-ttl-v1".into(),
                ..ShardSpec::default()
            }],
            ..JobSpec::default()
        },
        wrapped_keys: vec![
            WrappedKeyEnvelope {
                device_id: "laptop-1".into(),
                ephemeral_public: "ZXBo".into(),
                ciphertext: "ct-laptop-1".into(),
                sender_signing_key: "c2s".into(),
                signature: "c2ln".into(),
            },
            WrappedKeyEnvelope {
                device_id: "n1".into(),
                ephemeral_public: "ZXBo".into(),
                ciphertext: "ct-n1".into(),
                sender_signing_key: "c2s".into(),
                signature: "c2ln".into(),
            },
        ],
        sealed_manifest: "bWFuaWZlc3Q".into(),
        manifest: None,
    };

    let sub1_resp: SubmitJobResponse = client
        .post(format!("{}/v1/jobs", hub.base_url))
        .bearer_auth("tok-sub1")
        .json(&make_req(Some(&job1_id)))
        .send()
        .await
        .expect("submit job1")
        .json()
        .await
        .expect("json");
    assert_eq!(sub1_resp.job_id, job1_id);

    let lease = match next_ws_msg(&mut ws1).await {
        NodeServerMessage::LeaseAssign { lease, .. } => lease,
        other => panic!("unexpected ws1 msg: {other:?}"),
    };
    db::update_shard_progress(
        &pool,
        "n1",
        &job1_id,
        "s1",
        lease.lease_id,
        ShardState::Staging,
    )
    .await
    .expect("staging");
    db::update_shard_progress(
        &pool,
        "n1",
        &job1_id,
        "s1",
        lease.lease_id,
        ShardState::Running,
    )
    .await
    .expect("running");
    db::complete_shard(
        &pool,
        "n1",
        &job1_id,
        "s1",
        lease.lease_id,
        Some(CasDigest {
            blake3_hex: manifest_hex.clone(),
            size_bytes: 8,
        }),
        25,
    )
    .await
    .expect("complete");

    // Backdate BOTH scoped CAS rows (manifest root AND chunk) so they are alive (< 6 days, > 0).
    sqlx::query(
        "UPDATE cas_scoped_objects
         SET expires_at = now() + interval '1 hour'
         WHERE account_id = 'acct-1' AND scope_id = $1",
    )
    .bind(&job1_id)
    .execute(&pool)
    .await
    .expect("backdate scoped cas");

    // Submitting a cache-hitting job must extend TTL on BOTH manifest root and chunk rows!
    let sub2_resp: SubmitJobResponse = client
        .post(format!("{}/v1/jobs", hub.base_url))
        .bearer_auth("tok-sub1")
        .json(&make_req(None))
        .send()
        .await
        .expect("submit job2")
        .json()
        .await
        .expect("json");
    assert_eq!(sub2_resp.state, JobState::Completed);
    assert!(sub2_resp.shards[0].cache_hit);

    let extended_count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM cas_scoped_objects
         WHERE account_id = 'acct-1'
           AND scope_id = $1
           AND blake3_hash = ANY($2)
           AND expires_at > now() + interval '6 days'",
    )
    .bind(&job1_id)
    .bind(vec![manifest_hex.clone(), chunk_hex.clone()])
    .fetch_one(&pool)
    .await
    .expect("count extended");
    assert_eq!(
        extended_count, 2,
        "both manifest root and scoped chunk must have extended TTL"
    );

    // Backdate scoped chunk to 1 hour again and verify touch_chunks(Some(&job1_id), ..) extends it.
    sqlx::query(
        "UPDATE cas_scoped_objects
         SET expires_at = now() + interval '1 hour'
         WHERE account_id = 'acct-1' AND scope_id = $1 AND blake3_hash = $2",
    )
    .bind(&job1_id)
    .bind(&chunk_hex)
    .execute(&pool)
    .await
    .expect("backdate chunk");
    hub.state
        .cas
        .touch_chunks(
            &pool,
            "acct-1",
            Some(&job1_id),
            std::slice::from_ref(&chunk_hex),
        )
        .await
        .expect("touch scoped chunks");
    let chunk_extended: bool = sqlx::query_scalar(
        "SELECT expires_at > now() + interval '6 days'
         FROM cas_scoped_objects
         WHERE account_id = 'acct-1' AND scope_id = $1 AND blake3_hash = $2",
    )
    .bind(&job1_id)
    .bind(&chunk_hex)
    .fetch_one(&pool)
    .await
    .expect("check touch_chunks");
    assert!(chunk_extended, "touch_chunks must refresh scoped objects");

    // Expire chunk in DB without running sweeper -> find_missing_in_scope & get_chunk_in_scope must skip it.
    sqlx::query(
        "UPDATE cas_scoped_objects
         SET expires_at = now() - interval '1 second'
         WHERE account_id = 'acct-1' AND scope_id = $1 AND blake3_hash = $2",
    )
    .bind(&job1_id)
    .bind(&chunk_hex)
    .execute(&pool)
    .await
    .expect("expire chunk");
    let missing = hub
        .state
        .cas
        .find_missing_in_scope(
            &pool,
            "acct-1",
            Some(&job1_id),
            std::slice::from_ref(&chunk_hex),
        )
        .await
        .expect("find_missing");
    assert_eq!(missing, vec![chunk_hex.clone()]);
    let get_res = hub
        .state
        .cas
        .get_chunk_in_scope(&pool, "acct-1", Some(&job1_id), &chunk_hex)
        .await;
    assert!(
        matches!(get_res, Err(compute_hub::HubError::NotFound)),
        "expired scoped chunk must not be served before sweeper runs"
    );

    let _ = ws1.close(None).await;
}

#[tokio::test]
#[ignore = "needs DATABASE_URL"]
async fn submit_job_rejects_unsafe_job_id_and_shard_id() {
    let _guard = db_guard().lock().await;
    let (url, pool) = setup_clean_db().await;
    let hub = start_hub_with_config(
        test_config(url, temp_cas_dir("unit4-unsafe-ids")),
        pool.clone(),
    )
    .await;
    let client = reqwest::Client::new();

    let _sub = register_device(&hub.verifier, "tok-sub", "acct-1", "laptop-1");
    let n1_keys = register_device(&hub.verifier, "tok-n1", "acct-1", "n1");
    let (mut ws1, _, _) = connect_and_auth_node(
        &hub,
        "tok-n1",
        "acct-1",
        "n1",
        &n1_keys,
        DeviceRole::Node,
        ready_budget(true),
        vec![],
    )
    .await;

    let base_req = |job_id: &str, shard_id: &str| SubmitJobRequest {
        job: JobSpec {
            job_id: job_id.to_owned(),
            kind: JobKind::Single,
            priority: JobPriority::Batch,
            queue_timeout_secs: 30,
            wrapped_key_recipients: vec!["n1".into()],
            shards: vec![ShardSpec {
                shard_id: shard_id.to_owned(),
                ..ShardSpec::default()
            }],
            ..JobSpec::default()
        },
        wrapped_keys: vec![WrappedKeyEnvelope {
            device_id: "n1".into(),
            ephemeral_public: "ZXBo".into(),
            ciphertext: "ct-n1".into(),
            sender_signing_key: "c2s".into(),
            signature: "c2ln".into(),
        }],
        sealed_manifest: "bWFuaWZlc3Q".into(),
        manifest: None,
    };

    for bad_job in ["../escape", "a/b", "a:b", ".."] {
        let resp = client
            .post(format!("{}/v1/jobs", hub.base_url))
            .bearer_auth("tok-sub")
            .json(&base_req(bad_job, "s1"))
            .send()
            .await
            .expect("send bad job");
        assert_eq!(
            resp.status(),
            reqwest::StatusCode::BAD_REQUEST,
            "expected 400 for bad job_id {bad_job:?}"
        );
    }

    for bad_shard in ["", "../escape", "a/b", "a:b", ".."] {
        let resp = client
            .post(format!("{}/v1/jobs", hub.base_url))
            .bearer_auth("tok-sub")
            .json(&base_req("", bad_shard))
            .send()
            .await
            .expect("send bad shard");
        assert_eq!(
            resp.status(),
            reqwest::StatusCode::BAD_REQUEST,
            "expected 400 for bad shard_id {bad_shard:?}"
        );
    }

    let _ = ws1.close(None).await;
}

#[tokio::test]
#[ignore = "needs DATABASE_URL"]
async fn node_registration_and_heartbeat_rename_update_name_and_telemetry() {
    let _guard = db_guard().lock().await;
    let (url, pool) = setup_clean_db().await;
    let hub = start_hub_with_config(test_config(url, temp_cas_dir("rename")), pool.clone()).await;
    let client = reqwest::Client::new();

    let _sub_keys = register_device(&hub.verifier, "tok-sub", "acct-1", "laptop-1");
    let node_keys = register_device(&hub.verifier, "tok-node", "acct-1", "dev-uuid-1234");
    let fallback_keys =
        register_device(&hub.verifier, "tok-fallback", "acct-1", "dev-uuid-fallback");

    // 1. Register fallback node with empty device_name -> falls back to device_id.
    db::upsert_connected_node(
        &pool,
        "acct-1",
        "dev-uuid-fallback",
        Some("   "),
        DeviceRole::Node,
        &ready_caps(),
        ready_budget(true),
    )
    .await
    .expect("upsert fallback");
    let fallback_node = db::get_account_node(&pool, "acct-1", "dev-uuid-fallback")
        .await
        .expect("get fallback")
        .expect("present");
    assert_eq!(fallback_node.name, "dev-uuid-fallback");
    let _ = fallback_keys;

    // 2. Connect WS node with explicit human device_name and live telemetry.
    let (mut ws, _, _) = tokio_tungstenite::connect_async(format!("{}/v1/nodes/ws", hub.ws_base))
        .await
        .map(|(s, _)| (s, (), ()))
        .expect("ws connect");
    let ch = match next_ws_msg(&mut ws).await {
        NodeServerMessage::Challenge { challenge } => challenge,
        other => panic!("expected Challenge, got {other:?}"),
    };
    let nonce: [u8; 32] = URL_SAFE_NO_PAD
        .decode(ch.nonce_b64.as_bytes())
        .expect("b64")
        .try_into()
        .expect("32");
    let now = Utc::now().timestamp();
    let sig = sign_connect_proof(&node_keys, "acct-1", "dev-uuid-1234", &nonce, now).expect("sig");
    let mut initial_caps = ready_caps();
    initial_caps.cpu_usage_percent = Some(23);
    initial_caps.memory_used_bytes = Some(12 * GIB);
    initial_caps.active_lease_count = Some(0);

    send_ws_msg(
        &mut ws,
        &NodeClientMessage::Authenticate {
            proof: NodeConnectProof {
                account_id: "acct-1".into(),
                device_id: "dev-uuid-1234".into(),
                device_name: Some("  mac-studio  ".into()),
                nonce_b64: ch.nonce_b64,
                signed_at_unix: now,
                signature_b64: URL_SAFE_NO_PAD.encode(sig),
                bearer_token: Some("tok-node".into()),
                scoped_cert: None,
                role: DeviceRole::Both,
                capabilities: initial_caps,
                active_budget: ready_budget(true),
                active_leases: vec![],
            },
        },
    )
    .await;
    match next_ws_msg(&mut ws).await {
        NodeServerMessage::Authenticated { .. } => {}
        other => panic!("expected Authenticated, got {other:?}"),
    }

    let list1: NodeListResponse = client
        .get(format!("{}/v1/nodes", hub.base_url))
        .bearer_auth("tok-sub")
        .send()
        .await
        .expect("list1")
        .json()
        .await
        .expect("json1");
    let n1 = list1
        .nodes
        .iter()
        .find(|n| n.device_id == "dev-uuid-1234")
        .expect("node in fleet");
    assert_eq!(n1.name, "mac-studio");
    assert_eq!(n1.capabilities.cpu_usage_percent, Some(23));
    assert_eq!(n1.capabilities.memory_used_bytes, Some(12 * GIB));
    assert_eq!(n1.capabilities.active_lease_count, Some(0));

    // 3. Heartbeat with updated device_name + telemetry updates nodes.name immediately;
    //    invalid control-char device_name is ignored without clobbering.
    let mut hb_caps = ready_caps();
    hb_caps.cpu_usage_percent = Some(64);
    hb_caps.memory_used_bytes = Some(18 * GIB);
    hb_caps.active_lease_count = Some(2);
    send_ws_msg(
        &mut ws,
        &NodeClientMessage::Heartbeat {
            capabilities: hb_caps.clone(),
            active_budget: ready_budget(true),
            active_leases: vec![],
            device_name: Some("studio-m4-pro".into()),
        },
    )
    .await;
    tokio::time::sleep(Duration::from_millis(100)).await;

    let list2: NodeListResponse = client
        .get(format!("{}/v1/nodes", hub.base_url))
        .bearer_auth("tok-sub")
        .send()
        .await
        .expect("list2")
        .json()
        .await
        .expect("json2");
    let n2 = list2
        .nodes
        .iter()
        .find(|n| n.device_id == "dev-uuid-1234")
        .expect("node after hb");
    assert_eq!(n2.name, "studio-m4-pro");
    assert_eq!(n2.capabilities.cpu_usage_percent, Some(64));
    assert_eq!(n2.capabilities.memory_used_bytes, Some(18 * GIB));
    assert_eq!(n2.capabilities.active_lease_count, Some(2));

    // Invalid control char name in Heartbeat must not overwrite valid name.
    send_ws_msg(
        &mut ws,
        &NodeClientMessage::Heartbeat {
            capabilities: hb_caps,
            active_budget: ready_budget(true),
            active_leases: vec![],
            device_name: Some("bad\nname".into()),
        },
    )
    .await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    let n3 = db::get_account_node(&pool, "acct-1", "dev-uuid-1234")
        .await
        .expect("get n3")
        .expect("present");
    assert_eq!(n3.name, "studio-m4-pro");

    let _ = ws.close(None).await;
}

#[tokio::test]
#[ignore = "needs DATABASE_URL"]
async fn unit7_queue_backpressure_429_priority_pause_resume_and_node_lease_cap() {
    let _guard = db_guard().lock().await;
    let (url, pool) = setup_clean_db().await;
    let mut cfg = test_config(url, temp_cas_dir("unit7-queue"));
    cfg.max_queued_jobs = 3;
    let hub = start_hub_with_config(cfg, pool.clone()).await;
    let client = reqwest::Client::new();

    let _sub = register_device(&hub.verifier, "tok-sub", "acct-1", "laptop-1");
    let n1_keys = register_device(&hub.verifier, "tok-n1", "acct-1", "n1");
    let mut n1_budget = ready_budget(true);
    n1_budget.max_concurrent_leases = 1;
    let (mut ws1, _, _) = connect_and_auth_node(
        &hub,
        "tok-n1",
        "acct-1",
        "n1",
        &n1_keys,
        DeviceRole::Node,
        n1_budget,
        vec![],
    )
    .await;

    // 1. Pause queue first so submissions stay queued while we test priority, backpressure, and pause/resume.
    let paused_status: QueueStatusResponse = client
        .post(format!("{}/v1/queue/pause", hub.base_url))
        .bearer_auth("tok-sub")
        .send()
        .await
        .expect("pause queue")
        .json()
        .await
        .expect("paused json");
    assert!(paused_status.paused);
    assert_eq!(paused_status.max_queued_jobs, 3);
    assert_eq!(paused_status.active_nodes, 1);
    assert_eq!(paused_status.total_node_slots, 1);

    let submit_job = |job_id: &str, priority: JobPriority, shard_ids: Vec<&str>| {
        let shards = shard_ids
            .into_iter()
            .enumerate()
            .map(|(i, sid)| ShardSpec {
                shard_id: sid.to_owned(),
                shard_index: u32::try_from(i).unwrap_or(0),
                estimated_ms: 100,
                ..ShardSpec::default()
            })
            .collect();
        SubmitJobRequest {
            job: JobSpec {
                job_id: job_id.to_owned(),
                kind: JobKind::Fanout,
                priority,
                queue_timeout_secs: 60,
                wrapped_key_recipients: vec!["n1".into()],
                shards,
                ..JobSpec::default()
            },
            wrapped_keys: vec![WrappedKeyEnvelope {
                device_id: "n1".into(),
                ephemeral_public: "ZXBo".into(),
                ciphertext: "ct-n1".into(),
                sender_signing_key: "c2s".into(),
                signature: "c2ln".into(),
            }],
            sealed_manifest: "bWFuaWZlc3Q".into(),
            manifest: None,
        }
    };

    // Submit 3 jobs across priorities up to max_queued_jobs=3.
    let r_bg = client
        .post(format!("{}/v1/jobs", hub.base_url))
        .bearer_auth("tok-sub")
        .json(&submit_job("job-bg", JobPriority::Background, vec!["s-bg"]))
        .send()
        .await
        .expect("submit bg");
    assert_eq!(r_bg.status(), StatusCode::CREATED);

    let r_batch = client
        .post(format!("{}/v1/jobs", hub.base_url))
        .bearer_auth("tok-sub")
        .json(&submit_job(
            "job-batch",
            JobPriority::Batch,
            vec!["s-batch-1", "s-batch-2"],
        ))
        .send()
        .await
        .expect("submit batch");
    assert_eq!(r_batch.status(), StatusCode::CREATED);

    let r_promote = client
        .post(format!("{}/v1/jobs", hub.base_url))
        .bearer_auth("tok-sub")
        .json(&submit_job(
            "job-urgent",
            JobPriority::Background,
            vec!["s-urgent"],
        ))
        .send()
        .await
        .expect("submit urgent");
    assert_eq!(r_promote.status(), StatusCode::CREATED);

    // 4th queued job must hit 429 Too Many Requests with Retry-After: 5.
    let r_overflow = client
        .post(format!("{}/v1/jobs", hub.base_url))
        .bearer_auth("tok-sub")
        .json(&submit_job(
            "job-overflow",
            JobPriority::Interactive,
            vec!["s-over"],
        ))
        .send()
        .await
        .expect("submit overflow");
    assert_eq!(r_overflow.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(
        r_overflow
            .headers()
            .get("retry-after")
            .and_then(|v| v.to_str().ok()),
        Some("5")
    );
    let err_json: compute_contracts::ApiError = r_overflow.json().await.expect("429 api error");
    assert_eq!(err_json.code, "queue_full");
    assert!(
        err_json.message.contains("3/3 queued jobs"),
        "{}",
        err_json.message
    );

    // While queue is paused, n1 receives NO LeaseAssign even after sweep ticks.
    tokio::time::sleep(Duration::from_millis(220)).await;
    let queue_mid: QueueStatusResponse = client
        .get(format!("{}/v1/queue", hub.base_url))
        .bearer_auth("tok-sub")
        .send()
        .await
        .expect("get queue")
        .json()
        .await
        .expect("queue json");
    assert!(queue_mid.paused);
    assert_eq!(queue_mid.queued_jobs, 3);
    assert_eq!(queue_mid.queued_shards, 4);
    assert_eq!(queue_mid.running_shards, 0);

    // Promote job-urgent from Background -> Interactive via POST /v1/jobs/{id}/priority.
    let promoted: JobStatusResponse = client
        .post(format!("{}/v1/jobs/job-urgent/priority", hub.base_url))
        .bearer_auth("tok-sub")
        .json(&UpdateJobPriorityRequest {
            priority: JobPriority::Interactive,
        })
        .send()
        .await
        .expect("promote job")
        .json()
        .await
        .expect("promoted json");
    assert_eq!(promoted.priority, JobPriority::Interactive);

    // Resume queue -> scheduler wakes immediately and dispatches ONLY ONE lease (max_concurrent_leases=1),
    // and that first lease MUST be `job-urgent` (`s-urgent`).
    let resumed: QueueStatusResponse = client
        .post(format!("{}/v1/queue/resume", hub.base_url))
        .bearer_auth("tok-sub")
        .send()
        .await
        .expect("resume queue")
        .json()
        .await
        .expect("resumed json");
    assert!(!resumed.paused);

    let first_assign = tokio::time::timeout(Duration::from_secs(3), next_ws_msg(&mut ws1))
        .await
        .expect("first assign");
    let (lease1, job1, shard1) = match first_assign {
        NodeServerMessage::LeaseAssign {
            lease, job, shard, ..
        } => (*lease, *job, *shard),
        other => panic!("expected first LeaseAssign, got {other:?}"),
    };
    assert_eq!(job1.job_id, "job-urgent");
    assert_eq!(shard1.shard_id, "s-urgent");

    // Because n1.budget.max_concurrent_leases == 1, no 2nd LeaseAssign arrives while lease1 is active!
    let extra = tokio::time::timeout(Duration::from_millis(250), next_ws_msg(&mut ws1)).await;
    assert!(
        extra.is_err(),
        "worker must not receive >1 concurrent lease"
    );

    // Complete lease1 -> next dispatched shard must be from `job-batch` (Batch > Background).
    for st in [
        ShardState::Staging,
        ShardState::Running,
        ShardState::Uploading,
    ] {
        send_ws_msg(
            &mut ws1,
            &NodeClientMessage::ShardProgress {
                job_id: lease1.job_id.clone(),
                shard_id: lease1.shard_id.clone(),
                lease_id: lease1.lease_id,
                state: st,
            },
        )
        .await;
    }
    send_ws_msg(
        &mut ws1,
        &NodeClientMessage::ShardCompleted {
            timings: None,
            job_id: lease1.job_id.clone(),
            shard_id: lease1.shard_id.clone(),
            lease_id: lease1.lease_id,
            output_digest: None,
            duration_ms: 40,
        },
    )
    .await;

    let second_assign = tokio::time::timeout(Duration::from_secs(3), next_ws_msg(&mut ws1))
        .await
        .expect("second assign");
    match second_assign {
        NodeServerMessage::LeaseAssign { job, .. } => {
            assert_eq!(job.job_id, "job-batch");
        }
        other => panic!("expected second LeaseAssign for job-batch, got {other:?}"),
    }

    let _ = ws1.close(None).await;
}

#[tokio::test]
#[ignore = "needs DATABASE_URL"]
async fn unit7_queue_cross_account_isolation_and_waiting_promotion() {
    let _guard = db_guard().lock().await;
    let (url, pool) = setup_clean_db().await;
    let hub = start_hub_with_config(test_config(url, temp_cas_dir("unit7-iso")), pool).await;
    let client = reqwest::Client::new();

    let _sub1 = register_device(&hub.verifier, "tok-sub-1", "acct-1", "laptop-1");
    let _sub2 = register_device(&hub.verifier, "tok-sub-2", "acct-2", "laptop-2");
    let n1_keys = register_device(&hub.verifier, "tok-n1", "acct-1", "n1");

    let mut n1_budget = ready_budget(true);
    n1_budget.max_concurrent_leases = 1;
    let (mut ws1, _, _) = connect_and_auth_node(
        &hub,
        "tok-n1",
        "acct-1",
        "n1",
        &n1_keys,
        DeviceRole::Node,
        n1_budget.clone(),
        vec![],
    )
    .await;

    let make_req = |job_id: &str, shard_id: &str| SubmitJobRequest {
        job: JobSpec {
            job_id: job_id.to_owned(),
            kind: JobKind::Single,
            priority: JobPriority::Batch,
            queue_timeout_secs: 60,
            wrapped_key_recipients: vec!["n1".into()],
            shards: vec![ShardSpec {
                shard_id: shard_id.to_owned(),
                shard_index: 0,
                estimated_ms: 100,
                ..ShardSpec::default()
            }],
            ..JobSpec::default()
        },
        wrapped_keys: vec![WrappedKeyEnvelope {
            device_id: "n1".into(),
            ephemeral_public: "ZXBo".into(),
            ciphertext: "ct-n1".into(),
            sender_signing_key: "c2s".into(),
            signature: "c2ln".into(),
        }],
        sealed_manifest: "bWFuaWZlc3Q".into(),
        manifest: None,
    };

    // Occupy n1's single concurrent slot with job-hold.
    let r_hold = client
        .post(format!("{}/v1/jobs", hub.base_url))
        .bearer_auth("tok-sub-1")
        .json(&make_req("job-hold", "s-hold"))
        .send()
        .await
        .expect("submit hold");
    assert_eq!(r_hold.status(), StatusCode::CREATED);

    let hold_lease = match tokio::time::timeout(Duration::from_secs(3), next_ws_msg(&mut ws1))
        .await
        .expect("hold assign")
    {
        NodeServerMessage::LeaseAssign { lease, .. } => *lease,
        other => panic!("expected LeaseAssign for job-hold, got {other:?}"),
    };
    send_ws_msg(
        &mut ws1,
        &NodeClientMessage::ShardProgress {
            job_id: "job-hold".into(),
            shard_id: "s-hold".into(),
            lease_id: hold_lease.lease_id,
            state: ShardState::Running,
        },
    )
    .await;

    // Submit a second acct-1 job that remains queued behind n1's 1/1 busy slot.
    let r_q = client
        .post(format!("{}/v1/jobs", hub.base_url))
        .bearer_auth("tok-sub-1")
        .json(&make_req("job-acct1-queued", "s-acct1-queued"))
        .send()
        .await
        .expect("submit queued");
    assert_eq!(r_q.status(), StatusCode::CREATED);

    // 1. Multi-tenant isolation: acct-2 pausing its queue cannot pause acct-1.
    let acct2_paused: QueueStatusResponse = client
        .post(format!("{}/v1/queue/pause", hub.base_url))
        .bearer_auth("tok-sub-2")
        .send()
        .await
        .expect("acct2 pause")
        .json()
        .await
        .expect("acct2 pause json");
    assert!(acct2_paused.paused);
    assert_eq!(acct2_paused.queued_jobs, 0);

    let acct1_resp = client
        .get(format!("{}/v1/queue", hub.base_url))
        .bearer_auth("tok-sub-1")
        .send()
        .await
        .expect("acct1 status");
    assert_eq!(acct1_resp.status(), StatusCode::OK);
    let acct1_status: QueueStatusResponse = acct1_resp.json().await.expect("acct1 status json");
    assert!(!acct1_status.paused);
    assert_eq!(acct1_status.queued_jobs, 1);

    // acct-2 must receive 404 when attempting to update acct-1's job priority.
    let cross_prio = client
        .post(format!(
            "{}/v1/jobs/job-acct1-queued/priority",
            hub.base_url
        ))
        .bearer_auth("tok-sub-2")
        .json(&UpdateJobPriorityRequest {
            priority: JobPriority::Interactive,
        })
        .send()
        .await
        .expect("cross prio");
    assert_eq!(cross_prio.status(), StatusCode::NOT_FOUND);

    let acct1_job: JobStatusResponse = client
        .get(format!("{}/v1/jobs/job-acct1-queued", hub.base_url))
        .bearer_auth("tok-sub-1")
        .send()
        .await
        .expect("get acct1 job")
        .json()
        .await
        .expect("acct1 job json");
    assert_eq!(acct1_job.priority, JobPriority::Batch);

    // 2. Regression: waiting_for_node shards must promote to queued when a matching node becomes Ready
    // even while all of that node's lease slots are temporarily busy.
    let mut off_budget = n1_budget.clone();
    off_budget.sharing_enabled = false;
    let active_ref = ActiveLeaseRef {
        job_id: "job-hold".into(),
        shard_id: "s-hold".into(),
        lease_id: hold_lease.lease_id,
    };
    send_ws_msg(
        &mut ws1,
        &NodeClientMessage::Heartbeat {
            capabilities: ready_caps(),
            active_budget: off_budget,
            active_leases: vec![active_ref.clone()],
            device_name: Some("n1".into()),
        },
    )
    .await;

    // Wait briefly until hub observes n1 sharing_enabled=false before submitting job-wait.
    for _ in 0..20 {
        let q_resp = client
            .get(format!("{}/v1/queue", hub.base_url))
            .bearer_auth("tok-sub-1")
            .send()
            .await
            .expect("poll status");
        assert_eq!(q_resp.status(), StatusCode::OK);
        let q: QueueStatusResponse = q_resp.json().await.expect("poll status json");
        if q.active_nodes == 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    let r_wait: SubmitJobResponse = client
        .post(format!("{}/v1/jobs", hub.base_url))
        .bearer_auth("tok-sub-1")
        .json(&make_req("job-wait", "s-wait"))
        .send()
        .await
        .expect("submit wait")
        .json()
        .await
        .expect("submit wait json");
    assert_eq!(r_wait.state, JobState::WaitingForNode);

    // Re-enable sharing while job-hold still fills n1's 1/1 slot -> job-wait must promote to Queued.
    send_ws_msg(
        &mut ws1,
        &NodeClientMessage::Heartbeat {
            capabilities: ready_caps(),
            active_budget: n1_budget,
            active_leases: vec![active_ref],
            device_name: Some("n1".into()),
        },
    )
    .await;

    let mut promoted = false;
    for _ in 0..30 {
        let st: JobStatusResponse = client
            .get(format!("{}/v1/jobs/job-wait", hub.base_url))
            .bearer_auth("tok-sub-1")
            .send()
            .await
            .expect("get wait job")
            .json()
            .await
            .expect("wait job json");
        if st.state == JobState::Queued {
            promoted = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        promoted,
        "waiting_for_node job must promote to queued even when ready node slots are busy"
    );

    let _ = ws1.close(None).await;
}

#[tokio::test]
#[ignore = "needs DATABASE_URL"]
async fn unit9_pairing_codes_single_use_hash_expiry_and_rate_limit() {
    let _guard = db_guard().lock().await;
    let (url, pool) = setup_clean_db().await;
    let hub = start_hub_with_config(
        test_config(url, temp_cas_dir("unit9-pairing")),
        pool.clone(),
    )
    .await;
    let client = reqwest::Client::new();

    let _sub = register_device(&hub.verifier, "tok-pair", "acct-pair", "mac-local");

    // 1. Unauthenticated creation must return 401.
    let unauth = client
        .post(format!("{}/v1/pairing/codes", hub.base_url))
        .json(&CreatePairingCodeRequest {
            engine_url: "https://orbyn.dev".into(),
            hub_url: hub.base_url.clone(),
            account_email: "User@Orbyn.dev".into(),
            suggested_name: Some("workstation-1".into()),
        })
        .send()
        .await
        .expect("unauth create");
    assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);

    // 2. Authenticated creation stores ONLY BLAKE3 hash (no plaintext code in DB).
    let created_resp = client
        .post(format!("{}/v1/pairing/codes", hub.base_url))
        .bearer_auth("tok-pair")
        .json(&CreatePairingCodeRequest {
            engine_url: "https://orbyn.dev".into(),
            hub_url: hub.base_url.clone(),
            account_email: "User@Orbyn.dev".into(),
            suggested_name: Some("workstation-1".into()),
        })
        .send()
        .await
        .expect("create pairing code");
    assert_eq!(created_resp.status(), StatusCode::CREATED);
    let created: CreatePairingCodeResponse = created_resp.json().await.expect("create json");
    assert_eq!(created.code.len(), 9);
    assert!(created.cli_command.ends_with(" --role client"));
    assert!(created.cli_command.contains(&created.code));
    assert!(created.cli_command.contains(&hub.base_url));
    assert!(created.expires_at_unix_ms > Utc::now().timestamp_millis());

    let normalized = db::normalize_pairing_code(&created.code).expect("normalize code");
    let expected_hash = db::hash_pairing_code(&normalized);
    let stored_hashes: Vec<String> = sqlx::query_scalar("SELECT code_hash FROM pairing_codes")
        .fetch_all(&pool)
        .await
        .expect("fetch hashes");
    assert_eq!(stored_hashes, vec![expected_hash.clone()]);
    assert_ne!(stored_hashes[0], created.code);
    assert_ne!(stored_hashes[0], normalized);

    // 3. Valid unauthenticated redeem succeeds once (and accepts lowercase without dash).
    let first_redeem = client
        .post(format!("{}/v1/pairing/redeem", hub.base_url))
        .json(&RedeemPairingCodeRequest {
            code: normalized.to_lowercase(),
        })
        .send()
        .await
        .expect("first redeem");
    assert_eq!(first_redeem.status(), StatusCode::OK);
    let redeemed: RedeemPairingCodeResponse = first_redeem.json().await.expect("redeem json");
    assert_eq!(redeemed.account_email, "user@orbyn.dev");
    assert_eq!(redeemed.engine_url, "https://orbyn.dev");
    assert_eq!(redeemed.hub_url, hub.base_url);
    assert_eq!(redeemed.suggested_name.as_deref(), Some("workstation-1"));

    // 4. Second redeem of the same single-use code fails cleanly with 410 Gone.
    let replay = client
        .post(format!("{}/v1/pairing/redeem", hub.base_url))
        .json(&RedeemPairingCodeRequest {
            code: created.code.clone(),
        })
        .send()
        .await
        .expect("replay redeem");
    assert_eq!(replay.status(), StatusCode::GONE);

    // 5. Expired code cannot be redeemed (410 Gone).
    let created_expired: CreatePairingCodeResponse = client
        .post(format!("{}/v1/pairing/codes", hub.base_url))
        .bearer_auth("tok-pair")
        .json(&CreatePairingCodeRequest {
            engine_url: "https://orbyn.dev".into(),
            hub_url: hub.base_url.clone(),
            account_email: "user@orbyn.dev".into(),
            suggested_name: None,
        })
        .send()
        .await
        .expect("create second code")
        .json()
        .await
        .expect("create second json");
    let expired_hash = db::hash_pairing_code(
        &db::normalize_pairing_code(&created_expired.code).expect("normalize expired"),
    );
    sqlx::query(
        "UPDATE pairing_codes SET expires_at = NOW() - INTERVAL '1 second' WHERE code_hash = $1",
    )
    .bind(&expired_hash)
    .execute(&pool)
    .await
    .expect("expire code");
    let expired_redeem = client
        .post(format!("{}/v1/pairing/redeem", hub.base_url))
        .json(&RedeemPairingCodeRequest {
            code: created_expired.code,
        })
        .send()
        .await
        .expect("redeem expired");
    assert_eq!(expired_redeem.status(), StatusCode::GONE);

    // 6. Unknown valid-format code fails cleanly with 404 Not Found.
    let unknown = client
        .post(format!("{}/v1/pairing/redeem", hub.base_url))
        .json(&RedeemPairingCodeRequest {
            code: "ZZZZ-ZZZZ".into(),
        })
        .send()
        .await
        .expect("redeem unknown");
    assert_eq!(unknown.status(), StatusCode::NOT_FOUND);

    // 7. Exceeding per-IP rate limit (10 attempts / 60s) returns 429 Too Many Requests.
    // We already sent 4 redeem requests above from loopback; 6 more succeed (404), 7th hits 429.
    let mut hit_rate_limit = false;
    for _ in 0..8 {
        let resp = client
            .post(format!("{}/v1/pairing/redeem", hub.base_url))
            .json(&RedeemPairingCodeRequest {
                code: "0000-0000".into(),
            })
            .send()
            .await
            .expect("rate limit probe");
        if resp.status() == StatusCode::TOO_MANY_REQUESTS {
            hit_rate_limit = true;
            assert!(resp.headers().get("retry-after").is_some());
            break;
        }
    }
    assert!(hit_rate_limit, "expected 429 rate limit on pairing redeem");
}

#[tokio::test]
#[ignore = "needs DATABASE_URL"]
async fn unit10_wake_on_lan_relay_and_account_isolation() {
    let _guard = db_guard().lock().await;
    let (url, pool) = setup_clean_db().await;
    let hub = start_hub_with_config(test_config(url, temp_cas_dir("unit10-wol")), pool).await;
    let client = reqwest::Client::new();

    let _acct1_caller = register_device(&hub.verifier, "tok-a1-caller", "acct-1", "laptop-1");
    let a1_peer_keys = register_device(&hub.verifier, "tok-a1-peer", "acct-1", "peer-online");
    let a1_target_keys = register_device(&hub.verifier, "tok-a1-target", "acct-1", "target-node");

    let _acct2_caller = register_device(&hub.verifier, "tok-a2-caller", "acct-2", "acct2-laptop");
    let a2_peer_keys = register_device(&hub.verifier, "tok-a2-peer", "acct-2", "acct2-peer");

    // Connect peer-online (acct-1, no WoL MAC), target-node (acct-1, with WoL MAC), and acct2-peer (acct-2).
    let (mut ws_a1_peer, _, _) = connect_and_auth_node(
        &hub,
        "tok-a1-peer",
        "acct-1",
        "peer-online",
        &a1_peer_keys,
        DeviceRole::Both,
        ready_budget(true),
        vec![],
    )
    .await;

    let mut target_caps = ready_caps();
    target_caps.wol_mac_address = Some("aa-bb-cc-dd-ee-11".into());
    let (mut ws_a1_target, _, _) = connect_and_auth_node(
        &hub,
        "tok-a1-target",
        "acct-1",
        "target-node",
        &a1_target_keys,
        DeviceRole::Node,
        ready_budget(true),
        vec![],
    )
    .await;
    send_ws_msg(
        &mut ws_a1_target,
        &NodeClientMessage::Heartbeat {
            capabilities: target_caps,
            active_budget: ready_budget(true),
            active_leases: vec![],
            device_name: Some("target-node".into()),
        },
    )
    .await;
    tokio::time::sleep(Duration::from_millis(80)).await;
    // Disconnect target-node so it goes offline while keeping its persisted wol_mac_address.
    let _ = ws_a1_target.close(None).await;
    tokio::time::sleep(Duration::from_millis(80)).await;

    let (mut ws_a2_peer, _, _) = connect_and_auth_node(
        &hub,
        "tok-a2-peer",
        "acct-2",
        "acct2-peer",
        &a2_peer_keys,
        DeviceRole::Node,
        ready_budget(true),
        vec![],
    )
    .await;

    // 1. Cross-account wake request must return 404 Not Found.
    let cross_acct = client
        .post(format!("{}/v1/nodes/target-node/wake", hub.base_url))
        .bearer_auth("tok-a2-caller")
        .send()
        .await
        .expect("cross account wake");
    assert_eq!(cross_acct.status(), StatusCode::NOT_FOUND);

    // 2. Waking a node without wol_mac_address must return 400 Bad Request.
    let missing_mac = client
        .post(format!("{}/v1/nodes/peer-online/wake", hub.base_url))
        .bearer_auth("tok-a1-caller")
        .send()
        .await
        .expect("missing mac wake");
    assert_eq!(missing_mac.status(), StatusCode::BAD_REQUEST);

    // 3. Valid wake relays WakeLanPeer to online acct-1 peer(s) ONLY, normalized to uppercase colons.
    let wake_resp = client
        .post(format!("{}/v1/nodes/target-node/wake", hub.base_url))
        .bearer_auth("tok-a1-caller")
        .send()
        .await
        .expect("valid wake");
    assert_eq!(wake_resp.status(), StatusCode::OK);
    let body: WakeNodeResponse = wake_resp.json().await.expect("wake json");
    assert_eq!(body.target_device_id, "target-node");
    assert_eq!(body.mac_address, "AA:BB:CC:DD:EE:11");
    assert_eq!(body.relayed_via_nodes, 1);

    let relayed = tokio::time::timeout(Duration::from_secs(2), next_ws_msg(&mut ws_a1_peer))
        .await
        .expect("peer receives wake message");
    match relayed {
        NodeServerMessage::WakeLanPeer {
            target_device_id,
            mac_address,
        } => {
            assert_eq!(target_device_id, "target-node");
            assert_eq!(mac_address, "AA:BB:CC:DD:EE:11");
        }
        other => panic!("expected WakeLanPeer, got {other:?}"),
    }

    // Account 2 peer must NOT receive acct-1's WakeLanPeer relay.
    let a2_extra =
        tokio::time::timeout(Duration::from_millis(200), next_ws_msg(&mut ws_a2_peer)).await;
    assert!(
        a2_extra.is_err(),
        "acct-2 peer must not receive acct-1 wake"
    );

    // 4. Immediate repeat wake hits per-account/node 5s cooldown (429 + Retry-After).
    let throttled = client
        .post(format!("{}/v1/nodes/target-node/wake", hub.base_url))
        .bearer_auth("tok-a1-caller")
        .send()
        .await
        .expect("throttled wake");
    assert_eq!(throttled.status(), StatusCode::TOO_MANY_REQUESTS);
    assert!(
        throttled
            .headers()
            .get(reqwest::header::RETRY_AFTER)
            .is_some()
    );

    let _ = ws_a1_peer.close(None).await;
    let _ = ws_a2_peer.close(None).await;
}

#[tokio::test]
#[ignore = "needs DATABASE_URL"]
async fn unit11_opt_in_e2e_encrypted_shell_relay() {
    use tokio_tungstenite::tungstenite::client::IntoClientRequest;

    let _guard = db_guard().lock().await;
    let (url, pool) = setup_clean_db().await;
    let mut cfg = test_config(url, temp_cas_dir("unit11-shell"));
    cfg.session_recheck_secs = 1;
    let hub = start_hub_with_config(cfg, pool).await;

    let acct1_caller = register_device(&hub.verifier, "tok-a1-cli", "acct-1", "cli-laptop");
    let a1_node_keys = register_device(&hub.verifier, "tok-a1-node", "acct-1", "node-shell");
    let _acct2_caller = register_device(&hub.verifier, "tok-a2-cli", "acct-2", "acct2-laptop");

    // 1. Offline node -> 404 Not Found.
    let ws_base = hub.base_url.replacen("http://", "ws://", 1);
    let make_req = |token: &str, dev: &str| {
        let mut req = format!("{ws_base}/v1/nodes/{dev}/shell")
            .into_client_request()
            .expect("ws req");
        req.headers_mut().insert(
            "Authorization",
            format!("Bearer {token}").parse().expect("header"),
        );
        req
    };

    let offline_err = tokio_tungstenite::connect_async(make_req("tok-a1-cli", "node-shell"))
        .await
        .expect_err("offline node must fail");
    match offline_err {
        tokio_tungstenite::tungstenite::Error::Http(resp) => {
            assert_eq!(resp.status(), StatusCode::NOT_FOUND);
        }
        other => panic!("expected HTTP 404, got {other:?}"),
    }

    // Connect node-shell with allow_shell = false (default).
    let (mut ws_node, _, _) = connect_and_auth_node(
        &hub,
        "tok-a1-node",
        "acct-1",
        "node-shell",
        &a1_node_keys,
        DeviceRole::Node,
        ready_budget(true),
        vec![],
    )
    .await;

    // 2. Cross-account caller -> 404 Not Found.
    let cross_err = tokio_tungstenite::connect_async(make_req("tok-a2-cli", "node-shell"))
        .await
        .expect_err("cross account must fail");
    match cross_err {
        tokio_tungstenite::tungstenite::Error::Http(resp) => {
            assert_eq!(resp.status(), StatusCode::NOT_FOUND);
        }
        other => panic!("expected HTTP 404, got {other:?}"),
    }

    // 3. Same-account caller when allow_shell == false -> 403 Forbidden.
    let disabled_err = tokio_tungstenite::connect_async(make_req("tok-a1-cli", "node-shell"))
        .await
        .expect_err("disabled shell must return 403");
    match disabled_err {
        tokio_tungstenite::tungstenite::Error::Http(resp) => {
            assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        }
        other => panic!("expected HTTP 403, got {other:?}"),
    }

    // 3b. Opt-in allow_shell = true but paused (sharing_enabled = false) -> 403 Forbidden.
    let mut caps = ready_caps();
    caps.allow_shell = true;
    send_ws_msg(
        &mut ws_node,
        &NodeClientMessage::Heartbeat {
            capabilities: caps.clone(),
            active_budget: ready_budget(false),
            active_leases: vec![],
            device_name: Some("node-shell".into()),
        },
    )
    .await;
    tokio::time::sleep(Duration::from_millis(80)).await;
    let paused_err = tokio_tungstenite::connect_async(make_req("tok-a1-cli", "node-shell"))
        .await
        .expect_err("paused node must reject shell with 403");
    match paused_err {
        tokio_tungstenite::tungstenite::Error::Http(resp) => {
            assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        }
        other => panic!("expected HTTP 403, got {other:?}"),
    }

    // 4. Node advertises allow_shell = true + sharing_enabled = true -> E2E + mutual auth succeeds.
    send_ws_msg(
        &mut ws_node,
        &NodeClientMessage::Heartbeat {
            capabilities: caps,
            active_budget: ready_budget(true),
            active_leases: vec![],
            device_name: Some("node-shell".into()),
        },
    )
    .await;
    tokio::time::sleep(Duration::from_millis(80)).await;

    let (mut ws_cli, _) = tokio_tungstenite::connect_async(make_req("tok-a1-cli", "node-shell"))
        .await
        .expect("opt-in shell ws connect");

    let client_kp = ShellEphemeralKeypair::generate().expect("client kp");
    let client_pub = client_kp.public_b64();
    let signed_at_unix = Utc::now().timestamp();
    let image = Some("alpine:3.20".to_owned());
    let client_signature_b64 = sign_shell_open(
        &acct1_caller,
        "acct-1",
        "cli-laptop",
        "node-shell",
        &client_pub,
        image.as_deref(),
        signed_at_unix,
    );
    let open_json = serde_json::to_string(&ClientShellMessage::Open {
        client_ephemeral_x25519_pub_b64: client_pub.clone(),
        image,
        signed_at_unix,
        client_signature_b64,
    })
    .expect("ser open");
    ws_cli
        .send(Message::Text(open_json.into()))
        .await
        .expect("send open");

    let node_open = tokio::time::timeout(Duration::from_secs(2), next_ws_msg(&mut ws_node))
        .await
        .expect("node receives ShellOpen");
    let (session_id, client_pub_from_hub) = match node_open {
        NodeServerMessage::ShellOpen {
            session_id,
            account_id,
            requester_device_id,
            client_ephemeral_x25519_pub_b64,
            image,
            signed_at_unix: ts,
            client_signature_b64,
        } => {
            assert_eq!(account_id, "acct-1");
            assert_eq!(requester_device_id, "cli-laptop");
            assert_eq!(image.as_deref(), Some("alpine:3.20"));
            verify_shell_open(
                &acct1_caller.public().signing,
                &account_id,
                &requester_device_id,
                "node-shell",
                &client_ephemeral_x25519_pub_b64,
                image.as_deref(),
                ts,
                &client_signature_b64,
            )
            .expect("node verifies client Ed25519 open signature");
            (session_id, client_ephemeral_x25519_pub_b64)
        }
        other => panic!("expected ShellOpen, got {other:?}"),
    };

    let node_kp = ShellEphemeralKeypair::generate().expect("node kp");
    let node_pub = node_kp.public_b64();
    let node_signature_b64 = sign_shell_ready(
        &a1_node_keys,
        "acct-1",
        &session_id,
        "cli-laptop",
        "node-shell",
        &client_pub_from_hub,
        &node_pub,
        SandboxKind::Container,
    );
    let mut node_cipher =
        ShellCipher::from_handshake(&session_id, ShellRole::Node, node_kp, &client_pub_from_hub)
            .expect("node cipher");
    send_ws_msg(
        &mut ws_node,
        &NodeClientMessage::ShellReady {
            session_id: session_id.clone(),
            node_ephemeral_x25519_pub_b64: node_pub,
            sandbox: SandboxKind::Container,
            node_signature_b64,
        },
    )
    .await;

    let ready_txt = loop {
        match tokio::time::timeout(Duration::from_secs(2), ws_cli.next())
            .await
            .expect("cli ready")
        {
            Some(Ok(Message::Text(txt))) => break txt,
            Some(Ok(Message::Ping(p))) => {
                let _ = ws_cli.send(Message::Pong(p)).await;
            }
            other => panic!("expected Ready text, got {other:?}"),
        }
    };
    let mut client_cipher =
        match serde_json::from_str::<HubShellMessage>(&ready_txt).expect("parse") {
            HubShellMessage::Ready {
                session_id: sid,
                node_ephemeral_x25519_pub_b64,
                sandbox,
                node_signature_b64,
            } => {
                assert_eq!(sid, session_id);
                assert_eq!(sandbox, SandboxKind::Container);
                verify_shell_ready(
                    &a1_node_keys.public().signing,
                    "acct-1",
                    &sid,
                    "cli-laptop",
                    "node-shell",
                    &client_pub,
                    &node_ephemeral_x25519_pub_b64,
                    sandbox,
                    &node_signature_b64,
                )
                .expect("client verifies node Ed25519 ready signature");
                assert!(
                    verify_shell_ready(
                        &acct1_caller.public().signing,
                        "acct-1",
                        &sid,
                        "cli-laptop",
                        "node-shell",
                        &client_pub,
                        &node_ephemeral_x25519_pub_b64,
                        sandbox,
                        &node_signature_b64,
                    )
                    .is_err(),
                    "wrong node Ed25519 key must fail verification"
                );
                ShellCipher::from_handshake(
                    &session_id,
                    ShellRole::Client,
                    client_kp,
                    &node_ephemeral_x25519_pub_b64,
                )
                .expect("client cipher")
            }
            other => panic!("expected Ready, got {other:?}"),
        };

    // Encrypted ShellInput -> Node decrypts -> Encrypted ShellOutput -> Client decrypts.
    let (in_seq, in_ct) = client_cipher
        .encrypt_next(b"echo hello-hub\n")
        .expect("encrypt input");
    let input_json = serde_json::to_string(&ClientShellMessage::Input {
        seq: in_seq,
        ciphertext_b64: in_ct,
    })
    .expect("ser input");
    ws_cli
        .send(Message::Text(input_json.into()))
        .await
        .expect("send input");

    let node_in = tokio::time::timeout(Duration::from_secs(2), next_ws_msg(&mut ws_node))
        .await
        .expect("node receives ShellInput");
    match node_in {
        NodeServerMessage::ShellInput {
            session_id: sid,
            seq,
            ciphertext_b64,
        } => {
            assert_eq!(sid, session_id);
            let plain = node_cipher.decrypt(seq, &ciphertext_b64).expect("node dec");
            assert_eq!(plain, b"echo hello-hub\n");
        }
        other => panic!("expected ShellInput, got {other:?}"),
    }

    let (out_seq, out_ct) = node_cipher
        .encrypt_next(b"hello-hub\n")
        .expect("encrypt output");
    send_ws_msg(
        &mut ws_node,
        &NodeClientMessage::ShellOutput {
            session_id: session_id.clone(),
            seq: out_seq,
            ciphertext_b64: out_ct,
        },
    )
    .await;

    let out_txt = match tokio::time::timeout(Duration::from_secs(2), ws_cli.next())
        .await
        .expect("cli receives Output")
    {
        Some(Ok(Message::Text(txt))) => txt,
        other => panic!("expected Output text, got {other:?}"),
    };
    match serde_json::from_str::<HubShellMessage>(&out_txt).expect("parse out") {
        HubShellMessage::Output {
            session_id: sid,
            seq,
            ciphertext_b64,
        } => {
            assert_eq!(sid, session_id);
            let plain = client_cipher
                .decrypt(seq, &ciphertext_b64)
                .expect("cli dec");
            assert_eq!(plain, b"hello-hub\n");
        }
        other => panic!("expected Output, got {other:?}"),
    }

    // Node emits ShellClosed -> Hub relays Closed to client.
    send_ws_msg(
        &mut ws_node,
        &NodeClientMessage::ShellClosed {
            session_id: session_id.clone(),
            exit_code: Some(0),
            reason: None,
        },
    )
    .await;
    let closed_txt = match tokio::time::timeout(Duration::from_secs(2), ws_cli.next())
        .await
        .expect("cli receives Closed")
    {
        Some(Ok(Message::Text(txt))) => txt,
        other => panic!("expected Closed text, got {other:?}"),
    };
    assert_eq!(
        serde_json::from_str::<HubShellMessage>(&closed_txt).expect("parse closed"),
        HubShellMessage::Closed {
            session_id,
            exit_code: Some(0),
            reason: None,
        }
    );
    let _ = ws_cli.close(None).await;

    // 5. Periodic caller session revocation re-check closes active shell WS.
    let (mut ws_revoked, _) =
        tokio_tungstenite::connect_async(make_req("tok-a1-cli", "node-shell"))
            .await
            .expect("connect second shell ws");
    let kp2 = ShellEphemeralKeypair::generate().expect("kp2");
    let pub2 = kp2.public_b64();
    let ts2 = Utc::now().timestamp();
    let sig2 = sign_shell_open(
        &acct1_caller,
        "acct-1",
        "cli-laptop",
        "node-shell",
        &pub2,
        None,
        ts2,
    );
    ws_revoked
        .send(Message::Text(
            serde_json::to_string(&ClientShellMessage::Open {
                client_ephemeral_x25519_pub_b64: pub2,
                image: None,
                signed_at_unix: ts2,
                client_signature_b64: sig2,
            })
            .expect("ser2")
            .into(),
        ))
        .await
        .expect("send2");
    let sid2 = match tokio::time::timeout(Duration::from_secs(2), next_ws_msg(&mut ws_node))
        .await
        .expect("open2")
    {
        NodeServerMessage::ShellOpen { session_id, .. } => session_id,
        other => panic!("expected ShellOpen2, got {other:?}"),
    };
    hub.verifier.revoke("tok-a1-cli");
    let revoked_msg = loop {
        match tokio::time::timeout(Duration::from_secs(4), ws_revoked.next())
            .await
            .expect("revocation close timeout")
        {
            Some(Ok(Message::Text(txt))) => {
                break serde_json::from_str::<HubShellMessage>(&txt).expect("parse revoke");
            }
            Some(Ok(Message::Ping(p))) => {
                let _ = ws_revoked.send(Message::Pong(p)).await;
            }
            other => panic!("expected unauthorized error frame, got {other:?}"),
        }
    };
    match revoked_msg {
        HubShellMessage::Error { error } => assert_eq!(error.code, "unauthorized"),
        other => panic!("expected unauthorized Error, got {other:?}"),
    }
    let node_close = tokio::time::timeout(Duration::from_secs(2), next_ws_msg(&mut ws_node))
        .await
        .expect("node receives ShellClose on revocation");
    assert_eq!(
        node_close,
        NodeServerMessage::ShellClose { session_id: sid2 }
    );

    let _ = ws_node.close(None).await;
}

#[tokio::test]
#[ignore = "needs DATABASE_URL"]
async fn waiting_for_node_v2_shard_ignores_v1_node_and_wakes_only_on_v2_node() {
    let _guard = db_guard().lock().await;
    let (url, pool) = setup_clean_db().await;
    let hub = start_hub_with_config(test_config(url, temp_cas_dir("wait-v2")), pool.clone()).await;
    let client = reqwest::Client::new();

    let _submit_keys = register_device(&hub.verifier, "tok-laptop", "acct-1", "laptop-1");
    let v1_keys = register_device(&hub.verifier, "tok-v1", "acct-1", "node-v1");
    let v2_keys = register_device(&hub.verifier, "tok-v2", "acct-1", "node-v2");

    // Register node-v2 (v1+v2 capable) and node-v1 (v1-only), then take both Offline.
    let mut v2_caps = ready_caps();
    v2_caps.supported_manifest_versions = vec![1, 2];
    let (mut ws_v2, _, _) = connect_and_auth_node_with_caps(
        &hub,
        "tok-v2",
        "acct-1",
        "node-v2",
        &v2_keys,
        DeviceRole::Node,
        v2_caps.clone(),
        ready_budget(true),
        vec![],
    )
    .await;
    let _ = ws_v2.close(None).await;

    let mut v1_caps = ready_caps();
    v1_caps.supported_manifest_versions = vec![1];
    let (mut ws_v1, _, _) = connect_and_auth_node_with_caps(
        &hub,
        "tok-v1",
        "acct-1",
        "node-v1",
        &v1_keys,
        DeviceRole::Node,
        v1_caps.clone(),
        ready_budget(true),
        vec![],
    )
    .await;
    let _ = ws_v1.close(None).await;
    tokio::time::sleep(Duration::from_millis(100)).await;

    // Upload a dummy root tree blob into CAS and submit a v2 job while node-v2 is Offline.
    let root_tree_bytes = b"dummy-sealed-root-tree";
    let root_hex = blake3::hash(root_tree_bytes).to_hex().to_string();
    let cas_put = client
        .put(format!("{}/v1/cas/{}", hub.base_url, root_hex))
        .bearer_auth("tok-laptop")
        .body(root_tree_bytes.to_vec())
        .send()
        .await
        .expect("put root tree");
    assert_eq!(cas_put.status(), StatusCode::NO_CONTENT);

    let root_digest = CasDigest {
        blake3_hex: root_hex,
        size_bytes: root_tree_bytes.len() as u64,
    };
    let mut v2_req = sample_submit_request(
        vec!["node-v1".into(), "node-v2".into()],
        60,
        None,
        ShardConstraints {
            os: Some("linux".into()),
            ..ShardConstraints::default()
        },
        RetryPolicy::Idempotent,
    );
    v2_req.job.manifest_version = 2;
    v2_req.job.manifest_digest = Some(root_digest.clone());
    v2_req.sealed_manifest.clear();
    v2_req.manifest = Some(compute_contracts::ManifestRef {
        version: 2,
        root_tree: root_digest,
        sealed_root_cap: None,
    });

    let sub_resp = client
        .post(format!("{}/v1/jobs", hub.base_url))
        .bearer_auth("tok-laptop")
        .json(&v2_req)
        .send()
        .await
        .expect("submit v2");
    assert_eq!(sub_resp.status(), StatusCode::CREATED);
    let sub: SubmitJobResponse = sub_resp.json().await.expect("parse submit");
    assert_eq!(sub.state, JobState::WaitingForNode);
    assert_eq!(sub.shards[0].state, ShardState::WaitingForNode);

    // 1. v1-only node reconnects Ready: v2 shard MUST stay WaitingForNode (never promoted to queued).
    let (mut ws_v1_ready, st1, _) = connect_and_auth_node_with_caps(
        &hub,
        "tok-v1",
        "acct-1",
        "node-v1",
        &v1_keys,
        DeviceRole::Node,
        v1_caps,
        ready_budget(true),
        vec![],
    )
    .await;
    assert_eq!(st1, NodeStatus::Ready);
    tokio::time::sleep(Duration::from_millis(250)).await;

    let status_after_v1: JobStatusResponse = client
        .get(format!("{}/v1/jobs/{}", hub.base_url, sub.job_id))
        .bearer_auth("tok-laptop")
        .send()
        .await
        .expect("get status")
        .json()
        .await
        .expect("parse status");
    assert_eq!(status_after_v1.state, JobState::WaitingForNode);
    assert_eq!(status_after_v1.shards[0].state, ShardState::WaitingForNode);

    // 2. v2-capable node reconnects Ready: shard promotes to queued and leases onto node-v2.
    let (mut ws_v2_ready, st2, _) = connect_and_auth_node_with_caps(
        &hub,
        "tok-v2",
        "acct-1",
        "node-v2",
        &v2_keys,
        DeviceRole::Node,
        v2_caps,
        ready_budget(true),
        vec![],
    )
    .await;
    assert_eq!(st2, NodeStatus::Ready);

    match next_ws_msg(&mut ws_v2_ready).await {
        NodeServerMessage::LeaseAssign {
            lease, manifest, ..
        } => {
            assert_eq!(lease.job_id, sub.job_id);
            assert_eq!(lease.device_id, "node-v2");
            assert_eq!(manifest.map(|m| m.version), Some(2));
        }
        other => panic!("expected LeaseAssign on node-v2, got {other:?}"),
    }

    let _ = ws_v1_ready.close(None).await;
    let _ = ws_v2_ready.close(None).await;
}

#[tokio::test]
#[ignore = "requires Postgres via DATABASE_URL"]
async fn cas_concurrent_scoped_puts_have_zero_deadlocks_and_exact_quota() {
    let _guard = db_guard().lock().await;
    let (url, pool) = setup_clean_db().await;
    let cas_dir = std::env::temp_dir().join(format!("orbyn-cas-conc-{}", Uuid::new_v4()));
    let cfg = test_config(url.clone(), cas_dir.clone());
    let hub = start_hub_with_config(cfg, pool.clone()).await;

    let keys = DeviceKeys::generate().expect("keys");
    let pubk = keys.public();
    hub.verifier.insert(
        "tok-conc",
        VerifiedSession {
            account_id: "acct-conc".into(),
            device_id: "dev-conc".into(),
            device_state: DeviceState::Trusted,
            app: Some("compute".into()),
            signing_key: pubk.signing,
            agreement_key: pubk.agreement,
        },
    );

    // 1. Fire 16 concurrent HTTP PUT /v1/cas/{hash}?scope=job-conc-1 requests for the same account/scope.
    let client = reqwest::Client::builder()
        .pool_max_idle_per_host(32)
        .build()
        .expect("http client");
    let payloads: Vec<(String, Vec<u8>)> = (0..16usize)
        .map(|i| {
            let data = vec![u8::try_from(i + 1).expect("u8"); 4096 + i * 17];
            let hex = blake3::hash(&data).to_hex().to_string();
            (hex, data)
        })
        .collect();
    let expected_total_bytes: i64 = payloads
        .iter()
        .map(|(_, d)| i64::try_from(d.len()).expect("i64"))
        .sum();

    let mut handles = Vec::with_capacity(payloads.len());
    for (hex, data) in payloads.clone() {
        let client = client.clone();
        let url = format!("{}/v1/cas/{hex}?scope=job-conc-1", hub.base_url);
        handles.push(tokio::spawn(async move {
            let resp = client
                .put(url)
                .bearer_auth("tok-conc")
                .body(data)
                .send()
                .await
                .expect("put chunk");
            resp.status()
        }));
    }
    for h in handles {
        assert_eq!(h.await.expect("join put"), StatusCode::NO_CONTENT);
    }

    let db_sum: i64 = sqlx::query_scalar(
        "SELECT COALESCE(SUM(size_bytes), 0)::BIGINT FROM cas_scoped_objects
         WHERE account_id = 'acct-conc' AND scope_id = 'job-conc-1'",
    )
    .fetch_one(&pool)
    .await
    .expect("query sum");
    assert_eq!(db_sum, expected_total_bytes);

    for (hex, expected) in &payloads {
        let got = hub
            .state
            .cas
            .get_chunk_in_scope(&pool, "acct-conc", Some("job-conc-1"), hex)
            .await
            .expect("get uploaded chunk");
        assert_eq!(&got, expected);
    }

    // 2. Fire 16 concurrent direct `put_chunk_in_scope` calls against a tight quota allowing only 10 chunks.
    sqlx::query("TRUNCATE cas_objects, cas_scoped_objects")
        .execute(&pool)
        .await
        .expect("truncate cas");
    let quota_dir = std::env::temp_dir().join(format!("orbyn-cas-quota-{}", Uuid::new_v4()));
    let chunk_size: usize = 1024;
    let tight_cas = Arc::new(compute_hub::CasStore::new(
        quota_dir.clone(),
        (10 * chunk_size) as u64,
        Duration::from_secs(3600),
    ));

    let mut quota_handles = Vec::with_capacity(16);
    for i in 0..16usize {
        let cas = tight_cas.clone();
        let pool = pool.clone();
        let data = vec![u8::try_from(i + 100).expect("u8"); chunk_size];
        let hex = blake3::hash(&data).to_hex().to_string();
        quota_handles.push(tokio::spawn(async move {
            cas.put_chunk_in_scope(&pool, "acct-quota", Some("job-quota-1"), &hex, &data)
                .await
        }));
    }

    let mut ok_count = 0usize;
    let mut quota_err_count = 0usize;
    for h in quota_handles {
        match h.await.expect("join quota put") {
            Ok(()) => ok_count += 1,
            Err(HubError::CasQuotaExceeded) => quota_err_count += 1,
            Err(other) => panic!("unexpected error under concurrent quota test: {other:?}"),
        }
    }
    assert_eq!(ok_count, 10, "expected exactly 10 chunks accepted");
    assert_eq!(
        quota_err_count, 6,
        "expected exactly 6 chunks rejected with CasQuotaExceeded"
    );

    let quota_sum: i64 = sqlx::query_scalar(
        "SELECT COALESCE(SUM(size_bytes), 0)::BIGINT FROM cas_scoped_objects
         WHERE account_id = 'acct-quota' AND scope_id = 'job-quota-1'",
    )
    .fetch_one(&pool)
    .await
    .expect("query quota sum");
    assert_eq!(quota_sum, i64::try_from(10 * chunk_size).expect("i64"));

    // Verify no leaked `.tmp-*` files remain in the CAS directory tree.
    let mut stack = vec![quota_dir.clone()];
    while let Some(dir) = stack.pop() {
        if let Ok(entries) = std::fs::read_dir(&dir) {
            for entry in entries.flatten() {
                let p = entry.path();
                if p.is_dir() {
                    stack.push(p);
                } else if let Some(name) = p.file_name().and_then(|n| n.to_str()) {
                    assert!(
                        !name.starts_with(".tmp-"),
                        "leaked temp file in CAS dir: {}",
                        p.display()
                    );
                }
            }
        }
    }

    let _ = std::fs::remove_dir_all(&quota_dir);
}

#[tokio::test]
#[ignore = "requires Postgres via DATABASE_URL"]
async fn cas_dropped_put_future_cleans_up_temp_file() {
    let _guard = db_guard().lock().await;
    let (_url, pool) = setup_clean_db().await;
    let cas_dir = std::env::temp_dir().join(format!("orbyn-cas-abort-{}", Uuid::new_v4()));
    let cas = Arc::new(compute_hub::CasStore::new(
        cas_dir.clone(),
        10 * 1024 * 1024,
        Duration::from_secs(3600),
    ));

    // Hold the quota advisory lock on a separate transaction so `put_chunk_in_scope` writes and
    // fsyncs its `.tmp-*` file and then blocks awaiting the lock.
    let mut blocker_tx = pool.begin().await.expect("begin blocker tx");
    sqlx::query("SELECT pg_advisory_xact_lock(hashtext('compute_cas_quota'))")
        .execute(&mut *blocker_tx)
        .await
        .expect("acquire advisory lock");

    let data = vec![0x5Au8; 4096];
    let hex = blake3::hash(&data).to_hex().to_string();
    let cas_clone = cas.clone();
    let pool_clone = pool.clone();
    let hex_clone = hex.clone();
    let put_handle = tokio::spawn(async move {
        cas_clone
            .put_chunk_in_scope(
                &pool_clone,
                "acct-abort",
                Some("job-abort"),
                &hex_clone,
                &data,
            )
            .await
    });

    // Wait until the `.tmp-*` file appears on disk, confirming the future is suspended mid-flight.
    let mut saw_tmp = false;
    for _ in 0..100 {
        let mut stack = vec![cas_dir.clone()];
        while let Some(dir) = stack.pop() {
            if let Ok(entries) = std::fs::read_dir(&dir) {
                for entry in entries.flatten() {
                    let p = entry.path();
                    if p.is_dir() {
                        stack.push(p);
                    } else if let Some(name) = p.file_name().and_then(|n| n.to_str())
                        && name.starts_with(".tmp-")
                    {
                        saw_tmp = true;
                    }
                }
            }
        }
        if saw_tmp {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(
        saw_tmp,
        "expected put_chunk_in_scope to create .tmp-* file before blocking on advisory lock"
    );

    // Abort/drop the in-flight `put_chunk_in_scope` future and wait for cancellation to complete.
    put_handle.abort();
    let join_err = put_handle.await.expect_err("task should be aborted");
    assert!(join_err.is_cancelled());

    blocker_tx.rollback().await.expect("rollback blocker tx");

    // Verify zero `.tmp-*` files remain and no uncommitted destination object exists.
    let mut stack = vec![cas_dir.clone()];
    while let Some(dir) = stack.pop() {
        if let Ok(entries) = std::fs::read_dir(&dir) {
            for entry in entries.flatten() {
                let p = entry.path();
                if p.is_dir() {
                    stack.push(p);
                } else if let Some(name) = p.file_name().and_then(|n| n.to_str()) {
                    assert!(
                        !name.starts_with(".tmp-"),
                        "leaked temp file after dropped put future: {}",
                        p.display()
                    );
                    assert_ne!(
                        name, hex,
                        "aborted put future must not publish destination file"
                    );
                }
            }
        }
    }

    let _ = std::fs::remove_dir_all(&cas_dir);
}

fn orbyn_scoped_header(
    worker_keys: &DeviceKeys,
    worker_device_id: &str,
    account_id: &str,
    method: &str,
    path: &str,
) -> String {
    let auth = compute_crypto::sign_scoped_http_auth(
        worker_keys,
        worker_device_id,
        account_id,
        Utc::now().timestamp(),
        &Uuid::new_v4().to_string(),
        method,
        path,
    );
    let json = serde_json::to_vec(&auth).expect("serialize scoped auth");
    format!("OrbynScoped {}", URL_SAFE_NO_PAD.encode(json))
}

#[tokio::test]
#[ignore = "requires local Postgres; run with --include-ignored"]
async fn v3_object_endpoints_enforce_auth_immutability_and_active_lease() {
    let _guard = db_guard().lock().await;
    let (url, pool) = setup_clean_db().await;
    let hub = start_hub_with_config(
        test_config(url, temp_cas_dir("unit-v3-objects")),
        pool.clone(),
    )
    .await;

    let laptop_keys = register_device(&hub.verifier, "tok-laptop", "acct-1", "laptop-1");
    let worker_keys = DeviceKeys::generate().expect("scoped worker");

    // Register a scoped compute-only worker signed by laptop_keys.
    let worker_cert = compute_crypto::sign_scoped_worker_cert(
        &laptop_keys,
        &compute_contracts::ScopedWorkerCert {
            version: 1,
            account_id: "acct-1".into(),
            worker_device_id: "worker-scoped-1".into(),
            worker_signing_key_b64: URL_SAFE_NO_PAD.encode(worker_keys.public().signing),
            worker_agreement_key_b64: URL_SAFE_NO_PAD.encode(worker_keys.public().agreement),
            issuer_device_id: "laptop-1".into(),
            issuer_signing_key_b64: URL_SAFE_NO_PAD.encode(laptop_keys.public().signing),
            scopes: vec!["compute:worker".into()],
            issued_at_unix: Utc::now().timestamp() - 5,
            expires_at_unix: Utc::now().timestamp() + 3600,
            issuer_signature_b64: String::new(),
        },
    )
    .expect("sign scoped cert");

    let client = reqwest::Client::new();
    let reg_resp = client
        .post(format!("{}/v1/workers/scoped", hub.base_url))
        .bearer_auth("tok-laptop")
        .json(&compute_contracts::RegisterScopedWorkerRequest {
            cert: worker_cert.clone(),
        })
        .send()
        .await
        .expect("register scoped");
    assert_eq!(reg_resp.status(), StatusCode::CREATED);

    let obj_id = "ab".repeat(32);
    let obj_bytes_1 = b"first-sealed-object-bytes".to_vec();
    let obj_bytes_2 = b"second-different-bytes-ignored".to_vec();

    // 1. Scoped worker gets 403 on POST /v1/objects/missing and PUT /v1/objects/{id}.
    let missing_denied = client
        .post(format!("{}/v1/objects/missing", hub.base_url))
        .header(
            reqwest::header::AUTHORIZATION,
            orbyn_scoped_header(
                &worker_keys,
                "worker-scoped-1",
                "acct-1",
                "POST",
                "/v1/objects/missing",
            ),
        )
        .json(&compute_contracts::ObjectMissingRequest {
            object_ids: vec![obj_id.clone()],
        })
        .send()
        .await
        .expect("missing denied");
    assert_eq!(missing_denied.status(), StatusCode::FORBIDDEN);

    let put_path = format!("/v1/objects/{obj_id}");
    let put_denied = client
        .put(format!("{}{put_path}", hub.base_url))
        .header(
            reqwest::header::AUTHORIZATION,
            orbyn_scoped_header(&worker_keys, "worker-scoped-1", "acct-1", "PUT", &put_path),
        )
        .body(obj_bytes_1.clone())
        .send()
        .await
        .expect("put denied");
    assert_eq!(put_denied.status(), StatusCode::FORBIDDEN);

    // 2. Scoped worker WITHOUT an active v3 lease gets 403 on GET /v1/objects/{id}.
    let get_denied = client
        .get(format!("{}{put_path}", hub.base_url))
        .header(
            reqwest::header::AUTHORIZATION,
            orbyn_scoped_header(&worker_keys, "worker-scoped-1", "acct-1", "GET", &put_path),
        )
        .send()
        .await
        .expect("get denied without lease");
    assert_eq!(get_denied.status(), StatusCode::FORBIDDEN);

    // 3. Submitter uploads object and re-uploading unexpired object skips overwrite (immutable 204).
    let put_ok = client
        .put(format!("{}{put_path}", hub.base_url))
        .bearer_auth("tok-laptop")
        .body(obj_bytes_1.clone())
        .send()
        .await
        .expect("put 1");
    assert_eq!(put_ok.status(), StatusCode::NO_CONTENT);

    let put_idem = client
        .put(format!("{}{put_path}", hub.base_url))
        .bearer_auth("tok-laptop")
        .body(obj_bytes_2)
        .send()
        .await
        .expect("put 2 immutable");
    assert_eq!(put_idem.status(), StatusCode::NO_CONTENT);

    let got_submitter = client
        .get(format!("{}{put_path}", hub.base_url))
        .bearer_auth("tok-laptop")
        .send()
        .await
        .expect("get submitter")
        .bytes()
        .await
        .expect("bytes");
    assert_eq!(got_submitter.as_ref(), obj_bytes_1.as_slice());

    // 4. POST /v1/objects/missing reconciles missing vs present.
    let other_id = "cd".repeat(32);
    let missing_resp: compute_contracts::ObjectMissingResponse = client
        .post(format!("{}/v1/objects/missing", hub.base_url))
        .bearer_auth("tok-laptop")
        .json(&compute_contracts::ObjectMissingRequest {
            object_ids: vec![obj_id.clone(), other_id.clone()],
        })
        .send()
        .await
        .expect("missing check")
        .json()
        .await
        .expect("missing json");
    assert_eq!(missing_resp.missing, vec![other_id]);

    // 5. Connect scoped worker supporting v3, submit a v3 job, grant lease -> GET succeeds;
    //    complete shard -> GET returns 403 again!
    let mut caps = ready_caps();
    caps.supported_manifest_versions = vec![1, 2, 3];
    let (mut ws, _st, _) = connect_and_auth_node_with_scoped_cert(
        &hub,
        "acct-1",
        "worker-scoped-1",
        &worker_keys,
        worker_cert,
        DeviceRole::Node,
        caps,
        ready_budget(true),
    )
    .await;

    let mut v3_req = sample_submit_request(
        vec!["worker-scoped-1".into()],
        60,
        None,
        ShardConstraints {
            os: Some("linux".into()),
            ..ShardConstraints::default()
        },
        RetryPolicy::Idempotent,
    );
    v3_req.job.manifest_version = 3;
    let root_digest = CasDigest {
        blake3_hex: obj_id.clone(),
        size_bytes: obj_bytes_1.len() as u64,
    };
    v3_req.job.manifest_digest = Some(root_digest.clone());
    v3_req.sealed_manifest.clear();
    v3_req.manifest = Some(compute_contracts::ManifestRef {
        version: 3,
        root_tree: root_digest,
        sealed_root_cap: Some(URL_SAFE_NO_PAD.encode(b"sealed-cap-placeholder")),
    });

    let sub = client
        .post(format!("{}/v1/jobs", hub.base_url))
        .bearer_auth("tok-laptop")
        .json(&v3_req)
        .send()
        .await
        .expect("submit v3");
    assert_eq!(sub.status(), StatusCode::CREATED);

    let sub_body: SubmitJobResponse = sub.json().await.expect("parse submit");
    let (lease_id, leased_shard_id) = match next_ws_msg(&mut ws).await {
        NodeServerMessage::LeaseAssign {
            lease, manifest, ..
        } => {
            assert_eq!(manifest.map(|m| m.version), Some(3));
            (lease.lease_id, lease.shard_id)
        }
        other => panic!("expected LeaseAssign, got {other:?}"),
    };

    let get_allowed = client
        .get(format!("{}{put_path}", hub.base_url))
        .header(
            reqwest::header::AUTHORIZATION,
            orbyn_scoped_header(&worker_keys, "worker-scoped-1", "acct-1", "GET", &put_path),
        )
        .send()
        .await
        .expect("get allowed with lease");
    assert_eq!(get_allowed.status(), StatusCode::OK);
    assert_eq!(
        get_allowed.bytes().await.expect("bytes").as_ref(),
        obj_bytes_1.as_slice()
    );

    send_ws_msg(
        &mut ws,
        &NodeClientMessage::ShardProgress {
            job_id: sub_body.job_id.clone(),
            shard_id: leased_shard_id.clone(),
            lease_id,
            state: ShardState::Staging,
        },
    )
    .await;
    send_ws_msg(
        &mut ws,
        &NodeClientMessage::ShardProgress {
            job_id: sub_body.job_id.clone(),
            shard_id: leased_shard_id.clone(),
            lease_id,
            state: ShardState::Running,
        },
    )
    .await;
    send_ws_msg(
        &mut ws,
        &NodeClientMessage::ShardCompleted {
            timings: None,
            job_id: sub_body.job_id.clone(),
            shard_id: leased_shard_id,
            lease_id,
            output_digest: None,
            duration_ms: 10,
        },
    )
    .await;
    let mut completed = false;
    for _ in 0..40 {
        let st: JobStatusResponse = client
            .get(format!("{}/v1/jobs/{}", hub.base_url, sub_body.job_id))
            .bearer_auth("tok-laptop")
            .send()
            .await
            .expect("poll job")
            .json()
            .await
            .expect("json");
        if st.state == JobState::Completed {
            completed = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(completed, "v3 job did not reach Completed state");

    let get_after_complete = client
        .get(format!("{}{put_path}", hub.base_url))
        .header(
            reqwest::header::AUTHORIZATION,
            orbyn_scoped_header(&worker_keys, "worker-scoped-1", "acct-1", "GET", &put_path),
        )
        .send()
        .await
        .expect("get after complete");
    assert_eq!(get_after_complete.status(), StatusCode::FORBIDDEN);
    let _ = ws.close(None).await;
}

#[allow(clippy::too_many_arguments)]
async fn connect_and_auth_node_with_scoped_cert(
    hub: &TestHub,
    account_id: &str,
    device_id: &str,
    keys: &DeviceKeys,
    cert: compute_contracts::ScopedWorkerCert,
    role: DeviceRole,
    caps: NodeCapabilities,
    budget: NodeBudget,
) -> (WsSocket, NodeStatus, Vec<ActiveLeaseRef>) {
    let (mut ws, _) = tokio_tungstenite::connect_async(format!("{}/v1/nodes/ws", hub.ws_base))
        .await
        .expect("connect ws");
    let ch = match next_ws_msg(&mut ws).await {
        NodeServerMessage::Challenge { challenge } => challenge,
        other => panic!("expected Challenge, got {other:?}"),
    };
    let nonce: [u8; 32] = URL_SAFE_NO_PAD
        .decode(ch.nonce_b64.as_bytes())
        .expect("b64")
        .try_into()
        .expect("32");
    let now = Utc::now().timestamp();
    let sig = sign_connect_proof(keys, account_id, device_id, &nonce, now).expect("sig");
    send_ws_msg(
        &mut ws,
        &NodeClientMessage::Authenticate {
            proof: NodeConnectProof {
                account_id: account_id.into(),
                device_id: device_id.into(),
                device_name: None,
                nonce_b64: ch.nonce_b64,
                signed_at_unix: now,
                signature_b64: URL_SAFE_NO_PAD.encode(sig),
                bearer_token: None,
                scoped_cert: Some(cert),
                role,
                capabilities: caps,
                active_budget: budget,
                active_leases: vec![],
            },
        },
    )
    .await;
    match next_ws_msg(&mut ws).await {
        NodeServerMessage::Authenticated {
            status,
            reattached_leases,
            ..
        } => (ws, status, reattached_leases),
        other => panic!("expected Authenticated, got {other:?}"),
    }
}

#[tokio::test]
#[ignore = "requires local Postgres; run with --include-ignored"]
async fn v3_object_quota_min_evict_age_and_unlink_after_commit() {
    let _guard = db_guard().lock().await;
    let (_url, pool) = setup_clean_db().await;
    let cas_dir = temp_cas_dir("unit-v3-evict");
    let store = compute_hub::CasStore::new(cas_dir.clone(), 200, Duration::from_secs(3600));

    let id_a = "11".repeat(32);
    let id_b = "22".repeat(32);
    let bytes_a = vec![b'a'; 150];
    let bytes_b = vec![b'b'; 100];

    assert!(
        store
            .put_object(&pool, "acct-1", &id_a, &bytes_a)
            .await
            .expect("put a")
    );

    // Recent object (< MIN_EVICT_AGE = 30m) cannot be evicted; quota rejects B cleanly.
    let err = store
        .put_object(&pool, "acct-1", &id_b, &bytes_b)
        .await
        .expect_err("must reject when only hot objects exist");
    assert!(matches!(err, HubError::CasQuotaExceeded));
    assert_eq!(
        store
            .get_object(&pool, "acct-1", &id_a)
            .await
            .expect("still present"),
        bytes_a
    );

    // Once past min_evict_age, B commits and A is removed from DB and disk after commit.
    assert!(
        store
            .put_object_with_min_evict_age(&pool, "acct-1", &id_b, &bytes_b, Duration::ZERO)
            .await
            .expect("evict old object")
    );
    assert!(matches!(
        store.get_object(&pool, "acct-1", &id_a).await,
        Err(HubError::NotFound)
    ));
    assert_eq!(
        store
            .get_object(&pool, "acct-1", &id_b)
            .await
            .expect("b present"),
        bytes_b
    );
    let _ = std::fs::remove_dir_all(&cas_dir);
}

#[tokio::test]
#[ignore = "requires local Postgres; run with --include-ignored"]
async fn v3_submitter_claim_and_aok_head_cas_contracts() {
    let _guard = db_guard().lock().await;
    let (url, pool) = setup_clean_db().await;
    let hub = start_hub_with_config(test_config(url, temp_cas_dir("unit-v3-claims")), pool).await;

    let laptop_keys = register_device(&hub.verifier, "tok-laptop", "acct-1", "laptop-1");
    let rogue_keys = DeviceKeys::generate().expect("rogue");
    let client = reqwest::Client::new();

    // Bad signature claim rejected with 400.
    let bad_claim = compute_crypto::sign_submitter_claim(
        &rogue_keys,
        "acct-1",
        "laptop-1",
        Utc::now().timestamp(),
    );
    let bad_resp = client
        .put(format!("{}/v1/submitter-claim", hub.base_url))
        .bearer_auth("tok-laptop")
        .json(&bad_claim)
        .send()
        .await
        .expect("put bad claim");
    assert_eq!(bad_resp.status(), StatusCode::BAD_REQUEST);

    // Valid claim stored, listed, and deleted.
    let good_claim = compute_crypto::sign_submitter_claim(
        &laptop_keys,
        "acct-1",
        "laptop-1",
        Utc::now().timestamp(),
    );
    assert_eq!(
        client
            .put(format!("{}/v1/submitter-claim", hub.base_url))
            .bearer_auth("tok-laptop")
            .json(&good_claim)
            .send()
            .await
            .expect("put good claim")
            .status(),
        StatusCode::NO_CONTENT
    );
    let listed: compute_contracts::SubmitterClaimsResponse = client
        .get(format!("{}/v1/submitter-claims", hub.base_url))
        .bearer_auth("tok-laptop")
        .send()
        .await
        .expect("list claims")
        .json()
        .await
        .expect("claims json");
    assert_eq!(listed.claims, vec![good_claim]);

    assert_eq!(
        client
            .delete(format!("{}/v1/submitter-claim", hub.base_url))
            .bearer_auth("tok-laptop")
            .send()
            .await
            .expect("delete claim")
            .status(),
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        client
            .get(format!("{}/v1/submitter-claim", hub.base_url))
            .bearer_auth("tok-laptop")
            .send()
            .await
            .expect("get deleted claim")
            .status(),
        StatusCode::NOT_FOUND
    );

    // AOK head CAS lifecycle.
    assert_eq!(
        client
            .get(format!("{}/v1/aok-head", hub.base_url))
            .bearer_auth("tok-laptop")
            .send()
            .await
            .expect("missing head")
            .status(),
        StatusCode::NOT_FOUND
    );

    let k1 = URL_SAFE_NO_PAD.encode([1u8; 16]);
    let k2 = URL_SAFE_NO_PAD.encode([2u8; 16]);
    let init_resp = client
        .put(format!("{}/v1/aok-head", hub.base_url))
        .bearer_auth("tok-laptop")
        .json(&compute_contracts::UpdateAokHeadRequest {
            key_id_b64: k1.clone(),
            prev_key_id_b64: None,
        })
        .send()
        .await
        .expect("init head");
    assert_eq!(init_resp.status(), StatusCode::OK);

    let conflict_resp = client
        .put(format!("{}/v1/aok-head", hub.base_url))
        .bearer_auth("tok-laptop")
        .json(&compute_contracts::UpdateAokHeadRequest {
            key_id_b64: k2.clone(),
            prev_key_id_b64: None,
        })
        .send()
        .await
        .expect("conflict init");
    assert_eq!(conflict_resp.status(), StatusCode::CONFLICT);

    let rot_resp = client
        .put(format!("{}/v1/aok-head", hub.base_url))
        .bearer_auth("tok-laptop")
        .json(&compute_contracts::UpdateAokHeadRequest {
            key_id_b64: k2.clone(),
            prev_key_id_b64: Some(k1.clone()),
        })
        .send()
        .await
        .expect("rotate head");
    assert_eq!(rot_resp.status(), StatusCode::OK);
    let head: compute_contracts::ComputeAokHead = rot_resp.json().await.expect("head json");
    assert_eq!(head.key_id_b64, k2);
    assert_eq!(head.prev_key_id_b64.as_deref(), Some(k1.as_str()));
}

/// Compare placement on either side of the original 128-candidate window.
/// Run with --ignored --nocapture against a disposable database (tables are truncated).
#[tokio::test]
#[ignore = "scheduler benchmark needs disposable DATABASE_URL"]
async fn benchmark_scheduler_busy_macos_idle_linux() {
    let _guard = db_guard().lock().await;
    const PASSES: u32 = 10;

    for blocked in [127_u32, 128, 256, 512] {
        let (url, pool) = setup_clean_db().await;
        // Drive individual passes without the background scheduler racing the measurement.
        let state = HubState::new(
            test_config(url, temp_cas_dir("placement")),
            pool.clone(),
            Arc::new(MockSessionVerifier::new()),
        );
        for os in ["macos", "linux"] {
            let mut caps = ready_caps();
            caps.os = os.into();
            let mut budget = ready_budget(true);
            budget.max_concurrent_leases = 1;
            db::upsert_connected_node(&pool, "acct", os, None, DeviceRole::Node, &caps, budget)
                .await
                .expect("register single-slot node");
        }
        let (_, mut mac, _) = state.live_nodes.register("acct", "macos").expect("mac");
        let (_, mut linux, _) = state.live_nodes.register("acct", "linux").expect("linux");
        let request = |os: &str| {
            sample_submit_request(
                vec![os.into()],
                60,
                None,
                ShardConstraints {
                    os: Some(os.into()),
                    ..ShardConstraints::default()
                },
                RetryPolicy::Idempotent,
            )
        };
        db::submit_job(&pool, "acct", "client", request("macos"))
            .await
            .expect("submit occupying job");
        assert_eq!(
            scheduler::schedule_once(&state).await.expect("occupy mac"),
            1
        );
        assert!(matches!(
            mac.try_recv(),
            Ok(NodeServerMessage::LeaseAssign { .. })
        ));

        let mut backlog = request("macos");
        backlog.job.kind = JobKind::Fanout;
        let template = backlog.job.shards.remove(0);
        backlog.job.shards = (0..blocked)
            .map(|index| ShardSpec {
                shard_id: format!("mac-{index}"),
                shard_index: index,
                ..template.clone()
            })
            .collect();
        db::submit_job(&pool, "acct", "client", backlog)
            .await
            .expect("submit mac backlog");
        let (probe, _) = db::submit_job(&pool, "acct", "client", request("linux"))
            .await
            .expect("submit linux probe");
        let ready = db::load_ready_candidates(&pool, i64::from(blocked) + 1)
            .await
            .expect("verify initial placement order");
        assert_eq!(ready.len(), blocked as usize + 1);
        assert_eq!(ready.last().expect("probe").job.job_id, probe.job_id);

        let start = std::time::Instant::now();
        let mut placed = None;
        for pass in 1..=PASSES {
            match scheduler::schedule_once(&state).await.expect("placement") {
                0 => continue,
                1 => {
                    let NodeServerMessage::LeaseAssign { job, .. } =
                        linux.try_recv().expect("linux lease")
                    else {
                        panic!("expected lease assignment");
                    };
                    assert_eq!(job.job_id, probe.job_id);
                    placed = Some(pass);
                    break;
                }
                count => panic!("only one free slot, got {count} grants"),
            }
        }
        println!(
            "busy_macos_shards={blocked} passes={} linux_leased={} elapsed_us={}",
            placed.unwrap_or(PASSES),
            placed.is_some(),
            start.elapsed().as_micros()
        );
        let pass_limit = (blocked / 128).max(1);
        assert!(
            placed.is_some_and(|pass| pass <= pass_limit),
            "Linux must receive a lease within {pass_limit} passes behind {blocked} busy shards"
        );
        pool.close().await;
    }
}

fn shared_action(key: &str, recipients: &[&str]) -> SubmitJobRequest {
    let mut req = sample_submit_request(
        recipients.iter().map(|id| (*id).to_owned()).collect(),
        60,
        None,
        ShardConstraints::default(),
        RetryPolicy::Idempotent,
    );
    req.job.shards[0].use_action_cache = true;
    req.job.shards[0].action_key_hash = blake3::hash(key.as_bytes()).to_hex().to_string();
    req
}

async fn register_action_worker(pool: &PgPool, account: &str, node: &str) {
    db::upsert_connected_node(
        pool,
        account,
        node,
        None,
        DeviceRole::Node,
        &ready_caps(),
        ready_budget(true),
    )
    .await
    .expect("register action worker");
}

#[tokio::test]
#[ignore = "needs disposable DATABASE_URL"]
async fn shared_action_elects_one_execution_and_recovers_followers_after_restart() {
    let _guard = db_guard().lock().await;
    let (url, pool) = setup_clean_db().await;
    register_action_worker(&pool, "acct", "node").await;
    let submissions = futures_util::future::try_join_all((0..5).map(|_| {
        db::submit_job(
            &pool,
            "acct",
            "client",
            shared_action("build", &["client", "node"]),
        )
    }))
    .await
    .expect("five concurrent submissions");
    let jobs: Vec<_> = submissions
        .iter()
        .map(|(job, new)| {
            assert!(*new);
            job.job_id.as_str()
        })
        .collect();
    let leases = futures_util::future::try_join_all(
        jobs.iter()
            .map(|id| db::grant_lease_for_ready_shard(&pool, id, "s1", "node", 30)),
    )
    .await
    .expect("competing lease transactions");
    let mut grants = leases.into_iter().flatten();
    let leader = grants.next().expect("one execution");
    assert!(grants.next().is_none());
    let followers: Vec<_> = jobs
        .iter()
        .copied()
        .filter(|id| *id != leader.job_id)
        .collect();
    assert_eq!(followers.len(), 4);
    let (cancelled, targets) = db::cancel_job(&pool, "acct", followers[0])
        .await
        .expect("detach");
    assert_eq!(cancelled.state, JobState::Cancelled);
    assert!(targets.is_empty());
    for state in [ShardState::Staging, ShardState::Running] {
        db::update_shard_progress(&pool, "node", &leader.job_id, "s1", leader.lease_id, state)
            .await
            .expect("advance");
    }
    assert!(
        db::grant_lease_for_ready_shard(&pool, followers[1], "s1", "node", 30)
            .await
            .expect("active lease")
            .is_none()
    );
    db::complete_shard_measured(
        &pool,
        "node",
        &leader.job_id,
        "s1",
        leader.lease_id,
        None,
        3456,
        Some(compute_contracts::WorkerTimings {
            execution_ms: Some(3000),
            ..Default::default()
        }),
    )
    .await
    .expect("complete leader");
    // One request races with completion and rechecks the cache at grant time.
    assert!(
        db::grant_lease_for_ready_shard(&pool, followers[1], "s1", "node", 30)
            .await
            .expect("late lease")
            .is_none()
    );
    // A fresh Hub with no connected workers must deliver remaining results from Postgres.
    let restarted = HubState::new(
        test_config(url, temp_cas_dir("restart")),
        pool.clone(),
        Arc::new(MockSessionVerifier::new()),
    );
    scheduler::sweep_once(&restarted)
        .await
        .expect("restart sweep");
    for id in jobs {
        let status = db::get_job_status(&pool, "acct", id).await.expect("status");
        let shard = &status.shards[0];
        if id == followers[0] {
            assert_eq!(status.state, JobState::Cancelled);
            assert!(!shard.cache_hit);
        } else if id == leader.job_id {
            assert_eq!(shard.duration_ms, Some(3456));
            assert_eq!(
                shard.delivery,
                Some(compute_contracts::ShardDelivery::Executed)
            );
            assert_eq!(
                shard.timings.as_ref().expect("leader timings").execution_ms,
                Some(3000)
            );
            assert!(shard.queue_ms.is_some());
            assert_eq!(shard.producer_device_id.as_deref(), Some("node"));
            assert_eq!(shard.attempt, 1);
        } else {
            assert_eq!(status.state, JobState::Completed);
            assert_eq!(shard.attempt, 0);
            assert_eq!(shard.duration_ms, None);
            assert!(shard.cache_hit);
            assert_eq!(
                shard.delivery,
                Some(compute_contracts::ShardDelivery::Joined)
            );
            assert_eq!(shard.producer_device_id.as_deref(), Some("node"));
            assert!(shard.timings.is_none() && shard.queue_ms.is_none());
            assert_eq!(
                shard.cached_from_job_id.as_deref(),
                Some(leader.job_id.as_str())
            );
        }
    }
    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM leases")
        .fetch_one(&pool)
        .await
        .expect("lease count");
    assert_eq!(count, 1);
}

#[tokio::test]
#[ignore = "needs disposable DATABASE_URL"]
async fn shared_action_releases_followers_on_detached_failure_expiry_and_revocation() {
    let _guard = db_guard().lock().await;
    let (_, pool) = setup_clean_db().await;
    register_action_worker(&pool, "acct", "node").await;
    register_action_worker(&pool, "acct", "backup").await;
    for outcome in ["failure", "expire", "revoke"] {
        let req = shared_action(outcome, &["client", "node", "backup"]);
        let (leader, _) = db::submit_job(&pool, "acct", "client", req.clone())
            .await
            .expect("leader");
        let lease = db::grant_lease_for_ready_shard(&pool, &leader.job_id, "s1", "node", 30)
            .await
            .expect("elect")
            .expect("leader lease");
        let (follower, _) = db::submit_job(&pool, "acct", "client", req)
            .await
            .expect("follower");
        assert!(
            db::grant_lease_for_ready_shard(&pool, &follower.job_id, "s1", "backup", 30)
                .await
                .expect("busy action")
                .is_none()
        );
        let (status, targets) = db::cancel_job(&pool, "acct", &leader.job_id)
            .await
            .expect("cancel original subscription");
        assert_eq!(status.state, JobState::Cancelled);
        assert!(targets.is_empty());
        match outcome {
            "failure" => {
                db::fail_shard(
                    &pool,
                    "node",
                    &leader.job_id,
                    "s1",
                    lease.lease_id,
                    compute_contracts::ShardFailureKind::BadDigest,
                    None,
                )
                .await
                .expect("fail");
            }
            "expire" => {
                sqlx::query(
                    "UPDATE leases SET expires_at = now() - interval '1 second' WHERE job_id = $1",
                )
                .bind(&leader.job_id)
                .execute(&pool)
                .await
                .expect("expire leader");
                db::sweep_expired_leases(&pool, Utc::now(), false)
                    .await
                    .expect("sweep");
            }
            "revoke" => {
                db::revoke_node_and_leases(&pool, "node")
                    .await
                    .expect("revoke");
            }
            _ => unreachable!(),
        }
        let detached = db::get_job_status(&pool, "acct", &leader.job_id)
            .await
            .expect("detached");
        assert_eq!(detached.state, JobState::Cancelled);
        let ready = db::load_ready_candidates(&pool, 10)
            .await
            .expect("ready followers");
        assert_eq!(ready.len(), 1);
        assert_eq!(ready[0].job.job_id, follower.job_id);
        let next = db::grant_lease_for_ready_shard(&pool, &follower.job_id, "s1", "backup", 30)
            .await
            .expect("take over")
            .expect("new lease");
        assert_ne!(next.lease_id, lease.lease_id);
        assert!(matches!(
            db::complete_shard(
                &pool,
                "node",
                &leader.job_id,
                "s1",
                lease.lease_id,
                None,
                10
            )
            .await,
            Err(HubError::LeaseSuperseded { .. })
        ));
        db::cancel_job(&pool, "acct", &leader.job_id)
            .await
            .expect("detach old subscriber");
        let (_, targets) = db::cancel_job(&pool, "acct", &follower.job_id)
            .await
            .expect("last subscriber");
        assert_eq!(targets.len(), 1);
    }
    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM leases WHERE released_at IS NULL")
        .fetch_one(&pool)
        .await
        .expect("active leases");
    assert_eq!(count, 0);
}

#[tokio::test]
#[ignore = "needs disposable DATABASE_URL"]
async fn shared_action_respects_account_recipients_submitter_and_opt_out() {
    let _guard = db_guard().lock().await;
    let (_, pool) = setup_clean_db().await;
    register_action_worker(&pool, "acct", "node").await;
    register_action_worker(&pool, "other", "other-node").await;
    let original = shared_action("test", &["node", "client", "other-node"]);
    let mut disabled = original.clone();
    disabled.job.shards[0].use_action_cache = false;
    for (account, client, node, req) in [
        ("acct", "client", "node", original.clone()),
        ("other", "client", "other-node", original.clone()),
        (
            "acct",
            "client",
            "node",
            shared_action("test", &["node", "client", "new"]),
        ),
        ("acct", "uncovered", "node", original.clone()),
        ("acct", "client", "node", disabled),
        (
            "acct",
            "client",
            "node",
            shared_action("different", &["node", "client"]),
        ),
    ] {
        let (job, _) = db::submit_job(&pool, account, client, req)
            .await
            .expect("submit");
        assert!(
            db::grant_lease_for_ready_shard(&pool, &job.job_id, "s1", node, 30)
                .await
                .expect("independent grant")
                .is_some(),
            "unexpected sharing for {account}/{client}"
        );
    }
}

#[path = "hub_postgres/replay.rs"]
mod replay;

#[tokio::test]
#[ignore = "needs disposable DATABASE_URL"]
async fn shared_action_owner_cancellation_preserves_lease_and_encryption_scope() {
    let _guard = db_guard().lock().await;
    let (url, pool) = setup_clean_db().await;
    register_action_worker(&pool, "acct", "node").await;
    let (owner, _) = db::submit_job(
        &pool,
        "acct",
        "first",
        shared_action("build", &["first", "second", "node"]),
    )
    .await
    .expect("owner");
    let grant = db::grant_lease_for_ready_shard(&pool, &owner.job_id, "s1", "node", 30)
        .await
        .expect("elect")
        .expect("grant");
    let (follower, _) = db::submit_job(
        &pool,
        "acct",
        "second",
        shared_action("build", &["second", "node"]),
    )
    .await
    .expect("subscriber");
    for _ in 0..2 {
        let (status, targets) = db::cancel_job(&pool, "acct", &owner.job_id)
            .await
            .expect("detach owner");
        assert_eq!(status.state, JobState::Cancelled);
        assert_eq!(status.shards[0].state, ShardState::Cancelled);
        assert!(status.shards[0].lease_id.is_none());
        assert!(targets.is_empty());
    }
    let restarted = HubState::new(
        test_config(url, temp_cas_dir("detached")),
        pool.clone(),
        Arc::new(MockSessionVerifier::new()),
    );
    scheduler::sweep_once(&restarted)
        .await
        .expect("recover detached lease");
    let active = ActiveLeaseRef {
        job_id: owner.job_id.clone(),
        shard_id: "s1".into(),
        lease_id: grant.lease_id,
    };
    let (reattached, stale) =
        db::reattach_leases(&pool, "node", std::slice::from_ref(&active), 30, None)
            .await
            .expect("reattach original lease");
    assert_eq!(reattached, [active]);
    assert!(stale.is_empty());
    assert!(
        db::grant_lease_for_ready_shard(&pool, &follower.job_id, "s1", "node", 30)
            .await
            .expect("deduplicate")
            .is_none()
    );
    for next in [
        ShardState::Staging,
        ShardState::Running,
        ShardState::Uploading,
    ] {
        db::update_shard_progress(&pool, "node", &owner.job_id, "s1", grant.lease_id, next)
            .await
            .expect("same worker and lease");
    }
    let digest = CasDigest {
        blake3_hex: "d".repeat(64),
        size_bytes: 6,
    };
    restarted
        .cas
        .put_chunk_in_scope(
            &pool,
            "acct",
            Some(&owner.job_id),
            &digest.blake3_hex,
            b"sealed",
        )
        .await
        .expect("scoped output");
    db::complete_shard(
        &pool,
        "node",
        &owner.job_id,
        "s1",
        grant.lease_id,
        Some(digest.clone()),
        502,
    )
    .await
    .expect("same lease completes");
    scheduler::sweep_once(&restarted)
        .await
        .expect("deliver shared result");
    let original = db::get_job_status(&pool, "acct", &owner.job_id)
        .await
        .expect("cancelled owner");
    assert_eq!(original.state, JobState::Cancelled);
    assert_eq!(original.shards[0].state, ShardState::Cancelled);
    assert!(original.shards[0].output_digest.is_none());
    let status = db::get_job_status(&pool, "acct", &follower.job_id)
        .await
        .expect("subscriber");
    assert_eq!(status.state, JobState::Completed);
    let shard = &status.shards[0];
    assert_eq!(shard.attempt, 0);
    assert_eq!(
        shard.cached_from_job_id.as_deref(),
        Some(owner.job_id.as_str())
    );
    assert_eq!(shard.cached_submitter_device_id.as_deref(), Some("first"));
    assert_eq!(shard.output_digest, Some(digest));
    assert_eq!(
        shard
            .cached_wrapped_keys
            .iter()
            .map(|key| key.device_id.as_str())
            .collect::<Vec<_>>(),
        ["second", "node"]
    );
    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM leases")
        .fetch_one(&pool)
        .await
        .expect("count");
    assert_eq!(count, 1);
    std::fs::remove_dir_all(restarted.cas.root()).expect("cleanup scoped output");
}

#[tokio::test]
#[ignore = "needs disposable DATABASE_URL"]
async fn shared_action_concurrent_final_cancellations_fence_original_worker_once() {
    let _guard = db_guard().lock().await;
    let (_, pool) = setup_clean_db().await;
    register_action_worker(&pool, "acct", "node").await;
    let mut ids = Vec::new();
    for _ in 0..3 {
        let (job, _) = db::submit_job(
            &pool,
            "acct",
            "client",
            shared_action("build", &["client", "node"]),
        )
        .await
        .expect("submit");
        ids.push(job.job_id);
    }
    // This fourth request cannot decrypt the owner's result, so cannot keep its lease alive.
    db::submit_job(
        &pool,
        "acct",
        "uncovered",
        shared_action("build", &["node", "uncovered"]),
    )
    .await
    .expect("uncovered");
    let lease = db::grant_lease_for_ready_shard(&pool, &ids[0], "s1", "node", 30)
        .await
        .expect("elect")
        .expect("lease");
    let (_, targets) = db::cancel_job(&pool, "acct", &ids[0])
        .await
        .expect("detach");
    assert!(targets.is_empty());
    let cancelled = futures_util::future::try_join_all(
        ids[1..].iter().map(|id| db::cancel_job(&pool, "acct", id)),
    )
    .await
    .expect("cancel remaining");
    let targets: Vec<_> = cancelled
        .into_iter()
        .flat_map(|(_, targets)| targets)
        .collect();
    assert_eq!(targets.len(), 1);
    assert_eq!(targets[0].lease_id, lease.lease_id);
    assert_eq!(targets[0].job_id, ids[0]);
    assert_eq!(targets[0].device_id, "node");
    assert!(matches!(
        db::update_shard_progress(
            &pool,
            "node",
            &ids[0],
            "s1",
            lease.lease_id,
            ShardState::Staging
        )
        .await,
        Err(HubError::LeaseSuperseded { .. })
    ));
    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM leases WHERE released_at IS NULL")
        .fetch_one(&pool)
        .await
        .expect("count");
    assert_eq!(count, 0);
}

#[tokio::test]
#[ignore = "needs disposable DATABASE_URL"]
async fn shared_action_deadline_releases_detached_owner_during_maintenance() {
    let _guard = db_guard().lock().await;
    let (_, pool) = setup_clean_db().await;
    register_action_worker(&pool, "acct", "node").await;
    let req = shared_action("deadline", &["node", "client"]);
    let (owner, _) = db::submit_job(&pool, "acct", "client", req.clone())
        .await
        .expect("owner");
    let lease = db::grant_lease_for_ready_shard(&pool, &owner.job_id, "s1", "node", 30)
        .await
        .expect("elect")
        .expect("lease");
    db::update_node_status(&pool, "node", NodeStatus::Offline)
        .await
        .expect("disconnect");
    let (waiting, _) = db::submit_job(&pool, "acct", "client", req)
        .await
        .expect("waiting");
    assert_eq!(waiting.state, JobState::WaitingForNode);
    let (_, targets) = db::cancel_job(&pool, "acct", &owner.job_id)
        .await
        .expect("detach");
    assert!(targets.is_empty());
    sqlx::query("UPDATE jobs SET waiting_deadline_at = now() - interval '1 second' WHERE id = $1")
        .bind(&waiting.job_id)
        .execute(&pool)
        .await
        .expect("pass deadline");
    db::sweep_waiting_deadlines(&pool)
        .await
        .expect("timeout last subscriber");
    let result = db::sweep_expired_leases(&pool, Utc::now(), false)
        .await
        .expect("recover orphan");
    assert_eq!(result.cancel_targets.len(), 1);
    assert_eq!(result.cancel_targets[0].lease_id, lease.lease_id);
}

#[path = "hub_postgres/dashboard.rs"]
mod dashboard;

#[path = "hub_postgres/provenance.rs"]
mod provenance;

#[tokio::test]
#[ignore = "needs DATABASE_URL"]
async fn remote_resume_waits_for_worker_confirmation() {
    let _guard = db_guard().lock().await;
    let (url, pool) = setup_clean_db().await;
    let hub = start_hub_with_config(
        test_config(url, temp_cas_dir("remote-resume")),
        pool.clone(),
    )
    .await;
    let _client = register_device(&hub.verifier, "tok-client", "acct-1", "client");
    let keys = register_device(&hub.verifier, "tok-n1", "acct-1", "n1");
    let (mut ws, status, _) = connect_and_auth_node(
        &hub,
        "tok-n1",
        "acct-1",
        "n1",
        &keys,
        DeviceRole::Both,
        ready_budget(false),
        vec![],
    )
    .await;
    assert_eq!(status, NodeStatus::Paused);
    // No heartbeat between Pause and Resume: the worker may coalesce them.
    for (action, expected) in [
        (NodeControlAction::Resume, NodeStatus::Paused),
        (NodeControlAction::Pause, NodeStatus::Draining),
        (NodeControlAction::Resume, NodeStatus::Paused),
        (NodeControlAction::Drain, NodeStatus::Draining),
        (NodeControlAction::Resume, NodeStatus::Paused),
    ] {
        let response = reqwest::Client::new()
            .post(format!("{}/v1/nodes/n1/control", hub.base_url))
            .bearer_auth("tok-client")
            .json(&RemoteNodeControlRequest { action })
            .send()
            .await
            .expect("send control");
        assert_eq!(response.status(), StatusCode::NO_CONTENT);
        assert!(matches!(
            next_ws_msg(&mut ws).await,
            NodeServerMessage::Control {
                action: received
            } if received == action
        ));
        assert_eq!(
            db::get_account_node(&pool, "acct-1", "n1")
                .await
                .expect("read node")
                .expect("registered node")
                .status,
            expected
        );
    }
    // A coalesced acknowledgement can report sharing immediately. The Hub
    // must also respect a later local stop and subsequent re-enable.
    for (enabled, expected) in [
        (true, NodeStatus::Ready),
        (false, NodeStatus::Paused),
        (true, NodeStatus::Ready),
    ] {
        send_ws_msg(
            &mut ws,
            &NodeClientMessage::Heartbeat {
                capabilities: ready_caps(),
                active_budget: ready_budget(enabled),
                active_leases: vec![],
                device_name: None,
            },
        )
        .await;
        // The Hub processes frames in order. A matching pong fences the database write.
        let marker = vec![u8::from(enabled)];
        ws.send(Message::Ping(marker.clone().into()))
            .await
            .expect("send ping");
        tokio::time::timeout(Duration::from_secs(4), async {
            while let Some(frame) = ws.next().await {
                if matches!(frame.expect("read frame"),Message::Pong(p) if p.as_ref()==marker.as_slice()) {
                    return;
                }
            }
            panic!("connection closed before pong");
        })
        .await
        .expect("receive matching pong");
        assert_eq!(
            db::get_account_node(&pool, "acct-1", "n1")
                .await
                .expect("read node")
                .expect("registered node")
                .status,
            expected
        );
    }
}
