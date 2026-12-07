//! Unit 6 Postgres E2E integration tests covering:
//! 1. `idle-only` OS preemption mid-shard & requeue onto another ready peer (or penalty-free pre-execution requeue).
//! 2. Optional LAN direct CAS chunk transfer & offline LAN fallback with zero Hub connectivity.
//! 3. Scoped compute-only worker credential lifecycle, least-privilege isolation, and revocation.

use std::collections::HashMap;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::Router;
use axum::http::{HeaderMap, StatusCode, header};
use axum::routing::get;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use compute_contracts::{
    DeviceRole, FailurePolicy, JobKind, JobPriority, JobSpec, JobState, JobStatusResponse,
    NodeBudget, NodeCeiling, NodePolicyFile, NodeStatus, POLICY_SCHEMA_VERSION, PolitenessMode,
    RetryPolicy, SandboxKind, ScopedWorkerCert, ShardConstraints, ShardSpec, ShardState,
};
use compute_crypto::{DeviceKeys, ManifestInputFile, sign_scoped_worker_cert};
use compute_hub::{DeviceState, HubConfig, HubState, MockSessionVerifier, VerifiedSession};
use compute_node::NodeError;
use compute_node::cache::CasStore;
use compute_node::client::{
    CasTransport, EngineDeviceRecord, HubHttpClient, ScopedHubCasClient, StoredDeviceIdentity,
};
use compute_node::lan::{
    LanPeerClient, LanServer, LanServerState, decrypt_lan_logs, extract_verified_lan_outputs,
    prepare_lan_job_request,
};
use compute_node::policy::PolicyManager;
use compute_node::politeness::{IdleProbe, MockIdleProbe};
use compute_node::runner::{
    ContainerRunner, FakeRunPlan, FakeRunner, LogChunk, PolicyRunner, ProcessRunner, RunFuture,
    RunJobRequest, RunOutcome, SandboxRunner,
};
use compute_node::worker::{
    EncryptedShardCommand, StaticPeerResolver, WorkerConfig, WorkerRuntime, decrypt_all_job_logs,
    download_and_verify_artifacts, prepare_and_upload_job, verified_scoped_recipients,
};
use sqlx::PgPool;
use tokio::net::TcpListener;
use tokio::sync::{Notify, mpsc, watch};
use uuid::Uuid;

const GIB: u64 = 1024 * 1024 * 1024;

type ScriptFn = dyn Fn(RunJobRequest, mpsc::Sender<LogChunk>, watch::Receiver<bool>) -> ScriptFuture
    + Send
    + Sync;
type ScriptFuture = Pin<Box<dyn Future<Output = Result<RunOutcome, NodeError>> + Send>>;

#[derive(Clone)]
struct ScriptedRunner {
    handler: Arc<ScriptFn>,
}

impl ScriptedRunner {
    fn new<F, Fut>(f: F) -> Arc<Self>
    where
        F: Fn(RunJobRequest, mpsc::Sender<LogChunk>, watch::Receiver<bool>) -> Fut
            + Send
            + Sync
            + 'static,
        Fut: Future<Output = Result<RunOutcome, NodeError>> + Send + 'static,
    {
        Arc::new(Self {
            handler: Arc::new(move |req, log_tx, cancel| Box::pin(f(req, log_tx, cancel))),
        })
    }
}

impl SandboxRunner for ScriptedRunner {
    fn run_shard<'a>(
        &'a self,
        req: RunJobRequest,
        log_tx: mpsc::Sender<LogChunk>,
        cancel: watch::Receiver<bool>,
    ) -> RunFuture<'a> {
        (self.handler)(req, log_tx, cancel)
    }
}

fn make_identity(
    account_id: &str,
    device_id: &str,
    device_name: &str,
    hub_url: &str,
    token: &str,
    keys: &DeviceKeys,
) -> StoredDeviceIdentity {
    StoredDeviceIdentity {
        account_id: account_id.to_owned(),
        device_id: device_id.to_owned(),
        device_name: device_name.to_owned(),
        email: "unit6@orbyn.dev".to_owned(),
        engine_url: "http://127.0.0.1:8082".to_owned(),
        hub_url: hub_url.to_owned(),
        session_token: token.to_owned(),
        device_keys_b64: B64.encode(keys.to_bytes().as_slice()),
    }
}

fn make_policy(
    data_dir: &Path,
    role: DeviceRole,
    mode: PolitenessMode,
    max_sandbox: SandboxKind,
    sharing: bool,
) -> NodePolicyFile {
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
        allowed_politeness_modes: vec![
            PolitenessMode::Dedicated,
            PolitenessMode::Shared,
            PolitenessMode::IdleOnly,
        ],
        max_sandbox,
        allow_bridge_network: false,
        max_job_timeout_secs: 600,
        ..NodeCeiling::default()
    };
    let budget = NodeBudget {
        sharing_enabled: sharing && role.can_share(),
        politeness_mode: mode,
        max_cpu_cores: 4,
        max_cpu_percent: 100,
        max_memory_bytes: 4 * GIB,
        gpu_enabled: false,
        max_vram_bytes: 0,
        max_storage_bytes: 10 * GIB,
        max_job_scratch_bytes: 512 * 1024 * 1024,
        sandbox: max_sandbox,
        allow_bridge_network: false,
        max_job_timeout_secs: 600,
        free_cpu_cores: 4,
        free_memory_bytes: 4 * GIB,
        free_vram_bytes: 0,
        free_storage_bytes: 10 * GIB,
        ..NodeBudget::default()
    };
    NodePolicyFile {
        schema_version: POLICY_SCHEMA_VERSION,
        role,
        ceiling,
        active_budget: budget,
        sharing_enabled: sharing && role.can_share(),
        data_dir: data_dir.to_string_lossy().into_owned(),
        node_name: None,
        ..NodePolicyFile::default()
    }
}

struct HubFixture {
    hub_url: String,
    verifier: Arc<MockSessionVerifier>,
    shutdown_tx: watch::Sender<bool>,
    tasks: Vec<tokio::task::JoinHandle<()>>,
    temp_dir: PathBuf,
}

impl HubFixture {
    async fn start(run_id: &str) -> Self {
        let database_url = std::env::var("DATABASE_URL")
            .expect("DATABASE_URL must be set for ignored e2e_unit6 tests");
        let temp_dir = std::env::temp_dir().join(format!("orbyn-unit6-{run_id}"));
        let hub_cas_dir = temp_dir.join("hub-cas");
        std::fs::create_dir_all(&hub_cas_dir).expect("mkdir hub cas");

        let config = HubConfig {
            database_url,
            database_pool_size: 8,
            bind: "127.0.0.1:0".parse().expect("bind"),
            engine_internal_url: "http://127.0.0.1:8082".to_owned(),
            engine_internal_token: None,
            cas_dir: hub_cas_dir,
            cas_max_bytes: 1024 * 1024 * 1024,
            cas_ttl_secs: 3600,
            allowed_origins: Vec::new(),
            client_ip_header: None,
            startup_grace_secs: 45,
            engine_outage_grace_secs: 120,
            lease_ttl_secs: 30,
            sweep_interval_ms: 100,
            ws_ping_secs: 30,
            ws_idle_secs: 90,
            session_recheck_secs: 30,
            max_queued_jobs: 64,
            web_dist_dir: None,
        };

        let pool: PgPool = compute_hub::connect_pool(&config)
            .await
            .expect("connect Postgres");
        compute_hub::migrate(&pool).await.expect("run migrations");

        let verifier = Arc::new(MockSessionVerifier::new());
        let state = HubState::new(config, pool, verifier.clone());
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind hub");
        let addr = listener.local_addr().expect("addr");
        let hub_url = format!("http://{addr}");
        let app = compute_hub::router(state.clone());

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let mut tasks = Vec::new();
        let mut srv_rx = shutdown_rx.clone();
        tasks.push(tokio::spawn(async move {
            let _ = axum::serve(listener, app)
                .with_graceful_shutdown(async move {
                    let _ = srv_rx.wait_for(|d| *d).await;
                })
                .await;
        }));
        let bg_rx = shutdown_rx.clone();
        tasks.push(tokio::spawn(compute_hub::scheduler::run_background(
            state, bg_rx,
        )));

        Self {
            hub_url,
            verifier,
            shutdown_tx,
            tasks,
            temp_dir,
        }
    }

    async fn shutdown(self) {
        let _ = self.shutdown_tx.send(true);
        for task in self.tasks {
            let _ = tokio::time::timeout(Duration::from_secs(3), task).await;
        }
        let _ = std::fs::remove_dir_all(&self.temp_dir);
    }
}

async fn wait_for_node_state(
    hub: &HubHttpClient,
    device_id: &str,
    expected_status: NodeStatus,
    timeout: Duration,
) {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if let Ok(nodes) = hub.list_nodes().await
            && nodes
                .nodes
                .iter()
                .any(|n| n.device_id == device_id && n.status == expected_status)
        {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("node `{device_id}` did not reach {expected_status:?}");
}

async fn wait_for_job_terminal(
    hub: &HubHttpClient,
    job_id: &str,
    timeout: Duration,
) -> JobStatusResponse {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if let Ok(status) = hub.get_job(job_id).await
            && matches!(
                status.state,
                JobState::Completed | JobState::Failed | JobState::Cancelled | JobState::TimedOut
            )
        {
            return status;
        }
        tokio::time::sleep(Duration::from_millis(80)).await;
    }
    panic!("job `{job_id}` did not finish before timeout");
}

#[tokio::test]
#[ignore = "needs DATABASE_URL"]
async fn e2e_idle_only_preemption_and_requeue_to_dedicated_peer() {
    let run_id = Uuid::new_v4().simple().to_string();
    let mut hub_fix = HubFixture::start(&run_id).await;

    let account_id = format!("acct_{run_id}");
    let submitter_id = format!("sub_{run_id}");
    let worker_a_id = format!("idle_a_{run_id}");
    let worker_b_id = format!("ded_b_{run_id}");

    let sub_keys = DeviceKeys::generate().expect("sub");
    let a_keys = DeviceKeys::generate().expect("a");
    let b_keys = DeviceKeys::generate().expect("b");

    for (tok, dev_id, keys) in [
        (format!("tok-sub-{run_id}"), &submitter_id, &sub_keys),
        (format!("tok-a-{run_id}"), &worker_a_id, &a_keys),
        (format!("tok-b-{run_id}"), &worker_b_id, &b_keys),
    ] {
        hub_fix.verifier.insert(
            tok,
            VerifiedSession {
                account_id: account_id.clone(),
                device_id: dev_id.clone(),
                device_state: DeviceState::Trusted,
                app: Some("compute".into()),
                signing_key: keys.public().signing,
                agreement_key: keys.public().agreement,
            },
        );
    }

    let peer_keys = Arc::new(StaticPeerResolver::from_public_keys([
        (submitter_id.clone(), sub_keys.public()),
        (worker_a_id.clone(), a_keys.public()),
        (worker_b_id.clone(), b_keys.public()),
    ]));
    let sub_client =
        HubHttpClient::new(&hub_fix.hub_url, format!("tok-sub-{run_id}")).expect("sub");

    // Worker A: IdleOnly, initially idle (600s >= 300s).
    let a_dir = hub_fix.temp_dir.join("worker-a");
    let a_policy = PolicyManager::from_policy(
        a_dir.join("node-policy.toml"),
        make_policy(
            &a_dir,
            DeviceRole::Both,
            PolitenessMode::IdleOnly,
            SandboxKind::Container,
            true,
        ),
    )
    .expect("a policy");
    let a_cas = CasStore::open(&a_dir).expect("a cas");
    let a_id = make_identity(
        &account_id,
        &worker_a_id,
        "idle-workstation",
        &hub_fix.hub_url,
        &format!("tok-a-{run_id}"),
        &a_keys,
    );
    let a_hub = Arc::new(HubHttpClient::new(&hub_fix.hub_url, &a_id.session_token).expect("a hub"));

    let started_on_a = Arc::new(Notify::new());
    let started_on_a_inner = started_on_a.clone();
    let a_runner = ScriptedRunner::new(move |_req, _log_tx, mut cancel| {
        let notify = started_on_a_inner.clone();
        async move {
            notify.notify_one();
            loop {
                if *cancel.borrow() {
                    return Ok(RunOutcome::Cancelled);
                }
                if cancel.changed().await.is_err() {
                    return Ok(RunOutcome::Cancelled);
                }
            }
        }
    });
    let probe_a: Arc<MockIdleProbe> = Arc::new(MockIdleProbe::new(Some(600), false));
    let idle_probe_dyn: Arc<dyn IdleProbe> = probe_a.clone();
    let a_cfg = WorkerConfig {
        heartbeat_interval: Duration::from_secs(2),
        politeness_poll_interval: Duration::from_millis(40),
        idle_after_secs: 300,
        docker_available: true,
        idle_probe: idle_probe_dyn,
        ..WorkerConfig::default()
    };
    let worker_a = WorkerRuntime::new(
        a_id,
        a_policy,
        a_cas,
        a_hub,
        peer_keys.clone(),
        a_runner,
        a_cfg,
        a_dir.join("work"),
    );
    let a_rx = hub_fix.shutdown_tx.subscribe();
    hub_fix.tasks.push(tokio::spawn(async move {
        let _ = worker_a.run_forever(a_rx).await;
    }));
    wait_for_node_state(
        &sub_client,
        &worker_a_id,
        NodeStatus::Ready,
        Duration::from_secs(5),
    )
    .await;

    // Submit long shard -> lands on Worker A first.
    let job_id = format!("job-u6-polite-{run_id}");
    let job = JobSpec {
        job_id: job_id.clone(),
        account_id: account_id.clone(),
        submitter_device_id: submitter_id.clone(),
        kind: JobKind::Single,
        priority: JobPriority::Interactive,
        retry_policy: RetryPolicy::Idempotent,
        failure_policy: FailurePolicy::FailFast,
        queue_timeout_secs: 30,
        shards: vec![ShardSpec {
            shard_id: "s1".into(),
            shard_index: 0,
            max_attempts: 2,
            constraints: ShardConstraints {
                sandbox: SandboxKind::Container,
                ..ShardConstraints::default()
            },
            ..ShardSpec::default()
        }],
        ..JobSpec::default()
    };
    let cmds = HashMap::from([(
        "s1".to_owned(),
        EncryptedShardCommand {
            image: None,
            command: vec!["sleep".into(), "60".into()],
            env: Vec::new(),
            ..EncryptedShardCommand::default()
        },
    )]);
    let recipients = vec![
        (worker_a_id.clone(), a_keys.public()),
        (worker_b_id.clone(), b_keys.public()),
        (submitter_id.clone(), sub_keys.public()),
    ];
    let (submit_req, job_key) =
        prepare_and_upload_job(&job, &sub_keys, &recipients, &[], &cmds, &sub_client)
            .await
            .expect("prepare");
    sub_client.submit_job(&submit_req).await.expect("submit");

    // Wait until Worker A is actively executing the shard.
    tokio::time::timeout(Duration::from_secs(5), started_on_a.notified())
        .await
        .expect("shard must start on Worker A");

    // Start Worker B (Dedicated) ready to take over requeued shard.
    let b_dir = hub_fix.temp_dir.join("worker-b");
    let b_policy = PolicyManager::from_policy(
        b_dir.join("node-policy.toml"),
        make_policy(
            &b_dir,
            DeviceRole::Node,
            PolitenessMode::Dedicated,
            SandboxKind::Container,
            true,
        ),
    )
    .expect("b policy");
    let b_cas = CasStore::open(&b_dir).expect("b cas");
    let b_id = make_identity(
        &account_id,
        &worker_b_id,
        "dedicated-srv",
        &hub_fix.hub_url,
        &format!("tok-b-{run_id}"),
        &b_keys,
    );
    let b_hub = Arc::new(HubHttpClient::new(&hub_fix.hub_url, &b_id.session_token).expect("b hub"));
    let b_runner = Arc::new(FakeRunner::new(FakeRunPlan {
        stdout_lines: vec!["ran on B\n".into()],
        write_outputs: vec![("output.txt".into(), b"completed-by-b".to_vec())],
        ..FakeRunPlan::default()
    }));
    let b_cfg = WorkerConfig {
        heartbeat_interval: Duration::from_secs(2),
        docker_available: true,
        ..WorkerConfig::default()
    };
    let worker_b = WorkerRuntime::new(
        b_id,
        b_policy,
        b_cas,
        b_hub,
        peer_keys,
        b_runner,
        b_cfg,
        b_dir.join("work"),
    );
    let b_rx = hub_fix.shutdown_tx.subscribe();
    hub_fix.tasks.push(tokio::spawn(async move {
        let _ = worker_b.run_forever(b_rx).await;
    }));
    wait_for_node_state(
        &sub_client,
        &worker_b_id,
        NodeStatus::Ready,
        Duration::from_secs(5),
    )
    .await;

    // Flip MockIdleProbe on Worker A to active (idle_secs = 0) -> triggers preemption + NodePaused requeue!
    probe_a.set_idle_secs(Some(0));

    let final_status = wait_for_job_terminal(&sub_client, &job_id, Duration::from_secs(10)).await;
    assert_eq!(final_status.state, JobState::Completed);
    assert_eq!(final_status.shards[0].state, ShardState::Completed);
    assert_eq!(
        final_status.shards[0].assigned_device_id.as_deref(),
        Some(worker_b_id.as_str())
    );

    // Worker A should now be Paused with user_idle=false.
    wait_for_node_state(
        &sub_client,
        &worker_a_id,
        NodeStatus::Paused,
        Duration::from_secs(5),
    )
    .await;
    let nodes = sub_client.list_nodes().await.expect("list nodes");
    let node_a = nodes
        .nodes
        .iter()
        .find(|n| n.device_id == worker_a_id)
        .expect("node a");
    assert!(!node_a.capabilities.user_idle);

    let (logs, _, _) = decrypt_all_job_logs(&sub_client, &job_id, &job_key, None)
        .await
        .expect("logs");
    assert!(logs.iter().any(|l| l.text.contains("ran on B")));

    let out_dir = hub_fix.temp_dir.join("artifacts");
    download_and_verify_artifacts(&sub_client, &account_id, &final_status, &job_key, &out_dir)
        .await
        .expect("artifacts");
    assert_eq!(
        std::fs::read(out_dir.join("output.txt")).expect("read out"),
        b"completed-by-b"
    );

    // When user becomes idle again, Worker A automatically clears preemption and returns to Ready.
    probe_a.set_idle_secs(Some(600));
    wait_for_node_state(
        &sub_client,
        &worker_a_id,
        NodeStatus::Ready,
        Duration::from_secs(5),
    )
    .await;

    hub_fix.shutdown().await;
}

#[tokio::test]
#[ignore = "needs DATABASE_URL"]
async fn e2e_lan_direct_chunk_transfer_and_offline_fallback_without_hub() {
    let run_id = Uuid::new_v4().simple().to_string();
    let temp_dir = std::env::temp_dir().join(format!("orbyn-unit6-lan-{run_id}"));
    std::fs::create_dir_all(&temp_dir).expect("mkdir");

    let account_id = format!("acct_{run_id}");
    let worker_id = format!("lan_worker_{run_id}");
    let client_id = format!("lan_client_{run_id}");
    let rogue_id = format!("rogue_{run_id}");

    let worker_keys = DeviceKeys::generate().expect("worker keys");
    let client_keys = DeviceKeys::generate().expect("client keys");
    let rogue_keys = DeviceKeys::generate().expect("rogue keys");

    let resolver = Arc::new(StaticPeerResolver::from_public_keys([
        (worker_id.clone(), worker_keys.public()),
        (client_id.clone(), client_keys.public()),
    ]));

    // 1. Start LanServer with role=Both, sharing=true, NO Hub running!
    let w_dir = temp_dir.join("worker");
    let w_policy = PolicyManager::from_policy(
        w_dir.join("node-policy.toml"),
        make_policy(
            &w_dir,
            DeviceRole::Both,
            PolitenessMode::Dedicated,
            SandboxKind::Process,
            true,
        ),
    )
    .expect("w policy");
    let w_cache = CasStore::open(&w_dir).expect("w cas");
    let direct_blob = b"direct-lan-cas-chunk-bytes".to_vec();
    let direct_hash = blake3::hash(&direct_blob).to_hex().to_string();
    w_cache
        .put_verified(&direct_hash, &direct_blob, 10 * 1024 * 1024)
        .expect("put local cas");

    let w_identity = make_identity(
        &account_id,
        &worker_id,
        "lan-studio",
        "http://127.0.0.1:9", // unreachable Hub!
        "",
        &worker_keys,
    );
    let runner: Arc<dyn SandboxRunner> = Arc::new(PolicyRunner::new(
        w_policy.clone(),
        ContainerRunner::default(),
        ProcessRunner,
    ));
    let lan_state = LanServerState::new(
        w_identity,
        w_policy,
        w_cache,
        resolver.clone(),
        runner,
        w_dir.join("work"),
    );
    let server = LanServer::bind("127.0.0.1:0".parse().expect("addr"), lan_state)
        .await
        .expect("bind lan server");
    let lan_ep = server.endpoint_url();
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let srv_task = tokio::spawn(async move {
        let _ = server.serve(shutdown_rx).await;
    });

    // 2. Direct LAN CAS chunk fetch (and 401 rejection for untrusted rogue peer).
    let lan_client = LanPeerClient::new(
        &client_id,
        DeviceKeys::from_bytes(client_keys.to_bytes().as_slice()).expect("clone client keys"),
    )
    .expect("lan client")
    .with_peer_keys(resolver.clone());
    let fetched = lan_client
        .fetch_cas_chunk_verified(&lan_ep, &worker_id, &direct_hash)
        .await
        .expect("fetch cas chunk over LAN");
    assert_eq!(fetched, direct_blob);

    let rogue_client = LanPeerClient::new(&rogue_id, rogue_keys).expect("rogue");
    let rogue_err = rogue_client
        .fetch_cas_chunk_verified(&lan_ep, &worker_id, &direct_hash)
        .await
        .expect_err("untrusted peer must get 401");
    assert!(matches!(rogue_err, NodeError::Server { status: 401, .. }));

    // 3. Offline LAN E2E-encrypted job execution with real ProcessRunner via PolicyRunner.
    let job_id = format!("job-lan-{run_id}");
    let cmd = if cfg!(windows) {
        vec![
            "cmd".into(),
            "/C".into(),
            "type input.txt & echo lan-done > result.txt & echo hello-from-lan".into(),
        ]
    } else {
        vec![
            "sh".into(),
            "-c".into(),
            "cat input.txt && printf 'lan-done' > result.txt && echo hello-from-lan".into(),
        ]
    };
    let job = JobSpec {
        job_id: job_id.clone(),
        account_id: account_id.clone(),
        submitter_device_id: client_id.clone(),
        kind: JobKind::Single,
        priority: JobPriority::Interactive,
        retry_policy: RetryPolicy::Idempotent,
        failure_policy: FailurePolicy::FailFast,
        queue_timeout_secs: 0,
        shards: vec![ShardSpec {
            shard_id: "s1".into(),
            shard_index: 0,
            constraints: ShardConstraints {
                sandbox: SandboxKind::Process,
                ..ShardConstraints::default()
            },
            ..ShardSpec::default()
        }],
        ..JobSpec::default()
    };
    let cmds = HashMap::from([(
        "s1".to_owned(),
        EncryptedShardCommand {
            image: None,
            command: cmd,
            env: Vec::new(),
            ..EncryptedShardCommand::default()
        },
    )]);
    let inputs = [ManifestInputFile {
        path: "input.txt",
        executable: false,
        data: b"input-via-lan\n",
    }];
    let (lan_req, job_key, _) = prepare_lan_job_request(
        &job,
        &client_keys,
        &worker_id,
        worker_keys.public(),
        &inputs,
        &cmds,
    )
    .await
    .expect("prepare lan job");

    let lan_resp = lan_client
        .run_job_offline(&lan_ep, &lan_req)
        .await
        .expect("run job offline over LAN");
    assert_eq!(lan_resp.exit_code, 0);

    let logs = decrypt_lan_logs(&job_id, &job_key, &lan_resp.sealed_logs).expect("decrypt logs");
    let combined_logs: String = logs.iter().map(|l| l.text.as_str()).collect();
    assert!(combined_logs.contains("input-via-lan"));
    assert!(combined_logs.contains("hello-from-lan"));

    let out_dir = temp_dir.join("lan-out");
    let written = extract_verified_lan_outputs(&account_id, &job_id, &job_key, &lan_resp, &out_dir)
        .expect("extract outputs");
    assert!(written.iter().any(|p| p == "result.txt"));
    assert_eq!(
        std::fs::read_to_string(out_dir.join("result.txt"))
            .expect("read result")
            .trim(),
        "lan-done"
    );

    let _ = shutdown_tx.send(true);
    let _ = srv_task.await;

    // 4. Verify role=client refuses POST /lan/v1/jobs/run with 403.
    let c_dir = temp_dir.join("client-node");
    let c_policy = PolicyManager::from_policy(
        c_dir.join("node-policy.toml"),
        make_policy(
            &c_dir,
            DeviceRole::Client,
            PolitenessMode::Shared,
            SandboxKind::Container,
            false,
        ),
    )
    .expect("c policy");
    let c_cache = CasStore::open(&c_dir).expect("c cas");
    let c_keys = DeviceKeys::generate().expect("c keys");
    let c_id = format!("client_only_{run_id}");
    let c_resolver = Arc::new(StaticPeerResolver::from_public_keys([
        (c_id.clone(), c_keys.public()),
        (client_id.clone(), client_keys.public()),
    ]));
    let c_state = LanServerState::new(
        make_identity(
            &account_id,
            &c_id,
            "client-only",
            "http://127.0.0.1:9",
            "",
            &c_keys,
        ),
        c_policy,
        c_cache,
        c_resolver,
        Arc::new(FakeRunner::new(FakeRunPlan::default())),
        c_dir.join("work"),
    );
    let c_server = LanServer::bind("127.0.0.1:0".parse().expect("addr"), c_state)
        .await
        .expect("bind c server");
    let c_ep = c_server.endpoint_url();
    let (c_tx, c_rx) = watch::channel(false);
    let c_task = tokio::spawn(async move {
        let _ = c_server.serve(c_rx).await;
    });

    let err_403 = lan_client
        .run_job_offline(&c_ep, &lan_req)
        .await
        .expect_err("role=client must return 403");
    assert!(matches!(err_403, NodeError::Server { status: 403, .. }));

    let _ = c_tx.send(true);
    let _ = c_task.await;
    let _ = std::fs::remove_dir_all(&temp_dir);
}

#[tokio::test]
#[ignore = "needs DATABASE_URL"]
async fn e2e_scoped_worker_lifecycle_least_privilege_and_revocation() {
    let run_id = Uuid::new_v4().simple().to_string();
    let mut hub_fix = HubFixture::start(&run_id).await;

    let account_id = format!("acct_{run_id}");
    let trusted_id = format!("trusted_{run_id}");
    let scoped_id = format!("scoped_gpu_{run_id}");

    let trusted_keys = DeviceKeys::generate().expect("trusted");
    let scoped_keys = DeviceKeys::generate().expect("scoped");
    let trusted_tok = format!("tok-trusted-{run_id}");

    hub_fix.verifier.insert(
        trusted_tok.clone(),
        VerifiedSession {
            account_id: account_id.clone(),
            device_id: trusted_id.clone(),
            device_state: DeviceState::Trusted,
            app: Some("compute".into()),
            signing_key: trusted_keys.public().signing,
            agreement_key: trusted_keys.public().agreement,
        },
    );

    // Mock orbyn-engine `/v1/zones` endpoint that ONLY accepts real Engine Bearer tokens.
    let expected_tok = trusted_tok.clone();
    let engine_app = Router::new().route(
        "/v1/zones",
        get(move |headers: HeaderMap| {
            let expected = expected_tok.clone();
            async move {
                let auth = headers
                    .get(header::AUTHORIZATION)
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("");
                if auth == format!("Bearer {expected}") {
                    (StatusCode::OK, "zones-ok")
                } else {
                    (StatusCode::UNAUTHORIZED, "unauthorized")
                }
            }
        }),
    );
    let engine_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind engine");
    let engine_addr = engine_listener.local_addr().expect("engine addr");
    let mut engine_rx = hub_fix.shutdown_tx.subscribe();
    hub_fix.tasks.push(tokio::spawn(async move {
        let _ = axum::serve(engine_listener, engine_app)
            .with_graceful_shutdown(async move {
                let _ = engine_rx.wait_for(|d| *d).await;
            })
            .await;
    }));

    // 1. Trusted device issues & registers ScopedWorkerCert via POST /v1/workers/scoped.
    let now_unix = i64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs(),
    )
    .unwrap_or(0);
    let unsigned_cert = ScopedWorkerCert {
        version: 1,
        account_id: account_id.clone(),
        worker_device_id: scoped_id.clone(),
        worker_signing_key_b64: B64.encode(scoped_keys.public().signing),
        worker_agreement_key_b64: B64.encode(scoped_keys.public().agreement),
        issuer_device_id: trusted_id.clone(),
        issuer_signing_key_b64: B64.encode(trusted_keys.public().signing),
        scopes: vec!["compute:worker".into()],
        issued_at_unix: now_unix,
        expires_at_unix: now_unix + 3600,
        issuer_signature_b64: String::new(),
    };
    let cert = sign_scoped_worker_cert(&trusted_keys, &unsigned_cert).expect("sign cert");
    let trusted_hub = HubHttpClient::new(&hub_fix.hub_url, &trusted_tok).expect("hub client");
    let view = trusted_hub
        .register_scoped_worker(&cert)
        .await
        .expect("register scoped worker");
    assert_eq!(view.worker_device_id, scoped_id);
    assert!(!view.revoked);

    // 2. Verify OrbynScoped auth is REJECTED (401) on Hub non-CAS routes and Engine `/v1/zones`!
    let scoped_cas = Arc::new(
        ScopedHubCasClient::new(
            &hub_fix.hub_url,
            &account_id,
            &scoped_id,
            Arc::new(
                DeviceKeys::from_bytes(scoped_keys.to_bytes().as_slice()).expect("clone keys"),
            ),
        )
        .expect("scoped cas client"),
    );
    let http = reqwest::Client::new();
    for (method, path) in [
        ("POST", "/v1/jobs"),
        ("GET", "/v1/jobs"),
        ("GET", "/v1/nodes"),
        ("POST", "/v1/workers/scoped"),
    ] {
        let auth_hdr = scoped_cas.auth_header_value(method, path).expect("hdr");
        let resp = http
            .request(
                method.parse().expect("method"),
                format!("{}{path}", hub_fix.hub_url),
            )
            .header(reqwest::header::AUTHORIZATION, auth_hdr)
            .send()
            .await
            .expect("send");
        assert_eq!(
            resp.status(),
            reqwest::StatusCode::UNAUTHORIZED,
            "{method} {path} must reject OrbynScoped with 401"
        );
    }

    let zones_hdr = scoped_cas
        .auth_header_value("GET", "/v1/zones")
        .expect("zones hdr");
    let zones_resp = http
        .get(format!("http://{engine_addr}/v1/zones"))
        .header(reqwest::header::AUTHORIZATION, zones_hdr)
        .send()
        .await
        .expect("send zones");
    assert_eq!(zones_resp.status(), reqwest::StatusCode::UNAUTHORIZED);

    // 3. Connect scoped worker with ZERO Engine bearer token (`session_token: ""`) & run E2E job.
    let w_dir = hub_fix.temp_dir.join("scoped-worker");
    let w_policy = PolicyManager::from_policy(
        w_dir.join("node-policy.toml"),
        make_policy(
            &w_dir,
            DeviceRole::Node,
            PolitenessMode::Dedicated,
            SandboxKind::Container,
            true,
        ),
    )
    .expect("w policy");
    let w_cas = CasStore::open(&w_dir).expect("w cas");
    let w_identity = make_identity(
        &account_id,
        &scoped_id,
        "scoped-gpu",
        &hub_fix.hub_url,
        "", // ZERO Engine bearer token!
        &scoped_keys,
    );
    let w_peer_keys = Arc::new(StaticPeerResolver::from_public_keys([(
        trusted_id.clone(),
        trusted_keys.public(),
    )]));
    let w_runner = Arc::new(FakeRunner::new(FakeRunPlan {
        stdout_lines: vec!["scoped-worker-ok\n".into()],
        write_outputs: vec![("scoped.txt".into(), b"scoped-artifact".to_vec())],
        ..FakeRunPlan::default()
    }));
    let w_cfg = WorkerConfig {
        heartbeat_interval: Duration::from_secs(2),
        docker_available: true,
        scoped_cert: Some(cert.clone()),
        ..WorkerConfig::default()
    };
    let scoped_worker = WorkerRuntime::new(
        w_identity,
        w_policy,
        w_cas,
        scoped_cas.clone(),
        w_peer_keys,
        w_runner,
        w_cfg,
        w_dir.join("work"),
    );
    let w_rx = hub_fix.shutdown_tx.subscribe();
    let worker_task = tokio::spawn(async move {
        let _ = scoped_worker.run_forever(w_rx).await;
    });
    wait_for_node_state(
        &trusted_hub,
        &scoped_id,
        NodeStatus::Ready,
        Duration::from_secs(5),
    )
    .await;

    let job_id = format!("job-scoped-{run_id}");
    let job = JobSpec {
        job_id: job_id.clone(),
        account_id: account_id.clone(),
        submitter_device_id: trusted_id.clone(),
        kind: JobKind::Single,
        priority: JobPriority::Interactive,
        retry_policy: RetryPolicy::Idempotent,
        failure_policy: FailurePolicy::FailFast,
        queue_timeout_secs: 30,
        shards: vec![ShardSpec {
            shard_id: "s1".into(),
            shard_index: 0,
            constraints: ShardConstraints {
                sandbox: SandboxKind::Container,
                ..ShardConstraints::default()
            },
            ..ShardSpec::default()
        }],
        ..JobSpec::default()
    };
    let cmds = HashMap::from([(
        "s1".to_owned(),
        EncryptedShardCommand {
            image: None,
            command: vec!["echo".into(), "hi".into()],
            env: Vec::new(),
            ..EncryptedShardCommand::default()
        },
    )]);
    let scoped_views = trusted_hub
        .list_scoped_workers()
        .await
        .expect("list scoped workers");
    assert!(
        scoped_views
            .iter()
            .any(|v| v.worker_device_id == scoped_id && v.cert.is_some()),
        "Hub list_scoped_workers must expose signed ScopedWorkerCert"
    );
    let engine_devices = vec![EngineDeviceRecord {
        id: trusted_id.clone(),
        name: "trusted-issuer".into(),
        platform: "macos".into(),
        app: Some("compute".into()),
        state: "trusted".into(),
        signing_key: B64.encode(trusted_keys.public().signing),
        agreement_key: B64.encode(trusted_keys.public().agreement),
        current: true,
    }];
    let check_now = i64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs(),
    )
    .unwrap_or(0);
    let mut recipients = vec![(trusted_id.clone(), trusted_keys.public())];
    recipients.extend(verified_scoped_recipients(
        &engine_devices,
        &scoped_views,
        check_now,
    ));
    assert!(
        recipients.iter().any(|(id, _)| id == &scoped_id),
        "verified_scoped_recipients must discover and validate scoped worker cert"
    );
    let (submit_req, job_key) =
        prepare_and_upload_job(&job, &trusted_keys, &recipients, &[], &cmds, &trusted_hub)
            .await
            .expect("prepare");
    trusted_hub.submit_job(&submit_req).await.expect("submit");

    let status = wait_for_job_terminal(&trusted_hub, &job_id, Duration::from_secs(10)).await;
    assert_eq!(status.state, JobState::Completed);
    assert_eq!(
        status.shards[0].assigned_device_id.as_deref(),
        Some(scoped_id.as_str())
    );
    let (logs, _, _) = decrypt_all_job_logs(&trusted_hub, &job_id, &job_key, None)
        .await
        .expect("logs");
    assert!(logs.iter().any(|l| l.text.contains("scoped-worker-ok")));

    let out_dir = hub_fix.temp_dir.join("scoped-out");
    download_and_verify_artifacts(&trusted_hub, &account_id, &status, &job_key, &out_dir)
        .await
        .expect("artifacts");
    assert_eq!(
        std::fs::read(out_dir.join("scoped.txt")).expect("read"),
        b"scoped-artifact"
    );

    // 4. Revoke scoped worker -> live WS disconnected, status=Revoked, CAS & WS reconnect refused!
    trusted_hub
        .revoke_scoped_worker(&scoped_id)
        .await
        .expect("revoke scoped worker");
    wait_for_node_state(
        &trusted_hub,
        &scoped_id,
        NodeStatus::Revoked,
        Duration::from_secs(5),
    )
    .await;

    // CAS OrbynScoped is now rejected with 401.
    let cas_after_revoke = scoped_cas
        .missing_chunks(vec!["a".repeat(64)])
        .await
        .expect_err("revoked scoped worker CAS must fail 401");
    assert!(matches!(
        cas_after_revoke,
        NodeError::Server { status: 401, .. }
    ));

    // Reconnecting over WS with the revoked scoped_cert is rejected with 401.
    let ws_url =
        compute_node::client::validate_ws_url(&hub_fix.hub_url, "/v1/nodes/ws").expect("ws url");
    let (ws_stream, _) = tokio_tungstenite::connect_async(&ws_url)
        .await
        .expect("ws tcp connect");
    let r_dir = hub_fix.temp_dir.join("revoked-reconnect");
    let r_policy = PolicyManager::from_policy(
        r_dir.join("node-policy.toml"),
        make_policy(
            &r_dir,
            DeviceRole::Node,
            PolitenessMode::Dedicated,
            SandboxKind::Container,
            true,
        ),
    )
    .expect("r policy");
    let r_cas = CasStore::open(&r_dir).expect("r cas");
    let r_runtime = WorkerRuntime::new(
        make_identity(
            &account_id,
            &scoped_id,
            "scoped-gpu",
            &hub_fix.hub_url,
            "",
            &scoped_keys,
        ),
        r_policy,
        r_cas,
        scoped_cas,
        Arc::new(StaticPeerResolver::default()),
        Arc::new(FakeRunner::new(FakeRunPlan::default())),
        WorkerConfig {
            scoped_cert: Some(cert),
            ..WorkerConfig::default()
        },
        r_dir.join("work"),
    );
    let (_reconn_tx, reconn_rx) = watch::channel(false);
    let reconn_err = r_runtime
        .run_ws_stream(ws_stream, reconn_rx)
        .await
        .expect_err("revoked scoped worker reconnect must be rejected");
    assert!(matches!(reconn_err, NodeError::Server { status: 401, .. }));

    let _ = hub_fix.shutdown_tx.send(true);
    let _ = tokio::time::timeout(Duration::from_secs(3), worker_task).await;
    hub_fix.shutdown().await;
}
