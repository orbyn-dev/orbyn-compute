//! Unit 4 multi-worker Postgres E2E integration tests covering dynamic LPT fan-out,
//! mid-shard kill requeue, cross-node DAG parent-output staging, DAG failure policies,
//! warm cache affinity scheduling, E2E action caching, and `GET /v1/jobs`.

use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use compute_contracts::{
    DeviceRole, FailurePolicy, JobKind, JobPriority, JobSpec, JobState, JobStatusResponse,
    NodeBudget, NodeCeiling, NodePolicyFile, NodeStatus, POLICY_SCHEMA_VERSION, PolitenessMode,
    RetryPolicy, SandboxKind, ShardConstraints, ShardEdge, ShardFailureKind, ShardSpec, ShardState,
};
use compute_crypto::{DeviceKeys, JobKey, ManifestInputFile};
use compute_hub::{DeviceState, HubConfig, HubState, MockSessionVerifier, VerifiedSession};
use compute_node::NodeError;
use compute_node::cache::CasStore;
use compute_node::client::{BoxFuture, HubHttpClient, StoredDeviceIdentity};
use compute_node::policy::PolicyManager;
use compute_node::runner::{
    LogChunk, LogStream, RunFuture, RunJobRequest, RunOutcome, SandboxRunner,
};
use compute_node::worker::{
    EncryptedShardCommand, PeerKeyResolver, WorkerConfig, WorkerRuntime, decrypt_all_job_logs,
    download_and_verify_artifacts, download_and_verify_artifacts_with_keys, prepare_and_upload_job,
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
        email: "unit4@orbyn.dev".to_owned(),
        engine_url: "http://127.0.0.1:8082".to_owned(),
        hub_url: hub_url.to_owned(),
        session_token: token.to_owned(),
        device_keys_b64: B64.encode(keys.to_bytes().as_slice()),
    }
}

fn make_worker_policy(data_dir: &Path, cpu_cores: u32) -> NodePolicyFile {
    let ram = (u64::from(cpu_cores.max(1))) * 2 * GIB;
    let ceiling = NodeCeiling {
        schema_version: POLICY_SCHEMA_VERSION,
        max_cpu_cores: cpu_cores,
        max_cpu_percent: 100,
        max_memory_bytes: ram,
        gpu_enabled: false,
        max_vram_bytes: 0,
        max_storage_bytes: 10 * GIB,
        min_free_disk_bytes: 64 * 1024 * 1024,
        max_job_scratch_bytes: 512 * 1024 * 1024,
        allowed_politeness_modes: vec![PolitenessMode::Dedicated, PolitenessMode::Shared],
        max_sandbox: SandboxKind::Container,
        allow_bridge_network: false,
        max_job_timeout_secs: 600,
        ..NodeCeiling::default()
    };
    let budget = NodeBudget {
        sharing_enabled: true,
        politeness_mode: PolitenessMode::Dedicated,
        max_cpu_cores: cpu_cores,
        max_cpu_percent: 100,
        max_memory_bytes: ram,
        gpu_enabled: false,
        max_vram_bytes: 0,
        max_storage_bytes: 10 * GIB,
        max_job_scratch_bytes: 512 * 1024 * 1024,
        sandbox: SandboxKind::Container,
        allow_bridge_network: false,
        max_job_timeout_secs: 600,
        free_cpu_cores: cpu_cores,
        free_memory_bytes: ram,
        free_vram_bytes: 0,
        free_storage_bytes: 10 * GIB,
        ..NodeBudget::default()
    };
    NodePolicyFile {
        schema_version: POLICY_SCHEMA_VERSION,
        role: DeviceRole::Node,
        ceiling,
        active_budget: budget,
        sharing_enabled: true,
        data_dir: data_dir.to_string_lossy().into_owned(),
        node_name: None,
        ..NodePolicyFile::default()
    }
}

#[derive(Default)]
struct DynamicPeerResolver {
    keys: std::sync::RwLock<HashMap<String, compute_crypto::DevicePublic>>,
}

impl DynamicPeerResolver {
    fn insert_public(&self, device_id: String, pub_keys: compute_crypto::DevicePublic) {
        self.keys.write().expect("lock").insert(device_id, pub_keys);
    }
}

impl PeerKeyResolver for DynamicPeerResolver {
    fn resolve_signing_key<'a>(
        &'a self,
        submitter_device_id: &'a str,
    ) -> BoxFuture<'a, Result<[u8; 32], NodeError>> {
        Box::pin(async move {
            self.keys
                .read()
                .expect("lock")
                .get(submitter_device_id)
                .map(|pk| pk.signing)
                .ok_or_else(|| NodeError::Auth(format!("unknown peer {submitter_device_id}")))
        })
    }

    fn resolve_agreement_key<'a>(
        &'a self,
        device_id: &'a str,
    ) -> BoxFuture<'a, Result<[u8; 32], NodeError>> {
        Box::pin(async move {
            self.keys
                .read()
                .expect("lock")
                .get(device_id)
                .map(|pk| pk.agreement)
                .ok_or_else(|| NodeError::Auth(format!("unknown peer {device_id}")))
        })
    }
}

struct WorkerHandle {
    #[allow(dead_code)]
    cas: CasStore,
    shutdown_tx: watch::Sender<bool>,
    task: tokio::task::JoinHandle<()>,
}

struct MultiNodeHarness {
    run_id: String,
    account_id: String,
    hub_url: String,
    verifier: Arc<MockSessionVerifier>,
    peer_keys: Arc<DynamicPeerResolver>,
    hub_shutdown_tx: watch::Sender<bool>,
    hub_tasks: Vec<tokio::task::JoinHandle<()>>,
    workers: Vec<WorkerHandle>,
    temp_dir: PathBuf,
}

impl MultiNodeHarness {
    async fn start(lease_ttl_secs: u64, ws_idle_secs: u64, pool_size: u32) -> Self {
        let database_url = std::env::var("DATABASE_URL")
            .expect("DATABASE_URL must be set to run ignored e2e_unit4 tests");
        let run_id = Uuid::new_v4().simple().to_string();
        let temp_dir = std::env::temp_dir().join(format!("orbyn-unit4-{run_id}"));
        let hub_cas_dir = temp_dir.join("hub-cas");
        std::fs::create_dir_all(&hub_cas_dir).expect("create hub cas dir");

        let config = HubConfig {
            database_url,
            database_pool_size: pool_size,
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
            lease_ttl_secs,
            sweep_interval_ms: 100,
            ws_ping_secs: 30,
            ws_idle_secs,
            session_recheck_secs: 30,
            max_queued_jobs: 64,
            web_dist_dir: None,
        };

        let pool: PgPool = compute_hub::connect_pool(&config)
            .await
            .expect("connect pool");
        compute_hub::migrate(&pool).await.expect("migrate");

        let account_id = format!("acct_{run_id}");
        let verifier = Arc::new(MockSessionVerifier::new());
        let state = HubState::new(config, pool, verifier.clone());
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind hub");
        let addr = listener.local_addr().expect("local addr");
        let hub_url = format!("http://{addr}");
        let app = compute_hub::router(state.clone());

        let (hub_shutdown_tx, hub_shutdown_rx) = watch::channel(false);
        let mut srv_rx = hub_shutdown_rx.clone();
        let srv_task = tokio::spawn(async move {
            let _ = axum::serve(listener, app)
                .with_graceful_shutdown(async move {
                    let _ = srv_rx.wait_for(|done| *done).await;
                })
                .await;
        });
        let bg_task = tokio::spawn(compute_hub::scheduler::run_background(
            state,
            hub_shutdown_rx,
        ));

        Self {
            run_id,
            account_id,
            hub_url,
            verifier,
            peer_keys: Arc::new(DynamicPeerResolver::default()),
            hub_shutdown_tx,
            hub_tasks: vec![srv_task, bg_task],
            workers: Vec::new(),
            temp_dir,
        }
    }

    fn register_device(&self, label: &str) -> (String, DeviceKeys, HubHttpClient, String) {
        let device_id = format!("dev_{label}_{}", self.run_id);
        let token = format!("tok-{label}-{}", self.run_id);
        let keys = DeviceKeys::generate().expect("device keys");
        self.verifier.insert(
            token.clone(),
            VerifiedSession {
                account_id: self.account_id.clone(),
                device_id: device_id.clone(),
                device_state: DeviceState::Trusted,
                app: Some("compute".to_owned()),
                signing_key: keys.public().signing,
                agreement_key: keys.public().agreement,
            },
        );
        self.peer_keys
            .insert_public(device_id.clone(), keys.public());
        let client = HubHttpClient::new(&self.hub_url, &token).expect("hub client");
        (device_id, keys, client, token)
    }

    fn spawn_worker(
        &mut self,
        label: &str,
        cpu_cores: u32,
        runner: Arc<dyn SandboxRunner>,
    ) -> (String, DeviceKeys, CasStore, usize) {
        self.spawn_worker_with_config(
            label,
            cpu_cores,
            runner,
            WorkerConfig {
                heartbeat_interval: Duration::from_secs(2),
                docker_available: true,
                ..WorkerConfig::default()
            },
        )
    }

    fn spawn_worker_with_config(
        &mut self,
        label: &str,
        cpu_cores: u32,
        runner: Arc<dyn SandboxRunner>,
        cfg: WorkerConfig,
    ) -> (String, DeviceKeys, CasStore, usize) {
        let (device_id, keys, hub, token) = self.register_device(label);
        let dir = self.temp_dir.join(format!("worker-{label}"));
        let policy = PolicyManager::from_policy(
            dir.join("node-policy.toml"),
            make_worker_policy(&dir, cpu_cores),
        )
        .expect("worker policy");
        let cas = CasStore::open(&dir).expect("worker cas");
        let id = make_identity(
            &self.account_id,
            &device_id,
            label,
            &self.hub_url,
            &token,
            &keys,
        );
        let runtime = WorkerRuntime::new(
            id,
            policy,
            cas.clone(),
            Arc::new(hub),
            self.peer_keys.clone(),
            runner,
            cfg,
            dir.join("work"),
        );
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let task = tokio::spawn(async move {
            let _ = runtime.run_forever(shutdown_rx).await;
        });
        let idx = self.workers.len();
        self.workers.push(WorkerHandle {
            cas: cas.clone(),
            shutdown_tx,
            task,
        });
        (device_id, keys, cas, idx)
    }

    async fn wait_nodes_ready(&self, client: &HubHttpClient, expected_ids: &[&str]) {
        let deadline = Instant::now() + Duration::from_secs(12);
        loop {
            if let Ok(list) = client.list_nodes().await {
                let all_ready = expected_ids.iter().all(|id| {
                    list.nodes
                        .iter()
                        .any(|n| n.device_id == *id && n.status == NodeStatus::Ready)
                });
                if all_ready {
                    return;
                }
            }
            assert!(
                Instant::now() < deadline,
                "timed out waiting for nodes {expected_ids:?} to become ready"
            );
            tokio::time::sleep(Duration::from_millis(80)).await;
        }
    }

    async fn shutdown(self) {
        for w in self.workers {
            let _ = w.shutdown_tx.send(true);
            let _ = tokio::time::timeout(Duration::from_secs(3), w.task).await;
        }
        let _ = self.hub_shutdown_tx.send(true);
        for task in self.hub_tasks {
            let _ = tokio::time::timeout(Duration::from_secs(3), task).await;
        }
        let _ = std::fs::remove_dir_all(&self.temp_dir);
    }
}

#[allow(clippy::too_many_arguments)]
async fn submit_e2e_job(
    account_id: &str,
    submitter_id: &str,
    submitter_keys: &DeviceKeys,
    hub_client: &HubHttpClient,
    recipients: &[(String, compute_crypto::DevicePublic)],
    kind: JobKind,
    failure_policy: FailurePolicy,
    shards: Vec<ShardSpec>,
    edges: Vec<ShardEdge>,
    cmds: HashMap<String, EncryptedShardCommand>,
    workspace_files: &[ManifestInputFile<'_>],
) -> (String, JobKey) {
    let job_id = format!("job_{}", Uuid::now_v7());
    let job = JobSpec {
        job_id: job_id.clone(),
        account_id: account_id.to_owned(),
        submitter_device_id: submitter_id.to_owned(),
        kind,
        priority: JobPriority::Interactive,
        retry_policy: RetryPolicy::Idempotent,
        failure_policy,
        queue_timeout_secs: 60,
        shards,
        edges,
        ..JobSpec::default()
    };
    let (submit_req, job_key) = prepare_and_upload_job(
        &job,
        submitter_keys,
        recipients,
        workspace_files,
        &cmds,
        hub_client,
    )
    .await
    .expect("prepare and upload job");
    let resp = hub_client
        .submit_job(&submit_req)
        .await
        .expect("submit job");
    (resp.job_id, job_key)
}

async fn wait_for_terminal_job(
    hub_client: &HubHttpClient,
    job_id: &str,
    timeout: Duration,
) -> JobStatusResponse {
    let deadline = Instant::now() + timeout;
    loop {
        let status = hub_client.get_job(job_id).await.expect("get job");
        if matches!(
            status.state,
            JobState::Completed | JobState::Failed | JobState::Cancelled | JobState::TimedOut
        ) {
            return status;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for job {job_id} terminal state; current state={:?}",
            status.state
        );
        tokio::time::sleep(Duration::from_millis(80)).await;
    }
}

#[tokio::test]
#[ignore = "needs DATABASE_URL"]
async fn lpt_fanout_fast_and_slow_nodes_work_steal_dynamically() {
    let mut h = MultiNodeHarness::start(30, 90, 10).await;
    let (sub_id, sub_keys, sub_hub, _) = h.register_device("sub");

    let dispatch_order: Arc<Mutex<Vec<(String, String)>>> = Arc::new(Mutex::new(Vec::new()));
    let exec_counts: Arc<Mutex<(usize, usize)>> = Arc::new(Mutex::new((0, 0)));

    let fast_order = dispatch_order.clone();
    let fast_counts = exec_counts.clone();
    let fast_runner = ScriptedRunner::new(move |req, _log_tx, _cancel| {
        let fast_order = fast_order.clone();
        let fast_counts = fast_counts.clone();
        async move {
            fast_order
                .lock()
                .expect("lock")
                .push(("fast".into(), req.shard_id.clone()));
            fast_counts.lock().expect("lock").0 += 1;
            tokio::time::sleep(Duration::from_millis(15)).await;
            std::fs::write(
                req.workspace_dir.join("out.txt"),
                format!("fast:{}", req.shard_id),
            )
            .expect("write");
            Ok(RunOutcome::Completed { exit_code: 0 })
        }
    });

    let slow_order = dispatch_order.clone();
    let slow_counts = exec_counts.clone();
    let slow_runner = ScriptedRunner::new(move |req, _log_tx, _cancel| {
        let slow_order = slow_order.clone();
        let slow_counts = slow_counts.clone();
        async move {
            slow_order
                .lock()
                .expect("lock")
                .push(("slow".into(), req.shard_id.clone()));
            slow_counts.lock().expect("lock").1 += 1;
            tokio::time::sleep(Duration::from_millis(350)).await;
            std::fs::write(
                req.workspace_dir.join("out.txt"),
                format!("slow:{}", req.shard_id),
            )
            .expect("write");
            Ok(RunOutcome::Completed { exit_code: 0 })
        }
    });

    let (fast_id, fast_keys, _, _) = h.spawn_worker("fast", 1, fast_runner);
    let (slow_id, slow_keys, _, _) = h.spawn_worker("slow", 1, slow_runner);
    h.wait_nodes_ready(&sub_hub, &[&fast_id, &slow_id]).await;

    let recipients = vec![
        (sub_id.clone(), sub_keys.public()),
        (fast_id.clone(), fast_keys.public()),
        (slow_id.clone(), slow_keys.public()),
    ];

    let estimates = [
        ("s-100", 100u64),
        ("s-900", 900),
        ("s-300", 300),
        ("s-700", 700),
        ("s-500", 500),
        ("s-800", 800),
        ("s-200", 200),
        ("s-600", 600),
    ];
    let mut shards = Vec::new();
    let mut cmds = HashMap::new();
    for (idx, (id, est)) in estimates.iter().enumerate() {
        shards.push(ShardSpec {
            shard_id: (*id).to_owned(),
            shard_index: idx as u32,
            estimated_ms: *est,
            constraints: ShardConstraints {
                min_cpu_cores: 1,
                ..ShardConstraints::default()
            },
            ..ShardSpec::default()
        });
        cmds.insert(
            (*id).to_owned(),
            EncryptedShardCommand {
                image: None,
                command: vec!["echo".into(), (*id).to_owned()],
                env: Vec::new(),
                ..EncryptedShardCommand::default()
            },
        );
    }

    let (job_id, _job_key) = submit_e2e_job(
        &h.account_id,
        &sub_id,
        &sub_keys,
        &sub_hub,
        &recipients,
        JobKind::Fanout,
        FailurePolicy::FailFast,
        shards,
        Vec::new(),
        cmds,
        &[],
    )
    .await;

    let status = wait_for_terminal_job(&sub_hub, &job_id, Duration::from_secs(15)).await;
    assert_eq!(status.state, JobState::Completed);
    assert_eq!(status.shards.len(), 8);
    assert!(
        status
            .shards
            .iter()
            .all(|s| s.state == ShardState::Completed)
    );

    let (fast_done, slow_done) = *exec_counts.lock().expect("lock");
    assert_eq!(fast_done + slow_done, 8);
    assert!(
        fast_done > slow_done && fast_done >= 5,
        "expected dynamic work-stealing onto fast node, got fast={fast_done}, slow={slow_done}"
    );

    {
        let order = dispatch_order.lock().expect("lock");
        let first_two: HashSet<&str> = order.iter().take(2).map(|(_, id)| id.as_str()).collect();
        assert_eq!(
            first_two,
            HashSet::from(["s-900", "s-800"]),
            "LPT scheduler must dispatch largest estimated_ms shards first: {order:?}"
        );
    }

    h.shutdown().await;
}

#[tokio::test]
#[ignore = "needs DATABASE_URL"]
async fn mid_shard_worker_kill_requeues_without_duplicate_commit() {
    let mut h = MultiNodeHarness::start(2, 3, 10).await;
    let (sub_id, sub_keys, sub_hub, _) = h.register_device("sub");

    let started = Arc::new(Notify::new());
    let started_tx = started.clone();
    let w1_runner = ScriptedRunner::new(move |req, log_tx, _cancel| {
        let started_tx = started_tx.clone();
        async move {
            let _ = log_tx
                .send(LogChunk {
                    stream: LogStream::Stdout,
                    bytes: b"attempt-1-started\n".to_vec(),
                })
                .await;
            std::fs::write(req.workspace_dir.join("partial.txt"), b"partial-1").expect("write");
            started_tx.notify_one();
            std::future::pending::<()>().await;
            Ok(RunOutcome::Completed { exit_code: 0 })
        }
    });

    let short_cfg = WorkerConfig {
        heartbeat_interval: Duration::from_secs(1),
        self_fence_margin: Duration::from_millis(200),
        docker_available: true,
        ..WorkerConfig::default()
    };
    let (w1_id, w1_keys, _, _) = h.spawn_worker_with_config("w1", 2, w1_runner, short_cfg.clone());
    h.wait_nodes_ready(&sub_hub, &[&w1_id]).await;

    // Pre-register worker 2's identity & keys as a recipient before submission,
    // without starting its runtime yet so w1 definitely takes attempt 1.
    let (w2_id, w2_keys, w2_hub, w2_token) = h.register_device("w2");
    let recipients = vec![
        (sub_id.clone(), sub_keys.public()),
        (w1_id.clone(), w1_keys.public()),
        (w2_id.clone(), w2_keys.public()),
    ];

    let shards = vec![ShardSpec {
        shard_id: "shard-0".into(),
        shard_index: 0,
        max_attempts: 2,
        ..ShardSpec::default()
    }];
    let cmds = HashMap::from([(
        "shard-0".to_owned(),
        EncryptedShardCommand {
            image: None,
            command: vec!["echo".into(), "work".into()],
            env: Vec::new(),
            ..EncryptedShardCommand::default()
        },
    )]);

    let (job_id, job_key) = submit_e2e_job(
        &h.account_id,
        &sub_id,
        &sub_keys,
        &sub_hub,
        &recipients,
        JobKind::Single,
        FailurePolicy::FailFast,
        shards,
        Vec::new(),
        cmds,
        &[],
    )
    .await;

    tokio::time::timeout(Duration::from_secs(10), started.notified())
        .await
        .expect("worker 1 started shard");

    // Simulate hard kill (SIGKILL) on worker 1 without graceful WS close or lease surrender.
    let w1 = h.workers.remove(0);
    w1.task.abort();
    let _ = w1.task.await;

    // Start worker 2 to pick up the requeued shard once lease TTL expires.
    let w2_attempts = Arc::new(Mutex::new(0u32));
    let w2_attempts_ref = w2_attempts.clone();
    let w2_runner = ScriptedRunner::new(move |req, log_tx, _cancel| {
        let w2_attempts_ref = w2_attempts_ref.clone();
        async move {
            *w2_attempts_ref.lock().expect("lock") += 1;
            let _ = log_tx
                .send(LogChunk {
                    stream: LogStream::Stdout,
                    bytes: b"attempt-2-done\n".to_vec(),
                })
                .await;
            std::fs::write(req.workspace_dir.join("final.txt"), b"clean-attempt-2").expect("write");
            Ok(RunOutcome::Completed { exit_code: 0 })
        }
    });
    let dir2 = h.temp_dir.join("worker-w2");
    let policy2 =
        PolicyManager::from_policy(dir2.join("node-policy.toml"), make_worker_policy(&dir2, 2))
            .expect("w2 policy");
    let cas2 = CasStore::open(&dir2).expect("w2 cas");
    let id2 = make_identity(&h.account_id, &w2_id, "w2", &h.hub_url, &w2_token, &w2_keys);
    let runtime2 = WorkerRuntime::new(
        id2,
        policy2,
        cas2.clone(),
        Arc::new(w2_hub),
        h.peer_keys.clone(),
        w2_runner,
        short_cfg,
        dir2.join("work"),
    );
    let (tx2, rx2) = watch::channel(false);
    let task2 = tokio::spawn(async move {
        let _ = runtime2.run_forever(rx2).await;
    });
    h.workers.push(WorkerHandle {
        cas: cas2,
        shutdown_tx: tx2,
        task: task2,
    });

    let status = wait_for_terminal_job(&sub_hub, &job_id, Duration::from_secs(20)).await;
    assert_eq!(status.state, JobState::Completed);
    assert_eq!(status.shards[0].state, ShardState::Completed);
    assert_eq!(status.shards[0].attempt, 2);
    assert_eq!(
        status.shards[0].assigned_device_id.as_deref(),
        Some(w2_id.as_str())
    );
    assert_eq!(*w2_attempts.lock().expect("lock"), 1);

    let out_dir = h.temp_dir.join("out-kill");
    download_and_verify_artifacts(&sub_hub, &h.account_id, &status, &job_key, &out_dir)
        .await
        .expect("download artifacts");
    assert_eq!(
        std::fs::read(out_dir.join("final.txt")).expect("read final"),
        b"clean-attempt-2"
    );
    assert!(
        !out_dir.join("partial.txt").exists(),
        "stale attempt-1 partial output must never be committed"
    );

    let (log_entries, _, _) = decrypt_all_job_logs(&sub_hub, &job_id, &job_key, None)
        .await
        .expect("decrypt logs");
    let combined_logs: String = log_entries.iter().map(|e| e.text.as_str()).collect();
    assert!(combined_logs.contains("attempt-2-done"));

    h.shutdown().await;
}

#[tokio::test]
#[ignore = "needs DATABASE_URL"]
async fn cross_node_dag_transfers_parent_outputs_without_reuploading_internals() {
    let mut h = MultiNodeHarness::start(30, 90, 10).await;
    let (sub_id, sub_keys, sub_hub, _) = h.register_device("sub");

    let node_a_seen = Arc::new(Mutex::new(Vec::<String>::new()));
    let node_b_seen = Arc::new(Mutex::new(Vec::<String>::new()));

    let seen_a = node_a_seen.clone();
    let runner_a = ScriptedRunner::new(move |req, _log_tx, _cancel| {
        let seen_a = seen_a.clone();
        async move {
            seen_a.lock().expect("lock").push(req.shard_id.clone());
            match req.shard_id.as_str() {
                "A" => {
                    assert_eq!(
                        std::fs::read_to_string(req.workspace_dir.join("input.txt")).expect("inp"),
                        "root-input"
                    );
                    let dir = req.workspace_dir.join("step_a");
                    std::fs::create_dir_all(&dir).expect("mkdir");
                    std::fs::write(dir.join("greeting.txt"), b"hello-from-a").expect("write");
                    Ok(RunOutcome::Completed { exit_code: 0 })
                }
                "C" => {
                    let dep_b = req
                        .workspace_dir
                        .join(".orbyn-deps")
                        .join("B")
                        .join("step_b")
                        .join("combined.txt");
                    assert_eq!(
                        std::fs::read_to_string(&dep_b).expect("read B dep"),
                        "hello-from-a -> b"
                    );
                    assert!(
                        !req.workspace_dir
                            .join(".orbyn-deps")
                            .join("B")
                            .join(".orbyn-deps")
                            .exists(),
                        "staged .orbyn-deps must never leak into child outputs"
                    );
                    let dir = req.workspace_dir.join("final");
                    std::fs::create_dir_all(&dir).expect("mkdir");
                    std::fs::write(dir.join("result.txt"), b"done-c").expect("write");
                    Ok(RunOutcome::Completed { exit_code: 0 })
                }
                other => panic!("unexpected shard `{other}` on node_a"),
            }
        }
    });

    let seen_b = node_b_seen.clone();
    let runner_b = ScriptedRunner::new(move |req, _log_tx, _cancel| {
        let seen_b = seen_b.clone();
        async move {
            seen_b.lock().expect("lock").push(req.shard_id.clone());
            assert_eq!(req.shard_id, "B");
            let dep_a = req
                .workspace_dir
                .join(".orbyn-deps")
                .join("A")
                .join("step_a")
                .join("greeting.txt");
            let from_a = std::fs::read_to_string(&dep_a).expect("read A dep");
            assert_eq!(from_a, "hello-from-a");
            let dir = req.workspace_dir.join("step_b");
            std::fs::create_dir_all(&dir).expect("mkdir");
            std::fs::write(dir.join("combined.txt"), format!("{from_a} -> b")).expect("write");
            Ok(RunOutcome::Completed { exit_code: 0 })
        }
    });

    let (node_a_id, node_a_keys, _, _) = h.spawn_worker("dag_a", 2, runner_a);
    let (node_b_id, node_b_keys, _, _) = h.spawn_worker("dag_b", 2, runner_b);
    h.wait_nodes_ready(&sub_hub, &[&node_a_id, &node_b_id])
        .await;

    let recipients = vec![
        (sub_id.clone(), sub_keys.public()),
        (node_a_id.clone(), node_a_keys.public()),
        (node_b_id.clone(), node_b_keys.public()),
    ];

    let shards = vec![
        ShardSpec {
            shard_id: "A".into(),
            shard_index: 0,
            constraints: ShardConstraints {
                pinned_node_id: Some(node_a_id.clone()),
                ..ShardConstraints::default()
            },
            ..ShardSpec::default()
        },
        ShardSpec {
            shard_id: "B".into(),
            shard_index: 1,
            constraints: ShardConstraints {
                pinned_node_id: Some(node_b_id.clone()),
                ..ShardConstraints::default()
            },
            ..ShardSpec::default()
        },
        ShardSpec {
            shard_id: "C".into(),
            shard_index: 2,
            constraints: ShardConstraints {
                pinned_node_id: Some(node_a_id.clone()),
                ..ShardConstraints::default()
            },
            ..ShardSpec::default()
        },
    ];
    let edges = vec![
        ShardEdge {
            parent_shard_id: "A".into(),
            child_shard_id: "B".into(),
        },
        ShardEdge {
            parent_shard_id: "B".into(),
            child_shard_id: "C".into(),
        },
    ];
    let cmds = HashMap::from([
        (
            "A".into(),
            EncryptedShardCommand {
                image: None,
                command: vec!["step-a".into()],
                env: Vec::new(),
                ..EncryptedShardCommand::default()
            },
        ),
        (
            "B".into(),
            EncryptedShardCommand {
                image: None,
                command: vec!["step-b".into()],
                env: Vec::new(),
                ..EncryptedShardCommand::default()
            },
        ),
        (
            "C".into(),
            EncryptedShardCommand {
                image: None,
                command: vec!["step-c".into()],
                env: Vec::new(),
                ..EncryptedShardCommand::default()
            },
        ),
    ]);

    let workspace = [ManifestInputFile {
        path: "input.txt",
        executable: false,
        data: b"root-input",
    }];
    let (job_id, job_key) = submit_e2e_job(
        &h.account_id,
        &sub_id,
        &sub_keys,
        &sub_hub,
        &recipients,
        JobKind::Dag,
        FailurePolicy::FailFast,
        shards,
        edges,
        cmds,
        &workspace,
    )
    .await;

    let status = wait_for_terminal_job(&sub_hub, &job_id, Duration::from_secs(15)).await;
    assert_eq!(status.state, JobState::Completed);
    assert_eq!(
        *node_a_seen.lock().expect("lock"),
        vec!["A".to_owned(), "C".to_owned()]
    );
    assert_eq!(*node_b_seen.lock().expect("lock"), vec!["B".to_owned()]);

    let out_dir = h.temp_dir.join("out-dag");
    let downloaded =
        download_and_verify_artifacts(&sub_hub, &h.account_id, &status, &job_key, &out_dir)
            .await
            .expect("download dag artifacts");
    assert_eq!(downloaded.len(), 3);
    assert!(!out_dir.join("B").join(".orbyn-deps").exists());
    assert!(!out_dir.join("B").join(".orbyn").exists());
    assert_eq!(
        std::fs::read(out_dir.join("A/step_a/greeting.txt")).expect("A out"),
        b"hello-from-a"
    );
    assert_eq!(
        std::fs::read(out_dir.join("B/step_b/combined.txt")).expect("B out"),
        b"hello-from-a -> b"
    );
    assert_eq!(
        std::fs::read(out_dir.join("C/final/result.txt")).expect("C out"),
        b"done-c"
    );

    h.shutdown().await;
}

#[tokio::test]
#[ignore = "needs DATABASE_URL"]
async fn dag_failure_policies_fail_fast_vs_continue_on_error() {
    let mut h = MultiNodeHarness::start(30, 90, 10).await;
    let (sub_id, sub_keys, sub_hub, _) = h.register_device("sub");

    let executed: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let exec_a = executed.clone();
    let slow_started = Arc::new(Notify::new());
    let slow_started_tx = slow_started.clone();

    let runner_a = ScriptedRunner::new(move |req, _log_tx, mut cancel| {
        let exec_a = exec_a.clone();
        let slow_started_tx = slow_started_tx.clone();
        async move {
            exec_a.lock().expect("lock").push(req.shard_id.clone());
            match req.shard_id.as_str() {
                "fail_shard" => {
                    // Wait until slow_sibling has actually started executing before failing.
                    tokio::time::timeout(Duration::from_secs(5), slow_started_tx.notified())
                        .await
                        .expect("slow_sibling should start within 5s");
                    Ok(RunOutcome::Failed {
                        kind: ShardFailureKind::NonZeroExit,
                        exit_code: Some(17),
                        message: "boom".into(),
                    })
                }
                "fail_a" => Ok(RunOutcome::Failed {
                    kind: ShardFailureKind::NonZeroExit,
                    exit_code: Some(3),
                    message: "fail_a".into(),
                }),
                "ok_b" => {
                    std::fs::write(req.workspace_dir.join("ok.txt"), b"ok-b").expect("write");
                    Ok(RunOutcome::Completed { exit_code: 0 })
                }
                "child_b" => {
                    let dep = std::fs::read(req.workspace_dir.join(".orbyn-deps/ok_b/ok.txt"))
                        .expect("read ok_b dep");
                    assert_eq!(dep, b"ok-b");
                    std::fs::write(req.workspace_dir.join("child_b.txt"), b"child-b-done")
                        .expect("write");
                    Ok(RunOutcome::Completed { exit_code: 0 })
                }
                other => {
                    let _ = slow_started_tx;
                    let _ = cancel.changed().await;
                    panic!("unexpected shard `{other}` on runner_a");
                }
            }
        }
    });

    let exec_b = executed.clone();
    let runner_b = ScriptedRunner::new(move |req, _log_tx, mut cancel| {
        let exec_b = exec_b.clone();
        let slow_started = slow_started.clone();
        async move {
            exec_b.lock().expect("lock").push(req.shard_id.clone());
            if req.shard_id == "slow_sibling" {
                slow_started.notify_one();
                tokio::select! {
                    _ = cancel.changed() => return Ok(RunOutcome::Cancelled),
                    _ = tokio::time::sleep(Duration::from_secs(10)) => {}
                }
            }
            Ok(RunOutcome::Completed { exit_code: 0 })
        }
    });

    let (node_a_id, node_a_keys, _, _) = h.spawn_worker("pol_a", 2, runner_a);
    let (node_b_id, node_b_keys, _, _) = h.spawn_worker("pol_b", 2, runner_b);
    h.wait_nodes_ready(&sub_hub, &[&node_a_id, &node_b_id])
        .await;

    let recipients = vec![
        (sub_id.clone(), sub_keys.public()),
        (node_a_id.clone(), node_a_keys.public()),
        (node_b_id.clone(), node_b_keys.public()),
    ];

    // Part A: FailurePolicy::FailFast
    let fail_fast_shards = vec![
        ShardSpec {
            shard_id: "slow_sibling".into(),
            shard_index: 0,
            max_attempts: 1,
            constraints: ShardConstraints {
                pinned_node_id: Some(node_b_id.clone()),
                ..ShardConstraints::default()
            },
            ..ShardSpec::default()
        },
        ShardSpec {
            shard_id: "fail_shard".into(),
            shard_index: 1,
            max_attempts: 1,
            constraints: ShardConstraints {
                pinned_node_id: Some(node_a_id.clone()),
                ..ShardConstraints::default()
            },
            ..ShardSpec::default()
        },
        ShardSpec {
            shard_id: "child_of_fail".into(),
            shard_index: 2,
            max_attempts: 1,
            ..ShardSpec::default()
        },
    ];
    let fail_fast_edges = vec![ShardEdge {
        parent_shard_id: "fail_shard".into(),
        child_shard_id: "child_of_fail".into(),
    }];
    let fail_fast_cmds = HashMap::from([
        (
            "slow_sibling".into(),
            EncryptedShardCommand {
                image: None,
                command: vec!["slow".into()],
                env: Vec::new(),
                ..EncryptedShardCommand::default()
            },
        ),
        (
            "fail_shard".into(),
            EncryptedShardCommand {
                image: None,
                command: vec!["fail".into()],
                env: Vec::new(),
                ..EncryptedShardCommand::default()
            },
        ),
        (
            "child_of_fail".into(),
            EncryptedShardCommand {
                image: None,
                command: vec!["never".into()],
                env: Vec::new(),
                ..EncryptedShardCommand::default()
            },
        ),
    ]);

    let (ff_job_id, _) = submit_e2e_job(
        &h.account_id,
        &sub_id,
        &sub_keys,
        &sub_hub,
        &recipients,
        JobKind::Dag,
        FailurePolicy::FailFast,
        fail_fast_shards,
        fail_fast_edges,
        fail_fast_cmds,
        &[],
    )
    .await;

    let ff_status = wait_for_terminal_job(&sub_hub, &ff_job_id, Duration::from_secs(15)).await;
    assert_eq!(ff_status.state, JobState::Failed);
    let ff_map: HashMap<&str, ShardState> = ff_status
        .shards
        .iter()
        .map(|s| (s.shard_id.as_str(), s.state))
        .collect();
    assert_eq!(ff_map["fail_shard"], ShardState::Failed);
    assert_eq!(ff_map["slow_sibling"], ShardState::Cancelled);
    assert_eq!(ff_map["child_of_fail"], ShardState::Skipped);
    assert!(
        !executed
            .lock()
            .expect("lock")
            .iter()
            .any(|id| id == "child_of_fail")
    );

    // Part B: FailurePolicy::ContinueOnError
    executed.lock().expect("lock").clear();
    let cont_shards = vec![
        ShardSpec {
            shard_id: "fail_a".into(),
            shard_index: 0,
            max_attempts: 1,
            constraints: ShardConstraints {
                pinned_node_id: Some(node_a_id.clone()),
                ..ShardConstraints::default()
            },
            ..ShardSpec::default()
        },
        ShardSpec {
            shard_id: "ok_b".into(),
            shard_index: 1,
            max_attempts: 1,
            constraints: ShardConstraints {
                pinned_node_id: Some(node_a_id.clone()),
                ..ShardConstraints::default()
            },
            ..ShardSpec::default()
        },
        ShardSpec {
            shard_id: "child_a".into(),
            shard_index: 2,
            max_attempts: 1,
            ..ShardSpec::default()
        },
        ShardSpec {
            shard_id: "child_b".into(),
            shard_index: 3,
            max_attempts: 1,
            constraints: ShardConstraints {
                pinned_node_id: Some(node_a_id.clone()),
                ..ShardConstraints::default()
            },
            ..ShardSpec::default()
        },
    ];
    let cont_edges = vec![
        ShardEdge {
            parent_shard_id: "fail_a".into(),
            child_shard_id: "child_a".into(),
        },
        ShardEdge {
            parent_shard_id: "ok_b".into(),
            child_shard_id: "child_b".into(),
        },
    ];
    let cont_cmds = HashMap::from([
        (
            "fail_a".into(),
            EncryptedShardCommand {
                image: None,
                command: vec!["fail-a".into()],
                env: Vec::new(),
                ..EncryptedShardCommand::default()
            },
        ),
        (
            "ok_b".into(),
            EncryptedShardCommand {
                image: None,
                command: vec!["ok-b".into()],
                env: Vec::new(),
                ..EncryptedShardCommand::default()
            },
        ),
        (
            "child_a".into(),
            EncryptedShardCommand {
                image: None,
                command: vec!["child-a".into()],
                env: Vec::new(),
                ..EncryptedShardCommand::default()
            },
        ),
        (
            "child_b".into(),
            EncryptedShardCommand {
                image: None,
                command: vec!["child-b".into()],
                env: Vec::new(),
                ..EncryptedShardCommand::default()
            },
        ),
    ]);

    let (cont_job_id, _) = submit_e2e_job(
        &h.account_id,
        &sub_id,
        &sub_keys,
        &sub_hub,
        &recipients,
        JobKind::Dag,
        FailurePolicy::ContinueOnError,
        cont_shards,
        cont_edges,
        cont_cmds,
        &[],
    )
    .await;

    let cont_status = wait_for_terminal_job(&sub_hub, &cont_job_id, Duration::from_secs(15)).await;
    assert_eq!(cont_status.state, JobState::Failed);
    let cont_map: HashMap<&str, ShardState> = cont_status
        .shards
        .iter()
        .map(|s| (s.shard_id.as_str(), s.state))
        .collect();
    assert_eq!(cont_map["fail_a"], ShardState::Failed);
    assert_eq!(cont_map["child_a"], ShardState::Skipped);
    assert_eq!(cont_map["ok_b"], ShardState::Completed);
    assert_eq!(cont_map["child_b"], ShardState::Completed);
    assert!(
        !executed
            .lock()
            .expect("lock")
            .iter()
            .any(|id| id == "child_a")
    );

    h.shutdown().await;
}

#[tokio::test]
#[ignore = "needs DATABASE_URL"]
async fn warm_cache_affinity_routes_child_to_parent_node_even_when_slower() {
    let mut h = MultiNodeHarness::start(30, 90, 10).await;
    let (sub_id, sub_keys, sub_hub, _) = h.register_device("sub");

    let runner = ScriptedRunner::new(|req, _log_tx, _cancel| async move {
        if req.shard_id == "parent" {
            std::fs::write(req.workspace_dir.join("artifact.bin"), vec![42u8; 4096])
                .expect("write parent artifact");
        } else {
            let dep = req
                .workspace_dir
                .join(".orbyn-deps")
                .join("parent")
                .join("artifact.bin");
            assert_eq!(std::fs::read(&dep).expect("read dep").len(), 4096);
            std::fs::write(req.workspace_dir.join("child.txt"), b"ok").expect("write child");
        }
        Ok(RunOutcome::Completed { exit_code: 0 })
    });

    // node_a has 8 CPU cores so it always wins headroom scoring without cache affinity.
    let (node_a_id, node_a_keys, _, _) = h.spawn_worker("aff_big", 8, runner.clone());
    let (node_b_id, node_b_keys, node_b_cas, _) = h.spawn_worker("aff_warm", 2, runner);
    h.wait_nodes_ready(&sub_hub, &[&node_a_id, &node_b_id])
        .await;

    let recipients = vec![
        (sub_id.clone(), sub_keys.public()),
        (node_a_id.clone(), node_a_keys.public()),
        (node_b_id.clone(), node_b_keys.public()),
    ];

    let shards = vec![
        ShardSpec {
            shard_id: "parent".into(),
            shard_index: 0,
            constraints: ShardConstraints {
                pinned_node_id: Some(node_b_id.clone()),
                ..ShardConstraints::default()
            },
            ..ShardSpec::default()
        },
        ShardSpec {
            shard_id: "child".into(),
            shard_index: 1,
            // Explicitly unpinned: hub must choose based on warm cache affinity bonus.
            constraints: ShardConstraints::default(),
            ..ShardSpec::default()
        },
    ];
    let edges = vec![ShardEdge {
        parent_shard_id: "parent".into(),
        child_shard_id: "child".into(),
    }];
    let cmds = HashMap::from([
        (
            "parent".into(),
            EncryptedShardCommand {
                image: None,
                command: vec!["produce".into()],
                env: Vec::new(),
                ..EncryptedShardCommand::default()
            },
        ),
        (
            "child".into(),
            EncryptedShardCommand {
                image: None,
                command: vec!["consume".into()],
                env: Vec::new(),
                ..EncryptedShardCommand::default()
            },
        ),
    ]);

    let (job_id, _) = submit_e2e_job(
        &h.account_id,
        &sub_id,
        &sub_keys,
        &sub_hub,
        &recipients,
        JobKind::Dag,
        FailurePolicy::FailFast,
        shards,
        edges,
        cmds,
        &[],
    )
    .await;

    let status = wait_for_terminal_job(&sub_hub, &job_id, Duration::from_secs(15)).await;
    assert_eq!(status.state, JobState::Completed);

    let parent_view = status
        .shards
        .iter()
        .find(|s| s.shard_id == "parent")
        .expect("parent");
    let child_view = status
        .shards
        .iter()
        .find(|s| s.shard_id == "child")
        .expect("child");
    assert_eq!(
        parent_view.assigned_device_id.as_deref(),
        Some(node_b_id.as_str())
    );
    assert_eq!(
        child_view.assigned_device_id.as_deref(),
        Some(node_b_id.as_str()),
        "warm cache affinity (+100) must route child to node_b instead of idle 8-core node_a"
    );

    let parent_digest = parent_view
        .output_digest
        .as_ref()
        .expect("parent digest")
        .blake3_hex
        .clone();
    assert!(
        node_b_cas.warm_digests().contains(&parent_digest),
        "worker CAS store should record produced parent manifest digest as warm"
    );

    h.shutdown().await;
}

#[tokio::test]
#[ignore = "needs DATABASE_URL"]
async fn action_cache_hits_preserve_e2e_decryption_and_list_jobs() {
    let mut h = MultiNodeHarness::start(30, 90, 10).await;
    let (sub_1_id, sub_1_keys, sub_1_hub, _) = h.register_device("sub1");
    let (sub_2_id, sub_2_keys, sub_2_hub, _) = h.register_device("sub2");
    let (sub_late_id, sub_late_keys, sub_late_hub, _) = h.register_device("sub_late");

    let executed_by_job: Arc<Mutex<Vec<(String, String)>>> = Arc::new(Mutex::new(Vec::new()));
    let exec_ref = executed_by_job.clone();

    let runner = ScriptedRunner::new(move |req, _log_tx, _cancel| {
        let exec_ref = exec_ref.clone();
        async move {
            exec_ref
                .lock()
                .expect("lock")
                .push((req.job_id.clone(), req.shard_id.clone()));
            match req.shard_id.as_str() {
                "A" => {
                    std::fs::write(req.workspace_dir.join("a.txt"), b"from-a").expect("write A");
                }
                "B" => {
                    let dep_a =
                        std::fs::read_to_string(req.workspace_dir.join(".orbyn-deps/A/a.txt"))
                            .expect("read dep A");
                    assert_eq!(dep_a, "from-a");
                    std::fs::write(req.workspace_dir.join("b.txt"), format!("{dep_a}->b"))
                        .expect("write B");
                }
                "C" => {
                    let dep_b =
                        std::fs::read_to_string(req.workspace_dir.join(".orbyn-deps/B/b.txt"))
                            .expect("read dep B");
                    assert_eq!(dep_b, "from-a->b");
                    let out_dir = req.workspace_dir.join("final");
                    std::fs::create_dir_all(&out_dir).expect("mkdir");
                    std::fs::write(out_dir.join("c.txt"), format!("{dep_b}->c")).expect("write C");
                }
                other => panic!("unexpected shard `{other}`"),
            }
            Ok(RunOutcome::Completed { exit_code: 0 })
        }
    });

    let (node_id, node_keys, _, _) = h.spawn_worker("ac_worker", 2, runner);
    h.wait_nodes_ready(&sub_1_hub, &[&node_id]).await;

    // Recipients for Job 1 and Job 2 cover sub_1, sub_2, and the worker node (NOT sub_late).
    let shared_recipients = vec![
        (sub_1_id.clone(), sub_1_keys.public()),
        (sub_2_id.clone(), sub_2_keys.public()),
        (node_id.clone(), node_keys.public()),
    ];

    let mk_ab_shards_and_cmds = || {
        let shards = vec![
            ShardSpec {
                shard_id: "A".into(),
                shard_index: 0,
                use_action_cache: true,
                ..ShardSpec::default()
            },
            ShardSpec {
                shard_id: "B".into(),
                shard_index: 1,
                use_action_cache: true,
                ..ShardSpec::default()
            },
        ];
        let edges = vec![ShardEdge {
            parent_shard_id: "A".into(),
            child_shard_id: "B".into(),
        }];
        let cmds = HashMap::from([
            (
                "A".into(),
                EncryptedShardCommand {
                    image: None,
                    command: vec!["build-a".into()],
                    env: Vec::new(),
                    ..EncryptedShardCommand::default()
                },
            ),
            (
                "B".into(),
                EncryptedShardCommand {
                    image: None,
                    command: vec!["build-b".into()],
                    env: Vec::new(),
                    ..EncryptedShardCommand::default()
                },
            ),
        ]);
        (shards, edges, cmds)
    };

    // Job 1 submitted by sub_1 populates the action cache for A and B.
    let (s1, e1, c1) = mk_ab_shards_and_cmds();
    let workspace = [ManifestInputFile {
        path: "src.txt",
        executable: false,
        data: b"deterministic-source-v1",
    }];
    let (job_1_id, _) = submit_e2e_job(
        &h.account_id,
        &sub_1_id,
        &sub_1_keys,
        &sub_1_hub,
        &shared_recipients,
        JobKind::Dag,
        FailurePolicy::FailFast,
        s1,
        e1,
        c1,
        &workspace,
    )
    .await;
    let status_1 = wait_for_terminal_job(&sub_1_hub, &job_1_id, Duration::from_secs(15)).await;
    assert_eq!(status_1.state, JobState::Completed);
    assert!(status_1.shards.iter().all(|s| !s.cache_hit));

    // Job 2 submitted by sub_2 adds downstream shard C on top of cached A -> B.
    let (mut s2, mut e2, mut c2) = mk_ab_shards_and_cmds();
    s2.push(ShardSpec {
        shard_id: "C".into(),
        shard_index: 2,
        use_action_cache: true,
        ..ShardSpec::default()
    });
    e2.push(ShardEdge {
        parent_shard_id: "B".into(),
        child_shard_id: "C".into(),
    });
    c2.insert(
        "C".into(),
        EncryptedShardCommand {
            image: None,
            command: vec!["build-c".into()],
            env: Vec::new(),
            ..EncryptedShardCommand::default()
        },
    );

    let (job_2_id, job_2_key) = submit_e2e_job(
        &h.account_id,
        &sub_2_id,
        &sub_2_keys,
        &sub_2_hub,
        &shared_recipients,
        JobKind::Dag,
        FailurePolicy::FailFast,
        s2,
        e2,
        c2,
        &workspace,
    )
    .await;
    let status_2 = wait_for_terminal_job(&sub_2_hub, &job_2_id, Duration::from_secs(15)).await;
    assert_eq!(status_2.state, JobState::Completed);

    let map_2: HashMap<&str, _> = status_2
        .shards
        .iter()
        .map(|s| (s.shard_id.as_str(), s))
        .collect();
    assert!(map_2["A"].cache_hit);
    assert_eq!(
        map_2["A"].cached_from_job_id.as_deref(),
        Some(job_1_id.as_str())
    );
    assert_eq!(
        map_2["A"].cached_submitter_device_id.as_deref(),
        Some(sub_1_id.as_str())
    );
    assert!(map_2["B"].cache_hit);
    assert_eq!(
        map_2["B"].cached_from_job_id.as_deref(),
        Some(job_1_id.as_str())
    );
    assert!(!map_2["C"].cache_hit);

    let job_2_executed: Vec<String> = executed_by_job
        .lock()
        .expect("lock")
        .iter()
        .filter(|(jid, _)| jid == &job_2_id)
        .map(|(_, sid)| sid.clone())
        .collect();
    assert_eq!(
        job_2_executed,
        vec!["C".to_owned()],
        "worker must execute only cache-miss shard C and resolve A/B from action cache"
    );

    // sub_2 must be able to decrypt cached A/B artifacts (from sub_1's Job 1) and fresh C artifacts.
    let out_2 = h.temp_dir.join("out-job2");
    download_and_verify_artifacts_with_keys(
        &sub_2_hub,
        &h.account_id,
        &status_2,
        &job_2_key,
        &out_2,
        Some((&sub_2_id, &sub_2_keys, h.peer_keys.as_ref())),
    )
    .await
    .expect("sub_2 decrypt cached + fresh artifacts");
    assert_eq!(std::fs::read(out_2.join("A/a.txt")).expect("A"), b"from-a");
    assert_eq!(
        std::fs::read(out_2.join("B/b.txt")).expect("B"),
        b"from-a->b"
    );
    assert_eq!(
        std::fs::read(out_2.join("C/final/c.txt")).expect("C"),
        b"from-a->b->c"
    );

    // Job 3 submitted by sub_late (NOT included in Job 1's wrapped_keys) must miss action cache.
    let late_recipients = vec![
        (sub_late_id.clone(), sub_late_keys.public()),
        (node_id.clone(), node_keys.public()),
    ];
    let late_shards = vec![ShardSpec {
        shard_id: "A".into(),
        shard_index: 0,
        use_action_cache: true,
        ..ShardSpec::default()
    }];
    let late_cmds = HashMap::from([(
        "A".into(),
        EncryptedShardCommand {
            image: None,
            command: vec!["build-a".into()],
            env: Vec::new(),
            ..EncryptedShardCommand::default()
        },
    )]);
    let (job_3_id, _) = submit_e2e_job(
        &h.account_id,
        &sub_late_id,
        &sub_late_keys,
        &sub_late_hub,
        &late_recipients,
        JobKind::Single,
        FailurePolicy::FailFast,
        late_shards,
        Vec::new(),
        late_cmds,
        &workspace,
    )
    .await;
    let status_3 = wait_for_terminal_job(&sub_late_hub, &job_3_id, Duration::from_secs(15)).await;
    assert_eq!(status_3.state, JobState::Completed);
    assert!(
        !status_3.shards[0].cache_hit,
        "uncovered submitter device must miss action cache instead of receiving undecryptable keys"
    );

    // GET /v1/jobs returns jobs ordered by created_at DESC with accurate shard counts and limit support.
    let jobs_all = sub_1_hub.list_jobs(Some(10)).await.expect("list all jobs");
    assert_eq!(jobs_all.jobs.len(), 3);
    assert_eq!(jobs_all.jobs[0].job_id, job_3_id);
    assert_eq!(jobs_all.jobs[1].job_id, job_2_id);
    assert_eq!(jobs_all.jobs[1].shard_count, 3);
    assert_eq!(jobs_all.jobs[1].completed_shards, 3);
    assert_eq!(jobs_all.jobs[2].job_id, job_1_id);
    assert_eq!(jobs_all.jobs[2].shard_count, 2);

    let jobs_one = sub_1_hub.list_jobs(Some(1)).await.expect("list 1 job");
    assert_eq!(jobs_one.jobs.len(), 1);
    assert_eq!(jobs_one.jobs[0].job_id, job_3_id);

    h.shutdown().await;
}
