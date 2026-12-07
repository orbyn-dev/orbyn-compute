//! End-to-end integration tests wiring `compute-hub` (Postgres 17 + Axum HTTP/WS),
//! `compute-node` (`WorkerRuntime`, `FakeRunner`, `ContainerRunner`), `compute-crypto`,
//! and `compute-core` together.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use compute_contracts::{
    DeviceRole, JobKind, JobPriority, JobSpec, JobState, MerkleManifest, NodeBudget, NodeCeiling,
    NodePolicyFile, NodeStatus, POLICY_SCHEMA_VERSION, PolitenessMode, SandboxKind,
    ShardConstraints, ShardSpec,
};
use compute_crypto::{DeviceKeys, ManifestInputFile, SealedPayload, verify_file_chunks};
use compute_hub::{DeviceState, HubConfig, HubState, MockSessionVerifier, VerifiedSession};
use compute_node::cache::CasStore;
use compute_node::client::{CasTransport, HubHttpClient, StoredDeviceIdentity};
use compute_node::policy::PolicyManager;
use compute_node::runner::{ContainerRunner, FakeRunPlan, FakeRunner, SandboxRunner};
use compute_node::worker::{
    EncryptedShardCommand, StaticPeerResolver, WorkerConfig, WorkerRuntime, decrypt_all_job_logs,
    download_and_verify_artifacts, prepare_and_upload_job,
};
use sqlx::PgPool;
use tokio::net::TcpListener;
use tokio::sync::watch;
use uuid::Uuid;

const GIB: u64 = 1024 * 1024 * 1024;

struct TestHarness {
    account_id: String,
    submitter_id: String,
    node_a_id: String,
    node_b_id: String,
    submitter_keys: DeviceKeys,
    node_a_keys: DeviceKeys,
    node_b_keys: DeviceKeys,
    hub_url: String,
    hub_client: HubHttpClient,
    node_a_runner: Arc<FakeRunner>,
    shutdown_tx: watch::Sender<bool>,
    temp_dir: PathBuf,
    tasks: Vec<tokio::task::JoinHandle<()>>,
}

impl TestHarness {
    async fn shutdown(self) {
        let _ = self.shutdown_tx.send(true);
        for task in self.tasks {
            let _ = tokio::time::timeout(Duration::from_secs(3), task).await;
        }
        let _ = std::fs::remove_dir_all(&self.temp_dir);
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
        email: "e2e@orbyn.dev".to_owned(),
        engine_url: "http://127.0.0.1:8082".to_owned(),
        hub_url: hub_url.to_owned(),
        session_token: token.to_owned(),
        device_keys_b64: B64.encode(keys.to_bytes().as_slice()),
    }
}

fn make_node_policy(data_dir: &Path, role: DeviceRole, share: bool) -> NodePolicyFile {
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
        ..NodeCeiling::default()
    };
    let budget = NodeBudget {
        sharing_enabled: share && role.can_share(),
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
        ..NodeBudget::default()
    };
    NodePolicyFile {
        schema_version: POLICY_SCHEMA_VERSION,
        role,
        ceiling,
        active_budget: budget,
        sharing_enabled: share && role.can_share(),
        data_dir: data_dir.to_string_lossy().into_owned(),
        node_name: None,
        ..NodePolicyFile::default()
    }
}

async fn setup_harness(node_b_runner: Arc<dyn SandboxRunner>) -> TestHarness {
    let database_url = std::env::var("DATABASE_URL")
        .expect("DATABASE_URL must be set to run ignored e2e_mvp integration tests");

    let run_id = Uuid::new_v4().simple().to_string();
    let temp_dir = std::env::temp_dir().join(format!("orbyn-e2e-{run_id}"));
    let hub_cas_dir = temp_dir.join("hub-cas");
    std::fs::create_dir_all(&hub_cas_dir).expect("create hub cas dir");

    let config = HubConfig {
        database_url,
        database_pool_size: 8,
        bind: "127.0.0.1:0".parse().expect("bind addr"),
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
        sweep_interval_ms: 150,
        ws_ping_secs: 30,
        ws_idle_secs: 90,
        session_recheck_secs: 30,
        max_queued_jobs: 64,
        web_dist_dir: None,
    };

    let pool: PgPool = compute_hub::connect_pool(&config)
        .await
        .expect("connect to Postgres");
    compute_hub::migrate(&pool).await.expect("run migrations");

    let account_id = format!("acct_{run_id}");
    let submitter_id = format!("dev_sub_{run_id}");
    let node_a_id = format!("dev_a_{run_id}");
    let node_b_id = format!("dev_b_{run_id}");

    let submitter_keys = DeviceKeys::generate().expect("submitter keys");
    let node_a_keys = DeviceKeys::generate().expect("node a keys");
    let node_b_keys = DeviceKeys::generate().expect("node b keys");

    let verifier = Arc::new(MockSessionVerifier::new());
    verifier.insert(
        format!("tok-sub-{run_id}"),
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
        format!("tok-a-{run_id}"),
        VerifiedSession {
            account_id: account_id.clone(),
            device_id: node_a_id.clone(),
            device_state: DeviceState::Trusted,
            app: Some("compute".to_owned()),
            signing_key: node_a_keys.public().signing,
            agreement_key: node_a_keys.public().agreement,
        },
    );
    verifier.insert(
        format!("tok-b-{run_id}"),
        VerifiedSession {
            account_id: account_id.clone(),
            device_id: node_b_id.clone(),
            device_state: DeviceState::Trusted,
            app: Some("compute".to_owned()),
            signing_key: node_b_keys.public().signing,
            agreement_key: node_b_keys.public().agreement,
        },
    );

    let state = HubState::new(config, pool, verifier);
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind hub");
    let addr = listener.local_addr().expect("local addr");
    let hub_url = format!("http://{addr}");
    let app = compute_hub::router(state.clone());

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let mut tasks = Vec::new();

    let mut srv_rx = shutdown_rx.clone();
    tasks.push(tokio::spawn(async move {
        let _ = axum::serve(listener, app)
            .with_graceful_shutdown(async move {
                let _ = srv_rx.wait_for(|done| *done).await;
            })
            .await;
    }));

    let bg_rx = shutdown_rx.clone();
    tasks.push(tokio::spawn(compute_hub::scheduler::run_background(
        state, bg_rx,
    )));

    // Node A: role=client (must never accept/receive compute leases)
    let node_a_dir = temp_dir.join("node-a");
    let node_a_policy = PolicyManager::from_policy(
        node_a_dir.join("node-policy.toml"),
        make_node_policy(&node_a_dir, DeviceRole::Client, false),
    )
    .expect("node a policy");
    let node_a_cas = CasStore::open(&node_a_dir).expect("node a cas");
    let node_a_id_obj = make_identity(
        &account_id,
        &node_a_id,
        "client-laptop",
        &hub_url,
        &format!("tok-a-{run_id}"),
        &node_a_keys,
    );
    let node_a_hub = Arc::new(
        HubHttpClient::new(&hub_url, &node_a_id_obj.session_token).expect("node a hub client"),
    );
    let node_a_runner = Arc::new(FakeRunner::new(FakeRunPlan::default()));
    let worker_cfg = WorkerConfig {
        heartbeat_interval: Duration::from_secs(2),
        docker_available: true,
        ..WorkerConfig::default()
    };
    let peer_keys = Arc::new(StaticPeerResolver::from_public_keys([
        (submitter_id.clone(), submitter_keys.public()),
        (node_a_id.clone(), node_a_keys.public()),
        (node_b_id.clone(), node_b_keys.public()),
    ]));
    let runtime_a = WorkerRuntime::new(
        node_a_id_obj,
        node_a_policy,
        node_a_cas,
        node_a_hub,
        peer_keys.clone(),
        node_a_runner.clone(),
        worker_cfg.clone(),
        node_a_dir.join("work"),
    );
    let rx_a = shutdown_rx.clone();
    tasks.push(tokio::spawn(async move {
        let _ = runtime_a.run_forever(rx_a).await;
    }));

    // Node B: role=node (sharing_enabled=true)
    let node_b_dir = temp_dir.join("node-b");
    let node_b_policy = PolicyManager::from_policy(
        node_b_dir.join("node-policy.toml"),
        make_node_policy(&node_b_dir, DeviceRole::Node, true),
    )
    .expect("node b policy");
    let node_b_cas = CasStore::open(&node_b_dir).expect("node b cas");
    let node_b_id_obj = make_identity(
        &account_id,
        &node_b_id,
        "linux-worker",
        &hub_url,
        &format!("tok-b-{run_id}"),
        &node_b_keys,
    );
    let node_b_hub = Arc::new(
        HubHttpClient::new(&hub_url, &node_b_id_obj.session_token).expect("node b hub client"),
    );
    let runtime_b = WorkerRuntime::new(
        node_b_id_obj,
        node_b_policy,
        node_b_cas,
        node_b_hub,
        peer_keys,
        node_b_runner,
        worker_cfg,
        node_b_dir.join("work"),
    );
    let rx_b = shutdown_rx;
    tasks.push(tokio::spawn(async move {
        let _ = runtime_b.run_forever(rx_b).await;
    }));

    let hub_client =
        HubHttpClient::new(&hub_url, format!("tok-sub-{run_id}")).expect("submitter hub client");

    // Wait until both nodes have completed WS challenge/proof registration on Hub.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    loop {
        if let Ok(list) = hub_client.list_nodes().await {
            let a_ok = list
                .nodes
                .iter()
                .any(|n| n.device_id == node_a_id && n.status == NodeStatus::Paused);
            let b_ok = list
                .nodes
                .iter()
                .any(|n| n.device_id == node_b_id && n.status == NodeStatus::Ready);
            if a_ok && b_ok {
                break;
            }
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for Node A & Node B to connect to Hub"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    TestHarness {
        account_id,
        submitter_id,
        node_a_id,
        node_b_id,
        submitter_keys,
        node_a_keys,
        node_b_keys,
        hub_url,
        hub_client,
        node_a_runner,
        shutdown_tx,
        temp_dir,
        tasks,
    }
}

async fn decrypt_and_verify_outputs(
    hub: &HubHttpClient,
    job_key: &compute_crypto::JobKey,
    account_id: &str,
    job_id: &str,
    output_digest: &compute_contracts::CasDigest,
) -> HashMap<String, Vec<u8>> {
    let sealed_manifest_bytes = hub
        .get_chunk(&output_digest.blake3_hex)
        .await
        .expect("fetch sealed output manifest");
    let sealed_manifest =
        SealedPayload::from_bytes(&sealed_manifest_bytes).expect("parse sealed manifest");
    let manifest: MerkleManifest = job_key
        .open_manifest(
            account_id,
            job_id,
            &output_digest.blake3_hex,
            &sealed_manifest,
        )
        .expect("open output manifest");

    let mut out = HashMap::new();
    for entry in &manifest.entries {
        let mut chunk_bufs = Vec::with_capacity(entry.chunks.len());
        for c in &entry.chunks {
            let sealed_chunk_bytes = hub.get_chunk(&c.blake3_hex).await.expect("get chunk");
            let sealed_chunk = SealedPayload::from_bytes(&sealed_chunk_bytes).expect("parse chunk");
            let plain = job_key
                .open_chunk(account_id, job_id, &c.blake3_hex, &sealed_chunk)
                .expect("open chunk");
            chunk_bufs.push(plain);
        }
        let refs: Vec<&[u8]> = chunk_bufs.iter().map(Vec::as_slice).collect();
        verify_file_chunks(entry, &refs).expect("verify output file chunks");
        let mut combined = Vec::new();
        for buf in chunk_bufs {
            combined.extend_from_slice(&buf);
        }
        out.insert(entry.path.clone(), combined);
    }
    out
}

#[tokio::test]
#[ignore = "needs DATABASE_URL"]
async fn e2e_client_submits_encrypted_job_and_node_completes_with_sealed_logs_and_artifacts() {
    let fake_runner = Arc::new(FakeRunner::new(FakeRunPlan {
        stdout_lines: vec!["fake-stdout:hello encrypted world\n".into()],
        stderr_lines: vec![],
        write_outputs: vec![("out/result.txt".into(), b"artifact-ok-42\n".to_vec())],
        delay: Duration::from_millis(20),
        ..FakeRunPlan::default()
    }));
    let harness = setup_harness(fake_runner.clone()).await;

    let job_id = format!("job_{}", Uuid::now_v7().simple());
    let job = JobSpec {
        job_id: job_id.clone(),
        account_id: harness.account_id.clone(),
        submitter_device_id: harness.submitter_id.clone(),
        kind: JobKind::Single,
        priority: JobPriority::Interactive,
        queue_timeout_secs: 30,
        shards: vec![ShardSpec {
            shard_id: "shard-0".into(),
            shard_index: 0,
            estimated_ms: 500,
            constraints: ShardConstraints {
                sandbox: SandboxKind::Container,
                ..ShardConstraints::default()
            },
            ..ShardSpec::default()
        }],
        ..JobSpec::default()
    };

    let cmds = HashMap::from([(
        "shard-0".to_owned(),
        EncryptedShardCommand {
            image: Some("alpine:3.20".into()),
            command: vec!["echo".into(), "secret-command".into()],
            env: vec![("SECRET_ENV".into(), "top-secret".into())],
            ..EncryptedShardCommand::default()
        },
    )]);
    let files = [ManifestInputFile {
        path: "src/hello.txt",
        executable: false,
        data: b"hello encrypted world\n",
    }];

    // Include Node A in wrapped_key_recipients to verify scheduler still never leases to role=Client.
    let recipients = [
        (
            harness.submitter_id.clone(),
            harness.submitter_keys.public(),
        ),
        (harness.node_a_id.clone(), harness.node_a_keys.public()),
        (harness.node_b_id.clone(), harness.node_b_keys.public()),
    ];
    let (submit_req, job_key) = prepare_and_upload_job(
        &job,
        &harness.submitter_keys,
        &recipients,
        &files,
        &cmds,
        &harness.hub_client,
    )
    .await
    .expect("prepare and upload");

    let submitted = harness
        .hub_client
        .submit_job(&submit_req)
        .await
        .expect("submit job");
    assert_eq!(submitted.job_id, job_id);

    let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
    let final_status = loop {
        let st = harness.hub_client.get_job(&job_id).await.expect("get job");
        if st.state == JobState::Completed {
            break st;
        }
        assert_ne!(
            st.state,
            JobState::Failed,
            "job unexpectedly failed: {st:?}"
        );
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for job completion at {}",
            harness.hub_url
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    };

    let shard_view = &final_status.shards[0];
    assert_eq!(
        shard_view.assigned_device_id.as_deref(),
        Some(harness.node_b_id.as_str())
    );
    assert!(
        harness
            .node_a_runner
            .observed_requests
            .lock()
            .expect("lock")
            .is_empty(),
        "role=client Node A must never execute shards"
    );

    // Decrypt sealed log frames.
    let logs = harness
        .hub_client
        .get_logs(&job_id, None)
        .await
        .expect("get logs");
    assert!(!logs.frames.is_empty(), "expected sealed log frames");
    let mut decoded_logs = String::new();
    for frame in &logs.frames {
        let raw = B64.decode(&frame.sealed_frame_b64).expect("decode b64");
        let sealed = SealedPayload::from_bytes(&raw).expect("parse sealed log");
        let plain = job_key
            .open_log_frame(&job_id, &frame.shard_id, frame.lease_id, frame.seq, &sealed)
            .expect("open log frame");
        decoded_logs.push_str(&String::from_utf8(plain).expect("utf8 log"));
    }
    assert!(decoded_logs.contains("fake-stdout:hello encrypted world"));

    // Decrypt and verify output artifacts.
    let output_digest = shard_view
        .output_digest
        .as_ref()
        .expect("shard output_digest");
    let artifacts = decrypt_and_verify_outputs(
        &harness.hub_client,
        &job_key,
        &harness.account_id,
        &job_id,
        output_digest,
    )
    .await;
    assert_eq!(
        artifacts.get("out/result.txt").map(Vec::as_slice),
        Some(b"artifact-ok-42\n".as_slice())
    );
    // Input file staged in workspace is also verified via BLAKE3 Merkle tree.
    assert_eq!(
        artifacts.get("src/hello.txt").map(Vec::as_slice),
        Some(b"hello encrypted world\n".as_slice())
    );

    harness.shutdown().await;
}

#[tokio::test]
#[ignore = "needs DATABASE_URL"]
async fn e2e_real_docker_container_executes_sealed_workspace_and_returns_artifacts() {
    let container_runner = Arc::new(ContainerRunner::default());
    let harness = setup_harness(container_runner).await;

    let job_id = format!("job_{}", Uuid::now_v7().simple());
    let job = JobSpec {
        job_id: job_id.clone(),
        account_id: harness.account_id.clone(),
        submitter_device_id: harness.submitter_id.clone(),
        kind: JobKind::Single,
        priority: JobPriority::Interactive,
        queue_timeout_secs: 30,
        shards: vec![ShardSpec {
            shard_id: "shard-0".into(),
            shard_index: 0,
            estimated_ms: 2_000,
            constraints: ShardConstraints {
                sandbox: SandboxKind::Container,
                ..ShardConstraints::default()
            },
            ..ShardSpec::default()
        }],
        ..JobSpec::default()
    };

    let cmds = HashMap::from([(
        "shard-0".to_owned(),
        EncryptedShardCommand {
            image: Some("alpine:3.20".into()),
            command: vec![
                "sh".into(),
                "-c".into(),
                "cat input.txt && echo '' && echo container-ok && cp input.txt output.txt && printf ':verified' >> output.txt".into(),
            ],
            env: vec![],
            ..EncryptedShardCommand::default()
        },
    )]);
    let files = [ManifestInputFile {
        path: "input.txt",
        executable: false,
        data: b"orbyn-docker-e2e",
    }];
    let recipients = [
        (
            harness.submitter_id.clone(),
            harness.submitter_keys.public(),
        ),
        (harness.node_b_id.clone(), harness.node_b_keys.public()),
    ];

    let (submit_req, job_key) = prepare_and_upload_job(
        &job,
        &harness.submitter_keys,
        &recipients,
        &files,
        &cmds,
        &harness.hub_client,
    )
    .await
    .expect("prepare and upload");

    harness
        .hub_client
        .submit_job(&submit_req)
        .await
        .expect("submit docker job");

    let deadline = tokio::time::Instant::now() + Duration::from_secs(45);
    let final_status = loop {
        let st = harness.hub_client.get_job(&job_id).await.expect("get job");
        if st.state == JobState::Completed {
            break st;
        }
        assert_ne!(
            st.state,
            JobState::Failed,
            "docker job unexpectedly failed: {st:?}"
        );
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for Docker container job completion"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    };

    let shard_view = &final_status.shards[0];
    assert_eq!(
        shard_view.assigned_device_id.as_deref(),
        Some(harness.node_b_id.as_str())
    );
    assert_eq!(shard_view.exit_code, Some(0));

    let logs = harness
        .hub_client
        .get_logs(&job_id, None)
        .await
        .expect("get docker logs");
    let mut decoded_logs = String::new();
    for frame in &logs.frames {
        let raw = B64.decode(&frame.sealed_frame_b64).expect("decode b64");
        let sealed = SealedPayload::from_bytes(&raw).expect("parse sealed log");
        let plain = job_key
            .open_log_frame(&job_id, &frame.shard_id, frame.lease_id, frame.seq, &sealed)
            .expect("open log frame");
        decoded_logs.push_str(&String::from_utf8(plain).expect("utf8 log"));
    }
    assert!(
        decoded_logs.contains("orbyn-docker-e2e"),
        "expected input contents in logs: {decoded_logs:?}"
    );
    assert!(
        decoded_logs.contains("container-ok"),
        "expected container-ok in logs: {decoded_logs:?}"
    );

    let output_digest = shard_view
        .output_digest
        .as_ref()
        .expect("docker shard output_digest");
    let artifacts = decrypt_and_verify_outputs(
        &harness.hub_client,
        &job_key,
        &harness.account_id,
        &job_id,
        output_digest,
    )
    .await;
    assert_eq!(
        artifacts.get("output.txt").map(Vec::as_slice),
        Some(b"orbyn-docker-e2e:verified".as_slice())
    );

    // Verify CLI log decryption and artifact download helpers end-to-end against real Hub.
    let (cli_logs, _, _) = decrypt_all_job_logs(&harness.hub_client, &job_id, &job_key, None)
        .await
        .expect("decrypt_all_job_logs");
    let joined_logs: String = cli_logs.iter().map(|l| l.text.as_str()).collect();
    assert!(joined_logs.contains("container-ok"));

    let out_dir = harness.temp_dir.join("downloaded-artifacts");
    let downloaded = download_and_verify_artifacts(
        &harness.hub_client,
        &harness.account_id,
        &final_status,
        &job_key,
        &out_dir,
    )
    .await
    .expect("download_and_verify_artifacts");
    assert_eq!(downloaded.len(), 1);
    assert_eq!(
        std::fs::read(out_dir.join("output.txt")).expect("read downloaded artifact"),
        b"orbyn-docker-e2e:verified"
    );

    harness.shutdown().await;
}
