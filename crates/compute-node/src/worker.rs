//! Outbound Hub WebSocket worker loop, self-fencing watchdog, and E2E shard execution.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use compute_contracts::{
    ActiveLeaseRef, CasDigest, DeviceRole, JobSpec, LeaseGrant, MerkleManifest, NodeClientMessage,
    NodeConnectProof, NodeControlAction, NodeServerMessage, ShardFailureKind, ShardSpec,
    ShardState, SubmitJobRequest, WrappedKeyEnvelope,
};
use compute_crypto::{
    CONTEXT_WRAP_V1, DeviceKeys, DevicePublic, JobKey, MAX_CHUNK_BYTES, ManifestInputFile,
    SealedPayload, build_merkle_manifest, sign_connect_proof, unwrap_job_key, verify_file_chunks,
    wrap_job_key,
};
use futures_util::{Sink, SinkExt, Stream, StreamExt};
use serde::{Deserialize, Serialize};
use tokio::sync::{mpsc, watch};
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use uuid::Uuid;

use crate::cache::CasStore;
use crate::client::{CasTransport, StoredDeviceIdentity, validate_ws_url};
use crate::error::NodeError;
use crate::platform::{clamp_budget_to_host, probe_capabilities};
use crate::policy::PolicyManager;
use crate::runner::{RunJobRequest, RunOutcome, SandboxRunner};

const DEFAULT_HEARTBEAT_SECS: u64 = 10;
const DEFAULT_WS_IDLE_TIMEOUT_SECS: u64 = 90;
const DEFAULT_SELF_FENCE_MARGIN_SECS: u64 = 5;
const DEFAULT_RECONNECT_MIN_SECS: u64 = 1;
const DEFAULT_RECONNECT_MAX_SECS: u64 = 60;
const DEFAULT_JOB_TIMEOUT_SECS: u64 = 1800;

/// E2E-encrypted execution command stored inside the job's sealed [`MerkleManifest`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EncryptedShardCommand {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image: Option<String>,
    pub command: Vec<String>,
    #[serde(default)]
    pub env: Vec<(String, String)>,
}

/// Metadata path prefix inside [`MerkleManifest`] reserved for E2E shard commands.
pub fn shard_command_manifest_path(shard_id: &str) -> String {
    format!(".orbyn/shards/{shard_id}.json")
}

/// Builds, encrypts, and uploads workspace + command chunks for a [`SubmitJobRequest`].
///
/// The Hub receives only `JobSpec`, per-recipient `WrappedKeyEnvelope`s, and sealed ciphertext.
pub async fn prepare_and_upload_job(
    job: &JobSpec,
    submitter_keys: &DeviceKeys,
    recipients: &[(String, DevicePublic)],
    workspace_files: &[ManifestInputFile<'_>],
    shard_commands: &HashMap<String, EncryptedShardCommand>,
    cas: &dyn CasTransport,
) -> Result<(SubmitJobRequest, JobKey, MerkleManifest), NodeError> {
    let mut encoded_cmds: Vec<(String, Vec<u8>)> = Vec::with_capacity(shard_commands.len());
    for (shard_id, cmd) in shard_commands {
        let bytes = serde_json::to_vec(cmd)?;
        encoded_cmds.push((shard_command_manifest_path(shard_id), bytes));
    }

    let mut all_files: Vec<ManifestInputFile<'_>> = workspace_files.to_vec();
    for (path, bytes) in &encoded_cmds {
        all_files.push(ManifestInputFile {
            path,
            executable: false,
            data: bytes,
        });
    }

    let (manifest, plain_chunks) = build_merkle_manifest(&all_files, MAX_CHUNK_BYTES)?;
    let job_key = JobKey::generate()?;

    let mut job_with_manifest = job.clone();
    job_with_manifest.manifest_digest = Some(CasDigest {
        blake3_hex: manifest.root_blake3_hex.clone(),
        size_bytes: manifest.total_bytes,
    });
    job_with_manifest.wrapped_key_recipients =
        recipients.iter().map(|(id, _)| id.clone()).collect();

    let sender_signing_b64 = B64.encode(submitter_keys.public().signing);
    let mut wrapped_keys = Vec::with_capacity(recipients.len());
    for (device_id, recipient_pub) in recipients {
        let wrapped = wrap_job_key(
            submitter_keys,
            recipient_pub,
            CONTEXT_WRAP_V1,
            job_with_manifest.job_id.as_bytes(),
            &job_key,
        )?;
        wrapped_keys.push(WrappedKeyEnvelope {
            device_id: device_id.clone(),
            ephemeral_public: B64.encode(wrapped.ephemeral),
            ciphertext: B64.encode(wrapped.sealed.to_bytes()),
            sender_signing_key: sender_signing_b64.clone(),
            signature: B64.encode(wrapped.signature),
        });
    }

    if !plain_chunks.is_empty() {
        let candidate_hashes: Vec<String> = plain_chunks
            .iter()
            .map(|c| c.digest.blake3_hex.clone())
            .collect();
        let missing: HashSet<String> = cas
            .missing_chunks(candidate_hashes)
            .await?
            .into_iter()
            .collect();
        for chunk in plain_chunks {
            if missing.contains(&chunk.digest.blake3_hex) {
                let sealed = job_key.seal_chunk(
                    &job_with_manifest.account_id,
                    &job_with_manifest.job_id,
                    &chunk.data,
                )?;
                cas.put_chunk(&chunk.digest.blake3_hex, sealed.payload.to_bytes())
                    .await?;
            }
        }
    }

    let sealed_manifest = job_key.seal_manifest(
        &job_with_manifest.account_id,
        &job_with_manifest.job_id,
        &manifest,
    )?;

    Ok((
        SubmitJobRequest {
            job: job_with_manifest,
            wrapped_keys,
            sealed_manifest: B64.encode(sealed_manifest.to_bytes()),
        },
        job_key,
        manifest,
    ))
}

/// Configuration timers for the worker WebSocket loop and self-fencing watchdog.
#[derive(Clone, Debug)]
pub struct WorkerConfig {
    pub heartbeat_interval: Duration,
    pub ws_idle_timeout: Duration,
    pub self_fence_margin: Duration,
    pub reconnect_min: Duration,
    pub reconnect_max: Duration,
    pub docker_available: bool,
}

impl Default for WorkerConfig {
    fn default() -> Self {
        Self {
            heartbeat_interval: Duration::from_secs(DEFAULT_HEARTBEAT_SECS),
            ws_idle_timeout: Duration::from_secs(DEFAULT_WS_IDLE_TIMEOUT_SECS),
            self_fence_margin: Duration::from_secs(DEFAULT_SELF_FENCE_MARGIN_SECS),
            reconnect_min: Duration::from_secs(DEFAULT_RECONNECT_MIN_SECS),
            reconnect_max: Duration::from_secs(DEFAULT_RECONNECT_MAX_SECS),
            docker_available: false,
        }
    }
}

#[derive(Clone)]
struct RunningLeaseHandle {
    lease_ref: ActiveLeaseRef,
    deadline_tx: watch::Sender<u64>,
    cancel_tx: watch::Sender<bool>,
}

/// Long-lived worker daemon coordinating WebSocket sessions, self-fencing, and E2E shard runs.
#[derive(Clone)]
pub struct WorkerRuntime {
    pub identity: StoredDeviceIdentity,
    pub policy: PolicyManager,
    pub cache: CasStore,
    pub cas_transport: Arc<dyn CasTransport>,
    pub runner: Arc<dyn SandboxRunner>,
    pub config: WorkerConfig,
    pub workspace_root: PathBuf,
    active_leases: Arc<Mutex<HashMap<(String, u64), RunningLeaseHandle>>>,
}

impl WorkerRuntime {
    pub fn new(
        identity: StoredDeviceIdentity,
        policy: PolicyManager,
        cache: CasStore,
        cas_transport: Arc<dyn CasTransport>,
        runner: Arc<dyn SandboxRunner>,
        config: WorkerConfig,
        workspace_root: PathBuf,
    ) -> Self {
        Self {
            identity,
            policy,
            cache,
            cas_transport,
            runner,
            config,
            workspace_root,
            active_leases: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    /// Runs the outbound WebSocket connection loop with jittered exponential backoff (`1s..60s`)
    /// until `shutdown` signals `true`.
    pub async fn run_forever(&self, mut shutdown: watch::Receiver<bool>) -> Result<(), NodeError> {
        let ws_url = validate_ws_url(&self.identity.hub_url, "/v1/nodes/ws")?;
        let mut attempt: u32 = 0;

        loop {
            if *shutdown.borrow() {
                return Ok(());
            }

            let mut req = ws_url
                .as_str()
                .into_client_request()
                .map_err(|e| NodeError::Transport(e.to_string()))?;
            let auth_header = format!("Bearer {}", self.identity.session_token)
                .parse()
                .map_err(|_| NodeError::Auth("invalid session token characters".into()))?;
            req.headers_mut().insert("Authorization", auth_header);

            match tokio_tungstenite::connect_async(req).await {
                Ok((ws_stream, _)) => {
                    attempt = 0;
                    if let Err(err) = self.run_ws_stream(ws_stream, shutdown.clone()).await {
                        tracing::warn!(error = %err, "worker WebSocket session ended");
                    }
                }
                Err(err) => {
                    tracing::warn!(error = %err, attempt, "failed to connect to Compute Hub WS");
                }
            }

            if *shutdown.borrow() {
                return Ok(());
            }

            let delay = jittered_backoff(
                self.config.reconnect_min,
                self.config.reconnect_max,
                attempt,
            );
            attempt = attempt.saturating_add(1);
            tokio::select! {
                _ = tokio::time::sleep(delay) => {}
                _ = shutdown.changed() => {
                    if *shutdown.borrow() {
                        return Ok(());
                    }
                }
            }
        }
    }

    /// Drives one authenticated WebSocket session over any `Stream + Sink` of tungstenite [`Message`]s.
    pub async fn run_ws_stream<S, E>(
        &self,
        mut stream: S,
        mut shutdown: watch::Receiver<bool>,
    ) -> Result<(), NodeError>
    where
        S: Stream<Item = Result<Message, E>> + Sink<Message, Error = E> + Unpin + Send,
        E: std::fmt::Display + Send,
    {
        // 1. Expect Challenge from Hub.
        let challenge = match tokio::time::timeout(self.config.ws_idle_timeout, stream.next()).await
        {
            Ok(Some(Ok(Message::Text(txt)))) => {
                match serde_json::from_str::<NodeServerMessage>(&txt)? {
                    NodeServerMessage::Challenge { challenge } => challenge,
                    other => {
                        return Err(NodeError::Auth(format!(
                            "expected Challenge message, got {other:?}"
                        )));
                    }
                }
            }
            Ok(Some(Ok(_))) => {
                return Err(NodeError::Auth("expected text Challenge frame".into()));
            }
            Ok(Some(Err(e))) => return Err(NodeError::Transport(e.to_string())),
            Ok(None) => {
                return Err(NodeError::Transport(
                    "WebSocket closed before Challenge".into(),
                ));
            }
            Err(_) => {
                return Err(NodeError::Transport(
                    "timed out waiting for Challenge".into(),
                ));
            }
        };

        // 2. Sign Challenge with Ed25519 under `orbyn/compute-connect/v1`.
        let nonce_vec = B64
            .decode(&challenge.nonce_b64)
            .map_err(|_| NodeError::Auth("invalid challenge nonce base64".into()))?;
        let nonce: [u8; 32] = nonce_vec
            .as_slice()
            .try_into()
            .map_err(|_| NodeError::Auth("challenge nonce must be 32 bytes".into()))?;
        let signed_at_unix = now_unix_secs();
        let keys = self.identity.decode_keys()?;
        let sig = sign_connect_proof(
            &keys,
            &self.identity.account_id,
            &self.identity.device_id,
            &nonce,
            signed_at_unix,
        )?;

        let snap = self.policy.snapshot().await;
        let disk_pressure = self.cache.disk_pressure(snap.ceiling.min_free_disk_bytes);
        let caps = probe_capabilities(
            self.config.docker_available,
            self.cache.warm_digests(),
            disk_pressure,
        );
        let budget = clamp_budget_to_host(&snap.active_budget, &caps);
        let active_leases = self.active_lease_refs()?;

        let auth_msg = NodeClientMessage::Authenticate {
            proof: NodeConnectProof {
                account_id: self.identity.account_id.clone(),
                device_id: self.identity.device_id.clone(),
                nonce_b64: challenge.nonce_b64,
                signed_at_unix,
                signature_b64: B64.encode(sig),
                bearer_token: None,
                role: snap.role,
                capabilities: caps,
                active_budget: budget,
                active_leases,
            },
        };
        send_ws_json(&mut stream, &auth_msg).await?;

        // 3. Expect Authenticated confirmation.
        match tokio::time::timeout(self.config.ws_idle_timeout, stream.next()).await {
            Ok(Some(Ok(Message::Text(txt)))) => {
                match serde_json::from_str::<NodeServerMessage>(&txt)? {
                    NodeServerMessage::Authenticated { .. } => {}
                    NodeServerMessage::Error { error } => {
                        return Err(NodeError::Server {
                            status: 401,
                            code: error.code,
                            message: error.message,
                        });
                    }
                    other => {
                        return Err(NodeError::Auth(format!(
                            "expected Authenticated message, got {other:?}"
                        )));
                    }
                }
            }
            Ok(Some(Err(e))) => return Err(NodeError::Transport(e.to_string())),
            Ok(_) => return Err(NodeError::Transport("closed before Authenticated".into())),
            Err(_) => {
                return Err(NodeError::Transport(
                    "timed out waiting for Authenticated".into(),
                ));
            }
        }

        // 4. Steady-state bidirectional loop.
        let (out_tx, mut out_rx) = mpsc::channel::<NodeClientMessage>(128);
        let mut hb_tick = tokio::time::interval(self.config.heartbeat_interval);
        hb_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut last_rx = tokio::time::Instant::now();

        loop {
            if *shutdown.borrow() {
                self.cancel_all_leases();
                let _ = stream.close().await;
                return Ok(());
            }

            let idle_sleep = tokio::time::sleep_until(last_rx + self.config.ws_idle_timeout);
            tokio::pin!(idle_sleep);

            tokio::select! {
                _ = &mut idle_sleep => {
                    return Err(NodeError::Transport("WebSocket idle timeout (90s)".into()));
                }
                _ = shutdown.changed() => {
                    if *shutdown.borrow() {
                        self.cancel_all_leases();
                        let _ = stream.close().await;
                        return Ok(());
                    }
                }
                _ = hb_tick.tick() => {
                    let snap = self.policy.snapshot().await;
                    let disk_pressure = self.cache.disk_pressure(snap.ceiling.min_free_disk_bytes);
                    let caps = probe_capabilities(
                        self.config.docker_available,
                        self.cache.warm_digests(),
                        disk_pressure,
                    );
                    let budget = clamp_budget_to_host(&snap.active_budget, &caps);
                    let active_leases = self.active_lease_refs()?;
                    send_ws_json(&mut stream, &NodeClientMessage::Heartbeat {
                        capabilities: caps,
                        active_budget: budget,
                        active_leases,
                    }).await?;
                }
                Some(msg) = out_rx.recv() => {
                    send_ws_json(&mut stream, &msg).await?;
                }
                incoming = stream.next() => {
                    last_rx = tokio::time::Instant::now();
                    match incoming {
                        Some(Ok(Message::Text(txt))) => {
                            let server_msg: NodeServerMessage = serde_json::from_str(&txt)?;
                            self.handle_server_message(server_msg, &out_tx).await?;
                        }
                        Some(Ok(Message::Ping(payload))) => {
                            stream.send(Message::Pong(payload)).await
                                .map_err(|e| NodeError::Transport(e.to_string()))?;
                        }
                        Some(Ok(Message::Close(_))) | None => {
                            return Ok(());
                        }
                        Some(Ok(_)) => {}
                        Some(Err(e)) => return Err(NodeError::Transport(e.to_string())),
                    }
                }
            }
        }
    }

    async fn handle_server_message(
        &self,
        msg: NodeServerMessage,
        out_tx: &mpsc::Sender<NodeClientMessage>,
    ) -> Result<(), NodeError> {
        match msg {
            NodeServerMessage::Ping { ts_unix_ms } => {
                let _ = out_tx.send(NodeClientMessage::Pong { ts_unix_ms }).await;
            }
            NodeServerMessage::BudgetUpdate { budget } => {
                // Strictly clamped against local hard ceiling & DeviceRole.
                let _ = self.policy.apply_budget_update(&budget).await;
            }
            NodeServerMessage::Control { action } => match action {
                NodeControlAction::Pause => {
                    self.cancel_all_leases();
                    let _ = self.policy.set_sharing(false).await;
                }
                NodeControlAction::Drain => {
                    let _ = self.policy.set_sharing(false).await;
                }
                NodeControlAction::Resume => {
                    let snap = self.policy.snapshot().await;
                    if snap.role.can_share() {
                        let _ = self.policy.set_sharing(true).await;
                    }
                }
            },
            NodeServerMessage::LeaseRenewAck {
                job_id: _,
                shard_id,
                lease_id,
                expires_at_unix_ms,
            } => {
                if let Ok(guard) = self.active_leases.lock()
                    && let Some(handle) = guard.get(&(shard_id, lease_id))
                {
                    let _ = handle.deadline_tx.send(expires_at_unix_ms);
                }
            }
            NodeServerMessage::LeaseRevoked {
                shard_id, lease_id, ..
            }
            | NodeServerMessage::CancelShard {
                shard_id, lease_id, ..
            } => {
                if let Ok(guard) = self.active_leases.lock()
                    && let Some(handle) = guard.get(&(shard_id, lease_id))
                {
                    let _ = handle.cancel_tx.send(true);
                }
            }
            NodeServerMessage::LeaseAssign {
                lease,
                job,
                shard,
                wrapped_key,
                sealed_manifest_b64,
            } => {
                let snap = self.policy.snapshot().await;
                if snap.role == DeviceRole::Client || !snap.sharing_enabled {
                    let _ = out_tx
                        .send(NodeClientMessage::ShardFailed {
                            job_id: lease.job_id,
                            shard_id: lease.shard_id,
                            lease_id: lease.lease_id,
                            failure_kind: ShardFailureKind::BadDigest,
                            exit_code: None,
                            message: Some(
                                "node role=client or sharing_enabled=false refuses compute leases"
                                    .into(),
                            ),
                        })
                        .await;
                    return Ok(());
                }
                if self.cache.disk_pressure(snap.ceiling.min_free_disk_bytes) {
                    let _ = out_tx
                        .send(NodeClientMessage::ShardFailed {
                            job_id: lease.job_id,
                            shard_id: lease.shard_id,
                            lease_id: lease.lease_id,
                            failure_kind: ShardFailureKind::ScratchBreach,
                            exit_code: None,
                            message: Some("node is under disk_pressure".into()),
                        })
                        .await;
                    return Ok(());
                }

                self.spawn_lease_task(
                    *lease,
                    *job,
                    *shard,
                    *wrapped_key,
                    sealed_manifest_b64,
                    out_tx.clone(),
                );
            }
            NodeServerMessage::Challenge { .. }
            | NodeServerMessage::Authenticated { .. }
            | NodeServerMessage::Error { .. } => {}
        }
        Ok(())
    }

    fn spawn_lease_task(
        &self,
        lease: LeaseGrant,
        job: JobSpec,
        shard: ShardSpec,
        wrapped_key: WrappedKeyEnvelope,
        sealed_manifest_b64: String,
        out_tx: mpsc::Sender<NodeClientMessage>,
    ) {
        let (deadline_tx, mut deadline_rx) = watch::channel(lease.expires_at_unix_ms);
        let (cancel_tx, cancel_rx) = watch::channel(false);
        let key = (lease.shard_id.clone(), lease.lease_id);
        let handle = RunningLeaseHandle {
            lease_ref: ActiveLeaseRef {
                job_id: lease.job_id.clone(),
                shard_id: lease.shard_id.clone(),
                lease_id: lease.lease_id,
            },
            deadline_tx,
            cancel_tx: cancel_tx.clone(),
        };
        if let Ok(mut guard) = self.active_leases.lock() {
            guard.insert(key.clone(), handle);
        }

        let self_fence_margin_ms =
            u64::try_from(self.config.self_fence_margin.as_millis()).unwrap_or(5000);
        let fence_cancel = cancel_tx;
        let fence_task = tokio::spawn(async move {
            loop {
                let expires_at = *deadline_rx.borrow();
                let fence_at = expires_at.saturating_sub(self_fence_margin_ms);
                let now = now_unix_ms();
                if now >= fence_at {
                    let _ = fence_cancel.send(true);
                    break;
                }
                let wait_ms = fence_at.saturating_sub(now);
                tokio::select! {
                    _ = tokio::time::sleep(Duration::from_millis(wait_ms)) => {
                        let current_fence = (*deadline_rx.borrow()).saturating_sub(self_fence_margin_ms);
                        if now_unix_ms() >= current_fence {
                            let _ = fence_cancel.send(true);
                            break;
                        }
                    }
                    res = deadline_rx.changed() => {
                        if res.is_err() {
                            break;
                        }
                    }
                }
            }
        });

        let runtime = self.clone();
        tokio::spawn(async move {
            let _ = out_tx
                .send(NodeClientMessage::LeaseAck {
                    job_id: lease.job_id.clone(),
                    shard_id: lease.shard_id.clone(),
                    lease_id: lease.lease_id,
                })
                .await;

            let started_at = std::time::Instant::now();
            let result = runtime
                .execute_leased_shard(
                    &lease,
                    &job,
                    &shard,
                    &wrapped_key,
                    &sealed_manifest_b64,
                    &out_tx,
                    cancel_rx.clone(),
                )
                .await;

            fence_task.abort();
            if let Ok(mut guard) = runtime.active_leases.lock() {
                guard.remove(&key);
            }

            let duration_ms = u64::try_from(started_at.elapsed().as_millis()).unwrap_or(u64::MAX);
            match result {
                Ok(LeaseExecutionOutcome::Completed(output_digest)) => {
                    if !*cancel_rx.borrow() {
                        let _ = out_tx
                            .send(NodeClientMessage::ShardCompleted {
                                job_id: lease.job_id,
                                shard_id: lease.shard_id,
                                lease_id: lease.lease_id,
                                output_digest,
                                duration_ms,
                            })
                            .await;
                    }
                }
                Ok(LeaseExecutionOutcome::Failed {
                    kind,
                    exit_code,
                    message,
                }) => {
                    if !*cancel_rx.borrow() {
                        let _ = out_tx
                            .send(NodeClientMessage::ShardFailed {
                                job_id: lease.job_id,
                                shard_id: lease.shard_id,
                                lease_id: lease.lease_id,
                                failure_kind: kind,
                                exit_code,
                                message: Some(message),
                            })
                            .await;
                    }
                }
                Ok(LeaseExecutionOutcome::Cancelled) => {
                    tracing::info!(
                        job_id = %lease.job_id,
                        shard_id = %lease.shard_id,
                        lease_id = lease.lease_id,
                        "shard execution cancelled or self-fenced; output discarded"
                    );
                }
                Err(err) => {
                    if !*cancel_rx.borrow() {
                        let kind = match &err {
                            NodeError::Cas(_) | NodeError::Crypto(_) => ShardFailureKind::BadDigest,
                            _ => ShardFailureKind::NonZeroExit,
                        };
                        let _ = out_tx
                            .send(NodeClientMessage::ShardFailed {
                                job_id: lease.job_id,
                                shard_id: lease.shard_id,
                                lease_id: lease.lease_id,
                                failure_kind: kind,
                                exit_code: None,
                                message: Some(err.to_string()),
                            })
                            .await;
                    }
                }
            }
        });
    }

    #[allow(clippy::too_many_arguments)]
    async fn execute_leased_shard(
        &self,
        lease: &LeaseGrant,
        job: &JobSpec,
        shard: &ShardSpec,
        wrapped_key: &WrappedKeyEnvelope,
        sealed_manifest_b64: &str,
        out_tx: &mpsc::Sender<NodeClientMessage>,
        cancel_rx: watch::Receiver<bool>,
    ) -> Result<LeaseExecutionOutcome, NodeError> {
        let _ = out_tx
            .send(NodeClientMessage::ShardProgress {
                job_id: lease.job_id.clone(),
                shard_id: lease.shard_id.clone(),
                lease_id: lease.lease_id,
                state: ShardState::Staging,
            })
            .await;

        let policy = self.policy.snapshot().await;
        if !shard
            .constraints
            .sandbox
            .is_permitted_by(policy.active_budget.sandbox)
        {
            return Ok(LeaseExecutionOutcome::Failed {
                kind: ShardFailureKind::BadDigest,
                exit_code: None,
                message: "shard sandbox exceeds node active budget".into(),
            });
        }
        if shard.constraints.network_bridge && !policy.active_budget.allow_bridge_network {
            return Ok(LeaseExecutionOutcome::Failed {
                kind: ShardFailureKind::BadDigest,
                exit_code: None,
                message: "shard bridge network not permitted by node ceiling".into(),
            });
        }

        // 1. Unwrap per-job key.
        let device_keys = self.identity.decode_keys()?;
        let job_key = unwrap_envelope(&device_keys, job, wrapped_key)?;

        // 2. Open and verify MerkleManifest.
        let manifest_digest = job
            .manifest_digest
            .as_ref()
            .ok_or_else(|| NodeError::InvalidInput("job missing manifest_digest".into()))?;
        let sealed_manifest_bytes = B64
            .decode(sealed_manifest_b64)
            .map_err(|_| NodeError::InvalidInput("invalid sealed_manifest_b64".into()))?;
        let sealed_manifest = SealedPayload::from_bytes(&sealed_manifest_bytes)?;
        let manifest = job_key.open_manifest(
            &job.account_id,
            &job.job_id,
            &manifest_digest.blake3_hex,
            &sealed_manifest,
        )?;

        // 3. Stage workspace in isolated directory and pin CAS chunks.
        let workspace_dir = self.workspace_root.join(format!(
            "{}-{}-{}",
            lease.job_id, lease.shard_id, lease.lease_id
        ));
        std::fs::create_dir_all(&workspace_dir).map_err(|source| NodeError::Io {
            context: "create shard workspace",
            source,
        })?;

        let mut pinned_hashes = Vec::new();
        let stage_res = self
            .stage_manifest(
                &job.account_id,
                &job.job_id,
                &shard.shard_id,
                &job_key,
                &manifest,
                &workspace_dir,
                policy.ceiling.max_storage_bytes,
                &mut pinned_hashes,
            )
            .await;

        let exec_cmd = match stage_res {
            Ok(cmd) => cmd,
            Err(err) => {
                for h in pinned_hashes {
                    let _ = self.cache.unpin(&h);
                }
                let _ = std::fs::remove_dir_all(&workspace_dir);
                return Err(err);
            }
        };

        let _ = out_tx
            .send(NodeClientMessage::ShardProgress {
                job_id: lease.job_id.clone(),
                shard_id: lease.shard_id.clone(),
                lease_id: lease.lease_id,
                state: ShardState::Running,
            })
            .await;

        // 4. Spawn runner and stream sealed logs.
        let (log_tx, mut log_rx) = mpsc::channel::<crate::runner::LogChunk>(64);
        let log_job_id = lease.job_id.clone();
        let log_shard_id = lease.shard_id.clone();
        let log_lease_id = lease.lease_id;
        let log_key = job_key.clone();
        let log_out_tx = out_tx.clone();
        let log_task = tokio::spawn(async move {
            let mut seq = 1u64;
            while let Some(chunk) = log_rx.recv().await {
                if let Ok(sealed) = log_key.seal_log_frame(
                    &log_job_id,
                    &log_shard_id,
                    log_lease_id,
                    seq,
                    &chunk.bytes,
                ) {
                    seq = seq.saturating_add(1);
                    let _ = log_out_tx
                        .send(NodeClientMessage::LogFrame {
                            job_id: log_job_id.clone(),
                            shard_id: log_shard_id.clone(),
                            lease_id: log_lease_id,
                            seq: seq - 1,
                            sealed_frame_b64: B64.encode(sealed.to_bytes()),
                        })
                        .await;
                }
            }
        });

        let timeout_secs = shard
            .constraints
            .timeout_secs
            .unwrap_or(DEFAULT_JOB_TIMEOUT_SECS)
            .min(policy.active_budget.max_job_timeout_secs);
        let req = RunJobRequest {
            job_id: lease.job_id.clone(),
            shard_id: lease.shard_id.clone(),
            lease_id: lease.lease_id,
            image: exec_cmd.image,
            command: exec_cmd.command,
            env: exec_cmd.env,
            workspace_dir: workspace_dir.clone(),
            sandbox: shard.constraints.sandbox,
            allow_bridge_network: shard.constraints.network_bridge,
            cpu_cores: policy.active_budget.max_cpu_cores.max(1),
            memory_bytes: policy.active_budget.max_memory_bytes,
            max_scratch_bytes: policy.active_budget.max_job_scratch_bytes,
            timeout: Duration::from_secs(timeout_secs.max(1)),
        };

        let outcome = self
            .runner
            .run_shard(req, log_tx, cancel_rx.clone())
            .await?;
        let _ = log_task.await;

        let final_outcome = match outcome {
            RunOutcome::Completed { .. } => {
                if *cancel_rx.borrow() {
                    LeaseExecutionOutcome::Cancelled
                } else {
                    let _ = out_tx
                        .send(NodeClientMessage::ShardProgress {
                            job_id: lease.job_id.clone(),
                            shard_id: lease.shard_id.clone(),
                            lease_id: lease.lease_id,
                            state: ShardState::Uploading,
                        })
                        .await;
                    let output_digest = self
                        .upload_workspace_outputs(
                            &job.account_id,
                            &job.job_id,
                            &job_key,
                            &workspace_dir,
                        )
                        .await?;
                    LeaseExecutionOutcome::Completed(output_digest)
                }
            }
            RunOutcome::Failed {
                kind,
                exit_code,
                message,
            } => LeaseExecutionOutcome::Failed {
                kind,
                exit_code,
                message,
            },
            RunOutcome::Cancelled => LeaseExecutionOutcome::Cancelled,
            RunOutcome::TimedOut => LeaseExecutionOutcome::Failed {
                kind: ShardFailureKind::NonZeroExit,
                exit_code: None,
                message: "shard execution timed out".into(),
            },
        };

        for h in pinned_hashes {
            let _ = self.cache.unpin(&h);
        }
        let _ = std::fs::remove_dir_all(&workspace_dir);
        Ok(final_outcome)
    }

    #[allow(clippy::too_many_arguments)]
    async fn stage_manifest(
        &self,
        account_id: &str,
        job_id: &str,
        shard_id: &str,
        job_key: &JobKey,
        manifest: &MerkleManifest,
        workspace_dir: &Path,
        max_storage_bytes: u64,
        pinned_hashes: &mut Vec<String>,
    ) -> Result<EncryptedShardCommand, NodeError> {
        let mut command_spec: Option<EncryptedShardCommand> = None;
        let cmd_path = shard_command_manifest_path(shard_id);

        for entry in &manifest.entries {
            let mut chunk_bufs: Vec<Vec<u8>> = Vec::with_capacity(entry.chunks.len());
            for chunk_digest in &entry.chunks {
                self.cache.pin(&chunk_digest.blake3_hex)?;
                pinned_hashes.push(chunk_digest.blake3_hex.clone());

                let plaintext = if self.cache.contains(&chunk_digest.blake3_hex) {
                    self.cache.get_verified(&chunk_digest.blake3_hex)?
                } else {
                    let sealed_bytes = self
                        .cas_transport
                        .get_chunk(&chunk_digest.blake3_hex)
                        .await?;
                    let sealed = SealedPayload::from_bytes(&sealed_bytes)?;
                    let opened = job_key.open_chunk(
                        account_id,
                        job_id,
                        &chunk_digest.blake3_hex,
                        &sealed,
                    )?;
                    self.cache.put_verified(
                        &chunk_digest.blake3_hex,
                        &opened,
                        max_storage_bytes,
                    )?;
                    opened
                };
                chunk_bufs.push(plaintext);
            }

            let chunk_refs: Vec<&[u8]> = chunk_bufs.iter().map(Vec::as_slice).collect();
            verify_file_chunks(entry, &chunk_refs)?;

            if entry.path == cmd_path {
                let mut combined = Vec::new();
                for buf in &chunk_bufs {
                    combined.extend_from_slice(buf);
                }
                command_spec = Some(serde_json::from_slice(&combined)?);
                continue;
            }
            if entry.path.starts_with(".orbyn/shards/") {
                continue;
            }

            let target = safe_join(workspace_dir, &entry.path)?;
            if let Some(parent) = target.parent() {
                std::fs::create_dir_all(parent).map_err(|source| NodeError::Io {
                    context: "create staged parent dir",
                    source,
                })?;
            }
            let mut full = Vec::with_capacity(usize::try_from(entry.size_bytes).unwrap_or(0));
            for buf in chunk_bufs {
                full.extend_from_slice(&buf);
            }
            std::fs::write(&target, &full).map_err(|source| NodeError::Io {
                context: "write staged file",
                source,
            })?;
            #[cfg(unix)]
            if entry.executable {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o755));
            }
        }

        command_spec.ok_or_else(|| {
            NodeError::InvalidInput(format!(
                "sealed manifest missing encrypted execution spec `{cmd_path}`"
            ))
        })
    }

    async fn upload_workspace_outputs(
        &self,
        account_id: &str,
        job_id: &str,
        job_key: &JobKey,
        workspace_dir: &Path,
    ) -> Result<Option<CasDigest>, NodeError> {
        let mut files: Vec<(String, bool, Vec<u8>)> = Vec::new();
        collect_workspace_files(workspace_dir, workspace_dir, &mut files)?;
        if files.is_empty() {
            return Ok(None);
        }

        let input_refs: Vec<ManifestInputFile<'_>> = files
            .iter()
            .map(|(path, exec, data)| ManifestInputFile {
                path,
                executable: *exec,
                data,
            })
            .collect();
        let (manifest, plain_chunks) = build_merkle_manifest(&input_refs, MAX_CHUNK_BYTES)?;
        if !plain_chunks.is_empty() {
            let hashes: Vec<String> = plain_chunks
                .iter()
                .map(|c| c.digest.blake3_hex.clone())
                .collect();
            let missing: HashSet<String> = self
                .cas_transport
                .missing_chunks(hashes)
                .await?
                .into_iter()
                .collect();
            for chunk in plain_chunks {
                if missing.contains(&chunk.digest.blake3_hex) {
                    let sealed = job_key.seal_chunk(account_id, job_id, &chunk.data)?;
                    self.cas_transport
                        .put_chunk(&chunk.digest.blake3_hex, sealed.payload.to_bytes())
                        .await?;
                }
            }
        }
        let sealed_manifest = job_key.seal_manifest(account_id, job_id, &manifest)?;
        let sealed_bytes = sealed_manifest.to_bytes();
        let manifest_hash = blake3::hash(&sealed_bytes).to_hex().to_string();
        self.cas_transport
            .put_chunk(&manifest_hash, sealed_bytes)
            .await?;

        Ok(Some(CasDigest {
            blake3_hex: manifest.root_blake3_hex,
            size_bytes: manifest.total_bytes,
        }))
    }

    fn active_lease_refs(&self) -> Result<Vec<ActiveLeaseRef>, NodeError> {
        let guard = self
            .active_leases
            .lock()
            .map_err(|_| NodeError::Ipc("active_leases lock poisoned".into()))?;
        Ok(guard.values().map(|h| h.lease_ref.clone()).collect())
    }

    fn cancel_all_leases(&self) {
        if let Ok(guard) = self.active_leases.lock() {
            for handle in guard.values() {
                let _ = handle.cancel_tx.send(true);
            }
        }
    }
}

enum LeaseExecutionOutcome {
    Completed(Option<CasDigest>),
    Failed {
        kind: ShardFailureKind,
        exit_code: Option<i32>,
        message: String,
    },
    Cancelled,
}

fn unwrap_envelope(
    device_keys: &DeviceKeys,
    job: &JobSpec,
    envelope: &WrappedKeyEnvelope,
) -> Result<JobKey, NodeError> {
    let ephemeral_vec = B64
        .decode(&envelope.ephemeral_public)
        .map_err(|_| NodeError::InvalidInput("invalid ephemeral_public base64".into()))?;
    let ephemeral: [u8; 32] = ephemeral_vec
        .as_slice()
        .try_into()
        .map_err(|_| NodeError::InvalidInput("ephemeral_public must be 32 bytes".into()))?;

    let ct_bytes = B64
        .decode(&envelope.ciphertext)
        .map_err(|_| NodeError::InvalidInput("invalid wrapped ciphertext base64".into()))?;
    let sealed = SealedPayload::from_bytes(&ct_bytes)?;

    let sender_vec = B64
        .decode(&envelope.sender_signing_key)
        .map_err(|_| NodeError::InvalidInput("invalid sender_signing_key base64".into()))?;
    let sender_signing: [u8; 32] = sender_vec
        .as_slice()
        .try_into()
        .map_err(|_| NodeError::InvalidInput("sender_signing_key must be 32 bytes".into()))?;

    let sig_vec = B64
        .decode(&envelope.signature)
        .map_err(|_| NodeError::InvalidInput("invalid wrap signature base64".into()))?;
    let signature: [u8; 64] = sig_vec
        .as_slice()
        .try_into()
        .map_err(|_| NodeError::InvalidInput("wrap signature must be 64 bytes".into()))?;

    let wrapped = compute_crypto::WrappedJobKey {
        ephemeral,
        sealed,
        signature,
    };
    let sender = DevicePublic {
        signing: sender_signing,
        agreement: [0u8; 32],
    };
    Ok(unwrap_job_key(
        device_keys,
        &sender,
        CONTEXT_WRAP_V1,
        job.job_id.as_bytes(),
        &wrapped,
    )?)
}

fn safe_join(root: &Path, rel: &str) -> Result<PathBuf, NodeError> {
    if rel.is_empty() || rel.starts_with('/') || rel.contains('\\') || rel.contains(':') {
        return Err(NodeError::InvalidInput(format!("unsafe path `{rel}`")));
    }
    let mut out = root.to_path_buf();
    for seg in rel.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return Err(NodeError::InvalidInput(format!("unsafe path `{rel}`")));
        }
        out.push(seg);
    }
    Ok(out)
}

fn collect_workspace_files(
    root: &Path,
    dir: &Path,
    out: &mut Vec<(String, bool, Vec<u8>)>,
) -> Result<(), NodeError> {
    let entries = std::fs::read_dir(dir).map_err(|source| NodeError::Io {
        context: "read workspace dir",
        source,
    })?;
    for entry in entries {
        let entry = entry.map_err(|source| NodeError::Io {
            context: "read workspace entry",
            source,
        })?;
        let path = entry.path();
        let meta = entry.metadata().map_err(|source| NodeError::Io {
            context: "stat workspace entry",
            source,
        })?;
        if meta.is_dir() {
            collect_workspace_files(root, &path, out)?;
        } else if meta.is_file() {
            let rel = path
                .strip_prefix(root)
                .map_err(|_| NodeError::InvalidInput("workspace strip_prefix failed".into()))?;
            let rel_str = rel
                .components()
                .map(|c| c.as_os_str().to_string_lossy().into_owned())
                .collect::<Vec<_>>()
                .join("/");
            let data = std::fs::read(&path).map_err(|source| NodeError::Io {
                context: "read output file",
                source,
            })?;
            #[cfg(unix)]
            let executable = {
                use std::os::unix::fs::PermissionsExt;
                meta.permissions().mode() & 0o111 != 0
            };
            #[cfg(not(unix))]
            let executable = false;
            out.push((rel_str, executable, data));
        }
    }
    Ok(())
}

async fn send_ws_json<S, E>(stream: &mut S, msg: &NodeClientMessage) -> Result<(), NodeError>
where
    S: Sink<Message, Error = E> + Unpin,
    E: std::fmt::Display,
{
    let text = serde_json::to_string(msg)?;
    stream
        .send(Message::Text(text.into()))
        .await
        .map_err(|e| NodeError::Transport(e.to_string()))
}

fn jittered_backoff(min_delay: Duration, max_delay: Duration, attempt: u32) -> Duration {
    let base = min_delay.saturating_mul(2u32.saturating_pow(attempt.min(16)));
    let mut random = [0u8; 2];
    let _ = getrandom::fill(&mut random);
    let jitter = f64::from(u16::from_be_bytes(random)) / f64::from(u16::MAX);
    base.mul_f64(0.8 + 0.4 * jitter).min(max_delay)
}

fn now_unix_secs() -> i64 {
    i64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs(),
    )
    .unwrap_or(0)
}

fn now_unix_ms() -> u64 {
    u64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis(),
    )
    .unwrap_or(u64::MAX)
}

pub fn new_workspace_scratch_dir() -> PathBuf {
    std::env::temp_dir().join(format!("orbyn-work-{}", Uuid::new_v4()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::client::BoxFuture;
    use crate::policy::default_policy;
    use crate::runner::{FakeRunPlan, FakeRunner};
    use compute_contracts::{
        NodeCeiling, NodeConnectChallenge, NodeStatus, SandboxKind, ShardConstraints,
    };
    use tokio::net::TcpListener;

    #[derive(Default)]
    struct MemoryCas {
        blobs: Mutex<HashMap<String, Vec<u8>>>,
    }

    impl CasTransport for MemoryCas {
        fn missing_chunks<'a>(
            &'a self,
            digests: Vec<String>,
        ) -> BoxFuture<'a, Result<Vec<String>, NodeError>> {
            Box::pin(async move {
                let guard = self.blobs.lock().expect("lock");
                Ok(digests
                    .into_iter()
                    .filter(|d| !guard.contains_key(d))
                    .collect())
            })
        }

        fn put_chunk<'a>(
            &'a self,
            blake3_hex: &'a str,
            ciphertext: Vec<u8>,
        ) -> BoxFuture<'a, Result<(), NodeError>> {
            Box::pin(async move {
                self.blobs
                    .lock()
                    .expect("lock")
                    .insert(blake3_hex.to_string(), ciphertext);
                Ok(())
            })
        }

        fn get_chunk<'a>(
            &'a self,
            blake3_hex: &'a str,
        ) -> BoxFuture<'a, Result<Vec<u8>, NodeError>> {
            Box::pin(async move {
                self.blobs
                    .lock()
                    .expect("lock")
                    .get(blake3_hex)
                    .cloned()
                    .ok_or_else(|| NodeError::Server {
                        status: 404,
                        code: "not_found".into(),
                        message: "missing chunk".into(),
                    })
            })
        }
    }

    fn test_identity(keys: &DeviceKeys, hub_url: &str) -> StoredDeviceIdentity {
        StoredDeviceIdentity {
            account_id: "acct-1".into(),
            device_id: "node-1".into(),
            device_name: "test-node".into(),
            email: "test@example.com".into(),
            engine_url: "https://api.orbyn.dev".into(),
            hub_url: hub_url.into(),
            session_token: "tok-1".into(),
            device_keys_b64: B64.encode(keys.to_bytes().as_slice()),
        }
    }

    #[tokio::test]
    async fn client_role_refuses_assigned_lease_and_never_runs_sandbox() {
        let dir = std::env::temp_dir().join(format!("orbyn-worker-client-{}", Uuid::new_v4()));
        let policy_path = dir.join("node-policy.toml");
        let policy_mgr =
            PolicyManager::from_policy(policy_path, default_policy(dir.to_string_lossy()))
                .expect("policy");
        let cache = CasStore::open(&dir).expect("cache");
        let cas = Arc::new(MemoryCas::default());
        let runner = Arc::new(FakeRunner::new(FakeRunPlan::default()));
        let keys = DeviceKeys::generate().expect("keys");
        let identity = test_identity(&keys, "http://127.0.0.1:18080");

        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let runtime = WorkerRuntime::new(
            identity,
            policy_mgr,
            cache,
            cas,
            runner.clone(),
            WorkerConfig::default(),
            dir.join("work"),
        );

        let server_task = tokio::spawn(async move {
            let (sock, _) = listener.accept().await.expect("accept");
            let mut ws = tokio_tungstenite::accept_async(sock).await.expect("ws");
            let challenge = NodeServerMessage::Challenge {
                challenge: NodeConnectChallenge {
                    nonce_b64: B64.encode([7u8; 32]),
                    issued_at_unix: 100,
                    expires_at_unix: 200,
                },
            };
            ws.send(Message::Text(
                serde_json::to_string(&challenge).expect("ser").into(),
            ))
            .await
            .expect("send");
            let _auth = ws.next().await.expect("auth").expect("msg");
            let authed = NodeServerMessage::Authenticated {
                device_id: "node-1".into(),
                status: NodeStatus::Paused,
                reattached_leases: vec![],
            };
            ws.send(Message::Text(
                serde_json::to_string(&authed).expect("ser").into(),
            ))
            .await
            .expect("send");

            // Push a LeaseAssign to a role=client node
            let assign = NodeServerMessage::LeaseAssign {
                lease: Box::new(LeaseGrant {
                    lease_id: 1,
                    job_id: "j1".into(),
                    shard_id: "s1".into(),
                    device_id: "node-1".into(),
                    attempt: 1,
                    ttl_secs: 30,
                    issued_at_unix_ms: now_unix_ms(),
                    expires_at_unix_ms: now_unix_ms() + 30_000,
                }),
                job: Box::new(JobSpec::default()),
                shard: Box::new(ShardSpec::default()),
                wrapped_key: Box::new(WrappedKeyEnvelope::default()),
                sealed_manifest_b64: String::new(),
            };
            ws.send(Message::Text(
                serde_json::to_string(&assign).expect("ser").into(),
            ))
            .await
            .expect("send");

            loop {
                if let Some(Ok(Message::Text(txt))) = ws.next().await {
                    let parsed: NodeClientMessage = serde_json::from_str(&txt).expect("parse");
                    if matches!(parsed, NodeClientMessage::ShardFailed { .. }) {
                        break parsed;
                    }
                }
            }
        });

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let ws_url = format!("ws://{addr}/v1/nodes/ws");
        let (ws_stream, _) = tokio_tungstenite::connect_async(ws_url)
            .await
            .expect("connect");
        let worker_task = tokio::spawn(async move {
            let _ = runtime.run_ws_stream(ws_stream, shutdown_rx).await;
        });

        let failed = server_task.await.expect("server");
        assert!(matches!(failed, NodeClientMessage::ShardFailed { .. }));
        assert!(runner.observed_requests.lock().expect("lock").is_empty());

        let _ = shutdown_tx.send(true);
        let _ = worker_task.await;
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn worker_self_fences_at_lease_expires_minus_5s_and_discards_output() {
        let dir = std::env::temp_dir().join(format!("orbyn-worker-fence-{}", Uuid::new_v4()));
        let policy_path = dir.join("node-policy.toml");
        let mut policy = default_policy(dir.to_string_lossy());
        policy.role = DeviceRole::Node;
        policy.ceiling = NodeCeiling {
            max_sandbox: SandboxKind::Process,
            ..NodeCeiling::default()
        };
        policy.sharing_enabled = true;
        policy.active_budget.sharing_enabled = true;
        let policy_mgr = PolicyManager::from_policy(policy_path, policy).expect("policy");
        let cache = CasStore::open(&dir).expect("cache");
        let cas = Arc::new(MemoryCas::default());
        let runner = Arc::new(FakeRunner::new(FakeRunPlan {
            delay: Duration::from_secs(10),
            ..FakeRunPlan::default()
        }));

        let submitter = DeviceKeys::generate().expect("sub");
        let worker_keys = DeviceKeys::generate().expect("worker");
        let identity = test_identity(&worker_keys, "http://127.0.0.1:18080");

        let job = JobSpec {
            job_id: "job-fence".into(),
            account_id: "acct-1".into(),
            submitter_device_id: "laptop".into(),
            shards: vec![ShardSpec {
                shard_id: "s1".into(),
                constraints: ShardConstraints {
                    sandbox: SandboxKind::Process,
                    ..ShardConstraints::default()
                },
                ..ShardSpec::default()
            }],
            ..JobSpec::default()
        };
        let cmds = HashMap::from([(
            "s1".to_string(),
            EncryptedShardCommand {
                image: None,
                command: vec!["sleep".into(), "10".into()],
                env: vec![],
            },
        )]);
        let (submit_req, _, _) = prepare_and_upload_job(
            &job,
            &submitter,
            &[("node-1".into(), worker_keys.public())],
            &[],
            &cmds,
            cas.as_ref(),
        )
        .await
        .expect("prepare");

        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let cfg = WorkerConfig {
            self_fence_margin: Duration::from_secs(5),
            ..WorkerConfig::default()
        };
        let runtime = WorkerRuntime::new(
            identity,
            policy_mgr,
            cache,
            cas,
            runner,
            cfg,
            dir.join("work"),
        );

        let server_task = tokio::spawn(async move {
            let (sock, _) = listener.accept().await.expect("accept");
            let mut ws = tokio_tungstenite::accept_async(sock).await.expect("ws");
            ws.send(Message::Text(
                serde_json::to_string(&NodeServerMessage::Challenge {
                    challenge: NodeConnectChallenge {
                        nonce_b64: B64.encode([9u8; 32]),
                        issued_at_unix: 100,
                        expires_at_unix: 200,
                    },
                })
                .expect("ser")
                .into(),
            ))
            .await
            .expect("send");
            let _auth = ws.next().await;
            ws.send(Message::Text(
                serde_json::to_string(&NodeServerMessage::Authenticated {
                    device_id: "node-1".into(),
                    status: NodeStatus::Ready,
                    reattached_leases: vec![],
                })
                .expect("ser")
                .into(),
            ))
            .await
            .expect("send");

            // Lease expires in 5.2s -> self-fence fires in ~200ms!
            let now = now_unix_ms();
            let assign = NodeServerMessage::LeaseAssign {
                lease: Box::new(LeaseGrant {
                    lease_id: 99,
                    job_id: submit_req.job.job_id.clone(),
                    shard_id: "s1".into(),
                    device_id: "node-1".into(),
                    attempt: 1,
                    ttl_secs: 6,
                    issued_at_unix_ms: now,
                    expires_at_unix_ms: now + 5_200,
                }),
                job: Box::new(submit_req.job),
                shard: Box::new(ShardSpec {
                    shard_id: "s1".into(),
                    constraints: ShardConstraints {
                        sandbox: SandboxKind::Process,
                        ..ShardConstraints::default()
                    },
                    ..ShardSpec::default()
                }),
                wrapped_key: Box::new(submit_req.wrapped_keys[0].clone()),
                sealed_manifest_b64: submit_req.sealed_manifest,
            };
            ws.send(Message::Text(
                serde_json::to_string(&assign).expect("ser").into(),
            ))
            .await
            .expect("send");

            // Wait up to 1.5s; worker must NOT emit ShardCompleted!
            let mut saw_completed = false;
            let deadline = tokio::time::sleep(Duration::from_millis(1200));
            tokio::pin!(deadline);
            loop {
                tokio::select! {
                    _ = &mut deadline => break,
                    msg = ws.next() => {
                        if let Some(Ok(Message::Text(txt))) = msg
                            && let Ok(NodeClientMessage::ShardCompleted { .. }) = serde_json::from_str(&txt)
                        {
                            saw_completed = true;
                        }
                    }
                }
            }
            assert!(
                !saw_completed,
                "self-fenced shard must never emit ShardCompleted"
            );
        });

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let ws_url = format!("ws://{addr}/v1/nodes/ws");
        let (ws_stream, _) = tokio_tungstenite::connect_async(ws_url)
            .await
            .expect("connect");
        let worker_task = tokio::spawn(async move {
            let _ = runtime.run_ws_stream(ws_stream, shutdown_rx).await;
        });

        server_task.await.expect("server");
        let _ = shutdown_tx.send(true);
        let _ = worker_task.await;
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn fake_runner_executes_e2e_sealed_job_logs_and_outputs() {
        let dir = std::env::temp_dir().join(format!("orbyn-worker-e2e-{}", Uuid::new_v4()));
        let policy_path = dir.join("node-policy.toml");
        let mut policy = default_policy(dir.to_string_lossy());
        policy.role = DeviceRole::Node;
        policy.ceiling = NodeCeiling {
            max_sandbox: SandboxKind::Container,
            ..NodeCeiling::default()
        };
        policy.sharing_enabled = true;
        policy.active_budget.sharing_enabled = true;
        let policy_mgr = PolicyManager::from_policy(policy_path, policy).expect("policy");
        let cache = CasStore::open(&dir).expect("cache");
        let cas = Arc::new(MemoryCas::default());
        let runner = Arc::new(FakeRunner::new(FakeRunPlan {
            stdout_lines: vec!["build passed\n".into()],
            write_outputs: vec![("out/result.txt".into(), b"42\n".to_vec())],
            ..FakeRunPlan::default()
        }));

        let submitter = DeviceKeys::generate().expect("sub");
        let worker_keys = DeviceKeys::generate().expect("worker");
        let identity = test_identity(&worker_keys, "http://127.0.0.1:18080");

        let job = JobSpec {
            job_id: "job-e2e".into(),
            account_id: "acct-1".into(),
            submitter_device_id: "laptop".into(),
            shards: vec![ShardSpec {
                shard_id: "s1".into(),
                ..ShardSpec::default()
            }],
            ..JobSpec::default()
        };
        let cmds = HashMap::from([(
            "s1".to_string(),
            EncryptedShardCommand {
                image: Some("alpine:3.20".into()),
                command: vec!["echo".into(), "hi".into()],
                env: vec![],
            },
        )]);
        let files = [ManifestInputFile {
            path: "src/input.txt",
            executable: false,
            data: b"input-data",
        }];
        let (submit_req, job_key, _) = prepare_and_upload_job(
            &job,
            &submitter,
            &[("node-1".into(), worker_keys.public())],
            &files,
            &cmds,
            cas.as_ref(),
        )
        .await
        .expect("prepare");

        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let runtime = WorkerRuntime::new(
            identity,
            policy_mgr,
            cache,
            cas.clone(),
            runner,
            WorkerConfig::default(),
            dir.join("work"),
        );

        let server_task = tokio::spawn(async move {
            let (sock, _) = listener.accept().await.expect("accept");
            let mut ws = tokio_tungstenite::accept_async(sock).await.expect("ws");
            ws.send(Message::Text(
                serde_json::to_string(&NodeServerMessage::Challenge {
                    challenge: NodeConnectChallenge {
                        nonce_b64: B64.encode([3u8; 32]),
                        issued_at_unix: 100,
                        expires_at_unix: 200,
                    },
                })
                .expect("ser")
                .into(),
            ))
            .await
            .expect("send");
            let _auth = ws.next().await;
            ws.send(Message::Text(
                serde_json::to_string(&NodeServerMessage::Authenticated {
                    device_id: "node-1".into(),
                    status: NodeStatus::Ready,
                    reattached_leases: vec![],
                })
                .expect("ser")
                .into(),
            ))
            .await
            .expect("send");

            let now = now_unix_ms();
            let assign = NodeServerMessage::LeaseAssign {
                lease: Box::new(LeaseGrant {
                    lease_id: 5,
                    job_id: submit_req.job.job_id.clone(),
                    shard_id: "s1".into(),
                    device_id: "node-1".into(),
                    attempt: 1,
                    ttl_secs: 30,
                    issued_at_unix_ms: now,
                    expires_at_unix_ms: now + 30_000,
                }),
                job: Box::new(submit_req.job),
                shard: Box::new(ShardSpec {
                    shard_id: "s1".into(),
                    ..ShardSpec::default()
                }),
                wrapped_key: Box::new(submit_req.wrapped_keys[0].clone()),
                sealed_manifest_b64: submit_req.sealed_manifest,
            };
            ws.send(Message::Text(
                serde_json::to_string(&assign).expect("ser").into(),
            ))
            .await
            .expect("send");

            let mut log_frames = Vec::new();
            let completed = loop {
                if let Some(Ok(Message::Text(txt))) = ws.next().await {
                    let msg: NodeClientMessage = serde_json::from_str(&txt).expect("parse");
                    match msg {
                        NodeClientMessage::LogFrame {
                            lease_id,
                            seq,
                            sealed_frame_b64,
                            ..
                        } => {
                            let bytes = B64.decode(&sealed_frame_b64).expect("b64");
                            let sealed = SealedPayload::from_bytes(&bytes).expect("sealed");
                            let plain = job_key
                                .open_log_frame("job-e2e", "s1", lease_id, seq, &sealed)
                                .expect("open log");
                            log_frames.push(String::from_utf8(plain).expect("utf8"));
                        }
                        NodeClientMessage::ShardCompleted { output_digest, .. } => {
                            break output_digest;
                        }
                        _ => {}
                    }
                }
            };
            assert!(log_frames.iter().any(|l| l.contains("build passed")));
            assert!(completed.is_some());
        });

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let ws_url = format!("ws://{addr}/v1/nodes/ws");
        let (ws_stream, _) = tokio_tungstenite::connect_async(ws_url)
            .await
            .expect("connect");
        let worker_task = tokio::spawn(async move {
            let _ = runtime.run_ws_stream(ws_stream, shutdown_rx).await;
        });

        server_task.await.expect("server");
        let _ = shutdown_tx.send(true);
        let _ = worker_task.await;
        let _ = std::fs::remove_dir_all(&dir);
    }
}
