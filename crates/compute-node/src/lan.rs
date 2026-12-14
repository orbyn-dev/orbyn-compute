//! Optional direct LAN CAS chunk transfer and offline LAN E2E job execution fallback.

use std::collections::{HashMap, HashSet, VecDeque};
use std::fmt;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::body::Body;
use axum::extract::{DefaultBodyLimit, Extension, Path as AxumPath, Request, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use compute_contracts::{
    ApiError, CasDigest, DeviceRole, JobSpec, MerkleManifest, SealedLogFrameView, SubmitJobRequest,
    SubmitSyncStats,
};
use compute_core::sparse::{normalize_sparse_paths, sparse_path_matches};
use compute_crypto::{
    CasIntegrityError, DeviceKeys, DevicePublic, JobKey, MAX_CHUNK_BYTES, ManifestInputFile,
    SealedPayload, TREE_DIGEST_DOMAIN, open_lan_cas_chunk, seal_lan_cas_chunk, sign_lan_request,
    verify_file_chunks, verify_lan_request,
};
use serde::{Deserialize, Serialize};
use tokio::net::TcpListener;
use tokio::sync::{mpsc, watch};
use url::Url;
use uuid::Uuid;

use crate::cache::CasStore;
use crate::client::{BoxFuture, CasTransport, StoredDeviceIdentity};
use crate::error::NodeError;
use crate::policy::PolicyManager;
use crate::runner::{LogChunk, RunJobRequest, RunOutcome, SandboxRunner, WarmCacheMount};
use crate::warm_cache::PreparedWarmCaches;
use crate::worker::{
    DecryptedLogEntry, EncryptedShardCommand, MaterializeStatsAccumulator, PeerKeyResolver,
    collect_workspace_files, emit_materialize_sync_stats, now_unix_secs,
    prepare_and_upload_job_v1_with_stats, shard_command_manifest_path, unwrap_envelope,
    validate_single_segment, write_verified_entry,
};

/// Maximum body size for `POST /lan/v1/jobs/run` (16 MiB).
pub const MAX_LAN_JOB_BODY_BYTES: usize = 16 * 1024 * 1024;
const MAX_LAN_CAS_RESPONSE_BYTES: usize = MAX_CHUNK_BYTES + 1024;
const MAX_LAN_AUTH_SKEW_SECS: i64 = 30;
const NONCE_CACHE_TTL_SECS: i64 = 60;
const MAX_NONCE_CACHE_ENTRIES: usize = 10_000;
const LAN_HTTP_TIMEOUT: Duration = Duration::from_secs(600);
const LAN_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const DEFAULT_LAN_JOB_TIMEOUT_SECS: u64 = 1800;

const HDR_DEVICE_ID: &str = "x-orbyn-device-id";
const HDR_TIMESTAMP: &str = "x-orbyn-timestamp";
const HDR_NONCE: &str = "x-orbyn-nonce";
const HDR_SIGNATURE: &str = "x-orbyn-signature";

/// Request payload for `POST /lan/v1/jobs/run` (offline LAN fallback with inline sealed chunks).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct LanRunJobRequest {
    pub submit: SubmitJobRequest,
    /// Base64url-encoded sealed CAS chunks keyed by `blake3_hex`.
    pub inline_chunks: HashMap<String, String>,
}

/// Response payload returned by `POST /lan/v1/jobs/run`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct LanRunJobResponse {
    pub exit_code: i32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output_digest: Option<CasDigest>,
    pub sealed_logs: Vec<SealedLogFrameView>,
    /// Base64url-encoded sealed output manifest and output chunks keyed by `blake3_hex`.
    pub output_blobs: HashMap<String, String>,
}

/// Authenticated peer identity extracted by the LAN Ed25519 request-auth middleware.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthenticatedLanPeer {
    pub device_id: String,
    pub req_nonce: String,
}

#[derive(Default)]
struct ReplayNonceCache {
    seen: HashSet<(String, String)>,
    order: VecDeque<(i64, String, String)>,
}

impl ReplayNonceCache {
    fn check_and_insert(&mut self, device_id: &str, nonce: &str, now_unix: i64) -> bool {
        while let Some((ts, _, _)) = self.order.front() {
            if now_unix.saturating_sub(*ts) > NONCE_CACHE_TTL_SECS
                || self.order.len() >= MAX_NONCE_CACHE_ENTRIES
            {
                if let Some((_, old_dev, old_nonce)) = self.order.pop_front() {
                    self.seen.remove(&(old_dev, old_nonce));
                }
            } else {
                break;
            }
        }
        let key = (device_id.to_owned(), nonce.to_owned());
        if !self.seen.insert(key.clone()) {
            return false;
        }
        self.order.push_back((now_unix, key.0, key.1));
        true
    }
}

/// Shared state for [`LanServer`] and [`lan_router`].
#[derive(Clone)]
pub struct LanServerState {
    pub identity: StoredDeviceIdentity,
    pub policy: PolicyManager,
    pub cache: CasStore,
    pub peer_keys: Arc<dyn PeerKeyResolver>,
    pub runner: Arc<dyn SandboxRunner>,
    pub workspace_root: PathBuf,
    nonces: Arc<Mutex<ReplayNonceCache>>,
}

impl LanServerState {
    pub fn new(
        identity: StoredDeviceIdentity,
        policy: PolicyManager,
        cache: CasStore,
        peer_keys: Arc<dyn PeerKeyResolver>,
        runner: Arc<dyn SandboxRunner>,
        workspace_root: PathBuf,
    ) -> Self {
        Self {
            identity,
            policy,
            cache,
            peer_keys,
            runner,
            workspace_root,
            nonces: Arc::new(Mutex::new(ReplayNonceCache::default())),
        }
    }
}

/// Builds the Axum router for [`LanServer`] with mutual Ed25519 auth middleware.
pub fn lan_router(state: LanServerState) -> Router {
    let auth_state = state.clone();
    Router::new()
        .route("/lan/v1/cas/{hash}", get(get_lan_cas_chunk))
        .route(
            "/lan/v1/jobs/run",
            post(run_lan_job).layer(DefaultBodyLimit::max(MAX_LAN_JOB_BODY_BYTES)),
        )
        .layer(middleware::from_fn_with_state(
            auth_state,
            lan_auth_middleware,
        ))
        .with_state(state)
}

/// Bound LAN HTTP server exposing `/lan/v1/cas/{hash}` and `/lan/v1/jobs/run`.
pub struct LanServer {
    listener: TcpListener,
    local_addr: SocketAddr,
    state: LanServerState,
}

impl LanServer {
    pub async fn bind(addr: SocketAddr, state: LanServerState) -> Result<Self, NodeError> {
        let listener = TcpListener::bind(addr)
            .await
            .map_err(|source| NodeError::Io {
                context: "bind LAN server",
                source,
            })?;
        let local_addr = listener.local_addr().map_err(|source| NodeError::Io {
            context: "query LAN local_addr",
            source,
        })?;
        Ok(Self {
            listener,
            local_addr,
            state,
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub fn endpoint_url(&self) -> String {
        format!("http://{}", self.local_addr)
    }

    pub async fn serve(self, mut shutdown: watch::Receiver<bool>) -> Result<(), NodeError> {
        let app = lan_router(self.state);
        axum::serve(self.listener, app)
            .with_graceful_shutdown(async move {
                let _ = shutdown.wait_for(|done| *done).await;
            })
            .await
            .map_err(|source| NodeError::Io {
                context: "serve LAN HTTP",
                source,
            })
    }
}

fn lan_error(status: StatusCode, code: &str, message: impl Into<String>) -> Response {
    (status, Json(ApiError::new(code, message))).into_response()
}

fn header_str<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

async fn lan_auth_middleware(
    State(state): State<LanServerState>,
    req: Request,
    next: Next,
) -> Response {
    let headers = req.headers();
    let Some(device_id) = header_str(headers, HDR_DEVICE_ID).map(str::to_owned) else {
        return lan_error(
            StatusCode::UNAUTHORIZED,
            "unauthorized",
            "missing device id header",
        );
    };
    let Some(ts_str) = header_str(headers, HDR_TIMESTAMP) else {
        return lan_error(
            StatusCode::UNAUTHORIZED,
            "unauthorized",
            "missing timestamp header",
        );
    };
    let Ok(ts_unix) = ts_str.parse::<i64>() else {
        return lan_error(
            StatusCode::UNAUTHORIZED,
            "unauthorized",
            "invalid timestamp header",
        );
    };
    let now_unix = now_unix_secs();
    if (now_unix - ts_unix).abs() > MAX_LAN_AUTH_SKEW_SECS {
        return lan_error(
            StatusCode::UNAUTHORIZED,
            "unauthorized",
            "LAN request timestamp outside 30s window",
        );
    }
    let Some(nonce) = header_str(headers, HDR_NONCE).map(str::to_owned) else {
        return lan_error(
            StatusCode::UNAUTHORIZED,
            "unauthorized",
            "missing nonce header",
        );
    };
    if nonce.len() > 128 {
        return lan_error(StatusCode::UNAUTHORIZED, "unauthorized", "nonce too long");
    }
    let Some(sig_b64) = header_str(headers, HDR_SIGNATURE).map(str::to_owned) else {
        return lan_error(
            StatusCode::UNAUTHORIZED,
            "unauthorized",
            "missing signature header",
        );
    };
    let Ok(sig_vec) = B64.decode(&sig_b64) else {
        return lan_error(
            StatusCode::UNAUTHORIZED,
            "unauthorized",
            "invalid signature base64",
        );
    };
    let Ok(sig): Result<[u8; 64], _> = sig_vec.try_into() else {
        return lan_error(
            StatusCode::UNAUTHORIZED,
            "unauthorized",
            "invalid signature length",
        );
    };

    let Ok(signing_key) = state.peer_keys.resolve_signing_key(&device_id).await else {
        return lan_error(
            StatusCode::UNAUTHORIZED,
            "unauthorized",
            "untrusted or revoked peer device",
        );
    };

    let method = req.method().as_str().to_owned();
    let path = req
        .uri()
        .path_and_query()
        .map(|pq| pq.as_str())
        .unwrap_or_else(|| req.uri().path())
        .to_owned();

    let (mut parts, body) = req.into_parts();
    let body_bytes = match axum::body::to_bytes(body, MAX_LAN_JOB_BODY_BYTES).await {
        Ok(b) => b,
        Err(_) => {
            return lan_error(
                StatusCode::PAYLOAD_TOO_LARGE,
                "payload_too_large",
                "LAN request body exceeds 16 MiB cap",
            );
        }
    };
    let body_hash = blake3::hash(&body_bytes).to_hex().to_string();

    if verify_lan_request(
        &signing_key,
        &method,
        &path,
        ts_unix,
        &nonce,
        &body_hash,
        &sig,
    )
    .is_err()
    {
        return lan_error(
            StatusCode::UNAUTHORIZED,
            "unauthorized",
            "invalid LAN Ed25519 signature",
        );
    }

    {
        let Ok(mut guard) = state.nonces.lock() else {
            return lan_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal",
                "nonce lock poisoned",
            );
        };
        if !guard.check_and_insert(&device_id, &nonce, now_unix) {
            return lan_error(
                StatusCode::UNAUTHORIZED,
                "unauthorized",
                "replayed LAN request nonce",
            );
        }
    }

    parts.extensions.insert(AuthenticatedLanPeer {
        device_id,
        req_nonce: nonce.clone(),
    });
    let rebuilt = Request::from_parts(parts, Body::from(body_bytes));
    let resp = next.run(rebuilt).await;

    // Sign response mutually using server's DeviceKeys when keys decode cleanly,
    // binding the incoming request nonce into the response transcript.
    let (mut resp_parts, resp_body) = resp.into_parts();
    let Ok(resp_bytes) = axum::body::to_bytes(resp_body, MAX_LAN_JOB_BODY_BYTES).await else {
        return lan_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal",
            "LAN response exceeded size cap",
        );
    };
    if let Ok(keys) = state.identity.decode_keys() {
        let resp_hash = blake3::hash(&resp_bytes).to_hex().to_string();
        let resp_ts = now_unix_secs();
        let resp_nonce = format!("{nonce}:{}", Uuid::new_v4().simple());
        let resp_sig = sign_lan_request(&keys, "RESP", &path, resp_ts, &resp_nonce, &resp_hash);
        if let Ok(v) = HeaderValue::from_str(&state.identity.device_id) {
            resp_parts.headers.insert(HDR_DEVICE_ID, v);
        }
        if let Ok(v) = HeaderValue::from_str(&resp_ts.to_string()) {
            resp_parts.headers.insert(HDR_TIMESTAMP, v);
        }
        if let Ok(v) = HeaderValue::from_str(&resp_nonce) {
            resp_parts.headers.insert(HDR_NONCE, v);
        }
        if let Ok(v) = HeaderValue::from_str(&B64.encode(resp_sig)) {
            resp_parts.headers.insert(HDR_SIGNATURE, v);
        }
    }
    Response::from_parts(resp_parts, Body::from(resp_bytes))
}

fn is_valid_blake3_hex(hash: &str) -> bool {
    hash.len() == 64 && hash.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

async fn get_lan_cas_chunk(
    State(state): State<LanServerState>,
    Extension(peer): Extension<AuthenticatedLanPeer>,
    AxumPath(hash): AxumPath<String>,
) -> Response {
    if !is_valid_blake3_hex(&hash) {
        return lan_error(
            StatusCode::BAD_REQUEST,
            "invalid_digest",
            "CAS digest must be 64 lowercase hexadecimal characters",
        );
    }
    let Ok(peer_agreement_key) = state.peer_keys.resolve_agreement_key(&peer.device_id).await
    else {
        return lan_error(
            StatusCode::UNAUTHORIZED,
            "unauthorized",
            "peer X25519 agreement key unavailable",
        );
    };
    let bytes = match state.cache.get_raw(&hash) {
        Ok(bytes) => bytes,
        Err(NodeError::Io { source, .. }) if source.kind() == std::io::ErrorKind::NotFound => {
            return lan_error(
                StatusCode::NOT_FOUND,
                "not_found",
                "CAS chunk not found locally",
            );
        }
        Err(_) => {
            return lan_error(
                StatusCode::NOT_FOUND,
                "not_found",
                "CAS chunk not available",
            );
        }
    };
    let sealed = match seal_lan_cas_chunk(
        &peer_agreement_key,
        &state.identity.device_id,
        &peer.device_id,
        &hash,
        &peer.req_nonce,
        &bytes,
    ) {
        Ok(b) => b,
        Err(_) => {
            return lan_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal",
                "failed to encrypt LAN CAS chunk",
            );
        }
    };
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "application/octet-stream")],
        sealed,
    )
        .into_response()
}

async fn run_lan_job(
    State(state): State<LanServerState>,
    Extension(peer): Extension<AuthenticatedLanPeer>,
    Json(req): Json<LanRunJobRequest>,
) -> Response {
    let snap = state.policy.snapshot().await;
    if snap.role == DeviceRole::Client
        || !snap.sharing_enabled
        || state.cache.disk_pressure(snap.ceiling.min_free_disk_bytes)
    {
        return lan_error(
            StatusCode::FORBIDDEN,
            "sharing_refused",
            "local node refuses LAN jobs (client role, sharing disabled, or disk pressure)",
        );
    }

    let job = &req.submit.job;
    if job.submitter_device_id != peer.device_id {
        return lan_error(
            StatusCode::FORBIDDEN,
            "submitter_mismatch",
            "submitter_device_id does not match authenticated LAN peer",
        );
    }
    if job.account_id != state.identity.account_id {
        return lan_error(
            StatusCode::FORBIDDEN,
            "account_mismatch",
            "job account_id does not match local node account",
        );
    }
    if job.shards.len() != 1 {
        return lan_error(
            StatusCode::BAD_REQUEST,
            "invalid_job",
            "offline LAN job execution supports exactly one shard",
        );
    }
    let shard = &job.shards[0];

    if validate_single_segment(&job.job_id).is_err()
        || validate_single_segment(&shard.shard_id).is_err()
    {
        return lan_error(
            StatusCode::BAD_REQUEST,
            "invalid_job",
            "unsafe job_id or shard_id",
        );
    }

    if !shard
        .constraints
        .sandbox
        .is_permitted_by(snap.active_budget.sandbox)
        || !shard
            .constraints
            .sandbox
            .is_permitted_by(snap.ceiling.max_sandbox)
    {
        return lan_error(
            StatusCode::FORBIDDEN,
            "sandbox_disallowed",
            "requested sandbox exceeds local node ceiling",
        );
    }
    if shard.constraints.network_bridge && !snap.active_budget.allow_bridge_network {
        return lan_error(
            StatusCode::FORBIDDEN,
            "network_disallowed",
            "bridge networking disallowed by local node policy",
        );
    }
    if shard.constraints.min_cpu_cores > snap.active_budget.max_cpu_cores
        || shard.constraints.min_ram_bytes > snap.active_budget.max_memory_bytes
        || shard.constraints.min_storage_bytes > snap.active_budget.max_storage_bytes
    {
        return lan_error(
            StatusCode::FORBIDDEN,
            "resource_limit_exceeded",
            "requested shard resources exceed local node budget",
        );
    }

    let Some(wrapped_key) = req
        .submit
        .wrapped_keys
        .iter()
        .find(|w| w.device_id == state.identity.device_id)
    else {
        return lan_error(
            StatusCode::BAD_REQUEST,
            "missing_wrapped_key",
            "missing wrapped key envelope for target LAN peer",
        );
    };

    let Ok(device_keys) = state.identity.decode_keys() else {
        return lan_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal",
            "invalid local device keys",
        );
    };
    let job_key = match unwrap_envelope(
        &device_keys,
        &job.job_id,
        &job.submitter_device_id,
        wrapped_key,
        state.peer_keys.as_ref(),
    )
    .await
    {
        Ok(k) => k,
        Err(err) => {
            return lan_error(
                StatusCode::UNAUTHORIZED,
                "key_unwrap_failed",
                err.to_string(),
            );
        }
    };

    let Some(manifest_digest) = job.manifest_digest.as_ref() else {
        return lan_error(
            StatusCode::BAD_REQUEST,
            "invalid_job",
            "job missing manifest_digest",
        );
    };
    let Ok(sealed_manifest_bytes) = B64.decode(req.submit.sealed_manifest.trim()) else {
        return lan_error(
            StatusCode::BAD_REQUEST,
            "invalid_manifest",
            "invalid sealed_manifest base64",
        );
    };
    let Ok(sealed_manifest) = SealedPayload::from_bytes(&sealed_manifest_bytes) else {
        return lan_error(
            StatusCode::BAD_REQUEST,
            "invalid_manifest",
            "malformed sealed_manifest",
        );
    };
    let Ok(manifest) = job_key.open_manifest(
        &job.account_id,
        &job.job_id,
        &manifest_digest.blake3_hex,
        &sealed_manifest,
    ) else {
        return lan_error(
            StatusCode::BAD_REQUEST,
            "invalid_manifest",
            "failed to open sealed_manifest",
        );
    };

    let workspace_dir =
        state
            .workspace_root
            .join(format!("lan-{}-{}", job.job_id, Uuid::new_v4().simple()));
    if std::fs::create_dir_all(&workspace_dir).is_err() {
        return lan_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal",
            "failed to create LAN shard workspace",
        );
    }

    let exec_cmd = match stage_lan_manifest(
        &state.cache,
        &job.account_id,
        &job.job_id,
        &shard.shard_id,
        &job_key,
        &manifest,
        &req.inline_chunks,
        &workspace_dir,
        snap.ceiling.max_storage_bytes,
    ) {
        Ok(cmd) => cmd,
        Err(err) => {
            let _ = std::fs::remove_dir_all(&workspace_dir);
            return lan_error(StatusCode::BAD_REQUEST, "staging_failed", err.to_string());
        }
    };

    let (log_tx, mut log_rx) = mpsc::channel::<LogChunk>(128);
    let log_job_id = job.job_id.clone();
    let log_shard_id = shard.shard_id.clone();
    let log_key = job_key.clone();
    let log_task = tokio::spawn(async move {
        let mut frames = Vec::new();
        let mut seq = 1u64;
        while let Some(chunk) = log_rx.recv().await {
            if let Ok(sealed) =
                log_key.seal_log_frame(&log_job_id, &log_shard_id, 1, seq, &chunk.bytes)
            {
                frames.push(SealedLogFrameView {
                    cursor: seq,
                    shard_id: log_shard_id.clone(),
                    lease_id: 1,
                    seq,
                    sealed_frame_b64: B64.encode(sealed.to_bytes()),
                });
                seq = seq.saturating_add(1);
            }
        }
        frames
    });

    let timeout_secs = shard
        .constraints
        .timeout_secs
        .unwrap_or(DEFAULT_LAN_JOB_TIMEOUT_SECS)
        .min(snap.active_budget.max_job_timeout_secs);

    let effective_cache_policy = exec_cmd
        .cache_policy
        .as_ref()
        .or(shard.constraints.cache_policy.as_ref())
        .or(job.cache_policy.as_ref());
    let mut prepared_warm_caches: Option<PreparedWarmCaches> = None;
    let cache_mounts: Vec<WarmCacheMount> = match effective_cache_policy {
        Some(cache_pol) if cache_pol.enabled && !cache_pol.mounts.is_empty() => {
            match state
                .cache
                .warm_cache()
                .prepare_mounts(&job.account_id, cache_pol)
            {
                Ok(prepared) => {
                    let mounts = prepared.mounts.iter().map(WarmCacheMount::from).collect();
                    prepared_warm_caches = Some(prepared);
                    mounts
                }
                Err(err) => {
                    let _ = std::fs::remove_dir_all(&workspace_dir);
                    return lan_error(
                        StatusCode::BAD_REQUEST,
                        "cache_policy_invalid",
                        err.to_string(),
                    );
                }
            }
        }
        _ => Vec::new(),
    };

    let run_req = RunJobRequest {
        job_id: job.job_id.clone(),
        shard_id: shard.shard_id.clone(),
        lease_id: 1,
        image: exec_cmd.image,
        command: exec_cmd.command,
        env: exec_cmd.env,
        cache_mounts,
        workspace_dir: workspace_dir.clone(),
        sandbox: shard.constraints.sandbox,
        allow_bridge_network: shard.constraints.network_bridge,
        cpu_cores: snap.active_budget.max_cpu_cores.max(1),
        memory_bytes: snap.active_budget.max_memory_bytes,
        max_scratch_bytes: snap.active_budget.max_job_scratch_bytes,
        timeout: Duration::from_secs(timeout_secs.max(1)),
    };

    let (_cancel_tx, cancel_rx) = watch::channel(false);
    let outcome = state.runner.run_shard(run_req, log_tx, cancel_rx).await;
    let sealed_logs = log_task.await.unwrap_or_default();

    let resp = match outcome {
        Ok(RunOutcome::Completed { exit_code }) => {
            match seal_lan_outputs(&job.account_id, &job.job_id, &job_key, &workspace_dir) {
                Ok((output_digest, output_blobs)) => Ok(LanRunJobResponse {
                    exit_code,
                    output_digest,
                    sealed_logs,
                    output_blobs,
                }),
                Err(err) => Err(lan_error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "output_seal_failed",
                    err.to_string(),
                )),
            }
        }
        Ok(RunOutcome::Failed { exit_code, .. }) => Ok(LanRunJobResponse {
            exit_code: exit_code.unwrap_or(1),
            output_digest: None,
            sealed_logs,
            output_blobs: HashMap::new(),
        }),
        Ok(RunOutcome::TimedOut) => Ok(LanRunJobResponse {
            exit_code: 124,
            output_digest: None,
            sealed_logs,
            output_blobs: HashMap::new(),
        }),
        Ok(RunOutcome::Cancelled) => Ok(LanRunJobResponse {
            exit_code: 130,
            output_digest: None,
            sealed_logs,
            output_blobs: HashMap::new(),
        }),
        Err(err) => Err(lan_error(
            StatusCode::FORBIDDEN,
            "runner_rejected",
            err.to_string(),
        )),
    };

    if let Some(prepared) = prepared_warm_caches.take() {
        prepared.release();
    }
    let _ = std::fs::remove_dir_all(&workspace_dir);
    match resp {
        Ok(body) => (StatusCode::OK, Json(body)).into_response(),
        Err(err_resp) => err_resp,
    }
}

#[allow(clippy::too_many_arguments)]
fn open_lan_entry_chunks(
    cache: &CasStore,
    account_id: &str,
    job_id: &str,
    job_key: &JobKey,
    entry: &compute_contracts::MerkleEntry,
    inline_chunks: &HashMap<String, String>,
    max_storage_bytes: u64,
    stats: &mut MaterializeStatsAccumulator,
) -> Result<Vec<Vec<u8>>, NodeError> {
    let mut chunk_bufs = Vec::with_capacity(entry.chunks.len());
    for digest in &entry.chunks {
        let plaintext = if let Some(b64) = inline_chunks.get(&digest.blake3_hex) {
            let dec_start = Instant::now();
            let sealed_bytes = B64
                .decode(b64.trim())
                .map_err(|_| NodeError::InvalidInput("invalid inline chunk base64".into()))?;
            let sealed = SealedPayload::from_bytes(&sealed_bytes)?;
            let opened = job_key.open_chunk(account_id, job_id, &digest.blake3_hex, &sealed)?;
            stats.record_lan_hit(
                u64::try_from(sealed_bytes.len()).unwrap_or(u64::MAX),
                Duration::ZERO,
                dec_start.elapsed(),
            );
            if (opened.len() as u64) <= max_storage_bytes {
                let write_start = Instant::now();
                let _ = cache.put_verified(&digest.blake3_hex, &opened, max_storage_bytes);
                stats.record_write(write_start.elapsed());
            }
            opened
        } else if cache.contains(&digest.blake3_hex) {
            let (bytes, _read_dur, verify_dur) = cache.get_verified_timed(&digest.blake3_hex)?;
            stats.record_local_hit(verify_dur);
            bytes
        } else {
            return Err(NodeError::InvalidInput(format!(
                "missing inline chunk `{}` for offline LAN run",
                digest.blake3_hex
            )));
        };
        chunk_bufs.push(plaintext);
    }
    Ok(chunk_bufs)
}

#[allow(clippy::too_many_arguments)]
fn stage_lan_manifest(
    cache: &CasStore,
    account_id: &str,
    job_id: &str,
    shard_id: &str,
    job_key: &JobKey,
    manifest: &MerkleManifest,
    inline_chunks: &HashMap<String, String>,
    workspace_dir: &Path,
    max_storage_bytes: u64,
) -> Result<EncryptedShardCommand, NodeError> {
    let cmd_path = shard_command_manifest_path(shard_id);
    let mut stats = MaterializeStatsAccumulator::new();

    // 1. Resolve and open the shard's E2E command first so `sparse_paths` is known before
    //    opening or materializing any workspace file chunks.
    let cmd_entry = manifest
        .entries
        .iter()
        .find(|entry| entry.path == cmd_path)
        .ok_or_else(|| {
            NodeError::InvalidInput(format!(
                "sealed manifest missing encrypted execution spec `{cmd_path}`"
            ))
        })?;
    let cmd_bufs = open_lan_entry_chunks(
        cache,
        account_id,
        job_id,
        job_key,
        cmd_entry,
        inline_chunks,
        max_storage_bytes,
        &mut stats,
    )?;
    let dec_start = Instant::now();
    let refs: Vec<&[u8]> = cmd_bufs.iter().map(Vec::as_slice).collect();
    verify_file_chunks(cmd_entry, &refs)?;
    let mut combined = Vec::new();
    for buf in &cmd_bufs {
        combined.extend_from_slice(buf);
    }
    let command_spec: EncryptedShardCommand = serde_json::from_slice(&combined)?;
    stats.record_verify_decrypt(dec_start.elapsed());

    let normalized_sparse = normalize_sparse_paths(&command_spec.sparse_paths)
        .map_err(|e| NodeError::InvalidInput(e.to_string()))?;

    // 2. Materialize ONLY entries matching `normalized_sparse`, skipping sibling shard specs and
    //    unrequested workspace files without touching their inline chunks.
    for entry in &manifest.entries {
        if entry.path == cmd_path || entry.path.starts_with(".orbyn/shards/") {
            continue;
        }
        if !sparse_path_matches(&entry.path, false, &normalized_sparse) {
            continue;
        }
        let chunk_bufs = open_lan_entry_chunks(
            cache,
            account_id,
            job_id,
            job_key,
            entry,
            inline_chunks,
            max_storage_bytes,
            &mut stats,
        )?;
        let write_start = Instant::now();
        write_verified_entry(workspace_dir, entry, chunk_bufs)?;
        stats.record_write(write_start.elapsed());
    }

    let mat_stats = stats.finish();
    emit_materialize_sync_stats(job_id, shard_id, 1, &mat_stats);
    Ok(command_spec)
}

fn seal_lan_outputs(
    account_id: &str,
    job_id: &str,
    job_key: &JobKey,
    workspace_dir: &Path,
) -> Result<(Option<CasDigest>, HashMap<String, String>), NodeError> {
    let mut files: Vec<(String, bool, Vec<u8>)> = Vec::new();
    collect_workspace_files(workspace_dir, workspace_dir, &mut files)?;
    if files.is_empty() {
        return Ok((None, HashMap::new()));
    }

    let refs: Vec<ManifestInputFile<'_>> = files
        .iter()
        .map(|(path, exec, data)| ManifestInputFile {
            path,
            executable: *exec,
            data,
        })
        .collect();
    let (manifest, plain_chunks) = compute_crypto::build_merkle_manifest(&refs, MAX_CHUNK_BYTES)?;
    let mut output_blobs = HashMap::with_capacity(plain_chunks.len() + 1);
    for chunk in plain_chunks {
        let sealed = job_key.seal_chunk(account_id, job_id, &chunk.data)?;
        output_blobs.insert(
            chunk.digest.blake3_hex,
            B64.encode(sealed.payload.to_bytes()),
        );
    }
    let sealed_manifest = job_key.seal_manifest(account_id, job_id, &manifest)?;
    output_blobs.insert(
        manifest.root_blake3_hex.clone(),
        B64.encode(sealed_manifest.to_bytes()),
    );
    Ok((
        Some(CasDigest {
            blake3_hex: manifest.root_blake3_hex,
            size_bytes: manifest.total_bytes,
        }),
        output_blobs,
    ))
}

/// Validates a direct LAN peer URL (`http://` or `https://`, no userinfo/query/fragment).
pub fn validate_lan_endpoint(endpoint: &str) -> Result<String, NodeError> {
    let url = Url::parse(endpoint.trim())
        .map_err(|_| NodeError::InvalidInput("invalid LAN endpoint URL".into()))?;
    let scheme_ok = url.scheme() == "http" || url.scheme() == "https";
    let clean = url.username().is_empty()
        && url.password().is_none()
        && url.query().is_none()
        && url.fragment().is_none()
        && url.path() == "/";
    if !scheme_ok || !clean || url.host_str().is_none() {
        return Err(NodeError::InvalidInput(
            "LAN endpoint must be http(s)://host:port with no path or query".into(),
        ));
    }
    Ok(url.as_str().trim_end_matches('/').to_owned())
}

/// Client for authenticated direct LAN CAS chunk transfers and offline LAN job execution.
#[derive(Clone)]
pub struct LanPeerClient {
    client: reqwest::Client,
    device_id: String,
    keys: Arc<DeviceKeys>,
    peer_keys: Option<Arc<dyn PeerKeyResolver>>,
}

impl fmt::Debug for LanPeerClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LanPeerClient")
            .field("device_id", &self.device_id)
            .field("keys", &"DeviceKeys(..)")
            .finish()
    }
}

async fn read_bounded_bytes(
    mut resp: reqwest::Response,
    max_bytes: usize,
) -> Result<Vec<u8>, NodeError> {
    if let Some(len) = resp.content_length()
        && len > max_bytes as u64
    {
        return Err(NodeError::Transport(format!(
            "LAN response content-length {len} exceeds {max_bytes} byte cap"
        )));
    }
    let cap = resp
        .content_length()
        .and_then(|n| usize::try_from(n).ok())
        .map(|n| n.min(max_bytes))
        .unwrap_or(0);
    let mut buf = Vec::with_capacity(cap);
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| NodeError::Transport(e.to_string()))?
    {
        if buf.len().saturating_add(chunk.len()) > max_bytes {
            return Err(NodeError::Transport(format!(
                "LAN response exceeded {max_bytes} byte cap"
            )));
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(buf)
}

fn parse_lan_error(status: u16, body: &[u8]) -> NodeError {
    if let Ok(api_err) = serde_json::from_slice::<ApiError>(body) {
        NodeError::Server {
            status,
            code: api_err.code,
            message: api_err.message,
        }
    } else {
        NodeError::Server {
            status,
            code: "lan_error".into(),
            message: String::from_utf8_lossy(body).into_owned(),
        }
    }
}

/// Verified plaintext chunk fetched from a LAN peer together with wire byte and timing metrics.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LanChunkFetch {
    pub plaintext: Vec<u8>,
    pub ciphertext_bytes: u64,
    pub fetch_dur: Duration,
    pub verify_decrypt_dur: Duration,
}

impl LanPeerClient {
    pub fn new(device_id: impl Into<String>, keys: DeviceKeys) -> Result<Self, NodeError> {
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .timeout(LAN_HTTP_TIMEOUT)
            .connect_timeout(LAN_CONNECT_TIMEOUT)
            .user_agent(concat!("orbyn-compute-lan/", env!("CARGO_PKG_VERSION")))
            .build()
            .map_err(|e| NodeError::Transport(e.to_string()))?;
        Ok(Self {
            client,
            device_id: device_id.into(),
            keys: Arc::new(keys),
            peer_keys: None,
        })
    }

    #[must_use]
    pub fn with_peer_keys(mut self, peer_keys: Arc<dyn PeerKeyResolver>) -> Self {
        self.peer_keys = Some(peer_keys);
        self
    }

    async fn verify_response_auth(
        &self,
        headers: &reqwest::header::HeaderMap,
        path: &str,
        sent_nonce: &str,
        expected_peer_device_id: Option<&str>,
        body: &[u8],
    ) -> Result<(), NodeError> {
        let peer_id = headers
            .get(HDR_DEVICE_ID)
            .and_then(|v| v.to_str().ok())
            .ok_or_else(|| NodeError::Auth("LAN response missing server device id".into()))?;
        if let Some(expected) = expected_peer_device_id
            && peer_id != expected
        {
            return Err(NodeError::Auth(format!(
                "LAN response peer device_id mismatch: expected {expected}, got {peer_id}"
            )));
        }
        let nonce = headers
            .get(HDR_NONCE)
            .and_then(|v| v.to_str().ok())
            .ok_or_else(|| NodeError::Auth("LAN response missing nonce".into()))?;
        let Some((req_part, resp_part)) = nonce.split_once(':') else {
            return Err(NodeError::Auth(
                "LAN response nonce missing request nonce binding".into(),
            ));
        };
        if req_part != sent_nonce || resp_part.is_empty() {
            return Err(NodeError::Auth(
                "LAN response nonce does not match sent request nonce".into(),
            ));
        }
        let resolver = match &self.peer_keys {
            Some(r) => r,
            None if expected_peer_device_id.is_some() => {
                return Err(NodeError::Auth(
                    "LAN peer key resolver required to verify response".into(),
                ));
            }
            None => return Ok(()),
        };
        let ts: i64 = headers
            .get(HDR_TIMESTAMP)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.parse().ok())
            .ok_or_else(|| NodeError::Auth("LAN response missing timestamp".into()))?;
        if (now_unix_secs() - ts).abs() > MAX_LAN_AUTH_SKEW_SECS {
            return Err(NodeError::Auth(
                "LAN response timestamp outside 30s window".into(),
            ));
        }
        let sig_b64 = headers
            .get(HDR_SIGNATURE)
            .and_then(|v| v.to_str().ok())
            .ok_or_else(|| NodeError::Auth("LAN response missing signature".into()))?;
        let sig_vec = B64
            .decode(sig_b64.trim())
            .map_err(|_| NodeError::Auth("invalid LAN response signature base64".into()))?;
        let sig: [u8; 64] = sig_vec
            .try_into()
            .map_err(|_| NodeError::Auth("invalid LAN response signature length".into()))?;
        let peer_signing = resolver.resolve_signing_key(peer_id).await?;
        let body_hash = blake3::hash(body).to_hex().to_string();
        verify_lan_request(&peer_signing, "RESP", path, ts, nonce, &body_hash, &sig)?;
        Ok(())
    }

    /// Fetches a peer-encrypted CAS chunk directly from a trusted LAN peer, verifies mutual
    /// response auth pinned to `expected_peer_device_id`, decrypts it, and verifies `blake3_hex`.
    pub async fn fetch_cas_chunk_verified(
        &self,
        lan_endpoint: &str,
        expected_peer_device_id: &str,
        blake3_hex: &str,
    ) -> Result<Vec<u8>, NodeError> {
        self.fetch_cas_chunk_verified_with_stats(lan_endpoint, expected_peer_device_id, blake3_hex)
            .await
            .map(|f| f.plaintext)
    }

    /// Variant of [`Self::fetch_cas_chunk_verified`] returning wire byte count and fetch/decrypt timings.
    pub async fn fetch_cas_chunk_verified_with_stats(
        &self,
        lan_endpoint: &str,
        expected_peer_device_id: &str,
        blake3_hex: &str,
    ) -> Result<LanChunkFetch, NodeError> {
        self.fetch_cas_object_verified_with_stats(
            lan_endpoint,
            expected_peer_device_id,
            blake3_hex,
            None,
        )
        .await
    }

    /// Fetches a verified v2 [`TreeObject`] canonical encoding from a trusted LAN peer.
    pub async fn fetch_cas_tree_verified_with_stats(
        &self,
        lan_endpoint: &str,
        expected_peer_device_id: &str,
        blake3_hex: &str,
    ) -> Result<LanChunkFetch, NodeError> {
        self.fetch_cas_object_verified_with_stats(
            lan_endpoint,
            expected_peer_device_id,
            blake3_hex,
            Some(TREE_DIGEST_DOMAIN),
        )
        .await
    }

    async fn fetch_cas_object_verified_with_stats(
        &self,
        lan_endpoint: &str,
        expected_peer_device_id: &str,
        blake3_hex: &str,
        digest_domain: Option<&[u8]>,
    ) -> Result<LanChunkFetch, NodeError> {
        if !is_valid_blake3_hex(blake3_hex) {
            return Err(NodeError::InvalidInput("invalid BLAKE3 hex digest".into()));
        }
        let base = validate_lan_endpoint(lan_endpoint)?;
        let path = format!("/lan/v1/cas/{blake3_hex}");
        let ts = now_unix_secs();
        let nonce = Uuid::new_v4().simple().to_string();
        let empty_hash = blake3::hash(&[]).to_hex().to_string();
        let sig = sign_lan_request(&self.keys, "GET", &path, ts, &nonce, &empty_hash);

        let fetch_start = Instant::now();
        let resp = self
            .client
            .get(format!("{base}{path}"))
            .header(HDR_DEVICE_ID, &self.device_id)
            .header(HDR_TIMESTAMP, ts.to_string())
            .header(HDR_NONCE, &nonce)
            .header(HDR_SIGNATURE, B64.encode(sig))
            .send()
            .await
            .map_err(|e| NodeError::Transport(e.to_string()))?;
        let status = resp.status().as_u16();
        let resp_headers = resp.headers().clone();
        let body = read_bounded_bytes(resp, MAX_LAN_CAS_RESPONSE_BYTES).await?;
        let fetch_dur = fetch_start.elapsed();
        if !(200..300).contains(&status) {
            return Err(parse_lan_error(status, &body));
        }

        let ciphertext_bytes = u64::try_from(body.len()).unwrap_or(u64::MAX);
        let dec_start = Instant::now();
        self.verify_response_auth(
            &resp_headers,
            &path,
            &nonce,
            Some(expected_peer_device_id),
            &body,
        )
        .await?;
        let plaintext = open_lan_cas_chunk(
            &self.keys,
            expected_peer_device_id,
            &self.device_id,
            blake3_hex,
            &nonce,
            &body,
        )?;
        let mut hasher = blake3::Hasher::new();
        if let Some(domain) = digest_domain {
            hasher.update(domain);
        }
        hasher.update(&plaintext);
        let actual = hasher.finalize().to_hex().to_string();
        if actual != blake3_hex {
            return Err(CasIntegrityError::DigestMismatch {
                expected: blake3_hex.to_owned(),
                actual,
            }
            .into());
        }
        let verify_decrypt_dur = dec_start.elapsed();
        Ok(LanChunkFetch {
            plaintext,
            ciphertext_bytes,
            fetch_dur,
            verify_decrypt_dur,
        })
    }

    /// Submits and executes a single-shard E2E-encrypted job directly on a trusted LAN peer with zero Hub connectivity.
    pub async fn run_job_offline(
        &self,
        lan_endpoint: &str,
        req: &LanRunJobRequest,
    ) -> Result<LanRunJobResponse, NodeError> {
        let base = validate_lan_endpoint(lan_endpoint)?;
        let path = "/lan/v1/jobs/run";
        let payload = serde_json::to_vec(req)?;
        if payload.len() > MAX_LAN_JOB_BODY_BYTES {
            return Err(NodeError::InvalidInput(
                "offline LAN job payload exceeds 16 MiB cap".into(),
            ));
        }
        let body_hash = blake3::hash(&payload).to_hex().to_string();
        let ts = now_unix_secs();
        let nonce = Uuid::new_v4().simple().to_string();
        let sig = sign_lan_request(&self.keys, "POST", path, ts, &nonce, &body_hash);

        let resp = self
            .client
            .post(format!("{base}{path}"))
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .header(HDR_DEVICE_ID, &self.device_id)
            .header(HDR_TIMESTAMP, ts.to_string())
            .header(HDR_NONCE, &nonce)
            .header(HDR_SIGNATURE, B64.encode(sig))
            .body(payload)
            .send()
            .await
            .map_err(|e| NodeError::Transport(e.to_string()))?;
        let status = resp.status().as_u16();
        let resp_headers = resp.headers().clone();
        let body = read_bounded_bytes(resp, MAX_LAN_JOB_BODY_BYTES).await?;
        if !(200..300).contains(&status) {
            return Err(parse_lan_error(status, &body));
        }
        let non_self_targets: Vec<&str> = req
            .submit
            .wrapped_keys
            .iter()
            .map(|w| w.device_id.as_str())
            .filter(|id| *id != self.device_id)
            .collect();
        let expected_peer = (non_self_targets.len() == 1).then_some(non_self_targets[0]);
        self.verify_response_auth(&resp_headers, path, &nonce, expected_peer, &body)
            .await?;
        Ok(serde_json::from_slice(&body)?)
    }
}

#[derive(Default)]
struct InlineCasCollector {
    blobs: Mutex<HashMap<String, String>>,
}

impl CasTransport for InlineCasCollector {
    fn missing_chunks<'a>(
        &'a self,
        digests: Vec<String>,
    ) -> BoxFuture<'a, Result<Vec<String>, NodeError>> {
        Box::pin(async move { Ok(digests) })
    }

    fn put_chunk<'a>(
        &'a self,
        blake3_hex: &'a str,
        ciphertext: Vec<u8>,
    ) -> BoxFuture<'a, Result<(), NodeError>> {
        Box::pin(async move {
            let mut guard = self
                .blobs
                .lock()
                .map_err(|_| NodeError::Ipc("inline CAS lock poisoned".into()))?;
            guard.insert(blake3_hex.to_owned(), B64.encode(ciphertext));
            Ok(())
        })
    }

    fn get_chunk<'a>(&'a self, _blake3_hex: &'a str) -> BoxFuture<'a, Result<Vec<u8>, NodeError>> {
        Box::pin(async move {
            Err(NodeError::InvalidInput(
                "inline CAS collector does not support get_chunk".into(),
            ))
        })
    }
}

/// Builds an E2E-encrypted [`LanRunJobRequest`] with inline sealed chunks (reusing [`prepare_and_upload_job`]).
pub async fn prepare_lan_job_request(
    job: &JobSpec,
    submitter_keys: &DeviceKeys,
    peer_device_id: &str,
    peer_public: DevicePublic,
    workspace_files: &[ManifestInputFile<'_>],
    shard_commands: &HashMap<String, EncryptedShardCommand>,
) -> Result<(LanRunJobRequest, JobKey, MerkleManifest), NodeError> {
    let (req, job_key, manifest, _stats) = prepare_lan_job_request_with_stats(
        job,
        submitter_keys,
        peer_device_id,
        peer_public,
        workspace_files,
        shard_commands,
    )
    .await?;
    Ok((req, job_key, manifest))
}

/// Variant of [`prepare_lan_job_request`] also returning [`SubmitSyncStats`].
pub async fn prepare_lan_job_request_with_stats(
    job: &JobSpec,
    submitter_keys: &DeviceKeys,
    peer_device_id: &str,
    peer_public: DevicePublic,
    workspace_files: &[ManifestInputFile<'_>],
    shard_commands: &HashMap<String, EncryptedShardCommand>,
) -> Result<(LanRunJobRequest, JobKey, MerkleManifest, SubmitSyncStats), NodeError> {
    let collector = InlineCasCollector::default();
    let recipients = vec![
        (peer_device_id.to_owned(), peer_public),
        (job.submitter_device_id.clone(), submitter_keys.public()),
    ];
    let (submit, job_key, manifest, stats) = prepare_and_upload_job_v1_with_stats(
        job,
        submitter_keys,
        &recipients,
        workspace_files,
        shard_commands,
        &collector,
    )
    .await?;
    let inline_chunks = collector
        .blobs
        .lock()
        .map_err(|_| NodeError::Ipc("inline CAS lock poisoned".into()))?
        .clone();
    Ok((
        LanRunJobRequest {
            submit,
            inline_chunks,
        },
        job_key,
        manifest,
        stats,
    ))
}

/// Decrypts sealed log frames returned inside [`LanRunJobResponse`].
pub fn decrypt_lan_logs(
    job_id: &str,
    job_key: &JobKey,
    frames: &[SealedLogFrameView],
) -> Result<Vec<DecryptedLogEntry>, NodeError> {
    let mut entries = Vec::with_capacity(frames.len());
    for frame in frames {
        let raw = B64
            .decode(&frame.sealed_frame_b64)
            .map_err(|_| NodeError::InvalidInput("invalid sealed_frame_b64".into()))?;
        let sealed = SealedPayload::from_bytes(&raw)?;
        let plain =
            job_key.open_log_frame(job_id, &frame.shard_id, frame.lease_id, frame.seq, &sealed)?;
        entries.push(DecryptedLogEntry {
            shard_id: frame.shard_id.clone(),
            lease_id: frame.lease_id,
            seq: frame.seq,
            text: String::from_utf8_lossy(&plain).into_owned(),
        });
    }
    Ok(entries)
}

/// Opens, verifies, and writes sealed output artifacts from [`LanRunJobResponse`] into `output_dir`.
pub fn extract_verified_lan_outputs(
    account_id: &str,
    job_id: &str,
    job_key: &JobKey,
    resp: &LanRunJobResponse,
    output_dir: &Path,
) -> Result<Vec<String>, NodeError> {
    let Some(digest) = resp.output_digest.as_ref() else {
        return Ok(Vec::new());
    };
    let manifest_b64 = resp.output_blobs.get(&digest.blake3_hex).ok_or_else(|| {
        NodeError::InvalidInput("LAN response missing sealed output manifest".into())
    })?;
    let manifest_bytes = B64
        .decode(manifest_b64.trim())
        .map_err(|_| NodeError::InvalidInput("invalid output manifest base64".into()))?;
    let sealed_manifest = SealedPayload::from_bytes(&manifest_bytes)?;
    let manifest =
        job_key.open_manifest(account_id, job_id, &digest.blake3_hex, &sealed_manifest)?;

    std::fs::create_dir_all(output_dir).map_err(|source| NodeError::Io {
        context: "create LAN output directory",
        source,
    })?;
    let mut written = Vec::with_capacity(manifest.entries.len());
    for entry in &manifest.entries {
        let mut chunk_bufs = Vec::with_capacity(entry.chunks.len());
        for chunk_digest in &entry.chunks {
            let chunk_b64 = resp
                .output_blobs
                .get(&chunk_digest.blake3_hex)
                .ok_or_else(|| {
                    NodeError::InvalidInput(format!(
                        "LAN response missing output chunk `{}`",
                        chunk_digest.blake3_hex
                    ))
                })?;
            let sealed_bytes = B64
                .decode(chunk_b64.trim())
                .map_err(|_| NodeError::InvalidInput("invalid output chunk base64".into()))?;
            let sealed = SealedPayload::from_bytes(&sealed_bytes)?;
            let opened =
                job_key.open_chunk(account_id, job_id, &chunk_digest.blake3_hex, &sealed)?;
            chunk_bufs.push(opened);
        }
        write_verified_entry(output_dir, entry, chunk_bufs)?;
        written.push(entry.path.clone());
    }
    Ok(written)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::runner::{FakeRunPlan, FakeRunner};
    use crate::worker::StaticPeerResolver;
    use compute_contracts::{
        NodeBudget, NodeCeiling, NodePolicyFile, POLICY_SCHEMA_VERSION, PolitenessMode,
    };

    #[test]
    fn replay_nonce_cache_rejects_replays_and_evicts_old_entries() {
        let mut cache = ReplayNonceCache::default();
        assert!(cache.check_and_insert("dev-1", "n1", 1000));
        assert!(!cache.check_and_insert("dev-1", "n1", 1005));
        assert!(cache.check_and_insert("dev-2", "n1", 1005));
        // After TTL (>60s) old nonce is evicted and accepted again if reused in fresh ts window
        assert!(cache.check_and_insert("dev-1", "n1", 1061));
    }

    #[tokio::test]
    async fn lan_cas_response_is_encrypted_on_wire_and_verified_by_client() {
        let dir = std::env::temp_dir().join(format!("orbyn-lan-cas-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).expect("mkdir");
        let srv_keys = DeviceKeys::generate().expect("srv");
        let cli_keys = DeviceKeys::generate().expect("cli");
        let cache = CasStore::open(&dir).expect("cas");
        let data = b"super-secret-lan-direct-plaintext-payload-must-not-leak";
        let hash = blake3::hash(data).to_hex().to_string();
        cache
            .put_verified(&hash, data, 10 * 1024 * 1024)
            .expect("put");

        let pol = NodePolicyFile {
            schema_version: POLICY_SCHEMA_VERSION,
            role: DeviceRole::Both,
            ceiling: NodeCeiling::default(),
            active_budget: NodeBudget {
                sharing_enabled: true,
                politeness_mode: PolitenessMode::Dedicated,
                ..NodeBudget::default()
            },
            sharing_enabled: true,
            data_dir: dir.to_string_lossy().into_owned(),
            node_name: None,
            ..NodePolicyFile::default()
        };
        let policy = PolicyManager::from_policy(dir.join("node-policy.toml"), pol).expect("pol");
        let srv_id = StoredDeviceIdentity {
            account_id: "acct".into(),
            device_id: "srv".into(),
            device_name: "srv".into(),
            email: "a@b.c".into(),
            engine_url: "https://api.orbyn.dev".into(),
            hub_url: "https://compute.orbyn.dev".into(),
            session_token: String::new(),
            device_keys_b64: B64.encode(srv_keys.to_bytes().as_slice()),
        };
        let resolver = Arc::new(StaticPeerResolver::from_public_keys([
            ("srv".into(), srv_keys.public()),
            ("cli".into(), cli_keys.public()),
        ]));
        let state = LanServerState::new(
            srv_id,
            policy,
            cache,
            resolver.clone(),
            Arc::new(FakeRunner::new(FakeRunPlan::default())),
            dir.join("work"),
        );
        let server = LanServer::bind("127.0.0.1:0".parse().expect("addr"), state)
            .await
            .expect("bind");
        let ep = server.endpoint_url();
        let (tx, rx) = watch::channel(false);
        let task = tokio::spawn(async move {
            let _ = server.serve(rx).await;
        });

        // Raw wire GET must return peer-encrypted ciphertext that does NOT contain plaintext.
        let path = format!("/lan/v1/cas/{hash}");
        let ts = now_unix_secs();
        let nonce = Uuid::new_v4().simple().to_string();
        let empty_hash = blake3::hash(&[]).to_hex().to_string();
        let sig = sign_lan_request(&cli_keys, "GET", &path, ts, &nonce, &empty_hash);
        let raw_resp = reqwest::Client::new()
            .get(format!("{ep}{path}"))
            .header(HDR_DEVICE_ID, "cli")
            .header(HDR_TIMESTAMP, ts.to_string())
            .header(HDR_NONCE, &nonce)
            .header(HDR_SIGNATURE, B64.encode(sig))
            .send()
            .await
            .expect("raw GET");
        assert_eq!(raw_resp.status(), reqwest::StatusCode::OK);
        let wire_bytes = raw_resp.bytes().await.expect("wire bytes");
        assert!(
            !wire_bytes.windows(data.len()).any(|w| w == data),
            "LAN CAS wire response leaked plaintext!"
        );

        let lan_client = LanPeerClient::new("cli", cli_keys)
            .expect("client")
            .with_peer_keys(resolver);
        assert_eq!(
            lan_client
                .fetch_cas_chunk_verified(&ep, "srv", &hash)
                .await
                .expect("lan hit"),
            data
        );

        let _ = tx.send(true);
        let _ = task.await;
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn verify_response_auth_rejects_mismatched_nonce_or_peer_device_id() {
        let srv_keys = DeviceKeys::generate().expect("srv");
        let rogue_keys = DeviceKeys::generate().expect("rogue");
        let cli_keys = DeviceKeys::generate().expect("cli");
        let resolver = Arc::new(StaticPeerResolver::from_public_keys([
            ("srv".into(), srv_keys.public()),
            ("rogue".into(), rogue_keys.public()),
            ("cli".into(), cli_keys.public()),
        ]));
        let client = LanPeerClient::new("cli", cli_keys)
            .expect("client")
            .with_peer_keys(resolver);

        let path = "/lan/v1/jobs/run";
        let body = b"{}";
        let body_hash = blake3::hash(body).to_hex().to_string();
        let ts = now_unix_secs();

        // Signed with a different request nonce ("other-req:resp1") while client sent "sent-req"
        let stale_nonce = "other-req:resp1";
        let sig = sign_lan_request(&srv_keys, "RESP", path, ts, stale_nonce, &body_hash);
        let mut headers = reqwest::header::HeaderMap::new();
        headers.insert(HDR_DEVICE_ID, "srv".parse().expect("hdr"));
        headers.insert(HDR_TIMESTAMP, ts.to_string().parse().expect("hdr"));
        headers.insert(HDR_NONCE, stale_nonce.parse().expect("hdr"));
        headers.insert(HDR_SIGNATURE, B64.encode(sig).parse().expect("hdr"));

        let err = client
            .verify_response_auth(&headers, path, "sent-req", Some("srv"), body)
            .await
            .expect_err("wrong request nonce must fail");
        assert!(matches!(err, NodeError::Auth(_)), "got {err:?}");

        // Valid request nonce binding, but signed by "rogue" when "srv" is expected
        let good_nonce = "sent-req:resp2";
        let rogue_sig = sign_lan_request(&rogue_keys, "RESP", path, ts, good_nonce, &body_hash);
        let mut rogue_headers = reqwest::header::HeaderMap::new();
        rogue_headers.insert(HDR_DEVICE_ID, "rogue".parse().expect("hdr"));
        rogue_headers.insert(HDR_TIMESTAMP, ts.to_string().parse().expect("hdr"));
        rogue_headers.insert(HDR_NONCE, good_nonce.parse().expect("hdr"));
        rogue_headers.insert(HDR_SIGNATURE, B64.encode(rogue_sig).parse().expect("hdr"));

        let err = client
            .verify_response_auth(&rogue_headers, path, "sent-req", Some("srv"), body)
            .await
            .expect_err("wrong peer device_id must fail");
        assert!(matches!(err, NodeError::Auth(_)), "got {err:?}");

        // Properly bound and pinned response passes
        let srv_sig = sign_lan_request(&srv_keys, "RESP", path, ts, good_nonce, &body_hash);
        let mut ok_headers = reqwest::header::HeaderMap::new();
        ok_headers.insert(HDR_DEVICE_ID, "srv".parse().expect("hdr"));
        ok_headers.insert(HDR_TIMESTAMP, ts.to_string().parse().expect("hdr"));
        ok_headers.insert(HDR_NONCE, good_nonce.parse().expect("hdr"));
        ok_headers.insert(HDR_SIGNATURE, B64.encode(srv_sig).parse().expect("hdr"));
        client
            .verify_response_auth(&ok_headers, path, "sent-req", Some("srv"), body)
            .await
            .expect("valid pinned bound response passes");
    }

    #[tokio::test]
    async fn stage_lan_manifest_respects_encrypted_sparse_paths_and_segment_boundaries() {
        let dir = std::env::temp_dir().join(format!("orbyn-lan-sparse-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).expect("mkdir");
        let sub_keys = DeviceKeys::generate().expect("sub");
        let peer_keys = DeviceKeys::generate().expect("peer");
        let cache = CasStore::open(dir.join("cas")).expect("cas");

        let job = JobSpec {
            job_id: "job-lan-sparse".into(),
            account_id: "acct-lan-sp".into(),
            submitter_device_id: "sub-1".into(),
            shards: vec![compute_contracts::ShardSpec {
                shard_id: "shard-0".into(),
                ..Default::default()
            }],
            ..JobSpec::default()
        };
        let cmds = HashMap::from([(
            "shard-0".to_string(),
            EncryptedShardCommand {
                image: Some("alpine:3.20".into()),
                command: vec!["true".into()],
                env: Vec::new(),
                sparse_paths: vec!["pkg-03".into()],
                ..EncryptedShardCommand::default()
            },
        )]);
        let files = [
            ManifestInputFile {
                path: "pkg-03/keep.txt",
                executable: false,
                data: b"keep-lan-sparse",
            },
            ManifestInputFile {
                path: "pkg-03-extra/skip.txt",
                executable: false,
                data: b"skip-extra-lan",
            },
            ManifestInputFile {
                path: "pkg-09/other.txt",
                executable: false,
                data: b"skip-other-lan",
            },
        ];

        let (lan_req, job_key, manifest) =
            prepare_lan_job_request(&job, &sub_keys, "peer-1", peer_keys.public(), &files, &cmds)
                .await
                .expect("prepare lan req");

        // M1: Hub/wire SubmitJobRequest carries ZERO plaintext sparse_paths strings.
        let req_json = serde_json::to_string(&lan_req.submit).expect("serialize submit");
        assert!(!req_json.contains("pkg-03"));

        // Drop unrequested inline chunks to prove `stage_lan_manifest` never touches them.
        let mut filtered_inline = lan_req.inline_chunks.clone();
        for entry in &manifest.entries {
            if entry.path != "pkg-03/keep.txt" && entry.path != ".orbyn/shards/shard-0.json" {
                for c in &entry.chunks {
                    filtered_inline.remove(&c.blake3_hex);
                }
            }
        }

        let ws = dir.join("ws");
        std::fs::create_dir_all(&ws).expect("mkdir ws");
        let opened_cmd = stage_lan_manifest(
            &cache,
            &job.account_id,
            &job.job_id,
            "shard-0",
            &job_key,
            &manifest,
            &filtered_inline,
            &ws,
            10 * 1024 * 1024,
        )
        .expect("stage sparse lan manifest");

        assert_eq!(opened_cmd.sparse_paths, vec!["pkg-03"]);
        assert_eq!(
            std::fs::read(ws.join("pkg-03/keep.txt")).expect("read kept"),
            b"keep-lan-sparse"
        );
        assert!(!ws.join("pkg-03-extra").exists());
        assert!(!ws.join("pkg-09").exists());
        assert!(!ws.join(".orbyn").exists());

        let _ = std::fs::remove_dir_all(&dir);
    }
}
