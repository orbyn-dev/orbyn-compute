//! Hub/Node WebSocket protocol messages and Hub HTTP API wire DTOs.

use std::fmt;

use serde::{Deserialize, Serialize};
use ts_rs::TS;

use crate::{
    ApiError, CasDigest, DeviceRole, FailurePolicy, JobKind, JobPriority, JobSpec, JobState,
    LeaseGrant, ManifestRef, NodeBudget, NodeCapabilities, NodeStatus, RegisteredNode, RetryPolicy,
    SandboxKind, ShardSpec, ShardState,
};

/// Per-recipient wrapped symmetric job key sent on submission and forwarded to the assigned node.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(default)]
#[ts(export)]
pub struct WrappedKeyEnvelope {
    pub device_id: String,
    /// Base64url-encoded 32-byte ephemeral X25519 public key.
    pub ephemeral_public: String,
    /// Base64url-encoded `nonce || ciphertext` from `XChaCha20-Poly1305`.
    pub ciphertext: String,
    /// Base64url-encoded 32-byte Ed25519 public signing key of the submitter.
    pub sender_signing_key: String,
    /// Base64url-encoded 64-byte Ed25519 signature over the key-wrap transcript.
    pub signature: String,
}

/// Server challenge sent immediately after a node opens the Hub WebSocket.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(default)]
#[ts(export)]
pub struct NodeConnectChallenge {
    /// Base64url-encoded 32-byte random challenge nonce.
    pub nonce_b64: String,
    #[ts(type = "number")]
    pub issued_at_unix: i64,
    #[ts(type = "number")]
    pub expires_at_unix: i64,
}

/// Active lease reference reported by a reconnecting node for Hub startup grace re-attachment.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(default)]
#[ts(export)]
pub struct ActiveLeaseRef {
    pub job_id: String,
    pub shard_id: String,
    #[ts(type = "number")]
    pub lease_id: u64,
}

/// Trusted-device-issued scoped compute-only worker certificate (`version = 1`, `scopes = ["compute:worker"]`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(default)]
#[ts(export)]
pub struct ScopedWorkerCert {
    pub version: u32,
    pub account_id: String,
    pub worker_device_id: String,
    pub worker_signing_key_b64: String,
    pub worker_agreement_key_b64: String,
    pub issuer_device_id: String,
    pub issuer_signing_key_b64: String,
    pub scopes: Vec<String>,
    #[ts(type = "number")]
    pub issued_at_unix: i64,
    #[ts(type = "number")]
    pub expires_at_unix: i64,
    pub issuer_signature_b64: String,
}

/// Node handshake proof signing `(account_id, device_id, nonce, signed_at_unix)` under
/// `orbyn/compute-connect/v1`.
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(default)]
#[ts(export)]
pub struct NodeConnectProof {
    pub account_id: String,
    pub device_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub device_name: Option<String>,
    pub nonce_b64: String,
    #[ts(type = "number")]
    pub signed_at_unix: i64,
    pub signature_b64: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub bearer_token: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub scoped_cert: Option<ScopedWorkerCert>,
    pub role: DeviceRole,
    pub capabilities: NodeCapabilities,
    pub active_budget: NodeBudget,
    pub active_leases: Vec<ActiveLeaseRef>,
}

impl fmt::Debug for NodeConnectProof {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NodeConnectProof")
            .field("account_id", &self.account_id)
            .field("device_id", &self.device_id)
            .field("device_name", &self.device_name)
            .field("nonce_b64", &self.nonce_b64)
            .field("signed_at_unix", &self.signed_at_unix)
            .field("signature_b64", &self.signature_b64)
            .field(
                "bearer_token",
                &self.bearer_token.as_ref().map(|_| "[redacted]"),
            )
            .field("scoped_cert", &self.scoped_cert)
            .field("role", &self.role)
            .field("capabilities", &self.capabilities)
            .field("active_budget", &self.active_budget)
            .field("active_leases", &self.active_leases)
            .finish()
    }
}

/// Remote control action directed at a worker node.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export)]
pub enum NodeControlAction {
    #[default]
    Pause,
    Drain,
    Resume,
}

/// Classification of a worker-reported shard failure.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export)]
pub enum ShardFailureKind {
    OomKilled,
    #[default]
    NonZeroExit,
    ScratchBreach,
    BadDigest,
    NodePaused,
}

/// WebSocket messages sent from a worker node to the Compute Hub.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(tag = "type", rename_all = "snake_case")]
#[ts(export)]
#[allow(clippy::large_enum_variant)]
pub enum NodeClientMessage {
    Authenticate {
        proof: NodeConnectProof,
    },
    Heartbeat {
        capabilities: NodeCapabilities,
        active_budget: NodeBudget,
        #[serde(default)]
        active_leases: Vec<ActiveLeaseRef>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[ts(optional)]
        device_name: Option<String>,
    },
    LeaseAck {
        job_id: String,
        shard_id: String,
        #[ts(type = "number")]
        lease_id: u64,
    },
    ShardProgress {
        job_id: String,
        shard_id: String,
        #[ts(type = "number")]
        lease_id: u64,
        state: ShardState,
    },
    LogFrame {
        job_id: String,
        shard_id: String,
        #[ts(type = "number")]
        lease_id: u64,
        #[ts(type = "number")]
        seq: u64,
        sealed_frame_b64: String,
    },
    ShardCompleted {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[ts(optional)]
        timings: Option<WorkerTimings>,
        job_id: String,
        shard_id: String,
        #[ts(type = "number")]
        lease_id: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[ts(optional)]
        output_digest: Option<CasDigest>,
        #[ts(type = "number")]
        duration_ms: u64,
    },
    ShardFailed {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[ts(optional)]
        timings: Option<WorkerTimings>,
        job_id: String,
        shard_id: String,
        #[ts(type = "number")]
        lease_id: u64,
        failure_kind: ShardFailureKind,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[ts(optional)]
        exit_code: Option<i32>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[ts(optional)]
        message: Option<String>,
    },
    ShellReady {
        session_id: String,
        node_ephemeral_x25519_pub_b64: String,
        sandbox: SandboxKind,
        node_signature_b64: String,
    },
    ShellOutput {
        session_id: String,
        #[ts(type = "number")]
        seq: u64,
        ciphertext_b64: String,
    },
    ShellClosed {
        session_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[ts(optional)]
        exit_code: Option<i32>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[ts(optional)]
        reason: Option<String>,
    },
    Pong {
        #[ts(type = "number")]
        ts_unix_ms: u64,
    },
}

/// Reference to a completed parent shard's encrypted CAS output staged into `.orbyn-deps/<parent_shard_id>/`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(default)]
#[ts(export)]
pub struct ShardOutputRef {
    pub parent_shard_id: String,
    pub output_digest: CasDigest,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub source_job_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub source_submitter_device_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub source_wrapped_key: Option<WrappedKeyEnvelope>,
}

/// WebSocket messages pushed from the Compute Hub to a worker node.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(tag = "type", rename_all = "snake_case")]
#[ts(export)]
pub enum NodeServerMessage {
    Challenge {
        challenge: NodeConnectChallenge,
    },
    Authenticated {
        device_id: String,
        status: NodeStatus,
        #[serde(default)]
        reattached_leases: Vec<ActiveLeaseRef>,
    },
    LeaseAssign {
        lease: Box<LeaseGrant>,
        job: Box<JobSpec>,
        shard: Box<ShardSpec>,
        wrapped_key: Box<WrappedKeyEnvelope>,
        #[serde(default, skip_serializing_if = "String::is_empty")]
        sealed_manifest_b64: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[ts(optional)]
        manifest: Option<ManifestRef>,
        #[serde(default)]
        parent_outputs: Vec<ShardOutputRef>,
    },
    LeaseRenewAck {
        job_id: String,
        shard_id: String,
        #[ts(type = "number")]
        lease_id: u64,
        #[ts(type = "number")]
        expires_at_unix_ms: u64,
    },
    LeaseRevoked {
        job_id: String,
        shard_id: String,
        #[ts(type = "number")]
        lease_id: u64,
        reason: String,
    },
    CancelShard {
        job_id: String,
        shard_id: String,
        #[ts(type = "number")]
        lease_id: u64,
    },
    Control {
        action: NodeControlAction,
    },
    BudgetUpdate {
        budget: NodeBudget,
    },
    WakeLanPeer {
        target_device_id: String,
        mac_address: String,
    },
    ShellOpen {
        session_id: String,
        account_id: String,
        requester_device_id: String,
        client_ephemeral_x25519_pub_b64: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[ts(optional)]
        image: Option<String>,
        #[ts(type = "number")]
        signed_at_unix: i64,
        client_signature_b64: String,
    },
    ShellInput {
        session_id: String,
        #[ts(type = "number")]
        seq: u64,
        ciphertext_b64: String,
    },
    ShellClose {
        session_id: String,
    },
    Ping {
        #[ts(type = "number")]
        ts_unix_ms: u64,
    },
    Error {
        error: ApiError,
    },
}

/// `POST /v1/jobs`: submits a new compute job with per-recipient wrapped job keys and either a
/// v1 inline `sealed_manifest` or a v2 CAS-backed `manifest` reference.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(default)]
#[ts(export)]
pub struct SubmitJobRequest {
    pub job: JobSpec,
    pub wrapped_keys: Vec<WrappedKeyEnvelope>,
    /// Base64url-encoded sealed [`crate::MerkleManifest`] (v1 inline; omitted for v2).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub sealed_manifest: String,
    /// Optional v2 manifest reference (`{ version: 2, root_tree }`) stored in CAS.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub manifest: Option<ManifestRef>,
}

/// Response to `POST /v1/jobs`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(default)]
#[ts(export)]
pub struct SubmitJobResponse {
    pub job_id: String,
    pub state: JobState,
    pub replayed: bool,
    pub shards: Vec<ShardStatusView>,
}

/// Monotonic phase measurements from the worker. Never substitute host utilization.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(default)]
#[ts(export)]
pub struct WorkerTimings {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional, type = "number")]
    pub setup_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional, type = "number")]
    pub input_fetch_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional, type = "number")]
    pub execution_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional, type = "number")]
    pub output_publish_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional, type = "number")]
    pub cpu_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional, type = "number")]
    pub peak_memory_bytes: Option<u64>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export)]
pub enum ShardDelivery {
    Executed,
    Joined,
    Reused,
}

/// Per-shard status returned inside [`SubmitJobResponse`] and [`JobStatusResponse`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(default)]
#[ts(export)]
pub struct ShardStatusView {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub timings: Option<WorkerTimings>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional, type = "number")]
    pub queue_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional, type = "number")]
    pub first_failure_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub delivery: Option<ShardDelivery>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub producer_device_id: Option<String>,
    // Worker elapsed time. Absent on cache hits and legacy Hubs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional, type = "number")]
    pub duration_ms: Option<u64>,
    pub shard_id: String,
    pub shard_index: u32,
    pub state: ShardState,
    pub attempt: u32,
    pub max_attempts: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional, type = "number")]
    pub lease_id: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub assigned_device_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub output_digest: Option<CasDigest>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub exit_code: Option<i32>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub cache_hit: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub cached_from_job_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub cached_submitter_device_id: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cached_wrapped_keys: Vec<WrappedKeyEnvelope>,
}

/// Compact summary entry returned by `GET /v1/jobs`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(default)]
#[ts(export)]
pub struct JobSummaryView {
    pub job_id: String,
    pub state: JobState,
    pub kind: JobKind,
    pub priority: JobPriority,
    pub shard_count: u32,
    pub completed_shards: u32,
    pub failed_shards: u32,
    pub created_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub completed_at: Option<String>,
}

/// `GET /v1/jobs` response.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(default)]
#[ts(export)]
pub struct JobListResponse {
    pub jobs: Vec<JobSummaryView>,
}

/// `GET /v1/jobs/{id}` response.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(default)]
#[ts(export)]
pub struct JobStatusResponse {
    pub job_id: String,
    pub submitter_device_id: String,
    pub state: JobState,
    pub kind: JobKind,
    pub priority: JobPriority,
    pub retry_policy: RetryPolicy,
    pub failure_policy: FailurePolicy,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub manifest_digest: Option<CasDigest>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub sealed_manifest: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub manifest: Option<ManifestRef>,
    pub wrapped_keys: Vec<WrappedKeyEnvelope>,
    pub shards: Vec<ShardStatusView>,
    pub created_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub completed_at: Option<String>,
}

/// Sealed log frame entry returned by `GET /v1/jobs/{id}/logs`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(default)]
#[ts(export)]
pub struct SealedLogFrameView {
    #[serde(default)]
    #[ts(type = "number")]
    pub cursor: u64,
    pub shard_id: String,
    #[ts(type = "number")]
    pub lease_id: u64,
    #[ts(type = "number")]
    pub seq: u64,
    pub sealed_frame_b64: String,
}

/// `GET /v1/jobs/{id}/logs` paginated response.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(default)]
#[ts(export)]
pub struct LogsPageResponse {
    pub job_id: String,
    pub frames: Vec<SealedLogFrameView>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional, type = "number")]
    pub next_cursor: Option<u64>,
    pub has_more: bool,
}

/// `POST /v1/cas/missing` request listing candidate BLAKE3 hex digests.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(default)]
#[ts(export)]
pub struct CasMissingRequest {
    pub digests: Vec<String>,
}

/// `POST /v1/cas/missing` response returning only digests absent from the Hub CAS store.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(default)]
#[ts(export)]
pub struct CasMissingResponse {
    pub missing: Vec<String>,
}

/// `GET /v1/nodes` response.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(default)]
#[ts(export)]
pub struct NodeListResponse {
    pub nodes: Vec<RegisteredNode>,
}

/// `POST /v1/nodes/{id}/control` request to pause, drain, or resume a node.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(default)]
#[ts(export)]
pub struct RemoteNodeControlRequest {
    pub action: NodeControlAction,
}

/// `PUT /v1/nodes/{id}/budget` request (clamped on the target node against its local hard ceiling).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(default)]
#[ts(export)]
pub struct RemoteBudgetUpdateRequest {
    pub budget: NodeBudget,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub max_concurrent_leases: Option<u32>,
}

/// `GET /v1/queue`, `POST /v1/queue/pause`, and `POST /v1/queue/resume` response.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(default)]
#[ts(export)]
pub struct QueueStatusResponse {
    pub paused: bool,
    pub max_queued_jobs: u32,
    pub queued_jobs: u32,
    pub queued_shards: u32,
    pub running_shards: u32,
    pub active_nodes: u32,
    pub total_node_slots: u32,
    pub used_node_slots: u32,
}

/// `POST /v1/jobs/{id}/priority` request.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(default)]
#[ts(export)]
pub struct UpdateJobPriorityRequest {
    pub priority: JobPriority,
}

/// `POST /v1/workers/scoped` request registering a trusted-device-signed compute-only worker.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(default)]
#[ts(export)]
pub struct RegisterScopedWorkerRequest {
    pub cert: ScopedWorkerCert,
}

/// Registered scoped compute-only worker summary returned by `/v1/workers/scoped`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(default)]
#[ts(export)]
pub struct ScopedWorkerView {
    pub worker_device_id: String,
    pub issuer_device_id: String,
    pub scopes: Vec<String>,
    pub expires_at: String,
    pub revoked: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub cert: Option<ScopedWorkerCert>,
}

/// `POST /v1/pairing/codes` request creating a single-use 60-second machine pairing code.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(default)]
#[ts(export)]
pub struct CreatePairingCodeRequest {
    pub engine_url: String,
    pub hub_url: String,
    pub account_email: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub suggested_name: Option<String>,
}

/// `POST /v1/pairing/codes` response returning a short-lived code and copyable CLI command.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(default)]
#[ts(export)]
pub struct CreatePairingCodeResponse {
    pub code: String,
    #[ts(type = "number")]
    pub expires_at_unix_ms: i64,
    pub cli_command: String,
}

/// `POST /v1/pairing/redeem` request redeeming a 60-second pairing code.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(default)]
#[ts(export)]
pub struct RedeemPairingCodeRequest {
    pub code: String,
}

/// `POST /v1/pairing/redeem` response returning non-secret bootstrap coordinates.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(default)]
#[ts(export)]
pub struct RedeemPairingCodeResponse {
    pub account_email: String,
    pub engine_url: String,
    pub hub_url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub suggested_name: Option<String>,
}

/// `POST /v1/nodes/{id}/wake` response summarizing relayed Wake-on-LAN peers.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(default)]
#[ts(export)]
pub struct WakeNodeResponse {
    pub target_device_id: String,
    pub mac_address: String,
    pub relayed_via_nodes: u32,
}

/// Client-to-Hub WebSocket messages on `GET /v1/nodes/{device_id}/shell`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(tag = "type", rename_all = "snake_case")]
#[ts(export)]
pub enum ClientShellMessage {
    Open {
        client_ephemeral_x25519_pub_b64: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[ts(optional)]
        image: Option<String>,
        #[ts(type = "number")]
        signed_at_unix: i64,
        client_signature_b64: String,
    },
    Input {
        #[ts(type = "number")]
        seq: u64,
        ciphertext_b64: String,
    },
    Close,
}

/// Hub-to-Client WebSocket messages on `GET /v1/nodes/{device_id}/shell`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(tag = "type", rename_all = "snake_case")]
#[ts(export)]
pub enum HubShellMessage {
    Ready {
        session_id: String,
        node_ephemeral_x25519_pub_b64: String,
        sandbox: SandboxKind,
        node_signature_b64: String,
    },
    Output {
        session_id: String,
        #[ts(type = "number")]
        seq: u64,
        ciphertext_b64: String,
    },
    Closed {
        session_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[ts(optional)]
        exit_code: Option<i32>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[ts(optional)]
        reason: Option<String>,
    },
    Error {
        error: ApiError,
    },
}

/// Current wire version for [`SignedSubmitterClaim`].
pub const SUBMITTER_CLAIM_VERSION_V1: u32 = 1;
/// Domain-separation context for Ed25519-signed submitter eligibility claims.
pub const CONTEXT_SUBMITTER_CLAIM_V1: &str = "compute-submitter/v1";

/// Device-signed claim advertising that a trusted `Client` or `Both` device may unwrap the
/// account's `compute.objects` AOK. Verified against `orbyn-engine`'s trusted peer list before
/// sealing AOK envelopes.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(default)]
#[ts(export)]
pub struct SignedSubmitterClaim {
    pub version: u32,
    pub account_id: String,
    pub device_id: String,
    pub signing_key_b64: String,
    #[ts(type = "number")]
    pub issued_at_unix: i64,
    pub signature_b64: String,
}

/// `GET /v1/submitter-claims` response returning active submitter claims for the account.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(default)]
#[ts(export)]
pub struct SubmitterClaimsResponse {
    pub claims: Vec<SignedSubmitterClaim>,
}

/// `GET /v1/aok-head` response recording the advisory current `compute.objects` AOK `key_id`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(default)]
#[ts(export)]
pub struct ComputeAokHead {
    pub key_id_b64: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub prev_key_id_b64: Option<String>,
    pub updated_at: String,
}

/// `PUT /v1/aok-head` CAS update request (`prev_key_id_b64` must match current head, or `None` on bootstrap).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(default)]
#[ts(export)]
pub struct UpdateAokHeadRequest {
    pub key_id_b64: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub prev_key_id_b64: Option<String>,
}
