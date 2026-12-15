//! Outbound Hub WebSocket worker loop, self-fencing watchdog, and E2E shard execution.

pub mod cargo_inputs;

use std::collections::{HashMap, HashSet, VecDeque};
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use chrono::Timelike as _;
use compute_contracts::{
    ActiveLeaseRef, CacheMountPolicy, CasDigest, DeviceRole, JobSpec, JobStatusResponse,
    LeaseGrant, LogsPageResponse, MANIFEST_VERSION_V1, MANIFEST_VERSION_V2, MANIFEST_VERSION_V3,
    ManifestRef, MaterializeSyncStats, MerkleManifest, NodeBudget, NodeClientMessage,
    NodeConnectProof, NodeControlAction, NodeListResponse, NodeServerMessage, PolitenessMode,
    RegisteredNode, ScopedWorkerCert, ScopedWorkerView, ShardEdge, ShardFailureKind,
    ShardOutputRef, ShardSpec, ShardState, SubmitJobRequest, SubmitSyncStats, TreeEntryKind,
    TreeObject, WrappedKeyEnvelope,
};
use compute_core::dag::DagPlan;
use compute_core::policy::{build_wol_magic_packet, is_within_quiet_hours};
use compute_core::sparse::{is_path_prefix, normalize_sparse_paths, sparse_path_matches};
use compute_crypto::{
    AccountObjectKey, CONTEXT_WRAP_V1, CasIntegrityError, DeviceKeys, DevicePublic, JobKey,
    MAX_CHUNK_BYTES, MAX_TREE_DEPTH, MAX_TREE_VISITS, ManifestInputFile, ObjectKind, RootCap,
    SealedPayload, TreeObjectV3, TreeV3EntryKind, V3ChunkRef, build_merkle_manifest,
    build_tree_hierarchy_with_workspace_root, build_v3_tree_hierarchy_with_workspace_root,
    chunk_aad, compress_chunk, compute_action_key_hash, decode_and_verify_tree_object,
    decode_and_verify_v3_tree, decode_hex32, decompress_chunk, encode_hex32, flatten_tree_objects,
    flatten_tree_objects_filtered, flatten_v3_tree_objects, flatten_v3_tree_objects_filtered,
    open_object, open_root_cap, seal_root_cap, sign_connect_proof, unwrap_job_key,
    validate_tree_entry_name, verify_file_chunks, verify_merkle_manifest,
    verify_scoped_worker_cert, wrap_job_key,
};
use futures_util::{Sink, SinkExt, Stream, StreamExt, TryStreamExt};
use serde::{Deserialize, Serialize};
use tokio::sync::{Notify, mpsc, watch};
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::cache::CasStore;
use crate::client::{
    BoxFuture, CasTransport, EngineAuthClient, EngineDeviceRecord, HubHttpClient,
    StoredDeviceIdentity, validate_ws_url,
};
use crate::error::NodeError;
use crate::object_store::{
    CacheTierMetrics, LanClientFetcher, LanPeerCircuitRegistry, LanPeerTier,
};
use crate::platform::{clamp_budget_to_host, probe_capabilities};
use crate::policy::{PolicyManager, effective_node_name};
use crate::politeness::{IdleProbe, OsIdleProbe};
use crate::runner::{RunJobRequest, RunOutcome, SandboxRunner, WarmCacheMount};
use crate::warm_cache::PreparedWarmCaches;

const DEFAULT_HEARTBEAT_SECS: u64 = 10;
const WOL_BROADCAST_ADDR: &str = "255.255.255.255:9";
const MAX_WARM_HEARTBEAT_DIGESTS: usize = 256;
const CONTEXT_V3_SHARD_CMD_V1: &str = "orbyn/compute/v3-shard-cmd/v1";

/// Bounded MRU ring tracking safe manifest / v3-tree `object_id`s for scheduler affinity
/// heartbeats, decoupled from [`CasStore`] so v3 `pt_digest`s and leaf chunks are never emitted.
#[derive(Debug, Default)]
pub(crate) struct WarmDigestRing {
    state: Mutex<VecDeque<String>>,
}

impl WarmDigestRing {
    fn record(&self, digests: impl IntoIterator<Item = String>) {
        let Ok(mut q) = self.state.lock() else {
            return;
        };
        for d in digests {
            if let Some(pos) = q.iter().position(|x| x == &d) {
                q.remove(pos);
            }
            q.push_back(d);
            while q.len() > MAX_WARM_HEARTBEAT_DIGESTS {
                q.pop_front();
            }
        }
    }

    fn snapshot_sorted(&self) -> Vec<String> {
        let Ok(q) = self.state.lock() else {
            return Vec::new();
        };
        let mut out: Vec<String> = q.iter().cloned().collect();
        out.sort();
        out
    }
}

/// Derives the job-scoped `/v1/cas` key for a v3 shard's encrypted command blob using `job_key`.
pub(crate) fn v3_shard_command_cas_key(job_key: &JobKey, shard_id: &str) -> String {
    let mut input = Vec::with_capacity(32 + shard_id.len());
    input.extend_from_slice(b"orbyn/compute/v3-cmd-slot/v1\0");
    input.extend_from_slice(shard_id.as_bytes());
    blake3::keyed_hash(job_key.as_bytes(), &input)
        .to_hex()
        .to_string()
}

/// Builds and sends a 102-byte Wake-on-LAN UDP magic packet to `dest`.
pub fn send_wol_packet_to(mac_address: &str, dest: &str) -> Result<usize, NodeError> {
    let packet = build_wol_magic_packet(mac_address)?;
    let socket = std::net::UdpSocket::bind("0.0.0.0:0").map_err(|source| NodeError::Io {
        context: "bind UDP socket for Wake-on-LAN",
        source,
    })?;
    socket.set_broadcast(true).map_err(|source| NodeError::Io {
        context: "enable broadcast on Wake-on-LAN socket",
        source,
    })?;
    socket
        .send_to(&packet, dest)
        .map_err(|source| NodeError::Io {
            context: "send Wake-on-LAN magic packet",
            source,
        })
}
const DEFAULT_WS_IDLE_TIMEOUT_SECS: u64 = 90;
const DEFAULT_SELF_FENCE_MARGIN_SECS: u64 = 5;
const DEFAULT_RECONNECT_MIN_SECS: u64 = 1;
const DEFAULT_RECONNECT_MAX_SECS: u64 = 60;
const DEFAULT_JOB_TIMEOUT_SECS: u64 = 1800;
const DEFAULT_POLITENESS_POLL_SECS: u64 = 2;
const DEFAULT_IDLE_AFTER_SECS: u64 = 300;
const DEFAULT_IDLE_PROBE_TIMEOUT_SECS: u64 = 2;
const MAX_OUTGOING_QUEUE: usize = 4096;
/// Default TTL for cached Engine trusted-device signing keys.
pub const DEFAULT_PEER_KEY_CACHE_TTL: Duration = Duration::from_secs(60);
/// Default bounded concurrency for parallel CAS object uploads.
pub const DEFAULT_CAS_UPLOAD_CONCURRENCY: usize = 8;
/// Maximum allowed concurrency for parallel CAS object uploads.
pub const MAX_CAS_UPLOAD_CONCURRENCY: usize = 32;
/// Default bounded concurrency for parallel CAS object fetches during materialization.
pub const DEFAULT_CAS_FETCH_CONCURRENCY: usize = 8;
/// Maximum allowed concurrency for parallel CAS object fetches during materialization.
pub const MAX_CAS_FETCH_CONCURRENCY: usize = 32;

fn parse_concurrency_env(var: &str, default: usize, max: usize) -> usize {
    std::env::var(var)
        .ok()
        .and_then(|v| v.trim().parse::<usize>().ok())
        .map(|v| v.clamp(1, max))
        .unwrap_or(default)
}

/// Returns the bounded concurrency limit for CAS uploads (`ORBYN_CAS_UPLOAD_CONCURRENCY`, clamped `1..=32`).
pub fn cas_upload_concurrency() -> usize {
    parse_concurrency_env(
        "ORBYN_CAS_UPLOAD_CONCURRENCY",
        DEFAULT_CAS_UPLOAD_CONCURRENCY,
        MAX_CAS_UPLOAD_CONCURRENCY,
    )
}

/// Returns the bounded concurrency limit for CAS fetches (`ORBYN_CAS_FETCH_CONCURRENCY`, clamped `1..=32`).
pub fn cas_fetch_concurrency() -> usize {
    parse_concurrency_env(
        "ORBYN_CAS_FETCH_CONCURRENCY",
        DEFAULT_CAS_FETCH_CONCURRENCY,
        MAX_CAS_FETCH_CONCURRENCY,
    )
}

/// Resolves pinned Ed25519 signing and X25519 agreement public keys for trusted peer devices on this account.
pub trait PeerKeyResolver: Send + Sync {
    fn resolve_signing_key<'a>(
        &'a self,
        submitter_device_id: &'a str,
    ) -> BoxFuture<'a, Result<[u8; 32], NodeError>>;

    fn resolve_agreement_key<'a>(
        &'a self,
        device_id: &'a str,
    ) -> BoxFuture<'a, Result<[u8; 32], NodeError>>;
}

type StaticPeerEntry = ([u8; 32], Option<[u8; 32]>);

/// In-memory pinned peer device key resolver for tests and deterministic harnesses.
#[derive(Default)]
pub struct StaticPeerResolver {
    keys: RwLock<HashMap<String, StaticPeerEntry>>,
}

impl StaticPeerResolver {
    pub fn new(entries: impl IntoIterator<Item = (String, [u8; 32])>) -> Self {
        Self {
            keys: RwLock::new(
                entries
                    .into_iter()
                    .map(|(id, sig)| (id, (sig, None)))
                    .collect(),
            ),
        }
    }

    pub fn from_public_keys(entries: impl IntoIterator<Item = (String, DevicePublic)>) -> Self {
        Self {
            keys: RwLock::new(
                entries
                    .into_iter()
                    .map(|(id, pk)| (id, (pk.signing, Some(pk.agreement))))
                    .collect(),
            ),
        }
    }
}

impl PeerKeyResolver for StaticPeerResolver {
    fn resolve_signing_key<'a>(
        &'a self,
        submitter_device_id: &'a str,
    ) -> BoxFuture<'a, Result<[u8; 32], NodeError>> {
        Box::pin(async move {
            let guard = self
                .keys
                .read()
                .map_err(|_| NodeError::Auth("static peer resolver lock poisoned".into()))?;
            guard
                .get(submitter_device_id)
                .map(|(sig, _)| *sig)
                .ok_or_else(|| {
                    NodeError::Auth(format!(
                        "submitter device `{submitter_device_id}` is not a trusted device"
                    ))
                })
        })
    }

    fn resolve_agreement_key<'a>(
        &'a self,
        device_id: &'a str,
    ) -> BoxFuture<'a, Result<[u8; 32], NodeError>> {
        Box::pin(async move {
            let guard = self
                .keys
                .read()
                .map_err(|_| NodeError::Auth("static peer resolver lock poisoned".into()))?;
            guard
                .get(device_id)
                .and_then(|(_, agr)| *agr)
                .ok_or_else(|| {
                    NodeError::Auth(format!(
                        "peer device `{device_id}` missing pinned agreement key"
                    ))
                })
        })
    }
}

struct CachedPeerKeys {
    keys: HashMap<String, DevicePublic>,
    fetched_at: tokio::time::Instant,
}

/// Caches `Trusted` account device public keys from the Engine API and drops removed devices on refresh.
pub struct EnginePeerResolver {
    engine: Arc<dyn EngineAuthClient>,
    session_token: Zeroizing<String>,
    self_device_id: String,
    self_public: DevicePublic,
    ttl: Duration,
    cache: Mutex<Option<CachedPeerKeys>>,
    refresh_lock: tokio::sync::Mutex<()>,
}

impl EnginePeerResolver {
    pub fn new(
        engine: Arc<dyn EngineAuthClient>,
        identity: &StoredDeviceIdentity,
    ) -> Result<Self, NodeError> {
        let keys = identity.decode_keys()?;
        Ok(Self {
            engine,
            session_token: Zeroizing::new(identity.session_token.clone()),
            self_device_id: identity.device_id.clone(),
            self_public: keys.public(),
            ttl: DEFAULT_PEER_KEY_CACHE_TTL,
            cache: Mutex::new(None),
            refresh_lock: tokio::sync::Mutex::new(()),
        })
    }

    /// Overrides the peer-key cache TTL (defaults to 60 seconds).
    #[must_use]
    pub fn with_ttl(mut self, ttl: Duration) -> Self {
        self.ttl = ttl;
        self
    }

    /// Replaces the cached trusted device map from the Engine `/v1/devices` response,
    /// dropping any devices that were removed or moved out of `trusted`.
    pub async fn refresh(&self) -> Result<(), NodeError> {
        let _refresh_guard = self.refresh_lock.lock().await;
        let devices = self
            .engine
            .list_devices(self.session_token.as_str())
            .await?;
        let mut fresh = HashMap::new();
        for dev in devices {
            if dev.state != "trusted" {
                continue;
            }
            if let (Ok(sig_raw), Ok(agr_raw)) =
                (B64.decode(&dev.signing_key), B64.decode(&dev.agreement_key))
                && let (Ok(signing), Ok(agreement)) = (
                    <[u8; 32]>::try_from(sig_raw.as_slice()),
                    <[u8; 32]>::try_from(agr_raw.as_slice()),
                )
            {
                fresh.insert(dev.id, DevicePublic { signing, agreement });
            }
        }
        fresh.insert(self.self_device_id.clone(), self.self_public);
        let mut guard = self
            .cache
            .lock()
            .map_err(|_| NodeError::Auth("peer key cache lock poisoned".into()))?;
        *guard = Some(CachedPeerKeys {
            keys: fresh,
            fetched_at: tokio::time::Instant::now(),
        });
        Ok(())
    }
}

impl PeerKeyResolver for EnginePeerResolver {
    fn resolve_signing_key<'a>(
        &'a self,
        submitter_device_id: &'a str,
    ) -> BoxFuture<'a, Result<[u8; 32], NodeError>> {
        Box::pin(async move {
            {
                let guard = self
                    .cache
                    .lock()
                    .map_err(|_| NodeError::Auth("peer key cache lock poisoned".into()))?;
                if let Some(entry) = guard.as_ref()
                    && entry.fetched_at.elapsed() < self.ttl
                    && let Some(pk) = entry.keys.get(submitter_device_id)
                {
                    return Ok(pk.signing);
                }
            }
            self.refresh().await?;
            let guard = self
                .cache
                .lock()
                .map_err(|_| NodeError::Auth("peer key cache lock poisoned".into()))?;
            guard
                .as_ref()
                .and_then(|entry| entry.keys.get(submitter_device_id).map(|pk| pk.signing))
                .ok_or_else(|| {
                    NodeError::Auth(format!(
                        "submitter device `{submitter_device_id}` is not a trusted device on this account"
                    ))
                })
        })
    }

    fn resolve_agreement_key<'a>(
        &'a self,
        device_id: &'a str,
    ) -> BoxFuture<'a, Result<[u8; 32], NodeError>> {
        Box::pin(async move {
            {
                let guard = self
                    .cache
                    .lock()
                    .map_err(|_| NodeError::Auth("peer key cache lock poisoned".into()))?;
                if let Some(entry) = guard.as_ref()
                    && entry.fetched_at.elapsed() < self.ttl
                    && let Some(pk) = entry.keys.get(device_id)
                {
                    return Ok(pk.agreement);
                }
            }
            self.refresh().await?;
            let guard = self
                .cache
                .lock()
                .map_err(|_| NodeError::Auth("peer key cache lock poisoned".into()))?;
            guard
                .as_ref()
                .and_then(|entry| entry.keys.get(device_id).map(|pk| pk.agreement))
                .ok_or_else(|| {
                    NodeError::Auth(format!(
                        "peer device `{device_id}` is not a trusted device on this account"
                    ))
                })
        })
    }
}

/// Worker-owned bounded queue of outbound WS messages that survives WebSocket reconnects.
#[derive(Clone, Default)]
pub(crate) struct OutgoingQueue {
    inner: Arc<Mutex<VecDeque<NodeClientMessage>>>,
    notify: Arc<Notify>,
}

impl OutgoingQueue {
    fn evict_one_when_full(queue: &mut VecDeque<NodeClientMessage>) {
        if queue.len() < MAX_OUTGOING_QUEUE {
            return;
        }
        if let Some(pos) = queue
            .iter()
            .position(|m| matches!(m, NodeClientMessage::LogFrame { .. }))
        {
            queue.remove(pos);
        } else {
            queue.pop_front();
        }
    }

    pub(crate) fn push(&self, msg: NodeClientMessage) {
        if let Ok(mut guard) = self.inner.lock() {
            Self::evict_one_when_full(&mut guard);
            guard.push_back(msg);
        }
        self.notify.notify_one();
    }

    fn requeue_front(&self, msg: NodeClientMessage) {
        if let Ok(mut guard) = self.inner.lock() {
            Self::evict_one_when_full(&mut guard);
            guard.push_front(msg);
        }
        self.notify.notify_one();
    }

    pub(crate) fn pop_front(&self) -> Option<NodeClientMessage> {
        self.inner.lock().ok().and_then(|mut g| g.pop_front())
    }
}

/// E2E-encrypted execution command stored inside the job's sealed [`MerkleManifest`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EncryptedShardCommand {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image: Option<String>,
    pub command: Vec<String>,
    #[serde(default)]
    pub env: Vec<(String, String)>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sparse_paths: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cache_policy: Option<CacheMountPolicy>,
}

/// Metadata path prefix inside [`MerkleManifest`] reserved for E2E shard commands.
pub fn shard_command_manifest_path(shard_id: &str) -> String {
    format!(".orbyn/shards/{shard_id}.json")
}

/// Builds the recipient list `(device_id, DevicePublic)` from Engine `/v1/devices` records,
/// always ensuring `self_device_id` is present so the submitter can decrypt logs and artifacts.
pub fn trusted_recipients_from_devices(
    devices: &[EngineDeviceRecord],
    self_device_id: &str,
    self_public: DevicePublic,
) -> Vec<(String, DevicePublic)> {
    let mut recipients = Vec::new();
    for dev in devices {
        if dev.state != "trusted" {
            continue;
        }
        if let (Ok(sig), Ok(agr)) = (B64.decode(&dev.signing_key), B64.decode(&dev.agreement_key))
            && let (Ok(signing), Ok(agreement)) =
                (sig.as_slice().try_into(), agr.as_slice().try_into())
        {
            recipients.push((dev.id.clone(), DevicePublic { signing, agreement }));
        }
    }
    if !recipients.iter().any(|(id, _)| id == self_device_id) {
        recipients.push((self_device_id.to_owned(), self_public));
    }
    recipients
}

/// Verifies active [`ScopedWorkerView`] certificates against trusted Engine device signing keys
/// and returns `(worker_device_id, DevicePublic)` pairs safe to include as `JobKey` recipients.
pub fn verified_scoped_recipients(
    devices: &[EngineDeviceRecord],
    scoped_workers: &[ScopedWorkerView],
    now_unix: i64,
) -> Vec<(String, DevicePublic)> {
    let trusted_signing: HashMap<&str, [u8; 32]> = devices
        .iter()
        .filter(|d| d.state == "trusted")
        .filter_map(|d| {
            let raw = B64.decode(d.signing_key.trim()).ok()?;
            let key: [u8; 32] = raw.as_slice().try_into().ok()?;
            Some((d.id.as_str(), key))
        })
        .collect();

    let mut out = Vec::new();
    for view in scoped_workers {
        if view.revoked {
            continue;
        }
        let Some(cert) = &view.cert else {
            continue;
        };
        if cert.worker_device_id != view.worker_device_id {
            continue;
        }
        let Some(issuer_signing) = trusted_signing.get(cert.issuer_device_id.as_str()) else {
            continue;
        };
        if verify_scoped_worker_cert(cert, issuer_signing, now_unix).is_err() {
            continue;
        }
        if let (Ok(sig_raw), Ok(agr_raw)) = (
            B64.decode(cert.worker_signing_key_b64.trim()),
            B64.decode(cert.worker_agreement_key_b64.trim()),
        ) && let (Ok(signing), Ok(agreement)) = (
            <[u8; 32]>::try_from(sig_raw.as_slice()),
            <[u8; 32]>::try_from(agr_raw.as_slice()),
        ) {
            out.push((
                cert.worker_device_id.clone(),
                DevicePublic { signing, agreement },
            ));
        }
    }
    out
}

/// Computes topological `action_key_hash` values across `shards` and `edges` and populates
/// enabled shards. Supplied hashes are never authoritative.
pub fn populate_action_key_hashes(
    shards: &mut [ShardSpec],
    edges: &[ShardEdge],
    cmds: &HashMap<String, EncryptedShardCommand>,
    workspace_root_blake3_hex: &str,
) -> Result<(), NodeError> {
    populate_action_keys_for_inputs(shards, edges, cmds, workspace_root_blake3_hex, None)
}

// The sparse closure is enforced when the worker materializes the workspace.
// A mutable image, mounted cache or host process may introduce undeclared inputs.
fn input_root(
    cmd: &EncryptedShardCommand,
    constraints: &compute_contracts::ShardConstraints,
    files: Option<&[ManifestInputFile<'_>]>,
    full: &str,
) -> Result<String, NodeError> {
    let pinned = cmd
        .image
        .as_deref()
        .and_then(|s| s.rsplit_once("@sha256:"))
        .is_some_and(|(name, hash)| {
            !name.is_empty() && hash.len() == 64 && hash.bytes().all(|b| b.is_ascii_hexdigit())
        });
    let Some(files) = files.filter(|_| {
        pinned
            && !cmd.sparse_paths.is_empty()
            && cargo_inputs::allows_sparse_key(cmd)
            && cmd.cache_policy.as_ref().is_none_or(|p| !p.enabled)
            && constraints.cache_policy.as_ref().is_none_or(|p| !p.enabled)
            && constraints.sandbox == compute_contracts::SandboxKind::Container
            && !constraints.network_bridge
            && constraints.os.is_some()
            && constraints.arch.is_some()
    }) else {
        return Ok(full.to_owned());
    };
    let selected: Vec<_> = files
        .iter()
        .filter(|f| sparse_path_matches(f.path, false, &cmd.sparse_paths))
        .cloned()
        .collect();
    if selected.is_empty()
        || cmd
            .sparse_paths
            .iter()
            .any(|p| !selected.iter().any(|f| is_path_prefix(p, f.path)))
    {
        return Ok(full.to_owned());
    }
    let (manifest, _) = build_merkle_manifest(&selected, MAX_CHUNK_BYTES)?;
    Ok(format!("sparse-v1:{}", manifest.root_blake3_hex))
}

fn populate_action_keys_for_inputs(
    shards: &mut [ShardSpec],
    edges: &[ShardEdge],
    cmds: &HashMap<String, EncryptedShardCommand>,
    workspace_root_blake3_hex: &str,
    files: Option<&[ManifestInputFile<'_>]>,
) -> Result<(), NodeError> {
    let dag = DagPlan::build(shards, edges).map_err(|e| NodeError::InvalidInput(e.to_string()))?;
    let idx_by_id: HashMap<String, usize> = shards
        .iter()
        .enumerate()
        .map(|(i, s)| (s.shard_id.clone(), i))
        .collect();
    let mut computed: HashMap<String, String> = HashMap::with_capacity(shards.len());

    for shard_id in dag.topological_order() {
        let Some(&idx) = idx_by_id.get(shard_id) else {
            continue;
        };
        let mut canonical_cmd = cmds.get(shard_id).cloned().ok_or_else(|| {
            NodeError::InvalidInput(format!("missing command for shard {shard_id}"))
        })?;
        canonical_cmd.env.sort_by(|a, b| a.0.cmp(&b.0));
        canonical_cmd.sparse_paths = normalize_sparse_paths(&canonical_cmd.sparse_paths)
            .map_err(|e| NodeError::InvalidInput(e.to_string()))?;
        let cmd_bytes = serde_json::to_vec(&canonical_cmd)?;

        let mut canonical_constraints = shards[idx].constraints.clone();
        canonical_constraints.cache_affinity_digests.clear();
        let constraints_bytes = serde_json::to_vec(&canonical_constraints)?;

        let parent_hashes: Vec<(&str, &str)> = dag
            .parents(shard_id)
            .iter()
            .filter_map(|pid| computed.get(pid).map(|h| (pid.as_str(), h.as_str())))
            .collect();

        let hash = compute_action_key_hash(
            &cmd_bytes,
            &input_root(
                &canonical_cmd,
                &canonical_constraints,
                files,
                workspace_root_blake3_hex,
            )?,
            &constraints_bytes,
            &parent_hashes,
        );
        if shards[idx].use_action_cache {
            shards[idx].action_key_hash = hash.clone();
        }
        computed.insert(shard_id.clone(), hash);
    }
    Ok(())
}

pub(crate) fn duration_ms(dur: Duration) -> u64 {
    u64::try_from(dur.as_millis()).unwrap_or(u64::MAX)
}

/// Accumulates sub-millisecond durations and counts while materializing a shard workspace.
#[derive(Debug)]
pub(crate) struct MaterializeStatsAccumulator {
    started_at: Instant,
    chunks_needed: u64,
    chunks_local_hit: u64,
    chunks_lan_hit: u64,
    chunks_hub_fetched: u64,
    trees_needed: u64,
    trees_local_hit: u64,
    trees_lan_hit: u64,
    trees_hub_fetched: u64,
    bytes_fetched_lan: u64,
    bytes_fetched_hub: u64,
    fetch_dur: Duration,
    verify_decrypt_dur: Duration,
    write_dur: Duration,
}

impl Default for MaterializeStatsAccumulator {
    fn default() -> Self {
        Self::new()
    }
}

impl MaterializeStatsAccumulator {
    pub(crate) fn new() -> Self {
        Self {
            started_at: Instant::now(),
            chunks_needed: 0,
            chunks_local_hit: 0,
            chunks_lan_hit: 0,
            chunks_hub_fetched: 0,
            trees_needed: 0,
            trees_local_hit: 0,
            trees_lan_hit: 0,
            trees_hub_fetched: 0,
            bytes_fetched_lan: 0,
            bytes_fetched_hub: 0,
            fetch_dur: Duration::ZERO,
            verify_decrypt_dur: Duration::ZERO,
            write_dur: Duration::ZERO,
        }
    }

    /// Records a local CAS hit; `verify_dur` covers digest verification / decryption only
    /// (local disk read time remains accounted in wall-clock `materialize_ms`).
    pub(crate) fn record_local_hit(&mut self, verify_dur: Duration) {
        self.chunks_needed = self.chunks_needed.saturating_add(1);
        self.chunks_local_hit = self.chunks_local_hit.saturating_add(1);
        self.verify_decrypt_dur += verify_dur;
    }

    pub(crate) fn record_lan_hit(
        &mut self,
        ciphertext_bytes: u64,
        fetch_dur: Duration,
        verify_decrypt_dur: Duration,
    ) {
        self.chunks_needed = self.chunks_needed.saturating_add(1);
        self.chunks_lan_hit = self.chunks_lan_hit.saturating_add(1);
        self.bytes_fetched_lan = self.bytes_fetched_lan.saturating_add(ciphertext_bytes);
        self.fetch_dur += fetch_dur;
        self.verify_decrypt_dur += verify_decrypt_dur;
    }

    pub(crate) fn record_hub_fetch(
        &mut self,
        ciphertext_bytes: u64,
        fetch_dur: Duration,
        verify_decrypt_dur: Duration,
    ) {
        self.chunks_needed = self.chunks_needed.saturating_add(1);
        self.chunks_hub_fetched = self.chunks_hub_fetched.saturating_add(1);
        self.bytes_fetched_hub = self.bytes_fetched_hub.saturating_add(ciphertext_bytes);
        self.fetch_dur += fetch_dur;
        self.verify_decrypt_dur += verify_decrypt_dur;
    }

    pub(crate) fn record_tree_local_hit(&mut self, verify_dur: Duration) {
        self.trees_needed = self.trees_needed.saturating_add(1);
        self.trees_local_hit = self.trees_local_hit.saturating_add(1);
        self.verify_decrypt_dur += verify_dur;
    }

    pub(crate) fn record_tree_lan_hit(
        &mut self,
        ciphertext_bytes: u64,
        fetch_dur: Duration,
        verify_decrypt_dur: Duration,
    ) {
        self.trees_needed = self.trees_needed.saturating_add(1);
        self.trees_lan_hit = self.trees_lan_hit.saturating_add(1);
        self.bytes_fetched_lan = self.bytes_fetched_lan.saturating_add(ciphertext_bytes);
        self.fetch_dur += fetch_dur;
        self.verify_decrypt_dur += verify_decrypt_dur;
    }

    pub(crate) fn record_tree_hub_fetch(
        &mut self,
        ciphertext_bytes: u64,
        fetch_dur: Duration,
        verify_decrypt_dur: Duration,
    ) {
        self.trees_needed = self.trees_needed.saturating_add(1);
        self.trees_hub_fetched = self.trees_hub_fetched.saturating_add(1);
        self.bytes_fetched_hub = self.bytes_fetched_hub.saturating_add(ciphertext_bytes);
        self.fetch_dur += fetch_dur;
        self.verify_decrypt_dur += verify_decrypt_dur;
    }

    pub(crate) fn record_fetch_dur(&mut self, dur: Duration) {
        self.fetch_dur += dur;
    }

    pub(crate) fn record_verify_decrypt(&mut self, dur: Duration) {
        self.verify_decrypt_dur += dur;
    }

    pub(crate) fn record_write(&mut self, dur: Duration) {
        self.write_dur += dur;
    }

    pub(crate) fn finish(&self) -> MaterializeSyncStats {
        MaterializeSyncStats {
            chunks_needed: self.chunks_needed,
            chunks_local_hit: self.chunks_local_hit,
            chunks_lan_hit: self.chunks_lan_hit,
            chunks_hub_fetched: self.chunks_hub_fetched,
            trees_needed: self.trees_needed,
            trees_local_hit: self.trees_local_hit,
            trees_lan_hit: self.trees_lan_hit,
            trees_hub_fetched: self.trees_hub_fetched,
            bytes_fetched_lan: self.bytes_fetched_lan,
            bytes_fetched_hub: self.bytes_fetched_hub,
            fetch_ms: duration_ms(self.fetch_dur),
            verify_decrypt_ms: duration_ms(self.verify_decrypt_dur),
            write_ms: duration_ms(self.write_dur),
            materialize_ms: duration_ms(self.started_at.elapsed()),
        }
    }
}

/// Emits one structured `tracing` event (`target = "compute::sync_stats"`) with counts, bytes,
/// and durations only (never plaintext paths or file names).
pub(crate) fn emit_materialize_sync_stats(
    job_id: &str,
    shard_id: &str,
    lease_id: u64,
    stats: &MaterializeSyncStats,
) {
    tracing::info!(
        target: "compute::sync_stats",
        job_id = %job_id,
        shard_id = %shard_id,
        lease_id = lease_id,
        chunks_needed = stats.chunks_needed,
        chunks_local_hit = stats.chunks_local_hit,
        chunks_lan_hit = stats.chunks_lan_hit,
        chunks_hub_fetched = stats.chunks_hub_fetched,
        trees_needed = stats.trees_needed,
        trees_local_hit = stats.trees_local_hit,
        trees_lan_hit = stats.trees_lan_hit,
        trees_hub_fetched = stats.trees_hub_fetched,
        bytes_fetched_lan = stats.bytes_fetched_lan,
        bytes_fetched_hub = stats.bytes_fetched_hub,
        fetch_ms = stats.fetch_ms,
        verify_decrypt_ms = stats.verify_decrypt_ms,
        write_ms = stats.write_ms,
        materialize_ms = stats.materialize_ms,
        "sync_stats"
    );
}

fn canonicalize_shard_commands_sparse(
    shard_commands: &HashMap<String, EncryptedShardCommand>,
) -> Result<HashMap<String, EncryptedShardCommand>, NodeError> {
    let mut normalized = HashMap::with_capacity(shard_commands.len());
    for (shard_id, cmd) in shard_commands {
        let mut cloned = cmd.clone();
        cloned.sparse_paths = normalize_sparse_paths(&cloned.sparse_paths)
            .map_err(|e| NodeError::InvalidInput(e.to_string()))?;
        normalized.insert(shard_id.clone(), cloned);
    }
    Ok(normalized)
}

fn encode_shard_commands(
    shard_commands: &HashMap<String, EncryptedShardCommand>,
) -> Result<Vec<(String, Vec<u8>)>, NodeError> {
    let mut encoded_cmds = Vec::with_capacity(shard_commands.len());
    for (shard_id, cmd) in shard_commands {
        let bytes = serde_json::to_vec(cmd)?;
        encoded_cmds.push((shard_command_manifest_path(shard_id), bytes));
    }
    Ok(encoded_cmds)
}

fn wrap_job_key_for_recipients(
    job_id: &str,
    submitter_keys: &DeviceKeys,
    recipients: &[(String, DevicePublic)],
    job_key: &JobKey,
) -> Result<Vec<WrappedKeyEnvelope>, NodeError> {
    let sender_signing_b64 = B64.encode(submitter_keys.public().signing);
    let mut wrapped_keys = Vec::with_capacity(recipients.len());
    for (device_id, recipient_pub) in recipients {
        let wrapped = wrap_job_key(
            submitter_keys,
            recipient_pub,
            CONTEXT_WRAP_V1,
            job_id.as_bytes(),
            job_key,
        )?;
        wrapped_keys.push(WrappedKeyEnvelope {
            device_id: device_id.clone(),
            ephemeral_public: B64.encode(wrapped.ephemeral),
            ciphertext: B64.encode(wrapped.sealed.to_bytes()),
            sender_signing_key: sender_signing_b64.clone(),
            signature: B64.encode(wrapped.signature),
        });
    }
    Ok(wrapped_keys)
}

/// Builds, encrypts, and uploads workspace + command chunks and v2 [`TreeObject`]s for a [`SubmitJobRequest`].
///
/// The Hub receives only `JobSpec`, per-recipient `WrappedKeyEnvelope`s, a `{ version: 2, root_tree }`
/// [`ManifestRef`], and sealed CAS objects.
pub async fn prepare_and_upload_job(
    job: &JobSpec,
    submitter_keys: &DeviceKeys,
    recipients: &[(String, DevicePublic)],
    workspace_files: &[ManifestInputFile<'_>],
    shard_commands: &HashMap<String, EncryptedShardCommand>,
    cas: &dyn CasTransport,
) -> Result<(SubmitJobRequest, JobKey), NodeError> {
    let (req, job_key, _stats) = prepare_and_upload_job_with_stats(
        job,
        submitter_keys,
        recipients,
        workspace_files,
        shard_commands,
        cas,
    )
    .await?;
    Ok((req, job_key))
}

/// Returns `true` when shareable, non-revoked nodes exist on the account and none advertise `version`.
fn active_nodes_lack_manifest_version(nodes: &[RegisteredNode], version: u32) -> bool {
    let active_shareable: Vec<&RegisteredNode> = nodes
        .iter()
        .filter(|n| n.status != compute_contracts::NodeStatus::Revoked && n.budget.sharing_enabled)
        .collect();
    !active_shareable.is_empty()
        && !active_shareable
            .iter()
            .any(|n| n.capabilities.supports_manifest_version(version))
}

/// Returns `true` when shareable, non-revoked nodes exist on the account and none advertise v2 manifest support.
pub fn should_prefer_v1_manifest(nodes: &[RegisteredNode]) -> bool {
    active_nodes_lack_manifest_version(nodes, MANIFEST_VERSION_V2)
}

/// Returns `true` when shareable, non-revoked nodes exist on the account and none advertise v3 manifest support.
pub fn should_avoid_v3_manifest(nodes: &[RegisteredNode]) -> bool {
    active_nodes_lack_manifest_version(nodes, MANIFEST_VERSION_V3)
}

/// Returns `true` when `err` is a Hub `no_capable_node` rejection eligible for a manifest version fallback retry.
pub fn is_no_capable_node_error(err: &NodeError) -> bool {
    matches!(err, NodeError::Server { status: 400, code, .. } if code == "no_capable_node")
}

/// Prepares and submits a job with rolling-upgrade v3 -> v2 -> v1 compatibility fallback.
#[allow(clippy::too_many_arguments)]
pub async fn prepare_and_submit_with_version_fallback<
    R,
    E,
    FNodes,
    FNodesFut,
    FSubmit,
    FSubmitFut,
    FMapErr,
>(
    job: &JobSpec,
    submitter_keys: &DeviceKeys,
    recipients: &[(String, DevicePublic)],
    workspace_files: &[ManifestInputFile<'_>],
    shard_commands: &HashMap<String, EncryptedShardCommand>,
    aok: Option<&AccountObjectKey>,
    cas: &dyn CasTransport,
    list_nodes: FNodes,
    submit_job: FSubmit,
    is_no_capable: fn(&E) -> bool,
    map_node_err: FMapErr,
) -> Result<(R, JobKey, SubmitSyncStats), E>
where
    FNodes: FnOnce() -> FNodesFut,
    FNodesFut: std::future::Future<Output = Result<NodeListResponse, E>>,
    FSubmit: Fn(SubmitJobRequest) -> FSubmitFut,
    FSubmitFut: std::future::Future<Output = Result<R, E>>,
    FMapErr: Fn(NodeError) -> E,
{
    let nodes = list_nodes().await.ok().map(|l| l.nodes);
    let prefer_v1 = nodes.as_deref().is_some_and(should_prefer_v1_manifest);
    let v3_disabled = std::env::var("ORBYN_COMPUTE_DISABLE_V3_OBJECTS").as_deref() == Ok("1");
    let avoid_v3 =
        v3_disabled || aok.is_none() || nodes.as_deref().is_some_and(should_avoid_v3_manifest);

    if prefer_v1 {
        let (v1_req, v1_key, _manifest, v1_stats) = prepare_and_upload_job_v1_with_stats(
            job,
            submitter_keys,
            recipients,
            workspace_files,
            shard_commands,
            cas,
        )
        .await
        .map_err(&map_node_err)?;
        let resp = submit_job(v1_req).await?;
        return Ok((resp, v1_key, v1_stats));
    }

    if !avoid_v3 && let Some(aok_key) = aok {
        match prepare_and_upload_job_v3_with_stats(
            job,
            submitter_keys,
            recipients,
            workspace_files,
            shard_commands,
            aok_key,
            cas,
        )
        .await
        {
            Ok((v3_req, v3_key, v3_stats)) => match submit_job(v3_req).await {
                Ok(resp) => return Ok((resp, v3_key, v3_stats)),
                Err(err) if is_no_capable(&err) => {
                    // Fall back to v2 (or v1 if v2 also hits no_capable_node).
                }
                Err(err) => return Err(err),
            },
            Err(NodeError::Server {
                status: 404 | 405 | 501,
                ..
            }) => {
                // Older Hub without /v1/objects/* routes: step down cleanly to v2.
            }
            Err(err) => return Err(map_node_err(err)),
        }
    }

    let (v2_req, v2_key, v2_stats) = prepare_and_upload_job_with_stats(
        job,
        submitter_keys,
        recipients,
        workspace_files,
        shard_commands,
        cas,
    )
    .await
    .map_err(&map_node_err)?;

    match submit_job(v2_req).await {
        Ok(resp) => Ok((resp, v2_key, v2_stats)),
        Err(err) if is_no_capable(&err) => {
            let (v1_req, v1_key, _manifest, v1_stats) =
                prepare_and_upload_job_v1_with_key_and_stats(
                    job,
                    submitter_keys,
                    recipients,
                    workspace_files,
                    shard_commands,
                    cas,
                    Some(v2_key),
                )
                .await
                .map_err(&map_node_err)?;
            let resp = submit_job(v1_req).await?;
            Ok((resp, v1_key, v1_stats))
        }
        Err(err) => Err(err),
    }
}

enum CasUploadItem<'a> {
    Chunk {
        blake3_hex: &'a str,
        data: &'a [u8],
    },
    Tree {
        digest: &'a CasDigest,
        tree: &'a TreeObject,
    },
    V3Object {
        oid_hex: String,
        is_tree: bool,
        sealed_bytes: Vec<u8>,
    },
    V3ScopedCommand {
        cas_key: String,
        sealed_bytes: Vec<u8>,
    },
}

enum UploadedObjectKind {
    Chunk,
    Tree,
    ScopedCommand,
}

struct UploadedObjectStats {
    kind: UploadedObjectKind,
    sealed_len: u64,
    seal_dur: Duration,
}

#[derive(Default)]
struct CasUploadBatchStats {
    chunks_uploaded: u64,
    trees_uploaded: u64,
    bytes_uploaded: u64,
    seal_dur: Duration,
    upload_wall_dur: Duration,
}

struct FetchedTreeObject {
    digest: CasDigest,
    tree: TreeObject,
    encoded: Vec<u8>,
    from_lan: bool,
    ciphertext_bytes: u64,
    verify_decrypt_dur: Duration,
}

struct FetchedChunkObject {
    blake3_hex: String,
    plaintext: Vec<u8>,
    from_lan: bool,
    ciphertext_bytes: u64,
    verify_decrypt_dur: Duration,
}

struct FetchedV3Tree {
    oid: [u8; 32],
    pt_digest: [u8; 32],
    tree: TreeObjectV3,
    encoded: Vec<u8>,
    from_lan: bool,
    ciphertext_bytes: u64,
    verify_decrypt_dur: Duration,
}

struct FetchedV3Chunk {
    pt_digest: [u8; 32],
    plaintext: Vec<u8>,
    from_lan: bool,
    ciphertext_bytes: u64,
    verify_decrypt_dur: Duration,
}

async fn upload_single_cas_item<'a>(
    account_id: &'a str,
    job_id: &'a str,
    job_key: &'a JobKey,
    cas: &'a dyn CasTransport,
    item: CasUploadItem<'a>,
) -> Result<UploadedObjectStats, NodeError> {
    match item {
        CasUploadItem::Chunk { blake3_hex, data } => {
            let seal_start = Instant::now();
            let sealed = job_key.seal_chunk(account_id, job_id, data)?;
            let sealed_bytes = sealed.payload.to_bytes();
            let seal_dur = seal_start.elapsed();
            let sealed_len = u64::try_from(sealed_bytes.len()).unwrap_or(u64::MAX);
            cas.put_chunk_scoped(job_id, blake3_hex, sealed_bytes)
                .await?;
            Ok(UploadedObjectStats {
                kind: UploadedObjectKind::Chunk,
                sealed_len,
                seal_dur,
            })
        }
        CasUploadItem::Tree { digest, tree } => {
            let seal_start = Instant::now();
            let (sealed_digest, sealed_tree) = job_key.seal_tree(account_id, job_id, tree)?;
            if &sealed_digest != digest {
                return Err(CasIntegrityError::DigestMismatch {
                    expected: digest.blake3_hex.clone(),
                    actual: sealed_digest.blake3_hex,
                }
                .into());
            }
            let sealed_bytes = sealed_tree.to_bytes();
            let seal_dur = seal_start.elapsed();
            let sealed_len = u64::try_from(sealed_bytes.len()).unwrap_or(u64::MAX);
            cas.put_chunk_scoped(job_id, &digest.blake3_hex, sealed_bytes)
                .await?;
            Ok(UploadedObjectStats {
                kind: UploadedObjectKind::Tree,
                sealed_len,
                seal_dur,
            })
        }
        CasUploadItem::V3Object {
            oid_hex,
            is_tree,
            sealed_bytes,
        } => {
            let sealed_len = u64::try_from(sealed_bytes.len()).unwrap_or(u64::MAX);
            cas.put_object(&oid_hex, sealed_bytes).await?;
            Ok(UploadedObjectStats {
                kind: if is_tree {
                    UploadedObjectKind::Tree
                } else {
                    UploadedObjectKind::Chunk
                },
                sealed_len,
                seal_dur: Duration::ZERO,
            })
        }
        CasUploadItem::V3ScopedCommand {
            cas_key,
            sealed_bytes,
        } => {
            cas.put_chunk_scoped(job_id, &cas_key, sealed_bytes).await?;
            Ok(UploadedObjectStats {
                kind: UploadedObjectKind::ScopedCommand,
                sealed_len: 0,
                seal_dur: Duration::ZERO,
            })
        }
    }
}

/// Uploads missing CAS chunks and tree objects with bounded concurrency (`1..=32`).
///
/// Timing semantics: `upload_wall_dur` records the wall-clock span of the concurrent upload
/// batch (so `SubmitSyncStats::upload_ms` reflects actual elapsed transfer time rather than the
/// sum of overlapping per-object durations), while `seal_dur` sums per-object sealing work.
async fn upload_cas_items_bounded<'a>(
    account_id: &'a str,
    job_id: &'a str,
    job_key: &'a JobKey,
    cas: &'a dyn CasTransport,
    items: Vec<CasUploadItem<'a>>,
    concurrency: usize,
) -> Result<CasUploadBatchStats, NodeError> {
    if items.is_empty() {
        return Ok(CasUploadBatchStats::default());
    }

    let limit = concurrency.clamp(1, MAX_CAS_UPLOAD_CONCURRENCY);
    let wall_start = Instant::now();
    let futs = items
        .into_iter()
        .map(|item| {
            Ok::<_, NodeError>(upload_single_cas_item(
                account_id, job_id, job_key, cas, item,
            ))
        })
        .collect::<Vec<_>>();
    let mut stream = futures_util::stream::iter(futs).try_buffer_unordered(limit);

    let mut stats = CasUploadBatchStats::default();
    while let Some(item_stats) = stream.try_next().await? {
        stats.seal_dur += item_stats.seal_dur;
        stats.bytes_uploaded = stats.bytes_uploaded.saturating_add(item_stats.sealed_len);
        match item_stats.kind {
            UploadedObjectKind::Chunk => {
                stats.chunks_uploaded = stats.chunks_uploaded.saturating_add(1);
            }
            UploadedObjectKind::Tree => {
                stats.trees_uploaded = stats.trees_uploaded.saturating_add(1);
            }
            UploadedObjectKind::ScopedCommand => {}
        }
    }
    stats.upload_wall_dur = wall_start.elapsed();
    Ok(stats)
}

/// Prepares and submits a job with rolling-upgrade v1 compatibility fallback for CLI/Desktop/MCP callers.
#[allow(clippy::too_many_arguments)]
pub async fn prepare_and_submit_with_v1_fallback<
    R,
    E,
    FNodes,
    FNodesFut,
    FSubmit,
    FSubmitFut,
    FMapErr,
>(
    job: &JobSpec,
    submitter_keys: &DeviceKeys,
    recipients: &[(String, DevicePublic)],
    workspace_files: &[ManifestInputFile<'_>],
    shard_commands: &HashMap<String, EncryptedShardCommand>,
    cas: &dyn CasTransport,
    list_nodes: FNodes,
    submit_job: FSubmit,
    is_no_capable: fn(&E) -> bool,
    map_node_err: FMapErr,
) -> Result<(R, JobKey, SubmitSyncStats), E>
where
    FNodes: FnOnce() -> FNodesFut,
    FNodesFut: std::future::Future<Output = Result<NodeListResponse, E>>,
    FSubmit: Fn(SubmitJobRequest) -> FSubmitFut,
    FSubmitFut: std::future::Future<Output = Result<R, E>>,
    FMapErr: Fn(NodeError) -> E,
{
    prepare_and_submit_with_version_fallback(
        job,
        submitter_keys,
        recipients,
        workspace_files,
        shard_commands,
        None,
        cas,
        list_nodes,
        submit_job,
        is_no_capable,
        map_node_err,
    )
    .await
}

/// Builds, encrypts, and uploads v2 workspace trees + chunks while recording [`SubmitSyncStats`].
///
/// Missing objects are uploaded concurrently up to [`cas_upload_concurrency()`]; `upload_ms`
/// measures the wall-clock duration of `/v1/cas/missing` plus the concurrent upload batch.
pub async fn prepare_and_upload_job_with_stats(
    job: &JobSpec,
    submitter_keys: &DeviceKeys,
    recipients: &[(String, DevicePublic)],
    workspace_files: &[ManifestInputFile<'_>],
    shard_commands: &HashMap<String, EncryptedShardCommand>,
    cas: &dyn CasTransport,
) -> Result<(SubmitJobRequest, JobKey, SubmitSyncStats), NodeError> {
    prepare_and_upload_job_with_stats_and_concurrency(
        job,
        submitter_keys,
        recipients,
        workspace_files,
        shard_commands,
        cas,
        cas_upload_concurrency(),
    )
    .await
}

async fn prepare_and_upload_job_with_stats_and_concurrency(
    job: &JobSpec,
    submitter_keys: &DeviceKeys,
    recipients: &[(String, DevicePublic)],
    workspace_files: &[ManifestInputFile<'_>],
    shard_commands: &HashMap<String, EncryptedShardCommand>,
    cas: &dyn CasTransport,
    upload_concurrency: usize,
) -> Result<(SubmitJobRequest, JobKey, SubmitSyncStats), NodeError> {
    let total_start = Instant::now();
    let normalized_commands = canonicalize_shard_commands_sparse(shard_commands)?;
    let files_scanned = u64::try_from(workspace_files.len()).unwrap_or(u64::MAX);
    let bytes_scanned = workspace_files
        .iter()
        .fold(0u64, |acc, f| acc.saturating_add(f.data.len() as u64));

    let hash_start = Instant::now();
    let mut job_with_manifest = job.clone();
    let needs_workspace_root = job_with_manifest.shards.iter().any(|s| s.use_action_cache);

    let encoded_cmds = encode_shard_commands(&normalized_commands)?;
    let extra_cmd_files: Vec<ManifestInputFile<'_>> = encoded_cmds
        .iter()
        .map(|(path, bytes)| ManifestInputFile {
            path,
            executable: false,
            data: bytes,
        })
        .collect();

    let (built, workspace_root) = build_tree_hierarchy_with_workspace_root(
        workspace_files,
        &extra_cmd_files,
        needs_workspace_root,
        MAX_CHUNK_BYTES,
    )?;
    if let Some(ws_root) = workspace_root {
        populate_action_keys_for_inputs(
            &mut job_with_manifest.shards,
            &job_with_manifest.edges,
            &normalized_commands,
            &ws_root.blake3_hex,
            Some(workspace_files),
        )?;
    }
    let hash_dur = hash_start.elapsed();

    let job_key = JobKey::generate()?;

    job_with_manifest.manifest_version = MANIFEST_VERSION_V2;
    job_with_manifest.manifest_digest = Some(built.root_digest.clone());
    job_with_manifest.wrapped_key_recipients =
        recipients.iter().map(|(id, _)| id.clone()).collect();

    let mut seal_dur = Duration::ZERO;
    let mut upload_dur = Duration::ZERO;

    let wrap_start = Instant::now();
    let wrapped_keys = wrap_job_key_for_recipients(
        &job_with_manifest.job_id,
        submitter_keys,
        recipients,
        &job_key,
    )?;
    seal_dur += wrap_start.elapsed();

    let chunks_total = u64::try_from(built.chunks.len()).unwrap_or(u64::MAX);
    let trees_total = u64::try_from(built.trees.len()).unwrap_or(u64::MAX);
    let mut chunks_skipped = 0u64;

    let mut candidate_hashes: Vec<String> =
        Vec::with_capacity(built.chunks.len() + built.trees.len());
    candidate_hashes.extend(built.chunks.iter().map(|c| c.digest.blake3_hex.clone()));
    candidate_hashes.extend(built.trees.iter().map(|(d, _, _)| d.blake3_hex.clone()));

    let missing: HashSet<String> = if candidate_hashes.is_empty() {
        HashSet::new()
    } else {
        let missing_start = Instant::now();
        let list = cas
            .missing_chunks_scoped(&job_with_manifest.job_id, candidate_hashes)
            .await?;
        upload_dur += missing_start.elapsed();
        list.into_iter().collect()
    };

    let mut upload_items: Vec<CasUploadItem<'_>> = Vec::with_capacity(missing.len());
    for chunk in &built.chunks {
        if missing.contains(&chunk.digest.blake3_hex) {
            upload_items.push(CasUploadItem::Chunk {
                blake3_hex: &chunk.digest.blake3_hex,
                data: &chunk.data,
            });
        } else {
            chunks_skipped = chunks_skipped.saturating_add(1);
        }
    }
    for (digest, tree, _) in &built.trees {
        if missing.contains(&digest.blake3_hex) {
            upload_items.push(CasUploadItem::Tree { digest, tree });
        }
    }

    let batch = upload_cas_items_bounded(
        &job_with_manifest.account_id,
        &job_with_manifest.job_id,
        &job_key,
        cas,
        upload_items,
        upload_concurrency,
    )
    .await?;
    seal_dur += batch.seal_dur;
    upload_dur += batch.upload_wall_dur;
    let chunks_missing = batch.chunks_uploaded;
    let trees_uploaded = batch.trees_uploaded;
    let bytes_uploaded = batch.bytes_uploaded;

    let manifest_ref = ManifestRef {
        version: MANIFEST_VERSION_V2,
        root_tree: built.root_digest.clone(),
        sealed_root_cap: None,
    };
    let manifest_ref_bytes = serde_json::to_vec(&manifest_ref)
        .map(|v| u64::try_from(v.len()).unwrap_or(u64::MAX))
        .unwrap_or(0);

    let submit_req = SubmitJobRequest {
        job: job_with_manifest,
        wrapped_keys,
        sealed_manifest: String::new(),
        manifest: Some(manifest_ref),
    };
    let request_bytes = serde_json::to_vec(&submit_req)
        .map(|v| u64::try_from(v.len()).unwrap_or(u64::MAX))
        .unwrap_or(0);

    let stats = SubmitSyncStats {
        files_scanned,
        bytes_scanned,
        manifest_bytes: manifest_ref_bytes,
        chunks_total,
        chunks_missing,
        chunks_skipped,
        bytes_uploaded,
        trees_total,
        trees_uploaded,
        request_bytes,
        scan_ms: 0,
        hash_ms: duration_ms(hash_dur),
        seal_ms: duration_ms(seal_dur),
        upload_ms: duration_ms(upload_dur),
        total_ms: duration_ms(total_start.elapsed()),
    };

    Ok((submit_req, job_key, stats))
}

/// Builds, encrypts (under `aok`), and uploads a v3 account-scoped workspace tree & chunks,
/// while keeping per-shard command specs job-scoped in `/v1/cas` sealed under `JobKey`.
///
/// Missing objects are uploaded concurrently up to [`cas_upload_concurrency()`].
pub async fn prepare_and_upload_job_v3_with_stats(
    job: &JobSpec,
    submitter_keys: &DeviceKeys,
    recipients: &[(String, DevicePublic)],
    workspace_files: &[ManifestInputFile<'_>],
    shard_commands: &HashMap<String, EncryptedShardCommand>,
    aok: &AccountObjectKey,
    cas: &dyn CasTransport,
) -> Result<(SubmitJobRequest, JobKey, SubmitSyncStats), NodeError> {
    prepare_and_upload_job_v3_with_stats_and_concurrency(
        job,
        submitter_keys,
        recipients,
        workspace_files,
        shard_commands,
        aok,
        cas,
        cas_upload_concurrency(),
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn prepare_and_upload_job_v3_with_stats_and_concurrency(
    job: &JobSpec,
    submitter_keys: &DeviceKeys,
    recipients: &[(String, DevicePublic)],
    workspace_files: &[ManifestInputFile<'_>],
    shard_commands: &HashMap<String, EncryptedShardCommand>,
    aok: &AccountObjectKey,
    cas: &dyn CasTransport,
    upload_concurrency: usize,
) -> Result<(SubmitJobRequest, JobKey, SubmitSyncStats), NodeError> {
    let total_start = Instant::now();
    let normalized_commands = canonicalize_shard_commands_sparse(shard_commands)?;
    let files_scanned = u64::try_from(workspace_files.len()).unwrap_or(u64::MAX);
    let bytes_scanned = workspace_files
        .iter()
        .fold(0u64, |acc, f| acc.saturating_add(f.data.len() as u64));

    let mut job_with_manifest = job.clone();
    let needs_workspace_root = job_with_manifest.shards.iter().any(|s| s.use_action_cache);

    let hash_seal_start = Instant::now();
    let subkeys = aok.derive_subkeys(&job.account_id)?;
    let (built, workspace_root) = build_v3_tree_hierarchy_with_workspace_root(
        &job.account_id,
        &subkeys,
        workspace_files,
        &[],
        needs_workspace_root,
        MAX_CHUNK_BYTES,
    )?;
    if let Some(ws_root) = workspace_root {
        populate_action_keys_for_inputs(
            &mut job_with_manifest.shards,
            &job_with_manifest.edges,
            &normalized_commands,
            &ws_root,
            Some(workspace_files),
        )?;
    }

    for shard in &mut job_with_manifest.shards {
        for affinity in &built.top_level_subtree_object_ids {
            if !shard
                .constraints
                .cache_affinity_digests
                .iter()
                .any(|existing| existing == affinity)
            {
                shard
                    .constraints
                    .cache_affinity_digests
                    .push(affinity.clone());
            }
        }
    }

    let job_key = JobKey::generate()?;
    let root_oid_hex = encode_hex32(&built.root_cap.root_object_id);
    let root_digest = CasDigest {
        blake3_hex: root_oid_hex.clone(),
        size_bytes: u64::try_from(built.root_sealed_bytes).unwrap_or(u64::MAX),
    };
    job_with_manifest.manifest_version = MANIFEST_VERSION_V3;
    job_with_manifest.manifest_digest = Some(root_digest.clone());
    job_with_manifest.wrapped_key_recipients =
        recipients.iter().map(|(id, _)| id.clone()).collect();

    let wrapped_keys = wrap_job_key_for_recipients(
        &job_with_manifest.job_id,
        submitter_keys,
        recipients,
        &job_key,
    )?;
    let sealed_root_cap = seal_root_cap(
        &job_key,
        &job_with_manifest.account_id,
        &job_with_manifest.job_id,
        &built.root_cap,
    )?;
    let encoded_cmds = encode_shard_commands(&normalized_commands)?;
    let mut sealed_cmds: Vec<(String, Vec<u8>)> = Vec::with_capacity(normalized_commands.len());
    for shard_id in normalized_commands.keys() {
        let cmd_path = shard_command_manifest_path(shard_id);
        let (_, cmd_bytes) = encoded_cmds
            .iter()
            .find(|(p, _)| p == &cmd_path)
            .ok_or_else(|| NodeError::InvalidInput("missing encoded shard command".into()))?;
        let compressed = compress_chunk(cmd_bytes)?;
        let sealed = job_key.seal(
            CONTEXT_V3_SHARD_CMD_V1,
            &chunk_aad(
                &job_with_manifest.account_id,
                &job_with_manifest.job_id,
                shard_id,
            ),
            &compressed,
        )?;
        let cas_key = v3_shard_command_cas_key(&job_key, shard_id);
        sealed_cmds.push((cas_key, sealed.to_bytes()));
    }
    let hash_seal_dur = hash_seal_start.elapsed();
    let hash_ms = duration_ms(hash_seal_dur) / 2;
    let seal_ms = duration_ms(hash_seal_dur).saturating_sub(hash_ms);

    let chunks_total = u64::try_from(built.chunks.len()).unwrap_or(u64::MAX);
    let trees_total = u64::try_from(built.trees.len()).unwrap_or(u64::MAX);
    let mut chunks_skipped = 0u64;
    let mut upload_dur = Duration::ZERO;

    let mut chunk_entries: Vec<(String, &compute_crypto::SealedObject)> = built
        .chunks
        .iter()
        .map(|c| (encode_hex32(&c.object_id), c))
        .collect();
    chunk_entries.sort_by(|a, b| a.0.cmp(&b.0));

    let mut tree_entries: Vec<(String, &compute_crypto::SealedObject)> = built
        .trees
        .iter()
        .map(|t| (encode_hex32(&t.object_id), t))
        .collect();
    tree_entries.sort_by(|a, b| a.0.cmp(&b.0));

    let mut candidate_ids: Vec<String> =
        Vec::with_capacity(chunk_entries.len() + tree_entries.len());
    candidate_ids.extend(chunk_entries.iter().map(|(id, _)| id.clone()));
    candidate_ids.extend(tree_entries.iter().map(|(id, _)| id.clone()));
    candidate_ids.sort();
    candidate_ids.dedup();

    let missing: HashSet<String> = if candidate_ids.is_empty() {
        HashSet::new()
    } else {
        let missing_start = Instant::now();
        let list = cas.missing_objects(candidate_ids).await?;
        upload_dur += missing_start.elapsed();
        list.into_iter().collect()
    };

    let mut upload_items: Vec<CasUploadItem<'_>> =
        Vec::with_capacity(missing.len() + sealed_cmds.len());
    for (oid_hex, chunk) in &chunk_entries {
        if missing.contains(oid_hex) {
            upload_items.push(CasUploadItem::V3Object {
                oid_hex: oid_hex.clone(),
                is_tree: false,
                sealed_bytes: chunk.payload.to_bytes(),
            });
        } else {
            chunks_skipped = chunks_skipped.saturating_add(1);
        }
    }
    for (oid_hex, tree) in &tree_entries {
        if missing.contains(oid_hex) {
            upload_items.push(CasUploadItem::V3Object {
                oid_hex: oid_hex.clone(),
                is_tree: true,
                sealed_bytes: tree.payload.to_bytes(),
            });
        }
    }
    // Shard commands stay job-scoped in /v1/cas sealed under JobKey (never in account_objects).
    for (cas_key, sealed_bytes) in sealed_cmds {
        upload_items.push(CasUploadItem::V3ScopedCommand {
            cas_key,
            sealed_bytes,
        });
    }

    let batch = upload_cas_items_bounded(
        &job_with_manifest.account_id,
        &job_with_manifest.job_id,
        &job_key,
        cas,
        upload_items,
        upload_concurrency,
    )
    .await?;
    upload_dur += batch.upload_wall_dur;
    let chunks_missing = batch.chunks_uploaded;
    let trees_uploaded = batch.trees_uploaded;
    let bytes_uploaded = batch.bytes_uploaded;

    let manifest_ref = ManifestRef {
        version: MANIFEST_VERSION_V3,
        root_tree: root_digest,
        sealed_root_cap: Some(B64.encode(sealed_root_cap.to_bytes())),
    };
    let manifest_bytes = serde_json::to_vec(&manifest_ref)
        .map(|v| u64::try_from(v.len()).unwrap_or(u64::MAX))
        .unwrap_or(0);

    let submit_req = SubmitJobRequest {
        job: job_with_manifest,
        wrapped_keys,
        sealed_manifest: String::new(),
        manifest: Some(manifest_ref),
    };
    let request_bytes = serde_json::to_vec(&submit_req)
        .map(|v| u64::try_from(v.len()).unwrap_or(u64::MAX))
        .unwrap_or(0);

    let stats = SubmitSyncStats {
        files_scanned,
        bytes_scanned,
        manifest_bytes,
        chunks_total,
        chunks_missing,
        chunks_skipped,
        bytes_uploaded,
        trees_total,
        trees_uploaded,
        request_bytes,
        scan_ms: 0,
        hash_ms,
        seal_ms,
        upload_ms: duration_ms(upload_dur),
        total_ms: duration_ms(total_start.elapsed()),
    };

    Ok((submit_req, job_key, stats))
}

/// Legacy v1 inline-manifest builder kept for offline LAN requests, backwards-compat tests, and v1 fallback.
pub async fn prepare_and_upload_job_v1_with_stats(
    job: &JobSpec,
    submitter_keys: &DeviceKeys,
    recipients: &[(String, DevicePublic)],
    workspace_files: &[ManifestInputFile<'_>],
    shard_commands: &HashMap<String, EncryptedShardCommand>,
    cas: &dyn CasTransport,
) -> Result<(SubmitJobRequest, JobKey, MerkleManifest, SubmitSyncStats), NodeError> {
    prepare_and_upload_job_v1_with_key_and_stats(
        job,
        submitter_keys,
        recipients,
        workspace_files,
        shard_commands,
        cas,
        None,
    )
    .await
}

/// Variant of [`prepare_and_upload_job_v1_with_stats`] that reuses `existing_key` when retrying a failed v2 submission.
pub async fn prepare_and_upload_job_v1_with_key_and_stats(
    job: &JobSpec,
    submitter_keys: &DeviceKeys,
    recipients: &[(String, DevicePublic)],
    workspace_files: &[ManifestInputFile<'_>],
    shard_commands: &HashMap<String, EncryptedShardCommand>,
    cas: &dyn CasTransport,
    existing_key: Option<JobKey>,
) -> Result<(SubmitJobRequest, JobKey, MerkleManifest, SubmitSyncStats), NodeError> {
    let total_start = Instant::now();
    let normalized_commands = canonicalize_shard_commands_sparse(shard_commands)?;
    let files_scanned = u64::try_from(workspace_files.len()).unwrap_or(u64::MAX);
    let bytes_scanned = workspace_files
        .iter()
        .fold(0u64, |acc, f| acc.saturating_add(f.data.len() as u64));

    let hash_start = Instant::now();
    let mut job_with_manifest = job.clone();
    if job_with_manifest.shards.iter().any(|s| s.use_action_cache) {
        let (workspace_manifest, _) = build_merkle_manifest(workspace_files, MAX_CHUNK_BYTES)?;
        populate_action_keys_for_inputs(
            &mut job_with_manifest.shards,
            &job_with_manifest.edges,
            &normalized_commands,
            &workspace_manifest.root_blake3_hex,
            Some(workspace_files),
        )?;
    }

    let encoded_cmds = encode_shard_commands(&normalized_commands)?;
    let mut all_files: Vec<ManifestInputFile<'_>> = workspace_files.to_vec();
    for (path, bytes) in &encoded_cmds {
        all_files.push(ManifestInputFile {
            path,
            executable: false,
            data: bytes,
        });
    }

    let (manifest, plain_chunks) = build_merkle_manifest(&all_files, MAX_CHUNK_BYTES)?;
    let hash_dur = hash_start.elapsed();

    let job_key = match existing_key {
        Some(key) => key,
        None => JobKey::generate()?,
    };

    job_with_manifest.manifest_version = MANIFEST_VERSION_V1;
    job_with_manifest.manifest_digest = Some(CasDigest {
        blake3_hex: manifest.root_blake3_hex.clone(),
        size_bytes: manifest.total_bytes,
    });
    job_with_manifest.wrapped_key_recipients =
        recipients.iter().map(|(id, _)| id.clone()).collect();

    let mut seal_dur = Duration::ZERO;
    let mut upload_dur = Duration::ZERO;

    let wrap_start = Instant::now();
    let wrapped_keys = wrap_job_key_for_recipients(
        &job_with_manifest.job_id,
        submitter_keys,
        recipients,
        &job_key,
    )?;
    seal_dur += wrap_start.elapsed();

    let chunks_total = u64::try_from(plain_chunks.len()).unwrap_or(u64::MAX);
    let mut chunks_missing = 0u64;
    let mut chunks_skipped = 0u64;
    let mut bytes_uploaded = 0u64;

    if !plain_chunks.is_empty() {
        let candidate_hashes: Vec<String> = plain_chunks
            .iter()
            .map(|c| c.digest.blake3_hex.clone())
            .collect();
        let missing_start = Instant::now();
        let missing: HashSet<String> = cas
            .missing_chunks_scoped(&job_with_manifest.job_id, candidate_hashes)
            .await?
            .into_iter()
            .collect();
        upload_dur += missing_start.elapsed();

        let mut upload_items: Vec<CasUploadItem<'_>> = Vec::with_capacity(missing.len());
        for chunk in &plain_chunks {
            if missing.contains(&chunk.digest.blake3_hex) {
                upload_items.push(CasUploadItem::Chunk {
                    blake3_hex: &chunk.digest.blake3_hex,
                    data: &chunk.data,
                });
            } else {
                chunks_skipped = chunks_skipped.saturating_add(1);
            }
        }
        let batch = upload_cas_items_bounded(
            &job_with_manifest.account_id,
            &job_with_manifest.job_id,
            &job_key,
            cas,
            upload_items,
            cas_upload_concurrency(),
        )
        .await?;
        seal_dur += batch.seal_dur;
        upload_dur += batch.upload_wall_dur;
        chunks_missing = batch.chunks_uploaded;
        bytes_uploaded = batch.bytes_uploaded;
    }

    let seal_manifest_start = Instant::now();
    let sealed_manifest = job_key.seal_manifest(
        &job_with_manifest.account_id,
        &job_with_manifest.job_id,
        &manifest,
    )?;
    let sealed_manifest_bytes = sealed_manifest.to_bytes();
    let sealed_manifest_b64 = B64.encode(&sealed_manifest_bytes);
    seal_dur += seal_manifest_start.elapsed();

    let submit_req = SubmitJobRequest {
        job: job_with_manifest,
        wrapped_keys,
        sealed_manifest: sealed_manifest_b64,
        manifest: None,
    };
    let request_bytes = serde_json::to_vec(&submit_req)
        .map(|v| u64::try_from(v.len()).unwrap_or(u64::MAX))
        .unwrap_or(0);

    let stats = SubmitSyncStats {
        files_scanned,
        bytes_scanned,
        manifest_bytes: u64::try_from(sealed_manifest_bytes.len()).unwrap_or(u64::MAX),
        chunks_total,
        chunks_missing,
        chunks_skipped,
        bytes_uploaded,
        trees_total: 0,
        trees_uploaded: 0,
        request_bytes,
        scan_ms: 0,
        hash_ms: duration_ms(hash_dur),
        seal_ms: duration_ms(seal_dur),
        upload_ms: duration_ms(upload_dur),
        total_ms: duration_ms(total_start.elapsed()),
    };

    Ok((submit_req, job_key, manifest, stats))
}

/// Optional pinned peer LAN CAS endpoint hint checked prior to Hub CAS downloads.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LanPeerHint {
    pub device_id: String,
    pub endpoint: String,
}

/// Configuration timers and optional politeness/LAN/scoped-worker settings for [`WorkerRuntime`].
#[derive(Clone)]
pub struct WorkerConfig {
    pub heartbeat_interval: Duration,
    pub ws_idle_timeout: Duration,
    pub self_fence_margin: Duration,
    pub reconnect_min: Duration,
    pub reconnect_max: Duration,
    pub politeness_poll_interval: Duration,
    pub idle_after_secs: u64,
    pub idle_probe_timeout: Duration,
    pub pause_on_battery: bool,
    pub docker_available: bool,
    pub idle_probe: Arc<dyn IdleProbe>,
    pub lan_endpoint: Option<String>,
    pub lan_peers: Vec<LanPeerHint>,
    pub scoped_cert: Option<ScopedWorkerCert>,
}

impl fmt::Debug for WorkerConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WorkerConfig")
            .field("heartbeat_interval", &self.heartbeat_interval)
            .field("ws_idle_timeout", &self.ws_idle_timeout)
            .field("self_fence_margin", &self.self_fence_margin)
            .field("reconnect_min", &self.reconnect_min)
            .field("reconnect_max", &self.reconnect_max)
            .field("politeness_poll_interval", &self.politeness_poll_interval)
            .field("idle_after_secs", &self.idle_after_secs)
            .field("idle_probe_timeout", &self.idle_probe_timeout)
            .field("pause_on_battery", &self.pause_on_battery)
            .field("docker_available", &self.docker_available)
            .field("idle_probe", &"IdleProbe(..)")
            .field("lan_endpoint", &self.lan_endpoint)
            .field("lan_peers", &self.lan_peers)
            .field("scoped_cert", &self.scoped_cert)
            .finish()
    }
}

impl Default for WorkerConfig {
    fn default() -> Self {
        Self {
            heartbeat_interval: Duration::from_secs(DEFAULT_HEARTBEAT_SECS),
            ws_idle_timeout: Duration::from_secs(DEFAULT_WS_IDLE_TIMEOUT_SECS),
            self_fence_margin: Duration::from_secs(DEFAULT_SELF_FENCE_MARGIN_SECS),
            reconnect_min: Duration::from_secs(DEFAULT_RECONNECT_MIN_SECS),
            reconnect_max: Duration::from_secs(DEFAULT_RECONNECT_MAX_SECS),
            politeness_poll_interval: Duration::from_secs(DEFAULT_POLITENESS_POLL_SECS),
            idle_after_secs: DEFAULT_IDLE_AFTER_SECS,
            idle_probe_timeout: Duration::from_secs(DEFAULT_IDLE_PROBE_TIMEOUT_SECS),
            pause_on_battery: false,
            docker_available: false,
            idle_probe: Arc::new(OsIdleProbe),
            lan_endpoint: None,
            lan_peers: Vec::new(),
            scoped_cert: None,
        }
    }
}

struct StatusSnapshot {
    role: DeviceRole,
    node_name: String,
    caps: compute_contracts::NodeCapabilities,
    budget: NodeBudget,
    active_leases: Vec<ActiveLeaseRef>,
}

#[derive(Clone)]
struct RunningLeaseHandle {
    lease_ref: ActiveLeaseRef,
    cpu_cores: u32,
    memory_bytes: u64,
    vram_bytes: u64,
    storage_bytes: u64,
    deadline_tx: watch::Sender<u64>,
    cancel_tx: watch::Sender<bool>,
    preempt_cancelled: Arc<AtomicBool>,
}

/// Long-lived worker daemon coordinating WebSocket sessions, self-fencing, and E2E shard runs.
#[derive(Clone)]
pub struct WorkerRuntime {
    pub identity: StoredDeviceIdentity,
    pub policy: PolicyManager,
    pub cache: CasStore,
    pub cas_transport: Arc<dyn CasTransport>,
    pub peer_keys: Arc<dyn PeerKeyResolver>,
    pub runner: Arc<dyn SandboxRunner>,
    pub config: WorkerConfig,
    pub workspace_root: PathBuf,
    active_leases: Arc<Mutex<HashMap<(String, u64), RunningLeaseHandle>>>,
    warm_ring: Arc<WarmDigestRing>,
    shells: crate::shell::ShellManager,
    outgoing: OutgoingQueue,
    heartbeat_wake: Arc<Notify>,
    preempted: Arc<AtomicBool>,
    lan_circuits: Arc<LanPeerCircuitRegistry>,
    cache_tier_metrics: Arc<CacheTierMetrics>,
}

struct ShellCloseOnDrop<'a>(&'a crate::shell::ShellManager);

impl Drop for ShellCloseOnDrop<'_> {
    fn drop(&mut self) {
        self.0.close_all();
    }
}

impl WorkerRuntime {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        identity: StoredDeviceIdentity,
        policy: PolicyManager,
        cache: CasStore,
        cas_transport: Arc<dyn CasTransport>,
        peer_keys: Arc<dyn PeerKeyResolver>,
        runner: Arc<dyn SandboxRunner>,
        config: WorkerConfig,
        workspace_root: PathBuf,
    ) -> Self {
        Self {
            identity,
            policy,
            cache,
            cas_transport,
            peer_keys,
            runner,
            config,
            workspace_root,
            active_leases: Arc::new(Mutex::new(HashMap::new())),
            warm_ring: Arc::new(WarmDigestRing::default()),
            shells: crate::shell::ShellManager::default(),
            outgoing: OutgoingQueue::default(),
            heartbeat_wake: Arc::new(Notify::new()),
            preempted: Arc::new(AtomicBool::new(false)),
            lan_circuits: Arc::new(LanPeerCircuitRegistry::default()),
            cache_tier_metrics: Arc::new(CacheTierMetrics::new()),
        }
    }

    /// Returns a snapshot of cumulative per-tier CAS telemetry counters (counts & bytes only).
    pub fn cache_tier_stats(&self) -> compute_contracts::CacheTierStats {
        self.cache_tier_metrics.snapshot()
    }

    /// Returns the bounded MRU snapshot of safe warm manifest / v3-tree `object_id`s
    /// (never scanning [`CasStore`] or exposing v3 `pt_digest`s / leaf chunks).
    pub fn warm_ring_digests(&self) -> Vec<String> {
        self.warm_ring.snapshot_sorted()
    }

    /// Returns true if the worker is currently preempted by local politeness or battery policy.
    pub fn is_preempted(&self) -> bool {
        self.preempted.load(Ordering::SeqCst)
    }

    /// Wakes the WebSocket loop to emit an immediate `Heartbeat` with updated policy/leases.
    pub fn trigger_heartbeat(&self) {
        self.heartbeat_wake.notify_one();
    }

    /// Closes all active E2E remote shell sessions cleanly (used on local Pause / SetSharing false).
    pub fn close_all_shells(&self) {
        self.shells.close_all();
    }

    async fn wait_for_watch_true(shutdown: &mut watch::Receiver<bool>) {
        while !*shutdown.borrow() {
            if shutdown.changed().await.is_err() {
                return;
            }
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
            if self.config.scoped_cert.is_none() && !self.identity.session_token.trim().is_empty() {
                let auth_header = format!("Bearer {}", self.identity.session_token)
                    .parse()
                    .map_err(|_| NodeError::Auth("invalid session token characters".into()))?;
                req.headers_mut().insert("Authorization", auth_header);
            }

            let connect_res = tokio::select! {
                res = tokio_tungstenite::connect_async(req) => res,
                _ = Self::wait_for_watch_true(&mut shutdown) => return Ok(()),
            };
            match connect_res {
                Ok((ws_stream, _)) => {
                    attempt = 0;
                    if let Err(err) = self.run_ws_stream(ws_stream, shutdown.clone()).await {
                        tracing::warn!(error = %err, "worker WebSocket session ended");
                    }
                }
                Err(err) => {
                    if let tokio_tungstenite::tungstenite::Error::Http(response) = &err
                        && matches!(response.status().as_u16(), 401 | 403)
                    {
                        self.revoke_desktop_consent().await?;
                    }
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
                _ = Self::wait_for_watch_true(&mut shutdown) => return Ok(()),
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

        let snapshot = self.probe_status_snapshot().await?;

        let auth_msg = NodeClientMessage::Authenticate {
            proof: NodeConnectProof {
                account_id: self.identity.account_id.clone(),
                device_id: self.identity.device_id.clone(),
                device_name: Some(snapshot.node_name),
                nonce_b64: challenge.nonce_b64,
                signed_at_unix,
                signature_b64: B64.encode(sig),
                bearer_token: None,
                scoped_cert: self.config.scoped_cert.clone(),
                role: snapshot.role,
                capabilities: snapshot.caps,
                active_budget: snapshot.budget,
                active_leases: snapshot.active_leases,
            },
        };
        send_ws_json(&mut stream, &auth_msg).await?;

        // 3. Expect Authenticated confirmation & reconcile reattached leases.
        match tokio::time::timeout(self.config.ws_idle_timeout, stream.next()).await {
            Ok(Some(Ok(Message::Text(txt)))) => {
                match serde_json::from_str::<NodeServerMessage>(&txt)? {
                    NodeServerMessage::Authenticated {
                        reattached_leases, ..
                    } => {
                        self.reconcile_reattached_leases(&reattached_leases);
                    }
                    NodeServerMessage::Error { error } => {
                        if matches!(error.code.as_str(), "unauthorized" | "device_not_trusted") {
                            self.revoke_desktop_consent().await?;
                        }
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
        let _shell_guard = ShellCloseOnDrop(&self.shells);
        let mut hb_tick = tokio::time::interval(self.config.heartbeat_interval);
        hb_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut politeness_tick = tokio::time::interval(self.config.politeness_poll_interval);
        politeness_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        politeness_tick.tick().await;
        let mut last_rx = tokio::time::Instant::now();

        loop {
            if *shutdown.borrow() {
                self.cancel_all_leases();
                let _ = stream.close().await;
                return Ok(());
            }

            while let Some(msg) = self.outgoing.pop_front() {
                if let Err(err) = send_ws_json(&mut stream, &msg).await {
                    self.outgoing.requeue_front(msg);
                    return Err(err);
                }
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
                    self.send_heartbeat(&mut stream).await?;
                }
                _ = politeness_tick.tick() => {
                    self.evaluate_politeness().await;
                }
                _ = self.heartbeat_wake.notified() => {
                    self.send_heartbeat(&mut stream).await?;
                }
                _ = self.outgoing.notify.notified() => {}
                incoming = stream.next() => {
                    last_rx = tokio::time::Instant::now();
                    match incoming {
                        Some(Ok(Message::Text(txt))) => {
                            let server_msg: NodeServerMessage = serde_json::from_str(&txt)?;
                            self.handle_server_message(server_msg).await?;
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

    async fn sample_idle_probe(&self) -> (Option<u64>, bool) {
        let probe = self.config.idle_probe.clone();
        let task = tokio::task::spawn_blocking(move || (probe.idle_secs(), probe.on_battery()));
        match tokio::time::timeout(self.config.idle_probe_timeout, task).await {
            Ok(Ok(pair)) => pair,
            Ok(Err(_)) | Err(_) => {
                tracing::warn!("idle/battery probe timed out or failed; using safe fallback");
                (None, false)
            }
        }
    }

    async fn evaluate_politeness(&self) -> (bool, bool, bool) {
        let snap = self.policy.snapshot().await;
        let needs_probe = snap.role.can_share()
            && snap.sharing_enabled
            && (snap.active_budget.politeness_mode == PolitenessMode::IdleOnly
                || self.config.pause_on_battery);
        if !needs_probe {
            if self.preempted.swap(false, Ordering::SeqCst) {
                self.trigger_heartbeat();
            }
            return (false, false, false);
        }

        let (idle_secs, on_battery) = self.sample_idle_probe().await;
        let user_idle = idle_secs.is_some_and(|s| s >= self.config.idle_after_secs);
        let should_preempt = (snap.active_budget.politeness_mode == PolitenessMode::IdleOnly
            && !user_idle)
            || (self.config.pause_on_battery && on_battery);
        let prev = self.preempted.swap(should_preempt, Ordering::SeqCst);
        if should_preempt {
            let newly_preempted = self.preempt_active_leases();
            if !prev || newly_preempted {
                self.trigger_heartbeat();
            }
        } else if prev {
            self.trigger_heartbeat();
        }
        (should_preempt, user_idle, on_battery)
    }

    fn preempt_active_leases(&self) -> bool {
        let mut newly_preempted = false;
        if let Ok(guard) = self.active_leases.lock() {
            for handle in guard.values() {
                if !handle.preempt_cancelled.swap(true, Ordering::SeqCst) {
                    newly_preempted = true;
                }
                let _ = handle.cancel_tx.send(true);
            }
        }
        newly_preempted
    }

    async fn probe_status_snapshot(&self) -> Result<StatusSnapshot, NodeError> {
        let snap = self.policy.snapshot().await;
        let (idle_secs, on_battery) = self.sample_idle_probe().await;
        let user_idle = idle_secs.is_some_and(|s| s >= self.config.idle_after_secs);
        let should_preempt = snap.role.can_share()
            && snap.sharing_enabled
            && ((snap.active_budget.politeness_mode == PolitenessMode::IdleOnly && !user_idle)
                || (self.config.pause_on_battery && on_battery));
        self.preempted.store(should_preempt, Ordering::SeqCst);

        let disk_pressure = self.cache.disk_pressure(snap.ceiling.min_free_disk_bytes);
        let docker_available = self.config.docker_available;
        let warm_digests = self.warm_ring.snapshot_sorted();
        let mut caps = tokio::task::spawn_blocking(move || {
            probe_capabilities(docker_available, warm_digests, disk_pressure)
        })
        .await
        .map_err(|e| NodeError::Ipc(format!("capability probe task failed: {e}")))?;
        caps.user_idle = user_idle;
        caps.on_battery = on_battery;
        caps.lan_endpoint = self.config.lan_endpoint.clone();
        let in_quiet_hours =
            is_within_quiet_hours(&snap.quiet_hours, chrono::Local::now().hour() as u8);
        caps.in_quiet_hours = in_quiet_hours;
        caps.wol_mac_address = snap.wol_mac_address.clone();
        caps.allow_shell = snap.ceiling.allow_shell;
        caps.cache_tier_stats = Some(self.cache_tier_metrics.snapshot());

        let mut budget = clamp_budget_to_host(&snap.active_budget, &caps);
        if should_preempt || in_quiet_hours {
            budget.sharing_enabled = false;
        }
        let effective_role = if self.config.scoped_cert.is_some() {
            DeviceRole::Node
        } else {
            snap.role
        };
        if !effective_role.can_share() {
            budget.sharing_enabled = false;
        }
        let (active_leases, used_cpu, used_mem, used_vram, used_storage) = {
            let guard = self
                .active_leases
                .lock()
                .map_err(|_| NodeError::Ipc("active_leases lock poisoned".into()))?;
            let mut refs = Vec::with_capacity(guard.len());
            let mut cpu = 0u32;
            let mut mem = 0u64;
            let mut vram = 0u64;
            let mut storage = 0u64;
            for h in guard.values() {
                refs.push(h.lease_ref.clone());
                cpu = cpu.saturating_add(h.cpu_cores);
                mem = mem.saturating_add(h.memory_bytes);
                vram = vram.saturating_add(h.vram_bytes);
                storage = storage.saturating_add(h.storage_bytes);
            }
            (refs, cpu, mem, vram, storage)
        };
        caps.active_lease_count = Some(u32::try_from(active_leases.len()).unwrap_or(u32::MAX));
        budget.free_cpu_cores = budget.free_cpu_cores.saturating_sub(used_cpu);
        budget.free_memory_bytes = budget.free_memory_bytes.saturating_sub(used_mem);
        budget.free_vram_bytes = budget.free_vram_bytes.saturating_sub(used_vram);
        budget.free_storage_bytes = budget.free_storage_bytes.saturating_sub(used_storage);
        let node_name =
            effective_node_name(snap.node_name.as_deref(), Some(&self.identity.device_name));
        Ok(StatusSnapshot {
            role: effective_role,
            node_name,
            caps,
            budget,
            active_leases,
        })
    }

    async fn build_heartbeat_message(&self) -> Result<NodeClientMessage, NodeError> {
        let snapshot = self.probe_status_snapshot().await?;
        Ok(NodeClientMessage::Heartbeat {
            capabilities: snapshot.caps,
            active_budget: snapshot.budget,
            active_leases: snapshot.active_leases,
            device_name: Some(snapshot.node_name),
        })
    }

    async fn send_heartbeat<S>(&self, stream: &mut S) -> Result<(), NodeError>
    where
        S: Sink<Message> + Unpin,
        S::Error: std::fmt::Display,
    {
        let msg = self.build_heartbeat_message().await?;
        send_ws_json(stream, &msg).await
    }

    async fn revoke_desktop_consent(&self) -> Result<(), NodeError> {
        self.cancel_all_leases();
        self.close_all_shells();
        self.policy.reconcile_owner("").await
    }

    async fn handle_server_message(&self, msg: NodeServerMessage) -> Result<(), NodeError> {
        match msg {
            NodeServerMessage::Ping { ts_unix_ms } => {
                self.outgoing.push(NodeClientMessage::Pong { ts_unix_ms });
            }
            NodeServerMessage::BudgetUpdate { budget } => {
                // Strictly clamped against local hard ceiling & DeviceRole.
                let _ = self.policy.tighten_budget(budget).await;
                self.trigger_heartbeat();
            }
            NodeServerMessage::WakeLanPeer {
                target_device_id,
                mac_address,
            } => {
                if let Err(err) = build_wol_magic_packet(&mac_address) {
                    tracing::warn!(
                        target_device_id = %target_device_id,
                        error = %err,
                        "ignoring invalid Wake-on-LAN MAC from Hub"
                    );
                } else {
                    let target = target_device_id;
                    let mac = mac_address;
                    let res = tokio::task::spawn_blocking(move || {
                        send_wol_packet_to(&mac, WOL_BROADCAST_ADDR)
                    })
                    .await;
                    match res {
                        Ok(Ok(_)) => {
                            tracing::info!(
                                target_device_id = %target,
                                "relayed Wake-on-LAN magic packet"
                            );
                        }
                        Ok(Err(err)) => {
                            tracing::warn!(
                                target_device_id = %target,
                                error = %err,
                                "failed sending Wake-on-LAN magic packet"
                            );
                        }
                        Err(err) => {
                            tracing::warn!(
                                target_device_id = %target,
                                error = %err,
                                "Wake-on-LAN broadcast task panicked"
                            );
                        }
                    }
                }
            }
            NodeServerMessage::ShellOpen {
                session_id,
                account_id,
                requester_device_id,
                client_ephemeral_x25519_pub_b64,
                image,
                signed_at_unix,
                client_signature_b64,
            } => {
                let snap = self.policy.snapshot().await;
                self.shells
                    .open_session(
                        &self.identity,
                        self.peer_keys.as_ref(),
                        &snap,
                        self.outgoing.clone(),
                        session_id,
                        account_id,
                        requester_device_id,
                        client_ephemeral_x25519_pub_b64,
                        image,
                        signed_at_unix,
                        client_signature_b64,
                    )
                    .await;
            }
            NodeServerMessage::ShellInput {
                session_id,
                seq,
                ciphertext_b64,
            } => {
                self.shells.handle_input(&session_id, seq, ciphertext_b64);
            }
            NodeServerMessage::ShellClose { session_id } => {
                self.shells.close_session(&session_id);
            }
            NodeServerMessage::Control { action } => match action {
                NodeControlAction::Pause => {
                    self.cancel_all_leases();
                    self.shells.close_all();
                    let _ = self
                        .policy
                        .remote_sharing(&self.identity.worker_owner()?, false)
                        .await;
                    self.trigger_heartbeat();
                }
                NodeControlAction::Drain => {
                    let _ = self
                        .policy
                        .remote_sharing(&self.identity.worker_owner()?, false)
                        .await;
                    self.trigger_heartbeat();
                }
                NodeControlAction::Resume => {
                    let snap = self.policy.snapshot().await;
                    if snap.role.can_share() {
                        let _ = self
                            .policy
                            .remote_sharing(&self.identity.worker_owner()?, true)
                            .await;
                    }
                    self.trigger_heartbeat();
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
                manifest,
                parent_outputs,
            } => {
                let snap = self.policy.snapshot().await;
                if snap.role == DeviceRole::Client {
                    self.outgoing.push(NodeClientMessage::ShardFailed {
                        timings: None,
                        job_id: lease.job_id,
                        shard_id: lease.shard_id,
                        lease_id: lease.lease_id,
                        failure_kind: ShardFailureKind::BadDigest,
                        exit_code: None,
                        message: Some("node role=client refuses compute leases".into()),
                    });
                    return Ok(());
                }
                if is_within_quiet_hours(&snap.quiet_hours, chrono::Local::now().hour() as u8) {
                    if let Ok(hb) = self.build_heartbeat_message().await {
                        self.outgoing.push(hb);
                    }
                    self.trigger_heartbeat();
                    self.outgoing.push(NodeClientMessage::ShardFailed {
                        timings: None,
                        job_id: lease.job_id,
                        shard_id: lease.shard_id,
                        lease_id: lease.lease_id,
                        failure_kind: ShardFailureKind::NodePaused,
                        exit_code: None,
                        message: Some("node is within quiet hours".into()),
                    });
                    return Ok(());
                }
                if !snap.sharing_enabled {
                    self.outgoing.push(NodeClientMessage::ShardFailed {
                        timings: None,
                        job_id: lease.job_id,
                        shard_id: lease.shard_id,
                        lease_id: lease.lease_id,
                        failure_kind: ShardFailureKind::NodePaused,
                        exit_code: None,
                        message: Some("node sharing is paused or draining".into()),
                    });
                    return Ok(());
                }
                let (preempted_now, _, _) = self.evaluate_politeness().await;
                if preempted_now {
                    self.outgoing.push(NodeClientMessage::ShardFailed {
                        timings: None,
                        job_id: lease.job_id,
                        shard_id: lease.shard_id,
                        lease_id: lease.lease_id,
                        failure_kind: ShardFailureKind::NodePaused,
                        exit_code: None,
                        message: Some("preempted by local politeness policy".into()),
                    });
                    return Ok(());
                }
                if self.cache.disk_pressure(snap.ceiling.min_free_disk_bytes) {
                    self.outgoing.push(NodeClientMessage::ShardFailed {
                        timings: None,
                        job_id: lease.job_id,
                        shard_id: lease.shard_id,
                        lease_id: lease.lease_id,
                        failure_kind: ShardFailureKind::ScratchBreach,
                        exit_code: None,
                        message: Some("node is under disk_pressure".into()),
                    });
                    return Ok(());
                }
                let max_leases = snap
                    .active_budget
                    .max_concurrent_leases
                    .min(snap.ceiling.max_concurrent_leases)
                    .clamp(1, compute_contracts::MAX_CONCURRENT_LEASES_LIMIT);
                let active_count = self
                    .active_leases
                    .lock()
                    .map(|g| g.len())
                    .unwrap_or(usize::MAX);
                if active_count >= usize::try_from(max_leases).unwrap_or(usize::MAX) {
                    if let Ok(hb) = self.build_heartbeat_message().await {
                        self.outgoing.push(hb);
                    }
                    self.trigger_heartbeat();
                    self.outgoing.push(NodeClientMessage::ShardFailed {
                        timings: None,
                        job_id: lease.job_id,
                        shard_id: lease.shard_id,
                        lease_id: lease.lease_id,
                        failure_kind: ShardFailureKind::NodePaused,
                        exit_code: None,
                        message: Some(format!(
                            "node concurrency cap reached ({active_count}/{max_leases} active leases)"
                        )),
                    });
                    return Ok(());
                }

                self.spawn_lease_task(
                    *lease,
                    *job,
                    *shard,
                    *wrapped_key,
                    sealed_manifest_b64,
                    manifest,
                    parent_outputs,
                );
            }
            NodeServerMessage::Error { error }
                if matches!(error.code.as_str(), "unauthorized" | "device_not_trusted") =>
            {
                self.revoke_desktop_consent().await?;
                return Err(NodeError::NotSignedIn);
            }
            NodeServerMessage::Challenge { .. }
            | NodeServerMessage::Authenticated { .. }
            | NodeServerMessage::Error { .. } => {}
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn spawn_lease_task(
        &self,
        lease: LeaseGrant,
        job: JobSpec,
        shard: ShardSpec,
        wrapped_key: WrappedKeyEnvelope,
        sealed_manifest_b64: String,
        manifest: Option<ManifestRef>,
        parent_outputs: Vec<ShardOutputRef>,
    ) {
        let (deadline_tx, mut deadline_rx) = watch::channel(lease.expires_at_unix_ms);
        let (cancel_tx, cancel_rx) = watch::channel(false);
        let preempt_cancelled = Arc::new(AtomicBool::new(false));
        let key = (lease.shard_id.clone(), lease.lease_id);
        let handle = RunningLeaseHandle {
            lease_ref: ActiveLeaseRef {
                job_id: lease.job_id.clone(),
                shard_id: lease.shard_id.clone(),
                lease_id: lease.lease_id,
            },
            cpu_cores: shard.constraints.min_cpu_cores,
            memory_bytes: shard.constraints.min_ram_bytes,
            vram_bytes: shard.constraints.min_vram_bytes,
            storage_bytes: shard.constraints.min_storage_bytes,
            deadline_tx,
            cancel_tx: cancel_tx.clone(),
            preempt_cancelled: preempt_cancelled.clone(),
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
            runtime.outgoing.push(NodeClientMessage::LeaseAck {
                job_id: lease.job_id.clone(),
                shard_id: lease.shard_id.clone(),
                lease_id: lease.lease_id,
            });

            let started_at = std::time::Instant::now();
            let mut timings = compute_contracts::WorkerTimings::default();
            let result = runtime
                .execute_leased_shard(
                    &mut timings,
                    &lease,
                    &job,
                    &shard,
                    &wrapped_key,
                    &sealed_manifest_b64,
                    manifest.as_ref(),
                    &parent_outputs,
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
                        if let Ok(hb) = runtime.build_heartbeat_message().await {
                            runtime.outgoing.push(hb);
                        }
                        runtime.outgoing.push(NodeClientMessage::ShardCompleted {
                            timings: Some(timings),
                            job_id: lease.job_id,
                            shard_id: lease.shard_id,
                            lease_id: lease.lease_id,
                            output_digest,
                            duration_ms,
                        });
                    }
                }
                Ok(LeaseExecutionOutcome::Failed {
                    kind,
                    exit_code,
                    message,
                }) => {
                    if !*cancel_rx.borrow() {
                        if let Ok(hb) = runtime.build_heartbeat_message().await {
                            runtime.outgoing.push(hb);
                        }
                        runtime.outgoing.push(NodeClientMessage::ShardFailed {
                            timings: Some(timings),
                            job_id: lease.job_id,
                            shard_id: lease.shard_id,
                            lease_id: lease.lease_id,
                            failure_kind: kind,
                            exit_code,
                            message: Some(message),
                        });
                    }
                }
                Ok(LeaseExecutionOutcome::Cancelled) => {
                    if preempt_cancelled.load(Ordering::SeqCst) {
                        if let Ok(hb) = runtime.build_heartbeat_message().await {
                            runtime.outgoing.push(hb);
                        }
                        runtime.outgoing.push(NodeClientMessage::ShardFailed {
                            timings: Some(timings),
                            job_id: lease.job_id,
                            shard_id: lease.shard_id,
                            lease_id: lease.lease_id,
                            failure_kind: ShardFailureKind::NodePaused,
                            exit_code: None,
                            message: Some("preempted by local politeness policy".into()),
                        });
                    } else {
                        tracing::info!(
                            job_id = %lease.job_id,
                            shard_id = %lease.shard_id,
                            lease_id = lease.lease_id,
                            "shard execution cancelled or self-fenced; output discarded"
                        );
                    }
                }
                Err(err) => {
                    if preempt_cancelled.load(Ordering::SeqCst) && *cancel_rx.borrow() {
                        if let Ok(hb) = runtime.build_heartbeat_message().await {
                            runtime.outgoing.push(hb);
                        }
                        runtime.outgoing.push(NodeClientMessage::ShardFailed {
                            timings: Some(timings),
                            job_id: lease.job_id,
                            shard_id: lease.shard_id,
                            lease_id: lease.lease_id,
                            failure_kind: ShardFailureKind::NodePaused,
                            exit_code: None,
                            message: Some("preempted by local politeness policy".into()),
                        });
                    } else if !*cancel_rx.borrow() {
                        if let Ok(hb) = runtime.build_heartbeat_message().await {
                            runtime.outgoing.push(hb);
                        }
                        let kind = match &err {
                            NodeError::Cas(_) | NodeError::Crypto(_) | NodeError::Auth(_) => {
                                ShardFailureKind::BadDigest
                            }
                            _ => ShardFailureKind::NonZeroExit,
                        };
                        runtime.outgoing.push(NodeClientMessage::ShardFailed {
                            timings: Some(timings),
                            job_id: lease.job_id,
                            shard_id: lease.shard_id,
                            lease_id: lease.lease_id,
                            failure_kind: kind,
                            exit_code: None,
                            message: Some(err.to_string()),
                        });
                    }
                }
            }
        });
    }

    async fn wait_for_cancel_true(cancel_rx: &mut watch::Receiver<bool>) {
        loop {
            if *cancel_rx.borrow_and_update() {
                return;
            }
            if cancel_rx.changed().await.is_err() {
                std::future::pending::<()>().await;
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn execute_leased_shard(
        &self,
        timings: &mut compute_contracts::WorkerTimings,
        lease: &LeaseGrant,
        job: &JobSpec,
        shard: &ShardSpec,
        wrapped_key: &WrappedKeyEnvelope,
        sealed_manifest_b64: &str,
        manifest_ref: Option<&ManifestRef>,
        parent_outputs: &[ShardOutputRef],
        cancel_rx: watch::Receiver<bool>,
    ) -> Result<LeaseExecutionOutcome, NodeError> {
        let setup = Instant::now();
        validate_single_segment(&lease.job_id)?;
        validate_single_segment(&lease.shard_id)?;

        self.outgoing.push(NodeClientMessage::ShardProgress {
            job_id: lease.job_id.clone(),
            shard_id: lease.shard_id.clone(),
            lease_id: lease.lease_id,
            state: ShardState::Staging,
        });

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

        // 1. Verify submitter signing key against pinned trusted devices & unwrap per-job key.
        let device_keys = self.identity.decode_keys()?;
        let job_key = unwrap_envelope(
            &device_keys,
            &job.job_id,
            &job.submitter_device_id,
            wrapped_key,
            self.peer_keys.as_ref(),
        )
        .await?;

        let workspace_dir = self.workspace_root.join(format!(
            "{}-{}-{}",
            lease.job_id, lease.shard_id, lease.lease_id
        ));
        std::fs::create_dir_all(&workspace_dir).map_err(|source| NodeError::Io {
            context: "create shard workspace",
            source,
        })?;

        let mut pinned_hashes = Vec::new();
        let mut mat_acc = MaterializeStatsAccumulator::new();
        let mut stage_cancel_rx = cancel_rx.clone();
        let stage_res: Option<Result<EncryptedShardCommand, NodeError>> = if *stage_cancel_rx
            .borrow()
        {
            None
        } else {
            let stage_fut = async {
                // 2-3. Resolve and stage manifest (v3 account-scoped objects, v2 CAS tree, or v1 inline).
                let cmd = if let Some(mref) = manifest_ref
                    && mref.version == MANIFEST_VERSION_V3
                {
                    if let Some(digest) = job.manifest_digest.as_ref()
                        && digest.blake3_hex != mref.root_tree.blake3_hex
                    {
                        return Err(CasIntegrityError::DigestMismatch {
                            expected: digest.blake3_hex.clone(),
                            actual: mref.root_tree.blake3_hex.clone(),
                        }
                        .into());
                    }
                    self.resolve_and_stage_v3_manifest(
                        &job.account_id,
                        &job.job_id,
                        &shard.shard_id,
                        &job_key,
                        mref,
                        &workspace_dir,
                        policy.ceiling.max_storage_bytes,
                        &mut pinned_hashes,
                        &mut mat_acc,
                    )
                    .await?
                } else {
                    let cmd_path = shard_command_manifest_path(&shard.shard_id);
                    if let Some(mref) = manifest_ref {
                        if mref.version != MANIFEST_VERSION_V2 {
                            return Err(NodeError::InvalidInput(format!(
                                "unsupported manifest version {}",
                                mref.version
                            )));
                        }
                        if let Some(digest) = job.manifest_digest.as_ref()
                            && digest.blake3_hex != mref.root_tree.blake3_hex
                        {
                            return Err(CasIntegrityError::DigestMismatch {
                                expected: digest.blake3_hex.clone(),
                                actual: mref.root_tree.blake3_hex.clone(),
                            }
                            .into());
                        }
                        self.resolve_and_stage_v2_manifest(
                            &job.account_id,
                            &job.job_id,
                            &shard.shard_id,
                            &job_key,
                            &mref.root_tree,
                            &workspace_dir,
                            policy.ceiling.max_storage_bytes,
                            &mut pinned_hashes,
                            &mut mat_acc,
                        )
                        .await?
                    } else {
                        let manifest_digest = job.manifest_digest.as_ref().ok_or_else(|| {
                            NodeError::InvalidInput("job missing manifest_digest".into())
                        })?;
                        let sealed_manifest_bytes =
                            B64.decode(sealed_manifest_b64).map_err(|_| {
                                NodeError::InvalidInput("invalid sealed_manifest_b64".into())
                            })?;
                        let dec_start = Instant::now();
                        let sealed_manifest = SealedPayload::from_bytes(&sealed_manifest_bytes)?;
                        let opened = job_key.open_manifest(
                            &job.account_id,
                            &job.job_id,
                            &manifest_digest.blake3_hex,
                            &sealed_manifest,
                        )?;
                        mat_acc.record_verify_decrypt(dec_start.elapsed());
                        if (sealed_manifest_bytes.len() as u64) <= policy.ceiling.max_storage_bytes
                        {
                            let write_start = Instant::now();
                            let _ = self.cache.put_unverified_blob(
                                &manifest_digest.blake3_hex,
                                &sealed_manifest_bytes,
                                policy.ceiling.max_storage_bytes,
                            );
                            mat_acc.record_write(write_start.elapsed());
                        }
                        self.warm_ring.record([manifest_digest.blake3_hex.clone()]);
                        self.materialize_manifest_entries_sparse(
                            &job.account_id,
                            &job.job_id,
                            &job_key,
                            &opened,
                            &workspace_dir,
                            policy.ceiling.max_storage_bytes,
                            &mut pinned_hashes,
                            Some(&cmd_path),
                            None,
                            &mut mat_acc,
                        )
                        .await?
                        .ok_or_else(|| {
                            NodeError::InvalidInput(format!(
                                "sealed manifest missing encrypted execution spec `{cmd_path}`"
                            ))
                        })?
                    }
                };
                if !parent_outputs.is_empty() {
                    self.stage_parent_outputs(
                        &device_keys,
                        &job.account_id,
                        &job.job_id,
                        &job_key,
                        parent_outputs,
                        &workspace_dir,
                        policy.ceiling.max_storage_bytes,
                        &mut pinned_hashes,
                        &mut mat_acc,
                    )
                    .await?;
                }
                Ok::<EncryptedShardCommand, NodeError>(cmd)
            };
            tokio::select! {
                biased;
                _ = Self::wait_for_cancel_true(&mut stage_cancel_rx) => None,
                res = stage_fut => Some(res),
            }
        };

        let exec_cmd = match stage_res {
            Some(Ok(cmd)) => {
                let mat_stats = mat_acc.finish();
                timings.input_fetch_ms = Some(mat_stats.fetch_ms);
                emit_materialize_sync_stats(
                    &lease.job_id,
                    &lease.shard_id,
                    lease.lease_id,
                    &mat_stats,
                );
                cmd
            }
            Some(Err(err)) => {
                for h in pinned_hashes {
                    let _ = self.cache.unpin(&h);
                }
                let _ = std::fs::remove_dir_all(&workspace_dir);
                return Err(err);
            }
            None => {
                for h in pinned_hashes {
                    let _ = self.cache.unpin(&h);
                }
                let _ = std::fs::remove_dir_all(&workspace_dir);
                return Ok(LeaseExecutionOutcome::Cancelled);
            }
        };

        let timeout_secs = shard
            .constraints
            .timeout_secs
            .unwrap_or(DEFAULT_JOB_TIMEOUT_SECS)
            .min(policy.active_budget.max_job_timeout_secs);

        let effective_cache_policy = exec_cmd
            .cache_policy
            .as_ref()
            .or(shard.constraints.cache_policy.as_ref())
            .or(job.cache_policy.as_ref());
        let mut prepared_warm_caches: Option<PreparedWarmCaches> = None;
        let cache_mounts: Vec<WarmCacheMount> = match effective_cache_policy {
            Some(cache_pol) if cache_pol.enabled && !cache_pol.mounts.is_empty() => {
                let prepared = match self
                    .cache
                    .warm_cache()
                    .prepare_mounts(&job.account_id, cache_pol)
                {
                    Ok(prepared) => prepared,
                    Err(err) => {
                        timings.setup_ms = Some(duration_ms(setup.elapsed()));
                        for h in pinned_hashes {
                            let _ = self.cache.unpin(&h);
                        }
                        let _ = std::fs::remove_dir_all(&workspace_dir);
                        return Err(err);
                    }
                };
                let mounts = prepared.mounts.iter().map(WarmCacheMount::from).collect();
                prepared_warm_caches = Some(prepared);
                mounts
            }
            _ => Vec::new(),
        };

        if *cancel_rx.borrow() {
            for h in pinned_hashes {
                let _ = self.cache.unpin(&h);
            }
            let _ = std::fs::remove_dir_all(&workspace_dir);
            return Ok(LeaseExecutionOutcome::Cancelled);
        }

        // 4. Spawn runner and stream sealed logs.
        let (log_tx, mut log_rx) = mpsc::channel::<crate::runner::LogChunk>(64);
        let log_job_id = lease.job_id.clone();
        let log_shard_id = lease.shard_id.clone();
        let log_lease_id = lease.lease_id;
        let log_key = job_key.clone();
        let log_outgoing = self.outgoing.clone();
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
                    log_outgoing.push(NodeClientMessage::LogFrame {
                        job_id: log_job_id.clone(),
                        shard_id: log_shard_id.clone(),
                        lease_id: log_lease_id,
                        seq: seq - 1,
                        sealed_frame_b64: B64.encode(sealed.to_bytes()),
                    });
                }
            }
        });

        let req = RunJobRequest {
            job_id: lease.job_id.clone(),
            shard_id: lease.shard_id.clone(),
            lease_id: lease.lease_id,
            image: exec_cmd.image,
            command: exec_cmd.command,
            env: exec_cmd.env,
            cache_mounts,
            workspace_dir: workspace_dir.clone(),
            sandbox: shard.constraints.sandbox,
            allow_bridge_network: shard.constraints.network_bridge,
            cpu_cores: policy.active_budget.max_cpu_cores.max(1),
            memory_bytes: policy.active_budget.max_memory_bytes,
            max_scratch_bytes: policy.active_budget.max_job_scratch_bytes,
            timeout: Duration::from_secs(timeout_secs.max(1)),
        };

        // Running marks the sandbox handoff. A mount failure is still staging.
        self.outgoing.push(NodeClientMessage::ShardProgress {
            job_id: lease.job_id.clone(),
            shard_id: lease.shard_id.clone(),
            lease_id: lease.lease_id,
            state: ShardState::Running,
        });

        timings.setup_ms = Some(duration_ms(setup.elapsed()));
        let execution = Instant::now();
        let outcome = self.runner.run_shard(req, log_tx, cancel_rx.clone()).await;
        timings.execution_ms = Some(duration_ms(execution.elapsed()));
        let outcome = outcome?;
        let _ = log_task.await;

        let final_outcome = match outcome {
            RunOutcome::Completed { .. } => {
                if *cancel_rx.borrow() {
                    LeaseExecutionOutcome::Cancelled
                } else {
                    self.outgoing.push(NodeClientMessage::ShardProgress {
                        job_id: lease.job_id.clone(),
                        shard_id: lease.shard_id.clone(),
                        lease_id: lease.lease_id,
                        state: ShardState::Uploading,
                    });
                    let publish = Instant::now();
                    let output_digest = self
                        .upload_workspace_outputs(
                            &job.account_id,
                            &job.job_id,
                            &job_key,
                            &workspace_dir,
                            policy.ceiling.max_storage_bytes,
                        )
                        .await?;
                    timings.output_publish_ms = Some(duration_ms(publish.elapsed()));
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

        if let Some(prepared) = prepared_warm_caches.take() {
            prepared.release();
        }
        for h in pinned_hashes {
            let _ = self.cache.unpin(&h);
        }
        let _ = std::fs::remove_dir_all(&workspace_dir);
        Ok(final_outcome)
    }

    fn build_lan_peer_tier(&self, is_tree: bool) -> Option<LanPeerTier> {
        if self.config.lan_peers.is_empty()
            || self
                .config
                .lan_peers
                .iter()
                .all(|hint| self.lan_circuits.is_open(&hint.device_id))
        {
            return None;
        }
        let keys = self.identity.decode_keys().ok()?;
        let client = crate::lan::LanPeerClient::new(&self.identity.device_id, keys)
            .ok()?
            .with_peer_keys(self.peer_keys.clone());
        Some(LanPeerTier::new(
            Arc::new(LanClientFetcher::new(client)),
            self.config.lan_peers.clone(),
            is_tree,
            self.lan_circuits.clone(),
            self.cache_tier_metrics.clone(),
        ))
    }

    async fn fetch_remote_tree_object(
        &self,
        account_id: &str,
        job_id: &str,
        job_key: &JobKey,
        tree_digest: CasDigest,
    ) -> Result<FetchedTreeObject, NodeError> {
        if let Some(lan_tier) = self.build_lan_peer_tier(true)
            && let Some((lan_fetch, (tree, dec_dur))) = lan_tier
                .fetch_verified_with_stats(&tree_digest.blake3_hex, |fetched| {
                    let dec_start = Instant::now();
                    let tree = decode_and_verify_tree_object(&fetched.plaintext, &tree_digest)?;
                    Ok((tree, dec_start.elapsed()))
                })
                .await
        {
            return Ok(FetchedTreeObject {
                digest: tree_digest,
                tree,
                encoded: lan_fetch.plaintext,
                from_lan: true,
                ciphertext_bytes: lan_fetch.ciphertext_bytes,
                verify_decrypt_dur: lan_fetch.verify_decrypt_dur + dec_dur,
            });
        }

        let sealed_bytes = self
            .cas_transport
            .get_chunk_scoped(job_id, &tree_digest.blake3_hex)
            .await?;
        let ciphertext_bytes = u64::try_from(sealed_bytes.len()).unwrap_or(u64::MAX);

        let dec_start = Instant::now();
        let sealed = SealedPayload::from_bytes(&sealed_bytes)?;
        let (tree, encoded) = job_key.open_tree(account_id, job_id, &tree_digest, &sealed)?;
        let verify_decrypt_dur = dec_start.elapsed();

        Ok(FetchedTreeObject {
            digest: tree_digest,
            tree,
            encoded,
            from_lan: false,
            ciphertext_bytes,
            verify_decrypt_dur,
        })
    }

    async fn fetch_remote_chunk(
        &self,
        account_id: &str,
        scope_job_id: &str,
        scope_key: &JobKey,
        blake3_hex: String,
    ) -> Result<FetchedChunkObject, NodeError> {
        if let Some(lan_tier) = self.build_lan_peer_tier(false)
            && let Some((permit, lan_fetch)) = lan_tier.fetch_with_permit(&blake3_hex).await
        {
            permit.record_success();
            return Ok(FetchedChunkObject {
                blake3_hex,
                plaintext: lan_fetch.plaintext,
                from_lan: true,
                ciphertext_bytes: lan_fetch.ciphertext_bytes,
                verify_decrypt_dur: lan_fetch.verify_decrypt_dur,
            });
        }

        let sealed_bytes = self
            .cas_transport
            .get_chunk_scoped(scope_job_id, &blake3_hex)
            .await?;
        let ciphertext_bytes = u64::try_from(sealed_bytes.len()).unwrap_or(u64::MAX);

        let dec_start = Instant::now();
        let sealed = SealedPayload::from_bytes(&sealed_bytes)?;
        let opened = scope_key.open_chunk(account_id, scope_job_id, &blake3_hex, &sealed)?;
        let verify_decrypt_dur = dec_start.elapsed();

        Ok(FetchedChunkObject {
            blake3_hex,
            plaintext: opened,
            from_lan: false,
            ciphertext_bytes,
            verify_decrypt_dur,
        })
    }

    /// Fetches or loads and verifies a single v2 [`TreeObject`], pinning it in the local cache and
    /// recording tier/fetch metrics.
    #[allow(clippy::too_many_arguments)]
    async fn fetch_or_load_v2_tree(
        &self,
        account_id: &str,
        job_id: &str,
        job_key: &JobKey,
        digest: &CasDigest,
        max_storage_bytes: u64,
        pinned_hashes: &mut Vec<String>,
        stats: &mut MaterializeStatsAccumulator,
    ) -> Result<(TreeObject, u64), NodeError> {
        self.cache.pin(&digest.blake3_hex)?;
        pinned_hashes.push(digest.blake3_hex.clone());
        if self.cache.contains(&digest.blake3_hex) {
            let raw = self.cache.get_raw(&digest.blake3_hex)?;
            let dec_start = Instant::now();
            let tree = match decode_and_verify_tree_object(&raw, digest) {
                Ok(tree) => {
                    stats.record_tree_local_hit(dec_start.elapsed());
                    self.cache_tier_metrics.record_local_hit(raw.len() as u64);
                    tree
                }
                Err(err) => {
                    let _ = self.cache.remove_blob(&digest.blake3_hex);
                    return Err(err.into());
                }
            };
            return Ok((tree, raw.len() as u64));
        }

        let fetch_start = Instant::now();
        let fetched = self
            .fetch_remote_tree_object(account_id, job_id, job_key, digest.clone())
            .await?;
        let fetch_dur = fetch_start.elapsed();
        if fetched.from_lan {
            stats.record_tree_lan_hit(
                fetched.ciphertext_bytes,
                fetch_dur,
                fetched.verify_decrypt_dur,
            );
            self.cache_tier_metrics
                .record_lan_hit(fetched.ciphertext_bytes);
        } else {
            stats.record_tree_hub_fetch(
                fetched.ciphertext_bytes,
                fetch_dur,
                fetched.verify_decrypt_dur,
            );
            self.cache_tier_metrics
                .record_hub_fetch(fetched.ciphertext_bytes);
        }
        let encoded_len = fetched.encoded.len() as u64;
        if encoded_len <= max_storage_bytes {
            let write_start = Instant::now();
            self.cache.put_unverified_blob(
                &fetched.digest.blake3_hex,
                &fetched.encoded,
                max_storage_bytes,
            )?;
            stats.record_write(write_start.elapsed());
        }
        Ok((fetched.tree, encoded_len))
    }

    /// Resolves a v2 manifest by first opening the E2E-encrypted [`EncryptedShardCommand`]
    /// at `.orbyn/shards/<shard_id>.json` so `cmd.sparse_paths` drives want-only subtree BFS and
    /// chunk materialization while remaining completely blind to the Hub.
    #[allow(clippy::too_many_arguments)]
    async fn resolve_and_stage_v2_manifest(
        &self,
        account_id: &str,
        job_id: &str,
        shard_id: &str,
        job_key: &JobKey,
        root_tree: &CasDigest,
        workspace_dir: &Path,
        max_storage_bytes: u64,
        pinned_hashes: &mut Vec<String>,
        stats: &mut MaterializeStatsAccumulator,
    ) -> Result<EncryptedShardCommand, NodeError> {
        let cmd_path = shard_command_manifest_path(shard_id);
        let mut preloaded_trees: HashMap<String, (TreeObject, u64)> = HashMap::new();
        let (root_obj, root_len) = self
            .fetch_or_load_v2_tree(
                account_id,
                job_id,
                job_key,
                root_tree,
                max_storage_bytes,
                pinned_hashes,
                stats,
            )
            .await?;
        preloaded_trees.insert(root_tree.blake3_hex.clone(), (root_obj.clone(), root_len));

        let mut cur_obj = root_obj;
        for dir_name in [".orbyn", "shards"] {
            let next_digest = cur_obj
                .entries
                .iter()
                .find(|e| e.kind == TreeEntryKind::Dir && e.name == dir_name)
                .and_then(|e| e.tree.clone())
                .ok_or_else(|| {
                    NodeError::InvalidInput(format!(
                        "sealed manifest missing encrypted execution spec `{cmd_path}`"
                    ))
                })?;
            let (next_obj, _) =
                if let Some((cached, cached_len)) = preloaded_trees.get(&next_digest.blake3_hex) {
                    if next_digest.size_bytes != *cached_len {
                        return Err(CasIntegrityError::TotalBytesMismatch {
                            expected: *cached_len,
                            actual: next_digest.size_bytes,
                        }
                        .into());
                    }
                    (cached.clone(), *cached_len)
                } else {
                    let loaded = self
                        .fetch_or_load_v2_tree(
                            account_id,
                            job_id,
                            job_key,
                            &next_digest,
                            max_storage_bytes,
                            pinned_hashes,
                            stats,
                        )
                        .await?;
                    preloaded_trees.insert(next_digest.blake3_hex.clone(), loaded.clone());
                    loaded
                };
            cur_obj = next_obj;
        }

        let cmd_file_name = format!("{shard_id}.json");
        let cmd_tree_entry = cur_obj
            .entries
            .iter()
            .find(|e| e.kind == TreeEntryKind::File && e.name == cmd_file_name)
            .ok_or_else(|| {
                NodeError::InvalidInput(format!(
                    "sealed manifest missing encrypted execution spec `{cmd_path}`"
                ))
            })?;
        let cmd_file_hex = cmd_tree_entry
            .file_blake3_hex
            .clone()
            .ok_or(CasIntegrityError::InvalidManifestEncoding)?;
        let cmd_entry = compute_contracts::MerkleEntry {
            path: cmd_path.clone(),
            executable: cmd_tree_entry.executable,
            size_bytes: cmd_tree_entry.size,
            file_blake3_hex: cmd_file_hex,
            chunks: cmd_tree_entry.chunks.clone(),
        };
        let mut cmd = self
            .fetch_and_open_shard_command_entry(
                account_id,
                job_id,
                job_key,
                &cmd_entry,
                max_storage_bytes,
                pinned_hashes,
                stats,
            )
            .await?;
        cmd.sparse_paths = normalize_sparse_paths(&cmd.sparse_paths)
            .map_err(|e| NodeError::InvalidInput(e.to_string()))?;

        let manifest = self
            .resolve_v2_tree_manifest_bfs(
                account_id,
                job_id,
                job_key,
                root_tree,
                max_storage_bytes,
                &mut preloaded_trees,
                Some(&cmd_path),
                &cmd.sparse_paths,
                pinned_hashes,
                stats,
            )
            .await?;

        let _ = self
            .materialize_manifest_entries_sparse(
                account_id,
                job_id,
                job_key,
                &manifest,
                workspace_dir,
                max_storage_bytes,
                pinned_hashes,
                Some(&cmd_path),
                Some(&cmd),
                stats,
            )
            .await?;

        Ok(cmd)
    }

    /// Walks a v2 `TreeObject` hierarchy level-by-level (BFS), fetching uncached trees per level
    /// with bounded concurrency (`cas_fetch_concurrency()`). `MaterializeSyncStats::fetch_ms`
    /// accumulates the wall-clock duration of each concurrent remote-fetch batch.
    #[cfg(test)]
    #[allow(clippy::too_many_arguments)]
    async fn resolve_v2_tree_manifest(
        &self,
        account_id: &str,
        job_id: &str,
        job_key: &JobKey,
        root_tree: &CasDigest,
        max_storage_bytes: u64,
        pinned_hashes: &mut Vec<String>,
        stats: &mut MaterializeStatsAccumulator,
    ) -> Result<MerkleManifest, NodeError> {
        let mut preloaded_trees = HashMap::new();
        self.resolve_v2_tree_manifest_bfs(
            account_id,
            job_id,
            job_key,
            root_tree,
            max_storage_bytes,
            &mut preloaded_trees,
            None,
            &[],
            pinned_hashes,
            stats,
        )
        .await
    }

    /// Sparse-aware variant of [`WorkerRuntime::resolve_v2_tree_manifest`], pruning any subdirectory
    /// subtrees not matching `sparse_paths` (while always keeping `command_spec_path` if present).
    #[cfg(test)]
    #[allow(clippy::too_many_arguments)]
    async fn resolve_v2_tree_manifest_sparse(
        &self,
        account_id: &str,
        job_id: &str,
        job_key: &JobKey,
        root_tree: &CasDigest,
        max_storage_bytes: u64,
        command_spec_path: Option<&str>,
        sparse_paths: &[String],
        pinned_hashes: &mut Vec<String>,
        stats: &mut MaterializeStatsAccumulator,
    ) -> Result<MerkleManifest, NodeError> {
        let mut preloaded_trees = HashMap::new();
        self.resolve_v2_tree_manifest_bfs(
            account_id,
            job_id,
            job_key,
            root_tree,
            max_storage_bytes,
            &mut preloaded_trees,
            command_spec_path,
            sparse_paths,
            pinned_hashes,
            stats,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn resolve_v2_tree_manifest_bfs(
        &self,
        account_id: &str,
        job_id: &str,
        job_key: &JobKey,
        root_tree: &CasDigest,
        max_storage_bytes: u64,
        preloaded_trees: &mut HashMap<String, (TreeObject, u64)>,
        command_spec_path: Option<&str>,
        sparse_paths: &[String],
        pinned_hashes: &mut Vec<String>,
        stats: &mut MaterializeStatsAccumulator,
    ) -> Result<MerkleManifest, NodeError> {
        let normalized_sparse = normalize_sparse_paths(sparse_paths)
            .map_err(|e| NodeError::InvalidInput(e.to_string()))?;
        let track_prefixes = !normalized_sparse.is_empty();
        let should_visit_dir = |dir_rel: &str| -> bool {
            sparse_path_matches(dir_rel, true, &normalized_sparse)
                || command_spec_path.is_some_and(|cmd| is_path_prefix(dir_rel, cmd))
        };

        let concurrency = cas_fetch_concurrency();
        let mut tree_cache: HashMap<String, (TreeObject, u64)> = HashMap::new();
        let initial_prefixes = if track_prefixes {
            HashSet::from([String::new()])
        } else {
            HashSet::new()
        };
        let mut current_level: Vec<(CasDigest, HashSet<String>)> =
            vec![(root_tree.clone(), initial_prefixes)];
        let mut depth: usize = 0;
        let mut nodes_visited: usize = 0;
        let mut path_visits: usize = 0;

        while !current_level.is_empty() {
            if depth > MAX_TREE_DEPTH {
                return Err(CasIntegrityError::TreeLimitExceeded {
                    limit_name: "max tree depth",
                    limit: MAX_TREE_DEPTH,
                }
                .into());
            }

            let mut next_level: Vec<(CasDigest, HashSet<String>)> = Vec::new();
            let mut next_level_idx: HashMap<String, usize> = HashMap::new();
            let mut to_fetch_remote: Vec<(CasDigest, HashSet<String>)> = Vec::new();
            let mut level_seen: HashMap<String, u64> = HashMap::new();

            let mut enqueue_children =
                |tree: &TreeObject, prefixes: &HashSet<String>| -> Result<(), NodeError> {
                    if !track_prefixes {
                        for entry in &tree.entries {
                            validate_tree_entry_name(&entry.name)?;
                            if entry.kind == TreeEntryKind::Dir {
                                let child_digest = entry
                                    .tree
                                    .clone()
                                    .ok_or(CasIntegrityError::InvalidManifestEncoding)?;
                                if let Some(&idx) = next_level_idx.get(&child_digest.blake3_hex) {
                                    let seen_size = next_level[idx].0.size_bytes;
                                    if child_digest.size_bytes != seen_size {
                                        return Err(CasIntegrityError::TotalBytesMismatch {
                                            expected: seen_size,
                                            actual: child_digest.size_bytes,
                                        }
                                        .into());
                                    }
                                } else {
                                    let idx = next_level.len();
                                    next_level_idx.insert(child_digest.blake3_hex.clone(), idx);
                                    next_level.push((child_digest, HashSet::new()));
                                }
                            }
                        }
                        return Ok(());
                    }

                    for entry in &tree.entries {
                        validate_tree_entry_name(&entry.name)?;
                        if entry.kind == TreeEntryKind::Dir {
                            let child_digest = entry
                                .tree
                                .clone()
                                .ok_or(CasIntegrityError::InvalidManifestEncoding)?;
                            for pfx in prefixes {
                                let child_rel = if pfx.is_empty() {
                                    entry.name.clone()
                                } else {
                                    format!("{pfx}/{}", entry.name)
                                };
                                if !should_visit_dir(&child_rel) {
                                    continue;
                                }
                                path_visits = path_visits.saturating_add(1);
                                if path_visits > MAX_TREE_VISITS {
                                    return Err(CasIntegrityError::TreeLimitExceeded {
                                        limit_name: "max tree visits",
                                        limit: MAX_TREE_VISITS,
                                    }
                                    .into());
                                }
                                if let Some(&idx) = next_level_idx.get(&child_digest.blake3_hex) {
                                    let seen_size = next_level[idx].0.size_bytes;
                                    if child_digest.size_bytes != seen_size {
                                        return Err(CasIntegrityError::TotalBytesMismatch {
                                            expected: seen_size,
                                            actual: child_digest.size_bytes,
                                        }
                                        .into());
                                    }
                                    next_level[idx].1.insert(child_rel);
                                } else {
                                    let idx = next_level.len();
                                    next_level_idx.insert(child_digest.blake3_hex.clone(), idx);
                                    let mut child_prefixes = HashSet::new();
                                    child_prefixes.insert(child_rel);
                                    next_level.push((child_digest.clone(), child_prefixes));
                                }
                            }
                        }
                    }
                    Ok(())
                };

            for (digest, prefixes) in current_level {
                if let Some((cached_tree, cached_len)) = tree_cache.get(&digest.blake3_hex) {
                    if digest.size_bytes != *cached_len {
                        return Err(CasIntegrityError::TotalBytesMismatch {
                            expected: *cached_len,
                            actual: digest.size_bytes,
                        }
                        .into());
                    }
                    enqueue_children(cached_tree, &prefixes)?;
                    continue;
                }
                if let Some(&seen_size) = level_seen.get(&digest.blake3_hex) {
                    if digest.size_bytes != seen_size {
                        return Err(CasIntegrityError::TotalBytesMismatch {
                            expected: seen_size,
                            actual: digest.size_bytes,
                        }
                        .into());
                    }
                    continue;
                }

                nodes_visited = nodes_visited.saturating_add(1);
                if nodes_visited > MAX_TREE_VISITS {
                    return Err(CasIntegrityError::TreeLimitExceeded {
                        limit_name: "max tree visits",
                        limit: MAX_TREE_VISITS,
                    }
                    .into());
                }
                level_seen.insert(digest.blake3_hex.clone(), digest.size_bytes);

                if let Some((pre_tree, pre_len)) = preloaded_trees.remove(&digest.blake3_hex) {
                    if digest.size_bytes != pre_len {
                        return Err(CasIntegrityError::TotalBytesMismatch {
                            expected: pre_len,
                            actual: digest.size_bytes,
                        }
                        .into());
                    }
                    enqueue_children(&pre_tree, &prefixes)?;
                    tree_cache.insert(digest.blake3_hex, (pre_tree, pre_len));
                    continue;
                }

                self.cache.pin(&digest.blake3_hex)?;
                pinned_hashes.push(digest.blake3_hex.clone());

                if self.cache.contains(&digest.blake3_hex) {
                    let raw = self.cache.get_raw(&digest.blake3_hex)?;
                    let dec_start = Instant::now();
                    let tree = match decode_and_verify_tree_object(&raw, &digest) {
                        Ok(tree) => {
                            stats.record_tree_local_hit(dec_start.elapsed());
                            self.cache_tier_metrics.record_local_hit(raw.len() as u64);
                            tree
                        }
                        Err(err) => {
                            let _ = self.cache.remove_blob(&digest.blake3_hex);
                            return Err(err.into());
                        }
                    };
                    enqueue_children(&tree, &prefixes)?;
                    tree_cache.insert(digest.blake3_hex, (tree, raw.len() as u64));
                } else {
                    to_fetch_remote.push((digest, prefixes));
                }
            }

            if !to_fetch_remote.is_empty() {
                let mut prefixes_by_hash: HashMap<String, HashSet<String>> =
                    HashMap::with_capacity(to_fetch_remote.len());
                let mut digests_to_fetch = Vec::with_capacity(to_fetch_remote.len());
                for (digest, prefixes) in to_fetch_remote {
                    prefixes_by_hash.insert(digest.blake3_hex.clone(), prefixes);
                    digests_to_fetch.push(digest);
                }

                // Wall-clock span of this level's concurrent remote-fetch batch (recorded once
                // below rather than summing overlapping per-tree fetch durations).
                let fetch_batch_start = Instant::now();
                let mut stream = futures_util::stream::iter(digests_to_fetch)
                    .map(|digest| {
                        Ok::<_, NodeError>(
                            self.fetch_remote_tree_object(account_id, job_id, job_key, digest),
                        )
                    })
                    .try_buffer_unordered(concurrency);

                while let Some(fetched) = stream.try_next().await? {
                    if fetched.from_lan {
                        stats.record_tree_lan_hit(
                            fetched.ciphertext_bytes,
                            Duration::ZERO,
                            fetched.verify_decrypt_dur,
                        );
                        self.cache_tier_metrics
                            .record_lan_hit(fetched.ciphertext_bytes);
                    } else {
                        stats.record_tree_hub_fetch(
                            fetched.ciphertext_bytes,
                            Duration::ZERO,
                            fetched.verify_decrypt_dur,
                        );
                        self.cache_tier_metrics
                            .record_hub_fetch(fetched.ciphertext_bytes);
                    }
                    if (fetched.encoded.len() as u64) <= max_storage_bytes {
                        let write_start = Instant::now();
                        self.cache.put_unverified_blob(
                            &fetched.digest.blake3_hex,
                            &fetched.encoded,
                            max_storage_bytes,
                        )?;
                        stats.record_write(write_start.elapsed());
                    }
                    let prefixes = prefixes_by_hash
                        .remove(&fetched.digest.blake3_hex)
                        .unwrap_or_default();
                    enqueue_children(&fetched.tree, &prefixes)?;
                    tree_cache.insert(
                        fetched.digest.blake3_hex,
                        (fetched.tree, fetched.encoded.len() as u64),
                    );
                }
                stats.record_fetch_dur(fetch_batch_start.elapsed());
            }

            current_level = next_level;
            depth = depth.saturating_add(1);
        }

        let tree_map: HashMap<String, TreeObject> =
            tree_cache.into_iter().map(|(k, (t, _))| (k, t)).collect();
        let manifest = if normalized_sparse.is_empty() {
            flatten_tree_objects(root_tree, &tree_map)?
        } else {
            flatten_tree_objects_filtered(root_tree, &tree_map, should_visit_dir)?
        };
        verify_merkle_manifest(&manifest)?;
        self.warm_ring.record(tree_map.into_keys());
        Ok(manifest)
    }

    /// Prefetches uncached chunks with bounded concurrency (`cas_fetch_concurrency()`), then writes
    /// verified files to `target_dir`. `MaterializeSyncStats::fetch_ms` records the wall-clock
    /// duration of the concurrent prefetch batch.
    async fn fetch_remote_v3_hub_object(
        &self,
        account_id: &str,
        kind: ObjectKind,
        object_id: &[u8; 32],
        dek: &[u8; 32],
        pt_digest: &[u8; 32],
    ) -> Result<(Vec<u8>, u64, Duration), NodeError> {
        let oid_hex = encode_hex32(object_id);
        let sealed_bytes = match self.cas_transport.get_object(&oid_hex).await {
            Ok(bytes) => bytes,
            Err(NodeError::Server { status: 404, .. }) => {
                return Err(NodeError::InvalidInput(format!(
                    "v3 CAS {} object `{oid_hex}` missing or expired mid-staging; please resubmit the job",
                    kind.as_str()
                )));
            }
            Err(err) => return Err(err),
        };
        let ciphertext_bytes = u64::try_from(sealed_bytes.len()).unwrap_or(u64::MAX);

        let dec_start = Instant::now();
        let sealed = SealedPayload::from_bytes(&sealed_bytes)?;
        let plaintext = open_object(account_id, kind, object_id, dek, pt_digest, &sealed)?;
        let dec_dur = dec_start.elapsed();
        Ok((plaintext, ciphertext_bytes, dec_dur))
    }

    async fn fetch_remote_v3_tree(
        &self,
        account_id: &str,
        oid: [u8; 32],
        dek: [u8; 32],
        pt_digest: [u8; 32],
    ) -> Result<FetchedV3Tree, NodeError> {
        let pt_hex = encode_hex32(&pt_digest);
        if let Some(lan_tier) = self.build_lan_peer_tier(false)
            && let Some((lan_fetch, (tree, dec_dur))) = lan_tier
                .fetch_verified_with_stats(&pt_hex, |fetched| {
                    let dec_start = Instant::now();
                    let tree = decode_and_verify_v3_tree(&fetched.plaintext, &pt_digest)?;
                    Ok((tree, dec_start.elapsed()))
                })
                .await
        {
            return Ok(FetchedV3Tree {
                oid,
                pt_digest,
                tree,
                encoded: lan_fetch.plaintext,
                from_lan: true,
                ciphertext_bytes: lan_fetch.ciphertext_bytes,
                verify_decrypt_dur: lan_fetch.verify_decrypt_dur + dec_dur,
            });
        }

        let (encoded, ciphertext_bytes, base_dec_dur) = self
            .fetch_remote_v3_hub_object(account_id, ObjectKind::Tree, &oid, &dek, &pt_digest)
            .await?;
        let dec_start = Instant::now();
        let tree = decode_and_verify_v3_tree(&encoded, &pt_digest)?;
        let verify_decrypt_dur = base_dec_dur + dec_start.elapsed();
        Ok(FetchedV3Tree {
            oid,
            pt_digest,
            tree,
            encoded,
            from_lan: false,
            ciphertext_bytes,
            verify_decrypt_dur,
        })
    }

    async fn fetch_remote_v3_chunk(
        &self,
        account_id: &str,
        chunk: V3ChunkRef,
    ) -> Result<FetchedV3Chunk, NodeError> {
        let pt_hex = encode_hex32(&chunk.pt_digest);
        if let Some(lan_tier) = self.build_lan_peer_tier(false)
            && let Some((permit, lan_fetch)) = lan_tier.fetch_with_permit(&pt_hex).await
        {
            permit.record_success();
            return Ok(FetchedV3Chunk {
                pt_digest: chunk.pt_digest,
                plaintext: lan_fetch.plaintext,
                from_lan: true,
                ciphertext_bytes: lan_fetch.ciphertext_bytes,
                verify_decrypt_dur: lan_fetch.verify_decrypt_dur,
            });
        }

        let (plaintext, ciphertext_bytes, verify_decrypt_dur) = self
            .fetch_remote_v3_hub_object(
                account_id,
                ObjectKind::Chunk,
                &chunk.object_id,
                &chunk.dek,
                &chunk.pt_digest,
            )
            .await?;
        Ok(FetchedV3Chunk {
            pt_digest: chunk.pt_digest,
            plaintext,
            from_lan: false,
            ciphertext_bytes,
            verify_decrypt_dur,
        })
    }

    async fn fetch_and_open_v3_shard_command(
        &self,
        account_id: &str,
        job_id: &str,
        shard_id: &str,
        job_key: &JobKey,
        stats: &mut MaterializeStatsAccumulator,
    ) -> Result<EncryptedShardCommand, NodeError> {
        // Fetch and open the job-scoped shard command from /v1/cas?scope=<job_id> sealed under JobKey.
        let cmd_cas_key = v3_shard_command_cas_key(job_key, shard_id);
        let fetch_start = Instant::now();
        let sealed_cmd_bytes = self
            .cas_transport
            .get_chunk_scoped(job_id, &cmd_cas_key)
            .await?;
        let fetch_dur = fetch_start.elapsed();
        let ciphertext_bytes = u64::try_from(sealed_cmd_bytes.len()).unwrap_or(u64::MAX);
        let dec_start = Instant::now();
        let sealed_cmd = SealedPayload::from_bytes(&sealed_cmd_bytes)?;
        let compressed_cmd = job_key.open(
            CONTEXT_V3_SHARD_CMD_V1,
            &chunk_aad(account_id, job_id, shard_id),
            &sealed_cmd,
        )?;
        let cmd_bytes = decompress_chunk(&compressed_cmd)?;
        let cmd: EncryptedShardCommand = serde_json::from_slice(&cmd_bytes)?;
        stats.bytes_fetched_hub = stats.bytes_fetched_hub.saturating_add(ciphertext_bytes);
        self.cache_tier_metrics.record_hub_fetch(ciphertext_bytes);
        stats.fetch_dur += fetch_dur;
        stats.verify_decrypt_dur += dec_start.elapsed();
        Ok(cmd)
    }

    #[allow(clippy::too_many_arguments)]
    async fn resolve_and_stage_v3_manifest(
        &self,
        account_id: &str,
        job_id: &str,
        shard_id: &str,
        job_key: &JobKey,
        manifest_ref: &ManifestRef,
        workspace_dir: &Path,
        max_storage_bytes: u64,
        pinned_hashes: &mut Vec<String>,
        stats: &mut MaterializeStatsAccumulator,
    ) -> Result<EncryptedShardCommand, NodeError> {
        let mut cmd = self
            .fetch_and_open_v3_shard_command(account_id, job_id, shard_id, job_key, stats)
            .await?;
        cmd.sparse_paths = normalize_sparse_paths(&cmd.sparse_paths)
            .map_err(|e| NodeError::InvalidInput(e.to_string()))?;
        self.resolve_and_stage_v3_trees_and_blobs(
            account_id,
            job_id,
            job_key,
            manifest_ref,
            workspace_dir,
            max_storage_bytes,
            &cmd.sparse_paths,
            pinned_hashes,
            stats,
        )
        .await?;
        Ok(cmd)
    }

    #[cfg(test)]
    #[allow(clippy::too_many_arguments)]
    async fn resolve_and_stage_v3_manifest_sparse(
        &self,
        account_id: &str,
        job_id: &str,
        shard_id: &str,
        job_key: &JobKey,
        manifest_ref: &ManifestRef,
        workspace_dir: &Path,
        max_storage_bytes: u64,
        sparse_paths: &[String],
        pinned_hashes: &mut Vec<String>,
        stats: &mut MaterializeStatsAccumulator,
    ) -> Result<EncryptedShardCommand, NodeError> {
        self.resolve_and_stage_v3_trees_and_blobs(
            account_id,
            job_id,
            job_key,
            manifest_ref,
            workspace_dir,
            max_storage_bytes,
            sparse_paths,
            pinned_hashes,
            stats,
        )
        .await?;
        self.fetch_and_open_v3_shard_command(account_id, job_id, shard_id, job_key, stats)
            .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn resolve_and_stage_v3_trees_and_blobs(
        &self,
        account_id: &str,
        job_id: &str,
        job_key: &JobKey,
        manifest_ref: &ManifestRef,
        workspace_dir: &Path,
        max_storage_bytes: u64,
        sparse_paths: &[String],
        pinned_hashes: &mut Vec<String>,
        stats: &mut MaterializeStatsAccumulator,
    ) -> Result<(), NodeError> {
        let normalized_sparse = normalize_sparse_paths(sparse_paths)
            .map_err(|e| NodeError::InvalidInput(e.to_string()))?;
        let track_prefixes = !normalized_sparse.is_empty();

        let cap_b64 = manifest_ref
            .sealed_root_cap
            .as_deref()
            .ok_or_else(|| NodeError::InvalidInput("v3 manifest missing sealed_root_cap".into()))?;
        let cap_bytes = B64
            .decode(cap_b64.trim())
            .map_err(|_| NodeError::InvalidInput("invalid sealed_root_cap base64".into()))?;
        let dec_start = Instant::now();
        let sealed_cap = SealedPayload::from_bytes(&cap_bytes)?;
        let root_cap: RootCap = open_root_cap(job_key, account_id, job_id, &sealed_cap)?;
        stats.record_verify_decrypt(dec_start.elapsed());

        let expected_root_oid = decode_hex32(&manifest_ref.root_tree.blake3_hex)
            .map_err(|_| NodeError::InvalidInput("invalid v3 root_tree object_id".into()))?;
        if root_cap.root_object_id != expected_root_oid {
            return Err(CasIntegrityError::DigestMismatch {
                expected: manifest_ref.root_tree.blake3_hex.clone(),
                actual: encode_hex32(&root_cap.root_object_id),
            }
            .into());
        }

        struct PendingV3Tree {
            oid: [u8; 32],
            dek: [u8; 32],
            pt_digest: [u8; 32],
            prefixes: HashSet<String>,
        }

        let concurrency = cas_fetch_concurrency();
        let mut tree_cache: HashMap<[u8; 32], (TreeObjectV3, [u8; 32])> = HashMap::new();
        let initial_prefixes = if track_prefixes {
            HashSet::from([String::new()])
        } else {
            HashSet::new()
        };
        let mut current_level: Vec<PendingV3Tree> = vec![PendingV3Tree {
            oid: root_cap.root_object_id,
            dek: root_cap.root_dek,
            pt_digest: root_cap.root_pt_digest,
            prefixes: initial_prefixes,
        }];
        let mut depth: usize = 0;
        let mut nodes_visited: usize = 0;
        let mut path_visits: usize = 0;
        let mut walked_tree_object_ids: Vec<String> = Vec::new();

        while !current_level.is_empty() {
            if depth > MAX_TREE_DEPTH {
                return Err(CasIntegrityError::TreeLimitExceeded {
                    limit_name: "max tree depth",
                    limit: MAX_TREE_DEPTH,
                }
                .into());
            }

            let mut next_level: Vec<PendingV3Tree> = Vec::new();
            let mut next_level_idx: HashMap<[u8; 32], usize> = HashMap::new();
            let mut level_seen: HashMap<[u8; 32], [u8; 32]> = HashMap::new();
            let mut to_fetch_remote: Vec<PendingV3Tree> = Vec::new();

            let mut enqueue_children =
                |tree: &TreeObjectV3, prefixes: &HashSet<String>| -> Result<(), NodeError> {
                    let mut push_target = |oid: [u8; 32],
                                           dek: [u8; 32],
                                           pt_digest: [u8; 32],
                                           child_prefix: Option<String>|
                     -> Result<(), NodeError> {
                        if child_prefix.is_some() {
                            path_visits = path_visits.saturating_add(1);
                            if path_visits > MAX_TREE_VISITS {
                                return Err(CasIntegrityError::TreeLimitExceeded {
                                    limit_name: "max tree visits",
                                    limit: MAX_TREE_VISITS,
                                }
                                .into());
                            }
                        }
                        if let Some(&idx) = next_level_idx.get(&oid) {
                            let seen_pt = next_level[idx].pt_digest;
                            if seen_pt != pt_digest {
                                return Err(CasIntegrityError::DigestMismatch {
                                    expected: encode_hex32(&seen_pt),
                                    actual: encode_hex32(&pt_digest),
                                }
                                .into());
                            }
                            if let Some(prefix) = child_prefix {
                                next_level[idx].prefixes.insert(prefix);
                            }
                        } else {
                            let idx = next_level.len();
                            next_level_idx.insert(oid, idx);
                            let mut set = HashSet::new();
                            if let Some(prefix) = child_prefix {
                                set.insert(prefix);
                            }
                            next_level.push(PendingV3Tree {
                                oid,
                                dek,
                                pt_digest,
                                prefixes: set,
                            });
                        }
                        Ok(())
                    };

                    if !track_prefixes {
                        for entry in &tree.entries {
                            match entry.kind {
                                TreeV3EntryKind::InlineShard | TreeV3EntryKind::Dir => {
                                    push_target(entry.object_id, entry.dek, entry.pt_digest, None)?;
                                }
                                TreeV3EntryKind::File => {}
                            }
                        }
                        return Ok(());
                    }

                    for entry in &tree.entries {
                        match entry.kind {
                            TreeV3EntryKind::InlineShard => {
                                // InlineShards split the SAME directory; always descend into them.
                                for pfx in prefixes {
                                    push_target(
                                        entry.object_id,
                                        entry.dek,
                                        entry.pt_digest,
                                        Some(pfx.clone()),
                                    )?;
                                }
                            }
                            TreeV3EntryKind::Dir => {
                                for pfx in prefixes {
                                    let child_rel = if pfx.is_empty() {
                                        entry.name.clone()
                                    } else {
                                        format!("{pfx}/{}", entry.name)
                                    };
                                    if sparse_path_matches(&child_rel, true, &normalized_sparse) {
                                        push_target(
                                            entry.object_id,
                                            entry.dek,
                                            entry.pt_digest,
                                            Some(child_rel),
                                        )?;
                                    }
                                }
                            }
                            TreeV3EntryKind::File => {}
                        }
                    }
                    Ok(())
                };

            for item in current_level {
                if let Some((cached_tree, cached_pt)) = tree_cache.get(&item.oid) {
                    if *cached_pt != item.pt_digest {
                        return Err(CasIntegrityError::DigestMismatch {
                            expected: encode_hex32(cached_pt),
                            actual: encode_hex32(&item.pt_digest),
                        }
                        .into());
                    }
                    enqueue_children(cached_tree, &item.prefixes)?;
                    continue;
                }
                if let Some(&seen_pt) = level_seen.get(&item.oid) {
                    if seen_pt != item.pt_digest {
                        return Err(CasIntegrityError::DigestMismatch {
                            expected: encode_hex32(&seen_pt),
                            actual: encode_hex32(&item.pt_digest),
                        }
                        .into());
                    }
                    continue;
                }

                nodes_visited = nodes_visited.saturating_add(1);
                if nodes_visited > MAX_TREE_VISITS {
                    return Err(CasIntegrityError::TreeLimitExceeded {
                        limit_name: "max tree visits",
                        limit: MAX_TREE_VISITS,
                    }
                    .into());
                }
                level_seen.insert(item.oid, item.pt_digest);

                let pt_hex = encode_hex32(&item.pt_digest);
                self.cache.pin(&pt_hex)?;
                pinned_hashes.push(pt_hex.clone());

                if self.cache.contains(&pt_hex) {
                    let (encoded, _read_dur, verify_dur) =
                        self.cache.get_verified_timed(&pt_hex)?;
                    let dec_start = Instant::now();
                    let tree = match decode_and_verify_v3_tree(&encoded, &item.pt_digest) {
                        Ok(tree) => {
                            stats.record_tree_local_hit(verify_dur + dec_start.elapsed());
                            self.cache_tier_metrics
                                .record_local_hit(encoded.len() as u64);
                            tree
                        }
                        Err(err) => {
                            let _ = self.cache.remove_blob(&pt_hex);
                            return Err(err.into());
                        }
                    };
                    walked_tree_object_ids.push(encode_hex32(&item.oid));
                    enqueue_children(&tree, &item.prefixes)?;
                    tree_cache.insert(item.oid, (tree, item.pt_digest));
                } else {
                    to_fetch_remote.push(item);
                }
            }

            if !to_fetch_remote.is_empty() {
                let mut prefixes_by_oid: HashMap<[u8; 32], HashSet<String>> =
                    HashMap::with_capacity(to_fetch_remote.len());
                for item in &to_fetch_remote {
                    prefixes_by_oid.insert(item.oid, item.prefixes.clone());
                }

                let fetch_batch_start = Instant::now();
                let mut stream = futures_util::stream::iter(to_fetch_remote)
                    .map(|item| {
                        Ok::<_, NodeError>(self.fetch_remote_v3_tree(
                            account_id,
                            item.oid,
                            item.dek,
                            item.pt_digest,
                        ))
                    })
                    .try_buffer_unordered(concurrency);

                while let Some(fetched) = stream.try_next().await? {
                    if fetched.from_lan {
                        stats.record_tree_lan_hit(
                            fetched.ciphertext_bytes,
                            Duration::ZERO,
                            fetched.verify_decrypt_dur,
                        );
                        self.cache_tier_metrics
                            .record_lan_hit(fetched.ciphertext_bytes);
                    } else {
                        stats.record_tree_hub_fetch(
                            fetched.ciphertext_bytes,
                            Duration::ZERO,
                            fetched.verify_decrypt_dur,
                        );
                        self.cache_tier_metrics
                            .record_hub_fetch(fetched.ciphertext_bytes);
                    }
                    if (fetched.encoded.len() as u64) <= max_storage_bytes {
                        let pt_hex = encode_hex32(&fetched.pt_digest);
                        let write_start = Instant::now();
                        self.cache
                            .put_verified(&pt_hex, &fetched.encoded, max_storage_bytes)?;
                        stats.record_write(write_start.elapsed());
                    }
                    walked_tree_object_ids.push(encode_hex32(&fetched.oid));
                    let prefixes = prefixes_by_oid.remove(&fetched.oid).unwrap_or_default();
                    enqueue_children(&fetched.tree, &prefixes)?;
                    tree_cache.insert(fetched.oid, (fetched.tree, fetched.pt_digest));
                }
                stats.record_fetch_dur(fetch_batch_start.elapsed());
            }

            current_level = next_level;
            depth = depth.saturating_add(1);
        }

        // Report ONLY v3 tree object_ids in heartbeat warm_cas_digests (never pt_digests or chunks).
        self.warm_ring.record(walked_tree_object_ids);

        let tree_map: HashMap<[u8; 32], TreeObjectV3> =
            tree_cache.into_iter().map(|(k, (t, _))| (k, t)).collect();
        let (flattened, merkle) = if normalized_sparse.is_empty() {
            flatten_v3_tree_objects(&root_cap, &tree_map)?
        } else {
            flatten_v3_tree_objects_filtered(&root_cap, &tree_map, |dir_rel| {
                sparse_path_matches(dir_rel, true, &normalized_sparse)
            })?
        };
        verify_merkle_manifest(&merkle)?;

        let mut missing_chunks: Vec<V3ChunkRef> = Vec::new();
        let mut missing_seen: HashSet<[u8; 32]> = HashSet::new();
        for (file, merkle_entry) in flattened.iter().zip(merkle.entries.iter()) {
            if !sparse_path_matches(&merkle_entry.path, false, &normalized_sparse) {
                continue;
            }
            for chunk in &file.chunks {
                let pt_hex = encode_hex32(&chunk.pt_digest);
                self.cache.pin(&pt_hex)?;
                pinned_hashes.push(pt_hex.clone());
                if !self.cache.contains(&pt_hex) && missing_seen.insert(chunk.pt_digest) {
                    missing_chunks.push(chunk.clone());
                }
            }
        }

        let mut oversized_chunks: HashMap<[u8; 32], Vec<u8>> = HashMap::new();
        if !missing_chunks.is_empty() {
            let fetch_batch_start = Instant::now();
            let mut stream = futures_util::stream::iter(missing_chunks)
                .map(|chunk| Ok::<_, NodeError>(self.fetch_remote_v3_chunk(account_id, chunk)))
                .try_buffer_unordered(concurrency);

            while let Some(fetched) = stream.try_next().await? {
                if fetched.from_lan {
                    stats.record_lan_hit(
                        fetched.ciphertext_bytes,
                        Duration::ZERO,
                        fetched.verify_decrypt_dur,
                    );
                    self.cache_tier_metrics
                        .record_lan_hit(fetched.ciphertext_bytes);
                } else {
                    stats.record_hub_fetch(
                        fetched.ciphertext_bytes,
                        Duration::ZERO,
                        fetched.verify_decrypt_dur,
                    );
                    self.cache_tier_metrics
                        .record_hub_fetch(fetched.ciphertext_bytes);
                }
                if (fetched.plaintext.len() as u64) <= max_storage_bytes {
                    let pt_hex = encode_hex32(&fetched.pt_digest);
                    let write_start = Instant::now();
                    self.cache
                        .put_verified(&pt_hex, &fetched.plaintext, max_storage_bytes)?;
                    stats.record_write(write_start.elapsed());
                } else {
                    oversized_chunks.insert(fetched.pt_digest, fetched.plaintext);
                }
            }
            stats.record_fetch_dur(fetch_batch_start.elapsed());
        }

        let mut prefetched_pts = missing_seen;
        for (file, merkle_entry) in flattened.iter().zip(merkle.entries.iter()) {
            if !sparse_path_matches(&merkle_entry.path, false, &normalized_sparse) {
                continue;
            }
            let mut chunk_bufs: Vec<Vec<u8>> = Vec::with_capacity(file.chunks.len());
            for chunk in &file.chunks {
                if let Some(pt) = oversized_chunks.remove(&chunk.pt_digest) {
                    chunk_bufs.push(pt);
                    continue;
                }
                let pt_hex = encode_hex32(&chunk.pt_digest);
                let (pt, _read_dur, verify_dur) = self.cache.get_verified_timed(&pt_hex)?;
                if !prefetched_pts.remove(&chunk.pt_digest) {
                    stats.record_local_hit(verify_dur);
                    self.cache_tier_metrics.record_local_hit(pt.len() as u64);
                }
                chunk_bufs.push(pt);
            }
            let write_start = Instant::now();
            write_verified_entry(workspace_dir, merkle_entry, chunk_bufs)?;
            stats.record_write(write_start.elapsed());
        }

        Ok(())
    }

    async fn prefetch_missing_chunks(
        &self,
        account_id: &str,
        scope_job_id: &str,
        scope_key: &JobKey,
        missing_chunks: Vec<String>,
        max_storage_bytes: u64,
        stats: &mut MaterializeStatsAccumulator,
    ) -> Result<(), NodeError> {
        if missing_chunks.is_empty() {
            return Ok(());
        }
        let concurrency = cas_fetch_concurrency();
        // Wall-clock span of the concurrent missing-chunk prefetch batch.
        let fetch_batch_start = Instant::now();
        let mut stream = futures_util::stream::iter(missing_chunks)
            .map(|hash| {
                Ok::<_, NodeError>(self.fetch_remote_chunk(
                    account_id,
                    scope_job_id,
                    scope_key,
                    hash,
                ))
            })
            .try_buffer_unordered(concurrency);

        while let Some(fetched) = stream.try_next().await? {
            if fetched.from_lan {
                stats.record_lan_hit(
                    fetched.ciphertext_bytes,
                    Duration::ZERO,
                    fetched.verify_decrypt_dur,
                );
                self.cache_tier_metrics
                    .record_lan_hit(fetched.ciphertext_bytes);
            } else {
                stats.record_hub_fetch(
                    fetched.ciphertext_bytes,
                    Duration::ZERO,
                    fetched.verify_decrypt_dur,
                );
                self.cache_tier_metrics
                    .record_hub_fetch(fetched.ciphertext_bytes);
            }
            let write_start = Instant::now();
            self.cache
                .put_verified(&fetched.blake3_hex, &fetched.plaintext, max_storage_bytes)?;
            stats.record_write(write_start.elapsed());
        }
        stats.record_fetch_dur(fetch_batch_start.elapsed());
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    async fn fetch_and_open_shard_command_entry(
        &self,
        account_id: &str,
        scope_job_id: &str,
        scope_key: &JobKey,
        cmd_entry: &compute_contracts::MerkleEntry,
        max_storage_bytes: u64,
        pinned_hashes: &mut Vec<String>,
        stats: &mut MaterializeStatsAccumulator,
    ) -> Result<EncryptedShardCommand, NodeError> {
        let mut missing_chunks = Vec::new();
        let mut missing_seen = HashSet::new();
        for chunk_digest in &cmd_entry.chunks {
            self.cache.pin(&chunk_digest.blake3_hex)?;
            pinned_hashes.push(chunk_digest.blake3_hex.clone());
            if !self.cache.contains(&chunk_digest.blake3_hex)
                && missing_seen.insert(chunk_digest.blake3_hex.clone())
            {
                missing_chunks.push(chunk_digest.blake3_hex.clone());
            }
        }

        self.prefetch_missing_chunks(
            account_id,
            scope_job_id,
            scope_key,
            missing_chunks,
            max_storage_bytes,
            stats,
        )
        .await?;

        let mut chunk_bufs: Vec<Vec<u8>> = Vec::with_capacity(cmd_entry.chunks.len());
        for chunk_digest in &cmd_entry.chunks {
            let (plaintext, _read_dur, verify_dur) =
                self.cache.get_verified_timed(&chunk_digest.blake3_hex)?;
            if !missing_seen.remove(&chunk_digest.blake3_hex) {
                stats.record_local_hit(verify_dur);
                self.cache_tier_metrics
                    .record_local_hit(plaintext.len() as u64);
            }
            chunk_bufs.push(plaintext);
        }

        let dec_start = Instant::now();
        let chunk_refs: Vec<&[u8]> = chunk_bufs.iter().map(Vec::as_slice).collect();
        verify_file_chunks(cmd_entry, &chunk_refs)?;
        let mut combined = Vec::new();
        for buf in &chunk_bufs {
            combined.extend_from_slice(buf);
        }
        let cmd: EncryptedShardCommand = serde_json::from_slice(&combined)?;
        stats.record_verify_decrypt(dec_start.elapsed());
        Ok(cmd)
    }

    #[allow(clippy::too_many_arguments)]
    async fn materialize_manifest_entries(
        &self,
        account_id: &str,
        scope_job_id: &str,
        scope_key: &JobKey,
        manifest: &MerkleManifest,
        target_dir: &Path,
        max_storage_bytes: u64,
        pinned_hashes: &mut Vec<String>,
        command_spec_path: Option<&str>,
        stats: &mut MaterializeStatsAccumulator,
    ) -> Result<Option<EncryptedShardCommand>, NodeError> {
        self.materialize_manifest_entries_sparse(
            account_id,
            scope_job_id,
            scope_key,
            manifest,
            target_dir,
            max_storage_bytes,
            pinned_hashes,
            command_spec_path,
            None,
            stats,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn materialize_manifest_entries_sparse(
        &self,
        account_id: &str,
        scope_job_id: &str,
        scope_key: &JobKey,
        manifest: &MerkleManifest,
        target_dir: &Path,
        max_storage_bytes: u64,
        pinned_hashes: &mut Vec<String>,
        command_spec_path: Option<&str>,
        preloaded_cmd: Option<&EncryptedShardCommand>,
        stats: &mut MaterializeStatsAccumulator,
    ) -> Result<Option<EncryptedShardCommand>, NodeError> {
        let resolved_cmd = if let Some(cmd) = preloaded_cmd {
            Some(cmd.clone())
        } else if let Some(cmd_path) = command_spec_path {
            let Some(cmd_entry) = manifest.entries.iter().find(|e| e.path == cmd_path) else {
                return Ok(None);
            };
            Some(
                self.fetch_and_open_shard_command_entry(
                    account_id,
                    scope_job_id,
                    scope_key,
                    cmd_entry,
                    max_storage_bytes,
                    pinned_hashes,
                    stats,
                )
                .await?,
            )
        } else {
            None
        };

        let normalized_sparse = if let Some(cmd) = resolved_cmd.as_ref() {
            normalize_sparse_paths(&cmd.sparse_paths)
                .map_err(|e| NodeError::InvalidInput(e.to_string()))?
        } else {
            Vec::new()
        };

        let should_materialize = |path: &str| {
            if command_spec_path == Some(path) {
                return false;
            }
            if command_spec_path.is_some() && path.starts_with(".orbyn/shards/") {
                return false;
            }
            sparse_path_matches(path, false, &normalized_sparse)
        };

        let mut missing_chunks: Vec<String> = Vec::new();
        let mut missing_seen: HashSet<String> = HashSet::new();
        for entry in &manifest.entries {
            if !should_materialize(&entry.path) {
                continue;
            }
            for chunk_digest in &entry.chunks {
                self.cache.pin(&chunk_digest.blake3_hex)?;
                pinned_hashes.push(chunk_digest.blake3_hex.clone());
                if !self.cache.contains(&chunk_digest.blake3_hex)
                    && missing_seen.insert(chunk_digest.blake3_hex.clone())
                {
                    missing_chunks.push(chunk_digest.blake3_hex.clone());
                }
            }
        }

        self.prefetch_missing_chunks(
            account_id,
            scope_job_id,
            scope_key,
            missing_chunks,
            max_storage_bytes,
            stats,
        )
        .await?;

        let mut prefetched_hashes = missing_seen;

        for entry in &manifest.entries {
            if !should_materialize(&entry.path) {
                continue;
            }
            let mut chunk_bufs: Vec<Vec<u8>> = Vec::with_capacity(entry.chunks.len());
            for chunk_digest in &entry.chunks {
                let (plaintext, _read_dur, verify_dur) =
                    self.cache.get_verified_timed(&chunk_digest.blake3_hex)?;
                if !prefetched_hashes.remove(&chunk_digest.blake3_hex) {
                    stats.record_local_hit(verify_dur);
                    self.cache_tier_metrics
                        .record_local_hit(plaintext.len() as u64);
                }
                chunk_bufs.push(plaintext);
            }

            let write_start = Instant::now();
            write_verified_entry(target_dir, entry, chunk_bufs)?;
            stats.record_write(write_start.elapsed());
        }

        Ok(resolved_cmd)
    }

    #[cfg(test)]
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
        stats: &mut MaterializeStatsAccumulator,
    ) -> Result<EncryptedShardCommand, NodeError> {
        let cmd_path = shard_command_manifest_path(shard_id);
        let command_spec = self
            .materialize_manifest_entries_sparse(
                account_id,
                job_id,
                job_key,
                manifest,
                workspace_dir,
                max_storage_bytes,
                pinned_hashes,
                Some(&cmd_path),
                None,
                stats,
            )
            .await?;

        command_spec.ok_or_else(|| {
            NodeError::InvalidInput(format!(
                "sealed manifest missing encrypted execution spec `{cmd_path}`"
            ))
        })
    }

    #[allow(clippy::too_many_arguments)]
    async fn stage_parent_outputs(
        &self,
        device_keys: &DeviceKeys,
        account_id: &str,
        job_id: &str,
        job_key: &JobKey,
        parent_outputs: &[ShardOutputRef],
        workspace_dir: &Path,
        max_storage_bytes: u64,
        pinned_hashes: &mut Vec<String>,
        stats: &mut MaterializeStatsAccumulator,
    ) -> Result<(), NodeError> {
        let deps_root = workspace_dir.join(".orbyn-deps");
        for parent_ref in parent_outputs {
            validate_single_segment(&parent_ref.parent_shard_id)?;

            let (scope_job_id, parent_key): (&str, JobKey) = if let Some(src_job_id) =
                parent_ref.source_job_id.as_deref()
            {
                let src_sub = parent_ref
                    .source_submitter_device_id
                    .as_deref()
                    .ok_or_else(|| {
                        NodeError::InvalidInput(format!(
                            "cached parent output `{}` missing source_submitter_device_id",
                            parent_ref.parent_shard_id
                        ))
                    })?;
                let src_env = parent_ref.source_wrapped_key.as_ref().ok_or_else(|| {
                    NodeError::InvalidInput(format!(
                        "cached parent output `{}` missing source_wrapped_key",
                        parent_ref.parent_shard_id
                    ))
                })?;
                if !src_env.device_id.is_empty() && src_env.device_id != self.identity.device_id {
                    return Err(NodeError::Auth(format!(
                        "parent output `{}` wrapped key targets `{}`, not `{}`",
                        parent_ref.parent_shard_id, src_env.device_id, self.identity.device_id
                    )));
                }
                let unwrapped = unwrap_envelope(
                    device_keys,
                    src_job_id,
                    src_sub,
                    src_env,
                    self.peer_keys.as_ref(),
                )
                .await?;
                (src_job_id, unwrapped)
            } else {
                (job_id, job_key.clone())
            };

            let manifest_hex = &parent_ref.output_digest.blake3_hex;
            let cached_manifest = match self.cache.get_raw(manifest_hex) {
                Ok(raw) => {
                    let open_start = Instant::now();
                    match SealedPayload::from_bytes(&raw).ok().and_then(|sealed| {
                        parent_key
                            .open_manifest(account_id, scope_job_id, manifest_hex, &sealed)
                            .ok()
                    }) {
                        Some(opened) => {
                            stats.record_local_hit(open_start.elapsed());
                            self.cache_tier_metrics.record_local_hit(raw.len() as u64);
                            Some(opened)
                        }
                        None => None,
                    }
                }
                Err(_) => None,
            };

            let parent_manifest = if let Some(m) = cached_manifest {
                m
            } else {
                let fetch_start = Instant::now();
                let sealed_bytes = self
                    .cas_transport
                    .get_chunk_scoped(scope_job_id, manifest_hex)
                    .await?;
                let fetch_dur = fetch_start.elapsed();
                let dec_start = Instant::now();
                let sealed = SealedPayload::from_bytes(&sealed_bytes)?;
                let opened =
                    parent_key.open_manifest(account_id, scope_job_id, manifest_hex, &sealed)?;
                let hub_bytes = u64::try_from(sealed_bytes.len()).unwrap_or(u64::MAX);
                stats.record_hub_fetch(hub_bytes, fetch_dur, dec_start.elapsed());
                self.cache_tier_metrics.record_hub_fetch(hub_bytes);
                if (sealed_bytes.len() as u64) <= max_storage_bytes {
                    let write_start = Instant::now();
                    let _ = self.cache.put_unverified_blob(
                        manifest_hex,
                        &sealed_bytes,
                        max_storage_bytes,
                    );
                    stats.record_write(write_start.elapsed());
                }
                opened
            };

            if parent_manifest.total_bytes != parent_ref.output_digest.size_bytes {
                return Err(CasIntegrityError::TotalBytesMismatch {
                    expected: parent_ref.output_digest.size_bytes,
                    actual: parent_manifest.total_bytes,
                }
                .into());
            }
            if self.cache.contains(manifest_hex) {
                self.cache.pin(manifest_hex)?;
                pinned_hashes.push(manifest_hex.clone());
            }

            let dep_dir = deps_root.join(&parent_ref.parent_shard_id);
            std::fs::create_dir_all(&dep_dir).map_err(|source| NodeError::Io {
                context: "create .orbyn-deps parent dir",
                source,
            })?;
            self.materialize_manifest_entries(
                account_id,
                scope_job_id,
                &parent_key,
                &parent_manifest,
                &dep_dir,
                max_storage_bytes,
                pinned_hashes,
                None,
                stats,
            )
            .await?;
        }
        Ok(())
    }

    async fn upload_workspace_outputs(
        &self,
        account_id: &str,
        job_id: &str,
        job_key: &JobKey,
        workspace_dir: &Path,
        max_storage_bytes: u64,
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
                .missing_chunks_scoped(job_id, hashes)
                .await?
                .into_iter()
                .collect();
            let upload_items: Vec<CasUploadItem<'_>> = plain_chunks
                .iter()
                .filter(|chunk| missing.contains(&chunk.digest.blake3_hex))
                .map(|chunk| CasUploadItem::Chunk {
                    blake3_hex: &chunk.digest.blake3_hex,
                    data: &chunk.data,
                })
                .collect();
            let _ = upload_cas_items_bounded(
                account_id,
                job_id,
                job_key,
                self.cas_transport.as_ref(),
                upload_items,
                cas_upload_concurrency(),
            )
            .await?;
            for chunk in plain_chunks {
                if (chunk.data.len() as u64) <= max_storage_bytes {
                    let _ = self.cache.put_verified(
                        &chunk.digest.blake3_hex,
                        &chunk.data,
                        max_storage_bytes,
                    );
                }
            }
        }
        let sealed_manifest = job_key.seal_manifest(account_id, job_id, &manifest)?;
        let sealed_bytes = sealed_manifest.to_bytes();
        self.cas_transport
            .put_chunk_scoped(job_id, &manifest.root_blake3_hex, sealed_bytes.clone())
            .await?;
        if (sealed_bytes.len() as u64) <= max_storage_bytes {
            let _ = self.cache.put_unverified_blob(
                &manifest.root_blake3_hex,
                &sealed_bytes,
                max_storage_bytes,
            );
        }

        Ok(Some(CasDigest {
            blake3_hex: manifest.root_blake3_hex,
            size_bytes: manifest.total_bytes,
        }))
    }

    /// Returns the currently executing leases tracked by this worker.
    pub fn active_lease_refs(&self) -> Result<Vec<ActiveLeaseRef>, NodeError> {
        let guard = self
            .active_leases
            .lock()
            .map_err(|_| NodeError::Ipc("active_leases lock poisoned".into()))?;
        Ok(guard.values().map(|h| h.lease_ref.clone()).collect())
    }

    /// Signals cancellation for all locally running shards (self-fence / pause / shutdown).
    pub fn cancel_all_leases(&self) {
        if let Ok(guard) = self.active_leases.lock() {
            for handle in guard.values() {
                let _ = handle.cancel_tx.send(true);
            }
        }
    }

    fn reconcile_reattached_leases(&self, reattached: &[ActiveLeaseRef]) {
        let keep: HashSet<(String, u64)> = reattached
            .iter()
            .map(|r| (r.shard_id.clone(), r.lease_id))
            .collect();
        if let Ok(guard) = self.active_leases.lock() {
            for (key, handle) in guard.iter() {
                if !keep.contains(key) {
                    let _ = handle.cancel_tx.send(true);
                }
            }
        }
    }
}

/// Decrypted log frame emitted for CLI presentation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct DecryptedLogEntry {
    pub shard_id: String,
    pub lease_id: u64,
    pub seq: u64,
    pub text: String,
}

/// Decrypts one paginated [`LogsPageResponse`] using the caller's saved [`JobKey`].
pub fn decrypt_log_page(
    job_id: &str,
    job_key: &JobKey,
    page: &LogsPageResponse,
) -> Result<Vec<DecryptedLogEntry>, NodeError> {
    let mut entries = Vec::with_capacity(page.frames.len());
    for frame in &page.frames {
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

/// Fetches and decrypts all currently available log pages starting after `after`.
pub async fn decrypt_all_job_logs(
    hub: &HubHttpClient,
    job_id: &str,
    job_key: &JobKey,
    after: Option<u64>,
) -> Result<(Vec<DecryptedLogEntry>, Option<u64>, bool), NodeError> {
    let mut cursor = after;
    let mut all = Vec::new();
    let mut last_cursor = after;
    let has_more;
    loop {
        let page = hub.get_logs(job_id, cursor).await?;
        let entries = decrypt_log_page(job_id, job_key, &page)?;
        all.extend(entries);
        if let Some(c) = page.next_cursor {
            last_cursor = Some(c);
        }
        if !page.has_more {
            has_more = false;
            break;
        }
        let Some(next) = page.next_cursor else {
            has_more = true;
            break;
        };
        if cursor == Some(next) {
            has_more = true;
            break;
        }
        cursor = Some(next);
    }
    Ok((all, last_cursor, has_more))
}

/// Summary of verified artifact files written for a single completed shard.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct DownloadedShardArtifacts {
    pub shard_id: String,
    pub files_written: Vec<String>,
    pub bytes_written: u64,
}

/// Downloads, decrypts, verifies Merkle/BLAKE3 digests, and writes shard outputs into `output_dir`.
pub async fn download_and_verify_artifacts(
    cas: &dyn CasTransport,
    account_id: &str,
    status: &JobStatusResponse,
    job_key: &JobKey,
    output_dir: &Path,
) -> Result<Vec<DownloadedShardArtifacts>, NodeError> {
    download_and_verify_artifacts_with_keys(cas, account_id, status, job_key, output_dir, None)
        .await
}

/// Resolves the CAS scope ID, effective [`JobKey`], and verified output [`MerkleManifest`]
/// for a single shard (handling both regular outputs and action-cache-hit outputs).
pub(crate) async fn resolve_shard_output_manifest(
    cas: &dyn CasTransport,
    account_id: &str,
    job_id: &str,
    shard: &compute_contracts::ShardStatusView,
    job_key: &JobKey,
    peer_unwrapper: Option<(&str, &DeviceKeys, &dyn PeerKeyResolver)>,
) -> Result<Option<(String, JobKey, MerkleManifest)>, NodeError> {
    let Some(digest) = shard.output_digest.as_ref() else {
        return Ok(None);
    };

    let (scope_job_id, effective_key): (String, JobKey) =
        if let Some(cached_job_id) = shard.cached_from_job_id.as_deref() {
            let (my_device_id, my_keys, peer_keys) = peer_unwrapper.ok_or_else(|| {
                NodeError::Auth(format!(
                    "device keys and peer resolver required to decrypt cached shard `{}`",
                    shard.shard_id
                ))
            })?;
            let cached_sub = shard.cached_submitter_device_id.as_deref().ok_or_else(|| {
                NodeError::InvalidInput(format!(
                    "cached shard `{}` missing cached_submitter_device_id",
                    shard.shard_id
                ))
            })?;
            let envelope = shard
                .cached_wrapped_keys
                .iter()
                .find(|w| w.device_id == my_device_id)
                .ok_or_else(|| {
                    NodeError::Auth(format!(
                        "no cached wrapped key envelope for device `{my_device_id}` on shard `{}`",
                        shard.shard_id
                    ))
                })?;
            let unwrapped =
                unwrap_envelope(my_keys, cached_job_id, cached_sub, envelope, peer_keys).await?;
            (cached_job_id.to_owned(), unwrapped)
        } else {
            (job_id.to_owned(), job_key.clone())
        };

    let sealed_manifest_bytes = cas
        .get_chunk_scoped(&scope_job_id, &digest.blake3_hex)
        .await?;
    let sealed_manifest = SealedPayload::from_bytes(&sealed_manifest_bytes)?;
    let manifest = effective_key.open_manifest(
        account_id,
        &scope_job_id,
        &digest.blake3_hex,
        &sealed_manifest,
    )?;
    Ok(Some((scope_job_id, effective_key, manifest)))
}

/// Fetches, decrypts, and verifies all chunks for a single [`MerkleEntry`].
pub(crate) async fn fetch_and_verify_entry_chunks(
    cas: &dyn CasTransport,
    account_id: &str,
    scope_job_id: &str,
    effective_key: &JobKey,
    entry: &compute_contracts::MerkleEntry,
) -> Result<Vec<Vec<u8>>, NodeError> {
    let mut stats = MaterializeStatsAccumulator::new();
    fetch_and_verify_entry_chunks_with_stats(
        cas,
        account_id,
        scope_job_id,
        effective_key,
        entry,
        &mut stats,
    )
    .await
}

pub(crate) async fn fetch_and_verify_entry_chunks_with_stats(
    cas: &dyn CasTransport,
    account_id: &str,
    scope_job_id: &str,
    effective_key: &JobKey,
    entry: &compute_contracts::MerkleEntry,
    stats: &mut MaterializeStatsAccumulator,
) -> Result<Vec<Vec<u8>>, NodeError> {
    let mut chunk_bufs: Vec<Vec<u8>> = Vec::with_capacity(entry.chunks.len());
    for chunk_digest in &entry.chunks {
        let fetch_start = Instant::now();
        let sealed_bytes = cas
            .get_chunk_scoped(scope_job_id, &chunk_digest.blake3_hex)
            .await?;
        let fetch_dur = fetch_start.elapsed();
        let ciphertext_bytes = u64::try_from(sealed_bytes.len()).unwrap_or(u64::MAX);

        let dec_start = Instant::now();
        let sealed = SealedPayload::from_bytes(&sealed_bytes)?;
        let opened = effective_key.open_chunk(
            account_id,
            scope_job_id,
            &chunk_digest.blake3_hex,
            &sealed,
        )?;
        stats.record_hub_fetch(ciphertext_bytes, fetch_dur, dec_start.elapsed());
        chunk_bufs.push(opened);
    }
    let verify_start = Instant::now();
    let chunk_refs: Vec<&[u8]> = chunk_bufs.iter().map(Vec::as_slice).collect();
    verify_file_chunks(entry, &chunk_refs)?;
    stats.record_verify_decrypt(verify_start.elapsed());
    Ok(chunk_bufs)
}

fn reject_if_symlink(path: &Path, label: &str) -> Result<(), NodeError> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => Err(NodeError::InvalidInput(format!(
            "refusing to write artifacts through symlink `{label}`"
        ))),
        Ok(_) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(source) => Err(NodeError::Io {
            context: "inspect artifact destination path",
            source,
        }),
    }
}

/// Downloads, decrypts, and verifies shard outputs into `output_dir`, supporting action-cache-hit
/// shards via peer-pinned unwrapping of `cached_wrapped_keys` when `peer_unwrapper` is supplied.
pub async fn download_and_verify_artifacts_with_keys(
    cas: &dyn CasTransport,
    account_id: &str,
    status: &JobStatusResponse,
    job_key: &JobKey,
    output_dir: &Path,
    peer_unwrapper: Option<(&str, &DeviceKeys, &dyn PeerKeyResolver)>,
) -> Result<Vec<DownloadedShardArtifacts>, NodeError> {
    let out_dir_owned = output_dir.to_path_buf();
    crate::client_ops::run_blocking_io("create artifact output directory", move || {
        reject_if_symlink(&out_dir_owned, "output_dir")?;
        std::fs::create_dir_all(&out_dir_owned).map_err(|source| NodeError::Io {
            context: "create artifact output directory",
            source,
        })
    })
    .await?;

    let multi_shard = status.shards.len() > 1;
    let mut downloaded = Vec::new();

    for shard in &status.shards {
        let Some((scope_job_id, effective_key, manifest)) = resolve_shard_output_manifest(
            cas,
            account_id,
            &status.job_id,
            shard,
            job_key,
            peer_unwrapper,
        )
        .await?
        else {
            continue;
        };

        let shard_root = if multi_shard {
            validate_single_segment(&shard.shard_id)?;
            output_dir.join(&shard.shard_id)
        } else {
            output_dir.to_path_buf()
        };
        let shard_root_setup = shard_root.clone();
        let shard_label = shard.shard_id.clone();
        crate::client_ops::run_blocking_io("create shard artifact directory", move || {
            reject_if_symlink(&shard_root_setup, &shard_label)?;
            std::fs::create_dir_all(&shard_root_setup).map_err(|source| NodeError::Io {
                context: "create shard artifact directory",
                source,
            })
        })
        .await?;

        let mut files_written = Vec::with_capacity(manifest.entries.len());
        let mut bytes_written = 0u64;
        for entry in &manifest.entries {
            let chunk_bufs = fetch_and_verify_entry_chunks(
                cas,
                account_id,
                &scope_job_id,
                &effective_key,
                entry,
            )
            .await?;
            let shard_root_write = shard_root.clone();
            let entry_owned = entry.clone();
            crate::client_ops::run_blocking_io("write verified artifact", move || {
                write_verified_entry(&shard_root_write, &entry_owned, chunk_bufs)
            })
            .await?;
            files_written.push(entry.path.clone());
            bytes_written = bytes_written.saturating_add(entry.size_bytes);
        }

        downloaded.push(DownloadedShardArtifacts {
            shard_id: shard.shard_id.clone(),
            files_written,
            bytes_written,
        });
    }

    Ok(downloaded)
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

fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    std::hint::black_box(diff) == 0
}

/// Verifies `envelope.sender_signing_key` against the trusted submitter device key from `peer_keys`
/// and unwraps the per-job symmetric key.
pub async fn unwrap_envelope(
    device_keys: &DeviceKeys,
    job_id: &str,
    submitter_device_id: &str,
    envelope: &WrappedKeyEnvelope,
    peer_keys: &dyn PeerKeyResolver,
) -> Result<JobKey, NodeError> {
    let pinned_signing = peer_keys.resolve_signing_key(submitter_device_id).await?;

    let ephemeral_vec = B64
        .decode(envelope.ephemeral_public.trim())
        .map_err(|_| NodeError::InvalidInput("invalid ephemeral_public base64".into()))?;
    let ephemeral: [u8; 32] = ephemeral_vec
        .as_slice()
        .try_into()
        .map_err(|_| NodeError::InvalidInput("ephemeral_public must be 32 bytes".into()))?;

    let ct_bytes = B64
        .decode(envelope.ciphertext.trim())
        .map_err(|_| NodeError::InvalidInput("invalid wrapped ciphertext base64".into()))?;
    let sealed = SealedPayload::from_bytes(&ct_bytes)?;

    let sender_vec = B64
        .decode(envelope.sender_signing_key.trim())
        .map_err(|_| NodeError::InvalidInput("invalid sender_signing_key base64".into()))?;
    let sender_signing: [u8; 32] = sender_vec
        .as_slice()
        .try_into()
        .map_err(|_| NodeError::InvalidInput("sender_signing_key must be 32 bytes".into()))?;

    if !ct_eq_32(&pinned_signing, &sender_signing) {
        return Err(NodeError::Auth(format!(
            "wrapped key sender_signing_key does not match trusted device `{submitter_device_id}`"
        )));
    }

    let sig_vec = B64
        .decode(envelope.signature.trim())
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
        signing: pinned_signing,
        agreement: [0u8; 32],
    };
    Ok(unwrap_job_key(
        device_keys,
        &sender,
        CONTEXT_WRAP_V1,
        job_id.as_bytes(),
        &wrapped,
    )?)
}

pub(crate) fn validate_single_segment(seg: &str) -> Result<(), NodeError> {
    if seg.is_empty()
        || seg == "."
        || seg == ".."
        || seg.contains('/')
        || seg.contains('\\')
        || seg.contains(':')
        || seg.contains('\0')
    {
        return Err(NodeError::InvalidInput(format!(
            "unsafe path segment `{seg}`"
        )));
    }
    Ok(())
}

pub(crate) fn write_verified_entry(
    root: &Path,
    entry: &compute_contracts::MerkleEntry,
    chunk_bufs: Vec<Vec<u8>>,
) -> Result<(), NodeError> {
    let chunk_refs: Vec<&[u8]> = chunk_bufs.iter().map(Vec::as_slice).collect();
    verify_file_chunks(entry, &chunk_refs)?;

    let target = safe_join(root, &entry.path)?;
    // Reject symlinks anywhere along root -> target before creating dirs or writing files.
    let mut probe = root.to_path_buf();
    for seg in entry.path.split('/') {
        probe.push(seg);
        match std::fs::symlink_metadata(&probe) {
            Ok(meta) if meta.file_type().is_symlink() => {
                return Err(NodeError::InvalidInput(format!(
                    "refusing to write through symlink `{}`",
                    entry.path
                )));
            }
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(source) => {
                return Err(NodeError::Io {
                    context: "inspect staged artifact path",
                    source,
                });
            }
        }
    }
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
    Ok(())
}

fn safe_join(root: &Path, rel: &str) -> Result<PathBuf, NodeError> {
    if rel.is_empty()
        || rel.starts_with('/')
        || rel.contains('\\')
        || rel.contains(':')
        || rel.contains('\0')
    {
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

pub(crate) fn collect_workspace_files(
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
        let name = entry.file_name();
        if name == ".orbyn-deps" || name == ".orbyn" {
            continue;
        }
        let path = entry.path();
        let meta = std::fs::symlink_metadata(&path).map_err(|source| NodeError::Io {
            context: "stat workspace entry",
            source,
        })?;
        if meta.file_type().is_symlink() {
            continue;
        }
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

pub(crate) fn now_unix_secs() -> i64 {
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
    pub(super) struct MemoryCas {
        blobs: Mutex<HashMap<String, Vec<u8>>>,
        account_objects: Mutex<HashMap<String, Vec<u8>>>,
        missing_object_batches: Mutex<Vec<Vec<String>>>,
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

        fn missing_objects<'a>(
            &'a self,
            object_ids: Vec<String>,
        ) -> BoxFuture<'a, Result<Vec<String>, NodeError>> {
            Box::pin(async move {
                self.missing_object_batches
                    .lock()
                    .expect("lock")
                    .push(object_ids.clone());
                let guard = self.account_objects.lock().expect("lock");
                Ok(object_ids
                    .into_iter()
                    .filter(|id| !guard.contains_key(id))
                    .collect())
            })
        }

        fn put_object<'a>(
            &'a self,
            object_id: &'a str,
            ciphertext: Vec<u8>,
        ) -> BoxFuture<'a, Result<(), NodeError>> {
            Box::pin(async move {
                self.account_objects
                    .lock()
                    .expect("lock")
                    .insert(object_id.to_string(), ciphertext);
                Ok(())
            })
        }

        fn get_object<'a>(
            &'a self,
            object_id: &'a str,
        ) -> BoxFuture<'a, Result<Vec<u8>, NodeError>> {
            Box::pin(async move {
                self.account_objects
                    .lock()
                    .expect("lock")
                    .get(object_id)
                    .cloned()
                    .ok_or_else(|| NodeError::Server {
                        status: 404,
                        code: "not_found".into(),
                        message: "missing account object".into(),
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
        let peer_keys = Arc::new(StaticPeerResolver::default());
        let runtime = WorkerRuntime::new(
            identity,
            policy_mgr,
            cache,
            cas,
            peer_keys,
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
                manifest: None,
                parent_outputs: Vec::new(),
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
                ..EncryptedShardCommand::default()
            },
        )]);
        let (submit_req, _) = prepare_and_upload_job(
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
        let peer_keys = Arc::new(StaticPeerResolver::from_public_keys([
            ("laptop".into(), submitter.public()),
            ("node-1".into(), worker_keys.public()),
        ]));
        let runtime = WorkerRuntime::new(
            identity,
            policy_mgr,
            cache,
            cas,
            peer_keys,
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
                manifest: submit_req.manifest,
                parent_outputs: Vec::new(),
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
                ..EncryptedShardCommand::default()
            },
        )]);
        let files = [ManifestInputFile {
            path: "src/input.txt",
            executable: false,
            data: b"input-data",
        }];
        let (submit_req, job_key) = prepare_and_upload_job(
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
        let peer_keys = Arc::new(StaticPeerResolver::from_public_keys([
            ("laptop".into(), submitter.public()),
            ("node-1".into(), worker_keys.public()),
        ]));
        let runtime = WorkerRuntime::new(
            identity,
            policy_mgr,
            cache,
            cas.clone(),
            peer_keys,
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
                manifest: submit_req.manifest,
                parent_outputs: Vec::new(),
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
                        NodeClientMessage::ShardCompleted {
                            output_digest,
                            timings,
                            ..
                        } => {
                            let phases = timings.expect("worker timings");
                            assert!(phases.setup_ms.is_some());
                            assert!(phases.input_fetch_ms.is_some());
                            assert!(phases.execution_ms.is_some());
                            assert!(phases.output_publish_ms.is_some());
                            assert_eq!(phases.cpu_ms, None);
                            assert_eq!(phases.peak_memory_bytes, None);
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

    #[tokio::test]
    async fn hub_forged_wrapped_key_sender_is_rejected() {
        let dir = std::env::temp_dir().join(format!("orbyn-worker-forged-{}", Uuid::new_v4()));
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
        let runner = Arc::new(FakeRunner::new(FakeRunPlan::default()));

        let real_submitter = DeviceKeys::generate().expect("real");
        let forged_attacker = DeviceKeys::generate().expect("forged");
        let worker_keys = DeviceKeys::generate().expect("worker");
        let identity = test_identity(&worker_keys, "http://127.0.0.1:18080");

        let job = JobSpec {
            job_id: "job-forged".into(),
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
                command: vec!["echo".into(), "pwned".into()],
                env: vec![],
                ..EncryptedShardCommand::default()
            },
        )]);
        // Hub replaces wrapped_key + sealed manifest with an attacker-signed envelope whose
        // sender_signing_key matches the attacker key, NOT laptop's pinned trusted signing key!
        let (submit_req, _) = prepare_and_upload_job(
            &job,
            &forged_attacker,
            &[("node-1".into(), worker_keys.public())],
            &[],
            &cmds,
            cas.as_ref(),
        )
        .await
        .expect("prepare");

        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let peer_keys = Arc::new(StaticPeerResolver::from_public_keys([(
            "laptop".into(),
            real_submitter.public(),
        )]));
        let runtime = WorkerRuntime::new(
            identity,
            policy_mgr,
            cache,
            cas,
            peer_keys,
            runner.clone(),
            WorkerConfig::default(),
            dir.join("work"),
        );

        let server_task = tokio::spawn(async move {
            let (sock, _) = listener.accept().await.expect("accept");
            let mut ws = tokio_tungstenite::accept_async(sock).await.expect("ws");
            ws.send(Message::Text(
                serde_json::to_string(&NodeServerMessage::Challenge {
                    challenge: NodeConnectChallenge {
                        nonce_b64: B64.encode([4u8; 32]),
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
                    lease_id: 77,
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
                manifest: submit_req.manifest,
                parent_outputs: Vec::new(),
            };
            ws.send(Message::Text(
                serde_json::to_string(&assign).expect("ser").into(),
            ))
            .await
            .expect("send");

            loop {
                if let Some(Ok(Message::Text(txt))) = ws.next().await {
                    let msg: NodeClientMessage = serde_json::from_str(&txt).expect("parse");
                    if let NodeClientMessage::ShardFailed {
                        failure_kind,
                        message,
                        ..
                    } = msg
                    {
                        assert_eq!(failure_kind, ShardFailureKind::BadDigest);
                        assert!(
                            message
                                .as_deref()
                                .unwrap_or_default()
                                .contains("does not match trusted device")
                        );
                        break;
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

        server_task.await.expect("server");
        assert!(runner.observed_requests.lock().expect("lock").is_empty());
        let _ = shutdown_tx.send(true);
        let _ = worker_task.await;
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn engine_peer_resolver_caches_trusted_refreshes_unknown_and_drops_removed() {
        use crate::client::EngineDeviceRecord;

        struct MockEngine {
            devices: Mutex<Vec<EngineDeviceRecord>>,
        }
        impl EngineAuthClient for MockEngine {
            fn login<'a>(
                &'a self,
                _email: &'a str,
                _password: &'a str,
                _device_name: &'a str,
                _hub_url: &'a str,
            ) -> BoxFuture<'a, Result<StoredDeviceIdentity, NodeError>> {
                Box::pin(async { Err(NodeError::Auth("unused".into())) })
            }

            fn list_devices<'a>(
                &'a self,
                _bearer_token: &'a str,
            ) -> BoxFuture<'a, Result<Vec<EngineDeviceRecord>, NodeError>> {
                Box::pin(async move { Ok(self.devices.lock().expect("lock").clone()) })
            }
        }

        let self_keys = DeviceKeys::generate().expect("self");
        let dev_a = DeviceKeys::generate().expect("dev_a");
        let dev_b = DeviceKeys::generate().expect("dev_b");
        let dev_revoked = DeviceKeys::generate().expect("revoked");
        let identity = test_identity(&self_keys, "http://127.0.0.1:18080");

        let engine = Arc::new(MockEngine {
            devices: Mutex::new(vec![EngineDeviceRecord {
                id: "dev-a".into(),
                name: "A".into(),
                platform: "linux".into(),
                app: Some("compute".into()),
                state: "trusted".into(),
                signing_key: B64.encode(dev_a.public().signing),
                agreement_key: B64.encode(dev_a.public().agreement),
                current: false,
            }]),
        });
        let resolver = EnginePeerResolver::new(engine.clone(), &identity).expect("resolver");

        assert_eq!(
            resolver.resolve_signing_key("dev-a").await.expect("dev-a"),
            dev_a.public().signing
        );
        assert_eq!(
            resolver.resolve_signing_key("node-1").await.expect("self"),
            self_keys.public().signing
        );

        // Remove dev-a, add dev-b (trusted) and dev-revoked (not trusted).
        {
            let mut guard = engine.devices.lock().expect("lock");
            *guard = vec![
                EngineDeviceRecord {
                    id: "dev-b".into(),
                    name: "B".into(),
                    platform: "macos".into(),
                    app: Some("compute".into()),
                    state: "trusted".into(),
                    signing_key: B64.encode(dev_b.public().signing),
                    agreement_key: B64.encode(dev_b.public().agreement),
                    current: false,
                },
                EngineDeviceRecord {
                    id: "dev-revoked".into(),
                    name: "R".into(),
                    platform: "linux".into(),
                    app: Some("compute".into()),
                    state: "revoked".into(),
                    signing_key: B64.encode(dev_revoked.public().signing),
                    agreement_key: B64.encode(dev_revoked.public().agreement),
                    current: false,
                },
            ];
        }

        // Resolving unknown dev-b refreshes from Engine and drops removed dev-a.
        assert_eq!(
            resolver.resolve_signing_key("dev-b").await.expect("dev-b"),
            dev_b.public().signing
        );
        assert!(resolver.resolve_signing_key("dev-a").await.is_err());
        assert!(resolver.resolve_signing_key("dev-revoked").await.is_err());

        // TTL eviction refreshes even known keys without needing an unknown device ID query.
        let short_ttl_resolver = EnginePeerResolver::new(engine.clone(), &identity)
            .expect("ttl resolver")
            .with_ttl(Duration::from_millis(20));
        assert_eq!(
            short_ttl_resolver
                .resolve_signing_key("dev-b")
                .await
                .expect("cached dev-b"),
            dev_b.public().signing
        );
        {
            let mut guard = engine.devices.lock().expect("lock");
            guard.clear();
        }
        tokio::time::sleep(Duration::from_millis(30)).await;
        assert!(
            short_ttl_resolver
                .resolve_signing_key("dev-b")
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn mid_shard_ws_drop_and_reconnect_still_delivers_completion() {
        use crate::runner::{LogChunk, LogStream, RunFuture, RunOutcome};

        struct PostDelayRunner {
            delay: Duration,
        }
        impl SandboxRunner for PostDelayRunner {
            fn run_shard<'a>(
                &'a self,
                req: RunJobRequest,
                log_tx: mpsc::Sender<LogChunk>,
                _cancel: watch::Receiver<bool>,
            ) -> RunFuture<'a> {
                Box::pin(async move {
                    tokio::time::sleep(self.delay).await;
                    let _ = log_tx
                        .send(LogChunk {
                            stream: LogStream::Stdout,
                            bytes: b"survived disconnect\n".to_vec(),
                        })
                        .await;
                    let out = req.workspace_dir.join("out");
                    std::fs::create_dir_all(&out).expect("mkdir out");
                    std::fs::write(out.join("done.txt"), b"ok\n").expect("write out");
                    Ok(RunOutcome::Completed { exit_code: 0 })
                })
            }
        }

        let dir = std::env::temp_dir().join(format!("orbyn-worker-reconnect-{}", Uuid::new_v4()));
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
        let runner = Arc::new(PostDelayRunner {
            delay: Duration::from_millis(150),
        });

        let submitter = DeviceKeys::generate().expect("sub");
        let worker_keys = DeviceKeys::generate().expect("worker");
        let identity = test_identity(&worker_keys, "http://127.0.0.1:18080");

        let job = JobSpec {
            job_id: "job-reconnect".into(),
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
                ..EncryptedShardCommand::default()
            },
        )]);
        let (submit_req, job_key) = prepare_and_upload_job(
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
        let peer_keys = Arc::new(StaticPeerResolver::from_public_keys([(
            "laptop".into(),
            submitter.public(),
        )]));
        let runtime = WorkerRuntime::new(
            identity,
            policy_mgr,
            cache,
            cas,
            peer_keys,
            runner,
            WorkerConfig::default(),
            dir.join("work"),
        );

        let lease_ref = ActiveLeaseRef {
            job_id: "job-reconnect".into(),
            shard_id: "s1".into(),
            lease_id: 12,
        };
        let server_task = tokio::spawn(async move {
            // Session 1: assign lease, wait for LeaseAck, then abruptly drop WS.
            let (sock1, _) = listener.accept().await.expect("accept1");
            let mut ws1 = tokio_tungstenite::accept_async(sock1).await.expect("ws1");
            ws1.send(Message::Text(
                serde_json::to_string(&NodeServerMessage::Challenge {
                    challenge: NodeConnectChallenge {
                        nonce_b64: B64.encode([1u8; 32]),
                        issued_at_unix: 100,
                        expires_at_unix: 200,
                    },
                })
                .expect("ser")
                .into(),
            ))
            .await
            .expect("send");
            let _auth1 = ws1.next().await;
            ws1.send(Message::Text(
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
                    lease_id: 12,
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
                manifest: submit_req.manifest,
                parent_outputs: Vec::new(),
            };
            ws1.send(Message::Text(
                serde_json::to_string(&assign).expect("ser").into(),
            ))
            .await
            .expect("send");

            loop {
                if let Some(Ok(Message::Text(txt))) = ws1.next().await
                    && matches!(
                        serde_json::from_str::<NodeClientMessage>(&txt),
                        Ok(NodeClientMessage::LeaseAck { .. })
                    )
                {
                    break;
                }
            }
            drop(ws1);

            // Give shard time to finish while disconnected!
            tokio::time::sleep(Duration::from_millis(300)).await;

            // Session 2: worker reconnects, receives Authenticated, and immediately flushes queued LogFrame + ShardCompleted!
            let (sock2, _) = listener.accept().await.expect("accept2");
            let mut ws2 = tokio_tungstenite::accept_async(sock2).await.expect("ws2");
            ws2.send(Message::Text(
                serde_json::to_string(&NodeServerMessage::Challenge {
                    challenge: NodeConnectChallenge {
                        nonce_b64: B64.encode([2u8; 32]),
                        issued_at_unix: 100,
                        expires_at_unix: 200,
                    },
                })
                .expect("ser")
                .into(),
            ))
            .await
            .expect("send");
            let _auth2 = ws2.next().await;
            ws2.send(Message::Text(
                serde_json::to_string(&NodeServerMessage::Authenticated {
                    device_id: "node-1".into(),
                    status: NodeStatus::Ready,
                    reattached_leases: vec![lease_ref],
                })
                .expect("ser")
                .into(),
            ))
            .await
            .expect("send");

            let mut saw_log = false;
            let mut saw_completed = false;
            let deadline = tokio::time::sleep(Duration::from_secs(3));
            tokio::pin!(deadline);
            loop {
                tokio::select! {
                    _ = &mut deadline => break,
                    incoming = ws2.next() => {
                        if let Some(Ok(Message::Text(txt))) = incoming {
                            match serde_json::from_str::<NodeClientMessage>(&txt).expect("parse") {
                                NodeClientMessage::LogFrame { lease_id, seq, sealed_frame_b64, .. } => {
                                    let bytes = B64.decode(&sealed_frame_b64).expect("b64");
                                    let sealed = SealedPayload::from_bytes(&bytes).expect("sealed");
                                    let plain = job_key.open_log_frame("job-reconnect", "s1", lease_id, seq, &sealed).expect("open");
                                    if String::from_utf8_lossy(&plain).contains("survived disconnect") {
                                        saw_log = true;
                                    }
                                }
                                NodeClientMessage::ShardCompleted { output_digest, .. } => {
                                    assert!(output_digest.is_some());
                                    saw_completed = true;
                                    break;
                                }
                                _ => {}
                            }
                        }
                    }
                }
            }
            assert!(saw_log, "expected buffered LogFrame over session 2");
            assert!(
                saw_completed,
                "expected buffered ShardCompleted over session 2"
            );
        });

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let ws_url = format!("ws://{addr}/v1/nodes/ws");
        let runtime_clone = runtime.clone();
        let rx1 = shutdown_rx.clone();
        let (ws1, _) = tokio_tungstenite::connect_async(&ws_url)
            .await
            .expect("connect1");
        let w1 = tokio::spawn(async move {
            let _ = runtime_clone.run_ws_stream(ws1, rx1).await;
        });
        let _ = w1.await;

        let (ws2, _) = tokio_tungstenite::connect_async(&ws_url)
            .await
            .expect("connect2");
        let w2 = tokio::spawn(async move {
            let _ = runtime.run_ws_stream(ws2, shutdown_rx).await;
        });

        server_task.await.expect("server");
        let _ = shutdown_tx.send(true);
        let _ = w2.await;
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn paused_node_refuses_lease_with_node_paused_and_reconnect_cancels_stale_lease() {
        let dir = std::env::temp_dir().join(format!("orbyn-worker-paused-{}", Uuid::new_v4()));
        let policy_path = dir.join("node-policy.toml");
        let mut policy = default_policy(dir.to_string_lossy());
        policy.role = DeviceRole::Node;
        policy.ceiling = NodeCeiling {
            max_sandbox: SandboxKind::Container,
            ..NodeCeiling::default()
        };
        policy.sharing_enabled = false;
        policy.active_budget.sharing_enabled = false;
        let policy_mgr = PolicyManager::from_policy(policy_path, policy).expect("policy");
        let cache = CasStore::open(&dir).expect("cache");
        let cas = Arc::new(MemoryCas::default());
        let runner = Arc::new(FakeRunner::new(FakeRunPlan::default()));
        let submitter = DeviceKeys::generate().expect("sub");
        let worker_keys = DeviceKeys::generate().expect("worker");
        let identity = test_identity(&worker_keys, "http://127.0.0.1:18080");
        let runtime = WorkerRuntime::new(
            identity,
            policy_mgr,
            cache,
            cas.clone(),
            Arc::new(StaticPeerResolver::from_public_keys([(
                "laptop".into(),
                submitter.public(),
            )])),
            runner,
            WorkerConfig::default(),
            dir.join("work"),
        );

        let now = now_unix_ms();
        let assign = NodeServerMessage::LeaseAssign {
            lease: Box::new(LeaseGrant {
                lease_id: 3,
                job_id: "job-paused".into(),
                shard_id: "s1".into(),
                device_id: "node-1".into(),
                attempt: 1,
                ttl_secs: 30,
                issued_at_unix_ms: now,
                expires_at_unix_ms: now + 30_000,
            }),
            job: Box::new(JobSpec {
                job_id: "job-paused".into(),
                account_id: "acct-1".into(),
                submitter_device_id: "laptop".into(),
                ..JobSpec::default()
            }),
            shard: Box::new(ShardSpec {
                shard_id: "s1".into(),
                ..ShardSpec::default()
            }),
            wrapped_key: Box::new(WrappedKeyEnvelope::default()),
            sealed_manifest_b64: String::new(),
            manifest: None,
            parent_outputs: Vec::new(),
        };
        runtime
            .handle_server_message(assign)
            .await
            .expect("handle paused lease");
        let queued = runtime.outgoing.pop_front().expect("queued failure");
        assert!(matches!(
            queued,
            NodeClientMessage::ShardFailed {
                failure_kind: ShardFailureKind::NodePaused,
                ..
            }
        ));

        // Verify reconcile_reattached_leases cancels local active leases missing from Hub's list.
        let (deadline_tx, _) = watch::channel(now + 30_000);
        let (cancel_tx, cancel_rx) = watch::channel(false);
        runtime.active_leases.lock().expect("lock").insert(
            ("s1".into(), 99),
            RunningLeaseHandle {
                lease_ref: ActiveLeaseRef {
                    job_id: "j1".into(),
                    shard_id: "s1".into(),
                    lease_id: 99,
                },
                cpu_cores: 1,
                memory_bytes: 0,
                vram_bytes: 0,
                storage_bytes: 0,
                deadline_tx,
                cancel_tx,
                preempt_cancelled: Arc::new(AtomicBool::new(false)),
            },
        );
        runtime.reconcile_reattached_leases(&[]);
        assert!(*cancel_rx.borrow());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn decrypt_log_page_and_download_verified_artifacts_rejects_tampering() {
        use compute_contracts::ShardStatusView;

        let dir = std::env::temp_dir().join(format!("orbyn-worker-artifacts-{}", Uuid::new_v4()));
        let cas = MemoryCas::default();
        let job_key = JobKey::generate().expect("key");
        let input = [ManifestInputFile {
            path: "out/report.txt",
            executable: false,
            data: b"verified artifact bytes\n",
        }];
        let (manifest, chunks) = build_merkle_manifest(&input, MAX_CHUNK_BYTES).expect("manifest");
        for chunk in chunks {
            let sealed = job_key
                .seal_chunk("acct-1", "job-art", &chunk.data)
                .expect("seal");
            cas.put_chunk(&chunk.digest.blake3_hex, sealed.payload.to_bytes())
                .await
                .expect("put");
        }
        let sealed_manifest = job_key
            .seal_manifest("acct-1", "job-art", &manifest)
            .expect("seal manifest");
        cas.put_chunk(&manifest.root_blake3_hex, sealed_manifest.to_bytes())
            .await
            .expect("put manifest");

        let status = JobStatusResponse {
            job_id: "job-art".into(),
            shards: vec![ShardStatusView {
                duration_ms: None,
                shard_id: "shard-0".into(),
                output_digest: Some(CasDigest {
                    blake3_hex: manifest.root_blake3_hex.clone(),
                    size_bytes: manifest.total_bytes,
                }),
                ..ShardStatusView::default()
            }],
            ..JobStatusResponse::default()
        };

        let out_dir = dir.join("out");
        let downloaded = download_and_verify_artifacts(&cas, "acct-1", &status, &job_key, &out_dir)
            .await
            .expect("download");
        assert_eq!(downloaded.len(), 1);
        assert_eq!(
            std::fs::read(out_dir.join("out/report.txt")).expect("read"),
            b"verified artifact bytes\n"
        );

        let sealed_log = job_key
            .seal_log_frame("job-art", "shard-0", 1, 1, b"hello log\n")
            .expect("log");
        let page = LogsPageResponse {
            job_id: "job-art".into(),
            frames: vec![compute_contracts::SealedLogFrameView {
                cursor: 1,
                shard_id: "shard-0".into(),
                lease_id: 1,
                seq: 1,
                sealed_frame_b64: B64.encode(sealed_log.to_bytes()),
            }],
            next_cursor: Some(1),
            has_more: false,
        };
        let logs = decrypt_log_page("job-art", &job_key, &page).expect("decrypt");
        assert_eq!(logs.len(), 1);
        assert_eq!(logs[0].text, "hello log\n");

        // Wrong key must reject manifest decryption.
        let wrong_key = JobKey::generate().expect("wrong");
        assert!(
            download_and_verify_artifacts(&cas, "acct-1", &status, &wrong_key, &dir.join("bad"))
                .await
                .is_err()
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn ipc_status_reports_live_leases_and_pause_cancels_them() {
        use crate::client::MemoryKeyStore;
        use crate::ipc::{DaemonState, handle_ipc_request};
        use compute_contracts::{LocalIpcRequest, LocalIpcResponse};
        use tokio::sync::RwLock as AsyncRwLock;

        let dir = std::env::temp_dir().join(format!("orbyn-worker-ipc-{}", Uuid::new_v4()));
        let policy_path = dir.join("node-policy.toml");
        let mut policy = default_policy(dir.to_string_lossy());
        policy.role = DeviceRole::Node;
        policy.sharing_enabled = true;
        policy.active_budget.sharing_enabled = true;
        let policy_mgr = PolicyManager::from_policy(policy_path, policy).expect("policy");
        let cache = CasStore::open(&dir).expect("cache");
        let cas = Arc::new(MemoryCas::default());
        let worker_keys = DeviceKeys::generate().expect("worker");
        let identity = test_identity(&worker_keys, "http://127.0.0.1:18080");
        let runtime = WorkerRuntime::new(
            identity,
            policy_mgr.clone(),
            cache.clone(),
            cas,
            Arc::new(StaticPeerResolver::default()),
            Arc::new(FakeRunner::new(FakeRunPlan::default())),
            WorkerConfig::default(),
            dir.join("work"),
        );

        let (deadline_tx, _) = watch::channel(now_unix_ms() + 30_000);
        let (cancel_tx, cancel_rx) = watch::channel(false);
        runtime.active_leases.lock().expect("lock").insert(
            ("s1".into(), 42),
            RunningLeaseHandle {
                lease_ref: ActiveLeaseRef {
                    job_id: "job-ipc".into(),
                    shard_id: "s1".into(),
                    lease_id: 42,
                },
                cpu_cores: 1,
                memory_bytes: 0,
                vram_bytes: 0,
                storage_bytes: 0,
                deadline_tx,
                cancel_tx,
                preempt_cancelled: Arc::new(AtomicBool::new(false)),
            },
        );

        let (shutdown_tx, _) = watch::channel(false);
        let state = DaemonState {
            policy: policy_mgr,
            cache,
            keystore: Arc::new(MemoryKeyStore::default()),
            node_status: Arc::new(AsyncRwLock::new(NodeStatus::Ready)),
            docker_available: false,
            shutdown_tx,
            worker: Arc::new(AsyncRwLock::new(Some(runtime))),
            identity_reload: None,
        };

        let resp = handle_ipc_request(LocalIpcRequest::GetDaemonStatus, &state).await;
        match resp {
            LocalIpcResponse::DaemonStatus { status } => {
                assert_eq!(status.active_leases.len(), 1);
                assert_eq!(status.active_leases[0].lease_id, 42);
            }
            other => panic!("unexpected IPC response: {other:?}"),
        }

        let pause_resp = handle_ipc_request(
            LocalIpcRequest::ControlNode {
                action: NodeControlAction::Pause,
            },
            &state,
        )
        .await;
        assert!(matches!(pause_resp, LocalIpcResponse::PolicyUpdated { .. }));
        assert!(*cancel_rx.borrow(), "IPC Pause must cancel active leases");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn stages_parent_outputs_skips_internal_dirs_and_decrypts_cached_artifacts() {
        use compute_contracts::ShardStatusView;

        let dir = std::env::temp_dir().join(format!("orbyn-worker-unit4-{}", Uuid::new_v4()));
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

        let submitter1 = DeviceKeys::generate().expect("sub1");
        let submitter2 = DeviceKeys::generate().expect("sub2");
        let worker_keys = DeviceKeys::generate().expect("worker");
        let identity = test_identity(&worker_keys, "http://127.0.0.1:18080");
        let peer_keys = Arc::new(StaticPeerResolver::from_public_keys([
            ("sub-1".into(), submitter1.public()),
            ("sub-2".into(), submitter2.public()),
            ("node-1".into(), worker_keys.public()),
        ]));

        let runtime = WorkerRuntime::new(
            identity,
            policy_mgr,
            cache.clone(),
            cas.clone(),
            peer_keys.clone(),
            Arc::new(FakeRunner::new(FakeRunPlan::default())),
            WorkerConfig::default(),
            dir.join("work"),
        );

        // Seal a cached parent output from `job-src` submitted by `sub-1`.
        let src_key = JobKey::generate().expect("src key");
        let parent_files = [ManifestInputFile {
            path: "bin/out.txt",
            executable: true,
            data: b"cached-parent-data",
        }];
        let (parent_manifest, parent_chunks) =
            build_merkle_manifest(&parent_files, MAX_CHUNK_BYTES).expect("manifest");
        for chunk in &parent_chunks {
            let sealed = src_key
                .seal_chunk("acct-1", "job-src", &chunk.data)
                .expect("seal chunk");
            cas.put_chunk(&chunk.digest.blake3_hex, sealed.payload.to_bytes())
                .await
                .expect("put chunk");
        }
        let sealed_parent_manifest = src_key
            .seal_manifest("acct-1", "job-src", &parent_manifest)
            .expect("seal manifest");
        cas.put_chunk(
            &parent_manifest.root_blake3_hex,
            sealed_parent_manifest.to_bytes(),
        )
        .await
        .expect("put manifest");

        let wrap_to = |recipient: &DevicePublic| {
            let w = wrap_job_key(
                &submitter1,
                recipient,
                CONTEXT_WRAP_V1,
                b"job-src",
                &src_key,
            )
            .expect("wrap");
            WrappedKeyEnvelope {
                device_id: String::new(),
                ephemeral_public: B64.encode(w.ephemeral),
                ciphertext: B64.encode(w.sealed.to_bytes()),
                sender_signing_key: B64.encode(submitter1.public().signing),
                signature: B64.encode(w.signature),
            }
        };
        let mut node_env = wrap_to(&worker_keys.public());
        node_env.device_id = "node-1".into();
        let mut sub2_env = wrap_to(&submitter2.public());
        sub2_env.device_id = "sub-2".into();

        let ws_dir = dir.join("staging-test");
        std::fs::create_dir_all(&ws_dir).expect("mkdir");
        let mut pinned = Vec::new();
        let cur_key = JobKey::generate().expect("cur key");
        let parent_refs = [ShardOutputRef {
            parent_shard_id: "shard-a".into(),
            output_digest: CasDigest {
                blake3_hex: parent_manifest.root_blake3_hex.clone(),
                size_bytes: parent_manifest.total_bytes,
            },
            source_job_id: Some("job-src".into()),
            source_submitter_device_id: Some("sub-1".into()),
            source_wrapped_key: Some(node_env),
        }];
        let mut mat_acc = MaterializeStatsAccumulator::new();
        runtime
            .stage_parent_outputs(
                &worker_keys,
                "acct-1",
                "job-cur",
                &cur_key,
                &parent_refs,
                &ws_dir,
                10 * 1024 * 1024,
                &mut pinned,
                &mut mat_acc,
            )
            .await
            .expect("stage parent outputs");
        assert_eq!(
            std::fs::read(ws_dir.join(".orbyn-deps/shard-a/bin/out.txt")).expect("read staged"),
            b"cached-parent-data"
        );
        assert!(cache.contains(&parent_chunks[0].digest.blake3_hex));

        // Reject unsafe parent_shard_id traversal segments.
        let bad_refs = [ShardOutputRef {
            parent_shard_id: "../escape".into(),
            output_digest: parent_refs[0].output_digest.clone(),
            ..ShardOutputRef::default()
        }];
        assert!(
            runtime
                .stage_parent_outputs(
                    &worker_keys,
                    "acct-1",
                    "job-cur",
                    &cur_key,
                    &bad_refs,
                    &ws_dir,
                    10 * 1024 * 1024,
                    &mut pinned,
                    &mut mat_acc,
                )
                .await
                .is_err()
        );

        // upload_workspace_outputs skips `.orbyn-deps` and `.orbyn` and caches produced chunks.
        std::fs::create_dir_all(ws_dir.join(".orbyn")).expect("mkdir .orbyn");
        std::fs::write(ws_dir.join(".orbyn/secret.txt"), b"skip-me").expect("write .orbyn");
        std::fs::write(ws_dir.join("produced.txt"), b"fresh-output").expect("write produced");
        let out_digest = runtime
            .upload_workspace_outputs("acct-1", "job-cur", &cur_key, &ws_dir, 10 * 1024 * 1024)
            .await
            .expect("upload outputs")
            .expect("some digest");
        assert!(cache.contains(&out_digest.blake3_hex));
        let expected_chunk_hex = blake3::hash(b"fresh-output").to_hex().to_string();
        assert!(cache.contains(&expected_chunk_hex));
        let sealed_out_manifest = cas
            .get_chunk(&out_digest.blake3_hex)
            .await
            .expect("get out");
        let opened_out = cur_key
            .open_manifest(
                "acct-1",
                "job-cur",
                &out_digest.blake3_hex,
                &SealedPayload::from_bytes(&sealed_out_manifest).expect("sealed"),
            )
            .expect("open out manifest");
        let paths: Vec<&str> = opened_out.entries.iter().map(|e| e.path.as_str()).collect();
        assert_eq!(paths, vec!["produced.txt"]);

        // download_and_verify_artifacts_with_keys decrypts cached shard via peer-pinned unwrap.
        let status = JobStatusResponse {
            job_id: "job-cur".into(),
            shards: vec![ShardStatusView {
                duration_ms: None,
                shard_id: "shard-a".into(),
                state: ShardState::Completed,
                output_digest: Some(CasDigest {
                    blake3_hex: parent_manifest.root_blake3_hex.clone(),
                    size_bytes: parent_manifest.total_bytes,
                }),
                cache_hit: true,
                cached_from_job_id: Some("job-src".into()),
                cached_submitter_device_id: Some("sub-1".into()),
                cached_wrapped_keys: vec![sub2_env],
                ..ShardStatusView::default()
            }],
            ..JobStatusResponse::default()
        };
        let dl_dir = dir.join("downloaded");
        let downloaded = download_and_verify_artifacts_with_keys(
            cas.as_ref(),
            "acct-1",
            &status,
            &cur_key,
            &dl_dir,
            Some(("sub-2", &submitter2, peer_keys.as_ref())),
        )
        .await
        .expect("download cached artifacts");
        assert_eq!(downloaded.len(), 1);
        assert_eq!(
            std::fs::read(dl_dir.join("bin/out.txt")).expect("read dl"),
            b"cached-parent-data"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn sparse_action_key_binds_only_materialized_inputs_and_fails_closed() {
        let mut cmd = EncryptedShardCommand {
            image: Some(format!("rust@sha256:{}", "a".repeat(64))),
            command: vec!["cargo".into(), "test".into()],
            env: vec![("ORBYN_CARGO_HERMETIC".into(), "1".into())],
            sparse_paths: vec!["crate".into(), "Cargo.lock".into()],
            ..Default::default()
        };
        let constraints = ShardConstraints {
            os: Some("linux".into()),
            arch: Some("x86_64".into()),
            ..Default::default()
        };
        let root = |cmd: &EncryptedShardCommand, lock, unrelated| {
            let files = [
                ManifestInputFile {
                    path: "crate/src/lib.rs",
                    executable: false,
                    data: b"src",
                },
                ManifestInputFile {
                    path: "Cargo.lock",
                    executable: false,
                    data: lock,
                },
                ManifestInputFile {
                    path: "other/file",
                    executable: false,
                    data: unrelated,
                },
            ];
            input_root(cmd, &constraints, Some(&files), "full").expect("root")
        };
        let original = root(&cmd, b"lock", b"a");
        assert_ne!(original, "full");
        assert_eq!(original, root(&cmd, b"lock", b"b"));
        assert_ne!(original, root(&cmd, b"new", b"a"));
        cmd.sparse_paths.push("missing".into());
        assert_eq!(root(&cmd, b"lock", b"a"), "full");
        cmd.sparse_paths.pop();
        cmd.image = Some("rust:latest".into());
        assert_eq!(root(&cmd, b"lock", b"a"), "full");
    }

    #[test]
    fn populate_action_key_hashes_propagates_topologically() {
        let mut shards = vec![
            ShardSpec {
                shard_id: "b".into(),
                use_action_cache: true,
                ..ShardSpec::default()
            },
            ShardSpec {
                shard_id: "a".into(),
                use_action_cache: true,
                ..ShardSpec::default()
            },
        ];
        let edges = vec![ShardEdge {
            parent_shard_id: "a".into(),
            child_shard_id: "b".into(),
        }];
        let mut cmds = HashMap::from([
            (
                "a".to_string(),
                EncryptedShardCommand {
                    image: None,
                    command: vec!["echo".into(), "a".into()],
                    env: vec![],
                    ..EncryptedShardCommand::default()
                },
            ),
            (
                "b".to_string(),
                EncryptedShardCommand {
                    image: None,
                    command: vec!["echo".into(), "b".into()],
                    env: vec![],
                    ..EncryptedShardCommand::default()
                },
            ),
        ]);

        let mut shards_v1 = shards.clone();
        shards_v1[0].action_key_hash = "forged".into();
        assert!(
            populate_action_key_hashes(&mut shards_v1, &edges, &HashMap::new(), "root").is_err()
        );
        populate_action_key_hashes(&mut shards_v1, &edges, &cmds, &"0".repeat(64))
            .expect("hash v1");
        assert_eq!(shards_v1[0].action_key_hash.len(), 64);
        assert_eq!(shards_v1[1].action_key_hash.len(), 64);

        // Changing parent `a`'s command must invalidate child `b`'s action_key_hash.
        cmds.get_mut("a").expect("a").command = vec!["echo".into(), "a2".into()];
        populate_action_key_hashes(&mut shards, &edges, &cmds, &"0".repeat(64)).expect("hash v2");
        assert_ne!(shards[1].action_key_hash, shards_v1[1].action_key_hash);
        assert_ne!(shards[0].action_key_hash, shards_v1[0].action_key_hash);
    }

    #[tokio::test]
    async fn execute_leased_shard_rejects_unsafe_job_and_shard_ids_before_touching_workspace() {
        let dir = std::env::temp_dir().join(format!("orbyn-worker-seg-{}", Uuid::new_v4()));
        let work_root = dir.join("work");
        std::fs::create_dir_all(&work_root).expect("create work_root");
        let sentinel = dir.join("sentinel.txt");
        std::fs::write(&sentinel, b"keep").expect("write sentinel");

        let policy_path = dir.join("node-policy.toml");
        let mut policy = default_policy(dir.to_string_lossy());
        policy.role = DeviceRole::Node;
        policy.sharing_enabled = true;
        policy.active_budget.sharing_enabled = true;
        let policy_mgr = PolicyManager::from_policy(policy_path, policy).expect("policy");
        let cache = CasStore::open(&dir).expect("cache");
        let cas = Arc::new(MemoryCas::default());
        let worker_keys = DeviceKeys::generate().expect("worker");
        let identity = test_identity(&worker_keys, "http://127.0.0.1:18080");
        let peer_keys = Arc::new(StaticPeerResolver::default());
        let runner = Arc::new(FakeRunner::new(FakeRunPlan::default()));
        let runtime = WorkerRuntime::new(
            identity,
            policy_mgr,
            cache,
            cas,
            peer_keys,
            runner,
            WorkerConfig::default(),
            work_root.clone(),
        );

        let (_cancel_tx, cancel_rx) = watch::channel(false);
        for (bad_job_id, bad_shard_id) in [
            ("../escape", "s1"),
            ("j1", "../escape"),
            ("a/b", "s1"),
            ("j1", "a/b"),
            ("a:b", "s1"),
            ("j1", "a:b"),
            ("", "s1"),
            ("j1", ""),
        ] {
            let lease = LeaseGrant {
                lease_id: 1,
                job_id: bad_job_id.into(),
                shard_id: bad_shard_id.into(),
                device_id: "node-1".into(),
                attempt: 1,
                ttl_secs: 30,
                issued_at_unix_ms: 0,
                expires_at_unix_ms: 30_000,
            };
            let err = runtime
                .execute_leased_shard(
                    &mut Default::default(),
                    &lease,
                    &JobSpec::default(),
                    &ShardSpec::default(),
                    &WrappedKeyEnvelope::default(),
                    "",
                    None,
                    &[],
                    cancel_rx.clone(),
                )
                .await
                .err()
                .expect("unsafe lease ids must fail");
            assert!(
                matches!(err, NodeError::InvalidInput(_)),
                "expected InvalidInput for ({bad_job_id:?}, {bad_shard_id:?}), got {err:?}"
            );
        }

        assert!(
            sentinel.exists(),
            "sentinel outside work_root must stay intact"
        );
        assert!(
            std::fs::read_dir(&work_root)
                .expect("read work_root")
                .next()
                .is_none(),
            "no workspace directory should be created for invalid IDs"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn politeness_idle_only_and_battery_preempt_and_resume_cleanly() {
        use crate::politeness::MockIdleProbe;

        let dir = std::env::temp_dir().join(format!("orbyn-polite-test-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).expect("mkdir");
        let keys = DeviceKeys::generate().expect("keys");
        let identity = StoredDeviceIdentity {
            account_id: "acct-1".into(),
            device_id: "dev-idle".into(),
            device_name: "workstation".into(),
            email: "u@example.com".into(),
            engine_url: "https://api.orbyn.dev".into(),
            hub_url: "https://compute.orbyn.dev".into(),
            session_token: "tok".into(),
            device_keys_b64: B64.encode(keys.to_bytes().as_slice()),
        };

        let mut pol = crate::policy::default_policy(dir.to_string_lossy());
        pol.role = DeviceRole::Both;
        pol.sharing_enabled = true;
        pol.ceiling.allowed_politeness_modes =
            vec![PolitenessMode::IdleOnly, PolitenessMode::Shared];
        pol.active_budget.sharing_enabled = true;
        pol.active_budget.politeness_mode = PolitenessMode::IdleOnly;
        let policy = PolicyManager::from_policy(dir.join("node-policy.toml"), pol).expect("policy");
        let cache = CasStore::open(&dir).expect("cas");

        let probe = Arc::new(MockIdleProbe::new(Some(600), false));
        let cfg = WorkerConfig {
            idle_probe: probe.clone(),
            idle_after_secs: 300,
            pause_on_battery: true,
            lan_endpoint: Some("http://192.168.1.42:9443".into()),
            ..WorkerConfig::default()
        };
        let runtime = WorkerRuntime::new(
            identity,
            policy,
            cache,
            Arc::new(MemoryCas::default()),
            Arc::new(StaticPeerResolver::default()),
            Arc::new(FakeRunner::new(FakeRunPlan::default())),
            cfg,
            dir.join("work"),
        );

        let snap_view = runtime.probe_status_snapshot().await.expect("snap");
        let caps = snap_view.caps;
        let budget = snap_view.budget;
        assert_eq!(caps.active_lease_count, Some(0));
        assert!(!snap_view.node_name.is_empty());
        assert!(caps.user_idle);
        assert!(!caps.on_battery);
        assert_eq!(
            caps.lan_endpoint.as_deref(),
            Some("http://192.168.1.42:9443")
        );
        assert!(budget.sharing_enabled);
        assert!(!runtime.is_preempted());

        // User returns -> active lease is preempted and LeaseAssign is rejected with NodePaused.
        let (deadline_tx, _) = watch::channel(now_unix_ms() + 30_000);
        let (cancel_tx, cancel_rx) = watch::channel(false);
        let preempt_flag = Arc::new(AtomicBool::new(false));
        runtime.active_leases.lock().expect("lock").insert(
            ("s1".into(), 11),
            RunningLeaseHandle {
                lease_ref: ActiveLeaseRef {
                    job_id: "j1".into(),
                    shard_id: "s1".into(),
                    lease_id: 11,
                },
                cpu_cores: 1,
                memory_bytes: 0,
                vram_bytes: 0,
                storage_bytes: 0,
                deadline_tx,
                cancel_tx,
                preempt_cancelled: preempt_flag.clone(),
            },
        );

        probe.set_idle_secs(Some(5));
        let (preempted, user_idle, _) = runtime.evaluate_politeness().await;
        assert!(preempted);
        assert!(!user_idle);
        assert!(*cancel_rx.borrow());
        assert!(preempt_flag.load(Ordering::SeqCst));

        // Incoming LeaseAssign while preempted is rejected with NodePaused.
        runtime
            .handle_server_message(NodeServerMessage::LeaseAssign {
                lease: Box::new(LeaseGrant {
                    lease_id: 12,
                    job_id: "j2".into(),
                    shard_id: "s2".into(),
                    device_id: "dev-idle".into(),
                    ..LeaseGrant::default()
                }),
                job: Box::new(JobSpec::default()),
                shard: Box::new(ShardSpec::default()),
                wrapped_key: Box::new(WrappedKeyEnvelope::default()),
                sealed_manifest_b64: String::new(),
                manifest: None,
                parent_outputs: Vec::new(),
            })
            .await
            .expect("reject lease");
        match runtime.outgoing.pop_front().expect("msg") {
            NodeClientMessage::ShardFailed {
                failure_kind: ShardFailureKind::NodePaused,
                lease_id: 12,
                ..
            } => {}
            other => panic!("expected NodePaused ShardFailed, got {other:?}"),
        }

        // Idle returns -> preemption clears; battery guard still preempts when on_battery=true.
        probe.set_idle_secs(Some(400));
        let (preempted2, user_idle2, _) = runtime.evaluate_politeness().await;
        assert!(!preempted2);
        assert!(user_idle2);

        probe.set_on_battery(true);
        let (preempted3, _, on_bat) = runtime.evaluate_politeness().await;
        assert!(preempted3);
        assert!(on_bat);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn evaluate_politeness_skips_probe_when_unneeded_and_bounds_stalled_probe() {
        use std::sync::atomic::AtomicUsize;

        struct CountingProbe {
            calls: AtomicUsize,
            stall: Duration,
        }
        impl IdleProbe for CountingProbe {
            fn idle_secs(&self) -> Option<u64> {
                self.calls.fetch_add(1, Ordering::SeqCst);
                if !self.stall.is_zero() {
                    std::thread::sleep(self.stall);
                }
                Some(10)
            }
            fn on_battery(&self) -> bool {
                false
            }
        }

        let dir = std::env::temp_dir().join(format!("orbyn-probe-bound-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).expect("mkdir");
        let keys = DeviceKeys::generate().expect("keys");
        let identity = StoredDeviceIdentity {
            account_id: "acct-1".into(),
            device_id: "dev-ded".into(),
            device_name: "srv".into(),
            email: "u@example.com".into(),
            engine_url: "https://api.orbyn.dev".into(),
            hub_url: "https://compute.orbyn.dev".into(),
            session_token: "tok".into(),
            device_keys_b64: B64.encode(keys.to_bytes().as_slice()),
        };
        let mut pol = crate::policy::default_policy(dir.to_string_lossy());
        pol.role = DeviceRole::Node;
        pol.sharing_enabled = true;
        pol.ceiling.allowed_politeness_modes =
            vec![PolitenessMode::Dedicated, PolitenessMode::IdleOnly];
        pol.active_budget.sharing_enabled = true;
        pol.active_budget.politeness_mode = PolitenessMode::Dedicated;
        let policy = PolicyManager::from_policy(dir.join("node-policy.toml"), pol).expect("policy");
        let cache = CasStore::open(&dir).expect("cas");

        let probe = Arc::new(CountingProbe {
            calls: AtomicUsize::new(0),
            stall: Duration::ZERO,
        });
        let cfg = WorkerConfig {
            idle_probe: probe.clone(),
            pause_on_battery: false,
            ..WorkerConfig::default()
        };
        let runtime = WorkerRuntime::new(
            identity.clone(),
            policy.clone(),
            cache.clone(),
            Arc::new(MemoryCas::default()),
            Arc::new(StaticPeerResolver::default()),
            Arc::new(FakeRunner::new(FakeRunPlan::default())),
            cfg,
            dir.join("work"),
        );

        // Dedicated mode with pause_on_battery=false must short-circuit without calling probe.
        let (preempted, _, _) = runtime.evaluate_politeness().await;
        assert!(!preempted);
        assert_eq!(probe.calls.load(Ordering::SeqCst), 0);

        // Switch to IdleOnly with a stalled probe -> bounded by idle_probe_timeout!
        let mut idle_budget = policy.snapshot().await.active_budget;
        idle_budget.politeness_mode = PolitenessMode::IdleOnly;
        policy
            .apply_budget_update(&idle_budget)
            .await
            .expect("idle");
        let stalled = Arc::new(CountingProbe {
            calls: AtomicUsize::new(0),
            stall: Duration::from_secs(5),
        });
        let rt_stalled = WorkerRuntime::new(
            identity,
            policy,
            cache,
            Arc::new(MemoryCas::default()),
            Arc::new(StaticPeerResolver::default()),
            Arc::new(FakeRunner::new(FakeRunPlan::default())),
            WorkerConfig {
                idle_probe: stalled.clone(),
                idle_probe_timeout: Duration::from_millis(50),
                ..WorkerConfig::default()
            },
            dir.join("work2"),
        );
        let started = std::time::Instant::now();
        let (preempted2, user_idle, _) = rt_stalled.evaluate_politeness().await;
        assert!(started.elapsed() < Duration::from_secs(1));
        assert!(preempted2);
        assert!(!user_idle);
        assert_eq!(stalled.calls.load(Ordering::SeqCst), 1);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn worker_stages_lan_encrypted_chunk_and_falls_back_to_hub_cas_on_miss() {
        use crate::lan::{LanServer, LanServerState};

        let dir = std::env::temp_dir().join(format!("orbyn-lan-stage-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).expect("mkdir");
        let sub_keys = DeviceKeys::generate().expect("sub");
        let peer_keys_dev = DeviceKeys::generate().expect("peer");
        let worker_keys = DeviceKeys::generate().expect("worker");

        let resolver = Arc::new(StaticPeerResolver::from_public_keys([
            ("sub-1".into(), sub_keys.public()),
            ("peer-1".into(), peer_keys_dev.public()),
            ("worker-1".into(), worker_keys.public()),
        ]));

        // Start peer LAN server holding ONLY chunk_a.
        let peer_dir = dir.join("peer");
        let mut peer_pol = crate::policy::default_policy(peer_dir.to_string_lossy());
        peer_pol.role = DeviceRole::Both;
        peer_pol.sharing_enabled = true;
        let peer_policy = PolicyManager::from_policy(peer_dir.join("node-policy.toml"), peer_pol)
            .expect("peer policy");
        let peer_cache = CasStore::open(&peer_dir).expect("peer cas");
        let lan_data = b"chunk-served-over-encrypted-lan";
        let lan_hash = blake3::hash(lan_data).to_hex().to_string();
        peer_cache
            .put_verified(&lan_hash, lan_data, 10 * 1024 * 1024)
            .expect("put lan chunk");

        let peer_id = StoredDeviceIdentity {
            account_id: "acct-1".into(),
            device_id: "peer-1".into(),
            device_name: "peer".into(),
            email: "u@example.com".into(),
            engine_url: "https://api.orbyn.dev".into(),
            hub_url: "https://compute.orbyn.dev".into(),
            session_token: String::new(),
            device_keys_b64: B64.encode(peer_keys_dev.to_bytes().as_slice()),
        };
        let lan_server = LanServer::bind(
            "127.0.0.1:0".parse().expect("addr"),
            LanServerState::new(
                peer_id,
                peer_policy,
                peer_cache,
                resolver.clone(),
                Arc::new(FakeRunner::new(FakeRunPlan::default())),
                peer_dir.join("work"),
            ),
        )
        .await
        .expect("bind lan");
        let lan_ep = lan_server.endpoint_url();
        let (lan_tx, lan_rx) = watch::channel(false);
        let lan_task = tokio::spawn(async move {
            let _ = lan_server.serve(lan_rx).await;
        });

        // Hub CAS holds ONLY chunk_b (JobKey-sealed); chunk_a is NOT in Hub CAS!
        let hub_data = b"chunk-only-in-hub-cas";
        let hub_hash = blake3::hash(hub_data).to_hex().to_string();
        let job_key = JobKey::generate().expect("job key");
        let hub_sealed = job_key
            .seal_chunk("acct-1", "job-lan-fb", hub_data)
            .expect("seal hub");
        let hub_cas = Arc::new(MemoryCas::default());
        hub_cas
            .put_chunk_scoped("job-lan-fb", &hub_hash, hub_sealed.payload.to_bytes())
            .await
            .expect("put hub");

        let (manifest, _) = build_merkle_manifest(
            &[
                ManifestInputFile {
                    path: "a.txt",
                    executable: false,
                    data: lan_data,
                },
                ManifestInputFile {
                    path: "b.txt",
                    executable: false,
                    data: hub_data,
                },
            ],
            MAX_CHUNK_BYTES,
        )
        .expect("manifest");

        let w_dir = dir.join("worker");
        let w_pol = crate::policy::default_policy(w_dir.to_string_lossy());
        let w_policy =
            PolicyManager::from_policy(w_dir.join("node-policy.toml"), w_pol).expect("w policy");
        let w_cache = CasStore::open(&w_dir).expect("w cas");
        let runtime = WorkerRuntime::new(
            StoredDeviceIdentity {
                account_id: "acct-1".into(),
                device_id: "worker-1".into(),
                device_name: "worker".into(),
                email: "u@example.com".into(),
                engine_url: "https://api.orbyn.dev".into(),
                hub_url: "https://compute.orbyn.dev".into(),
                session_token: "tok".into(),
                device_keys_b64: B64.encode(worker_keys.to_bytes().as_slice()),
            },
            w_policy,
            w_cache,
            hub_cas,
            resolver,
            Arc::new(FakeRunner::new(FakeRunPlan::default())),
            WorkerConfig {
                lan_peers: vec![LanPeerHint {
                    device_id: "peer-1".into(),
                    endpoint: lan_ep,
                }],
                ..WorkerConfig::default()
            },
            w_dir.join("work"),
        );

        let stage_dir = dir.join("staged");
        std::fs::create_dir_all(&stage_dir).expect("mkdir stage");
        let mut pins = Vec::new();
        let mut mat_acc = MaterializeStatsAccumulator::new();
        runtime
            .materialize_manifest_entries(
                "acct-1",
                "job-lan-fb",
                &job_key,
                &manifest,
                &stage_dir,
                10 * 1024 * 1024,
                &mut pins,
                None,
                &mut mat_acc,
            )
            .await
            .expect("materialize from LAN + Hub fallback");
        let mat_stats = mat_acc.finish();
        assert_eq!(mat_stats.chunks_needed, 2);
        assert_eq!(mat_stats.chunks_lan_hit, 1);
        assert_eq!(mat_stats.chunks_hub_fetched, 1);
        assert_eq!(mat_stats.chunks_local_hit, 0);
        assert!(mat_stats.bytes_fetched_lan > 0);
        assert!(mat_stats.bytes_fetched_hub > 0);

        assert_eq!(std::fs::read(stage_dir.join("a.txt")).expect("a"), lan_data);
        assert_eq!(std::fs::read(stage_dir.join("b.txt")).expect("b"), hub_data);

        let _ = lan_tx.send(true);
        let _ = lan_task.await;
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn verified_scoped_recipients_filters_untrusted_expired_and_tampered() {
        let issuer = DeviceKeys::generate().expect("issuer");
        let other = DeviceKeys::generate().expect("other");
        let worker_ok = DeviceKeys::generate().expect("worker ok");
        let worker_bad = DeviceKeys::generate().expect("worker bad");
        let now = 1_700_000_000_i64;

        let devices = vec![EngineDeviceRecord {
            id: "dev-issuer".into(),
            name: "issuer".into(),
            platform: "macos".into(),
            app: Some("compute".into()),
            state: "trusted".into(),
            signing_key: B64.encode(issuer.public().signing),
            agreement_key: B64.encode(issuer.public().agreement),
            current: true,
        }];

        let valid_cert = compute_crypto::sign_scoped_worker_cert(
            &issuer,
            &ScopedWorkerCert {
                version: 1,
                account_id: "acct".into(),
                worker_device_id: "w-ok".into(),
                worker_signing_key_b64: B64.encode(worker_ok.public().signing),
                worker_agreement_key_b64: B64.encode(worker_ok.public().agreement),
                issuer_device_id: "dev-issuer".into(),
                issuer_signing_key_b64: B64.encode(issuer.public().signing),
                scopes: vec!["compute:worker".into()],
                issued_at_unix: now,
                expires_at_unix: now + 3600,
                issuer_signature_b64: String::new(),
            },
        )
        .expect("sign ok");

        let untrusted_issuer_cert = compute_crypto::sign_scoped_worker_cert(
            &other,
            &ScopedWorkerCert {
                version: 1,
                account_id: "acct".into(),
                worker_device_id: "w-evil".into(),
                worker_signing_key_b64: B64.encode(worker_bad.public().signing),
                worker_agreement_key_b64: B64.encode(worker_bad.public().agreement),
                issuer_device_id: "dev-other".into(),
                issuer_signing_key_b64: B64.encode(other.public().signing),
                scopes: vec!["compute:worker".into()],
                issued_at_unix: now,
                expires_at_unix: now + 3600,
                issuer_signature_b64: String::new(),
            },
        )
        .expect("sign evil");

        let views = vec![
            ScopedWorkerView {
                worker_device_id: "w-ok".into(),
                issuer_device_id: "dev-issuer".into(),
                scopes: vec!["compute:worker".into()],
                expires_at: "2026-12-07T00:00:00Z".into(),
                revoked: false,
                cert: Some(valid_cert.clone()),
            },
            ScopedWorkerView {
                worker_device_id: "w-ok".into(),
                issuer_device_id: "dev-issuer".into(),
                scopes: vec!["compute:worker".into()],
                expires_at: "2026-12-07T00:00:00Z".into(),
                revoked: true,
                cert: Some(valid_cert),
            },
            ScopedWorkerView {
                worker_device_id: "w-evil".into(),
                issuer_device_id: "dev-other".into(),
                scopes: vec!["compute:worker".into()],
                expires_at: "2026-12-07T00:00:00Z".into(),
                revoked: false,
                cert: Some(untrusted_issuer_cert),
            },
        ];

        let verified = verified_scoped_recipients(&devices, &views, now);
        assert_eq!(verified, vec![("w-ok".into(), worker_ok.public())]);
    }

    #[tokio::test]
    async fn lease_assign_rejects_when_active_leases_hit_concurrency_cap() {
        let dir = std::env::temp_dir().join(format!("orbyn-worker-cap-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).expect("mkdir");
        let policy_path = dir.join("node-policy.toml");
        let mut policy = crate::policy::default_policy(dir.to_string_lossy());
        policy.role = DeviceRole::Node;
        policy.ceiling = NodeCeiling {
            max_concurrent_leases: 1,
            ..NodeCeiling::default()
        };
        policy.sharing_enabled = true;
        policy.active_budget = NodeBudget {
            sharing_enabled: true,
            max_concurrent_leases: 1,
            ..NodeBudget::default()
        };
        let policy_mgr = PolicyManager::from_policy(policy_path, policy).expect("policy");
        let cache = CasStore::open(&dir).expect("cache");
        let cas = Arc::new(MemoryCas::default());
        let runner = Arc::new(FakeRunner::new(FakeRunPlan::default()));
        let worker_keys = DeviceKeys::generate().expect("worker");
        let identity = test_identity(&worker_keys, "http://127.0.0.1:18080");
        let runtime = WorkerRuntime::new(
            identity,
            policy_mgr,
            cache,
            cas,
            Arc::new(StaticPeerResolver::default()),
            runner,
            WorkerConfig::default(),
            dir.join("work"),
        );

        let (deadline_tx, _) = watch::channel(now_unix_ms() + 30_000);
        let (cancel_tx, _) = watch::channel(false);
        runtime.active_leases.lock().expect("lock").insert(
            ("s1".into(), 101),
            RunningLeaseHandle {
                lease_ref: ActiveLeaseRef {
                    job_id: "j1".into(),
                    shard_id: "s1".into(),
                    lease_id: 101,
                },
                cpu_cores: 1,
                memory_bytes: 0,
                vram_bytes: 0,
                storage_bytes: 0,
                deadline_tx,
                cancel_tx,
                preempt_cancelled: Arc::new(AtomicBool::new(false)),
            },
        );

        runtime
            .handle_server_message(NodeServerMessage::LeaseAssign {
                lease: Box::new(LeaseGrant {
                    lease_id: 102,
                    job_id: "j2".into(),
                    shard_id: "s2".into(),
                    device_id: "dev-cap".into(),
                    ..LeaseGrant::default()
                }),
                job: Box::new(JobSpec::default()),
                shard: Box::new(ShardSpec::default()),
                wrapped_key: Box::new(WrappedKeyEnvelope::default()),
                sealed_manifest_b64: String::new(),
                manifest: None,
                parent_outputs: Vec::new(),
            })
            .await
            .expect("handle lease");

        let mut saw_heartbeat = false;
        let mut saw_shard_failed = false;
        while let Some(msg) = runtime.outgoing.pop_front() {
            match msg {
                NodeClientMessage::Heartbeat { active_leases, .. } => {
                    assert_eq!(active_leases.len(), 1);
                    saw_heartbeat = true;
                }
                NodeClientMessage::ShardFailed {
                    failure_kind: ShardFailureKind::NodePaused,
                    lease_id: 102,
                    message,
                    ..
                } => {
                    assert!(
                        message.as_deref().unwrap_or("").contains("concurrency cap"),
                        "{message:?}"
                    );
                    saw_shard_failed = true;
                }
                other => panic!("unexpected outgoing message: {other:?}"),
            }
        }
        assert!(
            saw_heartbeat,
            "expected fresh Heartbeat before/with rejection"
        );
        assert!(saw_shard_failed, "expected NodePaused ShardFailed");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn artifact_extraction_rejects_symlinks_and_nul_paths() {
        use compute_contracts::{
            FailurePolicy, JobKind, JobPriority, JobState, MerkleEntry, RetryPolicy,
            ShardStatusView,
        };
        use compute_crypto::build_merkle_manifest;

        let dir = std::env::temp_dir().join(format!("orbyn-sym-art-{}", Uuid::new_v4()));
        let outside = dir.join("outside");
        std::fs::create_dir_all(&outside).expect("mkdir outside");

        let data = b"hello artifact";
        let (manifest, chunks) = build_merkle_manifest(
            &[compute_crypto::ManifestInputFile {
                path: "sub/out.txt",
                executable: false,
                data,
            }],
            compute_crypto::MAX_CHUNK_BYTES,
        )
        .expect("manifest");

        // 1. safe_join rejects NUL bytes.
        assert!(safe_join(&dir, "sub/bad\0.txt").is_err());

        // 2. write_verified_entry rejects an intermediate symlink inside root.
        let sym_root = dir.join("sym-root");
        std::fs::create_dir_all(&sym_root).expect("mkdir sym_root");
        std::os::unix::fs::symlink(&outside, sym_root.join("sub")).expect("symlink sub");
        let entry: MerkleEntry = manifest.entries[0].clone();
        let err = write_verified_entry(&sym_root, &entry, vec![chunks[0].data.clone()])
            .expect_err("must reject intermediate symlink");
        assert!(err.to_string().contains("symlink"), "{err}");

        // 3. download_and_verify_artifacts_with_keys rejects symlinked output_dir and symlinked shard_root.
        let cas = MemoryCas::default();
        let job_key = JobKey::generate().expect("key");
        let account_id = "acct-sym";
        let job_id = "job_sym_1";
        for chunk in &chunks {
            let sealed = job_key
                .seal_chunk(account_id, job_id, &chunk.data)
                .expect("seal chunk");
            cas.put_chunk_scoped(job_id, &chunk.digest.blake3_hex, sealed.payload.to_bytes())
                .await
                .expect("put chunk");
        }
        let sealed_manifest = job_key
            .seal_manifest(account_id, job_id, &manifest)
            .expect("seal manifest");
        cas.put_chunk_scoped(
            job_id,
            &manifest.root_blake3_hex,
            sealed_manifest.to_bytes(),
        )
        .await
        .expect("put manifest");

        let status_multi = JobStatusResponse {
            job_id: job_id.into(),
            submitter_device_id: "sub".into(),
            state: JobState::Completed,
            kind: JobKind::Fanout,
            priority: JobPriority::Batch,
            retry_policy: RetryPolicy::Idempotent,
            failure_policy: FailurePolicy::FailFast,
            manifest_digest: None,
            sealed_manifest: String::new(),
            manifest: None,
            wrapped_keys: Vec::new(),
            shards: vec![
                ShardStatusView {
                    duration_ms: None,
                    shard_id: "s0".into(),
                    shard_index: 0,
                    state: ShardState::Completed,
                    attempt: 1,
                    max_attempts: 2,
                    lease_id: Some(1),
                    assigned_device_id: Some("n1".into()),
                    output_digest: Some(CasDigest {
                        blake3_hex: manifest.root_blake3_hex.clone(),
                        size_bytes: manifest.total_bytes,
                    }),
                    exit_code: Some(0),
                    cache_hit: false,
                    cached_from_job_id: None,
                    cached_submitter_device_id: None,
                    cached_wrapped_keys: Vec::new(),
                    ..ShardStatusView::default()
                },
                ShardStatusView {
                    duration_ms: None,
                    shard_id: "s1".into(),
                    shard_index: 1,
                    state: ShardState::Completed,
                    attempt: 1,
                    max_attempts: 2,
                    lease_id: None,
                    assigned_device_id: None,
                    output_digest: None,
                    exit_code: Some(0),
                    cache_hit: false,
                    cached_from_job_id: None,
                    cached_submitter_device_id: None,
                    cached_wrapped_keys: Vec::new(),
                    ..ShardStatusView::default()
                },
            ],
            created_at: "2026-12-06T00:00:00Z".into(),
            completed_at: None,
        };

        let link_out = dir.join("out-link");
        std::os::unix::fs::symlink(&outside, &link_out).expect("symlink output_dir");
        let err_out = download_and_verify_artifacts_with_keys(
            &cas,
            account_id,
            &status_multi,
            &job_key,
            &link_out,
            None,
        )
        .await
        .expect_err("must reject symlinked output_dir");
        assert!(err_out.to_string().contains("symlink"), "{err_out}");

        let real_out = dir.join("real-out");
        std::fs::create_dir_all(&real_out).expect("mkdir real_out");
        std::os::unix::fs::symlink(&outside, real_out.join("s0")).expect("symlink shard_root");
        let err_shard = download_and_verify_artifacts_with_keys(
            &cas,
            account_id,
            &status_multi,
            &job_key,
            &real_out,
            None,
        )
        .await
        .expect_err("must reject symlinked shard_root");
        assert!(err_shard.to_string().contains("symlink"), "{err_shard}");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn quiet_hours_and_wol_magic_packet_work() {
        // 1. Verify send_wol_packet_to sends exact 102-byte WoL packet over UDP.
        let recv_sock = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind receiver");
        recv_sock
            .set_read_timeout(Some(Duration::from_secs(2)))
            .expect("set timeout");
        let dest = recv_sock.local_addr().expect("local addr").to_string();
        let sent = send_wol_packet_to("aa-bb-cc-dd-ee-11", &dest).expect("send wol");
        assert_eq!(sent, 102);
        let mut buf = [0u8; 256];
        let (n, _) = recv_sock.recv_from(&mut buf).expect("recv wol");
        assert_eq!(n, 102);
        assert_eq!(&buf[0..6], &[0xFF; 6]);
        assert_eq!(&buf[6..12], &[0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0x11]);

        // 2. Active quiet hours sets caps.in_quiet_hours, disables sharing in heartbeat, and rejects LeaseAssign.
        let dir = std::env::temp_dir().join(format!("orbyn-quiet-test-{}", Uuid::new_v4()));
        let cache = CasStore::open(dir.join("cas")).expect("cas");
        let mut pol = crate::policy::default_policy(dir.join("cas").to_string_lossy().into_owned());
        pol.role = DeviceRole::Both;
        pol.sharing_enabled = true;
        pol.active_budget.sharing_enabled = true;
        // Pick an hour window guaranteed to cover the current local hour.
        let hour = chrono::Local::now().hour() as u8;
        pol.quiet_hours = compute_contracts::QuietHoursPolicy {
            enabled: true,
            start_hour: hour,
            end_hour: (hour + 1) % 24,
        };
        pol.wol_mac_address = Some("AA:BB:CC:DD:EE:11".into());
        let policy = PolicyManager::from_policy(dir.join("node-policy.toml"), pol).expect("policy");
        let worker_keys = DeviceKeys::generate().expect("worker keys");
        let id = test_identity(&worker_keys, "https://compute.orbyn.dev");
        let rt = WorkerRuntime::new(
            id,
            policy,
            cache,
            Arc::new(MemoryCas::default()),
            Arc::new(StaticPeerResolver::default()),
            Arc::new(FakeRunner::new(FakeRunPlan::default())),
            WorkerConfig::default(),
            dir.join("work"),
        );

        let hb = rt.build_heartbeat_message().await.expect("hb");
        match hb {
            NodeClientMessage::Heartbeat {
                capabilities,
                active_budget,
                ..
            } => {
                assert!(capabilities.in_quiet_hours);
                assert_eq!(
                    capabilities.wol_mac_address.as_deref(),
                    Some("AA:BB:CC:DD:EE:11")
                );
                assert!(!active_budget.sharing_enabled);
            }
            other => panic!("expected Heartbeat, got {other:?}"),
        }

        rt.handle_server_message(NodeServerMessage::LeaseAssign {
            lease: Box::new(LeaseGrant {
                job_id: "job-q".into(),
                shard_id: "s-q".into(),
                lease_id: 9,
                ..LeaseGrant::default()
            }),
            job: Box::new(JobSpec::default()),
            shard: Box::new(ShardSpec::default()),
            wrapped_key: Box::new(WrappedKeyEnvelope::default()),
            sealed_manifest_b64: String::new(),
            manifest: None,
            parent_outputs: Vec::new(),
        })
        .await
        .expect("handle lease assign");

        let first = rt.outgoing.pop_front();
        assert!(matches!(
            first,
            Some(NodeClientMessage::Heartbeat {
                ref capabilities,
                ..
            }) if capabilities.in_quiet_hours
        ));
        let second = rt.outgoing.pop_front();
        assert!(matches!(
            second,
            Some(NodeClientMessage::ShardFailed {
                failure_kind: ShardFailureKind::NodePaused,
                ..
            })
        ));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn phase0_submit_and_materialize_sync_stats_accounting_invariants() {
        let dir = std::env::temp_dir().join(format!("orbyn-sync-stats-test-{}", Uuid::new_v4()));
        let cas = Arc::new(MemoryCas::default());
        let sub_keys = DeviceKeys::generate().expect("sub keys");
        let worker_keys = DeviceKeys::generate().expect("worker keys");
        let recipients = vec![("node-1".to_string(), worker_keys.public())];

        let file_a = b"alpha-secret-file-contents".to_vec();
        let file_b = b"beta-unchanged-file-contents".to_vec();
        let workspace_files = [
            ManifestInputFile {
                path: "secret_dir/alpha_secret_name.rs",
                executable: false,
                data: &file_a,
            },
            ManifestInputFile {
                path: "nested/beta.txt",
                executable: true,
                data: &file_b,
            },
        ];
        let cmds = HashMap::from([(
            "shard-0".to_string(),
            EncryptedShardCommand {
                image: Some("alpine:3.20".into()),
                command: vec!["true".into()],
                env: Vec::new(),
                ..EncryptedShardCommand::default()
            },
        )]);

        let job1 = JobSpec {
            job_id: "job-sync-1".into(),
            account_id: "acct-sync".into(),
            submitter_device_id: "sub-1".into(),
            shards: vec![ShardSpec {
                shard_id: "shard-0".into(),
                ..ShardSpec::default()
            }],
            ..JobSpec::default()
        };

        // 1. Cold submit: all chunks missing and uploaded.
        let (req1, job_key1, sub1) = prepare_and_upload_job_with_stats(
            &job1,
            &sub_keys,
            &recipients,
            &workspace_files,
            &cmds,
            cas.as_ref(),
        )
        .await
        .expect("cold prepare_and_upload_job_with_stats");
        assert_eq!(sub1.files_scanned, 2);
        assert_eq!(sub1.bytes_scanned, (file_a.len() + file_b.len()) as u64);
        assert!(sub1.manifest_bytes > 0);
        assert_eq!(sub1.chunks_total, 3);
        assert_eq!(sub1.chunks_missing, 3);
        assert_eq!(sub1.chunks_skipped, 0);
        assert_eq!(sub1.chunks_missing + sub1.chunks_skipped, sub1.chunks_total);
        assert!(sub1.trees_total >= 3);
        assert_eq!(sub1.trees_uploaded, sub1.trees_total);
        assert!(sub1.request_bytes > 0);
        assert!(req1.sealed_manifest.is_empty());
        assert_eq!(
            req1.manifest.as_ref().map(|m| m.version),
            Some(MANIFEST_VERSION_V2)
        );
        assert!(sub1.bytes_uploaded > 0);

        // 2. Warm submit with identical workspace: chunks and trees already exist in CAS!
        let job2 = JobSpec {
            job_id: "job-sync-2".into(),
            ..job1.clone()
        };
        let (_req2, _job_key2, sub2) = prepare_and_upload_job_with_stats(
            &job2,
            &sub_keys,
            &recipients,
            &workspace_files,
            &cmds,
            cas.as_ref(),
        )
        .await
        .expect("warm prepare_and_upload_job_with_stats");
        assert_eq!(sub2.chunks_total, 3);
        assert_eq!(sub2.chunks_missing, 0);
        assert_eq!(sub2.chunks_skipped, 3);
        assert_eq!(sub2.chunks_missing + sub2.chunks_skipped, sub2.chunks_total);
        assert_eq!(sub2.trees_total, sub1.trees_total);
        assert_eq!(sub2.trees_uploaded, 0);
        assert_eq!(sub2.bytes_uploaded, 0);

        // 3. Partial edit (1 file changed): 1 chunk missing, 2 skipped, only changed path-to-root trees uploaded.
        let file_a_v2 = b"alpha-secret-file-contents-v2".to_vec();
        let workspace_v2 = [
            ManifestInputFile {
                path: "secret_dir/alpha_secret_name.rs",
                executable: false,
                data: &file_a_v2,
            },
            ManifestInputFile {
                path: "nested/beta.txt",
                executable: true,
                data: &file_b,
            },
        ];
        let job3 = JobSpec {
            job_id: "job-sync-3".into(),
            ..job1.clone()
        };
        let (_req3, _job_key3, sub3) = prepare_and_upload_job_with_stats(
            &job3,
            &sub_keys,
            &recipients,
            &workspace_v2,
            &cmds,
            cas.as_ref(),
        )
        .await
        .expect("partial prepare_and_upload_job_with_stats");
        assert_eq!(sub3.chunks_total, 3);
        assert_eq!(sub3.chunks_missing, 1);
        assert_eq!(sub3.chunks_skipped, 2);
        assert_eq!(sub3.chunks_missing + sub3.chunks_skipped, sub3.chunks_total);
        assert_eq!(sub3.trees_total, sub1.trees_total);
        assert!(sub3.trees_uploaded > 0 && sub3.trees_uploaded < sub3.trees_total);
        assert!(sub3.bytes_uploaded > 0);

        // 4. Materialize cold (empty node CAS -> all chunks fetched from Hub) then warm (all local hits).
        let w_dir = dir.join("worker");
        let w_cache = CasStore::open(w_dir.join("cas")).expect("cache");
        let mut pol = crate::policy::default_policy(w_dir.to_string_lossy().into_owned());
        pol.role = DeviceRole::Node;
        pol.sharing_enabled = true;
        pol.ceiling.max_storage_bytes = 100 * 1024 * 1024;
        pol.active_budget.sharing_enabled = true;
        pol.active_budget.max_storage_bytes = 100 * 1024 * 1024;
        let w_policy = PolicyManager::from_policy(w_dir.join("policy.toml"), pol).expect("policy");
        let resolver = Arc::new(StaticPeerResolver::from_public_keys([(
            "sub-1".to_string(),
            sub_keys.public(),
        )]));
        let runtime = WorkerRuntime::new(
            test_identity(&worker_keys, "https://compute.orbyn.dev"),
            w_policy,
            w_cache,
            cas,
            resolver,
            Arc::new(FakeRunner::new(FakeRunPlan::default())),
            WorkerConfig::default(),
            w_dir.join("work"),
        );

        let stage1 = dir.join("stage1");
        std::fs::create_dir_all(&stage1).expect("mkdir stage1");
        let mut pins1 = Vec::new();
        let mut acc_cold = MaterializeStatsAccumulator::new();
        let mref1 = req1.manifest.as_ref().expect("v2 manifest ref");
        let resolved1 = runtime
            .resolve_v2_tree_manifest(
                &req1.job.account_id,
                &req1.job.job_id,
                &job_key1,
                &mref1.root_tree,
                100 * 1024 * 1024,
                &mut pins1,
                &mut acc_cold,
            )
            .await
            .expect("cold resolve v2 tree");
        assert_eq!(resolved1.entries.len(), 3);
        let cmd1 = runtime
            .stage_manifest(
                &req1.job.account_id,
                &req1.job.job_id,
                "shard-0",
                &job_key1,
                &resolved1,
                &stage1,
                100 * 1024 * 1024,
                &mut pins1,
                &mut acc_cold,
            )
            .await
            .expect("cold stage");
        assert_eq!(cmd1.command, vec!["true"]);
        let mat_cold = acc_cold.finish();
        assert_eq!(mat_cold.chunks_needed, 3);
        assert_eq!(mat_cold.chunks_hub_fetched, 3);
        assert_eq!(mat_cold.chunks_local_hit, 0);
        assert_eq!(mat_cold.chunks_lan_hit, 0);
        assert_eq!(
            mat_cold.chunks_local_hit + mat_cold.chunks_lan_hit + mat_cold.chunks_hub_fetched,
            mat_cold.chunks_needed
        );
        assert_eq!(mat_cold.trees_needed, sub1.trees_total);
        assert_eq!(mat_cold.trees_hub_fetched, sub1.trees_total);
        assert_eq!(mat_cold.trees_local_hit, 0);
        assert_eq!(mat_cold.trees_lan_hit, 0);
        assert!(mat_cold.bytes_fetched_hub > 0);
        assert_eq!(mat_cold.bytes_fetched_lan, 0);

        let stage2 = dir.join("stage2");
        std::fs::create_dir_all(&stage2).expect("mkdir stage2");
        let mut pins2 = Vec::new();
        let mut acc_warm = MaterializeStatsAccumulator::new();
        let resolved2 = runtime
            .resolve_v2_tree_manifest(
                &req1.job.account_id,
                &req1.job.job_id,
                &job_key1,
                &mref1.root_tree,
                100 * 1024 * 1024,
                &mut pins2,
                &mut acc_warm,
            )
            .await
            .expect("warm resolve v2 tree");
        let _ = runtime
            .stage_manifest(
                &req1.job.account_id,
                &req1.job.job_id,
                "shard-0",
                &job_key1,
                &resolved2,
                &stage2,
                100 * 1024 * 1024,
                &mut pins2,
                &mut acc_warm,
            )
            .await
            .expect("warm stage");
        let mat_warm = acc_warm.finish();
        assert_eq!(mat_warm.chunks_needed, 3);
        assert_eq!(mat_warm.chunks_local_hit, 3);
        assert_eq!(mat_warm.chunks_lan_hit, 0);
        assert_eq!(mat_warm.chunks_hub_fetched, 0);
        assert_eq!(
            mat_warm.chunks_local_hit + mat_warm.chunks_lan_hit + mat_warm.chunks_hub_fetched,
            mat_warm.chunks_needed
        );
        assert_eq!(mat_warm.trees_needed, sub1.trees_total);
        assert_eq!(mat_warm.trees_local_hit, sub1.trees_total);
        assert_eq!(mat_warm.trees_hub_fetched, 0);
        assert_eq!(mat_warm.trees_lan_hit, 0);
        assert_eq!(mat_warm.bytes_fetched_hub, 0);
        assert_eq!(mat_warm.bytes_fetched_lan, 0);

        // Verify emitted tracing event target and that no plaintext file paths appear.
        #[derive(Default)]
        struct CaptureSubscriber {
            events: Arc<Mutex<Vec<(String, String)>>>,
        }
        struct FieldFmt(String);
        impl tracing::field::Visit for FieldFmt {
            fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn fmt::Debug) {
                self.0.push_str(&format!(" {}={value:?}", field.name()));
            }
        }
        impl tracing::Subscriber for CaptureSubscriber {
            fn enabled(&self, _metadata: &tracing::Metadata<'_>) -> bool {
                true
            }
            fn new_span(&self, _span: &tracing::span::Attributes<'_>) -> tracing::span::Id {
                tracing::span::Id::from_u64(1)
            }
            fn record(&self, _span: &tracing::span::Id, _values: &tracing::span::Record<'_>) {}
            fn record_follows_from(&self, _span: &tracing::span::Id, _follows: &tracing::span::Id) {
            }
            fn event(&self, event: &tracing::Event<'_>) {
                let mut v = FieldFmt(String::new());
                event.record(&mut v);
                self.events
                    .lock()
                    .expect("lock")
                    .push((event.metadata().target().to_owned(), v.0));
            }
            fn enter(&self, _span: &tracing::span::Id) {}
            fn exit(&self, _span: &tracing::span::Id) {}
        }

        let events = Arc::new(Mutex::new(Vec::new()));
        let subscriber = CaptureSubscriber {
            events: events.clone(),
        };
        tracing::subscriber::with_default(subscriber, || {
            emit_materialize_sync_stats(&req1.job.job_id, "shard-0", 1, &mat_cold);
        });
        let captured = events.lock().expect("lock");
        assert_eq!(captured.len(), 1);
        assert_eq!(captured[0].0, "compute::sync_stats");
        assert!(captured[0].1.contains("chunks_needed=3"));
        assert!(captured[0].1.contains("chunks_hub_fetched=3"));
        assert!(!captured[0].1.contains("alpha_secret_name.rs"));
        assert!(!captured[0].1.contains("secret_dir"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn phase1a_v1_compat_and_tampered_tree_rejection() {
        let dir = std::env::temp_dir().join(format!("orbyn-p1a-test-{}", Uuid::new_v4()));
        let cas = Arc::new(MemoryCas::default());
        let sub_keys = DeviceKeys::generate().expect("sub keys");
        let worker_keys = DeviceKeys::generate().expect("worker keys");
        let recipients = vec![("node-1".to_string(), worker_keys.public())];

        let file_a = b"v1-v2-compat-contents".to_vec();
        let workspace_files = [ManifestInputFile {
            path: "dir/hello.txt",
            executable: false,
            data: &file_a,
        }];
        let cmds = HashMap::from([(
            "shard-0".to_string(),
            EncryptedShardCommand {
                image: Some("alpine:3.20".into()),
                command: vec!["echo".into(), "ok".into()],
                env: Vec::new(),
                ..EncryptedShardCommand::default()
            },
        )]);

        let w_dir = dir.join("worker");
        let w_cache = CasStore::open(w_dir.join("cas")).expect("cache");
        let mut pol = crate::policy::default_policy(w_dir.to_string_lossy().into_owned());
        pol.role = DeviceRole::Node;
        pol.sharing_enabled = true;
        pol.ceiling.max_storage_bytes = 100 * 1024 * 1024;
        pol.active_budget.sharing_enabled = true;
        pol.active_budget.max_storage_bytes = 100 * 1024 * 1024;
        let w_policy = PolicyManager::from_policy(w_dir.join("policy.toml"), pol).expect("policy");
        let resolver = Arc::new(StaticPeerResolver::from_public_keys([(
            "sub-1".to_string(),
            sub_keys.public(),
        )]));
        let runtime = WorkerRuntime::new(
            test_identity(&worker_keys, "https://compute.orbyn.dev"),
            w_policy,
            w_cache,
            cas.clone(),
            resolver,
            Arc::new(FakeRunner::new(FakeRunPlan::default())),
            WorkerConfig::default(),
            w_dir.join("work"),
        );

        // 1. End-to-end v1 job still submits with inline sealed_manifest and executes cleanly on worker.
        let v1_job = JobSpec {
            job_id: "job-p1a-v1".into(),
            account_id: "acct-p1a".into(),
            submitter_device_id: "sub-1".into(),
            shards: vec![ShardSpec {
                shard_id: "shard-0".into(),
                ..ShardSpec::default()
            }],
            ..JobSpec::default()
        };
        let (v1_req, _v1_key, _v1_manifest, v1_stats) = prepare_and_upload_job_v1_with_stats(
            &v1_job,
            &sub_keys,
            &recipients,
            &workspace_files,
            &cmds,
            cas.as_ref(),
        )
        .await
        .expect("v1 prepare");
        assert_eq!(v1_req.job.manifest_version, MANIFEST_VERSION_V1);
        assert!(v1_req.manifest.is_none());
        assert!(!v1_req.sealed_manifest.is_empty());
        assert_eq!(v1_stats.trees_total, 0);

        let v1_lease = LeaseGrant {
            lease_id: 1,
            job_id: v1_req.job.job_id.clone(),
            shard_id: "shard-0".into(),
            device_id: "worker-1".into(),
            attempt: 1,
            ttl_secs: 30,
            issued_at_unix_ms: now_unix_ms(),
            expires_at_unix_ms: now_unix_ms() + 30_000,
        };
        let (_, cancel_rx) = watch::channel(false);
        let v1_outcome = runtime
            .execute_leased_shard(
                &mut Default::default(),
                &v1_lease,
                &v1_req.job,
                &v1_req.job.shards[0],
                &v1_req.wrapped_keys[0],
                &v1_req.sealed_manifest,
                v1_req.manifest.as_ref(),
                &[],
                cancel_rx.clone(),
            )
            .await
            .expect("v1 execute_leased_shard");
        assert!(matches!(v1_outcome, LeaseExecutionOutcome::Completed(_)));

        // 2. End-to-end v2 job executes cleanly, and tampering a CAS TreeObject causes failure.
        let v2_job = JobSpec {
            job_id: "job-p1a-v2".into(),
            ..v1_job.clone()
        };
        let (v2_req, v2_key, _v2_stats) = prepare_and_upload_job_with_stats(
            &v2_job,
            &sub_keys,
            &recipients,
            &workspace_files,
            &cmds,
            cas.as_ref(),
        )
        .await
        .expect("v2 prepare");
        let v2_mref = v2_req.manifest.as_ref().expect("v2 manifest ref");
        let v2_lease = LeaseGrant {
            lease_id: 2,
            job_id: v2_req.job.job_id.clone(),
            shard_id: "shard-0".into(),
            device_id: "worker-1".into(),
            attempt: 1,
            ttl_secs: 30,
            issued_at_unix_ms: now_unix_ms(),
            expires_at_unix_ms: now_unix_ms() + 30_000,
        };
        let v2_outcome = runtime
            .execute_leased_shard(
                &mut Default::default(),
                &v2_lease,
                &v2_req.job,
                &v2_req.job.shards[0],
                &v2_req.wrapped_keys[0],
                &v2_req.sealed_manifest,
                Some(v2_mref),
                &[],
                cancel_rx,
            )
            .await
            .expect("v2 execute_leased_shard");
        assert!(matches!(v2_outcome, LeaseExecutionOutcome::Completed(_)));

        // Tamper the root TreeObject in an uncached CAS and verify resolve fails.
        let root_hex = v2_mref.root_tree.blake3_hex.clone();
        let mut raw_root = cas
            .get_chunk_scoped(&v2_job.job_id, &root_hex)
            .await
            .expect("get root");
        if let Some(last) = raw_root.last_mut() {
            *last ^= 0xFF;
        }
        let fresh_cas = Arc::new(MemoryCas::default());
        fresh_cas
            .put_chunk_scoped(&v2_job.job_id, &root_hex, raw_root)
            .await
            .expect("put tampered root");
        let fresh_dir = dir.join("fresh-worker");
        let fresh_cache = CasStore::open(fresh_dir.join("cas")).expect("fresh cache");
        let mut fresh_pol = crate::policy::default_policy(fresh_dir.to_string_lossy().into_owned());
        fresh_pol.role = DeviceRole::Node;
        fresh_pol.sharing_enabled = true;
        fresh_pol.ceiling.max_storage_bytes = 100 * 1024 * 1024;
        fresh_pol.active_budget.sharing_enabled = true;
        fresh_pol.active_budget.max_storage_bytes = 100 * 1024 * 1024;
        let fresh_policy = PolicyManager::from_policy(fresh_dir.join("policy.toml"), fresh_pol)
            .expect("fresh pol");
        let fresh_resolver = Arc::new(StaticPeerResolver::from_public_keys([(
            "sub-1".to_string(),
            sub_keys.public(),
        )]));
        let fresh_rt = WorkerRuntime::new(
            test_identity(&worker_keys, "https://compute.orbyn.dev"),
            fresh_policy,
            fresh_cache,
            fresh_cas,
            fresh_resolver,
            Arc::new(FakeRunner::new(FakeRunPlan::default())),
            WorkerConfig::default(),
            fresh_dir.join("work"),
        );
        let mut pins = Vec::new();
        let mut acc = MaterializeStatsAccumulator::new();
        let err = fresh_rt
            .resolve_v2_tree_manifest(
                &v2_job.account_id,
                &v2_job.job_id,
                &v2_key,
                &v2_mref.root_tree,
                100 * 1024 * 1024,
                &mut pins,
                &mut acc,
            )
            .await
            .expect_err("tampered tree object must be rejected");
        assert!(
            matches!(err, NodeError::Cas(_) | NodeError::Crypto(_)),
            "unexpected error for tampered tree: {err:?}"
        );

        // 3. M2 in resolve_v2_tree_manifest: cache hit with mismatched digest.size_bytes is rejected.
        // (`pending.pop()` visits `b` first to populate `tree_cache`, then hits the cache on `a`.)
        let sub_built = compute_crypto::build_tree_hierarchy(
            &[ManifestInputFile {
                path: "x.txt",
                executable: false,
                data: b"x",
            }],
            MAX_CHUNK_BYTES,
        )
        .expect("sub built");
        let sub_digest = sub_built.root_digest.clone();
        let mut forged_sub_digest = sub_digest.clone();
        forged_sub_digest.size_bytes += 1;
        let m2_root = TreeObject {
            schema_version: MANIFEST_VERSION_V2,
            entries: vec![
                compute_contracts::TreeEntry {
                    name: "a".into(),
                    kind: TreeEntryKind::Dir,
                    executable: false,
                    size: 1,
                    file_blake3_hex: None,
                    chunks: Vec::new(),
                    tree: Some(forged_sub_digest),
                },
                compute_contracts::TreeEntry {
                    name: "b".into(),
                    kind: TreeEntryKind::Dir,
                    executable: false,
                    size: 1,
                    file_blake3_hex: None,
                    chunks: Vec::new(),
                    tree: Some(sub_digest.clone()),
                },
            ],
        };
        let m2_cas = Arc::new(MemoryCas::default());
        let m2_key = JobKey::generate().expect("m2 key");
        let m2_job_id = "job-m2-size";
        let m2_acct = "acct-m2";
        for (_, tree_obj, _) in &sub_built.trees {
            let (d, sealed) = m2_key
                .seal_tree(m2_acct, m2_job_id, tree_obj)
                .expect("seal sub");
            m2_cas
                .put_chunk_scoped(m2_job_id, &d.blake3_hex, sealed.to_bytes())
                .await
                .expect("put sub");
        }
        let (m2_root_digest, sealed_m2_root) = m2_key
            .seal_tree(m2_acct, m2_job_id, &m2_root)
            .expect("seal m2 root");
        m2_cas
            .put_chunk_scoped(
                m2_job_id,
                &m2_root_digest.blake3_hex,
                sealed_m2_root.to_bytes(),
            )
            .await
            .expect("put m2 root");
        let m2_dir = dir.join("m2-worker");
        let m2_cache = CasStore::open(m2_dir.join("cas")).expect("m2 cache");
        let mut m2_pol = crate::policy::default_policy(m2_dir.to_string_lossy().into_owned());
        m2_pol.role = DeviceRole::Node;
        m2_pol.sharing_enabled = true;
        m2_pol.ceiling.max_storage_bytes = 100 * 1024 * 1024;
        m2_pol.active_budget.sharing_enabled = true;
        m2_pol.active_budget.max_storage_bytes = 100 * 1024 * 1024;
        let m2_policy =
            PolicyManager::from_policy(m2_dir.join("policy.toml"), m2_pol).expect("m2 pol");
        let m2_rt = WorkerRuntime::new(
            test_identity(&worker_keys, "https://compute.orbyn.dev"),
            m2_policy,
            m2_cache,
            m2_cas,
            Arc::new(StaticPeerResolver::from_public_keys([(
                "sub-1".to_string(),
                sub_keys.public(),
            )])),
            Arc::new(FakeRunner::new(FakeRunPlan::default())),
            WorkerConfig::default(),
            m2_dir.join("work"),
        );
        let mut m2_pins = Vec::new();
        let mut m2_acc = MaterializeStatsAccumulator::new();
        let m2_err = m2_rt
            .resolve_v2_tree_manifest(
                m2_acct,
                m2_job_id,
                &m2_key,
                &m2_root_digest,
                100 * 1024 * 1024,
                &mut m2_pins,
                &mut m2_acc,
            )
            .await
            .expect_err("cached tree size_bytes mismatch must fail");
        assert!(
            matches!(
                m2_err,
                NodeError::Cas(CasIntegrityError::TotalBytesMismatch { .. })
            ),
            "expected TotalBytesMismatch on cached size mismatch, got {m2_err:?}"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn n1_prepare_and_submit_with_v1_fallback_handles_v1_nodes_and_retry() {
        let dir = std::env::temp_dir().join(format!("orbyn-n1-fallback-{}", Uuid::new_v4()));
        let cas = Arc::new(MemoryCas::default());
        let sub_keys = DeviceKeys::generate().expect("sub keys");
        let worker_keys = DeviceKeys::generate().expect("worker keys");
        let recipients = vec![("node-1".to_string(), worker_keys.public())];
        let payload = b"pub fn hello() -> u32 { 42 }\n";
        let workspace_files = [ManifestInputFile {
            path: "src/lib.rs",
            executable: false,
            data: payload,
        }];
        let cmds = HashMap::from([(
            "s0".to_string(),
            EncryptedShardCommand {
                image: Some("alpine:3.20".into()),
                command: vec!["true".into()],
                env: Vec::new(),
                ..EncryptedShardCommand::default()
            },
        )]);
        let job = JobSpec {
            job_id: "job-n1-fallback".into(),
            account_id: "acct-n1".into(),
            submitter_device_id: "sub-1".into(),
            shards: vec![ShardSpec {
                shard_id: "s0".into(),
                ..ShardSpec::default()
            }],
            ..JobSpec::default()
        };

        let make_node =
            |status: compute_contracts::NodeStatus, sharing: bool, versions: Vec<u32>| {
                RegisteredNode {
                    device_id: "worker-1".into(),
                    name: "worker-1".into(),
                    status,
                    capabilities: compute_contracts::NodeCapabilities {
                        supported_manifest_versions: versions,
                        ..Default::default()
                    },
                    budget: NodeBudget {
                        sharing_enabled: sharing,
                        ..Default::default()
                    },
                    ..Default::default()
                }
            };

        // 1. Account has a v1-only Ready+sharing node alongside revoked/non-sharing v2 nodes -> selects v1 directly.
        let seen_versions = Arc::new(Mutex::new(Vec::new()));
        let seen_clone = seen_versions.clone();
        let (resp1, _k1, _stats1) = prepare_and_submit_with_v1_fallback(
            &job,
            &sub_keys,
            &recipients,
            &workspace_files,
            &cmds,
            cas.as_ref(),
            || async {
                Ok::<NodeListResponse, NodeError>(NodeListResponse {
                    nodes: vec![
                        make_node(compute_contracts::NodeStatus::Revoked, true, vec![1, 2]),
                        make_node(compute_contracts::NodeStatus::Ready, false, vec![1, 2]),
                        make_node(compute_contracts::NodeStatus::Ready, true, vec![1]),
                    ],
                })
            },
            move |req| {
                let seen_inner = seen_clone.clone();
                let ver = req.job.effective_manifest_version();
                async move {
                    seen_inner.lock().expect("lock").push(ver);
                    Ok(ver)
                }
            },
            is_no_capable_node_error,
            std::convert::identity,
        )
        .await
        .expect("v1 direct");
        assert_eq!(resp1, MANIFEST_VERSION_V1);
        assert_eq!(
            *seen_versions.lock().expect("lock"),
            vec![MANIFEST_VERSION_V1]
        );

        // 2. Account lists v2 shareable node, Hub returns 400 no_capable_node -> retries once with v1
        //    reusing the SAME JobKey, so the v1 worker can decrypt & stage already-uploaded chunks (R2-B1).
        let retry_cas = Arc::new(MemoryCas::default());
        let retry_job = JobSpec {
            job_id: "job-n1-retry".into(),
            ..job.clone()
        };
        let seen_retry = Arc::new(Mutex::new(Vec::new()));
        let seen_retry_clone = seen_retry.clone();
        let (final_req, returned_key, retry_stats) = prepare_and_submit_with_v1_fallback(
            &retry_job,
            &sub_keys,
            &recipients,
            &workspace_files,
            &cmds,
            retry_cas.as_ref(),
            || async {
                Ok::<NodeListResponse, NodeError>(NodeListResponse {
                    nodes: vec![make_node(
                        compute_contracts::NodeStatus::Ready,
                        true,
                        vec![1, 2],
                    )],
                })
            },
            move |req| {
                let seen_inner = seen_retry_clone.clone();
                let ver = req.job.effective_manifest_version();
                async move {
                    seen_inner.lock().expect("lock").push(ver);
                    if ver == MANIFEST_VERSION_V2 {
                        Err(NodeError::Server {
                            status: 400,
                            code: "no_capable_node".into(),
                            message: "v2 unsupported".into(),
                        })
                    } else {
                        Ok(req)
                    }
                }
            },
            is_no_capable_node_error,
            std::convert::identity,
        )
        .await
        .expect("v2 -> v1 retry");
        assert_eq!(
            *seen_retry.lock().expect("lock"),
            vec![MANIFEST_VERSION_V2, MANIFEST_VERSION_V1]
        );
        assert_eq!(
            final_req.job.effective_manifest_version(),
            MANIFEST_VERSION_V1
        );
        assert!(final_req.manifest.is_none());
        assert_eq!(retry_stats.chunks_skipped, retry_stats.chunks_total);
        assert_eq!(retry_stats.bytes_uploaded, 0);

        // Execute the retried v1 SubmitJobRequest on a real WorkerRuntime to verify chunk decryption.
        let w_dir = dir.join("worker");
        let w_cache = CasStore::open(w_dir.join("cas")).expect("cache");
        let mut pol = crate::policy::default_policy(w_dir.to_string_lossy().into_owned());
        pol.role = DeviceRole::Node;
        pol.sharing_enabled = true;
        pol.ceiling.max_storage_bytes = 100 * 1024 * 1024;
        pol.active_budget.sharing_enabled = true;
        pol.active_budget.max_storage_bytes = 100 * 1024 * 1024;
        let w_policy = PolicyManager::from_policy(w_dir.join("policy.toml"), pol).expect("policy");
        let resolver = Arc::new(StaticPeerResolver::from_public_keys([(
            "sub-1".to_string(),
            sub_keys.public(),
        )]));
        let runtime = WorkerRuntime::new(
            test_identity(&worker_keys, "https://compute.orbyn.dev"),
            w_policy,
            w_cache,
            retry_cas.clone(),
            resolver,
            Arc::new(FakeRunner::new(FakeRunPlan::default())),
            WorkerConfig::default(),
            w_dir.join("work"),
        );
        let lease = LeaseGrant {
            lease_id: 7,
            job_id: final_req.job.job_id.clone(),
            shard_id: "s0".into(),
            device_id: "node-1".into(),
            attempt: 1,
            ttl_secs: 30,
            issued_at_unix_ms: now_unix_ms(),
            expires_at_unix_ms: now_unix_ms() + 30_000,
        };
        let (_, cancel_rx) = watch::channel(false);
        let outcome = runtime
            .execute_leased_shard(
                &mut Default::default(),
                &lease,
                &final_req.job,
                &final_req.job.shards[0],
                &final_req.wrapped_keys[0],
                &final_req.sealed_manifest,
                final_req.manifest.as_ref(),
                &[],
                cancel_rx,
            )
            .await
            .expect("v1 fallback execute_leased_shard must decrypt v2-uploaded chunks");
        assert!(matches!(outcome, LeaseExecutionOutcome::Completed(_)));

        // Also open the uploaded workspace chunk directly using the returned JobKey.
        let digest = final_req.job.manifest_digest.as_ref().expect("digest");
        let sealed_m =
            SealedPayload::from_bytes(&B64.decode(&final_req.sealed_manifest).expect("b64"))
                .expect("sealed manifest");
        let opened_m = returned_key
            .open_manifest(
                &final_req.job.account_id,
                &final_req.job.job_id,
                &digest.blake3_hex,
                &sealed_m,
            )
            .expect("open manifest with returned key");
        let entry = opened_m
            .entries
            .iter()
            .find(|e| e.path == "src/lib.rs")
            .expect("src/lib.rs in manifest");
        let raw_chunk = retry_cas
            .get_chunk_scoped(&final_req.job.job_id, &entry.chunks[0].blake3_hex)
            .await
            .expect("get chunk");
        let sealed_chunk = SealedPayload::from_bytes(&raw_chunk).expect("sealed chunk");
        let plain = returned_key
            .open_chunk(
                &final_req.job.account_id,
                &final_req.job.job_id,
                &entry.chunks[0].blake3_hex,
                &sealed_chunk,
            )
            .expect("returned JobKey decrypts uploaded chunk");
        assert_eq!(plain, payload);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn stage_parent_outputs_records_hub_miss_and_local_hit_consistently() {
        let dir = std::env::temp_dir().join(format!("orbyn-parent-stats-{}", Uuid::new_v4()));
        let cas = Arc::new(MemoryCas::default());
        let sub_keys = DeviceKeys::generate().expect("sub keys");
        let worker_keys = DeviceKeys::generate().expect("worker keys");
        let parent_key = JobKey::generate().expect("parent key");
        let cur_key = JobKey::generate().expect("cur key");

        let payload = b"parent-artifact-bytes".to_vec();
        let (parent_manifest, parent_chunks) = build_merkle_manifest(
            &[ManifestInputFile {
                path: "out/result.txt",
                executable: false,
                data: &payload,
            }],
            MAX_CHUNK_BYTES,
        )
        .expect("parent manifest");
        assert_eq!(parent_chunks.len(), 1);

        let sealed_chunk = parent_key
            .seal_chunk("acct-1", "job-parent", &parent_chunks[0].data)
            .expect("seal parent chunk");
        cas.put_chunk_scoped(
            "job-parent",
            &parent_chunks[0].digest.blake3_hex,
            sealed_chunk.payload.to_bytes(),
        )
        .await
        .expect("put chunk");

        let sealed_manifest = parent_key
            .seal_manifest("acct-1", "job-parent", &parent_manifest)
            .expect("seal parent manifest");
        cas.put_chunk_scoped(
            "job-parent",
            &parent_manifest.root_blake3_hex,
            sealed_manifest.to_bytes(),
        )
        .await
        .expect("put manifest");

        let wrapped = wrap_job_key(
            &sub_keys,
            &worker_keys.public(),
            CONTEXT_WRAP_V1,
            b"job-parent",
            &parent_key,
        )
        .expect("wrap parent key");
        let wrapped_env = WrappedKeyEnvelope {
            device_id: "node-1".into(),
            ephemeral_public: B64.encode(wrapped.ephemeral),
            ciphertext: B64.encode(wrapped.sealed.to_bytes()),
            sender_signing_key: B64.encode(sub_keys.public().signing),
            signature: B64.encode(wrapped.signature),
        };
        let parent_refs = [ShardOutputRef {
            parent_shard_id: "shard-a".into(),
            output_digest: CasDigest {
                blake3_hex: parent_manifest.root_blake3_hex.clone(),
                size_bytes: parent_manifest.total_bytes,
            },
            source_job_id: Some("job-parent".into()),
            source_submitter_device_id: Some("sub-1".into()),
            source_wrapped_key: Some(wrapped_env),
        }];

        let w_dir = dir.join("worker");
        let cache = CasStore::open(w_dir.join("cas")).expect("open cache");
        let mut pol = crate::policy::default_policy(w_dir.to_string_lossy().into_owned());
        pol.role = DeviceRole::Node;
        pol.sharing_enabled = true;
        pol.ceiling.max_storage_bytes = 100 * 1024 * 1024;
        let policy = PolicyManager::from_policy(w_dir.join("policy.toml"), pol).expect("policy");
        let resolver = Arc::new(StaticPeerResolver::from_public_keys([(
            "sub-1".to_string(),
            sub_keys.public(),
        )]));
        let runtime = WorkerRuntime::new(
            test_identity(&worker_keys, "https://compute.orbyn.dev"),
            policy,
            cache,
            cas.clone(),
            resolver,
            Arc::new(FakeRunner::new(FakeRunPlan::default())),
            WorkerConfig::default(),
            w_dir.join("work"),
        );

        // 1. Cold branch (hub miss for both parent manifest and entry chunk).
        let ws1 = dir.join("ws1");
        std::fs::create_dir_all(&ws1).expect("mkdir ws1");
        let mut pins1 = Vec::new();
        let mut acc_cold = MaterializeStatsAccumulator::new();
        runtime
            .stage_parent_outputs(
                &worker_keys,
                "acct-1",
                "job-cur",
                &cur_key,
                &parent_refs,
                &ws1,
                100 * 1024 * 1024,
                &mut pins1,
                &mut acc_cold,
            )
            .await
            .expect("cold stage_parent_outputs");
        let cold_stats = acc_cold.finish();
        assert_eq!(cold_stats.chunks_needed, 2);
        assert_eq!(cold_stats.chunks_hub_fetched, 2);
        assert_eq!(cold_stats.chunks_local_hit, 0);
        assert_eq!(cold_stats.chunks_lan_hit, 0);
        assert!(cold_stats.bytes_fetched_hub > 0);

        // 2. Warm branch (local cache hit for both parent manifest and entry chunk).
        let ws2 = dir.join("ws2");
        std::fs::create_dir_all(&ws2).expect("mkdir ws2");
        let mut pins2 = Vec::new();
        let mut acc_warm = MaterializeStatsAccumulator::new();
        runtime
            .stage_parent_outputs(
                &worker_keys,
                "acct-1",
                "job-cur",
                &cur_key,
                &parent_refs,
                &ws2,
                100 * 1024 * 1024,
                &mut pins2,
                &mut acc_warm,
            )
            .await
            .expect("warm stage_parent_outputs");
        let warm_stats = acc_warm.finish();
        assert_eq!(warm_stats.chunks_needed, cold_stats.chunks_needed);
        assert_eq!(warm_stats.chunks_needed, 2);
        assert_eq!(warm_stats.chunks_local_hit, 2);
        assert_eq!(warm_stats.chunks_hub_fetched, 0);
        assert_eq!(warm_stats.chunks_lan_hit, 0);
        assert_eq!(warm_stats.bytes_fetched_hub, 0);

        // 3. Failed open_manifest on hub miss must NOT record a hub fetch.
        let wrong_key = JobKey::generate().expect("wrong key");
        let bad_sealed = wrong_key
            .seal_manifest("acct-1", "job-bad", &parent_manifest)
            .expect("seal bad");
        let bad_hex = "a".repeat(64);
        cas.put_chunk_scoped("job-parent", &bad_hex, bad_sealed.to_bytes())
            .await
            .expect("put bad manifest");
        let bad_refs = [ShardOutputRef {
            parent_shard_id: "shard-bad".into(),
            output_digest: CasDigest {
                blake3_hex: bad_hex,
                size_bytes: parent_manifest.total_bytes,
            },
            source_job_id: Some("job-parent".into()),
            source_submitter_device_id: Some("sub-1".into()),
            source_wrapped_key: Some(parent_refs[0].source_wrapped_key.clone().expect("env")),
        }];
        let ws3 = dir.join("ws3");
        std::fs::create_dir_all(&ws3).expect("mkdir ws3");
        let mut pins3 = Vec::new();
        let mut acc_bad = MaterializeStatsAccumulator::new();
        assert!(
            runtime
                .stage_parent_outputs(
                    &worker_keys,
                    "acct-1",
                    "job-cur",
                    &cur_key,
                    &bad_refs,
                    &ws3,
                    100 * 1024 * 1024,
                    &mut pins3,
                    &mut acc_bad,
                )
                .await
                .is_err()
        );
        let bad_stats = acc_bad.finish();
        assert_eq!(bad_stats.chunks_needed, 0);
        assert_eq!(bad_stats.chunks_hub_fetched, 0);

        let _ = std::fs::remove_dir_all(&dir);
    }

    struct ConcurrentTrackingCas {
        inner: MemoryCas,
        put_delay: Duration,
        get_delay: Duration,
        fail_on_put_call: Option<usize>,
        put_calls: std::sync::atomic::AtomicUsize,
        get_calls: std::sync::atomic::AtomicUsize,
        put_in_flight: std::sync::atomic::AtomicUsize,
        max_put_in_flight: std::sync::atomic::AtomicUsize,
        get_in_flight: std::sync::atomic::AtomicUsize,
        max_get_in_flight: std::sync::atomic::AtomicUsize,
        uploaded_bytes: std::sync::atomic::AtomicU64,
    }

    impl ConcurrentTrackingCas {
        fn new(put_delay: Duration, get_delay: Duration, fail_on_put_call: Option<usize>) -> Self {
            Self {
                inner: MemoryCas::default(),
                put_delay,
                get_delay,
                fail_on_put_call,
                put_calls: std::sync::atomic::AtomicUsize::new(0),
                get_calls: std::sync::atomic::AtomicUsize::new(0),
                put_in_flight: std::sync::atomic::AtomicUsize::new(0),
                max_put_in_flight: std::sync::atomic::AtomicUsize::new(0),
                get_in_flight: std::sync::atomic::AtomicUsize::new(0),
                max_get_in_flight: std::sync::atomic::AtomicUsize::new(0),
                uploaded_bytes: std::sync::atomic::AtomicU64::new(0),
            }
        }

        fn update_max(
            counter: &std::sync::atomic::AtomicUsize,
            max: &std::sync::atomic::AtomicUsize,
        ) {
            let cur = counter.fetch_add(1, Ordering::SeqCst) + 1;
            let mut prev = max.load(Ordering::SeqCst);
            while cur > prev {
                match max.compare_exchange_weak(prev, cur, Ordering::SeqCst, Ordering::SeqCst) {
                    Ok(_) => break,
                    Err(actual) => prev = actual,
                }
            }
        }
    }

    impl CasTransport for ConcurrentTrackingCas {
        fn missing_chunks<'a>(
            &'a self,
            digests: Vec<String>,
        ) -> BoxFuture<'a, Result<Vec<String>, NodeError>> {
            self.inner.missing_chunks(digests)
        }

        fn put_chunk<'a>(
            &'a self,
            blake3_hex: &'a str,
            ciphertext: Vec<u8>,
        ) -> BoxFuture<'a, Result<(), NodeError>> {
            Box::pin(async move {
                let call_num = self.put_calls.fetch_add(1, Ordering::SeqCst) + 1;
                Self::update_max(&self.put_in_flight, &self.max_put_in_flight);
                if !self.put_delay.is_zero() {
                    tokio::time::sleep(self.put_delay).await;
                }
                if self.fail_on_put_call == Some(call_num) {
                    self.put_in_flight.fetch_sub(1, Ordering::SeqCst);
                    return Err(NodeError::Transport("injected put failure".into()));
                }
                let len = u64::try_from(ciphertext.len()).unwrap_or(u64::MAX);
                let res = self.inner.put_chunk(blake3_hex, ciphertext).await;
                if res.is_ok() {
                    self.uploaded_bytes.fetch_add(len, Ordering::SeqCst);
                }
                self.put_in_flight.fetch_sub(1, Ordering::SeqCst);
                res
            })
        }

        fn get_chunk<'a>(
            &'a self,
            blake3_hex: &'a str,
        ) -> BoxFuture<'a, Result<Vec<u8>, NodeError>> {
            Box::pin(async move {
                self.get_calls.fetch_add(1, Ordering::SeqCst);
                Self::update_max(&self.get_in_flight, &self.max_get_in_flight);
                if !self.get_delay.is_zero() {
                    tokio::time::sleep(self.get_delay).await;
                }
                let res = self.inner.get_chunk(blake3_hex).await;
                self.get_in_flight.fetch_sub(1, Ordering::SeqCst);
                res
            })
        }
    }

    #[tokio::test]
    async fn parallel_cas_upload_runs_concurrently_bounded_and_aborts_on_error() {
        let sub_keys = DeviceKeys::generate().expect("sub keys");
        let worker_keys = DeviceKeys::generate().expect("worker keys");
        let recipients = vec![("node-1".to_string(), worker_keys.public())];

        let mut file_storage: Vec<(String, Vec<u8>)> = Vec::new();
        for dir_idx in 0..4 {
            for file_idx in 0..5 {
                file_storage.push((
                    format!("dir{dir_idx}/file{file_idx}.txt"),
                    format!("payload-{dir_idx}-{file_idx}-unique-content").into_bytes(),
                ));
            }
        }
        let inputs: Vec<ManifestInputFile<'_>> = file_storage
            .iter()
            .map(|(path, data)| ManifestInputFile {
                path,
                executable: false,
                data,
            })
            .collect();

        let job = JobSpec {
            job_id: "job-par-up".into(),
            account_id: "acct-par".into(),
            submitter_device_id: "sub-1".into(),
            shards: vec![ShardSpec {
                shard_id: "s0".into(),
                ..ShardSpec::default()
            }],
            ..JobSpec::default()
        };
        let cmds = HashMap::from([(
            "s0".to_string(),
            EncryptedShardCommand {
                image: None,
                command: vec!["true".into()],
                env: vec![],
                ..EncryptedShardCommand::default()
            },
        )]);

        let concurrency = 4;
        let cas = ConcurrentTrackingCas::new(Duration::from_millis(25), Duration::ZERO, None);
        let (_req, _key, stats) = prepare_and_upload_job_with_stats_and_concurrency(
            &job,
            &sub_keys,
            &recipients,
            &inputs,
            &cmds,
            &cas,
            concurrency,
        )
        .await
        .expect("parallel upload succeeds");

        let max_in_flight = cas.max_put_in_flight.load(Ordering::SeqCst);
        assert!(
            max_in_flight > 1,
            "expected concurrent uploads (max_in_flight > 1), got {max_in_flight}"
        );
        assert!(
            max_in_flight <= concurrency,
            "expected max_in_flight <= {concurrency}, got {max_in_flight}"
        );
        assert_eq!(stats.chunks_total, 21);
        assert_eq!(stats.chunks_missing, 21);
        assert_eq!(stats.chunks_skipped, 0);
        assert_eq!(stats.trees_uploaded, stats.trees_total);
        assert!(stats.trees_total >= 5);
        assert_eq!(
            stats.bytes_uploaded,
            cas.uploaded_bytes.load(Ordering::SeqCst)
        );

        // Verify early abort on error cancels remaining uploads instead of uploading everything.
        let failing_cas =
            ConcurrentTrackingCas::new(Duration::from_millis(25), Duration::ZERO, Some(3));
        let err = prepare_and_upload_job_with_stats_and_concurrency(
            &job,
            &sub_keys,
            &recipients,
            &inputs,
            &cmds,
            &failing_cas,
            concurrency,
        )
        .await
        .expect_err("injected failure must abort upload");
        assert!(matches!(err, NodeError::Transport(_)));
        let total_objects = usize::try_from(stats.chunks_total + stats.trees_total).unwrap_or(0);
        let calls_started = failing_cas.put_calls.load(Ordering::SeqCst);
        assert!(
            calls_started < total_objects,
            "expected early abort before starting all {total_objects} uploads, started {calls_started}"
        );
    }

    #[tokio::test]
    async fn parallel_cas_fetch_resolves_trees_and_materializes_chunks_concurrently() {
        let dir = std::env::temp_dir().join(format!("orbyn-par-fetch-{}", Uuid::new_v4()));
        let sub_keys = DeviceKeys::generate().expect("sub keys");
        let worker_keys = DeviceKeys::generate().expect("worker keys");
        let recipients = vec![("node-1".to_string(), worker_keys.public())];

        let mut file_storage: Vec<(String, Vec<u8>)> = Vec::new();
        for dir_idx in 0..4 {
            for file_idx in 0..4 {
                file_storage.push((
                    format!("pkg{dir_idx}/mod{file_idx}.rs"),
                    format!("// module {dir_idx}/{file_idx}\npub const X: usize = {file_idx};\n")
                        .into_bytes(),
                ));
            }
        }
        let inputs: Vec<ManifestInputFile<'_>> = file_storage
            .iter()
            .map(|(path, data)| ManifestInputFile {
                path,
                executable: false,
                data,
            })
            .collect();

        let job = JobSpec {
            job_id: "job-par-fetch".into(),
            account_id: "acct-par".into(),
            submitter_device_id: "sub-1".into(),
            shards: vec![ShardSpec {
                shard_id: "s0".into(),
                ..ShardSpec::default()
            }],
            ..JobSpec::default()
        };
        let cmds = HashMap::from([
            (
                "s0".to_string(),
                EncryptedShardCommand {
                    image: None,
                    command: vec!["true".into()],
                    env: vec![],
                    ..EncryptedShardCommand::default()
                },
            ),
            (
                "s1".to_string(),
                EncryptedShardCommand {
                    image: None,
                    command: vec!["echo".into(), "sibling-shard-only".into()],
                    env: vec![],
                    ..EncryptedShardCommand::default()
                },
            ),
        ]);

        let cas = Arc::new(ConcurrentTrackingCas::new(
            Duration::ZERO,
            Duration::from_millis(20),
            None,
        ));
        let (req, job_key, upload_stats) = prepare_and_upload_job_with_stats_and_concurrency(
            &job,
            &sub_keys,
            &recipients,
            &inputs,
            &cmds,
            cas.as_ref(),
            4,
        )
        .await
        .expect("upload v2");
        let root_tree = req.manifest.expect("v2 manifest ref").root_tree;

        let w_dir = dir.join("worker");
        let cache = CasStore::open(w_dir.join("cas")).expect("open cache");
        let mut pol = crate::policy::default_policy(w_dir.to_string_lossy().into_owned());
        pol.role = DeviceRole::Node;
        pol.sharing_enabled = true;
        pol.ceiling.max_storage_bytes = 100 * 1024 * 1024;
        let policy = PolicyManager::from_policy(w_dir.join("policy.toml"), pol).expect("policy");
        let resolver = Arc::new(StaticPeerResolver::from_public_keys([(
            "sub-1".to_string(),
            sub_keys.public(),
        )]));
        let runtime = WorkerRuntime::new(
            test_identity(&worker_keys, "https://compute.orbyn.dev"),
            policy,
            cache,
            cas.clone(),
            resolver,
            Arc::new(FakeRunner::new(FakeRunPlan::default())),
            WorkerConfig::default(),
            w_dir.join("work"),
        );

        let ws = dir.join("ws");
        std::fs::create_dir_all(&ws).expect("mkdir ws");
        let mut pins = Vec::new();
        let mut acc = MaterializeStatsAccumulator::new();
        let manifest = runtime
            .resolve_v2_tree_manifest(
                &job.account_id,
                &job.job_id,
                &job_key,
                &root_tree,
                100 * 1024 * 1024,
                &mut pins,
                &mut acc,
            )
            .await
            .expect("resolve v2 tree");
        let cmd = runtime
            .stage_manifest(
                &job.account_id,
                &job.job_id,
                "s0",
                &job_key,
                &manifest,
                &ws,
                100 * 1024 * 1024,
                &mut pins,
                &mut acc,
            )
            .await
            .expect("stage manifest");
        assert_eq!(cmd.command, vec!["true".to_string()]);

        let max_get = cas.max_get_in_flight.load(Ordering::SeqCst);
        assert!(
            max_get > 1,
            "expected concurrent fetches (max_get_in_flight > 1), got {max_get}"
        );
        assert!(
            max_get <= cas_fetch_concurrency(),
            "expected max_get_in_flight <= {}, got {max_get}",
            cas_fetch_concurrency()
        );

        let mat_stats = acc.finish();
        assert_eq!(mat_stats.trees_hub_fetched, upload_stats.trees_total);
        // Sibling shard `s1` command chunk must be skipped during `s0` staging (N2).
        assert_eq!(mat_stats.chunks_hub_fetched, upload_stats.chunks_total - 1);
        assert_eq!(mat_stats.chunks_local_hit, 0);

        for (rel, expected) in &file_storage {
            let actual = std::fs::read(ws.join(rel)).expect("read materialized file");
            assert_eq!(&actual, expected);
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn parallel_cas_staging_cancellation_aborts_fetches_and_cleans_up() {
        let dir = std::env::temp_dir().join(format!("orbyn-par-cancel-{}", Uuid::new_v4()));
        let sub_keys = DeviceKeys::generate().expect("sub keys");
        let worker_keys = DeviceKeys::generate().expect("worker keys");
        let recipients = vec![("node-1".to_string(), worker_keys.public())];

        let mut file_storage: Vec<(String, Vec<u8>)> = Vec::new();
        for dir_idx in 0..4 {
            for file_idx in 0..5 {
                file_storage.push((
                    format!("dir{dir_idx}/f{file_idx}.txt"),
                    format!("cancel-payload-{dir_idx}-{file_idx}").into_bytes(),
                ));
            }
        }
        let inputs: Vec<ManifestInputFile<'_>> = file_storage
            .iter()
            .map(|(path, data)| ManifestInputFile {
                path,
                executable: false,
                data,
            })
            .collect();

        let job = JobSpec {
            job_id: "job-par-cancel".into(),
            account_id: "acct-par".into(),
            submitter_device_id: "sub-1".into(),
            shards: vec![ShardSpec {
                shard_id: "s0".into(),
                ..ShardSpec::default()
            }],
            ..JobSpec::default()
        };
        let cmds = HashMap::from([(
            "s0".to_string(),
            EncryptedShardCommand {
                image: None,
                command: vec!["true".into()],
                env: vec![],
                ..EncryptedShardCommand::default()
            },
        )]);

        let cas = Arc::new(ConcurrentTrackingCas::new(
            Duration::ZERO,
            Duration::from_millis(150),
            None,
        ));
        let (req, _job_key, upload_stats) = prepare_and_upload_job_with_stats_and_concurrency(
            &job,
            &sub_keys,
            &recipients,
            &inputs,
            &cmds,
            cas.as_ref(),
            4,
        )
        .await
        .expect("upload v2");

        let w_dir = dir.join("worker");
        let cache = CasStore::open(w_dir.join("cas")).expect("open cache");
        let mut pol = crate::policy::default_policy(w_dir.to_string_lossy().into_owned());
        pol.role = DeviceRole::Node;
        pol.sharing_enabled = true;
        pol.ceiling.max_storage_bytes = 100 * 1024 * 1024;
        pol.active_budget.sharing_enabled = true;
        pol.active_budget.max_storage_bytes = 100 * 1024 * 1024;
        let policy = PolicyManager::from_policy(w_dir.join("policy.toml"), pol).expect("policy");
        let resolver = Arc::new(StaticPeerResolver::from_public_keys([(
            "sub-1".to_string(),
            sub_keys.public(),
        )]));
        let runtime = WorkerRuntime::new(
            test_identity(&worker_keys, "https://compute.orbyn.dev"),
            policy,
            cache,
            cas.clone(),
            resolver,
            Arc::new(FakeRunner::new(FakeRunPlan::default())),
            WorkerConfig::default(),
            w_dir.join("work"),
        );

        let lease = LeaseGrant {
            lease_id: 99,
            job_id: req.job.job_id.clone(),
            shard_id: "s0".into(),
            device_id: "node-1".into(),
            attempt: 1,
            ttl_secs: 30,
            issued_at_unix_ms: now_unix_ms(),
            expires_at_unix_ms: now_unix_ms() + 30_000,
        };
        let workspace_dir = runtime.workspace_root.join("job-par-cancel-s0-99");
        let (cancel_tx, cancel_rx) = watch::channel(false);

        let rt_clone = runtime.clone();
        let req_clone = req.clone();
        let lease_clone = lease.clone();
        let handle = tokio::spawn(async move {
            rt_clone
                .execute_leased_shard(
                    &mut Default::default(),
                    &lease_clone,
                    &req_clone.job,
                    &req_clone.job.shards[0],
                    &req_clone.wrapped_keys[0],
                    &req_clone.sealed_manifest,
                    req_clone.manifest.as_ref(),
                    &[],
                    cancel_rx,
                )
                .await
        });

        // Wait until concurrent CAS fetches are actively in-flight, then cancel the lease.
        for _ in 0..100 {
            if cas.get_in_flight.load(Ordering::SeqCst) > 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert!(
            cas.get_in_flight.load(Ordering::SeqCst) > 0,
            "expected CAS fetch to be in-flight before cancellation"
        );
        cancel_tx.send(true).expect("send cancel");

        let outcome = handle
            .await
            .expect("join execute_leased_shard")
            .expect("cancelled lease returns Ok");
        assert!(matches!(outcome, LeaseExecutionOutcome::Cancelled));
        assert!(
            !workspace_dir.exists(),
            "workspace_dir must be removed on staging cancellation"
        );

        // Verify all hashes pinned before cancellation were unpinned (prune evicts all blobs).
        let _ = runtime
            .cache
            .prune(Some(u64::MAX), 0, u64::MAX)
            .expect("prune cache");
        let status = runtime.cache.status(0, 0).expect("cache status");
        assert_eq!(
            status.blob_count, 0,
            "all pinned hashes must be unpinned on staging cancellation"
        );

        let total_objects =
            usize::try_from(upload_stats.trees_total + upload_stats.chunks_total).unwrap_or(0);
        let fetched = cas.get_calls.load(Ordering::SeqCst);
        assert!(
            fetched < total_objects,
            "expected staging cancellation to abort before fetching all {total_objects} objects, fetched {fetched}"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn v3_warm_object_reuse_privacy_heartbeat_and_end_to_end_execution() {
        let dir = std::env::temp_dir().join(format!("orbyn-v3-e2e-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).expect("mkdir");
        let cas = Arc::new(MemoryCas::default());
        let sub_keys = DeviceKeys::generate().expect("sub keys");
        let worker_keys = DeviceKeys::generate().expect("worker keys");
        let recipients = vec![("node-1".to_string(), worker_keys.public())];
        let aok = AccountObjectKey::generate().expect("aok");

        let file_a = b"alpha-v3-workspace-payload".to_vec();
        let file_b = b"beta-v3-workspace-payload".to_vec();
        let workspace_files = [
            ManifestInputFile {
                path: "src/main.rs",
                executable: false,
                data: &file_a,
            },
            ManifestInputFile {
                path: "bin/tool.sh",
                executable: true,
                data: &file_b,
            },
        ];

        let shard = ShardSpec {
            shard_id: "shard-0".into(),
            shard_index: 0,
            use_action_cache: true,
            ..ShardSpec::default()
        };
        let job = JobSpec {
            job_id: "job-v3-cold".into(),
            account_id: "acct-1".into(),
            submitter_device_id: "sub-1".into(),
            shards: vec![shard],
            ..JobSpec::default()
        };
        let mut cmds = HashMap::new();
        cmds.insert(
            "shard-0".into(),
            EncryptedShardCommand {
                image: Some("alpine:3.20".into()),
                command: vec!["echo".into(), "SECRET_CMD_TOKEN".into()],
                env: vec![("SECRET_ENV".into(), "top-secret".into())],
                ..EncryptedShardCommand::default()
            },
        );

        // 1. Cold v3 submit uploads chunks & trees to account_objects (sorted lexically)
        //    and keeps shard command strictly in job-scoped cas.blobs.
        let (req1, job_key1, sub1) = prepare_and_upload_job_v3_with_stats(
            &job,
            &sub_keys,
            &recipients,
            &workspace_files,
            &cmds,
            &aok,
            cas.as_ref(),
        )
        .await
        .expect("cold v3 upload");

        let mref1 = req1.manifest.as_ref().expect("v3 manifest");
        assert_eq!(mref1.version, MANIFEST_VERSION_V3);
        assert!(mref1.sealed_root_cap.is_some());
        assert_eq!(sub1.chunks_missing, sub1.chunks_total);
        assert_eq!(sub1.trees_uploaded, sub1.trees_total);
        assert!(sub1.bytes_uploaded > 0);
        assert!(!req1.job.shards[0].action_key_hash.is_empty());
        assert!(
            !req1.job.shards[0]
                .constraints
                .cache_affinity_digests
                .is_empty()
        );

        // Verify candidate object_ids were sorted lexically before /v1/objects/missing.
        {
            let batches = cas.missing_object_batches.lock().expect("batches");
            let mut sorted = batches[0].clone();
            sorted.sort();
            assert_eq!(batches[0], sorted);
        }
        // Shard command was put into job-scoped blobs, NOT account_objects.
        assert_eq!(cas.blobs.lock().expect("blobs").len(), 1);
        assert_eq!(
            cas.account_objects.lock().expect("objs").len(),
            (sub1.chunks_total + sub1.trees_total) as usize
        );

        // 2. Worker executes cold v3 shard without holding AOK.
        let cache = CasStore::open(dir.join("node-data")).expect("cas store");
        let secret_unrelated_pt = blake3::hash(b"unrelated-secret-blob").to_hex().to_string();
        cache
            .put_verified(
                &secret_unrelated_pt,
                b"unrelated-secret-blob",
                10 * 1024 * 1024,
            )
            .expect("seed unrelated cas blob");

        let policy_mgr = PolicyManager::load_or_init(
            dir.join("policy.toml"),
            &dir.join("node-data").to_string_lossy(),
        )
        .expect("policy");
        let peer_resolver =
            StaticPeerResolver::from_public_keys([("sub-1".into(), sub_keys.public())]);
        let runtime = WorkerRuntime::new(
            test_identity(&worker_keys, "https://compute.orbyn.dev"),
            policy_mgr,
            cache.clone(),
            cas.clone(),
            Arc::new(peer_resolver),
            Arc::new(FakeRunner::new(FakeRunPlan::default())),
            WorkerConfig::default(),
            dir.join("work"),
        );

        let wrapped_key1 = req1.wrapped_keys[0].clone();
        let outcome1 = runtime
            .execute_leased_shard(
                &mut Default::default(),
                &LeaseGrant {
                    lease_id: 1,
                    job_id: req1.job.job_id.clone(),
                    shard_id: "shard-0".into(),
                    device_id: "node-1".into(),
                    ..LeaseGrant::default()
                },
                &req1.job,
                &req1.job.shards[0],
                &wrapped_key1,
                "",
                Some(mref1),
                &[],
                watch::channel(false).1,
            )
            .await
            .expect("execute cold v3 shard");
        assert!(matches!(outcome1, LeaseExecutionOutcome::Completed { .. }));

        // Heartbeat warm_cas_digests: ONLY tree object_ids, NEVER pt_digests, NEVER leaf chunk IDs,
        // and NEVER CasStore's unrelated blobs.
        let hb_msg = runtime.build_heartbeat_message().await.expect("hb");
        let warm = match hb_msg {
            NodeClientMessage::Heartbeat { capabilities, .. } => capabilities.warm_cas_digests,
            other => panic!("expected Heartbeat, got {other:?}"),
        };
        let subkeys = aok.derive_subkeys("acct-1").expect("subkeys");
        let pt_a = *blake3::hash(&file_a).as_bytes();
        let pt_b = *blake3::hash(&file_b).as_bytes();
        let (chunk_oid_a, _) = subkeys.derive_object_keys(ObjectKind::Chunk, &pt_a);
        let (chunk_oid_b, _) = subkeys.derive_object_keys(ObjectKind::Chunk, &pt_b);
        assert_eq!(warm.len(), sub1.trees_total as usize);
        assert!(warm.contains(&mref1.root_tree.blake3_hex));
        assert!(!warm.contains(&secret_unrelated_pt));
        assert!(!warm.contains(&encode_hex32(&pt_a)));
        assert!(!warm.contains(&encode_hex32(&pt_b)));
        assert!(!warm.contains(&encode_hex32(&chunk_oid_a)));
        assert!(!warm.contains(&encode_hex32(&chunk_oid_b)));

        // 3. Warm second v3 submission has 0 missing chunks, 0 uploaded trees, 0 bytes_uploaded,
        //    and worker staging gets 100% local cache hits.
        let mut job2 = req1.job.clone();
        job2.job_id = "job-v3-warm".into();
        let (req2, _job_key2, sub2) = prepare_and_upload_job_v3_with_stats(
            &job2,
            &sub_keys,
            &recipients,
            &workspace_files,
            &cmds,
            &aok,
            cas.as_ref(),
        )
        .await
        .expect("warm v3 upload");
        assert_eq!(sub2.chunks_missing, 0);
        assert_eq!(sub2.chunks_skipped, sub2.chunks_total);
        assert_eq!(sub2.trees_uploaded, 0);
        assert_eq!(sub2.bytes_uploaded, 0);

        let ws2 = dir.join("ws2");
        std::fs::create_dir_all(&ws2).expect("mkdir ws2");
        let mut pins2 = Vec::new();
        let mut acc2 = MaterializeStatsAccumulator::new();
        let cmd2 = runtime
            .resolve_and_stage_v3_manifest(
                "acct-1",
                &req2.job.job_id,
                "shard-0",
                &_job_key2,
                req2.manifest.as_ref().expect("mref2"),
                &ws2,
                100 * 1024 * 1024,
                &mut pins2,
                &mut acc2,
            )
            .await
            .expect("warm stage v3");
        assert_eq!(cmd2.command, vec!["echo", "SECRET_CMD_TOKEN"]);
        let mat2 = acc2.finish();
        assert_eq!(mat2.chunks_local_hit, 2);
        assert_eq!(mat2.chunks_hub_fetched, 0);
        assert_eq!(mat2.trees_local_hit, sub2.trees_total);
        assert_eq!(mat2.trees_hub_fetched, 0);

        // 4. Mid-staging 404 on a v3 object fails deterministically with a resubmit hint.
        cas.account_objects
            .lock()
            .expect("objs")
            .remove(&encode_hex32(&chunk_oid_a));
        cache.remove_blob(&encode_hex32(&pt_a)).expect("rm local");
        let ws3 = dir.join("ws3");
        std::fs::create_dir_all(&ws3).expect("mkdir ws3");
        let mut pins3 = Vec::new();
        let mut acc3 = MaterializeStatsAccumulator::new();
        let err = runtime
            .resolve_and_stage_v3_manifest(
                "acct-1",
                &req2.job.job_id,
                "shard-0",
                &_job_key2,
                req2.manifest.as_ref().expect("mref2"),
                &ws3,
                100 * 1024 * 1024,
                &mut pins3,
                &mut acc3,
            )
            .await
            .expect_err("mid-staging 404 fails cleanly");
        assert!(
            err.to_string().contains("resubmit"),
            "unexpected error: {err}"
        );

        let _ = job_key1;
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn v3_version_fallback_steps_down_to_v2_and_v1() {
        let cas = MemoryCas::default();
        let sub_keys = DeviceKeys::generate().expect("sub keys");
        let worker_keys = DeviceKeys::generate().expect("worker keys");
        let recipients = vec![("node-1".to_string(), worker_keys.public())];
        let aok = AccountObjectKey::generate().expect("aok");

        let job = JobSpec {
            job_id: "job-v3-fb".into(),
            account_id: "acct-1".into(),
            submitter_device_id: "sub-1".into(),
            shards: vec![ShardSpec {
                shard_id: "shard-0".into(),
                ..ShardSpec::default()
            }],
            ..JobSpec::default()
        };
        let mut cmds = HashMap::new();
        cmds.insert(
            "shard-0".into(),
            EncryptedShardCommand {
                image: Some("alpine:3.20".into()),
                command: vec!["true".into()],
                env: Vec::new(),
                ..EncryptedShardCommand::default()
            },
        );
        let files = [ManifestInputFile {
            path: "hello.txt",
            executable: false,
            data: b"hello",
        }];

        // When v3 submission rejects with no_capable_node, falls back cleanly to v2.
        let versions_seen = Arc::new(Mutex::new(Vec::new()));
        let seen_clone = Arc::clone(&versions_seen);
        let (final_req, _key, _stats) = prepare_and_submit_with_version_fallback(
            &job,
            &sub_keys,
            &recipients,
            &files,
            &cmds,
            Some(&aok),
            &cas,
            || async {
                Ok(NodeListResponse {
                    nodes: vec![RegisteredNode {
                        device_id: "node-1".into(),
                        status: NodeStatus::Ready,
                        capabilities: compute_contracts::NodeCapabilities {
                            supported_manifest_versions: vec![1, 2, 3],
                            ..compute_contracts::NodeCapabilities::default()
                        },
                        budget: NodeBudget {
                            sharing_enabled: true,
                            ..NodeBudget::default()
                        },
                        ..RegisteredNode::default()
                    }],
                })
            },
            |req| {
                let seen = Arc::clone(&seen_clone);
                async move {
                    let ver = req.job.effective_manifest_version();
                    seen.lock().expect("lock").push(ver);
                    if ver == MANIFEST_VERSION_V3 {
                        Err(NodeError::Server {
                            status: 400,
                            code: "no_capable_node".into(),
                            message: "no v3 node".into(),
                        })
                    } else {
                        Ok(req)
                    }
                }
            },
            is_no_capable_node_error,
            std::convert::identity,
        )
        .await
        .expect("fallback to v2");
        assert_eq!(
            *versions_seen.lock().expect("lock"),
            vec![MANIFEST_VERSION_V3, MANIFEST_VERSION_V2]
        );
        assert_eq!(
            final_req.job.effective_manifest_version(),
            MANIFEST_VERSION_V2
        );

        // N3: Older Hub returning HTTP 404 on /v1/objects/missing also steps down to v2.
        struct LegacyHubCas(MemoryCas);
        impl CasTransport for LegacyHubCas {
            fn missing_chunks<'a>(
                &'a self,
                digests: Vec<String>,
            ) -> BoxFuture<'a, Result<Vec<String>, NodeError>> {
                self.0.missing_chunks(digests)
            }
            fn put_chunk<'a>(
                &'a self,
                blake3_hex: &'a str,
                ciphertext: Vec<u8>,
            ) -> BoxFuture<'a, Result<(), NodeError>> {
                self.0.put_chunk(blake3_hex, ciphertext)
            }
            fn get_chunk<'a>(
                &'a self,
                blake3_hex: &'a str,
            ) -> BoxFuture<'a, Result<Vec<u8>, NodeError>> {
                self.0.get_chunk(blake3_hex)
            }
            fn missing_objects<'a>(
                &'a self,
                _object_ids: Vec<String>,
            ) -> BoxFuture<'a, Result<Vec<String>, NodeError>> {
                Box::pin(async {
                    Err(NodeError::Server {
                        status: 404,
                        code: "not_found".into(),
                        message: "legacy hub without /v1/objects".into(),
                    })
                })
            }
        }
        let legacy_cas = LegacyHubCas(MemoryCas::default());
        let (legacy_req, _legacy_key, _legacy_stats) = prepare_and_submit_with_version_fallback(
            &job,
            &sub_keys,
            &recipients,
            &files,
            &cmds,
            Some(&aok),
            &legacy_cas,
            || async {
                Ok(NodeListResponse {
                    nodes: vec![RegisteredNode {
                        device_id: "node-1".into(),
                        status: NodeStatus::Ready,
                        capabilities: compute_contracts::NodeCapabilities {
                            supported_manifest_versions: vec![1, 2, 3],
                            ..compute_contracts::NodeCapabilities::default()
                        },
                        budget: NodeBudget {
                            sharing_enabled: true,
                            ..NodeBudget::default()
                        },
                        ..RegisteredNode::default()
                    }],
                })
            },
            |req| async move { Ok(req) },
            is_no_capable_node_error,
            std::convert::identity,
        )
        .await
        .expect("404 on /v1/objects falls back to v2");
        assert_eq!(
            legacy_req.job.effective_manifest_version(),
            MANIFEST_VERSION_V2
        );
    }

    #[tokio::test]
    async fn v3_action_key_hash_is_invariant_under_aok_rotation() {
        let cas = MemoryCas::default();
        let sub_keys = DeviceKeys::generate().expect("sub keys");
        let worker_keys = DeviceKeys::generate().expect("worker keys");
        let recipients = vec![("node-1".to_string(), worker_keys.public())];
        let aok1 = AccountObjectKey::generate().expect("aok1");
        let aok2 = AccountObjectKey::generate().expect("aok2");

        let ws_files = [
            ManifestInputFile {
                path: "src/lib.rs",
                executable: false,
                data: b"pub fn answer() -> u32 { 42 }\n",
            },
            ManifestInputFile {
                path: "Cargo.toml",
                executable: false,
                data: b"[package]\nname = \"demo\"\n",
            },
        ];
        let shard = ShardSpec {
            shard_id: "s0".into(),
            use_action_cache: true,
            ..ShardSpec::default()
        };
        let cmds = HashMap::from([(
            "s0".to_string(),
            EncryptedShardCommand {
                image: Some("rust:1.85".into()),
                command: vec!["cargo".into(), "test".into()],
                env: Vec::new(),
                ..EncryptedShardCommand::default()
            },
        )]);

        let job1 = JobSpec {
            job_id: "job-rot-1".into(),
            account_id: "acct-rot".into(),
            submitter_device_id: "sub-1".into(),
            shards: vec![shard.clone()],
            ..JobSpec::default()
        };
        let job2 = JobSpec {
            job_id: "job-rot-2".into(),
            ..job1.clone()
        };

        let (req1, _, _) = prepare_and_upload_job_v3_with_stats(
            &job1,
            &sub_keys,
            &recipients,
            &ws_files,
            &cmds,
            &aok1,
            &cas,
        )
        .await
        .expect("upload 1");
        let (req2, _, _) = prepare_and_upload_job_v3_with_stats(
            &job2,
            &sub_keys,
            &recipients,
            &ws_files,
            &cmds,
            &aok2,
            &cas,
        )
        .await
        .expect("upload 2");

        assert_ne!(
            req1.manifest.as_ref().expect("m1").root_tree.blake3_hex,
            req2.manifest.as_ref().expect("m2").root_tree.blake3_hex,
            "different AOKs must produce distinct root object_ids"
        );
        assert!(!req1.job.shards[0].action_key_hash.is_empty());
        assert_eq!(
            req1.job.shards[0].action_key_hash, req2.job.shards[0].action_key_hash,
            "M2: action_key_hash must remain identical across AOK rotation"
        );
    }

    #[tokio::test]
    async fn v3_rejects_duplicate_object_id_with_mismatched_pt_digest() {
        use compute_crypto::{TreeV3Entry, encode_v3_tree};

        let dir = std::env::temp_dir().join(format!("orbyn-v3-dup-pt-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).expect("mkdir");
        let cas = Arc::new(MemoryCas::default());
        let sub_keys = DeviceKeys::generate().expect("sub keys");
        let worker_keys = DeviceKeys::generate().expect("worker keys");
        let aok = AccountObjectKey::generate().expect("aok");
        let subkeys = aok.derive_subkeys("acct-dup").expect("subkeys");

        let child_tree = TreeObjectV3 {
            entries: Vec::new(),
            ..TreeObjectV3::default()
        };
        let child_encoded = encode_v3_tree(&child_tree).expect("enc child");
        let sealed_child = subkeys
            .seal_object("acct-dup", ObjectKind::Tree, &child_encoded)
            .expect("seal child");
        cas.put_object(
            &encode_hex32(&sealed_child.object_id),
            sealed_child.payload.to_bytes(),
        )
        .await
        .expect("put child");

        let parent_tree = TreeObjectV3 {
            entries: vec![
                TreeV3Entry {
                    name: "a".into(),
                    kind: TreeV3EntryKind::Dir,
                    executable: false,
                    size: 0,
                    pt_digest: sealed_child.pt_digest,
                    object_id: sealed_child.object_id,
                    dek: sealed_child.dek,
                    chunks: Vec::new(),
                },
                TreeV3Entry {
                    name: "b".into(),
                    kind: TreeV3EntryKind::Dir,
                    executable: false,
                    size: 0,
                    pt_digest: [0xABu8; 32],
                    object_id: sealed_child.object_id,
                    dek: sealed_child.dek,
                    chunks: Vec::new(),
                },
            ],
            ..TreeObjectV3::default()
        };
        let parent_encoded = encode_v3_tree(&parent_tree).expect("enc parent");
        let sealed_parent = subkeys
            .seal_object("acct-dup", ObjectKind::Tree, &parent_encoded)
            .expect("seal parent");
        let sealed_parent_bytes = sealed_parent.payload.to_bytes();
        cas.put_object(
            &encode_hex32(&sealed_parent.object_id),
            sealed_parent_bytes.clone(),
        )
        .await
        .expect("put parent");

        let job_key = JobKey::generate().expect("job key");
        let cmd = EncryptedShardCommand {
            image: None,
            command: vec!["true".into()],
            env: Vec::new(),
            ..EncryptedShardCommand::default()
        };
        let compressed_cmd =
            compress_chunk(&serde_json::to_vec(&cmd).expect("cmd json")).expect("zstd");
        let sealed_cmd = job_key
            .seal(
                CONTEXT_V3_SHARD_CMD_V1,
                &chunk_aad("acct-dup", "job-dup", "shard-0"),
                &compressed_cmd,
            )
            .expect("seal cmd");
        cas.put_chunk_scoped(
            "job-dup",
            &v3_shard_command_cas_key(&job_key, "shard-0"),
            sealed_cmd.to_bytes(),
        )
        .await
        .expect("put cmd");
        let root_cap = RootCap {
            root_object_id: sealed_parent.object_id,
            root_dek: sealed_parent.dek,
            root_pt_digest: sealed_parent.pt_digest,
            total_bytes: 0,
        };
        let sealed_cap =
            seal_root_cap(&job_key, "acct-dup", "job-dup", &root_cap).expect("seal cap");
        let mref = ManifestRef {
            version: MANIFEST_VERSION_V3,
            root_tree: CasDigest {
                blake3_hex: encode_hex32(&sealed_parent.object_id),
                size_bytes: sealed_parent_bytes.len() as u64,
            },
            sealed_root_cap: Some(B64.encode(sealed_cap.to_bytes())),
        };

        let cache = CasStore::open(dir.join("cas")).expect("cas");
        let policy_mgr = PolicyManager::load_or_init(
            dir.join("policy.toml"),
            &dir.join("cas").to_string_lossy(),
        )
        .expect("policy");
        let runtime = WorkerRuntime::new(
            test_identity(&worker_keys, "https://compute.orbyn.dev"),
            policy_mgr,
            cache,
            cas,
            Arc::new(StaticPeerResolver::from_public_keys([(
                "sub-1".into(),
                sub_keys.public(),
            )])),
            Arc::new(FakeRunner::new(FakeRunPlan::default())),
            WorkerConfig::default(),
            dir.join("work"),
        );

        let ws = dir.join("ws");
        std::fs::create_dir_all(&ws).expect("mkdir ws");
        let mut pins = Vec::new();
        let mut acc = MaterializeStatsAccumulator::new();
        let err = runtime
            .resolve_and_stage_v3_manifest(
                "acct-dup",
                "job-dup",
                "shard-0",
                &job_key,
                &mref,
                &ws,
                10 * 1024 * 1024,
                &mut pins,
                &mut acc,
            )
            .await
            .expect_err("duplicate object_id with conflicting pt_digest must be rejected");
        assert!(
            matches!(
                err,
                NodeError::Cas(CasIntegrityError::DigestMismatch { .. })
            ),
            "expected DigestMismatch, got {err:?}"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn v2_sparse_checkout_prunes_unrequested_subtrees_and_blobs() {
        let dir = std::env::temp_dir().join(format!("orbyn-v2-sparse-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).expect("mkdir");
        let cas = Arc::new(MemoryCas::default());
        let sub_keys = DeviceKeys::generate().expect("sub keys");
        let worker_keys = DeviceKeys::generate().expect("worker keys");
        let recipients = vec![("node-1".to_string(), worker_keys.public())];

        let mut file_storage: Vec<(String, Vec<u8>)> = Vec::new();
        for d in 0..10usize {
            for f in 0..10usize {
                let mut payload = vec![b'a' + u8::try_from(d).expect("u8"); 1024];
                payload[0] = u8::try_from(f).expect("u8");
                file_storage.push((format!("pkg-{d:02}/file-{f:02}.txt"), payload));
            }
        }
        file_storage.push((
            "pkg-03-extra/decoy.txt".into(),
            b"must-not-match-prefix-without-slash".to_vec(),
        ));
        let inputs: Vec<ManifestInputFile<'_>> = file_storage
            .iter()
            .map(|(p, data)| ManifestInputFile {
                path: p,
                executable: false,
                data,
            })
            .collect();
        let sparse_shard = ShardSpec {
            shard_id: "s-sparse".into(),
            shard_index: 0,
            ..ShardSpec::default()
        };
        let full_shard = ShardSpec {
            shard_id: "s-full".into(),
            shard_index: 1,
            ..ShardSpec::default()
        };
        let job = JobSpec {
            job_id: "job-v2-sparse".into(),
            account_id: "acct-sparse".into(),
            submitter_device_id: "sub-1".into(),
            shards: vec![sparse_shard, full_shard],
            ..JobSpec::default()
        };
        let cmds = HashMap::from([
            (
                "s-sparse".to_string(),
                EncryptedShardCommand {
                    image: Some("alpine:3.20".into()),
                    command: vec!["echo".into(), "sparse-v2".into()],
                    env: Vec::new(),
                    sparse_paths: vec!["pkg-03".into()],
                    ..EncryptedShardCommand::default()
                },
            ),
            (
                "s-full".to_string(),
                EncryptedShardCommand {
                    image: Some("alpine:3.20".into()),
                    command: vec!["echo".into(), "full-v2".into()],
                    env: Vec::new(),
                    ..EncryptedShardCommand::default()
                },
            ),
        ]);

        let (req, job_key, _sub_stats) = prepare_and_upload_job_with_stats(
            &job,
            &sub_keys,
            &recipients,
            &inputs,
            &cmds,
            cas.as_ref(),
        )
        .await
        .expect("upload v2");
        let req_json = serde_json::to_string(&req).expect("serialize submit req");
        assert!(
            !req_json.contains("pkg-03"),
            "sparse_paths must remain E2E-encrypted, never plaintext on SubmitJobRequest: {req_json}"
        );
        let mref = req.manifest.as_ref().expect("v2 manifest");

        // 1. Sparse shard resolves `.orbyn/shards/s-sparse.json` first, then fetches ONLY
        //    root + .orbyn + .orbyn/shards + pkg-03 (0 trees from the other 9 pkgs or pkg-03-extra)
        //    and fetches ONLY 10 pkg-03 blobs + its own shard command (<= 10% of workspace blobs).
        let w_sparse = dir.join("worker-sparse");
        let cache_sparse = CasStore::open(w_sparse.join("cas")).expect("cas sparse");
        let mut pol_s = crate::policy::default_policy(w_sparse.to_string_lossy().into_owned());
        pol_s.role = DeviceRole::Node;
        pol_s.sharing_enabled = true;
        pol_s.ceiling.max_storage_bytes = 100 * 1024 * 1024;
        let policy_s =
            PolicyManager::from_policy(w_sparse.join("policy.toml"), pol_s).expect("policy");
        let rt_sparse = WorkerRuntime::new(
            test_identity(&worker_keys, "https://compute.orbyn.dev"),
            policy_s,
            cache_sparse,
            cas.clone(),
            Arc::new(StaticPeerResolver::from_public_keys([(
                "sub-1".to_string(),
                sub_keys.public(),
            )])),
            Arc::new(FakeRunner::new(FakeRunPlan::default())),
            WorkerConfig::default(),
            w_sparse.join("work"),
        );

        let ws_sparse = dir.join("ws-sparse");
        std::fs::create_dir_all(&ws_sparse).expect("mkdir ws sparse");
        let mut pins_s = Vec::new();
        let mut acc_s = MaterializeStatsAccumulator::new();
        let cmd_s = rt_sparse
            .resolve_and_stage_v2_manifest(
                &req.job.account_id,
                &req.job.job_id,
                "s-sparse",
                &job_key,
                &mref.root_tree,
                &ws_sparse,
                100 * 1024 * 1024,
                &mut pins_s,
                &mut acc_s,
            )
            .await
            .expect("sparse stage v2");
        assert_eq!(cmd_s.command, vec!["echo", "sparse-v2"]);
        let mat_s = acc_s.finish();
        // Trees: root + pkg-03 + .orbyn + .orbyn/shards = 4 (0 from the other 10 dirs).
        assert_eq!(mat_s.trees_hub_fetched, 4);
        // Chunks: 10 files in pkg-03 + 1 own shard command = 11 (<= 11% of 101 workspace files).
        assert_eq!(mat_s.chunks_hub_fetched, 11);

        for f in 0..10usize {
            assert!(ws_sparse.join(format!("pkg-03/file-{f:02}.txt")).exists());
        }
        for d in 0..10usize {
            if d != 3 {
                assert!(
                    !ws_sparse.join(format!("pkg-{d:02}")).exists(),
                    "unrequested directory pkg-{d:02} must not be materialized"
                );
            }
        }
        assert!(!ws_sparse.join("pkg-03-extra").exists());
        assert!(!ws_sparse.join(".orbyn").exists());

        // 2. Empty sparse_paths on fresh worker fetches and materializes 100% identically to before.
        let w_full = dir.join("worker-full");
        let cache_full = CasStore::open(w_full.join("cas")).expect("cas full");
        let mut pol_f = crate::policy::default_policy(w_full.to_string_lossy().into_owned());
        pol_f.role = DeviceRole::Node;
        pol_f.sharing_enabled = true;
        pol_f.ceiling.max_storage_bytes = 100 * 1024 * 1024;
        let policy_f =
            PolicyManager::from_policy(w_full.join("policy.toml"), pol_f).expect("policy");
        let rt_full = WorkerRuntime::new(
            test_identity(&worker_keys, "https://compute.orbyn.dev"),
            policy_f,
            cache_full,
            cas,
            Arc::new(StaticPeerResolver::from_public_keys([(
                "sub-1".to_string(),
                sub_keys.public(),
            )])),
            Arc::new(FakeRunner::new(FakeRunPlan::default())),
            WorkerConfig::default(),
            w_full.join("work"),
        );

        let ws_full = dir.join("ws-full");
        std::fs::create_dir_all(&ws_full).expect("mkdir ws full");
        let mut pins_f = Vec::new();
        let mut acc_f = MaterializeStatsAccumulator::new();
        let cmd_f = rt_full
            .resolve_and_stage_v2_manifest(
                &req.job.account_id,
                &req.job.job_id,
                "s-full",
                &job_key,
                &mref.root_tree,
                &ws_full,
                100 * 1024 * 1024,
                &mut pins_f,
                &mut acc_f,
            )
            .await
            .expect("full stage v2");
        assert_eq!(cmd_f.command, vec!["echo", "full-v2"]);
        let mat_f = acc_f.finish();
        assert_eq!(mat_f.trees_hub_fetched, 14);
        assert_eq!(mat_f.chunks_hub_fetched, 102);
        assert!(mat_s.bytes_fetched_hub * 5 < mat_f.bytes_fetched_hub);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn v3_sparse_checkout_with_inline_shards_prunes_unrequested_subtrees_and_blobs() {
        use compute_crypto::build_v3_tree_hierarchy_with_workspace_root_and_fanout;

        let dir = std::env::temp_dir().join(format!("orbyn-v3-sparse-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).expect("mkdir");
        let cas = Arc::new(MemoryCas::default());
        let sub_keys = DeviceKeys::generate().expect("sub keys");
        let worker_keys = DeviceKeys::generate().expect("worker keys");
        let aok = AccountObjectKey::generate().expect("aok");
        let subkeys = aok.derive_subkeys("acct-v3-sp").expect("subkeys");

        let mut file_storage: Vec<(String, Vec<u8>)> = Vec::new();
        for d in 0..10usize {
            for f in 0..10usize {
                let mut payload = vec![b'k' + u8::try_from(d).expect("u8"); 1024];
                payload[0] = u8::try_from(f).expect("u8");
                file_storage.push((format!("pkg-{d:02}/file-{f:02}.txt"), payload));
            }
        }
        let inputs: Vec<ManifestInputFile<'_>> = file_storage
            .iter()
            .map(|(p, data)| ManifestInputFile {
                path: p,
                executable: false,
                data,
            })
            .collect();

        // Force fanout = 4 so root (with 10 pkg-* directories) splits across InlineShard trees!
        let (built, _) = build_v3_tree_hierarchy_with_workspace_root_and_fanout(
            "acct-v3-sp",
            &subkeys,
            &inputs,
            &[],
            false,
            MAX_CHUNK_BYTES,
            4,
        )
        .expect("build split v3 tree");
        for chunk in &built.chunks {
            cas.put_object(&encode_hex32(&chunk.object_id), chunk.payload.to_bytes())
                .await
                .expect("put v3 chunk");
        }
        for tree in &built.trees {
            cas.put_object(&encode_hex32(&tree.object_id), tree.payload.to_bytes())
                .await
                .expect("put v3 tree");
        }

        let job_key = JobKey::generate().expect("job key");
        for (shard_id, cmd) in [
            (
                "s0",
                EncryptedShardCommand {
                    image: Some("alpine:3.20".into()),
                    command: vec!["echo".into(), "sparse-v3".into()],
                    env: Vec::new(),
                    sparse_paths: vec!["pkg-03".into()],
                    ..EncryptedShardCommand::default()
                },
            ),
            (
                "s-full",
                EncryptedShardCommand {
                    image: Some("alpine:3.20".into()),
                    command: vec!["echo".into(), "full-v3".into()],
                    env: Vec::new(),
                    ..EncryptedShardCommand::default()
                },
            ),
        ] {
            let compressed_cmd =
                compress_chunk(&serde_json::to_vec(&cmd).expect("json")).expect("zstd");
            let sealed_cmd = job_key
                .seal(
                    CONTEXT_V3_SHARD_CMD_V1,
                    &chunk_aad("acct-v3-sp", "job-v3-sp", shard_id),
                    &compressed_cmd,
                )
                .expect("seal cmd");
            cas.put_chunk_scoped(
                "job-v3-sp",
                &v3_shard_command_cas_key(&job_key, shard_id),
                sealed_cmd.to_bytes(),
            )
            .await
            .expect("put cmd");
        }

        let sealed_cap =
            seal_root_cap(&job_key, "acct-v3-sp", "job-v3-sp", &built.root_cap).expect("seal cap");
        let mref = ManifestRef {
            version: MANIFEST_VERSION_V3,
            root_tree: CasDigest {
                blake3_hex: encode_hex32(&built.root_cap.root_object_id),
                size_bytes: built.root_sealed_bytes as u64,
            },
            sealed_root_cap: Some(B64.encode(sealed_cap.to_bytes())),
        };
        assert!(
            !serde_json::to_string(&mref)
                .expect("mref json")
                .contains("pkg-03")
        );

        // 1. Sparse shard reads EncryptedShardCommand first, then descends InlineShards + pkg-03 +
        //    pkg-03's InlineShards, fetching 0 trees and 0 blobs from the other 9 directories.
        let w_sparse = dir.join("worker-sparse");
        let cache_sparse = CasStore::open(w_sparse.join("cas")).expect("cas sparse");
        let mut pol_s = crate::policy::default_policy(w_sparse.to_string_lossy().into_owned());
        pol_s.role = DeviceRole::Node;
        pol_s.sharing_enabled = true;
        pol_s.ceiling.max_storage_bytes = 100 * 1024 * 1024;
        let policy_s =
            PolicyManager::from_policy(w_sparse.join("policy.toml"), pol_s).expect("policy");
        let rt_sparse = WorkerRuntime::new(
            test_identity(&worker_keys, "https://compute.orbyn.dev"),
            policy_s,
            cache_sparse,
            cas.clone(),
            Arc::new(StaticPeerResolver::from_public_keys([(
                "sub-1".to_string(),
                sub_keys.public(),
            )])),
            Arc::new(FakeRunner::new(FakeRunPlan::default())),
            WorkerConfig::default(),
            w_sparse.join("work"),
        );

        let ws_sparse = dir.join("ws-sparse");
        std::fs::create_dir_all(&ws_sparse).expect("mkdir ws sparse");
        let mut pins_s = Vec::new();
        let mut acc_s = MaterializeStatsAccumulator::new();
        let cmd_s = rt_sparse
            .resolve_and_stage_v3_manifest(
                "acct-v3-sp",
                "job-v3-sp",
                "s0",
                &job_key,
                &mref,
                &ws_sparse,
                100 * 1024 * 1024,
                &mut pins_s,
                &mut acc_s,
            )
            .await
            .expect("v3 sparse stage");
        assert_eq!(cmd_s.command, vec!["echo", "sparse-v3"]);
        let mat_s = acc_s.finish();

        // 2. Full checkout on a fresh worker fetches all trees and all 100 chunks.
        let w_full = dir.join("worker-full");
        let cache_full = CasStore::open(w_full.join("cas")).expect("cas full");
        let mut pol_f = crate::policy::default_policy(w_full.to_string_lossy().into_owned());
        pol_f.role = DeviceRole::Node;
        pol_f.sharing_enabled = true;
        pol_f.ceiling.max_storage_bytes = 100 * 1024 * 1024;
        let policy_f =
            PolicyManager::from_policy(w_full.join("policy.toml"), pol_f).expect("policy");
        let rt_full = WorkerRuntime::new(
            test_identity(&worker_keys, "https://compute.orbyn.dev"),
            policy_f,
            cache_full,
            cas,
            Arc::new(StaticPeerResolver::from_public_keys([(
                "sub-1".to_string(),
                sub_keys.public(),
            )])),
            Arc::new(FakeRunner::new(FakeRunPlan::default())),
            WorkerConfig::default(),
            w_full.join("work"),
        );
        let ws_full = dir.join("ws-full");
        std::fs::create_dir_all(&ws_full).expect("mkdir ws full");
        let mut pins_f = Vec::new();
        let mut acc_f = MaterializeStatsAccumulator::new();
        let cmd_f = rt_full
            .resolve_and_stage_v3_manifest(
                "acct-v3-sp",
                "job-v3-sp",
                "s-full",
                &job_key,
                &mref,
                &ws_full,
                100 * 1024 * 1024,
                &mut pins_f,
                &mut acc_f,
            )
            .await
            .expect("v3 full stage");
        assert_eq!(cmd_f.command, vec!["echo", "full-v3"]);
        let mat_f = acc_f.finish();

        // Sparse fetches 10 chunks (10% of 100 workspace files) and 8 trees (root + 3 InlineShards +
        // pkg-03 + 3 InlineShards) vs 44 full trees, skipping all 9 other dirs' subtrees and blobs.
        assert_eq!(mat_s.trees_hub_fetched, 8);
        assert_eq!(mat_f.trees_hub_fetched, 44);
        assert_eq!(mat_s.chunks_hub_fetched, 10);
        assert_eq!(mat_f.chunks_hub_fetched, 100);
        assert!(mat_s.bytes_fetched_hub * 5 < mat_f.bytes_fetched_hub);

        for f in 0..10usize {
            assert!(ws_sparse.join(format!("pkg-03/file-{f:02}.txt")).exists());
            for d in 0..10usize {
                assert!(ws_full.join(format!("pkg-{d:02}/file-{f:02}.txt")).exists());
            }
        }
        for d in 0..10usize {
            if d != 3 {
                assert!(
                    !ws_sparse.join(format!("pkg-{d:02}")).exists(),
                    "unrequested directory pkg-{d:02} must not be materialized"
                );
            }
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn encrypted_shard_command_sparse_paths_serde_backward_compat() {
        let legacy_json = r#"{"image":"alpine:3.20","command":["echo","ok"],"env":[]}"#;
        let legacy: EncryptedShardCommand =
            serde_json::from_str(legacy_json).expect("legacy json deserializes");
        assert!(legacy.sparse_paths.is_empty());

        let reserialized = serde_json::to_string(&legacy).expect("serialize empty sparse");
        assert!(
            !reserialized.contains("sparse_paths"),
            "empty sparse_paths must omit field on wire: {reserialized}"
        );

        let with_sparse = EncryptedShardCommand {
            image: None,
            command: vec!["cargo".into(), "test".into()],
            env: Vec::new(),
            sparse_paths: vec!["crates/a".into(), "Cargo.toml".into()],
            ..EncryptedShardCommand::default()
        };
        let encoded = serde_json::to_string(&with_sparse).expect("serialize sparse");
        let decoded: EncryptedShardCommand =
            serde_json::from_str(&encoded).expect("round-trip sparse");
        assert_eq!(decoded, with_sparse);
    }

    #[tokio::test]
    async fn v1_inline_manifest_sparse_checkout_and_segment_boundary_isolation() {
        let dir = std::env::temp_dir().join(format!("orbyn-v1-sparse-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).expect("mkdir");
        let cas = Arc::new(MemoryCas::default());
        let sub_keys = DeviceKeys::generate().expect("sub keys");
        let worker_keys = DeviceKeys::generate().expect("worker keys");
        let recipients = vec![("node-1".to_string(), worker_keys.public())];

        let inputs = [
            ManifestInputFile {
                path: "pkg-03/keep.txt",
                executable: false,
                data: b"keep-me",
            },
            ManifestInputFile {
                path: "pkg-03-extra/decoy.txt",
                executable: false,
                data: b"decoy-segment-boundary",
            },
            ManifestInputFile {
                path: "pkg-01/other.txt",
                executable: false,
                data: b"other-package",
            },
        ];
        let job = JobSpec {
            job_id: "job-v1-sparse".into(),
            account_id: "acct-v1-sp".into(),
            submitter_device_id: "sub-1".into(),
            shards: vec![ShardSpec {
                shard_id: "s0".into(),
                ..ShardSpec::default()
            }],
            ..JobSpec::default()
        };
        let cmds = HashMap::from([(
            "s0".to_string(),
            EncryptedShardCommand {
                image: None,
                command: vec!["echo".into(), "v1".into()],
                env: Vec::new(),
                sparse_paths: vec!["./pkg-03/".into()],
                ..EncryptedShardCommand::default()
            },
        )]);

        let (req, job_key, manifest, _stats) = prepare_and_upload_job_v1_with_key_and_stats(
            &job,
            &sub_keys,
            &recipients,
            &inputs,
            &cmds,
            cas.as_ref(),
            None,
        )
        .await
        .expect("upload v1");
        let req_json = serde_json::to_string(&req).expect("req json");
        assert!(
            !req_json.contains("pkg-03"),
            "sparse_paths must remain E2E encrypted on v1 SubmitJobRequest: {req_json}"
        );

        let w_dir = dir.join("worker");
        let cache = CasStore::open(w_dir.join("cas")).expect("cas");
        let mut pol = crate::policy::default_policy(w_dir.to_string_lossy().into_owned());
        pol.role = DeviceRole::Node;
        pol.ceiling.max_storage_bytes = 100 * 1024 * 1024;
        let policy = PolicyManager::from_policy(w_dir.join("policy.toml"), pol).expect("policy");
        let rt = WorkerRuntime::new(
            test_identity(&worker_keys, "https://compute.orbyn.dev"),
            policy,
            cache,
            cas,
            Arc::new(StaticPeerResolver::from_public_keys([(
                "sub-1".to_string(),
                sub_keys.public(),
            )])),
            Arc::new(FakeRunner::new(FakeRunPlan::default())),
            WorkerConfig::default(),
            w_dir.join("work"),
        );

        let ws = dir.join("ws");
        std::fs::create_dir_all(&ws).expect("mkdir ws");
        let cmd_path = shard_command_manifest_path("s0");
        let mut pins = Vec::new();
        let mut acc = MaterializeStatsAccumulator::new();
        let opened = rt
            .materialize_manifest_entries_sparse(
                &job.account_id,
                &job.job_id,
                &job_key,
                &manifest,
                &ws,
                100 * 1024 * 1024,
                &mut pins,
                Some(&cmd_path),
                None,
                &mut acc,
            )
            .await
            .expect("stage v1 sparse")
            .expect("cmd present");
        assert_eq!(opened.sparse_paths, vec!["pkg-03".to_string()]);
        let stats = acc.finish();
        // Only s0.json + pkg-03/keep.txt chunks fetched (never pkg-03-extra or pkg-01).
        assert_eq!(stats.chunks_hub_fetched, 2);
        assert!(ws.join("pkg-03/keep.txt").exists());
        assert!(!ws.join("pkg-03-extra").exists());
        assert!(!ws.join("pkg-01").exists());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn prepare_and_upload_job_rejects_invalid_sparse_paths() {
        let cas = MemoryCas::default();
        let sub_keys = DeviceKeys::generate().expect("sub keys");
        let worker_keys = DeviceKeys::generate().expect("worker keys");
        let recipients = vec![("node-1".to_string(), worker_keys.public())];
        let aok = AccountObjectKey::generate().expect("aok");
        let files = [ManifestInputFile {
            path: "a.txt",
            executable: false,
            data: b"ok",
        }];
        let job = JobSpec {
            job_id: "job-bad-sparse".into(),
            account_id: "acct-bad".into(),
            submitter_device_id: "sub-1".into(),
            shards: vec![ShardSpec {
                shard_id: "s0".into(),
                ..ShardSpec::default()
            }],
            ..JobSpec::default()
        };
        let cmds = HashMap::from([(
            "s0".to_string(),
            EncryptedShardCommand {
                image: None,
                command: vec!["true".into()],
                env: Vec::new(),
                sparse_paths: vec!["../escape".into()],
                ..EncryptedShardCommand::default()
            },
        )]);

        let err_v1 = prepare_and_upload_job_v1_with_key_and_stats(
            &job,
            &sub_keys,
            &recipients,
            &files,
            &cmds,
            &cas,
            None,
        )
        .await
        .expect_err("v1 rejects invalid sparse path");
        assert!(matches!(err_v1, NodeError::InvalidInput(_)));

        let err_v2 =
            prepare_and_upload_job_with_stats(&job, &sub_keys, &recipients, &files, &cmds, &cas)
                .await
                .expect_err("v2 rejects invalid sparse path");
        assert!(matches!(err_v2, NodeError::InvalidInput(_)));

        let err_v3 = prepare_and_upload_job_v3_with_stats(
            &job,
            &sub_keys,
            &recipients,
            &files,
            &cmds,
            &aok,
            &cas,
        )
        .await
        .expect_err("v3 rejects invalid sparse path");
        assert!(matches!(err_v3, NodeError::InvalidInput(_)));
    }

    #[tokio::test]
    async fn v2_and_v3_sparse_bfs_rejects_20_level_diamond_dag_without_oom() {
        use compute_crypto::{
            CasIntegrityError, ObjectKind, TreeObjectV3, TreeV3Entry, TreeV3EntryKind,
            encode_v3_tree,
        };

        let dir = std::env::temp_dir().join(format!("orbyn-diamond-bfs-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).expect("mkdir");
        let cas = Arc::new(MemoryCas::default());
        let sub_keys = DeviceKeys::generate().expect("sub keys");
        let worker_keys = DeviceKeys::generate().expect("worker keys");
        let job_key = JobKey::generate().expect("job key");

        // Build a 20-level diamond DAG (21 unique nodes, 2^20 = 1,048,576 expanded paths).
        let mut child_digest: Option<CasDigest> = None;
        for level in (0..=20).rev() {
            let entries = match child_digest.clone() {
                None => Vec::new(),
                Some(d) => vec![
                    compute_contracts::TreeEntry {
                        name: "a".into(),
                        kind: compute_contracts::TreeEntryKind::Dir,
                        executable: false,
                        size: 0,
                        file_blake3_hex: None,
                        tree: Some(d.clone()),
                        chunks: Vec::new(),
                    },
                    compute_contracts::TreeEntry {
                        name: "b".into(),
                        kind: compute_contracts::TreeEntryKind::Dir,
                        executable: false,
                        size: 0,
                        file_blake3_hex: None,
                        tree: Some(d),
                        chunks: Vec::new(),
                    },
                ],
            };
            let tree = compute_contracts::TreeObject {
                schema_version: MANIFEST_VERSION_V2,
                entries,
            };
            let (digest, sealed) = job_key
                .seal_tree("acct-diamond", "job-diamond-v2", &tree)
                .expect("seal v2 tree");
            cas.put_chunk_scoped("job-diamond-v2", &digest.blake3_hex, sealed.to_bytes())
                .await
                .expect("put v2 tree");
            if level == 0 {
                child_digest = Some(digest);
                break;
            }
            child_digest = Some(digest);
        }
        let v2_root = child_digest.expect("v2 root");

        // Also build a 20-level v3 diamond DAG.
        struct V3NodeRef {
            pt: [u8; 32],
            oid: [u8; 32],
            dek: [u8; 32],
            len: usize,
        }
        let aok = AccountObjectKey::generate().expect("aok");
        let subkeys = aok.derive_subkeys("acct-diamond").expect("subkeys");
        let mut child_v3: Option<V3NodeRef> = None;
        for _ in (0..=20).rev() {
            let entries = match &child_v3 {
                None => Vec::new(),
                Some(child) => vec![
                    TreeV3Entry {
                        name: "a".into(),
                        kind: TreeV3EntryKind::Dir,
                        executable: false,
                        size: 0,
                        pt_digest: child.pt,
                        object_id: child.oid,
                        dek: child.dek,
                        chunks: Vec::new(),
                    },
                    TreeV3Entry {
                        name: "b".into(),
                        kind: TreeV3EntryKind::Dir,
                        executable: false,
                        size: 0,
                        pt_digest: child.pt,
                        object_id: child.oid,
                        dek: child.dek,
                        chunks: Vec::new(),
                    },
                ],
            };
            let tree = TreeObjectV3 {
                version: u8::try_from(MANIFEST_VERSION_V3).expect("v3 u8"),
                entries,
            };
            let encoded = encode_v3_tree(&tree).expect("encode v3 tree");
            let sealed = subkeys
                .seal_object("acct-diamond", ObjectKind::Tree, &encoded)
                .expect("seal v3 tree");
            let sealed_len = sealed.payload.to_bytes().len();
            cas.put_object(&encode_hex32(&sealed.object_id), sealed.payload.to_bytes())
                .await
                .expect("put v3 tree");
            child_v3 = Some(V3NodeRef {
                pt: sealed.pt_digest,
                oid: sealed.object_id,
                dek: sealed.dek,
                len: sealed_len,
            });
        }
        let v3_root = child_v3.expect("v3 root");
        let root_cap = RootCap {
            root_object_id: v3_root.oid,
            root_dek: v3_root.dek,
            root_pt_digest: v3_root.pt,
            total_bytes: 0,
        };
        let sealed_cap =
            seal_root_cap(&job_key, "acct-diamond", "job-diamond-v3", &root_cap).expect("cap");
        let v3_mref = ManifestRef {
            version: MANIFEST_VERSION_V3,
            root_tree: CasDigest {
                blake3_hex: encode_hex32(&v3_root.oid),
                size_bytes: v3_root.len as u64,
            },
            sealed_root_cap: Some(B64.encode(sealed_cap.to_bytes())),
        };

        for (label, sparse) in [("empty", Vec::new()), ("non_empty", vec!["a".to_string()])] {
            let w_dir = dir.join(format!("worker-{label}"));
            let cache = CasStore::open(w_dir.join("cas")).expect("cas");
            let mut pol = crate::policy::default_policy(w_dir.to_string_lossy().into_owned());
            pol.role = DeviceRole::Node;
            pol.ceiling.max_storage_bytes = 100 * 1024 * 1024;
            let policy =
                PolicyManager::from_policy(w_dir.join("policy.toml"), pol).expect("policy");
            let rt = WorkerRuntime::new(
                test_identity(&worker_keys, "https://compute.orbyn.dev"),
                policy,
                cache,
                cas.clone(),
                Arc::new(StaticPeerResolver::from_public_keys([(
                    "sub-1".to_string(),
                    sub_keys.public(),
                )])),
                Arc::new(FakeRunner::new(FakeRunPlan::default())),
                WorkerConfig::default(),
                w_dir.join("work"),
            );

            let mut pins = Vec::new();
            let mut acc = MaterializeStatsAccumulator::new();
            let err_v2 = rt
                .resolve_v2_tree_manifest_sparse(
                    "acct-diamond",
                    "job-diamond-v2",
                    &job_key,
                    &v2_root,
                    100 * 1024 * 1024,
                    None,
                    &sparse,
                    &mut pins,
                    &mut acc,
                )
                .await
                .expect_err("v2 diamond rejected");
            assert!(
                matches!(
                    err_v2,
                    NodeError::Cas(CasIntegrityError::TreeLimitExceeded {
                        limit_name: "max tree visits",
                        ..
                    })
                ),
                "unexpected v2 {label} diamond error: {err_v2:?}"
            );

            let ws = dir.join(format!("ws-v3-{label}"));
            std::fs::create_dir_all(&ws).expect("mkdir ws");
            let mut pins3 = Vec::new();
            let mut acc3 = MaterializeStatsAccumulator::new();
            let err_v3 = rt
                .resolve_and_stage_v3_manifest_sparse(
                    "acct-diamond",
                    "job-diamond-v3",
                    "s0",
                    &job_key,
                    &v3_mref,
                    &ws,
                    100 * 1024 * 1024,
                    &sparse,
                    &mut pins3,
                    &mut acc3,
                )
                .await
                .expect_err("v3 diamond rejected");
            assert!(
                matches!(
                    err_v3,
                    NodeError::Cas(CasIntegrityError::TreeLimitExceeded {
                        limit_name: "max tree visits",
                        ..
                    })
                ),
                "unexpected v3 {label} diamond error: {err_v3:?}"
            );
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn execute_leased_shard_prepares_warm_caches_outside_workspace_and_keeps_hub_blind() {
        use compute_contracts::{CacheEcosystem, CacheMountPolicy};
        use compute_core::cache_policy::build_cache_policy;

        let dir = std::env::temp_dir().join(format!("orbyn-worker-warm-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).expect("mkdir");
        let cas = Arc::new(MemoryCas::default());
        let sub_keys = DeviceKeys::generate().expect("sub keys");
        let worker_keys = DeviceKeys::generate().expect("worker keys");
        let recipients = vec![("node-1".to_string(), worker_keys.public())];

        let cache_policy = build_cache_policy(
            &[CacheEcosystem::Rust],
            Some("orbyn-demo"),
            Some("rustc-1.86"),
            false,
            None,
        )
        .expect("cache policy");

        let job = JobSpec {
            job_id: "job-warm-e2e".into(),
            account_id: "acct-warm".into(),
            submitter_device_id: "sub-1".into(),
            shards: vec![ShardSpec {
                shard_id: "s0".into(),
                ..ShardSpec::default()
            }],
            ..JobSpec::default()
        };
        let cmds = HashMap::from([(
            "s0".to_string(),
            EncryptedShardCommand {
                image: Some("rust:1.86-slim".into()),
                command: vec!["cargo".into(), "test".into()],
                env: Vec::new(),
                sparse_paths: Vec::new(),
                cache_policy: Some(cache_policy.clone()),
            },
        )]);

        let roundtrip: EncryptedShardCommand =
            serde_json::from_str(&serde_json::to_string(&cmds["s0"]).expect("ser")).expect("de");
        assert_eq!(roundtrip.cache_policy.as_ref(), Some(&cache_policy));

        let files = [ManifestInputFile {
            path: "src/lib.rs",
            executable: false,
            data: b"pub fn ok() {}",
        }];
        let (submit_req, job_key, _manifest, _stats) =
            prepare_and_upload_job_v1_with_key_and_stats(
                &job,
                &sub_keys,
                &recipients,
                &files,
                &cmds,
                cas.as_ref(),
                None,
            )
            .await
            .expect("upload v1");

        // Hub payload remains completely blind to cache_policy scope_key/toolchain/mounts.
        let wire_json = serde_json::to_string(&submit_req).expect("wire json");
        assert!(!wire_json.contains("orbyn-demo"));
        assert!(!wire_json.contains("CARGO_TARGET_DIR"));

        struct WarmCacheVerifyingRunner {
            observed_mounts: Arc<Mutex<Vec<WarmCacheMount>>>,
        }
        impl SandboxRunner for WarmCacheVerifyingRunner {
            fn run_shard<'a>(
                &'a self,
                req: RunJobRequest,
                _log_tx: mpsc::Sender<crate::runner::LogChunk>,
                _cancel: watch::Receiver<bool>,
            ) -> crate::runner::RunFuture<'a> {
                Box::pin(async move {
                    if let Ok(mut guard) = self.observed_mounts.lock() {
                        *guard = req.cache_mounts.clone();
                    }
                    // Write a file into the warm cache mount (outside workspace_dir) and an artifact inside workspace_dir.
                    if let Some(m) = req.cache_mounts.first() {
                        std::fs::write(m.host_dir.join("cached.rlib"), b"warm-bytes")
                            .expect("write warm cache");
                    }
                    std::fs::write(req.workspace_dir.join("result.txt"), b"artifact-ok")
                        .expect("write artifact");
                    Ok(RunOutcome::Completed { exit_code: 0 })
                })
            }
        }

        let w_dir = dir.join("worker");
        let cache = CasStore::open(&w_dir).expect("cas");
        let mut pol = crate::policy::default_policy(w_dir.to_string_lossy().into_owned());
        pol.role = DeviceRole::Node;
        pol.ceiling.max_storage_bytes = 100 * 1024 * 1024;
        let policy = PolicyManager::from_policy(w_dir.join("policy.toml"), pol).expect("policy");
        let observed = Arc::new(Mutex::new(Vec::new()));
        let runner = Arc::new(WarmCacheVerifyingRunner {
            observed_mounts: Arc::clone(&observed),
        });
        let rt = WorkerRuntime::new(
            test_identity(&worker_keys, "https://compute.orbyn.dev"),
            policy,
            cache.clone(),
            cas.clone(),
            Arc::new(StaticPeerResolver::from_public_keys([(
                "sub-1".to_string(),
                sub_keys.public(),
            )])),
            runner,
            WorkerConfig::default(),
            w_dir.join("work"),
        );

        let wrapped = submit_req
            .wrapped_keys
            .iter()
            .find(|w| w.device_id == "node-1")
            .expect("wrapped key")
            .clone();
        let lease = LeaseGrant {
            lease_id: 1,
            job_id: job.job_id.clone(),
            shard_id: "s0".into(),
            device_id: "node-1".into(),
            attempt: 1,
            ttl_secs: 60,
            issued_at_unix_ms: 0,
            expires_at_unix_ms: 60_000,
        };
        let (_cancel_tx, cancel_rx) = watch::channel(false);
        // Force mount preparation to fail after the inputs have been staged.
        let warm_root = cache.warm_cache().root_dir().to_path_buf();
        let saved_root = w_dir.join("saved-warm-root");
        std::fs::rename(&warm_root, &saved_root).expect("move test root");
        std::fs::write(&warm_root, b"blocked").expect("block test root");
        let mut timings = compute_contracts::WorkerTimings::default();
        let blocked = rt
            .execute_leased_shard(
                &mut timings,
                &lease,
                &submit_req.job,
                &submit_req.job.shards[0],
                &wrapped,
                &submit_req.sealed_manifest,
                submit_req.manifest.as_ref(),
                &[],
                cancel_rx.clone(),
            )
            .await;
        assert!(
            matches!(blocked, Err(NodeError::InvalidInput(ref msg)) if msg.contains("warm cache root"))
        );
        assert!(timings.execution_ms.is_none());
        assert!(observed.lock().expect("runner").is_empty());
        let phases: Vec<_> = std::iter::from_fn(|| rt.outgoing.pop_front())
            .filter_map(|msg| match msg {
                NodeClientMessage::ShardProgress { state, .. } => Some(state),
                _ => None,
            })
            .collect();
        assert_eq!(phases, [ShardState::Staging]);
        assert!(!w_dir.join("work/job-warm-e2e-s0-1").exists());
        std::fs::remove_file(&warm_root).expect("unblock test root");
        std::fs::rename(&saved_root, &warm_root).expect("restore test root");
        let outcome = rt
            .execute_leased_shard(
                &mut Default::default(),
                &lease,
                &submit_req.job,
                &submit_req.job.shards[0],
                &wrapped,
                &submit_req.sealed_manifest,
                submit_req.manifest.as_ref(),
                &[],
                cancel_rx,
            )
            .await
            .expect("execute shard");

        let out_digest = match outcome {
            LeaseExecutionOutcome::Completed(Some(d)) => d,
            _ => panic!("expected Completed(Some(_))"),
        };

        // Warm cache lease was released after completion & artifact upload; warm bytes persisted outside workspace.
        let stats = cache.warm_cache().stats().expect("warm stats");
        assert_eq!(stats.pinned_count, 0);
        assert_eq!(stats.entry_count, 3);
        assert_eq!(stats.total_bytes, 10);

        let mounts = observed.lock().expect("observed").clone();
        assert_eq!(mounts.len(), 3);
        assert!(mounts[0].host_dir.join("cached.rlib").exists());
        assert!(
            mounts[0]
                .host_dir
                .starts_with(cache.warm_cache().root_dir())
        );

        // Verify uploaded output manifest contains only `result.txt`, never `cached.rlib`.
        let sealed_out_bytes = cas
            .get_chunk_scoped(&job.job_id, &out_digest.blake3_hex)
            .await
            .expect("fetch out manifest");
        let sealed_out = SealedPayload::from_bytes(&sealed_out_bytes).expect("sealed out");
        let out_manifest = job_key
            .open_manifest(
                &job.account_id,
                &job.job_id,
                &out_digest.blake3_hex,
                &sealed_out,
            )
            .expect("open out manifest");
        assert!(out_manifest.entries.iter().any(|e| e.path == "result.txt"));
        assert!(
            !out_manifest
                .entries
                .iter()
                .any(|e| e.path.contains("cached.rlib"))
        );

        let disabled = CacheMountPolicy {
            enabled: false,
            ..cache_policy
        };
        assert!(!disabled.enabled);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
