//! Shared authenticated client workflows for submitting encrypted jobs, inspecting
//! decrypted artifacts, and managing local job-key persistence across CLI and Desktop.

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::io::Read as _;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use compute_contracts::{
    CacheEcosystem, CacheMountPolicy, DeviceRole, FailurePolicy, JobKind, JobPriority, JobSpec,
    JobStatusResponse, LocalIpcRequest, LocalIpcResponse, RetryPolicy, SandboxKind,
    ShardConstraints, ShardEdge, ShardSpec, ShardState, SubmitJobResponse, SubmitSyncStats,
    SyncStats,
};
use compute_core::cache_policy::{
    build_cache_policy, detect_cache_ecosystems_from_command, detect_cache_ecosystems_from_files,
    normalize_scope_key,
};
use compute_core::derived::ShardDurationHistory;
use compute_core::sparse::normalize_sparse_paths;
use compute_core::workflows::{
    CargoDiscovery, JsPackageManager, PythonRunner, ShardedTestPlan, TestDiscoveryInput,
    TestFramework, TestTarget, package_json_uses_playwright, package_json_uses_vitest,
    parse_cargo_toml_summary, plan_sharded_test_run,
};
use compute_crypto::{AccountObjectKey, JobKey, ManifestInputFile};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::affected::{
    detect_cargo_nextest_available, detect_python_runner, find_playwright_config,
};

use crate::aok::{AokStore, EngineKeychainClient, sync_and_ensure_aok};
use crate::client::{
    CasTransport, EngineAuthClient, FileJobKeyStore, FileKeyStore, FilePeerCache,
    FilePendingSignupStore, HttpEngineClient, HubHttpClient, KeyStore, PendingSignupIdentity,
    StoredDeviceIdentity, normalize_email, validate_base_url,
};
use crate::error::NodeError;
use crate::ipc::send_ipc_request;
use crate::policy::{load_policy, validate_node_name};
use crate::worker::{
    DownloadedShardArtifacts, EncryptedShardCommand, EnginePeerResolver, PeerKeyResolver,
    download_and_verify_artifacts_with_keys, duration_ms, fetch_and_verify_entry_chunks,
    is_no_capable_node_error, prepare_and_submit_with_version_fallback,
    resolve_shard_output_manifest, trusted_recipients_from_devices, verified_scoped_recipients,
};

pub const MAX_ID_LEN: usize = 128;
pub const MAX_ARTIFACT_PREVIEW_BYTES: u64 = 16 * 1024;
pub const MAX_INLINE_PREVIEWS: usize = 32;
pub const MAX_SYNC_FILES: usize = 10_000;
pub const MAX_SYNC_BYTES: u64 = 512 * 1024 * 1024;
pub const MAX_MIN_VRAM_GIB: u32 = 1024;
const GIB: u64 = 1024 * 1024 * 1024;
pub const DEFAULT_CONTAINER_IMAGE: &str = "alpine:3.20";

/// Request payload for submitting a single-shard encrypted container job.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubmitEncryptedJobRequest {
    pub command: Vec<String>,
    #[serde(default)]
    pub image: Option<String>,
    #[serde(default)]
    pub sync_dir: Option<PathBuf>,
    #[serde(default)]
    pub priority: JobPriority,
    #[serde(default)]
    pub target_device_id: Option<String>,
    #[serde(default)]
    pub timeout_secs: Option<u32>,
    #[serde(default)]
    pub requires_gpu: bool,
    #[serde(default)]
    pub min_vram_gib: Option<u32>,
}

/// Multi-shard job submission parameters shared between `compute-cli` and `submit_encrypted_job`.
pub struct SubmitEncryptedShardsParams<'a> {
    pub kind: JobKind,
    pub priority: JobPriority,
    pub retry_policy: RetryPolicy,
    pub failure_policy: FailurePolicy,
    pub queue_timeout_secs: u64,
    pub idempotency_key: Option<String>,
    pub sync_dir: Option<&'a Path>,
    pub shards: Vec<ShardSpec>,
    pub edges: Vec<ShardEdge>,
    pub shard_commands: HashMap<String, EncryptedShardCommand>,
}

/// Decrypted artifact metadata plus optional inline UTF-8 preview (up to 16 KiB).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct JobArtifactEntry {
    pub path: String,
    pub size_bytes: u64,
    pub shard_name: String,
    pub preview_text: Option<String>,
}

/// Summary returned after safely downloading and verifying job artifacts to disk.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DownloadArtifactsResult {
    pub output_dir: String,
    pub file_count: usize,
    pub total_bytes: u64,
}

/// Validates a `device_id` or `job_id` before using it in Hub URLs or local key paths.
pub fn is_valid_scope_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= MAX_ID_LEN
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// Validates an identifier and returns a descriptive [`NodeError::InvalidInput`] on failure.
pub fn validate_scope_id<'a>(kind: &str, id: &'a str) -> Result<&'a str, NodeError> {
    if is_valid_scope_id(id) {
        Ok(id)
    } else {
        Err(NodeError::InvalidInput(format!(
            "invalid {kind}: must be 1..={MAX_ID_LEN} ASCII alphanumeric, '-', or '_' characters"
        )))
    }
}

/// Resolves the effective `data_dir` from `node-policy.toml` when present, falling back cleanly.
pub fn resolve_data_dir(policy_path: &Path, fallback_data_dir: &Path) -> PathBuf {
    if policy_path.exists()
        && let Ok(policy) = load_policy(policy_path)
    {
        return PathBuf::from(policy.data_dir);
    }
    fallback_data_dir.to_path_buf()
}

/// Candidate subdirectories searched for persisted `<job_id>.key` files.
pub fn candidate_job_key_dirs(data_dir: &Path) -> [PathBuf; 3] {
    [
        data_dir.join("job_keys"),
        data_dir.join("job-keys"),
        data_dir.to_path_buf(),
    ]
}

/// Lists locally saved `job_id`s ordered newest-first by key file modification time.
pub fn scan_saved_job_ids(data_dir: &Path) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut entries: Vec<(SystemTime, String)> = Vec::new();
    for dir in candidate_job_key_dirs(data_dir) {
        let Ok(read_dir) = std::fs::read_dir(&dir) else {
            continue;
        };
        for item in read_dir.flatten() {
            let path = item.path();
            if path.extension().and_then(|s| s.to_str()) != Some("key") {
                continue;
            }
            let Some(stem) = path.file_stem().and_then(|s| s.to_str()) else {
                continue;
            };
            if !is_valid_scope_id(stem) || !seen.insert(stem.to_string()) {
                continue;
            }
            let modified = item
                .metadata()
                .and_then(|m| m.modified())
                .unwrap_or(SystemTime::UNIX_EPOCH);
            entries.push((modified, stem.to_string()));
        }
    }
    entries.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| b.1.cmp(&a.1)));
    entries.into_iter().map(|(_, id)| id).collect()
}

/// Loads the locally stored 256-bit [`JobKey`] for `job_id` if present.
pub fn load_saved_job_key(data_dir: &Path, job_id: &str) -> Result<Option<JobKey>, NodeError> {
    let job_id = validate_scope_id("job_id", job_id)?;
    for dir in candidate_job_key_dirs(data_dir) {
        if let Some(key) = FileJobKeyStore::new(&dir).load_key(job_id)? {
            return Ok(Some(key));
        }
    }
    Ok(None)
}

fn should_skip_workspace_dir(name: &std::ffi::OsStr) -> bool {
    name == ".git"
        || name == "target"
        || name == "node_modules"
        || name == ".venv"
        || name == "__pycache__"
        || name == ".orbyn"
        || name == ".orbyn-deps"
}

/// Collects regular workspace files under `root` for CAS upload, enforcing bounded file count
/// and byte caps while skipping VCS/build caches and symlinks.
pub fn collect_sync_dir_with_limits(
    root: &Path,
    dir: &Path,
    out: &mut Vec<(String, bool, Vec<u8>)>,
    max_files: usize,
    max_bytes: u64,
    total_bytes: &mut u64,
) -> Result<(), NodeError> {
    if root == dir {
        if !dir.exists() {
            return Err(NodeError::InvalidInput(format!(
                "workspace folder `{}` does not exist",
                dir.display()
            )));
        }
        if !dir.is_dir() {
            return Err(NodeError::InvalidInput(format!(
                "workspace path `{}` is not a directory",
                dir.display()
            )));
        }
    }
    let entries = std::fs::read_dir(dir).map_err(|source| NodeError::Io {
        context: "read sync workspace dir",
        source,
    })?;
    for entry in entries {
        let entry = entry.map_err(|source| NodeError::Io {
            context: "read sync workspace entry",
            source,
        })?;
        let path = entry.path();
        if should_skip_workspace_dir(&entry.file_name()) {
            continue;
        }
        let meta = std::fs::symlink_metadata(&path).map_err(|source| NodeError::Io {
            context: "stat sync workspace entry",
            source,
        })?;
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_dir() {
            collect_sync_dir_with_limits(root, &path, out, max_files, max_bytes, total_bytes)?;
        } else if meta.is_file() {
            if out.len() >= max_files {
                return Err(NodeError::InvalidInput(format!(
                    "workspace folder exceeds max file limit ({max_files} files)"
                )));
            }
            let next_bytes = total_bytes.saturating_add(meta.len());
            if next_bytes > max_bytes {
                return Err(NodeError::InvalidInput(format!(
                    "workspace folder exceeds max size limit ({} MiB)",
                    max_bytes / (1024 * 1024)
                )));
            }
            let rel = path.strip_prefix(root).map_err(|_| {
                NodeError::InvalidInput("workspace file fell outside sync root".into())
            })?;
            let rel_str = rel
                .components()
                .map(|c| c.as_os_str().to_string_lossy().into_owned())
                .collect::<Vec<_>>()
                .join("/");
            let data = std::fs::read(&path).map_err(|source| NodeError::Io {
                context: "read sync workspace file",
                source,
            })?;
            let actual_bytes =
                total_bytes.saturating_add(u64::try_from(data.len()).unwrap_or(u64::MAX));
            if actual_bytes > max_bytes {
                return Err(NodeError::InvalidInput(format!(
                    "workspace folder exceeds max size limit ({} MiB)",
                    max_bytes / (1024 * 1024)
                )));
            }
            *total_bytes = actual_bytes;
            #[cfg(unix)]
            let exec = {
                use std::os::unix::fs::PermissionsExt;
                meta.permissions().mode() & 0o111 != 0
            };
            #[cfg(not(unix))]
            let exec = false;
            out.push((rel_str, exec, data));
        }
    }
    Ok(())
}

/// Collects regular workspace files under `root` for CAS upload, skipping VCS/build caches and symlinks
/// and enforcing [`MAX_SYNC_FILES`] / [`MAX_SYNC_BYTES`].
pub fn collect_sync_dir(
    root: &Path,
    dir: &Path,
    out: &mut Vec<(String, bool, Vec<u8>)>,
) -> Result<(), NodeError> {
    let mut total_bytes = 0u64;
    collect_sync_dir_with_limits(
        root,
        dir,
        out,
        MAX_SYNC_FILES,
        MAX_SYNC_BYTES,
        &mut total_bytes,
    )
}

pub(crate) async fn run_blocking_io<T, F>(context: &'static str, f: F) -> Result<T, NodeError>
where
    T: Send + 'static,
    F: FnOnce() -> Result<T, NodeError> + Send + 'static,
{
    tokio::task::spawn_blocking(f)
        .await
        .map_err(|err| NodeError::Io {
            context,
            source: std::io::Error::other(err),
        })?
}

fn load_identity_required(config_dir: &Path) -> Result<StoredDeviceIdentity, NodeError> {
    FileKeyStore::new(config_dir.join("identity.json"))
        .load()?
        .ok_or_else(|| NodeError::Auth("not signed in; run `orbyn-compute login` first".into()))
}

/// Formats a concise one-line human summary for submit-side [`SubmitSyncStats`].
pub fn format_submit_sync_summary(stats: &SubmitSyncStats) -> String {
    format!(
        "sync: files={} bytes={} manifest={}B req={}B trees={}/{} chunks={}/{} uploaded ({} skipped, {}B tx) scan={}ms hash={}ms seal={}ms upload={}ms total={}ms",
        stats.files_scanned,
        stats.bytes_scanned,
        stats.manifest_bytes,
        stats.request_bytes,
        stats.trees_uploaded,
        stats.trees_total,
        stats.chunks_missing,
        stats.chunks_total,
        stats.chunks_skipped,
        stats.bytes_uploaded,
        stats.scan_ms,
        stats.hash_ms,
        stats.seal_ms,
        stats.upload_ms,
        stats.total_ms,
    )
}

/// Encrypts, uploads, and submits a multi-shard or single-shard job using resolved client dependencies,
/// persisting the generated [`JobKey`] under `key_dir`.
pub async fn submit_encrypted_shards_with_clients(
    identity: &StoredDeviceIdentity,
    engine: &dyn EngineAuthClient,
    hub: &HubHttpClient,
    peer_cache_path: &Path,
    key_dir: &Path,
    params: SubmitEncryptedShardsParams<'_>,
) -> Result<(SubmitJobResponse, JobKey), NodeError> {
    let (resp, job_key, _stats) = submit_encrypted_shards_with_clients_and_stats(
        identity,
        engine,
        hub,
        peer_cache_path,
        key_dir,
        params,
    )
    .await?;
    Ok((resp, job_key))
}

/// Variant of [`submit_encrypted_shards_with_clients`] also returning phase-0 [`SyncStats`].
pub async fn submit_encrypted_shards_with_clients_and_stats(
    identity: &StoredDeviceIdentity,
    engine: &dyn EngineAuthClient,
    hub: &HubHttpClient,
    peer_cache_path: &Path,
    key_dir: &Path,
    params: SubmitEncryptedShardsParams<'_>,
) -> Result<(SubmitJobResponse, JobKey, SyncStats), NodeError> {
    submit_encrypted_shards_with_aok_and_stats(
        identity,
        engine,
        None,
        hub,
        peer_cache_path,
        key_dir,
        params,
    )
    .await
}

/// Variant of [`submit_encrypted_shards_with_clients_and_stats`] that optionally syncs the
/// account's `compute.objects` AOK via `engine_keychain` and enables v3 account-scoped uploads.
pub async fn submit_encrypted_shards_with_aok_and_stats(
    identity: &StoredDeviceIdentity,
    engine: &dyn EngineAuthClient,
    engine_keychain: Option<&dyn EngineKeychainClient>,
    hub: &HubHttpClient,
    peer_cache_path: &Path,
    key_dir: &Path,
    params: SubmitEncryptedShardsParams<'_>,
) -> Result<(SubmitJobResponse, JobKey, SyncStats), NodeError> {
    submit_encrypted_shards_with_inputs(
        identity,
        engine,
        engine_keychain,
        hub,
        peer_cache_path,
        key_dir,
        params,
        None,
    )
    .await
}

/// Applies opt-in Cargo selection to the exact snapshot used by all manifest versions.
#[allow(clippy::too_many_arguments)]
pub async fn submit_encrypted_shards_with_inputs(
    identity: &StoredDeviceIdentity,
    engine: &dyn EngineAuthClient,
    engine_keychain: Option<&dyn EngineKeychainClient>,
    hub: &HubHttpClient,
    peer_cache_path: &Path,
    key_dir: &Path,
    params: SubmitEncryptedShardsParams<'_>,
    cargo_inputs: Option<&mut crate::worker::cargo_inputs::CargoInputs>,
) -> Result<(SubmitJobResponse, JobKey, SyncStats), NodeError> {
    let total_start = Instant::now();
    let keys = identity.decode_keys()?;
    let config_dir = peer_cache_path.parent().unwrap_or_else(|| Path::new("."));
    let policy_path = config_dir.join("node-policy.toml");
    let role = if policy_path.exists() {
        load_policy(&policy_path)
            .map(|p| p.role)
            .unwrap_or(DeviceRole::Client)
    } else {
        DeviceRole::Client
    };

    let aok: Option<AccountObjectKey> = if role == DeviceRole::Node {
        None
    } else if let Some(kc) = engine_keychain {
        match sync_and_ensure_aok(config_dir, identity, role, kc, hub).await {
            Ok(opt) => opt,
            Err(NodeError::Server {
                status: 404 | 405 | 501,
                ..
            }) => {
                tracing::warn!("engine keychain unavailable; falling back to v2 manifest");
                None
            }
            Err(err) => return Err(err),
        }
    } else {
        AokStore::for_config_dir(config_dir)
            .load(&identity.account_id)
            .ok()
            .flatten()
            .map(|p| p.aok)
    };

    let devices = engine.list_devices(&identity.session_token).await?;
    let peer_cache_owned = peer_cache_path.to_path_buf();
    let devices_for_cache = devices.clone();
    let _ = tokio::task::spawn_blocking(move || {
        FilePeerCache::new(peer_cache_owned).save_from_engine_devices(&devices_for_cache)
    })
    .await;

    let mut recipients =
        trusted_recipients_from_devices(&devices, &identity.device_id, keys.public());
    if let Ok(scoped_workers) = hub.list_scoped_workers().await {
        let now_unix = i64::try_from(
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs(),
        )
        .unwrap_or(0);
        for (worker_id, worker_pub) in
            verified_scoped_recipients(&devices, &scoped_workers, now_unix)
        {
            if !recipients.iter().any(|(id, _)| id == &worker_id) {
                recipients.push((worker_id, worker_pub));
            }
        }
    }

    let scan_start = Instant::now();
    let synced: Vec<(String, bool, Vec<u8>)> = if let Some(sync_dir) = params.sync_dir {
        let sync_owned = sync_dir.to_path_buf();
        run_blocking_io("collect sync workspace", move || {
            let mut out = Vec::new();
            collect_sync_dir(&sync_owned, &sync_owned, &mut out)?;
            Ok(out)
        })
        .await?
    } else {
        Vec::new()
    };
    let scan_dur = if params.sync_dir.is_some() {
        scan_start.elapsed()
    } else {
        std::time::Duration::ZERO
    };

    let input_refs: Vec<ManifestInputFile<'_>> = synced
        .iter()
        .map(|(path, exec, bytes)| ManifestInputFile {
            path,
            executable: *exec,
            data: bytes,
        })
        .collect();
    let file_paths: Vec<String> = synced.iter().map(|(path, _, _)| path.clone()).collect();
    let default_scope = params
        .sync_dir
        .and_then(|d| d.file_name())
        .and_then(|n| n.to_str())
        .filter(|s| !s.trim().is_empty())
        .unwrap_or(&identity.account_id);

    let mut shard_commands = params.shard_commands;
    for (shard_id, cmd) in &mut shard_commands {
        if !cmd.sparse_paths.is_empty() {
            cmd.sparse_paths = normalize_sparse_paths(&cmd.sparse_paths)
                .map_err(|e| NodeError::InvalidInput(e.to_string()))?;
        }
        let constraint_disabled = params
            .shards
            .iter()
            .find(|s| &s.shard_id == shard_id)
            .and_then(|s| s.constraints.cache_policy.as_ref())
            .is_some_and(|p| !p.enabled);
        if cmd.cache_policy.is_none() && !constraint_disabled {
            cmd.cache_policy =
                detect_default_cache_policy(&file_paths, &cmd.command, default_scope);
        }
    }

    let job_id = format!("job_{}", Uuid::now_v7());
    let mut job = JobSpec {
        job_id,
        account_id: identity.account_id.clone(),
        submitter_device_id: identity.device_id.clone(),
        kind: params.kind,
        priority: params.priority,
        retry_policy: params.retry_policy,
        failure_policy: params.failure_policy,
        queue_timeout_secs: params.queue_timeout_secs,
        idempotency_key: params.idempotency_key,
        shards: params.shards,
        edges: params.edges,
        ..JobSpec::default()
    };

    if let Some(inputs) = cargo_inputs {
        inputs.prepare(&mut job, &mut shard_commands, &input_refs)?;
    }
    let (resp, job_key, mut submit_stats) = prepare_and_submit_with_version_fallback(
        &job,
        &keys,
        &recipients,
        &input_refs,
        &shard_commands,
        aok.as_ref(),
        hub,
        || hub.list_nodes(),
        |req| async move { hub.submit_job(&req).await },
        is_no_capable_node_error,
        std::convert::identity,
    )
    .await?;
    submit_stats.scan_ms = duration_ms(scan_dur);
    submit_stats.total_ms = duration_ms(total_start.elapsed());

    let key_dir_owned = key_dir.to_path_buf();
    let job_id_saved = resp.job_id.clone();
    let job_key_saved = job_key.clone();
    run_blocking_io("save job key", move || {
        FileJobKeyStore::new(key_dir_owned).save_key(&job_id_saved, &job_key_saved)
    })
    .await?;

    let snapshot = if let Some(sync_dir) = params.sync_dir {
        let store = crate::snapshots::SnapshotStore::for_config_dir(config_dir);
        let ws_dir = sync_dir.to_path_buf();
        let bytes_scanned = submit_stats.bytes_scanned;
        let bytes_uploaded = submit_stats.bytes_uploaded;
        match run_blocking_io("record workspace snapshot", move || {
            store.record_workspace_snapshot(&ws_dir, &synced, bytes_scanned, bytes_uploaded)
        })
        .await
        {
            Ok(lineage) => Some(lineage),
            Err(err) => {
                tracing::warn!(error = %err, "failed to persist client-side workspace snapshot");
                None
            }
        }
    } else {
        None
    };

    let stats = SyncStats {
        job_id: Some(resp.job_id.clone()),
        shard_id: None,
        submit: Some(submit_stats),
        materialize: None,
        snapshot,
    };
    Ok((resp, job_key, stats))
}

/// Encrypts, uploads, and submits a job using local credentials under `config_dir`, storing the
/// resulting `JobKey` under `data_dir` (respecting `node-policy.toml`'s `data_dir` override).
pub async fn submit_encrypted_shards(
    config_dir: &Path,
    fallback_data_dir: &Path,
    params: SubmitEncryptedShardsParams<'_>,
) -> Result<(SubmitJobResponse, JobKey), NodeError> {
    let cfg = config_dir.to_path_buf();
    let fallback = fallback_data_dir.to_path_buf();
    let (identity, key_dir) = run_blocking_io("load local job config", move || {
        let id = load_identity_required(&cfg)?;
        let dir = resolve_data_dir(&cfg.join("node-policy.toml"), &fallback);
        Ok((id, dir))
    })
    .await?;
    let engine = HttpEngineClient::new(&identity.engine_url)?;
    let hub = HubHttpClient::new(&identity.hub_url, &identity.session_token)?;
    let peer_cache_path = config_dir.join("known-peers.json");
    let (resp, job_key, _stats) = submit_encrypted_shards_with_aok_and_stats(
        &identity,
        &engine,
        Some(&engine),
        &hub,
        &peer_cache_path,
        &key_dir,
        params,
    )
    .await?;
    Ok((resp, job_key))
}

/// Validates and expands a user-supplied path (`~` or `~/...`), rejecting NUL bytes and rooted
/// or traversing tilde suffixes such as `~//etc/out`, `~/C:\...`, or `~/../escape`.
pub fn expand_safe_tilde_path(raw: &str) -> Result<PathBuf, NodeError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(NodeError::InvalidInput("path cannot be empty".into()));
    }
    if trimmed.contains('\0') {
        return Err(NodeError::InvalidInput(
            "path contains invalid NUL byte".into(),
        ));
    }
    if trimmed == "~" {
        return dirs::home_dir().ok_or_else(|| {
            NodeError::InvalidInput("cannot expand `~`: home directory unavailable".into())
        });
    }
    if let Some(rest) = trimmed
        .strip_prefix("~/")
        .or_else(|| trimmed.strip_prefix("~\\"))
    {
        let rest_path = Path::new(rest);
        if rest.starts_with('/')
            || rest.starts_with('\\')
            || rest.as_bytes().get(1) == Some(&b':')
            || !rest_path.is_relative()
            || rest_path
                .components()
                .any(|c| matches!(c, std::path::Component::ParentDir))
        {
            return Err(NodeError::InvalidInput(format!(
                "unsafe path after `~/`: `{trimmed}`"
            )));
        }
        let home = dirs::home_dir().ok_or_else(|| {
            NodeError::InvalidInput("cannot expand `~`: home directory unavailable".into())
        })?;
        return Ok(home.join(rest));
    }
    Ok(PathBuf::from(trimmed))
}

fn verify_sync_dir_exists(dir: &Path) -> Result<(), NodeError> {
    if !dir.exists() {
        return Err(NodeError::InvalidInput(format!(
            "workspace folder `{}` does not exist",
            dir.display()
        )));
    }
    if !dir.is_dir() {
        return Err(NodeError::InvalidInput(format!(
            "workspace path `{}` is not a directory",
            dir.display()
        )));
    }
    Ok(())
}

/// Validates optional `min_vram_gib` (`<= 1024 GiB`).
pub fn validate_min_vram_gib(min_vram_gib: Option<u32>) -> Result<u64, NodeError> {
    let gib = min_vram_gib.unwrap_or(0);
    if gib > MAX_MIN_VRAM_GIB {
        return Err(NodeError::InvalidInput(format!(
            "min_vram_gib ({gib}) cannot exceed {MAX_MIN_VRAM_GIB} GiB"
        )));
    }
    Ok(u64::from(gib) * GIB)
}

/// Normalized, validated fields for submitting a single-shard encrypted container job.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ValidatedSingleJobRequest {
    pub command: Vec<String>,
    pub image: Option<String>,
    pub sync_dir: Option<PathBuf>,
    pub target_device_id: Option<String>,
    pub requires_gpu: bool,
    pub min_vram_bytes: u64,
}

/// Validates `req` syntactically (expanding safe `~/` in `sync_dir`) before disk/network I/O.
pub fn validate_single_job_request(
    req: &SubmitEncryptedJobRequest,
) -> Result<ValidatedSingleJobRequest, NodeError> {
    if req.command.is_empty() || req.command[0].trim().is_empty() {
        return Err(NodeError::InvalidInput("command cannot be empty".into()));
    }
    let min_vram_bytes = validate_min_vram_gib(req.min_vram_gib)?;
    let sync_dir = match req.sync_dir.as_ref() {
        Some(dir) if !dir.to_string_lossy().trim().is_empty() => {
            Some(expand_safe_tilde_path(&dir.to_string_lossy())?)
        }
        _ => None,
    };
    let target_device_id = match req.target_device_id.as_deref() {
        Some(raw) if !raw.trim().is_empty() => {
            Some(validate_scope_id("target_device_id", raw.trim())?.to_owned())
        }
        _ => None,
    };
    let image = req
        .image
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .or_else(|| Some(DEFAULT_CONTAINER_IMAGE.to_owned()));
    if let Some(ref img) = image {
        crate::runner::validate_container_image(img)?;
    }
    Ok(ValidatedSingleJobRequest {
        command: req.command.clone(),
        image,
        sync_dir,
        target_device_id,
        requires_gpu: req.requires_gpu || min_vram_bytes > 0,
        min_vram_bytes,
    })
}

/// Encrypts, uploads, and submits a single-shard container job, returning its live [`JobStatusResponse`].
pub async fn submit_encrypted_job(
    config_dir: &Path,
    fallback_data_dir: &Path,
    req: SubmitEncryptedJobRequest,
) -> Result<JobStatusResponse, NodeError> {
    let ValidatedSingleJobRequest {
        command,
        image,
        sync_dir,
        target_device_id,
        requires_gpu,
        min_vram_bytes,
    } = validate_single_job_request(&req)?;

    let cfg = config_dir.to_path_buf();
    let fallback = fallback_data_dir.to_path_buf();
    let sync_check = sync_dir.clone();
    let (identity, key_dir) = run_blocking_io("validate job submission config", move || {
        if let Some(dir) = sync_check.as_deref() {
            verify_sync_dir_exists(dir)?;
        }
        let id = load_identity_required(&cfg)?;
        let dir = resolve_data_dir(&cfg.join("node-policy.toml"), &fallback);
        Ok((id, dir))
    })
    .await?;

    let engine = HttpEngineClient::new(&identity.engine_url)?;
    let hub = HubHttpClient::new(&identity.hub_url, &identity.session_token)?;
    let peer_cache_path = config_dir.join("known-peers.json");

    let shard_id = "shard-0".to_string();
    let timeout_secs = req.timeout_secs.map(u64::from);
    let shard = ShardSpec {
        shard_id: shard_id.clone(),
        shard_index: 0,
        constraints: ShardConstraints {
            sandbox: SandboxKind::Container,
            gpu_required: requires_gpu,
            min_vram_bytes,
            pinned_node_id: target_device_id,
            timeout_secs,
            ..ShardConstraints::default()
        },
        ..ShardSpec::default()
    };
    let cmds = HashMap::from([(
        shard_id,
        EncryptedShardCommand {
            image,
            command,
            env: Vec::new(),
            ..EncryptedShardCommand::default()
        },
    )]);

    let params = SubmitEncryptedShardsParams {
        kind: JobKind::Single,
        priority: req.priority,
        retry_policy: RetryPolicy::Idempotent,
        failure_policy: FailurePolicy::FailFast,
        queue_timeout_secs: timeout_secs.unwrap_or(60),
        idempotency_key: None,
        sync_dir: sync_dir.as_deref(),
        shards: vec![shard],
        edges: Vec::new(),
        shard_commands: cmds,
    };

    let (submit_resp, _, _) = submit_encrypted_shards_with_aok_and_stats(
        &identity,
        &engine,
        Some(&engine),
        &hub,
        &peer_cache_path,
        &key_dir,
        params,
    )
    .await?;

    hub.get_job(&submit_resp.job_id).await
}

fn decode_utf8_preview(bytes: &[u8]) -> Option<String> {
    if bytes.len() as u64 > MAX_ARTIFACT_PREVIEW_BYTES || bytes.contains(&0) {
        return None;
    }
    std::str::from_utf8(bytes).ok().map(str::to_owned)
}

/// Lists decrypted artifact entries across all completed shards of `status`, populating `preview_text`
/// only for the first [`MAX_INLINE_PREVIEWS`] valid UTF-8 text files up to 16 KiB (`None` for binary,
/// larger, or subsequent artifacts).
pub async fn list_job_artifacts_with_clients(
    cas: &dyn CasTransport,
    account_id: &str,
    status: &JobStatusResponse,
    job_key: &JobKey,
    peer_unwrapper: Option<(&str, &compute_crypto::DeviceKeys, &dyn PeerKeyResolver)>,
) -> Result<Vec<JobArtifactEntry>, NodeError> {
    let mut entries = Vec::new();
    let mut inline_preview_fetches = 0usize;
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

        for item in &manifest.entries {
            let preview_text = if item.size_bytes <= MAX_ARTIFACT_PREVIEW_BYTES
                && inline_preview_fetches < MAX_INLINE_PREVIEWS
            {
                inline_preview_fetches += 1;
                let chunk_bufs = fetch_and_verify_entry_chunks(
                    cas,
                    account_id,
                    &scope_job_id,
                    &effective_key,
                    item,
                )
                .await?;
                let mut combined =
                    Vec::with_capacity(usize::try_from(item.size_bytes).unwrap_or(0));
                for buf in chunk_bufs {
                    combined.extend_from_slice(&buf);
                }
                decode_utf8_preview(&combined)
            } else {
                None
            };
            entries.push(JobArtifactEntry {
                path: item.path.clone(),
                size_bytes: item.size_bytes,
                shard_name: shard.shard_id.clone(),
                preview_text,
            });
        }
    }
    Ok(entries)
}

fn load_saved_job_key_for_status(
    data_dir: &Path,
    job_id: &str,
) -> Result<Option<JobKey>, NodeError> {
    load_saved_job_key(data_dir, job_id)
}

fn require_job_key_or_cached(
    data_dir: &Path,
    status: &JobStatusResponse,
) -> Result<JobKey, NodeError> {
    if let Some(key) = load_saved_job_key_for_status(data_dir, &status.job_id)? {
        return Ok(key);
    }
    let all_cached_or_empty = status
        .shards
        .iter()
        .all(|s| s.output_digest.is_none() || s.cached_from_job_id.is_some());
    if all_cached_or_empty && status.shards.iter().any(|s| s.output_digest.is_some()) {
        // Every output shard uses peer-wrapped cached keys; placeholder key won't be read.
        return Ok(JobKey::generate()?);
    }
    Err(NodeError::Auth(format!(
        "missing saved job key for `{}` under {}; only jobs submitted from this device can be decrypted",
        status.job_id,
        data_dir.display()
    )))
}

/// Fetches and decrypts the artifact list (with safe <=16 KiB text previews) for `job_id`.
pub async fn list_job_artifacts(
    config_dir: &Path,
    fallback_data_dir: &Path,
    job_id: &str,
) -> Result<Vec<JobArtifactEntry>, NodeError> {
    let job_id = validate_scope_id("job_id", job_id)?;
    let cfg = config_dir.to_path_buf();
    let fallback = fallback_data_dir.to_path_buf();
    let (identity, data_dir) = run_blocking_io("load artifact identity", move || {
        let id = load_identity_required(&cfg)?;
        let dir = resolve_data_dir(&cfg.join("node-policy.toml"), &fallback);
        Ok((id, dir))
    })
    .await?;

    let hub = HubHttpClient::new(&identity.hub_url, &identity.session_token)?;
    let status = hub.get_job(job_id).await?;
    if status.shards.iter().all(|s| s.output_digest.is_none()) {
        return Ok(Vec::new());
    }
    let status_for_key = status.clone();
    let data_dir_for_key = data_dir.clone();
    let job_key = run_blocking_io("load saved job key", move || {
        require_job_key_or_cached(&data_dir_for_key, &status_for_key)
    })
    .await?;

    let keys = identity.decode_keys()?;
    let engine = Arc::new(HttpEngineClient::new(&identity.engine_url)?);
    let peer_keys = EnginePeerResolver::new(engine, &identity)?;
    list_job_artifacts_with_clients(
        &hub,
        &identity.account_id,
        &status,
        &job_key,
        Some((&identity.device_id, &keys, &peer_keys)),
    )
    .await
}

/// Validates and resolves an artifact download directory: empty strings default to
/// `<Downloads>/orbyn-compute-<job_id>`, leading `~/` expands safely, and `..` / NUL are rejected.
pub fn resolve_artifact_output_dir(
    job_id: &str,
    raw_output_dir: &str,
) -> Result<PathBuf, NodeError> {
    let job_id = validate_scope_id("job_id", job_id)?;
    let trimmed = raw_output_dir.trim();
    if trimmed.contains('\0') {
        return Err(NodeError::InvalidInput(
            "artifact output directory contains invalid NUL byte".into(),
        ));
    }
    let candidate = if trimmed.is_empty() {
        dirs::download_dir()
            .or_else(dirs::home_dir)
            .unwrap_or_else(std::env::temp_dir)
            .join(format!("orbyn-compute-{job_id}"))
    } else {
        expand_safe_tilde_path(trimmed)?
    };

    if candidate
        .components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return Err(NodeError::InvalidInput(
            "artifact output directory cannot contain `..` segments".into(),
        ));
    }
    Ok(candidate)
}

/// Downloads, decrypts, verifies, and safely extracts all artifacts for `job_id` into `output_dir`.
pub async fn download_job_artifacts(
    config_dir: &Path,
    fallback_data_dir: &Path,
    job_id: &str,
    output_dir: &Path,
) -> Result<DownloadArtifactsResult, NodeError> {
    let job_id = validate_scope_id("job_id", job_id)?;
    if output_dir.as_os_str().is_empty() {
        return Err(NodeError::InvalidInput(
            "artifact output directory cannot be empty".into(),
        ));
    }
    let cfg = config_dir.to_path_buf();
    let fallback = fallback_data_dir.to_path_buf();
    let out_check = output_dir.to_path_buf();
    let (identity, data_dir) = run_blocking_io("validate artifact destination", move || {
        match std::fs::symlink_metadata(&out_check) {
            Ok(meta) if meta.file_type().is_symlink() => {
                return Err(NodeError::InvalidInput(
                    "refusing to write artifacts into a symlinked directory".into(),
                ));
            }
            Ok(meta) if !meta.is_dir() => {
                return Err(NodeError::InvalidInput(format!(
                    "artifact destination `{}` exists and is not a directory",
                    out_check.display()
                )));
            }
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(source) => {
                return Err(NodeError::Io {
                    context: "inspect artifact destination directory",
                    source,
                });
            }
        }
        let id = load_identity_required(&cfg)?;
        let dir = resolve_data_dir(&cfg.join("node-policy.toml"), &fallback);
        Ok((id, dir))
    })
    .await?;

    let hub = HubHttpClient::new(&identity.hub_url, &identity.session_token)?;
    let status = hub.get_job(job_id).await?;
    let status_for_key = status.clone();
    let job_key = run_blocking_io("load saved job key", move || {
        require_job_key_or_cached(&data_dir, &status_for_key)
    })
    .await?;

    let keys = identity.decode_keys()?;
    let engine = Arc::new(HttpEngineClient::new(&identity.engine_url)?);
    let peer_keys = EnginePeerResolver::new(engine, &identity)?;
    let shards: Vec<DownloadedShardArtifacts> = download_and_verify_artifacts_with_keys(
        &hub,
        &identity.account_id,
        &status,
        &job_key,
        output_dir,
        Some((&identity.device_id, &keys, &peer_keys)),
    )
    .await?;

    let file_count: usize = shards.iter().map(|s| s.files_written.len()).sum();
    let total_bytes: u64 = shards.iter().map(|s| s.bytes_written).sum();
    Ok(DownloadArtifactsResult {
        output_dir: output_dir.to_string_lossy().into_owned(),
        file_count,
        total_bytes,
    })
}

/// Credentials and endpoints needed to authenticate and register this machine.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct LoginDeviceRequest {
    pub email: String,
    pub password: String,
    pub engine_url: String,
    pub hub_url: String,
    pub device_name: Option<String>,
}

impl fmt::Debug for LoginDeviceRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LoginDeviceRequest")
            .field("email", &self.email)
            .field("password", &"[REDACTED]")
            .field("engine_url", &self.engine_url)
            .field("hub_url", &self.hub_url)
            .field("device_name", &self.device_name)
            .finish()
    }
}

/// Credentials and endpoints needed to create a new Orbyn account and register this machine.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SignUpDeviceRequest {
    pub email: String,
    pub password: String,
    pub engine_url: String,
    pub hub_url: String,
    pub device_name: Option<String>,
    pub invite_code: Option<String>,
}

impl fmt::Debug for SignUpDeviceRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SignUpDeviceRequest")
            .field("email", &self.email)
            .field("password", &"[REDACTED]")
            .field("engine_url", &self.engine_url)
            .field("hub_url", &self.hub_url)
            .field("device_name", &self.device_name)
            .field(
                "invite_code",
                &self.invite_code.as_ref().map(|_| "[REDACTED]"),
            )
            .finish()
    }
}

/// Non-secret authenticated session summary returned to CLI/Desktop callers.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthSummary {
    pub account_id: String,
    pub device_id: String,
    pub device_name: String,
    pub email: String,
    pub engine_url: String,
    pub hub_url: String,
    #[serde(default)]
    pub email_verified: bool,
}

fn validate_auth_inputs(
    email_raw: &str,
    password: &str,
    engine_url_raw: &str,
    hub_url_raw: &str,
    device_name_raw: Option<&str>,
) -> Result<(String, String, String, String), NodeError> {
    let email = normalize_email(email_raw).ok_or_else(|| {
        NodeError::InvalidInput("account email must be a valid email address".into())
    })?;
    if password.is_empty() {
        return Err(NodeError::InvalidInput("password must not be empty".into()));
    }
    let engine_url = validate_base_url(engine_url_raw.trim())?
        .as_str()
        .trim_end_matches('/')
        .to_owned();
    let hub_url = validate_base_url(hub_url_raw.trim())?
        .as_str()
        .trim_end_matches('/')
        .to_owned();
    let default_name = format!("orbyn-{}", std::env::consts::OS);
    let device_name = match device_name_raw.map(str::trim).filter(|s| !s.is_empty()) {
        Some(raw) => validate_node_name(raw)?,
        None => validate_node_name(&default_name)?,
    };
    Ok((email, engine_url, hub_url, device_name))
}

fn normalize_invite_code(raw: Option<&str>) -> Result<Option<Zeroizing<String>>, NodeError> {
    let Some(trimmed) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    if trimmed.len() > 128 || trimmed.chars().any(char::is_control) {
        return Err(NodeError::InvalidInput(
            "invite code must be at most 128 printable characters".into(),
        ));
    }
    Ok(Some(Zeroizing::new(trimmed.to_owned())))
}

fn normalize_verification_code(raw: &str) -> Result<Zeroizing<String>, NodeError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 32 || trimmed.chars().any(char::is_control) {
        return Err(NodeError::InvalidInput(
            "verification code must be 1..=32 characters".into(),
        ));
    }
    Ok(Zeroizing::new(trimmed.to_owned()))
}

/// Returns the pending sign-up email saved on disk if a sign-up is awaiting email verification.
pub fn load_pending_signup_email(config_dir: &Path) -> Option<String> {
    FilePendingSignupStore::new(config_dir.join("pending-signup.json"))
        .load()
        .ok()
        .flatten()
        .map(|pending| pending.email.clone())
}

/// Creates a pending Orbyn account via OPAQUE + `orbyn/device-register/v2` (`app = "compute"`),
/// saving `pending-signup.json` (`0600` on Unix) until [`verify_account_email`] completes.
pub async fn signup_device(
    config_dir: &Path,
    req: SignUpDeviceRequest,
) -> Result<AuthSummary, NodeError> {
    let engine_url_raw = req.engine_url.trim().trim_end_matches('/').to_owned();
    validate_base_url(&engine_url_raw)?;
    let engine = HttpEngineClient::new(&engine_url_raw)?;
    signup_device_with_client(config_dir, &engine, req).await
}

/// Testable core of [`signup_device`] accepting an injected [`EngineAuthClient`].
pub async fn signup_device_with_client(
    config_dir: &Path,
    engine: &dyn EngineAuthClient,
    req: SignUpDeviceRequest,
) -> Result<AuthSummary, NodeError> {
    let (email, _engine_url, hub_url, device_name) = validate_auth_inputs(
        &req.email,
        &req.password,
        &req.engine_url,
        &req.hub_url,
        req.device_name.as_deref(),
    )?;
    let invite_code = normalize_invite_code(req.invite_code.as_deref())?;
    let pending = engine
        .signup(
            &email,
            &req.password,
            &device_name,
            &hub_url,
            invite_code.as_deref().map(String::as_str),
        )
        .await?;

    let summary = AuthSummary {
        account_id: String::new(),
        device_id: String::new(),
        device_name: pending.device_name.clone(),
        email: pending.email.clone(),
        engine_url: pending.engine_url.clone(),
        hub_url: pending.hub_url.clone(),
        email_verified: false,
    };

    let pending_path = config_dir.join("pending-signup.json");
    run_blocking_io("save pending signup", move || {
        FilePendingSignupStore::new(pending_path).save(&pending)
    })
    .await?;

    Ok(summary)
}

/// Verifies the pending sign-up's email code with `orbyn-engine`, promotes the session to
/// `identity.json` (`0600` on Unix), and removes `pending-signup.json`.
pub async fn verify_account_email(config_dir: &Path, code: &str) -> Result<AuthSummary, NodeError> {
    let clean_code = normalize_verification_code(code)?;
    let pending_path = config_dir.join("pending-signup.json");
    let pending = run_blocking_io("load pending signup", move || {
        FilePendingSignupStore::new(pending_path).load()
    })
    .await?
    .ok_or_else(|| {
        NodeError::Auth("no pending account sign-up found; create an account first".into())
    })?;
    let engine = HttpEngineClient::new(&pending.engine_url)?;
    verify_account_email_with_loaded_pending(config_dir, &engine, pending, &clean_code).await
}

/// Testable core of [`verify_account_email`] accepting an injected [`EngineAuthClient`].
pub async fn verify_account_email_with_client(
    config_dir: &Path,
    engine: &dyn EngineAuthClient,
    code: &str,
) -> Result<AuthSummary, NodeError> {
    let clean_code = normalize_verification_code(code)?;
    let pending_path = config_dir.join("pending-signup.json");
    let pending = run_blocking_io("load pending signup", move || {
        FilePendingSignupStore::new(pending_path).load()
    })
    .await?
    .ok_or_else(|| {
        NodeError::Auth("no pending account sign-up found; create an account first".into())
    })?;
    verify_account_email_with_loaded_pending(config_dir, engine, pending, &clean_code).await
}

async fn verify_account_email_with_loaded_pending(
    config_dir: &Path,
    engine: &dyn EngineAuthClient,
    pending: PendingSignupIdentity,
    clean_code: &str,
) -> Result<AuthSummary, NodeError> {
    let identity = engine.verify_email(&pending, clean_code).await?;
    let summary = AuthSummary {
        account_id: identity.account_id.clone(),
        device_id: identity.device_id.clone(),
        device_name: identity.device_name.clone(),
        email: identity.email.clone(),
        engine_url: identity.engine_url.clone(),
        hub_url: identity.hub_url.clone(),
        email_verified: true,
    };

    let keystore_path = config_dir.join("identity.json");
    let pending_path = config_dir.join("pending-signup.json");
    run_blocking_io("commit verified identity", move || {
        FileKeyStore::new(keystore_path).save(&identity)?;
        let _ = FilePendingSignupStore::new(pending_path).clear();
        Ok(())
    })
    .await?;

    Ok(summary)
}

/// Requests a fresh email verification code for the pending sign-up stored in `config_dir`.
pub async fn resend_account_verification(config_dir: &Path) -> Result<(), NodeError> {
    let pending_path = config_dir.join("pending-signup.json");
    let pending = run_blocking_io("load pending signup", move || {
        FilePendingSignupStore::new(pending_path).load()
    })
    .await?
    .ok_or_else(|| {
        NodeError::Auth("no pending account sign-up found; create an account first".into())
    })?;
    let engine = HttpEngineClient::new(&pending.engine_url)?;
    engine.resend_verification_code(&pending.signup_id).await
}

/// Testable core of [`resend_account_verification`] accepting an injected [`EngineAuthClient`].
pub async fn resend_account_verification_with_client(
    config_dir: &Path,
    engine: &dyn EngineAuthClient,
) -> Result<(), NodeError> {
    let pending_path = config_dir.join("pending-signup.json");
    let pending = run_blocking_io("load pending signup", move || {
        FilePendingSignupStore::new(pending_path).load()
    })
    .await?
    .ok_or_else(|| {
        NodeError::Auth("no pending account sign-up found; create an account first".into())
    })?;
    engine.resend_verification_code(&pending.signup_id).await
}

/// Authenticates via OPAQUE + Ed25519/X25519 registration and saves `identity.json` (`0600`)
/// inside `config_dir` via a blocking worker thread.
pub async fn login_device(
    config_dir: &Path,
    req: LoginDeviceRequest,
) -> Result<AuthSummary, NodeError> {
    let engine_url_raw = req.engine_url.trim().trim_end_matches('/').to_owned();
    validate_base_url(&engine_url_raw)?;
    let engine = HttpEngineClient::new(&engine_url_raw)?;
    login_device_with_client(config_dir, &engine, req).await
}

/// Testable core of [`login_device`] accepting an injected [`EngineAuthClient`].
pub async fn login_device_with_client(
    config_dir: &Path,
    engine: &dyn EngineAuthClient,
    req: LoginDeviceRequest,
) -> Result<AuthSummary, NodeError> {
    let (email, _engine_url, hub_url, device_name) = validate_auth_inputs(
        &req.email,
        &req.password,
        &req.engine_url,
        &req.hub_url,
        req.device_name.as_deref(),
    )?;
    let identity = engine
        .login(&email, &req.password, &device_name, &hub_url)
        .await?;

    let summary = AuthSummary {
        account_id: identity.account_id.clone(),
        device_id: identity.device_id.clone(),
        device_name: identity.device_name.clone(),
        email: identity.email.clone(),
        engine_url: identity.engine_url.clone(),
        hub_url: identity.hub_url.clone(),
        email_verified: true,
    };

    let keystore_path = config_dir.join("identity.json");
    let pending_path = config_dir.join("pending-signup.json");
    run_blocking_io("save device identity", move || {
        FileKeyStore::new(keystore_path).save(&identity)?;
        let _ = FilePendingSignupStore::new(pending_path).clear();
        Ok(())
    })
    .await?;

    Ok(summary)
}

/// Detects ecosystems from synced workspace files and command tokens, returning a normalized
/// [`CacheMountPolicy`] (or `None` when no known ecosystem is active).
pub fn detect_default_cache_policy(
    file_paths: &[String],
    command: &[String],
    raw_scope_key: &str,
) -> Option<CacheMountPolicy> {
    let file_ecos = detect_cache_ecosystems_from_files(file_paths);
    let cmd_ecos = detect_cache_ecosystems_from_command(command);
    let mut combined: Vec<CacheEcosystem> = Vec::new();
    for eco in cmd_ecos.into_iter().chain(file_ecos) {
        if !combined.contains(&eco) {
            combined.push(eco);
        }
    }
    if combined.is_empty() {
        return None;
    }
    let scope = normalize_scope_key(raw_scope_key);
    build_cache_policy(&combined, Some(&scope), None, false, None).ok()
}

/// Signs out the current session, notifies the running local daemon IPC if reachable, and
/// clears `identity.json`, `pending-signup.json`, approval/AOK/snapshot state, and warm caches
/// via a blocking worker thread when `forget_keys` is true.
pub async fn logout_device(
    config_dir: &Path,
    ipc_endpoint: &str,
    forget_keys: bool,
) -> Result<Option<String>, NodeError> {
    let ipc_res = send_ipc_request(ipc_endpoint, &LocalIpcRequest::Logout { forget_keys }).await;
    if forget_keys {
        let keystore_path = config_dir.join("identity.json");
        let pending_path = config_dir.join("pending-signup.json");
        let approval_dir = config_dir.to_path_buf();
        run_blocking_io("clear device identity", move || {
            FileKeyStore::new(keystore_path).clear()?;
            FilePendingSignupStore::new(pending_path).clear()?;
            crate::approval::clear_approval_state(&approval_dir)?;
            AokStore::for_config_dir(&approval_dir).delete()?;
            crate::snapshots::SnapshotStore::for_config_dir(&approval_dir).delete()?;
            let policy_path = approval_dir.join("node-policy.toml");
            if policy_path.exists() {
                let data_dir = resolve_data_dir(&policy_path, &crate::platform::default_data_dir());
                crate::warm_cache::WarmCacheStore::wipe_dir(&data_dir)?;
            } else if approval_dir == crate::platform::default_config_dir() {
                crate::warm_cache::WarmCacheStore::wipe_dir(&crate::platform::default_data_dir())?;
            }
            crate::warm_cache::WarmCacheStore::wipe_dir(&approval_dir)
        })
        .await?;
    }
    match ipc_res {
        Ok(LocalIpcResponse::Ok { message }) => Ok(message),
        Ok(LocalIpcResponse::Error { error }) => Err(NodeError::Ipc(error.message)),
        Ok(other) => Err(NodeError::Ipc(format!(
            "unexpected IPC response: {other:?}"
        ))),
        Err(_ipc_err) => Ok(Some("signed out locally".to_owned())),
    }
}

fn walk_workspace_files_metadata(
    root: &Path,
    dir: &Path,
    out: &mut Vec<(String, PathBuf, u64)>,
) -> Result<(), NodeError> {
    if root == dir {
        verify_sync_dir_exists(dir)?;
    }
    let entries = std::fs::read_dir(dir).map_err(|source| NodeError::Io {
        context: "scan workspace directory",
        source,
    })?;
    for entry in entries {
        let entry = entry.map_err(|source| NodeError::Io {
            context: "scan workspace entry",
            source,
        })?;
        if should_skip_workspace_dir(&entry.file_name()) {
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
            walk_workspace_files_metadata(root, &path, out)?;
        } else if meta.is_file() {
            if out.len() >= MAX_SYNC_FILES {
                return Err(NodeError::InvalidInput(format!(
                    "workspace folder exceeds max file limit ({MAX_SYNC_FILES} files)"
                )));
            }
            let rel = path
                .strip_prefix(root)
                .map_err(|_| NodeError::InvalidInput("workspace file fell outside root".into()))?;
            let rel_posix = rel
                .components()
                .map(|c| c.as_os_str().to_string_lossy().into_owned())
                .collect::<Vec<_>>()
                .join("/");
            out.push((rel_posix, path, meta.len()));
        }
    }
    Ok(())
}

fn dir_weight_for_prefix(files: &[(String, PathBuf, u64)], prefix_slash: &str, ext: &str) -> u64 {
    files
        .iter()
        .filter(|(rel, _, _)| rel.starts_with(prefix_slash) && rel.ends_with(ext))
        .map(|(_, _, len)| *len)
        .sum()
}

fn is_pytest_file(rel: &str) -> bool {
    let base = rel.rsplit('/').next().unwrap_or(rel);
    base.ends_with(".py") && (base.starts_with("test_") || base.ends_with("_test.py"))
}

fn is_vitest_file(rel: &str) -> bool {
    let base = rel.rsplit('/').next().unwrap_or(rel);
    for ext in ["ts", "tsx", "js", "jsx", "mts", "mjs", "cts", "cjs"] {
        if base.ends_with(&format!(".test.{ext}")) || base.ends_with(&format!(".spec.{ext}")) {
            return true;
        }
    }
    false
}

const MAX_MANIFEST_READ_BYTES: u64 = 2 * 1024 * 1024;
const FINGERPRINT_CHUNK_BYTES: usize = 64 * 1024;

fn is_non_symlink_file(path: &Path) -> bool {
    std::fs::symlink_metadata(path)
        .map(|m| !m.file_type().is_symlink() && m.is_file())
        .unwrap_or(false)
}

fn is_non_symlink_dir(path: &Path) -> bool {
    std::fs::symlink_metadata(path)
        .map(|m| !m.file_type().is_symlink() && m.is_dir())
        .unwrap_or(false)
}

fn is_safe_relative_workspace_subpath(raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.starts_with('/')
        || trimmed.starts_with('\\')
        || trimmed.contains('\0')
        || trimmed.chars().any(char::is_control)
        || trimmed.contains(':')
    {
        return false;
    }
    let p = Path::new(trimmed);
    if !p.is_relative() {
        return false;
    }
    p.components().all(|c| matches!(c, Component::Normal(_)))
}

fn resolve_non_symlink_subpath(root: &Path, rel: &str) -> Option<PathBuf> {
    if !is_safe_relative_workspace_subpath(rel) {
        return None;
    }
    let mut cur = root.to_path_buf();
    for comp in Path::new(rel).components() {
        let Component::Normal(seg) = comp else {
            return None;
        };
        cur.push(seg);
        if !is_non_symlink_dir(&cur) {
            return None;
        }
    }
    Some(cur)
}

fn read_bounded_text_file(path: &Path, max_bytes: u64) -> Option<String> {
    let meta = std::fs::symlink_metadata(path).ok()?;
    if meta.file_type().is_symlink() || !meta.is_file() || meta.len() > max_bytes {
        return None;
    }
    let file = std::fs::File::open(path).ok()?;
    let mut buf = Vec::with_capacity(usize::try_from(meta.len().min(65_536)).unwrap_or(4096));
    let mut limited = file.take(max_bytes.saturating_add(1));
    limited.read_to_end(&mut buf).ok()?;
    if buf.len() as u64 > max_bytes {
        return None;
    }
    String::from_utf8(buf).ok()
}

fn discover_cargo_workspace_crates(
    root: &Path,
    member_patterns: &[String],
    files: &[(String, PathBuf, u64)],
) -> Vec<TestTarget> {
    let mut member_dirs: Vec<PathBuf> = Vec::new();
    for raw in member_patterns {
        let cleaned = raw.trim().trim_end_matches('/');
        if let Some(prefix) = cleaned.strip_suffix("/*") {
            let Some(parent) = resolve_non_symlink_subpath(root, prefix) else {
                continue;
            };
            if let Ok(entries) = std::fs::read_dir(&parent) {
                for entry in entries.flatten() {
                    let path = entry.path();
                    if is_non_symlink_dir(&path) {
                        member_dirs.push(path);
                    }
                }
            }
        } else if !cleaned.contains('*')
            && !cleaned.is_empty()
            && let Some(member) = resolve_non_symlink_subpath(root, cleaned)
        {
            member_dirs.push(member);
        }
    }
    member_dirs.sort();
    member_dirs.dedup();

    let mut crates = Vec::new();
    for mdir in member_dirs {
        let cargo_toml = mdir.join("Cargo.toml");
        if let Some(src) = read_bounded_text_file(&cargo_toml, MAX_MANIFEST_READ_BYTES) {
            let (pkg_name, _) = parse_cargo_toml_summary(&src);
            if let Some(name) = pkg_name
                && let Ok(rel) = mdir.strip_prefix(root)
            {
                let rel_prefix = rel
                    .components()
                    .map(|c| c.as_os_str().to_string_lossy().into_owned())
                    .collect::<Vec<_>>()
                    .join("/");
                let prefix_slash = if rel_prefix.is_empty() {
                    String::new()
                } else {
                    format!("{rel_prefix}/")
                };
                let weight = dir_weight_for_prefix(files, &prefix_slash, ".rs").max(1024);
                crates.push(TestTarget {
                    label: name,
                    weight_bytes: weight,
                });
            }
        }
    }
    crates
}

/// Options controlling polyglot test discovery and sharded test planning.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TestRunScanOptions {
    pub config_dir: Option<PathBuf>,
    pub duration_history: Option<ShardDurationHistory>,
    pub use_nextest: bool,
    pub nextest_available: Option<bool>,
    pub cargo_check: bool,
    pub cargo_clippy: bool,
    pub cargo_filter_args: Vec<String>,
    pub prefer_native_sharding: bool,
    pub generic_command: Vec<String>,
    pub js_package_manager: Option<JsPackageManager>,
    pub python_runner: Option<PythonRunner>,
}

/// Loads persisted [`ShardDurationHistory`] from `<config_dir>/snapshots.json` (falling back
/// to empty history when missing or unreadable).
pub fn load_shard_duration_history(config_dir: &Path) -> ShardDurationHistory {
    crate::snapshots::SnapshotStore::for_config_dir(config_dir)
        .load()
        .map(|doc| doc.shard_durations)
        .unwrap_or_default()
}

/// Persists raw `(shard_key, duration_ms)` observations into `<config_dir>/snapshots.json`.
pub fn record_shard_duration_observations(
    config_dir: &Path,
    observations: &[(String, u64)],
) -> Result<(), NodeError> {
    crate::snapshots::SnapshotStore::for_config_dir(config_dir).record_shard_durations(observations)
}

/// Records observed per-shard durations `(shard_id, duration_ms)` against a [`ShardedTestPlan`],
/// updating each target key in [`ShardDurationHistory`] for future LPT shard balancing.
pub fn record_plan_shard_durations(
    config_dir: &Path,
    plan: &ShardedTestPlan,
    shard_durations_ms: &[(String, u64)],
) -> Result<(), NodeError> {
    let mut observations = Vec::new();
    for (shard_id, dur_ms) in shard_durations_ms {
        let Some(planned) = plan.shards.iter().find(|s| &s.shard_id == shard_id) else {
            continue;
        };
        if planned.targets.is_empty() {
            continue;
        }
        let per_target = (*dur_ms / (planned.targets.len() as u64)).max(1);
        for target in &planned.targets {
            observations.push((target.clone(), per_target));
        }
    }
    record_shard_duration_observations(config_dir, &observations)
}

/// Record worker timings, using elapsed time only for a single uncached legacy shard.
pub fn record_completed_job_shard_durations(
    config_dir: &Path,
    plan: &ShardedTestPlan,
    status: &JobStatusResponse,
    elapsed_ms: u64,
) -> Result<(), NodeError> {
    let completed_ids: Vec<(String, u64)> = status
        .shards
        .iter()
        .filter(|s| s.state == ShardState::Completed && !s.cache_hit)
        .filter_map(|s| {
            let duration = s
                .duration_ms
                .or_else(|| (status.shards.len() == 1).then_some(elapsed_ms))?;
            Some((s.shard_id.clone(), duration.max(1)))
        })
        .collect();
    record_plan_shard_durations(config_dir, plan, &completed_ids)
}

fn is_playwright_file(rel: &str) -> bool {
    let lower = rel.to_ascii_lowercase();
    let in_pw_dir = lower.starts_with("e2e/")
        || lower.contains("/e2e/")
        || lower.starts_with("playwright/")
        || lower.contains("/playwright/");
    in_pw_dir && is_vitest_file(rel)
}

fn collect_go_packages(files: &[(String, PathBuf, u64)]) -> Vec<TestTarget> {
    let mut test_pkg_weights: std::collections::BTreeMap<String, u64> =
        std::collections::BTreeMap::new();
    let mut any_go_weights: std::collections::BTreeMap<String, u64> =
        std::collections::BTreeMap::new();

    for (rel, _, len) in files {
        if !rel.ends_with(".go") {
            continue;
        }
        let pkg = match rel.rsplit_once('/') {
            Some((dir, _)) if !dir.is_empty() => format!("./{dir}"),
            _ => ".".to_owned(),
        };
        let entry = any_go_weights.entry(pkg.clone()).or_insert(0);
        *entry = entry.saturating_add(*len);
        if rel.ends_with("_test.go") {
            let t_entry = test_pkg_weights.entry(pkg).or_insert(0);
            *t_entry = t_entry.saturating_add(*len);
        }
    }

    let source = if test_pkg_weights.is_empty() {
        any_go_weights
    } else {
        test_pkg_weights
    };
    source
        .into_iter()
        .map(|(label, weight_bytes)| TestTarget {
            label,
            weight_bytes: weight_bytes.max(512),
        })
        .collect()
}

/// Discovers Cargo, Pytest, Vitest, Playwright, Go, and Generic test metadata in `dir`.
pub fn discover_test_input(
    dir: &Path,
    opts: &TestRunScanOptions,
) -> Result<TestDiscoveryInput, NodeError> {
    let mut files = Vec::new();
    walk_workspace_files_metadata(dir, dir, &mut files)?;
    files.sort_by(|a, b| a.0.cmp(&b.0));

    let rel_paths: Vec<String> = files.iter().map(|(rel, _, _)| rel.clone()).collect();

    let cargo_toml_path = dir.join("Cargo.toml");
    let has_cargo_toml = is_non_symlink_file(&cargo_toml_path);
    let cargo = if has_cargo_toml {
        let root_toml =
            read_bounded_text_file(&cargo_toml_path, MAX_MANIFEST_READ_BYTES).unwrap_or_default();
        let (root_pkg, member_globs) = parse_cargo_toml_summary(&root_toml);
        let workspace_crates = discover_cargo_workspace_crates(dir, &member_globs, &files);
        let root_weight_bytes = files
            .iter()
            .filter(|(rel, _, _)| rel.starts_with("src/") && rel.ends_with(".rs"))
            .map(|(_, _, len)| *len)
            .sum();
        let integration_tests = files
            .iter()
            .filter_map(|(rel, _, len)| {
                let stem = rel.strip_prefix("tests/")?.strip_suffix(".rs")?;
                if stem.contains('/') {
                    return None;
                }
                Some(TestTarget {
                    label: stem.to_owned(),
                    weight_bytes: *len,
                })
            })
            .collect();
        CargoDiscovery {
            workspace_crates,
            root_package_name: root_pkg,
            root_weight_bytes,
            integration_tests,
        }
    } else {
        CargoDiscovery::default()
    };

    let has_pytest_config = is_non_symlink_file(&dir.join("pyproject.toml"))
        || is_non_symlink_file(&dir.join("pytest.ini"))
        || is_non_symlink_dir(&dir.join("tests"));
    let pytest_files: Vec<TestTarget> = files
        .iter()
        .filter(|(rel, _, _)| is_pytest_file(rel))
        .map(|(rel, _, len)| TestTarget {
            label: rel.clone(),
            weight_bytes: *len,
        })
        .collect();
    let seen_uv_lock = files
        .iter()
        .any(|(rel, _, _)| rel == "uv.lock" || rel.ends_with("/uv.lock"));
    let python_runner = opts
        .python_runner
        .unwrap_or_else(|| detect_python_runner(dir, seen_uv_lock));

    let pkg_json_path = dir.join("package.json");
    let pkg_json_contents = read_bounded_text_file(&pkg_json_path, MAX_MANIFEST_READ_BYTES);
    let has_vitest_package_json = pkg_json_contents
        .as_deref()
        .is_some_and(package_json_uses_vitest)
        || [
            "vitest.config.ts",
            "vitest.config.mts",
            "vitest.config.js",
            "vitest.config.mjs",
        ]
        .iter()
        .any(|cfg| is_non_symlink_file(&dir.join(cfg)));
    let vitest_files: Vec<TestTarget> = files
        .iter()
        .filter(|(rel, _, _)| is_vitest_file(rel) && !is_playwright_file(rel))
        .map(|(rel, _, len)| TestTarget {
            label: rel.clone(),
            weight_bytes: *len,
        })
        .collect();

    let has_playwright_config = find_playwright_config(dir).is_some()
        || pkg_json_contents
            .as_deref()
            .is_some_and(package_json_uses_playwright)
        || files.iter().any(|(rel, _, _)| {
            let base = rel.rsplit('/').next().unwrap_or(rel);
            base.starts_with("playwright.config.")
        });
    let playwright_files: Vec<TestTarget> = if has_playwright_config {
        files
            .iter()
            .filter(|(rel, _, _)| is_playwright_file(rel))
            .map(|(rel, _, len)| TestTarget {
                label: rel.clone(),
                weight_bytes: *len,
            })
            .collect()
    } else {
        Vec::new()
    };

    let js_package_manager = opts
        .js_package_manager
        .unwrap_or_else(|| JsPackageManager::from_lockfiles(&rel_paths));

    let has_go_mod = is_non_symlink_file(&dir.join("go.mod"))
        || files
            .iter()
            .any(|(rel, _, _)| rel == "go.mod" || rel.ends_with("/go.mod"));
    let go_packages = if has_go_mod {
        collect_go_packages(&files)
    } else {
        Vec::new()
    };

    let nextest_available = Some(
        opts.nextest_available
            .unwrap_or_else(detect_cargo_nextest_available),
    );
    let duration_history = opts
        .duration_history
        .clone()
        .or_else(|| opts.config_dir.as_deref().map(load_shard_duration_history));

    Ok(TestDiscoveryInput {
        has_cargo_toml,
        cargo,
        use_nextest: opts.use_nextest,
        nextest_available,
        cargo_check: opts.cargo_check,
        cargo_clippy: opts.cargo_clippy,
        cargo_filter_args: opts.cargo_filter_args.clone(),
        has_pytest_config,
        pytest_files,
        python_runner,
        has_vitest_package_json,
        vitest_files,
        has_playwright_config,
        playwright_files,
        js_package_manager,
        prefer_native_sharding: opts.prefer_native_sharding,
        has_go_mod,
        go_packages,
        generic_command: opts.generic_command.clone(),
        duration_history,
    })
}

/// Scans `dir` for Cargo, Pytest, Vitest, Playwright, or Go test targets and builds a
/// deterministic sharded execution plan via `compute_core::workflows::plan_sharded_test_run`.
pub fn scan_and_plan_test_run(
    dir: &Path,
    framework: Option<TestFramework>,
    max_shards: usize,
    image: Option<&str>,
    no_cache: bool,
) -> Result<ShardedTestPlan, NodeError> {
    scan_and_plan_test_run_with_options(
        dir,
        framework,
        max_shards,
        image,
        no_cache,
        &TestRunScanOptions::default(),
    )
}

/// Extended variant of [`scan_and_plan_test_run`] supporting `cargo-nextest`, `--check`,
/// `--clippy`, `--filter`, `playwright`, `go`, generic `--shards 1..=64`, and `ShardDurationHistory`.
pub fn scan_and_plan_test_run_with_options(
    dir: &Path,
    framework: Option<TestFramework>,
    max_shards: usize,
    image: Option<&str>,
    no_cache: bool,
    opts: &TestRunScanOptions,
) -> Result<ShardedTestPlan, NodeError> {
    let discovery = discover_test_input(dir, opts)?;
    plan_sharded_test_run(framework, &discovery, max_shards, image, !no_cache)
        .map_err(|e| NodeError::InvalidInput(e.to_string()))
}

/// Computes a deterministic BLAKE3 fingerprint over all synced regular files in `dir`
/// (streaming in fixed 64 KiB chunks; skipping `.git`, `target`, `node_modules`, `.venv`,
/// `__pycache__`, and symlinks).
pub fn compute_workspace_fingerprint(dir: &Path) -> Result<String, NodeError> {
    let mut files = Vec::new();
    walk_workspace_files_metadata(dir, dir, &mut files)?;
    files.sort_by(|a, b| a.0.cmp(&b.0));

    let mut total_bytes = 0u64;
    let mut hasher = blake3::Hasher::new();
    let mut buf = vec![0u8; FINGERPRINT_CHUNK_BYTES];
    for (rel, path, _) in files {
        let Ok(meta) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.is_file() {
            continue;
        }
        let mut file = std::fs::File::open(&path).map_err(|source| NodeError::Io {
            context: "fingerprint workspace file",
            source,
        })?;
        hasher.update(&(rel.len() as u64).to_le_bytes());
        hasher.update(rel.as_bytes());
        loop {
            let n = file.read(&mut buf).map_err(|source| NodeError::Io {
                context: "read fingerprint workspace chunk",
                source,
            })?;
            if n == 0 {
                hasher.update(&0u64.to_le_bytes());
                break;
            }
            total_bytes = total_bytes.saturating_add(u64::try_from(n).unwrap_or(u64::MAX));
            if total_bytes > MAX_SYNC_BYTES {
                return Err(NodeError::InvalidInput(format!(
                    "workspace folder exceeds max size limit ({} MiB)",
                    MAX_SYNC_BYTES / (1024 * 1024)
                )));
            }
            hasher.update(&(n as u64).to_le_bytes());
            hasher.update(&buf[..n]);
        }
    }
    Ok(hasher.finalize().to_hex().to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine as _;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
    use compute_contracts::{CasDigest, JobState, ShardState, ShardStatusView};
    use compute_crypto::MAX_CHUNK_BYTES;
    use compute_crypto::build_merkle_manifest;

    #[derive(Default)]
    struct MemCas {
        blobs: std::sync::Mutex<HashMap<String, Vec<u8>>>,
    }

    impl CasTransport for MemCas {
        fn missing_chunks<'a>(
            &'a self,
            digests: Vec<String>,
        ) -> crate::client::BoxFuture<'a, Result<Vec<String>, NodeError>> {
            Box::pin(async move {
                let g = self.blobs.lock().expect("lock");
                Ok(digests.into_iter().filter(|d| !g.contains_key(d)).collect())
            })
        }

        fn put_chunk<'a>(
            &'a self,
            blake3_hex: &'a str,
            ciphertext: Vec<u8>,
        ) -> crate::client::BoxFuture<'a, Result<(), NodeError>> {
            Box::pin(async move {
                self.blobs
                    .lock()
                    .expect("lock")
                    .insert(blake3_hex.to_owned(), ciphertext);
                Ok(())
            })
        }

        fn get_chunk<'a>(
            &'a self,
            blake3_hex: &'a str,
        ) -> crate::client::BoxFuture<'a, Result<Vec<u8>, NodeError>> {
            Box::pin(async move {
                self.blobs
                    .lock()
                    .expect("lock")
                    .get(blake3_hex)
                    .cloned()
                    .ok_or_else(|| NodeError::Server {
                        status: 404,
                        code: "not_found".into(),
                        message: format!("missing blob {blake3_hex}"),
                    })
            })
        }
    }

    #[test]
    fn validate_single_job_request_rejects_empty_command_bad_target_and_bad_tilde_paths() {
        let empty = SubmitEncryptedJobRequest {
            command: Vec::new(),
            image: None,
            sync_dir: None,
            priority: JobPriority::Batch,
            target_device_id: None,
            timeout_secs: None,
            requires_gpu: false,
            min_vram_gib: None,
        };
        assert!(validate_single_job_request(&empty).is_err());

        let blank = SubmitEncryptedJobRequest {
            command: vec!["   ".into()],
            ..empty.clone()
        };
        assert!(validate_single_job_request(&blank).is_err());

        let bad_target = SubmitEncryptedJobRequest {
            command: vec!["echo".into(), "hi".into()],
            target_device_id: Some("../evil".into()),
            ..empty.clone()
        };
        assert!(validate_single_job_request(&bad_target).is_err());

        for bad_tilde in [
            "~//etc/out",
            r"~\\evil",
            r"~/C:\out",
            "~/../escape",
            "bad\0",
        ] {
            assert!(expand_safe_tilde_path(bad_tilde).is_err(), "{bad_tilde}");
            assert!(
                resolve_artifact_output_dir("job_ok_1", bad_tilde).is_err(),
                "{bad_tilde}"
            );
            let bad_sync = SubmitEncryptedJobRequest {
                command: vec!["echo".into()],
                sync_dir: Some(PathBuf::from(bad_tilde)),
                ..empty.clone()
            };
            assert!(
                validate_single_job_request(&bad_sync).is_err(),
                "{bad_tilde}"
            );
        }

        let missing_dir = std::env::temp_dir().join(format!("missing-{}", Uuid::new_v4()));
        assert!(verify_sync_dir_exists(&missing_dir).is_err());

        let ok = SubmitEncryptedJobRequest {
            command: vec!["cargo".into(), "test".into()],
            image: None,
            sync_dir: Some(PathBuf::from("~/projects/demo")),
            priority: JobPriority::Interactive,
            target_device_id: Some("node_01".into()),
            timeout_secs: Some(300),
            requires_gpu: true,
            min_vram_gib: Some(8),
        };
        let validated = validate_single_job_request(&ok).expect("valid");
        assert_eq!(validated.command, vec!["cargo", "test"]);
        assert_eq!(validated.image.as_deref(), Some(DEFAULT_CONTAINER_IMAGE));
        assert!(
            validated
                .sync_dir
                .as_ref()
                .is_some_and(|p| p.ends_with(Path::new("projects").join("demo")))
        );
        assert_eq!(validated.target_device_id.as_deref(), Some("node_01"));
        assert!(validated.requires_gpu);
        assert_eq!(validated.min_vram_bytes, 8 * GIB);

        let excessive_vram = SubmitEncryptedJobRequest {
            command: vec!["python3".into()],
            min_vram_gib: Some(MAX_MIN_VRAM_GIB + 1),
            ..empty.clone()
        };
        assert!(validate_single_job_request(&excessive_vram).is_err());

        for bad_img in ["-privileged", "bad image", "bad\nimage"] {
            let req = SubmitEncryptedJobRequest {
                command: vec!["echo".into()],
                image: Some(bad_img.into()),
                ..empty.clone()
            };
            assert!(validate_single_job_request(&req).is_err(), "{bad_img:?}");
        }
        let too_long_img = SubmitEncryptedJobRequest {
            command: vec!["echo".into()],
            image: Some("a".repeat(257)),
            ..empty.clone()
        };
        assert!(validate_single_job_request(&too_long_img).is_err());
    }

    #[test]
    fn collect_sync_dir_with_limits_enforces_file_and_byte_caps() {
        let dir = std::env::temp_dir().join(format!("orbyn-sync-cap-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).expect("mkdir");
        std::fs::write(dir.join("a.txt"), b"12345").expect("write a");
        std::fs::write(dir.join("b.txt"), b"67890").expect("write b");

        let mut out = Vec::new();
        let mut total = 0u64;
        let err_files = collect_sync_dir_with_limits(&dir, &dir, &mut out, 1, 1024, &mut total)
            .expect_err("file cap must fail");
        assert!(
            err_files.to_string().contains("max file limit"),
            "{err_files}"
        );

        out.clear();
        total = 0;
        let err_bytes = collect_sync_dir_with_limits(&dir, &dir, &mut out, 10, 8, &mut total)
            .expect_err("byte cap must fail");
        assert!(
            err_bytes.to_string().contains("max size limit"),
            "{err_bytes}"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn list_job_artifacts_previews_small_utf8_and_skips_large_or_binary_blobs() {
        let cas = MemCas::default();
        let job_key = JobKey::generate().expect("key");
        let account_id = "acct-art";
        let job_id = "job_art_1";

        let large_text = vec![b'x'; usize::try_from(MAX_ARTIFACT_PREVIEW_BYTES + 128).unwrap_or(0)];
        let binary_bytes = vec![0x89, b'P', b'N', b'G', 0x00, 0xff, 0x01];
        let json_bytes = br#"{"passed":12}"#;

        let inputs = vec![
            ManifestInputFile {
                path: "out/summary.json",
                executable: false,
                data: json_bytes,
            },
            ManifestInputFile {
                path: "out/image.png",
                executable: false,
                data: &binary_bytes,
            },
            ManifestInputFile {
                path: "out/large.log",
                executable: false,
                data: &large_text,
            },
        ];
        let (manifest, chunks) = build_merkle_manifest(&inputs, MAX_CHUNK_BYTES).expect("manifest");
        for chunk in chunks {
            let sealed = job_key
                .seal_chunk(account_id, job_id, &chunk.data)
                .expect("seal chunk");
            cas.put_chunk(&chunk.digest.blake3_hex, sealed.payload.to_bytes())
                .await
                .expect("put chunk");
        }
        let sealed_manifest = job_key
            .seal_manifest(account_id, job_id, &manifest)
            .expect("seal manifest");
        cas.put_chunk(&manifest.root_blake3_hex, sealed_manifest.to_bytes())
            .await
            .expect("put manifest");

        let status = JobStatusResponse {
            job_id: job_id.into(),
            submitter_device_id: "sub".into(),
            state: JobState::Completed,
            kind: JobKind::Single,
            priority: JobPriority::Batch,
            retry_policy: RetryPolicy::Idempotent,
            failure_policy: FailurePolicy::FailFast,
            manifest_digest: None,
            sealed_manifest: B64.encode(b""),
            manifest: None,
            wrapped_keys: Vec::new(),
            shards: vec![ShardStatusView {
                duration_ms: None,
                shard_id: "shard-0".into(),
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
            }],
            created_at: "2026-12-06T00:00:00Z".into(),
            completed_at: Some("2026-12-06T00:01:00Z".into()),
        };

        let listed = list_job_artifacts_with_clients(&cas, account_id, &status, &job_key, None)
            .await
            .expect("list artifacts");
        assert_eq!(listed.len(), 3);

        let by_path: HashMap<String, JobArtifactEntry> =
            listed.into_iter().map(|e| (e.path.clone(), e)).collect();
        assert_eq!(
            by_path["out/summary.json"].preview_text.as_deref(),
            Some(r#"{"passed":12}"#)
        );
        assert_eq!(by_path["out/image.png"].preview_text, None);
        assert_eq!(by_path["out/large.log"].preview_text, None);
        assert_eq!(
            by_path["out/large.log"].size_bytes,
            MAX_ARTIFACT_PREVIEW_BYTES + 128
        );

        // Inline auto-previews cap at MAX_INLINE_PREVIEWS (32) small entries while keeping all listed.
        let many_payloads: Vec<(String, Vec<u8>)> = (0..35)
            .map(|i| {
                (
                    format!("out/file_{i:02}.txt"),
                    format!("line {i}").into_bytes(),
                )
            })
            .collect();
        let many_inputs: Vec<ManifestInputFile<'_>> = many_payloads
            .iter()
            .map(|(p, b)| ManifestInputFile {
                path: p,
                executable: false,
                data: b,
            })
            .collect();
        let (many_manifest, many_chunks) =
            build_merkle_manifest(&many_inputs, MAX_CHUNK_BYTES).expect("many manifest");
        for chunk in many_chunks {
            let sealed = job_key
                .seal_chunk(account_id, job_id, &chunk.data)
                .expect("seal chunk");
            cas.put_chunk(&chunk.digest.blake3_hex, sealed.payload.to_bytes())
                .await
                .expect("put chunk");
        }
        let sealed_many_manifest = job_key
            .seal_manifest(account_id, job_id, &many_manifest)
            .expect("seal many");
        cas.put_chunk(
            &many_manifest.root_blake3_hex,
            sealed_many_manifest.to_bytes(),
        )
        .await
        .expect("put many manifest");
        let many_status = JobStatusResponse {
            shards: vec![ShardStatusView {
                output_digest: Some(CasDigest {
                    blake3_hex: many_manifest.root_blake3_hex,
                    size_bytes: many_manifest.total_bytes,
                }),
                ..status.shards[0].clone()
            }],
            ..status
        };
        let many_listed =
            list_job_artifacts_with_clients(&cas, account_id, &many_status, &job_key, None)
                .await
                .expect("list 35 artifacts");
        assert_eq!(many_listed.len(), 35);
        assert_eq!(
            many_listed
                .iter()
                .filter(|e| e.preview_text.is_some())
                .count(),
            MAX_INLINE_PREVIEWS
        );
    }

    struct StubAuthClient {
        expected_email: String,
    }

    impl EngineAuthClient for StubAuthClient {
        fn login<'a>(
            &'a self,
            email: &'a str,
            _password: &'a str,
            device_name: &'a str,
            hub_url: &'a str,
        ) -> crate::client::BoxFuture<'a, Result<StoredDeviceIdentity, NodeError>> {
            let expected = self.expected_email.clone();
            Box::pin(async move {
                assert_eq!(email, expected);
                Ok(StoredDeviceIdentity {
                    account_id: "acct-stub".into(),
                    device_id: "dev-stub".into(),
                    device_name: device_name.to_owned(),
                    email: email.to_owned(),
                    engine_url: "https://orbyn.dev".into(),
                    hub_url: hub_url.to_owned(),
                    session_token: "tok-secret".into(),
                    device_keys_b64: "c2lnYWdy".into(),
                })
            })
        }

        fn signup<'a>(
            &'a self,
            email: &'a str,
            _password: &'a str,
            device_name: &'a str,
            hub_url: &'a str,
            invite_code: Option<&'a str>,
        ) -> crate::client::BoxFuture<'a, Result<PendingSignupIdentity, NodeError>> {
            let expected = self.expected_email.clone();
            let invite_owned = invite_code.map(str::to_owned);
            Box::pin(async move {
                assert_eq!(email, expected);
                assert_eq!(invite_owned.as_deref(), Some("STAGING-INVITE"));
                Ok(PendingSignupIdentity {
                    signup_id: "signup-stub-1".into(),
                    email: email.to_owned(),
                    device_name: device_name.to_owned(),
                    engine_url: "https://orbyn.dev".into(),
                    hub_url: hub_url.to_owned(),
                    device_keys_b64: "c2lnYWdy".into(),
                })
            })
        }

        fn verify_email<'a>(
            &'a self,
            pending: &'a PendingSignupIdentity,
            code: &'a str,
        ) -> crate::client::BoxFuture<'a, Result<StoredDeviceIdentity, NodeError>> {
            Box::pin(async move {
                assert_eq!(pending.signup_id, "signup-stub-1");
                assert_eq!(code, "K7QM-R4TW");
                Ok(StoredDeviceIdentity {
                    account_id: "acct-verified".into(),
                    device_id: "dev-verified".into(),
                    device_name: pending.device_name.clone(),
                    email: pending.email.clone(),
                    engine_url: pending.engine_url.clone(),
                    hub_url: pending.hub_url.clone(),
                    session_token: "tok-verified".into(),
                    device_keys_b64: pending.device_keys_b64.clone(),
                })
            })
        }

        fn resend_verification_code<'a>(
            &'a self,
            signup_id: &'a str,
        ) -> crate::client::BoxFuture<'a, Result<(), NodeError>> {
            Box::pin(async move {
                assert_eq!(signup_id, "signup-stub-1");
                Ok(())
            })
        }

        fn list_devices<'a>(
            &'a self,
            _bearer_token: &'a str,
        ) -> crate::client::BoxFuture<'a, Result<Vec<crate::client::EngineDeviceRecord>, NodeError>>
        {
            Box::pin(async { Ok(Vec::new()) })
        }
    }

    #[tokio::test]
    async fn unit14_signup_redacts_secrets_validates_inputs_and_verifies_email() {
        let dir = std::env::temp_dir().join(format!("orbyn-signup-test-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).expect("mkdir");

        let req = SignUpDeviceRequest {
            email: "  NewUser@Orbyn.DEV  ".into(),
            password: "super-secret-signup-pw".into(),
            engine_url: "https://orbyn.dev/".into(),
            hub_url: "http://127.0.0.1:8080/".into(),
            device_name: Some("  dev-box  ".into()),
            invite_code: Some("  STAGING-INVITE  ".into()),
        };
        let dbg = format!("{req:?}");
        assert!(!dbg.contains("super-secret-signup-pw"));
        assert!(!dbg.contains("STAGING-INVITE"));
        assert!(dbg.contains("[REDACTED]"));

        // Invalid email or empty password or non-loopback http fails before Engine call.
        let mut bad = req.clone();
        bad.email = "not-an-email".into();
        let stub = StubAuthClient {
            expected_email: "newuser@orbyn.dev".into(),
        };
        assert!(matches!(
            signup_device_with_client(&dir, &stub, bad).await,
            Err(NodeError::InvalidInput(_))
        ));

        let summary = signup_device_with_client(&dir, &stub, req)
            .await
            .expect("signup");
        assert!(!summary.email_verified);
        assert_eq!(summary.email, "newuser@orbyn.dev");
        assert_eq!(summary.device_name, "dev-box");
        assert_eq!(
            load_pending_signup_email(&dir).as_deref(),
            Some("newuser@orbyn.dev")
        );
        assert!(
            FileKeyStore::new(dir.join("identity.json"))
                .load()
                .expect("load id")
                .is_none(),
            "identity.json must not be written before email verification"
        );

        resend_account_verification_with_client(&dir, &stub)
            .await
            .expect("resend");

        let verified = verify_account_email_with_client(&dir, &stub, "  K7QM-R4TW ")
            .await
            .expect("verify");
        assert!(verified.email_verified);
        assert_eq!(verified.account_id, "acct-verified");
        assert_eq!(verified.device_id, "dev-verified");
        assert!(load_pending_signup_email(&dir).is_none());
        let saved = FileKeyStore::new(dir.join("identity.json"))
            .load()
            .expect("load id")
            .expect("identity present");
        assert_eq!(saved.session_token, "tok-verified");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn login_device_validates_inputs_redacts_password_and_writes_and_clears_keystore() {
        let dir = std::env::temp_dir().join(format!("orbyn-login-test-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).expect("mkdir");

        let req = LoginDeviceRequest {
            email: "  User@Orbyn.DEV  ".into(),
            password: "super-secret-password".into(),
            engine_url: "https://orbyn.dev/".into(),
            hub_url: "http://127.0.0.1:8080/".into(),
            device_name: Some("  my-mac  ".into()),
        };
        let debug_str = format!("{req:?}");
        assert!(!debug_str.contains("super-secret-password"));
        assert!(debug_str.contains("[REDACTED]"));

        // Non-loopback http:// URL must fail validation before hitting Engine.
        let mut bad_req = req.clone();
        bad_req.hub_url = "http://evil.example.com".into();
        let err = login_device_with_client(
            &dir,
            &StubAuthClient {
                expected_email: "user@orbyn.dev".into(),
            },
            bad_req,
        )
        .await
        .expect_err("non-loopback http must fail");
        assert!(matches!(err, NodeError::InvalidInput(_)));

        let summary = login_device_with_client(
            &dir,
            &StubAuthClient {
                expected_email: "user@orbyn.dev".into(),
            },
            req,
        )
        .await
        .expect("login succeeds");
        assert_eq!(summary.account_id, "acct-stub");
        assert_eq!(summary.device_name, "my-mac");
        assert_eq!(summary.email, "user@orbyn.dev");
        assert_eq!(summary.hub_url, "http://127.0.0.1:8080");

        let loaded = FileKeyStore::new(dir.join("identity.json"))
            .load()
            .expect("load keystore")
            .expect("identity saved");
        assert_eq!(loaded.device_id, "dev-stub");

        // Logout with forget_keys=true clears identity.json even when daemon IPC is down.
        let msg = logout_device(&dir, "/tmp/nonexistent-orbyn-ipc.sock", true)
            .await
            .expect("logout clears local identity");
        assert!(msg.is_some());
        assert!(
            FileKeyStore::new(dir.join("identity.json"))
                .load()
                .expect("load after clear")
                .is_none()
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn unit12_scan_and_plan_test_run_and_workspace_fingerprint() {
        let dir = std::env::temp_dir().join(format!("orbyn-unit12-scan-{}", Uuid::new_v4()));
        std::fs::create_dir_all(dir.join("crates/alpha/src")).expect("alpha");
        std::fs::create_dir_all(dir.join("crates/beta/src")).expect("beta");
        std::fs::create_dir_all(dir.join(".venv/lib")).expect("venv");
        std::fs::create_dir_all(dir.join("target/debug")).expect("target");
        std::fs::write(
            dir.join("Cargo.toml"),
            "[workspace]\nmembers = [\"crates/*\"]\n",
        )
        .expect("root toml");
        std::fs::write(
            dir.join("crates/alpha/Cargo.toml"),
            "[package]\nname = \"alpha-crate\"\n",
        )
        .expect("alpha toml");
        std::fs::write(dir.join("crates/alpha/src/lib.rs"), b"pub fn a() {}\n").expect("alpha rs");
        std::fs::write(
            dir.join("crates/beta/Cargo.toml"),
            "[package]\nname = \"beta-crate\"\n",
        )
        .expect("beta toml");
        std::fs::write(
            dir.join("crates/beta/src/lib.rs"),
            b"pub fn b() { /* longer body */ }\n",
        )
        .expect("beta rs");
        // Ignored cache files must neither appear in tests nor affect fingerprint.
        std::fs::write(dir.join(".venv/lib/test_ignored.py"), b"assert False").expect("venv py");
        std::fs::write(dir.join("target/debug/bin"), b"junk").expect("target bin");

        let plan = scan_and_plan_test_run(&dir, None, 2, None, false).expect("plan");
        assert_eq!(plan.framework, TestFramework::Cargo);
        assert_eq!(plan.shards.len(), 2);

        let fp1 = compute_workspace_fingerprint(&dir).expect("fp1");
        std::fs::write(dir.join("target/debug/bin"), b"changed-ignored").expect("target change");
        let fp2 = compute_workspace_fingerprint(&dir).expect("fp2");
        assert_eq!(fp1, fp2, "ignored dirs must not alter fingerprint");

        std::fs::write(dir.join("crates/alpha/src/lib.rs"), b"pub fn a() { 1 }\n")
            .expect("source change");
        let fp3 = compute_workspace_fingerprint(&dir).expect("fp3");
        assert_ne!(fp1, fp3, "source edit must change fingerprint");

        // Traversal, Windows drive prefix, and absolute member patterns are safely ignored.
        let unsafe_crates = discover_cargo_workspace_crates(
            &dir,
            &[
                "../outside".into(),
                "/etc/evil".into(),
                r"C:\evil".into(),
                "../outside/*".into(),
            ],
            &[],
        );
        assert!(unsafe_crates.is_empty());

        // Manifests exceeding 2 MiB are ignored by read_bounded_text_file.
        let big_pkg = dir.join("big.json");
        std::fs::write(&big_pkg, vec![b' '; (2 * 1024 * 1024) + 8]).expect("write big");
        assert!(read_bounded_text_file(&big_pkg, MAX_MANIFEST_READ_BYTES).is_none());

        #[cfg(unix)]
        {
            let link_toml = dir.join("link.toml");
            std::os::unix::fs::symlink(dir.join("Cargo.toml"), &link_toml).expect("symlink");
            assert!(read_bounded_text_file(&link_toml, MAX_MANIFEST_READ_BYTES).is_none());
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn polyglot_discovery_and_shard_duration_history_balance_pytest_shards() {
        let dir = std::env::temp_dir().join(format!("orbyn-polyglot-test-{}", Uuid::new_v4()));
        let cfg_dir = dir.join("cfg");
        let py_dir = dir.join("py-ws");
        std::fs::create_dir_all(py_dir.join("tests")).expect("mkdir py");
        std::fs::create_dir_all(&cfg_dir).expect("mkdir cfg");
        std::fs::write(py_dir.join("uv.lock"), "version = 1\n").expect("uv.lock");
        std::fs::write(py_dir.join("pyproject.toml"), "[tool.pytest.ini_options]\n")
            .expect("pyproject");
        // Three equal-size files so without history LPT sees equal weights.
        for name in ["test_fast_a.py", "test_fast_b.py", "test_slow_c.py"] {
            std::fs::write(
                py_dir.join("tests").join(name),
                b"def test_ok(): assert True\n",
            )
            .expect("write py test");
        }

        let initial_plan = scan_and_plan_test_run_with_options(
            &py_dir,
            Some(TestFramework::Pytest),
            2,
            None,
            false,
            &TestRunScanOptions {
                config_dir: Some(cfg_dir.clone()),
                ..TestRunScanOptions::default()
            },
        )
        .expect("initial pytest plan");
        assert_eq!(initial_plan.framework, TestFramework::Pytest);
        assert_eq!(initial_plan.shards.len(), 2);
        assert!(initial_plan.shards[0].command.starts_with(&[
            "uv".to_owned(),
            "run".to_owned(),
            "pytest".to_owned()
        ]));

        // Record historical durations showing test_slow_c.py takes 60_000 ms while the other two are 1_000 ms.
        record_shard_duration_observations(
            &cfg_dir,
            &[
                ("tests/test_fast_a.py".to_owned(), 1_000),
                ("tests/test_fast_b.py".to_owned(), 1_000),
                ("tests/test_slow_c.py".to_owned(), 60_000),
            ],
        )
        .expect("record history");

        // Next plan loads ShardDurationHistory from config_dir and isolates test_slow_c.py onto its own shard!
        let balanced_plan = scan_and_plan_test_run_with_options(
            &py_dir,
            Some(TestFramework::Pytest),
            2,
            None,
            false,
            &TestRunScanOptions {
                config_dir: Some(cfg_dir.clone()),
                ..TestRunScanOptions::default()
            },
        )
        .expect("balanced pytest plan");
        assert_eq!(balanced_plan.shards.len(), 2);
        let slow_shard = balanced_plan
            .shards
            .iter()
            .find(|s| s.targets.contains(&"tests/test_slow_c.py".to_owned()))
            .expect("slow shard");
        assert_eq!(slow_shard.targets, vec!["tests/test_slow_c.py".to_owned()]);

        // Record completion from JobStatusResponse back into history.
        let fake_status = JobStatusResponse {
            job_id: "job-py-1".into(),
            state: JobState::Completed,
            shards: balanced_plan
                .shards
                .iter()
                .map(|s| ShardStatusView {
                    duration_ms: Some(6_000),
                    shard_id: s.shard_id.clone(),
                    shard_index: s.shard_index,
                    state: ShardState::Completed,
                    attempt: 1,
                    max_attempts: 2,
                    lease_id: Some(1),
                    assigned_device_id: Some("n1".into()),
                    output_digest: None,
                    exit_code: Some(0),
                    cache_hit: false,
                    cached_from_job_id: None,
                    cached_submitter_device_id: None,
                    cached_wrapped_keys: Vec::new(),
                    ..ShardStatusView::default()
                })
                .collect(),
            ..JobStatusResponse::default()
        };
        record_completed_job_shard_durations(&cfg_dir, &balanced_plan, &fake_status, 12_000)
            .expect("record completion");
        let reloaded = load_shard_duration_history(&cfg_dir);
        assert_eq!(reloaded.entries["tests/test_slow_c.py"].0, 43_800);

        // Verify nextest fallback, clippy/check, filter, playwright, go, generic --shards, and cache policy detection.
        let cargo_dir = dir.join("rust-ws");
        std::fs::create_dir_all(cargo_dir.join("src")).expect("mkdir rust");
        std::fs::write(
            cargo_dir.join("Cargo.toml"),
            "[package]\nname = \"demo\"\nversion = \"0.1.0\"\n",
        )
        .expect("cargo toml");
        std::fs::write(cargo_dir.join("src/lib.rs"), "pub fn x() {}\n").expect("lib.rs");
        let nextest_plan = scan_and_plan_test_run_with_options(
            &cargo_dir,
            None,
            2,
            None,
            false,
            &TestRunScanOptions {
                use_nextest: true,
                nextest_available: Some(true),
                cargo_clippy: true,
                cargo_filter_args: vec!["--nocapture".into()],
                ..TestRunScanOptions::default()
            },
        )
        .expect("nextest plan");
        assert_eq!(nextest_plan.framework, TestFramework::CargoNextest);
        assert!(
            nextest_plan.shards[0]
                .command
                .contains(&"--partition".to_owned())
        );
        assert!(
            nextest_plan
                .shards
                .last()
                .expect("clippy")
                .command
                .contains(&"clippy".to_owned())
        );

        let fallback_plan = scan_and_plan_test_run_with_options(
            &cargo_dir,
            None,
            2,
            None,
            false,
            &TestRunScanOptions {
                use_nextest: true,
                nextest_available: Some(false),
                cargo_check: true,
                ..TestRunScanOptions::default()
            },
        )
        .expect("cargo check fallback");
        assert_eq!(fallback_plan.framework, TestFramework::Cargo);
        assert!(
            fallback_plan.shards[0]
                .command
                .contains(&"check".to_owned())
        );

        let pw_dir = dir.join("pw-ws");
        std::fs::create_dir_all(pw_dir.join("e2e")).expect("mkdir pw");
        std::fs::write(pw_dir.join("pnpm-lock.yaml"), "").expect("pnpm");
        std::fs::write(pw_dir.join("playwright.config.ts"), "export default {};").expect("pw cfg");
        let pw_plan = scan_and_plan_test_run_with_options(
            &pw_dir,
            Some(TestFramework::Playwright),
            3,
            None,
            false,
            &TestRunScanOptions::default(),
        )
        .expect("playwright plan");
        assert_eq!(pw_plan.framework, TestFramework::Playwright);
        assert_eq!(pw_plan.shards.len(), 3);
        assert!(
            pw_plan.shards[1]
                .command
                .contains(&"--shard=2/3".to_owned())
        );

        let go_dir = dir.join("go-ws");
        std::fs::create_dir_all(go_dir.join("pkg/a")).expect("mkdir go a");
        std::fs::create_dir_all(go_dir.join("pkg/b")).expect("mkdir go b");
        std::fs::write(go_dir.join("go.mod"), "module example.com/demo\n").expect("go.mod");
        std::fs::write(go_dir.join("pkg/a/a_test.go"), "package a\n").expect("go a");
        std::fs::write(go_dir.join("pkg/b/b_test.go"), "package b\n").expect("go b");
        let go_plan = scan_and_plan_test_run_with_options(
            &go_dir,
            Some(TestFramework::GoTest),
            2,
            None,
            false,
            &TestRunScanOptions::default(),
        )
        .expect("go plan");
        assert_eq!(go_plan.framework, TestFramework::GoTest);
        assert_eq!(go_plan.shards.len(), 2);

        let generic_plan = scan_and_plan_test_run_with_options(
            &go_dir,
            Some(TestFramework::Generic),
            4,
            None,
            false,
            &TestRunScanOptions {
                generic_command: vec![
                    "runner".into(),
                    "--shard".into(),
                    "{shard_index}/{shard_count}".into(),
                ],
                ..TestRunScanOptions::default()
            },
        )
        .expect("generic plan");
        assert_eq!(generic_plan.framework, TestFramework::Generic);
        assert_eq!(generic_plan.shards.len(), 4);
        assert_eq!(
            generic_plan.shards[2].command,
            vec!["runner", "--shard", "3/4"]
        );
        assert_eq!(
            generic_plan.shards[2]
                .env
                .get("ORBYN_SHARD_INDEX")
                .map(String::as_str),
            Some("3")
        );
        assert_eq!(
            generic_plan.shards[2]
                .env
                .get("ORBYN_SHARD_COUNT")
                .map(String::as_str),
            Some("4")
        );

        let detected_policy = detect_default_cache_policy(
            &["Cargo.toml".into(), "web/pnpm-lock.yaml".into()],
            &["cargo".into(), "test".into()],
            "Orbyn/Repo",
        )
        .expect("detected policy");
        assert!(detected_policy.enabled);
        assert_eq!(detected_policy.scope_key.as_deref(), Some("orbyn-repo"));
        assert!(
            detected_policy
                .mounts
                .iter()
                .any(|m| m.env_var.as_deref() == Some("CARGO_TARGET_DIR"))
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn logout_forget_wipes_warm_caches_in_policy_data_dir() {
        let dir = std::env::temp_dir().join(format!("orbyn-logout-warm-{}", Uuid::new_v4()));
        let cfg_dir = dir.join("cfg");
        let data_dir = dir.join("data");
        std::fs::create_dir_all(&cfg_dir).expect("mkdir cfg");
        let pol = crate::policy::default_policy(data_dir.to_string_lossy().into_owned());
        crate::policy::save_policy(&cfg_dir.join("node-policy.toml"), &pol).expect("save policy");

        let warm = crate::warm_cache::WarmCacheStore::open(&data_dir).expect("open warm");
        let cache_pol = build_cache_policy(&[CacheEcosystem::Go], Some("demo"), None, false, None)
            .expect("cache pol");
        let prep = warm.prepare_mounts("acct-1", &cache_pol).expect("prepare");
        std::fs::write(prep.mounts[0].host_dir.join("a.bin"), b"123").expect("write");
        prep.release();
        assert!(data_dir.join("warm_caches").exists());

        let missing_ep = dir.join("missing.ipc").to_string_lossy().into_owned();
        logout_device(&cfg_dir, &missing_ep, true)
            .await
            .expect("logout");
        assert!(!data_dir.join("warm_caches").exists());

        let _ = std::fs::remove_dir_all(&dir);
    }
}
