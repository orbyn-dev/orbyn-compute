//! Shared authenticated client workflows for submitting encrypted jobs, inspecting
//! decrypted artifacts, and managing local job-key persistence across CLI and Desktop.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use compute_contracts::{
    FailurePolicy, JobKind, JobPriority, JobSpec, JobStatusResponse, RetryPolicy, SandboxKind,
    ShardConstraints, ShardEdge, ShardSpec, SubmitJobResponse,
};
use compute_crypto::{JobKey, ManifestInputFile};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::client::{
    CasTransport, EngineAuthClient, FileJobKeyStore, FileKeyStore, FilePeerCache, HttpEngineClient,
    HubHttpClient, KeyStore, StoredDeviceIdentity,
};
use crate::error::NodeError;
use crate::policy::load_policy;
use crate::worker::{
    DownloadedShardArtifacts, EncryptedShardCommand, EnginePeerResolver, PeerKeyResolver,
    download_and_verify_artifacts_with_keys, fetch_and_verify_entry_chunks, prepare_and_upload_job,
    resolve_shard_output_manifest, trusted_recipients_from_devices, verified_scoped_recipients,
};

pub const MAX_ID_LEN: usize = 128;
pub const MAX_ARTIFACT_PREVIEW_BYTES: u64 = 16 * 1024;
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

/// Collects regular workspace files under `root` for CAS upload, skipping VCS/build caches and symlinks.
pub fn collect_sync_dir(
    root: &Path,
    dir: &Path,
    out: &mut Vec<(String, bool, Vec<u8>)>,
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
        let name = entry.file_name();
        if name == ".git"
            || name == "target"
            || name == "node_modules"
            || name == ".orbyn"
            || name == ".orbyn-deps"
        {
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
            collect_sync_dir(root, &path, out)?;
        } else if meta.is_file() {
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

fn load_identity_required(config_dir: &Path) -> Result<StoredDeviceIdentity, NodeError> {
    FileKeyStore::new(config_dir.join("identity.json"))
        .load()?
        .ok_or_else(|| NodeError::Auth("not signed in; run `orbyn-compute login` first".into()))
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
    let keys = identity.decode_keys()?;
    let devices = engine.list_devices(&identity.session_token).await?;
    let _ = FilePeerCache::new(peer_cache_path).save_from_engine_devices(&devices);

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

    let mut synced: Vec<(String, bool, Vec<u8>)> = Vec::new();
    if let Some(sync_dir) = params.sync_dir {
        collect_sync_dir(sync_dir, sync_dir, &mut synced)?;
    }
    let input_refs: Vec<ManifestInputFile<'_>> = synced
        .iter()
        .map(|(path, exec, bytes)| ManifestInputFile {
            path,
            executable: *exec,
            data: bytes,
        })
        .collect();

    let job_id = format!("job_{}", Uuid::now_v7());
    let job = JobSpec {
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

    let (submit_req, job_key, _) = prepare_and_upload_job(
        &job,
        &keys,
        &recipients,
        &input_refs,
        &params.shard_commands,
        hub,
    )
    .await?;
    let resp = hub.submit_job(&submit_req).await?;
    FileJobKeyStore::new(key_dir).save_key(&resp.job_id, &job_key)?;
    Ok((resp, job_key))
}

/// Encrypts, uploads, and submits a job using local credentials under `config_dir`, storing the
/// resulting `JobKey` under `data_dir` (respecting `node-policy.toml`'s `data_dir` override).
pub async fn submit_encrypted_shards(
    config_dir: &Path,
    fallback_data_dir: &Path,
    params: SubmitEncryptedShardsParams<'_>,
) -> Result<(SubmitJobResponse, JobKey), NodeError> {
    let identity = load_identity_required(config_dir)?;
    let engine = HttpEngineClient::new(&identity.engine_url)?;
    let hub = HubHttpClient::new(&identity.hub_url, &identity.session_token)?;
    let key_dir = resolve_data_dir(&config_dir.join("node-policy.toml"), fallback_data_dir);
    let peer_cache_path = config_dir.join("known-peers.json");
    submit_encrypted_shards_with_clients(
        &identity,
        &engine,
        &hub,
        &peer_cache_path,
        &key_dir,
        params,
    )
    .await
}

/// Normalized, validated fields for submitting a single-shard encrypted container job.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ValidatedSingleJobRequest {
    pub command: Vec<String>,
    pub image: Option<String>,
    pub sync_dir: Option<PathBuf>,
    pub target_device_id: Option<String>,
}

/// Validates `req` before any network I/O and returns normalized single-shard submission components.
pub fn validate_single_job_request(
    req: &SubmitEncryptedJobRequest,
) -> Result<ValidatedSingleJobRequest, NodeError> {
    if req.command.is_empty() || req.command[0].trim().is_empty() {
        return Err(NodeError::InvalidInput("command cannot be empty".into()));
    }
    let sync_dir = match req.sync_dir.as_ref() {
        Some(dir) if !dir.as_os_str().is_empty() => {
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
            Some(dir.clone())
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
    Ok(ValidatedSingleJobRequest {
        command: req.command.clone(),
        image,
        sync_dir,
        target_device_id,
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
    } = validate_single_job_request(&req)?;
    let identity = load_identity_required(config_dir)?;
    let engine = HttpEngineClient::new(&identity.engine_url)?;
    let hub = HubHttpClient::new(&identity.hub_url, &identity.session_token)?;
    let key_dir = resolve_data_dir(&config_dir.join("node-policy.toml"), fallback_data_dir);
    let peer_cache_path = config_dir.join("known-peers.json");

    let shard_id = "shard-0".to_string();
    let timeout_secs = req.timeout_secs.map(u64::from);
    let shard = ShardSpec {
        shard_id: shard_id.clone(),
        shard_index: 0,
        constraints: ShardConstraints {
            sandbox: SandboxKind::Container,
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

    let (submit_resp, _) = submit_encrypted_shards_with_clients(
        &identity,
        &engine,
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
/// only for valid UTF-8 text files up to 16 KiB (`None` for binary or larger artifacts).
pub async fn list_job_artifacts_with_clients(
    cas: &dyn CasTransport,
    account_id: &str,
    status: &JobStatusResponse,
    job_key: &JobKey,
    peer_unwrapper: Option<(&str, &compute_crypto::DeviceKeys, &dyn PeerKeyResolver)>,
) -> Result<Vec<JobArtifactEntry>, NodeError> {
    let mut entries = Vec::new();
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
            let preview_text = if item.size_bytes <= MAX_ARTIFACT_PREVIEW_BYTES {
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
    let identity = load_identity_required(config_dir)?;
    let data_dir = resolve_data_dir(&config_dir.join("node-policy.toml"), fallback_data_dir);
    let hub = HubHttpClient::new(&identity.hub_url, &identity.session_token)?;
    let status = hub.get_job(job_id).await?;
    if status.shards.iter().all(|s| s.output_digest.is_none()) {
        return Ok(Vec::new());
    }
    let job_key = require_job_key_or_cached(&data_dir, &status)?;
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
/// `<Downloads>/orbyn-compute-<job_id>`, leading `~/` expands to home, and `..` / NUL are rejected.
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
    } else if let Some(rest) = trimmed
        .strip_prefix("~/")
        .or_else(|| trimmed.strip_prefix("~\\"))
    {
        let home = dirs::home_dir().ok_or_else(|| {
            NodeError::InvalidInput("cannot expand `~`: home directory unavailable".into())
        })?;
        home.join(rest)
    } else if trimmed == "~" {
        dirs::home_dir().ok_or_else(|| {
            NodeError::InvalidInput("cannot expand `~`: home directory unavailable".into())
        })?
    } else {
        PathBuf::from(trimmed)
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
    if let Ok(meta) = std::fs::symlink_metadata(output_dir) {
        if meta.file_type().is_symlink() {
            return Err(NodeError::InvalidInput(
                "refusing to write artifacts into a symlinked directory".into(),
            ));
        }
        if !meta.is_dir() {
            return Err(NodeError::InvalidInput(format!(
                "artifact destination `{}` exists and is not a directory",
                output_dir.display()
            )));
        }
    }

    let identity = load_identity_required(config_dir)?;
    let data_dir = resolve_data_dir(&config_dir.join("node-policy.toml"), fallback_data_dir);
    let hub = HubHttpClient::new(&identity.hub_url, &identity.session_token)?;
    let status = hub.get_job(job_id).await?;
    let job_key = require_job_key_or_cached(&data_dir, &status)?;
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
    fn validate_single_job_request_rejects_empty_command_bad_target_and_missing_dir() {
        let empty = SubmitEncryptedJobRequest {
            command: Vec::new(),
            image: None,
            sync_dir: None,
            priority: JobPriority::Batch,
            target_device_id: None,
            timeout_secs: None,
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

        let missing_dir = SubmitEncryptedJobRequest {
            command: vec!["echo".into()],
            sync_dir: Some(std::env::temp_dir().join(format!("missing-{}", Uuid::new_v4()))),
            ..empty.clone()
        };
        assert!(validate_single_job_request(&missing_dir).is_err());

        let ok = SubmitEncryptedJobRequest {
            command: vec!["cargo".into(), "test".into()],
            image: None,
            sync_dir: None,
            priority: JobPriority::Interactive,
            target_device_id: Some("node_01".into()),
            timeout_secs: Some(300),
        };
        let validated = validate_single_job_request(&ok).expect("valid");
        assert_eq!(validated.command, vec!["cargo", "test"]);
        assert_eq!(validated.image.as_deref(), Some(DEFAULT_CONTAINER_IMAGE));
        assert!(validated.sync_dir.is_none());
        assert_eq!(validated.target_device_id.as_deref(), Some("node_01"));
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
            wrapped_keys: Vec::new(),
            shards: vec![ShardStatusView {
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
    }
}
