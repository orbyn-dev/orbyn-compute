//! Persistent node-local warm dependency & build cache store (`<data_dir>/warm_caches/`).
//!
//! Warm cache directories live strictly outside per-shard `workspace_dir`s so they survive
//! shard cleanup, are never uploaded as shard artifacts, and are wiped cleanly on `logout --forget`.

use std::collections::HashMap;
use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use compute_contracts::{CacheEcosystem, CacheMode, CacheMountPolicy, CacheMountSpec};
use compute_core::cache_policy::normalize_and_validate_policy;
use serde::{Deserialize, Serialize};

use crate::cache::{DiskSpaceProbe, SystemDiskProbe};
use crate::client::{read_restricted_json_file, write_restricted_json_file};
use crate::error::NodeError;

const GIB: u64 = 1024 * 1024 * 1024;
/// Default combined CAS + warm cache quota (20 GiB, matching `NodeCeiling::default()`).
pub const DEFAULT_MAX_STORAGE_BYTES: u64 = 20 * GIB;
/// Default minimum free host disk headroom (15 GiB, matching `NodeCeiling::default()`).
pub const DEFAULT_MIN_FREE_DISK_BYTES: u64 = 15 * GIB;

const WARM_CACHE_INDEX_SCHEMA_VERSION: u32 = 1;
const WARM_CACHE_KEY_DOMAIN: &[u8] = b"orbyn/warm-cache/v1\0";

/// Summary statistics for [`WarmCacheStore`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct WarmCacheStats {
    pub total_bytes: u64,
    pub entry_count: u64,
    pub pinned_count: u64,
}

/// Persistent metadata for one warm cache directory recorded in `index.json`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct WarmCacheIndexEntry {
    pub dir_name: String,
    pub account: String,
    pub scope_key: String,
    pub toolchain_tag: String,
    pub key: String,
    pub ecosystem: CacheEcosystem,
    pub last_used_unix: u64,
    pub last_used_seq: u64,
    pub bytes_estimate: u64,
    pub warmed: bool,
}

impl Default for WarmCacheIndexEntry {
    fn default() -> Self {
        Self {
            dir_name: String::new(),
            account: String::new(),
            scope_key: "default".to_owned(),
            toolchain_tag: "default".to_owned(),
            key: String::new(),
            ecosystem: CacheEcosystem::Custom,
            last_used_unix: 0,
            last_used_seq: 0,
            bytes_estimate: 0,
            warmed: false,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
struct WarmCacheIndexFile {
    schema_version: u32,
    next_seq: u64,
    entries: HashMap<String, WarmCacheIndexEntry>,
}

impl Default for WarmCacheIndexFile {
    fn default() -> Self {
        Self {
            schema_version: WARM_CACHE_INDEX_SCHEMA_VERSION,
            next_seq: 0,
            entries: HashMap::new(),
        }
    }
}

#[derive(Debug, Default)]
struct WarmCacheState {
    index: WarmCacheIndexFile,
    pinned: HashMap<String, usize>,
}

struct WarmCacheInner {
    root: PathBuf,
    index_path: PathBuf,
    state: Mutex<WarmCacheState>,
    disk_probe: Arc<dyn DiskSpaceProbe>,
}

/// Persistent warm-cache volume manager under `<data_dir>/warm_caches/`.
#[derive(Clone)]
pub struct WarmCacheStore {
    inner: Arc<WarmCacheInner>,
}

/// Single prepared host warm cache directory ready for [`ContainerRunner`] or [`ProcessRunner`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PreparedWarmMount {
    pub spec: CacheMountSpec,
    pub dir_name: String,
    pub host_dir: PathBuf,
    pub container_path: String,
    pub env_var: Option<String>,
    pub ecosystem: CacheEcosystem,
    pub read_only: bool,
}

/// RAII lease keeping all prepared warm cache directories pinned against LRU eviction
/// until the shard completes and artifacts are collected.
pub struct WarmCacheLease {
    store: WarmCacheStore,
    entries: Vec<(String, PathBuf)>,
    released: bool,
}

impl WarmCacheLease {
    /// Returns the pinned cache directory names held by this lease.
    pub fn dir_names(&self) -> Vec<&str> {
        self.entries.iter().map(|(d, _)| d.as_str()).collect()
    }

    /// Explicitly releases the lease, updating `last_used_unix`, byte estimates, and
    /// `WarmOnce` state in `index.json`. Idempotent with [`Drop`].
    pub fn release(mut self) {
        self.release_inner();
    }

    fn release_inner(&mut self) {
        if self.released {
            return;
        }
        self.released = true;
        if self.entries.is_empty() {
            return;
        }
        let entries = std::mem::take(&mut self.entries);
        let _ = self.store.release_pins(&entries);
    }
}

impl Drop for WarmCacheLease {
    fn drop(&mut self) {
        self.release_inner();
    }
}

/// Prepared warm cache mounts paired with their RAII [`WarmCacheLease`].
pub struct PreparedWarmCaches {
    pub mounts: Vec<PreparedWarmMount>,
    lease: WarmCacheLease,
}

impl PreparedWarmCaches {
    /// Returns `(env_var, host_dir)` pairs for [`ProcessRunner`].
    pub fn process_env(&self) -> Vec<(String, String)> {
        self.mounts
            .iter()
            .filter_map(|m| {
                m.env_var
                    .as_ref()
                    .map(|k| (k.clone(), m.host_dir.to_string_lossy().into_owned()))
            })
            .collect()
    }

    /// Returns `(env_var, container_path)` pairs for [`ContainerRunner`].
    pub fn container_env(&self) -> Vec<(String, String)> {
        self.mounts
            .iter()
            .filter_map(|m| {
                m.env_var
                    .as_ref()
                    .map(|k| (k.clone(), m.container_path.clone()))
            })
            .collect()
    }

    /// Returns `true` if any prepared mount belongs to `ecosystem`.
    pub fn has_ecosystem(&self, ecosystem: CacheEcosystem) -> bool {
        self.mounts.iter().any(|m| m.ecosystem == ecosystem)
    }

    /// Releases the underlying [`WarmCacheLease`], updating usage timestamps and byte sizes.
    pub fn release(self) {
        self.lease.release();
    }
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn is_valid_dir_hex(raw: &str) -> bool {
    raw.len() == 64 && raw.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn validate_account_id(account: &str) -> Result<&str, NodeError> {
    let trimmed = account.trim();
    if trimmed.is_empty()
        || trimmed.len() > 256
        || trimmed.chars().any(|c| c.is_control() || c == '\0')
    {
        return Err(NodeError::InvalidInput(format!(
            "invalid cache account identifier `{account}`"
        )));
    }
    Ok(trimmed)
}

/// Computes the deterministic 64-character BLAKE3 directory name for
/// `(account, scope_key_or_default, toolchain_tag_or_default, mount_key)`.
pub fn warm_cache_dir_name(
    account: &str,
    scope_key: Option<&str>,
    toolchain_tag: Option<&str>,
    mount_key: &str,
) -> String {
    let scope = scope_key
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("default");
    let tag = toolchain_tag
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("default");

    let mut hasher = blake3::Hasher::new();
    hasher.update(WARM_CACHE_KEY_DOMAIN);
    for field in [account.trim(), scope, tag, mount_key.trim()] {
        hasher.update(&(field.len() as u64).to_le_bytes());
        hasher.update(field.as_bytes());
    }
    hasher.finalize().to_hex().to_string()
}

/// Strips Windows `\\?\` / `\\?\UNC\` verbatim path prefixes so Docker Desktop accepts `-v` mounts.
pub fn strip_windows_verbatim_prefix(raw: &str) -> String {
    if let Some(unc) = raw.strip_prefix(r"\\?\UNC\") {
        format!(r"\\{unc}")
    } else if let Some(stripped) = raw.strip_prefix(r"\\?\") {
        stripped.to_owned()
    } else {
        raw.to_owned()
    }
}

/// Formats a host path cleanly for `docker run -v <host>:<container>`.
pub fn docker_bind_path(path: &Path) -> String {
    let raw = path.to_string_lossy();
    strip_windows_verbatim_prefix(&raw)
}

fn dir_has_entries(dir: &Path) -> bool {
    std::fs::read_dir(dir)
        .ok()
        .and_then(|mut it| it.next())
        .is_some()
}

/// Recursively estimates disk bytes inside `dir` (skipping symlinks).
pub fn dir_size_bytes(dir: &Path) -> u64 {
    let mut total = 0u64;
    let Ok(entries) = std::fs::read_dir(dir) else {
        return 0;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(meta) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_file() {
            total = total.saturating_add(meta.len());
        } else if meta.is_dir() {
            total = total.saturating_add(dir_size_bytes(&path));
        }
    }
    total
}

fn ensure_safe_warm_root(root: &Path) -> Result<(), NodeError> {
    match std::fs::symlink_metadata(root) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(NodeError::InvalidInput(format!(
                    "refusing to use symlink or non-directory warm cache root `{}`",
                    root.display()
                )));
            }
            Ok(())
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => std::fs::create_dir_all(root)
            .map_err(|source| NodeError::Io {
                context: "create warm_caches directory",
                source,
            }),
        Err(source) => Err(NodeError::Io {
            context: "stat warm_caches directory",
            source,
        }),
    }
}

impl WarmCacheStore {
    /// Opens or creates `<data_dir>/warm_caches` and loads `index.json`.
    pub fn open(data_dir: impl AsRef<Path>) -> Result<Self, NodeError> {
        Self::open_with_probe(data_dir, Arc::new(SystemDiskProbe))
    }

    /// Opens `<data_dir>/warm_caches` with a custom [`DiskSpaceProbe`].
    pub fn open_with_probe(
        data_dir: impl AsRef<Path>,
        disk_probe: Arc<dyn DiskSpaceProbe>,
    ) -> Result<Self, NodeError> {
        let root = data_dir.as_ref().join("warm_caches");
        ensure_safe_warm_root(&root)?;
        let index_path = root.join("index.json");

        let mut index = match read_restricted_json_file(&index_path, "read warm cache index")? {
            Some(raw) => match serde_json::from_str::<WarmCacheIndexFile>(&raw) {
                Ok(parsed) if parsed.schema_version <= WARM_CACHE_INDEX_SCHEMA_VERSION => parsed,
                Ok(parsed) => {
                    return Err(NodeError::InvalidInput(format!(
                        "unsupported warm cache index schema_version {}",
                        parsed.schema_version
                    )));
                }
                Err(err) => {
                    tracing::warn!(
                        path = %index_path.display(),
                        error = %err,
                        "corrupt warm cache index.json; rebuilding from disk"
                    );
                    WarmCacheIndexFile::default()
                }
            },
            None => WarmCacheIndexFile::default(),
        };

        // Drop stale entries whose directories no longer exist on disk.
        index.entries.retain(|dir_name, entry| {
            is_valid_dir_hex(dir_name)
                && entry.dir_name == *dir_name
                && root.join(dir_name).is_dir()
        });

        // Recover any orphaned hex directories not yet indexed.
        if let Ok(read_dir) = std::fs::read_dir(&root) {
            for entry in read_dir.flatten() {
                let path = entry.path();
                let Ok(meta) = std::fs::symlink_metadata(&path) else {
                    continue;
                };
                if meta.file_type().is_symlink() || !meta.is_dir() {
                    continue;
                }
                let name = entry.file_name();
                let Some(dir_name) = name.to_str() else {
                    continue;
                };
                if !is_valid_dir_hex(dir_name) {
                    continue;
                }
                index.entries.entry(dir_name.to_owned()).or_insert_with(|| {
                    index.next_seq = index.next_seq.saturating_add(1);
                    WarmCacheIndexEntry {
                        dir_name: dir_name.to_owned(),
                        account: "unknown".to_owned(),
                        scope_key: "default".to_owned(),
                        toolchain_tag: "default".to_owned(),
                        key: "recovered".to_owned(),
                        ecosystem: CacheEcosystem::Custom,
                        last_used_unix: now_unix_secs(),
                        last_used_seq: index.next_seq,
                        bytes_estimate: dir_size_bytes(&path),
                        warmed: dir_has_entries(&path),
                    }
                });
            }
        }

        let store = Self {
            inner: Arc::new(WarmCacheInner {
                root,
                index_path,
                state: Mutex::new(WarmCacheState {
                    index,
                    pinned: HashMap::new(),
                }),
                disk_probe,
            }),
        };
        Ok(store)
    }

    pub fn root_dir(&self) -> &Path {
        &self.inner.root
    }

    pub fn index_path(&self) -> &Path {
        &self.inner.index_path
    }

    fn save_index_locked(&self, index: &WarmCacheIndexFile) -> Result<(), NodeError> {
        let bytes = serde_json::to_vec_pretty(index)?;
        write_restricted_json_file(&self.inner.index_path, &bytes, "write warm cache index")
    }

    /// Validates `policy`, creates/resolves host directories under `<data_dir>/warm_caches/`,
    /// pins them with an RAII [`WarmCacheLease`], and returns [`PreparedWarmCaches`].
    pub fn prepare_mounts(
        &self,
        account: &str,
        policy: &CacheMountPolicy,
    ) -> Result<PreparedWarmCaches, NodeError> {
        let account = validate_account_id(account)?;
        let normalized = normalize_and_validate_policy(policy)
            .map_err(|e| NodeError::InvalidInput(e.to_string()))?;

        if !normalized.enabled || normalized.mounts.is_empty() {
            return Ok(PreparedWarmCaches {
                mounts: Vec::new(),
                lease: WarmCacheLease {
                    store: self.clone(),
                    entries: Vec::new(),
                    released: false,
                },
            });
        }

        ensure_safe_warm_root(&self.inner.root)?;

        let scope_str = normalized
            .scope_key
            .as_deref()
            .unwrap_or("default")
            .to_owned();
        let tag_str = normalized
            .toolchain_tag
            .as_deref()
            .unwrap_or("default")
            .to_owned();

        let now = now_unix_secs();
        let mut prepared = Vec::with_capacity(normalized.mounts.len());
        let mut lease_entries = Vec::with_capacity(normalized.mounts.len());

        {
            let mut guard = self
                .inner
                .state
                .lock()
                .map_err(|_| NodeError::Ipc("warm cache lock poisoned".into()))?;

            for spec in &normalized.mounts {
                let dir_name =
                    warm_cache_dir_name(account, Some(&scope_str), Some(&tag_str), &spec.key);
                let host_dir = self.inner.root.join(&dir_name);
                match std::fs::symlink_metadata(&host_dir) {
                    Ok(meta) => {
                        if meta.file_type().is_symlink() || !meta.is_dir() {
                            return Err(NodeError::InvalidInput(format!(
                                "warm cache path `{}` is a symlink or non-directory",
                                host_dir.display()
                            )));
                        }
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                        std::fs::create_dir_all(&host_dir).map_err(|source| NodeError::Io {
                            context: "create warm cache mount directory",
                            source,
                        })?;
                    }
                    Err(source) => {
                        return Err(NodeError::Io {
                            context: "stat warm cache mount directory",
                            source,
                        });
                    }
                }

                let populated = dir_has_entries(&host_dir);
                let existing_warmed = guard.index.entries.get(&dir_name).is_some_and(|e| e.warmed);

                let read_only = match spec.mode {
                    CacheMode::ReadOnly => true,
                    CacheMode::WarmOnce => normalized.read_only || existing_warmed || populated,
                    CacheMode::ReadWrite => normalized.read_only,
                };

                guard.index.next_seq = guard.index.next_seq.saturating_add(1);
                let seq = guard.index.next_seq;
                let existing_bytes = guard
                    .index
                    .entries
                    .get(&dir_name)
                    .map(|e| e.bytes_estimate)
                    .unwrap_or_else(|| {
                        if populated {
                            dir_size_bytes(&host_dir)
                        } else {
                            0
                        }
                    });

                guard.index.entries.insert(
                    dir_name.clone(),
                    WarmCacheIndexEntry {
                        dir_name: dir_name.clone(),
                        account: account.to_owned(),
                        scope_key: scope_str.clone(),
                        toolchain_tag: tag_str.clone(),
                        key: spec.key.clone(),
                        ecosystem: spec.ecosystem,
                        last_used_unix: now,
                        last_used_seq: seq,
                        bytes_estimate: existing_bytes,
                        warmed: existing_warmed || populated,
                    },
                );
                let count = guard.pinned.entry(dir_name.clone()).or_insert(0);
                *count = count.saturating_add(1);

                prepared.push(PreparedWarmMount {
                    spec: spec.clone(),
                    dir_name: dir_name.clone(),
                    host_dir: host_dir.clone(),
                    container_path: spec.container_path.clone(),
                    env_var: spec.env_var.clone(),
                    ecosystem: spec.ecosystem,
                    read_only,
                });
                lease_entries.push((dir_name, host_dir));
            }

            self.save_index_locked(&guard.index)?;
        }

        if let Some(max_bytes) = normalized.max_cache_bytes {
            let _ = self.prune_for_bytes(max_bytes);
        }

        Ok(PreparedWarmCaches {
            mounts: prepared,
            lease: WarmCacheLease {
                store: self.clone(),
                entries: lease_entries,
                released: false,
            },
        })
    }

    fn release_pins(&self, entries: &[(String, PathBuf)]) -> Result<(), NodeError> {
        let sizes: Vec<(String, u64, bool)> = entries
            .iter()
            .map(|(dir_name, path)| {
                let bytes = dir_size_bytes(path);
                let has_entries = dir_has_entries(path);
                (dir_name.clone(), bytes, has_entries)
            })
            .collect();

        let now = now_unix_secs();
        let mut guard = self
            .inner
            .state
            .lock()
            .map_err(|_| NodeError::Ipc("warm cache lock poisoned".into()))?;

        for (dir_name, bytes, has_entries) in sizes {
            if let Some(count) = guard.pinned.get_mut(&dir_name) {
                if *count <= 1 {
                    guard.pinned.remove(&dir_name);
                } else {
                    *count -= 1;
                }
            }
            guard.index.next_seq = guard.index.next_seq.saturating_add(1);
            let seq = guard.index.next_seq;
            if let Some(entry) = guard.index.entries.get_mut(&dir_name) {
                entry.last_used_unix = now;
                entry.last_used_seq = seq;
                entry.bytes_estimate = bytes;
                if has_entries {
                    entry.warmed = true;
                }
            }
        }
        self.save_index_locked(&guard.index)
    }

    /// Returns current warm cache usage statistics.
    pub fn stats(&self) -> Result<WarmCacheStats, NodeError> {
        let guard = self
            .inner
            .state
            .lock()
            .map_err(|_| NodeError::Ipc("warm cache lock poisoned".into()))?;
        let total_bytes = guard
            .index
            .entries
            .values()
            .fold(0u64, |acc, e| acc.saturating_add(e.bytes_estimate));
        let entry_count = u64::try_from(guard.index.entries.len()).unwrap_or(u64::MAX);
        let pinned_count = u64::try_from(guard.pinned.len()).unwrap_or(u64::MAX);
        Ok(WarmCacheStats {
            total_bytes,
            entry_count,
            pinned_count,
        })
    }

    /// Lists indexed warm cache entries sorted by `last_used_unix` descending.
    pub fn entries(&self) -> Result<Vec<WarmCacheIndexEntry>, NodeError> {
        let guard = self
            .inner
            .state
            .lock()
            .map_err(|_| NodeError::Ipc("warm cache lock poisoned".into()))?;
        let mut out: Vec<WarmCacheIndexEntry> = guard.index.entries.values().cloned().collect();
        out.sort_by(|a, b| {
            b.last_used_unix
                .cmp(&a.last_used_unix)
                .then_with(|| b.last_used_seq.cmp(&a.last_used_seq))
                .then_with(|| a.dir_name.cmp(&b.dir_name))
        });
        Ok(out)
    }

    /// Evicts LRU unpinned warm cache directories until `total_bytes <= max_bytes`.
    pub fn prune_for_bytes(&self, max_bytes: u64) -> Result<u64, NodeError> {
        let to_evict: Vec<(String, u64)> = {
            let guard = self
                .inner
                .state
                .lock()
                .map_err(|_| NodeError::Ipc("warm cache lock poisoned".into()))?;
            let total_bytes = guard
                .index
                .entries
                .values()
                .fold(0u64, |acc, e| acc.saturating_add(e.bytes_estimate));
            if total_bytes <= max_bytes {
                return Ok(0);
            }
            let mut candidates: Vec<&WarmCacheIndexEntry> = guard
                .index
                .entries
                .values()
                .filter(|e| !guard.pinned.contains_key(&e.dir_name))
                .collect();
            candidates.sort_by(|a, b| {
                a.last_used_unix
                    .cmp(&b.last_used_unix)
                    .then_with(|| a.last_used_seq.cmp(&b.last_used_seq))
                    .then_with(|| a.dir_name.cmp(&b.dir_name))
            });
            let mut projected = total_bytes;
            let mut list = Vec::new();
            for entry in candidates {
                if projected <= max_bytes {
                    break;
                }
                projected = projected.saturating_sub(entry.bytes_estimate);
                list.push((entry.dir_name.clone(), entry.bytes_estimate));
            }
            list
        };

        self.remove_entries(&to_evict)
    }

    /// Evicts oldest-used unpinned warm cache entries to satisfy `max_bytes`,
    /// `min_free_disk_bytes`, or an explicit `target_free_bytes` reclaim budget.
    pub fn prune(
        &self,
        target_free_bytes: Option<u64>,
        max_bytes: u64,
        min_free_disk_bytes: u64,
    ) -> Result<u64, NodeError> {
        let mut reclaimed = self.prune_for_bytes(max_bytes)?;

        if let Some(extra_free) = target_free_bytes {
            let cur = self.stats()?.total_bytes;
            let goal = cur.saturating_sub(extra_free);
            reclaimed = reclaimed.saturating_add(self.prune_for_bytes(goal)?);
        }

        let host_free = self.inner.disk_probe.free_bytes(&self.inner.root);
        if host_free < min_free_disk_bytes {
            let deficit = min_free_disk_bytes.saturating_sub(host_free);
            let cur = self.stats()?.total_bytes;
            let goal = cur.saturating_sub(deficit);
            reclaimed = reclaimed.saturating_add(self.prune_for_bytes(goal)?);
        }

        Ok(reclaimed)
    }

    /// Wipes all unpinned entries belonging to `account`.
    pub fn wipe_account(&self, account: &str) -> Result<u64, NodeError> {
        let trimmed = account.trim();
        let to_remove: Vec<(String, u64)> = {
            let guard = self
                .inner
                .state
                .lock()
                .map_err(|_| NodeError::Ipc("warm cache lock poisoned".into()))?;
            guard
                .index
                .entries
                .values()
                .filter(|e| e.account == trimmed && !guard.pinned.contains_key(&e.dir_name))
                .map(|e| (e.dir_name.clone(), e.bytes_estimate))
                .collect()
        };
        self.remove_entries(&to_remove)
    }

    /// Wipes all warm cache entries and removes `<data_dir>/warm_caches/` contents
    /// (called on `logout --forget`).
    pub fn wipe_all(&self) -> Result<u64, NodeError> {
        let mut guard = self
            .inner
            .state
            .lock()
            .map_err(|_| NodeError::Ipc("warm cache lock poisoned".into()))?;
        let mut reclaimed = 0u64;
        for entry in guard.index.entries.values() {
            reclaimed = reclaimed.saturating_add(entry.bytes_estimate);
        }
        guard.index = WarmCacheIndexFile::default();
        guard.pinned.clear();
        drop(guard);

        Self::wipe_dir(self.inner.root.parent().unwrap_or(&self.inner.root))?;
        Ok(reclaimed)
    }

    /// Deletes `<data_dir>/warm_caches` if present without creating new directories.
    pub fn wipe_dir(data_dir: &Path) -> Result<(), NodeError> {
        let root = data_dir.join("warm_caches");
        match std::fs::symlink_metadata(&root) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    std::fs::remove_file(&root).map_err(|source| NodeError::Io {
                        context: "remove warm_caches symlink",
                        source,
                    })?;
                } else if meta.is_dir() {
                    std::fs::remove_dir_all(&root).map_err(|source| NodeError::Io {
                        context: "remove warm_caches directory",
                        source,
                    })?;
                } else {
                    std::fs::remove_file(&root).map_err(|source| NodeError::Io {
                        context: "remove warm_caches file",
                        source,
                    })?;
                }
                Ok(())
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(source) => Err(NodeError::Io {
                context: "stat warm_caches directory",
                source,
            }),
        }
    }

    fn remove_entries(&self, candidates: &[(String, u64)]) -> Result<u64, NodeError> {
        if candidates.is_empty() {
            return Ok(0);
        }
        let mut reclaimed = 0u64;
        let mut removed_keys = Vec::with_capacity(candidates.len());
        for (dir_name, estimate) in candidates {
            if !is_valid_dir_hex(dir_name) {
                continue;
            }
            // Re-check pin state right before deleting on disk.
            {
                let guard = self
                    .inner
                    .state
                    .lock()
                    .map_err(|_| NodeError::Ipc("warm cache lock poisoned".into()))?;
                if guard.pinned.contains_key(dir_name) {
                    continue;
                }
            }
            let path = self.inner.root.join(dir_name);
            let actual_bytes = match std::fs::symlink_metadata(&path) {
                Ok(meta) if meta.is_dir() && !meta.file_type().is_symlink() => {
                    let measured = dir_size_bytes(&path);
                    std::fs::remove_dir_all(&path).map_err(|source| NodeError::Io {
                        context: "remove evicted warm cache directory",
                        source,
                    })?;
                    measured.max(*estimate)
                }
                Ok(_) => {
                    let _ = std::fs::remove_file(&path);
                    *estimate
                }
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => *estimate,
                Err(source) => {
                    return Err(NodeError::Io {
                        context: "inspect evicted warm cache directory",
                        source,
                    });
                }
            };
            reclaimed = reclaimed.saturating_add(actual_bytes);
            removed_keys.push(dir_name.clone());
        }

        if !removed_keys.is_empty() {
            let mut guard = self
                .inner
                .state
                .lock()
                .map_err(|_| NodeError::Ipc("warm cache lock poisoned".into()))?;
            for key in removed_keys {
                if !guard.pinned.contains_key(&key) {
                    guard.index.entries.remove(&key);
                }
            }
            self.save_index_locked(&guard.index)?;
        }
        Ok(reclaimed)
    }
}

/// Checks whether a binary name is executable on `path_var` (or `extra_dirs`).
pub fn find_tool_in_path(tool: &str, path_var: Option<&OsStr>, target_os: &str) -> Option<PathBuf> {
    let path_os = path_var?;
    let candidates: Vec<String> = if target_os == "windows" {
        vec![format!("{tool}.exe"), tool.to_owned()]
    } else {
        vec![tool.to_owned()]
    };
    for dir in std::env::split_paths(path_os) {
        for cand in &candidates {
            let full = dir.join(cand);
            if full.is_file() {
                return Some(full);
            }
        }
    }
    None
}

/// Probes host tools (`sccache`, and on Linux `mold` / `lld`) for native [`ProcessRunner`] Rust builds.
///
/// - Never overrides a user-set `RUSTC_WRAPPER` (whether passed in `existing_env` or host env).
/// - On Linux, appends `-C link-arg=-fuse-ld=mold` (or `lld`) to `RUSTFLAGS` only if `RUSTFLAGS`
///   does not already specify `-fuse-ld=`.
pub fn probe_rust_host_acceleration(existing_env: &[(String, String)]) -> Vec<(String, String)> {
    let host_wrapper = std::env::var("RUSTC_WRAPPER").ok();
    let host_rustflags = std::env::var("RUSTFLAGS").ok();
    let path_os = std::env::var_os("PATH");
    let target_os = if cfg!(target_os = "linux") {
        "linux"
    } else if cfg!(target_os = "windows") {
        "windows"
    } else {
        "macos"
    };
    probe_rust_host_acceleration_with(
        existing_env,
        host_wrapper.as_deref(),
        host_rustflags.as_deref(),
        path_os.as_deref(),
        target_os,
    )
}

pub(crate) fn probe_rust_host_acceleration_with(
    existing_env: &[(String, String)],
    host_rustc_wrapper: Option<&str>,
    host_rustflags: Option<&str>,
    path_var: Option<&OsStr>,
    target_os: &str,
) -> Vec<(String, String)> {
    let mut additions = Vec::new();

    let env_has_wrapper = existing_env.iter().any(|(k, _)| k == "RUSTC_WRAPPER");
    if !env_has_wrapper {
        if let Some(existing_host) = host_rustc_wrapper
            && !existing_host.trim().is_empty()
        {
            additions.push(("RUSTC_WRAPPER".to_owned(), existing_host.to_owned()));
        } else if find_tool_in_path("sccache", path_var, target_os).is_some() {
            additions.push(("RUSTC_WRAPPER".to_owned(), "sccache".to_owned()));
        }
    }

    if target_os == "linux" {
        let base_flags = existing_env
            .iter()
            .rev()
            .find(|(k, _)| k == "RUSTFLAGS")
            .map(|(_, v)| v.as_str())
            .or(host_rustflags)
            .unwrap_or("");

        if !base_flags.contains("-fuse-ld=") {
            let linker_flag = if find_tool_in_path("mold", path_var, target_os).is_some() {
                Some("-C link-arg=-fuse-ld=mold")
            } else if find_tool_in_path("ld.lld", path_var, target_os).is_some()
                || find_tool_in_path("lld", path_var, target_os).is_some()
            {
                Some("-C link-arg=-fuse-ld=lld")
            } else {
                None
            };
            if let Some(flag) = linker_flag {
                let merged = if base_flags.trim().is_empty() {
                    flag.to_owned()
                } else {
                    format!("{} {flag}", base_flags.trim())
                };
                additions.push(("RUSTFLAGS".to_owned(), merged));
            }
        }
    }

    additions
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU64, Ordering};

    use compute_core::cache_policy::build_cache_policy;
    use uuid::Uuid;

    use super::*;

    struct MockDiskProbe {
        free: AtomicU64,
    }

    impl DiskSpaceProbe for MockDiskProbe {
        fn free_bytes(&self, _path: &Path) -> u64 {
            self.free.load(Ordering::Relaxed)
        }
    }

    fn temp_dir(prefix: &str) -> PathBuf {
        std::env::temp_dir().join(format!("{prefix}-{}", Uuid::new_v4()))
    }

    #[test]
    fn prepare_mounts_hashes_outside_workspace_pins_against_lru_and_updates_on_release() {
        let dir = temp_dir("orbyn-warm-cache-pin");
        let probe = Arc::new(MockDiskProbe {
            free: AtomicU64::new(100 * GIB),
        });
        let store = WarmCacheStore::open_with_probe(&dir, probe).expect("open warm cache");

        let policy_a = build_cache_policy(
            &[CacheEcosystem::Go],
            Some("repo-a"),
            Some("go-1.24"),
            false,
            None,
        )
        .expect("policy a");
        let policy_b = build_cache_policy(
            &[CacheEcosystem::Cxx],
            Some("repo-b"),
            Some("clang-19"),
            false,
            None,
        )
        .expect("policy b");

        // Prepare & pin policy_a, write 512 bytes into its first mount, and keep lease pinned.
        let prep_a = store
            .prepare_mounts("acct-1", &policy_a)
            .expect("prepare a");
        assert_eq!(prep_a.mounts.len(), 2);
        assert!(prep_a.mounts[0].host_dir.starts_with(store.root_dir()));
        assert!(!prep_a.mounts[0].read_only);
        std::fs::write(prep_a.mounts[0].host_dir.join("build.bin"), vec![7u8; 512])
            .expect("write cache file");

        // Prepare & release policy_b with 256 bytes so it becomes unpinned.
        let prep_b = store
            .prepare_mounts("acct-1", &policy_b)
            .expect("prepare b");
        assert_eq!(prep_b.mounts.len(), 1);
        std::fs::write(prep_b.mounts[0].host_dir.join("cc.o"), vec![3u8; 256])
            .expect("write cc file");
        let b_dir = prep_b.mounts[0].host_dir.clone();
        prep_b.release();

        // While prep_a is pinned, pruning to 0 bytes must NEVER evict prep_a, only unpinned prep_b!
        let reclaimed = store.prune(None, 0, 0).expect("prune while a pinned");
        assert_eq!(reclaimed, 256);
        assert!(!b_dir.exists(), "unpinned entry must be evicted");
        assert!(
            prep_a.mounts[0].host_dir.exists(),
            "pinned entry must remain on disk"
        );

        let stats_pinned = store.stats().expect("stats while pinned");
        assert_eq!(stats_pinned.pinned_count, 2);
        assert_eq!(stats_pinned.entry_count, 2);

        // Release prep_a -> updates bytes_estimate, unpins, and allows pruning afterwards.
        let a0_dir = prep_a.mounts[0].host_dir.clone();
        prep_a.release();

        let stats_unpinned = store.stats().expect("stats after release");
        assert_eq!(stats_unpinned.pinned_count, 0);
        assert_eq!(stats_unpinned.total_bytes, 512);

        let reclaimed_after = store.prune(None, 0, 0).expect("prune after release");
        assert_eq!(reclaimed_after, 512);
        assert!(!a0_dir.exists(), "released entry must now be evictable");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(store.index_path())
                .expect("stat index.json")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600, "index.json must have 0600 permissions");
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn warm_once_and_read_only_modes_plus_validation_and_wipe() {
        let dir = temp_dir("orbyn-warm-cache-modes");
        let store = WarmCacheStore::open(&dir).expect("open warm cache");

        // Invalid container path must be rejected by normalize_and_validate_policy.
        let bad_policy = CacheMountPolicy {
            enabled: true,
            mounts: vec![CacheMountSpec {
                key: "bad".into(),
                ecosystem: CacheEcosystem::Custom,
                container_path: "/cache/../escape".into(),
                env_var: Some("BAD_CACHE".into()),
                mode: CacheMode::ReadWrite,
            }],
            ..CacheMountPolicy::default()
        };
        assert!(store.prepare_mounts("acct-1", &bad_policy).is_err());

        // WarmOnce starts writable when empty, then becomes read-only after populated & released.
        let warm_once_policy = CacheMountPolicy {
            enabled: true,
            scope_key: Some("orbyn/demo".into()),
            toolchain_tag: Some("node-22".into()),
            mounts: vec![
                CacheMountSpec {
                    key: "warm-once-store".into(),
                    ecosystem: CacheEcosystem::Node,
                    container_path: "/cache/warm-once".into(),
                    env_var: Some("PNPM_STORE_DIR".into()),
                    mode: CacheMode::WarmOnce,
                },
                CacheMountSpec {
                    key: "always-ro".into(),
                    ecosystem: CacheEcosystem::Node,
                    container_path: "/cache/ro".into(),
                    env_var: Some("npm_config_cache".into()),
                    mode: CacheMode::ReadOnly,
                },
            ],
            read_only: false,
            max_cache_bytes: None,
        };

        let first = store
            .prepare_mounts("acct-1", &warm_once_policy)
            .expect("first prepare");
        assert!(
            !first.mounts[0].read_only,
            "unwarmed WarmOnce starts writable"
        );
        assert!(
            first.mounts[1].read_only,
            "ReadOnly mount is always read-only"
        );
        std::fs::write(first.mounts[0].host_dir.join("pkg.tgz"), b"payload")
            .expect("populate warm once");
        first.release();

        let second = store
            .prepare_mounts("acct-1", &warm_once_policy)
            .expect("second prepare");
        assert!(
            second.mounts[0].read_only,
            "populated WarmOnce mount becomes read-only"
        );
        second.release();

        // Wipe removes everything cleanly.
        let wiped = store.wipe_all().expect("wipe all");
        assert_eq!(wiped, 7);
        assert!(!dir.join("warm_caches").exists());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn docker_bind_path_strips_windows_verbatim_unc_prefixes() {
        assert_eq!(
            strip_windows_verbatim_prefix(r"\\?\C:\Users\dev\warm_caches\abc"),
            r"C:\Users\dev\warm_caches\abc"
        );
        assert_eq!(
            strip_windows_verbatim_prefix(r"\\?\UNC\server\share\cache"),
            r"\\server\share\cache"
        );
        assert_eq!(
            strip_windows_verbatim_prefix("/var/lib/orbyn/warm_caches/abc"),
            "/var/lib/orbyn/warm_caches/abc"
        );
        assert_eq!(
            docker_bind_path(Path::new(r"\\?\D:\orbyn\cache")),
            r"D:\orbyn\cache"
        );
    }

    #[test]
    fn rust_host_acceleration_probes_sccache_and_linker_without_overriding_user_wrapper() {
        let dir = temp_dir("orbyn-rust-probe");
        std::fs::create_dir_all(&dir).expect("mkdir");
        std::fs::write(dir.join("sccache"), b"").expect("sccache");
        std::fs::write(dir.join("mold"), b"").expect("mold");
        let path_os = dir.as_os_str();

        // When unset, detects sccache and mold on linux.
        let linux_env = probe_rust_host_acceleration_with(&[], None, None, Some(path_os), "linux");
        assert!(linux_env.contains(&("RUSTC_WRAPPER".into(), "sccache".into())));
        assert!(linux_env.contains(&("RUSTFLAGS".into(), "-C link-arg=-fuse-ld=mold".into())));

        // Never overrides user-set RUSTC_WRAPPER in job env or host env.
        let user_env = vec![("RUSTC_WRAPPER".into(), "custom-wrapper".into())];
        let preserved =
            probe_rust_host_acceleration_with(&user_env, None, None, Some(path_os), "linux");
        assert!(!preserved.iter().any(|(k, _)| k == "RUSTC_WRAPPER"));

        let host_preserved = probe_rust_host_acceleration_with(
            &[],
            Some("ccache-rust"),
            None,
            Some(path_os),
            "macos",
        );
        assert_eq!(
            host_preserved,
            vec![("RUSTC_WRAPPER".into(), "ccache-rust".into())]
        );

        let _ = std::fs::remove_dir_all(&dir);
    }
}
