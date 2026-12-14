//! Local content-addressed blob cache with BLAKE3 verification, host disk guard, and LRU GC.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use compute_contracts::CacheStatusView;
use compute_crypto::CasIntegrityError;

use crate::error::NodeError;
use crate::platform::{host_free_disk_bytes, set_restrictive_file_permissions};
use crate::warm_cache::WarmCacheStore;

const MAX_WARM_DIGESTS: usize = 256;

/// Probe returning free bytes on the filesystem hosting `path`.
pub trait DiskSpaceProbe: Send + Sync {
    fn free_bytes(&self, path: &Path) -> u64;
}

/// Real OS disk probe backed by `sysinfo::Disks`.
#[derive(Clone, Copy, Debug, Default)]
pub struct SystemDiskProbe;

impl DiskSpaceProbe for SystemDiskProbe {
    fn free_bytes(&self, path: &Path) -> u64 {
        host_free_disk_bytes(path)
    }
}

#[derive(Clone, Debug)]
struct BlobMeta {
    size_bytes: u64,
    last_used_seq: u64,
}

#[derive(Debug, Default)]
struct CacheIndex {
    blobs: HashMap<String, BlobMeta>,
    pinned: HashMap<String, usize>,
    used_bytes: u64,
    seq: u64,
}

/// Local CAS store enforcing `max_storage_bytes` (LRU GC) and `min_free_disk_bytes` guard.
#[derive(Clone)]
pub struct CasStore {
    root: PathBuf,
    index: Arc<Mutex<CacheIndex>>,
    disk_probe: Arc<dyn DiskSpaceProbe>,
    warm_cache: WarmCacheStore,
}

fn validate_hex_digest(hex: &str) -> Result<(), NodeError> {
    let valid = hex.len() == 64 && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
    if !valid {
        return Err(NodeError::InvalidInput(format!(
            "invalid BLAKE3 hex digest `{hex}`"
        )));
    }
    Ok(())
}

impl CasStore {
    /// Opens or creates `<data_dir>/cas` and indexes existing blobs.
    pub fn open(data_dir: impl AsRef<Path>) -> Result<Self, NodeError> {
        Self::open_with_probe(data_dir, Arc::new(SystemDiskProbe))
    }

    /// Opens `<data_dir>/cas` with a custom [`DiskSpaceProbe`] (useful for deterministic tests).
    pub fn open_with_probe(
        data_dir: impl AsRef<Path>,
        disk_probe: Arc<dyn DiskSpaceProbe>,
    ) -> Result<Self, NodeError> {
        let root = data_dir.as_ref().join("cas");
        std::fs::create_dir_all(&root).map_err(|source| NodeError::Io {
            context: "create CAS directory",
            source,
        })?;

        let mut index = CacheIndex::default();
        for entry in std::fs::read_dir(&root).map_err(|source| NodeError::Io {
            context: "scan CAS directory",
            source,
        })? {
            let entry = entry.map_err(|source| NodeError::Io {
                context: "read CAS entry",
                source,
            })?;
            let meta = entry.metadata().map_err(|source| NodeError::Io {
                context: "stat CAS entry",
                source,
            })?;
            if !meta.is_file() {
                continue;
            }
            let name = entry.file_name();
            let Some(hex) = name.to_str() else {
                continue;
            };
            if validate_hex_digest(hex).is_err() {
                continue;
            }
            index.seq = index.seq.saturating_add(1);
            let size = meta.len();
            index.used_bytes = index.used_bytes.saturating_add(size);
            index.blobs.insert(
                hex.to_string(),
                BlobMeta {
                    size_bytes: size,
                    last_used_seq: index.seq,
                },
            );
        }

        let warm_cache =
            WarmCacheStore::open_with_probe(data_dir.as_ref(), Arc::clone(&disk_probe))?;

        Ok(Self {
            root,
            index: Arc::new(Mutex::new(index)),
            disk_probe,
            warm_cache,
        })
    }

    /// Returns the paired persistent [`WarmCacheStore`] sharing `<data_dir>`.
    pub fn warm_cache(&self) -> &WarmCacheStore {
        &self.warm_cache
    }

    fn blob_path(&self, hex: &str) -> PathBuf {
        self.root.join(hex)
    }

    pub fn data_dir(&self) -> &Path {
        self.root.parent().unwrap_or(&self.root)
    }

    /// Stores plaintext bytes after verifying `blake3::hash(bytes) == expected_hex`.
    pub fn put_verified(
        &self,
        expected_hex: &str,
        bytes: &[u8],
        max_storage_bytes: u64,
    ) -> Result<(), NodeError> {
        validate_hex_digest(expected_hex)?;
        let actual = blake3::hash(bytes).to_hex().to_string();
        if actual != expected_hex {
            return Err(CasIntegrityError::DigestMismatch {
                expected: expected_hex.to_string(),
                actual,
            }
            .into());
        }
        self.put_unverified_blob(expected_hex, bytes, max_storage_bytes)
    }

    /// Stores blob bytes (e.g. sealed ciphertext keyed by plaintext digest), evicting LRU blobs
    /// first if needed to stay within `max_storage_bytes`.
    pub fn put_unverified_blob(
        &self,
        blake3_hex: &str,
        bytes: &[u8],
        max_storage_bytes: u64,
    ) -> Result<(), NodeError> {
        validate_hex_digest(blake3_hex)?;
        let size = bytes.len() as u64;
        if size > max_storage_bytes {
            return Err(NodeError::InvalidInput(format!(
                "blob size {size} exceeds max_storage_bytes {max_storage_bytes}"
            )));
        }

        // Evict before writing so we stay within max_storage_bytes.
        let target_limit = max_storage_bytes.saturating_sub(size);
        let _ = self.evict_until_used_at_most(target_limit)?;

        let path = self.blob_path(blake3_hex);
        let tmp = self.root.join(format!("{blake3_hex}.tmp"));
        std::fs::write(&tmp, bytes).map_err(|source| NodeError::Io {
            context: "write temporary CAS blob",
            source,
        })?;
        set_restrictive_file_permissions(&tmp)?;
        std::fs::rename(&tmp, &path).map_err(|source| NodeError::Io {
            context: "commit CAS blob",
            source,
        })?;

        let mut guard = self
            .index
            .lock()
            .map_err(|_| NodeError::Ipc("CAS index lock poisoned".into()))?;
        guard.seq = guard.seq.saturating_add(1);
        let seq = guard.seq;
        if let Some(prev) = guard.blobs.insert(
            blake3_hex.to_string(),
            BlobMeta {
                size_bytes: size,
                last_used_seq: seq,
            },
        ) {
            guard.used_bytes = guard.used_bytes.saturating_sub(prev.size_bytes);
        }
        guard.used_bytes = guard.used_bytes.saturating_add(size);
        Ok(())
    }

    /// Reads plaintext blob bytes and verifies `blake3::hash(bytes) == expected_hex`.
    /// Drops corrupted blobs automatically before returning [`CasIntegrityError::DigestMismatch`].
    pub fn get_verified(&self, expected_hex: &str) -> Result<Vec<u8>, NodeError> {
        self.get_verified_timed(expected_hex)
            .map(|(bytes, _, _)| bytes)
    }

    /// Reads and verifies plaintext blob bytes, returning `(bytes, read_duration, verify_duration)`.
    pub fn get_verified_timed(
        &self,
        expected_hex: &str,
    ) -> Result<(Vec<u8>, std::time::Duration, std::time::Duration), NodeError> {
        let read_start = std::time::Instant::now();
        let bytes = self.get_raw(expected_hex)?;
        let read_dur = read_start.elapsed();

        let verify_start = std::time::Instant::now();
        let actual = blake3::hash(&bytes).to_hex().to_string();
        if actual != expected_hex {
            let _ = self.remove_blob(expected_hex);
            return Err(CasIntegrityError::DigestMismatch {
                expected: expected_hex.to_string(),
                actual,
            }
            .into());
        }
        let verify_dur = verify_start.elapsed();
        Ok((bytes, read_dur, verify_dur))
    }

    /// Reads raw bytes for `blake3_hex` and refreshes its LRU timestamp.
    pub fn get_raw(&self, blake3_hex: &str) -> Result<Vec<u8>, NodeError> {
        validate_hex_digest(blake3_hex)?;
        let bytes = std::fs::read(self.blob_path(blake3_hex)).map_err(|source| NodeError::Io {
            context: "read CAS blob",
            source,
        })?;
        let mut guard = self
            .index
            .lock()
            .map_err(|_| NodeError::Ipc("CAS index lock poisoned".into()))?;
        guard.seq = guard.seq.saturating_add(1);
        let seq = guard.seq;
        if let Some(meta) = guard.blobs.get_mut(blake3_hex) {
            meta.last_used_seq = seq;
        }
        Ok(bytes)
    }

    pub fn contains(&self, blake3_hex: &str) -> bool {
        if validate_hex_digest(blake3_hex).is_err() {
            return false;
        }
        self.blob_path(blake3_hex).exists()
    }

    /// Pins a digest so LRU GC will not evict it while an active job uses it.
    pub fn pin(&self, blake3_hex: &str) -> Result<(), NodeError> {
        validate_hex_digest(blake3_hex)?;
        let mut guard = self
            .index
            .lock()
            .map_err(|_| NodeError::Ipc("CAS index lock poisoned".into()))?;
        let count = guard.pinned.entry(blake3_hex.to_string()).or_insert(0);
        *count = count.saturating_add(1);
        Ok(())
    }

    /// Unpins a digest when the job finishes or is cancelled.
    pub fn unpin(&self, blake3_hex: &str) -> Result<(), NodeError> {
        let mut guard = self
            .index
            .lock()
            .map_err(|_| NodeError::Ipc("CAS index lock poisoned".into()))?;
        if let Some(count) = guard.pinned.get_mut(blake3_hex) {
            if *count <= 1 {
                guard.pinned.remove(blake3_hex);
            } else {
                *count -= 1;
            }
        }
        Ok(())
    }

    pub fn remove_blob(&self, blake3_hex: &str) -> Result<u64, NodeError> {
        validate_hex_digest(blake3_hex)?;
        let path = self.blob_path(blake3_hex);
        if path.exists() {
            std::fs::remove_file(&path).map_err(|source| NodeError::Io {
                context: "remove CAS blob",
                source,
            })?;
        }
        let mut guard = self
            .index
            .lock()
            .map_err(|_| NodeError::Ipc("CAS index lock poisoned".into()))?;
        if let Some(meta) = guard.blobs.remove(blake3_hex) {
            guard.used_bytes = guard.used_bytes.saturating_sub(meta.size_bytes);
            return Ok(meta.size_bytes);
        }
        Ok(0)
    }

    /// Checks whether host free disk space is below `min_free_disk_bytes`.
    pub fn disk_pressure(&self, min_free_disk_bytes: u64) -> bool {
        self.disk_probe.free_bytes(&self.root) < min_free_disk_bytes
    }

    /// Evicts oldest-used unpinned warm caches + CAS blobs to satisfy combined
    /// `max_storage_bytes`, `min_free_disk_bytes`, or an explicit `target_free_bytes` prune budget.
    /// Returns total reclaimed bytes.
    pub fn prune(
        &self,
        target_free_bytes: Option<u64>,
        max_storage_bytes: u64,
        min_free_disk_bytes: u64,
    ) -> Result<u64, NodeError> {
        let mut reclaimed = 0u64;

        let cas_used = self
            .index
            .lock()
            .map_err(|_| NodeError::Ipc("CAS index lock poisoned".into()))?
            .used_bytes;
        let warm_used = self.warm_cache.stats()?.total_bytes;
        let combined_used = cas_used.saturating_add(warm_used);
        if combined_used > max_storage_bytes {
            let excess = combined_used.saturating_sub(max_storage_bytes);
            let warm_goal = warm_used.saturating_sub(excess);
            reclaimed = reclaimed.saturating_add(self.warm_cache.prune_for_bytes(warm_goal)?);
            let remaining_warm = self.warm_cache.stats()?.total_bytes;
            let cas_goal = max_storage_bytes.saturating_sub(remaining_warm);
            reclaimed = reclaimed.saturating_add(self.evict_until_used_at_most(cas_goal)?);
        }

        if let Some(extra_free) = target_free_bytes {
            let warm_cur = self.warm_cache.stats()?.total_bytes;
            let warm_reclaimed = self
                .warm_cache
                .prune_for_bytes(warm_cur.saturating_sub(extra_free))?;
            reclaimed = reclaimed.saturating_add(warm_reclaimed);
            let remaining_extra = extra_free.saturating_sub(warm_reclaimed);
            if remaining_extra > 0 {
                let current_used = self
                    .index
                    .lock()
                    .map_err(|_| NodeError::Ipc("CAS index lock poisoned".into()))?
                    .used_bytes;
                let goal_used = current_used.saturating_sub(remaining_extra);
                reclaimed = reclaimed.saturating_add(self.evict_until_used_at_most(goal_used)?);
            }
        }

        let host_free = self.disk_probe.free_bytes(&self.root);
        if host_free < min_free_disk_bytes {
            let deficit = min_free_disk_bytes.saturating_sub(host_free);
            let warm_cur = self.warm_cache.stats()?.total_bytes;
            let warm_reclaimed = self
                .warm_cache
                .prune_for_bytes(warm_cur.saturating_sub(deficit))?;
            reclaimed = reclaimed.saturating_add(warm_reclaimed);
            let remaining_deficit = deficit.saturating_sub(warm_reclaimed);
            if remaining_deficit > 0 {
                let current_used = self
                    .index
                    .lock()
                    .map_err(|_| NodeError::Ipc("CAS index lock poisoned".into()))?
                    .used_bytes;
                let goal_used = current_used.saturating_sub(remaining_deficit);
                reclaimed = reclaimed.saturating_add(self.evict_until_used_at_most(goal_used)?);
            }
        }

        Ok(reclaimed)
    }

    fn evict_until_used_at_most(&self, max_used_bytes: u64) -> Result<u64, NodeError> {
        let candidates: Vec<(String, u64)> = {
            let guard = self
                .index
                .lock()
                .map_err(|_| NodeError::Ipc("CAS index lock poisoned".into()))?;
            if guard.used_bytes <= max_used_bytes {
                return Ok(0);
            }
            let mut list: Vec<(u64, String, u64)> = guard
                .blobs
                .iter()
                .filter(|(hex, _)| !guard.pinned.contains_key(*hex))
                .map(|(hex, meta)| (meta.last_used_seq, hex.clone(), meta.size_bytes))
                .collect();
            list.sort_by_key(|(seq, _, _)| *seq);
            let mut to_evict = Vec::new();
            let mut projected = guard.used_bytes;
            for (_, hex, size) in list {
                if projected <= max_used_bytes {
                    break;
                }
                projected = projected.saturating_sub(size);
                to_evict.push((hex, size));
            }
            to_evict
        };

        let mut reclaimed = 0u64;
        for (hex, _) in candidates {
            reclaimed = reclaimed.saturating_add(self.remove_blob(&hex)?);
        }
        Ok(reclaimed)
    }

    /// Returns a snapshot of current cache usage and disk-pressure state.
    pub fn status(
        &self,
        max_storage_bytes: u64,
        min_free_disk_bytes: u64,
    ) -> Result<CacheStatusView, NodeError> {
        let host_free = self.disk_probe.free_bytes(&self.root);
        let warm_stats = self.warm_cache.stats()?;
        let guard = self
            .index
            .lock()
            .map_err(|_| NodeError::Ipc("CAS index lock poisoned".into()))?;
        Ok(CacheStatusView {
            data_dir: self.data_dir().to_string_lossy().into_owned(),
            used_bytes: guard.used_bytes,
            max_storage_bytes,
            host_free_bytes: host_free,
            min_free_disk_bytes,
            blob_count: guard.blobs.len() as u64,
            disk_pressure: host_free < min_free_disk_bytes,
            warm_cache_bytes: warm_stats.total_bytes,
            warm_cache_entries: warm_stats.entry_count,
            warm_cache_pinned: warm_stats.pinned_count,
        })
    }

    /// Lists up to 256 most-recently-used cached BLAKE3 hex digests sorted lexically
    /// for scheduler warm-cache affinity reporting.
    pub fn warm_digests(&self) -> Vec<String> {
        let Ok(guard) = self.index.lock() else {
            return Vec::new();
        };
        let mut entries: Vec<(u64, &str)> = guard
            .blobs
            .iter()
            .map(|(hex, meta)| (meta.last_used_seq, hex.as_str()))
            .collect();
        entries.sort_unstable_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(b.1)));
        let mut digests: Vec<String> = entries
            .into_iter()
            .take(MAX_WARM_DIGESTS)
            .map(|(_, hex)| hex.to_owned())
            .collect();
        digests.sort();
        digests
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};
    use uuid::Uuid;

    struct MockDiskProbe {
        free: AtomicU64,
    }

    impl DiskSpaceProbe for MockDiskProbe {
        fn free_bytes(&self, _path: &Path) -> u64 {
            self.free.load(Ordering::Relaxed)
        }
    }

    fn temp_dir() -> PathBuf {
        std::env::temp_dir().join(format!("orbyn-cas-test-{}", Uuid::new_v4()))
    }

    #[test]
    fn lru_eviction_respects_pins_and_verifies_integrity() {
        let dir = temp_dir();
        let probe = Arc::new(MockDiskProbe {
            free: AtomicU64::new(100_000),
        });
        let store = CasStore::open_with_probe(&dir, probe.clone()).expect("open");

        let b1 = vec![1u8; 100];
        let h1 = blake3::hash(&b1).to_hex().to_string();
        let b2 = vec![2u8; 100];
        let h2 = blake3::hash(&b2).to_hex().to_string();
        let b3 = vec![3u8; 100];
        let h3 = blake3::hash(&b3).to_hex().to_string();

        store.put_verified(&h1, &b1, 250).expect("put 1");
        store.put_verified(&h2, &b2, 250).expect("put 2");

        // Touch h1 so h2 becomes LRU, and pin h2? Actually pin h1 and leave h2 unpinned.
        assert_eq!(store.get_verified(&h1).expect("get 1"), b1);
        store.pin(&h1).expect("pin h1");

        // Adding b3 (100 bytes) with max=250 evicts unpinned h2!
        store.put_verified(&h3, &b3, 250).expect("put 3");
        assert!(store.contains(&h1));
        assert!(!store.contains(&h2));
        assert!(store.contains(&h3));

        // Corrupt b3 on disk -> get_verified fails and removes corrupted blob
        std::fs::write(store.blob_path(&h3), vec![9u8; 100]).expect("corrupt");
        assert!(store.get_verified(&h3).is_err());
        assert!(!store.contains(&h3));

        // Simulate low host free space -> disk_pressure becomes true
        probe.free.store(500, Ordering::Relaxed);
        let status = store.status(250, 1000).expect("status");
        assert!(status.disk_pressure);

        // Unpin h1 and prune
        store.unpin(&h1).expect("unpin");
        let reclaimed = store.prune(None, 250, 1000).expect("prune");
        assert_eq!(reclaimed, 100);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn warm_digests_bounds_to_256_mru_sorted_lexically() {
        let dir = temp_dir();
        let probe = Arc::new(MockDiskProbe {
            free: AtomicU64::new(100_000_000),
        });
        let store = CasStore::open_with_probe(&dir, probe).expect("open");

        let mut inserted_hashes = Vec::new();
        for i in 0..270u32 {
            let data = i.to_le_bytes();
            let hex = blake3::hash(&data).to_hex().to_string();
            store
                .put_verified(&hex, &data, 10 * 1024 * 1024)
                .expect("put");
            inserted_hashes.push(hex);
        }

        // Touch the very first (oldest) blob so it becomes MRU and must survive the 256 cap.
        let touched = inserted_hashes[0].clone();
        let _ = store.get_verified(&touched).expect("touch oldest");

        let warm = store.warm_digests();
        assert_eq!(warm.len(), 256);
        assert!(
            warm.contains(&touched),
            "MRU touched digest must be retained"
        );
        assert!(
            !warm.contains(&inserted_hashes[1]),
            "oldest untouched digest must be excluded beyond 256 cap"
        );
        let mut sorted_copy = warm.clone();
        sorted_copy.sort();
        assert_eq!(warm, sorted_copy, "warm_digests must be sorted lexically");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn double_pin_single_unpin_keeps_blob_protected_from_lru_eviction() {
        let dir = temp_dir();
        let probe = Arc::new(MockDiskProbe {
            free: AtomicU64::new(100_000),
        });
        let store = CasStore::open_with_probe(&dir, probe).expect("open");

        let b1 = vec![1u8; 100];
        let h1 = blake3::hash(&b1).to_hex().to_string();
        let b2 = vec![2u8; 100];
        let h2 = blake3::hash(&b2).to_hex().to_string();
        let b3 = vec![3u8; 100];
        let h3 = blake3::hash(&b3).to_hex().to_string();

        store.put_verified(&h1, &b1, 200).expect("put 1");
        store.put_verified(&h2, &b2, 200).expect("put 2");

        // Two concurrent shards pin h1; one finishes and unpins h1.
        store.pin(&h1).expect("pin 1");
        store.pin(&h1).expect("pin 2");
        store.unpin(&h1).expect("single unpin");

        // h1 is older (LRU) than h2, but still has refcount=1 so b3 must evict h2 instead of h1.
        store.put_verified(&h3, &b3, 200).expect("put 3");
        assert!(
            store.contains(&h1),
            "h1 must stay protected while refcount=1"
        );
        assert!(!store.contains(&h2), "unpinned h2 must be evicted");
        assert!(store.contains(&h3));

        // Second unpin drops refcount to 0, allowing prune to evict h1.
        store.unpin(&h1).expect("second unpin");
        let reclaimed = store.prune(None, 100, 0).expect("prune");
        assert_eq!(reclaimed, 100);
        assert!(
            !store.contains(&h1),
            "h1 should be evicted once unpinned twice"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn coordinated_status_and_prune_include_warm_caches_and_respect_pins() {
        use compute_contracts::CacheEcosystem;
        use compute_core::cache_policy::build_cache_policy;

        let dir = temp_dir();
        let probe = Arc::new(MockDiskProbe {
            free: AtomicU64::new(100_000),
        });
        let store = CasStore::open_with_probe(&dir, probe).expect("open");

        let blob = vec![5u8; 200];
        let hex = blake3::hash(&blob).to_hex().to_string();
        store.put_verified(&hex, &blob, 10_000).expect("put cas");

        let pol_a = build_cache_policy(&[CacheEcosystem::Cxx], Some("repo-a"), None, false, None)
            .expect("pol a");
        let prep_a = store
            .warm_cache()
            .prepare_mounts("acct", &pol_a)
            .expect("prep a");
        std::fs::write(prep_a.mounts[0].host_dir.join("a.o"), vec![1u8; 300]).expect("write a");
        prep_a.release();

        let pol_b = build_cache_policy(&[CacheEcosystem::Go], Some("repo-b"), None, false, None)
            .expect("pol b");
        let prep_b = store
            .warm_cache()
            .prepare_mounts("acct", &pol_b)
            .expect("prep b");
        std::fs::write(prep_b.mounts[0].host_dir.join("b.a"), vec![2u8; 150]).expect("write b");

        // While prep_b is pinned, status reflects warm_cache_bytes, entries, and pinned count.
        let status = store.status(10_000, 1_000).expect("status");
        assert_eq!(status.used_bytes, 200);
        assert_eq!(status.warm_cache_bytes, 300);
        assert_eq!(status.warm_cache_entries, 3);
        assert_eq!(status.warm_cache_pinned, 2);

        // Prune combined usage to 200 bytes -> evicts unpinned warm cache (300 bytes) first,
        // leaving pinned prep_b and CAS blob intact.
        let reclaimed = store.prune(None, 200, 1_000).expect("prune");
        assert_eq!(reclaimed, 300);
        assert!(store.contains(&hex));

        prep_b.release();
        let status_after = store.status(10_000, 1_000).expect("status after");
        assert_eq!(status_after.warm_cache_bytes, 150);
        assert_eq!(status_after.warm_cache_pinned, 0);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
