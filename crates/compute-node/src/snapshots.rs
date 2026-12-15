//! Client-side incremental snapshot store (`snapshots.json`, `0600`) and derived-data cache.
//!
//! Strictly local to the submitting machine: never transmits plaintext file paths to Compute Hub,
//! and is wiped cleanly on `orbyn-compute logout --forget`.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use compute_contracts::SnapshotLineage;
use compute_core::affected::AffectedWorkspaceInventory;
use compute_core::derived::{
    AffectedPathIndex, DerivedData, FileTestTargetIndex, ShardDurationHistory, SnapshotChangeset,
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::affected::scan_affected_workspace;
use crate::client::{
    read_restricted_json_file, remove_restricted_json_file, write_restricted_json_file,
};
use crate::error::NodeError;

/// Schema version stored in `snapshots.json`.
pub const SNAPSHOT_STORE_SCHEMA_VERSION: u32 = 1;
/// Maximum number of snapshots retained per workspace (ring-capped).
pub const MAX_SNAPSHOTS_PER_WORKSPACE: usize = 64;
/// Maximum number of tracked workspaces retained in `snapshots.json` (LRU-capped).
pub const MAX_TRACKED_WORKSPACES: usize = 64;

/// Per-workspace snapshot history and cached incremental derived-data indices.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct WorkspaceSnapshotState {
    /// Ordered oldest-to-newest, capped at [`MAX_SNAPSHOTS_PER_WORKSPACE`].
    pub snapshots: Vec<SnapshotLineage>,
    /// Latest workspace-relative POSIX path -> BLAKE3 hex digest (stored once per workspace;
    /// strictly client-side and never transmitted to Compute Hub).
    pub latest_files: BTreeMap<String, String>,
    /// Deterministic BLAKE3 digest of the [`AffectedWorkspaceInventory`] used to compute
    /// `file_test_index`. When the inventory changes (e.g., `Cargo.toml` or `package.json` edits),
    /// `file_test_index` is recomputed via [`FileTestTargetIndex::compute_full`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inventory_digest: Option<String>,
    pub file_test_index: FileTestTargetIndex,
    pub path_index: AffectedPathIndex,
    /// Monotonic access sequence for deterministic LRU workspace eviction.
    pub last_access_seq: u64,
}

/// Top-level JSON document persisted in `<config_dir>/snapshots.json` (`0600`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SnapshotStoreFile {
    pub schema_version: u32,
    /// Keyed by BLAKE3 hash of the canonicalized workspace path (capped at
    /// [`MAX_TRACKED_WORKSPACES`] via LRU).
    pub workspaces: BTreeMap<String, WorkspaceSnapshotState>,
    pub shard_durations: ShardDurationHistory,
    pub next_workspace_seq: u64,
}

impl Default for SnapshotStoreFile {
    fn default() -> Self {
        Self {
            schema_version: SNAPSHOT_STORE_SCHEMA_VERSION,
            workspaces: BTreeMap::new(),
            shard_durations: ShardDurationHistory::empty(),
            next_workspace_seq: 0,
        }
    }
}

/// File-backed client-side snapshot & derived-data store (`<config_dir>/snapshots.json`).
#[derive(Clone, Debug)]
pub struct SnapshotStore {
    path: PathBuf,
}

impl SnapshotStore {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    pub fn for_config_dir(config_dir: &Path) -> Self {
        Self::new(config_dir.join("snapshots.json"))
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Loads `snapshots.json`, propagating I/O, symlink, permission, JSON, and unsupported
    /// `schema_version` errors strictly.
    pub fn load(&self) -> Result<SnapshotStoreFile, NodeError> {
        let Some(raw) = read_restricted_json_file(&self.path, "read snapshots.json")? else {
            return Ok(SnapshotStoreFile::default());
        };
        let doc: SnapshotStoreFile = serde_json::from_str(&raw)?;
        if doc.schema_version > SNAPSHOT_STORE_SCHEMA_VERSION {
            return Err(NodeError::InvalidInput(format!(
                "unsupported snapshots.json schema_version {} (max supported {})",
                doc.schema_version, SNAPSHOT_STORE_SCHEMA_VERSION
            )));
        }
        Ok(doc)
    }

    /// Loads `snapshots.json` for mutation: recovers with a warning specifically on corrupt JSON
    /// (`NodeError::Json`), while propagating I/O, symlink, permission, and unsupported
    /// `schema_version` errors.
    fn load_for_write(&self) -> Result<SnapshotStoreFile, NodeError> {
        match self.load() {
            Ok(doc) => Ok(doc),
            Err(NodeError::Json(err)) => {
                tracing::warn!(
                    path = %self.path.display(),
                    error = %err,
                    "corrupt snapshots.json; resetting local snapshot store"
                );
                Ok(SnapshotStoreFile::default())
            }
            Err(other) => Err(other),
        }
    }

    pub fn save(&self, doc: &SnapshotStoreFile) -> Result<(), NodeError> {
        let bytes = serde_json::to_vec_pretty(doc)?;
        write_restricted_json_file(&self.path, &bytes, "write snapshots.json")
    }

    /// Deletes `snapshots.json` (called on `orbyn-compute logout --forget`).
    pub fn delete(&self) -> Result<(), NodeError> {
        remove_restricted_json_file(&self.path, "remove snapshots.json")
    }

    /// Computes a [`SnapshotChangeset`] against the previous snapshot for `workspace_dir`,
    /// incrementally updates `FileTestTargetIndex` (recomputing in full when the workspace
    /// inventory changes) and `AffectedPathIndex`, appends the new [`SnapshotLineage`]
    /// (ring-capped to [`MAX_SNAPSHOTS_PER_WORKSPACE`]), persists `snapshots.json`, and returns
    /// the wire-safe [`SnapshotLineage`].
    pub fn record_workspace_snapshot(
        &self,
        workspace_dir: &Path,
        synced_files: &[(String, bool, Vec<u8>)],
        bytes_scanned: u64,
        bytes_uploaded: u64,
    ) -> Result<SnapshotLineage, NodeError> {
        let ws_key = workspace_key(workspace_dir);
        let mut file_map = BTreeMap::new();
        for (rel_path, _exec, bytes) in synced_files {
            let hex = blake3::hash(bytes).to_hex().to_string();
            file_map.insert(rel_path.clone(), hex);
        }

        let mut doc = self.load_for_write()?;
        doc.next_workspace_seq = doc.next_workspace_seq.saturating_add(1);
        let access_seq = doc.next_workspace_seq;
        let ws_state = doc.workspaces.entry(ws_key).or_default();
        ws_state.last_access_seq = access_seq;

        let parent_snapshot_id = ws_state.snapshots.last().map(|s| s.snapshot_id.clone());
        let changeset = SnapshotChangeset::diff_file_maps(&ws_state.latest_files, &file_map);
        let changed_files = u64::try_from(changeset.total_changed()).unwrap_or(u64::MAX);

        if let Ok(inv) = scan_affected_workspace(workspace_dir) {
            let inv_digest = compute_inventory_digest(&inv);
            if ws_state.inventory_digest.as_deref() == Some(inv_digest.as_str()) {
                ws_state.file_test_index = ws_state
                    .file_test_index
                    .derive_incremental(&changeset, &inv);
            } else {
                let all_paths: Vec<String> = file_map.keys().cloned().collect();
                ws_state.file_test_index = FileTestTargetIndex::compute_full(&all_paths, &inv);
                ws_state.inventory_digest = Some(inv_digest);
            }
        } else {
            // Never apply incremental changes to an index from a failed scan.
            ws_state.inventory_digest = None;
            ws_state.file_test_index = FileTestTargetIndex::empty();
        }
        ws_state.path_index = ws_state.path_index.derive_incremental(&changeset, &());
        ws_state.latest_files = file_map;

        let snapshot_id = format!("snap_{}", Uuid::now_v7());
        let git_commit_sha = probe_git_head_sha(workspace_dir);
        let bytes_saved = bytes_scanned.saturating_sub(bytes_uploaded);
        let created_at_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
            .unwrap_or(0);

        let lineage = SnapshotLineage {
            snapshot_id,
            parent_snapshot_id,
            git_commit_sha,
            changed_files,
            bytes_transferred: bytes_uploaded,
            bytes_saved,
            created_at_unix,
        };

        ws_state.snapshots.push(lineage.clone());
        if ws_state.snapshots.len() > MAX_SNAPSHOTS_PER_WORKSPACE {
            let overflow = ws_state.snapshots.len() - MAX_SNAPSHOTS_PER_WORKSPACE;
            ws_state.snapshots.drain(..overflow);
        }

        evict_lru_workspaces(&mut doc);
        self.save(&doc)?;
        Ok(lineage)
    }

    /// Lists recorded [`SnapshotLineage`] entries newest-first (filtered to `workspace_dir` when
    /// provided, or across all tracked workspaces when `None`).
    pub fn list_snapshots(
        &self,
        workspace_dir: Option<&Path>,
        limit: usize,
    ) -> Result<Vec<SnapshotLineage>, NodeError> {
        let doc = self.load()?;
        let mut items: Vec<SnapshotLineage> = match workspace_dir {
            Some(dir) => {
                let key = workspace_key(dir);
                doc.workspaces
                    .get(&key)
                    .map(|ws| ws.snapshots.clone())
                    .unwrap_or_default()
            }
            None => doc
                .workspaces
                .values()
                .flat_map(|ws| ws.snapshots.iter().cloned())
                .collect(),
        };
        items.sort_by(|a, b| {
            b.created_at_unix
                .cmp(&a.created_at_unix)
                .then_with(|| b.snapshot_id.cmp(&a.snapshot_id))
        });
        if limit > 0 && items.len() > limit {
            items.truncate(limit);
        }
        Ok(items)
    }

    /// Feeds completed `(shard_key, duration_ms)` observations into [`ShardDurationHistory`] and
    /// persists `snapshots.json`.
    pub fn record_shard_durations(&self, observations: &[(String, u64)]) -> Result<(), NodeError> {
        if observations.is_empty() {
            return Ok(());
        }
        let mut doc = self.load_for_write()?;
        for (key, dur_ms) in observations {
            doc.shard_durations.record_observation(key, *dur_ms);
        }
        self.save(&doc)
    }
}

fn evict_lru_workspaces(doc: &mut SnapshotStoreFile) {
    while doc.workspaces.len() > MAX_TRACKED_WORKSPACES {
        let oldest_key = doc
            .workspaces
            .iter()
            .min_by_key(|(_, ws)| ws.last_access_seq)
            .map(|(k, _)| k.clone());
        match oldest_key {
            Some(k) => {
                doc.workspaces.remove(&k);
            }
            None => break,
        }
    }
}

fn compute_inventory_digest(inv: &AffectedWorkspaceInventory) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"orbyn/affected-inventory/v3\0");
    hasher.update(&[
        u8::from(inv.has_root_cargo_toml),
        u8::from(inv.has_root_tsgo),
        u8::from(inv.has_root_eslint),
        inv.js_package_manager as u8,
        inv.python_runner as u8,
    ]);

    let mut cargo: Vec<(&str, &str, &str, bool, bool)> = inv
        .cargo_crates
        .iter()
        .map(|c| {
            (
                c.name.as_str(),
                c.dir.as_str(),
                c.manifest_path.as_str(),
                c.is_binary,
                c.is_lib,
            )
        })
        .collect();
    cargo.sort_unstable();
    hasher.update(&(cargo.len() as u64).to_le_bytes());
    for (name, dir, manifest, is_bin, is_lib) in cargo {
        for s in [name, dir, manifest] {
            hasher.update(&(s.len() as u64).to_le_bytes());
            hasher.update(s.as_bytes());
        }
        hasher.update(&[u8::from(is_bin), u8::from(is_lib)]);
    }

    hasher.update(&[u8::from(inv.cargo_dependents.is_some())]);
    if let Some(edges) = &inv.cargo_dependents {
        hasher.update(&(edges.len() as u64).to_le_bytes());
        for (name, users) in edges {
            hasher.update(&(users.len() as u64).to_le_bytes());
            for value in std::iter::once(name).chain(users) {
                hasher.update(&(value.len() as u64).to_le_bytes());
                hasher.update(value.as_bytes());
            }
        }
    }

    let mut vitest: Vec<(&str, &str, &str, bool, bool, bool)> = inv
        .vitest_projects
        .iter()
        .map(|v| {
            (
                v.name.as_str(),
                v.dir.as_str(),
                v.package_json_path.as_str(),
                v.has_tsc,
                v.has_tsgo,
                v.has_eslint,
            )
        })
        .collect();
    vitest.sort_unstable();
    hasher.update(&(vitest.len() as u64).to_le_bytes());
    for (name, dir, pkg, has_tsc, has_tsgo, has_eslint) in vitest {
        for s in [name, dir, pkg] {
            hasher.update(&(s.len() as u64).to_le_bytes());
            hasher.update(s.as_bytes());
        }
        hasher.update(&[u8::from(has_tsc), u8::from(has_tsgo), u8::from(has_eslint)]);
    }

    let mut playwright: Vec<(&str, &str, &str)> = inv
        .playwright_projects
        .iter()
        .map(|p| (p.name.as_str(), p.dir.as_str(), p.config_path.as_str()))
        .collect();
    playwright.sort_unstable();
    hasher.update(&(playwright.len() as u64).to_le_bytes());
    for (name, dir, cfg) in playwright {
        for s in [name, dir, cfg] {
            hasher.update(&(s.len() as u64).to_le_bytes());
            hasher.update(s.as_bytes());
        }
    }

    let mut pytest: Vec<(&str, &str)> = inv
        .pytest_projects
        .iter()
        .map(|p| (p.name.as_str(), p.dir.as_str()))
        .collect();
    pytest.sort_unstable();
    hasher.update(&(pytest.len() as u64).to_le_bytes());
    for (name, dir) in pytest {
        for s in [name, dir] {
            hasher.update(&(s.len() as u64).to_le_bytes());
            hasher.update(s.as_bytes());
        }
    }

    let mut go: Vec<(&str, &str, &str)> = inv
        .go_modules
        .iter()
        .map(|m| (m.name.as_str(), m.dir.as_str(), m.go_mod_path.as_str()))
        .collect();
    go.sort_unstable();
    hasher.update(&(go.len() as u64).to_le_bytes());
    for (name, dir, go_mod) in go {
        for s in [name, dir, go_mod] {
            hasher.update(&(s.len() as u64).to_le_bytes());
            hasher.update(s.as_bytes());
        }
    }

    hasher.finalize().to_hex().to_string()
}

fn workspace_key(workspace_dir: &Path) -> String {
    let canonical =
        std::fs::canonicalize(workspace_dir).unwrap_or_else(|_| workspace_dir.to_path_buf());
    blake3::hash(canonical.to_string_lossy().as_bytes())
        .to_hex()
        .to_string()
}

fn probe_git_head_sha(workspace_dir: &Path) -> Option<String> {
    let output = Command::new("git")
        .arg("-C")
        .arg(workspace_dir)
        .args(["rev-parse", "HEAD"])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let sha = String::from_utf8_lossy(&output.stdout).trim().to_owned();
    if (sha.len() == 40 || sha.len() == 64) && sha.bytes().all(|b| b.is_ascii_hexdigit()) {
        Some(sha)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use super::*;

    #[test]
    fn snapshot_store_persists_lineage_caps_at_64_and_deletes_on_forget() {
        let dir = std::env::temp_dir().join(format!("orbyn-snap-store-{}", Uuid::new_v4()));
        let cfg_dir = dir.join("cfg");
        let ws_dir = dir.join("ws");
        std::fs::create_dir_all(ws_dir.join("crates/core/src")).expect("mkdir");
        std::fs::write(
            ws_dir.join("crates/core/Cargo.toml"),
            "[package]\nname = \"core\"\nversion = \"0.1.0\"\n",
        )
        .expect("write cargo");

        let store = SnapshotStore::for_config_dir(&cfg_dir);

        // Record 70 back-to-back snapshots to verify unique full UUIDv7 IDs, non-self parent
        // chaining, and 64-entry ring cap.
        let mut prev_id: Option<String> = None;
        let mut seen_ids = HashSet::new();
        for i in 0..70u64 {
            let files = vec![(
                "crates/core/src/lib.rs".to_owned(),
                false,
                format!("pub const V: u64 = {i};").into_bytes(),
            )];
            let lin = store
                .record_workspace_snapshot(&ws_dir, &files, 1_000, 100)
                .expect("record snapshot");
            assert!(
                seen_ids.insert(lin.snapshot_id.clone()),
                "duplicate snapshot_id generated within same millisecond: {}",
                lin.snapshot_id
            );
            assert_eq!(lin.parent_snapshot_id, prev_id);
            assert_ne!(
                lin.parent_snapshot_id.as_deref(),
                Some(lin.snapshot_id.as_str()),
                "parent_snapshot_id must never equal snapshot_id"
            );
            assert_eq!(lin.changed_files, 1);
            assert_eq!(lin.bytes_transferred, 100);
            assert_eq!(lin.bytes_saved, 900);
            prev_id = Some(lin.snapshot_id);
        }

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(store.path())
                .expect("stat snapshots.json")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600, "snapshots.json must have 0600 permissions");
        }

        let loaded = store.load().expect("load snapshots.json");
        let ws = loaded.workspaces.values().next().expect("workspace entry");
        assert_eq!(ws.snapshots.len(), MAX_SNAPSHOTS_PER_WORKSPACE);
        assert_eq!(ws.latest_files.len(), 1);
        assert_eq!(
            ws.file_test_index
                .affected_targets_for_paths(&["crates/core/src/lib.rs".into()]),
            vec!["cargo:core".to_owned()]
        );
        assert_eq!(ws.path_index.total_files(), 1);

        let listed = store
            .list_snapshots(Some(&ws_dir), 5)
            .expect("list snapshots");
        assert_eq!(listed.len(), 5);
        assert_eq!(Some(listed[0].snapshot_id.clone()), prev_id);

        // Record shard durations and verify persistence.
        store
            .record_shard_durations(&[("crate-core".into(), 4_200)])
            .expect("record durations");
        let after_dur = store.load().expect("reload");
        assert_eq!(
            after_dur.shard_durations.estimate_ms("crate-core", 15_000),
            4_200
        );

        // Logout --forget cleanup removes snapshots.json cleanly.
        store.delete().expect("delete snapshots.json");
        assert!(!store.path().exists());
        assert!(
            store
                .load()
                .expect("empty after delete")
                .workspaces
                .is_empty()
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn snapshot_store_recomputes_file_test_index_when_inventory_changes() {
        let dir = std::env::temp_dir().join(format!("orbyn-snap-inv-{}", Uuid::new_v4()));
        let cfg_dir = dir.join("cfg");
        let ws_dir = dir.join("ws");
        std::fs::create_dir_all(ws_dir.join("crates/core/src")).expect("mkdir core");
        std::fs::create_dir_all(ws_dir.join("web/src")).expect("mkdir web");
        std::fs::write(
            ws_dir.join("crates/core/Cargo.toml"),
            "[package]\nname = \"core\"\nversion = \"0.1.0\"\n",
        )
        .expect("write cargo");

        let store = SnapshotStore::for_config_dir(&cfg_dir);
        let initial_files = vec![
            (
                "crates/core/src/lib.rs".to_owned(),
                false,
                b"pub fn a() {}".to_vec(),
            ),
            (
                "web/src/app.ts".to_owned(),
                false,
                b"export const x = 1;".to_vec(),
            ),
        ];
        store
            .record_workspace_snapshot(&ws_dir, &initial_files, 100, 100)
            .expect("record initial");

        let before = store.load().expect("load before");
        let ws_before = before.workspaces.values().next().expect("ws");
        assert_eq!(
            ws_before
                .file_test_index
                .affected_targets_for_paths(&["web/src/app.ts".into()]),
            ["cargo:core"],
            "unclassified inputs require the full Cargo fallback before web/package.json exists"
        );

        // Now add web/package.json without modifying web/src/app.ts itself.
        std::fs::write(
            ws_dir.join("web/package.json"),
            r#"{"name":"web","scripts":{"test":"vitest run"}}"#,
        )
        .expect("write package.json");
        let mut next_files = initial_files;
        next_files.push((
            "web/package.json".to_owned(),
            false,
            br#"{"name":"web","scripts":{"test":"vitest run"}}"#.to_vec(),
        ));
        store
            .record_workspace_snapshot(&ws_dir, &next_files, 150, 50)
            .expect("record after inventory change");

        let after = store.load().expect("load after");
        let ws_after = after.workspaces.values().next().expect("ws");
        assert_ne!(ws_before.inventory_digest, ws_after.inventory_digest);
        assert_eq!(
            ws_after
                .file_test_index
                .affected_targets_for_paths(&["web/src/app.ts".into()]),
            vec!["vitest:web".to_owned()],
            "unchanged web/src/app.ts must be reindexed when inventory changes"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn snapshot_store_strict_schema_version_corrupt_json_recovery_and_workspace_lru_cap() {
        let dir = std::env::temp_dir().join(format!("orbyn-snap-strict-{}", Uuid::new_v4()));
        let cfg_dir = dir.join("cfg");
        let ws_dir = dir.join("ws");
        std::fs::create_dir_all(&cfg_dir).expect("mkdir cfg");
        std::fs::create_dir_all(&ws_dir).expect("mkdir ws");
        let store = SnapshotStore::for_config_dir(&cfg_dir);

        // 1. Future schema_version is strictly rejected (never silently wiped).
        std::fs::write(store.path(), br#"{"schema_version": 999}"#).expect("write future schema");
        let load_err = store.load().expect_err("future schema must fail load");
        assert!(load_err.to_string().contains("schema_version 999"));
        let write_err = store
            .record_workspace_snapshot(&ws_dir, &[], 0, 0)
            .expect_err("future schema must fail write");
        assert!(write_err.to_string().contains("schema_version 999"));

        // 2. Corrupt JSON fails load() with NodeError::Json, but record_workspace_snapshot recovers.
        std::fs::write(store.path(), b"{not valid json").expect("write corrupt json");
        assert!(matches!(store.load(), Err(NodeError::Json(_))));
        let lin = store
            .record_workspace_snapshot(&ws_dir, &[("a.txt".into(), false, b"hi".to_vec())], 2, 2)
            .expect("corrupt JSON should recover on write");
        assert_eq!(lin.changed_files, 1);
        assert_eq!(store.load().expect("reloaded").workspaces.len(), 1);

        // 3. Exceeding MAX_TRACKED_WORKSPACES evicts least-recently-used workspaces.
        for i in 0..(MAX_TRACKED_WORKSPACES + 5) {
            let sub = dir.join(format!("ws-{i}"));
            std::fs::create_dir_all(&sub).expect("mkdir sub");
            store
                .record_workspace_snapshot(&sub, &[("f.txt".into(), false, b"x".to_vec())], 1, 1)
                .expect("record sub ws");
        }
        let capped = store.load().expect("load capped");
        assert_eq!(capped.workspaces.len(), MAX_TRACKED_WORKSPACES);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
