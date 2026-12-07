//! Client-side incremental snapshot store (`snapshots.json`, `0600`) and derived-data cache.
//!
//! Strictly local to the submitting machine: never transmits plaintext file paths to Compute Hub,
//! and is wiped cleanly on `orbyn-compute logout --forget`.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use compute_contracts::SnapshotLineage;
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

/// Single persisted client-side workspace snapshot (lineage + local file hash map).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct StoredSnapshot {
    pub lineage: SnapshotLineage,
    /// Workspace-relative POSIX path -> BLAKE3 hex digest (strictly client-side; never sent to Hub).
    pub files: BTreeMap<String, String>,
}

/// Per-workspace snapshot history and cached incremental derived-data indices.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct WorkspaceSnapshotState {
    /// Ordered oldest-to-newest, capped at [`MAX_SNAPSHOTS_PER_WORKSPACE`].
    pub snapshots: Vec<StoredSnapshot>,
    pub file_test_index: FileTestTargetIndex,
    pub path_index: AffectedPathIndex,
}

/// Top-level JSON document persisted in `<config_dir>/snapshots.json` (`0600`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SnapshotStoreFile {
    pub schema_version: u32,
    /// Keyed by BLAKE3 hash of the canonicalized workspace path.
    pub workspaces: BTreeMap<String, WorkspaceSnapshotState>,
    pub shard_durations: ShardDurationHistory,
}

impl Default for SnapshotStoreFile {
    fn default() -> Self {
        Self {
            schema_version: SNAPSHOT_STORE_SCHEMA_VERSION,
            workspaces: BTreeMap::new(),
            shard_durations: ShardDurationHistory::empty(),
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

    pub fn load(&self) -> Result<SnapshotStoreFile, NodeError> {
        let Some(raw) = read_restricted_json_file(&self.path, "read snapshots.json")? else {
            return Ok(SnapshotStoreFile::default());
        };
        serde_json::from_str(&raw).map_err(NodeError::from)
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
    /// incrementally updates `FileTestTargetIndex` and `AffectedPathIndex`, appends the new
    /// [`StoredSnapshot`] (ring-capped to [`MAX_SNAPSHOTS_PER_WORKSPACE`]), persists
    /// `snapshots.json`, and returns the wire-safe [`SnapshotLineage`].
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

        let mut doc = self.load().unwrap_or_default();
        let ws_state = doc.workspaces.entry(ws_key).or_default();

        let (parent_snapshot_id, prev_files) = match ws_state.snapshots.last() {
            Some(prev) => (Some(prev.lineage.snapshot_id.clone()), &prev.files),
            None => (None, &BTreeMap::new()),
        };

        let changeset = SnapshotChangeset::diff_file_maps(prev_files, &file_map);
        let changed_files = u64::try_from(changeset.total_changed()).unwrap_or(u64::MAX);

        if let Ok(inv) = scan_affected_workspace(workspace_dir) {
            ws_state.file_test_index = ws_state
                .file_test_index
                .derive_incremental(&changeset, &inv);
        }
        ws_state.path_index = ws_state.path_index.derive_incremental(&changeset, &());

        let snapshot_id = format!("snap_{}", &Uuid::now_v7().simple().to_string()[..12]);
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

        ws_state.snapshots.push(StoredSnapshot {
            lineage: lineage.clone(),
            files: file_map,
        });
        if ws_state.snapshots.len() > MAX_SNAPSHOTS_PER_WORKSPACE {
            let overflow = ws_state.snapshots.len() - MAX_SNAPSHOTS_PER_WORKSPACE;
            ws_state.snapshots.drain(..overflow);
        }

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
                    .map(|ws| ws.snapshots.iter().map(|s| s.lineage.clone()).collect())
                    .unwrap_or_default()
            }
            None => doc
                .workspaces
                .values()
                .flat_map(|ws| ws.snapshots.iter().map(|s| s.lineage.clone()))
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
        let mut doc = self.load().unwrap_or_default();
        for (key, dur_ms) in observations {
            doc.shard_durations.record_observation(key, *dur_ms);
        }
        self.save(&doc)
    }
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
    if sha.len() == 40 && sha.bytes().all(|b| b.is_ascii_hexdigit()) {
        Some(sha)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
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

        // Record 70 snapshots to verify 64-entry ring cap and parent chaining.
        let mut prev_id = None;
        for i in 0..70u64 {
            let files = vec![(
                "crates/core/src/lib.rs".to_owned(),
                false,
                format!("pub const V: u64 = {i};").into_bytes(),
            )];
            let lin = store
                .record_workspace_snapshot(&ws_dir, &files, 1_000, 100)
                .expect("record snapshot");
            assert_eq!(lin.parent_snapshot_id, prev_id);
            assert_eq!(lin.changed_files, 1);
            assert_eq!(lin.bytes_transferred, 100);
            assert_eq!(lin.bytes_saved, 900);
            prev_id = Some(lin.snapshot_id);
        }

        let loaded = store.load().expect("load snapshots.json");
        let ws = loaded.workspaces.values().next().expect("workspace entry");
        assert_eq!(ws.snapshots.len(), MAX_SNAPSHOTS_PER_WORKSPACE);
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
}
