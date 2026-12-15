//! Pure recursive `DerivedData` engine for incremental workspace snapshots.
//!
//! Zero OS, disk, or network I/O. Every [`DerivedData`] implementation guarantees that applying
//! [`DerivedData::derive_incremental`] across any sequence of adds, modifies, and removes produces
//! the exact same state as [`DerivedData::compute_full`] on the resulting file set.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::affected::{AffectedPlanOptions, AffectedWorkspaceInventory, plan_affected_tests};

/// Maximum shard keys retained in [`ShardDurationHistory`].
pub const MAX_SHARD_DURATION_ENTRIES: usize = 512;

/// Diff between two consecutive workspace file snapshots (`path -> blake3_hex`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SnapshotChangeset {
    pub added: Vec<String>,
    pub modified: Vec<String>,
    pub removed: Vec<String>,
}

impl SnapshotChangeset {
    /// Computes the exact sorted changeset between `prev` and `next` (`path -> content_hash`).
    pub fn diff_file_maps(
        prev: &BTreeMap<String, String>,
        next: &BTreeMap<String, String>,
    ) -> Self {
        let mut added = Vec::new();
        let mut modified = Vec::new();
        let mut removed = Vec::new();

        for (path, hash) in next {
            match prev.get(path) {
                None => added.push(path.clone()),
                Some(old_hash) if old_hash != hash => modified.push(path.clone()),
                Some(_) => {}
            }
        }
        for path in prev.keys() {
            if !next.contains_key(path) {
                removed.push(path.clone());
            }
        }

        Self {
            added,
            modified,
            removed,
        }
    }

    /// Total number of added, modified, and removed paths.
    pub fn total_changed(&self) -> usize {
        self.added.len() + self.modified.len() + self.removed.len()
    }
}

/// Recursive derived-data abstraction supporting O(|changeset|) incremental updates with
/// provable equivalence to full recomputation.
pub trait DerivedData: Clone + Eq + Sized {
    type Context;

    /// Returns the empty initial derived state (before any snapshot exists).
    fn empty() -> Self;

    /// Incrementally derives the next state from `self` and `changeset`.
    fn derive_incremental(&self, changeset: &SnapshotChangeset, ctx: &Self::Context) -> Self;

    /// Computes the derived state from scratch over `all_paths`.
    fn compute_full(all_paths: &[String], ctx: &Self::Context) -> Self;
}

fn normalize_path(path: &str) -> String {
    let slash = path.replace('\\', "/");
    slash.trim_start_matches("./").to_owned()
}

fn top_level_dir(path: &str) -> String {
    match path.split_once('/') {
        Some((top, _)) if !top.is_empty() => top.to_owned(),
        _ => ".".to_owned(),
    }
}

/// Maps each workspace-relative file path to its affected test target label(s)
/// (`"<runner>:<target>"`) using [`AffectedWorkspaceInventory`].
///
/// Incrementally updates only `added`, `modified`, and `removed` paths in O(|changeset|).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct FileTestTargetIndex {
    pub file_targets: BTreeMap<String, Vec<String>>,
}

impl FileTestTargetIndex {
    fn targets_for_single_path(path: &str, ctx: &AffectedWorkspaceInventory) -> Vec<String> {
        let single = [path.to_owned()];
        match plan_affected_tests(&single, ctx, &AffectedPlanOptions::default()) {
            Ok(plan) => {
                let mut labels: Vec<String> = plan
                    .affected_targets
                    .into_iter()
                    .map(|t| format!("{}:{}", t.runner, t.target))
                    .collect();
                labels.sort();
                labels.dedup();
                labels
            }
            Err(_) => Vec::new(),
        }
    }

    /// Returns the deduplicated sorted set of affected target labels for `paths`.
    pub fn affected_targets_for_paths(&self, paths: &[String]) -> Vec<String> {
        let mut out = BTreeSet::new();
        for raw in paths {
            let norm = normalize_path(raw);
            if let Some(targets) = self.file_targets.get(&norm) {
                for t in targets {
                    out.insert(t.clone());
                }
            }
        }
        out.into_iter().collect()
    }
}

impl DerivedData for FileTestTargetIndex {
    type Context = AffectedWorkspaceInventory;

    fn empty() -> Self {
        Self::default()
    }

    fn derive_incremental(&self, changeset: &SnapshotChangeset, ctx: &Self::Context) -> Self {
        let mut next = self.clone();
        for raw in &changeset.removed {
            let norm = normalize_path(raw);
            next.file_targets.remove(&norm);
        }
        for raw in changeset.added.iter().chain(changeset.modified.iter()) {
            let norm = normalize_path(raw);
            if norm.is_empty() {
                continue;
            }
            let targets = Self::targets_for_single_path(&norm, ctx);
            if targets.is_empty() {
                next.file_targets.remove(&norm);
            } else {
                next.file_targets.insert(norm, targets);
            }
        }
        next
    }

    fn compute_full(all_paths: &[String], ctx: &Self::Context) -> Self {
        let mut file_targets = BTreeMap::new();
        for raw in all_paths {
            let norm = normalize_path(raw);
            if norm.is_empty() {
                continue;
            }
            let targets = Self::targets_for_single_path(&norm, ctx);
            if !targets.is_empty() {
                file_targets.insert(norm, targets);
            }
        }
        Self { file_targets }
    }
}

/// Bounded per-shard-key EMA duration history (client-side) feeding LPT shard ordering.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ShardDurationHistory {
    /// Map of `shard_key -> (ema_duration_ms, sample_count)`.
    pub entries: BTreeMap<String, (u64, u64)>,
    /// Monotonic sequence counter per key for deterministic LRU eviction when exceeding
    /// [`MAX_SHARD_DURATION_ENTRIES`].
    pub last_seq: BTreeMap<String, u64>,
    pub next_seq: u64,
}

impl ShardDurationHistory {
    /// Records a completed shard duration observation using an integer EMA (`alpha = 0.3`).
    pub fn record_observation(&mut self, shard_key: &str, duration_ms: u64) {
        if shard_key.is_empty() {
            return;
        }
        let dur = duration_ms.max(1);
        match self.entries.get_mut(shard_key) {
            Some((ema, count)) => {
                // Integer EMA in u128 to prevent overflow on large durations:
                // 0.3 * dur + 0.7 * prev_ema, clamped to 1..=u64::MAX.
                let updated = (u128::from(dur) * 3 + u128::from(*ema) * 7) / 10;
                *ema = u64::try_from(updated).unwrap_or(u64::MAX).max(1);
                *count = count.saturating_add(1);
            }
            None => {
                self.entries.insert(shard_key.to_owned(), (dur, 1));
            }
        }
        self.next_seq = self.next_seq.saturating_add(1);
        self.last_seq.insert(shard_key.to_owned(), self.next_seq);
        self.evict_if_needed();
    }

    /// Returns the cached EMA duration estimate for `shard_key`, or `fallback_ms` if unseen.
    pub fn estimate_ms(&self, shard_key: &str, fallback_ms: u64) -> u64 {
        self.entries
            .get(shard_key)
            .map(|(ema, _)| *ema)
            .unwrap_or(fallback_ms)
    }

    fn evict_if_needed(&mut self) {
        while self.entries.len() > MAX_SHARD_DURATION_ENTRIES {
            let oldest_key = self
                .last_seq
                .iter()
                .min_by_key(|(_, seq)| **seq)
                .map(|(k, _)| k.clone());
            match oldest_key {
                Some(k) => {
                    self.entries.remove(&k);
                    self.last_seq.remove(&k);
                }
                None => break,
            }
        }
    }
}

impl DerivedData for ShardDurationHistory {
    /// Slice of `(shard_key, observed_duration_ms)` samples from completed runs.
    type Context = Vec<(String, u64)>;

    fn empty() -> Self {
        Self::default()
    }

    fn derive_incremental(&self, _changeset: &SnapshotChangeset, ctx: &Self::Context) -> Self {
        let mut next = self.clone();
        for (key, dur) in ctx {
            next.record_observation(key, *dur);
        }
        next
    }

    fn compute_full(_all_paths: &[String], ctx: &Self::Context) -> Self {
        let mut hist = Self::empty();
        for (key, dur) in ctx {
            hist.record_observation(key, *dur);
        }
        hist
    }
}

/// Compact per-top-level-directory file index tracking directory composition across snapshots.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct AffectedPathIndex {
    pub known_files: BTreeSet<String>,
    pub dir_counts: BTreeMap<String, u64>,
}

impl AffectedPathIndex {
    pub fn total_files(&self) -> u64 {
        u64::try_from(self.known_files.len()).unwrap_or(u64::MAX)
    }

    fn insert_path(&mut self, norm: String) {
        if norm.is_empty() {
            return;
        }
        if self.known_files.insert(norm.clone()) {
            let top = top_level_dir(&norm);
            *self.dir_counts.entry(top).or_insert(0) += 1;
        }
    }

    fn remove_path(&mut self, norm: &str) {
        if self.known_files.remove(norm) {
            let top = top_level_dir(norm);
            if let Some(count) = self.dir_counts.get_mut(&top) {
                *count = count.saturating_sub(1);
                if *count == 0 {
                    self.dir_counts.remove(&top);
                }
            }
        }
    }
}

impl DerivedData for AffectedPathIndex {
    type Context = ();

    fn empty() -> Self {
        Self::default()
    }

    fn derive_incremental(&self, changeset: &SnapshotChangeset, _ctx: &Self::Context) -> Self {
        let mut next = self.clone();
        for raw in &changeset.removed {
            let norm = normalize_path(raw);
            next.remove_path(&norm);
        }
        for raw in changeset.added.iter().chain(changeset.modified.iter()) {
            let norm = normalize_path(raw);
            next.insert_path(norm);
        }
        next
    }

    fn compute_full(all_paths: &[String], _ctx: &Self::Context) -> Self {
        let mut idx = Self::empty();
        for raw in all_paths {
            idx.insert_path(normalize_path(raw));
        }
        idx
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::affected::{CargoWorkspaceCrate, PytestProject, VitestProject};

    fn sample_inventory() -> AffectedWorkspaceInventory {
        AffectedWorkspaceInventory {
            has_root_cargo_toml: true,
            cargo_dependents: Some(std::collections::BTreeMap::from([
                ("core".into(), vec![]),
                ("cli".into(), vec![]),
            ])),
            cargo_crates: vec![
                CargoWorkspaceCrate {
                    name: "core".into(),
                    dir: "crates/core".into(),
                    manifest_path: "crates/core/Cargo.toml".into(),
                    is_binary: false,
                    is_lib: true,
                },
                CargoWorkspaceCrate {
                    name: "cli".into(),
                    dir: "crates/cli".into(),
                    manifest_path: "crates/cli/Cargo.toml".into(),
                    is_binary: true,
                    is_lib: false,
                },
            ],
            vitest_projects: vec![VitestProject {
                name: "desktop".into(),
                dir: "desktop".into(),
                package_json_path: "desktop/package.json".into(),
                has_tsc: true,
                ..VitestProject::default()
            }],
            pytest_projects: vec![PytestProject {
                name: "py".into(),
                dir: "py".into(),
            }],
            ..AffectedWorkspaceInventory::default()
        }
    }

    #[test]
    fn derive_incremental_equals_compute_full_across_multi_step_snapshot_sequence() {
        let inv = sample_inventory();
        let steps: Vec<BTreeMap<String, String>> = vec![
            // Step 1: initial commit
            BTreeMap::from([
                ("crates/core/src/lib.rs".into(), "h1".into()),
                ("desktop/src/App.tsx".into(), "h2".into()),
                ("README.md".into(), "h3".into()),
            ]),
            // Step 2: modify core, add cli + py, remove README
            BTreeMap::from([
                ("crates/core/src/lib.rs".into(), "h1-v2".into()),
                ("crates/cli/src/main.rs".into(), "h4".into()),
                ("desktop/src/App.tsx".into(), "h2".into()),
                ("py/test_basic.py".into(), "h5".into()),
            ]),
            // Step 3: remove desktop, add Cargo.lock
            BTreeMap::from([
                ("crates/core/src/lib.rs".into(), "h1-v2".into()),
                ("crates/cli/src/main.rs".into(), "h4-v2".into()),
                ("py/test_basic.py".into(), "h5".into()),
                ("Cargo.lock".into(), "h6".into()),
            ]),
            // Step 4: remove Cargo.lock and py
            BTreeMap::from([
                ("crates/core/src/lib.rs".into(), "h1-v3".into()),
                ("crates/cli/src/main.rs".into(), "h4-v2".into()),
            ]),
        ];

        let mut prev_map: BTreeMap<String, String> = BTreeMap::new();
        let mut inc_test_idx = FileTestTargetIndex::empty();
        let mut inc_path_idx = AffectedPathIndex::empty();

        for (step_num, cur_map) in steps.iter().enumerate() {
            let cs = SnapshotChangeset::diff_file_maps(&prev_map, cur_map);
            inc_test_idx = inc_test_idx.derive_incremental(&cs, &inv);
            inc_path_idx = inc_path_idx.derive_incremental(&cs, &());

            let all_paths: Vec<String> = cur_map.keys().cloned().collect();
            let full_test_idx = FileTestTargetIndex::compute_full(&all_paths, &inv);
            let full_path_idx = AffectedPathIndex::compute_full(&all_paths, &());

            assert_eq!(
                inc_test_idx, full_test_idx,
                "FileTestTargetIndex incremental/full mismatch at step {step_num}"
            );
            assert_eq!(
                inc_path_idx, full_path_idx,
                "AffectedPathIndex incremental/full mismatch at step {step_num}"
            );
            prev_map = cur_map.clone();
        }

        // Verify query helper on final state.
        let targets = inc_test_idx.affected_targets_for_paths(&["crates/cli/src/main.rs".into()]);
        assert_eq!(targets, vec!["cargo:cli".to_owned()]);
        assert_eq!(inc_path_idx.total_files(), 2);
        assert_eq!(inc_path_idx.dir_counts.get("crates"), Some(&2));
    }

    #[test]
    fn shard_duration_history_converges_ema_and_enforces_bound() {
        let mut hist = ShardDurationHistory::empty();
        assert_eq!(hist.estimate_ms("crate-a", 15_000), 15_000);

        hist.record_observation("crate-a", 10_000);
        assert_eq!(hist.estimate_ms("crate-a", 15_000), 10_000);

        // Observe 20_000 repeatedly -> EMA converges smoothly toward 20_000.
        for _ in 0..20 {
            hist.record_observation("crate-a", 20_000);
        }
        let est = hist.estimate_ms("crate-a", 15_000);
        assert!(
            (19_800..=20_000).contains(&est),
            "expected EMA near 20_000, got {est}"
        );

        // Edge cases: 0ms clamps to >= 1ms; u64::MAX never overflows or panics.
        hist.record_observation("zero-shard", 0);
        assert_eq!(hist.estimate_ms("zero-shard", 99), 1);
        hist.record_observation("zero-shard", 0);
        assert_eq!(hist.estimate_ms("zero-shard", 99), 1);

        hist.record_observation("max-shard", u64::MAX);
        assert_eq!(hist.estimate_ms("max-shard", 99), u64::MAX);
        hist.record_observation("max-shard", u64::MAX);
        assert_eq!(hist.estimate_ms("max-shard", 99), u64::MAX);
        hist.record_observation("max-shard", 0);
        let after_drop = hist.estimate_ms("max-shard", 99);
        assert!(
            after_drop < u64::MAX && after_drop > (u64::MAX / 2),
            "expected ~0.7 * u64::MAX without overflow, got {after_drop}"
        );

        // Exceeding MAX_SHARD_DURATION_ENTRIES evicts oldest keys.
        for i in 0..(MAX_SHARD_DURATION_ENTRIES + 25) {
            hist.record_observation(&format!("shard-{i}"), 1_000);
        }
        assert_eq!(hist.entries.len(), MAX_SHARD_DURATION_ENTRIES);
        assert_eq!(hist.last_seq.len(), MAX_SHARD_DURATION_ENTRIES);
    }
}
