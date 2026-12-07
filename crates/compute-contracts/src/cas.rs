//! Content-addressed storage (CAS) digests and Merkle manifest wire DTOs.

use serde::{Deserialize, Serialize};
use ts_rs::TS;

/// Legacy v1 inline flat Merkle manifest format version.
pub const MANIFEST_VERSION_V1: u32 = 1;
/// Phase-1a v2 CAS-stored hierarchical [`TreeObject`] manifest format version.
pub const MANIFEST_VERSION_V2: u32 = 2;
/// Phase-1b v3 account-scoped encrypted object reuse manifest format version.
pub const MANIFEST_VERSION_V3: u32 = 3;

/// BLAKE3 digest and plaintext byte length of a chunk or blob.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize, TS)]
#[serde(default)]
#[ts(export)]
pub struct CasDigest {
    /// 64 lowercase hexadecimal characters of the 32-byte BLAKE3 hash.
    pub blake3_hex: String,
    #[ts(type = "number")]
    pub size_bytes: u64,
}

impl CasDigest {
    /// Formats the digest as `blake3:<hex>`.
    pub fn to_prefixed_string(&self) -> String {
        format!("blake3:{}", self.blake3_hex)
    }
}

/// Single file entry inside a sorted [`MerkleManifest`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(default)]
#[ts(export)]
pub struct MerkleEntry {
    /// Relative forward-slash path (lexicographically sorted in the manifest).
    pub path: String,
    pub executable: bool,
    #[ts(type = "number")]
    pub size_bytes: u64,
    /// BLAKE3 hex digest over the full unchunked file bytes.
    pub file_blake3_hex: String,
    /// Ordered <= 8 MiB chunk digests covering the file bytes.
    pub chunks: Vec<CasDigest>,
}

/// Sorted BLAKE3 Merkle manifest describing a workspace or artifact tree.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(default)]
#[ts(export)]
pub struct MerkleManifest {
    pub schema_version: u32,
    pub root_blake3_hex: String,
    #[ts(type = "number")]
    pub total_bytes: u64,
    pub entries: Vec<MerkleEntry>,
}

impl Default for MerkleManifest {
    fn default() -> Self {
        Self {
            schema_version: MANIFEST_VERSION_V1,
            root_blake3_hex: String::new(),
            total_bytes: 0,
            entries: Vec::new(),
        }
    }
}

/// Entry kind inside a content-addressed [`TreeObject`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export)]
pub enum TreeEntryKind {
    #[default]
    File,
    Dir,
}

/// Single entry inside a directory [`TreeObject`], strictly sorted lexicographically by `name`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(default)]
#[ts(export)]
pub struct TreeEntry {
    /// Single path segment (no `/`, `\`, `:`, NUL, empty, `.`, or `..`).
    pub name: String,
    pub kind: TreeEntryKind,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub executable: bool,
    /// Plaintext byte length (file size for `File`; recursive descendant sum for `Dir`).
    #[ts(type = "number")]
    pub size: u64,
    /// Whole-file BLAKE3 hex digest when `kind == File` (omitted for `Dir`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub file_blake3_hex: Option<String>,
    /// Ordered <= 8 MiB chunk digests when `kind == File` (empty for `Dir`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub chunks: Vec<CasDigest>,
    /// Domain-separated subdirectory [`TreeObject`] digest (`orbyn/compute/tree/v1`) when `kind == Dir`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub tree: Option<CasDigest>,
}

/// Content-addressed directory tree object (v2 manifest node), sealed and stored in CAS.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(default)]
#[ts(export)]
pub struct TreeObject {
    pub schema_version: u32,
    pub entries: Vec<TreeEntry>,
}

impl Default for TreeObject {
    fn default() -> Self {
        Self {
            schema_version: MANIFEST_VERSION_V2,
            entries: Vec::new(),
        }
    }
}

/// Versioned manifest reference carried on v2/v3 [`crate::SubmitJobRequest`]s instead of an
/// inline [`MerkleManifest`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(default)]
#[ts(export)]
pub struct ManifestRef {
    /// Manifest format version (`2` = job-scoped CAS [`TreeObject`], `3` = account-scoped v3 objects).
    pub version: u32,
    /// Root tree digest (v2 domain-separated SHA/BLAKE3; v3 account-scoped `root_object_id`).
    pub root_tree: CasDigest,
    /// Base64url-encoded `RootCap` sealed under the per-job `JobKey` (`Some` for v3; omitted for v2).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub sealed_root_cap: Option<String>,
}

/// `POST /v1/objects/missing` request listing candidate account-scoped `object_id` hex digests.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(default)]
#[ts(export)]
pub struct ObjectMissingRequest {
    pub object_ids: Vec<String>,
}

/// `POST /v1/objects/missing` response returning `object_id` hex digests absent or expired in Hub CAS.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(default)]
#[ts(export)]
pub struct ObjectMissingResponse {
    pub missing: Vec<String>,
}

/// Submit-side workspace scan, chunking, sealing, and CAS upload telemetry.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(default)]
#[ts(export)]
pub struct SubmitSyncStats {
    #[ts(type = "number")]
    pub files_scanned: u64,
    #[ts(type = "number")]
    pub bytes_scanned: u64,
    /// Sealed [`MerkleManifest`] ciphertext size in bytes.
    #[ts(type = "number")]
    pub manifest_bytes: u64,
    /// Total unique chunks in the job manifest.
    #[ts(type = "number")]
    pub chunks_total: u64,
    /// Unique chunks reported missing by CAS and uploaded.
    #[ts(type = "number")]
    pub chunks_missing: u64,
    /// Unique chunks already present in CAS and skipped (`chunks_total - chunks_missing`).
    #[ts(type = "number")]
    pub chunks_skipped: u64,
    /// Total sealed chunk + tree ciphertext bytes uploaded to CAS.
    #[ts(type = "number")]
    pub bytes_uploaded: u64,
    /// Total unique [`TreeObject`] nodes built for the v2 manifest (`0` for v1).
    #[ts(type = "number")]
    pub trees_total: u64,
    /// Unique [`TreeObject`] nodes reported missing by CAS and uploaded (`0` for v1).
    #[ts(type = "number")]
    pub trees_uploaded: u64,
    /// Serialized `POST /v1/jobs` JSON request size in bytes.
    #[ts(type = "number")]
    pub request_bytes: u64,
    #[ts(type = "number")]
    pub scan_ms: u64,
    #[ts(type = "number")]
    pub hash_ms: u64,
    #[ts(type = "number")]
    pub seal_ms: u64,
    #[ts(type = "number")]
    pub upload_ms: u64,
    #[ts(type = "number")]
    pub total_ms: u64,
}

/// Node-side shard workspace materialization telemetry.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(default)]
#[ts(export)]
pub struct MaterializeSyncStats {
    /// Total chunk reads required across manifest entries (`local + lan + hub`).
    #[ts(type = "number")]
    pub chunks_needed: u64,
    #[ts(type = "number")]
    pub chunks_local_hit: u64,
    #[ts(type = "number")]
    pub chunks_lan_hit: u64,
    #[ts(type = "number")]
    pub chunks_hub_fetched: u64,
    /// Total [`TreeObject`] nodes walked for v2 manifests (`local + lan + hub`; `0` for v1).
    #[ts(type = "number")]
    pub trees_needed: u64,
    #[ts(type = "number")]
    pub trees_local_hit: u64,
    #[ts(type = "number")]
    pub trees_lan_hit: u64,
    #[ts(type = "number")]
    pub trees_hub_fetched: u64,
    /// Ciphertext bytes fetched from LAN peers.
    #[ts(type = "number")]
    pub bytes_fetched_lan: u64,
    /// Ciphertext bytes fetched from Compute Hub CAS.
    #[ts(type = "number")]
    pub bytes_fetched_hub: u64,
    #[ts(type = "number")]
    pub fetch_ms: u64,
    /// Time spent verifying digests and decrypting/opening payloads (excludes local CAS disk reads).
    #[ts(type = "number")]
    pub verify_decrypt_ms: u64,
    #[ts(type = "number")]
    pub write_ms: u64,
    /// Total wall-clock shard materialization time (including local CAS disk reads).
    #[ts(type = "number")]
    pub materialize_ms: u64,
}

/// Client-side workspace snapshot lineage summary attached to [`SyncStats`] (counts, IDs, and
/// bytes only — never carries plaintext file paths).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(default)]
#[ts(export)]
pub struct SnapshotLineage {
    pub snapshot_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub parent_snapshot_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub git_commit_sha: Option<String>,
    #[ts(type = "number")]
    pub changed_files: u64,
    #[ts(type = "number")]
    pub bytes_transferred: u64,
    #[ts(type = "number")]
    pub bytes_saved: u64,
    #[ts(type = "number")]
    pub created_at_unix: i64,
}

/// Phase-0 source-plane sync and materialization telemetry (counts, bytes, and durations only;
/// never carries plaintext paths or file names).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(default)]
#[ts(export)]
pub struct SyncStats {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub job_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub shard_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub submit: Option<SubmitSyncStats>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub materialize: Option<MaterializeSyncStats>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub snapshot: Option<SnapshotLineage>,
}
