//! Content-addressed storage (CAS) digests and Merkle manifest wire DTOs.

use serde::{Deserialize, Serialize};
use ts_rs::TS;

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
            schema_version: 1,
            root_blake3_hex: String::new(),
            total_bytes: 0,
            entries: Vec::new(),
        }
    }
}
