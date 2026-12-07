//! Pure in-memory BLAKE3 chunker, zstd framing, and sorted Merkle manifest builder/verifier.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::Read;

use compute_contracts::{
    CasDigest, MANIFEST_VERSION_V2, MerkleEntry, MerkleManifest, TreeEntry, TreeEntryKind,
    TreeObject,
};
use thiserror::Error;
use unicode_normalization::UnicodeNormalization as _;

/// Maximum plaintext/ciphertext CAS chunk size (8 MiB, under Cloudflare Tunnel's 100 MiB cap).
pub const MAX_CHUNK_BYTES: usize = 8 * 1024 * 1024;
/// Maximum nested directory depth permitted in a v2 [`TreeObject`] hierarchy.
pub const MAX_TREE_DEPTH: usize = 128;
/// Maximum total expanded file entries permitted when flattening a v2 [`TreeObject`] DAG.
pub const MAX_TREE_ENTRIES: usize = 250_000;
/// Maximum recursive `walk()` visits permitted when flattening a v2 [`TreeObject`] DAG (defeats empty-dir diamonds).
pub const MAX_TREE_VISITS: usize = 250_000;

const MERKLE_ROOT_DOMAIN: &[u8] = b"orbyn/compute/merkle-root/v1";
/// Domain-separation prefix for v2 [`TreeObject`] canonical BLAKE3 digests.
pub const TREE_DIGEST_DOMAIN: &[u8] = b"orbyn/compute/tree/v1\0";
const MANIFEST_SCHEMA_VERSION: u32 = 1;
const TREE_SCHEMA_VERSION: u32 = MANIFEST_VERSION_V2;

/// Errors raised when chunking, compressing, building, or verifying CAS objects and manifests.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum CasIntegrityError {
    #[error("chunk size {size} exceeds maximum {max} bytes")]
    ChunkTooLarge { size: usize, max: usize },
    #[error("chunk size must be between 1 and {MAX_CHUNK_BYTES} bytes, got {0}")]
    InvalidChunkSize(usize),
    #[error("manifest chunk cannot have zero length")]
    ZeroLengthChunk,
    #[error("integer overflow while summing manifest byte sizes")]
    IntegerOverflow,
    #[error("digest mismatch: expected {expected}, got {actual}")]
    DigestMismatch { expected: String, actual: String },
    #[error("manifest entries are not strictly sorted by path")]
    UnsortedManifest,
    #[error("duplicate manifest path `{0}`")]
    DuplicatePath(String),
    #[error("invalid manifest path `{0}`")]
    InvalidPath(String),
    #[error("merkle root mismatch: expected {expected}, got {actual}")]
    RootMismatch { expected: String, actual: String },
    #[error("manifest total_bytes mismatch: expected {expected}, got {actual}")]
    TotalBytesMismatch { expected: u64, actual: u64 },
    #[error("file `{path}` size mismatch: expected {expected}, got {actual}")]
    FileSizeMismatch {
        path: String,
        expected: u64,
        actual: u64,
    },
    #[error("unsupported manifest schema version {0}")]
    UnsupportedSchemaVersion(u32),
    #[error("chunk compression failed")]
    CompressionFailed,
    #[error("chunk decompression failed")]
    DecompressionFailed,
    #[error("invalid manifest encoding")]
    InvalidManifestEncoding,
    #[error("directory entries collide under case-folding: `{first}` and `{second}`")]
    CaseCollision { first: String, second: String },
    #[error("tree manifest exceeds {limit_name} limit ({limit})")]
    TreeLimitExceeded {
        limit_name: &'static str,
        limit: usize,
    },
}

/// Plaintext chunk ready for sealing or upload.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlainChunk {
    pub digest: CasDigest,
    pub data: Vec<u8>,
}

/// In-memory file descriptor passed to [`build_merkle_manifest`].
#[derive(Clone, Copy, Debug)]
pub struct ManifestInputFile<'a> {
    pub path: &'a str,
    pub executable: bool,
    pub data: &'a [u8],
}

/// Splits `data` into slices of at most `chunk_size` bytes (`1..=MAX_CHUNK_BYTES`).
pub fn chunk_bytes(data: &[u8], chunk_size: usize) -> Result<Vec<&[u8]>, CasIntegrityError> {
    if chunk_size == 0 || chunk_size > MAX_CHUNK_BYTES {
        return Err(CasIntegrityError::InvalidChunkSize(chunk_size));
    }
    if data.is_empty() {
        return Ok(Vec::new());
    }
    Ok(data.chunks(chunk_size).collect())
}

/// Compresses a `<= MAX_CHUNK_BYTES` plaintext chunk with zstd.
pub fn compress_chunk(plaintext: &[u8]) -> Result<Vec<u8>, CasIntegrityError> {
    if plaintext.len() > MAX_CHUNK_BYTES {
        return Err(CasIntegrityError::ChunkTooLarge {
            size: plaintext.len(),
            max: MAX_CHUNK_BYTES,
        });
    }
    zstd::encode_all(plaintext, 3).map_err(|_| CasIntegrityError::CompressionFailed)
}

/// Decompresses a zstd-compressed chunk, aborting if output exceeds [`MAX_CHUNK_BYTES`].
pub fn decompress_chunk(compressed: &[u8]) -> Result<Vec<u8>, CasIntegrityError> {
    let decoder = zstd::stream::read::Decoder::new(compressed)
        .map_err(|_| CasIntegrityError::DecompressionFailed)?;
    let mut out = Vec::new();
    decoder
        .take((MAX_CHUNK_BYTES as u64) + 1)
        .read_to_end(&mut out)
        .map_err(|_| CasIntegrityError::DecompressionFailed)?;
    if out.len() > MAX_CHUNK_BYTES {
        return Err(CasIntegrityError::ChunkTooLarge {
            size: out.len(),
            max: MAX_CHUNK_BYTES,
        });
    }
    Ok(out)
}

/// Validates that `name` is a single safe [`TreeEntry::name`] segment (no `/`, `\`, `:`, NUL,
/// empty, `.`, or `..`), reusing [`validate_relative_path`].
pub fn validate_tree_entry_name(name: &str) -> Result<(), CasIntegrityError> {
    if name.contains('/') {
        return Err(CasIntegrityError::InvalidPath(name.to_string()));
    }
    validate_relative_path(name)
}

fn is_valid_blake3_hex(hex: &str) -> bool {
    hex.len() == 64 && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

pub(crate) fn fold_tree_entry_name(name: &str) -> String {
    name.nfc().collect::<String>().to_lowercase()
}

/// Validates structural sorting, entry names, sibling case-folding uniqueness, chunk bounds, and kind invariants of a [`TreeObject`].
pub fn verify_tree_object(tree: &TreeObject) -> Result<(), CasIntegrityError> {
    if tree.schema_version != TREE_SCHEMA_VERSION {
        return Err(CasIntegrityError::UnsupportedSchemaVersion(
            tree.schema_version,
        ));
    }
    let mut prev_name: Option<&str> = None;
    let mut seen_folded: HashMap<String, &str> = HashMap::with_capacity(tree.entries.len());
    let mut total_size: u64 = 0;

    for entry in &tree.entries {
        validate_tree_entry_name(&entry.name)?;
        if let Some(prev) = prev_name {
            if prev == entry.name {
                return Err(CasIntegrityError::DuplicatePath(entry.name.clone()));
            }
            if prev > entry.name.as_str() {
                return Err(CasIntegrityError::UnsortedManifest);
            }
        }
        prev_name = Some(&entry.name);
        let folded = fold_tree_entry_name(&entry.name);
        if let Some(&first) = seen_folded.get(&folded) {
            return Err(CasIntegrityError::CaseCollision {
                first: first.to_string(),
                second: entry.name.clone(),
            });
        }
        seen_folded.insert(folded, entry.name.as_str());

        match entry.kind {
            TreeEntryKind::File => {
                if entry.tree.is_some() {
                    return Err(CasIntegrityError::InvalidManifestEncoding);
                }
                let Some(file_hex) = entry.file_blake3_hex.as_deref() else {
                    return Err(CasIntegrityError::InvalidManifestEncoding);
                };
                if !is_valid_blake3_hex(file_hex) {
                    return Err(CasIntegrityError::InvalidManifestEncoding);
                }
                let mut chunk_sum: u64 = 0;
                for chunk in &entry.chunks {
                    if !is_valid_blake3_hex(&chunk.blake3_hex) {
                        return Err(CasIntegrityError::InvalidManifestEncoding);
                    }
                    if chunk.size_bytes == 0 {
                        return Err(CasIntegrityError::ZeroLengthChunk);
                    }
                    if chunk.size_bytes > MAX_CHUNK_BYTES as u64 {
                        return Err(CasIntegrityError::ChunkTooLarge {
                            size: usize::try_from(chunk.size_bytes).unwrap_or(usize::MAX),
                            max: MAX_CHUNK_BYTES,
                        });
                    }
                    chunk_sum = chunk_sum
                        .checked_add(chunk.size_bytes)
                        .ok_or(CasIntegrityError::IntegerOverflow)?;
                }
                if chunk_sum != entry.size {
                    return Err(CasIntegrityError::FileSizeMismatch {
                        path: entry.name.clone(),
                        expected: entry.size,
                        actual: chunk_sum,
                    });
                }
            }
            TreeEntryKind::Dir => {
                if entry.executable || entry.file_blake3_hex.is_some() || !entry.chunks.is_empty() {
                    return Err(CasIntegrityError::InvalidManifestEncoding);
                }
                let Some(ref child_tree) = entry.tree else {
                    return Err(CasIntegrityError::InvalidManifestEncoding);
                };
                if !is_valid_blake3_hex(&child_tree.blake3_hex) {
                    return Err(CasIntegrityError::InvalidManifestEncoding);
                }
                if child_tree.size_bytes == 0 {
                    return Err(CasIntegrityError::ZeroLengthChunk);
                }
                if child_tree.size_bytes > MAX_CHUNK_BYTES as u64 {
                    return Err(CasIntegrityError::ChunkTooLarge {
                        size: usize::try_from(child_tree.size_bytes).unwrap_or(usize::MAX),
                        max: MAX_CHUNK_BYTES,
                    });
                }
            }
        }

        total_size = total_size
            .checked_add(entry.size)
            .ok_or(CasIntegrityError::IntegerOverflow)?;
    }

    let _ = total_size;
    Ok(())
}

/// Encodes `tree` into its canonical byte representation after verifying all invariants and `<= MAX_CHUNK_BYTES`.
pub fn encode_tree_object(tree: &TreeObject) -> Result<Vec<u8>, CasIntegrityError> {
    verify_tree_object(tree)?;
    let encoded =
        serde_json::to_vec(tree).map_err(|_| CasIntegrityError::InvalidManifestEncoding)?;
    if encoded.len() > MAX_CHUNK_BYTES {
        return Err(CasIntegrityError::ChunkTooLarge {
            size: encoded.len(),
            max: MAX_CHUNK_BYTES,
        });
    }
    Ok(encoded)
}

/// Computes the domain-separated BLAKE3 digest (`orbyn/compute/tree/v1`) from canonical encoded tree bytes.
pub fn compute_tree_digest_from_encoded(encoded: &[u8]) -> CasDigest {
    let mut hasher = blake3::Hasher::new();
    hasher.update(TREE_DIGEST_DOMAIN);
    hasher.update(encoded);
    CasDigest {
        blake3_hex: hasher.finalize().to_hex().to_string(),
        size_bytes: encoded.len() as u64,
    }
}

/// Verifies, canonically encodes, and hashes a [`TreeObject`] under `orbyn/compute/tree/v1`.
pub fn compute_tree_digest(tree: &TreeObject) -> Result<CasDigest, CasIntegrityError> {
    let encoded = encode_tree_object(tree)?;
    Ok(compute_tree_digest_from_encoded(&encoded))
}

/// Decodes and verifies canonical [`TreeObject`] bytes against an expected [`CasDigest`].
pub fn decode_and_verify_tree_object(
    encoded: &[u8],
    expected: &CasDigest,
) -> Result<TreeObject, CasIntegrityError> {
    if encoded.len() > MAX_CHUNK_BYTES {
        return Err(CasIntegrityError::ChunkTooLarge {
            size: encoded.len(),
            max: MAX_CHUNK_BYTES,
        });
    }
    if encoded.len() as u64 != expected.size_bytes {
        return Err(CasIntegrityError::TotalBytesMismatch {
            expected: expected.size_bytes,
            actual: encoded.len() as u64,
        });
    }
    let actual = compute_tree_digest_from_encoded(encoded);
    if actual.blake3_hex != expected.blake3_hex {
        return Err(CasIntegrityError::DigestMismatch {
            expected: expected.blake3_hex.clone(),
            actual: actual.blake3_hex,
        });
    }
    let tree: TreeObject =
        serde_json::from_slice(encoded).map_err(|_| CasIntegrityError::InvalidManifestEncoding)?;
    let reencoded = encode_tree_object(&tree)?;
    if reencoded != encoded {
        return Err(CasIntegrityError::InvalidManifestEncoding);
    }
    Ok(tree)
}

/// Output of building a bottom-up v2 [`TreeObject`] hierarchy from workspace files.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BuiltTreeManifest {
    pub root_digest: CasDigest,
    pub total_bytes: u64,
    /// Deduplicated tree objects ordered bottom-up (children before parent; root is last).
    pub trees: Vec<(CasDigest, TreeObject, Vec<u8>)>,
    /// Deduplicated plaintext file chunks across the workspace.
    pub chunks: Vec<PlainChunk>,
}

#[derive(Default)]
struct DirBuilderNode {
    files: BTreeMap<String, TreeEntry>,
    dirs: BTreeMap<String, DirBuilderNode>,
    folded_names: HashMap<String, String>,
}

impl DirBuilderNode {
    fn register_segment(&mut self, seg: &str, prefix: &str) -> Result<(), CasIntegrityError> {
        let folded = fold_tree_entry_name(seg);
        if let Some(existing) = self.folded_names.get(&folded) {
            if existing != seg {
                let first = if prefix.is_empty() {
                    existing.clone()
                } else {
                    format!("{prefix}/{existing}")
                };
                let second = if prefix.is_empty() {
                    seg.to_string()
                } else {
                    format!("{prefix}/{seg}")
                };
                return Err(CasIntegrityError::CaseCollision { first, second });
            }
            return Ok(());
        }
        self.folded_names.insert(folded, seg.to_string());
        Ok(())
    }
}

struct TreeCollector<'a> {
    seen_trees: &'a mut HashSet<String>,
    trees_out: &'a mut Vec<(CasDigest, TreeObject, Vec<u8>)>,
}

fn finalize_dir_tree_inner(
    node: &DirBuilderNode,
    depth: usize,
    mut collector: Option<&mut TreeCollector<'_>>,
) -> Result<(CasDigest, u64), CasIntegrityError> {
    if depth > MAX_TREE_DEPTH {
        return Err(CasIntegrityError::TreeLimitExceeded {
            limit_name: "max tree depth",
            limit: MAX_TREE_DEPTH,
        });
    }
    let mut entries = Vec::with_capacity(node.files.len() + node.dirs.len());
    let mut total_bytes: u64 = 0;

    for (name, file_entry) in &node.files {
        if node.dirs.contains_key(name) {
            return Err(CasIntegrityError::DuplicatePath(name.clone()));
        }
        total_bytes = total_bytes
            .checked_add(file_entry.size)
            .ok_or(CasIntegrityError::IntegerOverflow)?;
        entries.push(file_entry.clone());
    }

    for (name, child_node) in &node.dirs {
        let (child_digest, child_bytes) =
            finalize_dir_tree_inner(child_node, depth + 1, collector.as_deref_mut())?;
        total_bytes = total_bytes
            .checked_add(child_bytes)
            .ok_or(CasIntegrityError::IntegerOverflow)?;
        entries.push(TreeEntry {
            name: name.clone(),
            kind: TreeEntryKind::Dir,
            executable: false,
            size: child_bytes,
            file_blake3_hex: None,
            chunks: Vec::new(),
            tree: Some(child_digest),
        });
    }

    entries.sort_by(|a, b| a.name.cmp(&b.name));
    let tree = TreeObject {
        schema_version: TREE_SCHEMA_VERSION,
        entries,
    };
    let encoded = encode_tree_object(&tree)?;
    let digest = compute_tree_digest_from_encoded(&encoded);
    if let Some(col) = collector
        && col.seen_trees.insert(digest.blake3_hex.clone())
    {
        col.trees_out.push((digest.clone(), tree, encoded));
    }
    Ok((digest, total_bytes))
}

fn insert_input_files_into_tree(
    files: &[ManifestInputFile<'_>],
    chunk_size: usize,
    root_node: &mut DirBuilderNode,
    seen_paths: &mut HashSet<String>,
    seen_chunk_hashes: &mut HashSet<String>,
    chunks_out: &mut Vec<PlainChunk>,
) -> Result<(), CasIntegrityError> {
    for file in files {
        validate_relative_path(file.path)?;
        if !seen_paths.insert(file.path.to_string()) {
            return Err(CasIntegrityError::DuplicatePath(file.path.to_string()));
        }
        if seen_paths.len() > MAX_TREE_ENTRIES {
            return Err(CasIntegrityError::TreeLimitExceeded {
                limit_name: "max tree entries",
                limit: MAX_TREE_ENTRIES,
            });
        }
    }

    let mut sorted_files: Vec<&ManifestInputFile<'_>> = files.iter().collect();
    sorted_files.sort_by(|a, b| a.path.cmp(b.path));

    for file in sorted_files {
        let file_blake3_hex = blake3::hash(file.data).to_hex().to_string();
        let raw_chunks = chunk_bytes(file.data, chunk_size)?;
        let mut chunk_digests = Vec::with_capacity(raw_chunks.len());
        for slice in raw_chunks {
            let blake3_hex = blake3::hash(slice).to_hex().to_string();
            let digest = CasDigest {
                blake3_hex: blake3_hex.clone(),
                size_bytes: slice.len() as u64,
            };
            if seen_chunk_hashes.insert(blake3_hex) {
                chunks_out.push(PlainChunk {
                    digest: digest.clone(),
                    data: slice.to_vec(),
                });
            }
            chunk_digests.push(digest);
        }

        let mut parts = file.path.split('/').peekable();
        let mut cursor = &mut *root_node;
        let mut prefix = String::new();
        while let Some(seg) = parts.next() {
            validate_tree_entry_name(seg)?;
            cursor.register_segment(seg, &prefix)?;
            if parts.peek().is_none() {
                if cursor.dirs.contains_key(seg) || cursor.files.contains_key(seg) {
                    return Err(CasIntegrityError::DuplicatePath(file.path.to_string()));
                }
                cursor.files.insert(
                    seg.to_string(),
                    TreeEntry {
                        name: seg.to_string(),
                        kind: TreeEntryKind::File,
                        executable: file.executable,
                        size: file.data.len() as u64,
                        file_blake3_hex: Some(file_blake3_hex.clone()),
                        chunks: chunk_digests,
                        tree: None,
                    },
                );
                break;
            }
            if cursor.files.contains_key(seg) {
                return Err(CasIntegrityError::DuplicatePath(file.path.to_string()));
            }
            if prefix.is_empty() {
                prefix.push_str(seg);
            } else {
                prefix.push('/');
                prefix.push_str(seg);
            }
            cursor = cursor.dirs.entry(seg.to_string()).or_default();
        }
    }
    Ok(())
}

/// Builds a bottom-up v2 [`TreeObject`] hierarchy and deduplicated [`PlainChunk`] list from in-memory files.
///
/// Independent of input file ordering; fails cleanly if any directory entry name is invalid, collides
/// under Unicode NFC + case-folding, exceeds [`MAX_TREE_DEPTH`], or any directory's canonical
/// [`TreeObject`] encoding exceeds [`MAX_CHUNK_BYTES`].
pub fn build_tree_hierarchy(
    files: &[ManifestInputFile<'_>],
    chunk_size: usize,
) -> Result<BuiltTreeManifest, CasIntegrityError> {
    let (built, _) = build_tree_hierarchy_with_workspace_root(files, &[], false, chunk_size)?;
    Ok(built)
}

/// Single-pass variant of [`build_tree_hierarchy`] that hashes `workspace_files` once, optionally
/// computes the workspace-only root [`CasDigest`] (for Action Cache keys), then merges `extra_files`.
pub fn build_tree_hierarchy_with_workspace_root(
    workspace_files: &[ManifestInputFile<'_>],
    extra_files: &[ManifestInputFile<'_>],
    compute_workspace_root: bool,
    chunk_size: usize,
) -> Result<(BuiltTreeManifest, Option<CasDigest>), CasIntegrityError> {
    if chunk_size == 0 || chunk_size > MAX_CHUNK_BYTES {
        return Err(CasIntegrityError::InvalidChunkSize(chunk_size));
    }

    let mut root_node = DirBuilderNode::default();
    let mut seen_paths = HashSet::with_capacity(workspace_files.len() + extra_files.len());
    let mut seen_chunk_hashes = HashSet::new();
    let mut chunks_out = Vec::new();

    insert_input_files_into_tree(
        workspace_files,
        chunk_size,
        &mut root_node,
        &mut seen_paths,
        &mut seen_chunk_hashes,
        &mut chunks_out,
    )?;

    let workspace_root_digest = if compute_workspace_root {
        let (digest, _) = finalize_dir_tree_inner(&root_node, 0, None)?;
        Some(digest)
    } else {
        None
    };

    if !extra_files.is_empty() {
        insert_input_files_into_tree(
            extra_files,
            chunk_size,
            &mut root_node,
            &mut seen_paths,
            &mut seen_chunk_hashes,
            &mut chunks_out,
        )?;
    }

    let mut seen_trees = HashSet::new();
    let mut trees = Vec::new();
    let mut collector = TreeCollector {
        seen_trees: &mut seen_trees,
        trees_out: &mut trees,
    };
    let (root_digest, total_bytes) = finalize_dir_tree_inner(&root_node, 0, Some(&mut collector))?;

    Ok((
        BuiltTreeManifest {
            root_digest,
            total_bytes,
            trees,
            chunks: chunks_out,
        },
        workspace_root_digest,
    ))
}

/// Flattens an in-memory map of verified [`TreeObject`]s rooted at `root_digest` into a sorted [`MerkleManifest`].
pub fn flatten_tree_objects(
    root_digest: &CasDigest,
    trees: &HashMap<String, TreeObject>,
) -> Result<MerkleManifest, CasIntegrityError> {
    flatten_tree_objects_filtered(root_digest, trees, |_| true)
}

/// Flattens an in-memory map of verified [`TreeObject`]s rooted at `root_digest`, descending only
/// into subdirectories where `should_descend_dir(dir_rel)` returns `true` (used by sparse checkouts).
///
/// Pruned subdirectories contribute their parent-declared `entry.size` to parent directory
/// totals without requiring their child [`TreeObject`]s to be present in `trees`, while visited
/// subdirectories remain fully verified against `expected_size`, [`MAX_TREE_DEPTH`],
/// [`MAX_TREE_ENTRIES`], and [`MAX_TREE_VISITS`].
pub fn flatten_tree_objects_filtered<F>(
    root_digest: &CasDigest,
    trees: &HashMap<String, TreeObject>,
    should_descend_dir: F,
) -> Result<MerkleManifest, CasIntegrityError>
where
    F: Fn(&str) -> bool,
{
    struct FlattenState<'a, F> {
        trees: &'a HashMap<String, TreeObject>,
        should_descend_dir: F,
        verified_sizes: HashMap<&'a str, u64>,
        visits: usize,
        entries: Vec<MerkleEntry>,
    }

    fn walk<F: Fn(&str) -> bool>(
        prefix: &str,
        digest: &CasDigest,
        expected_size: Option<u64>,
        depth: usize,
        state: &mut FlattenState<'_, F>,
    ) -> Result<u64, CasIntegrityError> {
        state.visits = state.visits.saturating_add(1);
        if state.visits > MAX_TREE_VISITS {
            return Err(CasIntegrityError::TreeLimitExceeded {
                limit_name: "max tree visits",
                limit: MAX_TREE_VISITS,
            });
        }
        if depth > MAX_TREE_DEPTH {
            return Err(CasIntegrityError::TreeLimitExceeded {
                limit_name: "max tree depth",
                limit: MAX_TREE_DEPTH,
            });
        }
        let (key, tree) = state
            .trees
            .get_key_value(&digest.blake3_hex)
            .ok_or(CasIntegrityError::InvalidManifestEncoding)?;
        let expected_encoded_len = if let Some(&cached_len) = state.verified_sizes.get(key.as_str())
        {
            cached_len
        } else {
            let encoded_len = encode_tree_object(tree)?.len() as u64;
            state.verified_sizes.insert(key.as_str(), encoded_len);
            encoded_len
        };
        if digest.size_bytes != expected_encoded_len {
            return Err(CasIntegrityError::TotalBytesMismatch {
                expected: expected_encoded_len,
                actual: digest.size_bytes,
            });
        }
        let mut dir_total: u64 = 0;
        for entry in &tree.entries {
            let rel = if prefix.is_empty() {
                entry.name.clone()
            } else {
                format!("{prefix}/{}", entry.name)
            };
            match entry.kind {
                TreeEntryKind::File => {
                    if state.entries.len() >= MAX_TREE_ENTRIES {
                        return Err(CasIntegrityError::TreeLimitExceeded {
                            limit_name: "max tree entries",
                            limit: MAX_TREE_ENTRIES,
                        });
                    }
                    let file_hex = entry
                        .file_blake3_hex
                        .clone()
                        .ok_or(CasIntegrityError::InvalidManifestEncoding)?;
                    dir_total = dir_total
                        .checked_add(entry.size)
                        .ok_or(CasIntegrityError::IntegerOverflow)?;
                    state.entries.push(MerkleEntry {
                        path: rel,
                        executable: entry.executable,
                        size_bytes: entry.size,
                        file_blake3_hex: file_hex,
                        chunks: entry.chunks.clone(),
                    });
                }
                TreeEntryKind::Dir => {
                    let child_total = if (state.should_descend_dir)(&rel) {
                        let child_digest = entry
                            .tree
                            .as_ref()
                            .ok_or(CasIntegrityError::InvalidManifestEncoding)?;
                        walk(&rel, child_digest, Some(entry.size), depth + 1, state)?
                    } else {
                        entry.size
                    };
                    dir_total = dir_total
                        .checked_add(child_total)
                        .ok_or(CasIntegrityError::IntegerOverflow)?;
                }
            }
        }
        if let Some(exp) = expected_size
            && dir_total != exp
        {
            return Err(CasIntegrityError::TotalBytesMismatch {
                expected: exp,
                actual: dir_total,
            });
        }
        Ok(dir_total)
    }

    let mut state = FlattenState {
        trees,
        should_descend_dir,
        verified_sizes: HashMap::with_capacity(trees.len()),
        visits: 0,
        entries: Vec::new(),
    };
    let _ = walk("", root_digest, None, 0, &mut state)?;
    let mut entries = state.entries;
    entries.sort_by(|a, b| a.path.cmp(&b.path));
    let mut total_bytes: u64 = 0;
    for entry in &entries {
        total_bytes = total_bytes
            .checked_add(entry.size_bytes)
            .ok_or(CasIntegrityError::IntegerOverflow)?;
    }
    let root_blake3_hex = compute_merkle_root(&entries);
    Ok(MerkleManifest {
        schema_version: MANIFEST_SCHEMA_VERSION,
        root_blake3_hex,
        total_bytes,
        entries,
    })
}

/// Validates that `path` is a safe relative forward-slash path with no traversal segments.
pub fn validate_relative_path(path: &str) -> Result<(), CasIntegrityError> {
    if path.is_empty()
        || path.starts_with('/')
        || path.contains('\\')
        || path.contains(':')
        || path.contains('\0')
    {
        return Err(CasIntegrityError::InvalidPath(path.to_string()));
    }
    for segment in path.split('/') {
        if segment.is_empty() || segment == "." || segment == ".." {
            return Err(CasIntegrityError::InvalidPath(path.to_string()));
        }
    }
    Ok(())
}

fn compute_merkle_root(entries: &[MerkleEntry]) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(MERKLE_ROOT_DOMAIN);
    hasher.update(&(entries.len() as u64).to_be_bytes());
    for entry in entries {
        hasher.update(&(entry.path.len() as u64).to_be_bytes());
        hasher.update(entry.path.as_bytes());
        hasher.update(&[u8::from(entry.executable)]);
        hasher.update(&entry.size_bytes.to_be_bytes());
        hasher.update(&(entry.file_blake3_hex.len() as u64).to_be_bytes());
        hasher.update(entry.file_blake3_hex.as_bytes());
        hasher.update(&(entry.chunks.len() as u64).to_be_bytes());
        for chunk in &entry.chunks {
            hasher.update(&(chunk.blake3_hex.len() as u64).to_be_bytes());
            hasher.update(chunk.blake3_hex.as_bytes());
            hasher.update(&chunk.size_bytes.to_be_bytes());
        }
    }
    hasher.finalize().to_hex().to_string()
}

/// Builds a sorted [`MerkleManifest`] and deduplicated [`PlainChunk`] list from in-memory files.
pub fn build_merkle_manifest(
    files: &[ManifestInputFile<'_>],
    chunk_size: usize,
) -> Result<(MerkleManifest, Vec<PlainChunk>), CasIntegrityError> {
    if chunk_size == 0 || chunk_size > MAX_CHUNK_BYTES {
        return Err(CasIntegrityError::InvalidChunkSize(chunk_size));
    }

    let mut seen_paths = HashSet::with_capacity(files.len());
    for file in files {
        validate_relative_path(file.path)?;
        if !seen_paths.insert(file.path) {
            return Err(CasIntegrityError::DuplicatePath(file.path.to_string()));
        }
    }

    let mut sorted_files: Vec<&ManifestInputFile<'_>> = files.iter().collect();
    sorted_files.sort_by(|a, b| a.path.cmp(b.path));

    let mut entries = Vec::with_capacity(sorted_files.len());
    let mut chunks_out = Vec::new();
    let mut seen_chunk_hashes = HashSet::new();
    let mut total_bytes: u64 = 0;

    for file in sorted_files {
        let file_blake3_hex = blake3::hash(file.data).to_hex().to_string();
        let raw_chunks = chunk_bytes(file.data, chunk_size)?;
        let mut chunk_digests = Vec::with_capacity(raw_chunks.len());
        for slice in raw_chunks {
            let blake3_hex = blake3::hash(slice).to_hex().to_string();
            let digest = CasDigest {
                blake3_hex: blake3_hex.clone(),
                size_bytes: slice.len() as u64,
            };
            if seen_chunk_hashes.insert(blake3_hex) {
                chunks_out.push(PlainChunk {
                    digest: digest.clone(),
                    data: slice.to_vec(),
                });
            }
            chunk_digests.push(digest);
        }

        let file_size = file.data.len() as u64;
        total_bytes = total_bytes
            .checked_add(file_size)
            .ok_or(CasIntegrityError::IntegerOverflow)?;
        entries.push(MerkleEntry {
            path: file.path.to_string(),
            executable: file.executable,
            size_bytes: file_size,
            file_blake3_hex,
            chunks: chunk_digests,
        });
    }

    let root_blake3_hex = compute_merkle_root(&entries);
    Ok((
        MerkleManifest {
            schema_version: MANIFEST_SCHEMA_VERSION,
            root_blake3_hex,
            total_bytes,
            entries,
        },
        chunks_out,
    ))
}

/// Verifies structural sorting, chunk bounds, byte totals, and Merkle root integrity.
pub fn verify_merkle_manifest(manifest: &MerkleManifest) -> Result<(), CasIntegrityError> {
    if manifest.schema_version != MANIFEST_SCHEMA_VERSION {
        return Err(CasIntegrityError::UnsupportedSchemaVersion(
            manifest.schema_version,
        ));
    }

    let mut prev_path: Option<&str> = None;
    let mut computed_total: u64 = 0;

    for entry in &manifest.entries {
        validate_relative_path(&entry.path)?;
        if let Some(prev) = prev_path {
            if prev == entry.path {
                return Err(CasIntegrityError::DuplicatePath(entry.path.clone()));
            }
            if prev > entry.path.as_str() {
                return Err(CasIntegrityError::UnsortedManifest);
            }
        }
        prev_path = Some(&entry.path);

        let mut chunk_sum: u64 = 0;
        for chunk in &entry.chunks {
            if chunk.size_bytes == 0 {
                return Err(CasIntegrityError::ZeroLengthChunk);
            }
            if chunk.size_bytes > MAX_CHUNK_BYTES as u64 {
                return Err(CasIntegrityError::ChunkTooLarge {
                    size: usize::try_from(chunk.size_bytes).unwrap_or(usize::MAX),
                    max: MAX_CHUNK_BYTES,
                });
            }
            chunk_sum = chunk_sum
                .checked_add(chunk.size_bytes)
                .ok_or(CasIntegrityError::IntegerOverflow)?;
        }
        if chunk_sum != entry.size_bytes {
            return Err(CasIntegrityError::FileSizeMismatch {
                path: entry.path.clone(),
                expected: entry.size_bytes,
                actual: chunk_sum,
            });
        }
        computed_total = computed_total
            .checked_add(entry.size_bytes)
            .ok_or(CasIntegrityError::IntegerOverflow)?;
    }

    if computed_total != manifest.total_bytes {
        return Err(CasIntegrityError::TotalBytesMismatch {
            expected: manifest.total_bytes,
            actual: computed_total,
        });
    }

    let actual_root = compute_merkle_root(&manifest.entries);
    if actual_root != manifest.root_blake3_hex {
        return Err(CasIntegrityError::RootMismatch {
            expected: manifest.root_blake3_hex.clone(),
            actual: actual_root,
        });
    }
    Ok(())
}

/// Verifies that plaintext chunk bytes match their [`CasDigest`] and `<= MAX_CHUNK_BYTES`.
pub fn verify_chunk_bytes(expected: &CasDigest, bytes: &[u8]) -> Result<(), CasIntegrityError> {
    if bytes.len() > MAX_CHUNK_BYTES {
        return Err(CasIntegrityError::ChunkTooLarge {
            size: bytes.len(),
            max: MAX_CHUNK_BYTES,
        });
    }
    if bytes.len() as u64 != expected.size_bytes {
        return Err(CasIntegrityError::FileSizeMismatch {
            path: expected.blake3_hex.clone(),
            expected: expected.size_bytes,
            actual: bytes.len() as u64,
        });
    }
    let actual_hex = blake3::hash(bytes).to_hex().to_string();
    if actual_hex != expected.blake3_hex {
        return Err(CasIntegrityError::DigestMismatch {
            expected: expected.blake3_hex.clone(),
            actual: actual_hex,
        });
    }
    Ok(())
}

/// Verifies all chunk digests and the whole-file BLAKE3 digest for a [`MerkleEntry`].
pub fn verify_file_chunks(entry: &MerkleEntry, chunks: &[&[u8]]) -> Result<(), CasIntegrityError> {
    if chunks.len() != entry.chunks.len() {
        return Err(CasIntegrityError::FileSizeMismatch {
            path: entry.path.clone(),
            expected: entry.size_bytes,
            actual: chunks.iter().map(|c| c.len() as u64).sum(),
        });
    }

    let mut file_hasher = blake3::Hasher::new();
    let mut total_len: u64 = 0;

    for (digest, &bytes) in entry.chunks.iter().zip(chunks.iter()) {
        verify_chunk_bytes(digest, bytes)?;
        file_hasher.update(bytes);
        total_len = total_len
            .checked_add(bytes.len() as u64)
            .ok_or(CasIntegrityError::IntegerOverflow)?;
    }

    if total_len != entry.size_bytes {
        return Err(CasIntegrityError::FileSizeMismatch {
            path: entry.path.clone(),
            expected: entry.size_bytes,
            actual: total_len,
        });
    }

    let actual_file_hex = file_hasher.finalize().to_hex().to_string();
    if actual_file_hex != entry.file_blake3_hex {
        return Err(CasIntegrityError::DigestMismatch {
            expected: entry.file_blake3_hex.clone(),
            actual: actual_file_hex,
        });
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_sorted_manifest_and_verifies_chunks() {
        let big = vec![0x5a_u8; 200];
        let small = b"hello world";
        let files = [
            ManifestInputFile {
                path: "z/file.bin",
                executable: true,
                data: &big,
            },
            ManifestInputFile {
                path: "a/empty.txt",
                executable: false,
                data: b"",
            },
            ManifestInputFile {
                path: "a/readme.md",
                executable: false,
                data: small,
            },
        ];

        // Use 64-byte chunks to test multi-chunk splitting deterministically.
        let (manifest, chunks) = build_merkle_manifest(&files, 64).expect("manifest");
        let paths: Vec<&str> = manifest.entries.iter().map(|e| e.path.as_str()).collect();
        assert_eq!(paths, vec!["a/empty.txt", "a/readme.md", "z/file.bin"]);
        assert_eq!(manifest.total_bytes, 211);
        assert_eq!(manifest.entries[0].chunks.len(), 0);
        assert_eq!(manifest.entries[2].chunks.len(), 4); // 64 + 64 + 64 + 8
        verify_merkle_manifest(&manifest).expect("verify manifest");

        // Verify chunk payloads against z/file.bin
        let file_entry = &manifest.entries[2];
        let chunk_map: std::collections::HashMap<&str, &[u8]> = chunks
            .iter()
            .map(|c| (c.digest.blake3_hex.as_str(), c.data.as_slice()))
            .collect();
        let file_chunks: Vec<&[u8]> = file_entry
            .chunks
            .iter()
            .map(|d| *chunk_map.get(d.blake3_hex.as_str()).expect("chunk present"))
            .collect();
        verify_file_chunks(file_entry, &file_chunks).expect("verify file");
    }

    #[test]
    fn rejects_oversized_chunks_tampered_bytes_and_unsorted_manifest() {
        assert_eq!(
            chunk_bytes(b"abc", MAX_CHUNK_BYTES + 1),
            Err(CasIntegrityError::InvalidChunkSize(MAX_CHUNK_BYTES + 1))
        );
        assert_eq!(
            compress_chunk(&vec![0u8; MAX_CHUNK_BYTES + 1]),
            Err(CasIntegrityError::ChunkTooLarge {
                size: MAX_CHUNK_BYTES + 1,
                max: MAX_CHUNK_BYTES
            })
        );

        let (mut manifest, chunks) = build_merkle_manifest(
            &[
                ManifestInputFile {
                    path: "b.txt",
                    executable: false,
                    data: b"bbb",
                },
                ManifestInputFile {
                    path: "a.txt",
                    executable: false,
                    data: b"aaa",
                },
            ],
            MAX_CHUNK_BYTES,
        )
        .expect("build");

        // Tampered chunk bytes
        let mut tampered = chunks[0].data.clone();
        tampered[0] ^= 1;
        assert!(matches!(
            verify_chunk_bytes(&chunks[0].digest, &tampered),
            Err(CasIntegrityError::DigestMismatch { .. })
        ));

        // Tampered Merkle root
        let orig_root = manifest.root_blake3_hex.clone();
        manifest.root_blake3_hex = "0".repeat(64);
        assert!(matches!(
            verify_merkle_manifest(&manifest),
            Err(CasIntegrityError::RootMismatch { .. })
        ));
        manifest.root_blake3_hex = orig_root;

        // Unsorted entries
        manifest.entries.swap(0, 1);
        assert_eq!(
            verify_merkle_manifest(&manifest),
            Err(CasIntegrityError::UnsortedManifest)
        );
    }

    #[test]
    fn rejects_invalid_or_duplicate_paths() {
        for bad in [
            "",
            "/abs",
            "../escape",
            "a/../b",
            "a\\b",
            "a//b",
            "C:foo",
            "C:/foo",
            "dir/file.txt:stream",
        ] {
            assert_eq!(
                build_merkle_manifest(
                    &[ManifestInputFile {
                        path: bad,
                        executable: false,
                        data: b"x"
                    }],
                    MAX_CHUNK_BYTES
                ),
                Err(CasIntegrityError::InvalidPath(bad.to_string()))
            );
        }
        assert_eq!(
            build_merkle_manifest(
                &[
                    ManifestInputFile {
                        path: "dup.txt",
                        executable: false,
                        data: b"1"
                    },
                    ManifestInputFile {
                        path: "dup.txt",
                        executable: false,
                        data: b"2"
                    }
                ],
                MAX_CHUNK_BYTES
            ),
            Err(CasIntegrityError::DuplicatePath("dup.txt".into()))
        );
    }

    #[test]
    fn rejects_decompression_bomb_over_max_chunk_bytes() {
        let oversized = vec![b'A'; MAX_CHUNK_BYTES + 1];
        let compressed = zstd::encode_all(oversized.as_slice(), 1).expect("encode");
        assert_eq!(
            decompress_chunk(&compressed),
            Err(CasIntegrityError::ChunkTooLarge {
                size: MAX_CHUNK_BYTES + 1,
                max: MAX_CHUNK_BYTES,
            })
        );
    }

    #[test]
    fn manifest_root_is_order_independent_for_same_file_set() {
        let f1 = ManifestInputFile {
            path: "a.rs",
            executable: false,
            data: b"fn a() {}",
        };
        let f2 = ManifestInputFile {
            path: "b.rs",
            executable: true,
            data: b"fn b() {}",
        };
        let (m1, _) = build_merkle_manifest(&[f1, f2], MAX_CHUNK_BYTES).expect("m1");
        let (m2, _) = build_merkle_manifest(&[f2, f1], MAX_CHUNK_BYTES).expect("m2");
        assert_eq!(m1, m2);
    }

    #[test]
    fn verify_merkle_manifest_rejects_zero_byte_chunk_and_oversized_chunk_entry() {
        let zero_manifest = MerkleManifest {
            schema_version: 1,
            root_blake3_hex: String::new(),
            total_bytes: 0,
            entries: vec![MerkleEntry {
                path: "a.bin".into(),
                executable: false,
                size_bytes: 0,
                file_blake3_hex: blake3::hash(b"").to_hex().to_string(),
                chunks: vec![CasDigest {
                    blake3_hex: blake3::hash(b"").to_hex().to_string(),
                    size_bytes: 0,
                }],
            }],
        };
        assert_eq!(
            verify_merkle_manifest(&zero_manifest),
            Err(CasIntegrityError::ZeroLengthChunk)
        );

        let oversized_chunk = MerkleManifest {
            schema_version: 1,
            root_blake3_hex: String::new(),
            total_bytes: u64::MAX,
            entries: vec![MerkleEntry {
                path: "a.bin".into(),
                executable: false,
                size_bytes: u64::MAX,
                file_blake3_hex: String::new(),
                chunks: vec![CasDigest {
                    blake3_hex: "a".into(),
                    size_bytes: MAX_CHUNK_BYTES as u64 + 1,
                }],
            }],
        };
        assert_eq!(
            verify_merkle_manifest(&oversized_chunk),
            Err(CasIntegrityError::ChunkTooLarge {
                size: MAX_CHUNK_BYTES + 1,
                max: MAX_CHUNK_BYTES,
            })
        );
    }

    #[test]
    fn tree_hierarchy_digest_is_order_independent_and_tracks_path_to_root() {
        let f1 = ManifestInputFile {
            path: "a/one.rs",
            executable: false,
            data: b"fn one() {}",
        };
        let f2 = ManifestInputFile {
            path: "a/sub/two.rs",
            executable: true,
            data: b"fn two() {}",
        };
        let f3 = ManifestInputFile {
            path: "b/three.rs",
            executable: false,
            data: b"fn three() {}",
        };
        let f4 = ManifestInputFile {
            path: "top.txt",
            executable: false,
            data: b"top",
        };

        let built_fwd = build_tree_hierarchy(&[f1, f2, f3, f4], MAX_CHUNK_BYTES).expect("fwd");
        let built_rev = build_tree_hierarchy(&[f4, f3, f2, f1], MAX_CHUNK_BYTES).expect("rev");
        let built_mix = build_tree_hierarchy(&[f2, f4, f1, f3], MAX_CHUNK_BYTES).expect("mix");
        assert_eq!(built_fwd.root_digest, built_rev.root_digest);
        assert_eq!(built_fwd.root_digest, built_mix.root_digest);
        assert_eq!(built_fwd.trees, built_rev.trees);
        assert_eq!(built_fwd.total_bytes, 38);

        // Flattened v2 trees match v1 MerkleManifest entries and total_bytes identically.
        let tree_map: HashMap<String, TreeObject> = built_fwd
            .trees
            .iter()
            .map(|(d, t, _)| (d.blake3_hex.clone(), t.clone()))
            .collect();
        let flattened = flatten_tree_objects(&built_fwd.root_digest, &tree_map).expect("flatten");
        let (v1, _) = build_merkle_manifest(&[f1, f2, f3, f4], MAX_CHUNK_BYTES).expect("v1");
        assert_eq!(flattened, v1);

        // Changing a/sub/two.rs changes root, a/, and a/sub/, while b/ keeps its exact digest!
        let f2_edited = ManifestInputFile {
            path: "a/sub/two.rs",
            executable: true,
            data: b"fn two_v2() {}",
        };
        let built_edit =
            build_tree_hierarchy(&[f1, f2_edited, f3, f4], MAX_CHUNK_BYTES).expect("edited");
        assert_ne!(built_edit.root_digest, built_fwd.root_digest);

        let root_orig = &built_fwd.trees.last().expect("root").1;
        let root_edit = &built_edit.trees.last().expect("root").1;
        let a_orig = root_orig.entries.iter().find(|e| e.name == "a").expect("a");
        let a_edit = root_edit.entries.iter().find(|e| e.name == "a").expect("a");
        assert_ne!(a_orig.tree, a_edit.tree);

        let b_orig = root_orig.entries.iter().find(|e| e.name == "b").expect("b");
        let b_edit = root_edit.entries.iter().find(|e| e.name == "b").expect("b");
        assert_eq!(b_orig.tree, b_edit.tree);
    }

    #[test]
    fn tree_rejects_bad_entry_names_tampered_bytes_and_oversized_directory() {
        for bad in ["", ".", "..", "a/b", "a\\b", "a:b", "nul\0byte"] {
            assert_eq!(
                validate_tree_entry_name(bad),
                Err(CasIntegrityError::InvalidPath(bad.to_string()))
            );
            let bad_tree = TreeObject {
                schema_version: TREE_SCHEMA_VERSION,
                entries: vec![TreeEntry {
                    name: bad.into(),
                    kind: TreeEntryKind::File,
                    executable: false,
                    size: 0,
                    file_blake3_hex: Some(blake3::hash(b"").to_hex().to_string()),
                    chunks: Vec::new(),
                    tree: None,
                }],
            };
            assert!(verify_tree_object(&bad_tree).is_err());
        }

        let built = build_tree_hierarchy(
            &[ManifestInputFile {
                path: "hello.txt",
                executable: false,
                data: b"hello",
            }],
            MAX_CHUNK_BYTES,
        )
        .expect("build");
        let (digest, _, mut encoded) = built.trees[0].clone();
        // Domain-separated digest must differ from plain blake3(encoded).
        assert_ne!(
            digest.blake3_hex,
            blake3::hash(&encoded).to_hex().to_string()
        );

        // Tamper encoded bytes -> rejected.
        encoded[0] ^= 0x20;
        assert!(decode_and_verify_tree_object(&encoded, &digest).is_err());

        // Directory with too many entries exceeding MAX_CHUNK_BYTES fails clearly.
        let names: Vec<String> = (0..35_000).map(|i| format!("file_{i:05}.txt")).collect();
        let files: Vec<ManifestInputFile<'_>> = names
            .iter()
            .map(|n| ManifestInputFile {
                path: n.as_str(),
                executable: false,
                data: b"x",
            })
            .collect();
        assert!(matches!(
            build_tree_hierarchy(&files, MAX_CHUNK_BYTES),
            Err(CasIntegrityError::ChunkTooLarge { .. })
        ));
    }

    #[test]
    fn tree_rejects_dag_bombs_and_depth_limit() {
        let empty_hex = blake3::hash(b"").to_hex().to_string();

        // Helper: build a 30-level diamond DAG (2^30 expanded leaves) above `leaf_tree`.
        fn build_diamond(
            leaf: TreeObject,
            levels: usize,
        ) -> (CasDigest, HashMap<String, TreeObject>) {
            let mut trees = HashMap::new();
            let mut cur_digest = compute_tree_digest(&leaf).expect("leaf digest");
            trees.insert(cur_digest.blake3_hex.clone(), leaf);
            for _ in 0..levels {
                let parent = TreeObject {
                    schema_version: TREE_SCHEMA_VERSION,
                    entries: vec![
                        TreeEntry {
                            name: "a".into(),
                            kind: TreeEntryKind::Dir,
                            executable: false,
                            size: 0,
                            file_blake3_hex: None,
                            chunks: Vec::new(),
                            tree: Some(cur_digest.clone()),
                        },
                        TreeEntry {
                            name: "b".into(),
                            kind: TreeEntryKind::Dir,
                            executable: false,
                            size: 0,
                            file_blake3_hex: None,
                            chunks: Vec::new(),
                            tree: Some(cur_digest),
                        },
                    ],
                };
                cur_digest = compute_tree_digest(&parent).expect("parent digest");
                trees.insert(cur_digest.blake3_hex.clone(), parent);
            }
            (cur_digest, trees)
        }

        // 1. 30-level diamond with a 0-byte leaf file -> rejected cleanly (entries/visits cap).
        let file_leaf = TreeObject {
            schema_version: TREE_SCHEMA_VERSION,
            entries: vec![TreeEntry {
                name: "zero.bin".into(),
                kind: TreeEntryKind::File,
                executable: false,
                size: 0,
                file_blake3_hex: Some(empty_hex.clone()),
                chunks: Vec::new(),
                tree: None,
            }],
        };
        let (root_file_diamond, map_file_diamond) = build_diamond(file_leaf, 30);
        assert!(matches!(
            flatten_tree_objects(&root_file_diamond, &map_file_diamond),
            Err(CasIntegrityError::TreeLimitExceeded { .. })
        ));

        // 2. 30-level diamond with an empty-dir leaf -> rejected cleanly via MAX_TREE_VISITS.
        let empty_leaf = TreeObject {
            schema_version: TREE_SCHEMA_VERSION,
            entries: Vec::new(),
        };
        let (root_empty_diamond, map_empty_diamond) = build_diamond(empty_leaf, 30);
        assert!(matches!(
            flatten_tree_objects(&root_empty_diamond, &map_empty_diamond),
            Err(CasIntegrityError::TreeLimitExceeded {
                limit_name: "max tree visits",
                ..
            })
        ));

        // 3. Wide fan-out sharing one 500-file subtree 600 times (300,000 entries > MAX_TREE_ENTRIES).
        let wide_sub_entries: Vec<TreeEntry> = (0..500)
            .map(|i| TreeEntry {
                name: format!("f_{i:04}.txt"),
                kind: TreeEntryKind::File,
                executable: false,
                size: 0,
                file_blake3_hex: Some(empty_hex.clone()),
                chunks: Vec::new(),
                tree: None,
            })
            .collect();
        let wide_sub = TreeObject {
            schema_version: TREE_SCHEMA_VERSION,
            entries: wide_sub_entries,
        };
        let wide_sub_digest = compute_tree_digest(&wide_sub).expect("wide sub");
        let wide_root_entries: Vec<TreeEntry> = (0..600)
            .map(|i| TreeEntry {
                name: format!("d_{i:04}"),
                kind: TreeEntryKind::Dir,
                executable: false,
                size: 0,
                file_blake3_hex: None,
                chunks: Vec::new(),
                tree: Some(wide_sub_digest.clone()),
            })
            .collect();
        let wide_root = TreeObject {
            schema_version: TREE_SCHEMA_VERSION,
            entries: wide_root_entries,
        };
        let wide_root_digest = compute_tree_digest(&wide_root).expect("wide root");
        let wide_map = HashMap::from([
            (wide_sub_digest.blake3_hex.clone(), wide_sub),
            (wide_root_digest.blake3_hex.clone(), wide_root),
        ]);
        assert!(matches!(
            flatten_tree_objects(&wide_root_digest, &wide_map),
            Err(CasIntegrityError::TreeLimitExceeded {
                limit_name: "max tree entries",
                ..
            })
        ));

        // 4. Depth > MAX_TREE_DEPTH (129 nested dirs) -> rejected cleanly by both build and flatten.
        let deep_path = (0..=MAX_TREE_DEPTH)
            .map(|i| format!("d{i}"))
            .collect::<Vec<_>>()
            .join("/")
            + "/leaf.txt";
        assert!(matches!(
            build_tree_hierarchy(
                &[ManifestInputFile {
                    path: &deep_path,
                    executable: false,
                    data: b"hi",
                }],
                MAX_CHUNK_BYTES,
            ),
            Err(CasIntegrityError::TreeLimitExceeded {
                limit_name: "max tree depth",
                ..
            })
        ));

        // 5. build_tree_hierarchy rejects > MAX_TREE_ENTRIES upfront in insert_input_files_into_tree.
        let too_many_names: Vec<String> = (0..=MAX_TREE_ENTRIES)
            .map(|i| format!("d{}/f{i}", i / 1000))
            .collect();
        let too_many_files: Vec<ManifestInputFile<'_>> = too_many_names
            .iter()
            .map(|p| ManifestInputFile {
                path: p.as_str(),
                executable: false,
                data: b"",
            })
            .collect();
        assert!(matches!(
            build_tree_hierarchy(&too_many_files, MAX_CHUNK_BYTES),
            Err(CasIntegrityError::TreeLimitExceeded {
                limit_name: "max tree entries",
                limit: MAX_TREE_ENTRIES,
            })
        ));
    }

    #[test]
    fn tree_checks_cached_size_mismatch_and_case_folding_collisions() {
        // M2: two sibling dirs referencing the same child digest, one with forged size_bytes.
        let sub = build_tree_hierarchy(
            &[ManifestInputFile {
                path: "inner.txt",
                executable: false,
                data: b"hello",
            }],
            MAX_CHUNK_BYTES,
        )
        .expect("sub");
        let sub_digest = sub.root_digest.clone();
        let mut forged_digest = sub_digest.clone();
        forged_digest.size_bytes += 1;
        let root = TreeObject {
            schema_version: TREE_SCHEMA_VERSION,
            entries: vec![
                TreeEntry {
                    name: "a".into(),
                    kind: TreeEntryKind::Dir,
                    executable: false,
                    size: 5,
                    file_blake3_hex: None,
                    chunks: Vec::new(),
                    tree: Some(sub_digest.clone()),
                },
                TreeEntry {
                    name: "b".into(),
                    kind: TreeEntryKind::Dir,
                    executable: false,
                    size: 5,
                    file_blake3_hex: None,
                    chunks: Vec::new(),
                    tree: Some(forged_digest),
                },
            ],
        };
        let root_digest = compute_tree_digest(&root).expect("root");
        let mut map: HashMap<String, TreeObject> = sub
            .trees
            .into_iter()
            .map(|(d, t, _)| (d.blake3_hex, t))
            .collect();
        map.insert(root_digest.blake3_hex.clone(), root);
        assert!(matches!(
            flatten_tree_objects(&root_digest, &map),
            Err(CasIntegrityError::TotalBytesMismatch { .. })
        ));

        // M3: sibling case-folding collisions in build_tree_hierarchy & verify_tree_object.
        let err_readme = build_tree_hierarchy(
            &[
                ManifestInputFile {
                    path: "docs/README.md",
                    executable: false,
                    data: b"a",
                },
                ManifestInputFile {
                    path: "docs/readme.md",
                    executable: false,
                    data: b"b",
                },
            ],
            MAX_CHUNK_BYTES,
        )
        .expect_err("README.md vs readme.md must collide");
        assert!(matches!(
            err_readme,
            CasIntegrityError::CaseCollision { ref first, ref second }
            if first == "docs/README.md" && second == "docs/readme.md"
        ));

        let err_dir_file = build_tree_hierarchy(
            &[
                ManifestInputFile {
                    path: "Src/lib.rs",
                    executable: false,
                    data: b"a",
                },
                ManifestInputFile {
                    path: "src",
                    executable: false,
                    data: b"b",
                },
            ],
            MAX_CHUNK_BYTES,
        )
        .expect_err("Src dir vs src file must collide");
        assert!(matches!(
            err_dir_file,
            CasIntegrityError::CaseCollision { .. }
        ));

        // NFC vs NFD Unicode equivalence collision.
        let err_nfc = build_tree_hierarchy(
            &[
                ManifestInputFile {
                    path: "caf\u{00e9}.txt",
                    executable: false,
                    data: b"a",
                },
                ManifestInputFile {
                    path: "cafe\u{0301}.txt",
                    executable: false,
                    data: b"b",
                },
            ],
            MAX_CHUNK_BYTES,
        )
        .expect_err("NFC vs NFD must collide");
        assert!(matches!(err_nfc, CasIntegrityError::CaseCollision { .. }));

        // Also rejected by verify_tree_object directly.
        let empty_hex = blake3::hash(b"").to_hex().to_string();
        let crafted = TreeObject {
            schema_version: TREE_SCHEMA_VERSION,
            entries: vec![
                TreeEntry {
                    name: "README.md".into(),
                    kind: TreeEntryKind::File,
                    executable: false,
                    size: 0,
                    file_blake3_hex: Some(empty_hex.clone()),
                    chunks: Vec::new(),
                    tree: None,
                },
                TreeEntry {
                    name: "readme.md".into(),
                    kind: TreeEntryKind::File,
                    executable: false,
                    size: 0,
                    file_blake3_hex: Some(empty_hex),
                    chunks: Vec::new(),
                    tree: None,
                },
            ],
        };
        assert!(matches!(
            verify_tree_object(&crafted),
            Err(CasIntegrityError::CaseCollision { .. })
        ));
    }
}
