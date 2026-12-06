//! Pure in-memory BLAKE3 chunker, zstd framing, and sorted Merkle manifest builder/verifier.

use std::collections::HashSet;
use std::io::Read;

use compute_contracts::{CasDigest, MerkleEntry, MerkleManifest};
use thiserror::Error;

/// Maximum plaintext/ciphertext CAS chunk size (8 MiB, under Cloudflare Tunnel's 100 MiB cap).
pub const MAX_CHUNK_BYTES: usize = 8 * 1024 * 1024;

const MERKLE_ROOT_DOMAIN: &[u8] = b"orbyn/compute/merkle-root/v1";
const MANIFEST_SCHEMA_VERSION: u32 = 1;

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
}
