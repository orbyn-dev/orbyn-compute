//! Phase 1b-2 account-scoped encrypted CAS objects (`v3` data path), `RootCap`, compact binary
//! `TreeObjectV3`, signed submitter claims, and `orbyn-engine` keychain envelope helpers.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use compute_contracts::{
    CONTEXT_SUBMITTER_CLAIM_V1, CasDigest, MerkleEntry, MerkleManifest, SUBMITTER_CLAIM_VERSION_V1,
    SignedSubmitterClaim,
};
use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::cas::{
    CasIntegrityError, MAX_CHUNK_BYTES, MAX_TREE_DEPTH, MAX_TREE_ENTRIES, MAX_TREE_VISITS,
    ManifestInputFile, compress_chunk, decompress_chunk, fold_tree_entry_name,
    validate_relative_path, validate_tree_entry_name,
};
use crate::{
    CryptoError, DeviceKeys, DevicePublic, JobKey, NONCE_LEN, SealedPayload, WrappedJobKey,
    bind_context, constant_time_eq, push_len_prefixed, random, unwrap_job_key, verify_signature,
    wrap_job_key,
};

/// `orbyn-engine` keychain zone holding Compute's Account Object Key (AOK).
pub const COMPUTE_OBJECTS_ZONE: &str = "compute.objects";
/// HKDF info string for deriving the keyed BLAKE3 `object_id` MAC key from an AOK.
pub const INFO_OBJECT_ID_V1: &str = "orbyn/compute/object-id/v1";
/// HKDF info string for deriving the keyed BLAKE3 `dek` key from an AOK.
pub const INFO_OBJECT_DEK_V1: &str = "orbyn/compute/object-dek/v1";
/// AEAD context for account-scoped encrypted CAS objects (`chunk` or `tree`).
pub const CONTEXT_OBJECT_V1: &str = "orbyn/compute/object/v1";
/// AAD tag inside [`object_aad`] matching `phase1b_object_key_design.md`.
pub const OBJECT_AAD_TAG_V1: &str = "obj/v1";
/// AEAD context for per-job sealed [`RootCap`].
pub const CONTEXT_ROOT_CAP_V1: &str = "orbyn/compute/root-cap/v1";
/// Label prefix used by `orbyn-engine` keychain envelopes (`orbyn/zone-key/v1`).
pub const ZONE_KEY_LABEL_V1: &str = "orbyn/zone-key/v1";
/// Wrapping context used by `orbyn-engine` `orbyn_crypto::wrap_key`.
pub const ENGINE_WRAP_CONTEXT_V1: &str = "orbyn/wrap/v1";
/// Signature context used by `orbyn-engine` `KeyRotation` proofs.
pub const ZONE_ROTATION_CONTEXT_V1: &str = "orbyn/zone-key-rotation/v1";

/// Default maximum entries in a single [`TreeObjectV3`] node before splitting via `InlineShard`.
pub const V3_TREE_SPLIT_FANOUT: usize = 2048;

const V3_TREE_MAGIC: &[u8; 4] = b"OBT3";
const V3_TREE_FORMAT_VERSION: u8 = 3;
const ROOT_CAP_FORMAT_VERSION: u8 = 1;
const ROOT_CAP_ENCODED_LEN: usize = 1 + 32 + 32 + 32 + 8;
const MERKLE_ROOT_DOMAIN: &[u8] = b"orbyn/compute/merkle-root/v1";

/// Parses a standard dashed or undashed 32-hex-char UUID string into 16 big-endian bytes.
pub fn parse_uuid_bytes(raw: &str) -> Result<[u8; 16], CryptoError> {
    let mut hex_chars = [0u8; 32];
    let mut count = 0usize;
    for b in raw.trim().bytes() {
        if b == b'-' {
            continue;
        }
        if !b.is_ascii_hexdigit() || count >= 32 {
            return Err(CryptoError::InvalidKey);
        }
        hex_chars[count] = b;
        count += 1;
    }
    if count != 32 {
        return Err(CryptoError::InvalidKey);
    }
    let mut out = [0u8; 16];
    for (i, slot) in out.iter_mut().enumerate() {
        let hi = hex_nibble(hex_chars[i * 2])?;
        let lo = hex_nibble(hex_chars[i * 2 + 1])?;
        *slot = (hi << 4) | lo;
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> Result<u8, CryptoError> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(CryptoError::InvalidKey),
    }
}

/// Encodes a 32-byte digest or `object_id` as 64 lowercase hexadecimal characters.
pub fn encode_hex32(bytes: &[u8; 32]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(64);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Decodes a 64-character hex string into 32 bytes.
pub fn decode_hex32(hex: &str) -> Result<[u8; 32], CryptoError> {
    let bytes = hex.trim().as_bytes();
    if bytes.len() != 64 {
        return Err(CryptoError::InvalidKey);
    }
    let mut out = [0u8; 32];
    for (i, slot) in out.iter_mut().enumerate() {
        let hi = hex_nibble(bytes[i * 2])?;
        let lo = hex_nibble(bytes[i * 2 + 1])?;
        *slot = (hi << 4) | lo;
    }
    Ok(out)
}

/// Account-wide root key for `v3` account-scoped object reuse.
/// Zeroized on drop with redacted `Debug`.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct AccountObjectKey {
    key_id: [u8; 16],
    secret: [u8; 32],
}

impl PartialEq for AccountObjectKey {
    fn eq(&self, other: &Self) -> bool {
        constant_time_eq(&self.key_id, &other.key_id)
            && constant_time_eq(&self.secret, &other.secret)
    }
}

impl Eq for AccountObjectKey {}

impl fmt::Debug for AccountObjectKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AccountObjectKey")
            .field("key_id", &B64.encode(self.key_id))
            .field("secret", &"[redacted]")
            .finish()
    }
}

impl AccountObjectKey {
    /// Generates a fresh random 256-bit AOK and 128-bit `key_id`.
    pub fn generate() -> Result<Self, CryptoError> {
        Ok(Self {
            key_id: random()?,
            secret: random()?,
        })
    }

    /// Reconstructs an [`AccountObjectKey`] from persisted `(key_id, secret)` bytes.
    pub fn from_parts(key_id: [u8; 16], secret: [u8; 32]) -> Self {
        Self { key_id, secret }
    }

    pub fn key_id(&self) -> &[u8; 16] {
        &self.key_id
    }

    pub fn key_id_b64(&self) -> String {
        B64.encode(self.key_id)
    }

    pub fn secret_bytes(&self) -> &[u8; 32] {
        &self.secret
    }

    /// Derives `(id_key, dek_key)` for `account_id` via HKDF-SHA256 (`salt = account_id || key_id`).
    pub fn derive_subkeys(&self, account_id: &str) -> Result<AccountObjectSubkeys, CryptoError> {
        let mut salt = Vec::with_capacity(account_id.len() + 16);
        salt.extend_from_slice(account_id.as_bytes());
        salt.extend_from_slice(&self.key_id);
        let hk = Hkdf::<Sha256>::new(Some(&salt), &self.secret);
        let mut id_key = Zeroizing::new([0u8; 32]);
        hk.expand(INFO_OBJECT_ID_V1.as_bytes(), id_key.as_mut())
            .map_err(|_| CryptoError::Derive)?;
        let mut dek_key = Zeroizing::new([0u8; 32]);
        hk.expand(INFO_OBJECT_DEK_V1.as_bytes(), dek_key.as_mut())
            .map_err(|_| CryptoError::Derive)?;
        Ok(AccountObjectSubkeys {
            id_key: *id_key,
            dek_key: *dek_key,
        })
    }
}

/// Account-scoped derived keys (`id_key` for opaque `object_id`, `dek_key` for per-object AEAD keys).
/// Never leaves trusted submitter devices; workers receive only per-object `dek`s inside sealed trees.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct AccountObjectSubkeys {
    id_key: [u8; 32],
    dek_key: [u8; 32],
}

impl PartialEq for AccountObjectSubkeys {
    fn eq(&self, other: &Self) -> bool {
        constant_time_eq(&self.id_key, &other.id_key)
            && constant_time_eq(&self.dek_key, &other.dek_key)
    }
}

impl Eq for AccountObjectSubkeys {}

impl fmt::Debug for AccountObjectSubkeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AccountObjectSubkeys(..)")
    }
}

/// Object domain tag distinguishing file data chunks from tree nodes so `object_id` and `dek`
/// never collide between a file chunk and an identical-byte encoded tree.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ObjectKind {
    Chunk,
    Tree,
}

impl ObjectKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Chunk => "chunk",
            Self::Tree => "tree",
        }
    }
}

/// Canonical AAD for v3 account-scoped object encryption: `(account_id, "obj/v1", kind, object_id)`.
pub fn object_aad(account_id: &str, kind: ObjectKind, object_id: &[u8; 32]) -> Vec<u8> {
    let mut out = Vec::with_capacity(64 + account_id.len());
    push_len_prefixed(&mut out, account_id.as_bytes());
    push_len_prefixed(&mut out, OBJECT_AAD_TAG_V1.as_bytes());
    push_len_prefixed(&mut out, kind.as_str().as_bytes());
    out.extend_from_slice(object_id);
    out
}

/// Sealed v3 CAS object ready for `POST /v1/objects/missing` and `PUT /v1/objects/{object_id}`.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SealedObject {
    #[zeroize(skip)]
    pub kind: ObjectKind,
    pub object_id: [u8; 32],
    pub dek: [u8; 32],
    pub pt_digest: [u8; 32],
    #[zeroize(skip)]
    pub plaintext_size: u64,
    #[zeroize(skip)]
    pub payload: SealedPayload,
}

impl fmt::Debug for SealedObject {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SealedObject")
            .field("kind", &self.kind)
            .field("object_id", &encode_hex32(&self.object_id))
            .field("pt_digest", &encode_hex32(&self.pt_digest))
            .field("dek", &"[redacted]")
            .field("plaintext_size", &self.plaintext_size)
            .field("ciphertext_len", &self.payload.to_bytes().len())
            .finish()
    }
}

impl AccountObjectSubkeys {
    /// Derives `(object_id, dek)` for `(kind, pt_digest)` using keyed BLAKE3.
    pub fn derive_object_keys(
        &self,
        kind: ObjectKind,
        pt_digest: &[u8; 32],
    ) -> ([u8; 32], Zeroizing<[u8; 32]>) {
        let mut object_id_hasher = blake3::Hasher::new_keyed(&self.id_key);
        object_id_hasher.update(kind.as_str().as_bytes());
        object_id_hasher.update(pt_digest);
        let object_id = *object_id_hasher.finalize().as_bytes();

        let mut dek_hasher = blake3::Hasher::new_keyed(&self.dek_key);
        dek_hasher.update(kind.as_str().as_bytes());
        dek_hasher.update(pt_digest);
        let dek = Zeroizing::new(*dek_hasher.finalize().as_bytes());

        (object_id, dek)
    }

    /// Compresses (zstd) and seals `plaintext` (`<= MAX_CHUNK_BYTES`) with a fresh random 24-byte
    /// nonce under `dek = BLAKE3-keyed(dek_key, kind || pt_digest)`.
    pub fn seal_object(
        &self,
        account_id: &str,
        kind: ObjectKind,
        plaintext: &[u8],
    ) -> Result<SealedObject, CryptoError> {
        if plaintext.len() > MAX_CHUNK_BYTES {
            return Err(CasIntegrityError::ChunkTooLarge {
                size: plaintext.len(),
                max: MAX_CHUNK_BYTES,
            }
            .into());
        }
        let pt_digest = *blake3::hash(plaintext).as_bytes();
        let (object_id, dek) = self.derive_object_keys(kind, &pt_digest);
        let compressed = compress_chunk(plaintext)?;
        let nonce: [u8; NONCE_LEN] = random()?;
        let bound = bind_context(CONTEXT_OBJECT_V1, &object_aad(account_id, kind, &object_id));
        let cipher = XChaCha20Poly1305::new((&*dek).into());
        let ciphertext = cipher
            .encrypt(
                &XNonce::from(nonce),
                Payload {
                    msg: &compressed,
                    aad: &bound,
                },
            )
            .map_err(|_| CryptoError::Open)?;
        let payload = SealedPayload { nonce, ciphertext };
        if payload.to_bytes().len() > MAX_CHUNK_BYTES + 4096 {
            return Err(CasIntegrityError::ChunkTooLarge {
                size: payload.to_bytes().len(),
                max: MAX_CHUNK_BYTES + 4096,
            }
            .into());
        }
        Ok(SealedObject {
            kind,
            object_id,
            dek: *dek,
            pt_digest,
            plaintext_size: plaintext.len() as u64,
            payload,
        })
    }
}

/// Opens, decompresses, and verifies a v3 object without requiring the account's AOK.
pub fn open_object(
    account_id: &str,
    kind: ObjectKind,
    expected_object_id: &[u8; 32],
    dek: &[u8; 32],
    expected_pt_digest: &[u8; 32],
    sealed: &SealedPayload,
) -> Result<Vec<u8>, CryptoError> {
    let bound = bind_context(
        CONTEXT_OBJECT_V1,
        &object_aad(account_id, kind, expected_object_id),
    );
    let cipher = XChaCha20Poly1305::new(dek.into());
    let compressed = Zeroizing::new(
        cipher
            .decrypt(
                &XNonce::from(sealed.nonce),
                Payload {
                    msg: &sealed.ciphertext,
                    aad: &bound,
                },
            )
            .map_err(|_| CryptoError::Open)?,
    );
    let plaintext = decompress_chunk(&compressed)?;
    let actual_pt_digest = *blake3::hash(&plaintext).as_bytes();
    if !constant_time_eq(&actual_pt_digest, expected_pt_digest) {
        return Err(CasIntegrityError::DigestMismatch {
            expected: encode_hex32(expected_pt_digest),
            actual: encode_hex32(&actual_pt_digest),
        }
        .into());
    }
    Ok(plaintext)
}

/// Per-job capability opening the v3 root tree object without sharing the AOK with workers.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct RootCap {
    pub root_object_id: [u8; 32],
    pub root_dek: [u8; 32],
    pub root_pt_digest: [u8; 32],
    #[zeroize(skip)]
    pub total_bytes: u64,
}

impl PartialEq for RootCap {
    fn eq(&self, other: &Self) -> bool {
        constant_time_eq(&self.root_object_id, &other.root_object_id)
            && constant_time_eq(&self.root_dek, &other.root_dek)
            && constant_time_eq(&self.root_pt_digest, &other.root_pt_digest)
            && self.total_bytes == other.total_bytes
    }
}

impl Eq for RootCap {}

impl fmt::Debug for RootCap {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RootCap")
            .field("root_object_id", &encode_hex32(&self.root_object_id))
            .field("root_dek", &"[redacted]")
            .field("root_pt_digest", &encode_hex32(&self.root_pt_digest))
            .field("total_bytes", &self.total_bytes)
            .finish()
    }
}

impl RootCap {
    /// Serializes as canonical 105-byte wire bytes (`version=1 || root_object_id || root_dek || root_pt_digest || total_bytes`).
    pub fn encode(&self) -> Zeroizing<Vec<u8>> {
        let mut out = Zeroizing::new(Vec::with_capacity(ROOT_CAP_ENCODED_LEN));
        out.push(ROOT_CAP_FORMAT_VERSION);
        out.extend_from_slice(&self.root_object_id);
        out.extend_from_slice(&self.root_dek);
        out.extend_from_slice(&self.root_pt_digest);
        out.extend_from_slice(&self.total_bytes.to_be_bytes());
        out
    }

    /// Parses canonical 105-byte [`RootCap`] wire bytes.
    pub fn decode(bytes: &[u8]) -> Result<Self, CryptoError> {
        if bytes.len() != ROOT_CAP_ENCODED_LEN || bytes[0] != ROOT_CAP_FORMAT_VERSION {
            return Err(CryptoError::Open);
        }
        let root_object_id: [u8; 32] = bytes[1..33].try_into().map_err(|_| CryptoError::Open)?;
        let root_dek: [u8; 32] = bytes[33..65].try_into().map_err(|_| CryptoError::Open)?;
        let root_pt_digest: [u8; 32] = bytes[65..97].try_into().map_err(|_| CryptoError::Open)?;
        let total_len_bytes: [u8; 8] = bytes[97..105].try_into().map_err(|_| CryptoError::Open)?;
        Ok(Self {
            root_object_id,
            root_dek,
            root_pt_digest,
            total_bytes: u64::from_be_bytes(total_len_bytes),
        })
    }
}

fn root_cap_aad(account_id: &str, job_id: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(16 + account_id.len() + job_id.len());
    push_len_prefixed(&mut out, account_id.as_bytes());
    push_len_prefixed(&mut out, job_id.as_bytes());
    out
}

/// Seals `cap` under `job_key` (`context = "orbyn/compute/root-cap/v1"`, `aad = (account_id, job_id)`).
pub fn seal_root_cap(
    job_key: &JobKey,
    account_id: &str,
    job_id: &str,
    cap: &RootCap,
) -> Result<SealedPayload, CryptoError> {
    let encoded = cap.encode();
    job_key.seal(
        CONTEXT_ROOT_CAP_V1,
        &root_cap_aad(account_id, job_id),
        &encoded,
    )
}

/// Opens a [`RootCap`] sealed under `job_key`.
pub fn open_root_cap(
    job_key: &JobKey,
    account_id: &str,
    job_id: &str,
    sealed: &SealedPayload,
) -> Result<RootCap, CryptoError> {
    let plaintext = Zeroizing::new(job_key.open(
        CONTEXT_ROOT_CAP_V1,
        &root_cap_aad(account_id, job_id),
        sealed,
    )?);
    RootCap::decode(&plaintext)
}

/// Single v3 chunk reference inside a compact binary [`TreeObjectV3`] file entry.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct V3ChunkRef {
    #[zeroize(skip)]
    pub size: u64,
    pub pt_digest: [u8; 32],
    pub object_id: [u8; 32],
    pub dek: [u8; 32],
}

impl PartialEq for V3ChunkRef {
    fn eq(&self, other: &Self) -> bool {
        self.size == other.size
            && constant_time_eq(&self.pt_digest, &other.pt_digest)
            && constant_time_eq(&self.object_id, &other.object_id)
            && constant_time_eq(&self.dek, &other.dek)
    }
}

impl Eq for V3ChunkRef {}

impl fmt::Debug for V3ChunkRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("V3ChunkRef")
            .field("size", &self.size)
            .field("pt_digest", &encode_hex32(&self.pt_digest))
            .field("object_id", &encode_hex32(&self.object_id))
            .field("dek", &"[redacted]")
            .finish()
    }
}

/// Discriminant for entries inside a compact binary [`TreeObjectV3`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum TreeV3EntryKind {
    File = 1,
    Dir = 2,
    /// Internal continuation shard splitting large directories without altering file paths.
    InlineShard = 3,
}

/// Entry inside a compact binary [`TreeObjectV3`].
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct TreeV3Entry {
    pub name: String,
    #[zeroize(skip)]
    pub kind: TreeV3EntryKind,
    #[zeroize(skip)]
    pub executable: bool,
    #[zeroize(skip)]
    pub size: u64,
    /// Whole-file BLAKE3 plaintext digest (`File`) or child tree plaintext digest (`Dir`/`InlineShard`).
    pub pt_digest: [u8; 32],
    /// Account-scoped child tree `object_id` (`Dir`/`InlineShard`; zeros for `File`).
    pub object_id: [u8; 32],
    /// Account-scoped child tree `dek` (`Dir`/`InlineShard`; zeros for `File`).
    pub dek: [u8; 32],
    /// Ordered `<= 8 MiB` chunk references (`File` only).
    pub chunks: Vec<V3ChunkRef>,
}

impl PartialEq for TreeV3Entry {
    fn eq(&self, other: &Self) -> bool {
        self.name == other.name
            && self.kind == other.kind
            && self.executable == other.executable
            && self.size == other.size
            && constant_time_eq(&self.pt_digest, &other.pt_digest)
            && constant_time_eq(&self.object_id, &other.object_id)
            && constant_time_eq(&self.dek, &other.dek)
            && self.chunks == other.chunks
    }
}

impl Eq for TreeV3Entry {}

impl fmt::Debug for TreeV3Entry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TreeV3Entry")
            .field("name", &self.name)
            .field("kind", &self.kind)
            .field("executable", &self.executable)
            .field("size", &self.size)
            .field("pt_digest", &encode_hex32(&self.pt_digest))
            .field("object_id", &encode_hex32(&self.object_id))
            .field("dek", &"[redacted]")
            .field("chunks_len", &self.chunks.len())
            .finish()
    }
}

/// Compact binary v3 directory tree object carrying per-entry `object_id`, `dek`, and `pt_digest`.
#[derive(Clone, Debug, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct TreeObjectV3 {
    #[zeroize(skip)]
    pub version: u8,
    pub entries: Vec<TreeV3Entry>,
}

impl Default for TreeObjectV3 {
    fn default() -> Self {
        Self {
            version: V3_TREE_FORMAT_VERSION,
            entries: Vec::new(),
        }
    }
}

/// Validates invariants on [`TreeObjectV3`].
pub fn verify_v3_tree_object(tree: &TreeObjectV3) -> Result<(), CasIntegrityError> {
    if tree.version != V3_TREE_FORMAT_VERSION {
        return Err(CasIntegrityError::UnsupportedSchemaVersion(u32::from(
            tree.version,
        )));
    }
    let has_shards = tree
        .entries
        .iter()
        .any(|e| e.kind == TreeV3EntryKind::InlineShard);
    let has_named = tree
        .entries
        .iter()
        .any(|e| e.kind != TreeV3EntryKind::InlineShard);
    if has_shards && has_named {
        return Err(CasIntegrityError::InvalidManifestEncoding);
    }

    let mut prev_name: Option<&str> = None;
    let mut folded_names: HashMap<String, &str> = HashMap::with_capacity(tree.entries.len());
    let mut total_size: u64 = 0;

    for entry in &tree.entries {
        match entry.kind {
            TreeV3EntryKind::InlineShard => {
                if !entry.name.is_empty() || entry.executable || !entry.chunks.is_empty() {
                    return Err(CasIntegrityError::InvalidManifestEncoding);
                }
            }
            TreeV3EntryKind::File => {
                validate_tree_entry_name(&entry.name)?;
                if let Some(prev) = prev_name {
                    if prev == entry.name {
                        return Err(CasIntegrityError::DuplicatePath(entry.name.clone()));
                    }
                    if prev > entry.name.as_str() {
                        return Err(CasIntegrityError::UnsortedManifest);
                    }
                }
                prev_name = Some(entry.name.as_str());
                let folded = fold_tree_entry_name(&entry.name);
                if let Some(existing) = folded_names.insert(folded, entry.name.as_str()) {
                    return Err(CasIntegrityError::CaseCollision {
                        first: existing.to_string(),
                        second: entry.name.clone(),
                    });
                }
                let mut chunk_sum: u64 = 0;
                for chunk in &entry.chunks {
                    if chunk.size == 0 {
                        return Err(CasIntegrityError::ZeroLengthChunk);
                    }
                    if chunk.size > MAX_CHUNK_BYTES as u64 {
                        return Err(CasIntegrityError::ChunkTooLarge {
                            size: usize::try_from(chunk.size).unwrap_or(usize::MAX),
                            max: MAX_CHUNK_BYTES,
                        });
                    }
                    chunk_sum = chunk_sum
                        .checked_add(chunk.size)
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
            TreeV3EntryKind::Dir => {
                validate_tree_entry_name(&entry.name)?;
                if let Some(prev) = prev_name {
                    if prev == entry.name {
                        return Err(CasIntegrityError::DuplicatePath(entry.name.clone()));
                    }
                    if prev > entry.name.as_str() {
                        return Err(CasIntegrityError::UnsortedManifest);
                    }
                }
                prev_name = Some(entry.name.as_str());
                let folded = fold_tree_entry_name(&entry.name);
                if let Some(existing) = folded_names.insert(folded, entry.name.as_str()) {
                    return Err(CasIntegrityError::CaseCollision {
                        first: existing.to_string(),
                        second: entry.name.clone(),
                    });
                }
                if entry.executable || !entry.chunks.is_empty() {
                    return Err(CasIntegrityError::InvalidManifestEncoding);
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

/// Validates and canonically encodes `tree` into compact binary wire bytes (`<= MAX_CHUNK_BYTES`).
pub fn encode_v3_tree(tree: &TreeObjectV3) -> Result<Zeroizing<Vec<u8>>, CasIntegrityError> {
    verify_v3_tree_object(tree)?;
    let entry_count = u32::try_from(tree.entries.len())
        .map_err(|_| CasIntegrityError::InvalidManifestEncoding)?;
    let mut out = Zeroizing::new(Vec::with_capacity(9 + tree.entries.len() * 116));
    out.extend_from_slice(V3_TREE_MAGIC);
    out.push(tree.version);
    out.extend_from_slice(&entry_count.to_be_bytes());
    for entry in &tree.entries {
        out.push(entry.kind as u8);
        out.push(u8::from(entry.executable));
        let name_bytes = entry.name.as_bytes();
        let name_len = u16::try_from(name_bytes.len())
            .map_err(|_| CasIntegrityError::InvalidManifestEncoding)?;
        out.extend_from_slice(&name_len.to_be_bytes());
        out.extend_from_slice(name_bytes);
        out.extend_from_slice(&entry.size.to_be_bytes());
        match entry.kind {
            TreeV3EntryKind::File => {
                out.extend_from_slice(&entry.pt_digest);
                let chunk_count = u32::try_from(entry.chunks.len())
                    .map_err(|_| CasIntegrityError::InvalidManifestEncoding)?;
                out.extend_from_slice(&chunk_count.to_be_bytes());
                for chunk in &entry.chunks {
                    out.extend_from_slice(&chunk.size.to_be_bytes());
                    out.extend_from_slice(&chunk.pt_digest);
                    out.extend_from_slice(&chunk.object_id);
                    out.extend_from_slice(&chunk.dek);
                }
            }
            TreeV3EntryKind::Dir | TreeV3EntryKind::InlineShard => {
                out.extend_from_slice(&entry.pt_digest);
                out.extend_from_slice(&entry.object_id);
                out.extend_from_slice(&entry.dek);
            }
        }
    }
    if out.len() > MAX_CHUNK_BYTES {
        return Err(CasIntegrityError::ChunkTooLarge {
            size: out.len(),
            max: MAX_CHUNK_BYTES,
        });
    }
    Ok(out)
}

struct ByteCursor<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> ByteCursor<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], CasIntegrityError> {
        let end = self
            .pos
            .checked_add(n)
            .ok_or(CasIntegrityError::InvalidManifestEncoding)?;
        if end > self.buf.len() {
            return Err(CasIntegrityError::InvalidManifestEncoding);
        }
        let slice = &self.buf[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    fn take_u8(&mut self) -> Result<u8, CasIntegrityError> {
        Ok(self.take(1)?[0])
    }

    fn take_u16(&mut self) -> Result<u16, CasIntegrityError> {
        let b: [u8; 2] = self
            .take(2)?
            .try_into()
            .map_err(|_| CasIntegrityError::InvalidManifestEncoding)?;
        Ok(u16::from_be_bytes(b))
    }

    fn take_u32(&mut self) -> Result<u32, CasIntegrityError> {
        let b: [u8; 4] = self
            .take(4)?
            .try_into()
            .map_err(|_| CasIntegrityError::InvalidManifestEncoding)?;
        Ok(u32::from_be_bytes(b))
    }

    fn take_u64(&mut self) -> Result<u64, CasIntegrityError> {
        let b: [u8; 8] = self
            .take(8)?
            .try_into()
            .map_err(|_| CasIntegrityError::InvalidManifestEncoding)?;
        Ok(u64::from_be_bytes(b))
    }

    fn take_32(&mut self) -> Result<[u8; 32], CasIntegrityError> {
        self.take(32)?
            .try_into()
            .map_err(|_| CasIntegrityError::InvalidManifestEncoding)
    }
}

/// Decodes and verifies compact binary [`TreeObjectV3`] bytes against `expected_pt_digest`.
pub fn decode_and_verify_v3_tree(
    encoded: &[u8],
    expected_pt_digest: &[u8; 32],
) -> Result<TreeObjectV3, CasIntegrityError> {
    if encoded.len() > MAX_CHUNK_BYTES {
        return Err(CasIntegrityError::ChunkTooLarge {
            size: encoded.len(),
            max: MAX_CHUNK_BYTES,
        });
    }
    let actual_pt = *blake3::hash(encoded).as_bytes();
    if !constant_time_eq(&actual_pt, expected_pt_digest) {
        return Err(CasIntegrityError::DigestMismatch {
            expected: encode_hex32(expected_pt_digest),
            actual: encode_hex32(&actual_pt),
        });
    }
    let mut cur = ByteCursor {
        buf: encoded,
        pos: 0,
    };
    if cur.take(4)? != V3_TREE_MAGIC {
        return Err(CasIntegrityError::InvalidManifestEncoding);
    }
    let version = cur.take_u8()?;
    if version != V3_TREE_FORMAT_VERSION {
        return Err(CasIntegrityError::UnsupportedSchemaVersion(u32::from(
            version,
        )));
    }
    let entry_count = cur.take_u32()? as usize;
    if entry_count > MAX_TREE_ENTRIES {
        return Err(CasIntegrityError::TreeLimitExceeded {
            limit_name: "max tree entries",
            limit: MAX_TREE_ENTRIES,
        });
    }
    let mut entries = Vec::with_capacity(entry_count.min(4096));
    for _ in 0..entry_count {
        let kind = match cur.take_u8()? {
            1 => TreeV3EntryKind::File,
            2 => TreeV3EntryKind::Dir,
            3 => TreeV3EntryKind::InlineShard,
            _ => return Err(CasIntegrityError::InvalidManifestEncoding),
        };
        let flags = cur.take_u8()?;
        if flags > 1 {
            return Err(CasIntegrityError::InvalidManifestEncoding);
        }
        let executable = flags == 1;
        let name_len = usize::from(cur.take_u16()?);
        let name_bytes = cur.take(name_len)?;
        let name = std::str::from_utf8(name_bytes)
            .map_err(|_| CasIntegrityError::InvalidManifestEncoding)?
            .to_string();
        let size = cur.take_u64()?;
        match kind {
            TreeV3EntryKind::File => {
                let pt_digest = cur.take_32()?;
                let chunk_count = cur.take_u32()? as usize;
                // Each chunk takes 104 encoded bytes; cap capacity to prevent OOM on corrupt headers.
                let max_possible = (encoded.len() - cur.pos) / 104;
                if chunk_count > max_possible {
                    return Err(CasIntegrityError::InvalidManifestEncoding);
                }
                let mut chunks = Vec::with_capacity(chunk_count);
                for _ in 0..chunk_count {
                    let chunk_size = cur.take_u64()?;
                    let chunk_pt = cur.take_32()?;
                    let object_id = cur.take_32()?;
                    let dek = cur.take_32()?;
                    chunks.push(V3ChunkRef {
                        size: chunk_size,
                        pt_digest: chunk_pt,
                        object_id,
                        dek,
                    });
                }
                entries.push(TreeV3Entry {
                    name,
                    kind,
                    executable,
                    size,
                    pt_digest,
                    object_id: [0u8; 32],
                    dek: [0u8; 32],
                    chunks,
                });
            }
            TreeV3EntryKind::Dir | TreeV3EntryKind::InlineShard => {
                let pt_digest = cur.take_32()?;
                let object_id = cur.take_32()?;
                let dek = cur.take_32()?;
                entries.push(TreeV3Entry {
                    name,
                    kind,
                    executable,
                    size,
                    pt_digest,
                    object_id,
                    dek,
                    chunks: Vec::new(),
                });
            }
        }
    }
    if cur.pos != encoded.len() {
        return Err(CasIntegrityError::InvalidManifestEncoding);
    }
    let tree = TreeObjectV3 { version, entries };
    verify_v3_tree_object(&tree)?;
    Ok(tree)
}

/// Built v3 workspace tree ready to upload deduplicated [`SealedObject`]s (`Chunk` + `Tree`).
#[derive(Debug)]
pub struct BuiltV3TreeManifest {
    pub root_cap: RootCap,
    pub root_sealed_bytes: usize,
    /// Direct top-level subtree `object_id` hexes (plus root) for `ShardConstraints.cache_affinity_digests`.
    pub top_level_subtree_object_ids: Vec<String>,
    /// Deduplicated sealed tree objects ordered bottom-up (root is last).
    pub trees: Vec<SealedObject>,
    /// Deduplicated sealed file chunk objects.
    pub chunks: Vec<SealedObject>,
    /// Total chunk objects produced (deduplicated).
    pub total_chunks: usize,
}

#[derive(Default)]
struct V3DirBuilderNode {
    files: BTreeMap<String, TreeV3Entry>,
    dirs: BTreeMap<String, V3DirBuilderNode>,
    folded_names: HashMap<String, String>,
}

impl V3DirBuilderNode {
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

fn compute_v3_plaintext_root_digest(node: &V3DirBuilderNode) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"orbyn/v3-ws-pt-root/v1\0");
    let mut entries: Vec<(&str, bool)> = Vec::with_capacity(node.files.len() + node.dirs.len());
    entries.extend(node.files.keys().map(|name| (name.as_str(), false)));
    entries.extend(node.dirs.keys().map(|name| (name.as_str(), true)));
    entries.sort_by(|a, b| a.0.cmp(b.0));

    let count = u64::try_from(entries.len()).unwrap_or(u64::MAX);
    hasher.update(&count.to_le_bytes());
    for (name, is_dir) in entries {
        let name_bytes = name.as_bytes();
        let name_len = u64::try_from(name_bytes.len()).unwrap_or(u64::MAX);
        if is_dir {
            hasher.update(&[2u8]);
            hasher.update(&name_len.to_le_bytes());
            hasher.update(name_bytes);
            let child_digest = compute_v3_plaintext_root_digest(&node.dirs[name]);
            hasher.update(&child_digest);
        } else {
            let file = &node.files[name];
            hasher.update(&[1u8]);
            hasher.update(&[u8::from(file.executable)]);
            hasher.update(&name_len.to_le_bytes());
            hasher.update(name_bytes);
            hasher.update(&file.size.to_le_bytes());
            hasher.update(&file.pt_digest);
            let chunk_count = u64::try_from(file.chunks.len()).unwrap_or(u64::MAX);
            hasher.update(&chunk_count.to_le_bytes());
            for chunk in &file.chunks {
                hasher.update(&chunk.size.to_le_bytes());
                hasher.update(&chunk.pt_digest);
            }
        }
    }
    *hasher.finalize().as_bytes()
}

struct V3BuildCtx<'a> {
    account_id: &'a str,
    subkeys: &'a AccountObjectSubkeys,
    fanout: usize,
    seen_tree_ids: HashSet<[u8; 32]>,
    trees_out: Vec<SealedObject>,
}

impl<'a> V3BuildCtx<'a> {
    fn seal_tree_node(&mut self, tree: &TreeObjectV3) -> Result<(TreeV3Entry, usize), CryptoError> {
        let encoded = encode_v3_tree(tree)?;
        let sealed = self
            .subkeys
            .seal_object(self.account_id, ObjectKind::Tree, &encoded)?;
        let sealed_len = sealed.payload.to_bytes().len();
        let entry_stub = TreeV3Entry {
            name: String::new(),
            kind: TreeV3EntryKind::InlineShard,
            executable: false,
            size: tree.entries.iter().try_fold(0u64, |acc, e| {
                acc.checked_add(e.size)
                    .ok_or(CasIntegrityError::IntegerOverflow)
            })?,
            pt_digest: sealed.pt_digest,
            object_id: sealed.object_id,
            dek: sealed.dek,
            chunks: Vec::new(),
        };
        if self.seen_tree_ids.insert(sealed.object_id) {
            self.trees_out.push(sealed);
        }
        Ok((entry_stub, sealed_len))
    }

    fn emit_entries_node(
        &mut self,
        entries: Vec<TreeV3Entry>,
        depth: usize,
    ) -> Result<(TreeV3Entry, usize, Vec<TreeV3Entry>), CryptoError> {
        if depth > MAX_TREE_DEPTH {
            return Err(CasIntegrityError::TreeLimitExceeded {
                limit_name: "max tree depth",
                limit: MAX_TREE_DEPTH,
            }
            .into());
        }
        if entries.len() <= self.fanout {
            let mut tree = TreeObjectV3 {
                version: V3_TREE_FORMAT_VERSION,
                entries,
            };
            match encode_v3_tree(&tree) {
                Ok(encoded) => {
                    if tree.entries.len() <= 1 || encoded.len() <= MAX_CHUNK_BYTES / 2 {
                        let (stub, sealed_len) = self.seal_tree_node(&tree)?;
                        let children = std::mem::take(&mut tree.entries);
                        return Ok((stub, sealed_len, children));
                    }
                    let taken = std::mem::take(&mut tree.entries);
                    return self.split_entries_into_shards(taken, depth);
                }
                Err(CasIntegrityError::ChunkTooLarge { .. }) if tree.entries.len() > 1 => {
                    let taken = std::mem::take(&mut tree.entries);
                    return self.split_entries_into_shards(taken, depth);
                }
                Err(err) => return Err(err.into()),
            }
        }
        self.split_entries_into_shards(entries, depth)
    }

    fn split_entries_into_shards(
        &mut self,
        entries: Vec<TreeV3Entry>,
        depth: usize,
    ) -> Result<(TreeV3Entry, usize, Vec<TreeV3Entry>), CryptoError> {
        let chunk_len = if entries.len() > self.fanout {
            self.fanout.max(1)
        } else {
            entries.len().div_ceil(2).max(1)
        };
        let mut shard_entries = Vec::with_capacity(entries.len().div_ceil(chunk_len));
        let mut iter = entries.into_iter();
        while iter.len() > 0 {
            let batch: Vec<TreeV3Entry> = iter.by_ref().take(chunk_len).collect();
            let (shard_stub, _, _) = self.emit_entries_node(batch, depth + 1)?;
            shard_entries.push(shard_stub);
        }
        if shard_entries.len() <= self.fanout {
            let mut tree = TreeObjectV3 {
                version: V3_TREE_FORMAT_VERSION,
                entries: shard_entries,
            };
            let encoded = encode_v3_tree(&tree)?;
            if tree.entries.len() <= 1 || encoded.len() <= MAX_CHUNK_BYTES / 2 {
                let (stub, sealed_len) = self.seal_tree_node(&tree)?;
                let children = std::mem::take(&mut tree.entries);
                return Ok((stub, sealed_len, children));
            }
            let taken = std::mem::take(&mut tree.entries);
            return self.split_entries_into_shards(taken, depth + 1);
        }
        self.split_entries_into_shards(shard_entries, depth + 1)
    }

    fn finalize_dir(
        &mut self,
        node: &V3DirBuilderNode,
        depth: usize,
    ) -> Result<(TreeV3Entry, usize, Vec<TreeV3Entry>), CryptoError> {
        if depth > MAX_TREE_DEPTH {
            return Err(CasIntegrityError::TreeLimitExceeded {
                limit_name: "max tree depth",
                limit: MAX_TREE_DEPTH,
            }
            .into());
        }
        let mut entries = Vec::with_capacity(node.files.len() + node.dirs.len());
        for (name, file_entry) in &node.files {
            if node.dirs.contains_key(name) {
                return Err(CasIntegrityError::DuplicatePath(name.clone()).into());
            }
            entries.push(file_entry.clone());
        }
        for (name, child_node) in &node.dirs {
            let (mut dir_stub, _, _) = self.finalize_dir(child_node, depth + 1)?;
            dir_stub.name = name.clone();
            dir_stub.kind = TreeV3EntryKind::Dir;
            entries.push(dir_stub);
        }
        entries.sort_by(|a, b| a.name.cmp(&b.name));
        self.emit_entries_node(entries, depth)
    }
}

#[allow(clippy::too_many_arguments)]
fn insert_v3_files(
    files: &[ManifestInputFile<'_>],
    chunk_size: usize,
    account_id: &str,
    subkeys: &AccountObjectSubkeys,
    root_node: &mut V3DirBuilderNode,
    seen_paths: &mut HashSet<String>,
    seen_chunks: &mut HashMap<[u8; 32], V3ChunkRef>,
    chunks_out: &mut Vec<SealedObject>,
) -> Result<(), CryptoError> {
    for file in files {
        validate_relative_path(file.path)?;
        if !seen_paths.insert(file.path.to_string()) {
            return Err(CasIntegrityError::DuplicatePath(file.path.to_string()).into());
        }
        if seen_paths.len() > MAX_TREE_ENTRIES {
            return Err(CasIntegrityError::TreeLimitExceeded {
                limit_name: "max tree entries",
                limit: MAX_TREE_ENTRIES,
            }
            .into());
        }
    }

    let mut sorted_files: Vec<&ManifestInputFile<'_>> = files.iter().collect();
    sorted_files.sort_by(|a, b| a.path.cmp(b.path));

    for file in sorted_files {
        let file_pt_digest = *blake3::hash(file.data).as_bytes();
        let raw_chunks = crate::cas::chunk_bytes(file.data, chunk_size)?;
        let mut chunk_refs = Vec::with_capacity(raw_chunks.len());
        for slice in raw_chunks {
            let chunk_pt = *blake3::hash(slice).as_bytes();
            let (chunk_object_id, _) = subkeys.derive_object_keys(ObjectKind::Chunk, &chunk_pt);
            if let Some(existing) = seen_chunks.get(&chunk_object_id) {
                chunk_refs.push(existing.clone());
            } else {
                let sealed = subkeys.seal_object(account_id, ObjectKind::Chunk, slice)?;
                let cref = V3ChunkRef {
                    size: slice.len() as u64,
                    pt_digest: sealed.pt_digest,
                    object_id: sealed.object_id,
                    dek: sealed.dek,
                };
                seen_chunks.insert(chunk_object_id, cref.clone());
                chunks_out.push(sealed);
                chunk_refs.push(cref);
            }
        }

        let mut parts = file.path.split('/').peekable();
        let mut cursor = &mut *root_node;
        let mut prefix = String::new();
        while let Some(seg) = parts.next() {
            validate_tree_entry_name(seg)?;
            cursor.register_segment(seg, &prefix)?;
            if parts.peek().is_none() {
                if cursor.dirs.contains_key(seg) || cursor.files.contains_key(seg) {
                    return Err(CasIntegrityError::DuplicatePath(file.path.to_string()).into());
                }
                cursor.files.insert(
                    seg.to_string(),
                    TreeV3Entry {
                        name: seg.to_string(),
                        kind: TreeV3EntryKind::File,
                        executable: file.executable,
                        size: file.data.len() as u64,
                        pt_digest: file_pt_digest,
                        object_id: [0u8; 32],
                        dek: [0u8; 32],
                        chunks: chunk_refs,
                    },
                );
                break;
            }
            if cursor.files.contains_key(seg) {
                return Err(CasIntegrityError::DuplicatePath(file.path.to_string()).into());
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

/// Builds a bottom-up v3 [`TreeObjectV3`] hierarchy with configurable directory `fanout`, sealing
/// every unique chunk and tree object under `subkeys` with fresh random nonces.
pub fn build_v3_tree_hierarchy_with_workspace_root_and_fanout(
    account_id: &str,
    subkeys: &AccountObjectSubkeys,
    workspace_files: &[ManifestInputFile<'_>],
    extra_files: &[ManifestInputFile<'_>],
    compute_workspace_root: bool,
    chunk_size: usize,
    fanout: usize,
) -> Result<(BuiltV3TreeManifest, Option<String>), CryptoError> {
    if chunk_size == 0 || chunk_size > MAX_CHUNK_BYTES {
        return Err(CasIntegrityError::InvalidChunkSize(chunk_size).into());
    }
    let fanout = fanout.max(2);
    let mut root_node = V3DirBuilderNode::default();
    let mut seen_paths = HashSet::with_capacity(workspace_files.len() + extra_files.len());
    let mut seen_chunks = HashMap::new();
    let mut chunks = Vec::new();

    insert_v3_files(
        workspace_files,
        chunk_size,
        account_id,
        subkeys,
        &mut root_node,
        &mut seen_paths,
        &mut seen_chunks,
        &mut chunks,
    )?;

    let workspace_root_pt_hex =
        compute_workspace_root.then(|| encode_hex32(&compute_v3_plaintext_root_digest(&root_node)));

    if !extra_files.is_empty() {
        insert_v3_files(
            extra_files,
            chunk_size,
            account_id,
            subkeys,
            &mut root_node,
            &mut seen_paths,
            &mut seen_chunks,
            &mut chunks,
        )?;
    }

    let mut ctx = V3BuildCtx {
        account_id,
        subkeys,
        fanout,
        seen_tree_ids: HashSet::new(),
        trees_out: Vec::new(),
    };
    let (root_stub, root_sealed_bytes, root_children) = ctx.finalize_dir(&root_node, 0)?;
    let mut top_level_subtree_object_ids = Vec::with_capacity(16);
    top_level_subtree_object_ids.push(encode_hex32(&root_stub.object_id));
    for child in &root_children {
        if matches!(
            child.kind,
            TreeV3EntryKind::Dir | TreeV3EntryKind::InlineShard
        ) {
            top_level_subtree_object_ids.push(encode_hex32(&child.object_id));
            if top_level_subtree_object_ids.len() >= 32 {
                break;
            }
        }
    }
    let total_chunks = chunks.len();
    let root_cap = RootCap {
        root_object_id: root_stub.object_id,
        root_dek: root_stub.dek,
        root_pt_digest: root_stub.pt_digest,
        total_bytes: root_stub.size,
    };

    Ok((
        BuiltV3TreeManifest {
            root_cap,
            root_sealed_bytes,
            top_level_subtree_object_ids,
            trees: ctx.trees_out,
            chunks,
            total_chunks,
        },
        workspace_root_pt_hex,
    ))
}

/// Builds a bottom-up v3 [`TreeObjectV3`] hierarchy using [`V3_TREE_SPLIT_FANOUT`].
pub fn build_v3_tree_hierarchy_with_workspace_root(
    account_id: &str,
    subkeys: &AccountObjectSubkeys,
    workspace_files: &[ManifestInputFile<'_>],
    extra_files: &[ManifestInputFile<'_>],
    compute_workspace_root: bool,
    chunk_size: usize,
) -> Result<(BuiltV3TreeManifest, Option<String>), CryptoError> {
    build_v3_tree_hierarchy_with_workspace_root_and_fanout(
        account_id,
        subkeys,
        workspace_files,
        extra_files,
        compute_workspace_root,
        chunk_size,
        V3_TREE_SPLIT_FANOUT,
    )
}

/// Flattened v3 file descriptor carrying chunk `object_id`, `dek`, and `pt_digest` for worker staging.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct FlattenedV3File {
    pub path: String,
    #[zeroize(skip)]
    pub executable: bool,
    #[zeroize(skip)]
    pub size_bytes: u64,
    pub file_pt_digest: [u8; 32],
    pub chunks: Vec<V3ChunkRef>,
}

impl fmt::Debug for FlattenedV3File {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FlattenedV3File")
            .field("path", &self.path)
            .field("executable", &self.executable)
            .field("size_bytes", &self.size_bytes)
            .field("chunks_len", &self.chunks.len())
            .finish()
    }
}

/// Flattens an in-memory map of verified [`TreeObjectV3`]s rooted at `root_cap` into a sorted file list,
/// enforcing [`MAX_TREE_DEPTH`], [`MAX_TREE_ENTRIES`], [`MAX_TREE_VISITS`], and case-folding safety.
pub fn flatten_v3_tree_objects(
    root_cap: &RootCap,
    trees: &HashMap<[u8; 32], TreeObjectV3>,
) -> Result<(Vec<FlattenedV3File>, MerkleManifest), CasIntegrityError> {
    flatten_v3_tree_objects_filtered(root_cap, trees, |_| true)
}

/// Flattens an in-memory map of verified [`TreeObjectV3`]s rooted at `root_cap`, descending only
/// into named subdirectories where `should_descend_dir(dir_rel)` returns `true` (used by sparse
/// checkouts). Always descends into `InlineShard` siblings representing the same directory.
pub fn flatten_v3_tree_objects_filtered<F>(
    root_cap: &RootCap,
    trees: &HashMap<[u8; 32], TreeObjectV3>,
    should_descend_dir: F,
) -> Result<(Vec<FlattenedV3File>, MerkleManifest), CasIntegrityError>
where
    F: Fn(&str) -> bool,
{
    struct FlattenState<'a, F> {
        trees: &'a HashMap<[u8; 32], TreeObjectV3>,
        should_descend_dir: F,
        seen_pt: HashMap<[u8; 32], [u8; 32]>,
        visits: usize,
        files: Vec<FlattenedV3File>,
        merkle_entries: Vec<MerkleEntry>,
    }

    fn walk<F: Fn(&str) -> bool>(
        prefix: &str,
        object_id: &[u8; 32],
        expected_pt: &[u8; 32],
        expected_size: Option<u64>,
        depth: usize,
        dir_folded: &mut HashMap<String, String>,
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
        let tree = state
            .trees
            .get(object_id)
            .ok_or(CasIntegrityError::InvalidManifestEncoding)?;
        let actual_pt = if let Some(cached_pt) = state.seen_pt.get(object_id) {
            *cached_pt
        } else {
            let encoded = encode_v3_tree(tree)?;
            let pt = *blake3::hash(&encoded).as_bytes();
            state.seen_pt.insert(*object_id, pt);
            pt
        };
        if !constant_time_eq(&actual_pt, expected_pt) {
            return Err(CasIntegrityError::DigestMismatch {
                expected: encode_hex32(expected_pt),
                actual: encode_hex32(&actual_pt),
            });
        }

        let mut dir_total: u64 = 0;
        for entry in &tree.entries {
            match entry.kind {
                TreeV3EntryKind::InlineShard => {
                    let shard_total = walk(
                        prefix,
                        &entry.object_id,
                        &entry.pt_digest,
                        Some(entry.size),
                        depth + 1,
                        dir_folded,
                        state,
                    )?;
                    dir_total = dir_total
                        .checked_add(shard_total)
                        .ok_or(CasIntegrityError::IntegerOverflow)?;
                }
                TreeV3EntryKind::File => {
                    if state.files.len() >= MAX_TREE_ENTRIES {
                        return Err(CasIntegrityError::TreeLimitExceeded {
                            limit_name: "max tree entries",
                            limit: MAX_TREE_ENTRIES,
                        });
                    }
                    let folded = fold_tree_entry_name(&entry.name);
                    if let Some(existing) = dir_folded.insert(folded, entry.name.clone()) {
                        return Err(CasIntegrityError::CaseCollision {
                            first: existing,
                            second: entry.name.clone(),
                        });
                    }
                    let rel = if prefix.is_empty() {
                        entry.name.clone()
                    } else {
                        format!("{prefix}/{}", entry.name)
                    };
                    dir_total = dir_total
                        .checked_add(entry.size)
                        .ok_or(CasIntegrityError::IntegerOverflow)?;
                    let chunks_manifest = entry
                        .chunks
                        .iter()
                        .map(|c| CasDigest {
                            blake3_hex: encode_hex32(&c.pt_digest),
                            size_bytes: c.size,
                        })
                        .collect();
                    state.merkle_entries.push(MerkleEntry {
                        path: rel.clone(),
                        executable: entry.executable,
                        size_bytes: entry.size,
                        file_blake3_hex: encode_hex32(&entry.pt_digest),
                        chunks: chunks_manifest,
                    });
                    state.files.push(FlattenedV3File {
                        path: rel,
                        executable: entry.executable,
                        size_bytes: entry.size,
                        file_pt_digest: entry.pt_digest,
                        chunks: entry.chunks.clone(),
                    });
                }
                TreeV3EntryKind::Dir => {
                    let folded = fold_tree_entry_name(&entry.name);
                    if let Some(existing) = dir_folded.insert(folded, entry.name.clone()) {
                        return Err(CasIntegrityError::CaseCollision {
                            first: existing,
                            second: entry.name.clone(),
                        });
                    }
                    let rel = if prefix.is_empty() {
                        entry.name.clone()
                    } else {
                        format!("{prefix}/{}", entry.name)
                    };
                    let child_total = if (state.should_descend_dir)(&rel) {
                        let mut child_folded = HashMap::new();
                        walk(
                            &rel,
                            &entry.object_id,
                            &entry.pt_digest,
                            Some(entry.size),
                            depth + 1,
                            &mut child_folded,
                            state,
                        )?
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
        seen_pt: HashMap::new(),
        visits: 0,
        files: Vec::new(),
        merkle_entries: Vec::new(),
    };
    let mut root_folded = HashMap::new();
    let _ = walk(
        "",
        &root_cap.root_object_id,
        &root_cap.root_pt_digest,
        Some(root_cap.total_bytes),
        0,
        &mut root_folded,
        &mut state,
    )?;
    state.files.sort_by(|a, b| a.path.cmp(&b.path));
    state.merkle_entries.sort_by(|a, b| a.path.cmp(&b.path));
    let mut total_bytes: u64 = 0;
    for entry in &state.merkle_entries {
        total_bytes = total_bytes
            .checked_add(entry.size_bytes)
            .ok_or(CasIntegrityError::IntegerOverflow)?;
    }

    let mut root_hasher = blake3::Hasher::new();
    root_hasher.update(MERKLE_ROOT_DOMAIN);
    root_hasher.update(&(state.merkle_entries.len() as u64).to_be_bytes());
    for entry in &state.merkle_entries {
        root_hasher.update(&(entry.path.len() as u64).to_be_bytes());
        root_hasher.update(entry.path.as_bytes());
        root_hasher.update(&[u8::from(entry.executable)]);
        root_hasher.update(&entry.size_bytes.to_be_bytes());
        root_hasher.update(&(entry.file_blake3_hex.len() as u64).to_be_bytes());
        root_hasher.update(entry.file_blake3_hex.as_bytes());
        root_hasher.update(&(entry.chunks.len() as u64).to_be_bytes());
        for chunk in &entry.chunks {
            root_hasher.update(&(chunk.blake3_hex.len() as u64).to_be_bytes());
            root_hasher.update(chunk.blake3_hex.as_bytes());
            root_hasher.update(&chunk.size_bytes.to_be_bytes());
        }
    }
    let root_blake3_hex = root_hasher.finalize().to_hex().to_string();

    Ok((
        state.files,
        MerkleManifest {
            schema_version: 1,
            root_blake3_hex,
            total_bytes,
            entries: state.merkle_entries,
        },
    ))
}

fn submitter_claim_transcript(
    version: u32,
    account_id: &str,
    device_id: &str,
    signing_key_b64: &str,
    issued_at_unix: i64,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(128 + account_id.len() + device_id.len());
    out.extend_from_slice(&version.to_be_bytes());
    push_len_prefixed(&mut out, account_id.as_bytes());
    push_len_prefixed(&mut out, device_id.as_bytes());
    push_len_prefixed(&mut out, signing_key_b64.as_bytes());
    out.extend_from_slice(&issued_at_unix.to_be_bytes());
    push_len_prefixed(&mut out, CONTEXT_SUBMITTER_CLAIM_V1.as_bytes());
    out
}

/// Signs a submitter eligibility claim (`{ device_id, account_id, "compute-submitter/v1" }`).
pub fn sign_submitter_claim(
    keys: &DeviceKeys,
    account_id: &str,
    device_id: &str,
    issued_at_unix: i64,
) -> SignedSubmitterClaim {
    let signing_key_b64 = B64.encode(keys.public().signing);
    let transcript = submitter_claim_transcript(
        SUBMITTER_CLAIM_VERSION_V1,
        account_id,
        device_id,
        &signing_key_b64,
        issued_at_unix,
    );
    let sig = keys.sign(CONTEXT_SUBMITTER_CLAIM_V1, &transcript);
    SignedSubmitterClaim {
        version: SUBMITTER_CLAIM_VERSION_V1,
        account_id: account_id.to_string(),
        device_id: device_id.to_string(),
        signing_key_b64,
        issued_at_unix,
        signature_b64: B64.encode(sig),
    }
}

/// Verifies a [`SignedSubmitterClaim`] against the Engine-trusted device's Ed25519 key.
pub fn verify_submitter_claim(
    claim: &SignedSubmitterClaim,
    trusted_device: &DevicePublic,
    expected_account_id: &str,
    expected_device_id: &str,
) -> Result<(), CryptoError> {
    if claim.version != SUBMITTER_CLAIM_VERSION_V1
        || claim.account_id != expected_account_id
        || claim.device_id != expected_device_id
    {
        return Err(CryptoError::Signature);
    }
    let claimed_signing: [u8; 32] = B64
        .decode(claim.signing_key_b64.trim())
        .map_err(|_| CryptoError::InvalidKey)?
        .try_into()
        .map_err(|_| CryptoError::InvalidKey)?;
    if !constant_time_eq(&claimed_signing, &trusted_device.signing) {
        return Err(CryptoError::Signature);
    }
    let sig: [u8; 64] = B64
        .decode(claim.signature_b64.trim())
        .map_err(|_| CryptoError::Signature)?
        .try_into()
        .map_err(|_| CryptoError::Signature)?;
    let transcript = submitter_claim_transcript(
        claim.version,
        &claim.account_id,
        &claim.device_id,
        &claim.signing_key_b64,
        claim.issued_at_unix,
    );
    verify_signature(
        trusted_device,
        CONTEXT_SUBMITTER_CLAIM_V1,
        &transcript,
        &sig,
    )
}

/// Builds the exact `orbyn-engine` `zone_key_label(account, zone, key_id)`.
pub fn zone_key_label(account: &[u8; 16], zone: &str, key_id: &[u8; 16]) -> Vec<u8> {
    let mut out = Vec::with_capacity(64 + zone.len());
    push_len_prefixed(&mut out, ZONE_KEY_LABEL_V1.as_bytes());
    push_len_prefixed(&mut out, account);
    push_len_prefixed(&mut out, zone.as_bytes());
    out.extend_from_slice(key_id);
    out
}

/// Seals `aok` from `sender` to `recipient` in exact `orbyn-engine` `orbyn/zone-key/v1` format:
/// `ephemeral(32) || signature(64) || sealed(24-byte nonce + ciphertext)`.
pub fn seal_zone_key_envelope(
    sender: &DeviceKeys,
    recipient: &DevicePublic,
    account: &[u8; 16],
    zone: &str,
    aok: &AccountObjectKey,
) -> Result<Vec<u8>, CryptoError> {
    let label = zone_key_label(account, zone, aok.key_id());
    let key = JobKey::from_bytes(*aok.secret_bytes());
    let wrapped = wrap_job_key(sender, recipient, ENGINE_WRAP_CONTEXT_V1, &label, &key)?;
    let sealed_bytes = wrapped.sealed.to_bytes();
    let mut out = Vec::with_capacity(32 + 64 + sealed_bytes.len());
    out.extend_from_slice(&wrapped.ephemeral);
    out.extend_from_slice(&wrapped.signature);
    out.extend_from_slice(&sealed_bytes);
    Ok(out)
}

/// Opens `orbyn-engine` `orbyn/zone-key/v1` envelope bytes signed by `sender`.
pub fn open_zone_key_envelope(
    recipient: &DeviceKeys,
    sender: &DevicePublic,
    account: &[u8; 16],
    zone: &str,
    key_id: &[u8; 16],
    envelope: &[u8],
) -> Result<AccountObjectKey, CryptoError> {
    if envelope.len() < 96 {
        return Err(CryptoError::Open);
    }
    let ephemeral: [u8; 32] = envelope[..32].try_into().map_err(|_| CryptoError::Open)?;
    let signature: [u8; 64] = envelope[32..96].try_into().map_err(|_| CryptoError::Open)?;
    let sealed = SealedPayload::from_bytes(&envelope[96..])?;
    let wrapped = WrappedJobKey {
        ephemeral,
        sealed,
        signature,
    };
    let label = zone_key_label(account, zone, key_id);
    let key = unwrap_job_key(recipient, sender, ENGINE_WRAP_CONTEXT_V1, &label, &wrapped)?;
    Ok(AccountObjectKey::from_parts(*key_id, *key.as_bytes()))
}

fn zone_rotation_message(
    account: &[u8; 16],
    zone: &str,
    new_key_id: &[u8; 16],
    previous_key_id: &[u8; 16],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(64 + zone.len());
    push_len_prefixed(&mut out, account);
    push_len_prefixed(&mut out, zone.as_bytes());
    out.extend_from_slice(new_key_id);
    out.extend_from_slice(previous_key_id);
    out
}

/// Signs an `orbyn-engine` `orbyn/zone-key-rotation/v1` proof.
pub fn sign_zone_key_rotation(
    device: &DeviceKeys,
    account: &[u8; 16],
    zone: &str,
    new_key_id: &[u8; 16],
    previous_key_id: &[u8; 16],
) -> [u8; 64] {
    device.sign(
        ZONE_ROTATION_CONTEXT_V1,
        &zone_rotation_message(account, zone, new_key_id, previous_key_id),
    )
}

/// Verifies an `orbyn-engine` `orbyn/zone-key-rotation/v1` proof against `signer`.
pub fn verify_zone_key_rotation(
    signer: &DevicePublic,
    account: &[u8; 16],
    zone: &str,
    new_key_id: &[u8; 16],
    previous_key_id: &[u8; 16],
    signature: &[u8; 64],
) -> Result<(), CryptoError> {
    verify_signature(
        signer,
        ZONE_ROTATION_CONTEXT_V1,
        &zone_rotation_message(account, zone, new_key_id, previous_key_id),
        signature,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aok_derives_domain_separated_keys_uses_random_nonces_and_redacts_debug() {
        let aok = AccountObjectKey::generate().expect("aok");
        let sub_a = aok.derive_subkeys("acc-a").expect("subkeys a");
        let sub_b = aok.derive_subkeys("acc-b").expect("subkeys b");

        let data = b"identical plaintext payload across chunk and tree";
        let c1 = sub_a
            .seal_object("acc-a", ObjectKind::Chunk, data)
            .expect("seal chunk 1");
        let c2 = sub_a
            .seal_object("acc-a", ObjectKind::Chunk, data)
            .expect("seal chunk 2");
        let t1 = sub_a
            .seal_object("acc-a", ObjectKind::Tree, data)
            .expect("seal tree");
        let c_other_acc = sub_b
            .seal_object("acc-b", ObjectKind::Chunk, data)
            .expect("seal acc b");

        // Fresh random 24-byte nonces: identical content produces different ciphertext & nonces.
        assert_eq!(c1.object_id, c2.object_id);
        assert_eq!(c1.dek, c2.dek);
        assert_eq!(c1.pt_digest, c2.pt_digest);
        assert_ne!(c1.payload.nonce, c2.payload.nonce);
        assert_ne!(c1.payload.to_bytes(), c2.payload.to_bytes());

        // Chunk vs Tree domain separation even for identical plaintext.
        assert_eq!(c1.pt_digest, t1.pt_digest);
        assert_ne!(c1.object_id, t1.object_id);
        assert_ne!(c1.dek, t1.dek);

        // Cross-account key separation & AAD mismatch.
        assert_ne!(c1.object_id, c_other_acc.object_id);
        assert_ne!(c1.dek, c_other_acc.dek);

        let opened = open_object(
            "acc-a",
            ObjectKind::Chunk,
            &c1.object_id,
            &c1.dek,
            &c1.pt_digest,
            &c1.payload,
        )
        .expect("open chunk");
        assert_eq!(opened, data);

        // Wrong kind / account / pt_digest / object_id fails cleanly.
        assert_eq!(
            open_object(
                "acc-a",
                ObjectKind::Tree,
                &c1.object_id,
                &c1.dek,
                &c1.pt_digest,
                &c1.payload,
            ),
            Err(CryptoError::Open)
        );
        assert_eq!(
            open_object(
                "acc-b",
                ObjectKind::Chunk,
                &c1.object_id,
                &c1.dek,
                &c1.pt_digest,
                &c1.payload,
            ),
            Err(CryptoError::Open)
        );
        let mut wrong_pt = c1.pt_digest;
        wrong_pt[0] ^= 1;
        assert!(matches!(
            open_object(
                "acc-a",
                ObjectKind::Chunk,
                &c1.object_id,
                &c1.dek,
                &wrong_pt,
                &c1.payload,
            ),
            Err(CryptoError::Cas(CasIntegrityError::DigestMismatch { .. }))
        ));

        // Redacted Debug guarantees no secret material in {:?}.
        let secret_b64 = B64.encode(aok.secret_bytes());
        let dek_hex = encode_hex32(&c1.dek);
        assert!(!format!("{aok:?}").contains(&secret_b64));
        assert!(!format!("{sub_a:?}").contains(&encode_hex32(&sub_a.id_key)));
        assert!(!format!("{c1:?}").contains(&dek_hex));
    }

    #[test]
    fn root_cap_roundtrip_and_aad_isolation() {
        let jk1 = JobKey::generate().expect("jk1");
        let jk2 = JobKey::generate().expect("jk2");
        let cap = RootCap {
            root_object_id: [1u8; 32],
            root_dek: [2u8; 32],
            root_pt_digest: [3u8; 32],
            total_bytes: 12_345,
        };
        assert!(!format!("{cap:?}").contains(&encode_hex32(&cap.root_dek)));

        let sealed = seal_root_cap(&jk1, "acc-1", "job-1", &cap).expect("seal root cap");
        let opened = open_root_cap(&jk1, "acc-1", "job-1", &sealed).expect("open root cap");
        assert_eq!(opened, cap);

        assert_eq!(
            open_root_cap(&jk2, "acc-1", "job-1", &sealed),
            Err(CryptoError::Open)
        );
        assert_eq!(
            open_root_cap(&jk1, "acc-2", "job-1", &sealed),
            Err(CryptoError::Open)
        );
        assert_eq!(
            open_root_cap(&jk1, "acc-1", "job-2", &sealed),
            Err(CryptoError::Open)
        );
    }

    #[test]
    fn v3_tree_builds_splits_large_dir_and_flattens_deterministically() {
        let aok = AccountObjectKey::generate().expect("aok");
        let subkeys = aok.derive_subkeys("acc-split").expect("subkeys");

        let mut filenames = Vec::new();
        let mut contents = Vec::new();
        for i in 0..25 {
            filenames.push(format!("bigdir/file_{i:03}.txt"));
            contents.push(format!("payload-{i}").into_bytes());
        }
        filenames.push("src/lib.rs".into());
        contents.push(b"pub fn hello() {}".to_vec());

        let inputs: Vec<ManifestInputFile<'_>> = filenames
            .iter()
            .zip(contents.iter())
            .map(|(p, d)| ManifestInputFile {
                path: p,
                executable: p.ends_with(".rs"),
                data: d,
            })
            .collect();

        // Force fanout = 4 so 25 files in `bigdir` must split across multiple InlineShard layers.
        let (built, ws_pt_a) = build_v3_tree_hierarchy_with_workspace_root_and_fanout(
            "acc-split",
            &subkeys,
            &inputs,
            &[],
            true,
            1024 * 1024,
            4,
        )
        .expect("build split v3 tree");
        assert!(built.trees.len() > 3);
        assert!(!built.top_level_subtree_object_ids.is_empty());

        // Determinism: reverse input order + extra shard config file still yields same workspace_root_pt_digest.
        let reversed: Vec<ManifestInputFile<'_>> = inputs.iter().copied().rev().collect();
        let extra = [ManifestInputFile {
            path: ".orbyn/shards/s0.json",
            executable: false,
            data: br#"{"cmd":"echo"}"#,
        }];
        let (_, ws_pt_b) = build_v3_tree_hierarchy_with_workspace_root_and_fanout(
            "acc-split",
            &subkeys,
            &reversed,
            &extra,
            true,
            1024 * 1024,
            4,
        )
        .expect("build reversed v3 tree");
        assert_eq!(ws_pt_a, ws_pt_b);

        // Worker opens every tree object purely with per-tree (object_id, dek, pt_digest) (no AOK!).
        let mut decoded_trees = HashMap::new();
        for sealed in &built.trees {
            let pt = open_object(
                "acc-split",
                ObjectKind::Tree,
                &sealed.object_id,
                &sealed.dek,
                &sealed.pt_digest,
                &sealed.payload,
            )
            .expect("open tree");
            let tree = decode_and_verify_v3_tree(&pt, &sealed.pt_digest).expect("decode tree");
            decoded_trees.insert(sealed.object_id, tree);
        }

        let (flattened, merkle) =
            flatten_v3_tree_objects(&built.root_cap, &decoded_trees).expect("flatten v3");
        assert_eq!(flattened.len(), 26);
        assert_eq!(flattened[0].path, "bigdir/file_000.txt");
        assert_eq!(flattened[24].path, "bigdir/file_024.txt");
        assert_eq!(flattened[25].path, "src/lib.rs");
        assert!(flattened[25].executable);
        assert_eq!(merkle.entries.len(), 26);
    }

    #[test]
    fn v3_tree_rejects_case_collision_across_inline_shards_and_dag_bombs() {
        // 1. Case collision hidden across InlineShard siblings in the same directory.
        let shard1_id = [11u8; 32];
        let shard2_id = [12u8; 32];
        let root_id = [10u8; 32];
        let mut trees = HashMap::new();
        let shard1_tree = TreeObjectV3 {
            version: V3_TREE_FORMAT_VERSION,
            entries: vec![TreeV3Entry {
                name: "Makefile".into(),
                kind: TreeV3EntryKind::File,
                executable: false,
                size: 0,
                pt_digest: *blake3::hash(b"").as_bytes(),
                object_id: [0u8; 32],
                dek: [0u8; 32],
                chunks: Vec::new(),
            }],
        };
        let shard1_pt = *blake3::hash(&encode_v3_tree(&shard1_tree).expect("enc1")).as_bytes();
        trees.insert(shard1_id, shard1_tree);
        let shard2_tree = TreeObjectV3 {
            version: V3_TREE_FORMAT_VERSION,
            entries: vec![TreeV3Entry {
                name: "makefile".into(),
                kind: TreeV3EntryKind::File,
                executable: false,
                size: 0,
                pt_digest: *blake3::hash(b"").as_bytes(),
                object_id: [0u8; 32],
                dek: [0u8; 32],
                chunks: Vec::new(),
            }],
        };
        let shard2_pt = *blake3::hash(&encode_v3_tree(&shard2_tree).expect("enc2")).as_bytes();
        trees.insert(shard2_id, shard2_tree);
        let root_tree = TreeObjectV3 {
            version: V3_TREE_FORMAT_VERSION,
            entries: vec![
                TreeV3Entry {
                    name: String::new(),
                    kind: TreeV3EntryKind::InlineShard,
                    executable: false,
                    size: 0,
                    pt_digest: shard1_pt,
                    object_id: shard1_id,
                    dek: [0u8; 32],
                    chunks: Vec::new(),
                },
                TreeV3Entry {
                    name: String::new(),
                    kind: TreeV3EntryKind::InlineShard,
                    executable: false,
                    size: 0,
                    pt_digest: shard2_pt,
                    object_id: shard2_id,
                    dek: [0u8; 32],
                    chunks: Vec::new(),
                },
            ],
        };
        let root_pt = *blake3::hash(&encode_v3_tree(&root_tree).expect("enc root")).as_bytes();
        trees.insert(root_id, root_tree);
        let cap = RootCap {
            root_object_id: root_id,
            root_dek: [0u8; 32],
            root_pt_digest: root_pt,
            total_bytes: 0,
        };
        assert!(matches!(
            flatten_v3_tree_objects(&cap, &trees),
            Err(CasIntegrityError::CaseCollision { .. })
        ));

        // 2. Empty-dir 24-level diamond DAG bomb hits MAX_TREE_VISITS before exponential blowup.
        let mut dag = HashMap::new();
        let mut child_pt = [0u8; 32];
        for level in (0u8..=24).rev() {
            let mut id = [0u8; 32];
            id[0] = level;
            let entries = if level == 24 {
                Vec::new()
            } else {
                let mut child = [0u8; 32];
                child[0] = level + 1;
                vec![
                    TreeV3Entry {
                        name: "a".into(),
                        kind: TreeV3EntryKind::Dir,
                        executable: false,
                        size: 0,
                        pt_digest: child_pt,
                        object_id: child,
                        dek: [0u8; 32],
                        chunks: Vec::new(),
                    },
                    TreeV3Entry {
                        name: "b".into(),
                        kind: TreeV3EntryKind::Dir,
                        executable: false,
                        size: 0,
                        pt_digest: child_pt,
                        object_id: child,
                        dek: [0u8; 32],
                        chunks: Vec::new(),
                    },
                ]
            };
            let tree = TreeObjectV3 {
                version: V3_TREE_FORMAT_VERSION,
                entries,
            };
            child_pt = *blake3::hash(&encode_v3_tree(&tree).expect("enc dag")).as_bytes();
            dag.insert(id, tree);
        }
        let dag_cap = RootCap {
            root_object_id: [0u8; 32],
            root_dek: [0u8; 32],
            root_pt_digest: child_pt,
            total_bytes: 0,
        };
        assert!(matches!(
            flatten_v3_tree_objects(&dag_cap, &dag),
            Err(CasIntegrityError::TreeLimitExceeded {
                limit_name: "max tree visits",
                ..
            })
        ));

        // 3. Duplicate object_id reference with mismatched pt_digest is rejected cleanly.
        let leaf_tree = TreeObjectV3 {
            version: V3_TREE_FORMAT_VERSION,
            entries: Vec::new(),
        };
        let leaf_pt = *blake3::hash(&encode_v3_tree(&leaf_tree).expect("enc leaf")).as_bytes();
        let leaf_id = [42u8; 32];
        let parent_tree = TreeObjectV3 {
            version: V3_TREE_FORMAT_VERSION,
            entries: vec![
                TreeV3Entry {
                    name: "dir_a".into(),
                    kind: TreeV3EntryKind::Dir,
                    executable: false,
                    size: 0,
                    pt_digest: leaf_pt,
                    object_id: leaf_id,
                    dek: [0u8; 32],
                    chunks: Vec::new(),
                },
                TreeV3Entry {
                    name: "dir_b".into(),
                    kind: TreeV3EntryKind::Dir,
                    executable: false,
                    size: 0,
                    pt_digest: [0x99u8; 32],
                    object_id: leaf_id,
                    dek: [0u8; 32],
                    chunks: Vec::new(),
                },
            ],
        };
        let parent_pt =
            *blake3::hash(&encode_v3_tree(&parent_tree).expect("enc parent")).as_bytes();
        let parent_id = [41u8; 32];
        let dup_trees = HashMap::from([(leaf_id, leaf_tree), (parent_id, parent_tree)]);
        let dup_cap = RootCap {
            root_object_id: parent_id,
            root_dek: [0u8; 32],
            root_pt_digest: parent_pt,
            total_bytes: 0,
        };
        assert!(matches!(
            flatten_v3_tree_objects(&dup_cap, &dup_trees),
            Err(CasIntegrityError::DigestMismatch { .. })
        ));
    }

    #[test]
    fn engine_zone_envelope_rotation_and_submitter_claim_verify() {
        let sender = DeviceKeys::generate().expect("sender");
        let recipient = DeviceKeys::generate().expect("recipient");
        let impostor = DeviceKeys::generate().expect("impostor");
        let account_uuid = parse_uuid_bytes("550e8400-e29b-41d4-a716-446655440000").expect("uuid");
        let aok = AccountObjectKey::generate().expect("aok");
        let next_aok = AccountObjectKey::generate().expect("next aok");

        let env = seal_zone_key_envelope(
            &sender,
            &recipient.public(),
            &account_uuid,
            COMPUTE_OBJECTS_ZONE,
            &aok,
        )
        .expect("seal envelope");
        let opened = open_zone_key_envelope(
            &recipient,
            &sender.public(),
            &account_uuid,
            COMPUTE_OBJECTS_ZONE,
            aok.key_id(),
            &env,
        )
        .expect("open envelope");
        assert_eq!(opened, aok);

        assert_eq!(
            open_zone_key_envelope(
                &recipient,
                &impostor.public(),
                &account_uuid,
                COMPUTE_OBJECTS_ZONE,
                aok.key_id(),
                &env,
            ),
            Err(CryptoError::Signature)
        );
        assert_eq!(
            open_zone_key_envelope(
                &recipient,
                &sender.public(),
                &account_uuid,
                "other.zone",
                aok.key_id(),
                &env,
            ),
            Err(CryptoError::Signature)
        );

        // Rotation proof
        let rot_sig = sign_zone_key_rotation(
            &sender,
            &account_uuid,
            COMPUTE_OBJECTS_ZONE,
            next_aok.key_id(),
            aok.key_id(),
        );
        verify_zone_key_rotation(
            &sender.public(),
            &account_uuid,
            COMPUTE_OBJECTS_ZONE,
            next_aok.key_id(),
            aok.key_id(),
            &rot_sig,
        )
        .expect("verify rotation");
        assert_eq!(
            verify_zone_key_rotation(
                &impostor.public(),
                &account_uuid,
                COMPUTE_OBJECTS_ZONE,
                next_aok.key_id(),
                aok.key_id(),
                &rot_sig,
            ),
            Err(CryptoError::Signature)
        );

        // Submitter claim
        let claim = sign_submitter_claim(
            &sender,
            "550e8400-e29b-41d4-a716-446655440000",
            "dev-1",
            1_700_000_000,
        );
        verify_submitter_claim(
            &claim,
            &sender.public(),
            "550e8400-e29b-41d4-a716-446655440000",
            "dev-1",
        )
        .expect("verify claim");
        assert_eq!(
            verify_submitter_claim(
                &claim,
                &impostor.public(),
                "550e8400-e29b-41d4-a716-446655440000",
                "dev-1",
            ),
            Err(CryptoError::Signature)
        );
    }
}
