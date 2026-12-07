//! Pure end-to-end encryption, X25519/Ed25519 key wrapping, and BLAKE3 CAS framing.
//!
//! Zero OS, disk, or network I/O is performed in this crate.

pub mod cas;
pub mod objects;
pub mod shell;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use compute_contracts::{CasDigest, MerkleManifest, ScopedWorkerCert, TreeObject};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use hkdf::Hkdf;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use subtle::ConstantTimeEq;
use thiserror::Error;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

pub use cas::{
    BuiltTreeManifest, CasIntegrityError, MAX_CHUNK_BYTES, MAX_TREE_DEPTH, MAX_TREE_ENTRIES,
    MAX_TREE_VISITS, ManifestInputFile, PlainChunk, TREE_DIGEST_DOMAIN, build_merkle_manifest,
    build_tree_hierarchy, build_tree_hierarchy_with_workspace_root, chunk_bytes, compress_chunk,
    compute_tree_digest, compute_tree_digest_from_encoded, decode_and_verify_tree_object,
    decompress_chunk, encode_tree_object, flatten_tree_objects, flatten_tree_objects_filtered,
    validate_relative_path, validate_tree_entry_name, verify_chunk_bytes, verify_file_chunks,
    verify_merkle_manifest, verify_tree_object,
};
pub use objects::{
    AccountObjectKey, AccountObjectSubkeys, BuiltV3TreeManifest, COMPUTE_OBJECTS_ZONE,
    CONTEXT_OBJECT_V1, CONTEXT_ROOT_CAP_V1, ENGINE_WRAP_CONTEXT_V1, FlattenedV3File,
    INFO_OBJECT_DEK_V1, INFO_OBJECT_ID_V1, OBJECT_AAD_TAG_V1, ObjectKind, RootCap, SealedObject,
    TreeObjectV3, TreeV3Entry, TreeV3EntryKind, V3_TREE_SPLIT_FANOUT, V3ChunkRef,
    ZONE_KEY_LABEL_V1, ZONE_ROTATION_CONTEXT_V1, build_v3_tree_hierarchy_with_workspace_root,
    build_v3_tree_hierarchy_with_workspace_root_and_fanout, decode_and_verify_v3_tree,
    decode_hex32, encode_hex32, encode_v3_tree, flatten_v3_tree_objects,
    flatten_v3_tree_objects_filtered, object_aad, open_object, open_root_cap,
    open_zone_key_envelope, parse_uuid_bytes, seal_root_cap, seal_zone_key_envelope,
    sign_submitter_claim, sign_zone_key_rotation, verify_submitter_claim, verify_v3_tree_object,
    verify_zone_key_rotation,
};
pub use shell::{
    CONTEXT_SHELL_OPEN_V1, CONTEXT_SHELL_READY_V1, CONTEXT_SHELL_V1, ShellCipher,
    ShellEphemeralKeypair, ShellRole, ShellStreamReader, ShellStreamWriter, sign_shell_open,
    sign_shell_ready, verify_shell_open, verify_shell_ready,
};

/// Length of an XChaCha20-Poly1305 nonce in bytes.
pub const NONCE_LEN: usize = 24;

/// AEAD context for encrypted CAS chunks (`<= 8 MiB`).
pub const CONTEXT_CHUNK_V1: &str = "orbyn/compute/chunk/v1";
/// AEAD context for encrypted workspace/artifact [`MerkleManifest`] payloads.
pub const CONTEXT_MANIFEST_V1: &str = "orbyn/compute/manifest/v1";
/// AEAD context for encrypted v2 [`TreeObject`] directory nodes in CAS.
pub const CONTEXT_TREE_V1: &str = "orbyn/compute/tree/v1";
/// AEAD context for encrypted streaming log frames.
pub const CONTEXT_LOG_V1: &str = "orbyn/compute/log/v1";
/// Domain-separation context for X25519 + HKDF-SHA256 + Ed25519 job key wrapping.
pub const CONTEXT_WRAP_V1: &str = "orbyn/compute/wrap/v1";
/// Domain-separation context for node WebSocket connect proofs.
pub const CONNECT_CONTEXT: &str = "orbyn/compute-connect/v1";
/// Domain-separation prefix for canonical Action Cache keys.
pub const ACTION_KEY_DOMAIN_V1: &[u8] = b"orbyn/compute-action-key/v1";
/// Domain-separation context for trusted-device-issued scoped compute-only worker certificates.
pub const CONTEXT_SCOPED_WORKER_CERT_V1: &[u8] = b"orbyn/compute-scoped-worker-cert/v1";
/// Domain-separation context for mutual Ed25519 LAN peer HTTP requests.
pub const CONTEXT_LAN_AUTH_V1: &[u8] = b"orbyn/compute-lan/v1";
/// Domain-separation context for `Authorization: OrbynScoped` CAS HTTP requests.
pub const CONTEXT_SCOPED_HTTP_V1: &[u8] = b"orbyn/compute-scoped-http/v1";
/// Domain-separation context for ephemeral X25519 + XChaCha20-Poly1305 LAN CAS chunk responses.
pub const CONTEXT_LAN_CAS_V1: &str = "orbyn/compute-lan-cas/v1";

/// Computes a canonical 64-character lowercase BLAKE3 hex action cache key.
///
/// Sorts `parent_action_hashes` by `parent_shard_id`, length-prefixes every field with
/// little-endian `u64`, and never transmits plaintext commands outside the client.
pub fn compute_action_key_hash(
    cmd_canonical_bytes: &[u8],
    workspace_root_blake3_hex: &str,
    constraints_canonical_bytes: &[u8],
    parent_action_hashes: &[(&str, &str)],
) -> String {
    let mut parents: Vec<(&str, &str)> = parent_action_hashes.to_vec();
    parents.sort_unstable_by(|a, b| a.0.cmp(b.0).then_with(|| a.1.cmp(b.1)));

    let mut hasher = blake3::Hasher::new();
    let push = |h: &mut blake3::Hasher, data: &[u8]| {
        h.update(&(data.len() as u64).to_le_bytes());
        h.update(data);
    };
    push(&mut hasher, ACTION_KEY_DOMAIN_V1);
    push(&mut hasher, cmd_canonical_bytes);
    push(&mut hasher, workspace_root_blake3_hex.as_bytes());
    push(&mut hasher, constraints_canonical_bytes);
    hasher.update(&(parents.len() as u64).to_le_bytes());
    for (parent_id, parent_hash) in parents {
        push(&mut hasher, parent_id.as_bytes());
        push(&mut hasher, parent_hash.as_bytes());
    }
    hasher.finalize().to_hex().to_string()
}

/// Errors raised during key generation, sealing, opening, signing, or key wrapping.
/// Error strings never contain secret key material or plaintext.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum CryptoError {
    #[error("the system random source failed")]
    Random,
    #[error(
        "ciphertext could not be opened: wrong key, wrong context, wrong AAD, or tampered bytes"
    )]
    Open,
    #[error("signature verification failed")]
    Signature,
    #[error("invalid cryptographic key bytes")]
    InvalidKey,
    #[error("key derivation failed")]
    Derive,
    #[error("CAS integrity error: {0}")]
    Cas(#[from] CasIntegrityError),
}

fn random<const N: usize>() -> Result<[u8; N], CryptoError> {
    let mut bytes = [0u8; N];
    getrandom::fill(&mut bytes).map_err(|_| CryptoError::Random)?;
    Ok(bytes)
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    bool::from(a.ct_eq(b))
}

/// Joins a domain-separation `context` and `aad` with a length prefix so distinct
/// `(context, aad)` pairs never collide.
pub(crate) fn bind_context(context: &str, aad: &[u8]) -> Vec<u8> {
    bind_context_bytes(context.as_bytes(), aad)
}

pub(crate) fn bind_context_bytes(context: &[u8], aad: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(8 + context.len() + aad.len());
    out.extend_from_slice(&(context.len() as u64).to_be_bytes());
    out.extend_from_slice(context);
    out.extend_from_slice(aad);
    out
}

fn push_len_prefixed(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&(bytes.len() as u64).to_be_bytes());
    out.extend_from_slice(bytes);
}

/// Canonical AAD for chunk sealing/opening: `(account_id, job_id_or_scope, blake3_hex)`.
pub fn chunk_aad(account_id: &str, scope: &str, blake3_hex: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(24 + account_id.len() + scope.len() + blake3_hex.len());
    push_len_prefixed(&mut out, account_id.as_bytes());
    push_len_prefixed(&mut out, scope.as_bytes());
    push_len_prefixed(&mut out, blake3_hex.as_bytes());
    out
}

/// Canonical AAD for manifest sealing/opening: `(account_id, job_id_or_scope, root_blake3_hex)`.
pub fn manifest_aad(account_id: &str, scope: &str, root_blake3_hex: &str) -> Vec<u8> {
    chunk_aad(account_id, scope, root_blake3_hex)
}

/// Canonical AAD for log frame sealing/opening: `(job_id, shard_id, lease_id, seq)`.
pub fn log_frame_aad(job_id: &str, shard_id: &str, lease_id: u64, seq: u64) -> Vec<u8> {
    let mut out = Vec::with_capacity(32 + job_id.len() + shard_id.len());
    push_len_prefixed(&mut out, job_id.as_bytes());
    push_len_prefixed(&mut out, shard_id.as_bytes());
    out.extend_from_slice(&lease_id.to_be_bytes());
    out.extend_from_slice(&seq.to_be_bytes());
    out
}

/// Ciphertext paired with its 24-byte XChaCha20-Poly1305 nonce.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SealedPayload {
    pub nonce: [u8; NONCE_LEN],
    pub ciphertext: Vec<u8>,
}

impl SealedPayload {
    /// Serializes as `nonce (24 bytes) || ciphertext`.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(NONCE_LEN + self.ciphertext.len());
        out.extend_from_slice(&self.nonce);
        out.extend_from_slice(&self.ciphertext);
        out
    }

    /// Deserializes from `nonce (24 bytes) || ciphertext`.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        if bytes.len() < NONCE_LEN {
            return Err(CryptoError::Open);
        }
        let (nonce_slice, ciphertext) = bytes.split_at(NONCE_LEN);
        let nonce: [u8; NONCE_LEN] = nonce_slice.try_into().map_err(|_| CryptoError::Open)?;
        Ok(Self {
            nonce,
            ciphertext: ciphertext.to_vec(),
        })
    }
}

/// Sealed CAS chunk along with its plaintext [`CasDigest`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SealedChunk {
    pub digest: CasDigest,
    pub payload: SealedPayload,
}

/// 256-bit per-job symmetric key for XChaCha20-Poly1305. Zeroized on drop with redacted Debug.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct JobKey([u8; 32]);

impl PartialEq for JobKey {
    fn eq(&self, other: &Self) -> bool {
        constant_time_eq(&self.0, &other.0)
    }
}

impl Eq for JobKey {}

impl std::fmt::Debug for JobKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("JobKey(..)")
    }
}

impl JobKey {
    /// Generates a fresh random 256-bit job key.
    pub fn generate() -> Result<Self, CryptoError> {
        Ok(Self(random()?))
    }

    /// Wraps raw 32-byte key material.
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Exposes the raw 32-byte key material.
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    fn cipher(&self) -> XChaCha20Poly1305 {
        XChaCha20Poly1305::new(&self.0.into())
    }

    /// Seals `plaintext` under `context` and `aad` using XChaCha20-Poly1305.
    pub fn seal(
        &self,
        context: &str,
        aad: &[u8],
        plaintext: &[u8],
    ) -> Result<SealedPayload, CryptoError> {
        let nonce: [u8; NONCE_LEN] = random()?;
        let bound = bind_context(context, aad);
        let ciphertext = self
            .cipher()
            .encrypt(
                &XNonce::from(nonce),
                Payload {
                    msg: plaintext,
                    aad: &bound,
                },
            )
            .map_err(|_| CryptoError::Open)?;
        Ok(SealedPayload { nonce, ciphertext })
    }

    /// Opens a [`SealedPayload`] created by [`JobKey::seal`] with the matching `context` and `aad`.
    pub fn open(
        &self,
        context: &str,
        aad: &[u8],
        sealed: &SealedPayload,
    ) -> Result<Vec<u8>, CryptoError> {
        let bound = bind_context(context, aad);
        self.cipher()
            .decrypt(
                &XNonce::from(sealed.nonce),
                Payload {
                    msg: &sealed.ciphertext,
                    aad: &bound,
                },
            )
            .map_err(|_| CryptoError::Open)
    }

    /// Compresses (zstd) and seals a `<= 8 MiB` CAS chunk under [`CONTEXT_CHUNK_V1`].
    pub fn seal_chunk(
        &self,
        account_id: &str,
        scope: &str,
        plaintext: &[u8],
    ) -> Result<SealedChunk, CryptoError> {
        if plaintext.len() > MAX_CHUNK_BYTES {
            return Err(CasIntegrityError::ChunkTooLarge {
                size: plaintext.len(),
                max: MAX_CHUNK_BYTES,
            }
            .into());
        }
        let blake3_hex = blake3::hash(plaintext).to_hex().to_string();
        let compressed = compress_chunk(plaintext)?;
        let aad = chunk_aad(account_id, scope, &blake3_hex);
        let payload = self.seal(CONTEXT_CHUNK_V1, &aad, &compressed)?;
        Ok(SealedChunk {
            digest: CasDigest {
                blake3_hex,
                size_bytes: plaintext.len() as u64,
            },
            payload,
        })
    }

    /// Opens, decompresses, and verifies the BLAKE3 digest of a CAS chunk sealed with [`JobKey::seal_chunk`].
    pub fn open_chunk(
        &self,
        account_id: &str,
        scope: &str,
        expected_blake3_hex: &str,
        sealed: &SealedPayload,
    ) -> Result<Vec<u8>, CryptoError> {
        let aad = chunk_aad(account_id, scope, expected_blake3_hex);
        let compressed = self.open(CONTEXT_CHUNK_V1, &aad, sealed)?;
        let plaintext = decompress_chunk(&compressed)?;
        let actual_hex = blake3::hash(&plaintext).to_hex().to_string();
        if !constant_time_eq(actual_hex.as_bytes(), expected_blake3_hex.as_bytes()) {
            return Err(CasIntegrityError::DigestMismatch {
                expected: expected_blake3_hex.to_string(),
                actual: actual_hex,
            }
            .into());
        }
        Ok(plaintext)
    }

    /// Verifies and seals a [`MerkleManifest`] under [`CONTEXT_MANIFEST_V1`].
    pub fn seal_manifest(
        &self,
        account_id: &str,
        scope: &str,
        manifest: &MerkleManifest,
    ) -> Result<SealedPayload, CryptoError> {
        verify_merkle_manifest(manifest)?;
        let json = serde_json::to_vec(manifest)
            .map_err(|_| CryptoError::Cas(CasIntegrityError::InvalidManifestEncoding))?;
        let aad = manifest_aad(account_id, scope, &manifest.root_blake3_hex);
        self.seal(CONTEXT_MANIFEST_V1, &aad, &json)
    }

    /// Opens and verifies a [`MerkleManifest`] sealed under [`CONTEXT_MANIFEST_V1`].
    pub fn open_manifest(
        &self,
        account_id: &str,
        scope: &str,
        expected_root_hex: &str,
        sealed: &SealedPayload,
    ) -> Result<MerkleManifest, CryptoError> {
        let aad = manifest_aad(account_id, scope, expected_root_hex);
        let bytes = self.open(CONTEXT_MANIFEST_V1, &aad, sealed)?;
        let manifest: MerkleManifest = serde_json::from_slice(&bytes)
            .map_err(|_| CryptoError::Cas(CasIntegrityError::InvalidManifestEncoding))?;
        verify_merkle_manifest(&manifest)?;
        if !constant_time_eq(
            manifest.root_blake3_hex.as_bytes(),
            expected_root_hex.as_bytes(),
        ) {
            return Err(CasIntegrityError::RootMismatch {
                expected: expected_root_hex.to_string(),
                actual: manifest.root_blake3_hex,
            }
            .into());
        }
        Ok(manifest)
    }

    /// Compresses, canonically encodes, and seals a [`TreeObject`] under [`CONTEXT_TREE_V1`],
    /// returning its domain-separated [`CasDigest`] and [`SealedPayload`].
    pub fn seal_tree(
        &self,
        account_id: &str,
        scope: &str,
        tree: &TreeObject,
    ) -> Result<(CasDigest, SealedPayload), CryptoError> {
        let encoded = cas::encode_tree_object(tree)?;
        let digest = cas::compute_tree_digest_from_encoded(&encoded);
        let compressed = compress_chunk(&encoded)?;
        let aad = chunk_aad(account_id, scope, &digest.blake3_hex);
        let payload = self.seal(CONTEXT_TREE_V1, &aad, &compressed)?;
        if payload.to_bytes().len() > MAX_CHUNK_BYTES {
            return Err(CasIntegrityError::ChunkTooLarge {
                size: payload.to_bytes().len(),
                max: MAX_CHUNK_BYTES,
            }
            .into());
        }
        Ok((digest, payload))
    }

    /// Opens, decompresses, and verifies a [`TreeObject`] sealed under [`CONTEXT_TREE_V1`].
    pub fn open_tree(
        &self,
        account_id: &str,
        scope: &str,
        expected_digest: &CasDigest,
        sealed: &SealedPayload,
    ) -> Result<(TreeObject, Vec<u8>), CryptoError> {
        let aad = chunk_aad(account_id, scope, &expected_digest.blake3_hex);
        let compressed = self.open(CONTEXT_TREE_V1, &aad, sealed)?;
        let encoded = decompress_chunk(&compressed)?;
        let tree = cas::decode_and_verify_tree_object(&encoded, expected_digest)?;
        Ok((tree, encoded))
    }

    /// Seals a log frame under [`CONTEXT_LOG_V1`] bound to `(job_id, shard_id, lease_id, seq)`.
    pub fn seal_log_frame(
        &self,
        job_id: &str,
        shard_id: &str,
        lease_id: u64,
        seq: u64,
        frame: &[u8],
    ) -> Result<SealedPayload, CryptoError> {
        let aad = log_frame_aad(job_id, shard_id, lease_id, seq);
        self.seal(CONTEXT_LOG_V1, &aad, frame)
    }

    /// Opens a log frame sealed under [`CONTEXT_LOG_V1`].
    pub fn open_log_frame(
        &self,
        job_id: &str,
        shard_id: &str,
        lease_id: u64,
        seq: u64,
        sealed: &SealedPayload,
    ) -> Result<Vec<u8>, CryptoError> {
        let aad = log_frame_aad(job_id, shard_id, lease_id, seq);
        self.open(CONTEXT_LOG_V1, &aad, sealed)
    }
}

/// Device cryptographic identity (Ed25519 signing + X25519 key agreement).
pub struct DeviceKeys {
    signing: SigningKey,
    agreement: StaticSecret,
}

impl std::fmt::Debug for DeviceKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("DeviceKeys(..)")
    }
}

/// Public half of [`DeviceKeys`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DevicePublic {
    pub signing: [u8; 32],
    pub agreement: [u8; 32],
}

impl DeviceKeys {
    /// Generates a new Ed25519 + X25519 device keypair.
    pub fn generate() -> Result<Self, CryptoError> {
        let signing = SigningKey::from_bytes(&random()?);
        let agreement = StaticSecret::from(random::<32>()?);
        Ok(Self { signing, agreement })
    }

    /// Returns the public keys of this device.
    pub fn public(&self) -> DevicePublic {
        DevicePublic {
            signing: self.signing.verifying_key().to_bytes(),
            agreement: PublicKey::from(&self.agreement).to_bytes(),
        }
    }

    /// Exports the 64 secret key bytes (`signing || agreement`) in a zeroizing wrapper.
    pub fn to_bytes(&self) -> Zeroizing<[u8; 64]> {
        let mut out = Zeroizing::new([0u8; 64]);
        out[..32].copy_from_slice(&self.signing.to_bytes());
        out[32..].copy_from_slice(self.agreement.as_bytes());
        out
    }

    /// Restores [`DeviceKeys`] from 64 secret bytes created by [`DeviceKeys::to_bytes`].
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        if bytes.len() != 64 {
            return Err(CryptoError::InvalidKey);
        }
        let mut signing = Zeroizing::new([0u8; 32]);
        signing.copy_from_slice(&bytes[..32]);
        let mut agreement = Zeroizing::new([0u8; 32]);
        agreement.copy_from_slice(&bytes[32..]);
        Ok(Self {
            signing: SigningKey::from_bytes(&signing),
            agreement: StaticSecret::from(*agreement),
        })
    }

    /// Signs `message` under length-prefixed `context`.
    pub fn sign(&self, context: &str, message: &[u8]) -> [u8; 64] {
        self.signing
            .sign(&bind_context(context, message))
            .to_bytes()
    }
}

/// Verifies an Ed25519 signature created by [`DeviceKeys::sign`].
pub fn verify_signature(
    signer: &DevicePublic,
    context: &str,
    message: &[u8],
    signature: &[u8; 64],
) -> Result<(), CryptoError> {
    let key = VerifyingKey::from_bytes(&signer.signing).map_err(|_| CryptoError::InvalidKey)?;
    key.verify_strict(
        &bind_context(context, message),
        &Signature::from_bytes(signature),
    )
    .map_err(|_| CryptoError::Signature)
}

/// A [`JobKey`] sealed to a recipient device with one-time X25519 + HKDF-SHA256 and
/// signed by the sender's Ed25519 key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WrappedJobKey {
    pub ephemeral: [u8; 32],
    pub sealed: SealedPayload,
    pub signature: [u8; 64],
}

fn derive_wrapping_key(
    shared: &[u8; 32],
    ephemeral: &[u8; 32],
    recipient_agreement: &[u8; 32],
    context: &str,
) -> Result<JobKey, CryptoError> {
    let mut salt = [0u8; 64];
    salt[..32].copy_from_slice(ephemeral);
    salt[32..].copy_from_slice(recipient_agreement);
    let hk = Hkdf::<Sha256>::new(Some(&salt), shared);
    let mut okm = Zeroizing::new([0u8; 32]);
    hk.expand(context.as_bytes(), okm.as_mut())
        .map_err(|_| CryptoError::Derive)?;
    Ok(JobKey(*okm))
}

fn wrap_transcript(
    ephemeral: &[u8; 32],
    recipient: &DevicePublic,
    label: &[u8],
    sealed: &SealedPayload,
) -> Vec<u8> {
    let mut out =
        Vec::with_capacity(32 + 64 + 8 + label.len() + NONCE_LEN + sealed.ciphertext.len());
    out.extend_from_slice(ephemeral);
    out.extend_from_slice(&recipient.agreement);
    out.extend_from_slice(&recipient.signing);
    push_len_prefixed(&mut out, label);
    out.extend_from_slice(&sealed.to_bytes());
    out
}

/// Wraps `job_key` from `sender` to `recipient` under `context` (typically [`CONTEXT_WRAP_V1`])
/// and `label` (e.g. `job_id` bytes).
pub fn wrap_job_key(
    sender: &DeviceKeys,
    recipient: &DevicePublic,
    context: &str,
    label: &[u8],
    job_key: &JobKey,
) -> Result<WrappedJobKey, CryptoError> {
    let ephemeral_secret = StaticSecret::from(random::<32>()?);
    let ephemeral = PublicKey::from(&ephemeral_secret).to_bytes();
    let shared = ephemeral_secret.diffie_hellman(&PublicKey::from(recipient.agreement));
    if !shared.was_contributory() {
        return Err(CryptoError::InvalidKey);
    }
    let wrap = derive_wrapping_key(shared.as_bytes(), &ephemeral, &recipient.agreement, context)?;
    let sealed = wrap.seal(context, label, job_key.as_bytes())?;
    let signature = sender.sign(
        context,
        &wrap_transcript(&ephemeral, recipient, label, &sealed),
    );
    Ok(WrappedJobKey {
        ephemeral,
        sealed,
        signature,
    })
}

/// Verifies `sender`'s signature and unwraps `wrapped` using `recipient`'s private X25519 key.
pub fn unwrap_job_key(
    recipient: &DeviceKeys,
    sender: &DevicePublic,
    context: &str,
    label: &[u8],
    wrapped: &WrappedJobKey,
) -> Result<JobKey, CryptoError> {
    let me = recipient.public();
    verify_signature(
        sender,
        context,
        &wrap_transcript(&wrapped.ephemeral, &me, label, &wrapped.sealed),
        &wrapped.signature,
    )?;
    let shared = recipient
        .agreement
        .diffie_hellman(&PublicKey::from(wrapped.ephemeral));
    if !shared.was_contributory() {
        return Err(CryptoError::InvalidKey);
    }
    let wrap = derive_wrapping_key(
        shared.as_bytes(),
        &wrapped.ephemeral,
        &me.agreement,
        context,
    )?;
    let bytes = Zeroizing::new(wrap.open(context, label, &wrapped.sealed)?);
    let key: [u8; 32] = bytes
        .as_slice()
        .try_into()
        .map_err(|_| CryptoError::InvalidKey)?;
    Ok(JobKey(key))
}

fn connect_proof_transcript(
    account_id: &str,
    device_id: &str,
    nonce: &[u8; 32],
    signed_at_unix: i64,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(16 + account_id.len() + device_id.len() + 32 + 8);
    push_len_prefixed(&mut out, account_id.as_bytes());
    push_len_prefixed(&mut out, device_id.as_bytes());
    out.extend_from_slice(nonce);
    out.extend_from_slice(&signed_at_unix.to_be_bytes());
    out
}

/// Signs a node WebSocket authentication challenge under [`CONNECT_CONTEXT`].
pub fn sign_connect_proof(
    keys: &DeviceKeys,
    account_id: &str,
    device_id: &str,
    nonce: &[u8; 32],
    signed_at_unix: i64,
) -> Result<[u8; 64], CryptoError> {
    let transcript = connect_proof_transcript(account_id, device_id, nonce, signed_at_unix);
    Ok(keys.sign(CONNECT_CONTEXT, &transcript))
}

/// Verifies a node WebSocket authentication proof created by [`sign_connect_proof`].
pub fn verify_connect_proof(
    signing_key: &[u8; 32],
    account_id: &str,
    device_id: &str,
    nonce: &[u8; 32],
    signed_at_unix: i64,
    signature: &[u8; 64],
) -> Result<(), CryptoError> {
    let key = VerifyingKey::from_bytes(signing_key).map_err(|_| CryptoError::InvalidKey)?;
    let transcript = connect_proof_transcript(account_id, device_id, nonce, signed_at_unix);
    key.verify_strict(
        &bind_context(CONNECT_CONTEXT, &transcript),
        &Signature::from_bytes(signature),
    )
    .map_err(|_| CryptoError::Signature)
}

fn decode_b64_32(b64: &str) -> Result<[u8; 32], CryptoError> {
    let raw = B64
        .decode(b64.trim())
        .map_err(|_| CryptoError::InvalidKey)?;
    raw.try_into().map_err(|_| CryptoError::InvalidKey)
}

fn scoped_worker_cert_transcript(cert: &ScopedWorkerCert) -> Vec<u8> {
    let mut out = Vec::with_capacity(256);
    out.extend_from_slice(&cert.version.to_be_bytes());
    push_len_prefixed(&mut out, cert.account_id.as_bytes());
    push_len_prefixed(&mut out, cert.worker_device_id.as_bytes());
    push_len_prefixed(&mut out, cert.worker_signing_key_b64.as_bytes());
    push_len_prefixed(&mut out, cert.worker_agreement_key_b64.as_bytes());
    push_len_prefixed(&mut out, cert.issuer_device_id.as_bytes());
    push_len_prefixed(&mut out, cert.issuer_signing_key_b64.as_bytes());
    out.extend_from_slice(&(cert.scopes.len() as u64).to_be_bytes());
    for scope in &cert.scopes {
        push_len_prefixed(&mut out, scope.as_bytes());
    }
    out.extend_from_slice(&cert.issued_at_unix.to_be_bytes());
    out.extend_from_slice(&cert.expires_at_unix.to_be_bytes());
    out
}

fn validate_scoped_worker_cert_shape(
    cert: &ScopedWorkerCert,
) -> Result<([u8; 32], [u8; 32]), CryptoError> {
    if cert.version != 1 {
        return Err(CryptoError::Signature);
    }
    if cert.scopes.len() != 1 || cert.scopes[0] != "compute:worker" {
        return Err(CryptoError::Signature);
    }
    if cert.account_id.is_empty()
        || cert.worker_device_id.is_empty()
        || cert.issuer_device_id.is_empty()
        || cert.expires_at_unix <= cert.issued_at_unix
    {
        return Err(CryptoError::Signature);
    }
    let worker_signing = decode_b64_32(&cert.worker_signing_key_b64)?;
    let _ = VerifyingKey::from_bytes(&worker_signing).map_err(|_| CryptoError::InvalidKey)?;
    let _worker_agreement = decode_b64_32(&cert.worker_agreement_key_b64)?;
    let issuer_signing = decode_b64_32(&cert.issuer_signing_key_b64)?;
    let _ = VerifyingKey::from_bytes(&issuer_signing).map_err(|_| CryptoError::InvalidKey)?;
    Ok((worker_signing, issuer_signing))
}

/// Signs a [`ScopedWorkerCert`] (`version = 1`, `scopes = ["compute:worker"]`) with `issuer_keys`.
pub fn sign_scoped_worker_cert(
    issuer_keys: &DeviceKeys,
    cert: &ScopedWorkerCert,
) -> Result<ScopedWorkerCert, CryptoError> {
    let mut signed = cert.clone();
    signed.issuer_signing_key_b64 = B64.encode(issuer_keys.public().signing);
    validate_scoped_worker_cert_shape(&signed)?;
    let transcript = scoped_worker_cert_transcript(&signed);
    let payload = bind_context_bytes(CONTEXT_SCOPED_WORKER_CERT_V1, &transcript);
    let sig = issuer_keys.signing.sign(&payload).to_bytes();
    signed.issuer_signature_b64 = B64.encode(sig);
    Ok(signed)
}

/// Verifies a [`ScopedWorkerCert`] against `pinned_issuer_signing_key` and `now_unix` using `verify_strict`.
pub fn verify_scoped_worker_cert(
    cert: &ScopedWorkerCert,
    pinned_issuer_signing_key: &[u8; 32],
    now_unix: i64,
) -> Result<(), CryptoError> {
    let (_, cert_issuer_signing) = validate_scoped_worker_cert_shape(cert)?;
    if cert.issued_at_unix > now_unix.saturating_add(60) || cert.expires_at_unix <= now_unix {
        return Err(CryptoError::Signature);
    }
    if !constant_time_eq(&cert_issuer_signing, pinned_issuer_signing_key) {
        return Err(CryptoError::Signature);
    }
    let sig_vec = B64
        .decode(cert.issuer_signature_b64.trim())
        .map_err(|_| CryptoError::Signature)?;
    let sig_bytes: [u8; 64] = sig_vec.try_into().map_err(|_| CryptoError::Signature)?;
    let key =
        VerifyingKey::from_bytes(pinned_issuer_signing_key).map_err(|_| CryptoError::InvalidKey)?;
    let transcript = scoped_worker_cert_transcript(cert);
    let payload = bind_context_bytes(CONTEXT_SCOPED_WORKER_CERT_V1, &transcript);
    key.verify_strict(&payload, &Signature::from_bytes(&sig_bytes))
        .map_err(|_| CryptoError::Signature)
}

fn lan_request_transcript(
    method: &str,
    path: &str,
    timestamp_unix: i64,
    nonce: &str,
    body_blake3_hex: &str,
) -> Vec<u8> {
    let mut out =
        Vec::with_capacity(64 + method.len() + path.len() + nonce.len() + body_blake3_hex.len());
    push_len_prefixed(&mut out, CONTEXT_LAN_AUTH_V1);
    push_len_prefixed(&mut out, method.as_bytes());
    push_len_prefixed(&mut out, path.as_bytes());
    out.extend_from_slice(&timestamp_unix.to_be_bytes());
    push_len_prefixed(&mut out, nonce.as_bytes());
    push_len_prefixed(&mut out, body_blake3_hex.as_bytes());
    out
}

/// Signs an authenticated LAN HTTP request under [`CONTEXT_LAN_AUTH_V1`].
pub fn sign_lan_request(
    keys: &DeviceKeys,
    method: &str,
    path: &str,
    timestamp_unix: i64,
    nonce: &str,
    body_blake3_hex: &str,
) -> [u8; 64] {
    let transcript = lan_request_transcript(method, path, timestamp_unix, nonce, body_blake3_hex);
    keys.signing.sign(&transcript).to_bytes()
}

/// Verifies an authenticated LAN HTTP request using `verify_strict`.
pub fn verify_lan_request(
    signing_key: &[u8; 32],
    method: &str,
    path: &str,
    timestamp_unix: i64,
    nonce: &str,
    body_blake3_hex: &str,
    signature: &[u8; 64],
) -> Result<(), CryptoError> {
    let key = VerifyingKey::from_bytes(signing_key).map_err(|_| CryptoError::InvalidKey)?;
    let transcript = lan_request_transcript(method, path, timestamp_unix, nonce, body_blake3_hex);
    key.verify_strict(&transcript, &Signature::from_bytes(signature))
        .map_err(|_| CryptoError::Signature)
}

/// Signed `Authorization: OrbynScoped <base64url(json)>` CAS authentication payload.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ScopedWorkerHttpAuth {
    pub worker_device_id: String,
    pub account_id: String,
    pub timestamp_unix: i64,
    pub nonce: String,
    pub method: String,
    pub path: String,
    pub signature_b64: String,
}

fn scoped_http_transcript(auth: &ScopedWorkerHttpAuth) -> Vec<u8> {
    let mut out = Vec::with_capacity(128);
    push_len_prefixed(&mut out, CONTEXT_SCOPED_HTTP_V1);
    push_len_prefixed(&mut out, auth.worker_device_id.as_bytes());
    push_len_prefixed(&mut out, auth.account_id.as_bytes());
    out.extend_from_slice(&auth.timestamp_unix.to_be_bytes());
    push_len_prefixed(&mut out, auth.nonce.as_bytes());
    push_len_prefixed(&mut out, auth.method.as_bytes());
    push_len_prefixed(&mut out, auth.path.as_bytes());
    out
}

/// Signs an `Authorization: OrbynScoped` CAS HTTP auth payload with the worker's Ed25519 key.
pub fn sign_scoped_http_auth(
    worker_keys: &DeviceKeys,
    worker_device_id: &str,
    account_id: &str,
    timestamp_unix: i64,
    nonce: &str,
    method: &str,
    path: &str,
) -> ScopedWorkerHttpAuth {
    let mut payload = ScopedWorkerHttpAuth {
        worker_device_id: worker_device_id.to_owned(),
        account_id: account_id.to_owned(),
        timestamp_unix,
        nonce: nonce.to_owned(),
        method: method.to_owned(),
        path: path.to_owned(),
        signature_b64: String::new(),
    };
    let transcript = scoped_http_transcript(&payload);
    let sig = worker_keys.signing.sign(&transcript).to_bytes();
    payload.signature_b64 = B64.encode(sig);
    payload
}

/// Verifies an `Authorization: OrbynScoped` CAS HTTP auth payload using `verify_strict`.
pub fn verify_scoped_http_auth(
    worker_signing_key: &[u8; 32],
    auth: &ScopedWorkerHttpAuth,
) -> Result<(), CryptoError> {
    if auth.worker_device_id.is_empty()
        || auth.account_id.is_empty()
        || auth.nonce.is_empty()
        || auth.method.is_empty()
        || auth.path.is_empty()
    {
        return Err(CryptoError::Signature);
    }
    let sig_vec = B64
        .decode(auth.signature_b64.trim())
        .map_err(|_| CryptoError::Signature)?;
    let sig_bytes: [u8; 64] = sig_vec.try_into().map_err(|_| CryptoError::Signature)?;
    let key = VerifyingKey::from_bytes(worker_signing_key).map_err(|_| CryptoError::InvalidKey)?;
    let transcript = scoped_http_transcript(auth);
    key.verify_strict(&transcript, &Signature::from_bytes(&sig_bytes))
        .map_err(|_| CryptoError::Signature)
}

/// Canonical AAD for encrypted LAN CAS chunk responses:
/// `(sender_device_id, recipient_device_id, blake3_hex, req_nonce)`.
pub fn lan_cas_aad(
    sender_device_id: &str,
    recipient_device_id: &str,
    blake3_hex: &str,
    req_nonce: &str,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(
        32 + sender_device_id.len()
            + recipient_device_id.len()
            + blake3_hex.len()
            + req_nonce.len(),
    );
    push_len_prefixed(&mut out, sender_device_id.as_bytes());
    push_len_prefixed(&mut out, recipient_device_id.as_bytes());
    push_len_prefixed(&mut out, blake3_hex.as_bytes());
    push_len_prefixed(&mut out, req_nonce.as_bytes());
    out
}

/// Seals a LAN CAS chunk response to `recipient_agreement_key` using ephemeral X25519 +
/// HKDF-SHA256 + XChaCha20-Poly1305 (`ephemeral_x25519_pub (32B) || nonce (24B) || ciphertext`).
pub fn seal_lan_cas_chunk(
    recipient_agreement_key: &[u8; 32],
    sender_device_id: &str,
    recipient_device_id: &str,
    blake3_hex: &str,
    req_nonce: &str,
    plaintext: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let ephemeral_secret = StaticSecret::from(random::<32>()?);
    let ephemeral = PublicKey::from(&ephemeral_secret).to_bytes();
    let shared = ephemeral_secret.diffie_hellman(&PublicKey::from(*recipient_agreement_key));
    if !shared.was_contributory() {
        return Err(CryptoError::InvalidKey);
    }
    let aead_key = derive_wrapping_key(
        shared.as_bytes(),
        &ephemeral,
        recipient_agreement_key,
        CONTEXT_LAN_CAS_V1,
    )?;
    let aad = lan_cas_aad(sender_device_id, recipient_device_id, blake3_hex, req_nonce);
    let sealed = aead_key.seal(CONTEXT_LAN_CAS_V1, &aad, plaintext)?;
    let mut out = Vec::with_capacity(32 + NONCE_LEN + sealed.ciphertext.len());
    out.extend_from_slice(&ephemeral);
    out.extend_from_slice(&sealed.to_bytes());
    Ok(out)
}

/// Opens a sealed LAN CAS chunk response created by [`seal_lan_cas_chunk`].
pub fn open_lan_cas_chunk(
    recipient_keys: &DeviceKeys,
    sender_device_id: &str,
    recipient_device_id: &str,
    blake3_hex: &str,
    req_nonce: &str,
    wire_bytes: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    if wire_bytes.len() < 32 + NONCE_LEN {
        return Err(CryptoError::Open);
    }
    let (ephemeral_slice, sealed_slice) = wire_bytes.split_at(32);
    let ephemeral: [u8; 32] = ephemeral_slice.try_into().map_err(|_| CryptoError::Open)?;
    let sealed = SealedPayload::from_bytes(sealed_slice)?;
    let shared = recipient_keys
        .agreement
        .diffie_hellman(&PublicKey::from(ephemeral));
    if !shared.was_contributory() {
        return Err(CryptoError::InvalidKey);
    }
    let aead_key = derive_wrapping_key(
        shared.as_bytes(),
        &ephemeral,
        &recipient_keys.public().agreement,
        CONTEXT_LAN_CAS_V1,
    )?;
    let aad = lan_cas_aad(sender_device_id, recipient_device_id, blake3_hex, req_nonce);
    aead_key.open(CONTEXT_LAN_CAS_V1, &aad, &sealed)
}

#[cfg(test)]
mod tests {
    use super::*;

    type R = Result<(), CryptoError>;

    #[test]
    fn job_key_debug_is_redacted() -> R {
        let key = JobKey::generate()?;
        assert_eq!(format!("{key:?}"), "JobKey(..)");
        let dev = DeviceKeys::generate()?;
        assert_eq!(format!("{dev:?}"), "DeviceKeys(..)");
        Ok(())
    }

    #[test]
    fn seal_open_round_trip_and_aad_context_isolation() -> R {
        let key = JobKey::generate()?;
        let sealed = key.seal(CONTEXT_CHUNK_V1, b"acct:job:hash", b"hello")?;
        assert_eq!(
            key.open(CONTEXT_CHUNK_V1, b"acct:job:hash", &sealed)?,
            b"hello"
        );

        // Wrong context
        assert_eq!(
            key.open(CONTEXT_MANIFEST_V1, b"acct:job:hash", &sealed),
            Err(CryptoError::Open)
        );
        // Wrong AAD
        assert_eq!(
            key.open(CONTEXT_CHUNK_V1, b"other", &sealed),
            Err(CryptoError::Open)
        );
        // Context/AAD boundary cannot be shifted
        let shifted = key.seal("ab", b"c", b"x")?;
        assert_eq!(key.open("a", b"bc", &shifted), Err(CryptoError::Open));

        // Tampered ciphertext
        let mut tampered = sealed;
        tampered.ciphertext[0] ^= 0xff;
        assert_eq!(
            key.open(CONTEXT_CHUNK_V1, b"acct:job:hash", &tampered),
            Err(CryptoError::Open)
        );
        Ok(())
    }

    #[test]
    fn chunk_manifest_and_log_frame_round_trip() -> R {
        let key = JobKey::generate()?;
        let data = b"fn main() { println!(\"hello\"); }\n".repeat(64);
        let sealed_chunk = key.seal_chunk("acct-1", "job-1", &data)?;
        assert_eq!(
            key.open_chunk(
                "acct-1",
                "job-1",
                &sealed_chunk.digest.blake3_hex,
                &sealed_chunk.payload
            )?,
            data
        );
        // Wrong expected digest fails AEAD open before decompression
        assert_eq!(
            key.open_chunk("acct-1", "job-1", &"0".repeat(64), &sealed_chunk.payload),
            Err(CryptoError::Open)
        );

        let (manifest, _) = build_merkle_manifest(
            &[ManifestInputFile {
                path: "src/main.rs",
                executable: false,
                data: &data,
            }],
            MAX_CHUNK_BYTES,
        )?;
        let sealed_manifest = key.seal_manifest("acct-1", "job-1", &manifest)?;
        let opened_manifest = key.open_manifest(
            "acct-1",
            "job-1",
            &manifest.root_blake3_hex,
            &sealed_manifest,
        )?;
        assert_eq!(opened_manifest, manifest);

        let sealed_log = key.seal_log_frame("job-1", "s1", 7, 1, b"compiling...")?;
        assert_eq!(
            key.open_log_frame("job-1", "s1", 7, 1, &sealed_log)?,
            b"compiling..."
        );
        // Wrong lease_id or seq rejected
        assert_eq!(
            key.open_log_frame("job-1", "s1", 8, 1, &sealed_log),
            Err(CryptoError::Open)
        );
        assert_eq!(
            key.open_log_frame("job-1", "s1", 7, 2, &sealed_log),
            Err(CryptoError::Open)
        );

        let built = build_tree_hierarchy(
            &[ManifestInputFile {
                path: "src/main.rs",
                executable: false,
                data: &data,
            }],
            MAX_CHUNK_BYTES,
        )?;
        for (digest, tree, expected_encoded) in &built.trees {
            let (sealed_digest, sealed_tree) = key.seal_tree("acct-1", "job-1", tree)?;
            assert_eq!(&sealed_digest, digest);
            let (opened_tree, opened_encoded) =
                key.open_tree("acct-1", "job-1", digest, &sealed_tree)?;
            assert_eq!(&opened_tree, tree);
            assert_eq!(&opened_encoded, expected_encoded);

            // Wrong scope/digest/tampered ciphertext rejected
            assert_eq!(
                key.open_tree("acct-1", "job-2", digest, &sealed_tree),
                Err(CryptoError::Open)
            );
            let mut bad_digest = digest.clone();
            bad_digest.blake3_hex = "0".repeat(64);
            assert_eq!(
                key.open_tree("acct-1", "job-1", &bad_digest, &sealed_tree),
                Err(CryptoError::Open)
            );
            let mut tampered = sealed_tree;
            tampered.ciphertext[0] ^= 0x55;
            assert_eq!(
                key.open_tree("acct-1", "job-1", digest, &tampered),
                Err(CryptoError::Open)
            );
        }
        Ok(())
    }

    #[test]
    fn wrap_and_unwrap_rejects_wrong_sender_recipient_context_or_tamper() -> R {
        let sender = DeviceKeys::generate()?;
        let recipient = DeviceKeys::generate()?;
        let other = DeviceKeys::generate()?;
        let job_key = JobKey::generate()?;
        let label = b"job-42";

        let wrapped = wrap_job_key(
            &sender,
            &recipient.public(),
            CONTEXT_WRAP_V1,
            label,
            &job_key,
        )?;
        let unwrapped = unwrap_job_key(
            &recipient,
            &sender.public(),
            CONTEXT_WRAP_V1,
            label,
            &wrapped,
        )?;
        assert_eq!(unwrapped, job_key);

        // Wrong sender
        assert_eq!(
            unwrap_job_key(
                &recipient,
                &other.public(),
                CONTEXT_WRAP_V1,
                label,
                &wrapped
            ),
            Err(CryptoError::Signature)
        );
        // Wrong recipient
        assert_eq!(
            unwrap_job_key(&other, &sender.public(), CONTEXT_WRAP_V1, label, &wrapped),
            Err(CryptoError::Signature)
        );
        // Wrong context
        assert_eq!(
            unwrap_job_key(
                &recipient,
                &sender.public(),
                "orbyn/compute/other/v1",
                label,
                &wrapped
            ),
            Err(CryptoError::Signature)
        );
        // Wrong label
        assert_eq!(
            unwrap_job_key(
                &recipient,
                &sender.public(),
                CONTEXT_WRAP_V1,
                b"job-99",
                &wrapped
            ),
            Err(CryptoError::Signature)
        );
        // Tampered ciphertext
        let mut tampered = wrapped.clone();
        tampered.sealed.ciphertext[0] ^= 1;
        assert_eq!(
            unwrap_job_key(
                &recipient,
                &sender.public(),
                CONTEXT_WRAP_V1,
                label,
                &tampered
            ),
            Err(CryptoError::Signature)
        );
        // Tampered ephemeral key
        let mut bad_ephemeral = wrapped;
        bad_ephemeral.ephemeral[0] ^= 1;
        assert_eq!(
            unwrap_job_key(
                &recipient,
                &sender.public(),
                CONTEXT_WRAP_V1,
                label,
                &bad_ephemeral
            ),
            Err(CryptoError::Signature)
        );
        Ok(())
    }

    #[test]
    fn connect_proof_verifies_and_rejects_mismatches() -> R {
        let keys = DeviceKeys::generate()?;
        let pub_key = keys.public();
        let nonce = [0x42u8; 32];
        let ts = 1_700_000_000_i64;

        let sig = sign_connect_proof(&keys, "acct-1", "dev-1", &nonce, ts)?;
        verify_connect_proof(&pub_key.signing, "acct-1", "dev-1", &nonce, ts, &sig)?;

        // Wrong nonce
        let mut wrong_nonce = nonce;
        wrong_nonce[0] ^= 1;
        assert_eq!(
            verify_connect_proof(&pub_key.signing, "acct-1", "dev-1", &wrong_nonce, ts, &sig),
            Err(CryptoError::Signature)
        );

        // Wrong device_id
        assert_eq!(
            verify_connect_proof(&pub_key.signing, "acct-1", "dev-2", &nonce, ts, &sig),
            Err(CryptoError::Signature)
        );

        // Wrong account_id
        assert_eq!(
            verify_connect_proof(&pub_key.signing, "acct-2", "dev-1", &nonce, ts, &sig),
            Err(CryptoError::Signature)
        );

        // Length-prefix prevents boundary shift between account_id and device_id
        let shifted_sig = sign_connect_proof(&keys, "ab", "c", &nonce, ts)?;
        assert_eq!(
            verify_connect_proof(&pub_key.signing, "a", "bc", &nonce, ts, &shifted_sig),
            Err(CryptoError::Signature)
        );

        // Tampered timestamp
        assert_eq!(
            verify_connect_proof(&pub_key.signing, "acct-1", "dev-1", &nonce, ts + 1, &sig),
            Err(CryptoError::Signature)
        );

        // Wrong signing key
        let other = DeviceKeys::generate()?.public();
        assert_eq!(
            verify_connect_proof(&other.signing, "acct-1", "dev-1", &nonce, ts, &sig),
            Err(CryptoError::Signature)
        );

        Ok(())
    }

    #[test]
    fn action_key_hash_is_canonical_and_order_independent_for_parents() {
        let h1 = compute_action_key_hash(
            br#"{"command":["cargo","test"]}"#,
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            br#"{"sandbox":"container"}"#,
            &[("b", "hash-b"), ("a", "hash-a")],
        );
        let h2 = compute_action_key_hash(
            br#"{"command":["cargo","test"]}"#,
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            br#"{"sandbox":"container"}"#,
            &[("a", "hash-a"), ("b", "hash-b")],
        );
        assert_eq!(h1, h2);
        assert_eq!(h1.len(), 64);

        let h_diff = compute_action_key_hash(
            br#"{"command":["cargo","test","--release"]}"#,
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            br#"{"sandbox":"container"}"#,
            &[("a", "hash-a"), ("b", "hash-b")],
        );
        assert_ne!(h1, h_diff);
    }

    #[test]
    fn scoped_worker_cert_sign_and_verify_enforces_constraints() -> R {
        let issuer = DeviceKeys::generate()?;
        let worker = DeviceKeys::generate()?;
        let now = 1_700_000_000_i64;

        let unsigned = ScopedWorkerCert {
            version: 1,
            account_id: "acct-1".into(),
            worker_device_id: "worker-1".into(),
            worker_signing_key_b64: B64.encode(worker.public().signing),
            worker_agreement_key_b64: B64.encode(worker.public().agreement),
            issuer_device_id: "dev-issuer".into(),
            issuer_signing_key_b64: String::new(),
            scopes: vec!["compute:worker".into()],
            issued_at_unix: now,
            expires_at_unix: now + 3600,
            issuer_signature_b64: String::new(),
        };

        let cert = sign_scoped_worker_cert(&issuer, &unsigned)?;
        verify_scoped_worker_cert(&cert, &issuer.public().signing, now)?;
        verify_scoped_worker_cert(&cert, &issuer.public().signing, now + 3599)?;

        // Expired
        assert_eq!(
            verify_scoped_worker_cert(&cert, &issuer.public().signing, now + 3600),
            Err(CryptoError::Signature)
        );
        // Future issued_at beyond +60s clock skew
        assert_eq!(
            verify_scoped_worker_cert(&cert, &issuer.public().signing, now - 61),
            Err(CryptoError::Signature)
        );
        // Wrong pinned issuer key
        assert_eq!(
            verify_scoped_worker_cert(&cert, &worker.public().signing, now),
            Err(CryptoError::Signature)
        );
        // Tampered worker_device_id
        let mut tampered_id = cert.clone();
        tampered_id.worker_device_id = "worker-evil".into();
        assert_eq!(
            verify_scoped_worker_cert(&tampered_id, &issuer.public().signing, now),
            Err(CryptoError::Signature)
        );
        // Wrong version
        let mut bad_ver = cert.clone();
        bad_ver.version = 2;
        assert_eq!(
            verify_scoped_worker_cert(&bad_ver, &issuer.public().signing, now),
            Err(CryptoError::Signature)
        );
        // Wrong scopes
        let mut bad_scope = cert.clone();
        bad_scope.scopes = vec!["compute:worker".into(), "zones:read".into()];
        assert_eq!(
            verify_scoped_worker_cert(&bad_scope, &issuer.public().signing, now),
            Err(CryptoError::Signature)
        );
        // Invalid worker pubkey bytes
        let mut bad_key = cert;
        bad_key.worker_signing_key_b64 = "short".into();
        assert_eq!(
            verify_scoped_worker_cert(&bad_key, &issuer.public().signing, now),
            Err(CryptoError::InvalidKey)
        );
        Ok(())
    }

    #[test]
    fn lan_request_and_scoped_http_signatures_verify_and_reject_tamper() -> R {
        let keys = DeviceKeys::generate()?;
        let pubk = keys.public();
        let ts = 1_700_000_000_i64;
        let body_hash = blake3::hash(b"hello-lan").to_hex().to_string();

        let sig = sign_lan_request(&keys, "POST", "/lan/v1/jobs/run", ts, "nonce-1", &body_hash);
        verify_lan_request(
            &pubk.signing,
            "POST",
            "/lan/v1/jobs/run",
            ts,
            "nonce-1",
            &body_hash,
            &sig,
        )?;
        assert_eq!(
            verify_lan_request(
                &pubk.signing,
                "GET",
                "/lan/v1/jobs/run",
                ts,
                "nonce-1",
                &body_hash,
                &sig
            ),
            Err(CryptoError::Signature)
        );
        assert_eq!(
            verify_lan_request(
                &pubk.signing,
                "POST",
                "/lan/v1/jobs/run",
                ts + 1,
                "nonce-1",
                &body_hash,
                &sig
            ),
            Err(CryptoError::Signature)
        );

        let scoped_auth = sign_scoped_http_auth(
            &keys,
            "worker-1",
            "acct-1",
            ts,
            "nonce-2",
            "GET",
            "/v1/cas/abc",
        );
        verify_scoped_http_auth(&pubk.signing, &scoped_auth)?;
        let mut tampered = scoped_auth;
        tampered.path = "/v1/jobs".into();
        assert_eq!(
            verify_scoped_http_auth(&pubk.signing, &tampered),
            Err(CryptoError::Signature)
        );
        Ok(())
    }

    #[test]
    fn lan_cas_chunk_seal_and_open_enforces_aad_and_key_binding() -> R {
        let recipient = DeviceKeys::generate()?;
        let other = DeviceKeys::generate()?;
        let plaintext = b"super-secret-lan-cas-plaintext-chunk";
        let hash = blake3::hash(plaintext).to_hex().to_string();

        let sealed = seal_lan_cas_chunk(
            &recipient.public().agreement,
            "sender-1",
            "recip-1",
            &hash,
            "nonce-1",
            plaintext,
        )?;
        assert!(
            !sealed.windows(plaintext.len()).any(|w| w == plaintext),
            "wire bytes must not expose plaintext"
        );

        let opened =
            open_lan_cas_chunk(&recipient, "sender-1", "recip-1", &hash, "nonce-1", &sealed)?;
        assert_eq!(opened, plaintext);

        // Wrong recipient key, sender, recipient_id, hash, or req_nonce must fail AEAD open.
        assert_eq!(
            open_lan_cas_chunk(&other, "sender-1", "recip-1", &hash, "nonce-1", &sealed),
            Err(CryptoError::Open)
        );
        assert_eq!(
            open_lan_cas_chunk(&recipient, "sender-2", "recip-1", &hash, "nonce-1", &sealed),
            Err(CryptoError::Open)
        );
        assert_eq!(
            open_lan_cas_chunk(&recipient, "sender-1", "recip-2", &hash, "nonce-1", &sealed),
            Err(CryptoError::Open)
        );
        assert_eq!(
            open_lan_cas_chunk(
                &recipient,
                "sender-1",
                "recip-1",
                &"0".repeat(64),
                "nonce-1",
                &sealed
            ),
            Err(CryptoError::Open)
        );
        assert_eq!(
            open_lan_cas_chunk(&recipient, "sender-1", "recip-1", &hash, "nonce-2", &sealed),
            Err(CryptoError::Open)
        );
        Ok(())
    }
}
