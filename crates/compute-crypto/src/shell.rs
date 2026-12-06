//! E2E-encrypted bidirectional stream cipher for opt-in interactive remote shell sessions.
//!
//! Uses ephemeral X25519 key agreement, HKDF-BLAKE3 key derivation, and `XChaCha20-Poly1305`
//! with strictly monotonic per-direction sequence numbers and domain-separated associated data.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use compute_contracts::SandboxKind;
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

use crate::{
    CryptoError, DeviceKeys, JobKey, SealedPayload, bind_context, push_len_prefixed, random,
};

/// AEAD context for E2E-encrypted interactive remote shell frames.
pub const CONTEXT_SHELL_V1: &str = "orbyn/compute-shell/v1";
/// Domain-separation context for Ed25519 signatures authenticating client `ShellOpen` ephemeral keys.
pub const CONTEXT_SHELL_OPEN_V1: &str = "orbyn/compute-shell-open/v1";
/// Domain-separation context for Ed25519 signatures authenticating node `ShellReady` ephemeral keys.
pub const CONTEXT_SHELL_READY_V1: &str = "orbyn/compute-shell-ready/v1";

fn shell_open_transcript(
    account_id: &str,
    requester_device_id: &str,
    target_device_id: &str,
    client_ephemeral_x25519_pub_b64: &str,
    image: Option<&str>,
    signed_at_unix: i64,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(
        64 + account_id.len()
            + requester_device_id.len()
            + target_device_id.len()
            + client_ephemeral_x25519_pub_b64.len()
            + image.map_or(0, str::len),
    );
    push_len_prefixed(&mut out, account_id.as_bytes());
    push_len_prefixed(&mut out, requester_device_id.as_bytes());
    push_len_prefixed(&mut out, target_device_id.as_bytes());
    push_len_prefixed(&mut out, client_ephemeral_x25519_pub_b64.as_bytes());
    match image {
        Some(img) => {
            out.push(1);
            push_len_prefixed(&mut out, img.as_bytes());
        }
        None => out.push(0),
    }
    out.extend_from_slice(&signed_at_unix.to_be_bytes());
    out
}

fn shell_ready_transcript(
    account_id: &str,
    session_id: &str,
    requester_device_id: &str,
    target_device_id: &str,
    client_ephemeral_x25519_pub_b64: &str,
    node_ephemeral_x25519_pub_b64: &str,
    sandbox: SandboxKind,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(
        64 + account_id.len()
            + session_id.len()
            + requester_device_id.len()
            + target_device_id.len()
            + client_ephemeral_x25519_pub_b64.len()
            + node_ephemeral_x25519_pub_b64.len(),
    );
    push_len_prefixed(&mut out, account_id.as_bytes());
    push_len_prefixed(&mut out, session_id.as_bytes());
    push_len_prefixed(&mut out, requester_device_id.as_bytes());
    push_len_prefixed(&mut out, target_device_id.as_bytes());
    push_len_prefixed(&mut out, client_ephemeral_x25519_pub_b64.as_bytes());
    push_len_prefixed(&mut out, node_ephemeral_x25519_pub_b64.as_bytes());
    out.push(match sandbox {
        SandboxKind::Container => 0,
        SandboxKind::Process => 1,
    });
    out
}

fn verify_ed25519_b64(
    signing_key: &[u8; 32],
    context: &str,
    transcript: &[u8],
    signature_b64: &str,
) -> Result<(), CryptoError> {
    let key = VerifyingKey::from_bytes(signing_key).map_err(|_| CryptoError::InvalidKey)?;
    let sig_bytes = B64
        .decode(signature_b64.trim())
        .map_err(|_| CryptoError::Signature)?;
    let sig_arr: [u8; 64] = sig_bytes
        .as_slice()
        .try_into()
        .map_err(|_| CryptoError::Signature)?;
    let sig = Signature::from_bytes(&sig_arr);
    let bound = bind_context(context, transcript);
    key.verify(&bound, &sig).map_err(|_| CryptoError::Signature)
}

/// Signs a client `ShellOpen` request binding the ephemeral X25519 key to `(account, requester, target, image, signed_at)`.
pub fn sign_shell_open(
    keys: &DeviceKeys,
    account_id: &str,
    requester_device_id: &str,
    target_device_id: &str,
    client_ephemeral_x25519_pub_b64: &str,
    image: Option<&str>,
    signed_at_unix: i64,
) -> String {
    let transcript = shell_open_transcript(
        account_id,
        requester_device_id,
        target_device_id,
        client_ephemeral_x25519_pub_b64,
        image,
        signed_at_unix,
    );
    B64.encode(keys.sign(CONTEXT_SHELL_OPEN_V1, &transcript))
}

/// Verifies a client `ShellOpen` signature against `signing_key`.
#[allow(clippy::too_many_arguments)]
pub fn verify_shell_open(
    signing_key: &[u8; 32],
    account_id: &str,
    requester_device_id: &str,
    target_device_id: &str,
    client_ephemeral_x25519_pub_b64: &str,
    image: Option<&str>,
    signed_at_unix: i64,
    signature_b64: &str,
) -> Result<(), CryptoError> {
    let transcript = shell_open_transcript(
        account_id,
        requester_device_id,
        target_device_id,
        client_ephemeral_x25519_pub_b64,
        image,
        signed_at_unix,
    );
    verify_ed25519_b64(
        signing_key,
        CONTEXT_SHELL_OPEN_V1,
        &transcript,
        signature_b64,
    )
}

/// Signs a node `ShellReady` response binding both ephemeral X25519 keys, session ID, devices, and sandbox.
#[allow(clippy::too_many_arguments)]
pub fn sign_shell_ready(
    keys: &DeviceKeys,
    account_id: &str,
    session_id: &str,
    requester_device_id: &str,
    target_device_id: &str,
    client_ephemeral_x25519_pub_b64: &str,
    node_ephemeral_x25519_pub_b64: &str,
    sandbox: SandboxKind,
) -> String {
    let transcript = shell_ready_transcript(
        account_id,
        session_id,
        requester_device_id,
        target_device_id,
        client_ephemeral_x25519_pub_b64,
        node_ephemeral_x25519_pub_b64,
        sandbox,
    );
    B64.encode(keys.sign(CONTEXT_SHELL_READY_V1, &transcript))
}

/// Verifies a node `ShellReady` signature against `signing_key`.
#[allow(clippy::too_many_arguments)]
pub fn verify_shell_ready(
    signing_key: &[u8; 32],
    account_id: &str,
    session_id: &str,
    requester_device_id: &str,
    target_device_id: &str,
    client_ephemeral_x25519_pub_b64: &str,
    node_ephemeral_x25519_pub_b64: &str,
    sandbox: SandboxKind,
    signature_b64: &str,
) -> Result<(), CryptoError> {
    let transcript = shell_ready_transcript(
        account_id,
        session_id,
        requester_device_id,
        target_device_id,
        client_ephemeral_x25519_pub_b64,
        node_ephemeral_x25519_pub_b64,
        sandbox,
    );
    verify_ed25519_b64(
        signing_key,
        CONTEXT_SHELL_READY_V1,
        &transcript,
        signature_b64,
    )
}

/// Endpoint role in a bidirectional interactive shell session.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ShellRole {
    /// Initiating client (`orbyn-compute shell` CLI or Desktop terminal drawer).
    Client,
    /// Executing target compute node.
    Node,
}

impl ShellRole {
    const fn tx_dir(self) -> &'static [u8] {
        match self {
            Self::Client => b"c2n",
            Self::Node => b"n2c",
        }
    }

    const fn rx_dir(self) -> &'static [u8] {
        match self {
            Self::Client => b"n2c",
            Self::Node => b"c2n",
        }
    }
}

/// Ephemeral X25519 keypair generated per remote shell session.
pub struct ShellEphemeralKeypair {
    secret: StaticSecret,
    public: [u8; 32],
}

impl std::fmt::Debug for ShellEphemeralKeypair {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ShellEphemeralKeypair(..)")
    }
}

impl ShellEphemeralKeypair {
    /// Generates a fresh random ephemeral X25519 keypair.
    pub fn generate() -> Result<Self, CryptoError> {
        let secret = StaticSecret::from(random::<32>()?);
        let public = PublicKey::from(&secret).to_bytes();
        Ok(Self { secret, public })
    }

    /// Returns the raw 32-byte X25519 public key.
    pub fn public_bytes(&self) -> &[u8; 32] {
        &self.public
    }

    /// Returns the base64url-encoded (no padding) 32-byte X25519 public key.
    pub fn public_b64(&self) -> String {
        B64.encode(self.public)
    }
}

fn decode_x25519_pub(b64: &str) -> Result<[u8; 32], CryptoError> {
    let raw = B64
        .decode(b64.trim())
        .map_err(|_| CryptoError::InvalidKey)?;
    raw.as_slice()
        .try_into()
        .map_err(|_| CryptoError::InvalidKey)
}

fn keyed_blake3(key: &[u8; 32], data: &[u8]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new_keyed(key);
    hasher.update(data);
    *hasher.finalize().as_bytes()
}

/// Derives `(c2n_key, n2c_key)` from X25519 shared secret using HKDF-BLAKE3 (Extract + Expand)
/// bound to `(session_id, client_pub, node_pub)`.
fn derive_shell_direction_keys(
    shared_secret: &[u8; 32],
    session_id: &str,
    client_pub: &[u8; 32],
    node_pub: &[u8; 32],
) -> (JobKey, JobKey) {
    let mut salt_input = Vec::with_capacity(64 + 8 + session_id.len());
    salt_input.extend_from_slice(client_pub);
    salt_input.extend_from_slice(node_pub);
    push_len_prefixed(&mut salt_input, session_id.as_bytes());
    let salt_hash = blake3::hash(&salt_input);

    // HKDF-Extract(salt, IKM) via keyed BLAKE3.
    let prk = Zeroizing::new(keyed_blake3(salt_hash.as_bytes(), shared_secret));

    // HKDF-Expand(PRK, info || 0x01) for strictly separated c2n and n2c subkeys.
    let c2n = Zeroizing::new(keyed_blake3(&prk, b"orbyn/compute-shell/v1/c2n\x01"));
    let n2c = Zeroizing::new(keyed_blake3(&prk, b"orbyn/compute-shell/v1/n2c\x01"));

    (JobKey::from_bytes(*c2n), JobKey::from_bytes(*n2c))
}

fn shell_frame_aad(session_id: &str, dir: &[u8], seq: u64) -> Vec<u8> {
    let mut out = Vec::with_capacity(16 + session_id.len() + dir.len() + 8);
    push_len_prefixed(&mut out, session_id.as_bytes());
    push_len_prefixed(&mut out, dir);
    out.extend_from_slice(&seq.to_be_bytes());
    out
}

/// Outbound half of a split [`ShellCipher`], encrypting frames under strictly monotonic `seq`.
pub struct ShellStreamWriter {
    session_id: String,
    dir: &'static [u8],
    key: JobKey,
    next_seq: u64,
}

impl std::fmt::Debug for ShellStreamWriter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ShellStreamWriter")
            .field("session_id", &self.session_id)
            .field("next_seq", &self.next_seq)
            .finish()
    }
}

impl ShellStreamWriter {
    /// Encrypts `plaintext` with the next monotonic sequence number, returning `(seq, ciphertext_b64)`.
    pub fn encrypt_next(&mut self, plaintext: &[u8]) -> Result<(u64, String), CryptoError> {
        let seq = self.next_seq;
        let aad = shell_frame_aad(&self.session_id, self.dir, seq);
        let sealed = self.key.seal(CONTEXT_SHELL_V1, &aad, plaintext)?;
        self.next_seq = self.next_seq.checked_add(1).ok_or(CryptoError::Derive)?;
        Ok((seq, B64.encode(sealed.to_bytes())))
    }
}

/// Inbound half of a split [`ShellCipher`], enforcing strictly monotonic sequence numbers.
pub struct ShellStreamReader {
    session_id: String,
    dir: &'static [u8],
    key: JobKey,
    expected_seq: u64,
}

impl std::fmt::Debug for ShellStreamReader {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ShellStreamReader")
            .field("session_id", &self.session_id)
            .field("expected_seq", &self.expected_seq)
            .finish()
    }
}

impl ShellStreamReader {
    /// Verifies `seq == expected_seq` and decrypts `ciphertext_b64`, advancing `expected_seq` on success.
    pub fn decrypt(&mut self, seq: u64, ciphertext_b64: &str) -> Result<Vec<u8>, CryptoError> {
        if seq != self.expected_seq {
            return Err(CryptoError::Open);
        }
        let raw = B64
            .decode(ciphertext_b64.trim())
            .map_err(|_| CryptoError::Open)?;
        let sealed = SealedPayload::from_bytes(&raw)?;
        let aad = shell_frame_aad(&self.session_id, self.dir, seq);
        let plain = self.key.open(CONTEXT_SHELL_V1, &aad, &sealed)?;
        self.expected_seq = self
            .expected_seq
            .checked_add(1)
            .ok_or(CryptoError::Derive)?;
        Ok(plain)
    }
}

/// Bidirectional E2E stream cipher for an interactive remote shell session.
#[derive(Debug)]
pub struct ShellCipher {
    writer: ShellStreamWriter,
    reader: ShellStreamReader,
}

impl ShellCipher {
    /// Completes ephemeral X25519 key agreement and derives directional `c2n` and `n2c` keys.
    pub fn from_handshake(
        session_id: impl Into<String>,
        role: ShellRole,
        local: ShellEphemeralKeypair,
        peer_public_b64: &str,
    ) -> Result<Self, CryptoError> {
        let session_id = session_id.into();
        let peer_pub = decode_x25519_pub(peer_public_b64)?;
        let shared = local.secret.diffie_hellman(&PublicKey::from(peer_pub));
        if !shared.was_contributory() {
            return Err(CryptoError::InvalidKey);
        }

        let (client_pub, node_pub) = match role {
            ShellRole::Client => (&local.public, &peer_pub),
            ShellRole::Node => (&peer_pub, &local.public),
        };
        let (c2n, n2c) =
            derive_shell_direction_keys(shared.as_bytes(), &session_id, client_pub, node_pub);

        let (tx_key, rx_key) = match role {
            ShellRole::Client => (c2n, n2c),
            ShellRole::Node => (n2c, c2n),
        };

        Ok(Self {
            writer: ShellStreamWriter {
                session_id: session_id.clone(),
                dir: role.tx_dir(),
                key: tx_key,
                next_seq: 0,
            },
            reader: ShellStreamReader {
                session_id,
                dir: role.rx_dir(),
                key: rx_key,
                expected_seq: 0,
            },
        })
    }

    /// Splits the cipher into independent [`ShellStreamWriter`] and [`ShellStreamReader`] halves.
    pub fn into_split(self) -> (ShellStreamWriter, ShellStreamReader) {
        (self.writer, self.reader)
    }

    /// Encrypts the next outbound frame (`seq` starts at `0` and increments per frame).
    pub fn encrypt_next(&mut self, plaintext: &[u8]) -> Result<(u64, String), CryptoError> {
        self.writer.encrypt_next(plaintext)
    }

    /// Decrypts the next expected inbound frame, rejecting replays, reordering, and tampering.
    pub fn decrypt(&mut self, seq: u64, ciphertext_b64: &str) -> Result<Vec<u8>, CryptoError> {
        self.reader.decrypt(seq, ciphertext_b64)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shell_cipher_round_trip_and_rejects_replay_reorder_direction_and_session_swap() {
        let client_kp = ShellEphemeralKeypair::generate().expect("client kp");
        let node_kp = ShellEphemeralKeypair::generate().expect("node kp");
        let client_pub = client_kp.public_b64();
        let node_pub = node_kp.public_b64();

        let mut client =
            ShellCipher::from_handshake("sh_01", ShellRole::Client, client_kp, &node_pub)
                .expect("client cipher");
        let mut node = ShellCipher::from_handshake("sh_01", ShellRole::Node, node_kp, &client_pub)
            .expect("node cipher");

        // Bidirectional exchange across multiple sequence numbers.
        let (seq0, ct0) = client.encrypt_next(b"uname -a\n").expect("c->n 0");
        assert_eq!(seq0, 0);
        assert_eq!(
            node.decrypt(seq0, &ct0).expect("node open 0"),
            b"uname -a\n"
        );

        let (seq1, ct1) = client.encrypt_next(b"id\n").expect("c->n 1");
        assert_eq!(seq1, 1);

        // Skipping seq1 (feeding seq2 first) must fail.
        let (seq2, ct2) = client.encrypt_next(b"pwd\n").expect("c->n 2");
        assert_eq!(seq2, 2);
        assert_eq!(node.decrypt(seq2, &ct2), Err(CryptoError::Open));

        // Replaying seq0 must fail.
        assert_eq!(node.decrypt(seq0, &ct0), Err(CryptoError::Open));

        // Direction swap: feeding client's own c2n ciphertext back into client's rx (n2c) fails.
        assert_eq!(client.decrypt(0, &ct0), Err(CryptoError::Open));

        // Valid ordered arrival of seq1 then seq2 succeeds.
        assert_eq!(node.decrypt(seq1, &ct1).expect("node open 1"), b"id\n");
        assert_eq!(node.decrypt(seq2, &ct2).expect("node open 2"), b"pwd\n");

        // Node -> Client direction works independently starting at seq=0.
        let (nseq0, nct0) = node.encrypt_next(b"Linux x86_64\n").expect("n->c 0");
        assert_eq!(nseq0, 0);
        assert_eq!(
            client.decrypt(nseq0, &nct0).expect("client open 0"),
            b"Linux x86_64\n"
        );

        // Cross-session swap with the same keypairs fails authentication.
        let c2 = ShellEphemeralKeypair::generate().expect("c2");
        let n2 = ShellEphemeralKeypair::generate().expect("n2");
        let c2_pub = c2.public_b64();
        let n2_pub = n2.public_b64();
        let mut wrong_session =
            ShellCipher::from_handshake("sh_other", ShellRole::Node, n2, &c2_pub)
                .expect("wrong session");
        let mut right_session =
            ShellCipher::from_handshake("sh_right", ShellRole::Client, c2, &n2_pub)
                .expect("right session");
        let (rs_seq, rs_ct) = right_session.encrypt_next(b"secret").expect("enc");
        assert_eq!(
            wrong_session.decrypt(rs_seq, &rs_ct),
            Err(CryptoError::Open)
        );
    }

    #[test]
    fn shell_cipher_rejects_low_order_or_malformed_peer_key_and_redacts_debug() {
        let kp = ShellEphemeralKeypair::generate().expect("kp");
        assert_eq!(format!("{kp:?}"), "ShellEphemeralKeypair(..)");
        let zero_pub = B64.encode([0u8; 32]);
        assert_eq!(
            ShellCipher::from_handshake("sh_01", ShellRole::Client, kp, &zero_pub)
                .expect_err("zero pub must fail"),
            CryptoError::InvalidKey
        );

        let kp2 = ShellEphemeralKeypair::generate().expect("kp2");
        assert_eq!(
            ShellCipher::from_handshake("sh_01", ShellRole::Node, kp2, "not-valid-key")
                .expect_err("malformed pub must fail"),
            CryptoError::InvalidKey
        );
    }

    #[test]
    fn shell_handshake_signatures_authenticate_and_reject_tamper() {
        let client_keys = DeviceKeys::generate().expect("client keys");
        let node_keys = DeviceKeys::generate().expect("node keys");
        let attacker_keys = DeviceKeys::generate().expect("attacker keys");
        let client_kp = ShellEphemeralKeypair::generate().expect("client kp");
        let node_kp = ShellEphemeralKeypair::generate().expect("node kp");

        let open_sig = sign_shell_open(
            &client_keys,
            "acct-1",
            "dev-cli",
            "dev-node",
            &client_kp.public_b64(),
            Some("alpine:3.20"),
            1_700_000_000,
        );
        verify_shell_open(
            &client_keys.public().signing,
            "acct-1",
            "dev-cli",
            "dev-node",
            &client_kp.public_b64(),
            Some("alpine:3.20"),
            1_700_000_000,
            &open_sig,
        )
        .expect("valid open sig");

        // Tampered ephemeral key, target device, image, or wrong key must fail.
        assert_eq!(
            verify_shell_open(
                &client_keys.public().signing,
                "acct-1",
                "dev-cli",
                "dev-node",
                &node_kp.public_b64(),
                Some("alpine:3.20"),
                1_700_000_000,
                &open_sig,
            ),
            Err(CryptoError::Signature)
        );
        assert_eq!(
            verify_shell_open(
                &attacker_keys.public().signing,
                "acct-1",
                "dev-cli",
                "dev-node",
                &client_kp.public_b64(),
                Some("alpine:3.20"),
                1_700_000_000,
                &open_sig,
            ),
            Err(CryptoError::Signature)
        );

        let ready_sig = sign_shell_ready(
            &node_keys,
            "acct-1",
            "sh_1",
            "dev-cli",
            "dev-node",
            &client_kp.public_b64(),
            &node_kp.public_b64(),
            SandboxKind::Container,
        );
        verify_shell_ready(
            &node_keys.public().signing,
            "acct-1",
            "sh_1",
            "dev-cli",
            "dev-node",
            &client_kp.public_b64(),
            &node_kp.public_b64(),
            SandboxKind::Container,
            &ready_sig,
        )
        .expect("valid ready sig");

        // Swapped sandbox or ephemeral pub fails verification.
        assert_eq!(
            verify_shell_ready(
                &node_keys.public().signing,
                "acct-1",
                "sh_1",
                "dev-cli",
                "dev-node",
                &client_kp.public_b64(),
                &node_kp.public_b64(),
                SandboxKind::Process,
                &ready_sig,
            ),
            Err(CryptoError::Signature)
        );
        assert_eq!(
            verify_shell_ready(
                &attacker_keys.public().signing,
                "acct-1",
                "sh_1",
                "dev-cli",
                "dev-node",
                &client_kp.public_b64(),
                &node_kp.public_b64(),
                SandboxKind::Container,
                &ready_sig,
            ),
            Err(CryptoError::Signature)
        );
    }
}
