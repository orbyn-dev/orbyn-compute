//! The device side of `orbyn-engine`'s two-way device approval, byte for byte.
//!
//! Ported from `orbyn-auth-client/src/lib.rs` (`Pairing`, `approval_commitment`, `approval_sas`,
//! `approval_message{,_v2,_v3}`, `device_fingerprint`, `removal_message`) and
//! `orbyn-client/src/pairing.rs` (the step order, the endorsement format and its checks).
//!
//! 1. The approver (a trusted device) picks the approval id, the time and a nonce `r_A`, and
//!    sends only `H(orbyn/approval-commit/v1 ‖ pairing ‖ r_A)` ([`ApproverSession::start`]).
//! 2. The new device sends its own nonce `r_D` while it holds only the commitment
//!    ([`JoinedApproval::join`]).
//! 3. The approver checks the server shows the keys it started with and reveals `r_A`
//!    ([`ApproverSession::reveal`]).
//! 4. Both show `SAS = 6 digits of H(orbyn/approval-sas/v1 ‖ pairing ‖ r_A ‖ r_D)`. When the
//!    person confirms on the approver, it signs the approval and its endorsement
//!    ([`ApproverSession::confirm`]).
//! 5. When the person confirms on the new device, it checks `r_A` against the commitment, the age,
//!    the signature and the endorsement, pins the approver and the devices it endorsed, and only
//!    then sends the digits ([`JoinedApproval::finish`]).

use std::fmt;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use compute_crypto::{DeviceKeys, DevicePublic, verify_signature};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use super::trust::{Endorsed, TrustState};
use super::wire::{ApprovalNonce, ConfirmApproval, CreateApproval, EngineDevice, PendingApproval};
use crate::error::NodeError;

/// What a trusted device signs to approve another (v1, read only).
pub const DEVICE_APPROVAL_CONTEXT: &str = "orbyn/device-approval/v1";
/// The approval message that covers the endorsement's hash.
pub const DEVICE_APPROVAL_V2_CONTEXT: &str = "orbyn/device-approval/v2";
/// The approval message for a device that named its app (every Compute device).
pub const DEVICE_APPROVAL_V3_CONTEXT: &str = "orbyn/device-approval/v3";
/// Committing to the approver's nonce before it sees the new device's.
pub const APPROVAL_COMMIT_CONTEXT: &str = "orbyn/approval-commit/v1";
/// The short authentication string both screens show.
pub const APPROVAL_SAS_CONTEXT: &str = "orbyn/approval-sas/v1";
/// What a trusted device signs to remove a device.
pub const DEVICE_REMOVAL_CONTEXT: &str = "orbyn/device-removal/v1";
/// The approver's signed list of devices it trusts (made and read).
pub const ENDORSEMENT_CONTEXT: &str = "orbyn/approval-endorsement/v3";
const ENDORSEMENT_FORMAT: u8 = 3;
/// Endorsements made before protection settings existed (read only).
const ENDORSEMENT_CONTEXT_V2: &str = "orbyn/approval-endorsement/v2";
const ENDORSEMENT_FORMAT_V2: u8 = 2;
/// A device id, its two keys and the id of the device it was pinned under (zero for an anchor).
const ENTRY_LEN: usize = 16 + 32 + 32 + 16;
/// At most this many devices fit an endorsement (16 KiB).
pub const MAX_ENDORSED: usize = 160;
/// How long an approval stays valid after the approver made it, in seconds.
pub const APPROVAL_MAX_AGE_SECS: i64 = 10 * 60;
/// How far ahead of this device's clock an approval may claim to be made.
const CLOCK_SLACK_SECS: i64 = 5 * 60;
/// The highest removal sequence, so JavaScript reads every one exactly.
pub const MAX_REMOVAL_SEQUENCE: u64 = (1 << 53) - 1;

pub(crate) fn b64(bytes: &[u8]) -> String {
    B64.encode(bytes)
}

pub(crate) fn unb64(text: &str) -> Option<Vec<u8>> {
    B64.decode(text).ok()
}

pub(crate) fn key32(text: &str) -> Option<[u8; 32]> {
    unb64(text)?.try_into().ok()
}

fn sha256(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

fn mismatch(what: &'static str) -> NodeError {
    NodeError::ApprovalMismatch(what)
}

/// A UUID in its usual text form (ASCII hex with dashes) as its 16 bytes, as
/// `orbyn-client/src/trust.rs::uuid_bytes` reads it.
pub fn uuid_bytes(text: &str) -> Result<[u8; 16], NodeError> {
    let bad = || NodeError::InvalidInput(format!("`{text}` is not a device or approval id"));
    let shaped = text.len() == 36
        && text.bytes().enumerate().all(|(i, b)| match i {
            8 | 13 | 18 | 23 => b == b'-',
            _ => b.is_ascii_hexdigit(),
        });
    if !shaped {
        return Err(bad());
    }
    let hex: Vec<u8> = text.bytes().filter(|b| *b != b'-').collect();
    let mut out = [0u8; 16];
    for (i, byte) in out.iter_mut().enumerate() {
        let pair = std::str::from_utf8(&hex[2 * i..2 * i + 2]).map_err(|_| bad())?;
        *byte = u8::from_str_radix(pair, 16).map_err(|_| bad())?;
    }
    Ok(out)
}

fn format_uuid(bytes: &[u8; 16]) -> String {
    uuid::Uuid::from_bytes(*bytes).hyphenated().to_string()
}

pub(crate) fn public_of(signing: &str, agreement: &str) -> Option<DevicePublic> {
    Some(DevicePublic {
        signing: key32(signing)?,
        agreement: key32(agreement)?,
    })
}

pub(crate) fn device_public(device: &EngineDevice) -> Option<DevicePublic> {
    public_of(&device.signing_key, &device.agreement_key)
}

fn push_len_prefixed(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&(bytes.len() as u64).to_be_bytes());
    out.extend_from_slice(bytes);
}

fn push_device(out: &mut Vec<u8>, keys: &DevicePublic) {
    out.extend_from_slice(&keys.signing);
    out.extend_from_slice(&keys.agreement);
}

/// What a device says about itself at sign-in (name trimmed, platform, app), which the
/// commitment, the digits and the v3 approval message cover.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Descriptor {
    pub name: String,
    pub platform: String,
    pub app: String,
}

impl Descriptor {
    pub fn new(name: &str, platform: &str, app: &str) -> Self {
        Self {
            name: name.trim().to_owned(),
            platform: platform.to_owned(),
            app: app.to_owned(),
        }
    }

    /// What the server lists for a device: a description only when it names an app.
    pub fn of(device: &EngineDevice) -> Option<Self> {
        device
            .app
            .as_deref()
            .map(|app| Self::new(&device.name, &device.platform, app))
    }

    fn push(&self, out: &mut Vec<u8>) {
        push_len_prefixed(out, self.name.as_bytes());
        push_len_prefixed(out, self.platform.as_bytes());
        push_len_prefixed(out, self.app.as_bytes());
    }
}

/// Everything both devices bind into every approval message (`auth::Pairing`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Pairing {
    pub account_id: [u8; 16],
    pub approval_id: [u8; 16],
    pub created_at: i64,
    pub approver_id: [u8; 16],
    pub approver: DevicePublic,
    pub device_id: [u8; 16],
    pub device: DevicePublic,
    pub descriptor: Option<Descriptor>,
}

impl Pairing {
    /// `pairing_bytes`: a described pairing uses `{context}/described` when `with_descriptor`.
    fn bytes(&self, context: &str, with_descriptor: bool) -> Vec<u8> {
        let mut out = Vec::with_capacity(8 + context.len() + 16 * 4 + 8 + 128);
        match (with_descriptor, &self.descriptor) {
            (true, Some(_)) => {
                push_len_prefixed(&mut out, format!("{context}/described").as_bytes());
            }
            _ => push_len_prefixed(&mut out, context.as_bytes()),
        }
        out.extend_from_slice(&self.account_id);
        out.extend_from_slice(&self.approval_id);
        out.extend_from_slice(&self.created_at.to_be_bytes());
        out.extend_from_slice(&self.approver_id);
        push_device(&mut out, &self.approver);
        out.extend_from_slice(&self.device_id);
        push_device(&mut out, &self.device);
        if let (true, Some(descriptor)) = (with_descriptor, &self.descriptor) {
            descriptor.push(&mut out);
        }
        out
    }

    /// The approver's commitment to its nonce.
    pub fn commitment(&self, approver_nonce: &[u8; 32]) -> [u8; 32] {
        let mut bytes = self.bytes(APPROVAL_COMMIT_CONTEXT, true);
        bytes.extend_from_slice(approver_nonce);
        sha256(&bytes)
    }

    /// The six digits both devices show.
    pub fn sas(&self, approver_nonce: &[u8; 32], device_nonce: &[u8; 32]) -> String {
        let mut bytes = self.bytes(APPROVAL_SAS_CONTEXT, true);
        bytes.extend_from_slice(approver_nonce);
        bytes.extend_from_slice(device_nonce);
        let digest = sha256(&bytes);
        let mut first = [0u8; 8];
        first.copy_from_slice(&digest[..8]);
        format!("{:06}", u64::from_be_bytes(first) % 1_000_000)
    }

    /// The v1 approval message (read only).
    pub fn message_v1(&self) -> Vec<u8> {
        self.bytes(DEVICE_APPROVAL_CONTEXT, false)
    }

    /// The v2 approval message: the approval and the endorsement's hash.
    pub fn message_v2(&self, endorsement_hash: &[u8; 32]) -> Vec<u8> {
        let mut out = self.bytes(DEVICE_APPROVAL_V2_CONTEXT, false);
        out.extend_from_slice(endorsement_hash);
        out
    }

    /// The v3 approval message of a described device; `None` without a descriptor.
    pub fn message_v3(&self, endorsement_hash: &[u8; 32]) -> Option<Vec<u8>> {
        self.descriptor.as_ref()?;
        let mut out = self.bytes(DEVICE_APPROVAL_V3_CONTEXT, true);
        out.extend_from_slice(endorsement_hash);
        Some(out)
    }

    /// The context and message the approver signs: v3 for a described device, v2 otherwise.
    fn signed_message(&self, endorsement_hash: &[u8; 32]) -> (&'static str, Vec<u8>) {
        match self.message_v3(endorsement_hash) {
            Some(message) => (DEVICE_APPROVAL_V3_CONTEXT, message),
            None => (
                DEVICE_APPROVAL_V2_CONTEXT,
                self.message_v2(endorsement_hash),
            ),
        }
    }
}

/// The hash of an endorsement that the v2 and v3 approval messages cover.
pub fn endorsement_hash(endorsement: &[u8]) -> [u8; 32] {
    sha256(endorsement)
}

/// A short fingerprint of a device's keys, such as `3F9A-0C21-77DE-B410`.
pub fn device_fingerprint(keys: &DevicePublic) -> String {
    let mut bytes = Vec::with_capacity(64);
    push_device(&mut bytes, keys);
    let digest = sha256(&bytes);
    digest[..8]
        .chunks(2)
        .map(|c| format!("{:02X}{:02X}", c[0], c[1]))
        .collect::<Vec<_>>()
        .join("-")
}

/// What a trusted device signs to remove `device_id` with `keys`.
pub fn removal_message(
    account_id: &[u8; 16],
    device_id: &[u8; 16],
    keys: &DevicePublic,
    sequence: u64,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(32 + 64 + 8);
    out.extend_from_slice(account_id);
    out.extend_from_slice(device_id);
    push_device(&mut out, keys);
    out.extend_from_slice(&sequence.to_be_bytes());
    out
}

/// Whether an approval made at `created_at` is still usable at `now_secs` (`pairing.rs::fresh`).
fn fresh(created_at: i64, now_secs: i64) -> bool {
    now_secs
        .checked_sub(created_at)
        .is_some_and(|age| (-CLOCK_SLACK_SECS..=APPROVAL_MAX_AGE_SECS).contains(&age))
}

fn fixed32(text: Option<&str>) -> Result<[u8; 32], NodeError> {
    text.and_then(key32)
        .ok_or_else(|| mismatch("malformed nonce or commitment"))
}

fn keys_of(signing: &str, agreement: &str) -> Result<DevicePublic, NodeError> {
    public_of(signing, agreement).ok_or_else(|| mismatch("malformed device key"))
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && bool::from(a.ct_eq(b))
}

fn random32() -> Result<[u8; 32], NodeError> {
    let mut out = [0u8; 32];
    getrandom::fill(&mut out)
        .map_err(|_| NodeError::Crypto(compute_crypto::CryptoError::Random))?;
    Ok(out)
}

/// What the endorsement signature covers.
fn endorsement_message(
    pairing: &Pairing,
    sequence: u64,
    protection: Option<(u64, [u8; 32])>,
    entries: &[u8],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(80 + entries.len());
    out.extend_from_slice(&pairing.approval_id);
    out.extend_from_slice(&pairing.device_id);
    out.extend_from_slice(&sequence.to_be_bytes());
    if let Some((seq, hash)) = protection {
        out.extend_from_slice(&seq.to_be_bytes());
        out.extend_from_slice(&hash);
    }
    out.extend_from_slice(entries);
    out
}

/// Builds the format-3 endorsement for `peers` (id, keys, the device each was pinned under).
/// Compute verifies no protection setting, so it vouches for none: sequence 0, zero hash.
pub fn build_endorsement(
    keys: &DeviceKeys,
    pairing: &Pairing,
    removal_sequence: u64,
    peers: &[Endorsed],
) -> Result<Vec<u8>, NodeError> {
    let protection = (0u64, [0u8; 32]);
    let mut entries = Vec::new();
    let mut count: u16 = 0;
    for (id, public, parent) in peers.iter().take(MAX_ENDORSED) {
        entries.extend_from_slice(&uuid_bytes(id)?);
        push_device(&mut entries, public);
        let parent = match parent {
            Some(parent) => uuid_bytes(parent)?,
            None => [0; 16],
        };
        entries.extend_from_slice(&parent);
        count += 1;
    }
    let signature = keys.sign(
        ENDORSEMENT_CONTEXT,
        &endorsement_message(pairing, removal_sequence, Some(protection), &entries),
    );
    let mut out = vec![ENDORSEMENT_FORMAT];
    out.extend_from_slice(&removal_sequence.to_be_bytes());
    out.extend_from_slice(&protection.0.to_be_bytes());
    out.extend_from_slice(&protection.1);
    out.extend_from_slice(&count.to_be_bytes());
    out.extend_from_slice(&entries);
    out.extend_from_slice(&signature);
    Ok(out)
}

/// What a verified endorsement says.
#[derive(Debug)]
pub struct ReadEndorsement {
    pub format: u8,
    pub removal_sequence: u64,
    pub devices: Vec<Endorsed>,
}

/// Checks the approver's endorsement signature and reads the devices it lists
/// (`pairing.rs::read_endorsement`). The protection setting is checked as signed but not kept.
pub fn read_endorsement(pairing: &Pairing, bytes: &[u8]) -> Result<ReadEndorsement, NodeError> {
    let bad = || mismatch("endorsement does not verify");
    let (&format, rest) = bytes.split_first().ok_or_else(bad)?;
    let (context, has_protection) = match format {
        ENDORSEMENT_FORMAT => (ENDORSEMENT_CONTEXT, true),
        ENDORSEMENT_FORMAT_V2 => (ENDORSEMENT_CONTEXT_V2, false),
        _ => return Err(bad()),
    };
    let fixed = 8 + if has_protection { 8 + 32 } else { 0 } + 2 + 64;
    if rest.len() < fixed {
        return Err(bad());
    }
    let (sequence, rest) = rest.split_at(8);
    let sequence = u64::from_be_bytes(sequence.try_into().map_err(|_| bad())?);
    let (protection, rest) = if has_protection {
        let (seq, rest) = rest.split_at(8);
        let (hash, rest) = rest.split_at(32);
        let seq = u64::from_be_bytes(seq.try_into().map_err(|_| bad())?);
        let hash: [u8; 32] = hash.try_into().map_err(|_| bad())?;
        // Sequence zero means the approver verified no setting; it is signed with a zero hash.
        let signed = if seq == 0 { (0, [0; 32]) } else { (seq, hash) };
        (Some(signed), rest)
    } else {
        (None, rest)
    };
    let count = usize::from(u16::from_be_bytes([rest[0], rest[1]]));
    let entries = &rest[2..rest.len() - 64];
    if count > MAX_ENDORSED || entries.len() != count * ENTRY_LEN {
        return Err(bad());
    }
    let signature: [u8; 64] = rest[rest.len() - 64..].try_into().map_err(|_| bad())?;
    verify_signature(
        &pairing.approver,
        context,
        &endorsement_message(pairing, sequence, protection, entries),
        &signature,
    )
    .map_err(|_| bad())?;
    let devices = entries
        .chunks(ENTRY_LEN)
        .map(|e| {
            let id: [u8; 16] = e[..16].try_into().map_err(|_| bad())?;
            let parent: [u8; 16] = e[80..96].try_into().map_err(|_| bad())?;
            Ok((
                format_uuid(&id),
                DevicePublic {
                    signing: e[16..48].try_into().map_err(|_| bad())?,
                    agreement: e[48..80].try_into().map_err(|_| bad())?,
                },
                (parent != [0; 16]).then(|| format_uuid(&parent)),
            ))
        })
        .collect::<Result<_, NodeError>>()?;
    Ok(ReadEndorsement {
        format,
        removal_sequence: sequence,
        devices,
    })
}

/// An approval this trusted device started. Held in memory only; use it once. `Debug` hides the
/// nonce and the digits.
pub struct ApproverSession {
    pairing: Pairing,
    approval_id: String,
    device_id: String,
    device_name: String,
    nonce: Zeroizing<[u8; 32]>,
    device_nonce: Option<[u8; 32]>,
    reveal_sent: bool,
    /// RFC 3339, as the server last said.
    pub expires_at: Option<String>,
}

impl fmt::Debug for ApproverSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ApproverSession")
            .field("approval_id", &self.approval_id)
            .field("device_id", &self.device_id)
            .field("revealed", &self.device_nonce.is_some())
            .finish_non_exhaustive()
    }
}

impl ApproverSession {
    /// Step 1: starts approving `device`, which this device must not already trust or have
    /// revoked by its own view. Returns the session and the `POST /v1/devices/approvals` body.
    pub fn start(
        trust: &TrustState,
        keys: &DeviceKeys,
        device: &EngineDevice,
        now_secs: i64,
    ) -> Result<(Self, CreateApproval), NodeError> {
        if !trust.may_approve(&device.id) {
            return Err(NodeError::InvalidInput(
                "this device already trusts or has revoked that device".into(),
            ));
        }
        Self::start_with(trust, keys, device, now_secs, random32()?, random_uuid()?)
    }

    fn start_with(
        trust: &TrustState,
        keys: &DeviceKeys,
        device: &EngineDevice,
        now_secs: i64,
        nonce: [u8; 32],
        approval_id: [u8; 16],
    ) -> Result<(Self, CreateApproval), NodeError> {
        let pairing = Pairing {
            account_id: trust.account(),
            approval_id,
            created_at: now_secs,
            approver_id: uuid_bytes(trust.device_id())?,
            approver: keys.public(),
            device_id: uuid_bytes(&device.id)?,
            device: device_public(device)
                .ok_or_else(|| NodeError::InvalidInput("device keys are malformed".into()))?,
            descriptor: Descriptor::of(device),
        };
        let nonce = Zeroizing::new(nonce);
        let approval_id = format_uuid(&approval_id);
        let create = CreateApproval {
            approval_id: approval_id.clone(),
            device_id: device.id.clone(),
            created_at: now_secs,
            commitment: b64(&pairing.commitment(&nonce)),
        };
        Ok((
            Self {
                pairing,
                approval_id,
                device_id: device.id.clone(),
                device_name: device.name.trim().to_owned(),
                nonce,
                device_nonce: None,
                reveal_sent: false,
                expires_at: None,
            },
            create,
        ))
    }

    /// Recheck the recipient and signer against a fresh device list before signing.
    pub(super) fn still_matches(
        &self,
        trust: &TrustState,
        keys: &DeviceKeys,
        peer: &EngineDevice,
    ) -> bool {
        trust.account() == self.pairing.account_id
            && uuid_bytes(trust.device_id()).ok() == Some(self.pairing.approver_id)
            && keys.public() == self.pairing.approver
            && peer.id == self.device_id
            && (peer.is_trusted() || peer.is_pending())
            && trust.may_approve(&peer.id)
            && device_public(peer) == Some(self.pairing.device)
            && Descriptor::of(peer) == self.pairing.descriptor
    }

    pub fn approval_id(&self) -> &str {
        &self.approval_id
    }

    pub fn device_id(&self) -> &str {
        &self.device_id
    }

    pub fn device_name(&self) -> &str {
        &self.device_name
    }

    pub fn revealed(&self) -> bool {
        self.device_nonce.is_some()
    }

    /// Whether this device's nonce has been accepted by the server.
    pub fn is_reveal_sent(&self) -> bool {
        self.reveal_sent
    }

    /// Marks this device's nonce reveal as accepted by the server.
    pub fn mark_reveal_sent(&mut self) {
        self.reveal_sent = true;
    }

    /// Returns the reveal body (`approver_nonce`) for `POST /v1/devices/approvals/{id}/reveal`.
    pub fn reveal_body(&self) -> ApprovalNonce {
        ApprovalNonce {
            nonce: b64(self.nonce.as_slice()),
        }
    }

    /// The new device's key fingerprint this approval is bound to.
    pub fn device_fingerprint(&self) -> String {
        device_fingerprint(&self.pairing.device)
    }

    /// Step 3: checks the server shows the approval and keys this device started with, keeps the
    /// new device's nonce and returns this device's nonce to reveal. Once only.
    pub fn reveal(&mut self, view: &PendingApproval) -> Result<ApprovalNonce, NodeError> {
        if self.device_nonce.is_some() {
            return Err(mismatch("approval already revealed"));
        }
        let same = view.id == self.approval_id
            && view.device_id == self.device_id
            && view.created_at == self.pairing.created_at
            && keys_of(&view.device_signing_key, &view.device_agreement_key)?
                == self.pairing.device
            && keys_of(&view.approver_signing_key, &view.approver_agreement_key)?
                == self.pairing.approver
            && ct_eq(
                &fixed32(Some(&view.commitment))?,
                &self.pairing.commitment(&self.nonce),
            );
        if !same {
            return Err(mismatch("the server shows another approval or other keys"));
        }
        self.device_nonce = Some(fixed32(view.device_nonce.as_deref())?);
        Ok(ApprovalNonce {
            nonce: b64(self.nonce.as_slice()),
        })
    }

    /// The six digits to show, after [`ApproverSession::reveal`].
    pub fn sas(&self) -> Option<String> {
        let device_nonce = self.device_nonce?;
        Some(self.pairing.sas(&self.nonce, &device_nonce))
    }

    /// Step 4, only after the person confirmed both screens show the same digits: signs the
    /// approval and endorses the devices this device trusts in `peers` (from
    /// [`TrustState::verify`]), except the new device. Consumes the session.
    pub fn confirm(
        self,
        trust: &TrustState,
        keys: &DeviceKeys,
        peers: &[String],
    ) -> Result<ConfirmApproval, NodeError> {
        if self.device_nonce.is_none() {
            return Err(mismatch("the digits were never shown"));
        }
        let endorsed: Vec<Endorsed> = peers
            .iter()
            .filter(|id| **id != self.device_id)
            .filter_map(|id| {
                trust
                    .pinned(id)
                    .map(|public| (id.clone(), public, trust.parent(id).map(str::to_owned)))
            })
            .collect();
        let endorsement =
            build_endorsement(keys, &self.pairing, trust.removal_sequence(), &endorsed)?;
        let (context, message) = self.pairing.signed_message(&endorsement_hash(&endorsement));
        Ok(ConfirmApproval {
            signature: b64(&keys.sign(context, &message)),
            endorsement: Some(b64(&endorsement)),
        })
    }
}

fn random_uuid() -> Result<[u8; 16], NodeError> {
    let mut id = [0u8; 16];
    getrandom::fill(&mut id).map_err(|_| NodeError::Crypto(compute_crypto::CryptoError::Random))?;
    id[6] = (id[6] & 0x0f) | 0x40;
    id[8] = (id[8] & 0x3f) | 0x80;
    Ok(id)
}

/// An approval this new device joined. Kept in `approval-join.json` (`0600`) between steps so
/// a CLI run can pick it up; the nonce is already public once sent. Use it once.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct JoinedApproval {
    pub approval_id: String,
    pub approver_id: String,
    pub device_id: String,
    account_id: String,
    created_at: i64,
    approver_signing_key: String,
    approver_agreement_key: String,
    device_signing_key: String,
    device_agreement_key: String,
    descriptor_name: Option<String>,
    descriptor_platform: Option<String>,
    descriptor_app: Option<String>,
    commitment: String,
    nonce: String,
}

impl fmt::Debug for JoinedApproval {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("JoinedApproval")
            .field("approval_id", &self.approval_id)
            .field("approver_id", &self.approver_id)
            .finish_non_exhaustive()
    }
}

impl JoinedApproval {
    /// Step 2: joins the approval a trusted device started for this device, while the server
    /// shows only the commitment. Returns the joined state and the nonce to send.
    pub fn join(
        trust: &TrustState,
        me: &DevicePublic,
        view: &PendingApproval,
        now_secs: i64,
        descriptor: Option<Descriptor>,
    ) -> Result<(Self, ApprovalNonce), NodeError> {
        Self::join_with(trust, me, view, now_secs, descriptor, random32()?)
    }

    fn join_with(
        trust: &TrustState,
        me: &DevicePublic,
        view: &PendingApproval,
        now_secs: i64,
        descriptor: Option<Descriptor>,
        nonce: [u8; 32],
    ) -> Result<(Self, ApprovalNonce), NodeError> {
        let mine = view.device_id == trust.device_id()
            && keys_of(&view.device_signing_key, &view.device_agreement_key)? == *me;
        if !mine || view.approver_nonce.is_some() || view.device_nonce.is_some() {
            return Err(mismatch(
                "the approval is not for this device or already answered",
            ));
        }
        if !fresh(view.created_at, now_secs) {
            return Err(mismatch("the approval is too old"));
        }
        uuid_bytes(&view.id)?;
        uuid_bytes(&view.approver_id)?;
        keys_of(&view.approver_signing_key, &view.approver_agreement_key)?;
        fixed32(Some(&view.commitment))?;
        let (descriptor_name, descriptor_platform, descriptor_app) = match descriptor {
            Some(d) => (
                Some(d.name.clone()),
                Some(d.platform.clone()),
                Some(d.app.clone()),
            ),
            None => (None, None, None),
        };
        let joined = Self {
            approval_id: view.id.clone(),
            approver_id: view.approver_id.clone(),
            device_id: trust.device_id().to_owned(),
            account_id: format_uuid(&trust.account()),
            created_at: view.created_at,
            approver_signing_key: view.approver_signing_key.clone(),
            approver_agreement_key: view.approver_agreement_key.clone(),
            device_signing_key: b64(&me.signing),
            device_agreement_key: b64(&me.agreement),
            descriptor_name,
            descriptor_platform,
            descriptor_app,
            commitment: view.commitment.clone(),
            nonce: b64(&nonce),
        };
        Ok((joined, ApprovalNonce { nonce: b64(&nonce) }))
    }

    fn pairing(&self) -> Result<Pairing, NodeError> {
        let descriptor = match (
            &self.descriptor_name,
            &self.descriptor_platform,
            &self.descriptor_app,
        ) {
            (Some(name), Some(platform), Some(app)) => Some(Descriptor::new(name, platform, app)),
            _ => None,
        };
        Ok(Pairing {
            account_id: uuid_bytes(&self.account_id)?,
            approval_id: uuid_bytes(&self.approval_id)?,
            created_at: self.created_at,
            approver_id: uuid_bytes(&self.approver_id)?,
            approver: keys_of(&self.approver_signing_key, &self.approver_agreement_key)?,
            device_id: uuid_bytes(&self.device_id)?,
            device: keys_of(&self.device_signing_key, &self.device_agreement_key)?,
            descriptor,
        })
    }

    /// Checks `view` is the same approval with this device's nonce and that the revealed nonce
    /// matches the commitment held since step 2. Returns the pairing and both nonces.
    fn check(&self, view: &PendingApproval) -> Result<(Pairing, [u8; 32], [u8; 32]), NodeError> {
        let pairing = self.pairing()?;
        let nonce = fixed32(Some(&self.nonce))?;
        let commitment = fixed32(Some(&self.commitment))?;
        let same = view.id == self.approval_id
            && view.approver_id == self.approver_id
            && view.created_at == self.created_at
            && keys_of(&view.approver_signing_key, &view.approver_agreement_key)?
                == pairing.approver
            && ct_eq(&fixed32(Some(&view.commitment))?, &commitment)
            && ct_eq(&fixed32(view.device_nonce.as_deref())?, &nonce);
        if !same {
            return Err(mismatch("the server shows another approval"));
        }
        let approver_nonce = fixed32(view.approver_nonce.as_deref())?;
        if !ct_eq(&pairing.commitment(&approver_nonce), &commitment) {
            return Err(mismatch(
                "the approver's nonce does not match its commitment",
            ));
        }
        Ok((pairing, approver_nonce, nonce))
    }

    /// The six digits to show once the approver revealed its nonce.
    pub fn sas(&self, view: &PendingApproval) -> Result<String, NodeError> {
        let (pairing, approver_nonce, nonce) = self.check(view)?;
        Ok(pairing.sas(&approver_nonce, &nonce))
    }

    /// Returns the saved nonce body to (re)send to `POST /v1/devices/approvals/{id}/nonce`.
    pub fn nonce_body(&self) -> ApprovalNonce {
        ApprovalNonce {
            nonce: self.nonce.clone(),
        }
    }

    /// Step 5, only after the person confirmed the digits match (or typed the approver's digits
    /// as `typed`): checks the reveal, the age, the approver's signature and endorsement, then
    /// pins the approver and the devices it endorsed. Returns the digits to send. On any error
    /// `trust` is unchanged.
    pub fn finish(
        &self,
        trust: &mut TrustState,
        view: &PendingApproval,
        typed: Option<&str>,
        now_secs: i64,
    ) -> Result<String, NodeError> {
        let (pairing, approver_nonce, nonce) = self.check(view)?;
        let sas = pairing.sas(&approver_nonce, &nonce);
        if typed.is_some_and(|t| !ct_eq(t.trim().as_bytes(), sas.as_bytes())) {
            return Err(mismatch("the digits differ"));
        }
        if !fresh(pairing.created_at, now_secs) {
            return Err(mismatch("the approval is too old"));
        }
        let signature: [u8; 64] = view
            .signature
            .as_deref()
            .and_then(unb64)
            .and_then(|s| s.try_into().ok())
            .ok_or_else(|| mismatch("the approver has not signed yet"))?;
        let endorsement = match view.endorsement.as_deref() {
            Some(text) => Some(unb64(text).ok_or_else(|| mismatch("malformed endorsement"))?),
            None => None,
        };
        let described = pairing.descriptor.is_some();
        let covers_endorsement = endorsement.as_deref().is_some_and(|e| {
            let (context, message) = pairing.signed_message(&endorsement_hash(e));
            verify_signature(&pairing.approver, context, &message, &signature).is_ok()
        });
        if described && !covers_endorsement {
            return Err(mismatch("the approver's signature does not verify"));
        }
        if !covers_endorsement {
            verify_signature(
                &pairing.approver,
                DEVICE_APPROVAL_CONTEXT,
                &pairing.message_v1(),
                &signature,
            )
            .map_err(|_| mismatch("the approver's signature does not verify"))?;
        }
        let endorsed = match endorsement.as_deref() {
            None => Vec::new(),
            Some(bytes) => {
                let read = read_endorsement(&pairing, bytes)?;
                if read.format == ENDORSEMENT_FORMAT && !covers_endorsement {
                    return Err(mismatch("the endorsement is not covered by the signature"));
                }
                if read.removal_sequence < trust.removal_sequence() {
                    Vec::new()
                } else {
                    read.devices
                }
            }
        };
        trust.pin_approval(&self.approver_id, pairing.approver, endorsed)?;
        Ok(sas)
    }
}

#[cfg(test)]
pub(crate) mod test_support {
    use super::*;

    pub fn start_with(
        trust: &TrustState,
        keys: &DeviceKeys,
        device: &EngineDevice,
        now_secs: i64,
        nonce: [u8; 32],
        approval_id: &str,
    ) -> Result<(ApproverSession, CreateApproval), NodeError> {
        ApproverSession::start_with(
            trust,
            keys,
            device,
            now_secs,
            nonce,
            uuid_bytes(approval_id)?,
        )
    }

    pub fn join_with(
        trust: &TrustState,
        me: &DevicePublic,
        view: &PendingApproval,
        now_secs: i64,
        descriptor: Option<Descriptor>,
        nonce: [u8; 32],
    ) -> Result<(JoinedApproval, ApprovalNonce), NodeError> {
        JoinedApproval::join_with(trust, me, view, now_secs, descriptor, nonce)
    }
}
