//! Which devices this device trusts, checked by itself rather than taken from the server.
//!
//! Ported from `orbyn-engine` `orbyn-client/src/trust.rs`. The device pins devices with their
//! public keys. Anchors are the device itself, the device that approved it (learned through the
//! two-way comparison, never from the server's list) and the devices that approver endorsed.
//! Every other device counts only when a chain of approval signatures links it to a pinned
//! device that the server lists as trusted with the same keys. A signed removal from a pinned
//! device revokes the removed device and every device pinned under it.
//!
//! Kept in `device-trust.json` (`0600`) next to `identity.json`.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use compute_crypto::{DevicePublic, verify_signature};
use serde::{Deserialize, Serialize};

use super::protocol::{
    DEVICE_APPROVAL_CONTEXT, DEVICE_APPROVAL_V2_CONTEXT, DEVICE_APPROVAL_V3_CONTEXT,
    DEVICE_REMOVAL_CONTEXT, Descriptor, MAX_REMOVAL_SEQUENCE, Pairing, b64, device_public, key32,
    public_of, removal_message, unb64, uuid_bytes,
};
use super::wire::{DeviceRemoval, EngineDevice, EngineDeviceList};
use crate::client::{
    read_restricted_json_file, remove_restricted_json_file, write_restricted_json_file,
};
use crate::error::NodeError;

/// A device an endorsement lists: its id, keys and the device it was pinned under, if any.
pub type Endorsed = (String, DevicePublic, Option<String>);

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TrustState {
    account: [u8; 16],
    device_id: String,
    pinned: BTreeMap<String, (DevicePublic, Option<String>)>,
    revoked: BTreeMap<String, DevicePublic>,
    /// The highest sequence of a removal this device counted.
    removal_sequence: u64,
}

impl TrustState {
    /// A device that trusts only itself, as an account's first device does at sign-up.
    pub fn new(account_id: &str, device_id: &str, me: DevicePublic) -> Result<Self, NodeError> {
        let account = uuid_bytes(account_id)?;
        uuid_bytes(device_id)?;
        Ok(Self {
            account,
            device_id: device_id.to_owned(),
            pinned: BTreeMap::from([(device_id.to_owned(), (me, None))]),
            revoked: BTreeMap::new(),
            removal_sequence: 0,
        })
    }

    pub fn account(&self) -> [u8; 16] {
        self.account
    }

    pub fn device_id(&self) -> &str {
        &self.device_id
    }

    pub fn removal_sequence(&self) -> u64 {
        self.removal_sequence
    }

    /// Whether this device may start an approval of `device_id`: by its own view it trusts no
    /// device with that id and never revoked one.
    pub fn may_approve(&self, device_id: &str) -> bool {
        device_id != self.device_id
            && !self.pinned.contains_key(device_id)
            && !self.revoked.contains_key(device_id)
    }

    /// The keys of a pinned device.
    pub fn pinned(&self, device_id: &str) -> Option<DevicePublic> {
        self.pinned.get(device_id).map(|(p, _)| *p)
    }

    /// The device `device_id` was pinned under, if it is pinned through a chain.
    pub fn parent(&self, device_id: &str) -> Option<&str> {
        self.pinned.get(device_id).and_then(|(_, p)| p.as_deref())
    }

    pub fn is_revoked(&self, device_id: &str) -> bool {
        self.revoked.contains_key(device_id)
    }

    /// Pins what an approval taught this device in one step: its approver as an anchor and the
    /// devices the approver endorsed. Refused, with nothing changed, when the approver is this
    /// device, revoked, or pinned with other keys.
    pub fn pin_approval(
        &mut self,
        approver_id: &str,
        approver: DevicePublic,
        endorsed: Vec<Endorsed>,
    ) -> Result<(), NodeError> {
        uuid_bytes(approver_id)?;
        let fits = |pinned: &BTreeMap<String, (DevicePublic, Option<String>)>,
                    id: &str,
                    public: &DevicePublic| {
            !self.revoked.contains_key(id)
                && pinned
                    .get(id)
                    .is_none_or(|(existing, _)| existing == public)
        };
        if approver_id == self.device_id || !fits(&self.pinned, approver_id, &approver) {
            return Err(NodeError::ApprovalMismatch(
                "the approver is revoked or pinned with other keys",
            ));
        }
        let mut next = self.pinned.clone();
        next.insert(approver_id.to_owned(), (approver, None));
        for (id, public, parent) in endorsed {
            if id != self.device_id
                && id != approver_id
                && uuid_bytes(&id).is_ok()
                && fits(&self.pinned, &id, &public)
            {
                next.insert(id, (public, parent));
            }
        }
        self.pinned = next;
        Ok(())
    }

    /// Checks `device`'s approval signature by `approver` (`approver_id`).
    pub fn approval_verifies(
        &self,
        device: &EngineDevice,
        approver_id: &str,
        approver: &DevicePublic,
    ) -> bool {
        let parts = (
            device_public(device),
            uuid_bytes(&device.id).ok(),
            uuid_bytes(approver_id).ok(),
            device
                .approval_id
                .as_deref()
                .and_then(|a| uuid_bytes(a).ok()),
            device.approval_created_at,
            device
                .approval_signature
                .as_deref()
                .and_then(unb64)
                .and_then(|s| <[u8; 64]>::try_from(s).ok()),
        );
        let (
            Some(public),
            Some(device_id),
            Some(approver_bytes),
            Some(approval_id),
            Some(created_at),
            Some(signature),
        ) = parts
        else {
            return false;
        };
        let pairing = Pairing {
            account_id: self.account,
            approval_id,
            created_at,
            approver_id: approver_bytes,
            approver: *approver,
            device_id,
            device: public,
            descriptor: Descriptor::of(device),
        };
        let hash = device.approval_endorsement_hash.as_deref().map(key32);
        // A device that named its app is approved only under the v3 message, which covers its
        // name, platform and app as listed.
        if pairing.descriptor.is_some() {
            let Some(Some(hash)) = hash else {
                return false;
            };
            return pairing.message_v3(&hash).is_some_and(|message| {
                verify_signature(approver, DEVICE_APPROVAL_V3_CONTEXT, &message, &signature).is_ok()
            });
        }
        match hash {
            Some(Some(hash)) => verify_signature(
                approver,
                DEVICE_APPROVAL_V2_CONTEXT,
                &pairing.message_v2(&hash),
                &signature,
            ),
            Some(None) => return false,
            None => verify_signature(
                approver,
                DEVICE_APPROVAL_CONTEXT,
                &pairing.message_v1(),
                &signature,
            ),
        }
        .is_ok()
    }

    /// Drops `device_id` and every device pinned under it, and never pins it again.
    fn revoke(&mut self, device_id: &str, public: DevicePublic) {
        if device_id == self.device_id {
            return;
        }
        self.revoked.insert(device_id.to_owned(), public);
        let mut gone = vec![device_id.to_owned()];
        while let Some(id) = gone.pop() {
            self.pinned.remove(&id);
            let children: Vec<String> = self
                .pinned
                .iter()
                .filter(|(_, (_, parent))| parent.as_deref() == Some(id.as_str()))
                .map(|(child, _)| child.clone())
                .collect();
            gone.extend(children);
        }
    }

    /// Resolves `removals` as one fixpoint and revokes what it removes.
    fn apply_removals(&mut self, removals: &[DeviceRemoval]) {
        let mut ids: Vec<String> = Vec::new();
        let mut index = BTreeMap::<String, usize>::new();
        let mut node = |id: &str, ids: &mut Vec<String>| {
            *index.entry(id.to_owned()).or_insert_with(|| {
                ids.push(id.to_owned());
                ids.len() - 1
            })
        };
        let mut edges = Vec::new();
        let mut valid = Vec::new();
        for r in removals {
            if r.device_id == self.device_id
                || self.revoked.contains_key(&r.device_id)
                || r.sequence > MAX_REMOVAL_SEQUENCE
            {
                continue;
            }
            let Some(remover) = self.pinned.get(&r.removed_by).map(|(p, _)| *p) else {
                continue;
            };
            let (Some(removed), Ok(id), Some(signature)) = (
                public_of(&r.signing_key, &r.agreement_key),
                uuid_bytes(&r.device_id),
                unb64(&r.signature).and_then(|s| <[u8; 64]>::try_from(s).ok()),
            ) else {
                continue;
            };
            // The removal names the keys it removes; a pinned device with other keys is another
            // device.
            if self
                .pinned
                .get(&r.device_id)
                .is_some_and(|(p, _)| *p != removed)
            {
                continue;
            }
            let message = removal_message(&self.account, &id, &removed, r.sequence);
            if verify_signature(&remover, DEVICE_REMOVAL_CONTEXT, &message, &signature).is_ok() {
                let from = node(&r.removed_by, &mut ids);
                let to = node(&r.device_id, &mut ids);
                edges.push((from, to));
                valid.push((removed, r.sequence));
            }
        }
        let (revoked, counted) = removal_fixpoint(ids.len(), &edges);
        let mut keys = BTreeMap::<usize, DevicePublic>::new();
        for (i, &(_, to)) in edges.iter().enumerate() {
            let public = valid[i].0;
            keys.entry(to)
                .and_modify(|k| {
                    if (public.signing, public.agreement) < (k.signing, k.agreement) {
                        *k = public;
                    }
                })
                .or_insert(public);
            if counted[i] {
                self.removal_sequence = self.removal_sequence.max(valid[i].1);
            }
        }
        for (n, public) in keys {
            if revoked[n] {
                self.revoke(&ids[n], public);
            }
        }
    }

    /// The ids of the devices of `list` this device trusts: trusted on the server with the keys
    /// pinned here. Applies signed removals first, then pins every device a chain of approvals
    /// links to a pinned one.
    pub fn verify(&mut self, list: &EngineDeviceList) -> Vec<String> {
        self.apply_removals(&list.removals);
        let listed = |pinned: &BTreeMap<String, (DevicePublic, Option<String>)>,
                      d: &EngineDevice| {
            d.is_trusted()
                && pinned
                    .get(&d.id)
                    .is_some_and(|(p, _)| device_public(d).as_ref() == Some(p))
        };
        loop {
            let mut grew = false;
            for device in &list.devices {
                if !device.is_trusted()
                    || self.pinned.contains_key(&device.id)
                    || self.revoked.contains_key(&device.id)
                {
                    continue;
                }
                let Some(approver_id) = device.approved_by.as_deref() else {
                    continue;
                };
                // The approver must be pinned and listed as trusted with the same keys now.
                let approver_listed = list
                    .devices
                    .iter()
                    .find(|d| d.id == approver_id)
                    .is_some_and(|a| listed(&self.pinned, a));
                let Some(approver) = self.pinned.get(approver_id).map(|(p, _)| *p) else {
                    continue;
                };
                if approver_listed
                    && self.approval_verifies(device, approver_id, &approver)
                    && let Some(public) = device_public(device)
                {
                    self.pinned
                        .insert(device.id.clone(), (public, Some(approver_id.to_owned())));
                    grew = true;
                }
            }
            if !grew {
                break;
            }
        }
        list.devices
            .iter()
            .filter(|d| listed(&self.pinned, d))
            .map(|d| d.id.clone())
            .collect()
    }

    /// The `DELETE /v1/devices/{id}` body: this device's signed removal of `device`, one past
    /// the highest removal sequence it counted.
    pub fn sign_removal(
        &self,
        keys: &compute_crypto::DeviceKeys,
        device: &EngineDevice,
    ) -> Result<super::wire::RemoveDevice, NodeError> {
        let public = device_public(device)
            .ok_or_else(|| NodeError::InvalidInput("device keys are malformed".into()))?;
        let sequence = (self.removal_sequence + 1).min(MAX_REMOVAL_SEQUENCE);
        let message = removal_message(&self.account, &uuid_bytes(&device.id)?, &public, sequence);
        Ok(super::wire::RemoveDevice {
            sequence,
            signature: b64(&keys.sign(DEVICE_REMOVAL_CONTEXT, &message)),
        })
    }
}

/// Which of `n` devices a set of removals (`edges`, remover -> removed) revokes, and which
/// removals count. Defined on the set alone, so every order gives the same answer
/// (`trust.rs::removal_fixpoint`).
pub(crate) fn removal_fixpoint(n: usize, edges: &[(usize, usize)]) -> (Vec<bool>, Vec<bool>) {
    let mut revoked = vec![false; n];
    let mut counted = vec![false; edges.len()];
    resolve(&vec![true; n], edges, &mut revoked, &mut counted);
    (revoked, counted)
}

fn resolve(mask: &[bool], edges: &[(usize, usize)], revoked: &mut [bool], counted: &mut [bool]) {
    for group in groups(mask, edges) {
        let mut inside = vec![false; mask.len()];
        for &v in &group {
            inside[v] = true;
        }
        let mut struck = false;
        for (i, &(u, v)) in edges.iter().enumerate() {
            if mask[u] && !inside[u] && inside[v] && !revoked[u] {
                counted[i] = true;
                revoked[v] = true;
                struck = true;
            }
        }
        if struck {
            let rest: Vec<bool> = (0..mask.len()).map(|v| inside[v] && !revoked[v]).collect();
            if rest.iter().any(|&v| v) {
                resolve(&rest, edges, revoked, counted);
            }
            continue;
        }
        let internal: Vec<usize> = (0..edges.len())
            .filter(|&i| inside[edges[i].0] && inside[edges[i].1])
            .collect();
        if group.len() > 1 || !internal.is_empty() {
            for &v in &group {
                revoked[v] = true;
            }
            for i in internal {
                counted[i] = true;
            }
        }
    }
}

/// The strongly connected groups of the devices in `mask`, in dependency order (Kosaraju).
fn groups(mask: &[bool], edges: &[(usize, usize)]) -> Vec<Vec<usize>> {
    let n = mask.len();
    let mut out = vec![Vec::new(); n];
    let mut into = vec![Vec::new(); n];
    for &(u, v) in edges {
        if mask[u] && mask[v] {
            out[u].push(v);
            into[v].push(u);
        }
    }
    let mut seen = vec![false; n];
    let mut finished = Vec::with_capacity(n);
    for start in (0..n).filter(|&v| mask[v]) {
        if seen[start] {
            continue;
        }
        seen[start] = true;
        let mut stack = vec![(start, 0usize)];
        while let Some((v, next)) = stack.pop() {
            if let Some(&w) = out[v].get(next) {
                stack.push((v, next + 1));
                if !seen[w] {
                    seen[w] = true;
                    stack.push((w, 0));
                }
            } else {
                finished.push(v);
            }
        }
    }
    let mut group_of = vec![usize::MAX; n];
    let mut result: Vec<Vec<usize>> = Vec::new();
    for &start in finished.iter().rev() {
        if group_of[start] != usize::MAX {
            continue;
        }
        let id = result.len();
        group_of[start] = id;
        let mut group = Vec::new();
        let mut stack = vec![start];
        while let Some(v) = stack.pop() {
            group.push(v);
            for &w in &into[v] {
                if group_of[w] == usize::MAX {
                    group_of[w] = id;
                    stack.push(w);
                }
            }
        }
        result.push(group);
    }
    result
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct PinnedKeys {
    signing_key: String,
    agreement_key: String,
    #[serde(default)]
    parent: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
struct TrustFile {
    version: u32,
    account_id: String,
    device_id: String,
    pinned: BTreeMap<String, PinnedKeys>,
    #[serde(default)]
    revoked: BTreeMap<String, PinnedKeys>,
    #[serde(default)]
    removal_sequence: u64,
}

/// `device-trust.json`, holding public keys only.
#[derive(Clone, Debug)]
pub struct FileTrustStore {
    path: PathBuf,
}

impl FileTrustStore {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    pub fn in_config_dir(config_dir: &Path) -> Self {
        Self::new(config_dir.join("device-trust.json"))
    }

    /// The saved state for this account and device, or a fresh one that trusts only itself
    /// when there is none or it belongs to another sign-in.
    pub fn load_or_new(
        &self,
        account_id: &str,
        device_id: &str,
        me: DevicePublic,
    ) -> Result<TrustState, NodeError> {
        let fresh = TrustState::new(account_id, device_id, me)?;
        let Some(raw) = read_restricted_json_file(&self.path, "read device-trust.json")? else {
            return Ok(fresh);
        };
        let file: TrustFile = serde_json::from_str(&raw)?;
        if file.version != 1 || file.account_id != account_id || file.device_id != device_id {
            return Ok(fresh);
        }
        let parse = |k: &PinnedKeys| {
            public_of(&k.signing_key, &k.agreement_key)
                .ok_or_else(|| NodeError::InvalidInput("device-trust.json has a bad key".into()))
        };
        let mut state = fresh;
        for (id, k) in &file.pinned {
            uuid_bytes(id)?;
            let public = parse(k)?;
            if id == device_id && public != me {
                return Err(NodeError::InvalidInput(
                    "device-trust.json pins other keys for this device".into(),
                ));
            }
            state.pinned.insert(id.clone(), (public, k.parent.clone()));
        }
        for (id, k) in &file.revoked {
            uuid_bytes(id)?;
            state.revoked.insert(id.clone(), parse(k)?);
        }
        state.removal_sequence = file.removal_sequence.min(MAX_REMOVAL_SEQUENCE);
        Ok(state)
    }

    pub fn save(&self, state: &TrustState) -> Result<(), NodeError> {
        let keys = |p: &DevicePublic, parent: Option<String>| PinnedKeys {
            signing_key: b64(&p.signing),
            agreement_key: b64(&p.agreement),
            parent,
        };
        let file = TrustFile {
            version: 1,
            account_id: uuid::Uuid::from_bytes(state.account)
                .hyphenated()
                .to_string(),
            device_id: state.device_id.clone(),
            pinned: state
                .pinned
                .iter()
                .map(|(id, (p, parent))| (id.clone(), keys(p, parent.clone())))
                .collect(),
            revoked: state
                .revoked
                .iter()
                .map(|(id, p)| (id.clone(), keys(p, None)))
                .collect(),
            removal_sequence: state.removal_sequence,
        };
        let json = serde_json::to_vec_pretty(&file)?;
        write_restricted_json_file(&self.path, &json, "write device-trust.json")
    }

    pub fn clear(&self) -> Result<(), NodeError> {
        remove_restricted_json_file(&self.path, "remove device-trust.json")
    }
}
