//! Account Object Key (`AOK`) persistence (`aok.json` `0600`), Engine keychain distribution
//! (`compute.objects` zone), recipient trust/claim filtering, and key rotation.

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use compute_contracts::{ComputeAokHead, DeviceRole, SignedSubmitterClaim, UpdateAokHeadRequest};
use compute_crypto::{
    AccountObjectKey, COMPUTE_OBJECTS_ZONE, DeviceKeys, DevicePublic, open_zone_key_envelope,
    parse_uuid_bytes, seal_zone_key_envelope, sign_submitter_claim, sign_zone_key_rotation,
    verify_submitter_claim, verify_zone_key_rotation,
};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::approval::protocol::device_public;
use crate::approval::trust::FileTrustStore;
use crate::approval::wire::EngineDeviceList;
use crate::client::{
    EngineKeyEnvelope, EngineKeyRotation, EngineNewKeyEnvelope, HttpEngineClient, HubHttpClient,
    StoredDeviceIdentity, read_restricted_json_file, remove_restricted_json_file,
    write_restricted_json_file,
};
use crate::error::NodeError;

const AOK_FILE_NAME: &str = "aok.json";
const AOK_FILE_VERSION: u32 = 1;

type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Engine API dependency surface needed for AOK sync & distribution.
pub trait EngineKeychainClient: Send + Sync {
    fn list_device_list<'a>(
        &'a self,
        bearer_token: &'a str,
    ) -> BoxFuture<'a, Result<EngineDeviceList, NodeError>>;

    fn get_keychain_envelopes<'a>(
        &'a self,
        bearer_token: &'a str,
        zone: &'a str,
    ) -> BoxFuture<'a, Result<Vec<EngineKeyEnvelope>, NodeError>>;

    fn put_keychain_envelopes<'a>(
        &'a self,
        bearer_token: &'a str,
        envelopes: Vec<EngineNewKeyEnvelope>,
    ) -> BoxFuture<'a, Result<(), NodeError>>;
}

impl EngineKeychainClient for HttpEngineClient {
    fn list_device_list<'a>(
        &'a self,
        bearer_token: &'a str,
    ) -> BoxFuture<'a, Result<EngineDeviceList, NodeError>> {
        Box::pin(async move { HttpEngineClient::list_device_list(self, bearer_token).await })
    }

    fn get_keychain_envelopes<'a>(
        &'a self,
        bearer_token: &'a str,
        zone: &'a str,
    ) -> BoxFuture<'a, Result<Vec<EngineKeyEnvelope>, NodeError>> {
        Box::pin(
            async move { HttpEngineClient::get_keychain_envelopes(self, bearer_token, zone).await },
        )
    }

    fn put_keychain_envelopes<'a>(
        &'a self,
        bearer_token: &'a str,
        envelopes: Vec<EngineNewKeyEnvelope>,
    ) -> BoxFuture<'a, Result<(), NodeError>> {
        Box::pin(async move {
            HttpEngineClient::put_keychain_envelopes(self, bearer_token, envelopes).await
        })
    }
}

/// Hub API dependency surface needed for submitter claims and advisory `compute_aok_head`.
pub trait AokHubClient: Send + Sync {
    fn put_submitter_claim<'a>(
        &'a self,
        claim: &'a SignedSubmitterClaim,
    ) -> BoxFuture<'a, Result<(), NodeError>>;

    fn delete_submitter_claim<'a>(&'a self) -> BoxFuture<'a, Result<(), NodeError>>;

    fn list_submitter_claims<'a>(
        &'a self,
    ) -> BoxFuture<'a, Result<Vec<SignedSubmitterClaim>, NodeError>>;

    fn get_aok_head<'a>(&'a self) -> BoxFuture<'a, Result<Option<ComputeAokHead>, NodeError>>;

    fn put_aok_head<'a>(
        &'a self,
        req: &'a UpdateAokHeadRequest,
    ) -> BoxFuture<'a, Result<ComputeAokHead, NodeError>>;
}

impl AokHubClient for HubHttpClient {
    fn put_submitter_claim<'a>(
        &'a self,
        claim: &'a SignedSubmitterClaim,
    ) -> BoxFuture<'a, Result<(), NodeError>> {
        Box::pin(async move { HubHttpClient::put_submitter_claim(self, claim).await })
    }

    fn delete_submitter_claim<'a>(&'a self) -> BoxFuture<'a, Result<(), NodeError>> {
        Box::pin(async move { HubHttpClient::delete_submitter_claim(self).await })
    }

    fn list_submitter_claims<'a>(
        &'a self,
    ) -> BoxFuture<'a, Result<Vec<SignedSubmitterClaim>, NodeError>> {
        Box::pin(async move { HubHttpClient::list_submitter_claims(self).await })
    }

    fn get_aok_head<'a>(&'a self) -> BoxFuture<'a, Result<Option<ComputeAokHead>, NodeError>> {
        Box::pin(async move { HubHttpClient::get_aok_head(self).await })
    }

    fn put_aok_head<'a>(
        &'a self,
        req: &'a UpdateAokHeadRequest,
    ) -> BoxFuture<'a, Result<ComputeAokHead, NodeError>> {
        Box::pin(async move { HubHttpClient::put_aok_head(self, req).await })
    }
}

#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
struct StoredAokEntry {
    key_id_b64: String,
    secret_b64: String,
    #[serde(default)]
    #[zeroize(skip)]
    wrapped_for_devices: Vec<String>,
    #[serde(default)]
    #[zeroize(skip)]
    rotation: Option<EngineKeyRotation>,
}

#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
struct AokFile {
    #[zeroize(skip)]
    version: u32,
    #[zeroize(skip)]
    account_id: String,
    active: StoredAokEntry,
}

/// Loaded AOK plus the set of recipient device IDs already wrapped for this `key_id`.
#[derive(Clone)]
pub struct PersistedAok {
    pub aok: AccountObjectKey,
    pub wrapped_for_devices: Vec<String>,
    pub rotation: Option<EngineKeyRotation>,
}

impl fmt::Debug for PersistedAok {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PersistedAok")
            .field("aok", &self.aok)
            .field("wrapped_for_devices", &self.wrapped_for_devices)
            .field("has_rotation", &self.rotation.is_some())
            .finish()
    }
}

/// Restricted `0600` file store for `aok.json` inside `config_dir`.
#[derive(Clone, Debug)]
pub struct AokStore {
    path: PathBuf,
}

impl AokStore {
    pub fn for_config_dir(config_dir: &Path) -> Self {
        Self {
            path: config_dir.join(AOK_FILE_NAME),
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn load(&self, account_id: &str) -> Result<Option<PersistedAok>, NodeError> {
        let Some(raw) = read_restricted_json_file(&self.path, "read aok.json")? else {
            return Ok(None);
        };
        let raw = Zeroizing::new(raw);
        let parsed: AokFile = serde_json::from_str(&raw)?;
        if parsed.version != AOK_FILE_VERSION || parsed.account_id != account_id {
            return Ok(None);
        }
        let key_id: [u8; 16] = B64
            .decode(parsed.active.key_id_b64.trim())
            .map_err(|_| NodeError::InvalidInput("invalid aok.json key_id_b64".into()))?
            .try_into()
            .map_err(|_| NodeError::InvalidInput("aok.json key_id must be 16 bytes".into()))?;
        let secret_vec = Zeroizing::new(
            B64.decode(parsed.active.secret_b64.trim())
                .map_err(|_| NodeError::InvalidInput("invalid aok.json secret_b64".into()))?,
        );
        let secret: [u8; 32] = secret_vec
            .as_slice()
            .try_into()
            .map_err(|_| NodeError::InvalidInput("aok.json secret must be 32 bytes".into()))?;
        Ok(Some(PersistedAok {
            aok: AccountObjectKey::from_parts(key_id, secret),
            wrapped_for_devices: parsed.active.wrapped_for_devices.clone(),
            rotation: parsed.active.rotation.clone(),
        }))
    }

    pub fn save(
        &self,
        account_id: &str,
        aok: &AccountObjectKey,
        mut wrapped_for_devices: Vec<String>,
        rotation: Option<&EngineKeyRotation>,
    ) -> Result<(), NodeError> {
        wrapped_for_devices.sort();
        wrapped_for_devices.dedup();
        let secret_b64 = Zeroizing::new(B64.encode(aok.secret_bytes()));
        let file = AokFile {
            version: AOK_FILE_VERSION,
            account_id: account_id.to_owned(),
            active: StoredAokEntry {
                key_id_b64: aok.key_id_b64(),
                secret_b64: secret_b64.to_string(),
                wrapped_for_devices,
                rotation: rotation.cloned(),
            },
        };
        let json = Zeroizing::new(serde_json::to_vec_pretty(&file)?);
        write_restricted_json_file(&self.path, &json, "write aok.json")
    }

    pub fn delete(&self) -> Result<(), NodeError> {
        remove_restricted_json_file(&self.path, "remove aok.json")
    }
}

fn now_unix_secs() -> i64 {
    i64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs(),
    )
    .unwrap_or(0)
}

fn decode_key_id(b64: &str) -> Option<[u8; 16]> {
    B64.decode(b64.trim()).ok()?.try_into().ok()
}

fn decode_sig64(b64: &str) -> Option<[u8; 64]> {
    B64.decode(b64.trim()).ok()?.try_into().ok()
}

/// Verified trusted device public keys paired with eligible remote submitter recipients.
pub type EligibleAokRecipients = (HashMap<String, DevicePublic>, Vec<(String, DevicePublic)>);

/// Computes `(verified_device_publics, eligible_recipient_ids_excluding_self)` enforcing:
/// `trusted` + `app == "compute"` + `TrustState::verify` (`approval_signature` + not in `removals`)
/// + verified [`SignedSubmitterClaim`].
pub fn filter_eligible_aok_recipients(
    config_dir: &Path,
    account_id: &str,
    self_device_id: &str,
    self_keys: &DeviceKeys,
    device_list: &EngineDeviceList,
    claims: &[SignedSubmitterClaim],
) -> Result<EligibleAokRecipients, NodeError> {
    let trust_store = FileTrustStore::new(config_dir.join("device-trust.json"));
    let mut trust = trust_store.load_or_new(account_id, self_device_id, self_keys.public())?;
    let verified_ids: HashSet<String> = trust.verify(device_list).into_iter().collect();
    let _ = trust_store.save(&trust);

    let mut claim_by_device: HashMap<&str, &SignedSubmitterClaim> = HashMap::new();
    for claim in claims {
        claim_by_device.insert(claim.device_id.as_str(), claim);
    }

    let mut verified_pubs = HashMap::new();
    let mut eligible = Vec::new();
    verified_pubs.insert(self_device_id.to_owned(), self_keys.public());

    for dev in &device_list.devices {
        if !verified_ids.contains(&dev.id) || !dev.is_trusted() {
            continue;
        }
        let Some(dev_pub) = device_public(dev) else {
            continue;
        };
        verified_pubs.insert(dev.id.clone(), dev_pub);

        if dev.id == self_device_id {
            continue;
        }
        if dev.app.as_deref() != Some("compute") {
            continue;
        }
        let Some(claim) = claim_by_device.get(dev.id.as_str()) else {
            continue;
        };
        if verify_submitter_claim(claim, &dev_pub, account_id, &dev.id).is_ok() {
            eligible.push((dev.id.clone(), dev_pub));
        }
    }

    eligible.sort_by(|a, b| a.0.cmp(&b.0));
    Ok((verified_pubs, eligible))
}

struct CanonicalAokSelection {
    aok: AccountObjectKey,
    wrapped_for: Vec<String>,
    rotation: Option<EngineKeyRotation>,
    superseded: HashSet<[u8; 16]>,
}

fn select_canonical_aok(
    account_id: &str,
    account_uuid: &[u8; 16],
    my_keys: &DeviceKeys,
    verified_pubs: &HashMap<String, DevicePublic>,
    envelopes: &[EngineKeyEnvelope],
    hub_head: Option<&ComputeAokHead>,
    local: Option<&PersistedAok>,
) -> Option<CanonicalAokSelection> {
    let mut opened_keys: HashMap<[u8; 16], (AccountObjectKey, String)> = HashMap::new();
    let mut verified_rotations: HashMap<[u8; 16], EngineKeyRotation> = HashMap::new();
    let mut superseded: HashSet<[u8; 16]> = HashSet::new();

    for env in envelopes {
        if env.zone != COMPUTE_OBJECTS_ZONE {
            continue;
        }
        let Some(sender_pub) = verified_pubs.get(&env.sender_device_id) else {
            continue;
        };
        let Some(key_id) = decode_key_id(&env.key_id) else {
            continue;
        };
        if let Ok(env_bytes) = B64.decode(env.envelope.trim())
            && let Ok(aok) = open_zone_key_envelope(
                my_keys,
                sender_pub,
                account_uuid,
                COMPUTE_OBJECTS_ZONE,
                &key_id,
                &env_bytes,
            )
        {
            opened_keys
                .entry(key_id)
                .or_insert_with(|| (aok, env.created_at.clone()));
        }

        if let Some(rot) = &env.rotation
            && let Some(signer_pub) = verified_pubs.get(&rot.signer_device_id)
            && let (Some(prev_id), Some(sig)) = (
                decode_key_id(&rot.previous_key_id),
                decode_sig64(&rot.signature),
            )
            && verify_zone_key_rotation(
                signer_pub,
                account_uuid,
                COMPUTE_OBJECTS_ZONE,
                &key_id,
                &prev_id,
                &sig,
            )
            .is_ok()
        {
            superseded.insert(prev_id);
            verified_rotations
                .entry(key_id)
                .or_insert_with(|| rot.clone());
        }
    }

    let _ = account_id;
    struct AokCandidate {
        key_id: [u8; 16],
        aok: AccountObjectKey,
        created_at: String,
        wrapped_for: Vec<String>,
        rotation: Option<EngineKeyRotation>,
    }

    let mut candidates: Vec<AokCandidate> = opened_keys
        .into_iter()
        .filter(|(id, _)| !superseded.contains(id))
        .map(|(id, (aok, created_at))| {
            let matching_local = local.filter(|l| l.aok.key_id() == &id);
            let wrapped_for = matching_local
                .map(|l| l.wrapped_for_devices.clone())
                .unwrap_or_default();
            let rotation = verified_rotations
                .remove(&id)
                .or_else(|| matching_local.and_then(|l| l.rotation.clone()));
            AokCandidate {
                key_id: id,
                aok,
                created_at,
                wrapped_for,
                rotation,
            }
        })
        .collect();

    if let Some(local_aok) = local {
        let local_id = *local_aok.aok.key_id();
        if !superseded.contains(&local_id) && !candidates.iter().any(|c| c.key_id == local_id) {
            let rotation = verified_rotations
                .remove(&local_id)
                .or_else(|| local_aok.rotation.clone());
            candidates.push(AokCandidate {
                key_id: local_id,
                aok: local_aok.aok.clone(),
                created_at: String::new(),
                wrapped_for: local_aok.wrapped_for_devices.clone(),
                rotation,
            });
        }
    }

    if candidates.is_empty() {
        return None;
    }

    // Advisory `compute_aok_head` breaks ties ONLY among un-superseded keys; a valid Engine
    // `KeyRotation` chain always takes precedence.
    if let Some(head) = hub_head
        && let Some(head_id) = decode_key_id(&head.key_id_b64)
        && !superseded.contains(&head_id)
        && let Some(c) = candidates.iter().find(|c| c.key_id == head_id)
    {
        return Some(CanonicalAokSelection {
            aok: c.aok.clone(),
            wrapped_for: c.wrapped_for.clone(),
            rotation: c.rotation.clone(),
            superseded,
        });
    }

    candidates.sort_by(|a, b| {
        b.created_at
            .cmp(&a.created_at)
            .then_with(|| a.key_id.cmp(&b.key_id))
    });
    let chosen = candidates.remove(0);
    Some(CanonicalAokSelection {
        aok: chosen.aok,
        wrapped_for: chosen.wrapped_for,
        rotation: chosen.rotation,
        superseded,
    })
}

#[allow(clippy::too_many_arguments)]
async fn perform_aok_rotation(
    store: &AokStore,
    identity: &StoredDeviceIdentity,
    my_keys: &DeviceKeys,
    account_uuid: &[u8; 16],
    prev: Option<&AccountObjectKey>,
    expected_head_key_id: Option<&str>,
    eligible_recipients: &[(String, DevicePublic)],
    engine: &dyn EngineKeychainClient,
    hub: &dyn AokHubClient,
) -> Result<AccountObjectKey, NodeError> {
    let new_aok = AccountObjectKey::generate()?;
    let rotation = prev.map(|old_aok| {
        let sig = sign_zone_key_rotation(
            my_keys,
            account_uuid,
            COMPUTE_OBJECTS_ZONE,
            new_aok.key_id(),
            old_aok.key_id(),
        );
        EngineKeyRotation {
            previous_key_id: old_aok.key_id_b64(),
            signer_device_id: identity.device_id.clone(),
            signature: B64.encode(sig),
        }
    });

    let mut envelopes = Vec::with_capacity(eligible_recipients.len());
    let mut wrapped_for = Vec::with_capacity(eligible_recipients.len());
    for (dev_id, dev_pub) in eligible_recipients {
        let sealed = seal_zone_key_envelope(
            my_keys,
            dev_pub,
            account_uuid,
            COMPUTE_OBJECTS_ZONE,
            &new_aok,
        )?;
        envelopes.push(EngineNewKeyEnvelope {
            recipient_device_id: dev_id.clone(),
            zone: COMPUTE_OBJECTS_ZONE.to_owned(),
            key_id: new_aok.key_id_b64(),
            envelope: B64.encode(sealed),
            rotation: rotation.clone(),
        });
        wrapped_for.push(dev_id.clone());
    }

    if !envelopes.is_empty() {
        engine
            .put_keychain_envelopes(&identity.session_token, envelopes)
            .await?;
    }

    let head_req = UpdateAokHeadRequest {
        key_id_b64: new_aok.key_id_b64(),
        prev_key_id_b64: expected_head_key_id
            .map(str::to_owned)
            .or_else(|| prev.map(|p| p.key_id_b64())),
    };
    hub.put_aok_head(&head_req).await?;
    store.save(
        &identity.account_id,
        &new_aok,
        wrapped_for,
        rotation.as_ref(),
    )?;
    Ok(new_aok)
}

/// Ensures the calling submitter (`Client` or `Both`) has an active AOK in `aok.json`,
/// publishes its signed submitter claim, adopts any valid Engine keychain rotation/envelope,
/// auto-rotates when a previously wrapped device is revoked/removed, and wraps the active AOK
/// for any newly eligible trusted submitter peers.
///
/// Returns `Ok(None)` immediately when `role == DeviceRole::Node` (workers never hold AOK),
/// or when a concurrent bootstrap loses `compute_aok_head` `409` before the winner's envelope
/// is visible (caller falls back to v2 for that submission).
pub async fn sync_and_ensure_aok(
    config_dir: &Path,
    identity: &StoredDeviceIdentity,
    role: DeviceRole,
    engine: &dyn EngineKeychainClient,
    hub: &dyn AokHubClient,
) -> Result<Option<AccountObjectKey>, NodeError> {
    if role == DeviceRole::Node {
        return Ok(None);
    }

    let my_keys = identity.decode_keys()?;
    let account_uuid = parse_uuid_bytes(&identity.account_id)?;
    let store = AokStore::for_config_dir(config_dir);

    let claim = sign_submitter_claim(
        &my_keys,
        &identity.account_id,
        &identity.device_id,
        now_unix_secs(),
    );
    hub.put_submitter_claim(&claim).await?;

    let device_list = engine.list_device_list(&identity.session_token).await?;
    let mut envelopes = engine
        .get_keychain_envelopes(&identity.session_token, COMPUTE_OBJECTS_ZONE)
        .await?;
    let claims = hub.list_submitter_claims().await?;
    let hub_head = hub.get_aok_head().await?;

    let (verified_pubs, eligible_recipients) = filter_eligible_aok_recipients(
        config_dir,
        &identity.account_id,
        &identity.device_id,
        &my_keys,
        &device_list,
        &claims,
    )?;

    let local = store.load(&identity.account_id)?;
    let (active_aok, mut wrapped_for, active_rotation, superseded, mut effective_hub_head) =
        match select_canonical_aok(
            &identity.account_id,
            &account_uuid,
            &my_keys,
            &verified_pubs,
            &envelopes,
            hub_head.as_ref(),
            local.as_ref(),
        ) {
            Some(sel) => (
                sel.aok,
                sel.wrapped_for,
                sel.rotation,
                sel.superseded,
                hub_head,
            ),
            None => {
                let fresh = AccountObjectKey::generate()?;
                let init_req = UpdateAokHeadRequest {
                    key_id_b64: fresh.key_id_b64(),
                    prev_key_id_b64: None,
                };
                match hub.put_aok_head(&init_req).await {
                    Ok(created_head) => {
                        (fresh, Vec::new(), None, HashSet::new(), Some(created_head))
                    }
                    Err(NodeError::Server { status: 409, .. }) => {
                        envelopes = engine
                            .get_keychain_envelopes(&identity.session_token, COMPUTE_OBJECTS_ZONE)
                            .await?;
                        let refreshed_head = hub.get_aok_head().await?;
                        match select_canonical_aok(
                            &identity.account_id,
                            &account_uuid,
                            &my_keys,
                            &verified_pubs,
                            &envelopes,
                            refreshed_head.as_ref(),
                            None,
                        ) {
                            Some(winner) => (
                                winner.aok,
                                winner.wrapped_for,
                                winner.rotation,
                                winner.superseded,
                                refreshed_head,
                            ),
                            None => {
                                // Lost bootstrap race and winner envelope isn't visible yet: discard
                                // `fresh` without persisting or wrapping it; fall back to v2 once.
                                return Ok(None);
                            }
                        }
                    }
                    Err(err) => return Err(err),
                }
            }
        };

    let active_key_id_b64 = active_aok.key_id_b64();
    if effective_hub_head.is_none() {
        if let Ok(created) = hub
            .put_aok_head(&UpdateAokHeadRequest {
                key_id_b64: active_key_id_b64.clone(),
                prev_key_id_b64: None,
            })
            .await
        {
            effective_hub_head = Some(created);
        }
    } else if let Some(ref stale_head) = effective_hub_head
        && stale_head.key_id_b64 != active_key_id_b64
        && decode_key_id(&stale_head.key_id_b64).is_some_and(|id| superseded.contains(&id))
        && let Ok(healed) = hub
            .put_aok_head(&UpdateAokHeadRequest {
                key_id_b64: active_key_id_b64.clone(),
                prev_key_id_b64: Some(stale_head.key_id_b64.clone()),
            })
            .await
    {
        effective_hub_head = Some(healed);
    }

    // M1: Any device previously wrapped for this AOK that is no longer in `verified_pubs`
    // (revoked, removed, or untrusted) triggers immediate automatic rotation to a fresh AOK.
    if wrapped_for
        .iter()
        .any(|dev_id| !verified_pubs.contains_key(dev_id.as_str()))
    {
        let expected_head = effective_hub_head.as_ref().map(|h| h.key_id_b64.as_str());
        let rotated = perform_aok_rotation(
            &store,
            identity,
            &my_keys,
            &account_uuid,
            Some(&active_aok),
            expected_head,
            &eligible_recipients,
            engine,
            hub,
        )
        .await?;
        return Ok(Some(rotated));
    }

    let already_wrapped: HashSet<String> = wrapped_for.iter().cloned().collect();
    let mut new_envelopes = Vec::new();
    for (dev_id, dev_pub) in &eligible_recipients {
        if already_wrapped.contains(dev_id.as_str()) {
            continue;
        }
        let sealed = seal_zone_key_envelope(
            &my_keys,
            dev_pub,
            &account_uuid,
            COMPUTE_OBJECTS_ZONE,
            &active_aok,
        )?;
        new_envelopes.push(EngineNewKeyEnvelope {
            recipient_device_id: dev_id.clone(),
            zone: COMPUTE_OBJECTS_ZONE.to_owned(),
            key_id: active_key_id_b64.clone(),
            envelope: B64.encode(sealed),
            rotation: active_rotation.clone(),
        });
        wrapped_for.push(dev_id.clone());
    }

    // Skip POST /v1/keychain/envelopes when there are 0 new eligible recipients.
    if !new_envelopes.is_empty() {
        engine
            .put_keychain_envelopes(&identity.session_token, new_envelopes)
            .await?;
    }

    store.save(
        &identity.account_id,
        &active_aok,
        wrapped_for,
        active_rotation.as_ref(),
    )?;
    Ok(Some(active_aok))
}

/// Generates a fresh AOK, wraps it with a signed `orbyn/zone-key-rotation/v1` proof for all
/// eligible submitter peers, advances `compute_aok_head`, and persists `aok.json`.
pub async fn rotate_aok(
    config_dir: &Path,
    identity: &StoredDeviceIdentity,
    role: DeviceRole,
    engine: &dyn EngineKeychainClient,
    hub: &dyn AokHubClient,
) -> Result<AccountObjectKey, NodeError> {
    if role == DeviceRole::Node {
        return Err(NodeError::Auth(
            "node-role devices do not hold or rotate an Account Object Key".into(),
        ));
    }

    let prev = sync_and_ensure_aok(config_dir, identity, role, engine, hub).await?;
    let my_keys = identity.decode_keys()?;
    let account_uuid = parse_uuid_bytes(&identity.account_id)?;
    let store = AokStore::for_config_dir(config_dir);

    let device_list = engine.list_device_list(&identity.session_token).await?;
    let claims = hub.list_submitter_claims().await?;
    let hub_head = hub.get_aok_head().await?;
    let (_, eligible_recipients) = filter_eligible_aok_recipients(
        config_dir,
        &identity.account_id,
        &identity.device_id,
        &my_keys,
        &device_list,
        &claims,
    )?;

    perform_aok_rotation(
        &store,
        identity,
        &my_keys,
        &account_uuid,
        prev.as_ref(),
        hub_head.as_ref().map(|h| h.key_id_b64.as_str()),
        &eligible_recipients,
        engine,
        hub,
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    struct TempDir(PathBuf);
    impl TempDir {
        fn new() -> Result<Self, std::io::Error> {
            let p = std::env::temp_dir().join(format!("compute-aok-test-{}", uuid::Uuid::new_v4()));
            std::fs::create_dir_all(&p)?;
            Ok(Self(p))
        }
        fn path(&self) -> &Path {
            &self.0
        }
    }
    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    use crate::approval::protocol::{DEVICE_APPROVAL_V3_CONTEXT, Descriptor, Pairing, uuid_bytes};
    use crate::approval::wire::{DeviceRemoval, EngineDevice};

    struct MockEngine {
        device_list: Mutex<EngineDeviceList>,
        envelopes: Mutex<Vec<EngineKeyEnvelope>>,
        put_calls: Mutex<usize>,
    }

    impl EngineKeychainClient for MockEngine {
        fn list_device_list<'a>(
            &'a self,
            _bearer: &'a str,
        ) -> BoxFuture<'a, Result<EngineDeviceList, NodeError>> {
            Box::pin(async { Ok(self.device_list.lock().expect("lock").clone()) })
        }

        fn get_keychain_envelopes<'a>(
            &'a self,
            _bearer: &'a str,
            zone: &'a str,
        ) -> BoxFuture<'a, Result<Vec<EngineKeyEnvelope>, NodeError>> {
            Box::pin(async move {
                Ok(self
                    .envelopes
                    .lock()
                    .expect("lock")
                    .iter()
                    .filter(|e| e.zone == zone)
                    .cloned()
                    .collect())
            })
        }

        fn put_keychain_envelopes<'a>(
            &'a self,
            _bearer: &'a str,
            envelopes: Vec<EngineNewKeyEnvelope>,
        ) -> BoxFuture<'a, Result<(), NodeError>> {
            Box::pin(async move {
                *self.put_calls.lock().expect("lock") += 1;
                let mut guard = self.envelopes.lock().expect("lock");
                for e in envelopes {
                    guard.push(EngineKeyEnvelope {
                        sender_device_id: e
                            .rotation
                            .as_ref()
                            .map(|r| r.signer_device_id.clone())
                            .unwrap_or_default(),
                        zone: e.zone,
                        key_id: e.key_id,
                        envelope: e.envelope,
                        created_at: "2026-12-07T00:00:00Z".into(),
                        rotation: e.rotation,
                    });
                }
                Ok(())
            })
        }
    }

    struct MockHub {
        claims: Mutex<Vec<SignedSubmitterClaim>>,
        head: Mutex<Option<ComputeAokHead>>,
    }

    impl AokHubClient for MockHub {
        fn put_submitter_claim<'a>(
            &'a self,
            claim: &'a SignedSubmitterClaim,
        ) -> BoxFuture<'a, Result<(), NodeError>> {
            Box::pin(async move {
                let mut g = self.claims.lock().expect("lock");
                g.retain(|c| c.device_id != claim.device_id);
                g.push(claim.clone());
                Ok(())
            })
        }

        fn delete_submitter_claim<'a>(&'a self) -> BoxFuture<'a, Result<(), NodeError>> {
            Box::pin(async {
                self.claims.lock().expect("lock").clear();
                Ok(())
            })
        }

        fn list_submitter_claims<'a>(
            &'a self,
        ) -> BoxFuture<'a, Result<Vec<SignedSubmitterClaim>, NodeError>> {
            Box::pin(async { Ok(self.claims.lock().expect("lock").clone()) })
        }

        fn get_aok_head<'a>(&'a self) -> BoxFuture<'a, Result<Option<ComputeAokHead>, NodeError>> {
            Box::pin(async { Ok(self.head.lock().expect("lock").clone()) })
        }

        fn put_aok_head<'a>(
            &'a self,
            req: &'a UpdateAokHeadRequest,
        ) -> BoxFuture<'a, Result<ComputeAokHead, NodeError>> {
            Box::pin(async move {
                let mut g = self.head.lock().expect("lock");
                match (&*g, &req.prev_key_id_b64) {
                    (None, None) => {
                        let next = ComputeAokHead {
                            key_id_b64: req.key_id_b64.clone(),
                            prev_key_id_b64: None,
                            updated_at: "2026-12-07T00:00:00Z".into(),
                        };
                        *g = Some(next.clone());
                        Ok(next)
                    }
                    (Some(cur), Some(prev)) if &cur.key_id_b64 == prev => {
                        let next = ComputeAokHead {
                            key_id_b64: req.key_id_b64.clone(),
                            prev_key_id_b64: Some(prev.clone()),
                            updated_at: "2026-12-07T00:00:01Z".into(),
                        };
                        *g = Some(next.clone());
                        Ok(next)
                    }
                    _ => Err(NodeError::Server {
                        status: 409,
                        code: "conflict".into(),
                        message: "aok head mismatch".into(),
                    }),
                }
            })
        }
    }

    fn make_approved_device(
        account_id: &str,
        approver_id: &str,
        approver_keys: &DeviceKeys,
        dev_id: &str,
        dev_keys: &DeviceKeys,
        app: Option<&str>,
    ) -> EngineDevice {
        let approval_id = "00000000-0000-4000-8000-000000000099";
        let created_at = 1_700_000_000;
        let mut dev = EngineDevice {
            id: dev_id.to_owned(),
            name: "peer".to_owned(),
            platform: "linux".to_owned(),
            app: app.map(str::to_owned),
            state: "trusted".to_owned(),
            signing_key: B64.encode(dev_keys.public().signing),
            agreement_key: B64.encode(dev_keys.public().agreement),
            created_at: "2026-12-07T00:00:00Z".into(),
            approved_by: Some(approver_id.to_owned()),
            approval_signature: None,
            approval_id: Some(approval_id.to_owned()),
            approval_created_at: Some(created_at),
            approval_endorsement_hash: None,
            current: false,
        };
        let pairing = Pairing {
            account_id: uuid_bytes(account_id).expect("acct"),
            approval_id: uuid_bytes(approval_id).expect("appr"),
            created_at,
            approver_id: uuid_bytes(approver_id).expect("approver"),
            approver: approver_keys.public(),
            device_id: uuid_bytes(dev_id).expect("dev"),
            device: dev_keys.public(),
            descriptor: Descriptor::of(&dev),
        };
        let endorsement_hash = [7u8; 32];
        let msg = pairing.message_v3(&endorsement_hash).expect("v3 msg");
        dev.approval_endorsement_hash = Some(B64.encode(endorsement_hash));
        dev.approval_signature =
            Some(B64.encode(approver_keys.sign(DEVICE_APPROVAL_V3_CONTEXT, &msg)));
        dev
    }

    fn identity_for(account_id: &str, device_id: &str, keys: &DeviceKeys) -> StoredDeviceIdentity {
        StoredDeviceIdentity {
            account_id: account_id.into(),
            device_id: device_id.into(),
            email: "u@example.com".into(),
            device_name: "dev".into(),
            engine_url: "https://api.orbyn.dev".into(),
            hub_url: "https://hub.orbyn.dev".into(),
            session_token: "tok".into(),
            device_keys_b64: B64.encode(keys.to_bytes().as_slice()),
        }
    }

    #[tokio::test]
    async fn role_node_never_loads_or_writes_aok_and_single_device_skips_engine_post() {
        let tmp = TempDir::new().expect("tmp");
        let acct = "550e8400-e29b-41d4-a716-446655440000";
        let dev_id = "550e8400-e29b-41d4-a716-446655440001";
        let keys = DeviceKeys::generate().expect("keys");
        let id = identity_for(acct, dev_id, &keys);

        let engine = MockEngine {
            device_list: Mutex::new(EngineDeviceList {
                devices: vec![EngineDevice {
                    id: dev_id.into(),
                    name: "self".into(),
                    platform: "macos".into(),
                    app: Some("compute".into()),
                    state: "trusted".into(),
                    signing_key: B64.encode(keys.public().signing),
                    agreement_key: B64.encode(keys.public().agreement),
                    created_at: String::new(),
                    approved_by: None,
                    approval_signature: None,
                    approval_id: None,
                    approval_created_at: None,
                    approval_endorsement_hash: None,
                    current: true,
                }],
                removals: Vec::new(),
            }),
            envelopes: Mutex::new(Vec::new()),
            put_calls: Mutex::new(0),
        };
        let hub = MockHub {
            claims: Mutex::new(Vec::new()),
            head: Mutex::new(None),
        };

        // role == Node returns None without creating aok.json or calling Engine.
        assert_eq!(
            sync_and_ensure_aok(tmp.path(), &id, DeviceRole::Node, &engine, &hub)
                .await
                .expect("node sync"),
            None
        );
        assert!(!AokStore::for_config_dir(tmp.path()).path().exists());

        // Single-device Both creates local aok.json & skips POST /v1/keychain/envelopes (0 recipients).
        let aok = sync_and_ensure_aok(tmp.path(), &id, DeviceRole::Both, &engine, &hub)
            .await
            .expect("both sync")
            .expect("some aok");
        assert_eq!(*engine.put_calls.lock().expect("lock"), 0);
        assert_eq!(
            AokStore::for_config_dir(tmp.path())
                .load(acct)
                .expect("load")
                .expect("present")
                .aok,
            aok
        );
    }

    #[tokio::test]
    async fn recipient_filtering_and_rotation_chain_beats_stale_hub_head() {
        let tmp = TempDir::new().expect("tmp");
        let acct = "550e8400-e29b-41d4-a716-446655440000";
        let dev_a_id = "550e8400-e29b-41d4-a716-446655440001";
        let dev_b_id = "550e8400-e29b-41d4-a716-446655440002";
        let dev_c_drive_id = "550e8400-e29b-41d4-a716-446655440003";
        let dev_d_unapproved_id = "550e8400-e29b-41d4-a716-446655440004";
        let dev_e_removed_id = "550e8400-e29b-41d4-a716-446655440005";

        let keys_a = DeviceKeys::generate().expect("a");
        let keys_b = DeviceKeys::generate().expect("b");
        let keys_c = DeviceKeys::generate().expect("c");
        let keys_d = DeviceKeys::generate().expect("d");
        let keys_e = DeviceKeys::generate().expect("e");

        let dev_a = EngineDevice {
            id: dev_a_id.into(),
            name: "a".into(),
            platform: "linux".into(),
            app: Some("compute".into()),
            state: "trusted".into(),
            signing_key: B64.encode(keys_a.public().signing),
            agreement_key: B64.encode(keys_a.public().agreement),
            created_at: String::new(),
            approved_by: None,
            approval_signature: None,
            approval_id: None,
            approval_created_at: None,
            approval_endorsement_hash: None,
            current: true,
        };
        let dev_b =
            make_approved_device(acct, dev_a_id, &keys_a, dev_b_id, &keys_b, Some("compute"));
        let dev_c = make_approved_device(
            acct,
            dev_a_id,
            &keys_a,
            dev_c_drive_id,
            &keys_c,
            Some("drive"),
        );
        let mut dev_d = make_approved_device(
            acct,
            dev_a_id,
            &keys_a,
            dev_d_unapproved_id,
            &keys_d,
            Some("compute"),
        );
        dev_d.approval_signature = Some(B64.encode([0u8; 64])); // forged signature
        let dev_e = make_approved_device(
            acct,
            dev_a_id,
            &keys_a,
            dev_e_removed_id,
            &keys_e,
            Some("compute"),
        );

        let acct_bytes = parse_uuid_bytes(acct).expect("uuid");
        let e_bytes = parse_uuid_bytes(dev_e_removed_id).expect("e");
        let removal_msg =
            crate::approval::protocol::removal_message(&acct_bytes, &e_bytes, &keys_e.public(), 1);
        let removal = DeviceRemoval {
            device_id: dev_e_removed_id.into(),
            signing_key: B64.encode(keys_e.public().signing),
            agreement_key: B64.encode(keys_e.public().agreement),
            removed_by: dev_a_id.into(),
            sequence: 1,
            signature: B64.encode(keys_a.sign(
                crate::approval::protocol::DEVICE_REMOVAL_CONTEXT,
                &removal_msg,
            )),
        };

        let engine = MockEngine {
            device_list: Mutex::new(EngineDeviceList {
                devices: vec![dev_a, dev_b, dev_c, dev_d, dev_e],
                removals: vec![removal],
            }),
            envelopes: Mutex::new(Vec::new()),
            put_calls: Mutex::new(0),
        };
        let claims = vec![
            sign_submitter_claim(&keys_b, acct, dev_b_id, 100),
            sign_submitter_claim(&keys_c, acct, dev_c_drive_id, 100),
            sign_submitter_claim(&keys_d, acct, dev_d_unapproved_id, 100),
            sign_submitter_claim(&keys_e, acct, dev_e_removed_id, 100),
        ];
        let hub = MockHub {
            claims: Mutex::new(claims),
            head: Mutex::new(None),
        };

        let id_a = identity_for(acct, dev_a_id, &keys_a);
        let aok1 = sync_and_ensure_aok(tmp.path(), &id_a, DeviceRole::Client, &engine, &hub)
            .await
            .expect("sync a")
            .expect("aok1");

        // ONLY dev_b (trusted + app=compute + verified approval_signature + not removed + valid claim)
        // must have received the wrapped AOK!
        let envs = engine.envelopes.lock().expect("lock").clone();
        assert_eq!(envs.len(), 1);
        assert_eq!(envs[0].key_id, aok1.key_id_b64());

        // Rotate on A -> creates aok2 with signed KeyRotation pointing previous=aok1.
        let aok2 = rotate_aok(tmp.path(), &id_a, DeviceRole::Client, &engine, &hub)
            .await
            .expect("rotate");
        assert_ne!(aok1, aok2);

        // Even if hub's advisory compute_aok_head is rolled back to point at stale aok1,
        // Device B's signed KeyRotation chain on Engine ALWAYS wins over compute_aok_head AND
        // CAS-heals compute_aok_head forward to aok2!
        *hub.head.lock().expect("lock") = Some(ComputeAokHead {
            key_id_b64: aok1.key_id_b64(),
            prev_key_id_b64: None,
            updated_at: "2026-12-07T00:00:00Z".into(),
        });
        let tmp_b = TempDir::new().expect("tmp_b");
        let id_b = identity_for(acct, dev_b_id, &keys_b);
        let mut trust_b = crate::approval::trust::TrustState::new(acct, dev_b_id, keys_b.public())
            .expect("trust b");
        trust_b
            .pin_approval(dev_a_id, keys_a.public(), Vec::new())
            .expect("pin approver A on B");
        FileTrustStore::new(tmp_b.path().join("device-trust.json"))
            .save(&trust_b)
            .expect("save trust b");

        // Set sender_device_id on mock envelopes so B accepts them from trusted A.
        for e in engine.envelopes.lock().expect("lock").iter_mut() {
            e.sender_device_id = dev_a_id.into();
        }
        let b_selected =
            sync_and_ensure_aok(tmp_b.path(), &id_b, DeviceRole::Client, &engine, &hub)
                .await
                .expect("sync b")
                .expect("b_selected");
        assert_eq!(b_selected, aok2);
        assert_eq!(
            hub.head
                .lock()
                .expect("lock")
                .as_ref()
                .map(|h| h.key_id_b64.as_str()),
            Some(aok2.key_id_b64().as_str()),
            "M5: stale compute_aok_head should be CAS-healed forward to aok2"
        );
        // N2: Persisted rotation on B is retained in aok.json and forwarded when C joins.
        let b_persisted = AokStore::for_config_dir(tmp_b.path())
            .load(acct)
            .expect("load b")
            .expect("persisted b");
        assert!(b_persisted.rotation.is_some());
    }

    #[tokio::test]
    async fn revocation_triggers_auto_rotation_and_bootstrap_409_loser_returns_none() {
        let acct = "550e8400-e29b-41d4-a716-446655440000";
        let dev_a_id = "550e8400-e29b-41d4-a716-446655440001";
        let dev_b_id = "550e8400-e29b-41d4-a716-446655440002";
        let dev_c_id = "550e8400-e29b-41d4-a716-446655440003";

        let keys_a = DeviceKeys::generate().expect("a");
        let keys_b = DeviceKeys::generate().expect("b");
        let keys_c = DeviceKeys::generate().expect("c");

        let dev_a = EngineDevice {
            id: dev_a_id.into(),
            name: "a".into(),
            platform: "linux".into(),
            app: Some("compute".into()),
            state: "trusted".into(),
            signing_key: B64.encode(keys_a.public().signing),
            agreement_key: B64.encode(keys_a.public().agreement),
            created_at: String::new(),
            approved_by: None,
            approval_signature: None,
            approval_id: None,
            approval_created_at: None,
            approval_endorsement_hash: None,
            current: true,
        };
        let dev_b =
            make_approved_device(acct, dev_a_id, &keys_a, dev_b_id, &keys_b, Some("compute"));
        let dev_c =
            make_approved_device(acct, dev_a_id, &keys_a, dev_c_id, &keys_c, Some("compute"));

        // M5a: Another peer already initialized compute_aok_head, but its envelope isn't visible
        // yet -> loser gets 409 and returns Ok(None) without persisting aok.json or posting envelopes.
        let loser_tmp = TempDir::new().expect("loser tmp");
        let id_loser = identity_for(acct, dev_a_id, &keys_a);
        let winner_key = AccountObjectKey::generate().expect("winner");
        let loser_engine = MockEngine {
            device_list: Mutex::new(EngineDeviceList {
                devices: vec![dev_a.clone(), dev_b.clone()],
                removals: Vec::new(),
            }),
            envelopes: Mutex::new(Vec::new()),
            put_calls: Mutex::new(0),
        };
        let loser_hub = MockHub {
            claims: Mutex::new(vec![sign_submitter_claim(&keys_b, acct, dev_b_id, 100)]),
            head: Mutex::new(Some(ComputeAokHead {
                key_id_b64: winner_key.key_id_b64(),
                prev_key_id_b64: None,
                updated_at: "2026-12-07T00:00:00Z".into(),
            })),
        };
        let loser_res = sync_and_ensure_aok(
            loser_tmp.path(),
            &id_loser,
            DeviceRole::Client,
            &loser_engine,
            &loser_hub,
        )
        .await
        .expect("409 loser returns Ok(None)");
        assert_eq!(loser_res, None);
        assert!(!AokStore::for_config_dir(loser_tmp.path()).path().exists());
        assert_eq!(*loser_engine.put_calls.lock().expect("lock"), 0);

        // M1: Device A wraps aok1 for B & C; when B is later removed/revoked, A automatically
        // rotates to aok2, wraps aok2 ONLY for C with rotation proof, and updates compute_aok_head.
        let tmp_a = TempDir::new().expect("tmp_a");
        let engine = MockEngine {
            device_list: Mutex::new(EngineDeviceList {
                devices: vec![dev_a.clone(), dev_b.clone(), dev_c.clone()],
                removals: Vec::new(),
            }),
            envelopes: Mutex::new(Vec::new()),
            put_calls: Mutex::new(0),
        };
        let hub = MockHub {
            claims: Mutex::new(vec![
                sign_submitter_claim(&keys_b, acct, dev_b_id, 100),
                sign_submitter_claim(&keys_c, acct, dev_c_id, 100),
            ]),
            head: Mutex::new(None),
        };

        let aok1 = sync_and_ensure_aok(tmp_a.path(), &id_loser, DeviceRole::Client, &engine, &hub)
            .await
            .expect("initial sync")
            .expect("aok1");
        let persisted1 = AokStore::for_config_dir(tmp_a.path())
            .load(acct)
            .expect("load 1")
            .expect("present 1");
        assert_eq!(
            persisted1.wrapped_for_devices,
            vec![dev_b_id.to_owned(), dev_c_id.to_owned()]
        );

        // Revoke device B via signed DeviceRemoval.
        let acct_bytes = parse_uuid_bytes(acct).expect("uuid");
        let b_bytes = parse_uuid_bytes(dev_b_id).expect("b");
        let removal_msg =
            crate::approval::protocol::removal_message(&acct_bytes, &b_bytes, &keys_b.public(), 1);
        let removal = DeviceRemoval {
            device_id: dev_b_id.into(),
            signing_key: B64.encode(keys_b.public().signing),
            agreement_key: B64.encode(keys_b.public().agreement),
            removed_by: dev_a_id.into(),
            sequence: 1,
            signature: B64.encode(keys_a.sign(
                crate::approval::protocol::DEVICE_REMOVAL_CONTEXT,
                &removal_msg,
            )),
        };
        {
            let mut dl = engine.device_list.lock().expect("lock");
            dl.removals.push(removal);
        }
        engine.envelopes.lock().expect("lock").clear();

        let aok2 = sync_and_ensure_aok(tmp_a.path(), &id_loser, DeviceRole::Client, &engine, &hub)
            .await
            .expect("revocation auto-rotate")
            .expect("aok2");
        assert_ne!(aok1, aok2);
        let persisted2 = AokStore::for_config_dir(tmp_a.path())
            .load(acct)
            .expect("load 2")
            .expect("present 2");
        assert_eq!(persisted2.aok, aok2);
        assert_eq!(persisted2.wrapped_for_devices, vec![dev_c_id.to_owned()]);
        assert_eq!(
            persisted2
                .rotation
                .as_ref()
                .map(|r| r.previous_key_id.as_str()),
            Some(aok1.key_id_b64().as_str())
        );
        assert_eq!(
            hub.head
                .lock()
                .expect("lock")
                .as_ref()
                .map(|h| h.key_id_b64.as_str()),
            Some(aok2.key_id_b64().as_str())
        );
        let post_envs = engine.envelopes.lock().expect("lock").clone();
        assert_eq!(post_envs.len(), 1, "only C should receive rotated aok2");
        assert_eq!(post_envs[0].key_id, aok2.key_id_b64());
        assert!(post_envs[0].rotation.is_some());

        // N2: When a new device D joins later and A wraps aok2 for D, the persisted rotation proof is forwarded!
        let dev_d_id = "550e8400-e29b-41d4-a716-446655440004";
        let keys_d = DeviceKeys::generate().expect("d");
        let dev_d =
            make_approved_device(acct, dev_a_id, &keys_a, dev_d_id, &keys_d, Some("compute"));
        engine.device_list.lock().expect("lock").devices.push(dev_d);
        hub.claims
            .lock()
            .expect("lock")
            .push(sign_submitter_claim(&keys_d, acct, dev_d_id, 101));
        engine.envelopes.lock().expect("lock").clear();

        let aok2_again =
            sync_and_ensure_aok(tmp_a.path(), &id_loser, DeviceRole::Client, &engine, &hub)
                .await
                .expect("wrap for d")
                .expect("aok2_again");
        assert_eq!(aok2_again, aok2);
        let d_envs = engine.envelopes.lock().expect("lock").clone();
        assert_eq!(d_envs.len(), 1);
        assert_eq!(d_envs[0].key_id, aok2.key_id_b64());
        assert_eq!(
            d_envs[0]
                .rotation
                .as_ref()
                .map(|r| r.previous_key_id.as_str()),
            Some(aok1.key_id_b64().as_str()),
            "N2: persisted rotation proof must be forwarded when wrapping for newly joined peer"
        );
    }
}
