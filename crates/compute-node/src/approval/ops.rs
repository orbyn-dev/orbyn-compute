//! Device approval operations over a config directory, shared by the CLI and the desktop app.
//!
//! The new device keeps its joined approval in `approval-join.json`; an approver keeps its
//! [`ApproverSession`] in memory for one run (CLI) or one app session (desktop).

use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use compute_crypto::DeviceKeys;
use reqwest::Method;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use super::protocol::{ApproverSession, Descriptor, JoinedApproval, uuid_bytes};
use super::trust::{FileTrustStore, TrustState};
use super::wire::{
    ApprovalCode, ApprovalCreated, ApprovalNonce, CurrentDevice, EngineDevice, EngineDeviceList,
    PendingApproval,
};
use crate::client::{
    FileKeyStore, HttpEngineClient, KeyStore, StoredDeviceIdentity, read_restricted_json_file,
    remove_restricted_json_file, write_restricted_json_file,
};
use crate::client_ops::run_blocking_io;
use crate::error::NodeError;
use crate::platform::current_os;

const JOIN_FILE: &str = "approval-join.json";

fn now_secs() -> i64 {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    i64::try_from(secs).unwrap_or(i64::MAX)
}

/// One account device as `orbyn-compute devices list` and Settings show it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountDeviceView {
    pub id: String,
    pub name: String,
    pub platform: String,
    pub app: Option<String>,
    /// The server's word: `trusted` or `pending`.
    pub state: String,
    /// This device checked the approval chain itself (always false for pending devices).
    pub verified: bool,
    /// This device may start an approval of it: not yet trusted by this device's own view and
    /// never revoked.
    pub can_approve: bool,
    pub current: bool,
    pub created_at: String,
}

/// `GET /v1/devices` as this device sees it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountDevicesView {
    /// Whether the server lists this device as trusted (only trusted devices can approve).
    pub this_device_trusted: bool,
    pub devices: Vec<AccountDeviceView>,
}

/// Where the new device is in its approval.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DevicePhase {
    /// The server lists this device as trusted.
    Trusted,
    /// No trusted device has started an approval yet.
    NoRequest,
    /// Joined; waiting for the trusted device to show its code.
    Waiting,
    /// Both screens show the code; waiting for the trusted device to confirm.
    Compare,
    /// The trusted device confirmed; confirm here to finish.
    Confirm,
}

/// `orbyn-compute devices status` and the Settings banner. `Debug` hides the digits.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceStatusView {
    pub device_id: String,
    pub device_name: String,
    pub state: String,
    pub phase: DevicePhase,
    pub sas: Option<String>,
    pub approver_id: Option<String>,
    pub expires_at: Option<String>,
}

impl std::fmt::Debug for DeviceStatusView {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DeviceStatusView")
            .field("device_id", &self.device_id)
            .field("state", &self.state)
            .field("phase", &self.phase)
            .field("sas", &self.sas.as_ref().map(|_| "[redacted]"))
            .finish_non_exhaustive()
    }
}

/// Where an approval this device started is. `Debug` hides the digits.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApproverView {
    pub device_id: String,
    pub device_name: String,
    pub approval_id: String,
    /// `waiting` until the new device joins, then `compare`.
    pub phase: String,
    pub sas: Option<String>,
    pub fingerprint: Option<String>,
    pub expires_at: Option<String>,
}

impl std::fmt::Debug for ApproverView {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ApproverView")
            .field("device_id", &self.device_id)
            .field("approval_id", &self.approval_id)
            .field("phase", &self.phase)
            .finish_non_exhaustive()
    }
}

/// The signed-in device, its keys, the engine and its own trust view.
struct Session {
    config_dir: PathBuf,
    identity: StoredDeviceIdentity,
    keys: DeviceKeys,
    engine: HttpEngineClient,
    trust: TrustState,
}

impl Session {
    async fn load(config_dir: &Path) -> Result<Self, NodeError> {
        let dir = config_dir.to_path_buf();
        let (identity, trust) = run_blocking_io("load device identity", move || {
            let identity = FileKeyStore::new(dir.join("identity.json"))
                .load()?
                .ok_or(NodeError::NotSignedIn)?;
            let me = identity.decode_keys()?.public();
            let trust = FileTrustStore::in_config_dir(&dir).load_or_new(
                &identity.account_id,
                &identity.device_id,
                me,
            )?;
            Ok((identity, trust))
        })
        .await?;
        let keys = identity.decode_keys()?;
        let engine = HttpEngineClient::new(&identity.engine_url)?;
        Ok(Self {
            config_dir: config_dir.to_path_buf(),
            identity,
            keys,
            engine,
            trust,
        })
    }

    async fn send<T: DeserializeOwned>(
        &self,
        method: Method,
        path: &str,
        body: Option<Vec<u8>>,
    ) -> Result<T, NodeError> {
        let bytes = self
            .engine
            .authed_request(method, path, &self.identity.session_token, body)
            .await?;
        Ok(serde_json::from_slice(&bytes)?)
    }

    async fn send_empty(
        &self,
        method: Method,
        path: &str,
        body: Option<Vec<u8>>,
    ) -> Result<(), NodeError> {
        self.engine
            .authed_request(method, path, &self.identity.session_token, body)
            .await?;
        Ok(())
    }

    async fn devices(&self) -> Result<EngineDeviceList, NodeError> {
        self.send(Method::GET, "/v1/devices", None).await
    }

    async fn current(&self) -> Result<CurrentDevice, NodeError> {
        self.send(Method::GET, "/v1/devices/current", None).await
    }

    async fn approval(&self, id: &str) -> Result<PendingApproval, NodeError> {
        self.send(Method::GET, &approval_path(id, None)?, None)
            .await
    }

    /// Best effort: a cancel that fails changes nothing, and the approval ends in ten minutes.
    async fn cancel_quietly(&self, id: &str) {
        if let Ok(path) = approval_path(id, Some("cancel")) {
            let _ = self.send_empty(Method::POST, &path, None).await;
        }
    }

    /// Verifies the server's list against this device's own trust and saves what it learned.
    async fn verified_devices(&mut self) -> Result<(EngineDeviceList, Vec<String>), NodeError> {
        let list = self.devices().await?;
        let trusted = self.trust.verify(&list);
        self.save_trust().await?;
        Ok((list, trusted))
    }

    async fn save_trust(&self) -> Result<(), NodeError> {
        let store = FileTrustStore::in_config_dir(&self.config_dir);
        let state = self.trust.clone();
        run_blocking_io("save device trust", move || store.save(&state)).await
    }

    fn descriptor(&self) -> Descriptor {
        Descriptor::new(&self.identity.device_name, current_os(), "compute")
    }
}

/// The path of an approval or one of its steps; the id must be a UUID.
fn approval_path(id: &str, step: Option<&str>) -> Result<String, NodeError> {
    uuid_bytes(id)?;
    Ok(match step {
        Some(step) => format!("/v1/devices/approvals/{id}/{step}"),
        None => format!("/v1/devices/approvals/{id}"),
    })
}

fn device_path(id: &str) -> Result<String, NodeError> {
    uuid_bytes(id)?;
    Ok(format!("/v1/devices/{id}"))
}

fn view_of(list: &EngineDeviceList, trusted: &[String], trust: &TrustState) -> AccountDevicesView {
    AccountDevicesView {
        this_device_trusted: list
            .devices
            .iter()
            .any(|d| d.id == trust.device_id() && d.is_trusted()),
        devices: list
            .devices
            .iter()
            .map(|d| AccountDeviceView {
                id: d.id.clone(),
                name: d.name.clone(),
                platform: d.platform.clone(),
                app: d.app.clone(),
                state: d.state.clone(),
                verified: trusted.contains(&d.id),
                can_approve: trust.may_approve(&d.id),
                current: d.id == trust.device_id(),
                created_at: d.created_at.clone(),
            })
            .collect(),
    }
}

/// Lists the account's devices, checked against this device's own trust view. The engine lists
/// devices only to trusted devices, so a pending device sees just itself.
pub async fn list_account_devices(config_dir: &Path) -> Result<AccountDevicesView, NodeError> {
    let mut session = Session::load(config_dir).await?;
    match session.verified_devices().await {
        Ok((list, trusted)) => Ok(view_of(&list, &trusted, &session.trust)),
        Err(NodeError::Server { status: 403, .. }) => {
            let mut me = session.current().await?.device;
            me.current = true;
            let list = EngineDeviceList {
                devices: vec![me],
                removals: Vec::new(),
            };
            Ok(view_of(&list, &[], &session.trust))
        }
        Err(other) => Err(other),
    }
}

/// The server's state for this device (`trusted` or `pending`), without joining anything.
pub async fn current_device_state(config_dir: &Path) -> Result<String, NodeError> {
    let session = Session::load(config_dir).await?;
    Ok(session.current().await?.device.state)
}

fn join_path(config_dir: &Path) -> PathBuf {
    config_dir.join(JOIN_FILE)
}

async fn load_joined(config_dir: &Path) -> Result<Option<JoinedApproval>, NodeError> {
    let path = join_path(config_dir);
    run_blocking_io(
        "read approval-join.json",
        move || match read_restricted_json_file(&path, "read approval-join.json")? {
            Some(raw) => Ok(serde_json::from_str(&raw).ok()),
            None => Ok(None),
        },
    )
    .await
}

async fn save_joined(config_dir: &Path, joined: &JoinedApproval) -> Result<(), NodeError> {
    let path = join_path(config_dir);
    let json = zeroize::Zeroizing::new(serde_json::to_vec(joined)?);
    run_blocking_io("write approval-join.json", move || {
        write_restricted_json_file(&path, &json, "write approval-join.json")
    })
    .await
}

async fn clear_joined(config_dir: &Path) -> Result<(), NodeError> {
    let path = join_path(config_dir);
    run_blocking_io("remove approval-join.json", move || {
        remove_restricted_json_file(&path, "remove approval-join.json")
    })
    .await
}

/// Removes this device's approval state files (`device-trust.json`, `approval-join.json`).
pub fn clear_approval_state(config_dir: &Path) -> Result<(), NodeError> {
    FileTrustStore::in_config_dir(config_dir).clear()?;
    remove_restricted_json_file(&join_path(config_dir), "remove approval-join.json")
}

/// The new device's state and the joined approval, if any, after joining a fresh one.
async fn advance(
    session: &Session,
) -> Result<(DeviceStatusView, Option<(JoinedApproval, PendingApproval)>), NodeError> {
    let current = session.current().await?;
    let mut status = DeviceStatusView {
        device_id: session.identity.device_id.clone(),
        device_name: session.identity.device_name.clone(),
        state: current.device.state.clone(),
        phase: DevicePhase::NoRequest,
        sas: None,
        approver_id: None,
        expires_at: None,
    };
    let Some(view) = current.approval else {
        clear_joined(&session.config_dir).await?;
        if current.device.is_trusted() {
            status.phase = DevicePhase::Trusted;
        }
        return Ok((status, None));
    };
    status.approver_id = Some(view.approver_id.clone());
    status.expires_at = Some(view.expires_at.clone());
    let joined = match load_joined(&session.config_dir).await? {
        Some(joined) if joined.approval_id == view.id && joined.device_id == status.device_id => {
            joined
        }
        _ if view.device_nonce.is_none() => {
            let me = session.keys.public();
            let (joined, nonce) = JoinedApproval::join(
                &session.trust,
                &me,
                &view,
                now_secs(),
                Some(session.descriptor()),
            )?;
            save_joined(&session.config_dir, &joined).await?;
            session
                .send_empty(
                    Method::POST,
                    &approval_path(&view.id, Some("nonce"))?,
                    Some(serde_json::to_vec(&nonce)?),
                )
                .await?;
            status.phase = DevicePhase::Waiting;
            return Ok((status, None));
        }
        _ => {
            // Joined from elsewhere, or this device lost its state: this approval can't finish.
            session.cancel_quietly(&view.id).await;
            clear_joined(&session.config_dir).await?;
            status.approver_id = None;
            status.expires_at = None;
            return Ok((status, None));
        }
    };
    if view.approver_nonce.is_none() {
        status.phase = DevicePhase::Waiting;
        return Ok((status, Some((joined, view))));
    }
    match joined.sas(&view) {
        Ok(sas) => status.sas = Some(sas),
        Err(error) => {
            session.cancel_quietly(&view.id).await;
            clear_joined(&session.config_dir).await?;
            return Err(error);
        }
    }
    status.phase = if view.signature.is_some() {
        DevicePhase::Confirm
    } else {
        DevicePhase::Compare
    };
    Ok((status, Some((joined, view))))
}

/// On the new device: reports whether it is trusted or pending, joins an approval a trusted
/// device started and shows the digits once both nonces are in.
pub async fn device_approval_status(config_dir: &Path) -> Result<DeviceStatusView, NodeError> {
    let session = Session::load(config_dir).await?;
    Ok(advance(&session).await?.0)
}

/// On the new device, after the person confirmed the digits match (or typed the trusted
/// device's digits as `typed`): verifies the approver's signature and endorsement, pins them and
/// sends the digits. Any failure cancels the approval and trusts nothing new.
pub async fn accept_device_approval(
    config_dir: &Path,
    typed: Option<&str>,
) -> Result<DeviceStatusView, NodeError> {
    let mut session = Session::load(config_dir).await?;
    let (mut status, joined) = advance(&session).await?;
    let (DevicePhase::Confirm, Some((joined, view))) = (status.phase, joined) else {
        return Err(NodeError::InvalidInput(
            "the trusted device has not confirmed yet; check again".into(),
        ));
    };
    let mut trust = session.trust.clone();
    let code = match joined.finish(&mut trust, &view, typed, now_secs()) {
        Ok(code) => code,
        Err(error) => {
            session.cancel_quietly(&view.id).await;
            clear_joined(config_dir).await?;
            return Err(error);
        }
    };
    let device: EngineDevice = session
        .send(
            Method::POST,
            &approval_path(&view.id, Some("code"))?,
            Some(serde_json::to_vec(&ApprovalCode { code })?),
        )
        .await?;
    session.trust = trust;
    session.save_trust().await?;
    clear_joined(config_dir).await?;
    status.phase = if device.is_trusted() {
        DevicePhase::Trusted
    } else {
        DevicePhase::NoRequest
    };
    status.state = device.state;
    status.sas = None;
    Ok(status)
}

/// On the new device: the digits differ or the person cancelled. Ends the approval.
pub async fn reject_device_approval(config_dir: &Path) -> Result<(), NodeError> {
    let session = Session::load(config_dir).await?;
    if let Some(approval) = session.current().await?.approval {
        session
            .send_empty(
                Method::POST,
                &approval_path(&approval.id, Some("cancel"))?,
                None,
            )
            .await?;
    }
    clear_joined(config_dir).await
}

/// On a trusted device: starts approving `device_id`. Refused for a device this device already
/// trusts or revoked, whatever the server lists.
pub async fn start_device_approval(
    config_dir: &Path,
    device_id: &str,
) -> Result<ApproverSession, NodeError> {
    uuid_bytes(device_id)?;
    let mut session = Session::load(config_dir).await?;
    let (list, _) = session.verified_devices().await?;
    let device = list
        .devices
        .iter()
        .find(|d| d.id == device_id)
        .ok_or_else(|| NodeError::InvalidInput("that device is not in the account".into()))?;
    let (mut approver, create) =
        ApproverSession::start(&session.trust, &session.keys, device, now_secs())?;
    let created: ApprovalCreated = session
        .send(
            Method::POST,
            "/v1/devices/approvals",
            Some(serde_json::to_vec(&create)?),
        )
        .await?;
    if created.id != approver.approval_id() {
        session.cancel_quietly(&created.id).await;
        return Err(NodeError::ApprovalMismatch(
            "the server answered for another approval",
        ));
    }
    approver.expires_at = Some(created.expires_at);
    Ok(approver)
}

fn approver_view(approver: &ApproverSession) -> ApproverView {
    let sas = approver.sas();
    ApproverView {
        device_id: approver.device_id().to_owned(),
        device_name: approver.device_name().to_owned(),
        approval_id: approver.approval_id().to_owned(),
        phase: if sas.is_some() { "compare" } else { "waiting" }.to_owned(),
        fingerprint: sas.as_ref().map(|_| approver.device_fingerprint()),
        sas,
        expires_at: approver.expires_at.clone(),
    }
}

/// On a trusted device: asks how far the approval is. Once the new device joined, reveals this
/// device's nonce (once) and returns the digits. A server that shows other keys cancels.
pub async fn poll_device_approval(
    config_dir: &Path,
    approver: &mut ApproverSession,
) -> Result<ApproverView, NodeError> {
    let session = Session::load(config_dir).await?;
    let id = approver.approval_id().to_owned();
    let view = session.approval(&id).await?;
    approver.expires_at = Some(view.expires_at.clone());
    if view.device_nonce.is_none() || approver.revealed() {
        return Ok(approver_view(approver));
    }
    let reveal = match approver.reveal(&view) {
        Ok(reveal) => reveal,
        Err(error) => {
            session.cancel_quietly(&id).await;
            return Err(error);
        }
    };
    send_reveal(&session, &id, &reveal).await?;
    Ok(approver_view(approver))
}

/// Sends the reveal. A network failure or 409 is answered by asking whether the server already
/// holds this nonce (it takes it once), as `orbyn-device-client` does.
async fn send_reveal(session: &Session, id: &str, reveal: &ApprovalNonce) -> Result<(), NodeError> {
    let path = approval_path(id, Some("reveal"))?;
    let body = serde_json::to_vec(reveal)?;
    let mut last = NodeError::Transport("reveal not sent".into());
    for _ in 0..3 {
        match session
            .send_empty(Method::POST, &path, Some(body.clone()))
            .await
        {
            Ok(()) => return Ok(()),
            Err(error @ (NodeError::Transport(_) | NodeError::Server { status: 409, .. })) => {
                let held = session
                    .approval(id)
                    .await
                    .is_ok_and(|v| v.approver_nonce.as_deref() == Some(reveal.nonce.as_str()));
                if held {
                    return Ok(());
                }
                if matches!(error, NodeError::Server { .. }) {
                    return Err(error);
                }
                last = error;
            }
            Err(other) => return Err(other),
        }
    }
    Err(last)
}

/// On a trusted device, after the person confirmed both screens show the same digits: signs
/// the approval with the devices this device trusts and sends it. Consumes the session.
pub async fn confirm_device_approval(
    config_dir: &Path,
    approver: ApproverSession,
) -> Result<(), NodeError> {
    let mut session = Session::load(config_dir).await?;
    let (_, trusted) = session.verified_devices().await?;
    let id = approver.approval_id().to_owned();
    let confirm = approver.confirm(&session.trust, &session.keys, &trusted)?;
    session
        .send_empty(
            Method::POST,
            &approval_path(&id, Some("confirm"))?,
            Some(serde_json::to_vec(&confirm)?),
        )
        .await
}

/// On a trusted device: the digits differ or the person cancelled. Ends the approval.
pub async fn cancel_device_approval(
    config_dir: &Path,
    approver: &ApproverSession,
) -> Result<(), NodeError> {
    let session = Session::load(config_dir).await?;
    session
        .send_empty(
            Method::POST,
            &approval_path(approver.approval_id(), Some("cancel"))?,
            None,
        )
        .await
}

/// On a trusted device: denies a pending device by removing it with a signed
/// `orbyn/device-removal/v1`. The engine asks for a password sign-in in the last ten minutes.
pub async fn deny_device(config_dir: &Path, device_id: &str) -> Result<(), NodeError> {
    uuid_bytes(device_id)?;
    let mut session = Session::load(config_dir).await?;
    let (list, _) = session.verified_devices().await?;
    let device = list
        .devices
        .iter()
        .find(|d| d.id == device_id)
        .ok_or_else(|| NodeError::InvalidInput("that device is not in the account".into()))?;
    if !device.is_pending() {
        return Err(NodeError::InvalidInput(
            "only a pending device can be denied".into(),
        ));
    }
    let body = session.trust.sign_removal(&session.keys, device)?;
    session
        .send_empty(
            Method::DELETE,
            &device_path(device_id)?,
            Some(serde_json::to_vec(&body)?),
        )
        .await
        .map_err(|error| match error {
            NodeError::Server { code, .. } if code == "reauthentication_required" => {
                NodeError::Auth("sign in again within ten minutes to deny a device".into())
            }
            other => other,
        })
}
