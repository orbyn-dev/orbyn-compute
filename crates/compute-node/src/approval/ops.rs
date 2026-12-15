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

pub mod email;

const JOIN_FILE: &str = "approval-join.json";

// A status read can join a request and post a nonce. Serialize the entire read/modify/write
// sequence across overlapping desktop lifecycle events and explicit confirmation or cancellation.
static JOIN_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

async fn unchanged(session: &Session) -> Result<(), NodeError> {
    let current = Session::load(&session.config_dir).await?.identity;
    let original = &session.identity;
    if current.account_id != original.account_id
        || current.device_id != original.device_id
        || current.engine_url != original.engine_url
        || current.session_token != original.session_token
    {
        return Err(NodeError::NotSignedIn);
    }
    Ok(())
}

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
    pub actions: super::wire::DeviceActions,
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
        let current: CurrentDevice = self.send(Method::GET, "/v1/devices/current", None).await?;
        unchanged(self).await?;
        self.check_device(&current.device)?;
        Ok(current)
    }

    fn check_device(&self, device: &EngineDevice) -> Result<(), NodeError> {
        if device.id != self.identity.device_id
            || super::protocol::device_public(device) != Some(self.keys.public())
            || !(device.is_trusted() || device.is_pending())
        {
            return Err(NodeError::NotSignedIn);
        }
        Ok(())
    }

    async fn require_signer(&self) -> Result<(), NodeError> {
        let current = self.current().await?;
        if !current.device.is_trusted() || !current.actions().signed_pairing {
            return Err(NodeError::InvalidInput(
                "Signed pairing is unavailable. Check device access and Engine version.".into(),
            ));
        }
        Ok(())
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
        unchanged(self).await?;
        let me = list
            .devices
            .iter()
            .find(|d| d.id == self.identity.device_id)
            .ok_or(NodeError::NotSignedIn)?;
        self.check_device(me)?;
        let trusted = self.trust.verify(&list);
        self.save_trust().await?;
        Ok((list, trusted))
    }

    async fn save_trust(&self) -> Result<(), NodeError> {
        unchanged(self).await?;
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
                can_approve: (d.is_pending() || d.is_trusted()) && trust.may_approve(&d.id),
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
        Ok((list, trusted)) => {
            let current = session.current().await?;
            let mut view = view_of(&list, &trusted, &session.trust);
            view.this_device_trusted &= current.device.is_trusted();
            if !view.this_device_trusted || !current.actions().signed_pairing {
                for peer in &mut view.devices {
                    peer.can_approve = false;
                }
            }
            Ok(view)
        }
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

/// Sends the new device's nonce to `POST /v1/devices/approvals/{id}/nonce`, treating `409`
/// idempotently if `current()` already holds the same `device_nonce`.
async fn send_device_nonce(
    session: &Session,
    id: &str,
    nonce: &ApprovalNonce,
) -> Result<(), NodeError> {
    let path = approval_path(id, Some("nonce"))?;
    let body = serde_json::to_vec(nonce)?;
    match session.send_empty(Method::POST, &path, Some(body)).await {
        Ok(()) => Ok(()),
        Err(NodeError::Server { status: 409, .. }) => {
            let held = session.current().await?.approval.is_some_and(|v| {
                v.id == id && v.device_nonce.as_deref() == Some(nonce.nonce.as_str())
            });
            if held {
                Ok(())
            } else {
                Err(NodeError::Server {
                    status: 409,
                    code: "conflict".into(),
                    message: "approval already holds a different device nonce".into(),
                })
            }
        }
        Err(other) => Err(other),
    }
}

fn ensure_this_device_trusted(list: &EngineDeviceList, this_id: &str) -> Result<(), NodeError> {
    if !list
        .devices
        .iter()
        .any(|d| d.id == this_id && d.is_trusted())
    {
        return Err(NodeError::InvalidInput(
            "this device must be trusted to approve or deny devices".into(),
        ));
    }
    Ok(())
}

/// The new device's state and the joined approval, if any, after joining a fresh one.
async fn advance(
    session: &Session,
) -> Result<(DeviceStatusView, Option<(JoinedApproval, PendingApproval)>), NodeError> {
    let current = session.current().await?;
    let mut status = DeviceStatusView {
        actions: current.actions(),
        device_id: session.identity.device_id.clone(),
        device_name: session.identity.device_name.clone(),
        state: current.device.state.clone(),
        phase: DevicePhase::NoRequest,
        sas: None,
        approver_id: None,
        expires_at: None,
    };
    if !email::supported(&session.identity.engine_url) {
        status.actions.email_code = false;
        status.actions.email_link = false;
    }
    if !status.actions.signed_pairing {
        if current.device.is_trusted() {
            status.phase = DevicePhase::Trusted;
        }
        return Ok((status, None));
    }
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
            if view.device_nonce.is_none() {
                send_device_nonce(session, &view.id, &joined.nonce_body()).await?;
                status.phase = DevicePhase::Waiting;
                return Ok((status, None));
            }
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
            send_device_nonce(session, &view.id, &nonce).await?;
            status.phase = DevicePhase::Waiting;
            return Ok((status, None));
        }
        _ => {
            // Joined from elsewhere, or this device lost its state: this approval can't finish.
            session.cancel_quietly(&view.id).await;
            clear_joined(&session.config_dir).await?;
            if current.device.is_trusted() {
                status.phase = DevicePhase::Trusted;
            }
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
    let _join = JOIN_LOCK.lock().await;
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
    let _join = JOIN_LOCK.lock().await;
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
    let response: Result<EngineDevice, NodeError> = session
        .send(
            Method::POST,
            &approval_path(&view.id, Some("code"))?,
            Some(serde_json::to_vec(&ApprovalCode { code })?),
        )
        .await;
    if let Ok(device) = &response {
        session.check_device(device)?;
    }
    // An enrolled peer was already trusted before the POST. Require this exact signed
    // receipt, including after a lost response, before pinning any peer.
    let current = session.current().await?;
    let device = current.device;
    if !device.is_trusted()
        || current.approval.is_some()
        || device.approval_id.as_ref() != Some(&view.id)
        || device.approved_by.as_ref() != Some(&view.approver_id)
        || device.approval_signature != view.signature
    {
        return Err(response.err().unwrap_or(NodeError::ApprovalMismatch(
            "approval not confirmed by Engine; check again",
        )));
    }
    session.trust = trust;
    session.save_trust().await?;
    clear_joined(config_dir).await?;
    status.phase = DevicePhase::Trusted;
    status.approver_id = None;
    status.expires_at = None;
    status.actions = super::wire::DeviceActions {
        signed_pairing: status.actions.signed_pairing,
        ..Default::default()
    };
    status.state = device.state;
    status.sas = None;
    Ok(status)
}

/// On the new device: the digits differ or the person cancelled. Ends the approval.
pub async fn reject_device_approval(config_dir: &Path) -> Result<(), NodeError> {
    let _join = JOIN_LOCK.lock().await;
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
    session.require_signer().await?;
    let (list, _) = session.verified_devices().await?;
    ensure_this_device_trusted(&list, &session.identity.device_id)?;
    let device = list
        .devices
        .iter()
        .find(|d| d.id == device_id)
        .ok_or_else(|| NodeError::InvalidInput("that device is not in the account".into()))?;
    if !device.is_trusted() && !device.is_pending() {
        return Err(NodeError::NotSignedIn);
    }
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
    session.require_signer().await?;
    let id = approver.approval_id().to_owned();
    let view = session.approval(&id).await?;
    approver.expires_at = Some(view.expires_at.clone());
    if view.device_nonce.is_none() {
        return Ok(approver_view(approver));
    }
    if !approver.revealed()
        && let Err(error) = approver.reveal(&view)
    {
        session.cancel_quietly(&id).await;
        return Err(error);
    }
    if !approver.is_reveal_sent() {
        let reveal = approver.reveal_body();
        if view.approver_nonce.as_deref() != Some(reveal.nonce.as_str()) {
            send_reveal(&session, &id, &reveal).await?;
        }
        approver.mark_reveal_sent();
    }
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
    session.require_signer().await?;
    let (list, trusted) = session.verified_devices().await?;
    ensure_this_device_trusted(&list, &session.identity.device_id)?;
    let id = approver.approval_id().to_owned();
    if !list
        .devices
        .iter()
        .any(|peer| approver.still_matches(&session.trust, &session.keys, peer))
    {
        return Err(NodeError::ApprovalMismatch(
            "device access or keys changed; start pairing again",
        ));
    }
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
    ensure_this_device_trusted(&list, &session.identity.device_id)?;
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};

    use axum::extract::{Path as AxumPath, State};
    use axum::http::StatusCode;
    use axum::routing::{get, post};
    use axum::{Json, Router};
    use base64::Engine as _;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
    use tokio::net::TcpListener;

    use super::super::protocol::test_support::start_with;
    use super::super::wire::CreateApproval;

    const ACCT_ID: &str = "11111111-1111-4111-8111-111111111111";
    const APP_ID: &str = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
    const DEV_ID: &str = "dddddddd-dddd-4ddd-8ddd-dddddddddddd";
    const APPR_UUID: &str = "0b6f6e2e-7d1a-4c3b-9a8e-1f2d3c4b5a69";

    #[derive(Clone)]
    struct MockEngineState {
        as_approver: bool,
        approver_trusted: bool,
        approver_dev: EngineDevice,
        pending_dev: EngineDevice,
        approval: Arc<Mutex<Option<PendingApproval>>>,
        fail_nonce_attempts: Arc<Mutex<usize>>,
        nonce_calls: Arc<Mutex<Vec<String>>>,
        conflict_nonce_after_accept: bool,
        fail_reveal_attempts: Arc<Mutex<usize>>,
        reveal_calls: Arc<Mutex<Vec<String>>>,
    }

    fn write_test_identity(dir: &Path, device_id: &str, keys: &DeviceKeys, engine_url: &str) {
        std::fs::create_dir_all(dir).expect("mkdir");
        let id = StoredDeviceIdentity {
            account_id: ACCT_ID.into(),
            device_id: device_id.into(),
            device_name: "test-dev".into(),
            email: "u@example.com".into(),
            engine_url: engine_url.into(),
            hub_url: "https://compute.orbyn.dev".into(),
            session_token: "tok".into(),
            device_keys_b64: B64.encode(keys.to_bytes().as_slice()),
        };
        FileKeyStore::new(dir.join("identity.json"))
            .save(&id)
            .expect("save identity");
    }

    fn make_engine_device(id: &str, keys: &DeviceKeys, state: &str) -> EngineDevice {
        let p = keys.public();
        EngineDevice {
            id: id.into(),
            name: id.into(),
            platform: "linux".into(),
            app: Some("compute".into()),
            state: state.into(),
            signing_key: B64.encode(p.signing),
            agreement_key: B64.encode(p.agreement),
            created_at: "2026-12-07T00:00:00Z".into(),
            approved_by: None,
            approval_signature: None,
            approval_id: None,
            approval_created_at: None,
            approval_endorsement_hash: None,
            current: false,
        }
    }

    #[test]
    fn pairing_enrolled_peers_rechecks_identity_keys_and_revocation() {
        let keys = DeviceKeys::generate().expect("keys");
        let peer_keys = DeviceKeys::generate().expect("peer keys");
        let trust = TrustState::new(ACCT_ID, APP_ID, keys.public()).expect("trust");
        let mut peer = make_engine_device(DEV_ID, &peer_keys, "trusted");
        let (approval, _) = ApproverSession::start(&trust, &keys, &peer, now_secs()).expect("pair");
        assert!(approval.still_matches(&trust, &keys, &peer));
        assert!(!approval.still_matches(&trust, &peer_keys, &peer));
        peer.state = "revoked".into();
        assert!(!approval.still_matches(&trust, &keys, &peer));
        peer.state = "trusted".into();
        peer.signing_key = B64.encode(keys.public().signing);
        assert!(!approval.still_matches(&trust, &keys, &peer));
    }

    async fn spawn_mock_engine(state: MockEngineState) -> String {
        let app = Router::new()
            .route(
                "/v1/devices",
                get(|State(st): State<MockEngineState>| async move {
                    let mut app_dev = st.approver_dev.clone();
                    app_dev.state = if st.approver_trusted {
                        "trusted".into()
                    } else {
                        "pending".into()
                    };
                    app_dev.current = true;
                    Json(EngineDeviceList {
                        devices: vec![app_dev, st.pending_dev.clone()],
                        removals: Vec::new(),
                    })
                }),
            )
            .route(
                "/v1/devices/current",
                get(|State(st): State<MockEngineState>| async move {
                    let mut dev = if st.as_approver { st.approver_dev.clone() } else { st.pending_dev.clone() };
                    dev.current = true;
                    Json(CurrentDevice {
                        capabilities: Some(serde_json::json!({"version":1,"email_code":"unavailable","email_link":false,"signed_pairing":true})),
                        device: dev,
                        approval: st.approval.lock().expect("lock").clone(),
                    })
                }),
            )
            .route(
                "/v1/devices/approvals",
                post(|State(st): State<MockEngineState>, Json(body): Json<CreateApproval>| async move {
                    let app_pub = st.approver_dev.clone();
                    let dev_pub = st.pending_dev.clone();
                    let view = PendingApproval {
                        id: body.approval_id.clone(),
                        device_id: body.device_id,
                        approver_id: st.approver_dev.id.clone(),
                        device_signing_key: dev_pub.signing_key,
                        device_agreement_key: dev_pub.agreement_key,
                        approver_signing_key: app_pub.signing_key,
                        approver_agreement_key: app_pub.agreement_key,
                        created_at: body.created_at,
                        commitment: body.commitment,
                        approver_nonce: None,
                        device_nonce: None,
                        signature: None,
                        endorsement: None,
                        expires_at: "2099-01-01T00:00:00Z".into(),
                    };
                    *st.approval.lock().expect("lock") = Some(view);
                    (
                        StatusCode::CREATED,
                        Json(ApprovalCreated {
                            id: body.approval_id,
                            expires_at: "2099-01-01T00:00:00Z".into(),
                        }),
                    )
                }),
            )
            .route(
                "/v1/devices/approvals/{id}",
                get(|State(st): State<MockEngineState>, AxumPath(_id): AxumPath<String>| async move {
                    match st.approval.lock().expect("lock").clone() {
                        Some(v) => (StatusCode::OK, Json(v)).into_response(),
                        None => StatusCode::NOT_FOUND.into_response(),
                    }
                }),
            )
            .route(
                "/v1/devices/approvals/{id}/nonce",
                post(
                    |State(st): State<MockEngineState>,
                     AxumPath(_id): AxumPath<String>,
                     Json(body): Json<ApprovalNonce>| async move {
                        st.nonce_calls.lock().expect("lock").push(body.nonce.clone());
                        let mut rem = st.fail_nonce_attempts.lock().expect("lock");
                        if *rem > 0 {
                            *rem -= 1;
                            return StatusCode::INTERNAL_SERVER_ERROR;
                        }
                        let mut guard = st.approval.lock().expect("lock");
                        if let Some(ref mut view) = *guard {
                            view.device_nonce = Some(body.nonce);
                        }
                        if st.conflict_nonce_after_accept {
                            StatusCode::CONFLICT
                        } else {
                            StatusCode::NO_CONTENT
                        }
                    },
                ),
            )
            .route(
                "/v1/devices/approvals/{id}/reveal",
                post(
                    |State(st): State<MockEngineState>,
                     AxumPath(_id): AxumPath<String>,
                     Json(body): Json<ApprovalNonce>| async move {
                        st.reveal_calls.lock().expect("lock").push(body.nonce.clone());
                        let mut rem = st.fail_reveal_attempts.lock().expect("lock");
                        if *rem > 0 {
                            *rem -= 1;
                            return StatusCode::INTERNAL_SERVER_ERROR;
                        }
                        if let Some(ref mut view) = *st.approval.lock().expect("lock") {
                            view.approver_nonce = Some(body.nonce);
                        }
                        StatusCode::NO_CONTENT
                    },
                ),
            )
            .with_state(state);

        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        format!("http://{addr}")
    }

    use axum::response::IntoResponse;

    #[tokio::test]
    async fn m1_resume_burst_serializes_join_and_retries_the_same_nonce() {
        let dir = std::env::temp_dir().join(format!("orbyn-m1-nonce-{}", uuid::Uuid::new_v4()));
        let app_keys = DeviceKeys::generate().expect("app keys");
        let dev_keys = DeviceKeys::generate().expect("dev keys");
        let app_dev = make_engine_device(APP_ID, &app_keys, "trusted");
        let pending_dev = make_engine_device(DEV_ID, &dev_keys, "pending");
        let trust_a = TrustState::new(ACCT_ID, APP_ID, app_keys.public()).expect("trust_a");
        let (_approver, create) = start_with(
            &trust_a,
            &app_keys,
            &pending_dev,
            now_secs(),
            [0x55; 32],
            APPR_UUID,
        )
        .expect("start_with");

        let init_view = PendingApproval {
            id: create.approval_id,
            device_id: DEV_ID.into(),
            approver_id: APP_ID.into(),
            device_signing_key: pending_dev.signing_key.clone(),
            device_agreement_key: pending_dev.agreement_key.clone(),
            approver_signing_key: app_dev.signing_key.clone(),
            approver_agreement_key: app_dev.agreement_key.clone(),
            created_at: create.created_at,
            commitment: create.commitment,
            approver_nonce: None,
            device_nonce: None,
            signature: None,
            endorsement: None,
            expires_at: "2099-01-01T00:00:00Z".into(),
        };

        let state = MockEngineState {
            as_approver: false,
            approver_trusted: true,
            approver_dev: app_dev,
            pending_dev,
            approval: Arc::new(Mutex::new(Some(init_view))),
            fail_nonce_attempts: Arc::new(Mutex::new(1)),
            nonce_calls: Arc::new(Mutex::new(Vec::new())),
            conflict_nonce_after_accept: false,
            fail_reveal_attempts: Arc::new(Mutex::new(0)),
            reveal_calls: Arc::new(Mutex::new(Vec::new())),
        };
        let url = spawn_mock_engine(state.clone()).await;
        write_test_identity(&dir, DEV_ID, &dev_keys, &url);

        // Resume, focus and a Strict Mode remount may race the first join. Fail one POST,
        // then require exactly one retry with the same nonce and no third POST.
        let (first, retry, resumed) = tokio::join!(
            biased;
            device_approval_status(&dir),
            device_approval_status(&dir),
            device_approval_status(&dir),
        );
        assert!(matches!(first, Err(NodeError::Server { status: 500, .. })));
        assert!(dir.join(JOIN_FILE).exists());
        assert_eq!(retry.expect("retry").phase, DevicePhase::Waiting);
        assert_eq!(resumed.expect("resumed").phase, DevicePhase::Waiting);
        let sent = state.nonce_calls.lock().expect("lock").clone();
        assert_eq!(sent.len(), 2);
        assert_eq!(sent[0], sent[1]);

        // 3. Even if a retry returns 409 because the server already saved the nonce, idempotency check succeeds.
        {
            let mut guard = state.approval.lock().expect("lock");
            if let Some(ref mut v) = *guard {
                v.device_nonce = None;
            }
        }
        let state_409 = MockEngineState {
            conflict_nonce_after_accept: true,
            ..state.clone()
        };
        let url_409 = spawn_mock_engine(state_409).await;
        write_test_identity(&dir, DEV_ID, &dev_keys, &url_409);
        let status_409 = device_approval_status(&dir)
            .await
            .expect("409 with same nonce held recovers cleanly");
        assert_eq!(status_409.phase, DevicePhase::Waiting);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn m2_poll_retries_reveal_after_transient_send_reveal_failure() {
        let dir = std::env::temp_dir().join(format!("orbyn-m2-reveal-{}", uuid::Uuid::new_v4()));
        let app_keys = DeviceKeys::generate().expect("app keys");
        let dev_keys = DeviceKeys::generate().expect("dev keys");
        let app_dev = make_engine_device(APP_ID, &app_keys, "trusted");
        let pending_dev = make_engine_device(DEV_ID, &dev_keys, "pending");

        // Fail send_reveal on the first poll_device_approval call.
        let state = MockEngineState {
            as_approver: true,
            approver_trusted: true,
            approver_dev: app_dev,
            pending_dev,
            approval: Arc::new(Mutex::new(None)),
            fail_nonce_attempts: Arc::new(Mutex::new(0)),
            nonce_calls: Arc::new(Mutex::new(Vec::new())),
            conflict_nonce_after_accept: false,
            fail_reveal_attempts: Arc::new(Mutex::new(1)),
            reveal_calls: Arc::new(Mutex::new(Vec::new())),
        };
        let url = spawn_mock_engine(state.clone()).await;
        write_test_identity(&dir, APP_ID, &app_keys, &url);

        let mut approver = start_device_approval(&dir, DEV_ID)
            .await
            .expect("start_device_approval");

        // Simulate new device having posted its device_nonce.
        {
            let mut guard = state.approval.lock().expect("lock");
            if let Some(ref mut v) = *guard {
                v.device_nonce = Some(B64.encode([0x33; 32]));
            }
        }

        // First poll fails during send_reveal -> must return Err (never short-circuit to compare).
        let err = poll_device_approval(&dir, &mut approver)
            .await
            .expect_err("transient send_reveal failure must surface");
        assert!(matches!(err, NodeError::Server { status: 500, .. }));
        assert!(!approver.is_reveal_sent());
        assert_eq!(state.reveal_calls.lock().expect("lock").len(), 1);

        // Next poll retries send_reveal, succeeds, and transitions to compare.
        let view = poll_device_approval(&dir, &mut approver)
            .await
            .expect("retry poll succeeds");
        assert_eq!(view.phase, "compare");
        assert!(view.sas.is_some());
        assert!(approver.is_reveal_sent());
        assert_eq!(state.reveal_calls.lock().expect("lock").len(), 2);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn n2_store_and_session_reject_bad_revoked_id_and_untrusted_approver() {
        let dir = std::env::temp_dir().join(format!("orbyn-n2-check-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).expect("mkdir");
        let app_keys = DeviceKeys::generate().expect("app keys");
        let dev_keys = DeviceKeys::generate().expect("dev keys");

        // 1. FileTrustStore::load_or_new rejects non-UUID key in `revoked`.
        let bad_trust = serde_json::json!({
            "version": 1,
            "account_id": ACCT_ID,
            "device_id": APP_ID,
            "pinned": {},
            "revoked": {
                "not-a-uuid": {
                    "signing_key": B64.encode(dev_keys.public().signing),
                    "agreement_key": B64.encode(dev_keys.public().agreement),
                }
            },
            "removal_sequence": 0
        });
        std::fs::write(
            dir.join("device-trust.json"),
            serde_json::to_vec(&bad_trust).expect("ser"),
        )
        .expect("write trust");
        let store = FileTrustStore::in_config_dir(&dir);
        let load_err = store
            .load_or_new(ACCT_ID, APP_ID, app_keys.public())
            .expect_err("non-uuid in revoked must fail");
        assert!(matches!(load_err, NodeError::InvalidInput(_)));
        let _ = store.clear();

        // 2. Untrusted approver cannot start approval or deny a pending device.
        let app_dev = make_engine_device(APP_ID, &app_keys, "pending");
        let pending_dev = make_engine_device(DEV_ID, &dev_keys, "pending");
        let state = MockEngineState {
            as_approver: true,
            approver_trusted: false,
            approver_dev: app_dev,
            pending_dev,
            approval: Arc::new(Mutex::new(None)),
            fail_nonce_attempts: Arc::new(Mutex::new(0)),
            nonce_calls: Arc::new(Mutex::new(Vec::new())),
            conflict_nonce_after_accept: false,
            fail_reveal_attempts: Arc::new(Mutex::new(0)),
            reveal_calls: Arc::new(Mutex::new(Vec::new())),
        };
        let url = spawn_mock_engine(state).await;
        write_test_identity(&dir, APP_ID, &app_keys, &url);

        let err_start = start_device_approval(&dir, DEV_ID)
            .await
            .expect_err("untrusted approver must be rejected");
        assert!(matches!(err_start, NodeError::InvalidInput(_)));
        let err_deny = deny_device(&dir, DEV_ID)
            .await
            .expect_err("untrusted denier must be rejected");
        assert!(matches!(err_deny, NodeError::InvalidInput(_)));

        let _ = std::fs::remove_dir_all(&dir);
    }
}
