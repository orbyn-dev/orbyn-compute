#![forbid(unsafe_code)]

#[cfg(all(not(debug_assertions), not(feature = "custom-protocol")))]
compile_error!(
    "release builds of orbyn-compute-desktop must enable `--features custom-protocol` so Tauri embeds desktop/dist instead of devUrl"
);

use std::collections::HashMap;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use compute_contracts::{
    AuthStatusView, CacheStatusView, CreatePairingCodeRequest, CreatePairingCodeResponse,
    DaemonStatusView, DeviceRole, JobPriority, JobStatusResponse, LocalIpcRequest,
    LocalIpcResponse, NodeBudget, NodeControlAction, NodeListResponse, NodePolicyFile, NodeStatus,
    QueueStatusResponse, QuietHoursPolicy, SandboxKind, WakeNodeResponse, WorkloadPresetView,
};
use compute_crypto::JobKey;
use compute_node::approval::{
    self, AccountDevicesView, ApproverSession, ApproverView, DeviceStatusView,
};
use compute_node::cache::CasStore;
use compute_node::client::{FileKeyStore, HubHttpClient, KeyStore, StoredDeviceIdentity};
use compute_node::client_ops::{
    AuthSummary, DownloadArtifactsResult, JobArtifactEntry, LoginDeviceRequest,
    SignUpDeviceRequest, SubmitEncryptedJobRequest, download_job_artifacts as save_job_artifacts,
    is_valid_scope_id, list_job_artifacts as fetch_job_artifacts, load_pending_signup_email,
    load_saved_job_key as load_job_key_from_data_dir, login_device, logout_device,
    resend_account_verification, resolve_artifact_output_dir,
    scan_saved_job_ids as scan_job_ids_in_data_dir, signup_device, submit_encrypted_job,
    validate_scope_id, validate_single_job_request, verify_account_email as verify_signup_email,
};
use compute_node::daemon::{EmbeddedDaemonHandle, NodeDaemonOptions, start_or_attach_node_daemon};
use compute_node::ipc::send_ipc_request;
use compute_node::mcp_setup::{
    McpClientStatus, configure_mcp_client as setup_mcp_client,
    list_mcp_clients as inspect_mcp_clients, remove_mcp_client as uninstall_mcp_client,
};
use compute_node::platform::{
    clamp_budget_to_host, default_config_dir, default_data_dir, default_ipc_endpoint,
    probe_capabilities, telemetry_history_snapshot,
};
use compute_node::policy::{
    default_policy, effective_node_name, load_policy, normalize_mac_address,
    quiet_hours_active_now, save_policy, validate_node_name, validate_quiet_hours,
};
use compute_node::runner::validate_container_image;
use compute_node::service::{
    ServiceStatusView, install_service, resolve_daemon_executable, service_status_report,
    uninstall_service,
};
use compute_node::shell::{RemoteShellEvent, RemoteShellSession, open_remote_shell};
use compute_node::worker::{DecryptedLogEntry, decrypt_log_page};
use serde::{Deserialize, Serialize};
use tauri::State;
#[cfg(target_os = "macos")]
use tauri::TitleBarStyle;
use tauri::image::Image;
use tauri::menu::{Menu, MenuItem, PredefinedMenuItem, Submenu};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::webview::{NewWindowResponse, WebviewWindowBuilder};
use tauri::{AppHandle, Emitter, Manager, Runtime, WebviewUrl, WindowEvent};
use tauri_plugin_window_state::StateFlags;
use url::Url;

const TITLE: &str = "Orbyn Compute";
const WIDTH: f64 = 1220.0;
const HEIGHT: f64 = 800.0;
const MIN_WIDTH: f64 = 900.0;
const MIN_HEIGHT: f64 = 600.0;
const DEV_URL: &str = "http://localhost:5174";
const POLICY_EVENT: &str = "orbyn://policy-updated";
const SHELL_OUTPUT_EVENT: &str = "orbyn://shell-output";
const SHELL_CLOSED_EVENT: &str = "orbyn://shell-closed";
const MAX_TRACKED_JOBS: usize = 50;
const MAX_UI_SHELL_SESSIONS: usize = 8;

#[cfg(target_os = "macos")]
const TRAFFIC_LIGHT_X: f64 = 16.0;
#[cfg(target_os = "macos")]
const TRAFFIC_LIGHT_Y: f64 = 24.0;

struct WindowShownFlag(Arc<AtomicBool>);

#[derive(Clone, Default)]
struct EmbeddedDaemonController {
    inner: Arc<tokio::sync::Mutex<EmbeddedDaemonState>>,
}

#[derive(Default)]
struct EmbeddedDaemonState {
    starting: bool,
    handle: Option<EmbeddedDaemonHandle>,
    notify_pending: bool,
    shutting_down: bool,
    start_done: Option<tokio::sync::watch::Receiver<bool>>,
    shutdown_done: Option<tokio::sync::watch::Receiver<bool>>,
}

async fn wait_for_controller_flag(rx: &mut tokio::sync::watch::Receiver<bool>) {
    while !*rx.borrow() {
        if rx.changed().await.is_err() {
            return;
        }
    }
}

impl EmbeddedDaemonController {
    async fn start_with_options(&self, opts: NodeDaemonOptions) -> Result<(), String> {
        let start_tx = {
            let mut state = self.inner.lock().await;
            if state.shutting_down || state.starting || state.handle.is_some() {
                return Ok(());
            }
            let (tx, rx) = tokio::sync::watch::channel(false);
            state.starting = true;
            state.start_done = Some(rx);
            tx
        };

        let start_res = start_or_attach_node_daemon(opts).await;
        match start_res {
            Ok(handle) => {
                let early_shutdown = {
                    let mut state = self.inner.lock().await;
                    state.starting = false;
                    state.start_done = None;
                    if state.shutting_down {
                        true
                    } else {
                        if state.notify_pending {
                            handle.notify_identity_changed();
                            state.notify_pending = false;
                        }
                        state.handle = Some(handle.clone());
                        false
                    }
                };
                if early_shutdown {
                    handle.shutdown().await;
                }
                let _ = start_tx.send(true);
                Ok(())
            }
            Err(err) => {
                {
                    let mut state = self.inner.lock().await;
                    state.starting = false;
                    state.start_done = None;
                }
                let _ = start_tx.send(true);
                Err(err.to_string())
            }
        }
    }

    async fn notify_identity_changed(&self) {
        let mut state = self.inner.lock().await;
        if let Some(handle) = state.handle.as_ref() {
            handle.notify_identity_changed();
            state.notify_pending = false;
        } else if !state.shutting_down {
            state.notify_pending = true;
        }
    }

    async fn shutdown(&self) {
        let (done_tx, start_rx) = {
            let mut state = self.inner.lock().await;
            state.shutting_down = true;
            state.notify_pending = false;
            if let Some(mut rx) = state.shutdown_done.clone() {
                drop(state);
                let _ = tokio::time::timeout(
                    std::time::Duration::from_secs(10),
                    wait_for_controller_flag(&mut rx),
                )
                .await;
                return;
            }
            let (tx, rx) = tokio::sync::watch::channel(false);
            state.shutdown_done = Some(rx);
            let start_rx = if state.starting {
                state.start_done.clone()
            } else {
                None
            };
            (tx, start_rx)
        };

        if let Some(mut srx) = start_rx {
            let _ = tokio::time::timeout(
                std::time::Duration::from_secs(5),
                wait_for_controller_flag(&mut srx),
            )
            .await;
        }

        let handle = {
            let mut state = self.inner.lock().await;
            state.handle.take()
        };
        if let Some(handle) = handle {
            handle.shutdown().await;
        }
        let _ = done_tx.send(true);
    }
}

async fn notify_embedded_daemon_identity_changed(app: &AppHandle) {
    if let Some(controller) = app.try_state::<EmbeddedDaemonController>() {
        controller.notify_identity_changed().await;
    }
    refresh_tray_status(app).await;
}

#[derive(Clone)]
struct TrayHandles {
    status_item: MenuItem<tauri::Wry>,
    share_item: MenuItem<tauri::Wry>,
    pause_item: MenuItem<tauri::Wry>,
    drain_item: MenuItem<tauri::Wry>,
}

/// Result returned by `prune_cache`.
#[derive(Clone, Debug, Serialize)]
pub struct PruneCacheResult {
    pub reclaimed_bytes: u64,
    pub cache: CacheStatusView,
}

/// Decrypted log page returned by `get_job_logs` (symmetric `JobKey` stays in Rust).
#[derive(Clone, Debug, Serialize)]
pub struct DecryptedLogsPage {
    pub job_id: String,
    pub entries: Vec<DecryptedLogEntry>,
    pub next_cursor: Option<u64>,
    pub has_more: bool,
}

/// Open interactive shell session summary returned by `open_shell_session`.
#[derive(Clone, Debug, Serialize)]
pub struct ShellSessionInfo {
    pub session_id: String,
    pub device_id: String,
    pub sandbox: SandboxKind,
}

#[derive(Clone, Debug, Serialize)]
struct ShellOutputPayload {
    session_id: String,
    data: String,
}

#[derive(Clone, Debug, Serialize)]
struct ShellClosedPayload {
    session_id: String,
    exit_code: Option<i32>,
    reason: Option<String>,
}

/// Managed registry holding active E2E-encrypted UI remote shell handles.
#[derive(Default)]
struct ShellSessionRegistry {
    sessions: std::sync::Mutex<HashMap<String, RemoteShellSession>>,
}

impl ShellSessionRegistry {
    fn ensure_capacity(&self) -> Result<(), String> {
        let guard = self
            .sessions
            .lock()
            .map_err(|_| "shell session registry poisoned".to_string())?;
        if guard.len() >= MAX_UI_SHELL_SESSIONS {
            return Err(format!(
                "maximum open shell tabs reached ({MAX_UI_SHELL_SESSIONS})"
            ));
        }
        Ok(())
    }

    fn insert(&self, session: RemoteShellSession) -> Result<(), String> {
        let mut guard = self
            .sessions
            .lock()
            .map_err(|_| "shell session registry poisoned".to_string())?;
        if guard.len() >= MAX_UI_SHELL_SESSIONS {
            return Err(format!(
                "maximum open shell tabs reached ({MAX_UI_SHELL_SESSIONS})"
            ));
        }
        guard.insert(session.session_id.clone(), session);
        Ok(())
    }

    fn get(&self, session_id: &str) -> Result<Option<RemoteShellSession>, String> {
        let guard = self
            .sessions
            .lock()
            .map_err(|_| "shell session registry poisoned".to_string())?;
        Ok(guard.get(session_id).cloned())
    }

    fn remove(&self, session_id: &str) -> Option<RemoteShellSession> {
        self.sessions
            .lock()
            .ok()
            .and_then(|mut guard| guard.remove(session_id))
    }
}

fn validate_shell_open_inputs(
    device_id: &str,
    image: Option<&str>,
) -> Result<(String, Option<String>), String> {
    let device_id = validate_id("device_id", device_id)?.to_owned();
    let clean_image = match image.map(str::trim).filter(|s| !s.is_empty()) {
        Some(img) => {
            validate_container_image(img).map_err(|e| e.to_string())?;
            Some(img.to_owned())
        }
        None => None,
    };
    Ok((device_id, clean_image))
}

/// Ready-to-paste MCP client configuration for AI coding agents.
#[derive(Clone, Debug, Serialize)]
pub struct McpConfigSnippet {
    pub command: String,
    pub args: Vec<String>,
    pub json: String,
}

/// Request payload sent from Desktop UI to submit a single-shard encrypted container job.
#[derive(Clone, Debug, Deserialize)]
pub struct RunJobRequest {
    pub command: Vec<String>,
    #[serde(default)]
    pub image: Option<String>,
    #[serde(default)]
    pub sync_dir: Option<String>,
    #[serde(default)]
    pub priority: JobPriority,
    #[serde(default)]
    pub target_device_id: Option<String>,
    #[serde(default)]
    pub timeout_secs: Option<u32>,
    #[serde(default)]
    pub requires_gpu: bool,
    #[serde(default)]
    pub min_vram_gib: Option<u32>,
}

impl From<RunJobRequest> for SubmitEncryptedJobRequest {
    fn from(value: RunJobRequest) -> Self {
        let sync_dir = value
            .sync_dir
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(PathBuf::from);
        Self {
            command: value.command,
            image: value.image,
            sync_dir,
            priority: value.priority,
            target_device_id: value.target_device_id,
            timeout_secs: value.timeout_secs,
            requires_gpu: value.requires_gpu,
            min_vram_gib: value.min_vram_gib,
        }
    }
}

/// Validates a `device_id` or `job_id` at the Tauri IPC boundary before interpolating
/// into authenticated Hub URLs or filesystem paths.
pub fn is_valid_id(id: &str) -> bool {
    is_valid_scope_id(id)
}

fn validate_id<'a>(kind: &str, id: &'a str) -> Result<&'a str, String> {
    validate_scope_id(kind, id).map_err(|e| e.to_string())
}

/// Whether the window may navigate to `url`: only app bundle origins and the debug dev server.
pub fn may_show(url: &Url, debug: bool) -> bool {
    let no_creds = url.username().is_empty() && url.password().is_none();
    match url.scheme() {
        "tauri" => url.host_str() == Some("localhost") && url.port().is_none() && no_creds,
        "http" | "https" if url.host_str() == Some("tauri.localhost") => {
            url.port().is_none() && no_creds
        }
        "http" if debug => {
            url.host_str() == Some("localhost") && url.port() == Some(5174) && no_creds
        }
        "about" => url.as_str() == "about:blank",
        _ => false,
    }
}

/// Whether `url` may open in the system browser: plain `http` or `https` with a host and no credentials.
pub fn is_web_link(url: &Url) -> bool {
    matches!(url.scheme(), "http" | "https")
        && url.has_host()
        && url.username().is_empty()
        && url.password().is_none()
}

fn css_color(text: &str) -> Option<tauri::window::Color> {
    let body = text
        .trim()
        .strip_prefix("rgb(")
        .or_else(|| text.trim().strip_prefix("rgba("))?
        .strip_suffix(')')?;
    let mut parts = body.split(',').map(|part| part.trim().parse::<f32>());
    let red = parts.next()?.ok()?;
    let green = parts.next()?.ok()?;
    let blue = parts.next()?.ok()?;
    let alpha = parts.next().and_then(|value| value.ok()).unwrap_or(1.0);
    let byte = |value: f32| value.clamp(0.0, 255.0).round() as u8;
    Some(tauri::window::Color(
        byte(red),
        byte(green),
        byte(blue),
        byte(alpha * 255.0),
    ))
}

fn keystore_path(config_dir: &Path) -> PathBuf {
    config_dir.join("identity.json")
}

fn policy_path(config_dir: &Path) -> PathBuf {
    config_dir.join("node-policy.toml")
}

fn load_local_policy(config_dir: &Path, fallback_data_dir: &Path) -> NodePolicyFile {
    let path = policy_path(config_dir);
    if path.exists()
        && let Ok(policy) = load_policy(&path)
    {
        return policy;
    }
    default_policy(fallback_data_dir.to_string_lossy())
}

fn load_identity_optional(config_dir: &Path) -> Result<Option<StoredDeviceIdentity>, String> {
    FileKeyStore::new(keystore_path(config_dir))
        .load()
        .map_err(|e| e.to_string())
}

fn load_identity_required(config_dir: &Path) -> Result<StoredDeviceIdentity, String> {
    load_identity_optional(config_dir)?
        .ok_or_else(|| "not signed in; run `orbyn-compute login` first".to_string())
}

fn load_optional_hub_client(config_dir: &Path) -> Result<Option<HubHttpClient>, String> {
    let Some(identity) = load_identity_optional(config_dir)? else {
        return Ok(None);
    };
    HubHttpClient::new(&identity.hub_url, &identity.session_token)
        .map(Some)
        .map_err(|e| e.to_string())
}

fn load_hub_client(config_dir: &Path) -> Result<HubHttpClient, String> {
    let identity = load_identity_required(config_dir)?;
    HubHttpClient::new(&identity.hub_url, &identity.session_token).map_err(|e| e.to_string())
}

fn empty_cache_status(policy: &NodePolicyFile) -> CacheStatusView {
    CacheStatusView {
        data_dir: policy.data_dir.clone(),
        used_bytes: 0,
        max_storage_bytes: policy.ceiling.max_storage_bytes,
        host_free_bytes: 0,
        min_free_disk_bytes: policy.ceiling.min_free_disk_bytes,
        blob_count: 0,
        disk_pressure: false,
        warm_cache_bytes: 0,
        warm_cache_entries: 0,
        warm_cache_pinned: 0,
    }
}

fn auth_view_from_identity(
    identity: Option<&StoredDeviceIdentity>,
    pending_signup_email: Option<String>,
) -> AuthStatusView {
    match identity {
        Some(id) => AuthStatusView {
            logged_in: true,
            account_id: Some(id.account_id.clone()),
            device_id: Some(id.device_id.clone()),
            device_name: Some(id.device_name.clone()),
            engine_url: Some(id.engine_url.clone()),
            hub_url: Some(id.hub_url.clone()),
            pending_signup_email: None,
        },
        None => AuthStatusView {
            logged_in: false,
            pending_signup_email,
            ..AuthStatusView::default()
        },
    }
}

fn build_offline_status(config_dir: &Path, fallback_data_dir: &Path) -> DaemonStatusView {
    let mut policy = load_local_policy(config_dir, fallback_data_dir);
    let cache = CasStore::open(&policy.data_dir)
        .ok()
        .and_then(|store| {
            store
                .status(
                    policy.ceiling.max_storage_bytes,
                    policy.ceiling.min_free_disk_bytes,
                )
                .ok()
        })
        .unwrap_or_else(|| empty_cache_status(&policy));
    let mut capabilities = probe_capabilities(false, Vec::new(), cache.disk_pressure);
    capabilities.active_lease_count = Some(0);
    capabilities.in_quiet_hours = quiet_hours_active_now(&policy.quiet_hours);
    capabilities.wol_mac_address = policy.wol_mac_address.clone();
    capabilities.allow_shell = policy.ceiling.allow_shell;
    let telemetry_history = telemetry_history_snapshot();
    let active_budget = clamp_budget_to_host(&policy.active_budget, &capabilities);
    policy.sharing_enabled = false;
    let identity = load_identity_optional(config_dir).ok().flatten();
    let pending_email = if identity.is_none() {
        load_pending_signup_email(config_dir)
    } else {
        None
    };
    let auth = auth_view_from_identity(identity.as_ref(), pending_email);
    let node_name = Some(effective_node_name(
        policy.node_name.as_deref(),
        auth.device_name.as_deref(),
    ));

    DaemonStatusView {
        running: false,
        node_name,
        role: policy.role,
        status: NodeStatus::Offline,
        sharing_enabled: false,
        ceiling: policy.ceiling,
        active_budget,
        capabilities,
        cache,
        auth,
        active_leases: Vec::new(),
        quiet_hours: policy.quiet_hours,
        telemetry_history,
    }
}

/// Fetches live daemon status over local IPC, falling back to an offline local policy/CAS snapshot.
pub async fn fetch_daemon_status(
    endpoint: &str,
    config_dir: &Path,
    fallback_data_dir: &Path,
) -> DaemonStatusView {
    match send_ipc_request(endpoint, &LocalIpcRequest::GetDaemonStatus).await {
        Ok(LocalIpcResponse::DaemonStatus { mut status }) => {
            if !status.auth.logged_in && status.auth.pending_signup_email.is_none() {
                let cfg = config_dir.to_path_buf();
                status.auth.pending_signup_email =
                    tokio::task::spawn_blocking(move || load_pending_signup_email(&cfg))
                        .await
                        .ok()
                        .flatten();
            }
            *status
        }
        _ => {
            let cfg = config_dir.to_path_buf();
            let data = fallback_data_dir.to_path_buf();
            tokio::task::spawn_blocking(move || build_offline_status(&cfg, &data))
                .await
                .unwrap_or_default()
        }
    }
}

/// Sends `LocalIpcRequest::SetSharing` to the local daemon.
pub async fn send_set_sharing(endpoint: &str, enabled: bool) -> Result<NodePolicyFile, String> {
    match send_ipc_request(endpoint, &LocalIpcRequest::SetSharing { enabled })
        .await
        .map_err(|e| e.to_string())?
    {
        LocalIpcResponse::PolicyUpdated { policy } => Ok(policy),
        LocalIpcResponse::Error { error } => Err(error.message),
        other => Err(format!("unexpected IPC response: {other:?}")),
    }
}

/// Validates `name` (`1..=64` printable chars) and sends `LocalIpcRequest::SetNodeName` to the local daemon.
pub async fn send_set_node_name(endpoint: &str, name: String) -> Result<NodePolicyFile, String> {
    let validated = validate_node_name(&name).map_err(|e| e.to_string())?;
    match send_ipc_request(endpoint, &LocalIpcRequest::SetNodeName { name: validated })
        .await
        .map_err(|e| e.to_string())?
    {
        LocalIpcResponse::PolicyUpdated { policy } => Ok(policy),
        LocalIpcResponse::Error { error } => Err(error.message),
        other => Err(format!("unexpected IPC response: {other:?}")),
    }
}

/// Sends `LocalIpcRequest::UpdateBudget` to the local daemon (clamped against local ceiling).
pub async fn send_update_budget(
    endpoint: &str,
    budget: NodeBudget,
) -> Result<NodePolicyFile, String> {
    match send_ipc_request(endpoint, &LocalIpcRequest::UpdateBudget { budget })
        .await
        .map_err(|e| e.to_string())?
    {
        LocalIpcResponse::PolicyUpdated { policy } => Ok(policy),
        LocalIpcResponse::Error { error } => Err(error.message),
        other => Err(format!("unexpected IPC response: {other:?}")),
    }
}

/// Sends `LocalIpcRequest::ControlNode` to the local daemon.
pub async fn send_control_local_node(
    endpoint: &str,
    action: NodeControlAction,
) -> Result<NodePolicyFile, String> {
    match send_ipc_request(endpoint, &LocalIpcRequest::ControlNode { action })
        .await
        .map_err(|e| e.to_string())?
    {
        LocalIpcResponse::PolicyUpdated { policy } => Ok(policy),
        LocalIpcResponse::Error { error } => Err(error.message),
        other => Err(format!("unexpected IPC response: {other:?}")),
    }
}

fn scan_saved_job_ids(data_dir: &Path) -> Vec<String> {
    scan_job_ids_in_data_dir(data_dir)
}

fn load_saved_job_key(data_dir: &Path, job_id: &str) -> Result<Option<JobKey>, String> {
    load_job_key_from_data_dir(data_dir, job_id).map_err(|e| e.to_string())
}

fn tray_status_label(
    running: bool,
    role: DeviceRole,
    status: NodeStatus,
    sharing_enabled: bool,
) -> String {
    if !running {
        "Daemon offline (local-only)".to_string()
    } else if status == NodeStatus::Revoked {
        "Node: Revoked".to_string()
    } else if !role.can_share() {
        "Role: Client (sharing disabled)".to_string()
    } else if status == NodeStatus::Draining {
        "Node: Draining".to_string()
    } else if sharing_enabled {
        "Node: Ready (sharing on)".to_string()
    } else {
        "Node: Paused (sharing off)".to_string()
    }
}

fn can_control_local_node(status: &DaemonStatusView) -> bool {
    status.running && status.role.can_share() && status.status != NodeStatus::Revoked
}

fn apply_tray_status(
    app: &AppHandle,
    running: bool,
    role: DeviceRole,
    status: NodeStatus,
    sharing_enabled: bool,
) {
    if let Some(handles) = app.try_state::<TrayHandles>() {
        let can_toggle = running && role.can_share() && status != NodeStatus::Revoked;
        let _ =
            handles
                .status_item
                .set_text(tray_status_label(running, role, status, sharing_enabled));
        let _ = handles.share_item.set_text(if sharing_enabled {
            "Share: On"
        } else {
            "Share: Off"
        });
        let _ = handles.share_item.set_enabled(can_toggle);
        let _ = handles.pause_item.set_enabled(can_toggle);
        let _ = handles.drain_item.set_enabled(can_toggle);
    }
}

async fn refresh_tray_status(app: &AppHandle) -> DaemonStatusView {
    let status = fetch_daemon_status(
        &default_ipc_endpoint(),
        &default_config_dir(),
        &default_data_dir(),
    )
    .await;
    apply_tray_status(
        app,
        status.running,
        status.role,
        status.status,
        status.sharing_enabled,
    );
    status
}

async fn handle_tray_toggle_share(app_handle: AppHandle) {
    let endpoint = default_ipc_endpoint();
    let status = fetch_daemon_status(&endpoint, &default_config_dir(), &default_data_dir()).await;
    if can_control_local_node(&status) {
        if let Ok(policy) = send_set_sharing(&endpoint, !status.sharing_enabled).await {
            let _ = app_handle.emit(POLICY_EVENT, &policy);
        }
        refresh_tray_status(&app_handle).await;
    } else {
        apply_tray_status(
            &app_handle,
            status.running,
            status.role,
            status.status,
            status.sharing_enabled,
        );
    }
}

async fn handle_tray_control(app_handle: AppHandle, action: NodeControlAction) {
    let endpoint = default_ipc_endpoint();
    let status = fetch_daemon_status(&endpoint, &default_config_dir(), &default_data_dir()).await;
    if can_control_local_node(&status) {
        if let Ok(policy) = send_control_local_node(&endpoint, action).await {
            let _ = app_handle.emit(POLICY_EVENT, &policy);
        }
        refresh_tray_status(&app_handle).await;
    } else {
        apply_tray_status(
            &app_handle,
            status.running,
            status.role,
            status.status,
            status.sharing_enabled,
        );
    }
}

fn show_main_window(app: &AppHandle) {
    if let Some(flag) = app.try_state::<WindowShownFlag>() {
        flag.0.store(true, Ordering::Release);
    }
    if let Some(window) = app.get_webview_window("main") {
        let _ = window.show();
        let _ = window.unminimize();
        let _ = window.set_focus();
    }
}

#[tauri::command]
fn show_window(
    app: AppHandle,
    window: tauri::WebviewWindow,
    background: Option<String>,
) -> Result<(), String> {
    if let Some(flag) = app.try_state::<WindowShownFlag>() {
        flag.0.store(true, Ordering::Release);
    }
    if let Some(color) = background.as_deref().and_then(css_color) {
        let _ = window.set_background_color(Some(color));
    }
    if window.is_maximized().unwrap_or(false) {
        let _ = window.maximize();
    }
    window.show().map_err(|e| e.to_string())?;
    window.set_focus().map_err(|e| e.to_string())
}

#[tauri::command]
fn open_link(url: String) -> Result<(), String> {
    let parsed = Url::parse(&url).map_err(|_| "not a valid web URL".to_string())?;
    if !is_web_link(&parsed) {
        return Err("only plain http and https links may open".to_string());
    }
    tauri_plugin_opener::open_url(parsed.as_str(), None::<&str>).map_err(|e| e.to_string())
}

#[tauri::command]
async fn get_daemon_status(app: AppHandle) -> Result<DaemonStatusView, String> {
    Ok(refresh_tray_status(&app).await)
}

#[tauri::command]
async fn enable_worker(
    app: AppHandle,
    account_id: String,
    device_id: String,
    budget: NodeBudget,
) -> Result<NodePolicyFile, String> {
    let request = LocalIpcRequest::EnableWorker {
        account_id,
        device_id,
        budget,
    };
    match send_ipc_request(&default_ipc_endpoint(), &request)
        .await
        .map_err(|e| e.to_string())?
    {
        LocalIpcResponse::PolicyUpdated { policy } => {
            refresh_tray_status(&app).await;
            let _ = app.emit(POLICY_EVENT, &policy);
            Ok(policy)
        }
        LocalIpcResponse::Error { error } => Err(error.message),
        _ => Err("Worker consent was not acknowledged.".into()),
    }
}

#[tauri::command]
async fn set_sharing(app: AppHandle, enabled: bool) -> Result<NodePolicyFile, String> {
    let res = send_set_sharing(&default_ipc_endpoint(), enabled).await;
    refresh_tray_status(&app).await;
    let policy = res?;
    let _ = app.emit(POLICY_EVENT, &policy);
    Ok(policy)
}

#[tauri::command]
async fn set_node_name(app: AppHandle, name: String) -> Result<NodePolicyFile, String> {
    let res = send_set_node_name(&default_ipc_endpoint(), name).await;
    refresh_tray_status(&app).await;
    let policy = res?;
    let _ = app.emit(POLICY_EVENT, &policy);
    Ok(policy)
}

#[tauri::command]
async fn update_budget(app: AppHandle, budget: NodeBudget) -> Result<NodePolicyFile, String> {
    let res = send_update_budget(&default_ipc_endpoint(), budget).await;
    refresh_tray_status(&app).await;
    let policy = res?;
    let _ = app.emit(POLICY_EVENT, &policy);
    Ok(policy)
}

#[tauri::command]
async fn control_local_node(
    app: AppHandle,
    action: NodeControlAction,
) -> Result<NodePolicyFile, String> {
    let res = send_control_local_node(&default_ipc_endpoint(), action).await;
    refresh_tray_status(&app).await;
    let policy = res?;
    let _ = app.emit(POLICY_EVENT, &policy);
    Ok(policy)
}

async fn update_offline_policy_with_dirs<F>(
    config_dir: PathBuf,
    fallback_data_dir: PathBuf,
    mutate: F,
) -> Result<NodePolicyFile, String>
where
    F: FnOnce(&mut NodePolicyFile) -> Result<(), String> + Send + 'static,
{
    tokio::task::spawn_blocking(move || {
        let policy_file = policy_path(&config_dir);
        let mut policy = if policy_file.exists() {
            load_policy(&policy_file).map_err(|e| e.to_string())?
        } else {
            default_policy(fallback_data_dir.to_string_lossy().into_owned())
        };
        mutate(&mut policy)?;
        save_policy(&policy_file, &policy).map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| e.to_string())?
}

async fn apply_quiet_hours_with_dirs(
    endpoint: &str,
    config_dir: PathBuf,
    fallback_data_dir: PathBuf,
    quiet_hours: QuietHoursPolicy,
) -> Result<NodePolicyFile, String> {
    validate_quiet_hours(&quiet_hours).map_err(|e| e.to_string())?;
    match send_ipc_request(endpoint, &LocalIpcRequest::SetQuietHours(quiet_hours)).await {
        Ok(LocalIpcResponse::PolicyUpdated { policy }) => Ok(policy),
        Ok(LocalIpcResponse::Error { error }) => Err(error.message),
        Ok(other) => Err(format!("unexpected IPC response: {other:?}")),
        Err(_) => {
            update_offline_policy_with_dirs(config_dir, fallback_data_dir, move |policy| {
                policy.quiet_hours = quiet_hours;
                Ok(())
            })
            .await
        }
    }
}

async fn apply_wol_mac_with_dirs(
    endpoint: &str,
    config_dir: PathBuf,
    fallback_data_dir: PathBuf,
    mac_address: Option<String>,
) -> Result<NodePolicyFile, String> {
    let normalized = match mac_address
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(raw) => Some(normalize_mac_address(raw).map_err(|e| e.to_string())?),
        None => None,
    };
    match send_ipc_request(
        endpoint,
        &LocalIpcRequest::SetWolMac {
            mac_address: normalized.clone(),
        },
    )
    .await
    {
        Ok(LocalIpcResponse::PolicyUpdated { policy }) => Ok(policy),
        Ok(LocalIpcResponse::Error { error }) => Err(error.message),
        Ok(other) => Err(format!("unexpected IPC response: {other:?}")),
        Err(_) => {
            update_offline_policy_with_dirs(config_dir, fallback_data_dir, move |policy| {
                policy.wol_mac_address = normalized;
                Ok(())
            })
            .await
        }
    }
}

#[tauri::command]
async fn set_quiet_hours(
    app: AppHandle,
    quiet_hours: QuietHoursPolicy,
) -> Result<NodePolicyFile, String> {
    let policy = apply_quiet_hours_with_dirs(
        &default_ipc_endpoint(),
        default_config_dir(),
        default_data_dir(),
        quiet_hours,
    )
    .await?;
    refresh_tray_status(&app).await;
    let _ = app.emit(POLICY_EVENT, &policy);
    Ok(policy)
}

#[tauri::command]
async fn set_wol_mac(
    app: AppHandle,
    mac_address: Option<String>,
) -> Result<NodePolicyFile, String> {
    let policy = apply_wol_mac_with_dirs(
        &default_ipc_endpoint(),
        default_config_dir(),
        default_data_dir(),
        mac_address,
    )
    .await?;
    refresh_tray_status(&app).await;
    let _ = app.emit(POLICY_EVENT, &policy);
    Ok(policy)
}

#[tauri::command]
async fn wake_node(device_id: String) -> Result<WakeNodeResponse, String> {
    let device_id = validate_id("device_id", &device_id)?.to_owned();
    let cfg = default_config_dir();
    let hub = tokio::task::spawn_blocking(move || load_hub_client(&cfg))
        .await
        .map_err(|e| e.to_string())??;
    hub.wake_node(&device_id).await.map_err(|e| e.to_string())
}

#[tauri::command]
async fn open_shell_session(
    app: AppHandle,
    state: tauri::State<'_, ShellSessionRegistry>,
    device_id: String,
    image: Option<String>,
) -> Result<ShellSessionInfo, String> {
    let (device_id, clean_image) = validate_shell_open_inputs(&device_id, image.as_deref())?;
    state.ensure_capacity()?;
    let cfg = default_config_dir();
    let identity = tokio::task::spawn_blocking(move || load_identity_required(&cfg))
        .await
        .map_err(|e| e.to_string())??;
    let (session, mut events) = open_remote_shell(&identity, &device_id, clean_image)
        .await
        .map_err(|e| e.to_string())?;

    let info = ShellSessionInfo {
        session_id: session.session_id.clone(),
        device_id: session.device_id.clone(),
        sandbox: session.sandbox,
    };
    if let Err(err) = state.insert(session.clone()) {
        let _ = session.close().await;
        return Err(err);
    }

    let app_handle = app.clone();
    let sid = session.session_id.clone();
    tauri::async_runtime::spawn(async move {
        let mut closed_emitted = false;
        while let Some(ev) = events.recv().await {
            match ev {
                RemoteShellEvent::Output(bytes) => {
                    let _ = app_handle.emit(
                        SHELL_OUTPUT_EVENT,
                        ShellOutputPayload {
                            session_id: sid.clone(),
                            data: String::from_utf8_lossy(&bytes).into_owned(),
                        },
                    );
                }
                RemoteShellEvent::Closed { exit_code, reason } => {
                    let _ = app_handle.emit(
                        SHELL_CLOSED_EVENT,
                        ShellClosedPayload {
                            session_id: sid.clone(),
                            exit_code,
                            reason,
                        },
                    );
                    closed_emitted = true;
                    break;
                }
            }
        }
        if let Some(reg) = app_handle.try_state::<ShellSessionRegistry>() {
            reg.remove(&sid);
        }
        if !closed_emitted {
            let _ = app_handle.emit(
                SHELL_CLOSED_EVENT,
                ShellClosedPayload {
                    session_id: sid,
                    exit_code: None,
                    reason: None,
                },
            );
        }
    });

    Ok(info)
}

#[tauri::command]
async fn send_shell_input(
    state: tauri::State<'_, ShellSessionRegistry>,
    session_id: String,
    data: String,
) -> Result<(), String> {
    let session_id = validate_id("session_id", &session_id)?.to_owned();
    if data.is_empty() {
        return Ok(());
    }
    if data.len() > 64 * 1024 {
        return Err("shell input exceeds 64 KiB frame limit".into());
    }
    let session = state
        .get(&session_id)?
        .ok_or_else(|| "shell session is closed or unknown".to_string())?;
    session
        .send_input(data.into_bytes())
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn close_shell_session(
    state: tauri::State<'_, ShellSessionRegistry>,
    session_id: String,
) -> Result<(), String> {
    let session_id = validate_id("session_id", &session_id)?.to_owned();
    if let Some(session) = state.remove(&session_id) {
        session.close().await.map_err(|e| e.to_string())?;
    }
    Ok(())
}

#[tauri::command]
async fn prune_cache(target_free_bytes: Option<u64>) -> Result<PruneCacheResult, String> {
    match send_ipc_request(
        &default_ipc_endpoint(),
        &LocalIpcRequest::PruneCache { target_free_bytes },
    )
    .await
    .map_err(|e| e.to_string())?
    {
        LocalIpcResponse::CachePruned {
            reclaimed_bytes,
            cache,
        } => Ok(PruneCacheResult {
            reclaimed_bytes,
            cache,
        }),
        LocalIpcResponse::Error { error } => Err(error.message),
        other => Err(format!("unexpected IPC response: {other:?}")),
    }
}

#[tauri::command]
async fn logout(
    app: AppHandle,
    sessions: State<'_, ApproverSessions>,
    forget_keys: bool,
) -> Result<Option<String>, String> {
    let cfg = default_config_dir();
    sessions.clear_with_cancel(&cfg).await;
    let result = logout_device(&cfg, &default_ipc_endpoint(), forget_keys)
        .await
        .map_err(|e| e.to_string());
    if result.is_ok() || forget_keys {
        notify_embedded_daemon_identity_changed(&app).await;
    } else {
        refresh_tray_status(&app).await;
    }
    result
}

async fn signup_account_with_dir(
    config_dir: &Path,
    req: SignUpDeviceRequest,
) -> Result<AuthSummary, String> {
    signup_device(config_dir, req)
        .await
        .map_err(|e| e.to_string())
}

async fn verify_account_email_with_dir(
    config_dir: &Path,
    code: zeroize::Zeroizing<String>,
) -> Result<AuthSummary, String> {
    verify_signup_email(config_dir, code.as_str())
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn sign_up_account(
    app: AppHandle,
    email: String,
    password: String,
    engine_url: String,
    hub_url: String,
    device_name: Option<String>,
    invite_code: Option<String>,
) -> Result<AuthSummary, String> {
    let summary = signup_account_with_dir(
        &default_config_dir(),
        SignUpDeviceRequest {
            email,
            password,
            engine_url,
            hub_url,
            device_name,
            invite_code,
        },
    )
    .await?;
    refresh_tray_status(&app).await;
    Ok(summary)
}

#[tauri::command]
async fn verify_account_email(
    app: AppHandle,
    sessions: State<'_, ApproverSessions>,
    code: String,
) -> Result<AuthSummary, String> {
    let cfg = default_config_dir();
    sessions.clear_with_cancel(&cfg).await;
    let code = zeroize::Zeroizing::new(code);
    let summary = verify_account_email_with_dir(&cfg, code).await?;
    notify_embedded_daemon_identity_changed(&app).await;
    Ok(summary)
}

#[tauri::command]
async fn resend_verification_email() -> Result<(), String> {
    resend_account_verification(&default_config_dir())
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn sign_in_account(
    app: AppHandle,
    sessions: State<'_, ApproverSessions>,
    email: String,
    password: String,
    engine_url: String,
    hub_url: String,
    device_name: Option<String>,
) -> Result<AuthSummary, String> {
    let cfg = default_config_dir();
    sessions.clear_with_cancel(&cfg).await;
    let summary = login_device(
        &cfg,
        LoginDeviceRequest {
            email,
            password,
            engine_url,
            hub_url,
            device_name,
        },
    )
    .await
    .map_err(|e| e.to_string())?;
    notify_embedded_daemon_identity_changed(&app).await;
    Ok(summary)
}

#[tauri::command]
async fn sign_out_account(
    app: AppHandle,
    sessions: State<'_, ApproverSessions>,
    forget_keys: Option<bool>,
) -> Result<Option<String>, String> {
    let forget = forget_keys.unwrap_or(true);
    let cfg = default_config_dir();
    sessions.clear_with_cancel(&cfg).await;
    let result = logout_device(&cfg, &default_ipc_endpoint(), forget)
        .await
        .map_err(|e| e.to_string());
    if result.is_ok() || forget {
        notify_embedded_daemon_identity_changed(&app).await;
    } else {
        refresh_tray_status(&app).await;
    }
    result
}

#[tauri::command]
async fn create_pairing_code(
    suggested_name: Option<String>,
) -> Result<CreatePairingCodeResponse, String> {
    let cfg = default_config_dir();
    let identity = tokio::task::spawn_blocking(move || load_identity_required(&cfg))
        .await
        .map_err(|e| e.to_string())??;
    let hub = HubHttpClient::new(&identity.hub_url, &identity.session_token)
        .map_err(|e| e.to_string())?;
    hub.create_pairing_code(&CreatePairingCodeRequest {
        engine_url: identity.engine_url.clone(),
        hub_url: identity.hub_url.clone(),
        account_email: identity.email.clone(),
        suggested_name,
    })
    .await
    .map_err(|e| e.to_string())
}

/// Approvals this trusted device started, by the device being approved. Held in memory only:
/// the approver's nonce never touches disk.
#[derive(Default)]
struct ApproverSessions {
    sessions: tokio::sync::Mutex<HashMap<String, ApproverSession>>,
}

impl ApproverSessions {
    async fn clear_with_cancel(&self, config_dir: &Path) {
        let drained: Vec<ApproverSession> =
            self.sessions.lock().await.drain().map(|(_, s)| s).collect();
        for session in drained {
            let _ = approval::cancel_device_approval(config_dir, &session).await;
        }
    }
}

#[tauri::command]
async fn list_account_devices() -> Result<AccountDevicesView, String> {
    approval::list_account_devices(&default_config_dir())
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn request_approval_email(
    device_id: String,
    method: approval::ops::email::MethodChoice,
) -> Result<(), String> {
    approval::ops::email::request(&default_config_dir(), &device_id, method)
        .await
        .map_err(|_| "Could not send the email.".to_owned())
}

#[tauri::command]
async fn verify_approval_email(
    app: AppHandle,
    device_id: String,
    code: String,
) -> Result<approval::ops::email::LimitedStatus, String> {
    let status = approval::ops::email::verify(&default_config_dir(), &device_id, &code)
        .await
        .map_err(|_| "Could not verify the code.".to_owned())?;
    if status.state.as_deref() == Some("trusted") {
        notify_embedded_daemon_identity_changed(&app).await;
    }
    Ok(status)
}

#[tauri::command]
async fn get_device_approval_status() -> Result<DeviceStatusView, String> {
    approval::device_approval_status(&default_config_dir())
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn accept_device_approval(app: AppHandle, sas: String) -> Result<DeviceStatusView, String> {
    let status = approval::accept_device_approval(&default_config_dir(), Some(&sas))
        .await
        .map_err(|e| e.to_string())?;
    notify_embedded_daemon_identity_changed(&app).await;
    Ok(status)
}

#[tauri::command]
async fn reject_device_approval() -> Result<(), String> {
    approval::reject_device_approval(&default_config_dir())
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn start_device_approval(
    sessions: State<'_, ApproverSessions>,
    device_id: String,
) -> Result<ApproverView, String> {
    let cfg = default_config_dir();
    let mut guard = sessions.sessions.lock().await;
    if let Some(previous) = guard.remove(&device_id) {
        let _ = approval::cancel_device_approval(&cfg, &previous).await;
    }
    let mut session = approval::start_device_approval(&cfg, &device_id)
        .await
        .map_err(|e| e.to_string())?;
    let view = match approval::poll_device_approval(&cfg, &mut session).await {
        Ok(view) => view,
        Err(error) => {
            let _ = approval::cancel_device_approval(&cfg, &session).await;
            return Err(error.to_string());
        }
    };
    guard.insert(device_id, session);
    Ok(view)
}

#[tauri::command]
async fn poll_device_approval(
    sessions: State<'_, ApproverSessions>,
    device_id: String,
) -> Result<ApproverView, String> {
    let mut guard = sessions.sessions.lock().await;
    let session = guard
        .get_mut(&device_id)
        .ok_or_else(|| "no approval in progress for that device".to_owned())?;
    match approval::poll_device_approval(&default_config_dir(), session).await {
        Ok(view) => Ok(view),
        Err(error) => {
            guard.remove(&device_id);
            Err(error.to_string())
        }
    }
}

#[tauri::command]
async fn confirm_device_approval(
    sessions: State<'_, ApproverSessions>,
    device_id: String,
) -> Result<(), String> {
    let session = sessions
        .sessions
        .lock()
        .await
        .remove(&device_id)
        .ok_or_else(|| "no approval in progress for that device".to_owned())?;
    approval::confirm_device_approval(&default_config_dir(), session)
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn cancel_device_approval(
    sessions: State<'_, ApproverSessions>,
    device_id: String,
) -> Result<(), String> {
    let Some(session) = sessions.sessions.lock().await.remove(&device_id) else {
        return Ok(());
    };
    approval::cancel_device_approval(&default_config_dir(), &session)
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn deny_device(
    sessions: State<'_, ApproverSessions>,
    device_id: String,
) -> Result<(), String> {
    let cfg = default_config_dir();
    if let Some(session) = sessions.sessions.lock().await.remove(&device_id) {
        let _ = approval::cancel_device_approval(&cfg, &session).await;
    }
    approval::deny_device(&cfg, &device_id)
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn list_fleet_nodes() -> Result<NodeListResponse, String> {
    let Some(hub) = load_optional_hub_client(&default_config_dir())? else {
        return Ok(NodeListResponse { nodes: Vec::new() });
    };
    hub.list_nodes().await.map_err(|e| e.to_string())
}

#[tauri::command]
async fn remote_control_node(device_id: String, action: NodeControlAction) -> Result<(), String> {
    let device_id = validate_id("device_id", &device_id)?;
    let hub = load_hub_client(&default_config_dir())?;
    hub.control_node(device_id, action)
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn remote_update_budget(device_id: String, budget: NodeBudget) -> Result<(), String> {
    let device_id = validate_id("device_id", &device_id)?;
    let hub = load_hub_client(&default_config_dir())?;
    hub.update_node_budget(device_id, budget)
        .await
        .map_err(|e| e.to_string())
}

async fn collect_tracked_jobs<F, Fut>(
    job_ids: Vec<String>,
    mut fetch: F,
) -> Result<Vec<JobStatusResponse>, String>
where
    F: FnMut(String) -> Fut,
    Fut: Future<Output = Result<JobStatusResponse, compute_node::NodeError>>,
{
    let mut jobs = Vec::new();
    let mut first_err: Option<String> = None;
    for job_id in job_ids.into_iter().take(MAX_TRACKED_JOBS) {
        match fetch(job_id).await {
            Ok(status) => jobs.push(status),
            Err(compute_node::NodeError::Server { status: 404, .. }) => continue,
            Err(err) => {
                if first_err.is_none() {
                    first_err = Some(err.to_string());
                }
            }
        }
    }
    if jobs.is_empty()
        && let Some(err) = first_err
    {
        return Err(err);
    }
    Ok(jobs)
}

/// Overview needs only recent state transitions. Keep the same local
/// key boundary as Jobs while fetching a single page of account summaries.
#[tauri::command]
async fn list_tracked_summaries() -> Result<Vec<compute_contracts::JobSummaryView>, String> {
    let cfg = default_config_dir();
    let hub = load_hub_client(&cfg)?;
    let policy = load_local_policy(&cfg, &default_data_dir());
    let ids = scan_saved_job_ids(Path::new(&policy.data_dir));
    if ids.is_empty() {
        return Ok(Vec::new());
    }
    let mut page = hub.list_jobs(Some(50)).await.map_err(|e| e.to_string())?;
    page.jobs.retain(|job| ids.contains(&job.job_id));
    Ok(page.jobs)
}

#[tauri::command]
async fn list_tracked_jobs() -> Result<Vec<JobStatusResponse>, String> {
    let cfg = default_config_dir();
    let Some(hub) = load_optional_hub_client(&cfg)? else {
        return Ok(Vec::new());
    };
    let policy = load_local_policy(&cfg, &default_data_dir());
    let job_ids = scan_saved_job_ids(Path::new(&policy.data_dir));
    if job_ids.is_empty() {
        return Ok(Vec::new());
    }
    collect_tracked_jobs(job_ids, |job_id| {
        let hub_ref = &hub;
        async move { hub_ref.get_job(&job_id).await }
    })
    .await
}

#[tauri::command]
async fn get_job_status(job_id: String) -> Result<JobStatusResponse, String> {
    let job_id = validate_id("job_id", &job_id)?;
    let hub = load_hub_client(&default_config_dir())?;
    hub.get_job(job_id).await.map_err(|e| e.to_string())
}

#[tauri::command]
async fn get_job_logs(job_id: String, after: Option<u64>) -> Result<DecryptedLogsPage, String> {
    let job_id = validate_id("job_id", &job_id)?;
    let cfg = default_config_dir();
    let hub = load_hub_client(&cfg)?;
    let policy = load_local_policy(&cfg, &default_data_dir());
    let job_key = load_saved_job_key(Path::new(&policy.data_dir), job_id)?
        .ok_or_else(|| format!("no saved decryption key found locally for job `{job_id}`"))?;
    let page = hub
        .get_logs(job_id, after)
        .await
        .map_err(|e| e.to_string())?;
    let entries = decrypt_log_page(job_id, &job_key, &page).map_err(|e| e.to_string())?;
    Ok(DecryptedLogsPage {
        job_id: page.job_id,
        entries,
        next_cursor: page.next_cursor,
        has_more: page.has_more,
    })
}

#[tauri::command]
async fn cancel_job(job_id: String) -> Result<(), String> {
    let job_id = validate_id("job_id", &job_id)?;
    let hub = load_hub_client(&default_config_dir())?;
    hub.cancel_job(job_id).await.map_err(|e| e.to_string())
}

#[tauri::command]
async fn get_queue_status() -> Result<QueueStatusResponse, String> {
    let Some(hub) = load_optional_hub_client(&default_config_dir())? else {
        return Ok(QueueStatusResponse::default());
    };
    hub.get_queue_status().await.map_err(|e| e.to_string())
}

#[tauri::command]
async fn pause_queue() -> Result<QueueStatusResponse, String> {
    let hub = load_hub_client(&default_config_dir())?;
    hub.pause_queue().await.map_err(|e| e.to_string())
}

#[tauri::command]
async fn resume_queue() -> Result<QueueStatusResponse, String> {
    let hub = load_hub_client(&default_config_dir())?;
    hub.resume_queue().await.map_err(|e| e.to_string())
}

#[tauri::command]
async fn set_job_priority(
    job_id: String,
    priority: JobPriority,
) -> Result<JobStatusResponse, String> {
    let job_id = validate_id("job_id", &job_id)?;
    let hub = load_hub_client(&default_config_dir())?;
    hub.set_job_priority(job_id, priority)
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn run_job(request: RunJobRequest) -> Result<JobStatusResponse, String> {
    let submit_req = SubmitEncryptedJobRequest::from(request);
    validate_single_job_request(&submit_req).map_err(|e| e.to_string())?;
    let cfg = default_config_dir();
    let fallback = default_data_dir();
    submit_encrypted_job(&cfg, &fallback, submit_req)
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn list_job_artifacts(job_id: String) -> Result<Vec<JobArtifactEntry>, String> {
    let job_id = validate_id("job_id", &job_id)?;
    let cfg = default_config_dir();
    let fallback = default_data_dir();
    fetch_job_artifacts(&cfg, &fallback, job_id)
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn download_job_artifacts(
    job_id: String,
    output_dir: String,
) -> Result<DownloadArtifactsResult, String> {
    let job_id = validate_id("job_id", &job_id)?;
    let target_dir = resolve_artifact_output_dir(job_id, &output_dir).map_err(|e| e.to_string())?;
    let cfg = default_config_dir();
    let fallback = default_data_dir();
    save_job_artifacts(&cfg, &fallback, job_id, &target_dir)
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn get_service_status() -> Result<ServiceStatusView, String> {
    let cfg = default_config_dir();
    let fallback = default_data_dir();
    tokio::task::spawn_blocking(move || {
        let policy = load_local_policy(&cfg, &fallback);
        service_status_report(Path::new(&policy.data_dir))
    })
    .await
    .map_err(|e| e.to_string())
}

#[tauri::command]
async fn set_start_on_login(enabled: bool) -> Result<ServiceStatusView, String> {
    let cfg = default_config_dir();
    let fallback = default_data_dir();
    tokio::task::spawn_blocking(move || {
        let policy = load_local_policy(&cfg, &fallback);
        let data_dir = Path::new(&policy.data_dir);
        if enabled {
            let exe = resolve_daemon_executable().map_err(|e| e.to_string())?;
            install_service(&exe, data_dir).map_err(|e| e.to_string())?;
        } else {
            uninstall_service(data_dir).map_err(|e| e.to_string())?;
        }
        Ok(service_status_report(data_dir))
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
fn list_workload_presets() -> Vec<WorkloadPresetView> {
    compute_core::workflows::workload_preset_views()
}

#[tauri::command]
fn get_mcp_config() -> McpConfigSnippet {
    let json = serde_json::json!({
        "mcpServers": {
            "orbyn-compute": {
                "command": "orbyn-compute",
                "args": ["mcp"]
            }
        }
    });
    let pretty = serde_json::to_string_pretty(&json).unwrap_or_default();
    McpConfigSnippet {
        command: "orbyn-compute".to_string(),
        args: vec!["mcp".to_string()],
        json: pretty,
    }
}

#[tauri::command]
async fn list_mcp_clients() -> Result<Vec<McpClientStatus>, String> {
    tokio::task::spawn_blocking(inspect_mcp_clients)
        .await
        .map_err(|e| e.to_string())?
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn configure_mcp_client(client_id: String) -> Result<McpClientStatus, String> {
    tokio::task::spawn_blocking(move || setup_mcp_client(&client_id))
        .await
        .map_err(|e| e.to_string())?
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn remove_mcp_client(client_id: String) -> Result<McpClientStatus, String> {
    tokio::task::spawn_blocking(move || uninstall_mcp_client(&client_id))
        .await
        .map_err(|e| e.to_string())?
        .map_err(|e| e.to_string())
}

fn app_menu<R: Runtime>(app: &AppHandle<R>) -> tauri::Result<Menu<R>> {
    let menu = Menu::new(app)?;

    #[cfg(target_os = "macos")]
    menu.append(&Submenu::with_items(
        app,
        TITLE,
        true,
        &[
            &PredefinedMenuItem::about(app, None, None)?,
            &PredefinedMenuItem::separator(app)?,
            &PredefinedMenuItem::services(app, None)?,
            &PredefinedMenuItem::separator(app)?,
            &PredefinedMenuItem::hide(app, None)?,
            &PredefinedMenuItem::hide_others(app, None)?,
            &PredefinedMenuItem::separator(app)?,
            &PredefinedMenuItem::quit(app, None)?,
        ],
    )?)?;

    #[cfg(not(target_os = "macos"))]
    menu.append(&Submenu::with_items(
        app,
        "File",
        true,
        &[
            &PredefinedMenuItem::close_window(app, None)?,
            &PredefinedMenuItem::quit(app, None)?,
        ],
    )?)?;

    menu.append(&Submenu::with_items(
        app,
        "Edit",
        true,
        &[
            &PredefinedMenuItem::undo(app, None)?,
            &PredefinedMenuItem::redo(app, None)?,
            &PredefinedMenuItem::separator(app)?,
            &PredefinedMenuItem::cut(app, None)?,
            &PredefinedMenuItem::copy(app, None)?,
            &PredefinedMenuItem::paste(app, None)?,
            &PredefinedMenuItem::select_all(app, None)?,
        ],
    )?)?;

    menu.append(&Submenu::with_items(
        app,
        "View",
        true,
        &[&PredefinedMenuItem::fullscreen(app, None)?],
    )?)?;

    menu.append(&Submenu::with_items(
        app,
        "Window",
        true,
        &[
            &PredefinedMenuItem::minimize(app, None)?,
            &PredefinedMenuItem::maximize(app, None)?,
            &PredefinedMenuItem::separator(app)?,
            &PredefinedMenuItem::close_window(app, None)?,
        ],
    )?)?;

    Ok(menu)
}

fn setup_tray(app: &tauri::App) -> tauri::Result<()> {
    let handle = app.handle();
    let open_item = MenuItem::with_id(handle, "open", "Open Orbyn Compute", true, None::<&str>)?;
    let status_item = MenuItem::with_id(
        handle,
        "status",
        "Checking node daemon...",
        false,
        None::<&str>,
    )?;
    let share_item = MenuItem::with_id(handle, "toggle_share", "Share: Off", false, None::<&str>)?;
    let pause_item = MenuItem::with_id(handle, "pause", "Pause Node", false, None::<&str>)?;
    let drain_item = MenuItem::with_id(handle, "drain", "Drain Node", false, None::<&str>)?;
    let quit_item = MenuItem::with_id(handle, "quit", "Quit", true, None::<&str>)?;

    let tray_menu = Menu::with_items(
        handle,
        &[
            &open_item,
            &PredefinedMenuItem::separator(handle)?,
            &status_item,
            &share_item,
            &pause_item,
            &drain_item,
            &PredefinedMenuItem::separator(handle)?,
            &quit_item,
        ],
    )?;

    app.manage(TrayHandles {
        status_item,
        share_item,
        pause_item,
        drain_item,
    });

    let icon = Image::from_bytes(include_bytes!("../icons/tray.png"))?;
    let builder = TrayIconBuilder::with_id("orbyn-compute-tray")
        .icon(icon)
        .tooltip("Orbyn Compute")
        .menu(&tray_menu)
        .show_menu_on_left_click(false)
        .on_menu_event(|app, event| match event.id().as_ref() {
            "open" => show_main_window(app),
            "toggle_share" => {
                tauri::async_runtime::spawn(handle_tray_toggle_share(app.clone()));
            }
            "pause" => {
                tauri::async_runtime::spawn(handle_tray_control(
                    app.clone(),
                    NodeControlAction::Pause,
                ));
            }
            "drain" => {
                tauri::async_runtime::spawn(handle_tray_control(
                    app.clone(),
                    NodeControlAction::Drain,
                ));
            }
            "quit" => {
                let app_handle = app.clone();
                tauri::async_runtime::spawn(async move {
                    if let Some(controller) = app_handle.try_state::<EmbeddedDaemonController>() {
                        controller.shutdown().await;
                    }
                    app_handle.exit(0);
                });
            }
            _ => {}
        })
        .on_tray_icon_event(|tray, event| {
            if let TrayIconEvent::Click {
                button: MouseButton::Left,
                button_state: MouseButtonState::Up,
                ..
            } = event
            {
                let app = tray.app_handle();
                show_main_window(app);
                let app_handle = app.clone();
                tauri::async_runtime::spawn(async move {
                    refresh_tray_status(&app_handle).await;
                });
            }
        });

    #[cfg(target_os = "macos")]
    let builder = builder.icon_as_template(true);

    builder.build(app)?;

    // Populate initial tray state cleanly from local IPC / policy.
    let init_app = app.handle().clone();
    tauri::async_runtime::spawn(async move {
        refresh_tray_status(&init_app).await;
    });

    Ok(())
}

pub fn run() {
    let debug = cfg!(debug_assertions);
    let builder = tauri::Builder::default()
        .plugin(
            tauri_plugin_window_state::Builder::default()
                .with_state_flags(StateFlags::all() & !StateFlags::VISIBLE)
                .build(),
        )
        .plugin(tauri_plugin_opener::init())
        .invoke_handler(tauri::generate_handler![
            show_window,
            open_link,
            get_daemon_status,
            enable_worker,
            set_sharing,
            set_node_name,
            update_budget,
            control_local_node,
            set_quiet_hours,
            set_wol_mac,
            wake_node,
            open_shell_session,
            send_shell_input,
            close_shell_session,
            prune_cache,
            logout,
            sign_up_account,
            verify_account_email,
            resend_verification_email,
            sign_in_account,
            sign_out_account,
            create_pairing_code,
            list_account_devices,
            request_approval_email,
            verify_approval_email,
            get_device_approval_status,
            accept_device_approval,
            reject_device_approval,
            start_device_approval,
            poll_device_approval,
            confirm_device_approval,
            cancel_device_approval,
            deny_device,
            list_fleet_nodes,
            remote_control_node,
            remote_update_budget,
            list_tracked_jobs,
            list_tracked_summaries,
            get_job_status,
            get_job_logs,
            cancel_job,
            get_queue_status,
            pause_queue,
            resume_queue,
            set_job_priority,
            run_job,
            list_workload_presets,
            list_job_artifacts,
            download_job_artifacts,
            get_service_status,
            set_start_on_login,
            get_mcp_config,
            list_mcp_clients,
            configure_mcp_client,
            remove_mcp_client,
        ])
        .menu(app_menu)
        .setup(move |app| {
            let url = if debug {
                WebviewUrl::External(Url::parse(DEV_URL).map_err(|e| e.to_string())?)
            } else {
                WebviewUrl::default()
            };
            let window = WebviewWindowBuilder::new(app, "main", url)
                .title(TITLE)
                .inner_size(WIDTH, HEIGHT)
                .min_inner_size(MIN_WIDTH, MIN_HEIGHT)
                .visible(false)
                .on_navigation(move |url| may_show(url, debug))
                .on_new_window(|_, _| NewWindowResponse::Deny);

            #[cfg(target_os = "macos")]
            let window = window
                .title_bar_style(TitleBarStyle::Overlay)
                .hidden_title(true)
                .traffic_light_position(tauri::LogicalPosition::new(
                    TRAFFIC_LIGHT_X,
                    TRAFFIC_LIGHT_Y,
                ));

            let boot_settled = Arc::new(AtomicBool::new(false));
            app.manage(WindowShownFlag(Arc::clone(&boot_settled)));
            app.manage(ShellSessionRegistry::default());
            app.manage(ApproverSessions::default());
            let daemon_controller = EmbeddedDaemonController::default();
            app.manage(daemon_controller.clone());
            {
                let controller = daemon_controller.clone();
                let tray_app = app.handle().clone();
                tauri::async_runtime::spawn(async move {
                    let opts = NodeDaemonOptions::for_dirs(
                        default_config_dir(),
                        default_data_dir(),
                        default_ipc_endpoint(),
                    );
                    if let Err(err) = controller.start_with_options(opts).await {
                        eprintln!("failed to start embedded node daemon: {err}");
                    }
                    refresh_tray_status(&tray_app).await;
                });
            }

            let main_win = window.build()?;
            let win_clone = main_win.clone();
            let settled_on_close = Arc::clone(&boot_settled);
            main_win.on_window_event(move |event| {
                if let WindowEvent::CloseRequested { api, .. } = event {
                    settled_on_close.store(true, Ordering::Release);
                    api.prevent_close();
                    let _ = win_clone.hide();
                }
            });

            setup_tray(app)?;

            let handle = app.handle().clone();
            let settled_fallback = Arc::clone(&boot_settled);
            std::thread::spawn(move || {
                std::thread::sleep(std::time::Duration::from_secs(3));
                if !settled_fallback.swap(true, Ordering::AcqRel)
                    && let Some(window) = handle.get_webview_window("main")
                {
                    let _ = window.show();
                }
            });
            Ok(())
        });

    match builder.build(tauri::generate_context!()) {
        Ok(app) => app.run(|app_handle, event| match event {
            #[cfg(target_os = "macos")]
            tauri::RunEvent::Reopen {
                has_visible_windows: false,
                ..
            } => {
                show_main_window(app_handle);
            }
            tauri::RunEvent::Exit => {
                if let Some(controller) = app_handle.try_state::<EmbeddedDaemonController>() {
                    let controller = (*controller).clone();
                    tauri::async_runtime::block_on(controller.shutdown());
                }
            }
            _ => {}
        }),
        Err(err) => eprintln!("failed to run Orbyn Compute desktop shell: {err}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use compute_contracts::{NodeCeiling, PolitenessMode, SandboxKind};
    use compute_node::client::{FileJobKeyStore, MemoryKeyStore};
    use compute_node::client_ops::MAX_ID_LEN;
    use compute_node::ipc::{DaemonState, serve_ipc};
    use compute_node::policy::PolicyManager;
    use std::sync::Arc;
    use tokio::sync::{RwLock, watch};
    use uuid::Uuid;

    fn test_endpoint() -> (String, Option<PathBuf>) {
        #[cfg(unix)]
        {
            let path = PathBuf::from(format!(
                "/tmp/oc-desk-{}.sock",
                &Uuid::new_v4().simple().to_string()[..12]
            ));
            (path.to_string_lossy().into_owned(), Some(path))
        }
        #[cfg(windows)]
        {
            (
                format!(r"\\.\pipe\orbyn-compute-desk-{}", Uuid::new_v4()),
                None,
            )
        }
    }

    #[test]
    fn may_show_and_is_web_link_enforce_strict_navigation_guards() {
        assert!(may_show(
            &Url::parse("tauri://localhost/").expect("url"),
            false
        ));
        assert!(may_show(
            &Url::parse("https://tauri.localhost/machine").expect("url"),
            false
        ));
        assert!(may_show(
            &Url::parse("http://localhost:5174/").expect("url"),
            true
        ));
        assert!(!may_show(
            &Url::parse("http://localhost:5174/").expect("url"),
            false
        ));
        for blocked in [
            "https://example.com/",
            "http://127.0.0.1:8080/",
            "tauri://evil.example/",
            "tauri://user:pass@localhost/",
            "tauri://localhost:9000/",
            "http://tauri.localhost:9000/",
            "https://tauri.localhost:8443/",
            "http://tauri.localhost.evil.example/",
            "https://user:pass@tauri.localhost/",
            "http://user:pass@localhost:5174/",
            "file:///etc/passwd",
            "javascript:alert(1)",
            "data:text/html,hi",
        ] {
            let parsed = Url::parse(blocked).expect("url");
            assert!(!may_show(&parsed, false), "{blocked}");
            assert!(!may_show(&parsed, true), "{blocked}");
        }

        assert!(is_web_link(
            &Url::parse("https://docs.orbyn.dev/compute").expect("url")
        ));
        assert!(is_web_link(
            &Url::parse("http://127.0.0.1:8080/health").expect("url")
        ));
        for bad in [
            "https://user:pass@example.com/",
            "javascript:alert(1)",
            "file:///tmp/secret",
            "mailto:ops@orbyn.dev",
            "tauri://localhost/",
        ] {
            assert!(!is_web_link(&Url::parse(bad).expect("url")), "{bad}");
        }
    }

    #[test]
    fn css_color_and_mcp_snippet_and_key_scan_work() {
        assert!(css_color("rgb(246, 246, 246)").is_some());
        assert!(css_color("rgba(16, 16, 16, 0.9)").is_some());
        assert!(css_color("not-a-color").is_none());

        let snippet = get_mcp_config();
        assert_eq!(snippet.command, "orbyn-compute");
        assert_eq!(snippet.args, vec!["mcp"]);
        assert!(snippet.json.contains("orbyn-compute"));

        let dir = std::env::temp_dir().join(format!("orbyn-desk-keys-{}", Uuid::new_v4()));
        let key_store = FileJobKeyStore::new(dir.join("job_keys"));
        let k1 = JobKey::generate().expect("k1");
        key_store.save_key("job_abc_1", &k1).expect("save1");
        let root_store = FileJobKeyStore::new(&dir);
        let k2 = JobKey::generate().expect("k2");
        root_store.save_key("job_abc_2", &k2).expect("save2");

        let found = scan_saved_job_ids(&dir);
        assert!(found.contains(&"job_abc_1".to_string()));
        assert!(found.contains(&"job_abc_2".to_string()));
        assert!(
            load_saved_job_key(&dir, "job_abc_1")
                .expect("load")
                .is_some()
        );
        assert!(
            load_saved_job_key(&dir, "missing_job")
                .expect("missing")
                .is_none()
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn decrypt_log_page_uses_saved_job_key_and_rejects_wrong_key() {
        use base64::Engine as _;
        use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
        use compute_contracts::{LogsPageResponse, SealedLogFrameView};

        let dir = std::env::temp_dir().join(format!("orbyn-desk-logs-{}", Uuid::new_v4()));
        let key_store = FileJobKeyStore::new(&dir);
        let job_id = "job_log_test_1";
        let job_key = JobKey::generate().expect("job key");
        key_store.save_key(job_id, &job_key).expect("save key");

        let sealed = job_key
            .seal_log_frame(job_id, "shard-0", 7, 1, b"compiling compute-core...\n")
            .expect("seal log frame");
        let page = LogsPageResponse {
            job_id: job_id.to_string(),
            frames: vec![SealedLogFrameView {
                cursor: 1,
                shard_id: "shard-0".to_string(),
                lease_id: 7,
                seq: 1,
                sealed_frame_b64: B64.encode(sealed.to_bytes()),
            }],
            next_cursor: Some(1),
            has_more: false,
        };

        let loaded_key = load_saved_job_key(&dir, job_id)
            .expect("load")
            .expect("present");
        let entries = decrypt_log_page(job_id, &loaded_key, &page).expect("decrypt");
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].text, "compiling compute-core...\n");

        let wrong_key = JobKey::generate().expect("wrong key");
        assert!(decrypt_log_page(job_id, &wrong_key, &page).is_err());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn ipc_enforces_client_role_refusal_and_ceiling_clamping() {
        let dir = std::env::temp_dir().join(format!("orbyn-desk-ipc-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).expect("mkdir");
        let policy_file = NodePolicyFile {
            schema_version: 1,
            role: DeviceRole::Client,
            ceiling: NodeCeiling {
                schema_version: 1,
                max_cpu_cores: 4,
                max_memory_bytes: 8 * 1024 * 1024 * 1024,
                max_sandbox: SandboxKind::Container,
                ..NodeCeiling::default()
            },
            active_budget: NodeBudget {
                sharing_enabled: false,
                ..NodeBudget::default()
            },
            sharing_enabled: false,
            data_dir: dir.to_string_lossy().into_owned(),
            node_name: None,
            ..NodePolicyFile::default()
        };
        let policy_mgr =
            PolicyManager::from_policy(dir.join("node-policy.toml"), policy_file).expect("policy");
        let cache = CasStore::open(&dir).expect("cas");
        let keystore = Arc::new(MemoryKeyStore::default());
        let (shutdown_tx, shutdown_rx) = watch::channel(false);

        let state = DaemonState {
            policy: policy_mgr.clone(),
            cache,
            keystore,
            node_status: Arc::new(RwLock::new(NodeStatus::Paused)),
            docker_available: false,
            shutdown_tx: shutdown_tx.clone(),
            worker: Arc::new(RwLock::new(None)),
            identity_reload: None,
        };

        let (endpoint, sock_file) = test_endpoint();
        let ep_srv = endpoint.clone();
        let srv_task = tokio::spawn(async move { serve_ipc(&ep_srv, state, shutdown_rx).await });
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;

        // 1. Offline status check against non-existent IPC endpoint must gracefully return running=false.
        let (missing_endpoint, _) = test_endpoint();
        let offline = fetch_daemon_status(&missing_endpoint, &dir, &dir).await;
        assert!(!offline.running);
        assert_eq!(offline.status, NodeStatus::Offline);

        // 2. Client role refuses enabling sharing over IPC.
        let status = fetch_daemon_status(&endpoint, &dir, &dir).await;
        assert!(status.running);
        assert_eq!(status.role, DeviceRole::Client);
        assert!(send_set_sharing(&endpoint, true).await.is_err());

        // 3. Upgrade local role to Both and verify SetSharing(true) succeeds and UpdateBudget clamps.
        let new_ceiling = NodeCeiling {
            schema_version: 1,
            max_cpu_cores: 4,
            max_memory_bytes: 8 * 1024 * 1024 * 1024,
            max_sandbox: SandboxKind::Container,
            ..NodeCeiling::default()
        };
        policy_mgr
            .update_local_ceiling(DeviceRole::Both, new_ceiling.clone(), Some(false), None)
            .await
            .expect("upgrade role");

        let enabled = send_set_sharing(&endpoint, true)
            .await
            .expect("both role enables sharing");
        assert!(enabled.sharing_enabled);
        assert_eq!(enabled.role, DeviceRole::Both);

        let over_budget = NodeBudget {
            sharing_enabled: true,
            politeness_mode: PolitenessMode::Dedicated,
            max_cpu_cores: 64,
            max_cpu_percent: 100,
            max_memory_bytes: 256 * 1024 * 1024 * 1024,
            gpu_enabled: true,
            max_storage_bytes: 500 * 1024 * 1024 * 1024,
            sandbox: SandboxKind::Process,
            allow_bridge_network: true,
            free_cpu_cores: 64,
            free_memory_bytes: 256 * 1024 * 1024 * 1024,
            ..NodeBudget::default()
        };
        let clamped = send_update_budget(&endpoint, over_budget)
            .await
            .expect("clamped budget");
        assert_eq!(clamped.active_budget.max_cpu_cores, 4);
        assert_eq!(
            clamped.active_budget.max_cpu_percent,
            new_ceiling.max_cpu_percent
        );
        assert_eq!(
            clamped.active_budget.max_memory_bytes,
            8 * 1024 * 1024 * 1024
        );
        assert_eq!(
            clamped.active_budget.max_storage_bytes,
            new_ceiling.max_storage_bytes
        );
        assert_eq!(clamped.active_budget.sandbox, SandboxKind::Container);
        assert!(!clamped.active_budget.gpu_enabled);
        assert!(!clamped.active_budget.allow_bridge_network);
        assert_ne!(
            clamped.active_budget.politeness_mode,
            PolitenessMode::Dedicated
        );

        let paused = send_control_local_node(&endpoint, NodeControlAction::Pause)
            .await
            .expect("pause");
        assert!(!paused.sharing_enabled);

        let resumed = send_control_local_node(&endpoint, NodeControlAction::Resume)
            .await
            .expect("resume");
        assert!(resumed.sharing_enabled);

        let drained = send_control_local_node(&endpoint, NodeControlAction::Drain)
            .await
            .expect("drain");
        assert!(!drained.sharing_enabled);

        assert!(send_set_node_name(&endpoint, "   ".into()).await.is_err());
        assert!(send_set_node_name(&endpoint, "a".repeat(65)).await.is_err());
        assert!(
            send_set_node_name(&endpoint, "bad\nname".into())
                .await
                .is_err()
        );
        let renamed = send_set_node_name(&endpoint, "  studio-m4  ".into())
            .await
            .expect("rename");
        assert_eq!(renamed.node_name.as_deref(), Some("studio-m4"));
        let status_after = fetch_daemon_status(&endpoint, &dir, &dir).await;
        assert_eq!(status_after.node_name.as_deref(), Some("studio-m4"));

        let _ = shutdown_tx.send(true);
        let _ = srv_task.await;
        if let Some(p) = sock_file {
            let _ = std::fs::remove_file(p);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn ipc_id_validation_rejects_traversal_query_fragment_empty_and_overlong() {
        assert!(is_valid_id("job_0194-alpha"));
        assert!(is_valid_id("dev_01"));
        assert!(is_valid_id(&"a".repeat(MAX_ID_LEN)));

        let overlong = "a".repeat(MAX_ID_LEN + 1);
        for bad in [
            "",
            "..",
            "../admin",
            "job/123",
            "job?foo=1",
            "job#frag",
            "job 123",
            "job%2f123",
            "job\\123",
            overlong.as_str(),
        ] {
            assert!(!is_valid_id(bad), "expected invalid id: {bad:?}");
            let err_ctrl = remote_control_node(bad.to_string(), NodeControlAction::Pause)
                .await
                .expect_err("remote_control_node must reject invalid device_id");
            assert!(err_ctrl.contains("invalid device_id"), "{err_ctrl}");

            let err_budget = remote_update_budget(bad.to_string(), NodeBudget::default())
                .await
                .expect_err("remote_update_budget must reject invalid device_id");
            assert!(err_budget.contains("invalid device_id"), "{err_budget}");

            let err_status = get_job_status(bad.to_string())
                .await
                .expect_err("get_job_status must reject invalid job_id");
            assert!(err_status.contains("invalid job_id"), "{err_status}");

            let err_logs = get_job_logs(bad.to_string(), None)
                .await
                .expect_err("get_job_logs must reject invalid job_id");
            assert!(err_logs.contains("invalid job_id"), "{err_logs}");

            let err_cancel = cancel_job(bad.to_string())
                .await
                .expect_err("cancel_job must reject invalid job_id");
            assert!(err_cancel.contains("invalid job_id"), "{err_cancel}");

            let err_prio = set_job_priority(bad.to_string(), JobPriority::Interactive)
                .await
                .expect_err("set_job_priority must reject invalid job_id");
            assert!(err_prio.contains("invalid job_id"), "{err_prio}");
        }
    }

    #[test]
    fn tray_status_and_control_guards_preserve_revoked_draining_and_offline() {
        let dir = std::env::temp_dir().join(format!("orbyn-desk-tray-{}", Uuid::new_v4()));
        let mut status = build_offline_status(&dir, &dir);
        assert!(!can_control_local_node(&status));
        assert_eq!(
            tray_status_label(
                status.running,
                status.role,
                status.status,
                status.sharing_enabled
            ),
            "Daemon offline (local-only)"
        );

        status.running = true;
        status.role = DeviceRole::Both;
        status.status = NodeStatus::Revoked;
        status.sharing_enabled = false;
        assert!(!can_control_local_node(&status));
        assert_eq!(
            tray_status_label(true, DeviceRole::Both, NodeStatus::Revoked, false),
            "Node: Revoked"
        );

        status.role = DeviceRole::Client;
        status.status = NodeStatus::Paused;
        assert!(!can_control_local_node(&status));
        assert_eq!(
            tray_status_label(true, DeviceRole::Client, NodeStatus::Paused, false),
            "Role: Client (sharing disabled)"
        );

        status.role = DeviceRole::Both;
        status.status = NodeStatus::Draining;
        assert!(can_control_local_node(&status));
        assert_eq!(
            tray_status_label(true, DeviceRole::Both, NodeStatus::Draining, false),
            "Node: Draining"
        );
    }

    #[tokio::test]
    async fn collect_tracked_jobs_caps_to_50_and_tolerates_individual_errors() {
        use compute_contracts::{FailurePolicy, JobKind, JobPriority, JobState, RetryPolicy};

        let sample_job = |job_id: String| JobStatusResponse {
            job_id,
            submitter_device_id: "dev_local".to_string(),
            state: JobState::Completed,
            kind: JobKind::Single,
            priority: JobPriority::Interactive,
            retry_policy: RetryPolicy::Idempotent,
            failure_policy: FailurePolicy::FailFast,
            manifest_digest: None,
            sealed_manifest: String::new(),
            manifest: None,
            wrapped_keys: Vec::new(),
            shards: Vec::new(),
            created_at: "2026-12-06T00:00:00Z".to_string(),
            completed_at: None,
        };

        // 65 saved keys -> capped to MAX_TRACKED_JOBS (50), skipping 404 and per-job 500 errors.
        let ids: Vec<String> = (0..65).map(|i| format!("job_{i:03}")).collect();
        let mut seen = Vec::new();
        let result = collect_tracked_jobs(ids, |id| {
            seen.push(id.clone());
            async move {
                if id == "job_001" {
                    Err(compute_node::NodeError::Server {
                        status: 404,
                        code: "not_found".to_string(),
                        message: "not found".to_string(),
                    })
                } else if id == "job_002" {
                    Err(compute_node::NodeError::Server {
                        status: 500,
                        code: "internal_error".to_string(),
                        message: "transient error".to_string(),
                    })
                } else {
                    Ok(sample_job(id))
                }
            }
        })
        .await
        .expect("partial errors must not fail the whole list");

        assert_eq!(seen.len(), MAX_TRACKED_JOBS);
        assert_eq!(result.len(), MAX_TRACKED_JOBS - 2);
        assert!(
            result
                .iter()
                .all(|j| j.job_id != "job_001" && j.job_id != "job_002")
        );

        // If every non-404 fetch fails, propagate the error.
        let all_fail =
            collect_tracked_jobs(vec!["job_a".to_string(), "job_b".to_string()], |_| async {
                Err(compute_node::NodeError::Server {
                    status: 503,
                    code: "service_unavailable".to_string(),
                    message: "hub unavailable".to_string(),
                })
            })
            .await;
        assert!(all_fail.is_err());
    }

    #[tokio::test]
    async fn unit8_ipc_validation_and_service_status_serialization() {
        // 1. run_job rejects empty/blank command, bad target_device_id, and missing/non-dir sync_dir.
        let empty_cmd = run_job(RunJobRequest {
            command: Vec::new(),
            image: None,
            sync_dir: None,
            priority: JobPriority::Batch,
            target_device_id: None,
            timeout_secs: None,
            requires_gpu: false,
            min_vram_gib: None,
        })
        .await
        .expect_err("empty command must fail");
        assert!(empty_cmd.contains("command cannot be empty"), "{empty_cmd}");

        let bad_target = run_job(RunJobRequest {
            command: vec!["echo".into(), "ok".into()],
            image: Some("alpine:3.20".into()),
            sync_dir: None,
            priority: JobPriority::Interactive,
            target_device_id: Some("../bad-node".into()),
            timeout_secs: Some(60),
            requires_gpu: false,
            min_vram_gib: None,
        })
        .await
        .expect_err("bad target_device_id must fail");
        assert!(
            bad_target.contains("invalid target_device_id"),
            "{bad_target}"
        );

        let excessive_vram = run_job(RunJobRequest {
            command: vec!["python3".into()],
            image: Some("pytorch/pytorch:2.6.0-cuda12.4-cudnn9-runtime".into()),
            sync_dir: None,
            priority: JobPriority::Interactive,
            target_device_id: None,
            timeout_secs: None,
            requires_gpu: true,
            min_vram_gib: Some(2048),
        })
        .await
        .expect_err("min_vram_gib > 1024 must fail");
        assert!(
            excessive_vram.contains("1024"),
            "unexpected vram error: {excessive_vram}"
        );

        let missing_sync = run_job(RunJobRequest {
            command: vec!["echo".into()],
            image: None,
            sync_dir: Some(
                std::env::temp_dir()
                    .join(format!("nonexistent-sync-{}", Uuid::new_v4()))
                    .to_string_lossy()
                    .into_owned(),
            ),
            priority: JobPriority::Background,
            target_device_id: None,
            timeout_secs: None,
            requires_gpu: false,
            min_vram_gib: None,
        })
        .await
        .expect_err("missing sync_dir must fail");
        assert!(missing_sync.contains("does not exist"), "{missing_sync}");

        // 2. list_job_artifacts & download_job_artifacts enforce job_id & output_dir path guards.
        for bad_id in ["", "../escape", "job/slash", "job?q=1"] {
            let err_list = list_job_artifacts(bad_id.to_string())
                .await
                .expect_err("invalid job_id must fail list_job_artifacts");
            assert!(err_list.contains("invalid job_id"), "{err_list}");

            let err_dl = download_job_artifacts(bad_id.to_string(), "/tmp/out".to_string())
                .await
                .expect_err("invalid job_id must fail download_job_artifacts");
            assert!(err_dl.contains("invalid job_id"), "{err_dl}");
        }

        assert!(resolve_artifact_output_dir("job_ok_1", "../outside").is_err());
        assert!(resolve_artifact_output_dir("job_ok_1", "bad\0dir").is_err());
        let resolved_default =
            resolve_artifact_output_dir("job_ok_1", "   ").expect("default downloads dir");
        assert!(
            resolved_default.file_name().and_then(|n| n.to_str()) == Some("orbyn-compute-job_ok_1"),
            "{resolved_default:?}"
        );

        // 3. ServiceStatusView serialization includes installed, platform, detail.
        let view = ServiceStatusView {
            installed: true,
            platform: "launchd".into(),
            detail: "installed (launchd: /tmp/dev.orbyn.compute.plist)".into(),
        };
        let json = serde_json::to_value(&view).expect("serialize service status");
        assert_eq!(json["installed"], true);
        assert_eq!(json["platform"], "launchd");
        assert_eq!(
            json["detail"],
            "installed (launchd: /tmp/dev.orbyn.compute.plist)"
        );

        let _ = FileJobKeyStore::new(std::env::temp_dir());
    }

    #[tokio::test]
    async fn unit9_mcp_commands_reject_unknown_client_and_list_clients() {
        let clients = list_mcp_clients().await.expect("list mcp clients");
        assert_eq!(clients.len(), 4);
        assert!(clients.iter().any(|c| c.id == "claude_desktop"));
        assert!(clients.iter().any(|c| c.id == "cursor"));
        assert!(clients.iter().any(|c| c.id == "windsurf"));
        assert!(clients.iter().any(|c| c.id == "antigravity"));

        let bad_cfg = configure_mcp_client("not_a_real_client".into())
            .await
            .expect_err("unknown client must fail");
        assert!(bad_cfg.contains("unsupported MCP client"), "{bad_cfg}");

        let bad_rm = remove_mcp_client("not_a_real_client".into())
            .await
            .expect_err("unknown client remove must fail");
        assert!(bad_rm.contains("unsupported MCP client"), "{bad_rm}");
    }

    #[tokio::test]
    async fn unit10_quiet_hours_wol_and_wake_validation() {
        let dir = std::env::temp_dir().join(format!("orbyn-u10-tauri-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).expect("mkdir");
        let missing_ipc = dir.join("missing.sock").to_string_lossy().into_owned();

        // Reject out-of-range quiet hours (> 23).
        let bad_qh = apply_quiet_hours_with_dirs(
            &missing_ipc,
            dir.clone(),
            dir.join("data"),
            QuietHoursPolicy {
                enabled: true,
                start_hour: 24,
                end_hour: 7,
            },
        )
        .await
        .expect_err("hour 24 must fail");
        assert!(bad_qh.contains("0 and 23"), "{bad_qh}");

        let ok_qh = apply_quiet_hours_with_dirs(
            &missing_ipc,
            dir.clone(),
            dir.join("data"),
            QuietHoursPolicy {
                enabled: true,
                start_hour: 22,
                end_hour: 7,
            },
        )
        .await
        .expect("valid quiet hours persisted");
        assert!(ok_qh.quiet_hours.enabled);
        assert_eq!(ok_qh.quiet_hours.start_hour, 22);
        assert_eq!(ok_qh.quiet_hours.end_hour, 7);

        // Reject invalid / broadcast MACs; normalize valid dash-separated MAC.
        assert!(
            apply_wol_mac_with_dirs(
                &missing_ipc,
                dir.clone(),
                dir.join("data"),
                Some("FF:FF:FF:FF:FF:FF".into()),
            )
            .await
            .is_err()
        );
        let ok_mac = apply_wol_mac_with_dirs(
            &missing_ipc,
            dir.clone(),
            dir.join("data"),
            Some("aa-bb-cc-dd-ee-11".into()),
        )
        .await
        .expect("valid mac saved");
        assert_eq!(ok_mac.wol_mac_address.as_deref(), Some("AA:BB:CC:DD:EE:11"));

        // wake_node rejects invalid/traversal device_id before touching keystore.
        for bad_id in ["", "../escape", "dev/1", "dev?x=1"] {
            let err = wake_node(bad_id.to_string())
                .await
                .expect_err("bad device_id must fail");
            assert!(err.contains("invalid device_id"), "{err}");
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn unit11_shell_ipc_validation_and_registry() {
        assert!(validate_shell_open_inputs("", None).is_err());
        assert!(validate_shell_open_inputs("../bad", None).is_err());
        assert!(validate_shell_open_inputs("dev-1", Some("--privileged")).is_err());
        let (dev, img) = validate_shell_open_inputs("dev-1", Some("  alpine:3.20  ")).expect("ok");
        assert_eq!(dev, "dev-1");
        assert_eq!(img.as_deref(), Some("alpine:3.20"));

        let (_dev2, empty_img) = validate_shell_open_inputs("dev-1", Some("   ")).expect("empty");
        assert_eq!(empty_img, None);

        let registry = ShellSessionRegistry::default();
        assert!(registry.ensure_capacity().is_ok());
    }

    #[tokio::test]
    async fn unit14_signup_and_verify_account_email_validation() {
        use compute_node::client::{FilePendingSignupStore, PendingSignupIdentity};

        let dir = std::env::temp_dir().join(format!("orbyn-tauri-unit14-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).expect("mkdir");

        // Invalid email, empty password, and non-loopback http hub URL fail before network calls.
        let bad_email = signup_account_with_dir(
            &dir,
            SignUpDeviceRequest {
                email: "not-valid".into(),
                password: "secret".into(),
                engine_url: "https://api.orbyn.dev".into(),
                hub_url: "https://compute.orbyn.dev".into(),
                device_name: None,
                invite_code: None,
            },
        )
        .await
        .expect_err("bad email must fail");
        assert!(bad_email.contains("email"), "{bad_email}");

        let bad_hub = signup_account_with_dir(
            &dir,
            SignUpDeviceRequest {
                email: "dev@orbyn.dev".into(),
                password: "secret".into(),
                engine_url: "https://api.orbyn.dev".into(),
                hub_url: "http://evil.example.com".into(),
                device_name: None,
                invite_code: Some("INV-1".into()),
            },
        )
        .await
        .expect_err("non-loopback http must fail");
        assert!(bad_hub.contains("https"), "{bad_hub}");

        // Verification rejects empty/oversized code and reports missing pending signup cleanly.
        let empty_code = verify_account_email_with_dir(&dir, zeroize::Zeroizing::new("   ".into()))
            .await
            .expect_err("empty code must fail");
        assert!(empty_code.contains("verification code"), "{empty_code}");

        let missing_pending =
            verify_account_email_with_dir(&dir, zeroize::Zeroizing::new("K7QM-R4TW".into()))
                .await
                .expect_err("missing pending signup must fail");
        assert!(
            missing_pending.contains("no pending account sign-up"),
            "{missing_pending}"
        );

        // build_offline_status surfaces pending_signup_email when pending-signup.json exists.
        FilePendingSignupStore::new(dir.join("pending-signup.json"))
            .save(&PendingSignupIdentity {
                signup_id: "signup-1".into(),
                email: "pending@orbyn.dev".into(),
                device_name: "mac-local".into(),
                engine_url: "https://api.orbyn.dev".into(),
                hub_url: "https://compute.orbyn.dev".into(),
                device_keys_b64: "c2VjcmV0".into(),
            })
            .expect("save pending");
        let status = build_offline_status(&dir, &dir.join("data"));
        assert!(!status.auth.logged_in);
        assert_eq!(
            status.auth.pending_signup_email.as_deref(),
            Some("pending@orbyn.dev")
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn unit15_embedded_daemon_controller_starts_serves_ipc_and_shuts_down() {
        let dir = std::env::temp_dir().join(format!("orbyn-tauri-daemon-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).expect("mkdir");
        let (endpoint, sock_file) = test_endpoint();

        let controller = EmbeddedDaemonController::default();
        let mut opts =
            NodeDaemonOptions::for_dirs(dir.join("config"), dir.join("data"), endpoint.clone());
        opts.docker_available = Some(false);
        controller
            .start_with_options(opts)
            .await
            .expect("embedded daemon starts cleanly");

        let status = fetch_daemon_status(&endpoint, &dir.join("config"), &dir.join("data")).await;
        assert!(status.running, "embedded daemon must answer IPC status");

        // Identity reload notification without an active login stays harmless and responsive.
        controller.notify_identity_changed().await;

        controller.shutdown().await;
        // Repeated shutdown is idempotent.
        controller.shutdown().await;

        let after = fetch_daemon_status(&endpoint, &dir.join("config"), &dir.join("data")).await;
        assert!(!after.running, "embedded daemon must stop on shutdown");

        if let Some(p) = sock_file {
            let _ = std::fs::remove_file(format!("{}.lock", p.display()));
            let _ = std::fs::remove_file(p);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn unit15_embedded_daemon_controller_shutdown_during_startup_and_concurrent_shutdown() {
        let dir = std::env::temp_dir().join(format!("orbyn-tauri-race-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).expect("mkdir");
        let (endpoint, sock_file) = test_endpoint();

        let controller = EmbeddedDaemonController::default();
        let mut opts =
            NodeDaemonOptions::for_dirs(dir.join("config"), dir.join("data"), endpoint.clone());
        opts.docker_available = Some(false);

        let start_ctrl = controller.clone();
        let start_task = tokio::spawn(async move { start_ctrl.start_with_options(opts).await });
        tokio::task::yield_now().await;

        let s1 = controller.clone();
        let s2 = controller.clone();
        let ((), (), start_res) = tokio::join!(s1.shutdown(), s2.shutdown(), start_task);
        start_res.expect("join start task").expect("start result");

        let after = fetch_daemon_status(&endpoint, &dir.join("config"), &dir.join("data")).await;
        assert!(
            !after.running,
            "daemon must not remain alive after shutdown during startup"
        );

        if let Some(p) = sock_file {
            let _ = std::fs::remove_file(format!("{}.lock", p.display()));
            let _ = std::fs::remove_file(p);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn lists_all_curated_workload_presets_and_initializes_warm_cache_status() {
        use compute_contracts::{CacheEcosystem, PresetCategory};

        let presets = list_workload_presets();
        assert_eq!(presets.len(), 10);
        let ids: Vec<&str> = presets.iter().map(|p| p.id.as_str()).collect();
        assert_eq!(
            ids,
            vec![
                "rust-check",
                "rust-test",
                "web-check",
                "web-test",
                "playwright-e2e",
                "python-test",
                "go-test",
                "whisper-transcribe",
                "pytorch-cuda",
                "llama-cpp-batch",
            ]
        );
        assert_eq!(
            presets
                .iter()
                .filter(|p| p.category == PresetCategory::BuildTest)
                .count(),
            7
        );
        assert_eq!(
            presets
                .iter()
                .filter(|p| p.category == PresetCategory::AiBatch)
                .count(),
            3
        );
        let web_test = presets
            .iter()
            .find(|p| p.id == "web-test")
            .expect("web-test preset");
        assert!(web_test.aliases.iter().any(|a| a == "node-vitest"));
        assert_eq!(web_test.cache_ecosystems, vec![CacheEcosystem::Node]);

        let cache = empty_cache_status(&NodePolicyFile::default());
        assert_eq!(cache.warm_cache_bytes, 0);
        assert_eq!(cache.warm_cache_entries, 0);
        assert_eq!(cache.warm_cache_pinned, 0);
    }
}
