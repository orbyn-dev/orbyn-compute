//! Cross-OS local daemon IPC server and client (`0600` Unix socket / Windows Named Pipe).

use std::path::Path;
use std::sync::Arc;

use chrono::Timelike as _;
use compute_contracts::{
    ApiError, AuthStatusView, DaemonStatusView, LocalIpcRequest, LocalIpcResponse,
    NodeControlAction, NodeStatus,
};
use compute_core::policy::is_within_quiet_hours;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::{Notify, RwLock, oneshot, watch};

use crate::cache::CasStore;
use crate::client::{FilePendingSignupStore, KeyStore};
use crate::error::NodeError;
use crate::platform::{
    clamp_budget_to_host, probe_capabilities, set_restrictive_file_permissions,
    telemetry_history_snapshot,
};
use crate::policy::{PolicyManager, effective_node_name};
use crate::worker::WorkerRuntime;

const MAX_IPC_FRAME_BYTES: usize = 256 * 1024;

/// Shared daemon state served over local IPC.
#[derive(Clone)]
pub struct DaemonState {
    pub policy: PolicyManager,
    pub cache: CasStore,
    pub keystore: Arc<dyn KeyStore>,
    pub node_status: Arc<RwLock<NodeStatus>>,
    pub docker_available: bool,
    pub shutdown_tx: watch::Sender<bool>,
    pub worker: Arc<RwLock<Option<WorkerRuntime>>>,
    pub identity_reload: Option<Arc<Notify>>,
}

/// Only the local daemon can change this client into a worker. Bind consent to
/// the reviewed identity and require fresh proof before persisting that change.
async fn enable_worker(
    state: &DaemonState,
    account_id: &str,
    device_id: &str,
    budget: compute_contracts::NodeBudget,
) -> Result<compute_contracts::NodePolicyFile, NodeError> {
    let id = state.keystore.load()?.ok_or(NodeError::NotSignedIn)?;
    if id.account_id != account_id || id.device_id != device_id || id.session_token.is_empty() {
        return Err(NodeError::NotSignedIn);
    }
    let policy = state.policy.snapshot().await;
    if state
        .cache
        .disk_pressure(policy.ceiling.min_free_disk_bytes)
    {
        return Err(NodeError::InvalidInput(
            "Free disk space before sharing.".into(),
        ));
    }
    if (!budget.sandbox.is_permitted_by(policy.ceiling.max_sandbox))
        || (budget.sandbox == compute_contracts::SandboxKind::Container && !state.docker_available)
    {
        return Err(NodeError::InvalidInput(
            "A container runtime is required for this budget.".into(),
        ));
    }
    let client = crate::client::HttpEngineClient::new(&id.engine_url)?;
    let bytes = client
        .authed_request(
            reqwest::Method::GET,
            "/v1/devices/current",
            &id.session_token,
            None,
        )
        .await?;
    let current: crate::approval::wire::CurrentDevice = serde_json::from_slice(&bytes)?;
    if !current.device.current
        || !current.device.is_trusted()
        || current.device.id != device_id
        || crate::approval::protocol::device_public(&current.device)
            != Some(id.decode_keys()?.public())
    {
        return Err(NodeError::NotSignedIn);
    }
    let mut status = state.node_status.write().await;
    if *status == NodeStatus::Revoked {
        return Err(NodeError::NotSignedIn);
    }
    let worker = state.worker.read().await;
    let runtime = worker.as_ref().ok_or(NodeError::NotSignedIn)?;
    if runtime.identity != id || state.keystore.load()?.as_ref() != Some(&id) {
        return Err(NodeError::NotSignedIn);
    }
    let reload = state
        .identity_reload
        .as_ref()
        .ok_or_else(|| NodeError::InvalidInput("Worker reconnect unavailable.".into()))?;
    let policy = state
        .policy
        .enable_worker(id.worker_owner()?, budget)
        .await?;
    *status = NodeStatus::Ready;
    // A role change requires a fresh signed handshake. Heartbeats only carry the budget.
    reload.notify_one();
    Ok(policy)
}

/// Processes a single [`LocalIpcRequest`] against local daemon state.
pub async fn handle_ipc_request(req: LocalIpcRequest, state: &DaemonState) -> LocalIpcResponse {
    match req {
        LocalIpcRequest::GetDaemonStatus => {
            let policy = state.policy.snapshot().await;
            let cache_res = state.cache.status(
                policy.ceiling.max_storage_bytes,
                policy.ceiling.min_free_disk_bytes,
            );
            let cache = match cache_res {
                Ok(c) => c,
                Err(e) => {
                    return LocalIpcResponse::Error {
                        error: ApiError::new("cache_error", e.to_string()),
                    };
                }
            };
            let docker_available = state.docker_available;
            let warm_digests = {
                let worker_guard = state.worker.read().await;
                worker_guard
                    .as_ref()
                    .map(|w| w.warm_ring_digests())
                    .unwrap_or_default()
            };
            let disk_pressure = cache.disk_pressure;
            let mut caps = match tokio::task::spawn_blocking(move || {
                probe_capabilities(docker_available, warm_digests, disk_pressure)
            })
            .await
            {
                Ok(caps) => caps,
                Err(e) => {
                    return LocalIpcResponse::Error {
                        error: ApiError::new("probe_error", e.to_string()),
                    };
                }
            };
            let active_budget = clamp_budget_to_host(&policy.active_budget, &caps);
            let auth = load_auth_view(state.keystore.as_ref());
            let status = match *state.node_status.read().await {
                NodeStatus::Ready if !policy.sharing_enabled => NodeStatus::Paused,
                NodeStatus::Paused if policy.sharing_enabled => NodeStatus::Ready,
                status => status,
            };
            let active_leases = {
                let worker_guard = state.worker.read().await;
                match worker_guard.as_ref() {
                    Some(w) => match w.active_lease_refs() {
                        Ok(leases) => leases,
                        Err(e) => {
                            return LocalIpcResponse::Error {
                                error: ApiError::new("worker_error", e.to_string()),
                            };
                        }
                    },
                    None => Vec::new(),
                }
            };
            caps.active_lease_count = Some(u32::try_from(active_leases.len()).unwrap_or(u32::MAX));
            let local_hour = chrono::Local::now().hour() as u8;
            caps.in_quiet_hours = is_within_quiet_hours(&policy.quiet_hours, local_hour);
            caps.wol_mac_address = policy.wol_mac_address.clone();
            caps.allow_shell = policy.ceiling.allow_shell;
            let telemetry_history = telemetry_history_snapshot();
            let node_name = Some(effective_node_name(
                policy.node_name.as_deref(),
                auth.device_name.as_deref(),
            ));
            LocalIpcResponse::DaemonStatus {
                status: Box::new(DaemonStatusView {
                    running: true,
                    node_name,
                    role: policy.role,
                    status,
                    sharing_enabled: policy.sharing_enabled,
                    ceiling: policy.ceiling,
                    active_budget,
                    capabilities: caps,
                    cache,
                    auth,
                    active_leases,
                    quiet_hours: policy.quiet_hours,
                    telemetry_history,
                }),
            }
        }
        LocalIpcRequest::EnableWorker {
            account_id,
            device_id,
            budget,
        } => match enable_worker(state, &account_id, &device_id, budget).await {
            Ok(policy) => LocalIpcResponse::PolicyUpdated { policy },
            Err(_) => LocalIpcResponse::Error {
                error: ApiError::new(
                    "worker_unavailable",
                    "Cannot enable sharing. Check sign-in, the worker connection and runtime, then review limits again.",
                ),
            },
        },
        LocalIpcRequest::SetSharing { enabled } => match state.policy.set_sharing(enabled).await {
            Ok(policy) => {
                let mut st = state.node_status.write().await;
                if policy.sharing_enabled {
                    *st = NodeStatus::Ready;
                } else {
                    *st = NodeStatus::Paused;
                    if let Some(w) = state.worker.read().await.as_ref() {
                        w.cancel_all_leases();
                        w.close_all_shells();
                    }
                }
                if let Some(w) = state.worker.read().await.as_ref() {
                    w.trigger_heartbeat();
                }
                LocalIpcResponse::PolicyUpdated { policy }
            }
            Err(e) => LocalIpcResponse::Error {
                error: ApiError::new("policy_error", e.to_string()),
            },
        },
        LocalIpcRequest::SetNodeName { name } => match state.policy.set_node_name(&name).await {
            Ok(policy) => {
                if let Some(w) = state.worker.read().await.as_ref() {
                    w.trigger_heartbeat();
                }
                LocalIpcResponse::PolicyUpdated { policy }
            }
            Err(e) => LocalIpcResponse::Error {
                error: ApiError::new("policy_error", e.to_string()),
            },
        },
        LocalIpcRequest::UpdateBudget { budget } => {
            match state.policy.apply_budget_update(&budget).await {
                Ok(policy) => {
                    if let Some(w) = state.worker.read().await.as_ref() {
                        w.trigger_heartbeat();
                    }
                    LocalIpcResponse::PolicyUpdated { policy }
                }
                Err(e) => LocalIpcResponse::Error {
                    error: ApiError::new("policy_error", e.to_string()),
                },
            }
        }
        LocalIpcRequest::ControlNode { action } => match action {
            NodeControlAction::Pause => match state.policy.set_sharing(false).await {
                Ok(policy) => {
                    *state.node_status.write().await = NodeStatus::Paused;
                    if let Some(w) = state.worker.read().await.as_ref() {
                        w.cancel_all_leases();
                        w.close_all_shells();
                        w.trigger_heartbeat();
                    }
                    LocalIpcResponse::PolicyUpdated { policy }
                }
                Err(e) => LocalIpcResponse::Error {
                    error: ApiError::new("policy_error", e.to_string()),
                },
            },
            NodeControlAction::Drain => match state.policy.set_sharing(false).await {
                Ok(policy) => {
                    *state.node_status.write().await = NodeStatus::Paused;
                    if let Some(w) = state.worker.read().await.as_ref() {
                        w.trigger_heartbeat();
                    }
                    LocalIpcResponse::PolicyUpdated { policy }
                }
                Err(e) => LocalIpcResponse::Error {
                    error: ApiError::new("policy_error", e.to_string()),
                },
            },
            NodeControlAction::Resume => match state.policy.set_sharing(true).await {
                Ok(policy) => {
                    *state.node_status.write().await = NodeStatus::Ready;
                    if let Some(w) = state.worker.read().await.as_ref() {
                        w.trigger_heartbeat();
                    }
                    LocalIpcResponse::PolicyUpdated { policy }
                }
                Err(e) => LocalIpcResponse::Error {
                    error: ApiError::new("policy_error", e.to_string()),
                },
            },
        },
        LocalIpcRequest::SetQuietHours(quiet_hours) => {
            match state.policy.set_quiet_hours(quiet_hours).await {
                Ok(policy) => {
                    if let Some(w) = state.worker.read().await.as_ref() {
                        w.trigger_heartbeat();
                    }
                    LocalIpcResponse::PolicyUpdated { policy }
                }
                Err(e) => LocalIpcResponse::Error {
                    error: ApiError::new("policy_error", e.to_string()),
                },
            }
        }
        LocalIpcRequest::SetWolMac { mac_address } => {
            match state.policy.set_wol_mac(mac_address.as_deref()).await {
                Ok(policy) => {
                    if let Some(w) = state.worker.read().await.as_ref() {
                        w.trigger_heartbeat();
                    }
                    LocalIpcResponse::PolicyUpdated { policy }
                }
                Err(e) => LocalIpcResponse::Error {
                    error: ApiError::new("policy_error", e.to_string()),
                },
            }
        }
        LocalIpcRequest::GetCacheStatus => {
            let policy = state.policy.snapshot().await;
            match state.cache.status(
                policy.ceiling.max_storage_bytes,
                policy.ceiling.min_free_disk_bytes,
            ) {
                Ok(cache) => LocalIpcResponse::CacheStatus { cache },
                Err(e) => LocalIpcResponse::Error {
                    error: ApiError::new("cache_error", e.to_string()),
                },
            }
        }
        LocalIpcRequest::PruneCache { target_free_bytes } => {
            let policy = state.policy.snapshot().await;
            match state.cache.prune(
                target_free_bytes,
                policy.ceiling.max_storage_bytes,
                policy.ceiling.min_free_disk_bytes,
            ) {
                Ok(reclaimed_bytes) => match state.cache.status(
                    policy.ceiling.max_storage_bytes,
                    policy.ceiling.min_free_disk_bytes,
                ) {
                    Ok(cache) => LocalIpcResponse::CachePruned {
                        reclaimed_bytes,
                        cache,
                    },
                    Err(e) => LocalIpcResponse::Error {
                        error: ApiError::new("cache_error", e.to_string()),
                    },
                },
                Err(e) => LocalIpcResponse::Error {
                    error: ApiError::new("cache_error", e.to_string()),
                },
            }
        }
        LocalIpcRequest::GetAuthStatus => LocalIpcResponse::AuthStatus {
            auth: load_auth_view(state.keystore.as_ref()),
        },
        LocalIpcRequest::Login { .. } => LocalIpcResponse::Error {
            error: ApiError::new(
                "use_cli_login",
                "run `orbyn-compute login` directly to perform interactive OPAQUE sign-in",
            ),
        },
        LocalIpcRequest::Logout { forget_keys } => {
            if forget_keys {
                if let Err(e) = state.keystore.clear() {
                    return LocalIpcResponse::Error {
                        error: ApiError::new("keystore_error", e.to_string()),
                    };
                }
                if let Some(pending_path) = state.keystore.pending_signup_path() {
                    let config_dir = pending_path.parent().map(Path::to_path_buf);
                    if let Err(e) = FilePendingSignupStore::new(pending_path).clear() {
                        return LocalIpcResponse::Error {
                            error: ApiError::new("keystore_error", e.to_string()),
                        };
                    }
                    if let Some(dir) = config_dir {
                        if let Err(e) = crate::approval::clear_approval_state(&dir) {
                            return LocalIpcResponse::Error {
                                error: ApiError::new("keystore_error", e.to_string()),
                            };
                        }
                        if let Err(e) = crate::aok::AokStore::for_config_dir(&dir).delete() {
                            return LocalIpcResponse::Error {
                                error: ApiError::new("keystore_error", e.to_string()),
                            };
                        }
                        if let Err(e) =
                            crate::snapshots::SnapshotStore::for_config_dir(&dir).delete()
                        {
                            return LocalIpcResponse::Error {
                                error: ApiError::new("keystore_error", e.to_string()),
                            };
                        }
                    }
                }
                if let Err(e) = state.cache.warm_cache().wipe_all() {
                    return LocalIpcResponse::Error {
                        error: ApiError::new("cache_error", e.to_string()),
                    };
                }
                if let Some(w) = state.worker.read().await.as_ref() {
                    w.cancel_all_leases();
                    w.close_all_shells();
                }
                if let Some(notify) = state.identity_reload.as_ref() {
                    notify.notify_one();
                }
            }
            LocalIpcResponse::Ok {
                message: Some("signed out".into()),
            }
        }
    }
}

fn load_auth_view(keystore: &dyn KeyStore) -> AuthStatusView {
    match keystore.load() {
        Ok(Some(id)) => AuthStatusView {
            logged_in: true,
            account_id: Some(id.account_id.clone()),
            device_id: Some(id.device_id.clone()),
            device_name: Some(id.device_name.clone()),
            engine_url: Some(id.engine_url.clone()),
            hub_url: Some(id.hub_url.clone()),
            pending_signup_email: None,
        },
        _ => {
            let pending_signup_email = keystore
                .pending_signup_path()
                .and_then(|path| FilePendingSignupStore::new(path).load().ok().flatten())
                .map(|pending| pending.email.clone());
            AuthStatusView {
                pending_signup_email,
                ..AuthStatusView::default()
            }
        }
    }
}

async fn write_frame<W: AsyncWrite + Unpin>(writer: &mut W, bytes: &[u8]) -> Result<(), NodeError> {
    if bytes.len() > MAX_IPC_FRAME_BYTES {
        return Err(NodeError::Ipc("IPC frame exceeds 256 KiB cap".into()));
    }
    let len = u32::try_from(bytes.len())
        .map_err(|_| NodeError::Ipc("IPC frame length overflow".into()))?;
    writer
        .write_all(&len.to_be_bytes())
        .await
        .map_err(|source| NodeError::Io {
            context: "write IPC frame header",
            source,
        })?;
    writer
        .write_all(bytes)
        .await
        .map_err(|source| NodeError::Io {
            context: "write IPC frame body",
            source,
        })?;
    writer.flush().await.map_err(|source| NodeError::Io {
        context: "flush IPC stream",
        source,
    })?;
    Ok(())
}

async fn read_frame<R: AsyncRead + Unpin>(reader: &mut R) -> Result<Vec<u8>, NodeError> {
    let mut len_buf = [0u8; 4];
    reader
        .read_exact(&mut len_buf)
        .await
        .map_err(|source| NodeError::Io {
            context: "read IPC frame header",
            source,
        })?;
    let len = usize::try_from(u32::from_be_bytes(len_buf))
        .map_err(|_| NodeError::Ipc("invalid frame length".into()))?;
    if len > MAX_IPC_FRAME_BYTES {
        return Err(NodeError::Ipc("incoming IPC frame exceeds 256 KiB".into()));
    }
    let mut body = vec![0u8; len];
    reader
        .read_exact(&mut body)
        .await
        .map_err(|source| NodeError::Io {
            context: "read IPC frame body",
            source,
        })?;
    Ok(body)
}

async fn handle_stream<S: AsyncRead + AsyncWrite + Unpin>(
    mut stream: S,
    state: DaemonState,
) -> Result<(), NodeError> {
    let req_bytes = read_frame(&mut stream).await?;
    let req: LocalIpcRequest = serde_json::from_slice(&req_bytes)?;
    let resp = handle_ipc_request(req, &state).await;
    let resp_bytes = serde_json::to_vec(&resp)?;
    write_frame(&mut stream, &resp_bytes).await
}

/// Runs the local IPC server until `shutdown` signals `true`.
pub async fn serve_ipc(
    endpoint: &str,
    state: DaemonState,
    shutdown: watch::Receiver<bool>,
) -> Result<(), NodeError> {
    serve_ipc_with_ready(endpoint, state, shutdown, None).await
}

/// Removes a Unix socket path only if `symlink_metadata` confirms it is actually a socket.
#[cfg(unix)]
pub(crate) fn remove_unix_socket_if_socket(path: &std::path::Path) -> Result<(), NodeError> {
    use std::os::unix::fs::FileTypeExt;

    match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_socket() => {
            std::fs::remove_file(path).map_err(|source| NodeError::Io {
                context: "remove Unix IPC socket",
                source,
            })
        }
        Ok(_) => Err(NodeError::Ipc(format!(
            "refusing to remove non-socket IPC path `{}`",
            path.display()
        ))),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(source) => Err(NodeError::Io {
            context: "inspect Unix IPC socket path",
            source,
        }),
    }
}

/// Runs the local IPC server until `shutdown` signals `true`, notifying `ready_tx` once bound.
pub async fn serve_ipc_with_ready(
    endpoint: &str,
    state: DaemonState,
    mut shutdown: watch::Receiver<bool>,
    ready_tx: Option<oneshot::Sender<Result<(), NodeError>>>,
) -> Result<(), NodeError> {
    #[cfg(unix)]
    {
        let mut ready_tx = ready_tx;
        let path = std::path::Path::new(endpoint);
        if let Some(parent) = path.parent()
            && let Err(source) = std::fs::create_dir_all(parent)
        {
            let err = NodeError::Io {
                context: "create IPC socket directory",
                source,
            };
            if let Some(tx) = ready_tx.take() {
                let _ = tx.send(Err(NodeError::Ipc(err.to_string())));
            }
            return Err(err);
        }
        if let Err(err) = remove_unix_socket_if_socket(path) {
            if let Some(tx) = ready_tx.take() {
                let _ = tx.send(Err(NodeError::Ipc(err.to_string())));
            }
            return Err(err);
        }
        let listener = match tokio::net::UnixListener::bind(path) {
            Ok(l) => l,
            Err(source) => {
                let err = NodeError::Io {
                    context: "bind Unix IPC socket",
                    source,
                };
                if let Some(tx) = ready_tx.take() {
                    let _ = tx.send(Err(NodeError::Ipc(err.to_string())));
                }
                return Err(err);
            }
        };
        if let Err(err) = set_restrictive_file_permissions(path) {
            let _ = std::fs::remove_file(path);
            if let Some(tx) = ready_tx.take() {
                let _ = tx.send(Err(NodeError::Ipc(err.to_string())));
            }
            return Err(err);
        }
        if let Some(tx) = ready_tx.take() {
            let _ = tx.send(Ok(()));
        }

        loop {
            if *shutdown.borrow() {
                break;
            }
            tokio::select! {
                _ = shutdown.changed() => {
                    if *shutdown.borrow() {
                        break;
                    }
                }
                accept_res = listener.accept() => {
                    match accept_res {
                        Ok((stream, _)) => {
                            let st = state.clone();
                            tokio::spawn(async move {
                                let _ = handle_stream(stream, st).await;
                            });
                        }
                        Err(e) => return Err(NodeError::Io { context: "accept IPC socket", source: e }),
                    }
                }
            }
        }
        let _ = remove_unix_socket_if_socket(path);
        Ok(())
    }
    #[cfg(windows)]
    {
        use tokio::net::windows::named_pipe::ServerOptions;
        let _ = set_restrictive_file_permissions;
        let mut ready_tx = ready_tx;
        let mut server = match ServerOptions::new()
            .first_pipe_instance(true)
            .reject_remote_clients(true)
            .create(endpoint)
        {
            Ok(pipe) => pipe,
            Err(source) => {
                let err = NodeError::Io {
                    context: "create Windows Named Pipe",
                    source,
                };
                if let Some(tx) = ready_tx.take() {
                    let _ = tx.send(Err(NodeError::Ipc(err.to_string())));
                }
                return Err(err);
            }
        };
        if let Some(tx) = ready_tx.take() {
            let _ = tx.send(Ok(()));
        }
        loop {
            if *shutdown.borrow() {
                break;
            }
            tokio::select! {
                _ = shutdown.changed() => {
                    if *shutdown.borrow() {
                        break;
                    }
                }
                res = server.connect() => {
                    res.map_err(|source| NodeError::Io { context: "connect Named Pipe", source })?;
                    let connected = server;
                    server = ServerOptions::new()
                        .reject_remote_clients(true)
                        .create(endpoint)
                        .map_err(|source| NodeError::Io {
                            context: "recreate Named Pipe",
                            source,
                        })?;
                    let st = state.clone();
                    tokio::spawn(async move {
                        let _ = handle_stream(connected, st).await;
                    });
                }
            }
        }
        Ok(())
    }
}

/// Sends a single [`LocalIpcRequest`] to a running daemon over the local IPC socket/pipe.
pub async fn send_ipc_request(
    endpoint: &str,
    req: &LocalIpcRequest,
) -> Result<LocalIpcResponse, NodeError> {
    let payload = serde_json::to_vec(req)?;
    #[cfg(unix)]
    {
        let mut stream = tokio::net::UnixStream::connect(endpoint)
            .await
            .map_err(|source| NodeError::Io {
                context: "connect Unix IPC socket",
                source,
            })?;
        write_frame(&mut stream, &payload).await?;
        let resp_bytes = read_frame(&mut stream).await?;
        Ok(serde_json::from_slice(&resp_bytes)?)
    }
    #[cfg(windows)]
    {
        use tokio::net::windows::named_pipe::ClientOptions;
        let mut client = ClientOptions::new()
            .open(endpoint)
            .map_err(|source| NodeError::Io {
                context: "open Windows Named Pipe",
                source,
            })?;
        write_frame(&mut client, &payload).await?;
        let resp_bytes = read_frame(&mut client).await?;
        Ok(serde_json::from_slice(&resp_bytes)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::client::MemoryKeyStore;
    use crate::policy::default_policy;
    use compute_contracts::DeviceRole;
    use uuid::Uuid;

    #[tokio::test]
    async fn local_ipc_round_trip_enforces_client_role_and_status() {
        let dir = std::env::temp_dir().join(format!("orbyn-ipc-test-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).expect("mkdir");
        let policy_mgr = PolicyManager::from_policy(
            dir.join("node-policy.toml"),
            default_policy(dir.to_string_lossy()),
        )
        .expect("policy");
        let cache = CasStore::open(&dir).expect("cache");
        let keystore = Arc::new(MemoryKeyStore::default());
        let (shutdown_tx, shutdown_rx) = watch::channel(false);

        let state = DaemonState {
            policy: policy_mgr,
            cache,
            keystore,
            node_status: Arc::new(RwLock::new(NodeStatus::Paused)),
            docker_available: false,
            shutdown_tx: shutdown_tx.clone(),
            worker: Arc::new(RwLock::new(None)),
            identity_reload: None,
        };

        #[cfg(unix)]
        let sock_path = std::path::PathBuf::from(format!(
            "/tmp/oc-{}.sock",
            &Uuid::new_v4().simple().to_string()[..12]
        ));
        #[cfg(unix)]
        let endpoint = sock_path.to_string_lossy().into_owned();
        #[cfg(windows)]
        let endpoint = format!(r"\\.\pipe\orbyn-compute-test-{}", Uuid::new_v4());

        let ep_srv = endpoint.clone();
        let srv_task = tokio::spawn(async move { serve_ipc(&ep_srv, state, shutdown_rx).await });

        // Give listener a brief moment to bind
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;

        let status = send_ipc_request(&endpoint, &LocalIpcRequest::GetDaemonStatus)
            .await
            .expect("status");
        match status {
            LocalIpcResponse::DaemonStatus { status } => {
                assert_eq!(status.role, DeviceRole::Client);
                assert!(!status.sharing_enabled);
                assert!(status.node_name.as_deref().is_some_and(|n| !n.is_empty()));
                assert_eq!(status.capabilities.active_lease_count, Some(0));
            }
            other => panic!("unexpected response: {other:?}"),
        }

        let rename_resp = send_ipc_request(
            &endpoint,
            &LocalIpcRequest::SetNodeName {
                name: "dev-mac".into(),
            },
        )
        .await
        .expect("rename");
        match rename_resp {
            LocalIpcResponse::PolicyUpdated { policy } => {
                assert_eq!(policy.node_name.as_deref(), Some("dev-mac"));
            }
            other => panic!("unexpected response: {other:?}"),
        }

        let status_after = send_ipc_request(&endpoint, &LocalIpcRequest::GetDaemonStatus)
            .await
            .expect("status after rename");
        match status_after {
            LocalIpcResponse::DaemonStatus { status } => {
                assert_eq!(status.node_name.as_deref(), Some("dev-mac"));
            }
            other => panic!("unexpected response: {other:?}"),
        }

        let denied = send_ipc_request(
            &endpoint,
            &LocalIpcRequest::EnableWorker {
                account_id: "other".into(),
                device_id: "unknown".into(),
                budget: Default::default(),
            },
        )
        .await
        .expect("enable");
        assert!(matches!(denied, LocalIpcResponse::Error { .. }));

        let share_err = send_ipc_request(&endpoint, &LocalIpcRequest::SetSharing { enabled: true })
            .await
            .expect("share");
        assert!(matches!(share_err, LocalIpcResponse::Error { .. }));

        let _ = shutdown_tx.send(true);
        let _ = srv_task.await;
        #[cfg(unix)]
        let _ = std::fs::remove_file(&sock_path);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn n3_logout_forget_keys_clears_approval_state_in_ipc_and_client_ops() {
        use crate::client::{FileKeyStore, StoredDeviceIdentity};
        use crate::client_ops::logout_device;
        use base64::Engine as _;
        use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
        use compute_crypto::DeviceKeys;

        let dir = std::env::temp_dir().join(format!("orbyn-logout-appr-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).expect("mkdir");
        let keys = DeviceKeys::generate().expect("keys");
        let id = StoredDeviceIdentity {
            account_id: "11111111-1111-4111-8111-111111111111".into(),
            device_id: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa".into(),
            device_name: "dev".into(),
            email: "u@example.com".into(),
            engine_url: "https://api.orbyn.dev".into(),
            hub_url: "https://compute.orbyn.dev".into(),
            session_token: "tok".into(),
            device_keys_b64: B64.encode(keys.to_bytes().as_slice()),
        };

        let seed_files = |cfg: &Path| {
            FileKeyStore::new(cfg.join("identity.json"))
                .save(&id)
                .expect("save id");
            std::fs::write(cfg.join("pending-signup.json"), b"{}").expect("write pending");
            std::fs::write(cfg.join("device-trust.json"), b"{}").expect("write trust");
            std::fs::write(cfg.join("approval-join.json"), b"{}").expect("write join");
            std::fs::write(cfg.join("aok.json"), b"{}").expect("write aok");
            std::fs::write(cfg.join("snapshots.json"), b"{}").expect("write snapshots");
        };

        // 1. Local IPC Logout { forget_keys: true } removes identity, pending-signup, device-trust, approval-join, and warm_caches.
        let ipc_dir = dir.join("ipc");
        std::fs::create_dir_all(&ipc_dir).expect("mkdir ipc");
        seed_files(&ipc_dir);
        let policy = PolicyManager::from_policy(
            ipc_dir.join("node-policy.toml"),
            crate::policy::default_policy(ipc_dir.join("cas").to_string_lossy().into_owned()),
        )
        .expect("policy");
        let cache = CasStore::open(ipc_dir.join("cas")).expect("cas");
        let warm_pol = compute_core::cache_policy::build_cache_policy(
            &[compute_contracts::CacheEcosystem::Cxx],
            Some("ipc-test"),
            None,
            false,
            None,
        )
        .expect("warm pol");
        let prep = cache
            .warm_cache()
            .prepare_mounts(&id.account_id, &warm_pol)
            .expect("prep warm");
        std::fs::write(prep.mounts[0].host_dir.join("cc.o"), vec![4u8; 64]).expect("write warm");
        prep.release();

        let (shutdown_tx, _) = watch::channel(false);
        let state = DaemonState {
            policy,
            cache,
            keystore: Arc::new(FileKeyStore::new(ipc_dir.join("identity.json"))),
            node_status: Arc::new(RwLock::new(NodeStatus::Offline)),
            docker_available: false,
            shutdown_tx,
            worker: Arc::new(RwLock::new(None)),
            identity_reload: None,
        };
        let status_resp = handle_ipc_request(LocalIpcRequest::GetCacheStatus, &state).await;
        match status_resp {
            LocalIpcResponse::CacheStatus { cache } => {
                assert_eq!(cache.warm_cache_bytes, 64);
                assert_eq!(cache.warm_cache_entries, 1);
                assert_eq!(cache.warm_cache_pinned, 0);
            }
            other => panic!("expected CacheStatus, got {other:?}"),
        }
        let resp = handle_ipc_request(LocalIpcRequest::Logout { forget_keys: true }, &state).await;
        assert!(matches!(resp, LocalIpcResponse::Ok { .. }), "{resp:?}");
        assert!(
            !ipc_dir.join("cas").join("warm_caches").exists(),
            "warm_caches must be wiped by IPC logout --forget"
        );
        for f in [
            "identity.json",
            "pending-signup.json",
            "device-trust.json",
            "approval-join.json",
            "aok.json",
            "snapshots.json",
        ] {
            assert!(
                !ipc_dir.join(f).exists(),
                "{f} must be deleted by IPC logout"
            );
        }

        // 2. client_ops::logout_device(..., true) removes the same 6 files even when daemon is offline.
        let ops_dir = dir.join("ops");
        std::fs::create_dir_all(&ops_dir).expect("mkdir ops");
        seed_files(&ops_dir);
        let unused_ep = ops_dir.join("missing.ipc").to_string_lossy().into_owned();
        logout_device(&ops_dir, &unused_ep, true)
            .await
            .expect("logout_device");
        for f in [
            "identity.json",
            "pending-signup.json",
            "device-trust.json",
            "approval-join.json",
            "aok.json",
            "snapshots.json",
        ] {
            assert!(
                !ops_dir.join(f).exists(),
                "{f} must be deleted by logout_device(..., true)"
            );
        }

        let _ = std::fs::remove_dir_all(&dir);
    }
}
