//! Reusable in-process compute node daemon supervisor shared by `orbyn-compute node start`
//! and `Orbyn Compute.app` (Tauri background worker + local IPC server).

use std::fs::{File, OpenOptions, TryLockError};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use compute_contracts::{LocalIpcRequest, LocalIpcResponse, NodeStatus, ScopedWorkerCert};
use compute_crypto::DevicePublic;
use tokio::sync::{Notify, RwLock, oneshot, watch};
use tokio::task::JoinHandle;

use crate::cache::CasStore;
use crate::client::{
    CasTransport, FileKeyStore, HttpEngineClient, HubHttpClient, KeyStore, ScopedHubCasClient,
    ScopedWorkerCredentialsFile, StoredDeviceIdentity,
};
use crate::error::NodeError;
#[cfg(unix)]
use crate::ipc::remove_unix_socket_if_socket;
use crate::ipc::{DaemonState, send_ipc_request, serve_ipc_with_ready};
use crate::lan::{LanServer, LanServerState, validate_lan_endpoint};
use crate::platform::check_docker_available;
use crate::policy::PolicyManager;
use crate::runner::{ContainerRunner, PolicyRunner, ProcessRunner, SandboxRunner};
use crate::worker::{
    EnginePeerResolver, PeerKeyResolver, StaticPeerResolver, WorkerConfig, WorkerRuntime,
    new_workspace_scratch_dir,
};

const EXTERNAL_PROBE_TIMEOUT: Duration = Duration::from_millis(1000);
const WORKER_STOP_TIMEOUT: Duration = Duration::from_secs(3);
const IPC_STOP_TIMEOUT: Duration = Duration::from_secs(3);
const HANDLE_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(8);

/// Outcome of [`start_or_attach_node_daemon`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EmbeddedDaemonStatus {
    /// Started a new in-process node daemon bound to `ipc_endpoint`.
    Started,
    /// An external daemon (`launchd`, `systemd`, Windows Service, or `orbyn-compute node start`)
    /// is already healthy on `ipc_endpoint` and was left running undisturbed.
    ExternalRunning,
}

/// Configuration for launching or attaching to the local compute node daemon.
#[derive(Clone, Debug)]
pub struct NodeDaemonOptions {
    pub config_dir: PathBuf,
    pub fallback_data_dir: PathBuf,
    pub ipc_endpoint: String,
    pub scoped_cert: Option<PathBuf>,
    pub lan_listen: Option<SocketAddr>,
    pub lan_advertise: Option<String>,
    pub idle_after_secs: u64,
    pub pause_on_battery: bool,
    /// When `Some(val)`, skips spawning `docker info` (used in deterministic tests).
    pub docker_available: Option<bool>,
}

impl NodeDaemonOptions {
    pub fn for_dirs(
        config_dir: impl Into<PathBuf>,
        fallback_data_dir: impl Into<PathBuf>,
        ipc_endpoint: impl Into<String>,
    ) -> Self {
        Self {
            config_dir: config_dir.into(),
            fallback_data_dir: fallback_data_dir.into(),
            ipc_endpoint: ipc_endpoint.into(),
            scoped_cert: None,
            lan_listen: None,
            lan_advertise: None,
            idle_after_secs: 300,
            pause_on_battery: false,
            docker_available: None,
        }
    }
}

/// Handle controlling an in-process node daemon (or a benign handle attached to an external one).
#[derive(Clone)]
pub struct EmbeddedDaemonHandle {
    status: EmbeddedDaemonStatus,
    ipc_endpoint: String,
    shutdown_tx: Option<watch::Sender<bool>>,
    identity_reload: Arc<Notify>,
    done_rx: Option<watch::Receiver<bool>>,
}

impl EmbeddedDaemonHandle {
    fn external(ipc_endpoint: String) -> Self {
        Self {
            status: EmbeddedDaemonStatus::ExternalRunning,
            ipc_endpoint,
            shutdown_tx: None,
            identity_reload: Arc::new(Notify::new()),
            done_rx: None,
        }
    }

    pub fn status(&self) -> EmbeddedDaemonStatus {
        self.status
    }

    pub fn ipc_endpoint(&self) -> &str {
        &self.ipc_endpoint
    }

    /// Triggers the embedded worker to reload `identity.json` (connecting or disconnecting from Hub).
    pub fn notify_identity_changed(&self) {
        self.identity_reload.notify_one();
    }

    /// Waits until an embedded daemon started by this handle finishes shutting down.
    /// Returns immediately on [`EmbeddedDaemonStatus::ExternalRunning`].
    pub async fn wait_until_stopped(&self) {
        let Some(mut rx) = self.done_rx.clone() else {
            return;
        };
        wait_for_watch_true(&mut rx).await;
    }

    /// Gracefully stops an embedded daemon started by this handle (cancelling active leases/shells
    /// and removing the Unix IPC socket). Concurrent callers all wait until teardown finishes.
    /// Calling this on [`EmbeddedDaemonStatus::ExternalRunning`] is a no-op so external services
    /// stay alive.
    pub async fn shutdown(&self) {
        if self.status != EmbeddedDaemonStatus::Started {
            return;
        }
        if let Some(tx) = &self.shutdown_tx {
            let _ = tx.send(true);
        }
        if let Some(mut rx) = self.done_rx.clone() {
            let _ =
                tokio::time::timeout(HANDLE_SHUTDOWN_TIMEOUT, wait_for_watch_true(&mut rx)).await;
        }
    }
}

async fn wait_for_watch_true(rx: &mut watch::Receiver<bool>) {
    while !*rx.borrow() {
        if rx.changed().await.is_err() {
            return;
        }
    }
}

/// Probes whether a daemon is already responding to lightweight `GetAuthStatus` on `ipc_endpoint`.
pub async fn is_ipc_daemon_alive(ipc_endpoint: &str) -> bool {
    matches!(
        tokio::time::timeout(
            EXTERNAL_PROBE_TIMEOUT,
            send_ipc_request(ipc_endpoint, &LocalIpcRequest::GetAuthStatus),
        )
        .await,
        Ok(Ok(LocalIpcResponse::AuthStatus { .. }))
    )
}

fn daemon_lock_path(opts: &NodeDaemonOptions) -> PathBuf {
    #[cfg(unix)]
    {
        if !opts.ipc_endpoint.is_empty() && !opts.ipc_endpoint.starts_with(r"\\.\") {
            let candidate = PathBuf::from(format!("{}.lock", opts.ipc_endpoint));
            if candidate.parent().is_some() {
                return candidate;
            }
        }
    }
    opts.config_dir.join("daemon.lock")
}

fn try_acquire_daemon_lock(opts: &NodeDaemonOptions) -> Result<Option<File>, NodeError> {
    let lock_path = daemon_lock_path(opts);
    if let Some(parent) = lock_path.parent() {
        std::fs::create_dir_all(parent).map_err(|source| NodeError::Io {
            context: "create daemon lock directory",
            source,
        })?;
    }
    match std::fs::symlink_metadata(&lock_path) {
        Ok(meta) if meta.file_type().is_symlink() => {
            return Err(NodeError::Ipc(format!(
                "refusing to open symlink daemon lockfile `{}`",
                lock_path.display()
            )));
        }
        Ok(_) => {}
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(source) => {
            return Err(NodeError::Io {
                context: "inspect daemon lockfile",
                source,
            });
        }
    }

    let mut open = OpenOptions::new();
    open.read(true).write(true).create(true).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        open.mode(0o600);
    }
    let file = open.open(&lock_path).map_err(|source| NodeError::Io {
        context: "open daemon lockfile",
        source,
    })?;
    if !file
        .metadata()
        .map_err(|source| NodeError::Io {
            context: "stat daemon lockfile",
            source,
        })?
        .is_file()
    {
        return Err(NodeError::Ipc(format!(
            "daemon lockfile `{}` is not a regular file",
            lock_path.display()
        )));
    }

    match file.try_lock() {
        Ok(()) => Ok(Some(file)),
        Err(TryLockError::WouldBlock) => Ok(None),
        Err(TryLockError::Error(source)) => Err(NodeError::Io {
            context: "lock daemon lockfile",
            source,
        }),
    }
}

struct WorkerStartAuth {
    identity: StoredDeviceIdentity,
    cas: Arc<dyn CasTransport>,
    peer_keys: Arc<dyn PeerKeyResolver>,
    scoped_cert: Option<ScopedWorkerCert>,
}

struct ActiveWorker {
    runtime: WorkerRuntime,
    shutdown_tx: watch::Sender<bool>,
    worker_task: JoinHandle<()>,
    lan_task: Option<JoinHandle<()>>,
}

impl ActiveWorker {
    async fn stop(self) {
        self.runtime.cancel_all_leases();
        self.runtime.close_all_shells();
        let _ = self.shutdown_tx.send(true);
        let mut wt = self.worker_task;
        if tokio::time::timeout(WORKER_STOP_TIMEOUT, &mut wt)
            .await
            .is_err()
        {
            wt.abort();
        }
        if let Some(mut lt) = self.lan_task
            && tokio::time::timeout(WORKER_STOP_TIMEOUT, &mut lt)
                .await
                .is_err()
        {
            lt.abort();
        }
    }
}

fn load_scoped_auth(cert_path: &Path) -> Result<WorkerStartAuth, NodeError> {
    let creds = ScopedWorkerCredentialsFile::load(cert_path)?;
    let worker_keys = Arc::new(creds.decode_keys()?);
    let mut peer_map = Vec::with_capacity(creds.trusted_peers.len());
    for tp in &creds.trusted_peers {
        if let Ok(raw) = B64.decode(tp.signing_key_b64.trim())
            && let Ok(signing) = <[u8; 32]>::try_from(raw.as_slice())
        {
            let agreement = B64
                .decode(tp.agreement_key_b64.trim())
                .ok()
                .and_then(|v| <[u8; 32]>::try_from(v.as_slice()).ok())
                .unwrap_or([0u8; 32]);
            peer_map.push((tp.device_id.clone(), DevicePublic { signing, agreement }));
        }
    }
    let resolver: Arc<dyn PeerKeyResolver> =
        Arc::new(StaticPeerResolver::from_public_keys(peer_map));
    let cas: Arc<dyn CasTransport> = Arc::new(ScopedHubCasClient::new(
        &creds.hub_url,
        &creds.cert.account_id,
        &creds.cert.worker_device_id,
        worker_keys,
    )?);
    let identity = StoredDeviceIdentity {
        account_id: creds.cert.account_id.clone(),
        device_id: creds.cert.worker_device_id.clone(),
        device_name: creds.cert.worker_device_id.clone(),
        email: String::new(),
        engine_url: String::new(),
        hub_url: creds.hub_url.clone(),
        session_token: String::new(),
        device_keys_b64: creds.worker_keys_b64.clone(),
    };
    Ok(WorkerStartAuth {
        identity,
        cas,
        peer_keys: resolver,
        scoped_cert: Some(creds.cert.clone()),
    })
}

fn load_worker_auth(
    keystore: &FileKeyStore,
    scoped_cert: Option<&Path>,
) -> Result<Option<WorkerStartAuth>, NodeError> {
    if let Some(cert_path) = scoped_cert {
        return Ok(Some(load_scoped_auth(cert_path)?));
    }
    let Some(identity) = keystore.load()? else {
        return Ok(None);
    };
    let hub: Arc<dyn CasTransport> = Arc::new(HubHttpClient::new(
        &identity.hub_url,
        &identity.session_token,
    )?);
    let engine = Arc::new(HttpEngineClient::new(&identity.engine_url)?);
    let resolver: Arc<dyn PeerKeyResolver> = Arc::new(EnginePeerResolver::new(engine, &identity)?);
    Ok(Some(WorkerStartAuth {
        identity,
        cas: hub,
        peer_keys: resolver,
        scoped_cert: None,
    }))
}

async fn load_worker_auth_blocking(
    keystore: Arc<FileKeyStore>,
    scoped_cert: Option<PathBuf>,
) -> Result<Option<WorkerStartAuth>, NodeError> {
    tokio::task::spawn_blocking(move || load_worker_auth(keystore.as_ref(), scoped_cert.as_deref()))
        .await
        .map_err(|err| NodeError::Ipc(format!("identity load task failed: {err}")))?
}

#[allow(clippy::too_many_arguments)]
async fn spawn_active_worker(
    auth: WorkerStartAuth,
    policy: &PolicyManager,
    cache: &CasStore,
    runner: Arc<dyn SandboxRunner>,
    docker_available: bool,
    opts: &NodeDaemonOptions,
    validated_advertise: Option<&str>,
) -> Result<ActiveWorker, NodeError> {
    policy
        .reconcile_owner(&auth.identity.worker_owner()?)
        .await?;
    let scratch_dir = new_workspace_scratch_dir();
    let (worker_shutdown_tx, worker_shutdown_rx) = watch::channel(false);

    let (lan_task, lan_endpoint) = if let Some(lan_addr) = opts.lan_listen {
        let lan_state = LanServerState::new(
            auth.identity.clone(),
            policy.clone(),
            cache.clone(),
            auth.peer_keys.clone(),
            runner.clone(),
            scratch_dir.clone(),
        );
        let server = LanServer::bind(lan_addr, lan_state).await?;
        let advertised = validated_advertise
            .map(str::to_owned)
            .unwrap_or_else(|| server.endpoint_url());
        let lan_rx = worker_shutdown_rx.clone();
        let handle = tokio::spawn(async move {
            if let Err(err) = server.serve(lan_rx).await {
                tracing::error!(error = %err, "LAN server stopped with error");
            }
        });
        (Some(handle), Some(advertised))
    } else {
        (None, None)
    };

    let cfg = WorkerConfig {
        docker_available,
        idle_after_secs: opts.idle_after_secs,
        pause_on_battery: opts.pause_on_battery,
        lan_endpoint,
        scoped_cert: auth.scoped_cert,
        ..WorkerConfig::default()
    };
    let runtime = WorkerRuntime::new(
        auth.identity,
        policy.clone(),
        cache.clone(),
        auth.cas,
        auth.peer_keys,
        runner,
        cfg,
        scratch_dir,
    );
    let worker_run = runtime.clone();
    let worker_task = tokio::spawn(async move {
        let _ = worker_run.run_forever(worker_shutdown_rx).await;
    });
    Ok(ActiveWorker {
        runtime,
        shutdown_tx: worker_shutdown_tx,
        worker_task,
        lan_task,
    })
}

/// Starts the in-process node daemon or refuses with [`NodeError::Ipc`] if an external daemon
/// is already active on `opts.ipc_endpoint`. Used by `orbyn-compute node start`.
pub async fn start_node_daemon_exclusive(
    opts: NodeDaemonOptions,
) -> Result<EmbeddedDaemonHandle, NodeError> {
    start_daemon_inner(opts, true).await
}

/// Probes `opts.ipc_endpoint` and either attaches to an already-running external daemon or starts
/// an in-process daemon (local IPC server + Hub worker loop with live identity reload).
pub async fn start_or_attach_node_daemon(
    opts: NodeDaemonOptions,
) -> Result<EmbeddedDaemonHandle, NodeError> {
    start_daemon_inner(opts, false).await
}

fn already_running_error(ipc_endpoint: &str) -> NodeError {
    NodeError::Ipc(format!(
        "a compute node daemon is already running on `{ipc_endpoint}`"
    ))
}

async fn start_daemon_inner(
    opts: NodeDaemonOptions,
    exclusive: bool,
) -> Result<EmbeddedDaemonHandle, NodeError> {
    let lock_opts = opts.clone();
    let lock_res = tokio::task::spawn_blocking(move || try_acquire_daemon_lock(&lock_opts))
        .await
        .map_err(|err| NodeError::Ipc(format!("daemon lock task failed: {err}")))??;
    let Some(lock_file) = lock_res else {
        if exclusive {
            return Err(already_running_error(&opts.ipc_endpoint));
        }
        return Ok(EmbeddedDaemonHandle::external(opts.ipc_endpoint));
    };

    if is_ipc_daemon_alive(&opts.ipc_endpoint).await {
        drop(lock_file);
        if exclusive {
            return Err(already_running_error(&opts.ipc_endpoint));
        }
        return Ok(EmbeddedDaemonHandle::external(opts.ipc_endpoint));
    }

    let policy_path = opts.config_dir.join("node-policy.toml");
    let keystore_path = opts.config_dir.join("identity.json");
    let mgr = PolicyManager::load_or_init(policy_path, &opts.fallback_data_dir.to_string_lossy())?;
    let snap = mgr.snapshot().await;
    let cache = CasStore::open(&snap.data_dir)?;
    let keystore = Arc::new(FileKeyStore::new(keystore_path));
    let validated_advertise = opts
        .lan_advertise
        .as_deref()
        .map(validate_lan_endpoint)
        .transpose()?;
    let docker_available = match opts.docker_available {
        Some(v) => v,
        None => check_docker_available().await,
    };

    let initial_status = if snap.role.can_share() && snap.sharing_enabled {
        NodeStatus::Ready
    } else {
        NodeStatus::Paused
    };
    let runner: Arc<dyn SandboxRunner> = Arc::new(PolicyRunner::new(
        mgr.clone(),
        ContainerRunner::default(),
        ProcessRunner,
    ));

    let initial_auth =
        load_worker_auth_blocking(Arc::clone(&keystore), opts.scoped_cert.clone()).await?;
    let mut active_worker = match initial_auth {
        Some(auth) => Some(
            spawn_active_worker(
                auth,
                &mgr,
                &cache,
                Arc::clone(&runner),
                docker_available,
                &opts,
                validated_advertise.as_deref(),
            )
            .await?,
        ),
        None => {
            mgr.reconcile_owner("").await?;
            tracing::info!("daemon starting in local-only mode (not signed in)");
            None
        }
    };

    let worker_slot = Arc::new(RwLock::new(
        active_worker.as_ref().map(|w| w.runtime.clone()),
    ));
    let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
    let (done_tx, done_rx) = watch::channel(false);
    let identity_reload = Arc::new(Notify::new());

    let state = DaemonState {
        policy: mgr.clone(),
        cache: cache.clone(),
        keystore: Arc::clone(&keystore) as Arc<dyn KeyStore>,
        node_status: Arc::new(RwLock::new(initial_status)),
        docker_available,
        shutdown_tx: shutdown_tx.clone(),
        worker: Arc::clone(&worker_slot),
        identity_reload: Some(Arc::clone(&identity_reload)),
    };

    let ipc_ep = opts.ipc_endpoint.clone();
    let ipc_ep_cleanup = opts.ipc_endpoint.clone();
    let ipc_endpoint_ret = opts.ipc_endpoint.clone();
    let ipc_rx = shutdown_rx.clone();
    let (ready_tx, ready_rx) = oneshot::channel();
    let mut ipc_task = tokio::spawn(async move {
        if let Err(err) = serve_ipc_with_ready(&ipc_ep, state, ipc_rx, Some(ready_tx)).await {
            tracing::error!(error = %err, "IPC server stopped with error");
        }
    });

    match ready_rx.await {
        Ok(Ok(())) => {}
        Ok(Err(err)) => {
            let _ = shutdown_tx.send(true);
            if let Some(w) = active_worker.take() {
                w.stop().await;
            }
            if tokio::time::timeout(IPC_STOP_TIMEOUT, &mut ipc_task)
                .await
                .is_err()
            {
                ipc_task.abort();
            }
            drop(lock_file);
            return Err(err);
        }
        Err(_) => {
            let _ = shutdown_tx.send(true);
            if let Some(w) = active_worker.take() {
                w.stop().await;
            }
            if tokio::time::timeout(IPC_STOP_TIMEOUT, &mut ipc_task)
                .await
                .is_err()
            {
                ipc_task.abort();
            }
            drop(lock_file);
            return Err(NodeError::Ipc(
                "IPC server exited unexpectedly before binding".into(),
            ));
        }
    }

    let reload_handle = Arc::clone(&identity_reload);
    tokio::spawn(async move {
        let _lock_guard = lock_file;
        loop {
            if *shutdown_rx.borrow() {
                break;
            }
            tokio::select! {
                _ = wait_for_watch_true(&mut shutdown_rx) => {
                    break;
                }
                _ = reload_handle.notified() => {
                    if let Some(existing) = active_worker.take() {
                        *worker_slot.write().await = None;
                        existing.stop().await;
                    }
                    if *shutdown_rx.borrow() {
                        break;
                    }
                    match load_worker_auth_blocking(Arc::clone(&keystore), opts.scoped_cert.clone()).await {
                        Ok(Some(auth)) => {
                            if *shutdown_rx.borrow() {
                                break;
                            }
                            match spawn_active_worker(
                                auth,
                                &mgr,
                                &cache,
                                Arc::clone(&runner),
                                docker_available,
                                &opts,
                                validated_advertise.as_deref(),
                            ).await {
                                Ok(next) => {
                                    if *shutdown_rx.borrow() {
                                        next.stop().await;
                                        break;
                                    }
                                    *worker_slot.write().await = Some(next.runtime.clone());
                                    active_worker = Some(next);
                                }
                                Err(err) => {
                                    tracing::warn!(error = %err, "failed to reload worker session");
                                }
                            }
                        }
                        Ok(None) => {
                            if let Err(err) = mgr.reconcile_owner("").await {
                                tracing::warn!(error = %err, "failed to clear desktop sharing on sign-out");
                            }
                            tracing::info!("daemon switched to local-only mode (signed out)");
                        }
                        Err(err) => {
                            tracing::warn!(error = %err, "failed to reload stored identity");
                        }
                    }
                }
            }
        }

        if let Some(existing) = active_worker.take() {
            *worker_slot.write().await = None;
            existing.stop().await;
        }
        if tokio::time::timeout(IPC_STOP_TIMEOUT, &mut ipc_task)
            .await
            .is_err()
        {
            ipc_task.abort();
            #[cfg(unix)]
            let _ = remove_unix_socket_if_socket(Path::new(&ipc_ep_cleanup));
        }
        let _ = ipc_ep_cleanup;
        drop(_lock_guard);
        let _ = done_tx.send(true);
    });

    Ok(EmbeddedDaemonHandle {
        status: EmbeddedDaemonStatus::Started,
        ipc_endpoint: ipc_endpoint_ret,
        shutdown_tx: Some(shutdown_tx),
        identity_reload,
        done_rx: Some(done_rx),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use compute_crypto::DeviceKeys;
    use uuid::Uuid;

    fn test_ipc_endpoint(dir: &Path) -> String {
        #[cfg(unix)]
        {
            let _ = dir;
            format!(
                "/tmp/oc-daemon-{}.sock",
                &Uuid::new_v4().simple().to_string()[..12]
            )
        }
        #[cfg(windows)]
        {
            let _ = dir;
            format!(r"\\.\pipe\orbyn-compute-daemon-test-{}", Uuid::new_v4())
        }
    }

    #[tokio::test]
    async fn unit15_embedded_daemon_starts_attaches_without_clobber_and_shuts_down() {
        let dir = std::env::temp_dir().join(format!("orbyn-unit15-daemon-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).expect("mkdir");
        let endpoint = test_ipc_endpoint(&dir);

        let mut opts = NodeDaemonOptions::for_dirs(dir.clone(), dir.join("data"), &endpoint);
        opts.docker_available = Some(false);

        let handle1 = start_or_attach_node_daemon(opts.clone())
            .await
            .expect("start embedded daemon");
        assert_eq!(handle1.status(), EmbeddedDaemonStatus::Started);

        let status = send_ipc_request(&endpoint, &LocalIpcRequest::GetDaemonStatus)
            .await
            .expect("ipc status");
        match status {
            LocalIpcResponse::DaemonStatus { status } => {
                assert!(status.running);
                assert!(!status.auth.logged_in);
            }
            other => panic!("unexpected response: {other:?}"),
        }

        // Second start_or_attach detects live daemon via lockfile without clobbering it; exclusive fails.
        let handle2 = start_or_attach_node_daemon(opts.clone())
            .await
            .expect("attach to running daemon");
        assert_eq!(handle2.status(), EmbeddedDaemonStatus::ExternalRunning);
        assert!(start_node_daemon_exclusive(opts).await.is_err());

        // Shutting down the attached handle leaves the primary daemon alive.
        handle2.shutdown().await;
        assert!(is_ipc_daemon_alive(&endpoint).await);

        // Concurrent shutdown callers both wait until teardown completes cleanly.
        let h1a = handle1.clone();
        let h1b = handle1.clone();
        tokio::join!(h1a.shutdown(), h1b.shutdown());
        assert!(!is_ipc_daemon_alive(&endpoint).await);
        #[cfg(unix)]
        {
            assert!(!Path::new(&endpoint).exists());
            let _ = std::fs::remove_file(format!("{endpoint}.lock"));
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn opt_in_reconnects_with_worker_proof_and_trust_loss_erases_consent() {
        use compute_contracts::{
            ApiError, DeviceRole, NodeBudget, NodeClientMessage, NodeConnectChallenge,
            NodeConnectProof, NodeServerMessage,
        };
        use futures_util::{SinkExt, StreamExt};
        use tokio::net::{TcpListener, TcpStream};
        use tokio_tungstenite::{WebSocketStream, tungstenite::Message};
        async fn handshake(
            listener: &TcpListener,
            nonce: u8,
            key: &[u8; 32],
        ) -> (WebSocketStream<TcpStream>, NodeConnectProof) {
            tokio::time::timeout(Duration::from_secs(10), async {
                let (socket, _) = listener.accept().await.expect("accept client");
                let mut ws = tokio_tungstenite::accept_async(socket)
                    .await
                    .expect("upgrade connection");
                let challenge = NodeServerMessage::Challenge {
                    challenge: NodeConnectChallenge {
                        nonce_b64: B64.encode([nonce; 32]),
                        issued_at_unix: 100,
                        expires_at_unix: 200,
                    },
                };
                ws.send(Message::Text(
                    serde_json::to_string(&challenge)
                        .expect("encode challenge")
                        .into(),
                ))
                .await
                .expect("send challenge");
                let frame = ws
                    .next()
                    .await
                    .expect("authentication frame")
                    .expect("read proof");
                let NodeClientMessage::Authenticate { proof } =
                    serde_json::from_str(frame.to_text().expect("text frame"))
                        .expect("decode authentication")
                else {
                    panic!("expected signed handshake")
                };
                assert_eq!(proof.nonce_b64, B64.encode([nonce; 32]));
                let sig: [u8; 64] = B64
                    .decode(&proof.signature_b64)
                    .expect("decode signature")
                    .try_into()
                    .expect("signature length");
                compute_crypto::verify_connect_proof(
                    key,
                    &proof.account_id,
                    &proof.device_id,
                    &[nonce; 32],
                    proof.signed_at_unix,
                    &sig,
                )
                .expect("verify device signature");
                (ws, proof)
            })
            .await
            .expect("worker should reconnect")
        }
        let dir = std::env::temp_dir().join(format!("orbyn-reconnect-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).expect("create temp dir");
        let endpoint = test_ipc_endpoint(&dir);
        let mut opts = NodeDaemonOptions::for_dirs(dir.clone(), dir.join("data"), &endpoint);
        opts.docker_available = Some(true);
        let mut policy = crate::policy::default_policy(dir.join("data").to_string_lossy());
        policy.ceiling.min_free_disk_bytes = 0;
        crate::policy::save_policy(&dir.join("node-policy.toml"), &policy)
            .expect("save test policy");
        let keys = DeviceKeys::generate().expect("generate device keys");
        let hub = TcpListener::bind("127.0.0.1:0").await.expect("bind Hub");
        let engine = TcpListener::bind("127.0.0.1:0").await.expect("bind Engine");
        let identity = StoredDeviceIdentity {
            account_id: Uuid::new_v4().to_string(),
            device_id: Uuid::new_v4().to_string(),
            device_name: "test-device".into(),
            email: "dev@example.com".into(),
            engine_url: format!("http://{}", engine.local_addr().expect("Engine address")),
            hub_url: format!("http://{}", hub.local_addr().expect("Hub address")),
            session_token: "test-session".into(),
            device_keys_b64: B64.encode(keys.to_bytes().as_slice()),
        };
        FileKeyStore::new(dir.join("identity.json"))
            .save(&identity)
            .expect("store identity");
        let current = serde_json::json!({"device":{"id":identity.device_id,"name":"test-device","platform":"linux","current":true,"state":"trusted","signing_key":B64.encode(keys.public().signing),"agreement_key":B64.encode(keys.public().agreement)}});
        let app = axum::Router::new().route(
            "/v1/devices/current",
            axum::routing::get(move || async move { axum::Json(current) }),
        );
        let server =
            tokio::spawn(async move { axum::serve(engine, app).await.expect("serve Engine") });
        let handle = start_or_attach_node_daemon(opts)
            .await
            .expect("start daemon");
        let (mut client, proof) = handshake(&hub, 1, &keys.public().signing).await;
        assert_eq!(proof.role, DeviceRole::Client);
        let auth = NodeServerMessage::Authenticated {
            device_id: identity.device_id.clone(),
            status: NodeStatus::Paused,
            reattached_leases: vec![],
        };
        client
            .send(Message::Text(
                serde_json::to_string(&auth)
                    .expect("encode authentication")
                    .into(),
            ))
            .await
            .expect("authenticate client");
        let reply = send_ipc_request(
            &endpoint,
            &LocalIpcRequest::EnableWorker {
                account_id: identity.account_id.clone(),
                device_id: identity.device_id.clone(),
                budget: NodeBudget {
                    sharing_enabled: true,
                    ..Default::default()
                },
            },
        )
        .await
        .expect("enable worker");
        assert!(
            matches!(reply, LocalIpcResponse::PolicyUpdated { .. }),
            "{reply:?}"
        );
        let (mut worker, proof) = handshake(&hub, 2, &keys.public().signing).await;
        assert_eq!(proof.role, DeviceRole::Both);
        assert!(proof.active_budget.sharing_enabled);
        let rejection = NodeServerMessage::Error {
            error: ApiError::new("device_not_trusted", "Trust was removed"),
        };
        worker
            .send(Message::Text(
                serde_json::to_string(&rejection)
                    .expect("encode rejection")
                    .into(),
            ))
            .await
            .expect("reject untrusted device");
        let (_ws, proof) = handshake(&hub, 3, &keys.public().signing).await;
        assert_eq!(proof.role, DeviceRole::Client);
        assert!(!proof.active_budget.sharing_enabled);
        handle.shutdown().await;
        server.abort();
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn unit15_embedded_daemon_reloads_identity_and_clears_on_logout() {
        let dir = std::env::temp_dir().join(format!("orbyn-unit15-reload-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).expect("mkdir");
        let endpoint = test_ipc_endpoint(&dir);

        let mut opts = NodeDaemonOptions::for_dirs(dir.clone(), dir.join("data"), &endpoint);
        opts.docker_available = Some(false);

        let handle = start_or_attach_node_daemon(opts)
            .await
            .expect("start embedded daemon");
        assert_eq!(handle.status(), EmbeddedDaemonStatus::Started);

        let keys = DeviceKeys::generate().expect("keys");
        FileKeyStore::new(dir.join("identity.json"))
            .save(&StoredDeviceIdentity {
                account_id: "acct-15".into(),
                device_id: "dev-15".into(),
                device_name: "mac-local".into(),
                email: "dev@orbyn.dev".into(),
                engine_url: "https://api.orbyn.dev".into(),
                hub_url: "https://compute.orbyn.dev".into(),
                session_token: "tok-15".into(),
                device_keys_b64: B64.encode(keys.to_bytes().as_slice()),
            })
            .expect("save identity");
        handle.notify_identity_changed();
        tokio::time::sleep(Duration::from_millis(80)).await;

        let after_signin = send_ipc_request(&endpoint, &LocalIpcRequest::GetDaemonStatus)
            .await
            .expect("status after signin");
        match after_signin {
            LocalIpcResponse::DaemonStatus { status } => {
                assert!(status.auth.logged_in);
                assert_eq!(status.auth.device_id.as_deref(), Some("dev-15"));
            }
            other => panic!("unexpected response: {other:?}"),
        }

        // Shutdown stops an active unreachable-Hub worker promptly (without hanging 3s in connect_async).
        let logout_resp =
            send_ipc_request(&endpoint, &LocalIpcRequest::Logout { forget_keys: true })
                .await
                .expect("logout");
        assert!(matches!(logout_resp, LocalIpcResponse::Ok { .. }));
        tokio::time::sleep(Duration::from_millis(80)).await;

        let after_logout = send_ipc_request(&endpoint, &LocalIpcRequest::GetDaemonStatus)
            .await
            .expect("status after logout");
        match after_logout {
            LocalIpcResponse::DaemonStatus { status } => {
                assert!(!status.auth.logged_in);
            }
            other => panic!("unexpected response: {other:?}"),
        }

        handle.shutdown().await;
        #[cfg(unix)]
        let _ = std::fs::remove_file(format!("{endpoint}.lock"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn unit15_ipc_refuses_to_unlink_regular_file_at_socket_path() {
        let dir = std::env::temp_dir().join(format!("orbyn-unit15-nonsock-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).expect("mkdir");
        let regular_path = dir.join("not-a-socket");
        std::fs::write(&regular_path, b"keep-me").expect("write regular file");
        let endpoint = regular_path.to_string_lossy().into_owned();

        let mut opts = NodeDaemonOptions::for_dirs(dir.clone(), dir.join("data"), &endpoint);
        opts.docker_available = Some(false);

        let err = match start_node_daemon_exclusive(opts).await {
            Ok(_) => panic!("regular file at socket path must fail"),
            Err(e) => e,
        };
        assert!(
            err.to_string().contains("non-socket"),
            "unexpected error: {err}"
        );
        assert_eq!(
            std::fs::read(&regular_path).expect("still intact"),
            b"keep-me"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }
}
