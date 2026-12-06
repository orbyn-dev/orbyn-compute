//! Reusable in-process compute node daemon supervisor shared by `orbyn-compute node start`
//! and `Orbyn Compute.app` (Tauri background worker + local IPC server).

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use compute_contracts::{LocalIpcRequest, LocalIpcResponse, NodeStatus, ScopedWorkerCert};
use compute_crypto::DevicePublic;
use tokio::sync::{Mutex, Notify, RwLock, oneshot, watch};
use tokio::task::JoinHandle;

use crate::cache::CasStore;
use crate::client::{
    CasTransport, FileKeyStore, HttpEngineClient, HubHttpClient, KeyStore, ScopedHubCasClient,
    ScopedWorkerCredentialsFile, StoredDeviceIdentity,
};
use crate::error::NodeError;
use crate::ipc::{DaemonState, send_ipc_request, serve_ipc_with_ready};
use crate::lan::{LanServer, LanServerState, validate_lan_endpoint};
use crate::platform::check_docker_available;
use crate::policy::PolicyManager;
use crate::runner::{ContainerRunner, PolicyRunner, ProcessRunner, SandboxRunner};
use crate::worker::{
    EnginePeerResolver, PeerKeyResolver, StaticPeerResolver, WorkerConfig, WorkerRuntime,
    new_workspace_scratch_dir,
};

const EXTERNAL_PROBE_TIMEOUT: Duration = Duration::from_millis(400);
const WORKER_STOP_TIMEOUT: Duration = Duration::from_secs(3);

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
    supervisor_task: Arc<Mutex<Option<JoinHandle<()>>>>,
}

impl EmbeddedDaemonHandle {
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

    /// Gracefully stops an embedded daemon started by this handle (cancelling active leases/shells
    /// and removing the Unix IPC socket). Calling this on [`EmbeddedDaemonStatus::ExternalRunning`]
    /// is a no-op so external services stay alive.
    pub async fn shutdown(&self) {
        if self.status != EmbeddedDaemonStatus::Started {
            return;
        }
        if let Some(tx) = &self.shutdown_tx {
            let _ = tx.send(true);
        }
        let task = self.supervisor_task.lock().await.take();
        if let Some(handle) = task {
            let _ = tokio::time::timeout(Duration::from_secs(5), handle).await;
        }
    }
}

/// Probes whether a daemon is already responding to `GetDaemonStatus` on `ipc_endpoint`.
pub async fn is_ipc_daemon_alive(ipc_endpoint: &str) -> bool {
    matches!(
        tokio::time::timeout(
            EXTERNAL_PROBE_TIMEOUT,
            send_ipc_request(ipc_endpoint, &LocalIpcRequest::GetDaemonStatus),
        )
        .await,
        Ok(Ok(LocalIpcResponse::DaemonStatus { .. }))
    )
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

fn load_scoped_auth(cert_path: &std::path::Path) -> Result<WorkerStartAuth, NodeError> {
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
    scoped_cert: Option<&std::path::Path>,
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
    if is_ipc_daemon_alive(&opts.ipc_endpoint).await {
        return Err(NodeError::Ipc(format!(
            "a compute node daemon is already running on `{}`",
            opts.ipc_endpoint
        )));
    }
    start_or_attach_node_daemon(opts).await
}

/// Probes `opts.ipc_endpoint` and either attaches to an already-running external daemon or starts
/// an in-process daemon (local IPC server + Hub worker loop with live identity reload).
pub async fn start_or_attach_node_daemon(
    opts: NodeDaemonOptions,
) -> Result<EmbeddedDaemonHandle, NodeError> {
    if is_ipc_daemon_alive(&opts.ipc_endpoint).await {
        return Ok(EmbeddedDaemonHandle {
            status: EmbeddedDaemonStatus::ExternalRunning,
            ipc_endpoint: opts.ipc_endpoint,
            shutdown_tx: None,
            identity_reload: Arc::new(Notify::new()),
            supervisor_task: Arc::new(Mutex::new(None)),
        });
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

    let initial_auth = load_worker_auth(keystore.as_ref(), opts.scoped_cert.as_deref())?;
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
            tracing::info!("daemon starting in local-only mode (not signed in)");
            None
        }
    };

    let worker_slot = Arc::new(RwLock::new(
        active_worker.as_ref().map(|w| w.runtime.clone()),
    ));
    let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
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
    let ipc_endpoint_ret = opts.ipc_endpoint.clone();
    let ipc_rx = shutdown_rx.clone();
    let (ready_tx, ready_rx) = oneshot::channel();
    let ipc_task = tokio::spawn(async move {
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
            let _ = ipc_task.await;
            return Err(err);
        }
        Err(_) => {
            let _ = shutdown_tx.send(true);
            if let Some(w) = active_worker.take() {
                w.stop().await;
            }
            let _ = ipc_task.await;
            return Err(NodeError::Ipc(
                "IPC server exited unexpectedly before binding".into(),
            ));
        }
    }

    let reload_handle = Arc::clone(&identity_reload);
    let supervisor_task = tokio::spawn(async move {
        loop {
            if *shutdown_rx.borrow() {
                break;
            }
            tokio::select! {
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        break;
                    }
                }
                _ = reload_handle.notified() => {
                    if let Some(existing) = active_worker.take() {
                        *worker_slot.write().await = None;
                        existing.stop().await;
                    }
                    match load_worker_auth(keystore.as_ref(), opts.scoped_cert.as_deref()) {
                        Ok(Some(auth)) => {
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
                                    *worker_slot.write().await = Some(next.runtime.clone());
                                    active_worker = Some(next);
                                }
                                Err(err) => {
                                    tracing::warn!(error = %err, "failed to reload worker session");
                                }
                            }
                        }
                        Ok(None) => {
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
        let _ = ipc_task.await;
    });

    Ok(EmbeddedDaemonHandle {
        status: EmbeddedDaemonStatus::Started,
        ipc_endpoint: ipc_endpoint_ret,
        shutdown_tx: Some(shutdown_tx),
        identity_reload,
        supervisor_task: Arc::new(Mutex::new(Some(supervisor_task))),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use compute_crypto::DeviceKeys;
    use uuid::Uuid;

    fn test_ipc_endpoint(dir: &std::path::Path) -> String {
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

        // Second start_or_attach detects live daemon without clobbering it; exclusive start fails.
        let handle2 = start_or_attach_node_daemon(opts.clone())
            .await
            .expect("attach to running daemon");
        assert_eq!(handle2.status(), EmbeddedDaemonStatus::ExternalRunning);
        assert!(start_node_daemon_exclusive(opts).await.is_err());

        // Shutting down the attached handle leaves the primary daemon alive.
        handle2.shutdown().await;
        assert!(is_ipc_daemon_alive(&endpoint).await);

        // Shutting down the primary handle stops IPC and removes Unix socket file.
        handle1.shutdown().await;
        assert!(!is_ipc_daemon_alive(&endpoint).await);
        #[cfg(unix)]
        assert!(!std::path::Path::new(&endpoint).exists());

        let _ = std::fs::remove_dir_all(&dir);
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
        let _ = std::fs::remove_dir_all(&dir);
    }
}
