//! Backend abstraction over `compute-node` HTTP/Auth/CAS clients for `compute-mcp`.

use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::{Arc, Mutex};

use zeroize::Zeroizing;

use compute_contracts::{
    CacheStatusView, JobListResponse, JobStatusResponse, LocalIpcRequest, LocalIpcResponse,
    LogsPageResponse, NodeListResponse, QueueStatusResponse, SubmitJobRequest, SubmitJobResponse,
};
use compute_crypto::DevicePublic;
use compute_node::NodeError;
use compute_node::client::{
    CasTransport, EngineAuthClient, HttpEngineClient, HubHttpClient, KeyStore, StoredDeviceIdentity,
};
use compute_node::worker::{EnginePeerResolver, PeerKeyResolver, trusted_recipients_from_devices};

use crate::error::McpError;

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Backend interface consumed by MCP tools and task handlers.
pub trait McpHubBackend: Send + Sync {
    fn load_identity(&self) -> Result<StoredDeviceIdentity, McpError>;

    fn list_trusted_recipients(
        &self,
    ) -> BoxFuture<'_, Result<Vec<(String, DevicePublic)>, McpError>>;

    fn list_nodes(&self) -> BoxFuture<'_, Result<NodeListResponse, McpError>>;

    fn get_queue_status(&self) -> BoxFuture<'_, Result<QueueStatusResponse, McpError>>;

    fn list_jobs(&self, limit: Option<usize>) -> BoxFuture<'_, Result<JobListResponse, McpError>>;

    fn submit_job<'a>(
        &'a self,
        req: &'a SubmitJobRequest,
    ) -> BoxFuture<'a, Result<SubmitJobResponse, McpError>>;

    fn get_job<'a>(&'a self, job_id: &'a str)
    -> BoxFuture<'a, Result<JobStatusResponse, McpError>>;

    fn cancel_job<'a>(&'a self, job_id: &'a str) -> BoxFuture<'a, Result<(), McpError>>;

    fn get_logs<'a>(
        &'a self,
        job_id: &'a str,
        cursor: Option<u64>,
    ) -> BoxFuture<'a, Result<LogsPageResponse, McpError>>;

    fn cas_transport(&self) -> Result<Arc<dyn CasTransport>, McpError>;

    fn peer_key_resolver(&self) -> Result<Arc<dyn PeerKeyResolver>, McpError>;

    fn local_cache_status(&self) -> BoxFuture<'_, Result<CacheStatusView, McpError>> {
        Box::pin(async move {
            let ipc_endpoint = compute_node::platform::default_ipc_endpoint();
            if let Ok(LocalIpcResponse::CacheStatus { cache }) =
                compute_node::ipc::send_ipc_request(&ipc_endpoint, &LocalIpcRequest::GetCacheStatus)
                    .await
            {
                return Ok(cache);
            }
            let config_dir = compute_node::platform::default_config_dir();
            let fallback_data_dir = compute_node::platform::default_data_dir();
            let policy_path = config_dir.join("node-policy.toml");
            let mgr = compute_node::policy::PolicyManager::load_or_init(
                policy_path,
                &fallback_data_dir.to_string_lossy(),
            )?;
            let snap = mgr.snapshot().await;
            let cas = compute_node::cache::CasStore::open(&snap.data_dir)?;
            Ok(cas.status(
                snap.ceiling.max_storage_bytes,
                snap.ceiling.min_free_disk_bytes,
            )?)
        })
    }
}

struct CachedClients {
    hub_url: String,
    engine_url: String,
    session_token: Zeroizing<String>,
    hub: HubHttpClient,
    engine: HttpEngineClient,
    peer_resolver: Arc<EnginePeerResolver>,
}

/// Live backend backed by `compute_node::client::{KeyStore, HttpEngineClient, HubHttpClient}`.
#[derive(Clone)]
pub struct LiveHubBackend {
    keystore: Arc<dyn KeyStore>,
    cached: Arc<Mutex<Option<CachedClients>>>,
    config_dir: Option<PathBuf>,
    fallback_data_dir: Option<PathBuf>,
    ipc_endpoint: Option<String>,
}

impl LiveHubBackend {
    pub fn new(keystore: Arc<dyn KeyStore>) -> Self {
        Self {
            keystore,
            cached: Arc::new(Mutex::new(None)),
            config_dir: None,
            fallback_data_dir: None,
            ipc_endpoint: None,
        }
    }

    #[must_use]
    pub fn with_local_paths(
        mut self,
        config_dir: PathBuf,
        fallback_data_dir: PathBuf,
        ipc_endpoint: String,
    ) -> Self {
        self.config_dir = Some(config_dir);
        self.fallback_data_dir = Some(fallback_data_dir);
        self.ipc_endpoint = Some(ipc_endpoint);
        self
    }

    fn cached_clients(
        &self,
    ) -> Result<
        (
            StoredDeviceIdentity,
            HubHttpClient,
            HttpEngineClient,
            Arc<EnginePeerResolver>,
        ),
        McpError,
    > {
        let id = self.load_identity()?;
        let mut guard = self
            .cached
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(entry) = guard.as_ref()
            && entry.hub_url == id.hub_url
            && entry.engine_url == id.engine_url
            && entry.session_token.as_str() == id.session_token
        {
            return Ok((
                id,
                entry.hub.clone(),
                entry.engine.clone(),
                entry.peer_resolver.clone(),
            ));
        }
        let hub = HubHttpClient::new(&id.hub_url, &id.session_token)?;
        let engine = HttpEngineClient::new(&id.engine_url)?;
        let peer_resolver = Arc::new(EnginePeerResolver::new(Arc::new(engine.clone()), &id)?);
        *guard = Some(CachedClients {
            hub_url: id.hub_url.clone(),
            engine_url: id.engine_url.clone(),
            session_token: Zeroizing::new(id.session_token.clone()),
            hub: hub.clone(),
            engine: engine.clone(),
            peer_resolver: peer_resolver.clone(),
        });
        Ok((id, hub, engine, peer_resolver))
    }

    fn hub_client(&self) -> Result<HubHttpClient, McpError> {
        let (_, hub, _, _) = self.cached_clients()?;
        Ok(hub)
    }
}

impl McpHubBackend for LiveHubBackend {
    fn load_identity(&self) -> Result<StoredDeviceIdentity, McpError> {
        self.keystore.load()?.ok_or_else(|| {
            NodeError::Auth("not signed in; run `orbyn-compute login` first".into()).into()
        })
    }

    fn list_trusted_recipients(
        &self,
    ) -> BoxFuture<'_, Result<Vec<(String, DevicePublic)>, McpError>> {
        Box::pin(async move {
            let (id, _, engine, _) = self.cached_clients()?;
            let keys = id.decode_keys()?;
            let devices = engine.list_devices(&id.session_token).await?;
            Ok(trusted_recipients_from_devices(
                &devices,
                &id.device_id,
                keys.public(),
            ))
        })
    }

    fn list_nodes(&self) -> BoxFuture<'_, Result<NodeListResponse, McpError>> {
        Box::pin(async move {
            let hub = self.hub_client()?;
            Ok(hub.list_nodes().await?)
        })
    }

    fn get_queue_status(&self) -> BoxFuture<'_, Result<QueueStatusResponse, McpError>> {
        Box::pin(async move {
            let hub = self.hub_client()?;
            Ok(hub.get_queue_status().await?)
        })
    }

    fn list_jobs(&self, limit: Option<usize>) -> BoxFuture<'_, Result<JobListResponse, McpError>> {
        Box::pin(async move {
            let hub = self.hub_client()?;
            Ok(hub.list_jobs(limit).await?)
        })
    }

    fn submit_job<'a>(
        &'a self,
        req: &'a SubmitJobRequest,
    ) -> BoxFuture<'a, Result<SubmitJobResponse, McpError>> {
        Box::pin(async move {
            let hub = self.hub_client()?;
            Ok(hub.submit_job(req).await?)
        })
    }

    fn get_job<'a>(
        &'a self,
        job_id: &'a str,
    ) -> BoxFuture<'a, Result<JobStatusResponse, McpError>> {
        Box::pin(async move {
            let hub = self.hub_client()?;
            Ok(hub.get_job(job_id).await?)
        })
    }

    fn cancel_job<'a>(&'a self, job_id: &'a str) -> BoxFuture<'a, Result<(), McpError>> {
        Box::pin(async move {
            let hub = self.hub_client()?;
            Ok(hub.cancel_job(job_id).await?)
        })
    }

    fn get_logs<'a>(
        &'a self,
        job_id: &'a str,
        cursor: Option<u64>,
    ) -> BoxFuture<'a, Result<LogsPageResponse, McpError>> {
        Box::pin(async move {
            let hub = self.hub_client()?;
            Ok(hub.get_logs(job_id, cursor).await?)
        })
    }

    fn cas_transport(&self) -> Result<Arc<dyn CasTransport>, McpError> {
        Ok(Arc::new(self.hub_client()?))
    }

    fn peer_key_resolver(&self) -> Result<Arc<dyn PeerKeyResolver>, McpError> {
        let (_, _, _, peer_resolver) = self.cached_clients()?;
        Ok(peer_resolver)
    }

    fn local_cache_status(&self) -> BoxFuture<'_, Result<CacheStatusView, McpError>> {
        let config_dir = self
            .config_dir
            .clone()
            .unwrap_or_else(compute_node::platform::default_config_dir);
        let fallback_data_dir = self
            .fallback_data_dir
            .clone()
            .unwrap_or_else(compute_node::platform::default_data_dir);
        let ipc_endpoint = self
            .ipc_endpoint
            .clone()
            .unwrap_or_else(compute_node::platform::default_ipc_endpoint);
        Box::pin(async move {
            if let Ok(LocalIpcResponse::CacheStatus { cache }) =
                compute_node::ipc::send_ipc_request(&ipc_endpoint, &LocalIpcRequest::GetCacheStatus)
                    .await
            {
                return Ok(cache);
            }
            let policy_path = config_dir.join("node-policy.toml");
            let mgr = compute_node::policy::PolicyManager::load_or_init(
                policy_path,
                &fallback_data_dir.to_string_lossy(),
            )?;
            let snap = mgr.snapshot().await;
            let cas = compute_node::cache::CasStore::open(&snap.data_dir)?;
            Ok(cas.status(
                snap.ceiling.max_storage_bytes,
                snap.ceiling.min_free_disk_bytes,
            )?)
        })
    }
}
