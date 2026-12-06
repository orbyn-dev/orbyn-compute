//! Backend abstraction over `compute-node` HTTP/Auth/CAS clients for `compute-mcp`.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use compute_contracts::{
    JobStatusResponse, LogsPageResponse, NodeListResponse, SubmitJobRequest, SubmitJobResponse,
};
use compute_crypto::DevicePublic;
use compute_node::NodeError;
use compute_node::client::{
    CasTransport, EngineAuthClient, HttpEngineClient, HubHttpClient, KeyStore, StoredDeviceIdentity,
};

use crate::error::McpError;

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Backend interface consumed by MCP tools and task handlers.
pub trait McpHubBackend: Send + Sync {
    fn load_identity(&self) -> Result<StoredDeviceIdentity, McpError>;

    fn list_trusted_recipients(
        &self,
    ) -> BoxFuture<'_, Result<Vec<(String, DevicePublic)>, McpError>>;

    fn list_nodes(&self) -> BoxFuture<'_, Result<NodeListResponse, McpError>>;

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
}

/// Live backend backed by `compute_node::client::{KeyStore, HttpEngineClient, HubHttpClient}`.
#[derive(Clone)]
pub struct LiveHubBackend {
    keystore: Arc<dyn KeyStore>,
}

impl LiveHubBackend {
    pub fn new(keystore: Arc<dyn KeyStore>) -> Self {
        Self { keystore }
    }

    fn hub_client(&self) -> Result<HubHttpClient, McpError> {
        let id = self.load_identity()?;
        Ok(HubHttpClient::new(&id.hub_url, &id.session_token)?)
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
            let id = self.load_identity()?;
            let keys = id.decode_keys()?;
            let engine = HttpEngineClient::new(&id.engine_url)?;
            let devices = engine.list_devices(&id.session_token).await?;
            let mut recipients = Vec::new();
            for dev in devices {
                if dev.state != "trusted" {
                    continue;
                }
                if let (Ok(sig), Ok(agr)) =
                    (B64.decode(&dev.signing_key), B64.decode(&dev.agreement_key))
                    && let (Ok(signing), Ok(agreement)) =
                        (sig.as_slice().try_into(), agr.as_slice().try_into())
                {
                    recipients.push((dev.id, DevicePublic { signing, agreement }));
                }
            }
            if !recipients.iter().any(|(d, _)| d == &id.device_id) {
                recipients.push((id.device_id.clone(), keys.public()));
            }
            Ok(recipients)
        })
    }

    fn list_nodes(&self) -> BoxFuture<'_, Result<NodeListResponse, McpError>> {
        Box::pin(async move {
            let hub = self.hub_client()?;
            Ok(hub.list_nodes().await?)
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
}
