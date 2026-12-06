//! Engine authentication (`opaque-ke` 4.0 + `orbyn/device-login/v2`), Hub HTTP client, and local KeyStore.

use std::fmt;
use std::future::Future;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Mutex;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use compute_contracts::{
    ApiError, CasMissingRequest, CasMissingResponse, JobStatusResponse, LogsPageResponse,
    NodeBudget, NodeControlAction, NodeListResponse, RemoteBudgetUpdateRequest,
    RemoteNodeControlRequest, SubmitJobRequest, SubmitJobResponse,
};
use compute_crypto::DeviceKeys;
use opaque_argon2::{Algorithm, Argon2, Params, Version};
use opaque_ke::ciphersuite::CipherSuite;
use opaque_ke::{
    ClientLogin, ClientLoginFinishParameters, CredentialResponse, Identifiers, Ristretto255,
    TripleDh,
};
use opaque_rand_core::OsRng;
use reqwest::Url;
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::error::NodeError;
use crate::platform::{current_os, set_restrictive_file_permissions};

const HTTP_TIMEOUT: Duration = Duration::from_secs(30);
const HTTP_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_JSON_BODY: u64 = 16 * 1024 * 1024;
const OPAQUE_LOGIN_CONTEXT: &[u8] = b"orbyn/opaque-login/v1";
const DEVICE_LOGIN_V2_CONTEXT: &str = "orbyn/device-login/v2";

/// Matching `orbyn-engine`'s OPAQUE 4.0 ciphersuite (`Ristretto255` + `TripleDh/Sha512` + `Argon2id`).
pub struct OrbynOpaqueSuite;

impl CipherSuite for OrbynOpaqueSuite {
    type OprfCs = Ristretto255;
    type KeyExchange = TripleDh<Ristretto255, opaque_sha2::Sha512>;
    type Ksf = Argon2<'static>;
}

fn opaque_ksf() -> Argon2<'static> {
    // Documented Argon2id parameters matching orbyn-auth-client: 64 MiB, 3 passes, 1 lane.
    #[allow(clippy::expect_used)]
    let params = Params::new(64 * 1024, 3, 1, None).expect("constant argon2 params");
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
}

/// Returns true only when `address` uses an explicit loopback IP literal (`127.0.0.1`, `[::1]`).
/// Hostnames like `localhost` never qualify because DNS/hosts entries can redirect them.
pub fn is_loopback_literal(address: &str) -> bool {
    let Ok(url) = Url::parse(address) else {
        return false;
    };
    let Some(host) = url.host_str() else {
        return false;
    };
    let host = host.trim_start_matches('[').trim_end_matches(']');
    host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

/// Validates a Hub or Engine base URL: `https://` anywhere, or `http://` strictly on loopback literals.
pub fn validate_base_url(base: &str) -> Result<Url, NodeError> {
    let url = Url::parse(base)
        .map_err(|_| NodeError::InvalidInput("base URL is not a valid URL".into()))?;
    let loopback = is_loopback_literal(base);
    let scheme_ok = url.scheme() == "https" || (url.scheme() == "http" && loopback);
    let clean = url.username().is_empty()
        && url.password().is_none()
        && url.query().is_none()
        && url.fragment().is_none()
        && url.path() == "/";
    if !scheme_ok || !clean || url.host_str().is_none() {
        return Err(NodeError::InvalidInput(
            "URL must use https (or http only for loopback IP literals 127.0.0.1 / [::1]) with no path or userinfo".into(),
        ));
    }
    Ok(url)
}

/// Converts a validated base URL (`https://` or loopback `http://`) to a WebSocket URL (`wss://` or loopback `ws://`).
pub fn validate_ws_url(base: &str, path: &str) -> Result<String, NodeError> {
    let url = validate_base_url(base)?;
    let normalized = url.as_str().trim_end_matches('/');
    let ws_base = if let Some(rest) = normalized.strip_prefix("https://") {
        format!("wss://{rest}")
    } else if let Some(rest) = normalized.strip_prefix("http://") {
        format!("ws://{rest}")
    } else {
        return Err(NodeError::InvalidInput("unsupported URL scheme".into()));
    };
    Ok(format!("{ws_base}{path}"))
}

fn build_http_client(base: &str) -> Result<(reqwest::Client, String), NodeError> {
    let url = validate_base_url(base)?;
    let loopback = is_loopback_literal(base);
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .https_only(!loopback)
        .timeout(HTTP_TIMEOUT)
        .connect_timeout(HTTP_CONNECT_TIMEOUT)
        .user_agent(concat!("orbyn-compute-node/", env!("CARGO_PKG_VERSION")))
        .build()
        .map_err(|e| NodeError::Transport(e.to_string()))?;
    Ok((client, url.as_str().trim_end_matches('/').to_string()))
}

/// Known trusted device entry cached in [`StoredDeviceIdentity`] for wrapping job keys.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EngineDeviceRecord {
    pub id: String,
    pub name: String,
    pub platform: String,
    #[serde(default)]
    pub app: Option<String>,
    pub state: String,
    pub signing_key: String,
    pub agreement_key: String,
    pub current: bool,
}

/// Local device identity & session persisted by [`KeyStore`]. Redacted in `Debug` and zeroized on drop.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct StoredDeviceIdentity {
    pub account_id: String,
    pub device_id: String,
    pub device_name: String,
    pub email: String,
    pub engine_url: String,
    pub hub_url: String,
    pub session_token: String,
    /// Base64url-encoded 64-byte `DeviceKeys` (`signing || agreement`).
    pub device_keys_b64: String,
}

impl fmt::Debug for StoredDeviceIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StoredDeviceIdentity")
            .field("account_id", &self.account_id)
            .field("device_id", &self.device_id)
            .field("device_name", &self.device_name)
            .field("email", &self.email)
            .field("engine_url", &self.engine_url)
            .field("hub_url", &self.hub_url)
            .field("session_token", &"[redacted]")
            .field("device_keys_b64", &"[redacted]")
            .finish()
    }
}

impl StoredDeviceIdentity {
    /// Decodes the device's Ed25519 + X25519 keypair.
    pub fn decode_keys(&self) -> Result<DeviceKeys, NodeError> {
        let bytes = Zeroizing::new(
            B64.decode(&self.device_keys_b64)
                .map_err(|_| NodeError::Auth("invalid stored device key encoding".into()))?,
        );
        Ok(DeviceKeys::from_bytes(&bytes)?)
    }
}

/// Storage abstraction for device identity and session token.
pub trait KeyStore: Send + Sync {
    fn load(&self) -> Result<Option<StoredDeviceIdentity>, NodeError>;
    fn save(&self, identity: &StoredDeviceIdentity) -> Result<(), NodeError>;
    fn clear(&self) -> Result<(), NodeError>;
}

/// File-backed [`KeyStore`] writing `identity.json` with `0600` permissions on Unix.
#[derive(Clone, Debug)]
pub struct FileKeyStore {
    path: PathBuf,
}

impl FileKeyStore {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl KeyStore for FileKeyStore {
    fn load(&self) -> Result<Option<StoredDeviceIdentity>, NodeError> {
        if !self.path.exists() {
            return Ok(None);
        }
        let raw = Zeroizing::new(std::fs::read_to_string(&self.path).map_err(|source| {
            NodeError::Io {
                context: "read identity.json",
                source,
            }
        })?);
        let parsed: StoredDeviceIdentity = serde_json::from_str(&raw)?;
        Ok(Some(parsed))
    }

    fn save(&self, identity: &StoredDeviceIdentity) -> Result<(), NodeError> {
        if let Some(parent) = self.path.parent() {
            std::fs::create_dir_all(parent).map_err(|source| NodeError::Io {
                context: "create keystore directory",
                source,
            })?;
        }
        let json = Zeroizing::new(serde_json::to_vec_pretty(identity)?);
        let tmp = self.path.with_extension("json.tmp");
        std::fs::write(&tmp, json.as_slice()).map_err(|source| NodeError::Io {
            context: "write temporary identity.json",
            source,
        })?;
        set_restrictive_file_permissions(&tmp)?;
        std::fs::rename(&tmp, &self.path).map_err(|source| NodeError::Io {
            context: "commit identity.json",
            source,
        })?;
        Ok(())
    }

    fn clear(&self) -> Result<(), NodeError> {
        if self.path.exists() {
            std::fs::remove_file(&self.path).map_err(|source| NodeError::Io {
                context: "remove identity.json",
                source,
            })?;
        }
        Ok(())
    }
}

/// In-memory [`KeyStore`] for deterministic unit tests.
#[derive(Default)]
pub struct MemoryKeyStore {
    inner: Mutex<Option<StoredDeviceIdentity>>,
}

impl KeyStore for MemoryKeyStore {
    fn load(&self) -> Result<Option<StoredDeviceIdentity>, NodeError> {
        let guard = self
            .inner
            .lock()
            .map_err(|_| NodeError::Auth("memory keystore lock poisoned".into()))?;
        Ok(guard.clone())
    }

    fn save(&self, identity: &StoredDeviceIdentity) -> Result<(), NodeError> {
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| NodeError::Auth("memory keystore lock poisoned".into()))?;
        *guard = Some(identity.clone());
        Ok(())
    }

    fn clear(&self) -> Result<(), NodeError> {
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| NodeError::Auth("memory keystore lock poisoned".into()))?;
        *guard = None;
        Ok(())
    }
}

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Authentication client trait against `orbyn-engine`.
pub trait EngineAuthClient: Send + Sync {
    fn login<'a>(
        &'a self,
        email: &'a str,
        password: &'a str,
        device_name: &'a str,
        hub_url: &'a str,
    ) -> BoxFuture<'a, Result<StoredDeviceIdentity, NodeError>>;

    fn list_devices<'a>(
        &'a self,
        bearer_token: &'a str,
    ) -> BoxFuture<'a, Result<Vec<EngineDeviceRecord>, NodeError>>;
}

#[derive(Serialize)]
struct LoginStartBody<'a> {
    email: &'a str,
    credential_request: &'a str,
}

#[derive(Deserialize)]
struct LoginStartedBody {
    login_id: String,
    credential_response: String,
}

#[derive(Serialize)]
struct NewDeviceBody<'a> {
    name: &'a str,
    platform: &'a str,
    signing_key: &'a str,
    agreement_key: &'a str,
    app: &'a str,
}

#[derive(Serialize)]
struct LoginFinishBody<'a> {
    login_id: &'a str,
    credential_finalization: &'a str,
    device: NewDeviceBody<'a>,
    device_signature: &'a str,
}

#[derive(Deserialize)]
struct SessionCreatedBody {
    token: String,
    account_id: String,
    device_id: String,
}

#[derive(Deserialize)]
struct DeviceListBody {
    devices: Vec<EngineDeviceRecord>,
}

fn push_len_prefixed(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&(bytes.len() as u64).to_be_bytes());
    out.extend_from_slice(bytes);
}

/// Builds the exact `orbyn/device-login/v2` payload signed by `DeviceKeys` for `app = "compute"`.
pub fn build_device_login_v2_message(
    login_id: &str,
    keys: &DeviceKeys,
    device_name: &str,
    platform: &str,
) -> Result<Vec<u8>, NodeError> {
    let login_uuid = Uuid::parse_str(login_id)
        .map_err(|_| NodeError::Auth("server returned invalid login_id UUID".into()))?;
    let pub_key = keys.public();
    let trimmed = device_name.trim();
    let mut out = Vec::with_capacity(16 + 64 + 24 + trimmed.len() + platform.len() + 7);
    out.extend_from_slice(login_uuid.as_bytes());
    out.extend_from_slice(&pub_key.signing);
    out.extend_from_slice(&pub_key.agreement);
    push_len_prefixed(&mut out, trimmed.as_bytes());
    push_len_prefixed(&mut out, platform.as_bytes());
    push_len_prefixed(&mut out, b"compute");
    Ok(out)
}

/// Real `reqwest` (rustls-only, no redirects, no proxy) client for `orbyn-engine`.
#[derive(Clone)]
pub struct HttpEngineClient {
    client: reqwest::Client,
    base: String,
}

impl HttpEngineClient {
    pub fn new(base_url: &str) -> Result<Self, NodeError> {
        let (client, base) = build_http_client(base_url)?;
        Ok(Self { client, base })
    }

    pub fn base_url(&self) -> &str {
        &self.base
    }
}

async fn read_bounded_response(resp: reqwest::Response) -> Result<(u16, Vec<u8>), NodeError> {
    let status = resp.status().as_u16();
    if resp.content_length().is_some_and(|n| n > MAX_JSON_BODY) {
        return Err(NodeError::Transport("response exceeded body cap".into()));
    }
    let bytes = resp
        .bytes()
        .await
        .map_err(|e| NodeError::Transport(e.to_string()))?;
    if bytes.len() as u64 > MAX_JSON_BODY {
        return Err(NodeError::Transport("response exceeded body cap".into()));
    }
    Ok((status, bytes.to_vec()))
}

fn map_server_error(status: u16, body: &[u8]) -> NodeError {
    if let Ok(err) = serde_json::from_slice::<ApiError>(body) {
        return NodeError::Server {
            status,
            code: err.code,
            message: err.message,
        };
    }
    NodeError::Server {
        status,
        code: "server_error".into(),
        message: String::from_utf8_lossy(body).into_owned(),
    }
}

impl EngineAuthClient for HttpEngineClient {
    fn login<'a>(
        &'a self,
        email: &'a str,
        password: &'a str,
        device_name: &'a str,
        hub_url: &'a str,
    ) -> BoxFuture<'a, Result<StoredDeviceIdentity, NodeError>> {
        Box::pin(async move {
            let _ = validate_base_url(hub_url)?;
            let normalized_email = email.trim().to_ascii_lowercase();
            let start = ClientLogin::<OrbynOpaqueSuite>::start(&mut OsRng, password.as_bytes())
                .map_err(|_| NodeError::Auth("OPAQUE login start failed".into()))?;
            let cred_req_b64 = B64.encode(start.message.serialize());

            let start_body = serde_json::to_vec(&LoginStartBody {
                email: &normalized_email,
                credential_request: &cred_req_b64,
            })?;
            let start_resp = self
                .client
                .post(format!("{}/v1/sessions/login/start", self.base))
                .header(reqwest::header::CONTENT_TYPE, "application/json")
                .body(start_body)
                .send()
                .await
                .map_err(|e| NodeError::Transport(e.to_string()))?;
            let (status, body) = read_bounded_response(start_resp).await?;
            if !(200..300).contains(&status) {
                return Err(map_server_error(status, &body));
            }
            let started: LoginStartedBody = serde_json::from_slice(&body)?;
            let cred_resp_bytes = B64
                .decode(&started.credential_response)
                .map_err(|_| NodeError::Auth("invalid credential_response base64".into()))?;
            let cred_resp =
                CredentialResponse::<OrbynOpaqueSuite>::deserialize(&cred_resp_bytes)
                    .map_err(|_| NodeError::Auth("invalid OPAQUE credential_response".into()))?;

            let ksf = opaque_ksf();
            let finish = start
                .state
                .finish(
                    &mut OsRng,
                    password.as_bytes(),
                    cred_resp,
                    ClientLoginFinishParameters::new(
                        Some(OPAQUE_LOGIN_CONTEXT),
                        Identifiers::default(),
                        Some(&ksf),
                    ),
                )
                .map_err(|_| NodeError::Auth("wrong password or server mismatch".into()))?;

            let keys = DeviceKeys::generate()?;
            let pub_key = keys.public();
            let platform = current_os();
            let msg =
                build_device_login_v2_message(&started.login_id, &keys, device_name, platform)?;
            let sig = keys.sign(DEVICE_LOGIN_V2_CONTEXT, &msg);

            let finalization_b64 = B64.encode(finish.message.serialize());
            let signing_b64 = B64.encode(pub_key.signing);
            let agreement_b64 = B64.encode(pub_key.agreement);
            let sig_b64 = B64.encode(sig);

            let finish_body = serde_json::to_vec(&LoginFinishBody {
                login_id: &started.login_id,
                credential_finalization: &finalization_b64,
                device: NewDeviceBody {
                    name: device_name.trim(),
                    platform,
                    signing_key: &signing_b64,
                    agreement_key: &agreement_b64,
                    app: "compute",
                },
                device_signature: &sig_b64,
            })?;
            let finish_resp = self
                .client
                .post(format!("{}/v1/sessions/login/finish", self.base))
                .header(reqwest::header::CONTENT_TYPE, "application/json")
                .body(finish_body)
                .send()
                .await
                .map_err(|e| NodeError::Transport(e.to_string()))?;
            let (status, body) = read_bounded_response(finish_resp).await?;
            if !(200..300).contains(&status) {
                return Err(map_server_error(status, &body));
            }
            let session: SessionCreatedBody = serde_json::from_slice(&body)?;
            let keys_bytes = keys.to_bytes();

            Ok(StoredDeviceIdentity {
                account_id: session.account_id,
                device_id: session.device_id,
                device_name: device_name.trim().to_string(),
                email: normalized_email,
                engine_url: self.base.clone(),
                hub_url: hub_url.trim_end_matches('/').to_string(),
                session_token: session.token,
                device_keys_b64: B64.encode(keys_bytes.as_slice()),
            })
        })
    }

    fn list_devices<'a>(
        &'a self,
        bearer_token: &'a str,
    ) -> BoxFuture<'a, Result<Vec<EngineDeviceRecord>, NodeError>> {
        Box::pin(async move {
            let resp = self
                .client
                .get(format!("{}/v1/devices", self.base))
                .bearer_auth(bearer_token)
                .send()
                .await
                .map_err(|e| NodeError::Transport(e.to_string()))?;
            let (status, body) = read_bounded_response(resp).await?;
            if !(200..300).contains(&status) {
                return Err(map_server_error(status, &body));
            }
            let parsed: DeviceListBody = serde_json::from_slice(&body)?;
            Ok(parsed.devices)
        })
    }
}

/// CAS upload/download transport used by [`crate::worker`] and CLI client commands.
pub trait CasTransport: Send + Sync {
    fn missing_chunks<'a>(
        &'a self,
        digests: Vec<String>,
    ) -> BoxFuture<'a, Result<Vec<String>, NodeError>>;
    fn put_chunk<'a>(
        &'a self,
        blake3_hex: &'a str,
        ciphertext: Vec<u8>,
    ) -> BoxFuture<'a, Result<(), NodeError>>;
    fn get_chunk<'a>(&'a self, blake3_hex: &'a str) -> BoxFuture<'a, Result<Vec<u8>, NodeError>>;
}

/// HTTP client for Compute Hub API routes (`/v1/jobs`, `/v1/cas`, `/v1/nodes`).
#[derive(Clone)]
pub struct HubHttpClient {
    client: reqwest::Client,
    base: String,
    bearer_token: Zeroizing<String>,
}

impl fmt::Debug for HubHttpClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HubHttpClient")
            .field("base", &self.base)
            .field("bearer_token", &"[redacted]")
            .finish()
    }
}

impl HubHttpClient {
    pub fn new(base_url: &str, bearer_token: impl Into<String>) -> Result<Self, NodeError> {
        let (client, base) = build_http_client(base_url)?;
        Ok(Self {
            client,
            base,
            bearer_token: Zeroizing::new(bearer_token.into()),
        })
    }

    pub fn base_url(&self) -> &str {
        &self.base
    }

    pub async fn submit_job(&self, req: &SubmitJobRequest) -> Result<SubmitJobResponse, NodeError> {
        self.post_json("/v1/jobs", req).await
    }

    pub async fn get_job(&self, job_id: &str) -> Result<JobStatusResponse, NodeError> {
        self.get_json(&format!("/v1/jobs/{job_id}")).await
    }

    pub async fn cancel_job(&self, job_id: &str) -> Result<(), NodeError> {
        let resp = self
            .client
            .post(format!("{}/v1/jobs/{job_id}/cancel", self.base))
            .bearer_auth(self.bearer_token.as_str())
            .send()
            .await
            .map_err(|e| NodeError::Transport(e.to_string()))?;
        let (status, body) = read_bounded_response(resp).await?;
        if !(200..300).contains(&status) {
            return Err(map_server_error(status, &body));
        }
        Ok(())
    }

    pub async fn get_logs(
        &self,
        job_id: &str,
        cursor: Option<u64>,
    ) -> Result<LogsPageResponse, NodeError> {
        let path = match cursor {
            Some(c) => format!("/v1/jobs/{job_id}/logs?cursor={c}"),
            None => format!("/v1/jobs/{job_id}/logs"),
        };
        self.get_json(&path).await
    }

    pub async fn list_nodes(&self) -> Result<NodeListResponse, NodeError> {
        self.get_json("/v1/nodes").await
    }

    pub async fn control_node(
        &self,
        device_id: &str,
        action: NodeControlAction,
    ) -> Result<(), NodeError> {
        let payload = serde_json::to_vec(&RemoteNodeControlRequest { action })?;
        let resp = self
            .client
            .post(format!("{}/v1/nodes/{device_id}/control", self.base))
            .bearer_auth(self.bearer_token.as_str())
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body(payload)
            .send()
            .await
            .map_err(|e| NodeError::Transport(e.to_string()))?;
        let (status, body) = read_bounded_response(resp).await?;
        if !(200..300).contains(&status) {
            return Err(map_server_error(status, &body));
        }
        Ok(())
    }

    pub async fn update_node_budget(
        &self,
        device_id: &str,
        budget: NodeBudget,
    ) -> Result<(), NodeError> {
        let payload = serde_json::to_vec(&RemoteBudgetUpdateRequest { budget })?;
        let resp = self
            .client
            .put(format!("{}/v1/nodes/{device_id}/budget", self.base))
            .bearer_auth(self.bearer_token.as_str())
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body(payload)
            .send()
            .await
            .map_err(|e| NodeError::Transport(e.to_string()))?;
        let (status, body) = read_bounded_response(resp).await?;
        if !(200..300).contains(&status) {
            return Err(map_server_error(status, &body));
        }
        Ok(())
    }

    async fn get_json<R: for<'de> Deserialize<'de>>(&self, path: &str) -> Result<R, NodeError> {
        let resp = self
            .client
            .get(format!("{}{path}", self.base))
            .bearer_auth(self.bearer_token.as_str())
            .send()
            .await
            .map_err(|e| NodeError::Transport(e.to_string()))?;
        let (status, body) = read_bounded_response(resp).await?;
        if !(200..300).contains(&status) {
            return Err(map_server_error(status, &body));
        }
        Ok(serde_json::from_slice(&body)?)
    }

    async fn post_json<T: Serialize, R: for<'de> Deserialize<'de>>(
        &self,
        path: &str,
        req: &T,
    ) -> Result<R, NodeError> {
        let payload = serde_json::to_vec(req)?;
        let resp = self
            .client
            .post(format!("{}{path}", self.base))
            .bearer_auth(self.bearer_token.as_str())
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body(payload)
            .send()
            .await
            .map_err(|e| NodeError::Transport(e.to_string()))?;
        let (status, body) = read_bounded_response(resp).await?;
        if !(200..300).contains(&status) {
            return Err(map_server_error(status, &body));
        }
        Ok(serde_json::from_slice(&body)?)
    }
}

impl CasTransport for HubHttpClient {
    fn missing_chunks<'a>(
        &'a self,
        digests: Vec<String>,
    ) -> BoxFuture<'a, Result<Vec<String>, NodeError>> {
        Box::pin(async move {
            let resp: CasMissingResponse = self
                .post_json("/v1/cas/missing", &CasMissingRequest { digests })
                .await?;
            Ok(resp.missing)
        })
    }

    fn put_chunk<'a>(
        &'a self,
        blake3_hex: &'a str,
        ciphertext: Vec<u8>,
    ) -> BoxFuture<'a, Result<(), NodeError>> {
        Box::pin(async move {
            let resp = self
                .client
                .put(format!("{}/v1/cas/{blake3_hex}", self.base))
                .bearer_auth(self.bearer_token.as_str())
                .body(ciphertext)
                .send()
                .await
                .map_err(|e| NodeError::Transport(e.to_string()))?;
            let (status, body) = read_bounded_response(resp).await?;
            if !(200..300).contains(&status) {
                return Err(map_server_error(status, &body));
            }
            Ok(())
        })
    }

    fn get_chunk<'a>(&'a self, blake3_hex: &'a str) -> BoxFuture<'a, Result<Vec<u8>, NodeError>> {
        Box::pin(async move {
            let resp = self
                .client
                .get(format!("{}/v1/cas/{blake3_hex}", self.base))
                .bearer_auth(self.bearer_token.as_str())
                .send()
                .await
                .map_err(|e| NodeError::Transport(e.to_string()))?;
            let (status, body) = read_bounded_response(resp).await?;
            if !(200..300).contains(&status) {
                return Err(map_server_error(status, &body));
            }
            Ok(body)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[test]
    fn refuses_non_loopback_http_and_bad_urls() {
        assert!(HttpEngineClient::new("https://api.orbyn.dev").is_ok());
        assert!(HttpEngineClient::new("http://127.0.0.1:8080").is_ok());
        assert!(HttpEngineClient::new("http://[::1]:8080").is_ok());
        for bad in [
            "http://api.orbyn.dev",
            "http://localhost:8080",
            "http://192.168.1.50:8080",
            "https://user:pass@api.orbyn.dev",
            "https://api.orbyn.dev/extra",
            "ftp://api.orbyn.dev",
        ] {
            assert!(HttpEngineClient::new(bad).is_err(), "{bad} should fail");
            assert!(HubHttpClient::new(bad, "tok").is_err(), "{bad} should fail");
        }
    }

    #[test]
    fn keystore_debug_redacts_secrets() {
        let id = StoredDeviceIdentity {
            account_id: "acct".into(),
            device_id: "dev".into(),
            device_name: "laptop".into(),
            email: "a@b.c".into(),
            engine_url: "https://api.orbyn.dev".into(),
            hub_url: "https://compute.orbyn.dev".into(),
            session_token: "secret-session-token".into(),
            device_keys_b64: "secret-private-keys".into(),
        };
        let dbg = format!("{id:?}");
        assert!(!dbg.contains("secret-session-token"));
        assert!(!dbg.contains("secret-private-keys"));
        assert!(dbg.contains("[redacted]"));
    }

    #[tokio::test]
    async fn http_client_does_not_follow_redirects() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");

        tokio::spawn(async move {
            if let Ok((mut sock, _)) = listener.accept().await {
                let mut buf = [0u8; 1024];
                let _ = sock.read(&mut buf).await;
                let resp = "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:9/evil\r\nContent-Length: 0\r\n\r\n";
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        });

        let client = HubHttpClient::new(&format!("http://{addr}"), "tok-1").expect("client");
        let err = client.list_nodes().await.expect_err("must not follow 302");
        assert!(matches!(err, NodeError::Server { status: 302, .. }));
    }
}
