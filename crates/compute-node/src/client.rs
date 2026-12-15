//! Engine authentication (`opaque-ke` 4.0 + `orbyn/device-login/v2`), Hub HTTP client, and local KeyStore.

use std::fmt;
use std::fs::{File, OpenOptions};
use std::future::Future;
use std::io::Write as _;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::approval::wire::EngineDeviceList;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use compute_contracts::{
    ApiError, CasMissingRequest, CasMissingResponse, ComputeAokHead, CreatePairingCodeRequest,
    CreatePairingCodeResponse, JobListResponse, JobPriority, JobStatusResponse, LogsPageResponse,
    NodeBudget, NodeControlAction, NodeListResponse, ObjectMissingRequest, ObjectMissingResponse,
    QueueStatusResponse, RedeemPairingCodeRequest, RedeemPairingCodeResponse,
    RegisterScopedWorkerRequest, RemoteBudgetUpdateRequest, RemoteNodeControlRequest,
    ScopedWorkerCert, ScopedWorkerView, SignedSubmitterClaim, SubmitJobRequest, SubmitJobResponse,
    SubmitterClaimsResponse, UpdateAokHeadRequest, UpdateJobPriorityRequest, WakeNodeResponse,
};
use compute_crypto::{DeviceKeys, JobKey, sign_scoped_http_auth};
use opaque_argon2::{Algorithm, Argon2, Params, Version};
use opaque_ke::ciphersuite::CipherSuite;
use opaque_ke::{
    ClientLogin, ClientLoginFinishParameters, ClientRegistration,
    ClientRegistrationFinishParameters, CredentialResponse, Identifiers, RegistrationResponse,
    Ristretto255, TripleDh,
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
pub const DEVICE_REGISTER_V2_CONTEXT: &str = "orbyn/device-register/v2";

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
        .pool_max_idle_per_host(32)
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
    /// Stable worker consent binding without a session token or private key.
    pub(crate) fn worker_owner(&self) -> Result<String, NodeError> {
        let public = self.decode_keys()?.public();
        let context = serde_json::to_vec(&(
            &self.engine_url,
            &self.hub_url,
            &self.account_id,
            &self.device_id,
            public.signing,
            public.agreement,
        ))?;
        Ok(blake3::hash(&context).to_hex().to_string())
    }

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

    /// Returns the sibling `pending-signup.json` path for file-backed stores.
    fn pending_signup_path(&self) -> Option<PathBuf> {
        None
    }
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

fn ensure_safe_secret_parent(parent: &Path) -> Result<(), NodeError> {
    if parent.as_os_str().is_empty() {
        return Ok(());
    }
    match std::fs::symlink_metadata(parent) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(NodeError::InvalidInput(format!(
                    "refusing to use symlink or non-directory keystore path `{}`",
                    parent.display()
                )));
            }
            Ok(())
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => std::fs::create_dir_all(parent)
            .map_err(|source| NodeError::Io {
                context: "create keystore directory",
                source,
            }),
        Err(source) => Err(NodeError::Io {
            context: "stat keystore directory",
            source,
        }),
    }
}

pub(crate) fn write_restricted_json_file(
    path: &Path,
    bytes: &[u8],
    context: &'static str,
) -> Result<(), NodeError> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    ensure_safe_secret_parent(parent)?;

    match std::fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_file() {
                return Err(NodeError::InvalidInput(format!(
                    "refusing to overwrite symlink or non-regular file `{}`",
                    path.display()
                )));
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(source) => return Err(NodeError::Io { context, source }),
    }

    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("secret.json");
    let tmp = parent.join(format!(".{name}.{}.tmp", Uuid::new_v4()));

    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file: File = opts
        .open(&tmp)
        .map_err(|source| NodeError::Io { context, source })?;

    let write_res = (|| -> Result<(), NodeError> {
        file.write_all(bytes)
            .map_err(|source| NodeError::Io { context, source })?;
        file.sync_all()
            .map_err(|source| NodeError::Io { context, source })?;
        Ok(())
    })();
    drop(file);
    if let Err(err) = write_res {
        let _ = std::fs::remove_file(&tmp);
        return Err(err);
    }

    if let Err(err) = set_restrictive_file_permissions(&tmp) {
        let _ = std::fs::remove_file(&tmp);
        return Err(err);
    }
    if let Err(source) = std::fs::rename(&tmp, path) {
        let _ = std::fs::remove_file(&tmp);
        return Err(NodeError::Io { context, source });
    }
    Ok(())
}

pub(crate) fn read_restricted_json_file(
    path: &Path,
    context: &'static str,
) -> Result<Option<Zeroizing<String>>, NodeError> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        match std::fs::symlink_metadata(parent) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.is_dir() {
                    return Err(NodeError::InvalidInput(format!(
                        "refusing to read inside symlink or non-directory `{}`",
                        parent.display()
                    )));
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(source) => return Err(NodeError::Io { context, source }),
        }
    }

    match std::fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_file() {
                return Err(NodeError::InvalidInput(format!(
                    "refusing to read symlink or non-regular file `{}`",
                    path.display()
                )));
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(source) => return Err(NodeError::Io { context, source }),
    }

    let raw = Zeroizing::new(
        std::fs::read_to_string(path).map_err(|source| NodeError::Io { context, source })?,
    );
    Ok(Some(raw))
}

pub(crate) fn remove_restricted_json_file(
    path: &Path,
    context: &'static str,
) -> Result<(), NodeError> {
    match std::fs::symlink_metadata(path) {
        Ok(_) => std::fs::remove_file(path).map_err(|source| NodeError::Io { context, source }),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(source) => Err(NodeError::Io { context, source }),
    }
}

impl KeyStore for FileKeyStore {
    fn load(&self) -> Result<Option<StoredDeviceIdentity>, NodeError> {
        let Some(raw) = read_restricted_json_file(&self.path, "read identity.json")? else {
            return Ok(None);
        };
        let parsed: StoredDeviceIdentity = serde_json::from_str(&raw)?;
        Ok(Some(parsed))
    }

    fn save(&self, identity: &StoredDeviceIdentity) -> Result<(), NodeError> {
        let json = Zeroizing::new(serde_json::to_vec_pretty(identity)?);
        write_restricted_json_file(&self.path, json.as_slice(), "write identity.json")
    }

    fn clear(&self) -> Result<(), NodeError> {
        remove_restricted_json_file(&self.path, "remove identity.json")
    }

    fn pending_signup_path(&self) -> Option<PathBuf> {
        self.path
            .parent()
            .map(|dir| dir.join("pending-signup.json"))
    }
}

/// Pending email verification sign-up snapshot persisted in Rust (`0600` on Unix) until
/// `/v1/accounts/email/verify` exchanges `signup_id` + code for a trusted device session.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct PendingSignupIdentity {
    pub signup_id: String,
    pub email: String,
    pub device_name: String,
    pub engine_url: String,
    pub hub_url: String,
    /// Base64url-encoded 64-byte `DeviceKeys` (`signing || agreement`) that signed `register/finish`.
    pub device_keys_b64: String,
}

impl fmt::Debug for PendingSignupIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PendingSignupIdentity")
            .field("signup_id", &"[REDACTED]")
            .field("email", &self.email)
            .field("device_name", &self.device_name)
            .field("engine_url", &self.engine_url)
            .field("hub_url", &self.hub_url)
            .field("device_keys_b64", &"[REDACTED]")
            .finish()
    }
}

/// File-backed store for [`PendingSignupIdentity`] (`pending-signup.json`, `0600` on Unix).
#[derive(Clone, Debug)]
pub struct FilePendingSignupStore {
    path: PathBuf,
}

impl FilePendingSignupStore {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    pub fn load(&self) -> Result<Option<PendingSignupIdentity>, NodeError> {
        let Some(raw) = read_restricted_json_file(&self.path, "read pending-signup.json")? else {
            return Ok(None);
        };
        let parsed: PendingSignupIdentity = serde_json::from_str(&raw)?;
        Ok(Some(parsed))
    }

    pub fn save(&self, pending: &PendingSignupIdentity) -> Result<(), NodeError> {
        let json = Zeroizing::new(serde_json::to_vec_pretty(pending)?);
        write_restricted_json_file(&self.path, json.as_slice(), "write pending-signup.json")
    }

    pub fn clear(&self) -> Result<(), NodeError> {
        remove_restricted_json_file(&self.path, "remove pending-signup.json")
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

/// Persists per-submitted-job 256-bit [`JobKey`]s locally (`0600` on Unix) so
/// `orbyn-compute logs` and `orbyn-compute artifacts` can decrypt sealed outputs.
#[derive(Clone, Debug)]
pub struct FileJobKeyStore {
    dir: PathBuf,
}

impl FileJobKeyStore {
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        Self { dir: dir.into() }
    }

    fn key_path(&self, job_id: &str) -> Result<PathBuf, NodeError> {
        let valid = !job_id.is_empty()
            && job_id.len() <= 128
            && job_id
                .bytes()
                .all(|b| matches!(b, b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'-' | b'_'));
        if !valid {
            return Err(NodeError::InvalidInput(format!(
                "invalid job_id `{job_id}` for key store"
            )));
        }
        Ok(self.dir.join(format!("{job_id}.key")))
    }

    pub fn save_key(&self, job_id: &str, key: &JobKey) -> Result<(), NodeError> {
        let path = self.key_path(job_id)?;
        std::fs::create_dir_all(&self.dir).map_err(|source| NodeError::Io {
            context: "create job-keys directory",
            source,
        })?;
        let encoded = Zeroizing::new(B64.encode(key.as_bytes()));
        let tmp = path.with_extension("key.tmp");
        std::fs::write(&tmp, encoded.as_bytes()).map_err(|source| NodeError::Io {
            context: "write temporary job key",
            source,
        })?;
        set_restrictive_file_permissions(&tmp)?;
        std::fs::rename(&tmp, &path).map_err(|source| NodeError::Io {
            context: "commit job key",
            source,
        })?;
        Ok(())
    }

    pub fn load_key(&self, job_id: &str) -> Result<Option<JobKey>, NodeError> {
        let path = self.key_path(job_id)?;
        if !path.exists() {
            return Ok(None);
        }
        let raw =
            Zeroizing::new(
                std::fs::read_to_string(&path).map_err(|source| NodeError::Io {
                    context: "read job key",
                    source,
                })?,
            );
        let decoded = Zeroizing::new(
            B64.decode(raw.trim())
                .map_err(|_| NodeError::Auth("invalid stored job key encoding".into()))?,
        );
        let arr: [u8; 32] = decoded
            .as_slice()
            .try_into()
            .map_err(|_| NodeError::Auth("stored job key must be 32 bytes".into()))?;
        Ok(Some(JobKey::from_bytes(arr)))
    }
}

/// Trusted-peer public key snapshot cached locally (`known-peers.json`) for offline LAN fallback.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CachedPeerRecord {
    pub device_id: String,
    pub device_name: String,
    pub signing_key_b64: String,
    pub agreement_key_b64: String,
}

/// File-backed cache of trusted Engine device public keys for offline LAN direct execution.
#[derive(Clone, Debug)]
pub struct FilePeerCache {
    path: PathBuf,
}

impl FilePeerCache {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    pub fn load(&self) -> Result<Vec<CachedPeerRecord>, NodeError> {
        if !self.path.exists() {
            return Ok(Vec::new());
        }
        let raw = std::fs::read_to_string(&self.path).map_err(|source| NodeError::Io {
            context: "read known-peers.json",
            source,
        })?;
        Ok(serde_json::from_str(&raw)?)
    }

    pub fn save_from_engine_devices(
        &self,
        devices: &[EngineDeviceRecord],
    ) -> Result<(), NodeError> {
        let records: Vec<CachedPeerRecord> = devices
            .iter()
            .filter(|d| d.state == "trusted")
            .map(|d| CachedPeerRecord {
                device_id: d.id.clone(),
                device_name: d.name.clone(),
                signing_key_b64: d.signing_key.clone(),
                agreement_key_b64: d.agreement_key.clone(),
            })
            .collect();
        if let Some(parent) = self.path.parent() {
            std::fs::create_dir_all(parent).map_err(|source| NodeError::Io {
                context: "create peer cache directory",
                source,
            })?;
        }
        let json = serde_json::to_vec_pretty(&records)?;
        let tmp = self.path.with_extension("json.tmp");
        std::fs::write(&tmp, &json).map_err(|source| NodeError::Io {
            context: "write temporary known-peers.json",
            source,
        })?;
        set_restrictive_file_permissions(&tmp)?;
        std::fs::rename(&tmp, &self.path).map_err(|source| NodeError::Io {
            context: "commit known-peers.json",
            source,
        })?;
        Ok(())
    }
}

/// Pinned trusted peer signing + agreement key entry bundled inside [`ScopedWorkerCredentialsFile`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScopedTrustedPeer {
    pub device_id: String,
    pub signing_key_b64: String,
    #[serde(default)]
    pub agreement_key_b64: String,
}

/// Portable credentials bundle written by `orbyn-compute worker issue-cert --out <file>`.
/// Contains zero Engine bearer tokens; only the scoped worker cert, worker keys, and pinned peer keys.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct ScopedWorkerCredentialsFile {
    pub hub_url: String,
    #[zeroize(skip)]
    pub cert: ScopedWorkerCert,
    pub worker_keys_b64: String,
    #[zeroize(skip)]
    pub trusted_peers: Vec<ScopedTrustedPeer>,
}

impl fmt::Debug for ScopedWorkerCredentialsFile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ScopedWorkerCredentialsFile")
            .field("hub_url", &self.hub_url)
            .field("cert", &self.cert)
            .field("worker_keys_b64", &"[redacted]")
            .field("trusted_peers", &self.trusted_peers)
            .finish()
    }
}

impl ScopedWorkerCredentialsFile {
    pub fn decode_keys(&self) -> Result<DeviceKeys, NodeError> {
        let bytes = Zeroizing::new(
            B64.decode(&self.worker_keys_b64)
                .map_err(|_| NodeError::Auth("invalid scoped worker key encoding".into()))?,
        );
        Ok(DeviceKeys::from_bytes(&bytes)?)
    }

    pub fn load(path: &Path) -> Result<Self, NodeError> {
        let raw =
            Zeroizing::new(
                std::fs::read_to_string(path).map_err(|source| NodeError::Io {
                    context: "read scoped worker credentials",
                    source,
                })?,
            );
        Ok(serde_json::from_str(&raw)?)
    }

    pub fn save(&self, path: &Path) -> Result<(), NodeError> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent).map_err(|source| NodeError::Io {
                context: "create scoped worker credentials dir",
                source,
            })?;
        }
        let json = Zeroizing::new(serde_json::to_vec_pretty(self)?);
        let tmp = path.with_extension("json.tmp");
        std::fs::write(&tmp, json.as_slice()).map_err(|source| NodeError::Io {
            context: "write temporary scoped worker credentials",
            source,
        })?;
        set_restrictive_file_permissions(&tmp)?;
        std::fs::rename(&tmp, path).map_err(|source| NodeError::Io {
            context: "commit scoped worker credentials",
            source,
        })?;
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

    fn signup<'a>(
        &'a self,
        _email: &'a str,
        _password: &'a str,
        _device_name: &'a str,
        _hub_url: &'a str,
        _invite_code: Option<&'a str>,
    ) -> BoxFuture<'a, Result<PendingSignupIdentity, NodeError>> {
        Box::pin(async {
            Err(NodeError::Auth(
                "account signup not implemented for this engine client".into(),
            ))
        })
    }

    fn verify_email<'a>(
        &'a self,
        _pending: &'a PendingSignupIdentity,
        _code: &'a str,
    ) -> BoxFuture<'a, Result<StoredDeviceIdentity, NodeError>> {
        Box::pin(async {
            Err(NodeError::Auth(
                "email verification not implemented for this engine client".into(),
            ))
        })
    }

    fn resend_verification_code<'a>(
        &'a self,
        _signup_id: &'a str,
    ) -> BoxFuture<'a, Result<(), NodeError>> {
        Box::pin(async {
            Err(NodeError::Auth(
                "resend verification code not implemented for this engine client".into(),
            ))
        })
    }

    fn list_devices<'a>(
        &'a self,
        bearer_token: &'a str,
    ) -> BoxFuture<'a, Result<Vec<EngineDeviceRecord>, NodeError>>;
}

#[derive(Serialize)]
struct RegisterStartBody<'a> {
    email: &'a str,
    registration_request: &'a str,
}

#[derive(Deserialize)]
struct RegisterStartedBody {
    registration_response: String,
}

#[derive(Serialize)]
struct RegisterFinishBody<'a> {
    email: &'a str,
    registration_upload: &'a str,
    device: NewDeviceBody<'a>,
    device_signature: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    invite: Option<&'a str>,
}

#[derive(Deserialize)]
struct SignUpPendingBody {
    signup_id: String,
}

#[derive(Serialize)]
struct EmailVerifyBody<'a> {
    signup_id: &'a str,
    code: &'a str,
}

#[derive(Serialize)]
struct EmailResendBody<'a> {
    signup_id: &'a str,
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

/// Builds the exact `orbyn/device-register/v2` payload signed by `DeviceKeys` for `app = "compute"`.
pub fn build_device_register_v2_message(
    email: &str,
    upload: &[u8],
    keys: &DeviceKeys,
    device_name: &str,
    platform: &str,
) -> Vec<u8> {
    let pub_key = keys.public();
    let trimmed = device_name.trim();
    let mut out = Vec::with_capacity(
        16 + email.len() + upload.len() + 64 + 24 + trimmed.len() + platform.len() + 7,
    );
    push_len_prefixed(&mut out, email.as_bytes());
    push_len_prefixed(&mut out, upload);
    out.extend_from_slice(&pub_key.signing);
    out.extend_from_slice(&pub_key.agreement);
    push_len_prefixed(&mut out, trimmed.as_bytes());
    push_len_prefixed(&mut out, platform.as_bytes());
    push_len_prefixed(&mut out, b"compute");
    out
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

/// Normalizes and validates an email address matching `orbyn-auth-client::normalize_email`.
pub fn normalize_email(email: &str) -> Option<String> {
    let email = email.trim().to_lowercase();
    if email.is_empty() || email.len() > 254 {
        return None;
    }
    let (local, domain) = email.split_once('@')?;
    let valid = !local.is_empty()
        && local.len() <= 64
        && !domain.is_empty()
        && !domain.contains('@')
        && !domain.starts_with('.')
        && !domain.ends_with('.')
        && email.chars().all(|c| !c.is_whitespace() && !c.is_control());
    valid.then_some(email)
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

    /// Calls `POST /v1/accounts/register/start` and returns raw OPAQUE `registration_response` bytes.
    pub async fn signup_start(
        &self,
        email: &str,
        registration_request: &[u8],
    ) -> Result<Vec<u8>, NodeError> {
        let normalized_email = normalize_email(email).ok_or_else(|| {
            NodeError::InvalidInput("account email must be a valid email address".into())
        })?;
        let req_b64 = B64.encode(registration_request);
        let body_bytes = Zeroizing::new(serde_json::to_vec(&RegisterStartBody {
            email: &normalized_email,
            registration_request: &req_b64,
        })?);
        let resp = self
            .client
            .post(format!("{}/v1/accounts/register/start", self.base))
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body(body_bytes.as_slice().to_vec())
            .send()
            .await
            .map_err(|e| NodeError::Transport(e.to_string()))?;
        let (status, resp_body) = read_bounded_response(resp).await?;
        let resp_body = Zeroizing::new(resp_body);
        if !(200..300).contains(&status) {
            return Err(map_server_error(status, &resp_body));
        }
        let started: RegisterStartedBody = serde_json::from_slice(&resp_body)?;
        B64.decode(&started.registration_response)
            .map_err(|_| NodeError::Auth("invalid registration_response base64".into()))
    }

    /// Calls `POST /v1/accounts/register/finish` using `orbyn/device-register/v2` (`app = "compute"`)
    /// and returns the pending `signup_id`.
    pub async fn signup_finish(
        &self,
        email: &str,
        registration_upload: &[u8],
        keys: &DeviceKeys,
        device_name: &str,
        invite_code: Option<&str>,
    ) -> Result<String, NodeError> {
        let normalized_email = normalize_email(email).ok_or_else(|| {
            NodeError::InvalidInput("account email must be a valid email address".into())
        })?;
        let platform = current_os();
        let msg = Zeroizing::new(build_device_register_v2_message(
            &normalized_email,
            registration_upload,
            keys,
            device_name,
            platform,
        ));
        let sig = keys.sign(DEVICE_REGISTER_V2_CONTEXT, &msg);
        let pub_key = keys.public();

        let upload_b64 = B64.encode(registration_upload);
        let signing_b64 = B64.encode(pub_key.signing);
        let agreement_b64 = B64.encode(pub_key.agreement);
        let sig_b64 = B64.encode(sig);
        let invite = invite_code.map(str::trim).filter(|s| !s.is_empty());

        let finish_body = Zeroizing::new(serde_json::to_vec(&RegisterFinishBody {
            email: &normalized_email,
            registration_upload: &upload_b64,
            device: NewDeviceBody {
                name: device_name.trim(),
                platform,
                signing_key: &signing_b64,
                agreement_key: &agreement_b64,
                app: "compute",
            },
            device_signature: &sig_b64,
            invite,
        })?);
        let resp = self
            .client
            .post(format!("{}/v1/accounts/register/finish", self.base))
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body(finish_body.as_slice().to_vec())
            .send()
            .await
            .map_err(|e| NodeError::Transport(e.to_string()))?;
        let (status, resp_body) = read_bounded_response(resp).await?;
        let resp_body = Zeroizing::new(resp_body);
        if !(200..300).contains(&status) {
            return Err(map_server_error(status, &resp_body));
        }
        let pending: SignUpPendingBody = serde_json::from_slice(&resp_body)?;
        Ok(pending.signup_id)
    }

    /// Calls `POST /v1/accounts/email/verify` and upgrades [`PendingSignupIdentity`] into a
    /// trusted [`StoredDeviceIdentity`].
    pub async fn verify_email(
        &self,
        pending: &PendingSignupIdentity,
        code: &str,
    ) -> Result<StoredDeviceIdentity, NodeError> {
        let req_body = Zeroizing::new(serde_json::to_vec(&EmailVerifyBody {
            signup_id: pending.signup_id.trim(),
            code: code.trim(),
        })?);
        let resp = self
            .client
            .post(format!("{}/v1/accounts/email/verify", self.base))
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body(req_body.as_slice().to_vec())
            .send()
            .await
            .map_err(|e| NodeError::Transport(e.to_string()))?;
        let (status, resp_body) = read_bounded_response(resp).await?;
        let resp_body = Zeroizing::new(resp_body);
        if !(200..300).contains(&status) {
            return Err(map_server_error(status, &resp_body));
        }
        let session: SessionCreatedBody = serde_json::from_slice(&resp_body)?;
        Ok(StoredDeviceIdentity {
            account_id: session.account_id,
            device_id: session.device_id,
            device_name: pending.device_name.clone(),
            email: pending.email.clone(),
            engine_url: pending.engine_url.clone(),
            hub_url: pending.hub_url.clone(),
            session_token: session.token,
            device_keys_b64: pending.device_keys_b64.clone(),
        })
    }

    /// Sends an authenticated request to `path` (with an optional JSON body) and returns the body
    /// of a 2xx answer. Any other status becomes [`NodeError::Server`].
    pub(crate) async fn authed_request(
        &self,
        method: reqwest::Method,
        path: &str,
        bearer_token: &str,
        json_body: Option<Vec<u8>>,
    ) -> Result<Vec<u8>, NodeError> {
        let mut req = self
            .client
            .request(method, format!("{}{path}", self.base))
            .bearer_auth(bearer_token);
        if let Some(body) = json_body {
            req = req
                .header(reqwest::header::CONTENT_TYPE, "application/json")
                .body(body);
        }
        let resp = req
            .send()
            .await
            .map_err(|e| NodeError::Transport(e.to_string()))?;
        let (status, body) = read_bounded_response(resp).await?;
        if !(200..300).contains(&status) {
            return Err(map_server_error(status, &body));
        }
        Ok(body)
    }

    /// Calls `POST /v1/accounts/email/resend` for a pending sign-up (`204 No Content`).
    pub async fn resend_verification_code(&self, signup_id: &str) -> Result<(), NodeError> {
        let req_body = Zeroizing::new(serde_json::to_vec(&EmailResendBody {
            signup_id: signup_id.trim(),
        })?);
        let resp = self
            .client
            .post(format!("{}/v1/accounts/email/resend", self.base))
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body(req_body.as_slice().to_vec())
            .send()
            .await
            .map_err(|e| NodeError::Transport(e.to_string()))?;
        let (status, resp_body) = read_bounded_response(resp).await?;
        let resp_body = Zeroizing::new(resp_body);
        if !(200..300).contains(&status) {
            return Err(map_server_error(status, &resp_body));
        }
        Ok(())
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
        let message = if status == 428 || err.code == "proof_required" {
            "Signup rate-limit proof required by server; wait a moment and retry".to_owned()
        } else {
            err.message
        };
        return NodeError::Server {
            status,
            code: err.code,
            message,
        };
    }
    NodeError::Server {
        status,
        code: "server_error".into(),
        message: if status == 428 {
            "Signup rate-limit proof required by server; wait a moment and retry".to_owned()
        } else {
            String::from_utf8_lossy(body).into_owned()
        },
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
            let normalized_email = normalize_email(email).ok_or_else(|| {
                NodeError::InvalidInput("account email must be a valid email address".into())
            })?;
            let start = ClientLogin::<OrbynOpaqueSuite>::start(&mut OsRng, password.as_bytes())
                .map_err(|_| NodeError::Auth("OPAQUE login start failed".into()))?;
            let cred_req_b64 = B64.encode(start.message.serialize());

            let start_body = Zeroizing::new(serde_json::to_vec(&LoginStartBody {
                email: &normalized_email,
                credential_request: &cred_req_b64,
            })?);
            let start_resp = self
                .client
                .post(format!("{}/v1/sessions/login/start", self.base))
                .header(reqwest::header::CONTENT_TYPE, "application/json")
                .body(start_body.as_slice().to_vec())
                .send()
                .await
                .map_err(|e| NodeError::Transport(e.to_string()))?;
            let (status, body) = read_bounded_response(start_resp).await?;
            let body = Zeroizing::new(body);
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

            let finish_body = Zeroizing::new(serde_json::to_vec(&LoginFinishBody {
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
            })?);
            let finish_resp = self
                .client
                .post(format!("{}/v1/sessions/login/finish", self.base))
                .header(reqwest::header::CONTENT_TYPE, "application/json")
                .body(finish_body.as_slice().to_vec())
                .send()
                .await
                .map_err(|e| NodeError::Transport(e.to_string()))?;
            let (status, body) = read_bounded_response(finish_resp).await?;
            let body = Zeroizing::new(body);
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

    fn signup<'a>(
        &'a self,
        email: &'a str,
        password: &'a str,
        device_name: &'a str,
        hub_url: &'a str,
        invite_code: Option<&'a str>,
    ) -> BoxFuture<'a, Result<PendingSignupIdentity, NodeError>> {
        Box::pin(async move {
            let _ = validate_base_url(hub_url)?;
            let normalized_email = normalize_email(email).ok_or_else(|| {
                NodeError::InvalidInput("account email must be a valid email address".into())
            })?;
            let start =
                ClientRegistration::<OrbynOpaqueSuite>::start(&mut OsRng, password.as_bytes())
                    .map_err(|_| NodeError::Auth("OPAQUE signup start failed".into()))?;
            let reg_resp_bytes = self
                .signup_start(&normalized_email, &start.message.serialize())
                .await?;
            let reg_resp =
                RegistrationResponse::<OrbynOpaqueSuite>::deserialize(&reg_resp_bytes)
                    .map_err(|_| NodeError::Auth("invalid OPAQUE registration_response".into()))?;
            let ksf = opaque_ksf();
            let finish = start
                .state
                .finish(
                    &mut OsRng,
                    password.as_bytes(),
                    reg_resp,
                    ClientRegistrationFinishParameters::new(Identifiers::default(), Some(&ksf)),
                )
                .map_err(|_| NodeError::Auth("OPAQUE signup finish failed".into()))?;
            let keys = DeviceKeys::generate()?;
            let upload_bytes = finish.message.serialize();
            let signup_id = self
                .signup_finish(
                    &normalized_email,
                    &upload_bytes,
                    &keys,
                    device_name,
                    invite_code,
                )
                .await?;
            let keys_bytes = keys.to_bytes();
            Ok(PendingSignupIdentity {
                signup_id,
                email: normalized_email,
                device_name: device_name.trim().to_string(),
                engine_url: self.base.clone(),
                hub_url: hub_url.trim_end_matches('/').to_string(),
                device_keys_b64: B64.encode(keys_bytes.as_slice()),
            })
        })
    }

    fn verify_email<'a>(
        &'a self,
        pending: &'a PendingSignupIdentity,
        code: &'a str,
    ) -> BoxFuture<'a, Result<StoredDeviceIdentity, NodeError>> {
        Box::pin(async move { HttpEngineClient::verify_email(self, pending, code).await })
    }

    fn resend_verification_code<'a>(
        &'a self,
        signup_id: &'a str,
    ) -> BoxFuture<'a, Result<(), NodeError>> {
        Box::pin(async move { HttpEngineClient::resend_verification_code(self, signup_id).await })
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

    /// Scope-isolated variant (`?scope=<job_id>`) preventing cross-job chunk ciphertext collisions.
    fn missing_chunks_scoped<'a>(
        &'a self,
        _scope: &'a str,
        digests: Vec<String>,
    ) -> BoxFuture<'a, Result<Vec<String>, NodeError>> {
        self.missing_chunks(digests)
    }

    /// Scope-isolated variant of [`CasTransport::put_chunk`].
    fn put_chunk_scoped<'a>(
        &'a self,
        _scope: &'a str,
        blake3_hex: &'a str,
        ciphertext: Vec<u8>,
    ) -> BoxFuture<'a, Result<(), NodeError>> {
        self.put_chunk(blake3_hex, ciphertext)
    }

    /// Scope-isolated variant of [`CasTransport::get_chunk`].
    fn get_chunk_scoped<'a>(
        &'a self,
        _scope: &'a str,
        blake3_hex: &'a str,
    ) -> BoxFuture<'a, Result<Vec<u8>, NodeError>> {
        self.get_chunk(blake3_hex)
    }

    /// Account-scoped v3 object presence check (`POST /v1/objects/missing`).
    fn missing_objects<'a>(
        &'a self,
        _object_ids: Vec<String>,
    ) -> BoxFuture<'a, Result<Vec<String>, NodeError>> {
        Box::pin(async {
            Err(NodeError::InvalidInput(
                "v3 account objects are unsupported by this transport".into(),
            ))
        })
    }

    /// Account-scoped v3 object upload (`PUT /v1/objects/{object_id}`).
    fn put_object<'a>(
        &'a self,
        _object_id: &'a str,
        _ciphertext: Vec<u8>,
    ) -> BoxFuture<'a, Result<(), NodeError>> {
        Box::pin(async {
            Err(NodeError::InvalidInput(
                "v3 account objects are unsupported by this transport".into(),
            ))
        })
    }

    /// Account-scoped v3 object fetch (`GET /v1/objects/{object_id}`).
    fn get_object<'a>(&'a self, _object_id: &'a str) -> BoxFuture<'a, Result<Vec<u8>, NodeError>> {
        Box::pin(async {
            Err(NodeError::InvalidInput(
                "v3 account objects are unsupported by this transport".into(),
            ))
        })
    }
}

/// Wire DTOs matching `orbyn-engine`'s `POST`/`GET /v1/keychain/envelopes`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EngineKeyRotation {
    pub previous_key_id: String,
    pub signer_device_id: String,
    pub signature: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EngineNewKeyEnvelope {
    pub recipient_device_id: String,
    pub zone: String,
    pub key_id: String,
    pub envelope: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rotation: Option<EngineKeyRotation>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnginePutKeyEnvelopes {
    pub envelopes: Vec<EngineNewKeyEnvelope>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service_envelopes: Option<Vec<serde_json::Value>>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EngineKeyEnvelope {
    pub sender_device_id: String,
    pub zone: String,
    pub key_id: String,
    pub envelope: String,
    #[serde(default)]
    pub created_at: String,
    #[serde(default)]
    pub rotation: Option<EngineKeyRotation>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EngineKeyEnvelopeList {
    pub envelopes: Vec<EngineKeyEnvelope>,
}

impl HttpEngineClient {
    /// Fetches `GET /v1/devices` including `removals` for TrustState verification.
    pub async fn list_device_list(
        &self,
        bearer_token: &str,
    ) -> Result<EngineDeviceList, NodeError> {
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
        Ok(serde_json::from_slice(&body)?)
    }

    /// Fetches `GET /v1/keychain/envelopes` filtered locally to `zone`.
    pub async fn get_keychain_envelopes(
        &self,
        bearer_token: &str,
        zone: &str,
    ) -> Result<Vec<EngineKeyEnvelope>, NodeError> {
        let resp = self
            .client
            .get(format!("{}/v1/keychain/envelopes", self.base))
            .bearer_auth(bearer_token)
            .send()
            .await
            .map_err(|e| NodeError::Transport(e.to_string()))?;
        let (status, body) = read_bounded_response(resp).await?;
        if !(200..300).contains(&status) {
            return Err(map_server_error(status, &body));
        }
        let list: EngineKeyEnvelopeList = serde_json::from_slice(&body)?;
        Ok(list
            .envelopes
            .into_iter()
            .filter(|e| e.zone == zone)
            .collect())
    }

    /// Uploads device-wrapped envelopes (`POST /v1/keychain/envelopes`); skips network call if `envelopes` is empty.
    pub async fn put_keychain_envelopes(
        &self,
        bearer_token: &str,
        envelopes: Vec<EngineNewKeyEnvelope>,
    ) -> Result<(), NodeError> {
        if envelopes.is_empty() {
            return Ok(());
        }
        let body = EnginePutKeyEnvelopes {
            envelopes,
            service_envelopes: None,
        };
        let payload = serde_json::to_vec(&body)?;
        let resp = self
            .client
            .post(format!("{}/v1/keychain/envelopes", self.base))
            .bearer_auth(bearer_token)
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

    pub async fn list_jobs(&self, limit: Option<usize>) -> Result<JobListResponse, NodeError> {
        let path = match limit {
            Some(l) => format!("/v1/jobs?limit={l}"),
            None => "/v1/jobs".to_owned(),
        };
        self.get_json(&path).await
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
        after: Option<u64>,
    ) -> Result<LogsPageResponse, NodeError> {
        self.get_logs_page(job_id, after, None).await
    }

    pub async fn get_logs_page(
        &self,
        job_id: &str,
        after: Option<u64>,
        limit: Option<usize>,
    ) -> Result<LogsPageResponse, NodeError> {
        let mut params = Vec::new();
        if let Some(a) = after {
            params.push(format!("after={a}"));
        }
        if let Some(l) = limit {
            params.push(format!("limit={l}"));
        }
        let path = if params.is_empty() {
            format!("/v1/jobs/{job_id}/logs")
        } else {
            format!("/v1/jobs/{job_id}/logs?{}", params.join("&"))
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
        let payload = serde_json::to_vec(&RemoteBudgetUpdateRequest {
            budget,
            max_concurrent_leases: None,
        })?;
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

    pub async fn get_queue_status(&self) -> Result<QueueStatusResponse, NodeError> {
        self.get_json("/v1/queue").await
    }

    pub async fn pause_queue(&self) -> Result<QueueStatusResponse, NodeError> {
        self.post_empty_json("/v1/queue/pause").await
    }

    pub async fn resume_queue(&self) -> Result<QueueStatusResponse, NodeError> {
        self.post_empty_json("/v1/queue/resume").await
    }

    pub async fn set_job_priority(
        &self,
        job_id: &str,
        priority: JobPriority,
    ) -> Result<JobStatusResponse, NodeError> {
        self.post_json(
            &format!("/v1/jobs/{job_id}/priority"),
            &UpdateJobPriorityRequest { priority },
        )
        .await
    }

    pub async fn register_scoped_worker(
        &self,
        cert: &ScopedWorkerCert,
    ) -> Result<ScopedWorkerView, NodeError> {
        self.post_json(
            "/v1/workers/scoped",
            &RegisterScopedWorkerRequest { cert: cert.clone() },
        )
        .await
    }

    pub async fn list_scoped_workers(&self) -> Result<Vec<ScopedWorkerView>, NodeError> {
        self.get_json("/v1/workers/scoped").await
    }

    pub async fn revoke_scoped_worker(&self, worker_device_id: &str) -> Result<(), NodeError> {
        let resp = self
            .client
            .delete(format!(
                "{}/v1/workers/scoped/{worker_device_id}",
                self.base
            ))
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

    pub async fn create_pairing_code(
        &self,
        req: &CreatePairingCodeRequest,
    ) -> Result<CreatePairingCodeResponse, NodeError> {
        self.post_json("/v1/pairing/codes", req).await
    }

    pub async fn wake_node(&self, device_id: &str) -> Result<WakeNodeResponse, NodeError> {
        self.post_empty_json(&format!("/v1/nodes/{device_id}/wake"))
            .await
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

    async fn post_empty_json<R: for<'de> Deserialize<'de>>(
        &self,
        path: &str,
    ) -> Result<R, NodeError> {
        let resp = self
            .client
            .post(format!("{}{path}", self.base))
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

    fn cas_path(path: &str, scope: Option<&str>) -> Result<String, NodeError> {
        let Some(scope_id) = scope.filter(|s| !s.is_empty()) else {
            return Ok(path.to_owned());
        };
        let mut url = Url::parse(&format!("http://localhost{path}"))
            .map_err(|e| NodeError::InvalidInput(format!("invalid CAS path `{path}`: {e}")))?;
        url.query_pairs_mut().append_pair("scope", scope_id);
        let query = url.query().unwrap_or("");
        Ok(format!("{path}?{query}"))
    }

    async fn put_cas_bytes(
        &self,
        scope: Option<&str>,
        blake3_hex: &str,
        ciphertext: Vec<u8>,
    ) -> Result<(), NodeError> {
        let path = Self::cas_path(&format!("/v1/cas/{blake3_hex}"), scope)?;
        let resp = self
            .client
            .put(format!("{}{path}", self.base))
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
    }

    async fn get_cas_bytes(
        &self,
        scope: Option<&str>,
        blake3_hex: &str,
    ) -> Result<Vec<u8>, NodeError> {
        let path = Self::cas_path(&format!("/v1/cas/{blake3_hex}"), scope)?;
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
        Ok(body)
    }
}

/// Unauthenticated bootstrap helper redeeming a single-use 60-second pairing code from a Hub.
pub async fn redeem_pairing_code(
    hub_url: &str,
    code: &str,
) -> Result<RedeemPairingCodeResponse, NodeError> {
    let trimmed_code = code.trim();
    if trimmed_code.is_empty() {
        return Err(NodeError::InvalidInput(
            "pairing code must not be empty".into(),
        ));
    }
    let (client, base) = build_http_client(hub_url.trim().trim_end_matches('/'))?;
    let payload = serde_json::to_vec(&RedeemPairingCodeRequest {
        code: trimmed_code.to_owned(),
    })?;
    let resp = client
        .post(format!("{base}/v1/pairing/redeem"))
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

const MAX_CAS_MISSING_BATCH: usize = 2000;

impl HubHttpClient {
    async fn send_missing_batched(
        &self,
        scope: Option<&str>,
        digests: Vec<String>,
    ) -> Result<Vec<String>, NodeError> {
        if digests.is_empty() {
            return Ok(Vec::new());
        }
        let path = Self::cas_path("/v1/cas/missing", scope)?;
        let mut all_missing = Vec::new();
        for batch in digests.chunks(MAX_CAS_MISSING_BATCH) {
            let resp: CasMissingResponse = self
                .post_json(
                    &path,
                    &CasMissingRequest {
                        digests: batch.to_vec(),
                    },
                )
                .await?;
            all_missing.extend(resp.missing);
        }
        Ok(all_missing)
    }

    pub async fn put_submitter_claim(&self, claim: &SignedSubmitterClaim) -> Result<(), NodeError> {
        let payload = serde_json::to_vec(claim)?;
        let resp = self
            .client
            .put(format!("{}/v1/submitter-claim", self.base))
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

    pub async fn delete_submitter_claim(&self) -> Result<(), NodeError> {
        let resp = self
            .client
            .delete(format!("{}/v1/submitter-claim", self.base))
            .bearer_auth(self.bearer_token.as_str())
            .send()
            .await
            .map_err(|e| NodeError::Transport(e.to_string()))?;
        let (status, body) = read_bounded_response(resp).await?;
        if !(200..300).contains(&status) && status != 404 {
            return Err(map_server_error(status, &body));
        }
        Ok(())
    }

    pub async fn list_submitter_claims(&self) -> Result<Vec<SignedSubmitterClaim>, NodeError> {
        let resp: SubmitterClaimsResponse = self.get_json("/v1/submitter-claims").await?;
        Ok(resp.claims)
    }

    pub async fn get_aok_head(&self) -> Result<Option<ComputeAokHead>, NodeError> {
        let resp = self
            .client
            .get(format!("{}/v1/aok-head", self.base))
            .bearer_auth(self.bearer_token.as_str())
            .send()
            .await
            .map_err(|e| NodeError::Transport(e.to_string()))?;
        let (status, body) = read_bounded_response(resp).await?;
        if status == 404 {
            return Ok(None);
        }
        if !(200..300).contains(&status) {
            return Err(map_server_error(status, &body));
        }
        Ok(Some(serde_json::from_slice(&body)?))
    }

    pub async fn put_aok_head(
        &self,
        req: &UpdateAokHeadRequest,
    ) -> Result<ComputeAokHead, NodeError> {
        let payload = serde_json::to_vec(req)?;
        let resp = self
            .client
            .put(format!("{}/v1/aok-head", self.base))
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

    async fn send_objects_missing_batched(
        &self,
        mut object_ids: Vec<String>,
    ) -> Result<Vec<String>, NodeError> {
        if object_ids.is_empty() {
            return Ok(Vec::new());
        }
        object_ids.sort();
        object_ids.dedup();
        let mut all_missing = Vec::new();
        for batch in object_ids.chunks(MAX_CAS_MISSING_BATCH) {
            let resp: ObjectMissingResponse = self
                .post_json(
                    "/v1/objects/missing",
                    &ObjectMissingRequest {
                        object_ids: batch.to_vec(),
                    },
                )
                .await?;
            all_missing.extend(resp.missing);
        }
        Ok(all_missing)
    }

    async fn put_object_bytes(
        &self,
        object_id: &str,
        ciphertext: Vec<u8>,
    ) -> Result<(), NodeError> {
        let resp = self
            .client
            .put(format!("{}/v1/objects/{object_id}", self.base))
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
    }

    async fn get_object_bytes(&self, object_id: &str) -> Result<Vec<u8>, NodeError> {
        let resp = self
            .client
            .get(format!("{}/v1/objects/{object_id}", self.base))
            .bearer_auth(self.bearer_token.as_str())
            .send()
            .await
            .map_err(|e| NodeError::Transport(e.to_string()))?;
        let (status, body) = read_bounded_response(resp).await?;
        if !(200..300).contains(&status) {
            return Err(map_server_error(status, &body));
        }
        Ok(body)
    }
}

impl CasTransport for HubHttpClient {
    fn missing_chunks<'a>(
        &'a self,
        digests: Vec<String>,
    ) -> BoxFuture<'a, Result<Vec<String>, NodeError>> {
        Box::pin(async move { self.send_missing_batched(None, digests).await })
    }

    fn put_chunk<'a>(
        &'a self,
        blake3_hex: &'a str,
        ciphertext: Vec<u8>,
    ) -> BoxFuture<'a, Result<(), NodeError>> {
        Box::pin(async move { self.put_cas_bytes(None, blake3_hex, ciphertext).await })
    }

    fn get_chunk<'a>(&'a self, blake3_hex: &'a str) -> BoxFuture<'a, Result<Vec<u8>, NodeError>> {
        Box::pin(async move { self.get_cas_bytes(None, blake3_hex).await })
    }

    fn missing_chunks_scoped<'a>(
        &'a self,
        scope: &'a str,
        digests: Vec<String>,
    ) -> BoxFuture<'a, Result<Vec<String>, NodeError>> {
        Box::pin(async move { self.send_missing_batched(Some(scope), digests).await })
    }

    fn put_chunk_scoped<'a>(
        &'a self,
        scope: &'a str,
        blake3_hex: &'a str,
        ciphertext: Vec<u8>,
    ) -> BoxFuture<'a, Result<(), NodeError>> {
        Box::pin(async move {
            self.put_cas_bytes(Some(scope), blake3_hex, ciphertext)
                .await
        })
    }

    fn get_chunk_scoped<'a>(
        &'a self,
        scope: &'a str,
        blake3_hex: &'a str,
    ) -> BoxFuture<'a, Result<Vec<u8>, NodeError>> {
        Box::pin(async move { self.get_cas_bytes(Some(scope), blake3_hex).await })
    }

    fn missing_objects<'a>(
        &'a self,
        object_ids: Vec<String>,
    ) -> BoxFuture<'a, Result<Vec<String>, NodeError>> {
        Box::pin(async move { self.send_objects_missing_batched(object_ids).await })
    }

    fn put_object<'a>(
        &'a self,
        object_id: &'a str,
        ciphertext: Vec<u8>,
    ) -> BoxFuture<'a, Result<(), NodeError>> {
        Box::pin(async move { self.put_object_bytes(object_id, ciphertext).await })
    }

    fn get_object<'a>(&'a self, object_id: &'a str) -> BoxFuture<'a, Result<Vec<u8>, NodeError>> {
        Box::pin(async move { self.get_object_bytes(object_id).await })
    }
}

/// CAS-only Hub client authenticating exclusively with `Authorization: OrbynScoped <base64url(json)>`.
#[derive(Clone)]
pub struct ScopedHubCasClient {
    client: reqwest::Client,
    base: String,
    account_id: String,
    worker_device_id: String,
    worker_keys: Arc<DeviceKeys>,
}

impl fmt::Debug for ScopedHubCasClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ScopedHubCasClient")
            .field("base", &self.base)
            .field("account_id", &self.account_id)
            .field("worker_device_id", &self.worker_device_id)
            .field("worker_keys", &"DeviceKeys(..)")
            .finish()
    }
}

impl ScopedHubCasClient {
    pub fn new(
        base_url: &str,
        account_id: impl Into<String>,
        worker_device_id: impl Into<String>,
        worker_keys: Arc<DeviceKeys>,
    ) -> Result<Self, NodeError> {
        let (client, base) = build_http_client(base_url)?;
        Ok(Self {
            client,
            base,
            account_id: account_id.into(),
            worker_device_id: worker_device_id.into(),
            worker_keys,
        })
    }

    pub fn auth_header_value(&self, method: &str, path: &str) -> Result<String, NodeError> {
        let ts = i64::try_from(
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs(),
        )
        .unwrap_or(0);
        let nonce = Uuid::new_v4().simple().to_string();
        let payload = sign_scoped_http_auth(
            &self.worker_keys,
            &self.worker_device_id,
            &self.account_id,
            ts,
            &nonce,
            method,
            path,
        );
        let json = serde_json::to_vec(&payload)?;
        Ok(format!("OrbynScoped {}", B64.encode(json)))
    }

    async fn send_put_cas(
        &self,
        scope: Option<&str>,
        blake3_hex: &str,
        ciphertext: Vec<u8>,
    ) -> Result<(), NodeError> {
        let path = HubHttpClient::cas_path(&format!("/v1/cas/{blake3_hex}"), scope)?;
        let auth = self.auth_header_value("PUT", &path)?;
        let resp = self
            .client
            .put(format!("{}{path}", self.base))
            .header(reqwest::header::AUTHORIZATION, auth)
            .body(ciphertext)
            .send()
            .await
            .map_err(|e| NodeError::Transport(e.to_string()))?;
        let (status, body) = read_bounded_response(resp).await?;
        if !(200..300).contains(&status) {
            return Err(map_server_error(status, &body));
        }
        Ok(())
    }

    async fn send_get_cas(
        &self,
        scope: Option<&str>,
        blake3_hex: &str,
    ) -> Result<Vec<u8>, NodeError> {
        let path = HubHttpClient::cas_path(&format!("/v1/cas/{blake3_hex}"), scope)?;
        let auth = self.auth_header_value("GET", &path)?;
        let resp = self
            .client
            .get(format!("{}{path}", self.base))
            .header(reqwest::header::AUTHORIZATION, auth)
            .send()
            .await
            .map_err(|e| NodeError::Transport(e.to_string()))?;
        let (status, body) = read_bounded_response(resp).await?;
        if !(200..300).contains(&status) {
            return Err(map_server_error(status, &body));
        }
        Ok(body)
    }

    async fn send_missing(
        &self,
        scope: Option<&str>,
        digests: Vec<String>,
    ) -> Result<Vec<String>, NodeError> {
        if digests.is_empty() {
            return Ok(Vec::new());
        }
        let path = HubHttpClient::cas_path("/v1/cas/missing", scope)?;
        let mut all_missing = Vec::new();
        for batch in digests.chunks(MAX_CAS_MISSING_BATCH) {
            let auth = self.auth_header_value("POST", &path)?;
            let payload = serde_json::to_vec(&CasMissingRequest {
                digests: batch.to_vec(),
            })?;
            let resp = self
                .client
                .post(format!("{}{path}", self.base))
                .header(reqwest::header::AUTHORIZATION, auth)
                .header(reqwest::header::CONTENT_TYPE, "application/json")
                .body(payload)
                .send()
                .await
                .map_err(|e| NodeError::Transport(e.to_string()))?;
            let (status, body) = read_bounded_response(resp).await?;
            if !(200..300).contains(&status) {
                return Err(map_server_error(status, &body));
            }
            let parsed: CasMissingResponse = serde_json::from_slice(&body)?;
            all_missing.extend(parsed.missing);
        }
        Ok(all_missing)
    }
}

impl CasTransport for ScopedHubCasClient {
    fn missing_chunks<'a>(
        &'a self,
        digests: Vec<String>,
    ) -> BoxFuture<'a, Result<Vec<String>, NodeError>> {
        Box::pin(async move { self.send_missing(None, digests).await })
    }

    fn put_chunk<'a>(
        &'a self,
        blake3_hex: &'a str,
        ciphertext: Vec<u8>,
    ) -> BoxFuture<'a, Result<(), NodeError>> {
        Box::pin(async move { self.send_put_cas(None, blake3_hex, ciphertext).await })
    }

    fn get_chunk<'a>(&'a self, blake3_hex: &'a str) -> BoxFuture<'a, Result<Vec<u8>, NodeError>> {
        Box::pin(async move { self.send_get_cas(None, blake3_hex).await })
    }

    fn missing_chunks_scoped<'a>(
        &'a self,
        scope: &'a str,
        digests: Vec<String>,
    ) -> BoxFuture<'a, Result<Vec<String>, NodeError>> {
        Box::pin(async move { self.send_missing(Some(scope), digests).await })
    }

    fn put_chunk_scoped<'a>(
        &'a self,
        scope: &'a str,
        blake3_hex: &'a str,
        ciphertext: Vec<u8>,
    ) -> BoxFuture<'a, Result<(), NodeError>> {
        Box::pin(async move { self.send_put_cas(Some(scope), blake3_hex, ciphertext).await })
    }

    fn get_chunk_scoped<'a>(
        &'a self,
        scope: &'a str,
        blake3_hex: &'a str,
    ) -> BoxFuture<'a, Result<Vec<u8>, NodeError>> {
        Box::pin(async move { self.send_get_cas(Some(scope), blake3_hex).await })
    }

    fn missing_objects<'a>(
        &'a self,
        mut object_ids: Vec<String>,
    ) -> BoxFuture<'a, Result<Vec<String>, NodeError>> {
        Box::pin(async move {
            object_ids.sort();
            object_ids.dedup();
            let path = "/v1/objects/missing";
            let auth = self.auth_header_value("POST", path)?;
            let payload = serde_json::to_vec(&ObjectMissingRequest { object_ids })?;
            let resp = self
                .client
                .post(format!("{}{path}", self.base))
                .header(reqwest::header::AUTHORIZATION, auth)
                .header(reqwest::header::CONTENT_TYPE, "application/json")
                .body(payload)
                .send()
                .await
                .map_err(|e| NodeError::Transport(e.to_string()))?;
            let (status, body) = read_bounded_response(resp).await?;
            if !(200..300).contains(&status) {
                return Err(map_server_error(status, &body));
            }
            let parsed: ObjectMissingResponse = serde_json::from_slice(&body)?;
            Ok(parsed.missing)
        })
    }

    fn put_object<'a>(
        &'a self,
        object_id: &'a str,
        ciphertext: Vec<u8>,
    ) -> BoxFuture<'a, Result<(), NodeError>> {
        Box::pin(async move {
            let path = format!("/v1/objects/{object_id}");
            let auth = self.auth_header_value("PUT", &path)?;
            let resp = self
                .client
                .put(format!("{}{path}", self.base))
                .header(reqwest::header::AUTHORIZATION, auth)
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

    fn get_object<'a>(&'a self, object_id: &'a str) -> BoxFuture<'a, Result<Vec<u8>, NodeError>> {
        Box::pin(async move {
            let path = format!("/v1/objects/{object_id}");
            let auth = self.auth_header_value("GET", &path)?;
            let resp = self
                .client
                .get(format!("{}{path}", self.base))
                .header(reqwest::header::AUTHORIZATION, auth)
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

    #[test]
    fn file_job_key_store_round_trips_and_rejects_bad_ids() {
        let dir = std::env::temp_dir().join(format!("orbyn-jks-test-{}", Uuid::new_v4()));
        let store = FileJobKeyStore::new(&dir);
        let key = JobKey::generate().expect("gen");
        store.save_key("job_123-abc", &key).expect("save");
        assert_eq!(
            store.load_key("job_123-abc").expect("load"),
            Some(key.clone())
        );
        assert_eq!(store.load_key("job_missing").expect("missing"), None);
        for bad in ["", "../escape", "a/b", "a:b", "a\\b"] {
            assert!(store.save_key(bad, &key).is_err());
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn hub_http_client_get_logs_sends_after_query_param_and_paginates() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");

        let server = tokio::spawn(async move {
            let mut paths = Vec::new();
            for page in 0..2 {
                let (mut sock, _) = listener.accept().await.expect("accept");
                let mut buf = [0u8; 1024];
                let n = sock.read(&mut buf).await.expect("read");
                let req_line = String::from_utf8_lossy(&buf[..n])
                    .lines()
                    .next()
                    .unwrap_or("")
                    .to_string();
                paths.push(req_line);
                let body = if page == 0 {
                    serde_json::to_string(&LogsPageResponse {
                        job_id: "job-1".into(),
                        frames: vec![compute_contracts::SealedLogFrameView {
                            cursor: 1,
                            shard_id: "s1".into(),
                            lease_id: 1,
                            seq: 1,
                            sealed_frame_b64: "ZTE".into(),
                        }],
                        next_cursor: Some(1),
                        has_more: true,
                    })
                    .expect("json")
                } else {
                    serde_json::to_string(&LogsPageResponse {
                        job_id: "job-1".into(),
                        frames: vec![compute_contracts::SealedLogFrameView {
                            cursor: 2,
                            shard_id: "s1".into(),
                            lease_id: 1,
                            seq: 2,
                            sealed_frame_b64: "ZTI".into(),
                        }],
                        next_cursor: Some(2),
                        has_more: false,
                    })
                    .expect("json")
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{}",
                    body.len(),
                    body
                );
                sock.write_all(resp.as_bytes()).await.expect("write");
            }
            paths
        });

        let client = HubHttpClient::new(&format!("http://{addr}"), "tok-1").expect("client");
        let p1 = client
            .get_logs_page("job-1", None, Some(1))
            .await
            .expect("p1");
        assert!(p1.has_more);
        let p2 = client
            .get_logs_page("job-1", p1.next_cursor, Some(1))
            .await
            .expect("p2");
        assert!(!p2.has_more);
        assert_eq!(p2.frames[0].seq, 2);

        let paths = server.await.expect("server");
        assert!(paths[0].starts_with("GET /v1/jobs/job-1/logs?limit=1 "));
        assert!(paths[1].starts_with("GET /v1/jobs/job-1/logs?after=1&limit=1 "));
    }

    #[tokio::test]
    async fn unit14_http_engine_signup_verify_and_resend_round_trip() {
        use compute_crypto::DevicePublic;
        use opaque_ke::{RegistrationRequest, ServerRegistration, ServerSetup};

        async fn read_http_req(sock: &mut tokio::net::TcpStream) -> (String, serde_json::Value) {
            let mut raw = Vec::new();
            let mut buf = [0u8; 2048];
            let header_end;
            loop {
                let n = sock.read(&mut buf).await.expect("read");
                assert!(n > 0, "unexpected EOF before headers");
                raw.extend_from_slice(&buf[..n]);
                if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                    header_end = pos + 4;
                    break;
                }
            }
            let head = String::from_utf8_lossy(&raw[..header_end]).into_owned();
            let req_line = head.lines().next().unwrap_or("").to_string();
            let content_len: usize = head
                .lines()
                .find_map(|line| {
                    let (k, v) = line.split_once(':')?;
                    if k.eq_ignore_ascii_case("content-length") {
                        v.trim().parse().ok()
                    } else {
                        None
                    }
                })
                .unwrap_or(0);
            while raw.len() < header_end + content_len {
                let n = sock.read(&mut buf).await.expect("read body");
                assert!(n > 0, "unexpected EOF in body");
                raw.extend_from_slice(&buf[..n]);
            }
            let json = serde_json::from_slice(&raw[header_end..header_end + content_len])
                .expect("json request body");
            (req_line, json)
        }

        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");

        let server = tokio::spawn(async move {
            let server_setup = ServerSetup::<OrbynOpaqueSuite>::new(&mut OsRng);
            let signup_id = Uuid::new_v4().to_string();

            // 1. POST /v1/accounts/register/start
            let (mut sock, _) = listener.accept().await.expect("accept start");
            let (line, body) = read_http_req(&mut sock).await;
            assert!(line.starts_with("POST /v1/accounts/register/start "));
            assert_eq!(body["email"], "alice@orbyn.dev");
            let req_bytes = B64
                .decode(body["registration_request"].as_str().expect("reg_req"))
                .expect("b64");
            let reg_req = RegistrationRequest::<OrbynOpaqueSuite>::deserialize(&req_bytes)
                .expect("deserialize reg_req");
            let started = ServerRegistration::<OrbynOpaqueSuite>::start(
                &server_setup,
                reg_req,
                b"alice@orbyn.dev",
            )
            .expect("server start");
            let resp_json = serde_json::json!({
                "registration_response": B64.encode(started.message.serialize()),
            })
            .to_string();
            sock.write_all(
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{}",
                    resp_json.len(),
                    resp_json
                )
                .as_bytes(),
            )
            .await
            .expect("write start");

            // 2. POST /v1/accounts/register/finish
            let (mut sock, _) = listener.accept().await.expect("accept finish");
            let (line, body) = read_http_req(&mut sock).await;
            assert!(line.starts_with("POST /v1/accounts/register/finish "));
            assert_eq!(body["email"], "alice@orbyn.dev");
            assert_eq!(body["invite"], "INVITE-2026");
            assert_eq!(body["device"]["app"], "compute");
            assert_eq!(body["device"]["name"], "workstation");
            let upload_bytes = B64
                .decode(body["registration_upload"].as_str().expect("upload"))
                .expect("upload b64");
            let signing: [u8; 32] = B64
                .decode(body["device"]["signing_key"].as_str().expect("sk"))
                .expect("sk b64")
                .try_into()
                .expect("32b sk");
            let agreement: [u8; 32] = B64
                .decode(body["device"]["agreement_key"].as_str().expect("ak"))
                .expect("ak b64")
                .try_into()
                .expect("32b ak");
            let sig: [u8; 64] = B64
                .decode(body["device_signature"].as_str().expect("sig"))
                .expect("sig b64")
                .try_into()
                .expect("64b sig");
            let dev_pub = DevicePublic { signing, agreement };
            let platform = body["device"]["platform"].as_str().expect("platform");
            let mut signed_msg = Vec::new();
            push_len_prefixed(&mut signed_msg, b"alice@orbyn.dev");
            push_len_prefixed(&mut signed_msg, &upload_bytes);
            signed_msg.extend_from_slice(&signing);
            signed_msg.extend_from_slice(&agreement);
            push_len_prefixed(&mut signed_msg, b"workstation");
            push_len_prefixed(&mut signed_msg, platform.as_bytes());
            push_len_prefixed(&mut signed_msg, b"compute");
            compute_crypto::verify_signature(
                &dev_pub,
                DEVICE_REGISTER_V2_CONTEXT,
                &signed_msg,
                &sig,
            )
            .expect("valid v2 device signature");
            let finish_json = serde_json::json!({ "signup_id": signup_id }).to_string();
            sock.write_all(
                format!(
                    "HTTP/1.1 201 Created\r\nContent-Type: application/json\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{}",
                    finish_json.len(),
                    finish_json
                )
                .as_bytes(),
            )
            .await
            .expect("write finish");

            // 3. POST /v1/accounts/email/resend
            let (mut sock, _) = listener.accept().await.expect("accept resend");
            let (line, body) = read_http_req(&mut sock).await;
            assert!(line.starts_with("POST /v1/accounts/email/resend "));
            assert_eq!(body["signup_id"], signup_id);
            sock.write_all(
                b"HTTP/1.1 204 No Content\r\nConnection: close\r\nContent-Length: 0\r\n\r\n",
            )
            .await
            .expect("write resend");

            // 4. POST /v1/accounts/email/verify
            let (mut sock, _) = listener.accept().await.expect("accept verify");
            let (line, body) = read_http_req(&mut sock).await;
            assert!(line.starts_with("POST /v1/accounts/email/verify "));
            assert_eq!(body["signup_id"], signup_id);
            assert_eq!(body["code"], "K7QM-R4TW");
            let verify_json = serde_json::json!({
                "token": "session-tok-unit14",
                "account_id": "acct-unit14",
                "device_id": "dev-unit14",
                "device_state": "trusted",
                "expires_at": "2027-01-01T00:00:00Z"
            })
            .to_string();
            sock.write_all(
                format!(
                    "HTTP/1.1 201 Created\r\nContent-Type: application/json\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{}",
                    verify_json.len(),
                    verify_json
                )
                .as_bytes(),
            )
            .await
            .expect("write verify");
        });

        let client = HttpEngineClient::new(&format!("http://{addr}")).expect("engine client");
        let pending = client
            .signup(
                "  Alice@Orbyn.DEV ",
                "correct horse battery staple",
                "workstation",
                "https://compute.orbyn.dev/",
                Some(" INVITE-2026 "),
            )
            .await
            .expect("signup");
        let dbg = format!("{pending:?}");
        assert!(dbg.contains("[REDACTED]"));
        assert!(!dbg.contains(&pending.signup_id));
        assert!(!dbg.contains(&pending.device_keys_b64));

        client
            .resend_verification_code(&pending.signup_id)
            .await
            .expect("resend");
        let identity = client
            .verify_email(&pending, " K7QM-R4TW ")
            .await
            .expect("verify");
        assert_eq!(identity.account_id, "acct-unit14");
        assert_eq!(identity.device_id, "dev-unit14");
        assert_eq!(identity.session_token, "session-tok-unit14");
        assert_eq!(identity.hub_url, "https://compute.orbyn.dev");

        server.await.expect("server task");
    }

    #[test]
    fn unit14_pending_signup_store_permissions_symlinks_and_unicode_email() {
        // Unicode email normalization parity with orbyn-auth-client::normalize_email.
        assert_eq!(
            normalize_email("  Üser@Orbyn.DEV ").as_deref(),
            Some("üser@orbyn.dev")
        );
        assert_eq!(normalize_email(".bad"), None);
        assert_eq!(normalize_email("a@.example.com"), None);
        assert_eq!(normalize_email("a@example.com."), None);
        assert_eq!(normalize_email("a@b@c.com"), None);
        assert_eq!(normalize_email("a b@example.com"), None);
        let long_local = format!("{}@example.com", "x".repeat(65));
        assert_eq!(normalize_email(&long_local), None);

        // 428 proof_required maps to clear human-readable hint.
        let err_428 = map_server_error(428, br#"{"code":"proof_required","message":"solve pow"}"#);
        match err_428 {
            NodeError::Server {
                status, message, ..
            } => {
                assert_eq!(status, 428);
                assert!(message.contains("wait a moment and retry"), "{message}");
            }
            other => panic!("expected Server, got {other:?}"),
        }

        let dir = std::env::temp_dir().join(format!("orbyn-secret-store-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).expect("mkdir");
        let pending_path = dir.join("pending-signup.json");
        let store = FilePendingSignupStore::new(&pending_path);
        let sample = PendingSignupIdentity {
            signup_id: "signup-secret-id".into(),
            email: "dev@orbyn.dev".into(),
            device_name: "mac".into(),
            engine_url: "https://api.orbyn.dev".into(),
            hub_url: "https://compute.orbyn.dev".into(),
            device_keys_b64: "c2VjcmV0".into(),
        };
        store.save(&sample).expect("save");
        assert_eq!(store.load().expect("load"), Some(sample.clone()));

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::symlink_metadata(&pending_path)
                .expect("meta")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);

            // Symlink target must be rejected on load and save, and cleanly removed by clear().
            let target = dir.join("outside.json");
            std::fs::write(&target, b"{}").expect("outside");
            let sym_path = dir.join("sym-pending.json");
            std::os::unix::fs::symlink(&target, &sym_path).expect("symlink");
            let sym_store = FilePendingSignupStore::new(&sym_path);
            assert!(matches!(sym_store.load(), Err(NodeError::InvalidInput(_))));
            assert!(matches!(
                sym_store.save(&sample),
                Err(NodeError::InvalidInput(_))
            ));
            sym_store.clear().expect("clear removes symlink");
            assert!(std::fs::symlink_metadata(&sym_path).is_err());
        }

        let _ = std::fs::remove_dir_all(&dir);
    }
}
