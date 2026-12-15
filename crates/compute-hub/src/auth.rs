//! Session verification against `orbyn-engine` (`POST /internal/v1/sessions/check`)
//! and isolated Compute dashboard grants. No web grant represents a trusted device.

use std::collections::{HashMap, HashSet, VecDeque};
use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use axum::extract::FromRequestParts;
use axum::http::header;
use axum::http::request::Parts;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::Utc;
use compute_crypto::{ScopedWorkerHttpAuth, verify_scoped_http_auth};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::HubState;
use crate::error::HubError;

const INTERNAL_TOKEN_HEADER: &str = "x-orbyn-internal-token";

/// Device trust state returned by `orbyn-engine`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeviceState {
    Pending,
    Trusted,
}

/// Verified session and registered device public keys from `orbyn-engine`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedSession {
    pub account_id: String,
    pub device_id: String,
    pub device_state: DeviceState,
    pub app: Option<String>,
    pub signing_key: [u8; 32],
    pub agreement_key: [u8; 32],
}

/// Failure modes when checking a bearer session token against `orbyn-engine`.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum VerifyError {
    #[error("session token is invalid, expired, or revoked")]
    Unauthorized,
    #[error("orbyn-engine session check unavailable: {0}")]
    TransientUnavailable(String),
}

/// Abstracts session verification so production uses HTTP against `orbyn-engine`
/// and tests can inject deterministic or outage-simulating verifiers.
pub trait SessionVerifier: Send + Sync + 'static {
    /// Return only the account id. Implementations without grant support deny by default.
    fn check_compute_web<'a>(
        &'a self,
        _bearer: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<String, VerifyError>> + Send + 'a>> {
        Box::pin(async { Err(VerifyError::Unauthorized) })
    }

    fn check_session<'a>(
        &'a self,
        bearer: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<VerifiedSession, VerifyError>> + Send + 'a>>;
}

#[derive(Serialize)]
struct CheckSessionReq<'a> {
    token: &'a str,
}

#[derive(Deserialize)]
struct CheckSessionResp {
    account_id: String,
    device_id: String,
    device_state: DeviceState,
    #[serde(default)]
    app: Option<String>,
    signing_key: String,
    agreement_key: String,
}

/// Calls `orbyn-engine`'s private `POST /internal/v1/sessions/check` endpoint.
#[derive(Clone)]
pub struct HttpSessionVerifier {
    client: reqwest::Client,
    endpoint: String,
    internal_token: Option<Arc<String>>,
}

impl fmt::Debug for HttpSessionVerifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpSessionVerifier")
            .field("endpoint", &self.endpoint)
            .field(
                "internal_token",
                &self.internal_token.as_ref().map(|_| "(hidden)"),
            )
            .finish()
    }
}

impl HttpSessionVerifier {
    /// Creates an HTTP verifier targeting `engine_internal_url` (e.g. `http://server:8082`).
    pub fn new(engine_internal_url: &str, internal_token: Option<String>) -> Result<Self, String> {
        let client = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(5))
            .connect_timeout(Duration::from_secs(3))
            .build()
            .map_err(|e| format!("failed to build engine HTTP client: {e}"))?;
        let base = engine_internal_url.trim_end_matches('/');
        Ok(Self {
            client,
            endpoint: format!("{base}/internal/v1/sessions/check"),
            internal_token: internal_token.map(Arc::new),
        })
    }

    async fn introspect<T: serde::de::DeserializeOwned>(
        &self,
        endpoint: &str,
        bearer: &str,
    ) -> Result<T, VerifyError> {
        let mut req = self
            .client
            .post(endpoint)
            .json(&CheckSessionReq { token: bearer });
        if let Some(token) = &self.internal_token {
            req = req.header(INTERNAL_TOKEN_HEADER, token.as_str());
        }
        let resp = req
            .send()
            .await
            .map_err(|e| VerifyError::TransientUnavailable(e.to_string()))?;

        let status = resp.status();
        if status == reqwest::StatusCode::UNAUTHORIZED || status == reqwest::StatusCode::FORBIDDEN {
            return Err(VerifyError::Unauthorized);
        }
        if !status.is_success() {
            return Err(VerifyError::TransientUnavailable(format!(
                "engine returned status {status}"
            )));
        }

        resp.json()
            .await
            .map_err(|e| VerifyError::TransientUnavailable(format!("invalid JSON: {e}")))
    }
}

#[derive(Deserialize)]
struct WebCheck {
    account_id: String,
    scope: String,
    expires_in: u64,
}

// An ordinary random Engine bearer has 43 base64url characters and can start with ocw_.
pub(crate) fn is_web_grant(token: &str) -> bool {
    token.len() == 47 && token.starts_with("ocw_")
}

impl SessionVerifier for HttpSessionVerifier {
    fn check_compute_web<'a>(
        &'a self,
        bearer: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<String, VerifyError>> + Send + 'a>> {
        Box::pin(async move {
            if !is_web_grant(bearer) || self.internal_token.as_deref().is_none_or(|s| s.is_empty())
            {
                return Err(VerifyError::Unauthorized);
            }
            let endpoint = format!("{}-compute-web", self.endpoint);
            let grant: WebCheck = self.introspect(&endpoint, bearer).await?;
            if grant.scope != "compute:read"
                || grant.expires_in == 0
                || grant.account_id.trim().is_empty()
            {
                return Err(VerifyError::Unauthorized);
            }
            Ok(grant.account_id)
        })
    }

    fn check_session<'a>(
        &'a self,
        bearer: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<VerifiedSession, VerifyError>> + Send + 'a>> {
        Box::pin(async move {
            if is_web_grant(bearer) {
                return Err(VerifyError::Unauthorized);
            }
            let body: CheckSessionResp = self.introspect(&self.endpoint, bearer).await?;

            let signing_key = decode_key32(&body.signing_key)
                .map_err(|()| VerifyError::TransientUnavailable("invalid signing_key".into()))?;
            let agreement_key = decode_key32(&body.agreement_key)
                .map_err(|()| VerifyError::TransientUnavailable("invalid agreement_key".into()))?;

            Ok(VerifiedSession {
                account_id: body.account_id,
                device_id: body.device_id,
                device_state: body.device_state,
                app: body.app,
                signing_key,
                agreement_key,
            })
        })
    }
}

fn decode_key32(b64: &str) -> Result<[u8; 32], ()> {
    let bytes = URL_SAFE_NO_PAD.decode(b64.trim()).map_err(|_| ())?;
    bytes.try_into().map_err(|_| ())
}

#[derive(Default)]
struct MockState {
    sessions: HashMap<String, VerifiedSession>,
    transient_outage: Option<String>,
}

/// Deterministic in-memory [`SessionVerifier`] for unit and integration tests.
#[derive(Clone, Default)]
pub struct MockSessionVerifier {
    inner: Arc<RwLock<MockState>>,
}

impl MockSessionVerifier {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&self, token: impl Into<String>, session: VerifiedSession) {
        if let Ok(mut guard) = self.inner.write() {
            guard.sessions.insert(token.into(), session);
        }
    }

    pub fn revoke(&self, token: &str) {
        if let Ok(mut guard) = self.inner.write() {
            guard.sessions.remove(token);
        }
    }

    pub fn set_transient_outage(&self, message: Option<String>) {
        if let Ok(mut guard) = self.inner.write() {
            guard.transient_outage = message;
        }
    }
}

impl SessionVerifier for MockSessionVerifier {
    fn check_session<'a>(
        &'a self,
        bearer: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<VerifiedSession, VerifyError>> + Send + 'a>> {
        Box::pin(async move {
            let guard = self
                .inner
                .read()
                .map_err(|_| VerifyError::TransientUnavailable("lock poisoned".into()))?;
            if let Some(reason) = &guard.transient_outage {
                return Err(VerifyError::TransientUnavailable(reason.clone()));
            }
            guard
                .sessions
                .get(bearer)
                .cloned()
                .ok_or(VerifyError::Unauthorized)
        })
    }
}

/// Read access is account-bound and grants no device identity or key material.
/// Only the four dashboard GET handlers use this extractor.
pub(crate) struct DashboardReader {
    pub account_id: String,
    pub delegated: bool,
}

impl FromRequestParts<HubState> for DashboardReader {
    type Rejection = HubError;

    async fn from_request_parts(parts: &mut Parts, state: &HubState) -> Result<Self, HubError> {
        let token = extract_bearer(&parts.headers).ok_or(HubError::Unauthorized)?;
        if is_web_grant(token) {
            if parts.method != axum::http::Method::GET {
                return Err(HubError::Unauthorized);
            }
            let account_id =
                state
                    .verifier
                    .check_compute_web(token)
                    .await
                    .map_err(|err| match err {
                        VerifyError::Unauthorized => HubError::Unauthorized,
                        VerifyError::TransientUnavailable(_) => HubError::EngineUnavailable,
                    })?;
            Ok(Self {
                account_id,
                delegated: true,
            })
        } else {
            let AuthUser(session) = AuthUser::from_request_parts(parts, state).await?;
            Ok(Self {
                account_id: session.account_id,
                delegated: false,
            })
        }
    }
}

/// Axum extractor enforcing a valid `Authorization: Bearer` token for a `Trusted` device.
pub(crate) struct AuthUser(pub(crate) VerifiedSession);

pub(crate) fn extract_bearer(headers: &axum::http::HeaderMap) -> Option<&str> {
    headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|raw| {
            let (scheme, token) = raw.split_once(' ')?;
            if scheme.eq_ignore_ascii_case("bearer") && !token.trim().is_empty() {
                Some(token.trim())
            } else {
                None
            }
        })
}

impl FromRequestParts<HubState> for AuthUser {
    type Rejection = HubError;

    async fn from_request_parts(parts: &mut Parts, state: &HubState) -> Result<Self, HubError> {
        let token = extract_bearer(&parts.headers).ok_or(HubError::Unauthorized)?;
        if is_web_grant(token) {
            return Err(HubError::Unauthorized);
        }
        let session = state
            .verifier
            .check_session(token)
            .await
            .map_err(|err| match err {
                VerifyError::Unauthorized => HubError::Unauthorized,
                VerifyError::TransientUnavailable(_) => HubError::EngineUnavailable,
            })?;
        if session.device_state != DeviceState::Trusted {
            return Err(HubError::DeviceNotTrusted);
        }
        Ok(Self(session))
    }
}

const SCOPED_HTTP_MAX_SKEW_SECS: i64 = 30;
const SCOPED_NONCE_TTL_SECS: i64 = 60;
const SCOPED_NONCE_MAX_ENTRIES: usize = 10_000;

/// Bounded replay-nonce cache for `Authorization: OrbynScoped` CAS requests.
#[derive(Default)]
pub struct ScopedNonceCache {
    seen: HashSet<(String, String)>,
    order: VecDeque<(i64, String, String)>,
}

impl ScopedNonceCache {
    fn check_and_insert(&mut self, device_id: &str, nonce: &str, now_unix: i64) -> bool {
        while let Some((ts, _, _)) = self.order.front() {
            if now_unix.saturating_sub(*ts) > SCOPED_NONCE_TTL_SECS
                || self.order.len() >= SCOPED_NONCE_MAX_ENTRIES
            {
                if let Some((_, old_dev, old_nonce)) = self.order.pop_front() {
                    self.seen.remove(&(old_dev, old_nonce));
                }
            } else {
                break;
            }
        }
        let key = (device_id.to_owned(), nonce.to_owned());
        if !self.seen.insert(key.clone()) {
            return false;
        }
        self.order.push_back((now_unix, key.0, key.1));
        true
    }
}

pub(crate) fn extract_orbyn_scoped(headers: &axum::http::HeaderMap) -> Option<&str> {
    headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|raw| {
            let (scheme, token) = raw.split_once(' ')?;
            if scheme.eq_ignore_ascii_case("OrbynScoped") && !token.trim().is_empty() {
                Some(token.trim())
            } else {
                None
            }
        })
}

/// Axum extractor strictly for `/v1/cas/*` and `/v1/objects/*` routes accepting either a full
/// `Bearer` session (`is_scoped = false`) or an Ed25519-signed `Authorization: OrbynScoped`
/// scoped worker header (`is_scoped = true`).
#[allow(dead_code)]
pub(crate) struct CasAuth {
    pub(crate) account_id: String,
    pub(crate) device_id: String,
    pub(crate) is_scoped: bool,
}

impl FromRequestParts<HubState> for CasAuth {
    type Rejection = HubError;

    async fn from_request_parts(parts: &mut Parts, state: &HubState) -> Result<Self, HubError> {
        if extract_bearer(&parts.headers).is_some() {
            let AuthUser(session) = AuthUser::from_request_parts(parts, state).await?;
            return Ok(Self {
                account_id: session.account_id,
                device_id: session.device_id,
                is_scoped: false,
            });
        }

        let Some(raw_b64) = extract_orbyn_scoped(&parts.headers) else {
            return Err(HubError::Unauthorized);
        };
        let raw_bytes = URL_SAFE_NO_PAD
            .decode(raw_b64)
            .map_err(|_| HubError::Unauthorized)?;
        let auth: ScopedWorkerHttpAuth =
            serde_json::from_slice(&raw_bytes).map_err(|_| HubError::Unauthorized)?;

        let now_unix = Utc::now().timestamp();
        if (now_unix - auth.timestamp_unix).abs() > SCOPED_HTTP_MAX_SKEW_SECS {
            return Err(HubError::Unauthorized);
        }
        if !auth.method.eq_ignore_ascii_case(parts.method.as_str()) {
            return Err(HubError::Unauthorized);
        }
        let req_path = parts
            .uri
            .path_and_query()
            .map(|pq| pq.as_str())
            .unwrap_or_else(|| parts.uri.path());
        if auth.path != req_path {
            return Err(HubError::Unauthorized);
        }
        if auth.nonce.is_empty() || auth.nonce.len() > 128 {
            return Err(HubError::Unauthorized);
        }

        let Some(worker) = crate::db::get_active_scoped_worker(
            &state.pool,
            &auth.worker_device_id,
            &auth.account_id,
        )
        .await?
        else {
            return Err(HubError::Unauthorized);
        };

        let worker_signing_key =
            decode_key32(&worker.worker_signing_key_b64).map_err(|()| HubError::Unauthorized)?;
        verify_scoped_http_auth(&worker_signing_key, &auth).map_err(|_| HubError::Unauthorized)?;

        let nonce_ok = state
            .scoped_nonces
            .lock()
            .map_err(|_| HubError::Internal("scoped nonce cache lock poisoned".into()))?
            .check_and_insert(&auth.worker_device_id, &auth.nonce, now_unix);
        if !nonce_ok {
            return Err(HubError::Unauthorized);
        }

        Ok(Self {
            account_id: auth.account_id,
            device_id: auth.worker_device_id,
            is_scoped: true,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::Router;
    use axum::http::StatusCode;
    use axum::routing::post;
    use compute_crypto::DeviceKeys;
    use tokio::net::TcpListener;

    #[test]
    fn native_session_prefix_collision_does_not_select_web_introspection() {
        assert!(!is_web_grant(&format!("ocw_{}", "a".repeat(39))));
        assert!(is_web_grant(&format!("ocw_{}", "a".repeat(43))));
    }

    #[tokio::test]
    async fn http_verifier_maps_200_401_and_5xx_correctly() {
        let keys = DeviceKeys::generate().expect("keys");
        let pubk = keys.public();
        let expected_signing = URL_SAFE_NO_PAD.encode(pubk.signing);
        let expected_agreement = URL_SAFE_NO_PAD.encode(pubk.agreement);

        let app = Router::new().route(
            "/internal/v1/sessions/check",
            post(
                move |headers: axum::http::HeaderMap,
                      axum::Json(body): axum::Json<serde_json::Value>| {
                    let sig = expected_signing.clone();
                    let agr = expected_agreement.clone();
                    async move {
                        if headers
                            .get(INTERNAL_TOKEN_HEADER)
                            .and_then(|v| v.to_str().ok())
                            != Some("internal-secret")
                        {
                            return (
                                StatusCode::UNAUTHORIZED,
                                axum::Json(serde_json::json!({"code":"unauthorized"})),
                            );
                        }
                        match body["token"].as_str() {
                            Some("good-token") => (
                                StatusCode::OK,
                                axum::Json(serde_json::json!({
                                    "account_id": "acct-1",
                                    "device_id": "dev-1",
                                    "device_state": "trusted",
                                    "app": "compute",
                                    "signing_key": sig,
                                    "agreement_key": agr,
                                })),
                            ),
                            Some("outage-token") => (
                                StatusCode::SERVICE_UNAVAILABLE,
                                axum::Json(serde_json::json!({"code":"unavailable"})),
                            ),
                            _ => (
                                StatusCode::UNAUTHORIZED,
                                axum::Json(serde_json::json!({"code":"unauthorized"})),
                            ),
                        }
                    }
                },
            ),
        );

        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let verifier =
            HttpSessionVerifier::new(&format!("http://{addr}"), Some("internal-secret".into()))
                .expect("verifier");

        let ok = verifier.check_session("good-token").await.expect("good");
        assert_eq!(ok.account_id, "acct-1");
        assert_eq!(ok.device_id, "dev-1");
        assert_eq!(ok.device_state, DeviceState::Trusted);
        assert_eq!(ok.signing_key, pubk.signing);
        assert_eq!(ok.agreement_key, pubk.agreement);

        assert_eq!(
            verifier.check_session("revoked").await,
            Err(VerifyError::Unauthorized)
        );
        assert!(matches!(
            verifier.check_session("outage-token").await,
            Err(VerifyError::TransientUnavailable(_))
        ));
    }
}
