//! Session verification against `orbyn-engine` (`POST /internal/v1/sessions/check`)
//! and mock verifiers for integration tests.

use std::collections::HashMap;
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
}

impl SessionVerifier for HttpSessionVerifier {
    fn check_session<'a>(
        &'a self,
        bearer: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<VerifiedSession, VerifyError>> + Send + 'a>> {
        Box::pin(async move {
            let mut req = self
                .client
                .post(&self.endpoint)
                .json(&CheckSessionReq { token: bearer });
            if let Some(token) = &self.internal_token {
                req = req.header(INTERNAL_TOKEN_HEADER, token.as_str());
            }
            let resp = req
                .send()
                .await
                .map_err(|e| VerifyError::TransientUnavailable(e.to_string()))?;

            let status = resp.status();
            if status == reqwest::StatusCode::UNAUTHORIZED
                || status == reqwest::StatusCode::FORBIDDEN
            {
                return Err(VerifyError::Unauthorized);
            }
            if !status.is_success() {
                return Err(VerifyError::TransientUnavailable(format!(
                    "engine returned status {status}"
                )));
            }

            let body: CheckSessionResp = resp
                .json()
                .await
                .map_err(|e| VerifyError::TransientUnavailable(format!("invalid JSON: {e}")))?;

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

#[cfg(test)]
mod tests {
    use super::*;
    use axum::Router;
    use axum::http::StatusCode;
    use axum::routing::post;
    use compute_crypto::DeviceKeys;
    use tokio::net::TcpListener;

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
