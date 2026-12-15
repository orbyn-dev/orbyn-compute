//! Email can direct a pending device to a trusted approver or verify an 8-digit code
//! to approve a legacy pending device directly (`state = 'trusted'`).
use super::*;

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum MethodChoice {
    Link,
    Code,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LimitedStatus {
    pub email: String,
    pub trusted_devices: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state: Option<String>,
}

pub(super) fn supported(origin: &str) -> bool {
    matches!(
        origin.trim_end_matches('/'),
        "https://api.orbyn.dev" | "https://api-staging.orbyn.dev" | "http://127.0.0.1:8080"
    )
}

async fn pending(dir: &Path, device_id: &str, method: &MethodChoice) -> Result<Session, NodeError> {
    let session = Session::load(dir).await?;
    if !supported(&session.identity.engine_url) || session.identity.device_id != device_id {
        return Err(NodeError::NotSignedIn);
    }
    let current = session.current().await?;
    let actions = current.actions();
    if !match method {
        MethodChoice::Code => actions.email_code,
        MethodChoice::Link => actions.email_link,
    } {
        return Err(NodeError::InvalidInput(
            "This Engine does not offer this email action.".into(),
        ));
    }
    let me = current.device;
    if me.id != device_id || me.state != "pending" {
        return Err(NodeError::NotSignedIn);
    }
    unchanged(&session).await?;
    Ok(session)
}

pub async fn request(dir: &Path, device_id: &str, method: MethodChoice) -> Result<(), NodeError> {
    let session = pending(dir, device_id, &method).await?;
    let body = serde_json::to_vec(&serde_json::json!({"method":method}))?;
    session
        .send_empty(Method::POST, "/v1/devices/approval-email", Some(body))
        .await?;
    unchanged(&session).await
}

pub async fn verify(dir: &Path, device_id: &str, code: &str) -> Result<LimitedStatus, NodeError> {
    if code.len() != 8 || !code.bytes().all(|b| b.is_ascii_digit()) {
        return Err(NodeError::InvalidInput("Expected eight digits".into()));
    }
    let _join = JOIN_LOCK.lock().await;
    let session = pending(dir, device_id, &MethodChoice::Code).await?;
    verify_with_session(session, code).await
}

async fn verify_with_session(mut session: Session, code: &str) -> Result<LimitedStatus, NodeError> {
    let body = serde_json::to_vec(&serde_json::json!({ "code": code }))?;
    let response: Result<LimitedStatus, NodeError> = session
        .send(
            Method::POST,
            "/v1/devices/approval-email/verify",
            Some(body),
        )
        .await;
    // A lost response can follow a committed approval. Read back without replaying the code.
    unchanged(&session).await?;
    let current = session.current().await?;
    if current.device.is_pending() {
        let mut status = response?;
        status.state = Some(current.device.state);
        return Ok(status);
    }
    let (list, _) = session.verified_devices().await?;
    ensure_this_device_trusted(&list, &session.identity.device_id)?;
    let mut status = response.unwrap_or_else(|_| LimitedStatus {
        email: session.identity.email.clone(),
        trusted_devices: list.devices.iter().filter(|d| d.is_trusted()).count() as u32,
        state: None,
    });
    status.state = Some(current.device.state);
    unchanged(&session).await?;
    if current.approval.is_none() {
        clear_joined(&session.config_dir).await?;
    }
    Ok(status)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    };

    use axum::extract::State;
    use axum::http::StatusCode;
    use axum::response::IntoResponse;
    use axum::routing::{get, post};
    use axum::{Json, Router};
    use base64::Engine as _;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
    use tokio::net::TcpListener;

    const ACCT_ID: &str = "11111111-1111-4111-8111-111111111111";
    const DEV_ID: &str = "dddddddd-dddd-4ddd-8ddd-dddddddddddd";

    #[derive(Clone)]
    struct MockVerifyState {
        trusted: Arc<AtomicBool>,
        forbid_devices_list: bool,
        include_state: bool,
        lose_response: bool,
        email: String,
        trusted_devices: u32,
        dev_public: compute_crypto::DevicePublic,
        mutate_identity_dir: Option<PathBuf>,
        mutate_identity_on_devices_dir: Option<PathBuf>,
    }

    fn write_identity(dir: &Path, account_id: &str, device_id: &str, keys: &DeviceKeys, url: &str) {
        std::fs::create_dir_all(dir).expect("mkdir");
        let id = StoredDeviceIdentity {
            account_id: account_id.into(),
            device_id: device_id.into(),
            device_name: "test-dev".into(),
            email: "u@example.com".into(),
            engine_url: url.into(),
            hub_url: "https://compute.orbyn.dev".into(),
            session_token: "tok".into(),
            device_keys_b64: B64.encode(keys.to_bytes().as_slice()),
        };
        FileKeyStore::new(dir.join("identity.json"))
            .save(&id)
            .expect("save identity");
    }

    fn engine_device(id: &str, p: compute_crypto::DevicePublic, state: &str) -> EngineDevice {
        EngineDevice {
            id: id.into(),
            name: "test-dev".into(),
            platform: "linux".into(),
            app: Some("compute".into()),
            state: state.into(),
            signing_key: B64.encode(p.signing),
            agreement_key: B64.encode(p.agreement),
            created_at: "2026-12-07T00:00:00Z".into(),
            approved_by: None,
            approval_signature: None,
            approval_id: None,
            approval_created_at: None,
            approval_endorsement_hash: None,
            current: true,
        }
    }

    async fn spawn_verify_engine(state: MockVerifyState) -> String {
        let app = Router::new()
            .route(
                "/v1/devices/current",
                get(|State(st): State<MockVerifyState>| async move {
                    let s = if st.trusted.load(Ordering::SeqCst) {
                        "trusted"
                    } else {
                        "pending"
                    };
                    Json(CurrentDevice {
                        capabilities: None,
                        device: engine_device(DEV_ID, st.dev_public, s),
                        approval: None,
                    })
                }),
            )
            .route(
                "/v1/devices",
                get(|State(st): State<MockVerifyState>| async move {
                    if let Some(ref dir) = st.mutate_identity_on_devices_dir {
                        let swapped_keys = DeviceKeys::generate().expect("swapped keys");
                        write_identity(
                            dir,
                            "22222222-2222-4222-8222-222222222222",
                            DEV_ID,
                            &swapped_keys,
                            "http://127.0.0.1:8080",
                        );
                    }
                    if st.forbid_devices_list || !st.trusted.load(Ordering::SeqCst) {
                        return (
                            StatusCode::FORBIDDEN,
                            Json(serde_json::json!({"error": "forbidden", "message": "pending"})),
                        )
                            .into_response();
                    }
                    Json(EngineDeviceList {
                        devices: vec![engine_device(DEV_ID, st.dev_public, "trusted")],
                        removals: Vec::new(),
                    })
                    .into_response()
                }),
            )
            .route(
                "/v1/devices/approval-email/verify",
                post(
                    |State(st): State<MockVerifyState>, Json(body): Json<serde_json::Value>| async move {
                        assert_eq!(body["code"], "12345678");
                        st.trusted.store(st.include_state, Ordering::SeqCst);
                        if let Some(ref dir) = st.mutate_identity_dir {
                            let swapped_keys = DeviceKeys::generate().expect("swapped keys");
                            write_identity(
                                dir,
                                "22222222-2222-4222-8222-222222222222",
                                DEV_ID,
                                &swapped_keys,
                                "http://127.0.0.1:8080",
                            );
                        }
                        let mut resp = serde_json::json!({
                            "email": st.email,
                            "trusted_devices": st.trusted_devices,
                        });
                        if st.include_state {
                            resp["state"] = serde_json::json!("trusted");
                        }
                        if st.lose_response {
                            return StatusCode::BAD_GATEWAY.into_response();
                        }
                        Json(resp).into_response()
                    },
                ),
            )
            .with_state(state);

        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        format!("http://{addr}")
    }

    #[test]
    fn only_official_engines_and_the_local_fixture_are_allowed() {
        assert!(supported("https://api.orbyn.dev"));
        assert!(supported("https://api-staging.orbyn.dev/"));
        assert!(supported("http://127.0.0.1:8080"));
        for origin in [
            "https://api.orbyn.dev.example.com",
            "http://api.orbyn.dev",
            "https://example.com",
            "https://api.orbyn.dev/path",
        ] {
            assert!(!supported(origin));
        }
    }

    #[tokio::test]
    async fn six_digit_approval_codes_cannot_verify_email() {
        for wrong in ["123456", "1234567a", " 1234567", "123456789"] {
            assert!(matches!(
                verify(Path::new("."), "device", wrong).await,
                Err(NodeError::InvalidInput(_))
            ));
        }
    }

    #[test]
    fn only_limited_fields_are_returned() {
        for (choice, name) in [(MethodChoice::Link, "link"), (MethodChoice::Code, "code")] {
            assert_eq!(
                serde_json::to_value(choice).expect("valid test fixture"),
                name
            );
        }
        let response: LimitedStatus = serde_json::from_value(
            serde_json::json!({"email":"test@example.com","trusted_devices":1,"other":"discard"}),
        )
        .expect("valid test fixture");
        assert_eq!(
            serde_json::to_value(&response).expect("valid test fixture"),
            serde_json::json!({"email":"test@example.com","trusted_devices":1})
        );
        assert_eq!(response.state, None);

        let with_state: LimitedStatus = serde_json::from_value(
            serde_json::json!({"email":"test@example.com","trusted_devices":2,"state":"trusted"}),
        )
        .expect("valid test fixture with state");
        assert_eq!(with_state.state.as_deref(), Some("trusted"));
        assert_eq!(
            serde_json::to_value(&with_state).expect("valid test fixture"),
            serde_json::json!({"email":"test@example.com","trusted_devices":2,"state":"trusted"})
        );
    }

    #[tokio::test]
    async fn verify_strictly_rejects_unlisted_engine_origins() {
        let dir = std::env::temp_dir().join(format!("orbyn-email-origin-{}", uuid::Uuid::new_v4()));
        let keys = DeviceKeys::generate().expect("keys");
        write_identity(&dir, ACCT_ID, DEV_ID, &keys, "http://127.0.0.1:9999");

        let err = verify(&dir, DEV_ID, "12345678")
            .await
            .expect_err("unlisted loopback port must be rejected");
        assert!(matches!(err, NodeError::NotSignedIn));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn verify_approves_device_clears_join_saves_trust_and_reports_trusted() {
        let dir = std::env::temp_dir().join(format!("orbyn-email-verify-{}", uuid::Uuid::new_v4()));
        let keys = DeviceKeys::generate().expect("keys");
        let state = MockVerifyState {
            trusted: Arc::new(AtomicBool::new(false)),
            forbid_devices_list: false,
            include_state: true,
            lose_response: false,
            email: "u@example.com".into(),
            trusted_devices: 2,
            dev_public: keys.public(),
            mutate_identity_dir: None,
            mutate_identity_on_devices_dir: None,
        };
        let url = spawn_verify_engine(state).await;
        write_identity(&dir, ACCT_ID, DEV_ID, &keys, &url);
        write_restricted_json_file(
            &dir.join(JOIN_FILE),
            br#"{"stale":true}"#,
            "write stale approval-join.json",
        )
        .expect("write join");
        assert!(dir.join(JOIN_FILE).exists());
        assert!(!dir.join("device-trust.json").exists());

        let session = Session::load(&dir).await.expect("load session");
        assert_eq!(
            session.current().await.expect("current").device.state,
            "pending"
        );

        let result = verify_with_session(session, "12345678")
            .await
            .expect("verify_with_session succeeds");
        assert_eq!(
            result,
            LimitedStatus {
                email: "u@example.com".into(),
                trusted_devices: 2,
                state: Some("trusted".into()),
            }
        );
        assert!(
            !dir.join(JOIN_FILE).exists(),
            "stale approval-join.json must be cleared"
        );
        assert!(
            dir.join("device-trust.json").exists(),
            "device-trust.json must be saved"
        );

        let approval_status = device_approval_status(&dir)
            .await
            .expect("device_approval_status");
        assert_eq!(approval_status.phase, DevicePhase::Trusted);
        assert_eq!(approval_status.state, "trusted");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn legacy_status_only_response_keeps_pending_join() {
        let dir = std::env::temp_dir().join(format!("orbyn-email-legacy-{}", uuid::Uuid::new_v4()));
        let keys = DeviceKeys::generate().expect("keys");
        let state = MockVerifyState {
            trusted: Arc::new(AtomicBool::new(false)),
            forbid_devices_list: true,
            include_state: false,
            lose_response: false,
            email: "legacy@example.com".into(),
            trusted_devices: 1,
            dev_public: keys.public(),
            mutate_identity_dir: None,
            mutate_identity_on_devices_dir: None,
        };
        let url = spawn_verify_engine(state).await;
        write_identity(&dir, ACCT_ID, DEV_ID, &keys, &url);

        write_restricted_json_file(&dir.join(JOIN_FILE), b"{}", "write join").expect("join");
        let session = Session::load(&dir).await.expect("load session");
        let result = verify_with_session(session, "12345678")
            .await
            .expect("missing state remains compatible");
        assert_eq!(
            result,
            LimitedStatus {
                email: "legacy@example.com".into(),
                trusted_devices: 1,
                state: Some("pending".into()),
            }
        );

        assert!(dir.join(JOIN_FILE).exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn lost_verify_response_reconciles_and_list_denial_preserves_join() {
        for denied in [false, true] {
            let dir =
                std::env::temp_dir().join(format!("orbyn-lost-email-{}", uuid::Uuid::new_v4()));
            let keys = DeviceKeys::generate().expect("keys");
            let url = spawn_verify_engine(MockVerifyState {
                trusted: Arc::new(AtomicBool::new(false)),
                forbid_devices_list: denied,
                include_state: true,
                lose_response: true,
                email: "u@example.com".into(),
                trusted_devices: 1,
                dev_public: keys.public(),
                mutate_identity_dir: None,
                mutate_identity_on_devices_dir: None,
            })
            .await;
            write_identity(&dir, ACCT_ID, DEV_ID, &keys, &url);
            write_restricted_json_file(&dir.join(JOIN_FILE), b"{}", "write join").expect("join");
            let result =
                verify_with_session(Session::load(&dir).await.expect("session"), "12345678").await;
            if denied {
                assert!(matches!(result, Err(NodeError::Server { status: 403, .. })));
                assert!(!dir.join("device-trust.json").exists());
            } else {
                assert_eq!(result.expect("confirmed").state.as_deref(), Some("trusted"));
            }
            assert_eq!(dir.join(JOIN_FILE).exists(), denied);
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    #[tokio::test]
    async fn verify_rejects_identity_change_mid_flight() {
        let dir = std::env::temp_dir().join(format!("orbyn-email-swap-{}", uuid::Uuid::new_v4()));
        let keys = DeviceKeys::generate().expect("keys");
        let state = MockVerifyState {
            trusted: Arc::new(AtomicBool::new(false)),
            forbid_devices_list: false,
            include_state: true,
            lose_response: false,
            email: "u@example.com".into(),
            trusted_devices: 2,
            dev_public: keys.public(),
            mutate_identity_dir: Some(dir.clone()),
            mutate_identity_on_devices_dir: None,
        };
        let url = spawn_verify_engine(state).await;
        write_identity(&dir, ACCT_ID, DEV_ID, &keys, &url);

        let session = Session::load(&dir).await.expect("load session");
        let err = verify_with_session(session, "12345678")
            .await
            .expect_err("account change mid-flight must fail");
        assert!(matches!(err, NodeError::NotSignedIn));
        assert!(!dir.join("device-trust.json").exists());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn verify_rejects_identity_change_during_devices_refresh_without_writing_trust() {
        let dir =
            std::env::temp_dir().join(format!("orbyn-email-devices-swap-{}", uuid::Uuid::new_v4()));
        let keys = DeviceKeys::generate().expect("keys");
        let state = MockVerifyState {
            trusted: Arc::new(AtomicBool::new(false)),
            forbid_devices_list: false,
            include_state: true,
            lose_response: false,
            email: "u@example.com".into(),
            trusted_devices: 2,
            dev_public: keys.public(),
            mutate_identity_dir: None,
            mutate_identity_on_devices_dir: Some(dir.clone()),
        };
        let url = spawn_verify_engine(state).await;
        write_identity(&dir, ACCT_ID, DEV_ID, &keys, &url);
        write_restricted_json_file(
            &dir.join(JOIN_FILE),
            br#"{"stale":true}"#,
            "write stale approval-join.json",
        )
        .expect("write join");

        let session = Session::load(&dir).await.expect("load session");
        let err = verify_with_session(session, "12345678")
            .await
            .expect_err("identity swap during GET /v1/devices must fail before saving trust");
        assert!(matches!(err, NodeError::NotSignedIn));
        assert!(
            !dir.join("device-trust.json").exists(),
            "device-trust.json must not be written for a stale session"
        );
        assert!(
            dir.join(JOIN_FILE).exists(),
            "approval-join.json must not be cleared after identity changed"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }
}
