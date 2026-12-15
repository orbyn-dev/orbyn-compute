//! Email can direct a pending device to a trusted approver or show limited account status.
//! Neither operation changes trust or releases keys.
use super::*;

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum MethodChoice {
    Link,
    Code,
}

#[derive(Serialize, Deserialize)]
pub struct LimitedStatus {
    email: String,
    trusted_devices: u32,
}

fn supported(origin: &str) -> bool {
    matches!(
        origin.trim_end_matches('/'),
        "https://api.orbyn.dev" | "https://api-staging.orbyn.dev" | "http://127.0.0.1:8080"
    )
}

async fn pending(dir: &Path, device_id: &str) -> Result<Session, NodeError> {
    let session = Session::load(dir).await?;
    if !supported(&session.identity.engine_url) || session.identity.device_id != device_id {
        return Err(NodeError::NotSignedIn);
    }
    let me = session.current().await?.device;
    if me.id != device_id || me.state != "pending" {
        return Err(NodeError::NotSignedIn);
    }
    unchanged(&session).await?;
    Ok(session)
}

async fn unchanged(session: &Session) -> Result<(), NodeError> {
    let current = Session::load(&session.config_dir).await?.identity;
    let original = &session.identity;
    if current.account_id != original.account_id
        || current.device_id != original.device_id
        || current.engine_url != original.engine_url
        || current.session_token != original.session_token
    {
        return Err(NodeError::NotSignedIn);
    }
    Ok(())
}

pub async fn request(dir: &Path, device_id: &str, method: MethodChoice) -> Result<(), NodeError> {
    let session = pending(dir, device_id).await?;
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
    let session = pending(dir, device_id).await?;
    let body = serde_json::to_vec(&serde_json::json!({"code":code}))?;
    let status = session
        .send(
            Method::POST,
            "/v1/devices/approval-email/verify",
            Some(body),
        )
        .await?;
    unchanged(&session).await?;
    Ok(status)
}

#[cfg(test)]
mod tests {
    use super::*;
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
            serde_json::to_value(response).expect("valid test fixture"),
            serde_json::json!({"email":"test@example.com","trusted_devices":1})
        );
    }
}
