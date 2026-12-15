//! The web grant must never become a trusted device, even on shared GET/POST paths.
use super::*;
use axum::{
    Json, Router,
    body::{Body, to_bytes},
    http::{HeaderMap, Request},
    response::{IntoResponse, Response},
    routing::post,
};
use compute_hub::{HttpSessionVerifier, SessionVerifier, VerifyError};
use serde_json::{Value, json};
use std::sync::atomic::{AtomicBool, Ordering};
use tower::ServiceExt;

fn grant(c: char) -> String {
    format!("ocw_{}", c.to_string().repeat(43))
}

async fn engine() -> (HttpSessionVerifier, Arc<AtomicBool>) {
    let revoked = Arc::new(AtomicBool::new(false));
    let flag = revoked.clone();
    let app = Router::new().route(
        "/internal/v1/sessions/check-compute-web",
        post(move |headers: HeaderMap, Json(body): Json<Value>| {
            let revoked = flag.load(Ordering::SeqCst);
            async move {
                if headers
                    .get("x-orbyn-internal-token")
                    .and_then(|s| s.to_str().ok())
                    != Some("test-internal")
                    || revoked
                {
                    return StatusCode::UNAUTHORIZED.into_response();
                }
                let token = body["token"].as_str().expect("token");
                let mut check = json!({"account_id":"acct","expires_in":60,"scope":"compute:read"});
                if token == grant('B') {
                    check["account_id"] = json!("other");
                } else if token == grant('C') {
                    check["expires_in"] = json!(0);
                } else if token == grant('D') {
                    check["scope"] = json!("another:scope");
                } else if token == grant('E') {
                    return StatusCode::SERVICE_UNAVAILABLE.into_response();
                } else if token != grant('A') {
                    return StatusCode::UNAUTHORIZED.into_response();
                }
                Json(check).into_response()
            }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        axum::serve(listener, app).await.expect("mock engine");
    });
    let verifier =
        HttpSessionVerifier::new(&format!("http://{addr}"), Some("test-internal".into()))
            .expect("verifier");
    (verifier, revoked)
}

#[tokio::test]
async fn grant_requires_live_scope_and_never_returns_device_keys() {
    let (verifier, revoked) = engine().await;
    let token = grant('A');
    assert_eq!(
        verifier.check_compute_web(&token).await.as_deref(),
        Ok("acct")
    );
    assert_eq!(
        verifier.check_session(&token).await,
        Err(VerifyError::Unauthorized)
    );
    for c in ['C', 'D', 'F'] {
        assert_eq!(
            verifier.check_compute_web(&grant(c)).await,
            Err(VerifyError::Unauthorized)
        );
    }
    assert!(matches!(
        verifier.check_compute_web(&grant('E')).await,
        Err(VerifyError::TransientUnavailable(_))
    ));
    revoked.store(true, Ordering::SeqCst);
    assert_eq!(
        verifier.check_compute_web(&token).await,
        Err(VerifyError::Unauthorized)
    );
}

async fn request(app: &Router, method: &str, uri: &str, token: &str) -> Response {
    app.clone()
        .oneshot(
            Request::builder()
                .method(method)
                .uri(uri)
                .header("authorization", format!("Bearer {token}"))
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("response")
}

#[tokio::test]
async fn device_only_routes_deny_grants_even_with_a_permissive_device_verifier() {
    let url = "postgres://localhost/unused".to_owned();
    let cfg = test_config(url.clone(), temp_cas_dir("read-only"));
    let pool = sqlx::postgres::PgPoolOptions::new()
        .connect_lazy(&url)
        .expect("lazy");
    let mock = Arc::new(MockSessionVerifier::new());
    let token = grant('A');
    register_device(&mock, &token, "acct", "must-never-be-used");
    let app = router(HubState::new(cfg, pool, mock));
    for (method, path) in [
        ("POST", "/v1/jobs"),
        ("POST", "/v1/queue/pause"),
        ("POST", "/v1/nodes/id/control"),
        ("POST", "/v1/pairing/codes"),
        ("GET", "/v1/jobs/id/logs"),
        ("GET", "/v1/submitter-claims"),
        ("GET", "/v1/aok-head"),
        ("GET", "/v1/cas/hash"),
        ("GET", "/v1/objects/id"),
        ("GET", "/v1/nodes/id/shell"),
        ("HEAD", "/v1/queue"),
    ] {
        assert_eq!(
            request(&app, method, path, &token).await.status(),
            StatusCode::UNAUTHORIZED,
            "{method} {path}"
        );
    }
    use tokio_tungstenite::tungstenite::{Error, client::IntoClientRequest};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        axum::serve(listener, app).await.expect("hub");
    });
    let mut upgrade = format!("ws://{addr}/v1/nodes/ws")
        .into_client_request()
        .expect("upgrade");
    upgrade.headers_mut().insert(
        "authorization",
        format!("Bearer {token}").parse().expect("bearer"),
    );
    let denied = tokio_tungstenite::connect_async(upgrade)
        .await
        .expect_err("web grant cannot connect a node");
    assert!(
        matches!(denied, Error::Http(response) if response.status() == StatusCode::UNAUTHORIZED)
    );
}

async fn read(app: &Router, path: &str) -> Value {
    let response = request(app, "GET", path, &grant('A')).await;
    assert_eq!(response.status(), StatusCode::OK, "{path}");
    assert_eq!(response.headers()["cache-control"], "private, no-store");
    serde_json::from_slice(&to_bytes(response.into_body(), 65536).await.expect("bytes"))
        .expect("JSON")
}

#[tokio::test]
#[ignore = "needs DATABASE_URL"]
async fn dashboard_grant_scopes_rows_and_exposes_only_progress() {
    let _guard = db_guard().lock().await;
    let (url, pool) = setup_clean_db().await;
    let (verifier, revoked) = engine().await;
    let cfg = test_config(url, temp_cas_dir("dashboard"));
    let app = router(HubState::new(cfg, pool.clone(), Arc::new(verifier)));
    for (account, device) in [("acct", "node-one"), ("other", "node-two")] {
        db::upsert_connected_node(
            &pool,
            account,
            device,
            Some("private name"),
            DeviceRole::Node,
            &ready_caps(),
            ready_budget(true),
        )
        .await
        .expect("node");
    }
    let req = sample_submit_request(
        vec!["node-one".into()],
        60,
        None,
        ShardConstraints::default(),
        RetryPolicy::Idempotent,
    );
    let (job, _) = db::submit_job(&pool, "acct", "client", req)
        .await
        .expect("job");
    let path = format!("/v1/jobs/{}", job.job_id);
    let fleet = read(&app, "/v1/nodes").await;
    let nodes = fleet["nodes"].as_array().expect("nodes");
    assert_eq!(nodes.len(), 1);
    assert_eq!(nodes[0].as_object().expect("node").len(), 2);
    assert_eq!(nodes[0]["role"], "node");
    assert!(nodes[0]["status"].is_string());
    assert_eq!(
        read(&app, "/v1/jobs").await["jobs"][0]["job_id"],
        job.job_id
    );
    assert_eq!(read(&app, "/v1/queue").await["paused"], false);
    let lease = db::grant_lease_for_ready_shard(&pool, &job.job_id, "s1", "node-one", 30)
        .await
        .expect("grant")
        .expect("ready");
    for phase in [ShardState::Staging, ShardState::Running] {
        db::update_shard_progress(&pool, "node-one", &job.job_id, "s1", lease.lease_id, phase)
            .await
            .expect("advance");
    }
    let phases = compute_contracts::WorkerTimings {
        setup_ms: Some(1),
        execution_ms: Some(2),
        ..Default::default()
    };
    db::fail_shard_measured(
        &pool,
        "node-one",
        &job.job_id,
        "s1",
        lease.lease_id,
        compute_contracts::ShardFailureKind::NonZeroExit,
        Some(1),
        Some(phases.clone()),
    )
    .await
    .expect("fail");
    let status = db::get_job_status(&pool, "acct", &job.job_id)
        .await
        .expect("native status");
    let failed = &status.shards[0];
    assert_eq!(failed.timings.as_ref(), Some(&phases));
    assert!(failed.first_failure_ms.is_some() && failed.queue_ms.is_some());
    assert_eq!(failed.producer_device_id.as_deref(), Some("node-one"));
    assert_eq!(
        failed.delivery,
        Some(compute_contracts::ShardDelivery::Executed)
    );
    let detail = read(&app, &path).await;
    assert_eq!(detail["job_id"], job.job_id);
    assert_eq!(detail.as_object().expect("detail").len(), 7);
    assert!(detail.get("wrapped_keys").is_none() && detail.get("sealed_manifest").is_none());
    let shard = &detail["shards"][0];
    assert_eq!(shard["shard_index"], 0);
    assert_eq!(shard.as_object().expect("progress").len(), 7);
    for private in [
        "cached_wrapped_keys",
        "queue_ms",
        "timings",
        "producer_device_id",
        "first_failure_ms",
        "delivery",
    ] {
        assert!(shard.get(private).is_none(), "leaked {private}");
    }
    assert_eq!(
        request(&app, "GET", &path, &grant('B')).await.status(),
        StatusCode::NOT_FOUND
    );
    revoked.store(true, Ordering::SeqCst);
    assert_eq!(
        request(&app, "GET", &path, &grant('A')).await.status(),
        StatusCode::UNAUTHORIZED
    );
}
