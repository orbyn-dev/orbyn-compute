//! Axum HTTP router and handlers for Compute Hub.

use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::time::{Duration, Instant};

use axum::body::Bytes;
use axum::extract::rejection::JsonRejection;
use axum::extract::{ConnectInfo, DefaultBodyLimit, FromRequest, Path, Query, Request, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{any, delete, get, post, put};
use axum::{Json, Router};
use chrono::Utc;
use compute_contracts::{
    ApiError, CasMissingRequest, CasMissingResponse, ComputeAokHead, CreatePairingCodeRequest,
    CreatePairingCodeResponse, DeviceRole, JobStatusResponse, LogsPageResponse,
    MANIFEST_VERSION_V3, NodeControlAction, NodeListResponse, NodeServerMessage, NodeStatus,
    ObjectMissingRequest, ObjectMissingResponse, QueueStatusResponse, RedeemPairingCodeRequest,
    RedeemPairingCodeResponse, RegisterScopedWorkerRequest, RemoteBudgetUpdateRequest,
    RemoteNodeControlRequest, ScopedWorkerView, SignedSubmitterClaim, SubmitJobRequest,
    SubmitterClaimsResponse, UpdateAokHeadRequest, UpdateJobPriorityRequest, WakeNodeResponse,
};
use compute_core::policy::normalize_mac_address;
use compute_crypto::{
    DevicePublic, MAX_CHUNK_BYTES, verify_scoped_worker_cert, verify_submitter_claim,
};
use serde::Deserialize;
use tower_http::cors::CorsLayer;
use tower_http::services::{ServeDir, ServeFile};
use tower_http::trace::TraceLayer;

use crate::HubState;
use crate::auth::{AuthUser, CasAuth, DashboardReader};
use crate::cas::MAX_OBJECT_BODY_BYTES;
use crate::db;
use crate::error::{HubError, api_error};
use crate::ws;

const JSON_BODY_LIMIT: usize = 256 * 1024; // 256 KiB
const PAIRING_REDEEM_WINDOW: Duration = Duration::from_secs(60);
const PAIRING_REDEEM_MAX_ATTEMPTS: usize = 10;
const PAIRING_RATE_LIMIT_MAX_KEYS: usize = 4096;
const WAKE_COOLDOWN: Duration = Duration::from_secs(5);
const WAKE_COOLDOWN_MAX_KEYS: usize = 4096;
const WEB_CSP: &str = "default-src 'self'; script-src 'self'; font-src 'self' data:; img-src 'self' data:; style-src 'self' 'unsafe-inline'; connect-src 'self' https: http://127.0.0.1:* http://localhost:*; object-src 'none'; form-action 'self'; frame-src 'none'; base-uri 'none'; frame-ancestors 'none'";

fn validated_web_dist_dir(path: Option<&std::path::Path>) -> Option<PathBuf> {
    let dir = path?;
    let Ok(dir_meta) = std::fs::symlink_metadata(dir) else {
        tracing::warn!(dir = %dir.display(), "COMPUTE_WEB_DIST_DIR does not exist; static web UI disabled");
        return None;
    };
    if dir_meta.file_type().is_symlink() || !dir_meta.is_dir() {
        tracing::warn!(dir = %dir.display(), "COMPUTE_WEB_DIST_DIR must be a non-symlink directory; static web UI disabled");
        return None;
    }
    let Ok(canonical_dir) = std::fs::canonicalize(dir) else {
        tracing::warn!(dir = %dir.display(), "COMPUTE_WEB_DIST_DIR failed canonicalization; static web UI disabled");
        return None;
    };
    let index_path = canonical_dir.join("index.html");
    let Ok(idx_meta) = std::fs::symlink_metadata(&index_path) else {
        tracing::warn!(index = %index_path.display(), "COMPUTE_WEB_DIST_DIR missing index.html; static web UI disabled");
        return None;
    };
    if idx_meta.file_type().is_symlink() || !idx_meta.is_file() {
        tracing::warn!(index = %index_path.display(), "COMPUTE_WEB_DIST_DIR/index.html must be a regular non-symlink file; static web UI disabled");
        return None;
    }
    let Ok(canonical_index) = std::fs::canonicalize(&index_path) else {
        tracing::warn!(index = %index_path.display(), "COMPUTE_WEB_DIST_DIR/index.html failed canonicalization; static web UI disabled");
        return None;
    };
    if !canonical_index.starts_with(&canonical_dir) {
        tracing::warn!(index = %index_path.display(), "COMPUTE_WEB_DIST_DIR/index.html escapes dist dir; static web UI disabled");
        return None;
    }
    Some(canonical_dir)
}

fn decode_pct_segment(seg: &str) -> Option<String> {
    let bytes = seg.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return None;
            }
            let hi = (bytes[i + 1] as char).to_digit(16)?;
            let lo = (bytes[i + 2] as char).to_digit(16)?;
            out.push(((hi << 4) | lo) as u8);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

fn web_dist_path_is_safe(canonical_dist: &std::path::Path, req_path: &str) -> bool {
    let mut cur = canonical_dist.to_path_buf();
    let mut missing_target = false;

    for raw_seg in req_path.trim_start_matches('/').split('/') {
        if raw_seg.is_empty() || raw_seg == "." {
            continue;
        }
        let Some(seg) = decode_pct_segment(raw_seg) else {
            return false;
        };
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." || seg.contains('/') || seg.contains('\\') || seg.contains('\0') {
            return false;
        }
        cur.push(&seg);
        match std::fs::symlink_metadata(&cur) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return false;
                }
                let Ok(canon) = std::fs::canonicalize(&cur) else {
                    return false;
                };
                if !canon.starts_with(canonical_dist) {
                    return false;
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                missing_target = true;
                break;
            }
            Err(_) => return false,
        }
    }

    if missing_target || req_path == "/" {
        let index = canonical_dist.join("index.html");
        let Ok(meta) = std::fs::symlink_metadata(&index) else {
            return false;
        };
        if meta.file_type().is_symlink() || !meta.is_file() {
            return false;
        }
    }
    true
}

async fn guard_web_dist_symlinks(
    State(canonical_dist): State<PathBuf>,
    request: Request,
    next: Next,
) -> Response {
    if !web_dist_path_is_safe(&canonical_dist, request.uri().path()) {
        return StatusCode::NOT_FOUND.into_response();
    }
    next.run(request).await
}

async fn apply_web_security_headers(request: Request, next: Next) -> Response {
    let mut response = next.run(request).await;
    let headers = response.headers_mut();
    headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(WEB_CSP),
    );
    response
}

/// Per-`(account_id, device_id)` cooldown limiter preventing Wake-on-LAN UDP broadcast storms.
#[derive(Debug, Default)]
pub struct WakeCooldownLimiter {
    last_woken: HashMap<(String, String), Instant>,
}

impl WakeCooldownLimiter {
    /// Checks and records a wake request for `(account_id, device_id)`. Returns `Ok(())` if
    /// allowed, or `Err(retry_after_secs)` while inside the [`WAKE_COOLDOWN`] window.
    pub fn check_and_record(
        &mut self,
        account_id: &str,
        device_id: &str,
        now: Instant,
    ) -> Result<(), u64> {
        if let Some(cutoff) = now.checked_sub(WAKE_COOLDOWN) {
            self.last_woken.retain(|_, ts| *ts > cutoff);
        }

        let key = (account_id.to_owned(), device_id.to_owned());
        if let Some(&prev) = self.last_woken.get(&key) {
            let elapsed = now.saturating_duration_since(prev);
            if elapsed < WAKE_COOLDOWN {
                let remaining = WAKE_COOLDOWN.saturating_sub(elapsed);
                let retry_after =
                    (remaining.as_secs() + u64::from(remaining.subsec_nanos() > 0)).max(1);
                return Err(retry_after);
            }
        }

        if !self.last_woken.contains_key(&key) && self.last_woken.len() >= WAKE_COOLDOWN_MAX_KEYS {
            return Err(WAKE_COOLDOWN.as_secs().max(1));
        }

        self.last_woken.insert(key, now);
        Ok(())
    }
}

/// Per-client-IP sliding-window rate limiter protecting `POST /v1/pairing/redeem`.
#[derive(Debug, Default)]
pub struct PairingRateLimiter {
    attempts: HashMap<String, VecDeque<Instant>>,
}

impl PairingRateLimiter {
    /// Checks and records one attempt for `client_ip`. Returns `Ok(())` if allowed,
    /// or `Err(retry_after_secs)` if the IP exceeded [`PAIRING_REDEEM_MAX_ATTEMPTS`].
    pub fn check_and_record(&mut self, client_ip: &str, now: Instant) -> Result<(), u64> {
        // Evict stale entries before checking capacity.
        let cutoff = now.checked_sub(PAIRING_REDEEM_WINDOW).unwrap_or(now);
        self.attempts.retain(|_, queue| {
            while let Some(&front) = queue.front() {
                if front < cutoff {
                    queue.pop_front();
                } else {
                    break;
                }
            }
            !queue.is_empty()
        });

        if !self.attempts.contains_key(client_ip)
            && self.attempts.len() >= PAIRING_RATE_LIMIT_MAX_KEYS
        {
            return Err(PAIRING_REDEEM_WINDOW.as_secs().max(1));
        }

        let queue = self.attempts.entry(client_ip.to_owned()).or_default();
        if queue.len() >= PAIRING_REDEEM_MAX_ATTEMPTS {
            let retry_after = queue
                .front()
                .map(|oldest| {
                    let elapsed = now.saturating_duration_since(*oldest);
                    PAIRING_REDEEM_WINDOW
                        .saturating_sub(elapsed)
                        .as_secs()
                        .max(1)
                })
                .unwrap_or(1);
            return Err(retry_after);
        }

        queue.push_back(now);
        Ok(())
    }
}

/// Builds the complete HTTP + WebSocket Axum router for Compute Hub.
pub fn router(state: HubState) -> Router {
    let origins: Vec<HeaderValue> = state
        .config
        .allowed_origins
        .iter()
        .filter_map(|o| o.parse().ok())
        .collect();
    let allowed_headers = vec![header::CONTENT_TYPE, header::AUTHORIZATION];
    let cors = CorsLayer::new()
        .allow_origin(origins)
        .allow_methods([
            Method::GET,
            Method::POST,
            Method::PUT,
            Method::DELETE,
            Method::OPTIONS,
        ])
        .allow_headers(allowed_headers);

    let json_routes = Router::new()
        .route("/v1/jobs", get(list_jobs).post(submit_job))
        .route("/v1/jobs/{id}", get(get_job))
        .route("/v1/jobs/{id}/cancel", post(cancel_job))
        .route("/v1/jobs/{id}/priority", post(set_job_priority))
        .route("/v1/jobs/{id}/logs", get(get_job_logs))
        .route("/v1/queue", get(get_queue_status))
        .route("/v1/queue/pause", post(pause_queue))
        .route("/v1/queue/resume", post(resume_queue))
        .route("/v1/nodes", get(list_nodes))
        .route("/v1/nodes/{id}/control", post(control_node))
        .route("/v1/nodes/{id}/budget", put(update_node_budget))
        .route("/v1/nodes/{id}/wake", post(wake_node))
        .route("/v1/pairing/codes", post(create_pairing_code))
        .route("/v1/pairing/redeem", post(redeem_pairing_code))
        .route(
            "/v1/workers/scoped",
            get(list_scoped_workers).post(register_scoped_worker),
        )
        .route(
            "/v1/workers/scoped/{worker_device_id}",
            delete(revoke_scoped_worker),
        )
        .route("/v1/cas/missing", post(cas_missing))
        .route("/v1/objects/missing", post(objects_missing))
        .route(
            "/v1/submitter-claim",
            get(get_submitter_claim)
                .put(put_submitter_claim)
                .delete(delete_submitter_claim),
        )
        .route("/v1/submitter-claims", get(list_submitter_claims))
        .route("/v1/aok-head", get(get_aok_head).put(put_aok_head))
        .layer(DefaultBodyLimit::max(JSON_BODY_LIMIT));

    let cas_routes = Router::new()
        .route("/v1/cas/{hash}", put(put_cas_chunk).get(get_cas_chunk))
        .layer(DefaultBodyLimit::max(MAX_CHUNK_BYTES));

    let object_routes = Router::new()
        .route(
            "/v1/objects/{object_id}",
            put(put_account_object).get(get_account_object),
        )
        .layer(DefaultBodyLimit::max(MAX_OBJECT_BODY_BYTES));

    let api_router = Router::new()
        .route("/health", get(health))
        .route("/ready", get(ready))
        .route("/v1/nodes/ws", get(ws::ws_upgrade))
        .route("/v1/nodes/{id}/shell", get(ws::shell_ws_upgrade))
        .merge(json_routes)
        .merge(cas_routes)
        .merge(object_routes)
        .route("/v1", any(not_found))
        .route("/v1/", any(not_found))
        .route("/v1/{*rest}", any(not_found));

    let app = if let Some(dist_dir) = validated_web_dist_dir(state.config.web_dist_dir.as_deref()) {
        let spa_service =
            ServeDir::new(&dist_dir).fallback(ServeFile::new(dist_dir.join("index.html")));
        let web_router = Router::new()
            .fallback_service(spa_service)
            .layer(middleware::from_fn_with_state(
                dist_dir,
                guard_web_dist_symlinks,
            ))
            .layer(middleware::from_fn(apply_web_security_headers));
        api_router.fallback_service(web_router)
    } else {
        api_router.fallback(not_found)
    };

    app.layer(cors)
        .layer(TraceLayer::new_for_http())
        .with_state(state)
}

/// JSON body extractor mapping `PayloadTooLarge` to `256 KiB` error message.
struct JsonBody<T>(T);

impl<S: Send + Sync, T: serde::de::DeserializeOwned> FromRequest<S> for JsonBody<T> {
    type Rejection = HubError;

    async fn from_request(req: Request, state: &S) -> Result<Self, Self::Rejection> {
        match Json::<T>::from_request(req, state).await {
            Ok(Json(val)) => Ok(Self(val)),
            Err(rejection) if rejection.status() == StatusCode::PAYLOAD_TOO_LARGE => Err(
                HubError::PayloadTooLarge("The request body is larger than 256 KiB."),
            ),
            Err(JsonRejection::BytesRejection(r))
                if r.status() == StatusCode::PAYLOAD_TOO_LARGE =>
            {
                Err(HubError::PayloadTooLarge(
                    "The request body is larger than 256 KiB.",
                ))
            }
            Err(_) => Err(HubError::BadRequest("Invalid JSON request body.".into())),
        }
    }
}

async fn health(State(state): State<HubState>) -> Json<serde_json::Value> {
    let db_ok = sqlx::query_scalar::<_, i32>("SELECT 1")
        .fetch_one(&state.pool)
        .await
        .is_ok();
    let db_state = if db_ok { "ok" } else { "unavailable" };
    Json(serde_json::json!({
        "status": db_state,
        "version": env!("CARGO_PKG_VERSION"),
        "database": db_state,
    }))
}

async fn ready(State(state): State<HubState>) -> Response {
    let db_ok = sqlx::query_scalar::<_, i32>("SELECT 1")
        .fetch_one(&state.pool)
        .await
        .is_ok();
    if db_ok {
        StatusCode::OK.into_response()
    } else {
        api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            ApiError::new("database_unavailable", "The database is not reachable."),
        )
    }
}

async fn not_found() -> Response {
    api_error(
        StatusCode::NOT_FOUND,
        ApiError::new("not_found", "There is nothing at this address."),
    )
}

async fn submit_job(
    State(state): State<HubState>,
    AuthUser(session): AuthUser,
    JsonBody(req): JsonBody<SubmitJobRequest>,
) -> Result<(StatusCode, Json<compute_contracts::SubmitJobResponse>), HubError> {
    let mut touch_hashes = Vec::new();
    if let Some(m) = &req.job.manifest_digest {
        touch_hashes.push(m.blake3_hex.clone());
    }
    if let Some(mref) = &req.manifest
        && !touch_hashes.contains(&mref.root_tree.blake3_hex)
    {
        touch_hashes.push(mref.root_tree.blake3_hex.clone());
    }
    for shard in &req.job.shards {
        touch_hashes.extend(shard.constraints.cache_affinity_digests.iter().cloned());
    }

    let is_v3 = req.job.effective_manifest_version() == MANIFEST_VERSION_V3
        || req
            .manifest
            .as_ref()
            .is_some_and(|m| m.version == MANIFEST_VERSION_V3);

    let (resp, is_new) = db::submit_job_with_limit(
        &state.pool,
        &session.account_id,
        &session.device_id,
        req,
        state.config.max_queued_jobs,
    )
    .await?;

    if is_new {
        if is_v3 {
            let _ = state
                .cas
                .touch_objects(&state.pool, &session.account_id, &touch_hashes)
                .await;
        } else {
            let _ = state
                .cas
                .touch_chunks(
                    &state.pool,
                    &session.account_id,
                    Some(&resp.job_id),
                    &touch_hashes,
                )
                .await;
        }
        state.notify_scheduler();
        Ok((StatusCode::CREATED, Json(resp)))
    } else {
        Ok((StatusCode::OK, Json(resp)))
    }
}

#[derive(Deserialize)]
struct ListJobsQuery {
    limit: Option<usize>,
}

fn dashboard_json(value: impl serde::Serialize) -> Response {
    ([(header::CACHE_CONTROL, "private, no-store")], Json(value)).into_response()
}

async fn list_jobs(
    State(state): State<HubState>,
    reader: DashboardReader,
    Query(query): Query<ListJobsQuery>,
) -> Result<Response, HubError> {
    let list = db::list_jobs(&state.pool, &reader.account_id, query.limit).await?;
    Ok(dashboard_json(list))
}

async fn get_job(
    State(state): State<HubState>,
    reader: DashboardReader,
    Path(job_id): Path<String>,
) -> Result<Response, HubError> {
    let job = db::get_job_status(&state.pool, &reader.account_id, &job_id).await?;
    if !reader.delegated {
        return Ok(dashboard_json(job));
    }
    // Allowlist progress fields. Native job details contain encrypted material and key envelopes.
    let shards: Vec<_> = job
        .shards
        .iter()
        .map(|shard| {
            serde_json::json!({
                "shard_index": shard.shard_index,
                "state": shard.state,
                "attempt": shard.attempt,
                "max_attempts": shard.max_attempts,
                "duration_ms": shard.duration_ms,
                "exit_code": shard.exit_code,
                "cache_hit": shard.cache_hit,
            })
        })
        .collect();
    Ok(dashboard_json(serde_json::json!({
        "job_id": job.job_id,
        "state": job.state,
        "kind": job.kind,
        "priority": job.priority,
        "created_at": job.created_at,
        "completed_at": job.completed_at,
        "shards": shards,
    })))
}

async fn cancel_job(
    State(state): State<HubState>,
    AuthUser(session): AuthUser,
    Path(job_id): Path<String>,
) -> Result<Json<JobStatusResponse>, HubError> {
    let (status, targets) = db::cancel_job(&state.pool, &session.account_id, &job_id).await?;
    state.live_nodes.send_cancellations(&targets);
    state.notify_scheduler();
    Ok(Json(status))
}

async fn set_job_priority(
    State(state): State<HubState>,
    AuthUser(session): AuthUser,
    Path(job_id): Path<String>,
    JsonBody(req): JsonBody<UpdateJobPriorityRequest>,
) -> Result<Json<JobStatusResponse>, HubError> {
    let status =
        db::update_job_priority(&state.pool, &session.account_id, &job_id, req.priority).await?;
    state.notify_scheduler();
    Ok(Json(status))
}

async fn get_queue_status(
    State(state): State<HubState>,
    reader: DashboardReader,
) -> Result<Response, HubError> {
    let live_ids = state.live_nodes.connected_device_ids();
    let status = db::get_queue_status(
        &state.pool,
        &reader.account_id,
        state.config.max_queued_jobs,
        &live_ids,
    )
    .await?;
    Ok(dashboard_json(status))
}

async fn pause_queue(
    State(state): State<HubState>,
    AuthUser(session): AuthUser,
) -> Result<Json<QueueStatusResponse>, HubError> {
    let live_ids = state.live_nodes.connected_device_ids();
    let status = db::set_queue_paused(
        &state.pool,
        &session.account_id,
        true,
        state.config.max_queued_jobs,
        &live_ids,
    )
    .await?;
    Ok(Json(status))
}

async fn resume_queue(
    State(state): State<HubState>,
    AuthUser(session): AuthUser,
) -> Result<Json<QueueStatusResponse>, HubError> {
    let live_ids = state.live_nodes.connected_device_ids();
    let status = db::set_queue_paused(
        &state.pool,
        &session.account_id,
        false,
        state.config.max_queued_jobs,
        &live_ids,
    )
    .await?;
    state.notify_scheduler();
    Ok(Json(status))
}

#[derive(Deserialize)]
struct LogsQuery {
    after: Option<u64>,
    limit: Option<usize>,
}

async fn get_job_logs(
    State(state): State<HubState>,
    AuthUser(session): AuthUser,
    Path(job_id): Path<String>,
    Query(query): Query<LogsQuery>,
) -> Result<Json<LogsPageResponse>, HubError> {
    let page = db::get_job_logs(
        &state.pool,
        &session.account_id,
        &job_id,
        query.after.unwrap_or(0),
        query.limit,
    )
    .await?;
    Ok(Json(page))
}

async fn list_nodes(
    State(state): State<HubState>,
    reader: DashboardReader,
) -> Result<Response, HubError> {
    let nodes = db::list_account_nodes(&state.pool, &reader.account_id).await?;
    if !reader.delegated {
        return Ok(dashboard_json(NodeListResponse { nodes }));
    }
    let nodes: Vec<_> = nodes
        .iter()
        .map(|node| {
            serde_json::json!({
                "role": node.role, "status": node.status,
            })
        })
        .collect();
    Ok(dashboard_json(serde_json::json!({ "nodes": nodes })))
}

async fn control_node(
    State(state): State<HubState>,
    AuthUser(session): AuthUser,
    Path(device_id): Path<String>,
    JsonBody(req): JsonBody<RemoteNodeControlRequest>,
) -> Result<StatusCode, HubError> {
    let node = db::get_account_node(&state.pool, &session.account_id, &device_id)
        .await?
        .ok_or(HubError::NotFound)?;
    if node.role == DeviceRole::Client && req.action == NodeControlAction::Resume {
        return Err(HubError::ClientCannotShare);
    }
    if !state.live_nodes.send_to(
        &device_id,
        NodeServerMessage::Control { action: req.action },
    ) {
        return Err(HubError::NodeOffline);
    }
    let next_status = match req.action {
        NodeControlAction::Pause | NodeControlAction::Drain => NodeStatus::Draining,
        NodeControlAction::Resume => NodeStatus::Ready,
    };
    db::update_node_status(&state.pool, &device_id, next_status).await?;
    if next_status == NodeStatus::Ready {
        let live_ids = state.live_nodes.connected_device_ids();
        let _ = db::activate_waiting_shards(&state.pool, &live_ids).await;
        state.notify_scheduler();
    }
    Ok(StatusCode::NO_CONTENT)
}

async fn update_node_budget(
    State(state): State<HubState>,
    AuthUser(session): AuthUser,
    Path(device_id): Path<String>,
    JsonBody(req): JsonBody<RemoteBudgetUpdateRequest>,
) -> Result<StatusCode, HubError> {
    let node = db::get_account_node(&state.pool, &session.account_id, &device_id)
        .await?
        .ok_or(HubError::NotFound)?;
    if node.role == DeviceRole::Client && req.budget.sharing_enabled {
        return Err(HubError::ClientCannotShare);
    }
    let mut forwarded = req.budget;
    if let Some(max_leases) = req.max_concurrent_leases {
        forwarded.max_concurrent_leases = max_leases;
    }
    if node.role == DeviceRole::Client {
        forwarded.sharing_enabled = false;
    }
    // Push to the live node first without mutating Postgres; the node clamps locally
    // against its hard ceiling and reports the clamped budget back via Heartbeat.
    if !state.live_nodes.send_to(
        &device_id,
        NodeServerMessage::BudgetUpdate { budget: forwarded },
    ) {
        return Err(HubError::NodeOffline);
    }
    Ok(StatusCode::NO_CONTENT)
}

async fn wake_node(
    State(state): State<HubState>,
    AuthUser(session): AuthUser,
    Path(device_id): Path<String>,
) -> Result<Json<WakeNodeResponse>, HubError> {
    let node = db::get_account_node(&state.pool, &session.account_id, &device_id)
        .await?
        .ok_or(HubError::NotFound)?;
    let raw_mac = node
        .capabilities
        .wol_mac_address
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            HubError::BadRequest(
                "Target node does not have a Wake-on-LAN MAC address configured.".into(),
            )
        })?;
    let mac_address =
        normalize_mac_address(raw_mac).map_err(|err| HubError::BadRequest(err.to_string()))?;
    {
        let mut limiter = state
            .wake_cooldown_limiter
            .lock()
            .map_err(|_| HubError::Internal("wake cooldown limiter poisoned".into()))?;
        if let Err(retry_after_secs) =
            limiter.check_and_record(&session.account_id, &device_id, Instant::now())
        {
            return Err(HubError::WakeCooldown { retry_after_secs });
        }
    }
    let relayed_via_nodes = state.live_nodes.relay_to_account_peers(
        &session.account_id,
        &device_id,
        NodeServerMessage::WakeLanPeer {
            target_device_id: device_id.clone(),
            mac_address: mac_address.clone(),
        },
    );
    Ok(Json(WakeNodeResponse {
        target_device_id: device_id,
        mac_address,
        relayed_via_nodes,
    }))
}

async fn register_scoped_worker(
    State(state): State<HubState>,
    AuthUser(session): AuthUser,
    JsonBody(req): JsonBody<RegisterScopedWorkerRequest>,
) -> Result<(StatusCode, Json<ScopedWorkerView>), HubError> {
    if req.cert.account_id != session.account_id || req.cert.issuer_device_id != session.device_id {
        return Err(HubError::Unauthorized);
    }
    crate::cas::validate_scope_id(&req.cert.worker_device_id).map_err(|_| {
        HubError::BadRequest("worker_device_id must be 1..=128 ASCII [A-Za-z0-9_-]".into())
    })?;
    let now_unix = Utc::now().timestamp();
    verify_scoped_worker_cert(&req.cert, &session.signing_key, now_unix)
        .map_err(|_| HubError::BadRequest("invalid or expired scoped worker certificate".into()))?;
    let view = db::register_scoped_worker(&state.pool, &req.cert).await?;
    Ok((StatusCode::CREATED, Json(view)))
}

async fn list_scoped_workers(
    State(state): State<HubState>,
    AuthUser(session): AuthUser,
) -> Result<Json<Vec<ScopedWorkerView>>, HubError> {
    let workers = db::list_scoped_workers(&state.pool, &session.account_id).await?;
    Ok(Json(workers))
}

async fn revoke_scoped_worker(
    State(state): State<HubState>,
    AuthUser(session): AuthUser,
    Path(worker_device_id): Path<String>,
) -> Result<StatusCode, HubError> {
    crate::cas::validate_scope_id(&worker_device_id).map_err(|_| {
        HubError::BadRequest("worker_device_id must be 1..=128 ASCII [A-Za-z0-9_-]".into())
    })?;
    db::revoke_scoped_worker(&state.pool, &session.account_id, &worker_device_id).await?;
    let cancel_targets = db::revoke_node_and_leases(&state.pool, &worker_device_id).await?;
    state.live_nodes.send_cancellations(&cancel_targets);
    state.live_nodes.disconnect(&worker_device_id);
    state.notify_scheduler();
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Debug, Default, Deserialize)]
struct CasScopeQuery {
    #[serde(default)]
    scope: Option<String>,
}

impl CasScopeQuery {
    fn normalized(&self) -> Option<&str> {
        self.scope
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
    }
}

async fn cas_missing(
    State(state): State<HubState>,
    auth: CasAuth,
    Query(query): Query<CasScopeQuery>,
    JsonBody(req): JsonBody<CasMissingRequest>,
) -> Result<Json<CasMissingResponse>, HubError> {
    let missing = state
        .cas
        .find_missing_in_scope(
            &state.pool,
            &auth.account_id,
            query.normalized(),
            &req.digests,
        )
        .await?;
    Ok(Json(CasMissingResponse { missing }))
}

async fn read_bounded_bytes(
    req: Request,
    state: &HubState,
    too_large_msg: &'static str,
) -> Result<Bytes, HubError> {
    match Bytes::from_request(req, state).await {
        Ok(b) => Ok(b),
        Err(rejection) if rejection.status() == StatusCode::PAYLOAD_TOO_LARGE => {
            Err(HubError::PayloadTooLarge(too_large_msg))
        }
        Err(_) => Err(HubError::BadRequest("Failed to read request body.".into())),
    }
}

async fn put_cas_chunk(
    State(state): State<HubState>,
    auth: CasAuth,
    Path(hash): Path<String>,
    Query(query): Query<CasScopeQuery>,
    req: Request,
) -> Result<StatusCode, HubError> {
    let bytes =
        read_bounded_bytes(req, &state, "CAS chunk exceeds the 8 MiB maximum size.").await?;
    state
        .cas
        .put_chunk_in_scope(
            &state.pool,
            &auth.account_id,
            query.normalized(),
            &hash,
            &bytes,
        )
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn get_cas_chunk(
    State(state): State<HubState>,
    auth: CasAuth,
    Path(hash): Path<String>,
    Query(query): Query<CasScopeQuery>,
) -> Result<Response, HubError> {
    let bytes = state
        .cas
        .get_chunk_in_scope(&state.pool, &auth.account_id, query.normalized(), &hash)
        .await?;
    Ok((
        StatusCode::OK,
        [(header::CONTENT_TYPE, "application/octet-stream")],
        bytes,
    )
        .into_response())
}

async fn objects_missing(
    State(state): State<HubState>,
    auth: CasAuth,
    JsonBody(req): JsonBody<ObjectMissingRequest>,
) -> Result<Json<ObjectMissingResponse>, HubError> {
    if auth.is_scoped {
        return Err(HubError::ObjectForbidden(
            "Scoped workers cannot query or write account-scoped objects.".into(),
        ));
    }
    let missing = state
        .cas
        .check_objects_missing(&state.pool, &auth.account_id, &req.object_ids)
        .await?;
    Ok(Json(ObjectMissingResponse { missing }))
}

async fn put_account_object(
    State(state): State<HubState>,
    auth: CasAuth,
    Path(object_id): Path<String>,
    req: Request,
) -> Result<StatusCode, HubError> {
    if auth.is_scoped {
        return Err(HubError::ObjectForbidden(
            "Scoped workers cannot write account-scoped objects.".into(),
        ));
    }
    let bytes = read_bounded_bytes(req, &state, "CAS object exceeds maximum allowed size.").await?;
    let _ = state
        .cas
        .put_object(&state.pool, &auth.account_id, &object_id, &bytes)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn get_account_object(
    State(state): State<HubState>,
    auth: CasAuth,
    Path(object_id): Path<String>,
) -> Result<Response, HubError> {
    if auth.is_scoped
        && !db::has_active_v3_lease(&state.pool, &auth.account_id, &auth.device_id).await?
    {
        return Err(HubError::ObjectForbidden(
            "Scoped worker must hold an active lease on a v3 job to read account objects.".into(),
        ));
    }
    let bytes = state
        .cas
        .get_object(&state.pool, &auth.account_id, &object_id)
        .await?;
    Ok((
        StatusCode::OK,
        [(header::CONTENT_TYPE, "application/octet-stream")],
        bytes,
    )
        .into_response())
}

async fn put_submitter_claim(
    State(state): State<HubState>,
    AuthUser(session): AuthUser,
    JsonBody(claim): JsonBody<SignedSubmitterClaim>,
) -> Result<StatusCode, HubError> {
    let trusted_pub = DevicePublic {
        signing: session.signing_key,
        agreement: session.agreement_key,
    };
    verify_submitter_claim(
        &claim,
        &trusted_pub,
        &session.account_id,
        &session.device_id,
    )
    .map_err(|_| HubError::BadRequest("invalid signed submitter claim".into()))?;
    db::upsert_submitter_claim(&state.pool, &session.account_id, &session.device_id, &claim)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn get_submitter_claim(
    State(state): State<HubState>,
    AuthUser(session): AuthUser,
) -> Result<Json<SignedSubmitterClaim>, HubError> {
    let claim = db::get_submitter_claim(&state.pool, &session.account_id, &session.device_id)
        .await?
        .ok_or(HubError::NotFound)?;
    Ok(Json(claim))
}

async fn delete_submitter_claim(
    State(state): State<HubState>,
    AuthUser(session): AuthUser,
) -> Result<StatusCode, HubError> {
    db::delete_submitter_claim(&state.pool, &session.account_id, &session.device_id).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn list_submitter_claims(
    State(state): State<HubState>,
    AuthUser(session): AuthUser,
) -> Result<Json<SubmitterClaimsResponse>, HubError> {
    let claims = db::list_submitter_claims(&state.pool, &session.account_id).await?;
    Ok(Json(SubmitterClaimsResponse { claims }))
}

async fn get_aok_head(
    State(state): State<HubState>,
    AuthUser(session): AuthUser,
) -> Result<Json<ComputeAokHead>, HubError> {
    let head = db::get_aok_head(&state.pool, &session.account_id)
        .await?
        .ok_or(HubError::NotFound)?;
    Ok(Json(head))
}

async fn put_aok_head(
    State(state): State<HubState>,
    AuthUser(session): AuthUser,
    JsonBody(req): JsonBody<UpdateAokHeadRequest>,
) -> Result<Json<ComputeAokHead>, HubError> {
    let head = db::put_aok_head(&state.pool, &session.account_id, &req).await?;
    Ok(Json(head))
}

fn extract_pairing_client_ip(
    headers: &HeaderMap,
    extensions: &axum::http::Extensions,
    header_name: Option<&str>,
) -> String {
    if let Some(name) = header_name
        && let Some(raw) = headers.get(name).and_then(|v| v.to_str().ok())
        && let Some(rightmost) = raw.split(',').rev().map(str::trim).find(|s| !s.is_empty())
        && let Ok(ip) = rightmost.parse::<IpAddr>()
    {
        return ip.to_string();
    }
    if let Some(ci) = extensions.get::<ConnectInfo<SocketAddr>>() {
        return ci.0.ip().to_string();
    }
    "unknown".to_owned()
}

async fn create_pairing_code(
    State(state): State<HubState>,
    AuthUser(session): AuthUser,
    JsonBody(req): JsonBody<CreatePairingCodeRequest>,
) -> Result<(StatusCode, Json<CreatePairingCodeResponse>), HubError> {
    let created = db::create_pairing_code(&state.pool, &session.account_id, &req).await?;
    Ok((StatusCode::CREATED, Json(created)))
}

async fn redeem_pairing_code(
    State(state): State<HubState>,
    req: Request,
) -> Result<Json<RedeemPairingCodeResponse>, HubError> {
    let client_ip = extract_pairing_client_ip(
        req.headers(),
        req.extensions(),
        state.config.client_ip_header.as_deref(),
    );
    {
        let mut limiter = state
            .pairing_rate_limiter
            .lock()
            .map_err(|_| HubError::Internal("pairing rate limiter poisoned".into()))?;
        if let Err(retry_after_secs) = limiter.check_and_record(&client_ip, Instant::now()) {
            return Err(HubError::RateLimited { retry_after_secs });
        }
    }

    let JsonBody(body) = JsonBody::<RedeemPairingCodeRequest>::from_request(req, &state).await?;
    let redeemed = db::redeem_pairing_code(&state.pool, &body.code).await?;
    Ok(Json(redeemed))
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::Extensions;

    #[test]
    fn extract_pairing_client_ip_uses_rightmost_valid_ip_and_falls_back_to_connect_info() {
        let mut headers = HeaderMap::new();
        headers.insert(
            "x-forwarded-for",
            HeaderValue::from_static("198.51.100.1, 203.0.113.9"),
        );
        let mut ext = Extensions::new();
        ext.insert(ConnectInfo(
            "10.0.0.5:43210".parse::<SocketAddr>().expect("addr"),
        ));

        assert_eq!(
            extract_pairing_client_ip(&headers, &ext, Some("x-forwarded-for")),
            "203.0.113.9"
        );

        // Non-IP / spoofed header value must fall back to ConnectInfo peer IP.
        headers.insert(
            "x-forwarded-for",
            HeaderValue::from_static("not-an-ip, attacker-bucket"),
        );
        assert_eq!(
            extract_pairing_client_ip(&headers, &ext, Some("x-forwarded-for")),
            "10.0.0.5"
        );
    }

    #[test]
    fn wake_cooldown_limiter_enforces_per_account_device_5s_window() {
        let mut limiter = WakeCooldownLimiter::default();
        let t0 = Instant::now();
        assert!(limiter.check_and_record("acct-1", "node-1", t0).is_ok());
        assert_eq!(
            limiter.check_and_record("acct-1", "node-1", t0 + Duration::from_secs(2)),
            Err(3)
        );
        // Distinct target node or account is unaffected.
        assert!(
            limiter
                .check_and_record("acct-1", "node-2", t0 + Duration::from_secs(2))
                .is_ok()
        );
        assert!(
            limiter
                .check_and_record("acct-2", "node-1", t0 + Duration::from_secs(2))
                .is_ok()
        );
        // Once cooldown elapses, waking is allowed again.
        assert!(
            limiter
                .check_and_record("acct-1", "node-1", t0 + Duration::from_secs(5))
                .is_ok()
        );
    }

    #[tokio::test]
    async fn static_web_dist_serving_enforces_security_headers_and_never_swallows_api_404() {
        use std::sync::Arc;

        use axum::body::{Body, to_bytes};
        use sqlx::postgres::PgPoolOptions;
        use tower::ServiceExt as _;

        use crate::{HubConfig, HubState, MockSessionVerifier};

        let dir = std::env::temp_dir().join(format!("orbyn-web-dist-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(dir.join("assets")).expect("mkdir assets");
        std::fs::write(
            dir.join("index.html"),
            b"<html><body>Orbyn Web</body></html>",
        )
        .expect("write index");
        std::fs::write(dir.join("assets/app.js"), b"console.log('ok');").expect("write js");
        std::fs::write(
            dir.join("favicon.svg"),
            b"<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 32 32\"><style>.d{fill:#16a34a}</style><circle class=\"d\" cx=\"16\" cy=\"16\" r=\"8\"/></svg>",
        )
        .expect("write favicon.svg");
        std::fs::write(dir.join("favicon.ico"), b"ICO").expect("write favicon.ico");
        std::fs::write(dir.join("apple-touch-icon.png"), b"PNG").expect("write apple-touch-icon");

        let cfg = HubConfig {
            database_url: "postgres://orbyn:orbyn@127.0.0.1:15432/orbyn_compute_dev".into(),
            database_pool_size: 2,
            bind: "127.0.0.1:0".parse().expect("bind"),
            engine_internal_url: "http://127.0.0.1:8082".into(),
            engine_internal_token: None,
            cas_dir: dir.join("cas"),
            cas_max_bytes: 1024 * 1024,
            cas_ttl_secs: 60,
            allowed_origins: vec!["https://compute.orbyn.dev".into()],
            client_ip_header: None,
            startup_grace_secs: 45,
            engine_outage_grace_secs: 120,
            lease_ttl_secs: 30,
            sweep_interval_ms: 2000,
            ws_ping_secs: 30,
            ws_idle_secs: 90,
            session_recheck_secs: 30,
            max_queued_jobs: 64,
            web_dist_dir: Some(dir.clone()),
        };
        let pool = PgPoolOptions::new()
            .acquire_timeout(Duration::from_millis(50))
            .connect_lazy(&cfg.database_url)
            .expect("lazy pool");
        let app = router(HubState::new(
            cfg.clone(),
            pool.clone(),
            Arc::new(MockSessionVerifier::new()),
        ));

        // 1. Root serves index.html with strict security headers.
        let root_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/")
                    .body(Body::empty())
                    .expect("req"),
            )
            .await
            .expect("root resp");
        assert_eq!(root_resp.status(), StatusCode::OK);
        assert_eq!(
            root_resp.headers().get(header::X_FRAME_OPTIONS),
            Some(&HeaderValue::from_static("DENY"))
        );
        assert_eq!(
            root_resp.headers().get(header::X_CONTENT_TYPE_OPTIONS),
            Some(&HeaderValue::from_static("nosniff"))
        );
        assert_eq!(
            root_resp.headers().get(header::REFERRER_POLICY),
            Some(&HeaderValue::from_static("no-referrer"))
        );
        let csp = root_resp
            .headers()
            .get(header::CONTENT_SECURITY_POLICY)
            .and_then(|v| v.to_str().ok())
            .expect("csp header");
        assert!(csp.contains("script-src 'self'"), "{csp}");
        assert!(csp.contains("font-src 'self' data:"), "{csp}");
        assert!(csp.contains("img-src 'self' data:"), "{csp}");
        assert!(csp.contains("style-src 'self' 'unsafe-inline'"), "{csp}");
        assert!(
            csp.contains("connect-src 'self' https: http://127.0.0.1:* http://localhost:*;"),
            "{csp}"
        );
        assert!(!csp.contains("http://[::1]:*"), "{csp}");
        assert!(csp.contains("object-src 'none'"), "{csp}");
        assert!(csp.contains("form-action 'self'"), "{csp}");
        assert!(csp.contains("frame-src 'none'"), "{csp}");
        assert!(csp.contains("frame-ancestors 'none'"), "{csp}");
        let root_body = to_bytes(root_resp.into_body(), 1024 * 1024)
            .await
            .expect("body");
        assert!(String::from_utf8_lossy(&root_body).contains("Orbyn Web"));

        // 2. Client-side SPA route (/fleet) falls back to index.html cleanly, and /health works.
        let health_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/health")
                    .body(Body::empty())
                    .expect("req"),
            )
            .await
            .expect("health resp");
        assert_eq!(health_resp.status(), StatusCode::OK);
        let health_body = to_bytes(health_resp.into_body(), 1024).await.expect("body");
        let health_json: serde_json::Value =
            serde_json::from_slice(&health_body).expect("health json");
        assert_eq!(health_json["version"], env!("CARGO_PKG_VERSION"));

        // 2b. Favicon & Apple touch assets serve cleanly with expected Content-Types.
        let fav_svg = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/favicon.svg")
                    .body(Body::empty())
                    .expect("req"),
            )
            .await
            .expect("favicon.svg resp");
        assert_eq!(fav_svg.status(), StatusCode::OK);
        let fav_svg_ct = fav_svg
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .expect("svg content-type");
        assert!(fav_svg_ct.contains("image/svg+xml"), "{fav_svg_ct}");

        let fav_ico = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/favicon.ico")
                    .body(Body::empty())
                    .expect("req"),
            )
            .await
            .expect("favicon.ico resp");
        assert_eq!(fav_ico.status(), StatusCode::OK);
        let fav_ico_ct = fav_ico
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .expect("ico content-type");
        assert!(fav_ico_ct.contains("icon"), "{fav_ico_ct}");

        let apple_icon = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/apple-touch-icon.png")
                    .body(Body::empty())
                    .expect("req"),
            )
            .await
            .expect("apple-touch-icon resp");
        assert_eq!(apple_icon.status(), StatusCode::OK);
        let apple_ct = apple_icon
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .expect("png content-type");
        assert!(apple_ct.contains("image/png"), "{apple_ct}");

        let spa_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/fleet")
                    .body(Body::empty())
                    .expect("req"),
            )
            .await
            .expect("spa resp");
        assert_eq!(spa_resp.status(), StatusCode::OK);
        let spa_body = to_bytes(spa_resp.into_body(), 1024 * 1024)
            .await
            .expect("body");
        assert!(String::from_utf8_lossy(&spa_body).contains("Orbyn Web"));

        // 3. Missing /v1, /v1/, and /v1/* endpoints must return JSON 404 (never fall through to index.html!).
        for api_path in ["/v1", "/v1/", "/v1/does-not-exist"] {
            let missing_api = app
                .clone()
                .oneshot(
                    Request::builder()
                        .uri(api_path)
                        .body(Body::empty())
                        .expect("req"),
                )
                .await
                .expect("missing api");
            assert_eq!(missing_api.status(), StatusCode::NOT_FOUND, "{api_path}");
            let missing_body = to_bytes(missing_api.into_body(), 1024 * 1024)
                .await
                .expect("body");
            let missing_json: serde_json::Value =
                serde_json::from_slice(&missing_body).expect("json 404");
            assert_eq!(missing_json["code"], "not_found", "{api_path}");
        }

        // 4. Known protected /v1/jobs route still enforces 401 unauthorized JSON (not SPA fallback).
        let unauth_jobs = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/v1/jobs")
                    .body(Body::empty())
                    .expect("req"),
            )
            .await
            .expect("jobs unauth");
        assert_eq!(unauth_jobs.status(), StatusCode::UNAUTHORIZED);

        // 5. CORS preflight OPTIONS works for allowed origins and omits header for disallowed origins.
        let preflight = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::OPTIONS)
                    .uri("/v1/jobs")
                    .header(header::ORIGIN, "https://compute.orbyn.dev")
                    .header(header::ACCESS_CONTROL_REQUEST_METHOD, "POST")
                    .header(
                        header::ACCESS_CONTROL_REQUEST_HEADERS,
                        "authorization,content-type",
                    )
                    .body(Body::empty())
                    .expect("preflight"),
            )
            .await
            .expect("preflight resp");
        assert_eq!(preflight.status(), StatusCode::OK);
        assert_eq!(
            preflight.headers().get(header::ACCESS_CONTROL_ALLOW_ORIGIN),
            Some(&HeaderValue::from_static("https://compute.orbyn.dev"))
        );

        let evil_preflight = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::OPTIONS)
                    .uri("/v1/jobs")
                    .header(header::ORIGIN, "https://evil.example")
                    .header(header::ACCESS_CONTROL_REQUEST_METHOD, "POST")
                    .body(Body::empty())
                    .expect("evil preflight"),
            )
            .await
            .expect("evil preflight resp");
        assert!(
            evil_preflight
                .headers()
                .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
                .is_none()
        );

        // 6. Symlinked web_dist_dir, symlinked index.html, and symlinks inside dist_dir are refused.
        #[cfg(unix)]
        {
            let link_dir = dir.join("symlink-dist");
            std::os::unix::fs::symlink(&dir, &link_dir).expect("symlink");
            assert!(validated_web_dist_dir(Some(&link_dir)).is_none());

            let outside_secret = std::env::temp_dir()
                .join(format!("orbyn-outside-secret-{}.txt", uuid::Uuid::new_v4()));
            std::fs::write(&outside_secret, b"top-secret").expect("secret");

            let bad_dist =
                std::env::temp_dir().join(format!("orbyn-bad-dist-{}", uuid::Uuid::new_v4()));
            std::fs::create_dir_all(&bad_dist).expect("mkdir bad_dist");
            std::os::unix::fs::symlink(&outside_secret, bad_dist.join("index.html"))
                .expect("symlink index");
            assert!(validated_web_dist_dir(Some(&bad_dist)).is_none());
            let _ = std::fs::remove_dir_all(&bad_dist);

            std::os::unix::fs::symlink(&outside_secret, dir.join("leak.txt"))
                .expect("symlink file");
            let leak_resp = app
                .oneshot(
                    Request::builder()
                        .uri("/leak.txt")
                        .body(Body::empty())
                        .expect("req"),
                )
                .await
                .expect("leak resp");
            assert_eq!(leak_resp.status(), StatusCode::NOT_FOUND);

            let _ = std::fs::remove_file(&outside_secret);
        }

        let _ = std::fs::remove_dir_all(&dir);
    }
}
