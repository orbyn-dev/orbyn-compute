//! Job submission, idempotency replay, status lookup, cancellation, and log pagination.

use std::collections::{HashMap, HashSet};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use chrono::{DateTime, SecondsFormat, Utc};
use compute_contracts::{
    DeviceRole, JobListResponse, JobPriority, JobSpec, JobState, JobStatusResponse, JobSummaryView,
    LogsPageResponse, MANIFEST_VERSION_V1, MANIFEST_VERSION_V2, MANIFEST_VERSION_V3, ManifestRef,
    NodeStatus, QueueStatusResponse, SealedLogFrameView, ShardSpec, ShardState, ShardStatusView,
    SubmitJobRequest, SubmitJobResponse, WrappedKeyEnvelope,
};
use compute_core::scheduler::admit_job;
use compute_crypto::MAX_CHUNK_BYTES;
use sqlx::{PgConnection, PgExecutor, PgPool};
use uuid::Uuid;

use super::{
    ActiveCancelTarget, failure_policy_str, job_kind_str, job_state_str, list_account_nodes,
    load_active_shard_reservations, parse_failure_policy, parse_job_kind, parse_job_state,
    parse_priority, parse_retry_policy, parse_shard_state, priority_str, retry_policy_str,
    shard_state_str,
};
use crate::error::HubError;

const COLD_SHARD_ESTIMATE_MS: u64 = 15_000;

fn estimated_duration_ms(shard: &ShardSpec, history: &HashMap<String, u64>) -> u64 {
    if shard.estimated_ms > 0 || shard.shard_key_hash.is_empty() {
        return shard.estimated_ms;
    }
    history
        .get(&shard.shard_key_hash)
        .copied()
        .unwrap_or(COLD_SHARD_ESTIMATE_MS)
}

const MAX_LOG_FRAMES_PER_PAGE: usize = 400;
const MAX_LOG_BYTES_PER_PAGE: usize = 64 * 1024;

#[derive(sqlx::FromRow)]
struct JobRow {
    id: String,
    submitter_device_id: String,
    kind: String,
    priority: String,
    retry_policy: String,
    failure_policy: String,
    state: String,
    manifest_digest_json: Option<serde_json::Value>,
    manifest_ref_json: Option<serde_json::Value>,
    sealed_manifest: String,
    wrapped_keys_json: serde_json::Value,
    created_at: DateTime<Utc>,
    completed_at: Option<DateTime<Utc>>,
}

#[derive(sqlx::FromRow)]
struct ShardViewRow {
    worker_timings: Option<sqlx::types::Json<compute_contracts::WorkerTimings>>,
    queue_ms: Option<i64>,
    first_failure_ms: Option<i64>,
    delivery: Option<String>,
    producer_device_id: Option<String>,
    shard_id: String,
    shard_index: i32,
    state: String,
    attempt: i32,
    max_attempts: i32,
    lease_id: Option<i64>,
    assigned_device_id: Option<String>,
    output_digest_json: Option<serde_json::Value>,
    exit_code: Option<i32>,
    duration_ms: Option<i64>,
    cache_hit: bool,
    cached_from_job_id: Option<String>,
    cached_submitter_device_id: Option<String>,
    cached_wrapped_keys_json: Option<serde_json::Value>,
}

fn map_shard_view(row: ShardViewRow) -> Result<ShardStatusView, HubError> {
    let output_digest = row
        .output_digest_json
        .map(serde_json::from_value)
        .transpose()
        .map_err(|e| HubError::Internal(format!("invalid output_digest_json: {e}")))?;
    let cached_wrapped_keys: Vec<WrappedKeyEnvelope> = row
        .cached_wrapped_keys_json
        .map(serde_json::from_value)
        .transpose()
        .map_err(|e| HubError::Internal(format!("invalid cached_wrapped_keys_json: {e}")))?
        .unwrap_or_default();
    Ok(ShardStatusView {
        timings: row.worker_timings.map(|v| v.0),
        queue_ms: row.queue_ms.and_then(|v| v.try_into().ok()),
        first_failure_ms: row.first_failure_ms.and_then(|v| v.try_into().ok()),
        delivery: match row.delivery.as_deref() {
            Some("executed") => Some(compute_contracts::ShardDelivery::Executed),
            Some("joined") => Some(compute_contracts::ShardDelivery::Joined),
            Some("reused") => Some(compute_contracts::ShardDelivery::Reused),
            _ => None,
        },
        producer_device_id: row.producer_device_id,
        shard_id: row.shard_id,
        shard_index: u32::try_from(row.shard_index).unwrap_or(0),
        state: parse_shard_state(&row.state)?,
        attempt: u32::try_from(row.attempt).unwrap_or(0),
        max_attempts: u32::try_from(row.max_attempts).unwrap_or(2),
        lease_id: row.lease_id.and_then(|v| u64::try_from(v).ok()),
        assigned_device_id: row.assigned_device_id,
        output_digest,
        exit_code: row.exit_code,
        duration_ms: row.duration_ms.and_then(|ms| u64::try_from(ms).ok()),
        cache_hit: row.cache_hit,
        cached_from_job_id: row.cached_from_job_id,
        cached_submitter_device_id: row.cached_submitter_device_id,
        cached_wrapped_keys,
    })
}

async fn load_shard_views<'e, E: PgExecutor<'e>>(
    executor: E,
    job_id: &str,
) -> Result<Vec<ShardStatusView>, HubError> {
    let rows: Vec<ShardViewRow> = sqlx::query_as(
        "SELECT shard_id, shard_index,
                CASE WHEN NOT subscriber_detached THEN worker_timings END AS worker_timings,
                CASE WHEN NOT subscriber_detached THEN queue_ms END AS queue_ms,
                CASE WHEN NOT subscriber_detached THEN delivery END AS delivery,
                CASE WHEN NOT subscriber_detached THEN producer_device_id END AS producer_device_id,
                CASE WHEN NOT subscriber_detached THEN
                    floor(extract(epoch FROM (first_failure_at - (SELECT created_at FROM jobs WHERE id = $1))) * 1000)::bigint
                END AS first_failure_ms,
                CASE WHEN subscriber_detached THEN 'cancelled' ELSE state END AS state,
                attempt, max_attempts,
                CASE WHEN NOT subscriber_detached THEN lease_id END AS lease_id,
                CASE WHEN NOT subscriber_detached THEN assigned_device_id END AS assigned_device_id,
                CASE WHEN NOT subscriber_detached THEN output_digest_json END AS output_digest_json,
                CASE WHEN NOT subscriber_detached THEN exit_code END AS exit_code,
                CASE WHEN NOT subscriber_detached THEN duration_ms END AS duration_ms,
                cache_hit, cached_from_job_id,
                cached_submitter_device_id, cached_wrapped_keys_json
         FROM shards
         WHERE job_id = $1
         ORDER BY shard_index ASC, shard_id ASC",
    )
    .bind(job_id)
    .fetch_all(executor)
    .await?;
    rows.into_iter().map(map_shard_view).collect()
}

async fn find_replayed_job_conn(
    conn: &mut PgConnection,
    account_id: &str,
    idempotency_key: &str,
) -> Result<Option<SubmitJobResponse>, HubError> {
    let existing: Option<(String, String)> =
        sqlx::query_as("SELECT id, state FROM jobs WHERE account_id = $1 AND idempotency_key = $2")
            .bind(account_id)
            .bind(idempotency_key)
            .fetch_optional(&mut *conn)
            .await?;

    let Some((job_id, state_raw)) = existing else {
        return Ok(None);
    };
    let shards = load_shard_views(&mut *conn, &job_id).await?;
    Ok(Some(SubmitJobResponse {
        job_id,
        state: parse_job_state(&state_raw)?,
        replayed: true,
        shards,
    }))
}

async fn find_replayed_job(
    pool: &PgPool,
    account_id: &str,
    idempotency_key: &str,
) -> Result<Option<SubmitJobResponse>, HubError> {
    let mut conn = pool.acquire().await?;
    find_replayed_job_conn(&mut conn, account_id, idempotency_key).await
}

fn validate_submission_keys(
    job: &JobSpec,
    wrapped_keys: &[WrappedKeyEnvelope],
) -> Result<(), HubError> {
    crate::cas::validate_scope_id(&job.job_id).map_err(|_| {
        HubError::BadRequest("job_id must be 1..=128 ASCII [A-Za-z0-9_-] characters".into())
    })?;
    if job.wrapped_key_recipients.is_empty() {
        return Err(HubError::BadRequest(
            "wrapped_key_recipients must name at least one trusted device".into(),
        ));
    }
    let key_devices: HashSet<&str> = wrapped_keys.iter().map(|k| k.device_id.as_str()).collect();
    for recipient in &job.wrapped_key_recipients {
        if !key_devices.contains(recipient.as_str()) {
            return Err(HubError::BadRequest(format!(
                "missing wrapped_keys envelope for recipient `{recipient}`"
            )));
        }
    }
    for shard in &job.shards {
        crate::cas::validate_scope_id(&shard.shard_id).map_err(|_| {
            HubError::BadRequest(format!(
                "shard_id `{}` must be 1..=128 ASCII [A-Za-z0-9_-] characters",
                shard.shard_id
            ))
        })?;
    }
    Ok(())
}

fn validate_submission_manifest(
    job: &mut JobSpec,
    sealed_manifest: &str,
    manifest_ref: Option<&ManifestRef>,
) -> Result<(), HubError> {
    match manifest_ref {
        Some(mref) => {
            if mref.version != MANIFEST_VERSION_V2 && mref.version != MANIFEST_VERSION_V3 {
                return Err(HubError::BadRequest(format!(
                    "unsupported manifest reference version {}",
                    mref.version
                )));
            }
            if !sealed_manifest.is_empty() {
                return Err(HubError::BadRequest(
                    "v2/v3 manifest submission must not include inline sealed_manifest".into(),
                ));
            }
            crate::cas::validate_blake3_hex(&mref.root_tree.blake3_hex).map_err(|_| {
                HubError::BadRequest(
                    "manifest root_tree digest must be 64 lowercase hex characters".into(),
                )
            })?;
            let max_root_size = if mref.version == MANIFEST_VERSION_V3 {
                crate::cas::MAX_OBJECT_BODY_BYTES as u64
            } else {
                MAX_CHUNK_BYTES as u64
            };
            if mref.root_tree.size_bytes == 0 || mref.root_tree.size_bytes > max_root_size {
                return Err(HubError::BadRequest(
                    "manifest root_tree size_bytes out of allowed range".into(),
                ));
            }
            if mref.version == MANIFEST_VERSION_V2 && mref.sealed_root_cap.is_some() {
                return Err(HubError::BadRequest(
                    "v2 manifest submission must not include sealed_root_cap".into(),
                ));
            }
            if mref.version == MANIFEST_VERSION_V3 {
                let Some(ref cap_b64) = mref.sealed_root_cap else {
                    return Err(HubError::BadRequest(
                        "v3 manifest submission requires sealed_root_cap".into(),
                    ));
                };
                if cap_b64.trim().is_empty() || B64.decode(cap_b64.trim()).is_err() {
                    return Err(HubError::BadRequest(
                        "v3 manifest sealed_root_cap must be valid base64url".into(),
                    ));
                }
            }
            if job.manifest_version != MANIFEST_VERSION_V1 && job.manifest_version != mref.version {
                return Err(HubError::BadRequest(format!(
                    "unsupported job manifest_version {}",
                    job.manifest_version
                )));
            }
            job.manifest_version = mref.version;
            if job.manifest_digest.is_none() {
                job.manifest_digest = Some(mref.root_tree.clone());
            }
        }
        None => {
            if job.effective_manifest_version() != MANIFEST_VERSION_V1 {
                return Err(HubError::BadRequest(
                    "v2/v3 job submission requires a manifest reference".into(),
                ));
            }
            if sealed_manifest.is_empty() {
                return Err(HubError::BadRequest(
                    "v1 job submission requires inline sealed_manifest".into(),
                ));
            }
            job.manifest_version = MANIFEST_VERSION_V1;
        }
    }
    Ok(())
}

/// Admits and persists a new compute job with default queue cap (`64`), or replays an existing
/// one matching `(account_id, idempotency_key)`. Returns `(response, is_new)`.
pub async fn submit_job(
    pool: &PgPool,
    account_id: &str,
    submitter_device_id: &str,
    req: SubmitJobRequest,
) -> Result<(SubmitJobResponse, bool), HubError> {
    submit_job_with_limit(pool, account_id, submitter_device_id, req, 64).await
}

/// Admits and persists a new compute job enforcing `max_queued_jobs` backpressure, or replays an
/// existing one matching `(account_id, idempotency_key)`. Returns `(response, is_new)`.
pub async fn submit_job_with_limit(
    pool: &PgPool,
    account_id: &str,
    submitter_device_id: &str,
    req: SubmitJobRequest,
    max_queued_jobs: u32,
) -> Result<(SubmitJobResponse, bool), HubError> {
    if let Some(key) = req.job.idempotency_key.as_deref()
        && let Some(replayed) = find_replayed_job(pool, account_id, key).await?
    {
        return Ok((replayed, false));
    }

    let mut job = req.job;
    job.account_id = account_id.to_owned();
    job.submitter_device_id = submitter_device_id.to_owned();
    if job.job_id.is_empty() {
        job.job_id = Uuid::now_v7().to_string();
    }

    validate_submission_keys(&job, &req.wrapped_keys)?;
    validate_submission_manifest(&mut job, &req.sealed_manifest, req.manifest.as_ref())?;

    let nodes = list_account_nodes(pool, account_id).await?;
    let decision = admit_job(&job, &nodes)?;

    // Fill estimated_ms from EMA duration stats when caller supplied 0.
    let key_hashes: Vec<String> = job
        .shards
        .iter()
        .filter(|s| s.estimated_ms == 0 && !s.shard_key_hash.is_empty())
        .map(|s| s.shard_key_hash.clone())
        .collect();
    let mut ema_map: HashMap<String, u64> = HashMap::new();
    if !key_hashes.is_empty() {
        let stats: Vec<(String, i64)> = sqlx::query_as(
            "SELECT shard_key_hash, ema_duration_ms
             FROM shard_duration_stats
             WHERE account_id = $1 AND shard_key_hash = ANY($2)",
        )
        .bind(account_id)
        .bind(&key_hashes)
        .fetch_all(pool)
        .await?;
        for (hash, ema) in stats {
            if let Ok(ms) = u64::try_from(ema) {
                ema_map.insert(hash, ms);
            }
        }
    }

    let has_waiting = decision
        .shard_states
        .values()
        .any(|st| *st == ShardState::WaitingForNode);
    let waiting_deadline = if has_waiting {
        let secs = i64::try_from(job.queue_timeout_secs).unwrap_or(60);
        Some(Utc::now() + chrono::Duration::seconds(secs))
    } else {
        None
    };

    let manifest_digest_json = job
        .manifest_digest
        .as_ref()
        .map(serde_json::to_value)
        .transpose()
        .map_err(|e| HubError::Internal(e.to_string()))?;
    let manifest_ref_json = req
        .manifest
        .as_ref()
        .map(serde_json::to_value)
        .transpose()
        .map_err(|e| HubError::Internal(e.to_string()))?;
    let wrapped_keys_json =
        serde_json::to_value(&req.wrapped_keys).map_err(|e| HubError::Internal(e.to_string()))?;
    let recipients_json = serde_json::to_value(&job.wrapped_key_recipients)
        .map_err(|e| HubError::Internal(e.to_string()))?;

    let mut tx = pool.begin().await?;

    // Domain-separated advisory lock ("ORBY") serializes per-account queue capacity & idempotency checks.
    sqlx::query("SELECT pg_advisory_xact_lock($1, hashtext($2))")
        .bind(0x4f52_4259_i32)
        .bind(account_id)
        .execute(&mut *tx)
        .await?;

    if let Some(key) = job.idempotency_key.as_deref()
        && let Some(replayed) = find_replayed_job_conn(&mut tx, account_id, key).await?
    {
        return Ok((replayed, false));
    }

    let queued_count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*)::BIGINT
         FROM jobs
         WHERE account_id = $1
           AND state IN ('waiting_for_node', 'queued')",
    )
    .bind(account_id)
    .fetch_one(&mut *tx)
    .await?;
    if queued_count >= i64::from(max_queued_jobs.max(1)) {
        return Err(HubError::QueueFull {
            queued: u32::try_from(queued_count).unwrap_or(u32::MAX),
            max: max_queued_jobs.max(1),
            retry_after_secs: 5,
        });
    }

    let insert_job = sqlx::query(
        "INSERT INTO jobs (
             id, account_id, submitter_device_id, kind, priority, priority_rank,
             retry_policy, failure_policy, queue_timeout_secs, state,
             manifest_digest_json, manifest_ref_json, sealed_manifest, wrapped_keys_json,
             wrapped_key_recipients, idempotency_key, waiting_deadline_at
         )
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17)",
    )
    .bind(&job.job_id)
    .bind(account_id)
    .bind(submitter_device_id)
    .bind(job_kind_str(job.kind))
    .bind(priority_str(job.priority))
    .bind(i16::from(job.priority.rank()))
    .bind(retry_policy_str(job.retry_policy))
    .bind(failure_policy_str(job.failure_policy))
    .bind(i64::try_from(job.queue_timeout_secs).unwrap_or(i64::MAX))
    .bind(job_state_str(decision.job_state))
    .bind(manifest_digest_json)
    .bind(manifest_ref_json)
    .bind(&req.sealed_manifest)
    .bind(wrapped_keys_json)
    .bind(recipients_json)
    .bind(job.idempotency_key.as_deref())
    .bind(waiting_deadline)
    .execute(&mut *tx)
    .await;

    if let Err(err) = insert_job {
        // Race with concurrent duplicate idempotency_key submission -> replay existing row.
        if let sqlx::Error::Database(ref db_err) = err
            && db_err.code().as_deref() == Some("23505")
            && let Some(key) = job.idempotency_key.as_deref()
        {
            let _ = tx.rollback().await;
            if let Some(replayed) = find_replayed_job(pool, account_id, key).await? {
                return Ok((replayed, false));
            }
        }
        return Err(HubError::Database(err));
    }

    for shard in &job.shards {
        let initial_state = decision
            .shard_states
            .get(&shard.shard_id)
            .copied()
            .unwrap_or(ShardState::Queued);
        let deps = i32::try_from(decision.dag.initial_deps_count(&shard.shard_id)).unwrap_or(0);
        let est_ms = estimated_duration_ms(shard, &ema_map);
        let constraints_json = serde_json::to_value(&shard.constraints)
            .map_err(|e| HubError::Internal(e.to_string()))?;

        sqlx::query(
            "INSERT INTO shards (
                 job_id, shard_id, shard_index, shard_key_hash, state, constraints_json,
                 deps_remaining_count, estimated_ms, attempt, max_attempts,
                 use_action_cache, action_key_hash
             )
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, 0, $9, $10, $11)",
        )
        .bind(&job.job_id)
        .bind(&shard.shard_id)
        .bind(i32::try_from(shard.shard_index).unwrap_or(0))
        .bind(&shard.shard_key_hash)
        .bind(shard_state_str(initial_state))
        .bind(constraints_json)
        .bind(deps)
        .bind(i64::try_from(est_ms).unwrap_or(i64::MAX))
        .bind(i32::try_from(shard.max_attempts).unwrap_or(2))
        .bind(shard.use_action_cache)
        .bind(&shard.action_key_hash)
        .execute(&mut *tx)
        .await?;
    }

    for edge in &job.edges {
        sqlx::query(
            "INSERT INTO shard_edges (job_id, parent_shard_id, child_shard_id)
             VALUES ($1, $2, $3)
             ON CONFLICT DO NOTHING",
        )
        .bind(&job.job_id)
        .bind(&edge.parent_shard_id)
        .bind(&edge.child_shard_id)
        .execute(&mut *tx)
        .await?;
    }

    let final_state =
        super::resolve_ready_action_cache_hits_in_tx(&mut tx, account_id, &job.job_id).await?;
    tx.commit().await?;

    let shards = load_shard_views(pool, &job.job_id).await?;
    Ok((
        SubmitJobResponse {
            job_id: job.job_id,
            state: final_state,
            replayed: false,
            shards,
        },
        true,
    ))
}

#[derive(sqlx::FromRow)]
struct JobSummaryRow {
    job_id: String,
    state: String,
    kind: String,
    priority: String,
    shard_count: i64,
    completed_shards: i64,
    failed_shards: i64,
    created_at: DateTime<Utc>,
    completed_at: Option<DateTime<Utc>>,
}

/// Lists recent jobs for `account_id` ordered by `created_at DESC` (`limit` defaults to 50, capped at 200).
pub async fn list_jobs(
    pool: &PgPool,
    account_id: &str,
    requested_limit: Option<usize>,
) -> Result<JobListResponse, HubError> {
    let limit = requested_limit.unwrap_or(50).clamp(1, 200);
    let limit_i64 = i64::try_from(limit).unwrap_or(50);
    let rows: Vec<JobSummaryRow> = sqlx::query_as(
        "SELECT j.id AS job_id,
                j.state,
                j.kind,
                j.priority,
                COUNT(s.shard_id)::BIGINT AS shard_count,
                COUNT(*) FILTER (WHERE s.state = 'completed' AND NOT s.subscriber_detached)::BIGINT AS completed_shards,
                COUNT(*) FILTER (WHERE s.state IN ('failed', 'unknown_outcome', 'timed_out'))::BIGINT AS failed_shards,
                j.created_at,
                j.completed_at
         FROM jobs j
         LEFT JOIN shards s ON s.job_id = j.id
         WHERE j.account_id = $1
         GROUP BY j.id
         ORDER BY j.created_at DESC, j.id DESC
         LIMIT $2",
    )
    .bind(account_id)
    .bind(limit_i64)
    .fetch_all(pool)
    .await?;

    let mut jobs = Vec::with_capacity(rows.len());
    for row in rows {
        jobs.push(JobSummaryView {
            job_id: row.job_id,
            state: parse_job_state(&row.state)?,
            kind: parse_job_kind(&row.kind)?,
            priority: parse_priority(&row.priority)?,
            shard_count: u32::try_from(row.shard_count).unwrap_or(0),
            completed_shards: u32::try_from(row.completed_shards).unwrap_or(0),
            failed_shards: u32::try_from(row.failed_shards).unwrap_or(0),
            created_at: row.created_at.to_rfc3339_opts(SecondsFormat::Millis, true),
            completed_at: row
                .completed_at
                .map(|t| t.to_rfc3339_opts(SecondsFormat::Millis, true)),
        });
    }
    Ok(JobListResponse { jobs })
}

pub async fn get_job_status(
    pool: &PgPool,
    account_id: &str,
    job_id: &str,
) -> Result<JobStatusResponse, HubError> {
    let row: Option<JobRow> = sqlx::query_as(
        "SELECT id, submitter_device_id, kind, priority, retry_policy, failure_policy, state,
                manifest_digest_json, manifest_ref_json, sealed_manifest, wrapped_keys_json,
                created_at, completed_at
         FROM jobs
         WHERE id = $1 AND account_id = $2",
    )
    .bind(job_id)
    .bind(account_id)
    .fetch_optional(pool)
    .await?;

    let row = row.ok_or(HubError::NotFound)?;
    let manifest_digest = row
        .manifest_digest_json
        .map(serde_json::from_value)
        .transpose()
        .map_err(|e| HubError::Internal(format!("invalid manifest_digest_json: {e}")))?;
    let manifest: Option<ManifestRef> = row
        .manifest_ref_json
        .map(serde_json::from_value)
        .transpose()
        .map_err(|e| HubError::Internal(format!("invalid manifest_ref_json: {e}")))?;
    let wrapped_keys: Vec<WrappedKeyEnvelope> = serde_json::from_value(row.wrapped_keys_json)
        .map_err(|e| HubError::Internal(format!("invalid wrapped_keys_json: {e}")))?;
    let shards = load_shard_views(pool, &row.id).await?;

    Ok(JobStatusResponse {
        job_id: row.id,
        submitter_device_id: row.submitter_device_id,
        state: parse_job_state(&row.state)?,
        kind: parse_job_kind(&row.kind)?,
        priority: parse_priority(&row.priority)?,
        retry_policy: parse_retry_policy(&row.retry_policy)?,
        failure_policy: parse_failure_policy(&row.failure_policy)?,
        manifest_digest,
        sealed_manifest: row.sealed_manifest,
        manifest,
        wrapped_keys,
        shards,
        created_at: row.created_at.to_rfc3339_opts(SecondsFormat::Millis, true),
        completed_at: row
            .completed_at
            .map(|t| t.to_rfc3339_opts(SecondsFormat::Millis, true)),
    })
}

pub async fn cancel_job(
    pool: &PgPool,
    account_id: &str,
    job_id: &str,
) -> Result<(JobStatusResponse, Vec<ActiveCancelTarget>), HubError> {
    let mut tx = pool.begin().await?;
    // Serialize subscriber changes with admission and other cancellations. Two
    // simultaneous final cancellations must not each observe the other as live.
    sqlx::query("SELECT pg_advisory_xact_lock($1, hashtext($2))")
        .bind(0x4f52_4259_i32)
        .bind(account_id)
        .execute(&mut *tx)
        .await?;
    // Lock shards before touching the parent job, matching worker completion.
    // A concurrent grant either finishes first or skips these locked rows.
    let shard_rows: Vec<(String, String, Option<i64>, Option<String>)> = sqlx::query_as(
        "SELECT s.shard_id, s.state, s.lease_id, s.assigned_device_id
         FROM shards s JOIN jobs j ON j.id = s.job_id
         WHERE s.job_id = $1 AND j.account_id = $2
         ORDER BY s.shard_id FOR UPDATE OF s",
    )
    .bind(job_id)
    .bind(account_id)
    .fetch_all(&mut *tx)
    .await?;
    if shard_rows.is_empty() {
        return Err(HubError::NotFound);
    }

    // Only the subscription is cancelled. The worker keeps the same key,
    // manifest and lease until all compatible subscribers are gone.
    let retained: HashSet<String> = if shard_rows.iter().any(|row| row.2.is_some()) {
        sqlx::query_scalar(
            "UPDATE shards s SET subscriber_detached = TRUE
             WHERE s.job_id = $1 AND s.lease_id IS NOT NULL
               AND EXISTS (SELECT 1 FROM shared_action_subscribers a
                           WHERE a.job_id = s.job_id AND a.shard_id = s.shard_id)
             RETURNING s.shard_id",
        )
        .bind(job_id)
        .fetch_all(&mut *tx)
        .await?
        .into_iter()
        .collect()
    } else {
        HashSet::new()
    };

    let mut to_cancel = Vec::new();
    let mut targets = Vec::new();
    for (sid, state_raw, lease_id, device_id) in shard_rows {
        let st = parse_shard_state(&state_raw)?;
        if !st.is_terminal() && !retained.contains(&sid) {
            to_cancel.push(sid.clone());
            if let (Some(lid), Some(did)) = (lease_id, device_id)
                && let Ok(lid_u64) = u64::try_from(lid)
            {
                targets.push(ActiveCancelTarget {
                    device_id: did,
                    job_id: job_id.to_owned(),
                    shard_id: sid,
                    lease_id: lid_u64,
                });
            }
        }
    }

    if !to_cancel.is_empty() {
        sqlx::query(
            "UPDATE shards
             SET state = 'cancelled', lease_id = NULL, assigned_device_id = NULL
             WHERE job_id = $1 AND shard_id = ANY($2)",
        )
        .bind(job_id)
        .bind(&to_cancel)
        .execute(&mut *tx)
        .await?;

        sqlx::query(
            "UPDATE leases SET released_at = now()
             WHERE job_id = $1 AND shard_id = ANY($2) AND released_at IS NULL",
        )
        .bind(job_id)
        .bind(&to_cancel)
        .execute(&mut *tx)
        .await?;
    }

    super::recompute_job_state_in_tx(&mut tx, job_id).await?;
    targets.extend(release_unsubscribed(&mut tx, Some(account_id)).await?);
    tx.commit().await?;

    let status = get_job_status(pool, account_id, job_id).await?;
    Ok((status, targets))
}

/// Also run during maintenance for subscribers lost to deadlines or DAG failure.
pub(super) async fn release_unsubscribed(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    account_id: Option<&str>,
) -> Result<Vec<ActiveCancelTarget>, HubError> {
    let released: Vec<(String, String, String, i64)> = sqlx::query_as(
        "WITH abandoned AS (
             SELECT s.job_id, s.shard_id, s.lease_id
             FROM shards s JOIN jobs j ON j.id = s.job_id
             WHERE s.subscriber_detached AND s.lease_id IS NOT NULL
               AND ($1::text IS NULL OR j.account_id = $1)
               AND NOT EXISTS (SELECT 1 FROM shared_action_subscribers a
                               WHERE a.job_id = s.job_id AND a.shard_id = s.shard_id)
             ORDER BY s.job_id, s.shard_id FOR UPDATE OF s
         ), cancelled AS (
             UPDATE shards s SET state = 'cancelled', lease_id = NULL, assigned_device_id = NULL
             FROM abandoned a WHERE s.job_id = a.job_id AND s.shard_id = a.shard_id
               AND s.lease_id = a.lease_id RETURNING a.lease_id
         )
         UPDATE leases l SET released_at = now() FROM cancelled c
         WHERE l.lease_id = c.lease_id AND l.released_at IS NULL
         RETURNING l.device_id, l.job_id, l.shard_id, l.lease_id",
    )
    .bind(account_id)
    .fetch_all(&mut **tx)
    .await?;
    released
        .into_iter()
        .map(|(device_id, job_id, shard_id, id)| {
            let lease_id = u64::try_from(id)
                .map_err(|_| HubError::Internal("invalid detached lease ID".into()))?;
            Ok(ActiveCancelTarget {
                device_id,
                job_id,
                shard_id,
                lease_id,
            })
        })
        .collect()
}

#[derive(sqlx::FromRow)]
struct LogRow {
    id: i64,
    shard_id: String,
    lease_id: i64,
    seq: i64,
    sealed_frame_b64: String,
}

/// Returns a bounded page of sealed log frames (`<= 400` frames and `<= 64 KiB` total frame bytes).
pub async fn get_job_logs(
    pool: &PgPool,
    account_id: &str,
    job_id: &str,
    after_cursor: u64,
    requested_limit: Option<usize>,
) -> Result<LogsPageResponse, HubError> {
    let job_exists: Option<String> =
        sqlx::query_scalar("SELECT id FROM jobs WHERE id = $1 AND account_id = $2")
            .bind(job_id)
            .bind(account_id)
            .fetch_optional(pool)
            .await?;
    if job_exists.is_none() {
        return Err(HubError::NotFound);
    }

    let limit = requested_limit
        .unwrap_or(MAX_LOG_FRAMES_PER_PAGE)
        .clamp(1, MAX_LOG_FRAMES_PER_PAGE);
    let fetch_limit = i64::try_from(limit + 1).unwrap_or(401);
    let after_i64 = i64::try_from(after_cursor).unwrap_or(i64::MAX);

    let rows: Vec<LogRow> = sqlx::query_as(
        "SELECT id, shard_id, lease_id, seq, sealed_frame_b64
         FROM sealed_logs
         WHERE job_id = $1 AND id > $2
         ORDER BY id ASC
         LIMIT $3",
    )
    .bind(job_id)
    .bind(after_i64)
    .bind(fetch_limit)
    .fetch_all(pool)
    .await?;

    let mut frames = Vec::new();
    let mut total_bytes = 0usize;
    let mut last_id: Option<u64> = None;
    let mut has_more = false;

    for (idx, row) in rows.into_iter().enumerate() {
        if idx >= limit {
            has_more = true;
            break;
        }
        let frame_bytes = row.sealed_frame_b64.len();
        if !frames.is_empty() && total_bytes.saturating_add(frame_bytes) > MAX_LOG_BYTES_PER_PAGE {
            has_more = true;
            break;
        }
        let frame_cursor = u64::try_from(row.id)
            .map_err(|e| HubError::Internal(format!("invalid sealed_logs id {}: {e}", row.id)))?;
        total_bytes = total_bytes.saturating_add(frame_bytes);
        last_id = Some(frame_cursor);
        frames.push(SealedLogFrameView {
            cursor: frame_cursor,
            shard_id: row.shard_id,
            lease_id: u64::try_from(row.lease_id).unwrap_or(0),
            seq: u64::try_from(row.seq).unwrap_or(0),
            sealed_frame_b64: row.sealed_frame_b64,
        });
    }

    Ok(LogsPageResponse {
        job_id: job_id.to_owned(),
        frames,
        next_cursor: if has_more { last_id } else { None },
        has_more,
    })
}

/// Updates the priority of a non-terminal job and returns its refreshed [`JobStatusResponse`].
pub async fn update_job_priority(
    pool: &PgPool,
    account_id: &str,
    job_id: &str,
    priority: JobPriority,
) -> Result<JobStatusResponse, HubError> {
    let mut tx = pool.begin().await?;
    let state_raw: Option<String> =
        sqlx::query_scalar("SELECT state FROM jobs WHERE id = $1 AND account_id = $2 FOR UPDATE")
            .bind(job_id)
            .bind(account_id)
            .fetch_optional(&mut *tx)
            .await?;

    let state = parse_job_state(&state_raw.ok_or(HubError::NotFound)?)?;
    if matches!(
        state,
        JobState::Completed | JobState::Failed | JobState::Cancelled | JobState::TimedOut
    ) {
        return Err(HubError::BadRequest(
            "cannot change priority of a completed or terminal job".into(),
        ));
    }

    sqlx::query(
        "UPDATE jobs
         SET priority = $3,
             priority_rank = $4
         WHERE id = $1 AND account_id = $2",
    )
    .bind(job_id)
    .bind(account_id)
    .bind(priority_str(priority))
    .bind(i16::from(priority.rank()))
    .execute(&mut *tx)
    .await?;

    tx.commit().await?;
    get_job_status(pool, account_id, job_id).await
}

/// Computes the account's live queue metrics, pause state, and worker slot capacity.
pub async fn get_queue_status(
    pool: &PgPool,
    account_id: &str,
    max_queued_jobs: u32,
    live_device_ids: &HashSet<String>,
) -> Result<QueueStatusResponse, HubError> {
    let paused: bool = sqlx::query_scalar(
        "SELECT COALESCE(
            (SELECT paused FROM account_queue_state WHERE account_id = $1),
            FALSE
         )",
    )
    .bind(account_id)
    .fetch_one(pool)
    .await?;

    let queued_jobs: i64 = sqlx::query_scalar(
        "SELECT COUNT(*)::BIGINT
         FROM jobs
         WHERE account_id = $1
           AND state IN ('waiting_for_node', 'queued')",
    )
    .bind(account_id)
    .fetch_one(pool)
    .await?;

    let (queued_shards, running_shards): (i64, i64) = sqlx::query_as(
        "SELECT
            COUNT(*) FILTER (WHERE s.state IN ('waiting_for_node', 'queued'))::BIGINT,
            COUNT(*) FILTER (WHERE s.state IN ('leased', 'staging', 'running', 'uploading'))::BIGINT
         FROM shards s
         JOIN jobs j ON j.id = s.job_id
         WHERE j.account_id = $1",
    )
    .bind(account_id)
    .fetch_one(pool)
    .await?;

    let nodes = list_account_nodes(pool, account_id).await?;
    let reservations = load_active_shard_reservations(pool, account_id).await?;

    let mut active_nodes: u32 = 0;
    let mut total_node_slots: u32 = 0;
    let mut used_node_slots: u32 = 0;
    for node in nodes {
        if live_device_ids.contains(&node.device_id)
            && node.status == NodeStatus::Ready
            && node.role != DeviceRole::Client
            && node.budget.sharing_enabled
        {
            active_nodes = active_nodes.saturating_add(1);
            total_node_slots =
                total_node_slots.saturating_add(node.budget.max_concurrent_leases.max(1));
            if let Some(res) = reservations.get(&node.device_id) {
                used_node_slots = used_node_slots.saturating_add(res.active_leases);
            }
        }
    }

    Ok(QueueStatusResponse {
        paused,
        max_queued_jobs,
        queued_jobs: u32::try_from(queued_jobs).unwrap_or(u32::MAX),
        queued_shards: u32::try_from(queued_shards).unwrap_or(u32::MAX),
        running_shards: u32::try_from(running_shards).unwrap_or(u32::MAX),
        active_nodes,
        total_node_slots,
        used_node_slots,
    })
}

/// Persists `paused` in `account_queue_state` and returns the refreshed [`QueueStatusResponse`].
pub async fn set_queue_paused(
    pool: &PgPool,
    account_id: &str,
    paused: bool,
    max_queued_jobs: u32,
    live_device_ids: &HashSet<String>,
) -> Result<QueueStatusResponse, HubError> {
    sqlx::query(
        "INSERT INTO account_queue_state (account_id, paused, updated_at)
         VALUES ($1, $2, now())
         ON CONFLICT (account_id) DO UPDATE
         SET paused = EXCLUDED.paused,
             updated_at = now()",
    )
    .bind(account_id)
    .bind(paused)
    .execute(pool)
    .await?;

    get_queue_status(pool, account_id, max_queued_jobs, live_device_ids).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn duration_estimate_prefers_explicit_then_history_then_cold_start() {
        let history = HashMap::from([("known".into(), 42_000)]);
        let mut shard = ShardSpec::default();
        assert_eq!(estimated_duration_ms(&shard, &history), 0);
        shard.shard_key_hash = "new".into();
        assert_eq!(estimated_duration_ms(&shard, &history), 15_000);
        shard.shard_key_hash = "known".into();
        assert_eq!(estimated_duration_ms(&shard, &history), 42_000);
        shard.estimated_ms = 900;
        assert_eq!(estimated_duration_ms(&shard, &history), 900);
    }

    fn valid_job() -> (JobSpec, Vec<WrappedKeyEnvelope>) {
        let job = JobSpec {
            job_id: "job_123-abc".into(),
            wrapped_key_recipients: vec!["dev-1".into()],
            shards: vec![ShardSpec {
                shard_id: "shard_0-a".into(),
                ..ShardSpec::default()
            }],
            ..JobSpec::default()
        };
        let keys = vec![WrappedKeyEnvelope {
            device_id: "dev-1".into(),
            ..WrappedKeyEnvelope::default()
        }];
        (job, keys)
    }

    #[test]
    fn validate_submission_keys_rejects_unsafe_job_and_shard_ids() {
        let (ok_job, keys) = valid_job();
        assert!(validate_submission_keys(&ok_job, &keys).is_ok());

        for bad in [
            "",
            "../escape",
            "a/b",
            "a\\b",
            "a:b",
            "a\0b",
            ".",
            "..",
            "has space",
            "a.b",
        ] {
            let mut bad_job = ok_job.clone();
            bad_job.job_id = bad.into();
            assert!(
                matches!(
                    validate_submission_keys(&bad_job, &keys),
                    Err(HubError::BadRequest(_))
                ),
                "expected BadRequest for job_id {bad:?}"
            );

            let mut bad_shard = ok_job.clone();
            bad_shard.shards[0].shard_id = bad.into();
            assert!(
                matches!(
                    validate_submission_keys(&bad_shard, &keys),
                    Err(HubError::BadRequest(_))
                ),
                "expected BadRequest for shard_id {bad:?}"
            );
        }
    }
}
