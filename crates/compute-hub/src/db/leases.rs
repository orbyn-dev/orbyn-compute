//! Fenced lease grants, renewals, progress, log ingestion, completions, failures, and expiry sweeps.

use std::collections::{HashMap, HashSet};
use std::time::Duration;

use chrono::{DateTime, Utc};
use compute_contracts::{
    ActiveLeaseRef, CasDigest, JobSpec, LeaseGrant, MANIFEST_VERSION_V1, ManifestRef, RetryPolicy,
    ShardConstraints, ShardFailureKind, ShardOutputRef, ShardSpec, ShardState, WrappedKeyEnvelope,
};
use compute_core::scheduler::node_can_ever_match;
use sqlx::{PgPool, Postgres, Transaction};

use super::{
    ActiveCancelTarget, apply_failure_policy_in_tx, list_account_nodes, parse_failure_policy,
    parse_job_kind, parse_priority, parse_retry_policy, parse_shard_state,
    recompute_job_state_in_tx, resolve_ready_action_cache_hits_in_tx, shard_state_str,
};
use crate::error::HubError;

/// Candidate shard ready for scheduling together with its parent job metadata.
#[derive(Clone, Debug)]
pub struct ReadyShardCandidate {
    pub job: JobSpec,
    pub shard: ShardSpec,
    pub sealed_manifest: String,
    pub manifest: Option<ManifestRef>,
    pub wrapped_keys: Vec<WrappedKeyEnvelope>,
    pub has_parents: bool,
}

/// Active resource usage currently held by leased shards on a device.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ResourceReservation {
    pub active_leases: u32,
    pub cpu_cores: u32,
    pub memory_bytes: u64,
    pub vram_bytes: u64,
    pub storage_bytes: u64,
}

/// Direct completed parent shard row used to augment cache affinity and stage `.orbyn-deps/`.
#[derive(Clone, Debug)]
pub struct ParentOutputRow {
    pub parent_shard_id: String,
    pub output_digest: CasDigest,
    pub cache_hit: bool,
    pub cached_from_job_id: Option<String>,
    pub cached_submitter_device_id: Option<String>,
    pub cached_wrapped_keys: Vec<WrappedKeyEnvelope>,
}

/// Outcome of sweeping expired leases or waiting-node deadlines.
#[derive(Clone, Debug, Default)]
pub struct LeaseSweepOutcome {
    pub requeued_count: u64,
    pub expired_leases: Vec<ActiveLeaseRef>,
    pub cancel_targets: Vec<ActiveCancelTarget>,
}

/// Every field in the ready queue ordering, including both parts of the shard key.
/// Retaining values rather than a row reference lets a scan survive a cancelled job.
#[derive(Clone, Debug)]
pub(crate) struct ReadyCursor {
    priority_rank: i16,
    created_at: DateTime<Utc>,
    estimated_ms: i64,
    shard_index: i32,
    shard_id: String,
    job_id: String,
}

#[derive(sqlx::FromRow)]
struct ReadyRow {
    priority_rank: i16,
    created_at: DateTime<Utc>,
    job_id: String,
    account_id: String,
    submitter_device_id: String,
    kind: String,
    priority: String,
    retry_policy: String,
    failure_policy: String,
    queue_timeout_secs: i64,
    manifest_digest_json: Option<serde_json::Value>,
    manifest_ref_json: Option<serde_json::Value>,
    sealed_manifest: String,
    wrapped_keys_json: serde_json::Value,
    wrapped_key_recipients: serde_json::Value,
    shard_id: String,
    shard_index: i32,
    shard_key_hash: String,
    constraints_json: serde_json::Value,
    estimated_ms: i64,
    max_attempts: i32,
    use_action_cache: bool,
    action_key_hash: String,
    has_parents: bool,
}

fn parse_manifest_ref_and_version(
    manifest_ref_json: Option<serde_json::Value>,
) -> Result<(Option<ManifestRef>, u32), HubError> {
    let manifest: Option<ManifestRef> =
        manifest_ref_json
            .map(serde_json::from_value)
            .transpose()
            .map_err(|e| HubError::Internal(format!("invalid manifest_ref_json: {e}")))?;
    let manifest_version = manifest
        .as_ref()
        .map(|m| m.version)
        .unwrap_or(MANIFEST_VERSION_V1);
    Ok((manifest, manifest_version))
}

#[allow(clippy::too_many_arguments)]
fn waiting_shard_matches_ready_node(
    job_id: &str,
    shard_id: &str,
    account_id: &str,
    recipients: Vec<String>,
    constraints: ShardConstraints,
    manifest_ref_json: Option<serde_json::Value>,
    nodes: &[compute_contracts::RegisteredNode],
) -> Result<bool, HubError> {
    let (_manifest, manifest_version) = parse_manifest_ref_and_version(manifest_ref_json)?;
    let job_stub = JobSpec {
        job_id: job_id.to_owned(),
        account_id: account_id.to_owned(),
        manifest_version,
        wrapped_key_recipients: recipients,
        ..JobSpec::default()
    };
    let shard_stub = ShardSpec {
        shard_id: shard_id.to_owned(),
        constraints,
        ..ShardSpec::default()
    };
    Ok(nodes.iter().any(|n| {
        n.status == compute_contracts::NodeStatus::Ready
            && n.budget.sharing_enabled
            && !n.capabilities.disk_pressure
            && node_can_ever_match(&job_stub, &shard_stub, n)
    }))
}

/// Loads up to `limit` queued shards whose dependencies are satisfied and whose account queue
/// is not paused, ordered by priority (`interactive > batch > background`), FIFO job `created_at`,
/// and LPT (`estimated_ms DESC`).
pub async fn load_ready_candidates(
    pool: &PgPool,
    limit: i64,
) -> Result<Vec<ReadyShardCandidate>, HubError> {
    Ok(load_ready_page(pool, limit, None).await?.0)
}

/// Return a continuation only for full pages. Negating descending fields makes
/// the row comparison advance in exactly the same direction as ORDER BY.
pub(crate) async fn load_ready_page(
    pool: &PgPool,
    limit: i64,
    after: Option<&ReadyCursor>,
) -> Result<(Vec<ReadyShardCandidate>, Option<ReadyCursor>), HubError> {
    let rows: Vec<ReadyRow> = sqlx::query_as(
        "SELECT j.priority_rank, j.created_at, j.id AS job_id, j.account_id, j.submitter_device_id, j.kind, j.priority,
                j.retry_policy, j.failure_policy, j.queue_timeout_secs,
                j.manifest_digest_json, j.manifest_ref_json, j.sealed_manifest,
                j.wrapped_keys_json, j.wrapped_key_recipients,
                s.shard_id, s.shard_index, s.shard_key_hash, s.constraints_json,
                s.estimated_ms, s.max_attempts, s.use_action_cache, s.action_key_hash,
                EXISTS(
                    SELECT 1 FROM shard_edges e
                    WHERE e.job_id = s.job_id AND e.child_shard_id = s.shard_id
                ) AS has_parents
         FROM shards s
         JOIN jobs j ON j.id = s.job_id
         LEFT JOIN account_queue_state qs ON qs.account_id = j.account_id
         WHERE s.state = 'queued'
           AND s.deps_remaining_count = 0
           AND NOT COALESCE(qs.paused, FALSE)
           AND ($2::smallint IS NULL OR
                (-j.priority_rank, j.created_at, -s.estimated_ms, s.shard_index, s.shard_id, j.id)
                > (-$2::smallint, $3::timestamptz, -$4::bigint, $5::int, $6::text, $7::text))
         ORDER BY
             j.priority_rank DESC,
             j.created_at ASC,
             s.estimated_ms DESC,
             s.shard_index ASC,
             s.shard_id ASC,
             j.id ASC
         LIMIT $1",
    )
    .bind(limit)
    .bind(after.map(|key| key.priority_rank))
    .bind(after.map(|key| key.created_at))
    .bind(after.map(|key| key.estimated_ms))
    .bind(after.map(|key| key.shard_index))
    .bind(after.map(|key| key.shard_id.as_str()))
    .bind(after.map(|key| key.job_id.as_str()))
    .fetch_all(pool)
    .await?;

    let next = rows
        .last()
        .filter(|_| i64::try_from(rows.len()) == Ok(limit))
        .map(|row| ReadyCursor {
            priority_rank: row.priority_rank,
            created_at: row.created_at,
            estimated_ms: row.estimated_ms,
            shard_index: row.shard_index,
            shard_id: row.shard_id.clone(),
            job_id: row.job_id.clone(),
        });
    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        let manifest_digest = row
            .manifest_digest_json
            .map(serde_json::from_value)
            .transpose()
            .map_err(|e| HubError::Internal(format!("invalid manifest_digest_json: {e}")))?;
        let (manifest, manifest_version) = parse_manifest_ref_and_version(row.manifest_ref_json)?;
        let recipients: Vec<String> = serde_json::from_value(row.wrapped_key_recipients)
            .map_err(|e| HubError::Internal(format!("invalid wrapped_key_recipients: {e}")))?;
        let job = JobSpec {
            job_id: row.job_id,
            account_id: row.account_id,
            submitter_device_id: row.submitter_device_id,
            kind: parse_job_kind(&row.kind)?,
            priority: parse_priority(&row.priority)?,
            retry_policy: parse_retry_policy(&row.retry_policy)?,
            failure_policy: parse_failure_policy(&row.failure_policy)?,
            queue_timeout_secs: u64::try_from(row.queue_timeout_secs).unwrap_or(0),
            manifest_digest,
            manifest_version,
            wrapped_key_recipients: recipients,
            idempotency_key: None,
            cache_policy: None,
            shards: Vec::new(),
            edges: Vec::new(),
        };
        let constraints: ShardConstraints = serde_json::from_value(row.constraints_json)
            .map_err(|e| HubError::Internal(format!("invalid constraints_json: {e}")))?;
        let wrapped_keys: Vec<WrappedKeyEnvelope> =
            serde_json::from_value(row.wrapped_keys_json)
                .map_err(|e| HubError::Internal(format!("invalid wrapped_keys_json: {e}")))?;
        let shard = ShardSpec {
            shard_id: row.shard_id,
            shard_index: u32::try_from(row.shard_index).unwrap_or(0),
            shard_key_hash: row.shard_key_hash,
            estimated_ms: u64::try_from(row.estimated_ms).unwrap_or(0),
            max_attempts: u32::try_from(row.max_attempts).unwrap_or(2),
            constraints,
            use_action_cache: row.use_action_cache,
            action_key_hash: row.action_key_hash,
        };
        out.push(ReadyShardCandidate {
            job,
            shard,
            sealed_manifest: row.sealed_manifest,
            manifest,
            wrapped_keys,
            has_parents: row.has_parents,
        });
    }
    Ok((out, next))
}

/// Atomically claims `(job_id, shard_id)` with `FOR UPDATE SKIP LOCKED`, inserts a new monotonic
/// `lease_id`, updates `shards` to `leased`, and returns the [`LeaseGrant`].
pub async fn grant_lease_for_ready_shard(
    pool: &PgPool,
    job_id: &str,
    shard_id: &str,
    device_id: &str,
    lease_ttl_secs: u64,
) -> Result<Option<LeaseGrant>, HubError> {
    let mut tx: Transaction<'_, Postgres> = pool.begin().await?;
    // Lock the candidate and elect the action owner in one round trip. A fresh
    // statement after election is required for READ COMMITTED visibility.
    let row: Option<(i32, Option<String>, bool)> = sqlx::query_as(
        "SELECT s.attempt,
                CASE WHEN s.use_action_cache THEN NULLIF(s.action_key_hash, '') END,
                CASE WHEN s.use_action_cache AND s.action_key_hash <> ''
                     THEN pg_try_advisory_xact_lock(hashtextextended(
                         jsonb_build_array(j.account_id, s.action_key_hash)::text, 0))
                     ELSE TRUE END
         FROM shards s JOIN jobs j ON j.id = s.job_id
         WHERE s.job_id = $1 AND s.shard_id = $2 AND s.state = 'queued'
           AND s.deps_remaining_count = 0
           AND NOT EXISTS (SELECT 1 FROM account_queue_state qs
                           WHERE qs.account_id = j.account_id AND qs.paused)
         FOR UPDATE OF j, s SKIP LOCKED",
    )
    .bind(job_id)
    .bind(shard_id)
    .fetch_optional(&mut *tx)
    .await?;

    let Some((attempt, action_key, true)) = row else {
        return Ok(None);
    };
    if let Some(key) = action_key {
        // A single snapshot observes either a live owner or its committed result.
        // Compare full account and action keys even on advisory hash collisions.
        let (active, reusable, account_id): (bool, bool, String) = sqlx::query_as(
            "SELECT EXISTS (
                SELECT 1 FROM shards s
                JOIN jobs leader ON leader.id = s.job_id
                JOIN jobs follower ON follower.id = $1 AND follower.account_id = leader.account_id
                WHERE s.use_action_cache AND s.action_key_hash <> '' AND s.action_key_hash = $2
                  AND s.state IN ('leased', 'staging', 'running', 'uploading')
                  AND action_covers_devices(leader.wrapped_keys_json,
                                           follower.wrapped_key_recipients, follower.submitter_device_id)
            ), EXISTS (SELECT 1 FROM reusable_shard_actions WHERE job_id = $1 AND shard_id = $3),
               (SELECT account_id FROM jobs WHERE id = $1)",
        )
        .bind(job_id)
        .bind(&key)
        .bind(shard_id)
        .fetch_one(&mut *tx)
        .await?;
        if active && !reusable {
            return Ok(None);
        }
        if reusable {
            resolve_ready_action_cache_hits_in_tx(&mut tx, &account_id, job_id).await?;
            tx.commit().await?;
            return Ok(None);
        }
    }

    let ttl_i32 = i32::try_from(lease_ttl_secs).unwrap_or(30);
    let lease_row: (i64, DateTime<Utc>, DateTime<Utc>) = sqlx::query_as(
        "INSERT INTO leases (job_id, shard_id, device_id, expires_at, producer_epoch)
         VALUES ($1, $2, $3, now() + make_interval(secs => $4),
             (SELECT n.cache_epoch FROM nodes n JOIN jobs j ON j.account_id = n.account_id
              WHERE n.device_id = $3 AND j.id = $1 AND n.status = 'ready'
                AND NOT EXISTS (SELECT FROM scoped_workers WHERE worker_device_id = $3)))
         RETURNING lease_id, created_at, expires_at",
    )
    .bind(job_id)
    .bind(shard_id)
    .bind(device_id)
    .bind(ttl_i32)
    .fetch_one(&mut *tx)
    .await?;

    let next_attempt = attempt.saturating_add(1);
    sqlx::query(
        "UPDATE shards
         SET state = 'leased',
             attempt = $3,
             lease_id = $4,
             assigned_device_id = $5
         WHERE job_id = $1 AND shard_id = $2",
    )
    .bind(job_id)
    .bind(shard_id)
    .bind(next_attempt)
    .bind(lease_row.0)
    .bind(device_id)
    .execute(&mut *tx)
    .await?;

    recompute_job_state_in_tx(&mut tx, job_id).await?;
    tx.commit().await?;

    Ok(Some(LeaseGrant {
        lease_id: u64::try_from(lease_row.0).unwrap_or(0),
        job_id: job_id.to_owned(),
        shard_id: shard_id.to_owned(),
        device_id: device_id.to_owned(),
        attempt: u32::try_from(next_attempt).unwrap_or(1),
        ttl_secs: lease_ttl_secs,
        issued_at_unix_ms: u64::try_from(lease_row.1.timestamp_millis()).unwrap_or(0),
        expires_at_unix_ms: u64::try_from(lease_row.2.timestamp_millis()).unwrap_or(0),
    }))
}

#[derive(sqlx::FromRow)]
struct ReattachRow {
    state: String,
    lease_id: Option<i64>,
    released_at: Option<DateTime<Utc>>,
    expires_at: DateTime<Utc>,
}

/// Re-attaches valid active leases reported by a reconnecting node.
///
/// Unexpired leases (`expires_at > now()`) always re-attach even after the 45s Hub startup
/// grace window; during startup grace, leases within `expires_at + grace > now()` also re-attach.
/// Returns `(reattached, superseded)`.
pub async fn reattach_leases(
    pool: &PgPool,
    device_id: &str,
    refs: &[ActiveLeaseRef],
    lease_ttl_secs: u64,
    startup_grace: Option<Duration>,
) -> Result<(Vec<ActiveLeaseRef>, Vec<ActiveLeaseRef>), HubError> {
    if refs.is_empty() {
        return Ok((Vec::new(), Vec::new()));
    }

    let grace_secs = startup_grace.map_or(0, |g| i64::try_from(g.as_secs()).unwrap_or(45));
    let ttl_i32 = i32::try_from(lease_ttl_secs).unwrap_or(30);
    let mut reattached = Vec::new();
    let mut superseded = Vec::new();

    for lease_ref in refs {
        let Ok(lid) = i64::try_from(lease_ref.lease_id) else {
            superseded.push(lease_ref.clone());
            continue;
        };

        let mut tx = pool.begin().await?;
        let row: Option<ReattachRow> = sqlx::query_as(
            "SELECT s.state, s.lease_id, l.released_at, l.expires_at
             FROM leases l
             JOIN shards s ON s.job_id = l.job_id AND s.shard_id = l.shard_id
             WHERE l.lease_id = $1 AND l.job_id = $2 AND l.shard_id = $3 AND l.device_id = $4
             FOR UPDATE OF s, l",
        )
        .bind(lid)
        .bind(&lease_ref.job_id)
        .bind(&lease_ref.shard_id)
        .bind(device_id)
        .fetch_optional(&mut *tx)
        .await?;

        let valid = match row {
            Some(r) => {
                let st = parse_shard_state(&r.state)?;
                let min_expiry = Utc::now() - chrono::Duration::seconds(grace_secs);
                st.is_active_lease()
                    && r.lease_id == Some(lid)
                    && r.released_at.is_none()
                    && r.expires_at > min_expiry
            }
            None => false,
        };

        if valid {
            sqlx::query(
                "UPDATE leases
                 SET expires_at = now() + make_interval(secs => $2)
                 WHERE lease_id = $1",
            )
            .bind(lid)
            .bind(ttl_i32)
            .execute(&mut *tx)
            .await?;
            tx.commit().await?;
            reattached.push(lease_ref.clone());
        } else {
            let _ = tx.rollback().await;
            superseded.push(lease_ref.clone());
        }
    }

    Ok((reattached, superseded))
}

/// Renews active leases on heartbeat. Returns `(renewed_with_expires_ms, superseded)`.
pub async fn renew_leases(
    pool: &PgPool,
    device_id: &str,
    refs: &[ActiveLeaseRef],
    lease_ttl_secs: u64,
) -> Result<(Vec<(ActiveLeaseRef, u64)>, Vec<ActiveLeaseRef>), HubError> {
    if refs.is_empty() {
        return Ok((Vec::new(), Vec::new()));
    }
    let ttl_i32 = i32::try_from(lease_ttl_secs).unwrap_or(30);
    let mut renewed = Vec::new();
    let mut superseded = Vec::new();

    for lease_ref in refs {
        let Ok(lid) = i64::try_from(lease_ref.lease_id) else {
            superseded.push(lease_ref.clone());
            continue;
        };
        let expires_at: Option<DateTime<Utc>> = sqlx::query_scalar(
            "UPDATE leases l
             SET expires_at = now() + make_interval(secs => $5)
             FROM shards s
             WHERE l.lease_id = $1
               AND l.job_id = $2
               AND l.shard_id = $3
               AND l.device_id = $4
               AND l.released_at IS NULL
               AND l.expires_at > now()
               AND s.job_id = l.job_id
               AND s.shard_id = l.shard_id
               AND s.lease_id = l.lease_id
               AND s.state IN ('leased', 'staging', 'running', 'uploading')
             RETURNING l.expires_at",
        )
        .bind(lid)
        .bind(&lease_ref.job_id)
        .bind(&lease_ref.shard_id)
        .bind(device_id)
        .bind(ttl_i32)
        .fetch_optional(pool)
        .await?;

        match expires_at {
            Some(ts) => renewed.push((
                lease_ref.clone(),
                u64::try_from(ts.timestamp_millis()).unwrap_or(0),
            )),
            None => superseded.push(lease_ref.clone()),
        }
    }

    Ok((renewed, superseded))
}

async fn lock_and_verify_active_lease(
    tx: &mut Transaction<'_, Postgres>,
    device_id: &str,
    job_id: &str,
    shard_id: &str,
    lease_id: u64,
) -> Result<ShardState, HubError> {
    let lid = i64::try_from(lease_id).map_err(|_| HubError::LeaseSuperseded {
        expected: None,
        got: lease_id,
    })?;
    let row: Option<(String, Option<i64>, Option<String>)> = sqlx::query_as(
        "SELECT state, lease_id, assigned_device_id
         FROM shards
         WHERE job_id = $1 AND shard_id = $2
         FOR UPDATE",
    )
    .bind(job_id)
    .bind(shard_id)
    .fetch_optional(&mut **tx)
    .await?;

    let (state_raw, cur_lid, cur_dev) = row.ok_or(HubError::NotFound)?;
    let expected_u64 = cur_lid.and_then(|v| u64::try_from(v).ok());
    if cur_lid != Some(lid) || cur_dev.as_deref() != Some(device_id) {
        return Err(HubError::LeaseSuperseded {
            expected: expected_u64,
            got: lease_id,
        });
    }

    let lease_valid: Option<i64> = sqlx::query_scalar(
        "SELECT lease_id FROM leases
         WHERE lease_id = $1 AND released_at IS NULL AND expires_at > now()",
    )
    .bind(lid)
    .fetch_optional(&mut **tx)
    .await?;
    if lease_valid.is_none() {
        return Err(HubError::LeaseSuperseded {
            expected: expected_u64,
            got: lease_id,
        });
    }

    parse_shard_state(&state_raw)
}

/// Fenced shard state progression (`Leased -> Staging -> Running -> Uploading`).
pub async fn update_shard_progress(
    pool: &PgPool,
    device_id: &str,
    job_id: &str,
    shard_id: &str,
    lease_id: u64,
    next_state: ShardState,
) -> Result<(), HubError> {
    let mut tx = pool.begin().await?;
    let current =
        lock_and_verify_active_lease(&mut tx, device_id, job_id, shard_id, lease_id).await?;

    let valid = matches!(
        (current, next_state),
        (ShardState::Leased, ShardState::Staging)
            | (ShardState::Staging, ShardState::Running)
            | (ShardState::Running, ShardState::Uploading)
    ) || current == next_state;

    if !valid {
        return Err(HubError::BadRequest(format!(
            "invalid shard transition from {current:?} to {next_state:?}"
        )));
    }

    if current != next_state {
        sqlx::query("UPDATE shards SET state = $3 WHERE job_id = $1 AND shard_id = $2")
            .bind(job_id)
            .bind(shard_id)
            .bind(shard_state_str(next_state))
            .execute(&mut *tx)
            .await?;
        recompute_job_state_in_tx(&mut tx, job_id).await?;
    }
    tx.commit().await?;
    Ok(())
}

/// Fenced log frame ingestion into `sealed_logs`.
pub async fn append_log_frame(
    pool: &PgPool,
    device_id: &str,
    job_id: &str,
    shard_id: &str,
    lease_id: u64,
    seq: u64,
    sealed_frame_b64: &str,
) -> Result<(), HubError> {
    let mut tx = pool.begin().await?;
    let current =
        lock_and_verify_active_lease(&mut tx, device_id, job_id, shard_id, lease_id).await?;
    if !current.is_active_lease() {
        return Err(HubError::LeaseSuperseded {
            expected: None,
            got: lease_id,
        });
    }
    sqlx::query(
        "INSERT INTO sealed_logs (job_id, shard_id, lease_id, seq, sealed_frame_b64)
         VALUES ($1, $2, $3, $4, $5)
         ON CONFLICT (job_id, shard_id, lease_id, seq) DO NOTHING",
    )
    .bind(job_id)
    .bind(shard_id)
    .bind(i64::try_from(lease_id).unwrap_or(0))
    .bind(i64::try_from(seq).unwrap_or(0))
    .bind(sealed_frame_b64)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(())
}

/// Fenced shard completion: updates shard, releases lease, unblocks DAG children, updates EMA stats.
pub async fn complete_shard(
    pool: &PgPool,
    device_id: &str,
    job_id: &str,
    shard_id: &str,
    lease_id: u64,
    output_digest: Option<CasDigest>,
    duration_ms: u64,
) -> Result<(), HubError> {
    complete_shard_measured(
        pool,
        device_id,
        job_id,
        shard_id,
        lease_id,
        output_digest,
        duration_ms,
        None,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub async fn complete_shard_measured(
    pool: &PgPool,
    device_id: &str,
    job_id: &str,
    shard_id: &str,
    lease_id: u64,
    output_digest: Option<CasDigest>,
    duration_ms: u64,
    timings: Option<compute_contracts::WorkerTimings>,
) -> Result<(), HubError> {
    let mut tx = pool.begin().await?;
    let current =
        lock_and_verify_active_lease(&mut tx, device_id, job_id, shard_id, lease_id).await?;
    if !matches!(current, ShardState::Running | ShardState::Uploading) {
        return Err(HubError::BadRequest(format!(
            "cannot complete shard `{shard_id}` from state {current:?}"
        )));
    }

    let lid = i64::try_from(lease_id).unwrap_or(0);
    sqlx::query("UPDATE leases SET released_at = now() WHERE lease_id = $1")
        .bind(lid)
        .execute(&mut *tx)
        .await?;

    let digest_json = output_digest
        .as_ref()
        .map(serde_json::to_value)
        .transpose()
        .map_err(|e| HubError::Internal(e.to_string()))?;

    let dur_i64 = i64::try_from(duration_ms).unwrap_or(i64::MAX);
    let meta: (String, String, String, serde_json::Value, bool, String) = sqlx::query_as(
        "UPDATE shards s
         SET state = 'completed',
             lease_id = NULL,
             output_digest_json = $3,
             duration_ms = $4,
             delivery = 'executed', producer_device_id = assigned_device_id,
             worker_timings = $5,
             exit_code = 0
         FROM jobs j
         WHERE s.job_id = $1 AND s.shard_id = $2 AND j.id = s.job_id
         RETURNING j.account_id, s.shard_key_hash, j.submitter_device_id,
                   j.wrapped_keys_json, s.use_action_cache, s.action_key_hash",
    )
    .bind(job_id)
    .bind(shard_id)
    .bind(&digest_json)
    .bind(dur_i64)
    .bind(timings.map(sqlx::types::Json))
    .fetch_one(&mut *tx)
    .await?;

    // Decrement deps_remaining_count for direct DAG children.
    sqlx::query(
        "UPDATE shards c
         SET deps_remaining_count = GREATEST(0, c.deps_remaining_count - 1)
         FROM shard_edges e
         WHERE e.job_id = $1
           AND e.parent_shard_id = $2
           AND c.job_id = e.job_id
           AND c.shard_id = e.child_shard_id",
    )
    .bind(job_id)
    .bind(shard_id)
    .execute(&mut *tx)
    .await?;

    // Populate action_cache on deterministic completion when opted in.
    if meta.4 && !meta.5.is_empty() {
        sqlx::query(
            "INSERT INTO action_cache (
                 account_id, action_key_hash, source_job_id, source_submitter_device_id,
                 source_wrapped_keys_json, output_digest_json, exit_code, created_at, expires_at,
                 producer_lease_id
             )
             SELECT $1, $2, $3, $4, $5, $6, 0, now(), now() + interval '7 days', l.lease_id
             FROM leases l JOIN nodes n ON n.device_id = l.device_id
             WHERE l.lease_id = $7 AND l.producer_epoch = n.cache_epoch AND n.account_id = $1
               AND NOT EXISTS (SELECT FROM scoped_workers WHERE worker_device_id = n.device_id)
             ON CONFLICT (account_id, action_key_hash) DO UPDATE
             SET producer_lease_id = EXCLUDED.producer_lease_id,
                 source_job_id = EXCLUDED.source_job_id,
                 source_submitter_device_id = EXCLUDED.source_submitter_device_id,
                 source_wrapped_keys_json = EXCLUDED.source_wrapped_keys_json,
                 output_digest_json = EXCLUDED.output_digest_json,
                 exit_code = EXCLUDED.exit_code,
                 created_at = now(),
                 expires_at = EXCLUDED.expires_at",
        )
        .bind(&meta.0)
        .bind(&meta.5)
        .bind(job_id)
        .bind(&meta.2)
        .bind(&meta.3)
        .bind(&digest_json)
        .bind(lid)
        .execute(&mut *tx)
        .await?;
    }

    // Update EMA duration statistics when shard_key_hash is non-empty.
    if !meta.1.is_empty() {
        sqlx::query(
            "INSERT INTO shard_duration_stats (account_id, shard_key_hash, ema_duration_ms, updated_at)
             VALUES ($1, $2, $3, now())
             ON CONFLICT (account_id, shard_key_hash) DO UPDATE
             SET ema_duration_ms = (shard_duration_stats.ema_duration_ms * 7 + EXCLUDED.ema_duration_ms * 3) / 10,
                 updated_at = now()",
        )
        .bind(&meta.0)
        .bind(&meta.1)
        .bind(dur_i64)
        .execute(&mut *tx)
        .await?;
    }

    resolve_ready_action_cache_hits_in_tx(&mut tx, &meta.0, job_id).await?;
    tx.commit().await?;
    Ok(())
}

/// Fenced workload failure handler: OOM/Scratch/BadDigest fail directly; non-zero exit retries
/// only when opted into `retry_on_exit_codes` and attempts remain.
pub async fn fail_shard(
    pool: &PgPool,
    device_id: &str,
    job_id: &str,
    shard_id: &str,
    lease_id: u64,
    failure_kind: ShardFailureKind,
    exit_code: Option<i32>,
) -> Result<Vec<ActiveCancelTarget>, HubError> {
    fail_shard_measured(
        pool,
        device_id,
        job_id,
        shard_id,
        lease_id,
        failure_kind,
        exit_code,
        None,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub async fn fail_shard_measured(
    pool: &PgPool,
    device_id: &str,
    job_id: &str,
    shard_id: &str,
    lease_id: u64,
    failure_kind: ShardFailureKind,
    exit_code: Option<i32>,
    timings: Option<compute_contracts::WorkerTimings>,
) -> Result<Vec<ActiveCancelTarget>, HubError> {
    let mut tx = pool.begin().await?;
    let current =
        lock_and_verify_active_lease(&mut tx, device_id, job_id, shard_id, lease_id).await?;
    if !current.is_active_lease() {
        return Err(HubError::LeaseSuperseded {
            expected: None,
            got: lease_id,
        });
    }

    let lid = i64::try_from(lease_id).unwrap_or(0);
    sqlx::query("UPDATE leases SET released_at = now() WHERE lease_id = $1")
        .bind(lid)
        .execute(&mut *tx)
        .await?;

    if super::retire_detached(&mut tx, lid).await? {
        tx.commit().await?;
        return Ok(Vec::new());
    }

    let row: (serde_json::Value, i32, i32, String, String) = sqlx::query_as(
        "SELECT s.constraints_json, s.attempt, s.max_attempts, j.failure_policy, j.retry_policy
         FROM shards s JOIN jobs j ON j.id = s.job_id
         WHERE s.job_id = $1 AND s.shard_id = $2",
    )
    .bind(job_id)
    .bind(shard_id)
    .fetch_one(&mut *tx)
    .await?;

    let constraints: ShardConstraints = serde_json::from_value(row.0)
        .map_err(|e| HubError::Internal(format!("invalid constraints_json: {e}")))?;
    let failure_policy = parse_failure_policy(&row.3)?;
    let retry_policy = parse_retry_policy(&row.4)?;

    let recorded_exit = match failure_kind {
        ShardFailureKind::OomKilled => Some(137),
        ShardFailureKind::NonZeroExit => exit_code.or(Some(1)),
        ShardFailureKind::ScratchBreach
        | ShardFailureKind::BadDigest
        | ShardFailureKind::NodePaused => exit_code,
    };

    let started_execution = matches!(current, ShardState::Running | ShardState::Uploading);
    let next_state = match failure_kind {
        ShardFailureKind::NodePaused => {
            if started_execution && retry_policy == compute_contracts::RetryPolicy::AtMostOnce {
                ShardState::UnknownOutcome
            } else if !started_execution || row.1 < row.2 {
                ShardState::Queued
            } else {
                ShardState::Failed
            }
        }
        ShardFailureKind::NonZeroExit => {
            let code = exit_code.unwrap_or(1);
            if constraints.retry_on_exit_codes.contains(&code) && row.1 < row.2 {
                ShardState::Queued
            } else {
                ShardState::Failed
            }
        }
        ShardFailureKind::OomKilled
        | ShardFailureKind::ScratchBreach
        | ShardFailureKind::BadDigest => ShardState::Failed,
    };

    let decrement_attempt = failure_kind == ShardFailureKind::NodePaused
        && !started_execution
        && next_state == ShardState::Queued;

    sqlx::query(
        "UPDATE shards
         SET state = $3,
             lease_id = NULL,
             assigned_device_id = CASE WHEN $3 = 'queued' THEN NULL ELSE assigned_device_id END,
             attempt = CASE WHEN $5 THEN GREATEST(0, attempt - 1) ELSE attempt END,
             exit_code = $4,
             worker_timings = CASE WHEN $3 <> 'queued' THEN $6::jsonb END,
             delivery = CASE WHEN $3 <> 'queued' AND $7 THEN 'executed' END,
             producer_device_id = CASE WHEN $3 <> 'queued' AND $7 THEN assigned_device_id END
         WHERE job_id = $1 AND shard_id = $2",
    )
    .bind(job_id)
    .bind(shard_id)
    .bind(shard_state_str(next_state))
    .bind(recorded_exit)
    .bind(decrement_attempt)
    .bind(timings.map(sqlx::types::Json))
    .bind(started_execution)
    .execute(&mut *tx)
    .await?;

    let cancel_targets = if matches!(next_state, ShardState::Failed | ShardState::UnknownOutcome) {
        apply_failure_policy_in_tx(&mut tx, job_id, shard_id, failure_policy).await?
    } else {
        recompute_job_state_in_tx(&mut tx, job_id).await?;
        Vec::new()
    };

    tx.commit().await?;
    Ok(cancel_targets)
}

/// Promotes `waiting_for_node` shards to `queued` when a matching node becomes `Ready`.
pub async fn activate_waiting_shards(
    pool: &PgPool,
    live_device_ids: &HashSet<String>,
) -> Result<u64, HubError> {
    #[allow(clippy::type_complexity)]
    let rows: Vec<(
        String,
        String,
        String,
        serde_json::Value,
        serde_json::Value,
        Option<serde_json::Value>,
    )> = sqlx::query_as(
        "SELECT s.job_id, s.shard_id, j.account_id, j.wrapped_key_recipients,
                s.constraints_json, j.manifest_ref_json
         FROM shards s
         JOIN jobs j ON j.id = s.job_id
         WHERE s.state = 'waiting_for_node'",
    )
    .fetch_all(pool)
    .await?;

    if rows.is_empty() {
        return Ok(0);
    }

    let mut nodes_by_account: HashMap<String, Vec<compute_contracts::RegisteredNode>> =
        HashMap::new();
    let mut activated = 0u64;
    let mut touched_jobs = HashSet::new();

    for (job_id, shard_id, account_id, recipients_json, constraints_json, manifest_ref_json) in rows
    {
        let nodes = match nodes_by_account.get(&account_id) {
            Some(list) => list,
            None => {
                let mut loaded = list_account_nodes(pool, &account_id).await?;
                loaded.retain(|n| live_device_ids.contains(&n.device_id));
                nodes_by_account.insert(account_id.clone(), loaded);
                nodes_by_account
                    .get(&account_id)
                    .ok_or_else(|| HubError::Internal("missing cached nodes".into()))?
            }
        };

        let recipients: Vec<String> = serde_json::from_value(recipients_json)
            .map_err(|e| HubError::Internal(format!("invalid recipients: {e}")))?;
        let constraints: ShardConstraints = serde_json::from_value(constraints_json)
            .map_err(|e| HubError::Internal(format!("invalid constraints: {e}")))?;
        let ready_match = waiting_shard_matches_ready_node(
            &job_id,
            &shard_id,
            &account_id,
            recipients,
            constraints,
            manifest_ref_json,
            nodes,
        )?;

        if ready_match {
            let res = sqlx::query(
                "UPDATE shards SET state = 'queued'
                 WHERE job_id = $1 AND shard_id = $2 AND state = 'waiting_for_node'",
            )
            .bind(&job_id)
            .bind(&shard_id)
            .execute(pool)
            .await?;
            if res.rows_affected() > 0 {
                activated += 1;
                touched_jobs.insert(job_id);
            }
        }
    }

    for job_id in touched_jobs {
        let mut tx = pool.begin().await?;
        recompute_job_state_in_tx(&mut tx, &job_id).await?;
        tx.commit().await?;
    }

    Ok(activated)
}

/// Fails `waiting_for_node` shards whose `waiting_deadline_at` has elapsed.
pub async fn sweep_waiting_deadlines(pool: &PgPool) -> Result<Vec<ActiveCancelTarget>, HubError> {
    let expired_jobs: Vec<(String, String)> = sqlx::query_as(
        "SELECT id, failure_policy
         FROM jobs
         WHERE state = 'waiting_for_node' AND waiting_deadline_at <= now()",
    )
    .fetch_all(pool)
    .await?;

    let mut cancel_targets = Vec::new();
    for (job_id, fail_raw) in expired_jobs {
        let failure_policy = parse_failure_policy(&fail_raw)?;
        let mut tx = pool.begin().await?;
        let waiting_shards: Vec<String> = sqlx::query_scalar(
            "SELECT shard_id FROM shards
             WHERE job_id = $1 AND state = 'waiting_for_node'
             ORDER BY deps_remaining_count ASC, shard_id ASC
             FOR UPDATE",
        )
        .bind(&job_id)
        .fetch_all(&mut *tx)
        .await?;

        for sid in waiting_shards {
            let updated = sqlx::query(
                "UPDATE shards SET state = 'failed', lease_id = NULL
                 WHERE job_id = $1 AND shard_id = $2 AND state = 'waiting_for_node'",
            )
            .bind(&job_id)
            .bind(&sid)
            .execute(&mut *tx)
            .await?;
            if updated.rows_affected() > 0 {
                let mut targets =
                    apply_failure_policy_in_tx(&mut tx, &job_id, &sid, failure_policy).await?;
                cancel_targets.append(&mut targets);
            }
        }
        recompute_job_state_in_tx(&mut tx, &job_id).await?;
        tx.commit().await?;
    }
    Ok(cancel_targets)
}

/// Expires active leases whose `expires_at <= now()`, respecting the 45s Hub startup grace
/// window for leases created before `hub_started_wall`.
pub async fn sweep_expired_leases(
    pool: &PgPool,
    hub_started_wall: DateTime<Utc>,
    within_startup_grace: bool,
) -> Result<LeaseSweepOutcome, HubError> {
    let rows: Vec<(i64, String, String, DateTime<Utc>)> = sqlx::query_as(
        "SELECT lease_id, job_id, shard_id, created_at
         FROM leases
         WHERE released_at IS NULL AND expires_at <= now()",
    )
    .fetch_all(pool)
    .await?;

    let mut outcome = LeaseSweepOutcome::default();
    for (lease_id, job_id, shard_id, created_at) in rows {
        if within_startup_grace && created_at <= hub_started_wall {
            continue;
        }
        let mut tx = pool.begin().await?;
        let shard_info: Option<(String, i32, i32, Option<i64>, String, String)> = sqlx::query_as(
            "SELECT s.state, s.attempt, s.max_attempts, s.lease_id, j.retry_policy, j.failure_policy
             FROM shards s JOIN jobs j ON j.id = s.job_id
             WHERE s.job_id = $1 AND s.shard_id = $2
             FOR UPDATE OF s",
        )
        .bind(&job_id)
        .bind(&shard_id)
        .fetch_optional(&mut *tx)
        .await?;

        sqlx::query(
            "UPDATE leases SET released_at = now() WHERE lease_id = $1 AND released_at IS NULL",
        )
        .bind(lease_id)
        .execute(&mut *tx)
        .await?;

        let Some((state_raw, attempt, max_attempts, cur_lease, retry_raw, fail_raw)) = shard_info
        else {
            tx.commit().await?;
            continue;
        };

        if cur_lease != Some(lease_id) {
            tx.commit().await?;
            continue;
        }
        let state = parse_shard_state(&state_raw)?;
        if state.is_terminal() {
            tx.commit().await?;
            continue;
        }

        if super::retire_detached(&mut tx, lease_id).await? {
            tx.commit().await?;
            outcome.expired_leases.push(ActiveLeaseRef {
                job_id,
                shard_id,
                lease_id: u64::try_from(lease_id).unwrap_or(0),
            });
            continue;
        }

        let retry_policy = parse_retry_policy(&retry_raw)?;
        let failure_policy = parse_failure_policy(&fail_raw)?;
        let started_execution = matches!(state, ShardState::Running | ShardState::Uploading);

        let next_state = if started_execution && retry_policy == RetryPolicy::AtMostOnce {
            ShardState::UnknownOutcome
        } else if attempt < max_attempts {
            ShardState::Queued
        } else {
            ShardState::Failed
        };

        sqlx::query(
            "UPDATE shards
             SET state = $3, lease_id = NULL, assigned_device_id = NULL
             WHERE job_id = $1 AND shard_id = $2",
        )
        .bind(&job_id)
        .bind(&shard_id)
        .bind(shard_state_str(next_state))
        .execute(&mut *tx)
        .await?;

        if next_state == ShardState::Queued {
            outcome.requeued_count += 1;
        } else {
            let mut targets =
                apply_failure_policy_in_tx(&mut tx, &job_id, &shard_id, failure_policy).await?;
            outcome.cancel_targets.append(&mut targets);
        }
        if next_state == ShardState::Queued {
            recompute_job_state_in_tx(&mut tx, &job_id).await?;
        }
        tx.commit().await?;

        outcome.expired_leases.push(ActiveLeaseRef {
            job_id,
            shard_id,
            lease_id: u64::try_from(lease_id).unwrap_or(0),
        });
    }

    let mut tx = pool.begin().await?;
    outcome
        .cancel_targets
        .extend(super::jobs::release_unsubscribed(&mut tx, None).await?);
    tx.commit().await?;
    Ok(outcome)
}

#[derive(sqlx::FromRow)]
struct ParentOutputDbRow {
    parent_shard_id: String,
    output_digest_json: serde_json::Value,
    cache_hit: bool,
    cached_from_job_id: Option<String>,
    cached_submitter_device_id: Option<String>,
    cached_wrapped_keys_json: Option<serde_json::Value>,
}

/// Fetches direct completed parent shards (with non-null output digests) for `(job_id, shard_id)`.
pub async fn fetch_completed_parent_rows(
    pool: &PgPool,
    job_id: &str,
    shard_id: &str,
) -> Result<Vec<ParentOutputRow>, HubError> {
    let rows: Vec<ParentOutputDbRow> = sqlx::query_as(
        "SELECT p.shard_id AS parent_shard_id,
                p.output_digest_json,
                p.cache_hit,
                p.cached_from_job_id,
                p.cached_submitter_device_id,
                p.cached_wrapped_keys_json
         FROM shard_edges e
         JOIN shards p ON p.job_id = e.job_id AND p.shard_id = e.parent_shard_id
         WHERE e.job_id = $1
           AND e.child_shard_id = $2
           AND p.state = 'completed'
           AND p.output_digest_json IS NOT NULL
         ORDER BY p.shard_index ASC, p.shard_id ASC",
    )
    .bind(job_id)
    .bind(shard_id)
    .fetch_all(pool)
    .await?;

    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        let output_digest: CasDigest = serde_json::from_value(row.output_digest_json)
            .map_err(|e| HubError::Internal(format!("invalid parent output_digest_json: {e}")))?;
        let cached_wrapped_keys: Vec<WrappedKeyEnvelope> = row
            .cached_wrapped_keys_json
            .map(serde_json::from_value)
            .transpose()
            .map_err(|e| HubError::Internal(format!("invalid cached_wrapped_keys_json: {e}")))?
            .unwrap_or_default();
        out.push(ParentOutputRow {
            parent_shard_id: row.parent_shard_id,
            output_digest,
            cache_hit: row.cache_hit,
            cached_from_job_id: row.cached_from_job_id,
            cached_submitter_device_id: row.cached_submitter_device_id,
            cached_wrapped_keys,
        });
    }
    Ok(out)
}

/// Builds [`ShardOutputRef`] entries for `target_device_id`; cache-hit parents include ONLY
/// the single [`WrappedKeyEnvelope`] matching `target_device_id`.
pub fn map_parent_output_refs(
    rows: &[ParentOutputRow],
    target_device_id: &str,
) -> Result<Vec<ShardOutputRef>, HubError> {
    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        if row.cache_hit {
            let source_job_id = row.cached_from_job_id.clone().ok_or_else(|| {
                HubError::Internal(format!(
                    "cache-hit parent `{}` missing cached_from_job_id",
                    row.parent_shard_id
                ))
            })?;
            let source_submitter_device_id =
                row.cached_submitter_device_id.clone().ok_or_else(|| {
                    HubError::Internal(format!(
                        "cache-hit parent `{}` missing cached_submitter_device_id",
                        row.parent_shard_id
                    ))
                })?;
            let single_key = row
                .cached_wrapped_keys
                .iter()
                .find(|k| k.device_id == target_device_id)
                .cloned()
                .ok_or_else(|| {
                    HubError::Internal(format!(
                        "cache-hit parent `{}` missing wrapped key for target device `{target_device_id}`",
                        row.parent_shard_id
                    ))
                })?;
            out.push(ShardOutputRef {
                parent_shard_id: row.parent_shard_id.clone(),
                output_digest: row.output_digest.clone(),
                source_job_id: Some(source_job_id),
                source_submitter_device_id: Some(source_submitter_device_id),
                source_wrapped_key: Some(single_key),
            });
        } else {
            out.push(ShardOutputRef {
                parent_shard_id: row.parent_shard_id.clone(),
                output_digest: row.output_digest.clone(),
                source_job_id: None,
                source_submitter_device_id: None,
                source_wrapped_key: None,
            });
        }
    }
    Ok(out)
}

/// Loads direct completed parent outputs for `(job_id, shard_id)` scoped to `target_device_id`.
pub async fn load_parent_outputs(
    pool: &PgPool,
    job_id: &str,
    shard_id: &str,
    target_device_id: &str,
) -> Result<Vec<ShardOutputRef>, HubError> {
    let rows = fetch_completed_parent_rows(pool, job_id, shard_id).await?;
    map_parent_output_refs(&rows, target_device_id)
}

/// Sums active leased shard constraints per `assigned_device_id` for `account_id`.
pub async fn load_active_shard_reservations(
    pool: &PgPool,
    account_id: &str,
) -> Result<HashMap<String, ResourceReservation>, HubError> {
    let rows: Vec<(String, serde_json::Value)> = sqlx::query_as(
        "SELECT s.assigned_device_id, s.constraints_json
         FROM shards s
         JOIN jobs j ON j.id = s.job_id
         WHERE j.account_id = $1
           AND s.assigned_device_id IS NOT NULL
           AND s.state IN ('leased', 'staging', 'running', 'uploading')",
    )
    .bind(account_id)
    .fetch_all(pool)
    .await?;

    let mut usage: HashMap<String, ResourceReservation> = HashMap::new();
    for (device_id, constraints_json) in rows {
        let c: ShardConstraints = serde_json::from_value(constraints_json)
            .map_err(|e| HubError::Internal(format!("invalid constraints_json: {e}")))?;
        let entry = usage.entry(device_id).or_default();
        entry.active_leases = entry.active_leases.saturating_add(1);
        entry.cpu_cores = entry.cpu_cores.saturating_add(c.min_cpu_cores);
        entry.memory_bytes = entry.memory_bytes.saturating_add(c.min_ram_bytes);
        entry.vram_bytes = entry.vram_bytes.saturating_add(c.min_vram_bytes);
        entry.storage_bytes = entry.storage_bytes.saturating_add(c.min_storage_bytes);
    }
    Ok(usage)
}

/// Deletes expired rows from `action_cache`.
pub async fn sweep_expired_action_cache(pool: &PgPool) -> Result<u64, HubError> {
    let res = sqlx::query("DELETE FROM action_cache WHERE expires_at <= now()")
        .execute(pool)
        .await?;
    Ok(res.rows_affected())
}

#[cfg(test)]
mod tests {
    use super::*;
    use compute_contracts::{
        DeviceRole, MANIFEST_VERSION_V2, NodeBudget, NodeCapabilities, NodeStatus, PolitenessMode,
        RegisteredNode, SandboxKind,
    };

    fn ready_node(device_id: &str, supported_manifest_versions: Vec<u32>) -> RegisteredNode {
        RegisteredNode {
            device_id: device_id.into(),
            name: device_id.into(),
            role: DeviceRole::Node,
            status: NodeStatus::Ready,
            capabilities: NodeCapabilities {
                os: "linux".into(),
                arch: "x86_64".into(),
                cpu_cores: 8,
                total_memory_bytes: 16 * 1024 * 1024 * 1024,
                has_container_runtime: true,
                disk_pressure: false,
                supported_manifest_versions,
                ..NodeCapabilities::default()
            },
            budget: NodeBudget {
                sharing_enabled: true,
                politeness_mode: PolitenessMode::Dedicated,
                max_cpu_cores: 8,
                max_cpu_percent: 100,
                max_memory_bytes: 16 * 1024 * 1024 * 1024,
                sandbox: SandboxKind::Container,
                max_storage_bytes: 100 * 1024 * 1024 * 1024,
                max_job_scratch_bytes: 20 * 1024 * 1024 * 1024,
                max_job_timeout_secs: 600,
                free_cpu_cores: 8,
                free_memory_bytes: 16 * 1024 * 1024 * 1024,
                free_storage_bytes: 100 * 1024 * 1024 * 1024,
                ..NodeBudget::default()
            },
        }
    }

    #[test]
    fn waiting_v2_shard_ignores_v1_only_node_and_activates_for_v2_node() {
        let v2_ref = serde_json::to_value(ManifestRef {
            version: MANIFEST_VERSION_V2,
            root_tree: CasDigest {
                blake3_hex: "a".repeat(64),
                size_bytes: 128,
            },
            sealed_root_cap: None,
        })
        .expect("serialize ref");

        let v1_only = ready_node("node-v1", vec![MANIFEST_VERSION_V1]);
        let v1_empty = ready_node("node-legacy", Vec::new());
        let v2_ready = ready_node("node-v2", vec![MANIFEST_VERSION_V1, MANIFEST_VERSION_V2]);
        let recipients = vec!["node-v1".into(), "node-legacy".into(), "node-v2".into()];

        assert!(
            !waiting_shard_matches_ready_node(
                "job-1",
                "s1",
                "acct-1",
                recipients.clone(),
                ShardConstraints::default(),
                Some(v2_ref.clone()),
                &[v1_only, v1_empty],
            )
            .expect("v1-only eval"),
            "v2 waiting shard must not promote when only v1 nodes are Ready"
        );

        assert!(
            waiting_shard_matches_ready_node(
                "job-1",
                "s1",
                "acct-1",
                recipients,
                ShardConstraints::default(),
                Some(v2_ref),
                &[v2_ready],
            )
            .expect("v2 eval"),
            "v2 waiting shard must promote when a v2-capable node is Ready"
        );
    }
}
