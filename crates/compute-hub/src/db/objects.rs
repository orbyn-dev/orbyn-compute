//! Persistence helpers for v3 active-lease authorization, signed submitter claims, and
//! advisory `compute_aok_head` CAS pointers.

use chrono::{DateTime, Utc};
use compute_contracts::{ComputeAokHead, SignedSubmitterClaim, UpdateAokHeadRequest};
use sqlx::PgPool;

use crate::error::HubError;

/// Returns true iff `device_id` holds an active unexpired lease on a v3 job for `account_id`.
pub async fn has_active_v3_lease(
    pool: &PgPool,
    account_id: &str,
    device_id: &str,
) -> Result<bool, HubError> {
    let active: bool = sqlx::query_scalar(
        "SELECT EXISTS (
             SELECT 1
             FROM leases l
             JOIN shards s
               ON s.job_id = l.job_id
              AND s.shard_id = l.shard_id
              AND s.lease_id = l.lease_id
             JOIN jobs j ON j.id = l.job_id
             WHERE j.account_id = $1
               AND l.device_id = $2
               AND l.released_at IS NULL
               AND l.expires_at > now()
               AND s.state IN ('leased', 'staging', 'running', 'uploading')
               AND COALESCE((j.manifest_ref_json->>'version')::int, 1) = 3
         )",
    )
    .bind(account_id)
    .bind(device_id)
    .fetch_one(pool)
    .await?;
    Ok(active)
}

/// Inserts or updates a verified [`SignedSubmitterClaim`] for `(account_id, device_id)`.
pub async fn upsert_submitter_claim(
    pool: &PgPool,
    account_id: &str,
    device_id: &str,
    claim: &SignedSubmitterClaim,
) -> Result<(), HubError> {
    let json = serde_json::to_value(claim)
        .map_err(|e| HubError::Internal(format!("serialize submitter claim: {e}")))?;
    sqlx::query(
        "INSERT INTO submitter_claims (account_id, device_id, claim_json, updated_at)
         VALUES ($1, $2, $3, now())
         ON CONFLICT (account_id, device_id) DO UPDATE
         SET claim_json = EXCLUDED.claim_json,
             updated_at = now()",
    )
    .bind(account_id)
    .bind(device_id)
    .bind(json)
    .execute(pool)
    .await?;
    Ok(())
}

/// Fetches a device's stored [`SignedSubmitterClaim`], if any.
pub async fn get_submitter_claim(
    pool: &PgPool,
    account_id: &str,
    device_id: &str,
) -> Result<Option<SignedSubmitterClaim>, HubError> {
    let row: Option<serde_json::Value> = sqlx::query_scalar(
        "SELECT claim_json FROM submitter_claims WHERE account_id = $1 AND device_id = $2",
    )
    .bind(account_id)
    .bind(device_id)
    .fetch_optional(pool)
    .await?;
    row.map(serde_json::from_value)
        .transpose()
        .map_err(|e| HubError::Internal(format!("corrupt submitter_claim json: {e}")))
}

/// Removes a device's [`SignedSubmitterClaim`] (used when downgrading to `role == Node`).
pub async fn delete_submitter_claim(
    pool: &PgPool,
    account_id: &str,
    device_id: &str,
) -> Result<(), HubError> {
    sqlx::query("DELETE FROM submitter_claims WHERE account_id = $1 AND device_id = $2")
        .bind(account_id)
        .bind(device_id)
        .execute(pool)
        .await?;
    Ok(())
}

/// Lists all [`SignedSubmitterClaim`] rows registered for `account_id`.
pub async fn list_submitter_claims(
    pool: &PgPool,
    account_id: &str,
) -> Result<Vec<SignedSubmitterClaim>, HubError> {
    let rows: Vec<serde_json::Value> = sqlx::query_scalar(
        "SELECT claim_json FROM submitter_claims
         WHERE account_id = $1
         ORDER BY device_id ASC",
    )
    .bind(account_id)
    .fetch_all(pool)
    .await?;
    let mut claims = Vec::with_capacity(rows.len());
    for raw in rows {
        let claim: SignedSubmitterClaim = serde_json::from_value(raw)
            .map_err(|e| HubError::Internal(format!("corrupt submitter_claim json: {e}")))?;
        claims.push(claim);
    }
    Ok(claims)
}

/// Reads the advisory [`ComputeAokHead`] pointer for `account_id`.
pub async fn get_aok_head(
    pool: &PgPool,
    account_id: &str,
) -> Result<Option<ComputeAokHead>, HubError> {
    let row: Option<(String, Option<String>, DateTime<Utc>)> = sqlx::query_as(
        "SELECT key_id, prev_key_id, updated_at
         FROM compute_aok_head
         WHERE account_id = $1",
    )
    .bind(account_id)
    .fetch_optional(pool)
    .await?;
    Ok(row.map(|(key_id, prev_key_id, updated_at)| ComputeAokHead {
        key_id_b64: key_id,
        prev_key_id_b64: prev_key_id,
        updated_at: updated_at.to_rfc3339(),
    }))
}

/// Performs an optimistic CAS update on `compute_aok_head`.
///
/// - When `prev_key_id_b64` is `None`: inserts if absent, returns `409 Conflict` if a different
///   `key_id` already exists (idempotent if existing `key_id == req.key_id_b64` and `prev_key_id IS NULL`).
/// - When `prev_key_id_b64` is `Some(prev)`: updates iff current `key_id == prev`; idempotent if
///   current `key_id == req.key_id_b64` and `prev_key_id == Some(prev)`.
pub async fn put_aok_head(
    pool: &PgPool,
    account_id: &str,
    req: &UpdateAokHeadRequest,
) -> Result<ComputeAokHead, HubError> {
    if req.key_id_b64.trim().is_empty() || req.key_id_b64.len() > 64 {
        return Err(HubError::BadRequest("invalid key_id_b64".into()));
    }

    let mut tx = pool.begin().await?;
    match &req.prev_key_id_b64 {
        None => {
            let inserted: Option<(String, Option<String>, DateTime<Utc>)> = sqlx::query_as(
                "INSERT INTO compute_aok_head (account_id, key_id, prev_key_id, updated_at)
                 VALUES ($1, $2, NULL, now())
                 ON CONFLICT (account_id) DO NOTHING
                 RETURNING key_id, prev_key_id, updated_at",
            )
            .bind(account_id)
            .bind(&req.key_id_b64)
            .fetch_optional(&mut *tx)
            .await?;

            if let Some((key_id, prev_key_id, updated_at)) = inserted {
                tx.commit().await?;
                return Ok(ComputeAokHead {
                    key_id_b64: key_id,
                    prev_key_id_b64: prev_key_id,
                    updated_at: updated_at.to_rfc3339(),
                });
            }

            let existing: (String, Option<String>, DateTime<Utc>) = sqlx::query_as(
                "SELECT key_id, prev_key_id, updated_at
                 FROM compute_aok_head
                 WHERE account_id = $1",
            )
            .bind(account_id)
            .fetch_one(&mut *tx)
            .await?;
            tx.commit().await?;
            if existing.0 == req.key_id_b64 && existing.1.is_none() {
                return Ok(ComputeAokHead {
                    key_id_b64: existing.0,
                    prev_key_id_b64: existing.1,
                    updated_at: existing.2.to_rfc3339(),
                });
            }
            Err(HubError::Conflict(
                "compute_aok_head already initialized with a different key_id".into(),
            ))
        }
        Some(prev) => {
            let updated: Option<(String, Option<String>, DateTime<Utc>)> = sqlx::query_as(
                "UPDATE compute_aok_head
                 SET prev_key_id = key_id,
                     key_id = $2,
                     updated_at = now()
                 WHERE account_id = $1 AND key_id = $3
                 RETURNING key_id, prev_key_id, updated_at",
            )
            .bind(account_id)
            .bind(&req.key_id_b64)
            .bind(prev)
            .fetch_optional(&mut *tx)
            .await?;

            if let Some((key_id, prev_key_id, updated_at)) = updated {
                tx.commit().await?;
                return Ok(ComputeAokHead {
                    key_id_b64: key_id,
                    prev_key_id_b64: prev_key_id,
                    updated_at: updated_at.to_rfc3339(),
                });
            }

            let existing: Option<(String, Option<String>, DateTime<Utc>)> = sqlx::query_as(
                "SELECT key_id, prev_key_id, updated_at
                 FROM compute_aok_head
                 WHERE account_id = $1",
            )
            .bind(account_id)
            .fetch_optional(&mut *tx)
            .await?;
            tx.commit().await?;
            if let Some((key_id, prev_key_id, updated_at)) = existing
                && key_id == req.key_id_b64
                && prev_key_id.as_deref() == Some(prev.as_str())
            {
                return Ok(ComputeAokHead {
                    key_id_b64: key_id,
                    prev_key_id_b64: prev_key_id,
                    updated_at: updated_at.to_rfc3339(),
                });
            }
            Err(HubError::Conflict(
                "compute_aok_head CAS mismatch on prev_key_id".into(),
            ))
        }
    }
}
