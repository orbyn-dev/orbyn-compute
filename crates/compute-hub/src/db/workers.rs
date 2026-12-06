//! Scoped compute-only worker certificate persistence and revocation.

use chrono::{DateTime, SecondsFormat, Utc};
use compute_contracts::{ScopedWorkerCert, ScopedWorkerView};
use sqlx::PgPool;

use crate::error::HubError;

/// Active scoped compute-only worker row loaded from `scoped_workers`.
#[derive(Clone, Debug)]
pub struct ScopedWorkerRecord {
    pub worker_device_id: String,
    pub account_id: String,
    pub issuer_device_id: String,
    pub worker_signing_key_b64: String,
    pub worker_agreement_key_b64: String,
    pub issuer_signing_key_b64: String,
    pub cert: ScopedWorkerCert,
    pub expires_at: DateTime<Utc>,
}

/// Inserts or refreshes a verified [`ScopedWorkerCert`] for `cert.account_id`.
pub async fn register_scoped_worker(
    pool: &PgPool,
    cert: &ScopedWorkerCert,
) -> Result<ScopedWorkerView, HubError> {
    let existing_worker_acct: Option<String> =
        sqlx::query_scalar("SELECT account_id FROM scoped_workers WHERE worker_device_id = $1")
            .bind(&cert.worker_device_id)
            .fetch_optional(pool)
            .await?;
    if let Some(acct) = existing_worker_acct
        && acct != cert.account_id
    {
        return Err(HubError::Unauthorized);
    }

    let existing_node_acct: Option<String> =
        sqlx::query_scalar("SELECT account_id FROM nodes WHERE device_id = $1")
            .bind(&cert.worker_device_id)
            .fetch_optional(pool)
            .await?;
    if let Some(acct) = existing_node_acct
        && acct != cert.account_id
    {
        return Err(HubError::Unauthorized);
    }

    let expires_at = DateTime::<Utc>::from_timestamp(cert.expires_at_unix, 0)
        .ok_or_else(|| HubError::BadRequest("invalid scoped worker expires_at_unix".into()))?;
    let cert_json = serde_json::to_value(cert)
        .map_err(|e| HubError::Internal(format!("failed to serialize scoped cert: {e}")))?;

    let res = sqlx::query(
        "INSERT INTO scoped_workers (
             worker_device_id, account_id, issuer_device_id,
             worker_signing_key_b64, worker_agreement_key_b64, issuer_signing_key_b64,
             cert_json, expires_at, revoked_at
         )
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, NULL)
         ON CONFLICT (worker_device_id) DO UPDATE
         SET issuer_device_id = EXCLUDED.issuer_device_id,
             worker_signing_key_b64 = EXCLUDED.worker_signing_key_b64,
             worker_agreement_key_b64 = EXCLUDED.worker_agreement_key_b64,
             issuer_signing_key_b64 = EXCLUDED.issuer_signing_key_b64,
             cert_json = EXCLUDED.cert_json,
             expires_at = EXCLUDED.expires_at,
             revoked_at = NULL
         WHERE scoped_workers.account_id = EXCLUDED.account_id",
    )
    .bind(&cert.worker_device_id)
    .bind(&cert.account_id)
    .bind(&cert.issuer_device_id)
    .bind(&cert.worker_signing_key_b64)
    .bind(&cert.worker_agreement_key_b64)
    .bind(&cert.issuer_signing_key_b64)
    .bind(cert_json)
    .bind(expires_at)
    .execute(pool)
    .await?;
    if res.rows_affected() == 0 {
        return Err(HubError::Unauthorized);
    }

    Ok(ScopedWorkerView {
        worker_device_id: cert.worker_device_id.clone(),
        issuer_device_id: cert.issuer_device_id.clone(),
        scopes: cert.scopes.clone(),
        expires_at: expires_at.to_rfc3339_opts(SecondsFormat::Millis, true),
        revoked: false,
        cert: Some(cert.clone()),
    })
}

/// Loads an active (`revoked_at IS NULL AND expires_at > now()`) scoped worker for `(worker_device_id, account_id)`.
pub async fn get_active_scoped_worker(
    pool: &PgPool,
    worker_device_id: &str,
    account_id: &str,
) -> Result<Option<ScopedWorkerRecord>, HubError> {
    #[derive(sqlx::FromRow)]
    struct Row {
        worker_device_id: String,
        account_id: String,
        issuer_device_id: String,
        worker_signing_key_b64: String,
        worker_agreement_key_b64: String,
        issuer_signing_key_b64: String,
        cert_json: serde_json::Value,
        expires_at: DateTime<Utc>,
    }

    let row: Option<Row> = sqlx::query_as(
        "SELECT worker_device_id, account_id, issuer_device_id,
                worker_signing_key_b64, worker_agreement_key_b64, issuer_signing_key_b64,
                cert_json, expires_at
         FROM scoped_workers
         WHERE worker_device_id = $1
           AND account_id = $2
           AND revoked_at IS NULL
           AND expires_at > now()",
    )
    .bind(worker_device_id)
    .bind(account_id)
    .fetch_optional(pool)
    .await?;

    let Some(r) = row else {
        return Ok(None);
    };
    let cert: ScopedWorkerCert = serde_json::from_value(r.cert_json)
        .map_err(|e| HubError::Internal(format!("invalid scoped_workers.cert_json: {e}")))?;
    Ok(Some(ScopedWorkerRecord {
        worker_device_id: r.worker_device_id,
        account_id: r.account_id,
        issuer_device_id: r.issuer_device_id,
        worker_signing_key_b64: r.worker_signing_key_b64,
        worker_agreement_key_b64: r.worker_agreement_key_b64,
        issuer_signing_key_b64: r.issuer_signing_key_b64,
        cert,
        expires_at: r.expires_at,
    }))
}

/// Lists scoped workers registered for `account_id`.
pub async fn list_scoped_workers(
    pool: &PgPool,
    account_id: &str,
) -> Result<Vec<ScopedWorkerView>, HubError> {
    #[derive(sqlx::FromRow)]
    struct Row {
        worker_device_id: String,
        issuer_device_id: String,
        cert_json: serde_json::Value,
        expires_at: DateTime<Utc>,
        revoked_at: Option<DateTime<Utc>>,
    }

    let rows: Vec<Row> = sqlx::query_as(
        "SELECT worker_device_id, issuer_device_id, cert_json, expires_at, revoked_at
         FROM scoped_workers
         WHERE account_id = $1
         ORDER BY created_at DESC, worker_device_id ASC",
    )
    .bind(account_id)
    .fetch_all(pool)
    .await?;

    let mut out = Vec::with_capacity(rows.len());
    for r in rows {
        let cert: ScopedWorkerCert = serde_json::from_value(r.cert_json)
            .map_err(|e| HubError::Internal(format!("invalid scoped_workers.cert_json: {e}")))?;
        out.push(ScopedWorkerView {
            worker_device_id: r.worker_device_id,
            issuer_device_id: r.issuer_device_id,
            scopes: cert.scopes.clone(),
            expires_at: r.expires_at.to_rfc3339_opts(SecondsFormat::Millis, true),
            revoked: r.revoked_at.is_some(),
            cert: Some(cert),
        });
    }
    Ok(out)
}

/// Marks a scoped worker revoked (`revoked_at = now()`) for `account_id`.
pub async fn revoke_scoped_worker(
    pool: &PgPool,
    account_id: &str,
    worker_device_id: &str,
) -> Result<(), HubError> {
    let res = sqlx::query(
        "UPDATE scoped_workers
         SET revoked_at = COALESCE(revoked_at, now())
         WHERE worker_device_id = $1 AND account_id = $2",
    )
    .bind(worker_device_id)
    .bind(account_id)
    .execute(pool)
    .await?;
    if res.rows_affected() == 0 {
        return Err(HubError::NotFound);
    }
    Ok(())
}
