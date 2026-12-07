//! Ephemeral opaque ciphertext CAS store on disk with Postgres TTL & quota tracking.

use std::path::{Path, PathBuf};
use std::time::Duration;

use chrono::{DateTime, Utc};
use compute_crypto::MAX_CHUNK_BYTES;
use sqlx::PgPool;
use tokio::fs;
use tokio::io::AsyncWriteExt;
use uuid::Uuid;

use crate::error::HubError;

/// Validates that `hash` is exactly 64 lowercase hexadecimal characters (BLAKE3 digest).
pub fn validate_blake3_hex(hash: &str) -> Result<(), HubError> {
    if hash.len() != 64 || !hash.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return Err(HubError::InvalidDigest);
    }
    Ok(())
}

/// Validates an optional job/CAS scope identifier (`1..=128` ASCII `[A-Za-z0-9_-]`).
pub fn validate_scope_id(scope: &str) -> Result<(), HubError> {
    if scope.is_empty()
        || scope.len() > 128
        || !scope
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    {
        return Err(HubError::BadRequest("Invalid CAS scope identifier.".into()));
    }
    Ok(())
}

/// Manages `<= 8 MiB` encrypted CAS objects on disk with a global byte quota and TTL.
#[derive(Clone, Debug)]
pub struct CasStore {
    root: PathBuf,
    max_bytes: u64,
    ttl: Duration,
}

impl CasStore {
    pub fn new(root: PathBuf, max_bytes: u64, ttl: Duration) -> Self {
        Self {
            root,
            max_bytes,
            ttl,
        }
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    fn object_path(&self, account_id: &str, scope: Option<&str>, blake3_hex: &str) -> PathBuf {
        // Hash account_id and scope into fixed hex folder names to prevent path traversal.
        let acct_dir = blake3::hash(account_id.as_bytes()).to_hex().to_string();
        match scope {
            Some(scope_id) => {
                let scope_dir = blake3::hash(scope_id.as_bytes()).to_hex().to_string();
                self.root
                    .join(acct_dir)
                    .join("scoped")
                    .join(scope_dir)
                    .join(blake3_hex)
            }
            None => self.root.join(acct_dir).join(blake3_hex),
        }
    }

    fn next_expiry(&self) -> DateTime<Utc> {
        let secs = i64::try_from(self.ttl.as_secs()).unwrap_or(7 * 24 * 3600);
        Utc::now() + chrono::Duration::seconds(secs)
    }

    /// Returns which digests from `digests` are missing from Hub storage (and refreshes TTL on hits).
    pub async fn find_missing(
        &self,
        pool: &PgPool,
        account_id: &str,
        digests: &[String],
    ) -> Result<Vec<String>, HubError> {
        self.find_missing_in_scope(pool, account_id, None, digests)
            .await
    }

    /// Scoped variant of [`CasStore::find_missing`] isolating encrypted blobs per job `scope`.
    pub async fn find_missing_in_scope(
        &self,
        pool: &PgPool,
        account_id: &str,
        scope: Option<&str>,
        digests: &[String],
    ) -> Result<Vec<String>, HubError> {
        if let Some(s) = scope {
            validate_scope_id(s)?;
        }
        for d in digests {
            validate_blake3_hex(d)?;
        }
        if digests.is_empty() {
            return Ok(Vec::new());
        }

        let rows: Vec<(String, String)> = match scope {
            Some(scope_id) => {
                sqlx::query_as(
                    "SELECT blake3_hash, disk_path
                     FROM cas_scoped_objects
                     WHERE account_id = $1
                       AND scope_id = $2
                       AND blake3_hash = ANY($3)
                       AND expires_at > now()",
                )
                .bind(account_id)
                .bind(scope_id)
                .bind(digests)
                .fetch_all(pool)
                .await?
            }
            None => {
                sqlx::query_as(
                    "SELECT blake3_hash, disk_path
                     FROM cas_objects
                     WHERE account_id = $1
                       AND blake3_hash = ANY($2)
                       AND expires_at > now()",
                )
                .bind(account_id)
                .bind(digests)
                .fetch_all(pool)
                .await?
            }
        };

        let mut present = Vec::with_capacity(rows.len());
        for (hash, disk_path) in rows {
            if fs::try_exists(&disk_path).await.unwrap_or(false) {
                present.push(hash);
            } else {
                // Clean up stale metadata if the underlying file disappeared.
                match scope {
                    Some(scope_id) => {
                        let _ = sqlx::query(
                            "DELETE FROM cas_scoped_objects
                             WHERE account_id = $1 AND scope_id = $2 AND blake3_hash = $3",
                        )
                        .bind(account_id)
                        .bind(scope_id)
                        .bind(&hash)
                        .execute(pool)
                        .await;
                    }
                    None => {
                        let _ = sqlx::query(
                            "DELETE FROM cas_objects WHERE account_id = $1 AND blake3_hash = $2",
                        )
                        .bind(account_id)
                        .bind(&hash)
                        .execute(pool)
                        .await;
                    }
                }
            }
        }

        if !present.is_empty() {
            match scope {
                Some(scope_id) => {
                    sqlx::query(
                        "UPDATE cas_scoped_objects
                         SET expires_at = $4
                         WHERE account_id = $1 AND scope_id = $2 AND blake3_hash = ANY($3)",
                    )
                    .bind(account_id)
                    .bind(scope_id)
                    .bind(&present)
                    .bind(self.next_expiry())
                    .execute(pool)
                    .await?;
                }
                None => {
                    sqlx::query(
                        "UPDATE cas_objects
                         SET expires_at = $3
                         WHERE account_id = $1 AND blake3_hash = ANY($2)",
                    )
                    .bind(account_id)
                    .bind(&present)
                    .bind(self.next_expiry())
                    .execute(pool)
                    .await?;
                }
            }
        }

        let missing = digests
            .iter()
            .filter(|d| !present.iter().any(|p| p == *d))
            .cloned()
            .collect();
        Ok(missing)
    }

    /// Stores an opaque encrypted chunk (`<= 8 MiB`) on disk and records its quota/TTL metadata.
    pub async fn put_chunk(
        &self,
        pool: &PgPool,
        account_id: &str,
        blake3_hex: &str,
        bytes: &[u8],
    ) -> Result<(), HubError> {
        self.put_chunk_in_scope(pool, account_id, None, blake3_hex, bytes)
            .await
    }

    /// Scoped variant of [`CasStore::put_chunk`] isolating encrypted blobs per job `scope`.
    pub async fn put_chunk_in_scope(
        &self,
        pool: &PgPool,
        account_id: &str,
        scope: Option<&str>,
        blake3_hex: &str,
        bytes: &[u8],
    ) -> Result<(), HubError> {
        if let Some(s) = scope {
            validate_scope_id(s)?;
        }
        validate_blake3_hex(blake3_hex)?;
        if bytes.len() > MAX_CHUNK_BYTES {
            return Err(HubError::PayloadTooLarge(
                "CAS chunk exceeds the 8 MiB maximum size.",
            ));
        }

        let size_i64 = i64::try_from(bytes.len())
            .map_err(|_| HubError::PayloadTooLarge("CAS chunk exceeds maximum size."))?;

        // Prepare and fsync the temp file before acquiring the Postgres quota lock so concurrent
        // uploads perform disk I/O in parallel and hold the advisory lock only for metadata checks.
        let dest = self.object_path(account_id, scope, blake3_hex);
        if let Some(parent) = dest.parent() {
            fs::create_dir_all(parent).await?;
        }
        let tmp_name = format!(".tmp-{blake3_hex}-{}", Uuid::new_v4());
        let tmp_path = dest.with_file_name(tmp_name);
        let write_result: std::io::Result<()> = async {
            let mut file = fs::File::create(&tmp_path).await?;
            file.write_all(bytes).await?;
            file.sync_all().await?;
            Ok(())
        }
        .await;
        if let Err(err) = write_result {
            let _ = fs::remove_file(&tmp_path).await;
            return Err(HubError::Io(err));
        }

        let db_result: Result<(), HubError> = async {
            let mut tx = pool.begin().await?;
            // Serialize quota accounting across concurrent uploads via an advisory transaction lock.
            sqlx::query("SELECT pg_advisory_xact_lock(hashtext('compute_cas_quota'))")
                .execute(&mut *tx)
                .await?;

            let existing_size: Option<i64> = match scope {
                Some(scope_id) => {
                    sqlx::query_scalar(
                        "SELECT size_bytes FROM cas_scoped_objects
                         WHERE account_id = $1 AND scope_id = $2 AND blake3_hash = $3",
                    )
                    .bind(account_id)
                    .bind(scope_id)
                    .bind(blake3_hex)
                    .fetch_optional(&mut *tx)
                    .await?
                }
                None => sqlx::query_scalar(
                    "SELECT size_bytes FROM cas_objects WHERE account_id = $1 AND blake3_hash = $2",
                )
                .bind(account_id)
                .bind(blake3_hex)
                .fetch_optional(&mut *tx)
                .await?,
            };

            let total_used: i64 = sqlx::query_scalar(
                "SELECT (
                     COALESCE((SELECT SUM(size_bytes) FROM cas_objects), 0)
                     + COALESCE((SELECT SUM(size_bytes) FROM cas_scoped_objects), 0)
                 )::BIGINT",
            )
            .fetch_one(&mut *tx)
            .await?;

            let existing_u64 = existing_size
                .and_then(|v| u64::try_from(v).ok())
                .unwrap_or(0);
            let total_u64 = u64::try_from(total_used).unwrap_or(0);
            let projected = total_u64
                .saturating_sub(existing_u64)
                .saturating_add(bytes.len() as u64);
            if projected > self.max_bytes {
                return Err(HubError::CasQuotaExceeded);
            }

            fs::rename(&tmp_path, &dest).await.map_err(HubError::Io)?;

            let disk_path = dest.to_string_lossy().into_owned();
            let expiry = self.next_expiry();
            match scope {
                Some(scope_id) => {
                    sqlx::query(
                        "INSERT INTO cas_scoped_objects (account_id, scope_id, blake3_hash, size_bytes, expires_at, disk_path)
                         VALUES ($1, $2, $3, $4, $5, $6)
                         ON CONFLICT (account_id, scope_id, blake3_hash) DO UPDATE
                         SET size_bytes = EXCLUDED.size_bytes,
                             expires_at = EXCLUDED.expires_at,
                             disk_path = EXCLUDED.disk_path",
                    )
                    .bind(account_id)
                    .bind(scope_id)
                    .bind(blake3_hex)
                    .bind(size_i64)
                    .bind(expiry)
                    .bind(disk_path)
                    .execute(&mut *tx)
                    .await?;
                }
                None => {
                    sqlx::query(
                        "INSERT INTO cas_objects (account_id, blake3_hash, size_bytes, expires_at, disk_path)
                         VALUES ($1, $2, $3, $4, $5)
                         ON CONFLICT (account_id, blake3_hash) DO UPDATE
                         SET size_bytes = EXCLUDED.size_bytes,
                             expires_at = EXCLUDED.expires_at,
                             disk_path = EXCLUDED.disk_path",
                    )
                    .bind(account_id)
                    .bind(blake3_hex)
                    .bind(size_i64)
                    .bind(expiry)
                    .bind(disk_path)
                    .execute(&mut *tx)
                    .await?;
                }
            }

            tx.commit().await?;
            Ok(())
        }
        .await;

        if let Err(err) = db_result {
            let _ = fs::remove_file(&tmp_path).await;
            return Err(err);
        }
        Ok(())
    }

    /// Reads an opaque encrypted chunk for `account_id`.
    pub async fn get_chunk(
        &self,
        pool: &PgPool,
        account_id: &str,
        blake3_hex: &str,
    ) -> Result<Vec<u8>, HubError> {
        self.get_chunk_in_scope(pool, account_id, None, blake3_hex)
            .await
    }

    /// Scoped variant of [`CasStore::get_chunk`] with unscoped backwards-compatibility lookup.
    pub async fn get_chunk_in_scope(
        &self,
        pool: &PgPool,
        account_id: &str,
        scope: Option<&str>,
        blake3_hex: &str,
    ) -> Result<Vec<u8>, HubError> {
        if let Some(s) = scope {
            validate_scope_id(s)?;
        }
        validate_blake3_hex(blake3_hex)?;

        let disk_path: Option<String> = match scope {
            Some(scope_id) => {
                let scoped: Option<String> = sqlx::query_scalar(
                    "SELECT disk_path FROM cas_scoped_objects
                     WHERE account_id = $1
                       AND scope_id = $2
                       AND blake3_hash = $3
                       AND expires_at > now()",
                )
                .bind(account_id)
                .bind(scope_id)
                .bind(blake3_hex)
                .fetch_optional(pool)
                .await?;
                if scoped.is_some() {
                    scoped
                } else {
                    sqlx::query_scalar(
                        "SELECT disk_path FROM cas_objects
                         WHERE account_id = $1
                           AND blake3_hash = $2
                           AND expires_at > now()",
                    )
                    .bind(account_id)
                    .bind(blake3_hex)
                    .fetch_optional(pool)
                    .await?
                }
            }
            None => {
                let legacy: Option<String> = sqlx::query_scalar(
                    "SELECT disk_path FROM cas_objects
                     WHERE account_id = $1
                       AND blake3_hash = $2
                       AND expires_at > now()",
                )
                .bind(account_id)
                .bind(blake3_hex)
                .fetch_optional(pool)
                .await?;
                if legacy.is_some() {
                    legacy
                } else {
                    sqlx::query_scalar(
                        "SELECT disk_path FROM cas_scoped_objects
                         WHERE account_id = $1
                           AND blake3_hash = $2
                           AND expires_at > now()
                         ORDER BY expires_at DESC
                         LIMIT 1",
                    )
                    .bind(account_id)
                    .bind(blake3_hex)
                    .fetch_optional(pool)
                    .await?
                }
            }
        };

        let path = disk_path.ok_or(HubError::NotFound)?;
        match fs::read(&path).await {
            Ok(bytes) => Ok(bytes),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Err(HubError::NotFound),
            Err(err) => Err(HubError::Io(err)),
        }
    }

    /// Refreshes TTL on chunks referenced by a newly submitted job manifest.
    pub async fn touch_chunks(
        &self,
        pool: &PgPool,
        account_id: &str,
        scope: Option<&str>,
        digests: &[String],
    ) -> Result<(), HubError> {
        if digests.is_empty() {
            return Ok(());
        }
        if let Some(s) = scope {
            validate_scope_id(s)?;
        }
        let expiry = self.next_expiry();
        if let Some(scope_id) = scope {
            sqlx::query(
                "UPDATE cas_scoped_objects SET expires_at = GREATEST(expires_at, $4)
                 WHERE account_id = $1 AND scope_id = $2 AND blake3_hash = ANY($3)",
            )
            .bind(account_id)
            .bind(scope_id)
            .bind(digests)
            .bind(expiry)
            .execute(pool)
            .await?;
        }
        sqlx::query(
            "UPDATE cas_objects SET expires_at = GREATEST(expires_at, $3)
             WHERE account_id = $1 AND blake3_hash = ANY($2)",
        )
        .bind(account_id)
        .bind(digests)
        .bind(expiry)
        .execute(pool)
        .await?;
        Ok(())
    }

    /// Deletes expired CAS objects from Postgres and removes their files on disk.
    pub async fn sweep_expired(&self, pool: &PgPool) -> Result<u64, HubError> {
        let legacy_rows: Vec<(String, String, String)> = sqlx::query_as(
            "DELETE FROM cas_objects
             WHERE expires_at <= now()
             RETURNING account_id, blake3_hash, disk_path",
        )
        .fetch_all(pool)
        .await?;
        let scoped_rows: Vec<(String, String, String)> = sqlx::query_as(
            "DELETE FROM cas_scoped_objects
             WHERE expires_at <= now()
             RETURNING account_id, blake3_hash, disk_path",
        )
        .fetch_all(pool)
        .await?;

        let count = (legacy_rows.len() + scoped_rows.len()) as u64;
        for (_, _, path) in legacy_rows.into_iter().chain(scoped_rows) {
            match fs::remove_file(&path).await {
                Ok(()) => {}
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                Err(err) => {
                    tracing::warn!(path = %path, error = %err, "failed to remove expired CAS file")
                }
            }
        }
        Ok(count)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blake3_hex_validation_requires_64_lowercase_hex_chars() {
        assert!(validate_blake3_hex(&"a".repeat(64)).is_ok());
        assert!(validate_blake3_hex(&"0123456789abcdef".repeat(4)).is_ok());
        assert!(validate_blake3_hex(&"A".repeat(64)).is_err());
        assert!(validate_blake3_hex(&"a".repeat(63)).is_err());
        assert!(validate_blake3_hex("../etc/passwd").is_err());
    }
}
