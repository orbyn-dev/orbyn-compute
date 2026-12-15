//! Postgres-backed single-use 60-second machine pairing codes.
//!
//! Only `BLAKE3` hashes of normalized Crockford Base32 codes are stored in
//! Postgres so a database snapshot never discloses unredeemed plaintext codes.

use std::net::IpAddr;

use chrono::{Duration, Utc};
use compute_contracts::{
    CreatePairingCodeRequest, CreatePairingCodeResponse, RedeemPairingCodeResponse,
};
use sqlx::{PgPool, Row};
use url::Url;

use crate::error::HubError;

const PAIRING_TTL_SECS: i64 = 60;
const CROCKFORD_ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
const PAIRING_HASH_DOMAIN: &str = "orbyn-pairing-v1:";
const MAX_URL_LEN: usize = 512;
const MAX_EMAIL_LEN: usize = 320;
const MAX_NAME_LEN: usize = 128;

/// Generates a random 8-character Crockford Base32 pairing code (`XXXX-XXXX`)
/// with 40 bits of OS cryptographic entropy.
pub fn generate_pairing_code() -> Result<String, HubError> {
    let mut raw = [0u8; 5];
    getrandom::fill(&mut raw)
        .map_err(|e| HubError::Internal(format!("OS RNG failure generating pairing code: {e}")))?;

    // 5 bytes = 40 bits = 8 exact 5-bit Crockford Base32 characters (zero modulo bias).
    let mut packed: u64 = 0;
    for byte in raw {
        packed = (packed << 8) | u64::from(byte);
    }

    let mut out = String::with_capacity(9);
    for idx in 0..8 {
        if idx == 4 {
            out.push('-');
        }
        let shift = 35 - (idx * 5);
        let symbol = ((packed >> shift) & 0x1F) as usize;
        out.push(char::from(CROCKFORD_ALPHABET[symbol]));
    }
    Ok(out)
}

/// Normalizes a user-entered pairing code (`XXXX-XXXX`, case/hyphen/whitespace insensitive).
pub fn normalize_pairing_code(raw: &str) -> Option<String> {
    let mut normalized = String::with_capacity(8);
    for ch in raw.chars() {
        if ch == '-' || ch.is_whitespace() {
            continue;
        }
        let upper = ch.to_ascii_uppercase();
        let mapped = match upper {
            'O' => '0',
            'I' | 'L' => '1',
            other => other,
        };
        if !mapped.is_ascii() || !CROCKFORD_ALPHABET.contains(&(mapped as u8)) {
            return None;
        }
        normalized.push(mapped);
        if normalized.len() > 8 {
            return None;
        }
    }
    if normalized.len() == 8 {
        Some(normalized)
    } else {
        None
    }
}

/// Computes the domain-separated BLAKE3 hex digest persisted in `pairing_codes`.
pub fn hash_pairing_code(normalized_code: &str) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(PAIRING_HASH_DOMAIN.as_bytes());
    hasher.update(normalized_code.as_bytes());
    hasher.finalize().to_hex().to_string()
}

const SHELL_METACHARS: &[char] = &[
    '\'', '"', '`', '$', ';', '&', '|', '<', '>', '(', ')', '{', '}', '\\', '*', '?', '!', '~', '#',
];

fn validate_http_url(kind: &str, raw: &str) -> Result<String, HubError> {
    let trimmed = raw.trim().trim_end_matches('/');
    if trimmed.is_empty() || trimmed.len() > MAX_URL_LEN {
        return Err(HubError::BadRequest(format!(
            "{kind} must be between 1 and {MAX_URL_LEN} characters."
        )));
    }
    if trimmed
        .chars()
        .any(|c| c.is_whitespace() || c.is_control() || SHELL_METACHARS.contains(&c))
    {
        return Err(HubError::BadRequest(format!(
            "{kind} contains invalid characters."
        )));
    }
    let parsed = Url::parse(trimmed)
        .map_err(|_| HubError::BadRequest(format!("{kind} is not a valid URL.")))?;
    let Some(host) = parsed.host_str() else {
        return Err(HubError::BadRequest(format!("{kind} is missing a host.")));
    };
    let clean = parsed.username().is_empty()
        && parsed.password().is_none()
        && parsed.query().is_none()
        && parsed.fragment().is_none()
        && parsed.path() == "/";
    if !clean {
        return Err(HubError::BadRequest(format!(
            "{kind} must be a clean origin URL with no path, userinfo, query, or fragment."
        )));
    }
    let bare_host = host.trim_start_matches('[').trim_end_matches(']');
    let is_loopback = bare_host.eq_ignore_ascii_case("localhost")
        || bare_host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback());
    let scheme_ok = parsed.scheme() == "https" || (parsed.scheme() == "http" && is_loopback);
    if !scheme_ok {
        return Err(HubError::BadRequest(format!(
            "{kind} must use https:// (or http:// only for loopback hosts)."
        )));
    }
    Ok(parsed.as_str().trim_end_matches('/').to_owned())
}

/// Creates a 60-second single-use pairing code and stores only its BLAKE3 hash.
pub async fn create_pairing_code(
    pool: &PgPool,
    account_id: &str,
    req: &CreatePairingCodeRequest,
) -> Result<CreatePairingCodeResponse, HubError> {
    let email = req.account_email.trim().to_ascii_lowercase();
    if email.is_empty() || email.len() > MAX_EMAIL_LEN || !email.contains('@') {
        return Err(HubError::BadRequest(
            "account_email must be a valid email address.".into(),
        ));
    }
    let engine_url = validate_http_url("engine_url", &req.engine_url)?;
    let hub_url = validate_http_url("hub_url", &req.hub_url)?;
    let suggested_name = match req
        .suggested_name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(name) => {
            if name.len() > MAX_NAME_LEN || name.chars().any(|c| c.is_control()) {
                return Err(HubError::BadRequest(format!(
                    "suggested_name must be 1..={MAX_NAME_LEN} printable characters."
                )));
            }
            Some(name.to_string())
        }
        None => None,
    };

    // Opportunistically prune old expired rows so the table stays tiny.
    sqlx::query("DELETE FROM pairing_codes WHERE expires_at <= NOW() - INTERVAL '5 minutes'")
        .execute(pool)
        .await?;

    let code = generate_pairing_code()?;
    let normalized = normalize_pairing_code(&code)
        .ok_or_else(|| HubError::Internal("generated pairing code failed normalization".into()))?;
    let code_hash = hash_pairing_code(&normalized);
    let expires_at = Utc::now() + Duration::seconds(PAIRING_TTL_SECS);

    sqlx::query(
        r#"
        INSERT INTO pairing_codes (
            code_hash, account_id, account_email, engine_url, hub_url, suggested_name, expires_at
        ) VALUES ($1, $2, $3, $4, $5, $6, $7)
        "#,
    )
    .bind(&code_hash)
    .bind(account_id)
    .bind(&email)
    .bind(&engine_url)
    .bind(&hub_url)
    .bind(&suggested_name)
    .bind(expires_at)
    .execute(pool)
    .await?;

    let cli_command = pairing_command(&code, &hub_url);
    Ok(CreatePairingCodeResponse {
        code,
        expires_at_unix_ms: expires_at.timestamp_millis(),
        cli_command,
    })
}

/// Explicit client mode also protects users of older CLIs that default to sharing.
fn pairing_command(code: &str, hub_url: &str) -> String {
    let url = if hub_url.contains(['[', ']']) {
        format!("'{hub_url}'")
    } else {
        hub_url.to_owned()
    };
    format!("orbyn-compute pair --code {code} --hub {url} --role client")
}

/// Atomically redeems a pairing code once while `redeemed_at IS NULL AND expires_at > NOW()`.
pub async fn redeem_pairing_code(
    pool: &PgPool,
    raw_code: &str,
) -> Result<RedeemPairingCodeResponse, HubError> {
    let normalized = normalize_pairing_code(raw_code).ok_or_else(|| {
        HubError::BadRequest("Pairing code must be 8 characters formatted as XXXX-XXXX.".into())
    })?;
    let code_hash = hash_pairing_code(&normalized);

    let redeemed = sqlx::query(
        r#"
        UPDATE pairing_codes
        SET redeemed_at = NOW()
        WHERE code_hash = $1
          AND redeemed_at IS NULL
          AND expires_at > NOW()
        RETURNING account_email, engine_url, hub_url, suggested_name
        "#,
    )
    .bind(&code_hash)
    .fetch_optional(pool)
    .await?;

    if let Some(row) = redeemed {
        return Ok(RedeemPairingCodeResponse {
            account_email: row.try_get("account_email")?,
            engine_url: row.try_get("engine_url")?,
            hub_url: row.try_get("hub_url")?,
            suggested_name: row.try_get("suggested_name")?,
        });
    }

    let existing = sqlx::query(
        r#"
        SELECT
            redeemed_at IS NOT NULL AS is_redeemed,
            expires_at <= NOW() AS is_expired
        FROM pairing_codes
        WHERE code_hash = $1
        "#,
    )
    .bind(&code_hash)
    .fetch_optional(pool)
    .await?;

    match existing {
        Some(row) => {
            let is_redeemed: bool = row.try_get("is_redeemed")?;
            if is_redeemed {
                Err(HubError::Gone("Pairing code has already been redeemed."))
            } else {
                Err(HubError::Gone("Pairing code has expired."))
            }
        }
        None => Err(HubError::NotFound),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generated_commands_choose_client_for_dns_and_ipv6() {
        for (url, quoted) in [
            ("https://compute.orbyn.dev", "https://compute.orbyn.dev"),
            ("http://[::1]:8080", "'http://[::1]:8080'"),
        ] {
            assert_eq!(
                pairing_command("ABCD-2345", url),
                format!("orbyn-compute pair --code ABCD-2345 --hub {quoted} --role client")
            );
        }
    }

    #[test]
    fn generates_crockford_8char_code_and_normalizes_uniformly() {
        let code = generate_pairing_code().expect("generate code");
        assert_eq!(code.len(), 9);
        assert_eq!(&code[4..5], "-");

        let upper = normalize_pairing_code(&code).expect("normalize exact");
        let lower = normalize_pairing_code(&format!("  {}  ", code.to_lowercase()))
            .expect("normalize lowercase");
        assert_eq!(upper, lower);
        assert_ne!(hash_pairing_code(&upper), upper);
    }

    #[test]
    fn rejects_invalid_codes() {
        assert_eq!(normalize_pairing_code(""), None);
        assert_eq!(normalize_pairing_code("ABC-DEF"), None);
        assert_eq!(normalize_pairing_code("ABCD-EFGH-I"), None);
        assert_eq!(normalize_pairing_code("ABCD-EFGU"), None); // 'U' is not in Crockford Base32
        assert_eq!(normalize_pairing_code("ŁBCD-EFGH"), None); // non-ASCII multi-byte must fail
        assert_eq!(normalize_pairing_code("ABĆD-EFGH"), None);
    }

    #[test]
    fn validates_pairing_urls_strictly() {
        assert_eq!(
            validate_http_url("hub_url", "https://compute.orbyn.dev/").expect("https"),
            "https://compute.orbyn.dev"
        );
        assert_eq!(
            validate_http_url("hub_url", "http://127.0.0.1:8080/").expect("loopback v4"),
            "http://127.0.0.1:8080"
        );
        assert_eq!(
            validate_http_url("hub_url", "http://[::1]:8080/").expect("loopback v6"),
            "http://[::1]:8080"
        );
        assert_eq!(
            validate_http_url("hub_url", "http://localhost:8080").expect("localhost"),
            "http://localhost:8080"
        );

        assert!(validate_http_url("hub_url", "http://compute.example.com").is_err());
        assert!(validate_http_url("hub_url", "https://user:pass@orbyn.dev").is_err());
        assert!(validate_http_url("hub_url", "https://orbyn.dev/path").is_err());
        assert!(validate_http_url("hub_url", "https://orbyn.dev?x=1").is_err());
        assert!(validate_http_url("hub_url", "https://orbyn.dev;rm").is_err());
    }
}
