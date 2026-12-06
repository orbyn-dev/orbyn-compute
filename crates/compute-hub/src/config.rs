//! Environment-driven configuration for `compute-hub`.

use std::fmt;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;
use thiserror::Error;

const DEFAULT_CAS_DIR: &str = "/var/lib/orbyn-compute-hub/cas";
const DEFAULT_CAS_MAX_BYTES: u64 = 50 * 1024 * 1024 * 1024; // 50 GiB
const DEFAULT_CAS_TTL_SECS: u64 = 7 * 24 * 3600; // 7 days
const DEFAULT_DB_POOL_SIZE: u32 = 16;
const DEFAULT_STARTUP_GRACE_SECS: u64 = 45;
const DEFAULT_ENGINE_OUTAGE_GRACE_SECS: u64 = 120;
const DEFAULT_LEASE_TTL_SECS: u64 = 30;
const DEFAULT_SWEEP_INTERVAL_MS: u64 = 2_000;
const DEFAULT_WS_PING_SECS: u64 = 30;
const DEFAULT_WS_IDLE_SECS: u64 = 90;
const DEFAULT_SESSION_RECHECK_SECS: u64 = 30;
const DEFAULT_MAX_QUEUED_JOBS: u32 = 64;
const MAX_QUEUED_JOBS_LIMIT: u32 = 10_000;

/// Configuration errors raised by [`HubConfig::from_env`] / [`HubConfig::from_lookup`].
#[derive(Debug, Error, PartialEq, Eq)]
pub enum ConfigError {
    #[error("COMPUTE_DATABASE_URL (or DATABASE_URL) must be set")]
    MissingDatabaseUrl,
    #[error("ORBYN_ENGINE_INTERNAL_URL must be set (e.g. http://server:8082)")]
    MissingEngineInternalUrl,
    #[error("COMPUTE_BIND is not a valid socket address (e.g. 0.0.0.0:8080)")]
    InvalidBind,
    #[error("invalid positive integer for {0}")]
    InvalidInteger(&'static str),
}

/// Runtime settings for the Compute Hub server and background scheduler.
#[derive(Clone, PartialEq, Eq)]
pub struct HubConfig {
    pub database_url: String,
    pub database_pool_size: u32,
    pub bind: SocketAddr,
    pub engine_internal_url: String,
    pub engine_internal_token: Option<String>,
    pub cas_dir: PathBuf,
    pub cas_max_bytes: u64,
    pub cas_ttl_secs: u64,
    pub allowed_origins: Vec<String>,
    pub client_ip_header: Option<String>,
    pub startup_grace_secs: u64,
    pub engine_outage_grace_secs: u64,
    pub lease_ttl_secs: u64,
    pub sweep_interval_ms: u64,
    pub ws_ping_secs: u64,
    pub ws_idle_secs: u64,
    pub session_recheck_secs: u64,
    pub max_queued_jobs: u32,
    pub web_dist_dir: Option<PathBuf>,
}

impl fmt::Debug for HubConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HubConfig")
            .field("database_url", &"(hidden)")
            .field("database_pool_size", &self.database_pool_size)
            .field("bind", &self.bind)
            .field("engine_internal_url", &self.engine_internal_url)
            .field(
                "engine_internal_token",
                &self.engine_internal_token.as_ref().map(|_| "(hidden)"),
            )
            .field("cas_dir", &self.cas_dir)
            .field("cas_max_bytes", &self.cas_max_bytes)
            .field("cas_ttl_secs", &self.cas_ttl_secs)
            .field("allowed_origins", &self.allowed_origins)
            .field("client_ip_header", &self.client_ip_header)
            .field("startup_grace_secs", &self.startup_grace_secs)
            .field("engine_outage_grace_secs", &self.engine_outage_grace_secs)
            .field("lease_ttl_secs", &self.lease_ttl_secs)
            .field("sweep_interval_ms", &self.sweep_interval_ms)
            .field("ws_ping_secs", &self.ws_ping_secs)
            .field("ws_idle_secs", &self.ws_idle_secs)
            .field("session_recheck_secs", &self.session_recheck_secs)
            .field("max_queued_jobs", &self.max_queued_jobs)
            .field("web_dist_dir", &self.web_dist_dir)
            .finish()
    }
}

impl HubConfig {
    /// Reads configuration from process environment variables.
    pub fn from_env() -> Result<Self, ConfigError> {
        Self::from_lookup(|name| std::env::var(name).ok())
    }

    /// Reads configuration from an arbitrary variable lookup function (for tests).
    pub fn from_lookup<F>(lookup: F) -> Result<Self, ConfigError>
    where
        F: Fn(&str) -> Option<String>,
    {
        let non_empty = |name: &str| {
            lookup(name)
                .map(|v| v.trim().to_owned())
                .filter(|v| !v.is_empty())
        };

        let database_url = non_empty("COMPUTE_DATABASE_URL")
            .or_else(|| non_empty("DATABASE_URL"))
            .ok_or(ConfigError::MissingDatabaseUrl)?;

        let engine_internal_url =
            non_empty("ORBYN_ENGINE_INTERNAL_URL").ok_or(ConfigError::MissingEngineInternalUrl)?;

        let bind: SocketAddr = non_empty("COMPUTE_BIND")
            .unwrap_or_else(|| "0.0.0.0:8080".to_owned())
            .parse()
            .map_err(|_| ConfigError::InvalidBind)?;

        let database_pool_size = parse_u32(
            non_empty("COMPUTE_DATABASE_POOL_SIZE"),
            DEFAULT_DB_POOL_SIZE,
            "COMPUTE_DATABASE_POOL_SIZE",
        )?;

        let cas_dir = non_empty("COMPUTE_CAS_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(DEFAULT_CAS_DIR));

        let cas_max_bytes = parse_u64(
            non_empty("COMPUTE_CAS_MAX_BYTES"),
            DEFAULT_CAS_MAX_BYTES,
            "COMPUTE_CAS_MAX_BYTES",
        )?;

        let cas_ttl_secs = parse_u64(
            non_empty("COMPUTE_CAS_TTL_SECS"),
            DEFAULT_CAS_TTL_SECS,
            "COMPUTE_CAS_TTL_SECS",
        )?;

        let mut allowed_origins = Vec::new();
        for env_name in ["COMPUTE_CORS_ORIGINS", "COMPUTE_ALLOWED_ORIGINS"] {
            if let Some(raw) = non_empty(env_name) {
                for origin in raw
                    .split(',')
                    .map(|s| s.trim().trim_end_matches('/'))
                    .filter(|s| !s.is_empty())
                {
                    if !allowed_origins.iter().any(|existing| existing == origin) {
                        allowed_origins.push(origin.to_owned());
                    }
                }
            }
        }

        let web_dist_dir = non_empty("COMPUTE_WEB_DIST_DIR").map(PathBuf::from);

        let client_ip_header = non_empty("COMPUTE_CLIENT_IP_HEADER");
        let engine_internal_token = non_empty("ORBYN_ENGINE_INTERNAL_TOKEN");

        let startup_grace_secs = parse_u64(
            non_empty("COMPUTE_STARTUP_GRACE_SECS"),
            DEFAULT_STARTUP_GRACE_SECS,
            "COMPUTE_STARTUP_GRACE_SECS",
        )?;
        let engine_outage_grace_secs = parse_u64(
            non_empty("COMPUTE_ENGINE_OUTAGE_GRACE_SECS"),
            DEFAULT_ENGINE_OUTAGE_GRACE_SECS,
            "COMPUTE_ENGINE_OUTAGE_GRACE_SECS",
        )?;
        let lease_ttl_secs = parse_u64(
            non_empty("COMPUTE_LEASE_TTL_SECS"),
            DEFAULT_LEASE_TTL_SECS,
            "COMPUTE_LEASE_TTL_SECS",
        )?;
        let sweep_interval_ms = parse_u64(
            non_empty("COMPUTE_SWEEP_INTERVAL_MS"),
            DEFAULT_SWEEP_INTERVAL_MS,
            "COMPUTE_SWEEP_INTERVAL_MS",
        )?;
        let ws_ping_secs = parse_u64(
            non_empty("COMPUTE_WS_PING_SECS"),
            DEFAULT_WS_PING_SECS,
            "COMPUTE_WS_PING_SECS",
        )?;
        let ws_idle_secs = parse_u64(
            non_empty("COMPUTE_WS_IDLE_SECS"),
            DEFAULT_WS_IDLE_SECS,
            "COMPUTE_WS_IDLE_SECS",
        )?;
        let session_recheck_secs = parse_u64(
            non_empty("COMPUTE_SESSION_RECHECK_SECS"),
            DEFAULT_SESSION_RECHECK_SECS,
            "COMPUTE_SESSION_RECHECK_SECS",
        )?;
        let max_queued_jobs = parse_u32(
            non_empty("COMPUTE_MAX_QUEUED_JOBS"),
            DEFAULT_MAX_QUEUED_JOBS,
            "COMPUTE_MAX_QUEUED_JOBS",
        )?;
        if max_queued_jobs > MAX_QUEUED_JOBS_LIMIT {
            return Err(ConfigError::InvalidInteger("COMPUTE_MAX_QUEUED_JOBS"));
        }

        Ok(Self {
            database_url,
            database_pool_size,
            bind,
            engine_internal_url,
            engine_internal_token,
            cas_dir,
            cas_max_bytes,
            cas_ttl_secs,
            allowed_origins,
            client_ip_header,
            startup_grace_secs,
            engine_outage_grace_secs,
            lease_ttl_secs,
            sweep_interval_ms,
            ws_ping_secs,
            ws_idle_secs,
            session_recheck_secs,
            max_queued_jobs,
            web_dist_dir,
        })
    }

    pub fn startup_grace(&self) -> Duration {
        Duration::from_secs(self.startup_grace_secs)
    }

    pub fn engine_outage_grace(&self) -> Duration {
        Duration::from_secs(self.engine_outage_grace_secs)
    }

    pub fn lease_ttl(&self) -> Duration {
        Duration::from_secs(self.lease_ttl_secs)
    }

    pub fn sweep_interval(&self) -> Duration {
        Duration::from_millis(self.sweep_interval_ms)
    }

    pub fn ws_ping_interval(&self) -> Duration {
        Duration::from_secs(self.ws_ping_secs)
    }

    pub fn ws_idle_timeout(&self) -> Duration {
        Duration::from_secs(self.ws_idle_secs)
    }

    pub fn session_recheck_interval(&self) -> Duration {
        Duration::from_secs(self.session_recheck_secs)
    }
}

fn parse_u32(val: Option<String>, default: u32, name: &'static str) -> Result<u32, ConfigError> {
    match val {
        None => Ok(default),
        Some(raw) => {
            let parsed = raw
                .parse::<u32>()
                .map_err(|_| ConfigError::InvalidInteger(name))?;
            if parsed == 0 {
                return Err(ConfigError::InvalidInteger(name));
            }
            Ok(parsed)
        }
    }
}

fn parse_u64(val: Option<String>, default: u64, name: &'static str) -> Result<u64, ConfigError> {
    match val {
        None => Ok(default),
        Some(raw) => {
            let parsed = raw
                .parse::<u64>()
                .map_err(|_| ConfigError::InvalidInteger(name))?;
            if parsed == 0 {
                return Err(ConfigError::InvalidInteger(name));
            }
            Ok(parsed)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    #[test]
    fn config_validates_defaults_and_redacts_secrets() {
        let map: HashMap<&str, &str> = HashMap::from([
            ("COMPUTE_DATABASE_URL", "postgres://user:supersecret@db/app"),
            ("ORBYN_ENGINE_INTERNAL_URL", "http://server:8082"),
            ("ORBYN_ENGINE_INTERNAL_TOKEN", "very-secret-internal-token"),
        ]);
        let cfg = HubConfig::from_lookup(|k| map.get(k).map(|v| (*v).to_owned())).expect("config");
        assert_eq!(cfg.bind, "0.0.0.0:8080".parse().expect("addr"));
        assert_eq!(cfg.startup_grace_secs, 45);
        assert_eq!(cfg.engine_outage_grace_secs, 120);
        assert_eq!(cfg.lease_ttl_secs, 30);
        assert_eq!(cfg.cas_max_bytes, 50 * 1024 * 1024 * 1024);
        assert_eq!(cfg.cas_ttl_secs, 7 * 24 * 3600);
        assert_eq!(cfg.max_queued_jobs, 64);
        assert_eq!(cfg.web_dist_dir, None);

        let web_map: HashMap<&str, &str> = HashMap::from([
            ("COMPUTE_DATABASE_URL", "postgres://user:pass@db/app"),
            ("ORBYN_ENGINE_INTERNAL_URL", "http://server:8082"),
            (
                "COMPUTE_CORS_ORIGINS",
                "https://compute.orbyn.dev/, https://pages.dev",
            ),
            ("COMPUTE_ALLOWED_ORIGINS", "https://compute.orbyn.dev"),
            ("COMPUTE_WEB_DIST_DIR", "/srv/compute-web/dist"),
        ]);
        let web_cfg =
            HubConfig::from_lookup(|k| web_map.get(k).map(|v| (*v).to_owned())).expect("web cfg");
        assert_eq!(
            web_cfg.allowed_origins,
            vec![
                "https://compute.orbyn.dev".to_owned(),
                "https://pages.dev".to_owned(),
            ]
        );
        assert_eq!(
            web_cfg.web_dist_dir,
            Some(PathBuf::from("/srv/compute-web/dist"))
        );

        let dbg = format!("{cfg:?}");
        assert!(!dbg.contains("supersecret"));
        assert!(!dbg.contains("very-secret-internal-token"));
        assert!(dbg.contains("(hidden)"));
    }

    #[test]
    fn config_requires_database_and_engine_url() {
        let empty: HashMap<&str, &str> = HashMap::new();
        assert_eq!(
            HubConfig::from_lookup(|k| empty.get(k).map(|v| (*v).to_owned())),
            Err(ConfigError::MissingDatabaseUrl)
        );
        let db_only = HashMap::from([("DATABASE_URL", "postgres://x")]);
        assert_eq!(
            HubConfig::from_lookup(|k| db_only.get(k).map(|v| (*v).to_owned())),
            Err(ConfigError::MissingEngineInternalUrl)
        );
    }
}
