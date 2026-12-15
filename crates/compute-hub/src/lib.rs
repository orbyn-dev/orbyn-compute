//! Self-hosted Orbyn Compute Hub server (`compute.orbyn.dev`).
//!
//! Public library entrypoints for `compute-cli` (`hub migrate|serve`) and tests:
//! [`HubConfig`], [`migrate`], [`serve`], [`router`], and [`HubState`].

pub mod auth;
pub mod cas;
pub mod config;
pub mod db;
pub mod error;
pub mod http;
pub mod scheduler;
pub mod ws;

use std::sync::{Arc, Mutex};
use std::time::Instant;

use chrono::{DateTime, Utc};
use sqlx::PgPool;
use sqlx::postgres::PgPoolOptions;
use tokio::sync::{Notify, watch};

pub use auth::{
    DeviceState, HttpSessionVerifier, MockSessionVerifier, ScopedNonceCache, SessionVerifier,
    VerifiedSession, VerifyError,
};
pub use cas::CasStore;
pub use config::{ConfigError, HubConfig};
pub use error::HubError;
pub use http::{PairingRateLimiter, WakeCooldownLimiter, router};
pub use ws::LiveNodes;

/// Shared Hub application state passed to Axum handlers and background tasks.
#[derive(Clone)]
pub struct HubState {
    pub config: Arc<HubConfig>,
    pub pool: PgPool,
    pub verifier: Arc<dyn SessionVerifier>,
    pub cas: CasStore,
    pub live_nodes: Arc<LiveNodes>,
    pub scheduler_notify: Arc<Notify>,
    ready_cursor: Arc<tokio::sync::Mutex<Option<db::ReadyCursor>>>,
    pub scoped_nonces: Arc<Mutex<ScopedNonceCache>>,
    pub pairing_rate_limiter: Arc<Mutex<PairingRateLimiter>>,
    pub wake_cooldown_limiter: Arc<Mutex<WakeCooldownLimiter>>,
    pub hub_started_at: Instant,
    pub hub_started_wall: DateTime<Utc>,
}

impl HubState {
    /// Builds a [`HubState`] with a custom [`SessionVerifier`] (e.g. [`MockSessionVerifier`] in tests).
    pub fn new(config: HubConfig, pool: PgPool, verifier: Arc<dyn SessionVerifier>) -> Self {
        let cas = CasStore::new(
            config.cas_dir.clone(),
            config.cas_max_bytes,
            std::time::Duration::from_secs(config.cas_ttl_secs),
        );
        Self {
            config: Arc::new(config),
            pool,
            verifier,
            cas,
            live_nodes: Arc::new(LiveNodes::new()),
            scheduler_notify: Arc::new(Notify::new()),
            ready_cursor: Arc::default(),
            scoped_nonces: Arc::new(Mutex::new(ScopedNonceCache::default())),
            pairing_rate_limiter: Arc::new(Mutex::new(PairingRateLimiter::default())),
            wake_cooldown_limiter: Arc::new(Mutex::new(WakeCooldownLimiter::default())),
            hub_started_at: Instant::now(),
            hub_started_wall: Utc::now(),
        }
    }

    pub fn notify_scheduler(&self) {
        self.scheduler_notify.notify_one();
    }

    pub fn within_startup_grace(&self) -> bool {
        self.hub_started_at.elapsed() < self.config.startup_grace()
    }
}

/// Connects to Postgres using `config.database_url` and `config.database_pool_size`.
pub async fn connect_pool(config: &HubConfig) -> Result<PgPool, sqlx::Error> {
    PgPoolOptions::new()
        .max_connections(config.database_pool_size)
        .connect(&config.database_url)
        .await
}

/// Applies forward-only embedded SQLx migrations (`migrations/`).
pub async fn migrate(pool: &PgPool) -> Result<(), sqlx::migrate::MigrateError> {
    sqlx::migrate!("../../migrations").run(pool).await
}

/// Starts the Compute Hub HTTP/WS server and background scheduler/sweepers until shutdown.
pub async fn serve(config: HubConfig) -> Result<(), String> {
    let pool = connect_pool(&config).await.map_err(|e| e.to_string())?;
    migrate(&pool).await.map_err(|e| e.to_string())?;

    let verifier = Arc::new(HttpSessionVerifier::new(
        &config.engine_internal_url,
        config.engine_internal_token.clone(),
    )?);

    let state = HubState::new(config.clone(), pool, verifier);
    let listener = tokio::net::TcpListener::bind(config.bind)
        .await
        .map_err(|e| e.to_string())?;
    let app = router(state.clone());

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let mut bg_task = tokio::spawn(scheduler::run_background(state, shutdown_rx));

    let mut server_rx = shutdown_tx.subscribe();
    let server = std::future::IntoFuture::into_future(
        axum::serve(
            listener,
            app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
        )
        .with_graceful_shutdown(async move {
            let _ = server_rx.wait_for(|done| *done).await;
        }),
    );
    tokio::pin!(server);

    tracing::info!(address = %config.bind, "compute-hub serving");

    tokio::select! {
        () = shutdown_signal() => {
            let _ = shutdown_tx.send(true);
            let res = server.await;
            let _ = bg_task.await;
            res.map_err(|e| e.to_string())
        }
        res = &mut server => {
            let _ = shutdown_tx.send(true);
            let _ = bg_task.await;
            res.map_err(|e| e.to_string())?;
            Err("compute-hub server stopped before shutdown signal".to_owned())
        }
        ended = &mut bg_task => {
            let _ = shutdown_tx.send(true);
            let _ = server.await;
            match ended {
                Ok(()) => Err("compute-hub scheduler exited unexpectedly".to_owned()),
                Err(err) => Err(format!("compute-hub scheduler task failed: {err}")),
            }
        }
    }
}

async fn shutdown_signal() {
    #[cfg(unix)]
    {
        let mut sigterm =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).ok();
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = async {
                if let Some(ref mut s) = sigterm {
                    s.recv().await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}
