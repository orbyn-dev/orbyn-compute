//! Tiered CAS `ObjectStore` abstraction with per-peer circuit-breaking failure isolation.
//!
//! Lookup order is strictly `Local -> LanPeer -> Hub`. Every tier's returned bytes pass through
//! a caller-supplied integrity verifier before populating lower tiers (`Local`). Corrupted or
//! failing LAN peers trip a per-peer circuit breaker with bounded exponential backoff
//! (`5s -> 15s -> 45s`) and a single half-open probe, isolating peer outages without stalling
//! jobs or amplifying Hub load.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use compute_contracts::CacheTierStats;

use crate::cache::CasStore;
use crate::client::{BoxFuture, CasTransport};
use crate::error::NodeError;
use crate::lan::{LanChunkFetch, LanPeerClient};
use crate::worker::LanPeerHint;

/// Default consecutive LAN peer failures before opening that peer's circuit breaker.
pub const DEFAULT_CIRCUIT_FAILURE_THRESHOLD: u32 = 3;
/// Default bounded exponential backoff schedule (`5s -> 15s -> 45s`) for open LAN peer circuits.
pub const DEFAULT_CIRCUIT_BACKOFF_SCHEDULE: [Duration; 3] = [
    Duration::from_secs(5),
    Duration::from_secs(15),
    Duration::from_secs(45),
];

/// Identifies a storage tier in the tiered CAS hierarchy.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum CacheTier {
    /// Local on-disk CAS cache (`CasStore`).
    Local,
    /// Trusted peer-to-peer LAN CAS endpoint (`LanPeerClient`).
    LanPeer,
    /// Remote Compute Hub CAS (`CasTransport`).
    Hub,
}

/// Unified asynchronous object-storage interface implemented by each CAS tier.
pub trait ObjectStore: Send + Sync {
    /// Returns `true` if `digest` is currently present in this tier.
    fn has<'a>(&'a self, digest: &'a str) -> BoxFuture<'a, Result<bool, NodeError>>;

    /// Reads the raw object bytes for `digest`, returning `Ok(None)` on a cache miss.
    fn get<'a>(&'a self, digest: &'a str) -> BoxFuture<'a, Result<Option<Vec<u8>>, NodeError>>;

    /// Stores `bytes` under `digest` in this tier.
    fn put<'a>(&'a self, digest: &'a str, bytes: &'a [u8]) -> BoxFuture<'a, Result<(), NodeError>>;

    /// Evicts `digest` from this tier if present (used when integrity verification rejects a
    /// corrupted cached blob). Default no-op for read-only/remote tiers.
    fn remove<'a>(&'a self, _digest: &'a str) -> BoxFuture<'a, Result<(), NodeError>> {
        Box::pin(async { Ok(()) })
    }

    /// Returns which [`CacheTier`] this store represents.
    fn tier_name(&self) -> CacheTier;
}

/// Lock-free atomic per-tier CAS telemetry counters (counts & bytes only; never paths or digests).
#[derive(Debug, Default)]
pub struct CacheTierMetrics {
    local_hits: AtomicU64,
    lan_hits: AtomicU64,
    hub_fetches: AtomicU64,
    lan_failures: AtomicU64,
    lan_circuit_opens: AtomicU64,
    bytes_local: AtomicU64,
    bytes_lan: AtomicU64,
    bytes_hub: AtomicU64,
}

impl CacheTierMetrics {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn record_local_hit(&self, bytes: u64) {
        self.local_hits.fetch_add(1, Ordering::Relaxed);
        self.bytes_local.fetch_add(bytes, Ordering::Relaxed);
    }

    pub fn record_lan_hit(&self, bytes: u64) {
        self.lan_hits.fetch_add(1, Ordering::Relaxed);
        self.bytes_lan.fetch_add(bytes, Ordering::Relaxed);
    }

    pub fn record_hub_fetch(&self, bytes: u64) {
        self.hub_fetches.fetch_add(1, Ordering::Relaxed);
        self.bytes_hub.fetch_add(bytes, Ordering::Relaxed);
    }

    pub fn record_lan_failure(&self) {
        self.lan_failures.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_lan_circuit_open(&self) {
        self.lan_circuit_opens.fetch_add(1, Ordering::Relaxed);
    }

    /// Returns a wire-safe [`CacheTierStats`] snapshot for node heartbeats and telemetry UI.
    pub fn snapshot(&self) -> CacheTierStats {
        CacheTierStats {
            local_hits: self.local_hits.load(Ordering::Relaxed),
            lan_hits: self.lan_hits.load(Ordering::Relaxed),
            hub_fetches: self.hub_fetches.load(Ordering::Relaxed),
            lan_failures: self.lan_failures.load(Ordering::Relaxed),
            lan_circuit_opens: self.lan_circuit_opens.load(Ordering::Relaxed),
            bytes_local: self.bytes_local.load(Ordering::Relaxed),
            bytes_lan: self.bytes_lan.load(Ordering::Relaxed),
            bytes_hub: self.bytes_hub.load(Ordering::Relaxed),
        }
    }
}

/// Configuration for [`LanPeerCircuitRegistry`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CircuitBreakerConfig {
    /// Consecutive peer failures required to open the circuit (minimum `1`).
    pub failure_threshold: u32,
    /// Bounded exponential backoff schedule applied when opening / re-opening a circuit.
    pub backoff_schedule: Vec<Duration>,
}

impl Default for CircuitBreakerConfig {
    fn default() -> Self {
        Self {
            failure_threshold: DEFAULT_CIRCUIT_FAILURE_THRESHOLD,
            backoff_schedule: DEFAULT_CIRCUIT_BACKOFF_SCHEDULE.to_vec(),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PeerCircuitState {
    Closed {
        consecutive_failures: u32,
        generation: u64,
    },
    Open {
        opened_at: Instant,
        backoff_index: usize,
        cooldown: Duration,
        generation: u64,
    },
    /// Exactly one probe request is allowed in flight after cooldown expires.
    HalfOpen {
        opened_at: Instant,
        backoff_index: usize,
        cooldown: Duration,
        generation: u64,
    },
}

/// RAII permit acquired from [`LanPeerCircuitRegistry::try_acquire`] carrying a monotonic
/// generation counter.
///
/// - Calling [`Self::record_success`] or [`Self::record_failure`] settles the permit; stale
///   generations (from requests started before the circuit opened or moved to half-open) are
///   ignored so late completions cannot prematurely close an `Open` circuit or hijack a
///   `HalfOpen` probe.
/// - Dropping an unsettled `HalfOpen` permit (e.g., when a fetch is cancelled via
///   `tokio::select!`) restores `Open` with the preserved `opened_at`/`backoff_index`/`cooldown`
///   so another task can probe immediately rather than leaving the peer permanently locked in
///   `HalfOpen`.
#[derive(Debug)]
pub struct CircuitPermit {
    registry: Arc<LanPeerCircuitRegistry>,
    peer_id: String,
    generation: u64,
    is_half_open: bool,
    settled: bool,
}

impl CircuitPermit {
    /// Returns the peer device ID bound to this permit.
    pub fn peer_id(&self) -> &str {
        &self.peer_id
    }

    /// Returns `true` if this permit represents the single half-open recovery probe.
    pub fn is_half_open(&self) -> bool {
        self.is_half_open
    }

    /// Settles this permit as a healthy peer response (cache hit or clean 404 miss).
    ///
    /// Stale-generation permits from before a circuit state transition are ignored.
    pub fn record_success(mut self) {
        self.settled = true;
        let Ok(mut guard) = self.registry.peers.lock() else {
            return;
        };
        let Some(state) = guard.get_mut(&self.peer_id) else {
            return;
        };
        match *state {
            PeerCircuitState::Closed { generation, .. }
                if !self.is_half_open && generation == self.generation =>
            {
                *state = PeerCircuitState::Closed {
                    consecutive_failures: 0,
                    generation,
                };
            }
            PeerCircuitState::HalfOpen { generation, .. }
                if self.is_half_open && generation == self.generation =>
            {
                *state = PeerCircuitState::Closed {
                    consecutive_failures: 0,
                    generation: generation.saturating_add(1),
                };
            }
            _ => {
                // Ignore stale-generation completions when already Open or in a newer epoch.
            }
        }
    }

    /// Settles this permit as a peer failure at `Instant::now()`.
    ///
    /// Returns `true` if this failure transitioned the circuit into `Open`.
    pub fn record_failure(self) -> bool {
        self.record_failure_at(Instant::now())
    }

    /// Time-injectable variant of [`Self::record_failure`] for deterministic tests.
    pub fn record_failure_at(mut self, now: Instant) -> bool {
        self.settled = true;
        let Ok(mut guard) = self.registry.peers.lock() else {
            return false;
        };
        let Some(state) = guard.get_mut(&self.peer_id) else {
            return false;
        };
        match *state {
            PeerCircuitState::Closed {
                consecutive_failures,
                generation,
            } if !self.is_half_open && generation == self.generation => {
                let next = consecutive_failures.saturating_add(1);
                if next >= self.registry.config.failure_threshold {
                    let cooldown = self.registry.config.backoff_schedule[0];
                    *state = PeerCircuitState::Open {
                        opened_at: now,
                        backoff_index: 0,
                        cooldown,
                        generation: generation.saturating_add(1),
                    };
                    true
                } else {
                    *state = PeerCircuitState::Closed {
                        consecutive_failures: next,
                        generation,
                    };
                    false
                }
            }
            PeerCircuitState::HalfOpen {
                backoff_index,
                generation,
                ..
            } if self.is_half_open && generation == self.generation => {
                let next_idx =
                    (backoff_index + 1).min(self.registry.config.backoff_schedule.len() - 1);
                let cooldown = self.registry.config.backoff_schedule[next_idx];
                *state = PeerCircuitState::Open {
                    opened_at: now,
                    backoff_index: next_idx,
                    cooldown,
                    generation: generation.saturating_add(1),
                };
                true
            }
            _ => {
                // Ignore stale-generation failures when already Open or in a newer epoch.
                false
            }
        }
    }
}

impl Drop for CircuitPermit {
    fn drop(&mut self) {
        if self.settled || !self.is_half_open {
            return;
        }
        let Ok(mut guard) = self.registry.peers.lock() else {
            return;
        };
        if let Some(state) = guard.get_mut(&self.peer_id)
            && let PeerCircuitState::HalfOpen {
                opened_at,
                backoff_index,
                cooldown,
                generation,
            } = *state
            && generation == self.generation
        {
            *state = PeerCircuitState::Open {
                opened_at,
                backoff_index,
                cooldown,
                generation: generation.saturating_add(1),
            };
        }
    }
}

/// Per-peer circuit breaker registry isolating unhealthy or slow LAN peers.
#[derive(Debug)]
pub struct LanPeerCircuitRegistry {
    config: CircuitBreakerConfig,
    peers: Mutex<HashMap<String, PeerCircuitState>>,
}

impl Default for LanPeerCircuitRegistry {
    fn default() -> Self {
        Self::new(CircuitBreakerConfig::default())
    }
}

impl LanPeerCircuitRegistry {
    pub fn new(mut config: CircuitBreakerConfig) -> Self {
        config.failure_threshold = config.failure_threshold.max(1);
        if config.backoff_schedule.is_empty() {
            config.backoff_schedule = DEFAULT_CIRCUIT_BACKOFF_SCHEDULE.to_vec();
        }
        Self {
            config,
            peers: Mutex::new(HashMap::new()),
        }
    }

    /// Attempts to acquire an RAII [`CircuitPermit`] to query `peer_id` at `Instant::now()`.
    ///
    /// Returns `None` if the peer's circuit is currently open or another half-open probe is
    /// already in flight.
    pub fn try_acquire(self: &Arc<Self>, peer_id: &str) -> Option<CircuitPermit> {
        self.try_acquire_at(peer_id, Instant::now())
    }

    /// Time-injectable variant of [`Self::try_acquire`] for deterministic testing.
    pub fn try_acquire_at(self: &Arc<Self>, peer_id: &str, now: Instant) -> Option<CircuitPermit> {
        let Ok(mut guard) = self.peers.lock() else {
            return None;
        };
        let state = guard
            .entry(peer_id.to_owned())
            .or_insert(PeerCircuitState::Closed {
                consecutive_failures: 0,
                generation: 0,
            });
        match *state {
            PeerCircuitState::Closed { generation, .. } => Some(CircuitPermit {
                registry: Arc::clone(self),
                peer_id: peer_id.to_owned(),
                generation,
                is_half_open: false,
                settled: false,
            }),
            PeerCircuitState::Open {
                opened_at,
                backoff_index,
                cooldown,
                generation,
            } => {
                if now.saturating_duration_since(opened_at) >= cooldown {
                    let next_gen = generation.saturating_add(1);
                    *state = PeerCircuitState::HalfOpen {
                        opened_at,
                        backoff_index,
                        cooldown,
                        generation: next_gen,
                    };
                    Some(CircuitPermit {
                        registry: Arc::clone(self),
                        peer_id: peer_id.to_owned(),
                        generation: next_gen,
                        is_half_open: true,
                        settled: false,
                    })
                } else {
                    None
                }
            }
            PeerCircuitState::HalfOpen { .. } => None,
        }
    }

    /// Returns `true` if `peer_id` is currently blocked by an open circuit at `Instant::now()`.
    pub fn is_open(&self, peer_id: &str) -> bool {
        self.is_open_at(peer_id, Instant::now())
    }

    /// Time-injectable variant of [`Self::is_open`].
    pub fn is_open_at(&self, peer_id: &str, now: Instant) -> bool {
        let Ok(guard) = self.peers.lock() else {
            return true;
        };
        match guard.get(peer_id) {
            Some(PeerCircuitState::Open {
                opened_at,
                cooldown,
                ..
            }) => now.saturating_duration_since(*opened_at) < *cooldown,
            _ => false,
        }
    }
}

/// Returns `true` when a LAN peer responded cleanly with `404 Not Found` (a normal cache miss,
/// not a peer health failure).
pub fn is_lan_cache_miss(err: &NodeError) -> bool {
    matches!(err, NodeError::Server { status: 404, .. })
}

/// [`ObjectStore`] adapter wrapping the node's local on-disk [`CasStore`].
#[derive(Clone)]
pub struct LocalCasTier {
    cache: CasStore,
    max_storage_bytes: u64,
    verified_put: bool,
}

impl LocalCasTier {
    /// Creates a local tier storing verified plaintext chunks via [`CasStore::put_verified`].
    pub fn new_chunks(cache: CasStore, max_storage_bytes: u64) -> Self {
        Self {
            cache,
            max_storage_bytes,
            verified_put: true,
        }
    }

    /// Creates a local tier storing pre-verified blobs (e.g. canonical v2 trees) via
    /// [`CasStore::put_unverified_blob`].
    pub fn new_raw_blobs(cache: CasStore, max_storage_bytes: u64) -> Self {
        Self {
            cache,
            max_storage_bytes,
            verified_put: false,
        }
    }
}

impl ObjectStore for LocalCasTier {
    fn has<'a>(&'a self, digest: &'a str) -> BoxFuture<'a, Result<bool, NodeError>> {
        Box::pin(async move { Ok(self.cache.contains(digest)) })
    }

    fn get<'a>(&'a self, digest: &'a str) -> BoxFuture<'a, Result<Option<Vec<u8>>, NodeError>> {
        Box::pin(async move {
            match self.cache.get_raw(digest) {
                Ok(bytes) => Ok(Some(bytes)),
                // Concurrent LRU GC or `cache prune` can unlink a blob before `get_raw` reads it.
                Err(NodeError::Io { source, .. })
                    if source.kind() == std::io::ErrorKind::NotFound =>
                {
                    Ok(None)
                }
                Err(err) => Err(err),
            }
        })
    }

    fn put<'a>(&'a self, digest: &'a str, bytes: &'a [u8]) -> BoxFuture<'a, Result<(), NodeError>> {
        Box::pin(async move {
            if (bytes.len() as u64) > self.max_storage_bytes {
                return Ok(());
            }
            if self.verified_put {
                self.cache
                    .put_verified(digest, bytes, self.max_storage_bytes)
            } else {
                self.cache
                    .put_unverified_blob(digest, bytes, self.max_storage_bytes)
            }
        })
    }

    fn remove<'a>(&'a self, digest: &'a str) -> BoxFuture<'a, Result<(), NodeError>> {
        Box::pin(async move {
            let _ = self.cache.remove_blob(digest);
            Ok(())
        })
    }

    fn tier_name(&self) -> CacheTier {
        CacheTier::Local
    }
}

/// Low-level peer LAN fetch seam used by [`LanPeerTier`] (implemented by [`LanClientFetcher`]).
pub trait LanPeerFetcher: Send + Sync {
    fn fetch_from_peer<'a>(
        &'a self,
        endpoint: &'a str,
        peer_device_id: &'a str,
        digest: &'a str,
        is_tree: bool,
    ) -> BoxFuture<'a, Result<LanChunkFetch, NodeError>>;
}

/// Production [`LanPeerFetcher`] backed by [`LanPeerClient`].
pub struct LanClientFetcher {
    client: LanPeerClient,
}

impl LanClientFetcher {
    pub fn new(client: LanPeerClient) -> Self {
        Self { client }
    }
}

impl LanPeerFetcher for LanClientFetcher {
    fn fetch_from_peer<'a>(
        &'a self,
        endpoint: &'a str,
        peer_device_id: &'a str,
        digest: &'a str,
        is_tree: bool,
    ) -> BoxFuture<'a, Result<LanChunkFetch, NodeError>> {
        Box::pin(async move {
            if is_tree {
                self.client
                    .fetch_cas_tree_verified_with_stats(endpoint, peer_device_id, digest)
                    .await
            } else {
                self.client
                    .fetch_cas_chunk_verified_with_stats(endpoint, peer_device_id, digest)
                    .await
            }
        })
    }
}

/// [`ObjectStore`] adapter querying trusted LAN peers with per-peer circuit breaking.
pub struct LanPeerTier {
    fetcher: Arc<dyn LanPeerFetcher>,
    peers: Vec<LanPeerHint>,
    is_tree: bool,
    circuits: Arc<LanPeerCircuitRegistry>,
    metrics: Arc<CacheTierMetrics>,
}

impl LanPeerTier {
    pub fn new(
        fetcher: Arc<dyn LanPeerFetcher>,
        peers: Vec<LanPeerHint>,
        is_tree: bool,
        circuits: Arc<LanPeerCircuitRegistry>,
        metrics: Arc<CacheTierMetrics>,
    ) -> Self {
        Self {
            fetcher,
            peers,
            is_tree,
            circuits,
            metrics,
        }
    }

    pub fn circuits(&self) -> &Arc<LanPeerCircuitRegistry> {
        &self.circuits
    }

    /// Queries healthy LAN peers in order, returning `(CircuitPermit, LanChunkFetch)` on hit.
    ///
    /// Peers with open circuits (or an in-flight half-open probe) are skipped immediately.
    /// Clean 404 misses settle the permit as healthy; transport/auth/5xx/integrity errors
    /// increment `lan_failures` and settle the permit as a failure (tripping the peer's circuit
    /// breaker after the configured threshold). If the caller drops the returned permit without
    /// settling it (e.g., cancelled mid-flight), a `HalfOpen` permit automatically restores `Open`.
    pub async fn fetch_with_permit(&self, digest: &str) -> Option<(CircuitPermit, LanChunkFetch)> {
        self.fetch_with_permit_at(digest, Instant::now()).await
    }

    /// Time-injectable variant of [`Self::fetch_with_permit`] for deterministic tests.
    pub async fn fetch_with_permit_at(
        &self,
        digest: &str,
        now: Instant,
    ) -> Option<(CircuitPermit, LanChunkFetch)> {
        for hint in &self.peers {
            let Some(permit) = self.circuits.try_acquire_at(&hint.device_id, now) else {
                continue;
            };
            match self
                .fetcher
                .fetch_from_peer(&hint.endpoint, &hint.device_id, digest, self.is_tree)
                .await
            {
                Ok(fetched) => {
                    return Some((permit, fetched));
                }
                Err(err) if is_lan_cache_miss(&err) => {
                    permit.record_success();
                }
                Err(_) => {
                    self.record_permit_failure_at(permit, now);
                }
            }
        }
        None
    }

    /// Queries healthy LAN peers in order, running `verify(&LanChunkFetch)` on each candidate hit
    /// before settling its [`CircuitPermit`]. If a peer returns bytes rejected by `verify`, its
    /// circuit breaker is tripped and remaining healthy peers are tried before returning `None`.
    pub async fn fetch_verified_with_stats<T, F>(
        &self,
        digest: &str,
        verify: F,
    ) -> Option<(LanChunkFetch, T)>
    where
        F: Fn(&LanChunkFetch) -> Result<T, NodeError>,
    {
        self.fetch_verified_with_stats_at(digest, Instant::now(), verify)
            .await
    }

    /// Time-injectable variant of [`Self::fetch_verified_with_stats`].
    pub async fn fetch_verified_with_stats_at<T, F>(
        &self,
        digest: &str,
        now: Instant,
        verify: F,
    ) -> Option<(LanChunkFetch, T)>
    where
        F: Fn(&LanChunkFetch) -> Result<T, NodeError>,
    {
        for hint in &self.peers {
            let Some(permit) = self.circuits.try_acquire_at(&hint.device_id, now) else {
                continue;
            };
            match self
                .fetcher
                .fetch_from_peer(&hint.endpoint, &hint.device_id, digest, self.is_tree)
                .await
            {
                Ok(fetched) => match verify(&fetched) {
                    Ok(verified) => {
                        permit.record_success();
                        return Some((fetched, verified));
                    }
                    Err(_) => {
                        self.record_permit_failure_at(permit, now);
                    }
                },
                Err(err) if is_lan_cache_miss(&err) => {
                    permit.record_success();
                }
                Err(_) => {
                    self.record_permit_failure_at(permit, now);
                }
            }
        }
        None
    }

    /// Settles `permit` as a failure and updates failure + circuit-open counters.
    pub fn record_permit_failure(&self, permit: CircuitPermit) {
        self.record_permit_failure_at(permit, Instant::now());
    }

    /// Time-injectable variant of [`Self::record_permit_failure`].
    pub fn record_permit_failure_at(&self, permit: CircuitPermit, now: Instant) {
        self.metrics.record_lan_failure();
        if permit.record_failure_at(now) {
            self.metrics.record_lan_circuit_open();
        }
    }
}

impl ObjectStore for LanPeerTier {
    fn has<'a>(&'a self, _digest: &'a str) -> BoxFuture<'a, Result<bool, NodeError>> {
        Box::pin(async { Ok(false) })
    }

    fn get<'a>(&'a self, digest: &'a str) -> BoxFuture<'a, Result<Option<Vec<u8>>, NodeError>> {
        Box::pin(async move {
            if let Some((permit, fetched)) = self.fetch_with_permit(digest).await {
                permit.record_success();
                return Ok(Some(fetched.plaintext));
            }
            Ok(None)
        })
    }

    fn put<'a>(
        &'a self,
        _digest: &'a str,
        _bytes: &'a [u8],
    ) -> BoxFuture<'a, Result<(), NodeError>> {
        // LAN peers are read-only pull caches; writes stay in Local/Hub.
        Box::pin(async { Ok(()) })
    }

    fn tier_name(&self) -> CacheTier {
        CacheTier::LanPeer
    }
}

/// [`ObjectStore`] adapter wrapping the remote Compute Hub [`CasTransport`].
pub struct HubCasTier {
    transport: Arc<dyn CasTransport>,
    scope: Option<String>,
}

impl HubCasTier {
    pub fn new(transport: Arc<dyn CasTransport>, scope: Option<String>) -> Self {
        Self { transport, scope }
    }
}

impl ObjectStore for HubCasTier {
    fn has<'a>(&'a self, digest: &'a str) -> BoxFuture<'a, Result<bool, NodeError>> {
        Box::pin(async move {
            let missing = match self.scope.as_deref() {
                Some(scope) => {
                    self.transport
                        .missing_chunks_scoped(scope, vec![digest.to_owned()])
                        .await?
                }
                None => {
                    self.transport
                        .missing_chunks(vec![digest.to_owned()])
                        .await?
                }
            };
            Ok(missing.is_empty())
        })
    }

    fn get<'a>(&'a self, digest: &'a str) -> BoxFuture<'a, Result<Option<Vec<u8>>, NodeError>> {
        Box::pin(async move {
            let res = match self.scope.as_deref() {
                Some(scope) => self.transport.get_chunk_scoped(scope, digest).await,
                None => self.transport.get_chunk(digest).await,
            };
            match res {
                Ok(bytes) => Ok(Some(bytes)),
                Err(NodeError::Server { status: 404, .. }) => Ok(None),
                Err(err) => Err(err),
            }
        })
    }

    fn put<'a>(&'a self, digest: &'a str, bytes: &'a [u8]) -> BoxFuture<'a, Result<(), NodeError>> {
        Box::pin(async move {
            match self.scope.as_deref() {
                Some(scope) => {
                    self.transport
                        .put_chunk_scoped(scope, digest, bytes.to_vec())
                        .await
                }
                None => self.transport.put_chunk(digest, bytes.to_vec()).await,
            }
        })
    }

    fn tier_name(&self) -> CacheTier {
        CacheTier::Hub
    }
}

/// Outcome returned by [`TieredObjectStore::get_verified`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TieredGetResult {
    pub bytes: Vec<u8>,
    pub tier: CacheTier,
    pub wire_bytes: u64,
}

/// Orchestrates strict `Local -> LanPeer -> Hub` CAS lookups with pluggable integrity
/// verification and per-tier telemetry.
pub struct TieredObjectStore {
    local: Arc<dyn ObjectStore>,
    lan: Option<Arc<LanPeerTier>>,
    hub: Arc<dyn ObjectStore>,
    metrics: Arc<CacheTierMetrics>,
}

impl TieredObjectStore {
    pub fn new(
        local: Arc<dyn ObjectStore>,
        lan: Option<Arc<LanPeerTier>>,
        hub: Arc<dyn ObjectStore>,
        metrics: Arc<CacheTierMetrics>,
    ) -> Self {
        Self {
            local,
            lan,
            hub,
            metrics,
        }
    }

    pub fn metrics(&self) -> &Arc<CacheTierMetrics> {
        &self.metrics
    }

    /// Fetches `digest` strictly in `Local -> LanPeer -> Hub` order, running `verify(tier, raw)`
    /// on every tier before populating `Local`.
    ///
    /// If a LAN peer returns bytes rejected by `verify`, that peer's circuit breaker is tripped,
    /// `Local` is NOT populated with the bad bytes, and lookup falls back cleanly to remaining
    /// healthy peers or `Hub`.
    pub async fn get_verified<F>(
        &self,
        digest: &str,
        verify: F,
    ) -> Result<TieredGetResult, NodeError>
    where
        F: Fn(CacheTier, &[u8]) -> Result<Vec<u8>, NodeError>,
    {
        self.get_verified_at(digest, Instant::now(), verify).await
    }

    /// Time-injectable variant of [`Self::get_verified`] for deterministic tests.
    pub async fn get_verified_at<F>(
        &self,
        digest: &str,
        now: Instant,
        verify: F,
    ) -> Result<TieredGetResult, NodeError>
    where
        F: Fn(CacheTier, &[u8]) -> Result<Vec<u8>, NodeError>,
    {
        // 1. Local tier (fastest, never touches LAN or Hub on hit; corrupted local blobs are
        //    evicted and fall back cleanly to LAN -> Hub).
        if let Some(raw) = self.local.get(digest).await? {
            match verify(CacheTier::Local, &raw) {
                Ok(verified) => {
                    let wire_bytes = u64::try_from(raw.len()).unwrap_or(u64::MAX);
                    self.metrics.record_local_hit(wire_bytes);
                    return Ok(TieredGetResult {
                        bytes: verified,
                        tier: CacheTier::Local,
                        wire_bytes,
                    });
                }
                Err(_) => {
                    let _ = self.local.remove(digest).await;
                }
            }
        }

        // 2. LAN peer tier (skips open-circuit peers; corrupted bytes trip peer circuit & fall back).
        if let Some(lan) = &self.lan
            && let Some((fetched, verified)) = lan
                .fetch_verified_with_stats_at(digest, now, |f| {
                    verify(CacheTier::LanPeer, &f.plaintext)
                })
                .await
        {
            self.local.put(digest, &verified).await?;
            self.metrics.record_lan_hit(fetched.ciphertext_bytes);
            return Ok(TieredGetResult {
                bytes: verified,
                tier: CacheTier::LanPeer,
                wire_bytes: fetched.ciphertext_bytes,
            });
        }

        // 3. Hub tier fallback (authoritative remote CAS; populates Local on verified hit).
        let raw = self
            .hub
            .get(digest)
            .await?
            .ok_or_else(|| NodeError::Server {
                status: 404,
                code: "not_found".into(),
                message: format!("CAS object `{digest}` not found"),
            })?;
        let wire_bytes = u64::try_from(raw.len()).unwrap_or(u64::MAX);
        let verified = verify(CacheTier::Hub, &raw)?;
        self.local.put(digest, &verified).await?;
        self.metrics.record_hub_fetch(wire_bytes);
        Ok(TieredGetResult {
            bytes: verified,
            tier: CacheTier::Hub,
            wire_bytes,
        })
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::AtomicUsize;

    use compute_crypto::CasIntegrityError;
    use uuid::Uuid;

    use super::*;

    struct MemoryObjectStore {
        tier: CacheTier,
        data: Mutex<HashMap<String, Vec<u8>>>,
        get_calls: AtomicUsize,
        put_calls: AtomicUsize,
    }

    impl MemoryObjectStore {
        fn new(tier: CacheTier) -> Self {
            Self {
                tier,
                data: Mutex::new(HashMap::new()),
                get_calls: AtomicUsize::new(0),
                put_calls: AtomicUsize::new(0),
            }
        }

        fn insert(&self, digest: &str, bytes: Vec<u8>) {
            self.data
                .lock()
                .expect("lock")
                .insert(digest.to_owned(), bytes);
        }

        fn get_calls(&self) -> usize {
            self.get_calls.load(Ordering::SeqCst)
        }

        fn put_calls(&self) -> usize {
            self.put_calls.load(Ordering::SeqCst)
        }
    }

    impl ObjectStore for MemoryObjectStore {
        fn has<'a>(&'a self, digest: &'a str) -> BoxFuture<'a, Result<bool, NodeError>> {
            Box::pin(async move { Ok(self.data.lock().expect("lock").contains_key(digest)) })
        }

        fn get<'a>(&'a self, digest: &'a str) -> BoxFuture<'a, Result<Option<Vec<u8>>, NodeError>> {
            Box::pin(async move {
                self.get_calls.fetch_add(1, Ordering::SeqCst);
                Ok(self.data.lock().expect("lock").get(digest).cloned())
            })
        }

        fn put<'a>(
            &'a self,
            digest: &'a str,
            bytes: &'a [u8],
        ) -> BoxFuture<'a, Result<(), NodeError>> {
            Box::pin(async move {
                self.put_calls.fetch_add(1, Ordering::SeqCst);
                self.data
                    .lock()
                    .expect("lock")
                    .insert(digest.to_owned(), bytes.to_vec());
                Ok(())
            })
        }

        fn tier_name(&self) -> CacheTier {
            self.tier
        }
    }

    #[derive(Clone, Copy)]
    enum FakeLanMode {
        Healthy,
        TransportError,
        CorruptBytes,
        CacheMiss404,
    }

    struct FakeLanFetcher {
        mode: Mutex<FakeLanMode>,
        blobs: Mutex<HashMap<String, Vec<u8>>>,
        calls: AtomicUsize,
    }

    impl FakeLanFetcher {
        fn new(mode: FakeLanMode) -> Self {
            Self {
                mode: Mutex::new(mode),
                blobs: Mutex::new(HashMap::new()),
                calls: AtomicUsize::new(0),
            }
        }

        fn set_mode(&self, mode: FakeLanMode) {
            *self.mode.lock().expect("lock") = mode;
        }

        fn insert(&self, digest: &str, bytes: Vec<u8>) {
            self.blobs
                .lock()
                .expect("lock")
                .insert(digest.to_owned(), bytes);
        }

        fn calls(&self) -> usize {
            self.calls.load(Ordering::SeqCst)
        }
    }

    impl LanPeerFetcher for FakeLanFetcher {
        fn fetch_from_peer<'a>(
            &'a self,
            _endpoint: &'a str,
            _peer_device_id: &'a str,
            digest: &'a str,
            _is_tree: bool,
        ) -> BoxFuture<'a, Result<LanChunkFetch, NodeError>> {
            Box::pin(async move {
                self.calls.fetch_add(1, Ordering::SeqCst);
                let mode = *self.mode.lock().expect("lock");
                match mode {
                    FakeLanMode::Healthy => {
                        let Some(bytes) = self.blobs.lock().expect("lock").get(digest).cloned()
                        else {
                            return Err(NodeError::Server {
                                status: 404,
                                code: "not_found".into(),
                                message: "missing".into(),
                            });
                        };
                        Ok(LanChunkFetch {
                            ciphertext_bytes: bytes.len() as u64,
                            plaintext: bytes,
                            fetch_dur: Duration::from_millis(1),
                            verify_decrypt_dur: Duration::ZERO,
                        })
                    }
                    FakeLanMode::TransportError => {
                        Err(NodeError::Transport("connection refused".into()))
                    }
                    FakeLanMode::CorruptBytes => Ok(LanChunkFetch {
                        ciphertext_bytes: 16,
                        plaintext: b"corrupted-lan-payload".to_vec(),
                        fetch_dur: Duration::from_millis(1),
                        verify_decrypt_dur: Duration::ZERO,
                    }),
                    FakeLanMode::CacheMiss404 => Err(NodeError::Server {
                        status: 404,
                        code: "not_found".into(),
                        message: "miss".into(),
                    }),
                }
            })
        }
    }

    fn verify_blake3_digest(
        digest: &str,
    ) -> impl Fn(CacheTier, &[u8]) -> Result<Vec<u8>, NodeError> + '_ {
        move |_tier, bytes| {
            let actual = blake3::hash(bytes).to_hex().to_string();
            if actual != digest {
                return Err(CasIntegrityError::DigestMismatch {
                    expected: digest.to_owned(),
                    actual,
                }
                .into());
            }
            Ok(bytes.to_vec())
        }
    }

    #[tokio::test]
    async fn strict_tier_ordering_local_then_lan_then_hub_populates_local() {
        let dir = std::env::temp_dir().join(format!("orbyn-tiered-order-{}", Uuid::new_v4()));
        let cas = CasStore::open(&dir).expect("open cas");
        let local = Arc::new(LocalCasTier::new_chunks(cas.clone(), 10 * 1024 * 1024));
        let hub = Arc::new(MemoryObjectStore::new(CacheTier::Hub));
        let lan_fetcher = Arc::new(FakeLanFetcher::new(FakeLanMode::Healthy));
        let circuits = Arc::new(LanPeerCircuitRegistry::default());
        let metrics = Arc::new(CacheTierMetrics::new());
        let lan = Arc::new(LanPeerTier::new(
            lan_fetcher.clone(),
            vec![LanPeerHint {
                device_id: "peer-1".into(),
                endpoint: "http://127.0.0.1:19991".into(),
            }],
            false,
            circuits,
            metrics.clone(),
        ));
        let store = TieredObjectStore::new(local.clone(), Some(lan), hub.clone(), metrics.clone());

        // 1. Local hit never queries LAN or Hub.
        let b_local = b"local-blob".to_vec();
        let h_local = blake3::hash(&b_local).to_hex().to_string();
        local.put(&h_local, &b_local).await.expect("seed local");
        let r1 = store
            .get_verified(&h_local, verify_blake3_digest(&h_local))
            .await
            .expect("local hit");
        assert_eq!(r1.tier, CacheTier::Local);
        assert_eq!(r1.bytes, b_local);
        assert_eq!(lan_fetcher.calls(), 0);
        assert_eq!(hub.get_calls(), 0);

        // 2. LAN hit populates Local and never queries Hub.
        let b_lan = b"lan-blob".to_vec();
        let h_lan = blake3::hash(&b_lan).to_hex().to_string();
        lan_fetcher.insert(&h_lan, b_lan.clone());
        let r2 = store
            .get_verified(&h_lan, verify_blake3_digest(&h_lan))
            .await
            .expect("lan hit");
        assert_eq!(r2.tier, CacheTier::LanPeer);
        assert_eq!(r2.bytes, b_lan);
        assert_eq!(lan_fetcher.calls(), 1);
        assert_eq!(hub.get_calls(), 0);
        assert!(local.has(&h_lan).await.expect("local populated"));

        // Re-reading h_lan now hits Local without touching LAN or Hub.
        let r2_again = store
            .get_verified(&h_lan, verify_blake3_digest(&h_lan))
            .await
            .expect("local hit after lan populate");
        assert_eq!(r2_again.tier, CacheTier::Local);
        assert_eq!(lan_fetcher.calls(), 1);
        assert_eq!(hub.get_calls(), 0);

        // 3. Hub fallback populates Local when missing from Local and LAN (404 miss does not trip circuit).
        let b_hub = b"hub-blob".to_vec();
        let h_hub = blake3::hash(&b_hub).to_hex().to_string();
        hub.insert(&h_hub, b_hub.clone());
        let r3 = store
            .get_verified(&h_hub, verify_blake3_digest(&h_hub))
            .await
            .expect("hub hit");
        assert_eq!(r3.tier, CacheTier::Hub);
        assert_eq!(r3.bytes, b_hub);
        assert_eq!(hub.get_calls(), 1);
        assert!(local.has(&h_hub).await.expect("local populated from hub"));

        let snap = metrics.snapshot();
        assert_eq!(snap.local_hits, 2);
        assert_eq!(snap.lan_hits, 1);
        assert_eq!(snap.hub_fetches, 1);
        assert_eq!(snap.lan_failures, 0);
        assert_eq!(snap.lan_circuit_opens, 0);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn circuit_breaker_escalates_backoff_and_allows_single_half_open_probe() {
        let reg = Arc::new(LanPeerCircuitRegistry::default());
        let t0 = Instant::now();

        // 1st and 2nd failures stay Closed.
        let p1 = reg.try_acquire_at("peer-a", t0).expect("permit 1");
        assert!(!p1.is_half_open());
        assert!(!p1.record_failure_at(t0));
        assert!(!reg.is_open_at("peer-a", t0));

        let p2 = reg.try_acquire_at("peer-a", t0).expect("permit 2");
        assert!(!p2.record_failure_at(t0));
        assert!(!reg.is_open_at("peer-a", t0));

        // 3rd failure opens circuit for 5s.
        let p3 = reg.try_acquire_at("peer-a", t0).expect("permit 3");
        assert!(p3.record_failure_at(t0));
        assert!(reg.is_open_at("peer-a", t0 + Duration::from_secs(4)));
        assert!(
            reg.try_acquire_at("peer-a", t0 + Duration::from_secs(4))
                .is_none()
        );

        // At +5s, exactly one half-open probe is permitted; concurrent callers are rejected.
        let t1 = t0 + Duration::from_secs(5);
        let probe1 = reg.try_acquire_at("peer-a", t1).expect("half-open probe 1");
        assert!(probe1.is_half_open());
        assert!(reg.try_acquire_at("peer-a", t1).is_none());

        // Failed probe re-opens for 15s.
        assert!(probe1.record_failure_at(t1));
        assert!(reg.is_open_at("peer-a", t1 + Duration::from_secs(14)));
        assert!(
            reg.try_acquire_at("peer-a", t1 + Duration::from_secs(14))
                .is_none()
        );

        // At +15s, probe fails again -> re-opens for 45s.
        let t2 = t1 + Duration::from_secs(15);
        let probe2 = reg.try_acquire_at("peer-a", t2).expect("half-open probe 2");
        assert!(probe2.record_failure_at(t2));
        assert!(reg.is_open_at("peer-a", t2 + Duration::from_secs(44)));
        assert!(
            reg.try_acquire_at("peer-a", t2 + Duration::from_secs(44))
                .is_none()
        );

        // At +45s, probe succeeds -> circuit closes cleanly.
        let t3 = t2 + Duration::from_secs(45);
        let probe3 = reg.try_acquire_at("peer-a", t3).expect("half-open probe 3");
        probe3.record_success();
        assert!(!reg.is_open_at("peer-a", t3));
        assert!(reg.try_acquire_at("peer-a", t3).is_some());
    }

    #[test]
    fn dropped_half_open_permit_restores_open_and_allows_subsequent_recovery() {
        let reg = Arc::new(LanPeerCircuitRegistry::default());
        let t0 = Instant::now();

        for _ in 0..3 {
            let p = reg.try_acquire_at("peer-drop", t0).expect("closed permit");
            let _ = p.record_failure_at(t0);
        }
        assert!(reg.is_open_at("peer-drop", t0));

        // After 5s cooldown, acquire a half-open probe and drop it without settling (simulated cancel).
        let t1 = t0 + Duration::from_secs(5);
        {
            let probe = reg
                .try_acquire_at("peer-drop", t1)
                .expect("half-open probe");
            assert!(probe.is_half_open());
            // While probe is held, a concurrent caller is rejected.
            assert!(reg.try_acquire_at("peer-drop", t1).is_none());
        } // `probe` dropped unsettled -> restores `Open` with original elapsed cooldown!

        // A subsequent caller can immediately acquire a new half-open probe and recover the peer.
        let recovery_probe = reg
            .try_acquire_at("peer-drop", t1)
            .expect("second half-open probe after drop");
        assert!(recovery_probe.is_half_open());
        recovery_probe.record_success();
        assert!(!reg.is_open_at("peer-drop", t1));
        assert!(reg.try_acquire_at("peer-drop", t1).is_some());
    }

    #[test]
    fn stale_generation_completions_do_not_corrupt_open_or_half_open_circuit() {
        let reg = Arc::new(LanPeerCircuitRegistry::default());
        let t0 = Instant::now();

        // Acquire 4 concurrent permits while Closed (generation 0).
        let stale_ok = reg.try_acquire_at("peer-stale", t0).expect("stale ok");
        let stale_err = reg.try_acquire_at("peer-stale", t0).expect("stale err");
        let p1 = reg.try_acquire_at("peer-stale", t0).expect("p1");
        let p2 = reg.try_acquire_at("peer-stale", t0).expect("p2");
        let p3 = reg.try_acquire_at("peer-stale", t0).expect("p3");

        // p1, p2, p3 fail and trip the circuit to Open (generation 1).
        assert!(!p1.record_failure_at(t0));
        assert!(!p2.record_failure_at(t0));
        assert!(p3.record_failure_at(t0));
        assert!(reg.is_open_at("peer-stale", t0 + Duration::from_secs(2)));

        // Stale pre-open success MUST NOT close the Open circuit.
        stale_ok.record_success();
        assert!(
            reg.is_open_at("peer-stale", t0 + Duration::from_secs(2)),
            "stale pre-open success must not prematurely close Open circuit"
        );

        // Enter HalfOpen at +5s (generation 2).
        let t1 = t0 + Duration::from_secs(5);
        let active_probe = reg
            .try_acquire_at("peer-stale", t1)
            .expect("active half-open probe");
        assert!(active_probe.is_half_open());

        // Stale pre-open failure MUST NOT hijack or re-open the active HalfOpen probe.
        assert!(!stale_err.record_failure_at(t1));
        assert!(
            reg.try_acquire_at("peer-stale", t1).is_none(),
            "active half-open probe must still own the probe slot"
        );

        // Settling the active probe closes the circuit cleanly.
        active_probe.record_success();
        assert!(!reg.is_open_at("peer-stale", t1));
        assert!(reg.try_acquire_at("peer-stale", t1).is_some());
    }

    #[tokio::test]
    async fn failure_isolation_simulation_opens_circuit_prevents_hub_amplification_and_recovers() {
        let local = Arc::new(MemoryObjectStore::new(CacheTier::Local));
        let hub = Arc::new(MemoryObjectStore::new(CacheTier::Hub));
        let lan_fetcher = Arc::new(FakeLanFetcher::new(FakeLanMode::CorruptBytes));
        let circuits = Arc::new(LanPeerCircuitRegistry::default());
        let metrics = Arc::new(CacheTierMetrics::new());
        let lan = Arc::new(LanPeerTier::new(
            lan_fetcher.clone(),
            vec![LanPeerHint {
                device_id: "peer-bad".into(),
                endpoint: "http://127.0.0.1:19992".into(),
            }],
            false,
            circuits.clone(),
            metrics.clone(),
        ));
        let store = TieredObjectStore::new(local.clone(), Some(lan), hub.clone(), metrics.clone());

        // Prepare 20 unique missing objects stored on Hub.
        let objects: Vec<(String, Vec<u8>)> = (0..20usize)
            .map(|i| {
                let data = format!("unique-object-{i}-payload").into_bytes();
                let digest = blake3::hash(&data).to_hex().to_string();
                hub.insert(&digest, data.clone());
                (digest, data)
            })
            .collect();

        let t0 = Instant::now();

        // First 10 objects while peer-bad returns corrupted bytes:
        // Only the first 3 should query peer-bad (tripping the circuit on failure #3);
        // the remaining 7 must bypass peer-bad with 0 LAN requests and fall back to Hub once each.
        for (digest, expected) in &objects[..10] {
            let res = store
                .get_verified_at(digest, t0, verify_blake3_digest(digest))
                .await
                .expect("fallback to hub succeeds");
            assert_eq!(res.tier, CacheTier::Hub);
            assert_eq!(&res.bytes, expected);
        }
        assert_eq!(
            lan_fetcher.calls(),
            3,
            "circuit must open after 3 corrupted LAN responses and bypass remaining 7"
        );
        assert_eq!(hub.get_calls(), 10, "zero Hub load amplification");
        assert_eq!(
            local.put_calls(),
            10,
            "corrupted LAN bytes never populated Local"
        );

        // Next 5 objects while peer-bad is still in 5s cooldown (now returning transport errors):
        // All 5 must bypass peer-bad completely (0 new LAN calls) and fetch once from Hub.
        lan_fetcher.set_mode(FakeLanMode::TransportError);
        let t_open = t0 + Duration::from_secs(2);
        for (digest, expected) in &objects[10..15] {
            let res = store
                .get_verified_at(digest, t_open, verify_blake3_digest(digest))
                .await
                .expect("fallback to hub while open");
            assert_eq!(res.tier, CacheTier::Hub);
            assert_eq!(&res.bytes, expected);
        }
        assert_eq!(
            lan_fetcher.calls(),
            3,
            "open circuit must send 0 LAN requests"
        );
        assert_eq!(hub.get_calls(), 15, "zero Hub load amplification");

        // Peer recovers after 5s cooldown -> half-open probe succeeds and closes circuit for
        // remaining 5 objects (0 additional Hub calls!).
        lan_fetcher.set_mode(FakeLanMode::Healthy);
        for (digest, data) in &objects[15..20] {
            lan_fetcher.insert(digest, data.clone());
        }
        let t_recover = t0 + Duration::from_secs(5);
        for (digest, expected) in &objects[15..20] {
            let res = store
                .get_verified_at(digest, t_recover, verify_blake3_digest(digest))
                .await
                .expect("recovered lan hit");
            assert_eq!(res.tier, CacheTier::LanPeer);
            assert_eq!(&res.bytes, expected);
        }
        assert_eq!(lan_fetcher.calls(), 8, "3 initial + 5 recovered LAN calls");
        assert_eq!(hub.get_calls(), 15, "0 Hub calls after LAN peer recovery");

        let snap = metrics.snapshot();
        assert_eq!(snap.lan_failures, 3);
        assert_eq!(snap.lan_circuit_opens, 1);
        assert_eq!(snap.lan_hits, 5);
        assert_eq!(snap.hub_fetches, 15);
        assert_eq!(snap.local_hits, 0);
        assert!(snap.bytes_lan > 0);
        assert!(snap.bytes_hub > 0);
    }

    #[tokio::test]
    async fn lan_404_cache_misses_do_not_trip_circuit_breaker() {
        let local = Arc::new(MemoryObjectStore::new(CacheTier::Local));
        let hub = Arc::new(MemoryObjectStore::new(CacheTier::Hub));
        let lan_fetcher = Arc::new(FakeLanFetcher::new(FakeLanMode::CacheMiss404));
        let circuits = Arc::new(LanPeerCircuitRegistry::default());
        let metrics = Arc::new(CacheTierMetrics::new());
        let lan = Arc::new(LanPeerTier::new(
            lan_fetcher.clone(),
            vec![LanPeerHint {
                device_id: "peer-empty".into(),
                endpoint: "http://127.0.0.1:19993".into(),
            }],
            false,
            circuits.clone(),
            metrics.clone(),
        ));
        let store = TieredObjectStore::new(local, Some(lan), hub.clone(), metrics.clone());

        for i in 0..5usize {
            let data = format!("miss-obj-{i}").into_bytes();
            let digest = blake3::hash(&data).to_hex().to_string();
            hub.insert(&digest, data.clone());
            let res = store
                .get_verified(&digest, verify_blake3_digest(&digest))
                .await
                .expect("hub fallback");
            assert_eq!(res.tier, CacheTier::Hub);
        }

        assert_eq!(lan_fetcher.calls(), 5);
        assert!(!circuits.is_open("peer-empty"));
        let snap = metrics.snapshot();
        assert_eq!(snap.lan_failures, 0);
        assert_eq!(snap.lan_circuit_opens, 0);
        assert_eq!(snap.hub_fetches, 5);
    }

    #[tokio::test]
    async fn local_cas_toctou_not_found_and_corrupt_blob_evict_and_fallback_to_hub() {
        let dir = std::env::temp_dir().join(format!("orbyn-local-toctou-{}", Uuid::new_v4()));
        let cas = CasStore::open(&dir).expect("open cas");
        let local = Arc::new(LocalCasTier::new_chunks(cas.clone(), 10 * 1024 * 1024));
        let hub = Arc::new(MemoryObjectStore::new(CacheTier::Hub));
        let metrics = Arc::new(CacheTierMetrics::new());
        let store = TieredObjectStore::new(local.clone(), None, hub.clone(), metrics.clone());

        // 1. TOCTOU miss: blob was unlinked concurrently on disk before `get_raw` runs ->
        //    `LocalCasTier::get` maps `NotFound` to `Ok(None)` and falls back cleanly to Hub.
        let good1 = b"toctou-good-bytes".to_vec();
        let h1 = blake3::hash(&good1).to_hex().to_string();
        cas.put_verified(&h1, &good1, 10 * 1024 * 1024)
            .expect("seed cas");
        let blob_path1 = dir.join("cas").join(&h1);
        std::fs::remove_file(&blob_path1).expect("unlink underlying file to simulate TOCTOU");
        assert_eq!(
            local.get(&h1).await.expect("NotFound maps to Ok(None)"),
            None
        );
        hub.insert(&h1, good1.clone());

        let r1 = store
            .get_verified(&h1, verify_blake3_digest(&h1))
            .await
            .expect("TOCTOU NotFound must fall back to Hub");
        assert_eq!(r1.tier, CacheTier::Hub);
        assert_eq!(r1.bytes, good1);
        assert_eq!(
            std::fs::read(&blob_path1).expect("re-populated on disk"),
            good1
        );

        // 2. Corrupted local blob on disk: verifier rejects it -> evicted and repaired from Hub.
        let good2 = b"repairable-local-blob".to_vec();
        let h2 = blake3::hash(&good2).to_hex().to_string();
        cas.put_unverified_blob(&h2, b"corrupted-on-disk", 10 * 1024 * 1024)
            .expect("seed corrupt local blob");
        hub.insert(&h2, good2.clone());

        let r2 = store
            .get_verified(&h2, verify_blake3_digest(&h2))
            .await
            .expect("corrupted local blob must evict and fall back to Hub");
        assert_eq!(r2.tier, CacheTier::Hub);
        assert_eq!(r2.bytes, good2);
        assert_eq!(
            cas.get_verified(&h2)
                .expect("local repaired with verified bytes"),
            good2
        );

        let snap = metrics.snapshot();
        assert_eq!(snap.local_hits, 0);
        assert_eq!(snap.hub_fetches, 2);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
