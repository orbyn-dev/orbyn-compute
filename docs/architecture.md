# orbyn-compute architecture

This file is the engineering design and build contract for **Orbyn Compute**. Change it in the same commit as any rule it states.

## 1. Problem

Engineers and AI agents run heavy builds, test suites, containers, and batch jobs on a single laptop while their own Linux, Windows, and macOS desktops and servers sit idle.

Existing remote-compute and mesh tools either depend on external SaaS relays, queues, and object stores, require manual port forwarding or per-machine SSH maintenance, lack strict per-machine CPU/RAM/GPU/storage/politeness ceilings enforced locally on the host, or force AI agents to block on long synchronous shell commands instead of asynchronous, cancellable tasks.

Compute coordinates trusted machines through a self-hosted Hub authenticated by **Orbyn Engine**. See [client and worker setup](setup.md) and [Hub deployment](deployment.md).

## 2. Goals and non-goals

### Goals

- **Self-hosting.** Run the Hub natively or in Docker with dedicated Postgres. A private deployment can use its own ingress. Cloudflare Tunnel is optional.
- **Orbyn Engine identity:** Single Orbyn account, OPAQUE sign-in, Ed25519/X25519 device keys, 6-digit SAS device approval, and signed device revocation via `orbyn-engine` (`api.orbyn.dev`).
- **CLI-first + cross-OS single binary:** Standalone `orbyn-compute` binary for Linux, Windows, and macOS installable from a reviewed source checkout and registerable as an OS service (`systemd`, `launchd`, Windows Service), with an optional Tauri desktop/tray app talking to the same local daemon IPC.
- **Local-only sharing role:** Explicit `DeviceRole` (`client` default on install, `node`, or `both`). Remote machines can pause or drain a node, but can never enable sharing on a `client`-only machine or raise a node's local hard ceiling.
- **Worker consent.** Local `EnableWorker` IPC requires a current trusted Engine device with matching keys and active daemon identity. The daemon applies a reviewed budget under the existing hard ceiling and records a digest of the account, device, public keys and service origins. Opt-in reconnects to the Hub with a fresh device signature and worker role. Identity changes, sign-out, trust loss and explicit authorization rejection clear desktop consent. Remote Resume leaves the node paused until a heartbeat confirms readiness. Existing explicitly configured CLI and scoped workers remain unbound. Optional policy fields default to no desktop owner and no remote resume permission.
- **Persistent stops.** Local pause and drain clear the remote resume marker, including when already stopped. Remote pause records the worker identity only when sharing was enabled. A matching remote resume can restore that pause. Budget updates never change consent and remote updates can only tighten active limits. Pause cancels leases and closes shells. Drain stops intake and allows active work to finish.
- **Per-machine resource & storage controls:** Local enforcement of CPU, RAM, GPU/VRAM, dedicated storage cap, minimum free host disk guard, politeness mode (`dedicated` | `shared` | `idle-only`), and container-first sandboxing (`--network=none` default).
- **End-to-end encrypted payloads:** Inputs, commands, env vars, logs, and artifacts are encrypted on devices with `orbyn-crypto` (`XChaCha20-Poly1305`) before touching the hub or Cloudflare Tunnel.
- **Work splitting & heterogeneous scheduling:** Filter-then-score placement, 30s renewable leases with monotonic fencing tokens, dynamic Longest-Processing-Time (LPT) work-stealing fan-out, and multi-stage task DAGs over BLAKE3 content-addressed chunks.
- **Agent-ready MCP interface:** Local MCP server supporting MCP Tasks (`io.modelcontextprotocol/tasks`: `CreateTaskResult`, `tasks/get`, `tasks/list`, `tasks/cancel`), `notifications/progress`, bounded log slices, and explicit handle tools.

### Non-goals (v1)

- No third-party relays, Tailscale, Redis, NATS, S3, or hosted queues.
- No public multi-tenant compute marketplace or untrusted-stranger job execution.
- No cross-WAN single-process distributed GPU training or tensor splitting (optional direct LAN transfer / gang-scheduling is post-v1).
- No storing heartbeats, job queues, logs, or build artifacts inside `orbyn-engine`'s `/v1/zones` encrypted record store.

## 3. Current system

### `orbyn-compute` (this repository)

This checkout includes 7 Rust workspace crates (`crates/compute-{contracts,core,crypto,hub,node,mcp,cli}`), [Postgres SQLx migrations](../migrations), cross-OS installers (`scripts/install.sh`, `scripts/install.ps1`), Dockerfiles and Compose stacks (`Dockerfile`, `compose.yaml`, `compose.local.yaml`, `compose.staging.yaml`), and the Tauri v2 + React/TypeScript Desktop app & Web Dashboard (`desktop/`). Product-line staging and cross-repo setup docs live in [orbyn-doc](https://github.com/orbyn-dev/orbyn-doc).

### `orbyn-engine` (`orbyn-dev/orbyn-engine`)

Verified capabilities and contracts that `orbyn-compute` builds on:

- **App identity & platform enum:** `crates/orbyn-contracts/src/auth.rs` defines `DevicePlatform::{Web, Ios, Android, Macos, Windows, Linux}` and `DeviceApp::{Planner, Engineering, Compute}` (added in Unit 0 via `migrations/0020_device_app_compute.sql` on `devices.app` and `pending_signups.device_app`). Native OPAQUE sign-up, email verification, sign-in, and read-only session validation (`ORBYN_INTERNAL_ADDR` + `POST /internal/v1/sessions/check` protected by `ORBYN_INTERNAL_TOKEN`) are live.
- **Sessions & device checks:**
  - `crates/orbyn-core/src/accounts/sessions.rs` provides `Accounts::authenticate` (extends sliding 30-day session expiry up to 1 year) and `Accounts::check_session` (read-only validation that checks `revoked_at IS NULL`, `expires_at > now()`, and `d.state <> 'removed'` without writing).
  - `crates/orbyn-server/src/accounts/mod.rs` exposes `GET /v1/devices/current`, which uses `Authed` (`Accounts::authenticate`, mutating `last_seen_at` / `expires_at`) and returns `wire::CurrentDevice` (`crates/orbyn-contracts/src/devices.rs`), which does **not** include `account_id` and is rate/size shaped for client apps rather than high-frequency hub checks.
- **Native device client:** `crates/orbyn-device-client` (`docs/device-client.md`) implements OPAQUE sign-in, OS keychain storage (`KeyStore`), Ed25519/X25519 key management, 6-digit SAS pairing, `HttpApi` (rustls + ring, no env proxy, no redirects, plain `http` restricted to loopback IP literals), and signed removals.
- **Record store limits:** `docs/architecture.md` caps `orbyn-store` at 256 KiB per record, 1 GiB per account, 30 uploads/min per device (60/min per account), and 16 `/v1/sync` WebSockets per account per replica.
- **Trust model caveat:** `docs/engineering.md` notes that until connected-app grants ship, every trusted device of an account receives all zone keys (Planner/Notes included), and establishes the rule that settings raising cost or widening permissions must never sync across machines.
- **Self-hosting pattern:** `docs/staging.md` runs `postgres` (Postgres 17), `migrate`, `server`, `worker`, and `cloudflared` with `127.0.0.1`-only bindings, `ORBYN_CLIENT_IP_HEADER=cf-connecting-ip`, and separate internal Docker networks for sensitive listeners (mirroring `keyservice:8443` vs `8480`).
- **Desktop precedent:** `orbyn-planner` and `orbyn-compute` share the Tauri v2 (`desktop/src-tauri`) over TypeScript/React shell pattern defined in [orbyn-designs](https://github.com/orbyn-dev/orbyn-designs).

## 4. System design

### Topology

```mermaid
sequenceDiagram
  participant C as CLI, Desktop or MCP client
  participant E as Engine API
  participant H as Compute Hub
  participant D as Compute Postgres
  participant S as Encrypted file store
  participant W as Worker daemon
  C->>E: Sign in and approve device
  W->>H: Open outbound WebSocket and advertise capacity
  C->>H: Submit metadata and encrypted inputs
  H->>E: Check account session on private listener
  H->>S: Store encrypted chunks
  H->>D: Admit job and lease eligible shard
  H-->>W: Dispatch on existing connection
  W->>H: Fetch inputs and renew lease
  W->>W: Check local limits, decrypt and run
  W->>H: Report fenced result and encrypted outputs
  H->>D: Record completion
  C->>H: Request status and outputs
  H-->>C: Deliver status and ciphertext
  C->>C: Decrypt locally
```

Engine handles account verification through its own mail worker. Dedicated
workers can authenticate with [scoped credentials](setup.md#dedicated-worker-with-limited-credentials).
The Web Dashboard uses a session in memory and holds no device keys.

### Owners and crate boundaries

Dependency direction is strictly one-way: binary/UI crates call engine/hub/node crates, those call `compute-core` and `compute-crypto`, and `compute-contracts` is a pure leaf crate. No crate duplicates policy clamping, crypto framing, or scheduling logic.

| Crate / Path | Owns | IO | Target |
| --- | --- | --- | --- |
| `crates/compute-contracts` | Wire DTOs (jobs, shards, leases, node telemetry, limits, CAS manifests, MCP types) + `ts-rs` bindings | None | Everywhere |
| `crates/compute-core` | Pure domain statecharts, `clamp_budget`, filter-then-score scheduler, LPT shard ordering, DAG topological planner, CAS action digest, polyglot workflow/affected planning, warm-cache policy | None | Everywhere |
| `crates/compute-crypto` | `XChaCha20-Poly1305` chunk/log/manifest sealing, X25519 per-job key wrapping, BLAKE3 Merkle tree builder/verifier over `orbyn-crypto` | None | Devices + CLI + MCP |
| `crates/compute-hub` | Self-hosted coordinator (`compute.orbyn.dev`): Axum HTTP + WS hub, `orbyn-engine` internal session check, Postgres lease queue, TTL-pruned encrypted CAS | Postgres, HTTP, WS, disk | Server / Hub |
| `crates/compute-node` | Cross-OS worker daemon: `DeviceRole` enforcement, hardware fingerprinting, CPU/RAM/GPU/storage limiters, LRU cache GC, container & process runners, OS service hooks (`systemd`/`launchd`/Windows Service), local IPC server | OS, Docker CLI, WS, IPC | Linux, Windows, macOS |
| `crates/compute-mcp` | MCP server (`stdio` and `127.0.0.1` Streamable HTTP) implementing MCP Tasks (`io.modelcontextprotocol/tasks`), `notifications/progress`, and explicit handle tools | stdio / loopback HTTP, IPC | Laptop / Workstation |
| `crates/compute-cli` | Single `orbyn-compute` binary unifying CLI client, node daemon, MCP server, and hub subcommands | All | Linux, Windows, macOS |
| `desktop/` | Optional Tauri v2 + TypeScript desktop/tray UI (`Orbyn Compute.app`) running an embedded single-instance `compute-node` background daemon (`File::try_lock()`, live `identity.json` reload, tray residency), styled with the open-source [orbyn-designs](https://github.com/orbyn-dev/orbyn-designs) Light, Dark, and Dim design system (components/icons synced via [design-handoff.md](design-handoff.md)); also compiles via `npm run build:web` to a static **Web Dashboard** served by `compute-hub` (`COMPUTE_WEB_DIST_DIR`) or standalone static hosting (`COMPUTE_CORS_ORIGINS`) with ephemeral in-memory bearer sessions (never `localStorage`/cookies; private E2E keys, logs, artifacts, shell, and MCP config stay Desktop/CLI-only) | Tauri IPC -> Local IPC (Desktop) or ephemeral `fetch` -> Hub HTTP (Web) | Linux, Windows, macOS, Web |

**Single-owner rule for CLI and Desktop:** Both `compute-cli` and `desktop/` talk to `compute-node`'s local daemon IPC (Unix domain socket with `0600` permissions on Linux/macOS; user-ACL-restricted Named Pipe on Windows). If no background daemon is running for a `client`-only CLI command, `compute-cli` runs the client library in-process over the same trait boundary without enabling any worker loop.

### Local-only `DeviceRole` and Policy Contract

Each machine chooses its role **locally during setup** (stored in local config, never synced through Orbyn Engine or mutable by remote peers):

| `DeviceRole` | Intended machine | Shares local CPU/RAM/GPU/disk? | Submits remote jobs / runs MCP? |
| --- | --- | --- | --- |
| `client` *(default policy)* | Laptop, CLI-only workstation | Never (worker loop disabled) | Yes |
| `node` | Headless Linux/Windows/macOS server | Yes (within local hard ceiling) | Optional CLI inspection only |
| `both` | Desktop / Mac Studio workstation | Yes when `sharing_enabled = true`; instant toggle via `orbyn-compute share on\|off` or tray | Yes |

**Two-tier local limit model (`node-policy.toml`):**

1. **`ceiling` (`schema_version = 1`):** Hard maximum CPU, RAM, GPU, storage quota, min free host disk, allowed politeness modes, and allowed sandbox (`container` vs explicit `process` opt-in). Editable **only locally** via `orbyn-compute node init` or `node limits set --ceiling` (or local Tauri settings on that machine).
2. **`active_budget`:** Current live limits (can be tightened locally or paused/drained/lowered from the user's app). `compute_core::policy::clamp_budget(ceiling, requested)` strictly enforces `active <= ceiling`, `sandbox <= ceiling.sandbox`, and `role != client`.

**Cross-OS resource & safety enforcement:**

| Resource / Control | App & CLI Setting | Enforcement by OS |
| --- | --- | --- |
| **CPU** | `max_cpu_cores` / `max_cpu_percent` | **Linux:** `cgroups v2` `cpu.max` (`CPUQuota`). **Windows:** Job Object `JOB_OBJECT_CPU_RATE_CONTROL_HARD_CAP`. **macOS:** worker concurrency slot cap + `nice` / `taskpolicy` QoS (`PRIO_DARWIN_BG` in `shared` mode). |
| **RAM** | `max_memory_bytes` | **Linux:** `cgroups v2` `memory.max` + `memory.swap.max=0`. **Windows:** Job Object `JOB_OBJECT_LIMIT_JOB_MEMORY` + kill-on-close. **macOS:** container `--memory` when containerized; for native processes, active RSS polling watchdog with SIGTERM -> SIGKILL (macOS exposes no kernel per-process-tree memory cgroup). |
| **GPU / VRAM** | `gpu_enabled`, `gpu_devices[]`, `max_vram_bytes` | Scheduler admission constraint + exclusive GPU lock per slot; container `--gpus` / `--device` pass-through on Linux/Windows; Metal capability tag on macOS (not mid-job preempted). |
| **Storage** | `data_dir`, `max_storage_bytes`, `min_free_disk_bytes`, `max_job_scratch_bytes` | Pre-lease `statvfs` / `GetDiskFreeSpaceExW` check; refuses new leases with `disk_pressure` if host free space < `min_free_disk_bytes`; LRU garbage collector evicts unpinned CAS blobs & expired workspaces to stay <= `max_storage_bytes`. |
| **Politeness & Schedule** | `dedicated` \| `shared` \| `idle-only`, `idle_after_secs`, `pause_on_battery`, quiet hours | OS idle probe (`GetLastInputInfo` on Windows, `CGEventSourceSecondsSinceLastEventType` on macOS, Wayland/X11/logind idle + `/proc/loadavg` on Linux) + AC power check. When user returns in `idle-only`, running lease is paused/gracefully cancelled and re-queued elsewhere. |
| **Sandbox** | `container` (default) or `process` (opt-in) | The daemon probes `docker info` and runs `docker run` with network off by default, dropped capabilities, a non-root user, a job workspace and optional caches. A native job requires the local ceiling, active budget and job request to permit `process`. It can access the daemon user's files and network. See [worker setup](setup.md#native-processes-require-explicit-trust). |

### Data shapes, queue, and scheduling

**Compute Hub Postgres schema (separate database from `orbyn-engine`):**

- `nodes (device_id PK, account_id, name, platform, role, status, capabilities_json, active_budget_json, last_heartbeat_at, session_checked_at)`
- `jobs (id PK, account_id, submitter_device_id, kind, priority, priority_rank, retry_policy, failure_policy, queue_timeout_secs, state, manifest_digest, wrapped_key_recipients, idempotency_key, created_at, completed_at)` — `kind IN ('single', 'fanout', 'dag')`; `retry_policy IN ('idempotent', 'at_most_once')` (default `'idempotent'`); `failure_policy IN ('fail_fast', 'continue_on_error')` (default `'fail_fast'`); `priority IN ('background', 'batch', 'interactive')` (`priority_rank` `0/1/2`); unique index on `(account_id, idempotency_key) WHERE idempotency_key IS NOT NULL`.
- `account_queue_state (account_id PK, paused, updated_at)` — per-account queue pause flag toggled by `/v1/queue/pause` and `/v1/queue/resume`.
- `shards (id PK, job_id FK, shard_index, state, constraints_json, deps_remaining_count, estimated_ms, attempt, max_attempts, lease_id, assigned_device_id, output_digest, exit_code)` — `state IN ('waiting_for_node', 'queued', 'leased', 'staging', 'running', 'uploading', 'completed', 'failed', 'skipped', 'unknown_outcome', 'cancelled', 'timed_out')`.
- `shard_edges (job_id, parent_shard_id, child_shard_id, PK(job_id, parent_shard_id, child_shard_id))`
- `leases (lease_id PK, shard_id FK, device_id FK, expires_at, released_at)` — monotonic UUIDv7/sequence fencing token checked on every progress/log/completion write.
- `cas_objects (account_id, blake3_hash, size_bytes, expires_at, disk_path, PK(account_id, blake3_hash))`
- `shard_duration_stats (account_id, shard_key_hash, ema_duration_ms, updated_at)` — feeds LPT ordering without storing plaintext names. Affected tests send a versioned BLAKE3 digest of the normalized project scope, target (including command and partition), and container image. The digest stays stable across source edits and job reordering. It only identifies timing history. For keyed shards with a zero estimate, the Hub uses the account’s historical duration or 15 seconds on first submission. An explicit positive estimate takes precedence, and unkeyed shards keep the submitted estimate.

**Submission admission & offline-node routing:**

- **Admission backpressure (`COMPUTE_MAX_QUEUED_JOBS`):** Before inserting a new job (`POST /v1/jobs`), Hub counts pending/queued jobs (`waiting_for_node` + `queued`) for that `account_id`; if `>= max_queued_jobs` (default `64`), Hub rejects with HTTP `429 Too Many Requests` (`Retry-After: 5`).
- Before queueing, Hub checks registered `node`/`both` devices for the account against the job's hard constraints (`os`, `arch`, `gpu`, `min_ram`, `sandbox`, or pinned `--node`). If **zero registered nodes can ever match**, Hub rejects immediately with `400 no_capable_node`.
- If capable nodes exist (or a pinned `--node` is named) but **all matching nodes are currently `Offline`, `Paused`, or in `disk_pressure`**:
  - When `queue_timeout_secs == 0` (`--no-wait`), Hub fails fast with `503 matching_nodes_offline` listing the matching node names and states.
  - Otherwise shards enter `waiting_for_node` up to `queue_timeout_secs` (default **60s** for interactive MCP/CLI; configurable `--wait` for batch), transitioning to `queued` as soon as a matching node returns `Ready`, or failing with `503 matching_nodes_offline` if the wait expires.

**Scheduling algorithm (`compute-core::scheduler`):**

1. **Dequeuing:** When the account's queue is not paused (`account_queue_state.paused = false`), Hub claims ready shards (`state = 'queued' AND deps_remaining_count = 0`) in priority + FIFO + LPT order (`priority_rank DESC, created_at ASC, estimated_ms DESC`) using `FOR UPDATE SKIP LOCKED`. With live nodes, each pass checks the first 128 ready shards. If all 128 are blocked, the Hub scans one further page of up to 128 shards, resuming from the last sort key on subsequent blocked passes. A grant, a short page, or an offline fleet resets the scan. The cursor is local to the Hub and grants still require the normal eligibility checks.
2. **Filter (hard constraints):** Node must be `Ready`, `role IN ('node', 'both')`, `sharing_enabled = true`, not `disk_pressure`, **`active_lease_count < budget.max_concurrent_leases`** (default `2`, clamped `1..=64`, also enforced locally by `compute-node`), **`device_id IN job.wrapped_key_recipients`** (so a node paired *after* job submission is never handed a shard it cannot decrypt), and matching OS/arch/runtime/GPU/VRAM/sandbox/free-RAM/free-CPU/free-storage.
3. **Score (soft ranking):**
   - `+100` warm cache affinity (node already holds input root or dependency digests in its local CAS report),
   - `+40` node tier (`dedicated` > `idle-only` currently idle > `shared`, avoiding battery laptops unless pinned),
   - `+30 * free_headroom_ratio` (spreads parallel shards across owned nodes rather than crowding one box),
   - deterministic tie-break on `device_id`.
4. **Dynamic work-stealing & multi-shard failure policy:** Shards are never pre-assigned to nodes in a fan-out. Every idle capable node pulls the next longest eligible shard when a slot frees, eliminating tail-latency stragglers across fast servers and slower PCs. When a shard finishes in `Failed` or `UnknownOutcome`:
   - `failure_policy = 'fail_fast'` (default for builds): Hub immediately cancels sibling `queued`/`leased`/`running` shards and marks downstream DAG shards `Skipped`.
   - `failure_policy = 'continue_on_error'` (test matrices/evals): independent shards keep running, and only direct/transitive downstream DAG dependents are marked `Skipped`.

### Statecharts

```mermaid
stateDiagram-v2
  [*] --> WaitingForNode: "Matching nodes all offline or paused (queue_timeout > 0)"
  [*] --> Queued: "Matching node Ready (deps=0) or DAG deps cleared"
  WaitingForNode --> Queued: "Matching node becomes Ready"
  WaitingForNode --> Failed: "queue_timeout_secs expired (503 matching_nodes_offline)"
  WaitingForNode --> Cancelled: "User or MCP tasks/cancel"

  Queued --> Leased: "Scheduler grants lease_id (TTL 30s)"
  Leased --> Staging: "Node pulls missing E2E chunks"
  Staging --> Running: "Sandbox spawned; lease heartbeats renew"
  Running --> Uploading: "Process exits; sealing output chunks"
  Uploading --> Completed: "Commit matches active lease_id"

  Leased --> Queued: "Lease expired (30s) or node lost, attempts < max"
  Staging --> Queued: "Lease expired or paused/preempted, attempts < max"
  Running --> Queued: "idempotent job: node lost/preempted, attempts < max"
  Running --> UnknownOutcome: "at_most_once job: node lost or lease expired (no auto-retry)"

  Leased --> Failed: "Attempts exhausted"
  Staging --> Failed: "Attempts exhausted or bad digest"
  Running --> Failed: "Workload failure (OOM 137, non-zero exit, scratch breach) or attempts exhausted"
  Running --> TimedOut: "Job deadline exceeded"
  Queued --> Skipped: "Upstream DAG dependency failed or fail_fast triggered"

  Queued --> Cancelled: "User or MCP tasks/cancel"
  Leased --> Cancelled: "Cancel signal pushed to node"
  Staging --> Cancelled: "Cancel signal pushed to node"
  Running --> Cancelled: "SIGTERM / Ctrl-Break -> hard kill"
```

```mermaid
stateDiagram-v2
  [*] --> Offline
  Offline --> Connecting: "Outbound wss + session check + Ed25519 proof"
  Connecting --> Ready: "role in (node, both) and sharing_enabled"
  Connecting --> Paused: "role=both and sharing_enabled=false"
  Ready --> Draining: "User clicks Pause/Drain or idle-only owner returned"
  Draining --> Paused: "Active leases finish or preempted"
  Paused --> Ready: "Sharing resumed / idle threshold met"
  Ready --> Offline: "WS closed or 90s idle timeout"
  Ready --> Revoked: "Engine check_session returns 401/removed"
  Paused --> Revoked: "Engine check_session returns 401/removed"
```

### End-to-end encryption & chunked CAS

- **Key wrapping:** For each job, the submitter reads `GET /v1/devices` and generates a random 256-bit `job_key`, wraps it with one-time X25519 + HKDF-SHA256 (`orbyn-crypto`) to **every currently trusted `node`/`both` device on the account (including currently offline ones)** plus the submitter's own key, records `wrapped_key_recipients`, and signs the job header with its Ed25519 key. Offline servers can therefore execute already-queued shards as soon as they reconnect, while Hub prevents scheduling onto any newer device paired after submission.
- **Chunking & sealing:** File blobs are split into **<= 8 MiB** chunks (well inside Cloudflare Tunnel's 100 MiB request ceiling), compressed (zstd), and sealed with `XChaCha20-Poly1305`:
  - **v3 account-scoped objects (`MANIFEST_VERSION_V3 = 3`):** Submitter-only devices (`client` or `both`) hold an **Account Object Key (AOK)** persisted locally in `aok.json` (`0600`) and distributed strictly across verified trusted `app == "compute"` submitters with signed `compute-submitter/v1` claims via `orbyn-engine`'s `compute.objects` keychain (`orbyn/zone-key/v1` + `orbyn/zone-key-rotation/v1`; rotated via `orbyn-compute keys rotate`, with Hub's `compute_aok_head` acting solely as an advisory CAS tie-breaker). `role == node` and `OrbynScoped` workers never hold the AOK. From AOK, submitters derive `(id_key, dek_key)` via HKDF-SHA256 (`orbyn/compute/object-id/v1`, `orbyn/compute/object-dek/v1`), and for each chunk (`"chunk"`) or compact binary `TreeObjectV3` (`"tree"`, split above `V3_TREE_SPLIT_FANOUT` via `InlineShard`s), compute `pt_digest = BLAKE3(plaintext)`, `object_id = BLAKE3-keyed(id_key, kind || pt_digest)`, and `dek = BLAKE3-keyed(dek_key, kind || pt_digest)`. Payloads are sealed with a fresh random 24-byte nonce (`orbyn/compute/object/v1`, AAD `(account_id, "obj/v1", kind, object_id)`), uploaded lexically after `/v1/objects/missing` to `/v1/objects/{object_id}` (`AuthUser`-only writes, immutable while unexpired, `MIN_EVICT_AGE = 30m` LRU eviction unlinking disk files only after commit), and unlocked per job by sealing `RootCap { root_object_id, root_dek, root_pt_digest, total_bytes }` under `JobKey` (`orbyn/compute/root-cap/v1`). Per-shard `.orbyn/shards/<id>.json` command specs stay job-scoped in `/v1/cas?scope=<job_id>` sealed under `JobKey`. Workers fetch v3 objects by `pt_digest` locally or over LAN, fall back to `GET /v1/objects/{object_id}` (requiring an active v3 lease for `OrbynScoped` workers), and report only explicit manifest digests and v3 tree `object_id`s in heartbeat `warm_cas_digests` (never scanning `CasStore` or emitting v3 `pt_digest`s/leaf chunks).
  - **v2 tree manifests & v1 legacy:** Phase 1a job-scoped `TreeObject`s (`orbyn/compute/tree/v1`), legacy inline manifests (`orbyn/compute/manifest/v1`), DAG parent outputs, output artifact manifests, and offline LAN staging remain supported alongside `v3 -> v2 -> v1` rolling-upgrade fallback. Both v2 and v3 enforce Unicode NFC + case-folding collision rejection, DAG-bomb bounds (`MAX_TREE_DEPTH = 128`, `MAX_TREE_ENTRIES = 250_000`, `MAX_TREE_VISITS = 250_000`), and **Phase 2 want-only sparse checkouts**: normalized `sparse_paths` stay E2E-encrypted inside `EncryptedShardCommand` (sealed under `JobKey`, Hub-blind) and are read by the worker *before* workspace traversal (`GET /v1/cas` command blob on v3; `.orbyn/shards/<shard_id>.json` tree walk on v2; inline/LAN manifest command entry on v1 and LAN staging), so unrequested subdirectories and blobs are never fetched from LAN or Hub or materialized on disk. Log frames use `orbyn/compute/log/v1`.
- **Hub blindness:** `compute-hub` stores ciphertext bytes indexed by `(account_id, blake3_hash)` and forwards sealed log frames; it never holds `job_key` or unwraps payloads.
- **Client-side incremental snapshots & derived data (`snapshots.json`, `0600`):** Each submitting device maintains a strictly local `<config_dir>/snapshots.json` (`0600`, ring-capped at 64 snapshots per workspace and 64 LRU workspaces) recording `SnapshotLineage` (IDs, parent chain, commit SHA, changed-file counts, bytes transferred/saved — never transmitted with plaintext paths to Hub), the latest workspace file-hash map, and incremental `DerivedData` indices (`FileTestTargetIndex`, `AffectedPathIndex`, and 512-entry EMA `ShardDurationHistory`). Both CLI and daemon IPC `logout --forget` delete `snapshots.json`.

### Polyglot sharding, presets, and persistent warm-cache volumes

- **Polyglot Sharding & Built-in Presets (`compute-core::{workflows,affected}`):**
  - Deterministic sharding and affected-target planning support Rust (`rust-check`, `rust-test` via `cargo nextest` `--partition` or `cargo test` fallback, plus optional `cargo clippy`), JS/TS (`web-check` via `tsgo`/`tsc` + `eslint --cache`, `web-test` with `node-vitest` alias via `vitest --shard`, `playwright-e2e` via `playwright test --shard` across `npm`/`pnpm`/`yarn`/`bun`), Python (`python-test` with `python-pytest` alias via EMA duration-balanced `pytest` with `uv`/`.venv`/system), Go (`go-test`), and generic `--shards 1..=64` runs (expanding `{shard_index}`, `{shard_zero_index}`, `{shard_count}` and injecting `ORBYN_SHARD_INDEX`, `ORBYN_SHARD_ZERO_INDEX`, `ORBYN_SHARD_COUNT`).
  - Curates 10 `WorkloadPresetView` entries across `build-test` (the 7 build/test presets above) and `ai-batch` (`whisper-transcribe`, `pytorch-cuda`, `llama-cpp-batch`), shared across CLI (`orbyn-compute presets`), MCP, and Desktop (`list_workload_presets`).
- **Persistent Warm-Cache Volumes (`compute-core::cache_policy`, `compute-node::cache`):**
  - Persistent dependency/build caches (`rust`, `node`, `python`, `go`, `cxx`, `custom`; modes `read-write`, `read-only`, `warm-once`) live outside `workspace_dir` under `<data_dir>/warm_caches/<blake3_hex>/`, so they are never uploaded as job outputs or deleted on shard exit.
  - Volumes are keyed by `(account, scope, toolchain, key)`, RAII-pinned while mounted via `WarmCacheLease` (reported in `CacheStatusView` via `warm_cache_bytes`, `warm_cache_entries`, `warm_cache_pinned`), LRU-evicted alongside CAS blobs under `max_storage_bytes` + `min_free_disk_bytes`, and wiped on `logout --forget`.
  - `CacheMountPolicy` stays sealed inside `EncryptedShardCommand` under `JobKey` (Hub-blind), with cross-OS path normalization (`docker_bind_path` for container bind mounts and Windows environment variable preservation).

### Account sign-in for the web dashboard

The Account portal can issue an opaque, short-lived `compute:read` grant through Engine. A web grant has the prefix `ocw_` and a 43-character suffix. Ordinary Engine session tokens are 43 characters in total, so the prefix alone does not distinguish them. The Hub checks the grant on every request via private `POST /internal/v1/sessions/check-compute-web`, authenticated by `x-orbyn-internal-token`. The only authority returned is an account ID for the exact read scope with a positive lifetime. Invalid, revoked or expired grants are rejected. Engine outages fail closed without caching a previous decision.

The web principal can only read `GET /v1/queue`, `GET /v1/jobs`, `GET /v1/jobs/{id}` and `GET /v1/nodes` for its account. Job details expose state, priority, kind, timestamps and shard progress. Fleet entries expose only role and status. These responses disable caching. No device identity or key is issued. The grant cannot authorize a WebSocket, mutation, log, pairing, CAS, claim or encrypted-object request. Trusted device API clients retain the full original response shapes.

### Device approval (SAS)

When Engine supplies `capabilities`, Compute requires a complete version 1 contract. `email_code` must be `approve` to authorize the code flow. `status_only` and `unavailable` leave independently advertised links and signed pairing available. Malformed or future contracts disable these actions without changing enrollment. Pre-versioned servers omit the entire field and retain legacy email and signed pairing routes. A code response alone never establishes enrollment. Native commands recheck before use. The desktop build flag `VITE_COMPUTE_KEY_STATUS` controls peer diagnostics only. Counting verified peers cannot prove possession of a current `compute.objects` key.

Engine reports enrollment through `GET /v1/devices/current`. Compute requires the signed-in device ID and both public keys to match. Unknown states fail closed. Enrollment, signed peer trust, access to `compute.objects` and worker consent are independent.

- **Email approval** — A pending desktop device may request a link to Devices or an eight-digit code from the production, staging or local Engine. After `POST /v1/devices/approval-email/verify`, Compute reads the current device again. A legacy status-only response keeps controls available while Engine reports pending. Once enrolled, refresh the signed device list, preserve any active pairing, and notify the embedded daemon. A denied list refresh preserves the joined request for retry. Returning to Settings or reconnecting also refreshes status. Check again after a lost response before resubmitting.
- **Two-way SAS (`orbyn-engine` `/v1/devices/approvals/*`):** `compute-node::approval` also implements two-way 6-digit SAS pairing byte for byte, ported from `orbyn-auth-client` and `orbyn-client/src/{pairing,trust}.rs`, with no engine crate dependency, when sharing encrypted account keys across devices:

  - **Steps:** the approver commits to a nonce, the new device sends its nonce, the approver checks the server shows the keys it started with and reveals, both show `SAS = 6 digits of SHA-256(orbyn/approval-sas/v1[/described] ‖ pairing ‖ r_A ‖ r_D)`, the approver signs `orbyn/device-approval/v3` over the pairing, the new device's name/platform/app and the hash of a format-3 endorsement (`orbyn/approval-endorsement/v3`), and the new device checks all of it before it sends the code. Compute vouches for no protection setting (sequence 0).
  - **Own trust view:** each device keeps `device-trust.json` (`0600`, public keys only): itself, its approver and the devices that approver endorsed are anchors; every other device counts only through a verified `approval_signature` chain to a pinned device listed as trusted with the same keys, after signed removals (`orbyn/device-removal/v1`) are resolved as one fixpoint. The new device keeps its joined approval in `approval-join.json`; an approver keeps its nonce in memory only. `logout --forget` deletes both files.
  - **Surfaces** — `orbyn-compute devices list|status|approve|deny` and desktop Settings → Account. A trusted signer can pair with an enrolled peer whose keys are still unverified or approve a pending device. Recheck both identities, keys, descriptor and eligibility before signing. The CLI reports `signed` and `awaiting_peer_confirmation` after signing. The recipient checks the displayed digits against the latest request and rereads enrollment before saving peer trust. The web dashboard holds no device keys and hides approval.
  - **Deny** is a signed removal of the pending device; the engine requires a password sign-in in the last ten minutes.
  - Test vectors in `crates/compute-node/testdata/engine-approval-vectors.json` were produced by `orbyn-engine`'s own client code.

### CLI, installer, and MCP interface

[Install from source](setup.md#install-from-source) with `cargo install --locked --path crates/compute-cli`.
The installer scripts require hosted archives and checksums. Public release
availability is unverified. A new policy starts as a client. Pairing without
an existing policy defaults to `client` with sharing off. Hub commands include
`--role client` for older CLIs. Only an explicit `--role node` or `--role both`
enables sharing during first pairing. Pairing never updates an existing policy.

**CLI commands (`--json` supported on all read/control commands):**
- `orbyn-compute signup` / `verify-email` / `login` / `pair --code <XXXX-XXXX> --hub <URL>` / `devices [list | status | approve <id> | deny <id>]` / `logout [--forget]`
- `orbyn-compute node init --role client|node|both --mode dedicated|shared|idle-only --cpu <N> --ram <size> --storage <size> --min-free-disk <size> --sandbox container|process`
- `orbyn-compute node limits show | set ...` (`--ceiling` required locally to raise hard caps; `--allow-shell true` enables opt-in E2E remote shell)
- `orbyn-compute share on|off`, `node start|pause|drain|rename <name>|quiet-hours|wol|wake <id>`, `service install|uninstall|status|logs`, `cache status|prune`, `keys rotate`, `snapshots list [--dir <DIR>] [--limit <N>]`
- `orbyn-compute nodes`, `presets [--category build-test|ai-batch]`, `test [dir] [--framework auto|cargo|cargo-nextest|vitest|playwright|pytest|go-test|generic] [--shards <1..=64>] [--nextest] [--check] [--clippy|--include-clippy] [--filter <EXPR>] [--sparse <PATH>...] [--affected --base-ref <REF> --features <CSV> --dry-run] [--no-warm-cache] [--cache-scope <KEY>] [--cache-read-only] [--cache-mount <SPEC>...] [--cache-ecosystem <ECOSYSTEM>...]` (auto-shards `cargo`/`cargo-nextest`, `vitest`, `playwright`, `pytest`, `go-test`, or plans mixed-toolchain affected targets and records EMA shard durations), `bisect --good <REV> --bad <REV> [--first-parent] [--max-parallel <N>] [--retries <N>] [--skip-exit-code <CODE>] -- <cmd...>` (parallel N-ary bisect via bounded pure-Rust `git archive` extraction; advisory-only revert command), `watch [dir]`, `run [--preset <id>] [--shards <1..=64>] [--os ...] [--gpu] [--vram-gib <N>] [--node ...] [--sync .] [--sparse <PATH>...] [--priority ...] [--no-warm-cache] [--cache-scope <KEY>] [--cache-read-only] [--cache-mount <SPEC>...] [--cache-ecosystem <ECOSYSTEM>...] -- <cmd...>`, `fanout ...`, `dag ...`, `jobs`, `status <id>`, `logs <id> [-f]`, `artifacts <id> -o <dir>`, `cancel <id>`, `shell <device-id>`, `queue status|pause|resume|priority <id> <priority>`
- `orbyn-compute mcp [--stdio | --http 127.0.0.1:<port>]`, `mcp print-config` (one-click setup for `Claude Desktop`, `Cursor`, `Windsurf`, and `Antigravity` lives in Desktop `Settings → MCP & Agents` via `compute_node::mcp_setup`)
- `orbyn-compute hub migrate|serve`

**MCP server (`compute-mcp`):**
- Synchronous inspection tools: `compute_nodes` (fleet capacities, limits, health), `compute_presets` (`category`: `build-test` / `ai-batch`), `compute_cache_status` (`warm_cache_bytes`, `warm_cache_entries`, `warm_cache_pinned`, CAS usage, disk pressure), `compute_plan` (dry-run placement & shard preview without executing), `compute_telemetry_summary` (read-only fleet, queue depth/p95 wait, CAS cache-tier hit/error/circuit-open counters, and bounded recent failure IDs over `window_secs = 10..=86_400`, default `300`; never exposes plaintext paths, commands, logs, or secrets).
- Asynchronous tools implementing **MCP Tasks (`io.modelcontextprotocol/tasks`)** + `notifications/progress` + explicit fallback handle tools: `compute_run` (supports `preset`, `shards` `1..=64`, `cache_policy`, `no_warm_cache`), `compute_fanout` (supports `preset`, `cache_policy`, `no_warm_cache`), `compute_dag` (supports `preset`, `cache_policy`, `no_warm_cache`), `compute_affected_tests` (supports `runner`, `use_nextest`, `check_only`, `clippy`/`include_clippy`, `filter`, `shards` `1..=64`, `cache_scope`, `cache_policy`, `no_warm_cache`), `compute_bisect` (advisory-only `suggested_revert_cmd`; never runs `git revert` or pushes), `compute_status`, `compute_logs` (bounded byte/line window <= 64 KiB per call so logs cannot flood agent context), `compute_artifacts`, `compute_cancel` (`tasks/cancel`).

### Representative end-to-end call and result

**Request (MCP `tools/call` for `compute_fanout` with Tasks capability):**

```json
{
  "method": "tools/call",
  "params": {
    "name": "compute_fanout",
    "arguments": {
      "idempotency_key": "0194b1e0-8a2c-7f10-9a11-4439b8dc506e",
      "sync_root": "/workspace/project",
      "constraints": { "sandbox": "container", "min_ram_gb": 8 },
      "shards": [
        { "id": "crate-core", "cmd": ["cargo", "test", "-p", "core"] },
        { "id": "crate-hub", "cmd": ["cargo", "test", "-p", "hub"] },
        { "id": "web-e2e", "cmd": ["pnpm", "test:e2e"] }
      ]
    },
    "_meta": { "io.modelcontextprotocol/tasks": { "ttl": 3600000 }, "progressToken": "fan-01" }
  }
}
```

**Execution path (including mid-run node sleep):**
1. `compute-mcp` seals missing <= 8 MiB workspace chunks, uploads them to `compute.orbyn.dev/v1/cas`, submits the job, and immediately returns `CreateTaskResult { taskId: "job_0194...", status: "working" }`.
2. Hub orders shards by cached duration (`web-e2e` longest -> `crate-hub` -> `crate-core`). It leases `web-e2e` (`lease_id = L1`, `attempt = 1`) to `linux-srv` (`dedicated`) and `crate-hub` (`lease_id = L2`, `attempt = 1`) to `win-rtx` (`shared`).
3. Halfway through `crate-hub`, `win-rtx` goes to sleep. After 30s without a heartbeat, Hub expires `L2`, requeues `crate-hub` (`attempt = 2`), and leases it as `L3` to `linux-srv` (which already has warm CAS blobs).
4. `win-rtx` later wakes up and tries to upload `L2`'s result; Hub rejects it with `409 lease_superseded`, and `win-rtx` discards the stale output.

**Final task result (`tasks/get`):**

```json
{
  "taskId": "job_0194...",
  "status": "completed",
  "summary": {
    "total_shards": 3,
    "completed": 3,
    "failed": 0,
    "requeued_attempts": 1,
    "nodes_used": ["linux-srv"]
  },
  "artifacts_manifest": "blake3:9f82c1..."
}
```

### Agent verification and compute optimization

The [Engineering integration contract](engineering-integration.md) keeps
agent intent and review authority at the client. Engine validates identity.
The Hub remains the compute relay and lease authority. Local CLI and MCP
share the [change and verification protocol](agent-changes.md). Private Git
objects pin selected content and dependencies. The verification request
binds the candidate, policy and timeout. A job-key authenticator binds
subscription metadata to the candidate and origin. A passing remote check
requires the exact shard set, completed states and explicit zero exit codes.
Evidence is advisory. The [GitHub adapter](github-integration.md) checks
a separate hosted run on the exact PR head or merge-group commit.

Migrations 0009 and 0010 add worker duration, scoped reuse and detached
execution tracking. Transactional election serializes eligible work per
account and action hash. Followers keep separate job records and require
source envelope coverage for all recipients and the submitter. Cancellation
detaches a subscriber. The last subscriber releases the lease. A retained
lease keeps its original job keys and fence. Expiry, failure and revocation
allow remaining eligible work to be scheduled again. Successful reuse
requires a live cache entry and available output content where applicable.

Migration 0011 ties each completed cache entry to its producing lease and
the original shard constraints. The Hub checks its current node registry
at reuse time. Only a ready, sharing producer in the same account can
supply a hit. Revocation or changes to account, platform, role or active
budget rotate a random policy epoch. Execution capabilities, including
architecture, runtime list, container support and shell permission, also
rotate it. Utilization and warm-cache telemetry do not. A hit locks the
producer against concurrent revocation and requires a heartbeat less than
30 seconds old and a session check less than 60 seconds old. These limits
bound stale evidence after a Hub crash. Longer recheck intervals can reduce
cache hits. Reconnecting after revocation cannot
restore the previous epoch. Missing provenance, including entries from
older writers, causes a miss. Compute-only worker certificates cannot
supply reusable results because the Hub cannot revalidate the full issuer
chain from the cache. Their work still completes for the submitting job.
A worker disconnect or pause temporarily prevents reuse. This check uses
Hub state and does not replace independent hosted verification.

Only successful uncached execution samples train duration estimates.
Desktop, Web and MCP distinguish reuse and measured worker elapsed time.
The [optimizer](compute-throughput.md) evaluates fan-out within eligible
capacity and local ceilings. Full workspace inputs remain the default.
The affected Cargo planner follows reverse dependencies through all scanned
packages. It includes renamed, workspace, development, build, optional and
target-specific edges regardless of the host or currently enabled features.
Manifest edits, build scripts, recognized generated files, uncertain graphs and
unclassified inputs expand to all discovered Cargo targets. Discovery errors
stop the plan. This is advisory. Arbitrary file reads and build-time generation
still require independent full verification.

Sparse Cargo reuse requires an explicit hermetic declaration and an
isolated, offline runner with a pinned image and platform. Shadow comparisons
bypass reuse. A discrepancy disables the local optimization.

## 5. Alternatives rejected

| Rejected alternative | Reason rejected |
| --- | --- |
| Store job queues, heartbeats, logs, and artifacts in `orbyn-engine` `/v1/zones` | Blocked by `orbyn-engine`'s hard limits (`30 uploads/min/device`, `256 KiB/record`, `1 GiB/account`, `16 /v1/sync` WebSockets). |
| Use third-party mesh/relays/queues/object stores (Tailscale, hosted iroh, Redis, S3) | Violates self-hosted zero-external-service constraint and adds extra accounts/billing. |
| Merge `compute-hub` routes into the `orbyn-engine` binary | Couples high-churn ephemeral CAS storage and worker WebSockets to the low-volume personal encrypted sync server. |
| Allow remote clients to enable sharing or raise resource limits | Violates host sovereignty: a user must explicitly enable sharing and set hard ceilings locally on each machine. |
| Static equal-count shard splitting (e.g., 50/50 split) | Causes severe tail latency when pairing a fast Linux server with a slower laptop/desktop; dynamic pull + LPT adapts automatically. |
| Native host process execution as default sandbox | Allows agent-submitted jobs to touch host files/network unisolated; container-first (`--network=none`) is the safe default. |

## 6. Failure and recovery

| Failure scenario | Detection | Recovery behavior |
| --- | --- | --- |
| **Worker sleeps, reboots, or disconnects mid-job** | Missed 10s heartbeat; 30s lease TTL expires | If `retry_policy = 'idempotent'`, Hub marks lease lost and re-queues shards (`attempt < max_attempts`). If `retry_policy = 'at_most_once'`, Hub transitions the shard to `UnknownOutcome` and never auto-retries a potentially side-effecting run. |
| **Network partition / zombie worker (split-brain)** | Renewal missed on worker or stale `lease_id` on Hub | **Dual fencing:** Hub rejects late commits with `409 lease_superseded`, and the worker **self-fences** by killing its local container/process at `lease_expires_at - 5s` whenever lease renewal has not been ACKed. |
| **Poison-pill workload (OOM `exit 137`, crash, scratch breach)** | Container OOM-killed (`137`), non-zero exit, or `max_job_scratch_bytes` exceeded | Classified as workload failure, not host loss: shard moves directly to `Failed` without bouncing across healthy servers (unless caller opted into `retry_on_exit_codes`). |
| **Pinned node down or all matching nodes offline** | Admission / scheduler capability check | If no registered node can ever match -> `400 no_capable_node`. If matching nodes exist but all are `Offline`/`Paused`/`disk_pressure` -> `WaitingForNode` up to `queue_timeout_secs` (default 60s; `--no-wait` fails immediately), then `503 matching_nodes_offline` naming the down/paused nodes. |
| **Partial failure in multi-shard `fanout` or `dag`** | Any shard reaches `Failed` or `UnknownOutcome` | `fail_fast` (default) immediately cancels sibling shards and marks downstream DAG shards `Skipped`; `continue_on_error` lets independent shards finish and skips only transitive DAG dependents. |
| **Device revoked in `orbyn-engine`** | Hub calls `orbyn-engine` `POST /internal/v1/sessions/check` every 30s on active WS connections and on every HTTP call | Explicit `401` / removed device immediately closes WS (`1008`), marks node `Revoked`, cancels its active leases, and re-queues `idempotent` shards. |
| **`orbyn-engine` brief outage or rolling deploy while Hub is up** | Internal `/internal/v1/sessions/check` returns `5xx` or connection timeout | Hub keeps already-authenticated WS connections alive under a **120s transient grace window** (while blocking new handshakes/logins), then drops them if `orbyn-engine` remains unreachable past 120s. |
| **Hub container restarts / deploys** | Hub boot with active Postgres leases | Hub applies a **45s startup lease grace window** before sweeping pre-existing leases; reconnecting nodes send active `(shard_id, lease_id)` pairs on handshake and re-attach seamlessly. |
| **Cloudflare Tunnel idle drop or transient blip** | 30s WS ping / 90s idle close | Node reconnects with jittered exponential backoff (`1s`..`60s`), reconciles active `(shard_id, lease_id)`, or discards orphaned local work if already superseded/self-fenced. Running multiple `cloudflared` connectors avoids tunnel-container downtime. |
| **Prolonged `compute.orbyn.dev` or WAN internet outage** | Sustained Hub unreachability past lease TTL | Workers self-fence expired leases and back off reconnects. In **Unit 6**, laptops can fall back to **offline LAN direct offload** using locally pinned Ed25519/X25519 keys from `orbyn-device-client` with zero internet. |
| **Node disk nears capacity** | Pre-lease `statvfs`/`GetDiskFreeSpaceExW` check < `min_free_disk_bytes` or cache > `max_storage_bytes` | LRU GC runs first; if still under guard, node refuses leases with `disk_pressure` until space clears. |
| **Duplicate MCP/CLI submission after network error** | Unique index `(account_id, idempotency_key)` | Hub returns the existing `job_id` and state instead of spawning duplicate work. |
| **Chunk upload interrupted mid-transfer** | Client retries missing BLAKE3 hashes | `POST /v1/cas/missing` returns only unstored hashes; already-uploaded <= 8 MiB chunks are skipped. |
| **Corrupted or tampered blob** | BLAKE3 digest or `XChaCha20-Poly1305` AEAD tag mismatch on node | Node rejects before spawning sandbox, drops bad local blob, and reports deterministic error (`cas_integrity_error`). |
| **Stuck job or cancel requested** | Job deadline or `tasks/cancel` | Hub pushes cancel over WS; node sends SIGTERM (Unix) / Ctrl-Break or Job Object terminate (Windows), waits 5s grace, then SIGKILL / container `rm -f`. |

## 7. Cost and limits

- **Hosting cost:** \$0 external SaaS fees; runs on existing `orbyn.dev` Docker Compose host + Cloudflare Tunnel.
- **Transport, leases & outage windows:**
  - Maximum CAS chunk upload size: **8 MiB** ciphertext per HTTP request (safely under Cloudflare's 100 MiB body limit).
  - Control JSON payload cap: **256 KiB** per request; WS frame cap: **64 KiB**.
  - WS keep-alive: **30s** ping, **90s** idle drop.
  - Lease & fencing timers: **30s** lease TTL, **10s** worker heartbeat, **5s** worker self-fence margin (`lease_expires_at - 5s`), **45s** Hub startup lease grace, **120s** `orbyn-engine` transient-outage grace, **60s** default interactive `queue_timeout_secs`.
  - Hub WebSocket cap (independent of `orbyn-engine`'s 16-socket cap): **128** concurrent connections per account.
- **Storage & retention caps:**
  - Hub ephemeral CAS: configurable `COMPUTE_CAS_MAX_BYTES` (default 50 GiB) + **7-day** TTL on unreferenced chunks, pruned by Hub background sweeper.
  - Node local storage: defaults `max_storage_bytes = 20 GiB`, `min_free_disk_bytes = 15 GiB`, `max_job_scratch_bytes = 10 GiB`.
- **Execution & LLM context limits:**
  - Default job timeout: **30 min** (configurable per job up to node ceiling); default `max_attempts = 2` for retryable transient lease losses.
  - `compute_logs` MCP tool returns at most **64 KiB** (or 400 lines) per page via cursor/offset so large build logs never blow out agent context windows.
- **Bandwidth & API load:**
  - Session check calls to `orbyn-engine` occur on private Docker networking every **30s per connected node/client** using read-only `check_session` (zero DB writes on `orbyn-engine`).

## 8. Migration and compatibility

### Unit 0: Additive changes in `orbyn-engine`

1. **`migrations/0020_device_app_compute.sql` (additive):** Drop and recreate `CHECK` constraints on `devices.app` and `pending_signups.device_app` to allow `('planner', 'engineering', 'compute')`. Zero data rewrite; backward compatible with all existing rows.
2. **Contract & domain enums:** Add `DeviceApp::Compute` (`"compute"`) in `crates/orbyn-contracts/src/auth.rs`, `App::Compute` in `crates/orbyn-core/src/accounts/device_app.rs`, match arms in `crates/orbyn-server/src/accounts/support.rs`, and regenerate `crates/orbyn-contracts/bindings/DeviceApp.ts` via `cargo test -p orbyn-contracts`. Existing `planner` and `engineering` clients are unaffected.
3. **Private internal session check:** Add optional `ORBYN_INTERNAL_ADDR` listener in `orbyn-server` (disabled when unset; never exposed through `cloudflared`; isolated on a private Docker network as `keyservice:8443` is in `docs/staging.md`) serving `POST /internal/v1/sessions/check` (authenticates shared internal secret/mTLS or isolated network, calls read-only `Accounts::check_session`, returns `{ account_id, device_id, device_state, signing_key, agreement_key }`).

### `orbyn-compute` compatibility

- All Hub HTTP/WS routes are versioned under `/v1/...` (including authenticated `POST /v1/pairing/codes`, IP-rate-limited `POST /v1/pairing/redeem` backed by BLAKE3-hashed single-use rows in `migrations/0006_pairing_codes.sql`, `POST /v1/nodes/{id}/wake` Wake-on-LAN relay, and opt-in `GET /v1/nodes/{id}/shell` E2E-encrypted interactive shell WS proxy backed by `X25519` + `HKDF-BLAKE3` + `XChaCha20-Poly1305`, enabled strictly by local `ceiling.allow_shell = true` via `node limits set --ceiling --allow-shell true` and exposed via `orbyn-compute shell` and Desktop's `TerminalDrawer`).
- **Self-hosted & standalone Web Dashboard (`desktop/` -> `npm run build:web`):** Setting `COMPUTE_WEB_DIST_DIR` on `compute-hub` serves the static SPA bundle with strict `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, and `Content-Security-Policy` headers while keeping `/v1/*` and `/health` isolated (unknown `/v1/*` routes return JSON `404`). Standalone static hosting (e.g. Cloudflare Pages / Vercel) can target a Hub origin via `COMPUTE_CORS_ORIGINS`. Browser sessions store bearer tokens strictly in module memory (cleared on disconnect or tab close) and disable local-key actions (`This Machine`, `+ Run Job`, `Shell`, decrypted logs/artifacts, and local MCP file writes).
- Wire structs use `#[serde(default)]` for additive fields and ignore unknown fields on read so older nodes and newer Hubs coexist cleanly during rolling updates. Nodes advertise `supported_manifest_versions` (defaulting to `[1]` when omitted by legacy nodes; `[1, 2, 3]` on Phase 1b+ nodes), and the scheduler excludes nodes lacking the job's `manifest_version` (both on initial admission and during `waiting_for_node` activation) while Hub and nodes still accept v1 inline and v2 tree manifests. During rolling upgrades, CLI, Desktop, and MCP submitters select the newest compatible version (`v3 -> v2 -> v1`) from `GET /v1/nodes` (with v2 fallback when `role == node` or no AOK is held) and retry once on `no_capable_node`.
- `node-policy.toml` carries `schema_version = 1` with explicit forward-migration errors if an older binary encounters a newer policy schema.
- Postgres schema uses sequential forward-only SQLx migrations in [migrations](../migrations), including shared actions and detached execution.
- CI enforces `ts-rs` TypeScript binding parity between `compute-contracts` and `desktop/`.
- **Desktop embedded daemon & Docker Hub deployment (Unit 15):** `compute_node::daemon` provides a reusable in-process daemon runner (`start_or_attach_node_daemon` / `start_node_daemon_exclusive`) protected by an OS exclusive lock (`File::try_lock()` on `<ipc_endpoint>.lock` / `daemon.lock`) and live `identity.json` reload (`notify_identity_changed()`). `Orbyn Compute.app` spawns it at startup (attaching without interference if an external CLI or OS-service daemon already owns the IPC endpoint), stays resident in the menu-bar tray on window close, and cleanly shuts down on Quit. The [operator guide](deployment.md) documents native hosting and the multi-stage [Docker build](../Dockerfile), local networks, private authentication and readiness checks.
- **Related documentation:** Operator staging & production runbooks live in the [Deployment Guide](deployment.md); product-line staging & cross-repo setup lives in [orbyn-doc](https://github.com/orbyn-dev/orbyn-doc); shipped UI components, tokens, and app-icon sync live in [design-handoff.md](design-handoff.md) and [orbyn-designs](https://github.com/orbyn-dev/orbyn-designs).

## 9. Security and privacy

- **Authority separation:**
  - **Local machine** is authoritative for `DeviceRole`, hard ceilings, storage guards, politeness mode, and allowed sandbox. Remote callers can never widen these.
  - **Orbyn Engine** is authoritative for accounts, passwords (OPAQUE), 2FA, device keys, SAS approvals, and revocations.
  - **Compute Hub** is authoritative for queues, leases, fencing tokens, and CAS quota/TTL.
- **Worker authentication.** An account device presents a trusted Engine session. A scoped worker instead presents its registered, unexpired certificate. Hub rejects combining the two credentials. Both paths require proof of key possession through a signed connection challenge.
- **E2E encryption & metadata visibility:**
  - *Hidden from Hub and Cloudflare:* Source code, commands, arguments, environment variables, stdout/stderr logs, output artifacts, and repo/shard names.
  - *Visible to Hub (explicitly accepted):* `account_id`, `device_id`s, job/shard IDs, state transitions, timing, priority, OS/RAM/GPU constraint tags, `shard_key_hash`, and encrypted BLAKE3 chunk hashes/sizes.
- **Trust boundary.** Fully trusted devices can receive account keys beyond Compute. Approve only machines you control. Use scoped worker credentials for dedicated nodes. Workers still see decrypted inputs and commands.
- **Sandbox and supply chain.** A container mounts the job workspace and optionally caches. Process execution provides no host isolation. Review the source and runtime images. Keep tokens, worker keys and account files outside submitted directories.

## 10. Build plan

| Unit | Outcome | Files / Crates in Order | Failing Test First | Risks & Rollback | Acceptance / Stopping Condition |
| --- | --- | --- | --- | --- | --- |
| **0. Engine Prep** | `orbyn-engine` supports `DeviceApp::Compute` and private read-only session verification | `orbyn-engine`: `migrations/0020_device_app_compute.sql`, `orbyn-contracts/src/auth.rs`, `orbyn-core/src/accounts/device_app.rs`, `orbyn-server/src/accounts/support.rs`, internal `sessions/check` route, `bindings/DeviceApp.ts` | Register & login integration test with `DeviceApp::Compute` + test asserting internal `check` does not extend `expires_at` | Migration additive; rollback via `ORBYN_INTERNAL_ADDR` unset + migration revert if needed before prod | `cargo fmt`, `clippy -D warnings`, `cargo test --workspace`, and Postgres tests green in `orbyn-engine` |
| **1. Contract & Pure Core** | Pure domain crates + statecharts + crypto framing | `Cargo.toml`, `crates/compute-contracts`, `crates/compute-core`, `crates/compute-crypto` | Domain tests: `clamp_budget` refuses remote ceiling raise; scheduler checks `wrapped_key_recipients` & scores nodes; `at_most_once` moves to `UnknownOutcome`; OOM `137` does not retry; stale `lease_id` rejected; E2E BLAKE3 chunk seal/open round-trip | None (pure libraries); rollback by dropping branch | All unit/property tests and `ts-rs` binding check pass |
| **2. CLI-First Vertical Slice (MVP)** | Self-hosted Hub + cross-OS Node/Client CLI + OS services + checksummed installers running single E2E encrypted container jobs | `crates/compute-hub` (+ SQLx migrations), `crates/compute-node` (IPC, policy, self-fencing, OS CPU/RAM/disk/LRU, container & process runners, service install), `crates/compute-cli`, `scripts/install.sh`, `scripts/install.ps1`, `compose.staging.yaml` | Black-box integration tests: sealed job succeeds on `role=node`; `role=client` refuses lease; worker self-fences at `lease_expires_at - 5s`; Hub 45s startup grace re-attaches live lease; `orbyn-engine` `5xx` 120s grace vs `401` immediate revoke; `400 no_capable_node` & `503 matching_nodes_offline` | Windows Job Object / macOS RSS nuances; isolated per-OS CI matrix. Rollback: stop `compute-hub` container | Linux/Windows/macOS CI green; 2-machine smoke test over `compute-staging.orbyn.dev` |
| **3. Local MCP Server** | AI agents offload & cancel remote compute via MCP Tasks + bounded logs | `crates/compute-mcp`, wire into `crates/compute-cli` (`mcp` subcommand) | MCP protocol test: `compute_run` returns `CreateTaskResult`, emits `notifications/progress`, caps `compute_logs` <= 64 KiB, `tasks/cancel` stops active job | MCP host client differences; mitigate via both Tasks extension and explicit handle tools | Conformance suite green + live agent session offloads and cancels a job |
| **4. Multi-Node Splitting (Fan-Out & DAGs)** | Dynamic LPT work-stealing fan-out, DAG dependency graph, warm cache affinity, Action Cache | `compute-core` (DAG + LPT), `compute-hub` (shard edges, stats, ready-queue), `compute-node`, `compute-mcp` (`compute_fanout`, `compute_dag`) | Multi-worker tests: fast + slow node pull shards dynamically; mid-shard killed node requeues without duplicate commit; `fail_fast` cancels siblings & marks dependents `Skipped` vs `continue_on_error` | Cache bloat on nodes; mitigated by Unit 2 LRU GC + `min_free_disk_bytes` | Multi-worker + kill-mid-shard integration suite green |
| **5. Desktop & Tray App (Tauri)** | Cross-OS desktop/tray UI over local daemon IPC, in sync with the Orbyn product lineup | `desktop/src-tauri`, `desktop/` TypeScript UI consuming `compute-contracts` TS bindings and `orbyn-designs` Light/Dark/Dim kit & tokens | IPC integration test verifying UI policy edit cannot bypass local hard ceiling; tray `share on/off` toggles worker | UI drift vs Planner/Notes/Engineering; prevent by using `orbyn-designs` tokens/components from the first build and zero domain logic in TS/Tauri | App builds on macOS, Windows, Linux, passes Light/Dark/Dim visual check against `orbyn-designs`, and manages live daemon via IPC |
| **6. Politeness, LAN Shortcut & Scoped Grants** | `idle-only` OS preemption, optional LAN direct chunk transfer & offline LAN fallback, scoped compute-only worker credentials | `compute-node` (idle probes + LAN TLS), `compute-hub` (LAN peer hints + scoped worker verification), `orbyn-engine` / `compute-crypto` | Idle-return triggers graceful drain & requeue; scoped compute credential denied access to `orbyn-engine` `/v1/zones`; LAN transfer & offline LAN fallback work with `compute.orbyn.dev` unreachable | Scoped grant design depends on `orbyn-engine` roadmap; keep isolated until verified | All cross-OS preemption, offline LAN fallback, and isolation tests green |
| **7–15. Platform & Product Polish (Shipped)** | Anti-flood priority queue & `429` backpressure (`queue`), OS service & Desktop one-click MCP setup (`compute_node::mcp_setup`), Sparklines / Quiet Hours / Wake-on-LAN (`wake`), mutually-authenticated opt-in E2E remote shell (`shell`), test auto-sharding (`test`) / `watch` / GPU VRAM presets (`presets`), static Web Dashboard (`COMPUTE_WEB_DIST_DIR`), native OPAQUE `signup` + `verify-email` (`pending-signup.json`), embedded `Orbyn Compute.app` daemon (`File::try_lock()`), and Docker Compose (`Dockerfile`, `compose.yaml`, `compose.local.yaml`) | `compute-contracts`, `compute-core`, `compute-crypto`, `compute-hub`, `compute-node`, `compute-cli`, `desktop/`, `migrations/0005..0006`, `Dockerfile`, `compose*.yaml` | Unit, concurrency, WebSocket E2E shell, Postgres, and Vitest UI coverage across Units 7–15 | Web vs Desktop capability drift or Docker/local staging mismatch; mitigated by shared `compute-contracts` bindings, memory-only Web tokens, and loopback/internal-only `ORBYN_INTERNAL_ADDR` | Full workspace `cargo clippy -D warnings` + `cargo test`, `desktop/src-tauri` tests, `vitest`, `build:web`, and `docker compose config` green |

## 11. Open questions

| Question | Owner | Status / Decision |
| --- | --- | --- |
| Exact Hub ephemeral CAS retention TTL and global disk budget on the `orbyn.dev` host? | Anh | **Resolved (Unit 2):** Configurable via `COMPUTE_CAS_TTL_SECS` (default `7 days`) and `COMPUTE_CAS_MAX_BYTES` (default `50 GiB`). |
| Should Unit 6 scoped compute-only node credentials be issued by a trusted device and verified by `compute-hub` alone, or wait for `orbyn-engine`'s planned connected-app grants? | Anh | **Resolved (Unit 6):** Trusted devices issue Ed25519-signed `ScopedWorkerCert` credentials (`version = 1`, `scopes = ["compute:worker"]`) registered via `POST /v1/workers/scoped` and revoked via `DELETE /v1/workers/scoped/{id}`. `compute-hub` enforces `role = node` on WS connect and restricts HTTP access strictly to `/v1/cas/*` via `Authorization: OrbynScoped`, while `orbyn-engine` `/v1/zones` and Hub job/admin routes reject scoped worker credentials (`401`). |
| On Linux servers, should rootless Podman and Docker both be supported in Unit 2, or Docker first with Podman in Unit 6? | Anh | **Resolved (Unit 2+):** The daemon invokes `docker`. Other runtimes need a compatible executable and a verified `docker info` response. |
| Have the `orbyn-compute` frame set / brief in `orbyn-designs` been synced with the shipped Desktop & Web UI and icon set? | Anh | **Handoff Ready (Unit 15+):** Shipped Desktop/Web UI, tokens, responsive breakpoints, and icon inventory are documented in [design-handoff.md](design-handoff.md) for syncing [orbyn-designs](https://github.com/orbyn-dev/orbyn-designs) and updating `desktop/src-tauri/icons/`. |
