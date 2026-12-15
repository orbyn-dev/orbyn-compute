# compute-hub

Self-hosted Orbyn Compute coordinator (`compute.orbyn.dev`). See [docs/architecture.md](../../docs/architecture.md) and [orbyn-doc](https://github.com/orbyn-dev/orbyn-doc) for product-line deployment details.

## Responsibilities

- `HubConfig`, `migrate`, `serve`, and `router` entrypoints for `compute-cli` (`orbyn-compute hub migrate|serve`).
- Session verification against `orbyn-engine`'s private internal listener (`ORBYN_ENGINE_INTERNAL_URL`, e.g. `http://127.0.0.1:8081` or `http://orbyn-engine:8081`, calling `POST /internal/v1/sessions/check` with `ORBYN_ENGINE_INTERNAL_TOKEN`).
- WebSocket node connection hub (`GET /v1/nodes/ws`) with Ed25519 challenge-response (`orbyn/compute-connect/v1`), 128 sockets/account cap, 30s ping / 90s idle drop, 45s startup lease grace re-attach, and 30s session re-check with 120s transient outage grace.
- Mutually-authenticated E2E remote shell WebSocket relay (`GET /v1/nodes/{id}/shell`), 60s single-use pairing (`POST /v1/pairing/codes`, IP-rate-limited `POST /v1/pairing/redeem` backed by `migrations/0006_pairing_codes.sql`), and Wake-on-LAN relay (`POST /v1/nodes/{id}/wake`).
- Postgres-backed scheduler (`FOR UPDATE SKIP LOCKED`, priority rank + LPT, GPU/VRAM-aware `compute-core::scheduler::select_node`), account queue pause/resume & priority updates (`POST /v1/queue/pause|resume`, `POST /v1/jobs/{id}/priority`), admission backpressure (`COMPUTE_MAX_QUEUED_JOBS`, default `64`, rejecting with `429 Too Many Requests`), and lease/waiting-node/CAS expiry sweepers.
- HTTP endpoints for job submission/status/cancel/logs, remote node control/budget, `<= 8 MiB` encrypted CAS storage, and optional static Web Dashboard serving (`COMPUTE_WEB_DIST_DIR`, strict CSP & security headers, and `COMPUTE_CORS_ORIGINS`).

## Run the server

Follow [deployment](../../docs/deployment.md) to configure Engine identity,
its mail worker, a private session endpoint, dedicated Postgres and writable
encrypted storage. Run `orbyn-compute hub migrate` and `orbyn-compute hub serve`
for [native hosting](../../docs/deployment.md#native-hub), or use
[Docker Compose](../../docs/deployment.md#local-docker-compose) for the Hub
and Web Dashboard. The local host port defaults to 19090 in Compose.

Check [readiness and a real session](../../docs/deployment.md#verify-the-installation).
The Hub coordinates jobs. [Add a worker](../../docs/setup.md#add-a-worker)
separately to execute them.
