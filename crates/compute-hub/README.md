# compute-hub

Self-hosted Orbyn Compute coordinator (`compute.orbyn.dev`). See [docs/architecture.md](../../docs/architecture.md) and [orbyn-doc](https://github.com/orbyn-dev/orbyn-doc) for product-line deployment details.

## Responsibilities

- `HubConfig`, `migrate`, `serve`, and `router` entrypoints for `compute-cli` (`orbyn-compute hub migrate|serve`).
- Session verification against `orbyn-engine`'s private internal listener (`ORBYN_ENGINE_INTERNAL_URL`, e.g. `http://127.0.0.1:8081` or `http://orbyn-engine:8081`, calling `POST /internal/v1/sessions/check` with `ORBYN_ENGINE_INTERNAL_TOKEN`).
- WebSocket node connection hub (`GET /v1/nodes/ws`) with Ed25519 challenge-response (`orbyn/compute-connect/v1`), 128 sockets/account cap, 30s ping / 90s idle drop, 45s startup lease grace re-attach, and 30s session re-check with 120s transient outage grace.
- Mutually-authenticated E2E remote shell WebSocket relay (`GET /v1/nodes/{id}/shell`), 60s single-use pairing (`POST /v1/pairing/codes`, IP-rate-limited `POST /v1/pairing/redeem` backed by `migrations/0006_pairing_codes.sql`), and Wake-on-LAN relay (`POST /v1/nodes/{id}/wake`).
- Postgres-backed scheduler (`FOR UPDATE SKIP LOCKED`, priority rank + LPT, GPU/VRAM-aware `compute-core::scheduler::select_node`), account queue pause/resume & priority updates (`POST /v1/queue/pause|resume`, `POST /v1/jobs/{id}/priority`), admission backpressure (`COMPUTE_MAX_QUEUED_JOBS`, default `64`, rejecting with `429 Too Many Requests`), and lease/waiting-node/CAS expiry sweepers.
- HTTP endpoints for job submission/status/cancel/logs, remote node control/budget, `<= 8 MiB` encrypted CAS storage, and optional static Web Dashboard serving (`COMPUTE_WEB_DIST_DIR`, strict CSP & security headers, and `COMPUTE_CORS_ORIGINS`).

## Running locally or in Docker

- **Docker Compose:** `Dockerfile`, `compose.yaml`, `compose.local.yaml`, and `compose.staging.yaml` build `desktop/dist` + `orbyn-compute` (`19090` default port, non-root `10001:10001`, `/health` check) and run against a dedicated Compute Postgres database (`orbyn_compute` / `orbyn_compute_local`).
- **Local staging wiring:** Run `orbyn-engine` with `ORBYN_INTERNAL_ADDR=127.0.0.1:8081` (public `:8080`, internal `:8081`) and `compute-hub` on `127.0.0.1:19090` pointing `ORBYN_ENGINE_INTERNAL_URL` to `:8081` with matching `ORBYN_ENGINE_INTERNAL_TOKEN`.
