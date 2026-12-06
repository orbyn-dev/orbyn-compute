# compute-hub

Self-hosted Orbyn Compute coordinator (`compute.orbyn.dev`).

Owns:
- `HubConfig`, `migrate`, `serve`, and `router` entrypoints for `compute-cli`.
- Session verification against `orbyn-engine`'s internal `POST /internal/v1/sessions/check` endpoint.
- WebSocket node connection hub (`GET /v1/nodes/ws`) with Ed25519 challenge-response (`orbyn/compute-connect/v1`), 128 sockets/account cap, 30s ping / 90s idle drop, 45s startup lease grace re-attach, and 30s session re-check with 120s transient outage grace.
- Postgres-backed scheduler (`FOR UPDATE SKIP LOCKED`, priority + LPT, `compute-core::scheduler::select_node`) and lease/waiting-node/CAS expiry sweepers.
- HTTP endpoints for job submission/status/cancel/logs, remote node control/budget, and `<= 8 MiB` encrypted CAS storage.
