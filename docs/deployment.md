# Orbyn Compute — Deployment Runbook (Staging, Production & Local Docker)

Operator guide for deploying self-hosted `compute-hub`, the Web Dashboard, and Compute Postgres alongside [Orbyn Engine](https://github.com/orbyn-dev/orbyn-engine). Product-line staging coordination lives in [orbyn-doc](https://github.com/orbyn-dev/orbyn-doc); the system design contract lives in [architecture.md](architecture.md).

---

## 1. Architecture & Topology

```text
Internet ─► Cloudflare Tunnel (cloudflared)
                 │
                 ├─► https://compute.orbyn.dev (or compute-staging.orbyn.dev)
                 │       └─► compute-hub (:8080 in container / 127.0.0.1:19090 host loopback)
                 │             ├─ REST + WS (/v1/*, /health, /ready)
                 │             ├─ Web Dashboard SPA (/srv/orbyn-compute/web via COMPUTE_WEB_DIST_DIR)
                 │             ├─ Ephemeral E2E CAS (/var/lib/orbyn-compute/cas)
                 │             ├─ Compute Postgres (orbyn_compute, dedicated DB)
                 │             └─ Private Docker net (orbyn-engine-staging_internal)
                 │                    └─► POST /internal/v1/sessions/check (orbyn-engine :8081)
                 │
                 └─► https://api.orbyn.dev (or api-staging.orbyn.dev) ─► orbyn-engine (:8080 public)
```

- **Single hardened runtime container (`Dockerfile`):** Multi-stage build compiles `desktop/dist` (`node:22-alpine`) and `orbyn-compute` (`rust:1.90-bookworm`) into a minimal `debian:bookworm-slim` image running as non-root `orbyn` (`10001:10001`).
- **Session validation:** `compute-hub` never exposes or validates sessions through the public tunnel. It calls `orbyn-engine`'s private internal listener (`POST /internal/v1/sessions/check`) over a private Docker network (`orbyn-engine-staging_internal` or production equivalent) with `ORBYN_ENGINE_INTERNAL_TOKEN`.
- **Database isolation:** Compute fleet, queue, shard, lease, and pairing tables live in a dedicated Postgres database (`orbyn_compute`), separate from `orbyn-engine`'s database.

---

## 2. Prerequisites

1. **Running `orbyn-engine` stack** exposing:
   - Private internal listener: `ORBYN_INTERNAL_ADDR=0.0.0.0:8081` on an isolated internal Docker network (e.g. `orbyn-engine-staging_internal`).
   - Shared internal secret: `ORBYN_INTERNAL_TOKEN` (must match `ORBYN_ENGINE_INTERNAL_TOKEN` below).
   - `ORBYN_ALLOWED_ORIGINS` including `https://compute-staging.orbyn.dev` (staging) or `https://compute.orbyn.dev` (production).
2. **Docker Engine + Docker Compose v2** on the host.
3. **Cloudflare Tunnel token** (`CLOUDFLARE_TUNNEL_TOKEN`) for public HTTPS/WSS ingress without opening inbound firewall ports.

---

## 3. Staging Deployment (`compose.staging.yaml`)

1. Create `.env.staging` from `.env.staging.example` (never commit `.env.staging`):

   ```sh
   cp .env.staging.example .env.staging
   ```

2. Populate required variables in `.env.staging`:
   - `POSTGRES_PASSWORD` (alphanumeric/URL-safe secret, e.g. `openssl rand -hex 24`)
   - `ORBYN_ENGINE_INTERNAL_URL=http://server:8081`
   - `ORBYN_ENGINE_INTERNAL_TOKEN` (matching `orbyn-engine`'s `ORBYN_INTERNAL_TOKEN`)
   - `ENGINE_INTERNAL_NETWORK=orbyn-engine-staging_internal`
   - `CLOUDFLARE_TUNNEL_TOKEN`
   - `COMPUTE_ALLOWED_ORIGINS=https://compute-staging.orbyn.dev`
   - `HUB_PORT=19090` (loopback `127.0.0.1:19090`, avoiding collision with `orbyn-account` on `18082`)

3. Build and start the stack:

   ```sh
   docker compose -f compose.staging.yaml --env-file .env.staging --profile tunnel up -d --build
   ```

   - `postgres` starts (`postgres:17-bookworm` pinned digest, no host ports).
   - `migrate` runs `orbyn-compute hub migrate` once Postgres is healthy and exits `0`.
   - `compute-hub` runs `orbyn-compute hub serve` under `cap_drop: [ALL]`, `no-new-privileges:true`, `read_only: true`, `tmpfs: [/tmp]`, bound inside the container to `0.0.0.0:8080` and published on `127.0.0.1:19090`.
   - `cloudflared` starts once `compute-hub` reports healthy.

---

## 4. Production Deployment (`compute.orbyn.dev`)

Production follows the exact same hardened pattern as `compose.staging.yaml`:

- Use a pinned Postgres image digest (`postgres:17-bookworm@sha256:...`) and dedicated production `orbyn_compute` database + credentials.
- Attach `compute-hub` to the production `orbyn-engine` private internal network (`ORBYN_ENGINE_INTERNAL_URL=http://server:8081` + `ORBYN_ENGINE_INTERNAL_TOKEN`).
- Set `COMPUTE_ALLOWED_ORIGINS=https://compute.orbyn.dev`.
- Set `COMPUTE_CLIENT_IP_HEADER=cf-connecting-ip` so pairing/API rate limiters read real client IPs behind Cloudflare Tunnel.
- Keep `COMPUTE_WEB_DIST_DIR=/srv/orbyn-compute/web` (the `Dockerfile` default), `cap_drop: [ALL]`, `security_opt: ["no-new-privileges:true"]`, `read_only: true`, `tmpfs: [/tmp]`, and non-root `USER 10001:10001`.
- Bind any host port strictly to loopback (`127.0.0.1:19090:8080`), never `0.0.0.0`, when ingress is handled by `cloudflared`.

---

## 5. Local Docker Dev (`compose.yaml` + `compose.local.yaml`)

For local containerized testing against an `orbyn-engine` running on the Docker host (`ORBYN_INTERNAL_ADDR=0.0.0.0:8081`):

```sh
ORBYN_ENGINE_INTERNAL_TOKEN=change-me \
docker compose -f compose.yaml -f compose.local.yaml up --build
```

- Exposes Hub + Web Dashboard on `http://127.0.0.1:19090`.
- Uses `host.docker.internal:host-gateway` to reach `http://host.docker.internal:8081` (or override `ORBYN_ENGINE_INTERNAL_PORT` if different).
- Includes local dev CORS origins (`http://localhost:19090`, `http://127.0.0.1:19090`, `http://localhost:5174`, `http://localhost:5175`).

---

## 6. Environment Variables Reference

Verified against `crates/compute-hub/src/config.rs` and Compose manifests:

| Variable | Required | Default (`HubConfig` / Compose) | Purpose |
| --- | --- | --- | --- |
| `COMPUTE_DATABASE_URL` | Yes | *(fallback `DATABASE_URL`)* | Postgres connection string (`postgres://...`) |
| `ORBYN_ENGINE_INTERNAL_URL` | Yes | `http://server:8081` (staging) / `http://host.docker.internal:8081` (local) | Private `orbyn-engine` internal listener URL |
| `ORBYN_ENGINE_INTERNAL_TOKEN` | Recommended | `None` | Shared secret sent in `x-orbyn-internal-token` |
| `COMPUTE_BIND` | No | `0.0.0.0:8080` (`0.0.0.0:19090` in `Dockerfile` / `compose.yaml`) | In-container socket bind address |
| `COMPUTE_DATABASE_POOL_SIZE` | No | `16` | SQLx Postgres connection pool size |
| `COMPUTE_ALLOWED_ORIGINS` | No | `[]` (`https://compute-staging.orbyn.dev` in staging) | Comma-separated CORS origins (also merges `COMPUTE_CORS_ORIGINS`) |
| `COMPUTE_CLIENT_IP_HEADER` | No | `None` (`cf-connecting-ip` behind Cloudflare) | Header name for per-IP rate limiting (`POST /v1/pairing/redeem`) |
| `COMPUTE_WEB_DIST_DIR` | No | `None` (`/srv/orbyn-compute/web` in `Dockerfile`) | Directory containing built `desktop/dist` SPA assets |
| `COMPUTE_CAS_DIR` | No | `/var/lib/orbyn-compute-hub/cas` (`/var/lib/orbyn-compute/cas` in `Dockerfile` & Compose) | Directory for ephemeral encrypted CAS chunks |
| `COMPUTE_CAS_MAX_BYTES` | No | `53687091200` (`50 GiB`) | Global Hub ephemeral CAS disk budget |
| `COMPUTE_CAS_TTL_SECS` | No | `604800` (`7 days`) | Unreferenced CAS chunk retention TTL |
| `COMPUTE_MAX_QUEUED_JOBS` | No | `64` (max `10000`) | Pending/queued jobs per account before `429 Too Many Requests` |
| `COMPUTE_LEASE_TTL_SECS` | No | `30` | Worker shard lease TTL |
| `COMPUTE_STARTUP_GRACE_SECS` | No | `45` | Startup window before sweeping pre-existing leases |
| `COMPUTE_ENGINE_OUTAGE_GRACE_SECS` | No | `120` | Grace window keeping live WS nodes alive during `orbyn-engine` `5xx` |
| `COMPUTE_WS_PING_SECS` | No | `30` | Server WebSocket ping interval |
| `COMPUTE_WS_IDLE_SECS` | No | `90` | Idle WebSocket drop timeout |
| `COMPUTE_SESSION_RECHECK_SECS` | No | `30` | Periodic `POST /internal/v1/sessions/check` interval per live WS |
| `COMPUTE_SWEEP_INTERVAL_MS` | No | `2000` | Background lease/CAS sweeper interval |
| `RUST_LOG` | No | `info` | `tracing-subscriber` log filter |

---

## 7. Cloudflare Tunnel Wiring

1. Route the public hostname (`compute-staging.orbyn.dev` or `compute.orbyn.dev`) in Cloudflare Zero Trust to:
   - **Staging (`compose.staging.yaml`):** `http://compute-hub:8080`
   - **Base (`compose.yaml`):** `http://compute-hub:19090`
2. Ensure **WebSockets** are enabled on the tunnel/zone so `/v1/nodes/ws` (node workers) and `/v1/nodes/{id}/shell` (opt-in E2E remote shell relay) stay connected.
3. Keep `COMPUTE_CLIENT_IP_HEADER=cf-connecting-ip` configured on `compute-hub`.
4. **Never** add a Cloudflare Tunnel public hostname pointing to `orbyn-engine:8081` (`ORBYN_INTERNAL_ADDR`).

---

## 8. Health Checks, Verification & Operations

After startup, verify from the host loopback (`127.0.0.1:19090`):

1. **Liveness (`/health`) & DB readiness (`/ready`):**

   - `/health` always returns `200 OK` with liveness and build metadata JSON (`{"database":"ok","status":"ok","version":"0.1.0"}` or `"unavailable"`).
   - `/ready` returns `200 OK` only when Postgres is reachable (and `503 Service Unavailable` otherwise); `compose.staging.yaml` uses `/ready` for the `compute-hub` Docker healthcheck.

   ```sh
   curl -fsS http://127.0.0.1:19090/health
   curl -fsS -o /dev/null -w "%{http_code}\n" http://127.0.0.1:19090/ready
   ```

2. **Web Dashboard & security headers:**

   ```sh
   curl -fsSI http://127.0.0.1:19090/
   curl -fsSI http://127.0.0.1:19090/favicon.svg
   ```

   Both return `200 OK` with `x-content-type-options: nosniff`, `x-frame-options: DENY`, `referrer-policy: no-referrer`, and `content-security-policy` (`favicon.svg` served as `image/svg+xml`).

3. **API isolation (never return SPA HTML for unknown `/v1/*`):**

   ```sh
   curl -sS -w "\nHTTP %{http_code}\n" http://127.0.0.1:19090/v1/does-not-exist
   # Expected: JSON {"code":"not_found","message":"There is nothing at this address."} + HTTP 404
   ```

4. **Backups & rollback:**
   - **Database:** Back up the `orbyn_compute` Postgres volume via `pg_dump` before upgrades. Migrations (`migrations/0001_init.sql`..`0006_pairing_codes.sql`) are sequential and forward-only.
   - **CAS volume:** Ephemeral, encrypted, and content-addressed (`COMPUTE_CAS_TTL_SECS=604800`); safe to prune or recreate on a fresh volume without losing account/node identity.
   - **Rollback:** Pin and re-tag the previous `orbyn-compute` Docker image tag and restore the `pg_dump` snapshot if a migration cannot stay forward-compatible.

---

## 9. Desktop App & Node Client Setup

- **Desktop App (`Orbyn Compute.app`):** Embeds the local `compute-node` daemon in-process (`File::try_lock()` single-instance lock, menu-bar tray residency, live `identity.json` reload) — no separate `orbyn-compute node start` terminal is needed. Note that Tauri release builds require `--features custom-protocol` (`cargo build --release --manifest-path desktop/src-tauri/Cargo.toml --features custom-protocol`) after `npm --prefix desktop run build` so `desktop/dist` is embedded.
- **Sign in or pair:**
  - Interactive workstation / desktop: Sign in or Create Account via **Orbyn Engine** OPAQUE (`Settings → Account` in the Desktop app, or `orbyn-compute signup` / `verify-email` / `login`) pointing Hub URL to `https://compute.orbyn.dev` (or staging URL).
  - Headless node / remote server: Generate a 60-second single-use Crockford Base32 pairing code on a signed-in device (`Settings → Account` in the Desktop app, or `POST /v1/pairing/codes`), then **redeem** it on the headless machine with `orbyn-compute pair --code <XXXX-XXXX> --hub <URL>`.
- **AI agents (MCP):** Configure `Claude Desktop`, `Cursor`, `Windsurf`, or `Antigravity` in one click from Desktop `Settings → MCP & Agents` (`compute_node::mcp_setup`), or print JSON with `orbyn-compute mcp print-config`.
