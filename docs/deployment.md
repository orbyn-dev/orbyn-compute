# Operate a Compute Hub

Use this guide to run a coordinator. To join an existing fleet, follow
[client and worker setup](setup.md). For the whole product line, see
[Orbyn deployment](https://github.com/orbyn-dev/orbyn-doc/blob/main/docs/deployment.md)
and the [Compute architecture](architecture.md).

## Identity and email

Deploy [Orbyn Engine](https://github.com/orbyn-dev/orbyn-engine) first. Its
public API handles sign-up, email verification, sign-in and device approval.
The Hub calls only the private session endpoint for account validation.
Keep the Engine database separate from Compute Postgres.

```mermaid
flowchart LR
  Client -->|HTTPS| Public[Engine public API 8080]
  Client -->|HTTPS| Hub[Compute Hub]
  Worker[Compute worker] -->|WSS| Hub
  Hub -->|private session check| Internal[Engine internal API 8081]
  Public --> Identity[(Engine database)]
  Internal --> Identity
  Mail[Engine mail worker] --> Identity
  Mail --> SMTP[SMTP provider]
  Hub --> Jobs[(Compute database)]
  Hub --> Files[(Encrypted storage)]
```

- Follow [Engine local setup](https://github.com/orbyn-dev/orbyn-engine/blob/main/docs/local.md)
  for development. Run `scripts/local.sh setup` once in Engine, preserve
  `ORBYN_AUTH_SETUP`, then run `scripts/local.sh up` and `scripts/local.sh status`.
  For disposable invite-only staging accounts, use
  `scripts/local.sh invite create --count 1 --label local` and
  `scripts/local.sh codes` privately. The development worker logs codes
  with `ORBYN_MAIL=log-codes`. Never use that mode with real users.
- For actual email delivery, run the **Engine mail worker** alongside the
  Engine server. Leave `ORBYN_MAIL` empty and configure `ORBYN_SMTP_URL`
  with TLS and `ORBYN_MAIL_FROM` following
  [Engine deployment](https://github.com/orbyn-dev/orbyn-engine/blob/main/docs/deployment.md).
  If delivery stalls, check the worker, sender verification and SMTP errors.
  Compute workers run jobs and never need mail credentials.
- Set Engine's `ORBYN_INTERNAL_ADDR` to `127.0.0.1:8081` for two native
  services on the same host or `0.0.0.0:8081` inside an isolated container
  network. Never publish this port. Give Hub's `ORBYN_ENGINE_INTERNAL_TOKEN`
  the same secret as Engine's `ORBYN_INTERNAL_TOKEN`. Keep both out of client
  settings. Hub uses `POST /internal/v1/sessions/check` on port 8081.
- Allow the dashboard origin in Engine's `ORBYN_ALLOWED_ORIGINS` and Hub's
  `COMPUTE_ALLOWED_ORIGINS`. Give clients the two public origins only.
  Use HTTPS and WSS off loopback.

## Local Docker Compose

**Engine also in Docker.** Follow [the shared private network recipe](https://github.com/orbyn-dev/orbyn-doc/blob/main/docs/local-setup.md#4-orbyn-compute).
It attaches the Engine server and Hub to a common network with the private
address `http://engine-api:8081`. Engine's published port 8080 cannot perform
internal checks. The host overlay below is for a different layout.

**Engine running directly on the host.** Ensure Engine's private listener
is reachable from the Docker bridge and restricted to that private path.
A loopback-only listener may be unreachable from Linux containers. Prefer
the shared network or two native services if you cannot isolate the bridge.
Supply `ORBYN_ENGINE_INTERNAL_TOKEN` via the environment. The local overlay
uses a development-only database password and `http://host.docker.internal:8081`.

```sh
docker compose -f compose.yaml -f compose.local.yaml config --quiet
docker compose -f compose.yaml -f compose.local.yaml up --build -d
docker compose -f compose.yaml -f compose.local.yaml ps
```

**Existing private Engine endpoint.** For the base file alone, supply
`COMPUTE_POSTGRES_PASSWORD` (URL-safe), `ORBYN_ENGINE_INTERNAL_URL` and
`ORBYN_ENGINE_INTERNAL_TOKEN` through your secret manager. Confirm the
endpoint is reachable from the Hub container. Run `docker compose up --build -d`.

Both configurations serve the Hub and Web Dashboard on
`http://127.0.0.1:19090` by default. The image builds the web assets and
Rust CLI, then runs as UID 10001. Postgres and encrypted files use separate
volumes. Use the same Compose files with `down` to stop, preserving volumes.

## Native Hub

[Install the CLI](setup.md#install-from-source) on the server. Provision a
dedicated Postgres 17 database and owner with migration privileges. Run Hub
as an unprivileged service user. Configure its environment before startup.

| Variable | Local value or source |
| --- | --- |
| `COMPUTE_DATABASE_URL` | Private connection URL for the Compute database, supplied by your secret manager |
| `COMPUTE_BIND` | `127.0.0.1:19090` to avoid Engine's public port |
| `ORBYN_ENGINE_INTERNAL_URL` | `http://127.0.0.1:8081` for same-host native Engine |
| `ORBYN_ENGINE_INTERNAL_TOKEN` | Shared private secret described above |
| `COMPUTE_CAS_DIR` | Absolute writable directory outside synced workspaces |
| `COMPUTE_WEB_DIST_DIR` | Optional absolute path to `desktop/dist` after `npm --prefix desktop ci` and `npm --prefix desktop run build:web` |

```sh
orbyn-compute hub migrate
orbyn-compute hub serve
```

The first command applies pending migrations and exits. Serving also checks
and applies migrations at startup. Keep the second command running under a
service manager. [Verify the installation](#verify-the-installation) before
connecting users. The server does not require Docker to run natively.

## Staging deployment

Use Docker Compose with [Engine staging](https://github.com/orbyn-dev/orbyn-engine/blob/main/docs/staging.md).
Check the private network name and service alias first.

1. Create `.env.staging` from `.env.staging.example` (never commit `.env.staging`):

   ```sh
   cp .env.staging.example .env.staging
   ```

2. Populate required variables in `.env.staging`:
   - `POSTGRES_PASSWORD` (alphanumeric/URL-safe secret, e.g. `openssl rand -hex 24`)
   - `ORBYN_ENGINE_INTERNAL_URL=http://server:8081`
   - `ORBYN_ENGINE_INTERNAL_TOKEN` (matching `orbyn-engine`'s `ORBYN_INTERNAL_TOKEN`)
   - `ENGINE_INTERNAL_NETWORK=orbyn-engine-staging_internal`
   - `CLOUDFLARE_TUNNEL_TOKEN` if using the tunnel profile
   - `COMPUTE_ALLOWED_ORIGINS=https://compute-staging.orbyn.dev`
   - `HUB_PORT=19090` (loopback `127.0.0.1:19090`, avoiding collision with `orbyn-account` on `18082`)

3. Build and start the stack. Omit `--profile tunnel` for loopback-only testing. Staging trusts the Cloudflare client IP header. Restrict ingress to a trusted proxy before serving external requests.

   ```sh
   docker compose -f compose.staging.yaml --env-file .env.staging --profile tunnel up -d --build
   ```

   - `postgres` starts (`postgres:17-bookworm` pinned digest, no host ports).
   - `migrate` runs `orbyn-compute hub migrate` once Postgres is healthy and exits `0`.
   - `compute-hub` runs `orbyn-compute hub serve` under `cap_drop: [ALL]`, `no-new-privileges:true`, `read_only: true`, `tmpfs: [/tmp]`, bound inside the container to `0.0.0.0:8080` and published on `127.0.0.1:19090`.
   - `cloudflared` starts once `compute-hub` reports healthy.

---

## Production deployment

Production follows the exact same hardened pattern as `compose.staging.yaml`:

- Use a pinned Postgres image digest (`postgres:17-bookworm@sha256:...`) and dedicated production `orbyn_compute` database + credentials.
- Attach `compute-hub` to the production `orbyn-engine` private internal network (`ORBYN_ENGINE_INTERNAL_URL=http://server:8081` + `ORBYN_ENGINE_INTERNAL_TOKEN`).
- Set `COMPUTE_ALLOWED_ORIGINS=https://compute.orbyn.dev`.
- Only behind a trusted Cloudflare proxy, set `COMPUTE_CLIENT_IP_HEADER=cf-connecting-ip` so pairing/API rate limiters read real client IPs behind Cloudflare Tunnel.
- Keep `COMPUTE_WEB_DIST_DIR=/srv/orbyn-compute/web` (the `Dockerfile` default), `cap_drop: [ALL]`, `security_opt: ["no-new-privileges:true"]`, `read_only: true`, `tmpfs: [/tmp]`, and non-root `USER 10001:10001`.
- Bind any host port strictly to loopback (`127.0.0.1:19090:8080`), never `0.0.0.0`, when ingress is handled by `cloudflared`.

---

## Environment variables

Verified against `crates/compute-hub/src/config.rs` and Compose manifests:

| Variable | Required | Default (`HubConfig` / Compose) | Purpose |
| --- | --- | --- | --- |
| `COMPUTE_DATABASE_URL` | Yes | *(fallback `DATABASE_URL`)* | Postgres connection string (`postgres://...`) |
| `ORBYN_ENGINE_INTERNAL_URL` | Yes | `http://server:8081` (staging) / `http://host.docker.internal:8081` (local) | Private `orbyn-engine` internal listener URL |
| `ORBYN_ENGINE_INTERNAL_TOKEN` | Required for authenticated Engine checks | `None` | Shared secret sent in `x-orbyn-internal-token` |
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

## Optional Cloudflare Tunnel

1. Route the public hostname (`compute-staging.orbyn.dev` or `compute.orbyn.dev`) in Cloudflare Zero Trust to:
   - **Staging (`compose.staging.yaml`):** `http://compute-hub:8080`
   - **Base (`compose.yaml`):** `http://compute-hub:19090`
2. Ensure **WebSockets** are enabled on the tunnel/zone so `/v1/nodes/ws` (node workers) and `/v1/nodes/{id}/shell` (opt-in E2E remote shell relay) stay connected.
3. Trust `cf-connecting-ip` only when every request passes through a trusted proxy that overwrites it.
4. **Never** add a Cloudflare Tunnel public hostname pointing to `orbyn-engine:8081` (`ORBYN_INTERNAL_ADDR`).

---

## Verify the installation

After startup, verify from the host loopback (`127.0.0.1:19090`):

1. **Liveness (`/health`) & DB readiness (`/ready`):**

   - `/health` always returns `200 OK` with liveness and build metadata JSON (`{"database":"ok","status":"ok","version":"0.1.0"}` or `"unavailable"`).
   - `/ready` returns `200 OK` only when Postgres is reachable (and `503 Service Unavailable` otherwise); `compose.staging.yaml` uses `/ready` for the `compute-hub` Docker healthcheck.

   ```sh
   curl -fsS http://127.0.0.1:19090/health
   curl -fsS -o /dev/null -w "%{http_code}\n" http://127.0.0.1:19090/ready
   ```

2. **Web Dashboard and security headers** (when web assets are enabled)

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

4. **Check a real session.** Neither probe tests Engine. Sign in using
   [client setup](setup.md#sign-in-on-the-submitting-device) and run
   `orbyn-compute nodes`. An empty fleet is valid. On errors check the
   private DNS alias, listener, shared token and session state. Check the
   WebSocket proxy if a signed-in worker never appears. Finally
   [run a small job](setup.md#verify-the-first-job).

## Backups and rollback

Before upgrades, drain work, record the image digest and take a consistent
backup of Compute Postgres and its encrypted files. Use `pg_dump` for the
database and test recovery in isolation. [Migrations](../migrations) are
forward-only. Restoring an older binary may require restoring the matching
database and file snapshot. Losing encrypted chunks can break pending jobs
or artifact downloads. Back up Engine separately with its authentication
setup and keys.
