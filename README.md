# orbyn-compute

Turn your trusted Linux, Windows, and macOS PCs and servers into shared remote compute connected through [Orbyn Engine](https://github.com/orbyn-dev/orbyn-engine), with an MCP interface so AI agents and tools can offload work from a local laptop.

Status: Units 1–15 implemented on `main` (unreleased; pre-v1).

## Related Orbyn repositories

- [orbyn-doc](https://github.com/orbyn-dev/orbyn-doc) — Product-line documentation hub (local staging setup across all Orbyn apps, shared environment wiring, and cross-app architecture).
- [orbyn-engine](https://github.com/orbyn-dev/orbyn-engine) — Shared identity, OPAQUE authentication, SAS device pairing/revocation, and internal session check service.
- [orbyn-designs](https://github.com/orbyn-dev/orbyn-designs) — Open-source design system and Light/Dark/Dim UI kit for the Orbyn product lineup. `orbyn-compute` has shipped newer UI screens and components (remote shell drawer, telemetry sparklines, test presets, Web Dashboard, and account signup/pairing flows); see [docs/design-handoff.md](docs/design-handoff.md) for syncing them back and aligning the app icon.

## Documentation

- [Deployment Guide](docs/deployment.md) — Staging (`compose.staging.yaml`), production (`compute.orbyn.dev`), local Docker Compose, Cloudflare Tunnel wiring, env vars, and verification runbook.
- [docs/architecture.md](docs/architecture.md) — Engineering design contract (crate boundaries, E2E `XChaCha20-Poly1305` encryption, scheduling, leases, fencing, CLI/MCP, Desktop/Web modes, and deployment).
- [docs/design-handoff.md](docs/design-handoff.md) — Source-anchored UI, component, token, breakpoint, and icon handoff spec for syncing `orbyn-designs` and updating `desktop/src-tauri/icons/`.
- [crates/README.md](crates/README.md) — Crate dependency hierarchy and workspace crate responsibilities ([`compute-hub`](crates/compute-hub/README.md), [`compute-mcp`](crates/compute-mcp/README.md)).
- [CONTRIBUTING.md](CONTRIBUTING.md) & [SECURITY.md](SECURITY.md) — Contribution rules, platform guarantees, and private vulnerability reporting.

## Running locally

### Desktop app (embedded background daemon)

`Orbyn Compute.app` (`desktop/`) automatically starts and manages the local node daemon (`compute-node`) in the background on launch using a single-instance OS file lock (`File::try_lock()`), stays resident in the menu-bar tray when the window is closed, reloads `identity.json` live after sign-in, email verification, or sign-out, and leaves any pre-existing external CLI/`launchd`/`systemd` daemon undisturbed.

### CLI quick workflow

- **Account & pairing:** `orbyn-compute signup`, `verify-email`, `login`, `pair --code <XXXX-XXXX> --hub <URL>`, `devices [list|status|approve|deny]`, `logout [--forget]`
- **Device approval:** a second device signs in pending. On it run `orbyn-compute devices status --wait`; on a trusted device run `orbyn-compute devices approve <ID>`. Both show the same 6-digit code; confirm on the trusted device, then on the new one. Desktop: Settings → Account.
- **Local node & policy:** `orbyn-compute node init`, `node limits show|set [--ceiling] [--allow-shell true]`, `share on|off`, `node start|pause|drain|rename|quiet-hours|wol|wake`
- **Workloads, testing & shell:** `orbyn-compute presets`, `test [dir]` (auto-shards `cargo`, `pytest`, `vitest`), `watch [dir]`, `run [--preset <id>] [--gpu] [--vram-gib <N>]`, `fanout`, `dag`, `jobs`, `status`, `logs [-f]`, `artifacts`, `cancel`, `queue status|pause|resume|priority`, `shell <device-id>` (opt-in E2E encrypted remote shell)
- **AI agents (MCP):** `orbyn-compute mcp [--stdio | --http 127.0.0.1:<port>]`, `mcp print-config` (one-click MCP client registration for `Claude Desktop`, `Cursor`, `Windsurf`, and `Antigravity` lives in Desktop `Settings → MCP & Agents` via `compute_node::mcp_setup`)

### Local staging wiring (alongside `orbyn-engine`)

See [orbyn-doc](https://github.com/orbyn-dev/orbyn-doc) for full multi-repo staging setup. When running `compute-hub` alongside a local `orbyn-engine` instance:

- `orbyn-engine` serves public OPAQUE auth/device routes on `http://127.0.0.1:8080` and its **private internal listener** (`ORBYN_INTERNAL_ADDR`, e.g. `127.0.0.1:8081` or `0.0.0.0:8081` on an isolated internal interface) for `POST /internal/v1/sessions/check` protected by `ORBYN_INTERNAL_TOKEN`.
- `compute-hub` connects to its own separate Postgres database (e.g. `orbyn_compute_local`), verifies sessions over `ORBYN_ENGINE_INTERNAL_URL=http://127.0.0.1:8081` (never `:8080`), and listens locally on `http://127.0.0.1:19090` (serving both `/v1/*` APIs and the static Web Dashboard when `COMPUTE_WEB_DIST_DIR` is set).

### Self-hosted `compute-hub` + Web Dashboard via Docker Compose

`compute-hub` talks to `orbyn-engine` over its **private internal listener** (`ORBYN_INTERNAL_ADDR`, private network or loopback only, e.g. `:8081`) authenticated with `ORBYN_INTERNAL_TOKEN` (never the public `:8080` port):

```sh
# Self-hosted / private network Orbyn Engine:
COMPUTE_POSTGRES_PASSWORD=change-me \
ORBYN_ENGINE_INTERNAL_URL=http://orbyn-engine:8081 \
ORBYN_ENGINE_INTERNAL_TOKEN=change-me \
docker compose up --build -d

# Local dev alongside host orbyn-engine listening on ORBYN_INTERNAL_ADDR=0.0.0.0:8081 (or host.docker.internal:8081):
ORBYN_ENGINE_INTERNAL_TOKEN=change-me \
docker compose -f compose.yaml -f compose.local.yaml up --build -d
```

`Dockerfile` builds `desktop/dist` (`npm --prefix desktop run build:web`) and `orbyn-compute` (`rust:1.90-bookworm`) in multi-stage steps, runs `orbyn-compute hub serve` as non-root (`10001:10001`, read-only rootfs, `cap_drop: [ALL]`) bound to `127.0.0.1:19090`, serves the Web Dashboard via `COMPUTE_WEB_DIST_DIR`, and exposes `/health` for Docker healthchecks. Staging with `cloudflared` is defined in [compose.staging.yaml](compose.staging.yaml).

## Verification

```sh
cargo fmt --all --check && cargo clippy --workspace --all-targets -- -D warnings && cargo test --workspace
(cd desktop/src-tauri && cargo fmt --check && cargo clippy --all-targets -- -D warnings && cargo test)
npm --prefix desktop ci && npm --prefix desktop test && npm --prefix desktop run build:web
```

## Licence

Open source: MIT or Apache 2.0, your choice (`MIT OR Apache-2.0`). See [LICENSE-MIT](LICENSE-MIT) and [LICENSE-APACHE](LICENSE-APACHE).

The Orbyn name and logo are trademarks and are not licensed; a fork must use another name.
