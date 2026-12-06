# orbyn-compute

Turn your trusted Linux, Windows, and macOS PCs and servers into shared remote compute connected through [Orbyn Engine](https://github.com/orbyn-dev/orbyn-engine), with an MCP interface so AI agents and tools can offload work from a local laptop.

Status: early. Nothing here is released.

## Running locally

### Desktop app (embedded background daemon)

`Orbyn Compute.app` automatically starts and manages the local node daemon (`orbyn-compute-node`) in the background on launch, keeps it running from the menu-bar tray when the window is closed, reloads identity automatically after sign-in/sign-out/verification, and leaves any pre-existing external CLI/`launchd`/`systemd` daemon untouched.

### Self-hosted `compute-hub` + Web Dashboard via Docker Compose

```sh
# Self-hosted / remote Orbyn Engine (default https://api.orbyn.dev):
docker compose up --build -d

# Local dev alongside host orbyn-engine on http://127.0.0.1:8080:
docker compose -f compose.yaml -f compose.local.yaml up --build -d
```

The container builds `desktop/dist` and `orbyn-compute` in multi-stage steps, runs `orbyn-compute hub serve` as non-root (`10001:10001`) on port `19090`, serves the Web Dashboard via `COMPUTE_WEB_DIST_DIR`, and exposes `/health` for Docker healthchecks.

## Licence

Open source: MIT or Apache 2.0, your choice (`MIT OR Apache-2.0`). See [LICENSE-MIT](LICENSE-MIT) and [LICENSE-APACHE](LICENSE-APACHE).

The Orbyn name and logo are trademarks and are not licensed; a fork must use another name.
