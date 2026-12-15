# Orbyn Compute

Run builds, tests and batch jobs on trusted computers you control. A developer
or agent submits work from a laptop. The Hub assigns it to an available
worker within that machine's local limits.

**Pre-release.** [Install from source](docs/setup.md#install-from-source).
Public binary downloads have not been verified.

| I want to | Start here |
| --- | --- |
| Submit jobs from Desktop, CLI or an agent | [Sign in and approve a device](docs/setup.md#sign-in-on-the-submitting-device), then [run a job](docs/setup.md#verify-the-first-job). A client needs no Docker or local server. |
| Share a machine | [Add a worker](docs/setup.md#add-a-worker). Docker runs container jobs. [Native processes](docs/setup.md#native-processes-require-explicit-trust) require explicit trust. |
| Host a fleet | [Deploy Engine, Hub and Postgres](docs/deployment.md) or follow the [multi-app local setup](https://github.com/orbyn-dev/orbyn-doc/blob/main/docs/local-setup.md#4-orbyn-compute). |

## How it works

```mermaid
flowchart LR
  Agent[Agent] -->|local MCP| Client[CLI or Desktop client]
  Client -->|sign in and approve devices| Engine[Orbyn Engine]
  Engine --> Mail[Engine mail worker] --> Inbox[Verification email]
  Client <-->|jobs and encrypted payloads| Hub[Compute Hub]
  Hub -->|private session check| Engine
  Hub --> DB[(Compute Postgres)]
  Hub --> CAS[(Encrypted files)]
  Worker[Worker daemon] -->|outbound connection| Hub
  Worker --> Docker[Docker container]
  Worker -.->|explicit opt-in| Native[Native process]
```

The Hub sees scheduling metadata. Devices encrypt commands, inputs, logs and
artifacts. The worker decrypts what it runs, so choose trusted machines.
Hosting a Hub or opening the Web Dashboard does not enable sharing.

## Related Orbyn repositories

- [orbyn-doc](https://github.com/orbyn-dev/orbyn-doc) — Product-line documentation hub (local staging setup across all Orbyn apps, shared environment wiring, and cross-app architecture).
- [orbyn-engine](https://github.com/orbyn-dev/orbyn-engine) — Shared identity, OPAQUE authentication, SAS device pairing/revocation, and internal session check service.
- [orbyn-designs](https://github.com/orbyn-dev/orbyn-designs) — Open-source design system and Light/Dark/Dim UI kit for the Orbyn product lineup. `orbyn-compute` has shipped newer UI screens and components (remote shell drawer, telemetry sparklines, test presets, Web Dashboard, and account signup/pairing flows); see [docs/design-handoff.md](docs/design-handoff.md) for syncing them back and aligning the app icon.

## Documentation

- [Agent changes](docs/agent-changes.md) covers local checkpoints, composition, verification and export.
- [Engineering and Engine integration](docs/engineering-integration.md) defines the client, identity and relay boundaries.
- [Compute optimization](docs/compute-throughput.md) explains fan-out, Cargo inputs and the [measured replay](docs/replay.md).
- [GitHub verification](docs/github-integration.md) covers hosted checks and the optional App coordinator.
- [Deployment Guide](docs/deployment.md) — Staging (`compose.staging.yaml`), production (`compute.orbyn.dev`), local Docker Compose, Cloudflare Tunnel wiring, env vars, and verification runbook.
- [docs/architecture.md](docs/architecture.md) — Engineering design contract (crate boundaries, E2E `XChaCha20-Poly1305` encryption, scheduling, leases, fencing, CLI/MCP, Desktop/Web modes, and deployment).
- [docs/design-handoff.md](docs/design-handoff.md) — Source-anchored UI, component, token, breakpoint, and icon handoff spec for syncing `orbyn-designs` and updating `desktop/src-tauri/icons/`.
- [crates/README.md](crates/README.md) — Crate dependency hierarchy and workspace crate responsibilities ([`compute-hub`](crates/compute-hub/README.md), [`compute-mcp`](crates/compute-mcp/README.md)).
- [CONTRIBUTING.md](CONTRIBUTING.md) & [SECURITY.md](SECURITY.md) — Contribution rules, platform guarantees, and private vulnerability reporting.

## Contributor checks

```sh
cargo fmt --all --check && cargo clippy --workspace --all-targets -- -D warnings && cargo test --workspace
(cd desktop/src-tauri && cargo fmt --check && cargo clippy --all-targets -- -D warnings && cargo test)
npm --prefix desktop ci && npm --prefix desktop test && npm --prefix desktop run build:web
```

## Licence

Open source: MIT or Apache 2.0, your choice (`MIT OR Apache-2.0`). See [LICENSE-MIT](LICENSE-MIT) and [LICENSE-APACHE](LICENSE-APACHE).

The Orbyn name and logo are trademarks and are not licensed; a fork must use another name.
