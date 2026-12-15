# Orbyn Compute Crates

Dependency direction is strictly one-way. Lower layers never depend on higher layers, and pure domain logic never performs OS, disk, or network I/O. Cross-app architecture and local staging wiring across the product line live in [orbyn-doc](https://github.com/orbyn-dev/orbyn-doc).

Main dependency paths are shown below. The table lists direct dependencies.

```mermaid
flowchart TD
  CLI[compute-cli] --> MCP[compute-mcp]
  CLI --> Hub[compute-hub]
  CLI --> Node[compute-node]
  Desktop[desktop/src-tauri] --> Node
  MCP --> Node
  Node --> Core[compute-core]
  Node --> Crypto[compute-crypto]
  Hub --> Core
  Hub --> Crypto
  Core --> Contracts[compute-contracts]
  Crypto --> Contracts
```

| Crate | Responsibility | Internal dependencies | I/O |
| --- | --- | --- | --- |
| `compute-contracts` | Wire DTOs (jobs, shards, leases, queues, pairing, GPU/VRAM, remote shell, local IPC) and `ts-rs` TypeScript bindings (`bindings/`) | None (pure leaf) | None |
| `compute-core` | Policy clamping (`clamp_budget`), admission, GPU/VRAM-aware filter-then-score scheduling, LPT shard ordering, DAG planning, `workflows` (`plan_sharded_test_run`, `workload_presets`), job/shard/node state transitions | `compute-contracts` | None |
| `compute-crypto` | `JobKey`, X25519 + HKDF-SHA256 + Ed25519 key wrapping, `XChaCha20-Poly1305` sealing with length-prefixed context AAD, BLAKE3 <= 8 MiB chunking & Merkle manifests, zstd compression, `orbyn/compute-connect/v1` node proofs, mutually-authenticated `orbyn/compute-shell/v1` E2E shell handshake & framing (`X25519` + `HKDF-BLAKE3` + `XChaCha20-Poly1305`) | `compute-contracts` | None |
| `compute-hub` | Self-hosted coordinator: Axum HTTP + WS hub, `orbyn-engine` internal session check (`POST /internal/v1/sessions/check`), Postgres lease queue, priority dispatch & `429` backpressure, 60s pairing codes, Wake-on-LAN relay, E2E shell WS relay, TTL-pruned encrypted CAS, optional static Web Dashboard (`COMPUTE_WEB_DIST_DIR`) | `compute-contracts`, `compute-core`, `compute-crypto` | Postgres, HTTP, WS, disk |
| `compute-node` | Cross-OS worker daemon & reusable `daemon` supervisor (`File::try_lock()`, `identity.json` live reload): `DeviceRole` & quiet-hours enforcement, hardware/GPU/VRAM probing, local CAS + LRU GC, container/process runners, outbound WS worker with 5s self-fencing, LAN P2P transfer & Wake-on-LAN, opt-in E2E remote shell, local IPC, OS services, OPAQUE `signup`/`verify-email`/`login`, `mcp_setup`, test sharding & watch loop | `compute-contracts`, `compute-core`, `compute-crypto` | OS, Docker CLI, HTTP, WS, IPC |
| `compute-mcp` | Local MCP server (`stdio` and loopback HTTP) exposing `compute_*` tools and `io.modelcontextprotocol/tasks` with E2E log/artifact decryption | `compute-contracts`, `compute-core`, `compute-crypto`, `compute-node` | stdio, loopback HTTP, disk |
| `compute-cli` | Single `orbyn-compute` binary unifying CLI client (`signup`, `verify-email`, `login`, `pair`, `test`, `watch`, `presets`, `run`, `fanout`, `dag`, `shell`, `queue`), node daemon, MCP server, and hub subcommands | `compute-contracts`, `compute-core`, `compute-crypto`, `compute-node`, `compute-hub`, `compute-mcp` | All |

`compute-core` and `compute-crypto` never depend on each other, and `compute-node` and `compute-hub` never depend on each other.
