# Orbyn Compute Crates

Dependency direction is strictly one-way. Lower layers never depend on higher layers, and domain logic never performs OS, disk, or network I/O.

```text
  compute-cli / desktop (future)
         │
         ├──► compute-mcp (future)
         ├──► compute-node (future)
         └──► compute-hub
                   │
         ┌─────────┴─────────┐
         ▼                   ▼
   compute-core        compute-crypto
         │                   │
         └─────────┬─────────┘
                   ▼
           compute-contracts (pure leaf)
```

| Crate | Responsibility | Internal dependencies | I/O |
| --- | --- | --- | --- |
| `compute-contracts` | Wire DTOs and `ts-rs` TypeScript bindings (`bindings/`) | None (pure leaf) | None |
| `compute-core` | Policy clamping (`clamp_budget`), admission, filter-then-score scheduling, LPT shard ordering, DAG planning, job/shard/node state transitions | `compute-contracts` | None |
| `compute-crypto` | `JobKey`, X25519 + HKDF-SHA256 + Ed25519 key wrapping, `XChaCha20-Poly1305` sealing with length-prefixed context AAD, BLAKE3 <= 8 MiB chunking & Merkle manifests, zstd compression | `compute-contracts` | None |
| `compute-hub` | Self-hosted coordinator: Axum HTTP + WS hub, `orbyn-engine` internal session check, Postgres lease queue, scheduler/sweeper, TTL-pruned encrypted CAS | `compute-contracts`, `compute-core`, `compute-crypto` | Postgres, HTTP, WS, disk |

`compute-core` and `compute-crypto` never depend on each other.
