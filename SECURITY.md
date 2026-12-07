# Security policy

There are no releases yet. Only `main` is maintained.

Report a vulnerability privately to hello@orbyn.dev, or through [GitHub private vulnerability reporting](https://github.com/orbyn-dev/orbyn-compute/security/advisories/new). Do not open a public issue for it.

Include the affected commit, the platform, a minimal reproduction with synthetic data, and what an attacker can do. Never attach real credentials or personal data. No response time is promised.

## Security model reference

- Full architecture and threat boundaries are documented in [docs/architecture.md](docs/architecture.md) (and across the Orbyn product line in [orbyn-doc](https://github.com/orbyn-dev/orbyn-doc)).
- Key invariants: job payloads, artifacts, logs, and opt-in interactive shell streams (`orbyn/compute-shell/v1`) stay end-to-end encrypted (`XChaCha20-Poly1305`) using keys held only by the user's trusted devices; `orbyn-engine` session checks (`POST /internal/v1/sessions/check`) bind strictly to private internal networking (`ORBYN_INTERNAL_ADDR` + `ORBYN_INTERNAL_TOKEN`); local machine roles (`DeviceRole`) and ceilings cannot be widened remotely; and Web Dashboard bearer tokens live only in page memory.
