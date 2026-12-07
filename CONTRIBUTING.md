# Contributing

## Product docs and designs

- Product-line setup, shared local staging (`orbyn-engine` + `compute-hub`), and cross-app architecture live in [orbyn-doc](https://github.com/orbyn-dev/orbyn-doc).
- Repo-specific architecture rules live in [docs/architecture.md](docs/architecture.md). Update it in the same commit as any behavioral contract change.
- Desktop and Web UI tokens, components, and icons track [orbyn-designs](https://github.com/orbyn-dev/orbyn-designs) and [docs/design-handoff.md](docs/design-handoff.md).

## Titles

Pull request and issue titles use the Conventional Commits form `type(scope): summary`.

- Kinds: `feat`, `fix`, `docs`, `test`, `refactor`, `perf`, `build`, `ci`, `chore`, `style` or `revert`. An issue may also use `question`.
- The scope is optional and lowercase. `!` before the colon marks a breaking change.
- The summary is a short imperative phrase with a lowercase first letter and no full stop. The whole title is at most 72 characters.
- A title never credits a tool or an assistant.

## Branches and commits

- Branch from `main`: `feat/`, `fix/`, `docs/`, `chore/` or `refactor/` plus a purpose name.
- Write Conventional Commits subjects.
- No agent or tool attribution in commits or branch names. Record AI use in the pull request's AI usage section.

## Platforms

- Windows, macOS and Linux are all supported. Never add a Unix-only path, shell or signal without its Windows branch.

## Verification

Before opening a pull request, run the checks covering what you changed:

- Rust workspace: `cargo fmt --all --check && cargo clippy --workspace --all-targets -- -D warnings && cargo test --workspace`
- Desktop Tauri crate: `(cd desktop/src-tauri && cargo fmt --check && cargo clippy --all-targets -- -D warnings && cargo test)`
- Desktop & Web UI: `npm --prefix desktop test && npm --prefix desktop run build:web`

## Pull requests

- Fill in the template. Say what you verified and what you did not.
- Keep it short: bullets, under about 150 words outside AI usage.
- Merge with a merge commit once every required check is green.

## AI usage

Every pull request says how it was made. Tick "Written by hand", or give the harness and its version, every model by exact ID and what it did, the effort level, what a person decided, and every outside source. Dependabot is exempt.

## Dependencies

Pin GitHub Actions to a full commit SHA with the version in a comment.
