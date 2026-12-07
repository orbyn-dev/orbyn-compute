# orbyn-compute

Read [docs/architecture.md](docs/architecture.md) before changing behaviour. Its rules are the contract; change it in the same commit as any change to them.

Read [CONTRIBUTING.md](CONTRIBUTING.md) before opening a pull request. Product-line setup, local staging instructions, and cross-app conventions live in [orbyn-doc](https://github.com/orbyn-dev/orbyn-doc).

## Designs

The Desktop and Web UI (`desktop/`) follows the open-source design repository [orbyn-designs](https://github.com/orbyn-dev/orbyn-designs), the source of truth for the Orbyn product lineup (`Planner`, `Notes`, `Engineering`, `Compute`).

- Match the design system tokens, components, copy, and motion across **Light, Dark, and Dim** themes (`desktop/src/styles/tokens.css`) so Orbyn Compute stays visually consistent with every Orbyn app.
- Read from a current clone of [orbyn-designs](https://github.com/orbyn-dev/orbyn-designs) (`git pull` first), never from a temp copy, and never commit personal filesystem paths or private draft/artifact links into this repository.
- When Orbyn Compute introduces or refines shared components or screens, record them in [docs/design-handoff.md](docs/design-handoff.md) and open a follow-up sync PR in `orbyn-designs`.
- A UI pull request cites the `orbyn-designs` reference/frame IDs or links the corresponding design PR / [docs/design-handoff.md](docs/design-handoff.md) section.

## Platforms

- Windows, macOS, and Linux are all supported. Never add a Unix-only path, shell, or signal without its Windows branch.

## Delivery

- Branch from `main` with a short purpose name: `feat/`, `fix/`, `docs/`, `chore/`, or `refactor/`.
- Open a pull request for every change. Merge only when every required check is green on the current head. Never weaken a check or merge red. Use a merge commit.
- Pull request and issue titles use `type(scope): summary`, at most 72 characters, with a kind from [CONTRIBUTING.md](CONTRIBUTING.md).
- Every pull request fills in the template's AI usage section from what actually ran.
- Commits and branch names carry no agent or tool attribution: no `Co-Authored-By` trailer for an assistant, no generated-by line, no model or tool name. The AI usage section is the one place for it.
- Never commit secrets, credentials, real user data, or files from your own machine. The repository is public.

Shared engineering methods live in the outer Orbyn Engineering library workspace. Do not copy them into this repository.
