# orbyn-compute

Read [docs/architecture.md](docs/architecture.md) before changing behaviour. Its rules are the contract; change it in the same commit as any change to them.

Read [CONTRIBUTING.md](CONTRIBUTING.md) before opening a pull request.

## Designs

The Desktop UI (`desktop/`) follows the private repository `orbyn-dev/orbyn-designs`, the one source of truth for the Orbyn product lineup (Planner, Notes, Engineering, Compute).

- Match the design system tokens, components, copy and motion across **Light, Dark and Dim** themes so Orbyn Compute stays visually consistent with every Orbyn app.
- Read from a current clone (`git pull` first), never from a temp copy, and never edit `artifacts/` here.
- A UI change cites the design artifact version and frame ids it builds, or links the design pull request.
- Public files never link private plan pages or private design artifact URLs.

## Platforms

- Windows, macOS and Linux are all supported. Never add a Unix-only path, shell or signal without its Windows branch.

## Delivery

- Branch from `main` with a short purpose name: `feat/`, `fix/`, `docs/`, `chore/` or `refactor/`.
- Open a pull request for every change. Merge only when every required check is green on the current head. Never weaken a check or merge red. Use a merge commit.
- Pull request and issue titles use `type(scope): summary`, at most 72 characters, with a kind from [CONTRIBUTING.md](CONTRIBUTING.md).
- Every pull request fills in the template's AI usage section from what actually ran.
- Commits and branch names carry no agent or tool attribution: no `Co-Authored-By` trailer for an assistant, no generated-by line, no model or tool name. The AI usage section is the one place for it.
- Never commit secrets, credentials, real user data or files from your own machine. The repository is public.

Shared engineering methods live in the outer Orbyn Engineering library workspace. Do not copy them into this repository.
