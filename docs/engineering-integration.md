# Engineering, Engine and Compute

An Engineering agent can ask whether two edits work together before opening
a pull request. The local Compute client freezes the selected files and
returns a candidate ID. Engine authenticates the devices. Compute Hub
coordinates the encrypted work. A human decides what enters review.

## Ownership

| Component | Responsibility |
| --- | --- |
| Orbyn Engineering | Thread, run, folder, approved working directory, file selection, check policy, compute budget and user decisions |
| Compute CLI or local MCP | Private Git revisions, composition, job keys, policy validation, submission, evidence and local export |
| Orbyn Engine | Account sign-in, trusted device approval and revocation, internal session validation |
| Compute Hub | HTTP and WebSocket relay, encrypted content storage, Postgres queue, eligibility, deduplication, leases and fencing |
| Paired node | Local ceilings, isolation, execution, encrypted outputs and measured duration |

This is the Compute side of a future Engineering client. Engineering and
Engine need no changes for the CLI flow. Keep using the existing private
Hub-to-Engine `POST /internal/v1/sessions/check` route. An Engineering plugin
must never receive the Engine internal token. Route jobs directly to the
configured Hub. Keep heartbeats, logs and build data out of Engine
`/v1/zones`. If Engine later acts as a network relay, forward encrypted
traffic to the same Hub and retain a single lease authority.

## Client sequence

1. Resolve the approved repository for each Engineering folder. Associate a
   thread, run and folder with one local change ID and its expected tip.
   Engineering keeps ownership of `refs/orbyn/checkpoints/`. Compute writes
   under `refs/orbyn/changes/`, `tokens/`, `candidates/` and `verifications/`
   within the Orbyn namespace. Never combine tips from different Git roots.
2. Call `compute_change` with `dir` and a [request](agent-changes.md).
   Open once, then checkpoint explicit relative paths. Reuse the same token
   for network retries of one edit. Inspect on a stale tip before deciding
   whether to reapply. Pin the base and ordered revisions at compose time.
3. Debounce edits in Engineering. Prioritize declared dependencies and the
   intended landing order. Use `compute_estimate` or `compute_optimize`
   with a worker-time budget before submitting speculative combinations.
   Fifty changes have 1,225 pairs. Avoid scheduling the full set.
4. Call `compute_verify` with the repository root, candidate and trusted
   policy. For async work set `detach` and persist the subscription, timeout,
   job ID and request digest. Use `compute_explain` or `compute_wait` for
   progress. Resume verification before displaying a verdict. Explicitly
   cancel abandoned jobs if automatic cancellation was unconfirmed.
5. Display missing checks, reused outputs and observed failures. Keep
   partial or stale results distinct from a pass. A new base requires fresh
   composition. Export a reviewed tree to a local branch only with approval.
   The [GitHub workflow](github-integration.md) checks the actual PR or
   merge-group SHA. Publication and deployment are separate decisions.

## Acceptance test for an Engineering client

Create two changes in one disposable repository. Follow the
[thread-budget example](agent-changes.md). Show 8 and 8 independently,
then show the combined 16 against the limit of 8. Restart the client and
inspect both pins. Move one tip and reject the old candidate. Confirm both
worktrees and Engineering's checkpoint refs remain unchanged by composition.
Repeat with a digest-pinned remote check on paired test devices before
enabling the integration for real repositories.
