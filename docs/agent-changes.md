# Orbyn Changes

Orbyn Changes stores private checkpoints in the local Git repository. The CLI
accepts a JSON request and emits a tagged JSON response. A local review branch
is the only export. The examples below use a shell with single-quoted strings.
Replace the angle-bracket placeholders with values returned by previous steps.

```sh
orbyn-compute change --dir . '{"op":"open","base":"HEAD","goal":"Bound worker concurrency","checks":["thread_budget"]}'
orbyn-compute change --dir . '{"op":"checkpoint","change_id":"<change UUID>","expected_tip":"<opening tip>","token":"workers-1","paths":["workers"]}'
orbyn-compute change --dir . '{"op":"inspect","id":"<change UUID>"}'
orbyn-compute change --dir . '{"op":"compose","base":"<base SHA>","revisions":["<A tip>","<B tip>"],"dependencies":[["<A tip>","<B tip>"]]}'
orbyn-compute change --dir . '{"op":"inspect","id":"<candidate UUID>"}'
orbyn-compute change --dir . '{"op":"export","candidate":"<candidate UUID>","expected_base":"<base SHA>","branch":"feat/review-workers"}'
orbyn-compute change --dir . '{"op":"expire","id":"<candidate UUID>"}'
```

Open accepts HEAD, a local branch or a full commit ID matching HEAD. For an
explicit branch, use its name consistently across worktrees. A checkpoint reads
the listed working files, including deletions of previously tracked files. It
never stages other files. Replaying the same token, paths and expected tip
returns the original revision even if the working files have since changed.
A competing writer receives `stale` with the current tip. Inspect recovers
the tip after a restart. The private refs under `refs/orbyn/` live until
explicit expiry. They are local Git data, not encrypted storage. Never mirror
these refs to a remote or include credentials in a goal, check or file.

Compose takes at most 32 distinct current tips on one base. Each dependency
lists the prerequisite first. Missing or reversed edges fail. Conflicting
paths return `conflict`. The private index and merge environment skip
checkout filters, hooks and custom merge drivers. Materialization reads raw
Git blobs and rejects links, submodules, ambiguous paths, more than 50,000
files or over 512 MiB. Verify the composed candidate before review. Movement
of a pinned base or tip and expiry invalidate the candidate. Expiry removes
the named pin, while other referencing candidates may retain the objects.
Git decides when to collect unreachable objects. Export creates a new branch
with one commit parented to the base, leaving HEAD and the index alone.
Export alone conveys no passing evidence or permission to publish.

## Verify a candidate

Run `orbyn-compute verify --dir . <candidate UUID>` for the local
`thread_budget` fixture. For other check names supply a trusted policy
outside the checkout. Replace the example image with one containing your
toolchain and offline dependencies. A policy for a check called `unit` is

```json
{
  "unit": {
    "command": ["cargo", "test", "--locked"],
    "image": "registry.example/build@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    "os": "linux",
    "arch": "x86_64",
    "deterministic": false
  }
}
```

```sh
orbyn-compute verify --dir . <candidate> --policy policy.json --timeout-secs 300 --detach
orbyn-compute explain <job-id>
orbyn-compute wait <job-id> --timeout-secs 60
orbyn-compute verify --dir . <candidate> --policy policy.json --timeout-secs 300 --resume <subscription>
orbyn-compute efficiency --limit 20
```

Detached submission returns `pending` and `passed: false`. Preserve the
subscription UUID, candidate, policy and execution timeout. Resume on the
same account, device, Hub and Engine with the local job key. The Git pin
holds authenticated metadata only. Wait reports job status. Only verify
rechecks the pinned inputs, policy and complete set of required shards.
A missing exit code, deadline or changed base cannot produce a pass.
The response includes `request_digest`, `evidence_digest`, local outcomes,
remote shard results and an advisory verdict. These digests do not sign a
release. Run the repository's required checks on the actual review commit.

### Audited verification

Only mark checks deterministic when inputs are complete and commands have
no external effects. Mixed policies run once without reuse. If every remote check opts in, the verifier submits a
second, independent run of **all remote checks** against the pinned snapshot
with both action and warm caches disabled. Detached requests do this at
resume. Both runs share one wait deadline. Budget for the extra work.
The local fixture reads the same immutable inputs once. The client compares
required shard states and exit codes by check ID. Encrypted output bytes
are not compared. A matching outcome does not prove identical artifacts.

Inspect `audit.independent`, `audit.matched`, `missing_checks` and
`first_failed_check` (in policy order). Other source and baseline information
are unavailable in the status response. A reported matching action includes
a source job when available. The optional `delivery` field distinguishes
`executed`, `joined` and `reused`. The Hub infers a join from overlapping
work. On older Hubs, a cache hit alone cannot establish whether the work
overlapped. See [shard measurements](compute-throughput.md). Missing
required outcomes or a timeout cannot pass.

A divergent terminal outcome blocks the verdict and writes a permanent
`verification-<origin digest>.blocked` marker alongside local client keys.
The origin includes account, device, Hub and Engine. Previous subscriptions
for that policy become invalid. Submit again for a fresh uncached run. Keep
the marker when upgrading or restoring client data. Unavailable storage
prevents an audited verdict. This containment applies only to this client
and data directory. Other clients and the Hub retain their own state.
On a discrepancy stop reuse across the pilot by setting `deterministic`
to false on every client, submit full checks again and investigate before
any expansion. Existing pre-v4 subscriptions must be resubmitted.

Checkpoint and expiry through CLI or MCP attempt to cancel obsolete
subscriptions. Check `unconfirmed_cancellations` and retain job IDs for
explicit cancellation if the Hub was offline or the device key unavailable.
External Git ref updates have no background listener. An active verifier
checks freshness while waiting. A detached caller should resume or cancel
before abandoning the candidate. A wait deadline alone leaves work running.

## A two-agent experiment

The limit is eight threads. One agent increases worker count. Another changes
threads per worker in a different file.

| Candidate | Workers | Threads per worker | Total | Budget |
| --- | ---: | ---: | ---: | --- |
| Base | 2 | 2 | 4 | Pass |
| A alone | 4 | 2 | 8 | Pass |
| B alone | 2 | 4 | 8 | Pass |
| A with B | 4 | 4 | 16 | Fail |

The CLI integration test creates independent changes, composes the
pinned tips and runs the budget check. For a failing combination,
`local[0].passing_subsets` identifies passing single revisions. The
diagnostic examines at most eight independent revisions. Dependent,
unreadable or excess revisions stay unresolved. This bounded diagnostic
applies only to the budget fixture. A clean Git merge alone gives no
evidence of runtime compatibility.

See [Engineering integration](engineering-integration.md) for client ownership,
policy selection, cancellation and review.

## Prior art

- [GitButler](https://docs.gitbutler.com/overview) supports parallel and stacked branches in one workspace. The pilot keeps agent checkouts independent.
- [Entire CLI](https://github.com/entireio/cli) links agent sessions to commits. Verification can operate on selected files without retaining a conversation.
- [Jujutsu change IDs](https://docs.jj-vcs.dev/latest/tutorial/) survive commit rewrites.
- [Gerrit patch sets](https://gerrit-review.googlesource.com/Documentation/concept-patch-sets.html) retain review context across revisions.
- [Git commit-tree](https://git-scm.com/docs/git-commit-tree) and [merge-tree](https://git-scm.com/docs/git-merge-tree) supply local composition primitives.
- [SLSA build requirements](https://slsa.dev/spec/v1.2/build-requirements) inform evidence binding. The pilot claims no compliance level.

### Investigating a failed check

Use `verify --compare-base` or MCP `compare_base: true` when every remote
check is deterministic and it is safe to run the pinned base on the same
workers. Supply the same option on resume. The v4 policy digest requires
resubmitting older subscriptions. Only matching, independently audited
failures qualify. The verifier uploads the pinned base through the same
safe Git snapshot path and runs every remote check uncached under the
original policy and remaining deadline. This can cost a third execution.
A base failure never clears the candidate failure.

`first_failed_check` is in policy order. `failure_location` is a best-effort
Rust compiler diagnostic from bounded, locally decrypted logs for that
shard. Only an existing relative Rust path, line, column and error code
are returned. Missing or unsupported diagnostics stay null. In
`base_comparison`, `same_check_failed` means the same check exited nonzero.
`same_rust_diagnostic` compares the reported code and source coordinates
when both exist. Even a match cannot establish an identical root cause.

Diagnostics require a complete bounded page, attempt one and a single
lease with consecutive frames starting at sequence one. A retry, gap or
ambiguous lease leaves the location unknown. If a verification request
returns `cancellation_unconfirmed: true`, retain the accompanying `job_id`
and check it before retrying. For the optional base run these fields are
inside `base_comparison`.
