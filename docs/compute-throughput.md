# More verified changes per machine

Local implementation and pilot results, based on main at `80767e6`. The pilot covers trusted
workloads on paired machines. Existing release, approval and required-check
policies stay in effect.

## What counts as progress

Measure the elapsed time from a new revision to its first actionable failure
and to all required results. Track both alongside CPU seconds per verified
revision and verified revisions per fleet hour. A faster build that consumes
twice as much compute should be an explicit choice.

Start with the [scheduler benchmark](../crates/compute-hub/tests/hub_postgres.rs).
Use a fresh, disposable Postgres database. The fixture truncates tables.
Set `DATABASE_URL` to that database and run

```text
cargo test --locked -p compute-hub --test hub_postgres benchmark_scheduler_busy_macos_idle_linux -- --ignored --nocapture
```

One Mac has its only slot occupied. Queue 127, 128, 256 and 512 Mac-only
shards ahead of one Linux task. Record the first pass that grants the idle
Linux slot, or report no grant after ten passes. This exercises real placement
and SQL with simulated devices. It does not measure worker execution time.

### Pilot observations

| Blocked Mac shards | First Linux lease on original scheduler | First lease with paging |
| ---: | --- | --- |
| 127 | Pass 1 | Pass 1 |
| 128 | None in 10 passes | Pass 1 |
| 256 | None in 10 passes | Pass 2 |
| 512 | Untested | Pass 4 |

The Hub checks the first 128 candidates every pass. If none can run, it
examines one more page, continuing from the previous scan. This bounds
the number of candidates loaded per pass at 256. It does not bound SQL
execution time. Continuous grants near the front can still delay later
work. The benchmark uses one account and a static backlog, so it cannot
establish production latency under contention.

The duration test `successful_shard_durations_change_ready_order_across_submissions`
uses the same disposable database. It submits two simulated successful runs
reporting 35 and 25 seconds. The Hub learned 32 seconds and scheduled that
shard ahead of a new 15-second shard after the request order and ID changed.
These are test inputs, not measured speedups.

### Fleet replay

The [Postgres replay](replay.md) runs 250 batches per build at 1, 5, 10,
20 and 50 simultaneous submitters. The comparison uses simulated workers.
It measures actual Hub coordination and leases. Real project builds, WAN
transfers and fleet CPU still need separate qualification.

## Using the optimizer

```sh
orbyn-compute estimate '{"work_ms":120000,"setup_ms":5000,"transfer_ms":1000,"queue_ms":1000,"target_ms":40000}'
orbyn-compute test . --optimize auto
orbyn-compute test . --optimize '{"work_ms":120000,"preference":"idle_only"}'
```

With eight equally fast slots, the first example selects four shards at
37 seconds and 144 worker-seconds. Eight shards would spend more worker
time. Compare 1, 2, 4 and 8 under the current ceiling. Preferences are
`fastest`, `balanced`, `economy` and `idle_only`. The last choice requires
eligible idle-only hosts on external power. An unreachable latency target
returns the fastest eligible alternative. Live capacity assumes equal speeds.
The core model accepts per-machine speeds and overheads for experiments.
Automatic mode uses repeat observations and falls back on sparse history.
The Jobs view and `efficiency` summarize worker elapsed time and reuse.
Worker elapsed time differs from processor time and from billed cost.

## Cargo target selection pilot

Run `cargo test --locked -p compute-node --test cargo_impact`. The fixture
builds a temporary four-package workspace offline. For each revision it runs
the predicted commands and an independent `cargo test --workspace` in separate
target directories. Changing the scheduler or its caller alone passes. The
combination fails a caller assertion. When the stricter caller is already on
the base, changing only the scheduler must still expose the failure.

This regression compares controlled local snapshots. It does not validate all
dependencies in arbitrary repositories or authorize skipping hosted checks.
The following input pilot separately tests which files selected targets read.

## Cargo input pilot

```sh
orbyn-compute test . --affected --base-ref HEAD~1 --cargo-inputs --cargo-shadow --image "$PINNED_IMAGE" --os linux --arch x86_64 --no-warm-cache
```

Use a digest-pinned image with offline dependencies. Shadow runs compare
uncached full and reduced workspaces. A discrepancy disables the optimization
locally via `cargo-inputs-disabled`. Investigate the mismatch and repeat
controls before removing that marker. Plain `--cargo-inputs` keeps full
inputs. Replace `--cargo-shadow` with `--cargo-hermetic` only when the owner
guarantees that tests, tools and generated code cannot read omitted crate
sources. Rust code can construct arbitrary paths at runtime. Static analysis
cannot prove this guarantee. Unknown layouts fall back to the full tree.

## Implementation and acceptance criteria

| Step | Change and owner | Exit test |
| --- | --- | --- |
| 1. Measure and learn | Node identifies affected test partitions across edits. Hub uses account-scoped duration history, with a 15 s cold estimate. | Reordering targets preserves timing identity. Different commands and partitions stay distinct. History changes ordering without changing results. |
| 2. Keep eligible machines busy | Hub searches beyond incompatible candidates in bounded pages. Preserve priority, FIFO and longest-first ordering within eligible work. | The Linux probe runs at all three depths. Check much deeper queues, concurrent schedulers, paused accounts and database load. No duplicated lease or capacity overshoot. |
| 3. Share identical work | Submitters subscribe to one in-flight deterministic action within the same trust and key scope. Hub tracks subscribers separately from the executing job. | Five concurrent requests produce one execution. A cancellation detaches one subscriber. Restart, expiry, revoked access and last-subscriber cancellation are tested. |
| 4. Reduce unnecessary invalidation | Node computes a per-action input closure for one supported runner. Include tools, lockfiles, configuration, generated inputs, environment and parent outputs. Use the full snapshot on uncertainty. | Compare shadow hits to uncached outcomes. An unrelated edit can hit. A dependency edit must miss. Disable reuse immediately on discrepancy. |
| 5. Choose fan-out | Core models setup, transfer, queue delay and runtime by machine class. Try 1, 2, 4 and 8 shards under the same resource limits. | Choose the least expensive plan meeting a latency target. Fall back to current placement with sparse data. Never override local ceilings. |
| 6. Verify during editing | CLI and MCP pilot the [change protocol](agent-changes.md) with two independent agents. | Catch the cross-change failure before a PR. An obsolete revision cannot complete a newer one. |
| 7. Connect review | A GitHub adapter maps checks to the exact head or merge group. Keep publication separate from testing. | Recheck a moved base, reject stale results and run untrusted code only in separately isolated infrastructure. |

Timing keys predict cost only. Action keys decide reuse. A verification record
describes one candidate under one check policy. Keep these identities separate.
The snapshot recorder uses successful uncached worker durations. Legacy
whole-job timing is usable only for a single shard.

## Pilot decision

Start with Compute's own Rust tests and two trusted local submitters. Use the
existing workflow as control. Keep cold runs and independent full checks as
a correctness reference. Proposed goals are 50% lower p95 verification latency
and 60% lower CPU time per verified revision under burst load. They are
unproven for real builds. The synthetic replay missed the CPU goal. Stop rollout on a missed required check, incorrect reuse or
resource limit violation. Retain the original full execution path throughout.

If replay shows queueing dominates, prioritize placement. If repeated builds
dominate, prioritize sharing. If setup dominates, reduce fan-out before adding
capacity. A fleet dashboard follows reliable attribution. Cloud capacity and
deployment changes are outside the pilot.

## Design references

- [Bazel remote caching](https://bazel.build/remote/caching) separates action results from stored outputs.
- [Nx distribution](https://nx.dev/docs/features/ci-features/distribute-task-execution) illustrates coordinating tasks across workers.
- [GitHub concurrency](https://docs.github.com/en/actions/how-tos/write-workflows/choose-when-workflows-run/control-workflow-concurrency) covers superseded runs.
- [GitHub merge queues](https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/configuring-pull-request-merges/managing-a-merge-queue) require checks on the merge candidate.

## Reading shard measurements

Apply Hub migration `0012_shard_evidence.sql` before upgrading the Hub. Upgrade
workers separately. Earlier clients can ignore the added job status fields.
Existing records are not backfilled. A missing value means unknown, including on
older workers. Zero is a measured interval shorter than one millisecond.

- `queue_ms` runs from dependency readiness to the latest lease, including
  waiting for capacity. Scheduling a retry starts a fresh queue interval.
- `timings.setup_ms` runs from worker validation to invoking the sandbox.
  `input_fetch_ms` sums instrumented fetch intervals within setup. Parallel
  fetches can overlap. Do not add this sum to the setup time.
- `execution_ms` measures the sandbox call, including runtime startup.
  `output_publish_ms` includes packaging, encryption and upload. The existing
  `duration_ms` covers the entire successful attempt. All four phase values
  come from a worker monotonic clock and are diagnostic only. Sandbox runners
  without per-job accounting omit `cpu_ms` and `peak_memory_bytes`. Never
  estimate either from a configured limit or machine utilization.
- `first_failure_ms` measures job creation to the first terminal failure,
  timeout or unknown outcome on this shard, using the database clock. The
  minimum across shards is the first terminal failure for this job. It excludes
  local edits before submission and time until a client displays the result.
- `delivery` is `executed` for a worker run. On an eligible action hit the
  Hub reports `joined` if the subscriber was ready by the producer completion
  transaction's start, or `reused` for a later subscriber. This distinguishes
  overlapping work from a warm hit, including across a Hub restart. It does
  not prove the scheduler attempted another lease. `producer_device_id`
  identifies the worker. `cached_from_job_id` identifies the source request.
  Reuse requires the existing matching action, valid producer and recipient
  checks. A subscriber receives no duplicate worker time.

The restricted dashboard continues to expose only its grant-visible summary.
These measurements do not change execution budgets or cache eligibility.
