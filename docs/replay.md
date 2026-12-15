# Hub fleet replay

The [replay](../crates/compute-hub/tests/hub_postgres/replay.rs) measures how the
Hub admits, schedules and records bursts of work on a disposable PostgreSQL
server. The worker is simulated. Each lease allocates a 256 KiB input from its
action key, runs BLAKE3 on a blocking thread and writes a 32-byte result through
the real scoped CAS. This measures coordination costs and redundant executions.
A product build, network transfer and remote sandbox would have different costs.

## Reproduce the comparison

Use a dedicated test database with permission to create schemas. Set
`DATABASE_URL` in the environment. The replay creates `compute_replay`, restricts
its pool to that schema, runs the checkout's own migrations and drops its schema
on success. It refuses to reuse an existing schema. If a run stops early, use
a new disposable database. Other tests in this integration binary truncate tables,
so select the test explicitly.

```text
cargo test --locked -p compute-hub --test hub_postgres replay::fleet_replay -- --exact --ignored --nocapture
```

For the control, export commit `80767e667fad2298d6e7605e3e45cfdc85f4d2c7` to
a fresh directory with `git archive`. Copy only the replay module to the same
relative path there. Add these lines at the end of the control's
`crates/compute-hub/tests/hub_postgres.rs` and run the same command.

```rust
#[path = "hub_postgres/replay.rs"]
mod replay;
```

Use the same Rust toolchain and database for both builds. For process costs,
build first with `--no-run` and measure the printed test executable with
`--exact replay::fleet_replay --ignored --nocapture`. The recorded run used
macOS `/usr/bin/time -l` around the executable. On other systems use the host's
process accounting tool and keep the database's resource use separate.

## Workload and counters

One account has a synthetic Linux worker with eight concurrent one-core leases.
Four Tokio runtime threads drive the Hub. Each trial submits jobs concurrently
while the account is paused, checks that no lease was granted, resumes and
drains the queue in waves. At most eight tasks run in a wave. The replay
checks every requested result completed and counts every lease and cache hit.
Ten trials at each of 1, 5, 10, 20 and 50 requests use deterministic action keys
and the following fixed order. The database resets between trials.

| Case | Input |
| --- | --- |
| Cold | All requests name the same new action. |
| Warm | The same requests immediately reuse the cold result. |
| Independent | Each request has its own key. |
| Dependency | A changed root produces up to four new target keys distributed round-robin. |
| Superseded | Cancel one old job per request before admitting one unique replacement per request. |

The replay prints one comma-separated `trial` row per batch. Fields after the
tag are clients, case, trial, elapsed microseconds, executions, in-batch shares,
warm hits, superseded jobs, retries, idle eligible slots summed across waves,
reserved core-microseconds and uploaded payload bytes. Only warm hits were
available before their batch. Superseded jobs are counted separately from
replacement jobs. An eligible idle slot requires an outstanding distinct
action with no live execution at the end of placement.

Each `timing` row gives clients, case, metric, sample count, median and p95 in
microseconds using nearest rank. Batch time includes paused admission, explicit
cancellations, placement, a final drain check and worker completion. Queue time
runs from the job's PostgreSQL creation timestamp to lease creation. Staging,
execution and upload are measured around the corresponding worker operations,
excluding state transitions. Reserved time sums lease creation to release at
one core per lease, including time spent waiting for the rest of the wave.
Stages with no executions are omitted. With ten batch observations p95 is the
maximum. The runs are sequential, so variation from other host activity can
affect the comparison.

## Measured comparison

A local macOS arm64 run used Rust 1.100.1, the debug test profile and PostgreSQL
17.12 over a Unix socket. The control ran first. Both test binaries used the
same replay source and their own Hub code and migrations. Every request used
the same trusted client identity. The test drove 250 batches and verified
4,300 results on each build. All 860 superseded jobs were cancelled per build.
The replay observed zero retries and zero idle slots with eligible distinct
work at placement boundaries.

| Metric over the whole run | 80767e6 | Shared actions |
| --- | ---: | ---: |
| Executed leases | 3,440 | 1,940 |
| In-batch shares | 0 | 1,500 |
| Warm cache hits | 860 | 860 |
| Scoped output payload bytes | 110,080 | 62,080 |
| Reserved core-seconds | 105.97 | 59.29 |
| Test process user + system CPU seconds | 18.92 | 12.25 |
| Test process peak RSS bytes | 25,149,440 | 23,511,040 |

The CPU and RSS figures include the Hub, fixture and simulated workers.
They exclude PostgreSQL. Payload bytes count only the actual 32-byte writes,
excluding control traffic and filesystem overhead.

### Batch latency

Each cell gives median / p95 in milliseconds across ten trials. The final
column reports sample standard deviation in milliseconds for control / changed.

| Clients | Case | 80767e6 | Shared actions | SD |
| ---: | --- | ---: | ---: | ---: |
| 1 | Cold | 16.2 / 34.0 | 14.0 / 28.0 | 7.2 / 4.8 |
| 1 | Warm | 2.3 / 7.6 | 1.6 / 2.0 | 1.8 / 0.2 |
| 1 | Independent | 11.7 / 18.8 | 10.3 / 11.8 | 2.7 / 0.9 |
| 1 | Dependency | 11.5 / 17.5 | 9.6 / 13.3 | 2.2 / 1.3 |
| 1 | Superseded | 13.7 / 21.7 | 11.4 / 16.3 | 3.1 / 1.6 |
| 5 | Cold | 34.9 / 63.1 | 24.4 / 32.6 | 9.2 / 3.1 |
| 5 | Warm | 6.1 / 13.0 | 5.3 / 8.9 | 2.3 / 1.4 |
| 5 | Independent | 37.2 / 51.5 | 35.6 / 43.5 | 5.9 / 5.3 |
| 5 | Dependency | 34.2 / 40.8 | 30.0 / 35.6 | 4.0 / 4.5 |
| 5 | Superseded | 37.2 / 42.0 | 41.7 / 45.8 | 4.3 / 2.6 |
| 10 | Cold | 72.4 / 83.1 | 39.0 / 90.2 | 5.4 / 16.8 |
| 10 | Warm | 12.0 / 24.8 | 9.0 / 16.5 | 4.6 / 2.7 |
| 10 | Independent | 68.3 / 80.2 | 66.1 / 81.8 | 6.5 / 10.1 |
| 10 | Dependency | 66.6 / 90.0 | 39.4 / 47.8 | 9.0 / 4.5 |
| 10 | Superseded | 72.7 / 88.9 | 73.4 / 86.4 | 9.1 / 5.8 |
| 20 | Cold | 133.2 / 208.3 | 47.6 / 68.1 | 24.5 / 9.0 |
| 20 | Warm | 20.0 / 68.4 | 15.8 / 24.2 | 15.7 / 3.4 |
| 20 | Independent | 121.4 / 143.8 | 123.5 / 141.2 | 10.6 / 8.1 |
| 20 | Dependency | 127.7 / 144.8 | 51.3 / 75.1 | 10.8 / 11.3 |
| 20 | Superseded | 142.5 / 229.3 | 153.4 / 180.2 | 29.1 / 11.7 |
| 50 | Cold | 316.7 / 331.1 | 89.2 / 111.9 | 10.4 / 12.9 |
| 50 | Warm | 33.8 / 49.0 | 31.8 / 43.7 | 5.1 / 6.2 |
| 50 | Independent | 303.5 / 329.6 | 322.8 / 369.9 | 14.5 / 24.2 |
| 50 | Dependency | 312.9 / 338.1 | 110.3 / 155.4 | 10.3 / 20.9 |
| 50 | Superseded | 353.5 / 438.1 | 401.2 / 469.1 | 30.4 / 33.2 |

At 50 simultaneous cold submissions the original scheduler ran 50 copies
per batch. The changed Hub ran one. Cold p95 fell 66% and dependency p95
fell 54%. Independent p95 rose 12% and superseded p95 rose 7%. Profile
admission and cancellation before enabling this across independent workloads.
The replay does not isolate the cost of individual SQL statements.

Across all cases test-process CPU fell 35%. This falls short of the 60%
pilot target and excludes database CPU. These figures use the final pair
after cancellation changes. Earlier trials varied with background activity.
Other local compilation overlapped part of the last run. Rerun on an idle
host before using small differences for capacity planning.

### Cold repeated work at 50 clients

Per-lease samples cover 500 control executions and 10 changed executions.
Reserved times cover ten whole batches in each build. Values are median / p95.

| Metric | 80767e6 | Shared actions |
| --- | ---: | ---: |
| Queue (ms) | 139.87 / 251.56 | 30.26 / 37.93 |
| Staging (µs) | 3 / 11 | 4 / 7 |
| Execution (ms) | 2.78 / 3.74 | 2.00 / 2.92 |
| Upload (ms) | 28.96 / 40.49 | 7.28 / 9.90 |
| Reserved core-ms per batch | 1,618.24 / 1,750.85 | 25.77 / 31.67 |
