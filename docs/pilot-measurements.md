# Local Rust verification pilot

**Keep the full hosted checks.** On this short workload, launching more test processes can cost more than the test work. Nothing here establishes a production latency or CPU improvement.

## Repeat on a trusted checkout

Use Python 3.11 or newer and a populated Cargo cache. Run from the repository root.

```sh
python3 scripts/bench-verification.py
cargo test --offline --locked -j2 -p compute-node --test cargo_impact scheduler_caller_shadow_matches_full_workspace_on_separate_and_composed_edits -- --exact
```

On Windows use `py -3` for Python. The script emits JSON lines. CPU and RSS fields are null outside macOS and Linux. A nonzero exit invalidates the whole run. Do not use these results for merge decisions.

## What was measured

On 15 December 2026, macOS arm64, Compute `85fa6ba`, the cached Cargo build check took 129 ms. The timed portion starts after building and listing tests. Each wave partitions 65 real Compute Core tests round-robin, runs at most two single-threaded libtest processes concurrently, then checks every returned name against the unsharded pass set. Any missing, duplicate, ignored or failed test stops the run.

Request counts simulate identical readers of one local result. Cold starts with an empty in-memory result cache. Warm starts with the reference answer and performs an independent full recheck before returning it. Both run the same real tests once per wave. Neither flushes OS or compiler caches. No Hub, network, worker sandbox or real agent traffic is involved. See [Hub replay](replay.md) for the separate database experiment.

Each row covers 20 cold and 20 warm waves. Feedback times are nearest-rank p50/p95 in ms, including process launch and comparison. CPU is mean child user plus system ms per wave. Throughput is extrapolated waves per local hour. The peak single child across the run reached 4.41 MiB RSS. This excludes Python and does not measure simultaneous fleet memory.

| Requests | Shards | Cold ms | Warm ms | Cold / warm CPU ms | Cold / warm waves per hour |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | 1 | 6.04/6.42 | 6.39/8.02 | 4.94 / 5.52 | 600,403 / 528,358 |
| 1 | 2 | 5.96/6.96 | 5.06/5.92 | 7.72 / 6.79 | 591,126 / 703,198 |
| 1 | 4 | 7.46/8.15 | 7.85/9.46 | 9.18 / 9.68 | 478,720 / 439,382 |
| 1 | 8 | 14.85/18.38 | 16.92/19.05 | 18.06 / 20.33 | 237,792 / 209,631 |
| 5 | 1 | 7.03/7.49 | 5.74/7.19 | 5.63 / 4.93 | 515,404 / 584,602 |
| 5 | 2 | 5.68/7.22 | 5.62/6.12 | 7.59 / 7.30 | 609,954 / 634,521 |
| 5 | 4 | 9.32/12.48 | 9.32/10.10 | 11.72 / 11.40 | 372,889 / 377,623 |
| 5 | 8 | 12.56/16.70 | 14.14/17.79 | 16.13 / 17.01 | 263,979 / 244,887 |
| 10 | 1 | 5.19/5.45 | 5.62/7.62 | 4.21 / 4.86 | 691,860 / 604,249 |
| 10 | 2 | 4.44/4.86 | 4.22/5.02 | 6.01 / 5.68 | 794,947 / 831,162 |
| 10 | 4 | 6.56/7.39 | 6.53/7.02 | 7.97 / 7.70 | 536,818 / 546,875 |
| 10 | 8 | 10.50/12.15 | 11.85/12.46 | 12.86 / 14.25 | 333,184 / 303,367 |
| 20 | 1 | 4.86/4.96 | 4.90/5.10 | 4.07 / 4.10 | 738,731 / 732,179 |
| 20 | 2 | 4.27/4.53 | 4.24/4.44 | 5.30 / 5.21 | 841,167 / 856,830 |
| 20 | 4 | 7.52/8.19 | 6.92/7.65 | 9.00 / 8.30 | 484,143 / 513,275 |
| 20 | 8 | 13.03/14.50 | 13.31/14.63 | 15.31 / 15.70 | 281,947 / 272,153 |
| 50 | 1 | 7.08/8.23 | 6.73/7.15 | 5.47 / 5.24 | 505,913 / 532,321 |
| 50 | 2 | 5.73/6.09 | 5.86/9.22 | 7.32 / 8.18 | 630,621 / 574,102 |
| 50 | 4 | 8.43/9.89 | 6.70/7.78 | 10.01 / 8.05 | 427,682 / 527,797 |
| 50 | 8 | 12.48/14.09 | 11.06/13.68 | 15.00 / 14.01 | 287,866 / 307,890 |

All 800 waves matched, covering 52,000 individual test executions plus the reference run. The separate Cargo integration test passed. Both isolated edits succeeded and the combined edit exposed the seeded caller failure in affected and full runs. This single fixture cannot establish general prediction accuracy.

Shared machine load, sequential mode ordering and short samples limit timing comparisons. The local harness assumes identical requests and always rechecks the full suite. It cannot establish real coalescing, safe cross-client reuse, cache-hit savings, first-failure latency or verified revisions per fleet hour. Keep the pilot advisory until representative end-to-end comparisons cover those questions.
