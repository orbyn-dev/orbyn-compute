"""Exercise real libtest shards behind simulated duplicate requests, offline."""

import json
import math
import multiprocessing
import os
import re
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
WAVES = 20


def run(*args):
    return subprocess.check_output(args, cwd=ROOT, text=True, timeout=180)


def usage():
    if sys.platform not in {"darwin", "linux"}:
        return None, None
    import resource

    data = resource.getrusage(resource.RUSAGE_CHILDREN)
    scale = 1024 ** 2 if sys.platform == "darwin" else 1024
    return data.ru_utime + data.ru_stime, data.ru_maxrss / scale


def measure(binary):
    listing = run(binary, "--list", "--format=terse")
    tests = sorted(re.findall(r"^(.+): test$", listing, re.M))
    if len(set(tests)) != len(tests) or len(tests) < 8:
        raise RuntimeError("expected at least eight unique tests")

    def execute(group):
        output = run(binary, "--test-threads=1", "--exact", "--color=never", *group)
        passed = sorted(re.findall(r"^test (.+) \.\.\. ok$", output, re.M))
        if passed != group:
            raise RuntimeError("unexpected pass set, discard results")
        return passed

    expected = execute(tests)
    print(json.dumps({"tests": len(tests), "waves": WAVES}))
    with ThreadPoolExecutor(max_workers=2) as pool:
        for burst in (1, 5, 10, 20, 50):
            for shards in (1, 2, 4, 8):
                groups = [tests[i::shards] for i in range(shards)]
                for mode in ("cold", "warm"):
                    times = []
                    before, _ = usage()
                    for _ in range(WAVES):
                        start = time.perf_counter()
                        cache = {} if mode == "cold" else {"same-snapshot": expected}
                        # One leader for identical requests. Always audit warm hits.
                        result = sorted(t for part in pool.map(execute, groups) for t in part)
                        cache.setdefault("same-snapshot", result)
                        for _ in range(burst):
                            if cache["same-snapshot"] != result or result != expected:
                                raise RuntimeError("mismatch, discard results")
                        times.append(time.perf_counter() - start)
                    after, rss = usage()
                    times.sort()
                    print(json.dumps(dict(
                        requests=burst, shards=shards, mode=mode,
                        p50_ms=times[math.ceil(.50 * WAVES)-1] * 1000,
                        p95_ms=times[math.ceil(.95 * WAVES)-1] * 1000,
                        child_cpu_ms=None if after is None else (after-before)*1000/WAVES,
                        max_child_mib_so_far=rss, waves_per_hour=3600*WAVES/sum(times),
                    )), flush=True)


if __name__ == "__main__":
    os.environ.update(CARGO_PROFILE_TEST_DEBUG="0", CARGO_PROFILE_DEV_DEBUG="0")
    start = time.perf_counter()
    lines = run("cargo", "test", "--locked", "--offline", "-j2", "-p", "compute-core",
                "--lib", "--no-run", "--message-format=json")
    binary, = [a["executable"] for a in map(json.loads, lines.splitlines()) if a.get("executable")]
    print(json.dumps({"build_seconds": time.perf_counter()-start}), flush=True)
    # Keep Cargo and rustc out of the test child high-water mark.
    child = multiprocessing.get_context("spawn").Process(target=measure, args=(binary,))
    child.start()
    child.join()
    if child.exitcode:
        raise SystemExit("benchmark failed, discard partial output")
