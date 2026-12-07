#!/usr/bin/env bash
# Phase-0 source-plane benchmark harness for Orbyn Compute.
# Measures submit-side (--stats-json) and node-side (compute::sync_stats) transfer
# and materialization metrics across cold, warm, 1-file, and 50-file runs without
# mutating the source repository.

set -euo pipefail

usage() {
  cat <<'EOF'
Usage:
  scripts/bench-sync.sh [OPTIONS] <repo_path> [hub_url]
  scripts/bench-sync.sh --repo <repo_path> [--hub <hub_url>] [OPTIONS]

Options:
  --repo <PATH>          Repository directory to benchmark (copied to temp dir)
  --hub <URL>            Local Compute Hub URL (default: http://127.0.0.1:19090)
  --config-dir <DIR>     Pass --config-dir to orbyn-compute
  --bin <PATH>           Path to orbyn-compute binary
  --node-log <PATH>      Node stderr log file containing `compute::sync_stats` events
  --node-cas-dir <PATH>  Node CAS directory to clear before cold Run 1 (default: uses `cache prune`)
  --start-node           Start a temporary local `orbyn-compute node start` capturing stderr
  --mode <run|test>      Submission mode: `run` (default, `-- true`) or `test` (`--no-cache`)
  --timeout <SECS>       Max seconds to wait per job completion (default: 120)
  --out-dir <DIR>        Directory to keep `--stats-json` files (default: temp dir)
  -h, --help             Show this help
EOF
}

REPO_PATH=""
HUB_URL="http://127.0.0.1:19090"
CONFIG_DIR="${ORBYN_COMPUTE_CONFIG_DIR:-}"
BIN="${ORBYN_COMPUTE_BIN:-}"
NODE_LOG="${ORBYN_COMPUTE_NODE_LOG:-}"
NODE_CAS_DIR=""
START_NODE=0
MODE="run"
TIMEOUT_SECS=120
OUT_DIR=""

POSITIONAL=()
while [[ $# -gt 0 ]]; do
  case "$1" in
    --repo)
      REPO_PATH="${2:?missing value for --repo}"
      shift 2
      ;;
    --hub)
      HUB_URL="${2:?missing value for --hub}"
      shift 2
      ;;
    --config-dir)
      CONFIG_DIR="${2:?missing value for --config-dir}"
      shift 2
      ;;
    --bin)
      BIN="${2:?missing value for --bin}"
      shift 2
      ;;
    --node-log)
      NODE_LOG="${2:?missing value for --node-log}"
      shift 2
      ;;
    --node-cas-dir)
      NODE_CAS_DIR="${2:?missing value for --node-cas-dir}"
      shift 2
      ;;
    --start-node)
      START_NODE=1
      shift
      ;;
    --mode)
      MODE="${2:?missing value for --mode}"
      shift 2
      ;;
    --timeout)
      TIMEOUT_SECS="${2:?missing value for --timeout}"
      shift 2
      ;;
    --out-dir)
      OUT_DIR="${2:?missing value for --out-dir}"
      shift 2
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    --)
      shift
      break
      ;;
    -*)
      echo "error: unknown option: $1" >&2
      usage >&2
      exit 2
      ;;
    *)
      POSITIONAL+=("$1")
      shift
      ;;
  esac
done

if [[ -z "$REPO_PATH" && ${#POSITIONAL[@]} -ge 1 ]]; then
  REPO_PATH="${POSITIONAL[0]}"
fi
if [[ ${#POSITIONAL[@]} -ge 2 ]]; then
  HUB_URL="${POSITIONAL[1]}"
fi

if [[ -z "$REPO_PATH" ]]; then
  echo "error: <repo_path> is required" >&2
  usage >&2
  exit 2
fi
if [[ ! -d "$REPO_PATH" ]]; then
  echo "error: repo path '$REPO_PATH' is not a directory" >&2
  exit 2
fi
if [[ "$MODE" != "run" && "$MODE" != "test" ]]; then
  echo "error: --mode must be 'run' or 'test'" >&2
  exit 2
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
COMPUTE_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

if [[ -z "$BIN" ]]; then
  if [[ -x "$COMPUTE_ROOT/target/release/orbyn-compute" ]]; then
    BIN="$COMPUTE_ROOT/target/release/orbyn-compute"
  elif [[ -x "$COMPUTE_ROOT/target/debug/orbyn-compute" ]]; then
    BIN="$COMPUTE_ROOT/target/debug/orbyn-compute"
  elif command -v orbyn-compute >/dev/null 2>&1; then
    BIN="$(command -v orbyn-compute)"
  else
    echo "error: orbyn-compute binary not found; build with 'cargo build -p compute-cli' or pass --bin" >&2
    exit 1
  fi
fi

if ! command -v python3 >/dev/null 2>&1; then
  echo "error: python3 is required" >&2
  exit 1
fi

HUB_BASE="${HUB_URL%/}"
if command -v curl >/dev/null 2>&1; then
  if ! curl -fsS "${HUB_BASE}/health" >/dev/null; then
    echo "error: Compute Hub health check failed at ${HUB_BASE}/health" >&2
    exit 1
  fi
fi

TMP_ROOT="$(mktemp -d "${TMPDIR:-/tmp}/orbyn-bench-sync.XXXXXX")"
NODE_PID=""
cleanup() {
  if [[ -n "$NODE_PID" ]]; then
    kill "$NODE_PID" >/dev/null 2>&1 || true
    wait "$NODE_PID" >/dev/null 2>&1 || true
  fi
  rm -rf "$TMP_ROOT"
}
trap cleanup EXIT

if [[ -z "$OUT_DIR" ]]; then
  OUT_DIR="$TMP_ROOT/stats"
fi
mkdir -p "$OUT_DIR"

CONFIG_ARGS=()
if [[ -n "$CONFIG_DIR" ]]; then
  CONFIG_ARGS=(--config-dir "$CONFIG_DIR")
fi

# Auto-detect node stderr log if not provided.
if [[ -z "$NODE_LOG" ]]; then
  if [[ "$START_NODE" -eq 1 ]]; then
    NODE_LOG="$TMP_ROOT/node.stderr.log"
    "$BIN" "${CONFIG_ARGS[@]}" node start >"$TMP_ROOT/node.stdout.log" 2>"$NODE_LOG" &
    NODE_PID=$!
    sleep 2
  else
    for candidate in \
      "$HOME/Library/Application Support/orbyn-compute/node.stderr.log" \
      "$HOME/.local/share/orbyn-compute/node.stderr.log"
    do
      if [[ -f "$candidate" ]]; then
        NODE_LOG="$candidate"
        break
      fi
    done
  fi
fi

if [[ -z "$NODE_LOG" ]]; then
  echo "warning: --node-log not set and no default node.stderr.log found; node materialize columns will show n/a" >&2
else
  echo "using node log: $NODE_LOG" >&2
fi

WORK_REPO="$TMP_ROOT/repo"
mkdir -p "$WORK_REPO"

# Copy workspace cleanly without touching the source repository and excluding skipped dirs.
python3 - "$REPO_PATH" "$WORK_REPO" <<'PY'
import os
import shutil
import sys

src_root = os.path.abspath(sys.argv[1])
dst_root = os.path.abspath(sys.argv[2])
skip = {".git", "target", "node_modules", ".venv", "__pycache__", ".orbyn", ".orbyn-deps"}

for cur, dirs, files in os.walk(src_root, followlinks=False):
    dirs[:] = [d for d in dirs if d not in skip and not os.path.islink(os.path.join(cur, d))]
    rel = os.path.relpath(cur, src_root)
    target_dir = dst_root if rel == "." else os.path.join(dst_root, rel)
    os.makedirs(target_dir, exist_ok=True)
    for name in files:
        src_file = os.path.join(cur, name)
        if os.path.islink(src_file) or not os.path.isfile(src_file):
            continue
        shutil.copy2(src_file, os.path.join(target_dir, name))
PY

wait_for_job() {
  local job_id="$1"
  local deadline=$(( $(date +%s) + TIMEOUT_SECS ))
  while true; do
    local state
    state="$("$BIN" "${CONFIG_ARGS[@]}" --json status "$job_id" | python3 -c 'import json,sys; print(json.load(sys.stdin).get("state",""))')"
    case "$state" in
      completed|failed|cancelled|timed_out)
        echo "$state"
        return 0
        ;;
    esac
    if [[ $(date +%s) -ge $deadline ]]; then
      echo "timed_out_waiting($state)"
      return 1
    fi
    sleep 0.5
  done
}

clear_node_cas() {
  if [[ -n "$NODE_CAS_DIR" ]]; then
    if [[ -d "$NODE_CAS_DIR" ]]; then
      find "$NODE_CAS_DIR" -maxdepth 1 -type f -delete
    fi
  else
    "$BIN" "${CONFIG_ARGS[@]}" cache prune --target-free 100TiB >/dev/null
  fi
}

run_once() {
  local label="$1"
  local stats_file="$OUT_DIR/${label}.json"
  local log_offset=0
  if [[ -n "$NODE_LOG" && -f "$NODE_LOG" ]]; then
    log_offset=$(wc -c < "$NODE_LOG" | tr -d ' ')
  fi

  echo "[$label] submitting ($MODE)..." >&2
  if [[ "$MODE" == "run" ]]; then
    "$BIN" "${CONFIG_ARGS[@]}" --json run --sync "$WORK_REPO" --stats-json "$stats_file" -- true >/dev/null
  else
    "$BIN" "${CONFIG_ARGS[@]}" --json test "$WORK_REPO" --no-cache --stats-json "$stats_file" >/dev/null
  fi

  local job_id
  job_id="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1])).get("job_id",""))' "$stats_file")"
  if [[ -z "$job_id" ]]; then
    echo "error: missing job_id in $stats_file" >&2
    exit 1
  fi

  local final_state
  final_state="$(wait_for_job "$job_id")"
  echo "[$label] job=$job_id state=$final_state" >&2

  if [[ -n "$NODE_LOG" && -f "$NODE_LOG" ]]; then
    # Allow brief flush of node tracing stderr after job completion.
    sleep 0.25
    tail -c +"$((log_offset + 1))" "$NODE_LOG" > "$OUT_DIR/${label}.node.log" || true
  else
    : > "$OUT_DIR/${label}.node.log"
  fi
}

touch_files() {
  local count="$1"
  local tag="$2"
  python3 - "$WORK_REPO" "$count" "$tag" <<'PY'
import os
import sys

root = sys.argv[1]
target_count = int(sys.argv[2])
tag = sys.argv[3]

by_dir = {}
for cur, dirs, files in os.walk(root):
    dirs.sort()
    rel_dir = os.path.relpath(cur, root)
    entries = []
    for name in sorted(files):
        p = os.path.join(cur, name)
        if os.path.isfile(p) and not os.path.islink(p):
            entries.append(p)
    if entries:
        by_dir[rel_dir] = entries

# Round-robin across directories so touched files span the tree.
selected = []
dir_keys = sorted(by_dir.keys())
idx = 0
while len(selected) < target_count and dir_keys:
    progressed = False
    for k in dir_keys:
        if idx < len(by_dir[k]):
            selected.append(by_dir[k][idx])
            progressed = True
            if len(selected) >= target_count:
                break
    if not progressed:
        break
    idx += 1

# Top up with synthetic files across subdirectories if repo had fewer than target_count files.
extra_idx = 0
while len(selected) < target_count:
    subdir = os.path.join(root, f".orbyn-bench-d{extra_idx % 10}")
    os.makedirs(subdir, exist_ok=True)
    p = os.path.join(subdir, f"touch_{extra_idx}.txt")
    selected.append(p)
    extra_idx += 1

for i, path in enumerate(selected):
    with open(path, "ab") as fh:
        fh.write(f"\n# orbyn-bench {tag} {i}\n".encode("utf-8"))
PY
}

# Run 1: cold (empty node CAS)
clear_node_cas
run_once "run1_cold"

# Run 2: warm, no changes
run_once "run2_warm_unchanged"

# Run 3: warm after touching 1 file
touch_files 1 "run3_$(date +%s)"
run_once "run3_warm_1_file"

# Run 4: warm after touching 50 files across directories
touch_files 50 "run4_$(date +%s)"
run_once "run4_warm_50_files"

python3 - "$OUT_DIR" <<'PY'
import json
import os
import re
import sys

out_dir = sys.argv[1]
runs = [
    ("run1_cold", "1. Cold (empty node CAS)"),
    ("run2_warm_unchanged", "2. Warm (no changes)"),
    ("run3_warm_1_file", "3. Warm (1 file touched)"),
    ("run4_warm_50_files", "4. Warm (50 files touched)"),
]

kv_re = re.compile(r"([a-z_]+)=([^\s]+)")

def parse_node_events(log_path, job_id):
    events = []
    if not os.path.exists(log_path):
        return events
    with open(log_path, "r", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            if "compute::sync_stats" not in line and "sync_stats" not in line:
                continue
            fields = dict(kv_re.findall(line))
            if fields.get("job_id") != job_id:
                continue
            events.append(fields)
    return events

def fmt_bytes(n):
    if n < 1024:
        return f"{n} B"
    if n < 1024 * 1024:
        return f"{n / 1024:.1f} KiB"
    return f"{n / (1024 * 1024):.2f} MiB"

print("| Run | Files | Scanned | Manifest | Chunks (miss/tot) | Uploaded | Scan/Hash/Seal/Up (ms) | Submit Total (ms) | Node Shards | Node Chunks (loc/lan/hub) | Node Fetched (LAN/Hub) | Fetch/Dec/Write/Mat (ms) |")
print("|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|")

for key, label in runs:
    with open(os.path.join(out_dir, f"{key}.json"), "r", encoding="utf-8") as fh:
        doc = json.load(fh)
    job_id = doc.get("job_id", "")
    sub = doc.get("submit") or {}
    events = parse_node_events(os.path.join(out_dir, f"{key}.node.log"), job_id)

    files_scanned = sub.get("files_scanned", 0)
    bytes_scanned = fmt_bytes(sub.get("bytes_scanned", 0))
    manifest_bytes = fmt_bytes(sub.get("manifest_bytes", 0))
    chunks_pair = f"{sub.get('chunks_missing', 0)}/{sub.get('chunks_total', 0)}"
    bytes_uploaded = fmt_bytes(sub.get("bytes_uploaded", 0))
    sub_times = f"{sub.get('scan_ms', 0)}/{sub.get('hash_ms', 0)}/{sub.get('seal_ms', 0)}/{sub.get('upload_ms', 0)}"
    sub_total = sub.get("total_ms", 0)

    if events:
        shards = str(len(events))
        loc = sum(int(e.get("chunks_local_hit", 0)) for e in events)
        lan = sum(int(e.get("chunks_lan_hit", 0)) for e in events)
        hub = sum(int(e.get("chunks_hub_fetched", 0)) for e in events)
        b_lan = sum(int(e.get("bytes_fetched_lan", 0)) for e in events)
        b_hub = sum(int(e.get("bytes_fetched_hub", 0)) for e in events)
        f_ms = sum(int(e.get("fetch_ms", 0)) for e in events)
        d_ms = sum(int(e.get("verify_decrypt_ms", 0)) for e in events)
        w_ms = sum(int(e.get("write_ms", 0)) for e in events)
        m_ms = sum(int(e.get("materialize_ms", 0)) for e in events)
        node_chunks = f"{loc}/{lan}/{hub}"
        node_fetched = f"{fmt_bytes(b_lan)} / {fmt_bytes(b_hub)}"
        node_times = f"{f_ms}/{d_ms}/{w_ms}/{m_ms}"
    else:
        shards = "n/a"
        node_chunks = "n/a"
        node_fetched = "n/a"
        node_times = "n/a"

    print(
        f"| {label} | {files_scanned} | {bytes_scanned} | {manifest_bytes} | {chunks_pair} | {bytes_uploaded} | {sub_times} | {sub_total} | {shards} | {node_chunks} | {node_fetched} | {node_times} |"
    )
PY
