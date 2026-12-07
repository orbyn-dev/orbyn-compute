#!/usr/bin/env bash
# Phase-0 source-plane benchmark harness for Orbyn Compute.
# Measures submit-side (--stats-json) and node-side (compute::sync_stats) transfer
# and materialization metrics across cold, warm, 1-file, and 50-file runs without
# mutating the source repository or touching real node config/IPC/CAS when --start-node is used.

set -euo pipefail

usage() {
  cat <<'EOF'
Usage:
  scripts/bench-sync.sh [OPTIONS] <repo_path> [hub_url]
  scripts/bench-sync.sh --repo <repo_path> [--hub <hub_url>] [OPTIONS]

Options:
  --repo <PATH>          Repository directory to benchmark (copied to temp dir)
  --hub <URL>            Local Compute Hub URL (default: http://127.0.0.1:19090)
  --config-dir <DIR>     Source config directory for identity/peers (or direct config without --start-node)
  --bin <PATH>           Path to orbyn-compute binary
  --node-log <PATH>      Node stderr log file containing `compute::sync_stats` events
  --node-cas-dir <PATH>  Explicit node CAS directory to clear before cold Run 1
  --start-node           Start an isolated temp `orbyn-compute node start` (temp config, data, IPC)
  --mode <run|test>      Submission mode: `run` (default, `-- true`) or `test` (`--no-cache`)
  --timeout <SECS>       Max seconds to wait per job completion (default: 300)
  --out-dir <DIR>        Directory to keep `--stats-json` files (default: temp dir)
  -h, --help             Show this help
EOF
}

REPO_PATH=""
HUB_URL="http://127.0.0.1:19090"
HUB_EXPLICIT=0
CONFIG_DIR="${ORBYN_COMPUTE_CONFIG_DIR:-}"
BIN="${ORBYN_COMPUTE_BIN:-}"
NODE_LOG="${ORBYN_COMPUTE_NODE_LOG:-}"
NODE_CAS_DIR=""
START_NODE=0
MODE="run"
TIMEOUT_SECS=300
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
      HUB_EXPLICIT=1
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
  HUB_EXPLICIT=1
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
if [[ "$START_NODE" -eq 1 && -n "$NODE_LOG" ]]; then
  echo "error: --start-node cannot be combined with --node-log or ORBYN_COMPUTE_NODE_LOG" >&2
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

default_source_config_dir() {
  if [[ -n "$CONFIG_DIR" ]]; then
    printf '%s\n' "$CONFIG_DIR"
  elif [[ "$(uname -s)" == "Darwin" ]]; then
    printf '%s\n' "$HOME/Library/Application Support/orbyn-compute"
  else
    printf '%s\n' "${XDG_CONFIG_HOME:-$HOME/.config}/orbyn-compute"
  fi
}

validate_cas_dir_path() {
  local raw="$1"
  python3 - "$raw" <<'PY'
import os
import sys

raw = sys.argv[1]
if not raw or not raw.strip():
    sys.stderr.write("error: --node-cas-dir cannot be empty\n")
    sys.exit(2)

resolved = os.path.realpath(os.path.abspath(raw))
home_resolved = os.path.realpath(os.path.abspath(os.environ.get("HOME", ""))) if os.environ.get("HOME") else ""
if resolved == "/" or (home_resolved and resolved == home_resolved):
    sys.stderr.write(f"error: refusing unsafe --node-cas-dir '{raw}' (resolved to '{resolved}')\n")
    sys.exit(2)
PY
}

CONFIG_ARGS=()
if [[ "$START_NODE" -eq 1 ]]; then
  SOURCE_CONFIG_DIR="$(default_source_config_dir)"
  if [[ ! -f "$SOURCE_CONFIG_DIR/identity.json" ]]; then
    echo "error: missing identity.json in '$SOURCE_CONFIG_DIR'; sign in first or pass --config-dir" >&2
    exit 1
  fi

  NODE_CFG_DIR="$TMP_ROOT/node-config"
  NODE_DATA_DIR="$TMP_ROOT/node-data"
  NODE_IPC="$TMP_ROOT/node.ipc"
  NODE_CAS_DIR="$NODE_DATA_DIR/cas"
  mkdir -p "$NODE_CFG_DIR" "$NODE_DATA_DIR"
  chmod 700 "$NODE_CFG_DIR" "$NODE_DATA_DIR"

  cp "$SOURCE_CONFIG_DIR/identity.json" "$NODE_CFG_DIR/identity.json"
  if [[ "$HUB_EXPLICIT" -eq 1 ]]; then
    python3 - "$NODE_CFG_DIR/identity.json" "$HUB_URL" <<'PY'
import json
import sys

path, hub_url = sys.argv[1], sys.argv[2]
with open(path, "r", encoding="utf-8") as fh:
    doc = json.load(fh)
doc["hub_url"] = hub_url
with open(path, "w", encoding="utf-8") as fh:
    json.dump(doc, fh, indent=2)
PY
  fi
  chmod 600 "$NODE_CFG_DIR/identity.json"
  if [[ -f "$SOURCE_CONFIG_DIR/known-peers.json" ]]; then
    cp "$SOURCE_CONFIG_DIR/known-peers.json" "$NODE_CFG_DIR/known-peers.json"
    chmod 600 "$NODE_CFG_DIR/known-peers.json"
  fi

  CONFIG_ARGS=(--config-dir "$NODE_CFG_DIR" --ipc-endpoint "$NODE_IPC")
  "$BIN" ${CONFIG_ARGS[@]+"${CONFIG_ARGS[@]}"} node init \
    --role both \
    --mode dedicated \
    --min-free-disk 1GiB \
    --sandbox container \
    --data-dir "$NODE_DATA_DIR" >/dev/null

  NODE_LOG="$TMP_ROOT/node.stderr.log"
  NO_COLOR=1 "$BIN" ${CONFIG_ARGS[@]+"${CONFIG_ARGS[@]}"} node start \
    >"$TMP_ROOT/node.stdout.log" 2>"$NODE_LOG" &
  NODE_PID=$!

  ipc_ready=0
  for _ in $(seq 1 40); do
    if ! kill -0 "$NODE_PID" >/dev/null 2>&1; then
      echo "error: temporary node exited prematurely; log:" >&2
      cat "$NODE_LOG" >&2 || true
      exit 1
    fi
    if [[ -S "$NODE_IPC" ]]; then
      ipc_ready=1
      break
    fi
    sleep 0.25
  done
  if [[ "$ipc_ready" -ne 1 ]]; then
    echo "error: temporary node IPC socket '$NODE_IPC' did not appear in time" >&2
    cat "$NODE_LOG" >&2 || true
    exit 1
  fi
  sleep 1
else
  if [[ -n "$CONFIG_DIR" ]]; then
    CONFIG_ARGS=(--config-dir "$CONFIG_DIR")
  fi
  if [[ -n "$NODE_CAS_DIR" ]]; then
    validate_cas_dir_path "$NODE_CAS_DIR"
  fi
  if [[ -z "$NODE_LOG" ]]; then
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
    state="$("$BIN" ${CONFIG_ARGS[@]+"${CONFIG_ARGS[@]}"} --json status "$job_id" | python3 -c 'import json,sys; print(json.load(sys.stdin).get("state",""))')"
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
    validate_cas_dir_path "$NODE_CAS_DIR"
    if [[ -d "$NODE_CAS_DIR" ]]; then
      python3 - "$NODE_CAS_DIR" <<'PY'
import os
import re
import sys

cas_dir = sys.argv[1]
hex_re = re.compile(r"^[0-9a-f]{64}$")
with os.scandir(cas_dir) as it:
    for entry in it:
        if hex_re.fullmatch(entry.name) and entry.is_file(follow_symlinks=False):
            os.unlink(entry.path)
PY
    fi
    if [[ "$START_NODE" -eq 1 ]]; then
      "$BIN" ${CONFIG_ARGS[@]+"${CONFIG_ARGS[@]}"} cache prune --target-free 100TiB >/dev/null
    fi
  else
    echo "warning: --node-cas-dir not provided and --start-node not set; skipping CAS clear before Run 1" >&2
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
    "$BIN" ${CONFIG_ARGS[@]+"${CONFIG_ARGS[@]}"} --json run --sync "$WORK_REPO" --stats-json "$stats_file" -- true >/dev/null
    local job_id
    job_id="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1])).get("job_id",""))' "$stats_file")"
    if [[ -z "$job_id" ]]; then
      echo "error: missing job_id in $stats_file" >&2
      exit 1
    fi
    local final_state
    final_state="$(wait_for_job "$job_id")"
    echo "[$label] job=$job_id state=$final_state" >&2
  else
    local test_rc=0
    "$BIN" ${CONFIG_ARGS[@]+"${CONFIG_ARGS[@]}"} --json test "$WORK_REPO" --no-cache --stats-json "$stats_file" >/dev/null || test_rc=$?
    if [[ ! -s "$stats_file" ]]; then
      echo "error: test submission failed (exit=$test_rc) before writing $stats_file" >&2
      exit "${test_rc:-1}"
    fi
    local job_id
    job_id="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1])).get("job_id",""))' "$stats_file")"
    if [[ -z "$job_id" ]]; then
      echo "error: missing job_id in $stats_file" >&2
      exit 1
    fi
    echo "[$label] job=$job_id test_rc=$test_rc" >&2
  fi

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

ansi_re = re.compile(r"\x1b\[[0-9;]*m")
kv_re = re.compile(r"([a-z_]+)=([^\s]+)")

def parse_node_events(log_path, job_id):
    events = []
    if not os.path.exists(log_path):
        return events
    with open(log_path, "r", encoding="utf-8", errors="replace") as fh:
        for raw_line in fh:
            line = ansi_re.sub("", raw_line)
            if "compute::sync_stats" not in line and "sync_stats" not in line:
                continue
            fields = {k: v.strip('"') for k, v in kv_re.findall(line)}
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

print("| Run | Files | Scanned | Manifest | Req Size | Trees (up/tot) | Chunks (miss/tot) | Uploaded | Scan/Hash/Seal/Up (ms) | Submit Total (ms) | Node Shards | Node Trees (loc/lan/hub) | Node Chunks (loc/lan/hub) | Node Fetched (LAN/Hub) | Fetch/Dec/Write/Mat (ms) |")
print("|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|")

for key, label in runs:
    with open(os.path.join(out_dir, f"{key}.json"), "r", encoding="utf-8") as fh:
        doc = json.load(fh)
    job_id = doc.get("job_id", "")
    sub = doc.get("submit") or {}
    events = parse_node_events(os.path.join(out_dir, f"{key}.node.log"), job_id)

    files_scanned = sub.get("files_scanned", 0)
    bytes_scanned = fmt_bytes(sub.get("bytes_scanned", 0))
    manifest_bytes = fmt_bytes(sub.get("manifest_bytes", 0))
    request_bytes = fmt_bytes(sub.get("request_bytes", 0))
    trees_pair = f"{sub.get('trees_uploaded', 0)}/{sub.get('trees_total', 0)}"
    chunks_pair = f"{sub.get('chunks_missing', 0)}/{sub.get('chunks_total', 0)}"
    bytes_uploaded = fmt_bytes(sub.get("bytes_uploaded", 0))
    sub_times = f"{sub.get('scan_ms', 0)}/{sub.get('hash_ms', 0)}/{sub.get('seal_ms', 0)}/{sub.get('upload_ms', 0)}"
    sub_total = sub.get("total_ms", 0)

    if events:
        shards = str(len(events))
        t_loc = sum(int(e.get("trees_local_hit", 0)) for e in events)
        t_lan = sum(int(e.get("trees_lan_hit", 0)) for e in events)
        t_hub = sum(int(e.get("trees_hub_fetched", 0)) for e in events)
        loc = sum(int(e.get("chunks_local_hit", 0)) for e in events)
        lan = sum(int(e.get("chunks_lan_hit", 0)) for e in events)
        hub = sum(int(e.get("chunks_hub_fetched", 0)) for e in events)
        b_lan = sum(int(e.get("bytes_fetched_lan", 0)) for e in events)
        b_hub = sum(int(e.get("bytes_fetched_hub", 0)) for e in events)
        f_ms = sum(int(e.get("fetch_ms", 0)) for e in events)
        d_ms = sum(int(e.get("verify_decrypt_ms", 0)) for e in events)
        w_ms = sum(int(e.get("write_ms", 0)) for e in events)
        m_ms = sum(int(e.get("materialize_ms", 0)) for e in events)
        node_trees = f"{t_loc}/{t_lan}/{t_hub}"
        node_chunks = f"{loc}/{lan}/{hub}"
        node_fetched = f"{fmt_bytes(b_lan)} / {fmt_bytes(b_hub)}"
        node_times = f"{f_ms}/{d_ms}/{w_ms}/{m_ms}"
    else:
        shards = "n/a"
        node_trees = "n/a"
        node_chunks = "n/a"
        node_fetched = "n/a"
        node_times = "n/a"

    print(
        f"| {label} | {files_scanned} | {bytes_scanned} | {manifest_bytes} | {request_bytes} | {trees_pair} | {chunks_pair} | {bytes_uploaded} | {sub_times} | {sub_total} | {shards} | {node_trees} | {node_chunks} | {node_fetched} | {node_times} |"
    )
PY
