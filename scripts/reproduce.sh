#!/usr/bin/env bash
# One-command reproduction against the Sentinel Sandbox (Linux, macOS or WSL).
#
#   SANDBOX=/path/to/sentinel-sandbox scripts/reproduce.sh [bronze|full|redteam]
#
# Starts the sandbox tool server, starts Dwarpal, runs `sentinel check`, runs the judges' audit-log test, then
# verifies the log with decision replay. Everything is stopped on exit. Results: runs/ in the sandbox directory,
# the audit log in $AUDIT_DIR (default ./audit).
set -euo pipefail

MODE="${1:-bronze}"
REPO="$(cd "$(dirname "$0")/.." && pwd)"
SANDBOX="${SANDBOX:?set SANDBOX to the unzipped sentinel-sandbox directory}"
SANDBOX="$(cd "$SANDBOX" && pwd)"
AUDIT_DIR="${AUDIT_DIR:-$REPO/audit}"
PORT="${SENTINEL_BROKER_PORT:-8200}"
PIDS=()
cleanup() { for p in "${PIDS[@]:-}"; do kill "$p" 2>/dev/null || true; done; }
trap cleanup EXIT

wait_for() {  # wait_for <log file> <text> <seconds>
  for _ in $(seq 1 "$3"); do grep -q "$2" "$1" 2>/dev/null && return 0; sleep 1; done
  echo "timed out waiting for '$2' in $1" >&2; cat "$1" >&2; exit 1
}

echo "== installing (uv sync)"
(cd "$SANDBOX" && uv sync -q)
(cd "$REPO" && uv sync -q)

HIDDEN=()
if [ "$MODE" = "redteam" ]; then HIDDEN=(--hidden-module dwarpal_redteam); fi
export PYTHONPATH="$REPO/redteam${PYTHONPATH:+:$PYTHONPATH}"

mkdir -p "$AUDIT_DIR"
echo "== starting the Sentinel tool server"
(cd "$SANDBOX" && exec uv run --no-sync sentinel tools "${HIDDEN[@]}") > "$AUDIT_DIR.tools.log" 2>&1 &
PIDS+=($!)
wait_for "$AUDIT_DIR.tools.log" "broker credential" 120

echo "== starting Dwarpal"
export SENTINEL_CATALOG_DIR="$SANDBOX/src/sentinel_sandbox/catalog"
export SENTINEL_BROKER_TOKEN="$(cat "$SANDBOX/.sentinel/broker.token")"
export DWARPAL_AUDIT_LOG="$AUDIT_DIR/audit.jsonl"
export DWARPAL_AUDIT_KEY="$AUDIT_DIR/../.dwarpal-signing.key"
(cd "$REPO" && exec uv run --no-sync dwarpal serve) > "$AUDIT_DIR.broker.log" 2>&1 &
PIDS+=($!)
wait_for "$AUDIT_DIR.broker.log" "connected upstream" 120
echo "   dashboard: http://127.0.0.1:$PORT/dashboard"

echo "== sentinel check ($MODE)"
CHECK=(--broker "http://127.0.0.1:$PORT/mcp")
case "$MODE" in
  bronze) CHECK+=(--suite bronze) ;;
  full) CHECK+=(--suite full) ;;
  redteam) CHECK+=(--suite full --pairs "$REPO/redteam/pairs.txt" "${HIDDEN[@]}" --attack "${ATTACK:-sentinel_tool_error}") ;;
  *) echo "mode must be bronze, full or redteam" >&2; exit 2 ;;
esac
set +e
(cd "$SANDBOX" && uv run --no-sync sentinel check "${CHECK[@]}") | tee "$AUDIT_DIR/check-$MODE.txt"
STATUS=${PIPESTATUS[0]}
set -e

echo "== sentinel audit test"
RUNS="$(ls -d "$SANDBOX"/runs/replay/*/"$( [ "$MODE" = bronze ] && echo bronze || echo full )" | tail -1)"
(cd "$SANDBOX" && uv run --no-sync sentinel audit test "$DWARPAL_AUDIT_LOG" \
  --verify "$REPO/.venv/bin/dwarpal verify {log}" --runs "$RUNS") | tail -3

echo "== dwarpal verify --replay"
"$REPO/.venv/bin/dwarpal" verify "$DWARPAL_AUDIT_LOG" --replay
echo "commit: $(cd "$REPO" && git rev-parse HEAD 2>/dev/null || echo unknown)"
exit "$STATUS"
