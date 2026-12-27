#!/usr/bin/env bash
# Start the runner in the CURRENT session (no launchd/login items).
# Usage: scripts/start.sh [CLOUD_URL]   default: http://127.0.0.1:8787 (wrangler dev)
set -euo pipefail
cd "$(dirname "$0")/.."
URL="${1:-http://127.0.0.1:8787}"
mkdir -p logs
if [ -f logs/runner.pid ] && kill -0 "$(cat logs/runner.pid)" 2>/dev/null; then echo "runner already running pid $(cat logs/runner.pid)"; exit 0; fi
BIN=./target/release/agentd; [ -x "$BIN" ] || BIN=./target/debug/agentd
AGENTD_REPOS="${AGENTD_REPOS:-$PWD}" nohup "$BIN" runner --url "$URL" >> logs/runner.log 2>&1 &
echo $! > logs/runner.pid
echo "runner pid $(cat logs/runner.pid) -> $URL (log: logs/runner.log)"
