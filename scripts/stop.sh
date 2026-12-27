#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
if [ -f logs/runner.pid ] && kill -0 "$(cat logs/runner.pid)" 2>/dev/null; then kill "$(cat logs/runner.pid)"; echo "stopped"; else echo "not running"; fi
rm -f logs/runner.pid
