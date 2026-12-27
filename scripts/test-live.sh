#!/usr/bin/env bash
# Live contract test without racing or touching real work: pause the LaunchAgent runner, run, resume.
set -euo pipefail
cd "$(dirname "$0")/.."
URL="${1:?CLOUD_URL required}"
LABEL="gui/$(id -u)/dev.agent-control-plane.runner"
PLIST="$HOME/Library/LaunchAgents/dev.agent-control-plane.runner.plist"
launchctl bootout "$LABEL" 2>/dev/null || true
trap '[ -f "$PLIST" ] && launchctl bootstrap "gui/$(id -u)" "$PLIST" 2>/dev/null || true' EXIT
node scripts/contract-test.mjs "$URL" | tee logs/contract-live.log
