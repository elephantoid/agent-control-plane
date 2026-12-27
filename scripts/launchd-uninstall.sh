#!/usr/bin/env bash
set -euo pipefail
LABEL=dev.agent-control-plane.runner
launchctl bootout "gui/$(id -u)/$LABEL" 2>/dev/null && echo "stopped" || echo "not loaded"
rm -f "$HOME/Library/LaunchAgents/$LABEL.plist"
