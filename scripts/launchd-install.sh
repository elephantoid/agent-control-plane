#!/usr/bin/env bash
# Install/refresh the runner as a per-user LaunchAgent (no sudo). Usage: scripts/launchd-install.sh CLOUD_URL
set -euo pipefail
cd "$(dirname "$0")/.."
URL="${1:?CLOUD_URL required}"
LABEL=dev.agent-control-plane.runner
PLIST="$HOME/Library/LaunchAgents/$LABEL.plist"
mkdir -p "$HOME/.agentd/bin" "$HOME/.agentd/logs"
cargo build --release --locked -q
install -m 0755 target/release/agentd "$HOME/.agentd/bin/agentd"
cat > "$PLIST" <<PL
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>Label</key><string>$LABEL</string>
  <key>ProgramArguments</key><array>
    <string>$HOME/.agentd/bin/agentd</string><string>runner</string><string>--url</string><string>$URL</string>
  </array>
  <key>EnvironmentVariables</key><dict>
    <key>HOME</key><string>$HOME</string>
    <key>PATH</key><string>$HOME/.local/bin:/opt/homebrew/bin:/usr/bin:/bin</string>
    <key>AGENTD_REPOS</key><string>$PWD</string>
    <key>RUST_LOG</key><string>info</string>
  </dict>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
  <key>ThrottleInterval</key><integer>30</integer>
  <key>ProcessType</key><string>Background</string>
  <key>StandardOutPath</key><string>$HOME/.agentd/logs/runner.log</string>
  <key>StandardErrorPath</key><string>$HOME/.agentd/logs/runner.log</string>
</dict></plist>
PL
launchctl bootout "gui/$(id -u)/$LABEL" 2>/dev/null || true
launchctl bootstrap "gui/$(id -u)" "$PLIST"
echo "installed $LABEL -> $URL (log: ~/.agentd/logs/runner.log)"
