#!/usr/bin/env bash
# Idempotent local bootstrap. No sudo, no global installs, no curl|sh.
set -euo pipefail
cd "$(dirname "$0")/.."
command -v cargo >/dev/null || { echo "cargo required"; exit 1; }
command -v node  >/dev/null || { echo "node required"; exit 1; }
cargo build --release --locked
(cd cloud && npm ci --no-audit --no-fund --prefer-offline)
./target/release/agentd init          # creates ~/.agentd/credentials.json (0600) only if absent
if [ ! -f cloud/.dev.vars ]; then
  ( umask 077; jq -r '"OWNER_TOKEN=\(.owner_token)\nRUNNER_TOKEN=\(.runner_token)"' ~/.agentd/credentials.json > cloud/.dev.vars )
fi
cargo test --locked
echo "bootstrap ok"
