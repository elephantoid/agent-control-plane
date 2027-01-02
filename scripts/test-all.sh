#!/usr/bin/env bash
# cargo tests + dashboard logic + contract test (local agentd and DO) + runner e2e. Needs wrangler dev on :8787 for the DO part.
set -euo pipefail
cd "$(dirname "$0")/.."
cargo test --locked
node scripts/ui-logic-test.mjs
node scripts/blind-review-test.mjs
node scripts/redact-test.mjs
node --experimental-strip-types --no-warnings scripts/sha256-test.mjs
./target/debug/agentd serve --port 8788 > logs/agentd-local.log 2>&1 & P=$!; trap 'kill $P' EXIT; sleep 1
node scripts/contract-test.mjs http://127.0.0.1:8788
node scripts/contract-test.mjs "${1:-http://127.0.0.1:8787}"
node scripts/e2e-runner.mjs "${1:-http://127.0.0.1:8787}"
