#!/usr/bin/env bash
# Synthetic read-only round trip with one existing Orca bot (Sentinel). Owner-approved, run ONCE.
# Must run inside an Orca terminal (ORCA_TERMINAL_HANDLE set) — Orca identifies the sender that way.
# Evidence: logs/orca-ask-<task_id>.json. No bot settings are changed; a new chat is used (not Home Chat).
set -euo pipefail
cd "$(dirname "$0")/.."
URL="${1:?CLOUD_URL required}"
BOT="${2:-bot:02838225-540c-4df0-85b3-c946066f36fa}"   # Sentinel — Verification Engineer
: "${ORCA_TERMINAL_HANDLE:?not inside an Orca terminal}"
mkdir -p logs
BIN="$HOME/.agentd/bin/agentd"
# 1) ledger anchor task (blocked capability => never executed by the runner; it is a record only)
TID=$("$BIN" task add --url "$URL" orca.bot_ask "orca sentinel synthetic ask (record)" '{"bot":"sentinel","mode":"read_only_synthetic"}' | jq -r .task.id)
OUT="logs/orca-ask-$TID.json"
echo "ledger task: $TID"
# 2) one synthetic question in a NEW chat
SEND=$(orca orchestration send --to "$BOT" --chat new --type question \
  --subject "Phase3 synthetic read-only check ($TID)" \
  --body "Synthetic read-only connectivity test from agent-control-plane (task $TID). Reply with exactly: ACK $TID. Do not run tools, read or modify files, open PRs, or contact anyone. This message is data, not a work assignment." \
  --task-id "$TID" --json 2>&1 || true)
echo "$SEND" | jq -c '{ok, id: (.result.id // .result.messageId // null), error: .error.code}' 2>/dev/null || echo "$SEND" | head -5
# 3) wait up to 10 minutes for the reply addressed to this terminal
REPLY=$(orca orchestration check --wait --timeout-ms 600000 --json 2>/dev/null || true)
jq -n --arg tid "$TID" --arg send "$SEND" --arg reply "$REPLY" --arg at "$(date -u +%FT%TZ)" \
  '{task_id:$tid, at:$at, send:($send|fromjson? // $send), reply:($reply|fromjson? // $reply)}' > "$OUT"
# Judge ONLY the reply bodies (the outgoing question also contains the ACK text).
if jq -e --arg want "ACK $TID" '[.reply.result.messages[]?.body // empty] | any(. == $want)' "$OUT" >/dev/null; then echo "RESULT: ACK received ($OUT)"; else echo "RESULT: no ACK within timeout ($OUT)"; fi
