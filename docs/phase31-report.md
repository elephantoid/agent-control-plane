# Phase 3.1 — first session report (2026-12-27)

Scope of this session: the foundation for the North Star — NL intake → policy-gated plan → capability routing → mailbox execution → dependency follow-up → results. It is **not** the full roadmap.

## 1. Agent status (registry `status`)

| agent | status | evidence |
|---|---|---|
| sentinel | **VERIFIED_SCHEDULED** | Orca automation `ACP mailbox · sentinel (10분)` (cron */10, precheck `agentd mailbox check`) |
| atlas, forge, newton, scout | UNVERIFIED (adapter installed, enabled) | mailbox tokens + Orca automations created after the Sentinel pass (owner-approved expansion); no real task run yet |
| duet | UNVERIFIED | Duet scheduled tasks are documented; a custom MCP connector inside Duet is not documented. The owner must add the connector and test it |
| muse | UNVERIFIED | the official help pages could not be read; there is no verified external trigger |
| dot | UNVERIFIED | MCP Events spec confirmed, adapter not built |
| gemini | UNVERIFIED | scheduled actions confirmed; Free/Plus plans run once a day; custom MCP not documented |

## 2. Integration and acceptance tests

**Mock** (rule-based planner and a synthetic agent token): `scripts/phase31-test.mjs` → **live 71/71** (run before the Orca bots were enabled), **local 94/94** (final version: registry-aware assertions, runner-label trust regression, input gate pass/review-reject/review-approve/secret/too-large/obfuscation incl. zero-width-only separators and bidi/tag chars/self-approval). Live runs are now refused unless the ledger is paused or the operator opts in, because enabled bots would claim the synthetic steps. It covers:
- all 5 acceptance requests: intent, decomposition, capability routing, registered action, external-effect blocking, manual parking, zero-spend constraint;
- ambiguous request → `needs_info`; injection-style text cannot add effects;
- dependency follow-up with result hand-over; failure propagation; duplicate events;
- auth boundaries (agent/runner/owner); pause/resume; cancelling a request also stops running work, and late events get 409;
- MCP initialize/list/claim/submit; policy unit checks (NFKC, unknown risk, unregistered action, cycle).

**Real** (no mocks):
- **Local LLM planner:** `qwen3:14b` via `agentd runner` → valid plan in 16 s, routed by capability (learning → duet, parked manual).
- **Orca Sentinel scheduled pull:** see §1. Task `tsk_7ab8ef53…` was created through the owner API at 12:17:20Z; no human acted after that. The cron run started 12:20:00Z, the precheck exited 0, the bot claimed the task as `agent:sentinel` and posted `started`, and the task `succeeded` at 12:20:59Z with `ACK <task id>`, the UTC time and the current branch. **Caveat:** the task was created via the API, not by tapping the dashboard; both go to the same endpoint.

- **Idle cost check (12:30Z tick):** all 5 Orca automations recorded `skipped_precheck`, so no model ran with an empty mailbox. Their prechecks still reached the ledger: `agent:<id>` last_seen was refreshed within 20 s. This proves the scheduling path and liveness for Atlas/Forge/Newton/Scout, but not task execution.

The 5 acceptance requests were run on synthetic data only. Only Sentinel can execute automatically today, so the end-to-end real execution of the multi-agent packs is **not verified**.

## 3. Regression

| suite | before | now |
|---|---|---|
| Rust (`cargo test`) | 14 | 20 (15 ledger + 5 unit) |
| contract, local agentd | 40 + 1 skip | 40 + 1 skip |
| contract, local DO / live | 53 / 53 | 53 / 53 |
| runner E2E (local DO) | 17 | 17 |

The old report said "Rust 17/17". That was a reporting error; the real baseline was 14.

## 4. Security threat model (delta)

| threat | control |
|---|---|
| Prompt injection via request or email text alters the plan | Planner output is a proposal. `validate()` allows only `agent.work` and known capability tags. Unknown risk ⇒ effect; side-effect wording ⇒ effect; effect ⇒ never queued |
| Agent impersonation or cross-agent tampering | Per-agent hashed tokens; claim and report only own tasks (`not_your_task` 403); revocable |
| Duplicate execution / replay | Lease + attempt + fencing (unchanged); `event_id` dedupe; `claim_task` is the only way in. Routine fire has no idempotency key, so the lease is the fence |
| Runaway agent quota or lockout of the owner | Agent bucket 2,000/day; owner kill switch, cancel and token endpoints are exempt from caps |
| Stuck pipelines | Failed steps block their dependents; LLM planning times out after 150 s and falls back to rules |
| Chained injection: step N's output becomes step N+1's input for a write-capable bot (Forge) | **Mitigated without a human (owner decision):** a rule gate, then a Sentinel review when the rule flags it; secrets are rejected outright. Residual risk: an injection the rules miss, or one that persuades Sentinel to approve |
| Bot ignores its brief | Not technically preventable by the ledger. Mitigations: approval-class work is never dispatched; the bot runs under Orca/Claude Code native permissions; the brief marks task text as data |
| Planner SSRF | `plan.request` calls only the fixed `127.0.0.1:11434` |
| Secrets | Tokens live only in `~/.agentd` (0600) and Worker secrets; DO stores hashes; nothing printed (gitleaks clean) |

Worktrees are not treated as a sandbox.

## 5. Cost verification
- **Zero new spend.** Cloudflare Workers Free; no new bindings (no Workflows, Queues, AI or Gateway).
- Local Ollama; Orca bots use the existing Claude subscription. The precheck skips model runs when the mailbox is empty.
- **One unapproved download:** in a worktree, `npx wrangler` fetched wrangler 4.177.0 into the npm cache, because the symlinked `node_modules` was not resolved. It was not used for deploys; every deploy used the pinned 4.131.2.

## 6. Remaining issues
1. Atlas/Forge/Newton/Scout automations exist but are unproven: each needs one real task run before it can be marked VERIFIED_SCHEDULED. Forge drafts code in a worktree under its prompt rules; the ledger cannot enforce what a bot does.
2. Duet/Muse/Gemini: the owner must add the custom connector (URL `/api/v1/mcp`, Bearer = a token from `agentd agent-token issue --agent <id>`) and a scheduled task in each app.
3. ChatGPT MCP Events adapter and Claude Code RoutineTriggerAdapter are not built.
4. No approval UI to release `approval_required:external_effect` steps into a native-approval flow; they stay parked.
5. Web Push notifications, agent usage metering and a deadline field are not built.
6. The Finance, Mail, Social, Career and Learning packs are routing templates only; no domain tooling (ledger import, Gmail triage, SNS APIs) was built.
7. The live phase31 test overwrites the sentinel token (re-issue after running). Synthetic requests are cancelled at the end, but a crash mid-run leaves them behind.

## 7. Roadmap
1. Enable Atlas/Forge/Newton/Scout with the same Orca adapter, then run the Development pack end-to-end on a real issue.
2. Approval release path: `approval_required` → owner approves in the dashboard → native approval grant → resume.
3. Duet/Muse connectors (owner setup), then promote to VERIFIED_SCHEDULED per agent after one real run.
4. ChatGPT MCP Events wake; Claude Code routine fire for urgent work.
5. Web Push for approvals and completions; per-agent usage view.
6. Consider Workflows `waitForEvent` once a request spans days.

## Addendum 2026-12-27 — first real multi-agent runs (owner API submission, Orca cron pickup)

| Request | Steps (agent → result, UTC) |
|---|---|
| `req_001ee0c9…` clippy 경고 수정안 | design atlas ✅ 13:24:18 → input gate flagged `invisible_format_chars` → Sentinel review `VERDICT: APPROVE` 13:41 → implement forge ✅ 13:51:14 (worktree `fix/clippy-warnings`, uncommitted) → verify sentinel **PASS** 14:02 (clippy 0 warnings, 20/20 tests, gitleaks clean) → merge `approval_required` (parked) |
| `req_8e494005…` 최근 JD 적합도 | review scout ✅ 13:22:05 (read-only, no collection, no Notion writes) → verify sentinel **PASS with one corrected sub-claim** 13:32 |

Findings from real use:
- Negative instructions ("push 하지 마", "제출 금지") trip the side-effect scan, so all steps park. Fail-closed by design; the owner does not need to write prohibitions, because the bot prompts already carry them.
- The gate flagged U+FE0F (emoji variation selector) in Atlas's report. This is deliberately kept: variation selectors are a known channel for smuggling hidden payloads. Cost: one Sentinel review (~10 min).
- Latency: one cron tick (≤10 min) per step; a 4-step chain took 42 min. Sentinel noted it cannot re-fetch raw bytes for code-point scanning (inputs arrive escaped).
- Status changes: atlas, forge and scout move from UNVERIFIED to VERIFIED_SCHEDULED. Newton is still UNVERIFIED: its finance pack needs owner-chosen local data.

### Orca direct wake (2026-12-27, owner request: no webhook or external tool)
- The local runner polls `GET /api/v1/wakeups` every 30 s. This endpoint is runner-only; owners and agents get 403, and it returns nothing while the ledger is paused.
- For each agent that has a claimable task (gate-passed, deps done) and nothing leased or running, the runner calls `orca automations run <uuid> --json`:
  - The UUID comes only from the local `~/.agentd/orca-wake.json` (0600). The server sends agent ids, and the runner only looks them up.
  - The command uses fixed argv, a cleared env and no shell.
  - Each agent has a 5-minute cooldown.
- The `*/10` cron with precheck stays on as a backstop.
- Measured on a real Sentinel task: registration → woken +18 s → running +31 s → succeeded **+41 s** (before: up to 10 min per step).
- Emoji: a single U+FE0F after a pictograph or keycap, and a ZWJ between pictographs, are no longer flagged. Stacked selectors, the U+E0100–E01EF supplement and a ZWJ next to letters still go to review.

### Newton verified (eval task, 2026-12-27)
- `tsk_674013ef…`: registered at 14:41:29Z → woken +22 s → running +40 s → succeeded **+133 s**. All five Orca bots are now VERIFIED_SCHEDULED. The finance path still has no real-data run, because the owner chooses that data.
- Newton's findings on the local planner (qwen3:14b, n=1 per request, temperature 0):
  - Format is solid: 5/5 valid JSON, every capability tag in the registered list, warm latency 3–9 s.
  - Routing meaning is weak: "신규 JD 검토" went to `review` (Atlas) instead of `career` (Scout). `validate()` only checks that the tag exists, so this passes the gate.
  - Plans are shallow: they come out as single tasks instead of following the pack chains.
  - The clarifying question came back in English.
- Implication: when a workflow pack matches, the deterministic pack plan is better than the LLM plan. Candidate change: rules first, LLM only when no pack matches.

### Approval release flow + Duet/Muse connection check (2026-12-27)
- `approval_required` → dashboard **승인** (TOTP step-up) → released to the agent with a single-use approval bound to the inputs digest; **거절** → cancelled, and dependents are blocked. Tests: 124/124 (13 new, covering approval).
- The 5 ACP mailbox Orca prompts got rule 2a: act on `approved_effect` only, and payments, a direct push to main, installs and permission changes stay forbidden even with approval.
- MCP tools now declare `readOnlyHint`/`destructiveHint`, which the Claude connector docs require. A local mock handshake (initialize → initialized 202 → tools/list → tools/call, GET 405) passed.
- Duet (Claude): connectable through a custom connector (static Bearer) plus a scheduled task; there is no external wake, so latency equals the schedule. Muse (Meta AI): no end-user MCP, connector or webhook is documented, so treat it as UNSUPPORTED for now. See `docs/connect-duet-muse.md`.
