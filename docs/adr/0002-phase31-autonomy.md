# ADR 0002 — Phase 3.1: mailbox-first autonomy on the existing ledger

- Status: accepted (2026-12-27)
- Context: Phase 3.0 v0.1 (single SQLite Durable Object ledger, Rust runner, TOTP dashboard). Goal: owner types a goal in natural language; the system plans, routes by capability, runs what can run, and asks only for approvals.

## Decisions

1. **Keep the single DO ledger; do not migrate to Agents SDK / Workflows now.**
   Durable Object SQLite already gives transactional claims, leases and fencing. Workflows `step.waitForEvent` would fit approval waits, but it duplicates state the DO already owns and its Free limit is 10 ms CPU per step. Revisit when one request becomes a long multi-day pipeline. Queues, Cron Triggers, Workers AI and AI Gateway are not used: nothing needs them yet, and each adds a quota to watch.
2. **"AI proposes, policy decides."** The planner (local Ollama `qwen3:14b` through the runner's `plan.request`, or the rule router) returns a proposal. `cloud/src/planner.ts` `validate()` is deterministic and is the only path that creates tasks:
   - Only `agent.work` is plannable. Unknown capability, bad key, missing or cyclic dependency, or more than 8 tasks → rejected.
   - Risk label missing or unknown → `external_effect`. Side-effect wording (send/post/delete/pay/merge/submit…, NFKC-folded) in any model-written field → `external_effect`.
   - `external_effect` tasks are created `blocked(approval_required)`, never queued.
   - **Pack first (2026-12-27, from Newton's planner eval):** a request that matches a workflow pack gets the deterministic pack plan (`planner = "rules (pack:<id>)"`). The LLM proposes only when no pack matches, or when the owner forces it with `planner:"llm"`. Reason: the LLM's output was always valid, but it routed "신규 JD 검토" to Atlas instead of Scout, and it flattened pack chains to one step. `validate()` cannot catch a mistake in meaning.
   - An LLM proposal that fails validation falls back to the rule router once. If the rule router cannot classify the intent → `needs_info`: questions, no tasks.
3. **Capability routing.** `config/agents.json` v2 carries `capability_tags` and `status`. `enabled` means the agent can be woken automatically. The router prefers the planner's choice only if that agent has the tag; otherwise it picks an auto-enabled agent with the tag, else any agent with it (parked `manual_required`). The basis string is stored and shown.
4. **Mailbox over push.** Each agent gets an `agt_` token; only its SHA-256 is stored. It can list, claim and report only its own tasks. Lease is 1 h for agents, 120 s for the runner. The same mailbox is exposed as REST (for Orca prechecks) and as a minimal MCP server (`/api/v1/mcp`: `list_my_tasks`, `claim_task`, `submit_result`) for consumer agents. Claude custom connectors accept a static Bearer, so no OAuth server was built.
5. **Adapters are deployment patterns, not code classes.**

   | Adapter | Mechanism | Status |
   |---|---|---|
   | ScheduledPullAdapter (Orca) | Orca automation, cron `*/10`, precheck `agentd mailbox check` (no model run when empty) → bot runs `agentd mailbox claim/event` | built |
   | ScheduledPullAdapter (Claude/Muse/Gemini apps) | app scheduled task + custom connector → `/api/v1/mcp` | endpoint built; owner must add connector + schedule |
   | MCPEventAdapter (ChatGPT) | MCP `events/subscribe` + signed callbacks | not built |
   | RoutineTriggerAdapter (Claude Code) | `POST …/routines/{id}/fire` | not built (needs a per-routine token the owner creates) |
   | LocalOrcaAdapter | `orca orchestration send` from an Orca terminal | manual script from v0.1 |
   | ManualFallbackAdapter | `blocked(manual_required:<id>)` | built |

6. **Dependencies and hand-over in the ledger.** `task_deps`: a step is claimable only after all its dependencies have `succeeded`. Its claim carries the dependencies' results as `inputs`, so the owner does not relay them. A failed step blocks its dependents transitively. Pause (`control.paused`) stops every claim. Cancelling a request revokes the leases of its running steps.
7. **Input gate for write-capable agents — no human in the loop (owner decision 2026-12-27).** A step assigned to an agent with `permissions.write` (Atlas, Forge, Newton) receives upstream output only after `inputGate()` checks it:
   - pass → `input_gate:passed:rule`, and the step is released.
   - injection pattern or dangerous command (NFKC) → a Sentinel review task is created automatically. `VERDICT: APPROVE` releases the step (`passed:bot:sentinel`). Anything else, or a failed review, blocks it.
   - a secret in the output, output larger than the 6,000-char review window, or a flagged output produced by the reviewer itself (no independent reviewer) → rejected outright; no bot can override this.
   - The gate scans the decoded strings the agent will read: JSON-decoded, NFKC, then two forms (default-ignorable/format characters removed, and replaced by a space), whitespace collapsed; any such character alone sends the input to review. The reviewer gets the full input in a separate field, fenced by a per-review nonce, with angle brackets escaped. The approval is bound to a digest of exactly those inputs, and a pass without a matching digest is not a pass (old approvals are re-evaluated). Claims fail closed: only a task whose gate passed can be handed out.
   The gate runs when the dependency succeeds and again before a mailbox list or claim.
8. **Routing prefers specialisation:** a lower index of the tag in `capability_tags` means a better fit, so a `code` step goes to Forge (primary skill) rather than Atlas (secondary).
9. **Orca direct wake:** the runner reads `/api/v1/wakeups` and calls `orca automations run` with a UUID from its own local map; no webhook or third party. Cron stays on as a backstop.
10. **Owner approval of external effects (2026-12-27):** an `approval_required` step is released from the dashboard. The release is guarded as follows:
   - Approval is possible only after every upstream step has succeeded, so the owner approves what they can see.
   - It needs a fresh TOTP code (step-up, single use, separate from login codes).
   - It is bound to the step's args digest and inputs digest, is valid for 24 h, and is consumed by the claim, so a retry needs a new approval.
   - Claim hands the agent `approved_effect` and a rule scoped to that single effect.
   - Money movement is never released to an agent (`approved:owner_manual:money`). A non-auto assignee becomes `approved:manual_required`.
   - Owner-created `agent.work` tasks now get the same risk rule as planned steps.
11. **Local mode** (`agentd serve`) keeps the v0.1 contract plus schema v3, dependency- and pause-aware claims. NL intake and mailboxes are hybrid-only: the ledger of record is Cloudflare.

## Consequences
- Only agents with a verified wake path are `enabled`. Today that is Sentinel only, so most plan steps park as `manual_required` until their adapter is verified. This is deliberate: an unverified agent that never answers would otherwise hold a step forever.
- A bot's actual side-effects are bounded by its own runtime (Claude Code permissions inside Orca) plus the brief's rules. The ledger cannot technically stop a bot that ignores its prompt. Approval-class work is never sent to an agent at all.
