# Vedetta comparison (public material only)

Sources were checked read-only on 2026-12-27. The three Reddit posts could not be fetched: Reddit showed a login wall to automated clients. Their content, including any later edits, is therefore **UNVERIFIED**. vedettahq.com/agents was readable. It is the vendor's own claim, not independent evidence.

| Vedetta claim (vendor page) | Official evidence | Verdict | Our design |
|---|---|---|---|
| Muse: MCP + scheduled check-ins (5 min–4 h) | Meta help pages returned titles only | UNVERIFIED | Point Muse at `/api/v1/mcp` with a static Bearer; owner must test in-app |
| Claude Duet: custom connector + hourly check-in, no wake | Duet scheduled tasks confirmed (academy.claude.com); custom MCP in Duet not documented | PARTIAL | Same MCP mailbox; Duet stays UNVERIFIED until a real run |
| Claude Code routine: API trigger webhook | `POST /v1/claude_code/routines/{id}/fire`: per-routine token, subscription quota, 30/h per routine (platform.claude.com) | CONFIRMED | RoutineTriggerAdapter planned. Note: no idempotency key, so the ledger's lease is the fence |
| ChatGPT dots: MCP + event wake, ≥30 min schedule | MCP Events spec confirmed: `events/subscribe`, signed callbacks ≤256 KiB (developers.openai.com). Plan tiers and OAuth needs not stated | PARTIAL | MCPEventAdapter planned. Callback carries only "work waiting"; the body is fetched by `claim_task` |
| Gemini: connector + 5 min (Agent) / hourly–daily (Task) | Scheduled actions confirmed. Free/Plus: 1 run/day; Pro/Ultra: several per day (support.google.com/gemini/answer/17094710). Custom MCP not stated | PARTIAL | Low-frequency pull only |
| Common pattern: MCP mailbox + agent-side schedule + optional wake | n/a | n/a | Adopted as the core pattern |

Vedetta itself is a paid product: 14-day trial, then $9.99/month; the free tier allows one scheduled agent. It is not adopted, and none of its code or UI is reused.
