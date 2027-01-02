#!/usr/bin/env node
// CLI for the Mac ACP routine (docs/acp-mailbox-mac-routine.md). Prints one JSON line; never prints the claim itself.
//   prepare <claim.json> <out.json>   whitelist + mask + residual-secret check; writes the reviewer input to out.json
//   verdict <ai-result.json>          ai review-blind --json output → { ok, reason }
//   quotes  <findings.json> <material.json>  keep findings whose quote is in the (masked) material
import { readFileSync, writeFileSync } from "node:fs";
import { prepareReview, reviewVerdict, keepQuoted } from "./lib/blind-review.mjs";

const [cmd, a, b] = process.argv.slice(2);
const read = (p) => { try { return JSON.parse(readFileSync(p, "utf8")); } catch { return null; } };
const out = (o) => { console.log(JSON.stringify(o)); process.exit(0); };

if (cmd === "prepare" && a && b) {
  const raw = read(a), task = raw?.task ?? raw; // accepts the claim_task result ({ task }) or the task itself
  if (!task) out({ ok: false, reason: "실패", detail: "claim JSON unreadable" });
  const r = prepareReview(task);
  if (r.ok) writeFileSync(b, JSON.stringify(r.input, null, 1), { mode: 0o600 });
  out({ ok: r.ok, reason: r.reason, redacted_total: r.redacted_total, redactions: r.redactions });
}
if (cmd === "verdict" && a) out(reviewVerdict(read(a)));
if (cmd === "quotes" && a && b) {
  const f = read(a), kept = keepQuoted(f, read(b));
  out({ kept, dropped: (Array.isArray(f) ? f.length : 0) - kept.length });
}
console.error("usage: blind-review.mjs prepare <claim.json> <out.json> | verdict <ai.json> | quotes <findings.json> <material.json>");
process.exit(2);
