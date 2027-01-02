// Blind second-pass review helpers (routine steps 4b/4c in docs/connect-duet-muse.md).
// Field names follow agentClaim/taskContext in cloud/src/index.ts.
import { redactDeep, redactText, residualSecrets } from "./redact.mjs";

// Same rule as the server's briefOrigin(): handoff_by/handoff_from mark an agent-written task even if brief_origin
// is missing or altered in transit. Checked here again so a bad brief_origin fails closed.
export function isHandoff(task) {
  const a = task?.args ?? {};
  return String(task?.brief_origin ?? "").trim().toLowerCase() === "agent_handoff" || a.handoff_by != null || a.handoff_from != null;
}
const agentId = (s) => String(s ?? "").trim().toLowerCase().replace(/^agent:/, "");

// Whitelist, not blacklist: topic and raw material only, never the proposing agent's conclusion or the first pass.
// On a handoff the title, brief, deliverable and acceptance are all proposer text (rulesFor, handoffText), so the topic
// comes only from owner-side text: opts.ownerTopic, else task.handoff_source.origin_title (origin task title, set by the
// server), else empty. Raw material is task.handoff_source.inputs: what the proposer itself read, never its result.
export function reviewerInput(task, opts = {}) {
  const args = task?.args ?? {};
  const handoff = isHandoff(task);
  const proposer = handoff ? agentId(args.handoff_by) : null;
  return {
    topic: handoff ? String(opts.ownerTopic ?? task?.handoff_source?.origin_title ?? "") : String(task?.title ?? ""),
    work_order: handoff ? null : String(args.brief ?? ""),
    rules: String(task?.rules ?? ""),
    inputs: [...(handoff && Array.isArray(task?.handoff_source?.inputs) ? task.handoff_source.inputs : []), ...(Array.isArray(task?.inputs) ? task.inputs : [])]
      // Fail closed: a handoff with no known proposer passes no inputs at all.
      .filter((x) => !handoff || (proposer !== "" && agentId(x?.from) !== proposer))
      .map((x) => ({ step: x?.step ?? null, from: x?.from ?? null, result: x?.result ?? null })),
  };
}

// Reviewer result from `ai review-blind --json`. Returns { ok, reason }; reason is the "2차 리뷰 없음" text.
const CLAUDE = /claude|sonnet|opus|haiku|fable/i;
export function reviewVerdict(res) {
  if (!res || typeof res !== "object") return { ok: false, reason: "실패" };
  if (res.backend === "claude" || CLAUDE.test(String(res.model ?? ""))) return { ok: false, reason: "Claude 폴백" };
  if (typeof res.text !== "string" || res.text.trim() === "") return { ok: false, reason: "빈 출력" };
  return { ok: true, reason: null };
}

// Quote check for the union merge: a quote counts only if it is non-blank and appears verbatim (whitespace-collapsed)
// in some string of the material. Findings without such a quote are dropped.
const squash = (s) => String(s).replace(/\s+/g, " ").trim();
function strings(v, out = []) {
  if (typeof v === "string") out.push(squash(v));
  else if (Array.isArray(v)) v.forEach((x) => strings(x, out));
  else if (v && typeof v === "object") Object.values(v).forEach((x) => strings(x, out));
  return out;
}
// Both sides are compared masked: the reviewer only ever saw masked text, and a first-pass quote of an email or key
// matches the masked material once masked itself.
export function quoteFound(quote, material) {
  const q = typeof quote === "string" ? squash(redactText(quote).text) : "";
  return q !== "" && strings(material).some((s) => squash(redactText(s).text).includes(q));
}
export function keepQuoted(findings, material) {
  return (Array.isArray(findings) ? findings : []).filter((f) => quoteFound(f?.quote, material));
}

// Step 4b end to end, before anything is sent: whitelist → "원자료 없음" check → mask → residual-secret check.
// Returns { ok, reason, input, redactions, redacted_total }; reason is the "2차 리뷰 없음" text when ok is false.
export function prepareReview(task, opts = {}) {
  const raw = reviewerInput(task, opts);
  if (isHandoff(task) && raw.inputs.length === 0) return { ok: false, reason: "원자료 없음", input: null, redactions: {}, redacted_total: 0 };
  const { value, counts, total } = redactDeep(raw);
  if (residualSecrets(value).length) return { ok: false, reason: "비밀 제거 실패", input: null, redactions: counts, redacted_total: total };
  return { ok: true, reason: null, input: value, redactions: counts, redacted_total: total };
}
