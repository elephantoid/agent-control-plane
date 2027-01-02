// Blind second-pass review helpers (routine steps 4b/4c in docs/connect-duet-muse.md).
// Field names follow agentClaim/taskContext in cloud/src/index.ts.

// Same rule as the server's briefOrigin(): handoff_by/handoff_from mark an agent-written task even if brief_origin
// is missing or altered in transit. Checked here again so a bad brief_origin fails closed.
export function isHandoff(task) {
  const a = task?.args ?? {};
  return String(task?.brief_origin ?? "").trim().toLowerCase() === "agent_handoff" || a.handoff_by != null || a.handoff_from != null;
}
const agentId = (s) => String(s ?? "").trim().toLowerCase().replace(/^agent:/, "");

// Whitelist, not blacklist: topic and raw material only, never the proposing agent's conclusion or the first pass.
// On a handoff the title, brief, deliverable and acceptance are all proposer text (rulesFor, handoffText), so the topic
// comes only from owner-side text the caller passes in (opts.ownerTopic: origin task or request title). The claim
// response carries none today, so a handoff's topic is empty.
export function reviewerInput(task, opts = {}) {
  const args = task?.args ?? {};
  const handoff = isHandoff(task);
  const proposer = handoff ? agentId(args.handoff_by) : null;
  return {
    topic: handoff ? String(opts.ownerTopic ?? "") : String(task?.title ?? ""),
    work_order: handoff ? null : String(args.brief ?? ""),
    rules: String(task?.rules ?? ""),
    inputs: (Array.isArray(task?.inputs) ? task.inputs : [])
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
export function quoteFound(quote, material) {
  const q = typeof quote === "string" ? squash(quote) : "";
  return q !== "" && strings(material).some((s) => s.includes(q));
}
export function keepQuoted(findings, material) {
  return (Array.isArray(findings) ? findings : []).filter((f) => quoteFound(f?.quote, material));
}
