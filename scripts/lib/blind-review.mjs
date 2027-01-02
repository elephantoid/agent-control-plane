// Blind second-pass review helpers (routine steps 4b/4c in docs/connect-duet-muse.md).
// Field names follow agentClaim/taskContext in cloud/src/index.ts.
import { redactDeep, redactText, residualSecrets, JSON_DEPTH } from "./redact.mjs";

// Same rule as the server's briefOrigin(): handoff_by/handoff_from mark an agent-written task even if brief_origin
// is missing or altered in transit. Checked here again so a bad brief_origin fails closed.
export function isHandoff(task) {
  const a = task?.args ?? {};
  return String(task?.brief_origin ?? "").trim().toLowerCase() === "agent_handoff" || a.handoff_by != null || a.handoff_from != null;
}
const agentId = (s) => String(s ?? "").trim().toLowerCase().replace(/^agent:/, "");

// Whitelist, not blacklist: topic and raw material only, never an agent's conclusion or the first pass.
// On a handoff the title, brief, deliverable and acceptance are all proposer text (rulesFor, handoffText), and every
// dependency output is an agent's result, so the reviewer gets only what the server put in task.handoff_source:
//   topic  opts.ownerTopic, else handoff_source.origin_title (origin task title), else empty;
//   inputs the chain root's owner/planner/system brief (handoff_source.brief) and tool outputs upstream of the chain
//          (handoff_source.inputs, kind "tool"). task.inputs (the proposer's result) is never used on a handoff.
// Other tasks keep their own title, brief and dependency outputs (the owner's work order and upstream material).
const TRUSTED_BRIEF = new Set(["owner", "planner", "system"]);
export function reviewerInput(task, opts = {}) {
  const args = task?.args ?? {};
  const row = (x) => ({ step: x?.step ?? null, from: x?.from ?? null, result: x?.result ?? null });
  if (!isHandoff(task)) return {
    topic: String(task?.title ?? ""), work_order: String(args.brief ?? ""), rules: String(task?.rules ?? ""),
    inputs: (Array.isArray(task?.inputs) ? task.inputs : []).map(row),
  };
  const hs = task?.handoff_source ?? {};
  const brief = hs.brief && TRUSTED_BRIEF.has(String(hs.brief.brief_origin)) && typeof hs.brief.text === "string" && hs.brief.text.trim() !== ""
    ? [{ step: "brief", from: String(hs.brief.brief_origin), result: hs.brief.text }] : [];
  return {
    topic: String(opts.ownerTopic ?? hs.origin_title ?? ""),
    work_order: null,
    rules: String(task?.rules ?? ""),
    // kind is re-checked here: anything not marked as a tool output is dropped (fail closed)
    inputs: [...brief, ...(Array.isArray(hs.inputs) ? hs.inputs : []).filter((x) => x?.kind === "tool").map(row)],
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

// Quote check for the union merge. Both passes are checked against the same allow-list text: the reviewer input's
// work order and input results (what the reviewer saw), never the claim, the topic or the rules. A quote counts only if
//   - with masks removed it still has at least MIN_QUOTE characters of its own,
//   - it is not (part of) the rules text or the topic,
//   - it appears verbatim, whitespace-collapsed and masked, in one allow-list string.
export const MIN_QUOTE = 12;
const squash = (s) => String(s).replace(/\s+/g, " ").trim();
const MASK_RX = /\[REDACTED(?::[a-z_]+)?\]/g;
function strings(v, out = []) {
  if (typeof v === "string") out.push(squash(redactText(v).text));
  else if (Array.isArray(v)) v.forEach((x) => strings(x, out));
  else if (v && typeof v === "object") Object.values(v).forEach((x) => strings(x, out));
  return out;
}
export function allowList(input) {
  return strings([input?.work_order ?? "", (Array.isArray(input?.inputs) ? input.inputs : []).map((x) => x?.result ?? null)]).filter(Boolean);
}
export function quoteFound(quote, input) {
  if (typeof quote !== "string") return false;
  const q = squash(redactText(quote).text);
  if (squash(q.replace(MASK_RX, " ")).length < MIN_QUOTE) return false;
  const outside = [squash(redactText(String(input?.rules ?? "")).text), squash(redactText(String(input?.topic ?? "")).text)];
  if (outside.some((s) => s !== "" && s.includes(q))) return false;
  return allowList(input).some((s) => s.includes(q));
}
export function keepQuoted(findings, input) {
  const all = Array.isArray(findings) ? findings : [];
  const kept = all.filter((f) => quoteFound(f?.quote, input));
  return { kept, dropped: all.length - kept.length };
}

// Input limit (Atlas decision 2027-01-02), in UTF-8 bytes (not characters) of the serialized reviewer input: the
// JSON.stringify of the whitelisted input before masking (topic, work order, rules, each input row with its keys,
// quotes, commas and nulls: every byte that would be sent, not just the strings), and again of the masked input that
// is actually sent (a mask can be longer than what it replaces). Masking is quadratic on its worst input (a keyword
// repeated with no separator), so a larger input is not masked at all and nothing is sent ("입력 과대", fail closed).
// The value is the size at which that worst input still masks in under half a second per pass (redactText,
// residualSecrets); measurements are in docs/acp-mailbox-mac-routine.md ("입력 상한").
export const MAX_INPUT_BYTES = 12 * 1024;
// Nesting limit: deeper input is not walked at all (the masker, the residual check and JSON.stringify recurse), so
// depth 2000 cannot throw a RangeError half way; it is "입력 과대" like an oversized input.
export const MAX_INPUT_DEPTH = 64;
// The one serializer: the limit check measures it and the CLI writes exactly it to input.json, so "every byte that would
// be sent" is the file's size (no indentation or newline added after the check).
export const serializeInput = (v) => JSON.stringify(v) ?? "";
export const inputBytes = (v) => Buffer.byteLength(serializeInput(v), "utf8");
// depth of nested arrays/objects, iterative (a recursive walk is what overflows); stops counting past limit
export function inputDepth(v, limit = MAX_INPUT_DEPTH) {
  let max = 0; const stack = [[v, 0]];
  while (stack.length) {
    const [x, d] = stack.pop();
    if (!x || typeof x !== "object") continue;
    if (d + 1 > max) { max = d + 1; if (max > limit) return max; }
    for (const y of Array.isArray(x) ? x : Object.values(x)) if (y && typeof y === "object") stack.push([y, d + 1]);
  }
  return max;
}

// Step 4b end to end, before anything is sent: whitelist → "원자료 없음" check → input limit → mask → residual-secret check.
// Returns { ok, reason, input, redactions, redacted_total, input_bytes }; reason is the "2차 리뷰 없음" text when ok is false.
// Share of the reviewed material that masking removed: characters of every string, number and object key, before
// masking against after with the masks themselves taken out (a mask is not content the reviewer can read).
// Structure (brackets, quotes, the wrapper's own keys) is not content, so a result masked down to its keys counts as
// masked. Above MAX_MASKED_SHARE the second review would read next to nothing, so it is not run ("입력이 거의 가려짐").
// 0.9 (Sentinel acp22d): truncated tool output whose tail is masked sits at 0.95–1.0 (the share of cut JSON lists at or
// above any threshold from 0.6 to 0.95 is the same 17.7%); over-masked normal results stay below 0.77 but for a few
// near-total ones. 0.8 would also drop a readable log at 0.896.
export const MAX_MASKED_SHARE = 0.9;
const contentChars = (v) => {
  if (typeof v === "string") return v.replace(MASK_RX, "").length;
  if (typeof v === "number" || typeof v === "bigint") return String(v).length;
  if (!v || typeof v !== "object") return 0;
  let n = 0; for (const [k, y] of Object.entries(v)) n += (Array.isArray(v) ? 0 : k.length) + contentChars(y);
  return n;
};
export function maskedShare(before, after) { // the wrapper's own keys (topic, inputs, step, result) are not content;
  // over the material under review: each input row's result (the topic,
  // work order and rules are the reviewer's instructions, not what it checks, and would dilute a small masked result)
  const wrap = (x) => (Array.isArray(x?.inputs) ? x.inputs.map((r) => r?.result) : []);
  const b = wrap(before).reduce((n, y) => n + contentChars(y), 0), a = wrap(after).reduce((n, y) => n + contentChars(y), 0);
  return b > 0 ? Math.max(0, 1 - a / b) : 0;
}
export function prepareReview(task, opts = {}) {
  try { return prepare(task, opts); } catch (e) {
    if (e?.code === "INPUT_DEPTH") return { ok: false, reason: "입력 과대", input: null, redactions: {}, redacted_total: 0, depth_limit: JSON_DEPTH };
    return { ok: false, reason: "실패", input: null, redactions: {}, redacted_total: 0 };
  }
}
function prepare(task, opts) {
  const raw = reviewerInput(task, opts);
  if (isHandoff(task) && raw.inputs.length === 0) return { ok: false, reason: "원자료 없음", input: null, redactions: {}, redacted_total: 0 };
  const limit = MAX_INPUT_BYTES, depthLimit = MAX_INPUT_DEPTH; // fixed: no caller can raise them
  const depth = inputDepth(raw, depthLimit);
  if (depth > depthLimit) return { ok: false, reason: "입력 과대", input: null, redactions: {}, redacted_total: 0, input_depth: depth, depth_limit: depthLimit };
  const bytes = inputBytes(raw);
  if (bytes > limit) return { ok: false, reason: "입력 과대", input: null, redactions: {}, redacted_total: 0, input_bytes: bytes, limit };
  const roots = raw.inputs.map((_, i) => ["inputs", i, "result"]); // the label rule's roots: each tool result
  const { value, counts, total } = redactDeep(raw, roots);
  if (residualSecrets(value, roots).length) return { ok: false, reason: "비밀 제거 실패", input: null, redactions: counts, redacted_total: total, input_bytes: bytes };
  const share = maskedShare(raw, value);
  if (share >= MAX_MASKED_SHARE) return { ok: false, reason: "입력이 거의 가려짐", input: null, redactions: counts, redacted_total: total, input_bytes: bytes, masked_share: +share.toFixed(3) };
  const sent = inputBytes(value);
  if (sent > limit) return { ok: false, reason: "입력 과대", input: null, redactions: counts, redacted_total: total, input_bytes: bytes, sent_bytes: sent, limit };
  return { ok: true, reason: null, input: value, redactions: counts, redacted_total: total, input_bytes: bytes, sent_bytes: sent, masked_share: +share.toFixed(3) };
}
