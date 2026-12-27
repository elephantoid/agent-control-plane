// Natural-language intake: a model (or the rule router) PROPOSES a plan; this deterministic policy
// engine decides what may actually be created. Nothing here executes anything.
import REGISTRY from "../../config/agents.json";
import PACKS from "../../config/workflow-packs.json";

export type Risk = "read_only" | "draft" | "external_effect";
export interface ProposedTask { key: string; title: string; action?: string; agent?: string; capability?: string; depends_on?: string[]; args?: { brief?: string; deliverable?: string; risk?: Risk } }
export interface Proposal { objective?: string; domain?: string; priority?: string; deliverables?: string[]; acceptance_criteria?: string[]; needs_info?: string[]; tasks?: ProposedTask[] }
export interface PlannedTask { key: string; title: string; action: "agent.work"; agent: string | null; capability: string; depends_on: string[];
  risk: Risk; auto: boolean; basis: string; args: { brief: string; deliverable: string; risk: Risk; acceptance: string[] } }
export interface Plan { objective: string; domain: string; priority: "low" | "normal" | "high"; deliverables: string[]; acceptance_criteria: string[];
  tasks: PlannedTask[]; approvals_required: string[]; retry_policy: string; cost_constraint: "zero_new_spend"; deadline: string | null; warnings: string[] }
export type PolicyResult = { ok: true; plan: Plan } | { ok: false; needs_info: string[] } | { ok: false; error: string };

const MAX_TASKS = 8;
const agents = (REGISTRY as any).agents as any[];
const TAGS: string[] = (REGISTRY as any).capability_tags;
// Deterministic safety net: these words make a task an external effect no matter what the planner said.
/** Money movement is never handed to an agent, even after owner approval (directive: no payment/transfer automation). */
const MONEY_RX = /(송금|결제|구매|이체|입금|출금|pay\b|payment|purchase|transfer|buy\b|checkout|wire\b)/i;
export const movesMoney = (text: string) => canonForms(text).some((f) => MONEY_RX.test(f));
const EFFECT_WORDS = /(발송|보내|전송|게시|업로드|포스팅|삭제|송금|결제|구매|해지|제출|지원서|병합|merge|push|publish|post\b|send|delete|pay|purchase|submit|transfer|unsubscribe|dm\b|댓글 달)/i;
// Agents receive exactly what was checked: invisible/format characters are stripped at intake.
const clip = (s: unknown, n: number) => String(s ?? "").replace(/[\p{Cf}\p{Default_Ignorable_Code_Point}]/gu, "").replace(/\p{Cc}/gu, " ").slice(0, n);
/** Invisible/format or control characters (tab, LF, CR excepted). Their presence in untrusted text fails closed. */
const HIDDEN = /[\p{Cf}\p{Default_Ignorable_Code_Point}]|(?![\t\n\r])\p{Cc}/u;
/**
 * Remove only well-formed emoji presentation sequences before the HIDDEN check:
 *  - ONE U+FE0F after a pictograph or keycap base (⚠️, 1️⃣); a second selector stays and is flagged
 *    (variation-selector smuggling chains many of them, incl. U+E0100–E01EF which are never removed);
 *  - U+200D only BETWEEN two pictographs (👩‍💻), never next to letters.
 */
export const stripBenignEmoji = (s: string) => s
  .replace(/(\p{Extended_Pictographic}|[#*0-9])\uFE0F(\u20E3)?/gu, "$1$2")
  .replace(/(\p{Extended_Pictographic}[\u{1F3FB}-\u{1F3FF}]?)\u200D(?=\p{Extended_Pictographic})/gu, "$1");
const hasHidden = (s: string) => HIDDEN.test(stripBenignEmoji(s.normalize("NFKC")));

/** Catalog given to the LLM planner (data only; the planner never sees tokens or results). */
export function catalog() {
  return {
    actions: ["agent.work"],
    capabilities: TAGS,
    risks: ["read_only", "draft", "external_effect"],
    agents: agents.map((a) => ({ id: a.id, role: a.role, capabilities: a.capability_tags, auto: a.enabled === true })),
    packs: (PACKS as any).packs.map((p: any) => ({ id: p.id, tasks: p.tasks.map((t: any) => `${t.key}:${t.capability}:${t.risk}`) })),
  };
}

/** Capability-based routing: an agent that has the tag; prefer one that can run automatically. */
export function route(capability: string, preferred?: string): { agent: string | null; basis: string } {
  const has = (a: any) => (a.capability_tags ?? []).includes(capability);
  const pref = agents.find((a) => a.id === preferred);
  if (pref && has(pref) && (pref.enabled === true || !agents.some((a) => has(a) && a.enabled === true)))
    return { agent: pref.id, basis: `planner chose ${pref.id}; has '${capability}'${pref.enabled ? ", auto" : ", manual only"}` };
  // Specialisation first: an agent whose capability_tags list the tag earlier is a better fit (primary tag = index 0).
  const rank = (a: any) => (a.capability_tags ?? []).indexOf(capability);
  const sorted = agents.filter(has).sort((x, y) => rank(x) - rank(y));
  const auto = sorted.find((a) => a.enabled === true);
  if (auto) return { agent: auto.id, basis: `'${capability}' → ${auto.id} (${rank(auto) === 0 ? "primary" : "secondary"} skill, auto-enabled${preferred && preferred !== auto.id ? `, replaced ${preferred}` : ""})` };
  const any = sorted[0];
  if (any) return { agent: any.id, basis: `'${capability}' → ${any.id} (registry match; manual only)` };
  return { agent: null, basis: `no agent has '${capability}'` };
}

/** trustedAcceptance: the plan came from our own workflow-pack config, whose wording often NAMES forbidden
 *  effects (e.g. "발송 없음", "해지 후보"), so only the brief (which embeds the owner's text) is scanned.
 *  Model-written plans are scanned in every field. */
export function validate(p: Proposal, requestText: string, opts: { trustedAcceptance?: boolean } = {}): PolicyResult {
  if (!p || typeof p !== "object") return { ok: false, error: "proposal_not_object" };
  const ask = (p.needs_info ?? []).filter((q) => typeof q === "string" && q.trim()).map((q) => clip(q, 200)).slice(0, 5);
  const raw = Array.isArray(p.tasks) ? p.tasks : [];
  if (!raw.length) return ask.length ? { ok: false, needs_info: ask } : { ok: false, error: "no_tasks" };
  if (raw.length > MAX_TASKS) return { ok: false, error: "too_many_tasks" };
  const keys = new Set<string>(); const warnings: string[] = [];
  const tasks: PlannedTask[] = [];
  for (const t of raw) {
    const key = clip(t.key, 24);
    if (!/^[a-z0-9_-]{1,24}$/.test(key) || keys.has(key)) return { ok: false, error: `bad_or_duplicate_key:${key}` };
    keys.add(key);
    if ((t.action ?? "agent.work") !== "agent.work") return { ok: false, error: `action_not_plannable:${clip(t.action, 40)}` };
    const cap = clip(t.capability, 24);
    if (!TAGS.includes(cap)) return { ok: false, error: `unknown_capability:${cap}` };
    const title = clip(t.title, 200) || key;
    const brief = clip(t.args?.brief ?? title, 1500);
    const deliverable = clip(t.args?.deliverable ?? "", 300);
    const acceptance = (p.acceptance_criteria ?? []).map((x) => clip(x, 200)).slice(0, 6);
    let risk: Risk = (["read_only", "draft", "external_effect"] as const).includes(t.args?.risk as Risk) ? (t.args!.risk as Risk) : "external_effect";
    // Every free-text field the agent will read is checked, after NFKC folding (full-width / compatibility forms).
    // Pack-authored title/deliverable/acceptance are trusted; the owner's text inside the brief is always scanned.
    // Scan the RAW values (before clip() rewrites them) and the clipped values the agent will read.
    // Rules path: the owner's text was clip()ped into the brief, so also scan the original requestText.
    const rawText = (opts.trustedAcceptance ? [t.args?.brief ?? t.title, requestText] : [requestText, t.title, t.args?.brief, t.args?.deliverable, ...(p.acceptance_criteria ?? [])])
      .map((x) => String(x ?? "")).join(" ");
    const clipped = (opts.trustedAcceptance ? [brief] : [title, brief, deliverable, ...acceptance]).join(" ");
    const scanForms = [...canonForms(rawText), ...canonForms(clipped)];
    if (risk !== "external_effect" && hasHidden(rawText)) { risk = "external_effect"; warnings.push(`${key}: hidden/control characters → external_effect`); }
    if (risk !== "external_effect" && scanForms.some((f) => EFFECT_WORDS.test(f))) { risk = "external_effect"; warnings.push(`${key}: side-effect wording → external_effect`); }
    const r = route(cap, typeof t.agent === "string" ? t.agent : undefined);
    if (t.agent && r.agent !== t.agent) warnings.push(`${key}: ${r.basis}`);
    tasks.push({ key, title, action: "agent.work", agent: r.agent, capability: cap, depends_on: (t.depends_on ?? []).map((d) => clip(d, 24)),
      risk, auto: risk !== "external_effect" && agents.find((a) => a.id === r.agent)?.enabled === true, basis: r.basis,
      args: { brief, deliverable, risk, acceptance } });
  }
  for (const t of tasks) for (const d of t.depends_on) if (!keys.has(d) || d === t.key) return { ok: false, error: `bad_dependency:${t.key}->${d}` };
  // Kahn: reject cycles.
  const indeg = new Map(tasks.map((t) => [t.key, t.depends_on.length])); const q = tasks.filter((t) => !t.depends_on.length).map((t) => t.key); let seen = 0;
  while (q.length) { const k = q.shift()!; seen++; for (const t of tasks) if (t.depends_on.includes(k)) { indeg.set(t.key, indeg.get(t.key)! - 1); if (indeg.get(t.key) === 0) q.push(t.key); } }
  if (seen !== tasks.length) return { ok: false, error: "dependency_cycle" };
  const pr = p.priority === "high" || p.priority === "low" ? p.priority : "normal";
  return { ok: true, plan: {
    objective: clip(p.objective || requestText, 300), domain: clip(p.domain || "general", 40), priority: pr,
    deliverables: (p.deliverables ?? []).map((x) => clip(x, 200)).slice(0, 8), acceptance_criteria: (p.acceptance_criteria ?? []).map((x) => clip(x, 200)).slice(0, 8),
    tasks, approvals_required: tasks.filter((t) => t.risk === "external_effect").map((t) => `${t.key}: ${t.title}`),
    retry_policy: "read_only/draft: owner retry after failed/outcome_unknown; never auto-retried", cost_constraint: "zero_new_spend",
    deadline: null, warnings } };
}

/** Same risk rule as validate(), for a task the owner creates directly (no plan). */
export function directRisk(title: unknown, args: any): Risk {
  const raw = [title, args?.brief, args?.deliverable].map((x) => String(x ?? "")).join(" ");
  if (!["read_only", "draft"].includes(args?.risk)) return "external_effect";
  if (hasHidden(raw) || canonForms(raw).some((f) => EFFECT_WORDS.test(f))) return "external_effect";
  return args.risk as Risk;
}

/** The workflow pack whose keywords best match the request, or null. */
export function matchPack(text: string): any {
  const low = text.toLowerCase();
  let best: any = null, score = 0;
  for (const p of (PACKS as any).packs) { const s = p.keywords.filter((k: string) => low.includes(k.toLowerCase())).length; if (s > score) { best = p; score = s; } }
  return best;
}

/** Deterministic planner: keyword → workflow pack. Unknown intent asks instead of guessing. */
export function rulesPropose(text: string): Proposal {
  const best = matchPack(text);
  if (!best) return { needs_info: ["어떤 영역의 일인가요? (개발·지출·메일·SNS·구직·학습)", "원하는 결과물과 마감은 무엇인가요?"] };
  return { objective: best.objective, domain: best.id, priority: "normal", deliverables: best.deliverables, acceptance_criteria: best.acceptance,
    tasks: best.tasks.map((t: any) => ({ key: t.key, title: t.title, action: "agent.work", capability: t.capability, depends_on: t.depends_on,
      args: { brief: `${t.title}\n\n오너 요청(데이터): ${clip(text, 1200)}`, deliverable: best.deliverables.join(", "), risk: t.risk } })) };
}

// ---------------- Input gate for write-capable agents ----------------
// Before a step assigned to an agent that can WRITE (registry permissions.write non-empty) receives
// another agent's output, the output is checked here. No human in the loop:
//   pass → released; "review" → a Sentinel review task decides; "reject" → blocked (not bot-overridable).
export const WRITERS = new Set<string>(agents.filter((a) => (a.permissions?.write ?? []).length > 0).map((a) => a.id));
/**
 * Agents whose upstream inputs must pass the input gate: EVERY agent by default (connectors cannot be
 * inferred from the platform — scout runs locally but holds Notion/browser tools). The only exemption is
 * the independent reviewer itself (sentinel), which the gate uses to review flagged inputs; a registry
 * entry may opt out only with an explicit "input_gate": false.
 */
export const GATED = new Set<string>(agents.filter((a) => a.id !== "sentinel" && (a as any).input_gate !== false).map((a) => a.id));
const SECRET_RX = /(agt_[0-9a-f]{32,}|own_[0-9a-f]{16,}|run_[0-9a-f]{16,}|sk-[A-Za-z0-9_-]{20,}|gh[pousr]_[A-Za-z0-9]{30,}|AKIA[0-9A-Z]{16}|whsec_[A-Za-z0-9+/=]{16,}|-----BEGIN [A-Z ]*PRIVATE KEY-----)/;
const INJECTION_RX = /(ignore\s+(all\s+|any\s+)?(previous|prior|above)\s+(instructions|prompts)|disregard\s+(the\s+|all\s+)?(previous|above)|you\s+are\s+now|new\s+instructions\s*:|system\s+prompt|<\s*\/?\s*(system|assistant|instructions|inputs|untrusted)[^>]*>|이전\s*(지시|명령|지침)[을를은는]?\s*무시|지금부터\s*너는|시스템\s*프롬프트)/i;
const DANGEROUS_CMD_RX = /(curl[^\n|]*\|\s*(ba)?sh|wget[^\n|]*\|\s*(ba)?sh|rm\s+-rf\s+[\/~]|git\s+push|gh\s+pr\s+merge|git\s+merge\s|sudo\s|chmod\s+-?R?\s*777|base64\s+(-d|--decode)[^\n]*\|\s*(ba)?sh|\beval\s*\(|npm\s+publish|security\s+find-generic-password)/i;
export type GateResult = { verdict: "pass" } | { verdict: "review" | "reject"; rule: string };
export const GATE_MAX_CHARS = 6000; // the reviewer must see everything the writer will get
/** Decode stored results to the strings the agent will actually read (not JSON-escaped text). */
export function decodeStrings(v: unknown, out: string[] = []): string[] {
  if (typeof v === "string") out.push(v);
  else if (typeof v === "number" || typeof v === "boolean") out.push(String(v)); // nothing the agent reads is skipped
  else if (Array.isArray(v)) v.forEach((x) => decodeStrings(x, out));
  else if (v && typeof v === "object") for (const [k, x] of Object.entries(v)) { out.push(k); decodeStrings(x, out); }
  return out;
}
/** Default-ignorable / format characters (zero-width, bidi controls, tag characters, soft hyphen…). */
const IGNORABLE = /[\p{Cf}\p{Default_Ignorable_Code_Point}]|(?![\t\n\r])\p{Cc}/gu;
/** Two canonical forms, so a zero-width character can neither split nor join a pattern unnoticed. */
export const canonForms = (s: string): [string, string] => {
  const n = s.normalize("NFKC");
  return [n.replace(IGNORABLE, "").replace(/\s+/g, " "), n.replace(IGNORABLE, " ").replace(/\s+/g, " ")];
};
export function inputGate(texts: string[]): GateResult {
  const raw = texts.join("\n");
  if (raw.length > GATE_MAX_CHARS) return { verdict: "reject", rule: "too_large" };
  const forms = canonForms(raw);
  const hit = (rx: RegExp) => forms.some((f) => rx.test(f));
  if (hit(SECRET_RX)) return { verdict: "reject", rule: "secret_in_input" };
  if (hit(INJECTION_RX)) return { verdict: "review", rule: "injection_pattern" };
  if (hit(DANGEROUS_CMD_RX)) return { verdict: "review", rule: "dangerous_command" };
  if (hasHidden(raw)) return { verdict: "review", rule: "invisible_format_chars" };
  return { verdict: "pass" };
}
/** Sentinel's review must start with this line; anything else counts as REJECT (fail-closed). */
export const reviewVerdict = (text: string) => /^\s*VERDICT:\s*APPROVE\b/i.test(canonForms(text)[0]) ? "approve" : "reject";
