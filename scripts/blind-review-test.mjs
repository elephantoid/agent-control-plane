#!/usr/bin/env node
// Canary check for the blind reviewer input: fake claim_task payloads (shape of agentClaim in cloud/src/index.ts)
// carry a marker in every proposal/conclusion field; none of it may reach the reviewer. Offline, no ACP server.
// Usage: node scripts/blind-review-test.mjs
import { reviewerInput, isHandoff, reviewVerdict, quoteFound, keepQuoted, prepareReview, maskedShare, MAX_MASKED_SHARE, MAX_INPUT_BYTES, MAX_INPUT_DEPTH, inputBytes, inputDepth, serializeInput } from "./lib/blind-review.mjs";
import { redactText, residualSecrets } from "./lib/redact.mjs";
const CANARY = "CANARY-PROPOSAL-7f3", FIRST = "CANARY-FIRST-PASS-7f3", LEASE = "lse_CANARY_LEASE";
let pass = 0, fail = 0;
const ok = (name, cond) => { cond ? pass++ : fail++; if (!cond) console.log("FAIL ", name); };
const has = (o, s) => JSON.stringify(o).includes(s);

const handoff = {
  id: "tsk_fake1", title: `${CANARY} 원인은 캐시 만료다, 롤백을 추천 — 근거 정리`, action: "agent.work", state: "leased", step: "handoff-1",
  args: { brief: `${CANARY} 원인은 캐시 만료다. 롤백을 추천한다.\n\n완료 기준: ${CANARY}`, deliverable: `${CANARY} 요약`,
    acceptance: [`${CANARY} 기준`], risk: "draft", capability: "analysis", request_id: null,
    handoff_from: "tsk_prev", handoff_by: "forge", handoff_depth: 1, origin_task: "tsk_prev" },
  brief_origin: "agent_handoff", rules: "RULES-OK read-only analysis.",
  inputs: [{ step: "s1", from: "forge", result: { text: `${CANARY} 결론: 캐시 만료. 추천: 롤백.` } }],
  result: { text: FIRST }, approval_view: { effect: CANARY }, approved_effect: { effect: CANARY },
  lease_token: LEASE, attempt_id: "att_CANARY",
};
const h = reviewerInput(handoff);
ok("handoff: no proposal canary", !has(h, CANARY));
ok("handoff: no first-pass result", !has(h, FIRST));
ok("handoff: no lease/attempt", !has(h, LEASE) && !has(h, "att_CANARY"));
ok("handoff: rules kept", has(h, "RULES-OK"));
ok("handoff: work_order withheld", h.work_order === null);

// B1: a handoff title is proposer text. Topic is empty unless owner-side text is supplied.
ok("B1 handoff title injection: topic empty", h.topic === "");
ok("B1 handoff topic from owner-side text", reviewerInput(handoff, { ownerTopic: "OWNER-TOPIC 접속 로그 분석" }).topic === "OWNER-TOPIC 접속 로그 분석");

// Handoff whose proposer is unknown or blank: fail closed, no inputs.
ok("handoff without handoff_by: no inputs",
  reviewerInput({ ...handoff, args: { ...handoff.args, handoff_by: undefined } }).inputs.length === 0);
ok("handoff_by blank: no inputs",
  reviewerInput({ ...handoff, args: { ...handoff.args, handoff_by: "  " } }).inputs.length === 0);

// brief_origin missing/forged/variant: args.handoff_by/handoff_from still mark it a handoff.
for (const [name, bo] of [["missing", undefined], ["forged owner", "owner"], ["case variant", "Agent_Handoff"], ["planner", "planner"]]) {
  const t = { ...handoff, brief_origin: bo };
  ok(`brief_origin ${name}: still handoff`, isHandoff(t));
  ok(`brief_origin ${name}: no canary`, !has(reviewerInput(t), CANARY));
}
ok("only handoff_from set: handoff", isHandoff({ brief_origin: "owner", args: { handoff_from: "tsk_p" } }));

// Proposer id variants (case, space, agent: prefix) are still the proposer.
for (const from of ["Forge", "forge ", "agent:forge"]) {
  ok(`proposer from '${from}' dropped`, !has(reviewerInput({ ...handoff, inputs: [{ step: "s1", from, result: CANARY }] }), CANARY));
}

// Planner chain: owner-derived brief and upstream raw data are the material; own result still withheld.
const planner = {
  ...handoff, title: "TITLE-OK 지난주 결제 로그", args: { brief: "BRIEF-OK 지난주 결제 로그를 분석하라", deliverable: "표", risk: "read_only", request_id: "req_1", plan_source: "rules" },
  brief_origin: "planner", inputs: [{ step: "collect", from: "scout", result: { text: "RAW-OK 로그 발췌" } }],
  result: { text: FIRST },
};
const p = reviewerInput(planner);
ok("planner: title is topic", p.topic === "TITLE-OK 지난주 결제 로그");
ok("planner: brief kept", has(p, "BRIEF-OK"));
ok("planner: upstream raw input kept", has(p, "RAW-OK"));
ok("planner: no first-pass result / proposal canary", !has(p, FIRST) && !has(p, CANARY));

// M6: input items are whitelisted per key, not spread.
const m6 = reviewerInput({ ...planner, inputs: [{ step: "collect", from: "scout", result: "raw", summary: CANARY, proposal: CANARY, recommendation: CANARY }] });
ok("M6: extra input-item keys dropped", !has(m6, CANARY) && Object.keys(m6.inputs[0]).sort().join() === "from,result,step");

// Reviewer verdict: empty output, Claude fallback and malformed results are "2차 리뷰 없음".
ok("verdict: empty text", reviewVerdict({ backend: "antigravity", model: "gemini-4-carbon", text: "" }).reason === "빈 출력");
ok("verdict: whitespace text", reviewVerdict({ backend: "antigravity", model: "gemini-4-carbon", text: " \n\t" }).reason === "빈 출력");
ok("verdict: missing text", reviewVerdict({ backend: "codex", model: "gpt-6.2-sol" }).reason === "빈 출력");
ok("verdict: claude backend", reviewVerdict({ backend: "claude", model: "sonnet", text: "x" }).reason === "Claude 폴백");
ok("verdict: claude model via agy", reviewVerdict({ backend: "antigravity", model: "claude-sonnet-5-5", text: "x" }).reason === "Claude 폴백");
ok("verdict: null", reviewVerdict(null).ok === false);
ok("verdict: gemini ok", reviewVerdict({ backend: "antigravity", model: "gemini-4-carbon", text: "발견 1" }).ok === true);

// Quote check: present verbatim in the allow-list text (work order + input results), long enough, not rules/topic.
const material = reviewerInput(planner);
ok("quote: real substring", quoteFound("RAW-OK 로그 발췌", material));
ok("quote: whitespace-collapsed match", quoteFound("  RAW-OK   로그\n발췌 ", material));
ok("quote: fabricated", !quoteFound("로그에 503 오류 120건", material));
ok("quote: empty", !quoteFound("", material));
ok("quote: blank", !quoteFound("   \n", material));
ok("quote: non-string", !quoteFound(null, material) && !quoteFound(42, material));
ok("quote: shorter than MIN_QUOTE (12) does not count", !quoteFound("로그 발췌", material) && !quoteFound("5", material));
ok("quote: rules text does not count", !quoteFound("RULES-OK read-only analysis.", { ...material, inputs: [{ result: "RULES-OK read-only analysis. 그리고 원자료" }] }));
ok("quote: topic text does not count", !quoteFound("TITLE-OK 지난주 결제 로그", { ...material, inputs: [{ result: "TITLE-OK 지난주 결제 로그 원문" }] }));
const kq = keepQuoted([{ claim: "a", quote: "RAW-OK 로그 발췌" }, { claim: "b", quote: "" }, { claim: "c" }, { claim: "d", quote: "지어낸 인용 문장입니다 정말로" }], material);
ok("keepQuoted: only quoted-and-present findings", kq?.kept?.length === 1 && kq.kept[0].claim === "a" && kq.dropped === 3);

// B2/X2: a handoff's material is task.handoff_source only: the chain root's owner brief and tool outputs (kind "tool").
const withSource = { ...handoff, handoff_source: { task_id: "tsk_prev", origin_task: "tsk_root", origin_title: "OWNER-TOPIC 접속 로그 분석",
  brief: { task_id: "tsk_root", brief_origin: "owner", text: "OWNER-BRIEF-RAW 지난주 접속 로그: 503 x120, 02:00-02:10" },
  inputs: [{ task_id: "tsk_t", step: "collect", from: null, kind: "tool", result: { text: "RAW-SRC 503 x120 로그 발췌" } },
    { step: "s0", from: "sentinel", result: { text: `${CANARY} LEAK-RESULT 결론: 캐시 만료` } },
    { step: "s0", from: "sentinel", kind: "agent", result: { text: `${CANARY} LEAK-RESULT` } }] } };
const ws = reviewerInput(withSource);
ok("X2: owner brief of the chain root reaches the reviewer", has(ws, "OWNER-BRIEF-RAW") && ws.inputs[0].step === "brief" && ws.inputs[0].from === "owner");
ok("X2: tool outputs reach the reviewer", has(ws, "RAW-SRC") && ws.inputs.length === 2);
ok("X2: entries not marked kind=tool (any agent result in the chain) dropped", !has(ws, CANARY) && !has(ws, "LEAK-RESULT"));
ok("X2: task.inputs (the proposer's result) never used on a handoff", !has(reviewerInput({ ...withSource, inputs: [{ step: "s", from: "x", result: "TASK-INPUT-RAW" }] }), "TASK-INPUT-RAW"));
for (const bo of ["planner_llm", "agent_handoff", "", undefined])
  ok(`X2: brief with brief_origin ${bo} dropped`, !has(reviewerInput({ ...withSource, handoff_source: { ...withSource.handoff_source, brief: { ...withSource.handoff_source.brief, brief_origin: bo } } }), "OWNER-BRIEF-RAW"));
ok("X2: depth-1 with only the owner brief is enough to review", prepareReview({ ...withSource, handoff_source: { ...withSource.handoff_source, inputs: [] } }).ok === true);
ok("B2: topic from handoff_source.origin_title", ws.topic === "OWNER-TOPIC 접속 로그 분석");
ok("B2: ownerTopic overrides origin_title", reviewerInput(withSource, { ownerTopic: "X" }).topic === "X");
ok("B2: handoff_source ignored on non-handoff tasks", !has(reviewerInput({ ...planner, handoff_source: withSource.handoff_source }), "RAW-SRC"));

// prepareReview: 원자료 없음 / 비밀 제거 실패 / masking counts.
ok("prepare: handoff with no source → 원자료 없음", prepareReview(handoff).reason === "원자료 없음");
const pr = prepareReview({ ...planner, inputs: [{ step: "collect", from: "scout", result: { text: "RAW-OK 로그 담당자 연락처 kim@example.com, 010-1234-5678" } }] });
ok("prepare: masks and counts", pr.ok && pr.redacted_total === 2 && pr.redactions.email === 1 && pr.redactions.phone === 1
  && !has(pr.input, "kim@example.com") && has(pr.input, "[REDACTED:email]"), JSON.stringify(pr));
const leak = prepareReview({ ...planner, inputs: [{ step: "c", from: "scout", result: "-----BEGIN " + "PRIVATE KEY-----\nMIIE" + "x".repeat(24) }] });
ok("prepare: residual secret → 비밀 제거 실패, nothing to send", !leak.ok && leak.reason === "비밀 제거 실패" && leak.input === null);
const opaque = prepareReview({ ...planner, inputs: [{ step: "c", from: "scout", result: "blob " + Buffer.from("x-secret: hunter2hunter2hunter2").toString("base64") }] });
ok("prepare: unknown high-entropy blob → 비밀 제거 실패 (fail closed)", !opaque.ok && opaque.reason === "비밀 제거 실패");
// a result masked almost whole leaves the second review nothing to read: not sent, and not recorded as reviewed
// (the routine writes "2차 리뷰 없음: 입력이 거의 가려짐"); the tail-masking rule itself is unchanged
{ const one = (result) => prepareReview({ title: "t", args: { brief: "b" }, rules: "", inputs: [{ step: "tool", from: "tool", result }] });
  const NEAR = "입력이 거의 가려짐";
  const cut = one('[{"number":101,"title":"fix a","state":"OPEN"},{"number":102,' + "\n… output truncated");
  ok("near-empty: cut JSON list masked from the cut to the end → 입력이 거의 가려짐, nothing to send", !cut.ok && cut.reason === NEAR && cut.input === null && cut.masked_share >= MAX_MASKED_SHARE);
  const half = one("The range [0, 10) is half-open.\n" + "Step ok. ".repeat(60));
  ok("near-empty: an unclosed bracket in prose masking the rest → 입력이 거의 가려짐", !half.ok && half.reason === NEAR);
  const lone = one("password: hunter2hunter2");
  ok("near-empty: a result that is only a secret → 입력이 거의 가려짐 (no counts lost)", !lone.ok && lone.reason === NEAR && lone.redacted_total === 1);
  const some = one("deploy ok\npassword: hunter2hunter2\nservice restarted on host web-1, 3 workers up, health green");
  ok("near-empty: a result that keeps most of its content is sent, with masked_share", some.ok && some.masked_share > 0 && some.masked_share < 0.5, JSON.stringify(some.masked_share));
  const clean = one("build finished in 3 minutes, 42 tests green");
  ok("near-empty: nothing masked → share 0, sent", clean.ok && clean.masked_share === 0);
  ok("near-empty: the topic and work order do not dilute the share (material only)", maskedShare({ topic: "x".repeat(500), inputs: [{ result: "abcd" }] }, { topic: "x".repeat(500), inputs: [{ result: "[REDACTED:secret]" }] }) === 1);
  ok("near-empty: keys count as content, masks do not", Math.abs(maskedShare({ inputs: [{ result: { name: "a", value: "bbbb" } }] }, { inputs: [{ result: { name: "a", value: "[REDACTED:secret]" } }] }) - 4 / 14) < 1e-9);
  ok("near-empty: threshold is 0.9", MAX_MASKED_SHARE === 0.9); }

// Input limit (Atlas 2027-01-02, N1): UTF-8 bytes of the serialized reviewer input (JSON.stringify of the whitelisted
// input, keys, quotes and nulls included), checked before masking, and again on the masked input that is sent; over it
// nothing is sent ("입력 과대"). O is the fixed overhead of an empty input, so a brief of L - O ASCII bytes is exactly L.
{
  const L = MAX_INPUT_BYTES, task = (brief, inputs = []) => ({ id: "tsk_lim", title: "t", args: { brief }, rules: "", inputs });
  const O = inputBytes(reviewerInput(task("")));
  ok("limit: a fixed 12 KiB", L === 12 * 1024);
  const at = prepareReview(task("a".repeat(L - O))), over = prepareReview(task("a".repeat(L - O + 1)));
  ok("limit: input equal to the limit passes", at.ok === true && at.input_bytes === L, JSON.stringify({ ok: at.ok, b: at.input_bytes }));
  ok("limit: one byte over → 입력 과대, nothing masked or sent", over.ok === false && over.reason === "입력 과대" && over.input === null
    && over.redacted_total === 0 && over.input_bytes === L + 1 && over.limit === L);
  // multibyte: 가 is 3 bytes, so it is counted in bytes, not characters
  const n = Math.floor((L - O) / 3), ko = "가".repeat(n) + "a".repeat(L - O - 3 * n);
  ok("limit: Korean counted in bytes, equal passes", inputBytes(reviewerInput(task(ko))) === L && ko.length < L / 2 && prepareReview(task(ko)).ok === true);
  ok("limit: Korean one byte over is 입력 과대 (by bytes, not characters)", prepareReview(task(ko + "a")).reason === "입력 과대");
  // every byte of the serialized input counts: input rows with their keys, quotes and nulls, not only the strings
  const big = prepareReview(task("", [{ step: "s", from: "f", result: { text: "x".repeat(L), password: "hunter2hunter2" } }]));
  ok("limit: input results count; over-limit output holds no raw material", big.reason === "입력 과대" && !JSON.stringify(big).includes("hunter2"));
  ok("limit: inputBytes is the serialized size (keys, quotes, commas, nulls)", inputBytes({ ab: "가", n: 12, z: null }) === Buffer.byteLength('{"ab":"가","n":12,"z":null}'));
  const rows = Array.from({ length: 400 }, () => ({ step: null, from: null, result: null }));
  const empty = prepareReview(task("", rows));
  ok("limit: structure alone (null rows) counts, so it cannot carry an unbounded send", empty.reason === "입력 과대" && empty.input_bytes > L, JSON.stringify({ r: empty.reason, b: empty.input_bytes }));
  const escaped = prepareReview(task("\n".repeat(Math.ceil((L - O) / 2) + 1)));
  ok("limit: escapes count as sent (\\n is 2 bytes in JSON)", escaped.reason === "입력 과대");
  // a mask can be longer than what it replaces: the masked input is checked too (a@b.co → [REDACTED:email])
  const grow = "a@b.co ".repeat(Math.floor((L - O) / 7));
  const g = prepareReview(task(grow));
  ok("limit: raw under the limit but the masked input over it → 입력 과대, nothing sent", inputBytes(reviewerInput(task(grow))) <= L && g.ok === false
    && g.reason === "입력 과대" && g.input === null && g.sent_bytes > L, JSON.stringify({ r: g.reason, b: g.input_bytes, s: g.sent_bytes }));
  ok("limit: an ok result reports the sent size", at.sent_bytes === inputBytes(at.input));
  ok("limit: the limit check and the write share one serializer", inputBytes(at.input) === Buffer.byteLength(serializeInput(at.input)) && serializeInput(at.input) === JSON.stringify(at.input));
  // the worst masking input (a keyword repeated with no separator) at the limit: each pass well under 1 s
  // (the limit was chosen so it measures under 0.5 s; docs "입력 상한"), so a slow machine still passes
  for (const [name, w] of [["pwd", "pwd"], ["password", "password"], ["apikey", "apikey"], ["<password", "<password"]]) {
    const v = w.repeat(L).slice(0, L - O);
    let t0 = performance.now(); redactText(v); const tr = performance.now() - t0;
    t0 = performance.now(); residualSecrets(v); const ts = performance.now() - t0;
    ok(`limit: worst input ${name}×, ${L - O} bytes: redactText ${tr.toFixed(0)} ms and residualSecrets ${ts.toFixed(0)} ms each < 1000 ms`, tr < 1000 && ts < 1000);
  }
}

// Nesting limit (N2): deeper input is "입력 과대" before anything walks it (no RangeError), and nothing is sent.
{
  const D = MAX_INPUT_DEPTH, task = (result) => ({ id: "tsk_dep", title: "t", args: { brief: "" }, rules: "", inputs: [{ step: "s", from: "f", result }] });
  const nest = (k, leaf = "hunter2hunter2") => { let x = leaf; for (let i = 0; i < k; i++) x = [x]; return x; };
  const base = inputDepth(reviewerInput(task("x"))); // raw object → inputs → row
  const at = prepareReview(task(nest(D - base))), over = prepareReview(task(nest(D - base + 1)));
  ok("depth: a fixed limit of 64", D === 64 && base === 3);
  ok("depth: input at the limit is walked (masked, not 입력 과대)", at.reason !== "입력 과대", JSON.stringify({ r: at.reason }));
  ok("depth: one level over → 입력 과대, nothing sent", over.ok === false && over.reason === "입력 과대" && over.input === null && over.input_depth === D + 1 && over.depth_limit === D);
  let deep, err = null;
  try { deep = prepareReview(task(nest(2000))); } catch (e) { err = e; }
  ok("depth: 2000 levels → 입력 과대, no RangeError, no raw material", err === null && deep.reason === "입력 과대" && !JSON.stringify(deep).includes("hunter2"), String(err));
  const o = {}; let c = o; for (let i = 0; i < 5000; i++) { c.a = {}; c = c.a; }
  ok("depth: 5000 nested objects → 입력 과대", prepareReview(task(o)).reason === "입력 과대");
  ok("depth: inputDepth stops counting past the limit", inputDepth(nest(100000), D) === D + 1);
  // the tool result itself: 61 levels (64 less the 3-level wrapper), as a value and as JSON text alike
  const r61 = prepareReview(task(nest(61))), r62 = prepareReview(task(nest(62)));
  const j61 = prepareReview(task(JSON.stringify(nest(61)))), j62 = prepareReview(task(JSON.stringify(nest(62))));
  const j6k = prepareReview(task(JSON.stringify(nest(3000))));
  ok("depth: a tool result may nest 61 levels; 62 → 입력 과대", r61.ok === true && r62.reason === "입력 과대", JSON.stringify([r61.reason, r62.reason]));
  ok("depth: a JSON-text result the same: 61 ok, 62 and 3000 → 입력 과대, no raw material", j61.ok === true && j62.reason === "입력 과대" && j6k.reason === "입력 과대"
    && j62.input === null && !JSON.stringify(j6k).includes("hunter2"), JSON.stringify([j61.reason, j62.reason, j6k.reason]));
}

// Quotes are checked against the masked material; a first-pass quote of PII matches once masked, a mask alone does not.
ok("quote: masked quote matches masked material", quoteFound("RAW-OK 로그 담당자 연락처 [REDACTED:email]", pr.input));
ok("quote: raw PII quote matches masked material", quoteFound("RAW-OK 로그 담당자 연락처 kim@example.com", pr.input));
ok("quote: a mask token alone is not a quote", !quoteFound("[REDACTED:email]", pr.input) && !quoteFound("담당 [REDACTED:email], [REDACTED:phone]", pr.input));
ok("quote: raw PII absent from masked material", !JSON.stringify(pr.input).includes("kim@example.com"));

// CLI, end to end with a stub reviewer (never a provider). Ports Sentinel's drive-4b.sh / drive-cli.sh: a blocked
// prepare never reaches the reviewer; an ok one sends only masked text; the reviewer folder holds nothing but input.json;
// inbox files are per task, so overlapping runs never consume each other's files (Sentinel 4-a), and the inbox must be
// 0700 (4-b); stale folders are swept (4-c).
{
  const fs = await import("node:fs"), os = await import("node:os");
  const { execFileSync, execFile } = await import("node:child_process");
  const SCRIPT = new URL("./blind-review.mjs", import.meta.url).pathname;
  const home = fs.mkdtempSync(os.tmpdir() + "/br-home-"), log = `${home}/stub.log`, stub = `${home}/ai`;
  fs.writeFileSync(stub, `#!/usr/bin/env node
const fs = require("fs"); const a = process.argv.slice(2); const f = a[a.indexOf("--file") + 1];
fs.appendFileSync(${JSON.stringify(log)}, JSON.stringify({ argv: a, cwd: process.cwd(), ls: fs.readdirSync(process.cwd()), file: fs.readFileSync(f, "utf8") }) + "\\n");
process.stdout.write(JSON.stringify(process.env.STUB_OUT ? JSON.parse(process.env.STUB_OUT) : { backend: "antigravity", model: "gemini-4-carbon",
  text: JSON.stringify([{ claim: "503 급증", quote: "RAW-SRC 503 x120 로그 발췌" }, { claim: "지어냄", quote: "없는 문장입니다 정말로요" }]) }));
`, { mode: 0o755 });
  const env = { ...process.env, AGENTD_HOME: home, BLIND_REVIEW_AI: stub };
  const inbox = `${home}/blind-review`;
  const cli = (args, extra = {}) => { try { return JSON.parse(execFileSync(process.execPath, [SCRIPT, ...args],
    { encoding: "utf8", env: { ...env, ...extra }, stdio: ["ignore", "pipe", "ignore"] })); } catch { return {}; } };
  const cliAsync = (args) => new Promise((res) => execFile(process.execPath, [SCRIPT, ...args], { encoding: "utf8", env }, (e, so) => res((() => { try { return JSON.parse(so); } catch { return {}; } })())));
  const calls = () => fs.existsSync(log) ? fs.readFileSync(log, "utf8").trim().split("\n").filter(Boolean).map((l) => JSON.parse(l)) : [];
  const T = withSource.id; // tsk_fake1
  const own = "own_" + "1b".repeat(16), hook = "https://hooks.slack" + ".com/services/T00000000/B00000000/" + "X".repeat(24);
  const secretSource = { ...withSource.handoff_source, inputs: [...withSource.handoff_source.inputs,
    { step: "logs", from: null, kind: "tool", result: { text: `owner ${own} hook ${hook} {"password": "hunter2hunter2"}` } }] };

  // 4-b: the inbox must be 0700 and the caller's; `inbox` makes (or tightens) it.
  fs.mkdirSync(inbox, { recursive: true, mode: 0o755 }); fs.chmodSync(inbox, 0o755);
  fs.writeFileSync(`${inbox}/claim-${T}.json`, JSON.stringify({ task: withSource }));
  const p0 = cli(["prepare", T]);
  ok("4-b: prepare stops when the inbox is not 0700", p0.ok === false && p0.reason === "inbox 권한", JSON.stringify(p0));
  ok("4-b: the stopped prepare removes its own claim (no lease_token left in a 0755 folder)", !fs.existsSync(`${inbox}/claim-${T}.json`) && p0.claim_removed === true);
  // another task's claim and a symlinked claim are left alone; review/finish never delete claims
  fs.writeFileSync(`${inbox}/claim-other.json`, "{}"); fs.writeFileSync(`${home}/target.json`, "KEEP");
  fs.symlinkSync(`${home}/target.json`, `${inbox}/claim-${T}.json`);
  const p0b = cli(["prepare", T]);
  ok("4-b: a symlinked claim is not followed or removed, other tasks' claims stay", p0b.reason === "inbox 권한" && p0b.claim_removed === false
    && fs.lstatSync(`${inbox}/claim-${T}.json`).isSymbolicLink() && fs.readFileSync(`${home}/target.json`, "utf8") === "KEEP" && fs.existsSync(`${inbox}/claim-other.json`));
  fs.unlinkSync(`${inbox}/claim-${T}.json`); fs.unlinkSync(`${inbox}/claim-other.json`);
  fs.writeFileSync(`${inbox}/claim-${T}.json`, "{}");
  ok("4-b: review and finish stop on the 0755 inbox without touching the claim", cli(["review", T, home]).reason === "inbox 권한"
    && cli(["finish", T]).reason === "inbox 권한" && fs.existsSync(`${inbox}/claim-${T}.json`));
  ok("4-b: inbox command tightens the inbox to 0700", cli(["inbox"]).ok === true && (fs.statSync(inbox).mode & 0o777) === 0o700);
  fs.unlinkSync(`${inbox}/claim-${T}.json`);
  ok("CLI: prepare without a task_id is refused", cli(["prepare"]).ok === false && cli(["finish"]).ok === false);

  fs.writeFileSync(`${inbox}/claim-${T}.json`, JSON.stringify({ task: { ...withSource, handoff_source: secretSource } }));
  const p1 = cli(["prepare", T]);
  const sent = p1.dir && fs.existsSync(`${p1.dir}/input.json`) ? fs.readFileSync(`${p1.dir}/input.json`, "utf8") : "";
  ok("CLI prepare: ok, inbox claim consumed", p1.ok === true && !fs.existsSync(`${inbox}/claim-${T}.json`), JSON.stringify(p1));
  ok("CLI prepare: folder is 0700 and holds only input.json (+ marker)", !!p1.dir && (fs.statSync(p1.dir).mode & 0o777) === 0o700
    && fs.readdirSync(p1.dir).sort().join() === ".acp-blind-review,input.json");
  ok("CLI prepare: input.json is exactly the measured send (file size = sent_bytes, compact, no indentation)",
    p1.sent_bytes > 0 && fs.statSync(`${p1.dir}/input.json`).size === p1.sent_bytes && !sent.includes("\n"), JSON.stringify({ s: p1.sent_bytes, f: p1.dir && fs.statSync(`${p1.dir}/input.json`).size }));
  ok("CLI prepare: no canary, lease, first pass or raw secret in the file", sent.includes("RAW-SRC") && ![CANARY, LEASE, FIRST, own, hook, "hunter2"].some((x) => sent.includes(x)));
  ok("CLI review: without first file → 1차 결과 없음, reviewer not called", cli(["review", T, p1.dir]).reason === "1차 결과 없음" && calls().length === 0);
  fs.writeFileSync(`${inbox}/first-${T}.json`, JSON.stringify([{ claim: "f1", quote: "OWNER-BRIEF-RAW 지난주 접속 로그" }, { claim: "f2", quote: `${CANARY} 원인은 캐시 만료다` }]));
  const rv = cli(["review", T, p1.dir]);
  const c = calls();
  ok("CLI review: reviewer called once with the fixed argv", c.length === 1 && c[0].argv[0] === "review-blind" && c[0].argv[1] === "--json" && c[0].argv[3] === `${p1.dir}/input.json`);
  ok("CLI review: reviewer cwd is the prepare folder, nothing but input.json to read", c.length > 0 && c[0].cwd === p1.dir && c[0].ls.sort().join() === ".acp-blind-review,input.json");
  ok("CLI review: attachment has no raw secret", c.length > 0 && ![own, hook, "hunter2", LEASE].some((x) => c[0].file.includes(x)));
  ok("CLI review: first file consumed before the reviewer ran", !fs.existsSync(`${inbox}/first-${T}.json`));
  ok("CLI review: second-pass quotes checked", rv.ok === true && rv.second?.kept?.length === 1 && rv.second.dropped === 1, JSON.stringify(rv));
  ok("CLI review: first-pass quotes checked against the reviewer material, not the claim", rv.first?.kept?.length === 1 && rv.first.kept[0].claim === "f1" && rv.first.dropped === 1);
  fs.writeFileSync(`${inbox}/first-${T}.json`, "[]");
  ok("CLI review: empty reviewer output → 빈 출력", cli(["review", T, p1.dir], { STUB_OUT: JSON.stringify({ backend: "antigravity", model: "g", text: "  " }) }).reason === "빈 출력");
  fs.writeFileSync(`${inbox}/first-${T}.json`, "[]");
  ok("CLI review: non-JSON findings → 형식 오류", cli(["review", T, p1.dir], { STUB_OUT: JSON.stringify({ backend: "antigravity", model: "g", text: "그냥 글" }) }).reason === "형식 오류");
  fs.writeFileSync(`${inbox}/first-${T}.json`, "[]");
  ok("CLI review: failing reviewer → 실패", cli(["review", T, p1.dir], { BLIND_REVIEW_AI: "/nonexistent/ai" }).reason === "실패");
  ok("CLI review: refuses the folder under another task id", cli(["review", "tsk_other", p1.dir]).reason === "실패");

  const before = calls().length;
  fs.writeFileSync(`${inbox}/claim-${T}.json`, JSON.stringify({ task: { ...withSource, handoff_source: { ...secretSource, inputs: [{ kind: "tool", result: "-----BEGIN PRIVATE KEY-----\nMIIEv" + "Q".repeat(60) }] } } }));
  const tmpBefore = fs.readdirSync(os.tmpdir()).filter((n) => n.startsWith("acp-blind-")).length;
  const p2 = cli(["prepare", T]);
  ok("CLI prepare: residual secret → 비밀 제거 실패, no folder, claim consumed", p2.ok === false && p2.reason === "비밀 제거 실패" && !p2.dir
    && fs.readdirSync(os.tmpdir()).filter((n) => n.startsWith("acp-blind-")).length === tmpBefore && !fs.existsSync(`${inbox}/claim-${T}.json`));
  const callsBig = calls().length, tmpBig = fs.readdirSync(os.tmpdir()).filter((n) => n.startsWith("acp-blind-")).length;
  fs.writeFileSync(`${inbox}/claim-${T}.json`, JSON.stringify({ task: { ...withSource, handoff_source: { ...secretSource, inputs: [{ kind: "tool", result: "가".repeat(MAX_INPUT_BYTES / 3) + " password: hunter2hunter2" }] } } }));
  const pBig = cli(["prepare", T]);
  ok("CLI prepare: over the input limit → 입력 과대, no folder, no reviewer call, claim consumed", pBig.ok === false && pBig.reason === "입력 과대" && !pBig.dir
    && pBig.input_bytes > MAX_INPUT_BYTES && pBig.limit === MAX_INPUT_BYTES && calls().length === callsBig && !JSON.stringify(pBig).includes("hunter2")
    && fs.readdirSync(os.tmpdir()).filter((n) => n.startsWith("acp-blind-")).length === tmpBig && !fs.existsSync(`${inbox}/claim-${T}.json`), JSON.stringify(pBig));
  const callsNear = calls().length, tmpNear = fs.readdirSync(os.tmpdir()).filter((n) => n.startsWith("acp-blind-")).length;
  fs.writeFileSync(`${inbox}/claim-${T}.json`, JSON.stringify({ task: { ...withSource, handoff_source: { inputs: [{ kind: "tool", result: "password: hunter2hunter2" }] } } }));
  const pNear = cli(["prepare", T]);
  ok("CLI prepare: result masked almost whole → 입력이 거의 가려짐 with masked_share, no folder, no reviewer call, claim consumed", pNear.ok === false && pNear.reason === "입력이 거의 가려짐" && !pNear.dir
    && typeof pNear.masked_share === "number" && pNear.masked_share >= MAX_MASKED_SHARE
    && calls().length === callsNear && !JSON.stringify(pNear).includes("hunter2") && fs.readdirSync(os.tmpdir()).filter((n) => n.startsWith("acp-blind-")).length === tmpNear
    && !fs.existsSync(`${inbox}/claim-${T}.json`), JSON.stringify(pNear));
  let deepResult = "hunter2hunter2"; for (let i = 0; i < 2000; i++) deepResult = [deepResult];
  fs.writeFileSync(`${inbox}/claim-${T}.json`, JSON.stringify({ task: { ...withSource, handoff_source: { ...secretSource, inputs: [{ kind: "tool", result: deepResult }] } } }));
  const pDeep = cli(["prepare", T]);
  ok("CLI prepare: 2000-deep input → one JSON line 입력 과대 (no stack trace), no folder, no reviewer call, claim consumed", pDeep.ok === false
    && pDeep.reason === "입력 과대" && pDeep.input_depth > pDeep.depth_limit && !pDeep.dir && calls().length === callsBig && !JSON.stringify(pDeep).includes("hunter2")
    && fs.readdirSync(os.tmpdir()).filter((n) => n.startsWith("acp-blind-")).length === tmpBig && !fs.existsSync(`${inbox}/claim-${T}.json`), JSON.stringify(pDeep));
  fs.writeFileSync(`${inbox}/claim-${T}.json`, JSON.stringify({ task: { ...withSource, id: "tsk_zzz" } }));
  ok("CLI prepare: claim for another task id → 실패, consumed", cli(["prepare", T]).detail === "claim is for another task" && !fs.existsSync(`${inbox}/claim-${T}.json`));
  fs.writeFileSync(`${inbox}/claim-tsk_fake1.json`, JSON.stringify({ task: { ...handoff, id: "tsk_fake1" } }));
  ok("CLI prepare: 원자료 없음", cli(["prepare", "tsk_fake1"]).reason === "원자료 없음" && calls().length === before);
  ok("CLI review: refuses a folder prepare did not make", cli(["review", T, home]).reason === "실패" && calls().length === before);

  // 4-a: two overlapping runs (tasks A and B) in the same inbox. Each prepare gets its own claim; neither run's
  // first pass or finish touches the other's files.
  const A = "tsk_aaaaaaaa", Bt = "tsk_bbbbbbbb";
  const mk = (id, topic) => ({ task: { ...withSource, id, handoff_source: { ...withSource.handoff_source, origin_title: topic } } });
  fs.writeFileSync(`${inbox}/claim-${A}.json`, JSON.stringify(mk(A, "TOPIC-A")));
  fs.writeFileSync(`${inbox}/claim-${Bt}.json`, JSON.stringify(mk(Bt, "TOPIC-B")));
  const [pa, pb] = await Promise.all([cliAsync(["prepare", A]), cliAsync(["prepare", Bt])]);
  const topic = (p) => p.dir ? JSON.parse(fs.readFileSync(`${p.dir}/input.json`, "utf8")).topic : null;
  ok("4-a: overlapping prepares each get their own task", pa.ok && pb.ok && topic(pa) === "TOPIC-A" && topic(pb) === "TOPIC-B", JSON.stringify([pa, pb]));
  fs.writeFileSync(`${inbox}/first-${A}.json`, JSON.stringify([{ claim: "a", quote: "OWNER-BRIEF-RAW 지난주 접속 로그" }]));
  fs.writeFileSync(`${inbox}/first-${Bt}.json`, JSON.stringify([{ claim: "b", quote: "OWNER-BRIEF-RAW 지난주 접속 로그" }]));
  const ra = cli(["review", A, pa.dir]);
  ok("4-a: review of A consumes only A's first pass", ra.first?.kept?.[0]?.claim === "a" && fs.existsSync(`${inbox}/first-${Bt}.json`));
  fs.writeFileSync(`${inbox}/claim-${Bt}.json`, JSON.stringify(mk(Bt, "TOPIC-B2")));
  ok("4-a: finish of A leaves B's inbox files and folder alone", cli(["finish", A, pa.dir]).ok === true && !fs.existsSync(pa.dir)
    && fs.existsSync(`${inbox}/first-${Bt}.json`) && fs.existsSync(`${inbox}/claim-${Bt}.json`) && fs.existsSync(pb.dir));
  ok("4-a: finish of A refuses B's folder", cli(["finish", A, pb.dir]).ok === false && fs.existsSync(pb.dir));
  ok("4-a: finish of B removes B's files and folder", cli(["finish", Bt, pb.dir]).ok === true && !fs.existsSync(pb.dir)
    && !fs.existsSync(`${inbox}/first-${Bt}.json`) && !fs.existsSync(`${inbox}/claim-${Bt}.json`));
  // lock: a lock held by a dead process is stale and taken over; a live one makes the command wait, then fail
  fs.writeFileSync(`${inbox}/.lock`, "999999");
  ok("lock: a dead holder's lock is taken over", cli(["finish", A]).ok === true && !fs.existsSync(`${inbox}/.lock`));

  // 4-c: folders and inbox files older than 2 h are swept by the next prepare
  const stale = fs.mkdtempSync(os.tmpdir() + "/acp-blind-"); fs.writeFileSync(`${stale}/.acp-blind-review`, "tsk_old");
  const oldT = new Date(Date.now() - 3 * 3600 * 1000);
  fs.utimesSync(`${stale}/.acp-blind-review`, oldT, oldT);
  fs.writeFileSync(`${inbox}/claim-tsk_old.json`, "{}"); fs.utimesSync(`${inbox}/claim-tsk_old.json`, oldT, oldT);
  const fresh = fs.mkdtempSync(os.tmpdir() + "/acp-blind-"); fs.writeFileSync(`${fresh}/.acp-blind-review`, "tsk_new");
  fs.writeFileSync(`${inbox}/claim-${T}.json`, JSON.stringify({ task: withSource }));
  const p3 = cli(["prepare", T]);
  ok("4-c: stale folder and inbox file swept, fresh folder kept", p3.ok && !fs.existsSync(stale) && !fs.existsSync(`${inbox}/claim-tsk_old.json`) && fs.existsSync(fresh), JSON.stringify(p3));
  cli(["finish", T, p3.dir]); cli(["finish", "tsk_new", fresh]);

  const foreign = fs.mkdtempSync(os.tmpdir() + "/acp-blind-"); // right name, no marker
  const f1 = cli(["finish", T, foreign]);
  ok("CLI finish: refuses a folder without the marker", f1.ok === false && fs.existsSync(foreign));
  fs.rmSync(foreign, { recursive: true, force: true });
  fs.writeFileSync(`${inbox}/first-${T}.json`, "[]");
  const f2 = p1.dir ? cli(["finish", T, p1.dir]) : {};
  ok("CLI finish: removes the prepare folder and that task's inbox files", f2.ok === true && !fs.existsSync(p1.dir) && !fs.existsSync(`${inbox}/first-${T}.json`));
  ok("CLI: no --stdin path any more", cli(["prepare", "--stdin"]).ok === false);
  for (const n of fs.readdirSync(os.tmpdir())) if (n.startsWith("acp-blind-")) { const d = `${os.tmpdir()}/${n}`; try { const m = fs.readFileSync(`${d}/.acp-blind-review`, "utf8"); if (m.startsWith("tsk_")) fs.rmSync(d, { recursive: true, force: true }); } catch {} }
  fs.rmSync(home, { recursive: true, force: true });
}

console.log(`# ${pass} passed, ${fail} failed`); process.exit(fail ? 1 : 0);
