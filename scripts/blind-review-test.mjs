#!/usr/bin/env node
// Canary check for the blind reviewer input: fake claim_task payloads (shape of agentClaim in cloud/src/index.ts)
// carry a marker in every proposal/conclusion field; none of it may reach the reviewer. Offline, no ACP server.
// Usage: node scripts/blind-review-test.mjs
import { reviewerInput, isHandoff, reviewVerdict, quoteFound, keepQuoted, prepareReview } from "./lib/blind-review.mjs";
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

// Quote check: present verbatim in material, not blank.
const material = reviewerInput(planner);
ok("quote: real substring", quoteFound("로그 발췌", material));
ok("quote: whitespace-collapsed match", quoteFound("  RAW-OK   로그\n발췌 ", material));
ok("quote: fabricated", !quoteFound("로그에 503 오류 120건", material));
ok("quote: empty", !quoteFound("", material));
ok("quote: blank", !quoteFound("   \n", material));
ok("quote: non-string", !quoteFound(null, material) && !quoteFound(42, material));
const kept = keepQuoted([{ claim: "a", quote: "RAW-OK" }, { claim: "b", quote: "" }, { claim: "c" }, { claim: "d", quote: "지어낸 인용" }], material);
ok("keepQuoted: only quoted-and-present findings", kept.length === 1 && kept[0].claim === "a");

// B2: a handoff's raw material comes from task.handoff_source (the proposer's own upstream inputs, set by the server).
const withSource = { ...handoff, handoff_source: { task_id: "tsk_prev", origin_task: "tsk_root", origin_title: "OWNER-TOPIC 접속 로그 분석",
  inputs: [{ step: "collect", from: "scout", result: { text: "RAW-SRC 503 x120 로그 발췌" } }, { step: "s0", from: "forge", result: { text: `${CANARY} 제안자 이전 결론` } }] } };
const ws = reviewerInput(withSource);
ok("B2: handoff_source raw inputs reach the reviewer", has(ws, "RAW-SRC") && ws.inputs.length === 1);
ok("B2: proposer-authored entries in handoff_source still dropped", !has(ws, CANARY));
ok("B2: topic from handoff_source.origin_title", ws.topic === "OWNER-TOPIC 접속 로그 분석");
ok("B2: ownerTopic overrides origin_title", reviewerInput(withSource, { ownerTopic: "X" }).topic === "X");
ok("B2: handoff_source ignored on non-handoff tasks", !has(reviewerInput({ ...planner, handoff_source: withSource.handoff_source }), "RAW-SRC"));

// prepareReview: 원자료 없음 / 비밀 제거 실패 / masking counts.
ok("prepare: handoff with no source inputs → 원자료 없음", prepareReview(handoff).reason === "원자료 없음");
const pr = prepareReview({ ...planner, inputs: [{ step: "collect", from: "scout", result: { text: "RAW-OK 담당 kim@example.com, 010-1234-5678" } }] });
ok("prepare: masks and counts", pr.ok && pr.redacted_total === 2 && pr.redactions.email === 1 && pr.redactions.phone === 1
  && !has(pr.input, "kim@example.com") && has(pr.input, "[REDACTED:email]"), JSON.stringify(pr));
const leak = prepareReview({ ...planner, inputs: [{ step: "c", from: "scout", result: "-----BEGIN " + "PRIVATE KEY-----\nMIIE" + "x".repeat(24) }] });
ok("prepare: residual secret → 비밀 제거 실패, nothing to send", !leak.ok && leak.reason === "비밀 제거 실패" && leak.input === null);

// Quotes are checked against the masked material; a first-pass quote of PII matches once masked.
ok("quote: masked quote matches masked material", quoteFound("담당 [REDACTED:email]", pr.input));
ok("quote: raw PII quote matches masked material", quoteFound("담당 kim@example.com", pr.input));
ok("quote: raw PII absent from masked material", !JSON.stringify(pr.input).includes("kim@example.com"));

// CLI smoke (no network): prepare writes only the masked reviewer input; verdict maps an empty ai result.
{
  const { mkdtempSync, writeFileSync, readFileSync, existsSync } = await import("node:fs");
  const { execFileSync } = await import("node:child_process");
  const dir = mkdtempSync((await import("node:os")).tmpdir() + "/br-");
  writeFileSync(`${dir}/claim.json`, JSON.stringify({ task: { ...withSource, inputs: [...withSource.inputs ?? []] } }));
  const cli = (...a) => JSON.parse(execFileSync(process.execPath, [new URL("./blind-review.mjs", import.meta.url).pathname, ...a], { encoding: "utf8" }));
  const p1 = cli("prepare", `${dir}/claim.json`, `${dir}/in.json`);
  const sent = existsSync(`${dir}/in.json`) ? readFileSync(`${dir}/in.json`, "utf8") : "";
  ok("CLI prepare: ok and written", p1.ok === true && sent.includes("RAW-SRC"));
  ok("CLI prepare: no canary, lease or first pass in the file", !sent.includes(CANARY) && !sent.includes(LEASE) && !sent.includes(FIRST));
  writeFileSync(`${dir}/claim2.json`, JSON.stringify({ task: handoff }));
  const p2 = cli("prepare", `${dir}/claim2.json`, `${dir}/in2.json`);
  ok("CLI prepare: 원자료 없음, no file", p2.ok === false && p2.reason === "원자료 없음" && !existsSync(`${dir}/in2.json`));
  writeFileSync(`${dir}/ai.json`, JSON.stringify({ backend: "antigravity", model: "gemini-4-carbon", text: "   " }));
  ok("CLI verdict: 빈 출력", cli("verdict", `${dir}/ai.json`).reason === "빈 출력");
  ok("CLI verdict: missing file → 실패", cli("verdict", `${dir}/none.json`).reason === "실패");
  writeFileSync(`${dir}/f.json`, JSON.stringify([{ claim: "a", quote: "RAW-SRC 503" }, { claim: "b", quote: "없는 문장" }]));
  const q = cli("quotes", `${dir}/f.json`, `${dir}/in.json`);
  ok("CLI quotes: keeps quoted, drops the rest", q.kept.length === 1 && q.dropped === 1);
  (await import("node:fs")).rmSync(dir, { recursive: true, force: true });
}

console.log(`# ${pass} passed, ${fail} failed`); process.exit(fail ? 1 : 0);
