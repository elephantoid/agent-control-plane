#!/usr/bin/env node
// Canary check for the blind reviewer input: fake claim_task payloads (shape of agentClaim in cloud/src/index.ts)
// carry a marker in every proposal/conclusion field; none of it may reach the reviewer. Offline, no ACP server.
// Usage: node scripts/blind-review-test.mjs
import { reviewerInput, isHandoff, reviewVerdict, quoteFound, keepQuoted } from "./lib/blind-review.mjs";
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

console.log(`# ${pass} passed, ${fail} failed`); process.exit(fail ? 1 : 0);
