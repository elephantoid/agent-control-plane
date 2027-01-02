#!/usr/bin/env node
// Canary check for the blind reviewer input: fake claim_task payloads (shape of agentClaim in cloud/src/index.ts)
// carry a marker in every proposal/conclusion field; none of it may reach the reviewer. Offline, no ACP server.
// Usage: node scripts/blind-review-test.mjs
import { reviewerInput } from "./lib/blind-review.mjs";
const CANARY = "CANARY-PROPOSAL-7f3", FIRST = "CANARY-FIRST-PASS-7f3", LEASE = "lse_CANARY_LEASE";
let pass = 0, fail = 0;
const ok = (name, cond) => { cond ? pass++ : fail++; if (!cond) console.log("FAIL ", name); };

const handoff = {
  id: "tsk_fake1", title: "결제 실패율 급증 원인 분석", action: "agent.work", state: "leased", step: "handoff-1",
  args: { brief: `${CANARY} 원인은 캐시 만료다. 롤백을 추천한다.\n\n완료 기준: ${CANARY}`, deliverable: `${CANARY} 요약`,
    acceptance: [`${CANARY} 기준`], risk: "draft", capability: "analysis", request_id: null,
    handoff_from: "tsk_prev", handoff_by: "forge", handoff_depth: 1, origin_task: "tsk_prev" },
  brief_origin: "agent_handoff", rules: "RULES-OK read-only analysis.",
  inputs: [{ step: "s1", from: "forge", result: { text: `${CANARY} 결론: 캐시 만료. 추천: 롤백.` } }],
  result: { text: FIRST }, approval_view: { effect: CANARY }, approved_effect: { effect: CANARY },
  lease_token: LEASE, attempt_id: "att_CANARY",
};
const h = JSON.stringify(reviewerInput(handoff));
ok("handoff: no proposal canary", !h.includes(CANARY));
ok("handoff: no first-pass result", !h.includes(FIRST));
ok("handoff: no lease/attempt", !h.includes(LEASE) && !h.includes("att_CANARY"));
ok("handoff: topic kept", h.includes("결제 실패율 급증 원인 분석"));
ok("handoff: rules kept", h.includes("RULES-OK"));
ok("handoff: work_order withheld", reviewerInput(handoff).work_order === null);

// Handoff whose proposer is unknown: fail closed, no inputs.
ok("handoff without handoff_by: no inputs",
  reviewerInput({ ...handoff, args: { ...handoff.args, handoff_by: undefined } }).inputs.length === 0);

// Planner chain: owner-derived brief and upstream raw data are the material; own result still withheld.
const planner = {
  ...handoff, args: { brief: "BRIEF-OK 지난주 결제 로그를 분석하라", deliverable: "표", risk: "read_only", request_id: "req_1", plan_source: "rules" },
  brief_origin: "planner", inputs: [{ step: "collect", from: "scout", result: { text: "RAW-OK 로그 발췌" } }],
  result: { text: FIRST },
};
const p = JSON.stringify(reviewerInput(planner));
ok("planner: brief kept", p.includes("BRIEF-OK"));
ok("planner: upstream raw input kept", p.includes("RAW-OK"));
ok("planner: no first-pass result / proposal canary", !p.includes(FIRST) && !p.includes(CANARY));

console.log(`# ${pass} passed, ${fail} failed`); process.exit(fail ? 1 : 0);
