#!/usr/bin/env node
// Dashboard pure-logic regression tests (no server, no DOM). Runs the `ui-logic:begin … ui-logic:end` block of
// cloud/src/ui/client.js.txt in Node and checks the numbers the glance bar shows.
// Usage: node scripts/ui-logic-test.mjs
import { readFileSync } from "node:fs";

const src = readFileSync(new URL("../cloud/src/ui/client.js.txt", import.meta.url), "utf8");
const m = src.match(/\/\* ui-logic:begin[\s\S]*?\*\/([\s\S]*?)\/\* ui-logic:end \*\//);
if (!m) { console.log("FAIL ui-logic block markers not found in client.js.txt"); process.exit(1); }
const L = new Function(m[1] + "\nreturn { isGateHold, stClass, taskTally, signalTally };")();

let pass = 0, fail = 0;
const ok = (name, cond, info = "") => { cond ? pass++ : fail++; console.log(`${cond ? "ok  " : "FAIL"} ${name}${!cond && info ? " — " + info : ""}`); };
const eq = (name, got, want) => ok(name, JSON.stringify(got) === JSON.stringify(want), `got ${JSON.stringify(got)}, want ${JSON.stringify(want)}`);

// 1) input_gate holds are owner work (warn), not "막힌 작업" (danger). Reasons as written by cloud/src/index.ts.
const GATE = ["input_gate:rejected:secret_like", "input_gate:rejected:no_independent_reviewer:url", "input_gate:review:rv_123", "input_gate:rejected:bot:sentinel"];
for (const r of GATE) {
  eq(`stClass(blocked, ${r}) = warn`, L.stClass("blocked", r), "warn");
  ok(`isGateHold(blocked, ${r})`, L.isGateHold("blocked", r));
}
ok("passed gate is not a hold", !L.isGateHold("blocked", "input_gate:passed:rule|digest=ab") && !L.isGateHold("queued", "input_gate:passed:rule|digest=ab"));
ok("gate reason on a non-blocked task is not a hold", !L.isGateHold("queued", "input_gate:review:rv_1"));
eq("other blocked reasons stay danger", L.stClass("blocked", "dependency_failed"), "danger");
eq("blocked without reason stays danger", L.stClass("blocked", null), "danger");
eq("failed stays danger", L.stClass("failed", ""), "danger");
eq("approval_required stays warn", L.stClass("blocked", "approval_required:x"), "warn");
eq("manual_required stays warn", L.stClass("blocked", "manual_required:x"), "warn");
eq("outcome_unknown stays unknown", L.stClass("outcome_unknown", ""), "unknown");

// Fixture: one task of each kind. Before the fix the gate task counted as danger (stuck=3 with owner also counting it).
const tasks = [
  { state: "blocked", reason: "input_gate:rejected:secret_like" },
  { state: "blocked", reason: "input_gate:review:rv_9" },
  { state: "blocked", reason: "dependency_failed" },
  { state: "failed", reason: "" },
  { state: "outcome_unknown", reason: "" },
  { state: "running", reason: "" },
  { state: "queued", reason: "input_gate:passed:rule|digest=x" },
  { state: "cancelled", reason: "" },
];
eq("taskTally: gate holds excluded from danger", L.taskTally(tasks), { danger: 2, unknown: 1, info: 1, queued: 1 });
// No task is in both "막힌 작업" (danger|unknown) and the gate inbox kind.
ok("no task is both stuck and a gate inbox item", tasks.every((t) => {
  const k = L.stClass(t.state, t.reason); return !((k === "danger" || k === "unknown") && L.isGateHold(t.state, t.reason)); }));

// 2) "에이전트 신호 n/m": disabled agents are not in the denominator (nor the numerator).
const agents = [
  { id: "forge", enabled: true, live: true },
  { id: "sentinel", enabled: true, live: false },
  { id: "gemini", enabled: false, live: true },  // manual agent that happened to check in
  { id: "dot", enabled: false, live: false },
];
eq("signalTally excludes enabled:false", L.signalTally(agents, (a) => a.live), { live: 1, total: 2, manual: 2 });
eq("signalTally all enabled", L.signalTally(agents.slice(0, 2), (a) => a.live), { live: 1, total: 2, manual: 0 });
eq("signalTally empty", L.signalTally([], () => true), { live: 0, total: 0, manual: 0 });

// Real registry: the denominator equals the number of enabled agents in config/agents.json.
{ const reg = JSON.parse(readFileSync(new URL("../config/agents.json", import.meta.url), "utf8"));
  const list = Array.isArray(reg) ? reg : reg.agents || Object.values(reg);
  const enabled = list.filter((a) => a.enabled).length;
  const t = L.signalTally(list, () => true);
  ok("registry: denominator = enabled agents", t.total === enabled && t.total + t.manual === list.length, JSON.stringify({ t, enabled, all: list.length })); }

// 3) Markup regressions for the other nits (static checks on the shipped client).
ok("inbox rows are native buttons (no div role=button)", !/role: "button"/.test(src) && /el\("button", \{ type: "button", class: "list-row/.test(src));
ok("inbox rows keep aria-current for the open item", /class: "list-row[^\n]*"aria-current": sel \? "true" : null/.test(src));
ok("inbox filter uses the shared gate predicate", /else if \(isGateHold\(t\.state, reason\)\)/.test(src));
ok("roster is wrapped with a scroll cue", /class: "table-scroll"/.test(src) && /scrollEdges/.test(src));

console.log(`\n# ${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
