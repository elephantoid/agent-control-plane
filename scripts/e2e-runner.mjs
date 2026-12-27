#!/usr/bin/env node
// End-to-end: real `agentd runner` binary <-> ledger (wrangler dev DO or workers.dev).
// Covers: round trip, path allowlist, offline hold, reconnect without duplicate execution,
// concurrent runners, crash mid-execution -> outcome_unknown, approval resume.
// Usage: node scripts/e2e-runner.mjs BASE_URL
import { readFileSync } from "node:fs";
import { homedir } from "node:os";
import { execFileSync, spawnSync, spawn } from "node:child_process";

const BASE = (process.argv[2] || "http://127.0.0.1:8787").replace(/\/$/, "");
const BIN = new URL("../target/debug/agentd", import.meta.url).pathname;
const REPO = new URL("..", import.meta.url).pathname.replace(/\/$/, "");
const C = JSON.parse(readFileSync(`${homedir()}/.agentd/credentials.json`, "utf8"));
let pass = 0, fail = 0;
const ok = (n, c, x = "") => { c ? pass++ : fail++; console.log(`${c ? "PASS" : "FAIL"}  ${n}${c ? "" : "  " + x}`); };
const api = async (m, p, b) => {
  const r = await fetch(BASE + p, { method: m, headers: { authorization: `Bearer ${C.owner_token}`, "content-type": "application/json" }, body: b ? JSON.stringify(b) : undefined });
  return r.json();
};
const add = async (action, title, args = {}) => (await api("POST", "/api/v1/tasks", { action, title, args })).task;
const get = async (id) => (await api("GET", `/api/v1/tasks`)).tasks.find((t) => t.id === id);
const env = { ...process.env, AGENTD_REPOS: REPO, RUST_LOG: "warn" };
const runOnce = (url = BASE, extra = {}) => spawnSync(BIN, ["runner", "--url", url, "--once"], { env: { ...env, ...extra }, encoding: "utf8", timeout: 120000 });

// 1. round trip with allowlisted read-only actions
const tEcho = await add("smoke.echo", "e2e echo", { text: "hello from phone" });
const tSys = await add("smoke.sysinfo", "e2e sysinfo");
const tRepo = await add("smoke.repo_status", "e2e repo status", { path: REPO });
const tEsc = await add("smoke.repo_status", "e2e path escape", { path: "/etc" });
const tOrca = await add("orca.status", "e2e orca status (read-only)");
const r1 = runOnce();
ok("runner exits cleanly after draining queue", r1.status === 0, r1.stderr?.slice(-300));
const [a, b, c, d, e] = await Promise.all([tEcho, tSys, tRepo, tEsc, tOrca].map((t) => get(t.id)));
ok("echo round trip succeeded", a.state === "succeeded" && a.result?.echo === "hello from phone");
ok("sysinfo succeeded", b.state === "succeeded" && /Darwin/.test(b.result?.stdout || ""));
ok("repo_status inside allowlist succeeded", c.state === "succeeded" && /## /.test(c.result?.stdout || ""), JSON.stringify(c.result));
ok("repo_status outside allowlist failed closed", d.state === "failed" && d.result?.error === "path_outside_allowlist", JSON.stringify(d.result));
ok("orca.status minimised output", e.state === "succeeded" && typeof e.result?.runtime_state === "string" && !JSON.stringify(e.result).includes("token"), JSON.stringify(e.result));

// 2. cloud offline: runner must not execute, tasks stay queued in cloud
const tOff = await add("smoke.echo", "queued while runner offline", { text: "later" });
const rOff = runOnce("http://127.0.0.1:9");
ok("runner with unreachable cloud returns without executing", rOff.status === 0 && /cloud unavailable/.test(rOff.stderr || rOff.stdout), rOff.stderr?.slice(-200));
ok("task stays queued while runner offline", (await get(tOff.id)).state === "queued");

// 3. reconnect + concurrent duplicate polling: each task executes exactly once
const tDup = await add("smoke.echo", "dup polling", { text: "once" });
await Promise.all([0, 1].map(() => new Promise((res) => spawn(BIN, ["runner", "--url", BASE, "--once"], { env, stdio: "ignore" }).on("exit", res))));
const off2 = await get(tOff.id), dup2 = await get(tDup.id);
ok("after reconnect queued task executed", off2.state === "succeeded");
ok("concurrent runners: single attempt per task", dup2.state === "succeeded" && dup2.version === 4, `version=${dup2.version}`);

// 4. crash mid-execution -> outcome_unknown on restart, never re-executed
const tCrash = await add("smoke.echo", "crash mid-execution", { text: "boom" });
const rc = runOnce(BASE, { AGENTD_CRASH_AFTER_START: "1" });
ok("simulated crash exit 99", rc.status === 99, `status=${rc.status}`);
ok("cloud shows running during crash window", (await get(tCrash.id)).state === "running");
const rr = runOnce();
const cr = await get(tCrash.id);
ok("restart recovery -> outcome_unknown, not re-run", cr.state === "outcome_unknown" && cr.result?.reason === "runner_restart_mid_execution", JSON.stringify(cr));

// 5. native approval round trip
const tAp = await add("smoke.approval_demo", "approval round trip");
runOnce();
const w = await get(tAp.id);
ok("approval_demo pauses at waiting_approval", w.state === "waiting_approval");
const ap = (await api("GET", "/api/v1/tasks")).approvals.find((x) => x.task_id === tAp.id);
const dr = await api("POST", "/api/v1/decisions", { task_id: tAp.id, kind: "approve", nonce: ap.nonce, attempt_id: ap.attempt_id, args_digest: ap.args_digest });
ok("owner approval -> queued", dr.task?.state === "queued");
runOnce();
const fin = await get(tAp.id);
ok("resumed only after approval and succeeded", fin.state === "succeeded" && /one-shot approval/.test(fin.result?.demo || ""));

// 6. local journal evidence
const j = execFileSync("sqlite3", [`${homedir()}/.agentd/journal.db`, "SELECT count(*) FROM outbox WHERE sent=0; SELECT count(*) FROM inflight;"], { encoding: "utf8" }).trim().split("\n");
ok("outbox drained and no inflight leftovers", j[0] === "0" && j[1] === "0", j.join(","));
console.log(`\n# ${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
