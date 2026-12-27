// Same-origin mobile dashboard. All task data is rendered via textContent (never innerHTML).
export const DASHBOARD_HTML = `<!doctype html>
<html lang="ko"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Agent Control Plane</title>
<style>
:root{--bg:#0f1115;--card:#181b22;--fg:#e6e8ee;--mut:#8b93a7;--ok:#3fb950;--warn:#d29922;--bad:#f85149;--acc:#58a6ff}
*{box-sizing:border-box}body{margin:0;font:15px/1.45 -apple-system,system-ui,sans-serif;background:var(--bg);color:var(--fg)}
header{position:sticky;top:0;background:var(--bg);padding:12px 14px;border-bottom:1px solid #262a33;display:flex;gap:8px;align-items:center}
header h1{font-size:16px;margin:0;flex:1}main{padding:12px;max-width:720px;margin:auto}
.card{background:var(--card);border-radius:10px;padding:12px;margin-bottom:10px}
input,select,textarea,button{font:inherit;color:var(--fg);background:#0b0d11;border:1px solid #2d3240;border-radius:8px;padding:9px;width:100%}
button{background:#1f6feb;border:0;font-weight:600;width:auto;padding:9px 14px}button.sec{background:#30363d}button.bad{background:#b62324}
.row{display:flex;gap:8px;flex-wrap:wrap;margin-top:8px}.mut{color:var(--mut);font-size:13px}
.st{display:inline-block;padding:1px 8px;border-radius:99px;font-size:12px;background:#30363d}
.st.succeeded{background:#1a3d24;color:var(--ok)}.st.failed,.st.blocked,.st.outcome_unknown{background:#3d1a1a;color:var(--bad)}
.st.waiting_approval,.st.waiting_input{background:#3d321a;color:var(--warn)}.st.running,.st.leased{background:#1a2b3d;color:var(--acc)}
pre{white-space:pre-wrap;word-break:break-all;font-size:12px;background:#0b0d11;padding:8px;border-radius:6px;max-height:160px;overflow:auto}
.hidden{display:none}
</style></head><body>
<header><h1>Agent Control Plane <span class="mut">v0.1</span></h1><button id="refresh" class="sec">↻</button><button id="logout" class="sec hidden">로그아웃</button></header>
<main>
<section id="login" class="card"><b>Owner 로그인</b>
<div id="totpBox"><p class="mut">인증 앱(Authy · Google Authenticator)의 6자리 코드</p>
<input id="totp" inputmode="numeric" autocomplete="one-time-code" pattern="[0-9]*" maxlength="6" placeholder="123456">
<div class="row"><button id="totpBtn">로그인</button><button id="useTok" class="sec">owner token 사용</button></div></div>
<div id="tokBox" class="hidden"><p class="mut">Owner token (비상용)</p>
<input id="tok" type="password" autocomplete="off" placeholder="owner token"><div class="row"><button id="loginBtn">로그인</button></div></div>
<p class="mut">세션: HttpOnly · Secure · SameSite=Strict 쿠키, 7일. 15분 내 10회 실패 시 잠금.</p><p id="loginErr" class="mut"></p></section>
<div id="app" class="hidden">
<section class="card"><b>Runner</b><div id="runners" class="mut"></div></section>
<section class="card"><b>새 태스크</b>
<select id="action"><option>smoke.echo</option><option>smoke.sysinfo</option><option>smoke.repo_status</option><option>orca.status</option><option>smoke.approval_demo</option></select>
<div class="row"><input id="title" placeholder="제목" maxlength="200"></div>
<div class="row"><select id="assignee"><option value="">배정: 자동 (아무 runner)</option></select></div>
<div class="row"><textarea id="args" rows="2" placeholder='args JSON, 예: {"text":"hi"}'>{}</textarea></div>
<div class="row"><button id="create">생성</button><span id="createMsg" class="mut"></span></div></section>
<section id="approvals"></section>
<section id="tasks"></section>
<details class="card"><summary><b>감사 로그</b> <span class="mut">(최근 30)</span></summary><div id="audit" class="mut"></div></details>
<p class="mut" id="updated"></p>
</div></main><script src="/app.js"></script></body></html>`;

export const DASHBOARD_JS = `"use strict";
const $ = (id) => document.getElementById(id);
let csrf = sessionStorage.getItem("acp_csrf") || "";
function el(tag, cls, text){ const e=document.createElement(tag); if(cls) e.className=cls; if(text!=null) e.textContent=String(text); return e; }
async function api(path, body){
  const opt = body ? {method:"POST", headers:{"content-type":"application/json","x-csrf-token":csrf}, body:JSON.stringify(body), credentials:"same-origin"} : {credentials:"same-origin"};
  const r = await fetch(path, opt); const j = await r.json().catch(()=>({}));
  if (r.status === 401) { showLogin(true); throw new Error("unauthorized"); }
  if (!r.ok) throw new Error(j.error || ("HTTP "+r.status));
  return j;
}
function showLogin(v){ $("login").classList.toggle("hidden", !v); $("app").classList.toggle("hidden", v); $("logout").classList.toggle("hidden", v); }
const ago = (t, now) => { const s = now - t; return s < 90 ? s+"초 전" : Math.round(s/60)+"분 전"; };
async function load(){
  const d = await api("/api/v1/tasks"); showLogin(false);
  const rn = $("runners"); rn.replaceChildren();
  if (!d.runners.length) rn.textContent = "등록된 runner 없음 (Mac 오프라인 시 접수만 가능)";
  d.runners.forEach(r => { const on = d.now - r.last_seen < 180; rn.append(el("div", "", (on?"🟢 ":"⚪ ") + r.id + " · last_seen " + ago(r.last_seen, d.now))); });
  const asel = $("assignee");
  if (asel.options.length === 1) {
    d.runners.forEach(r => { if (!r.id.startsWith("contract") && r.id !== "other") asel.append(new Option("배정: runner " + r.id, "runner:" + r.id)); });
    d.agents.forEach(a => asel.append(new Option("배정: " + a.id + " · " + a.role + (a.enabled ? "" : " (수동)"), a.id)));
  }
  const au = $("audit"); au.replaceChildren();
  (d.audit || []).forEach(x => au.append(el("div", "", new Date(x.at*1000).toLocaleTimeString() + " · " + x.actor + " · " + x.action + (x.task_id ? " · " + x.task_id.slice(0,12) : "") + (x.detail ? " · " + x.detail : ""))));
  const ap = $("approvals"); ap.replaceChildren();
  d.approvals.forEach(a => {
    const c = el("div","card"); c.append(el("b","", a.kind === "native_approval" ? "승인 요청" : "업무 질문"), el("div","mut", a.action+" · "+a.task_id), el("pre","",a.prompt||""), el("div","mut","digest "+a.args_digest.slice(0,16)+"… · 만료 "+new Date(a.expires_at*1000).toLocaleTimeString()));
    const row = el("div","row");
    const base = {task_id:a.task_id, nonce:a.nonce, attempt_id:a.attempt_id, args_digest:a.args_digest};
    if (a.kind === "native_approval") {
      const y = el("button","", "승인 (1회)"); y.onclick = () => decide({...base, kind:"approve"});
      const n = el("button","bad","거절"); n.onclick = () => decide({...base, kind:"deny"}); row.append(y, n);
    } else {
      const inp = el("input"); inp.placeholder = "답변"; const b = el("button","", "답변"); b.onclick = () => decide({...base, kind:"answer", answer: inp.value}); row.append(inp, b);
    }
    c.append(row); ap.append(c);
  });
  const ts = $("tasks"); ts.replaceChildren();
  d.tasks.forEach(t => {
    const c = el("div","card"); const h = el("div"); h.append(el("span","st "+t.state, t.state), document.createTextNode(" "), el("b","", t.title));
    c.append(h, el("div","mut", t.action + " · 배정 " + (t.assignee || "자동") + " · v" + t.version + " · " + ago(t.updated_at, d.now)));
    if (t.reason) c.append(el("div","mut","사유: "+t.reason));
    if (t.result) c.append(el("pre","", JSON.stringify(t.result, null, 1)));
    const row = el("div","row");
    if (["queued","leased","waiting_approval","waiting_input","outcome_unknown","blocked"].includes(t.state)) { const b = el("button","sec","취소"); b.onclick = () => decide({task_id:t.id, kind:"cancel"}); row.append(b); }
    if (t.state === "queued" || (t.state === "blocked" && String(t.reason || "").startsWith("manual_required:"))) {
      const sel = el("select"); sel.style.width = "auto";
      Array.from($("assignee").options).forEach(o => sel.append(new Option(o.text.replace("배정: ", ""), o.value)));
      sel.value = t.assignee || "";
      const b = el("button","sec","재배정"); b.onclick = () => decide({task_id:t.id, kind:"assign", assignee: sel.value || null});
      row.append(sel, b);
    }
    if (["failed","outcome_unknown"].includes(t.state)) { const b = el("button","sec","재시도(안전 작업만)"); b.onclick = () => decide({task_id:t.id, kind:"retry"}); row.append(b); }
    if (row.children.length) c.append(row);
    ts.append(c);
  });
  $("updated").textContent = "갱신 " + new Date().toLocaleTimeString() + " · 자동 60초";
}
async function decide(b){ try { await api("/api/v1/decisions", b); } catch(e) { alert(e.message); } load().catch(()=>{}); }
async function login(payload){
  try { const r = await fetch("/api/v1/login", {method:"POST", headers:{"content-type":"application/json"}, body:JSON.stringify(payload), credentials:"same-origin"});
    const j = await r.json(); if (!r.ok) throw new Error(j.error); csrf = j.csrf; sessionStorage.setItem("acp_csrf", csrf); $("tok").value=""; $("totp").value=""; $("loginErr").textContent=""; load(); }
  catch(e) { $("loginErr").textContent = "로그인 실패: " + e.message; }
}
$("loginBtn").onclick = () => login({token:$("tok").value});
$("totpBtn").onclick = () => login({totp:$("totp").value.trim()});
$("totp").addEventListener("input", (e) => { if (/^\d{6}$/.test(e.target.value)) login({totp:e.target.value}); });
$("useTok").onclick = () => { $("tokBox").classList.remove("hidden"); $("totpBox").classList.add("hidden"); };
fetch("/api/v1/login-methods").then(r => r.json()).then(m => { if (!m.totp) $("useTok").click(); }).catch(()=>{});
$("logout").onclick = async () => { await api("/api/v1/logout", {}).catch(()=>{}); sessionStorage.removeItem("acp_csrf"); showLogin(true); };
$("refresh").onclick = () => load().catch(()=>{});
$("create").onclick = async () => {
  let args; try { args = JSON.parse($("args").value || "{}"); } catch { $("createMsg").textContent = "args JSON 오류"; return; }
  try { const r = await api("/api/v1/tasks", {action:$("action").value, title:$("title").value || $("action").value, args, assignee: $("assignee").value || null}); $("createMsg").textContent = "생성: " + r.task.state; load(); }
  catch(e) { $("createMsg").textContent = e.message; }
};
setInterval(() => { if (!document.hidden) load().catch(()=>{}); }, 60000);
load().catch(() => showLogin(true));
`;
