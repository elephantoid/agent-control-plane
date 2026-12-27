// Thin edge for the Hybrid Agent Control Plane (protocol v1).
// One SQLite Durable Object ("ledger/main") is the single source of truth for
// task/run/approval/lease state. Worker only routes + serves the dashboard.
import { DurableObject } from "cloudflare:workers";
import SCHEMA from "../../migrations/0001_ledger.sql";
import SCHEMA_V2 from "../../migrations/0002_assignee_audit.sql";
import REGISTRY from "../../config/agents.json"; // single source of truth shared with src/ledger.rs
import { DASHBOARD_HTML, DASHBOARD_JS } from "./dashboard";

export interface Env {
  LEDGER: DurableObjectNamespace<Ledger>;
  OWNER_TOKEN: string;
  TOTP_SECRET?: string; // base32 (RFC 4648), optional; enables authenticator-app login
  RUNNER_TOKEN: string;
  RUNNER_ID?: string; // the runner identity bound to RUNNER_TOKEN (claims with another runner_id are refused)
  DAILY_REQUEST_CAP?: string;
}

const PROTOCOL = "v1";
const LEASE_SECS = 120;
const APPROVAL_TTL_SECS = 900;
const SESSION_SECS = 7 * 24 * 3600;
const LOGIN_MAX_FAILS = 10; // per LOGIN_WINDOW, global (single owner)
const LOGIN_WINDOW = 15 * 60;
const MAX_BODY = 16 * 1024;
// [name, safe_to_retry] — must match src/ledger.rs CAPABILITIES
const CAPABILITIES: Record<string, boolean> = {
  "smoke.echo": true, "smoke.sysinfo": true, "smoke.repo_status": true, "orca.status": true, "smoke.approval_demo": false,
};
const ALLOWED: Record<string, string[]> = {
  queued: ["leased", "cancelled"],
  leased: ["running", "queued", "cancelled", "outcome_unknown"],
  running: ["succeeded", "failed", "waiting_approval", "waiting_input", "outcome_unknown"],
  waiting_approval: ["queued", "failed", "cancelled"],
  waiting_input: ["queued", "cancelled"],
  outcome_unknown: ["queued", "cancelled"],
  failed: ["queued"],
  blocked: ["cancelled"],
};
const allowed = (f: string, t: string) => (ALLOWED[f] ?? []).includes(t);

/** null = any runner; "runner:<id>" = that runner; registry agent id = runnable only if enabled. */
function checkAssignee(a: unknown): { assignee: string | null; manual: string | null } {
  if (a === undefined || a === null || a === "") return { assignee: null, manual: null };
  if (typeof a !== "string") throw new HttpError(400, "assignee");
  if (a.startsWith("runner:")) {
    if (!/^runner:[A-Za-z0-9_-]{1,64}$/.test(a)) throw new HttpError(400, "assignee");
    return { assignee: a, manual: null };
  }
  const agent = (REGISTRY as any).agents.find((x: any) => x.id === a);
  if (!agent) throw new HttpError(400, "unknown assignee");
  return { assignee: a, manual: agent.enabled === true ? null : `manual_required:${a}` };
}
const splitSql = (sql: string) => sql.split(";").map((x) => x.replace(/--.*$/gm, "").trim()).filter(Boolean);

class HttpError extends Error { constructor(public status: number, msg: string) { super(msg); } }

const enc = new TextEncoder();
const hex = (b: ArrayBuffer) => [...new Uint8Array(b)].map((x) => x.toString(16).padStart(2, "0")).join("");
const sha256 = async (s: string) => hex(await crypto.subtle.digest("SHA-256", enc.encode(s)));
const rid = (p: string) => `${p}_${hex(crypto.getRandomValues(new Uint8Array(16)).buffer)}`;
const now = () => Math.floor(Date.now() / 1000);
function canon(v: unknown): string {
  if (Array.isArray(v)) return `[${v.map(canon).join(",")}]`;
  if (v && typeof v === "object") return `{${Object.keys(v).sort().map((k) => `${JSON.stringify(k)}:${canon((v as any)[k])}`).join(",")}}`;
  return JSON.stringify(v);
}
async function ctEq(a: string, b: string) {
  const [x, y] = [await sha256(a), await sha256(b)];
  let d = 0; for (let i = 0; i < x.length; i++) d |= x.charCodeAt(i) ^ y.charCodeAt(i);
  return d === 0 && x.length === y.length;
}
const SEC_HEADERS = {
  "content-security-policy": "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'",
  "x-content-type-options": "nosniff", "referrer-policy": "no-referrer", "cache-control": "no-store",
  "strict-transport-security": "max-age=31536000",
};
const json = (body: unknown, status = 200, extra: Record<string, string> = {}) =>
  new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json", ...SEC_HEADERS, ...extra } });

type Role = "owner" | "runner";

/** Rate-limit key: IPv4 as-is, IPv6 reduced to its /64 prefix. */
function clientKey(ip: string | null): string {
  if (!ip) return "local";
  if (!ip.includes(":")) return ip.slice(0, 15);
  const [head, tail] = ip.split("::");
  const h = head ? head.split(":") : [];
  const t = tail !== undefined ? (tail ? tail.split(":") : []) : [];
  const full = tail !== undefined ? [...h, ...Array(8 - h.length - t.length).fill("0"), ...t] : h;
  return full.slice(0, 4).map((x) => (parseInt(x || "0", 16) || 0).toString(16)).join(":") + "::/64";
}

// RFC 6238 TOTP (SHA-1, 6 digits, 30s), window ±1 step. Returns the matched step or null.
function b32decode(s: string): Uint8Array {
  const A = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  let bits = 0, val = 0; const out: number[] = [];
  for (const c of s.replace(/[=\s]/g, "").toUpperCase()) {
    const i = A.indexOf(c); if (i < 0) throw new Error("b32");
    val = (val << 5) | i; bits += 5;
    if (bits >= 8) { out.push((val >>> (bits - 8)) & 255); bits -= 8; }
  }
  return new Uint8Array(out);
}
async function totpAt(key: CryptoKey, step: number): Promise<string> {
  const msg = new ArrayBuffer(8); const v = new DataView(msg);
  v.setUint32(0, Math.floor(step / 2 ** 32)); v.setUint32(4, step >>> 0);
  const h = new Uint8Array(await crypto.subtle.sign("HMAC", key, msg));
  const o = h[19] & 15;
  const code = (((h[o] & 127) << 24) | (h[o + 1] << 16) | (h[o + 2] << 8) | h[o + 3]) % 1_000_000;
  return code.toString().padStart(6, "0");
}
async function totpMatch(secret: string, code: string, t: number): Promise<number | null> {
  if (!/^\d{6}$/.test(code)) return null;
  const key = await crypto.subtle.importKey("raw", b32decode(secret), { name: "HMAC", hash: "SHA-1" }, false, ["sign"]);
  const cur = Math.floor(t / 30);
  let hit: number | null = null;
  for (const s of [cur - 1, cur, cur + 1]) if (await ctEq(await totpAt(key, s), code)) hit = s; // no early exit
  return hit;
}

export class Ledger extends DurableObject<Env> {
  sql: SqlStorage;
  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env);
    this.sql = ctx.storage.sql;
    ctx.blockConcurrencyWhile(async () => {
      for (const stmt of splitSql(SCHEMA as string)) this.sql.exec(stmt);
      this.sql.exec("CREATE TABLE IF NOT EXISTS schema_meta(k TEXT PRIMARY KEY, v INTEGER NOT NULL)");
      const ver = this.one<any>("SELECT v FROM schema_meta WHERE k='version'")?.v ?? 1;
      if (ver < 2) ctx.storage.transactionSync(() => {
        for (const stmt of splitSql(SCHEMA_V2 as string)) this.sql.exec(stmt);
        this.sql.exec("INSERT OR REPLACE INTO schema_meta(k,v) VALUES('version',2)");
      });
      this.sql.exec("CREATE TABLE IF NOT EXISTS sessions(id_hash TEXT PRIMARY KEY, csrf TEXT NOT NULL, expires_at INTEGER NOT NULL)");
      this.sql.exec("CREATE TABLE IF NOT EXISTS usage(day TEXT PRIMARY KEY, n INTEGER NOT NULL)");
      this.sql.exec("CREATE TABLE IF NOT EXISTS login_fail(at INTEGER NOT NULL)");
      this.sql.exec("CREATE TABLE IF NOT EXISTS totp_used(step INTEGER PRIMARY KEY)");
    });
  }

  one<T = any>(q: string, ...b: any[]): T | null { const r = this.sql.exec(q, ...b).toArray(); return (r[0] as T) ?? null; }
  // rowsWritten also counts index writes; count affected rows via RETURNING instead.
  wrote(q: string, ...b: any[]) { return this.sql.exec(q + " RETURNING 1", ...b).toArray().length; }

  taskOut(r: any) {
    if (!r) return null;
    return { id: r.id, title: r.title, action: r.action, args: JSON.parse(r.args_json), args_digest: r.args_digest, state: r.state,
      reason: r.reason, attempt_id: r.attempt_id, lease_runner: r.lease_runner, lease_expires_at: r.lease_expires_at,
      version: r.version, assignee: r.assignee ?? null, result: r.result_json ? JSON.parse(r.result_json) : null, created_at: r.created_at, updated_at: r.updated_at };
  }
  peek(bucket: string): number { return this.one<any>("SELECT n FROM usage WHERE day=?", bucket)?.n ?? 0; }
  charge(bucket: string, cap: number) {
    this.sql.exec("INSERT INTO usage(day,n) VALUES(?,1) ON CONFLICT(day) DO UPDATE SET n=n+1", bucket);
    if ((this.one<any>("SELECT n FROM usage WHERE day=?", bucket)?.n ?? 0) > cap) throw new HttpError(429, "daily_cap");
  }
  audit(actor: string, action: string, taskId: string | null, detail: string, t: number) {
    this.sql.exec("INSERT INTO audit(at,actor,action,task_id,detail) VALUES(?,?,?,?,?)", t, actor, action, taskId, detail.slice(0, 300));
    // Retention per actor class, so anonymous login noise can only evict anonymous rows.
    const anon = actor === "anon";
    this.sql.exec(`DELETE FROM audit WHERE id IN (SELECT id FROM audit WHERE ${anon ? "actor='anon'" : "actor<>'anon'"}
      ORDER BY id DESC LIMIT -1 OFFSET ?)`, anon ? 2000 : 5000);
  }
  get(id: string) { return this.taskOut(this.one("SELECT * FROM tasks WHERE id=?", id)); }

  async auth(req: Request, url: URL): Promise<{ role: Role; viaCookie: boolean; csrf?: string } | null> {
    const a = req.headers.get("authorization");
    if (a?.startsWith("Bearer ")) {
      const t = a.slice(7);
      if (this.env.OWNER_TOKEN && (await ctEq(t, this.env.OWNER_TOKEN))) return { role: "owner", viaCookie: false };
      if (this.env.RUNNER_TOKEN && (await ctEq(t, this.env.RUNNER_TOKEN))) return { role: "runner", viaCookie: false };
      return null;
    }
    const m = /(?:^|;\s*)__Host-acp=([A-Za-z0-9_]+)/.exec(req.headers.get("cookie") ?? "");
    if (!m) return null;
    const s = this.one<any>("SELECT csrf, expires_at FROM sessions WHERE id_hash=?", await sha256(m[1]));
    if (!s || s.expires_at < now()) return null;
    return { role: "owner", viaCookie: true, csrf: s.csrf };
  }

  sweep(t: number) {
    this.sql.exec(`UPDATE tasks SET state='queued', lease_token=NULL, lease_runner=NULL, lease_expires_at=NULL,
      reason='lease_expired_before_start', version=version+1, updated_at=? WHERE state='leased' AND lease_expires_at < ?`, t, t);
    this.sql.exec(`UPDATE tasks SET state='outcome_unknown', lease_token=NULL, reason='lease_expired_while_running',
      version=version+1, updated_at=? WHERE state='running' AND lease_expires_at < ?`, t, t);
  }

  async fetch(req: Request): Promise<Response> {
    try { return await this.route(req); }
    catch (e) {
      if (e instanceof HttpError) return json({ error: e.message }, e.status);
      console.log("internal_error", (e as Error).name); // no request content logged
      return json({ error: "internal" }, 500);
    }
  }

  async route(req: Request): Promise<Response> {
    const url = new URL(req.url);
    const t = now();
    // Project-level low-volume caps (well under Workers Free 100k/day). The bucket is chosen from a
    // VALIDATED credential, so spoofed headers count as anonymous; login has its own bucket so
    // anonymous traffic cannot block the owner from signing in.
    const day = new Date().toISOString().slice(0, 10);
    const verified = await this.auth(req, url);
    this.sql.exec("DELETE FROM usage WHERE day < ?", day); // keep only today's counters
    // Login is rate-limited inside its handler (per client IP; a valid owner token is never capped).
    if (url.pathname !== "/api/v1/login") this.charge(verified ? day : `${day}:anon`, verified ? Number(this.env.DAILY_REQUEST_CAP ?? "20000") : 5000);

    if (req.method === "GET" && url.pathname === "/health") return json({ ok: true, protocol: PROTOCOL, mode: "hybrid" });
    const declared = req.headers.get("x-acp-protocol");
    if (declared !== null && declared !== PROTOCOL) throw new HttpError(400, "protocol_mismatch");

    let body: any = {};
    if (req.method === "POST") {
      const txt = await req.text();
      if (txt.length > MAX_BODY) throw new HttpError(413, "body_too_large");
      if (!(req.headers.get("content-type") ?? "").startsWith("application/json")) throw new HttpError(415, "json_only");
      try { body = JSON.parse(txt || "{}"); } catch { throw new HttpError(400, "bad_json"); }
      if (typeof body !== "object" || body === null || Array.isArray(body)) throw new HttpError(400, "bad_json");
    }

    if (req.method === "POST" && url.pathname === "/api/v1/login") {
      this.checkOrigin(req, url);
      // Brute-force guard for the 6-digit factor: the failure slot is reserved synchronously
      // (before any await) so concurrent requests cannot all pass the count check; it is released on success.
      // The 128-bit owner token is not locked, so the owner keeps a recovery path.
      let okLogin = false;
      let method = "none"; // set by the branch that actually verified
      const ld = new Date().toISOString().slice(0, 10);
      const loginKeys = { client: `${ld}:login:${clientKey(req.headers.get("cf-connecting-ip"))}`, all: `${ld}:login:all` };
      const tokenOk = typeof body.token === "string" && !!this.env.OWNER_TOKEN && (await ctEq(body.token, this.env.OWNER_TOKEN));
      if (!tokenOk) {
        // CF-Connecting-IP is set by Cloudflare's edge (client-supplied values are overwritten).
        // Daily caps on FAILED non-token logins: per client (IPv4, or IPv6 /64) and global.
        // Both are only read here; they are incremented together after a failure, so requests
        // refused by one cap never consume the other, and successful logins consume nothing.
        if (this.peek(loginKeys.client) >= 200 || this.peek(loginKeys.all) >= 2000) throw new HttpError(429, "login_daily_cap");
      }
      if (tokenOk) {
        okLogin = true; method = "token";
      } else if (typeof body.totp === "string" && this.env.TOTP_SECRET) {
        method = "totp";
        this.sql.exec("DELETE FROM login_fail WHERE at < ?", t - LOGIN_WINDOW);
        if ((this.one<any>("SELECT count(*) AS n FROM login_fail")?.n ?? 0) >= LOGIN_MAX_FAILS) throw new HttpError(429, "login_locked");
        const slot = this.one<any>("INSERT INTO login_fail(at) VALUES(?) RETURNING rowid AS id", t)!.id;
        const step = await totpMatch(this.env.TOTP_SECRET, body.totp, t);
        // Each 30s step is accepted once (replay protection).
        if (step !== null && this.wrote("INSERT OR IGNORE INTO totp_used(step) VALUES(?)", step) === 1) {
          okLogin = true;
          this.sql.exec("DELETE FROM login_fail WHERE rowid=?", slot);
        }
        this.sql.exec("DELETE FROM totp_used WHERE step < ?", Math.floor(t / 30) - 10);
      }
      if (method === "none" && typeof body.token === "string") method = "token";
      // Success is an owner action (owner retention class, main audit list); only failures are anonymous.
      this.audit(okLogin ? "owner" : "anon", okLogin ? `login_ok:${method}` : `login_fail:${method}`, null, clientKey(req.headers.get("cf-connecting-ip")), t);
      if (!okLogin) {
        for (const k of [loginKeys.client, loginKeys.all]) this.sql.exec("INSERT INTO usage(day,n) VALUES(?,1) ON CONFLICT(day) DO UPDATE SET n=n+1", k);
        throw new HttpError(401, "unauthorized");
      }
      const sid = rid("ses"), csrf = rid("csrf");
      this.sql.exec("DELETE FROM sessions WHERE expires_at < ?", t);
      this.sql.exec("INSERT INTO sessions(id_hash,csrf,expires_at) VALUES(?,?,?)", await sha256(sid), csrf, t + SESSION_SECS);
      return json({ ok: true, csrf }, 200, { "set-cookie": `__Host-acp=${sid}; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=${SESSION_SECS}` });
    }
    if (req.method === "GET" && url.pathname === "/api/v1/login-methods") {
      return json({ totp: !!this.env.TOTP_SECRET, token: true });
    }

    const who = verified;
    if (!who) throw new HttpError(401, "unauthorized");
    if (req.method === "POST" && who.viaCookie) {
      this.checkOrigin(req, url);
      if (!who.csrf || !(await ctEq(req.headers.get("x-csrf-token") ?? "", who.csrf))) throw new HttpError(403, "csrf");
    }
    const need = (...r: Role[]) => { if (!r.includes(who.role)) throw new HttpError(403, "forbidden"); };

    if (req.method === "POST" && url.pathname === "/api/v1/logout") {
      need("owner");
      const m = /(?:^|;\s*)__Host-acp=([A-Za-z0-9_]+)/.exec(req.headers.get("cookie") ?? "");
      if (m) this.sql.exec("DELETE FROM sessions WHERE id_hash=?", await sha256(m[1]));
      return json({ ok: true }, 200, { "set-cookie": "__Host-acp=; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=0" });
    }
    if (req.method === "GET" && url.pathname === "/api/v1/tasks") {
      need("owner", "runner");
      this.sweep(t);
      const id = url.searchParams.get("id");
      if (id) { const x = this.get(id); if (!x) throw new HttpError(404, "not_found"); return json({ task: x }); }
      need("owner");
      return json({ protocol: PROTOCOL, now: t,
        tasks: this.sql.exec("SELECT * FROM tasks ORDER BY created_at DESC, id LIMIT 100").toArray().map((r) => this.taskOut(r)),
        approvals: this.sql.exec("SELECT nonce,task_id,attempt_id,kind,action,args_digest,expires_at,status,prompt FROM approvals WHERE status='pending'").toArray(),
        runners: this.sql.exec("SELECT id,last_seen FROM runners ORDER BY last_seen DESC").toArray(),
        audit: this.sql.exec("SELECT at,actor,action,task_id,detail FROM audit WHERE actor<>'anon' ORDER BY id DESC LIMIT 30").toArray(),
        audit_logins: this.sql.exec("SELECT at,action,detail FROM audit WHERE actor='anon' ORDER BY id DESC LIMIT 10").toArray(),
        agents: (REGISTRY as any).agents.map((a: any) => ({ id: a.id, platform: a.platform, role: a.role, enabled: a.enabled === true })) });
    }
    if (req.method === "POST" && url.pathname === "/api/v1/tasks") { need("owner"); return json({ task: await this.createTask(body, t) }); }
    if (req.method === "POST" && url.pathname === "/api/v1/claim") { need("runner"); return json({ task: this.claim(body, t) }); }
    if (req.method === "POST" && url.pathname === "/api/v1/events") { need("runner"); return json(this.event(body, t)); }
    if (req.method === "POST" && url.pathname === "/api/v1/decisions") { need("owner"); return json({ task: this.decide(body, t) }); }
    throw new HttpError(404, "not_found");
  }

  checkOrigin(req: Request, url: URL) {
    if (req.headers.get("origin") !== url.origin) throw new HttpError(403, "bad_origin");
  }

  async createTask(b: any, t: number) {
    const title = b.title, action = b.action, args = b.args ?? {};
    if (typeof title !== "string" || !title || [...title].length > 200) throw new HttpError(400, "title length");
    if (typeof args !== "object" || args === null || Array.isArray(args)) throw new HttpError(400, "args must be object");
    if (JSON.stringify(args).length > 4096) throw new HttpError(400, "args too large");
    if (typeof action !== "string" || action.length > 64 || !/^[A-Za-z0-9._]+$/.test(action)) throw new HttpError(400, "action name");
    const safe = CAPABILITIES[action];
    const { assignee, manual } = checkAssignee(b.assignee);
    const [state, reason] = safe === undefined ? ["blocked", "capability_not_registered"] : manual ? ["blocked", manual] : ["queued", null];
    const id = rid("tsk");
    const dg = await sha256(canon({ action, args }));
    this.sql.exec(`INSERT INTO tasks(id,title,action,args_json,args_digest,state,reason,safe,version,created_at,updated_at,assignee)
      VALUES(?,?,?,?,?,?,?,?,1,?,?,?)`, id, title, action, JSON.stringify(args), dg, state, reason, safe ? 1 : 0, t, t, assignee);
    this.audit("owner", "task_created", id, `${action} state=${state} assignee=${assignee ?? "-"}`, t);
    return this.get(id);
  }

  claim(b: any, t: number) {
    const runner = b.runner_id;
    if (typeof runner !== "string" || !runner || runner.length > 64) throw new HttpError(400, "runner_id");
    if (!this.env.RUNNER_ID) throw new HttpError(503, "runner_id_not_configured");
    if (runner !== this.env.RUNNER_ID) throw new HttpError(403, "runner_id_mismatch");
    return this.ctx.storage.transactionSync(() => {
      this.sweep(t);
      this.sql.exec("INSERT INTO runners(id,last_seen) VALUES(?,?) ON CONFLICT(id) DO UPDATE SET last_seen=excluded.last_seen", runner, t);
      const row = this.one<any>("SELECT id FROM tasks WHERE state='queued' AND (assignee IS NULL OR assignee = 'runner:' || ?) ORDER BY created_at, id LIMIT 1", runner);
      if (!row) return null;
      const att = rid("att"), lease = rid("lse");
      const n = this.wrote(`UPDATE tasks SET state='leased', attempt_id=?, lease_token=?, lease_runner=?, lease_expires_at=?,
        reason=NULL, version=version+1, updated_at=? WHERE id=? AND state='queued'`, att, lease, runner, t + LEASE_SECS, t, row.id);
      if (n !== 1) throw new HttpError(409, "claim race");
      const g = this.one<any>("SELECT nonce FROM approvals WHERE task_id=? AND kind='native_approval' AND status='approved' AND expires_at>=?", row.id, t);
      this.audit("runner", "claim", row.id, runner, t);
      return { ...this.get(row.id), lease_token: lease, grant_nonce: g?.nonce ?? null };
    });
  }

  event(ev: any, t: number) {
    const s = (k: string) => (typeof ev[k] === "string" ? ev[k] : "");
    const [taskId, att, eid, lease, typ] = [s("task_id"), s("attempt_id"), s("event_id"), s("lease_token"), s("type")];
    if (!eid || eid.length > 80 || !taskId) throw new HttpError(400, "event_id/task_id");
    const payload = ev.payload && typeof ev.payload === "object" ? ev.payload : {};
    if (JSON.stringify(payload).length > 8192) throw new HttpError(400, "payload too large");
    return this.ctx.storage.transactionSync(() => {
      if (this.one("SELECT event_id FROM events WHERE event_id=?", eid)) return { duplicate: true };
      const r = this.one<any>("SELECT state,attempt_id,lease_token,lease_expires_at,action,args_digest FROM tasks WHERE id=?", taskId);
      if (!r) throw new HttpError(404, "not_found");
      if (r.attempt_id !== att || r.lease_token !== lease) throw new HttpError(409, "stale_lease");
      if ((r.lease_expires_at ?? 0) < t) throw new HttpError(409, "lease_expired");
      const terminalish = ["succeeded", "failed", "waiting_approval", "waiting_input", "outcome_unknown"];
      const to = typ === "started" ? "running" : typ === "heartbeat" ? r.state : terminalish.includes(typ) ? typ : null;
      if (!to) throw new HttpError(400, "event type");
      if (typ !== "heartbeat" && !allowed(r.state, to)) throw new HttpError(409, `invalid_transition ${r.state}->${to}`);
      if (typ === "started" && CAPABILITIES[r.action] === false && typeof payload.grant_nonce === "string") {
        const n = this.wrote(`UPDATE approvals SET status='consumed' WHERE nonce=? AND task_id=? AND kind='native_approval' AND status='approved'
          AND args_digest=? AND action=? AND expires_at>=?`, payload.grant_nonce, taskId, r.args_digest, r.action, t);
        if (n !== 1) throw new HttpError(409, "grant_invalid_or_consumed");
      }
      let reason: string | null = null;
      if (typ === "waiting_approval" || typ === "waiting_input") {
        const kind = typ === "waiting_approval" ? "native_approval" : "business_question";
        const nonce = rid("apn");
        const prompt = String(payload.prompt ?? "").slice(0, 500);
        this.sql.exec(`INSERT INTO approvals(nonce,task_id,attempt_id,kind,action,args_digest,expires_at,status,prompt,created_at)
          VALUES(?,?,?,?,?,?,?,'pending',?,?)`, nonce, taskId, att, kind, r.action, r.args_digest, t + APPROVAL_TTL_SECS, prompt, t);
        reason = `${kind}:${nonce}`;
      }
      const result = ["succeeded", "failed", "outcome_unknown"].includes(typ) ? JSON.stringify(payload) : null;
      const release = terminalish.includes(typ) ? 1 : 0;
      this.sql.exec(`UPDATE tasks SET state=?, version=version+1, updated_at=?,
        lease_expires_at = CASE WHEN ?1 THEN NULL ELSE ? END, lease_token = CASE WHEN ?1 THEN NULL ELSE lease_token END,
        result_json = COALESCE(?, result_json), reason = COALESCE(?, reason) WHERE id=?`.replace(/\?1/g, String(release)),
        to, t, t + LEASE_SECS, result, reason, taskId);
      this.sql.exec("INSERT INTO events(event_id,task_id,attempt_id,type,payload,created_at) VALUES(?,?,?,?,?,?)", eid, taskId, att, typ, JSON.stringify(payload), t);
      return { duplicate: false, task: this.get(taskId) };
    });
  }

  decide(d: any, t: number) {
    const s = (k: string) => (typeof d[k] === "string" ? d[k] : "");
    const [taskId, kind] = [s("task_id"), s("kind")];
    return this.ctx.storage.transactionSync(() => {
      const r = this.one<any>("SELECT state,safe,args_digest,action FROM tasks WHERE id=?", taskId);
      if (!r) throw new HttpError(404, "not_found");
      let to: string;
      if (["approve", "deny", "answer"].includes(kind)) {
        const wantKind = kind === "answer" ? "business_question" : "native_approval";
        const answer = typeof d.answer === "string" ? d.answer.slice(0, 1000) : null;
        const n = this.wrote(`UPDATE approvals SET status=?, answer=? WHERE nonce=? AND task_id=? AND attempt_id=? AND kind=?
          AND args_digest=? AND action=? AND status='pending' AND expires_at>=?`,
          kind === "deny" ? "denied" : kind === "answer" ? "answered" : "approved", answer, s("nonce"), taskId, s("attempt_id"), wantKind, s("args_digest"), r.action, t);
        if (n !== 1 || r.args_digest !== s("args_digest")) throw new HttpError(409, "approval_mismatch_or_used");
        to = kind === "deny" ? "failed" : "queued";
      } else if (kind === "assign") {
        const parked = r.state === "blocked" && String(this.one<any>("SELECT reason FROM tasks WHERE id=?", taskId)?.reason ?? "").startsWith("manual_required:");
        if (r.state !== "queued" && !parked) throw new HttpError(409, `not_assignable_from ${r.state}`);
        const { assignee, manual } = checkAssignee(d.assignee);
        this.sql.exec("UPDATE tasks SET assignee=?, state=?, reason=?, version=version+1, updated_at=? WHERE id=?",
          assignee, manual ? "blocked" : "queued", manual ?? "owner:assign", t, taskId);
        this.audit("owner", "decision:assign", taskId, String(d.assignee ?? "-"), t);
        return this.get(taskId);
      } else if (kind === "cancel") to = "cancelled";
      else if (kind === "retry") { if (!r.safe) throw new HttpError(409, "retry_not_safe"); to = "queued"; }
      else throw new HttpError(400, "kind");
      if (!allowed(r.state, to)) throw new HttpError(409, `invalid_transition ${r.state}->${to}`);
      this.sql.exec(`UPDATE tasks SET state=?, version=version+1, updated_at=?, lease_token=NULL, lease_expires_at=NULL, reason=? WHERE id=?`,
        to, t, `owner:${kind}`, taskId);
      this.audit("owner", `decision:${kind}`, taskId, `${r.state}->${to}`, t);
      return this.get(taskId);
    });
  }
}

export default {
  async fetch(req: Request, env: Env): Promise<Response> {
    const url = new URL(req.url);
    if (req.method === "GET" && url.pathname === "/") return new Response(DASHBOARD_HTML, { headers: { "content-type": "text/html; charset=utf-8", ...SEC_HEADERS } });
    if (req.method === "GET" && url.pathname === "/app.js") return new Response(DASHBOARD_JS, { headers: { "content-type": "text/javascript", ...SEC_HEADERS } });
    if (url.pathname === "/health" || url.pathname.startsWith("/api/v1/")) {
      if (req.method === "POST") {
        // Sized bodies only: no Content-Length (e.g. chunked) => 411; over the cap => 413, before reading.
        const cl = req.headers.get("content-length");
        if (cl === null || !/^\d+$/.test(cl)) return json({ error: "length_required" }, 411);
        if (Number(cl) > MAX_BODY) return json({ error: "body_too_large" }, 413);
      }
      if (!env.OWNER_TOKEN || !env.RUNNER_TOKEN) {
        // Fail closed: no secrets configured => only health answers.
        if (url.pathname !== "/health") return json({ error: "not_configured" }, 503);
      }
      return env.LEDGER.get(env.LEDGER.idFromName("main")).fetch(req);
    }
    return json({ error: "not_found" }, 404);
  },
};
