// OAuth 2.1 (PKCE S256, TOTP consent, refresh rotation) for consumer MCP clients. Usage: node scripts/oauth-test.mjs BASE
import { readFileSync } from "node:fs"; import { createHash, createHmac, randomBytes } from "node:crypto";
const BASE = process.argv[2] ?? "http://127.0.0.1:8788";
const vars = readFileSync(new URL("../cloud/.dev.vars", import.meta.url), "utf8");
const SECRET = vars.match(/^TOTP_SECRET=(.*)$/m)?.[1].trim();
let pass = 0, fail = 0; const ok = (n, c) => { c ? pass++ : fail++; console.log(`${c ? "PASS" : "FAIL"}  ${n}`); };
const b64u = (b) => Buffer.from(b).toString("base64").replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
const totp = (step) => { const A = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"; let bits = ""; for (const c of SECRET.replace(/=+$/, "").toUpperCase()) bits += A.indexOf(c).toString(2).padStart(5, "0");
  const k = Buffer.from(bits.match(/.{8}/g).map((x) => parseInt(x, 2))); const m = Buffer.alloc(8); m.writeBigUInt64BE(BigInt(step));
  const h = createHmac("sha1", k).update(m).digest(); const o = h[19] & 15; return ((h.readUInt32BE(o) & 0x7fffffff) % 1e6).toString().padStart(6, "0"); };
const freshCode = async () => { await new Promise((r) => setTimeout(r, 30000 - (Date.now() % 30000) + 300)); return totp(Math.floor(Date.now() / 30000)); };
const form = (o) => new URLSearchParams(o).toString();
const post = (p, body) => fetch(BASE + p, { method: "POST", redirect: "manual", headers: { "content-type": "application/x-www-form-urlencoded" }, body });
const REDIR = "https://chatgpt.com/connector/oauth/TestCallback1";

const pr = await (await fetch(BASE + "/.well-known/oauth-protected-resource")).json();
ok("protected-resource metadata names the MCP resource and this AS", pr.resource === BASE + "/api/v1/mcp" && pr.authorization_servers[0] === BASE);
const as = await (await fetch(BASE + "/.well-known/oauth-authorization-server")).json();
ok("AS metadata: S256 only, public client, no registration endpoint", as.code_challenge_methods_supported.join() === "S256" && as.token_endpoint_auth_methods_supported.join() === "none" && !as.registration_endpoint);
const un = await fetch(BASE + "/api/v1/mcp", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }) });
ok("unauthenticated MCP → 401 with resource_metadata", un.status === 401 && /resource_metadata=/.test(un.headers.get("www-authenticate") ?? ""));

const OWNER = vars.match(/^OWNER_TOKEN=(.*)$/m)?.[1].trim();
const pair = (body) => fetch(BASE + "/api/v1/oauth/pair", { method: "POST", headers: { "content-type": "application/json", authorization: `Bearer ${OWNER}` }, body: JSON.stringify(body) });
const verifier = b64u(randomBytes(32)), challenge = b64u(createHash("sha256").update(verifier).digest());
const q = { client_id: "acp-dot", redirect_uri: REDIR, response_type: "code", code_challenge: challenge, code_challenge_method: "S256", state: "st123", resource: BASE + "/api/v1/mcp", scope: "mcp" };
await pair({ client_id: "acp-dot", unpair: true });
ok("before pairing: even a valid-looking chatgpt callback is refused", (await fetch(BASE + "/oauth/authorize?" + form(q), { redirect: "manual" })).status === 400);
ok("pairing refuses a callback outside the client's pattern", (await pair({ client_id: "acp-dot", redirect_uri: "https://evil.example/cb" })).status === 400);
ok("owner pairs the exact callback", (await (await pair({ client_id: "acp-dot", redirect_uri: REDIR })).json()).paired === true);
ok("another chatgpt callback (not the paired one) is refused", (await fetch(BASE + "/oauth/authorize?" + form({ ...q, redirect_uri: "https://chatgpt.com/connector/oauth/OtherOne99" }), { redirect: "manual" })).status === 400);
const g = await fetch(BASE + "/oauth/authorize?" + form(q), { redirect: "manual" });
const gt = await g.text();
ok("authorize GET shows the consent page: agent dot + the full callback", g.status === 200 && gt.includes("<b>dot</b>") && gt.includes(REDIR));
ok("unknown client → error page, no redirect", (await fetch(BASE + "/oauth/authorize?" + form({ ...q, client_id: "evil" }), { redirect: "manual" })).status === 400);
ok("foreign redirect_uri → error page, no redirect", (await fetch(BASE + "/oauth/authorize?" + form({ ...q, redirect_uri: "https://evil.example/cb" }), { redirect: "manual" })).status === 400);
const plain = await fetch(BASE + "/oauth/authorize?" + form({ ...q, code_challenge_method: "plain" }), { redirect: "manual" });
ok("PKCE plain refused (redirect with invalid_request)", plain.status === 302 && plain.headers.get("location").includes("error=invalid_request"));
const wrong = await post("/oauth/authorize", form({ ...q, totp: "000000" }));
ok("wrong TOTP → consent page again, no code", wrong.status === 200 && !(wrong.headers.get("location")));
const a = await post("/oauth/authorize", form({ ...q, totp: await freshCode() }));
const loc = new URL(a.headers.get("location") ?? "http://x/");
ok("correct TOTP → redirect to the callback with code + state", a.status === 302 && loc.origin + loc.pathname === REDIR && loc.searchParams.get("state") === "st123" && loc.searchParams.get("code"));
const code = loc.searchParams.get("code");
ok("token with a wrong verifier refused", (await post("/oauth/token", form({ grant_type: "authorization_code", client_id: "acp-dot", code, redirect_uri: REDIR, code_verifier: b64u(randomBytes(32)) }))).status === 400);
ok("code is single use (burned by the failed attempt)", (await post("/oauth/token", form({ grant_type: "authorization_code", client_id: "acp-dot", code, redirect_uri: REDIR, code_verifier: verifier }))).status === 400);
// second, clean authorization
const a2 = await post("/oauth/authorize", form({ ...q, totp: await freshCode() }));
const code2 = new URL(a2.headers.get("location")).searchParams.get("code");
const tk = await (await post("/oauth/token", form({ grant_type: "authorization_code", client_id: "acp-dot", code: code2, redirect_uri: REDIR, code_verifier: verifier }))).json();
ok("token issued: Bearer access + refresh", tk.token_type === "Bearer" && tk.access_token?.startsWith("oat_") && tk.refresh_token?.startsWith("ort_"));
const mcp = async (tok) => (await (await fetch(BASE + "/api/v1/mcp", { method: "POST", headers: { "content-type": "application/json", authorization: `Bearer ${tok}` },
  body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "agent_checkin", arguments: {} } }) })).json());
ok("access token acts as agent dot on MCP", JSON.parse((await mcp(tk.access_token)).result.content[0].text).agent === "dot");
const r1 = await (await post("/oauth/token", form({ grant_type: "refresh_token", client_id: "acp-dot", refresh_token: tk.refresh_token }))).json();
ok("refresh rotates tokens", r1.access_token && r1.refresh_token && r1.refresh_token !== tk.refresh_token);
ok("reusing the old refresh token → refused and family revoked", (await post("/oauth/token", form({ grant_type: "refresh_token", client_id: "acp-dot", refresh_token: tk.refresh_token }))).status === 400
  && (await fetch(BASE + "/api/v1/mcp", { method: "POST", headers: { "content-type": "application/json", authorization: `Bearer ${r1.access_token}` }, body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "ping" }) })).status === 401);
// revoking the agent kills its OAuth grants too
const a3 = await post("/oauth/authorize", form({ ...q, totp: await freshCode() }));
const tk3 = await (await post("/oauth/token", form({ grant_type: "authorization_code", client_id: "acp-dot", code: new URL(a3.headers.get("location")).searchParams.get("code"), redirect_uri: REDIR, code_verifier: verifier }))).json();
await fetch(BASE + "/api/v1/agents/token", { method: "POST", headers: { "content-type": "application/json", authorization: `Bearer ${OWNER}` }, body: JSON.stringify({ agent_id: "dot", revoke: true }) });
ok("agent revoke also revokes OAuth access + refresh", (await fetch(BASE + "/api/v1/mcp", { method: "POST", headers: { "content-type": "application/json", authorization: `Bearer ${tk3.access_token}` }, body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "ping" }) })).status === 401
  && (await post("/oauth/token", form({ grant_type: "refresh_token", client_id: "acp-dot", refresh_token: tk3.refresh_token }))).status === 400);
await pair({ client_id: "acp-dot", unpair: true });
console.log(`# ${pass} passed, ${fail} failed`); process.exit(fail ? 1 : 0);
