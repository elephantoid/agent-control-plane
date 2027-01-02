#!/usr/bin/env node
// scripts/lib/redact.mjs: one positive and one negative (false-positive guard) case per kind, plus the residual check.
// All secrets below are fake, built at runtime so no literal key sits in the repo. Usage: node scripts/redact-test.mjs
import { redactText, redactDeep, residualSecrets } from "./lib/redact.mjs";
let pass = 0, fail = 0;
const ok = (name, cond, extra = "") => { cond ? pass++ : fail++; if (!cond) console.log("FAIL ", name, extra); };
const r = (s) => redactText(s);
const rep = (n, c = "A") => c.repeat(n);
const alnum = (n) => Array.from({ length: n }, (_, i) => "aB3xZ9qL"[i % 8]).join("");

const POS = [
  ["email", "연락처 kim.minsu+acp@example.co.kr 로"],
  ["phone", "010-1234-5678"], ["phone", "+82 10-1234-5678"], ["phone", "02-345-6789"], ["phone", "01012345678"],
  ["address", "서울특별시 강남구 테헤란로 123 4층"], ["address", "성남시 분당구 정자동 178-1번지"], ["address", "1600 Amphitheatre Parkway Drive"],
  ["rrn", "주민번호 900101-1234567"],
  ["account", "계좌 110-123-456789"], ["account", "계좌번호: 3333012345678"],
  ["card", "카드 4111 1111 1111 1111"], ["card", "5500-0000-0000-0004"],
  ["private_key", `-----BEGIN RSA PRIVATE KEY-----\nMIIE${alnum(40)}\n-----END RSA PRIVATE KEY-----`],
  ["private_key", `-----BEGIN OPENSSH PRIVATE KEY-----\nb3Bl${alnum(40)}\n-----END OPENSSH PRIVATE KEY-----`],
  ["aws_key", "AKIA" + rep(16, "Q")],
  ["github_token", "ghp_" + alnum(36)], ["github_token", "github_pat_" + alnum(30)],
  ["slack_token", "xoxb-" + "1234567890-" + alnum(12)],
  ["google_api_key", "AIza" + alnum(35)],
  ["api_key", "sk-ant-api03-" + alnum(40)], ["api_key", "sk-proj-" + alnum(30)], ["api_key", "sk_live_" + alnum(24)],
  ["jwt", `eyJ${alnum(12)}.eyJ${alnum(16)}.${alnum(20)}`],
  ["token", "agt_" + alnum(40)], ["token", "Authorization: Bearer " + alnum(32)],
  ["credential_url", "postgres://admin:hunter22@db.internal:5432/app"],
  ["secret", "password=CorrectHorse9"], ["secret", "api_key: \"" + alnum(12) + "\""], ["secret", "비밀번호: qwer1234!"],
];
for (const [kind, s] of POS) {
  const x = r(s);
  ok(`positive ${kind}: ${s.slice(0, 24)}`, (x.counts[kind] ?? 0) >= 1 && x.text.includes(`[REDACTED:${kind}]`), JSON.stringify(x));
}

const NEG = [
  ["date", "2027-01-02"], ["datetime", "2027-01-02T10:00:00+09:00"], ["dotted date", "2027.01.02"], ["compact date", "20270102"],
  ["version", "v1.2.3"], ["long version", "10.0.19041.1234"], ["semver pre", "2.0.0-rc.1"],
  ["sha256", "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"], ["git sha", "675042b041484c34477590aacba487997fd650f6"],
  ["uuid", "a5a6d993-d4ac-4515-b333-e96ec5a549fb"], ["task id", "tsk_e4e336c8326cf31ecb5ab93265068903"],
  ["count", "503 오류 120건, 지연 350ms"], ["ip", "127.0.0.1:8787"], ["non-luhn 16 digits", "1234 5678 9012 3456"],
  ["city no address", "서울시 강남구 회의에서"], ["token word", "token 만료 시간은 3600초"], ["password word", "password 정책을 검토한다"],
  ["scikit", "sk-learn 을 쓴다"], ["cron", "*/10 * * * *"], ["money", "₩1,234,567"], ["short number pair", "12-34"],
];
for (const [name, s] of NEG) { const x = r(s); ok(`negative ${name}`, x.text === s, JSON.stringify(x)); }

// Deep masking counts every hit across nested strings.
const d = redactDeep({ a: ["x a@b.io", { b: "010-1111-2222 and c@d.io" }], n: 3 });
ok("redactDeep: counts across nesting", d.total === 3 && d.counts.email === 2 && d.counts.phone === 1 && d.value.n === 3);

// Residual: what masking missed must still stop the send.
ok("residual: clean after masking", residualSecrets(redactDeep({ s: "password=CorrectHorse9 ghp_" + alnum(36) }).value).length === 0);
ok("residual: truncated private key (no END)", residualSecrets(redactDeep({ s: "-----BEGIN PRIVATE KEY-----\nMIIE" + alnum(20) }).value).length > 0);
ok("residual: short sk- key below the mask length", residualSecrets(redactDeep({ s: "sk-ant-" + alnum(12) }).value).length > 0);
ok("short password value: masked now, and residual flags it raw", !redactText("password=abc").text.includes("abc") && residualSecrets({ s: "password=abc" }).length > 0);
ok("residual: short github token", residualSecrets(redactDeep({ s: "ghp_" + alnum(12) }).value).length > 0);
ok("residual: negatives stay clean", residualSecrets(NEG.map(([, s]) => s)).length === 0);

// Finding 1: prefixed/suffixed key names, quoted JSON keys, env style, and values stored under sensitive object keys.
for (const s of ["DB_PASSWORD=CorrectHorse9", "export GITHUB_TOKEN=abcd1234efgh", `{"apiKey": "${alnum(12)}"}`, `"client_secret":"${alnum(10)}"`,
  "aws_secret_access_key = " + alnum(20), "x-api-key: " + alnum(16)]) {
  const x = r(s); ok(`key-name form: ${s.slice(0, 22)}`, (x.counts.secret ?? 0) >= 1 && residualSecrets(x.text).length === 0, JSON.stringify(x));
}
const ok1 = redactDeep({ password: "hunter2", nested: { api_key: "short", refreshToken: "zz" }, note: "fine" });
ok("object key: values under sensitive keys masked whole", ok1.value.password === "[REDACTED:secret]" && ok1.value.nested.api_key === "[REDACTED:secret]"
  && ok1.value.nested.refreshToken === "[REDACTED:secret]" && ok1.value.note === "fine" && ok1.counts.secret === 3, JSON.stringify(ok1));
ok("object key: residual flags an unmasked sensitive key", residualSecrets({ password: "hunter2" }).length > 0);
ok("object key: residual clean after redactDeep", residualSecrets(ok1.value).length === 0);
ok("key words without a value stay", r("max token budget, password policy, secret santa").text === "max token budget, password policy, secret santa");

// Round 2, finding 1: anything under a sensitive key is masked whole (arrays, nested objects), and residual sees it.
const nest = redactDeep({ password: ["hunter2", "x"], credentials: { user: "kim", pass: "zz" }, tokens: [{ v: "abc" }], secret: 42, tokenEmpty: "" });
ok("r2-1: arrays/objects under sensitive keys masked whole", nest.value.password === "[REDACTED:secret]" && nest.value.credentials === "[REDACTED:secret]"
  && nest.value.tokens === "[REDACTED:secret]" && nest.value.secret === "[REDACTED:secret]" && nest.value.tokenEmpty === "", JSON.stringify(nest.value));
ok("r2-1: residual flags unmasked nested value under a sensitive key", residualSecrets({ password: ["hunter2"] }).length > 0 && residualSecrets({ auth: { api_key: { v: "x" } } }).length > 0);
ok("r2-1: residual clean after masking nested", residualSecrets(nest.value).length === 0);
// Round 2, finding 2: object keys are matched unanchored.
const un = redactDeep({ userPassword: "a", "x-api-key-value": "b", 비밀번호_확인: "c", my_token_v2: "d", note: "ok" });
ok("r2-2: unanchored sensitive object keys", ["userPassword", "x-api-key-value", "비밀번호_확인", "my_token_v2"].every((k) => un.value[k] === "[REDACTED:secret]") && un.value.note === "ok", JSON.stringify(un.value));
ok("r2-2: residual flags them unmasked", residualSecrets({ userPassword: "a" }).length > 0 && residualSecrets({ 비밀번호_확인: "c" }).length > 0);
// Round 2, finding 3: escaped JSON text (a JSON string embedded in a string).
const esc = JSON.stringify(JSON.stringify({ password: "Hunter Two 22", api_key: alnum(12) })).slice(1, -1); // {\"password\":\"Hunter Two 22\",...}
const ex = r(esc);
ok("r2-3: escaped JSON values masked", !ex.text.includes("Hunter") && !ex.text.includes(alnum(12)) && (ex.counts.secret ?? 0) === 2, JSON.stringify(ex));
ok("r2-3: residual flags escaped JSON secret left unmasked", residualSecrets(esc).length > 0 && residualSecrets(ex.text).length === 0);
// Round 2, finding 4: a quoted value is masked to its closing quote, spaces included.
for (const s of [`password: "Correct Horse Battery Staple"`, `password='correct horse battery'`, `"secret": "a b c d e"`]) {
  const x = r(s); ok(`r2-4: whole quoted value: ${s.slice(0, 20)}`, !/horse|Horse|Staple|b c d/.test(x.text) && x.counts.secret === 1, JSON.stringify(x));
}
ok("r2-4: residual flags a short quoted value", residualSecrets(`password: "ab"`).length > 0);
// Round 2, finding 5: Korean key names with prefixes/dash before them.
for (const s of ["-비밀번호: qwer1234!", "DB_비밀번호=qwer1234", "관리자비밀번호: qwer1234", "user-패스워드 = abcd1234"]) {
  const x = r(s); ok(`r2-5: Korean key form: ${s}`, !x.text.includes("qwer1234") && !x.text.includes("abcd1234") && residualSecrets(x.text).length === 0, JSON.stringify(x));
}
ok("r2-5: residual flags a short Korean-key value", residualSecrets("DB_비밀번호=ab").length > 0 && residualSecrets("-비밀번호: x").length > 0);

// Round 3, finding 1: unterminated quoted values are masked to end of line; residual flags any leftover.
for (const s of [`password: "Correct Horse Battery`, `api_key='abc def ghi`, `{"secret": "truncated value here`]) {
  const x = r(s); ok(`r3-1: unterminated quote masked: ${s.slice(0, 18)}`, !/Horse|Battery|def ghi|truncated/.test(x.text) && residualSecrets(x.text).length === 0, JSON.stringify(x));
}
ok("r3-1: residual flags a raw unterminated value", residualSecrets(`password: "Correct Horse`).length > 0);
// Round 3, finding 2: an escaped quote inside the value does not end it (plain and escaped JSON).
const plainEsc = String.raw`password: "abc\"def ghi jkl"`;
const jsonEsc = JSON.stringify(JSON.stringify({ password: 'abc"def ghi jkl' })).slice(1, -1);
for (const [n, s] of [["plain", plainEsc], ["escaped JSON", jsonEsc]]) {
  const x = r(s); ok(`r3-2: escaped quote inside value (${n})`, !/def|ghi|jkl/.test(x.text) && residualSecrets(x.text).length === 0, JSON.stringify(x));
}
// Round 3, finding 3: a value that is a known token plus extra text is masked whole, not skipped.
for (const s of [`password: "ghp_${alnum(36)} and-the-rest"`, `api_key=sk-ant-${alnum(24)}tail`, `token: "agt_${alnum(20)} extra words"`]) {
  const x = r(s); ok(`r3-3: token plus extra masked whole: ${s.slice(0, 14)}`, !/and-the-rest|extra words/.test(x.text) && residualSecrets(x.text).length === 0, JSON.stringify(x));
}
ok("r3-3: residual flags text after a mask inside a value", residualSecrets(`password: "[REDACTED:github_token] leftover"`).length > 0);
ok("r3-3: residual accepts an exact mask", residualSecrets(`password: "[REDACTED:secret]"`).length === 0 && residualSecrets(`password=[REDACTED:secret], next`).length === 0);
// Round 3, finding 4: triple-quoted values.
for (const s of [`password = """multi\nline secret value"""`, `secret = '''abc def\nghi'''`]) {
  const x = r(s); ok(`r3-4: triple-quoted value masked: ${JSON.stringify(s.slice(0, 14))}`, !/multi|line secret|abc def|ghi/.test(x.text) && residualSecrets(x.text).length === 0, JSON.stringify(x));
}
ok("r3-4: residual flags a raw triple-quoted value", residualSecrets(`password = """abc"""`).length > 0);

// Round 4, finding 1: whole operators, and a short first word does not end the value.
for (const s of ["password := hunter2 horse", "password == hunter2 horse", "secret => hunter2 horse", "api_key === hunter2 horse",
  "password: my long passphrase here", "token = a b c"]) {
  const x = r(s); ok(`r4-1: operator/short word: ${s}`, !/hunter2|horse|long passphrase|a b c/.test(x.text) && residualSecrets(x.text).length === 0, JSON.stringify(x));
}
ok("r4-1: residual flags text after a bare mask on the same line", residualSecrets("password: [REDACTED:secret] horse").length > 0);
// Round 4, finding 2: value on the next line.
for (const s of ["password:\n  hunter2horse", "secret =\n\"hunter2 horse\"", "비밀번호:\nqwer1234"]) {
  const x = r(s); ok(`r4-2: next-line value: ${JSON.stringify(s)}`, !/hunter2|horse|qwer1234/.test(x.text) && residualSecrets(x.text).length === 0, JSON.stringify(x));
}
ok("r4-2: residual flags a raw next-line value", residualSecrets("password:\n  hunter2").length > 0);
// Round 4, finding 3: YAML block scalars.
for (const ind of ["|", ">", "|-", ">-", "|+", ">2"]) {
  const s = `db:\n  password: ${ind}\n    line one secret\n    line two secret\n  user: kim`;
  const x = r(s); ok(`r4-3: YAML block scalar ${ind}`, !/line one|line two/.test(x.text) && x.text.includes("user: kim") && residualSecrets(x.text).length === 0, JSON.stringify(x));
}
ok("r4-3: residual flags a raw block scalar", residualSecrets("password: |\n  secret line").length > 0);
// Round 4, finding 4: unterminated multi-line quote is masked to the end of the string.
{
  const s = `password: "line one\nline two\nline three`;
  const x = r(s); ok("r4-4: unterminated multi-line quote masked to end", !/line one|line two|line three/.test(x.text) && residualSecrets(x.text).length === 0, JSON.stringify(x));
}

// Finding 2: residual runs on decoded strings, so a newline/tab before the secret cannot hide it.
const SHORT = { "sk-": "sk-ant-" + alnum(12), gh: "ghp_" + alnum(12), pw: "password=abc", pk: "-----BEGIN " + "PRIVATE KEY-----", whsec: "whsec_" + alnum(10) };
for (const [k, v] of Object.entries(SHORT)) for (const pre of ["\n", "\t", "\r\n", "x\n"]) {
  ok(`residual after ${JSON.stringify(pre)}: ${k}`, residualSecrets({ s: pre + v }).length > 0 && residualSecrets([pre + v]).length > 0);
}

// Finding 3: every token family the server's input gate knows (cloud/src/planner.ts SECRET_RX) is masked here too.
{
  const { readFileSync } = await import("node:fs");
  const src = readFileSync(new URL("../cloud/src/planner.ts", import.meta.url), "utf8");
  const m = src.match(/const SECRET_RX = \/(.+)\/;\n/);
  ok("parity: SECRET_RX found in planner.ts", !!m);
  const GATE = new RegExp(m?.[1] ?? "$^");
  const hex = (n) => "0123456789abcdef".repeat(8).slice(0, n);
  const samples = ["agt_" + hex(32), "own_" + hex(16), "run_" + hex(16), "sk-" + alnum(24), "ghp_" + alnum(36), "AKIA" + rep(16, "Z"),
    "whsec_" + alnum(20), "-----BEGIN " + "PRIVATE KEY-----\nMIIE" + alnum(20) + "\n-----END " + "PRIVATE KEY-----"];
  const alts = (m?.[1] ?? "").replace(/^\(|\)$/g, "").split("|").length;
  ok(`parity: one sample per SECRET_RX alternative (${alts})`, samples.length === alts);
  for (const s of samples) {
    const x = r(s);
    ok(`parity: ${s.slice(0, 8)} gate-matches, masked, residual clean`, GATE.test(s) && !GATE.test(x.text) && residualSecrets(x.text).length === 0, JSON.stringify(x));
  }
}

console.log(`# ${pass} passed, ${fail} failed`); process.exit(fail ? 1 : 0);
