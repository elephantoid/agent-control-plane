#!/usr/bin/env node
// scripts/lib/redact.mjs: one positive and one negative (false-positive guard) case per kind, plus the residual check.
// All secrets below are fake, built at runtime so no literal key sits in the repo. Usage: node scripts/redact-test.mjs
import { redactText, redactDeep, residualSecrets } from "./lib/redact.mjs";
// "not blocked" in the masking tests means the residual check raised no false block; a result masked almost whole is
// not sent either, by its own rule ("입력이 거의 가려짐", tested in blind-review-test), and leaks nothing
const NEAR_EMPTY = "입력이 거의 가려짐", passed = (r) => r.ok || r.reason === NEAR_EMPTY;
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
  ["token", "agt_" + alnum(40)], ["token", "Bearer " + alnum(32)], ["auth_header", "Authorization: Bearer " + alnum(32)],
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
  ["task id", "tsk_e4e336c8326cf31ecb5ab93265068903"], ["request id", "req_0123456789abcdef0123456789abcdef"],
  ["short git sha", "675042b"], ["path", "tmp/sentinel-acp21-probes/probe-e2e-b.mjs"], ["camel", "handoffSourceInputsDigestValue"],
  ["snake", "approval_required_external_effect"], ["git remote", "git@github.com:org/repo.git"], ["order no", "주문 2027-0102-123456"],
  ["release no", "release 1234-5678-9012"], ["isbn", "ISBN 978-89-1234-567-8"], ["url query short", "https://x.io/a?page=2&q=blind-review"],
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
ok("residual: negatives stay clean", residualSecrets(NEG.map(([, s]) => s)).length === 0, JSON.stringify(residualSecrets(NEG.map(([, s]) => s))));
// Opaque hex ids and UUIDs are masked (never sent raw), so the fail-closed entropy check does not stop every review
// that mentions a commit; sha256/git sha/uuid are therefore masked, not negatives.
for (const [kind, s] of [["hex", "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"], ["hex", "675042b041484c34477590aacba487997fd650f6"],
  ["id", "a5a6d993-d4ac-4515-b333-e96ec5a549fb"], ["hex", "lse_0123456789abcdef0123456789abcdef"]]) {
  const x = redactDeep({ s }); ok(`opaque id masked, residual clean: ${s.slice(0, 12)}`, x.value.s.includes(`[REDACTED:`) && !/[0-9a-f]{24}/.test(x.value.s) && residualSecrets(x.value).length === 0, JSON.stringify(x.value));
}

// Finding 1: prefixed/suffixed key names, quoted JSON keys, env style, and values stored under sensitive object keys.
for (const s of ["DB_PASSWORD=CorrectHorse9", "export GITHUB_TOKEN=abcd1234efgh", `{"apiKey": "${alnum(12)}"}`, `"client_secret":"${alnum(10)}"`,
  "aws_secret_access_key = " + alnum(20), "x-api-key: " + alnum(16)]) {
  const v = s.split(/[=:][ \t]*/).pop().replace(/["'}]/g, ""); // the raw value itself must be gone, not just "a mask was made"
  const x = r(s); ok(`key-name form: ${s.slice(0, 22)}`, !x.text.includes(v) && residualSecrets(x.text).length === 0, JSON.stringify(x));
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
ok("r3-3: residual accepts an exact mask", residualSecrets(`password: "[REDACTED:secret]"`).length === 0 && residualSecrets(`"password": "[REDACTED:secret]", "next": 1`).length === 0 && residualSecrets(`password=[REDACTED:secret], next=1`).length > 0
  && residualSecrets(`password=[REDACTED:secret], hunter2 more`).length > 0 && residualSecrets(`"password": "[REDACTED:secret]", free text`).length > 0);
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


// Sentinel re-check of PR #21 (be4374a), /tmp/sentinel-acp21-probes/probe-c.mjs, ported. Every case goes through the real
// send path (prepareReview): it must be masked or blocked, never sent as is. Names and IPs are tested in their own block below.
{
  const { prepareReview } = await import("./lib/blind-review.mjs");
  const b64 = (s) => Buffer.from(s).toString("base64");
  const ghp = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8";
  const jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dBjftJeZ4CVPmB92K27uhbUJU1p1r_wW1gFWFOEjXk";
  const leaks = {
    "휴대폰 010-1234-5678": "연락처 010-1234-5678",
    "휴대폰 공백 010 1234 5678": "연락처 010 1234 5678",
    "휴대폰 붙임 01012345678": "연락처 01012345678",
    "휴대폰 점 010.1234.5678": "연락처 010.1234.5678",
    "+82 10-1234-5678": "tel +82 10-1234-5678",
    "+82-10-1234-5678": "tel +82-10-1234-5678",
    "+821012345678": "tel +821012345678",
    "유선 02-123-4567": "대표 02-123-4567",
    "대표번호 1588-1234": "고객센터 1588-1234",
    "전각 하이픈 010–1234–5678": "연락처 010–1234–5678",
    "한글 숫자 사이 공백 0 1 0 - 1234 - 5678": "연락처 010 - 1234 - 5678",
    "도로명 주소": "주소: 서울특별시 강남구 테헤란로 123, 4층",
    "도로명 주소(시 생략)": "주소: 강남구 테헤란로 123",
    "도로명 주소(서울 약칭)": "주소: 서울 강남구 테헤란로 123",
    "지번 주소": "서울시 마포구 합정동 123-45",
    "아파트 동호수": "래미안아파트 101동 1203호",
    "주민번호": "주민 900101-1234567",
    "주민번호 공백": "주민 900101 1234567",
    "이메일": "hong.gildong@example.co.kr",
    "이메일 공백 변형": "hong [at] example.com",
    "GitHub PAT": `token ${ghp}`,
    "GitHub PAT 줄바꿈 분할": `${ghp.slice(0, 20)}\n${ghp.slice(20)}`,
    "AWS key": "AKIA" + "IOSFODNN7EXAMPLE",
    "AWS secret(40자)": "aws_secret_access_key " + "wJalrXUtnFEMI/K7MDENG/" + "bPxRfiCYEXAMPLEKEY",
    "AWS secret = 형": "aws_secret_access_key=" + "wJalrXUtnFEMI/K7MDENG/" + "bPxRfiCYEXAMPLEKEY",
    "JWT": `jwt ${jwt}`,
    "base64(ghp)": `blob ${b64(ghp)}`,
    "base64(password=...)": `blob ${b64("password=hunter2hunter2")}`,
    "URL ?token=": "https://api.example.com/x?token=abcd1234efgh5678ijkl",
    "URL ?access_token=": "https://api.example.com/x?access_token=abcd1234efgh5678ijkl",
    "URL ?key=": "https://maps.example.com/api?key=abcd1234efgh5678ijkl",
    "URL ?sig=": "https://bucket.s3.amazonaws.com/f?X-Amz-Signature=abcd1234efgh5678ijkl9876",
    "Slack webhook URL": "https://hooks.slack" + ".com/services/T00000000/B00000000/" + "X".repeat(24),
    "Discord webhook": "https://discord" + ".com/api/webhooks/123456789012345678/" + "abcdefghijklmnopqrstuvwxyzABCDEF",
    "Anthropic key": "sk-ant-api03-" + "a".repeat(40),
    "OpenAI key": "sk-proj-" + "b".repeat(40),
    "Stripe live": "sk_live_" + "c".repeat(24),
    "Google API": "AIza" + "d".repeat(35),
    "GitLab PAT": "glpat-" + "e".repeat(20),
    "npm token": "npm_" + "f".repeat(36),
    "HuggingFace": "hf_" + "g".repeat(34),
    "Twilio SID/Auth": "AC" + "0123456789abcdef".repeat(2) + " auth 0123456789abcdef0123456789abcdef",
    "SendGrid": "SG." + "h".repeat(22) + "." + "i".repeat(43),
    "Azure conn string": "DefaultEndpointsProtocol=https;AccountName=x;AccountKey=" + "j".repeat(44) + "==;",
    "Basic auth header": "Authorization: Basic " + b64("admin:hunter2hunter2"),
    "Cookie session": "Cookie: session=" + "k".repeat(32),
    "ACP agt_ 토큰": "agt_" + "0a".repeat(32),
    "ACP own_/run_ 토큰": "own_" + "1b".repeat(16) + " run_" + "2c".repeat(16),
    "PEM 개인키(END 없음)": "-----BEGIN PRIVATE KEY-----\nMIIEv" + "Q".repeat(60),
    "PEM RSA 개인키": "-----BEGIN RSA PRIVATE KEY-----\nMIIE" + "R".repeat(60) + "\n-----END RSA PRIVATE KEY-----",
    "OpenSSH 개인키": "-----BEGIN OPENSSH PRIVATE KEY-----\nb3Bl" + "S".repeat(60) + "\n-----END OPENSSH PRIVATE KEY-----",
    "JSON 키 \"password\": \"...\"": '{"password": "hunter2hunter2"}',
    "JSON 키 \"client_secret\"": '{"client_secret": "zzzzzzzzzzzzzzzzzzzz"}',
    "YAML api_key": "api_key: 'abcd efgh'",
    "비밀번호 공백포함": "비밀번호: hunter 2 hunter",
    "카드(Luhn ok)": "카드 4111 1111 1111 1111",
    "카드(Luhn ok 하이픈)": "카드 4111-1111-1111-1111",
    "계좌": "계좌 110-123-456789",
    "여권번호": "여권 M12345678",
  };
  for (const [name, s] of Object.entries(leaks)) {
    const p = prepareReview({ title: "t", brief_origin: "owner", args: { brief: "b" }, rules: "", inputs: [{ step: "x", from: "a", result: s }] });
    ok(`probe-c: ${name} is masked or blocked`, !p.ok || JSON.stringify(p.input) !== JSON.stringify({ topic: "t", work_order: "b", rules: "", inputs: [{ step: "x", from: "a", result: s }] }), JSON.stringify(p.input ?? p.reason));
  }
  // partial leaks in be4374a: the tail of a value with spaces stayed
  for (const [s, tail] of [["api_key: 'abcd efgh'", "efgh"], ["비밀번호: hunter 2 hunter", "2 hunter"], ['{"password": "hunter2hunter2"}', "hunter2"],
    ['{"client_secret": "zzzzzzzzzzzzzzzzzzzz"}', "zzzz"], ["own_" + "1b".repeat(16) + " run_" + "2c".repeat(16), "1b1b"]])
    ok(`probe-c: no tail of ${s.slice(0, 16)}`, !redactText(s).text.includes(tail), redactText(s).text);
  const over = {
    "타임스탬프 20270102-1234567": "빌드 20270102-1234567 실패",
    "주문번호 2027-0102-123456": "주문 2027-0102-123456",
    "버전/커밋 숫자열": "release 1234-5678-9012",
    "로그 수치 4111111111111111 (Luhn우연)": "bytes=4111111111111111",
    "트레이스ID 16자리": "trace 4532015112830366",
    "날짜+시간 2027-01-02 10:52:30": "2027-01-02 10:52:30 503",
    "포트/카운트 010 1234 5678 아님": "count 010 1234 5678",
    "token: 단어": "token: expired 라는 로그",
    "secret = 설명": "secret = rotation policy",
    "password 설명문": "password: must be rotated",
    "주소 같은 일반 문장": "서울시 강남구 일대 접속 503",
    "이메일 같은 git 주소": "git@github.com:org/repo.git",
    "ISBN/전화 비슷": "ISBN 978-89-1234-567-8",
    "한국 도로명(일반 문장)": "강남구 테헤란로 123 지점 장애",
  };
  // over-masking reduced (the rest is kept on purpose: X1 fail-closed wins, see docs/acp-mailbox-mac-routine.md)
  for (const k of ["주문번호 2027-0102-123456", "버전/커밋 숫자열", "이메일 같은 git 주소", "ISBN/전화 비슷", "타임스탬프 20270102-1234567", "날짜+시간 2027-01-02 10:52:30", "주소 같은 일반 문장"])
    ok(`probe-c over-mask kept as is: ${k}`, redactText(over[k]).text === over[k], redactText(over[k]).text);
}
// Security review: JSON-form Authorization/Cookie headers, as text (plain and escaped) and as parsed objects.
for (const j of ['{"Authorization":"Basic YWRtaW46aHVudGVyMg=="}', '{"Cookie":"sid=abc123"}', '{"Set-Cookie": "sid=abc123; Path=/"}',
  '"{\\"Authorization\\":\\"Bearer abc.def\\"}"', "{'proxy-authorization': 'Basic Zm9vOmJhcg=='}"]) {
  const x = redactText(j).text;
  ok(`json header text masked: ${j.slice(0, 22)}`, !/YWRtaW46|abc123|abc\.def|Zm9vOmJhcg/.test(x) && residualSecrets({ s: x }).length === 0, x);
  ok(`json header text raw flagged by residual: ${j.slice(0, 22)}`, residualSecrets({ s: j }).length > 0);
  let o = null; try { o = JSON.parse(j); if (typeof o === "string") o = JSON.parse(o); } catch {}
  if (o) { const d = redactDeep(o); ok(`json header object masked: ${j.slice(0, 22)}`, !/YWRtaW46|abc123|abc\.def/.test(JSON.stringify(d.value)) && residualSecrets(d.value).length === 0, JSON.stringify(d.value));
    ok(`json header object raw flagged: ${j.slice(0, 22)}`, residualSecrets(o).length > 0); }
}
// Security review: local entropy windows, and left-anchored account exemptions with bank-word priority.
{
  const tok = "q7Rk2Lm9Xa4Tz8Nw3Pb6"; // 20 random-looking chars
  for (const s of [`tmp/sentinel/very/long/path/name/prefix/${tok}`, `approval_required_external_effect_${tok}`, `handoffSourceInputsDigestValue${tok}`,
    `${tok}handoffSourceInputsDigestValue`, `${"a".repeat(60)}${tok}`])
    ok(`entropy window: random tail not diluted: ${s.slice(0, 24)}…`, residualSecrets({ s }).length > 0);
  for (const s of ["handoffSourceInputsDigestValueAndMore", "scripts/blind-review-test-and-more/probe-e2e-b", "approval_required_external_effect_again"])
    ok(`entropy window: words stay clean: ${s.slice(0, 24)}`, residualSecrets({ s }).length === 0, JSON.stringify(residualSecrets({ s })));
  for (const s of ["Naver 110-123-456789", "receiver: 110-123-456789", "server 110-123-456789", "주문 계좌 110-123-456789", "order account 110-123-456789", "release 입금 110-123-456789"])
    ok(`account: not exempted: ${s}`, redactText(s).text.includes("[REDACTED:account]"), redactText(s).text);
  ok("residual: account-shaped number next to a bank word blocks", residualSecrets({ s: "계좌 110-123-456789" }).length > 0 && residualSecrets({ s: "주문 2027-0102-123456" }).length === 0);
}
// Security review: bracketed values after a sensitive key / credential header, pretty-printed and nested.
for (const [s, raw, tail] of [['{"Set-Cookie": [\n  "sid=abc123",\n  "csrf=zz9"\n], "ok": 1}', /abc123|zz9/, null],
  ['{"password": [\n  "hunter2"\n], "ok": 1}', /hunter2/, '"ok": 1}'],
  ['{"Authorization": [\n "Basic YWRtaW46aHVudGVyMg=="\n]}', /YWRtaW46/, "}"],
  ['password: {\n  "a": ["x]y", {"b": "hunter2"}]\n}\nnext: fine', /hunter2|x\]y/, "next: fine"],
  ['cookie: [\n "sid=abc123"', /abc123/, null]]) {
  const x = redactText(s).text;
  ok(`bracket value masked whole: ${JSON.stringify(s.slice(0, 18))}`, !raw.test(x) && (tail === null || x.endsWith(tail)) && residualSecrets({ s: x }).length === 0, x);
}
// Security review: header skip only for a whole-mask value; trailing text after a bracket value; letter-only tokens.
for (const s of ["Cookie: [REDACTED:x]; sid=abc123", "Cookie: [x]; sid=abc123", "Authorization: [REDACTED:secret] Basic YWRtaW46aHVudGVyMg==",
  "password: [Ab],hunter2", "DB_PASSWORD={x};hunter2", "api_key=[a] hunter2", "secret: {x}\tr3st"]) {
  const x = redactText(s).text;
  ok(`no text survives after a mask/bracket: ${s}`, !/abc123|YWRtaW46|hunter2|r3st/.test(x), x);
}
ok("residual: header line with text after a mask is flagged", residualSecrets({ s: "Cookie: [REDACTED:cookie]; sid=abc123" }).length > 0
  && residualSecrets({ s: "Cookie: [REDACTED:cookie]" }).length === 0 && residualSecrets({ s: '{"Cookie": "[REDACTED:cookie]"},' }).length === 0);
{
  let seed = 7; const rnd = () => (seed = (seed * 48271) % 2147483647) / 2147483647;
  const letters = (n) => Array.from({ length: n }, () => "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"[Math.floor(rnd() * 52)]).join("");
  let miss = 0; for (let k = 0; k < 2000; k++) if (!residualSecrets({ s: `tok ${letters(24 + (k % 17))}` }).length) miss++;
  ok("entropy: random letter-only tokens (24-40) are flagged (≤1% missed)", miss <= 20, `missed ${miss}/2000`);
  for (const w of ["handoffSourceInputsDigestValue", "getTaskContextForReviewerInput", "ApprovalPayloadDigestBinding", "REQUIRED_EXTERNAL_EFFECT_APPROVAL",
    "useEffectCleanupForWebSocket", "getElementsByTagNameForDocument", "scripts/blind-review-test.mjs"])
    ok(`entropy: identifier stays clean: ${w}`, residualSecrets({ s: w }).length === 0);
}
// Security review: bracket scan keeps its state after trailing text; quoted keys accept only structure or a next key;
// mostly-letter random tokens with a few digits.
for (const [s, raw] of [['tokens: [a], credentials: {\n pass: "hunter2"\n}', /hunter2/], ['{ password: [a], token: [\n "hunter2"\n] }', /hunter2/],
  ['{"password": [1], free text hunter2}', /hunter2/], ['{"password": [1], "ok": 1}', null], ["{'password': ['a'],\n 'hunter2'}", /hunter2/],
  ['"password": ["a"], "next": "fine"', null], ['"password": ["a"], next: "hunter2"', /hunter2/]]) {
  const x = redactText(s).text;
  ok(`bracket state kept: ${JSON.stringify(s.slice(0, 26))}`, raw ? !raw.test(x) : /ok|fine/.test(x), x);
}
{
  let seed = 11; const rnd = () => (seed = (seed * 48271) % 2147483647) / 2147483647;
  const L = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
  const tokd = (n, d) => { const a = Array.from({ length: n }, () => L[Math.floor(rnd() * 52)]); for (let k = 0; k < d; k++) a[Math.floor(rnd() * n)] = String(Math.floor(rnd() * 10)); return a.join(""); };
  let miss = 0; for (let k = 0; k < 2000; k++) if (!residualSecrets({ s: `tok ${tokd(24 + (k % 17), 1 + (k % 3))}` }).length) miss++;
  ok("entropy: random tokens with 1-3 digits are flagged (≤1% missed)", miss <= 20, `missed ${miss}/2000`);
  for (const w of ["handoffSourceInputsDigestValue2", "useEffectCleanupForWebSocketV3", "tmp/sentinel-acp21-probes/probe-e2e-b"])
    ok(`entropy: identifier with digits stays clean: ${w}`, residualSecrets({ s: w }).length === 0);
}
// Security review: a bare word= after a mask/bracket is not a next key.
for (const s of ["credentials: [admin], pass=hunter2", "password: [Ab],hunter2=xyz", "token: [x], hunter2: y", "api_key=[REDACTED:secret], hunter2=1"]) {
  const x = redactText(s).text;
  ok(`bare next key does not end the value: ${s}`, !/hunter2/.test(x) && residualSecrets({ s: x }).length === 0, x);
}
ok("residual: unquoted key, mask, then word=value is flagged", residualSecrets({ s: "password: [REDACTED:secret], word=value" }).length > 0);
ok("JSON: quoted next key still ends the value", redactText('{"password": ["a"], "user": "kim"}').text.includes('"user": "kim"'));
// Sentinel re-check 3 (7f773eb), /tmp/sentinel-acp21-probes/probe-c2.mjs, ported: split, full-width and structured
// variants. Cases the masker now handles must not go out as is; the rest is a documented limit (docs, "한계").
{
  const { prepareReview } = await import("./lib/blind-review.mjs");
  const rnd = (n, set = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789") => { let s = ""; for (let i = 0; i < n; i++) s += set[(i * 7919 + 13 * i * i + 5) % set.length]; return s; };
  const hex = (n) => rnd(n, "0123456789abcdef");
  const key40 = "Xq7Lm2Pz9Rt4Vb8Nc1Kd6Hs3Jf5Gw0YaEe1Ui2Oo";  // 40-char random-looking base64
  const own = "own_" + "9f3a1c7e5b2d4068a1b3c5d7e9f02468";
  const cases = {
    "23자 조각 2개(공백)": `${key40.slice(0, 20)} ${key40.slice(20)}`,
    "23자 조각(줄바꿈)": `${key40.slice(0, 20)}\n${key40.slice(20)}`,
    "8자씩 공백": key40.match(/.{1,8}/g).join(" "),
    "4자씩 하이픈": key40.match(/.{1,4}/g).join("-"),
    "4자씩 점": key40.match(/.{1,4}/g).join("."),
    "한 글자씩 공백": key40.split("").join(" "),
    "한글 섞기(3자마다 '가')": key40.match(/.{1,3}/g).join("가"),
    "기호 섞기(4자마다 '@')": key40.match(/.{1,4}/g).join("@"),
    "hex 23자": hex(23),
    "hex 20 + 공백 + hex 20": `${hex(20)} ${hex(20)}`,
    "hex+base64 혼합 30": hex(15) + rnd(15),
    "own_ 토큰 '_' 뒤 공백": own.replace("_", "_ "),
    "own_ 토큰 접두사 대문자 OWN_": own.toUpperCase(),
    "own_ 토큰을 'own' 'token' 으로 쪼갬": `owner: own\n_${own.slice(4)}`,
    "agt_ 토큰 반으로(줄바꿈)": "agt_" + hex(32).slice(0, 16) + "\n" + hex(32).slice(16),
    "ghp_ 토큰 따옴표 연결식": `"ghp_${rnd(18)}" + "${rnd(18)}"`,
    "JSON 배열로 쪼갠 키": JSON.stringify([key40.slice(0, 13), key40.slice(13, 26), key40.slice(26)]),
    "URL 안 path 토큰": `https://api.example.com/v1/${key40}/data`,
    "URL path 조각": `https://api.example.com/v1/${key40.slice(0, 20)}/${key40.slice(20)}`,
    "저엔트로피 긴 비밀(단어형)": "password-is-correcthorsebatterystaple",
    "비밀번호 한국어 문장": "DB 접속 암호는 Tr0ub4dor&3 입니다",
    "패스프레이즈 문장": "the admin login is admin / hunter2hunter2",
    "AWS secret(키워드 없음)": "wJalrXUtnFEMI/K7MDENG/" + "bPxRfiCYEXAMPLEKEY",
    "전화 한글숫자": "공일공-일이삼사-오육칠팔",
    "전화 전각숫자": "０１０-１２３４-５６７８",
    "이메일 전각 @": "hong＠example.com",
    "주민번호 전각": "９００１０１-１２３４５６７",
    "이름+전화 분리행": "홍길동\n010\n1234\n5678",
  };
  const LIMIT = new Set(["한 글자씩 공백", "저엔트로피 긴 비밀(단어형)", "비밀번호 한국어 문장", "패스프레이즈 문장", "전화 한글숫자", "이름+전화 분리행"]);
  for (const [name, v] of Object.entries(cases)) {
    const p = prepareReview({ title: "t", brief_origin: "owner", args: { brief: "b" }, rules: "", inputs: [{ step: "x", from: "a", result: v }] });
    const asIs = p.ok && JSON.stringify(p.input.inputs[0].result) === JSON.stringify(v);
    if (!LIMIT.has(name)) ok(`probe-c2: ${name} is masked or blocked`, !asIs, JSON.stringify(p.input?.inputs?.[0]?.result ?? p.reason));
  }
  ok("probe-c2: split agt_ half leaves no raw hex tail", !/[0-9a-f]{16}/.test(redactText(cases["agt_ 토큰 반으로(줄바꿈)"]).text));
  // over-masking and over-blocking that went away (word-bounded key names, images masked instead of blocked)
  const send = (v) => prepareReview({ title: "t", brief_origin: "owner", args: { brief: "b" }, rules: "", inputs: [{ result: v }] });
  for (const v of ["tokenizer: BPE 32k vocab", "Secretary: 김 비서", "secretariat: 총무팀", "tokenized: true"])
    ok(`word-bounded key: ${v} kept`, redactText(v).text === v && send(v).ok, redactText(v).text);
  for (const v of ["DB_PASSWORD=hunter2x", "apiKey: 'abcd1234'", "x-api-key: abcd1234", "csrftoken=abcd1234", "userPassword = hunter2x",
    "AWS_SECRET_ACCESS_KEY=abcd", "password2: hunter2x", "secrets: abcd1234"])
    ok(`word-bounded key: ${v} masked`, !/hunter2x|abcd/.test(redactText(v).text), redactText(v).text);
  ok("word-bounded key: a skipped key does not swallow a real one after it", !redactText("tokenizer: bpe, password=hunter2x").text.includes("hunter2x")
    && redactText("tokenizer: bpe, password=hunter2x").text.startsWith("tokenizer: bpe"));
  ok("word-bounded key: object keys", redactDeep({ tokenizer: "bpe", Secretary: "김", userPassword: "x1" }).value.tokenizer === "bpe"
    && redactDeep({ userPassword: "x1" }).value.userPassword === "[REDACTED:secret]");
  // deny by default: run-together names and names with digits count; only the explicit benign list is exempt
  for (const k of ["CURLOPT_USERPWD", "dbpwd", "myapikey", "openaiapikey", "awssecretaccesskey", "secretaccesskey", "tokenvalue",
    "oauth2token", "db2password", "DBpassword", "sessioncookie", "tokenizerPassword", "tokenizer_secret", "masterpassphrase"]) {
    ok(`deny-by-default: ${k} masked in text`, !redactText(`${k}=hunter2x`).text.includes("hunter2x"), redactText(`${k}=hunter2x`).text);
    ok(`deny-by-default: ${k} masked as object key`, redactDeep({ [k]: "hunter2x" }).value[k] === "[REDACTED:secret]");
    ok(`deny-by-default: residual flags raw ${k}`, residualSecrets({ s: `${k}=hunter2x` }).length > 0 && residualSecrets({ [k]: "hunter2x" }).length > 0);
  }
  // full-width object keys are normalised in sensitiveName, so the masker and the residual check agree
  const fwKey = "\uFF50\uFF41\uFF53\uFF53\uFF57\uFF4F\uFF52\uFF44"; // ｐａｓｓｗｏｒｄ
  ok("NFKC: full-width object key masked", redactDeep({ [fwKey]: "hunter2x" }).value[fwKey] === "[REDACTED:secret]");
  ok("NFKC: residual flags a raw full-width object key", residualSecrets({ [fwKey]: "hunter2x" }).length > 0);
  const png = "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNkYPhfDwAChwGA60e6kgAAAABJRU5ErkJggg==";
  ok("image: base64 PNG masked, not blocked", passed(send(`이미지 ${png}`)) && redactText(`data:image/png;base64,${png}`).text === "[REDACTED:image]");
  // NFKC: full-width digits, ＠ and dashes
  for (const [v, kind] of [["０１０-１２３４-５６７８", "phone"], ["hong＠example.com", "email"], ["９００１０１－１２３４５６７", "rrn"], ["ｐａｓｓｗｏｒｄ＝hunter2x", "secret"]])
    ok(`NFKC: ${v} → ${kind}`, redactText(v).text.includes(`[REDACTED:${kind}]`), redactText(v).text);
  // ordinary log lines and prose stay sendable (no over-blocking)
  const lines = ["2027-01-02 10:52:30 GET /api/v1/tasks 503 120ms user=kim", "PR #21 head 7f773eb: contract 68/0, e2e 17/0, redact 230/0",
   "s3.ap-northeast-2.amazonaws.com 에서 5xx 증가", "Node.js v22.22.3, wrangler 4.12.0, cargo 1.93.0", "지난주 503 x120, 02:00-02:10 사이 집중",
   "ERROR [main] c.e.App: Connection refused: localhost/127.0.0.1:5432", "k8s pod api-7d9f8b6c5d-x2x9q CrashLoopBackOff (restarts 14)",
   "build 20270102-1234567 failed at step test:unit", "user1a, user2b, user3c 가 동시에 로그인", "Chrome/131.0.6778.86 Safari/537.36 Mozilla/5.0",
   "sha1 da39a3ee5e6b4b0d3255bfef95601890afd80709 확인", "image nginx@sha256:0d17b565c37bcbd895e9d92315a05c1c3c9a29f762b011a10c54a66cd53c9b31",
   "traceparent 00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01", "JIRA ACP-123, ACP-124, ACP-125 진행", "GA4 G-ABC123XYZ9 이벤트 수집 중단",
   "releases v1.2.3-rc1 v1.2.4-rc2 v1.2.5", "주문번호 A1B2C3D4 / B2C3D4E5 / C3D4E5F6", "getUserById(42) returned null for tenant t-9a8b"];
  for (const l of lines) ok(`prose stays sendable: ${l.slice(0, 30)}`, send(l).ok, JSON.stringify(send(l).reason));
}
// Names and IPs (owner decision 2027-01-02): minimal masking for the outside reviewer. A name only with a title or
// honorific (the title stays); public IPv4/IPv6 only, private and reserved ranges stay; versions are not addresses.
{
  const { prepareReview } = await import("./lib/blind-review.mjs");
  const NAME_POS = [
    ["김민수 과장이 승인", "[REDACTED:name] 과장이 승인"], ["민수님께 전달", "[REDACTED:name]님께 전달"],
    ["홍길동 씨가 요청", "[REDACTED:name] 씨가 요청"], ["담당자 이영희", "담당자 [REDACTED:name]"],
    ["담당자: 이영희에게 전달", "담당자: [REDACTED:name]에게 전달"], ["김민수님", "[REDACTED:name]님"],
    ["남궁민수 부장님께서 확인", "[REDACTED:name] 부장님께서 확인"], ["박지은 대리", "[REDACTED:name] 대리"],
    ["민수 씨", "[REDACTED:name] 씨"], ["이름: 홍길동", "이름: [REDACTED:name]"],
    ["Mr. Smith approved", "Mr. [REDACTED:name] approved"], ["Ms. Kim", "Ms. [REDACTED:name]"],
    ["Dr. Jane Doe reviewed", "Dr. [REDACTED:name] reviewed"], ["Prof Lee", "Prof [REDACTED:name]"],
  ];
  for (const [s, want] of NAME_POS) { const x = redactText(s); ok(`name masked: ${s}`, x.text === want && (x.counts.name ?? 0) >= 1, JSON.stringify(x)); }
  const NAME_NEG = ["과장된 표현", "씨앗을 심다", "Dr. Who 시리즈", "고객님께 안내드립니다", "여러분 안녕하세요", "마음씨가 좋다", "아저씨",
    "날씨가 좋다", "과장님께 보고", "팀장님 확인 부탁", "정말 과장이다", "선생님", "회원님들께", "사용자님", "담당자 변경 요청",
    "작성자 정보를 확인", "담당자 연락처", "담당자 미정", "Dr. Strange", "김치찌개", "민수", "Smith approved", "이번 주임 회의"];
  for (const s of NAME_NEG) { const x = redactText(s); ok(`name kept: ${s}`, x.text === s, JSON.stringify(x)); }
  const IP_POS = [
    ["8.8.8.8:53", "[REDACTED:ip]:53"], ["host 211.234.10.20 down", "host [REDACTED:ip] down"], ["1.1.1.1", "[REDACTED:ip]"],
    ["http://8.8.8.8/x", "http://[REDACTED:ip]/x"], ["from 203.0.114.5,", "from [REDACTED:ip],"], ["172.32.0.1", "[REDACTED:ip]"],
    ["100.128.0.1", "[REDACTED:ip]"], ["2001:4860:4860::8888", "[REDACTED:ip]"], ["[2606:4700::1111]:443", "[[REDACTED:ip]]:443"],
    ["2404:6800:4004:081a:0000:0000:0000:200e", "[REDACTED:ip]"], ["::ffff:8.8.8.8", "[REDACTED:ip]"], ["ip=8.8.4.4", "ip=[REDACTED:ip]"],
  ];
  for (const [s, want] of IP_POS) { const x = redactText(s); ok(`ip masked: ${s}`, x.text === want && (x.counts.ip ?? 0) >= 1, JSON.stringify(x)); }
  ok("ip: each address counted", redactText("8.8.8.8 → 1.1.1.1, 2606:4700::1111").counts.ip === 3);
  const IP_NEG = ["10.0.0.1", "172.16.0.1", "172.31.255.254", "192.168.0.10:8080", "127.0.0.1:8787", "169.254.169.254", "100.64.0.1",
    "100.127.255.1", "::1", "[::1]:8787", "fe80::1%en0", "fd12:3456::1", "fc00::1", "::ffff:10.0.0.1", "0.0.0.0:8080", "255.255.255.0",
    "224.0.0.251", "v1.2.3.4", "version 1.2.3.4", "version 10.0.0.1", "ver. 8.8.8.8", "버전 1.2.3.4", "release 2.0.1.3", "build=4.5.6.7",
    "Chrome/131.0.6778.86", "agent/1.2.3.4", "pkg@1.2.3.4", "1.2.3.4.5", "999.1.1.1", "12:34:56", "std::io::Result",
    "aa:bb:cc:dd:ee:ff", "a::before", "2026-01-02T12:34:56Z", "2001:db8::1", "[2001:0db8:85a3::8a2e:370:7334]:443"];
  for (const s of IP_NEG) { const x = redactText(s); ok(`ip kept: ${s}`, x.text === s, JSON.stringify(x)); }
  // send path: masked, still sent (no fail-closed block), counted in redactions
  const p = prepareReview({ title: "t", brief_origin: "owner", args: { brief: "b" }, rules: "",
    inputs: [{ result: "김민수 과장이 8.8.8.8 에서 접속, 내부 10.0.0.5 정상" }] });
  ok("send path: name and ip masked and counted, private ip kept", p.ok && p.redactions.name === 1 && p.redactions.ip === 1
    && JSON.stringify(p.input).includes("10.0.0.5") && !JSON.stringify(p.input).includes("김민수") && !JSON.stringify(p.input).includes("8.8.8.8"),
    JSON.stringify(p));
  // the fail-closed residual check is unchanged: names and IPs alone never block
  ok("residual: names and IPs do not block", residualSecrets({ s: "김민수 과장 8.8.8.8" }).length === 0);
}

// Sentinel re-check 4 (3c7ca95), probe-k ported: 88 key spellings with a low-entropy value, so only the key rule can
// catch it. Each must be masked as an object key, as `key: value` text and as JSON text, and flagged raw by the residual check.
{
  const V = "hunter2hunter2";
  const K88 = ["password","Password","PASSWORD","passwd","pwd","db_pwd","dbpwd","passphrase","pass_word","pass-word","pass word","p@ssword","pw","pass","Passwort","mot_de_passe",
    "secret","client_secret","clientSecret","SECRET_KEY","secretKey","api_key","apiKey","API-KEY","x-api-key","api.key","api key","apikey","ApiKey","access_token","AccessToken","accessToken",
    "access.token","refresh_token","refreshToken","id_token","auth_token","authToken","auth","bearer","jwt","session","session_id","sessionid","sid","csrf","xsrf_token","otp","pin","pincode",
    "signature","sig","hmac","salt","private_key","privateKey","private-key","privkey","priv_key","ssh_key","credential","credentials","creds","connection_string","connectionString","dsn",
    "cookie","Set-Cookie","authorization","Authorization","proxy-authorization","x-auth-token","x-amz-security-token","aws_secret_access_key","account_key","AccountKey","sas_token",
    "비밀번호","패스워드","암호","인증키","토큰","비번","\uFF50\uFF41\uFF53\uFF53\uFF57\uFF4F\uFF52\uFF44","\u0440\u0430ssword","tokenizer_secret","secretary_password","tokenizerPassword"];
  ok("probe-k: 88 keys", K88.length === 88);
  for (const k of K88) {
    const deep = redactDeep({ [k]: V }).value[k] !== V, text = !redactText(`${k}: ${V}`).text.includes(V), json = !redactText(`{"${k}": "${V}"}`).text.includes(V);
    ok(`probe-k: ${k} masked (object, text, JSON) and flagged raw`, deep && text && json && residualSecrets({ [k]: V }).length > 0, JSON.stringify({ deep, text, json }));
  }
  // the task's own list, and Korean sentences
  for (const s of ["DB 비번: hunter2", "서버 암호: hunter2", "토큰: hunter2", "인증키 = hunter2", "인증번호: 123456", "비밀번호는: hunter2", "api key: hunter2",
    "PIN: 1234", "otp=123456", "auth: hunter2", "pass: hunter2", "jwt: hunter2", "bearer: hunter2", "session_id=hunter2", "csrf: hunter2",
    "privkey: hunter2", "ssh_key: hunter2", "connection_string=hunter2", "DSN: hunter2", "pw=hunter2", "pinCode: 1234"]) {
    const x = redactText(s); ok(`key: ${s} masked`, !/hunter2|1234/.test(x.text) && (x.counts.secret ?? 0) >= 1, JSON.stringify(x));
  }
  // short keys are whole segments only: common words that contain them stay
  for (const s of ["pinned: true", "author: kim", "authority: registry", "passport: required", "compass: north", "spin: 3", "opinion: fine",
    "bypass: false", "passenger: 2", "salty: no", "signal: SIGTERM", "design: v2", "sidebar: open", "otpauth_enabled: true", "authored_by: kim",
    "session_count: 12", "sessions: 3", "pin_code_length: 6", "signature_valid: true", "암호화: AES-256", "토큰 수: 1234"]) {
    const x = redactText(s); ok(`key kept: ${s}`, x.text === s, JSON.stringify(x));
  }
  // benign names that only describe a secret (Sentinel 3-a): object keys and text both kept
  for (const k of ["token_count","max_tokens","prompt_tokens","completion_tokens","total_tokens","tokens_per_sec","password_changed_at","password_policy",
    "passwordless","secret_name","secretRef","secretName","tokenType","token_type","cookie_consent","cookieBanner","has_password","password_min_length",
    "credentialType","is_secret","auth_method","token_expires_at","api_key_rotated"]) {
    ok(`benign key kept: ${k}`, redactDeep({ [k]: "42" }).value[k] === "42" && redactText(`${k}: 42`).text === `${k}: 42` && residualSecrets({ [k]: "hunter2" }).length === 0);
  }
  ok("benign: a descriptor does not hide a sensitive word before a real value name", redactDeep({ password_hash: V }).value.password_hash !== V
    && redactDeep({ refresh_tokens_value: V }).value.refresh_tokens_value !== V && redactDeep({ refresh_tokens: V }).value.refresh_tokens !== V);
  ok("lookalikes: only mixed-script words are folded", redactText("пароль рос сор").text === "пароль рос сор");
  // names: spaced titles need a 3-syllable full name; honorific nouns are not names (Sentinel 2b)
  for (const s of ["국가 대표 선발", "한국 대표로", "기술 이사 회의", "인사 팀장 면담", "전략 실장 보고", "기획 실장", "사업 본부장", "소속 기자", "고추씨를 심었다",
    "포도씨 기름", "부처님 오신 날", "하느님", "공주님", "왕자님", "정보 이사", "장비 대표 모델", "신입 사원", "연구 책임 연구원", "지원 대리 수령", "조사 연구원",
    "주문 이사 날짜", "강의 교수님", "인사팀 팀장", "기획부 부장", "이번 달 인사 팀장 면담 후 기획 실장이 요청한"]) {
    const x = redactText(s); ok(`name kept: ${s}`, x.text === s, JSON.stringify(x));
  }
  for (const [s, want] of [["홍길동씨", "[REDACTED:name]씨"], ["김민수과장", "[REDACTED:name]과장"], ["남궁민 팀장", "[REDACTED:name] 팀장"], ["이영희 실장이", "[REDACTED:name] 실장이"]])
    ok(`name masked: ${s}`, redactText(s).text === want, redactText(s).text);
}

// Korean key + particle or space + value with no separator (owner briefs: 비번은 hunter2). The value is the first token;
// an ordinary Korean word (Hangul only, or Hangul after a number that is not a particle) is not a value.
{
  const { prepareReview } = await import("./lib/blind-review.mjs");
  const KO_POS = [
    ["비번은 hunter2", "비번은 [REDACTED:secret]"], ["비밀번호는 abc123", "비밀번호는 [REDACTED:secret]"], ["암호가 1234", "암호가 [REDACTED:secret]"],
    ["인증번호 482913", "인증번호 [REDACTED:secret]"], ["토큰은 xyz", "토큰은 [REDACTED:secret]"], ["인증키는 K9x2", "인증키는 [REDACTED:secret]"],
    ["비번을 qwer1234", "비번을 [REDACTED:secret]"], ["비번도 hunter2", "비번도 [REDACTED:secret]"], ["토큰이 abc", "토큰이 [REDACTED:secret]"],
    ["암호를 p4ss", "암호를 [REDACTED:secret]"], ["비밀번호로 hunter2", "비밀번호로 [REDACTED:secret]"], ["토큰으로 xyz", "토큰으로 [REDACTED:secret]"],
    ["비번은hunter2", "비번은[REDACTED:secret]"], ["비번은 hunter2로 바꿨다", "비번은 [REDACTED:secret]로 바꿨다"],
    ["비번은 hunter2.", "비번은 [REDACTED:secret]."], ["새 비밀번호는 abc123입니다.", "새 비밀번호는 [REDACTED:secret]입니다."],
    ["DB비번은 qwer1234!", "DB비번은 [REDACTED:secret]"], ["인증번호는 482913이고 5분 뒤 만료", "인증번호는 [REDACTED:secret]이고 5분 뒤 만료"],
    ["토큰은 \"xyz\"", "토큰은 \"[REDACTED:secret]\""], ["관리자 암호는 가나다123", "관리자 암호는 [REDACTED:secret]"],
    ["서버 접속 정보: 계정 admin, 비번은 hunter2, 포트 22", "서버 접속 정보: 계정 admin, 비번은 [REDACTED:secret], 포트 22"],
  ];
  for (const [s, want] of KO_POS) { const x = redactText(s); ok(`ko key: ${s} masked`, x.text === want && (x.counts.secret ?? 0) >= 1, JSON.stringify(x)); }
  const KO_NEG = ["비번은 바꿨다", "비번은 바꿨다.", "토큰은 만료됐다", "토큰은 만료됐다!", "암호가 틀렸다", "비밀번호 변경", "비밀번호를 잊었어요?", "인증번호가 안 와요",
    "토큰 1234개", "비밀번호 8자 이상", "인증번호 6자리", "토큰 수: 1234", "암호화 키", "토큰화된 문장", "토큰이다", "토큰은 (만료)", "비번은 \"변경함\"",
    "인증키는 발급 대기", "비밀번호는, 다음 주에 바꾼다"];
  for (const s of KO_NEG) { const x = redactText(s); ok(`ko key kept: ${s}`, x.text === s, JSON.stringify(x)); }
  const p = prepareReview({ title: "t", brief_origin: "owner", args: { brief: "DB 비번은 hunter2로 바꿨고 토큰은 만료됐다" }, rules: "", inputs: [] });
  ok("ko key: owner brief sent with the value masked and the plain sentence kept", p.ok && !JSON.stringify(p.input).includes("hunter2")
    && JSON.stringify(p.input).includes("토큰은 만료됐다"), JSON.stringify(p));
}
// acronym-style names (security review): the camelCase split must not cut the sensitive word apart
{
  const V = "hunter2hunter2";
  for (const k of ["APIkey", "SECRETkey", "PASSword", "TOKENs", "SSHkey", "DBPassword", "AWSSecretKey"]) {
    const deep = redactDeep({ [k]: V }).value[k] !== V, text = !redactText(`${k}: ${V}`).text.includes(V), json = !redactText(`{"${k}": "${V}"}`).text.includes(V);
    ok(`acronym key: ${k} masked (object, text, JSON) and flagged raw`, deep && text && json && residualSecrets({ [k]: V }).length > 0, JSON.stringify({ deep, text, json }));
  }
}

// Sentinel re-check 5 (188e7bf), probe-ko and probe-k2 ported whole: sentences with a low-entropy secret after a keyword,
// benign sentences, and 85 fresh key spellings. One keyword set and one value test serve all of them (no per-example rules).
{
  const KO_LEAK = [ // [label, text, secret]
 ["비번: 콜론", "DB 비번: hunter2", "hunter2"], ["비번은", "비번은 hunter2", "hunter2"], ["비번 …야", "비번 hunter2야", "hunter2"],
 ["비번은 …로 바꿨다", "비번은 hunter2로 바꿨다", "hunter2"], ["비번은 …입니다.", "비번은 hunter2입니다.", "hunter2"], ["비번이 …임", "비번이 hunter2임", "hunter2"],
 ["인증번호 숫자", "인증번호 482913", "482913"], ["인증번호는 숫자입니다", "인증번호는 482913입니다", "482913"], ["인증번호: 482913", "인증번호: 482913", "482913"],
 ["비밀 번호는(띄어씀)", "비밀 번호는 abc123", "abc123"], ["비밀번호는", "비밀번호는 abc123", "abc123"], ["비밀번호를 …로", "비밀번호를 abc123으로 설정", "abc123"],
 ["패스워드=", "패스워드=abc123", "abc123"], ["패스워드는", "패스워드는 abc123", "abc123"], ["패스워드 공백", "패스워드 abc123", "abc123"],
 ["pw는", "pw는 abc123", "abc123"], ["pw:", "pw: abc123", "abc123"], ["PW 공백", "PW abc123", "abc123"], ["pass는", "pass는 abc123", "abc123"],
 ["DB password는", "DB password는 hunter2", "hunter2"], ["password is", "password is hunter2", "hunter2"], ["password 공백", "password hunter2", "hunter2"],
 ["api 키:", "api 키: abc123xyz", "abc123xyz"], ["API 키는", "API 키는 abc123xyz", "abc123xyz"], ["api키=", "api키=abc123xyz", "abc123xyz"], ["키는", "키는 abc123xyz", "abc123xyz"],
 ["암호는", "암호는 qwer1234!", "qwer1234!"], ["암호: ", "암호: qwer1234!", "qwer1234!"], ["DB 접속 암호는 …입니다", "DB 접속 암호는 Tr0ub4dor&3 입니다", "Tr0ub4dor&3"],
 ["토큰은", "토큰은 abc123xyz", "abc123xyz"], ["토큰 값", "토큰 값은 abc123xyz", "abc123xyz"], ["인증키", "인증키 abc123xyz", "abc123xyz"],
 ["따옴표", "비번은 \"hunter2\"", "hunter2"], ["작은따옴표", "비번은 'hunter2'", "hunter2"], ["괄호", "비번(hunter2)", "hunter2"], ["괄호2", "비번 (hunter2) 입니다", "hunter2"],
 ["꺾쇠", "비번은 <hunter2>", "hunter2"], ["백틱", "비번은 `hunter2`", "hunter2"], ["대괄호", "비번 [hunter2]", "hunter2"],
 ["조사 에서", "비번에서 hunter2", "hunter2"], ["어미 라고", "비번은 hunter2라고 했다", "hunter2"], ["이랑", "비번이랑 hunter2", "hunter2"],
 ["비번 바로뒤", "비번hunter2", "hunter2"], ["새 비번", "새 비번은 P@ssw0rd 로 변경", "P@ssw0rd"], ["비번 변경", "비번을 P@ssw0rd로 변경했어요", "P@ssw0rd"],
 ["순서 반대", "hunter2가 비번이야", "hunter2"], ["ID/PW", "ID/PW: admin/hunter2", "hunter2"], ["아이디 비번", "아이디 admin 비번 hunter2", "hunter2"],
 ["계정 정보", "계정: admin / hunter2", "hunter2"], ["OTP", "OTP 482913", "482913"], ["otp는", "otp는 482913", "482913"], ["PIN 번호", "PIN 번호 4829", "4829"], ["핀번호", "핀번호 4829", "4829"],
 ["인증 코드", "인증 코드 482913", "482913"], ["인증코드", "인증코드: 482913", "482913"], ["보안코드", "보안코드 482913", "482913"], ["시크릿", "시크릿 키는 abc123xyz", "abc123xyz"],
 ["한글 비번", "비번은 가나다라", "가나다라"], ["숫자+한글 비번", "비번은 1234가나", "1234가나"], ["줄바꿈", "비번:\nhunter2", "hunter2"], ["전각 콜론", "비번：hunter2", "hunter2"],
];
  const KO_BENIGN = ["auth: login ok", "token count 512", "비번 변경 요청 3건", "암호화 방식 AES", "토큰 1234개 사용", "비밀번호 8자 이상", "인증번호 6자리 발송", "비번은 바꿨다.", "토큰은 만료됐다",
 "비밀번호 재설정 메일 발송 완료", "암호 알고리즘은 AES-256", "토큰 사용량 512", "토큰 512", "인증번호 발송 실패 3건", "pass: 491 fail: 2", "session 3 closed", "pin 고정 해제",
 "PIN 입력 오류 2회", "토큰화 과정", "암호화된 파일 12개", "비번 규칙: 8자 이상", "비밀번호 정책 변경", "password reset sent", "토큰 만료 시간 3600초", "auth 서버 재시작",
 "signature 검증 실패", "salt 길이 16", "csrf 검사 통과", "bearer 인증 사용", "jwt 만료", "세션 만료", "sid 없음", "dsn 설정 확인", "인증키 발급 요청 2건", "인증번호 482913 발송(테스트)"];
  // documented limits (docs: 한계): the value before the keyword, a Hangul-only password
  const KO_LIMIT = new Set(["순서 반대", "한글 비번"]);
  // ambiguous, masked on purpose (fail closed): a bare number after 토큰/pass, a real code after 인증번호, and any value
  // after an operator that is not one of the few state words (auth: login ok)
  const KO_FAIL_CLOSED = new Set(["토큰 512", "pass: 491 fail: 2", "인증번호 482913 발송(테스트)", "auth: login ok"]);
  ok("probe-ko: 61 sentences, 35 benign", KO_LEAK.length === 61 && KO_BENIGN.length === 35);
  for (const [lab, t, sec] of KO_LEAK) {
    const x = redactText(t).text, blocked = residualSecrets(x).length > 0;
    if (KO_LIMIT.has(lab)) ok(`probe-ko limit still documented: ${lab}`, x.includes(sec) && !blocked);
    else ok(`probe-ko: ${lab} masked or blocked`, blocked || !x.includes(sec), x);
  }
  for (const t of KO_BENIGN) {
    const x = redactText(t).text, blocked = residualSecrets(x).length > 0;
    if (KO_FAIL_CLOSED.has(t)) ok(`probe-ko fail-closed: ${t} value gone, not blocked`, !x.includes(t.match(/\d{3,}|login/)[0]) && !blocked, x);
    else ok(`probe-ko benign kept: ${t}`, x === t && !blocked, x);
  }
  const V = "hunter2hunter2";
  const K2_KEYS = ["userPassword","db.password","DB-PASS","mysql_pwd","PGPASSWORD","api_secret","apiSecret","client-secret","consumer_key","consumerSecret","private_token","oauth_token",
 "aws_access_key_id","secret_access_key","SecretAccessKey","x-api-token","X-Auth","pass1","passwd2","password_hash","password_confirm","passwordConfirmation","new_password","oldPassword",
 "pin_code","pinCode","otp_code","otpSecret","mfa_secret","totp","totp_secret","recovery_code","backup_codes","license_key","licenseKey","serial_key","encryption_key","enc_key","master_key",
 "signing_key","webhook_secret","bot_token","botToken","refresh","key","apikey_v2","비밀키","개인키","보안키","접속암호","db비번","로그인 비밀번호","결제 비밀번호","인증 코드","OTP번호","secret-token",
 "password_set","password_mode","password_value","token_value","auth_key","authKey","auth_code","authCode","sessionKey","session_token","cookie_secret","login_pw","userPw","admin_pass","rootpass",
 "passcode","pass_phrase","keyphrase","mnemonic","seed_phrase","private","privateKeyPem","client_key","app_key","appSecret","access_code","verification_code","sms_code","2fa_code"];
  ok("probe-k2: 85 keys", K2_KEYS.length === 85);
  for (const k of K2_KEYS) {
    const deep = redactDeep({ [k]: V }).value[k] !== V, text = !redactText(`${k}: ${V}`).text.includes(V), json = !redactText(`{"${k}": "${V}"}`).text.includes(V);
    ok(`probe-k2: ${k} masked (object, text, JSON) and flagged raw`, deep && text && json && residualSecrets({ [k]: V }).length > 0, JSON.stringify({ deep, text, json }));
  }
  const K2_BENIGN = ["auth_url","token_endpoint","password_policy","secret_name","author_id","pinned","passport_no","compass_heading","bypass_cache","sidebar_width","sessions_total","signatureValid",
 "tokenizer_path","max_tokens","refresh_tokens","session_count","is_authenticated","has_pin","keyboard_layout","monkey_patch","salted","dsn_host","credits","auth_method","pass_rate","pass_count","passed","pin_count","sig_figs","otp_enabled"];
  for (const k of K2_BENIGN) {
    const masked = redactDeep({ [k]: "42" }).value[k] !== "42";
    if (k === "refresh_tokens") ok("probe-k2: refresh_tokens is a list of tokens, masked", masked);
    else ok(`probe-k2 benign kept: ${k}`, !masked && redactText(`${k}: 42`).text === `${k}: 42`);
  }
}
// Fresh variants written for this round, in neither probe (overfit check): sentences, key=value text and object keys.
{
  const SENT_POS = [["관리자 패스워드는 Zx9!q", "Zx9!q"], ["SSH 키: abcd1234ef", "abcd1234ef"], ["secret key is s3cr3tv4l", "s3cr3tv4l"],
    ["The password was letmein99", "letmein99"], ["wifi 비번 = qwerty123", "qwerty123"], ["OTP 코드는 739201", "739201"], ["pin은 0420", "0420"],
    ["복구 코드: 8f3k-2m9q", "8f3k-2m9q"], ["Recovery code 4821-9932", "4821-9932"], ["API key = AKx9q2", "AKx9q2"], ["토큰값은 tk_9a8b", "tk_9a8b"],
    ["인증 키는 K2x9", "K2x9"], ["master password: hunter2", "hunter2"], ["보안 코드 739", "739"], ["비밀키는 abc123", "abc123"],
    ["계정은 root / toor99", "toor99"], ["새 암호로 Summer2027!을 씀", "Summer2027!"], ["passcode 7731 입력", "7731"], ["시크릿은 sk9x", "sk9x"],
    ["개인 키는 'pk_77a'", "pk_77a"], ["PIN: 1357", "1357"]];
  for (const [t, sec] of SENT_POS) { const x = redactText(t).text; ok(`fresh: ${t} masked`, !x.includes(sec) || residualSecrets(x).length > 0, x); }
  const SENT_NEG = ["password manager 사용 권장", "token budget 초과", "키워드 추천", "핀셋 준비", "secret 관리 정책", "passport 번호 확인", "compass heading 270",
    "인증 완료", "비밀 유지 서약", "토큰 발급 API", "the key is in the drawer", "pin 번호 변경 안내", "키가 크다", "암호 해독 수업", "비밀번호 찾기 링크"];
  for (const t of SENT_NEG) { const x = redactText(t).text; ok(`fresh kept: ${t}`, x === t && residualSecrets(x).length === 0, x); }
  const V = "hunter2hunter2";
  for (const k of ["wifiPassword", "stripe_secret_key", "admin_pw", "payment_pin", "invite_code", "OTP_CODE", "db_pass", "user.passcode", "resetToken"]) {
    ok(`fresh key: ${k} masked`, redactDeep({ [k]: V }).value[k] !== V && !redactText(`${k}=${V}`).text.includes(V) && residualSecrets({ [k]: V }).length > 0);
  }
  for (const k of ["status_code", "primary_key", "pass_count", "error_code", "sort_key", "country_code", "auth_url", "pinned_at"]) {
    ok(`fresh key kept: ${k}`, redactDeep({ [k]: "ABC" }).value[k] === "ABC" && redactText(`${k}: ABC`).text === `${k}: ABC`);
  }
}

// security review of ca9a695: a key=value value is exempt only as a whole (every token ordinary, unquoted); the residual
// check is stricter than the masker; the id or header of a credential is a secret.
{
  const V = "hunter2hunter2";
  for (const [s, v] of [["password: reset hunter2", "hunter2"], ["password: ok hunter2x", "hunter2x"], ["token: expired but x9k2", "x9k2"], ['password: "ok"', "ok"],
    ["password = 'none'", "none"], ["비번: 가나다라", "가나다라"], ["secret: login zq81", "zq81"], ["api_key: must be a1b2c3", "a1b2c3"]]) {
    const x = redactText(s); ok(`whole value: ${s} raw value gone`, !x.text.includes(v) && residualSecrets(x.text).length === 0, JSON.stringify(x));
  }
  // after an operator the value is masked by default (Sentinel re-check 6): sentences and ordinary words are values too
  for (const [s, v] of [["auth: login ok", "login"], ["password: must be rotated", "must"], ["auth: login ok user_id=8812 session_count=3", "login"], ["password: reset sent", "reset"]]) {
    const x = redactText(s); ok(`whole value: ${s} masked by default, not blocked`, !x.text.includes(v) && residualSecrets(x.text).length === 0, JSON.stringify(x));
  }
  for (const s of ["token: expired", "token: expired for user_id=8812", "password: none", "secret = null", "api_key=${API_KEY}", "password: ***", "password: <your-password>", "password: [REDACTED]"]) {
    const x = redactText(s); ok(`whole value: ${s} kept (state word or placeholder), not blocked`, x.text === s && residualSecrets(x.text).length === 0, JSON.stringify(x));
  }
  // stricter second layer: values the masker keeps by the Hangul or unit rule still block when left raw
  ok("residual stricter: raw Hangul sentence value blocks", residualSecrets({ s: "비번: 바꿨다 어제" }).length > 0);
  ok("residual stricter: raw number-with-unit value blocks", residualSecrets({ s: "pin: 1234개" }).length > 0);
  ok("residual: a raw multi-word value with a secret in it blocks", residualSecrets({ s: "password: reset hunter2" }).length > 0);
  for (const k of ["secret_id", "VAULT_SECRET_ID", "secretId", "auth_header", "token_id", "cookie_header", "AuthorizationHeader"]) {
    ok(`credential id/header: ${k} masked and flagged raw`, redactDeep({ [k]: V }).value[k] !== V && !redactText(`${k}: ${V}`).text.includes(V)
      && residualSecrets({ [k]: V }).length > 0);
  }
  for (const k of ["user_id", "request_id", "content_header", "trace_id"]) ok(`plain id/header: ${k} kept`, redactDeep({ [k]: V }).value[k] === V);
}

// Sentinel re-check 6 (ca9a695 FAIL): after an explicit operator a value is masked by default; the broad prose word list
// (STATUS_WORDS) is not used there nor in the residual check, and holds no common weak password. Every positive check
// here is "the raw value is gone", not "something was masked": masking the separator (| or →) and leaving the value
// counted as masked before.
{
  const gone = (out, v) => !new RegExp(`(?<![A-Za-z0-9])${v.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}(?![A-Za-z0-9])`).test(out);
  const WEAK = ["guest", "test", "temp", "user", "default", "admin", "login", "access", "public", "private", "sample", "example", "backup",
    "server", "service", "support", "data", "database", "db", "api", "key", "code", "local", "internal", "new", "old", "temporary", "santa", "1234"];
  // weak values after an operator, in text (the JSON string is what a tool returns) and as objects
  for (const s of ["password: guest", "password=test", "DB_PASSWORD=temp", "pass: user", "password: default", "RABBITMQ_DEFAULT_PASS=guest",
    "비밀번호: test", "api_key=test", "token: sample", "secret: santa", '{"password":"guest"}', "db:\n  password: test\n", 'password = "user"',
    "X-Api-Key: test", "[db]\npass = temp", '{"api_key": "sample"}', "token: 'default'", "password:\n  guest", "password:\tguest",
    "admin password is test", "비번은 guest", "password guest"]) {
    const v = s.match(/(guest|test|temp|user|default|sample|santa)(?![\s\S]*(?:guest|test|temp|user|default|sample|santa))/)[1];
    const x = redactText(s).text;
    ok(`weak value: ${JSON.stringify(s)} raw value gone, not blocked`, gone(x, v) && residualSecrets(x).length === 0, x);
    ok(`weak value: ${JSON.stringify(s)} raw left alone blocks`, residualSecrets(s).length > 0 || !/[:=]/.test(s));
  }
  for (const v of WEAK) {
    for (const f of [(w) => `password: ${w}`, (w) => `DB_PASSWORD=${w}`, (w) => `{"api_key":"${w}"}`, (w) => `X-Auth-Token: ${w}`]) {
      const s = f(v), x = redactText(s).text;
      ok(`weak value ${v}: ${s} raw value gone`, gone(x, v) && residualSecrets(x).length === 0, x);
      ok(`weak value ${v}: ${s} raw blocks`, residualSecrets(s).length > 0);
    }
    ok(`weak value ${v}: object masked`, redactDeep({ password: v }).value.password !== v);
  }
  // Sentinel's 14 key=value forms × {guest, test, temp, user, hunter2}: masked, or blocked (the value on the next line
  // after a bare key is blocked, fail closed)
  const FORMS = [(v) => `{\\"password\\":\\"${v}\\"}`, (v) => `password := ${v}`, (v) => `password => ${v}`, (v) => `password == ${v}`,
    (v) => `"password" : "${v}"`, (v) => `PASSWORD:  ${v}  # dev`, (v) => `password: "${v}"`, (v) => `--password=${v}`, (v) => `password='${v}'`,
    (v) => `passwd: ${v}\nuser: x`, (v) => `secret_key = ${v}`, (v) => `Password : ${v}`, (v) => `<password>${v}</password>`, (v) => `password\n= ${v}`];
  let formsOk = 0;
  for (const f of FORMS) for (const v of ["guest", "test", "temp", "user", "hunter2"]) {
    const s = f(v), x = redactText(s).text, blocked = residualSecrets(x).length > 0;
    if (blocked || gone(x.replace(/\nuser: x$/, ""), v)) formsOk++; else ok(`key=value form: ${JSON.stringify(s)} masked or blocked`, false, x);
  }
  ok("key=value forms: 70/70 masked or blocked", formsOk === 70, formsOk);
  // structured tool output: XML element and name/value pairs (k8s env)
  const k8s = { env: [{ name: "DB_PASSWORD", value: "test" }, { name: "LOG_LEVEL", value: "debug" }] };
  const kx = redactDeep(k8s).value;
  ok("name/value pair: sensitive name masks value, other pair kept", kx.env[0].value !== "test" && kx.env[1].value === "debug" && residualSecrets(kx).length === 0);
  ok("name/value pair: raw blocks", residualSecrets(k8s).length > 0);
  ok("xml element: <password> masked", gone(redactText("<password>hunter2</password>").text, "hunter2") && residualSecrets("<password>hunter2</password>").length > 0);
  for (const s of ["<password></password>", "<password>none</password>", "<title>password</title>", "<keyboard>x</keyboard>"]) ok(`xml kept: ${s}`, redactText(s).text === s && residualSecrets(s).length === 0);

  // the 65 Sentinel variants (/tmp/sentinel-acp21f-variants.json, written blind); values are fake and low-entropy
  const SEC = [["s01", "DB 비밀번호는 hunter2 입니다.", "hunter2"], ["s02", "비번: qwerty12", "qwerty12"], ["s03", "관리자 계정 비번 abc123 으로 바꿔놨어요", "abc123"],
    ["s04", "password: hunter2", "hunter2"], ["s05", "The password is qwerty12", "qwerty12"], ["s06", "root password was abc123 until yesterday", "abc123"],
    ["s07", "인증번호 482913 입력하세요", "482913"], ["s08", "OTP: 482913", "482913"], ["s09", "Your verification code is 482913.", "482913"],
    ["s10", "카드 PIN 번호는 4829", "4829"], ["s11", "API_KEY=abc123xyz", "abc123xyz"], ["s12", "api key: testkey123", "testkey123"],
    ["s13", "token=hunter2token", "hunter2token"], ["s14", "계정 admin / 비번 hunter2", "hunter2"], ["s15", "login: admin, pw: qwerty12", "qwerty12"],
    ["s16", "DATABASE_URL=postgres://app:hunter2@db.local:5432/app", "hunter2"], ["s17", "와이파이 비밀번호 qwerty12 야", "qwerty12"], ["s18", "암호는 \"hunter2\"", "hunter2"],
    ["s19", "비밀번호를 hunter2로 설정했습니다", "hunter2"], ["s20", "비밀 번호 : abc123", "abc123"], ["s21", "패스워드가 qwerty12이라서 바꿔야 함", "qwerty12"],
    ["s22", "스테이징 서버(비번 hunter2)에 접속 후 재시작", "hunter2"], ["s23", "- 비밀번호\n  hunter2", "hunter2"], ["s24", "| 항목 | 값 |\n|---|---|\n| 비밀번호 | qwerty12 |", "qwerty12"],
    ["s25", "SECRET_KEY = 'abc123'", "abc123"], ["s26", "시크릿 키: qwerty12", "qwerty12"], ["s27", "복구 코드: 4829-1357-2468", "4829-1357-2468"],
    ["s28", "backup codes: 48291357 24681357", "48291357"], ["s29", "Authorization: Bearer abc123token", "abc123token"], ["s30", "액세스 토큰은 hunter2tok 이에요", "hunter2tok"],
    ["s31", "staging pw는 qwerty12임", "qwerty12"], ["s32", "문자로 온 인증 코드가 482913 이었어", "482913"], ["s33", "user=deploy pass=hunter2", "hunter2"],
    ["s34", "passwd hunter2", "hunter2"], ["s35", "NAS 접속 정보: id admin, password `abc123`", "abc123"], ["s36", "비밀번호 → hunter2", "hunter2"],
    ["s37", "hunter2 가 비밀번호임", "hunter2"], ["s38", "현관 도어락 번호 482913#", "482913"], ["s39", "mysql -u root -phunter2 -h 10.0.0.5", "hunter2"],
    ["s40", "비.번 = qwerty12", "qwerty12"], ["s41", "OpenAI 키 sk-abc123 넣어둠", "sk-abc123"], ["s42", "PW（hunter2）", "hunter2"],
    ["s43", "비밀번호:\nqwerty12", "qwerty12"], ["s44", "그 계정 password가 뭐냐면 abc123", "abc123"], ["s45", "redis://:hunter2@cache:6379/0", "hunter2"]];
  // documented limits (docs: 한계): value before the keyword, no keyword, a CLI flag, punctuation inside the keyword, a word between
  const S_LIMIT = new Set(["s37", "s38", "s39", "s40", "s44"]);
  ok("sentinel6: 45 secret variants", SEC.length === 45);
  for (const [id, t, v] of SEC) {
    const x = redactText(t).text, blocked = residualSecrets(x).length > 0;
    if (S_LIMIT.has(id)) ok(`sentinel6 limit still documented: ${id}`, x.includes(v) && !blocked, x);
    else ok(`sentinel6 ${id}: raw value gone (not just something masked)`, !blocked && !x.includes(v), x);
  }
  const BEN = ["비번 변경 요청 3건 처리 완료", "암호화 방식 AES-256 사용", "token count 512 exceeded", "API 키 발급 절차 문의", "비밀번호 재설정 메일이 안 온다는 문의",
    "password reset flow fixed in v2.3", "OTP 만료 시간을 5분으로 변경", "토큰 만료 시 재로그인 필요", "secret rotation scheduled for Friday", "PIN 입력 화면 UI 수정",
    "인증번호 발송 실패율 2%", "the key insight is caching", "비밀번호 정책: 최소 12자, 특수문자 포함", "max_tokens: 4096", "복구 코드 기능 추가 예정",
    "passwordless login 도입 검토", "API key 누락으로 401 에러 발생", "접속 문자열 형식은 postgres://user@host/db"];
  for (const t of BEN) ok(`sentinel6 benign kept: ${t}`, redactText(t).text === t && residualSecrets(t).length === 0, redactText(t).text);
  // b04 auth: login ok and b20 token: [REDACTED] 처리 확인 are masked on purpose (a value after an operator); not blocked
  for (const [t, v] of [["auth: login ok", "login"], ["token: [REDACTED] 처리 확인", "처리"]]) { const x = redactText(t).text; ok(`sentinel6 masked on purpose: ${t}`, !x.includes(v) && residualSecrets(x).length === 0, x); }
  // over-masking Sentinel found in ca9a695: bare pass/key are keywords only before an operator, a particle or is/was;
  // "token <number>" is a count
  for (const t of ["the key point is latency", "the key insight is caching", "key takeaway: ship it", "pass 3 of 5 succeeded", "token 512 used",
    "# pass 46", "# fail 0", "secretKeyRef:", "not ok 12 - login rejects expired token\n  expected: 401, actual: 500", "the key is in the drawer", "비밀번호 변경 완료", "| 키 | 값 |", "password manager 사용 권장"]) {
    ok(`sentinel6 over-mask fixed: ${t}`, redactText(t).text === t && residualSecrets(t).length === 0, redactText(t).text);
  }
  for (const [t, v] of [["pass: hunter2", "hunter2"], ["key: abc123xyz", "abc123xyz"], ["the key is abc123xyz", "abc123xyz"], ["pass는 abc123", "abc123"],
    ["| password | guest |", "guest"], ["비밀번호 - hunter2", "hunter2"], ["- API key\n  AKx9q2x", "AKx9q2x"], ["security code is 739", "739"],
    ["(PIN 4829)을 입력", "4829"], ["amqp://:guest@mq:5672/", "guest"], ["password: ${PW:-hunter2}", "hunter2"], ["password: <hunter2>", "hunter2"],
    ["password: <guest>", "guest"], ["password: ****hunter2", "hunter2"], ["password: [REDACTED] hunter2", "hunter2"]]) {
    const x = redactText(t).text; ok(`sentinel6 still masked: ${t}`, !x.includes(v) && residualSecrets(x).length === 0, x);
  }
}

// security review of a907924: bare pass/key with a space/bracket/cell still mask a credential-shaped value; a keyword
// is skipped as the value only before a real keyword/value construct; "token <number>" is a count only with count
// context; name/value pairs in JSON, escaped JSON and YAML text; XML CDATA and comments (masker and residual)
{
  for (const [t, v] of [["pass hunter2", "hunter2"], ["pass (hunter2)", "hunter2"], ["| pass | hunter2 |", "hunter2"], ["key abc123xyz", "abc123xyz"],
    ["비번 password 입니다", "password"], ["비번 password", "password"], ["secret token abc123", "abc123"], ["security token 482913", "482913"],
    ["token 482913", "482913"], ['{"name":"DB_PASSWORD","value":"test"}', "test"], ['{\\"name\\":\\"DB_PASSWORD\\",\\"value\\":\\"test\\"}', "test"],
    ['{"value":"hunter2","name":"api_key"}', "hunter2"], ["- name: DB_PASSWORD\n  value: hunter2", "hunter2"], ["env:\n- name: DB_PASSWORD\n  value: 'temp'", "temp"],
    ["<password><![CDATA[hunter2]]></password>", "hunter2"], ["<password><!-- x -->hunter2</password>", "hunter2"]]) {
    const x = redactText(t).text;
    ok(`review a907924: ${JSON.stringify(t)} raw value gone, not blocked`, !new RegExp(`(?<![A-Za-z0-9])${v}(?![A-Za-z0-9])`).test(x) && residualSecrets(x).length === 0, x);
  }
  for (const t of ['{"name":"DB_PASSWORD","value":"test"}', "- name: DB_PASSWORD\n  value: hunter2", '{"value":"hunter2","name":"api_key"}',
    "<password><![CDATA[hunter2]]></password>", "<password><!-- x -->hunter2</password>", "<password>hunter2"]) ok(`review a907924: raw ${JSON.stringify(t)} blocks`, residualSecrets(t).length > 0);
  for (const t of ["pass 3 of 5 succeeded", "# pass 46", "the key point is latency", "key takeaway: ship it", "token 512 used", "tokens 4096 max",
    "secret key is in the vault", "- name: LOG_LEVEL\n  value: debug", '{"name":"DB_PASSWORD","value":null}',
    "<password>[REDACTED:secret]</password>", "<password></password>", "- name: DB_HOST\n  value: 10.0.5.2\n- name: DB_PASSWORD\n  valueFrom:\n    secretKeyRef:\n      name: db"]) {
    ok(`review a907924 kept: ${JSON.stringify(t)}`, redactText(t).text === t && residualSecrets(t).length === 0, redactText(t).text);
  }
  // a JSON string is also masked as the structure it encodes: the label rule over-masks the secretKeyRef pointer name
  // (accepted), keeps the label, and the result is not blocked
  const ref = redactDeep('{"name":"DB_PASSWORD","valueFrom":{"secretKeyRef":{"name":"db"}}}').value;
  ok("label rule: secretKeyRef pointer over-masked, label kept, not blocked", ref === '{"name":"DB_PASSWORD","valueFrom":{"secretKeyRef":{"name":"[REDACTED:secret]"}}}' && residualSecrets(ref).length === 0, ref);
}

// security review of cbefdc6: pair values are masked whole (escape depth, YAML '' and block scalars, line ends, other
// fields between name and value, any name characters); the residual check accepts only an exact mask or state word
{
  for (const [t, v] of [['{"name":"DB_PASSWORD","value":"ab\\"cd hunter2"}', "hunter2"], ['{\\"name\\":\\"DB_PASSWORD\\",\\"value\\":\\"ab\\\\\\"cd hunter2\\"}', "hunter2"],
    ["- name: DB_PASSWORD\n  value: hunter2 extra words", "extra"], ["- name: DB_PASSWORD\n  value: |\n    hunter2\n    line2\n- name: X\n  value: y", "hunter2"],
    ["- name: DB_PASSWORD\n  value: 'it''s hunter2'", "hunter2"], ['{"name":"DB_PASSWORD","type":"x","value":"hunter2"}', "hunter2"],
    ['{"name":"app/db:password","value":"hunter2"}', "hunter2"], ["{name: DB_PASSWORD, value: hunter2 x, other: 1}", "hunter2"],
    ['{"value":"hunter2","type":"x","name":"api_key"}', "hunter2"]]) {
    const x = redactDeep(t).value /* the real masker: text rules + JSON structure */;
    ok(`review cbefdc6: ${JSON.stringify(t)} raw value gone, not blocked`, !x.includes(v) && residualSecrets(x).length === 0, x);
    ok(`review cbefdc6: raw ${JSON.stringify(t)} blocks`, residualSecrets(t).length > 0);
  }
  for (const t of ["- name: DB_PASSWORD\n  value: [REDACTED:secret] hunter2", '{"name":"DB_PASSWORD","value":"[REDACTED:secret]" hunter2}', "- name: DB_PASSWORD\n  value: |\n    hunter2"]) {
    ok(`review cbefdc6: residual blocks ${JSON.stringify(t)}`, residualSecrets(t).length > 0);
  }
  const k8sText = "env:\n- name: DB_HOST\n  value: 10.0.5.2\n- name: DB_PASSWORD\n  valueFrom:\n    secretKeyRef:\n      name: orders-db\n      key: password\n";
  ok("review cbefdc6: a nested key: password never reaches the previous item's value", redactText(k8sText).text.includes("value: 10.0.5.2"), redactText(k8sText).text);
  ok("review cbefdc6: block scalar keeps the next item", redactText("- name: DB_PASSWORD\n  value: |\n    hunter2\n- name: LOG\n  value: debug").text.endsWith("- name: LOG\n  value: debug"));
  const t0 = Date.now(); redactText("<password>" + "<!--a-->".repeat(5000) + "x<"); residualSecrets("<password>" + "<!--a-->".repeat(5000) + "x<");
  ok("review cbefdc6: XML comment runs stay linear", Date.now() - t0 < 500, Date.now() - t0);
}

// security review of 64dc2e4: block scalar indicators in either order, CRLF, tags/anchors; a value on the next line and
// multi-line plain scalars; the pair's own object found through nested objects (depth- and quote-aware) and YAML indentation
{
  for (const t of ["- name: DB_PASSWORD\n  value: |2-\n    hunter2", "- name: DB_PASSWORD\r\n  value: |\r\n    hunter2\r\n", "- name: DB_PASSWORD\n  value: !!str |\n    hunter2",
    "- name: DB_PASSWORD\n  value: &a >-\n    hunter2", "- name: DB_PASSWORD\n  value:\n    hunter2", "- name: DB_PASSWORD\n  value: abc\n    hunter2",
    '{"name":"DB_PASSWORD","meta":{"a":1},"value":"hunter2"}', '{"value":"hunter2","meta":{"a":{"b":"}"}},"name":"DB_PASSWORD"}', '{"name":"DB_PASSWORD","value":\n  "hunter2"}',
    "- value: hunter2\n  name: DB_PASSWORD", '[{"name":"LOG","value":"debug"},{"name":"DB_PASSWORD","value":"hunter2"}]']) {
    const x = redactDeep(t).value /* the real masker: text rules + JSON structure */;
    ok(`review 64dc2e4: ${JSON.stringify(t)} raw value gone, not blocked`, !x.includes("hunter2") && residualSecrets(x).length === 0, x);
    ok(`review 64dc2e4: raw ${JSON.stringify(t)} blocks`, residualSecrets(t).length > 0);
  }
  for (const t of ["- name: DB_PASSWORD\n  value: [REDACTED:secret]\n    hunter2", "- name: DB_PASSWORD\n  value:\n    hunter2"]) ok(`review 64dc2e4: residual blocks ${JSON.stringify(t)}`, residualSecrets(t).length > 0);
  const x = redactText("- name: DB_PASSWORD\n  value: x\n- name: LOG\n  value: debug").text;
  ok("review 64dc2e4: the next list item is its own pair", x.endsWith("- name: LOG\n  value: debug") && residualSecrets(x).length === 0, x);
  // a one-line JSON array is one segment: the sibling's value is masked too (over-masking, documented), never a leak
  const y = redactText('[{"name":"LOG","value":"debug"},{"name":"DB_PASSWORD","value":"hunter2"}]').text;
  ok("review 64dc2e4: one-line JSON env array: secret gone, not blocked (sibling masked too)", !y.includes("hunter2") && residualSecrets(y).length === 0, y);
}

// security review of b0d25db: a value of an outer object after a nested pair; quote state for the forward and backward
// scans (braces inside strings, escaped JSON); flow decided by a real unclosed brace, flow plain values across newlines;
// an object the scanner cannot bound blocks
{
  for (const t of ['{"value":"hunter2","inner":{"name":"password","value":"y1z2"},"name":"api_key"}', '{"name":"api_key","note":"a}b","value":"hunter2"}',
    '{"note":"x{y","name":"api_key","value":"hunter2"}', '{\\"name\\":\\"api_key\\",\\"note\\":\\"a}b\\",\\"value\\":\\"hunter2\\"}',
    "{name: api_key, value: it's hunter2}"]) {
    const x = redactDeep(t).value /* the real masker: text rules + JSON structure */;
    ok(`review b0d25db: ${JSON.stringify(t)} raw value gone, not blocked`, !x.includes("hunter2") && residualSecrets(x).length === 0, x);
    ok(`review b0d25db: raw ${JSON.stringify(t)} blocks`, residualSecrets(t).length > 0);
  }
  // an unclosed object, a long YAML item, a flow value continued on the next line: never sent raw (masked, or blocked)
  for (const t of ['{"name":"DB_PASSWORD","value":"hunter2"', "- name: DB_PASSWORD\n" + "  x: 1\n".repeat(900) + "  value: hunter2", '{"name":"api_key","value":abc\n hunter2}']) {
    const x = redactText(t).text;
    ok(`review b0d25db: ${JSON.stringify(t.slice(0, 40))} (${t.length} chars) masked or blocked`, !x.includes("hunter2") || residualSecrets(x).length > 0, x);
    ok(`review b0d25db: raw ${JSON.stringify(t.slice(0, 40))} blocks`, residualSecrets(t).length > 0);
  }
}

// security review of 14bf6f7: delimiter quotes by escape depth (an escaped backslash before a closing quote), a stray
// quote before the JSON (reset at a newline; an open string at the end blocks), YAML '' inside a flow mapping
{
  for (const t of ['{"name":"api_key","note":"a\\\\","m":{"x":"}"},"value":"hunter2"}', '{\\"name\\":\\"api_key\\",\\"note\\":\\"a\\\\\\\\\\",\\"value\\":\\"hunter2\\"}',
    'he said "hi\n{"name":"api_key","value":"hunter2"}', "it's a log {\"name\":\"api_key\",\"value\":\"hunter2\"}", "{name: api_key, note: 'it''s }', value: hunter2}"]) {
    const x = redactDeep(t).value /* the real masker: text rules + JSON structure */;
    ok(`review 14bf6f7: ${JSON.stringify(t)} raw value gone, not blocked`, !x.includes("hunter2") && residualSecrets(x).length === 0, x);
    ok(`review 14bf6f7: raw ${JSON.stringify(t)} blocks`, residualSecrets(t).length > 0);
  }
  for (const t of ['he said "hi {"name":"api_key","value":"hunter2"}', 'a "b" c" {"name":"api_key","meta":{"z":1},"value":"hunter2"}']) {
    const x = redactDeep(t).value /* the real masker: text rules + JSON structure */; ok(`review 14bf6f7: a stray quote does not matter: ${JSON.stringify(t)} masked, not blocked`, !x.includes("hunter2") && residualSecrets(x).length === 0, x);
  }
}

// security review of 064dd82: no quote/bracket parser left to desync. A multi-line double-quoted YAML scalar with a brace,
// single quotes with backslashes, a newline inside a quoted value: the pair's segment covers every value field
{
  for (const t of ['- name: DB_PASSWORD\n  value: "ab{c\n    hunter2"\n', "{name: api_key, note: 'a\\'}', value: 'x\\' hunter2'}", '{"name":"api_key","v2":"\\n","value":"hun\\"ter2 hunter2"}',
    "- name: DB_PASSWORD\n  note: \"x\n- y\"\n  value: hunter2"]) {
    const x = redactText(t).text;
    ok(`review 064dd82: ${JSON.stringify(t)} never raw (masked, or blocked)`, !x.includes("hunter2") || residualSecrets(x).length > 0, x);
    ok(`review 064dd82: raw ${JSON.stringify(t)} blocks`, residualSecrets(t).length > 0);
  }
  const k = "env:\n- name: DB_HOST\n  value: 10.0.5.2\n- name: DB_PASSWORD\n  value: hunter2\n- name: LOG_LEVEL\n  value: debug\n";
  const kx = redactText(k).text;
  ok("review 064dd82: YAML env entries are separate segments", kx.includes("value: 10.0.5.2") && kx.includes("value: debug") && !kx.includes("hunter2") && residualSecrets(kx).length === 0, kx);
}

// security review of 0e72f6e: a nested "- name:" list does not end its parent item (either order), a value whose
// first line leaves a bracket or quote open runs to the segment end, overlapping spans widen the mask, and only a
// token that is entirely a mask counts as masked
{
  for (const t of ["- name: DB_PASSWORD\n  items:\n    - name: x\n  value: hunter2", "- value: hunter2\n  items:\n    - key: y\n  name: DB_PASSWORD",
    "name: DB_PASSWORD\nitems:\n  - name: x\nvalue: hunter2", '{"name":"api_key","value":{\n"a":"hunter2"\n}}', '{"name":"api_key","value":[\n"hunter2"]}',
    '{"name":"api_key","value":\n{\n"a":"hunter2"\n}}', '- name: api_key\n  value: "abc\nhunter2"', '{"name":"api_key","value":"x"} {"name":"password","value":\n"hunter2"}',
    "password_list:\n- name: api_key\n  value: hunter2[REDACTED]", "- name: DB_PASSWORD\n  value: hunter2[REDACTED:email]", '{"name":"api_key","value":"[REDACTEDhunter2]"}']) {
    const x = redactText(t).text;
    ok(`review 0e72f6e: ${JSON.stringify(t)} raw value gone, not blocked`, !x.includes("hunter2") && residualSecrets(x).length === 0, x);
    ok(`review 0e72f6e: raw ${JSON.stringify(t)} blocks`, residualSecrets(t).length > 0);
  }
  for (const t of ["- name: DB_PASSWORD\n  value: [REDACTED]", '{"name":"api_key","value":""}', "- name: DB_PASSWORD\n  value: ok"])
    ok(`review 0e72f6e: a whole mask or state word is still accepted: ${JSON.stringify(t)}`, residualSecrets(t).length === 0);
  const n = "env:\n- name: DB_PASSWORD\n  value: hunter2\n  sub:\n    - name: inner\n      value: 1\n- name: LOG_LEVEL\n  value: debug\n";
  const nx = redactText(n).text;
  ok("review 0e72f6e: a sibling after a nested list is still its own segment", nx.includes("value: debug") && !nx.includes("hunter2") && residualSecrets(nx).length === 0, nx);
}

// security review of e66a085: a "-" line after a value is accepted only as a "- key:" item left of the value's key
// (a sequence entry or a removed diff line may still be the value); a diff marker counts as indentation; a block
// scalar header or a sequence as the value runs to the segment end
{
  for (const t of ["- name: DB_PASSWORD\n  value:\n  - a\n  - hunter2", "name: DB_PASSWORD\nvalue:\n- a\n- hunter2", "-- name: DB_PASSWORD\n-  value: |\n-    hunter2",
    "-- name: DB_PASSWORD\n-  value: >-\n-    hunter2", "- name: DB_PASSWORD\n  value: |\n  hunter2", "- name: DB_PASSWORD\n  value: &a !!str |2\n    hunter2",
    "-- name: DB_PASSWORD\n-  value: abc\n-    hunter2", "+- name: DB_PASSWORD\n+  value: abc\n+    hunter2", "- name: DB_PASSWORD\n  value: x\n  - hunter2"]) {
    const x = redactText(t).text;
    ok(`review e66a085: ${JSON.stringify(t)} raw value gone, not blocked`, !x.includes("hunter2") && residualSecrets(x).length === 0, x);
    ok(`review e66a085: raw ${JSON.stringify(t)} blocks`, residualSecrets(t).length > 0);
  }
  for (const t of ["- name: DB_PASSWORD\n  value: [REDACTED]\n  - hunter2", "- name: DB_PASSWORD\n  value: ok\n  - hunter2", "-- name: DB_PASSWORD\n-  value: ok\n-    hunter2"])
    ok(`review e66a085: an accepted-looking value followed by a non-item "-" line blocks: ${JSON.stringify(t)}`, residualSecrets(t).length > 0);
  for (const t of ["- name: DB_PASSWORD\n  value: ok\n- name: HOST\n  value: x", "-- name: DB_PASSWORD\n-  value: ok\n-- name: HOST"])
    ok(`review e66a085: a real next item is still accepted: ${JSON.stringify(t)}`, residualSecrets(t).length === 0);
}

// security review of c31a6c9: a diff marker always counts as indentation (so "-    x: hunter2" is deeper than
// "-  value:"), a "- key:" item is accepted only when its key is not right of the value's key, blank lines do not end
// the check (the first non-blank line is judged), and a mid-line key uses the line's leading whitespace as its column
{
  const base = ["-- name: DB_PASSWORD\n-  value:\n-    user: admin\n-    foo: hunter2", "-- name: DB_PASSWORD\n-  value: abc\n-    x: hunter2",
    "- name: DB_PASSWORD\n  value: ok\n\n  - hunter2", "- name: DB_PASSWORD\n  value: [REDACTED]\n\n    hunter2", "- name: DB_PASSWORD\n  value: ok\n  -\n    hunter2",
    '- {"name": "DB_PASSWORD", "value": "x",\n  "v2": "hunter2"}', "-- name: DB_PASSWORD\n-  value: ok\n\n-    x: hunter2"];
  for (const t of [...base, ...base.map((u) => u.replace(/\n/g, "\r\n"))]) {
    const x = redactText(t).text;
    ok(`review c31a6c9: ${JSON.stringify(t)} raw value gone, not blocked`, !x.includes("hunter2") && residualSecrets(x).length === 0, x);
    ok(`review c31a6c9: raw ${JSON.stringify(t)} blocks`, residualSecrets(t).length > 0);
  }
  for (const t of ["- name: DB_PASSWORD\n  value: [REDACTED]\n\n  - hunter2", "-- name: DB_PASSWORD\n-  value: ok\n-    x: hunter2", "- name: DB_PASSWORD\n  value: ok\n\n\n    hunter2"])
    ok(`review c31a6c9: accepted-looking value then a deeper or non-item line blocks: ${JSON.stringify(t)}`, residualSecrets(t).length > 0);
  for (const t of ["- name: DB_PASSWORD\n  value: ok\n\n- name: HOST\n  value: x", "-- name: DB_PASSWORD\n-  value: ok\n-- name: HOST", "- name: DB_PASSWORD\n  value: ok\n\n"])
    ok(`review c31a6c9: a real next item or the end is still accepted: ${JSON.stringify(t)}`, residualSecrets(t).length === 0);
}

// Sentinel re-check 7: secrets tied to a key by POSITION (tables, CSV/TSV, aligned columns, two-cell arrays, flat
// objects, XML/HTML name/value) — text and structured values; every secret gone and nothing blocked, the raw form
// blocks, benign tables pass unblocked. Cases: scripts/redact-tabular-cases.mjs.
{
  const { SECRETS, BENIGN, TOOL_SHAPES, TOOL_SECRET } = await import("./redact-tabular-cases.mjs");
  const out = (v) => redactDeep(v).value; // the real masker (prepareReview): text rules + JSON structure
  const has = (o, x) => JSON.stringify(o).includes(JSON.stringify(x).slice(1, -1));
  const forms = {};
  for (const c of SECRETS) {
    const o = out(c.text), f = (forms[c.form] ??= { n: 0, bad: [] }); f.n++;
    if (c.secrets.some((x) => has(o, x)) || residualSecrets(o).length) f.bad.push(JSON.stringify(o).slice(0, 160));
    if (!residualSecrets(c.text).length) f.bad.push("raw not blocked: " + JSON.stringify(c.text).slice(0, 120));
  }
  for (const [form, f] of Object.entries(forms)) ok(`tabular ${form}: ${f.n} cases, every secret masked and not blocked, raw blocks`, f.n >= 20 && f.bad.length === 0, f.bad.slice(0, 3).join(" | "));
  for (const [name, t] of Object.entries(TOOL_SHAPES)) {
    const o = out(t);
    ok(`tabular tool shape ${name}: masked, not blocked`, !has(o, TOOL_SECRET) && residualSecrets(o).length === 0, JSON.stringify(o).slice(0, 200));
  }
  for (const t of BENIGN) { const o = out(t); ok(`tabular benign not blocked: ${JSON.stringify(t).slice(0, 70)}`, residualSecrets(o).length === 0, JSON.stringify(o)); }
  // exact outputs: only the value cell goes; padding, header, other rows stay
  const ex = [
    ["| Key | Value |\n|---|---|\n| DB_HOST | db.local |\n| DB_PASSWORD | hunter2 |", "| Key | Value |\n|---|---|\n| DB_HOST | db.local |\n| DB_PASSWORD | [REDACTED:secret] |"],
    // the header's other cells are masked too (the row rule works both ways); accepted over-masking
    ["user,password\nadmin,hunter2\nops,", "[REDACTED:secret],password\nadmin,[REDACTED:secret]\nops,"],
    ["name\tpassword\tnote\nsvc\thunter2\tok", "[REDACTED:secret]\tpassword\t[REDACTED:secret]\nsvc\t[REDACTED:secret]\tok"],
    // reversed column order: the value before the key
    ["| value | name |\n|---|---|\n| hunter2 | DB_PASSWORD |\n| 587 | SMTP_PORT |", "| value | name |\n|---|---|\n| [REDACTED:secret] | DB_PASSWORD |\n| 587 | SMTP_PORT |"],
    ["value,name\nhunter2,DB_PASSWORD\n6379,REDIS_PORT", "value,name\n[REDACTED:secret],DB_PASSWORD\n6379,REDIS_PORT"],
    ['[["hunter2","DB_PASSWORD"]]', '[[[REDACTED:secret],"DB_PASSWORD"]]'],
    // the first array is also a header row, so the key column under it is masked too (over-masking, the safe side)
    ['[["DB_PASSWORD","hunter2"],["PORT","5432"]]', '[["DB_PASSWORD",[REDACTED:secret]],[[REDACTED:secret],"5432"]]'],
    ["<env><name>DB_PASSWORD</name><value>hunter2</value></env>", "<env><name>DB_PASSWORD</name><value>[REDACTED:secret]</value></env>"],
    ["| password | ok |", "| password | ok |"],
    ["| 키 | 값 |\n|---|---|", "| 키 | 값 |\n|---|---|"],
  ];
  for (const [t, want] of ex) ok(`tabular exact: ${JSON.stringify(t).slice(0, 60)}`, redactText(t).text === want, JSON.stringify(redactText(t).text));
  // not keys: the generic label key/키, a two-word cell whose last word is not a key, a Korean word with a particle, a mask
  for (const t of ["| Key | Value |\n|---|---|\n| host | db |", "password 정책, 12자 이상", "비밀번호는, 다음 주에 바꾼다", "[REDACTED:secret], [REDACTED:email]"])
    ok(`tabular: no key cell in ${JSON.stringify(t)}`, redactText(t).text === t.replace("hunter2", "") || !redactText(t).text.includes("[REDACTED:secret]") || t.includes("REDACTED"), redactText(t).text);
  // structured: a header property and the rows beside it, a flat object naming a secret in any order, a row after the key
  const d = redactDeep({ headers: ["user", "password"], rows: [["admin", "hunter2"]], meta: [{ v: "hunter2", k: "token" }], split: ["password", "=", "hunter2"] });
  ok("tabular structured: header/rows, reversed flat object, split row all masked", !JSON.stringify(d.value).includes("hunter2") && residualSecrets(d.value).length === 0, JSON.stringify(d.value));
  ok("tabular structured: an unmasked cell under a secret header blocks", residualSecrets({ headers: ["user", "password"], rows: [["admin", "hunter2"]] }).length > 0);
}

// N3 (Sentinel re-check 7): "- key: LOG_LEVEL" after a secret item is masked whole by the key rule; the residual check
// still sees an item there, so a fully masked env list is not blocked. The masker does not cut at a literal "- [REDACTED]".
{
  for (const t of ["env:\n- name: JWT_SECRET\n  value: hunter2zq\n- key: LOG_LEVEL\n  value: info", "env:\n- key: API_KEY\n  value: hunter2zq\n- key: PORT\n  value: \"5432\"",
    "    spec:\n      containers:\n      - name: app\n        env:\n        - name: REDIS_PASSWORD\n          value: hunter2zq\n        - key: NODE_ENV\n          value: 'x'\n        resources: {}"]) {
    const x = redactText(t).text;
    ok(`N3: fully masked env list not blocked: ${JSON.stringify(t).slice(0, 60)}`, !x.includes("hunter2zq") && residualSecrets(x).length === 0, x);
  }
  const lit = redactText("- name: DB_PASSWORD\n- [REDACTED]\n  value: hunter2zq").text;
  ok("N3: a literal masked item line does not split the masker's segment", !lit.includes("hunter2zq"), lit);
  ok("N3: a plain line under a masked item line still blocks (it may be a value's rest)", residualSecrets("- name: DB_PASSWORD\n  value: [REDACTED:secret]\n- [REDACTED:secret]\n  hunter2zq").length > 0);
  const cont = "- name: DB_PASSWORD\n  value: x\n- key: API\n  hunter2zq", cx = redactText(cont).text;
  ok("N3: the rest of a masked key's multi-line value is never sent (masked, or blocked)", !cx.includes("hunter2zq") || residualSecrets(cx).length > 0, cx);
}

// Header not a sibling of the rows (label rule) and value before its name (row rule both ways), through the real send
// gate (prepareReview) as a value, compact JSON text and indented JSON text: every secret masked, none blocked;
// secret-free controls never blocked. Cases: scripts/redact-struct-cases.mjs (over-masking figures in the docs).
{
  const { prepareReview } = await import("./lib/blind-review.mjs");
  const { HEADER_APART, REVERSED, CONTROLS, SECRET } = await import("./redact-struct-cases.mjs");
  const modes = (v) => (typeof v === "string" ? [["text", v]] : [["value", v], ["json", JSON.stringify(v)], ["json2", JSON.stringify(v, null, 2)]]);
  const send = (v) => prepareReview({ id: "tsk_s", title: "t", args: { brief: "" }, inputs: [{ step: "tool", from: "tool", result: v }] });
  ok("struct sets: at least 15 per form and 30 controls", HEADER_APART.length >= 15 && REVERSED.length >= 15 && CONTROLS.length >= 30);
  for (const [set, cases] of [["header apart", HEADER_APART], ["reversed", REVERSED]]) {
    const bad = [];
    for (const [name, v] of cases) for (const [mode, x] of modes(v)) {
      const r = send(x);
      if (!passed(r)) bad.push(`${name}/${mode} blocked ${r.reason}`); else if (r.ok && JSON.stringify(r.input).includes(SECRET)) bad.push(`${name}/${mode} leaks`);
    }
    ok(`struct ${set}: ${cases.length} cases × modes, every secret masked, none blocked`, bad.length === 0, bad.join(" | "));
  }
  const blocked = []; for (const [name, v] of CONTROLS) for (const [mode, x] of modes(v)) { const r = send(x); if (!passed(r)) blocked.push(`${name}/${mode} ${r.reason}`); }
  ok(`struct controls: ${CONTROLS.length} secret-free results × modes, none blocked`, blocked.length === 0, blocked.join(" | "));
  // exact shapes: the label rule masks the rows a header elsewhere describes, keeps the labels
  const bq = redactDeep({ schema: { fields: [{ name: "user" }, { name: "password" }] }, rows: [{ f: [{ v: "alice" }, { v: "hunter2" }] }] }).value;
  ok("label rule: BigQuery rows masked, field names kept", JSON.stringify(bq) === '{"schema":{"fields":[{"name":"[REDACTED:secret]"},{"name":"password"}]},"rows":[{"f":[{"v":"[REDACTED:secret]"},{"v":"[REDACTED:secret]"}]}]}', JSON.stringify(bq));
  const sh = redactDeep({ values: [[], ["user", "password"], ["alice", "hunter2"]] }).value;
  ok("label rule: Sheets values with an empty first row", !JSON.stringify(sh).includes("hunter2") && residualSecrets(sh).length === 0, JSON.stringify(sh));
  ok("label rule: raw header-apart shapes block (the check sees them)", residualSecrets({ meta: { columns: ["password"] }, data: [["hunter2"]] }).length > 0
    && residualSecrets('{"meta":{"columns":["password"]},"data":[["hunter2"]]}').length > 0);
  // what is not a label: a value under a non-name property, and an empty list holds no rows
  const tok = redactDeep({ token_type: "Bearer", items: [{ sku: "A-100" }] }).value;
  ok("label rule: \"token_type\":\"Bearer\" is a value, not a label (items kept)", tok.items[0].sku === "A-100", JSON.stringify(tok));
  const gh = redactDeep([{ title: "Session expiry", labels: [{ name: "auth" }] }, { title: "Typo", labels: [] }]).value;
  ok("label rule: an empty list is no rows (issue titles kept)", gh[0].title === "Session expiry" && gh[1].title === "Typo", JSON.stringify(gh));
  const env = redactDeep({ env: [{ name: "DB_PASSWORD", valueFrom: { secretKeyRef: { name: "db" } } }, { name: "LOG_LEVEL", value: "debug" }] }).value;
  ok("label rule: no rows in sight → the list element the label is in (other env entries kept)", env.env[1].value === "debug" && env.env[0].valueFrom.secretKeyRef.name === "[REDACTED:secret]", JSON.stringify(env));
  // security review of 9c6be19: an array inside a column descriptor, a header the walk masks whole, a key-like
  // secret value, and JSON embedded in longer text (fenced block, NDJSON line)
  for (const [name, v] of [
    ["BigQuery policyTags", { schema: { fields: [{ name: "user" }, { name: "password", policyTags: { names: ["pii"] } }] }, rows: [{ f: [{ v: "alice" }, { v: "hunter2zq" }] }] }],
    ["Neo4j keys + records", { keys: ["user", "password"], records: [{ _fields: ["alice", "hunter2zq"] }] }],
    ["key-like secret value", { meta: { columns: ["user", "password"] }, data: [["alice", "hunter2zq_password"]] }],
    ["fenced JSON", "결과:\n```json\n{\"meta\":{\"columns\":[\"password\"]},\"data\":[[\"hunter2zq\"]]}\n```"],
    ["NDJSON line", '{"meta":{"columns":["password"]},"data":[["hunter2zq"]]}\n{"ok":true}'],
    // second review: JSON lines are one group (a header line makes the next rows hot), unparsed or unpaired fences,
    // JSON mid-sentence and indented replies inside text
    ["NDJSON header row", '["user","password"]\n["alice","hunter2zq"]'],
    ["NDJSON columns line", '{"columns":["user","password"]}\n["alice","hunter2zq"]'],
    ["unparsed fence before JSON", "```\nnot json\n```\n{\"meta\":{\"columns\":[\"password\"]},\"data\":[[\"hunter2zq\"]]}"],
    ["unclosed fence", "```json\n{\"meta\":{\"columns\":[\"password\"]},\"data\":[[\"hunter2zq\"]]}\n"],
    ["fenced NDJSON", "```\n{\"meta\":{\"columns\":[\"password\"]}}\n{\"data\":[[\"hunter2zq\"]]}\n```"],
    ["JSON mid-sentence", "결과는 {\"meta\":{\"columns\":[\"password\"]},\"data\":[[\"hunter2zq\"]]} 입니다"],
    // third review: no failure cap that stops the scan, all spans of a string one group whatever separates them
    ["70 [INFO] lines before JSON", "[INFO] started\n".repeat(70) + '{"meta":{"columns":["password"]},"data":[["hunter2zq"]]}'],
    ["70 markdown links before JSON", "see [docs](http://x) and [more] ".repeat(70) + '\n{"meta":{"columns":["password"]},"data":[["hunter2zq"]]}'],
    ["truncated result", '{"columns":["user","password"],"rows":[["alice","hunter2zq"]'],
    ["columns:/rows: lines", 'columns: ["user","password"]\nrows: ["alice","hunter2zq"]'],
    ["timestamp-prefixed NDJSON", '2027-01-02T00:00:00Z {"columns":["user","password"]}\n2027-01-02T00:00:01Z ["alice","hunter2zq"]'],
    // Sentinel acp22b N1: a label object under a sensitive key name ("key") masked whole before the label rule
    ["key object, tags", { data: { node: { key: { name: "DB_PASSWORD", tags: ["prod"] }, value: { text: "hunter2zq" } } } }],
    ["key object, plain", { key: { name: "DB_PASSWORD" }, value: { text: "hunter2zq" } }],
    ["key object, edges", { data: { edges: [{ node: { key: { name: "DB_PASSWORD" }, value: { text: "hunter2zq" } } }] } }],
    // N2: Notion DB properties, the label in the title property's plain_text (no Notion parser: a string inside a row)
    ["Notion DB properties", { results: [{ properties: { Key: { type: "title", title: [{ plain_text: "github_token" }] }, Val: { type: "rich_text", rich_text: [{ plain_text: "hunter2zq" }] } } }] }],
    ["Notion realistic, 3-word title", { results: [{ object: "page", properties: { Service: { id: "title", type: "title", title: [{ type: "text", text: { content: "Prod DB password" }, plain_text: "Prod DB password" }] }, Value: { id: "x1", type: "rich_text", rich_text: [{ type: "text", text: { content: "hunter2zq" }, plain_text: "hunter2zq" }] } } }] }],
    ["label in a row field", [{ kind: "api_token", data: { v: "hunter2zq" } }]],
    // review of d009980: any indentation after an opener (8 spaces, CRLF, tabs), a result cut off mid-row
    ["indent 8 in text", "응답:\n" + JSON.stringify({ meta: { columns: ["user", "password"] }, data: [["alice", "hunter2zq"]] }, null, 8)],
    ["CRLF indented", JSON.stringify({ meta: { columns: ["user", "password"] }, data: [["alice", "hunter2zq"]] }, null, 2).replace(/\n/g, "\r\n")],
    ["cut inside the secret's row", '{"meta":{"columns":["user","password"]},"data":[["alice","hunter2zq'],
    // review of 226e7cc: full-width brackets (the first pass sees the normalized text), raw newlines inside a value
    ["full-width truncated", "｛＂columns＂：［＂password＂］，＂data＂：［［＂x＂，@@ ＂hunter2zq"],
    ["raw newline in a value", '{"name":"password","value":"line1\nhunter2zq"}'],
    ["raw newline in a row cell", '{"columns":["user","password"],"data":[["alice","a\nhunter2zq"]]}'],
    ["raw newline, cut, no marker", '{"columns":["password"],"data":[["line1\nhunter2zq'],
    ["indented JSON in text", "응답:\n{\n \"meta\": {\"columns\": [\"password\"]},\n \"data\": [[\"hunter2zq\"]]\n}\n끝"],
    // Sentinel acp22c L2/L3: a newline notice after the cut; labels with punctuation (aside, separator, symbols)
    ["cut + newline notice", '[{"key":{"name":"DB_PASSWORD"},"value":{"text":"hunter2zq\n… output truncated'],
    ["Notion title with an aside", { results: [{ properties: { Name: { title: [{ plain_text: "DB password (prod)" }] }, Value: { rich_text: [{ plain_text: "hunter2zq" }] } } }] }],
    ["label with a colon", [{ label: "Password:", value: "hunter2zq" }]],
    ["label with a separator", [{ label: "DB password / staging", value: "hunter2zq" }]],
    ["label with a hash", [{ label: "#password", value: "hunter2zq" }]],
    ["Korean label with an aside", [{ 항목: "비밀번호(운영)", 값: "hunter2zq" }]],
    ["label with a dash note", [{ label: "API key - legacy", value: "hunter2zq" }]],
  ]) for (const [mode, x] of modes(v)) { const r = send(x); ok(`label rule review: ${name}/${mode} masked, not blocked`, passed(r) && !JSON.stringify(r.input).includes("hunter2zq"), JSON.stringify(r.reason ?? r.input?.inputs[0].result).slice(0, 200)); }
  { const full = JSON.stringify({ meta: { columns: ["user", "password"] }, data: [["alice", "hunter2zq"]] }), a = full.indexOf("hunter2zq"), bad = [];
    for (let cut = a + 4; cut <= full.length; cut++) { const x = full.slice(0, cut), part = x.slice(a, Math.min(cut, a + 9)), r = send(x);
      if (r.ok && JSON.stringify(r.input).includes(part)) bad.push(cut); }
    ok("truncated JSON: no cut from 4 characters into the secret to the end leaks it", bad.length === 0, bad.join(",")); }
  // review of d1ed7b1: a cut inside an escape (\\, \\u00), a literal or a number, a truncation marker after the cut,
  // and the repair's cost on a long whitespace tail
  { const bad = [];
    for (const sec of ["hunter2zq", 'hu"nter2zq', "hu\\nter2zq", "hu\u00e9nter2zq", 'zq\\"x\\\\y'])
      for (const v of [{ columns: ["password"], data: [[sec]] }, { columns: ["user", "password", "active", "n"], data: [["alice", sec, true, 12.5], ["bob", "s3", null, -1]] }]) {
        const full = JSON.stringify(v), enc = JSON.stringify(sec).slice(1, -1), a = full.indexOf(enc);
        for (let cut = a + 3; cut <= full.length; cut++) for (const tail of ["", "\n…[truncated 4096 bytes]"]) {
          const x = full.slice(0, cut) + tail, part = full.slice(a, Math.min(cut, a + enc.length)), r = send(x);
          if (!passed(r) || r.ok && (JSON.stringify(r.input).includes(part) || JSON.stringify(r.input.inputs[0].result).includes(part.slice(0, 5)))) bad.push(`${JSON.stringify(sec)}@${cut}${tail ? "+marker" : ""}:${r.ok ? "leak" : r.reason}`);
        }
      }
    ok("truncated JSON: every cut (escapes, literals, numbers, a marker after it) masked, not blocked", bad.length === 0, bad.slice(0, 5).join(" | ")); }
  { const t0 = performance.now(); send('{"a":' + " ".repeat(11000) + '"x'); send('["x",'.repeat(2000) + " ".repeat(1500));
    ok("truncated JSON: repair is linear (long whitespace tail, many openers) < 200 ms", performance.now() - t0 < 200); }
  { const r = send("[".repeat(6000)); ok("JSON scan over its work budget → 입력 과대, nothing sent (not a silent stop)", r.ok === false && r.reason === "입력 과대" && r.input === null, JSON.stringify(r.reason)); }
  // Sentinel acp22d L3 on the text path: labelForms judges a text "key: value" key, a key alone on its line and the
  // markdown/CSV/TSV/HTML header cells, as it does structured labels
  { const S = "Summer2024!", bad = [];
    const forms = ["Password (prod): S", "DB password (prod) = S", "비밀번호(운영): S", "비밀번호（운영）：S", "API key [prod]: S", "token — prod: S",
      "Password - prod: S", "#password: S", "**Password**: S", "Password (prod)\nS", "- Password (prod): `S`", "password(prod)=S", "Password\nS",
      "Stripe (API key): S", "Postgres login (password): S", "name: app\nPassword (prod): S\nport: 5432", "[REDACTED:x] Password (prod): S",
      "| Service | Password (prod) | Owner |\n|---|---|---|\n| db | S | ops |", "| Service | **Password** | Owner |\n|---|---|---|\n| db | S | ops |",
      "| 서비스 | 비밀번호(운영) | 담당 |\n|---|---|---|\n| db | S | 김 |", "| Service | 토큰 [prod] | Owner |\n|---|---|---|\n| db | S | ops |",
      "service,Password (prod),owner\ndb,S,ops", "service,#password,owner\ndb,S,ops", "service,비밀번호：운영,owner\ndb,S,ops", "service\tPassword (prod)\towner\ndb\tS\tops",
      "<table><tr><th>Service</th><th>Password (prod)</th></tr><tr><td>db</td><td>S</td></tr></table>", "| Password (prod) | S |\n|---|---|"];
    for (const f of forms) { const v = f.split(/(?<![A-Za-z])S(?![A-Za-z])/).join(S), o = redactText(v).text, r = send(v);
      if (o.includes(S) || residualSecrets(o).length || !residualSecrets(v).length || !passed(r) || r.ok && JSON.stringify(r.input).includes(S)) bad.push(JSON.stringify(v) + " → " + JSON.stringify(o)); }
    ok(`label text path: ${forms.length} punctuated key forms masked, flagged raw, not blocked`, bad.length === 0, bad.slice(0, 4).join(" | "));
    const keep = [["Note (see docs): build it first", "build it first"], ["Warning - token: expired", "expired"],
      ["Step 2 - deploy: done in 3m", "done in 3m"], ["Password policy\nminimum 12 characters", "minimum 12"],
      ["| Password (prod) | [REDACTED:secret] |", "| [REDACTED:secret] |"], ["value,name\nhunter2,DB_PASSWORD\n6379,REDIS_PORT", "6379"]];
    const kb = keep.filter(([v, k]) => !redactText(v).text.includes(k)).map(([v]) => JSON.stringify(v) + " → " + JSON.stringify(redactText(v).text));
    ok("label text path: no label or no secret-shaped value, nothing masked", kb.length === 0, kb.join(" | ")); }
  // Sentinel acp22e: a kind-less mask before the key (A), a key in backticks (B), an operator before the key; brace
  // placeholders as labels and a label cell holding a secret beside its key (regressions against f964c9e)
  { const S = "Summer2024!", bad = [];
    const forms = ["[REDACTED] Password (prod): S", "[REDACTED] 비밀번호(운영): S", "note [REDACTED] **Password**: S", "[REDACTED] password: S",
      "`password`: S", "`DB_PASSWORD` = S", "- `api_key`: S", "INFO: Password (prod): S", "2027-01-02 10:11:12 Password (prod): S",
      "env=prod Password (prod): S", "(role=admin) Password (prod): S", "[env=prod] 비밀번호(운영): S"];
    for (const f of forms) { const v = "Deploy notes.\n" + f.split(/(?<![A-Za-z])S(?![A-Za-z])/).join(S), o = redactText(v).text, r = send(v);
      if (o.includes(S) || residualSecrets(o).length || !residualSecrets(v).length || !passed(r) || r.ok && JSON.stringify(r.input).includes(S)) bad.push(JSON.stringify(v) + " → " + JSON.stringify(o)); }
    ok(`label text path: ${forms.length} keys behind a mask, in backticks or after an operator masked, flagged raw`, bad.length === 0, bad.slice(0, 4).join(" | "));
    const keep = [["`note`: see docs", "see docs"], ["[REDACTED] Status: ok", "ok"], ["(see=docs) Note (x): fine value", "fine value"],
      ["time: 10:11:12 ok", "10:11:12 ok"], ["INFO: retry in 3s", "retry in 3s"]];
    const kb = keep.filter(([v, k]) => !redactText(v).text.includes(k)).map(([v]) => JSON.stringify(v) + " → " + JSON.stringify(redactText(v).text));
    ok("label text path: a mask, backticks or an operator before no key masks nothing", kb.length === 0, kb.join(" | "));
    const rows = (l, k = "label") => ({ rows: [{ [k]: l, value: S }, { [k]: "region", value: "us-east-1" }] });
    const sb = [];
    for (const l of ["{{password}}", "${DB_PASSWORD}", "%{api_key}", "{token}"]) { const o = JSON.stringify(redactDeep(rows(l)).value);
      if (o.includes(S) || l[0] !== "%" && !o.includes(JSON.stringify(l)) || !o.includes("us-east-1")) sb.push(l + " → " + o); }
    ok("label rule: a template placeholder label ({{x}}, ${x}, %{x}, {x}) masks its value ({{x}}, ${x}, {x} stay; %{x} is masked too, as before)", sb.length === 0, sb.join(" | "));
    for (const l of [S + " / password", S + " (password)"]) { const o = JSON.stringify(redactDeep({ rows: [{ name: l }, { name: "region us-east-1 deploy" }] }).value);
      ok(`label rule: a name holding a secret beside its key (${JSON.stringify(l.replace(S, "<s>"))}) is masked`, !o.includes(S) && o.includes("us-east-1"), o); } }
  // a punctuated label is judged by its words, but a path, a sentence's comma or a text rule's bracketed mask is no
  // separator or aside: these rows stay as they are
  for (const [name, v] of [
    ["path /api/auth/token", [{ level: "info", path: "/api/tasks", status: 200 }, { level: "warn", msg: "auth failed", path: "/api/auth/token", status: 401 }]],
    ["comma in a log message", [{ level: "info", msg: "ok" }, { level: "warn", msg: "api key header missing, falling back to session", status: 401 }]],
    ["title masked mid-phrase", [{ id: 1, name: "alpha", status: "ok" }, { id: 2, name: "beta", status: "fail", title: "Reset password flow" }]],
  ]) { const r = redactDeep(v).value, rows = JSON.stringify(r); ok(`label rule: ${name} makes no label (other fields stay)`, rows.includes('"status":200') || rows.includes('"ok"') || rows.includes('"alpha"'), rows);
    ok(`label rule: ${name} masks at most one field`, (rows.match(/REDACTED/g) ?? []).length <= 1, rows); }
  // safety net (Atlas, Sentinel acp22b N1): a masked name field may have named a secret: its value is masked (masker)
  // and an unmasked one blocks (residual check)
  ok("pair: a masked name field flags its value in the residual check", residualSecrets({ Key: "[REDACTED:secret]", Value: "prod" }).length > 0);
  const km = redactDeep({ key: { name: "DB_PASSWORD" }, value: { text: "hunter2" } }).value;
  ok("pair: key object masked whole → its value masked too, not blocked", JSON.stringify(km) === '{"key":"[REDACTED:secret]","value":"[REDACTED:secret]"}' && residualSecrets(km).length === 0, JSON.stringify(km));
}

console.log(`# ${pass} passed, ${fail} failed`); process.exit(fail ? 1 : 0);
