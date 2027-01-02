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
ok("residual: short password value", residualSecrets(redactDeep({ s: "password=abc" }).value).length > 0);
ok("residual: short github token", residualSecrets(redactDeep({ s: "ghp_" + alnum(12) }).value).length > 0);
ok("residual: negatives stay clean", residualSecrets(NEG.map(([, s]) => s)).length === 0);

console.log(`# ${pass} passed, ${fail} failed`); process.exit(fail ? 1 : 0);
