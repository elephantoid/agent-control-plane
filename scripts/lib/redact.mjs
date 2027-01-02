// Masking before anything leaves for an outside model (routine step 4b). Replaces matches with [REDACTED:<kind>].
// Two independent layers, fail closed:
//   1. RULES mask what they recognise (gitleaks-style secret rules, key=value secrets, headers, URL parameters, PII).
//   2. residualSecrets() does not trust layer 1: besides looser prefix checks it flags ANY remaining high-entropy run
//      (base64 / hex / base64url, 24+ chars) and any long URL query value. A hit means "비밀 제거 실패": nothing is sent.
// Order matters: secrets first (a key can contain digit runs), phone before account (010-1234-5678 is 3 dash groups).
const B = "(?<![0-9A-Za-z])", E = "(?![0-9A-Za-z])";
const luhn = (d) => { let s = 0; for (let i = 0; i < d.length; i++) { let n = +d[d.length - 1 - i]; if (i % 2) { n *= 2; if (n > 9) n -= 9; } s += n; } return s % 10 === 0; };
const digits = (m) => m.replace(/\D/g, "");
// Sensitive key names, also inside longer names. Shared by the key=value rule, the residual check and object keys.
const WORDS = String.raw`password|passwd|pwd|secret|api[_-]?key|access[_-]?key|access[_-]?token|auth[_-]?token|private[_-]?key|token|credential|account[_-]?key|shared[_-]?access[_-]?(?:key|signature)|authorization|cookie|비밀번호|패스워드`;
const KEY = String.raw`[A-Za-z0-9_\-가-힣]*(?:${WORDS})[A-Za-z0-9_\-가-힣]*`; // DB_PASSWORD, "apiKey", DB_비밀번호, -비밀번호
// Whole operators (:=, ==, ===, =>, =, :), so an operator character is never taken for the value.
const OP = String.raw`(?::=|={1,3}>?|=>|:)`;
const SEP = String.raw`\\*["']?[ \t]*${OP}[ \t]*`;
// A value, tried in order. Anything after a sensitive key is masked at least to the end of its line.
//   triple-quoted; quoted and closed by the same quote at the same escape depth (\" inside "…" does not end it);
//   an unterminated quote (to the end of the string);   (YAML block scalars: maskBlockScalars, before the rules)
//   nothing on this line, so the next line; otherwise the rest of the line.
const VALUE = String.raw`(?:"""[\s\S]*?"""|'''[\s\S]*?'''|(?<e>\\*)(?<q>["'])[\s\S]*?(?<!\\)\k<e>\k<q>|\\*["'][\s\S]*|\r?\n[ \t]*[^\r\n]+|[^\r\n]+)`;
// Skip only a value that is exactly one mask: quoted with a matching close, or bare with nothing but a delimiter after it.
// After a mask, only structure may follow: close brackets, end of line, or a comma before a real next key
// ("next": / next=). "mask, free text" or "mask; more" does not count as done, so it is masked on (fail closed).
// Only a QUOTED next key ends a value after a comma on the same line ("next": / 'next'=); a bare word= could be the
// secret itself (password: [Ab],hunter2=xyz). A bare key may only start a new line.
const QKEY = String.raw`\\*["'][^"'\n]*["']\\*[ \t]*(?::|=)`;
const NEXT_KEY = String.raw`(?:${QKEY}|[A-Za-z_][A-Za-z0-9_.-]*[ \t]*(?::|=))`; // line start only
// a comma at the end of a line also needs the next line to start with a key or a close bracket
const AFTER = String.raw`(?=[ \t}\]]*(?:\r?\n|$)|[ \t}\]]*,[ \t]*(?:$|${QKEY}|\r?\n[ \t]*(?:[}\]]|${NEXT_KEY})))`;
const MASKED = String.raw`(?:(?<e2>\\*)(?<q2>["'])\[REDACTED:[a-z_]+\]\k<e2>\k<q2>${AFTER}|\[REDACTED:[a-z_]+\][ \t]*${AFTER})`;
const NOT_DONE = String.raw`(?![ \t]*${MASKED})`; // [ \t]* so SEP cannot backtrack a space to dodge it
// WORDS/KEY only pre-filter; a name counts as sensitive when a sensitive word is a whole word of it, split at _ - . and
// camelCase (DB_PASSWORD, apiKey, x-api-key, userPassword, AWS_SECRET_ACCESS_KEY, csrftoken), not a part of another word
// (tokenizer, Secretary). Korean names keep substring matching (비밀번호_확인).
const WHOLE = new Set(["password", "passwords", "passwd", "pwd", "passphrase", "secret", "secrets", "token", "tokens", "credential",
  "credentials", "authorization", "cookie", "cookies", "apikey", "apikeys", "accesskey", "accesstoken", "authtoken", "privatekey",
  "accountkey", "secretkey", "clientsecret", "sharedaccesskey", "sharedaccesssignature"]);
const SUFFIX = /^[a-z]{2,}(?:token|tokens|secret|secrets|password|passwd)$/; // csrftoken, dbpassword, clientsecret
export function sensitiveName(name) {
  const n = String(name ?? "");
  if (/비밀번호|패스워드/.test(n)) return true;
  const w = n.replace(/([a-z0-9])([A-Z])/g, "$1 $2").replace(/([A-Z]+)([A-Z][a-z])/g, "$1 $2").toLowerCase()
    .split(/[^a-z0-9]+/).map((x) => x.replace(/\d+$/, "")).filter(Boolean);
  for (let i = 0; i < w.length; i++) {
    if (WHOLE.has(w[i]) || SUFFIX.test(w[i])) return true;
    if (i + 1 < w.length && WHOLE.has(w[i] + w[i + 1])) return true;
    if (i + 2 < w.length && WHOLE.has(w[i] + w[i + 1] + w[i + 2])) return true;
  }
  return false;
}
const leadName = (m) => (String(m).match(/^[A-Za-z0-9_\-가-힣]+/) ?? [""])[0];
const SENSITIVE_KEY = { test: (k) => sensitiveName(k) }; // object keys
const MASK = "[REDACTED:secret]";
const isEmpty = (y) => y == null || y === "" || typeof y === "boolean"
  || (Array.isArray(y) && y.length === 0) || (typeof y === "object" && !Array.isArray(y) && Object.keys(y).length === 0);

// Phone/RRN separators: ASCII and Unicode dashes, dots, spaces, optionally padded with spaces ("010 - 1234 - 5678").
const D = String.raw`(?:[ \t]*[-.‐‑‒–—―−－][ \t]*|[ \t]+)`;
// Dash-group numbers that are not accounts when a whole word right before them says what they are (left-anchored, so
// "Naver"/"receiver" do not exempt). A bank/account word within 20 characters before always wins over the exemption.
const BANK = String.raw`(?:계좌|은행|입금|예금|송금|account|bank|acct|iban)`;
const NOT_ACCOUNT = String.raw`(?:(?<=${BANK}[^\n]{0,20})|(?<!(?<![A-Za-z가-힣])(?:release|version|build|order|tracking|isbn|issn|주문|버전|빌드|송장|운송장)[ \t:#=no.]{0,4}))`;
export const RULES = [
  ["private_key", /-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----[\s\S]*?-----END (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----/g],
  ["webhook_url", /https?:\/\/(?:hooks\.slack\.com\/(?:services|workflows|triggers)\/|(?:[a-z]+\.)?discord(?:app)?\.com\/api\/webhooks\/|[a-z0-9-]+\.webhook\.office\.com\/)[^\s"'<>`]*/gi],
  ["auth_header", /(?<![A-Za-z0-9-])(?:proxy-)?authorization\\*["']?[ \t]*:(?![ \t]*["'\\]*\[REDACTED:[a-z_]+\]["'\\]*[ \t]*[}\],]*[ \t]*(?:\r?\n|$))[ \t]*[^\r\n]+/gi],
  ["cookie", /(?<![A-Za-z0-9-])(?:set-)?cookie\\*["']?[ \t]*:(?![ \t]*["'\\]*\[REDACTED:[a-z_]+\]["'\\]*[ \t]*[}\],]*[ \t]*(?:\r?\n|$))[ \t]*[^\r\n]+/gi],
  ["aws_key", /\b(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}\b/g],
  ["aws_secret", /(?<![A-Za-z0-9])aws_?secret_?(?:access_?)?key["' \t]*(?:[:=]>?|[ \t])[ \t"']*[A-Za-z0-9\/+=]{40}/gi],
  ["github_token", /\b(?:gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{22,255})\b/g],
  ["gitlab_token", /\bgl(?:pat|dt|rt|ptt|cbt|soat)-[A-Za-z0-9_-]{20,}/g],
  ["slack_token", /\bxox[abposr]-[A-Za-z0-9-]{10,}/g],
  ["google_api_key", /\bAIza[0-9A-Za-z_-]{35}/g],
  ["api_key", /\bsk-(?:ant-|proj-)?[A-Za-z0-9_-]{20,}/g],
  ["api_key", /\b[sr]k_(?:live|test)_[A-Za-z0-9]{16,}/g],
  ["api_key", /\bnpm_[A-Za-z0-9]{36}\b/g],
  ["api_key", /\bhf_[A-Za-z0-9]{30,}/g],
  ["api_key", /\bSG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}/g],
  ["jwt", /\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}/g],
  // ACP's own credentials: agt_ agent tokens, own_/run_ owner and runner tokens (src/ledger.rs random_id), lse_ leases
  ["token", /\b(?:agt|own|run|lse)_[A-Za-z0-9]{16,}/g],
  ["token", /\bwhsec_[A-Za-z0-9+/=]{16,}/g],
  ["token", /\bBearer\s+[A-Za-z0-9._~+/-]{20,}=*/g],
  ["credential_url", /\b[a-z][a-z0-9+.-]*:\/\/[^\s:@/]+:[^\s@/]+@/gi],
  // URL parameters that carry credentials: ?key= ?token= &sig= X-Amz-Signature= … (the name stays, the value goes)
  ["url_param", /(?<=[?&;](?:[A-Za-z0-9_.-]*(?:key|token|sig|signature|secret|password|passwd|pwd|auth|credential|session|code)[A-Za-z0-9_.-]*|X-Amz-[A-Za-z-]+|X-Goog-[A-Za-z-]+|AWSAccessKeyId)=)[^&\s#"'<>]+/gi],
  // key=value / "key": "value" / KEY_NAME=value, with prefixed or suffixed key names (DB_PASSWORD, "apiKey", client_secret).
  ["secret", new RegExp(String.raw`(?<![A-Za-z0-9_\-가-힣])(?:${KEY})${SEP}${NOT_DONE}${VALUE}`, "gi"), (m) => sensitiveName(leadName(m))],
  // inline images (data:image/…;base64, PNG/JPEG/GIF/WebP bodies): not secrets, masked so they do not stop the review
  ["image", /(?:data:image\/[a-z0-9+.-]+;base64,)?(?<![A-Za-z0-9+/])(?:iVBORw0KGgo|\/9j\/|R0lGOD[lh]|UklGR)[A-Za-z0-9+/]{16,}={0,2}/g],
  // Opaque ids: hex runs of 16+ with a hex letter (hashes, own_/Twilio-style hex secrets) and UUIDs. Masking is always safe; it keeps the
  // fail-closed residual check below from stopping every review that mentions a commit or a task id.
  // ACP task/request ids (tsk_/req_ + 32 hex) are not credentials and stay readable; lse_/att_/own_/run_ do not.
  ["hex", /(?<![A-Za-z0-9]|\b(?:tsk|req)_)(?=[0-9]*[a-fA-F])[0-9a-fA-F]{16,}(?![A-Za-z0-9])/g],
  ["id", /(?<![A-Za-z0-9])[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}(?![A-Za-z0-9])/g],
  // scp-style git remotes (git@host:org/repo) are not emails
  ["email", /(?<![A-Za-z0-9._%+-])(?!git@[A-Za-z0-9.-]+:)[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g],
  ["email", /(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]+\s*[[({<]\s*(?:at|골뱅이)\s*[\])}>]\s*[A-Za-z0-9-]+(?:(?:\s*[[({<]\s*(?:dot|점)\s*[\])}>]\s*|\.)[A-Za-z0-9-]+)+/gi],
  ["rrn", new RegExp(String.raw`${B}\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])${D}?[1-8]\d{6}${E}`, "g")],
  ["card", new RegExp(`${B}\\d(?:[ -]?\\d){12,18}${E}`, "g"), (m) => luhn(digits(m))],
  ["phone", new RegExp(String.raw`${B}(?:\+82${D}?0?|0)(?:1[016789]|2|[3-6][1-5]|70|50\d)${D}?\d{3,4}${D}?\d{4}${E}`, "g")],
  ["phone", new RegExp(String.raw`${B}1[5-9]\d{2}${D}?\d{4}${E}`, "g")], // 대표번호 1588-1234, 1644-…
  ["phone", new RegExp(`\\+\\d{1,3}[- ]\\d{1,4}[- ]\\d{3,4}[- ]\\d{3,4}${E}`, "g")],
  // dash-group accounts, not when a date-prefixed order number (2027-0102-…), an ISBN-like longer chain, or named
  ["account", new RegExp(String.raw`${NOT_ACCOUNT}(?<![0-9A-Za-z]|\d-)(?!(?:19|20)\d{2}-(?:0[1-9]|1[0-2])(?:[0-2]\d|3[01])-)\d{2,6}-\d{2,6}-\d{2,7}(?:-\d{1,3})?(?![0-9A-Za-z]|-\d)`, "gi"), (m) => { const n = digits(m).length; return n >= 10 && n <= 16; }],
  ["account", /(?<=(?:계좌|account)[^\d\n]{0,12})\d{10,14}(?!\d)/gi],
  // road-name address; 시·도 may be full, short (서울, 경기) or missing (강남구 테헤란로 123)
  ["address", /(?:(?:[가-힣]+(?:특별시|광역시|특별자치시|특별자치도|시|도)|서울|부산|대구|인천|광주|대전|울산|세종|경기|강원|충북|충남|전북|전남|경북|경남|제주)\s+)?[가-힣]+(?:시|군|구)(?:\s+[가-힣]+(?:구|읍|면))?\s+[가-힣0-9]+(?:로|길)\s*\d+(?:-\d+)?(?:\s*,?\s*\d+동)?(?:\s*\d+호)?/g],
  ["address", /[가-힣]+(?:시|군|구)\s+[가-힣0-9]+(?:동|리|가)\s+\d+(?:-\d+)?(?:번지)?/g],
  ["address", new RegExp(`${B}\\d{1,4}\\s*동\\s*\\d{1,5}\\s*호`, "g")], // 101동 1203호
  ["passport", /(?<=(?:여권|passport)(?:\s*(?:번호|no\.?|number))?[^A-Za-z0-9\n]{0,6})[A-Z]{1,2}\d{7,8}(?![A-Za-z0-9])/gi],
  ["address", /\b\d{1,5}\s+(?:[A-Z][a-z]+\s)+(?:Street|St|Avenue|Ave|Road|Rd|Boulevard|Blvd|Lane|Ln|Drive|Dr)\b\.?/g],
];

// Layer 2. Looser prefix/header checks, so a truncated key or a too-short value still stops the send …
const RESIDUAL = [
  /-----BEGIN[ A-Z0-9]*PRIVATE KEY/, /\b(?:AKIA|ASIA)[0-9A-Z]{8,}/, /\bgh[pousr]_[A-Za-z0-9]{8,}|github_pat_/, /\bxox[abposr]-/,
  /\bAIza[0-9A-Za-z_-]{10,}/, /\bsk-(?:ant-|proj-)?[A-Za-z0-9_-]{10,}/, /\b[sr]k_live_/, /\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\./,
  /\b(?:agt|own|run|lse)_[A-Za-z0-9]{8,}/, /\bwhsec_[A-Za-z0-9+/=]{8,}/, /\bgl(?:pat|dt|rt|ptt|cbt|soat)-[A-Za-z0-9_-]{8,}/,
  /\bnpm_[A-Za-z0-9]{16,}/, /\bhf_[A-Za-z0-9]{16,}/, /\bSG\.[A-Za-z0-9_-]{8,}\./,
  /hooks\.slack\.com\/(?:services|workflows|triggers)\/|discord(?:app)?\.com\/api\/webhooks\/|\.webhook\.office\.com\//i,
  // an account-shaped number still next to a bank/account word (the masker should have caught it)
  new RegExp(String.raw`${BANK}[^\n]{0,20}?(?<![0-9])\d{2,6}-\d{2,6}-\d{2,7}(?![0-9])`, "i"),
  /(?<![A-Za-z0-9-])(?:(?:proxy-)?authorization|(?:set-)?cookie)\\*["']?[ \t]*:(?![ \t]*["'\\]*\[REDACTED:[a-z_]+\]["'\\]*[ \t]*[}\],]*[ \t]*(?:\r?\n|$))[ \t]*\S/i, // anything but one whole mask
  // looser than the masker: after a sensitive key and separator, any quote run, then any non-space that is not exactly a mask
];
// looser than the masker: after a sensitive key and separator, any quote run, then any non-space that is not exactly a
// mask (names checked with sensitiveName)
const RESIDUAL_KEY = new RegExp(String.raw`(?<![A-Za-z0-9_\-가-힣])(?:${KEY})\\*["']?\s*${OP}\s*(?!${MASKED})["'\\]*\S`, "gi");
const keyResidual = (s) => { for (const m of String(s).matchAll(RESIDUAL_KEY)) if (sensitiveName(leadName(m[0]))) return true; return false; };
// … and, independent of every rule above, anything that still looks random. Scored locally: every 20-character window
// of a base64/hex/base64url run of 24+ (so a random token behind a long word path or prefix is not diluted). A window
// is "random" when letter/digit and lower→upper changes are frequent (random base64 ≈ 0.48 per char, hex ≈ 0.47;
// words, paths and camelCase stay under 0.3: an upper→lower change inside a word is not counted). Masks removed first.
const RUN = /[A-Za-z0-9+/_-]{24,}={0,2}/g;
const WIN = 20;
const cls = (c) => (c >= "0" && c <= "9" ? 0 : c >= "a" && c <= "z" ? 1 : c >= "A" && c <= "Z" ? 2 : 3);
const score = (a) => { let n = 0; for (let i = 1; i < a.length; i++) { const p = cls(a[i - 1]), c = cls(a[i]); if (p !== c && !(p === 2 && c === 1)) n++; } return n / a.length; };
// Letter-only windows need their own test (random [A-Za-z] has few letter/digit changes). Calibrated on 2000 random
// tokens (≈0.7% missed) and common camelCase identifiers: flag when, in mixed case, uppercase letters that do not start
// a word (not followed by lowercase, not an acronym before a word) are ≥ 10%, or when vowels are < 20%.
const up = (c) => c >= "A" && c <= "Z", lo = (c) => c >= "a" && c <= "z";
const badUpper = (a) => { let n = 0; for (let i = 0; i < a.length; i++) if (up(a[i]) && !lo(a[i + 1] ?? "") && !(up(a[i + 1] ?? "") && lo(a[i + 2] ?? ""))) n++; return n / a.length; };
const vowels = (a) => (a.match(/[aeiou]/gi) ?? []).length / a.length;
// Applied to the window's letters when digits are at most a fifth of it (random tokens with a few digits).
const lettersRandom = (l) => (/[a-z]/.test(l) && /[A-Z]/.test(l) && badUpper(l) >= 0.1) || vowels(l) < 0.2;
const random = (w) => { if (score(w) >= 0.3) return true; const l = w.replace(/[^A-Za-z]/g, ""); return l.length >= w.length * 0.8 && l.length >= 12 && lettersRandom(l); };
export function looksRandom(run) {
  const a = String(run).replace(/[^A-Za-z0-9]/g, "");
  if (a.length < 16) return false;
  if (a.length <= WIN) return random(a);
  for (let i = 0; i + WIN <= a.length; i++) if (random(a.slice(i, i + WIN))) return true;
  return false;
}
// separators: spaces/newlines, and punctuation or Korean between pieces (Xq7L.m2Pz, Xq7L@m2Pz, Xq7가Lm2, ["Xq7L","m2Pz"])
const SEPS = String.raw`(?:\s+|[.@,;:|"'\[\]가-힣]+\s*)`;
const FRAGS = new RegExp(String.raw`[A-Za-z0-9+/_=-]{3,}(?:${SEPS}[A-Za-z0-9+/_=-]{3,})+`, "g");
const SPLIT = new RegExp(SEPS, "g");
const tokenish = (p) => (/\d/.test(p) && /[A-Za-z]/.test(p)) || (/[a-z]/.test(p) && /[A-Z]/.test(p) && badUpper(p.replace(/[^A-Za-z]/g, "")) > 0);
const QUERY = /[?&;][^=\s&#"'<>]+=([^&\s#"'<>]{16,})/g;
function entropyHits(s) {
  const t = String(s).replace(/\[REDACTED:[a-z_]+\]/g, " ").replace(/\b(?:tsk|req)_[0-9a-f]{32}\b/g, " ");
  const hits = [];
  for (const m of t.matchAll(RUN)) if (looksRandom(m[0])) hits.push("high_entropy");
  // Pieces of a token split by spaces or newlines ("Xq7Lm2Pz9R t4Vb8Nc1Kd"): consecutive token-like pieces of 6+ are
  // joined and scored again. Only pieces with a digit and a letter, or misplaced uppercase, join, so prose does not.
  for (const m of t.matchAll(FRAGS)) {
    let run = "";
    for (const p of m[0].split(SPLIT)) {
      if (p.length >= 3 && tokenish(p)) { run += p; continue; }
      if (run.length >= 24 && looksRandom(run)) hits.push("split_high_entropy");
      run = "";
    }
    if (run.length >= 24 && looksRandom(run)) hits.push("split_high_entropy");
  }
  for (const m of t.matchAll(QUERY)) if (looksRandom(m[1]) || /^[A-Za-z0-9+/_%-]{32,}={0,2}$/.test(m[1])) hits.push("url_query_value");
  return hits;
}

// YAML block scalar under a sensitive key (`password: |`, `>-`, `|+`, `>2` …): mask the indicator line and every
// following line that is blank or indented deeper than the key. Line-based, because indentation needs counting.
const BLOCK = new RegExp(String.raw`^([ \t]*)((?:-[ \t]+)?)(?:${KEY})[ \t]*:[ \t]*[|>][+-]?\d*[ \t]*(?:#.*)?\r?$`, "i");
function maskBlockScalars(text, counts) {
  const lines = text.split("\n"), out = [];
  for (let i = 0; i < lines.length; i++) {
    const m = lines[i].match(BLOCK);
    if (!m || !sensitiveName(leadName(lines[i].slice(m[1].length + m[2].length)))) { out.push(lines[i]); continue; }
    const indent = m[1].length + m[2].length;
    out.push(m[1] + m[2] + MASK); counts.secret = (counts.secret ?? 0) + 1;
    while (i + 1 < lines.length && (lines[i + 1].trim() === "" || lines[i + 1].match(/^[ \t]*/)[0].length > indent)) i++;
  }
  return out.join("\n");
}
// A bracketed value after a sensitive key or credential header ("Set-Cookie": [ … ], password: { … }, pretty-printed
// over several lines): mask through the matching close bracket, counting nested brackets outside quotes; if it never
// closes, to the end of the string. Scanned by hand, because a regex cannot balance brackets.
const BRACKET_KEY = new RegExp(String.raw`(?<![A-Za-z0-9_\-가-힣])(?:${KEY}|(?:proxy-)?authorization|(?:set-)?cookie)${SEP}(?=[\[{])`, "gi");
const REST_OK = new RegExp(String.raw`^${AFTER}`);
const LINE_START_OK = new RegExp(String.raw`^[ \t]*(?:[}\]]|$|${NEXT_KEY})`);
function maskBracketValues(text, counts) {
  let out = "", last = 0;
  BRACKET_KEY.lastIndex = 0;
  for (let m; (m = BRACKET_KEY.exec(text)); ) {
    const start = m.index + m[0].length;
    if (start < last) continue;
    if (!/^(?:proxy-)?authorization|^(?:set-)?cookie/i.test(m[0]) && !sensitiveName(leadName(m[0]))) { BRACKET_KEY.lastIndex = m.index + 1; continue; }
    const stack = [], pair = { "]": "[", "}": "{" };
    let q = null, i = start, closed = false;
    // One state machine for the value and for anything after it: the value ends at its matching close when only
    // structure or a real next key follows; otherwise masking goes on, and may stop only at a newline with no open
    // bracket or quote (an opener later on the line is masked through its own close). Unclosed: to the end.
    for (; i < text.length; i++) {
      const c = text[i];
      if (q) { if (c === "\\") i++; else if (c === q) q = null; continue; }
      if (closed && !stack.length && c === "\n" && LINE_START_OK.test(text.slice(i + 1))) break; // next line is a key/close
      if (c === '"' || c === "'") q = c;
      else if (c === "[" || c === "{") stack.push(c);
      else if ((c === "]" || c === "}") && stack[stack.length - 1] === pair[c]) {
        stack.pop();
        if (!stack.length && !closed) {
          if (REST_OK.test(text.slice(i + 1))) { i++; break; }
          closed = true; // trailing text: keep masking
        }
      }
      // a close bracket of the wrong type is value text, not the end (keeps masking)
    }
    out += text.slice(last, start) + MASK; last = i; counts.secret = (counts.secret ?? 0) + 1;
    BRACKET_KEY.lastIndex = i;
  }
  return out + text.slice(last);
}
export function redactText(s) {
  const counts = {};
  // NFKC first: full-width digits and ＠, compatibility dashes and spaces become the ASCII forms the rules know.
  let text = maskBracketValues(maskBlockScalars(String(s).normalize("NFKC"), counts), counts);
  for (const [kind, re, keep] of RULES) {
    if (!keep) { text = text.replace(re, () => { counts[kind] = (counts[kind] ?? 0) + 1; return `[REDACTED:${kind}]`; }); continue; }
    // a skipped match must not swallow what follows it (tokenizer: x, password=y): resume one character later
    let out = "", last = 0; re.lastIndex = 0;
    for (let m; (m = re.exec(text)); ) {
      if (!keep(m[0])) { re.lastIndex = m.index + 1; continue; }
      out += text.slice(last, m.index) + `[REDACTED:${kind}]`; last = m.index + m[0].length; counts[kind] = (counts[kind] ?? 0) + 1;
      re.lastIndex = last;
    }
    text = out + text.slice(last);
  }
  return { text, counts };
}
export function redactDeep(v) {
  const counts = {};
  const walk = (x) => {
    if (typeof x === "string") { const r = redactText(x); for (const [k, n] of Object.entries(r.counts)) counts[k] = (counts[k] ?? 0) + n; return r.text; }
    if (Array.isArray(x)) return x.map(walk);
    if (x && typeof x === "object") return Object.fromEntries(Object.entries(x).map(([k, y]) => {
      // anything stored under a sensitive key name (string, number, array, object) is masked whole
      if (SENSITIVE_KEY.test(k) && !isEmpty(y)) { counts.secret = (counts.secret ?? 0) + 1; return [k, MASK]; }
      return [k, walk(y)];
    }));
    return x;
  };
  const value = walk(v);
  return { value, counts, total: Object.values(counts).reduce((a, b) => a + b, 0) };
}
// Runs on every decoded string and object key (not on JSON.stringify output, whose escapes like \n shift word
// boundaries), plus any unmasked value under a sensitive key name.
export function residualSecrets(v) {
  const found = new Set();
  const test = (s0) => { const s = String(s0).normalize("NFKC");
    for (const re of RESIDUAL) if (re.test(s)) found.add(String(re));
    if (keyResidual(s)) found.add("sensitive_key_value");
    for (const h of entropyHits(s)) found.add(h); };
  const walk = (x) => {
    if (typeof x === "string") test(x);
    else if (Array.isArray(x)) x.forEach(walk);
    else if (x && typeof x === "object") for (const [k, y] of Object.entries(x)) {
      test(k);
      if (SENSITIVE_KEY.test(k) && !isEmpty(y) && y !== MASK) found.add("sensitive_key:" + k);
      walk(y);
    }
  };
  walk(v);
  return [...found];
}
