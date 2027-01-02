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
const MASKED = String.raw`(?:(?<e2>\\*)(?<q2>["'])\[REDACTED:[a-z_]+\]\k<e2>\k<q2>|\[REDACTED:[a-z_]+\][ \t]*(?=[,;}\]]|\r?\n|$))`;
const NOT_DONE = String.raw`(?!${MASKED})`;
const SENSITIVE_KEY = new RegExp(WORDS, "i"); // object keys: unanchored (userPassword, tokenValue, 비밀번호_확인)
const MASK = "[REDACTED:secret]";
const isEmpty = (y) => y == null || y === "" || typeof y === "boolean"
  || (Array.isArray(y) && y.length === 0) || (typeof y === "object" && !Array.isArray(y) && Object.keys(y).length === 0);

// Phone/RRN separators: ASCII and Unicode dashes, dots, spaces, optionally padded with spaces ("010 - 1234 - 5678").
const D = String.raw`(?:[ \t]*[-.‐‑‒–—―−－][ \t]*|[ \t]+)`;
// Dash-group numbers that are not accounts when the word right before them says what they are.
const NOT_ACCOUNT = String.raw`(?<!(?:release|version|ver|build|order|tracking|isbn|issn|주문|버전|빌드|송장|운송장)[ \t:#=no.]{0,4})`;
export const RULES = [
  ["private_key", /-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----[\s\S]*?-----END (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----/g],
  ["webhook_url", /https?:\/\/(?:hooks\.slack\.com\/(?:services|workflows|triggers)\/|(?:[a-z]+\.)?discord(?:app)?\.com\/api\/webhooks\/|[a-z0-9-]+\.webhook\.office\.com\/)[^\s"'<>`]*/gi],
  ["auth_header", /(?<![A-Za-z0-9-])(?:proxy-)?authorization\\*["']?[ \t]*:[ \t]*[^\r\n]+/gi],
  ["cookie", /(?<![A-Za-z0-9-])(?:set-)?cookie\\*["']?[ \t]*:[ \t]*[^\r\n]+/gi],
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
  ["secret", new RegExp(String.raw`(?<![A-Za-z0-9_\-가-힣])(?:${KEY})${SEP}${NOT_DONE}${VALUE}`, "gi")],
  // Opaque ids: hex runs of 24+ (hashes, own_/Twilio-style hex secrets) and UUIDs. Masking is always safe; it keeps the
  // fail-closed residual check below from stopping every review that mentions a commit or a task id.
  // ACP task/request ids (tsk_/req_ + 32 hex) are not credentials and stay readable; lse_/att_/own_/run_ do not.
  ["hex", /(?<![A-Za-z0-9]|\b(?:tsk|req)_)[0-9a-fA-F]{24,}(?![A-Za-z0-9])/g],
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
  /(?<![A-Za-z0-9-])(?:(?:proxy-)?authorization|(?:set-)?cookie)\\*["']?[ \t]*:[ \t]*["'\\]*(?!\[REDACTED:)\S/i,
  // looser than the masker: after a sensitive key and separator, any quote run, then any non-space that is not exactly a mask
  new RegExp(String.raw`(?<![A-Za-z0-9_\-가-힣])(?:${KEY})\\*["']?\s*${OP}\s*(?!${MASKED})["'\\]*\S`, "i"),
];
// … and, independent of every rule above, anything that still looks random. A run of base64/hex/base64url characters
// of 24+ is "random" when its letter/digit/case changes are frequent (random base64 ≈ 0.6 per char, hex ≈ 0.45;
// words, paths and camelCase identifiers stay well under 0.3). Masks are removed first.
const RUN = /[A-Za-z0-9+/_-]{24,}={0,2}/g;
const cls = (c) => (c >= "0" && c <= "9" ? 0 : c >= "a" && c <= "z" ? 1 : c >= "A" && c <= "Z" ? 2 : 3);
export function looksRandom(run) {
  const a = run.replace(/[^A-Za-z0-9]/g, "");
  if (a.length < 16) return false;
  let changes = 0;
  for (let i = 1; i < a.length; i++) if (cls(a[i]) !== cls(a[i - 1])) changes++;
  return changes / a.length >= 0.3;
}
const QUERY = /[?&;][^=\s&#"'<>]+=([^&\s#"'<>]{16,})/g;
function entropyHits(s) {
  const t = String(s).replace(/\[REDACTED:[a-z_]+\]/g, " ").replace(/\b(?:tsk|req)_[0-9a-f]{32}\b/g, " ");
  const hits = [];
  for (const m of t.matchAll(RUN)) if (looksRandom(m[0])) hits.push("high_entropy");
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
    if (!m) { out.push(lines[i]); continue; }
    const indent = m[1].length + m[2].length;
    out.push(m[1] + m[2] + MASK); counts.secret = (counts.secret ?? 0) + 1;
    while (i + 1 < lines.length && (lines[i + 1].trim() === "" || lines[i + 1].match(/^[ \t]*/)[0].length > indent)) i++;
  }
  return out.join("\n");
}
export function redactText(s) {
  const counts = {};
  let text = maskBlockScalars(String(s), counts);
  for (const [kind, re, keep] of RULES) {
    text = text.replace(re, (m) => { if (keep && !keep(m)) return m; counts[kind] = (counts[kind] ?? 0) + 1; return `[REDACTED:${kind}]`; });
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
  const test = (s) => { for (const re of RESIDUAL) if (re.test(s)) found.add(String(re)); for (const h of entropyHits(s)) found.add(h); };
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
