// Masking before anything leaves for an outside model (routine step 4b). Replaces matches with [REDACTED:<kind>].
// Two independent layers, fail closed:
//   1. RULES mask what they recognise (gitleaks-style secret rules, key=value secrets, headers, URL parameters, PII).
//   2. residualSecrets() does not trust layer 1: besides looser prefix checks it flags ANY remaining high-entropy run
//      (base64 / hex / base64url, 24+ chars) and any long URL query value. A hit means "비밀 제거 실패": nothing is sent.
// Order matters: secrets first (a key can contain digit runs), phone before account (010-1234-5678 is 3 dash groups).
const B = "(?<![0-9A-Za-z])", E = "(?![0-9A-Za-z])";
const luhn = (d) => { let s = 0; for (let i = 0; i < d.length; i++) { let n = +d[d.length - 1 - i]; if (i % 2) { n *= 2; if (n > 9) n -= 9; } s += n; } return s % 10 === 0; };
const digits = (m) => m.replace(/\D/g, "");
// ONE set of secret keywords, used by every key rule: key=value text, JSON/YAML, object keys, the residual check and the
// prose rule (비번은 hunter2, password is hunter2). `[ _.\-]?` lets a space, _, . or - (or nothing) sit inside a compound
// (비밀 번호, api key, pass_word), so the same fragment serves names and sentences. Matching is case-insensitive.
//   LONG: sensitive wherever it appears in a name (DB_PASSWORD, csrftoken, 접속암호, db비번).
//   HEAD: sensitive as the last segment of a name, which is the head noun (db_pass, login_pw, encryption_key, otp_code,
//         user_pin, X-Auth), or as the whole name (pass, auth, key, 키). Not as a first segment that a descriptor
//         follows (pass_rate, sig_figs, dsn_host, auth_url, pin_count): that name is about the thing, not the thing.
//   key/code need care: HEAD_KEY_OK / HEAD_CODE_OK list the compounds that are not secrets (primary_key, status_code).
const SEP_IN = String.raw`[ _.\-]?`;
const LONG_WORDS = ["password", `pass${SEP_IN}word`, "p@ss(?:word)?", "passwd", "passwort", `mot${SEP_IN}de${SEP_IN}passe`, "pwd", `pass${SEP_IN}phrase`,
  "keyphrase", "passcode", "secret", `api${SEP_IN}key`, `access${SEP_IN}key`, `access${SEP_IN}token`, `auth${SEP_IN}token`, `private${SEP_IN}key`,
  `priv${SEP_IN}key`, `ssh${SEP_IN}key`, "token", "credential", `account${SEP_IN}key`, `shared${SEP_IN}access${SEP_IN}(?:key|signature)`, "authorization",
  "cookie", `session${SEP_IN}id`, `connection${SEP_IN}string`, "csrf", "xsrf", "jwt", "bearer", "hmac", `pin${SEP_IN}code`, "totp", "mnemonic",
  `seed${SEP_IN}phrase`, `recovery${SEP_IN}codes?`, `backup${SEP_IN}codes?`,
  `비밀${SEP_IN}번호`, `패스${SEP_IN}워드`, "암호", "비번", "토큰", `인증${SEP_IN}키`, `인증${SEP_IN}번호`, `인증${SEP_IN}코드`, `보안${SEP_IN}코드`,
  `보안${SEP_IN}키`, `비밀${SEP_IN}키`, `개인${SEP_IN}키`, "시크릿", `(?:핀|pin|otp)${SEP_IN}(?:번호|코드)`, `복구${SEP_IN}코드`, `api${SEP_IN}키`];
const HEAD_WORDS = ["pw", "pass", "auth", "pin", "otp", "sid", "sig", "signature", "salt", "dsn", "cred", "creds", "session", "key", "keys",
  "code", "codes", "private", "refresh", "키", "코드"];
const LONG = LONG_WORDS.join("|");
// run-together names that end in pass/pw (rootpass, adminpw, dbpass), except English words that end that way
const RUN_PASS = /^[a-z0-9]+(?:pass|pw)$/, RUN_PASS_OK = /^(?:com|by|over|under|sur|tres|encom|mountain|hall|boarding|kit)pass$/;
const HEAD_KEY_OK = /^(?:primary|foreign|sort|partition|hash|range|cache|object|s3|row|map|dict|lookup|group|index|idempotency|dedup|dedupe|routing|shard|composite|unique|natural|surrogate|public|pub|i18n|translation|hot|short|shortcut|react|list|registry|label|tag|meta|metadata|config|setting|settings|json|yaml|dict|storage|bucket|redis|kv|api_version|sort_order|hotkey|access)$/;
const HEAD_CODE_OK = /^(?:status|error|err|exit|country|zip|postal|post|area|currency|language|lang|locale|color|colour|http|response|resp|return|ret|source|src|product|item|region|reason|event|op|key|char|iso|dial|phone|bar|qr|program|machine|byte|block|html|inline|sample|example|test|lint|unicode|state|city|airport|station|sku|category|class|type|result|return|diagnostic|rule|lint|exit|signal|tax|industry|department|dept|branch|bank|swift|routing|fault|warning|alarm|alert|trace|step|stage|job|task|order|invoice|shipment|tracking|course|subject|team|project|unit|access_log)$/;
// a word list for the key=value pre-filter: LONG words plus HEAD words (checked by sensitiveName, so a HEAD word inside
// a longer word, like pinned or keyboard, is a candidate that sensitiveName rejects)
const WORDS = `${LONG}|${HEAD_WORDS.join("|")}`;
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
// NFKC, then Cyrillic/Greek lookalikes inside a word that also has Latin letters become Latin (раssword → password).
// Only mixed-script words change, so Korean, Russian or Greek text is left as it is.
const CONFUSABLE = { "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y", "х": "x", "і": "i", "ѕ": "s", "ј": "j", "ԁ": "d", "һ": "h",
  "А": "A", "В": "B", "Е": "E", "К": "K", "М": "M", "Н": "H", "О": "O", "Р": "P", "С": "C", "Т": "T", "Х": "X", "Ѕ": "S", "І": "I",
  "α": "a", "ο": "o", "ρ": "p", "ε": "e", "ι": "i", "κ": "k", "ν": "v", "τ": "t", "Α": "A", "Β": "B", "Ε": "E", "Ο": "O", "Ρ": "P", "Τ": "T" };
const CONF_RE = new RegExp(`[${Object.keys(CONFUSABLE).join("")}]`, "g");
export const normalize = (x) => String(x ?? "").normalize("NFKC").replace(/[\p{L}\p{N}_@.-]+/gu,
  (w) => /[A-Za-z]/.test(w) && /[\u0370-\u03ff\u0400-\u04ff\u0500-\u052f]/.test(w) ? w.replace(CONF_RE, (c) => CONFUSABLE[c]) : w);
// A name is sensitive when a LONG word is in it, or its head (last segment, split at _ - . space and camelCase after
// NFKC) is a HEAD word, unless it only describes a secret: a descriptor as the last segment (password_changed_at,
// token_count, secretRef, pin_code_length, credentialType), has_/is_ first (has_password), a plural tokens as an LLM count
// (max_tokens, prompt_tokens, tokens_per_sec), or an explicit benign word (tokenizer, Secretary, passwordless, 암호화). This is a
// word list with benign exceptions, not deny-all: a name with none of the words passes. Used by the masker AND the
// residual check, so both agree.
const LONG_RE = new RegExp(LONG, "i"), HEAD_SET = new Set(HEAD_WORDS);
const BENIGN = /tokeni[sz](?:e|es|ed|er|ers|ing|ation|ations)(?![a-z])|secretar(?:y|ies|iat|iats)(?![a-z])|passwordless|암호화/g;
// set/mode are not descriptors here: password_set / password_mode may hold the password (a boolean value is never masked)
const META_LAST = /^(?:counts?|at|on|policy|policies|length|len|min|max|type|types|kind|name|names|ref|refs|consent|banner|valid|validity|version|per|sec|secs|ms|ttl|expiry|expires|expired|enabled|required|url|uri|endpoint|method|provider|scheme|hint|format|strength|rule|rules|label|path|file|status|changed|updated|created|rotated|present|configured|rate|ratio|pct|percent|host|port|id|ids|size|limit|interval|timeout|duration|age|header|field|fields|prefix|suffix|pattern|regex|flag|flags|count_total)$/;
const ID_IS_SECRET = /(?:session|key|secret|token|cookie|credential|password)_ids?$|(?:auth|authorization|token|cookie|secret|api_key)_headers?$/;
const TOKEN_COUNT = /^(?:max|min|prompt|completion|total|input|output|cached|reasoning|num|used|remaining|context|generated)$/;
const META_FIRST = /^(?:has|is|use|uses|enable|enabled|require|requires|allow|show|num|no)$/;
export function sensitiveName(name) {
  const seg = normalize(name).replace(/([a-z0-9])([A-Z])/g, "$1 $2").replace(/([A-Z]+)([A-Z][a-z])/g, "$1 $2")
    .toLowerCase().split(/[^a-z0-9가-힣@]+/).filter(Boolean);
  if (!seg.length) return false;
  const last = seg[seg.length - 1].replace(/\d+$/, "");
  // the id or header of a credential is a secret even though id/header are descriptors (session_id, access_key_id,
  // secret_id, VAULT_SECRET_ID, auth_header)
  if (ID_IS_SECRET.test(seg.join("_"))) return true;
  if (seg.length > 1 && (META_LAST.test(last) || META_FIRST.test(seg[0]))) return false;
  // "tokens" as an LLM count (max_tokens, prompt_tokens, tokens_per_sec), not a list of tokens (refresh_tokens stays)
  const body = seg.filter((x, i) => !(x === "tokens" && (TOKEN_COUNT.test(seg[i - 1] ?? "") || seg[i + 1] === "per"))).join("_").replace(BENIGN, " ");
  // also with the inserted separators removed: the camelCase split cuts acronym-style names apart (APIkey → ap_ikey)
  if (LONG_RE.test(body) || LONG_RE.test(body.replace(/_/g, ""))) return true;
  if (RUN_PASS.test(last) && !RUN_PASS_OK.test(last)) return true;
  if (!HEAD_SET.has(last)) return false;
  const before = seg.slice(0, -1).join("_");
  if (/^(?:keys?|키)$/.test(last)) return !HEAD_KEY_OK.test(before);
  if (/^(?:codes?|코드)$/.test(last)) return seg.length > 1 && !HEAD_CODE_OK.test(before); // a bare code: is a status code
  return true;
}
// Is a word after a secret keyword IN A SENTENCE (no explicit operator) an ordinary word rather than a secret? Prose rule
// only: after an operator, plainAssigned() decides with its own small set, and so does the residual check. Ordinary:
// empty; Hangul and punctuation only (바꿨다., 만료됐다); a number with a unit (1234개, 8자, 180cm, 3600초); or one of
// the status/prose words that follow a keyword in a sentence (password reset sent, token count 512, 비밀번호 policy).
// Anything else counts as a value (fail closed): a number alone (482913), mixed letters and digits, or a word not on
// the list. The list holds no word that is a common weak password (guest, test, temp, user, default, admin, login,
// public, sample, backup, db …): "password guest" is masked.
const PARTICLE_TAIL = "으로|은|는|이|가|을|를|도|로|이다|입니다|이에요|예요|였다|이었다|였음|임|이고|이며|와|과|랑|이랑|에서|요|야|라고|이라고";
const UNIT = /^\d+(?:[.,]\d+)*(?:%|ms|s|m|h|d|kb|mb|gb|tb|px|cm|mm|km|kg|g|x|개|건|자|자리|글자|회|번|초|분|시간|일|주|개월|달|년|명|차|원|층|호|점|줄|장|권|대|배|살|단계|개씩|건씩|자리수|바이트|비트)$/i;
const STATUS_WORDS = new Set(("ok okay fine failed fail failure success succeeded successful expired expires expiring expiry reset sent " +
  "changed change changing updated update rotated rotate rotation revoked revoke required require requires " +
  "missing invalid valid incorrect wrong mismatch accepted rejected denied granted logout logged signin signout " +
  "enabled disabled enable disable none null nil true false yes no on off empty unset hidden masked redacted " +
  "encrypted hashed protected must should will see please check checked verified verify needed count counts " +
  "length policy rule rules strength weak strong same renew renewed refresh refreshed refreshing issued " +
  "generated created deleted removed stored saved loaded found pending timeout error errors exists expire " +
  "validation validated field value values format type types endpoint header headers budget santa manager provider vendor owner member customer client host limit usage used use " +
  "size quota cost price plan name names file files path list table column row record records entry entries item " +
  "items account accounts group team role roles permission permissions request requests response responses call " +
  "calls job jobs task tasks queue worker workers process thread session sessions cache store storage schema " +
  "index query queries log logs logging metric metrics event events alert alerts report config configuration " +
  "setting settings option options flag feature features mode version build release deploy deployment branch " +
  "commit merge review debug info warn warning trace step stage pipeline workflow schedule time date day week " +
  "month year hour minute second rate ratio total sum average min max number numbers id ids string text input " +
  "output source target port address network proxy external remote current previous next last first permanent " +
  "generation handling management expiration lifetime scope scopes claim claims issuer audience signature " +
  "algorithm hash salt complexity requirement requirements recovery restore migration upgrade downgrade install " +
  "setup help docs documentation guide template encoding encryption decryption verification authentication " +
  "authorization signup").split(" "));
// in a sentence (space separator only), function words are not values either: "the key is in the drawer". After : or =
// they are (token = a b c is masked).
const FUNCTION_WORDS = new Set("a an the is are was were be been in on at by for to of from with into onto not no and or but if then that this it its".split(" "));
export function plainValue(tok) {
  let t = String(tok ?? "").replace(/^[\s"'`([<{]+/, "").replace(/[\s"'`)\]>}.,;:…]+$/, "");
  const stripped = t.replace(new RegExp(`(?:${PARTICLE_TAIL})$`), "");
  if (/[A-Za-z0-9]/.test(stripped)) t = stripped; // hunter2로 → hunter2, but 가나다라 stays whole
  if (t === "") return true;
  if (/^[가-힣\s.,!?;:…'"()\[\]~-]+$/.test(t)) return true;
  if (UNIT.test(t) && !/^\d+$/.test(t)) return true;
  return STATUS_WORDS.has(t.toLowerCase());
}
// After an explicit operator (: = := => ==, a JSON/YAML value, a header value) the value is masked by default. It is
// exempt only as a whole (every token up to the end of its line, or up to the next key=value token as in a log line)
// and only when it is one of a few state words or a placeholder (password: none, token: expired, {"secret": null},
// api_key=${API_KEY}, password: ***). Function words may sit between them (token: expired for …). A quoted or
// next-line value is never exempt. The broad STATUS_WORDS list is NOT used here: after an operator, "guest", "test",
// "default", "login ok" are values (auth: login ok is masked, fail closed). The residual check uses this same small
// set, so it never trusts the prose list and stays an independent second layer.
const ASSIGN_OK = new Set("ok expired required missing none null true false yes no empty masked redacted".split(" "));
// Placeholders: a mask, a run of asterisks, an environment reference with no default (${DB_PASSWORD}, not
// ${PW:-hunter2}), or an angle-bracket name that names the secret itself (<your-password>, <API_KEY>, not <hunter2>, <guest>).
const PLACEHOLDER = /^(?:\[REDACTED(?::[a-z_]+)?\]|\*{3,}|\$\{[A-Za-z_][A-Za-z0-9_.]*\})$/;
const assignOk = (t) => {
  const a = /^<([A-Za-z][A-Za-z_-]*)>$/.exec(t);
  if (a) return sensitiveName(a[1]);
  return PLACEHOLDER.test(t) || ASSIGN_OK.has(t.replace(/[.,;!?]+$/, "").toLowerCase());
};
const OP_RE = /^\\*["']?[ \t]*(?::=|={1,3}>?|=>|:)[ \t]*/;
function plainAssigned(m) {
  const rest = String(m).slice(leadName(m).length).replace(OP_RE, "");
  if (/^[\r\n]|^\\*["'`]/.test(rest)) return false; // next-line or quoted value: never exempt
  const toks = [];
  for (const t of rest.split(/\r?\n/)[0].split(/[ \t]+/).filter(Boolean)) { if (/^[A-Za-z_][\w.-]*[=:]/.test(t)) break; toks.push(t); }
  if (!toks.length) return false;
  let seen = false;
  const all = toks.every((t) => {
    const w = t.replace(/[,;)\]}"'`]+$/, "");
    if (assignOk(t) || assignOk(w)) return (seen = true);
    return toks.length > 1 && FUNCTION_WORDS.has(w.replace(/[.!?]+$/, "").toLowerCase());
  });
  return all && seen;
}
// the key part of a key=value match: everything before the operator
const leadName = (m) => String(m).match(/^[^:=\n"'\\]*/)[0].trimEnd();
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
// IP (owner decision 2027-01-02): public IPv4/IPv6 are masked; private and reserved ranges stay (log analysis needs them).
const V4_KEEP = [[10 << 24, 8], [172 << 24 | 16 << 16, 12], [192 << 24 | 168 << 16, 16], [127 << 24, 8], [169 << 24 | 254 << 16, 16],
  [100 << 24 | 64 << 16, 10], [0, 8], [224 << 24, 3], // 0/8 and 224/3 (multicast, 240/4 reserved, netmasks 255.x)
  [192 << 24 | 2 << 8, 24], [198 << 24 | 51 << 16 | 100 << 8, 24], [203 << 24 | 113 << 8, 24]]; // documentation ranges
const v4Public = (ip) => {
  const p = ip.split("."), o = p.map(Number);
  if (o.some((x, i) => x > 255 || (p[i].length > 1 && p[i][0] === "0"))) return false; // not an address (octet > 255, 01)
  const n = ((o[0] << 24) | (o[1] << 16) | (o[2] << 8) | o[3]) >>> 0;
  return !V4_KEEP.some(([net, bits]) => (n >>> (32 - bits)) === ((net >>> 0) >>> (32 - bits)));
};
// a dotted quad right after a version word or a product/ token is a version, not an address (v1.2.3.4 is excluded by the
// rule's own letter lookbehind)
const VERSION_BEFORE = /(?:\bv(?:er(?:sion)?)?\.?|버전|릴리스|빌드|\brelease|\bbuild|\brev(?:ision)?|[A-Za-z0-9]\/|@)[ \t]*[:=]?[ \t]*$/i;
const keepV4 = (m, text, at) => !VERSION_BEFORE.test(text.slice(Math.max(0, at - 24), at)) && v4Public(m);
const v6Groups = (s) => {
  let t = s.replace(/%[0-9A-Za-z._-]+$/, "");
  const dq = t.match(/:(\d{1,3}(?:\.\d{1,3}){3})$/); // IPv4-mapped / -embedded tail
  if (dq) {
    const o = dq[1].split(".").map(Number); if (o.some((x) => x > 255)) return null;
    t = t.slice(0, -dq[1].length) + ((o[0] << 8) | o[1]).toString(16) + ":" + ((o[2] << 8) | o[3]).toString(16);
  }
  const parts = t.split("::");
  if (parts.length > 2) return null;
  const side = (x) => (x === "" ? [] : x.split(":"));
  const head = side(parts[0]), tail = parts.length === 2 ? side(parts[1]) : [];
  if ([...head, ...tail].some((g) => !/^[0-9a-f]{1,4}$/i.test(g))) return null;
  const n = head.length + tail.length;
  if (parts.length === 1 ? n !== 8 : n > 7) return null;
  return [...head, ...Array(8 - n).fill("0"), ...tail].map((g) => parseInt(g, 16));
};
const keepV6 = (m) => {
  const g = v6Groups(m); if (!g) return false;
  if (g.every((x) => x === 0) || (g.slice(0, 7).every((x) => x === 0) && g[7] === 1)) return false; // :: and ::1
  if ((g[0] & 0xfe00) === 0xfc00 || (g[0] & 0xffc0) === 0xfe80) return false; // fc00::/7, fe80::/10
  if (g[0] === 0x2001 && g[1] === 0x0db8) return false; // 2001:db8::/32 documentation range, like the IPv4 ones
  if (g.slice(0, 5).every((x) => x === 0) && g[5] === 0xffff) return v4Public(`${g[6] >> 8}.${g[6] & 255}.${g[7] >> 8}.${g[7] & 255}`);
  return true;
};
// Names (owner decision 2027-01-02): only a name with a title or honorific next to it. A bare word is never guessed to be
// a name. Only the name is replaced; the title stays (김민수 과장 → [REDACTED:name] 과장).
const TITLE = "과장|부장|차장|대리|사원|주임|선임|책임|수석|팀장|실장|본부장|부사장|사장|회장|이사|상무|전무|대표|원장|소장|국장|센터장|파트장|그룹장|교수|박사|선생|변호사|기자|매니저|연구원|씨|님";
const PARTICLE = "(?:들)?(?:께서|께|에게|한테|이랑|랑|이나|으로|로|은|는|이|가|을|를|의|도|만|과|와|에|이다|입니다|이에요|예요|요)?";
const AFTER_TITLE = String.raw`(?:님)?${PARTICLE}(?![가-힣])`;
const SURNAME2 = "남궁|황보|제갈|선우|독고|사공|서문";
const SURNAME1 = "[김이박최정강조윤장임한오서신권황안송류유전홍고문양손배백허남심노하곽성차주우구민진나지엄채원천방공현함변염여추도소석선설마길연위표명기반왕금옥육인맹제모탁국어은편용예봉경봉사부]";
const SURNAME = `${SURNAME2}|${SURNAME1}`;
// words that precede 님/씨 or a title but are not names
const NOT_NAME = new RegExp(String.raw`^(?:정말|진짜|이번|이제|이미|조금|우리|모두|정도|전혀|원래|주로|가장|계속|지금|오늘|다시|그냥|아주|매우|전부|이건|이게|이런|소위|일부|역시|사실|당시|신규|기존|전임|후임|현직|전직|담당|해당|관련|신임|수석|책임|선임|부|차|대|)$|(?:고객|회원|사용자|이용자|관리자|운영자|담당자|개발자|작성자|신청자|판매자|구매자|주문자|참가자|참석자|보호자|시청자|구독자|청취자|방문자|독자|작가|기사|선생|부모|사모|하나|주인|선배|후배|동기|멘토|강사|어머|아버|할머|할아버|장모|장인|고모|이모|삼촌|형수|아드|여러|아저|아가|마음|호박|수박|부처|하느|공주|왕자|도련|임금|스승|조상|신령|사부|팀|부|과|처|청|본부|센터|그룹|파트|연구원|사업부|위원회|${TITLE})$`);
const EN_NOT_NAME = /^(?:Who|Strange|Seuss|Oz|No|Pepper|Evil|Bean|Freeze|Octopus|Jekyll|Hyde|Frankenstein)$/;
const keepName = (m) => !NOT_NAME.test(m);
const ROLE_NOT_NAME = /^(?:연락처|이메일|전화번|변경됨|미지정|미배정|확인중|부재중|전원이|정보는|정보가|정보를|목록에|이름은|이름이|성명은|주소록)$/;
// prose keywords: the LONG words split into Latin ones (need a Latin word boundary: compass, bypass) and Hangul ones, plus
// the HEAD words that stand alone in a sentence (pw, pin, otp) and one-time codes by name (verification code is 482913).
// pass and key alone are too common in prose (pass 3 of 5, # pass 46, the key point is): PASS_KEY takes them only before
// an operator, a particle or is/was. auth stays out ("auth 서버").
const LONG_EN = [...LONG_WORDS.filter((w) => !/[가-힣]/.test(w)), "pw", "pin", "otp",
  `(?:verification|confirmation|security|one${SEP_IN}time|sign${SEP_IN}in|login|2fa|mfa|sms|reset)${SEP_IN}codes?`].join("|");
const LONG_KO = LONG_WORDS.filter((w) => /[가-힣]/.test(w)).join("|");
const KO_SEP = "으로|에서|이랑|은|는|이|가|을|를|도|로|랑|와|과";
// What may sit between a prose keyword and its value: Hangul running into Latin (비번hunter2), an operator or a particle,
// is/was, an opening bracket, a table cell or an arrow (| 비밀번호 | x |, 비밀번호 → x, 비밀번호 - x), the next indented
// line (- 비밀번호\n  hunter2), or a space.
const P_SEP = String.raw`(?:(?<=[가-힣])(?=[A-Za-z0-9])|[ \t]*(?:[:=：]|(?:${KO_SEP})(?![가-힣]))[ \t]*|[ \t]+(?:is|was|=)[ \t]+|[ \t]*\(|[ \t]*(?:[|│¦]|[-–—=]*[>→⇒➜➔]|[-–—]{1,2})[ \t]+|[ \t]*\r?\n[ \t]+|[ \t]+)`;
// The value: the first token after an optional opening quote or bracket. Never a mask, an operator or a symbol alone (the
// cell bar or arrow is a separator, not the value). It ends before a trailing particle, period, comma, quote or bracket,
// or before a closing bracket and a particle ((비번 hunter2)에).
const P_VAL = String.raw`(?![=:：]|\[?REDACTED:)(?![|│¦→⇒➜➔>~*#\-–—]+(?:\s|$))[^\s()\[\]<>"'\x60]+?(?=(?:(?:${PARTICLE_TAIL})?[.,…'"\x60)\]>]*|[)\]>]+[가-힣]{1,3}[.,]?)(?:\s|$))`;
// After an explicit operator the value is masked unless it is one of plainAssigned's few state words (비밀번호: test is
// masked); in a sentence, unless plainValue() or a function word says it is ordinary. "token 512" is a count.
const CRED_SHAPE = /^(?=.*[A-Za-z])(?=.*(?:\d|[^A-Za-z0-9가-힣])).{4,}$/;
const OP_BEFORE = /[:=：][ \t]*["'\x60<\[(]?$/;
const TOKEN_NUM = /(?<![A-Za-z0-9_])tokens?[ \t]+$/i, COUNT_AFTER = /^[ \t]+(?:used|total|exceeded|remaining|left|limit|max|of|per|consumed|tokens?)(?![A-Za-z])/i;
// the next token after a keyword-as-value: skip the keyword only when what follows is a keyword/value construct whose value
// will itself be masked (secret key is x, secret token abc123); otherwise the keyword is the value (비번 password 입니다)
const KW_VALUE_AFTER = new RegExp(String.raw`^(?:[ \t]*[:=：]|(?:${KO_SEP})(?![가-힣])|[ \t]+(?:is|was)[ \t]+\S)`, "i");
// A keyword as the "value" (secret key is x, api key: x) is kept when more follows on its line: the keyword is then
// matched itself, with the real value after it.
const KEYWORD_ONLY = new RegExp(String.raw`^(?:${LONG}|${HEAD_WORDS.join("|")})$`, "i");
const proseKeep = (m, text, at) => {
  const before = text.slice(Math.max(0, at - 40), at), after = text.slice(at + m.length);
  if (KEYWORD_ONLY.test(m.replace(/[:=：]+$/, ""))) {
    const next = /^[ \t]+([^\s]+)/.exec(after);
    if (KW_VALUE_AFTER.test(after) || /[:=：]$/.test(m) || (next && !plainValue(next[1]) && !FUNCTION_WORDS.has(next[1].toLowerCase()))) return false;
  }
  // on the next line, a label (expected: 401) is the next key, not the value
  if (/\n[ \t]+["'\x60<\[(]?$/.test(before) && /^[ \t]*[:=：]/.test(m.slice(-1) + after)) return false;
  // a placeholder may be split by the value's bracket stripping: <your-password>, [REDACTED]
  if (OP_BEFORE.test(before)) return !(assignOk(m) || assignOk(before.slice(-1) + m + after.slice(0, 1)));
  if (/^\d+$/.test(m) && TOKEN_NUM.test(before) && COUNT_AFTER.test(after)) return false; // token 512 used; not token 482913
  return !plainValue(m) && !FUNCTION_WORDS.has(m.toLowerCase());
};
// <name …>value</name> with a secret-like name and a value that is not one of plainAssigned's state words
// (tag name bounded, judged by sensitiveName in xmlSecret, so a long run of letters after "<" is not rescanned per start)
// each alternative stops at its own terminator, so a run of comments cannot be split two ways (no backtracking blow-up)
const XML_BODY = String.raw`((?:<!\[CDATA\[(?:(?!\]\]>)[\s\S])*\]\]>|<!--(?:(?!-->)[\s\S])*-->|[^<])*)`;
const XML_EL = new RegExp(String.raw`<([A-Za-z_][\w.:-]{0,80})(?=[\s>])(?:\s[^<>]*)?>${XML_BODY}<\/\1\s*>`, "g");
const xmlText = (body) => body.replace(/<!--[\s\S]*?-->/g, "").replace(/<!\[CDATA\[([\s\S]*?)\]\]>/g, "$1").trim();
const xmlSecret = (m) => { const x = new RegExp(`^${XML_EL.source}$`).exec(m);
  if (!x) return false; const v = xmlText(x[2]);
  return sensitiveName(x[1].replace(/^[A-Za-z_][\w.-]*:/, "")) && v !== "" && !assignOk(v); };
// residual: any sensitive-named opening tag followed by content that is not exactly a mask or a state word (unclosed too)
const XML_OPEN = /<([A-Za-z_][\w.:-]{0,80})(?=[\s>])(?:\s[^<>]*)?>((?:<!--[\s\S]*?-->|<!\[CDATA\[[\s\S]*?(?:\]\]>|$)|[^<])*)/g;
const xmlResidual = (t) => { for (const x of t.matchAll(XML_OPEN)) {
  if (!sensitiveName(x[1].replace(/^[A-Za-z_][\w.-]*:/, ""))) continue;
  const v = x[2].replace(/<!--[\s\S]*?-->/g, "").replace(/<!\[CDATA\[|\]\]>/g, "").trim();
  if (v !== "" && !assignOk(v)) return true; } return false; };
// a name/value pair object (Kubernetes env, AWS tags, form fields): {name: "DB_PASSWORD", value: "x"} masks value
const PAIR_NAME = ["name", "key", "Name", "Key"], PAIR_VALUE = ["value", "Value"];
// The same pair in text (JSON, escaped JSON, YAML/flow, fields in any order and with other fields between). A name field
// ("name"/"key") whose value is a secret name marks the object it belongs to:
//   flow (inside a real unclosed { or [): the enclosing { … }, from one structure pass over the text per escape depth
//     (quotes toggle only when preceded by exactly that many backslashes, as in escaped JSON; a single quote opens only
//     after , : { [ so apostrophes in plain text do not); an object that never closes runs to the end of the text;
//   YAML block: the mapping of that key by indentation (lines at or deeper than the key's column, up to the first
//     shallower line or the next "- " item of the same list; the item's own "- " line belongs to it), bounded.
// Every "value" field in the span is masked whole: quoted to the close at the same escape depth (YAML '' inside),
// bracketed to its balanced close, in flow any other value to the next , } or ] (newlines included), in YAML anything
// else (plain, empty + indented next lines, block scalars) through its more-indented lines.
// The residual check uses the same finder but accepts only a value that is exactly a mask or a state word, with only
// structure after it and no more-indented line under it; a span it could not bound blocks the send.
const PAIR_LIMIT = 4000;
const NAME_FIELD = /(?<![A-Za-z0-9_])(\\*)(["']?)(?:name|key|Name|Key)\\*["']?[ \t]*[:=][ \t]*(\\*["']?)([^"'\\\r\n,{}\[\]]{1,200})/g;
const VALUE_FIELD = /(?<![A-Za-z0-9_])\\*["']?(?:value|Value)\\*["']?[ \t]*[:=][ \t]*/g;
const lineStart = (t, i) => t.lastIndexOf("\n", i - 1) + 1;
const lineEnd = (t, i) => { const j = t.indexOf("\n", i); return j < 0 ? t.length : j; };
const indentOf = (line) => /^[ \t]*/.exec(line)[0].length;
const keyCol = (t, i) => i - lineStart(t, i); // a "- " before the key on its line counts as indentation
const bsBefore = (t, j) => { let n = 0; while (j - n > 0 && t[j - n - 1] === "\\") n++; return n; };
// Is the quote at j a string delimiter at escape depth bs (the backslashes before a delimiter: 0 in JSON, 1 in JSON
// escaped once, 3 twice)? Escaped backslashes before it add multiples of 2(bs+1): at depth 0 any even run delimits
// ("a\\" closes), at depth 1 runs of 1, 5, 9 …; a run of 1 at depth 0 or 3 at depth 1 is an escaped quote.
const delim = (t, j, bs) => bsBefore(t, j) % (2 * (bs + 1)) === bs;
// one forward pass: for every position the innermost open bracket outside quotes (-1: none), and each open's close
function structure(t, depth) {
  const encl = new Int32Array(t.length + 1), close = new Map(), stack = [];
  let q = null;
  for (let j = 0; j < t.length; j++) {
    encl[j] = stack.length ? stack[stack.length - 1] : -1;
    const c = t[j];
    if (c === "\n" && q === '"') { q = null; continue; } // a JSON string never holds a raw newline: a stray quote stops here
    if (c === '"' || c === "'") {
      if (!delim(t, j, depth)) continue;
      if (q === "'" && c === "'" && depth === 0 && t[j + 1] === "'") { encl[j + 1] = encl[j]; j++; continue; } // YAML ''
      if (q === c) { q = null; continue; }
      if (q === null && (c === '"' || /[,:{\[][ \t\r\n]*\\*$/.test(t.slice(Math.max(0, j - 8 - depth), j)))) q = c;
      continue;
    }
    if (q) continue;
    if (c === "{" || c === "[") stack.push(j);
    else if ((c === "}" || c === "]") && stack.length) close.set(stack.pop(), j);
  }
  encl[t.length] = stack.length ? stack[stack.length - 1] : -1;
  return { encl, close, ambiguous: q !== null }; // a string still open at the end: the quote state is not trustworthy
}
function blockSpan(t, at) {
  const col = keyCol(t, at), ls = lineStart(t, at);
  let a = ls, steps = 0, bounded = true;
  if (t.slice(ls, at).trim() !== "-") { // not on the item's own "- " line: walk up
    let p = ls;
    for (; p > 0; ) {
      if (steps++ > 400 || ls - p > PAIR_LIMIT) { bounded = false; break; }
      const ps = lineStart(t, p - 1), line = t.slice(ps, p - 1);
      if (line.trim() === "") { p = ps; continue; }
      const dash = /^([ \t]*)-[ \t]+/.exec(line), c = dash ? dash[0].length : indentOf(line);
      if (c < col) break;
      a = ps; p = ps;
      if (dash && c === col) break; // the item's "- " line
    }
  }
  let b = lineEnd(t, at);
  for (let p = b; p < t.length; ) {
    if (steps++ > 800 || p - at > PAIR_LIMIT) { bounded = false; break; }
    const ne = lineEnd(t, p + 1), line = t.slice(p + 1, ne);
    if (line.trim() !== "") { if (indentOf(line) < col || (/^[ \t]*-[ \t]/.test(line) && indentOf(line) <= col)) break; b = ne; }
    p = ne;
  }
  return [a, b, bounded];
}
// end of the value that starts at i; col is the column of its key (YAML)
function valueEnd(t, i, flow, col, depth) {
  if (flow) while (i < t.length && /\s/.test(t[i])) i++;
  let bs = 0; while (t[i + bs] === "\\") bs++;
  const q = t[i + bs];
  if (q === '"' || q === "'") {
    for (let j = i + bs + 1; j < t.length; j++) {
      if (t[j] !== q) continue;
      if (q === "'" && bs === 0 && t[j + 1] === "'") { j++; continue; } // YAML '' inside '…'
      if (delim(t, j, bs)) return [i, j + 1];
    }
    return [i, t.length]; // unterminated: to the end
  }
  if (t[i] === "[" || t[i] === "{") {
    let d = 0, qq = null;
    for (let j = i; j < t.length; j++) { const c = t[j];
      if (qq) { if (c === qq && delim(t, j, depth)) qq = null; continue; }
      if ((c === '"' || c === "'") && delim(t, j, depth)) qq = c; else if (c === "[" || c === "{") d++; else if ((c === "]" || c === "}") && --d === 0) return [i, j + 1]; }
    return [i, t.length];
  }
  if (flow) { FLOW_END.lastIndex = i; const m = FLOW_END.exec(t); return [i, m ? m.index : t.length]; }
  // YAML: the rest of the line and every following blank or more-indented line
  let e = lineEnd(t, i);
  for (let p = e; p < t.length; ) { const ne = lineEnd(t, p + 1), line = t.slice(p + 1, ne);
    if (line.trim() !== "" && indentOf(line) <= col) break; if (line.trim() !== "") e = ne; p = ne; }
  return [i, e];
}
const FLOW_END = /[,}\]]/g; // searched from lastIndex, never on a copy of the rest of the text
// { values: [start, end, flow, col], unbounded } for every value field of every sensitive-named pair
function pairValues(t) {
  const out = [], seen = new Set(), structs = new Map();
  let unbounded = false, tailFrom = Infinity; // a value running to the end of the text covers every value after it
  for (const m of t.matchAll(NAME_FIELD)) {
    if (!sensitiveName(m[4].trim())) continue;
    const depth = m[1].length || m[3].replace(/["']/g, "").length;
    if (!structs.has(depth)) structs.set(depth, structure(t, depth));
    const st = structs.get(depth), open = st.encl[m.index], flow = open >= 0;
    // fail closed on an uncertain quote state: a string left open, or a name right after { or , outside any bracket
    if (st.ambiguous || (!flow && /[{,][ \t\r\n]*$/.test(t.slice(Math.max(0, m.index - 40), m.index)))) unbounded = true;
    let a, b;
    if (flow) { a = open; b = st.close.get(open) ?? t.length; if (!st.close.has(open)) unbounded = true; }
    else { let ok; [a, b, ok] = blockSpan(t, m.index); if (!ok) unbounded = true; }
    VALUE_FIELD.lastIndex = a;
    for (let v; (v = VALUE_FIELD.exec(t)) && v.index < b; ) {
      if (seen.has(v.index) || v.index >= tailFrom) continue;
      seen.add(v.index);
      const col = keyCol(t, v.index), [s, e] = valueEnd(t, v.index + v[0].length, flow, col, depth);
      out.push([s, e, flow, col]);
      if (e >= t.length) tailFrom = Math.min(tailFrom, v.index);
    }
  }
  return { values: out, unbounded };
}
const PAIR_OK = new RegExp(String.raw`^(?:\\*["']?\[REDACTED:[a-z_]+\]\\*["']?|\\*""\\*|'')$`);
const pairValueOk = (raw) => { const v = raw.trim(); return PAIR_OK.test(v) || assignOk(v) || assignOk(v.replace(/^\\*["']|\\*["']$/g, "")); };
function maskPairs(text, counts) {
  const spans = pairValues(text).values.filter(([s, e]) => !pairValueOk(text.slice(s, e))).sort((x, y) => x[0] - y[0] || y[1] - x[1]);
  let out = "", last = 0;
  for (const [s, e] of spans) {
    if (e <= last) continue; // inside a value already masked
    const from = Math.max(s, last);
    out += text.slice(last, from) + (from === s ? MASK : ""); last = e; if (from === s) counts.secret = (counts.secret ?? 0) + 1;
  }
  return out + text.slice(last);
}
// residual: a pair value must be exactly a mask or a state word (an empty value is not), with only structure after it
// on its line and, in YAML, no more-indented line under it; an unbounded span blocks
// (only the next 200 characters are read: structure, then the next key or the end of the line)
const PAIR_AFTER = /^[ \t]*(?:[,}\]][ \t,}\]]*(?:\\*["']?[A-Za-z_][\w-]*\\*["']?[ \t]*[:=]|\r?$)|\r?$)/;
const pairResidual = (t) => { const { values, unbounded } = pairValues(t);
  if (unbounded) return true; // a sensitive pair whose object could not be bounded: its value may lie outside the span
  return values.some(([s, e, flow, col]) => {
    const v = t.slice(s, e);
    if (!pairValueOk(v.split("\n")[0]) || v.includes("\n")) return true;
    const eol = lineEnd(t, e);
    if (e < eol && !PAIR_AFTER.test(t.slice(e, Math.min(eol, e + 200)))) return true;
    if (!flow && eol < t.length) { const next = t.slice(eol + 1, lineEnd(t, eol + 1)); if (next.trim() !== "" && indentOf(next) > col) return true; }
    return false;
  }); };
const pairSecret = (o) => PAIR_NAME.some((n) => typeof o[n] === "string" && sensitiveName(o[n]));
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
  ["credential_url", /\b[a-z][a-z0-9+.-]*:\/\/[^\s:@/]*:[^\s@/]+@/gi], // user may be empty (redis://:pw@host)
  // URL parameters that carry credentials: ?key= ?token= &sig= X-Amz-Signature= … (the name stays, the value goes)
  ["url_param", /(?<=[?&;](?:[A-Za-z0-9_.-]*(?:key|token|sig|signature|secret|password|passwd|pwd|auth|credential|session|code)[A-Za-z0-9_.-]*|X-Amz-[A-Za-z-]+|X-Goog-[A-Za-z-]+|AWSAccessKeyId)=)[^&\s#"'<>]+/gi],
  // key=value / "key": "value" / KEY_NAME=value, with prefixed or suffixed key names (DB_PASSWORD, "apiKey", client_secret).
  ["secret", new RegExp(String.raw`(?<![A-Za-z0-9_\-가-힣])(?:${KEY})${SEP}${NOT_DONE}${VALUE}`, "gi"), (m) => sensitiveName(leadName(m)) && !plainAssigned(m)],
  // an XML element named like a secret (<password>x</password>, <db:Password attr="1">x</db:Password>): the whole element
  ["secret", XML_EL, (m) => xmlSecret(m)],
  // Prose: a secret keyword from the same set, then a particle or a separator, then the value (비번은 hunter2, DB password는
  // hunter2, password is hunter2, API 키: x, 토큰 값은 x, OTP 482913, 비번(hunter2)). The value is the first token; it is
  // masked unless plainValue() says it is an ordinary word. A trailing particle, period, comma, quote or bracket stays
  // outside the mask (hunter2로 → [REDACTED:secret]로); ! and ? stay inside, as they may belong to the secret.
  // "키" alone needs a word boundary on both sides (키보드, 키워드, 키우다, 단축키 are not keys).
  ["secret", new RegExp(String.raw`(?<=(?:(?<![A-Za-z0-9_.\-])(?:${LONG_EN})(?![A-Za-z0-9_\-])|(?:${LONG_KO})|(?<![가-힣A-Za-z0-9])키)(?:[ \t]*값)?${P_SEP}["'\x60<\[(]?)${P_VAL}`, "gi"), proseKeep],
  ["secret", new RegExp(String.raw`(?<=(?<![A-Za-z0-9_.\-])(?:pass|key)(?:[ \t]*[:=：][ \t]*|(?:${KO_SEP})(?![가-힣])[ \t]*|[ \t]+(?:is|was)[ \t]+)["'\x60<\[(]?)${P_VAL}`, "gi"), proseKeep],
  // bare pass/key with any other separator (space, bracket, table cell, arrow, next line): only a credential-shaped value
  // (letters and digits, or a symbol inside), so pass 3 of 5, # pass 46 and the key point stay
  ["secret", new RegExp(String.raw`(?<=(?<![A-Za-z0-9_.\-])(?:pass|key)${P_SEP}["'\x60<\[(]?)${P_VAL}`, "gi"),
    (m, text, at) => CRED_SHAPE.test(m.replace(/[:=：.,;!?]+$/, "")) && proseKeep(m, text, at)],
  // an account with a slash pair after a separator: 계정: admin / hunter2, login is admin / hunter2 — the part after
  // the slash (a bare space is not enough: "login HTTP/1.1")
  ["secret", new RegExp(String.raw`(?<=(?<![A-Za-z0-9가-힣])(?:계정|아이디|로그인|접속\s?정보|account|login|user(?:name)?|id)(?:[ \t]*(?:[:=：]|(?:${KO_SEP})(?![가-힣]))[ \t]*|[ \t]+(?:is|was)[ \t]+)[^\s/]+[ \t]*\/[ \t]*)[^\s/]+`, "gi"),
    (m) => !plainValue(m)],
  // inline images (data:image/…;base64, PNG/JPEG/GIF/WebP bodies): not secrets, masked so they do not stop the review
  // IPv6 before IPv4 so an IPv4-mapped tail (::ffff:8.8.8.8) is judged as one address
  ["ip", /(?<![0-9A-Za-z:.])(?=[0-9A-Fa-f:.]*:[0-9A-Fa-f.]*:)[0-9A-Fa-f:]{2,39}(?::\d{1,3}(?:\.\d{1,3}){3})?(?:%[0-9A-Za-z._-]+)?(?![0-9A-Za-z:]|\.\d)/g, keepV6],
  ["ip", /(?<![0-9A-Za-z_.])\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}(?![0-9A-Za-z_]|\.\d)/g, keepV4],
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
  // names with a title: full name + title (김민수 과장, 홍길동 씨, 김민수님), given name + 님/씨 (민수님, 민수 씨),
  // role word + name (담당자 이영희), Mr./Ms./Dr. + name
  // a full name before a title is surname + 2 syllables (a compound surname + 1-2): 인사 팀장, 기획 실장 are 2-syllable nouns
  ["name", new RegExp(String.raw`(?<![가-힣])(?:(?:${SURNAME2})[가-힣]{1,2}|(?:${SURNAME1})[가-힣]{2})(?=[ \t]*(?:${TITLE})${AFTER_TITLE})`, "g"), keepName],
  // a given name with 님 or a spaced 씨 (민수님, 민수 씨); 씨 attached only to a full name (홍길동씨, not 고추씨, 포도씨)
  ["name", new RegExp(String.raw`(?<![가-힣])[가-힣]{2,3}(?=(?:님|[ \t]씨)${PARTICLE}(?![가-힣]))`, "g"), keepName],
  ["name", new RegExp(String.raw`(?<![가-힣])(?:(?:${SURNAME2})[가-힣]{1,2}|(?:${SURNAME1})[가-힣]{2})(?=씨${PARTICLE}(?![가-힣]))`, "g"), keepName],
  ["name", new RegExp(String.raw`(?<=(?:담당자|담당|작성자|요청자|신청자|수신인|수신자|발신인|발신자|보낸\s?사람|받는\s?사람|성명|이름)[ \t]*[:：]?[ \t]*)(?:${SURNAME})[가-힣]{2}(?=${PARTICLE}(?![가-힣]))`, "g"),
    (m) => keepName(m) && !ROLE_NOT_NAME.test(m) && !/[는을를의과와에]$/.test(m)], // full names only (3 syllables);
    // 담당자 변경, 작성자 정보를 (noun + particle) are not names
  ["name", /(?<=\b(?:Mr|Mrs|Ms|Miss|Mx|Dr|Prof)\.?[ \t]+)[A-Z][a-z]+(?:[ \t]+[A-Z][a-z]+)?(?![A-Za-z])/g, (m) => !EN_NOT_NAME.test(m.split(/\s+/)[0])],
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
const keyResidual = (s) => { const t = String(s);
  if (xmlResidual(t) || pairResidual(t)) return true;
  for (const m of t.matchAll(RESIDUAL_KEY)) if (sensitiveName(leadName(m[0])) && !plainAssigned(t.slice(m.index, m.index + m[0].length + 400))) return true;
  return false; };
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
    // a value that is already a placeholder mask ([REDACTED], [REDACTED:secret]) and nothing after it: leave it
    const ph = /^\[REDACTED(?::[a-z_]+)?\]/.exec(text.slice(start));
    if (ph && REST_OK.test(text.slice(start + ph[0].length))) { BRACKET_KEY.lastIndex = start + ph[0].length; continue; }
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
  // normalize first: NFKC (full-width digits and ＠, compatibility dashes and spaces become ASCII) and mixed-script lookalikes.
  let text = maskPairs(maskBracketValues(maskBlockScalars(normalize(s), counts), counts), counts);
  for (const [kind, re, keep] of RULES) {
    if (!keep) { text = text.replace(re, () => { counts[kind] = (counts[kind] ?? 0) + 1; return `[REDACTED:${kind}]`; }); continue; }
    // a skipped match must not swallow what follows it (tokenizer: x, password=y): resume one character later
    let out = "", last = 0; re.lastIndex = 0;
    for (let m; (m = re.exec(text)); ) {
      if (!keep(m[0], text, m.index)) { re.lastIndex = m.index + 1; continue; }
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
    if (x && typeof x === "object") { const pair = pairSecret(x); return Object.fromEntries(Object.entries(x).map(([k, y]) => {
      // anything stored under a sensitive key name (string, number, array, object) is masked whole, and so is the value
      // of a name/value pair whose name is sensitive
      if ((SENSITIVE_KEY.test(k) || (pair && PAIR_VALUE.includes(k))) && !isEmpty(y)) { counts.secret = (counts.secret ?? 0) + 1; return [k, MASK]; }
      return [k, walk(y)];
    })); }
    return x;
  };
  const value = walk(v);
  return { value, counts, total: Object.values(counts).reduce((a, b) => a + b, 0) };
}
// Runs on every decoded string and object key (not on JSON.stringify output, whose escapes like \n shift word
// boundaries), plus any unmasked value under a sensitive key name.
export function residualSecrets(v) {
  const found = new Set();
  const test = (s0) => { const s = normalize(s0);
    for (const re of RESIDUAL) if (re.test(s)) found.add(String(re));
    if (keyResidual(s)) found.add("sensitive_key_value");
    for (const h of entropyHits(s)) found.add(h); };
  const walk = (x) => {
    if (typeof x === "string") test(x);
    else if (Array.isArray(x)) x.forEach(walk);
    else if (x && typeof x === "object") for (const [k, y] of Object.entries(x)) {
      test(k);
      if (SENSITIVE_KEY.test(k) && !isEmpty(y) && y !== MASK) found.add("sensitive_key:" + k);
      if (PAIR_VALUE.includes(k) && pairSecret(x) && !isEmpty(y) && y !== MASK) found.add("sensitive_pair:" + k);
      walk(y);
    }
  };
  walk(v);
  return [...found];
}
