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
// The same pair in text (JSON, escaped JSON, YAML, flow; either order, other fields between). No quote or bracket
// parsing (every such parser here had a differential that desynced masker and residual check). The text is cut into
// segments only at YAML list items that start with a name field ("- name:" / "- key:", so each env entry is its own
// segment); an item runs to the next item whose dash is no deeper (a nested list stays in its parent), and text before
// the first item runs to the end. A name belongs to the nearest item whose dash is left of it. A segment with a
// secret-named name field covers every "value" field in it. Each covered value is masked from its start to the end of
// its line plus every following more-indented line (and the next line when nothing follows the operator), as the
// key=value rule does; when that first line leaves a quote or bracket open (or holds a backslash or single quote),
// to the end of the segment. It is left only when the rest of its line is exactly one state word or whole mask with
// only structure after it, no deeper line under it, and the next non-blank line starts a key, a close bracket or
// a "- key:" item whose dash is left of the value's key and whose key is not right of it (see nextOk). A block scalar header or a sequence as the value also runs to the
// segment end. The masker's "leave" and the residual check's "accept" are the same predicate (pairOk), so they cannot
// disagree. Cost: every other value in such a segment is masked too (a one-line JSON env array, a values file that
// also names a password): over-masking, never a leak.
const NAME_FIELD = /(?<![A-Za-z0-9_])\\*["']?(?:name|key|Name|Key)\\*["']?[ \t]*[:=][ \t]*\\*["']?([^"'\\\r\n,{}\[\]]{1,200})/g;
const VALUE_FIELD = /(?<![A-Za-z0-9_])\\*["']?(?:value|Value)\\*["']?[ \t]*[:=][ \t]*/g;
const ITEM_START = /(?:^|\n)([ \t]*)-[ \t]+\\*["']?(?:name|key|Name|Key)\\*["']?[ \t]*[:=]/g;
// In the residual check an item whose "key: X" line the key rule masked whole ("- key: LOG_LEVEL" → "- [REDACTED]")
// still starts an item; otherwise the item before it would run on into its value and block a fully masked document.
// Only the residual check cuts there: the masker ran before the rules, saw "- key: X" (the same cut), and does not cut
// at a literal "- [REDACTED]", so its segments contain the residual check's and it masks at least what is checked.
const ITEM_START_MASKED = /(?:^|\n)([ \t]*)-[ \t]+(?:\\*["']?(?:name|key|Name|Key)\\*["']?[ \t]*[:=]|\[REDACTED(?::[a-z_]+)?\][ \t]*(?=\r?\n|$))/g;
const lineStart = (t, i) => t.lastIndexOf("\n", i - 1) + 1;
const lineEnd = (t, i) => { const j = t.indexOf("\n", i); return j < 0 ? t.length : j; };
// indentation of a line: its content column. A leading "-" or "+" followed by whitespace or the line end (a YAML item
// dash, a diff marker) counts as indentation, so "-    x: hunter2" is deeper than "-  value:" and a bare "-" is too.
// A real sibling item ("- name:" under "  value:") still lands at or left of the value key's column.
const indentOf = (line) => /^[ \t]*(?:[-+](?:[ \t]+|\r?$))?/.exec(line)[0].length;
// the column a deeper line must pass: the key's own column when the key starts its line (a "- " before it counts as
// indentation), else the line's indentation ({"name":"x","value":{ ... puts the key mid-line)
function keyCol(t, i) {
  const ls = lineStart(t, i), pre = t.slice(ls, i);
  return /^[ \t]*(?:-[ \t]+)?$/.test(pre) ? i - ls : /^[ \t]*/.exec(pre)[0].length;
}
// a value line is closed when no double quote is left open and every bracket it opens is closed on it; a backslash or
// a single quote anywhere counts as not closed (no escape or YAML '' parser here: unsure means unclosed)
function lineClosed(v) {
  if (/[\\']/.test(v)) return false;
  let q = false, d = 0, min = 0;
  for (const c of v) {
    if (c === '"') q = !q;
    else if (!q && (c === "{" || c === "[")) d++;
    else if (!q && (c === "}" || c === "]")) { d--; if (d < min) min = d; }
  }
  return !q && d === min;
}
// end of the value at s: its line (the next non-blank line when the line is empty after the operator) and every
// following line indented deeper than col (blank lines inside count); a first line that is not closed runs to segEnd
function valueEnd(t, s, col, segEnd) {
  let e = lineEnd(t, s), p = e, first = t.slice(s, e);
  if (first.trim() === "") { while (p < t.length) { const ne = lineEnd(t, p + 1); if (t.slice(p + 1, ne).trim() !== "") { first = t.slice(p + 1, ne); e = ne; p = ne; break; } p = ne; } }
  if (!lineClosed(first.trim()) || OPENS_BLOCK.test(first)) { let b = segEnd; while (b > e && /[\r\n]/.test(t[b - 1])) b--; return Math.max(b, e); }
  while (p < t.length) { const ne = lineEnd(t, p + 1), line = t.slice(p + 1, ne);
    if (line.trim() !== "" && indentOf(line) <= col) break; if (line.trim() !== "") e = ne; p = ne; }
  return e;
}
// a first line that opens a block: a block scalar header (| or > with modifiers, after tags or anchors), or a
// sequence item (the value on the next line starts with "- " or "-"): the block runs to the end of the segment
const OPENS_BLOCK = /^[ \t]*(?:(?:[!&][^\s]*[ \t]+)*[|>][-+0-9]*[ \t]*(?:#.*)?\r?$|[-+]?[ \t]*-(?:[ \t]|\r?$))/;
const PAIR_TOK = /^(?:\\*["']?\[REDACTED(?::[a-z_]+)?\]\\*["']?|\\*""\\*|''|[^\s,}\]"'`]+)/;
const PAIR_DONE = /^(?:\\*["']?\[REDACTED(?::[a-z_]+)?\]\\*["']?|\\*""\\*|'')$/; // the whole token is a mask or empty
const PAIR_AFTER = /^[ \t]*(?:[,}\]][ \t,}\]]*(?:\\*["']?[A-Za-z_][\w-]*\\*["']?[ \t]*[:=]|\r?$)|\r?$)/;
const NEXT_OK = /^[ \t]*(?:\r?$|[}\]]|\\*["']?[A-Za-z_][\w.-]*\\*["']?[ \t]*[:=])/;
const NEXT_ITEM = /^([ \t]*[-+]?[ \t]*)-([ \t]+)\\*["']?[A-Za-z_][\w.-]*\\*["']?[ \t]*[:=]/; // "- key:" item
// the first non-blank line after an accepted value: a close bracket, a key, or a "- key:" item whose dash is left of
// the value's key and whose key is not right of it; any other "-" line (a sequence entry, a removed diff line, a
// deeper "-    x:") may still be the value, so it is not accepted. No such line (end of text) is accepted.
// an item line that is one whole mask (the key rule masked "- key: LOG_LEVEL" whole): it holds nothing, so it may follow
const NEXT_MASKED_ITEM = /^([ \t]*[-+]?[ \t]*)-([ \t]+)\[REDACTED(?::[a-z_]+)?\][ \t]*\r?$/;
function nextOk(line, col) {
  const it = NEXT_ITEM.exec(line) ?? NEXT_MASKED_ITEM.exec(line);
  if (it) return it[1].length < col && it[1].length + 1 + it[2].length <= col;
  return !/^[ \t]*[-+]/.test(line) && NEXT_OK.test(line);
}
function pairOk(t, s, col, segEnd) {
  const eol = lineEnd(t, s); if (eol - s > 300) return false;
  const rest = t.slice(s, eol).replace(/\r$/, ""), tok = PAIR_TOK.exec(rest)?.[0] ?? "";
  if (tok === "" || !(PAIR_DONE.test(tok) || assignOk(tok))) return false;
  if (!PAIR_AFTER.test(rest.slice(tok.length))) return false;
  if (valueEnd(t, s, col, segEnd) !== eol) return false;
  const nextLine = (p) => { for (; p < t.length; ) { const ne = lineEnd(t, p + 1), line = t.slice(p + 1, ne); if (line.trim() !== "") return [line, ne]; p = ne; } return null; };
  const n1 = nextLine(eol);
  if (!n1) return true;
  if (!nextOk(n1[0], col)) return false;
  // a masked item line is accepted only when what follows it is a key, an item, a close bracket or the end: a deeper
  // plain line under it may be the rest of the masked key's value, or this value's
  if (NEXT_MASKED_ITEM.test(n1[0])) { const n2 = nextLine(n1[1]); return !n2 || NEXT_ITEM.test(n2[0]) || NEXT_MASKED_ITEM.test(n2[0]) || (!/^[ \t]*[-+]/.test(n2[0]) && NEXT_OK.test(n2[0])); }
  return true;
}
// segments: text before the first "- name:" item is the root and runs to the end of the text; an item runs to the next
// item indented no deeper than its own dash, so a nested item list stays inside its parent. Segments nest, so the hot
// ones merge into disjoint spans.
function pairValues(t, masked = false) { // [start, end, ok] of every value field in a segment that holds a secret-named name field
  const items = []; for (const m of t.matchAll(masked ? ITEM_START_MASKED : ITEM_START)) items.push([m.index + (m[0][0] === "\n" ? 1 : 0), m[1].length]);
  const spans = [];
  for (const m of t.matchAll(NAME_FIELD)) if (sensitiveName(m[1].trim())) {
    let lo = -1, hi = items.length; while (hi - lo > 1) { const mid = (lo + hi) >> 1; if (items[mid][0] <= m.index) lo = mid; else hi = mid; }
    // the owning item is the nearest one whose dash sits left of the name (or on the name's line): a name after a
    // nested list belongs to the parent item, not to the last nested one
    const ls = lineStart(t, m.index), col = keyCol(t, m.index);
    while (lo >= 0 && items[lo][0] !== ls && items[lo][1] >= col) lo--;
    if (lo < 0) { spans.push([0, t.length]); continue; }
    let end = t.length; for (let j = lo + 1; j < items.length; j++) if (items[j][1] <= items[lo][1]) { end = items[j][0]; break; }
    spans.push([items[lo][0], end]);
  }
  spans.sort((x, y) => x[0] - y[0]);
  const merged = []; for (const sp of spans) { const l = merged[merged.length - 1]; if (l && sp[0] <= l[1]) l[1] = Math.max(l[1], sp[1]); else merged.push([...sp]); }
  const out = [];
  for (const [a, b] of merged) {
    VALUE_FIELD.lastIndex = a;
    for (let v; (v = VALUE_FIELD.exec(t)) && v.index < b; ) {
      const s = v.index + v[0].length, col = keyCol(t, v.index); out.push([s, valueEnd(t, s, col, b), pairOk(t, s, col, b)]); }
  }
  return out;
}
function maskPairs(text, counts) {
  const spans = pairValues(text).filter((x) => !x[2]).sort((x, y) => x[0] - y[0]);
  let out = "", last = 0;
  for (const [s, e] of spans) {
    if (s < last) { last = Math.max(last, e); continue; } // overlapping span: widen the mask, never drop its tail
    out += text.slice(last, s) + MASK; last = Math.max(e, s); counts.secret = (counts.secret ?? 0) + 1;
  }
  return out + text.slice(last);
}
const pairResidual = (t) => pairValues(t, true).some((x) => !x[2]);
// a name field that is itself a mask is not read as a name ("secret" is the mask's kind); pairMasked() treats it as
// possibly naming a secret instead (fail closed), in the masker and in the residual check
const wholeMask = (y) => typeof y === "string" && /^\[REDACTED(?::[a-z_]+)?\]$/.test(y.trim()); // any kind: [REDACTED:cookie] too
const pairMasked = (o) => PAIR_NAME.some((n) => wholeMask(o[n]));
const pairSecret = (o) => PAIR_NAME.some((n) => typeof o[n] === "string" && !/^\[REDACTED(?::[a-z_]+)?\]$/.test(o[n].trim()) && sensitiveName(o[n]));
// Tables: a value tied to a secret-named key by POSITION, not by an operator — a markdown table, CSV/TSV, aligned CLI
// columns, a two-cell array or a flat object (| DB_PASSWORD | hunter2 |, user,password\nadmin,hunter2,
// [["password","x"]], {k:"token",v:"x"}). No new key list: a cell is a key when sensitiveName() says so (the same
// synonym set as everywhere), and a cell is left only when cellOk() accepts it — empty, one whole mask, or the
// assignOk() state words and placeholders that pairOk() accepts. Rules, the same for the masker and the residual check
// (tableCells is the one predicate both use, so they cannot disagree):
//   row:    in any row holding a key cell, every cell but the first key cell, before or after it (| value | name |,
//           hunter2,DB_PASSWORD, ["hunter2","DB_PASSWORD"]: a pair is judged in both directions; a value that itself reads
//           as a key, 비번1234zq after Password, is still masked);
//   column: in a block of rows (consecutive lines of one kind, or JSON arrays one after another), the first row is the
//           header; under each key cell of the header, that column's cell — and when a row's cell count differs from
//           the header's (a quoted delimiter, a merged cell), every cell from the first key column on;
//   object: in a flat {…} (no nested brackets), every value other than the key cell.
// A header row is checked by the row rule too (| password | hunter2 |\n|---| must not leak). Cost: over-masking (a CSV header
// other than its first key cell, a whole row when the cell count is off, the other fields of a flat object naming a secret).
const TABLE_MASK_RE = /\[REDACTED(?::[a-z_]+)?\]/g;
function cellText(c) { // the cell's content without padding, emphasis, code ticks or quotes
  let x = c.trim();
  for (let k = 0; k < 3; k++) {
    const m = /^(\\*["'`]|\*\*|__|\*|`)([\s\S]*)\1$/.exec(x) ?? /^\\*(["'])([\s\S]*)\\*\1$/.exec(x);
    if (!m) break; x = m[2].trim();
  }
  return x;
}
const KEY_CELL = /^[\p{L}\p{N}_.\- ]{1,60}$/u;
// a key cell names a secret: one word, or two whose last is itself a key (API Key, DB password — not "password 정책",
// "비번은 hunter2"); not the generic header label key/키 alone, and not a Korean word with a particle (prose: 비밀번호는,)
const GENERIC_KEY = /^(?:keys?|키)$/i, KO_PARTICLE_END = new RegExp(`[가-힣](?:${PARTICLE_TAIL})$`);
// One label normalization for every path that judges a name (structured labels, table and CSV headers, HTML cells,
// text "key: value" lines): the cell as written, then with asides dropped — ( ) （ ） and [ ] unless the brackets hold a
// mask ("DB password (prod)", "비밀번호(운영)", "API key [prod]"; "Reset password [REDACTED:secret]" is a text rule's
// masked value, never a key) — split at a spaced separator or a colon between letters ("DB password / staging", "token — prod", "비밀번호:운영";
// not '{"name":"DB_PASSWORD"' of a CSV-split JSON line, nor a mask; not a path
// /auth/token, nor a sentence's comma), with marks and symbols trimmed at both ends ("Password:", "#password",
// "**Password**", "🔑 API Key"; not "/", brackets or quotes: "/api/auth/token" stays a path, a CSV-split '[["DB_PASSWORD"' no key), and each aside's own text ("Stripe (API key)"). Any form that is a
// key makes the cell one: a wrong call only over-masks.
const LABEL_ASIDE = /[(（]([^()（）]*)[)）]|\[(?!REDACTED)([^\[\]]*)\]/gu, LABEL_SEP = /\s[/|>·•–—-]\s|(?<=[\p{L}\p{N}])[:：](?=[\p{L}\p{N}])/u, LABEL_TRIM = /^(?:(?![()\[\]{}"'`/])[\s\p{P}\p{S}])+|(?:(?![()\[\]{}"'`/])[\s\p{P}\p{S}])+$/gu;
export const LABEL_MAX = 120;
// a template placeholder's name: "{{password}}", "${DB_PASSWORD}", "%{api_key}", "{token}"
const unTemplate = (x) => /^(?:\{\{|[$%#]?\{)\s*([^{}]+?)\s*\}\}?$/u.exec(x)?.[1];
function labelForms(c) {
  const x = cellText(String(c)), out = [x];
  if (x.length > LABEL_MAX || /REDACTED/.test(x) && !/[(（]/.test(x) || /^[\p{L}\p{N}_.\- ]*$/u.test(x) && !/\s-\s/.test(x)) return out; // nothing to normalize
  const tw = unTemplate(x); if (tw) out.push(tw);
  const asides = [], y = x.replace(LABEL_ASIDE, (_, a, b) => { asides.push(a ?? b); return " "; });
  for (const z of [y, ...asides]) for (const p of z.split(LABEL_SEP)) { const w = cellText(p.replace(LABEL_TRIM, "")); if (w && w !== x) out.push(w); }
  return out;
}
const keyLabel = (c) => labelForms(c).some(keyCell); // a key as written or after normalization
function keyCell(c) {
  let x = cellText(c);
  if (/\[?REDACTED(?::[a-z_]+)?\]?/.test(x)) return false; // a mask is never a key
  if (/^[\w.\-]+(?:[/:][\w.\-]+)+$/.test(x)) x = x.split(/[/:]/).pop(); // a resource path: projects/p/secrets/db-password
  const w = x.split(" ").filter(Boolean);
  if (!KEY_CELL.test(x) || w.length > 2 || GENERIC_KEY.test(x)) return false;
  if (w.some((y) => KO_PARTICLE_END.test(y) && sensitiveName(y.replace(new RegExp(`(?:${PARTICLE_TAIL})$`), "")))) return false;
  return sensitiveName(x) && (w.length === 1 || sensitiveName(w[1]));
}
function cellOk(c) {
  const x = cellText(c);
  if (x === "" || x === "-") return true;
  if (TABLE_MASK_RE.test(x) && x.replace(TABLE_MASK_RE, "").replace(/[\s"'`\\]/g, "") === "") return true;
  return assignOk(x);
}
// a rule line inside a table: markdown |---|:--:|, psql ----+----, mysql/AWS +----+----+, box drawing ┡━━╇━━┩; at least
// one junction or pipe, so a plain "-----" (a markdown rule or a YAML document marker) is not one
const RULE_CH = "-─━═=:", JOIN_CH = "|+│┃║┼╋╪╫╬┳┻╇╈┏┓┗┛┡┩┢┪└┘┌┐├┤┬┴╔╗╚╝╠╣╦╩┠┨╀╁╂┯┷┿┝┥┞┦┟┧";
const MD_SEP = new RegExp(`^[ \\t]*(?=[^\\r\\n]*[${RULE_CH}]{2})(?=[^\\r\\n]*[${JOIN_CH}])[${RULE_CH}${JOIN_CH} \\t]+\\r?$`);
const PIPES = "|│┃║";
// split a line into cells [start, end] (absolute offsets) at a delimiter; a markdown row drops the empty cells outside
// its outer pipes
function splitCells(t, ls, le, kind) {
  const line = t.slice(ls, le).replace(/\r$/, ""), cells = [];
  const re = kind === "md" ? /(?<!\\)[|│┃║]/g : kind === "tsv" ? /\t/g : kind === "csv" ? /,/g : kind === "ssv" ? /;/g : / {2,}|\t/g;
  let a = 0;
  for (const m of line.matchAll(re)) { cells.push([ls + a, ls + m.index]); a = m.index + m[0].length; }
  cells.push([ls + a, ls + line.length]);
  if (kind === "md") {
    if (cells.length && t.slice(cells[0][0], cells[0][1]).trim() === "") cells.shift();
    if (cells.length && t.slice(cells[cells.length - 1][0], cells[cells.length - 1][1]).trim() === "") cells.pop();
  }
  if (kind === "aligned" && cells.length && t.slice(cells[0][0], cells[0][1]).trim() === "") cells.shift();
  return cells;
}
function lineKind(line, inMd) {
  if (/^[ \t]*[|│┃║].*[|│┃║]/.test(line) || (inMd && /[|│┃║]/.test(line))) return "md";
  if (/\S\t|\t\S/.test(line)) return "tsv";
  const c = (line.match(/,/g) ?? []).length, s = (line.match(/;/g) ?? []).length;
  if (s > c) return "ssv";
  if (c) return "csv";
  if (/\S {2,}\S/.test(line)) return "aligned";
  return null;
}
// the cells of a block of rows (each row an array of [start, end]); header is rows[0] unless noHeader
function blockCells(t, rows, out, isKey = keyCell) { // isKey: keyLabel for line and HTML tables (headers as written)
  const hdr = rows[0], H = hdr.map((c, i) => (isKey(t.slice(c[0], c[1])) ? i : -1)).filter((i) => i >= 0);
  rows.forEach((row, r) => {
    const want = new Set();
    { const i = row.findIndex((c) => isKey(t.slice(c[0], c[1]))); if (i >= 0) row.forEach((c, j) => { if (j !== i) want.add(j); }); }
    if (r > 0 && H.length) { if (row.length === hdr.length) H.forEach((j) => want.add(j)); else for (let j = Math.min(...H); j < row.length; j++) want.add(j); }
    for (const j of want) { const [s, e] = row[j], c = t.slice(s, e); if (c.trim() !== "") out.push([s, e, cellOk(c)]); }
  });
}
const HTML_ROW = /<tr\b[^>]*>([\s\S]{0,4000}?)<\/tr>/gi, HTML_CELL = /<(td|th)\b[^>]*>([^<]*)<\/\1>/gi;
const HTML_DT = /<dt\b[^>]*>([^<]{0,200})<\/dt>\s*<dd\b[^>]*>([^<]*)<\/dd>/gi;
const XML_NAME = /<(name|key|Name|Key)>([^<]{0,200})<\/\1>/g, XML_VALUE = /<(value|Value)>([^<]*)<\/\1>/g;
const INNER_ARRAY = /\[([^\[\]{}]{0,4000})\]/g, FLAT_OBJECT = /\{([^{}\[\]]{0,4000})\}/g;
const ARRAY_GAP = /^[\s,\[\]]*(?:\\*["'][^"'\n]{0,40}\\*["'][ \t]*:[ \t]*)?[\s,\[\]]*$/;
function tableCells(t) { // [start, end, ok] of every cell tied to a secret-named key by position
  const out = [], lines = []; for (let i = 0; i <= t.length; ) { const e = lineEnd(t, i); lines.push([i, e]); i = e + 1; }
  // line tables: blocks of consecutive lines of one kind; a markdown block is the lines around a |---| row
  for (let i = 0; i < lines.length; ) {
    const [ls, le] = lines[i], line = t.slice(ls, le);
    const md = MD_SEP.test(lines[i + 1] ? t.slice(...lines[i + 1]) : "") || (i > 0 && MD_SEP.test(t.slice(...lines[i - 1]))) || MD_SEP.test(line);
    const kind = lineKind(line, md);
    if (!kind || MD_SEP.test(line)) { i++; continue; }
    const rows = []; let j = i; const inMd = kind === "md";
    for (; j < lines.length; j++) {
      const l = t.slice(...lines[j]);
      if (inMd && MD_SEP.test(l)) continue;
      if (lineKind(l, inMd) !== kind) break;
      rows.push(splitCells(t, lines[j][0], lines[j][1], kind));
    }
    if (rows.length) blockCells(t, rows, out, keyLabel);
    i = Math.max(j, i + 1);
  }
  // JSON/YAML flow arrays: innermost [...]; consecutive ones (only brackets, commas or one "key": between) are a block
  let block = [], prevEnd = -1;
  const flush = () => { if (block.length) blockCells(t, block, out); block = []; };
  for (const m of t.matchAll(INNER_ARRAY)) {
    if (/^REDACTED(?::[a-z_]+)?$/.test(m[1])) continue; // a mask, not an array
    const s = m.index + 1, e = s + m[1].length, row = []; let a = s;
    for (const c of m[1].matchAll(/,/g)) { row.push([a, s + c.index]); a = s + c.index + 1; }
    row.push([a, e]);
    if (prevEnd < 0 || !ARRAY_GAP.test(t.slice(prevEnd, m.index))) flush();
    block.push(row); prevEnd = m.index + m[0].length;
  }
  flush();
  // flat objects: a value that is a key cell makes every other value a cell
  for (const m of t.matchAll(FLAT_OBJECT)) {
    const s = m.index + 1, vals = []; let a = 0;
    const parts = []; for (const c of m[1].matchAll(/,/g)) { parts.push([a, c.index]); a = c.index + 1; } parts.push([a, m[1].length]);
    for (const [pa, pe] of parts) { const seg = m[1].slice(pa, pe), k = /^[^:=]*[:=]/.exec(seg); vals.push(k ? [s + pa + k[0].length, s + pe] : [s + pa, s + pe]); }
    const ki = vals.findIndex(([vs, ve]) => keyCell(t.slice(vs, ve)));
    if (ki < 0) continue;
    vals.forEach(([vs, ve], i) => { if (i !== ki && t.slice(vs, ve).trim() !== "") out.push([vs, ve, cellOk(t.slice(vs, ve))]); });
  }
  // HTML tables: each <tr> is a row of its <td>/<th> cells, consecutive rows (only tags or space between) a block; a
  // <dt>/<dd> pair is a row of two
  let hb = [], hEnd = -1;
  const hflush = () => { if (hb.length) blockCells(t, hb, out, keyLabel); hb = []; };
  for (const m of t.matchAll(HTML_ROW)) {
    const row = []; for (const c of m[1].matchAll(HTML_CELL)) { const s = m.index + m[0].indexOf(m[1]) + c.index + c[0].indexOf(">") + 1; row.push([s, s + c[2].length]); }
    if (hEnd < 0 || !/^(?:\s|<\/?(?:tbody|thead|tfoot)\b[^>]*>)*$/i.test(t.slice(hEnd, m.index))) hflush();
    if (row.length) hb.push(row); hEnd = m.index + m[0].length;
  }
  hflush();
  for (const m of t.matchAll(HTML_DT)) { const s1 = m.index + m[0].indexOf(">") + 1, d = m[0].lastIndexOf(m[2]); blockCells(t, [[[s1, s1 + m[1].length], [m.index + d, m.index + d + m[2].length]]], out, keyLabel); }
  // XML name/value elements (<name>DB_PASSWORD</name><value>…</value>): the text is cut at each name/key element; the
  // value elements in a secret name's segment and in the segment before it (a value written before its name) are cells
  const names = [...t.matchAll(XML_NAME)];
  if (names.length) {
    const cuts = names.map((m) => m.index), hot = new Set();
    names.forEach((m, k) => { if (sensitiveName(cellText(m[2]))) { hot.add(k); hot.add(k - 1); } });
    for (const v of t.matchAll(XML_VALUE)) {
      let k = -1; for (let i = 0; i < cuts.length && cuts[i] <= v.index; i++) k = i;
      if (!hot.has(k)) continue;
      const s = v.index + v[0].indexOf(">") + 1, e = s + v[2].length; out.push([s, e, cellOk(v[2])]);
    }
  }
  return out;
}
function maskTables(text, counts) {
  const spans = tableCells(text).filter((x) => !x[2]).map(([s, e]) => { // mask the cell's content, keep its padding
    const c = text.slice(s, e), a = c.length - c.trimStart().length, b = c.length - c.trimEnd().length; return [s + a, e - b]; }).sort((x, y) => x[0] - y[0]);
  let out = "", last = 0;
  for (const [s, e] of spans) { if (s < last) { last = Math.max(last, e); continue; } out += text.slice(last, s) + MASK; last = e; counts.secret = (counts.secret ?? 0) + 1; }
  return out + text.slice(last);
}
const tableResidual = (t) => tableCells(t).some((x) => !x[2]);
// text "key: value" with a punctuated key ("Password (prod): x", "**Password**: x", "비밀번호(운영): x", "token — prod: x",
// "- Password (prod): `x`", "password(prod)=x"): the key judged by labelForms, as a table header is; a plain key is
// left to the rules below. A key alone on its line ("Password (prod)", "Password:") makes the next line's single
// credential-shaped token its value. The masker and the residual check both use labelLineSpans.
// Linear per-line scans (no regex whose optional blanks and lazy key overlap: a 12 KB blank line must stay cheap).
const LINE_PREFIX = /^[ \t]*(?:[-*+•>][ \t]+|\d{1,3}[.)][ \t]+)?/, ALONE_PREFIX = /^[ \t]*(?:[-*+•>#][ \t]*|\d{1,3}[.)][ \t]+)?/;
const MASK_COLON = /\[REDACTED:([a-z_]+)\]/g, MASK_HELD = /\[REDACTED(?:\u241F[a-z_]+)?\]/g; // a kind-less "[REDACTED]" too
const punctKey = (k) => {
  // a plain or quoted key is the rules' business; one behind a mask ("[REDACTED] password: v") or in backticks
  // ("`password`: v", "`DB_PASSWORD` = v") is judged here, since no rule reads it
  const k0 = k.trim(), x0 = k0.replace(MASK_HELD, " ").trim(), x = x0.replace(/^(\\*["'`])(.*)\1$/, "$2");
  if (x0 !== k0) { const tail = k0.split(MASK_HELD).pop().trim(); return keyLabel(x) || tail !== "" && keyLabel(tail); } // "note [REDACTED] **Password**"
  if (/^\\*`/.test(x0) && x !== x0) return keyLabel(x);
  const u = /^[^(（\[]*[)）\]](.+)$/u.exec(x); // an aside closed from before an operator: "(role=admin) Password (prod)"
  return /[^\p{L}\p{N}_.\- \t]|\s-\s/u.test(x) && (keyLabel(x) || !!u && punctKey(u[1])); };
const isBlank = (c) => c === " " || c === "\t" || c === "\r";
function trimSpan(t, a, e) { while (a < e && isBlank(t[a])) a++; while (e > a && isBlank(t[e - 1])) e--; return [a, e]; }
function labelLineSpans(t0) { // [start, end] of every value to mask
  // scanned on a copy whose masks hold no ":" (same length, so offsets hold): a mask's own colon is no separator
  // ("| Password (prod) | [REDACTED:secret] |"), and a mask before the key hides nothing ("[REDACTED:x] Password (prod): v")
  const out = [], t = t0.replace(MASK_COLON, (_, k) => `[REDACTED\u241F${k}]`), lines = [];
  for (let i = 0; i <= t.length; ) { let e = t.indexOf("\n", i); if (e < 0) e = t.length; lines.push([i, e]); i = e + 1; }
  lines.forEach(([ls, le], n) => {
    // "key: value" / "key = value" (":=", "=>", "==" too): the key runs to the line's first ":" or "=", at most 120
    // the key is also the text after an earlier operator ("INFO: Password (prod): v", "env=prod Password (prod): v"),
    // judged for the line's first 4 operators
    let p = ls + LINE_PREFIX.exec(t.slice(ls, Math.min(le, ls + 200)))[0].length;
    for (let n = 0; n < 4 && p < le; n++) {
      let k = p; while (k < le && k - p <= LABEL_MAX && t[k] !== ":" && t[k] !== "=") k++;
      if (k >= le || k - p > LABEL_MAX) break;
      let q = k + (t.startsWith(":=", k) || t.startsWith("=>", k) ? 2 : 1); while (t[q] === "=" && q - k < 3) q++;
      const [va, ve] = trimSpan(t0, q, le), key = t.slice(p, k);
      if (va < ve && key.trim() !== "" && !cellOk(t0.slice(va, ve)) && punctKey(key)) { out.push([va, ve]); break; }
      p = q;
    }
    // a key alone on its line ("Password (prod)", "Password:") and one credential-shaped token on the next; neither
    // holds a cell delimiter (a CSV or table row is the table rules' business)
    const nx = lines[n + 1]; if (!nx) return;
    const a = ls + ALONE_PREFIX.exec(t.slice(ls, Math.min(le, ls + 200)))[0].length;
    let [ka, ke] = trimSpan(t, a, le); if (t[ke - 1] === ":") ke--;
    const key = t.slice(ka, ke), [va, ve] = trimSpan(t0, nx[0], nx[1]), v = t0.slice(va, ve);
    if (key.trim() === "" || ke - ka > LABEL_MAX || /[:=,;|\t]/.test(key) || v === "" || /[\s,;|]/.test(v)) return;
    if (!cellOk(v) && CRED_SHAPE.test(v) && keyLabel(key.replace(MASK_HELD, " ").trim())) out.push([va, ve]);
  });
  return out;
}
function maskLabelLines(text, counts) {
  const spans = labelLineSpans(text).sort((a, b) => b[0] - a[0]);
  let x = text, last = Infinity;
  for (const [a, e] of spans) { if (e > last) continue; x = x.slice(0, a) + MASK + x.slice(e); last = a; counts.secret = (counts.secret ?? 0) + 1; }
  return x;
}
const labelLineResidual = (t) => labelLineSpans(t).length > 0;
// the same rules on structured values: [container, key] of every primitive tied to a secret-named key by position
const prim = (y) => y === null || ["string", "number", "bigint", "boolean"].includes(typeof y);
const keyPrim = (y) => typeof y === "string" && keyLabel(y);
const primOk = (y) => y === null || typeof y === "boolean" || cellOk(String(y));
const rowOf = (a) => Array.isArray(a) && a.length > 0 && a.every(prim);
function colsFor(hdr, row) { // the columns of row under the header's key cells
  const H = hdr.map((c, i) => (keyPrim(c) ? i : -1)).filter((i) => i >= 0), want = [];
  if (!H.length) return want;
  if (row.length === hdr.length) return H;
  for (let j = Math.min(...H); j < row.length; j++) want.push(j);
  return want;
}
function structTargets(x) { // keys/indices of x (an array or object) whose primitive value must be a cellOk value
  const want = new Set();
  if (Array.isArray(x)) {
    if (rowOf(x)) { const i = x.findIndex(keyPrim); if (i >= 0) x.forEach((y, j) => { if (j !== i) want.add(j); }); }
    return want;
  }
  const vals = Object.entries(x).filter(([, y]) => prim(y)), ki = vals.findIndex(([, y]) => keyPrim(y));
  if (ki >= 0) vals.forEach(([k], i) => { if (i !== ki) want.add(k); });
  return want;
}
// one plan for a container, used by redactDeep and by the residual walk: own = keys of x whose primitive value must
// be cellOk; kids = key → { cols, hdrs } for children that are rows under a header (cols) or lists of rows under a
// sibling header property (hdrs: {headers:[…], rows:[[…]]}, {columns:[…], data:[[…]]})
function tablePlan(x, cols = null, hdrs = null) {
  const own = structTargets(x), kids = new Map();
  if (cols) for (const j of cols) own.add(j);
  const addCols = (k, set) => { const e = kids.get(k) ?? { cols: new Set(), hdrs: null }; for (const j of set) e.cols.add(j); kids.set(k, e); };
  if (Array.isArray(x)) {
    if (rowOf(x[0])) x.forEach((r, i) => { if (i > 0 && rowOf(r)) addCols(i, colsFor(x[0], r)); });
    if (hdrs) x.forEach((r, i) => { if (rowOf(r)) for (const h of hdrs) addCols(i, colsFor(h, r)); });
  } else {
    const hs = Object.values(x).filter((h) => rowOf(h) && h.some(keyPrim));
    if (hs.length) for (const [k, y] of Object.entries(x)) if (Array.isArray(y) && !rowOf(y)) kids.set(k, { cols: kids.get(k)?.cols ?? null, hdrs: hs });
  }
  return { own, kids };
}
// Coarse fail-closed rule for structured results whose header is not a sibling of the rows (node-pg {fields, rows},
// BigQuery schema.fields + rows[].f[].v, {meta:{columns}} + data, Databricks manifest + data_array, Sheets values with
// an empty first row, a cell wrapped in [] or {}): no parser per shape. A label is a string that reads as a key cell
// (keyPrim) in a column-name position (LABEL_KEY below). Its container is the nearest ancestor of the label (the label's own object or array first)
// whose subtree holds an array the label is not inside: the rows that a header elsewhere in that container
// describes. With no such ancestor it is the list element the label sits in (a self-describing row such as a k8s env
// entry {name, valueFrom:{…}}, or [{k, nested:{v}}]), and with no list on the path the rule's root (the tool result). Every primitive in a container must be a label, null, a boolean or a cellOk value.
// The masker and the residual check both call labelHot(), and masking only replaces primitives with MASK (no array
// or label is added or removed), so the check sees the containers the masker saw. Cost: over-masking (every field of
// a result that names a secret anywhere and lists rows elsewhere).
// a label is an array element (a column list, a row), the value of a name-like property ({name:"password"},
// {"k":"DB_PASSWORD"}, columnName, field_name), or any string property inside a list (a row's own nested field:
// Notion properties.Name.title[].plain_text, [{kind:"api_token", data:{v}}]); a top-level "token_type":"Bearer" is a
// value, not a label
const LABEL_WORD = /(?:^|[_\-.\s])(?:name|key|field|column|col|header|label|title|k)$/i, LABEL_CAMEL = /[a-z0-9](?:Name|Key|Field|Column|Header|Label|Title)$/;
const LABEL_KEY = { test: (k) => LABEL_WORD.test(k) || LABEL_CAMEL.test(k) };
// a label may be a short phrase whose last word is a key (Notion title "Prod DB password", "Database root password"):
// wider than a table key cell (two words), since a wrong label only over-masks
const labelBare = (y) => y.length <= 60 && KEY_CELL.test(y.trim())
  && y.trim().split(/\s+/).length <= 4 && keyCell(y.trim().split(/\s+/).pop());
// a punctuated label is judged by the same forms as a table header (labelForms)
const labelPrim = (y) => typeof y === "string" && y.length <= LABEL_MAX && labelForms(y).some((w) => keyCell(w) || labelBare(w));
function labelHot(v) { // the containers whose primitives must all be cellOk
  const hot = new Set(), arrays = new Map();
  const count = (x) => { if (!x || typeof x !== "object") return 0; let n = Array.isArray(x) && x.length ? 1 : 0; // [] holds no rows
    for (const y of Object.values(x)) n += count(y); arrays.set(x, n); return n; };
  count(v);
  const chain = [];
  const walk = (x) => {
    if (!x || typeof x !== "object") return;
    chain.push(x);
    const inList = chain.some(Array.isArray); // inside a row: Notion title[].plain_text, [{kind:"api_token", data:{…}}]
    for (const [k, y] of Object.entries(x)) {
      if (!(labelPrim(y) && (Array.isArray(x) || LABEL_KEY.test(k) || inList))) { walk(y); continue; }
      // the outermost ancestor with rows the label is not inside: an array inside the label's own descriptor
      // ({name:"password", policyTags:{names:[…]}}) must not stop the climb short of the real rows
      let inside = 0, c = null, row = null; // inside: arrays on the path from this ancestor down to the label
      for (let i = chain.length - 1; i >= 0; i--) {
        if (Array.isArray(chain[i])) { inside++; if (!row) row = chain[i + 1] ?? null; }
        if (arrays.get(chain[i]) > inside) c = chain[i];
      }
      hot.add(c ?? row ?? chain[0]);
    }
    chain.pop();
  };
  walk(v);
  return hot;
}
// in a hot container only a label under a name-like property stays ({name:"password"}); a key-like string in a list
// is masked like any other cell, since a column list and a row of values look the same (["user","password"] vs
// ["alice","hunter2_password"])
// a label is exempt only when it is a key and nothing else: each normalized piece a key or harmless
// ("Password (prod)", "{{password}}"; not "<secret> / password" or "<secret> (password)")
const labelWhole = (y) => { const f = labelForms(y).slice(1); return keyCell(y) || f.some(keyCell) && f.every((w) => keyCell(w) || cellOk(w)); };
const cellBad = (x, k, y) => prim(y) && !primOk(y) && !(!Array.isArray(x) && LABEL_KEY.test(k) && typeof y === "string" && labelWhole(y));
function maskLabeled(v, hit) {
  const hot = labelHot(v);
  if (!hot.size) return v;
  const go = (x, on) => {
    if (!x || typeof x !== "object") return x;
    const o = on || hot.has(x), kid = (k, y) => (cellBad(x, k, y) ? (o ? hit() : y) : go(y, o));
    return Array.isArray(x) ? x.map((y, i) => kid(i, y)) : Object.fromEntries(Object.entries(x).map(([k, y]) => [k, kid(k, y)]));
  };
  return go(v, false);
}
function labelResidual(v) {
  const hot = labelHot(v);
  let bad = false;
  const go = (x, on) => { if (bad || !x || typeof x !== "object") return; const o = on || hot.has(x);
    for (const [k, y] of Object.entries(x)) { if (cellBad(x, k, y)) { if (o) bad = true; } else go(y, o); } };
  if (hot.size) go(v, false);
  return bad;
}
// A string that is a JSON object or array (a tool result passed through as text, compact or indented) is masked as
// the structure it encodes, with its own root for the label rule, then re-serialized in its own indentation when
// anything changed; the text rules still run on the result. Nesting past JSON_DEPTH throws a RangeError with code
// INPUT_DEPTH (prepareReview reports "입력 과대", as for a structured result nested that deep), since the walks recurse.
// 61 = MAX_INPUT_DEPTH (64) less the reviewer-input wrapper (input → inputs → row): the same depth a tool result may
// have as a value.
export const JSON_DEPTH = 61;
function jsonOf(s) { // a JSON object or array, or undefined
  const t = s.trim();
  if (!/^[\[{]/.test(t) || !/[\]}]$/.test(t)) return undefined;
  let x; try { x = JSON.parse(t); } catch { return undefined; }
  if (!x || typeof x !== "object") return undefined;
  let max = 0; const stack = [[x, 1]];
  while (stack.length) { const [y, d] = stack.pop(); if (d > max) max = d; if (max > JSON_DEPTH) throw Object.assign(new RangeError("JSON string nested too deep"), { code: "INPUT_DEPTH" });
    for (const z of Object.values(y)) if (z && typeof z === "object") stack.push([z, d + 1]); }
  return x;
}
// JSON inside a longer text (a fenced block, NDJSON lines, a value mid-sentence, an indented reply, a truncated
// result): one scan for balanced {…}/[…] spans outside JSON strings. An opener counts only if what follows can start
// JSON ("[INFO]", "[docs](…)" cost nothing); a candidate that does not close or parse is retried one character later.
// No failure cap (a cap would silently stop the scan and let later JSON through): the budget is total characters
// scanned, JSON_WORK × the text length, and running out throws INPUT_DEPTH-coded (prepareReview: "입력 과대",
// nothing sent) instead of skipping the rest. All spans of one string are one group, masked and checked as one array
// whatever text separates them (NDJSON, "columns: […]\nrows: […]", timestamp prefixes, the inner arrays of a
// truncated result), so a header in one span makes the rows in another hot.
const JSON_WORK = 64;
const JSON_START = /^\s*(?:["{}\[\]\-0-9]|true\b|false\b|null\b)/;
// raw newlines inside JSON strings (invalid JSON, common in tool output) read as \n
function escapeNl(t) {
  let o = "", str = false;
  for (let k = 0; k < t.length; k++) { const c = t[k];
    if (str) { if (c === "\\") { o += c + (t[k + 1] ?? ""); k++; continue; } if (c === '"') str = false; else if (c === "\n") { o += "\\n"; continue; } else if (c === "\r") { o += "\\r"; continue; } }
    else if (c === '"') str = true;
    o += c; }
  return o;
}
const TRUNC_MARK = /^\s*(?:…|\.\.\.)?\s*\[?\(?truncated[^\n]*\s*$/i; // "…[truncated 4096 bytes]" after a cut value
const HAS_LABEL = new RegExp(String.raw`"((?:[^"\\\n]|\\.){1,${LABEL_MAX}})"`, "g"); // as long as labelPrim reads
const hasLabel = (t) => { for (const m of t.matchAll(HAS_LABEL)) { let y = m[1]; try { y = JSON.parse(`"${y}"`); } catch {} if (labelPrim(y)) return true; } return false; };
function jsonSpans(s, repair = true) {
  const spans = []; let work = 0, repaired = !repair; const budget = JSON_WORK * s.length + 4096;
  for (let i = 0; i < s.length; i++) {
    if (s[i] !== "{" && s[i] !== "[") continue;
    let n = i + 1; while (n < s.length && " \t\r\n".includes(s[n])) n++; // any indentation, CRLF included
    work += n - i;
    if (!JSON_START.test(s.slice(n, n + 6)) || (s[i] === "{" && !/^["}]/.test(s[n] ?? ""))) continue;
    // a newline inside a string does not end the scan (a multi-line value); nl is the first one, openNl the brackets open there
    let str = false, end = -1, k = i, nl = -1, openNl = null; const open = [];
    for (; k < s.length; k++) {
      const c = s[k];
      if (str) { if (c === "\\") k++; else if (c === '"') str = false; else if (c === "\n" && nl < 0) { nl = k; openNl = open.slice(); } continue; }
      if (c === '"') str = true; else if (c === "{" || c === "[") open.push(c); else if (c === "}" || c === "]") { open.pop(); if (!open.length) { end = k + 1; break; } }
    }
    work += k - i + 1;
    if (work > budget) throw Object.assign(new RangeError("JSON scan over budget"), { code: "INPUT_DEPTH" });
    let v, fixed = false;
    if (end > 0) v = jsonOf(s.slice(i, end)) ?? (nl >= 0 ? jsonOf(escapeNl(s.slice(i, end))) : undefined);
    else if (!repaired) { // open to the end of the text: a cut result (repaired once per string: the repair is linear)
      repaired = true;
      if (nl >= 0 && TRUNC_MARK.test(s.slice(nl))) { // a truncation marker after a value cut at the newline
        v = repairTail(s.slice(i, nl), true, openNl); if (v !== undefined) { spans.push([i, nl, v, true]); i = nl - 1; continue; }
      } else if (nl < 0 || hasLabel(s.slice(i))) v = repairTail(nl >= 0 ? escapeNl(s.slice(i)) : s.slice(i), str, open);
      if (v !== undefined) { end = s.length; fixed = true; }
      // unrepairable, or multi-line text naming a secret: masked from here to the end (first pass); the scan goes on
      // inside it, so the later passes and the residual check still see the inner spans
      else if (nl < 0 || hasLabel(s.slice(i))) spans.tail ??= i;
    }
    if (v === undefined) continue;
    spans.push([i, end, v, fixed]); i = end - 1;
  }
  return spans;
}
// a result cut off mid-value ({"columns":[…],"rows":[["alice","hunt): close the open string (after dropping an
// incomplete escape: \\, \\u00) and brackets, dropping a dangling comma or, inside an object, a partial key, and parse
// that. A repaired span is always rewritten from the parsed value, so text a repair discarded is never sent; a tail
// that no repair parses is masked whole, from its opener to the end of the original text
function repairTail(t, inStr, open) { // linear scans only (no $-anchored regex over a long tail); tried once per string
  const close = open.slice().reverse().map((c) => (c === "{" ? "}" : "]")).join(""), inObj = open[open.length - 1] === "{";
  const WS = " \t\r\n";
  const back = (x, e, set) => { while (e > 0 && set.includes(x[e - 1])) e--; return e; };
  const stripEsc = (x) => { let n = 0; while (n < x.length && x[x.length - 1 - n] === "\\") n++; if (n % 2) return x.slice(0, -1);
    const m = /\\u[0-9a-fA-F]{0,3}$/.exec(x.slice(-6)); return m ? x.slice(0, x.length - m[0].length) : x; };
  const bodies = inStr ? [t + '"', stripEsc(t) + '"'] : [t];
  const cands = function* (body) {
    yield body;
    const e = back(body, body.length, WS + ","); const trim = body.slice(0, e); yield trim; yield trim + ":null";
    // a cut literal or number (tru, fals, nul, 12., -): drop the partial token
    let k = e; while (k > 0 && /[A-Za-z0-9.+\-]/.test(body[k - 1])) k--;
    if (k < e) { const p = back(body, k, WS), c = body[p - 1]; if (c === ":" ) yield body.slice(0, p) + "null"; else if (c === "," || c === "[") yield body.slice(0, c === "," ? p - 1 : p); }
    // inside an object, a partial key: drop it (and the comma before it)
    if (inObj) { let q = back(body, back(body, e, ":"), WS);
      if (body[q - 1] === '"') { q--; while (q > 0 && !(body[q - 1] === '"' && body[q - 2] !== "\\")) q--; q--; const p = back(body, q, WS);
        if (body[p - 1] === ",") yield body.slice(0, p - 1); else if (body[p - 1] === "{") yield body.slice(0, p); } }
  };
  // a mask the text rules left bare where a JSON value was ("value":[REDACTED:secret]) is read as that string
  const quoted = (x) => x.replace(/(?<!["\w])\[REDACTED(?::[a-z_]+)?\](?!["\w])/g, '"$&"');
  for (const body of bodies) for (const x of cands(body)) { const v = jsonOf(x + close) ?? jsonOf(quoted(x) + close); if (v !== undefined) return v; }
  return undefined;
}
// repair: only on the original text (the first pass); masked text is broken by the text rules' own masks, and a
// "repair" there could drop text that the first pass already handled
function jsonRegions(s, repair = true) {
  const spans = jsonSpans(s, repair), out = [];
  if (spans.length) out.push({ spans: spans.map(([a, e]) => [a, e]), value: spans.length === 1 ? spans[0][2] : spans.map((x) => x[2]), fixed: spans.some((x) => x[3]) });
  if (spans.tail !== undefined) out.tail = spans.tail;
  return out;
}
const indentOfJson = (s) => { const m = /\n([ \t]+)["\[{\]}]/.exec(s); return m ? m[1] : /\n/.test(s) ? 0 : undefined; };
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
  if (xmlResidual(t) || pairResidual(t) || tableResidual(t) || labelLineResidual(t)) return true;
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
  let text = maskLabelLines(maskTables(maskPairs(maskBracketValues(maskBlockScalars(normalize(s), counts), counts), counts), counts), counts);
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
// roots: paths of the label rule's roots (default: the value itself); prepareReview passes each input row's result.
const at = (v, p) => p.reduce((x, k) => (x && typeof x === "object" ? x[k] : undefined), v);
export function redactDeep(v, roots = [[]]) {
  const counts = {};
  const hit = () => { counts.secret = (counts.secret ?? 0) + 1; return MASK; };
  const add = (c) => { for (const [k, n] of Object.entries(c)) counts[k] = (counts[k] ?? 0) + n; };
  const text = (x) => {
    x = normalize(x); // the text rules see the normalized text (full-width ｛［＂ are { [ "): so does this pass
    const regions = jsonRegions(x), edits = [], tail = regions.tail ?? x.length;
    if (regions.tail !== undefined) edits.push([regions.tail, x.length, hit()]);
    for (const g of regions) {
      const r = redactDeep(g.value); if (!r.total && !g.fixed) continue;
      add(r.counts); const vals = g.spans.length === 1 ? [r.value] : r.value;
      g.spans.forEach(([a, e], i) => { if (e <= tail) edits.push([a, e, JSON.stringify(vals[i], null, indentOfJson(x.slice(a, e)) || undefined)]); });
    }
    for (const [a, e, t] of edits.sort((p, q) => q[0] - p[0])) x = x.slice(0, a) + t + x.slice(e); // last first: offsets stay valid
    const r = redactText(x); add(r.counts); x = r.text;
    // the text rules can mask a name field inside JSON text ("Key":"Environment"); run the structural rules once more
    // on the result, so the pair safety net masks its value instead of the residual check blocking it
    const again = [], rg = jsonRegions(x, false); // no repair or tail masking: the text rules' own masks break JSON
    for (const g of rg) {
      const q = redactDeep(g.value); if (!q.total && !g.fixed) continue;
      add(q.counts); const vals = g.spans.length === 1 ? [q.value] : q.value;
      g.spans.forEach(([a, e], i) => again.push([a, e, JSON.stringify(vals[i], null, indentOfJson(x.slice(a, e)) || undefined)]));
    }
    for (const [a, e, t] of again.sort((p, q) => q[0] - p[0])) x = x.slice(0, a) + t + x.slice(e);
    return x;
  };
  const walk = (x, cols = null, hdrs = null) => {
    if (typeof x === "string") return text(x);
    if (!x || typeof x !== "object") return x;
    // a primitive tied to a secret-named key by position (a table row or column, a flat object naming a secret)
    const { own, kids } = tablePlan(x, cols, hdrs);
    const child = (k, y) => {
      if (own.has(k) && prim(y) && !primOk(y)) return hit();
      const kd = kids.get(k); return walk(y, kd?.cols ?? null, kd?.hdrs ?? null);
    };
    if (Array.isArray(x)) return x.map((y, i) => child(i, y));
    const pair = pairSecret(x), o = Object.fromEntries(Object.entries(x).map(([k, y]) => {
      // anything stored under a sensitive key name (string, number, array, object) is masked whole, and so is the value
      // of a name/value pair whose name is sensitive
      if ((SENSITIVE_KEY.test(k) || (pair && PAIR_VALUE.includes(k))) && !isEmpty(y)) return [k, hit()];
      return [k, child(k, y)];
    }));
    // safety net (fail closed): a name field that ended up masked ({key:{name:"DB_PASSWORD"}} masked whole under the
    // sensitive key name "key", or a name the text rules masked) may have named a secret, so its value fields go too
    if (pairMasked(o)) for (const k of PAIR_VALUE) if (k in o && !isEmpty(o[k]) && !wholeMask(o[k])) o[k] = hit();
    return o;
  };
  // the label rule first on the original (the walk can mask a header whole — {keys:[…]} is a sensitive key name — and
  // the rows would lose their label), then again on the masked value, which is what the residual check sees
  const mapAt = (x, p, f) => { if (!p.length) return f(x); if (!x || typeof x !== "object" || !(p[0] in x)) return x;
    const c = Array.isArray(x) ? x.slice() : { ...x }; c[p[0]] = mapAt(x[p[0]], p.slice(1), f); return c; };
  let pre = v; for (const p of roots) pre = mapAt(pre, p, (x) => maskLabeled(x, hit));
  let value = walk(pre);
  for (const p of roots) { // the label rule last, on the masked value: what the residual check will see
    if (!p.length) { value = maskLabeled(value, hit); continue; }
    const parent = at(value, p.slice(0, -1)), k = p[p.length - 1];
    if (parent && typeof parent === "object" && k in parent) parent[k] = maskLabeled(parent[k], hit);
  }
  return { value, counts, total: Object.values(counts).reduce((a, b) => a + b, 0) };
}
// Runs on every decoded string and object key (not on JSON.stringify output, whose escapes like \n shift word
// boundaries), plus any unmasked value under a sensitive key name.

export function residualSecrets(v, roots = [[]]) {
  const found = new Set();
  const test = (s0) => { const s = normalize(s0);
    for (const re of RESIDUAL) if (re.test(s)) found.add(String(re));
    if (keyResidual(s)) found.add("sensitive_key_value");
    for (const h of entropyHits(s)) found.add(h);
    // an unparsable tail is not flagged: the masker masks one in the original text (first pass), and in masked text
    // the text rules' own masks can leave quotes unbalanced
    const rg = jsonRegions(s0, false);
    for (const g of rg) for (const f of residualSecrets(g.value)) found.add("json:" + f); }; // a repaired span: checked as parsed
  const walk = (x, cols = null, hdrs = null) => {
    if (typeof x === "string") { test(x); return; }
    if (!x || typeof x !== "object") return;
    const { own, kids } = tablePlan(x, cols, hdrs);
    const child = (k, y) => {
      if (own.has(k) && prim(y) && !primOk(y)) found.add("sensitive_cell:" + k);
      const kd = kids.get(k); walk(y, kd?.cols ?? null, kd?.hdrs ?? null);
    };
    if (Array.isArray(x)) { x.forEach((y, i) => child(i, y)); return; }
    for (const [k, y] of Object.entries(x)) {
      test(k);
      if (SENSITIVE_KEY.test(k) && !isEmpty(y) && !wholeMask(y)) found.add("sensitive_key:" + k);
      if (PAIR_VALUE.includes(k) && (pairSecret(x) || pairMasked(x)) && !isEmpty(y) && !wholeMask(y)) found.add("sensitive_pair:" + k);
      child(k, y);
    }
  };
  walk(v);
  for (const p of roots) if (labelResidual(at(v, p))) found.add("sensitive_label:" + p.join("."));
  return [...found];
}
