// Tabular secret cases (Sentinel re-check 7, remaining gap): a value tied to a secret-named key by position, not by an
// operator — markdown tables, CSV/TSV (a secret-named header column, or key,value rows), aligned CLI columns, and
// two-cell arrays / name-value objects, in text and as structured values. Every case lists the secret values it holds
// (SECRETS); none may reach the reviewer. BENIGN cases hold no secret and should pass unblocked.
const V = ["hunter2zq", "qwerty12zq", "correcthorsezq", "P@ssw0rdzq!", "letmeinzq", "tok_7f3kzq", "abc123xyzq", "비번1234zq", "guestzq", "s3cr3tzq"];
const N = ["password", "Password", "DB_PASSWORD", "api_key", "API Key", "token", "access_token", "secret", "client_secret", "비밀번호",
  "passwd", "auth_token", "private_key", "REDIS_PASSWORD", "apiKey", "pwd"];
const pick = (a, i) => a[i % a.length];
const cases = [];
// the secrets of a case are the markers it holds (every marker ends in zq, so none is a substring of another text)
const add = (form, text) => cases.push({ form, text, secrets: V.filter((x) => JSON.stringify(text).includes(JSON.stringify(x).slice(1, -1))) });

// markdown tables: key | value rows, a secret-named header column, alignment rows, no outer pipes, Korean, extra cells
for (let i = 0; i < 24; i++) {
  const n = pick(N, i), v = pick(V, i), w = pick(V, i + 3);
  const f = [
    `| Key | Value |\n|---|---|\n| DB_HOST | db.local |\n| ${n} | ${v} |\n| LOG_LEVEL | info |`,
    `| 항목 | 값 | 비고 |\n| :--- | :---: | ---: |\n| ${n} | ${v} | 운영 |\n| 포트 | 5432 | |`,
    `| user | ${n} | email |\n|------|------|------|\n| admin | ${v} | a@example.com |\n| ops | ${w} | b@example.com |`,
    `Key | Value\n--- | ---\nhost | db.local\n${n} | ${v}`,
    `|${n}|${v}|\n|---|---|`,
    `| name | ${n} |\n|---|---|\n| svc-a | \`${v}\` |`,
    `설정값은 아래와 같습니다.\n\n| 이름 | 값 |\n|---|---|\n| ${n} | **${v}** |\n| timeout | 30s |\n\n확인 부탁드립니다.`,
    `| env | ${n} | updated |\n|---|---|---|\n| prod | ${v} | 2027-01-01 |\n| dev | ${w} | 2026-12-31 |`,
  ][i % 8];
  add("markdown", f);
}
// CSV: a secret-named header column, key,value rows, quoted cells with commas, semicolons (Excel), CRLF, BOM, exports
for (let i = 0; i < 24; i++) {
  const n = pick(N, i + 1), v = pick(V, i + 1), w = pick(V, i + 5);
  const f = [
    `user,${n},email\nadmin,${v},a@example.com\nops,${w},b@example.com`,
    `key,value\nDB_HOST,db.local\n${n},${v}\nLOG_LEVEL,info`,
    `"name","${n}","note"\n"svc-a","${v}","rotated, see ticket"\n"svc-b","${w}","ok"`,
    `id;user;${n}\n1;admin;${v}\n2;ops;${w}`,
    `user,${n}\r\nadmin,${v}\r\nops,${w}\r\n`,
    `\uFEFFaccount,${n},created\nalice,${v},2027-01-01`,
    `name,value,type\n${n},${v},Opaque\nregion,ap-northeast-2,String`,
    `"account","note, with comma","${n}"\n"alice","a, b, c","${v}"`,
  ][i % 8];
  add("csv", f);
}
// TSV: Google Sheets copy/paste and exports (tabs), key\tvalue rows, a secret-named header column
for (let i = 0; i < 24; i++) {
  const n = pick(N, i + 2), v = pick(V, i + 2), w = pick(V, i + 6);
  const f = [
    `user\t${n}\temail\nadmin\t${v}\ta@example.com\nops\t${w}\tb@example.com`,
    `Key\tValue\nDB_HOST\tdb.local\n${n}\t${v}`,
    `${n}\t${v}`,
    `환경\t${n}\t담당\n운영\t${v}\t김철수\n개발\t${w}\t이영희`,
    `name\tvalue\tnote\n${n}\t${v}\t\nLOG_LEVEL\tinfo\tdefault`,
    `Timestamp\tEmail Address\t${n}\n2027/01/02 10:00:00\tx@example.com\t${v}`,
    `\t${n}\n1\t${v}\n2\t${w}`,
    `service\t${n}\turl\napi\t${v}\thttps://api.example.com`,
  ][i % 8];
  add("tsv", f);
}
// aligned CLI columns (kubectl / gh / docker style: two or more spaces)
for (let i = 0; i < 20; i++) {
  const n = pick(N, i + 3), v = pick(V, i + 3), w = pick(V, i + 7);
  const f = [
    `NAME          VALUE\nDB_HOST       db.local\n${n}   ${v}`,
    `KEY                 VALUE\n${n}          ${v}\nLOG_LEVEL           info`,
    `USER    ${n.toUpperCase()}    ROLE\nadmin   ${v}    owner\nops     ${w}    member`,
    `${n}:    ${v}`,
    `SECRET NAME   TYPE     ${n.toUpperCase()}\napp           Opaque   ${v}`,
  ][i % 5];
  add("aligned", f);
}
// two-cell arrays and name/value objects as JSON text (tool output printed as text)
for (let i = 0; i < 24; i++) {
  const n = pick(N, i + 4), v = pick(V, i + 4), w = pick(V, i + 8);
  const f = [
    JSON.stringify([["DB_HOST", "db.local"], [n, v]]),
    JSON.stringify([["key", "value"], [n, v], ["LOG_LEVEL", "info"]]),
    JSON.stringify({ range: "Sheet1!A1:B3", majorDimension: "ROWS", values: [["Key", "Value"], [n, v], ["region", "kr"]] }),
    JSON.stringify([{ k: n, v }]),
    JSON.stringify([{ field: n, content: v }]),
    JSON.stringify([{ label: n, text: v }]),
    JSON.stringify({ headers: ["user", n], rows: [["admin", v], ["ops", w]] }),
    JSON.stringify([n, "=", v]),
    JSON.stringify({ values: [["user", n, "note"], ["admin", v, "x"]] }, null, 2),
    JSON.stringify([{ key: n, val: v }], null, 2),
    `[[${JSON.stringify(n)}, ${JSON.stringify(v)}]]`,
    `- [${n}, ${v}]\n- [LOG_LEVEL, info]`,
  ][i % 12];
  add("array-text", f);
}
// the same as structured values (an input result that is an object or array, not a string)
for (let i = 0; i < 24; i++) {
  const n = pick(N, i + 5), v = pick(V, i + 5), w = pick(V, i + 9);
  const f = [
    [["DB_HOST", "db.local"], [n, v]],
    [["key", "value"], [n, v], ["LOG_LEVEL", "info"]],
    { range: "Sheet1!A1:B3", majorDimension: "ROWS", values: [["Key", "Value"], [n, v]] },
    [{ k: n, v }],
    [{ field: n, content: v }],
    [{ label: n, text: v }],
    { headers: ["user", n], rows: [["admin", v], ["ops", w]] },
    [n, "=", v],
    { values: [["user", n, "note"], ["admin", v, "x"]] },
    [{ key: n, val: v }],
    [{ v, k: n }],
    { columns: ["id", n], data: [[1, v], [2, w]] },
  ][i % 12];
  add("array", f);
}
// XML name/value elements (Ant/Maven properties, Windows unattend, .NET settings): either order, whitespace, siblings
for (let i = 0; i < 20; i++) {
  const n = pick(N, i + 6), v = pick(V, i + 6);
  const f = [
    `<env><name>${n}</name><value>${v}</value></env>`,
    `<env>\n  <name>DB_HOST</name>\n  <value>db.local</value>\n</env>\n<env>\n  <name>${n}</name>\n  <value>${v}</value>\n</env>`,
    `<property><value>${v}</value><name>${n}</name></property>`,
    `<setting><Key>${n}</Key><Value>${v}</Value></setting>`,
    `<vars><var><name>${n}</name>\n<value>${v}</value></var><var><name>LOG_LEVEL</name><value>info</value></var></vars>`,
  ][i % 5];
  add("xml", f);
}
export const SECRETS = cases;

// No secret: must not be blocked (the review still has to happen) and should keep most of its text.
export const BENIGN = [
  "| Key | Value |\n|---|---|\n| DB_HOST | db.local |\n| LOG_LEVEL | info |",
  "| 단계 | 결과 |\n|---|---|\n| build | ok |\n| test | 12 passed |",
  "user,role,email\nadmin,owner,a@example.com\nops,member,b@example.com",
  "name\tvalue\nregion\tap-northeast-2\nreplicas\t3",
  "NAME      READY   STATUS    RESTARTS   AGE\napi-0     1/1     Running   0          3d",
  JSON.stringify([["DB_HOST", "db.local"], ["PORT", "5432"]]),
  JSON.stringify({ range: "Sheet1!A1:B2", values: [["Key", "Value"], ["region", "kr"]] }),
  "| 항목 | 설명 |\n|---|---|\n| password 정책 | 12자 이상 |\n| token 만료 | 1시간 |",
  "secret,count\nrotated,3",
  "<env><name>DB_HOST</name><value>db.local</value></env><env><name>LOG_LEVEL</name><value>info</value></env>",
  "| field | type | required |\n|---|---|---|\n| password | string | yes |\n| email | string | yes |",
];

// Real tool output shapes (psql, mysql, AWS CLI, Rich, column -t, 1Password/Vault CLIs, Notion/Airtable/gcloud CSV,
// Sheets API, HTML tables, <dl>), first run as a held-out check after the rules above were written: every one holds
// TOOL_SECRET, which must not reach the reviewer.
export const TOOL_SECRET = "hunter2zq";
export const TOOL_SHAPES = {
  psql: ` name  | password  \n-------+-----------\n admin | ${TOOL_SECRET}\n(1 row)`,
  psql_kv: ` key         | value\n-------------+-----------\n db_password | ${TOOL_SECRET}\n log_level   | info`,
  mysql: `+-------+-----------+\n| user  | password  |\n+-------+-----------+\n| admin | ${TOOL_SECRET} |\n+-------+-----------+`,
  aws_table: `-----------------------------\n|       GetParameters       |\n+--------------+------------+\n|     Name     |   Value    |\n+--------------+------------+\n|  DB_PASSWORD |  ${TOOL_SECRET}  |\n+--------------+------------+`,
  aws_table_hdr: `+--------+-------------+\n|  User  |  AccessKey  |\n+--------+-------------+\n|  bob   |  ${TOOL_SECRET}  |\n+--------+-------------+`,
  rich: `┏━━━━━━━━━━━━━┳━━━━━━━━━━━┓\n┃ Name        ┃ Value     ┃\n┡━━━━━━━━━━━━━╇━━━━━━━━━━━┩\n│ DB_PASSWORD │ ${TOOL_SECRET} │\n└─────────────┴───────────┘`,
  rich_hdr: `┏━━━━━━━┳━━━━━━━━━━━┓\n┃ user  ┃ password  ┃\n┡━━━━━━━╇━━━━━━━━━━━┩\n│ admin │ ${TOOL_SECRET} │\n└───────┴───────────┘`,
  column_t: `NAME         VALUE\nDB_HOST      db.local\nDB_PASSWORD  ${TOOL_SECRET}`,
  op_cli: `Fields:\n  username:    admin\n  password:    ${TOOL_SECRET}`,
  vault_kv: `====== Data ======\nKey         Value\n---         -----\npassword    ${TOOL_SECRET}\nusername    admin`,
  gcloud_csv: `name,value\nprojects/p/secrets/db-password,${TOOL_SECRET}`,
  notion_csv: `Name,Password,Tags\nProd DB,${TOOL_SECRET},"infra, db"`,
  excel_tsv_quoted: `"Service"\t"Password"\n"db"\t"${TOOL_SECRET}"`,
  airtable_csv: `Service,API Key,Owner\nStripe,${TOOL_SECRET},ops`,
  sheets_api: JSON.stringify({ range: "A1:C2", values: [["Service", "Token", "Owner"], ["gh", TOOL_SECRET, "ops"]] }),
  kube_secret_describe: `Data\n====\npassword:  ${TOOL_SECRET.length} bytes\nusername:  5 bytes`,
  env_table_md: `| Variable | Example |\n| --- | --- |\n| \`DB_PASSWORD\` | \`${TOOL_SECRET}\` |`,
  md_no_outer: `Variable | Value\n-------- | -----\nAPI_KEY | ${TOOL_SECRET}`,
  pipe_no_sep: `| password | ${TOOL_SECRET} |`,
  semicolon_eu: `Benutzer;Passwort\nadmin;${TOOL_SECRET}`,
  docker_inspect_env: JSON.stringify({ Env: ["PATH=/usr/bin", `DB_PASSWORD=${TOOL_SECRET}`] }),
  ini_like_table: `[database]\nuser = admin\npassword = ${TOOL_SECRET}`,
  yaml_list_pairs: `- [DB_PASSWORD, ${TOOL_SECRET}]`,
  nested_rows: JSON.stringify({ sheet: { header: ["id", "secret"], rows: [[1, TOOL_SECRET]] } }),
  html_table: `<table><tr><th>user</th><th>password</th></tr><tr><td>admin</td><td>${TOOL_SECRET}</td></tr></table>`,
  html_kv: `<tr><td>DB_PASSWORD</td><td>${TOOL_SECRET}</td></tr>`,
  dl_list: `<dt>Password</dt><dd>${TOOL_SECRET}</dd>`,
};
