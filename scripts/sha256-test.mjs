#!/usr/bin/env node
// cloud/src/sha256.ts (sync SHA-256 used inside transactionSync) must equal node:crypto on edge lengths and Unicode.
// Usage: node --experimental-strip-types scripts/sha256-test.mjs
import { createHash, randomBytes } from "node:crypto";
import { sha256Sync } from "../cloud/src/sha256.ts";
let pass = 0, fail = 0;
const ok = (name, cond) => { cond ? pass++ : fail++; if (!cond) console.log("FAIL ", name); };
const ref = (s) => createHash("sha256").update(s, "utf8").digest("hex");
for (const s of ["", "abc", "한글 ⚠️ \u200b", "😀".repeat(40)]) ok(JSON.stringify(s).slice(0, 20), sha256Sync(s) === ref(s));
for (const n of [55, 56, 63, 64, 65, 119, 120, 1000, 70000]) ok(`len ${n}`, sha256Sync("a".repeat(n)) === ref("a".repeat(n)));
for (let i = 0; i < 200; i++) { const s = randomBytes(i * 3).toString("latin1"); ok(`random ${i}`, sha256Sync(s) === ref(s)); }
ok("NIST abc vector", sha256Sync("abc") === "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
console.log(`# ${pass} passed, ${fail} failed`); process.exit(fail ? 1 : 0);
