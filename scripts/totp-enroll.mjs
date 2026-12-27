#!/usr/bin/env node
// Enroll an authenticator app (Authy / Google Authenticator / 1Password ...) for dashboard login.
// - Generates a 160-bit base32 TOTP secret once and stores it in ~/.agentd/credentials.json (0600).
// - Writes cloud/.dev.vars entry and a QR PNG (~/.agentd/totp-qr.png, 0600). Never prints the secret.
// - Push to Cloudflare separately:  jq -r .totp_secret ~/.agentd/credentials.json | npx wrangler secret put TOTP_SECRET
// Usage: node scripts/totp-enroll.mjs [--qrcode-module /abs/path/to/node_modules/qrcode] [--rotate]
import { readFileSync, writeFileSync, chmodSync, appendFileSync, existsSync } from "node:fs";
import { homedir } from "node:os";
import { randomBytes } from "node:crypto";
import { createRequire } from "node:module";

const home = process.env.AGENTD_HOME || `${homedir()}/.agentd`;
const credPath = `${home}/credentials.json`;
const C = JSON.parse(readFileSync(credPath, "utf8"));
const rotate = process.argv.includes("--rotate");
const A = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
if (!C.totp_secret || rotate) {
  const b = randomBytes(20); let bits = 0, v = 0, out = "";
  for (const x of b) { v = (v << 8) | x; bits += 8; while (bits >= 5) { out += A[(v >>> (bits - 5)) & 31]; bits -= 5; } }
  if (bits) out += A[(v << (5 - bits)) & 31];
  C.totp_secret = out;
  writeFileSync(credPath, JSON.stringify(C, null, 2), { mode: 0o600 });
  chmodSync(credPath, 0o600);
  console.log(rotate ? "TOTP secret rotated (old authenticator entry is now invalid)." : "TOTP secret created.");
} else console.log("TOTP secret exists (use --rotate to replace).");

const dev = new URL("../cloud/.dev.vars", import.meta.url).pathname;
const devTxt = existsSync(dev) ? readFileSync(dev, "utf8") : "";
writeFileSync(dev, devTxt.replace(/^TOTP_SECRET=.*\n?/m, "") + `TOTP_SECRET=${C.totp_secret}\n`, { mode: 0o600 });

const uri = `otpauth://totp/AgentControlPlane:owner?secret=${C.totp_secret}&issuer=AgentControlPlane&algorithm=SHA1&digits=6&period=30`;
const i = process.argv.indexOf("--qrcode-module");
const req = createRequire(import.meta.url);
let QR; try { QR = req(i > 0 ? process.argv[i + 1] : "qrcode"); } catch { console.log("qrcode module not found; pass --qrcode-module. Secret not printed."); process.exit(0); }
const png = `${home}/totp-qr.png`;
await QR.toFile(png, uri, { width: 480, margin: 2 });
chmodSync(png, 0o600);
console.log(`QR written: ${png} (0600). Scan it, then delete it: rm ${png}`);
