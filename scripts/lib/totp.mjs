// TOTP helpers shared by the test scripts (RFC 6238: SHA-1, 6 digits, 30 s step).
import { createHmac } from "node:crypto";

const b32 = (s) => { const A = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"; let bits = 0, v = 0; const o = [];
  for (const c of s.replace(/=+$/, "").toUpperCase()) { v = (v << 5) | A.indexOf(c); bits += 5; if (bits >= 8) { o.push((v >>> (bits - 8)) & 255); bits -= 8; } }
  return Buffer.from(o); };

export const totp = (secret, step) => { const m = Buffer.alloc(8); m.writeUInt32BE(Math.floor(step / 2 ** 32), 0); m.writeUInt32BE(step >>> 0, 4);
  const h = createHmac("sha1", b32(secret)).update(m).digest(); const o = h[19] & 15;
  return String((h.readUInt32BE(o) & 0x7fffffff) % 1e6).padStart(6, "0"); };

// The server accepts each step once (login, OAuth consent and step-up share it), so a code
// for the current step may already be spent by an earlier run. Wait for the next step
// boundary (+300 ms margin) and use that step: nobody can have used it yet.
export const freshCode = async (secret) => {
  await new Promise((r) => setTimeout(r, 30000 - (Date.now() % 30000) + 300));
  return totp(secret, Math.floor(Date.now() / 30000)); };
