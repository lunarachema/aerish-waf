'use strict';
// ---------------------------------------------------------------------------
// Second sign-in step: time-based codes (RFC 6238, six digits, 30 seconds) and
// single-use recovery codes. Pure functions on the `mfa` part of an account record:
//   { enabled, secret, enabled_at, last_step, recovery_codes: [{ hash, used, used_at }] }
// ---------------------------------------------------------------------------
const crypto = require('crypto');
const { safeEq } = require('./http');
const { randomCode } = require('./passwords');

const STEP_SECONDS = 30;
const RECOVERY_CODES = 10;
const PENDING_MS = 15 * 60 * 1000; // a secret that was shown but not confirmed

// RFC 4648 base32 without padding, the form authenticator apps expect.
const B32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
function base32Encode(buf) {
  let bits = 0; let value = 0; let out = '';
  for (const byte of buf) {
    value = ((value << 8) | byte) & 0xffff; bits += 8;
    while (bits >= 5) { out += B32[(value >>> (bits - 5)) & 31]; bits -= 5; }
  }
  return bits > 0 ? out + B32[(value << (5 - bits)) & 31] : out;
}
function base32Decode(text) {
  let bits = 0; let value = 0; const out = [];
  for (const ch of String(text).toUpperCase().replace(/[^A-Z2-7]/g, '')) {
    value = ((value << 5) | B32.indexOf(ch)) & 0xffff; bits += 5;
    if (bits >= 8) { out.push((value >>> (bits - 8)) & 0xff); bits -= 8; }
  }
  return Buffer.from(out);
}

function codeAt(secret, step) {
  const counter = Buffer.alloc(8);
  counter.writeBigUInt64BE(BigInt(step));
  const h = crypto.createHmac('sha1', base32Decode(secret)).update(counter).digest();
  const at = h[h.length - 1] & 0x0f;
  return String((h.readUInt32BE(at) & 0x7fffffff) % 1000000).padStart(6, '0');
}
const currentStep = () => Math.floor(Date.now() / 1000 / STEP_SECONDS);
// The step a code belongs to (one step early or late is accepted), or 0.
function stepOf(secret, code) {
  const c = String(code || '').replace(/[\s-]/g, '');
  if (!/^\d{6}$/.test(c) || !secret) return 0;
  let hit = 0;
  for (let s = currentStep() - 1; s <= currentStep() + 1; s += 1) if (safeEq(c, codeAt(secret, s))) hit = s;
  return hit;
}

const isOn = (user) => !!(user && user.mfa && user.mfa.enabled && user.mfa.secret);
const newSecret = () => base32Encode(crypto.randomBytes(20));
function otpauthUri(secret, username) {
  const issuer = 'Aerish WAF';
  return 'otpauth://totp/' + encodeURIComponent(issuer + ':' + username) + '?secret=' + secret + '&issuer=' + encodeURIComponent(issuer) + '&algorithm=SHA1&digits=6&period=' + STEP_SECONDS;
}

const cleanCode = (v) => String(v || '').toLowerCase().replace(/[^a-z0-9]/g, '');
const hashCode = (v) => crypto.createHash('sha256').update('aerish-rc:' + cleanCode(v)).digest('hex');
function newRecoveryCodes(mfa) {
  const codes = Array.from({ length: RECOVERY_CODES }, () => randomCode(2, 5));
  mfa.recovery_codes = codes.map((c) => ({ hash: hashCode(c), used: false }));
  return codes;
}
const recoveryLeft = (user) => ((user && user.mfa && user.mfa.recovery_codes) || []).filter((r) => r && !r.used).length;

// Start enrolment: the secret waits until a first code proves the app has it.
function begin(user) {
  user.pending_secret = newSecret(); user.pending_at = Date.now();
  return user.pending_secret;
}
const pending = (user) => (user && user.pending_secret && Date.now() - (user.pending_at || 0) < PENDING_MS ? user.pending_secret : '');
// Returns the recovery codes, or null when the code does not fit.
function confirm(user, code) {
  const secret = pending(user);
  const step = stepOf(secret, code);
  if (!step) return null;
  user.mfa = { enabled: true, secret, enabled_at: new Date().toISOString(), last_step: step };
  delete user.pending_secret; delete user.pending_at;
  return newRecoveryCodes(user.mfa);
}
function turnOff(user) {
  user.mfa = { enabled: false, secret: null };
  delete user.pending_secret; delete user.pending_at;
}

// Check a code and use it up. Must run on the record that is saved right after.
// Returns { ok, method: 'totp'|'recovery', reason: 'wrong'|'used' }.
const spent = new Map(); // secret -> step, for when the account cannot be saved
function useCode(user, code) {
  if (!isOn(user)) return { ok: false, reason: 'wrong' };
  const step = stepOf(user.mfa.secret, code);
  if (step) {
    // A code seen over the shoulder or in transit must not work a second time.
    if (step <= Math.max(user.mfa.last_step || 0, spent.get(user.mfa.secret) || 0)) return { ok: false, reason: 'used' };
    user.mfa.last_step = step; spent.set(user.mfa.secret, step);
    return { ok: true, method: 'totp' };
  }
  if (cleanCode(code).length !== 10) return { ok: false, reason: 'wrong' };
  const hash = hashCode(code);
  const hit = (user.mfa.recovery_codes || []).find((r) => r && safeEq(String(r.hash), hash));
  if (!hit) return { ok: false, reason: 'wrong' };
  if (hit.used) return { ok: false, reason: 'used' };
  hit.used = true; hit.used_at = new Date().toISOString();
  return { ok: true, method: 'recovery' };
}

module.exports = { STEP_SECONDS, begin, codeAt, confirm, isOn, newRecoveryCodes, otpauthUri, pending, recoveryLeft, turnOff, useCode };
