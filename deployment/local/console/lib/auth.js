'use strict';
// ---------------------------------------------------------------------------
// Who is asking? The signed cookies, the context of a request, and which addresses may
// open the Console at all.
//
//   ctx = { user, role, jti, must }    must: 'password' | 'mfa' | null, what this person
//                                      has to do before anything else
// ---------------------------------------------------------------------------
const crypto = require('crypto');
const path = require('path');
const { getUser, roleValid } = require('./accounts');
const { clientIp, ipMatcher } = require('./client-address');
const { CONSOLE_SECRET, COOKIE_SECURE, SESSION_COOKIE, SESSION_TTL_MS, STORE } = require('./config');
const { b64url, b64urlDecode, parseCookies, safeEq } = require('./http');
const { readJson, writeJson } = require('./json-store');
const mfa = require('./mfa');
const sessions = require('./sessions');
const { getSettings } = require('./settings');

const hmac = (data) => b64url(crypto.createHmac('sha256', CONSOLE_SECRET).update(data).digest());

// Signed short texts for cookies. The purpose is part of what is signed, so one kind can
// never be used as another. purpose '' is the session cookie.
function seal(purpose, data, ttlMs) {
  const body = b64url(JSON.stringify({ ...data, exp: Date.now() + ttlMs }));
  return body + '.' + hmac(purpose ? purpose + '|' + body : body);
}
function unseal(purpose, token) {
  const [body, sig, more] = String(token || '').split('.');
  if (!body || !sig || more !== undefined || !safeEq(hmac(purpose ? purpose + '|' + body : body), sig)) return null;
  try { const o = JSON.parse(b64urlDecode(body).toString('utf8')); return o && o.exp > Date.now() ? o : null; } catch (_) { return null; }
}

// Secure: when COOKIE_SECURE is set, or a proxy in front says the visitor came over HTTPS.
// That header can only add the flag, so it needs no trust.
function cookieIsSecure(req) {
  return COOKIE_SECURE || String(req.headers['x-forwarded-proto'] || '').split(',')[0].trim().toLowerCase() === 'https';
}
function cookie(req, name, value, ttlMs, at = '/') {
  return name + '=' + value + '; HttpOnly; SameSite=Lax; Path=' + at + '; Max-Age=' + Math.floor(ttlMs / 1000) + (cookieIsSecure(req) ? '; Secure' : '');
}
function addCookies(res, ...list) { res.setHeader('Set-Cookie', [].concat(res.getHeader('Set-Cookie') || [], list)); }

function startSession(req, res, user, via) {
  const { jti } = sessions.create({ user, via, ip: clientIp(req), ua: req.headers['user-agent'] });
  addCookies(res, cookie(req, SESSION_COOKIE, seal('', { u: user, jti }, SESSION_TTL_MS), SESSION_TTL_MS));
  return jti;
}
// The session of a request, or null. The role always comes from the account, so a
// change counts from the next click.
function sessionCtx(req) {
  const c = unseal('', parseCookies(req)[SESSION_COOKIE]);
  if (!c || !c.jti) return null;
  const s = sessions.use(c.jti, { active: req.headers['x-aerish-poll'] !== '1' });
  if (!s || s.user !== c.u) return null;
  const u = getUser(s.user);
  if (!u || u.disabled) return null;
  // A second step whose secret got lost (an old restore did that) is set up again, not skipped.
  const lost = !!(u.mfa && u.mfa.enabled && !u.mfa.secret);
  const must = u.must_change ? 'password' : (lost || getSettings().require_mfa) && !mfa.isOn(u) ? 'mfa' : null;
  return { user: s.user, role: roleValid(u.role) ? u.role : 'viewer', jti: c.jti, must };
}
function endSession(req, res) {
  const c = unseal('', parseCookies(req)[SESSION_COOKIE]);
  addCookies(res, cookie(req, SESSION_COOKIE, '', 0));
  if (!c || !c.jti) return null;
  const user = sessions.owner(c.jti);
  sessions.end(c.jti);
  return user;
}

// ---- Addresses that may open the Console ------------------------------------
// console-access.json { ip_allowlist }, before the first save CONSOLE_IP_ALLOWLIST.
// Empty = every address.
const ACCESS_FILE = path.join(path.dirname(STORE), 'console-access.json');
let access = null;
function getAllowlist() {
  if (access) return access;
  const fromEnv = () => ({ ip_allowlist: String(process.env.CONSOLE_IP_ALLOWLIST || '').split(/[\s,]+/).filter(Boolean) });
  try { access = readJson(ACCESS_FILE, fromEnv, { check: (v) => !!v && Array.isArray(v.ip_allowlist) }).ip_allowlist; } catch (e) {
    // The list existed and is lost: only this server itself, until somebody repairs it.
    console.error('[aerish-console] ' + e.message + ' Until then the Console opens only from this server itself.');
    access = ['127.0.0.0/8', '::1'];
  }
  return access;
}
function saveAllowlist(list) {
  writeJson(ACCESS_FILE, { ip_allowlist: list, updated_at: new Date().toISOString() });
  access = list;
}
const addressAllowed = (req) => { const list = getAllowlist(); return !list.length || ipMatcher(list)(clientIp(req)); };

module.exports = { addCookies, addressAllowed, cookie, endSession, getAllowlist, hmac, saveAllowlist, seal, sessionCtx, startSession, unseal };
