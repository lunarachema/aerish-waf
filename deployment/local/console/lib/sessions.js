'use strict';
// ---------------------------------------------------------------------------
// Signed-in sessions (sessions.json). The cookie only names a session; whether it is
// still good is decided here. A session that is not in this list does not exist, so
// signing out, a new password or a removed account ends it at once, everywhere.
//
//   { "<jti>": { user, via, ip, ua, created_at, last_seen_at, expires_at } }
//
// Ends: at expires_at whatever happens, or after settings.session.idle_minutes without a
// request by the person. Requests a page makes by itself (X-Aerish-Poll: 1) do not count.
// ---------------------------------------------------------------------------
const crypto = require('crypto');
const path = require('path');
const { SESSION_TTL_MS, STORE } = require('./config');
const { readJson, writeJson } = require('./json-store');
const { getSettings } = require('./settings');

const FILE = path.join(path.dirname(STORE), 'sessions.json');
const PER_USER = 20;
const iso = (t) => new Date(t).toISOString();
let table = null;
let timer = null;

function load() {
  if (table) return table;
  table = new Map();
  let saved = {};
  // Damaged: everybody signs in again. That is safer than guessing.
  try { saved = readJson(FILE, {}); } catch (e) { console.error('[aerish-console] ' + e.message + ' Everybody has to sign in again.'); }
  for (const [jti, s] of Object.entries(saved || {})) if (s && s.user && !s.revoked) table.set(jti, s);
  process.on('exit', () => { if (timer) save(); });
  return table;
}
// Throws when the disk is full: a session that cannot be removed must not look removed.
function save() {
  clearTimeout(timer); timer = null;
  writeJson(FILE, Object.fromEntries(load()), { secret: true });
}
function saveLater() {
  if (timer) return;
  timer = setTimeout(() => { try { save(); } catch (e) { console.warn('[aerish-console] sessions not saved: ' + e.message); } }, 30000);
  timer.unref();
}

function alive(s) {
  const now = Date.now();
  const idle = getSettings().session.idle_minutes * 60 * 1000;
  return now < Date.parse(s.expires_at) && now - (Date.parse(s.last_seen_at) || 0) < idle;
}
function prune() { let n = 0; for (const [jti, s] of load()) if (!alive(s)) { table.delete(jti); n += 1; } return n; }

function create({ user, via, ip, ua }) {
  prune();
  const mine = [...load()].filter(([, s]) => s.user === user).sort((a, b) => a[1].last_seen_at.localeCompare(b[1].last_seen_at));
  for (const [jti] of mine.slice(0, Math.max(0, mine.length - PER_USER + 1))) table.delete(jti);
  const now = Date.now(); const jti = crypto.randomUUID();
  table.set(jti, { user, via, ip, ua: String(ua || '').slice(0, 300), created_at: iso(now), last_seen_at: iso(now), expires_at: iso(now + SESSION_TTL_MS) });
  // One that cannot be stored ends with the next restart. Without it nobody could sign in and
  // see that the disk is full.
  try { save(); } catch (e) { console.error('[aerish-console] The new session is only in memory: ' + e.message); saveLater(); }
  return { jti, expires: now + SESSION_TTL_MS };
}
// The session, or null when it has ended. active: the person did something.
function use(jti, { active }) {
  const s = load().get(jti);
  if (!s) return null;
  if (!alive(s)) { table.delete(jti); saveLater(); return null; }
  if (active) { s.last_seen_at = iso(Date.now()); saveLater(); }
  return s;
}
function end(jti) {
  if (!load().delete(jti)) return false;
  save();
  return true;
}
// Every session of one person, except one when given. Returns how many ended.
function endAll(user, except) {
  let n = 0;
  for (const [jti, s] of load()) if (s.user === user && jti !== except) { table.delete(jti); n += 1; }
  if (n) save();
  return n;
}

// "Chrome on Windows": enough to recognise a device in a list.
function device(ua) {
  const s = String(ua || '');
  const pick = (list) => (list.find(([re]) => re.test(s)) || [])[1];
  const browser = pick([[/Edg\//, 'Edge'], [/OPR\//, 'Opera'], [/Firefox\//, 'Firefox'], [/Chrome\//, 'Chrome'], [/Safari\//, 'Safari'], [/^curl/i, 'curl']]);
  const system = pick([[/Android/, 'Android'], [/iPhone|iPad/, 'iOS'], [/Windows/, 'Windows'], [/Mac OS X/, 'macOS'], [/Linux/, 'Linux']]);
  return [browser, system].filter(Boolean).join(', ') || null;
}
function list(user) {
  if (prune()) saveLater();
  return [...load()].filter(([, s]) => !user || s.user === user)
    .map(([jti, s]) => ({ jti, user: s.user, via: s.via || null, ip: s.ip || null, device: device(s.ua), ua: s.ua || null, created_at: s.created_at, last_seen_at: s.last_seen_at, expires_at: s.expires_at }))
    .sort((a, b) => b.last_seen_at.localeCompare(a.last_seen_at));
}
const owner = (jti) => { const s = load().get(jti); return s ? s.user : null; };

module.exports = { create, end, endAll, list, owner, use };
