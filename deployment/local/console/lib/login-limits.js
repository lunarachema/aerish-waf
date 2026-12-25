'use strict';
// ---------------------------------------------------------------------------
// Limits on guessing passwords and codes.
//
// An attempt is counted BEFORE the password is checked and taken back when it was
// right. A burst of parallel requests therefore never gets more guesses than one
// after the other.
//
// Three counters:
//   address   LOGIN_MAX_FAILS wrong attempts, then a pause of LOGIN_LOCKOUT_MINUTES that
//             doubles each time, up to four times as long. IPv6 counts per /64 network.
//   account   four times as many attempts from all addresses together, then a short pause
//             (1 minute, doubling, 15 at most). It slows down guessing from many
//             addresses; it is short because a stranger can cause it on purpose.
//   device    a browser that signed in to this account before carries a signed cookie and
//             is counted on its own. So nobody can lock the owner out from elsewhere,
//             also when all visitors share one address (SSH tunnel, VPN, office network).
//
// Unknown names are counted like known ones. State survives a restart.
// ---------------------------------------------------------------------------
const crypto = require('crypto');
const net = require('net');
const path = require('path');
const { LOGIN_FAIL_WINDOW_MS, LOGIN_LOCKOUT_MS, LOGIN_MAX_FAILS, STORE } = require('./config');
const { readJson, writeJson } = require('./json-store');

const MINUTE = 60 * 1000;
const DAY = 24 * 60 * MINUTE;
const MAX_ENTRIES = 10000;
const RULES = {
  address: { max: LOGIN_MAX_FAILS, first: LOGIN_LOCKOUT_MS, longest: 4 * LOGIN_LOCKOUT_MS },
  device: { max: LOGIN_MAX_FAILS, first: LOGIN_LOCKOUT_MS, longest: LOGIN_LOCKOUT_MS },
  account: { max: 4 * LOGIN_MAX_FAILS, first: Math.min(MINUTE, LOGIN_LOCKOUT_MS), longest: Math.min(15 * MINUTE, LOGIN_LOCKOUT_MS) },
};

// ---- State: key -> { who: [name of each open attempt], since, until, pauses, seen } -----
const FILE = path.join(path.dirname(STORE), 'login-limits.json');
let table = null;
let timer = null;
function load() {
  if (table) return table;
  table = new Map();
  let saved = {};
  try { saved = readJson(FILE, {}); } catch (e) { console.error('[aerish-console] ' + e.message); }
  for (const [k, e] of Object.entries(saved || {})) if (e && Array.isArray(e.who) && RULES[k.split(' ')[0]]) table.set(k, e);
  process.on('exit', flush);
  return table;
}
function flush() {
  if (timer === null) return;
  clearTimeout(timer); timer = null;
  try { writeJson(FILE, Object.fromEntries(table), { secret: true }); } catch (e) { console.warn('[aerish-console] sign-in limits not saved: ' + e.message); }
}
function saveSoon() { if (timer === null) { timer = setTimeout(flush, 500); timer.unref(); } }

function tidy() {
  const now = Date.now();
  for (const [k, e] of table) if (e.until < now && now - e.seen > DAY) table.delete(k);
  // Too many: forget the ones longest without an attempt, never one in a pause.
  if (table.size > MAX_ENTRIES) {
    const old = [...table].filter(([, e]) => e.until < now).sort((a, b) => a[1].seen - b[1].seen);
    for (const [k] of old.slice(0, table.size - MAX_ENTRIES + 500)) table.delete(k);
  }
}
function entry(key) {
  const now = Date.now();
  let e = load().get(key);
  if (!e) { if (table.size >= MAX_ENTRIES) tidy(); e = { who: [], since: now, until: 0, pauses: 0, seen: now }; table.set(key, e); }
  if (e.until <= now && now - e.seen > DAY) e.pauses = 0;
  if ((e.until && e.until <= now) || now - e.since > LOGIN_FAIL_WINDOW_MS) { if (e.until <= now) { e.who = []; e.since = now; e.until = 0; } }
  return e;
}

// ---- Keys -----------------------------------------------------------------------
function network(ip) {
  if (net.isIP(ip) !== 6) return ip;
  const [head, tail = ''] = ip.split('::');
  const left = head ? head.split(':') : []; const right = tail ? tail.split(':') : [];
  const all = ip.includes('::') ? [...left, ...Array(Math.max(0, 8 - left.length - right.length)).fill('0'), ...right] : left;
  return all.slice(0, 4).map((g) => parseInt(g, 16).toString(16)).join(':') + '::/64';
}
// Names are stored as a hash: people sometimes type their password into the name field.
const nameKey = (user) => crypto.createHash('sha256').update('aerish-login:' + String(user || '').normalize('NFKC').trim().toLowerCase()).digest('hex').slice(0, 24);
function keysFor({ ip, user, device }) {
  const who = nameKey(user);
  return device ? ['device ' + device + ' ' + who] : ['address ' + network(ip || 'unknown'), 'account ' + who];
}
const ruleOf = (key) => RULES[key.slice(0, key.indexOf(' '))];

// ---- Attempts -------------------------------------------------------------------
// who: { ip, user, device }. Returns { ok: false, wait (ms) } while a pause runs, else a
// counted attempt { ok: true }. Finish it with one of:
//   attempt.success()  everything was right: forget this person's wrong attempts
//   attempt.partial()  first step right, the code is still to come: only take this one back
//   attempt.failed()   returns the pause (ms) this failure started, or 0
function begin(who) {
  const keys = keysFor(who);
  const now = Date.now();
  const wait = Math.max(0, ...keys.map((k) => entry(k).until - now));
  if (wait > 0) return { ok: false, wait };
  const id = nameKey(who.user);
  for (const k of keys) {
    const e = entry(k); const rule = ruleOf(k);
    e.who.push(id); e.seen = now;
    if (e.who.length >= rule.max) { e.until = now + Math.min(rule.longest, rule.first * 2 ** Math.min(e.pauses, 10)); e.pauses += 1; }
  }
  saveSoon();
  // Was this the attempt that started the pause? Then taking it back ends the pause too.
  const undo = (e, k, keep) => {
    const full = e.who.length >= ruleOf(k).max;
    e.who = keep(e.who);
    if (full && e.who.length < ruleOf(k).max && e.until) { e.until = 0; e.pauses = Math.max(0, e.pauses - 1); }
  };
  const minusOne = (list) => { const i = list.indexOf(id); return i < 0 ? list : [...list.slice(0, i), ...list.slice(i + 1)]; };
  return {
    ok: true,
    success() { for (const k of keys) { const e = table.get(k); if (e) undo(e, k, (l) => l.filter((x) => x !== id)); } saveSoon(); },
    partial() { for (const k of keys) { const e = table.get(k); if (e) undo(e, k, minusOne); } saveSoon(); },
    failed() { for (const fn of listeners) { try { fn({ ip: who.ip, user: who.user }); } catch (_) { /* a listener must not stop the sign-in */ } } return Math.max(0, ...keys.map((k) => entry(k).until - Date.now())); },
  };
}

// An administrator lets somebody try again at once.
function unlock(user) {
  const who = nameKey(user); let n = 0;
  for (const [k, e] of load()) {
    if (k === 'account ' + who || (k.startsWith('device ') && k.endsWith(' ' + who))) { table.delete(k); n += 1; } else if (e.who.includes(who)) { e.who = e.who.filter((x) => x !== who); if (e.until && e.who.length < ruleOf(k).max) { e.until = 0; } n += 1; }
  }
  if (n) saveSoon();
  return n;
}
const accountWait = (user) => { const e = load().get('account ' + nameKey(user)); return e ? Math.max(0, e.until - Date.now()) : 0; };

// Called for every wrong password or code, for alerts: fn({ ip, user }).
const listeners = new Set();
function onFailedSignIn(fn) { listeners.add(fn); return () => listeners.delete(fn); }

module.exports = { accountWait, begin, flush, onFailedSignIn, unlock };
