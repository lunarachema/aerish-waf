'use strict';
// ---------------------------------------------------------------------------
// API tokens for scripts (api-tokens.json): "Authorization: Bearer aer_<id>_<secret>".
// Only a hash is stored, so the token can be shown once and never again. A token has a
// role like a person, but no account: it cannot sign in, approve or change MFA.
// ---------------------------------------------------------------------------
const crypto = require('crypto');
const path = require('path');
const { ROLES } = require('./accounts');
const { STORE } = require('./config');
const { fail } = require('./fail');
const { safeEq } = require('./http');
const { jsonStore } = require('./json-store');

const DAY = 24 * 60 * 60 * 1000;
const number = (v, fallback) => { const n = parseInt(v, 10); return Number.isInteger(n) && n > 0 ? n : fallback; };
const MAX_DAYS = number(process.env.API_TOKEN_MAX_TTL_DAYS, 3650);
const DEFAULT_DAYS = Math.min(MAX_DAYS, number(process.env.API_TOKEN_TTL_DAYS, 90));
const store = jsonStore(path.join(path.dirname(STORE), 'api-tokens.json'), {}, { secret: true, check: (v) => !!v && typeof v === 'object' && !Array.isArray(v) });
const hash = (s) => crypto.createHash('sha256').update(s).digest('hex');
const expired = (t) => !!t.expires_at && Date.now() > Date.parse(t.expires_at);
const publicToken = (t) => ({ id: t.id, name: t.name, role: t.role, created_at: t.created_at, created_by: t.created_by || null, expires_at: t.expires_at, last_used_at: t.last_used_at, expired: expired(t) });

// ttl_days 0 = never expires. The answer is the only place where the token itself appears.
// person: who is behind `by`, when that is a token itself.
async function createToken({ name, role, ttl_days: days = DEFAULT_DAYS }, by, person = by) {
  const label = String(name || '').trim();
  if (!label || label.length > 80 || /[\u0000-\u001f\u007f]/.test(label)) throw fail(400, 'Give the token a name of at most 80 characters, for example "Monitoring".', null, { field: 'name' });
  if (!ROLES.includes(role)) throw fail(400, 'Choose a role: admin, operator or viewer.', null, { field: 'role' });
  if (!Number.isInteger(days) || days < 0 || days > MAX_DAYS) throw fail(400, 'Enter a number of days from 0 (never expires) to {max}.', { max: MAX_DAYS }, { field: 'ttl_days' });
  const id = crypto.randomBytes(8).toString('hex');
  const token = 'aer_' + id + '_' + crypto.randomBytes(24).toString('hex');
  const rec = { id, name: label, role, hash: hash(token), created_at: new Date().toISOString(), created_by: by, ...(person !== by ? { person } : {}), expires_at: days ? new Date(Date.now() + days * DAY).toISOString() : null, last_used_at: null };
  await store.update((all) => {
    if (Object.keys(all).length >= 200) throw fail(409, 'There are already 200 tokens. Remove those you no longer need first.', null, { code: 'too_many' });
    all[id] = rec;
  });
  return { token, record: publicToken(rec) };
}

// Of a backup, before it replaces what is here: the file can say anything about who made a token, so
// whoever brings it answers for it as well (lib/approval.js). One that is here already keeps its maker.
function restoredTokens(mine, theirs, by) {
  return Object.fromEntries(Object.entries(theirs).map(([id, { person, ...t }]) => {
    const here = mine && Object.hasOwn(mine, id) && mine[id].hash === t.hash ? mine[id] : null;
    if (here) return [id, { ...t, created_by: here.created_by, ...(here.person ? { person: here.person } : {}) }];
    return [id, { ...t, person: [...new Set([].concat(person || t.created_by || [], by).filter((n) => typeof n === 'string'))].slice(-10) }];
  }));
}

// { id, name, role, by } or null. by: the person who made it, or a list of names (restoredTokens).
function verifyToken(text) {
  const m = String(text || '').match(/^aer_([0-9a-f]{16})_[A-Za-z0-9]{20,100}$/);
  if (!m) return null;
  const t = store.read()[m[1]];
  if (!t || !safeEq(hash(text), String(t.hash)) || expired(t)) return null;
  if (!(Date.now() - Date.parse(t.last_used_at) < 60 * 1000)) {
    store.update((all) => { if (all[t.id]) all[t.id].last_used_at = new Date().toISOString(); }).catch(() => { /* only a note */ });
  }
  return { id: t.id, name: t.name, role: ROLES.includes(t.role) ? t.role : 'viewer', by: t.person || t.created_by || null };
}
const listTokens = () => Object.values(store.read()).map(publicToken).sort((a, b) => String(b.created_at).localeCompare(String(a.created_at)));
const removeToken = (id) => store.update((all) => { const t = Object.prototype.hasOwnProperty.call(all, id) ? all[id] : null; delete all[id]; return t ? { name: t.name } : false; });

module.exports = { DEFAULT_DAYS, MAX_DAYS, createToken, listTokens, removeToken, restoredTokens, verifyToken };
