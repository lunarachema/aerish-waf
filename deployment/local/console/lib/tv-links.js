'use strict';
// ---------------------------------------------------------------------------
// Links for a wall screen (tv-links.json): the monitoring screen without a person signed
// in. Only a hash of the key is stored. The key opens exactly the addresses in ALLOWED
// and stops working as soon as the link is deleted.
//   GET /api/tv-links     POST /api/tv-links { name }     DELETE /api/tv-links/:id
// ---------------------------------------------------------------------------
const crypto = require('crypto');
const path = require('path');
const { cookie, addCookies } = require('./auth');
const { auditLog } = require('./audit');
const { DASHBOARD_MOUNT, STORE } = require('./config');
const { fail } = require('./fail');
const { parseCookies, readJson, redirect, safeEq, sendJson } = require('./http');
const { jsonStore } = require('./json-store');

const PAGE = DASHBOARD_MOUNT + '/tv';
const ALLOWED = [PAGE, DASHBOARD_MOUNT + '/api/stats', DASHBOARD_MOUNT + '/api/events'];
const COOKIE = 'aerish_tv';
const COOKIE_MS = 400 * 24 * 60 * 60 * 1000; // the longest a browser keeps one
const MAX_LINKS = 50;
const store = jsonStore(path.join(path.dirname(STORE), 'tv-links.json'), {}, { secret: true, check: (v) => !!v && typeof v === 'object' && !Array.isArray(v) });
const hash = (s) => crypto.createHash('sha256').update(s).digest('hex');
const publicLink = (l) => ({ id: l.id, name: l.name, created_at: l.created_at, created_by: l.created_by, last_used_at: l.last_used_at });

function verify(key) {
  const m = /^([0-9a-f]{16})_[0-9a-f]{48}$/.exec(String(key || ''));
  const l = m && store.read()[m[1]];
  if (!l || !safeEq(hash(key), String(l.hash))) return null;
  if (!(Date.now() - Date.parse(l.last_used_at) < 60 * 1000)) {
    store.update((all) => { if (all[l.id]) all[l.id].last_used_at = new Date().toISOString(); }).catch(() => { /* only a note */ });
  }
  return l;
}

// The link itself: keep the key in a cookie and take it out of the address bar.
function openLink(req, res, url) {
  if (req.method !== 'GET' || url.pathname !== PAGE || !url.searchParams.has('key')) return false;
  const key = url.searchParams.get('key');
  if (verify(key)) addCookies(res, cookie(req, COOKIE, key, COOKIE_MS, DASHBOARD_MOUNT));
  res.setHeader('Referrer-Policy', 'no-referrer');
  redirect(res, PAGE);
  return true;
}
// The context of a wall screen, or null.
function tvCtx(req, pathname) {
  if (req.method !== 'GET' || !ALLOWED.includes(pathname)) return null;
  const l = verify(parseCookies(req)[COOKIE]);
  return l && { user: 'tv:' + l.name, role: 'viewer', tv: true, must: null };
}

async function handleTvLinksApi(req, res, pathname, method, ctx) {
  if (ctx.token) throw fail(403, 'Only a signed-in person can do this, not an API token.', null, { code: 'person_needed' });
  const id = pathname.slice('/api/tv-links'.length).replace(/^\//, '');
  if (method === 'GET' && !id) return sendJson(res, 200, { ok: true, links: Object.values(store.read()).map(publicLink).sort((a, b) => b.created_at.localeCompare(a.created_at)) });
  if (method === 'POST' && !id) {
    const { name } = await readJson(req);
    const label = typeof name === 'string' ? name.trim() : '';
    if (!label || label.length > 80 || /[\u0000-\u001f\u007f]/.test(label)) throw fail(400, 'Give the link a name of at most 80 characters, for example "Screen in the control room".', null, { field: 'name' });
    const link = { id: crypto.randomBytes(8).toString('hex'), name: label, created_at: new Date().toISOString(), created_by: ctx.user, last_used_at: null };
    const key = link.id + '_' + crypto.randomBytes(24).toString('hex');
    await store.update((all) => {
      if (Object.keys(all).length >= MAX_LINKS) throw fail(409, 'There are already {max} links. Remove those you no longer need first.', { max: MAX_LINKS }, { code: 'too_many' });
      all[link.id] = { ...link, hash: hash(key) };
    });
    auditLog(req, 'tv.create', { actor: ctx.user, target: label });
    return sendJson(res, 201, { ok: true, id: link.id, url: PAGE + '?key=' + key });
  }
  if (method === 'DELETE' && /^[0-9a-f]{16}$/.test(id)) {
    const gone = await store.update((all) => { const l = all[id]; delete all[id]; return l || false; });
    if (!gone) throw fail(404, 'This link was already removed.', null, { code: 'not_found' });
    auditLog(req, 'tv.revoke', { actor: ctx.user, target: gone.name });
    return sendJson(res, 200, { ok: true });
  }
  throw fail(404, 'Unknown address.', null, { code: 'not_found' });
}

module.exports = { handleTvLinksApi, openLink, tvCtx };
