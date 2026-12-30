'use strict';
// ---------------------------------------------------------------------------
// Blocked addresses: for all sites (global-blocklist.json, a plain list the engine reads)
// or for one site (its access_rules.block_ips). Note, author and end are kept next to it:
//   blocklist-meta.json   { "<scope>|<ip>": { note, added_by, added_at, expires_at } }
// scope = "global" or the domain of a site.
// ---------------------------------------------------------------------------
const net = require('net');
const path = require('path');
const { auditLog } = require('./audit');
const { changeSites, regenerate } = require('./change-sites');
const { ipMatcher } = require('./client-address');
const { CONSOLE_TRUSTED_PROXIES, GLOBAL_BLOCKLIST_FILE, STORE } = require('./config');
const { reloadEngines } = require('./engine-client');
const { jsonStore, withLock } = require('./json-store');
const { serversOf } = require('./routes');
const { loadGlobalBlocklist, loadStore, saveGlobalBlocklist } = require('./store');

const meta = jsonStore(path.join(path.dirname(STORE), 'blocklist-meta.json'), {}, { check: (v) => !!v && typeof v === 'object' && !Array.isArray(v) });
const readMeta = () => { try { return meta.read(); } catch (e) { console.warn('[aerish-console] ' + e.message); return {}; } };
const id = (scope, ip) => scope + '|' + ip.toLowerCase();
const blockedOn = (site) => (site.access_rules && Array.isArray(site.access_rules.block_ips) ? site.access_rules.block_ips : []);

// [{ ip, scope, note, added_by, added_at, expires_at }], entries for all sites first.
function entries() {
  const known = readMeta();
  const one = (ip, scope) => ({ ip, scope, note: '', added_by: null, added_at: null, expires_at: null, ...(known[id(scope, ip)] || {}) });
  return [...loadGlobalBlocklist().map((ip) => one(ip, 'global')), ...loadStore().flatMap((s) => blockedOn(s).map((ip) => one(ip, s.domain)))];
}

// ---- What could go wrong --------------------------------------------------------
// ::/0 does not include IPv4 addresses for the engine, so not here either.
const family = (a) => net.isIP(String(a).split('/')[0]);
const covers = (range, ip) => family(range) === family(ip) && ipMatcher([range])(String(ip).split('/')[0]);
const overlap = (a, b) => covers(a, b) || covers(b, a);
const PRIVATE = ['10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '127.0.0.0/8', '100.64.0.0/10', '::1', 'fc00::/7', 'fe80::/10'];
function sizeOf(range) {
  const [ip, bits] = range.split('/'); const all = net.isIP(ip) === 6 ? 128 : 32;
  return bits === undefined ? 1 : 2 ** (all - Number(bits));
}
// The most important reason to ask again, as [sentence, params], or null.
function danger(range, scope, ownIp) {
  const sites = loadStore().filter((s) => scope === 'global' || s.domain === scope); const v6 = family(range) === 6;
  if (range.endsWith('/0')) return ['{ip} means every address. Nobody could open the sites any more.', { ip: range }];
  if (ownIp && covers(range, ownIp)) return ['{ip} includes your own address {own}. You could no longer open these sites from here.', { ip: range, own: ownIp }];
  const proxy = String(CONSOLE_TRUSTED_PROXIES || '').split(/[\s,]+/).find((p) => net.isIP(p.split('/')[0]) && overlap(range, p));
  if (proxy) return ['{ip} includes your own proxy {proxy}. Nobody who comes through it could open the sites any more.', { ip: range, proxy }];
  const origin = sites.flatMap((s) => (s.origins || []).concat(serversOf(s.routes))).map((o) => String(o.host)).find((h) => net.isIP(h) && covers(range, h));
  if (origin) return ['{ip} includes your own server {server}. If it calls the sites itself, that stops working.', { ip: range, server: origin }];
  const allowed = sites.find((s) => ['allow_ips', 'trusted_ips'].some((k) => ((s.access_rules && s.access_rules[k]) || []).some((a) => overlap(range, a))));
  if (allowed) return ['{ip} includes addresses that {domain} allows. Blocking is stronger, so they would be refused.', { ip: range, domain: allowed.domain }];
  if (PRIVATE.some((p) => overlap(range, p))) return ['{ip} belongs to a private network. That may block colleagues, monitoring, or everybody behind an internal proxy.', { ip: range }];
  if (sizeOf(range) > (v6 ? 2 ** 80 : 256)) return ['{ip} is a very large range and may include many ordinary visitors.', { ip: range }];
  return null;
}

// ---- Changes ---------------------------------------------------------------------
// The engine notices the new file by itself after some seconds; asking makes it immediate.
async function publish() { const r = await regenerate(); reloadEngines().catch(() => {}); return r; }

// Add or remove addresses. Resolves with those that really changed.
async function change(scope, ips, op, { req, ctx } = {}) {
  const apply = (list) => {
    const has = new Set(list.map((x) => x.toLowerCase()));
    const mine = [...new Set(ips)].filter((ip) => has.has(ip.toLowerCase()) === (op === 'remove'));
    const gone = new Set(mine.map((ip) => ip.toLowerCase()));
    return { mine, next: op === 'add' ? list.concat(mine) : list.filter((x) => !gone.has(x.toLowerCase())) };
  };
  if (scope !== 'global') {
    const r = await changeSites((sites) => {
      const site = sites.find((s) => s.domain === scope); if (!site) return [];
      const { mine, next } = apply(blockedOn(site));
      if (mine.length) site.access_rules = { allow_ips: [], ...site.access_rules, block_ips: next };
      return mine;
    }, { req, ctx, note: op === 'add' ? 'block address' : 'unblock address' });
    return r.value;
  }
  const done = await withLock(GLOBAL_BLOCKLIST_FILE, () => {
    const before = loadGlobalBlocklist(); const { mine, next } = apply(before);
    if (mine.length) saveGlobalBlocklist(next);
    return { mine, before };
  });
  if (!done.mine.length) return [];
  try { await publish(); } catch (e) { await withLock(GLOBAL_BLOCKLIST_FILE, () => saveGlobalBlocklist(done.before)); throw e; }
  return done.mine;
}

async function block(scope, ips, { note, expires_at, req, ctx }) {
  const added = await change(scope, ips, 'add', { req, ctx });
  // For an address that was there already, only what was given is changed.
  await meta.update((v) => {
    for (const ip of ips) {
      const old = v[id(scope, ip)] || {}; const fresh = added.includes(ip);
      if (!fresh && !note && expires_at === undefined) continue;
      v[id(scope, ip)] = {
        note: note || (fresh ? '' : old.note || ''), expires_at: expires_at === undefined ? (fresh ? null : old.expires_at || null) : expires_at,
        added_by: fresh ? ctx.user : old.added_by || null, added_at: fresh ? new Date().toISOString() : old.added_at || null,
      };
    }
  });
  for (const ip of added) auditLog(req, 'ip.block', { target: ip, detail: ['scope=' + scope, expires_at ? 'until=' + expires_at : '', note].filter(Boolean).join(' ') });
  return added;
}
async function unblock(scope, ips, { req, ctx, detail } = {}) {
  const removed = await change(scope, ips, 'remove', { req, ctx });
  await meta.update((v) => { for (const ip of ips) delete v[id(scope, ip)]; });
  for (const ip of removed) auditLog(req || null, 'ip.unblock', { actor: ctx ? ctx.user : 'system', target: ip, detail: detail || 'scope=' + scope });
  return removed;
}

// Take out what has ended, and notes of addresses that are gone.
async function removeExpired(now = Date.now()) {
  const known = readMeta(); const due = new Map();
  for (const [key, m] of Object.entries(known)) {
    const at = key.lastIndexOf('|');
    if (m && m.expires_at && Date.parse(m.expires_at) <= now) due.set(key.slice(0, at), (due.get(key.slice(0, at)) || []).concat(key.slice(at + 1)));
  }
  for (const [scope, ips] of due) await unblock(scope, ips, { detail: 'scope=' + scope + ' end reached' });
  const here = new Set(entries().map((e) => id(e.scope, e.ip)));
  if (Object.keys(readMeta()).some((k) => !here.has(k))) await meta.update((v) => { for (const k of Object.keys(v)) if (!here.has(k)) delete v[k]; });
}

module.exports = { block, danger, entries, overlap, removeExpired, unblock };
