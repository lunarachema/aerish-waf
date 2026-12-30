'use strict';
// ---------------------------------------------------------------------------
// Everything a person can do to sites, each written as data so that a request can also
// wait for approval and run later:
//
//   { type: 'create', body }                    { type: 'delete', id }
//   { type: 'replace' | 'patch', id, body }     { type: 'rollback', id, version }
//   { type: 'except', id, entries }             { type: 'unexcept', id, ref }
//   { type: 'bulk', ids, change }
//
//   runOp(op, { req, ctx })  ->  { pending } or { value, site, engine, ... }
//
// An operation prepares outside the lock (checks, DNS lookups) and returns
// { apply(sites, tx), action, target, detail, note }; apply works on the current list.
// ---------------------------------------------------------------------------
const crypto = require('crypto');
const { refilledAddresses } = require('./address-keys');
const { hold, required } = require('./approval');
const { auditLog } = require('./audit');
const { certInfo, hasCert, readPair, storedPair } = require('./certs');
const { covers } = require('./cert-pem');
const { changeSites } = require('./change-sites');
const { fail } = require('./fail');
const { checkSites } = require('./jobs/dns');
const { checkNewSite } = require('./license');
const { normalizeIpList } = require('./net');
const { validatePayload } = require('./policy');
const { getRevision } = require('./revisions');
const { fill } = require('./i18n');
const { refilled, usableOnly, withoutPasswords } = require('./routes');
const exceptions = require('./site-exceptions');
const { presetSettings } = require('./site-presets');
const { publicSites, toInput } = require('./site-view');
const { diffPolicy, isFact, loadStore } = require('./store');
const { weakens } = require('./weaker');

const siteIn = (sites, id) => {
  const s = sites.find((x) => x.id === id);
  if (!s) throw fail(404, 'This site does not exist or was deleted.', null, { code: 'not_found' });
  return s;
};
const stale = (id) => fail(409, 'Someone else changed this site in the meantime.', null, { code: 'stale', site_id: id });
function checkVersion(site, seen) { if (seen !== undefined && seen !== null && seen !== (site.updated_at || null)) throw stale(site.id); }
const summary = (s) => 'mode=' + s.mode + ' policy=' + s.policy + ' tls=' + s.tls;

// ---- Certificates that come with a change ---------------------------------
// The uploaded pair in a request, checked, or null.
function pairOf(body, domain, aliases) {
  const cert = String(body.cert_pem || '').trim(); const key = String(body.key_pem || '').trim();
  if (!cert && !key) return null;
  if (!cert) throw fail(400, 'Add the certificate that belongs to this private key.', null, { field: 'cert_pem' });
  if (!key) throw fail(400, 'Add the private key that belongs to this certificate.', null, { field: 'key_pem' });
  return readPair(cert, key, { domain, aliases, chainPem: body.chain_pem });
}
function withoutPem({ cert_pem: _c, key_pem: _k, chain_pem: _h, ...settings }) { return settings; }

function installPair(site, pair, tx) {
  if (!pair) return;
  if (site.tls !== 'custom') throw fail(400, 'Choose your own certificate as the HTTPS setting, or leave the certificate out.', null, { field: 'tls' });
  tx.cert(site.domain, pair);
}
// The certificate moves along when it is also good for the new name. The old files are
// kept for 30 days (removed-certs.js).
function moveCert(from, to, tx) {
  const pair = storedPair(from);
  if (pair && covers(pair.names, to) && !hasCert(to)) tx.cert(to, pair);
  tx.cert(from, null);
}

// ---- The operations -------------------------------------------------------
async function create({ body }) {
  const { preset, ...rest } = body;
  const extra = preset === undefined || preset === null || preset === '' ? {} : presetSettings(preset);
  if (!extra) throw fail(400, 'This preset does not exist.', null, { field: 'preset' });
  const input = { mode: 'monitor', ...extra, ...toInput(rest) };
  input.origin_options = { host_header: 'site', ...(input.origin_options || {}) };
  const warnings = [];
  const settings = await validatePayload(input, { warnings });
  const pair = pairOf(settings, settings.domain, settings.aliases);
  const site = { id: crypto.randomUUID(), ...withoutPem(settings), dns_status: 'pending', dns_checked_at: null, dns_detected: [], dns_proxy: null, created_at: new Date().toISOString() };
  return {
    action: 'site.create', target: site.domain, detail: summary(site) + (preset ? ' preset=' + preset : ''), note: 'create', warnings,
    apply(sites, tx, ctx) {
      if (sites.some((s) => s.domain === site.domain)) throw fail(409, 'There is already a site for {domain}.', { domain: site.domain }, { code: 'duplicate', field: 'domain' });
      checkNewSite(sites.length);
      sites.push({ ...site, created_by: ctx.user });
      installPair(site, pair, tx);
      return site.id;
    },
  };
}

async function change({ type, id, body, seen }) {
  const old = siteIn(loadStore(), id);
  const { if_updated_at, ...rest } = body;
  const warnings = [];
  const settings = await validatePayload(toInput(rest), { partial: type === 'patch', existing: old, warnings });
  const domain = settings.domain || old.domain;
  const pair = pairOf(settings, domain, settings.aliases || old.aliases);
  return {
    action: 'site.update', target: old.domain, note: 'update', warnings,
    detail: (r) => (r.changes.flatMap((c) => c.diff.map((d) => d.field)).join(', ') || (pair ? 'certificate' : 'nothing')) + (pair ? ' until=' + pair.not_after.slice(0, 10) : ''),
    apply(sites, tx) {
      const site = siteIn(sites, id);
      checkVersion(site, if_updated_at === undefined ? seen : if_updated_at);
      const from = site.domain;
      Object.assign(site, withoutPem(settings));
      installPair(site, pair, tx);
      if (site.domain === from) return id;
      if (sites.some((s) => s !== site && s.domain === site.domain)) throw fail(409, 'There is already a site for {domain}.', { domain: site.domain }, { code: 'duplicate', field: 'domain' });
      if (pair) tx.cert(from, null); else moveCert(from, site.domain, tx);
      Object.assign(site, { dns_status: 'pending', dns_checked_at: null, dns_detected: [], dns_proxy: null });
      return id;
    },
  };
}

async function remove({ id, seen }) {
  const old = siteIn(loadStore(), id);
  return {
    action: 'site.delete', target: old.domain, detail: summary(old),
    apply(sites, tx) {
      const site = siteIn(sites, id);
      checkVersion(site, seen);
      sites.splice(sites.indexOf(site), 1);
      tx.cert(site.domain, null);
      return id;
    },
  };
}

const NO_KEY = 'The key in the address {address} is not stored in that version. Enter the whole address again.';
const NO_PASSWORDS = 'The passwords of that version are not stored here. These people cannot sign in to their path until you add them again: {names}.';
// Everything goes back except the domain. What cannot is reported in value.not_restored.
async function rollback({ id, version, seen }) {
  const old = siteIn(loadStore(), id);
  const found = getRevision(id, version);
  if (!found) throw fail(404, 'This version is no longer stored.', null, { code: 'not_found', field: 'version' });
  const { domain: _, ...snapshot } = found.entry.snapshot;
  const kept = [];
  if (snapshot.tls === 'custom' && !(certInfo({ ...old, tls: 'custom' }).covers_domain)) {
    delete snapshot.tls;
    kept.push({ field: 'tls', message: 'The uploaded certificate of that version is no longer stored, so HTTPS stays as it is.' });
  }
  // The work of that day is over: its end lies in the past, and the site stays open.
  const work = snapshot.maintenance;
  if (work && work.enabled && Date.parse(work.until) <= Date.now()) snapshot.maintenance = { ...work, enabled: false };
  // A version from a backup without passwords: those of today count. Whoever has none is left
  // out, so the path stays closed for them.
  if (snapshot.routes) {
    const { routes, without } = refilled(snapshot.routes, old.routes); const names = [...new Set(without)].join(', ').slice(0, 300);
    snapshot.routes = without.length ? usableOnly(routes) : routes;
    if (without.length) kept.push({ field: 'routes', message: fill(NO_PASSWORDS, { names }), key: NO_PASSWORDS, params: { names } });
  }
  const { value: whole, without: noKey } = refilledAddresses(snapshot, old);
  for (const address of noKey) kept.push({ field: 'routes', message: fill(NO_KEY, { address }), key: NO_KEY, params: { address } });
  let settings;
  try { settings = await validatePayload(whole, { partial: true, existing: old }); } catch (e) {
    if (e.status !== 400) throw e;
    throw fail(400, 'This version cannot be used any more: {reason}', { reason: e.message }, { code: 'version_invalid', field: 'version', errors: (e.extra && e.extra.errors) || [] });
  }
  return {
    action: 'site.rollback', target: old.domain, note: 'rollback to v' + version, detail: 'to=v' + version,
    apply(sites) {
      const site = siteIn(sites, id);
      checkVersion(site, seen);
      // Settings that did not exist in that version; older entries do not know all of them.
      if (found.entry.full) for (const k of Object.keys(site)) if (!isFact(k) && k !== 'domain' && k !== 'tls' && !(k in found.entry.snapshot)) delete site[k];
      Object.assign(site, withoutPem(settings));
      return { id, not_restored: kept };
    },
  };
}

async function except({ id, entries, seen, event_id }) {
  const old = siteIn(loadStore(), id);
  // Approved after its own end it would open nothing, and nobody would know why.
  if (entries.every((e) => !exceptions.isActive(e))) throw fail(409, 'This exception has ended while it waited for approval. Ask for it again.', null, { code: 'stale' });
  return {
    action: 'site.exception.add', target: old.domain, note: 'exception',
    detail: entries.map((e) => e.rule_id + (e.scoped ? ' ' + [e.path, e.param, e.method, e.source_ip].filter(Boolean).join(' ') : ' whole site')).join('; ') + (event_id ? ' event=' + event_id : ''),
    apply(sites) { const site = siteIn(sites, id); checkVersion(site, seen); return { id, ...exceptions.add(site, entries) }; },
  };
}
async function unexcept({ id, ref, seen }) {
  const old = siteIn(loadStore(), id);
  return {
    action: 'site.exception.remove', target: old.domain, note: 'exception removed', detail: (r) => 'rule=' + r.value.removed.rule_id,
    apply(sites) { const site = siteIn(sites, id); checkVersion(site, seen); return { id, removed: exceptions.remove(site, ref) }; },
  };
}

// ---- Several sites at once ------------------------------------------------
// These belong to the site itself, not to its protection. The mode stays too: copying
// settings must not make a site start blocking.
const OWN = new Set(['domain', 'aliases', 'origins', 'origin_options', 'health_check', 'sticky', 'maintenance', 'compression', 'cache', 'routes', 'tls', 'tls_min', 'redirect', 'mtls', 'mode']);
function bulkEdit(change) {
  const keys = Object.keys(change || {});
  if (keys.length !== 1) throw fail(400, 'Choose one change at a time.', null, { field: 'change' });
  const addTo = (field, others) => {
    let ips;
    try { ips = normalizeIpList(change[keys[0]], 'change', { strict: true }); } catch (_) { ips = null; }
    if (!ips || !ips.length) throw fail(400, 'Enter IP addresses or ranges such as 203.0.113.0/24.', null, { field: 'change.' + keys[0] });
    return (site) => {
      const rules = site.access_rules = { allow_ips: [], block_ips: [], trusted_ips: [], ...site.access_rules };
      const clash = ips.find((ip) => others.some((k) => rules[k].includes(ip)));
      if (clash) throw fail(409, '{ip} is already on the other list of this site.', { ip: clash });
      rules[field] = [...new Set(rules[field].concat(ips))];
    };
  };
  if (keys[0] === 'mode') {
    if (!['block', 'monitor', 'off'].includes(change.mode)) throw fail(400, 'Choose block, monitor or off.', null, { field: 'change.mode' });
    return (site) => { site.mode = change.mode; };
  }
  // There is no add_allow_ips: the first address in that list shuts everybody else out.
  if (keys[0] === 'add_trusted_ips') return addTo('trusted_ips', ['block_ips']);
  if (keys[0] === 'add_block_ips') return addTo('block_ips', ['allow_ips', 'trusted_ips']);
  if (keys[0] === 'copy_policy_from') {
    return (site, sites) => {
      const from = siteIn(sites, change.copy_policy_from);
      for (const k of new Set([...Object.keys(from), ...Object.keys(site)])) {
        if (isFact(k) || OWN.has(k)) continue;
        if (from[k] === undefined) delete site[k]; else site[k] = JSON.parse(JSON.stringify(from[k]));
      }
    };
  }
  throw fail(400, 'This change does not exist.', null, { field: 'change' });
}
async function bulk({ ids, change: wanted, seen }) {
  if (!Array.isArray(ids) || !ids.length || ids.length > 500 || ids.some((x) => typeof x !== 'string')) throw fail(400, 'Choose at least one site.', null, { field: 'ids' });
  const edit = bulkEdit(wanted);
  if (wanted.copy_policy_from !== undefined) siteIn(loadStore(), wanted.copy_policy_from);
  return {
    action: 'site.bulk', target: (r) => r.value.filter((x) => x.ok).map((x) => x.domain).join(', ').slice(0, 300), detail: JSON.stringify(wanted).slice(0, 200), note: 'bulk',
    apply(sites) {
      return [...new Set(ids)].map((id) => {
        const site = sites.find((s) => s.id === id);
        if (!site) return { id, domain: null, ok: false, error: 'This site does not exist or was deleted.' };
        if (seen && id in seen) checkVersion(site, seen[id]);
        const copy = JSON.parse(JSON.stringify(site));
        try { edit(site, sites); } catch (e) {
          for (const k of Object.keys(site)) delete site[k];
          Object.assign(site, copy);
          return { id, domain: site.domain, ok: false, error: e.message };
        }
        return { id, domain: site.domain, ok: true };
      });
    },
  };
}

const OPS = { create, replace: change, patch: change, delete: remove, rollback, except, unexcept, bulk };

// request: the stored change request when a second person approved it.
async function runOp(asked, { req, ctx, request } = {}) {
  const op = asked.body ? { ...asked, body: withoutPasswords(asked.body) } : asked;
  const by = request ? { user: request.requested_by } : ctx;
  const seen = request ? (op.type === 'bulk' ? request.base : request.base[op.id]) : undefined;
  const { apply, warnings = [], ...opts } = await OPS[op.type]({ ...op, ...(request ? { seen, body: op.body && op.type !== 'create' ? { ...op.body, if_updated_at: undefined } : op.body } : {}) });
  const review = async (before, sites, changes) => {
    if (request || !required()) return null;
    const reasons = weakens(before, sites);
    if (!reasons.length) return null;
    if (op.body && op.body.key_pem) throw fail(409, 'Save the certificate first, on its own. The other change has to wait for a second administrator.', null, { code: 'split_change', field: 'cert_pem' });
    // A new site has nothing to compare with, but who decides has to see what it would be.
    const shown = changes.map((c) => (before.some((s) => s.id === c.site_id) ? c : { ...c, diff: diffPolicy({}, sites.find((s) => s.id === c.site_id)) }));
    return hold(op, { ctx, before, changes: shown, reasons });
  };
  let r;
  try {
    r = await changeSites((sites, tx) => apply(sites, tx, by), { ...opts, req, ctx: by, approved_by: request ? ctx.user : undefined, review });
  } catch (e) {
    // The page shows what is stored now next to what the person wanted.
    if (e.extra && e.extra.code === 'stale') { const s = loadStore().find((x) => x.id === e.extra.site_id); if (s) [e.extra.site] = await publicSites([s]); }
    throw e;
  }
  if (r.held) {
    auditLog(req, 'change.request', { actor: ctx.user, target: r.held.domains.join(', '), detail: op.type + ' id=' + r.held.id });
    return { pending: { id: r.held.id } };
  }
  const id = typeof r.value === 'string' ? r.value : r.value && r.value.id;
  const site = r.sites.find((s) => s.id === id);
  if (site && !site.dns_checked_at) checkSites([id]); // in the background
  const own = warnings.map((w) => ({ domain: site ? site.domain : '', ...w }));
  // The Console and the engine say some things in two ways; one of them is enough.
  const engine = { ...r.engine, warnings: own.concat((r.engine.warnings || []).filter((w) => !own.some((x) => x.domain === w.domain && x.field === w.field))) };
  return { value: r.value, changed: r.changed, engine, site: site ? (await publicSites([site]))[0] : null };
}

module.exports = { runOp, siteIn };
