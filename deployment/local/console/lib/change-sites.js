'use strict';
// ---------------------------------------------------------------------------
// The only way to change sites.
//
//   const r = await changeSites(async (sites, tx) => {
//     const site = sites.find(...); site.mode = 'block';   // edit the list in place
//     tx.cert(site.domain, readPair(certPem, keyPem));     // optional: install a pair; null removes it
//     return anything;                                     // comes back as r.value
//   }, { req, ctx, action: 'site.update', target: 'a.test', detail: 'mode=block', note: 'update' });
//
// 1. One change at a time, on a copy of the stored list, across awaits.
// 2. A running engine compiles the candidate. If it refuses a site this change touches,
//    HttpError 422 is thrown and nothing on disk has changed, certificates included.
//    Trouble in a site the change does not touch never blocks the change.
// 3. Certificates are installed, then sites.json is replaced atomically.
//    nginx mode: files are generated, tested and reloaded, and put back on failure.
// 4. The engine loads it at once; r.engine.in_sync says whether every engine runs it.
// 5. One audit entry, written as soon as the change is on disk: whatever fails after that,
//    nobody can change a site without a trace. Then one history entry per changed site.
//
// Result: { value, sites, changed: [site id], changes: [{ site_id, domain, diff }], engine }.
//
// quiet: true   for facts the system found itself (DNS state, certificate issuer): no
//               history, no audit entry, no waiting for the engine.
// review        (before, sites, changes) => answer, called after the engine accepted the
//               candidate and before anything is written. A truthy answer stops here:
//               nothing is saved and the result carries it as `held` (second-person
//               approval). It may also throw.
// approved_by   the second person, for history and audit; ctx.user stays the requester.
// Do the slow, fallible work (DNS, ACME, reading the request) before calling this.
// Removed certificates are kept for 30 days, see removed-certs.js.
// ---------------------------------------------------------------------------
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const { auditLog } = require('./audit');
const { afterSitesChanged, hasCert, replaceCert, selfSignedPair } = require('./certs');
const { EXCLUSIONS_FILE, GEO_BLOCKLIST_FILE, STORE, VPN_BLOCKLIST_FILE, WAF_ENGINE } = require('./config');
const { reloadEngines, validateSites, waitInSync } = require('./engine-client');
const { writeGeoBlocklist, writeVpnBlocklist } = require('./feeds');
const { forEngine } = require('./engine-access');
const { fail } = require('./fail');
const { withLock } = require('./json-store');
const { buildConf, confPath, writeExclusions } = require('./nginx-conf');
const { retire } = require('./removed-certs');
const { recordRevisions } = require('./revisions');
const { run } = require('./run');
const { diffPolicy, loadStore, saveStore, snapshotPolicy } = require('./store');
const waf = require('./waf');

const same = (a, b) => JSON.stringify(a) === JSON.stringify(b);
const REJECTED = 'The WAF engine did not accept this configuration, so nothing was changed: {reason}';
const rejected = (reason, errors) => fail(422, REJECTED, { reason }, { code: 'config_rejected', errors });
const serialize = (sites) => JSON.stringify(sites, null, 2); // exactly what saveStore writes

// An engine from before the control port existed, where nothing answers: same check through `docker exec`.
async function validateWithDocker(json) {
  const [id] = waf.wafReplicasSync();
  if (!id) return null;
  const candidate = path.join(path.dirname(STORE), 'sites.candidate.json');
  fs.writeFileSync(candidate, json, { mode: 0o600 });
  try {
    forEngine(candidate);
    const r = await run('docker', ['exec', '-e', 'SITES_JSON=' + candidate, id, '/coraza-waf', '--validate']);
    const text = (r.stderr || r.stdout || '').trim();
    return { supported: true, ok: r.code === 0, warnings: [], errors: r.code === 0 ? [] : [{ domain: '', error: text.slice(0, 500) || 'validation failed' }] };
  } finally { fs.rmSync(candidate, { force: true }); }
}

// Coraza only. { checked, warnings }; throws 422 when a touched site is refused.
async function check(json, touched) {
  let v = await validateSites(json);
  if (!v.supported) v = v.answered ? null : await validateWithDocker(json);
  if (!v) return { checked: false, warnings: [] };
  const mine = v.errors.filter((e) => !e.domain || touched.has(e.domain));
  if (!v.ok && (mine.length || !v.errors.length)) {
    throw rejected(mine.length ? (mine[0].domain ? mine[0].domain + ': ' : '') + mine[0].error : 'unknown reason', mine);
  }
  return { checked: true, warnings: v.warnings.concat(v.errors.map((e) => ({ domain: e.domain, field: '', message: e.error }))) };
}

// Write everything the nginx engine reads. Returns undo().
function writeNginxFiles(before, after) {
  const files = new Map();
  const remember = (f) => { if (!files.has(f)) { try { files.set(f, fs.readFileSync(f)); } catch (_) { files.set(f, null); } } };
  const undo = () => { for (const [f, data] of files) { try { if (data === null) fs.rmSync(f, { force: true }); else fs.writeFileSync(f, data); } catch (_) { /* best effort */ } } };
  try {
    for (const f of [EXCLUSIONS_FILE, VPN_BLOCKLIST_FILE, GEO_BLOCKLIST_FILE]) remember(f);
    const names = new Set(after.map((s) => s.domain));
    for (const s of before) if (!names.has(s.domain)) { const f = confPath(s.domain); remember(f); fs.rmSync(f, { force: true }); }
    for (const s of after) { const f = confPath(s.domain); const text = buildConf(s); remember(f); fs.writeFileSync(f, text); }
    writeExclusions(after); writeVpnBlocklist(after); writeGeoBlocklist(after);
  } catch (e) { undo(); throw e; }
  return undo;
}
async function nginxTestAndReload() {
  const t = await waf.nginxTest();
  if (t.code !== 0) throw rejected((t.stderr || t.stdout || 'unknown reason').trim().slice(0, 500), []);
  return waf.nginxReload();
}

// Two sites must not claim the same name. An alias equal to the domain of another site
// would never be served, because a site's own domain wins. Only the sites of this change
// are judged: an old conflict elsewhere must not block it.
function checkNames(sites, touched) {
  const owner = new Map();
  for (const s of sites) {
    const twin = owner.get(s.domain);
    if (twin && (touched.has(s.id) || touched.has(twin.id))) throw fail(409, 'There is already a site for {domain}.', { domain: s.domain }, { code: 'duplicate', field: 'domain' });
    owner.set(s.domain, s);
  }
  for (const s of sites) for (const alias of Array.isArray(s.aliases) ? s.aliases : []) {
    const other = owner.get(alias);
    if (other && (touched.has(s.id) || touched.has(other.id))) {
      throw fail(409, 'The name {name} is already used by the site {domain}.', { name: alias, domain: other.domain }, { code: 'duplicate', field: touched.has(s.id) ? 'aliases' : 'domain' });
    }
    if (!other) owner.set(alias, s);
  }
}

// Its own folder, or that of the wildcard certificate one level up.
const certStored = (domain) => hasCert(domain) || hasCert('_.' + domain.split('.').slice(1).join('.'));

// Every HTTPS site needs a certificate to answer with, or its visitors see an error.
async function addMissingCerts(sites, certs) {
  for (const s of sites) {
    const staged = certs.has(s.domain) ? certs.get(s.domain) !== null : certStored(s.domain);
    if (s.tls === 'off' || staged) continue;
    if (s.tls === 'custom') throw fail(400, 'Upload a certificate and its private key, or choose automatic HTTPS.', null, { field: 'cert_pem' });
    certs.set(s.domain, await selfSignedPair(s.domain));
  }
}

// updated_at is also the version number a page sends back, so it must always move on,
// even when the clock was set back.
function nextTime(before) {
  const last = Date.parse(before && before.updated_at) || 0;
  return new Date(Math.max(Date.now(), last + 1)).toISOString();
}

// Certificates first, then sites.json. Everything is put back when a step fails.
async function install(before, sites, certs) {
  const undo = [];
  let engine = {};
  try {
    for (const [domain, pair] of certs) undo.push(pair === null ? retire(domain) : replaceCert(domain, pair));
    if (WAF_ENGINE === 'coraza') {
      // Only so that switching back to the nginx engine stays possible.
      try { writeNginxFiles(before, sites); } catch (e) { console.warn('[aerish-console] nginx files not written: ' + e.message); }
    } else {
      undo.push(writeNginxFiles(before, sites));
      const r = await nginxTestAndReload();
      engine = { checked: true, in_sync: r.code === 0, replicas: r.total };
    }
    saveStore(sites);
  } catch (e) {
    for (const u of undo.reverse()) { try { u(); } catch (x) { console.error('[aerish-console] could not undo a file change: ' + x.message); } }
    if (WAF_ENGINE !== 'coraza') { try { await waf.nginxReload(); } catch (_) { /* reported by the health alert */ } }
    throw e;
  }
  return engine;
}

async function changeSites(fn, opts = {}) {
  const user = (opts.ctx && opts.ctx.user) || 'system';
  const audit = (target, result, detail) => {
    if (!opts.action || !opts.req) return;
    const by = opts.approved_by ? 'requested_by=' + user : '';
    auditLog(opts.req, opts.action, { actor: opts.approved_by || user, target, result, detail: [detail, by].filter(Boolean).join(' ') || null });
  };
  let before = []; let audited = false;
  const done = (out) => { const text = (v) => (typeof v === 'function' ? v(out) : v); audited = true; audit(text(opts.target), 'ok', text(opts.detail)); };
  const locked = async () => {
    before = loadStore();
    const sites = JSON.parse(JSON.stringify(before));
    const certs = new Map();
    const value = await fn(sites, { cert: (domain, pair) => certs.set(domain, pair) });

    const old = new Map(before.map((s) => [s.id, s]));
    const now = new Set(sites.map((s) => s.id));
    const edited = sites.filter((s) => !old.has(s.id) || !same(snapshotPolicy(old.get(s.id)), snapshotPolicy(s)));
    const removed = before.filter((s) => !now.has(s.id));
    const engine = { checked: false, in_sync: null, replicas: 0, warnings: [] };
    if (!certs.size && same(before, sites)) return { value, sites: before, changed: [], changes: [], engine };

    checkNames(sites, new Set(edited.map((s) => s.id)));
    await addMissingCerts(edited, certs);
    const changes = edited.map((s) => ({ site_id: s.id, domain: s.domain, diff: old.has(s.id) ? diffPolicy(old.get(s.id), s) : [] }));
    if (!opts.quiet) for (const s of edited) Object.assign(s, { status: 'protected', error: null, updated_at: nextTime(old.get(s.id)), updated_by: user });
    const json = serialize(sites);
    if (WAF_ENGINE === 'coraza' && edited.length) Object.assign(engine, await check(json, new Set(edited.map((s) => s.domain))));
    const held = opts.review ? await opts.review(before, sites, changes) : null;
    if (held) return { value, sites: before, changed: [], changes, engine, held };

    Object.assign(engine, await install(before, sites, certs));
    const out = { value, sites, changed: edited.map((s) => s.id), changes, engine };
    done(out);
    if (!opts.quiet) {
      const items = edited.map((s) => ({ id: s.id, site: s, note: opts.note })).concat(removed.map((s) => ({ id: s.id, site: s, note: 'delete' })));
      await recordRevisions(items, { actor: user, approved_by: opts.approved_by });
    }
    if (WAF_ENGINE === 'coraza') {
      if (opts.quiet) reloadEngines().catch(() => {}); // the engine compares settings, so facts cost it nothing
      else { await reloadEngines(); Object.assign(engine, await waitInSync(crypto.createHash('sha256').update(json).digest('hex'))); }
    }
    return out;
  };
  let out;
  try { out = await withLock(STORE, locked); } catch (e) {
    if (!audited) audit(typeof opts.target === 'function' ? null : opts.target, 'fail', String(e.message).slice(0, 200));
    throw e;
  }
  if (out.held) return out;
  if (!audited) done(out); // nothing had to be written
  try { afterSitesChanged(before, out.sites); } catch (e) { console.error('[aerish-console] ' + e.message); }
  return out;
}

// Something the sites depend on changed (global blocklist, address lists): nginx mode
// rebuilds and reloads its files. The Coraza engine watches those files itself.
async function regenerate() {
  if (WAF_ENGINE === 'coraza') return { ok: true };
  return withLock(STORE, async () => {
    const sites = loadStore();
    const undo = writeNginxFiles(sites, sites);
    try { const r = await nginxTestAndReload(); return { ok: r.code === 0, error: r.stderr || null }; } catch (e) { undo(); throw e; }
  });
}

module.exports = { changeSites, regenerate };
