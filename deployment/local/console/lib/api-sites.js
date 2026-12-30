'use strict';
// ---------------------------------------------------------------------------
// /api/sites. Reading never writes; every change is one operation in site-ops.js.
//   GET    /api/sites                      POST /api/sites              POST /api/sites/bulk
//   GET    /api/sites/:id/standards
//   GET    /api/sites/presets              GET | PUT | PATCH | DELETE   /api/sites/:id
//   GET    /:id/revisions  /:id/revisions/:n                            POST /:id/rollback
//   POST   /:id/exceptions                 DELETE /:id/exceptions/:key
//   POST   /:id/issue-cert                 GET | POST /:id/verify-dns
//   POST   /:id/cache/purge
// ---------------------------------------------------------------------------
const acme = require('./acme');
const { hidden, hiddenInSite } = require('./address-keys');
const { ACME_DIRECTORY, ACME_EMAIL, ACME_ENABLED, CATEGORIES, CATEGORY_KEYS, WAF_PUBLIC_HOSTNAME, WAF_PUBLIC_IP } = require('./config');
const { auditLog } = require('./audit');
const { changeSites } = require('./change-sites');
const { dnsFacts, dnsRecord, expected, proxyView, verifyDns } = require('./dns-check');
const { purgeCache } = require('./engine-client');
const { fail } = require('./fail');
const { vpnFeedStatus } = require('./feeds');
const { readJson, sendJson } = require('./http');
const { LIMITS, getRevision, listRevisions } = require('./revisions');
const { shownDiff, shownSite } = require('./routes');
const { fromRequest } = require('./site-exceptions');
const { runOp, siteIn } = require('./site-ops');
const { publicPresets } = require('./site-presets');
const { NOTE, standardsFor } = require('./standards');
const { publicSites } = require('./site-view');
const { diffPolicy, loadStore } = require('./store');
const waf = require('./waf');

// Who may only look does not see the keys in addresses.
const seenBy = (ctx, site) => (ctx.role === 'viewer' ? hiddenInSite(site) : site);
async function listSites(ctx) {
  const sites = loadStore();
  return {
    ok: true, sites: await publicSites(sites.map((s) => seenBy(ctx, s))),
    categories: CATEGORY_KEYS.map((key) => ({ key, label: CATEGORIES[key].label, rule_count: (waf.CATEGORY_IDS[key] || CATEGORIES[key].fallback).length })),
    waf: { public_ip: WAF_PUBLIC_IP || null, public_hostname: WAF_PUBLIC_HOSTNAME || null },
    acme: { enabled: ACME_ENABLED, staging: /staging/i.test(ACME_DIRECTORY), email: ACME_EMAIL || null, problem: acme.toolProblem() },
    vpn_feed: vpnFeedStatus(sites),
  };
}
const one = async (site) => (await publicSites([site]))[0];

// PEM files make a request larger than usual; an OpenAPI description may have 4 MB.
const BODY_MAX = 6 * 1024 * 1024;

async function change(res, op, env, status = 200) {
  const r = await runOp(op, env);
  if (r.pending) return sendJson(res, 202, { ok: true, pending: r.pending });
  const value = r.value && typeof r.value === 'object' && !Array.isArray(r.value) ? r.value : {};
  const { id: _, ...extra } = value;
  return sendJson(res, status, { ok: true, ...extra, site: r.site, engine: r.engine });
}

function revision(site, n, ctx) {
  const found = getRevision(site.id, n);
  if (!found) throw fail(404, 'This version is no longer stored.', null, { code: 'not_found' });
  const diff = found.prev ? shownDiff(diffPolicy(found.prev.snapshot, found.entry.snapshot)) : [];
  return { ok: true, site_id: site.id, domain: site.domain, revision: { ...found.entry, snapshot: shownSite(seenBy(ctx, found.entry.snapshot)) }, prev_rev: found.prev ? found.prev.rev : null, first: !found.prev, diff: ctx.role === 'viewer' ? hidden(diff) : diff };
}

async function dns(req, res, site, method, ctx) {
  const check = await verifyDns(site.domain);
  const facts = dnsFacts(check);
  if (method === 'POST') {
    await changeSites((sites) => { const s = sites.find((x) => x.id === site.id && x.domain === site.domain); if (s) Object.assign(s, facts); }, { quiet: true });
    auditLog(req, 'site.verify_dns', { actor: ctx.user, target: site.domain, detail: check.status });
    if (check.ok) acme.wake();
  }
  return sendJson(res, 200, {
    ok: true, points_here: check.ok, dns: { state: check.status, checked_at: facts.dns_checked_at, records: facts.dns_detected, expected, proxy: proxyView(check.proxy, facts.dns_detected), record: dnsRecord(site.domain) },
    type: check.type, cname: check.cname, site: await one(seenBy(ctx, { ...site, ...facts })),
  });
}

async function handleSitesApi(req, res, pathname, method, ctx) {
  const env = { req, ctx };
  const parts = pathname.split('/').slice(3);
  const [id, sub, ref] = parts.map((p) => { try { return decodeURIComponent(p); } catch (_) { return p; } });
  const unknown = () => fail(404, 'Unknown address.', null, { code: 'not_found' });
  if (parts.length > 3) throw unknown();

  if (!id) {
    if (method === 'GET') return sendJson(res, 200, await listSites(ctx));
    if (method === 'POST') return change(res, { type: 'create', body: await readJson(req, BODY_MAX) }, env, 201);
    throw unknown();
  }
  if (id === 'presets' && method === 'GET' && !sub) return sendJson(res, 200, { ok: true, presets: publicPresets() });
  if (id === 'bulk' && method === 'POST' && !sub) {
    const body = await readJson(req);
    const r = await runOp({ type: 'bulk', ids: body.ids, change: body.change }, env);
    if (r.pending) return sendJson(res, 202, { ok: true, pending: r.pending });
    return sendJson(res, 200, { ok: true, results: r.value, engine: r.engine });
  }

  const site = siteIn(loadStore(), id);
  switch (method + ' ' + (sub || '')) {
    case 'GET ': return sendJson(res, 200, { ok: true, site: await one(seenBy(ctx, site)) });
    case 'PUT ': return change(res, { type: 'replace', id, body: await readJson(req, BODY_MAX) }, env);
    case 'PATCH ': return change(res, { type: 'patch', id, body: await readJson(req, BODY_MAX) }, env);
    case 'DELETE ': return change(res, { type: 'delete', id }, env);
    case 'GET revisions':
      if (ref !== undefined) { if (!/^\d{1,9}$/.test(ref)) throw unknown(); return sendJson(res, 200, revision(site, Number(ref), ctx)); }
      return sendJson(res, 200, { ok: true, site_id: id, domain: site.domain, revisions: listRevisions(id), kept: LIMITS });
    case 'POST rollback': {
      const body = await readJson(req);
      const version = Number(body.version === undefined ? body.rev : body.version);
      if (!Number.isInteger(version) || version < 1) throw fail(400, 'Choose the version to go back to.', null, { field: 'version' });
      return change(res, { type: 'rollback', id, version }, env);
    }
    case 'POST exceptions': {
      const body = await readJson(req);
      return change(res, { type: 'except', id, entries: fromRequest(body, ctx.user), event_id: String(body.event_id || '').replace(/[^\w.:-]/g, '').slice(0, 80) }, env);
    }
    case 'DELETE exceptions': if (!ref) throw unknown(); return change(res, { type: 'unexcept', id, ref }, env);
    case 'POST issue-cert': return sendJson(res, 202, { ok: true, renewal: await acme.request(site.domain, { directory: (await readJson(req)).directory, req, ctx }), site: await one(site) });
    case 'POST cache': {
      if (ref !== 'purge') throw unknown();
      const r = await purgeCache(site.domain);
      auditLog(req, 'site.cache_purge', { actor: ctx.user, target: site.domain, result: r.failed < r.engines ? 'ok' : 'fail', detail: r.purged + ' answers, ' + (r.engines - r.failed) + ' of ' + r.engines + ' engines' });
      if (r.failed >= r.engines) throw fail(502, 'No WAF engine answered, so nothing was emptied. Check on the page System that it is running.', null, { code: 'engine_down', ...r });
      return sendJson(res, 200, { ok: true, ...r });
    }
    case 'GET standards': return sendJson(res, 200, { ok: true, standards: await standardsFor(site), note: NOTE });
    case 'GET verify-dns': case 'POST verify-dns': return dns(req, res, site, method, ctx);
    default: throw unknown();
  }
}

module.exports = { handleSitesApi };
