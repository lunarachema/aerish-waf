'use strict';
// ---------------------------------------------------------------------------
// /api/certificates: what is stored, upload, request, remove. Private keys go in and
// never come out.
//   GET /api/certificates
//   POST /api/certificates/upload { domain?, cert_pem, key_pem, chain_pem?, key_passphrase? }
//                              or { domain?, pfx_base64, pfx_password }
//   POST /api/certificates/acme { domain, directory? }
//   DELETE /api/certificates/:name?force=1        name: a domain or *.domain
//   GET|PUT|DELETE /api/certificates/dns          certificates over DNS, administrators only:
//                                                 { provider, values: { NAME: value } }
// ---------------------------------------------------------------------------
const { URL } = require('url');
const acme = require('./acme');
const acmeDns = require('./acme-dns');
const { auditLog } = require('./audit');
const { accessProblems, CERT_GID } = require('./cert-files');
const { siteState } = require('./cert-state');
const { certPaths, folderOf, listCertificates, readPair, readPkcs12, selfSignedPair, servingPaths } = require('./certs');
const { changeSites } = require('./change-sites');
const { ACME_DIRECTORY, ACME_EMAIL, ACME_ENABLED } = require('./config');
const { fail } = require('./fail');
const { readJson, sendJson } = require('./http');
const { loadStore } = require('./store');

const nameOf = (folder) => folder.replace(/^_\./, '*.');
const find = (folder) => listCertificates().find((c) => c.folder === folder) || null;

async function upload(req, res, ctx) {
  const body = await readJson(req);
  let { cert_pem: cert, key_pem: key } = body;
  if (body.pfx_base64) ({ certPem: cert, keyPem: key } = await readPkcs12(Buffer.from(String(body.pfx_base64), 'base64'), body.pfx_password));
  const wanted = body.domain ? nameOf(folderOf(body.domain)) : null;
  const opts = { chainPem: body.chain_pem, passphrase: body.key_passphrase };
  const site = loadStore().find((s) => s.domain === wanted);
  const pair = readPair(cert, key, { ...opts, domain: wanted, aliases: site ? site.aliases : [] });
  // Without a name: a wildcard serves every site below it, else the first name counts.
  const name = wanted || pair.names.find((n) => n.startsWith('*.')) || pair.names[0];
  if (!name) throw fail(400, 'This certificate has no name in it. Enter the name of the site.', null, { field: 'domain' });
  const r = await changeSites((sites, tx) => {
    tx.cert(name, pair);
    // From now on the site uses its own certificate, and the page has to say so.
    const own = sites.find((s) => s.domain === name);
    if (own && own.tls === 'automatic') own.tls = 'custom';
  }, { req, ctx, action: 'cert.upload', target: name, detail: 'issuer=' + pair.issuer + ' until=' + pair.not_after.slice(0, 10), note: 'certificate' });
  const certificate = find(folderOf(name));
  const warnings = pair.warnings.slice();
  if (!pair.trusted) warnings.push({ code: 'not_trusted', message: 'Browsers do not trust the issuer of this certificate. That is fine for an internal site whose computers know your own CA.' });
  return sendJson(res, 200, { ok: true, domain: name, certificate, used_by: certificate ? certificate.used_by : [], warnings, engine: r.engine });
}

async function remove(req, res, ctx, name) {
  const folder = folderOf(name); const domain = nameOf(folder);
  const cert = find(folder);
  if (!cert || !cert.installed) throw fail(404, 'There is no stored certificate for {domain}.', { domain }, { code: 'not_found' });
  const force = /^(1|true)$/.test(new URL(req.url, 'http://localhost').searchParams.get('force') || '');
  if (cert.in_use && !force) {
    throw fail(409, 'These sites use this certificate: {list}. Without it their visitors see a warning, because a temporary certificate takes its place.', { list: cert.used_by.map((s) => s.domain).join(', ') }, { code: 'in_use', used_by: cert.used_by });
  }
  // Sites that have nothing left answer with a temporary certificate instead of an error.
  const temporary = new Map();
  for (const s of cert.used_by) temporary.set(s.domain, await selfSignedPair(s.domain));
  const r = await changeSites((sites, tx) => {
    tx.cert(domain, null);
    for (const s of sites) if (temporary.has(s.domain) && s.tls !== 'off' && servingPaths(s.domain).dir === certPaths(domain).dir) tx.cert(s.domain, temporary.get(s.domain));
  }, { req, ctx, action: 'cert.delete', target: domain, detail: cert.in_use ? 'in use by ' + cert.used_by.length + ' site(s)' : null });
  return sendJson(res, 200, { ok: true, deleted: domain, replaced_with_self_signed: temporary.size > 0, engine: r.engine });
}

// Which requests did not go over DNS, or not at all, and why.
function dnsProblems() {
  return loadStore().filter((s) => s.tls === 'automatic').flatMap((s) => { const e = siteState(s.domain).dns_error; return e ? [{ domain: s.domain, error: e, hint: acmeDns.hintFor(e) }] : []; }).slice(0, 50);
}
const dnsAnswer = (res, warnings = []) => { const settings = acmeDns.publicSettings(); return sendJson(res, 200, { ok: true, settings, providers: acmeDns.PROVIDERS, problems: settings.provider ? dnsProblems() : [], warnings, problem: acme.toolProblem(), problem_text: acme.REASONS[acme.toolProblem()] || null }); };
async function overDns(req, res, method, ctx) {

  if (method === 'GET') return dnsAnswer(res);
  if (method === 'PUT') {
    const { settings, warnings } = await acmeDns.change(await readJson(req));
    auditLog(req, 'cert.dns', { actor: ctx.user, target: settings.provider, detail: 'values: ' + (Object.keys(settings.values).join(' ') || 'none') });
    await acme.tryAgain();
    return dnsAnswer(res, warnings);
  }
  if (method === 'DELETE') { await acmeDns.forget(); auditLog(req, 'cert.dns', { actor: ctx.user, detail: 'removed' }); await acme.tryAgain(); return dnsAnswer(res); }
  throw fail(405, 'This address does not support that method.', null, { code: 'method' });
}

async function handleCertificatesApi(req, res, pathname, method, ctx) {
  if (pathname === '/api/certificates/dns') return overDns(req, res, method, ctx);
  if (method === 'GET' && pathname === '/api/certificates') {
    const problems = accessProblems();
    return sendJson(res, 200, {
      ok: true, certificates: listCertificates(),
      acme: { enabled: ACME_ENABLED, lego: acme.legoAvailable(), email: ACME_EMAIL || null, staging: /staging/i.test(ACME_DIRECTORY), directory: ACME_DIRECTORY, problem: acme.toolProblem(), renew_days: acme.THRESHOLD_DAYS, only: [...acme.ONLY], dns: acmeDns.ready() ? acmeDns.ready().provider : null },
      // Not empty: every account on this server can read these private keys.
      key_access: { group: CERT_GID, readable_by_all: problems.map((p) => p.folder) },
    });
  }
  if (method === 'POST' && pathname === '/api/certificates/upload') return upload(req, res, ctx);
  if (method === 'POST' && pathname === '/api/certificates/acme') {
    const { domain, directory } = await readJson(req);
    const name = folderOf(domain);
    const renewal = await acme.request(name, { directory, req, ctx });
    return sendJson(res, 202, { ok: true, domain: name, renewal });
  }
  const m = pathname.match(/^\/api\/certificates\/([^/]+)$/);
  if (method === 'DELETE' && m) { let name = m[1]; try { name = decodeURIComponent(name); } catch (_) { /* refused by folderOf */ } return remove(req, res, ctx, name); }
  throw fail(404, 'Unknown address.', null, { code: 'not_found' });
}

module.exports = { handleCertificatesApi };
