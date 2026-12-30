'use strict';
// GET  /api/sites/:id/selftest            the last report plus a short history
// POST /api/sites/:id/selftest            run it now
// GET  /api/sites/:id/selftest/report?format=json|html   download the last report
const { auditLog } = require('./audit');
const { WAF_ENGINE } = require('./config');
const { fail } = require('./fail');
const { langOf } = require('./i18n');
const { sendJson } = require('./http');
const { run } = require('./selftest');
const { reportHtml, reportJson } = require('./selftest-report');
const { getSettings } = require('./settings');
const { history, lastResult, save } = require('./selftest-store');
const { loadStore } = require('./store');

let running = false; // one key at a time: a second run would replace the key of the first

function download(req, res, site, format) {
  const result = lastResult(site.id);
  if (!result || !result.results) throw fail(404, 'No security test has been run for this site yet.', null, { code: 'no_result' });
  const org = getSettings().org_name || '';
  const stamp = String(result.ran_at || '').slice(0, 10) || 'report';
  const base = 'aerish-security-test-' + site.domain.replace(/[^a-z0-9.-]/gi, '_') + '-' + stamp;
  const body = format === 'html' ? reportHtml(langOf(req), org, site, result) : JSON.stringify(reportJson(org, site, result), null, 2);
  res.writeHead(200, {
    'Content-Type': (format === 'html' ? 'text/html' : 'application/json') + '; charset=utf-8',
    'Content-Disposition': 'attachment; filename="' + base + '.' + format + '"',
    'Content-Length': Buffer.byteLength(body), 'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff',
  });
  return res.end(body);
}

async function handleSelftestApi(req, res, pathname, method, ctx) {
  const id = pathname.split('/')[3];
  const sites = loadStore(); const site = sites.find((s) => s.id === id);
  if (!site) throw fail(404, 'This site does not exist.', null, { code: 'not_found' });

  if (pathname.endsWith('/report')) {
    if (method !== 'GET') throw fail(405, 'This address does not support that method.', null, { code: 'method' });
    const format = /[?&]format=html(&|$)/.test(req.url) ? 'html' : 'json';
    return download(req, res, site, format);
  }

  if (method === 'GET') return sendJson(res, 200, { ok: true, ...(lastResult(id) || { results: [] }), history: history(id) });
  if (method !== 'POST') throw fail(405, 'This address does not support that method.', null, { code: 'method' });
  if (WAF_ENGINE !== 'coraza') throw fail(409, 'The security test needs the Coraza engine.', null, { code: 'not_supported' });
  if (running) throw fail(409, 'Another security test is running. Try again in a moment.', null, { code: 'busy' });
  running = true;
  try {
    const result = await run(site);
    await save(id, result, new Set(sites.map((s) => s.id)));
    auditLog(req, 'site.selftest', { actor: ctx.user, target: site.domain, detail: (result.summary ? result.summary.leaked : 0) + ' of ' + (result.summary ? result.summary.attacks : result.total) + ' attacks got through' });
    return sendJson(res, 200, { ok: true, ...result, history: history(id) });
  } finally { running = false; }
}

module.exports = { handleSelftestApi };
