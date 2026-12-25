'use strict';
// GET  /api/sites/:id/selftest   the last result; { ok, results: [] } before the first run
// POST /api/sites/:id/selftest   run it now
const { auditLog } = require('./audit');
const { WAF_ENGINE } = require('./config');
const { fail } = require('./fail');
const { sendJson } = require('./http');
const { run } = require('./selftest');
const { lastResult, save } = require('./selftest-store');
const { loadStore } = require('./store');

let running = false; // one key at a time: a second run would replace the key of the first

async function handleSelftestApi(req, res, pathname, method, ctx) {
  const id = pathname.split('/')[3];
  const sites = loadStore(); const site = sites.find((s) => s.id === id);
  if (!site) throw fail(404, 'This site does not exist.', null, { code: 'not_found' });
  if (method === 'GET') return sendJson(res, 200, { ok: true, ...(lastResult(id) || { results: [] }) });
  if (method !== 'POST') throw fail(405, 'This address does not support that method.', null, { code: 'method' });
  if (WAF_ENGINE !== 'coraza') throw fail(409, 'The self-test needs the Coraza engine.', null, { code: 'not_supported' });
  if (running) throw fail(409, 'Another self-test is running. Try again in a moment.', null, { code: 'busy' });
  running = true;
  try {
    const result = await run(site);
    await save(id, result, new Set(sites.map((s) => s.id)));
    auditLog(req, 'site.selftest', { actor: ctx.user, target: site.domain, detail: result.passed + ' of ' + result.total + ' as expected' });
    return sendJson(res, 200, { ok: true, ...result });
  } finally { running = false; }
}

module.exports = { handleSelftestApi };
