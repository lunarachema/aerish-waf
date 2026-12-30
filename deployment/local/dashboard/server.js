'use strict';
// Aerish WAF traffic data: turns the events in ClickHouse into the JSON behind the
// Console's traffic page and wall display. Zero dependencies, read-only, no user interface
// and no sign-in of its own: only the Console may reach it.
//
//   GET /api/stats?range=15m|1h|24h|7d|30d&host=...&host=...
//   GET /api/events?range=&host=&action=blocked|detected|allowed|challenged|maintenance|attacks&q=&limit=
//   GET /healthz   this process is up        GET /readyz   ... and ClickHouse answers
const http = require('http');
const { createClient } = require('./clickhouse');
const { createStats, pickRange } = require('./stats');

const HOST_RE = /^(?=.{1,253}$)[a-z0-9_*]([a-z0-9_.-]*[a-z0-9_])?$/i;
const ACTIONS = ['blocked', 'detected', 'allowed', 'challenged', 'maintenance', 'attacks'];

function createServer({ client, db, log = console.error }) {
  const data = createStats({ query: client.query, db, log });
  const json = (res, code, body) => { const s = JSON.stringify(body); res.writeHead(code, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff', 'Content-Length': Buffer.byteLength(s) }); res.end(s); };

  async function handle(req, res) {
    let url; try { url = new URL('http://x' + '/' + String(req.url).replace(/^\/+/, '')); } catch (_) { return json(res, 400, { ok: false, error: 'This address is not valid.' }); }
    if (req.method !== 'GET' && req.method !== 'HEAD') return json(res, 405, { ok: false, error: 'Only reading is possible here.' });
    const q = url.searchParams;
    if (url.pathname === '/healthz') return json(res, 200, { ok: true });
    if (url.pathname === '/readyz') { try { await client.query('SELECT 1 AS ok'); return json(res, 200, { ok: true }); } catch (e) { log('not ready: ' + e.message); return json(res, 503, { ok: false }); } }
    const hosts = [...new Set(q.getAll('host').map((h) => h.trim().toLowerCase()).filter((h) => h && h !== 'all'))].sort();
    if (hosts.length > 100 || hosts.some((h) => !HOST_RE.test(h))) return json(res, 400, { ok: false, error: 'This site name is not valid.' });
    if (url.pathname === '/api/stats') return json(res, 200, await data.stats(pickRange(q.get('range')), hosts));
    if (url.pathname === '/api/events') {
      const limit = Math.min(500, Math.max(1, Math.floor(Number(q.get('limit'))) || 100));
      return json(res, 200, { ok: true, events: await data.events({ range: pickRange(q.get('range')), hosts, action: ACTIONS.includes(q.get('action')) ? q.get('action') : '', q: String(q.get('q') || '').trim().slice(0, 200), limit }) });
    }
    return json(res, 404, { ok: false, error: 'There is nothing at this address.' });
  }
  const server = http.createServer((req, res) => {
    handle(req, res).catch((e) => { log(e.message); if (res.headersSent) res.destroy(); else json(res, 503, { ok: false, code: 'no_database', error: 'The traffic database does not answer.' }); });
  });
  server.requestTimeout = 15000;
  return server;
}

if (require.main === module) {
  let client;
  try { client = createClient(); } catch (e) { console.error(e.message); process.exit(1); }
  const server = createServer({ client, db: process.env.CLICKHOUSE_DB || 'aerish' });
  process.on('unhandledRejection', (e) => console.error('unexpected: ' + (e && e.message)));
  for (const s of ['SIGTERM', 'SIGINT']) process.on(s, () => { server.close(() => process.exit(0)); setTimeout(() => process.exit(0), 3000).unref(); });
  server.listen(Number(process.env.PORT) || 3000, '0.0.0.0', () => console.log('traffic data service ready on port ' + server.address().port + ', reading ' + client.label));
}
module.exports = { createServer };
