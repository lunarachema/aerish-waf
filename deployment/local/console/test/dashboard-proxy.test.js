'use strict';
const assert = require('node:assert/strict');
const http = require('node:http');
const { test, before, after } = require('node:test');
const { until } = require('./stubs');

// Long enough for a busy computer, and shorter than the 12 seconds after which the proxy gives up by itself.
const SOON = 10000;
let up; let front; let base; let seen = []; let proxy; let half;
const listen = (s) => new Promise((r) => s.listen(0, '127.0.0.1', () => r(s.address().port)));
before(async () => {
  up = http.createServer((req, res) => {
    seen.push({ url: req.url, headers: req.headers });
    if (/half/.test(req.url)) { res.writeHead(200, { 'Content-Length': 1000 }); res.write('{"ok":'); half = res; return; }
    if (/slow/.test(req.url)) { req.on('close', () => seen.push('closed')); return; }
    res.setHeader('Set-Cookie', 'x=1'); res.end('{"ok":true}');
  });
  process.env.DASHBOARD_UPSTREAM = 'http://127.0.0.1:' + await listen(up);
  proxy = require('../lib/dashboard-proxy').proxyToDashboard;
  front = http.createServer((req, res) => proxy(req, res, req.url.split('?')[0]));
  base = 'http://127.0.0.1:' + await listen(front);
});
after(() => { for (const s of [up, front]) { s.close(); s.closeAllConnections(); } });

test('passes the question on without cookie, key or address of the person', async () => {
  seen = [];
  const r = await fetch(base + '/monitoring/api/stats?range=1h&host=a.test', { headers: { Cookie: 'sid=geheim', Authorization: 'Bearer geheim', 'X-Forwarded-For': '1.2.3.4' } });
  assert.deepEqual(await r.json(), { ok: true }); assert.equal(r.headers.get('set-cookie'), null);
  assert.equal(seen[0].url, '/api/stats?range=1h&host=a.test'); assert.ok(!/geheim|1\.2\.3\.4/.test(JSON.stringify(seen[0].headers)));
});
test('only the two questions of the page exist, and only reading', async () => {
  for (const p of ['/monitoring/healthz', '/monitoring/api/../readyz', '/monitoring//x', '/monitoring/api/stats/']) assert.equal((await fetch(base + p)).status, 404, p);
  assert.equal((await fetch(base + '/monitoring/api/stats', { method: 'POST', body: 'x' })).status, 405);
});
test('an answer that breaks off is an error, not a hanging page', async () => {
  const reader = (await fetch(base + '/monitoring/api/stats?half')).body.getReader();
  assert.equal(Buffer.from((await reader.read()).value).toString(), '{"ok":');
  half.destroy(); let timer;
  await assert.rejects(Promise.race([reader.read(), new Promise((r) => { timer = setTimeout(r, SOON); })])); clearTimeout(timer);
});
test('the question is dropped when the person leaves', async () => {
  seen = []; const c = new AbortController();
  const left = assert.rejects(fetch(base + '/monitoring/api/stats?slow', { signal: c.signal }));
  assert.ok(await until(() => seen.length)); assert.ok(!seen.includes('closed'));
  c.abort(); await left; assert.ok(await until(() => seen.includes('closed'), SOON));
});
test('a service that is not there gives a clear answer', async () => {
  await new Promise((r) => { up.close(r); up.closeAllConnections(); });
  assert.ok(await until(() => !Object.keys(http.globalAgent.freeSockets).length), 'the proxy knows that its open connections are gone');
  const r = await fetch(base + '/monitoring/api/events'); assert.equal(r.status, 502);
  const body = await r.json(); assert.match(body.error, /not running/); assert.equal(body.code, 'traffic_off'); assert.equal(body.command, null, 'no command without the installer');
});
