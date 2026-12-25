'use strict';
// node --test test/*.test.js   The part against a real ClickHouse runs when CLICKHOUSE_TEST_URL
// (plus CLICKHOUSE_TEST_USER / CLICKHOUSE_TEST_PASSWORD) names a disposable one with data.
const test = require('node:test');
const assert = require('node:assert');
const http = require('node:http');
const { createClient, readTarget } = require('../clickhouse');
const { createStats, windowOf, RANGES } = require('../stats');
const { createServer } = require('../server');

const NOW = Date.parse('2026-12-23T10:07:12Z');
const listen = (s) => new Promise((r) => s.listen(0, '127.0.0.1', () => r(s.address().port)));
async function withServer(client, fn) { const log = []; const s = createServer({ client, db: 'aerish', log: (m) => log.push(m) }); const port = await listen(s); try { await fn('http://127.0.0.1:' + port, log); } finally { s.close(); s.closeAllConnections(); } }
const raw = (port, path) => new Promise((resolve, reject) => { http.get({ port, host: '127.0.0.1', path }, (r) => { let b = ''; r.on('data', (c) => { b += c; }); r.on('end', () => resolve({ status: r.statusCode, body: b })); }).on('error', reject); });

test('credentials: any character works, none is ever shown', async () => {
  const t = readTarget({ CLICKHOUSE_URL: 'http://dashboard:Rahasia#2026!@db:8123' });
  assert.deepStrictEqual([t.user, t.pass, t.label], ['dashboard', 'Rahasia#2026!', 'http://db:8123']);
  assert.strictEqual(readTarget({ CLICKHOUSE_URL: 'http://a:b@db:8123', CLICKHOUSE_USER: 'x', CLICKHOUSE_PASSWORD: 'p%zz@/' }).pass, 'p%zz@/');
  assert.throws(() => readTarget({ CLICKHOUSE_URL: 'geheim:Rahasia2026' }), (e) => !/Rahasia/.test(e.message));
});

test('odd addresses get an answer and never stop the service', async () => {
  await withServer({ query: async () => [] }, async (base) => {
    const port = Number(new URL(base).port);
    for (const p of ['//', '//:', '/%', '///api/stats?range=constructor', '/api/stats?host=%27%3B--', '/api/events?limit=abc&action=__proto__']) assert.ok((await raw(port, p)).status < 500, p);
    assert.strictEqual((await raw(port, '/healthz')).status, 200);
    assert.strictEqual(JSON.parse((await raw(port, '/api/stats?range=constructor')).body).range, '1h');
  });
});

test('a failing panel leaves the others, a dead database says so without details', async () => {
  const query = async (sql) => { if (/waf_latency/.test(sql)) throw new Error('UNKNOWN_TABLE http://u:secret@x'); return /prev_requests/.test(sql) ? [{ requests: '7', blocked: '2', detected: '1', allowed: '4' }] : []; };
  await withServer({ query }, async (base, log) => {
    const r = await (await fetch(base + '/api/stats')).json();
    assert.deepStrictEqual([r.ok, r.failed, r.totals.requests, r.totals.detected], [true, ['latency'], 7, 1]);
    assert.ok(log.length);
  });
  await withServer({ query: async () => { throw new Error('ECONNREFUSED secret'); } }, async (base) => {
    const r = await fetch(base + '/api/stats'); const b = await r.text();
    assert.strictEqual(r.status, 503); assert.ok(!/secret/.test(b));
    assert.strictEqual((await fetch(base + '/readyz')).status, 503);
  });
});

test('the window starts at a full bucket and covers now', () => {
  for (const r of Object.keys(RANGES)) {
    const w = windowOf(r, NOW); const step = w.bucket * 1000;
    assert.strictEqual(w.from % step, 0); assert.strictEqual(w.to - w.from, w.from - w.before);
    assert.ok(w.to - w.from <= RANGES[r].minutes * 60000 && w.to - w.from > RANGES[r].minutes * 60000 - step);
  }
});

test('many viewers share one answer, and at most four questions run at once', async () => {
  let asked = 0; let open = 0; let most = 0;
  const db = http.createServer((q, res) => { asked += 1; open += 1; most = Math.max(most, open); setTimeout(() => { open -= 1; res.end('{"data":[]}'); }, 15); });
  const port = await listen(db);
  const client = createClient({ CLICKHOUSE_URL: 'http://127.0.0.1:' + port });
  const s = createStats({ query: client.query, log() {} });
  await Promise.all(Array.from({ length: 20 }, () => s.stats('1h', [])));
  assert.ok(asked <= 14, 'questions: ' + asked); assert.ok(most <= 4, 'at once: ' + most);
  db.close(); db.closeAllConnections();
});

test('against a real ClickHouse', { skip: !process.env.CLICKHOUSE_TEST_URL }, async () => {
  const env = process.env; const client = createClient({ CLICKHOUSE_URL: env.CLICKHOUSE_TEST_URL, CLICKHOUSE_USER: env.CLICKHOUSE_TEST_USER, CLICKHOUSE_PASSWORD: env.CLICKHOUSE_TEST_PASSWORD });
  const s = createStats({ query: client.query, log: (m) => { throw new Error(m); } });
  for (const range of Object.keys(RANGES)) for (const hosts of [[], ['toko.contoh.test', 'api.klinik.test']]) {
    const t0 = Date.now(); const r = await s.stats(range, hosts); const sum = (k) => r.trend.reduce((a, b) => a + b[k], 0);
    assert.deepStrictEqual(r.failed, []);
    for (const k of ['requests', 'blocked', 'detected']) assert.strictEqual(sum(k), r.totals[k], range + ' ' + k);
    assert.strictEqual(r.totals.requests, r.totals.allowed + r.totals.blocked + r.totals.detected + r.totals.challenged);
    assert.strictEqual(r.peak.requests, Math.max(...r.trend.map((x) => x.requests)));
    assert.strictEqual(r.threats.reduce((a, b) => a + b.requests, 0), r.totals.blocked + r.totals.detected);
    assert.ok(r.attackers.every((a) => a.blocked + a.detected > 0));
    assert.ok(r.countries.length < 20 && r.countries.reduce((a, b) => a + b.requests, 0) === r.totals.requests); assert.ok(r.totals.addresses >= r.attackers.length);
    if (hosts.length) assert.ok(r.sites.every((x) => hosts.includes(x.host)));
    console.log('  ' + range + (hosts.length ? ' two sites' : '') + ': ' + r.totals.requests + ' requests, ' + (Date.now() - t0) + ' ms');
  }
  const ev = await s.events({ range: '7d', hosts: [], action: 'attacks', q: '/halaman/1', limit: 50 });
  assert.strictEqual(ev.length, 50); assert.ok(ev.every((e) => ['blocked', 'detected'].includes(e.action) && e.path.includes('/halaman/1')));
  assert.ok(ev.every((e, i) => !i || e.ts <= ev[i - 1].ts));
  const wide = await s.stats('7d', ['*.contoh.test']); assert.deepStrictEqual(wide.sites.map((x) => x.host), ['toko.contoh.test']);
  await assert.rejects(client.query('DROP TABLE aerish.waf_events'));
});
