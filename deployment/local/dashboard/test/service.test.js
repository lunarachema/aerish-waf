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

test('response times: from the events, and from waf_latency where the events have none', async () => {
  const row = (rows, measured, avg, prevMeasured, prevAvg) => ({ rows, measured, avg, p95: avg * 2, waf: 3, prev_measured: prevMeasured, prev_avg: prevAvg });
  const times = async (events, latency) => {
    const asked = [];
    const query = async (sql) => { if (!/quantile/.test(sql)) return []; const second = /waf_latency/.test(sql); asked.push(second ? 'latency' : 'events'); const r = second ? latency : events; if (r instanceof Error) throw r; return [r]; };
    const r = await createStats({ query, now: () => NOW, log() {} }).stats('7d', []);
    return { ...r.latency, failed: r.failed, asked: asked.join() };
  };
  // The engine writes them into every event: one question is enough.
  assert.deepStrictEqual(await times(row(100, 60, 20, 40, 30), new Error('not needed')), { measured: 60, avg_ms: 20, previous_avg_ms: 30, p95_ms: 40, waf_ms: 3, failed: [], asked: 'events' });
  // The nginx data plane never does.
  assert.deepStrictEqual(await times(row(100, 0, null, 0, null), row(100, 60, 50, 40, 70)), { measured: 60, avg_ms: 50, previous_avg_ms: 70, p95_ms: 100, waf_ms: 3, failed: [], asked: 'events,latency' });
  // It was replaced by the engine: the days before that are only in the old table.
  const mixed = await times(row(100, 45, 20, 0, null), row(55, 15, 50, 40, 70));
  assert.deepStrictEqual([mixed.measured, mixed.avg_ms, mixed.previous_avg_ms], [45, 20, 70]);
  // A database without the old table shows what the events say.
  assert.deepStrictEqual((await times(row(100, 45, 20, 0, null), new Error('UNKNOWN_TABLE'))).avg_ms, 20);
  assert.deepStrictEqual((await times(row(100, 0, null, 0, null), new Error('UNKNOWN_TABLE'))).failed, ['latency']);
});

test('the window starts at a full bucket and covers now', () => {
  for (const r of Object.keys(RANGES)) {
    const w = windowOf(r, NOW); const step = w.bucket * 1000;
    assert.strictEqual(w.from % step, 0); assert.strictEqual(w.to - w.from, w.from - w.before);
    assert.ok(w.to - w.from <= RANGES[r].minutes * 60000 && w.to - w.from > RANGES[r].minutes * 60000 - step);
  }
});

// CRS 950100, written down for every visit while the application of a site is down.
test('an error page of the application is no attack', async () => {
  const asked = []; const query = async (sql) => { asked.push(sql); return /SELECT request_id/.test(sql) || /request_id,/.test(sql) ? [{ request_id: 'a', ts: String(NOW), host: 'h', client_ip: '192.0.2.1', action: 'detected', threat: 'disclosure', rule_id: '950100', status_code: 502, path: '/', user_agent: '' }] : []; };
  const s = createStats({ query, now: () => NOW, log() {} }); await s.stats('1h', []);
  const counted = asked.filter((sql) => /AS detected/.test(sql)); assert.ok(counted.length >= 4);
  for (const sql of counted) assert.match(sql, /\(action = 'detected' AND NOT rule_id = '950100'\)\) AS detected/);
  asked.length = 0; const [e] = await s.events({ range: '1h', hosts: [], action: 'attacks', q: '', limit: 5 }); assert.match(asked[0], /action = 'blocked' OR \(action = 'detected' AND NOT rule_id = '950100'\)/); assert.strictEqual(e.threat, 'app_error');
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
