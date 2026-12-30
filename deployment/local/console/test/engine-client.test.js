'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const http = require('node:http');
const os = require('node:os');
const path = require('node:path');
const { after, before, test } = require('node:test');

// The client against a control port whose answers each test chooses.
const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'aerish-engine-'));
let server; let answer; let calls; let client;
before(async () => {
  server = http.createServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      calls.push({ method: req.method, url: req.url, key: req.headers['x-aerish-key'] });
      const [status, body] = answer(req, calls.length) || [0];
      if (!status) return; // hangs
      res.writeHead(status); res.end(typeof body === 'string' ? body : JSON.stringify(body));
    });
  });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  Object.assign(process.env, { STORE: path.join(dir, 'sites.json'), WAF_CONTROL_URL: 'http://127.0.0.1:' + server.address().port });
  client = require('../lib/engine-client');
});
after(() => { server.closeAllConnections(); server.close(); fs.rmSync(dir, { recursive: true, force: true }); });

test('the control key goes only to endpoints that need it', async () => {
  calls = []; answer = (req) => (req.url === '/status' ? [200, { version: '1' }] : [200, { ok: true, errors: [], warnings: [] }]);
  const [r] = await client.engineStatus({ maxAge: 0 });
  assert.deepEqual([r.ok, r.status.version], [true, '1']); assert.equal(calls[0].key, undefined);
  await client.validateSites('[]'); assert.match(calls[1].key, /^[0-9a-f]{48}$/);
});
test('an engine that hangs is reported in time', async () => {
  calls = []; answer = () => null;
  const [r] = await client.engineStatus({ maxAge: 0 });
  assert.equal(r.ok, false); assert.match(r.error, /no answer within 3 s/); assert.equal(calls.length, 1, 'not asked, and waited for, again');
});
test('an engine from before /status is alive but says nothing about its settings', async () => {
  calls = []; answer = (req) => (req.url === '/healthz' ? [200, 'ok sites=1'] : [404, 'no']);
  const all = await client.engineStatus({ maxAge: 0 });
  assert.deepEqual([all[0].ok, all[0].status], [true, null]);
  assert.deepEqual(await client.waitInSync('x', 5000), { in_sync: null, replicas: 1 });
});
test('a busy engine is asked again; one without /validate is not', async () => {
  calls = []; answer = (req, n) => (n < 3 ? [n === 1 ? 429 : 403, 'busy'] : [200, { ok: false, errors: [{ domain: 'a.test', error: 'x' }] }]);
  const v = await client.validateSites('[]', { patience: 60000 });
  assert.deepEqual([v.supported, v.ok, v.errors.length, calls.length], [true, false, 1, 3]);
  calls = []; answer = () => [404, 'no'];
  assert.equal((await client.validateSites('[]')).supported, false); assert.equal(calls.length, 1);
  calls = []; answer = () => [403, 'no'];
  assert.equal((await client.validateSites('[]', { patience: 500 })).supported, false);
});
test('sync state', () => {
  const r = (sha, ok = true) => ({ ok, status: ok ? { config: { sha256: sha } } : null });
  assert.equal(client.syncState([r('a'), r('a')], 'a'), true);
  assert.equal(client.syncState([r('a'), r('b')], 'a'), false);
  assert.equal(client.syncState([r('a'), r('', false)], 'a'), false);
  assert.equal(client.syncState([r('', false)], 'a'), null); assert.equal(client.syncState([], 'a'), null);
});
test('bans are listed and lifted', async () => {
  calls = []; answer = (req) => (req.method === 'DELETE' ? [200, { ok: true }] : [200, { bans: [{ ip: '9.9.9.9', until: 'z', blocks: 4 }] }]);
  assert.deepEqual(await client.engineBans(), [{ ip: '9.9.9.9', until: 'z', blocks: 4 }]);
  assert.equal(await client.liftEngineBan('2001:db8::1'), 1); assert.equal(calls[1].url, '/bans/2001%3Adb8%3A%3A1');
  answer = () => [404, 'no']; assert.deepEqual(await client.engineBans(), []); assert.equal(await client.liftEngineBan('9.9.9.9'), 0);
});
test('emptying the cache asks every engine, and counts those that did not do it', async () => {
  // Two addresses for one name; nothing listens on the second.
  const dns = require('node:dns').promises; const { lookup } = dns; const file = require.resolve('../lib/engine-client'); const own = require.cache[file];
  dns.lookup = async () => [{ address: '127.0.0.1' }, { address: '127.0.0.2' }]; const { WAF_CONTROL_URL: url } = process.env; process.env.WAF_CONTROL_URL = url.replace('127.0.0.1', 'waf.test'); delete require.cache[file];
  try {
    const many = require('../lib/engine-client'); const bodies = [];
    calls = []; answer = (req) => { bodies.push(req.url); return [200, { purged: 7 }]; };
    assert.deepEqual(await many.purgeCache('a.test'), { purged: 7, engines: 2, failed: 1 }); assert.deepEqual(bodies, ['/cache/purge']); assert.match(calls[0].key, /^[0-9a-f]{48}$/);
    dns.lookup = async () => [{ address: '127.0.0.1' }]; answer = () => [404, { error: 'there is no such site' }]; assert.deepEqual(await many.purgeCache('a.test'), { purged: 0, engines: 1, failed: 0 });
    answer = () => [404, '404 page not found']; assert.equal((await many.purgeCache('a.test')).failed, 1, 'an engine from before the cache'); answer = () => [200, 'nonsense']; assert.equal((await many.purgeCache('a.test')).failed, 1);
  } finally { dns.lookup = lookup; process.env.WAF_CONTROL_URL = url; require.cache[file] = own; }
});
