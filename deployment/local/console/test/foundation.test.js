'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const http = require('node:http');
const net = require('node:net');
const os = require('node:os');
const path = require('node:path');
const { after, before, test } = require('node:test');
const { startConsole } = require('./helper');
const { until } = require('./stubs');
const { jsonStore, readJson, StoreError, withLock, writeJson } = require('../lib/json-store');

let c;
before(async () => { c = await startConsole(); });
after(() => c.stop());

test('public paths cannot stop the Console', async () => {
  const v = c.client();
  assert.equal((await v.get('/.well-known/acme-challenge/')).status, 404);
  fs.mkdirSync(path.join(c.dir, 'acme/.well-known/acme-challenge'), { recursive: true });
  fs.writeFileSync(path.join(c.dir, 'acme/.well-known/acme-challenge/tok'), 'isi');
  assert.equal((await v.get('/.well-known/acme-challenge/')).status, 404);
  assert.equal((await v.get('/.well-known/acme-challenge/tok')).text, 'isi');
  await new Promise((r) => { const s = net.connect(c.port, '127.0.0.1', () => s.end('GARBAGE\r\n\r\n')); s.on('close', r); s.on('error', r); s.resume(); });
  assert.equal((await v.get('/healthz')).status, 200);
  assert.ok(c.alive);
});

test('a port that somebody takes at the last moment does not end a test', async () => {
  // The helper looks whether a port is free, and closes it again for the Console: the thief is faster.
  const { close } = http.Server.prototype; const thief = net.createServer(); let stolen;
  http.Server.prototype.close = function first(cb) {
    http.Server.prototype.close = close; stolen = this.address().port;
    return close.call(this, () => thief.listen(stolen, '127.0.0.1', cb));
  };
  let d;
  try {
    d = await startConsole(); assert.notEqual(d.port, stolen); assert.match(d.output, new RegExp(stolen + '.*EADDRINUSE'));
    const a = await d.login(); assert.equal((await a.get('/api/sites')).status, 200);
    await d.restart(); assert.equal((await d.client().get('/healthz')).status, 200);
  } finally { http.Server.prototype.close = close; if (d) await d.stop(); thief.close(); }
});

test('a broken cookie never counts as a passed browser check', async () => {
  const r = await c.client().get('/__aerish/verify', { headers: { Host: 'a.test', Cookie: 'x=%' } });
  assert.ok(r.status >= 400, 'got ' + r.status);
});

test('error answers carry an error status', async () => {
  const admin = await c.login();
  assert.equal(admin.loginResponse.status, 303);
  for (const [r, want] of [
    [await c.client().get('/api/sites'), 401], [await admin.get('/api/none'), 404],
    [await admin.request('POST', '/api/sites', { body: '{"domain":', headers: { 'Content-Type': 'application/json' } }), 400],
    [await admin.request('POST', '/login', { body: 'x'.repeat(70000) }), 413],
  ]) { assert.equal(r.status, want); if (want !== 413) assert.equal(r.body.ok, false); }
});

test('pages carry security headers and every page asset exists', async () => {
  const admin = await c.login();
  for (const p of ['/', '/login', '/none']) {
    const r = await admin.get(p);
    assert.match(r.headers['content-security-policy'], /script-src 'self'/); assert.equal(r.headers['x-frame-options'], 'DENY');
    for (const [, src] of r.text.matchAll(/(?:src|href)="(\/assets\/[^"#]+)/g)) assert.equal((await admin.get(src)).status, 200, src);
  }
});

// console-14
test('no answer lets a browser guess its type', async () => {
  const admin = await c.login();
  for (const p of ['/', '/api/me', '/api/none', '/api/audit/export', '/api/backup/export', '/api/support/bundle', '/healthz', '/assets/js/ui.js', '/assets/none']) {
    const r = await admin.get(p); assert.equal(r.headers['x-content-type-options'], 'nosniff', p + ' ' + r.status);
  }
});

test('the Coraza engine needs no docker', async () => {
  assert.deepEqual(c.dockerCalls(), []);
  // Nor do the jobs that look after the engine: wait until they have done so.
  const busy = await startConsole({ env: { ALERT_ENGINE_MS: '100', ALERT_CARE_MS: '100' } });
  assert.ok(await until(() => busy.engine.calls.filter((x) => x.path === '/status').length >= 3), busy.output);
  assert.deepEqual(busy.dockerCalls(), []); await busy.stop();
});

test('json store: a damaged file is never read as empty', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'aerish-store-')); const f = path.join(dir, 'a.json');
  try {
    assert.deepEqual(readJson(f, []), []);
    writeJson(f, [1]); writeJson(f, [1, 2]);
    fs.writeFileSync(f, '[1,');
    assert.deepEqual(readJson(f, []), [1]);
    writeJson(f, [3]); // must not replace the good copy with the damaged version
    assert.deepEqual(JSON.parse(fs.readFileSync(f + '.bak', 'utf8')), [1]);
    fs.writeFileSync(f, '{'); fs.writeFileSync(f + '.bak', '{');
    assert.throws(() => readJson(f, []), StoreError);
    const secret = path.join(dir, 's.json'); writeJson(secret, {}, { secret: true }); assert.equal(fs.statSync(secret).mode & 0o777, 0o600);
  } finally { fs.rmSync(dir, { recursive: true }); }
});

test('json store: simultaneous updates do not overwrite each other', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'aerish-store-'));
  try {
    const s = jsonStore(path.join(dir, 'n.json'), { n: 0 });
    await Promise.all(Array.from({ length: 20 }, () => s.update(async (v) => { const n = v.n; await new Promise((r) => setTimeout(r, 1)); v.n = n + 1; })));
    assert.equal(s.read().n, 20);
    await assert.rejects(withLock('k', async () => { throw new Error('x'); }));
    assert.equal(await withLock('k', async () => 'next'), 'next');
  } finally { fs.rmSync(dir, { recursive: true }); }
});
