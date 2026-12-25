'use strict';
// A domain behind a CDN shows the addresses of the CDN. Only a request that really arrives
// here proves that visitors do too.
const assert = require('node:assert/strict');
const fs = require('node:fs'); const http = require('node:http'); const os = require('node:os'); const path = require('node:path');
const { after, before, test } = require('node:test');

const ACME = fs.mkdtempSync(path.join(os.tmpdir(), 'aerish-reach-'));
process.env.ACME_DIR = ACME; process.env.HTTP_TRUSTED_PROXIES = 'cloudflare';
const { reach } = require('../lib/reach-check');
const cdn = require('../lib/cdn');
let server; let answer;
const here = { test: () => false };
before(async () => {
  server = http.createServer((q, r) => answer(q, r)); await new Promise((ok) => server.listen(0, '127.0.0.1', ok));
  here.ports = { 'http:': server.address().port };
});
after(() => { server.close(); fs.rmSync(ACME, { recursive: true, force: true }); });
const ours = (q, r) => fs.readFile(path.join(ACME, q.url), (e, d) => { r.writeHead(e ? 404 : 200); r.end(d || ''); });

test('a name counts only when the random text comes back, and no file is left', async () => {
  answer = (q, r) => { assert.equal(q.headers.host, 'toko.test'); ours(q, r); };
  assert.deepEqual(await reach('toko.test', '127.0.0.1', here), { reached: true, status: 200 });
  answer = (q, r) => { r.writeHead(200); r.end('some other site ' + q.url); };
  assert.deepEqual(await reach('toko.test', '127.0.0.1', here), { reached: false, status: 200 });
  answer = (q, r) => { r.writeHead(526); r.end('invalid certificate'); };
  assert.deepEqual(await reach('toko.test', '127.0.0.1', here), { reached: false, status: 526 });
  answer = (q, r) => { r.writeHead(302, { Location: 'http://169.254.169.254/latest' }); r.end(); };
  assert.deepEqual(await reach('toko.test', '127.0.0.1', here), { reached: false, status: 302 });
  let n = 0; answer = (q, r) => { if (n++) return ours(q, r); r.writeHead(301, { Location: 'http://toko.test' + q.url }); return r.end(); };
  assert.equal((await reach('toko.test', '127.0.0.1', here)).reached, true);
  assert.deepEqual(fs.readdirSync(path.join(ACME, '.well-known/acme-challenge')), []);
});
test('this machine and cloud metadata are never asked', async () => {
  answer = () => assert.fail('asked');
  for (const a of ['127.0.0.1', '169.254.169.254', '::1', '203.0.113.5']) assert.deepEqual(await reach('toko.test', a, { ports: here.ports }), { reached: false, status: 0 });
});
test('Cloudflare is recognised, and the engine has the same list', () => {
  assert.equal(cdn.cdnOf(['104.21.27.169']), 'Cloudflare'); assert.equal(cdn.cdnOf(['2606:4700::6810:1']), 'Cloudflare'); assert.equal(cdn.cdnOf(['203.0.113.5']), '');
  assert.equal(cdn.believed('Cloudflare', ['104.21.27.169']), true);
  const file = path.join(__dirname, '../../../dev/coraza/cloudflare.go');
  if (fs.existsSync(file)) assert.deepEqual([...fs.readFileSync(file, 'utf8').matchAll(/"([0-9a-f.:]+\/\d+)"/g)].map((m) => m[1]).sort(), [...cdn.RANGES.Cloudflare].sort());
});
