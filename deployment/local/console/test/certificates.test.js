'use strict';
const assert = require('node:assert/strict');
const { spawn } = require('node:child_process');
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const { after, before, test } = require('node:test');
const { startConsole } = require('./helper');
const { fakeLego, makeCa, selfSigned, startDns, until } = require('./stubs');

const HERE = '203.0.113.1';
const LE = 'https://acme-v02.api.letsencrypt.org/directory';
const site = (domain, extra) => ({ id: crypto.randomUUID(), domain, origins: [{ scheme: 'http', host: '10.0.0.1', port: '80', addr: '10.0.0.1:80' }], policy: 'standard', mode: 'monitor', tls: 'automatic', ...extra });
let dns; let ca; let staging; let other;
before(async () => { dns = await startDns(); ca = makeCa(); staging = makeCa("(STAGING) Let's Encrypt"); other = makeCa('Penerbit Lain'); });
after(async () => { await dns.stop(); ca.stop(); staging.stop(); other.stop(); });
const fp = (pem) => new crypto.X509Certificate(pem).fingerprint256;

// A Console with sites, certificates already in the folder, and a fake lego.
async function start({ sites = [], certs = {}, env = {}, dir: files = {} } = {}) {
  for (const s of sites) if (!s.elsewhere) dns.names[s.domain] = HERE;
  const f = { 'sites.json': sites, ...files };
  for (const [d, p] of Object.entries(certs)) { f['certs/' + d + '/fullchain.pem'] = p.cert; f['certs/' + d + '/privkey.pem'] = p.key; }
  const c = await startConsole({ files: f, env: {
    DNS_CHECK_SERVERS: dns.address, WAF_PUBLIC_IP: HERE, ACME_EMAIL: 'it@klinik.test', NODE_EXTRA_CA_CERTS: ca.file, CERT_SCAN_DELAY_MS: '86400000', CERT_SCAN_INTERVAL_MS: '86400000', ...env } });
  c.lego = fakeLego(c.dir);
  c.live = (d) => fp(fs.readFileSync(c.file('certs/' + d + '/fullchain.pem'), 'utf8'));
  c.scan = () => new Promise((resolve) => { // the documented command
    let out = ''; const p = spawn(process.execPath, ['server.js', '--renew-due'], { cwd: path.join(__dirname, '..'), env: { PATH: process.env.PATH, STORE: c.file('sites.json') } });
    p.stdout.on('data', (d) => { out += d; }); p.stderr.on('data', (d) => { out += d; }); p.on('exit', (code) => resolve({ code, out }));
  });
  return c;
}

// deploydocs2, conssites4, consui14: production certificates were replaced by staging ones.
test('a trusted certificate survives saves, scans and test requests, and renews where it came from', async () => {
  const good = ca.issue(['a.test'], 80); const s = site('a.test');
  const c = await start({ sites: [s], certs: { 'a.test': good }, env: { ACME_ENABLED: 'true' } }); // ACME_DIRECTORY: staging, as shipped
  try {
    const admin = await c.login(); c.lego.next(staging.issue(['a.test'], 90));
    const seen = (await admin.get('/api/sites/' + s.id)).body.site.cert;
    assert.deepEqual([seen.source, seen.trusted, seen.acme.state, seen.renewal.directory], ['acme', true, 'ok', LE]);
    for (const policy of ['strict', 'basic']) assert.equal((await admin.patch('/api/sites/' + s.id, { policy })).status, 200);
    assert.equal((await c.scan()).code, 0);
    assert.equal((await admin.post('/api/sites/' + s.id + '/issue-cert', { directory: 'staging' })).body.code, 'would_downgrade');
    assert.deepEqual(c.lego.calls(), []); assert.equal(c.live('a.test'), fp(good.cert));
    // On demand without a directory: production, because that is where it came from.
    const next = ca.issue(['a.test'], 90); c.lego.next(next); c.lego.hold(); // it must still run when the answer is written
    const r = await admin.post('/api/sites/' + s.id + '/issue-cert'); assert.equal(r.status, 202, r.text); assert.equal(r.body.site.cert.acme.state, 'requesting'); c.lego.release();
    assert.ok(await until(() => c.live('a.test') === fp(next.cert))); assert.match(c.lego.calls()[0], /--server https:\/\/acme-v02\.api/);
    // The authority answers with something worse: refused, and the pause begins.
    c.lego.next(staging.issue(['a.test'], 90)); await until(async () => (await admin.post('/api/sites/' + s.id + '/issue-cert')).status === 202);
    const failed = await until(() => { const x = c.read('certificates.json').sites['a.test']; return x.last_error && x; });
    assert.match(failed.last_error, /not trusted/); assert.equal(c.live('a.test'), fp(next.cert));
  } finally { await c.stop(); }
});

// conssites5, deploydocs15: with ACME_ENABLED=false or outside the allowlist nothing was renewed, silently.
test('certificates this Console obtained are renewed always; gaps of the allowlist are visible', async () => {
  const c = await start({ sites: [site('le.test'), site('other.test')], certs: { 'le.test': ca.issue(['le.test'], 10), 'other.test': ca.issue(['other.test'], 10) }, env: { CERT_RENEW_DOMAINS: 'le.test' } });
  try {
    const admin = await c.login(); const next = ca.issue(['le.test'], 90); c.lego.next(next);
    const list = (await admin.get('/api/certificates')).body.certificates;
    assert.deepEqual(list.map((x) => [x.domain, x.renewal.auto, x.renewal.reason_code]).sort(), [['le.test', true, null], ['other.test', false, 'excluded']]);
    const r = await c.scan(); assert.equal(r.code, 0, r.out); assert.match(r.out, /renewed: le\.test/);
    assert.equal(c.live('le.test'), fp(next.cert)); assert.equal(c.lego.calls().length, 1);
    // Requested here by a person: ours from now on, whatever the list says.
    const o = ca.issue(['other.test'], 20); c.lego.next(o); const id = c.read('sites.json')[1].id;
    assert.equal((await admin.post('/api/sites/' + id + '/issue-cert')).status, 202); assert.ok(await until(() => c.live('other.test') === fp(o.cert)));
    await until(async () => (await admin.get('/api/sites/' + id)).body.site.cert.renewal.state !== 'requesting');
    const o2 = ca.issue(['other.test'], 90); c.lego.next(o2); assert.equal((await c.scan()).code, 0); assert.equal(c.live('other.test'), fp(o2.cert));
  } finally { await c.stop(); }
});

test('a new site gets its certificate in the background once its name leads here', async () => {
  const c = await start({ env: { ACME_ENABLED: 'true', ACME_DIRECTORY: LE, CERT_SCAN_INTERVAL_MS: '500', CERT_SCAN_DELAY_MS: '200' } });
  try {
    const admin = await c.login(); const pair = ca.issue(['baru.test', 'www.baru.test'], 90); c.lego.next(pair);
    dns.names['www.baru.test'] = HERE; dns.names['luar.baru.test'] = '198.51.100.9';
    const s = (await admin.post('/api/sites', { domain: 'baru.test', aliases: ['www.baru.test', 'luar.baru.test'], origins: [{ scheme: 'http', host: '10.0.0.1', port: '80' }] })).body.site;
    assert.equal(s.cert.source, 'self_signed');
    const waiting = await until(async () => { const x = (await admin.get('/api/sites/' + s.id)).body.site.cert; return x.acme && x.acme.state === 'waiting_dns' && Date.parse(x.acme.next_attempt) > Date.now() + 60000 && x; }); // looked at once
    assert.equal(waiting.source, 'self_signed'); assert.deepEqual(c.lego.calls(), []);
    dns.names['baru.test'] = HERE;
    // The next look would be in five minutes; "Check DNS now" is the person's way to hurry.
    assert.equal((await admin.post('/api/sites/' + s.id + '/issue-cert')).status, 202);
    assert.ok(await until(() => c.live('baru.test') === fp(pair.cert)));
    assert.match(c.lego.calls()[0], /--domains baru\.test --domains www\.baru\.test$/);
    // The files are in place a moment before the request counts as finished.
    const cert = await until(async () => { const x = (await admin.get('/api/sites/' + s.id)).body.site.cert; return x.acme.state !== 'requesting' && x; });
    assert.deepEqual([cert.source, cert.trusted, cert.acme.state, cert.uncovered_names], ['acme', true, 'ok', ['luar.baru.test']]);
    // Saving never waits for the authority: this request cannot end before the site was answered.
    const second = ca.issue(['kedua.test'], 90); c.lego.next(second); c.lego.hold(); dns.names['kedua.test'] = HERE;
    const r = await admin.post('/api/sites', { domain: 'kedua.test', origins: [{ scheme: 'http', host: '10.0.0.1', port: '80' }] });
    assert.equal(r.status, 201, r.text); assert.equal(r.body.site.cert.source, 'self_signed');
    assert.ok(await until(() => c.lego.calls().some((x) => /--domains kedua\.test$/.test(x)))); assert.notEqual(c.live('kedua.test'), fp(second.cert));
    c.lego.release(); assert.ok(await until(() => c.live('kedua.test') === fp(second.cert)));
  } finally { await c.stop(); }
});

test('an address among the other names does not spoil the certificate of the names', async () => {
  // An address is its own answer, as with the resolver of the system.
  for (const name of ['www.alamat.test', HERE, '192.168.42.14']) dns.names[name] = HERE;
  const c = await start({ sites: [site('alamat.test', { aliases: [HERE, '192.168.42.14', 'www.alamat.test'] })], env: { ACME_ENABLED: 'true', ACME_DIRECTORY: LE } });
  try {
    const pair = ca.issue(['alamat.test', 'www.alamat.test'], 90); c.lego.next(pair);
    assert.equal((await c.scan()).code, 0); assert.match(c.lego.calls()[0], /--domains alamat\.test --domains www\.alamat\.test$/);
    assert.equal(c.live('alamat.test'), fp(pair.cert));
    assert.equal((await c.scan()).code, 0); assert.equal(c.lego.calls().length, 1, 'the addresses are not tried again');
  } finally { await c.stop(); }
});

test('asked for by a person while the background is looking at the same name: one request, not two', async () => {
  dns.names['www.sama.test'] = HERE; dns.hold.add('www.sama.test');
  const c = await start({ sites: [site('sama.test', { aliases: ['www.sama.test'] })], env: { ACME_ENABLED: 'true', ACME_DIRECTORY: LE } });
  try {
    const admin = await c.login(); const pair = ca.issue(['sama.test', 'www.sama.test'], 90); c.lego.next(pair); const [s] = c.read('sites.json');
    const look = c.scan(); assert.ok(await until(() => dns.held.length), 'the background waits for an answer about the second name');
    assert.equal((await admin.post('/api/sites/' + s.id + '/issue-cert')).status, 202);
    dns.release(); assert.equal((await look).code, 0); assert.ok(await until(() => c.exists('certs/sama.test/fullchain.pem') && c.live('sama.test') === fp(pair.cert)));
    assert.equal((await c.scan()).code, 0); // ends after everything that was asked for before
    assert.equal(c.lego.calls().length, 1); assert.equal((await admin.get('/api/sites/' + s.id)).body.site.cert.acme.state, 'ok');
  } finally { dns.release(); await c.stop(); }
});

test('failures are explained and never hammer the authority', async () => {
  const c = await start({ sites: [site('gagal.test'), site('limit.test')], env: { ACME_ENABLED: 'true', ACME_DIRECTORY: LE } });
  try {
    const admin = await c.login(); const [a, b] = c.read('sites.json');
    c.lego.fail('acme: error: 400 :: urn:ietf:params:acme:error:connection :: Timeout during connect');
    assert.equal((await c.scan()).code, 1); assert.equal(c.lego.calls().length, 2);
    let cert = (await admin.get('/api/sites/' + a.id)).body.site.cert;
    assert.equal(cert.acme.state, 'failed'); assert.match(cert.acme.hint, /Port 80/); assert.ok(Date.parse(cert.acme.next_attempt) > Date.now() + 50 * 60000);
    assert.equal((await c.scan()).code, 0); assert.equal(c.lego.calls().length, 2, 'the pause is kept');
    for (let i = 0; i < 3; i += 1) { assert.equal((await admin.post('/api/sites/' + a.id + '/issue-cert')).status, 202); await until(async () => (await admin.get('/api/sites/' + a.id)).body.site.cert.acme.state === 'failed'); }
    assert.equal((await admin.post('/api/sites/' + a.id + '/issue-cert')).body.code, 'too_many_failures');
    c.lego.fail('429 :: urn:ietf:params:acme:error:rateLimited :: too many certificates already issued, retry after 2099-01-01 00:00:00 UTC');
    assert.equal((await admin.post('/api/sites/' + b.id + '/issue-cert')).status, 202);
    await until(() => c.read('certificates.json').paused[LE]);
    assert.equal((await admin.post('/api/sites/' + b.id + '/issue-cert')).body.code, 'paused');
    dns.names['gagal.test'] = '198.51.100.1';
    assert.doesNotMatch(c.output, /PRIVATE KEY/);
  } finally { await c.stop(); }
});

// An uploaded certificate on a site that is set to automatic was kept for ever, and expired there.
const REAL = { ACME_ENABLED: 'true', ACME_DIRECTORY: LE };
const store = (d, pair) => ({ ['certs/' + d + '/source.json']: { source: 'custom', fingerprint: fp(pair.cert) } });
test('an uploaded certificate on automatic: kept while it is good, replaced before it ends, the files kept', async () => {
  const [good, due, hand, wild] = [ca.issue(['baik.test'], 80), ca.issue(['tua.test'], 20), other.issue(['tangan.test'], 20), other.issue(['*.banyak.test'], 20)];
  const c = await start({ sites: ['baik.test', 'tua.test', 'tangan.test', 'x.banyak.test'].map((d) => site(d)), certs: { 'baik.test': good, 'tua.test': due, 'tangan.test': hand, '_.banyak.test': wild }, dir: { ...store('baik.test', good), ...store('tua.test', due) }, env: REAL });
  try {
    const admin = await c.login(); const next = ca.issue(['tua.test'], 90); c.lego.next(next);
    const seen = async () => Object.fromEntries((await admin.get('/api/sites')).body.sites.map((s) => [s.domain, s.cert]));
    const before = await seen(); const from = (d) => Math.round((Date.parse(before[d].not_after) - Date.parse(before[d].renewal.next_attempt)) / 86400000);
    assert.deepEqual([before['baik.test'].renewal.auto, before['baik.test'].renewal.reason_code, from('baik.test')], [true, 'until_end', 30]);
    // What another program looks after, or serves other sites as well, has until its last week.
    for (const d of ['tangan.test', 'x.banyak.test']) assert.deepEqual([before[d].source, before[d].renewal.reason_code, from(d)], ['custom', 'until_end', 7], d);
    const r = await c.scan(); assert.equal(r.code, 0, r.out); assert.equal(c.lego.calls().length, 1); assert.match(c.lego.calls()[0], /--domains tua\.test$/);
    assert.deepEqual([c.live('baik.test'), c.live('tua.test'), c.live('tangan.test')], [fp(good.cert), fp(next.cert), fp(hand.cert)]);
    const after = await seen(); assert.deepEqual([after['tua.test'].source, after['tua.test'].renewal.auto], ['acme', true]);
    const [kept] = fs.readdirSync(c.file('removed-certs')); assert.match(kept, /^tua\.test-/);
    assert.equal(fs.readFileSync(path.join(c.file('removed-certs'), kept, 'privkey.pem'), 'utf8'), due.key); assert.equal(fs.statSync(path.join(c.file('removed-certs'), kept, 'privkey.pem')).mode & 0o777, 0o600);
  } finally { await c.stop(); }
});

test('an uploaded certificate in its last week, for a whole domain or from another program: an automatic one for the site', async () => {
  const [hand, wild] = [other.issue(['tangan.test'], 5), ca.issue(['*.banyak.test'], 5)]; const c = await start({ sites: [site('tangan.test')], certs: { 'tangan.test': hand }, env: REAL });
  try { const next = ca.issue(['tangan.test'], 90); c.lego.next(next); assert.equal((await c.scan()).code, 0); assert.equal(c.live('tangan.test'), fp(next.cert)); } finally { await c.stop(); }
  const d = await start({ sites: [site('x.banyak.test')], certs: { '_.banyak.test': wild }, env: REAL });
  try {
    const next = ca.issue(['x.banyak.test'], 90); d.lego.next(next); assert.equal((await d.scan()).code, 0);
    assert.deepEqual([d.live('x.banyak.test'), d.live('_.banyak.test'), d.exists('removed-certs')], [fp(next.cert), fp(wild.cert), false], 'the one for the whole domain stays');
  } finally { await d.stop(); }
});

test('an uploaded certificate that nobody will replace says so, and is not touched', async () => {
  const due = ca.issue(['tua.test'], 5); const own = ca.issue(['sendiri.test'], 5); const sites = () => [site('tua.test'), site('sendiri.test', { tls: 'custom' })];
  for (const [env, reason] of [[{}, 'acme_off'], [{ ACME_ENABLED: 'true' }, 'only_tests'], [{ ...REAL, CERT_RENEW_DOMAINS: 'lain.test' }, 'excluded'], [{ ...REAL, ACME_EMAIL: '' }, 'no_email']]) {
    const c = await start({ sites: sites(), certs: { 'tua.test': due, 'sendiri.test': own }, dir: { ...store('tua.test', due), ...store('sendiri.test', own) }, env });
    try {
      const admin = await c.login(); c.lego.next(ca.issue(['tua.test'], 90)); assert.equal((await c.scan()).code, 0); assert.deepEqual(c.lego.calls(), [], reason); assert.equal(c.live('tua.test'), fp(due.cert));
      const list = (await admin.get('/api/sites')).body.sites; const of = (d) => list.find((s) => s.domain === d).cert.renewal;
      assert.deepEqual([of('tua.test').auto, of('tua.test').reason_code, of('tua.test').next_attempt], [false, reason, null]); assert.ok(of('tua.test').reason); assert.equal(of('sendiri.test').reason_code, 'uploaded');
    } finally { await c.stop(); }
  }
});

test('an automatic certificate in place of a good uploaded one: only when a person asks, and not over a later upload', async () => {
  const good = ca.issue(['minta.test'], 300); const c = await start({ sites: [site('minta.test')], certs: { 'minta.test': good }, dir: store('minta.test', good), env: { ACME_DIRECTORY: LE } }); // ACME_ENABLED stays off
  try {
    const admin = await c.login(); const url = '/api/sites/' + c.read('sites.json')[0].id; const state = async () => (await admin.get(url)).body.site.cert;
    assert.equal((await admin.post(url + '/issue-cert', { directory: 'staging' })).body.code, 'would_downgrade');
    // While the authority works, somebody uploads another one: that one is wanted.
    const later = ca.issue(['minta.test'], 200); c.lego.next(ca.issue(['minta.test'], 90)); c.lego.hold(); assert.equal((await admin.post(url + '/issue-cert')).status, 202);
    assert.ok(await until(() => c.lego.calls().length)); assert.equal((await admin.post('/api/certificates/upload', { domain: 'minta.test', cert_pem: later.cert, key_pem: later.key })).status, 200); assert.equal((await admin.patch(url, { tls: 'automatic' })).status, 200);
    c.lego.release(); assert.ok(await until(async () => (await state()).renewal.state !== 'requesting')); assert.equal(c.live('minta.test'), fp(later.cert));
    assert.equal((await c.scan()).code, 0); assert.equal(c.lego.calls().length, 1, 'the wish was for the one before'); assert.equal((await state()).renewal.reason_code, 'acme_off');
    // It ends earlier than the uploaded one, and that is what was asked for.
    const next = ca.issue(['minta.test'], 90); c.lego.next(next); assert.equal((await admin.post(url + '/issue-cert')).status, 202); assert.ok(await until(() => c.live('minta.test') === fp(next.cert)));
    assert.ok(await until(async () => (await state()).renewal.state === 'ok')); assert.deepEqual([(await state()).source, (await state()).renewal.auto], ['acme', true]);
    assert.ok(fs.readdirSync(c.file('removed-certs')).some((d) => fs.readFileSync(path.join(c.file('removed-certs'), d, 'fullchain.pem'), 'utf8').includes(later.cert.trim().split('\n')[1])));
    // One that browsers do not trust takes no place.
    assert.equal((await admin.post('/api/certificates/upload', { domain: 'minta.test', cert_pem: good.cert, key_pem: good.key })).status, 200); await admin.patch(url, { tls: 'automatic' });
    c.lego.next(staging.issue(['minta.test'], 90)); assert.equal((await admin.post(url + '/issue-cert')).status, 202); assert.ok(await until(async () => (await state()).renewal.state === 'failed')); assert.equal(c.live('minta.test'), fp(good.cert));
  } finally { await c.stop(); }
});

// conssites21: ECDSA pairs were refused.
test('uploads: every key type, order of the chain, wrong name, expired, wildcard', async () => {
  const c = await start({ sites: [site('shop.a.test'), site('api.a.test')] });
  try {
    const admin = await c.login(); const up = (b) => admin.post('/api/certificates/upload', b);
    for (const algo of [['-newkey', 'rsa:2048'], ['-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1'], ['-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:secp384r1']]) {
      const p = ca.issue(['shop.a.test'], 60, algo); const r = await up({ domain: 'shop.a.test', cert_pem: ca.pem + p.cert, key_pem: p.key });
      assert.equal(r.status, 200, r.text); assert.equal(c.live('shop.a.test'), fp(p.cert)); assert.equal(r.body.certificate.trusted, true);
      assert.doesNotMatch(r.text, /PRIVATE KEY/);
    }
    assert.equal(c.read('sites.json')[0].tls, 'custom');
    const sec1 = ca.issue(['shop.a.test'], 60, ['-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1']);
    assert.equal((await up({ domain: 'shop.a.test', cert_pem: sec1.cert, key_pem: crypto.createPrivateKey(sec1.key).export({ type: 'sec1', format: 'pem' }) })).status, 200);
    const locked = crypto.createPrivateKey(sec1.key).export({ type: 'pkcs8', format: 'pem', cipher: 'aes-256-cbc', passphrase: 'rahasia' });
    assert.equal((await up({ domain: 'shop.a.test', cert_pem: sec1.cert, key_pem: locked })).body.code, 'key_encrypted');
    assert.equal((await up({ domain: 'shop.a.test', cert_pem: sec1.cert, key_pem: locked, key_passphrase: 'rahasia' })).status, 200);
    const p = ca.issue(['shop.a.test'], 60);
    assert.deepEqual([(await up({ domain: 'shop.a.test', cert_pem: p.cert, key_pem: sec1.key })).body.field, (await up({ domain: 'api.a.test', cert_pem: p.cert, key_pem: p.key })).body.code], ['key_pem', 'wrong_name']);
    const old = ca.issue(['shop.a.test'], -3); assert.equal((await up({ domain: 'shop.a.test', cert_pem: old.cert, key_pem: old.key })).body.code, 'expired');
    assert.equal((await up({ domain: '../../x', cert_pem: p.cert, key_pem: p.key })).status, 400);
    const own = selfSigned('shop.a.test'); assert.ok((await up({ domain: 'shop.a.test', cert_pem: own.cert, key_pem: own.key })).body.warnings.some((w) => w.code === 'not_trusted'));
    const w = ca.issue(['*.a.test'], 60); const r = await up({ cert_pem: w.cert, key_pem: w.key });
    assert.equal(r.body.domain, '*.a.test'); assert.equal(c.live('_.a.test'), fp(w.cert));
    assert.deepEqual(r.body.used_by.map((s) => s.domain), ['api.a.test']);
    assert.equal((await admin.del('/api/certificates/*.a.test')).body.code, 'in_use');
    const del = await admin.del('/api/certificates/*.a.test?force=1'); assert.equal(del.status, 200, del.text);
    assert.equal(c.exists('certs/_.a.test/privkey.pem'), false); assert.equal(c.exists('certs/api.a.test/privkey.pem'), true, 'no site is left without a certificate');
    assert.equal((await admin.del('/api/certificates/' + encodeURIComponent('../data'))).status, 400);
  } finally { await c.stop(); }
});

// conssites28, deploydocs32: private keys were readable by every account on the server.
test('private keys are closed to other accounts, also those of earlier versions', async () => {
  const gid = process.getgid(); const own = selfSigned('b.test');
  const c = await start({ sites: [site('b.test', { tls: 'custom' })], certs: { 'b.test': own }, env: { CERT_GID: String(gid) } });
  try {
    const mode = (f) => fs.statSync(c.file(f)).mode & 0o777;
    assert.equal(mode('certs/b.test/privkey.pem'), 0o640); assert.equal(mode('certs/b.test'), 0o750);
    const admin = await c.login(); const p = ca.issue(['c.test'], 50);
    await admin.post('/api/sites', { domain: 'c.test', origins: [{ scheme: 'http', host: '10.0.0.1', port: '80' }] }); assert.equal(mode('certs/c.test/privkey.pem'), 0o640);
    await admin.post('/api/certificates/upload', { domain: 'c.test', cert_pem: p.cert, key_pem: p.key }); assert.equal(mode('certs/c.test/privkey.pem'), 0o640);
    assert.deepEqual((await admin.get('/api/certificates')).body.key_access.readable_by_all, []);
  } finally { await c.stop(); }
  // Without the right to change the group HTTPS still has to work, and the page says so.
  const d = await start({ sites: [site('b.test', { tls: 'custom' })], certs: { 'b.test': own }, env: { CERT_GID: '65532' } });
  try {
    if (process.getuid() !== 0) { assert.deepEqual((await (await d.login()).get('/api/certificates')).body.key_access.readable_by_all, ['b.test']); assert.match(d.output, /can read 1 private key/); }
  } finally { await d.stop(); }
});

// The site list has the password hashes of protected paths, the settings of the engine the key of its control port.
test('the site list and the settings of the engine are closed to other accounts, also those of earlier versions', async () => {
  const FILES = ['sites.json', 'sites.json.bak', 'engine-settings.json', 'engine-settings.json.bak']; const key = 'ab'.repeat(24);
  const old = { sites: [site('b.test')], dir: { 'sites.json.bak': [site('b.test')], 'engine-settings.json': { version: 1, control_key: key }, 'engine-settings.json.bak': { version: 1, control_key: key } } };
  const change = async (c) => {
    const a = await c.login(); const s = (await a.get('/api/sites')).body.sites[0];
    assert.equal((await a.patch('/api/sites/' + s.id, { mode: 'block' })).status, 200); assert.equal((await a.put('/api/settings', { org_name: 'Toko' })).status, 200);
    assert.equal(c.read('engine-settings.json').block_page.org_name, 'Toko');
  };
  for (const [gid, want] of [[process.getgid(), 0o640], ...(process.getuid() === 0 ? [] : [[65532, 0o644]])]) {
    const c = await start({ ...old, env: { CERT_GID: String(gid) } });
    try {
      const modes = () => FILES.map((f) => fs.statSync(c.file(f)).mode & 0o777); const all = FILES.map(() => want);
      assert.deepEqual(modes(), all, 'from an earlier version'); await change(c); assert.deepEqual(modes(), all, 'after a change');
      assert.equal(fs.statSync(c.file('settings.json')).mode & 0o777, 0o644, 'nothing secret in there');
    } finally { await c.stop(); }
  }
});

test('a damaged certificate is reported, not hidden, and no process is started to look', async () => {
  const c = await start({ sites: [site('rusak.test', { tls: 'custom' })], certs: { 'rusak.test': { cert: 'x', key: 'y' } } });
  try {
    fs.writeFileSync(path.join(c.dir, 'bin/openssl'), '#!/bin/sh\necho x >> "' + c.dir + '/openssl-calls"\nexit 1\n', { mode: 0o755 });
    const admin = await c.login(); const x = (await admin.get('/api/certificates')).body.certificates[0];
    assert.equal(x.status, 'unreadable'); assert.match(x.error, /damaged/);
    assert.equal((await admin.get('/api/sites')).body.sites[0].cert.source, 'none'); assert.equal(fs.existsSync(path.join(c.dir, 'openssl-calls')), false);
  } finally { await c.stop(); }
});
