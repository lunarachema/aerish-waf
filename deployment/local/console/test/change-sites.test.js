'use strict';
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const { execFileSync } = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { after, before, test } = require('node:test');
const { startEngine } = require('./helper');

// changeSites() used directly, in this process, against a stub engine.
const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'aerish-change-'));
const site = (domain, extra) => ({ id: crypto.randomUUID(), domain, origins: [{ scheme: 'http', host: '10.0.0.1', port: '80', addr: '10.0.0.1:80' }], policy: 'standard', mode: 'monitor', tls: 'automatic', ...extra });
let engine; let changeSites; let store; let certs;
const file = path.join(dir, 'data/sites.json');
before(async () => {
  for (const d of ['data', 'sites', 'certs', 'modsec', 'acme', 'bin']) fs.mkdirSync(path.join(dir, d));
  fs.writeFileSync(path.join(dir, 'bin/docker'), '#!/bin/sh\nexit 1\n', { mode: 0o755 });
  engine = await startEngine(); engine.sitesFile = file;
  Object.assign(process.env, {
    WAF_ENGINE: 'coraza', STORE: file, SITES_DIR: path.join(dir, 'sites'), CERTS_DIR: path.join(dir, 'certs'), MODSEC_DIR: path.join(dir, 'modsec'),
    ACME_DIR: path.join(dir, 'acme'), WAF_CONTROL_URL: 'http://127.0.0.1:' + engine.port, PATH: path.join(dir, 'bin') + ':' + process.env.PATH,
  });
  ({ changeSites } = require('../lib/change-sites')); store = require('../lib/store'); certs = require('../lib/certs');
});
after(async () => { await engine.stop(); fs.rmSync(dir, { recursive: true, force: true }); });
const pair = (cn, algo = ['-newkey', 'rsa:2048']) => {
  const c = path.join(dir, 'c.pem'); const k = path.join(dir, 'k.pem');
  execFileSync('openssl', ['req', '-x509', ...algo, '-nodes', '-keyout', k, '-out', c, '-days', '30', '-subj', '/CN=' + cn, '-addext', 'subjectAltName=DNS:' + cn], { stdio: 'ignore' });
  return { cert: fs.readFileSync(c, 'utf8'), key: fs.readFileSync(k, 'utf8') };
};
const certOf = (d) => fs.readFileSync(path.join(dir, 'certs', d, 'fullchain.pem'), 'utf8');

test('an accepted change is saved, certified, recorded and in sync', async () => {
  const r = await changeSites((sites) => { sites.push(site('a.test')); return 'x'; }, { note: 'create' });
  assert.equal(r.value, 'x'); assert.deepEqual([r.engine.checked, r.engine.in_sync], [true, true]);
  assert.deepEqual(store.loadStore().map((s) => [s.domain, s.status]), [['a.test', 'protected']]);
  assert.match(certOf('a.test'), /BEGIN CERTIFICATE/);
  assert.equal(require('../lib/revisions').listRevisions(r.changed[0]).length, 1);
  assert.ok(engine.calls.filter((c) => c.path === '/validate').every((c) => /^[0-9a-f]{48}$/.test(c.key)));
});

test('a rejected change leaves sites, certificates and history untouched', async () => {
  const bytes = fs.readFileSync(file, 'utf8'); const cert = certOf('a.test'); const p = pair('a.test');
  engine.validate = () => ({ ok: false, errors: [{ domain: 'a.test', error: 'bad regular expression' }] });
  await assert.rejects(changeSites((sites, tx) => { sites[0].mode = 'block'; tx.cert('a.test', certs.readPair(p.cert, p.key)); }), (e) => e.status === 422 && e.extra.code === 'config_rejected' && /bad regular expression/.test(e.message));
  assert.equal(fs.readFileSync(file, 'utf8'), bytes); assert.equal(certOf('a.test'), cert);
  // A site that was already broken does not block changes to the others.
  engine.validate = () => ({ ok: false, errors: [{ domain: 'broken.test', error: 'old problem' }] });
  const r = await changeSites((sites) => { sites.push(site('b.test', { tls: 'off' })); });
  assert.deepEqual(r.engine.warnings.map((w) => w.domain), ['broken.test']);
  engine.validate = () => ({ ok: true });
});

test('an ordinary save never replaces a certificate', async () => {
  const p = pair('a.test'); await changeSites((sites, tx) => { tx.cert('a.test', certs.readPair(p.cert, p.key)); });
  const cert = certOf('a.test');
  await changeSites((sites) => { sites.find((s) => s.domain === 'a.test').mode = 'block'; });
  assert.equal(certOf('a.test'), cert);
});

test('simultaneous changes are all kept', async () => {
  await Promise.all(['c', 'd', 'e'].map((n) => changeSites(async (sites) => { await new Promise((r) => setTimeout(r, 5)); sites.push(site(n + '.test', { tls: 'off' })); })));
  assert.deepEqual(store.loadStore().map((s) => s.domain), ['a.test', 'b.test', 'c.test', 'd.test', 'e.test']);
});

test('duplicate names, a missing own certificate and a damaged file stop the change', async () => {
  await assert.rejects(changeSites((sites) => { sites.push(site('a.test')); }), (e) => e.status === 409);
  await assert.rejects(changeSites((sites) => { sites.push(site('own.test', { tls: 'custom' })); }), (e) => e.status === 400 && e.extra.field === 'cert_pem');
  const bytes = fs.readFileSync(file); const bak = fs.readFileSync(file + '.bak');
  fs.writeFileSync(file, '[{"id":'); fs.writeFileSync(file + '.bak', '{');
  await assert.rejects(changeSites((sites) => { sites.push(site('z.test')); }), /damaged/);
  assert.equal(fs.readFileSync(file, 'utf8'), '[{"id":');
  fs.writeFileSync(file, bytes); fs.writeFileSync(file + '.bak', bak);
});

test('certificate pairs: ECDSA is accepted, a foreign key is refused with the field', () => {
  const ec = pair('ec.test', ['-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1']); const rsa = pair('rsa.test');
  assert.deepEqual(certs.readPair(ec.cert, ec.key).names, ['ec.test']);
  assert.throws(() => certs.readPair(rsa.cert, ec.key), (e) => e.extra.field === 'key_pem');
  assert.throws(() => certs.readPair('x', rsa.key), (e) => e.extra.field === 'cert_pem');
});

test('with the engine down the change is saved and reported as unchecked', async () => {
  engine.up = false;
  const r = await changeSites((sites) => { sites[0].mode = 'off'; });
  assert.deepEqual([r.engine.checked, r.engine.in_sync], [false, null]);
  assert.equal(store.loadStore()[0].mode, 'off'); engine.up = true;
});
