'use strict';
// Forwarding to a log collector, against collectors on this machine.
const assert = require('node:assert/strict');
const dgram = require('node:dgram');
const fs = require('node:fs');
const net = require('node:net');
const os = require('node:os');
const path = require('node:path');
const test = require('node:test');
const tls = require('node:tls');
const { ownPort, startConsole } = require('./helper');
const { makeCa, until } = require('./stubs');

// For the test that runs the forwarder in this process.
const HOME = fs.mkdtempSync(path.join(os.tmpdir(), 'aerish-forwarding-')); process.on('exit', () => fs.rmSync(HOME, { recursive: true, force: true }));
process.env.STORE = path.join(HOME, 'sites.json'); process.env.SECURITY_LOG_DIR = path.join(HOME, 'log'); fs.mkdirSync(process.env.SECURITY_LOG_DIR);
const { auditLog } = require('../lib/audit');
const forwarding = require('../lib/forwarding');
const { getConfig, saveConfig } = require('../lib/forwarding-config');

// A collector that keeps every byte. stop() closes it, start() opens the same port again: so not one the
// system may give to another test file in between.
async function collector(make, port) {
  const c = { text: '', sockets: new Set(), port: port || await ownPort() };
  c.start = () => new Promise((r) => {
    c.server = make((s) => { c.sockets.add(s); s.on('data', (d) => { c.text += d; }); s.on('error', () => {}); s.on('close', () => c.sockets.delete(s)); });
    c.server.on('tlsClientError', () => {}); c.server.unref();
    c.server.listen(c.port, '127.0.0.1', () => { c.port = c.server.address().port; r(c); });
  });
  // Ends when the other side has closed too, so that it knows. What is sent before that is lost with plain syslog.
  c.stop = () => new Promise((r) => { for (const s of c.sockets) s.end(); c.server.close(r); });
  return c.start();
}
const DAY = new Date().toISOString().slice(0, 10);
const line = (n, extra) => JSON.stringify({ timestamp: new Date().toISOString(), request_id: 'r' + n, host: 'a.test', method: 'GET', path: '/n' + n, client_ip: '203.0.113.9', action: 'blocked', threat: 'xss', rule_id: '941100', severity: 'critical', status_code: 403, waf_node: 'n1', ...extra }) + '\n';
const numbers = (text) => [...text.matchAll(/"request_id":"r(\d+)"/g)].map((m) => Number(m[1]));

test('forwarding over TCP: only new entries, in order, nothing lost while the collector is away or the Console restarts', async () => {
  const siem = await collector(net.createServer);
  const c = await startConsole({ files: { ['log/blocked-' + DAY + '.jsonl']: line(1) } });
  const admin = await c.login();
  const log = c.file('log/blocked-' + DAY + '.jsonl');
  assert.equal((await admin.get('/api/forwarding')).body.state.state, 'off');
  const put = await admin.put('/api/forwarding', { enabled: true, host: '127.0.0.1', port: siem.port, protocol: 'tcp', kinds: ['blocked', 'audit'] });
  assert.equal(put.status, 200, put.text);
  fs.appendFileSync(log, line(2) + line(3));
  await until(() => numbers(siem.text).length === 2);
  assert.deepEqual(numbers(siem.text), [2, 3], 'old entries are not sent');
  assert.match(siem.text, /^<\d+>1 \S+ \S+ aerish-console \d+ forwarding\.update \[aerish@47111 /m);
  await siem.stop();
  for (let i = 4; i < 30; i += 1) fs.appendFileSync(log, line(i));
  fs.writeFileSync(c.file('log/blocked-' + DAY + '.2.jsonl'), line(30));
  await until(async () => (await admin.get('/api/forwarding')).body.state.state === 'waiting');
  const s = (await admin.get('/api/forwarding')).body.state;
  assert.equal(s.state, 'waiting'); assert.ok(s.last_error); assert.ok(s.waiting.bytes > 0);
  await siem.start();
  await until(() => numbers(siem.text).includes(30));
  assert.deepEqual([...new Set(numbers(siem.text))], Array.from({ length: 29 }, (_, i) => i + 2));
  await c.restart(() => fs.appendFileSync(c.file('log/blocked-' + DAY + '.2.jsonl'), line(31)));
  await until(() => numbers(siem.text).includes(31));
  assert.deepEqual([...new Set(numbers(siem.text))], Array.from({ length: 30 }, (_, i) => i + 2), 'the position survives a restart');
  await c.stop(); await siem.stop();
});

test('forwarding: what is written right after switching on is sent, also when a round begins while the settings are saved', async () => {
  const siem = await collector(net.createServer); const log = path.join(HOME, 'log/blocked-' + DAY + '.jsonl');
  fs.writeFileSync(log, line(1)); auditLog(null, 'user.create', { actor: 'admin' });
  let saved = false; const rounds = [];
  const saving = forwarding.change({ enabled: true, host: '127.0.0.1', port: siem.port, protocol: 'tcp', kinds: ['blocked', 'audit'] })
    .then(() => { fs.appendFileSync(log, line(2)); saved = true; });
  while (!saved) { rounds.push(forwarding.tick()); await new Promise((r) => { setImmediate(r); }); }
  await saving; await Promise.all(rounds); fs.appendFileSync(log, line(3));
  await until(async () => { await forwarding.tick(); return numbers(siem.text).includes(3); });
  assert.deepEqual(numbers(siem.text), [2, 3]);
  await forwarding.change({ enabled: false }); await siem.stop();
});

test('forwarding: when new settings are written and put back, it goes on as before and nobody else gets anything', async () => {
  const siem = await collector(net.createServer); const other = await collector(net.createServer); const log = path.join(HOME, 'log/blocked-' + DAY + '.jsonl');
  await forwarding.change({ enabled: true, host: '127.0.0.1', port: siem.port, protocol: 'tcp', kinds: ['blocked'] });
  const old = getConfig(); fs.appendFileSync(log, line(1));
  await assert.rejects(forwarding.paused(async () => {
    saveConfig({ ...old, port: other.port, kinds: ['detected', 'audit'] }); auditLog(null, 'user.create', { actor: 'admin' });
    await forwarding.tick(); await forwarding.getState();
    saveConfig(old); throw new Error('put back');
  }), /put back/);
  fs.appendFileSync(log, line(2));
  await until(async () => { await forwarding.tick(); return numbers(siem.text).includes(2); });
  assert.deepEqual(numbers(siem.text), [1, 2]); assert.equal(other.text, '');
  await forwarding.change({ enabled: false }); await siem.stop(); await other.stop();
});

test('forwarding: a restore that switches it on sends what happens from then on, not what was written while it was off', async () => {
  const siem = await collector(net.createServer); const c = await startConsole(); const admin = await c.login();
  const log = c.file('log/blocked-' + DAY + '.jsonl');
  assert.equal((await admin.put('/api/forwarding', { enabled: true, host: '127.0.0.1', port: siem.port, protocol: 'tcp', kinds: ['blocked', 'audit'] })).status, 200);
  fs.writeFileSync(log, line(1)); await until(() => numbers(siem.text).includes(1));
  const site = (await admin.post('/api/sites', { domain: 'toko.test', tls: 'off', mode: 'block', origins: [{ scheme: 'http', host: '10.0.0.1', port: 80 }] })).body.site;
  const { id } = (await admin.post('/api/backup/snapshots', {})).body.snapshot;
  assert.equal((await admin.patch('/api/sites/' + site.id, { mode: 'monitor' })).status, 200);
  assert.equal((await admin.put('/api/forwarding', { enabled: false })).status, 200);
  const off = siem.text.length;
  await admin.post('/api/blocklist', { ip: '203.0.113.7' }); fs.appendFileSync(log, line(2) + line(3));
  // The engine takes its time when the settings are written and the sites are not: rounds come by.
  let held = 0;
  c.engine.validate = async () => { if (c.read('forwarding.json').enabled) { held += 1; await new Promise((x) => { setTimeout(x, 2 * forwarding.TICK_MS); }); } return { ok: true }; };
  const r = await admin.post('/api/backup/snapshots/' + id + '/restore', { mode: 'merge' }); assert.equal(r.status, 200, r.text); assert.equal(held, 1);
  fs.appendFileSync(log, line(4)); await until(() => numbers(siem.text).includes(4) && /backup\.import/.test(siem.text.slice(off)));
  assert.deepEqual(numbers(siem.text.slice(off)), [4]); assert.doesNotMatch(siem.text.slice(off), /ip\.block/);
  await c.stop(); await siem.stop();
});

test('forwarding over TLS: own CA and client certificate; a wrong certificate gets no data; the key is never shown', async () => {
  const ca = makeCa('Uji CA'); const pair = ca.issue(['siem.test']); const mine = ca.issue(['console.test']);
  const siem = await collector((fn) => tls.createServer({ ...pair, ca: ca.pem, requestCert: true, rejectUnauthorized: true }, fn));
  const c = await startConsole(); const admin = await c.login();
  const base = { enabled: true, host: '127.0.0.1', port: siem.port, protocol: 'tls', kinds: ['audit'] };
  let r = await admin.post('/api/forwarding/test', { ...base, tls: { servername: 'siem.test' } });
  assert.equal(r.status, 502); assert.equal(r.body.code, 'collector_failed'); assert.equal(siem.text, '');
  r = await admin.post('/api/forwarding/test', { ...base, tls: { servername: 'other.test', ca: ca.pem, ...mine } });
  assert.equal(r.status, 502, 'the name must fit'); assert.equal(siem.text, '');
  r = await admin.post('/api/forwarding/test', { ...base, tls: { servername: 'siem.test', ca: ca.pem, ...mine } });
  assert.equal(r.status, 200, r.text);
  r = await admin.put('/api/forwarding', { ...base, tls: { servername: 'siem.test', ca: ca.pem, ...mine } });
  assert.equal(r.body.config.framing, 'octet'); assert.equal(r.body.config.tls.key_set, true);
  assert.ok(!r.text.includes('PRIVATE KEY')); assert.ok(!(await admin.get('/api/forwarding')).text.includes('PRIVATE KEY'));
  await until(() => /forwarding\.update/.test(siem.text));
  // Every message carries its own length.
  let rest = Buffer.from(siem.text); let count = 0;
  while (rest.length) { const i = rest.indexOf(32); const n = Number(rest.subarray(0, i)); assert.ok(n > 0); assert.equal(rest[i + 1], 60); rest = rest.subarray(i + 1 + n); count += 1; }
  assert.ok(count >= 2);
  assert.equal((await admin.put('/api/forwarding', { port: siem.port })).body.config.tls.key_set, true, 'the key stays when it is not sent');
  assert.equal(fs.statSync(c.file('forwarding.json')).mode & 0o777, 0o600);
  await c.stop(); await siem.stop(); ca.stop();
});

test('forwarding: a visitor cannot write a second line or a second field', async () => {
  const siem = await collector(net.createServer); const c = await startConsole(); const admin = await c.login();
  const log = c.file('log/blocked-' + DAY + '.jsonl');
  const evil = { path: '/a\n<14>1 fake|x=1 act=allowed "]\\', host: 'a.test' };
  for (const format of ['rfc5424', 'cef', 'json']) {
    siem.text = '';
    assert.equal((await admin.put('/api/forwarding', { enabled: true, host: '127.0.0.1', port: siem.port, protocol: 'tcp', format, kinds: ['blocked'] })).status, 200);
    fs.appendFileSync(log, line(7, evil));
    await until(() => siem.text.endsWith('\n'));
    assert.equal(siem.text.trim().split('\n').length, 1, format);
    if (format === 'rfc5424') assert.match(siem.text, /path="\/a <14>1 fake\|x=1 act=allowed \\"\\\]\\\\"/);
    if (format === 'cef') { assert.match(siem.text, /CEF:0\|Aerish\|WAF\|[^|]+\|941100\|xss blocked\|10\|/); assert.match(siem.text, /request=\/a <14>1 fake\|x\\=1 act\\=allowed "\]\\\\/); }
    if (format === 'json') assert.equal(JSON.parse(siem.text).path, evil.path);
  }
  await c.stop(); await siem.stop();
});

test('forwarding: SYSLOG_HOST keeps working as before (audit trail, UDP and TCP), and wrong settings are refused', async () => {
  const got = []; const udp = dgram.createSocket('udp4').unref(); udp.on('message', (m) => got.push(String(m)));
  await new Promise((r) => udp.bind(0, '127.0.0.1', r));
  const c = await startConsole({ env: { SYSLOG_HOST: '127.0.0.1', SYSLOG_PORT: String(udp.address().port) } });
  const admin = await c.login();
  const seen = (await admin.get('/api/forwarding')).body.config; assert.equal(seen.from_env, true); assert.deepEqual(seen.kinds, ['audit']);
  await admin.post('/api/users', { username: 'x', password: 'y', role: 'viewer' });
  await admin.post('/api/users', { username: 'sari', password: 'Kebun-Melati-2026', role: 'viewer' });
  await until(() => got.some((m) => m.includes('user.create')));
  assert.match(got.find((m) => m.includes('user.create')), /^<109>1 \S+ \S+ aerish-console \d+ user\.create \[aerish@47111 .*actor="admin".*\] \{"seq":/);
  for (const [body, field] of [[{ port: 0 }, 'port'], [{ host: 'http://x' }, 'host'], [{ protocol: 'ftp' }, 'protocol'], [{ kinds: [] }, 'kinds'], [{ tls: { ca: 'abc' } }, 'tls.ca'], [{ enabled: 'yes' }, 'enabled'], [{ enabled: true, host: '' }, 'host']]) {
    const r = await admin.put('/api/forwarding', body); assert.equal(r.status, 400, JSON.stringify(body)); assert.equal(r.body.field, field);
  }
  await c.stop(); udp.close();
  const siem = await collector(net.createServer);
  const t = await startConsole({ env: { SYSLOG_HOST: '127.0.0.1', SYSLOG_PORT: String(siem.port), SYSLOG_PROTO: 'tcp' } });
  await t.login();
  await until(() => siem.text.includes('login'));
  assert.match(siem.text, /^\d+ <\d+>1 /, 'TCP from the environment keeps the length in front');
  await t.stop(); await siem.stop();
});
