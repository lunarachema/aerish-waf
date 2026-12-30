'use strict';
// A disk that is full: nobody is locked out, everybody hears why nothing is saved, and the audit
// trail is whole afterwards.
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const test = require('node:test');
const { startConsole } = require('./helper');

const HOME = fs.mkdtempSync(path.join(os.tmpdir(), 'aerish-full-disk-'));
test.after(() => fs.rmSync(HOME, { recursive: true, force: true }));
const FLAG = path.join(HOME, 'full'); const STUB = path.join(HOME, 'disk.js');
// "files": no new file finds room, but a line still fits into the last block of an old one.
// "all": of a line only the first half does.
fs.writeFileSync(STUB, `const fs = require('fs'); const { writeFileSync, writeSync } = fs;
const how = () => { try { return fs.readFileSync(${JSON.stringify(FLAG)}, 'utf8'); } catch (_) { return ''; } };
const full = () => Object.assign(new Error('ENOSPC: no space left on device, write'), { code: 'ENOSPC' });
fs.writeFileSync = (...a) => { if (how()) throw full(); return writeFileSync(...a); };
fs.writeSync = (fd, data, ...more) => (how() === 'all' ? writeSync(fd, data.subarray(0, data.length >> 1)) : writeSync(fd, data, ...more));`);
const disk = (how) => (how ? fs.writeFileSync(FLAG, how) : fs.rmSync(FLAG, { force: true }));
test.afterEach(() => disk(''));
const start = () => startConsole({ env: { NODE_OPTIONS: '--require ' + STUB } });
const site = (domain) => ({ domain, origins: [{ scheme: 'http', host: '127.0.0.1', port: 80 }], tls: 'off', mode: 'block' });
const trail = (c) => fs.readFileSync(c.file('audit.log'), 'utf8').trim().split('\n').map((l) => JSON.parse(l));
const checked = async (cl) => (await cl.get('/api/audit/verify')).body.integrity;

function totp(secret, shift) {
  let bits = ''; for (const ch of secret) bits += 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'.indexOf(ch).toString(2).padStart(5, '0');
  const n = Buffer.alloc(8); n.writeBigUInt64BE(BigInt(Math.floor(Date.now() / 30000) + shift));
  const h = crypto.createHmac('sha1', Buffer.from(bits.match(/.{8}/g).map((b) => parseInt(b, 2)))).update(n).digest(); const at = h[19] & 15;
  return String((h.readUInt32BE(at) & 0x7fffffff) % 1000000).padStart(6, '0');
}

test('with a full disk people can sign in, and a change that cannot be saved says why', async () => {
  const c = await start(); const admin = await c.login(); disk('all');
  const again = await c.login(); assert.equal(again.loginResponse.status, 303, again.loginResponse.text.slice(0, 300));
  assert.equal((await again.get('/api/me')).status, 200);
  const r = await again.post('/api/sites', site('a.test')); assert.equal(r.status, 507, r.text); assert.equal(r.body.code, 'disk_full'); assert.match(r.body.error, /disk of this server is full/);
  assert.equal((await c.login('admin', 'wrong')).loginResponse.status, 401);
  await c.restart(); const later = await c.login(); assert.equal(later.loginResponse.status, 303, 'after a restart with a full disk');
  disk('');
  assert.equal((await later.post('/api/sites', site('a.test'))).status, 201);
  assert.equal((await admin.get('/api/me')).status, 200, 'the session from before');
  const seen = await checked(later); assert.equal(seen.ok, true, JSON.stringify(seen)); assert.deepEqual(trail(c).map((e) => e.seq), trail(c).map((_, i) => i + 1));
  await c.stop();
});

test('the second step works with a full disk, but a code still works only once', async () => {
  const c = await start(); const admin = await c.login(); const { secret } = (await admin.post('/api/mfa/setup')).body;
  const { recovery_codes: recovery } = (await admin.post('/api/mfa/enable', { code: totp(secret, -1) })).body; assert.ok(recovery);
  const code = totp(secret, 1); const send = async (value) => { const cl = await c.login(); return cl.request('POST', '/login', { form: { totp: value } }); };
  disk('all');
  assert.equal((await send(code)).status, 303);
  assert.equal((await send(code)).status, 401, 'the same code a second time');
  const r = await send(recovery[0]); assert.equal(r.status, 507, 'it would work again after a restart'); assert.match(r.text, /disk of this server is full/);
  disk(''); assert.equal((await send(recovery[0])).status, 303);
  await c.stop();
});

test('entries for which the control record found no room are not reported as missing after a restart', async () => {
  const c = await start(); const admin = await c.login(); await admin.post('/api/sites', site('a.test'));
  const before = c.read('audit-anchor.json').seq; disk('files');
  for (let i = 0; i < 3; i += 1) await c.login('admin', 'wrong');
  assert.equal(c.read('audit-anchor.json').seq, before); assert.equal(trail(c).at(-1).seq, before + 3);
  disk(''); await c.restart();
  const later = await c.login(); const seen = await checked(later); assert.equal(seen.ok, true, JSON.stringify(seen));
  const note = trail(c).find((e) => e.action === 'audit.anchor_behind'); assert.match(note.detail, new RegExp('entries ' + (before + 1) + ' to ' + (before + 3)));
  // The same with a line that was not finished when the power went.
  await c.restart(() => fs.appendFileSync(c.file('audit.log'), '{"seq":99,"ts":"20'));
  assert.equal((await checked(await c.login())).ok, true);
  // Entries that do not continue the chain, or that are gone, are still told.
  const good = fs.readFileSync(c.file('audit.log'), 'utf8'); const lines = good.trim().split('\n'); const last = JSON.parse(lines.at(-1));
  await c.restart(() => fs.writeFileSync(c.file('audit.log'), good + JSON.stringify({ ...last, seq: last.seq + 1, prev: 'x' }) + '\n' + JSON.stringify({ ...last, seq: last.seq + 2 }) + '\n'));
  assert.equal((await checked(await c.login())).ok, false, 'forged entries');
  await c.restart(() => fs.writeFileSync(c.file('audit.log'), lines.slice(0, -2).join('\n') + '\n'));
  assert.equal((await checked(await c.login())).ok, false, 'missing entries');
  await c.stop();
});
