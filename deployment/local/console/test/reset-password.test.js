'use strict';
const assert = require('node:assert/strict');
const { execFile } = require('node:child_process');
const fs = require('node:fs');
const path = require('node:path');
const { test } = require('node:test');
const { startConsole } = require('./helper');

const command = (c, ...args) => new Promise((resolve) => {
  execFile(process.execPath, ['server.js', ...args], { cwd: path.join(__dirname, '..'), env: c.env, timeout: 120000 }, (e, stdout, stderr) => resolve({ code: e ? e.code : 0, stdout, stderr }));
});
const PW = 'Kebun-Teratai-2026';
const entries = async (c) => c.read('audit.log').split('\n').filter(Boolean).map((l) => JSON.parse(l)).filter((e) => e.action === 'user.reset_password');

test('reset on the server: works while the Console runs, ends sessions and the pause, keeps the audit trail whole', async () => {
  const c = await startConsole({ env: { LOGIN_MAX_FAILS: '3' } });
  const admin = await c.login();
  await admin.post('/api/users', { username: 'siti', password: PW, role: 'operator' });
  const siti = await c.login('siti', PW);
  assert.equal((await siti.get('/api/sites')).status, 200);
  for (let i = 0; i < 4; i += 1) await c.login('siti', 'salah-' + i);
  assert.notEqual((await (await c.login('siti', PW)).get('/api/sites')).status, 200, 'the pause must be running');

  const r = await command(c, '--reset-password', 'siti');
  assert.equal(r.code, 0, r.stderr);
  assert.match(r.stdout, /^[a-z0-9]{5}(-[a-z0-9]{5}){3}\n$/);
  assert.equal((await siti.get('/api/sites')).status, 401);
  assert.equal((await admin.get('/api/sites')).status, 200, 'other people stay signed in');
  const again = await c.login('siti', r.stdout.trim());
  const refused = await again.get('/api/sites');
  assert.equal(refused.status, 403, refused.text); // must choose a new password first
  assert.notEqual((await (await c.login('siti', PW)).get('/api/account')).status, 200);
  const [e, more] = await entries(c);
  assert.deepEqual([e.actor, e.target, e.result, more], ['server', 'siti', 'ok', undefined]);
  assert.equal((await admin.get('/api/audit/verify')).body.ok, true);
  const everything = c.output + fs.readdirSync(c.dir + '/data').filter((f) => fs.statSync(c.file(f)).isFile()).map((f) => fs.readFileSync(c.file(f), 'utf8')).join('');
  assert.ok(!everything.includes(r.stdout.trim()), 'the password is nowhere else');
  await c.stop();
});

test('reset while the Console is stopped counts from the next start; --reset-mfa removes the second step', async () => {
  const secret = 'JBSWY3DPEHPK3PXP';
  const c = await startConsole();
  await c.restart(async () => {
    const cfg = c.read('console-auth.json');
    cfg.users.admin.mfa = { enabled: true, secret, recovery_codes: [] };
    fs.writeFileSync(c.file('console-auth.json'), JSON.stringify(cfg));
    c.first = await command(c, '--reset-password', 'admin');
  });
  assert.equal(c.first.code, 0, c.first.stderr);
  assert.equal((await (await c.login('admin', c.first.stdout.trim())).get('/api/account')).status, 401, 'the second step stays');
  const r = await command(c, '--reset-mfa', '--reset-password', 'admin');
  assert.equal((await (await c.login('admin', r.stdout.trim())).get('/api/account')).status, 200);
  assert.equal((await (await c.login()).get('/api/account')).status, 401, 'CONSOLE_PASSWORD no longer opens this account');
  assert.deepEqual((await entries(c)).map((e) => /second step/.test(e.detail)), [false, true]);
  await c.stop();
});

test('reset is refused for an unknown, an office and a disabled account', async () => {
  const c = await startConsole();
  await c.restart(() => {
    const cfg = c.read('console-auth.json');
    cfg.users.kantor = { role: 'viewer', source: 'oidc', external_id: '1' }; cfg.users.mati = { role: 'viewer', disabled: true };
    fs.writeFileSync(c.file('console-auth.json'), JSON.stringify(cfg));
  });
  for (const [args, text] of [[['tidakada'], /no account/], [['kantor'], /office/], [['mati'], /turned off/], [[], /--reset-password/], [['__proto__'], /no account/]]) {
    const r = await command(c, '--reset-password', ...args);
    assert.deepEqual([r.code, r.stdout], [1, ''], args.join()); assert.match(r.stderr, text);
  }
  await c.stop();
});
