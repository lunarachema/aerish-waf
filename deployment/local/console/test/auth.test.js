'use strict';
// Signing in, the second step, limits, sessions, accounts, tokens and wall-screen links.
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const http = require('node:http');
const test = require('node:test');
const { startConsole } = require('./helper');
const { startLdap, startOidc } = require('./sso-stubs');
const { until } = require('./stubs');

const PW = 'Kebun-Melati-2026';
// Independent of the Console's own code (RFC 6238).
function totp(secret, shift = 0) {
  let bits = ''; for (const ch of secret) bits += 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'.indexOf(ch).toString(2).padStart(5, '0');
  const key = Buffer.from(bits.match(/.{8}/g).map((b) => parseInt(b, 2)));
  const n = Buffer.alloc(8); n.writeBigUInt64BE(BigInt(Math.floor(Date.now() / 30000) + shift));
  const h = crypto.createHmac('sha1', key).update(n).digest(); const at = h[19] & 15;
  return String((h.readUInt32BE(at) & 0x7fffffff) % 1000000).padStart(6, '0');
}
async function turnOnMfa(client) {
  const { secret } = (await client.post('/api/mfa/setup')).body;
  const r = await client.post('/api/mfa/enable', { code: totp(secret) }); assert.equal(r.status, 200, r.text);
  return { secret, recovery: r.body.recovery_codes };
}
const isIn = async (cl) => (await cl.get('/api/me')).status === 200;
const form = (cl, f, o) => cl.request('POST', '/login', { form: f, ...o });
const audit = (c) => fs.readFileSync(c.file('audit.log'), 'utf8').trim().split('\n').map((l) => JSON.parse(l));

test('second step: a code works once, recovery codes work on the sign-in page and once', async () => {
  const c = await startConsole(); const admin = await c.login(); const { secret, recovery } = await turnOnMfa(admin);
  assert.equal(recovery.length, 10);
  const cl = await c.login(); assert.equal(cl.loginResponse.status, 200); assert.equal(await isIn(cl), false, 'the password alone is not enough');
  const input = cl.loginResponse.text.match(/<input[^>]*name="totp"[^>]*>/)[0];
  assert.ok(!/inputmode="numeric"|pattern=/.test(input) && Number(input.match(/maxlength="(\d+)"/)[1]) >= recovery[0].length, input);
  assert.equal((await form(cl, { totp: recovery[0].toUpperCase() })).status, 303); assert.ok(await isIn(cl));
  const again = await c.login(); assert.equal((await form(again, { totp: recovery[0] })).status, 401, 'a recovery code works once');
  const code = totp(secret, 1);
  const one = await c.login(); assert.equal((await form(one, { totp: code })).status, 303);
  const two = await c.login(); const r = await form(two, { totp: code }); assert.equal(r.status, 401, 'a code works once'); assert.match(r.text, /already used/);
  assert.equal((await one.get('/api/mfa/status')).body.recovery_codes_remaining, 9);
  await c.stop();
});

test('directory sign-in: second step applies, groups give the role, a local account is never taken over', async () => {
  const dir = await startLdap({ siti: { password: 'rahasia', groups: ['CN=WAF Admins,OU=Groups,DC=x'] }, admin: { password: 'rahasia', groups: ['CN=WAF Admins,OU=Groups,DC=x'] }, tono: { password: 'rahasia', groups: [] } });
  const c = await startConsole(); const admin = await c.login();
  const set = await admin.put('/api/sso/config', { ldap: { enabled: true, url: dir.url, bind_dn_template: 'uid=%s,ou=people,dc=x', role_map: { 'WAF Admins': 'admin' }, default_role: 'viewer' } });
  assert.equal(set.status, 200, set.text); assert.equal(set.body.warnings[0].code, 'ldap_plain');
  const siti = await c.login('siti', 'rahasia'); assert.equal((await siti.get('/api/me')).body.role, 'admin');
  assert.equal((await (await c.login('tono', 'rahasia')).get('/api/me')).body.role, 'viewer');
  assert.equal(await isIn(await c.login('siti', '')), false, 'an empty password is an anonymous bind, not a sign-in');
  assert.equal(await isIn(await c.login('admin', 'rahasia')), false, 'the directory cannot open the local administrator');
  assert.equal(await isIn(await c.login('siti,ou=x', 'rahasia')), false);
  const { secret } = await turnOnMfa(siti);
  const next = await c.login('siti', 'rahasia'); assert.equal(await isIn(next), false, 'the directory password alone is not enough');
  assert.equal((await form(next, { totp: totp(secret, 1) })).status, 303); assert.ok(await isIn(next));
  const users = (await admin.get('/api/users')).body.users; assert.equal(users.find((u) => u.username === 'siti').source, 'ldap'); assert.ok(users.find((u) => u.username === 'siti').last_login_at);
  assert.equal((await siti.post('/api/account/password', { current: 'rahasia', new: PW })).body.code, 'external_account');
  await c.stop(); await dir.stop();
});

test('office sign-in (OpenID Connect): second step applies, names and forged tokens open nothing', async () => {
  const idp = await startOidc(); const c = await startConsole(); const admin = await c.login();
  assert.equal((await admin.put('/api/sso/config', { oidc: { enabled: true, issuer: idp.issuer, client_id: 'waf', client_secret: 's3cret-value', redirect_uri: 'http://127.0.0.1/auth/sso/callback', role_map: { ops: 'operator' } } })).status, 200);
  assert.ok(!(await admin.get('/api/sso/config')).text.includes('s3cret-value'));
  const sso = async (person, forge) => { idp.person = person; idp.forge = forge || null; const cl = c.client(); const go = await cl.get('/auth/sso/login'); cl.back = await cl.get(idp.approve(go.headers.location)); return cl; };
  const rina = await sso({ sub: 'r1', preferred_username: 'rina', groups: ['ops'] }); assert.equal(rina.back.status, 303, rina.back.text.slice(0, 300)); assert.equal((await rina.get('/api/me')).body.role, 'operator');
  const taken = await sso({ sub: 'evil', preferred_username: 'admin', groups: ['ops'] }); assert.equal(taken.back.status, 403); assert.equal(await isIn(taken), false);
  assert.equal(await isIn(await sso({ sub: 'evil', preferred_username: 'rina' })), false, 'the same name with another id is another person');
  const { secret } = await turnOnMfa(rina);
  const second = await sso({ sub: 'r1', preferred_username: 'rina', groups: ['ops'] }); assert.equal(second.back.status, 200); assert.equal(await isIn(second), false);
  assert.equal((await form(second, { totp: totp(secret, 1) })).status, 303);
  const forged = {
    none: (h, cl) => ({ header: { alg: 'none' }, claims: cl, sign: () => '' }),
    'HMAC with the public key': (h, cl, jwk) => ({ header: { alg: 'HS256', kid: 'k1' }, claims: cl, sign: (t) => crypto.createHmac('sha256', crypto.createPublicKey({ key: jwk, format: 'jwk' }).export({ type: 'spki', format: 'pem' })).update(t).digest('base64url') }),
    'wrong signature': (h, cl) => ({ sign: () => Buffer.alloc(256).toString('base64url'), claims: cl }),
    audience: (h, cl) => ({ claims: { ...cl, aud: 'other' } }), issuer: (h, cl) => ({ claims: { ...cl, iss: 'http://x' } }), expired: (h, cl) => ({ claims: { ...cl, exp: 1 } }), nonce: (h, cl) => ({ claims: { ...cl, nonce: 'x' } }),
  };
  for (const [name, forge] of Object.entries(forged)) { const cl = await sso({ sub: 'n1', preferred_username: 'nina' }, forge); assert.equal(cl.back.status, 401, name); assert.equal(await isIn(cl), false, name); }
  const cl = c.client(); await cl.get('/auth/sso/login'); assert.equal((await cl.get('/auth/sso/callback?code=x&state=y')).status, 400);
  await c.stop(); await idp.stop();
});

test('limits: parallel guesses and invented X-Forwarded-For addresses do not help; a known browser is not locked out', async () => {
  const c = await startConsole({ env: { LOGIN_MAX_FAILS: '5' } }); const known = await c.login();
  const guess = (i) => c.client().request('POST', '/login', { form: { user: 'admin', password: 'salah' + i }, headers: { 'X-Forwarded-For': '198.51.100.' + i } });
  const all = await Promise.all(Array.from({ length: 20 }, (_, i) => guess(i)));
  const checked = all.filter((r) => r.status === 401).length; assert.ok(checked <= 5, checked + ' guesses were checked');
  const right = await c.login(); assert.equal(right.loginResponse.status, 429); assert.ok(Number(right.loginResponse.headers['retry-after']) > 0);
  delete known.jar[Object.keys(known.jar).find((k) => /session/.test(k))];
  assert.equal((await form(known, { user: 'admin', password: c.password })).status, 303, 'the browser that signed in before still can');
  await c.restart(); assert.equal((await c.login()).loginResponse.status, 429, 'a restart does not reset the limit');
  await c.stop();
});

test('sessions end at once: sign out, role change, new password, disabled, deleted; GET /logout does nothing', async () => {
  const c = await startConsole(); const admin = await c.login();
  const make = (username, role = 'admin') => admin.post('/api/users', { username, password: PW, role });
  assert.equal((await make('wati')).status, 201);
  const wati = await c.login('wati', PW); const copy = c.client(); copy.jar = { ...wati.jar };
  const session = { ...wati.jar };
  await copy.get('/logout'); assert.ok(await isIn(wati), 'a link on another page cannot sign anybody out');
  assert.equal((await wati.request('POST', '/logout')).status, 303); assert.equal(await isIn(copy), false, 'the old cookie is worthless');
  await copy.post('/api/sites', {}, { headers: { Cookie: Object.entries(session).map(([k, v]) => k + '=' + v).join('; '), 'Sec-Fetch-Site': 'cross-site' } });
  assert.equal(audit(c).pop().action, 'console.csrf_blocked'); assert.equal(audit(c).pop().actor, 'anonymous', 'an ended session names nobody');
  let w = await c.login('wati', PW);
  assert.equal((await admin.patch('/api/users/wati', { role: 'viewer' })).status, 200); assert.equal((await w.get('/api/users')).status, 403, 'the new role counts at once');
  assert.equal((await admin.patch('/api/users/wati', { password: 'Kebun-Teratai-77' })).status, 200); assert.equal(await isIn(w), false);
  w = await c.login('wati', 'Kebun-Teratai-77'); assert.ok(await isIn(w));
  await admin.patch('/api/users/wati', { disabled: true }); assert.equal(await isIn(w), false); assert.equal(await isIn(await c.login('wati', 'Kebun-Teratai-77')), false);
  await admin.patch('/api/users/wati', { disabled: false }); w = await c.login('wati', 'Kebun-Teratai-77'); assert.ok(await isIn(w));
  assert.equal((await admin.del('/api/users/wati')).status, 200); assert.equal(await isIn(w), false);
  assert.equal((await admin.del('/api/users/admin')).status, 409); assert.equal((await admin.patch('/api/users/admin', { role: 'viewer' })).body.code, 'last_admin');
  // Own sessions
  const second = await c.login(); const mine = (await admin.get('/api/account/sessions')).body; assert.equal(mine.sessions.length, 2); assert.equal(mine.sessions.filter((s) => s.current).length, 1);
  await make('lain', 'viewer'); const lain = await c.login('lain', PW);
  assert.equal((await lain.del('/api/account/sessions/' + mine.current_jti)).status, 404, 'only your own sessions');
  assert.equal((await admin.del('/api/account/sessions/' + mine.sessions.find((s) => !s.current).jti)).status, 200); assert.equal(await isIn(second), false);
  const third = await c.login(); assert.equal((await admin.post('/api/account/password', { current: 'salah', new: PW })).body.field, 'current');
  assert.equal((await admin.post('/api/account/password', { current: c.password, new: PW })).status, 200); assert.equal(await isIn(third), false); assert.ok(await isIn(admin));
  assert.ok(await isIn(await c.login('admin', PW))); assert.equal(await isIn(await c.login()), false);
  await c.stop();
});

test('a person with a temporary password or without the required second step gets no further than their own account', async () => {
  const c = await startConsole(); const admin = await c.login();
  await admin.post('/api/users', { username: 'baru', password: PW, role: 'admin', must_change: true });
  const baru = await c.login('baru', PW);
  assert.equal((await baru.get('/api/me')).body.must, 'password'); assert.equal((await baru.get('/api/users')).body.code, 'must_password'); assert.equal((await baru.get('/monitoring/api/stats')).status, 403);
  assert.equal((await baru.get('/')).headers.location, '/security'); assert.equal((await baru.get('/security')).status, 200);
  assert.equal((await baru.post('/api/account/password', { current: PW, new: 'Kebun-Teratai-77' })).status, 200); assert.equal((await baru.get('/api/users')).status, 200);
  await turnOnMfa(admin); assert.equal((await admin.put('/api/settings', { require_mfa: true })).status, 200);
  assert.equal((await baru.get('/api/sites')).body.code, 'must_mfa'); await turnOnMfa(baru); assert.equal((await baru.get('/api/sites')).status, 200);
  assert.equal((await baru.post('/api/mfa/disable', { code: '000000' })).body.code, 'mfa_required');
  await c.stop();
});

test('Console address list: wrong or empty input changes nothing, nobody locks themselves out', async () => {
  const c = await startConsole(); const admin = await c.login(); const url = '/api/console-access';
  for (const body of [{}, { ip_allowlist: '127.0.0.1' }, { ip_allowlist: ['127.0.0.1', 'bukan-ip'] }, { allowlist: ['127.0.0.1'] }]) assert.equal((await admin.put(url, body)).status, 400, JSON.stringify(body));
  assert.equal((await admin.put(url, { ip_allowlist: ['198.51.100.0/24'] })).body.code, 'locks_you_out');
  assert.deepEqual((await admin.get(url)).body.ip_allowlist, []);
  assert.equal((await admin.put(url, { ip_allowlist: ['127.0.0.0/8', '198.51.100.7'] })).status, 200);
  assert.equal((await admin.put(url, {})).status, 400); assert.equal((await admin.get(url)).body.ip_allowlist.length, 2);
  assert.equal((await admin.put(url, { ip_allowlist: [] })).body.code, 'confirm_needed');
  assert.equal((await admin.put(url, { ip_allowlist: [], confirm: true })).status, 200);
  await c.stop();
  const d = await startConsole({ files: { 'console-access.json': { ip_allowlist: ['198.51.100.7'] } }, env: {} });
  assert.equal((await d.client().get('/login', { headers: { 'X-Forwarded-For': '198.51.100.7' } })).status, 403, 'an invented address opens nothing'); await d.stop();
  const p = await startConsole({ files: { 'console-access.json': { ip_allowlist: ['198.51.100.7'] } }, env: { CONSOLE_TRUSTED_PROXIES: '127.0.0.1' } });
  assert.equal((await p.client().get('/login', { headers: { 'X-Forwarded-For': '198.51.100.7' } })).status, 200); assert.equal((await p.client().get('/login')).status, 403); await p.stop();
});

test('audit trail: strangers cannot push entries out, the check finds changes, removed lines and a replaced file; search and export', async () => {
  const c = await startConsole({ env: { LOGIN_MAX_FAILS: '1000', AUDIT_MAX_BYTES: '65536' } }); const admin = await c.login(); const secretText = 'rahasia-diketik-di-kolom-nama';
  const n = audit(c).length;
  for (let i = 0; i < 40; i += 1) await form(c.client(), { user: secretText, password: 'x' + i });
  const all = async () => (await admin.get('/api/audit?limit=5000')).body.entries;
  assert.ok((await all()).length - n < 12, 'a flood is summarised'); assert.ok(!JSON.stringify(await all()).includes(secretText));
  for (let i = 0; i < 25; i += 1) await admin.post('/api/users', { username: 'u' + i, password: PW, role: 'viewer' });
  for (let i = 0; i < 220; i += 1) await admin.put('/api/settings', { org_name: 'PT Contoh ' + i });
  assert.ok(fs.readdirSync(c.file('data/')).filter((f) => /^audit/.test(f) && !/anchor/.test(f)).length > 1, 'older entries move to archive files');
  assert.equal((await all()).filter((e) => e.action === 'user.create').length, 25, 'nothing was lost');
  assert.equal((await admin.get('/api/audit/verify')).body.integrity.ok, true);
  const page = (await admin.get('/api/audit?action=user.create&limit=10')).body; assert.equal(page.entries.length, 10);
  const next = (await admin.get('/api/audit?action=user.create&limit=100&cursor=' + page.next_cursor)).body; assert.equal(next.entries.length, 15); assert.equal(next.next_cursor, null);
  assert.ok((await admin.get('/api/audit?result=fail')).body.entries.every((e) => e.result !== 'ok')); assert.equal((await admin.get('/api/audit?q=u13')).body.entries[0].target, 'u13');
  assert.equal((await admin.get('/api/audit?from=2020-01-01&to=2020-01-02')).body.entries.length, 0); assert.equal((await admin.get('/api/audit?from=kemarin')).status, 400);
  const csv = await admin.get('/api/audit?format=csv'); assert.match(csv.headers['content-type'], /text\/csv/); assert.equal(csv.text.charCodeAt(0), 0xfeff);
  const good = fs.readFileSync(c.file('audit.log'), 'utf8'); const lines = good.trim().split('\n');
  const broken = async (text, code) => { fs.writeFileSync(c.file('audit.log'), text); const r = (await admin.get('/api/audit/verify')).body.integrity; assert.equal(r.ok, false, code); assert.equal(r.problem.code, code); fs.writeFileSync(c.file('audit.log'), good); };
  await broken(good.replace(/"actor":"admin"/, '"actor":"orang"'), 'changed'); await broken(lines.slice(0, -1).join('\n') + '\n', 'end_missing'); await broken(lines.filter((_, i) => i !== 1).join('\n') + '\n', 'gap');
  await c.stop();
});

test('start: example secrets are refused, without a password a one-time one is made', async () => {
  for (const env of [{ CONSOLE_SECRET: 'change-me-openssl-rand-hex-32' }, { CONSOLE_SECRET: 'short' }, { CONSOLE_PASSWORD: 'aerish-admin' }]) {
    await assert.rejects(startConsole({ env }), /Not started/, JSON.stringify(env));
  }
  const c = await startConsole({ env: { CONSOLE_PASSWORD: '', CONSOLE_SECRET: '' } });
  const once = c.output.match(/one-time password (\S+)/)[1];
  const cl = await c.login('admin', once); assert.equal((await cl.get('/api/me')).body.must, 'password'); assert.equal(await isIn(await c.login('admin', 'aerish-admin')), false);
  assert.ok(!JSON.stringify(audit(c)).includes(once));
  await c.restart(); assert.ok(await isIn(cl), 'the generated signing key is kept'); assert.equal(c.output.match(/one-time password/g).length, 1);
  await c.stop();
});

test('API tokens: role, expiry and removal count at once; never for the own account', async () => {
  const c = await startConsole(); const admin = await c.login();
  const t = (await admin.post('/api/tokens', { name: 'Pantau', role: 'viewer' })).body; const o = { headers: { Authorization: 'Bearer ' + t.token } }; const cl = c.client();
  assert.equal((await cl.get('/api/sites', o)).status, 200); assert.equal((await cl.post('/api/sites', {}, o)).status, 403); assert.equal((await cl.get('/api/account/sessions', o)).status, 403);
  assert.ok(!fs.readFileSync(c.file('api-tokens.json'), 'utf8').includes(t.token.split('_')[2])); assert.equal((await admin.post('/api/tokens', { name: 'x', role: 'viewer', ttl_days: -1 })).body.field, 'ttl_days');
  await admin.del('/api/tokens/' + t.id); assert.equal((await cl.get('/api/sites', o)).status, 401);
  await c.stop();
});

test('wall-screen link: opens the monitoring screen and its data only, until the link is deleted', async () => {
  const seen = []; const up = http.createServer((req, res) => { seen.push(req.url); res.writeHead(200, { 'Content-Type': 'application/json' }); res.end('{"up":true}'); });
  await new Promise((r) => up.listen(0, '127.0.0.1', r)); up.unref();
  const c = await startConsole({ env: { DASHBOARD_UPSTREAM: 'http://127.0.0.1:' + up.address().port } }); const admin = await c.login();
  assert.equal((await c.client().get('/monitoring/api/stats')).status, 401); assert.equal((await c.client().get('/monitoring/api/stats')).body.code, 'signed_out');
  const made = await admin.post('/api/tv-links', { name: 'Ruang kontrol' }); assert.equal(made.status, 201); const key = made.body.url.split('key=')[1];
  assert.ok(!fs.readFileSync(c.file('tv-links.json'), 'utf8').includes(key)); assert.ok(!(await admin.get('/api/tv-links')).text.includes(key));
  const tv = c.client(); const open = await tv.get(made.body.url);
  assert.equal(open.headers.location, '/monitoring/tv'); assert.match(open.headers['set-cookie'][0], /HttpOnly; SameSite=Lax; Path=\/monitoring; Max-Age=34560000/);
  assert.equal((await tv.get('/monitoring/api/stats?range=1h')).body.up, true); assert.equal((await tv.get('/monitoring/api/events')).status, 200); assert.notEqual((await tv.get('/monitoring/tv')).status, 302);
  for (const u of ['/api/me', '/api/sites', '/monitoring/api/other', '/monitoring/api/stats/../other']) assert.equal((await tv.get(u)).status, 401, u);
  assert.match((await tv.get('/monitoring')).headers.location, /^\/login/); assert.equal((await tv.post('/monitoring/api/stats')).status, 401); assert.equal((await tv.get('/monitoring/tv?key=salah')).headers.location, '/monitoring/tv');
  assert.ok((await admin.get('/api/tv-links')).body.links[0].last_used_at);
  assert.equal((await admin.del('/api/tv-links/' + made.body.id)).status, 200); assert.equal((await tv.get('/monitoring/api/stats')).status, 401);
  const token = (await admin.post('/api/tokens', { name: 'ci', role: 'admin' })).body.token; assert.equal((await c.client().post('/api/tv-links', { name: 'x' }, { headers: { Authorization: 'Bearer ' + token } })).status, 403);
  assert.deepEqual(audit(c).filter((e) => e.action.startsWith('tv.')).map((e) => e.action), ['tv.create', 'tv.revoke']); assert.ok(!c.output.includes(key));
  assert.deepEqual(seen, ['/api/stats?range=1h', '/api/events']);
  await c.stop(); up.close();
});

// console-6: with a public provider everybody with an account there could read all sites and the audit trail.
test('office sign-in: without a group nobody gets in unless an administrator chose a role for everybody', async () => {
  const idp = await startOidc(); const c = await startConsole(); const admin = await c.login();
  const put = async (oidc) => { const r = await admin.put('/api/sso/config', { oidc }); assert.equal(r.status, 200, r.text); return r.body.warnings.map((w) => w.code); };
  const sso = async (person) => { idp.person = person; const cl = c.client(); const go = await cl.get('/auth/sso/login'); cl.back = await cl.get(idp.approve(go.headers.location)); return cl; };
  const names = async () => (await admin.get('/api/users')).body.users.map((u) => u.username).sort();
  assert.equal((await admin.get('/api/sso/config')).body.config.oidc.default_role, 'none');
  assert.deepEqual(await put({ enabled: true, issuer: idp.issuer, client_id: 'waf', client_secret: 'x', redirect_uri: 'http://127.0.0.1/auth/sso/callback' }), ['oidc_plain', 'oidc_nobody']);
  assert.deepEqual(await put({ role_map: { 'waf-admins': 'admin' } }), ['oidc_plain']);
  const stranger = await sso({ sub: 's9', preferred_username: 'stranger', groups: ['some-other-department'] });
  assert.equal(stranger.back.status, 403); assert.match(stranger.back.text, /Your account has no access here/); assert.equal(await isIn(stranger), false);
  assert.deepEqual(await names(), ['admin'], 'nothing is stored about somebody without access');
  const audit = (await admin.get('/api/audit?limit=5')).body.entries.find((e) => e.action === 'auth.login' && e.result === 'fail'); assert.equal(audit.detail, 'via=oidc no role');
  // In with the group, out again without it; a role given by hand stays.
  const rina = { sub: 'r1', preferred_username: 'rina' };
  assert.equal((await (await sso({ ...rina, groups: ['waf-admins'] })).get('/api/me')).body.role, 'admin');
  assert.equal((await sso(rina)).back.status, 403); assert.deepEqual(await names(), ['admin', 'rina']);
  assert.equal((await admin.patch('/api/users/rina', { role: 'operator' })).status, 200);
  assert.equal((await (await sso(rina)).get('/api/me')).body.role, 'operator');
  // A role for everybody, limited to the people of one domain. An address nobody confirmed does not count.
  assert.deepEqual(await put({ default_role: 'viewer' }), ['oidc_plain', 'oidc_everybody']);
  assert.deepEqual(await put({ allowed_domains: '@Kantor.test, kantor.test' }), ['oidc_plain']);
  assert.deepEqual((await admin.get('/api/sso/config')).body.config.oidc.allowed_domains, ['kantor.test']);
  const who = { sub: 'd1', preferred_username: 'dian', email: 'dian@kantor.test' };
  for (const [person, status] of [[who, 403], [{ ...who, email_verified: false }, 403], [{ ...who, email: 'dian@kantor.test.jahat.test', email_verified: true }, 403], [{ ...who, email: '', email_verified: true }, 403], [{ ...who, email_verified: true }, 303]]) assert.equal((await sso(person)).back.status, status, JSON.stringify(person));
  for (const [field, value] of [['default_role', 'siapa'], ['allowed_domains', ['a b']], ['allowed_domains', 'kantor']]) { const r = await admin.put('/api/sso/config', { oidc: { [field]: value } }); assert.deepEqual([r.status, r.body.field], [400, 'oidc.' + field]); }
  await c.stop(); await idp.stop();
});

test('office sign-in: a sign-in that was on before goes on letting everybody in as a viewer', async () => {
  const oidc = { enabled: true, issuer: 'https://idp.test', client_id: 'waf', client_secret: 'x', redirect_uri: 'https://waf.test/auth/sso/callback', scopes: 'openid', role_claim: 'groups', role_map: {}, default_role: 'viewer' };
  const roles = async (c) => { const { oidc: o, ldap: l } = (await (await c.login()).get('/api/sso/config')).body.config; return [o.default_role, l.default_role]; };
  // Stored by an older version, which also wrote a role for the part that was never set up.
  const c = await startConsole({ files: { 'sso-config.json': { oidc, ldap: { enabled: false, url: '', default_role: 'viewer' } } } }); assert.deepEqual(await roles(c), ['viewer', 'none']);
  await c.restart(() => { const { default_role: _, ...rest } = oidc; fs.writeFileSync(c.file('sso-config.json'), JSON.stringify({ oidc: rest })); }); assert.deepEqual(await roles(c), ['viewer', 'none']);
  await c.stop();
  const e = await startConsole({ env: { OIDC_ENABLED: 'true', OIDC_ISSUER: 'https://idp.test', OIDC_CLIENT_ID: 'waf', OIDC_REDIRECT_URI: 'https://waf.test/auth/sso/callback', LDAP_DEFAULT_ROLE: 'operator' } });
  assert.deepEqual(await roles(e), ['viewer', 'none'], 'the directory is not set up'); await e.stop();
});

// console-11: the page never shows the secret, so it must not be sent to a server somebody else chose.
test('office sign-in: another address of the service needs the client secret again', async () => {
  const c = await startConsole(); const admin = await c.login();
  const put = async (oidc) => { const r = await admin.put('/api/sso/config', { oidc }); return [r.status, r.body.field || c.read('sso-config.json').oidc.client_secret]; };
  assert.deepEqual(await put({ issuer: 'https://idp.test/realms/a', client_id: 'waf', client_secret: 'rahasia-1' }), [200, 'rahasia-1']);
  assert.deepEqual(await put({ issuer: 'https://idp.test/realms/b' }), [200, 'rahasia-1']); assert.deepEqual(await put({ client_id: 'waf-2' }), [200, 'rahasia-1']);
  for (const issuer of ['https://lain.test/realms/b', 'http://idp.test/realms/b', 'https://idp.test:8443/realms/b']) for (const secret of [{}, { client_secret: '' }, { client_secret: '********' }]) assert.deepEqual(await put({ issuer, ...secret }), [400, 'oidc.client_secret'], issuer);
  assert.equal(c.read('sso-config.json').oidc.issuer, 'https://idp.test/realms/b', 'nothing was stored');
  assert.deepEqual(await put({ issuer: 'https://lain.test', client_secret: 'rahasia-2' }), [200, 'rahasia-2']);
  assert.deepEqual(await put({ issuer: '' }), [200, ''], 'without an address the secret is gone too');
  await c.stop();
});

// console-7: it changed the prototype of every object, and the Console answered 500 until a restart.
test('a body with the name __proto__ is refused, whatever it is sent to', async () => {
  const c = await startConsole(); const admin = await c.login();
  const send = (body) => admin.request('PUT', '/api/sso/config', { body, headers: { 'Content-Type': 'application/json' } });
  for (const body of ['{"__proto__":{"hasOwnProperty":1}}', '{"oidc":{"role_map":{"__proto__":"admin"}}}', '{"\\u005f_proto__":{"hasOwnProperty":1}}', '{"a":[{"\\u005f\\u005fproto\\u005f\\u005f":1}]}']) {
    const r = await send(body); assert.deepEqual([r.status, r.body.code], [400, 'bad_name'], body);
  }
  assert.deepEqual([(await send('{"constructor":{"prototype":{"x":1}}}')).status, (await send('{"toString":{"x":1}}')).status], [400, 400]);
  assert.equal((await admin.put('/api/settings', { org_name: '__proto__' })).status, 200, 'as a text it is harmless');
  assert.equal((await admin.get('/api/me')).status, 200);
  await c.stop();
});
