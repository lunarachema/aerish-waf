'use strict';
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const zlib = require('node:zlib');
const { test } = require('node:test');
const { startConsole } = require('./helper');
const { selfSigned, until } = require('./stubs');
const { exportFile, openFile } = require('../lib/backup-file');
const mfa = require('../lib/mfa');

const PASS = 'kuda baterai hujan tangga';
const SECRET = 'JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP';
const code = () => mfa.codeAt(SECRET, Math.floor(Date.now() / 1000 / mfa.STEP_SECONDS));
const site = (domain, extra) => ({ domain, tls: 'off', mode: 'block', origins: [{ scheme: 'http', host: '10.0.0.1', port: 80 }], ...extra });
const PRIVATE = ['Rahasia-Smtp-91', 'rahasia-klien-oidc', 'T000/B000/rahasiaWebhook', SECRET];
const words = JSON.parse(fs.readFileSync(path.join(__dirname, '../i18n/id/server-settings.json'), 'utf8'));

// An installation in which every store holds something.
async function full() {
  const c = await startConsole(); let admin = await c.login();
  const pair = selfSigned('toko.test');
  assert.equal((await admin.post('/api/sites', site('toko.test', { tls: 'custom', cert_pem: pair.cert, key_pem: pair.key, aliases: ['www.toko.test'] }))).status, 201);
  const s = (await admin.post('/api/sites', site('blog.test', { tls: 'off', policy: 'strict' }))).body.site;
  await admin.patch('/api/sites/' + s.id, { mode: 'monitor' });
  for (const [m, url, body] of [
    ['post', '/api/blocklist', { ip: '203.0.113.7' }], ['post', '/api/threat/bans', { ip: '198.51.100.9', reason: 'uji' }],
    ['put', '/api/settings', { org_name: 'Klinik Sehat', session: { idle_minutes: 45 } }], ['put', '/api/password-policy', { min_length: 13 }],
    ['put', '/api/console-access', { ip_allowlist: ['127.0.0.0/8', '10.0.0.0/8'] }],
    ['put', '/api/alerts/config', { enabled: true, channels: { smtp: { enabled: true, host: 'mail.test', port: 587, user: 'waf', pass: PRIVATE[0], from: 'waf@a.test', to: 'it@a.test' }, slack: { enabled: true, webhook_url: 'https://hooks.slack.test/services/' + PRIVATE[2] } } }],
    ['put', '/api/sso/config', { oidc: { enabled: true, issuer: 'https://idp.test', client_id: 'waf', client_secret: PRIVATE[1], redirect_uri: 'https://waf.test/auth/sso/callback', role_map: { ops: 'operator' } } }],
    ['put', '/api/forwarding', { enabled: false, host: '10.0.0.5', port: 6514, protocol: 'tls' }],
    ['post', '/api/users', { username: 'budi', password: 'Kebun-Teratai-2026', role: 'admin' }], ['post', '/api/users', { username: 'sari', password: 'Kebun-Melati-20266', role: 'viewer' }],
  ]) { const r = await admin[m](url, body); assert.ok(r.status < 300, url + ' ' + r.text); }
  c.token = (await admin.post('/api/tokens', { name: 'Pantau', role: 'viewer' })).body.token;
  assert.equal((await admin.post('/api/tv-links', { name: 'Lobi' })).status, 201);
  await c.restart(() => {
    const f = c.file('console-auth.json'); const v = JSON.parse(fs.readFileSync(f, 'utf8'));
    v.users.budi.mfa = { enabled: true, secret: SECRET, enabled_at: new Date().toISOString(), recovery_codes: [] };
    fs.writeFileSync(f, JSON.stringify(v));
    fs.writeFileSync(c.file('alert-state.json'), JSON.stringify({ recent: [{ id: 'sent-by-the-first', at: new Date().toISOString(), subject: 'x', count: 1, severity: 'info', channels: {} }] }));
  });
  admin = await c.login();
  return { c, admin, pair };
}
let shared;
const first = () => { shared = shared || full(); return shared; };
const encrypted = async () => { const { admin } = await first(); const r = await admin.post('/api/backup/export', { passphrase: PASS, include_secrets: true }); assert.equal(r.status, 200, r.text); return r.body; };
const readable = async () => (await (await first()).admin.get('/api/backup/export')).body;
// What the Console finds out itself about a site; the background job may note it at any moment.
const withoutFacts = (text) => JSON.parse(text, (k, v) => (/^(dns|cert)_/.test(k) ? undefined : v));
const bodyOf = async (admin, url) => { const b = (await admin.get(url)).body; return JSON.parse(JSON.stringify(b, (k, v) => (/_at$|last_|^jti$|^ts$|^open$/.test(k) ? undefined : v))); };

// deploydocs22, consauth10
test('backup: the readable file names every part, holds no secret and says so', async () => {
  const { c, admin } = await first();
  const r = await admin.get('/api/backup/export');
  assert.match(r.headers['content-disposition'], /aerish-backup-\d{8}T\d{6}Z\.json/);
  assert.equal(r.body.secrets_included, false);
  for (const s of [...PRIVATE, 'PRIVATE KEY', c.password]) assert.ok(!r.text.includes(s), s);
  for (const u of Object.values(r.body.data.accounts.users)) assert.ok(!u.pass_hash && !u.pass_salt && !(u.mfa && u.mfa.secret));
  assert.equal(r.body.sections.tokens.state, 'omitted'); assert.equal(r.body.sections.certificates.state, 'omitted'); assert.equal(r.body.sections.certificates.count, 1);
  assert.deepEqual(r.body.sections.sso.removed, ['oidc.client_secret']);
  assert.equal(r.body.sections.sites.count, 2);
  // The old address for secrets gives none either.
  assert.ok(!(await admin.get('/api/backup/export?secrets=1')).text.includes(SECRET));
  assert.equal((await admin.post('/api/backup/export', { passphrase: 'pendek' })).body.field, 'passphrase');
});

// deploydocs22: fails when somebody adds a store and forgets the backup.
test('backup: every file on the data volume is known to it', async () => {
  const { c, admin } = await first();
  assert.deepEqual((await readable()).not_included, [], 'classify new files in lib/backup-stores.js');
  fs.writeFileSync(c.file('berkas-baru.json'), '{}');
  assert.deepEqual((await admin.get('/api/backup/export')).body.not_included, ['berkas-baru.json']);
  fs.rmSync(c.file('berkas-baru.json'));
});

test('backup: an encrypted copy brings everything back on an empty server', async () => {
  const { c: a, admin, pair } = await first();
  const file = await encrypted();
  assert.equal(file.encrypted, true); assert.ok(!JSON.stringify(file).includes('toko.test'));
  const b = await startConsole(); const mine = await b.login();
  const dry = await mine.post('/api/backup/import', { bundle: file, passphrase: PASS, mode: 'replace', dry_run: true });
  assert.equal(dry.status, 200, dry.text); assert.deepEqual(dry.body.sites.added.sort(), ['blog.test', 'toko.test']);
  assert.ok(!b.exists('sites.json') || b.read('sites.json').length === 0, 'a dry run writes nothing');
  const r = await mine.post('/api/backup/import', { bundle: file, passphrase: PASS, mode: 'replace' });
  assert.equal(r.status, 200, r.text); assert.ok(r.body.copy_before);
  assert.deepEqual(r.body.attention.map((x) => x.code), ['keys_work_again', 'keys_work_again']);
  for (const url of ['/api/blocklist', '/api/settings', '/api/alerts/config', '/api/sso/config', '/api/password-policy', '/api/console-access', '/api/forwarding', '/api/tokens', '/api/tv-links', '/api/users']) {
    const [here, there] = [await bodyOf(mine, url), await bodyOf(admin, url)];
    if (url === '/api/alerts/config') {
      // What a server noticed and sent is its own and goes on changing (alert-state.json is in no backup).
      const sent = (x) => x.status.recent.some((m) => m.id === 'sent-by-the-first'); assert.deepEqual([sent(there), sent(here)], [true, false]);
      for (const x of [here, there]) x.status = { unavailable: x.status.unavailable };
    }
    assert.deepEqual(here, there, url);
  }
  const clean = (list) => list.map((s) => Object.fromEntries(Object.entries(s).filter(([k]) => !/_at$|_by$|^cert_|^dns_/.test(k)))).sort((x, y) => x.domain.localeCompare(y.domain));
  assert.deepEqual(clean(b.read('sites.json')), clean(a.read('sites.json')));
  assert.equal(fs.readFileSync(path.join(b.dir, 'certs/toko.test/privkey.pem'), 'utf8').replace(/\s/g, ''), fs.readFileSync(path.join(a.dir, 'certs/toko.test/privkey.pem'), 'utf8').replace(/\s/g, ''));
  assert.ok(fs.readFileSync(path.join(b.dir, 'certs/toko.test/fullchain.pem'), 'utf8').includes(pair.cert.trim().split('\n')[1]));
  assert.equal(Object.values(b.read('auto-bans.json').bans)[0].reason, 'uji');
  const blog = b.read('sites.json').find((s) => s.domain === 'blog.test');
  assert.ok((await mine.get('/api/sites/' + blog.id + '/revisions')).body.revisions.length >= 3, 'history came along');
  // People and keys work as before, second step included.
  assert.equal((await b.login('sari', 'Kebun-Melati-20266')).loginResponse.status, 303);
    const budi = await b.login('budi', 'Kebun-Teratai-2026'); assert.equal((await budi.request('POST', '/login', { form: { totp: code() } })).status, 303);
  assert.equal((await b.client().get('/api/sites', { headers: { Authorization: 'Bearer ' + a.token } })).status, 200);
  await b.stop();
});

// deploydocs9
test('restore: a file without secrets in replace mode locks nobody out', async () => {
  const { c, admin } = await first(); const file = await readable();
  const before = c.read('console-auth.json').users;
  const r = await admin.post('/api/backup/import', { bundle: file, mode: 'replace' });
  assert.equal(r.status, 200, r.text);
  const after = c.read('console-auth.json').users;
  for (const n of ['admin', 'budi', 'sari']) { assert.equal(after[n].pass_hash, before[n].pass_hash, n); assert.deepEqual(after[n].mfa, before[n].mfa, n); }
  assert.equal((await c.login()).loginResponse.status, 303);
  assert.equal((await admin.get('/api/sites')).status, 200, 'the session goes on');
  assert.equal(c.read('sso-config.json').oidc.client_secret, PRIVATE[1], 'settings with a secret are kept');
  // On another server they arrive switched off, and the answer says what to do.
  const b = await startConsole(); const mine = await b.login();
  const x = await mine.post('/api/backup/import', { bundle: file, mode: 'replace' });
  assert.equal(x.status, 200, x.text);
  assert.deepEqual(x.body.accounts.need_password.sort(), ['budi', 'sari']); assert.deepEqual(x.body.accounts.need_mfa, ['budi']);
  assert.ok(b.read('console-auth.json').users.budi.disabled); assert.equal((await b.login()).loginResponse.status, 303);
  assert.equal(b.read('sso-config.json').oidc.enabled, false); assert.equal(b.read('alert-config.json').channels.smtp.enabled, false);
  // deploydocs23: a site without its certificate is never reported as fine.
  assert.deepEqual(x.body.certificates.missing, ['toko.test']);
  assert.ok(x.body.attention.some((n) => n.code === 'certificate_missing' && n.domain === 'toko.test'));
  assert.ok(fs.existsSync(path.join(b.dir, 'certs/toko.test/fullchain.pem')), 'visitors get a warning, not a refused connection');
  for (const n of x.body.attention) assert.ok(words[n.key], 'translated: ' + n.key);
  for (const s of x.body.sections) assert.ok(words[s.title], 'translated: ' + s.title);
  // Restored once more, the certificate is still missing.
  assert.deepEqual((await mine.post('/api/backup/import', { bundle: file, mode: 'replace', dry_run: true })).body.certificates.missing, ['toko.test']);
  await b.stop();
});

// deploydocs10
test('restore: merge never turns the second step off, and a lost secret is asked again', async () => {
  const { c, admin } = await first(); const file = await readable();
  assert.equal((await admin.post('/api/backup/import', { bundle: file, mode: 'merge' })).status, 200);
  assert.equal(c.read('console-auth.json').users.budi.mfa.secret, SECRET);
  assert.notEqual((await c.login('budi', 'Kebun-Teratai-2026')).loginResponse.status, 303);
  // An older version could leave accounts like this behind.
  const b = await startConsole(); await (await b.login()).post('/api/users', { username: 'budi', password: 'Kebun-Teratai-2026', role: 'admin' });
  await b.restart(() => { const f = b.file('console-auth.json'); const v = b.read('console-auth.json'); v.users.budi.mfa = { enabled: true, secret: null }; fs.writeFileSync(f, JSON.stringify(v)); });
  const budi = await b.login('budi', 'Kebun-Teratai-2026');
  assert.equal((await budi.get('/api/sites')).body.code, 'must_mfa');
  await b.stop();
});

test('restore: a file from the first version is still accepted', async () => {
  const { c } = await first(); const auth = c.read('console-auth.json');
  for (const u of Object.values(auth.users)) { for (const k of ['pass_hash', 'pass_salt']) delete u[k]; u.mfa = { ...u.mfa, secret: null }; u.secrets_redacted = true; }
  const old = { kind: 'aerish-console-backup', version: 1, created_at: '2026-01-02T03:04:05.000Z', secrets_included: false, sites: c.read('sites.json'), revisions: {}, global_blocklist: ['203.0.113.50'], users: auth, policy: {}, cert_metadata: [] };
  const b = await startConsole(); const mine = await b.login();
  const r = await mine.post('/api/backup/import', { bundle: old, mode: 'merge' });
  assert.equal(r.status, 200, r.text); assert.equal(b.read('sites.json').length, 2); assert.deepEqual(b.read('global-blocklist.json'), ['203.0.113.50']);
  await b.stop();
});

test('restore: damaged, changed, foreign and oversized files are refused with a reason', async () => {
  const { c, admin } = await first(); const file = await encrypted(); const plain = await readable();
  const stored = () => withoutFacts(fs.readFileSync(c.file('sites.json'), 'utf8')); const before = stored();
  const flip = Buffer.from(file.data, 'base64'); flip[40] ^= 1;
  for (const [bundle, passphrase, codeWanted] of [
    [file, 'kuda baterai hujan jendela', 'passphrase_wrong'], [file, undefined, 'passphrase_needed'], [{ ...file, data: flip.toString('base64') }, PASS, 'bad_backup'],
    [{ ...file, created_at: '2020-01-01T00:00:00.000Z' }, PASS, 'passphrase_wrong'], [{ ...file, kdf: { ...file.kdf, N: 2 ** 30 } }, PASS, 'bad_backup'],
    [{ ...plain, data: { ...plain.data, sites: [] } }, undefined, 'bad_backup'], [{ halo: 1 }, undefined, 'bad_backup'], ['{"kind":', undefined, 'bad_backup'], [{ ...plain, version: 9 }, undefined, 'bad_backup'],
  ]) {
    const r = await admin.post('/api/backup/import', { bundle, passphrase, mode: 'merge' });
    assert.deepEqual([r.status, r.body.code], [400, codeWanted], r.text.slice(0, 200)); assert.ok(words[r.body.error], 'translated: ' + r.body.error);
  }
  const bad = { kind: 'aerish-console-backup', version: 1, secrets_included: false, sites: [{ domain: '../../etc', origins: [] }], revisions: {}, global_blocklist: [], users: { users: {} } };
  assert.equal((await admin.post('/api/backup/import', { bundle: bad })).status, 400);
  assert.equal((await admin.request('POST', '/api/backup/import', { body: '{"bundle":"' + 'x'.repeat(33 * 1024 * 1024) + '"}' }).catch(() => ({ status: 413 }))).status, 413);
  assert.deepEqual(stored(), before);
});

test('restore: refused by the engine, by a write error or by the approval rule, it changes nothing', async () => {
  const c = await startConsole(); const admin = await c.login(); const file = await encrypted();
  await admin.post('/api/sites', site('milikku.test'));
  const state = () => ['sites.json', 'console-auth.json', 'settings.json', 'global-blocklist.json', 'api-tokens.json'].map((f) => { try { return withoutFacts(fs.readFileSync(c.file(f), 'utf8')); } catch (_) { return null; } });
  const before = state();
  c.engine.validate = () => ({ ok: false, errors: [{ domain: 'toko.test', error: 'aturan rusak' }] });
  const r = await admin.post('/api/backup/import', { bundle: file, passphrase: PASS, mode: 'replace' });
  assert.equal(r.status, 422); assert.match(r.body.error, /aturan rusak/); assert.deepEqual(state(), before);
  c.engine.validate = () => ({ ok: true });
  // The certificate folder cannot be written: everything already written goes back.
  fs.rmSync(path.join(c.dir, 'certs'), { recursive: true, force: true }); fs.writeFileSync(path.join(c.dir, 'certs'), 'bukan folder');
  assert.equal((await admin.post('/api/backup/import', { bundle: file, passphrase: PASS, mode: 'replace' })).status, 500);
  assert.deepEqual(state(), before);
  fs.rmSync(path.join(c.dir, 'certs')); fs.mkdirSync(path.join(c.dir, 'certs'));
  await admin.post('/api/users', { username: 'tono', password: 'Kebun-Teratai-2026', role: 'admin' });
  assert.equal((await admin.put('/api/settings', { approval: { required: true } })).status, 200);
  const held = await admin.post('/api/backup/import', { bundle: file, passphrase: PASS, mode: 'replace' });
  assert.deepEqual([held.status, held.body.code], [409, 'approval_on']); assert.equal(c.read('sites.json')[0].domain, 'milikku.test');
  await c.stop();
});

// The engine reads files of its own, made from the restored ones.
const engineHas = (c) => [c.read('engine-settings.json').block_page.org_name, ...c.read('modsec/auto-ban-blocklist.conf').match(/^\s*[\d.]+(?=[\s/])/gm).map((x) => x.trim())];

test('restore: settings and bans reach the engine, also when another part cannot start', async () => {
  const { admin } = await first(); const file = await encrypted();
  const b = await startConsole(); const mine = await b.login();
  await mine.put('/api/settings', { org_name: 'Klinik Lama' }); await mine.post('/api/threat/bans', { ip: '192.0.2.44', reason: 'uji' });
  assert.deepEqual(engineHas(b), ['Klinik Lama', '192.0.2.44']);
  assert.equal((await mine.post('/api/backup/import', { bundle: file, passphrase: PASS, mode: 'replace' })).status, 200);
  assert.deepEqual(engineHas(b), ['Klinik Sehat', '198.51.100.9']);
  assert.equal((await mine.get('/api/forwarding')).body.config.host, '10.0.0.5');
  await b.stop(); assert.doesNotMatch(b.output, /after the restore:/);
  // Here forwarding cannot begin: the folder with the security log is missing.
  assert.equal((await admin.put('/api/forwarding', { enabled: true, host: '127.0.0.1', port: 9, protocol: 'tcp', kinds: ['blocked'] })).status, 200);
  const on = await encrypted(); await admin.put('/api/forwarding', { enabled: false, host: '10.0.0.5', port: 6514, protocol: 'tls' });
  const d = await startConsole({ env: { SECURITY_LOG_DIR: '/tidak/ada' } });
  assert.equal((await (await d.login()).post('/api/backup/import', { bundle: on, passphrase: PASS, mode: 'replace' })).status, 200);
  assert.deepEqual(engineHas(d), ['Klinik Sehat', '198.51.100.9']);
  await d.stop(); assert.equal(d.output.match(/after the restore:.*/g).join(), 'after the restore: The security log folder cannot be read: ENOENT');
});

test('copies: made daily, kept privately, listed, downloaded without secrets and restored', async () => {
  const c = await startConsole({ env: { BACKUP_DELAY_MS: '50' } }); const admin = await c.login();
  const s = (await admin.post('/api/sites', site('salin.test'))).body.site;
  assert.ok(await until(async () => (await admin.get('/api/backup/snapshots')).body.snapshots.length), c.output);
  let l = (await admin.get('/api/backup/snapshots')).body;
  assert.equal(l.snapshots[0].kind, 'daily'); assert.ok(l.last.last_ok_at); assert.equal(l.last.last_error, null);
  const made = (await admin.post('/api/backup/snapshots', {})).body.snapshot; assert.equal(made.kind, 'manual');
  const file = c.file('data/backups/' + made.id + '.json.gz');
  assert.equal(fs.statSync(file).mode & 0o777, 0o600); assert.equal(fs.statSync(path.dirname(file)).mode & 0o777, 0o700);
  assert.match(zlib.gunzipSync(fs.readFileSync(file)).toString(), /salin\.test/);
  assert.equal((await admin.get('/api/backup/snapshots/' + made.id + '/download')).body.secrets_included, false);
  assert.equal((await admin.post('/api/backup/snapshots/' + made.id + '/download', { passphrase: PASS })).body.encrypted, true);
  await admin.patch('/api/sites/' + s.id, { mode: 'off' }); await admin.post('/api/sites', site('baru.test'));
  const r = await admin.post('/api/backup/snapshots/' + made.id + '/restore', { mode: 'replace' });
  assert.equal(r.status, 200, r.text); assert.deepEqual(r.body.sites.removed, ['baru.test']);
  assert.deepEqual(c.read('sites.json').map((x) => [x.id, x.domain, x.mode]), [[s.id, 'salin.test', 'block']]);
  l = (await admin.get('/api/backup/snapshots')).body; assert.equal(l.snapshots[0].kind, 'before-restore'); assert.equal(l.snapshots[0].id, r.body.copy_before);
  assert.equal((await admin.post('/api/backup/snapshots/../../etc/restore', {})).status, 404);
  assert.equal((await admin.get('/api/backup/snapshots/2026-01-01T00-00-00-000Z-daily/download')).status, 404);
  // A failure is remembered and shown.
  await c.restart(() => { fs.rmSync(c.file('data/backups'), { recursive: true }); fs.writeFileSync(c.file('data/sites.json'), '{'); fs.rmSync(c.file('data/sites.json.bak'), { force: true }); });
  const again = await c.login();
  assert.match(await until(async () => (await again.get('/api/backup/snapshots')).body.last.last_error), /sites\.json/);
  await c.stop();
});

test('copies: 14 days, 12 months, 10 others, and never more than the limit', () => {
  process.env.STORE = path.join(require('node:os').tmpdir(), 'tidak-dipakai', 'sites.json');
  const { outdated } = require('../lib/backups');
  const all = Array.from({ length: 500 }, (_, i) => { const at = new Date(Date.UTC(2026, 11, 20) - i * 86400000).toISOString(); return { id: at, created_at: at, kind: 'daily', size: 1 }; });
  const kept = all.filter((c) => !outdated(all, 1e9).includes(c.id));
  assert.equal(kept.length, 14 + 12); assert.ok(kept.slice(14).every((c) => c.created_at.slice(8, 10) === '01' || c === all.at(-1)));
  assert.equal(kept.slice(0, 14).at(-1), all[13]); assert.equal(kept.at(-1).created_at.slice(0, 7), '2026-01');
  const others = all.slice(0, 30).map((c) => ({ ...c, kind: 'manual' })); assert.equal(30 - outdated(others, 1e9).length, 10);
  assert.deepEqual(outdated(all.slice(0, 5), 3), all.slice(3, 5).map((c) => c.id)); assert.deepEqual(outdated([{ ...all[0], size: 99 }], 3), []);
});

// A file is made by hand as easily as by the Console, and its servers were not looked at.
test('restore: no file leads visitors to the WAF itself, to a cloud or to another server than the page shows', async () => {
  const c = await startConsole({ env: { ALLOWED_PRIVATE_ORIGINS: '', ALLOW_PRIVATE_ORIGINS: 'true' } }); const a = await c.login();
  try {
    assert.equal((await a.post('/api/sites', site('toko.test'))).status, 201); const now = () => c.read('sites.json').map((s) => [s.domain, s.origins, s.routes]); const before = now(); const control = new URL(c.env.WAF_CONTROL_URL).port;
    const good = await openFile(await a.post('/api/backup/export', { passphrase: PASS, include_secrets: true }).then((r) => r.body), PASS);
    const send = (change, dry_run) => { const b = JSON.parse(JSON.stringify(good)); change(b.data.sites[0]); b.sha256 = crypto.createHash('sha256').update(JSON.stringify([b.sections, b.data])).digest('hex'); return exportFile(b, { passphrase: PASS, include_secrets: true }).then((f) => a.post('/api/backup/import', { bundle: JSON.parse(f.text), passphrase: PASS, mode: 'replace', dry_run })); };
    const server = (host, port, more) => ({ scheme: 'http', host, port, addr: host + ':' + port, ...more });
    for (const [what, change] of Object.entries({
      'the control port': (s) => { s.origins = [server('127.0.0.1', control)]; }, 'a cloud': (s) => { s.origins = [server('169.254.169.254', 80)]; },
      'behind a path': (s) => { s.routes = [{ path: '/x', match: 'prefix', origins: [server('10.0.0.1', 80), server('100.100.100.200', 80)] }]; },
      'who signs people in': (s) => { s.routes = [{ path: '/x', match: 'prefix', auth: { external: { url: 'http://169.254.169.254/latest' } } }]; },
    })) for (const dry of [true, false]) {
      const r = await send(change, dry); assert.deepEqual([r.status, r.body.code, r.body.errors && r.body.errors[0].domain], [400, 'bad_backup', 'toko.test'], what + r.text);
      assert.match(r.body.error, /^This backup sends visitors of toko\.test to /); assert.deepEqual(now(), before, what);
    }
    assert.ok(Object.keys(words).some((k) => k.startsWith('This backup sends visitors of {domain}')));
    // The page shows host and port, the engine connects to addr: the second is made from the first.
    const r = await send((s) => { s.origins = [server('10.0.0.9', 8080, { addr: '127.0.0.1:' + control })]; }, false); assert.equal(r.status, 200, r.text);
    assert.equal(c.read('sites.json')[0].origins[0].addr, '10.0.0.9:8080'); assert.equal((await a.get('/api/sites')).body.sites[0].origin_summary, 'http://10.0.0.9:8080');
    for (const o of [server('10.0.0.9;\ninclude /etc/passwd', 80), server('10.0.0.9', '80;x'), server('', '')]) assert.equal((await send((s) => { s.origins = [o]; }, false)).status, 400, JSON.stringify(o));
    assert.equal((await send((s) => { s.origins = [{ scheme: 'http', addr: '10.0.0.8:81' }]; }, false)).status, 200, 'the form of an early version'); assert.equal(c.read('sites.json')[0].origins[0].host, '10.0.0.8');
  } finally { await c.stop(); }
});
