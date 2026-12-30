'use strict';
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const { after, before, test } = require('node:test');
process.env.WAF_ENGINE = 'coraza'; // before the first file of lib is read here
const { PROTECTION_KEYS } = require('../lib/config');
const { startConsole } = require('./helper');
const { selfSigned, startDns, until } = require('./stubs');

const base = (domain, extra) => ({ domain, origins: [{ scheme: 'http', host: '10.0.0.1', port: '80' }], ...extra });
const fp = (pem) => new crypto.X509Certificate(pem).fingerprint256;
let c; let admin; let dns;
before(async () => { dns = await startDns({ 'a.test': '203.0.113.1' }); c = await startConsole({ env: { DNS_CHECK_SERVERS: dns.address, WAF_PUBLIC_IP: '203.0.113.1' } }); admin = await c.login(); });
after(async () => { await c.stop(); await dns.stop(); });
const make = async (domain, extra) => { const r = await admin.post('/api/sites', base(domain, extra)); assert.equal(r.status, 201, r.text); await until(() => stored(r.body.site.id).dns_checked_at); return r.body.site; };
// Everything saved about the sites but the answers of the DNS check, which runs again 15 seconds after
// the start: on a slow computer in the middle of a test.
const settings = () => fs.readFileSync(c.file('sites.json'), 'utf8').replace(/^ *"dns_\w+": ("[^"]*"|null|\[[^\]]*\]),?\n/gm, '');
const stored = (id) => c.read('sites.json').find((s) => s.id === id);
const certOf = (d) => fs.readFileSync(c.file('certs/' + d + '/fullchain.pem'), 'utf8');

test('a new site starts in monitor mode with a temporary certificate, and its DNS is checked in the background', async () => {
  const s = await make('a.test');
  assert.deepEqual([s.mode, s.origin_options.host_header, s.cert.source, s.cert.trusted, s.summary.state], ['monitor', 'site', 'self_signed', false, 'monitoring']);
  assert.equal((await make('blok.test', { mode: 'block', origin_options: { host_header: 'origin' } })).origin_options.host_header, 'origin');
  const got = await until(async () => { const x = (await admin.get('/api/sites/' + s.id)).body.site; return x.dns.checked_at && x; });
  assert.deepEqual([got.dns.state, got.dns.records, got.dns.expected], ['ok', ['203.0.113.1'], ['203.0.113.1']]);
  assert.equal((await admin.post('/api/sites', base('a.test'))).status, 409);
});

// conssites1: the rejected policy used to be written and took the site down.
test('a change the engine rejects changes nothing, and other sites can still be saved', async () => {
  const s = await make('tolak.test'); const other = await make('lain.test');
  const was = settings();
  c.engine.validate = (sites) => (sites.some((x) => x.domain === 'tolak.test' && x.mode === 'off') ? { ok: false, errors: [{ domain: 'tolak.test', error: 'cannot compile' }] } : { ok: true });
  for (const r of [await admin.patch('/api/sites/' + s.id, { mode: 'off' }), await admin.put('/api/sites/' + s.id, base('tolak.test', { mode: 'off' }))]) {
    assert.equal(r.status, 422); assert.equal(r.body.code, 'config_rejected'); assert.match(r.body.error, /cannot compile/);
  }
  assert.equal(settings(), was);
  assert.equal((await admin.patch('/api/sites/' + other.id, { mode: 'block' })).status, 200);
  c.engine.validate = () => ({ ok: true });
});

// conssites10, consui2, deploydocs3: every save asked for the private key again.
test('a site with its own certificate is edited and rolled back without the private key', async () => {
  assert.equal((await admin.post('/api/sites', base('punya.test', { tls: 'custom' }))).body.field, 'cert_pem');
  const p = selfSigned('punya.test');
  const s = await make('punya.test', { tls: 'custom', cert_pem: p.cert, key_pem: p.key });
  assert.equal(s.cert.source, 'custom');
  const put = await admin.put('/api/sites/' + s.id, { ...s, mode: 'block', cert_pem: '', key_pem: '' });
  assert.equal(put.status, 200, put.text); assert.equal(put.body.site.mode, 'block');
  const back = await admin.post('/api/sites/' + s.id + '/rollback', { version: 1 });
  assert.equal(back.status, 200, back.text); assert.equal(back.body.site.mode, 'monitor'); assert.deepEqual(back.body.not_restored, []);
  assert.equal(fp(certOf('punya.test')), fp(p.cert));
  assert.equal((await admin.patch('/api/sites/' + s.id, { cert_pem: p.cert })).body.field, 'key_pem');
  const q = selfSigned('punya.test', 60);
  assert.equal((await admin.patch('/api/sites/' + s.id, { cert_pem: q.cert, key_pem: q.key })).status, 200);
  assert.equal(fp(certOf('punya.test')), fp(q.cert));
  assert.doesNotMatch(fs.readFileSync(c.file('sites.json'), 'utf8') + fs.readdirSync(c.file('revisions')).map((f) => fs.readFileSync(c.file('revisions') + '/' + f, 'utf8')).join('') + fs.readFileSync(c.file('audit.log'), 'utf8'), /PRIVATE KEY/);
});

// conssites22, consui5: a failed rename deleted the certificate and the private key.
test('a failed rename leaves the old site as it was; a good one keeps the old certificate for 30 days', async () => {
  const p = selfSigned('lama.test'); const s = await make('lama.test', { tls: 'custom', cert_pem: p.cert, key_pem: p.key });
  const was = settings();
  assert.equal((await admin.patch('/api/sites/' + s.id, { domain: 'baru.test' })).body.field, 'cert_pem');
  assert.equal((await admin.patch('/api/sites/' + s.id, { domain: 'baru.test', cert_pem: 'x', key_pem: 'y' })).status, 400);
  c.engine.validate = () => ({ ok: false, errors: [{ domain: 'baru.test', error: 'no' }] });
  const n = selfSigned('baru.test');
  assert.equal((await admin.patch('/api/sites/' + s.id, { domain: 'baru.test', cert_pem: n.cert, key_pem: n.key })).status, 422);
  c.engine.validate = () => ({ ok: true });
  assert.equal(settings(), was); assert.equal(fp(certOf('lama.test')), fp(p.cert)); assert.equal(c.exists('certs/baru.test/fullchain.pem'), false);
  assert.equal((await admin.patch('/api/sites/' + s.id, { domain: 'baru.test', cert_pem: n.cert, key_pem: n.key })).status, 200);
  assert.equal(c.exists('certs/lama.test/fullchain.pem'), false);
  const kept = fs.readdirSync(c.file('removed-certs')).find((x) => x.startsWith('lama.test-'));
  assert.equal(fp(c.read('data/removed-certs/' + kept + '/fullchain.pem')), fp(p.cert));
});

// conssites11: slow requests put the old state of all other sites back.
test('changes at the same time are all kept', async () => {
  const s = await make('serentak.test');
  for (let i = 0; i < 5; i += 1) {
    const ip = '198.51.100.' + i;
    const [x, y] = await Promise.all([admin.post('/api/sites', base('paralel' + i + '.test')), admin.post('/api/sites/bulk', { ids: [s.id], change: { add_block_ips: [ip] } })]);
    assert.deepEqual([x.status, y.status], [201, 200]);
    assert.ok(stored(s.id).access_rules.block_ips.includes(ip)); assert.ok(c.read('sites.json').some((z) => z.domain === 'paralel' + i + '.test'));
  }
});

// consui12: a save from an old page undid what somebody else had changed.
test('PATCH changes only what it names and refuses an outdated page', async () => {
  const s = await make('versi.test');
  await admin.post('/api/sites/bulk', { ids: [s.id], change: { add_block_ips: ['198.51.100.77'] } });
  const r = await admin.patch('/api/sites/' + s.id, { if_updated_at: s.updated_at, policy: 'strict' });
  assert.equal(r.status, 409); assert.equal(r.body.code, 'stale'); assert.deepEqual(r.body.site.access_rules.block_ips, ['198.51.100.77']);
  const ok = await admin.patch('/api/sites/' + s.id, { if_updated_at: r.body.site.updated_at, policy: 'strict' });
  assert.equal(ok.status, 200); assert.deepEqual([ok.body.site.policy, ok.body.site.access_rules.block_ips], ['strict', ['198.51.100.77']]);
  assert.equal((await admin.put('/api/sites/' + s.id, { ...s, if_updated_at: s.updated_at })).status, 409);
});

// conssites9: a damaged file was read as "no sites".
test('a damaged sites.json never becomes an empty one', async () => {
  const good = fs.readFileSync(c.file('sites.json')); const bak = fs.readFileSync(c.file('sites.json.bak'));
  fs.writeFileSync(c.file('sites.json'), good.subarray(0, good.length - 3));
  assert.ok((await admin.get('/api/sites')).body.sites.length > 5, 'the last good copy is used');
  fs.writeFileSync(c.file('sites.json.bak'), '{');
  assert.equal((await admin.get('/api/sites')).status, 500);
  assert.equal((await admin.post('/api/sites', base('z.test'))).status, 500);
  assert.equal(fs.readFileSync(c.file('sites.json')).length, good.length - 3);
  fs.writeFileSync(c.file('sites.json'), good); fs.writeFileSync(c.file('sites.json.bak'), bak);
});

test('stored settings survive a load and a save unchanged, known or not', async () => {
  const s = await make('utuh.test');
  const all = c.read('sites.json'); const site = all.find((x) => x.id === s.id);
  Object.assign(site, { future_setting: { a: [1] }, custom_rules: [{ field: 'uri', op: 'regex', value: '^/a\\.b$' }], security_headers: { csp: 'default-src "x"' } });
  site.origins[0].weight = 5; site.origins[0].note = 'rak 2';
  fs.writeFileSync(c.file('sites.json'), JSON.stringify(all));
  assert.equal((await admin.patch('/api/sites/' + s.id, { policy: 'basic' })).status, 200);
  const now = stored(s.id);
  assert.deepEqual([now.future_setting, now.custom_rules[0].value, now.security_headers.csp, now.origins[0].weight, now.origins[0].note], [{ a: [1] }, '^/a\\.b$', 'default-src "x"', 5, 'rak 2']);
});

// consui22: seven settings were missing in the history.
test('history shows every setting and rolls all of them back', async () => {
  const s = await make('riwayat.test'); const id = s.id;
  const changes = {
    security_headers: { ...s.security_headers, x_frame_options: 'DENY' }, conn_limit: 20, custom_rules: [{ field: 'uri', op: 'equals', value: '/x' }], tls_min: '1.3',
    api_security: { ...s.api_security, enabled: true, json_only: true }, dlp: { ...s.dlp, enabled: true, detectors: { ...s.dlp.detectors, nik: true } },
    rate_limit: { enabled: true, rate: 10, burst: 20, key: 'ip', name: '' }, geo_block: { mode: 'block', countries: ['KP'] },
  };
  for (const [k, v] of Object.entries(changes)) {
    assert.equal((await admin.patch('/api/sites/' + id, { [k]: v })).status, 200, k);
    const top = (await admin.get('/api/sites/' + id + '/revisions')).body.revisions[0];
    assert.deepEqual(top.changed, [k]);
    const one = (await admin.get('/api/sites/' + id + '/revisions/' + top.rev)).body;
    assert.deepEqual([one.first, one.diff.length, one.diff[0].field], [false, 1, k]); assert.ok('before' in one.diff[0] && 'after' in one.diff[0]);
  }
  const back = await admin.post('/api/sites/' + id + '/rollback', { version: 1 });
  assert.equal(back.status, 200, back.text);
  for (const k of Object.keys(changes)) assert.deepEqual(back.body.site[k], s[k], k);
  assert.equal((await admin.get('/api/sites/' + id + '/revisions/1')).body.first, true);
  // The word in the file is for programs; people get a sentence in their language.
  const { DICT } = require('../lib/i18n');
  const all = (await admin.get('/api/sites/' + id + '/revisions')).body.revisions; assert.deepEqual([all[0].note, all[0].note_text], ['rollback to v1', { key: 'Back to version {n}', params: { n: '1' } }]);
  assert.deepEqual([all[1].note_text.key, all.at(-1).note_text.key], ['Settings changed', 'Site added']); for (const r of all) assert.ok(DICT.id[r.note_text.key], r.note);
  const words = ['site-ops', 'api-certificates', 'change-sites', 'restore'].flatMap((f) => [...fs.readFileSync(require('node:path').join(__dirname, '../lib', f + '.js'), 'utf8').matchAll(/\bnote: '(\w[\w ]*)'(?! \+)/g)].map((m) => m[1]));
  const { noteText } = require('../lib/revisions'); assert.ok(words.length > 5); for (const w of words) assert.ok(noteText(w).key !== w && DICT.id[noteText(w).key], w);
  assert.equal((await admin.post('/api/sites/' + id + '/rollback', { version: 999 })).status, 404);
});

// consui16: an exception shown with a path switched the rule off everywhere, and the
// second one replaced the first.
test('exceptions are scoped, kept apart by place, renewed instead of doubled, and removable', async () => {
  const s = await make('kecuali.test'); const url = '/api/sites/' + s.id + '/exceptions';
  const from = Date.now(); const a = await admin.post(url, { rules: [{ rule_id: 942440, param: 'ARGS:q' }], path: '/a', reason: 'pencarian', event_id: 'e-1' });
  assert.equal(a.status, 200, a.text); assert.deepEqual([a.body.added, a.body.updated], [1, 0]);
  const e = a.body.site.rule_exceptions[0];
  assert.deepEqual([e.scoped, e.enabled, e.path, e.param, e.created_by], [true, true, '/a', 'ARGS:q', 'admin']);
  const start = Date.parse(e.expires_at) - 90 * 86400000; assert.ok(start > from - 60000 && start < Date.now() + 60000);
  await admin.post(url, { rules: [{ rule_id: 942440 }], path: '/b', expires_at: null });
  const again = await admin.post(url, { rules: [{ rule_id: 942440, param: 'ARGS:q' }], path: '/a' });
  assert.deepEqual([again.body.added, again.body.updated, again.body.site.rule_exceptions.length], [0, 1, 2]);
  assert.equal(stored(s.id).rule_exceptions[1].expires_at, null);
  for (const [body, field] of [[{ rules: [] }, 'rules'], [{ rules: [{ rule_id: 123 }], path: '/a' }, 'rules'], [{ rules: [{ rule_id: 949110 }], path: '/a' }, 'rules'], [{ rules: [{ rule_id: 942440 }] }, 'path'],
    [{ rules: [{ rule_id: 942440 }], path: '/a?b' }, 'path'], [{ rules: [{ rule_id: 942440 }], path: '/a', expires_at: '2001-01-01' }, 'expires_at'], [{ rules: [{ rule_id: 942440, param: 'x"' }] }, 'param']]) {
    const r = await admin.post(url, body); assert.equal(r.status, 400, JSON.stringify(body)); assert.equal(r.body.field, field);
  }
  // Every method that the settings of the site take, for example those of file shares.
  const dav = await admin.post(url, { rules: [{ rule_id: 920440 }], path: '/dav/', path_match: 'prefix', method: 'propfind' }); assert.equal(dav.status, 200, dav.text);
  assert.equal(stored(s.id).rule_exceptions[2].method, 'PROPFIND'); assert.equal((await admin.post(url, { rules: [{ rule_id: 920440 }], path: '/dav/', method: 'GET,PUT' })).body.field, 'method');
  assert.equal((await admin.del(url + '/' + dav.body.site.rule_exceptions[2].key)).status, 200);
  // What the API shows can be sent back, and a normal save keeps both.
  const put = await admin.put('/api/sites/' + s.id, (await admin.get('/api/sites/' + s.id)).body.site);
  assert.equal(put.status, 200, put.text); assert.equal(put.body.site.rule_exceptions.length, 2);
  assert.equal((await admin.del(url + '/' + e.key)).status, 200);
  assert.deepEqual(stored(s.id).rule_exceptions.map((x) => x.path), ['/b']);
  assert.equal((await admin.del(url + '/' + e.key)).status, 404);
});

test('presets, bulk changes and copying a policy', async () => {
  const list = (await admin.get('/api/sites/presets')).body.presets;
  assert.deepEqual(list.map((p) => p.id), ['generic', 'wordpress', 'laravel', 'nextjs', 'nextcloud', 'spa_api', 'moodle', 'payment']);
  for (const p of list) assert.equal((await admin.post('/api/sites', base('p-' + p.id.replace('_', '-') + '.test', { preset: p.id }))).status, 201, p.id);
  assert.equal((await admin.post('/api/sites', base('x.test', { preset: 'nope' }))).body.field, 'preset');
  const wp = c.read('sites.json').find((s) => s.domain === 'p-wordpress.test'); const plain = await make('salin.test', { mode: 'block' });
  assert.equal(wp.mode, 'monitor'); assert.ok(wp.rate_rules.every((r) => r.action === 'monitor'));
  const r = await admin.post('/api/sites/bulk', { ids: [plain.id, 'nope'], change: { copy_policy_from: wp.id } });
  assert.deepEqual(r.body.results.map((x) => x.ok), [true, false]);
  const now = stored(plain.id);
  assert.deepEqual([now.rate_rules.length, now.path_rules.length, now.mode, now.domain], [2, 1, 'block', 'salin.test']);
  await admin.post('/api/sites/bulk', { ids: [plain.id], change: { add_trusted_ips: ['203.0.113.0/24'] } });
  assert.deepEqual([stored(plain.id).access_rules.trusted_ips, stored(plain.id).access_rules.allow_ips], [['203.0.113.0/24'], []]);
  assert.equal((await admin.post('/api/sites/bulk', { ids: [plain.id], change: { add_allow_ips: ['203.0.113.9'] } })).status, 400, 'would shut everybody else out');
  assert.equal((await admin.post('/api/sites/bulk', { ids: [plain.id], change: { add_block_ips: '203.0.113.0/24' } })).body.results[0].ok, false);
  assert.equal((await admin.post('/api/sites/bulk', { ids: [plain.id], change: { mode: 'x' } })).body.field, 'change.mode');
  assert.equal((await admin.post('/api/sites/bulk', { ids: [plain.id], change: { mode: 'off', add_trusted_ips: [] } })).status, 400);
});

// Two switches of the page used to have names the server refused, so they could not be saved.
test('every attack type the page offers can be switched off, and the engine knows it', async () => {
  const read = (f) => fs.readFileSync(require('node:path').join(__dirname, f), 'utf8');
  const page = read('../public/js/site/fields.js'); const keys = [...page.slice(page.indexOf('CATEGORIES = {'), page.indexOf('RATE_KEYS')).matchAll(/^ {2}(\w+): \[/gm)].map((m) => m[1]);
  assert.deepEqual([...keys].sort(), [...PROTECTION_KEYS].sort(), 'a switch that is missing on the page cannot be seen there when it is off');
  const engine = [...read('../../../dev/coraza/protection.go').matchAll(/`json:"(\w+)"`/g)].map((m) => m[1]);
  assert.deepEqual(keys.filter((k) => !engine.includes(k)), []);
  const s = await make('jenis.test');
  assert.equal((await admin.patch('/api/sites/' + s.id, { protection: Object.fromEntries(keys.map((k) => [k, false])) })).status, 200);
  assert.ok(keys.every((k) => stored(s.id).protection[k] === false));
  // console-10: four of them were left out of the state of the site, so it looked fully protected.
  for (const k of PROTECTION_KEYS) {
    const now = (await admin.patch('/api/sites/' + s.id, { protection: Object.fromEntries(PROTECTION_KEYS.map((x) => [x, x !== k])) })).body.site;
    assert.deepEqual(now.protection_off, [k]); assert.deepEqual(now.summary.notes.find((n) => n.code === 'protection_reduced').params.categories, [k]);
  }
});

test('what was stopped by mistake can be chosen by name; every number behind it is accepted', async () => {
  const s = await make('keliru.test'); const r = (await admin.get('/api/events/kinds?range=7d&site=keliru.test')).body;
  assert.ok(r.kinds.length > 40 && r.kinds.every((k) => k.title && k.text && k.group && k.recent === 0));
  const entries = r.kinds.flatMap((k) => k.rule_ids).map((rule_id) => ({ rule_id, scoped: true, enabled: true, path: '/a', path_match: 'prefix' }));
  const put = await admin.patch('/api/sites/' + s.id, { rule_exceptions: entries });
  assert.equal(put.status, 200, put.text); assert.equal(stored(s.id).rule_exceptions.length, entries.length);
});

test('standards: what is missing, what is safe to switch on, and that it really counts afterwards', async () => {
  const { DICT } = require('../lib/i18n'); const { SENTENCES, stepsOf } = require('../lib/standards');
  assert.deepEqual([...new Set(SENTENCES.filter((x) => !DICT.id[x]))], []);
  const s = await make('standar.test', { mode: 'monitor', policy: 'basic', protection: { injection: false }, tls_min: '1.1' });
  const get = async (who = admin) => { const r = await who.get('/api/sites/' + s.id + '/standards'); assert.equal(r.status, 200, r.text); return Object.fromEntries(r.body.standards.map((x) => [x.id, x])); };
  const all = await get(); const pci = Object.fromEntries(all.pci_dss.steps.map((x) => [x.id, x]));
  assert.deepEqual(Object.keys(all), ['pci_dss', 'iso_27001', 'uu_pdp']);
  assert.deepEqual(Object.fromEntries(Object.entries(pci).map(([k, v]) => [k, v.state])), {
    watch: 'done', block: 'careful', checks: 'set', https: 'done', certificate: 'todo', redirect: 'careful', tls: 'careful', hsts: 'todo', leaks: 'set', login: 'todo', scripts: 'todo' });
  assert.ok(Object.values(pci).every((x) => (x.state === 'careful') === !!x.risk && (x.state === 'todo') === !!x.where));
  assert.ok(all.pci_dss.system.some((x) => x.id === 'sign_in' && x.refs.join() === '8.4' && x.href === '/users'));
  // Saving everything that can be saved makes exactly these steps done, and nothing starts to block by surprise.
  for (const x of all.uu_pdp.steps.concat(all.pci_dss.steps)) if (x.set) assert.equal((await admin.patch('/api/sites/' + s.id, x.set)).status, 200, x.id);
  const then = await get(); const open = then.pci_dss.steps.filter((x) => x.state !== 'done').map((x) => x.id);
  assert.deepEqual(open, ['certificate', 'hsts', 'login', 'scripts']);
  const now = stored(s.id);
  assert.deepEqual([now.policy, now.protection.injection, now.tls_min, now.dlp.mode, now.upload_check.mode], ['standard', true, '1.2', 'monitor', 'monitor']);
  // What is stricter already is never lowered.
  const strict = { mode: 'block', policy: 'strict', protection: { xss: false }, tls_min: '1.3', upload_check: { mode: 'block' }, dlp: { enabled: false, mode: 'block' } };
  const by = Object.fromEntries(stepsOf(strict, 'iso_27001', { trusted: true, days_left: 60 }).map((x) => [x.id, x]));
  assert.deepEqual([by.watch.state, by.tls.state, by.uploads.state, by.checks.state, by.leaks.state, by.hsts.state], ['done', 'done', 'done', 'careful', 'careful', 'careful']);
  assert.ok(!('policy' in by.checks.set) && !('mode' in by.leaks.set.dlp));
  const none = Object.fromEntries(stepsOf({ mode: 'off', tls: 'off' }, 'pci_dss', {}).map((x) => [x.id, x.state]));
  assert.deepEqual([none.watch, none.https, none.redirect, none.hsts, none.tls], ['set', 'careful', 'todo', 'todo', 'todo']);
});

test('reading writes nothing; deleting removes only its own files', async () => {
  const s = await make('hapus.test'); await until(async () => stored(s.id).dns_checked_at);
  // Byte for byte, the DNS answers too. Only the check 15 seconds after the start may come in between, once.
  const was = settings();
  for (let round = 1; ; round += 1) {
    const bytes = fs.readFileSync(c.file('sites.json'), 'utf8');
    for (const u of ['', '/revisions', '/verify-dns']) assert.equal((await admin.get('/api/sites/' + s.id + u)).status, 200);
    assert.equal(settings(), was);
    if (fs.readFileSync(c.file('sites.json'), 'utf8') === bytes) break;
    assert.ok(round < 2, 'reading changed sites.json');
  }
  assert.equal((await admin.post('/api/sites/' + s.id + '/verify-dns')).body.dns.state, 'mismatch');
  assert.equal((await admin.del('/api/sites/' + s.id)).status, 200);
  assert.equal(c.exists('certs/hapus.test/privkey.pem'), false); assert.equal(c.exists('certs/a.test/privkey.pem'), true);
  assert.equal((await admin.get('/api/sites/' + s.id)).status, 404); assert.equal((await admin.del('/api/sites/' + s.id)).status, 404);
});

test('the engine state is shown honestly', async () => {
  const s = (await make('status.test')); const status = c.engine.status;
  c.engine.status = (sha) => { const v = status(sha); v.geoip.enabled = false; v.origins = [{ domain: 'status.test', origin: '10.0.0.1:80', healthy: false, since: 'x', last_error: 'refused' }]; v.config.site_errors = [{ domain: 'a.test', error: 'bad', serving: 'none' }]; return v; };
  await admin.patch('/api/sites/' + s.id, { geo_block: { mode: 'block', countries: ['KP'] } });
  const got = (await admin.get('/api/sites')).body.sites; const mine = got.find((x) => x.id === s.id);
  assert.deepEqual(mine.origin_status, [{ state: 'down', since: 'x', last_error: 'refused' }]);
  assert.ok(mine.summary.notes.some((n) => n.code === 'country_no_data')); assert.equal(got.find((x) => x.domain === 'a.test').summary.state, 'error');
  c.engine.status = status;
});

test('second-person approval: weakening waits, another administrator decides, outdated requests are refused', async () => {
  await admin.post('/api/users', { username: 'budi', password: 'Kebun-Melati-2026', role: 'admin' });
  await admin.post('/api/users', { username: 'oki', password: 'Kebun-Kenanga-2026', role: 'operator' });
  const budi = await c.login('budi', 'Kebun-Melati-2026'); const oki = await c.login('oki', 'Kebun-Kenanga-2026');
  // While both passwords come from the same administrator, he could be both of them.
  for (const [who, current] of [[budi, 'Kebun-Melati-2026'], [oki, 'Kebun-Kenanga-2026']]) assert.equal((await who.post('/api/account/password', { current, new: 'Sawah-Hijau-2026' })).status, 200);
  const s = await make('setuju.test', { mode: 'block' }); const url = '/api/sites/' + s.id;
  assert.equal((await admin.put('/api/settings', { approval: { required: true } })).status, 200);
  assert.equal((await oki.patch(url, { policy: 'strict' })).status, 200, 'strengthening does not wait');
  const p = await oki.patch(url, { mode: 'monitor' });
  assert.equal(p.status, 202, p.text); assert.ok(p.body.pending.id); assert.equal(stored(s.id).mode, 'block');
  for (const [m, u, b] of [['POST', url + '/exceptions', { rules: [942100], path: '/x' }], ['PATCH', url, { bypass_rules: [{ path: '/x', match: 'prefix' }] }], ['DELETE', url], ['POST', '/api/sites/bulk', { ids: [s.id], change: { mode: 'off' } }], ['PATCH', url, { domain: 'lain2.test' }]]) {
    assert.equal((await oki.request(m, u, { json: b })).status, 202, m + ' ' + u);
  }
  const list = (await budi.get('/api/changes')).body; assert.equal(list.waiting, 6);
  const first = list.changes.find((x) => x.id === p.body.pending.id);
  assert.deepEqual([first.requested_by, first.reasons[0].kind, first.diff[0].diff[0].field, first.can_decide], ['oki', 'mode', 'mode', true]);
  assert.equal((await oki.post('/api/changes/' + first.id + '/approve')).status, 403);
  const own = await admin.patch(url, { mode: 'off' }); assert.equal((await admin.post('/api/changes/' + own.body.pending.id + '/approve')).body.code, 'own_change');
  assert.equal((await budi.post('/api/changes/' + own.body.pending.id + '/reject', { reason: 'tidak perlu' })).body.change.state, 'rejected');
  const ok = await budi.post('/api/changes/' + first.id + '/approve'); assert.equal(ok.status, 200, ok.text);
  assert.equal(stored(s.id).mode, 'monitor'); assert.equal((await budi.post('/api/changes/' + first.id + '/approve')).status, 409);
  const rev = (await admin.get(url + '/revisions')).body.revisions[0]; assert.deepEqual([rev.actor, rev.approved_by], ['oki', 'budi']);
  assert.match(fs.readFileSync(c.file('audit.log'), 'utf8'), /"actor":"budi","action":"site.update".*requested_by=oki/);
  const old = (await budi.get('/api/changes')).body.changes.find((x) => x.action === 'delete');
  assert.equal((await budi.post('/api/changes/' + old.id + '/approve')).body.code, 'stale'); assert.ok(stored(s.id));
  const token = (await admin.post('/api/tokens', { name: 'ci', role: 'admin' })).body.token;
  const q = await oki.del(url); assert.equal((await c.client().post('/api/changes/' + q.body.pending.id + '/approve', {}, { headers: { Authorization: 'Bearer ' + token } })).body.code, 'person_needed');
  assert.equal((await budi.post('/api/changes/' + q.body.pending.id + '/approve')).status, 200); assert.equal(stored(s.id), undefined);
  await admin.put('/api/settings', { approval: { required: false } });
});
