'use strict';
// ---------------------------------------------------------------------------
// Paths with servers or a sign-in of their own (lib/routes.js): what is stored, that a
// password or its hash leaves the Console nowhere, the order, and the real engine with the
// file that the Console wrote.
// ---------------------------------------------------------------------------
process.env.WAF_ENGINE = 'coraza';
const assert = require('node:assert/strict');
const { execFileSync, spawn, spawnSync } = require('node:child_process');
const fs = require('node:fs');
const http = require('node:http');
const os = require('node:os');
const path = require('node:path');
const { after, before, test } = require('node:test');
const zlib = require('node:zlib');
const { Client, listen, ownPort, pageModule, startConsole } = require('./helper');
const { validatePayload } = require('../lib/policy');
const { openBelow, sha512Crypt, weaker } = require('../lib/routes');

const ENGINE = path.join(__dirname, '..', '..', '..', 'dev', 'coraza'); const RULES = path.join(__dirname, '..', '..', 'waf');
const PASS = 'Kebun-Melati-2026'; const SANDI = 'Mangga-Harum-88'; const LAIN = 'Rambutan-Segar-77';
const origins = [{ scheme: 'http', host: '192.0.2.1', port: '80' }];
const login = (...users) => ({ basic: { users } });
const ana = { name: 'ana', password: SANDI };

let c; let admin; let n = 0;
before(async () => { c = await startConsole(); admin = await c.login(); });
const stored = (id) => c.read('sites.json').find((s) => s.id === id);
const shown = async (id) => (await admin.get('/api/sites/' + id)).body.site;
async function create(more = {}) {
  const r = await admin.post('/api/sites', { domain: 'situs' + (n += 1) + '.test', origins, tls: 'off', ...more }); assert.equal(r.status, 201, r.text);
  return r.body.site.id;
}
const save = (id, routes) => admin.patch('/api/sites/' + id, { routes });
// The check alone: { routes, warnings } or { field, error }.
async function check(routes, now = {}) {
  const warnings = [];
  try { return { routes: (await validatePayload({ routes }, { partial: true, existing: { tls: 'automatic', redirect: true, origins, ...now }, warnings })).routes, warnings: warnings.map((w) => [w.field, w.message]) }; } catch (e) { return { field: e.extra.field, error: e.message }; }
}

test('the hash is the one that openssl and every htpasswd reader make', () => {
  // openssl passwd -6 -salt ...
  for (const [password, salt, hash] of [
    ['Sandi-Uji 1', 'garam.uji/12', '.D5egcHXY01KumGC9wnOdiMpnfp/s3JmHx4WzcVj2q48Nf77cjPZ5kiB5oIvSCJVkvo1BiSR9bqmifLMTa3TK/'],
    ['x', 'a', 'AvQLBHPFSbE4d9QOBrglBdXuv.jRoEFLHgWJlsZ6XhNHrxkMbotj9kAr0GGhdZ5XM6DM29/LJ9jZin3Aj8Tph0'],
    ['k'.repeat(130), '0123456789abcdef', 'N2EjRluHAZjR/eUAjDVdKTHyztwgwUz4lOJPgQVQJiNB1z04uS9Z1nmNLGPk34Jg7WWf02G0So0fx5swY8UWb0'],
  ]) assert.equal(sha512Crypt(password, salt), '$6$' + salt + '$' + hash);
});

test('a password is stored as a hash and never leaves the Console again', async () => {
  const id = await create(); const r = await save(id, [{ path: '/admin', auth: login(ana) }]); assert.equal(r.status, 200, r.text);
  const { hash } = stored(id).routes[0].auth.basic.users[0]; assert.match(hash, /^\$6\$[./\w]{16}\$[./\w]{86}$/);
  assert.equal(sha512Crypt(SANDI, hash.split('$')[2]), hash); assert.equal(JSON.stringify(stored(id)).includes(SANDI), false);
  const user = (await shown(id)).routes[0].auth.basic.users[0]; assert.deepEqual([user.name, user.password_set, Object.keys(user).sort()], ['ana', true, ['key', 'name', 'password_set']]);
  // A second password, so that a difference with both hashes exists.
  assert.equal((await save(id, [{ path: '/admin', auth: login({ name: 'ana', password: LAIN }) }])).status, 200);
  const second = stored(id).routes[0].auth.basic.users[0].hash; assert.notEqual(second, hash);
  const versions = (await admin.get('/api/sites/' + id + '/revisions')).body.revisions; const last = await admin.get('/api/sites/' + id + '/revisions/' + versions[0].rev);
  assert.deepEqual(last.body.diff.map((d) => d.field), ['routes'], 'the change is visible'); assert.notDeepEqual(last.body.diff[0].before, last.body.diff[0].after);
  const bundle = await new Promise((resolve) => { http.get({ host: '127.0.0.1', port: c.port, path: '/api/support/bundle', headers: { Cookie: admin.cookie() } }, (res) => { const p = []; res.on('data', (d) => p.push(d)); res.on('end', () => resolve(zlib.gunzipSync(Buffer.concat(p)).toString())); }); });
  assert.equal(JSON.parse(bundle).sites.find((s) => s.domain === stored(id).domain).routes[0].auth.basic.users, 1, 'support sees how many people, not who');
  const readable = await admin.get('/api/backup/export');
  const everything = { answer: r.text, one: JSON.stringify(await shown(id)), list: (await admin.get('/api/sites')).text, versions: JSON.stringify(versions), version: last.text, bundle, readable: readable.text, audit: JSON.stringify(c.read('audit.log')), log: c.output };
  for (const [where, text] of Object.entries(everything)) for (const secret of [SANDI, LAIN, hash, second, hash.split('$')[3], second.split('$')[3]]) assert.equal(text.includes(secret), false, 'in ' + where);
  assert.deepEqual([readable.body.sections.sites.state, readable.body.sections.revisions.state], ['redacted', 'redacted']); assert.equal(readable.body.secrets_included, false);
});

test('saving without a new password keeps the old one, also under another path or name', async () => {
  const id = await create({ routes: [{ path: '/admin', auth: login(ana, { name: 'budi', password: LAIN }) }] }); const [a, b] = stored(id).routes[0].auth.basic.users.map((u) => u.hash);
  const hashes = () => Object.fromEntries(stored(id).routes.flatMap((r) => r.auth.basic.users.map((u) => [r.path + ' ' + u.name, u.hash])));
  // As the page and a script send it back: exactly what they got.
  const site = await shown(id); assert.equal((await admin.put('/api/sites/' + id, site)).status, 200); assert.deepEqual(hashes(), { '/admin ana': a, '/admin budi': b });
  const users = (await shown(id)).routes[0].auth.basic.users;
  assert.equal((await save(id, [{ path: '/kelola', auth: login({ ...users[1], name: 'budiman' }, users[0]) }])).status, 200); assert.deepEqual(hashes(), { '/kelola budiman': b, '/kelola ana': a });
  // A script that knows only the names; and a name nobody has a password for.
  assert.equal((await save(id, [{ path: '/kelola', auth: login({ name: 'ana' }) }])).status, 200); assert.deepEqual(hashes(), { '/kelola ana': a });
  for (const [routes, field] of [
    [[{ path: '/kelola', auth: login({ name: 'ana' }, { name: 'citra' }) }], 'routes[0].auth.basic.users[1].password'], [[{ path: '/lain', auth: login({ name: 'ana' }) }], 'routes[0].auth.basic.users[0].password'],
    [[{ path: '/kelola', auth: login({ name: 'ana', password_set: true, key: '0123456789abcdef' }) }], 'routes[0].auth.basic.users[0].password'],
  ]) { const r = await save(id, routes); assert.deepEqual([r.status, r.body.field], [400, field], r.text); }
  assert.deepEqual(hashes(), { '/kelola ana': a });
  // Another setting changes nothing here.
  assert.equal((await admin.patch('/api/sites/' + id, { conn_limit: 9 })).status, 200); assert.deepEqual(hashes(), { '/kelola ana': a });
});

test('users: what is refused, a line of htpasswd is taken, an empty list closes the page', async () => {
  const one = (u) => check([{ path: '/admin', auth: login(u) }]);
  for (const [u, field] of [
    [{ name: '', password: SANDI }, 'name'], [{ name: 'a:b', password: SANDI }, 'name'], [{ name: 'ana', password: 'pendek' }, 'password'], [{ name: 'ana', password: 'password123' }, 'password'], [{ name: 'ana', password: 'x'.repeat(8) + '\u0000' + 'yzabc' }, 'password'],
    [{ name: 'ana', password: 'Aé'.repeat(400) }, 'password'], [{ name: 'ana', password: 12345678 }, 'password'], [{ name: 'ana', hash: 'rahasia' }, 'hash'], [{ name: 'ana', hash: '$2y$15$' + 'a'.repeat(53) }, 'hash'], [{ name: 'ana', hash: '$6$x$' + 'a'.repeat(85) }, 'hash'], [{ name: 'ana', role: 'admin', password: SANDI }, 'role'],
  ]) assert.equal((await one(u)).field, 'routes[0].auth.basic.users[0].' + field, JSON.stringify(u).slice(0, 80));
  assert.equal((await check([{ path: '/admin', auth: login(ana, { ...ana, password: LAIN }) }])).field, 'routes[0].auth.basic.users[1].name');
  for (const hash of ['$2y$05$' + 'a'.repeat(53), '$apr1$r31.....$HqJZimcKQFAMYayBlzkrA/', '{SHA}VBPuJHI7uixaa6LQGWx4s+5GKNE=', '$5$abcdefghijklmnop$' + 'Z'.repeat(43)]) assert.equal((await one({ name: 'ana', hash })).routes[0].auth.basic.users[0].hash, hash);
  const empty = await check([{ path: '/admin', auth: login() }]); assert.deepEqual(empty.routes[0].auth, { basic: { users: [] } }, 'the sign-in stays, so nobody gets in'); assert.match(empty.warnings[0][1], /Nobody can open \/admin/);
  assert.equal((await check([{ path: '/admin', auth: {} }])).field, 'routes[0].auth'); assert.equal((await check([{ path: '/admin', auth: { basic: null } }])).field, 'routes[0].auth');
  const many = Array.from({ length: 51 }, (_, i) => ({ name: 'u' + i, password: SANDI + i })); assert.match((await check([{ path: '/admin', auth: login(...many) }])).error, /at most 50 new passwords/);
});

test('the list is sorted by how exact a path is, whatever order it was sent in', async () => {
  const paths = [['prefix', '/'], ['regex', '/api/v[0-9]+/xyz'], ['prefix', '/api'], ['exact', '/api'], ['prefix', '/admin/laporan'], ['prefix', '/admin'], ['exact', '/admin/laporan/terbuka']].map(([match, path_]) => ({ match, path: path_ }));
  const want = ['exact /admin/laporan/terbuka', 'exact /api', 'regex /api/v[0-9]+/xyz', 'prefix /admin/laporan', 'prefix /admin', 'prefix /api', 'prefix /'];
  for (const list of [paths, [...paths].reverse(), [...paths.slice(3), ...paths.slice(0, 3)]]) assert.deepEqual((await check(list)).routes.map((r) => r.match + ' ' + r.path), want);
  // The one without a sign-in was sent first and would have opened everything.
  const { routes, warnings } = await check([{ path: '/' }, { path: '/admin/publik' }, { path: '/admin', auth: login(ana) }]);
  assert.deepEqual(routes.map((r) => [r.path, !!r.auth]), [['/admin/publik', false], ['/admin', true], ['/', false]]); assert.deepEqual(warnings.map((w) => w[0]), ['routes[0]'], 'and an open path inside a closed one is told'); assert.match(warnings[0][1], /\/admin\/publik opens without a sign-in, although it lies under \/admin/);
  assert.deepEqual(openBelow([{ match: 'prefix', path: '/administrator' }, { match: 'prefix', path: '/admin', auth: {} }]), [], '/administrator is another page');
});

test('a path that the engine would never find, or that nobody can put in order, is refused', async () => {
  for (const bad of ['/%61dmin', '/ruang%20kerja', '//admin', '/x/../admin', '/./admin', '/admin/..', '/a\\b', 'admin', '/a?b', '/a#b', '/a b', '']) assert.equal((await check([{ path: bad, auth: login(ana) }])).field, 'routes[0].path', bad);
  assert.equal((await check([{ path: '/admin/' }])).routes[0].path, '/admin', 'the slash at the end means the same'); assert.equal((await check([{ path: '/admin' }, { path: '/admin/' }])).field, 'routes[1].path', 'twice');
  const css = { match: 'regex', path: '/.*\\.css', origins }; const adminOnly = { path: '/admin', auth: login(ana) };
  assert.match((await check([css, adminOnly])).error, /may also cover \/admin/); assert.equal((await check([{ match: 'regex', path: '(?i)/admin.*', auth: login(ana) }, { path: '/lain' }])).field, 'routes[0].path'); assert.ok((await check([css, { path: '/lain' }])).routes, 'without any protection the longer one counts');
  assert.ok((await check([{ match: 'regex', path: '/berkas/[0-9]+', origins }, adminOnly])).routes, 'they never meet'); assert.equal((await check([{ match: 'regex', path: '/admin?/x' }, adminOnly])).field, 'routes[0].path'); assert.equal((await check([{ match: 'regex', path: '/berkas|/admin' }, adminOnly])).field, 'routes[0].path');
});

// Every way in which an entry can open pages that another one protects. The engine takes the
// entry that fits first, so all of these were open without a word (seen with the real engine).
test('an entry that opens protected pages is told, and needs a second person', async () => {
  const gate = login(ana); const admin_ = { path: '/admin', auth: gate }; const office = { path: '/kantor', allow_ips: ['203.0.113.0/24'] }; const own = [{ scheme: 'http', host: '192.0.2.9', port: '80' }];
  for (const [closed, open, said] of [
    [admin_, { path: '/admin/publik' }, /^\/admin\/publik opens without a sign-in, although it lies under \/admin\./],
    [admin_, { match: 'exact', path: '/admin' }, /^The page \/admin itself opens without a sign-in/],
    [admin_, { path: '/Admin' }, /^\/Admin opens without/], [admin_, { match: 'exact', path: '/ADMIN/x' }, /^\/ADMIN\/x opens without/], [{ ...admin_, match: 'exact' }, { match: 'exact', path: '/Admin' }, /^\/Admin opens without/],
    [{ match: 'regex', path: '/admin.*', auth: gate }, { match: 'exact', path: '/admin/x' }, /although it lies under \/admin\.\*/],
    [admin_, { path: '/app', replace_prefix: '/' }, /^Through \/app the pages of \/admin open without a sign-in, because the server gets \/ in place of \/app/], [admin_, { path: '/app', replace_prefix: '/admin/laporan' }, /^Through \/app/], [{ ...admin_, match: 'exact' }, { path: '/app', replace_prefix: '/' }, /^Through \/app/],
    [{ ...admin_, origins: own }, { path: '/app', replace_prefix: '/', origins: own }, /^Through \/app/], [admin_, { path: '/app', replace_prefix: '/', origins }, /^Through \/app/], [{ ...admin_, replace_prefix: '/kelola' }, { path: '/app', replace_prefix: '/Kelola/x' }, /^Through \/app/],
    [office, { path: '/Kantor' }, /^\/Kantor opens for every address/], [office, { match: 'exact', path: '/kantor' }, /^The page \/kantor itself opens for every address/], [office, { path: '/app', replace_prefix: '/' }, /^Through \/app the pages of \/kantor open for every address/],
  ]) {
    const what = JSON.stringify([closed, open]).slice(0, 300); const { routes, warnings } = await check([closed, open]); assert.ok(routes, what);
    assert.deepEqual(warnings.filter((w) => said.test(w[1])).length, 1, what + JSON.stringify(warnings)); const before_ = routes.filter((r) => r.auth || r.allow_ips);
    assert.equal(weaker(before_, routes, {}, { origins }), true, what); assert.equal(weaker([], routes, {}, { origins }), false, 'both at once: nothing was protected before');
    assert.equal(weaker(routes, routes, {}, { origins }), false); assert.equal(weaker(routes.filter((r) => !before_.includes(r)), routes, {}, { origins }), false, 'to protect more needs nobody');
  }
  for (const [closed, open] of [
    [admin_, { path: '/administrator' }], [admin_, { path: '/' }], [{ ...admin_, match: 'exact' }, { path: '/admin' }], [admin_, { path: '/app', replace_prefix: '/', origins: own }], [admin_, { path: '/app', replace_prefix: '/toko' }], [{ match: 'regex', path: '/berkas/[0-9]+', auth: gate }, { match: 'exact', path: '/berkas/umum' }],
  ]) { const { routes, warnings } = await check([closed, open]); assert.deepEqual(warnings, [], JSON.stringify(open)); assert.equal(weaker(routes.filter((r) => r.auth), routes, {}, { origins }), false); }
  // The same path leads somewhere else now, or lets in other people than the one above it.
  const [plain, moved] = [[admin_, { path: '/app' }], [admin_, { path: '/app', replace_prefix: '/' }]]; const list = (await check(plain)).routes; const hash = list.find((r) => r.auth).auth; const next = moved.map((r) => ({ match: 'prefix', ...r, ...(r.auth ? { auth: hash } : {}) }));
  assert.equal(weaker(list, next, {}, { origins }), true); assert.equal(weaker(next, list, {}, { origins }), false);
  const other = (await check([admin_, { path: '/admin/x', auth: login({ name: 'budi', password: LAIN }) }])).routes; assert.equal(weaker(other.filter((r) => r.path === '/admin'), other, {}, { origins }), true, 'budi may come in below /admin now');
  assert.equal(weaker([{ match: 'prefix', path: '/admin', auth: hash }], [{ match: 'prefix', path: '/admin/x', auth: hash }, { match: 'prefix', path: '/admin', auth: hash }], {}, { origins }), false, 'the same people');
  assert.equal(weaker([{ match: 'prefix', path: '/', block_ips: ['192.0.2.8'] }], [{ match: 'prefix', path: '/api' }, { match: 'prefix', path: '/', block_ips: ['192.0.2.8'] }]), true, 'the blocked address comes in there');
});

test('a sign-in in front of pages that the server also has elsewhere is told', async () => {
  const kelola = { path: '/kelola', replace_prefix: '/admin', auth: login(ana) }; const said = async (...more) => (await check([kelola, ...more])).warnings.map((w) => w[1]);
  assert.deepEqual(await said(), ['The server has the pages of /kelola at /admin as well, and there they open without a sign-in. Protect /admin too.']); assert.equal((await said({ path: '/' })).length, 1);
  assert.deepEqual(await said({ path: '/admin', auth: login(ana) }), []); assert.deepEqual((await check([{ ...kelola, origins: [{ scheme: 'http', host: '192.0.2.9', port: '80' }] }])).warnings, [], 'another server');
  assert.match((await check([{ path: '/kelola', replace_prefix: '/admin', allow_ips: ['192.0.2.7'] }])).warnings[0][1], /at \/admin as well, and there they open for every address/);
});

test('an expression that fits no path is refused for a path of its own and told for the older rules', async () => {
  for (const bad of ['admin', '^admin', '(admin|kelola)', '(?i)admin', '$', '\\badmin', 'a*b']) assert.equal((await check([{ match: 'regex', path: bad, auth: login(ana) }])).field, 'routes[0].path', bad);
  for (const good of ['/admin', '^/admin', '.*admin', '(?i)/Admin', '[/]admin', 'x|/admin', '(x|/)admin', '', 'a*', '/']) if (good) assert.ok((await check([{ match: 'regex', path: good, auth: login(ana) }])).routes, good);
  const say = async (rule) => { const warnings = []; await validatePayload(rule, { partial: true, existing: { origins }, warnings }); return warnings.map((w) => w.field); };
  const shut = (path_) => ({ path_rules: [{ path: path_, match: 'regex', action: 'block' }] }); assert.deepEqual(await say(shut('admin')), ['path_rules[0].path']); assert.deepEqual(await say(shut('/admin')), []); assert.deepEqual(await say({ bypass_rules: [{ path: 'admin', match: 'regex' }] }), ['bypass_rules[0].path']);
});

test('nothing is kept in memory behind a sign-in, and that is told', async () => {
  const kept = { cache: { enabled: true, paths: ['/aset', '/admin/aset'] } }; const say = async (routes) => (await check(routes, kept)).warnings.map((w) => w[1]).filter((w) => /kept/.test(w));
  assert.deepEqual(await say([{ path: '/admin', auth: login(ana) }]), ['Nothing is kept for /admin/aset, because /admin asks for a sign-in.']); assert.equal((await say([{ path: '/', auth: login(ana) }])).length, 2);
  assert.deepEqual(await say([{ path: '/admin/aset' }, { path: '/admin', auth: login(ana) }]), [], 'the more exact path counts');
});

test('servers of a path, the external sign-in and what belongs together', async () => {
  const at = async (r) => (await check([{ path: '/api', ...r }])).field; const ext = (x) => ({ auth: { external: { url: 'http://192.0.2.9:4180/oauth2/auth', ...x } } });
  const good = await check([{ path: '/api', origins: ['http://192.0.2.7:9000'], replace_prefix: '/', ...ext({ signin: 'https://$host/oauth2/start?rd=$escaped_request_uri', response_headers: ['X-Auth-Request-Email'], timeout: 10 }) }]);
  assert.deepEqual(good.routes[0].origins, [{ scheme: 'http', host: '192.0.2.7', port: '9000', addr: '192.0.2.7:9000' }]); assert.deepEqual(good.warnings, []);
  for (const [r, field] of [
    [{ origins: [{ host: '' }] }, 'origins[0].host'], [{ origins: ['http://192.0.2.7', 'https://192.0.2.8'] }, 'origins'], [{ origins: [{ ...origins[0], is_backup: true }] }, 'origins'], [{ health_check: { path: '/sehat' } }, 'health_check'], [{ origin_options: { tls_verify: false } }, 'origin_options'],
    [{ replace_prefix: 'x' }, 'replace_prefix'], [{ replace_prefix: '/x?y' }, 'replace_prefix'], [{ match: 'exact', replace_prefix: '/x' }, 'replace_prefix'], [{ allow_ips: ['besok'] }, 'allow_ips[0]'], [{ apa: 1 }, 'apa'],
    [ext({ url: '' }), 'auth.external.url'], [ext({ url: 'authelia:9091' }), 'auth.external.url'], [ext({ url: 'http://user:rahasia@192.0.2.9/' }), 'auth.external.url'], [ext({ url: 'http://192.0.2.9/$cookie' }), 'auth.external.url'], [ext({ url: 'http://192.0.2.9/#x' }), 'auth.external.url'], [ext({ url: 'http://169.254.169.254/' }), 'auth.external.url'],
    [ext({ signin: '//evil.test/' }), 'auth.external.signin'], [ext({ signin: 'javascript:alert(1)' }), 'auth.external.signin'], [ext({ response_headers: ['X-Aerish-Node'] }), 'auth.external.response_headers[0]'], [ext({ response_headers: ['Host'] }), 'auth.external.response_headers[0]'], [ext({ method: 'TRACE' }), 'auth.external.method'], [ext({ timeout: 61 }), 'auth.external.timeout'],
  ]) assert.equal(await at(r), 'routes[0].' + field, JSON.stringify(r));
  // Names and passwords over a connection that everybody can read, and two that want one header.
  const say = async (now) => (await check([{ path: '/admin', auth: login(ana) }], now)).warnings.map((w) => w[1]).join('\n');
  assert.equal(await say({}), ''); assert.match(await say({ tls: 'off' }), /HTTPS is off/); assert.match(await say({ redirect: false }), /redirect to HTTPS/); assert.match(await say({ api_security: { jwt: { mode: 'block', jwks_url: 'https://masuk.test/k' } } }), /same header/); assert.equal(await say({ api_security: { jwt: { mode: 'block', header: 'X-Token' } } }), '');
});

test('the servers of a path are looked at like those of the site, and stand in the overview', async () => {
  const id = await create(); const bad = await save(id, [{ path: '/api', origins: [{ host: '0.0.0.0', port: 80 }] }]); assert.deepEqual([bad.status, bad.body.field], [400, 'routes[0].origins[0].host']);
  assert.equal((await save(id, [{ path: '/api', origins: [{ host: '192.0.2.50', port: 9000 }] }])).status, 200); const { domain } = stored(id);
  const was = c.engine.status; c.engine.status = (sha) => ({ ...was(sha), origins: [{ domain, origin: 'http://192.0.2.1:80', healthy: true }, { domain, origin: 'http://192.0.2.50:9000', healthy: false, last_error: 'refused' }] });
  try { await new Promise((r) => { setTimeout(r, 5100); }); assert.deepEqual((await shown(id)).origin_status.map((o) => o.state), ['up', 'down']); } finally { c.engine.status = was; }
  const block = await admin.post('/api/blocklist', { ips: ['192.0.2.50'], scope: 'global', dry_run: true }); assert.ok(JSON.stringify(block.body).includes('192.0.2.50'), block.text.slice(0, 300));
});

test('other sites do not get the paths of a site; going back brings its passwords back', async () => {
  const [from, to] = [await create({ routes: [{ path: '/admin', auth: login(ana) }] }), await create({ routes: [{ path: '/kasir', auth: login({ name: 'budi', password: LAIN }) }] })]; const own = stored(to).routes;
  assert.equal((await admin.post('/api/sites/bulk', { ids: [to], change: { copy_policy_from: from } })).status, 200); assert.deepEqual(stored(to).routes, own);
  const before_ = stored(from).routes; assert.equal((await save(from, [])).status, 200); assert.deepEqual(stored(from).routes, []);
  const back = await admin.post('/api/sites/' + from + '/rollback', { version: 1 }); assert.equal(back.status, 200, back.text); assert.deepEqual(stored(from).routes, before_); assert.equal(back.text.includes(before_[0].auth.basic.users[0].hash), false);
  // What only the engine knows and somebody wrote into the file stays, also when the path moves.
  await c.restart(() => { const sites = c.read('sites.json'); sites.find((s) => s.id === to).routes[0].cors = { allow_origins: ['https://a.test'] }; fs.writeFileSync(c.file('sites.json'), JSON.stringify(sites)); });
  const [route] = (await shown(to)).routes; assert.equal((await save(to, [{ ...route, path: '/toko' }])).status, 200); assert.deepEqual([stored(to).routes[0].path, stored(to).routes[0].cors], ['/toko', { allow_origins: ['https://a.test'] }]);
  assert.equal((await save(to, [{ ...route, path: '/toko', cors: { allow_origins: ['*'] } }])).status, 400, 'but nobody can change it here');
});

test('backup: readable without the passwords, back again with those that this server has', async () => {
  const first = await startConsole(); const boss = await first.login(); const users = login(ana, { name: 'budi', password: LAIN });
  const made = await boss.post('/api/sites', { domain: 'toko.test', origins, tls: 'off', routes: [{ path: '/admin', auth: users }] }); assert.equal(made.status, 201, made.text);
  const routesOf = (x) => x.read('sites.json').find((s) => s.domain === 'toko.test').routes; const all = routesOf(first);
  const plain = (await boss.get('/api/backup/export')).body; assert.deepEqual(plain.data.sites[0].routes[0].auth.basic.users.map((u) => u.hash), ['', '']);
  const whole = (await boss.post('/api/backup/export', { passphrase: PASS, include_secrets: true })).body;
  const back = (cl, bundle, more = {}) => cl.post('/api/backup/import', { bundle, mode: 'replace', ...more });
  // The same server: nothing is lost, and nothing counts as changed.
  const same = await back(boss, plain); assert.equal(same.status, 200, same.text); assert.deepEqual(same.body.sites.changed, []); assert.deepEqual(routesOf(first), all);
  // Another one: the path stays closed until somebody sets the passwords again.
  const second = await startConsole(); const other = await second.login(); const r = await back(other, plain); assert.equal(r.status, 200, r.text);
  const word = r.body.attention.find((x) => x.code === 'path_passwords_missing'); assert.deepEqual([word.params.domain, word.params.names], ['toko.test', 'ana, budi']); assert.deepEqual(routesOf(second)[0].auth.basic.users, [{ name: 'ana', hash: '' }, { name: 'budi', hash: '' }]);
  const id = second.read('sites.json')[0].id; const seen = (await other.get('/api/sites/' + id)).body.site.routes; assert.deepEqual(seen[0].auth.basic.users.map((u) => u.password_set), [false, false]);
  assert.equal((await other.patch('/api/sites/' + id, { routes: seen })).body.field, 'routes[0].auth.basic.users[0].password');
  // An older version from the same file: it can be used, and says who has no password any more.
  const emptied_ = (await other.get('/api/sites/' + id + '/revisions')).body.revisions.map((v) => v.rev); assert.equal((await other.patch('/api/sites/' + id, { routes: [{ path: '/admin', auth: login({ name: 'budi', password: LAIN }) }] })).status, 200); const { hash } = routesOf(second)[0].auth.basic.users[0];
  const old = await other.post('/api/sites/' + id + '/rollback', { version: emptied_[0] }); assert.equal(old.status, 200, old.text); assert.deepEqual(old.body.not_restored.map((x) => [x.field, x.params.names]), [['routes', 'ana']]); assert.deepEqual(routesOf(second)[0].auth.basic.users, [{ name: 'budi', hash }], 'ana is left out, so nobody comes in with an empty password');
  assert.equal((await back(other, whole, { passphrase: PASS })).status, 200); assert.deepEqual(routesOf(second), all, 'with a passphrase everything comes back');
});

test('a key in the address of a sign-in or of token keys: not for viewers, not in a readable backup, and back again where it is known', async () => {
  const x = await startConsole(); const boss = await x.login(); const KEY = 'kunci-rahasia-77'; const tidy = (v) => JSON.stringify(v);
  const external = { url: 'https://10.0.0.7/cek?key=' + KEY + '&m=$request_method', signin: 'https://10.0.0.7/?rd=$scheme://$host$request_uri&app=' + KEY };
  const jwt = { mode: 'block', jwks_url: 'https://kunci.test/jwks.json?' + KEY };
  const made = await boss.post('/api/sites', { domain: 'toko.test', origins, tls: 'off', routes: [{ path: '/admin', auth: { external } }], api_security: { jwt } }); assert.equal(made.status, 201, made.text);
  const url = '/api/sites/' + made.body.site.id; assert.equal((await boss.patch(url, { routes: [{ path: '/admin', auth: { external: { ...external, url: external.url + '&baru=' + KEY } } }], api_security: { jwt: { ...jwt, jwks_url: jwt.jwks_url + '2' } } })).status, 200);
  assert.equal((await boss.post('/api/users', { username: 'lihat', password: PASS, role: 'viewer' })).status, 201); const viewer = await x.login('lihat', PASS);
  assert.equal((await boss.post('/api/users', { username: 'wakil', password: PASS, role: 'admin' })).status, 201);
  assert.equal((await boss.put('/api/settings', { approval: { required: true } })).status, 200); assert.equal((await boss.patch(url, { mode: 'off', api_security: { jwt: { mode: 'off', jwks_url: jwt.jwks_url } } })).status, 202); assert.equal((await boss.put('/api/settings', { approval: { required: false } })).status, 200);
  for (const at of ['/api/sites', url, url + '/revisions', url + '/revisions/1', url + '/revisions/2', '/api/changes']) {
    const [seen, own] = [await viewer.get(at), await boss.get(at)]; assert.equal(seen.status, 200, at); assert.ok(!seen.text.includes(KEY), at + ' ' + seen.text);
    if (!at.endsWith('/revisions')) { assert.ok(own.text.includes(KEY), at + ': who changes sites sees it'); assert.ok(seen.text.includes('?key=[removed]&m=$request_method') || at === '/api/changes', at); }
  }
  const back = (cl, bundle, mode = 'replace') => cl.post('/api/backup/import', { bundle, mode }); const stored = (c) => c.read('sites.json')[0];
  const file = await boss.get('/api/backup/export'); const plain = file.body; assert.ok(!file.text.includes(KEY)); assert.equal(plain.sections.sites.state, 'redacted');
  assert.deepEqual(plain.sections.sites.removed, ['[0].routes[0].auth.external.url', '[0].routes[0].auth.external.signin', '[0].api_security.jwt.jwks_url']); assert.equal(plain.sections.revisions.state, 'redacted');
  assert.equal(plain.data.sites[0].routes[0].auth.external.signin, 'https://10.0.0.7/?rd=$scheme://$host$request_uri&app=', 'the way back of a visitor stays');
  const full = tidy([stored(x).routes, stored(x).api_security]); const same = await back(boss, plain); assert.equal(same.status, 200, same.text);
  assert.deepEqual([same.body.sites.changed, same.body.attention.map((w) => w.code)], [[], []]); assert.equal(tidy([stored(x).routes, stored(x).api_security]), full);
  const second = await startConsole(); const other = await second.login(); const r = await back(other, plain); assert.equal(r.status, 200, r.text);
  const words = r.body.attention.filter((w) => w.code === 'address_key_missing'); assert.equal(words.length, 3, r.text); for (const w of words) assert.ok(require('../lib/i18n').DICT.id[w.key]);
  const id = stored(second).id; const v = (await other.get('/api/sites/' + id + '/revisions')).body.revisions.at(-1).rev; const old = await other.post('/api/sites/' + id + '/rollback', { version: v }); assert.equal(old.status, 200, old.text);
  assert.ok(!old.text.includes(KEY)); for (const w of old.body.not_restored) assert.ok(require('../lib/i18n').DICT.id[w.key]);
});

test('a second person approves without seeing a password, and none is written down meanwhile', async () => {
  const x = await startConsole(); const boss = await x.login();
  assert.equal((await boss.post('/api/users', { username: 'wati', password: PASS, role: 'admin' })).status, 201); const wati = await x.login('wati', PASS);
  assert.equal((await wati.post('/api/account/password', { current: PASS, new: 'Sawah-Hijau-2026' })).status, 200);
  const id = (await boss.post('/api/sites', { domain: 'toko.test', origins, tls: 'off', routes: [{ path: '/admin', auth: login(ana) }] })).body.site.id;
  assert.equal((await boss.put('/api/settings', { approval: { required: true } })).status, 200);
  const users = (await boss.get('/api/sites/' + id)).body.site.routes[0].auth.basic.users;
  const r = await boss.patch('/api/sites/' + id, { routes: [{ path: '/admin', auth: login(...users, { name: 'budi', password: LAIN }) }] }); assert.equal(r.status, 202, 'one more person may come in: ' + r.text);
  assert.equal(JSON.stringify(x.read('changes.json')).includes(LAIN), false, 'not in the file');
  const seen = (await wati.get('/api/changes')).text; assert.ok(seen.includes('budi')); assert.equal(/\$6\$|"hash"/.test(seen), false, 'not in the answer');
  assert.equal((await wati.post('/api/changes/' + r.body.pending.id + '/approve', {})).status, 200);
  const now = x.read('sites.json')[0].routes[0].auth.basic.users; assert.deepEqual(now.map((u) => u.name), ['ana', 'budi']); assert.equal(sha512Crypt(LAIN, now[1].hash.split('$')[2]), now[1].hash);
  assert.equal((await boss.patch('/api/sites/' + id, { routes: [{ path: '/admin', auth: login({ name: 'ana' }) }] })).status, 200, 'one person less needs nobody');
});

test('nginx: refused where it is set, and a protected path that is there already stays shut', () => {
  const run = (code) => execFileSync(process.execPath, ['-e', code], { cwd: path.join(__dirname, '..'), env: { ...process.env, WAF_ENGINE: 'nginx', STORE: path.join(os.tmpdir(), 'tidak-ada', 'sites.json') }, encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] });
  assert.match(run("require('./lib/policy').validatePayload({ routes: [{ path: '/api' }] }, { partial: true }).catch((e) => console.log(e.extra.field, e.message))"), /^routes .*Coraza engine/);
  const site = { domain: 'a.test', origins: [{ scheme: 'http', host: '192.0.2.1', port: '80', addr: '192.0.2.1:80' }], mode: 'block', policy: 'standard', tls: 'off', bypass_rules: [{ match: 'prefix', path: '/admin/x', source_ips: [] }], routes: [{ match: 'prefix', path: '/admin.x', auth: { basic: { users: [] } } }, { match: 'exact', path: '/satu', allow_ips: ['192.0.2.7'] }, { match: 'regex', path: '^/dua[0-9]', auth: {} }, { match: 'prefix', path: '/', auth: {} }, { match: 'prefix', path: '/terbuka' }] };
  const conf = run('console.log(require("./lib/nginx-conf").buildConf(' + JSON.stringify(site) + '))'); const rules = [...conf.matchAll(/if \(\$uri ~\* "(.*)"\) \{ return 403; \}/g)].map((m) => new RegExp(m[1].replace(/\\\\/g, '\\'), 'i'));
  assert.equal(rules.length, 4); assert.ok(conf.indexOf('$uri ~*') < conf.indexOf('location "') || conf.indexOf('$uri ~*') < conf.indexOf('^~ "/admin/x"'), 'before every location');
  const [admin_, one, two, whole] = rules; const hits = (re, list) => list.filter((p) => re.test(p));
  assert.deepEqual(hits(admin_, ['/admin.x', '/ADMIN.X/y', '/adminyx', '/admin.xy']), ['/admin.x', '/ADMIN.X/y']); assert.deepEqual(hits(one, ['/satu', '/satu/', '/satu/x']), ['/satu', '/satu/']); assert.deepEqual(hits(two, ['/dua1x', '/x/dua1']), ['/dua1x']); assert.deepEqual(hits(whole, ['/', '/x', '/.well-known/acme-challenge/t']), ['/', '/x']);
});

// ---- The real engine --------------------------------------------------------------------
test('the engine asks for the password under every spelling of the path', async (t) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'aerish-routes-')); let waf = null;
  after(() => { if (waf) waf.kill('SIGKILL'); fs.rmSync(dir, { recursive: true, force: true }); });
  let bin = process.env.AERISH_WAF_BIN;
  if (!bin) {
    if (spawnSync('go', ['version']).status !== 0) return t.skip('no Go here; route_login_test.go tests the same in the engine');
    bin = path.join(dir, 'waf'); const made = spawnSync('go', ['build', '-o', bin, '.'], { cwd: ENGINE, encoding: 'utf8', env: { ...process.env, GOFLAGS: '-mod=readonly', GOPROXY: 'off' } }); assert.equal(made.status, 0, made.stderr);
  }
  const server = async (name) => { const s = await listen((req, res) => { res.end(name + ' ' + req.url); }); after(() => s.server.close()); return { scheme: 'http', host: '127.0.0.1', port: String(s.port) }; };
  const [app, api] = [await server('situs'), await server('api')]; const guest = { name: 'tamu', password: 'Durian-Montong-5' };
  const id = await create({ mode: 'block', origins: [app], routes: [
    { path: '/', auth: undefined }, { path: '/admin/publik' }, { path: '/api', origins: [api], replace_prefix: '/' }, { path: '/admin', auth: login(ana) }, { match: 'exact', path: '/satu', auth: login(ana, guest) }, { path: '/kantor', allow_ips: ['203.0.113.0/24'] }, { path: '/kosong', auth: login() },
  ] });
  const whole = await create({ mode: 'block', origins: [app], routes: [{ path: '/', auth: login(ana) }, { match: 'exact', path: '/sehat' }] });
  for (const d of ['data', 'certs', 'modsec', 'acme/.well-known/acme-challenge', 'log']) fs.mkdirSync(path.join(dir, d), { recursive: true });
  fs.writeFileSync(path.join(dir, 'acme/.well-known/acme-challenge/tiket'), 'bukti'); fs.copyFileSync(c.file('sites.json'), path.join(dir, 'data', 'sites.json'));
  const [port, tls, control] = [await ownPort(), await ownPort(), await ownPort()];
  waf = spawn(bin, [], { stdio: 'ignore', env: {
    PATH: process.env.PATH, HOME: dir, SITES_JSON: path.join(dir, 'data/sites.json'), INGRESS_SITES_JSON: path.join(dir, 'ingress.json'), CERTS_DIR: path.join(dir, 'certs'), MODSEC_DIR: path.join(dir, 'modsec'), ACME_WEBROOT: path.join(dir, 'acme'), AERISH_RULES_DIR: RULES,
    SECURITY_LOG_DIR: path.join(dir, 'log'), DRAIN_SECONDS: '0', HTTP2_CLEARTEXT: 'off', PORT: String(port), TLS_PORT: String(tls), HEALTH_PORT: String(control),
  } });
  const engine = new Client(control); let status = null;
  for (const end = Date.now() + 60000; !status && Date.now() < end;) { try { status = (await engine.get('/status')).body; } catch (_) { await new Promise((r) => { setTimeout(r, 100); }); } }
  const [domain, other] = [stored(id).domain, stored(whole).domain]; assert.deepEqual(status.config.site_errors, []);
  assert.deepEqual(status.config.warnings.filter((w) => w.domain === domain).map((w) => w.field.replace(/\d+/, 'n')), ['routes[n].auth'], 'only the path without anybody');
  const ask = async (host, url, who) => { const r = await new Client(port).get(url, { headers: { Host: host, ...(who ? { Authorization: 'Basic ' + Buffer.from(who.name + ':' + who.password).toString('base64') } : {}) } }); return [r.status, r.text.slice(0, 40)]; };
  assert.deepEqual(await ask(domain, '/'), [200, 'situs /']); assert.deepEqual(await ask(domain, '/api/barang'), [200, 'api /barang']); assert.deepEqual(await ask(domain, '/admin/x', ana), [200, 'situs /admin/x']); assert.deepEqual(await ask(domain, '/admin/publik/x'), [200, 'situs /admin/publik/x']);
  assert.equal((await ask(domain, '/admin', guest))[0], 401, 'a person of another path'); assert.equal((await ask(domain, '/satu', guest))[0], 200); assert.equal((await ask(domain, '/admin', { ...ana, password: LAIN }))[0], 401); assert.equal((await ask(domain, '/kosong', ana))[0], 503, 'nobody in the list: closed');
  for (const url of ['/admin', '/admin/', '/ADMIN', '/Admin/x', '/%61dmin', '/%2561dmin', '//admin', '///admin/x', '/x/../admin', '/x/%2e%2e/admin', '/%2e/admin', '/x/..;/admin', '/admin;v=1', '/admin%00', '/admin%20', '/index.php/admin', '/satu', '/satu/', '/SATU', '//satu', '/kantor', '/KANTOR/', '/%6bantor', '/index.php/kantor']) {
    const [code, text] = await ask(domain, url); assert.ok([400, 401, 403].includes(code) && !text.startsWith('situs'), url + ' ' + code + ' ' + text);
  }
  for (const url of ['/administrator', '/x/admin', '/satuan', '/kantorku']) assert.equal((await ask(domain, url))[0], 200, url + ' is another page');
  // The whole site: only what was opened on purpose, and the check of whoever issues a certificate.
  assert.deepEqual([(await ask(other, '/'))[0], (await ask(other, '/x.css'))[0], (await ask(other, '/x.css', ana))[0], (await ask(other, '/sehat'))[0], (await ask(other, '/SEHAT'))[0]], [401, 401, 200, 200, 401]); assert.deepEqual(await ask(other, '/.well-known/acme-challenge/tiket'), [200, 'bukti']);
  assert.equal((await ask(other, '/?id=1%27%20union%20select%20password%20from%20users--'))[0], 403, 'an attack is stopped before the sign-in');
});

// ---- What the page says about it ----------------------------------------------------------------
test('the page: every path in words, and what somebody is asked before saving', async () => {
  const { routeText, serversOf, fieldText } = await pageModule('site/fields.js'); const { risks } = (await pageModule('site/paths.js')).default;
  const ana = { name: 'ana', password_set: true, key: 'k' }; const gate = { basic: { users: [ana] } }; const site = (...routes) => ({ origins: [{ scheme: 'http', host: '10.0.0.1', port: 80 }], routes });
  const own = { path: '/api', match: 'prefix', origins: [{ scheme: 'https', host: '10.0.0.9', port: 8443 }], replace_prefix: '/', allow_ips: ['192.0.2.0/24'] };
  assert.equal(routeText(own), 'to https://10.0.0.9:8443, without this path, only for 192.0.2.0/24');
  assert.equal(routeText({ path: '/admin', auth: gate }), 'with name and password: ana');
  assert.equal(routeText({ path: '/admin', auth: { basic: { users: [{ ...ana, password_changed: true }, { name: 'budi', password_set: false }] } } }), 'with name and password: ana (new password), budi (no password)');
  assert.match(routeText({ path: '/admin', auth: { basic: { users: [] } } }), /closed for everybody/); assert.match(routeText({ path: '/admin' }), /^open/);
  // Whoever approves a change, or looks at the history, has to see a difference for every setting.
  const ask = { url: 'https://masuk.test/cek', signin: 'https://masuk.test/', signin_param: 'rd', method: 'GET', request_headers: ['Cookie'], response_headers: ['Remote-User'], always_set_cookie: true, timeout: 5, tls_verify: true }; const full = { ...own, origin_options: { host_header: 'site', tls_verify: true, response_timeout: 5, connect_timeout: 5, server_name: 'a.test' }, health_check: { path: '/sehat', interval: 5, eject_errors: true }, sticky: { mode: 'off' }, block_ips: ['192.0.2.8'], auth: { basic: { realm: 'Kantor', users: [ana] }, external: ask, any: false } };
  const base = routeText(full); const OTHER = { url: 'https://lain.test/', signin: '/masuk', signin_param: 'x', method: 'HEAD', request_headers: ['X-A'], response_headers: ['X-B'], always_set_cookie: false, timeout: 6, tls_verify: false };
  for (const [k, v] of Object.entries(OTHER)) assert.notEqual(routeText({ ...full, auth: { ...full.auth, external: { ...ask, [k]: v } } }), base, k);
  for (const [k, v] of Object.entries({ origins: [{ ...own.origins[0], port: 1 }], origin_options: { ...full.origin_options, tls_verify: false }, health_check: { path: '/x', interval: 5 }, sticky: { mode: 'cookie' }, replace_prefix: '/x', allow_ips: ['192.0.2.7'], block_ips: ['192.0.2.9'], when: { methods: ['GET'] } })) assert.notEqual(routeText({ ...full, [k]: v }), base, k);
  assert.notEqual(routeText({ ...full, auth: { ...full.auth, any: true } }), base); assert.notEqual(routeText({ ...full, auth: { ...full.auth, basic: { users: [ana], realm: 'Toko' } } }), base); assert.match(routeText({ ...full, auth: { external: { ...ask, tls_verify: false } } }), /does not check the certificate/);
  assert.deepEqual(serversOf(site(own)), ['http://10.0.0.1:80', 'https://10.0.0.9:8443']);
  assert.match(fieldText('routes', [{ path: '/', match: 'prefix', auth: gate }]), /^The whole site: with name/);
  const asked = (a, b) => risks(site(...a), site(...b));
  const admin = { path: '/admin', match: 'prefix', auth: gate };
  assert.match(asked([], [admin])[0], /Nobody opens \/admin without signing in/); assert.deepEqual(asked([admin], [admin]), []);
  assert.match(asked([admin], [])[0], /no longer asks for a sign-in/); assert.match(asked([admin], [{ ...admin, auth: undefined }])[0], /no longer asks/);
  assert.match(asked([], [own])[0], /Only visitors from the addresses/); assert.deepEqual(asked([own], [own]), []);
  assert.match(asked([admin], [admin, { path: '/admin/health', match: 'exact' }])[0], /\/admin\/health opens without a sign-in, although it lies under \/admin/);
  assert.deepEqual(asked([admin], [admin, { path: '/administrator', match: 'prefix' }]), [], 'not under it');
  // The same ways to open a protected page as in the Console, and a change of an entry that was there.
  const app = { path: '/app', match: 'prefix' }; const cut = { ...app, replace_prefix: '/' };
  assert.match(asked([admin], [admin, { path: '/admin', match: 'exact' }])[0], /^The page \/admin itself opens without/); assert.match(asked([admin], [admin, { path: '/Admin', match: 'prefix' }])[0], /^\/Admin opens without/);
  assert.match(asked([admin, app], [admin, cut])[0], /^Through \/app the pages of \/admin open without/); assert.deepEqual(asked([admin, cut], [admin, cut]), []); assert.deepEqual(asked([admin, cut], [admin, app]), []);
  assert.deepEqual(asked([admin, app], [admin, { ...cut, origins: own.origins }]), [], 'another server has other pages');
  assert.deepEqual(asked([own], [{ ...own, allow_ips: undefined }]), ['Every address can open /api from now on.']); assert.deepEqual(asked([own], []), ['Every address can open /api from now on.']);
  // The sign-in service has to be open itself.
  const all = { path: '/', match: 'prefix', auth: { external: { url: 'http://masuk.test:4180/oauth2/auth' } } }; const service = (host) => ({ path: '/oauth2', match: 'prefix', origins: [{ scheme: 'http', host, port: '4180' }] });
  assert.deepEqual(asked([all], [all, service('masuk.test')]), []); assert.equal(asked([all], [all, service('lain.test')]).length, 1);
  assert.deepEqual([openBelow([all, service('masuk.test')]), openBelow([all, service('lain.test')])], [[], [[1, 0, 'auth']]]);
});
