'use strict';
// ---------------------------------------------------------------------------
// The newer settings of a site: servers (sticky, maintenance, eject_errors), speed
// (compression, cache), websocket, ai_training, graphql, jwt and rules with conditions.
//
// The Console and the engine must agree about every value. Two files say what they agree on,
// and the engine reads the same ones (console_contract_test.go):
//   testdata/console_limits.json    sites with every setting at its limits, as the Console
//                                   stores them; not one warning from the engine
//   testdata/console_refused.json   wrong values: refused here beside `field`, reported there.
//                                   engine: the field that it names instead, or "silent" when
//                                   it corrects the value or reads it as "not set", or
//                                   "error" when it does not take the site at all
// UPDATE_CONTRACT=1 node --test test/site-settings.test.js   writes the first one again.
// With Go on this machine the real engine is asked too.
// ---------------------------------------------------------------------------
process.env.WAF_ENGINE = 'coraza';
const assert = require('node:assert/strict');
const { execFileSync, spawn, spawnSync } = require('node:child_process');
const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { after, before, test } = require('node:test');
const { Client, ownPort, startConsole, pageModule } = require('./helper');
const { validatePayload } = require('../lib/policy');
const { isFact } = require('../lib/store');

const ENGINE = path.join(__dirname, '..', '..', '..', 'dev', 'coraza'); const RULES = path.join(__dirname, '..', '..', 'waf');
const LIMITS = path.join(ENGINE, 'testdata', 'console_limits.json'); const REFUSED = path.join(ENGINE, 'testdata', 'console_refused.json');
const NEW = ['sticky', 'maintenance', 'compression', 'cache', 'websocket', 'routes'];

let c; let admin;
before(async () => { c = await startConsole(); admin = await c.login(); });
const stored = (id) => c.read('sites.json').find((s) => s.id === id);
const origins = [{ scheme: 'http', host: '192.0.2.1', port: '80' }, { scheme: 'http', host: '192.0.2.2', port: '80' }];
async function create(domain, more = {}) {
  const r = await admin.post('/api/sites', { domain, origins, tls: 'off', ...more }); assert.equal(r.status, 201, r.text);
  return r.body.site.id;
}

// ---- At the limits ------------------------------------------------------------------
// Fixed keys, so that the file stays the same: made once with crypto.generateKeyPairSync.
const oldKeys = () => (fs.existsSync(LIMITS) ? JSON.parse(fs.readFileSync(LIMITS, 'utf8')).map((s) => ((s.api_security || {}).jwt || {}).jwks).find(Boolean) : null);
function newKeys() {
  const key = (type, options, more) => ({ ...crypto.generateKeyPairSync(type, options).publicKey.export({ format: 'jwk' }), ...more });
  const keys = [key('rsa', { modulusLength: 2048 }, { use: 'sig', alg: 'RS256' }), key('rsa', { modulusLength: 8192 }), key('ed25519', {}), ...['P-256', 'P-384', 'P-521'].map((namedCurve) => key('ec', { namedCurve }))];
  return JSON.stringify({ keys: Array.from({ length: 100 }, (_, i) => ({ ...keys[i < 6 ? i : 3], kid: 'k' + i })) });
}
const ALGORITHMS = ['RS256', 'RS384', 'RS512', 'PS256', 'PS384', 'PS512', 'ES256', 'ES384', 'ES512', 'EdDSA'];
const long = (start, n) => start + 'x'.repeat(n - start.length);
const starts = (n) => Array.from({ length: n }, (_, i) => (i ? '/p' + i + '/' : long('/p0/', 512)));
const FIELDS = ['uri', 'path', 'host', 'method', 'ip', 'country', 'arg', 'header', 'cookie'];
const VALUE = { uri: '/a?b=1', path: '/a', host: 'www.atas.test', method: 'POST', ip: '192.0.2.7', country: 'ID', arg: 'x', header: 'x', cookie: 'x' };
const named = (field) => (['arg', 'header', 'cookie'].includes(field) ? { name: 'x-nama' } : {});
// Paths of their own, in the order in which they are stored. The hashes are those of
// route_auth_test.go, so that this file stays the same and holds nobody's password.
const HASHES = ['$2y$05$c4WoMPo3SXsafkva.HHa6uXQZWr7oboPiC2bT/r7q1BB8I2s0BRqC', '{SHA}VBPuJHI7uixaa6LQGWx4s+5GKNE=', '$apr1$r31.....$HqJZimcKQFAMYayBlzkrA/', '$5$abcdefghijklmnop$Z8XSXhK0SFxUkGsBLmEvvIRkssA0bAqR9wUTeyUVrA1'];
const people = (n) => Array.from({ length: n }, (_, i) => ({ name: i ? 'orang' + i : long('ñ ', 128), hash: HASHES[i % 4] }));
function ownPaths() {
  const server = (n) => ({ scheme: 'http', host: '192.0.2.' + n, port: '8080', addr: '192.0.2.' + n + ':8080' });
  const ask = { url: 'http://192.0.2.3:9091/api/verify?uri=$scheme://$host$request_uri&m=$request_method', signin: 'https://masuk.atas.test/?dari=$escaped_request_uri', signin_param: 'kembali', method: 'HEAD', request_headers: ['Cookie', 'X-Requested-With'], response_headers: ['Remote-User', 'X-Auth-Request-Email'], always_set_cookie: true, timeout: 60, tls_verify: true };
  const main = [
    { match: 'exact', path: long('/persis', 512), allow_ips: ['192.0.2.7', '2001:db8::/32'], block_ips: ['192.0.2.8'], auth: { basic: { realm: long('Kantor "pusat" ', 128), users: people(200) }, external: ask, any: true } },
    { match: 'regex', path: '^/berkas/[0-9]{1,20}/[a-z]+[.]pdf$', origins: Array.from({ length: 50 }, (_, i) => ({ ...server(i + 10), weight: 100, is_backup: i > 0 })), origin_options: { host_header: 'site', response_timeout: 3600, connect_timeout: 60, tls_verify: true, server_name: 'berkas.test' }, health_check: { path: '/sehat', interval: 5, eject_errors: false }, sticky: { mode: 'cookie' } },
    { match: 'prefix', path: '/masuk-luar', auth: { external: { url: 'https://$host/oauth2/auth', signin: '/oauth2/start' } } }, { match: 'prefix', path: '/oauth2', origins: [server(3)] }, { match: 'prefix', path: '/lama', replace_prefix: '/baru/lagi' },
  ];
  return main.concat(Array.from({ length: 100 - main.length }, (_, i) => ({ match: 'prefix', path: '/z' + (i + 100) })));
}
function limits() {
  const jwks = (process.env.UPDATE_CONTRACT ? null : oldKeys()) || newKeys();
  // Every comparison with every part that can have it, then conditions, values and rules at their number.
  const each = FIELDS.flatMap((field) => ['equals', 'prefix', 'contains', 'in', 'regex', 'regex_i'].filter((op) => !['ip', 'country', 'method'].includes(field) || ['equals', 'in'].includes(op))
    .map((op) => ({ field, op, value: op === 'in' ? [VALUE[field]] : op.startsWith('regex') ? '^a[0-9]+$' : VALUE[field], ...named(field) })));
  const rules = [
    ...each.map((x, i) => ({ when: [x], action: ['block', 'log', 'challenge'][i % 3] })),
    ...['arg', 'header', 'cookie', 'host', 'country'].map((field) => ({ when: [{ field, op: 'equals', value: '', ...named(field) }], action: 'log' })),
    { when: FIELDS.slice(0, 8).map((field) => ({ field, op: field === 'arg' ? 'regex' : 'in', value: field === 'arg' ? '^$' : [VALUE[field]], ...named(field) })), enabled: false, description: long('d', 200) },
    { when: [{ field: 'ip', op: 'in', value: Array.from({ length: 500 }, (_, i) => '10.' + (i >> 8) + '.' + (i & 255) + '.0/24') }], action: 'log' },
    { when: [{ field: 'uri', op: 'in', value: Array.from({ length: 500 }, (_, i) => '/?' + i) }, { field: 'uri', op: 'contains', value: long('v', 1000) }], action: 'log' },
    { field: 'uri', op: 'regex_i', value: '^/wp-login', description: 'the oldest shape' }, { field: 'header', op: 'equals', value: 'x', name: 'X-Test' },
  ];
  while (rules.length < 100) rules.push({ field: 'uri', op: 'equals', value: '/' + rules.length });
  return {
    'atas.test': {
      mode: 'block', sticky: { mode: 'cookie' }, health_check: { path: '/sehat', interval: 5, eject_errors: false },
      maintenance: { enabled: true, until: '2099-12-31T00:00:00.000Z', message: long('Kembali sebentar lagi. ', 300), allow_ips: ['192.0.2.7', '2001:db8::/32'] },
      compression: { enabled: true, html: true }, cache: { enabled: true, paths: starts(100), max_mb: 65536, stale_if_error: 31622400 }, websocket: { mode: 'block', max_message_kb: 4096 }, routes: ownPaths(),
      bot_block: { enabled: false, block_empty_ua: false, ai_training: true }, custom_rules: rules,
      api_security: {
        graphql: { mode: 'block', paths: starts(100), max_depth: 200, max_aliases: 100000, max_root_fields: 100000, max_batch: 1000, introspection: 'block' },
        jwt: { mode: 'block', jwks, issuer: long('https://', 1000), audience: Array.from({ length: 50 }, (_, i) => (i ? 'a' + i : long('a', 1000))), header: 'X-Token', cookie: 'sesi', algorithms: ALGORITHMS, leeway: 300, exempt_paths: starts(100) },
      },
    },
    'bawah.test': {
      mode: 'block', sticky: { mode: 'off' }, health_check: { eject_errors: true }, maintenance: { enabled: false, message: '', allow_ips: [] }, compression: { enabled: true, html: false }, cache: { enabled: true, paths: ['/a'], max_mb: 1, stale_if_error: 0 }, routes: [{ match: 'prefix', path: '/tertutup', auth: { external: { url: 'http://192.0.2.3/', timeout: 1 } } }],
      websocket: { mode: 'monitor', max_message_kb: 1 }, bot_block: { enabled: false, block_empty_ua: false, ai_training: false },
      api_security: { graphql: { mode: 'monitor', paths: [], max_depth: 1, max_aliases: 0, max_root_fields: 1, max_batch: 1, introspection: 'allow' }, jwt: { mode: 'monitor', jwks_url: 'https://masuk.test/.well-known/jwks.json', leeway: 0, audience: [], algorithms: [], exempt_paths: ['/a'] } },
    },
    // Switched on without a number of its own: the defaults of the engine.
    'bawaan.test': { mode: 'monitor', maintenance: { enabled: true }, compression: { enabled: true }, cache: { enabled: true, paths: ['/aset/'] }, websocket: { mode: 'monitor' }, api_security: { graphql: { mode: 'monitor' }, jwt: { mode: 'monitor', jwks_url: 'https://masuk.test/keys', exempt_paths: ['/aset'] } } },
  };
}
// Without what differs at every run and what the Console finds out by itself.
const plain = (s) => Object.fromEntries(Object.entries(s).filter(([k]) => !isFact(k)));

test('every setting at its limits is stored as it was sent, and the engine reads the same file', async () => {
  const sites = [];
  for (const [domain, settings] of Object.entries(limits())) {
    const id = await create(domain); const r = await admin.patch('/api/sites/' + id, settings);
    assert.equal(r.status, 200, r.text); // These sites have no HTTPS, which is worth a word beside a password.
    assert.deepEqual(r.body.warnings || [], []); assert.deepEqual(((r.body.engine || {}).warnings || []).filter((w) => !/HTTPS is off/.test(w.message)), [], domain);
    const now = stored(id); sites.push(plain(now));
    for (const [k, v] of Object.entries(settings)) {
      const { api_security: api } = now;
      if (k === 'api_security') { assert.deepEqual([api.graphql, api.jwt, api.enabled], [v.graphql, v.jwt, true]); continue; }
      const got = Object.fromEntries(Object.keys(v).map((n) => [n, now[k][n]]));
      if (typeof v === 'object' && !Array.isArray(v)) assert.deepEqual(got, v, domain + ' ' + k); else assert.deepEqual(now[k], v, domain + ' ' + k);
    }
  }
  if (process.env.UPDATE_CONTRACT) fs.writeFileSync(LIMITS, '[\n' + sites.map((s) => JSON.stringify(s)).join(',\n') + '\n]\n');
  assert.deepEqual(sites, JSON.parse(fs.readFileSync(LIMITS, 'utf8')), 'the Console stores something else now: write the file again (see above) and run the test of the engine');
});

// ---- Wrong values ---------------------------------------------------------------------
test('wrong values are refused with a sentence beside the right field', async () => {
  const list = JSON.parse(fs.readFileSync(REFUSED, 'utf8')); assert.ok(list.length > 90);
  const { DICT } = require('../lib/i18n'); const id = await create('salah.test'); const before = plain(stored(id));
  for (const { settings, field } of list) {
    const r = await admin.patch('/api/sites/' + id, settings); const what = JSON.stringify(settings).slice(0, 200);
    assert.equal(r.status, 400, what); assert.equal(r.body.field, field, what + ' ' + r.text.slice(0, 200));
    assert.ok(DICT.id[r.body.key || r.body.error], 'no Indonesian text: ' + r.body.error);
  }
  assert.deepEqual(plain(stored(id)), before, 'nothing of it was stored');
  // What only the clock knows.
  const late = await admin.patch('/api/sites/' + id, { maintenance: { enabled: true, until: '2020-01-01T00:00:00Z' } }); assert.equal(late.body.field, 'maintenance.until');
});

// ---- The real engine ---------------------------------------------------------------------
function builtEngine(dir) {
  if (process.env.AERISH_WAF_BIN) return process.env.AERISH_WAF_BIN;
  if (spawnSync('go', ['version']).status !== 0) return null;
  const bin = path.join(dir, 'waf'); const r = spawnSync('go', ['build', '-o', bin, '.'], { cwd: ENGINE, encoding: 'utf8', env: { ...process.env, GOFLAGS: '-mod=readonly', GOPROXY: 'off' } });
  return r.status === 0 ? bin : r.stderr;
}
test('the engine itself has no remark about the file of the Console, and one about every wrong value', async (t) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'aerish-contract-')); let waf = null;
  after(() => { if (waf) waf.kill('SIGKILL'); fs.rmSync(dir, { recursive: true, force: true }); });
  const bin = builtEngine(dir);
  if (!bin) return t.skip('no Go here; console_contract_test.go checks the same files in the engine');
  assert.ok(fs.existsSync(bin), bin);
  for (const d of ['data', 'certs', 'modsec', 'acme', 'log']) fs.mkdirSync(path.join(dir, d));
  // The Console also puts the lists of countries there, which rules about a country need.
  fs.cpSync(c.file('geo'), path.join(dir, 'data', 'geo'), { recursive: true });
  const file = path.join(dir, 'data', 'sites.json'); const write = (sites) => fs.writeFileSync(file, JSON.stringify(sites)); write(c.read('sites.json').filter((s) => s.domain !== 'salah.test'));
  const [port, tls, control] = [await ownPort(), await ownPort(), await ownPort()];
  const env = {
    PATH: process.env.PATH, HOME: dir, SITES_JSON: file, INGRESS_SITES_JSON: path.join(dir, 'ingress.json'), CERTS_DIR: path.join(dir, 'certs'), MODSEC_DIR: path.join(dir, 'modsec'), ACME_WEBROOT: path.join(dir, 'acme'), AERISH_RULES_DIR: RULES,
    SECURITY_LOG_DIR: path.join(dir, 'log'), DRAIN_SECONDS: '0', HTTP2_CLEARTEXT: 'off', RESPONSE_CACHE_MB: '65536', PORT: String(port), TLS_PORT: String(tls), HEALTH_PORT: String(control),
  };
  const validate = () => JSON.parse(spawnSync(bin, ['--validate', file, '--json'], { env, encoding: 'utf8' }).stdout);
  const said = validate(); assert.deepEqual([said.ok, said.sites, said.errors, said.warnings], [true, 3, [], []]);

  // Started, with the memory for the cache and the keys that it has only then.
  waf = spawn(bin, [], { env, stdio: 'ignore' }); const engine = new Client(control); let status = null;
  for (const end = Date.now() + 60000; !status && Date.now() < end;) { try { status = (await engine.get('/status')).body; } catch (_) { await new Promise((r) => setTimeout(r, 100)); } }
  assert.equal(status.config.sites, 3); assert.deepEqual([status.config.site_errors, status.config.warnings, status.config.warnings_total], [[], [], 0]);

  const list = JSON.parse(fs.readFileSync(REFUSED, 'utf8')); write(list.map(({ settings }, i) => ({ domain: 's' + i + '.test', origins: origins.map((o) => ({ ...o, addr: o.host + ':' + o.port })), tls: 'off', mode: 'block', ...settings })));
  const wrong = validate(); const about = (i) => wrong.warnings.filter((w) => w.domain === 's' + i + '.test').map((w) => w.field);
  const names = (got, field) => got.some((f) => f && (f.startsWith(field) || field.startsWith(f)));
  const failed = (i) => wrong.errors.some((e) => e.domain === 's' + i + '.test');
  const silent = list.map((x, i) => [x, about(i), i]).filter(([x, got, i]) => failed(i) !== (x.engine === 'error') || (x.engine !== 'error' && (x.engine === 'silent' ? got.length > 0 : !names(got, x.engine || x.field))));
  assert.deepEqual(silent.map(([x, got]) => JSON.stringify([x.settings, x.field, got]).slice(0, 300)), []);
});

// ---- Off until somebody wants it -----------------------------------------------------
test('a new site has none of them, and saving something else drops nothing', async () => {
  const id = await create('polos.test'); const s = stored(id);
  for (const k of NEW) assert.equal(s[k], undefined, k);
  assert.deepEqual([s.bot_block.ai_training, s.api_security.graphql, s.api_security.jwt, s.custom_rules], [undefined, undefined, undefined, []]);
  // Set through the API, some of it before the page knew it; then an ordinary change, as the page sends it.
  const set = {
    sticky: { mode: 'cookie' }, cache: { enabled: true, paths: ['/aset/'] }, compression: { enabled: true, html: false }, websocket: { mode: 'monitor' }, maintenance: { enabled: false, message: 'Nanti', allow_ips: [] },
    custom_rules: [{ field: 'uri', op: 'regex_i', value: 'wp-login', name: '' }, { when: [{ field: 'path', op: 'prefix', value: '/admin' }], action: 'log' }], bot_block: { enabled: true, block_empty_ua: false, ai_training: true },
    routes: [{ match: 'prefix', path: '/admin', auth: { basic: { users: people(3) } } }],
  };
  assert.equal((await admin.patch('/api/sites/' + id, set)).status, 200); const before = stored(id);
  assert.equal((await admin.patch('/api/sites/' + id, { conn_limit: 40 })).status, 200);
  const now = stored(id); for (const k of Object.keys(set)) assert.deepEqual(now[k], before[k], k);
  assert.deepEqual(now.custom_rules, [{ field: 'uri', op: 'regex_i', value: 'wp-login', name: '' }, { when: [{ field: 'path', op: 'prefix', value: '/admin' }], action: 'log' }].map((r) => (r.name === '' ? { ...r, name: now.custom_rules[0].name } : r)), 'each rule in the shape it was sent in');
  const back = await admin.post('/api/sites/' + id + '/rollback', { version: 1 }); assert.equal(back.status, 200, back.text);
  for (const k of NEW) assert.ok(!stored(id)[k] || !(stored(id)[k].enabled || stored(id)[k].mode || stored(id)[k].length), k + ' after going back');
});

test('going back to a version does not close a site whose maintenance is over', async () => {
  const id = await create('tutup.test'); const soon = new Date(Date.now() + 1500).toISOString();
  assert.equal((await admin.patch('/api/sites/' + id, { maintenance: { enabled: true, until: soon } })).status, 200);
  let s = (await admin.get('/api/sites/' + id)).body.site; assert.ok(s.summary.notes.some((n) => n.code === 'maintenance' && n.params.until === soon), JSON.stringify(s.summary));
  assert.equal((await admin.patch('/api/sites/' + id, { maintenance: { enabled: false } })).status, 200);
  await new Promise((r) => setTimeout(r, Math.max(0, Date.parse(soon) - Date.now()) + 50));
  const back = await admin.post('/api/sites/' + id + '/rollback', { version: 2 }); assert.equal(back.status, 200, back.text);
  s = (await admin.get('/api/sites/' + id)).body.site; assert.equal(s.maintenance.enabled, false); assert.ok(!s.summary.notes.some((n) => n.code === 'maintenance'));
});

test('two settings that work only alone: saved, with a remark', async () => {
  const look = async (now, change) => { const warnings = []; await validatePayload(change, { partial: true, existing: now, warnings }); return warnings.map((w) => w.field); };
  const cache = { enabled: true, paths: ['/aset/', '/akun/'] }; const jwt = { mode: 'block', jwks_url: 'https://masuk.test/k', exempt_paths: ['/aset'] };
  assert.deepEqual(await look({ mode: 'block', mtls: { enabled: true, mode: 'require', ca_pem: 'x' } }, { cache }), ['cache.enabled']);
  assert.deepEqual(await look({ mode: 'off' }, { websocket: { mode: 'block' } }), ['websocket.mode']); assert.deepEqual(await look({ mode: 'block' }, { websocket: { mode: 'block' } }), []);
  assert.deepEqual(await look({ mode: 'block', cache }, { api_security: { jwt } }), ['cache.paths[1]']);
  assert.deepEqual(await look({ mode: 'block' }, { api_security: { jwt: { ...jwt, jwks_url: 'http://10.0.0.8/k' } } }), ['api_security.jwt.jwks_url']);
});

test('pasted keys: private and shared ones never get in, keys for encryption are left out', async () => {
  const pair = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' }); const pub = pair.publicKey.export({ format: 'jwk' });
  const save = async (jwks, more = {}) => { const warnings = []; try { const out = await validatePayload({ api_security: { jwt: { mode: 'block', jwks: typeof jwks === 'string' ? jwks : JSON.stringify(jwks), ...more } } }, { partial: true, warnings }); return { out: out.api_security.jwt.jwks, warnings }; } catch (e) { return { error: e.message, field: e.extra.field }; } };
  assert.match((await save({ keys: [pair.privateKey.export({ format: 'jwk' })] })).error, /private part/);
  assert.match((await save({ keys: [{ kty: 'oct', k: 'c2VjcmV0' }] })).error, /shared secret/);
  const mixed = await save({ keys: [{ ...pub, use: 'enc', kid: 'e' }, { ...pub, kid: 's' }] });
  assert.deepEqual(JSON.parse(mixed.out).keys.map((k) => k.kid), ['s']); assert.equal(mixed.warnings.length, 1);
  assert.match((await save({ keys: [pub] }, { algorithms: ['RS256'] })).error, /None of these keys fits/);
});

// ---- Emptying the cache -----------------------------------------------------------------
test('the button that empties the cache: numbers, roles, the audit log, and no engine', async () => {
  const id = await create('simpan.test'); const url = '/api/sites/' + id + '/cache/purge';
  const none = await admin.post(url); assert.deepEqual([none.status, none.body.code], [502, 'engine_down'], 'an engine from before the cache');
  const asked = []; c.engine.purge = (site) => { asked.push(site); return [200, { purged: 12 }]; };
  const r = await admin.post(url); assert.deepEqual([r.status, r.body.purged, r.body.engines, r.body.failed], [200, 12, 1, 0]); assert.deepEqual(asked, ['simpan.test']);
  assert.match(c.engine.calls.filter((x) => x.path === '/cache/purge').pop().key, /^[0-9a-f]{48}$/);
  c.engine.purge = () => [404, { error: 'there is no such site' }]; assert.equal((await admin.post(url)).body.purged, 0, 'an engine that does not know the site yet keeps nothing');
  assert.match(JSON.stringify(c.read('audit.log')), /site\.cache_purge/);
  assert.equal((await admin.post('/api/sites/tidak-ada/cache/purge')).status, 404); assert.equal((await admin.post('/api/sites/' + id + '/cache/lain')).status, 404); assert.equal((await c.client().post(url)).status, 401);
  assert.equal((await admin.post('/api/users', { username: 'vera', password: 'Kebun-Melati-2026', role: 'viewer' })).status, 201);
  assert.equal((await (await c.login('vera', 'Kebun-Melati-2026')).post(url)).status, 403);
});

// ---- What the page makes of the rules ---------------------------------------------------------
test('a rule keeps the oldest shape as long as an older engine can do all of it', async () => {
  const { customRuleText, valuesOf } = await pageModule('site/fields.js');
  for (const [stored_, values] of [[['a, b', ''], ['a, b', '']], ['a, b,', ['a', 'b']], ['["a, b","c"]', ['a, b', 'c']], ['[rusak', ['[rusak']], ['', []]]) assert.deepEqual(valuesOf(stored_), values, 'a list that is stored as a text: ' + stored_);
  assert.equal(customRuleText({ field: 'header', name: 'X-A', op: 'in', value: '["a, b","c"]' }), 'Request header X-A is one of "a, b", "c"'); assert.equal(customRuleText({ field: 'uri', op: 'equals', value: '[a,b]' }), 'Whole address is exactly "[a,b]"');
  const { ownRuleRisks, storedRule } = await pageModule('site/own-rules.js'); const block = { action: 'block', enabled: true }; const one = { field: 'uri', op: 'regex_i', value: 'wp-login' };
  const old = { ...one, description: 'Celah lama', extra: 'from the API' };
  assert.deepEqual(storedRule(old, [one], block), { description: 'Celah lama', extra: 'from the API', ...one }, 'and what the page does not know stays');
  // The new shape: more than one condition, another action, switched off, or what only this engine knows.
  const two = [one, { field: 'country', op: 'in', value: ['ID'] }];
  for (const [conditions, how, want] of [
    [two, block, { when: two }], [[one], { ...block, action: 'log' }, { when: [one], action: 'log' }], [[one], { ...block, enabled: false }, { when: [one], enabled: false }],
    ...[{ field: 'path', op: 'equals', value: '/a' }, { field: 'uri', op: 'prefix', value: '/a' }, { field: 'ip', op: 'in', value: ['192.0.2.7'] }, { field: 'header', name: 'X-A', op: 'equals', value: '' }].map((x) => [[x], block, { when: [x] }]),
  ]) assert.deepEqual(storedRule(old, conditions, how), { description: 'Celah lama', extra: 'from the API', ...want });
  // An older engine reads `when` without the oldest fields beside it: it leaves the rule out.
  assert.equal('field' in storedRule(old, two, block), false);
  // Switching it off and on again gives the same rule.
  assert.deepEqual(storedRule(storedRule(old, [one], { ...block, enabled: false }), [one], block), old);
  // Asked before saving: a rule that starts to refuse, not one that only records or moves.
  const watch = { when: two, action: 'log' }; const site = (...rules) => ({ custom_rules: rules });
  assert.deepEqual(ownRuleRisks(site(old), site(watch, old)), []); assert.equal(ownRuleRisks(site(watch, old), site({ when: two }, old)).length, 1); assert.equal(ownRuleRisks(site(), site({ when: two, action: 'challenge' })).length, 1);
  assert.equal(ownRuleRisks(site({ when: two, enabled: false }), site({ when: two })).length, 1);
  // Opened and confirmed, an old rule gets another shape and stays the same rule.
  assert.deepEqual(ownRuleRisks(site({ field: 'uri', value: 'a', name: '' }, { field: 'header', name: 'X-A', op: 'in', value: 'b, a' }), site({ when: [{ field: 'uri', op: 'equals', value: 'a' }] }, { when: [{ field: 'header', name: 'X-A', op: 'in', value: ['a', 'b'] }] })), []);
});

test('nginx has none of this: saved, and said so beside every setting', async () => {
  const code = "const { validatePayload } = require('./lib/policy'); const warnings = []; validatePayload(JSON.parse(process.argv[1]), { partial: true, warnings }).then(() => console.log(JSON.stringify(warnings.map((w) => w.field))))";
  const { sticky, maintenance, compression, cache, websocket } = limits()['bawaan.test'];
  const said = JSON.parse(execFileSync(process.execPath, ['-e', code, JSON.stringify({ sticky: sticky || { mode: 'cookie' }, maintenance, compression, cache, websocket })], { cwd: path.join(__dirname, '..'), env: { ...process.env, WAF_ENGINE: 'nginx' }, encoding: 'utf8' }));
  assert.deepEqual(NEW.filter((k) => k !== 'routes' && !said.includes(k)), [], 'and paths of their own are refused there, see routes.test.js');
});
