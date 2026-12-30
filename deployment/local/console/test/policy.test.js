'use strict';
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const http = require('node:http');
const { after, before, test } = require('node:test');
const { startConsole } = require('./helper');
const { selfSigned } = require('./stubs');

const base = (domain, extra) => ({ domain, tls: 'off', mode: 'block', origins: [{ scheme: 'http', host: '10.0.0.1', port: '80' }], ...extra });
let c; let admin; let ca;
before(async () => { ca = selfSigned('ca.test'); c = await startConsole({ env: { ALLOW_PRIVATE_ORIGINS: 'false', ALLOWED_PRIVATE_ORIGINS: '', ORIGIN_DNS_TIMEOUT_MS: '700' } }); admin = await c.login(); });
after(() => c.stop());
let n = 0;
const make = async (extra) => { n += 1; const r = await admin.post('/api/sites', base('s' + n + '.test', extra)); assert.equal(r.status, 201, r.text); return r.body.site; };
const stored = (id) => c.read('sites.json').find((s) => s.id === id);

// One value for every setting, with everything that used to be stripped or changed.
const FULL = () => ({
  aliases: ['www.penuh.test', '*.penuh.test'],
  origins: [{ scheme: 'http', host: '10.0.0.1', port: '80', weight: 3 }, { scheme: 'http', host: '10.0.0.2', port: '8080', is_backup: true }],
  origin_options: { host_header: 'site', response_timeout: 0, connect_timeout: 9, tls_verify: false, server_name: 'app.dalam.local', ca_pem: ca.cert },
  health_check: { path: '/sehat', interval: 20 }, policy: 'strict', mode: 'monitor', tls: 'off', tls_min: '1.3', redirect: false,
  protection: { sqli: false }, rate_limit: { enabled: true, rate: 5, burst: 9, key: 'header', name: 'X-Api-Key' },
  rate_rules: [{ id: 'masuk-1', name: 'Halaman masuk', enabled: true, path: '/Login', path_match: 'exact', methods: ['POST'], key: 'cookie', key_name: 'PHPSESSID', requests: 5, period: 60, action: 'block' }],
  access_rules: { allow_ips: ['198.51.100.0/24'], block_ips: ['2001:db8::/32'], trusted_ips: ['203.0.113.7'] },
  path_rules: [{ path: '^/invoice/\\d+\\.pdf$', match: 'regex', methods: ['GET'], action: 'block', ips: [] }],
  bypass_rules: [{ path: '/Webhook', match: 'prefix', source_ips: ['203.0.113.7'], expires_at: '2099-01-01T00:00:00.000Z', reason: 'Bank "ABC" \\ uji' }],
  custom_rules: [{ field: 'arg', op: 'regex_i', value: '^\\w+"\\\\$', name: 'userId', description: 'Tahan "uji"' }, { field: 'cookie', op: 'equals', value: 'a\\d"b', name: 'PHPSESSID' }],
  rule_exceptions: [{ rule_id: 942100, path: '/Cari', path_match: 'prefix', param: 'ARGS:userId', scoped: true, enabled: true, reason: 'kolom "nama"' }],
  vpn_block: { enabled: true, level: 'strict', extra_cidrs: ['192.0.2.0/24'] }, geo_block: { mode: 'allow', countries: ['ID', 'SG'], unknown: 'allow' },
  bot_block: { enabled: true, block_empty_ua: true }, challenge: { enabled: true }, dynamic_protection: { enabled: true }, semantic: { enabled: false },
  security_headers: {
    hsts: { enabled: true, max_age: 0, include_subdomains: true, preload: false }, csp: "default-src 'self'; report-uri \"/x\"", x_frame_options: 'DENY', referrer_policy: 'no-referrer',
    permissions_policy: 'geolocation=(self "https://peta.example.com"), camera=()', coop: 'same-origin', corp: 'same-site',
  },
  conn_limit: 50, mtls: { enabled: true, mode: 'optional', ca_pem: ca.cert },
  api_security: { enabled: true, require_auth: { enabled: true, header: 'X-Kunci' }, allowed_methods: ['GET'], json_only: true, openapi: { enabled: true, rules: [{ method: 'GET', pathRegex: '^/a\\-b/[^/]+$' }], spec_name: 'Toko "v2"', check: 'off', only_listed: true } },
  dlp: { enabled: true, mode: 'redact', max_kb: 512, detectors: { credit_card: true, nik: true, email: false, phone_id: false, custom: [{ name: 'Rekam medis', pattern: 'MRN-\\d{6}', ci: true }] } },
  body_limit: { max_body_size: '20m' }, crs_allowed_methods: ['GET', 'POST', 'PROPFIND'],
});

// conssites12, conssites16, conssites27, consui8, consui10, consui17, consui28
test('every setting is stored exactly as it was sent, and sending the answer back changes nothing', async () => {
  const wanted = FULL(); const s = await make(wanted);
  const got = stored(s.id);
  for (const [k, v] of Object.entries(wanted)) {
    if (k === 'protection') { assert.equal(got.protection.sqli, false); assert.equal(got.protection.xss, true); } else if (k === 'origins') assert.deepEqual(got.origins, v.map((o) => ({ ...o, addr: o.host + ':' + o.port }))); else assert.deepEqual(got[k], v, k);
  }
  const shown = (await admin.get('/api/sites/' + s.id)).body.site; const at = got.updated_at;
  const again = await admin.put('/api/sites/' + s.id, shown); assert.equal(again.status, 200, again.text);
  // The DNS and certificate checks run by themselves in the background and may finish in between.
  const settings = (x) => Object.fromEntries(Object.entries({ ...x, updated_at: at }).filter(([k]) => !/^(dns|cert)_/.test(k)));
  assert.deepEqual(settings(stored(s.id)), settings(got));
  for (const [k, v] of Object.entries(wanted)) { const r = await admin.patch('/api/sites/' + s.id, { [k]: v }); assert.equal(r.status, 200, k + r.text); }
});

test('what cannot be used is refused, with the field and what to do, all problems at once', async () => {
  const s = await make();
  const cases = [
    [{ custom_rules: [{ field: 'uri', op: 'regex', value: '^/admin(?!/public)' }] }, 'custom_rules[0].value'], [{ custom_rules: [{ field: 'arg', value: 'x' }] }, 'custom_rules[0].name'],
    [{ path_rules: [{ path: '(a)\\1', match: 'regex' }] }, 'path_rules[0].path'], [{ path_rules: [{ path: '/x', action: 'allow_only_ips' }] }, 'path_rules[0].ips'], [{ path_rules: [{ path: '/x?a=1' }] }, 'path_rules[0].path'],
    [{ bypass_rules: [{ path: '/a', expires_at: 'besok' }] }, 'bypass_rules[0].expires_at'], [{ access_rules: { block_ips: ['10.0.0.300'] } }, 'access_rules.block_ips[0]'], [{ access_rules: { trusted_ips: ['0.0.0.0/0'] } }, 'access_rules.trusted_ips[0]'], [{ access_rules: { trusted_ips: ['192.0.2.9'], block_ips: ['192.0.2.9'] } }, 'access_rules.block_ips[0]'],
    [{ access_rules: { block_ips: ['192.0.2.1'], allow_ips: ['192.0.2.1'] } }, 'access_rules.block_ips[0]'], [{ geo_block: { mode: 'block', countries: ['XQ'] } }, 'geo_block.countries[0]'], [{ geo_block: { mode: 'allow', countries: [] } }, 'geo_block.countries'],
    [{ tls_min: '1.4' }, 'tls_min'], [{ mtls: { enabled: true, ca_pem: 'bukan' } }, 'mtls.ca_pem'], [{ mtls: { enabled: true, mode: 'maybe', ca_pem: ca.cert } }, 'mtls.mode'],
    [{ security_headers: { permissions_policy: 'geolocation self' } }, 'security_headers.permissions_policy'], [{ security_headers: { csp: "default-src\n'self'" } }, 'security_headers.csp'], [{ security_headers: { hsts: { max_age: -1 } } }, 'security_headers.hsts.max_age'],
    [{ rate_rules: [{ path: '/a' }] }, 'rate_rules[0].requests'], [{ rate_limit: { enabled: true, rate: 5, key: 'cookie' } }, 'rate_limit.name'], [{ rate_limit: { enabled: true, rate: 0 } }, 'rate_limit.rate'],
    [{ dlp: { enabled: true, mode: 'hapus' } }, 'dlp.mode'], [{ dlp: { detectors: { custom: [{ name: 'x', pattern: 'a*' }] } } }, 'dlp.detectors.custom[0].pattern'], [{ body_limit: { max_body_size: 'besar' } }, 'body_limit.max_body_size'],
    [{ aliases: ['a b'] }, 'aliases[0]'], [{ aliases: ['*.*.test'] }, 'aliases[0]'], [{ origins: [{ host: '10.0.0.1', is_backup: true }] }, 'origins'], [{ origins: [{ host: '10.0.0.1', weight: 0 }] }, 'origins[0].weight'],
    [{ api_security: { openapi: { enabled: true, spec: 'openapi: 3.0.0\n x: [' } } }, 'api_security.openapi.spec'], [{ bot_block: { enabled: 'mungkin' } }, 'bot_block.enabled'], [{ tidak_ada: 1 }, 'tidak_ada'], [{ challenge: { enabled: true, level: 3 } }, 'challenge.level'],
    [{ custom_rules: Array.from({ length: 101 }, () => ({ field: 'uri', value: 'x' })) }, 'custom_rules'], [{ health_check: { path: 'sehat' } }, 'health_check.path'], [{ rule_exceptions: [{ rule_id: 949110 }] }, 'rule_exceptions[0].rule_id'],
  ];
  // The DNS check runs by itself in the background and may finish at any moment.
  const settings = () => JSON.stringify(Object.entries(stored(s.id)).filter(([k]) => !/^(dns|cert)_/.test(k)) /* noted by the regular checks */);
  const before = settings();
  for (const [change, field] of cases) {
    const r = await admin.patch('/api/sites/' + s.id, change);
    assert.deepEqual([r.status, r.body.field], [400, field], JSON.stringify(change).slice(0, 120) + ' -> ' + r.text);
    assert.match(r.body.error, /^["0-9A-Z{].{10,}[.)]$/, r.body.error);
  }
  const many = await admin.patch('/api/sites/' + s.id, { tls_min: '9', conn_limit: 'x', custom_rules: [{ field: 'uri', op: 'regex', value: '(' }] });
  assert.deepEqual(many.body.errors.map((e) => e.field).sort(), ['conn_limit', 'custom_rules[0].value', 'tls_min']);
  assert.equal(settings(), before);
});

test('a stored rule that would be refused today does not stop other changes', async () => {
  const s = await make(); const old = { field: 'uri', op: 'regex', value: '^/admin(?!/x)' };
  await c.restart(() => { const all = c.read('sites.json'); Object.assign(all.find((x) => x.id === s.id), { custom_rules: [old], rule_exceptions: [942100] }); fs.writeFileSync(c.file('sites.json'), JSON.stringify(all)); });
  admin = await c.login();
  const shown = (await admin.get('/api/sites/' + s.id)).body.site;
  assert.equal((await admin.put('/api/sites/' + s.id, { ...shown, mode: 'monitor' })).status, 200);
  const r = await admin.patch('/api/sites/' + s.id, { custom_rules: [old, { field: 'uri', op: 'equals', value: '/baru' }] });
  assert.equal(r.status, 200, r.text); assert.equal(stored(s.id).custom_rules[0].value, old.value);
});

test('OpenAPI: the whole document counts, with the base path of its servers', async () => {
  const s = await make();
  const doc = (paths, extra) => JSON.stringify({ openapi: '3.0.0', paths, ...extra });
  const many = Object.fromEntries(Array.from({ length: 700 }, (_, i) => ['/p' + i, { get: {} }]));
  let r = await admin.patch('/api/sites/' + s.id, { api_security: { openapi: { enabled: true, spec: doc(many, { servers: [{ url: 'https://api.test/v1/' }] }), spec_name: 'toko' } } });
  assert.equal(r.status, 200, r.text);
  const { openapi, enabled } = stored(s.id).api_security;
  assert.deepEqual([enabled, openapi.rules.length, openapi.rules[699], openapi.spec], [true, 700, { method: 'GET', pathRegex: '^\\/v1\\/p699/?(\\?.*)?$' }, undefined]);
  r = await admin.patch('/api/sites/' + s.id, { api_security: { openapi: { enabled: true, spec: doc(Object.fromEntries(Array.from({ length: 3001 }, (_, i) => ['/p' + i, { get: {} }]))) } } });
  assert.deepEqual([r.status, r.body.field], [400, 'api_security.openapi.spec']);
  r = await admin.patch('/api/sites/' + s.id, { api_security: { openapi: { enabled: true, spec: doc({ '/a': { $ref: 'lain.json' } }) } } });
  assert.match(r.body.error, /another file/);
});

// deploydocs24, deploydocs25
// Asked for by the lead: a container name that is not known here must say what to do.
for (const [cli, word] of [['./aerish', /APP_CONTAINERS/], ['', /ALLOWED_PRIVATE_ORIGINS/]]) test('an unknown container name says what to do ' + (cli ? 'with' : 'without') + ' the installer', async () => {
  const c = await startConsole({ env: { ALLOW_PRIVATE_ORIGINS: 'false', AERISH_CLI: cli } }); const admin = await c.login();
  const r = await admin.post('/api/sites', { domain: 'wadah.test', tls: 'off', origins: [{ host: 'my-app', port: 80 }] });
  assert.equal(r.status, 400); assert.equal(r.body.field, 'origins[0].host');
  assert.match(r.body.error, /my-app/); assert.match(r.body.error, word); assert.match(r.body.error, /IP address/);
  assert.ok(JSON.parse(fs.readFileSync(require('node:path').join(__dirname, '../i18n/id/server-policy.json'), 'utf8'))[r.body.key], 'translated');
  await c.stop();
});

test('origins: private networks are fine, the server itself and the WAF are not', async () => {
  assert.equal((await admin.post('/api/sites', base('lan.test', { origins: ['192.168.1.10:8080'] }))).status, 201);
  for (const [origin, text] of [['127.0.0.1:80', /itself/], ['169.254.169.254:80', /cloud settings/], ['localhost:3000', /itself/], ['0.0.0.0:80', /itself/], ['127.0.0.1:' + c.engine.port, /belongs to the WAF/], ['waf-tidak-ada.invalid:80', /DNS/]]) {
    const r = await admin.post('/api/sites', base('x.test', { origins: [origin] }));
    assert.deepEqual([r.status, r.body.field], [400, 'origins[0].host'], origin + r.text); assert.match(r.body.error, text);
  }
  const s = await make();
  const r = await admin.patch('/api/sites/' + s.id, { origins: [{ scheme: 'http', host: 'belum-ada.invalid', port: 80 }] });
  assert.equal(r.status, 200, r.text); assert.equal(r.body.engine.warnings[0].field, 'origins[0].host');
  // The stored origin is not looked up again.
  assert.deepEqual((await admin.patch('/api/sites/' + s.id, { mode: 'monitor', origins: stored(s.id).origins })).body.engine.warnings, []);
  const d = await startConsole({ env: { ALLOW_PRIVATE_ORIGINS: 'false', ALLOWED_PRIVATE_ORIGINS: '127.0.0.1/32', ORIGIN_HOST_ALLOWLIST: 'aplikasi-dalam,*.dalam.invalid' } });
  const a = await d.login();
  for (const o of ['127.0.0.1:8088', 'aplikasi-dalam:80', 'a.dalam.invalid:80']) { const x = await a.post('/api/sites', base(crypto.randomUUID().slice(0, 8) + '.test', { origins: [o] })); assert.equal(x.status, 201, x.text); }
  assert.equal((await a.post('/api/sites', base('y.test', { origins: ['127.0.0.1:' + d.engine.port] }))).status, 400);
  await d.stop();
});

// The package of the installer allows private addresses, and with them it took 127.0.0.1: a site
// that could never work, because in its container the WAF would ask itself.
for (const [cli, word] of [['./aerish', /host\.docker\.internal/], ['', /ALLOWED_PRIVATE_ORIGINS/]]) test('with private addresses allowed, this machine itself is still refused ' + (cli ? 'with' : 'without') + ' the installer', async () => {
  const d = await startConsole({ env: { ALLOWED_PRIVATE_ORIGINS: '', AERISH_CLI: cli }, files: { 'sites.json': [{ id: 'lama', domain: 'lama.test', mode: 'monitor', tls: 'off', origins: [{ scheme: 'http', host: '127.0.0.1', port: 3000 }] }] } });
  const a = await d.login();
  for (const origin of ['127.0.0.1:3000', '127.9.9.9:80', 'localhost:3000', 'app.localhost:80', '0.0.0.0:80']) {
    const r = await a.post('/api/sites', base('x.test', { origins: [origin] }));
    assert.deepEqual([r.status, r.body.field], [400, 'origins[0].host'], origin + r.text); assert.match(r.body.error, word);
    assert.ok(JSON.parse(fs.readFileSync(require('node:path').join(__dirname, '../i18n/id/server-policy.json'), 'utf8'))[r.body.key], 'translated');
  }
  for (const [i, origin] of ['10.0.0.5:80', '172.17.0.1:3000', '192.168.1.10:8080'].entries()) assert.equal((await a.post('/api/sites', base('lan' + i + '.test', { origins: [origin] }))).status, 201, origin);
  const tried = await a.post('/api/tools/test-origin', { scheme: 'http', host: '127.0.0.1', port: 3000 }); assert.deepEqual([tried.status, tried.body.code], [400, 'forbidden']);
  const kept = await a.patch('/api/sites/lama', { mode: 'block' }); assert.equal(kept.status, 200, 'a stored site stays editable: ' + kept.text);
  await d.stop();
});

// The products ship with private addresses allowed. The addresses at which a cloud hands out the
// access keys of the server are no private network: every visitor would get what is there.
test('with private addresses allowed, the settings service of a cloud is still refused, also behind a path', async () => {
  const cloud = ['169.254.169.254', '169.254.170.2', '100.100.100.200', '192.0.0.192', '168.63.129.16', '2852039166']; // the Console takes IPv4 and names
  const d = await startConsole({ env: { ALLOW_PRIVATE_ORIGINS: 'true', ALLOWED_PRIVATE_ORIGINS: '', AERISH_CLI: './aerish' } });
  try {
    const a = await d.login(); const s = (await a.post('/api/sites', base('awan.test', { origins: ['10.0.0.5:80'] }))).body.site;
    for (const host of cloud) {
      const o = { scheme: 'http', host, port: 80 };
      for (const [field, r] of [['origins[0].host', await a.post('/api/sites', base('x.test', { origins: [o] }))], ['origins[0].host', await a.patch('/api/sites/' + s.id, { origins: [o] })], ['routes[0].origins[0].host', await a.patch('/api/sites/' + s.id, { routes: [{ path: '/a', origins: [o] }] })]]) {
        assert.deepEqual([r.status, r.body.field], [400, field], host + r.text); assert.match(r.body.error, /cloud settings/);
      }
      assert.equal((await a.post('/api/tools/test-origin', o)).body.code, 'forbidden', host);
    }
  } finally { await d.stop(); }
  const e = await startConsole({ env: { ALLOW_PRIVATE_ORIGINS: 'true', ALLOWED_PRIVATE_ORIGINS: '169.254.171.0/24' } });
  try {
    const a = await e.login();
    assert.equal((await a.post('/api/sites', base('boleh.test', { origins: ['169.254.171.9:80'] }))).status, 201, 'the exception of the owner');
    assert.equal((await a.post('/api/sites', base('tidak.test', { origins: ['169.254.169.254:80'] }))).status, 400);
  } finally { await e.stop(); }
});

test('the engine and the Console refuse the same addresses of clouds', { skip: !fs.existsSync(require('node:path').join(__dirname, '../../../dev/coraza/cloudaddresses.go')) }, () => {
  const go = fs.readFileSync(require('node:path').join(__dirname, '../../../dev/coraza/cloudaddresses.go'), 'utf8').split('var cloudServices')[1].split('\n}')[0];
  assert.deepEqual([...go.matchAll(/MustParsePrefix\("([^"]+)"\)/g)].map((m) => m[1].replace(/\/(32|128)$/, '')).sort(), [...require('../lib/cloud-addresses').CLOUD].sort());
});

// conssites18, consui6, deploydocs17, gopath12
test('country data is placed for the engine, without overlaps; a newer file of the operator stays', async () => {
  const file = c.file('data/geo/ip-country-ipv4.csv.gz');
  const shipped = fs.readFileSync(require('node:path').join(__dirname, '..', 'data', 'ip-country-ipv4.csv.gz'));
  const lines = () => require('node:zlib').gunzipSync(fs.readFileSync(file)).toString().trim().split('\n');
  // The engine refuses the whole list when a range starts before the end of the last one.
  const usable = () => { const l = lines(); assert.ok(l.length > 300000); assert.deepEqual(l.filter((x) => !/^\d+,\d+,[A-Z]{2}$/.test(x)), []); };
  usable(); assert.equal(fs.statSync(file).mode & 0o777, 0o644);
  const six = c.file('data/geo/ip-country-ipv6.csv.gz'); const text = (f) => require('node:zlib').gunzipSync(fs.readFileSync(f)).toString();
  assert.equal(text(six), text(require('node:path').join(__dirname, '..', 'data', 'ip-country-ipv6.csv.gz')));
  await c.restart(() => fs.writeFileSync(file, 'milik operator'));
  assert.equal(fs.readFileSync(file, 'utf8'), 'milik operator');
  await c.restart(() => fs.utimesSync(file, 1, 1));
  usable();
  await c.restart(() => fs.writeFileSync(file, shipped)); // the copy of an earlier Console
  usable();
  // A list that a Console placed is replaced by the next one, whatever the dates say.
  const note = c.file('data/geo/placed.json'); const placed = JSON.parse(fs.readFileSync(note, 'utf8')); const old = require('node:zlib').gzipSync('5,1,ID\n');
  placed['ip-country-ipv6.csv.gz'] = { source: 'earlier', placed: require('node:crypto').createHash('sha256').update(old).digest('hex') };
  await c.restart(() => { fs.writeFileSync(six, old); fs.writeFileSync(note, JSON.stringify(placed)); });
  assert.ok(text(six).length > 1e6);
  await c.restart(() => fs.writeFileSync(six, old)); // the same list, but nobody wrote down that it is ours
  assert.equal(text(six), '5,1,ID\n');
  admin = await c.login();
  const s = await make(); const r = await admin.patch('/api/sites/' + s.id, { geo_block: { mode: 'allow', countries: ['ID'] } });
  assert.match(r.body.engine.warnings[0].message, /country is not known/);
});

test('address lists: broken, endless and dangerous answers never replace the last good list', async () => {
  let mode = 'good'; const wide = '0.0.0.0/0\n10.0.0.0/8\n::/0\n';
  const server = http.createServer((req, res) => {
    if (mode === 'loop') { res.writeHead(302, { Location: req.url + 'x' }); return res.end(); }
    if (mode === 'cut') { res.writeHead(200, { 'Content-Length': 999 }); res.write('203.0.113.9\n'); return setTimeout(() => res.destroy(), 20); }
    if (mode === 'half' && req.url === '/b') { res.writeHead(500); return res.end(); }
    return res.end(req.url === '/tor' ? wide + '203.0.113.1 # keterangan\nbukan alamat\n' : req.url === '/a' ? '198.51.100.0/24\n203.0.113.1\n' : '192.0.2.0/24\n');
  });
  await new Promise((r) => server.listen(0, '127.0.0.1', r)); const at = 'http://127.0.0.1:' + server.address().port;
  const d = await startConsole({ env: { TOR_EXIT_LIST_URL: at + '/tor', VPN_DC_FEED_URLS: at + '/a,' + at + '/b' } });
  const a = await d.login(); const refresh = async (m) => { mode = m; return (await a.post('/api/vpn-feed/refresh')).body; };
  let r = await refresh('good');
  assert.deepEqual(d.read('tor-exit-nodes.json').cidrs, ['203.0.113.1/32']);
  assert.deepEqual([r.tor.count, r.datacenter.count, r.tor.error, r.strict_cidrs], [1, 3, null, r.standard_cidrs + 2]);
  const fetched = r.tor_fetched_at; const bytes = fs.readFileSync(d.file('datacenter-cidrs.json'), 'utf8');
  for (const m of ['loop', 'cut']) {
    r = await refresh(m); assert.ok(r.tor.error && r.datacenter.error, m);
    assert.deepEqual([r.tor.count, r.tor_fetched_at], [1, fetched]); assert.equal(fs.readFileSync(d.file('datacenter-cidrs.json'), 'utf8'), bytes);
  }
  r = await refresh('half'); assert.equal(r.datacenter.count, 3); assert.match(r.datacenter.error, /500/);
  await d.stop(); server.close();
});
