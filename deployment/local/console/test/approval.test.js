'use strict';
// ---------------------------------------------------------------------------
// Second-person approval: which changes wait (lib/weaker.js, one case for every setting),
// who may say yes, and what an installation without approval notices (nothing).
// ---------------------------------------------------------------------------
process.env.WAF_ENGINE = 'coraza';
const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { test } = require('node:test');
const assert = require('node:assert/strict');
const { openFile } = require('../lib/backup-file');
const { PROTECTION_KEYS } = require('../lib/config');
const { DICT } = require('../lib/i18n');
const { codeAt } = require('../lib/mfa');
const { planAccounts } = require('../lib/restore-accounts');
const { TRUSTED } = require('../lib/sso-config');
const { WEAKER, weakens } = require('../lib/weaker');
const { listen, startConsole } = require('./helper');
const { openPage } = require('./page-dom');
const { startLdap, startOidc } = require('./sso-stubs');
const { selfSigned, until } = require('./stubs');

const PASS = 'Kebun-Melati-2026';
const [CA1, CA2] = [selfSigned('Otoritas Satu').cert, selfSigned('Otoritas Dua').cert];
const dlp = (x) => ({ enabled: true, mode: 'block', detectors: { credit_card: true, nik: true, custom: [{ name: 'RM', pattern: 'RM-\\d{8}', ci: false }] }, ...x });
const api = (x) => ({ enabled: true, require_auth: { enabled: true, header: 'Authorization' }, allowed_methods: ['GET'], json_only: true, openapi: { enabled: true, check: 'block', only_listed: true, rules: [{ method: 'GET', pathRegex: '^/a$' }], schemas: {} }, ...x });
const doc = (x) => api({ openapi: { ...api().openapi, ...x } });
const rule = (x) => ({ id: 'r1', name: 'masuk', enabled: true, path: '/login', path_match: 'exact', methods: ['POST'], key: 'ip', key_name: '', requests: 10, period: 60, action: 'block', ...x });
const limit = (x) => ({ enabled: true, rate: 10, burst: 20, key: 'ip', name: '', ...x });
const soon = new Date(Date.now() + 86400e3).toISOString(); const later = new Date(Date.now() + 9 * 86400e3).toISOString();
const own = { field: 'uri', op: 'equals', value: '/rahasia', description: 'x' };
const many = (x) => ({ when: [{ field: 'path', op: 'prefix', value: '/admin' }, { field: 'country', op: 'in', value: ['KP'] }], ...x }); const puzzle = { ...own, value: '/teka', action: 'challenge' };
const graph = (x) => api({ graphql: { mode: 'block', max_batch: 2, introspection: 'block', ...x } }); const jwt = (x) => api({ jwt: { mode: 'block', jwks_url: 'https://login.example.test/jwks.json', issuer: 'https://login.example.test/', audience: ['toko'], ...x } });
const closed = { path: '/admin', match: 'prefix', methods: [], action: 'allow_only_ips', ips: ['192.0.2.1'] };
const ana = { name: 'ana', hash: 'a' }; const gate = (x) => ({ match: 'prefix', path: '/admin', auth: { basic: { users: [ana] } }, ...x });
const lists = (x) => ({ allow_ips: ['192.0.2.1'], block_ips: ['198.51.100.1'], trusted_ips: [], ...x });
const headers = (x) => ({ hsts: { enabled: true, max_age: 31536000, include_subdomains: true, preload: false }, csp: "default-src 'self'", x_frame_options: 'DENY', ...x });

// setting: [[strong, weak], ...]. The way back never needs a second person, unless the pair
// says 'both': then neither side can be called the stronger one.
const CASES = {
  mode: [['block', 'monitor'], ['monitor', 'off'], [undefined, 'off']],
  domain: [['a.test', 'b.test', 'both']], aliases: [[['b.test', '*.a.test'], ['b.test']], [['b.test'], undefined]],
  bypass_rules: [[[], [{ path: '/x', match: 'prefix' }]], [[{ path: '/x', match: 'prefix', source_ips: ['192.0.2.1'] }], [{ path: '/x', match: 'prefix', source_ips: [] }], 'both']],
  rule_exceptions: [[[], [{ rule_id: 942100 }]], [[{ rule_id: 942100, path: '/x', scoped: true, expires_at: soon }], [{ rule_id: 942100, path: '/x', scoped: true, expires_at: later }]], [[{ rule_id: 942100, enabled: false }], [{ rule_id: 942100 }]]],
  policy: [['strict', 'standard'], ['standard', 'basic'], [undefined, 'basic']],
  protection: [[{ sqli: true, xss: true }, { sqli: true, xss: false }], [{}, { sqli: false }], [undefined, { sqli: false }]],
  semantic: [[{ enabled: true }, { enabled: false }], [undefined, { enabled: false }]],
  upload_check: [[{ mode: 'block' }, { mode: 'monitor' }], [{ mode: 'monitor' }, undefined], [{ mode: 'block', allow: ['jpg'] }, { mode: 'block' }], [{ mode: 'block', allow: ['jpg'] }, { mode: 'block', allow: ['jpg', 'zip'] }], [{ mode: 'block', block_archives: true }, { mode: 'block' }]],
  api_security: [[api(), api({ require_auth: { enabled: false, header: 'Authorization' } })], [api(), api({ json_only: false })], [api(), api({ allowed_methods: [] })], [api(), api({ allowed_methods: ['GET', 'PUT'] })],
    [api(), doc({ enabled: false })], [api(), doc({ check: 'monitor' })], [api(), doc({ only_listed: false })], [doc({ check: 'off' }), doc({ check: 'off', rules: [{ method: 'GET', pathRegex: '^/' }, { method: 'GET', pathRegex: '^/a$' }] })],
    [api({ jwt: { mode: 'block' } }), api({ jwt: { mode: 'monitor' } })], [api({ graphql: { mode: 'monitor' } }), api()],
    [graph(), graph({ max_batch: 3 })], [graph(), graph({ max_batch: undefined })], [graph(), graph({ max_depth: 16 })], [graph(), graph({ introspection: 'allow' })], [graph({ paths: ['/graphql', '/v2/graphql'] }), graph()],
    [jwt(), jwt({ issuer: '' })], [jwt(), jwt({ audience: [] })], [jwt(), jwt({ audience: ['toko', 'lain'] })], [jwt(), jwt({ jwks_url: 'https://lain.example.test/jwks.json' }), 'both'], [jwt(), jwt({ algorithms: ['RS256', 'ES256', 'EdDSA', 'PS256'] })], [jwt(), jwt({ leeway: 300 })], [jwt(), jwt({ exempt_paths: ['/masuk'] })]],
  custom_rules: [[[own], []], [[own], [{ ...own, op: 'regex' }], 'both'], [[own], [{ ...own, enabled: false }]], [[many()], [many({ action: 'log' })]], [[many()], [many({ action: 'challenge' })]], [[many({ action: 'challenge' })], [many({ action: 'log' })]],
    [[many()], [{ when: [...many().when, { field: 'method', op: 'in', value: ['POST'] }] }], 'both'], [[own, puzzle], [puzzle, own]]],
  crs_allowed_methods: [[undefined, ['GET', 'PROPFIND'], 'both'], [['GET', 'HEAD'], undefined]],
  access_rules: [[lists(), lists({ block_ips: [] })], [lists(), lists({ trusted_ips: ['10.0.0.0/8'] })], [lists(), lists({ allow_ips: [] })], [lists(), lists({ allow_ips: ['192.0.2.1', '192.0.2.2'] })]],
  path_rules: [[[closed], []], [[closed], [{ ...closed, ips: ['192.0.2.1', '192.0.2.2'] }], 'both']],
  routes: [[[gate()], []], [[gate()], [{ path: '/admin' }]], [[gate()], [gate({ auth: { basic: { users: [ana, { name: 'budi', hash: 'b' }] } } })]], [[gate()], [gate({ auth: { basic: { users: [{ ...ana, hash: 'b' }] } } })], 'both'], [[gate()], [gate(), { path: '/admin/publik' }]],
    [[gate({ auth: { external: { url: 'http://masuk.test/a' } } })], [gate({ auth: { external: { url: 'http://lain.test/a' } } })], 'both'], [[gate({ auth: { ...gate().auth, external: { url: 'http://masuk.test/a' } } })], [gate({ auth: { ...gate().auth, external: { url: 'http://masuk.test/a' }, any: true } })]],
    [[gate({ allow_ips: ['192.0.2.1'] })], [gate()]], [[gate({ allow_ips: ['192.0.2.1'] })], [gate({ allow_ips: ['192.0.2.1', '192.0.2.2'] })]], [[{ path: '/x', block_ips: ['192.0.2.1'] }], [{ path: '/x' }]], [[gate(), gate({ path: '/kasir' })], [gate({ path: '/kasir' })]]],
  geo_block: [[{ mode: 'block', countries: ['KP', 'RU'] }, { mode: 'block', countries: ['RU'] }], [{ mode: 'block', countries: ['KP'] }, { mode: 'off', countries: ['KP'] }], [{ mode: 'allow', countries: ['ID'] }, { mode: 'allow', countries: ['ID', 'SG'] }],
    [{ mode: 'allow', countries: ['ID'] }, { mode: 'block', countries: ['KP'] }], [{ mode: 'block', countries: ['KP'], unknown: 'block' }, { mode: 'block', countries: ['KP'] }], [{ mode: 'allow', countries: ['ID'] }, { mode: 'allow', countries: ['ID'], unknown: 'allow' }]],
  vpn_block: [[{ enabled: true, level: 'standard' }, { enabled: false, level: 'standard' }], [{ enabled: true, level: 'strict' }, { enabled: true, level: 'standard' }], [{ enabled: true, extra_cidrs: ['192.0.2.0/24'] }, { enabled: true, extra_cidrs: [] }]],
  websocket: [[{ mode: 'block' }, { mode: 'monitor' }], [{ mode: 'monitor' }, {}], [{ mode: 'block' }, { mode: 'block', max_message_kb: 65 }]],
  cache: [[undefined, { enabled: true, paths: ['/assets/'] }], [{ enabled: true, paths: ['/assets/'] }, { enabled: true, paths: ['/assets/', '/akun/'] }]], compression: [[{ enabled: true, html: false }, { enabled: true, html: true }]],
  bot_block: [[{ enabled: true }, { enabled: false }], [{ enabled: false, ai_training: true }, { enabled: false }], [{ enabled: true, block_empty_ua: true }, { enabled: true, block_empty_ua: false }]],
  challenge: [[{ enabled: true }, { enabled: false }]], dynamic_protection: [[{ enabled: true }, { enabled: false }]],
  mtls: [[{ enabled: true, mode: 'require', ca_pem: CA1 }, { enabled: false }], [{ enabled: true, mode: 'require', ca_pem: CA1 }, { enabled: true, mode: 'optional', ca_pem: CA1 }], [{ enabled: true, mode: 'require', ca_pem: CA1 }, { enabled: true, mode: 'require', ca_pem: CA1 + CA2 }]],
  rate_limit: [[limit(), limit({ enabled: false })], [limit(), limit({ rate: 100 })], [limit(), limit({ burst: 200 })], [limit(), limit({ key: 'header', name: 'X-Id' }), 'both']],
  rate_rules: [[[rule()], []], [[rule()], [rule({ enabled: false })]], [[rule()], [rule({ action: 'monitor' })]], [[rule()], [rule({ requests: 20 })]], [[rule()], [rule({ period: 10 })]], [[rule()], [rule({ path: '/lain' })], 'both']],
  conn_limit: [[10, 0], [10, 20]],
  body_limit: [[undefined, { max_body_size: '1g' }], [{ max_body_size: '1m' }, { max_body_size: '2m' }], [{ max_body_size: '500k' }, { max_body_size: '0' }], [{ max_body_size: '1m' }, { max_body_size: '' }]],
  dlp: [[dlp(), dlp({ enabled: false })], [dlp(), dlp({ mode: 'monitor' })], [dlp({ mode: 'redact' }), dlp({ mode: 'monitor' })], [dlp(), dlp({ max_kb: 10 })], [dlp(), dlp({ detectors: { ...dlp().detectors, nik: false } })], [dlp(), dlp({ detectors: { ...dlp().detectors, custom: [] } })]],
  security_headers: [[headers(), headers({ csp: '' })], [headers(), headers({ hsts: { ...headers().hsts, enabled: false } })], [headers(), headers({ hsts: { ...headers().hsts, max_age: 60 } })]],
  tls: [['automatic', 'off'], ['custom', 'off']], tls_min: [['1.3', '1.2'], [undefined, '1.1']], redirect: [[true, false]],
};
// Changes of every day that nobody has to wait for.
const HARMLESS = [
  [{ origins: [{ host: '10.0.0.5' }] }, { origins: [{ host: '10.0.0.6' }] }], [{ custom_rules: [own] }, { custom_rules: [{ ...own, description: 'lain' }] }],
  [{ path_rules: [closed, own] }, { path_rules: [own, closed] }], [{ rate_rules: [rule()] }, { rate_rules: [rule({ name: 'lain' })] }], [{ dlp: dlp() }, { dlp: dlp({ mode: 'redact' }) }], [{ tls: 'automatic' }, { tls: 'custom' }],
  [{ security_headers: headers() }, { security_headers: headers({ csp: "default-src 'none'" }) }], [{ geo_block: { mode: 'block', countries: ['KP'] } }, { geo_block: { mode: 'allow', countries: ['ID'] } }], [{ body_limit: undefined }, { body_limit: { max_body_size: '50m' } }],
  [{ custom_rules: [own] }, { custom_rules: [{ when: [{ field: 'uri', op: 'equals', value: '/rahasia' }] }] }], [{ custom_rules: [{ field: 'header', name: 'X-A', op: 'in', value: 'b, a' }] }, { custom_rules: [{ when: [{ field: 'header', name: 'X-A', op: 'in', value: ['a', 'b'] }] }] }], [{ custom_rules: [many({ action: 'log' }), own] }, { custom_rules: [own, many({ action: 'log' })] }], [{ api_security: graph() }, { api_security: graph({ max_batch: 1 }) }],
  [{ sticky: { mode: 'cookie' } }, {}], [{}, { maintenance: { enabled: true, allow_ips: ['192.0.2.1'] } }], [{}, { compression: { enabled: true, html: false } }], [{ cache: { enabled: true, paths: ['/a/', '/b/'] } }, { cache: { enabled: true, paths: ['/a/'] } }], [{ websocket: { mode: 'monitor' } }, { websocket: { mode: 'monitor', max_message_kb: 4096 } }],
  [{ rate_limit: limit({ enabled: false }) }, { rate_limit: limit({ enabled: false, rate: 99 }) }], [{ api_security: api() }, { api_security: doc({ spec_name: 'baru.yaml' }) }],
];

test('every setting that can lower the protection is recognised, and the way back is free', () => {
  assert.deepEqual(Object.keys(CASES).sort(), Object.keys(WEAKER).sort(), 'one case for every setting in WEAKER');
  const kinds = (a, b) => weakens([{ id: '1', domain: 'a.test', ...a }], [{ id: '1', domain: 'a.test', ...b }]).map((r) => [r.kind, r.field]);
  for (const [field, pairs] of Object.entries(CASES)) for (const [strong, weak, both] of pairs) {
    const what = field + ' ' + JSON.stringify([strong, weak]).slice(0, 300);
    assert.deepEqual(kinds({ [field]: strong }, { [field]: weak }), [[WEAKER[field][0], field]], what);
    assert.equal(kinds({ [field]: weak }, { [field]: strong }).length, both ? 1 : 0, 'back: ' + what);
    assert.deepEqual(kinds({ [field]: strong }, { [field]: strong }), [], 'unchanged: ' + what);
  }
  for (const [a, b] of HARMLESS) assert.deepEqual(kinds(a, b), [], JSON.stringify([a, b]).slice(0, 300));
  assert.deepEqual(weakens([{ id: '1', domain: 'a.test' }], []), [{ site_id: '1', domain: 'a.test', kind: 'delete', field: 'domain' }]);
  assert.deepEqual(weakens([], [{ id: '1', domain: 'a.test', mode: 'off' }]), [], 'a new site takes nothing away');
});

test('a name that goes to another site must not lose its protection there', () => {
  const a = { id: '1', domain: 'a.test', aliases: ['*.a.test'], mode: 'block', policy: 'strict' }; const off = (x) => ({ id: '2', domain: 'b.test', mode: 'off', policy: 'strict', ...x });
  const kinds = (before, after) => weakens(before, after).map((r) => [r.site_id, r.domain, r.kind, r.field]); const mode = (name) => [['1', name, 'mode', 'mode']];
  assert.deepEqual(kinds([a], [a, off({ domain: 'toko.a.test' })]), mode('toko.a.test'), 'a new site under a wildcard');
  assert.deepEqual(kinds([a, off()], [a, off({ aliases: ['toko.a.test'] })]), mode('toko.a.test'), 'a further name of another site');
  assert.deepEqual(kinds([a, off()], [a, off({ aliases: ['x.toko.a.test', 'c.test', '*.b.test'] })]), [], 'names nobody answered for: a wildcard is one level');
  assert.deepEqual(kinds([a], [a, { ...a, id: '2', domain: 'toko.a.test', aliases: [] }]), [], 'the same protection');
  assert.deepEqual(kinds([a], [{ ...a, aliases: ['*.a.test', 'toko.a.test'] }]), [], 'the site itself may write the name down');
  assert.deepEqual(kinds([a, off({ domain: 'toko.a.test' })], [a, off({ domain: 'toko.a.test', aliases: ['c.test'] })]), [], 'it was served there before');
});

const site = (domain) => ({ domain, origins: [{ scheme: 'http', host: '10.0.0.5', port: 80 }], tls: 'off', mode: 'block' });
const OFF = [
  { protection: Object.fromEntries(PROTECTION_KEYS.map((k) => [k, false])) }, { semantic: { enabled: false } }, { policy: 'basic' }, { access_rules: { trusted_ips: ['10.0.0.0/8'] } }, { geo_block: { mode: 'off', countries: [] } }, { upload_check: { mode: 'off' } },
];
async function people(c) {
  const admin = await c.login();
  for (const [username, role] of [['budi', 'admin'], ['oki', 'operator'], ['vera', 'viewer']]) assert.equal((await admin.post('/api/users', { username, password: PASS, role })).status, 201);
  return { admin, budi: await settled(c, 'budi'), oki: await settled(c, 'oki') };
}
// Signs in and chooses a password of their own, as people do whose account somebody else made.
const OWN = 'Sawah-Hijau-2026';
async function settled(c, name, password = PASS) {
  const a = await c.login(name, password); const r = await a.post('/api/account/password', { current: password, new: OWN }); assert.equal(r.status, 200, r.text);
  return a;
}

// A Console with a webhook that keeps what it hears, also in the quiet hours.
async function withHook() {
  const heard = []; const l = await listen((req, res) => { const b = []; req.on('data', (x) => b.push(x)); req.on('end', () => { heard.push(...JSON.parse(Buffer.concat(b)).items); res.end(); }); }); l.server.unref();
  const alerts = { enabled: true, events: { disk_full: false }, quiet_hours: { enabled: true, from: '00:00', to: '23:59' }, channels: { webhook: { enabled: true, url: 'http://127.0.0.1:' + l.port + '/x' } } };
  return { heard, c: await startConsole({ env: { ALERT_SEND_MS: '50', ALERT_GROUP_SECONDS: '0', ALERT_GAP_SECONDS: '0,0' }, files: { 'alert-config.json': alerts } }) };
}

test('an operator cannot switch the protection off piece by piece, and no administrator can agree with himself', async () => {
  const { heard, c } = await withHook();
  try {
    const { admin, budi, oki } = await people(c);
    const s = (await admin.post('/api/sites', { ...site('utuh.test'), geo_block: { mode: 'block', countries: ['KP'] }, upload_check: { mode: 'block' } })).body.site; const url = '/api/sites/' + s.id;
    assert.equal((await admin.put('/api/settings', { approval: { required: true } })).status, 200);
    const saved = () => c.read('sites.json')[0].updated_at; const before = saved();
    for (const change of OFF) { const r = await oki.patch(url, change); assert.equal(r.status, 202, JSON.stringify(change) + r.text); }
    assert.equal(saved(), before);
    assert.equal((await oki.patch(url, { origins: [{ scheme: 'http', host: '10.0.0.6', port: 80 }] })).status, 200, 'another server is no weaker protection');

    // One administrator alone: a new account of his own, or somebody he promotes, agrees with him.
    const mine = (await admin.patch(url, { mode: 'off' })).body.pending.id;
    await admin.post('/api/users', { username: 'boneka', password: PASS, role: 'admin' }); await admin.put('/api/users/vera', { role: 'admin' });
    for (const name of ['boneka', 'vera']) {
      const puppet = await c.login(name, PASS); const r = await puppet.post('/api/changes/' + mine + '/approve', {});
      assert.deepEqual([r.status, r.body.code], [403, 'new_admin'], name);
      assert.equal((await puppet.get('/api/changes')).body.changes.find((x) => x.id === mine).can_decide, false);
      assert.equal(c.read('sites.json')[0].mode, 'block');
    }
    // Requests that come later they decide on like everybody else.
    const next = (await oki.patch(url, { policy: 'basic' })).body.pending.id;
    assert.equal((await (await c.login('vera', PASS)).post('/api/changes/' + next + '/approve', {})).status, 200); assert.equal(c.read('sites.json')[0].policy, 'basic');
    assert.equal((await budi.get('/api/changes')).body.changes.find((x) => x.id === mine).can_decide, true, 'an administrator from before');
    assert.equal((await admin.post('/api/changes/' + mine + '/reject', { reason: 'berubah pikiran' })).body.change.state, 'rejected', 'who asked may take it back');

    // Switching the approval off stays possible (a restore needs it), and is never silent.
    assert.equal((await admin.put('/api/settings', { approval: { required: false } })).status, 200);
    assert.ok(await until(() => heard.some((x) => x.event === 'approval_off')), JSON.stringify(heard) + c.output);
    const said = heard.find((x) => x.event === 'approval_off'); assert.equal(said.severity, 'critical'); assert.match(JSON.stringify(said), /admin/);
    assert.equal((await oki.patch(url, { mode: 'off' })).status, 200);
  } finally { await c.stop(); }
});

test('no administrator can agree with himself through the password of somebody else, a token or an account he made', async () => {
  const { heard, c } = await withHook();
  try {
    const { admin, budi } = await people(c); const url = '/api/sites/' + (await admin.post('/api/sites', site('utuh.test'))).body.site.id;
    assert.equal(heard.filter((x) => x.event === 'admin_given').length, 0, 'without approval nobody is told');
    assert.equal((await admin.put('/api/settings', { approval: { required: true } })).status, 200);
    const wish = async (who, change = { mode: 'off' }) => { const r = await who.patch(url, change); assert.equal(r.status, 202, r.text); return r.body.pending.id; };
    const refused = async (who, id, code) => {
      const r = await who.post('/api/changes/' + id + '/approve', {}); assert.deepEqual([r.status, r.body.code], [403, code], r.text); assert.ok(DICT.id[r.body.error], 'translated: ' + r.body.error);
      const seen = (await who.get('/api/changes')).body.changes.find((x) => x.id === id); assert.deepEqual([seen.can_decide, seen.why_not, seen.behind], [false, r.body.error, undefined]);
      assert.equal(c.read('sites.json')[0].mode, 'block');
    };

    // The password of the other administrator, after the request and before the next one.
    const first = await wish(admin);
    assert.equal((await admin.put('/api/users/budi', { password: PASS, reset_mfa: true })).status, 200);
    assert.ok(await until(() => heard.some((x) => x.event === 'admin_given')), JSON.stringify(heard) + c.output);
    const said = heard.find((x) => x.event === 'admin_given'); assert.equal(said.severity, 'critical'); assert.match(JSON.stringify(said), /budi/);
    let puppet = await c.login('budi', PASS);
    await refused(puppet, first, 'new_sign_in'); const second = await wish(admin, { policy: 'basic' }); await refused(puppet, second, 'given_password');
    puppet = await settled(c, 'budi'); await refused(puppet, first, 'new_sign_in');
    assert.equal((await puppet.post('/api/changes/' + second + '/approve', {})).status, 200, 'with a password of his own he decides');

    // A token of his, and an operator whom nobody else has ever been.
    const { token } = (await admin.post('/api/tokens', { name: 'skrip', role: 'operator' })).body; const robot = { patch: (to, change) => c.client().patch(to, change, { headers: { Authorization: 'Bearer ' + token } }) };
    const third = await wish(robot); await refused(admin, third, 'own_change');
    assert.equal((await puppet.post('/api/changes/' + third + '/reject', {})).status, 200);
    await admin.post('/api/users', { username: 'boneka', password: PASS, role: 'operator' });
    await refused(admin, await wish(await c.login('boneka', PASS)), 'own_change');
    const later = await wish(await settled(c, 'boneka')); assert.equal((await admin.post('/api/changes/' + later + '/approve', {})).status, 200, 'an operator who is somebody'); assert.equal(c.read('sites.json')[0].mode, 'off');
    assert.equal((await budi.get('/api/changes')).status, 401, 'the reset ended the sessions of the real one');
  } finally { await c.stop(); }
});

test('no administrator can agree with himself through an office sign-in that he points at a directory of his own', async () => {
  const { heard, c } = await withHook(); const idps = [];
  const dir = async (people) => { const d = await startLdap(people); idps.push(d); return d; }; const boss = (password) => ({ password, groups: ['WAF Admins'] });
  const ldap = (url, x) => ({ ldap: { enabled: true, url, bind_dn_template: 'uid=%s,ou=people,dc=x', role_map: { 'WAF Admins': 'admin' }, default_role: 'viewer', ...x } });
  try {
    const { admin, budi } = await people(c); const real = await dir({ siti: boss('Asli-Siti-2026') });
    const url = '/api/sites/' + (await admin.post('/api/sites', site('utuh.test'))).body.site.id; const put = async (who, body) => { const r = await who.put('/api/sso/config', body); assert.equal(r.status, 200, r.text); assert.doesNotMatch(r.text, /"given"/); };
    await put(admin, ldap(real.url)); let siti = await c.login('siti', 'Asli-Siti-2026'); const own = await c.login('siti', 'Asli-Siti-2026');
    assert.equal((await admin.put('/api/settings', { approval: { required: true } })).status, 200); assert.equal(c.read('sso-config.json').given, undefined);
    const wish = async (who, change = { mode: 'off' }) => { const r = await who.patch(url, change); assert.equal(r.status, 202, r.text); return r.body.pending.id; };
    const refused = async (who, id, code) => {
      const r = await who.post('/api/changes/' + id + '/approve', {}); assert.deepEqual([r.status, r.body.code], [403, code], r.text); assert.ok(DICT.id[r.body.error], 'translated: ' + r.body.error);
      assert.deepEqual([c.read('sites.json')[0].mode, c.read('sites.json')[0].policy], ['block', 'standard']);
    };
    assert.equal((await siti.post('/api/changes/' + await wish(admin, { policy: 'basic' }) + '/approve', {})).status, 200, 'a sign-in that was there before approval'); await admin.patch(url, { policy: 'standard' });

    // His own directory: as a colleague who exists, and as somebody who never did.
    const first = await wish(admin); const mine = await dir({ siti: boss('palsu'), andi: boss('palsu') }); heard.length = 0; await put(admin, ldap(mine.url));
    assert.equal((await own.get('/api/changes')).status, 401, 'who came in before the change signs in again');
    siti = await c.login('siti', 'palsu'); const andi = await c.login('andi', 'palsu');
    await refused(siti, first, 'new_sign_in'); const second = await wish(admin, { policy: 'basic' }); await refused(siti, second, 'given_sign_in'); await refused(andi, second, 'given_sign_in');
    await refused(admin, await wish(siti, { policy: 'basic' }), 'own_change');
    assert.ok(await until(() => heard.some((x) => x.event === 'admin_given')), JSON.stringify(heard) + c.output);
    const said = heard.find((x) => x.event === 'admin_given'); assert.equal(said.severity, 'critical'); assert.ok(JSON.stringify(said).includes(mine.url), JSON.stringify(said));
    const [line] = (await admin.get('/api/audit?action=sso.config.update&limit=1')).body.entries; assert.ok(line.detail.includes('ldap.url ' + real.url + ' -> ' + mine.url), line.detail);

    // Something else that he sets, or the old address again, changes nothing about that.
    await put(siti, ldap(mine.url)); await put(admin, ldap(real.url)); siti = await c.login('siti', 'Asli-Siti-2026'); await refused(siti, await wish(admin, { policy: 'basic' }), 'given_sign_in');
    await put(budi, { ldap: { default_role: 'none' } }); siti = await c.login('siti', 'Asli-Siti-2026'); const third = await wish(admin, { policy: 'basic' }); await refused(siti, third, 'given_sign_in');
    // Another administrator who looks at them and saves them answers for them.
    await put(budi, ldap(real.url, { default_role: 'none' })); assert.equal((await siti.post('/api/changes/' + third + '/approve', {})).status, 200); assert.equal(c.read('sites.json')[0].policy, 'basic');
    await refusedBy(siti, await wish(budi), 'given_sign_in');

    // A restore brings such settings as well.
    const bundle = JSON.parse((await admin.post('/api/backup/export', { passphrase: PASS })).text); assert.equal((await admin.put('/api/sso/config', ldap(mine.url))).status, 200); await put(budi, ldap(mine.url)); heard.length = 0;
    const r = await admin.post('/api/backup/import', { bundle, passphrase: PASS, mode: 'merge' }); assert.equal(r.status, 200, r.text); assert.equal(c.read('sso-config.json').ldap.url, real.url);
    siti = await c.login('siti', 'Asli-Siti-2026'); await refusedBy(siti, await wish(admin), 'given_sign_in'); assert.ok(await until(() => heard.some((x) => x.event === 'admin_given')), JSON.stringify(heard) + c.output);

    // The way out of an installation without a second password: approval off, which everybody hears, save, on.
    await admin.put('/api/settings', { approval: { required: false } }); await put(admin, ldap(real.url)); assert.equal(c.read('sso-config.json').given, undefined);
    await admin.put('/api/settings', { approval: { required: true } }); assert.equal((await siti.post('/api/changes/' + await wish(admin) + '/approve', {})).status, 200);
  } finally { await c.stop(); for (const d of idps) await d.stop(); }
  async function refusedBy(who, id, code) { const r = await who.post('/api/changes/' + id + '/approve', {}); assert.deepEqual([r.status, r.body.code], [403, code], r.text); }
});

test('the page shows and sends everything that decides who gets in, so whoever saves it answers for all of it', async () => {
  const c = await startConsole(); let p;
  try {
    const { admin, budi } = await people(c); const url = '/api/sso/config'; const directory = { enabled: true, url: 'ldaps://dc1.kantor.example', bind_dn_template: 'uid=%s,dc=x', role_map: { bos: 'admin' } };
    await admin.put(url, { ldap: directory }); await admin.put('/api/settings', { approval: { required: true } }); await admin.put(url, { ldap: { role_attribute: 'description' } });
    const marks = () => Object.fromEntries(Object.entries((c.read('sso-config.json').given || {}).ldap || {}).map(([k, v]) => [k, v.by])); assert.deepEqual(marks(), { role_attribute: ['admin'] });
    const seen = (await budi.get(url)).body; p = await openPage('page-users.js', { roots: ['users'], address: '/users#sso', answer: () => seen });
    const field = p.body.querySelectorAll('input').find((x) => x.value === 'description'); assert.ok(field, 'it is there to be seen'); field.value = 'memberOf';
    for (const save of p.buttons('Save')) { save.click(); await p.settle(); } const { body } = p.sent.find((x) => x.method === 'PUT');
    const r = await budi.put(url, body); assert.equal(r.status, 200, r.text); assert.equal(c.read('sso-config.json').ldap.role_attribute, 'memberOf'); assert.deepEqual(marks(), { role_attribute: ['budi'] });
    // Every such setting is sent.
    const sent = Object.keys(body.ldap); assert.deepEqual(TRUSTED.ldap.filter((k) => !sent.includes(k)), []);
    const oidc = /const oidc = [^\n]*/.exec(fs.readFileSync(path.join(__dirname, '../public/js/page-users.js'), 'utf8'))[0]; assert.deepEqual(TRUSTED.oidc.filter((k) => !new RegExp('\\b' + k + '\\b').test(oidc)), []);
  } finally { if (p) p.close(); await c.stop(); }
});

test('two changes of the office sign-in at the same moment: what somebody has just put right does not come back under his name', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'aerish-sso-')); const code = `
    const s = require(${JSON.stringify(path.join(__dirname, '../lib/sso-config'))}); const good = 'ldaps://dc1.kantor.example'; const bad = 'ldaps://dc.lain.example';
    (async () => {
      await s.saveSso({ ldap: { url: bad, bind_dn_template: 'uid=%s,dc=x', enabled: true } }, ['ani']);
      await Promise.all([s.saveSso({ ldap: { url: good } }, ['budi']), s.saveSso({ oidc: { scopes: 'openid' } }, ['ani'])]);
      console.log(JSON.stringify([s.getSso().ldap.url === good, s.getSso().oidc.scopes, s.givenOf('ldap').by.includes('budi')]));
    })();`;
  try {
    const r = require('node:child_process').spawnSync(process.execPath, ['-e', code], { encoding: 'utf8', env: { PATH: process.env.PATH, STORE: path.join(dir, 'sites.json') } });
    assert.deepEqual(JSON.parse(r.stdout), [true, 'openid', true], r.stderr);
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

test('the same for a sign-in service (OIDC) of his own', async () => {
  const c = await startConsole(); const idp = await startOidc();
  try {
    const { admin } = await people(c); const url = '/api/sites/' + (await admin.post('/api/sites', site('utuh.test'))).body.site.id;
    await admin.put('/api/settings', { approval: { required: true } });
    const r = await admin.put('/api/sso/config', { oidc: { enabled: true, issuer: idp.issuer, client_id: 'waf', client_secret: 'x', redirect_uri: 'http://localhost/auth/sso/callback', role_map: { bos: 'admin' } } }); assert.equal(r.status, 200, r.text);
    idp.person = { sub: 'andi-1', preferred_username: 'andi', groups: ['bos'] }; const andi = c.client(); const go = await andi.get('/auth/sso/login'); await andi.get(idp.approve(go.headers.location));
    const id = (await admin.patch(url, { mode: 'off' })).body.pending.id; const no = await andi.post('/api/changes/' + id + '/approve', {});
    assert.deepEqual([no.status, no.body.code, c.read('sites.json')[0].mode], [403, 'given_sign_in', 'block'], no.text);
  } finally { await c.stop(); await idp.stop(); }
});

test('no administrator can agree with himself through a backup that he has written by hand', async () => {
  const { heard, c } = await withHook(); const idp = await startOidc(); const hash = (s) => crypto.createHash('sha256').update(s).digest('hex');
  try {
    const { admin, budi } = await people(c); const url = '/api/sites/' + (await admin.post('/api/sites', site('utuh.test'))).body.site.id; const own = (await budi.post('/api/tokens', { name: 'punya-budi', role: 'operator' })).body;
    const office = { oidc: { enabled: true, issuer: idp.issuer, client_id: 'waf', client_secret: 'x', redirect_uri: 'http://localhost/auth/sso/callback', role_map: { bos: 'admin' }, default_role: 'viewer' } }; assert.equal((await admin.put('/api/sso/config', office)).status, 200);
    const enter = async (sub, name) => { idp.person = { sub, preferred_username: name, groups: ['bos'] }; const a = c.client(); await a.get(idp.approve((await a.get('/auth/sso/login')).headers.location)); return a; };
    const siti = await enter('siti-1', 'siti'); assert.equal((await admin.put('/api/settings', { approval: { required: true } })).status, 200);
    const wish = async (who) => { const r = await who.patch(url, { mode: 'off' }); assert.equal(r.status, 202, r.text); return r.body.pending.id; };
    const answer = async (who, id) => { const r = await who.post('/api/changes/' + id + '/approve', {}); assert.ok(r.status === 200 || DICT.id[r.body.error], r.text); return r.status === 200 ? 'approved' : r.body.code; };
    const bring = async (change, mode = 'merge') => {
      const b = await openFile(JSON.parse((await admin.post('/api/backup/export', { passphrase: PASS })).text), PASS); change(b.data);
      const bundle = { ...b, kind: 'aerish-console-backup', encrypted: false, sha256: hash(JSON.stringify([b.sections, b.data])) }; // no key is needed for that
      const r = await admin.post('/api/backup/import', { bundle, mode }); assert.equal(r.status, 200, r.text);
    };
    const by = (token) => ({ patch: (to, body) => c.client().patch(to, body, { headers: { Authorization: 'Bearer ' + token } }) }); const tokens = () => c.read('api-tokens.json');

    // His own token, said to be of somebody else; and one that he has put into the file himself.
    const mine = (await admin.post('/api/tokens', { name: 'skrip', role: 'admin' })).body; const id = 'ab'.repeat(8); const secret = 'aer_' + id + '_' + 'cd'.repeat(24);
    for (const mode of ['merge', 'replace']) {
      await bring((d) => { Object.assign(d.tokens[mine.id], { created_by: 'budi', person: 'budi' }); d.tokens[id] = { ...d.tokens[mine.id], id, hash: hash(secret) }; }, mode);
      assert.deepEqual([tokens()[mine.id].created_by, tokens()[mine.id].person], ['admin', undefined], mode);
      for (const token of [mine.token, secret]) assert.equal(await answer(admin, await wish(by(token))), 'own_change', mode);
    }
    // What such a token makes comes from him as well.
    assert.equal((await c.client().post('/api/users', { username: 'boneka', password: PASS, role: 'admin' }, { headers: { Authorization: 'Bearer ' + secret } })).status, 201);
    assert.equal(await answer(await c.login('boneka', PASS), await wish(admin)), 'given_password');
    // One that comes back still counts for whoever made it, too.
    assert.equal(await answer(budi, await wish(by(own.token))), 'own_change'); assert.equal((await admin.del('/api/tokens/' + own.id)).status, 200);
    await bring((d) => { d.tokens[own.id] = { ...own, token: undefined, hash: hash(own.token) }; });
    const again = await wish(by(own.token)); assert.deepEqual([await answer(budi, again), await answer(admin, again), await answer(siti, again)], ['own_change', 'own_change', 'approved']); await admin.patch(url, { mode: 'block' });

    // The account of a colleague becomes the office account of somebody as whom he can sign in.
    heard.length = 0; const other = c.read('console-auth.json').users.siti.external_id.replace('siti-1', 'lain-1'); await bring((d) => { Object.assign(d.accounts.users.budi, { source: 'oidc', external_id: other }); });
    let puppet = await enter('lain-1', 'lain'); assert.equal((await puppet.get('/api/account')).body.account.username, 'budi'); assert.equal(await answer(puppet, await wish(admin)), 'given_password');
    assert.ok(await until(() => heard.some((x) => x.event === 'admin_given')), JSON.stringify(heard) + c.output);

    // Somebody from the office who lost the phone: with a second step set up again they decide, as others do with a password of their own.
    assert.equal((await admin.put('/api/users/siti', { reset_mfa: true })).status, 200); puppet = await enter('siti-1', 'siti'); const last = await wish(admin); assert.equal(await answer(puppet, last), 'given_password');
    const { secret: key } = (await puppet.post('/api/mfa/setup')).body; assert.equal((await puppet.post('/api/mfa/enable', { code: codeAt(key, Math.floor(Date.now() / 30000)) })).status, 200); assert.equal(await answer(puppet, last), 'approved');
  } finally { await c.stop(); await idp.stop(); }
});

test('the list of blocked addresses and new sites are no way around the approval', async () => {
  const c = await startConsole();
  try {
    const { admin, budi, oki } = await people(c); const [ip, other] = ['198.51.100.7', '198.51.100.8']; const day = (n) => new Date(Date.now() + n * 86400e3).toISOString();
    const s = (await admin.post('/api/sites', { ...site('utuh.test'), aliases: ['*.utuh.test'], access_rules: { block_ips: [ip, other] } })).body.site;
    assert.equal((await admin.put('/api/settings', { approval: { required: true } })).status, 200);
    const blocked = () => c.read('sites.json')[0].access_rules.block_ips; const list = '/api/blocklist'; const here = '?scope=utuh.test';

    let r = await oki.del(list + '/' + ip + here); assert.equal(r.status, 202, r.text); assert.deepEqual(blocked(), [ip, other]);
    r = await oki.post(list, { ip: other, scope: 'utuh.test', expires_at: day(1) }); assert.deepEqual([r.status, r.body.code, r.body.field], [409, 'approval', 'expires_at'], r.text);
    r = await budi.post('/api/changes/' + (await budi.get('/api/changes')).body.changes[0].id + '/approve', {}); assert.equal(r.status, 200, r.text); assert.deepEqual(blocked(), [other]);
    // What makes it stricter, and the list for all sites, as always.
    r = await oki.post(list, { ip, scope: 'utuh.test', expires_at: day(1) }); assert.equal(r.status, 200, r.text); assert.equal((await oki.post(list, { ip, scope: 'utuh.test', expires_at: day(9) })).status, 200, 'a later end');
    assert.equal((await oki.post(list, { ip: '203.0.113.9' })).status, 200); assert.equal((await oki.del(list + '/203.0.113.9')).status, 200); assert.equal((await oki.del(list + '/203.0.113.9' + here)).status, 404);

    // A new site under "*." of a protected one: it waits, the other administrator sees it, and then it is there.
    r = await oki.post('/api/sites', { ...site('toko.utuh.test'), mode: 'off' }); assert.equal(r.status, 202, r.text); assert.equal(c.read('sites.json').length, 1);
    const wish = (await budi.get('/api/changes')).body.changes[0];
    assert.deepEqual([wish.action, wish.domains, wish.reasons.find((x) => x.field === 'mode').domain, wish.diff[0].diff.find((d) => d.field === 'mode').after], ['create', ['toko.utuh.test', 'utuh.test'], 'toko.utuh.test', 'off']);
    r = await budi.post('/api/changes/' + wish.id + '/approve', {}); assert.equal(r.status, 200, r.text); assert.deepEqual(c.read('sites.json').map((x) => [x.domain, x.mode]), [['utuh.test', 'block'], ['toko.utuh.test', 'off']]);
    assert.equal((await oki.post('/api/sites', { ...site('lain.test'), mode: 'off' })).status, 201, 'a name of its own');
    assert.equal((await oki.patch('/api/sites/' + s.id, { aliases: [] })).status, 202);

    assert.equal((await admin.put('/api/settings', { approval: { required: false } })).status, 200);
    assert.equal((await oki.post(list, { ip, scope: 'utuh.test', expires_at: day(1) })).status, 200); assert.equal((await oki.del(list + '/' + ip + here)).status, 200); assert.deepEqual(blocked(), [other]);
  } finally { await c.stop(); }
});

test('a restore cannot make an administrator look older, and says so when it switches the approval off', async () => {
  const old = '2020-01-01T00:00:00.000Z'; const since = '2026-01-01T00:00:00.000Z'; const who = (role, x) => ({ role, pass_hash: 'h', pass_salt: 's', created_at: since, ...x });
  const now = { users: { ani: who('admin'), budi: who('admin', { admin_since: since }), oki: who('operator') } };
  const file = { users: { budi: who('admin', { created_at: old, admin_since: old }), oki: who('admin', { created_at: old, admin_since: old }), baru: who('admin', { created_at: old, admin_since: old }) } };
  const restored = planAccounts(now, file, { mode: 'merge', actor: 'ani', by: 'ani' }); assert.deepEqual(restored.given, ['oki', 'baru']); assert.deepEqual([restored.next.users.baru.sign_in_given.by, restored.next.users.budi.sign_in_given], ['ani', undefined]);
  const other = { users: { budi: who('admin', { pass_hash: 'lain', sign_in_given: { at: old } }) } }; const swapped = planAccounts(now, other, { mode: 'merge', actor: 'ani', by: 'ani' });
  assert.deepEqual(swapped.given, ['budi']); assert.equal(swapped.next.users.budi.sign_in_given.by, 'ani', 'a password from the file may be known to whoever brought it');
  const { users } = restored.next; const from = (u) => Date.parse(u.admin_since || u.created_at);
  assert.equal(from(users.budi), Date.parse(since)); assert.ok(from(users.oki) > Date.now() - 60000); assert.ok(from(users.baru) > Date.now() - 60000);

  const { heard, c } = await withHook();
  try {
    const { admin } = await people(c); await admin.post('/api/sites', site('salin.test'));
    const bundle = (await admin.get('/api/backup/export')).body;
    assert.equal((await admin.put('/api/settings', { approval: { required: true } })).status, 200);
    const r = await admin.post('/api/backup/import', { bundle, mode: 'replace' }); assert.equal(r.status, 200, r.text);
    assert.equal((await admin.get('/api/settings')).body.settings.approval.required, false);
    assert.ok(await until(() => heard.some((x) => x.event === 'approval_off')), JSON.stringify(heard) + c.output);
  } finally { await c.stop(); }
});

test('an exception keeps the end that was asked for, or none, and is not made after it', async () => {
  const c = await startConsole();
  try {
    const { admin, budi, oki } = await people(c); const s = (await admin.post('/api/sites', site('lama.test'))).body.site; const url = '/api/sites/' + s.id + '/exceptions';
    await admin.put('/api/settings', { approval: { required: true } });
    const ask = async (path, expires_at) => { const r = await oki.post(url, { rules: [{ rule_id: 942440 }], path, expires_at }); assert.equal(r.status, 202, r.text); return '/api/changes/' + r.body.pending.id + '/approve'; };
    const made = () => (c.read('sites.json')[0].rule_exceptions || []).map((e) => [e.path, e.expires_at]);
    assert.equal((await budi.post(await ask('/selamanya', null), {})).status, 200); assert.deepEqual(made(), [['/selamanya', null]]);
    const end = new Date(Date.now() + 1500).toISOString(); const late = await ask('/sebentar', end);
    await new Promise((r) => { setTimeout(r, Date.parse(end) - Date.now() + 50); });
    const r = await budi.post(late, {}); assert.deepEqual([r.status, r.body.code], [409, 'stale'], r.text); assert.deepEqual(made(), [['/selamanya', null]]);
  } finally { await c.stop(); }
});

test('without approval nobody waits for anybody', async () => {
  const c = await startConsole();
  try {
    const { admin, oki } = await people(c);
    const s = (await admin.post('/api/sites', site('biasa.test'))).body.site;
    for (const change of [...OFF, { mode: 'off' }]) assert.equal((await oki.patch('/api/sites/' + s.id, change)).status, 200, JSON.stringify(change));
    assert.equal(c.exists('changes.json'), false); assert.equal((await admin.put('/api/settings', { approval: { required: false } })).status, 200);
    assert.equal('admin_since' in c.read('console-auth.json').users.budi, false);
  } finally { await c.stop(); }
});
