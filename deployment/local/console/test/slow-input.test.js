'use strict';
// The Console is one process: a check that takes seconds on a strange text stops sign-in,
// alerts and certificates for everybody. Here every text of every setting gets the inputs
// that make a careless expression slow.
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const os = require('node:os');
const path = require('node:path');
const { test } = require('node:test');

process.env.WAF_ENGINE = 'coraza';
process.env.STORE = path.join(os.tmpdir(), 'aerish-slow-input-' + process.pid, 'sites.json');
const { Problems } = require('../lib/check');
const { FIELDS } = require('../lib/site-fields');
const { selfSigned } = require('./stubs');

const LIMIT_MS = 100;
// Processor time of this process: other programs on the machine do not count.
function spent(fn) {
  const t = process.cpuUsage(); try { fn(); } catch (e) { if (!Number.isInteger(e.status)) throw e; } const d = process.cpuUsage(t);
  return (d.user + d.system) / 1000;
}
// A second try, because the first may include compiling the code or clearing memory.
const slow = (fn) => { const ms = spent(fn); return ms > LIMIT_MS ? Math.min(ms, spent(fn)) : ms; };

const PEM = '-----BEGIN CERTIFICATE-----\n'; const LONG = 240 * 1024;
const UNITS = ['self  ', ' ', '\t ', 'a', 'a-', 'a.', '-', '.', '/', '(', ')', '"', '("', '" ', 'a,', ', ', '0', '1.', ':', '*', '\\', '[', '{', '(a*)*', 'a|', '%41', '\u00e9', 'A_'];
// Short enough to pass the limit of a name, and as long as a long text may be. The shortest
// comes first: there an expression that never ends is still over in a second.
const PUMPS = UNITS.flatMap((u) => [108, 240, 3900].map((n) => u.repeat(Math.ceil(n / u.length)).slice(0, n)));
const HUGE = [PEM.repeat(LONG / PEM.length), (PEM + 'x').repeat(LONG / PEM.length) + '-----END CERTIFICATE-----', 'a'.repeat(LONG), '\u00e9 '.repeat(LONG / 2)];

// Every place with a text in v: [path, text].
const texts = (v, at = []) => (typeof v === 'string' ? [[at, v]] : v && typeof v === 'object' ? Object.entries(v).flatMap(([k, x]) => texts(x, [...at, k])) : []);
function put(v, at, x) { if (!at.length) return x; const out = structuredClone(v); let o = out; for (const k of at.slice(0, -1)) o = o[k]; o[at.at(-1)] = x; return out; }
// check(value) for one place in a setting that is right everywhere else.
function attack(name, value, check, found) {
  assert.ok(texts(value).length, name + ' has a text');
  for (const [at, right] of texts(value)) {
    const cut = right.search(/[(="]/) + 1; // inside the brackets, too: what stands before them must fit first
    const bad = [...PUMPS.flatMap((p) => [p + '!', right + p + '!', ...(cut > 0 ? [right.slice(0, cut + 1) + p + '!)', right.slice(0, cut + 1) + p + '!'] : [])]), ...HUGE];
    for (const x of bad) { const ms = slow(() => check(put(value, at, x))); if (ms > LIMIT_MS) { found.push(name + ' ' + at.join('.') + ' ' + Math.round(ms) + ' ms: ' + JSON.stringify(x.slice(0, 60)) + ' (' + x.length + ')'); break; } }
  }
}

// A site in which every setting with a text has one.
const cert = selfSigned('ca.test').cert;
const jwk = { ...crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' }).publicKey.export({ format: 'jwk' }), kid: 'a', alg: 'ES256', use: 'sig' };
const SITE = {
  domain: 'shop.test', aliases: ['www.shop.test'], origins: [{ scheme: 'http', host: 'app.test', port: '80' }], origin_options: { host_header: 'site', ca_pem: cert, server_name: 'app.test' }, health_check: { path: '/up' },
  policy: 'strict', mode: 'block', tls: 'off', tls_min: '1.2', rate_limit: { enabled: true, rate: 5, key: 'header', name: 'X-Key' }, rate_rules: [{ id: 'r1', name: 'a', path: '/a', methods: ['GET'], key: 'cookie', key_name: 'sid', requests: 5 }],
  access_rules: { allow_ips: ['203.0.113.1'], block_ips: ['203.0.113.2'], trusted_ips: ['203.0.113.0/24'] },
  path_rules: [{ path: '^/a(b)$', match: 'regex', methods: ['GET'], ips: ['203.0.113.1'] }, { path: '/a', match: 'prefix' }], bypass_rules: [{ path: '^/a(b)$', match: 'regex', source_ips: ['203.0.113.1'], expires_at: '2036-01-01T00:00:00Z', reason: 'a' }],
  custom_rules: [{ field: 'arg', op: 'regex', name: 'q', value: '(a|b)', description: 'a' }, { field: 'uri', op: 'regex_i', value: '(a|b)' },
    { when: [{ field: 'path', op: 'regex', value: '^/a(b)$' }, { field: 'cookie', op: 'in', name: 'sid', value: ['a'] }, { field: 'ip', op: 'in', value: ['203.0.113.0/24'] }, { field: 'host', op: 'in', value: ['shop.test'] }, { field: 'country', op: 'in', value: ['ID'] }, { field: 'method', op: 'in', value: ['GET'] }, { field: 'path', op: 'prefix', value: '/a' }], action: 'log', description: 'a' }],
  routes: [{ match: 'regex', path: '^/a(b)$', origins: [{ scheme: 'http', host: 'app.test', port: '80' }], origin_options: { ca_pem: cert }, health_check: { path: '/up' }, allow_ips: ['203.0.113.1'], block_ips: ['203.0.113.2'] },
    { path: '/b', replace_prefix: '/c', auth: { basic: { realm: 'a', users: [{ name: 'b', hash: '{SHA}W6ph5Mm5Pz8GgiULbPgzG37mj9g=' }] },
      external: { url: 'https://login.test/$host', signin: 'https://login.test/?rd=$escaped_request_uri', signin_param: 'rd', method: 'GET', request_headers: ['X-A'], response_headers: ['Remote-User'] } } }],
  sticky: { mode: 'cookie' }, maintenance: { enabled: true, until: '2099-01-01T00:00:00Z', message: 'a', allow_ips: ['203.0.113.1'] }, cache: { enabled: true, paths: ['/a/'] }, websocket: { mode: 'block' },
  rule_exceptions: [{ rule_id: '942100', path: '/a', param: 'ARGS:q', method: 'GET', source_ip: '203.0.113.1', reason: 'a', owner: 'a', ticket: 'a', created_by: 'a', created_at: '2026-01-01T00:00:00Z' }],
  vpn_block: { enabled: true, level: 'strict', extra_cidrs: ['203.0.113.0/24'] }, geo_block: { mode: 'block', countries: ['ID'] },
  security_headers: { csp: "default-src 'self'", x_frame_options: 'DENY', referrer_policy: 'origin', permissions_policy: 'geolocation=(self "https://maps.test")', coop: 'same-origin', corp: 'same-site' },
  mtls: { enabled: true, mode: 'require', ca_pem: cert }, dlp: { enabled: true, mode: 'block', detectors: { custom: [{ name: 'a', pattern: 'ab(c)' }] } }, body_limit: { max_body_size: '50m' }, crs_allowed_methods: ['PUT'], upload_check: { mode: 'block', allow: ['pdf'] },
  api_security: { graphql: { mode: 'block', paths: ['/graphql'], introspection: 'block' }, jwt: { mode: 'block', jwks_url: 'https://login.test/keys', jwks: JSON.stringify({ keys: [jwk] }), issuer: 'https://login.test/', audience: ['a'], header: 'X-Token', cookie: 'sid', algorithms: ['ES256'], exempt_paths: ['/login'] }, require_auth: { enabled: true, header: 'X-Key' }, allowed_methods: ['GET'], openapi: { enabled: true, check: 'block', spec_name: 'a', rules: [{ method: 'GET', pathRegex: '^/a(b)$', params: [{ in: 'query', name: 'q', style: 'comma' }], body: { types: { '*/*': {} } } }], schemas: {} } },
};
const NO_TEXT = ['conn_limit', 'redirect', 'protection', 'bot_block', 'challenge', 'dynamic_protection', 'semantic', 'compression'];

test('no text in a site setting keeps the Console busy', () => {
  assert.deepEqual(Object.keys(FIELDS).filter((k) => !NO_TEXT.includes(k)).sort(), Object.keys(SITE).sort(), 'a new setting with a text belongs in SITE of this file, one without in NO_TEXT');
  const found = [];
  for (const [k, value] of Object.entries(SITE)) {
    const c = new Problems(); FIELDS[k][0](structuredClone(value), k, c); assert.deepEqual(c.errors, [], k + ' is right before it is spoiled');
    attack(k, value, (v) => FIELDS[k][0](v, k, new Problems()), found);
  }
  // Apart from the others, because every password is hashed on purpose slowly.
  attack('a new password', [{ path: '/a', auth: { basic: { users: [{ name: 'a', password: 'dua puluh kucing' }] } } }], (v) => FIELDS.routes[0](v, 'routes', new Problems()), found);
  assert.deepEqual(found, []);
});

test('no text in the other settings does either', () => {
  const { mergeConfig } = require('../lib/alerts/config');
  const { checkConfig } = require('../lib/forwarding-config');
  const { checkSettings } = require('../lib/settings');
  const { fromRequest } = require('../lib/site-exceptions');
  const { normalizeIpList } = require('../lib/net');
  const { readPair } = require('../lib/cert-pem');
  const pair = selfSigned('b.test'); const found = [];
  attack('alerts', { timezone: 'Asia/Jakarta', console_url: 'https://waf.test/(a)', channels: {
    smtp: { host: 'mail.test', ca_pem: cert, user: 'a', pass: 'a', from: 'a@a.test', to: 'b@a.test, c@a.test' }, webhook: { url: 'https://a.test/x', headers: { 'X-A': 'b' }, ca_pem: cert }, telegram: { bot_token: 'a', chat_id: 'a' }, whatsapp: { target: 'a' } } }, mergeConfig, found);
  attack('forwarding', { host: 'log.test', protocol: 'tls', app_name: 'waf', tls: { servername: 'log.test', ca: cert } }, checkConfig, found);
  attack('general', { org_name: 'a', contact: 'a', support_url: 'https://a.test/(a)', block_page: { note: 'a' }, auto_ban: { exempt: ['203.0.113.1'] } }, checkSettings, found);
  attack('exception', { rules: [{ rule_id: '942100', param: 'ARGS:q' }], path: '/a', method: 'GET', source_ip: '203.0.113.1', reason: 'a', expires_at: '2036-01-01T00:00:00Z' }, (v) => fromRequest(v, 'a'), found);
  attack('addresses', ['203.0.113.0/24'], (v) => normalizeIpList(v, 'a', { strict: false }), found);
  attack('certificate', { cert: pair.cert, key: pair.key, chain: cert }, (v) => readPair(v.cert, v.key, { chainPem: v.chain, domain: 'b.test' }), found);
  assert.deepEqual(found, []);
});

test('the header Permissions-Policy still takes what browsers understand, and refuses the rest', () => {
  const read = (v) => { const c = new Problems(); FIELDS.security_headers[0]({ permissions_policy: v }, 'h', c); return c.errors.length === 0; };
  for (const v of ['', 'camera=()', 'camera=( )', 'camera=*', 'camera=self', 'camera=(self)', 'camera=( self "https://a.test" )', 'geolocation=(self  "https://a.test"), camera=()', 'fullscreen=(src "https://a.test" "https://b.test"),usb=()']) assert.ok(read(v), v);
  for (const v of ['camera', 'camera=(self', 'camera=self)', 'camera=(none)', "camera=('self')", 'Camera=()', 'camera=("https://a test")', 'camera=(self!)']) assert.ok(!read(v), v);
});

test('certificates: the count of a chain is limited, a list of authorities is not', () => {
  const { pemBlocks } = require('../lib/pem'); const { readPair } = require('../lib/cert-pem');
  const pair = selfSigned('c.test');
  assert.deepEqual(pemBlocks('text\n' + cert + '\nmore\n' + pair.cert).map((x) => x.length), [cert.trim().length, pair.cert.trim().length]);
  assert.deepEqual([pemBlocks(''), pemBlocks(undefined), pemBlocks(cert.slice(0, 200)), pemBlocks('-----BEGIN CERTIFICATE----------END CERTIFICATE-----')], [[], [], [], []]);
  assert.throws(() => readPair(pair.cert, pair.key, { chainPem: cert.repeat(120) }), (e) => e.status === 400 && e.extra.code === 'too_many_certs');
  const c = new Problems(); FIELDS.mtls[0]({ enabled: true, ca_pem: cert.repeat(150) }, 'mtls', c); assert.deepEqual(c.errors, []);
});
