'use strict';
// deployment/integrations/crowdsec: the bridge between a stand-in for the local API of CrowdSec
// and a real Console. The answers have the shape of its description,
// https://crowdsecurity.github.io/api_doc/lapi/
const assert = require('node:assert/strict');
const { spawn } = require('node:child_process');
const fs = require('node:fs');
const path = require('node:path');
const { after, before, test } = require('node:test');
process.env.CONSOLE_SECRET ||= 'k'.repeat(40); // before anything of the Console is loaded here
const { listen, startConsole } = require('./helper');

const FOLDER = path.join(__dirname, '../../../integrations/crowdsec'); const SCRIPT = path.join(FOLDER, 'crowdsec-bridge.js');
const { Bridge, CLOUDFLARE, duration, overlap, range, settings } = require(SCRIPT);
const KEY = 'kunci-uji'; const DAY = 86400000;

let c; let admin; let token; let lapi;
const decision = (id, value, more = {}) => ({ id, uuid: 'u' + id, origin: 'crowdsec', scenario: 'crowdsecurity/http-probing', scope: /\//.test(value) ? 'Range' : 'Ip', type: 'ban', value, duration: '3h59m57.641s', ...more });

// CrowdSec: all at startup=true, afterwards what changed since the last question. Unless it is asked for
// all of them (dedup=false), it leaves out a decision when another one about the same address lasts longer,
// also when that one has an origin that nobody asked for (longestDecisionForScopeTypeValue in its source).
async function startLapi() {
  const s = { all: new Map(), sent: new Map(), up: true, asked: [], answer: null }; const end = (d) => duration(d.duration) || 0;
  const { server, port } = await listen((req, res) => {
    const u = new URL(req.url, 'http://x'); const q = u.searchParams; s.asked.push({ path: u.pathname, startup: q.get('startup'), origins: q.get('origins'), scopes: q.get('scopes'), dedup: q.get('dedup'), agent: req.headers['user-agent'] });
    if (!s.up) return req.socket.destroy();
    if (req.headers['x-api-key'] !== KEY) { res.writeHead(403); return res.end('{"message":"access forbidden"}'); }
    if (s.answer) { res.writeHead(200, { 'Content-Type': 'application/json' }); return res.end(s.answer); }
    const known = [...s.all.values(), ...[...s.sent.values()].filter((d) => !s.all.has(d.id))]; const hidden = (d) => q.get('dedup') !== 'false' && known.some((o) => o.value === d.value && o.type === d.type && o.scope === d.scope && end(o) > end(d));
    const here = [...s.all.values()].filter((d) => !q.get('origins') || q.get('origins').split(',').includes(d.origin));
    const added = q.get('startup') === 'true' ? here : here.filter((d) => !s.sent.has(d.id)); const deleted = q.get('startup') === 'true' ? [] : [...s.sent.values()].filter((d) => !s.all.has(d.id)).map((d) => ({ ...d, duration: '-1m2.5s' }));
    s.sent = new Map(here.map((d) => [d.id, d])); res.writeHead(200, { 'Content-Type': 'application/json' });
    const list = (all) => { const shown = all.filter((d) => !hidden(d)); return shown.length ? shown : null; };
    return res.end(JSON.stringify({ new: list(added), deleted: list(deleted) }));
  });
  s.set = (...list) => { s.all = new Map(list.map((d) => [d.id, d])); }; s.url = 'http://127.0.0.1:' + port; s.stop = () => new Promise((r) => { server.closeAllConnections(); server.close(r); });
  return s;
}
const env = (more = {}) => ({ CROWDSEC_LAPI_URL: lapi.url, CROWDSEC_LAPI_KEY: KEY, AERISH_URL: 'http://127.0.0.1:' + c.port + '/', AERISH_TOKEN: token, ...more });
function bridge(more, args = []) {
  const b = new Bridge(settings(env(more), args)); b.changes = []; const ask = b.aerish.bind(b);
  b.aerish = (p, o = {}) => { if (o.method) b.changes.push(o.method + ' ' + (o.body ? o.body.ip + ' ' + o.body.ttl_minutes : decodeURIComponent(p.split('/').pop()))); return ask(p, o); };
  return b;
}
const bans = async () => (await admin.get('/api/threat/bans')).body.bans;
const banned = async () => (await bans()).filter((b) => b.source === 'manual').map((b) => b.ip).sort();
const quiet = async (fn) => { const lines = []; const { log } = console; console.log = (l) => lines.push(String(l)); try { return [await fn(), lines.join('\n')]; } finally { console.log = log; } };
const program = (args, more, file = [SCRIPT]) => new Promise((resolve) => {
  const p = spawn(process.execPath, [...file, ...args], { env: { PATH: process.env.PATH, ...env(more) } }); let out = ''; p.stdout.on('data', (d) => { out += d; }); p.stderr.on('data', (d) => { out += d; });
  p.on('exit', (code) => resolve({ code, out })); p.text = () => out; program.last = p;
});

before(async () => {
  c = await startConsole(); admin = await c.login(); lapi = await startLapi();
  token = (await admin.post('/api/tokens', { name: 'crowdsec', role: 'operator' })).body.token;
  const r = await admin.post('/api/sites', { domain: 'toko.test', origins: [{ scheme: 'http', host: '192.0.2.200', port: '80' }], access_rules: { allow_ips: [], block_ips: [], trusted_ips: ['192.0.2.16/28', '2001:db8:1::/48'] }, maintenance: { enabled: false, allow_ips: ['192.0.2.99'] } });
  assert.equal(r.status, 201, r.body.error);
});
after(async () => { if (program.last) program.last.kill('SIGKILL'); await lapi.stop(); await c.stop(); });

test('addresses, ranges and durations are read', () => {
  for (const [given, want] of [['203.0.113.9', '203.0.113.9'], ['203.0.113.9/32', '203.0.113.9'], ['203.0.113.9/24', '203.0.113.0/24'], ['2001:DB8:0:0::1', '2001:db8::1'], ['2001:db8::/32', '2001:db8::/32'], ['::ffff:203.0.113.9', '203.0.113.9'],
    ['203.0.113.9/33', null], ['fe80::1%eth0', null], ['203.0.113', null], ['1.2.3.4/1/2', null], ['example.com', null], ['', null], [null, null], [{}, null]]) assert.equal((range(given) || { text: null }).text, want, String(given));
  for (const [a, b, want] of [['203.0.113.0/24', '203.0.113.9', true], ['203.0.113.9', '203.0.113.0/24', true], ['203.0.112.0/23', '203.0.113.0/24', true], ['203.0.113.0/25', '203.0.113.128/25', false], ['::cb00:7109', '203.0.113.9', false]]) assert.equal(overlap(range(a), range(b)), want, a + ' ' + b);
  for (const [given, want] of [['3h59m57.5s', 14397500], ['-1m2.5s', -62500], ['720h0m0s', 30 * DAY], ['15s', 15000], ['', null], ['4 hours', null], [undefined, null]]) assert.equal(duration(given), want, String(given));
  assert.deepEqual(CLOUDFLARE, require('../lib/cdn').RANGES.Cloudflare);
});

test('wrong settings are named and nothing starts', async () => {
  for (const [more, args, want] of [[{ CROWDSEC_LAPI_KEY: '' }, [], /CROWDSEC_LAPI_KEY is missing/], [{ AERISH_TOKEN: 'a b' }, [], /AERISH_TOKEN/], [{ AERISH_URL: 'localhost' }, [], /AERISH_URL/], [{ AERISH_URL: 'http://u:p@x' }, [], /AERISH_URL/], [{ MAX_BANS: 'banyak' }, [], /MAX_BANS.*banyak/],
    [{ INTERVAL_SECONDS: '1' }, [], /INTERVAL_SECONDS.*10 to/], [{ EXEMPT: '10.0.0.1, kantor' }, [], /kantor/], [{ DRY_RUN: 'yes' }, [], /DRY_RUN/], [{}, ['--dryrun'], /--dryrun/]]) assert.throws(() => settings(env(more), args), want);
  const r = await program(['--once'], { MAX_BANS: '-1' }); assert.equal(r.code, 2); assert.match(r.out, /MAX_BANS/);
  assert.match((await program(['--help'])).out, /--dry-run[\s\S]+CROWDSEC_ORIGINS[\s\S]+EXEMPT/);
});

test('decisions become bans with their duration, and only those that may', async () => {
  await admin.post('/api/threat/bans', { ip: '203.0.113.77', reason: 'by hand', ttl_minutes: 600 });
  lapi.set(decision(1, '203.0.113.5'), decision(2, '198.51.100.7/24', { origin: 'cscli', duration: '49h0m1s' }), decision(3, '2001:DB8:5::1'), decision(4, '203.0.113.5', { duration: '10m0s' }), decision(5, '203.0.113.6', { duration: '2000h0m0s' }),
    decision(10, '10.1.2.3'), decision(11, '192.0.2.20'), decision(12, '192.0.2.0/24'), decision(13, '2001:db8:1::5'), decision(14, '192.0.2.99'), decision(15, '192.0.2.200'), decision(16, '104.16.1.1'), decision(17, '198.0.0.0/8'), decision(18, '233.252.0.1'),
    decision(20, 'ID', { scope: 'Country' }), decision(21, '64500', { scope: 'AS' }), decision(22, '203.0.113.8', { type: 'captcha' }), decision(23, '203.0.113.9', { simulated: true }), decision(24, 'x'), decision(25, '203.0.113.10', { duration: '?' }), decision(26, '203.0.113.77'), decision(27, '203.0.113.30'), decision(28, '203.0.113.11', { origin: 'CAPI' }));
  const b = bridge({ EXEMPT: '203.0.113.30, 2001:db8:77::/48' }); const [r, out] = await quiet(() => b.round());
  assert.deepEqual(await banned(), ['198.51.100.0/24', '2001:db8:5::1', '203.0.113.5', '203.0.113.6', '203.0.113.77']);
  assert.deepEqual(r.ignored, { 'private network or Cloudflare': 3, trusted: 6, 'range too large': 1, 'scope country': 1, 'scope as': 1, 'type captcha': 1, 'only simulated': 1, 'cannot be read': 2, 'banned by somebody else': 1 });
  const list = await bans(); const hours = (ip) => (Date.parse(list.find((x) => x.ip === ip).until) - Date.now()) / 3600000;
  assert.ok(Math.abs(hours('203.0.113.5') - 4) < 0.05 && Math.abs(hours('198.51.100.0/24') - 49) < 0.05 && Math.abs(hours('203.0.113.6') - 720) < 0.05);
  assert.deepEqual([list.find((x) => x.ip === '203.0.113.5').reason, list.find((x) => x.ip === '203.0.113.5').by, list.find((x) => x.ip === '203.0.113.77').reason], ['CrowdSec: crowdsecurity/http-probing', 'token:crowdsec', 'by hand']);
  assert.match(c.read('modsec/auto-ban-blocklist.conf'), /198\.51\.100\.0\/24 1;/); assert.match(out, /4 banned, 0 taken back\. 4 bans from CrowdSec; ignored: .*scope country 1/);
  assert.deepEqual(lapi.asked[0], { path: '/v1/decisions/stream', startup: 'true', origins: 'crowdsec,cscli', scopes: 'ip,range,country,as', dedup: 'false', agent: 'aerish-waf-bouncer/v1.0' });

  // Nothing new: nothing is done, also after a restart of this program.
  const [, again] = await quiet(() => b.round()); assert.equal(again, ''); assert.equal(b.changes.length, 4); assert.equal(lapi.asked.at(-1).startup, 'false');
  const b2 = bridge({ EXEMPT: '203.0.113.30' }); await quiet(() => b2.round()); assert.deepEqual(b2.changes, []);

  // CrowdSec takes one back, and the owner trusts another one.
  lapi.all.delete(1); lapi.all.delete(4); const site = (await admin.get('/api/sites')).body.sites[0];
  assert.equal((await admin.patch('/api/sites/' + site.id, { access_rules: { ...site.access_rules, trusted_ips: ['198.51.100.200'] } })).status, 200);
  await quiet(() => b2.round()); assert.deepEqual(b2.changes.sort(), ['DELETE 198.51.100.0/24', 'DELETE 203.0.113.5', 'POST 192.0.2.20 240', 'POST 2001:db8:1::5 240']);
  assert.equal((await bans()).find((x) => x.ip === '203.0.113.77').by, 'admin');
});

test('an address that is also on the community list, and one with two decisions, of which the longer one goes', async () => {
  lapi.set(decision(301, '203.0.113.101', { duration: '4h0m0s' }), decision(302, '203.0.113.101', { origin: 'CAPI', duration: '160h0m0s' }), decision(303, '203.0.113.102', { duration: '20h0m0s' }), decision(304, '203.0.113.102', { origin: 'cscli', duration: '2h0m0s' }));
  const b = bridge(); await quiet(() => b.round()); assert.deepEqual(b.changes.filter((x) => x.startsWith('POST')).sort(), ['POST 203.0.113.101 240', 'POST 203.0.113.102 1200']); b.changes = [];
  // The shorter one was there all the time, so CrowdSec does not name it again.
  lapi.all.delete(303); await quiet(() => b.round()); assert.deepEqual(b.changes, ['POST 203.0.113.102 120']); b.changes = [];
  lapi.all.delete(304); await quiet(() => b.round()); assert.deepEqual(b.changes, ['DELETE 203.0.113.102']);
});

test('whom a site lets in at one path, or trusts there, and the servers of a path are never banned', async () => {
  const made = await admin.post('/api/sites', { domain: 'jalur.test', origins: [{ scheme: 'http', host: '192.0.2.201', port: '80' }],
    path_rules: [{ path: '/admin', action: 'allow_only_ips', ips: ['198.51.100.10'] }, { path: '/old', action: 'block', ips: [] }], bypass_rules: [{ path: '/api/hook', source_ips: ['198.51.100.32/28'] }, { path: '/b', source_ips: ['198.51.100.121'], expires_at: '2020-01-01T00:00:00Z' }],
    routes: [{ path: '/laporan', allow_ips: ['198.51.100.64/28'], block_ips: ['198.51.100.90'], origins: [{ scheme: 'http', host: '192.0.2.202', port: '80' }] }] });
  assert.equal(made.status, 201, JSON.stringify(made.body)); const free = ['198.51.100.10', '198.51.100.40', '198.51.100.70', '192.0.2.201', '192.0.2.202'];
  const bad = ['198.51.100.11', '198.51.100.121', '198.51.100.90'];
  lapi.set(...[...free, ...bad].map((ip, i) => decision(310 + i, ip))); const b = bridge(); const [r] = await quiet(() => b.round());
  assert.deepEqual((await banned()).filter((ip) => ip !== '203.0.113.77'), bad); assert.equal(r.ignored.trusted, free.length);
  assert.equal((await admin.del('/api/sites/' + (made.body.site || made.body).id)).status, 200);
});

test('an answer that is not that of CrowdSec takes nothing back', async () => {
  lapi.set(decision(320, '203.0.113.110')); assert.equal((await program(['--once'])).code, 0);
  for (const answer of ['{}', '{"message":"ok"}', '[]', '{"new":"x","deleted":null}']) { lapi.answer = answer; const r = await program(['--once']); assert.equal(r.code, 1, answer + r.out); assert.match(r.out, /no list of decisions/); }
  lapi.answer = null; assert.ok((await banned()).includes('203.0.113.110'));
});

test('what a person lifts stays lifted, and a new decision counts again', async () => {
  lapi.set(decision(30, '203.0.113.40'), decision(31, '203.0.113.41')); const b = bridge(); await quiet(() => b.round());
  await admin.del('/api/threat/bans/203.0.113.40'); const [, out] = await quiet(() => b.round()); assert.match(out, /203\.0\.113\.40 was taken back in the Console/);
  await quiet(() => b.round()); assert.deepEqual(await banned(), ['203.0.113.41', '203.0.113.77']);
  lapi.set(decision(31, '203.0.113.41'), decision(32, '203.0.113.40')); await quiet(() => b.round()); assert.deepEqual(await banned(), ['203.0.113.40', '203.0.113.41', '203.0.113.77']);
});

test('a longer and a shorter decision change the ban, and a very long one is renewed once a day', async () => {
  lapi.set(decision(40, '203.0.113.50', { duration: '1h0m0s' }), decision(41, '203.0.113.51', { duration: '9000h0m0s' })); const b = bridge(); await quiet(() => b.round()); b.changes = [];
  lapi.set(decision(42, '203.0.113.50', { duration: '10h0m0s' }), decision(41, '203.0.113.51', { duration: '9000h0m0s' })); await quiet(() => b.round()); assert.deepEqual(b.changes, ['POST 203.0.113.50 600']); b.changes = [];
  lapi.set(decision(43, '203.0.113.50', { duration: '30m0s' }), decision(41, '203.0.113.51', { duration: '9000h0m0s' })); await quiet(() => b.round()); assert.deepEqual(b.changes, ['POST 203.0.113.50 30']); b.changes = [];
  const { now } = Date; Date.now = () => now() + DAY + 600000; try { await quiet(() => b.round()); } finally { Date.now = now; }
  assert.ok(b.changes.includes('POST 203.0.113.51 43200'), String(b.changes));
});

test('no more than MAX_BANS: the own decisions first, then the longest, without a to and fro', async () => {
  const more = Array.from({ length: 30 }, (_, i) => decision(100 + i, '45.0.0.' + i, { origin: 'CAPI', duration: (10 + i) + 'h0m0s' }));
  lapi.set(...more, decision(200, '203.0.113.60', { duration: '1h0m0s' })); const b = bridge({ MAX_BANS: '5', CROWDSEC_ORIGINS: '*' }); const [r] = await quiet(() => b.round());
  assert.deepEqual((await banned()).filter((x) => x !== '203.0.113.77'), ['203.0.113.60', '45.0.0.26', '45.0.0.27', '45.0.0.28', '45.0.0.29']); assert.equal(r.ignored['more than MAX_BANS'], 26); assert.equal(lapi.asked.at(-1).origins, null);
  b.changes = []; lapi.set(...more, decision(200, '203.0.113.60', { duration: '1h0m0s' }), decision(201, '45.0.1.1', { origin: 'CAPI', duration: '100h0m0s' })); await quiet(() => b.round()); assert.deepEqual(b.changes, []);
});

test('a dry run changes nothing and says what it would do', async () => {
  lapi.set(decision(50, '203.0.113.70')); const had = await banned(); const r = await program(['--once', '--dry-run']);
  assert.equal(r.code, 0, r.out); assert.match(r.out, /would ban 203\.0\.113\.70 until .*crowdsecurity\/http-probing/); assert.match(r.out, /would take back 45\.0\.0\.29/); assert.match(r.out, /dry run: 1 would be banned, 5 would be taken back/); assert.deepEqual(await banned(), had);
});

test('a ban that the engine made itself stays when CrowdSec takes its own back', async () => {
  lapi.set(decision(60, '203.0.113.80')); const b = bridge(); await quiet(() => b.round()); b.changes = [];
  c.engine.bans = [{ ip: '203.0.113.80', since: new Date().toISOString(), until: new Date(Date.now() + 3600000).toISOString(), reason: 'xss', blocks: 9 }];
  lapi.set(); await quiet(() => b.round()); assert.deepEqual(b.changes, ['POST 203.0.113.80 1']); assert.equal(c.engine.bans.length, 1);
  await quiet(() => b.round()); assert.equal(b.changes.length, 1); c.engine.bans = [];
});

test('CrowdSec or the Console away: bans stay, the reason is said, keys and tokens never', async () => {
  lapi.set(decision(70, '203.0.113.90'), decision(71, '203.0.113.91')); assert.equal((await program(['--once'])).code, 0); assert.ok((await banned()).includes('203.0.113.90'));
  lapi.up = false; let r = await program(['--once']); assert.equal(r.code, 1); assert.match(r.out, /CrowdSec does not answer/); lapi.up = true; assert.ok((await banned()).includes('203.0.113.90'));
  r = await program(['--once'], { CROWDSEC_LAPI_KEY: 'salah-kunci' }); assert.equal(r.code, 1); assert.match(r.out, /CrowdSec answers 403: access forbidden/); assert.doesNotMatch(r.out, /salah-kunci/);
  r = await program(['--once'], { AERISH_TOKEN: 'aer_salah_token' }); assert.equal(r.code, 1); assert.match(r.out, /The Console answers 401/); assert.doesNotMatch(r.out, /aer_/);
  r = await program(['--once'], { AERISH_URL: lapi.url }); assert.equal(r.code, 1); // an address that is something else
  const viewer = (await admin.post('/api/tokens', { name: 'lihat', role: 'viewer' })).body.token; lapi.set(decision(72, '203.0.113.92')); r = await program(['--once'], { AERISH_TOKEN: viewer }); assert.equal(r.code, 1); assert.match(r.out, /The Console answers 403/);
  // Without the list of sites nobody knows who is trusted, so nothing is banned.
  const b = bridge(); const ask = b.aerish; b.aerish = (p, o) => (p === '/api/sites' ? Promise.resolve({ ok: true }) : ask(p, o)); await assert.rejects(b.round(), /no list of sites/); assert.deepEqual(b.changes, []);
});

test('it runs until it is stopped, goes on after a fault, and --clear takes everything back', async () => {
  lapi.set(decision(80, '203.0.113.95')); const end = program([], {}, ['-e', 'const { Bridge, settings } = require(' + JSON.stringify(SCRIPT) + '); const b = new Bridge(settings()); b.o.interval = 300; b.run()']); // shorter than anybody may set it
  const p = program.last; const until = async (re) => { for (const stop = Date.now() + 20000; !re.test(p.text());) { if (Date.now() > stop) assert.fail(p.text()); await new Promise((r) => setTimeout(r, 50)); } };
  await until(/ban 203\.0\.113\.95/); await until(/1 banned/); lapi.up = false; await until(/CrowdSec does not answer: .*Next try in 0 seconds/); lapi.up = true; await until(/works again/); p.kill('SIGTERM');
  const r = await end; assert.equal(r.code, 0, r.out); assert.match(r.out, /stopped/); assert.ok((await banned()).includes('203.0.113.95'));
  const cleared = await program(['--clear'], { CROWDSEC_LAPI_KEY: '' }); assert.equal(cleared.code, 0, cleared.out); assert.deepEqual(await banned(), ['203.0.113.77']);
});

test('the examples beside it fit: every setting is known, and the first start only watches', () => {
  const dir = path.dirname(SCRIPT); const read = (f) => fs.readFileSync(path.join(dir, f), 'utf8'); const code = read('crowdsec-bridge.js');
  const lines = read('crowdsec-bridge.env.example').split('\n').map((l) => /^(?:# )?([A-Z_]+)=(.*)$/.exec(l)).filter(Boolean);
  assert.ok(lines.length >= 8); for (const [, name] of lines) assert.ok(code.includes("'" + name + "'") || code.includes('env.' + name), name);
  const env = Object.fromEntries(lines.map(([, k, v]) => [k, v])); const o = settings({ ...env, CROWDSEC_LAPI_KEY: 'k', AERISH_TOKEN: 't' }, []);
  assert.deepEqual([o.dry, o.max, o.interval, o.origins], [true, 1000, 30000, ['crowdsec', 'cscli']]);
  assert.throws(() => settings(env, []), /CROWDSEC_LAPI_KEY is missing/); // as it comes, nothing starts
  for (const f of ['docker-compose.yml', 'aerish-crowdsec.service']) assert.ok(read(f).includes('crowdsec-bridge.js') && read(f).includes(f.endsWith('yml') ? 'crowdsec-bridge.env' : '/etc/aerish-crowdsec.env'), f);
});
