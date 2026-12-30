'use strict';
// Blocked addresses, bans and the lists of known attackers.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const { test } = require('node:test');
const { listen, startConsole } = require('./helper');
const { until } = require('./stubs');

const site = (id, domain, extra) => ({ id, domain, origins: [{ scheme: 'http', host: '192.0.2.10', port: '80' }], tls: 'off', mode: 'block', ...extra });
const SITES = [site('a', 'a.test', { access_rules: { allow_ips: ['198.51.100.7'], block_ips: [] } }), site('b', 'b.test')];

test('consui21: a dangerous range is only blocked after a second yes, and one address at once', async () => {
  const c = await startConsole({ files: { 'sites.json': SITES } }); const a = await c.login();
  const cases = [['0.0.0.0/0', /every address/], ['127.0.0.1', /own address/], ['203.0.0.0/16', /very large/], ['10.0.0.0/24', /private network/],
    ['192.0.2.0/24', /own server 192\.0\.2\.10/], ['198.51.100.0/24', /a\.test allows/], ['::/0', /every address/]];
  for (const [ip, why] of cases) {
    const r = await a.post('/api/blocklist', { ip, scope: 'global' });
    assert.equal(r.status, 409, ip); assert.equal(r.body.code, 'confirm_needed'); assert.match(r.body.error, why, ip);
    assert.equal(r.body.dangers[0].ip, ip);
  }
  assert.equal(c.exists('global-blocklist.json') ? c.read('global-blocklist.json').length : 0, 0, 'nothing was saved');
  assert.equal((await a.post('/api/blocklist', { ip: '203.0.113.7', scope: 'global' })).body.added, true);
  assert.equal((await a.post('/api/blocklist', { ip: '203.0.0.0/16', scope: 'b.test', confirm: true })).status, 200);
  assert.deepEqual(c.read('global-blocklist.json'), ['203.0.113.7']);
  assert.deepEqual(c.read('sites.json').find((s) => s.id === 'b').access_rules.block_ips, ['203.0.0.0/16']);
  assert.equal(c.read('sites.json').find((s) => s.id === 'a').access_rules.block_ips.length, 0);
  await c.stop();
});

test('several addresses at once: every line gets its own answer', async () => {
  const c = await startConsole({ files: { 'sites.json': SITES, 'global-blocklist.json': ['203.0.113.1'] } }); const a = await c.login();
  const r = await a.post('/api/blocklist', { ips: '203.0.113.1\n203.0.113.2 # scanner\nnonsense\n\n2001:db8::1', note: 'from the report' });
  assert.equal(r.status, 200);
  assert.deepEqual(r.body.results.map((x) => x.status), ['already', 'added', 'invalid', 'added']);
  assert.deepEqual(c.read('global-blocklist.json'), ['203.0.113.1', '203.0.113.2', '2001:db8::1'], 'still the plain list the engine reads');
  const e = r.body.entries.find((x) => x.ip === '203.0.113.2');
  assert.equal(e.note, 'from the report'); assert.equal(e.added_by, 'admin'); assert.ok(e.added_at); assert.equal(e.expires_at, null);
  assert.equal(r.body.entries.find((x) => x.ip === '203.0.113.1').added_by, null, 'nobody knows who added the old one');
  assert.equal((await a.post('/api/blocklist', { ip: 'nonsense' })).status, 400);
  assert.equal((await a.post('/api/blocklist', { ip: '203.0.113.9', scope: 'other.test' })).status, 404);
  assert.equal((await a.post('/api/blocklist', { ip: '203.0.113.9', expires_at: '2001-01-01' })).status, 400);
  assert.equal((await a.del('/api/blocklist/203.0.113.77')).status, 404);
  await c.stop();
});

test('a blocked address with an end is taken out by itself, globally and on a site', async () => {
  const c = await startConsole({ files: { 'sites.json': SITES }, env: { BLOCK_END_CHECK_MS: '200' } }); const a = await c.login();
  const end = (ms) => new Date(Date.now() + ms).toISOString(); const later = end(3600000);
  await a.post('/api/blocklist', { ips: ['203.0.113.2'], expires_at: later }); await a.post('/api/blocklist', { ips: ['203.0.113.3'], scope: 'b.test', expires_at: later });
  await a.post('/api/blocklist', { ip: '203.0.113.4' });
  const all = (await a.get('/api/blocklist')).body; assert.equal(all.count, 3);
  assert.deepEqual(all.entries.map((e) => [e.ip, e.scope, e.expires_at]), [['203.0.113.2', 'global', later], ['203.0.113.4', 'global', null], ['203.0.113.3', 'b.test', later]]);
  // null takes the end away ("For good" in the Console); a missing one leaves it as it is.
  for (const [expires_at, now] of [[later, later], [undefined, later], [null, null]]) { await a.post('/api/blocklist', { ip: '203.0.113.4', note: 'x', expires_at }); assert.equal((await a.get('/api/blocklist')).body.entries.find((e) => e.ip === '203.0.113.4').expires_at, now); }
  // The end comes close only now: a busy machine may need longer for the lines above than a short end lasts.
  // An end that passed before the Console read it is refused, so then with a new one.
  for (const [ip, scope] of [['203.0.113.2', 'global'], ['203.0.113.3', 'b.test']]) assert.ok(await until(async () => (await a.post('/api/blocklist', { ip, scope, expires_at: end(1500) })).status === 200), 'the end can be moved');
  assert.ok(await until(async () => (await a.get('/api/blocklist')).body.count === 1), 'two are gone');
  assert.deepEqual(c.read('global-blocklist.json'), ['203.0.113.4']);
  assert.deepEqual(c.read('sites.json').find((s) => s.id === 'b').access_rules.block_ips, []);
  assert.ok(await until(() => Object.keys(c.read('blocklist-meta.json')).join() === 'global|203.0.113.4'), 'and their notes');
  assert.match(fs.readFileSync(c.file('audit.log'), 'utf8'), /end reached/);
  await c.stop();
});

test('conssites25: a manual ban counts with the shipped settings, and the ones of the engine are listed and lifted', async () => {
  const c = await startConsole({ files: { 'sites.json': SITES } }); const a = await c.login();
  c.engine.bans = [{ ip: '203.0.113.50', since: '2026-01-01T00:00:00Z', until: '2099-01-01T00:00:00Z', reason: '12 blocked requests', blocks: 12 }];
  const r = await a.post('/api/threat/bans', { ip: '203.0.113.60', reason: 'test', ttl_minutes: 30 });
  assert.equal(r.status, 200, JSON.stringify(r.body)); assert.equal(r.body.warning, null);
  assert.equal(r.body.enforced.bans, true, 'enforced without THREAT_INTEL_ENFORCE');
  assert.equal(c.read('engine-settings.json').threat.enforce_bans, true, 'and the engine is told');
  assert.match(c.read('modsec/auto-ban-blocklist.conf'), /geo \$aerish_auto_ban \{\n {4}default 0;\n {4}203\.0\.113\.60(\/32)? 1;\n\}/);
  assert.deepEqual(r.body.bans.map((b) => [b.ip, b.source, b.by]), [['203.0.113.60', 'manual', 'admin'], ['203.0.113.50', 'auto', null]]);
  for (const ip of ['127.0.0.1', '10.1.2.3', '0.0.0.0/0', 'x']) assert.equal((await a.post('/api/threat/bans', { ip })).status, 400, ip);
  assert.equal((await a.del('/api/threat/bans/203.0.113.50')).status, 200);
  assert.equal((await a.del('/api/threat/bans/203.0.113.60')).body.bans.length, 0);
  assert.doesNotMatch(c.read('modsec/auto-ban-blocklist.conf'), /113\.60/);
  assert.equal((await a.del('/api/threat/bans/203.0.113.60')).status, 404);
  await a.put('/api/threat/settings', { enforce_bans: false });
  assert.match((await a.post('/api/threat/bans', { ip: '203.0.113.61' })).body.warning, /switched off/, 'a decision of the owner stays');
  await c.stop();
});

test('bans of an earlier Console stay, and end on time', async () => {
  const now = Date.now(); const old = { bans: {
    '203.0.113.1/32': { ip: '203.0.113.1/32', reason: 'old', created: now, expires: now + 3600000 }, '203.0.113.2/32': { ip: '203.0.113.2/32', reason: '', created: now, expires: now + 3600000 },
    '203.0.113.3/32': { ip: '203.0.113.3/32', reason: 'no end', created: 1, expires: null }, '203.0.113.4/32': { ip: '203.0.113.4/32', reason: 'over', created: 1, expires: 2 } } };
  const c = await startConsole({ files: { 'auto-bans.json': old }, env: { BLOCK_END_CHECK_MS: '200' } }); const a = await c.login();
  const list = (await a.get('/api/threat/bans')).body.bans.map((b) => b.ip).sort();
  assert.deepEqual(list, ['203.0.113.1', '203.0.113.2', '203.0.113.3']);
  // The end comes close only now, however long the start took. Once the ban that was over is
  // gone, the Console leaves the file alone until the next one ends.
  assert.ok(await until(() => !JSON.stringify(c.read('auto-bans.json')).includes('203.0.113.4'))); const stored = c.read('auto-bans.json');
  assert.match(c.read('modsec/auto-ban-blocklist.conf'), /203\.0\.113\.2(\/32)? 1;/);
  stored.bans['203.0.113.2'].expires = Date.now() + 1000; fs.writeFileSync(c.file('auto-bans.new'), JSON.stringify(stored)); fs.renameSync(c.file('auto-bans.new'), c.file('auto-bans.json'));
  assert.ok(await until(() => !/203\.0\.113\.2[/ ]/.test(c.read('modsec/auto-ban-blocklist.conf'))), 'the engine is told that it ended');
  assert.match(c.read('modsec/auto-ban-blocklist.conf'), /203\.0\.113\.3(\/32)? 1;/);
  await c.stop();
});

test('lists of attackers: settings, a refresh, and a list that fails keeps its last copy', async () => {
  let body = '# list\n203.0.113.0/24\n10.0.0.0/8\n0.0.0.0/0\n198.51.100.9 ; x\n'; let code = 200;
  const feed = await listen((req, res) => { res.writeHead(code); res.end(body); }); feed.server.unref();
  const c = await startConsole({ env: { THREAT_INTEL_FEEDS: 'http://127.0.0.1:' + feed.port + '/list.txt' } }); const a = await c.login();
  const first = await a.post('/api/threat/refresh'); assert.equal(first.status, 200); assert.equal(first.body.count, 2, 'private and huge ranges are left out');
  code = 500;
  const second = await a.post('/api/threat/refresh'); assert.equal(second.body.count, 2); assert.ok(second.body.error);
  assert.match(c.read('modsec/threat-intel-blocklist.conf'), /geo \$aerish_threat \{\n {4}default 0;\n {4}203\.0\.113\.0\/24 1;\n {4}198\.51\.100\.9(\/32)? 1;/);
  code = 200; body = '';
  assert.equal((await a.post('/api/threat/refresh')).body.count, 2, 'an empty list is not believed');
  const s = await a.get('/api/threat/settings');
  assert.deepEqual(s.body.enforced, { feeds: false, bans: false, auto_ban: false }); assert.equal(s.body.feeds.count, 2);
  const p = await a.put('/api/threat/settings', { enforce_feeds: true, auto_ban: { enabled: true, blocks: 20 } });
  assert.equal(p.status, 200, JSON.stringify(p.body)); assert.equal(p.body.enforced.feeds, true); assert.equal(p.body.enforce_feeds, true); assert.equal(p.body.follows_env.bans, true); assert.equal(p.body.auto_ban.blocks, 20); assert.equal(p.body.auto_ban.window_minutes, 10);
  assert.equal(c.read('engine-settings.json').auto_ban.enabled, true);
  assert.equal((await a.put('/api/threat/settings', { auto_ban: { blocks: 'x' } })).status, 400);
  await c.stop();
});

// gopath26: both sides accept the same words.
test('gopath26: THREAT_INTEL_ENFORCE=1 means on for the Console, as it does for the engine', async () => {
  const c = await startConsole({ env: { THREAT_INTEL_ENFORCE: '1' } }); const a = await c.login();
  assert.deepEqual((await a.get('/api/threat/settings')).body.enforced, { feeds: true, bans: true, auto_ban: false });
  await c.stop();
});

test('who may do what: a viewer reads, an operator blocks and bans, only an administrator changes the settings', async () => {
  const c = await startConsole({ files: { 'sites.json': SITES } }); const a = await c.login();
  for (const role of ['viewer', 'operator']) assert.equal((await a.post('/api/users', { username: 'u' + role, password: 'Zeer-lang-woord-77', role })).status < 300, true);
  const [v, o] = [await c.login('uviewer', 'Zeer-lang-woord-77'), await c.login('uoperator', 'Zeer-lang-woord-77')];
  assert.equal((await v.get('/api/blocklist')).status, 200); assert.equal((await v.post('/api/blocklist', { ip: '203.0.113.7' })).status, 403); assert.equal((await v.post('/api/threat/bans', { ip: '203.0.113.7' })).status, 403);
  assert.equal((await o.post('/api/blocklist', { ip: '203.0.113.7' })).status, 200); assert.equal((await o.post('/api/threat/bans', { ip: '203.0.113.7' })).status, 200);
  assert.equal((await v.del('/api/threat/bans/203.0.113.7')).status, 403); assert.equal((await o.del('/api/threat/bans/203.0.113.7')).status, 200, 'who may ban may let in again');
  assert.equal((await o.put('/api/threat/settings', { enforce_feeds: true })).status, 403); assert.equal((await o.post('/api/threat/refresh')).status, 403);
  await c.stop();
});
