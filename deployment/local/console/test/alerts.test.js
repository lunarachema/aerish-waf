'use strict';
// Alerts: what is noticed, what is said about it, and that it arrives.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const http = require('node:http');
const os = require('node:os');
const path = require('node:path');
const { test } = require('node:test');
const { listen, startConsole } = require('./helper');
const { mailText, selfSigned, startSmtp, until } = require('./stubs');

const HOME = fs.mkdtempSync(path.join(os.tmpdir(), 'aerish-alerts-')); process.on('exit', () => fs.rmSync(HOME, { recursive: true, force: true }));
process.env.STORE = path.join(HOME, 'sites.json'); process.env.CONSOLE_LANG = 'en';
const { sendMail } = require('../lib/alerts/smtp');
const { createHealthWatcher } = require('../lib/alerts/engine-watch');
const { createCounter, createTrafficWatcher } = require('../lib/alerts/traffic-watch');
const { createLoginWatcher } = require('../lib/alerts/login-watch');
const { checkCertificates } = require('../lib/alerts/cert-watch');
const { compose } = require('../lib/alerts/message');
const { normalizeConfig } = require('../lib/alerts/config');
const { isQuiet } = require('../lib/alerts/center');
const { EVENTS } = require('../lib/alerts/events');
const { DICT } = require('../lib/i18n');

const MESSAGE = { subject: 'Hello', text: 'A test', html: '<p>A test</p>' };
const FAST = { ALERT_ENGINE_MS: '100', ALERT_TRAFFIC_MS: '100', ALERT_CARE_MS: '100', ALERT_SEND_MS: '50', ALERT_GROUP_SECONDS: '0', ALERT_GAP_SECONDS: '0,0', ALERT_RETRY_SECONDS: '0.3', ALERT_TIMEOUT_MS: '30000' }; // an answer read too late means a second delivery
const site = (id, domain, extra) => ({ id, domain, origins: [{ scheme: 'http', host: '192.0.2.10', port: '80' }], tls: 'off', mode: 'block', ...extra });

async function hook() {
  const h = { got: [], code: 200, headers: [] };
  const l = await listen((req, res) => { const b = []; req.on('data', (c) => b.push(c)); req.on('end', () => { if (h.code === 200) { h.got.push(JSON.parse(Buffer.concat(b))); h.headers.push(req.headers); } res.writeHead(h.code); res.end(); }); });
  l.server.unref(); h.url = 'http://127.0.0.1:' + l.port + '/hook?token=whsecret';
  h.of = (event, state) => h.got.flatMap((m) => m.items).filter((i) => i.event === event && (!state || i.state === state));
  return h;
}
// Without the alert about the disk: that one tells how full the machine is that runs the tests.
const settings = (h, extra) => ({ enabled: true, events: { disk_full: false }, channels: { webhook: { enabled: true, url: h.url } }, ...extra });
// Until the Console has looked around n more times, however long that takes.
const looked = async (c, n) => { const looks = () => c.engine.calls.filter((x) => x.path === '/status').length; const from = looks(); assert.ok(await until(() => looks() >= from + n), c.output); await delivered(c); };
// Until everything the Console has to say has arrived.
const delivered = async (c) => { const a = await c.login(); assert.ok(await until(async () => { const s = (await a.get('/api/alerts/config')).body.status; return !s.waiting && !s.channels.webhook.waiting; }), c.output); };
// A center that only remembers, for the watchers.
function memory() {
  const open = new Map(); const said = [];
  return {
    said, notify: (event, p) => { const key = EVENTS[event].key(p); if (!open.has(event + key)) said.push([event, p]); open.set(event + key, { event, key, seen_at: 0 }); },
    solved: (event, p) => { if (open.delete(event + EVENTS[event].key(p || {}))) said.push([event + ' solved', p]); }, forget: (event, key) => open.delete(event + key), openOf: (event) => [...open.values()].filter((o) => o.event === event),
  };
}

// ---- E-mail ---------------------------------------------------------------------------
test('conssites8: mail over STARTTLS arrives, although the server sends no second greeting', async () => {
  const pair = selfSigned('localhost'); const s = await startSmtp({ pair });
  const r = await sendMail({ host: 'localhost', port: s.port, secure: 'starttls', user: 'waf', pass: 'geheim', from: 'waf@a.test', to: ['ops@a.test'], ca_pem: pair.cert }, MESSAGE, { timeout: 30000 });
  assert.equal(r.ok, true, r.error); assert.equal(s.mails[0].to, 'ops@a.test'); assert.match(mailText(s.mails[0]), /A test/);
  assert.deepEqual(s.auth, ['\0waf\0geheim']); assert.ok(s.log.indexOf('tls EHLO') < s.log.indexOf('tls AUTH')); assert.ok(!s.log.includes('plain AUTH'));
});
test('conssites20: the password never goes to a server with the wrong or an unknown certificate', async () => {
  for (const [cn, ca] of [['attacker.example', true], ['localhost', false]]) {
    const pair = selfSigned(cn); const s = await startSmtp({ pair });
    const cfg = { host: 'localhost', port: s.port, secure: 'starttls', user: 'waf', pass: 'geheim', from: 'waf@a.test', to: ['ops@a.test'], ca_pem: ca ? pair.cert : '' };
    const r = await sendMail(cfg, MESSAGE, { timeout: 30000 });
    assert.equal(r.ok, false); assert.match(r.error, /not trusted/); assert.equal(s.auth.length, 0); assert.equal(s.mails.length, 0);
    assert.equal((await sendMail({ ...cfg, tls_verify: false }, MESSAGE, { timeout: 30000 })).ok, true, 'only when somebody decided so');
  }
  const plain = await startSmtp({ starttls: false });
  const r = await sendMail({ host: '127.0.0.1', port: plain.port, secure: 'starttls', user: 'waf', pass: 'geheim', from: 'waf@a.test', to: ['ops@a.test'] }, MESSAGE, { timeout: 30000 });
  assert.match(r.error, /does not offer encryption/); assert.equal(plain.auth.length, 0);
});
test('conssites26: one refused recipient does not stop the others', async () => {
  const s = await startSmtp({ starttls: false, refuse: ['gone@a.test'] });
  const r = await sendMail({ host: '127.0.0.1', port: s.port, secure: 'none', from: 'waf@a.test', to: ['gone@a.test', 'ops@a.test'] }, MESSAGE, { timeout: 30000 });
  assert.equal(r.ok, true); assert.deepEqual(s.mails.map((m) => m.to), ['ops@a.test']);
  assert.deepEqual(r.recipients.map((x) => [x.address, x.ok]), [['gone@a.test', false], ['ops@a.test', true]]); assert.match(r.error, /gone@a\.test.*550/);
});

// ---- Settings ---------------------------------------------------------------------------
test('conssites29: a partial change keeps the rest, and stored secrets are never sent back', async () => {
  const h = await hook(); const s = await startSmtp({ starttls: false }); const c = await startConsole({ env: FAST }); const a = await c.login();
  const first = await a.put('/api/alerts/config', settings(h, { channels: {
    webhook: { enabled: true, url: h.url, headers: { Authorization: 'Bearer hook-secret' }, secret: 'sign-secret' }, telegram: { bot_token: '123:tele-secret', chat_id: '5' },
    smtp: { enabled: true, host: '127.0.0.1', port: s.port, secure: 'none', user: 'waf', pass: 'mail-secret', from: 'waf@a.test', to: ['ops@a.test'] } } }));
  assert.equal(first.status, 200, JSON.stringify(first.body));
  const thresholds = await a.put('/api/alerts/config', { thresholds: { attack_spike_per_min: 50 } });
  assert.equal(thresholds.body.config.enabled, true); assert.equal(thresholds.body.config.channels.smtp.host, '127.0.0.1'); assert.equal(thresholds.body.config.thresholds.attack_spike_per_min, 50); assert.equal(thresholds.body.config.thresholds.block_rate_per_min, 100);
  const got = await a.get('/api/alerts/config');
  for (const r of [first, thresholds, got]) assert.doesNotMatch(r.text, /whsecret|hook-secret|sign-secret|tele-secret|mail-secret/);
  assert.equal(got.body.config.channels.webhook.url_set, true); assert.equal(got.body.config.channels.smtp.pass_set, true);
  assert.equal((await a.put('/api/alerts/config', got.body.config)).status, 200, 'the page sends the whole answer back');
  const stored = c.read('alert-config.json'); assert.equal(stored.channels.webhook.url, h.url); assert.equal(stored.channels.webhook.headers.Authorization, 'Bearer hook-secret'); assert.equal(stored.channels.smtp.pass, 'mail-secret');
  assert.equal(fs.statSync(c.file('alert-config.json')).mode & 0o777, 0o600);
  // Whoever may edit the settings must not read a password by pointing it at another server.
  assert.equal((await a.put('/api/alerts/config', { channels: { smtp: { host: 'other.test' } } })).status, 400);
  const bad = await a.put('/api/alerts/config', { channels: { smtp: { to: ['no address'] } } }); assert.equal(bad.status, 400); assert.equal(bad.body.field, 'channels.smtp.to');
  const mail = await a.post('/api/alerts/test', { channel: 'smtp', config: got.body.config }); assert.equal(mail.status, 200, JSON.stringify(mail.body)); assert.deepEqual(s.auth, ['\0waf\0mail-secret']);
  assert.equal((await a.post('/api/alerts/test', { channel: 'webhook' })).status, 200); assert.equal(h.headers[0].authorization, 'Bearer hook-secret'); assert.match(h.headers[0]['x-aerish-signature'], /^sha256=/);
  h.code = 500; const failed = await a.post('/api/alerts/test', { channel: 'webhook' });
  assert.equal(failed.status, 502); assert.match(failed.body.result.error, /HTTP 500/); assert.equal((await a.get('/api/alerts/config')).body.status.channels.webhook.ok, false);
  assert.doesNotMatch(fs.readFileSync(c.file('audit.log'), 'utf8') + c.output, /whsecret|hook-secret|sign-secret|tele-secret|mail-secret/);
  const wa = await a.get('/api/alerts/whatsapp/status'); assert.equal(wa.status, 502); assert.ok(DICT.id[wa.body.error], 'translated: ' + wa.body.error);
  await c.stop();
});
test('no message and no sign-in goes to the settings service of a cloud, and the page does not show what an inner service says', async () => {
  const inner = http.createServer((req, res) => { req.resume(); res.writeHead(404); res.end('AccessKeyId: AKIA-RAHASIA'); }); await new Promise((ok) => inner.listen(0, '127.0.0.1', ok)); const at = 'http://127.0.0.1:' + inner.address().port + '/x';
  const c = await startConsole({ env: { ALLOW_PRIVATE_ORIGINS: 'true' } }); const a = await c.login();
  try {
    const wrong = 'This address belongs to this server or to its cloud provider and cannot be used here.'; assert.ok(DICT.id[wrong]);
    for (const host of ['169.254.169.254', '[fd00:ec2::254]', '100.100.100.200', '2852039166', '[::ffff:169.254.169.254]']) for (const [to, body, field] of [
      ['/api/alerts/config', { channels: { webhook: { url: 'http://' + host + '/latest' } } }, 'channels.webhook.url'], ['/api/alerts/config', { channels: { slack: { webhook_url: 'http://' + host + '/' } } }, 'channels.slack.webhook_url'],
      ['/api/sso/config', { oidc: { issuer: 'http://' + host + '/' } }, 'oidc.issuer'], ['/api/sso/config', { ldap: { url: 'ldap://' + host.replace('2852039166', '169.254.0.1') } }, 'ldap.url'],
    ]) { const r = await a.put(to, body); assert.deepEqual([r.status, r.body.field, r.body.error], [400, field, wrong], host + ' ' + r.text); }
    for (const [to, body, field] of [['/api/alerts/config', { channels: { smtp: { host: '169.254.169.254' } } }, 'channels.smtp.host'], ['/api/forwarding', { host: 'fe80::1' }, 'host']]) { const r = await a.put(to, body); assert.deepEqual([r.status, r.body.field, r.body.error], [400, field, wrong], r.text); }
    for (const [channel, config] of [['webhook', { url: at }], ['slack', { webhook_url: at }], ['teams', { webhook_url: at }], ['discord', { webhook_url: at }]]) {
      assert.equal((await a.put('/api/alerts/config', { channels: { [channel]: { enabled: true, ...config } } })).status, 200, 'a private service is fine');
      const r = await a.post('/api/alerts/test', { channel }); assert.equal(r.status, 502); assert.doesNotMatch(r.text, /AKIA/, channel); assert.match(r.body.result.error, /^The service answered HTTP 404\. The log/);
    }
    assert.match(c.output, /slack answered: AccessKeyId: AKIA-RAHASIA/);
  } finally { await c.stop(); inner.close(); }
  // A name may lead there only when it is asked for: every connection looks at the address it gets.
  const dns = require('node:dns'); const real = dns.lookup; const { sendMail } = require('../lib/alerts/smtp'); const { send } = require('../lib/alerts/channels');
  dns.lookup = (host, options, done) => setImmediate(done, null, [{ address: '10.0.0.5', family: 4 }, { address: '169.254.169.254', family: 4 }]);
  try {
    const message = { subject: 'x', text: 'x', html: '', payload: {} };
    assert.match((await send('webhook', { url: 'http://awan.test/', headers: {} }, message)).error, /never asked/);
    assert.match((await sendMail({ host: 'awan.test', port: 25, secure: 'none', from: 'a@a.test', to: ['b@a.test'] }, message, { timeout: 2000 })).error, /never asked/);
  } finally { dns.lookup = real; }
});
test('WhatsApp: every reason of the Console and of the bridge has a translation', async () => {
  const says = 'WhatsApp no longer accepts this version of the bridge. Update Aerish WAF.'; let answer = [502, JSON.stringify({ ok: false, error: says })];
  const bridge = http.createServer((req, res) => { req.resume(); res.writeHead(answer[0]); res.end(answer[1]); });
  await new Promise((ok) => bridge.listen(0, '127.0.0.1', ok));
  const c = await startConsole({ env: { WA_BRIDGE_URL: 'http://127.0.0.1:' + bridge.address().port, WA_BRIDGE_TOKEN: 'bridge-token' } }); const a = await c.login();
  const login = await a.post('/api/alerts/whatsapp/login/qr'); assert.equal(login.status, 502); assert.equal(login.body.error, says); assert.ok(DICT.id[says]);
  answer = [500, 'broken']; assert.equal((await a.get('/api/alerts/whatsapp/status')).body.error, 'The WhatsApp bridge answered HTTP 500.');
  bridge.closeAllConnections(); await new Promise((ok) => bridge.close(ok));
  assert.match((await a.get('/api/alerts/whatsapp/status')).body.error, /^The WhatsApp bridge cannot be reached: /);
  for (const k of ['The WhatsApp bridge answered HTTP {status}.', 'The WhatsApp bridge cannot be reached: {reason}']) assert.ok(DICT.id[k], k);
  const main = path.join(__dirname, '../../wa-bridge/main.go'); // the bridge is not part of every package
  if (fs.existsSync(main)) for (const m of fs.readFileSync(main, 'utf8').split('func endedText(')[1].split('\n}')[0].matchAll(/return "([^"]+)"/g)) assert.ok(DICT.id[m[1]], m[1]);
  await c.stop();
});
test('settings of an earlier Console keep working', () => {
  const c = normalizeConfig({ enabled: true, events: { attack_spike: false, node_down: true }, thresholds: { block_rate_per_min: 7 }, channels: { smtp: { enabled: true, host: 'm', port: '25', secure: 'none', pass: 'x', from: 'a@b.test', to: ['c@d.test'] }, slack: { enabled: true, webhook_url: 'https://hooks.example/x' } } });
  assert.equal(c.enabled, true); assert.equal(c.events.attack_spike, false); assert.equal(c.thresholds.block_rate_per_min, 7); assert.equal(c.channels.smtp.port, 25); assert.equal(c.channels.slack.webhook_url, 'https://hooks.example/x');
});

// ---- The WAF itself ------------------------------------------------------------------------
test('conssites7, deploydocs8: no engine at all is an outage; a failed question is not', () => {
  const m = memory(); const w = createHealthWatcher(m); const none = { engines: [], expected: 1 };
  w.check(none); assert.equal(m.said.length, 0, 'one look may be a restart'); w.check(none); w.check(none);
  assert.equal(m.said.length, 1); assert.equal(m.said[0][0], 'node_down'); assert.equal(EVENTS.node_down.severity(m.said[0][1]), 'critical');
  w.check({ engines: [{ address: 'x', ok: true, status: null }], expected: 1 }); assert.equal(m.said[1][0], 'node_down solved');
  for (let i = 0; i < 2; i += 1) w.check({ engines: [], expected: 1, error: 'docker is away' });
  assert.equal(m.said.length, 2); w.check({ engines: [], expected: 1, error: 'docker is away' });
  assert.equal(m.said[2][1].blind, true); assert.match(EVENTS.node_down.title(m.said[2][1])[0], /cannot check/);
  const two = memory(); const v = createHealthWatcher(two); const up = { address: 'a', ok: true, status: null };
  v.check({ engines: [up, up] }); v.check({ engines: [up] }); v.check({ engines: [up] });
  assert.equal(two.said[0][1].running, 1, 'one of two, learned without a setting'); assert.equal(EVENTS.node_down.severity(two.said[0][1]), 'warning');
});
test('nginx engine: "Docker does not answer" and "nothing runs" are told apart', async () => {
  const bin = path.join(HOME, 'bin'); fs.mkdirSync(bin); const before = process.env.PATH; process.env.PATH = bin + ':' + before;
  const docker = (t) => fs.writeFileSync(path.join(bin, 'docker'), '#!/bin/sh\n' + t + '\n', { mode: 0o755 });
  try {
    const { lookForReplicas } = require('../lib/waf');
    docker('echo "Cannot connect" >&2; exit 1'); assert.match((await lookForReplicas()).error, /Cannot connect/);
    docker('[ "$1" = ps ] && exit 0; echo false'); assert.deepEqual(await lookForReplicas(), { ids: [], error: '' });
    docker('echo abc'); assert.deepEqual((await lookForReplicas()).ids, ['abc']);
  } finally { process.env.PATH = before; }
});
test('an outage, a refused setting and a dead server reach the webhook, and the end of each too', async () => {
  const h = await hook(); let extra = {};
  const c = await startConsole({ env: FAST, files: { 'sites.json': [site('a', 'a.test')], 'alert-config.json': settings(h) } });
  const normal = c.engine.status; c.engine.status = (sha) => ({ ...normal(sha), ...extra });
  await until(() => c.engine.calls.some((x) => x.path === '/status'));
  c.engine.up = false;
  assert.ok(await until(() => h.of('node_down', 'problem').length === 1), c.output); c.engine.up = true;
  assert.ok(await until(() => h.of('node_down', 'solved').length === 1));
  extra = { origins: [{ domain: 'a.test', origin: 'http://192.0.2.10:80', healthy: false, last_error: 'refused' }] };
  assert.ok(await until(() => h.of('origin_down', 'problem').length === 1)); extra = { origins: [{ domain: 'a.test', origin: 'http://192.0.2.10:80', healthy: true }] };
  assert.ok(await until(() => h.of('origin_down', 'solved').length === 1));
  extra = { config: { sha256: 'other', last_error: '', site_errors: [{ domain: 'a.test', error: 'bad rule', serving: 'previous' }] } };
  assert.ok(await until(() => h.of('engine_rejected').length === 1 && h.of('engine_outdated').length === 1));
  await looked(c, 5);
  assert.equal(h.of('engine_rejected').length, 1, 'told once, not at every look'); assert.match(h.of('origin_down')[0].title, /a\.test does not answer/);
  await c.stop();
});
// The Console reads how full the disk is from a file here, and writes down every look.
test('a disk that fills up is told once, again when it gets critical, and when there is space', async () => {
  const h = await hook(); const value = path.join(HOME, 'used'); const looks = path.join(HOME, 'looks'); const fake = path.join(HOME, 'disk.js');
  fs.writeFileSync(fake, `const fs = require('fs'); fs.promises.statfs = async () => { const n = fs.readFileSync(${JSON.stringify(value)}, 'utf8'); fs.appendFileSync(${JSON.stringify(looks)}, n + ' '); return { bsize: 1e9, blocks: 100, bavail: 100 - n }; };`);
  const set = (n) => { fs.writeFileSync(value + '.new', String(n)); fs.renameSync(value + '.new', value); }; set(89);
  const c = await startConsole({ env: { ...FAST, NODE_OPTIONS: '--require ' + fake }, files: { 'alert-config.json': settings(h, { events: { disk_full: true } }) } });
  // What is told, and nothing more, while the Console looks three times at a disk that is n percent full.
  let seen = 0;
  const told = async (n) => {
    fs.writeFileSync(looks, ''); set(n); assert.ok(await until(() => fs.readFileSync(looks, 'utf8').split(' ').filter((x) => x === String(n)).length >= 3), c.output);
    await delivered(c); const list = h.of('disk_full').slice(seen); seen += list.length;
    return list.map((i) => [i.state, i.severity, i.title]);
  };
  assert.deepEqual(await told(89), []);
  assert.deepEqual(await told(90), [['problem', 'warning', 'The disk of the WAF is 90% full']]);
  assert.deepEqual(await told(88), [], 'just below the limit it is not over yet');
  assert.deepEqual(await told(97), [['problem', 'critical', 'The disk of the WAF is 97% full']]);
  assert.deepEqual(await told(87), [['solved', 'critical', 'The disk of the WAF has enough space again']]);
  await c.stop();
});

// ---- Attacks -------------------------------------------------------------------------------
const NOW = Date.now();
const line = (threat, action, extra) => ({ timestamp: new Date(NOW - 1000).toISOString(), host: 'a.test', action, threat, rule_id: '942100', client_ip: '203.0.113.9', ...extra });
test('dash6, dash22: ordinary visitors are no attack, and the text says what really happened', () => {
  const m = memory(); const cfg = { thresholds: { attack_spike_per_min: 200, block_rate_per_min: 1000 } };
  const w = createTrafficWatcher({ ...m, config: () => cfg, siteName: (x) => (x === 'a.test' ? x : '') });
  const clean = createCounter();
  for (let i = 0; i < 300; i += 1) clean.add(line('https_redirect', 'redirect'), NOW);
  for (const t of ['browser_challenge', 'bypass', 'client_protection', 'geo_block', 'rate_limit']) for (let i = 0; i < 100; i += 1) clean.add(line(t, t === 'browser_challenge' ? 'challenged' : 'blocked'), NOW);
  const errors = (counter, n) => { for (let i = 0; i < n; i += 1) counter.add(line('disclosure', i % 2 ? 'detected' : 'blocked', { rule_id: '950100', client_ip: '198.51.100.7' }), NOW); };
  errors(clean, 400);
  w.check(clean.lastMinute(NOW), NOW); assert.equal(m.said.length, 0, 'the owner\'s own rules are not attacks, and a server that answers with errors is not attacked');
  const bad = createCounter(); for (let i = 0; i < 299; i += 1) bad.add(line('sql_injection', 'detected'), NOW); bad.add(line('injection-php', 'blocked', { rule_id: '1', client_ip: '1.1.1.1' }), NOW);
  bad.add(line('sql_injection', 'detected', { timestamp: new Date(NOW - 3600000).toISOString() }), NOW); errors(bad, 400);
  w.check(bad.lastMinute(NOW), NOW);
  const [event, p] = m.said[0]; assert.equal(event, 'attack_spike'); assert.deepEqual([p.site, p.count, p.blocked, p.detected, p.top_rule, p.top_ip], ['a.test', 300, 1, 299, '942100', '203.0.113.9']);
  const text = compose([{ event, key: 'a.test', state: 'problem', severity: 'warning', payload: p, at: new Date(NOW).toISOString() }], normalizeConfig({ language: 'en' })).text;
  assert.match(text, /Many attacks on a\.test/); assert.match(text, /300 attacks in one minute: 1 were blocked, 299 were only recorded and reached the website/);
  w.check([], NOW + 11 * 60000); assert.equal(m.said[1][0], 'attack_spike solved');
  // The search for backups and admin pages has the same kind as an error page, but it is an attack.
  const scan = createCounter(); for (let i = 0; i < 300; i += 1) scan.add(line('disclosure', 'detected', { rule_id: i % 2 ? '10009' : '10030' }), NOW);
  w.check(scan.lastMinute(NOW), NOW); assert.deepEqual([m.said[2][0], m.said[2][1].count, m.said[2][1].detected], ['attack_spike', 300, 300]);
});
test('an alert names the rule and the address of what it counted, not of something else in the same minute', () => {
  const m = memory(); const cfg = { thresholds: { attack_spike_per_min: 200, block_rate_per_min: 350 } }; const c = createCounter();
  const add = (n, host, ...rest) => { for (let i = 0; i < n; i += 1) c.add({ ...line(...rest), host }, NOW); };
  add(250, 'a.test', 'sql_injection', 'detected'); add(400, 'a.test', 'rate_limit', 'blocked', { rule_id: 'rl-1', client_ip: '203.0.113.7' });
  add(150, 'x.other', 'xss', 'detected', { rule_id: '941100', client_ip: '203.0.113.8' }); add(300, 'y.other', 'geo_block', 'blocked', { rule_id: '', client_ip: '203.0.113.6' }); add(60, 'y.other', 'lfi', 'blocked', { rule_id: '930120', client_ip: '203.0.113.5' });
  createTrafficWatcher({ ...m, config: () => cfg, siteName: (x) => (x === 'a.test' ? x : '') }).check(c.lastMinute(NOW), NOW);
  assert.deepEqual(m.said.map(([event, p]) => [event, p.site, p.count, p.top_threat, p.top_rule, p.top_ip]), [
    ['attack_spike', 'a.test', 250, 'sql_injection', '942100', '203.0.113.9'], ['block_threshold', 'a.test', 400, 'rate_limit', 'rl-1', '203.0.113.7'],
    ['attack_spike', 'unknown addresses', 210, 'xss', '941100', '203.0.113.8'], ['block_threshold', 'unknown addresses', 360, 'geo_block', '930120', '203.0.113.6']]);
});
test('conssites24, dash5, deploydocs28: a spike is noticed without ClickHouse, from the log of the engine', async () => {
  const h = await hook(); const day = new Date().toISOString().slice(0, 10); const name = 'log/detected-' + day + '.jsonl';
  const row = (at) => JSON.stringify({ ...line('sql_injection', 'detected'), timestamp: new Date(at).toISOString(), path: '/', method: 'GET' }) + '\n';
  const c = await startConsole({ env: FAST, files: { 'sites.json': [site('a', 'a.test')], [name]: row(Date.now()).repeat(500), 'alert-config.json': settings(h) } });
  const a = await c.login(); assert.equal((await a.get('/api/alerts/config')).body.status.unavailable.attack_spike, undefined);
  // The log is looked at in the same rhythm as the engine. The first look notes where it ends.
  await looked(c, 5); assert.equal(h.of('attack_spike').length, 0, 'events from before the start raise no alarm');
  fs.appendFileSync(c.file(name), row(Date.now()).repeat(250));
  assert.ok(await until(() => h.of('attack_spike').length === 1), c.output); assert.equal(h.of('attack_spike')[0].data.count, 250);
  await c.stop();
});
test('the same from ClickHouse when there is no log folder', async () => {
  const h = await hook(); const asked = [];
  const ch = await listen((req, res) => { const b = []; req.on('data', (d) => b.push(d)); req.on('end', () => {
    const sql = Buffer.concat(b).toString(); res.writeHead(200);
    if (/INTERVAL 1 MINUTE/.test(sql)) { asked.push(new URL(req.url, 'http://x').searchParams.get('param_attacks'), sql); return res.end(JSON.stringify({ host: 'a.test', blocked: '10', attacks: '400', attacks_blocked: '10', attack_threat: 'injection-php', attack_rule: '933100', attack_ip: '203.0.113.9', block_threat: 'geo', block_rule: '', block_ip: '203.0.113.7' }) + '\n'); }
    return res.end(JSON.stringify({ last: Date.now(), n: 1 }) + '\n'); }); }); ch.server.unref();
  const c = await startConsole({ env: { ...FAST, SECURITY_LOG_DIR: '', CLICKHOUSE_URL: 'http://127.0.0.1:' + ch.port }, files: { 'sites.json': [site('a', 'a.test')], 'alert-config.json': settings(h) } });
  assert.ok(await until(() => h.of('attack_spike').length === 1), c.output); const [{ data }] = h.of('attack_spike'); assert.deepEqual([data.detected, data.top_threat, data.top_rule, data.top_ip], [390, 'php', '933100', '203.0.113.9']);
  assert.match(asked[0], /'sql_injection'/); assert.match(asked[0], /'disclosure'/); assert.doesNotMatch(asked[0], /https_redirect|geo_block|bypass/);
  assert.match(asked[1], /AND rule_id != '950100' GROUP BY host/, 'error pages are no attacks');
  await c.stop();
});
test('consui24: without any events the two alerts are shown as not available, with the reason', async () => {
  const c = await startConsole({ env: { ...FAST, SECURITY_LOG_DIR: '' } }); const a = await c.login();
  const u = (await a.get('/api/alerts/config')).body.status.unavailable;
  assert.match(u.attack_spike, /cannot count attacks/); assert.match(u.block_threshold, /cannot count attacks/); assert.equal(u.node_down, undefined);
  await c.stop();
});

// ---- Certificates, sign-ins, delivery ---------------------------------------------------------
test('conssites6: an uploaded certificate warns at each stage once, and says when it was replaced', () => {
  const said = []; const store = new Map(); const cfg = { thresholds: { cert_expiry_days: 30 } };
  const center = {
    notify: (event, p) => { const stage = EVENTS[event].stage ? EVENTS[event].stage(p, cfg) : 0; const id = event + p.site; if (stage === null) return; if (!store.has(id) || stage < store.get(id).stage) { store.set(id, { event, key: p.site, stage }); said.push(event + ' ' + stage); } },
    solved: (event, p) => { if (store.delete(event + p.site)) said.push(event + ' solved'); }, forget: (event, key) => store.delete(event + key), openOf: (event) => [...store.values()].filter((o) => o.event === event),
  };
  const look = (days_left, extra) => checkCertificates([{ domain: 'a.test', in_use: true, days_left, not_after: 'x', issuer: 'x', source: 'custom', renewal: { auto: false }, ...extra }], 30, center);
  for (const d of [40, 30, 29, 15, 14, 14, 6, 3, 1, 0, -1, -2]) look(d);
  assert.deepEqual(said, [30, 14, 7, 3, 1, 0].map((s) => 'cert_expiring ' + s));
  said.length = 0; look(300); assert.deepEqual(said, ['cert_expiring solved']);
  said.length = 0; look(20, { renewal: { auto: true, state: 'ok' } }); look(5, { source: 'self_signed' }); look(5, { in_use: false }); assert.deepEqual(said, []);
  look(20, { renewal: { auto: true, state: 'failed', last_error: 'no' } }); look(20, { renewal: { auto: true, state: 'failed', last_error: 'no' } }); look(20, { renewal: { auto: true, state: 'ok' } }); assert.deepEqual(said, ['cert_failed 0', 'cert_failed solved']);
});
test('conssites6: the warning arrives although no certificate was renewed, once', async () => {
  const h = await hook(); const pair = selfSigned('a.test', 5);
  const c = await startConsole({ env: FAST, files: { 'sites.json': [site('a', 'a.test', { tls: 'custom' })], 'certs/a.test/fullchain.pem': pair.cert, 'certs/a.test/privkey.pem': pair.key, 'certs/a.test/.source.json': { source: 'custom' }, 'alert-config.json': settings(h) } });
  const a = await c.login(); const info = (await a.get('/api/certificates')).body.certificates[0];
  assert.equal(info.renewal.state, 'manual', JSON.stringify(info));
  assert.ok(await until(() => h.of('cert_expiring').length === 1), c.output);
  await looked(c, 5); assert.equal(h.of('cert_expiring').length, 1); assert.match(h.of('cert_expiring')[0].title, /a\.test expires in \d days/);
  await c.stop();
});
test('a receiver that is down for a while gets the alert later, even after a restart of the Console', async () => {
  const h = await hook(); h.code = 503; // so many tries that a slow machine does not use them up
  const c = await startConsole({ env: { ...FAST, ALERT_RETRY_SECONDS: Array(5000).fill('0.3').join() }, files: { 'alert-config.json': settings(h) } });
  c.engine.up = false; const a = await c.login();
  assert.ok(await until(async () => (await a.get('/api/alerts/config')).body.status.channels.webhook.waiting === 1), c.output); assert.equal(h.got.length, 0);
  await c.restart(); h.code = 200;
  assert.ok(await until(() => h.of('node_down').length === 1), c.output);
  const s = (await (await c.login()).get('/api/alerts/config')).body.status; assert.equal(s.open[0].event, 'node_down'); assert.ok(s.recent.length);
  await c.stop();
});
test('many failed sign-ins are reported once, and names that do not exist are never repeated', () => {
  const said = []; const look = createLoginWatcher({ notify: (e, p) => said.push(p), limit: () => 3, isUser: (n) => n === 'admin' });
  look({ ip: '203.0.113.9', user: 'admin' }, 1000); look({ ip: '203.0.113.9', user: 'MyPassword1!' }, 2000); look({ ip: '203.0.113.9', user: 'admin' }, 3000);
  assert.deepEqual(said, [{ address: '203.0.113.9', count: 3, users: 'admin' }]);
  said.length = 0; for (let i = 0; i < 20; i += 1) look({ ip: '198.51.100.' + i, user: 'admin' }, 4e6 + i); assert.equal(said.length, 1); assert.equal(said[0].address, '');
  said.length = 0; for (let i = 0; i < 5; i += 1) look({ ip: '203.0.113.8', user: 'admin' }, 9e6 + i * 11 * 60000); assert.equal(said.length, 0, 'slowly is not many');
});
test('quiet hours reach over midnight and follow the time zone', () => {
  const cfg = normalizeConfig({ timezone: 'Asia/Jakarta', quiet_hours: { enabled: true, from: '22:00', to: '06:00' } });
  assert.equal(isQuiet(cfg, Date.parse('2026-01-01T16:00:00Z')), true); assert.equal(isQuiet(cfg, Date.parse('2026-01-01T23:30:00Z')), false); assert.equal(isQuiet(cfg, Date.parse('2026-01-01T05:00:00Z')), false);
});
