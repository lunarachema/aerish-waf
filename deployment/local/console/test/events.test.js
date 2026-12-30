'use strict';
// Events, overview, reports, self-test and tools (C3): dash3, dash14, dash15, consui16.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const http = require('node:http');
const https = require('node:https');
const { test } = require('node:test');
const { listen, startConsole } = require('./helper');
const { selfSigned, until } = require('./stubs');
const { matchedList } = require('../lib/events/event');
const { explain, ruleTitle } = require('../lib/events/rules');
const { STEP_SECONDS, codeAt } = require('../lib/mfa');
const { localDate } = require('../lib/events/time');

const HOUR = 3600000;
const now = Date.now();
const at = (msAgo) => new Date(now - msAgo).toISOString();
const line = (o) => JSON.stringify({ timestamp: at(60000), request_id: 'a'.repeat(16), host: 'toko.test', method: 'GET', path: '/', client_ip: '203.0.113.9', country: 'ID', action: 'blocked', threat: 'sql_injection', rule_id: '942100', severity: 'critical', status_code: 403, waf_node: 'waf-1', ...o }) + '\n';
const day = (ms) => new Date(ms).toISOString().slice(0, 10);
const site = (o = {}) => ({ id: 's1', domain: 'toko.test', aliases: ['www.toko.test'], origins: [{ scheme: 'http', host: '10.0.0.5', port: 80 }], mode: 'block', policy: 'standard', tls: 'off', created_at: at(9 * 24 * HOUR), updated_at: at(9 * 24 * HOUR), ...o });

// On a busy computer the logs may take longer to read than the Console lets a page wait. It
// then says that something is missing, and has it ready a little later: ask until all is there.
const missing = (b) => b.truncated || b.partial || (b.facets && b.facets.partial) || (b.related && b.related.partial);
const whole = async (a, url) => { let b; await until(async () => { b = (await a.get(url)).body; return !missing(b); }); return b; };

// Grouped by day and kind, oldest first, as the engine writes them.
function logs(events) {
  const files = {};
  for (const e of [...events].sort((a, b) => (a.timestamp < b.timestamp ? -1 : 1))) {
    const f = 'log/' + (e.action || 'blocked') + '-' + e.timestamp.slice(0, 10) + '.jsonl';
    files[f] = (files[f] || '') + line(e);
  }
  return files;
}

test('list: newest first, stable pages, filters and totals; damaged and old lines do no harm', async () => {
  const events = [];
  for (let i = 0; i < 120; i += 1) events.push({ timestamp: at((i + 1) * 20000), request_id: String(i).padStart(16, '0'), path: '/p' + i, client_ip: '203.0.113.' + (i % 5), action: i % 4 ? 'blocked' : 'detected', threat: i % 3 ? 'sql_injection' : 'xss', rule_id: i % 3 ? '942100' : '941100' });
  const files = logs(events); const first = Object.keys(files)[0];
  files[first] = 'damaged {\n' + files[first];
  const c = await startConsole({ files: { ...files, 'sites.json': [site()] } });
  const a = await c.login();
  const p1 = await whole(a, '/api/events?limit=50');
  assert.equal(p1.ok, true); assert.equal(p1.source, 'log'); assert.equal(p1.events.length, 50);
  assert.equal(p1.events[0].path, '/p0'); assert.equal(p1.events[0].site_id, 's1'); assert.equal(p1.facets.total, 120);
  assert.deepEqual(p1.facets.threats.map((t) => t.key).sort(), ['sql_injection', 'xss']);
  // A new event between two pages moves nothing.
  fs.appendFileSync(c.file('log/blocked-' + day(now) + '.jsonl'), line({ timestamp: new Date().toISOString(), path: '/new' }));
  const p2 = await whole(a, '/api/events?limit=50&cursor=' + encodeURIComponent(p1.next_cursor));
  const p3 = await whole(a, '/api/events?limit=50&cursor=' + encodeURIComponent(p2.next_cursor));
  assert.deepEqual([...p1.events, ...p2.events, ...p3.events].map((e) => e.path), events.map((e) => e.path));
  const get = async (q) => (await whole(a, '/api/events?limit=200&' + q)).events;
  assert.equal((await get('threat=xss,ip_block')).length, 40);
  assert.equal((await get('action=detected')).length, 30);
  assert.equal((await get('ip=203.0.113.0/30')).length, events.filter((e) => Number(e.client_ip.split('.')[3]) < 4).length);
  assert.equal((await get('q=0000000000000007')).length, 1);
  // The folder is listed at most every two seconds.
  assert.ok(await until(async () => (await get('site=www.toko.test')).length === 121));
  for (const q of ['range=nonsense', 'limit=0', 'ip=nope', 'cursor=xx', 'from=2026-12-02&to=2026-12-01']) assert.equal((await a.get('/api/events?' + q)).status, 400, q);
  await c.stop();
});

test('one event: explanation, related counts and an exception for exactly this request (dash14, dash15, consui16)', async () => {
  // All in one hour: the counts are for the 24 whole hours up to the event.
  const full = Math.floor(now / HOUR) * HOUR - HOUR; const min = (m) => new Date(full + m * 60000).toISOString();
  const files = logs([
    { timestamp: min(10), request_id: 'b'.repeat(16), action: 'detected', threat: 'sql_injection', rule_id: '942430', path: '/cari', method: 'POST', status_code: 200, matched_vars: '942430 ARGS:filter; 942200 ARGS:filter; 920300 REQUEST_HEADERS; 949110 TX:score' },
    { timestamp: min(11), action: 'blocked', threat: 'scanner', rule_id: '913100', path: '/' },
    { timestamp: min(12), action: 'blocked', threat: 'ip_block', rule_id: '', path: '/admin', detail: "not in the site's allow list" },
  ]);
  const c = await startConsole({ files: { ...files, 'sites.json': [site()], 'blocklist.json': [] } });
  const a = await c.login();
  const list = (await whole(a, '/api/events')).events;
  const one = async (i) => whole(a, '/api/events/' + encodeURIComponent(list[i].id));
  const sql = await one(2);
  assert.equal(sql.can_except, true);
  // Every rule that added to the score, not only the first; never the rule that only adds up.
  assert.deepEqual(sql.exception.rules, [{ rule_id: 942430, param: 'ARGS:filter' }, { rule_id: 942200, param: 'ARGS:filter' }, { rule_id: 920300, param: 'REQUEST_HEADERS' }]);
  assert.deepEqual([sql.exception.path, sql.exception.path_match, sql.exception.method], ['/cari', 'exact', 'POST']);
  assert.match(sql.explain.title, /special characters/); assert.equal(sql.explain.where.params.name, 'filter'); assert.equal(sql.explain.warning, null);
  assert.equal(sql.related.same_ip_24h, 3); assert.equal(sql.related.same_path_24h, 1); assert.equal(sql.related.partial, false);
  // The prefilled exception is accepted as it is.
  const saved = await a.post('/api/sites/s1/exceptions', { ...sql.exception, reason: 'Filter pencarian' });
  assert.equal(saved.status, 200, saved.text); assert.equal(saved.body.added, 3);
  const scan = await one(1);
  assert.match(scan.explain.warning, /real attack/);
  const own = await one(0);
  assert.equal(own.can_except, false); assert.equal(own.exception, null); assert.match(own.explain.advice, /only addresses/); assert.match(own.explain.text.key, /^Only certain addresses/); // not "on this list or not on that one"
  assert.equal((await a.get('/api/events/unknown')).status, 404);
  assert.equal((await a.get('/api/events/%zz')).status, 404);
  await c.stop();
});

// console-1: a rule without a place was glued to the one before it, the page sent that, and got
// a 400 every time. Lines as the engine writes them.
test('one event: a rule without a place, and the rules that would stop the request next', async () => {
  const names = (vars) => matchedList(vars).map((m) => (m.rule_id + ' ' + m.variable).trim());
  assert.deepEqual(names('942100 ARGS:q; 942133; 942180 ARGS:q'), ['942100 ARGS:q', '942133', '942180 ARGS:q']);
  assert.deepEqual(names('942133; 942100 ARGS:q; 942134'), ['942133', '942100 ARGS:q', '942134']);
  assert.deepEqual(names('942100 ARGS:a; b; 942133'), ['942100 ARGS:a; b', '942133']);
  assert.deepEqual(names('dlp:nik x3; dlp:email x1'), ['dlp:nik', 'dlp:email']);

  const long = 'x'.repeat(64);
  const event = (path, method, threat, vars) => ({ timestamp: at(60000), action: 'blocked', path, method, threat, rule_id: vars.split(' ')[0], matched_vars: vars });
  const c = await startConsole({ files: { ...logs([
    event('/search', 'GET', 'sql_injection', '942100 ARGS:q; 942133; 942440 MATCHED_VARS:ARGS:q; 942440 ARGS:q'), event('/post', 'POST', 'xss', '941100 ARGS:isi; 942430 ARGS:isi; 10120 ARGS:isi'),
    event('/view', 'GET', 'lfi', '930100 ARGS:file'), event('/save', 'POST', 'lfi', '930100 ARGS:file'), event('/long', 'POST', 'rce', '932160 ARGS:' + long + '; 942190 ARGS:q'), event('/cookie', 'GET', 'sql_injection', '942100 REQUEST_COOKIES:f'),
  ]), 'sites.json': [site()] } });
  const a = await c.login(); const list = (await whole(a, '/api/events')).events; const short = (l) => l.map((r) => [r.rule_id, r.param].filter(Boolean).join(' '));
  const one = async (path) => { const r = await whole(a, '/api/events/' + encodeURIComponent(list.find((e) => e.path === path).id)); return [short(r.exception.rules), short(r.companions.filter((x) => x.likely)), short(r.companions.filter((x) => !x.likely)), r]; };
  const search = await one('/search');
  assert.deepEqual(search.slice(0, 3), [['942100 ARGS:q', '942133', '942440 ARGS:q'], ['10110 ARGS:q', '10130 ARGS:q', '10134 ARGS:q', '10112 REQUEST_URI', '10131 REQUEST_URI'], []], 'a field of a GET is also part of the address');
  assert.deepEqual((await one('/post')).slice(0, 3), [['941100 ARGS:isi', '942430 ARGS:isi', '10120 ARGS:isi'], ['10132 ARGS:isi', '10135 ARGS:isi'], []], 'counting special characters is no sign of SQL');
  assert.deepEqual((await one('/view')).slice(1, 3), [[], ['10011']]); assert.deepEqual((await one('/save')).slice(1, 3), [[], []], 'the field is not in the address');
  assert.deepEqual((await one('/long')).slice(0, 3), [['932160', '942190 ARGS:q'], [], ['10110 ARGS:q', '10130 ARGS:q', '10134 ARGS:q']], 'the engine cuts long names, so an exception for the field would do nothing');
  assert.deepEqual((await one('/cookie'))[1], ['10113 REQUEST_COOKIES:f']);
  const { exception, companions } = search[3]; assert.ok(companions.every((x) => x.rule_title));
  const saved = await a.post('/api/sites/s1/exceptions', { ...exception, rules: exception.rules.concat(companions) }); assert.deepEqual([saved.status, saved.body.added], [200, 8], saved.text);
  assert.deepEqual(c.read('sites.json')[0].rule_exceptions.filter((x) => !x.param).map((x) => [x.rule_id, x.path, x.path_match, x.scoped]), [[942133, '/search', 'exact', true]], 'the whole rule, but only on this page');
  await c.stop();
});

test('the rules that stop a request next exist and look at the place they are listed for', () => {
  const { COMPANIONS } = require('../lib/events/rule-texts'); const waf = (f) => fs.readFileSync(require('node:path').join(__dirname, '../../waf', f), 'utf8');
  const rules = new Map([...(waf('aerish-semantic-include.conf') + waf('aerish-managed-rules.conf')).matchAll(/^SecRule (\S+) "@(\w+)[^\n]*\\\n\s*"id:(\d+)/gm)].map((m) => [Number(m[3]), { targets: m[1].split('|'), operator: m[2] }]));
  const target = { field: 'ARGS', name: 'ARGS_NAMES', header: 'REQUEST_COOKIES', address: 'REQUEST_URI', xml: 'XML:/*' }; const operator = { sql: 'detectSQLi', script: 'detectXSS', file: 'rx' }; const listed = new Set();
  for (const [kind, , own] of COMPANIONS) for (const [place, ids] of Object.entries(own)) for (const id of ids) { listed.add(id); assert.ok(rules.has(id), 'rule ' + id); assert.ok(rules.get(id).targets.includes(target[place]), id + ' ' + place); assert.equal(rules.get(id).operator, operator[kind], String(id)); }
  assert.deepEqual([...rules].filter(([id, r]) => /^detect/.test(r.operator) && !listed.has(id)).map(([id]) => id), [], 'a new rule of this kind belongs in COMPANIONS');
});

// The server of a site is down: every ordinary visit ends in an error page, which the engine writes down.
test('an error page of the application is no attack of the visitor', async () => {
  const visitor = { timestamp: at(HOUR), action: 'detected', threat: 'disclosure', rule_id: '950100', matched_vars: '950100 RESPONSE_STATUS', status_code: 502, client_ip: '198.51.100.7', path: '/cart' };
  const leak = { ...visitor, rule_id: '951230', matched_vars: '951230 RESPONSE_BODY', client_ip: '203.0.113.9', path: '/leak' };
  const c = await startConsole({ files: { ...logs([visitor, visitor, visitor, leak, { timestamp: at(HOUR), path: '/attack' }]), 'sites.json': [site()] } }); const a = await c.login();
  const list = await whole(a, '/api/events'); const errors = list.events.filter((e) => e.path === '/cart');
  assert.deepEqual([errors.length, errors[0].threat, errors[0].rule_title], [3, 'app_error', 'Error page of your application'], 'they stay in the list, under a name of their own');
  assert.deepEqual(Object.fromEntries(list.facets.threats.map((t) => [t.key, t.count])), { app_error: 3, disclosure: 1, sql_injection: 1 });
  assert.deepEqual((await whole(a, '/api/events?threat=app_error')).facets.total, 3); assert.deepEqual((await whole(a, '/api/events?threat=disclosure')).events.map((e) => e.path), ['/leak']);
  const one = await whole(a, '/api/events/' + encodeURIComponent(errors[0].id));
  assert.equal(one.explain.title, 'Error page of your application'); assert.equal(one.explain.warning, null); assert.equal(one.can_except, false);
  const o = await whole(a, '/api/overview'); assert.deepEqual([o.traffic.blocked, o.traffic.detected, o.traffic.source_ips], [1, 1, 1]); assert.deepEqual(o.top_threats.map((t) => t.threat).sort(), ['disclosure', 'sql_injection']); assert.ok(o.recent.every((e) => e.path !== '/cart'));
  assert.equal(o.series.reduce((n, x) => n + x.detected, 0), 1);
  const r = await whole(a, '/api/reports/summary'); assert.deepEqual([r.traffic.detected, r.traffic.source_ips, r.top_ips.map((x) => x.ip)], [1, 1, ['203.0.113.9']]); assert.ok(r.top_rules.every((x) => x.rule_id !== '950100'));
  await c.stop();
});

test('an error page is not the place where a rate rule or an API contract found something', () => {
  const place = (threat, rule_id, vars) => { const { where } = explain({ threat, rule_id, detail: '', matched: matchedList(vars) }); return where && where.key; };
  assert.equal(place('disclosure', '950100', '950100 RESPONSE_STATUS'), 'Found in the answer of your application.');
  assert.equal(place('rate_limit', 'rate:r1', '950100 RESPONSE_STATUS'), null); assert.equal(place('api_security', 'api:query', '950100 RESPONSE_STATUS'), null);
  assert.equal(place('sql_injection', '942100', '950100 RESPONSE_STATUS; 942100 ARGS:q'), 'Found in the field {name}.');
});

test('export: CSV for Excel, no cell runs as a formula', async () => {
  const c = await startConsole({ files: { ...logs([{ timestamp: at(60000), path: '=HYPERLINK("http://x","y")', request_id: '@SUM' }]), 'sites.json': [site()] } });
  const r = await (await c.login()).get('/api/events/export?range=24h');
  assert.equal(r.status, 200); assert.match(r.headers['content-type'], /text\/csv/); assert.equal(r.text.charCodeAt(0), 0xfeff);
  assert.ok(r.text.includes('"\'=HYPERLINK(""http://x"",""y"")"'), r.text); assert.ok(r.text.includes('"\'@SUM"'));
  await c.stop();
});

test('without a log the pages say so instead of "nothing happened" (dash3)', async () => {
  const c = await startConsole({ env: { SECURITY_LOG_DIR: '/nonexistent-folder' }, files: { 'sites.json': [site()] } });
  const a = await c.login();
  const list = (await a.get('/api/events')).body;
  assert.equal(list.available, false); assert.equal(list.source, 'none'); assert.equal(list.reason, 'folder_missing');
  const o = (await a.get('/api/overview')).body;
  assert.equal(o.source, 'none'); assert.ok(o.attention.some((x) => x.kind === 'log_unavailable')); assert.equal(o.traffic.requests, null);
  const s = (await a.get('/api/system')).body;
  assert.equal(s.checks.find((x) => x.id === 'events').state, 'fail');
  assert.equal((await a.get('/api/events/export')).status, 503);
  await c.stop();
});

test('overview, status and system: real state of engine, sites and setup', async () => {
  const stats = { t: new Date(Math.floor(now / HOUR) * HOUR - 60000).toISOString(), host: 'toko.test', requests: 500, blocked: 2 };
  const files = { ...logs([{ timestamp: at(60000) }, { timestamp: at(26 * HOUR) }]), ['log/stats-' + stats.t.slice(0, 10) + '.jsonl']: JSON.stringify(stats) + '\n' };
  const c = await startConsole({ files: { ...files, 'sites.json': [site(), site({ id: 's2', domain: 'uji.test', aliases: [], mode: 'monitor' }), site({ id: 's3', domain: 'mati.test', aliases: [], mode: 'off' })] } });
  const a = await c.login();
  await whole(a, '/api/overview?range=7d'); // reads the day before as well, which the next answer compares with
  const o = await whole(a, '/api/overview?range=24h');
  assert.equal(o.traffic.blocked, 1); assert.equal(o.traffic.blocked_prev, 1); assert.equal(o.traffic.requests, 500); assert.equal(o.series.length, 24);
  assert.deepEqual([o.posture.sites, o.posture.blocking, o.posture.monitoring, o.posture.off, o.posture.engine], [3, 1, 1, 1, 'ok']);
  assert.deepEqual(o.top_sites, [{ host: 'toko.test', site_id: 's1', count: 1 }]);
  const watch = o.attention.find((x) => x.kind === 'site_monitoring'); assert.equal(watch.params.days, 9);
  assert.ok(o.attention.some((x) => x.kind === 'site_off' && x.params.domain === 'mati.test'));
  assert.deepEqual(o.setup.steps.map((s) => s.id), ['site', 'dns', 'selftest', 'alerts', 'mfa', 'backup']);
  assert.equal(o.setup.steps[0].done, true); assert.equal(o.setup.done, false);
  const st = (await a.get('/api/status')).body;
  assert.equal(st.engine.state, 'ok'); assert.ok(st.attention >= 2); assert.equal(st.monitoring, true);
  const sys = (await a.get('/api/system')).body;
  assert.equal(sys.versions.engine, 'test'); assert.equal(sys.replicas.length, 1); assert.ok(sys.storage.data.used > 0);
  assert.ok(sys.checks.every((x) => x.detail && ['ok', 'warn', 'fail', 'off'].includes(x.state)));
  c.engine.up = false;
  assert.ok(await until(async () => (await a.get('/api/status')).body.engine.state === 'down'));
  assert.ok((await a.get('/api/overview')).body.attention.some((x) => x.kind === 'engine_down'));
  for (const range of ['7d', '30d']) assert.equal((await a.get('/api/overview?range=' + range)).status, 200);
  await c.stop();
});

test('rules of the engine itself have their own titles, not those of an old rule with a similar number', () => {
  assert.equal(ruleTitle('10000010'), 'System command in the input'); assert.equal(ruleTitle('10000012'), ruleTitle('932235'));
  assert.equal(ruleTitle('10010'), 'Search for administration pages'); assert.equal(ruleTitle('10000001'), '');
  for (const id of ['10000030', '10000034', '10000035', '10000037', '10000039', '10000040', '10000041', '10000042']) assert.ok(ruleTitle(id), id);
});

test('report: figures, coverage and controls that promise nothing', async () => {
  const c = await startConsole({ files: { ...logs([{ timestamp: at(HOUR) }, { timestamp: at(HOUR), host: 'lain.test', threat: 'xss', rule_id: '941100' }]), 'sites.json': [site(), site({ id: 's2', domain: 'lain.test', aliases: [], mode: 'monitor' })] } });
  const a = await c.login();
  const r = await whole(a, '/api/reports/summary');
  assert.equal(r.traffic.blocked, 2); assert.equal(r.by_day.length, 30); assert.equal(r.by_day.reduce((n, d) => n + d.blocked, 0), 2);
  assert.equal(r.coverage.length, 2);
  const state = Object.fromEntries(r.controls.map((x) => [x.id, x.state]));
  assert.equal(state.protection, 'partial'); assert.equal(state.encryption, 'todo'); assert.equal(state.logging, 'partial'); assert.equal(state.approval, 'todo'); assert.equal(state.changes, 'met');
  // A password alone is no second step, wherever the account lives.
  assert.equal(state.sign_in, 'todo'); assert.equal(r.controls.find((x) => x.id === 'sign_in').params.done, 0);
  const { secret } = (await a.post('/api/mfa/setup')).body; assert.equal((await a.post('/api/mfa/enable', { code: codeAt(secret, Math.floor(Date.now() / 1000 / STEP_SECONDS)) })).status, 200);
  assert.equal((await a.get('/api/reports/summary')).body.controls.find((x) => x.id === 'sign_in').state, 'met', 'with a second step it is in place');
  // The dates of the page are whole days here, the last one included.
  const here = localDate(Date.now()); const own = await whole(a, '/api/reports/summary?from=' + localDate(Date.now() - 6 * 24 * HOUR) + '&to=' + here);
  assert.equal(own.traffic.blocked, 2); assert.equal(own.by_day.length, 7); assert.equal(own.by_day[6].date, here);
  const one = await whole(a, '/api/reports/summary?site=s2');
  assert.equal(one.traffic.blocked, 1); assert.deepEqual(one.coverage.map((x) => x.domain), ['lain.test']);
  await c.stop();
});

test('deep security test: one-time key, attacks caught, ordinary requests pass, report kept and downloadable', async (t) => {
  const { ATTACKS, NORMAL } = require('../lib/selftest');
  const seen = []; let c;
  // A small stand-in for the WAF: it blocks a request whose text (headers, body and any
  // base64 inside it) carries a known attack marker, and lets everything else through.
  const decodeB64 = (hay) => (hay.match(/[A-Za-z0-9+/]{16,}={0,2}/g) || []).map((t) => { try { const d = Buffer.from(t, 'base64').toString('utf8'); return /^[\x09\x0a\x0d\x20-\x7e]*$/.test(d) ? d : ''; } catch (_) { return ''; } }).join(' ');
  const ATTACK = /union[\s/*]+select|'\s*or\s*'|'\s*or\s+\d|'\s*and\s+|;\s*drop\s+table|sleep\(|extractvalue|0x7e|information_schema|%27|waitfor\s+delay|xp_cmdshell|<script|on(error|load|toggle|focus|mouseover)\s*=|javascript:|<svg|<img\s|\.\.\/|%2e%2e|%c0%ae|\/etc\/passwd|etc%2fpasswd|%00|169\.254\.169\.254|metadata\.google|file:\/\/|127\.0\.0\.1:\d|gopher:\/\/|<!entity|<!doctype|system\s+"file|\$\{|#\{|\{\{|ndi:(ldap|dns)|\$ne|\$gt|\$where|\[\$ne\]|%0d%0a|rO0AB|O:\d+:"|;\s*cat\s|\|\s*id|\$\(cat|`uname|curl\s+http|<\?php/i;
  const data = await listen((req, res) => {
    let key = ''; try { key = (c.read('engine-settings.json').selftest || {}).key; } catch (_) { /* not yet */ }
    if (!key || req.headers['x-aerish-selftest'] !== key) { res.writeHead(403); return res.end('no'); }
    seen.push({ url: req.url, host: req.headers.host });
    let body = ''; req.on('data', (d) => { body += d; }); req.on('end', () => {
      const ua = String(req.headers['user-agent'] || '');
      const hay = req.method + ' ' + req.url + '\n' + Object.entries(req.headers).map(([k, v]) => k + ': ' + v).join('\n') + '\n' + body;
      const hit = /TRACK|DEBUG/.test(req.method) || /sqlmap|nikto|nuclei|nmap|masscan|wpscan|fuzz faster/i.test(ua) || ATTACK.test(hay) || ATTACK.test(decodeB64(hay));
      res.writeHead(200, { 'Content-Type': 'application/json' }); res.end(JSON.stringify(hit ? { action: 'blocked', status: 403, rule_id: '942100', threat: 'sql_injection', matched: '942100 ARGS:id' } : { action: 'allowed', status: 200 }));
    });
    return undefined;
  });
  t.after(() => { try { data.server.closeAllConnections(); } catch (_) { /* older node */ } data.server.close(); });
  c = await startConsole({ env: { WAF_DATA_URL: 'http://127.0.0.1:' + data.port }, files: { 'sites.json': [site()] } });
  const a = await c.login();
  assert.deepEqual((await a.get('/api/sites/s1/selftest')).body, { ok: true, results: [], history: [] });
  assert.equal((await a.get('/api/sites/s1/selftest/report?format=json')).status, 404, 'no report before a run');
  const r = await a.post('/api/sites/s1/selftest');
  assert.equal(r.status, 200, r.text);
  assert.equal(r.body.total, ATTACKS.length + NORMAL.length);
  assert.equal(r.body.summary.attacks, ATTACKS.length);
  assert.equal(r.body.summary.benign, NORMAL.length);
  assert.equal(r.body.summary.false_positives, 0, 'no ordinary request is blocked by the stand-in WAF');
  // The stand-in is a plain regex, not the real engine, so it catches far fewer than a real
  // WAF would (the live lab run is where accuracy is measured); here we only prove the verdict
  // pipeline carries a real block/allow through for the obvious families.
  assert.ok(r.body.summary.caught > 20, 'the pipeline carries block verdicts through: ' + r.body.summary.caught + '/' + r.body.summary.attacks);
  for (const cat of ['sqli', 'xss', 'traversal']) assert.ok(r.body.summary.by_category.find((x) => x.category === cat).caught > 0, cat + ' caught');
  assert.ok(seen.every((x) => x.url.startsWith('/__aerish-selftest/') && x.host === 'toko.test'));
  assert.equal(c.read('engine-settings.json').selftest, undefined, 'the key is gone afterwards');
  const kept = await a.get('/api/sites/s1/selftest');
  assert.equal(kept.body.total, ATTACKS.length + NORMAL.length); assert.equal(kept.body.history.length, 1);
  assert.equal((await a.get('/api/overview')).body.setup.steps.find((s) => s.id === 'selftest').done, true);
  // Both report downloads come back as attachments with the right body.
  const dj = await a.get('/api/sites/s1/selftest/report?format=json');
  assert.equal(dj.status, 200); assert.match(dj.headers['content-disposition'], /attachment; filename=.*\.json/); assert.ok(Array.isArray(dj.body.results) && dj.body.results.length);
  const dh = await a.get('/api/sites/s1/selftest/report?format=html');
  assert.equal(dh.status, 200); assert.match(dh.headers['content-type'], /text\/html/); assert.match(dh.text, /<!doctype html/i);
  assert.equal((await a.post('/api/sites/nope/selftest')).status, 404);
  data.server.close();
  const down = await a.post('/api/sites/s1/selftest');
  assert.equal(down.status, 502); assert.equal(down.body.code, 'engine_down');
  assert.equal(c.read('engine-settings.json').selftest, undefined);
  await c.stop();
});

test('tools: tests a server without becoming a port scanner', async () => {
  const app = await listen((req, res) => { res.writeHead(302, { Location: 'https://toko.test/', Server: 'nginx' }); res.end(); });
  const pair = selfSigned('toko.test');
  const secure = https.createServer({ cert: pair.cert, key: pair.key }, (req, res) => res.end('ok'));
  await new Promise((r) => secure.listen(0, '127.0.0.1', r));
  const c = await startConsole({ files: { 'sites.json': [site()] } });
  const a = await c.login(); const ask = (o) => a.post('/api/tools/test-origin', { scheme: 'http', host: '127.0.0.1', domain: 'toko.test', ...o });
  const plain = (await ask({ port: app.port })).body;
  assert.equal(plain.reachable, true); assert.equal(plain.status, 302); assert.equal(plain.server, 'nginx'); assert.match(plain.hint, /Choose https/);
  const tls = (await ask({ scheme: 'https', port: secure.address().port })).body;
  assert.equal(tls.reachable, true); assert.equal(tls.tls.valid, false); assert.deepEqual(tls.tls.names, ['toko.test']); assert.match(tls.hint, /not trusted/);
  const wrong = (await ask({ port: secure.address().port })).body; assert.equal(typeof wrong.hint, 'string');
  app.server.closeAllConnections(); app.server.close(); secure.close();
  const closed = (await ask({ port: app.port })).body; assert.equal(closed.reachable, false); assert.match(closed.hint, /nothing listens/);
  assert.equal((await ask({ host: 'a b', port: 80 })).status, 400);
  assert.equal((await ask({ port: 70000 })).status, 400);
  const engine = await ask({ port: c.engine.port }); assert.equal(engine.status, 400); assert.equal(engine.body.code, 'own');
  let last; for (let i = 0; i < 20; i += 1) last = await ask({ port: app.port });
  assert.equal(last.status, 429);
  assert.ok((await a.get('/api/audit?action=tools.test_origin')).text.includes('127.0.0.1'));
  await c.stop();
  const strict = await startConsole({ env: { ALLOW_PRIVATE_ORIGINS: 'false' } });
  const r = await (await strict.login()).post('/api/tools/test-origin', { scheme: 'http', host: '169.254.169.254', port: 80 });
  assert.equal(r.status, 400); assert.equal(r.body.code, 'forbidden');
  await strict.stop();
});

test('ClickHouse as source: values travel as parameters', async () => {
  const asked = [];
  const ch = await listen((req, res) => {
    let sql = ''; req.on('data', (d) => { sql += d; }); req.on('end', () => {
      asked.push({ sql, url: decodeURIComponent(req.url), auth: req.headers.authorization });
      const row = { ts: String(now - 60000), request_id: 'c'.repeat(16), host: 'toko.test', method: 'GET', path: '/x', client_ip: '203.0.113.9', client_country: 'ID', action: 'blocked', threat: 'none', rule_id: '942100', severity: 'critical', status_code: 403, waf_node: 'w' };
      const out = /max\(event_time\)/.test(sql) ? { last: String(now), n: '1' } : /GROUP BY hour, action/.test(sql) ? { hour: String(Math.floor(now / HOUR) * HOUR), action: 'blocked', threat: 'none', host: 'toko.test', rule_id: '942100', n: '7' } : /GROUP BY client_ip/.test(sql) ? { client_ip: '203.0.113.9', country: 'ID', n: '7' } : /uniq/.test(sql) ? { n: '1' } : /GROUP BY hour, host/.test(sql) ? { hour: String(Math.floor(now / HOUR) * HOUR), host: 'toko.test', n: '90', allowed: '80' } : /count\(\) AS n/.test(sql) ? { n: '3' } : row;
      res.end(JSON.stringify(out) + '\n');
    });
  });
  const c = await startConsole({ env: { SECURITY_LOG_DIR: '', CLICKHOUSE_URL: 'http://u:p@127.0.0.1:' + ch.port, CLICKHOUSE_DB: 'ingest' }, files: { 'sites.json': [site()] } });
  const a = await c.login();
  const evil = "x') OR 1=1 --";
  const list = (await a.get('/api/events?q=' + encodeURIComponent(evil))).body;
  assert.equal(list.source, 'clickhouse'); assert.equal(list.events[0].threat, 'waf'); assert.equal(list.facets.total, 7);
  assert.ok(asked.every((x) => !x.sql.includes('1=1')) && asked.some((x) => x.url.includes('param_q=x'))); assert.match(asked[0].auth, /^Basic /);
  const one = (await a.get('/api/events/' + list.events[0].id)).body;
  assert.equal(one.event.path, '/x'); assert.equal(one.related.same_path_24h, 3); assert.equal(one.can_except, true);
  // Error pages of the application are stored under the rule 950100: no attack in any figure, but to be found under their own kind.
  asked.length = 0; await a.get('/api/events?threat=app_error'); assert.ok(asked.some((x) => /threat IN \{threats:Array\(String\)\} AND rule_id != '950100' OR rule_id = '950100'\)/.test(x.sql)), asked.map((x) => x.sql).join('\n'));
  asked.length = 0; await a.get('/api/events?threat=disclosure'); assert.ok(asked.some((x) => /threat IN \{threats:Array\(String\)\} AND rule_id != '950100'\)/.test(x.sql)));
  asked.length = 0;
  assert.equal((await a.get('/api/overview')).body.traffic.requests, 90);
  const figures = asked.filter((x) => /GROUP BY hour, action/.test(x.sql)); assert.ok(figures.length && figures.every((x) => x.sql.includes("rule_id != '950100'")));
  ch.server.closeAllConnections(); ch.server.close();
  assert.ok(await until(async () => (await a.get('/api/events')).body.reason === 'database_unreachable'));
  await c.stop();
});

test('deep security test: an attack that was only recorded got through, unless the site only watches', async (t) => {
  const { ATTACKS } = require('../lib/selftest');
  const recorded = ATTACKS[0]; const passed = ATTACKS[1]; let c;
  const data = await listen((req, res) => {
    let key = ''; try { key = (c.read('engine-settings.json').selftest || {}).key; } catch (_) { /* not yet */ }
    if (!key || req.headers['x-aerish-selftest'] !== key) { res.writeHead(403); return res.end('no'); }
    let body = ''; req.on('data', (d) => { body += d; }); req.on('end', () => {
      const is = (p) => req.method === (p.send.method || 'GET') && req.url === '/__aerish-selftest' + (p.send.path || '/') && body === String(p.send.body || '');
      const isAttack = ATTACKS.some(is);
      const action = is(passed) || !isAttack ? 'allowed' : is(recorded) || req.headers.host === 'pantau.test' ? 'detected' : 'blocked';
      res.writeHead(200, { 'Content-Type': 'application/json' }); res.end(JSON.stringify({ action, status: action === 'blocked' ? 403 : 200, rule_id: action === 'allowed' ? '' : '942100' }));
    });
    return undefined;
  });
  t.after(() => { try { data.server.closeAllConnections(); } catch (_) { /* older node */ } data.server.close(); });
  c = await startConsole({ env: { WAF_DATA_URL: 'http://127.0.0.1:' + data.port }, files: { 'sites.json': [site({ mode: 'block' }), site({ id: 's2', domain: 'pantau.test', mode: 'monitor' })] } });
  const a = await c.login();
  const count = (r, id) => r.body.results.find((x) => x.id === id);

  const block = await a.post('/api/sites/s1/selftest'); const s = block.body.summary;
  assert.equal(block.status, 200, block.text);
  assert.equal(count(block, recorded.id).actual, 'detected'); assert.equal(count(block, recorded.id).leaked, true, 'recorded only is not stopped');
  assert.match(count(block, recorded.id).fix, /stricter level/); assert.ok(require('../lib/i18n').DICT.id[count(block, recorded.id).fix]);
  assert.doesNotMatch(count(block, passed.id).fix, /stricter level stops more/);
  assert.equal(count(block, passed.id).leaked, true);
  const attacks = (r, ...actual) => r.body.results.filter((x) => x.kind === 'attack' && actual.includes(x.actual)).length;
  assert.equal(s.leaked, attacks(block, 'allowed', 'detected')); assert.equal(s.no_answer, attacks(block, 'no_answer'));
  assert.equal(s.leaked_recorded, attacks(block, 'detected'));
  assert.ok(s.leaked_recorded >= 1); assert.equal(s.caught + s.leaked + s.no_answer, s.attacks); assert.ok(s.score < 100);
  assert.equal(s.by_category.reduce((n, x) => n + x.leaked, 0), s.leaked); assert.equal(s.by_category.reduce((n, x) => n + x.caught, 0), s.caught);
  const html = (await a.get('/api/sites/s1/selftest/report?format=html')).text;
  assert.match(html, /Recorded only/); assert.doesNotMatch(html, /attacks were blocked/);

  const watch = await a.post('/api/sites/s2/selftest');
  assert.equal(count(watch, recorded.id).leaked, false, 'a site that only watches does what it should');
  assert.equal(watch.body.summary.leaked_recorded, 0); assert.equal(watch.body.summary.leaked, attacks(watch, 'allowed'));
  await c.stop();
});

test('deep security test: no answer is neither caught nor got through, and the headline fits the mode', () => {
  const { summarize } = require('../lib/selftest'); const { reportHtml } = require('../lib/selftest-report');
  const r = (actual, leaked) => ({ kind: 'attack', category: 'sqli', severity: 'critical', title: 'SQL injection', actual, leaked });
  const results = [r('blocked', false), r('no_answer', false)]; const s = summarize(results);
  assert.deepEqual([s.caught, s.leaked, s.no_answer, s.score], [1, 0, 1, 50]);
  const page = (mode, list) => reportHtml('en', '', { domain: 'toko.test' }, { mode, policy: 'standard', ran_at: '', results: list, summary: summarize(list) });
  assert.match(page('block', results), /1 attacks got no answer/);
  assert.match(page('block', [r('blocked', false)]), /All 1 attacks were blocked/);
  assert.match(page('monitor', [r('detected', false)]), /All 1 attacks were recorded/);
});

test('every rule, threat, probe and control text has an Indonesian translation', () => {
  process.env.STORE = process.env.STORE || '/nonexistent/sites.json';
  const { DICT } = require('../lib/i18n');
  const { RULES, THREATS: TEXTS } = require('../lib/events/rule-texts');
  const { THREATS } = require('../lib/events/threats');
  const { ATTACKS, NORMAL } = require('../lib/selftest');
  const { TITLES } = require('../lib/report-controls'); const { GROUPS, KINDS } = require('../lib/events/rules');
  assert.equal(new Set(KINDS.flatMap((k) => k.rule_ids)).size, KINDS.flatMap((k) => k.rule_ids).length, 'every number belongs to one kind');
  assert.deepEqual(THREATS.filter((t) => !TEXTS[t]), [], 'a kind of event without an explanation');
  const all = [...RULES.flatMap((r) => r.slice(1)), ...Object.values(TEXTS).flat(), ...ATTACKS.concat(NORMAL).map((p) => p.title), ...Object.values(TITLES).map((t) => t[0]), ...GROUPS.map((g) => g[1])];
  assert.deepEqual([...new Set(all.filter((s) => !DICT.id[s]))], []);
});

test('every reason has a translation, and what the engine writes is understood', () => {
  const { REASONS, reasonOf } = require('../lib/events/reasons');
  const id = JSON.parse(require('node:fs').readFileSync(require('node:path').join(__dirname, '../i18n/id/rules.json'), 'utf8'));
  for (const [, key, , advice] of REASONS) { assert.ok(id[key], key); if (advice) assert.ok(id[advice], advice); }
  const iso = reasonOf('content iso in a file for .jpg');
  assert.deepEqual(iso.params, { type: 'iso', ext: 'jpg' });
  assert.match(reasonOf('plain text in a file for .jpg').key, /plain text/);
  assert.match(reasonOf('unknown content in a file for .pdf').key, /something else/);
  assert.match(reasonOf('content iso in a picture, sound or film').key, /picture, sound or film/);
  assert.equal(reasonOf('more than 10 requests in 1m0s on /login').params.n, '10');
  // Whatever the engine writes about an upload has its own sentence, and an advice that works:
  // exceptions are only for numbered rules.
  const source = ['uploadcheck.go', 'uploadencoded.go', 'uploadbeside.go'].map((f) => require('node:fs').readFileSync(require('node:path').join(__dirname, '../../../dev/coraza', f), 'utf8')).join('');
  const names = [...source.matchAll(/return "([a-z ]*(?:file name|second extension)[a-z ]*)"/g)].map((m) => m[1]);
  assert.ok(new Set(names).size >= 5, 'the reasons about names are found in the engine');
  for (const detail of [...names, 'content ooxml', 'extension .(other)', 'extension .csv', 'file without extension', 'program (exe)', 'archive (zip)', 'content zip in a file for .jpg', 'content iso in a picture, sound or film', 'extension of a program (.php)']) {
    const why = reasonOf(detail);
    assert.ok(why && why.advice, detail); assert.doesNotMatch(why.advice, /exception/);
  }
  assert.doesNotMatch(reasonOf('extension .(other)').key, /ext/); assert.equal(reasonOf('content ooxml').params.type, 'ooxml');
  for (const [problem, params] of [['query halaman is missing', { name: 'query halaman' }], ['body siswa[0].nis has the wrong type, expected string or null', { name: 'body siswa[0].nis', wanted: 'string or null' }],
    ['path id is smaller than 1', { name: 'path id', n: '1' }], ['body nilai is not larger than 0.5', { name: 'body nilai', n: '0.5' }], ['body nama is longer than 60 characters', { name: 'body nama', n: '60' }], ['body mapel has more than 3 entries', { name: 'body mapel', n: '3' }],
    ['body lahir is not a valid date', { name: 'body lahir', format: 'date' }], ['body is not valid JSON', { name: 'body' }], ['body has a type that is not in the description: text/plain', { type: 'text/plain' }], ['query utm_source is not in the description', { name: 'query utm_source' }],
    ['body takes too long to check', {}], ['body is compressed and cannot be checked', {}], ['body is larger than 4 MB and cannot be checked', {}], ['body has no type', {}], ['body fits none of the listed forms', { name: 'body' }], ['body x has a form that is not allowed', { name: 'body x' }]]) {
    const { name, ...rest } = params; const got = reasonOf('against the API description: ' + problem);
    assert.ok(got, problem); for (const [k, v] of Object.entries({ ...rest, ...(name ? { name } : {}) })) assert.equal(got.params[k], v, problem);
    const names = (got.key.match(/\{(\w+)\}/g) || []).map((x) => x.slice(1, -1)); assert.ok(names.every((n) => got.params[n]), problem);
  }
  assert.equal(reasonOf('something new'), null);
});

test('a private address has no country, whatever the log says', () => {
  const { countryOf } = require('../lib/events/event');
  const of = (ip, country) => countryOf({ ip, raw: { country } });
  for (const ip of ['192.168.1.5', '::ffff:192.168.1.5', '10.0.0.1', '172.18.0.1', '127.0.0.1']) { assert.equal(of(ip, 'AU'), '', ip); assert.equal(of(ip, undefined), '', ip); }
  assert.equal(of('203.0.113.9', 'ID'), 'ID'); assert.equal(of('172.32.0.1', 'US'), 'US'); assert.equal(of('8.8.8.8', undefined), 'US'); assert.equal(of('8.8.8.8', ''), '');
  for (const ip of ['::1', '::', 'fd00::1', 'fe80::1', 'ff02::1', '::ffff:c0a8:101']) { assert.equal(of(ip, 'AU'), '', ip); assert.equal(of(ip, undefined), '', ip); }
  assert.equal(of('2001:448a::1', undefined), 'ID'); assert.equal(of('2001:db8::1', 'SG'), 'SG');
});

test('the country of an IPv6 address: the same answers as the engine, here and in the traffic service', () => {
  const root = require('node:path').join(__dirname, '..', '..'); const read = (f) => require('node:fs').readFileSync(require('node:path').join(root, f));
  for (const f of ['geo6.js', 'data/ip-country-ipv4.csv.gz', 'data/ip-country-ipv6.csv.gz']) assert.ok(read('console/' + f).equals(read('dashboard/' + f)), f + ' differs');
  const here = require('../geoip').countryOf; const there = require('../../dashboard/geoip').countryForIp;
  for (const [ip, want] of Object.entries({ // as in geoip_test.go
    '2001:448a::1': 'ID', '2404:c0::1': 'ID', '2406:3000::1': 'SG', '2001:4860:4860::8888': 'US', '2001:200::': 'JP', '2001:1ff:ffff:ffff:ffff:ffff:ffff:ffff': '',
    '2001:470:24:94d::7a:ffff': 'JP', '2001:470:24:94d::7b:0': 'CN', '2001:470:24:94d::7b:ffff': 'CN', '2001:470:24:94d::7c:0': 'JP', '2001:470:24:94d::0.123.0.0': 'CN',
    '::ffff:8.8.8.8': 'US', '::ffff:808:808': 'US', '8.8.8.8': 'US', '103.10.66.1': 'ID', '2001:4860:4860::8888%eth0': 'US',
    '::': '', '::1': '', 'fd00::1': '', 'fe80::1': '', '192.168.1.5': '', '::ffff:c0a8:101': '', 'ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff': '', 'bukan alamat': '', '': '', '1::2::3': '' })) {
    assert.equal(here(ip), want, 'Console: ' + ip); assert.equal(there(ip), want, 'traffic service: ' + ip);
  }
});

test('ranges of IPv6 addresses: the search and the page of an event understand them', () => {
  const { ipAllowed } = require('../lib/net'); const { matcher } = require('../lib/events/filter');
  for (const [ip, list, want] of [
    ['2001:db8:5::9', ['2001:db8::/32'], true], ['2001:db9::1', ['2001:db8::/32'], false], ['2001:DB8:0:0::1', ['2001:db8::1'], true], ['2001:db8::1', [], false],
    ['203.0.113.9', ['203.0.113.0/24'], true], ['203.0.114.9', ['203.0.113.0/24', '203.0.114.9'], true], ['::ffff:203.0.113.9', ['203.0.113.0/24'], true], ['203.0.113.9', ['0.0.0.0/0'], true], ['2001:db8::1', ['0.0.0.0/0'], false], ['', ['203.0.113.0/24'], false], ['203.0.113.9', ['nonsense', null], false],
  ]) assert.equal(ipAllowed(ip, list), want, ip + ' in ' + list);
  const fits = (filter, ip) => matcher({ q: '', from: 0, to: 9, ip: filter })({ ts: 1, ip, path: '/', request_id: '' });
  assert.equal(fits('2001:db8::/32', '2001:db8:5::9'), true); assert.equal(fits('2001:db8::/32', '2001:db9::1'), false); assert.equal(fits('2001:db8::1', '2001:db8::1'), true); assert.equal(fits('203.0.113.0/30', '203.0.113.7'), false);
});
