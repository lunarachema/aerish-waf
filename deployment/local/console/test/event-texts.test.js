'use strict';
// Whatever the WAF can report has a title, an explanation and a way out in plain words, and what
// is no attack is never treated as one. The numbers and reasons are read from the engine itself.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { test } = require('node:test');
const { startConsole } = require('./helper');
const { until } = require('./stubs');
const { KINDS, explain, ruleTitle } = require('../lib/events/rules');
const { reasonOf, reasonsOf } = require('../lib/events/reasons');
const { ATTACKS, NO_ATTACK, THREATS } = require('../lib/events/threats');
const { DICT } = require('../lib/i18n');

const ROOT = path.join(__dirname, '../../..'); const ENGINE = path.join(ROOT, 'dev/coraza'); const WAF = path.join(ROOT, 'local/waf');
const go = (f) => fs.readFileSync(path.join(ENGINE, f), 'utf8');
const event = (o) => ({ threat: 'waf', rule_id: '', matched: [], detail: '', ...o });
const filled = (r) => { const names = [...r.key.matchAll(/\{(\w+)\}/g)].map((m) => m[1]); return DICT.id[r.key] && names.every((n) => r.params[n]); };

// Rules that say nolog only prepare something; they never name an event.
function ruleNumbers() {
  const found = new Map();
  for (const f of fs.readdirSync(WAF).filter((x) => x.endsWith('.conf'))) {
    // Rules that are delivered switched off count too: somebody may switch them on.
    const text = fs.readFileSync(path.join(WAF, f), 'utf8').replace(/^# \[OFF-BY-DEFAULT\] ?/gm, '').replace(/^\s*#.*$/gm, '').replace(/\\\n/g, ' ');
    for (const line of text.split('\n')) { const m = /\bid:'?(\d+)/.exec(line); if (m && !/\bnolog\b/.test(line)) found.set(m[1], f); }
  }
  for (const f of fs.readdirSync(ENGINE).filter((x) => x.endsWith('.go') && !x.endsWith('_test.go'))) {
    for (const line of go(f).split('\n')) {
      if (/^\s*\/\//.test(line) || /\bnolog\b/.test(line)) continue;
      for (const m of line.matchAll(/"id:(\d{5,9})\b/g)) found.set(m[1], f);
    }
  }
  for (const m of go('directives.go').matchAll(/\badd\(on\.\w+, (\d{5,9}),/g)) found.set(m[1], 'directives.go');
  for (const m of go('bodyscan.go').matchAll(/"(100000\d\d)"/g)) found.set(m[1], 'bodyscan.go');
  for (const m of go('crs_rce_variants.go').matchAll(/VariantID\s*=\s*"(\d+)"/g)) found.set(m[1], 'crs_rce_variants.go');
  return found;
}

test('every rule number of ours has a title, a text and a place in the list of kinds', () => {
  const all = ruleNumbers(); const listed = new Set(KINDS.flatMap((k) => k.rule_ids).map(String));
  for (const id of ['10000038', '10000030', '10000010', '10060', '10067', '10147', '10020', '10000042', '10000040', '10000043', '10000044', '10000045', '10000048']) assert.ok(all.has(id), 'the numbers are found in the files: ' + id);
  assert.ok(all.size >= 55, all.size + ' numbers found');
  assert.deepEqual([...all].filter(([id]) => !ruleTitle(id) || !listed.has(id)).map(([id, f]) => id + ' in ' + f), []);
  const group = (id) => KINDS.find((k) => k.rule_ids.includes(id)).group;
  assert.deepEqual([group(10147), group(10060), group(10064), group(10000038), group(10000043), group(10000044), group(10000045), group(10000046), group(10000047), group(10000048)], ['Database', 'Commands and programs', 'Commands and programs', 'How the request is built', 'Database', 'Scripts in pages', 'Database', ...Array(3).fill('Commands and programs')]);
  // The file of virtual patches can be newer than the Console.
  const next = explain(event({ threat: 'php', rule_id: '10099' })); assert.equal(next.title, 'Attack on a known hole'); assert.match(next.advice, /Update the software/); assert.ok(DICT.id[next.title] && DICT.id[next.text] && DICT.id[next.advice]);
  assert.match(explain(event({ threat: 'java', rule_id: '10060' })).advice, /Update the software/);
  for (const id of ['10059', '10100', '100600']) assert.equal(ruleTitle(id), '', id);
});

test('every kind of event has a name on the pages and in Indonesian', () => {
  const labels = fs.readFileSync(path.join(__dirname, '../public/js/labels.js'), 'utf8'); const list = /const THREATS = \{([\s\S]*?)\n\};/.exec(labels)[1];
  const names = Object.fromEntries([...list.matchAll(/(\w+): tx\('((?:[^'\\]|\\.)*)'\)/g)].map((m) => [m[1], m[2]]));
  assert.deepEqual(THREATS.filter((k) => !DICT.id[names[k]]), []);
  assert.deepEqual(/const NO_ATTACK = \[([^\]]*)\]/.exec(labels)[1].match(/\w+/g).sort(), [...NO_ATTACK].sort(), 'the pages leave out the same kinds');
  // The engine names its own kinds in these places only.
  const used = new Set(fs.readdirSync(ENGINE).filter((f) => f.endsWith('.go') && !f.endsWith('_test.go')).flatMap((f) => [...go(f).matchAll(/(?:threat: |refuse\(|Threat\s*= )"([a-z_]+)"/g)].map((m) => m[1])));
  assert.ok(used.has('jwt') && used.has('websocket') && used.has('ai_crawler') && used.has('overload'), [...used].join()); assert.deepEqual([...used].filter((k) => k !== 'none' && !THREATS.includes(k)), []);
});

test('the reasons of the engine for tokens, crawlers, GraphQL and WebSocket messages are understood', () => {
  const token = [...go('jwt.go').matchAll(/\{"[a-z_]+", "((?:the token|the algorithm|the signature|no key|more than|there are)[^"]+)"\}/g)].map((m) => m[1]);
  const socket = [...go('websocket.go').matchAll(/(?:return |socketProblem\()"([^"]*WebSocket[^"]*)"/g)].map((m) => m[1]).filter((s) => !/ $/.test(s));
  assert.ok(token.length >= 11 && socket.length >= 10, token.length + ' and ' + socket.length + ' reasons found');
  for (const detail of [...token, ...socket, 'a WebSocket message of more than 64 KB', 'user agent of the crawler gptbot']) {
    const r = reasonOf(detail); assert.ok(r && filled(r), detail);
    if (r.advice) { assert.ok(DICT.id[r.advice], r.advice); assert.doesNotMatch(r.advice, /exception/); }
  }
  const closed = ['graphql.go', 'graphqlupload.go'].flatMap((f) => [...go(f).matchAll(/closed = "([^"]+)"/g)].map((m) => m[1])).concat(/graphqlTooLarge = "([^"]+)"/.exec(go('graphql.go'))[1]);
  assert.ok(closed.length >= 8, closed.join());
  for (const c of closed) { const r = reasonsOf(event({ threat: 'graphql', detail: 'GraphQL: ' + c })); assert.equal(r.length, 1, c); assert.ok(filled(r[0]), c); }
  // Several limits at once: each of them is named, or raising the first one would not help.
  const more = explain(event({ threat: 'graphql', detail: 'GraphQL: a depth of 40 (limit 15), 1000 aliases (limit 15), 30 fields at the root (limit 20), 12 queries in one request (limit 10), a question about the schema' }));
  assert.deepEqual([more.text.params, more.also.length], [{ n: '40', limit: '15' }, 4]); assert.ok(more.also.every(filled)); assert.match(more.advice, /raise this limit/);
  assert.equal(explain(event({ threat: 'graphql', detail: 'GraphQL: more than 1000 operations, fragments or uses of them' })).also.length, 0);
  assert.match(explain(event({ threat: 'graphql', detail: 'GraphQL: the text cannot be read, a name is missing' })).text.key, /not valid GraphQL/);
});

test('an attack in a WebSocket message says so, and rules of the owner are named', () => {
  const x = explain(event({ threat: 'sql_injection', rule_id: '942100', detail: 'in a WebSocket message', matched: [{ rule_id: '942100', variable: 'ARGS:json.text' }] }));
  assert.equal(x.title, 'SQL in the input, confirmed by analysis'); assert.equal(x.also.length, 1); assert.match(x.also[0].key, /open WebSocket connection/);
  const own = explain(event({ threat: 'custom_rule', detail: 'country in RU and path prefix /admin (No visitors from there)' }));
  assert.deepEqual(own.text, { key: 'This rule of yours matched: {rule}', params: { rule: 'country in RU and path prefix /admin (No visitors from there)' } }); assert.match(own.advice, /Change or remove the rule/);
  // A rule that only records stands behind the reason of the block.
  const both = explain(event({ threat: 'jwt', detail: 'the token has expired; path prefix /api (watch the API)' }));
  assert.match(both.text.key, /has expired/); assert.deepEqual(both.also, [{ key: 'A rule of yours that only records matched too: {rule}', params: { rule: 'path prefix /api (watch the API)' } }]);
  assert.deepEqual(explain(event({ threat: 'xss', rule_id: '941100', detail: 'path equals /x' })).also[0].params, { rule: 'path equals /x' });
  // What this Console does not know yet is no rule of the owner.
  assert.deepEqual(explain(event({ threat: 'upload', detail: 'something new' })).also, []);
});

test('no exception for what is no attack, but the right setting; full load and maintenance count nowhere', async () => {
  const now = Date.now(); const at = (n) => new Date(now - n * 1000).toISOString();
  const line = (o, i) => JSON.stringify({ timestamp: at(60 - i), request_id: String(i).padStart(16, '0'), host: 'toko.test', method: 'POST', path: '/' + o.threat, client_ip: '203.0.113.9', country: 'ID', action: 'blocked', severity: 'warning', status_code: 403, waf_node: 'waf-1', ...o }) + '\n';
  const list = [{ threat: 'jwt', detail: 'the token has expired' }, { threat: 'graphql', detail: 'GraphQL: 40 aliases (limit 15)' }, { threat: 'ai_crawler', detail: 'user agent of the crawler gptbot' }, { threat: 'websocket', detail: 'a WebSocket message of more than 64 KB' },
    { threat: 'custom_rule', detail: 'path equals /x' }, { threat: 'overload' }, { threat: 'php', rule_id: '10063', matched_vars: '10063 MULTIPART_PART_HEADERS:file' }];
  const c = await startConsole({ files: { ['log/blocked-' + at(0).slice(0, 10) + '.jsonl']: list.map(line).join(''), 'sites.json': [{ id: 's1', domain: 'toko.test', aliases: [], origins: [{ scheme: 'http', host: '10.0.0.5', port: 80 }], mode: 'block', policy: 'standard', tls: 'off' }] } });
  const a = await c.login();
  const events = await until(async () => { const r = (await a.get('/api/events?range=7d')).body; return r.events.length === list.length && r.events; }); assert.ok(events);
  for (const e of events) {
    const d = (await a.get('/api/events/' + encodeURIComponent(e.id))).body;
    assert.equal(d.can_except, e.threat === 'php', e.threat); assert.equal(ATTACKS.has(e.threat), d.can_except);
    assert.ok(DICT.id[d.explain.title] && DICT.id[d.explain.advice], e.threat); if (e.threat !== 'php') assert.doesNotMatch(d.explain.advice, /exception/, e.threat);
  }
  await c.stop();
  const { createCounter } = require('../lib/alerts/traffic-watch'); const counter = createCounter();
  for (const threat of [...NO_ATTACK, 'jwt', 'xss']) counter.add({ timestamp: new Date(now).toISOString(), host: 'toko.test', action: 'blocked', threat, client_ip: '203.0.113.9' }, now);
  assert.deepEqual(counter.lastMinute(now).map((r) => [r.blocked, r.attacks]), [[2, 1]]);
});
