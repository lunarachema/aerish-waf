'use strict';
// What the engines say about settings that work only in part: collected from every engine, told
// once, in the language of the person, with the way to the place where it is changed.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { test } = require('node:test');
const { startConsole } = require('./helper');
const { until } = require('./stubs');
const { DICT } = require('../lib/i18n');

const PUBLIC = path.join(__dirname, '../public/js'); const ENGINE = path.join(__dirname, '../../../dev/coraza');
const read = (f) => fs.readFileSync(path.join(PUBLIC, f), 'utf8');
const site = (o = {}) => ({ id: 's1', domain: 'toko.test', aliases: [], origins: [{ scheme: 'http', host: '10.0.0.5', port: 80 }], mode: 'block', policy: 'standard', tls: 'off', created_at: new Date().toISOString(), updated_at: new Date().toISOString(), ...o });
const TYPO = { domain: 'toko.test', field: 'custom_rules[0].acton', message: 'The engine does not know this setting, so it does nothing. Did you mean action?' };
const RULE = { domain: 'lain.test', field: 'custom_rules[1].when[0].op', message: 'Unknown comparison: sama. This rule does nothing.' };

// The browser module with the texts of one language.
async function translator(lang = 'id') {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'aerish-texts-'));
  try {
    fs.writeFileSync(path.join(dir, 'dict.mjs'), 'export default ' + JSON.stringify(DICT[lang] || {}));
    fs.writeFileSync(path.join(dir, 'i18n.mjs'), read('i18n.js').replace("import('/assets/i18n/' + lang + '.js')", "import('./dict.mjs')").replace(/document\.documentElement\.lang/g, "'" + lang + "'"));
    return await import(path.join(dir, 'i18n.mjs'));
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
}

test('an explanation with values has its text in both languages', async () => {
  const said = { key: 'The query is nested {n} levels deep. You allow {limit}.', params: { n: '6', limit: '3' } };
  assert.equal((await translator('en')).tServer(said), 'The query is nested 6 levels deep. You allow 3.');
  assert.equal((await translator('id')).tServer(said), 'Kueri ini bertingkat 6 lapis. Batas Anda 3.');
  // An answer of the API carries the finished sentence too.
  assert.equal((await translator('en')).tServer({ error: 'Rule 7 was not found', key: 'Rule {id} was not found', params: { id: 7 } }), 'Rule 7 was not found');
});

test('the page System does not say that the WAF is gone while a part of it answers', () => {
  const page = read('page-system.js'); const names = page.slice(page.indexOf('const CHECKS = {'), page.indexOf('const TONE'));
  const name = new Function('t', 'tx', names + 'return checkName;')((k) => k, (k) => k);
  assert.equal(name({ id: 'engine', state: 'warn' }), 'Some WAF servers do not answer');
  assert.equal(name({ id: 'engine', state: 'fail' }), 'The WAF does not answer');
  assert.equal(name({ id: 'virtual_patches', state: 'off' }), 'No virtual patches');
});

test('several engines: every warning once, with the site, and who did not answer', () => {
  process.env.STORE = process.env.STORE || '/nonexistent/sites.json';
  const { engineWarnings } = require('../lib/engine-warnings');
  const pod = (node, o) => ({ address: '10.0.0.' + node, ok: true, error: null, status: { node: 'waf-' + node, config: { sha256: 'x', ...o } } });
  const patches = (o = {}) => ({ rules: [10060, 10061], sha256: 'a', loaded_at: '2026-12-29T00:00:00Z', last_error: '', ...o });
  const GEO = { domain: 'toko.test', field: 'geo_block', message: 'The country rule does nothing: the engine has no country data.' };
  const r = engineWarnings([pod(1, { warnings: [TYPO, GEO], warnings_total: 2, virtual_patches: patches() }), pod(2, { warnings: [TYPO], warnings_total: 1, virtual_patches: patches({ sha256: 'b', last_error: 'aerish-vpatch.conf: rule 9: no' }) }), { address: '10.0.0.3', ok: false, status: null, error: 'away' }]);
  assert.deepEqual(r.list.map((w) => [w.field, w.only_on]), [['custom_rules[0].acton', []], ['geo_block', ['waf-1']]]);
  assert.deepEqual([r.total, r.asked, r.answered, r.patches.differ, r.patches.rules, r.patches.error], [2, 3, 2, true, [10060, 10061], 'aerish-vpatch.conf: rule 9: no']);
  // An older engine says nothing about warnings, and that is no reason to name the others.
  assert.deepEqual(engineWarnings([pod(1, { warnings: [TYPO] }), pod(2, {})]).list[0].only_on, []);
  assert.deepEqual(engineWarnings([]), { list: [], total: 0, patches: null, asked: 0, answered: 0 });
  // A lot of warnings, or nonsense, does no harm.
  const many = engineWarnings([pod(1, { warnings: Array.from({ length: 5000 }, (_, i) => ({ ...TYPO, field: 'x' + i })).concat([null, 5, {}]), warnings_total: 5000 })]); assert.deepEqual([many.list.length, many.total], [200, 5000]);
  assert.equal(engineWarnings([pod(1, { warnings: [{ ...TYPO, domain: 'dari-ingress.test' }], ingress: { sites: 1 } })]).list[0].ingress, true);
});

test('System and overview tell the warnings and what is wrong with the virtual patches', async () => {
  const c = await startConsole({ files: { 'sites.json': [site(), site({ id: 's2', domain: 'lain.test' })] } });
  const a = await c.login(); const plain = c.engine.status; let extra = {};
  c.engine.status = (sha) => { const s = plain(sha); Object.assign(s.config, extra); return s; };
  const get = (want) => until(async () => { const s = (await a.get('/api/system')).body; const o = (await a.get('/api/overview')).body; return want(s, o) && { s, o }; }, 15000);
  const ids = (s) => Object.fromEntries(s.checks.map((x) => [x.id, x.state]));
  // An engine from before these lists: no check, no item.
  let r = await get(() => true); assert.equal(ids(r.s).settings_warnings, undefined); assert.equal(ids(r.s).virtual_patches, undefined);
  extra = { warnings: [TYPO], warnings_total: 1, virtual_patches: { rules: [10060, 10061], sha256: 'a', loaded_at: '2026-12-29T00:00:00Z', last_error: '' } };
  r = await get((s, o) => ids(s).settings_warnings && o.attention.some((x) => x.kind === 'setting_warning')); assert.ok(r);
  assert.deepEqual(r.s.warnings.list, [{ ...TYPO, site_id: 's1', ingress: false, only_on: [] }]); assert.equal(ids(r.s).virtual_patches, 'ok');
  assert.equal(r.o.attention.find((x) => x.kind === 'setting_warning').href, '/sites/s1');
  extra = { warnings: [TYPO, RULE], warnings_total: 2, virtual_patches: { rules: [], sha256: '', loaded_at: null, last_error: 'aerish-vpatch.conf: rule 10999: the number has to be from 10060 to 10099. No virtual patches are in use.' } };
  r = await get((s, o) => ids(s).virtual_patches === 'warn' && o.attention.some((x) => x.kind === 'settings_warnings')); assert.ok(r);
  const item = r.o.attention.find((x) => x.kind === 'settings_warnings'); assert.deepEqual([item.params.n, item.params.sites, item.href], [2, 'toko.test, lain.test', '/system']);
  assert.ok(r.o.attention.some((x) => x.kind === 'virtual_patches')); assert.match(r.s.checks.find((x) => x.id === 'virtual_patches').detail, /10999/);
  await c.stop();
});

test('an emergency setting of the engine is told everywhere instead of what the sites say', async () => {
  const { engineOverride } = require('../lib/engine-warnings'); const pod = (config) => ({ ok: true, status: { config } });
  assert.equal(engineOverride([pod({}), { ok: false, status: null }]), null);
  // Of several engines the one that protects least counts. A wrong word forces nothing.
  assert.equal(engineOverride([pod({ engine_override: 'On' }), pod({ engine_override: 'DetectionOnly' })]).mode, 'monitor');
  assert.deepEqual([engineOverride([pod({ engine_override_unknown: 'DetectOnly' })])].map((o) => [o.mode, o.word]), [[null, 'DetectOnly']]);

  const c = await startConsole({ env: { AERISH_CLI: './aerish' }, files: { 'sites.json': [site(), site({ id: 's2', domain: 'lain.test', mode: 'monitor' })] } });
  const a = await c.login(); const plain = c.engine.status; let word = '';
  c.engine.status = (sha) => { const s = plain(sha); if (word) s.config.engine_override = word; return s; };
  const get = (want) => until(async () => {
    const [st, o, sys, list, rep] = (await Promise.all(['/api/status', '/api/overview', '/api/system', '/api/sites', '/api/reports/summary'].map((u) => a.get(u)))).map((r) => r.body);
    const r = { override: st.override && st.override.mode, page: o.posture.override && o.posture.override.mode, blocking: o.posture.blocking, check: (sys.checks.find((x) => x.id === 'engine_override') || {}).state, now: list.sites.map((s) => s.mode_now), own: list.sites.map((s) => s.mode), state: list.sites.map((s) => s.summary.state), report: rep.coverage.map((x) => x.mode), control: rep.controls.find((x) => x.id === 'protection').state, text: st.override && st.override.text };
    return want(r) && r;
  }, 15000);
  assert.deepEqual(await get(() => true), { override: null, page: null, blocking: 1, check: undefined, now: ['block', 'monitor'], own: ['block', 'monitor'], state: ['blocking', 'monitoring'], report: ['block', 'monitor'], control: 'partial', text: null });
  word = 'DetectionOnly';
  const r = await get((x) => x.override === 'monitor' && x.page && x.check && x.now[0] === 'monitor'); assert.ok(r, 'nothing says that no site blocks');
  assert.deepEqual([r.blocking, r.check, r.now, r.own, r.state, r.report, r.control], [0, 'fail', ['monitor', 'monitor'], ['block', 'monitor'], ['monitoring', 'monitoring'], ['monitor', 'monitor'], 'todo']);
  assert.equal(r.text.params.command, './aerish start');
  // What a program sends back as it came does not change the site.
  const one = (await a.get('/api/sites/s1')).body.site; { const r2 = await a.put('/api/sites/s1', one); assert.equal(r2.status, 200, r2.text); } assert.equal((await a.get('/api/sites/s1')).body.site.mode, 'block');
  await c.stop();
});

test('the warnings of the engine are translated, sentence by sentence, and unknown ones stay in English', async () => {
  const { tServer } = await translator();
  assert.equal(tServer(TYPO.message), 'WAF tidak mengenal pengaturan ini, jadi tidak ada pengaruhnya. Maksud Anda action?');
  assert.equal(tServer(RULE.message), 'Perbandingan tidak dikenal: sama. Aturan ini tidak berfungsi.');
  assert.equal(tServer('Something new happened here. This rule does nothing.'), 'Something new happened here. Aturan ini tidak berfungsi.');
  assert.equal(tServer('Something new happened here. And it is large.'), 'Something new happened here. And it is large.');
  assert.match(tServer('The expression does not work: error parsing regexp: missing closing ): `(` This rule does nothing.'), /^Polanya tidak bisa dipakai: .* Aturan ini tidak berfungsi\.$/);
  assert.match(tServer('900 is too large, 300 is used.'), /yang dipakai 300/);
  // A second sentence that begins with a number.
  assert.equal(tServer('900000 is not between 1 and 65536. 64 is used.'), '900000 tidak berada di antara 1 dan 65536. Yang dipakai: 64.');
  assert.equal(tServer('-1 is not between 0 and 86400 seconds. 3600 is used.'), '-1 tidak berada di antara 0 dan 86400 detik. Yang dipakai: 3600.');
  assert.equal(tServer('Not a size from 1 to 1024 KB: 9999. 64 is used.'), 'Bukan ukuran dari 1 sampai 1024 KB: 9999. Yang dipakai: 64.');
  // A sentence inside a sentence, also when the answer brings the values one by one.
  const inner = 'The bucket is full. Make room, or keep fewer copies. Answer of the storage: HTTP 507 XMinioStorageFull Storage is full.'; const said = 'Bucket penuh. Kosongkan sebagian, atau simpan lebih sedikit salinan. Jawaban penyimpanan: HTTP 507 XMinioStorageFull Storage is full.';
  assert.equal(tServer(inner), said);
  assert.equal(tServer('The last copy did not reach the storage outside this server: ' + inner), 'Salinan terakhir tidak sampai ke penyimpanan di luar server ini: ' + said);
  assert.equal(tServer({ key: 'The last copy did not reach the storage outside this server: {error}', params: { error: inner } }), 'Salinan terakhir tidak sampai ke penyimpanan di luar server ini: ' + said);
  // Every fixed part of a warning in the engine is part of a text that has a translation.
  const keys = Object.keys(DICT.id); const missing = []; let seen = 0;
  for (const f of fs.readdirSync(ENGINE).filter((x) => x.endsWith('.go') && !x.endsWith('_test.go'))) {
    for (const line of fs.readFileSync(path.join(ENGINE, f), 'utf8').split('\n')) {
      if (/^\s*\/\//.test(line) || !/(?:\b(?:report|fail|at|c\.report)\(|\)\(|report\.at\(.*\)\()/.test(line)) continue;
      for (const m of line.matchAll(/"((?:[^"\\]|\\.)*)"/g)) {
        for (const part of m[1].replace(/\\(.)/g, '$1').split(/%[dqsv]|%\.\d+s/)) {
          for (const sentence of part.split(/(?<=[.?!]) (?=[A-Z])/)) {
            const s = sentence.trim(); if (!/[A-Za-z]{2,} [a-z]+ [a-z]+/.test(s)) continue;
            seen += 1; if (!keys.some((k) => k.includes(s))) missing.push(f + ': ' + s);
          }
        }
      }
    }
  }
  assert.ok(seen > 90, seen + ' texts found'); assert.deepEqual([...new Set(missing)], [], 'add them to i18n/id/engine.json');
});

test('a warning leads to the topic that holds the setting', () => {
  const topics = [...read('page-site.js').matchAll(/^import (?:\w+)(?:, \{[^}]*\})? from '\.\/site\/(\w+)\.js'/gm)].map((m) => m[1]).filter((n) => /export default \{[\s\S]*?fields: \[\s*'/.test(read('site/' + n + '.js')));
  const known = /const TOPICS = \[([^\]]*)\]/.exec(read('setting-place.js'))[1].match(/\w+/g);
  assert.deepEqual(topics.filter((n) => !known.includes(n)), [], 'add the topic to TOPICS in public/js/setting-place.js');
});

test('every page imports what it uses', () => {
  // A name that is only missing when something went wrong, for example after a failed backup,
  // leaves an empty page just then.
  const names = ['ui.js', 'forms.js', 'labels.js', 'charts.js'].flatMap((f) => [...read(f).matchAll(/^export (?:async )?(?:const|function|class) (\w+)/gm)].map((m) => m[1]).concat([...read(f).matchAll(/^export \{([^}]*)\}/gm)].flatMap((m) => m[1].split(',').map((x) => x.trim()))));
  const bad = [];
  for (const f of fs.readdirSync(PUBLIC, { recursive: true }).filter((x) => x.endsWith('.js') && !['ui.js', 'forms.js', 'i18n.js'].includes(x))) {
    const s = read(f); const code = s.replace(/^import [\s\S]*?;$/gm, '').replace(/'(?:[^'\\\n]|\\.)*'/g, "''").replace(/\/\/.*$/gm, '');
    const imported = new Set([...s.matchAll(/^import (?:\w+(?:, )?)?(?:\{([^}]*)\})?/gm)].flatMap((m) => (m[1] || '').split(',').map((x) => x.trim().split(' as ').pop())));
    for (const n of new Set(names)) if (new RegExp('(?<![\\w$.])' + n.replace(/\$/g, '\\$') + '\\(').test(code) && !imported.has(n) && !new RegExp('(?:const|let|function|class)\\s+' + n + '\\b|[({,]\\s*' + n + '\\b\\s*(?:[=,)}]|$)', 'm').test(code)) bad.push(f + ': ' + n);
  }
  assert.deepEqual(bad, []);
});
