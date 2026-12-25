'use strict';
// Values are stored as typed, so the generated nginx and ModSecurity files must keep them
// inside their quotes. There is no nginx on the test computer: parse() below follows the
// quoting rules of ngx_conf_read_token and is checked first on its own.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { test } = require('node:test');

const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'aerish-nginx-'));
process.on('exit', () => fs.rmSync(dir, { recursive: true, force: true }));
for (const [k, d] of [['MODSEC_DIR', 'modsec'], ['CERTS_DIR', 'certs'], ['SITES_DIR', 'sites']]) { process.env[k] = path.join(dir, d); fs.mkdirSync(process.env[k]); }
Object.assign(process.env, { WAF_ENGINE: 'nginx', STORE: path.join(dir, 'sites.json'), PATH: '/nonexistent' });
const { buildConf, writeExclusions } = require('../lib/nginx-conf');
const { validatePayload } = require('../lib/policy');

// -> [[token, ...], children | null] per directive. Throws on a broken file.
function parse(text) {
  let i = 0;
  const block = (inner) => {
    const out = []; let words = [];
    for (;;) {
      while (/\s/.test(text[i] || '')) i += 1;
      const ch = text[i];
      if (ch === undefined) { if (inner || words.length) throw new Error('ends in the middle'); return out; }
      if (ch === '#') { while (text[i] !== undefined && text[i] !== '\n') i += 1; continue; }
      if (ch === ';') { i += 1; if (!words.length) throw new Error('empty directive'); out.push([words, null]); words = []; continue; }
      if (ch === '{') { i += 1; out.push([words, block(true)]); words = []; continue; }
      if (ch === '}') { i += 1; if (!inner || words.length) throw new Error('unexpected }'); return out; }
      let w = '';
      if (ch === '"' || ch === "'") {
        for (i += 1; text[i] !== ch; i += 1) { if (text[i] === undefined) throw new Error('quote not closed'); if (text[i] === '\\' && /["'\\]/.test(text[i + 1])) i += 1; w += text[i]; }
        i += 1; if (!/[\s;{)]/.test(text[i] || ' ')) throw new Error('text after a quote: ' + text.slice(i, i + 20));
      } else for (; text[i] !== undefined && (!/[\s;{]/.test(text[i]) || (text[i] === '{' && text[i - 1] === '$')); i += 1) { if (text[i] === '\\') { w += text[i]; i += 1; } w += text[i]; }
      words.push(w);
    }
  };
  return block(false);
}
const flat = (tree) => tree.flatMap(([w, kids]) => [w, ...(kids ? flat(kids) : [])]);

test('the parser of this test understands nginx quoting', () => {
  assert.deepEqual(flat(parse('a "x\\"; b" c; # d;\nl { if ($u ~ "\\\\d{2}") { return 403; } }')), [['a', 'x"; b', 'c'], ['l'], ['if', '($u', '~', '\\d{2}', ')'], ['return', '403']]);
  assert.throws(() => parse('a "x;')); assert.throws(() => parse('a "x"y;')); assert.throws(() => parse('a; }'));
});

const EVIL = ['x"; return 200 "pwned"; #', "x'; } server { listen 81; } #", 'x\\', 'x\\"; pwned;', '$http_cookie ${pwned} $', '`x` ; } pwned {'];
const site = (extra) => ({ domain: 'a.test', tls: 'off', mode: 'block', origins: [{ scheme: 'http', host: '192.0.2.1', port: '80' }], ...extra });
const shape = (tree) => tree.map(([w, kids]) => [w[0], kids && shape(kids)]);

test('no setting can leave its quotes in the nginx files', async () => {
  const places = {
    'path exact': (v) => ({ path_rules: [{ path: '/' + v, match: 'exact' }] }), 'path regex': (v) => ({ path_rules: [{ path: v, match: 'regex' }] }),
    'bypass path': (v) => ({ bypass_rules: [{ path: '/' + v }] }), 'bypass reason': (v) => ({ bypass_rules: [{ path: '/x', reason: v }] }),
    'rule text': (v) => ({ custom_rules: [{ field: 'uri', op: 'equals', value: v }] }), 'rule expression': (v) => ({ custom_rules: [{ field: 'uri', op: 'regex', value: v }] }),
    'rule name': (v) => ({ custom_rules: [{ field: 'header', name: v, value: 'x' }] }), 'rule description': (v) => ({ custom_rules: [{ field: 'uri', value: 'x', description: v }] }),
    csp: (v) => ({ security_headers: { csp: v } }), permissions: (v) => ({ security_headers: { permissions_policy: 'camera=("' + v + '")' } }), referrer: (v) => ({ security_headers: { referrer_policy: v } }),
    'limit name': (v) => ({ rate_limit: { enabled: true, rate: 5, key: 'cookie', name: v } }), 'auth header': (v) => ({ api_security: { require_auth: { enabled: true, header: v } } }),
    'api path': (v) => ({ api_security: { openapi: { enabled: true, spec: JSON.stringify({ paths: { ['/' + v]: { get: {} } } }) } } }), 'api rule': (v) => ({ api_security: { openapi: { enabled: true, rules: [{ method: 'GET', pathRegex: v }] } } }),
    'exception reason': (v) => ({ rule_exceptions: [{ rule_id: 942100, reason: v, ticket: v, owner: v }] }), 'origin host': (v) => ({ origins: [{ scheme: 'http', host: v, port: '80' }] }), 'server name': (v) => ({ aliases: [v] }),
  };
  let written = 0; let refused = 0;
  for (const [name, make] of Object.entries(places)) {
    let ok; try { ok = await validatePayload(site(make('biasa'))); } catch (_) { ok = null; }
    const want = ok && JSON.stringify(shape(parse(buildConf(ok))));
    for (const v of EVIL) {
      let s; try { s = await validatePayload(site(make(v))); } catch (e) { assert.equal(e.status, 400, e.stack); refused += 1; continue; }
      const conf = buildConf(s); written += 1;
      let tree; assert.doesNotThrow(() => { tree = parse(conf); }, name + ': ' + v + '\n' + conf.split('\n').filter((l) => /pwned|x\\/.test(l)).join('\n'));
      assert.ok(!flat(tree).some((w) => /pwned/.test(w[0]) || (w[0] === 'listen' && w[1] === '81')), name + ': ' + v);
      if (want) assert.equal(JSON.stringify(shape(tree)), want, name + ' changed the structure: ' + v);
    }
  }
  assert.ok(written > 40, written + ' written, ' + refused + ' refused');
});

test('nginx receives the value as it was typed, also with a dollar sign and backslashes', async () => {
  const conf = parse(buildConf(await validatePayload(site({
    custom_rules: [{ field: 'uri', op: 'regex', value: '^/a\\d+"\\.pdf$' }, { field: 'uri', op: 'equals', value: '/$harga' }],
    security_headers: { csp: 'script-src "a$b"' }, path_rules: [{ path: '^/b\\w{2}$', match: 'regex' }],
  })))); const words = flat(conf);
  assert.ok(words.some((w) => w[0] === 'if' && w[3] === '^/a\\d+"\\.pdf$')); assert.ok(words.some((w) => w[0] === 'location' && w[2] === '^/b\\w{2}$'));
  assert.ok(words.some((w) => w[0] === 'if' && w[3] === '/${aerish_dollar_a_test}harga')); assert.ok(words.some((w) => w[1] === 'Content-Security-Policy' && w[2] === 'script-src "a${aerish_dollar_a_test}b"'));
  assert.ok(words.some((w) => w[0] === 'geo' && w[1] === '$aerish_dollar_a_test'));
});

test('ModSecurity files: own patterns and labels stay inside their quotes', async () => {
  const custom = [{ name: 'a\',deny,msg:\'"x', pattern: 'MRN-\\d{6}"\\"' }, ...Array.from({ length: 20 }, (_, i) => ({ name: 'n' + i, pattern: 'x' + i }))];
  const s = await validatePayload(site({ dlp: { enabled: true, mode: 'block', detectors: { nik: true, custom } }, rule_exceptions: [{ rule_id: 942100, reason: 'x"\\' }] }));
  writeExclusions([s]);
  const lines = fs.readFileSync(path.join(process.env.MODSEC_DIR, 'dlp.conf'), 'utf8').split('\n').filter((l) => l.startsWith('SecRule'));
  assert.equal(lines.length, 23, 'one gate and every pattern');
  for (const l of lines) { assert.match(l, /^SecRule \S+ "(?:[^"\\]|\\.)*" "[^"]*"$/); assert.equal((l.match(/'/g) || []).length % 2, 0); }
  const own = lines.find((l) => l.includes('MRN')); assert.ok(own.includes('@rx MRN-\\d{6}\\x22\\x22"'), own); assert.equal((own.match(/deny/g) || []).length, 2);
  assert.match(own, /msg:'Aerish DLP: Custom: a deny msg:/);
});
