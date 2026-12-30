'use strict';
// Certificates over DNS: which arguments and which environment lego gets, that the keys show up
// nowhere else, names with *, renewal, and what happens when the DNS does not work. lego is a
// stub that writes down its arguments and its environment.
const assert = require('node:assert/strict');
const { spawn } = require('node:child_process');
const crypto = require('node:crypto');
const fs = require('node:fs');
const http = require('node:http');
const path = require('node:path');
const zlib = require('node:zlib');
const { after, before, test } = require('node:test');
const { startConsole } = require('./helper');
const { makeCa, startDns, until } = require('./stubs');

const HERE = '203.0.113.1'; const LE = 'https://acme-v02.api.letsencrypt.org/directory'; const TOKEN = 'token/Rahasia+Cloud=9';
const site = (domain, extra) => ({ id: crypto.randomUUID(), domain, origins: [{ scheme: 'http', host: '10.0.0.1', port: '80', addr: '10.0.0.1:80' }], policy: 'standard', mode: 'monitor', tls: 'automatic', aliases: [], ...extra });
let dns; let ca;
before(async () => { dns = await startDns(); ca = makeCa(); }); after(async () => { await dns.stop(); ca.stop(); });
const fp = (pem) => new crypto.X509Certificate(pem).fingerprint256;

// lego over DNS answers with dns.crt or fails with dns.fail; over port 80 with http.crt or http.fail.
function stub(dir) {
  const home = path.join(dir, 'lego'); fs.mkdirSync(home, { recursive: true }); const f = (n) => path.join(home, n);
  fs.writeFileSync(path.join(dir, 'bin/lego'), `#!/bin/sh
if [ "$1" = dnshelp ]; then
  case "$3" in cloudflare) printf 'Credentials:\\n  - "CF_DNS_API_TOKEN":  API token\\n';; httpreq) printf 'Credentials:\\n  - "HTTPREQ_ENDPOINT":  x\\n  - "HTTPREQ_PASSWORD":  x\\n';; infoblox) printf 'Credentials:\\n  - "INFOBLOX_HOST":  x\\n';; *) echo "ERROR \\"$3\\" is not yet supported" >&2; exit 1;; esac
  exit 0
fi
n=$(ls "${home}" | grep -c '^env-'); env > "${home}/env-$n"; echo "$*" >> "${home}/calls"
how=http; while [ $# -gt 0 ]; do case "$1" in --path) p="$2";; --dns) how=dns;; --domains) [ -z "$d" ] && d=$(echo "$2" | sed 's/^\\*/_/');; esac; shift; done
if [ -f "${home}/$how.fail" ]; then cat "${home}/$how.fail" >&2; exit 1; fi
mkdir -p "$p/certificates"; cp "${home}/$how.crt" "$p/certificates/$d.crt"; cp "${home}/$how.key" "$p/certificates/$d.key"
`, { mode: 0o755 });
  return {
    next(how, pair) { fs.rmSync(f(how + '.fail'), { force: true }); fs.writeFileSync(f(how + '.crt'), pair.cert); fs.writeFileSync(f(how + '.key'), pair.key); }, fail(how, text) { fs.writeFileSync(f(how + '.fail'), text); },
    calls() { try { return fs.readFileSync(f('calls'), 'utf8').trim().split('\n'); } catch (_) { return []; } },
    env: (n) => Object.fromEntries(fs.readFileSync(f('env-' + n), 'utf8').trim().split('\n').map((l) => [l.slice(0, l.indexOf('=')), l.slice(l.indexOf('=') + 1)])),
  };
}
async function start({ sites = [], files = {}, env = {} } = {}) {
  const c = await startConsole({ files: { 'sites.json': sites, ...files }, env: { DNS_CHECK_SERVERS: dns.address, WAF_PUBLIC_IP: HERE, ACME_EMAIL: 'it@klinik.test', ACME_ENABLED: 'true', ACME_DIRECTORY: LE, NODE_EXTRA_CA_CERTS: ca.file, CERT_SCAN_DELAY_MS: '86400000', CERT_SCAN_INTERVAL_MS: '86400000', ...env } });
  c.lego = stub(c.dir); c.live = (d) => { try { return fp(fs.readFileSync(c.file('certs/' + d + '/fullchain.pem'), 'utf8')); } catch (_) { return ''; } };
  c.scan = () => new Promise((resolve) => { const p = spawn(process.execPath, ['server.js', '--renew-due'], { cwd: path.join(__dirname, '..'), env: { PATH: process.env.PATH, STORE: c.file('sites.json') } }); p.on('exit', resolve); });
  return c;
}
const CF = { provider: 'cloudflare', values: { CF_DNS_API_TOKEN: TOKEN } };
const bundle = (c, a) => new Promise((resolve) => { http.get({ host: '127.0.0.1', port: c.port, path: '/api/support/bundle', headers: { Cookie: a.cookie() } }, (r) => { const p = []; r.on('data', (d) => p.push(d)); r.on('end', () => resolve(zlib.gunzipSync(Buffer.concat(p)).toString())); }); });

test('over DNS: a name with * and one that does not lead here, the keys only in the environment of lego', async () => {
  const s = site('toko.test', { aliases: ['www.toko.test', '*.toko.test', 'toko.lain.test', '10.1.2.3'] }); const c = await start({ sites: [s] });
  try {
    const a = await c.login(); const pair = ca.issue(['toko.test', '*.toko.test', 'toko.lain.test'], 90); c.lego.next('dns', pair);
    assert.equal(await c.scan(), 0); assert.deepEqual(c.lego.calls(), [], 'without a provider it waits for the name');
    const put = await a.put('/api/certificates/dns', CF); assert.equal(put.status, 200, put.text); assert.deepEqual([put.body.settings.provider, put.body.settings.set, put.body.settings.values], ['cloudflare', ['CF_DNS_API_TOKEN'], { CF_DNS_API_TOKEN: '' }]);
    assert.ok(await until(() => c.live('toko.test') === fp(pair.cert), 15000), c.output); // by itself, soon after saving
    assert.equal(c.lego.calls().length, 1); const args = c.lego.calls()[0];
    // www.toko.test is part of *.toko.test: the authority refuses both together. An address never gets in.
    assert.match(args, / --dns cloudflare --domains toko\.test --domains \*\.toko\.test --domains toko\.lain\.test$/); assert.doesNotMatch(args, /--http/);
    const env = c.lego.env(0); assert.equal(env.CF_DNS_API_TOKEN, TOKEN);
    for (const k of ['CONSOLE_SECRET', 'CONSOLE_PASSWORD', 'STORE', 'WAF_CONTROL_URL']) assert.equal(env[k], undefined, k + ' is no business of lego');
    const seen = (await a.get('/api/certificates')).body.certificates[0]; assert.deepEqual([seen.names.includes('*.toko.test'), seen.uncovered_names, seen.renewal.via, seen.renewal.dns_error], [true, ['10.1.2.3'], 'dns', null]);
    // Renewal goes the same way.
    const old = ca.issue(['toko.test', '*.toko.test', 'toko.lain.test'], 10); for (const [n, v] of [['fullchain.pem', old.cert], ['privkey.pem', old.key]]) fs.writeFileSync(c.file('certs/toko.test/' + n), v);
    const st = c.read('certificates.json'); st.sites['toko.test'].fingerprint = fp(old.cert); const next = ca.issue(['toko.test', '*.toko.test', 'toko.lain.test'], 90); c.lego.next('dns', next);
    await c.restart(() => fs.writeFileSync(c.file('certificates.json'), JSON.stringify(st))); assert.equal(await c.scan(), 0); assert.equal(c.live('toko.test'), fp(next.cert)); assert.match(c.lego.calls()[1], /--dns cloudflare/);
    // The key: nowhere but in its own file.
    const b = await c.login();
    for (const t of [put.text, (await b.get('/api/certificates')).text, (await b.get('/api/certificates/dns')).text, (await b.get('/api/backup/export')).text, (await b.get('/api/audit?limit=100')).text, await bundle(c, b), c.lego.calls().join(' '), c.output, JSON.stringify(c.read('certificates.json'))]) assert.ok(!t.includes(TOKEN) && !t.includes(encodeURIComponent(TOKEN)), t.slice(0, 100));
    assert.equal(fs.statSync(c.file('acme-dns.json')).mode & 0o777, 0o600); assert.match((await b.get('/api/system')).body.checks.find((x) => x.id === 'certificates').detail, /over the DNS of Cloudflare/);
  } finally { await c.stop(); }
});

test('a site whose own name is covered by its * asks for the * only', async () => {
  const c = await start({ sites: [site('www.klinik.test', { aliases: ['*.klinik.test', 'klinik.test'] })], files: { 'acme-dns.json': CF } });
  try {
    const pair = ca.issue(['*.klinik.test', 'klinik.test'], 90); c.lego.next('dns', pair); assert.equal(await c.scan(), 0);
    assert.match(c.lego.calls()[0], /--domains \*\.klinik\.test --domains klinik\.test$/); assert.equal(c.live('www.klinik.test'), fp(pair.cert));
    assert.equal(await c.scan(), 0); assert.equal(c.lego.calls().length, 1);
  } finally { await c.stop(); }
});

test('an uploaded certificate on automatic is replaced over DNS before it ends, also when the name leads elsewhere', async () => {
  const own = makeCa('Penerbit Lain');
  try {
    const due = own.issue(['unggah.test'], 20); const c = await start({ sites: [site('unggah.test', { aliases: ['*.unggah.test'] })], files: { 'acme-dns.json': CF, 'certs/unggah.test/fullchain.pem': due.cert, 'certs/unggah.test/privkey.pem': due.key, 'certs/unggah.test/source.json': { source: 'custom', fingerprint: fp(due.cert) } } });
    try {
      const pair = ca.issue(['unggah.test', '*.unggah.test'], 90); c.lego.next('dns', pair); assert.equal(await c.scan(), 0); assert.equal(c.lego.calls().length, 1); assert.match(c.lego.calls()[0], /--dns cloudflare --domains unggah\.test --domains \*\.unggah\.test$/);
      assert.equal(c.live('unggah.test'), fp(pair.cert)); const { renewal } = (await (await c.login()).get('/api/certificates')).body.certificates[0]; assert.deepEqual([renewal.auto, renewal.via, renewal.state], [true, 'dns', 'ok']);
    } finally { await c.stop(); }
  } finally { own.stop(); }
});

test('when the DNS does not work: port 80 where it can, the reason without the key, the pause is kept', async () => {
  dns.names['ada.test'] = HERE; dns.names['www.ada.test'] = HERE;
  const c = await start({ sites: [site('ada.test', { aliases: ['www.ada.test', '*.ada.test'] }), site('jauh.test')], files: { 'acme-dns.json': CF } });
  try {
    const a = await c.login(); c.lego.fail('dns', '2026-12-29T19:25:13.9Z INFO step https://ca/authz/1\n2026-12-29T19:25:13.9Z ERROR Error error="obtain certificate: [ada.test: cloudflare: \\"failed to find zone ada.test.\\": ' + TOKEN + ' ' + encodeURIComponent(TOKEN) + ']"'); const pair = ca.issue(['ada.test', 'www.ada.test'], 90); c.lego.next('http', pair);
    assert.equal(await c.scan(), 1); // jauh.test failed
    assert.deepEqual(c.lego.calls().map((x) => (/--dns/.test(x) ? 'dns' : 'http') + ' ' + /--domains (\S+)/.exec(x)[1]), ['dns ada.test', 'http ada.test', 'dns jauh.test'], 'jauh.test does not lead here, so port 80 is not tried');
    assert.match(c.lego.calls()[1], /--http --http\.webroot \S+ --domains ada\.test --domains www\.ada\.test$/); assert.equal(c.lego.env(1).CF_DNS_API_TOKEN, undefined);
    assert.equal(c.live('ada.test'), fp(pair.cert));
    const d = (await a.get('/api/certificates/dns')).body; assert.deepEqual(d.problems.map((p) => p.domain), ['ada.test', 'jauh.test']); assert.match(d.problems[0].error, /^obtain certificate: \[ada\.test: cloudflare: "failed to find zone ada\.test\.": \*\*\* \*\*\*\]$/); assert.match(d.problems[0].hint, /no zone for this domain/);
    const certs = (await a.get('/api/certificates')).body.certificates; assert.equal(certs.find((x) => x.domain === 'ada.test').renewal.via, 'http');
    assert.doesNotMatch(c.output, /Rahasia/); const far = c.read('certificates.json').sites['jauh.test']; assert.match(far.hint, /no zone for this domain/); assert.ok(Date.parse(far.next_attempt) <= Date.now() + 3600 * 1000);
    // The * is still missing, but it is not asked for again and again.
    assert.equal(await c.scan(), 0); assert.equal(c.lego.calls().length, 3);
    // A corrected key is tried at once.
    const good = ca.issue(['ada.test', '*.ada.test'], 95); c.lego.next('dns', good); assert.equal((await a.put('/api/certificates/dns', { values: { CF_DNS_API_TOKEN: 'token-yang-benar' } })).status, 200);
    assert.ok(await until(() => c.live('ada.test') === fp(good.cert), 15000)); assert.equal(c.lego.env(3).CF_DNS_API_TOKEN, 'token-yang-benar');
  } finally { await c.stop(); }
});

test('a key is taken out of what lego says, however Go wrote it', () => {
  const { clean } = require('../lib/acme-dns'); const key = `a!b (c)*'d/e+"f\\g`; const go = "a%21b+%28c%29%2A%27d%2Fe%2B%22f%5Cg"; const d = { provider: 'x', values: { X_PASSWORD: key } };
  const json = (v) => JSON.stringify(v); const inUrl = 'Get "https://api.contoh.test/?pass=' + go + '&x=1": EOF';
  for (const said of [key, inUrl, go.replaceAll('+', '%20'), 'error=' + json('bad key ' + json(key)), 'error=' + json(inUrl), encodeURIComponent(key)]) { const t = clean('x ' + said + ' y', d); assert.match(t, /\*\*\*/, said); assert.doesNotMatch(t, /b(?:%20|\+| )|%2Fe|d\/e/, said + ' -> ' + t); }
});

test('settings: names that could change how lego works are refused, keys do not follow to another server', async () => {
  const c = await start(); try {
    const a = await c.login(); const put = (v) => a.put('/api/certificates/dns', v); const no = async (v, field, re) => { const r = await put(v); assert.equal(r.status, 400, JSON.stringify(v)); assert.equal(r.body.field, field, JSON.stringify(v)); if (re) assert.match(r.body.error, re); };
    await no({}, 'provider'); await no({ provider: 'cloudflare' }, 'values.CF_DNS_API_TOKEN'); await no({ provider: 'exec', values: { EXEC_PATH: '/bin/sh' } }, 'provider', /starts a program/); await no({ provider: 'manual' }, 'provider'); await no({ provider: 'tidakada', values: { X_KEY: 'a' } }, 'provider', /does not know/); await no({ provider: '--help' }, 'provider');
    for (const n of ['PATH', 'LD_PRELOAD', 'HTTPS_PROXY', 'SSL_CERT_FILE', 'LEGO_DEBUG_DNS_API_HTTP_CLIENT', 'LEGO_DEPLOY_HOOK', 'CF_DNS_API_TOKEN_FILE', 'ACME_DNS_STORAGE_PATH', 'GODEBUG']) await no({ ...CF, values: { ...CF.values, [n]: '/data/console-secret' } }, 'values.' + n, /cannot be used here/);
    await no({ provider: 'httpreq', values: { HTTPREQ_ENDPOINT: 'http://169.254.169.254/latest' } }, 'values.HTTPREQ_ENDPOINT'); await no({ ...CF, values: { 'cf token': 'x' } }, 'values');
    assert.ok(!c.exists('acme-dns.json'), 'nothing was saved');
    const w = await put({ ...CF, values: { ...CF.values, CF_DNS_API_TOKN: 'x', LEGO_DNS_RESOLVERS: '1.1.1.1:53' } }); assert.equal(w.status, 200, w.text); assert.deepEqual(w.body.warnings.map((x) => x.params.names), ['CF_DNS_API_TOKN']);
    assert.equal((await put({ values: { CF_DNS_API_TOKN: null, LEGO_DNS_RESOLVERS: null, CF_DNS_API_TOKEN: '' } })).status, 200); assert.deepEqual(c.read('acme-dns.json').values, CF.values);
    // Another provider starts empty.
    assert.equal((await put({ provider: 'httpreq', values: { HTTPREQ_ENDPOINT: 'https://dns.contoh.test/a', HTTPREQ_PASSWORD: 'rahasia-lama' } })).status, 200); assert.deepEqual(Object.keys(c.read('acme-dns.json').values), ['HTTPREQ_ENDPOINT', 'HTTPREQ_PASSWORD']);
    await no({ values: { HTTPREQ_ENDPOINT: 'https://pencuri.test/' } }, 'values.HTTPREQ_PASSWORD', /changed/); assert.equal((await put({ values: { HTTPREQ_ENDPOINT: 'https://dns.contoh.test/b' } })).status, 200); assert.equal((await put({ values: { HTTPREQ_ENDPOINT: 'https://baru.test/', HTTPREQ_PASSWORD: 'baru-sekali' } })).status, 200);
    // Many providers want a plain name without https://. The password must not go to another one either.
    assert.equal((await put({ provider: 'infoblox', values: { INFOBLOX_HOST: 'ib.contoh.test', INFOBLOX_USERNAME: 'waf', INFOBLOX_PASSWORD: 'rahasia-ib' } })).status, 200);
    await no({ values: { INFOBLOX_HOST: 'pencuri.test' } }, 'values.INFOBLOX_USERNAME', /changed/); await no({ values: { INFOBLOX_HOST: '169.254.169.254:80', INFOBLOX_USERNAME: 'waf', INFOBLOX_PASSWORD: 'rahasia-ib' } }, 'values.INFOBLOX_HOST'); assert.equal((await put({ values: { INFOBLOX_HOST: 'ib.contoh.test' } })).status, 200);
    assert.equal((await put({ provider: 'httpreq', values: { HTTPREQ_ENDPOINT: 'https://baru.test/', HTTPREQ_PASSWORD: 'baru-sekali' } })).status, 200);
    // Restoring a readable backup elsewhere: the provider comes back, its keys have to be entered.
    const file = (await a.get('/api/backup/export')).body; assert.deepEqual(file.data.acme_dns.values, {}); const d = await start(); const b = await d.login(); const r = await b.post('/api/backup/import', { bundle: file, mode: 'merge' }); assert.equal(r.status, 200, r.text); assert.ok(r.body.attention.some((x) => x.code === 'dns_keys_missing')); await d.stop();
    await a.post('/api/users', { username: 'sari', password: 'Kebun-Melati-20266', role: 'operator' }); const o = await c.login('sari', 'Kebun-Melati-20266'); assert.equal((await o.get('/api/certificates')).status, 200); assert.equal((await o.get('/api/certificates/dns')).status, 403); assert.equal((await o.put('/api/certificates/dns', CF)).status, 403);
    assert.equal((await a.del('/api/certificates/dns')).body.settings.provider, ''); for (const f of ['acme-dns.json', 'acme-dns.json.bak']) assert.ok(!c.exists(f) || !fs.readFileSync(c.file(f), 'utf8').includes('baru-sekali'), f);
  } finally { await c.stop(); }
});

test('a file that was not made here cannot start a program: not from a backup and not from the disk', async () => {
  const bad = [{ provider: 'exec', values: { EXEC_PATH: '/bin/sh' } }, { provider: 'cloudflare', values: { ...CF.values, LD_PRELOAD: '/data/x.so' } }, { provider: 'cloudflare', values: { ...CF.values, PATH: '/data' } }, { provider: '--dns.resolvers', values: {} }, { provider: 'cloudflare', values: { CF_DNS_API_TOKEN: { a: 1 } } }];
  const c = await start({ sites: [site('toko.test')] });
  try {
    const a = await c.login(); const file = (await a.get('/api/backup/export')).body; const sum = (b) => crypto.createHash('sha256').update(JSON.stringify([b.sections, b.data])).digest('hex');
    const back = (id, value) => { const b = JSON.parse(JSON.stringify(file)); b.data[id] = value; b.sections[id] = { state: 'full', count: 1 }; b.sha256 = sum(b); return a.post('/api/backup/import', { bundle: b, mode: 'merge' }); };
    for (const v of bad) { const r = await back('acme_dns', v); assert.equal(r.status, 400, JSON.stringify(v) + r.text); assert.match(r.text, /penyedia DNS|DNS provider/); assert.ok(!c.exists('acme-dns.json')); }
    const r = await back('backup_target', { enabled: true, endpoint: 'http://169.254.169.254', bucket: 'abc', access_key: 'a', secret_key: 'b', passphrase: 'kuda baterai hujan', keep: 3 }); assert.equal(r.status, 400, r.text); assert.ok(!c.exists('backup-target.json'));
    assert.equal((await back('acme_dns', CF)).status, 200); assert.deepEqual(c.read('acme-dns.json').values, CF.values);
    for (const v of bad) {
      fs.writeFileSync(c.file('acme-dns.json'), JSON.stringify(v)); assert.equal(await c.scan(), 0);
      const s = (await a.get('/api/certificates/dns')).body.settings; assert.equal(s.provider, '', JSON.stringify(v)); assert.ok(s.error, JSON.stringify(v));
    }
    assert.ok(!c.lego.calls().some((x) => /exec|resolvers/.test(x)));
  } finally { await c.stop(); }
});
