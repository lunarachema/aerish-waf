'use strict';
// Copies outside this server: signed requests to S3-compatible storage, what goes there, what is
// said when it fails, and that only our own files are ever removed. The storage is a stub that
// checks every signature with its own calculation.
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const http = require('node:http');
const zlib = require('node:zlib');
const { test } = require('node:test');
const { startConsole } = require('./helper');
const { until } = require('./stubs');
const s3 = require('../lib/s3');
const { openFile } = require('../lib/backup-file');

const PASS = 'kuda baterai hujan tangga'; const KEY = 'AKUJI1234'; const SECRET = 'rahasia/Uji+Kunci=Panjang';
const sha = (v) => crypto.createHash('sha256').update(v).digest('hex');

// A bucket called "cadangan". mode: what goes wrong.
async function startStorage() {
  const s = { objects: new Map(), log: [], hosts: [], mode: '', seen: [] };
  const xml = (res, status, code, message) => { res.writeHead(status, { 'Content-Type': 'application/xml' }); res.end('<?xml version="1.0"?><Error><Code>' + code + '</Code><Message>' + message + '</Message></Error>'); };
  const signedWell = (req, body) => {
    const m = /^AWS4-HMAC-SHA256 Credential=([^/]+)\/(\d{8})\/([^/]+)\/s3\/aws4_request, SignedHeaders=([^,]+), Signature=([0-9a-f]{64})$/.exec(req.headers.authorization || ''); if (!m) return 'AccessDenied';
    const [, id, day, region, names, given] = m; if (id !== KEY) return 'InvalidAccessKeyId';
    if (sha(body) !== req.headers['x-amz-content-sha256'] || !names.split(';').includes('host')) return 'BadDigest';
    const [p, q = ''] = req.url.split('?');
    const canonical = [req.method, p, q, ...names.split(';').map((n) => n + ':' + req.headers[n]), '', names, req.headers['x-amz-content-sha256']].join('\n');
    let k = 'AWS4' + SECRET; for (const part of [day, region, 's3', 'aws4_request']) k = crypto.createHmac('sha256', k).update(part).digest();
    const text = ['AWS4-HMAC-SHA256', req.headers['x-amz-date'], day + '/' + region + '/s3/aws4_request', sha(canonical)].join('\n');
    return crypto.createHmac('sha256', k).update(text).digest('hex') === given ? '' : 'SignatureDoesNotMatch';
  };
  const server = http.createServer((req, res) => {
    if (s.mode === 'cut' && req.method === 'PUT') { req.once('data', () => req.socket.destroy()); return; }
    if (s.mode === 'moved') { res.writeHead(307, { Location: 'http://127.0.0.1:' + server.address().port + '/elsewhere' }); res.end(); s.log.push(req.method + ' ' + req.url); return; }
    const chunks = []; req.on('data', (c) => chunks.push(c)); req.on('end', () => {
      const body = Buffer.concat(chunks); s.log.push(req.method + ' ' + req.url); s.hosts.push(req.headers.host); s.seen.push(JSON.stringify(req.headers) + body);
      const wrong = signedWell(req, body); if (wrong) return xml(res, 403, wrong, 'The request was refused.');
      if (!req.url.startsWith('/cadangan/')) return xml(res, 404, 'NoSuchBucket', 'No such bucket. A storage that repeats secrets: ' + SECRET);
      if (req.method === 'PUT') {
        if (s.mode === 'full') return xml(res, 507, 'XMinioStorageFull', 'Storage backend has reached its minimum free drive threshold.');
        s.objects.set(req.url, s.mode === 'damaged' ? body.subarray(0, body.length - 10) : body); if (s.mode === 'lost') return req.socket.destroy(); res.writeHead(200, { ETag: '"x"' }); res.end(); return undefined;
      }
      if (req.method === 'GET') { if (s.mode === 'blind') return xml(res, 403, 'AccessDenied', 'no'); const o = s.objects.get(req.url); if (!o) return xml(res, 404, 'NoSuchKey', 'gone'); res.writeHead(200, { 'Content-Length': o.length }); res.end(o); return undefined; }
      if (req.method === 'DELETE') { if (s.mode === 'keep') return xml(res, 403, 'AccessDenied', 'no'); s.objects.delete(req.url); res.writeHead(204); res.end(); return undefined; }
      return xml(res, 405, 'MethodNotAllowed', 'no');
    });
    return undefined;
  });
  await new Promise((r) => { server.listen(0, '127.0.0.1', r); }); server.unref();
  s.url = 'http://127.0.0.1:' + server.address().port;
  s.stop = () => new Promise((r) => { server.close(r); server.closeAllConnections(); });
  return s;
}
const support = (c, a, q) => new Promise((resolve) => { http.get({ host: '127.0.0.1', port: c.port, path: '/api/support/bundle' + q, headers: { Cookie: a.cookie() } }, (r) => { const p = []; r.on('data', (d) => p.push(d)); r.on('end', () => resolve(zlib.gunzipSync(Buffer.concat(p)).toString())); }); });
const settings = (s, extra) => ({ enabled: true, endpoint: s.url, region: 'us-east-1', bucket: 'cadangan', prefix: 'waf', access_key: KEY, secret_key: SECRET, passphrase: PASS, keep: 2, ...extra });

test('signatures are those of the examples that AWS publishes', () => {
  // "Authenticating Requests: Using the Authorization Header", Amazon S3 API Reference.
  const host = 'examplebucket.s3.amazonaws.com';
  const of = (o) => s3.sign({ method: 'GET', path: '/', headers: { host }, payloadHash: sha(''), region: 'us-east-1', access_key: 'AKIAIOSFODNN7EXAMPLE', secret_key: 'wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY', now: new Date('2013-05-24T00:00:00Z'), ...o }).Authorization;
  const get = of({ path: '/test.txt', headers: { host, Range: 'bytes=0-9' } });
  assert.equal(get, 'AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request, SignedHeaders=host;range;x-amz-content-sha256;x-amz-date, Signature=f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41');
  assert.match(of({ method: 'PUT', path: '/test$file.text', headers: { host, Date: 'Fri, 24 May 2013 00:00:00 GMT', 'x-amz-storage-class': 'REDUCED_REDUNDANCY' }, payloadHash: sha('Welcome to Amazon S3.') }), /98ad721746da40c64f1a55b78f14c238d841ea1380cd77a1b5971af0ece108bd$/);
  assert.match(of({ query: { lifecycle: '' } }), /fea454ca298b7da1c68078a5d1bdbfbbe0d65c699e0f91ac7a200a0136783543$/);
  assert.match(of({ query: { 'max-keys': '2', prefix: 'J' } }), /34b48302e7b5fa45bde8084f4b7868a86f0a534bc59db6670ed5711ef69dc6f7$/);
});

test('the bucket goes into the path, or stands in front of the address', async () => {
  const s = await startStorage(); const place = { endpoint: s.url, region: 'auto', bucket: 'cadangan', access_key: KEY, secret_key: SECRET };
  await s3.put(place, 'a/b.json', Buffer.from('isi')); assert.deepEqual(await s3.check(place, 'a/b.json', 100), { size: 3, sha256: sha('isi') });
  // Every name leads here. A name that only begins like the bucket (own storage at backup.kantor.test,
  // bucket "backup") keeps the bucket in the path: the folder would be taken for the bucket otherwise.
  const d = require('node:dns'); const was = d.lookup; d.lookup = (_h, _o, cb) => cb(null, [{ address: '127.0.0.1', family: 4 }]);
  try {
    const port = s.url.split(':')[2]; const goes = async (name, bucket, folder = '') => { await s3.put({ ...place, bucket, endpoint: 'http://' + name + ':' + port + folder }, "waf/a b(1)'.json", Buffer.from('isi')).catch((e) => assert.match(e.message, /This bucket does not exist/)); assert.equal(s.hosts.at(-1), name + ':' + port); return s.log.at(-1).slice(4).replace('/waf/a%20b%281%29%27.json', '/*'); };
    for (const name of ['cadangan.s3.eu-central-1.amazonaws.com', 'cadangan.s3.contoh.test', 'cadangan.0a1b.r2.cloudflarestorage.com', 'cadangan.fra1.digitaloceanspaces.com', 'cadangan.oss-eu-1.contoh.test']) assert.equal(await goes(name, 'cadangan'), '/*', name);
    for (const [name, bucket] of [['cadangan.kantor.test', 'cadangan'], ['minio.localhost', 'minio'], ['s3.eu-central-1.amazonaws.com', 's3'], ['storage.googleapis.com', 'storage'], ['fra1.digitaloceanspaces.com', 'fra1'], ['s3.contoh.test', 'cadangan']]) assert.equal(await goes(name, bucket), '/' + bucket + '/*', name);
    // An address with a folder, also one that is written with %: signed and asked for once encoded.
    assert.equal(await goes('s3.contoh.test', 'cadangan', '/storage/v1/s3/'), '/storage/v1/s3/cadangan/*'); assert.equal(await goes('s3.contoh.test', 'My_Bucket.2', '/ruang%20arsip'), '/ruang%20arsip/My_Bucket.2/*');
  } finally { d.lookup = was; }
  // A larger answer than the file we sent is not read to its end.
  assert.ok((await s3.check(place, 'a/b.json', 1)).size > 1);
  await s.stop();
});

test('set up, send now, read back, restore from what was sent', async () => {
  const s = await startStorage(); const c = await startConsole({ env: { CONSOLE_LANG: 'en' } }); const a = await c.login();
  const before = (await a.get('/api/backup/target')).body; assert.deepEqual([before.config.enabled, before.config.endpoint, before.state.set_up, before.state.last_ok_at], [false, '', false, null]);
  assert.equal((await a.post('/api/backup/target/send')).status, 409);
  assert.equal((await a.post('/api/sites', { domain: 'toko.test', tls: 'off', mode: 'block', origins: [{ scheme: 'http', host: '10.0.0.1', port: 80 }] })).status, 201);
  const saved = await a.put('/api/backup/target', settings(s)); assert.equal(saved.status, 200, saved.text);
  assert.deepEqual([saved.body.config.secret_key, saved.body.config.secret_key_set, saved.body.config.passphrase, saved.body.config.passphrase_set], ['', true, '', true]);
  const sent = await a.post('/api/backup/target/send'); assert.equal(sent.status, 200, sent.text);
  const [path, body] = [...s.objects][0];
  assert.match(path, /^\/cadangan\/waf\/aerish-backup-\d{8}T\d{6}Z-[0-9a-f]{6}-encrypted\.json$/); assert.equal(path, '/cadangan/' + sent.body.sent.key);
  assert.deepEqual([sent.body.sent.size, sent.body.sent.sha256], [body.length, sha(body)]); assert.equal(sent.body.state.stored, 1);
  assert.deepEqual(s.log.map((x) => x.split(' ')[0]), ['PUT', 'GET'], 'sent, then read again');
  // Encrypted, complete, and no secret on the way.
  const file = JSON.parse(body); assert.deepEqual([file.encrypted, file.secrets_included], [true, true]);
  for (const x of s.seen) for (const hidden of [SECRET, PASS, 'toko.test', 'pass_hash']) assert.ok(!x.includes(hidden), hidden);
  assert.ok((await openFile(file, PASS)).data.accounts.users);
  // Not in the answers, the log, the audit trail, a readable backup or the support file.
  const texts = [saved.text, sent.text, (await a.get('/api/backup/target')).text, (await a.get('/api/backup/export')).text, (await a.get('/api/audit?limit=50')).text, c.output, await support(c, a, '')];
  for (const t of texts) for (const hidden of [SECRET, PASS]) assert.ok(!t.includes(hidden), t.slice(0, 80));
  const masked = await support(c, a, '?mask=1'); assert.ok(texts.at(-1).includes(s.url) && !masked.includes(s.url) && masked.includes('storage.example'));
  assert.equal(fs.statSync(c.file('backup-target.json')).mode & 0o777, 0o600);
  // A new server gets everything back from the bucket.
  const d = await startConsole(); const b = await d.login();
  const back = await b.post('/api/backup/import', { bundle: file, passphrase: PASS, mode: 'merge' }); assert.equal(back.status, 200, back.text);
  assert.equal(d.read('sites.json')[0].domain, 'toko.test'); assert.equal(d.read('backup-target.json').secret_key, SECRET);
  assert.equal((await b.post('/api/backup/import', { bundle: file, passphrase: PASS + 'x', mode: 'merge' })).status, 400);
  await c.stop(); await d.stop(); await s.stop();
});

test('what goes wrong is said exactly, raises an alert, and the overview names it', async () => {
  const s = await startStorage(); const c = await startConsole({ env: { CONSOLE_LANG: 'en', BACKUP_TARGET_TIMEOUT_MS: '1500' } }); const a = await c.login();
  await a.put('/api/alerts/config', { enabled: true });
  assert.equal((await a.put('/api/backup/target', settings(s, { enabled: false, secret_key: 'salah' }))).status, 200);
  const send = async () => { const r = await a.post('/api/backup/target/send'); assert.equal(r.status, 502, r.text); assert.ok(!r.text.includes(SECRET)); return r.body.error; };
  assert.match(await send(), /^The secret key does not belong to this access key\. Answer of the storage: HTTP 403 SignatureDoesNotMatch/);
  await a.put('/api/backup/target', { secret_key: SECRET, access_key: 'LAIN' }); assert.match(await send(), /^The storage does not know this access key\./);
  await a.put('/api/backup/target', { access_key: KEY, bucket: 'tidak-ada' }); assert.match(await send(), /^This bucket does not exist at this address\..*NoSuchBucket/);
  const open = () => { const v = c.read('alert-state.json'); return Object.keys(v.open).filter((k) => k.includes('backup')); };
  assert.ok(!c.exists('alert-state.json') || !open().length, 'somebody who tries it before switching it on gets no alarm');
  await a.put('/api/backup/target', { bucket: 'cadangan', enabled: true });
  s.mode = 'full'; assert.match(await send(), /^The bucket is full\. Make room, or keep fewer copies\. .*HTTP 507 XMinioStorageFull/);
  s.mode = 'cut'; assert.match(await send(), /^The connection to the storage broke off before everything was sent/); assert.equal(s.objects.size, 0);
  s.mode = 'damaged'; assert.match(await send(), /^The copy arrived damaged: \d+ of \d+ bytes/);
  s.mode = 'moved'; const n = s.log.length; assert.match(await send(), /which is not followed/); assert.deepEqual(s.log.slice(n).filter((x) => x.includes('elsewhere')), []);
  const state = (await a.get('/api/backup/target')).body.state; assert.match(state.last_error, /not followed/); assert.equal(state.last_ok_at, null);
  assert.ok((await a.get('/api/overview')).body.attention.some((x) => x.kind === 'backup_target' && /not followed/.test(x.params.error)) || (await until(async () => (await a.get('/api/overview')).body.attention.some((x) => x.kind === 'backup_target'), 15000)));
  assert.equal((await a.get('/api/system')).body.checks.find((x) => x.id === 'backup_target').state, 'fail');
  assert.deepEqual(open().length, 1); assert.match(open()[0], /backup-target/);
  await s.stop(); assert.match(await send(), /^The storage cannot be reached: nothing answers at this address and port/);
  // Switched off, nobody complains any more.
  await a.put('/api/backup/target', { enabled: false }); assert.deepEqual(open(), []); assert.equal((await a.get('/api/backup/target')).body.state.last_error, null);
  await c.stop();
});

test('the daily copy goes there once, old ones go, and nothing else in the bucket is touched', async () => {
  const s = await startStorage(); const list = (n, where) => Array.from({ length: n }, (_, i) => ({ where, key: 'waf/lama-' + i + '.json', at: '2026-01-0' + (i + 1) + 'T00:00:00Z', size: 1, kind: 'daily' }));
  const c = await startConsole({ env: { BACKUP_DELAY_MS: '300' }, files: {
    'backup-target.json': settings(s), 'backup-target-state.json': { sent: [...list(4, s.url + ' cadangan'), { where: s.url + ' cadangan', key: 'lain/milik-kami.json', at: '2025-01-01T00:00:00Z', size: 1, kind: 'daily' }, { where: 'https://lain.test cadangan', key: 'waf/lama-0.json', at: '2025-01-01T00:00:00Z', size: 1, kind: 'daily' }] },
  } });
  for (const k of ['lama-0', 'lama-1', 'lama-2', 'lama-3', 'aerish-backup-20250101T000000Z-encrypted']) s.objects.set('/cadangan/waf/' + k + '.json', Buffer.from('x'));
  s.objects.set('/cadangan/lain/milik-kami.json', Buffer.from('x'));
  const a = await c.login();
  assert.ok(await until(async () => (await a.get('/api/backup/target')).body.state.last_ok_at && s.log.filter((x) => x.startsWith('DELETE')).length >= 3, 20000));
  const left = [...s.objects.keys()].map((k) => k.slice(10)).sort();
  // Kept: the new one, the newest old one, the file of somebody else that looks like ours, and what lies in another folder.
  assert.equal(left.length, 4); for (const k of ['waf/lama-3.json', 'waf/aerish-backup-20250101T000000Z-encrypted.json', 'lain/milik-kami.json']) assert.ok(left.includes(k), k);
  const st = c.read('backup-target-state.json'); assert.equal(st.daily_id, c.read && fs.readdirSync(c.file('backups')).find((f) => f.includes('-daily')).slice(0, -8));
  assert.equal(st.sent.filter((x) => x.where.startsWith('https://lain.test')).length, 1);
  // The same daily copy is not sent again after a restart.
  const puts = () => s.log.filter((x) => x.startsWith('PUT')).length; assert.equal(puts(), 1); await c.restart(); await new Promise((r) => { setTimeout(r, 900); }); assert.equal(puts(), 1);
  // Another storage has nothing yet: what the old one said does not count for it, and it gets the copy too.
  const s2 = await startStorage(); const n = await c.login(); const other = await n.put('/api/backup/target', { endpoint: s2.url, secret_key: SECRET }); assert.deepEqual([other.status, other.body.state.last_ok_at, other.body.state.stored], [200, null, 0]);
  assert.equal((await n.get('/api/system')).body.checks.find((x) => x.id === 'backup_target').state, 'warn');
  await c.restart(); assert.ok(await until(() => s2.objects.size === 1, 15000), c.output); await s2.stop();
  const m = await c.login(); await m.put('/api/backup/target', { endpoint: s.url, secret_key: SECRET });
  // Not allowed to delete: the copy still counts, and the reason stays in sight.
  s.mode = 'keep'; const b = await c.login(); await b.put('/api/backup/target', { keep: 1 }); assert.equal((await b.post('/api/backup/target/send')).status, 200);
  const state = (await b.get('/api/backup/target')).body.state; assert.equal(state.last_error, null); assert.match(state.cleanup_error, /AccessDenied/);
  assert.equal((await b.get('/api/system')).body.checks.find((x) => x.id === 'backup_target').state, 'warn');
  await c.stop(); await s.stop();
});

test('what arrived damaged, unread or without an answer never pushes out a good copy, and does not pile up', async () => {
  const s = await startStorage(); const good = Array.from({ length: 10 }, (_, i) => ({ where: s.url + ' cadangan', key: 'waf/baik-' + i + '.json', at: '2026-01-1' + i + 'T00:00:00Z', size: 1, kind: 'manual' }));
  const c = await startConsole({ files: { 'backup-target.json': settings(s, { enabled: false }), 'backup-target-state.json': { sent: good } } }); const a = await c.login();
  for (const g of good) s.objects.set('/cadangan/' + g.key, Buffer.from('x'));
  const send = async (mode, want) => { s.mode = mode; const r = await a.post('/api/backup/target/send'); assert.equal(r.status, want, mode + ' ' + r.text); return r; };
  for (const mode of ['damaged', 'damaged', 'blind', 'blind', 'lost', 'lost', 'full', 'cut']) {
    await send(mode, 502); s.mode = '';
    assert.equal([...s.objects.keys()].filter((k) => k.includes('/baik-')).length, 10, mode); assert.ok(s.objects.size <= 11, mode + ': at most the last one that is no good stays');
  }
  assert.equal((await a.get('/api/backup/target')).body.state.stored, 10, 'only what was read back counts');
  const r = await send('', 200); assert.equal(r.body.state.stored, 10);
  assert.deepEqual([...s.objects.keys()].sort(), ['/cadangan/' + r.body.sent.key, ...good.slice(1).map((g) => '/cadangan/' + g.key)].sort());
  await c.stop(); await s.stop();
});

test('settings: every field is checked, metadata addresses are refused, a key does not follow to another server', async () => {
  const c = await startConsole({ env: { CONSOLE_LANG: 'en' } }); const a = await c.login(); const s = { url: 'https://s3.contoh.test' };
  const put = (o) => a.put('/api/backup/target', settings(s, o));
  for (const [o, field] of [[{ endpoint: 'ftp://x.test' }, 'endpoint'], [{ endpoint: 'https://u:p@x.test' }, 'endpoint'], [{ endpoint: 'http://169.254.169.254' }, 'endpoint'], [{ endpoint: 'http://2852039166/' }, 'endpoint'], [{ endpoint: 'http://[::ffff:169.254.169.254]' }, 'endpoint'], [{ endpoint: 'http://[fd00:ec2::254]' }, 'endpoint'], [{ endpoint: 'http://[fd20:ce::254]' }, 'endpoint'], [{ endpoint: 'http://168.63.129.16' }, 'endpoint'], [{ endpoint: 'https://x.test/%zz' }, 'endpoint'],
    [{ bucket: 'a' }, 'bucket'], [{ bucket: 'a/../b' }, 'bucket'], [{ prefix: '../x' }, 'prefix'], [{ prefix: 'a//b' }, 'prefix'], [{ prefix: 'a?b' }, 'prefix'], [{ passphrase: 'pendek' }, 'passphrase'], [{ keep: 0 }, 'keep'], [{ keep: 366 }, 'keep'], [{ keep: '3' }, 'keep'], [{ access_key: 'a/b' }, 'access_key'], [{ region: 'a b' }, 'region'], [{ enabled: 'ya' }, 'enabled'], [{ passphrase: null }, 'passphrase'], [{ secret_key: '' }, 'secret_key'], [{ lain: 1 }, 'lain']]) {
    const r = await put(o); assert.equal(r.status, 400, JSON.stringify(o)); assert.equal(r.body.field, field, JSON.stringify(o));
  }
  assert.ok(!fs.existsSync(c.file('backup-target.json')), 'nothing was saved');
  assert.equal((await put({ prefix: '/waf/kantor/' })).body.config.prefix, 'waf/kantor');
  const moved = await a.put('/api/backup/target', { endpoint: 'https://pencuri.test' }); assert.deepEqual([moved.status, moved.body.field], [400, 'secret_key']);
  assert.equal((await a.put('/api/backup/target', { endpoint: 'https://lain.test', secret_key: 'baru' })).status, 200);
  assert.equal((await a.put('/api/backup/target', { keep: 5 })).status, 200); assert.equal(c.read('backup-target.json').secret_key, 'baru'); assert.equal(c.read('backup-target.json').passphrase, PASS);
  // A name that leads to such an address is refused when it is used.
  await assert.rejects(new Promise((_, no) => { const d = require('node:dns'); const was = d.lookup; d.lookup = (_h, _o, cb) => cb(null, [{ address: '169.254.169.254', family: 4 }]); s3.put({ endpoint: 'http://meta.test', region: 'x', bucket: 'cadangan', access_key: KEY, secret_key: SECRET }, 'a', Buffer.from('x')).catch(no).finally(() => { d.lookup = was; }); }), /never used for backups/);
  // Only administrators.
  await a.post('/api/users', { username: 'sari', password: 'Kebun-Melati-20266', role: 'operator' }); const o = await c.login('sari', 'Kebun-Melati-20266');
  for (const r of [await o.get('/api/backup/target'), await o.put('/api/backup/target', { keep: 3 }), await o.post('/api/backup/target/send')]) assert.equal(r.status, 403);
  assert.equal((await a.del('/api/backup/target')).body.config.endpoint, ''); for (const f of ['backup-target.json', 'backup-target.json.bak']) assert.ok(!fs.existsSync(c.file(f)) || !fs.readFileSync(c.file(f), 'utf8').includes('baru'), f);
  await c.stop();
});
