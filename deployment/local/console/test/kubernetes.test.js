'use strict';
// The Console in a cluster: files for the gateway pods, their logs, and the page that
// writes Ingresses and WafPolicies. The API server is a small stub with real rules for
// versions and names.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const zlib = require('node:zlib');
const { test } = require('node:test');
const { listen, startConsole } = require('./helper');

const KEY = 'ab'.repeat(24);
const until = async (what, check, ms = 8000) => { for (const end = Date.now() + ms; ;) { const v = await check(); if (v) return v; if (Date.now() > end) throw new Error('waited in vain for ' + what); await new Promise((r) => setTimeout(r, 40)); } };

const GATEWAY_API = '/apis/gateway.networking.k8s.io/v1';
// Objects by path; every write gets a new resourceVersion.
async function startCluster(objects = []) {
  let version = 1; const store = new Map(); const calls = [];
  const kinds = { Ingress: ['/apis/networking.k8s.io/v1', 'ingresses'], WafPolicy: ['/apis/waf.aerish.com/v1alpha1', 'wafpolicies'], Service: ['/api/v1', 'services'],
    Gateway: [GATEWAY_API, 'gateways'], HTTPRoute: [GATEWAY_API, 'httproutes'], GRPCRoute: [GATEWAY_API, 'grpcroutes'] };
  const pathOf = (o) => kinds[o.kind][0] + '/namespaces/' + o.metadata.namespace + '/' + kinds[o.kind][1] + '/' + o.metadata.name;
  const put = (o) => { version += 1; o.metadata.resourceVersion = String(version); o.metadata.uid = o.metadata.uid || 'u' + version; o.metadata.creationTimestamp = o.metadata.creationTimestamp || new Date(version * 1000).toISOString(); store.set(pathOf(o), o); return o; };
  objects.forEach(put);
  // gatewayApi: false = the cluster does not have it, 'forbidden' = the Console may not list it.
  // oldCrd: the definition of WafPolicy knows only targetRefs and settings.
  // trim(settings): takes out settings that the definition does not know.
  const c = { store, calls, put, forbid: false, gatewayApi: false, classes: [], oldCrd: false, get: (o) => store.get(pathOf(o)) };
  const { server, port } = await listen((req, res) => {
    const chunks = []; req.on('data', (d) => chunks.push(d));
    req.on('end', () => {
      const body = chunks.length ? JSON.parse(Buffer.concat(chunks)) : null;
      calls.push({ method: req.method, path: req.url, auth: req.headers.authorization || '', body });
      const send = (code, v) => { res.writeHead(code, { 'Content-Type': 'application/json' }); res.end(JSON.stringify(v)); };
      if (c.forbid) return send(403, { reason: 'Forbidden', message: 'ingresses is forbidden' });
      if (req.url === '/api/v1/namespaces') return send(200, { items: [{ metadata: { name: 'shop' } }, { metadata: { name: 'default' } }] });
      if (req.url.startsWith(GATEWAY_API)) {
        if (req.url === GATEWAY_API && c.gatewayApi) return send(200, { resources: ['gatewayclasses', 'gateways', 'gateways/status', 'httproutes', 'grpcroutes'].map((name) => ({ name })) });
        if (c.gatewayApi !== true && (c.gatewayApi || req.url !== GATEWAY_API)) return send(403, { reason: 'Forbidden', message: 'gateways is forbidden' });
        if (!c.gatewayApi) return send(404, { reason: 'NotFound', message: 'the server could not find the requested resource' });
        if (req.url === GATEWAY_API + '/gatewayclasses') return send(200, { items: c.classes });
      }
      if (c.oldCrd && body && body.kind === 'WafPolicy') body.spec = { targetRefs: body.spec.targetRefs, settings: body.spec.settings };
      if (c.trim && body && body.kind === 'WafPolicy') c.trim(body.spec.settings || {});
      const old = store.get(req.url);
      if (req.method === 'GET') {
        if (old) return send(200, old);
        const collection = Object.values(kinds).some(([, plural]) => req.url.endsWith('/' + plural));
        if (!collection) return send(404, { reason: 'NotFound', message: 'not found' });
        const [prefix, plural] = [req.url.slice(0, req.url.lastIndexOf('/')), req.url.slice(req.url.lastIndexOf('/'))];
        return send(200, { items: [...store].filter(([p]) => p.startsWith(prefix) && p.includes(plural + '/')).map(([, o]) => o) });
      }
      if (req.method === 'POST') return store.has(pathOf(body)) ? send(409, { reason: 'AlreadyExists', message: 'exists' }) : send(201, put(body));
      if (!old) return send(404, { reason: 'NotFound', message: 'not found' });
      if (req.method === 'DELETE') { store.delete(req.url); return send(200, {}); }
      if (body.metadata.resourceVersion !== old.metadata.resourceVersion) return send(409, { reason: 'Conflict', message: 'changed' });
      return send(200, put(body));
    });
  });
  c.url = 'http://127.0.0.1:' + port; c.stop = () => new Promise((r) => { server.closeAllConnections(); server.close(r); });
  return c;
}
const ingress = (name, { cls = 'aerish', annotations = {}, labels = {}, spec = {} } = {}) => ({
  apiVersion: 'networking.k8s.io/v1', kind: 'Ingress', metadata: { namespace: 'shop', name, annotations, labels },
  spec: { ...(cls ? { ingressClassName: cls } : {}), rules: [{ host: name + '.test', http: { paths: [{ path: '/', pathType: 'Prefix', backend: { service: { name: 'web', port: { number: 80 } } } }] } }], ...spec },
});
const service = { kind: 'Service', metadata: { namespace: 'shop', name: 'web' }, spec: { ports: [{ port: 80, name: 'http' }, { port: 53, protocol: 'UDP' }] } };

async function startAll({ objects = [service], env = {}, files } = {}) {
  const cluster = await startCluster(objects);
  // The controller next to the engine.
  const state = { ready: true, class: 'aerish', ingresses: [], objects: [], sites: [], notes: [] };
  const controller = await listen((req, res) => { if (req.headers['x-aerish-key'] !== KEY) { res.writeHead(403); return res.end(); } res.writeHead(200, { 'Content-Type': 'application/json' }); return res.end(JSON.stringify(state)); });
  const c = await startConsole({ files, env: { KUBERNETES_UI: 'write', KUBERNETES_API: cluster.url, WAF_CONTROLLER_PORT: String(controller.port), WAF_CONTROL_KEY: KEY, GATEWAY_FILES: 'true', ...env } });
  const stop = async () => { await c.stop(); await cluster.stop(); await new Promise((r) => { controller.server.closeAllConnections(); controller.server.close(r); }); };
  return { c, cluster, state, stop };
}
const rule = (over = {}) => ({ host: 'app.test', path: '/', type: 'Prefix', service: 'web', port: 80, ...over });

test('gateway pods get the files with the key, and hear of a change at once', async () => {
  const site = [{ id: '1', domain: 'a.test' }];
  const { c, stop } = await startAll({ files: { 'sites.json': JSON.stringify(site, null, 1) + '\n', 'certs/a.test/fullchain.pem': 'CHAIN', 'certs/a.test/privkey.pem': 'KEY', 'certs/a.test/source.json': '{}' } });
  try {
    const visitor = c.client(); const url = '/internal/gateway/files';
    assert.equal((await visitor.get(url)).status, 403);
    assert.equal((await visitor.get(url, { headers: { 'X-Aerish-Key': 'x' } })).status, 403);
    const headers = { 'X-Aerish-Key': KEY };
    const first = await visitor.get(url, { headers });
    const file = (r, name) => Buffer.from(r.body.files[name] || '', 'base64').toString();
    assert.equal(file(first, 'sites.json'), fs.readFileSync(c.file('sites.json'), 'utf8'));
    assert.equal(file(first, 'certs/a.test/privkey.pem'), 'KEY');
    assert.equal(first.body.files['certs/a.test/source.json'], undefined);
    for (const f of ['geo/ip-country-ipv4.csv.gz', 'geo/ip-country-ipv6.csv.gz']) assert.ok(zlib.gunzipSync(Buffer.from(first.body.files[f], 'base64')).length > 1000, f);
    const known = { ...headers, 'If-None-Match': first.headers.etag };
    assert.equal((await visitor.get(url + '?wait=0', { headers: known })).status, 304);
    const waiting = visitor.get(url + '?wait=20', { headers: known }); const began = Date.now();
    // Like the Console itself: in one step, or a busy machine reads the file while it is still empty.
    setTimeout(() => { fs.writeFileSync(c.file('sites.json.new'), '[]'); fs.renameSync(c.file('sites.json.new'), c.file('sites.json')); }, 300);
    const second = await waiting;
    assert.equal(second.status, 200); assert.equal(file(second, 'sites.json'), '[]');
    assert.ok(Date.now() - began < 5000);
  } finally { await stop(); }
});

// console-12: every waiting pod looked at every certificate file, three times a second.
test('waiting gateway pods share one look at the files', () => {
  const data = fs.mkdtempSync(path.join(require('node:os').tmpdir(), 'aerish-look-'));
  const out = require('node:child_process').execFileSync(process.execPath, ['-e', `
    const fs = require('fs'); const p = require('path'); const { CERTS_DIR } = require('./lib/config'); const { serveGatewayFiles } = require('./lib/gateway-files');
    const cert = (d, text) => { fs.mkdirSync(p.join(CERTS_DIR, d), { recursive: true }); fs.writeFileSync(p.join(CERTS_DIR, d, 'fullchain.pem'), text); };
    let looks = 0; const readdir = fs.readdirSync; fs.readdirSync = (...a) => { looks += 1; return readdir(...a); };
    const ask = (wait, etag) => new Promise((done) => { const res = { writeHead(s, h) { this.s = s; this.h = h; }, end() { done({ status: this.s, etag: this.h.ETag, at: Date.now() }); } }; serveGatewayFiles({ method: 'GET', headers: { 'x-aerish-key': process.env.WAF_CONTROL_KEY, 'if-none-match': etag } }, res, new URL('http://x/?wait=' + wait)); });
    const all = (n, ...a) => Promise.all(Array.from({ length: n }, () => ask(...a)));
    (async () => {
      const result = [];
      for (const folders of [3, 250]) {
        for (let i = 0; i < folders; i += 1) cert('s' + i + '.test', 'x');
        const { etag } = await ask(0, ''); looks = 0;
        const idle = (await all(20, 2, etag)).every((r) => r.status === 304); const shared = looks - 20;
        const waiting = all(20, 10, etag); await new Promise((r) => setTimeout(r, 100)); const changed = Date.now(); cert('s1.test', 'renewed' + folders);
        const news = await waiting; result.push({ folders, idle, shared, all: news.every((r) => r.status === 200 && r.etag !== etag), late: Math.max(...news.map((r) => r.at)) - changed });
      }
      console.log(JSON.stringify(result));
    })();`], { cwd: path.join(__dirname, '..'), env: { ...process.env, STORE: path.join(data, 'sites.json'), CERTS_DIR: path.join(data, 'certs'), WAF_CONTROL_KEY: KEY, WAF_ENGINE: 'coraza' } }).toString();
  fs.rmSync(data, { recursive: true });
  const [few, many] = JSON.parse(out);
  for (const r of [few, many]) assert.ok(r.idle && r.all, out);
  assert.ok(few.shared >= 3 && few.shared <= 8, 'one look per 300 ms, not one per pod: ' + out); assert.ok(many.shared <= 3, 'one per second with many certificates: ' + out);
  assert.ok(few.late < 1500 && many.late < 3000, out);
});

test('a new or unreadable volume is never handed out as an empty list of sites', async () => {
  const { c, stop } = await startAll({ files: { 'certs/a.test/fullchain.pem': 'CHAIN' } });
  const url = '/internal/gateway/files'; const headers = { 'X-Aerish-Key': KEY }; const list = c.file('sites.json');
  try {
    const visitor = c.client();
    fs.rmSync(list, { force: true });
    const fresh = await visitor.get(url, { headers });
    assert.equal(fresh.status, 200); assert.equal(fresh.headers['x-aerish-new'], '1');
    fs.writeFileSync(list, '[]'); // somebody removed the last site
    const emptied = await visitor.get(url, { headers });
    assert.equal(emptied.status, 200); assert.equal(emptied.headers['x-aerish-new'], undefined);
    fs.rmSync(list); fs.symlinkSync('sites.json', list); // cannot be read, for root as well
    assert.equal((await visitor.get(url, { headers })).status, 503);
    fs.rmSync(list); fs.writeFileSync(list + '.bak', '[]'); // lost, but there were sites
    assert.equal((await visitor.get(url, { headers })).status, 503);
    fs.writeFileSync(list, '[]');
    assert.equal((await visitor.get(url, { headers })).status, 200);
  } finally { await stop(); }
});

test('outside a cluster neither the files nor the page exist', async () => {
  const c = await startConsole({ env: { WAF_CONTROL_KEY: KEY } });
  try {
    assert.notEqual((await c.client().get('/internal/gateway/files', { headers: { 'X-Aerish-Key': KEY } })).status, 200);
    const admin = await c.login();
    assert.equal((await admin.get('/api/kubernetes')).status, 404);
    assert.doesNotMatch((await admin.get('/')).text, /href="\/kubernetes"/);
  } finally { await c.stop(); }
});

test('the logs of every gateway pod are copied line by line, also over a restart', async () => {
  const { cleanUp, localName } = require('../lib/jobs/gateway-logs');
  assert.equal(localName('blocked-2026-12-24.2.jsonl', 'gw-7d-x1'), 'blocked-2026-12-24.gw-7d-x1.2.jsonl');
  assert.equal(localName('../blocked-2026-12-24.jsonl', 'gw'), null);
  assert.equal(typeof cleanUp, 'function');

  const day = new Date().toISOString().slice(0, 10); const name = 'blocked-' + day + '.jsonl';
  const at = new Date().toISOString();
  const line = (id) => JSON.stringify({ id, timestamp: at, action: 'blocked', site: 'a.test', client_ip: '192.0.2.' + id, uri: '/?q=' + 'ü'.repeat(id) }) + '\n';
  let log = Buffer.from(line(1) + line(2) + '{"half');
  const asked = [];
  const engine = await listen((req, res) => {
    const u = new URL(req.url, 'http://x'); asked.push(u.pathname);
    if (u.pathname === '/logs') return res.end(JSON.stringify({ node: 'gw-1', files: [{ name, size: log.length }, { name: 'blocked-2020-01-01.jsonl', size: 9 }] }));
    if (u.pathname === '/logs/' + name) return res.end(log.subarray(Number(u.searchParams.get('from'))));
    res.writeHead(404); return res.end();
  });
  const c = await startConsole({ env: { GATEWAY_LOGS: 'true', GATEWAY_LOGS_MS: '50', WAF_CONTROL_URL: 'http://127.0.0.1:' + engine.port } });
  try {
    const copy = path.join(c.dir, 'log', 'blocked-' + day + '.gw-1.jsonl');
    const has = (text) => () => fs.existsSync(copy) && fs.readFileSync(copy, 'utf8') === text;
    await until('two whole lines', has(line(1) + line(2)));
    log = Buffer.from(line(1) + line(2) + line(3));
    await until('the third line', has(line(1) + line(2) + line(3)));
    assert.ok(!asked.includes('/logs/blocked-2020-01-01.jsonl'), 'older than what is kept');
    await c.restart(() => { log = Buffer.from(line(1) + line(2) + line(3) + line(4)); });
    await until('nothing twice after a restart', has(line(1) + line(2) + line(3) + line(4)));
  } finally { await c.stop(); await new Promise((r) => { engine.server.closeAllConnections(); engine.server.close(r); }); }
});

test('old copies are deleted, today stays', () => {
  const dir = fs.mkdtempSync(path.join(require('node:os').tmpdir(), 'aerish-logs-')); const data = fs.mkdtempSync(path.join(require('node:os').tmpdir(), 'aerish-logs-data-'));
  const out = require('node:child_process').execFileSync(process.execPath, ['-e', `
    const fs = require('fs'); const p = require('path'); const d = process.env.SECURITY_LOG_DIR; const day = (n) => new Date(Date.now() - n * 864e5).toISOString().slice(0, 10);
    for (const [n, node] of [[40, 'a'], [3, 'a'], [2, 'b'], [0, 'a']]) fs.writeFileSync(p.join(d, 'blocked-' + day(n) + '.' + node + '.jsonl'), 'x'.repeat(700000));
    fs.writeFileSync(p.join(d, 'other.txt'), ''); fs.writeFileSync(p.join(d, 'blocked-' + day(3) + '.2.jsonl'), 'x'.repeat(700000)); // of the engine here
    require('./lib/jobs/gateway-logs').cleanUp();
    console.log(fs.readdirSync(d).length + ' ' + Object.keys(JSON.parse(fs.readFileSync(p.dirname(process.env.STORE) + '/gateway-logs-dropped.json'))).length);`], { cwd: path.join(__dirname, '..'), env: { ...process.env, SECURITY_LOG_DIR: dir, STORE: path.join(data, 'sites.json'), SECURITY_LOG_RETENTION_DAYS: '30', SECURITY_LOG_TOTAL_MB: '1' } }).toString().trim();
  for (const d of [dir, data]) fs.rmSync(d, { recursive: true });
  assert.equal(out, '3 2'); // today, other.txt and the file of the engine here; two copies are not fetched again
});

// scale-cost-8: the statistics of a busy cluster left three days of 90 in the record of blocks.
test('statistics of many sites never push out the record of blocks', () => {
  const os = require('node:os'); const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'aerish-logs-')); const data = fs.mkdtempSync(path.join(os.tmpdir(), 'aerish-logs-data-'));
  const day = (n) => new Date(Date.now() - n * 864e5).toISOString().slice(0, 10); const MB = 1024 * 1024;
  // Files with a size but without content: 3 pods, 10 days, 195 MB of numbers and 2 MB of blocks each.
  for (let n = 0; n < 10; n += 1) for (const pod of ['gw-a', 'gw-b', 'gw-c']) for (const [kind, size] of [['stats', 195], ['blocked', 2], ['detected', 4]]) { const f = path.join(dir, kind + '-' + day(n) + '.' + pod + '.jsonl'); fs.writeFileSync(f, ''); fs.truncateSync(f, size * MB); }
  require('node:child_process').execFileSync(process.execPath, ['-e', "require('./lib/jobs/gateway-logs').cleanUp()"], { cwd: path.join(__dirname, '..'), env: { ...process.env, SECURITY_LOG_DIR: dir, STORE: path.join(data, 'sites.json'), SECURITY_LOG_RETENTION_DAYS: '90', SECURITY_LOG_TOTAL_MB: '2048' } });
  const left = fs.readdirSync(dir); const days = (kind) => new Set(left.filter((f) => f.startsWith(kind)).map((f) => f.slice(kind.length + 1, kind.length + 11)));
  const total = left.reduce((n, f) => n + fs.statSync(path.join(dir, f)).size, 0); const dropped = Object.keys(JSON.parse(fs.readFileSync(path.join(data, 'gateway-logs-dropped.json'))));
  for (const d of [dir, data]) fs.rmSync(d, { recursive: true });
  assert.deepEqual([days('blocked').size, days('detected').size], [10, 10]); assert.ok(days('stats').has(day(0)) && days('stats').size >= 3, [...days('stats')].join());
  assert.ok(total <= 2048 * MB && total > 1800 * MB, String(total / MB));
  assert.equal(left.length + dropped.length, 90, 'what was removed is not fetched again');
});

test('the page shows our Ingresses with their protection and problems', async () => {
  const { c, cluster, state, stop } = await startAll({ objects: [service, ingress('one', { labels: { 'app.kubernetes.io/managed-by': 'Helm' } }), ingress('two'), ingress('foreign', { cls: 'nginx' })] });
  try {
    Object.assign(state, { ingresses: ['shop/one', 'shop/two'], sites: [{ domain: 'one.test', mode: 'block', policy: 'strict', owner: 'shop/one' }, { domain: 'two.test', mode: 'monitor', owner: 'other/x' }],
      notes: [{ kind: 'Ingress', namespace: 'shop', name: 'one', reason: 'ServiceNotFound', message: 'The Service web does not exist.' }] });
    const admin = await c.login();
    const r = await admin.get('/api/kubernetes');
    assert.equal(r.status, 200); assert.equal(r.body.others, 1); assert.equal(r.body.locked, '');
    const [one, two] = r.body.ingresses;
    assert.deepEqual([one.name, one.settings.mode, one.managed_by, one.problems.length, one.served], ['one', 'block', 'Helm', 1, true]);
    assert.deepEqual([two.settings, two.owner], [null, 'other/x']);
    assert.deepEqual((await admin.get('/api/kubernetes/choices')).body.services, [{ namespace: 'shop', name: 'web', ports: [{ number: 80, name: 'http' }] }]);
    assert.match((await admin.get('/kubernetes')).text, /href="\/kubernetes"/);
    cluster.forbid = true;
    const refused = await admin.get('/api/kubernetes');
    assert.equal(refused.status, 403); assert.equal(refused.body.code, 'kube_forbidden');
  } finally { await stop(); }
});

test('publish, change and delete an application', async () => {
  const { c, cluster, stop } = await startAll();
  try {
    const admin = await c.login(); const api = '/api/kubernetes/ingresses';
    for (const [bad, field] of [[{ host: 'https://a.test' }, 'rules[0].host'], [{ path: 'x' }, 'rules[0].path'], [{ port: 70000 }, 'rules[0].port'], [{ service: 'A b' }, 'rules[0].service'], [{ type: 'Regex' }, 'rules[0].type']]) {
      const r = await admin.post(api, { namespace: 'shop', name: 'app', rules: [rule(bad)] });
      assert.equal(r.status, 400); assert.equal(r.body.field, field);
    }
    const body = { namespace: 'shop', name: 'app', rules: [rule(), rule({ path: '/api', service: 'api', port: 'http' }), rule({ host: '' })], tls: [{ hosts: ['app.test'], secret: 'app-tls' }], issuer: 'letsencrypt' };
    assert.equal((await admin.post(api, body)).status, 201);
    const made = cluster.get(ingress('app'));
    assert.equal(made.spec.ingressClassName, 'aerish');
    assert.deepEqual(made.spec.rules.map((r) => [r.host, r.http.paths.length]), [['app.test', 2], [undefined, 1]]);
    assert.deepEqual(made.spec.rules[0].http.paths[1].backend.service, { name: 'api', port: { name: 'http' } });
    assert.equal(made.metadata.annotations['cert-manager.io/cluster-issuer'], 'letsencrypt');
    assert.equal((await admin.post(api, body)).body.code, 'exists');

    const [seen] = (await admin.get('/api/kubernetes')).body.ingresses;
    const change = { version: seen.version, seen_rules: seen.rules, seen_tls: seen.tls, rules: [rule({ path: '/new' })], tls: [], issuer: '' };
    made.metadata.annotations['example.com/keep'] = 'yes'; made.metadata.labels.team = 'a'; cluster.put(made); // a new version, the same rules
    assert.equal((await admin.put(api + '/shop/app', change)).status, 200);
    const now = cluster.get(ingress('app'));
    assert.deepEqual([now.spec.rules[0].http.paths[0].path, now.spec.tls, now.metadata.annotations, now.metadata.labels.team], ['/new', undefined, { 'example.com/keep': 'yes' }, 'a']);
    assert.equal((await admin.put(api + '/shop/app', change)).body.code, 'conflict'); // somebody changed the rules

    assert.equal((await admin.put(api + '/shop/app/protection', { settings: { mode: 'block' } })).status, 200);
    assert.equal((await admin.del(api + '/shop/app')).status, 200);
    assert.equal([...cluster.store.values()].filter((o) => o.kind !== 'Service').length, 0);
    const audit = c.read('audit.log'); for (const a of ['create', 'update', 'delete']) assert.match(JSON.stringify(audit), new RegExp('kubernetes\\.ingress\\.' + a));
  } finally { await stop(); }
});

test('protection goes into a WafPolicy and keeps what the page does not know', async () => {
  const policy = (name, targets, settings) => ({ kind: 'WafPolicy', metadata: { namespace: 'shop', name }, spec: { targetRefs: targets.map((t) => ({ kind: 'Ingress', name: t })), settings } });
  const { c, cluster, stop } = await startAll({ objects: [service, ingress('one'), ingress('two'), ingress('three'), policy('mine', ['one'], { mode: 'monitor', geo_block: { mode: 'block', countries: ['XX'] }, access_rules: { trusted_ips: ['192.0.2.1'] } }), policy('both', ['two', 'three'], {})] });
  try {
    const admin = await c.login(); const put = (name, settings) => admin.put('/api/kubernetes/ingresses/shop/' + name + '/protection', { settings });
    assert.equal((await put('one', { mode: 'block', rate_limit: { enabled: true, rate: 5, burst: 9 }, access_rules: { block_ips: ['203.0.113.7'] }, rule_exceptions: [{ rule_id: 942100, scoped: true, path: '/q', path_match: 'exact', evil: 1 }] })).status, 200);
    assert.deepEqual(cluster.get(policy('mine', [])).spec.settings, {
      mode: 'block', geo_block: { mode: 'block', countries: ['XX'] }, access_rules: { trusted_ips: ['192.0.2.1'], block_ips: ['203.0.113.7'] },
      rate_limit: { key: 'ip', enabled: true, rate: 5, burst: 9 }, rule_exceptions: [{ rule_id: 942100, scoped: true, enabled: true, path: '/q', path_match: 'exact' }],
    });
    assert.equal((await put('two', { mode: 'off' })).body.code, 'shared_policy');
    for (const [bad, field] of [[{ mode: 'blok' }, 'mode'], [{ access_rules: { allow_ips: ['office'] } }, 'access_rules.allow_ips'], [{ rate_limit: { enabled: true, rate: 0, burst: 1 } }, 'rate_limit.rate']]) assert.equal((await put('one', bad)).body.field, field);
  } finally { await stop(); }
});

test('the newer settings of a site are in a WafPolicy with the same checks', async () => {
  const { c, cluster, stop } = await startAll({ objects: [service, ingress('one')] });
  const policy = () => cluster.get({ kind: 'WafPolicy', metadata: { namespace: 'shop', name: 'one' } }).spec.settings;
  try {
    const admin = await c.login(); const put = (settings) => admin.put('/api/kubernetes/ingresses/shop/one/protection', { settings });
    // Everything the Console can store for a site, and the definition of WafPolicy knows all of it.
    const text = (f) => JSON.parse(fs.readFileSync(path.join(__dirname, '../../../..', f), 'utf8')); const sites = text('deployment/dev/coraza/testdata/console_limits.json');
    const unknown = (v, s, at) => (!s || s['x-kubernetes-preserve-unknown-fields'] ? (s ? [] : [at]) : Array.isArray(v) ? v.flatMap((x) => unknown(x, s.items, at + '[]')) : v && typeof v === 'object' ? Object.keys(v).flatMap((k) => unknown(v[k], (s.properties || {})[k], at + '.' + k)) : s.enum && !s.enum.includes(v) ? [at + '=' + v] : []);
    const schema = text('deployment/kubernetes/chart/aerish-waf/files/site-settings.schema.json').properties;
    for (const { sticky, maintenance, compression, cache, websocket, bot_block, api_security: { graphql, jwt }, custom_rules } of sites) {
      const all = { sticky, maintenance, compression, cache, websocket, bot_block, api_security: { enabled: true, graphql, jwt }, custom_rules };
      const r = await put(all); assert.equal(r.status, 200, r.text); assert.equal(r.body.warnings, undefined);
      for (const [k, v] of Object.entries(all)) if (v !== undefined) { assert.deepEqual(k === 'api_security' ? { enabled: true, graphql: policy()[k].graphql, jwt: policy()[k].jwt } : policy()[k], v, k); assert.deepEqual(unknown(policy()[k], schema[k], k), []); }
    }
    // One is changed, the others stay; null takes a value out, so that the defaults count again.
    assert.equal((await put({ sticky: null, websocket: { mode: 'monitor' } })).status, 200); assert.deepEqual([policy().sticky, policy().websocket, policy().cache], [undefined, { mode: 'monitor' }, sites[2].cache]);
    // Wrong values: the same sentences and fields as for a site, and nothing is written.
    const before = JSON.stringify(policy());
    for (const { settings, field } of text('deployment/dev/coraza/testdata/console_refused.json')) { if (settings.health_check || settings.routes) continue; const r = await put(settings); assert.deepEqual([r.status, r.body.field], [400, field], r.text); }
    assert.deepEqual([(await put({ routes: [{ path: '/admin' }] })).body.field], ['routes'], 'the Ingress says these itself');
    assert.equal(JSON.stringify(policy()), before);
    // A rule can hold a secret value: the audit log says only that the rules changed.
    assert.equal((await put({ custom_rules: [{ when: [{ field: 'header', name: 'X-Kunci', op: 'equals', value: 'rahasia-dapur' }] }] })).status, 200);
    const audit = JSON.stringify(c.read('audit.log')); assert.match(audit, /kubernetes\.policy\.update/); assert.ok(!audit.includes('rahasia-dapur'));
    // A cluster whose definition is older drops fields without a word.
    cluster.trim = (s) => { delete s.websocket; for (const r of s.custom_rules || []) delete r.when; };
    const old = await put({ websocket: { mode: 'block' }, compression: { enabled: true } }); assert.deepEqual([old.status, old.body.code, old.body.field], [409, 'old_crd', 'websocket']);
    const rules = await put({ custom_rules: [{ when: [{ field: 'path', op: 'prefix', value: '/a' }] }] }); assert.deepEqual([rules.status, rules.body.field], [409, 'custom_rules']);
  } finally { await stop(); }
});

test('no way around the second approval, other controllers, roles and read-only', async () => {
  const objects = () => [service, ingress('one'), ingress('foreign', { cls: 'nginx' }), ingress('odd', { spec: { defaultBackend: { service: { name: 'web', port: { number: 80 } } } } })];
  const { c, cluster, stop } = await startAll({ objects: objects(), files: { 'settings.json': { approval: { required: true } } } });
  try {
    const admin = await c.login(); const before = JSON.stringify([...cluster.store]);
    assert.equal((await admin.get('/api/kubernetes')).body.locked, 'approval');
    assert.equal((await admin.put('/api/kubernetes/ingresses/shop/one/protection', { settings: { mode: 'off' } })).body.code, 'approval');
    assert.equal((await admin.del('/api/kubernetes/ingresses/shop/one')).body.code, 'approval');
    assert.equal(JSON.stringify([...cluster.store]), before);
  } finally { await stop(); }
  const two = await startAll({ objects: objects() });
  try {
    const admin = await two.c.login(); const at = '/api/kubernetes/ingresses/shop/';
    assert.equal((await admin.del(at + 'foreign')).body.code, 'not_ours');
    assert.equal((await admin.put(at + 'odd', { rules: [rule()] })).body.code, 'beyond_form');
    assert.equal((await two.c.client().get('/api/kubernetes')).status, 401);
  } finally { await two.stop(); }
  const three = await startAll({ objects: objects(), env: { KUBERNETES_UI: 'read' } });
  try {
    const admin = await three.c.login();
    assert.equal((await admin.get('/api/kubernetes')).body.locked, 'read_only');
    assert.equal((await admin.del('/api/kubernetes/ingresses/shop/one')).body.code, 'read_only');
  } finally { await three.stop(); }
});

// ---- Gateway API, sign-in, CORS and canary ------------------------------------------------
const PAGE = '/api/kubernetes';
const gatewayObject = (name, { cls = 'aerish', listeners = [{ name: 'web', port: 80, protocol: 'HTTP' }, { name: 'tls', port: 443, protocol: 'HTTPS', hostname: '*.shop.test' }], status } = {}) => ({ kind: 'Gateway', metadata: { namespace: 'infra', name, generation: 2 }, spec: { gatewayClassName: cls, listeners }, status });
const route = (name, { kind = 'HTTPRoute', gateway = 'public', spec = {}, status, annotations } = {}) => ({ kind, metadata: { namespace: 'shop', name, generation: 1, annotations }, spec: { parentRefs: [{ namespace: 'infra', name: gateway }], hostnames: [name + '.shop.test'], rules: [{ backendRefs: [{ name: 'web', port: 80 }] }], ...spec }, status });

test('Gateways and routes stand next to the Ingresses, with what is wrong with them', async () => {
  const bad = (type, reason, message, more = {}) => ({ type, status: 'False', reason, message, ...more });
  const { c, cluster, state, stop } = await startAll({ objects: [service, ingress('one'),
    gatewayObject('public', { status: { addresses: [{ type: 'IPAddress', value: '203.0.113.9' }], conditions: [{ type: 'Accepted', status: 'True', reason: 'Accepted' }, bad('Programmed', 'Invalid', 'from the last version', { observedGeneration: 1 })],
      listeners: [{ name: 'web', attachedRoutes: 2, conditions: [{ type: 'Conflicted', status: 'False', reason: 'NoConflicts', message: '' }] }, { name: 'tls', attachedRoutes: 1, conditions: [bad('ResolvedRefs', 'InvalidCertificateRef', 'no Secret tls'), { type: 'Conflicted', status: 'True', reason: 'HostnameConflict', message: 'twice' }] }] } }),
    gatewayObject('foreign', { cls: 'nginx' }), gatewayObject('renamed', { cls: 'edge' }),
    route('app', { spec: { rules: [{ matches: [{ path: { type: 'PathPrefix', value: '/' } }, { path: { type: 'Exact', value: '/x' } }], backendRefs: [{ name: 'web', port: 80, weight: 9 }, { name: 'web2', namespace: 'beta', port: 81, weight: 1 }] }, { matches: [{ path: { value: '/old' } }], filters: [{ type: 'RequestRedirect' }] }] },
      status: { parents: [{ parentRef: { namespace: 'infra', name: 'public' }, conditions: [bad('ResolvedRefs', 'BackendNotFound', 'no Service web2')] }, { parentRef: { namespace: 'infra', name: 'foreign' }, conditions: [bad('Accepted', 'NotAllowedByListeners', 'not ours')] }] } }),
    route('api', { kind: 'GRPCRoute', annotations: { 'waf.aerish.com/auth-type': 'basic', 'waf.aerish.com/auth-secret': 'users', 'nginx.ingress.kubernetes.io/enable-cors': 'true' }, spec: { hostnames: undefined, parentRefs: [{ namespace: 'infra', name: 'public', sectionName: 'tls' }], rules: [{ matches: [{ method: { service: 'shop.Cart', method: 'Add' } }], backendRefs: [{ name: 'cart', port: 9000 }] }] } }),
    route('elsewhere', { gateway: 'foreign' })] });
  try {
    cluster.gatewayApi = true; cluster.classes = [{ metadata: { name: 'edge' }, spec: { controllerName: 'waf.aerish.com/gateway-controller' } }, { metadata: { name: 'nginx' }, spec: { controllerName: 'nginx.org/x' } }];
    Object.assign(state, { ingresses: ['shop/one'], objects: [{ kind: 'Ingress', namespace: 'shop', name: 'one' }, { kind: 'HTTPRoute', namespace: 'shop', name: 'app' }, { kind: 'Gateway', namespace: 'infra', name: 'public' }],
      // An HTTPRoute and an Ingress may have the same name.
      sites: [{ domain: 'app.shop.test', mode: 'block', policy: 'strict', owner: 'shop/app', owner_kind: 'HTTPRoute' }, { domain: 'one.test', mode: 'monitor', owner: 'shop/one', owner_kind: 'HTTPRoute' }],
      notes: [{ kind: 'HTTPRoute', namespace: 'shop', name: 'app', reason: 'ServiceNotFound', message: 'The Service web2 does not exist.' }, { kind: 'Ingress', namespace: 'shop', name: 'app', reason: 'X', message: 'another object' }] });
    const admin = await c.login(); const { body } = await admin.get(PAGE);
    assert.equal(body.gateway_api, 'ok');
    assert.deepEqual(body.gateways.map((g) => g.name), ['public', 'renamed']);
    const g = body.gateways[0];
    assert.deepEqual([g.served, g.addresses, g.listeners.map((l) => l.routes), g.hosts], [true, ['203.0.113.9'], [2, 1], ['*', '*.shop.test']]);
    assert.deepEqual(g.problems.map((p) => [p.where, p.reason]), [['tls', 'InvalidCertificateRef'], ['tls', 'HostnameConflict']]);
    assert.deepEqual(body.routes.map((r) => r.kind + ' ' + r.name), ['GRPCRoute api', 'HTTPRoute app']);
    const [api, app] = body.routes;
    assert.deepEqual([app.settings.mode, app.served, app.hosts, app.problems.map((p) => p.reason)], ['block', true, ['app.shop.test'], ['ServiceNotFound', 'BackendNotFound']]);
    assert.deepEqual(app.rules.map((r) => [r.path, r.type, r.service, r.share, r.redirect]), [['/', 'Prefix', 'web', 90, undefined], ['/', 'Prefix', 'beta/web2', 10, undefined], ['/x', 'Exact', 'web', 90, undefined], ['/x', 'Exact', 'beta/web2', 10, undefined], ['/old', 'Prefix', '', undefined, true]]);
    assert.deepEqual([api.hosts, api.rules[0].path, api.served, api.https], [['*.shop.test'], '/shop.Cart/Add', false, true]);
    assert.deepEqual([api.options.auth.basic.secretName, api.options.cors, app.options.auth], ['users', null, null]);
    assert.deepEqual([body.ingresses[0].settings, body.ingresses[0].owner_kind], [null, 'HTTPRoute']);
  } finally { await stop(); }
});

test('a cluster without the Gateway API, without the right to it, or with an older controller', async () => {
  const { c, cluster, state, stop } = await startAll({ objects: [service, ingress('one'), gatewayObject('public'), route('app')] });
  try {
    delete state.objects; Object.assign(state, { ingresses: ['shop/one'], sites: [{ domain: 'one.test', mode: 'block', owner: 'shop/one' }] });
    const admin = await c.login(); const get = async () => (await admin.get(PAGE)).body;
    let v = await get();
    assert.deepEqual([v.ok, v.gateway_api, v.gateways, v.routes, v.ingresses[0].settings.mode, v.ingresses[0].served], [true, 'missing', [], [], 'block', true]);
    cluster.gatewayApi = 'forbidden'; v = await get();
    assert.deepEqual([v.ok, v.gateway_api, v.gateways, v.ingresses.length], [true, 'forbidden', [], 1]);
    cluster.gatewayApi = true; v = await get();
    assert.deepEqual([v.gateways[0].served, v.routes[0].served, v.routes[0].name], [null, null, 'app']);
    // An older controller would ignore the sign-in and serve the application to everybody.
    const auth = { basic: { secretName: 'users' } }; const before = JSON.stringify([...cluster.store]);
    assert.equal((await admin.put(PAGE + '/httproutes/shop/app/protection', { auth })).body.code, 'old_gateway');
    assert.equal((await admin.post(PAGE + '/ingresses', { namespace: 'shop', name: 'new', rules: [rule()], auth })).body.code, 'old_gateway');
    assert.equal((await admin.post(PAGE + '/ingresses', { namespace: 'shop', name: 'new', rules: [rule()], canary: { weight: 5 } })).body.code, 'old_gateway');
    assert.equal(JSON.stringify([...cluster.store]), before);
  } finally { await stop(); }
});

test('sign-in and CORS of routes and Gateways go into a WafPolicy', async () => {
  const { c, cluster, state, stop } = await startAll({ objects: [service, ingress('app'), gatewayObject('public'), route('app'), route('elsewhere', { gateway: 'foreign' })] });
  const policies = () => [...cluster.store.values()].filter((o) => o.kind === 'WafPolicy');
  try {
    cluster.gatewayApi = true; const admin = await c.login(); const put = (what, body) => admin.put(PAGE + '/' + what + '/protection', body);
    const auth = { basic: { secretName: 'users', realm: 'Shop' }, external: { url: 'http://auth.shop.svc/verify', signin: 'https://login.test/?rd=$escaped_request_uri' }, satisfy: 'any' };
    const cors = { allowOrigins: ['https://*.shop.test'], allowMethods: ['GET'], allowHeaders: [], exposeHeaders: [], allowCredentials: true, maxAge: 600 };
    const made = await put('httproutes/shop/app', { auth, cors }); assert.equal(made.status, 200, made.text);
    const [p] = policies();
    assert.deepEqual(p.spec, { targetRefs: [{ group: 'gateway.networking.k8s.io', kind: 'HTTPRoute', name: 'app' }], auth, cors: { allowOrigins: ['https://*.shop.test'], allowMethods: ['GET'], allowCredentials: true, maxAge: 600 } });
    // The Ingress with the same name has nothing to do with it, and gets a policy with another name.
    assert.equal((await put('ingresses/shop/app', { settings: { mode: 'block' } })).status, 200);
    assert.deepEqual(policies().map((x) => [x.metadata.name, x.spec.targetRefs[0].kind]), [['app', 'HTTPRoute'], ['app-2', 'Ingress']]);
    let v = (await admin.get(PAGE)).body;
    assert.deepEqual([v.routes[0].auth, v.ingresses[0].auth], [auth, null]);

    // What this page has no field for stays; null takes the sign-in away.
    p.spec.auth.external.method = 'HEAD'; cluster.put(p);
    assert.equal((await put('httproutes/shop/app', { auth: { external: { url: 'https://auth.test/' } } })).status, 200);
    assert.deepEqual(cluster.get(p).spec.auth, { external: { method: 'HEAD', url: 'https://auth.test/' } });
    for (const [bad, field] of [[{ auth: {} }, 'auth'], [{ auth: { basic: { secretName: '' } } }, 'auth.basic.secretName'], [{ auth: { basic: { secretName: 'a', realm: 'a"b' } } }, 'auth.basic.realm'], [{ auth: { external: { url: 'auth.test' } } }, 'auth.external.url'],
      [{ auth: { external: { url: 'http://127.1:18081/reload' } } }, 'auth.external.url'], [{ auth: { external: { url: 'https://auth.test/$uid' } } }, 'auth.external.url'], [{ auth: { external: { url: 'https://auth.test/', signin: 'https://a.test/$cookie_x' } } }, 'auth.external.signin'],
      [{ auth: { external: { url: 'https://u:p@auth.test/' } } }, 'auth.external.url'], [{ auth: { external: { url: 'https://auth.test/', signin: 'javascript:alert(1)' } } }, 'auth.external.signin'], [{ auth: { ...auth, satisfy: 'none' } }, 'auth.satisfy'],
      [{ cors: { allowOrigins: [] } }, 'cors.allowOrigins'], [{ cors: { allowOrigins: ['https://a.test/x'] } }, 'cors.allowOrigins'], [{ cors: { allowOrigins: ['*'], allowCredentials: true } }, 'cors.allowOrigins'], [{ cors: { allowOrigins: ['*'], allowCredentials: false, allowMethods: ['get it'] } }, 'cors.allowMethods'], [{ cors: { allowOrigins: ['*'], allowCredentials: false, maxAge: -1 } }, 'cors.maxAge']]) {
      const r = await put('httproutes/shop/app', bad); assert.deepEqual([r.status, r.body.field], [400, field], JSON.stringify(bad));
    }
    assert.equal((await put('httproutes/shop/app', { auth: null })).status, 200);
    assert.equal(cluster.get(p).spec.auth, undefined); assert.equal(cluster.get(p).spec.cors.maxAge, 600);

    assert.equal((await put('gateways/infra/public', { settings: { mode: 'block', policy: 'strict' } })).status, 200);
    assert.equal((await put('gateways/infra/public', { settings: { mode: null } })).status, 200);
    v = (await admin.get(PAGE)).body; assert.deepEqual(v.gateways[0].settings, { policy: 'strict' });
    assert.equal((await put('httproutes/shop/elsewhere', { auth })).body.code, 'not_ours');
    for (const r of [await admin.del(PAGE + '/httproutes/shop/app'), await admin.put(PAGE + '/gateways/infra/public', {}), await admin.post(PAGE + '/httproutes', {})]) assert.equal(r.status, 405);
    assert.equal((await put('secrets/shop/app', { auth })).status, 404); assert.equal((await put('constructor/shop/app', { auth })).status, 404);
    // The old definition of WafPolicy would drop the sign-in without a word.
    cluster.oldCrd = true;
    assert.equal((await put('httproutes/shop/app', { auth })).body.code, 'old_crd');
    assert.match(JSON.stringify(c.read('audit.log')), /HTTPRoute shop\/app/);
  } finally { await stop(); }
});

test('an Ingress keeps sign-in, CORS, canary and protocol in annotations', async () => {
  const nginx = 'nginx.ingress.kubernetes.io/'; const own = 'waf.aerish.com/';
  const { c, cluster, stop } = await startAll({ objects: [service, ingress('moved', { annotations: { [nginx + 'canary']: 'true', [nginx + 'canary-weight']: '30', [nginx + 'canary-weight-total']: '200', [nginx + 'auth-url']: 'https://auth.test/' } })] });
  try {
    const admin = await c.login(); const api = PAGE + '/ingresses';
    const body = { namespace: 'shop', name: 'app', rules: [rule()], protocol: 'GRPCS', canary: { weight: 20, header: 'X-Canary', cookie: '' }, auth: { basic: { secretName: 'users', realm: 'Shop' } }, cors: { allowOrigins: ['https://a.test', 'https://b.test'], allowCredentials: false, maxAge: 600 } };
    for (const [bad, field] of [[{ protocol: 'FCGI' }, 'protocol'], [{ canary: { weight: 101 } }, 'canary.weight'], [{ canary: {} }, 'canary.weight'], [{ canary: { weight: 1, header: 'a b' } }, 'canary.header'], [{ auth: {} }, 'auth']]) assert.equal((await admin.post(api, { ...body, ...bad })).body.field, field);
    const r = await admin.post(api, body); assert.equal(r.status, 201, r.text);
    const notes = () => cluster.get(ingress('app')).metadata.annotations;
    assert.deepEqual(notes(), { [own + 'backend-protocol']: 'GRPCS', [own + 'canary']: 'true', [own + 'canary-weight']: '20', [own + 'canary-by-header']: 'X-Canary', [own + 'auth-type']: 'basic', [own + 'auth-secret']: 'users', [own + 'auth-realm']: 'Shop', [own + 'enable-cors']: 'true', [own + 'cors-allow-origin']: 'https://a.test, https://b.test', [own + 'cors-allow-credentials']: 'false', [own + 'cors-max-age']: '600' });
    const [app, moved] = (await admin.get(PAGE)).body.ingresses;
    assert.deepEqual([app.options.canary.share, app.options.auth.basic.secretName, app.options.cors.allowOrigins.length, app.options.nginx], [20, 'users', 2, []]);
    assert.deepEqual([moved.options.canary.share, moved.options.auth.external.url, moved.options.nginx], [15, 'https://auth.test/', ['canary', 'auth']]);

    // Paths alone: the sign-in stays. With null it goes.
    const seen = (x) => ({ version: x.version, seen_rules: x.rules, seen_tls: x.tls, seen_options: x.options });
    assert.equal((await admin.put(api + '/shop/app', { ...seen(app), rules: [rule({ path: '/v2' })] })).status, 200);
    assert.equal(notes()[own + 'auth-secret'], 'users');
    const [now] = (await admin.get(PAGE)).body.ingresses;
    const other = cluster.get(ingress('app')); other.metadata.annotations[own + 'auth-secret'] = 'others'; cluster.put(other);
    assert.equal((await admin.put(api + '/shop/app', { ...seen(now), rules: [rule()], auth: null })).body.code, 'conflict');
    // A leftover of the external sign-in would close the path.
    const odd = cluster.get(ingress('app')); Object.assign(odd.metadata.annotations, { [own + 'auth-url']: 'https://auth.test/', [own + 'auth-method']: 'HEAD', [own + 'satisfy']: 'any' }); cluster.put(odd);
    const [half] = (await admin.get(PAGE)).body.ingresses; assert.equal(half.options.auth.satisfy, 'any');
    assert.equal((await admin.put(api + '/shop/app', { ...seen(half), rules: [rule()], auth: { basic: { secretName: 'users' } } })).status, 200);
    assert.deepEqual(Object.keys(notes()).filter((k) => /auth|satisfy/.test(k)).sort(), [own + 'auth-secret', own + 'auth-type']);
    const [last] = (await admin.get(PAGE)).body.ingresses;
    assert.equal((await admin.put(api + '/shop/app', { ...seen(last), rules: [rule()], auth: null, cors: null, canary: null, protocol: 'HTTP' })).status, 200);
    assert.deepEqual(notes(), {});
    assert.equal((await admin.put(api + '/shop/moved', { ...seen(moved), rules: [rule()], auth: null })).body.code, 'nginx_annotation');
    assert.match(JSON.stringify(c.read('audit.log')), /sign-in: Secret users/);
  } finally { await stop(); }
});
