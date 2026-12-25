#!/usr/bin/env node
'use strict';
// The whole product in a real cluster: k3s in one Docker container, installed with Helm or
// from the static manifest. Takes about two minutes with images that are already built.
//
//   node deployment/kubernetes/test/e2e.js              build the images, start, test, clean up
//   E2E_INSTALL=manifest ...                            install with "kubectl apply" instead of Helm
//   E2E_IPV6=1 ...                                  a cluster with IPv4 and IPv6, and visitors over IPv6 (Helm only)
//   E2E_SKIP_BUILD=1 E2E_KEEP=1 ...                     use the images of the last run, keep the cluster
//   E2E_REUSE=<folder printed by E2E_KEEP> ...          test again in the cluster that was kept
//
// Needs docker, kubectl, openssl, Node 22, helm and go (for the CRDs of the Gateway API). Touches no other cluster: it uses a kubeconfig of its own.
const { execFileSync, spawnSync } = require('node:child_process');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const http = require('node:http');
const https = require('node:https');
const os = require('node:os');
const path = require('node:path');

const HERE = __dirname; const KUBE = path.join(HERE, '..'); const DEPLOYMENT = path.join(KUBE, '..');
const NODE = 'aerish-k8s-e2e'; const K3S = process.env.K3S_IMAGE || 'rancher/k3s:v1.33.6-k3s1';
const GATEWAY = 'aerish-k8s-test/waf-gateway:e2e'; const CONSOLE = 'aerish-k8s-test/console:e2e';
const MANIFEST = process.env.E2E_INSTALL === 'manifest';
// The network of the cluster has addresses that belong to Indonesia, so that visitors come from there.
const SIX = process.env.E2E_IPV6 ? { network: NODE + '-net', subnet: '2001:448a:ffff:e2e::/64', node: '2001:448a:ffff:e2e::10', visitor: '2001:448a:ffff:e2e::20', american: '2001:4860:ffff:e2e::20', americanSide: '2001:4860:ffff:e2e::10' } : null;
const REUSE = process.env.E2E_REUSE || ''; const KEEP = REUSE || process.env.E2E_KEEP;
const work = REUSE || fs.mkdtempSync(path.join(os.tmpdir(), 'aerish-k8s-e2e-'));
const passwordFile = path.join(work, 'password');
if (!REUSE) fs.writeFileSync(passwordFile, 'uji-' + crypto.randomBytes(9).toString('hex'), { mode: 0o600 });
const PASSWORD = fs.readFileSync(passwordFile, 'utf8');
let ports; let failures = 0; const started = Date.now();

const run = (cmd, args, opts = {}) => execFileSync(cmd, args, { encoding: 'utf8', stdio: ['pipe', 'pipe', 'pipe'], maxBuffer: 1 << 28, env: { ...process.env, KUBECONFIG: path.join(work, 'kubeconfig') }, ...opts });
const kubectl = (...args) => run('kubectl', args);
const apply = (...objects) => run('kubectl', ['apply', '-f', '-'], { input: objects.map((o) => (typeof o === 'string' ? o : JSON.stringify(o))).join('\n---\n') });
const get = (...args) => JSON.parse(kubectl('get', ...args, '-o', 'json'));
const sleep = (ms) => new Promise((r) => { setTimeout(r, ms); });
const log = (text) => console.log('[' + String(Math.round((Date.now() - started) / 1000)).padStart(3) + ' s] ' + text);

// One request to the gateway, by the published port of the k3s container.
function visit(host, url = '/', { tls = false, method = 'GET', headers = {}, body, ca } = {}) {
  return new Promise((resolve, reject) => {
    const req = (tls ? https : http).request({ host: '127.0.0.1', port: ports[tls ? 443 : 80], path: url, method, agent: false, timeout: 10000, servername: tls ? host : undefined, rejectUnauthorized: Boolean(ca), ca, headers: { Host: host, 'User-Agent': 'Mozilla/5.0 (X11; Linux x86_64) e2e', Accept: '*/*', ...headers } }, (res) => {
      const cert = tls ? res.socket.getPeerCertificate() : null; const chunks = [];
      res.on('data', (c) => chunks.push(c)); res.on('error', reject);
      res.on('end', () => { const text = Buffer.concat(chunks).toString(); let json = null; try { json = JSON.parse(text); } catch (_) { /* a page */ } resolve({ status: res.statusCode, headers: res.headers, text, json, cert }); });
    });
    req.on('timeout', () => req.destroy(new Error('timeout'))); req.on('error', reject); req.end(body);
  });
}
async function until(what, check, seconds = 30) {
  let last; for (const end = Date.now() + seconds * 1000; Date.now() < end; await sleep(250)) { try { const v = await check(); if (v) return v; last = v; } catch (e) { last = e.message; } }
  throw new Error('waited ' + seconds + ' s in vain for ' + what + ' (last: ' + String(last).slice(0, 300) + ')');
}
// Two gateway pods read every change, each by itself, and a request reaches either of them. One good answer says nothing
// about the other pod, so there must be many in a row.
const everywhere = (what, check, seconds) => until(what, async () => { for (let i = 0; i < 20; i += 1) { const v = await check(); if (!v) return v; } return true; }, seconds);
async function test(name, fn) {
  const at = Date.now();
  try { await fn(); log('ok   ' + name + ' (' + (Date.now() - at) + ' ms)'); } catch (e) { failures += 1; log('FAIL ' + name + '\n       ' + String(e.message).split('\n').slice(0, 12).join('\n       ')); }
}
// Requests one after another in several lines while fn runs; returns how many failed.
async function whileVisiting(host, fn, good = (r) => r.status === 200) {
  let stop = false; let total = 0; const bad = [];
  const line = async () => { while (!stop) { total += 1; try { const r = await visit(host); if (!good(r)) bad.push(r.status); } catch (e) { bad.push(e.code || e.message); } await sleep(15); } };
  const lines = Array.from({ length: 4 }, line);
  try { await fn(); } finally { stop = true; await Promise.all(lines); }
  return { total, bad };
}
const ingress = (name, host, { paths, annotations = {}, tls, ns = 'shop', cls = 'aerish', spec } = {}) => ({
  apiVersion: 'networking.k8s.io/v1', kind: 'Ingress', metadata: { name, namespace: ns, annotations },
  spec: spec || { ingressClassName: cls, ...(tls ? { tls: [{ hosts: [host], secretName: tls }] } : {}), rules: [{ host, http: { paths: (paths || [['/', 'web', { number: 80 }]]).map(([p, service, port, type]) => ({ path: p, pathType: type || 'Prefix', backend: { service: { name: service, port } } })) } }] },
});
function certificate(host) {
  const f = path.join(work, host + '-' + crypto.randomBytes(3).toString('hex'));
  run('openssl', ['req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1', '-nodes', '-days', '30', '-subj', '/CN=' + host, '-addext', 'subjectAltName=DNS:' + host, '-keyout', f + '.key', '-out', f + '.crt']);
  return { crt: fs.readFileSync(f + '.crt', 'utf8'), key: fs.readFileSync(f + '.key', 'utf8') };
}
const tlsSecret = (name, c, ns = 'shop') => ({ apiVersion: 'v1', kind: 'Secret', type: 'kubernetes.io/tls', metadata: { name, namespace: ns }, stringData: { 'tls.crt': c.crt, 'tls.key': c.key } });
const ATTACK = "/?id=1%27%20OR%20%271%27=%271%27%20UNION%20SELECT%20password%20FROM%20users--";
const reasons = (ns, name) => get('events', '-n', ns).items.filter((e) => (e.involvedObject || e.regarding || {}).name === name).map((e) => e.reason);

function findPorts() {
  const published = (p) => Number(run('docker', ['port', NODE, p + '/tcp']).trim().split('\n')[0].split(':').pop());
  ports = { 80: published(80), 443: published(443), 6443: published(6443) };
}

async function start() {
  if (run('docker', ['ps', '-aq', '--filter', 'name=^' + NODE + '$']).trim()) throw new Error('there is already a container ' + NODE + ': remove it first (docker rm -fv ' + NODE + ')');
  if (!process.env.E2E_SKIP_BUILD) {
    log('building the images');
    run('docker', ['build', '-q', '-t', GATEWAY, '-f', path.join(KUBE, 'Dockerfile'), DEPLOYMENT]);
    run('docker', ['build', '-q', '-t', CONSOLE, path.join(DEPLOYMENT, 'local/console')]);
  }
  log('starting k3s');
  let six = { docker: [], k3s: [] };
  if (SIX) {
    run('docker', ['network', 'create', '--ipv6', '--subnet', '10.244.77.0/24', '--subnet', SIX.subnet, SIX.network]);
    six = { docker: ['--network', SIX.network, '--ip', '10.244.77.10', '--ip6', SIX.node], k3s: ['--node-ip', '10.244.77.10,' + SIX.node, '--cluster-cidr', '10.42.0.0/16,fd42::/56', '--service-cidr', '10.43.0.0/16,fd43::/112'] };
  }
  run('docker', ['run', '-d', '--name', NODE, ...six.docker, '--privileged', '--tmpfs', '/run', '--tmpfs', '/var/run', '-p', '127.0.0.1::6443', '-p', '127.0.0.1::80', '-p', '127.0.0.1::443', K3S, 'server', '--disable', 'traefik,metrics-server', '--tls-san', '127.0.0.1', ...six.k3s]);
  findPorts();
  const config = await until('the cluster', () => run('docker', ['exec', NODE, 'cat', '/etc/rancher/k3s/k3s.yaml']), 60);
  fs.writeFileSync(path.join(work, 'kubeconfig'), config.replace(':6443', ':' + ports[6443]), { mode: 0o600 });
  await until('the node', () => /True/.test(kubectl('get', 'nodes', '-o', 'jsonpath={.items[*].status.conditions[?(@.type=="Ready")].status}')), 60);
  const tar = path.join(work, 'images.tar');
  run('docker', ['save', '-o', tar, GATEWAY, CONSOLE]); run('docker', ['cp', tar, NODE + ':/images.tar']); fs.rmSync(tar);
  run('docker', ['exec', NODE, 'ctr', '-n', 'k8s.io', 'images', 'import', '/images.tar']);
}

function install() {
  const image = (i) => { const at = i.lastIndexOf(':'); return [i.slice(0, at), i.slice(at + 1)]; };
  if (MANIFEST) {
    log('installing from the static manifest');
    let text = fs.readFileSync(path.join(KUBE, 'manifests/aerish-waf.yaml'), 'utf8');
    text = text.replace(/image: \S*waf-gateway:\S+/g, 'image: ' + GATEWAY).replace(/image: \S*console:\S+/g, 'image: ' + CONSOLE);
    text = text.replace('- { name: CONSOLE_USER,', '- { name: CONSOLE_PASSWORD, value: ' + PASSWORD + ' }\n            - { name: CONSOLE_USER,');
    apply(text);
  } else {
    log('installing with Helm');
    const [gr, gt] = image(GATEWAY); const [cr, ct] = image(CONSOLE);
    const values = { gateway: { image: { repository: gr, tag: gt }, securityLog: { stdout: true }, ...(SIX ? { service: { ipFamilyPolicy: 'RequireDualStack' } } : {}) }, console: { image: { repository: cr, tag: ct }, extraEnv: [{ name: 'CONSOLE_PASSWORD', value: PASSWORD }] } };
    fs.writeFileSync(path.join(work, 'values.json'), JSON.stringify(values));
    run('helm', ['install', 'aerish-waf', path.join(KUBE, 'chart/aerish-waf'), '-n', 'aerish-waf', '--create-namespace', '-f', path.join(work, 'values.json')]);
  }
  apply(fs.readFileSync(path.join(HERE, 'apps.yaml'), 'utf8').replaceAll('CONSOLE_IMAGE', CONSOLE));
  kubectl('-n', 'aerish-waf', 'rollout', 'status', 'deployment/aerish-waf-gateway', '--timeout=120s');
  kubectl('-n', 'aerish-waf', 'rollout', 'status', 'deployment/aerish-waf-console', '--timeout=60s');
  kubectl('-n', 'shop', 'rollout', 'status', 'deployment/web', '--timeout=60s');
  for (const name of ['api', 'grpc']) kubectl('-n', 'shop', 'rollout', 'status', 'deployment/' + name, '--timeout=60s');
}

// The Console through its own Ingress, as an administrator would open it.
async function signIn() {
  await until('the sign-in page', async () => (await visit('console.test', '/login', { tls: true })).status === 200);
  const form = new URLSearchParams({ user: 'admin', password: PASSWORD }).toString(); // once only: wrong ones are slowed down
  const r = await visit('console.test', '/login', { tls: true, method: 'POST', body: form, headers: { 'Content-Type': 'application/x-www-form-urlencoded', Origin: 'https://console.test' } });
  assert.ok([302, 303].includes(r.status), 'sign-in answered ' + r.status);
  const cookie = r.headers['set-cookie'].map((c) => c.split(';')[0]).join('; ');
  return async (method, url, body) => visit('console.test', url, { tls: true, method, body: body && JSON.stringify(body), headers: { Cookie: cookie, Origin: 'https://console.test', 'Content-Type': 'application/json' } });
}

async function tests() {
  const old = certificate('shop.test'); const fresh = certificate('shop.test');
  apply(
    ingress('main', 'app.test', { paths: [['/', 'web', { number: 80 }], ['/api', 'api', { name: 'http' }], ['/api/exact', 'web', { number: 80 }, 'Exact']] }),
    ingress('blocked', 'blocked.test', { annotations: { 'waf.aerish.com/mode': 'block' } }),
    ingress('rewrite', 'rewrite.test', { paths: [['/old(/|$)(.*)', 'api', { number: 8080 }, 'ImplementationSpecific']], annotations: { 'nginx.ingress.kubernetes.io/use-regex': 'true', 'nginx.ingress.kubernetes.io/rewrite-target': '/$2' } }),
    ingress('refused', 'refused.test', { annotations: { 'nginx.ingress.kubernetes.io/server-snippet': 'deny all;' } }),
    ingress('missing', 'missing.test', { paths: [['/', 'nothing', { number: 80 }]] }),
    ingress('foreign', 'foreign.test', { cls: 'nginx' }),
    ingress('policy', 'policy.test'), ingress('live', 'live.test'),
    tlsSecret('shop-tls', old), ingress('secure', 'shop.test', { tls: 'shop-tls' }),
    ingress('acme-solver', 'shop.test', { paths: [['/.well-known/acme-challenge/token123', 'api', { number: 8080 }, 'Exact']] }),
    { apiVersion: 'waf.aerish.com/v1alpha1', kind: 'WafPolicy', metadata: { name: 'strict', namespace: 'shop' }, spec: { targetRefs: [{ kind: 'Ingress', name: 'policy' }], settings: { mode: 'block', access_rules: { block_ips: ['203.0.113.0/24'] } } } },
    ingress('console', 'console.test', { ns: 'aerish-waf', spec: { ingressClassName: 'aerish', tls: [{ hosts: ['console.test'] }], rules: [{ host: 'console.test', http: { paths: [{ path: '/', pathType: 'Prefix', backend: { service: { name: 'aerish-waf-console', port: { name: 'http' } } } }] } }] } }),
  );
  await everywhere('the first Ingress', async () => (await visit('app.test')).status === 200);

  await test('paths lead to the right application', async () => {
    const at = async (u) => (await visit('app.test', u)).json;
    assert.equal((await at('/')).app, 'web'); assert.equal((await at('/api/x?y=1')).app, 'api'); assert.equal((await at('/api/x?y=1')).url, '/api/x?y=1');
    assert.equal((await at('/apix')).app, 'web'); assert.equal((await at('/api/exact')).app, 'web'); assert.equal((await at('/api/exact/more')).app, 'api');
    assert.equal((await at('/')).headers.host, 'app.test');
    const pods = new Set(); for (let i = 0; i < 20; i += 1) pods.add((await at('/')).pod);
    assert.equal(pods.size, 2, 'both pods get visitors');
  });
  await test('an unknown host and another class are not served', async () => {
    for (const h of ['nobody.test', 'foreign.test']) assert.notEqual((await visit(h)).status, 200);
  });
  await test('regular expressions and rewrites of ingress-nginx', async () => { assert.equal((await visit('rewrite.test', '/old/a/b?c=1')).json.url, '/a/b?c=1'); });
  await test('an attack is only recorded at first, and stopped in block mode', async () => {
    assert.equal((await visit('app.test', ATTACK)).status, 200);
    assert.equal((await visit('blocked.test', ATTACK)).status, 403);
    assert.equal((await visit('blocked.test', '/?q=hello')).status, 200);
    assert.equal((await visit('policy.test', ATTACK)).status, 403);
  });
  await test('a WafPolicy reports that it is used; a wrong one is refused by the API', async () => {
    await until('Accepted', () => get('-n', 'shop', 'wafpolicy', 'strict').status?.conditions?.some((c) => c.type === 'Accepted' && c.status === 'True'));
    assert.throws(() => apply({ apiVersion: 'waf.aerish.com/v1alpha1', kind: 'WafPolicy', metadata: { name: 'bad', namespace: 'shop' }, spec: { targetRefs: [{ kind: 'Ingress', name: 'x' }], settings: { mode: 'blok' } } }), /mode/);
  });
  await test('protection that cannot be given closes the host, with an event', async () => {
    assert.equal((await visit('refused.test')).status, 503); assert.equal((await visit('missing.test')).status, 503);
    await until('NotServed', () => reasons('shop', 'refused').includes('NotServed'));
    await until('ServiceNotFound', () => reasons('shop', 'missing').includes('ServiceNotFound'));
  });
  await test('HTTPS with the certificate of the Secret, also after it is renewed', async () => {
    const plain = await visit('shop.test', '/a?b=1'); assert.ok([301, 308].includes(plain.status)); assert.equal(plain.headers.location, 'https://shop.test/a?b=1');
    const r = await visit('shop.test', '/', { tls: true, ca: old.crt }); assert.equal(r.status, 200); assert.equal(r.json.headers['x-forwarded-proto'], 'https');
    apply(tlsSecret('shop-tls', fresh));
    await until('the new certificate', async () => (await visit('shop.test', '/', { tls: true, ca: fresh.crt })).status === 200);
  });
  await test('cert-manager can answer the certificate authority over plain HTTP', async () => { const r = await visit('shop.test', '/.well-known/acme-challenge/token123'); assert.equal(r.status, 200); assert.equal(r.json.app, 'api'); });
  await test('the Ingress shows the address', async () => { await until('the status', () => get('-n', 'shop', 'ingress', 'main').status?.loadBalancer?.ingress?.[0]?.ip); });
  await test('an Ingress of another namespace cannot take a path', async () => {
    apply(ingress('thief', 'app.test', { ns: 'other', paths: [['/api', 'web', { number: 80 }]] }));
    await until('PathTaken', () => reasons('other', 'thief').some((r) => r === 'PathTaken' || r === 'HostTaken'));
    assert.equal((await visit('app.test', '/api')).json.app, 'api');
  });
  await test('no request fails while the application is replaced', async () => {
    const r = await whileVisiting('live.test', () => { kubectl('-n', 'shop', 'rollout', 'restart', 'deployment/web'); return wait('shop', 'web'); });
    assert.deepEqual(r.bad, [], r.bad.length + ' of ' + r.total + ' failed');
  });

  let admin;
  await test('the Console: publish, protect and delete an application', async () => {
    admin = await signIn();
    const seen = await admin('GET', '/api/kubernetes'); assert.equal(seen.status, 200, seen.text);
    assert.ok(seen.json.ingresses.some((i) => i.name === 'main' && i.settings.mode === 'monitor')); assert.equal(seen.json.others, 1);
    const made = await admin('POST', '/api/kubernetes/ingresses', { namespace: 'shop', name: 'fromui', rules: [{ host: 'fromui.test', path: '/', type: 'Prefix', service: 'web', port: 80 }] });
    assert.equal(made.status, 201, made.text);
    await until('the new host', async () => (await visit('fromui.test')).status === 200);
    const p = await admin('PUT', '/api/kubernetes/ingresses/shop/fromui/protection', { settings: { mode: 'block' } }); assert.equal(p.status, 200, p.text);
    await until('blocking', async () => (await visit('fromui.test', ATTACK)).status === 403);
    assert.equal((await admin('DELETE', '/api/kubernetes/ingresses/shop/fromui')).status, 200);
    await until('the host is gone', async () => (await visit('fromui.test')).status !== 200);
  });
  await test('the Console: a site of its own is served and its events arrive', async () => {
    const r = await admin('POST', '/api/sites', { domain: 'plain.test', origins: ['web.shop.svc.cluster.local:80'], mode: 'block', tls: 'off' });
    assert.ok([200, 201].includes(r.status), r.text);
    await everywhere('the site', async () => (await visit('plain.test')).status === 200);
    assert.equal((await visit('plain.test', ATTACK)).status, 403);
    await until('the event in the copy of the Console', () => /plain\.test/.test(kubectl('-n', 'aerish-waf', 'exec', 'deployment/aerish-waf-console', '--', 'sh', '-c', 'cat /data/security-logs/blocked-*')));
  });
  await test('new gateway pods start and serve everything while the Console is away', async () => {
    kubectl('-n', 'aerish-waf', 'scale', 'deployment/aerish-waf-console', '--replicas=0');
    try {
      kubectl('-n', 'aerish-waf', 'wait', '--for=delete', 'pod', '-l', 'app.kubernetes.io/component=console', '--timeout=40s');
      const r = await whileVisiting('plain.test', () => { kubectl('-n', 'aerish-waf', 'rollout', 'restart', 'deployment/aerish-waf-gateway'); return wait('aerish-waf', 'aerish-waf-gateway'); });
      assert.equal((await visit('app.test')).status, 200); assert.equal((await visit('plain.test', ATTACK)).status, 403);
      assert.ok(r.bad.length <= r.total / 200, r.bad.length + ' of ' + r.total + ' failed: ' + [...new Set(r.bad)]);
      log('     ' + r.bad.length + ' of ' + r.total + ' requests failed while both gateway pods were replaced');
    } finally { kubectl('-n', 'aerish-waf', 'scale', 'deployment/aerish-waf-console', '--replicas=1'); }
  });
  await require('./e2e-routes.js')({ test, apply, visit, until, everywhere, ingress, get, kubectl, run, ports, reasons, certificate, tlsSecret, KUBE, ATTACK, admin });
  if (SIX) await test('visitors over IPv6: the rules for countries, and their own address for the application', async () => {
    const svc = get('-n', 'aerish-waf', 'service', 'aerish-waf-gateway').spec; assert.deepEqual([...svc.ipFamilies].sort(), ['IPv4', 'IPv6']);
    const port = svc.ports.find((p) => p.name === 'http').nodePort;
    apply(ingress('id-only', 'id-only.test', { annotations: { 'waf.aerish.com/allow-countries': 'ID' } }), ingress('no-id', 'no-id.test', { annotations: { 'waf.aerish.com/block-countries': 'ID' } }));
    await everywhere('both hosts', async () => (await visit('id-only.test')).status !== 404 && (await visit('no-id.test')).status === 200);
    run('docker', ['exec', NODE, 'ip', 'addr', 'replace', SIX.americanSide + '/64', 'dev', 'eth0']);
    // A computer next to the node, with an address in each country. It asks the port of the node.
    const script = `const http = require('http');
      const ask = (from, to, host) => new Promise((done) => { const q = http.get({ host: to, port: ${port}, localAddress: from, headers: { Host: host }, timeout: 8000 }, (r) => { let b = ''; r.on('data', (c) => { b += c; }); r.on('end', () => { let seen = null; try { seen = JSON.parse(b).headers['x-forwarded-for']; } catch (_) {} done([r.statusCode, seen]); }); }); q.on('timeout', () => q.destroy(new Error('timeout'))); q.on('error', (e) => done([e.message])); });
      (async () => { const out = {}; for (const [who, from, to] of [['id', '${SIX.visitor}', '${SIX.node}'], ['us', '${SIX.american}', '${SIX.americanSide}']]) for (const h of ['app', 'id-only', 'no-id']) out[who + ' ' + h] = await ask(from, to, h + '.test'); console.log(JSON.stringify(out)); })();`;
    const seen = JSON.parse(run('docker', ['run', '--rm', '--network', SIX.network, '--ip6', SIX.visitor, '--user', '0', '--cap-add', 'NET_ADMIN', '--entrypoint', 'sh', CONSOLE, '-c', 'ip -6 addr add ' + SIX.american + '/64 dev eth0 && sleep 3 && node -e "$0"', script]));
    const ok = (ip) => [200, ip]; const no = [403, null];
    assert.deepEqual(seen, { 'id app': ok(SIX.visitor), 'id id-only': ok(SIX.visitor), 'id no-id': no, 'us app': ok(SIX.american), 'us id-only': no, 'us no-id': ok(SIX.american) });
  });
  await test('no container restarted by itself', () => {
    const bad = get('-n', 'aerish-waf', 'pods').items.flatMap((p) => (p.status.containerStatuses || []).filter((c) => c.restartCount).map((c) => p.metadata.name + '/' + c.name + ' ' + c.restartCount));
    assert.deepEqual(bad, []);
  });
}
// Asks again and again instead of waiting inside kubectl, which would stop this process.
const wait = (ns, name) => until('the rollout of ' + name, () => { const d = get('-n', ns, 'deployment', name); const s = d.status; return s.observedGeneration === d.metadata.generation && s.updatedReplicas === d.spec.replicas && s.replicas === d.spec.replicas && s.availableReplicas === d.spec.replicas; }, 120);

(async () => {
  let made = false;
  try {
    if (REUSE) findPorts(); else { await start(); install(); log('installed'); }
    made = true; await tests();
  } catch (e) { failures += 1; made = made || Boolean(ports); console.error(e.stderr || e.stack); }
  if (failures && made) for (const c of ['waf', 'controller']) console.log('--- ' + c + '\n' + spawnSync('kubectl', ['-n', 'aerish-waf', 'logs', '-l', 'app.kubernetes.io/component=gateway', '-c', c, '--tail', '8'], { encoding: 'utf8', env: { ...process.env, KUBECONFIG: path.join(work, 'kubeconfig') } }).stdout);
  if (KEEP) log('kept: E2E_REUSE=' + work + ' (kubeconfig in it), http ' + ports?.[80] + ' https ' + ports?.[443]);
  else { if (made) run('docker', ['rm', '-fv', NODE]); if (SIX) spawnSync('docker', ['network', 'rm', SIX.network]); fs.rmSync(work, { recursive: true, force: true }); }
  log(failures ? failures + ' failed' : 'all passed'); process.exitCode = failures ? 1 : 0;
})();
