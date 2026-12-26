#!/usr/bin/env node
'use strict';
// High availability, for real: a cluster of four nodes (kind) behind a load balancer that does what
// a cloud does for a Service of the type LoadBalancer (AWS NLB, Tencent CLB, Huawei ELB ...): plain
// TCP to the port of every node, PROXY protocol v2, and only nodes whose health check answers.
// Visitors and an attacker keep coming while pods and nodes are replaced, drained and switched off.
//
//   node deployment/kubernetes/test/ha.js            build the images, start, test, clean up
//   HA_SKIP_BUILD=1 HA_KEEP=1 ...                    use the images of the last run, keep the cluster
//   HA_CHECK_SECONDS=10 HA_CHECK_FAILS=2             the health check of the load balancer
//
// Needs docker, kind, kubectl, helm and Node 20, and about 6 GB of memory. Its kubeconfig is its own.
const { execFileSync, spawnSync } = require('node:child_process');
const fs = require('node:fs');
const http = require('node:http');
const os = require('node:os');
const path = require('node:path');

const KUBE = path.join(__dirname, '..'); const CLUSTER = 'aerish-ha'; const LB = 'aerish-ha-lb'; const PORT = Number(process.env.HA_PORT || 18480);
const GATEWAY = 'aerish-k8s-test/waf-gateway:e2e'; const CONSOLE = 'aerish-k8s-test/console:e2e';
const CHECK = Number(process.env.HA_CHECK_SECONDS || 10); const FAILS = Number(process.env.HA_CHECK_FAILS || 2);
const NOTICE = CHECK * FAILS + 5; // so long it may still send visitors to a pod that says goodbye
const DEAD = FAILS * (CHECK + 5) + 5; // and to a dead node: each check and each connection waits up to 5 s for it
const work = fs.mkdtempSync(path.join(os.tmpdir(), 'aerish-ha-')); const env = { ...process.env, KUBECONFIG: path.join(work, 'kubeconfig') };
const run = (cmd, args, opts = {}) => execFileSync(cmd, args, { encoding: 'utf8', stdio: ['pipe', 'pipe', 'pipe'], maxBuffer: 1 << 28, env, ...opts });
const kubectl = (...a) => run('kubectl', a); const waf = (...a) => kubectl('-n', 'aerish-waf', ...a);
const get = (...a) => JSON.parse(kubectl('get', ...a, '-o', 'json'));
const apply = (...objects) => run('kubectl', ['apply', '-f', '-'], { input: objects.map((o) => (typeof o === 'string' ? o : JSON.stringify(o))).join('\n---\n') });
const sleep = (ms) => new Promise((r) => { setTimeout(r, ms); });
const began = Date.now(); const log = (t) => console.log('[' + String(Math.round((Date.now() - began) / 1000)).padStart(3) + ' s] ' + t);
let failures = 0; const summary = [];
function check(title, ok, detail) { if (!ok) failures += 1; const line = (ok ? 'ok   ' : 'FAIL ') + title + (detail ? ': ' + detail : ''); log(line); summary.push(line); }
async function until(what, fn, seconds) {
  let last; for (const end = Date.now() + seconds * 1000; Date.now() < end; await sleep(500)) { try { const v = await fn(); if (v) return v; last = v; } catch (e) { last = String(e.stderr || e.message); } }
  throw new Error('waited ' + seconds + ' s in vain for ' + what + ' (' + String(last).slice(0, 300) + ')');
}
// kubectl may wait for a long time. Not with run(): that would stop the visitors of this process.
const later = (cmd, args) => new Promise((resolve, reject) => { const c = require('node:child_process').spawn(cmd, args, { env, stdio: ['ignore', 'pipe', 'pipe'] }); let out = ''; c.stdout.on('data', (d) => { out += d; }); c.stderr.on('data', (d) => { out += d; }); c.on('close', (code) => (code ? reject(new Error(out.slice(-600))) : resolve(out))); });

const ATTACK = '/?id=' + encodeURIComponent('1 UNION SELECT username,password FROM users--');
function visit(host, url = '/') {
  return new Promise((resolve) => {
    const q = http.get({ host: '127.0.0.1', port: PORT, path: url, agent: false, timeout: 8000, headers: { Host: host, 'User-Agent': 'Mozilla/5.0 (X11; Linux x86_64) ha', Accept: '*/*' } }, (r) => { let t = ''; r.on('data', (d) => { t += d; }); r.on('end', () => resolve({ status: r.statusCode, text: t })); r.on('error', (e) => resolve({ status: e.code || 'cut off' })); });
    q.on('timeout', () => q.destroy(new Error('timeout'))); q.on('error', (e) => resolve({ status: e.code || e.message }));
  });
}
// Six visitors and an attacker while fn runs: who failed, and when after the start.
async function meanwhile(title, fn, { after = 5 } = {}) {
  let on = true; const start = Date.now(); const bad = []; let total = 0; let leaks = 0;
  const line = async (url, want) => { while (on) { const at = Date.now(); const r = await visit('toko.test', url); total += 1; if (url !== '/' && r.status === 200) leaks += 1; if (r.status !== want) bad.push([(at - start) / 1000, r.status]); await sleep(40); } };
  const lines = [...Array(6).fill(['/', 200]), [ATTACK, 403]].map((a) => line(...a));
  let error; try { await fn(); await sleep(after * 1000); } catch (e) { error = e; } finally { on = false; await Promise.all(lines); }
  const kinds = {}; for (const [, s] of bad) kinds[s] = (kinds[s] || 0) + 1;
  const last = bad.length ? Math.max(...bad.map((b) => b[0])) : 0;
  const text = bad.length + ' of ' + total + ' requests failed' + (bad.length ? ' ' + JSON.stringify(kinds) + ', from ' + Math.min(...bad.map((b) => b[0])).toFixed(1) + ' to ' + last.toFixed(1) + ' s' : '') + ' in ' + Math.round((Date.now() - start) / 1000) + ' s';
  if (error) check(title, false, error.message);
  if (leaks) check(title + ': no attack comes through', false, leaks + ' did');
  return { bad: bad.length, total, last, text };
}
const pods = (component = 'gateway') => get('-n', 'aerish-waf', 'pods', '-l', 'app.kubernetes.io/component=' + component).items.filter((p) => !p.metadata.deletionTimestamp);
const ready = (p) => (p.status.conditions || []).some((c) => c.type === 'Ready' && c.status === 'True');
const healthy = (n, name = 'gateway') => until(n + ' healthy pods', () => { const l = pods(name).filter(ready); return l.length >= n && l; }, 150);

async function start() {
  if (run('kind', ['get', 'clusters']).split('\n').includes(CLUSTER)) throw new Error('there is already a cluster ' + CLUSTER + ': kind delete cluster --name ' + CLUSTER);
  if (!process.env.HA_SKIP_BUILD) {
    log('building the images');
    await Promise.all([later('docker', ['build', '-q', '-t', GATEWAY, '-f', path.join(KUBE, 'Dockerfile'), path.join(KUBE, '..')]), later('docker', ['build', '-q', '-t', CONSOLE, path.join(KUBE, '../local/console')])]);
  }
  log('starting four nodes');
  await later('kind', ['create', 'cluster', '--name', CLUSTER, '--wait', '120s', '--config', (() => { const f = path.join(work, 'kind.yaml'); fs.writeFileSync(f, 'kind: Cluster\napiVersion: kind.x-k8s.io/v1alpha4\nnodes: [{ role: control-plane }, { role: worker }, { role: worker }, { role: worker }]\n'); return f; })()]);
  await later('kind', ['load', 'docker-image', '--name', CLUSTER, GATEWAY, CONSOLE]);
  // The load balancer gets its address first, for the gateway believes nobody else about addresses of
  // visitors. It starts when its configuration is there.
  run('docker', ['run', '-d', '-u', '0', '--name', LB, '--network', 'kind', '-p', '127.0.0.1:' + PORT + ':80', '--entrypoint', 'sh', 'haproxy:3.0-alpine', '-c', 'until [ -f /tmp/ready ]; do sleep 0.2; done; exec haproxy -W -db -f /tmp/haproxy.cfg']);
  const address = run('docker', ['inspect', '-f', '{{.NetworkSettings.Networks.kind.IPAddress}}', LB]).trim();
  const image = (i) => { const at = i.lastIndexOf(':'); return { repository: i.slice(0, at), tag: i.slice(at + 1) }; };
  fs.writeFileSync(path.join(work, 'values.json'), JSON.stringify({ gateway: { image: image(GATEWAY), trustedProxies: address, minNodes: 2 }, console: { image: image(CONSOLE) } }));
  log('installing');
  run('helm', ['install', 'aerish-waf', path.join(KUBE, 'chart/aerish-waf'), '-n', 'aerish-waf', '--create-namespace', '-f', path.join(work, 'values.json')]);
  // The application survives everything: the question is what the gateway does.
  apply(fs.readFileSync(path.join(__dirname, 'apps.yaml'), 'utf8').replaceAll('CONSOLE_IMAGE', CONSOLE));
  kubectl('-n', 'shop', 'patch', 'deployment', 'web', '-p', JSON.stringify({ spec: { replicas: 1, template: { spec: { nodeName: CLUSTER + '-control-plane' } } } }));
  apply({ apiVersion: 'networking.k8s.io/v1', kind: 'Ingress', metadata: { name: 'toko', namespace: 'shop', annotations: { 'waf.aerish.com/mode': 'block' } }, spec: { ingressClassName: 'aerish', rules: [{ host: 'toko.test', http: { paths: [{ path: '/', pathType: 'Prefix', backend: { service: { name: 'web', port: { number: 80 } } } }] } }] } });
  await healthy(2); await healthy(1, 'console');
  const service = get('-n', 'aerish-waf', 'service', 'aerish-waf-gateway').spec; const node = service.ports.find((p) => p.name === 'http').nodePort;
  const workers = get('nodes').items.filter((n) => !('node-role.kubernetes.io/control-plane' in n.metadata.labels)).map((n) => [n.metadata.name, n.status.addresses.find((a) => a.type === 'InternalIP').address]);
  const config = 'global\n  log stdout format raw local0 notice\ndefaults\n  log global\n  mode tcp\n  retries 0\n  timeout connect 5s\n  timeout check 5s\n  timeout client 60s\n  timeout server 60s\nlisten web\n  bind :80\n  option httpchk GET /healthz\n  default-server check port ' + service.healthCheckNodePort + ' inter ' + CHECK + 's fall ' + FAILS + ' rise 2 send-proxy-v2\n' + workers.map(([n, ip]) => '  server ' + n + ' ' + ip + ':' + node + '\n').join('');
  run('docker', ['exec', '-i', LB, 'sh', '-c', 'cat > /tmp/haproxy.cfg && haproxy -c -f /tmp/haproxy.cfg && touch /tmp/ready'], { input: config });
  await until('the application through the load balancer', async () => { for (let i = 0; i < 20; i += 1) if ((await visit('toko.test')).status !== 200) return false; return (await visit('toko.test', ATTACK)).status === 403; }, 120);
}

async function tests() {
  const nodes = () => pods().map((p) => p.spec.nodeName);
  check('the two gateway pods run on two nodes', new Set(nodes()).size === 2, nodes().join(', '));
  const visitor = run('docker', ['inspect', '-f', '{{.NetworkSettings.Networks.kind.Gateway}}', LB]).trim();
  const seen = JSON.parse((await visit('toko.test')).text).headers['x-forwarded-for']; check('the application sees the address of the visitor, not of the load balancer', seen === visitor, seen + ', expected ' + visitor);

  let r = await meanwhile('new gateway pods', async () => { waf('rollout', 'restart', 'deployment/aerish-waf-gateway'); await later('kubectl', ['-n', 'aerish-waf', 'rollout', 'status', 'deployment/aerish-waf-gateway', '--timeout=300s']); }, { after: 60 });
  check('nobody notices an upgrade of the gateway', r.bad === 0, r.text);

  const drained = nodes()[0];
  r = await meanwhile('a node is emptied', () => later('kubectl', ['drain', drained, '--ignore-daemonsets', '--delete-emptydir-data', '--timeout=300s']), { after: 30 });
  check('nobody notices when a node is emptied for maintenance', r.bad === 0, r.text); kubectl('uncordon', drained); await healthy(2);

  r = await meanwhile('more and fewer pods', async () => { waf('scale', 'deployment/aerish-waf-gateway', '--replicas=4'); await healthy(4); await sleep(NOTICE * 1000); waf('scale', 'deployment/aerish-waf-gateway', '--replicas=2'); }, { after: 60 });
  check('nobody notices when pods are added and taken away', r.bad === 0, r.text); await healthy(2);

  // A Console with a new, empty volume must not take the sites offline. It has one site, on every gateway.
  const files = async (js) => later('kubectl', ['-n', 'aerish-waf', 'exec', 'deployment/aerish-waf-console', '--', 'node', '-e', js]);
  const web = (h) => visit(h).then((v) => v.status);
  await files("require('fs').writeFileSync('/data/console/sites.json', JSON.stringify([{ id: 'x1', domain: 'console.test', mode: 'block', origins: [{ scheme: 'http', host: 'web.shop.svc.cluster.local', port: '80' }] }]))");
  await until('the site of the Console', async () => (await web('console.test')) === 200, 60); await sleep(5000);
  await files("require('fs').rmSync('/data/console/sites.json')"); await sleep(8000); waf('rollout', 'restart', 'deployment/aerish-waf-gateway'); await later('kubectl', ['-n', 'aerish-waf', 'rollout', 'status', 'deployment/aerish-waf-gateway', '--timeout=300s']); await sleep(NOTICE * 1000);
  const answers = []; for (let i = 0; i < 20; i += 1) answers.push(await web('console.test')); check('a Console that lost its volume takes no site offline, also not in new pods', answers.every((s) => s === 200), JSON.stringify(answers));

  // The API server away: what runs goes on running.
  r = await meanwhile('the control plane is away', async () => { run('docker', ['exec', CLUSTER + '-control-plane', 'sh', '-c', 'mv /etc/kubernetes/manifests/kube-apiserver.yaml /root/']); await sleep(60000); run('docker', ['exec', CLUSTER + '-control-plane', 'sh', '-c', 'mv /root/kube-apiserver.yaml /etc/kubernetes/manifests/']); await until('the API server', () => kubectl('get', 'nodes'), 120); }, { after: 30 });
  check('visitors are served while the control plane is away', r.bad === 0, r.text); await healthy(2);

  // The hardest one last: power off, for a node with a gateway pod. The pod of the Console is there as well or not.
  const dead = nodes()[0]; const there = pods('console').some((p) => p.spec.nodeName === dead); let replaced;
  r = await meanwhile('a node dies', async () => { const t = Date.now(); run('docker', ['kill', dead]); await until('a new pod on another node', () => pods().filter((p) => p.spec.nodeName !== dead && ready(p)).length >= 2, 420); replaced = Math.round((Date.now() - t) / 1000); }, { after: 10 });
  check('a dead node is noticed for ' + DEAD + ' s at most, the time of the health check', r.last <= DEAD, r.text + (there ? ' (the Console was on it)' : ''));
  check('its gateway pod runs on another node within two minutes', replaced <= 120, replaced + ' s');
  const restarts = pods().flatMap((p) => p.status.containerStatuses.map((c) => c.name + ' ' + c.restartCount)); log('restarts: ' + restarts.join(', '));
}

(async () => {
  try { await start(); await tests(); } catch (e) {
    failures += 1; console.error(e.stderr || e.stack); summary.push('FAIL ' + String(e.stderr || e.message).slice(0, 300));
    for (const a of [['get', 'pods', '-A', '-o', 'wide'], ['-n', 'aerish-waf', 'get', 'events', '--sort-by=.lastTimestamp'], ['-n', 'aerish-waf', 'logs', '-l', 'app.kubernetes.io/component=gateway', '--all-containers', '--tail', '15']]) console.log(spawnSync('kubectl', a, { encoding: 'utf8', env }).stdout.slice(-6000));
  }
  console.log('--- the load balancer\n' + spawnSync('docker', ['logs', '--tail', '40', LB], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'inherit'] }).stdout);
  if (process.env.GITHUB_ACTIONS) { for (const l of summary) if (l.startsWith('FAIL')) console.log('::error::' + l.replace(/\r?\n/g, ' ')); console.log('::notice title=HA::' + summary.join('%0A').replace(/\r?\n/g, ' ')); }
  if (process.env.GITHUB_STEP_SUMMARY) fs.appendFileSync(process.env.GITHUB_STEP_SUMMARY, summary.map((l) => '- ' + l).join('\n') + '\n');
  if (process.env.HA_KEEP) log('kept: KUBECONFIG=' + env.KUBECONFIG); else { spawnSync('kind', ['delete', 'cluster', '--name', CLUSTER], { env }); spawnSync('docker', ['rm', '-f', LB]); fs.rmSync(work, { recursive: true, force: true }); }
  log(failures ? failures + ' failed' : 'all passed'); process.exitCode = failures ? 1 : 0;
})();
