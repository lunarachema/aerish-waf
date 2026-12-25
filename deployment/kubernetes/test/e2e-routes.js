'use strict';
// The second half of e2e.js: sign-in, CORS, gRPC, canary releases and the Gateway API.
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const http2 = require('node:http2');
const path = require('node:path');

// One gRPC call by hand: messages is a list of texts, the answer has theirs and the status.
function grpc(origin, host, method, messages, { headers = {}, ca } = {}) {
  return new Promise((resolve, reject) => {
    const session = http2.connect(origin, { servername: host, rejectUnauthorized: Boolean(ca), ca }); session.on('error', reject);
    const call = session.request({ ':method': 'POST', ':path': method, ':authority': host, 'content-type': 'application/grpc', te: 'trailers', 'user-agent': 'grpc-node/1.0', ...headers });
    const out = { messages: [], status: 0, grpc: '' }; let rest = Buffer.alloc(0); let turn = 0;
    const send = () => { if (turn === messages.length) return; const text = Buffer.from(messages[turn]); turn += 1; const head = Buffer.alloc(5); head.writeUInt32BE(text.length, 1); call.write(Buffer.concat([head, text])); if (turn === messages.length) call.end(); };
    call.on('response', (h) => { out.status = h[':status']; out.grpc = h['grpc-status'] || ''; });
    call.on('trailers', (h) => { out.grpc = h['grpc-status']; });
    // The next message goes out only after the answer to the last one: this needs a stream in both directions.
    call.on('data', (d) => { rest = Buffer.concat([rest, d]); while (rest.length >= 5 && rest.length >= 5 + rest.readUInt32BE(1)) { const n = 5 + rest.readUInt32BE(1); out.messages.push(rest.subarray(5, n).toString()); rest = rest.subarray(n); send(); } });
    call.on('end', () => { session.close(); resolve(out); }); call.on('error', (e) => { session.destroy(); reject(e); });
    call.setTimeout(10000, () => { session.destroy(); reject(new Error('gRPC: timeout after ' + JSON.stringify(out))); });
    send();
  });
}
const basic = (user, password) => ({ Authorization: 'Basic ' + Buffer.from(user + ':' + password).toString('base64') });
const sha = (password) => '{SHA}' + crypto.createHash('sha1').update(password).digest('base64');
const nginx = (o) => Object.fromEntries(Object.entries(o).map(([k, v]) => ['nginx.ingress.kubernetes.io/' + k, v]));
const own = (o) => Object.fromEntries(Object.entries(o).map(([k, v]) => ['waf.aerish.com/' + k, v]));

module.exports = async ({ test, apply, visit, until, everywhere, ingress, get, kubectl, run, ports, reasons, certificate, tlsSecret, KUBE, ATTACK, admin }) => {
  const grpcTls = certificate('grpc.test'); const secret = (name, data) => ({ apiVersion: 'v1', kind: 'Secret', metadata: { name, namespace: 'shop' }, stringData: data });
  const signin = { 'auth-url': 'http://web.shop.svc.cluster.local/auth-check', 'auth-signin': 'https://login.test/start', 'auth-response-headers': 'X-Auth-User' };
  apply(
    secret('people', { auth: 'budi:' + sha('rahasia-uji') + '\n' }),
    ingress('basic', 'basic.test', { annotations: nginx({ 'auth-type': 'basic', 'auth-secret': 'people', 'auth-realm': 'Toko' }) }),
    ingress('nosecret', 'nosecret.test', { annotations: nginx({ 'auth-type': 'basic', 'auth-secret': 'gone' }) }),
    ingress('external', 'external.test', { annotations: nginx(signin) }),
    ingress('cors', 'cors.test', { annotations: nginx({ 'enable-cors': 'true', 'cors-allow-origin': 'https://a.test, https://*.b.test' }) }),
    ingress('by-policy', 'by-policy.test'),
    { apiVersion: 'waf.aerish.com/v1alpha1', kind: 'WafPolicy', metadata: { name: 'people-only', namespace: 'shop' }, spec: { targetRefs: [{ kind: 'Ingress', name: 'by-policy' }], auth: { basic: { secretName: 'people' } } } },
    ingress('stable', 'canary.test'),
    ingress('canary', 'canary.test', { paths: [['/', 'api', { number: 8080 }]], annotations: nginx({ canary: 'true', 'canary-weight': '30', 'canary-by-header': 'X-Canary' }) }),
    tlsSecret('grpc-tls', grpcTls),
    ingress('grpc', 'grpc.test', { tls: 'grpc-tls', paths: [['/', 'grpc', { number: 9000 }]], annotations: { ...nginx({ 'backend-protocol': 'GRPC' }), ...own({ mode: 'block' }) } }),
  );
  await everywhere('the canary Ingress', async () => (await visit('canary.test', '/', { headers: { 'X-Canary': 'always' } })).json?.app === 'api');

  await test('basic sign-in, also after the password was changed', async () => {
    const none = await visit('basic.test'); assert.equal(none.status, 401); assert.match(none.headers['www-authenticate'], /^Basic realm="Toko"/);
    assert.equal((await visit('basic.test', '/', { headers: basic('budi', 'salah') })).status, 401);
    await until('the first password', async () => (await visit('basic.test', '/', { headers: basic('budi', 'rahasia-uji') })).status === 200, 75);
    apply(secret('people', { auth: 'budi:' + sha('kedua-uji') + '\n' }));
    await everywhere('the new password', async () => (await visit('basic.test', '/', { headers: basic('budi', 'kedua-uji') })).status === 200, 75);
    await everywhere('the old one to stop', async () => (await visit('basic.test', '/', { headers: basic('budi', 'rahasia-uji') })).status === 401, 75);
  });
  await test('a missing password Secret closes the host, with an event', async () => { assert.equal((await visit('nosecret.test')).status, 503); await until('the event', () => reasons('shop', 'nosecret').length); });
  await test('a sign-in through a WafPolicy', async () => { await until('401', async () => (await visit('by-policy.test')).status === 401); assert.equal((await visit('by-policy.test', '/', { headers: basic('budi', 'kedua-uji') })).status, 200); });
  await test('an external sign-in service decides', async () => {
    const out = await visit('external.test', '/a?b=1', { headers: { 'X-Auth-User': 'admin' } }); assert.equal(out.status, 302); assert.match(out.headers.location, /^https:\/\/login\.test\/start\?rd=http%3A%2F%2Fexternal\.test%2Fa%3Fb%3D1$/);
    const r = await visit('external.test', '/', { headers: { Cookie: 'session=ok', 'X-Auth-User': 'admin' } }); assert.equal(r.status, 200); assert.equal(r.json.headers['x-auth-user'], 'budi');
  });
  await test('CORS', async () => {
    const ask = (origin) => visit('cors.test', '/', { method: 'OPTIONS', headers: { Origin: origin, 'Access-Control-Request-Method': 'PUT' } });
    const yes = await ask('https://x.b.test'); assert.equal(yes.status, 204); assert.equal(yes.headers['access-control-allow-origin'], 'https://x.b.test'); assert.match(yes.headers['access-control-allow-methods'], /PUT/);
    assert.equal((await ask('https://evil.test')).headers['access-control-allow-origin'], undefined);
    assert.equal((await visit('cors.test', '/', { headers: { Origin: 'https://a.test' } })).headers['access-control-allow-origin'], 'https://a.test');
  });
  await test('a canary release by header and by weight', async () => {
    const app = async (v) => (await visit('canary.test', '/', { headers: v ? { 'X-Canary': v } : {} })).json.app;
    for (let i = 0; i < 10; i += 1) { assert.equal(await app('always'), 'api'); assert.equal(await app('never'), 'web'); }
    let n = 0; for (let i = 0; i < 300; i += 1) n += (await app()) === 'api';
    assert.ok(n > 55 && n < 125, n + ' of 300 for a weight of 30');
  });
  await test('gRPC: streams, trailers and protection', async () => {
    const at = 'https://127.0.0.1:' + ports[443];
    const r = await until('the gRPC application', async () => { const x = await grpc(at, 'grpc.test', '/demo.Echo/Talk', ['satu', 'dua', 'tiga'], { ca: grpcTls.crt }); return x.grpc === '0' && x; });
    assert.deepEqual(r.messages, ['satu', 'dua', 'tiga']);
    assert.equal((await grpc(at, 'grpc.test', '/demo.Echo/Fail', ['x'], { ca: grpcTls.crt })).grpc, '9');
    const no = await grpc(at, 'grpc.test', '/demo.Echo/Talk' + ATTACK.slice(1), ['x'], { ca: grpcTls.crt }); assert.equal(no.grpc, '7'); assert.deepEqual(no.messages, []);
  });

  // ---- Gateway API: its CRDs are installed while the gateway is already running ---------------
  const crds = path.join(run('go', ['list', '-m', '-f', '{{.Dir}}', 'sigs.k8s.io/gateway-api'], { cwd: path.join(KUBE, 'controller') }).trim(), 'config/crd/standard');
  for (const f of fs.readdirSync(crds)) kubectl('apply', '--server-side', '-f', path.join(crds, f));
  kubectl('wait', '--for=condition=Established', '--timeout=30s', 'crd/gatewayclasses.gateway.networking.k8s.io', 'crd/httproutes.gateway.networking.k8s.io', 'crd/gateways.gateway.networking.k8s.io');
  const wild = certificate('*.gw.test'); const G = 'gateway.networking.k8s.io/v1';
  const route = (name, hostnames, rules, extra = {}) => ({ apiVersion: G, kind: 'HTTPRoute', metadata: { name, namespace: 'shop' }, spec: { parentRefs: [{ name: 'edge', ...extra.parent }], hostnames, rules } });
  const to = (name, port, weight) => ({ name, port, ...(weight === undefined ? {} : { weight }) });
  await until('the API to know the kinds', () => { apply(
    { apiVersion: G, kind: 'GatewayClass', metadata: { name: 'aerish' }, spec: { controllerName: 'waf.aerish.com/gateway-controller' } },
    tlsSecret('gw-tls', wild),
    { apiVersion: G, kind: 'Gateway', metadata: { name: 'edge', namespace: 'shop' }, spec: { gatewayClassName: 'aerish', listeners: [{ name: 'web', port: 80, protocol: 'HTTP' }, { name: 'tls', port: 443, protocol: 'HTTPS', hostname: '*.gw.test', tls: { certificateRefs: [{ name: 'gw-tls' }] } }] } },
    route('match', ['match.gw.test'], [
      { matches: [{ path: { type: 'PathPrefix', value: '/' } }], backendRefs: [to('web', 80)] },
      { matches: [{ path: { type: 'PathPrefix', value: '/' }, headers: [{ name: 'X-Version', value: '2' }] }], backendRefs: [to('api', 8080)] },
      { matches: [{ path: { type: 'PathPrefix', value: '/old' } }], filters: [{ type: 'RequestRedirect', requestRedirect: { path: { type: 'ReplacePrefixMatch', replacePrefixMatch: '/new' }, statusCode: 301 } }] },
      { matches: [{ path: { type: 'PathPrefix', value: '/strip' } }], filters: [{ type: 'URLRewrite', urlRewrite: { path: { type: 'ReplacePrefixMatch', replacePrefixMatch: '/' } } }, { type: 'RequestHeaderModifier', requestHeaderModifier: { set: [{ name: 'X-Added', value: 'ya' }] } }], backendRefs: [to('api', 8080)] },
      { matches: [{ path: { type: 'PathPrefix', value: '/gone' } }], backendRefs: [to('nothing', 80)] },
      { matches: [{ path: { type: 'PathPrefix', value: '/split' } }], backendRefs: [to('web', 80, 1), to('api', 8080, 1)] },
    ]),
    route('only-tls', ['only-tls.gw.test'], [{ backendRefs: [to('web', 80)] }], { parent: { sectionName: 'tls' } }),
    route('guarded', ['guarded.gw.test'], [{ backendRefs: [to('web', 80)] }]),
    { apiVersion: 'waf.aerish.com/v1alpha1', kind: 'WafPolicy', metadata: { name: 'guard', namespace: 'shop' }, spec: { targetRefs: [{ kind: 'HTTPRoute', name: 'guarded' }], settings: { mode: 'block' }, auth: { basic: { secretName: 'people' } } } },
    { apiVersion: G, kind: 'GRPCRoute', metadata: { name: 'talk', namespace: 'shop' }, spec: { parentRefs: [{ name: 'edge' }], hostnames: ['talk.gw.test'], rules: [{ matches: [{ method: { service: 'demo.Echo' } }], backendRefs: [to('grpc', 9000)] }] } },
  ); return true; }, 30);
  await test('the Gateway API is picked up when it is installed later', async () => { // Every gateway pod looks once a minute.
    await everywhere('the first HTTPRoute', async () => (await visit('match.gw.test')).json?.app === 'web', 150); });
  await test('HTTPRoute: matches, redirect, rewrite, headers, weights', async () => {
    const at = (u, o) => visit('match.gw.test', u, o);
    assert.equal((await at('/', { headers: { 'X-Version': '2' } })).json.app, 'api');
    const r = await at('/old/a?b=1'); assert.equal(r.status, 301); assert.match(r.headers.location, /^http:\/\/match\.gw\.test(:80)?\/new\/a\?b=1$/);
    const s = (await at('/strip/x')).json; assert.equal(s.url, '/x'); assert.equal(s.headers['x-added'], 'ya');
    assert.equal((await at('/gone')).status, 500);
    const apps = new Set(); for (let i = 0; i < 30; i += 1) apps.add((await at('/split')).json.app); assert.equal(apps.size, 2);
  });
  await test('HTTPS of a listener; a route of only this listener is not on HTTP', async () => {
    assert.equal((await visit('match.gw.test', '/', { tls: true, ca: wild.crt })).status, 200);
    assert.equal((await visit('only-tls.gw.test', '/', { tls: true, ca: wild.crt })).status, 200); assert.equal((await visit('only-tls.gw.test')).status, 404);
  });
  await test('a WafPolicy for an HTTPRoute: sign-in and blocking', async () => {
    const me = basic('budi', 'kedua-uji'); await everywhere('401', async () => (await visit('guarded.gw.test')).status === 401);
    assert.equal((await visit('guarded.gw.test', '/', { headers: me })).status, 200); assert.equal((await visit('guarded.gw.test', ATTACK, { headers: me })).status, 403);
  });
  await test('the Console: a sign-in for a new Ingress and for an HTTPRoute', async () => {
    const auth = { basic: { secretName: 'people', realm: 'Toko' } }; const me = { headers: basic('budi', 'kedua-uji') };
    const page = await admin('GET', '/api/kubernetes'); assert.equal(page.status, 200, page.text.slice(0, 300)); const seen = page.json; assert.equal(seen.gateway_api, 'ok'); assert.ok(seen.routes.some((r) => r.name === 'talk' && r.kind === 'GRPCRoute')); assert.ok(seen.gateways.some((g) => g.name === 'edge'));
    const made = await admin('POST', '/api/kubernetes/ingresses', { namespace: 'shop', name: 'locked', auth, rules: [{ host: 'locked.test', path: '/', type: 'Prefix', service: 'web', port: 80 }] }); assert.equal(made.status, 201, made.text);
    let open = 0; await everywhere('401', async () => { const s = (await visit('locked.test')).status; open += s === 200; return s === 401; }); assert.equal(open, 0, 'open before the sign-in counts'); assert.equal((await visit('locked.test', '/', me)).status, 200);
    const put = await admin('PUT', '/api/kubernetes/httproutes/shop/match/protection', { auth }); assert.equal(put.status, 200, put.text);
    await everywhere('401', async () => (await visit('match.gw.test')).status === 401); assert.equal((await visit('match.gw.test', '/', me)).status, 200);
    const off = await admin('PUT', '/api/kubernetes/httproutes/shop/match/protection', { auth: null }); assert.equal(off.status, 200, off.text); await until('200', async () => (await visit('match.gw.test')).status === 200);
    assert.equal((await admin('DELETE', '/api/kubernetes/ingresses/shop/locked')).status, 200);
  });
  await test('GRPCRoute', async () => { const r = await grpc('https://127.0.0.1:' + ports[443], 'talk.gw.test', '/demo.Echo/Talk', ['halo', 'lagi'], { ca: wild.crt }); assert.deepEqual(r, { messages: ['halo', 'lagi'], status: 200, grpc: '0' }); });
  await test('the status of the Gateway API objects', async () => {
    const is = (o, type) => o?.find((c) => c.type === type)?.status;
    await until('Programmed', () => { const s = get('-n', 'shop', 'gateway', 'edge').status; return is(s.conditions, 'Programmed') === 'True' && s.addresses?.length && s.listeners.every((l) => is(l.conditions, 'ResolvedRefs') === 'True'); });
    const p = get('-n', 'shop', 'httproute', 'match').status.parents[0].conditions; assert.equal(is(p, 'Accepted'), 'True'); assert.equal(is(p, 'ResolvedRefs'), 'False');
    const before = get('-n', 'shop', 'gateway', 'edge').metadata.resourceVersion; await new Promise((r) => { setTimeout(r, 4000); });
    assert.equal(get('-n', 'shop', 'gateway', 'edge').metadata.resourceVersion, before, 'the status is not written again and again');
  });
};
