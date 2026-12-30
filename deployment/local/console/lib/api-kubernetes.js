'use strict';
// ---------------------------------------------------------------------------
// The page "Kubernetes": Ingresses of our class, the Gateways and routes of the Gateway API,
// and their protection. Everything is stored in the cluster, nothing here, so kubectl, Helm
// and this page always show the same.
//   GET    /api/kubernetes                                  everything the page shows
//   GET    /api/kubernetes/choices                          namespaces and Services for the form
//   POST   /api/kubernetes/ingresses                        { namespace, name, rules, tls, issuer, protocol, canary, auth, cors }
//   PUT    /api/kubernetes/ingresses/<ns>/<name>            { version, rules, tls, issuer, protocol, canary, auth, cors }
//   DELETE /api/kubernetes/ingresses/<ns>/<name>
//   PUT    /api/kubernetes/<kind>/<ns>/<name>/protection    { settings, auth, cors }  -> a WafPolicy
//          kind: ingresses | httproutes | grpcroutes | gateways
// rules:  [{ host, path, type: Prefix|Exact|ImplementationSpecific, service, port }]
// tls:    [{ hosts: [..], secret }]
// canary: { weight, header, cookie }
// auth:   { basic: { secretName, realm }, external: { url, signin }, satisfy }
// cors:   { allowOrigins, allowMethods, allowHeaders, exposeHeaders, allowCredentials, maxAge }
// protocol, canary, auth and cors: missing = leave as it is, null = take away. On an Ingress
// they are annotations, in a WafPolicy they are spec.auth and spec.cors.
// ---------------------------------------------------------------------------
const { hidden } = require('./address-keys');
const { auditLog } = require('./audit');
const { Problems, isObject, run } = require('./check');
const { controllerState } = require('./engine-client');
const { fail } = require('./fail');
const { readJson, safeDecode, sendJson } = require('./http');
const { CLASS, ENABLED, NAMESPACES, WRITE, kube, kubeList } = require('./kube');
const { normalizeIpOrCidr } = require('./net');
const { getSettings } = require('./settings');
const { FIELDS } = require('./site-fields');

const INGRESSES = '/apis/networking.k8s.io/v1';
const POLICIES = '/apis/waf.aerish.com/v1alpha1';
const GATEWAY_GROUP = 'gateway.networking.k8s.io';
const GATEWAY_API = '/apis/' + GATEWAY_GROUP + '/v1';
const KINDS = { ingresses: 'Ingress', httproutes: 'HTTPRoute', grpcroutes: 'GRPCRoute', gateways: 'Gateway' };
const OWN = 'waf.aerish.com/';
const NGINX = 'nginx.ingress.kubernetes.io/';
const LEGACY = 'kubernetes.io/ingress.class';
const ISSUER = 'cert-manager.io/cluster-issuer';
const MARK = 'app.kubernetes.io/managed-by';
const OURS = 'aerish-waf-console';

const list = (v) => (Array.isArray(v) ? v : []);
const obj = (v) => (v && typeof v === 'object' && !Array.isArray(v) ? v : {});
const NAME = /^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$/;
const DNS_NAME = /^[a-z0-9]([-a-z0-9.]{0,251}[a-z0-9])?$/;
const HOST = /^(\*\.)?([a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?)(\.[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?)*$/;
const TYPES = ['Prefix', 'Exact', 'ImplementationSpecific'];

const needName = (v, field, re = DNS_NAME) => {
  const s = String(v === undefined || v === null ? '' : v).trim();
  if (!re.test(s)) throw fail(400, 'Use only small letters, digits and hyphens here.', null, { field });
  return s;
};
const ingressPath = (ns, name) => INGRESSES + '/namespaces/' + encodeURIComponent(ns) + '/ingresses' + (name ? '/' + encodeURIComponent(name) : '');
const policyPath = (ns, name) => POLICIES + '/namespaces/' + encodeURIComponent(ns) + '/wafpolicies' + (name ? '/' + encodeURIComponent(name) : '');
const keyOf = (o) => o.metadata.namespace + '/' + o.metadata.name;

// ---- What the page shows ------------------------------------------------------------
function rulesOf(ing) {
  return list(ing.spec.rules).flatMap((r) => list(obj(r.http).paths).map((p) => {
    const svc = obj(p.backend).service;
    return { host: r.host || '', path: p.path || '/', type: p.pathType, service: svc ? svc.name : '', port: svc ? obj(svc.port).name || obj(svc.port).number || '' : '' };
  }));
}
// What the form cannot show, so that saving would lose or change it.
function beyondForm(ing) {
  return list(ing.spec.rules).some((r) => !list(obj(r.http).paths).length || r.http.paths.some((p) => !obj(p.backend).service)) || !!ing.spec.defaultBackend;
}
function managedBy(ing) {
  const labels = obj(ing.metadata.labels); const notes = obj(ing.metadata.annotations);
  if (notes['argocd.argoproj.io/tracking-id'] || labels['argocd.argoproj.io/instance']) return 'Argo CD';
  if (labels['kustomize.toolkit.fluxcd.io/name'] || labels['helm.toolkit.fluxcd.io/name']) return 'Flux';
  return labels[MARK] === 'Helm' ? 'Helm' : '';
}
const targets = (policy, kind, name) => list(obj(policy.spec).targetRefs).some((r) => r.kind === kind && r.name === name);
const byAge = (a, b) => String(a.metadata.creationTimestamp).localeCompare(String(b.metadata.creationTimestamp)) || keyOf(a).localeCompare(keyOf(b));

// What the controller next to the engines reports, ready for many questions. objects: false
// for a controller from before the Gateway API, sign-in, CORS and canary.
async function askController() {
  const v = await controllerState();
  if (!v) return null;
  const served = new Set(list(v.ingresses).map((key) => 'Ingress ' + key));
  for (const o of list(v.objects)) served.add(o.kind + ' ' + o.namespace + '/' + o.name);
  return { objects: Array.isArray(v.objects), served, sites: list(v.sites).map((s) => ({ ...s, owner_kind: s.owner_kind || 'Ingress' })), notes: list(v.notes) };
}

// ---- Sign-in, CORS, canary and protocol of an Ingress: annotations --------------------
const annotation = (ing, name) => { const n = obj(ing.metadata.annotations); const v = n[OWN + name] === undefined ? n[NGINX + name] : n[OWN + name]; return v === undefined ? '' : String(v).trim(); };
// The page changes only our own annotations. What stands in those of ingress-nginx is shown.
const GROUPS = {
  protocol: /^backend-protocol$/, canary: /^canary(-|$)/, auth: /^(auth-|satisfy$)/, cors: /^(enable-cors|cors-)/,
};
const fromNginx = (ing, group) => Object.keys(obj(ing.metadata.annotations)).some((k) => k.startsWith(NGINX) && GROUPS[group].test(k.slice(NGINX.length)));

const authView = (a) => {
  if (!a) return null; // without basic and external the gateway lets nobody in
  const { basic, external } = a;
  return { basic: basic ? { secretName: String(basic.secretName || ''), realm: String(basic.realm || '') } : null, external: external ? { url: String(external.url || ''), signin: String(external.signin || '') } : null, satisfy: String(a.satisfy || '') };
};
const texts = (v) => list(v).map(String);
const corsView = (c) => (c && typeof c === 'object' ? { allowOrigins: texts(c.allowOrigins), allowMethods: texts(c.allowMethods), allowHeaders: texts(c.allowHeaders), exposeHeaders: texts(c.exposeHeaders), allowCredentials: c.allowCredentials === true, maxAge: Number.isInteger(c.maxAge) ? Math.max(0, c.maxAge) : null } : null);

const BASIC = ['auth-type', 'auth-secret', 'auth-secret-type', 'auth-realm'];
const EXTERNAL = ['auth-url', 'auth-signin', 'auth-signin-redirect-param', 'auth-method', 'auth-response-headers', 'auth-always-set-cookie', 'auth-url-tls-verify'];
function optionsOf(ing) {
  const get = (name) => annotation(ing, name); const yes = (name) => get(name).toLowerCase() === 'true';
  const weight = Math.max(0, parseInt(get('canary-weight'), 10) || 0); const total = parseInt(get('canary-weight-total'), 10) || 100;
  const words = (name) => get(name).split(/[\s,]+/).filter(Boolean);
  const basic = BASIC.some(get); const external = EXTERNAL.some(get); const age = parseInt(get('cors-max-age'), 10);
  return {
    protocol: get('backend-protocol').toUpperCase() || 'HTTP',
    // Only "false" is no canary: with any other mistake the gateway sends nobody there.
    canary: get('canary') && get('canary').toLowerCase() !== 'false' ? { share: Math.min(100, Math.round((weight / total) * 1000) / 10), header: get('canary-by-header'), cookie: get('canary-by-cookie') } : null,
    auth: basic || external ? authView({ basic: basic ? { secretName: get('auth-secret'), realm: get('auth-realm') } : null, external: external ? { url: get('auth-url'), signin: get('auth-signin') } : null, satisfy: get('satisfy').toLowerCase() }) : null,
    // As in ingress-nginx: every origin and with cookies, unless it says otherwise.
    cors: yes('enable-cors') ? corsView({ allowOrigins: words('cors-allow-origin').length ? words('cors-allow-origin') : ['*'], allowMethods: words('cors-allow-methods'), allowHeaders: words('cors-allow-headers'), exposeHeaders: words('cors-expose-headers'), allowCredentials: !get('cors-allow-credentials') || yes('cors-allow-credentials'), maxAge: age }) : null,
    nginx: Object.keys(GROUPS).filter((g) => fromNginx(ing, g)),
  };
}

// A route of the Gateway API has our annotations for sign-in and CORS too. Those of
// ingress-nginx mean nothing there, and protocol and canary it says in its own words.
function routeOptions(route) {
  const annotations = Object.fromEntries(Object.entries(obj(route.metadata.annotations)).filter(([k]) => k.startsWith(OWN)));
  const { auth, cors } = optionsOf({ metadata: { annotations } });
  return { auth, cors, canary: null, nginx: [] };
}

// ---- One object for the page ------------------------------------------------------------
// The part every kind has: its policies, what is in use at the gateway, and the problems.
function shared(o, kind, hosts, policies, state) {
  const m = o.metadata; const key = keyOf(o);
  const mine = policies.filter((p) => p.metadata.namespace === m.namespace && targets(p, kind, m.name)).sort(byAge);
  const owns = (s) => s.owner === key && s.owner_kind === kind;
  const sites = state ? state.sites.filter((s) => hosts.includes(s.domain) || owns(s)) : [];
  const own = sites.find(owns); const first = sites[0];
  const { domain: _, owner: __, owner_kind: ___, ...settings } = own || {};
  const spec = (k) => obj((mine.find((p) => obj(p.spec)[k]) || {}).spec)[k];
  const notes = state ? state.notes.filter((n) => (n.kind === kind && n.namespace + '/' + n.name === key) || (n.kind === 'WafPolicy' && n.namespace === m.namespace && mine.some((p) => p.metadata.name === n.name))) : [];
  return {
    kind, namespace: m.namespace, name: m.name, version: m.resourceVersion, created_at: m.creationTimestamp || null, hosts, managed_by: managedBy(o),
    served: !state || (kind !== 'Ingress' && !state.objects) ? null : state.served.has(kind + ' ' + key),
    // The settings of a host come from the object that had it first.
    owner: own || !first ? '' : first.owner || '', owner_kind: own || !first || !first.owner ? '' : first.owner_kind,
    settings: own ? settings : null, auth: authView(spec('auth')), cors: corsView(spec('cors')),
    policies: mine.map((p) => ({ name: p.metadata.name, shared: list(obj(p.spec).targetRefs).length > 1 })),
    problems: once([...notes.map((n) => ({ kind: n.kind, name: n.name, reason: n.reason, message: n.message })), ...mine.flatMap((p) => problemsOf(obj(p.status).conditions, p, 'WafPolicy'))]),
  };
}

function viewOf(ing, policies, state) {
  const hosts = [...new Set(list(ing.spec.rules).map((r) => r.host || '*'))];
  if (!hosts.length && ing.spec.defaultBackend) hosts.push('*');
  return {
    ...shared(ing, 'Ingress', hosts, policies, state),
    rules: rulesOf(ing), tls: list(ing.spec.tls).map((x) => ({ hosts: list(x.hosts), secret: x.secretName || '' })),
    issuer: obj(ing.metadata.annotations)[ISSUER] || '', default_backend: !!ing.spec.defaultBackend, form: !beyondForm(ing), options: optionsOf(ing),
    addresses: list(obj(obj(ing.status).loadBalancer).ingress).map((x) => x.ip || x.hostname).filter(Boolean),
  };
}

// ---- Gateway API ----------------------------------------------------------------------------
// These conditions tell of a problem when they are True; all others when they are not.
const BAD_WHEN_TRUE = new Set(['Conflicted', 'Detached', 'PartiallyInvalid', 'OverlappingTLSConfig', 'InsecureFrontendValidationMode']);
function problemsOf(conditions, o, kind, where = '') {
  return list(conditions).filter((c) => (BAD_WHEN_TRUE.has(c.type) ? c.status === 'True' : c.status !== 'True'))
    // Written for an older version of the object: the controller has not looked at this one yet.
    .filter((c) => !(c.observedGeneration < o.metadata.generation))
    .map((c) => ({ kind, name: o.metadata.name, reason: c.reason || c.type, message: String(c.message || ''), where, waiting: c.status === 'Unknown' }));
}
// The same problem can be in a note, in the condition of a listener and in that of its Gateway.
function once(problems) {
  const seen = new Set();
  return problems.filter((p) => { const key = p.message || p.reason; if (seen.has(key)) return false; seen.add(key); return true; });
}

// The cluster may not know the Gateway API, or not let the Console look at it. Neither is an
// error of this page. status: ok | missing | forbidden | failed
async function gatewayObjects(state) {
  const none = { status: 'missing', gateways: [], routes: [], classes: new Map() };
  const codeOf = (e) => obj(e.extra).code;
  // Asked first, because without the right to list, a cluster says "forbidden" also for kinds it does not have.
  let known = null;
  try { known = list(obj(await kube('GET', GATEWAY_API)).resources).map((r) => r.name); } catch (e) { if (codeOf(e) === 'not_found') return none; }
  let status = 'ok';
  const ask = async (plural) => {
    if (known && !known.includes(plural)) return [];
    try { return (await kubeList(GATEWAY_API, plural)).map((o) => ({ ...o, kind: KINDS[plural] })); } catch (e) {
      if (codeOf(e) !== 'not_found' && status !== 'failed') status = codeOf(e) === 'kube_forbidden' ? 'forbidden' : 'failed';
      return [];
    }
  };
  // Classes belong to no namespace. An installation for some namespaces may not read them: then the name decides.
  const classes = async () => { try { return list(obj(await kube('GET', GATEWAY_API + '/gatewayclasses')).items); } catch (_) { return []; } };
  const [gateways, http, grpc, all] = await Promise.all([ask('gateways'), ask('httproutes'), ask('grpcroutes'), classes()]);
  const ours = new Map([[CLASS, null]]);
  for (const c of all) if (c.metadata.name === CLASS || String(obj(c.spec).controllerName).startsWith(OWN)) ours.set(c.metadata.name, c);
  const served = (o) => !!state && state.served.has(o.kind + ' ' + keyOf(o));
  const mine = gateways.filter((g) => served(g) || ours.has(g.spec.gatewayClassName));
  const byKey = new Map(mine.map((g) => [keyOf(g), g]));
  const routes = [...http, ...grpc].filter((r) => served(r) || parentsOf(r).some((p) => byKey.has(p.key)));
  return { status, gateways: mine, routes, classes: ours, byKey };
}
const parentsOf = (route) => list(obj(route.spec).parentRefs).filter((p) => (p.kind || 'Gateway') === 'Gateway' && (p.group || GATEWAY_GROUP) === GATEWAY_GROUP)
  .map((p) => ({ key: (p.namespace || route.metadata.namespace) + '/' + p.name, listener: p.sectionName || '', port: p.port || 0 }));

function gatewayView(g, policies, state, classes) {
  const states = new Map(list(obj(g.status).listeners).map((l) => [l.name, l]));
  const listeners = list(g.spec.listeners).map((l) => ({ name: l.name, protocol: l.protocol, port: l.port, hostname: l.hostname || '', routes: obj(states.get(l.name)).attachedRoutes ?? null }));
  const view = shared(g, 'Gateway', [...new Set(listeners.map((l) => l.hostname || '*'))], policies, state);
  const policy = policies.filter((p) => p.metadata.namespace === g.metadata.namespace && targets(p, 'Gateway', g.metadata.name)).sort(byAge)[0];
  const cls = classes.get(g.spec.gatewayClassName);
  return {
    ...view, class: g.spec.gatewayClassName, listeners, addresses: list(obj(g.status).addresses).map((a) => a.value).filter(Boolean),
    // A Gateway owns no host. Its WafPolicy gives the defaults for the routes on it.
    settings: { ...obj(obj(policy && policy.spec).settings) }, owner: '', owner_kind: '',
    problems: once([...view.problems, ...(cls ? problemsOf(obj(cls.status).conditions, cls, 'GatewayClass') : []),
      ...[...states.values()].flatMap((l) => problemsOf(l.conditions, g, 'Gateway', l.name)), ...problemsOf(obj(g.status).conditions, g, 'Gateway')]),
  };
}

// The names two patterns have in common, '' when there are none. In the Gateway API
// *.example.com also stands for a.b.example.com.
function common(a, b) {
  if (a === b || b === '*') return a;
  if (a === '*') return b;
  const covers = (x, y) => x.startsWith('*.') && y.endsWith(x.slice(1));
  return covers(a, b) ? b : covers(b, a) ? a : '';
}
function routeHosts(route, parents, byKey) {
  const own = list(route.spec.hostnames);
  const offered = parents.flatMap((p) => (byKey.has(p.key) ? list(byKey.get(p.key).spec.listeners).filter((l) => (!p.listener || l.name === p.listener) && (!p.port || l.port === p.port)).map((l) => l.hostname || '*') : []));
  const both = own.flatMap((a) => offered.map((b) => common(a, b))).filter(Boolean);
  const hosts = [...new Set(both.length ? both : own.length ? own : offered)];
  return hosts.length ? hosts : ['*'];
}
// One line for each path and Service. share is only given when several Services divide a path.
function routeRules(route) {
  const grpc = route.kind === 'GRPCRoute';
  return list(route.spec.rules).flatMap((rule) => {
    const matches = list(rule.matches).length ? rule.matches : [{}];
    const backends = list(rule.backendRefs); const weight = (b) => (b.weight === undefined ? 1 : b.weight); const total = backends.reduce((n, b) => n + weight(b), 0);
    const to = backends.length ? backends.map((b) => ({ service: (b.namespace && b.namespace !== route.metadata.namespace ? b.namespace + '/' : '') + b.name, port: b.port || '', ...(backends.length > 1 ? { share: total ? Math.round((weight(b) / total) * 1000) / 10 : 0 } : {}) }))
      : [{ service: '', port: '', redirect: list(rule.filters).some((f) => f.type === 'RequestRedirect') }];
    return matches.flatMap((m) => {
      const p = obj(m.path); const call = obj(m.method);
      const at = grpc ? { path: '/' + (call.service ? call.service + '/' + (call.method || '') : ''), type: call.type === 'RegularExpression' ? 'RegularExpression' : call.method && call.service ? 'Exact' : 'Prefix' }
        : { path: p.value || '/', type: p.type === 'Exact' || p.type === 'RegularExpression' ? p.type : 'Prefix' };
      return to.map((b) => ({ host: '', ...at, ...b }));
    });
  });
}
function routeView(route, policies, state, byKey) {
  const parents = parentsOf(route).filter((p) => byKey.has(p.key));
  const view = shared(route, route.kind, routeHosts(route, parents, byKey), policies, state);
  const answers = list(obj(route.status).parents).filter((x) => { const p = obj(x.parentRef); return byKey.has((p.namespace || route.metadata.namespace) + '/' + p.name); });
  return {
    ...view, options: routeOptions(route), rules: routeRules(route), parents: parents.map((p) => ({ gateway: p.key, listener: p.listener })),
    https: parents.some((p) => list(byKey.get(p.key).spec.listeners).some((l) => l.protocol === 'HTTPS' && (!p.listener || l.name === p.listener))),
    problems: once([...view.problems, ...answers.flatMap((x) => problemsOf(x.conditions, route, route.kind, x.parentRef.name))]),
  };
}

const isOurs = (ing, state) => (state && state.served.has('Ingress ' + keyOf(ing))) || ing.spec.ingressClassName === CLASS || (!ing.spec.ingressClassName && obj(ing.metadata.annotations)[LEGACY] === CLASS);
const locked = () => (!WRITE ? 'read_only' : getSettings().approval.required ? 'approval' : '');
const byName = (a, b) => a.namespace.localeCompare(b.namespace) || a.name.localeCompare(b.name) || a.kind.localeCompare(b.kind);

async function overview(res, ctx) {
  const state = await askController();
  const [ingresses, policies, api] = await Promise.all([kubeList(INGRESSES, 'ingresses'), kubeList(POLICIES, 'wafpolicies'), gatewayObjects(state)]);
  const ours = ingresses.filter((i) => isOurs(i, state));
  const seen = ctx.role === 'viewer' ? hidden : (v) => v; // keys in addresses
  return sendJson(res, 200, {
    ok: true, class: CLASS, locked: locked(), controller: !!state, others: ingresses.length - ours.length, gateway_api: api.status,
    ingresses: seen(ours.map((i) => viewOf(i, policies, state)).sort(byName)),
    gateways: seen(api.gateways.map((g) => gatewayView(g, policies, state, api.classes)).sort(byName)),
    routes: seen(api.routes.map((r) => routeView(r, policies, state, api.byKey)).sort(byName)),
  });
}

async function choices(res) {
  const [namespaces, services] = await Promise.all([NAMESPACES.length ? NAMESPACES.map((name) => ({ metadata: { name } })) : kubeList('/api/v1', 'namespaces'), kubeList('/api/v1', 'services')]);
  return sendJson(res, 200, {
    ok: true, namespaces: namespaces.map((n) => n.metadata.name).sort(),
    services: services.map((s) => ({ namespace: s.metadata.namespace, name: s.metadata.name, ports: list(s.spec.ports).filter((p) => !p.protocol || p.protocol === 'TCP').map((p) => ({ number: p.port, name: p.name || '' })) }))
      .filter((s) => s.ports.length).sort((a, b) => a.name.localeCompare(b.name)),
  });
}

// ---- Writing an Ingress ----------------------------------------------------------------
function readRules(input) {
  const rows = list(input);
  if (!rows.length) throw fail(400, 'Add at least one path.', null, { field: 'rules' });
  if (rows.length > 200) throw fail(400, 'Enter at most {n} paths.', { n: 200 }, { field: 'rules' });
  const hosts = new Map();
  rows.forEach((r, i) => {
    const at = (k) => ({ field: 'rules[' + i + '].' + k });
    const host = String(obj(r).host || '').trim().toLowerCase().replace(/\.$/, '');
    if (host && (!HOST.test(host) || host.length > 253)) throw fail(400, 'Enter a host name such as app.example.com or *.example.com, without https://.', null, at('host'));
    const path = String(obj(r).path || '/').trim();
    if (!path.startsWith('/') || /[\s\0-\x1f]/.test(path)) throw fail(400, 'A path starts with / and has no spaces.', null, at('path'));
    if (!TYPES.includes(obj(r).type)) throw fail(400, 'Choose how the path is compared.', null, at('type'));
    const service = needName(r.service, at('service').field, NAME);
    const port = String(r.port === undefined ? '' : r.port).trim();
    const number = /^\d+$/.test(port) ? Number(port) : 0;
    if (number ? number > 65535 : !/^(?=.*[a-z])[a-z0-9]([-a-z0-9]{0,13}[a-z0-9])?$/.test(port)) throw fail(400, 'Enter the port of the Service: a number from 1 to 65535, or its name.', null, at('port'));
    const paths = hosts.get(host) || [];
    if (paths.some((p) => p.path === path && p.pathType === r.type)) throw fail(400, 'This path is in the list twice.', null, at('path'));
    paths.push({ path, pathType: r.type, backend: { service: { name: service, port: number ? { number } : { name: port } } } });
    hosts.set(host, paths);
  });
  return [...hosts].map(([host, paths]) => ({ ...(host ? { host } : {}), http: { paths } }));
}
function readTls(input, issuer) {
  return list(input).map((x, i) => {
    const hosts = list(obj(x).hosts).map((h) => String(h).trim().toLowerCase()).filter(Boolean);
    if (hosts.some((h) => !HOST.test(h))) throw fail(400, 'Enter a host name such as app.example.com or *.example.com, without https://.', null, { field: 'tls[' + i + '].hosts' });
    const secret = String(obj(x).secret || '').trim();
    if (secret) needName(secret, 'tls[' + i + '].secret');
    else if (issuer) throw fail(400, 'Enter a name for the Secret. cert-manager puts the certificate there.', null, { field: 'tls[' + i + '].secret' });
    return { ...(hosts.length ? { hosts } : {}), ...(secret ? { secretName: secret } : {}) };
  });
}
function applyForm(ing, body) {
  const issuer = String(body.issuer || '').trim();
  if (issuer) needName(issuer, 'issuer');
  ing.spec.rules = readRules(body.rules);
  const tls = readTls(body.tls, issuer);
  if (tls.length) ing.spec.tls = tls; else delete ing.spec.tls;
  const notes = { ...obj(ing.metadata.annotations) };
  if (issuer) notes[ISSUER] = issuer; else delete notes[ISSUER];
  ing.metadata.annotations = notes;
  applyOptions(ing, body);
  return ing;
}

// ---- Sign-in, CORS and canary ----------------------------------------------------------
const TOKEN = /^[A-Za-z0-9!#$%&'*+.^_`|~-]{1,200}$/; // names of headers and cookies
const ORIGIN = /^(\*|https?:\/\/(\*\.)?[a-z0-9]([-a-z0-9.]{0,251}[a-z0-9])?(:\d{1,5})?)$/i;
// variables are filled in by the gateway; any other one closes the path or is not used there.
function needUrl(v, field, variables) {
  const s = String(v || '').trim(); const plain = variables.reduce((x, name) => x.split('$' + name).join('x'), s); let u = null;
  if (/^https?:\/\/[^\s"\\$]+$/i.test(plain) && s.length <= 2000) try { u = new URL(plain); } catch (_) { /* said below */ }
  if (!u || u.username || u.password) throw fail(400, 'Enter a whole address that starts with https:// or http://.', null, { field });
  return { text: s, host: u.hostname };
}
const HERE = /^(localhost|.*\.localhost|127\..*|0\..*|169\.254\..*|\[::1?\]|\[fe80:.*)$/;
function needService(v, field) {
  const { text, host } = needUrl(v, field, ['host']);
  if (HERE.test(host)) throw fail(400, 'This address leads to the gateway itself. Enter the name of the Service, such as auth.default.svc.cluster.local.', null, { field });
  return text;
}
const SIGNIN_VARIABLES = ['escaped_request_uri', 'request_uri', 'scheme', 'host'];
// What the page has no field for stays as it was.
function readAuth(input, before) {
  if (input === null) return null;
  const a = obj(input); const old = obj(before);
  // Never take a form that says nothing for "no sign-in".
  if (!a.basic && !a.external) throw fail(400, 'Choose how visitors sign in.', null, { field: 'auth' });
  const out = { ...old }; delete out.basic; delete out.external;
  if (a.basic) {
    const realm = String(a.basic.realm || '').trim();
    if (!/^[ !#-[\]-~]{0,100}$/.test(realm)) throw fail(400, 'Use at most {n} plain characters, without accents or quotation marks.', { n: 100 }, { field: 'auth.basic.realm' });
    out.basic = { ...obj(old.basic), secretName: needName(a.basic.secretName, 'auth.basic.secretName') };
    if (realm) out.basic.realm = realm; else delete out.basic.realm;
  }
  if (a.external) {
    out.external = { ...obj(old.external), url: needService(a.external.url, 'auth.external.url') };
    if (String(a.external.signin || '').trim()) out.external.signin = needUrl(a.external.signin, 'auth.external.signin', SIGNIN_VARIABLES).text; else delete out.external.signin;
  }
  if (a.basic && a.external) { if (a.satisfy) out.satisfy = oneOf(a.satisfy, SATISFY, 'auth.satisfy'); } else delete out.satisfy;
  return out;
}
function readCors(input, before) {
  if (input === null) return null;
  const c = obj(input); const out = { ...obj(before) };
  const words = (key, re, sentence) => {
    if (c[key] === undefined) return;
    const all = [...new Set(texts(c[key]).map((v) => v.trim()).filter(Boolean))];
    if (all.length > 64 || all.some((v) => !re.test(v))) throw fail(400, sentence, null, { field: 'cors.' + key });
    if (all.length) out[key] = all; else delete out[key];
  };
  words('allowOrigins', ORIGIN, 'Enter whole origins such as https://app.example.com or https://*.example.com, without a path.');
  words('allowMethods', /^(\*|[A-Z]{1,20})$/, 'Enter methods such as GET or POST, in capital letters.');
  words('allowHeaders', TOKEN, 'Enter names of headers such as X-Request-Id.');
  words('exposeHeaders', TOKEN, 'Enter names of headers such as X-Request-Id.');
  if (!list(out.allowOrigins).length) throw fail(400, 'Enter at least one origin.', null, { field: 'cors.allowOrigins' });
  if (c.allowCredentials !== undefined) out.allowCredentials = flag(c.allowCredentials, 'cors.allowCredentials');
  if (out.allowCredentials && out.allowOrigins.includes('*')) throw fail(400, 'With cookies allowed, name every origin. * would let every site on the internet read what your visitors see.', null, { field: 'cors.allowOrigins' });
  if (c.maxAge !== undefined) { if (c.maxAge === null) delete out.maxAge; else out.maxAge = whole(c.maxAge, 0, 31536000, 'cors.maxAge'); }
  return out;
}
function readCanary(input) {
  if (input === null) return null;
  const c = obj(input); const none = c.weight === null || c.weight === undefined;
  const name = (k) => { const v = String(c[k] || '').trim(); if (v && !TOKEN.test(v)) throw fail(400, 'Use a name without spaces, such as X-Canary.', null, { field: 'canary.' + k }); return v; };
  const out = { weight: none ? null : whole(c.weight, 0, 100, 'canary.weight'), header: name('header'), cookie: name('cookie') };
  if (none && !out.header && !out.cookie) throw fail(400, 'Enter how many visitors get this version, or a header or cookie that chooses it.', null, { field: 'canary.weight' });
  return out;
}
// Writes them into our annotations. Everything else in the annotations stays.
function applyOptions(ing, body) {
  const notes = ing.metadata.annotations; const now = optionsOf(ing);
  const write = (group, values) => {
    if (now.nginx.includes(group)) throw fail(409, 'This is set by annotations of ingress-nginx. Change it with kubectl.', null, { code: 'nginx_annotation' });
    for (const [k, v] of Object.entries(values)) if (v === '' || v === null) delete notes[OWN + k]; else notes[OWN + k] = String(v);
  };
  if (body.protocol !== undefined && body.protocol !== now.protocol) { const v = oneOf(body.protocol, PROTOCOLS, 'protocol'); write('protocol', { 'backend-protocol': v === 'HTTP' ? '' : v }); }
  if (body.canary !== undefined) {
    const c = readCanary(body.canary);
    if (c || now.canary) write('canary', { canary: c ? 'true' : '', 'canary-weight': c ? c.weight : '', 'canary-weight-total': '', 'canary-by-header': c ? c.header : '', 'canary-by-cookie': c ? c.cookie : '', ...(c && c.header ? {} : { 'canary-by-header-value': '', 'canary-by-header-pattern': '' }) });
  }
  // Half of a sign-in closes the path, so what belongs to a part that goes away goes too.
  const gone = (names) => Object.fromEntries(names.map((k) => [k, '']));
  if (body.auth !== undefined) {
    const a = readAuth(body.auth, null); const { basic, external, satisfy } = obj(a);
    if (a || now.auth) {
      write('auth', { ...(basic ? { 'auth-type': 'basic', 'auth-secret': basic.secretName, 'auth-realm': basic.realm || '' } : gone(BASIC)),
        ...(external ? { 'auth-url': external.url, 'auth-signin': external.signin || '' } : gone(EXTERNAL)), satisfy: satisfy === 'any' ? 'any' : '' });
    }
  }
  if (body.cors !== undefined) {
    const c = readCors(body.cors, null); const line = (k) => list(c[k]).join(', ');
    if (c || now.cors) {
      write('cors', c ? { 'enable-cors': 'true', 'cors-allow-origin': line('allowOrigins'), 'cors-allow-methods': line('allowMethods'), 'cors-allow-headers': line('allowHeaders'), 'cors-expose-headers': line('exposeHeaders'), 'cors-allow-credentials': c.allowCredentials === true, 'cors-max-age': c.maxAge === undefined ? '' : c.maxAge }
        : gone(['enable-cors', 'cors-allow-origin', 'cors-allow-methods', 'cors-allow-headers', 'cors-expose-headers', 'cors-allow-credentials', 'cors-max-age']));
    }
  }
}
// A gateway from before these features ignores them. For a sign-in that means open to
// everybody, for a canary that it takes all visitors.
async function needNewGateway(body) {
  if (!body.auth && !body.cors && !body.canary) return;
  const state = await askController();
  if (!state) throw fail(503, 'No gateway answers, so it is not sure that it can do this. Nothing was changed. Try again in a moment.', null, { code: 'no_gateway' });
  if (!state.objects) throw fail(409, 'The gateway is older than this Console and would ignore the sign-in, CORS or canary. Update it first. Nothing was changed.', null, { code: 'old_gateway' });
}
const summary = (ing) => [...new Set(list(ing.spec.rules).map((r) => r.host || '*'))].join(', ');
// For the audit trail: who may open it is worth a word.
function described(ing) {
  const { auth, canary } = optionsOf(ing);
  return summary(ing) + (auth ? '; sign-in: ' + [auth.basic && 'Secret ' + auth.basic.secretName, auth.external && auth.external.url].filter(Boolean).join(' + ') : '') + (canary ? '; canary' : '');
}

async function create(req, res) {
  const body = await readJson(req);
  const namespace = needName(body.namespace, 'namespace', NAME); const name = needName(body.name, 'name');
  const ing = applyForm({ apiVersion: 'networking.k8s.io/v1', kind: 'Ingress', metadata: { namespace, name, labels: { [MARK]: OURS } }, spec: { ingressClassName: CLASS } }, body);
  await needNewGateway(body);
  await kube('POST', ingressPath(namespace), ing);
  auditLog(req, 'kubernetes.ingress.create', { target: namespace + '/' + name, detail: described(ing) });
  return sendJson(res, 201, { ok: true });
}
async function load(ns, name) {
  const ing = await kube('GET', ingressPath(ns, name));
  if (!isOurs(ing, await askController())) throw fail(403, 'This Ingress belongs to another ingress controller.', null, { code: 'not_ours' });
  return ing;
}
async function update(req, res, ns, name) {
  const body = await readJson(req); const ing = await load(ns, name);
  if (beyondForm(ing)) throw fail(409, 'This Ingress uses something this page cannot show. Change it with kubectl.', null, { code: 'beyond_form' });
  if (String(body.version || '') !== ing.metadata.resourceVersion) {
    // Only what this form shows has to be unchanged; the status changes all the time.
    const seen = JSON.stringify([list(body.seen_rules), list(body.seen_tls), body.seen_options || 0]); const view = viewOf(ing, [], null);
    if (seen !== JSON.stringify([view.rules, view.tls, body.seen_options ? view.options : 0])) throw fail(409, 'Somebody else changed this in the meantime. Close the window and open it again.', null, { code: 'conflict' });
  }
  applyForm(ing, body);
  await needNewGateway(body);
  await kube('PUT', ingressPath(ns, name), ing);
  auditLog(req, 'kubernetes.ingress.update', { target: ns + '/' + name, detail: described(ing) });
  return sendJson(res, 200, { ok: true });
}
async function remove(req, res, ns, name) {
  const ing = await load(ns, name);
  // A policy that was made here for this Ingress alone has no purpose without it.
  const policies = list((await kube('GET', policyPath(ns))).items).filter((p) => targets(p, 'Ingress', name) && list(p.spec.targetRefs).length === 1 && obj(p.metadata.labels)[MARK] === OURS);
  await kube('DELETE', ingressPath(ns, name), { preconditions: { uid: ing.metadata.uid } });
  for (const p of policies) await kube('DELETE', policyPath(ns, p.metadata.name)).catch((e) => console.warn('[aerish-console] WafPolicy ' + keyOf(p) + ' not removed: ' + e.message));
  auditLog(req, 'kubernetes.ingress.delete', { target: ns + '/' + name, detail: summary(ing) });
  return sendJson(res, 200, { ok: true });
}

// ---- Protection --------------------------------------------------------------------------
const whole = (v, min, max, field) => { if (!Number.isInteger(v) || v < min || v > max) throw fail(400, 'Enter a whole number from {min} to {max}.', { min, max }, { field }); return v; };
const PROTOCOLS = ['HTTP', 'HTTPS', 'GRPC', 'GRPCS'];
const SATISFY = ['all', 'any'];
const oneOf = (v, all, field) => { if (!all.includes(v)) throw fail(400, 'Choose one of the options.', null, { field }); return v; };
const flag = (v, field) => { if (typeof v !== 'boolean') throw fail(400, 'Choose on or off.', null, { field }); return v; };
const addresses = (v, field) => list(v).map((x) => normalizeIpOrCidr(x) || (() => { throw fail(400, 'This is not an IP address or a range such as 203.0.113.0/24.', null, { field }); })());

// Settings with the same form and the same checks as those of a site. Each is sent as a whole,
// because a WafPolicy replaces a whole group of the defaults.
const LIKE_A_SITE = ['sticky', 'maintenance', 'compression', 'cache', 'websocket', 'bot_block', 'api_security', 'custom_rules'];
function likeSite(s, out, before, warnings) {
  const c = new Problems();
  for (const k of LIKE_A_SITE) {
    if (s[k] === null) delete out[k];
    else if (s[k] !== undefined) out[k] = run(FIELDS[k][0], s[k], k, c, before[k]);
  }
  if (c.errors.length) { const { field, error, key, params } = c.errors[0]; throw fail(400, key || error, params, { field, errors: c.errors }); }
  warnings.push(...c.warnings);
}
// Is something of `sent` missing in what the cluster stored?
function dropped(sent, kept) {
  if (Array.isArray(sent)) return sent.some((x, i) => dropped(x, list(kept)[i]));
  if (isObject(sent)) return Object.keys(sent).some((k) => sent[k] !== undefined && dropped(sent[k], obj(kept)[k]));
  return sent !== null && kept === undefined;
}

// The part of the settings this page has fields for. Everything else in the WafPolicy stays.
function readSettings(input, before, warnings) {
  const s = obj(input); const out = { ...before };
  if (s.routes !== undefined) throw fail(400, 'Paths, their servers and a sign-in belong to the Ingress or the route itself. Set them there.', null, { field: 'routes' });
  // null: no value here, so that the defaults count again.
  for (const k of ['mode', 'policy']) if (s[k] === null) delete out[k];
  if (s.mode !== undefined && s.mode !== null) out.mode = oneOf(s.mode, ['off', 'monitor', 'block'], 'mode');
  if (s.policy !== undefined && s.policy !== null) out.policy = oneOf(s.policy, ['basic', 'standard', 'strict'], 'policy');
  if (s.redirect !== undefined) out.redirect = flag(s.redirect, 'redirect');
  if (s.rate_limit !== undefined) {
    const r = obj(s.rate_limit);
    out.rate_limit = r.enabled ? { key: 'ip', ...obj(before.rate_limit), enabled: true, rate: whole(r.rate, 1, 1000000, 'rate_limit.rate'), burst: whole(r.burst, 0, 1000000, 'rate_limit.burst') } : { ...obj(before.rate_limit), enabled: false };
  }
  if (s.access_rules !== undefined) {
    out.access_rules = { ...obj(before.access_rules) };
    for (const k of ['allow_ips', 'block_ips', 'trusted_ips']) if (s.access_rules && s.access_rules[k] !== undefined) out.access_rules[k] = addresses(s.access_rules[k], 'access_rules.' + k);
  }
  if (s.rule_exceptions !== undefined) {
    out.rule_exceptions = list(s.rule_exceptions).slice(0, 200).map((x, i) => {
      const e = { rule_id: whole(obj(x).rule_id, 1, 99999999, 'rule_exceptions[' + i + ']'), scoped: x.scoped === true, enabled: x.enabled !== false };
      for (const k of ['path', 'path_match', 'param', 'method', 'source_ip', 'expires_at', 'reason']) if (x[k]) e[k] = String(x[k]).slice(0, 500);
      return e;
    });
  }
  likeSite(s, out, before, warnings);
  return out;
}
async function protect(req, res, plural, ns, name) {
  const kind = KINDS[plural]; const body = await readJson(req);
  if (kind === 'Ingress') await load(ns, name);
  else {
    const api = await gatewayObjects(await askController());
    if (![...api.gateways, ...api.routes].some((o) => o.kind === kind && keyOf(o) === ns + '/' + name)) throw fail(404, 'This is not in the cluster any more, or belongs to another gateway.', null, { code: 'not_ours' });
  }
  const all = list((await kube('GET', policyPath(ns))).items);
  const mine = all.filter((p) => targets(p, kind, name)).sort(byAge);
  const several = mine.find((p) => list(p.spec.targetRefs).length > 1);
  if (several) throw fail(409, 'The WafPolicy "{name}" is for several objects. Change it with kubectl.', { name: several.metadata.name }, { code: 'shared_policy' });
  const taken = new Set(all.map((p) => p.metadata.name)); let own = name;
  for (let i = 2; taken.has(own); i += 1) own = name.slice(0, 240) + '-' + i;
  const fresh = { metadata: { namespace: ns, name: own, labels: { [MARK]: OURS } }, spec: { targetRefs: [{ group: kind === 'Ingress' ? 'networking.k8s.io' : GATEWAY_GROUP, kind, name }] } };
  const changed = new Set(); const first = mine[0] || fresh; const warnings = [];
  if (body.settings !== undefined) { first.spec.settings = readSettings(body.settings, obj(first.spec.settings), warnings); changed.add(first); }
  for (const [key, read] of [['auth', readAuth], ['cors', readCors]]) {
    if (body[key] === undefined) continue;
    const p = mine.find((x) => x.spec[key]) || first; const value = read(body[key], p.spec[key]);
    if (value) p.spec[key] = value; else delete p.spec[key];
    changed.add(p);
  }
  await needNewGateway(body);
  for (const p of changed) {
    const { auth, cors } = p.spec; const whole = { ...p, apiVersion: 'waf.aerish.com/v1alpha1', kind: 'WafPolicy' };
    const kept = obj(await (p === fresh ? kube('POST', policyPath(ns), whole) : kube('PUT', policyPath(ns, p.metadata.name), whole)));
    // A cluster silently drops fields that its definition of WafPolicy does not have.
    if ((auth && !obj(kept.spec).auth) || (cors && !obj(kept.spec).cors)) throw fail(409, 'The cluster did not keep the sign-in or CORS, because its definition of WafPolicy is older. Nobody is asked to sign in. Update the custom resource definition, then save again.', null, { code: 'old_crd' });
    const gone = p === first ? LIKE_A_SITE.filter((k) => obj(body.settings)[k] && dropped(p.spec.settings[k], obj(obj(kept.spec).settings)[k])) : [];
    if (gone.length) throw fail(409, 'The cluster did not keep all of {list}, because its definition of WafPolicy is older. Update the custom resource definition, then save again.', { list: gone.join(', ') }, { code: 'old_crd', field: gone[0] });
  }
  // Of these only the name: a rule can hold the secret value of a header, and pasted keys are long.
  const told = Object.fromEntries(Object.entries(obj(body.settings)).map(([k, v]) => [k, LIKE_A_SITE.includes(k) && v ? 'changed' : v]));
  auditLog(req, 'kubernetes.policy.update', { target: (kind === 'Ingress' ? '' : kind + ' ') + ns + '/' + name, detail: JSON.stringify({ ...told, ...(body.auth === undefined ? {} : { auth: body.auth }), ...(body.cors === undefined ? {} : { cors: body.cors }) }).slice(0, 400) });
  return sendJson(res, 200, { ok: true, ...(warnings.length ? { warnings } : {}) });
}

async function handleKubernetesApi(req, res, pathname, method, ctx) {
  if (!ENABLED) throw fail(404, 'This Console does not run in Kubernetes.', null, { code: 'not_found' });
  const [, , , kind, ns, name, sub] = pathname.split('/').map(safeDecode);
  if (method === 'GET' && !kind) return overview(res, ctx);
  if (method === 'GET' && kind === 'choices') return choices(res);
  if (!Object.hasOwn(KINDS, kind)) throw fail(404, 'Unknown address.', null, { code: 'not_found' });
  if (locked() === 'read_only') throw fail(403, 'This page can only show. Changes from here were switched off when the Console was installed.', null, { code: 'read_only' });
  // The cluster knows no second approval, so this page must not be a way around it.
  if (locked() === 'approval') throw fail(403, 'Changes need a second administrator here, which this page does not support. Use kubectl.', null, { code: 'approval' });
  const ingress = kind === 'ingresses'; // the only kind the Console may write itself
  if (method === 'POST' && ingress && !ns) return create(req, res);
  if (ns && name) {
    needName(ns, 'namespace', NAME); needName(name, 'name');
    if (method === 'PUT' && ingress && !sub) return update(req, res, ns, name);
    if (method === 'PUT' && sub === 'protection') return protect(req, res, kind, ns, name);
    if (method === 'DELETE' && ingress && !sub) return remove(req, res, ns, name);
  }
  throw fail(405, 'This address does not support that method.', null, { code: 'method' });
}

module.exports = { handleKubernetesApi };
