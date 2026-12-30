// Kubernetes: the Ingresses, Gateways and routes this WAF serves, with their protection. The
// cluster is the only store, so every change is a change of an Ingress or a WafPolicy.
import { $, api, badge, busy, can, card, confirmDialog, copyable, empty, failed, fill, fmtNum, h, icon, menuButton, notice, openDialog, t, toast, toastError, toggle, tServer } from './ui.js';
import { canon, choices, chips, field, input, ipProblem, listEditor, number, select, setting, showErrors } from './forms.js';
import { MODE, MODE_TONE, POLICY } from './labels.js';
import { exceptionForm } from './site/exceptions.js';
import { exceptionText, groupExceptions, loadKinds } from './site/fields.js';
import { apiPartRisks, graphqlCard, jwtCard } from './site/graphql-jwt.js';
import { aiTrainingRisks, aiTrainingSetting } from './site/limits.js';
import { isClosed, maintenanceCard, maintenanceRisks } from './site/maintenance.js';
import { ORDER, ownRuleRisks, ownRules } from './site/own-rules.js';
import { websocketCard, websocketRisks } from './site/protection.js';
import { stickySetting } from './site/servers.js';
import { cacheCard, compressionCard, speedRisks } from './site/speed.js';

const root = $('#kubernetes'); const addButton = $('#add-ingress');
let data = { ingresses: [], routes: [], gateways: [] }; let q = '';
const PLURAL = { Ingress: 'ingresses', HTTPRoute: 'httproutes', GRPCRoute: 'grpcroutes', Gateway: 'gateways' };
const url = (x, sub = '') => '/api/kubernetes/' + PLURAL[x.kind] + '/' + encodeURIComponent(x.namespace) + '/' + encodeURIComponent(x.name) + sub;
const editable = () => can('operator') && !data.locked;
const hostName = (host) => (host === '*' || !host ? t('every other name') : host);
const saved = async (message) => { toast(message); await load(); setTimeout(() => load().catch(() => {}), 2500); }; // the gateway needs a moment

const reveal = (el) => { for (let d = el.closest('details'); d; d = d.parentElement.closest('details')) d.open = true; };

// ---- Who may open it: sign-in and other websites -------------------------------------------
// For an Ingress published here they are annotations, everywhere else they are in a WafPolicy.
// auth, cors: what is stored now; undefined = no field for it.
const NO_CORS = { allowOrigins: [], allowMethods: [], allowHeaders: [], exposeHeaders: [], allowCredentials: false, maxAge: null };
const same = (a, b) => JSON.stringify(a) === JSON.stringify(b);
const originProblem = (v) => (/^(\*|https?:\/\/[^/\s]+)$/i.test(v) ? '' : t('Enter whole origins such as https://app.example.com or https://*.example.com, without a path.'));

function signIn(now, namespace) {
  const a = now || {}; const basic = a.basic || {}; const external = a.external || {};
  const kind = select([['', t('Nobody has to sign in here')], ['basic', t('With a name and password')], ['external', t('With another service')], ['both', t('With both')]],
    { value: a.basic && a.external ? 'both' : a.basic ? 'basic' : a.external ? 'external' : '', onchange: () => draw() });
  const secret = input({ value: basic.secretName || '', class: 'mono', placeholder: 'app-users', maxlength: 253, oninput: () => command() });
  const realm = input({ value: basic.realm || '', maxlength: 100 });
  const address = input({ value: external.url || '', class: 'mono', type: 'url', placeholder: 'http://oauth2-proxy.auth.svc.cluster.local:4180/oauth2/auth' });
  const page = input({ value: external.signin || '', class: 'mono', type: 'url', placeholder: 'https://login.example.com/oauth2/start' });
  const both = select([['all', t('Both are needed')], ['any', t('One of the two is enough')]], { value: a.satisfy || 'all' });
  const how = h('div.stack-s');
  const command = () => fill(how, h('p.help', t('The Console does not see Secrets, so make this one yourself:')), copyable('htpasswd -nB user1 > auth'), copyable('kubectl create secret generic ' + (secret.value.trim() || 'app-users') + ' --namespace ' + namespace() + ' --from-file=auth'));
  const password = h('div.stack-s', h('div.fields', field({ label: t('Secret with the names and passwords'), name: 'auth.basic.secretName', control: secret, help: t('A Secret in the same namespace with the key "auth", one line for each person as htpasswd writes it. Without it nobody gets in.') }),
    field({ label: t('Text in the password window'), name: 'auth.basic.realm', control: realm, optional: true })), how);
  const service = h('div.fields', field({ label: t('Address that checks every request'), name: 'auth.external.url', control: address, help: t('For example oauth2-proxy. Its answer 2xx lets the visitor in, 401 or 403 does not. When it does not answer, nobody gets in.') }),
    field({ label: t('Sign-in page'), name: 'auth.external.signin', control: page, optional: true, help: t('Visitors who are not signed in are sent there. Without it they only see an error.') }));
  const satisfy = field({ label: t('How they go together'), name: 'auth.satisfy', control: both });
  const box = h('div.stack-s');
  function draw() { const v = kind.value; command(); fill(box, v === 'basic' || v === 'both' ? password : null, v === 'external' || v === 'both' ? service : null, v === 'both' ? satisfy : null); }
  draw();
  const read = () => {
    const v = kind.value;
    if (!v) return null;
    return { basic: v === 'external' ? null : { secretName: secret.value.trim(), realm: realm.value.trim() }, external: v === 'basic' ? null : { url: address.value.trim(), signin: page.value.trim() }, satisfy: v === 'both' ? both.value : '' };
  };
  const el = h('div.stack-s', field({ label: t('Ask visitors to sign in'), name: 'auth', control: kind, help: t('Asked by the gateway before a request reaches your application.') }), box);
  return { el, read, redraw: command };
}
function otherSites(now) {
  const c = { ...NO_CORS, ...(now || {}) }; let on = !!now; let cookies = c.allowCredentials;
  const names = (key, label, placeholder, more = {}) => chips({ label, name: 'cors.' + key, values: c[key].slice(), placeholder, ...more });
  const origins = names('allowOrigins', t('Websites that may call it'), 'https://app.example.com', { check: originProblem, help: t('* means every website.') });
  const methods = names('allowMethods', t('Methods'), 'GET', { optional: true, help: t('Empty means the usual ones.') });
  const headers = names('allowHeaders', t('Headers they may send'), 'X-Request-Id', { optional: true, help: t('Empty means the usual ones.') });
  const expose = names('exposeHeaders', t('Headers they may read'), 'X-Total-Count', { optional: true });
  const age = number({ value: c.maxAge === null ? '' : c.maxAge, min: 0, max: 31536000, placeholder: '86400' });
  const body = h('div.stack-s', { hidden: !on }, origins, methods, headers, expose,
    field({ label: t('Browsers may remember this for (seconds)'), name: 'cors.maxAge', control: age, optional: true }),
    setting({ title: t('Send the cookies of the visitor along'), help: t('Then the other website acts as the signed-in visitor. Only for websites you trust.'), control: toggle(cookies, t('Send the cookies of the visitor along'), (v) => { cookies = v; }) }));
  const el = h('div', { 'data-field': 'cors' }, setting({ title: t('Allow other websites to call it (CORS)'), help: t('For an API that pages on another domain use from the browser.'), control: toggle(on, t('Allow other websites to call it (CORS)'), (v) => { on = v; body.hidden = !v; }), body }));
  const read = () => {
    if (!on) return null;
    return { allowOrigins: origins.values(), allowMethods: methods.values(), allowHeaders: headers.values(), exposeHeaders: expose.values(), allowCredentials: cookies, maxAge: age.value === '' ? null : Number(age.value) };
  };
  return { el, read };
}
// changed(): only what is different now, so that saving never touches the rest.
function accessForm({ auth, cors, namespace }) {
  const a = auth === undefined ? null : signIn(auth, namespace); const c = cors === undefined ? null : otherSites(cors);
  const before = [a && a.read(), c && c.read()];
  return {
    el: [a && a.el, c && c.el], redraw: () => { if (a) a.redraw(); }, opens: () => !!a && !!before[0] && !a.read(),
    changed: () => ({ ...(a && !same(a.read(), before[0]) ? { auth: a.read() } : {}), ...(c && !same(c.read(), before[1]) ? { cors: c.read() } : {}) }),
  };
}
const askToOpen = () => confirmDialog({ title: t('Open it without a sign-in?'), text: t('Everybody who knows the address can then open it, unless the application asks for a password itself.'), danger: true, confirm: t('Remove the sign-in') });
const byNginx = () => notice(t('This is set by annotations of ingress-nginx. Change it with kubectl.'));

// ---- The form of one Ingress ------------------------------------------------------------
const TYPES = [['Prefix', t('and everything below')], ['Exact', t('only exactly this')], ['ImplementationSpecific', t('as the class decides')]];
const PROTOCOLS = [['HTTP', 'HTTP'], ['HTTPS', 'HTTPS'], ['GRPC', 'gRPC'], ['GRPCS', t('gRPC with encryption')]];

async function ingressDialog(x) {
  let known = { namespaces: [], services: [] };
  try { known = await api('/api/kubernetes/choices'); } catch (e) { toastError(e); }
  const names = known.namespaces.length ? known.namespaces : ['default'];
  const ns = x ? null : select(names, { value: names.includes('default') ? 'default' : names[0], onchange: () => { drawRows(); access.redraw(); } });
  const name = x ? null : input({ maxlength: 253, class: 'mono', placeholder: 'shop' });
  const rows = x ? x.rules.map((r) => ({ ...r })) : [{ host: '', path: '/', type: 'Prefix', service: '', port: '' }];
  const space = () => (x ? x.namespace : ns.value);
  const rowsBox = h('div.stack', { 'data-field': 'rules' });

  function rowForm(r, i) {
    const services = known.services.filter((s) => s.namespace === space());
    const at = (k) => 'rules[' + i + '].' + k;
    const text = (k, attrs) => input({ value: r[k], class: 'mono', oninput: (e) => { r[k] = e.target.value.trim(); }, ...attrs });
    let service; let port;
    if (services.length) {
      const own = services.some((s) => s.name === r.service) || !r.service ? [] : [r.service];
      service = select([['', t('Choose…')], ...services.map((s) => s.name), ...own], { value: r.service, onchange: () => { r.service = service.value; const s = services.find((y) => y.name === r.service); r.port = s ? s.ports[0].number : ''; drawRows(); } });
      const s = services.find((y) => y.name === r.service);
      const ports = s ? s.ports.map((p) => [String(p.number), p.name ? p.number + ' (' + p.name + ')' : String(p.number)]) : [];
      if (r.port !== '' && !ports.some(([v]) => v === String(r.port))) ports.push([String(r.port), String(r.port)]);
      port = select(ports, { value: String(r.port), onchange: () => { r.port = port.value; } });
    } else { service = text('service', { placeholder: 'web' }); port = text('port', { placeholder: '80' }); }
    return h('div.rule', { style: 'padding:14px' }, h('div.fields',
      field({ label: t('Domain'), name: at('host'), control: text('host', { placeholder: 'app.example.com' }), help: t('Empty means every name that has no entry of its own.') }),
      field({ label: t('Path'), name: at('path'), control: text('path', { placeholder: '/' }) }),
      field({ label: t('Applies to'), name: at('type'), control: select(TYPES, { value: r.type, onchange: (e) => { r.type = e.target.value; } }) }),
      field({ label: t('Service'), name: at('service'), control: service }),
      field({ label: t('Port'), name: at('port'), control: port })),
    rows.length > 1 ? h('div', { style: 'margin-top:10px' }, h('button.btn.btn-s', { type: 'button', onclick: () => { rows.splice(i, 1); drawRows(); } }, icon('trash'), t('Remove path'))) : null);
  }
  function drawRows() {
    fill(rowsBox, rows.map(rowForm), h('div', h('button.btn.btn-s', { type: 'button', onclick: () => { const last = rows[rows.length - 1] || {}; rows.push({ host: last.host || '', path: '/', type: 'Prefix', service: '', port: '' }); drawRows(); } }, icon('plus'), t('Add a path'))));
  }
  drawRows();

  const tls = x && x.tls.length ? x.tls.map((y) => ({ ...y })) : [];
  let https = tls.length > 0;
  const secret = input({ value: tls[0] ? tls[0].secret : '', class: 'mono', placeholder: 'app-tls' });
  const issuer = input({ value: x ? x.issuer : '', class: 'mono', placeholder: 'letsencrypt' });
  const tlsBox = h('div.form', { hidden: !https },
    tls.length > 1 ? notice(t('This Ingress has several certificates. They stay as they are; only the first one can be changed here.')) : null,
    h('div.fields', field({ label: t('Secret with the certificate'), name: 'tls[0].secret', control: secret, optional: true, help: t('A Secret of the type kubernetes.io/tls in the same namespace. Without one, visitors get the default certificate.') }),
      field({ label: t('Issuer of cert-manager'), name: 'issuer', control: issuer, optional: true, help: t('The name of a ClusterIssuer. cert-manager then requests the certificate and renews it.') })));
  const tlsList = () => {
    if (!https) return [];
    const hosts = [...new Set(rows.map((r) => r.host).filter(Boolean))];
    // One entry covers all domains, unless somebody divided them up with kubectl.
    return [{ hosts: tls.length > 1 ? tls[0].hosts : hosts, secret: secret.value.trim() }, ...tls.slice(1)];
  };

  // A sign-in belongs to the first step: published without one, the application would be open
  // until somebody adds it. Later it is changed here only when it is in the annotations.
  const o = x ? x.options : { protocol: 'HTTP', canary: null, auth: null, cors: null, nginx: [] };
  const shown = (key) => (x && (!o[key] || o.nginx.includes(key)) ? undefined : o[key]);
  const access = accessForm({ auth: shown('auth'), cors: shown('cors'), namespace: space });

  const protocol = select(PROTOCOLS.some(([v]) => v === o.protocol) ? PROTOCOLS : [...PROTOCOLS, [o.protocol, o.protocol]], { value: o.protocol, disabled: o.nginx.includes('protocol') });
  let partly = !!o.canary; const c = o.canary || { share: 10, header: '', cookie: '' };
  const weight = number({ value: c.share, min: 0, max: 100 }); const header = input({ value: c.header, class: 'mono', placeholder: 'X-Canary' }); const cookie = input({ value: c.cookie, class: 'mono', placeholder: 'canary' });
  const canaryBox = h('div.fields', { hidden: !partly }, field({ label: t('Share of the visitors (%)'), name: 'canary.weight', control: weight }),
    field({ label: t('Header that chooses it'), name: 'canary.header', control: header, optional: true, help: t('"always" in this header leads to this version, "never" to the other one.') }),
    field({ label: t('Cookie that chooses it'), name: 'canary.cookie', control: cookie, optional: true, help: t('"always" in this cookie leads to this version, "never" to the other one.') }));
  const canary = () => (partly ? { weight: weight.value === '' ? null : Number(weight.value), header: header.value.trim(), cookie: cookie.value.trim() } : null);
  const more = h('details.rule', { open: o.protocol !== 'HTTP' || !!o.canary }, h('summary', icon('chevron-right'), h('div.rule-title', h('b', t('Protocol and canary release')))), h('div.rule-body.stack-s',
    field({ label: t('How the application talks'), name: 'protocol', control: protocol, help: t('Most applications in a cluster speak HTTP. Choose gRPC only for gRPC services.') }),
    o.nginx.includes('canary') ? byNginx() : setting({ title: t('Canary: only a part of the visitors'), help: t('For a new version. The same domain and path must already have an Ingress in this namespace; this one takes a part of its visitors. Sign-in and the other protection are those of the first one.'), control: toggle(partly, t('Canary: only a part of the visitors'), (v) => { partly = v; canaryBox.hidden = !v; }), body: canaryBox })));

  const go = h('button.btn.btn-primary', { type: 'button', onclick: () => busy(go, async () => {
    if (access.opens() && !await askToOpen()) return;
    const body = { ...access.changed(), ...(o.nginx.includes('protocol') ? {} : { protocol: protocol.value }), ...(o.nginx.includes('canary') || same(canary(), was) ? {} : { canary: canary() }), rules: rows, tls: tlsList(), issuer: https ? issuer.value.trim() : '' };
    try {
      if (x) await api(url(x), { method: 'PUT', body: { ...body, version: x.version, seen_rules: x.rules, seen_tls: x.tls, seen_options: x.options } });
      else await api('/api/kubernetes/ingresses', { method: 'POST', body: { ...body, namespace: ns.value, name: name.value.trim() } });
      dlg.close(); await saved(x ? t('Saved.') : t('The application is published. Its protection only watches at first.'));
    } catch (e) { showErrors(dlg.el, e, { reveal }); }
  }) }, x ? t('Save') : t('Publish'));
  const was = canary();
  const dlg = openDialog({ title: x ? t('Change {name}', { name: x.name }) : t('Publish an application'), wide: true, body: h('div.form',
    x && x.managed_by ? notice(t('This Ingress is managed by {name}, which may undo what you change here. Better change it there.', { name: x.managed_by }), 'warn') : null,
    x ? null : h('div.fields', field({ label: t('Namespace'), name: 'namespace', control: ns }), field({ label: t('Name'), name: 'name', control: name, help: t('For example the name of the application. Small letters, digits and hyphens.') })),
    rowsBox,
    setting({ title: t('HTTPS'), help: t('Visitors who come over HTTP are sent on to HTTPS.'), control: toggle(https, t('HTTPS'), (v) => { https = v; tlsBox.hidden = !v; }) }), tlsBox,
    x && ['auth', 'cors'].some((k) => o[k] && o.nginx.includes(k)) ? byNginx() : null, access.el, more),
  actions: [h('button.btn', { type: 'button', onclick: () => dlg.close() }, t('Cancel')), go] });
}

// ---- Protection ---------------------------------------------------------------------------
// The settings that a site and a WafPolicy have in common use the same forms. A policy replaces a
// whole group of the defaults, so a changed group is sent as a whole, with what was in use before.
const EMPTY = { sticky: {}, maintenance: { enabled: false }, compression: { enabled: false }, cache: { enabled: false, paths: [] }, websocket: {}, bot_block: {}, api_security: {}, custom_rules: [] };
const copy = (v) => JSON.parse(JSON.stringify(v)); const active = (x) => !!x && ['monitor', 'block'].includes(x.mode);
function moreSettings(settings) {
  const start = { ...copy(EMPTY), ...copy(settings) }; const draft = copy(start);
  const part = (title, on, build) => {
    const box = h('div.cards', { style: 'margin-top:14px' });
    const draw = () => fill(box, build({ draft, changed: () => {}, redraw: draw, readonly: false }));
    draw();
    return h('details', h('summary', { style: 'cursor:pointer;font-weight:600' }, title, on ? [' ', badge(t('In use'), 'ok')] : null), box);
  };
  return {
    draft,
    el: h('div.stack', { style: 'padding-top:16px;border-top:1px solid var(--line)' },
      part(t('Pods and maintenance'), start.sticky.mode === 'cookie' || isClosed(start), (ctx) => [card(t('Pods of the application'), null, null, h('div.card-body', { 'data-field': 'sticky' }, stickySetting(ctx))), maintenanceCard(ctx)]),
      part(t('Speed'), start.compression.enabled || start.cache.enabled, (ctx) => [cacheCard(ctx), compressionCard(ctx)]),
      part(t('WebSockets and AI crawlers'), active(start.websocket) || start.bot_block.ai_training, (ctx) => [websocketCard(ctx), card(t('Bots'), null, null, h('div.card-body', { 'data-field': 'bot_block.ai_training' }, aiTrainingSetting(ctx)))]),
      part(t('API'), active(start.api_security.jwt) || active(start.api_security.graphql), (ctx) => [jwtCard(ctx), graphqlCard(ctx)]),
      part(t('Your own rules'), start.custom_rules.length > 0, (ctx) => h('div.stack-s', { 'data-field': 'custom_rules' }, ownRules(ctx).el, h('p.help', t(ORDER))))),
    changes: () => Object.fromEntries(Object.keys(EMPTY).filter((k) => JSON.stringify(canon(draft[k])) !== JSON.stringify(canon(start[k]))).map((k) => [k, draft[k]])),
    risks: (now) => [maintenanceRisks, speedRisks, websocketRisks, aiTrainingRisks, apiPartRisks, ownRuleRisks].flatMap((f) => f(start, { ...draft, ...now })),
  };
}

async function protectionDialog(x) {
  await loadKinds();
  const gateway = x.kind === 'Gateway'; const o = x.options || {};
  // The settings of a domain are set in one place. Who may open a path is up to each object.
  const all = !!x.settings;
  const s = x.settings || {}; const rate = s.rate_limit || {}; const access = s.access_rules || {};
  // A Gateway only gives defaults, so it may also say nothing.
  const first = { mode: s.mode || (gateway ? '' : 'monitor'), policy: s.policy || (gateway ? '' : 'standard') };
  let { mode, policy: level } = first; let redirect = !!s.redirect; let limited = !!rate.enabled;
  let exceptions = (s.rule_exceptions || []).slice();
  const perSecond = number({ value: rate.rate || 20, min: 1, max: 1000000 }); const burst = number({ value: rate.burst == null ? 100 : rate.burst, min: 0, max: 1000000 });
  const limitBox = h('div.fields', { hidden: !limited }, field({ label: t('Requests per second'), name: 'rate_limit.rate', control: perSecond }), field({ label: t('Allowed at once on top'), name: 'rate_limit.burst', control: burst }));
  const access2 = (key) => (o[key] && !x[key] ? undefined : x[key]); // in the annotations: changed there
  const who = accessForm({ auth: access2('auth'), cors: access2('cors'), namespace: () => x.namespace });
  const only = chips({ label: t('Only these may visit'), name: 'access_rules.allow_ips', optional: true, values: (access.allow_ips || []).slice(), check: ipProblem, placeholder: '203.0.113.0/24', help: t('Empty means everybody.') });
  const never = chips({ label: t('Always block'), name: 'access_rules.block_ips', optional: true, values: (access.block_ips || []).slice(), check: ipProblem, placeholder: '203.0.113.7' });
  const quiet = listEditor({
    items: groupExceptions(exceptions), form: exceptionForm, blank: () => ({ rule_ids: [], scoped: true }), title: exceptionText, sub: (e) => e.reason || t('No reason given'),
    onchange: (groups) => { exceptions = groups.flatMap(({ rule_ids: ids, ...rest }) => ids.map((id) => ({ ...rest, rule_id: id }))); },
    add: t('Add an exception'), emptyText: t('There are none. The quickest way to add one is from an event that was blocked by mistake.'), dialogTitle: (isNew) => (isNew ? t('Add an exception') : t('Change the exception')),
  });
  const more = all ? moreSettings(s) : null;
  // Only what was changed goes into the WafPolicy: the rest keeps following the defaults of the cluster.
  const changes = () => {
    const now = {
      mode: mode || null, policy: level || null, redirect, rate_limit: limited ? { enabled: true, rate: Number(perSecond.value), burst: Number(burst.value) } : { enabled: false },
      access_rules: { allow_ips: only.values(), block_ips: never.values() }, rule_exceptions: exceptions,
    };
    const before = {
      mode: first.mode || null, policy: first.policy || null, redirect: !!s.redirect, rate_limit: rate.enabled ? { enabled: true, rate: rate.rate, burst: rate.burst } : { enabled: false },
      access_rules: { allow_ips: access.allow_ips || [], block_ips: access.block_ips || [] }, rule_exceptions: s.rule_exceptions || [],
    };
    return { ...Object.fromEntries(Object.entries(now).filter(([k, v]) => JSON.stringify(v) !== JSON.stringify(before[k]))), ...more.changes() };
  };
  const go = h('button.btn.btn-primary', { type: 'button', onclick: () => busy(go, async () => {
    const change = all ? changes() : {}; const body = { ...(Object.keys(change).length ? { settings: change } : {}), ...who.changed() };
    if (!Object.keys(body).length) { dlg.close(); return; }
    if (who.opens() && !await askToOpen()) return;
    if (change.mode && change.mode !== 'block' && !await confirmDialog({ title: change.mode === 'off' ? t('Turn the protection off?') : t('Only watch from now on?'), text: change.mode === 'off' ? t('Attacks on these sites are no longer noticed or stopped.') : t('Attacks on these sites are only recorded from now on. They reach your servers.'), danger: change.mode === 'off', confirm: t('Change') })) return;
    const risks = Object.keys(change).length ? more.risks({ mode: mode || 'monitor', access_rules: { ...access, allow_ips: only.values() } }) : [];
    if (risks.length && !await confirmDialog({ title: t('Check before you save'), confirm: t('Save and apply'), detail: h('div.stack', risks.map((text) => notice(text, 'warn'))) })) return;
    try {
      const r = await api(url(x, '/protection'), { method: 'PUT', body }); dlg.close(); await saved(t('Saved.'));
      if (r.warnings) openDialog({ title: t('Saved, with a remark'), body: h('div.stack-s', r.warnings.map((w) => notice(tServer(w), 'warn'))) });
    } catch (e) { showErrors(dlg.el, e, { reveal }); }
  }) }, t('Save'));
  const inherit = { value: '', title: t('Not set here'), text: t('The defaults of the installation count.') };
  const dlg = openDialog({ title: t('Protection of {name}', { name: gateway ? x.name : x.hosts.map(hostName).join(', ') }), wide: true, body: h('div.form',
    gateway ? notice(t('These are defaults for every route on this Gateway. A route with a WafPolicy of its own has the last word.')) : null,
    all ? [choices({ legend: t('What happens to attacks?'), name: 'mode', value: mode, onchange: (v) => { mode = v; }, options: [
      ...(gateway ? [inherit] : []),
      { value: 'monitor', title: MODE.monitor, text: t('Attacks are recorded but reach the application. Good for the first days.') },
      { value: 'block', title: MODE.block, text: t('Attacks are refused before they reach the application.') },
      { value: 'off', title: MODE.off, text: t('Nothing is inspected. Only for a short time while you look for a fault.') }] }),
    field({ label: t('Strictness'), name: 'policy', control: select([...(gateway ? [['', inherit.title]] : []), ...Object.entries(POLICY)], { value: level, onchange: (e) => { level = e.target.value; } }) }),
    setting({ title: t('Send visitors to HTTPS'), control: toggle(redirect, t('Send visitors to HTTPS'), (v) => { redirect = v; }) }),
    setting({ title: t('Limit the speed of each visitor'), control: toggle(limited, t('Limit the speed of each visitor'), (v) => { limited = v; limitBox.hidden = !v; }), body: limitBox }),
    only, never] : notice(t('The other settings of this domain are set at {name}. Here you choose who may open the paths of this one.', { name: x.owner })),
    ['auth', 'cors'].some((k) => access2(k) === undefined) ? notice(x.kind === 'Ingress' ? t('The Ingress itself has annotations for the sign-in or CORS. Change those under "Domains and paths".') : t('The route itself has annotations for the sign-in or CORS. Change those with kubectl.')) : null,
    who.el,
    all ? h('div.stack-s', { 'data-field': 'rule_exceptions' }, h('b', t('Exceptions')), quiet.el) : null,
    all ? more.el : null,
    h('p.help', t('Stored as a WafPolicy in the namespace {name}. It can hold more settings than this page shows; those stay as they are.', { name: x.namespace }))),
  actions: [h('button.btn', { type: 'button', onclick: () => dlg.close() }, t('Cancel')), go] });
}

async function remove(x) {
  if (!await confirmDialog({ title: t('Take {name} off the network?', { name: x.name }), text: t('Visitors can no longer open {hosts}. The application itself keeps running in the cluster.', { hosts: x.hosts.map(hostName).join(', ') }), danger: true, confirm: t('Delete Ingress') })) return;
  try { await api(url(x), { method: 'DELETE' }); await saved(t('Deleted.')); } catch (e) { toastError(e); }
}

// ---- The list -------------------------------------------------------------------------------
// Messages come from the controller in English and name Kubernetes objects; the reason is translated.
const REASONS = {
  NotServed: t('Not served: an annotation asks for something this WAF cannot do'), EngineRefused: t('The WAF refused these settings'), ServiceNotFound: t('The Service does not exist'),
  ServicePortNotFound: t('The Service has no such port'), CertificateNotUsable: t('The certificate cannot be used'), CertificateProblem: t('Browsers will warn about the certificate'),
  HostTaken: t('The domain belongs to another namespace'), PathTaken: t('Something else already serves this path'), SettingsNotUsed: t('Protection settings of another namespace are not used'),
  SettingTaken: t('A setting is given twice'), UnsupportedAnnotation: t('An annotation has no effect'), UnknownAnnotation: t('An annotation is not known'), InvalidAnnotation: t('An annotation has a wrong value'),
  InvalidPath: t('A path cannot be used'), InvalidBackend: t('Only Services can be used'), InvalidKind: t('Only Services can be used'), ExternalNameNotAllowed: t('This Service points outside the cluster, which is not allowed'), TooManyHosts: t('There are too many domains'),
  SignInClosed: t('Nobody can sign in, so the paths are closed'), PasswordNotUsable: t('Some passwords in the Secret cannot be used'), InvalidCORS: t('A setting for other websites (CORS) is wrong'), CredentialsNotAllowed: t('Other websites get no cookies, because every website is allowed'),
  CanaryWithoutMain: t('There is no other Ingress for this path, so the canary gets nobody'), CanaryNotUsed: t('The canary is not used'), CanaryNotReady: t('The canary has no pod that is ready'),
  RuleNotServed: t('A rule is not served'), UnsupportedField: t('A setting has no effect'), TimeoutRounded: t('A time limit was rounded'), UnknownProtocol: t('The protocol of the Service is not known'),
  NotAccepted: t('The WafPolicy has a problem'), NamespacesNotReadable: t('The namespaces cannot be read, so no route is let in'), InvalidSelector: t('The choice of namespaces is wrong, so no route is let in'),
  // Reasons of the Gateway API
  NotAllowedByListeners: t('The Gateway does not accept routes from this namespace or of this kind'), NoMatchingListenerHostname: t('The Gateway has no listener for this domain'),
  NoMatchingParent: t('The Gateway has no such listener'), BackendNotFound: t('The Service does not exist'), RefNotPermitted: t('Something in another namespace may not be used without a ReferenceGrant'),
  UnsupportedValue: t('It asks for something this WAF cannot do'), IncompatibleFilters: t('Two filters cannot be used together'), UnsupportedProtocol: t('This protocol is not supported'),
  PortUnavailable: t('This port is not open on the gateway'), HostnameConflict: t('Two listeners have the same port and domain'), ProtocolConflict: t('Two listeners use one port for different protocols'),
  InvalidCertificateRef: t('The certificate cannot be used'), InvalidRouteKinds: t('A listener asks for a kind of route that is not supported'), ListenersNotValid: t('A listener has a problem'),
  AddressNotAssigned: t('The Gateway has no address yet'), AddressNotUsable: t('The address of the Gateway cannot be used'), UnsupportedAddress: t('The address of the Gateway cannot be used'),
  InvalidParameters: t('The parameters are wrong'), UnsupportedVersion: t('The version of the Gateway API is not supported'), Pending: t('Not looked at yet'), Waiting: t('Not looked at yet'),
  OverlappingHostnames: t('Two listeners have overlapping domains'), OverlappingCertificates: t('Two certificates are for the same domain'), Invalid: t('It is not in use because something in it is wrong'),
};
const HARMLESS = new Set(['UnsupportedField', 'TimeoutRounded', 'UnknownProtocol', 'PasswordNotUsable', 'InvalidCORS', 'CredentialsNotAllowed', 'CanaryNotReady', 'OverlappingHostnames', 'OverlappingCertificates', 'UnsupportedAnnotation', 'UnknownAnnotation', 'SettingTaken', 'SettingsNotUsed']);
const harmless = (p) => p.waiting || HARMLESS.has(p.reason);
function state(x) {
  const bad = x.problems.filter((p) => !harmless(p));
  const list = bad.length ? bad : x.problems;
  if (!list.length && x.served === null) return badge(t('Unknown'), '', 'help');
  if (!list.length) return x.served ? badge(t('Everything works'), 'ok', 'check') : badge(t('Not served yet'), 'warn', 'clock');
  const label = (REASONS[list[0].reason] || list[0].reason) + (list.length > 1 ? ' (+' + (list.length - 1) + ')' : '');
  return h('button.link-btn', { type: 'button', onclick: () => openDialog({ title: t('Problems of {name}', { name: x.name }), wide: true, body: h('ul.tasks', x.problems.map((p) => h('li', h('span.mark', { class: harmless(p) ? 'warn' : 'danger' }, icon(harmless(p) ? 'warn' : 'alert')), h('div', h('b', (p.where ? p.where + ': ' : '') + (REASONS[p.reason] || p.reason)), h('p.break', p.message))))) }) },
    badge(label, bad.length ? 'danger' : 'warn', bad.length ? 'alert' : 'warn'));
}
function protection(x) {
  const auth = x.auth || (x.options && x.options.auth); const cors = x.cors || (x.options && x.options.cors);
  const closed = isClosed(x.settings);
  const extra = auth || cors || closed ? h('div.badges', closed ? badge(t('Maintenance page is on'), 'warn', 'warn') : null, auth ? badge(t('Sign-in needed'), 'accent', 'key') : null, cors ? badge('CORS', '', 'globe') : null) : null;
  if (!x.settings) return [x.owner ? h('span.small.muted.break', t('Set by {name}', { name: x.owner })) : extra ? null : '-', extra];
  const m = x.settings.mode; const level = x.settings.policy;
  return [m ? badge(MODE[m] || m, MODE_TONE[m] || '', m === 'block' ? 'shield-check' : m === 'off' ? 'shield-off' : 'shield') : h('span.small.muted', t('Not set here')),
    m === 'off' || !level ? null : h('div.small.muted', { style: 'margin-top:3px' }, POLICY[level] || level), extra];
}
const percent = (n) => fmtNum(n) + ' %';
function openProtection(x) {
  const canary = x.options && x.options.canary;
  if (x.settings || (x.owner && !canary)) protectionDialog(x).catch(toastError);
  else toast(x.owner ? t('The protection of this domain is set at {name}.', { name: x.owner }) : t('The gateway does not serve this yet. Try again in a moment.'), { danger: true });
}
const menu = (x, more = []) => h('td.act', editable() ? menuButton(t('More for {name}', { name: x.name }), [{ label: t('Protection'), icon: 'shield', onclick: () => openProtection(x) }, ...more], { iconOnly: true }) : null);
function canaryNote(c) {
  return [h('div.badges', badge(t('Canary: {share}', { share: percent(c.share) }), 'accent')), c.header ? h('div.small.muted.break', t('or by the header {name}', { name: c.header })) : null, c.cookie ? h('div.small.muted.break', t('or by the cookie {name}', { name: c.cookie })) : null];
}
function row(x) {
  const secure = x.settings ? x.settings.tls !== 'off' : x.tls ? x.tls.length > 0 : x.https;
  const target = (r) => (r.path === '/' ? '' : r.path + ' → ') + (r.service ? r.service + (r.port ? ':' + r.port : '') + (r.share === undefined ? '' : ' (' + percent(r.share) + ')') : r.redirect ? t('Redirect') : t('no Service'));
  const links = x.hosts.map((host) => h('div', host === '*' || host.startsWith('*.') ? h('b.break', hostName(host)) : h('a', { href: (secure ? 'https://' : 'http://') + host, target: '_blank', rel: 'noopener noreferrer' }, h('b.break', host))));
  const canary = x.options && x.options.canary;
  return h('tr',
    h('td.main-cell', links, h('span.break', x.rules.slice(0, 4).map(target).join(', ') + (x.rules.length > 4 ? ' (+' + (x.rules.length - 4) + ')' : ''))),
    h('td', { 'data-l': t('Object') }, h('div', h('span.break', x.name), h('div.small.muted.break', x.namespace), h('div.badges', badge(x.kind)),
      (x.parents || []).map((p) => h('div.small.muted.break', t('on {name}', { name: p.gateway + (p.listener ? ' (' + p.listener + ')' : '') }))), canary ? canaryNote(canary) : null)),
    h('td', { 'data-l': t('Protection') }, h('div', protection(x))),
    h('td', { 'data-l': t('State') }, state(x)),
    menu(x, x.kind !== 'Ingress' ? [] : [
      { label: t('Domains and paths'), icon: 'edit', onclick: () => (x.form ? ingressDialog(x).catch(toastError) : toast(t('This Ingress uses something this page cannot show. Change it with kubectl.'), { danger: true })) },
      { label: t('Delete'), icon: 'trash', danger: true, onclick: () => remove(x) }]));
}
function gatewayRow(x) {
  const listener = (l) => h('div.break', l.protocol + ' ' + l.port + ', ' + hostName(l.hostname), l.routes === null ? null : h('span.muted', ' (' + t('{n} routes', { n: fmtNum(l.routes) }) + ')'));
  return h('tr',
    h('td.main-cell', h('b.break', x.name), h('span.break', x.namespace), x.addresses.length ? h('div', h('span.break', x.addresses.join(', '))) : null),
    h('td', { 'data-l': t('Listeners') }, h('div', x.listeners.map(listener))),
    h('td', { 'data-l': t('Protection') }, h('div', protection(x))),
    h('td', { 'data-l': t('State') }, state(x)), menu(x));
}
const grid = (cols, rows) => h('div.tbl-wrap', h('table.tbl.records.ingresses', h('thead', h('tr', [...cols, ''].map((c) => h('th', c)))), h('tbody', rows)));
const applications = () => [...data.ingresses, ...data.routes];
function drawRows() {
  const s = q.toLowerCase();
  const list = applications().filter((x) => !s || [x.name, x.namespace, x.kind, ...x.hosts, ...x.rules.map((r) => r.service), ...(x.parents || []).map((p) => p.gateway)].some((v) => String(v).toLowerCase().includes(s)));
  fill($('#ingress-rows'), list.length ? grid([t('Domain'), t('Object'), t('Protection'), t('State')], list.map(row)) : empty('search', t('Nothing found'), ''));
}
function draw() {
  root.removeAttribute('aria-busy');
  addButton.hidden = !editable();
  const word = !can('operator') ? null : data.locked === 'read_only' ? notice(t('This page can only show. Changes from here were switched off when the Console was installed.')) : data.locked === 'approval' ? notice(t('Changes need a second administrator here, which this page does not support. Use kubectl.')) : null;
  const silent = data.controller ? null : notice(t('No gateway answers, so the state of the applications is unknown. Look at the pods of the gateway.'), 'danger');
  const blind = data.gateway_api === 'forbidden' ? notice(t('The Console may not look at the Gateway API of this cluster, so some Gateways and routes can be missing here. Update the Helm chart to give it this right.'))
    : data.gateway_api === 'failed' ? notice(t('The Gateways and routes could not all be loaded. Open the page again in a moment.'), 'warn') : null;
  const gateways = data.gateways.length ? card(t('Gateways'), t('Doors of the Gateway API to this WAF. HTTPRoutes and GRPCRoutes attach to them.'), null, grid([t('Gateway'), t('Listeners'), t('Protection'), t('State')], data.gateways.map(gatewayRow))) : null;
  if (!applications().length) {
    fill(root, silent, word, blind, h('section.card', empty('cluster', t('No application yet'), data.gateways.length ? t('Publish one here, or create an HTTPRoute whose parentRefs name one of the Gateways below.') : data.others ? t('There are {n} Ingresses of other controllers. Set ingressClassName to "{name}" to put one behind this WAF.', { n: data.others, name: data.class }) : t('Publish one here, or create an Ingress with ingressClassName "{name}".', { name: data.class }), editable() ? h('button.btn.btn-primary', { type: 'button', onclick: () => ingressDialog().catch(toastError) }, icon('plus'), t('Publish an application')) : null)), gateways);
    return;
  }
  const label = t('Search domain, name or Service');
  const find = h('input', { type: 'search', value: q, placeholder: label, 'aria-label': label, oninput: () => { q = find.value.trim(); drawRows(); } });
  const where = [...new Set([...data.ingresses, ...data.gateways].flatMap((x) => x.addresses))];
  fill(root, silent, word, blind, h('section.card', h('div.toolbar', h('div.search', icon('search'), find), where.length ? h('span.small.muted', t('Point your domains to {list}', { list: where.join(', ') })) : null), h('div', { id: 'ingress-rows' })), gateways);
  drawRows();
}
async function load() { data = await api('/api/kubernetes'); draw(); }
addButton.addEventListener('click', () => ingressDialog().catch(toastError));
load().catch((e) => { root.removeAttribute('aria-busy'); fill(root, h('section.card', failed(e, () => location.reload()))); });
