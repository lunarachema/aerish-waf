// Topic "Paths and sign-in": pages of the site that another server answers, that ask for a
// sign-in, or that only certain addresses may open. lib/routes.js checks and sorts the list.
import { $$, badge, h, icon, notice, t, tx, titled } from '../ui.js';
import { check, chips, choices, field, FormProblem, input, ipProblem, listEditor, select } from '../forms.js';
import { checkPath, MATCH } from './access.js';
import { originText, pathName, routeText } from './fields.js';
import { originRow } from './servers.js';

const card = (title, text, ...body) => h('section.card', h('div.card-head', titled('h2', title, text)), h('div.card-body', body));
const list = (v) => (Array.isArray(v) ? v : []);
const people = (r) => list(((r.auth || {}).basic || {}).users);
const place = (r) => (r.match || 'prefix') + ' ' + r.path;
const small = (v) => String(v).toLowerCase(); const kind = (r) => r.match || 'prefix';
const under = (path, start) => start === '/' || path === start || path.startsWith(start + '/');

// What to enter for the usual sign-in services. own: the path of the service itself, which has
// to stay open. The addresses are those of their guides for nginx.
const SERVICES = {
  'oauth2-proxy': { name: 'oauth2-proxy', known: /\/oauth2\/auth$/, url: 'http://oauth2-proxy:4180/oauth2/auth', signin: '/oauth2/start?rd=$escaped_request_uri', headers: ['X-Auth-Request-User', 'X-Auth-Request-Email'], own: '/oauth2', note: tx('Start oauth2-proxy with --reverse-proxy and --set-xauthrequest.') },
  authelia: { name: 'Authelia', known: /\/api\/(authz|verify)/, url: 'http://authelia:9091/api/authz/auth-request', signin: 'https://auth.example.com/', headers: ['Remote-User', 'Remote-Groups', 'Remote-Name', 'Remote-Email'], note: tx('Authelia has a domain of its own. Add that one as a site too, without a sign-in.') },
  authentik: { name: 'Authentik', known: /\/outpost\.goauthentik\.io\//, url: 'http://authentik-server:9000/outpost.goauthentik.io/auth/nginx', signin: '/outpost.goauthentik.io/start?rd=$scheme://$host$escaped_request_uri', headers: ['X-authentik-username', 'X-authentik-groups', 'X-authentik-email', 'X-authentik-name', 'X-authentik-uid'], own: '/outpost.goauthentik.io', note: tx('In Authentik, choose a proxy provider for one application with forward auth.') },
};
const serviceOf = (url) => Object.keys(SERVICES).find((k) => SERVICES[k].known.test(url || '')) || '';
function serverOf(url) {
  try { const u = new URL(url.replace(/\$\w+|\$\{\w+\}/g, 'x')); return /\$/.test(url.split('/')[2]) ? null : { scheme: u.protocol.slice(0, -1), host: u.hostname, port: u.port || (u.protocol === 'https:' ? 443 : 80) }; } catch (_) { return null; }
}
// The pages of the sign-in service itself have to be open.
const isService = (r, o) => { const s = serverOf(((o.auth || {}).external || {}).url || ''); return !!s && list(r.origins).length > 0 && r.origins.every((x) => x.host === s.host && Number(x.port) === Number(s.port)); };
// The two ways to open pages of another path, as in lib/routes.js: to lie in its area, or to lead
// there because the server gets another path. Beside an expression only the Console can tell.
const within = (r, o) => (kind(o) === 'prefix' && kind(r) !== 'regex' && under(small(r.path), small(o.path))) || (kind(r) === 'exact' && kind(o) === 'exact' && small(r.path) === small(o.path));
const sent = (r) => small(r.replace_prefix || r.path);
const servers = (r, site) => (list(r.origins).length ? r.origins : list(site.origins)).map((o) => small(o.host) + ' ' + o.port);
const leadsInto = (r, o, site) => !!r.replace_prefix && kind(o) !== 'regex' && servers(r, site).some((s) => servers(o, site).includes(s)) && (under(sent(o), sent(r)) || (kind(o) === 'prefix' && under(sent(r), sent(o))));
// A path that opens pages of one with a sign-in: that one, or undefined.
const closedAbove = (r, site) => (r.auth ? undefined : list(site.routes).find((o) => o.auth && place(o) !== place(r) && !isService(r, o) && (within(r, o) || leadsInto(r, o, site))));
function openText(r, o) {
  const words = { path: r.path, above: o.path, target: r.replace_prefix };
  if (!within(r, o)) return t('Through {path} the pages of {above} open without a sign-in, because the server gets {target} in place of {path}.', words);
  return small(r.path) === small(o.path) && kind(r) !== kind(o) ? t('The page {path} itself opens without a sign-in, although everything below it asks for one. Every path has only the protection that is written for it.', words)
    : t('{path} opens without a sign-in, although it lies under {above}. Every path has only the protection that is written for it.', words);
}

// ---- Names and passwords -------------------------------------------------------------------
function peopleEditor(users) {
  const rows = h('div.stack-s', { 'data-field': 'users' });
  const items = users.map((u) => ({ ...u }));
  const draw = () => rows.replaceChildren(...items.map((u, i) => {
    const name = input({ value: u.name || '', placeholder: t('Name'), 'aria-label': t('Name of person {n}', { n: i + 1 }), maxlength: 128, oninput: () => { u.name = name.value.trim(); } });
    const pass = input({ type: 'password', autocomplete: 'new-password', value: u.password || '', placeholder: u.password_set ? t('Stored. Leave empty to keep it.') : t('Password'), 'aria-label': t('Password of person {n}', { n: i + 1 }), oninput: () => { if (pass.value) u.password = pass.value; else delete u.password; } });
    u.at = { name, pass };
    return h('div.row', { style: 'flex-wrap:wrap;align-items:flex-start' }, h('div.field', { style: 'flex:1 1 130px' }, name), h('div.field', { style: 'flex:2 1 190px' }, pass),
      h('button.icon-btn', { type: 'button', title: t('Remove'), 'aria-label': t('Remove {name}', { name: u.name || t('person {n}', { n: i + 1 }) }), onclick: () => { items.splice(i, 1); draw(); } }, icon('trash')));
  }));
  const add = h('button.btn.btn-s', { type: 'button', onclick: () => { items.push({ name: '' }); draw(); items[items.length - 1].at.name.focus(); } }, icon('plus'), t('Add a person'));
  if (!items.length) items.push({ name: '' });
  draw();
  return {
    el: h('div.stack-s', titled('b', t('Who may sign in?'), t('Everybody gets a name and a password. The WAF keeps only a fingerprint of the password, so nobody can read it here again: note it down before you save.')), rows, h('div', add)),
    read() {
      const seen = new Set();
      for (const { name = '', password, password_set: set, at } of items) {
        if (!name) throw new FormProblem(at.name, t('Enter a name.'));
        if (name.includes(':')) throw new FormProblem(at.name, t('A name cannot contain a colon.'));
        if (seen.has(name)) throw new FormProblem(at.name, t('{name} is in this list twice.', { name }));
        seen.add(name);
        if (!password && !set) throw new FormProblem(at.pass, t('Enter a password for {name}.', { name }));
        if (password && [...password].length < 8) throw new FormProblem(at.pass, t('Use at least {min} characters.', { min: 8 }));
      }
      if (!items.length) throw new FormProblem(add, t('Add at least one person. Without anybody the page stays closed for everyone.'));
      return items.map(({ at, ...u }) => u);
    },
  };
}

// ---- A sign-in service -----------------------------------------------------------------------
function serviceEditor(x, all, self) {
  const kind = select([...Object.entries(SERVICES).map(([k, v]) => [k, v.name]), ['', t('Another one')]], { value: x.url ? serviceOf(x.url) : 'oauth2-proxy' });
  const url = input({ class: 'mono', value: x.url || '', placeholder: 'http://' }); const signin = input({ class: 'mono', value: x.signin || '', placeholder: 'https://' });
  const heads = h('div'); const note = h('div.stack-s'); let headers; let own = null; let chosen = !x.url; // an open path is offered with a new service, never added in passing
  const drawHeads = (values) => { headers = chips({ label: t('Tell the application who it is'), optional: true, values, placeholder: 'Remote-User', help: t('Headers of the answer that the application gets, for example with the name of the person. A visitor cannot send these headers himself.'), check: (v) => (/^[A-Za-z0-9][\w-]*$/.test(v) ? '' : t('{value} is not a valid name.', { value: v })) }); heads.replaceChildren(headers); };
  function describe() {
    const s = SERVICES[kind.value]; const missing = s && s.own && !all.some((r) => r !== self && r.path === s.own && !r.auth);
    own = missing ? check({ label: t('Send {path} to this service too, without a sign-in', { path: s.own }), checked: chosen, help: t('Its sign-in pages lie there. Behind a sign-in nobody could reach them.') }) : null;
    note.replaceChildren(...[s ? notice(t(s.note)) : null, own].filter(Boolean));
  }
  function preset() { const s = SERVICES[kind.value]; url.value = s ? s.url : ''; signin.value = s ? s.signin : ''; drawHeads(s ? s.headers.slice() : []); describe(); }
  kind.addEventListener('change', () => { chosen = true; preset(); });
  if (x.url) { drawHeads(list(x.response_headers).slice()); describe(); } else preset();
  return {
    el: h('div.form', field({ label: t('Sign-in service'), control: kind }), note,
      field({ label: t('Address that checks every request'), control: url, help: t('The WAF asks it about every visitor. The answer 2xx lets the visitor in, 401 or 403 does not. When it does not answer, nobody gets in.') }),
      field({ label: t('Sign-in page'), control: signin, optional: true, help: t('Visitors who are not signed in are sent there. Without it they only see an error.') }), heads),
    // -> [auth.external, a second route or null]
    read() {
      if (!/^https?:\/\/[^\s/]/i.test(url.value.trim())) throw new FormProblem(url, t('Enter the full address with http:// or https://.'));
      const out = { ...x, url: url.value.trim(), signin: signin.value.trim(), response_headers: headers.values() };
      for (const k of ['signin', 'response_headers']) if (!out[k].length) delete out[k];
      const server = own && own.querySelector('input').checked ? serverOf(out.url) : null;
      return [out, server ? { match: 'prefix', path: SERVICES[kind.value].own, origins: [server], origin_options: { host_header: 'site' } } : null];
    },
  };
}

// ---- One path ----------------------------------------------------------------------------------
function routeForm(r, { draft: d }) {
  const all = d.routes; const self = all.find((x) => place(x) === place(r)); const auth = r.auth || {};
  const area = select([['all', t('The whole site')], ...MATCH()], { value: r.path === '/' && (r.match || 'prefix') === 'prefix' ? 'all' : r.match || 'prefix' });
  const path = input({ value: r.path === '/' ? '' : r.path || '', class: 'mono', placeholder: '/admin' });
  const where = field({ label: t('Page address'), control: path, help: t('/admin also covers /admin/users, but not /administrator and not /admin.php. Other ways to write it, such as /ADMIN or //admin, are not let past the sign-in.') });

  // Who answers?
  const servers = list(r.origins).map((o) => ({ ...o })); let own = servers.length > 0;
  const rows = h('div.stack'); const drawServers = () => rows.replaceChildren(...servers.map((o, i) => originRow(o, { i, count: servers.length, domain: () => d.domain, changed: () => {}, readonly: false, multi: servers.length > 1, remove: () => { servers.splice(i, 1); drawServers(); } })),
    h('div', h('button.btn.btn-s', { type: 'button', onclick: () => { const last = servers[servers.length - 1]; servers.push({ scheme: last.scheme, host: '', port: last.port }); drawServers(); } }, icon('plus'), t('Add a server'))));
  const host = select([['site', t('Name of this site')], ['origin', t('Address of the server')], ['', t('Standard')]], { value: own ? (r.origin_options || {}).host_header || '' : 'site' });
  const target = h('div.form', rows, field({ label: t('Host name sent to the server'), control: host, help: t('Choose the site name when your server hosts several sites or builds links itself.') }));
  const answer = choices({ legend: t('Who answers?'), value: own ? 'own' : 'site', onchange: (v) => { own = v === 'own'; show(); }, options: [
    { value: 'site', title: t('The server of the site'), text: d.origins.map(originText).join(', ') }, { value: 'own', title: t('Another server'), text: t('For example an API or a shop that runs as a program of its own.') }] });
  const change = select([['', t('As the visitor wrote it')], ['cut', t('Without this path')], ['other', t('With another path in its place')]], { value: r.replace_prefix === undefined ? '' : r.replace_prefix === '/' ? 'cut' : 'other' });
  const instead = input({ value: r.replace_prefix && r.replace_prefix !== '/' ? r.replace_prefix : '', class: 'mono', placeholder: '/v2' }); const insteadField = field({ label: t('In its place'), control: instead });
  const replace = h('div.form', field({ label: t('Address that the server gets'), control: change, help: t('With /api and "Without this path" the server gets /users when a visitor opens /api/users.') }), insteadField);

  // Who may open it?
  const both = !!auth.basic && !!auth.external; let how = both ? 'both' : auth.basic ? 'basic' : auth.external ? 'external' : '';
  const persons = peopleEditor(people(r)); const service = serviceEditor(auth.external || {}, all, self);
  const plain = d.tls === 'off' || !d.redirect ? notice(d.tls === 'off' ? t('This site has no HTTPS, so others in the network could read the names and passwords. Switch it on first.') : t('Move visitors to HTTPS as well. Whoever opens the page with http:// sends the password readable for others.'), 'warn', h('a.btn.btn-s', { href: '#https', target: '_blank' }, t('Open the setting'))) : null;
  const first = notice(t('Programs cannot sign in: mobile apps, webhooks and payment notices that call this address stop working. Give their address an entry of its own here, without a sign-in. There is no "record only" for a sign-in, so try it first with an address that nobody uses yet.'));
  const kind = choices({ legend: t('Ask for a sign-in?'), value: how, onchange: (v) => { how = v; show(); }, options: [
    { value: '', title: t('No'), text: t('The page opens as before.') }, { value: 'basic', title: t('Names and passwords'), text: t('The browser asks for them in a small window, before your application sees anything. For a few people, for example at an admin page.') },
    { value: 'external', title: t('A sign-in service'), text: t('One sign-in for many applications, with a second factor or the accounts of your office: oauth2-proxy, Authelia or Authentik. You run that service yourself.') },
    ...(both ? [{ value: 'both', title: auth.any ? t('One of the two is enough') : t('Both are needed'), text: t('Set through the API.') }] : [])] });
  const ips = chips({ label: t('Only from these addresses'), optional: true, values: list(r.allow_ips).slice(), check: ipProblem, placeholder: '203.0.113.0/24', help: t('For example the office network. Everybody else gets the block page. Together with a sign-in both are needed.') });

  function show() {
    const whole = area.value === 'all'; const names = how === 'basic' || how === 'both'; const asks = how === 'external' || how === 'both';
    where.hidden = whole; answer.hidden = whole && !servers.length; target.hidden = answer.hidden || !own;
    if (own && !servers.length) { servers.push({ scheme: 'http', host: '', port: 80 }); drawServers(); }
    replace.hidden = !(area.value === 'prefix' || (whole && r.replace_prefix)) || (!own && !change.value); insteadField.hidden = change.value !== 'other';
    persons.el.hidden = !names; service.el.hidden = !asks; first.hidden = !how; if (plain) plain.hidden = !names;
  }
  if (servers.length) drawServers();
  area.addEventListener('change', show); change.addEventListener('change', show); show();
  return {
    body: [field({ label: t('Which pages?'), control: area }), where, answer, target, replace, kind, first, plain, persons.el, service.el, ips],
    read() {
      const whole = area.value === 'all'; const out = { ...r, match: whole ? 'prefix' : area.value, path: whole ? '/' : checkPath(path, area.value) };
      if (out.match !== 'regex' && /%|\\|\/\/|\/\.\.?(\/|$)/.test(out.path)) throw new FormProblem(path, t('Write the path as people read it, without signs such as %20 and without // or /../. In that form it would never be found.'));
      if (out.match === 'prefix') out.path = out.path.replace(/(.)\/$/, '$1');
      if (all.some((x) => x !== self && place(x) === place(out))) throw new FormProblem(whole ? area : path, t('{path} is in this list twice.', { path: out.path }));
      const set = (k, v) => { if (v === undefined) delete out[k]; else out[k] = v; };
      if (own && !answer.hidden) {
        const bad = servers.findIndex((o) => !o.host || !(Number(o.port) > 0 && Number(o.port) < 65536));
        if (bad >= 0) throw new FormProblem($$('input', rows.children[bad]).find((x) => x.type !== 'checkbox' && (servers[bad].host ? x.type === 'number' : x.type === 'text')), servers[bad].host ? t('Enter a port between 1 and 65535.') : t('Enter the address of the server.'));
        const { host_header: _, ...rest } = r.origin_options || {}; const options = host.value ? { ...rest, host_header: host.value } : rest;
        set('origins', servers); set('origin_options', Object.keys(options).length ? options : undefined);
      } else for (const k of ['origins', 'origin_options', 'health_check', ...(list(r.origins).length ? ['sticky'] : [])]) set(k, undefined);
      if (change.value === 'other' && !/^\/[^\s?#%\\]*$/.test(instead.value.trim()) && !replace.hidden) throw new FormProblem(instead, t('A page address starts with /'));
      set('replace_prefix', replace.hidden || !change.value ? undefined : change.value === 'cut' ? '/' : instead.value.trim());
      let extra = null; const next = {};
      if (how === 'basic' || how === 'both') next.basic = { ...auth.basic, users: persons.read() };
      if (how === 'external' || how === 'both') [next.external, extra] = service.read();
      if (how === 'both' && auth.any !== undefined) next.any = auth.any;
      set('auth', how ? next : undefined); set('allow_ips', ips.values().length ? ips.values() : undefined);
      if (extra) all.push(extra);
      return out;
    },
  };
}

export default {
  id: 'paths', icon: 'key', title: tx('Paths and sign-in'),
  fields: ['routes'],
  risks(a, b) {
    const out = []; const before = new Map(list(a.routes).map((r) => [place(r), r])); const now = list(b.routes); const names = (rows) => rows.map((r) => (r.path === '/' ? t('the whole site') : r.path)).join(', ');
    const asks = now.filter((r) => r.auth && !(before.get(place(r)) || {}).auth);
    if (asks.length) out.push(t('Nobody opens {list} without signing in from now on. That includes programs such as mobile apps, webhooks and payment notices.', { list: names(asks) }));
    const few = now.filter((r) => list(r.allow_ips).length && !list((before.get(place(r)) || {}).allow_ips).length);
    if (few.length) out.push(t('Only visitors from the addresses you entered can open {list} from now on.', { list: names(few) }));
    const left = [...before.values()].filter((r) => r.auth && !(now.find((x) => place(x) === place(r)) || {}).auth);
    if (left.length) out.push(t('{list} no longer asks for a sign-in.', { list: names(left) }));
    const free = [...before.values()].filter((r) => { const n = now.find((x) => place(x) === place(r)) || {}; return list(r.allow_ips).length && !list(n.allow_ips).length; });
    if (free.length) out.push(t('Every address can open {list} from now on.', { list: names(free) }));
    for (const r of now) {
      const above = closedAbove(r, b); const was = before.get(place(r));
      if (above && (!was || was.auth || (was.replace_prefix || '') !== (r.replace_prefix || ''))) out.push(openText(r, above));
    }
    return out;
  },
  render(ctx) {
    const { draft: d, changed, readonly } = ctx;
    const editor = listEditor({ items: d.routes, name: 'routes', disabled: readonly, wide: true, max: 100, onchange: () => { changed(); ctx.redraw(); }, form: (r) => routeForm(r, ctx), blank: () => ({}), add: t('Add a path'),
      title: (r) => pathName(r) + (closedAbove(r, d) ? ' (' + t('open') + ')' : ''), sub: (r) => routeText(r, false), dialogTitle: (isNew) => (isNew ? t('Add a path') : t('Change this path')),
      emptyText: t('Every page goes to the server of the site and opens without a sign-in. For example: ask for a password before /admin, or send /api to another server.') });
    const asks = d.routes.filter((r) => r.auth).length;
    return h('div.cards', card(t('Paths and sign-in'), t('Pages that another server answers, or that ask for a sign-in before your application sees the visitor. Attacks are stopped there as everywhere else.'),
      asks ? h('div', { style: 'margin-bottom:12px' }, badge(asks === 1 ? t('One path asks for a sign-in') : t('{n} paths ask for a sign-in', { n: asks }), 'accent', 'key')) : null,
      h('div', { 'data-field': 'routes' }, editor.el),
      d.routes.length > 1 ? h('p.help', { style: 'margin-top:12px' }, t('The most exact path counts. The WAF puts the list in the right order when you save, so it does not matter in which order you add them.')) : null));
  },
};
