'use strict';
// ---------------------------------------------------------------------------
// routes: paths of a site with servers or a protection of their own. The shape is the one
// the engine reads (deployment/dev/coraza/routes.go, route_auth.go):
//
//   { match: prefix|exact|regex, path, origins?, origin_options?, health_check?, sticky?,
//     replace_prefix?, allow_ips?, block_ips?, auth?: { basic?, external?, any? } }
//
// Without origins the servers of the site answer. The first route that matches counts, so the
// list is sorted when it is saved: the exact ones first, then the longest path. Where that
// cannot be decided (an expression beside a path with another protection) it is refused.
//
// Passwords. A person sends { name, password } or, from a htpasswd file, { name, hash }. Stored
// is { name, hash }. Nobody gets the hash back: the API shows { name, password_set, key }, and
// key says later which stored password is meant. A user without any is refused.
// ---------------------------------------------------------------------------
const crypto = require('crypto');
const { isDeepStrictEqual } = require('util');
const { bool, has, ips, isObject, list, object, text, whole } = require('./check');
const { isCommonPassword } = require('./common-passwords');
const { CONSOLE_SECRET, WAF_ENGINE } = require('./config');
const re2 = require('./re2');

const MOST = 100; // routes
const MOST_USERS = 200; // of one route
const MOST_NEW = 50; // passwords in one save: each takes some milliseconds
const MAX_PASSWORD = 1024; // bytes, as in the engine

const all = (v) => (Array.isArray(v) ? v : []);
const usersOf = (r) => all(((r && r.auth && r.auth.basic) || {}).users);
const placeOf = (r) => (r.match || 'prefix') + ' ' + r.path;

// ---- Password hashes --------------------------------------------------------------
// SHA-512 crypt ("$6$"), which the engine and every htpasswd reader know. Node has no bcrypt.
const ALPHABET = './0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz';
const ROUNDS = 5000;
const sha512 = (...parts) => { const h = crypto.createHash('sha512'); for (const p of parts) h.update(p); return h.digest(); };
const repeat = (b, n) => Buffer.concat(Array(Math.ceil(n / b.length)).fill(b)).subarray(0, n);
function sha512Crypt(password, salt) {
  const p = Buffer.from(password); const s = Buffer.from(salt);
  const mixed = sha512(p, s, p); const parts = [p, s, repeat(mixed, p.length)];
  for (let i = p.length; i > 0; i >>= 1) parts.push(i & 1 ? mixed : p);
  let digest = sha512(...parts);
  const ps = repeat(sha512(...Array(p.length).fill(p)), p.length); const ss = repeat(sha512(...Array(16 + digest[0]).fill(s)), s.length);
  for (let i = 0; i < ROUNDS; i += 1) {
    digest = sha512(...[i & 1 ? ps : digest, i % 3 ? ss : null, i % 7 ? ps : null, i & 1 ? digest : ps].filter(Boolean));
  }
  // crypt() writes the bytes 0 21 42, 22 43 1, 44 2 23 ... with the low bits first.
  let out = '';
  const write = (bits, n) => { for (; n > 0; n -= 1) { out += ALPHABET[bits & 63]; bits >>= 6; } };
  for (let i = 0; i < 21; i += 1) {
    const at = [i, i + 21, i + 42]; const turn = i % 3; // each group begins one place further
    const [a, b, c] = [at[turn], at[(turn + 1) % 3], at[(turn + 2) % 3]];
    write((digest[a] << 16) | (digest[b] << 8) | digest[c], 4);
  }
  write(digest[63], 2);
  return '$6$' + salt + '$' + out;
}
const newSalt = () => Array.from(crypto.randomBytes(16), (b) => ALPHABET[b & 63]).join('');
const hashOf = (password) => sha512Crypt(password.normalize('NFC'), newSalt());

const HASHES = [
  /^\$2[aby]\$(0[4-9]|1[0-4])\$[./A-Za-z0-9]{53}$/, /^(\$1\$|\$apr1\$)[^$\s]{0,8}\$[./A-Za-z0-9]{22}$/, /^\{SHA\}[A-Za-z0-9+/]{27}=$/, /^\{SSHA\}[A-Za-z0-9+/]{28,}={0,2}$/,
  /^\$5\$(rounds=\d{1,6}\$)?[^$\s]{0,16}\$[./A-Za-z0-9]{43}$/, /^\$6\$(rounds=\d{1,6}\$)?[^$\s]{0,16}\$[./A-Za-z0-9]{86}$/,
];
const usable = (hash) => typeof hash === 'string' && hash.length <= 256 && HASHES.some((re) => re.test(hash));

// What a page gets to name a stored password. It says nothing about the hash.
const keyOf = (hash) => (hash ? crypto.createHmac('sha256', CONSOLE_SECRET).update('route user ' + hash).digest('hex').slice(0, 16) : '');

function passwordProblem(password) {
  if (typeof password !== 'string' || /[\u0000-\u001f\u007f]/.test(password)) return ['Enter a password without line breaks.'];
  if ([...password].length < 8) return ['Use at least {min} characters.', { min: 8 }];
  if (Buffer.byteLength(password) > MAX_PASSWORD) return ['Keep this under {max} characters.', { max: MAX_PASSWORD }];
  return isCommonPassword(password) ? ['This password is easy to guess. Choose another one.'] : null;
}

// Before anything of a request is written down (a change can wait for approval): every good
// password becomes its hash. Bad ones stay for the check, which refuses them.
function withoutPasswords(body) {
  if (!isObject(body) || !Array.isArray(body.routes)) return body;
  // More than one save may have: the check refuses them, and the work would be for nothing.
  if (body.routes.flatMap(usersOf).filter((u) => isObject(u) && u.password).length > MOST_NEW) return body;
  const user = (u) => {
    if (!isObject(u) || typeof u.password !== 'string' || passwordProblem(u.password)) return u;
    const { password, key: _k, password_set: _p, ...rest } = u;
    return { ...rest, hash: hashOf(password) };
  };
  return { ...body, routes: body.routes.map((r) => (isObject(r) && isObject(r.auth) && isObject(r.auth.basic) && Array.isArray(r.auth.basic.users) ? { ...r, auth: { ...r.auth, basic: { ...r.auth.basic, users: r.auth.basic.users.map(user) } } } : r)) };
}

// ---- What leaves the Console ---------------------------------------------------------
const publicUser = ({ hash, ...u }) => ({ ...u, password_set: !!hash, key: keyOf(hash) });
// Any piece of routes (a site, one side of a difference) without the hashes.
function shown(v) {
  if (Array.isArray(v)) return v.map(shown);
  if (!isObject(v)) return v;
  return has(v, 'hash') && has(v, 'name') ? publicUser(v) : Object.fromEntries(Object.entries(v).map(([k, x]) => [k, shown(x)]));
}
const shownSite = (site) => (site && site.routes ? { ...site, routes: shown(site.routes) } : site);
// A new password for somebody who was there before is told, or the two sides look the same.
function shownDiff(diff) {
  return diff.map((d) => {
    if (d.field !== 'routes') return d;
    const was = new Map(all(d.before).flatMap((r) => usersOf(r).map((u) => [placeOf(r) + ' ' + u.name, u.hash])));
    const mark = (r) => (usersOf(r).length ? { ...r, auth: { ...r.auth, basic: { ...r.auth.basic, users: usersOf(r).map((u) => { const old = was.get(placeOf(r) + ' ' + u.name); return old && old !== u.hash ? { ...u, password_changed: true } : u; }) } } } : r);
    return shown({ ...d, after: Array.isArray(d.after) ? d.after.map(mark) : d.after });
  });
}

// For a readable backup: { value, removed }. sites: a list of sites or of older versions.
function emptied(sites, at) {
  const removed = [];
  const value = all(sites).map((s, i) => {
    if (!isObject(s) || !all(s.routes).some((r) => usersOf(r).length)) return s;
    return { ...s, routes: s.routes.map((r, n) => (usersOf(r).length ? { ...r, auth: { ...r.auth, basic: { ...r.auth.basic, users: r.auth.basic.users.map((u, k) => {
      if (!isObject(u) || !u.hash) return u;
      removed.push(at(i) + '.routes[' + n + '].auth.basic.users[' + k + '].hash'); return { ...u, hash: '' };
    }) } } } : r)) };
  });
  return { value, removed };
}
// The way back: an emptied password is the one this server has for the same name and path.
// Without one the name stays and cannot sign in. Returns the routes and who is left out.
function refilled(routes, here) {
  const known = new Map(all(here).flatMap((r) => usersOf(r).filter((u) => u.hash).map((u) => [placeOf(r) + ' ' + u.name, u.hash]))); const without = [];
  const next = all(routes).map((r) => (usersOf(r).some((u) => isObject(u) && !u.hash) ? { ...r, auth: { ...r.auth, basic: { ...r.auth.basic, users: r.auth.basic.users.map((u) => {
    if (!isObject(u) || u.hash) return u;
    const hash = known.get(placeOf(r) + ' ' + u.name) || '';
    if (!hash) without.push(String(u.name));
    return { ...u, hash };
  }) } } } : r));
  return { routes: next, without };
}

// Without the names that have no password: nobody can sign in with them.
const usableOnly = (routes) => all(routes).map((r) => (usersOf(r).length ? { ...r, auth: { ...r.auth, basic: { ...r.auth.basic, users: usersOf(r).filter((u) => u && u.hash) } } } : r));

// ---- Order --------------------------------------------------------------------------
// As the ingress controller does (deployment/kubernetes/controller/translate.go, sortRoutes).
const byExactness = (a, b) => (b.match === 'exact') - (a.match === 'exact') || b.path.length - a.path.length || (placeOf(a) < placeOf(b) ? -1 : placeOf(a) > placeOf(b) ? 1 : 0);
const guardOf = (r) => JSON.stringify([r.auth || null, [...all(r.allow_ips)].sort(), [...all(r.block_ips)].sort()]);
const guarded = (r) => !!r.auth || all(r.allow_ips).length > 0;
const inside = (path, start) => start === '/' || path === start || path.startsWith(start.replace(/\/$/, '') + '/');
// How every text that matches an expression begins, as far as that is certain.
function beginning(expression) {
  if (expression.includes('|')) return '';
  const [start] = /^\^?[^\\.[\](){}*+?|^$]*/.exec(expression); const next = expression[start.length];
  return (next && '*?{'.includes(next) ? start.slice(0, -1) : start).replace(/^\^/, '').toLowerCase();
}
function mayMeet(expression, other) {
  const a = beginning(expression.path); const b = other.match === 'regex' ? beginning(other.path) : other.path.toLowerCase();
  return a.startsWith(b) || b.startsWith(a);
}

// The pages of the sign-in service itself have to be open, or nobody could reach them.
const isServiceOf = (r, above) => {
  const url = ((above.auth || {}).external || {}).url; const s = url ? serverOf(String(url)) : null;
  return !!s && all(r.origins).length > 0 && r.origins.every((o) => o.host === s.host && Number(o.port) === s.port);
};
const small = (path) => String(path).toLowerCase();
const kindOf = (r) => r.match || 'prefix';
// Does r answer pages in the area of o? The engine lets a path through in the spelling that the
// owner wrote, so /Admin beside /admin counts as well, and so does the page /admin alone beside
// everything that begins with it. Expressions that could take pages away are refused below.
function within(r, o) {
  if (kindOf(r) === 'regex') return false;
  if (kindOf(o) === 'prefix') return inside(small(r.path), small(o.path));
  if (kindOf(r) !== 'exact') return false;
  if (kindOf(o) === 'exact') return small(r.path) === small(o.path);
  try { return mayMeet(o, r) && re2.matches('^(?:' + o.path + ')', r.path, { ci: true, steps: 20000 }); } catch (_) { return true; } // too long to tell
}
// Does r lead to pages of o, because the server gets another path than the visitor wrote?
const sent = (r) => small(r.replace_prefix || r.path);
function sameServer(r, o, origins) {
  if (!all(r.origins).length && !all(o.origins).length) return true;
  const of = (x) => (all(x.origins).length ? x.origins : all(origins)).map((s) => small(s.host) + ' ' + s.port); const known = new Set(of(o));
  return of(r).some((s) => known.has(s));
}
function leadsInto(r, o, origins) {
  if (!r.replace_prefix || !sameServer(r, o, origins)) return false;
  if (kindOf(o) === 'regex') { const start = beginning(o.path); return sent(r).startsWith(start) || start.startsWith(sent(r)); }
  return inside(sent(o), sent(r)) || (kindOf(o) === 'prefix' && inside(sent(r), sent(o)));
}
// Paths that open pages of another one and lack its protection: [i, j, 'auth' | 'allow_ips'].
// origins: the servers of the site, which answer where a path has none.
function openBelow(routes, origins) {
  return routes.flatMap((r, i) => {
    const above = (k) => routes.findIndex((o) => placeOf(o) !== placeOf(r) && (k === 'auth' ? o.auth && !isServiceOf(r, o) : all(o.allow_ips).length) && (within(r, o) || leadsInto(r, o, origins)));
    const no = (k) => (k === 'auth' ? !r.auth : !all(r.allow_ips).length);
    const k = ['auth', 'allow_ips'].find((x) => no(x) && above(x) >= 0);
    return k ? [[i, above(k), k]] : [];
  });
}
// The other way round: /kelola asks for a sign-in and leads to /admin, which opens without: [i, kind].
function openElsewhere(routes, origins) {
  return routes.flatMap((o, i) => {
    if (!o.replace_prefix || !guarded(o)) return [];
    const there = routes.find((r) => within({ match: 'exact', path: o.replace_prefix }, r)) || {};
    if (there === o || there.replace_prefix || !sameServer(there, o, origins)) return [];
    const k = o.auth && !there.auth ? 'auth' : all(o.allow_ips).length && !all(there.allow_ips).length ? 'allow_ips' : '';
    return k ? [[i, k]] : [];
  });
}

// ---- The check ------------------------------------------------------------------------
const NEVER_IDENTITY = /^(host|content-length|transfer-encoding|connection|upgrade|te|trailer|keep-alive|expect|proxy|proxy-.*|x-aerish-.*|x-client-cert-.*)$/;
const VARIABLES = new Set(['scheme', 'pass_access_scheme', 'host', 'http_host', 'request_uri', 'escaped_request_uri', 'request_method', 'remote_addr']);
const NO_PORT = { 'http:': 80, 'https:': 443 };
const filled = (address) => address.replace(/\$(?:\{(\w+)\}|(\w+))/g, (_, a, b) => ({ scheme: 'https', pass_access_scheme: 'https', request_uri: '/x' }[a || b] || 'a.test'));
// The server that an address names, or null when it is the one the visitor asked for.
function serverOf(address) {
  try {
    const u = new URL(filled(address));
    return /^\w+:\/\/[^/?#]*\$/.test(address) ? null : { host: u.hostname.replace(/^\[|\]$/g, ''), port: Number(u.port) || NO_PORT[u.protocol] };
  } catch (_) { return null; }
}
// Where a variable may stand, as in the engine (route_auth_url.go): what a visitor chooses never
// decides which server is asked. In a wrong place it would close the path for everybody.
const NOT_QUOTED = /^(authorization|cookie|forwarded|proxy|x-real-ip|x-request-id|x-forwarded-.*|x-client-cert-.*|x-aerish-(?!poll$).*)$/;
function fitsHere(name, before, last, page) {
  const plain = before.replace(/\$(?:\{\w+\}|\w+)/g, ''); const own = page && before.startsWith('/'); const cut = own ? 0 : plain.indexOf('://') + 3;
  const place = !own && cut < 3 ? 'scheme' : /[?#]/.test(plain.slice(cut)) ? 'query' : own || plain.slice(cut).includes('/') ? 'path' : 'server';
  if (place === 'query') return !name.startsWith('http_') || name === 'http_host' || (!page && !NOT_QUOTED.test(name.slice(5).toLowerCase().replace(/_/g, '-')));
  if (name === 'scheme' || name === 'pass_access_scheme') return place === 'path' || (place === 'scheme' && !before);
  if (place === 'scheme') return false;
  if (name === 'host') return true;
  if (name === 'http_host') return place === 'path' || page;
  return name === 'request_uri' ? last : name === 'escaped_request_uri' && place === 'path';
}
const address = (page) => text(1000, (s, field, c) => {
  const names = [...s.matchAll(/\$(?:\{(\w+)\}|(\w+)|)/g)].map((m) => m[1] || m[2] || '');
  const odd = names.find((n) => !VARIABLES.has(n) && !(n.startsWith('http_') && !page));
  if (odd !== undefined) return c.bad(field, 'The variable {name} is not known here. Possible are $scheme, $host, $request_uri and $escaped_request_uri.', { name: '$' + odd });
  const wrong = [...s.matchAll(/\$(?:\{(\w+)\}|(\w+))/g)].find((m) => !fitsHere(m[1] || m[2], s.slice(0, m.index), m.index + m[0].length === s.length, page));
  if (wrong) return c.bad(field, 'The variable {name} cannot stand at this place of the address, so nobody could open the page. Put it behind a question mark, for example ?rd=$escaped_request_uri.', { name: wrong[0] });
  if (/%(?![0-9a-f]{2})/i.test(s)) return c.bad(field, 'A % in an address needs two more signs behind it, for example %20.');
  if (page && /^\/(?!\/)[^\s\\]*$/.test(filled(s))) return s;
  let u = null; try { u = new URL(filled(s)); } catch (_) { /* below */ }
  if (!u || !NO_PORT[u.protocol] || !/^https?:\/\//i.test(filled(s)) || /[\s\\]/.test(s) || (!page && s.includes('#'))) return c.bad(field, page ? 'Enter the full address of the page, for example https://login.example.com/, or a path that begins with /.' : 'Enter the full address with http:// or https://, for example http://authelia:9091/api/authz/auth-request.');
  return u.username || u.password ? c.bad(field, 'Leave out the name and the password in this address.') : s;
});

// shared: the checks of site-fields.js that a route uses as well.
function routesCheck({ MATCH, header, healthCheck, method, origin, originOptions, originParts, rulePath, sticky }) {
  const identity = (v, field, c) => { const s = header(v, field, c); return s && NEVER_IDENTITY.test(s.toLowerCase()) ? c.bad(field, 'This header belongs to the connection or to the WAF. Take only headers that say who the visitor is, for example Remote-User.') : s; };
  const external = object({
    url: [address(false), ''], signin: [address(true)], signin_param: [text(64, (s, field, c) => (/^[\w.-]+$/.test(s) ? s : c.bad(field, 'Enter only the name, without spaces and without an equals sign.')))],
    method: [(v, field, c) => { const m = method(v, field, c); return m && ['CONNECT', 'TRACE'].includes(m) ? c.bad(field, 'This is not an HTTP method. Examples: GET, POST, PUT.') : m; }],
    request_headers: [list(header, 50, { split: true, unique: true })], response_headers: [list(identity, 50, { split: true, unique: true })],
    always_set_cookie: [bool], timeout: [whole(1, 60)], tls_verify: [bool],
  }, (o, field, c) => {
    if (!o.url) return c.bad(field + '.url', 'Enter the address that the WAF asks about every visitor.');
    if (o.signin === '') delete o.signin;
    return undefined;
  });

  // stored: every user of this site as it is now, by the key a page got; mine: those of the same path.
  const user = (v, field, c, { stored, mine, fresh }) => {
    if (!isObject(v)) return c.bad(field, 'Send a group of settings here.');
    const extra = Object.keys(v).find((k) => !['name', 'password', 'hash', 'key', 'password_set'].includes(k));
    if (extra) return c.bad(field + '.' + extra, 'This setting does not exist.');
    const name = text(128, (s, f) => (s.includes(':') ? c.bad(f, 'A name cannot contain a colon.') : s))(v.name === undefined ? '' : v.name, field + '.name', c);
    if (name === '') return c.bad(field + '.name', 'Enter a name.');
    if (v.password !== undefined && v.password !== null && v.password !== '') {
      const no = passwordProblem(v.password);
      if (no) return c.bad(field + '.password', ...no);
      fresh.count += 1;
      if (fresh.count > MOST_NEW) return c.bad(field + '.password', 'Set at most {max} new passwords at a time. Save, then go on.', { max: MOST_NEW });
      return { name, hash: hashOf(v.password) };
    }
    if (v.hash !== undefined && v.hash !== null && v.hash !== '') {
      const hash = String(v.hash).trim();
      return usable(hash) ? { name, hash } : c.bad(field + '.hash', 'This is no password hash that the WAF can use. Take the part after the colon from a htpasswd file, made with htpasswd -B, or enter the password itself.');
    }
    const hash = v.key ? stored.get(v.key) : mine.get(name);
    return hash ? { name, hash } : c.bad(field + '.password', 'Enter a password for {name}.', { name: name || '?' });
  };
  const route = (old, known) => {
    const basic = (v, field, c) => object({ realm: [text(128)], users: [(all_, f) => {
      const users = list((x, g) => user(x, g, c, known), MOST_USERS)(all_, f, c); const seen = new Set();
      all(users).forEach((u, i) => { if (u && seen.has(u.name)) c.bad(f + '[' + i + '].name', '{name} is in this list twice.', { name: u.name }); if (u) seen.add(u.name); });
      return users;
    }, () => []] })(v, field, c, old && old.auth && old.auth.basic);
    return object({
      match: [MATCH, 'prefix'], path: [text(1000), ''], origins: [(v, field, c, was) => list((x, f) => origin(originParts(x), f, c), 50)(v, field, c, was)],
      origin_options: [originOptions], health_check: [healthCheck], sticky: [sticky], replace_prefix: [text(512)], allow_ips: [ips()], block_ips: [ips()],
      auth: [(v, field, c, was) => object({ basic: [basic], external: [external], any: [bool] }, (o) => { if (!o.basic && !o.external) c.bad(field, 'Choose how visitors sign in.'); })(v, field, c, was)],
    }, (o, field, c) => {
      const said = c.warnings.length; rulePath(o, field, c);
      // A page that somebody believes to be protected must not stay open: refused, not only said.
      if (c.warnings.length > said) return c.bad(field + '.path', c.warnings.pop().message);
      // The engine compares the readable path. Written in another way, a page with a sign-in would stay open.
      if (o.match !== 'regex' && /%|\\|\/\/|\/\.\.?(\/|$)/.test(o.path)) return c.bad(field + '.path', 'Write the path as people read it, without signs such as %20 and without // or /../. In that form it would never be found.');
      if (o.match === 'prefix') o.path = o.path.replace(/(.)\/$/, '$1');
      for (const k of ['origins', 'allow_ips', 'block_ips']) if (o[k] && !o[k].length) delete o[k];
      if (!o.origins) for (const k of ['origin_options', 'health_check']) if (o[k] && Object.keys(o[k]).length) c.bad(field + '.' + k, 'This belongs to servers of its own. Enter them, or leave this out.');
      if (o.origins && new Set(o.origins.map((x) => x.scheme)).size > 1) c.bad(field + '.origins', 'All servers of a site must use the same protocol, HTTP or HTTPS.');
      if (o.origins && o.origins.every((x) => x.is_backup)) c.bad(field + '.origins', 'At least one server must not be a backup.');
      if (o.replace_prefix === undefined) return undefined;
      if (o.match !== 'prefix') return c.bad(field + '.replace_prefix', 'Only a path that covers everything below it can be replaced.');
      if (o.replace_prefix === '') o.replace_prefix = '/';
      return /^\/[^\s?#%\\]*$/.test(o.replace_prefix) && !/\/\.\.?(\/|$)/.test(o.replace_prefix) ? undefined : c.bad(field + '.replace_prefix', 'Write the path as it is in the address, starting with /, without the part after a question mark and without /../.');
    });
  };

  return (v, field, c, old) => {
    const before = c.errors.length; const was = all(old).filter(isObject);
    if (!Array.isArray(v)) return c.bad(field, 'Send a list here.');
    if (v.length > MOST) return c.bad(field, 'This list can have at most {max} entries. You sent {count}.', { max: MOST, count: v.length });
    if (v.length && WAF_ENGINE !== 'coraza') return c.bad(field, 'Paths with servers or a sign-in of their own need the Coraza engine. This installation runs nginx.');
    const stored = new Map(was.flatMap(usersOf).filter((u) => u.hash).map((u) => [keyOf(u.hash), u.hash])); const fresh = { count: 0 };
    const out = v.map((x, i) => {
      if (!isObject(x)) return c.bad(field + '[' + i + ']', 'Send a group of settings here.');
      const same = was.find((r) => isDeepStrictEqual(r, x)); if (same) return same;
      const place = was.find((r) => placeOf(r) === placeOf(x));
      // Settings of a route that only a hand or another program wrote stay, also when the path changes.
      const like = place || was.find((r) => Object.keys(x).every((k) => has(SHAPE, k) || isDeepStrictEqual(r[k], x[k])));
      return route(like, { stored, fresh, mine: new Map(usersOf(place).map((u) => [u.name, u.hash])) })(x, field + '[' + i + ']', c, like);
    });
    if (c.errors.length > before) return out;
    const seen = new Set();
    out.forEach((r, i) => {
      if (seen.has(placeOf(r)) && !has(r, 'when')) c.bad(field + '[' + i + '].path', '{path} is in this list twice.', { path: r.path });
      seen.add(placeOf(r));
      if (r.match !== 'regex') return;
      const other = out.find((o) => o !== r && o.match !== 'exact' && guardOf(o) !== guardOf(r) && (guarded(o) || guarded(r)) && mayMeet(r, o));
      if (other) c.bad(field + '[' + i + '].path', 'This expression may also cover {path}, which is protected in another way, and nobody could tell which of the two counts. Choose "begins with" instead of an expression, or give both the same protection.', { path: other.path });
    });
    return out.sort(byExactness);
  };
}
const SHAPE = Object.fromEntries(['match', 'path', 'origins', 'origin_options', 'health_check', 'sticky', 'replace_prefix', 'allow_ips', 'block_ips', 'auth'].map((k) => [k, true]));

// ---- What works and may surprise -------------------------------------------------------
const BELOW = ['{path} opens without a sign-in, although it lies under {above}. Every path has only the protection that is written for it.', '{path} opens for every address, although it lies under {above}. Every path has only the protection that is written for it.'];
const ITSELF = ['The page {path} itself opens without a sign-in, although everything below it asks for one. Every path has only the protection that is written for it.', 'The page {path} itself opens for every address, although nothing below it does. Every path has only the protection that is written for it.'];
const THROUGH = ['Through {path} the pages of {above} open without a sign-in, because the server gets {target} in place of {path}.', 'Through {path} the pages of {above} open for every address, because the server gets {target} in place of {path}.'];
const ELSEWHERE = ['The server has the pages of {path} at {target} as well, and there they open without a sign-in. Protect {target} too.', 'The server has the pages of {path} at {target} as well, and there they open for every address. Protect {target} too.'];
// now: the whole site as it will be. c.warn(field, sentence, params)
function warnings(now, c) {
  const routes = all(now.routes); const at = (i) => 'routes[' + i + ']';
  const say = (i, k, [login, addresses], params) => c.warn(at(i), k === 'auth' ? login : addresses, { path: routes[i].path, ...params });
  for (const [i, j, k] of openBelow(routes, now.origins)) {
    const [r, o] = [routes[i], routes[j]];
    say(i, k, !within(r, o) ? THROUGH : kindOf(r) === 'exact' && kindOf(o) === 'prefix' && small(r.path) === small(o.path) ? ITSELF : BELOW, { above: o.path, target: r.replace_prefix });
  }
  for (const [i, k] of openElsewhere(routes, now.origins)) say(i, k, ELSEWHERE, { target: routes[i].replace_prefix });
  const jwt = (now.api_security || {}).jwt || {}; const reads = (jwt.mode || 'off') !== 'off' && !jwt.cookie && (jwt.header || 'Authorization').toLowerCase() === 'authorization';
  routes.forEach((r, i) => {
    if (!r.auth) return;
    const { basic } = r.auth;
    if (basic && !r.auth.any && !usersOf(r).some((u) => u.hash)) c.warn(at(i) + '.auth', 'Nobody can open {path} now, because no person with a password is in its list.', { path: r.path });
    if (basic && now.tls === 'off') c.warn(at(i) + '.auth', 'Names and passwords for {path} travel readable for others, because HTTPS is off for this site.', { path: r.path });
    else if (basic && !now.redirect) c.warn(at(i) + '.auth', 'Whoever opens {path} with http:// sends name and password readable for others. Switch on the redirect to HTTPS.', { path: r.path });
    if (basic && reads) c.warn(at(i) + '.auth', 'The check of signed tokens reads the same header as this sign-in, so the two shut each other out on {path}. Let the token come in another header.', { path: r.path });
  });
}

// Servers behind the site that a route names: [{ host, port, field }].
const serversOf = (routes) => all(routes).flatMap((r, i) => all(r && r.origins).map((o, n) => ({ host: o.host, port: o.port, scheme: o.scheme, field: 'routes[' + i + '].origins[' + n + '].host' })));
const signInServersOf = (routes) => all(routes).flatMap((r, i) => {
  const url = r && r.auth && r.auth.external && r.auth.external.url; const s = url ? serverOf(String(url)) : null;
  return s ? [{ ...s, field: 'routes[' + i + '].auth.external.url' }] : [];
});

// ---- Less protection than before? (lib/weaker.js) -----------------------------------------
const missing = (from, other) => { const known = new Set(all(other).map((x) => JSON.stringify(x))); return all(from).some((x) => !known.has(JSON.stringify(x))); };
const person = (u) => [u.name, u.hash];
// Does n let in somebody whom r keeps out?
function looser(r, n) {
  if (missing(r.block_ips, n.block_ips) || (all(r.allow_ips).length && (!all(n.allow_ips).length || missing(n.allow_ips, r.allow_ips)))) return true;
  if (!r.auth) return false;
  const [x, y] = [r.auth, n.auth || {}];
  if ((x.basic && !y.basic) || (x.external && !y.external) || (!x.any && y.any)) return true;
  // Another service may let in anybody, and so does a new name or a new password.
  return (!!x.external && !isDeepStrictEqual(x.external, y.external)) || (!!x.basic && missing(usersOf(n).map(person), usersOf(r).map(person)));
}
function weaker(a, b, _, { origins } = {}) {
  const [before, after] = [all(a), all(b)]; const shut = before.filter((r) => guarded(r) || all(r.block_ips).length); const at = (list_, r) => list_.find((x) => placeOf(x) === placeOf(r));
  if (shut.some((r) => { const n = at(after, r); return !n || looser(r, n); })) return true;
  // A path that is new, or leads somewhere else now, takes its pages out of the area of a protected one.
  return after.some((n) => {
    const was = at(before, n); const moved = !was || was.replace_prefix !== n.replace_prefix || !isDeepStrictEqual(was.origins, n.origins);
    return moved && shut.some((r) => placeOf(r) !== placeOf(n) && ((!was && within(n, r)) || leadsInto(n, r, origins)) && looser(isServiceOf(n, r) ? { ...r, auth: undefined } : r, n));
  });
}

module.exports = { MOST, MOST_USERS, emptied, guarded, openBelow, refilled, routesCheck, serversOf, sha512Crypt, shown, shownDiff, shownSite, signInServersOf, usableOnly, warnings, weaker, withoutPasswords };
