'use strict';
// ---------------------------------------------------------------------------
// Which change of a site lowers its protection? The second-person approval
// (lib/approval.js) asks another administrator about these.
//
//   weakens(before, after) -> [{ site_id, domain, kind, field }], both are lists of sites.
//                  domain: the site, or the name that goes to another site
//     mode       protection to monitor or off          bypass   new or changed bypass rule
//     exception  new, wider or longer rule exception   delete   the name is no longer served
//     attacks    fewer attacks are recognised          access   visitors who were refused get in
//     limits     a limit is higher or gone             data     data or connection protected less
//     name       a further name is no longer served
//
// Every setting of lib/site-fields.js is in WEAKER, or in NEVER_WEAKER with the reason
// (test/setting-complete.test.js). In doubt the answer is yes: whether a changed rule finds
// as much as the old one cannot be calculated, and asking costs less than a hole.
// ---------------------------------------------------------------------------
const { pemBlocks } = require('./pem');
const { listIn } = require('./custom-rules');
const routes = require('./routes');
const { isActive, keyOf } = require('./site-exceptions');
const { stable } = require('./store');

// ---- Comparing ----------------------------------------------------------------
const list = (v) => (Array.isArray(v) ? v : []);
// Lower on a scale than before? A missing or unknown value counts as `fallback`.
const lower = (scale, fallback) => {
  const at = (v) => scale.indexOf(scale.includes(v) ? v : fallback);
  return (a, b) => at(b) < at(a);
};
const lowerMode = lower(['off', 'monitor', 'block'], 'off');
const on = (x) => x.mode === 'monitor' || x.mode === 'block';
// Entries of one list that the other does not have.
const missing = (from, other) => { const has = new Set(list(other).map(stable)); return list(from).some((x) => !has.has(stable(x))); };
const lost = (a, b) => missing(a, b);
const gained = (a, b) => missing(b, a);
// A list of the only allowed things: an empty one allows everything.
const wider = (a, b) => list(a).length > 0 && (!list(b).length || gained(a, b));
const switchedOff = (a = {}, b = {}) => Object.keys(a).some((k) => a[k] === true && b[k] !== true);

// ---- One setting each -----------------------------------------------------------
function exceptions(a, b) {
  const end = (e) => Date.parse(e.expires_at) || Infinity;
  const had = new Map(list(a).filter((e) => isActive(e)).map((e) => [keyOf(e), end(e)]));
  return list(b).some((e) => isActive(e) && !(had.get(keyOf(e)) >= end(e)));
}
function uploads(a = {}, b = {}) {
  if (lowerMode(a.mode, b.mode)) return true;
  return ['monitor', 'block'].includes(a.mode) && (wider(a.allow, b.allow) || (!!a.block_archives && !b.block_archives));
}
// Uploading another API description replaces the list of what is allowed.
function api(a = {}, b = {}) {
  const [x, y] = [a.require_auth || {}, b.require_auth || {}];
  const [p, q] = [a.openapi || {}, b.openapi || {}];
  const addresses = (d) => list(d.rules).map((r) => [r.method, r.pathRegex]);
  return (!!x.enabled && (!y.enabled || x.header !== y.header)) || (!!a.json_only && !b.json_only) || wider(a.allowed_methods, b.allowed_methods)
    || (!!p.enabled && (!q.enabled || gained(addresses(p), addresses(q))))
    || lowerMode(p.check, q.check) || (p.check === 'block' && ((!!p.only_listed && !q.only_listed) || stable([p.rules, p.schemas]) !== stable([q.rules, q.schemas])))
    || graphql(a.graphql, b.graphql) || tokens(a.jwt, b.jwt);
}
// More is possible in one query, or it is counted at fewer addresses. Missing numbers are those of graphql.go.
function graphql(a = {}, b = {}) {
  const most = { max_depth: 15, max_aliases: 15, max_root_fields: 20, max_batch: 10 }; const paths = (g) => (list(g.paths).length ? g.paths : ['/graphql']);
  if (!on(a)) return false;
  return lowerMode(a.mode, b.mode) || Object.entries(most).some(([k, n]) => (b[k] ?? n) > (a[k] ?? n)) || (a.introspection === 'block' && b.introspection !== 'block') || lost(paths(a), paths(b));
}
// Other tokens are accepted, or accepted for longer, or more pages need none.
function tokens(a = {}, b = {}) {
  const algorithms = (j) => (list(j.algorithms).length ? j.algorithms : ['RS256', 'ES256', 'EdDSA']); const changed = (k) => (a[k] || '') !== (b[k] || '');
  if (!on(a)) return false;
  return lowerMode(a.mode, b.mode) || (!!a.issuer && changed('issuer')) || wider(a.audience, b.audience) || changed('jwks_url') || changed('jwks')
    || gained(algorithms(a), algorithms(b)) || (b.leeway ?? 60) > (a.leeway ?? 60) || gained(a.exempt_paths, b.exempt_paths);
}
// Rules are read in order, and passing the browser check ends the search: a blocking rule
// behind it no longer counts for that visitor.
function ownRules(a, b) {
  const value = (c) => (c.op === 'in' ? [...(typeof c.value === 'string' ? listIn(c.value) : list(c.value))].sort() : c.value ?? ''); // a,b and ["b","a"] are the same list
  const conditions = (r) => (Array.isArray(r.when) ? r.when : [r]).map((c) => [c.field, c.op || 'equals', value(c), c.name || '']);
  const read = (rules) => list(rules).filter((r) => r.enabled !== false).map((r) => ({ key: stable(conditions(r)), action: r.action || 'block' }));
  const checks = (rules) => rules.filter((r) => r.action === 'challenge').map((r) => r.key);
  const [x, y] = [read(a), read(b)];
  return x.some((r, i) => {
    const at = y.findIndex((n) => n.key === r.key && !lower(['log', 'challenge', 'block'], 'block')(r.action, n.action));
    return at < 0 || (r.action === 'block' && gained(checks(x.slice(0, i)), checks(y.slice(0, at))));
  });
}
const sockets = (a = {}, b = {}) => lowerMode(a.mode, b.mode) || (a.mode === 'block' && (b.max_message_kb || 64) > (a.max_message_kb || 64));
// What is kept for everybody. An answer that the application wrongly calls public is shown to all.
const keptPaths = (c = {}) => (c.enabled ? c.paths : []);
const packedPages = (c = {}) => !!c.enabled && !!c.html;
function countries(a = {}, b = {}) {
  const active = (g) => g.mode === 'block' || g.mode === 'allow';
  if (!active(a)) return false;
  // Addresses without a country are let in when countries are blocked, and refused when only some are allowed.
  const unknown = (g) => g.unknown === 'block' || (g.mode === 'allow' && g.unknown !== 'allow');
  if (!active(b) || (unknown(a) && !unknown(b))) return true;
  if (a.mode === 'allow') return b.mode === 'block' || gained(a.countries, b.countries);
  return b.mode === 'block' ? lost(a.countries, b.countries) : list(a.countries).some((c) => list(b.countries).includes(c));
}
function certificates(a = {}, b = {}) {
  const [x, y] = [a, b].map((m) => pemBlocks(m.ca_pem || '').map((pem) => pem.replace(/\s/g, '')));
  return !!a.enabled && (!b.enabled || (a.mode !== 'optional' && b.mode === 'optional') || gained(x, y));
}
function personalData(a = {}, b = {}) {
  const [x, y] = [a.detectors || {}, b.detectors || {}]; const kb = (d) => d.max_kb || 1024;
  return !!a.enabled && (!b.enabled || (a.mode !== 'monitor' && b.mode === 'monitor') || kb(b) < kb(a) || switchedOff(x, y) || lost(x.custom, y.custom));
}
// Whether another text of a header protects less nobody can say; none at all does.
function headers(a = {}, b = {}) {
  const [x, y] = [a.hsts || {}, b.hsts || {}];
  return (!!x.enabled && (!y.enabled || y.max_age < x.max_age || switchedOff(x, y))) || Object.keys(a).some((k) => typeof a[k] === 'string' && a[k] !== '' && !b[k]);
}
function rateRules(a, b) {
  const now = new Map(list(b).map((r) => [r.id, r]));
  const place = (r) => stable([r.path, r.path_match, r.methods, r.key, r.key_name]);
  return list(a).filter((r) => r.enabled !== false).some((r) => {
    const n = now.get(r.id);
    return !n || n.enabled === false || (r.action === 'block' && n.action !== 'block') || n.requests / n.period > r.requests / r.period || n.requests > r.requests || place(r) !== place(n);
  });
}
const rate = (a = {}, b = {}) => !!a.enabled && (!b.enabled || b.rate > a.rate || b.burst > a.burst || a.key !== b.key || (a.name || '') !== (b.name || ''));
const connections = (a, b) => a > 0 && !(b > 0 && b <= a);
// Without a size of its own a site has the general limit, normally 50 MB.
function bodySize(a = {}, b = {}) {
  const bytes = (v) => { const m = /^(\d+)\s*([kmg]?)$/i.exec(String(v || '50m').trim()); return m && Number(m[1]) * 1024 ** ' kmg'.indexOf(m[2].toLowerCase() || ' ') || Infinity; };
  return bytes(b.max_body_size) > bytes(a.max_body_size);
}
const METHODS = ['GET', 'HEAD', 'POST', 'OPTIONS', 'PUT', 'PATCH', 'DELETE']; // the engine's own list
const methods = (v) => (list(v).length ? v : METHODS);

// setting: [kind, (before, after, site before, site after) => weaker?]
const WEAKER = {
  mode: ['mode', lower(['off', 'monitor', 'block'], 'block')],
  domain: ['delete', (a, b) => a !== b], aliases: ['name', lost],
  bypass_rules: ['bypass', (a, b) => gained(a, list(b).filter((r) => isActive(r)))],
  rule_exceptions: ['exception', exceptions],

  policy: ['attacks', lower(['basic', 'standard', 'strict'], 'standard')],
  protection: ['attacks', (a = {}, b = {}) => Object.keys({ ...a, ...b }).some((k) => a[k] !== false && b[k] === false)],
  semantic: ['attacks', (a = {}, b = {}) => a.enabled !== false && b.enabled === false],
  upload_check: ['attacks', uploads],
  api_security: ['attacks', api],
  custom_rules: ['attacks', ownRules], websocket: ['attacks', sockets],
  crs_allowed_methods: ['attacks', (a, b) => gained(methods(a), methods(b))],

  access_rules: ['access', (a = {}, b = {}) => lost(a.block_ips, b.block_ips) || gained(a.trusted_ips, b.trusted_ips) || wider(a.allow_ips, b.allow_ips)],
  path_rules: ['access', lost], routes: ['access', routes.weaker],
  geo_block: ['access', countries],
  vpn_block: ['access', (a = {}, b = {}) => !!a.enabled && (!b.enabled || (a.level === 'strict' && b.level !== 'strict') || lost(a.extra_cidrs, b.extra_cidrs))],
  bot_block: ['access', switchedOff], challenge: ['access', switchedOff], dynamic_protection: ['access', switchedOff],
  mtls: ['access', certificates],

  rate_limit: ['limits', rate], rate_rules: ['limits', rateRules], conn_limit: ['limits', connections], body_limit: ['limits', bodySize],

  dlp: ['data', personalData], security_headers: ['data', headers],
  cache: ['data', (a, b) => gained(keptPaths(a), keptPaths(b))], compression: ['data', (a, b) => !packedPages(a) && packedPages(b)],
  tls: ['data', (a, b) => a !== 'off' && b === 'off'], tls_min: ['data', lower(['1.1', '1.2', '1.3'], '1.2')], redirect: ['data', (a, b) => !!a && !b],
};
const NEVER_WEAKER = {
  origins: 'where the site lives; its visitors are inspected as before',
  origin_options: 'how the WAF talks to the server behind it, not whom it lets through',
  health_check: 'when a server behind the WAF counts as failed',
  sticky: 'which server answers a visitor; what is inspected stays the same',
  maintenance: 'who may see the site during work on it; whoever gets in is inspected as always',
};

const names = (s) => [s.domain, ...list(s.aliases)];
function weakens(before, after) {
  const out = []; const now = new Map(after.map((s) => [s.id, s]));
  const compare = (a, b, domain, skip = []) => { for (const [field, [kind, weaker]] of Object.entries(WEAKER)) if (!skip.includes(field) && weaker(a[field] || undefined, b[field] || undefined, a, b)) out.push({ site_id: a.id, domain, kind, field }); };
  for (const a of before) {
    const b = now.get(a.id);
    if (!b) { out.push({ site_id: a.id, domain: a.domain, kind: 'delete', field: 'domain' }); continue; }
    if (JSON.stringify(a) === JSON.stringify(b)) continue;
    compare(a, b, a.domain);
  }
  // A new site, or a further name of another one, can take a name away from the site that
  // answered for it until now through "*.". For this name the settings of the other site count.
  const owner = new Map(before.flatMap((s) => list(s.aliases).map((name) => [name, s])).concat(before.map((s) => [s.domain, s])));
  const had = new Map(before.map((s) => [s.id, names(s)]));
  for (const b of after) for (const name of names(b)) {
    const a = (had.get(b.id) || []).includes(name) ? null : owner.get(name) || owner.get(name.replace(/^[^.]+/, '*'));
    if (a && a.id !== b.id) compare(a, b, name, ['domain', 'aliases']);
  }
  return out;
}

module.exports = { NEVER_WEAKER, WEAKER, weakens };
