'use strict';
// Checks the settings of a site before they are saved, and the few helpers that read them.
const { isDeepStrictEqual } = require('util');
const { Problems, has, run } = require('./check');
const { WAF_ENGINE } = require('./config');
const { HttpError } = require('./http');
const { checkOriginAddress } = require('./origin-check');
const { serversOf, signInServersOf, warnings: routeWarnings } = require('./routes');
const { CORAZA_ONLY, FIELDS } = require('./site-fields');

const PEMS = ['cert_pem', 'key_pem', 'chain_pem'];
const LISTS = new Set(['aliases', 'origins', 'path_rules', 'bypass_rules', 'custom_rules', 'rule_exceptions', 'rate_rules', 'crs_allowed_methods', 'routes']);
// null and "" mean "nothing set", in whatever form that setting has.
function blank(k) {
  const fallback = FIELDS[k][1];
  if (typeof fallback === 'function') return fallback();
  return fallback !== undefined ? fallback : LISTS.has(k) ? [] : {};
}

// The servers of a site: its own, those of its paths and those it asks who may come in.
const serversIn = ({ origins, routes }) => (origins || []).map((o, i) => ({ host: o.host, port: o.port, field: 'origins[' + i + '].host' })).concat(serversOf(routes), signInServersOf(routes));
// Only servers that are new or changed: the stored ones already carry traffic.
async function checkOrigins(out, c, existing) {
  const known = new Set(serversIn(existing || {}).map((o) => o.host + ':' + o.port)); const asked = new Map();
  await Promise.all(serversIn(out).map(async ({ field, ...o }) => {
    const key = o.host + ':' + o.port;
    if (known.has(key)) return;
    if (!asked.has(key)) asked.set(key, checkOriginAddress(o));
    const r = await asked.get(key);
    if (r.ok) return;
    // The server may be switched on later; that must not stop an edit of a live site.
    if (r.code === 'unresolved' && existing) c.warn(field, r.sentence, r.params);
    else c.bad(field, r.sentence, r.params);
  }));
}

// Two settings that work alone and not together. The engine reports the same about each of
// these fields (site-ops.js shows only one of the two).
function withoutEffect(now, out, c) {
  const { cache = {}, websocket = {} } = now; const jwt = (now.api_security || {}).jwt || {};
  if ((out.cache || out.mtls) && cache.enabled && (now.mtls || {}).enabled) c.warn('cache.enabled', 'No answers are kept while this site asks for client certificates.');
  if ((out.websocket || out.mode) && now.mode === 'off' && (websocket.mode || 'off') !== 'off') c.warn('websocket.mode', 'The protection of this site is off, so messages in WebSockets are not checked.');
  const inside = (path, start) => path === start || (path.startsWith(start) && (start.endsWith('/') || path[start.length] === '/'));
  if (!cache.enabled) return;
  if (out.cache || out.routes) (cache.paths || []).forEach((path, i) => {
    const above = (now.routes || []).filter((r) => r.match === 'prefix' && inside(path, r.path)).sort((a, b) => b.path.length - a.path.length)[0];
    if (above && above.auth) c.warn('cache.paths[' + i + ']', 'Nothing is kept for {path}, because {above} asks for a sign-in.', { path, above: above.path });
  });
  if (!(out.cache || out.api_security) || (jwt.mode || 'off') === 'off') return;
  (cache.paths || []).forEach((path, i) => {
    if (!(jwt.exempt_paths || []).some((free) => inside(path, free) || inside(free, path))) c.warn('cache.paths[' + i + ']', 'Nothing is kept for {path}, because its pages need a signed token. List it there under the paths without a token.', { path });
  });
}

function warnAbout(now, out, c) {
  if (now.redirect && now.tls === 'off') c.warn('redirect', 'Visitors are sent to HTTPS, but HTTPS is off for this site. They cannot open it.');
  const geo = now.geo_block || {};
  if (out.geo_block && geo.mode === 'allow' && geo.unknown !== 'allow') c.warn('geo_block.unknown', WAF_ENGINE === 'coraza' ? 'Visitors whose country is not known are refused too.' : 'Visitors from an unknown country are refused. That includes everybody who comes over IPv6.');
  if (out.routes || out.tls || out.redirect !== undefined || out.api_security) routeWarnings(now, c);
  if (WAF_ENGINE === 'coraza') return withoutEffect(now, out, c);
  if (out.geo_block && geo.unknown !== undefined) c.warn('geo_block.unknown', 'This setting needs the Coraza engine. This installation runs nginx, so it has no effect.');
  for (const k of CORAZA_ONLY) if (out[k] !== undefined && Object.keys(out[k]).length) c.warn(k, 'This setting needs the Coraza engine. This installation runs nginx, so it has no effect.');
}

// partial:  check and return only the settings in `body` (PATCH)
// existing: the stored site; parts that did not change are kept as they are
// warnings: an array that receives { field, message } for things that work but surprise
async function validatePayload(body, { partial = false, existing = null, warnings = [] } = {}) {
  const c = new Problems(); const out = {}; const old = existing || {};
  const { origin, ...input } = body;
  if (input.origins === undefined && origin !== undefined) input.origins = [origin];
  for (const [k, [check, fallback]] of Object.entries(FIELDS)) {
    if (input[k] !== undefined) out[k] = run(check, input[k] === null || (input[k] === '' && k !== 'domain') ? blank(k) : input[k], k, c, old[k]);
    else if (!partial && k === 'origins') c.bad(k, 'Enter the address of at least one server.');
    else if (!partial && fallback !== undefined) out[k] = typeof fallback === 'function' ? fallback() : fallback;
  }
  if (out.domain === '' || input.domain === null || (!partial && input.domain === undefined)) c.bad('domain', 'Enter a domain such as www.example.com, without https:// and without a path.');
  for (const k of Object.keys(input)) {
    if (has(FIELDS, k)) continue;
    if (PEMS.includes(k) && typeof input[k] === 'string') out[k] = input[k].trim();
    else if (PEMS.includes(k) && input[k] === null) continue;
    else if (has(old, k) && isDeepStrictEqual(old[k], input[k])) out[k] = input[k];
    else c.bad(k, 'This setting does not exist.');
  }
  if ((out.origins || out.routes) && !c.errors.length) await checkOrigins(out, c, existing);
  if (c.errors.length) {
    const { field, error, ...more } = c.errors[0];
    throw new HttpError(400, error, { field, ...more, errors: c.errors });
  }
  warnAbout({ ...old, ...out }, out, c);
  warnings.push(...c.warnings);
  return out;
}

// domain -> token for nginx names.
const sanToken = (domain) => domain.replace(/[^a-z0-9]/gi, '_');
const normalizeTlsMin = (v) => (['1.1', '1.3'].includes(String(v || '').trim()) ? String(v).trim() : '1.2');
const bypassRuleActive = (rule, now = Date.now()) => !(rule && rule.enabled === false) && !(rule && rule.expires_at && !(Date.parse(rule.expires_at) > now));

module.exports = { bypassRuleActive, normalizeTlsMin, sanToken, serversIn, validatePayload };
