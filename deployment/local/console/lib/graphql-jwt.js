'use strict';
// ---------------------------------------------------------------------------
// Two parts of "API protection": limits for one query in GraphQL, and signed sign-in tokens
// (JWT). The limits and defaults are those of graphql.go and jwt.go in the engine, which
// reports what is refused here. What nobody set stays away, so the engine decides.
//
// checks: { header, pathStart, pathStarts } from site-fields.js.
// ---------------------------------------------------------------------------
const { isObject, list, object, oneOf, text, whole } = require('./check');
const { WAF_ENGINE } = require('./config');
const jwks = require('./jwks');

const NEEDS_CORAZA = 'This setting needs the Coraza engine. This installation runs nginx.';
const MODE = [oneOf('off', 'monitor', 'block'), 'off'];
const needsCoraza = (o, field, c) => { if (o.mode !== 'off' && WAF_ENGINE !== 'coraza') c.bad(field + '.mode', NEEDS_CORAZA); };

const graphql = (checks) => object({
  mode: MODE, paths: [checks.pathStarts], max_depth: [whole(1, 200)], max_aliases: [whole(0, 100000)], max_root_fields: [whole(1, 100000)], max_batch: [whole(1, 1000)], introspection: [oneOf('allow', 'block')],
}, needsCoraza);

// ---- Signed tokens (JWT) ---------------------------------------------------------
const issuer = text(1000, (s, field, c) => (/[^/]/.test(s) ? s : c.bad(field, 'Enter the issuer exactly as it is in the token, for example https://login.example.com/.')));
const cookieName = text(128, (s, field, c) => (/^[^\s()<>@,;:\\"/[\]?={}\u007f-\uffff]+$/.test(s) ? s : c.bad(field, 'Enter only the name, without spaces and without an equals sign.')));
const keyAddress = text(2048, (s, field, c) => { const p = jwks.address(s); return p ? c.bad(field, p.problem) : s; });
// Headers that hold a connection together, that only the WAF sets, or that hold cookies.
const NO_TOKEN = /^(cookie|host|content-length|transfer-encoding|connection|upgrade|te|trailer|keep-alive|expect|proxy|proxy-.*|x-aerish-.*|x-client-cert-.*)$/;
const tokenHeader = (header) => (v, field, c) => {
  const s = header(v, field, c);
  return s && NO_TOKEN.test(s.toLowerCase().replace(/[^a-z0-9]/g, '-')) ? c.bad(field, 'No token can arrive in this header. The usual one is Authorization.') : s;
};
// Kept as it was pasted. Only keys that are not for signatures go, and the person is told.
const keys = (v, field, c) => {
  const s = isObject(v) ? JSON.stringify(v) : v;
  if (typeof s !== 'string') return c.bad(field, 'Enter a text.');
  if (!s.trim()) return '';
  if (s.length > 200000) return c.bad(field, 'Keep this under {max} characters.', { max: 200000 });
  const r = jwks.readKeys(s);
  if (r.problem) return c.bad(field, r.problem, r.params);
  for (const n of r.left) c.warn(field, 'Key {n} is not for signatures, so it was left out.', { n });
  return r.left.length ? JSON.stringify({ keys: r.keys }) : s.trim();
};
const jwt = (checks) => object({
  mode: MODE, header: [tokenHeader(checks.header)], cookie: [cookieName], issuer: [issuer], audience: [list(text(1000), 50, { unique: true })], jwks_url: [keyAddress], jwks: [keys],
  algorithms: [list(oneOf(...jwks.ALGORITHMS), jwks.ALGORITHMS.length, { split: true, unique: true })], leeway: [whole(0, 300)],
  exempt_paths: [list((v, field, c) => { const s = checks.pathStart(v, field, c); return s && /^\/+$/.test(s) ? c.bad(field, 'This is every page, so no request would need a token.') : s; }, 100, { split: true, unique: true })],
}, (o, field, c) => {
  needsCoraza(o, field, c);
  if (o.audience) o.audience = o.audience.filter(Boolean);
  if (o.mode === 'off') return;
  if (!o.jwks_url && !o.jwks) return void c.bad(field + '.jwks_url', 'Enter the address of the keys, or paste the keys. Without them no token can be checked.');
  const algorithms = o.algorithms && o.algorithms.length ? o.algorithms : jwks.DEFAULT_ALGORITHMS;
  if (!o.jwks_url && !(jwks.readKeys(o.jwks).keys || []).some((k) => algorithms.some((alg) => jwks.fits(k, alg)))) c.bad(field + '.jwks', 'None of these keys fits the chosen algorithms, so every token would be refused.');
  if (/^http:/i.test(o.jwks_url || '')) c.warn(field + '.jwks_url', 'Without https the keys are only fetched when the server is in a private network.');
});

module.exports = { graphql, jwt };
