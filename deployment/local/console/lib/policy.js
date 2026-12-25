'use strict';
// Checks the settings of a site before they are saved, and the few helpers that read them.
const { isDeepStrictEqual } = require('util');
const { Problems, has, run } = require('./check');
const { WAF_ENGINE } = require('./config');
const { HttpError } = require('./http');
const { checkOriginAddress } = require('./origin-check');
const { CORAZA_ONLY, FIELDS } = require('./site-fields');

const PEMS = ['cert_pem', 'key_pem', 'chain_pem'];
const LISTS = new Set(['aliases', 'origins', 'path_rules', 'bypass_rules', 'custom_rules', 'rule_exceptions', 'rate_rules', 'crs_allowed_methods']);
// null and "" mean "nothing set", in whatever form that setting has.
function blank(k) {
  const fallback = FIELDS[k][1];
  if (typeof fallback === 'function') return fallback();
  return fallback !== undefined ? fallback : LISTS.has(k) ? [] : {};
}

// Only servers that are new or changed: the stored ones already carry traffic.
async function checkOrigins(origins, c, existing) {
  const known = new Set(((existing && existing.origins) || []).map((o) => o.host + ':' + o.port));
  await Promise.all(origins.map(async (o, i) => {
    if (known.has(o.host + ':' + o.port)) return;
    const r = await checkOriginAddress(o);
    if (r.ok) return;
    // The server may be switched on later; that must not stop an edit of a live site.
    if (r.code === 'unresolved' && existing) c.warn('origins[' + i + '].host', r.sentence, r.params);
    else c.bad('origins[' + i + '].host', r.sentence, r.params);
  }));
}

function warnAbout(now, out, c) {
  if (now.redirect && now.tls === 'off') c.warn('redirect', 'Visitors are sent to HTTPS, but HTTPS is off for this site. They cannot open it.');
  const geo = now.geo_block || {};
  if (out.geo_block && geo.mode === 'allow' && geo.unknown !== 'allow') c.warn('geo_block.unknown', WAF_ENGINE === 'coraza' ? 'Visitors whose country is not known are refused too.' : 'Visitors from an unknown country are refused. That includes everybody who comes over IPv6.');
  if (WAF_ENGINE === 'coraza') return;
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
  if (Array.isArray(out.origins) && !c.errors.length) await checkOrigins(out.origins, c, existing);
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

module.exports = { bypassRuleActive, normalizeTlsMin, sanToken, validatePayload };
