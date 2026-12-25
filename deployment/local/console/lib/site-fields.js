'use strict';
// ---------------------------------------------------------------------------
// Every setting of a site: how it is checked and what it is when nobody set it. The
// shapes are those the engine reads (deployment/dev/coraza, contract section 2).
// ---------------------------------------------------------------------------
const crypto = require('crypto');
const net = require('net');
const geoip = require('../geoip');
const re2 = require('./re2');
const { bool, ips, isObject, list, moment, object, oneOf, text, whole } = require('./check');
const { PROTECTION_KEYS, WAF_ENGINE } = require('./config');
const openapi = require('./openapi');
const exceptions = require('./site-exceptions');

const DOMAIN = /^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$/;
const HOST = /^(?=.{1,253}$)[a-z0-9_]([a-z0-9_-]*[a-z0-9_])?(\.[a-z0-9_]([a-z0-9_-]*[a-z0-9_])?)*$/i;

// ---- Small checks -------------------------------------------------------------
const domain = text(253, (s, field, c) => (DOMAIN.test(s.toLowerCase()) ? s.toLowerCase() : c.bad(field, 'Enter a domain such as www.example.com, without https:// and without a path.')));
const alias = text(255, (s, field, c) => (DOMAIN.test(s.toLowerCase().replace(/^\*\./, '')) ? s.toLowerCase() : c.bad(field, 'Enter a domain such as www.example.com or *.example.com.')));
const path = text(512, (s, field, c) => (/^\/[^\s?#]*$/.test(s) ? s : c.bad(field, 'Write the path as it is in the address, starting with / and without the part after a question mark.')));
// The Coraza engine runs RE2. nginx uses PCRE, which JavaScript judges closely enough.
function expression(max, ci) {
  return text(max, (s, field, c) => {
    if (WAF_ENGINE === 'coraza') {
      const p = re2.problem((ci ? '(?i)' : '') + s);
      return p ? c.bad(field, p.text, Object.keys(p.params).length ? p.params : undefined) : s;
    }
    try { new RegExp(s); return s; } catch (_) { return c.bad(field, 'This is not a valid expression. Check the brackets and backslashes.'); }
  });
}
const method = (v, field, c) => (typeof v === 'string' && /^[A-Za-z]{1,20}$/.test(v.trim()) ? v.trim().toUpperCase() : c.bad(field, 'This is not an HTTP method. Examples: GET, POST, PUT.'));
const methods = list(method, 30, { split: true, unique: true });
const header = text(64, (s, field, c) => (/^[A-Za-z0-9][A-Za-z0-9_-]*$/.test(s) ? s : c.bad(field, 'Enter the name of a header, for example X-Api-Key.')));
// Names of cookies and parameters differ by upper and lower case, so they are kept as typed.
const partName = text(128, (s, field, c) => (/[\s=&;,"\\]/.test(s) ? c.bad(field, 'Enter only the name, without spaces and without an equals sign.') : s));
const needName = (kind, name, field, c) => {
  if (!name) return c.bad(field, 'Enter the name of the header, cookie or parameter.');
  if (kind === 'header') return header(name, field, c);
  if (WAF_ENGINE !== 'coraza' && /[^A-Za-z0-9_]/.test(name)) return c.bad(field, 'The nginx engine can only use names made of letters, digits and underscores.');
  return name;
};
const certificates = (v, field, c) => {
  if (v === '') return '';
  const found = typeof v === 'string' && v.length < 500000 ? v.match(/-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----/g) : null;
  try { for (const pem of found || ['none']) new crypto.X509Certificate(pem); return v; } catch (_) { return c.bad(field, 'Paste the certificate from -----BEGIN CERTIFICATE----- to -----END CERTIFICATE-----.'); }
};

// ---- Origins --------------------------------------------------------------------
// "http://10.0.0.5:8080" is accepted instead of the separate parts.
function originParts(v) {
  if (isObject(v)) return v;
  const m = /^(?:(https?):\/\/)?([^/:\s]+)(?::(\d+))?\/?$/i.exec(String(v || '').trim());
  return m ? { scheme: (m[1] || 'http').toLowerCase(), host: m[2], port: m[3] } : { host: String(v) };
}
const origin = object({
  scheme: [oneOf('http', 'https'), 'http'],
  host: [text(253, (s, field, c) => (HOST.test(s) ? s : c.bad(field, 'Enter the name or the IPv4 address of your server, without http:// and without a port.'))), ''],
  port: [whole(1, 65535)], addr: [(v) => v], weight: [whole(1, 100)], is_backup: [bool],
}, (o, field, c) => {
  if (!o.host) return c.bad(field + '.host', 'Enter the address of your server.');
  const port = String(o.port === undefined ? (o.scheme === 'https' ? 443 : 8080) : o.port);
  return { ...o, port, addr: o.host + ':' + port };
});
const origins = (v, field, c, old) => {
  const before = c.errors.length;
  const all = list((x, f) => origin(originParts(x), f, c), 50)(v, field, c, old);
  if (c.errors.length > before) return all;
  if (!all.length) return c.bad(field, 'Enter the address of at least one server.');
  if (new Set(all.map((o) => o.scheme)).size > 1) return c.bad(field, 'All servers of a site must use the same protocol, HTTP or HTTPS.');
  if (all.every((o) => o.is_backup)) return c.bad(field, 'At least one server must not be a backup.');
  return all;
};
const serverName = text(253, (s, field, c) => (HOST.test(s) || net.isIP(s) ? s : c.bad(field, 'Enter the name in the certificate of your server, for example app.example.local.')));

// ---- Rules -----------------------------------------------------------------------
const MATCH = oneOf('exact', 'prefix', 'regex');
// What a path may look like depends on `match`, so it is checked after the other fields.
const rulePath = (o, field, c) => (!o.path ? c.bad(field + '.path', 'Enter a path.') : o.match === 'regex' ? expression(1000)(o.path, field + '.path', c) : path(o.path, field + '.path', c));
const pathRule = object({
  path: [text(1000), ''], match: [MATCH, 'prefix'], methods: [methods, () => []], action: [oneOf('block', 'allow_only_ips'), 'block'], ips: [ips(), () => []],
}, (o, field, c) => {
  rulePath(o, field, c);
  if (o.action === 'allow_only_ips' && !o.ips.length) c.bad(field + '.ips', 'Enter at least one address that may open this path. Otherwise nobody could.');
});
const bypassRule = object({
  path: [text(1000), ''], match: [MATCH, 'prefix'], source_ips: [ips(), () => []], expires_at: [moment, () => null], reason: [text(500), ''],
}, (o, field, c) => { rulePath(o, field, c); });

const customRule = object({
  field: [oneOf('uri', 'arg', 'header', 'cookie', 'method', 'ip')], op: [oneOf('equals', 'regex', 'regex_i'), 'equals'], value: [text(1000), ''], name: [partName], description: [text(200)],
}, (o, field, c) => {
  if (!o.field) c.bad(field + '.field', 'Choose what the rule looks at.');
  if (['arg', 'header', 'cookie'].includes(o.field)) needName(o.field, o.name, field + '.name', c);
  if (!o.value) return void c.bad(field + '.value', 'Enter the text or expression the rule looks for.');
  if (o.op !== 'equals') expression(1000, o.op === 'regex_i')(o.value, field + '.value', c);
  else if (o.field === 'ip' && !net.isIP(o.value)) c.bad(field + '.value', 'Enter one IP address. For ranges use the blocked addresses of the site.');
});

const rateLimitShape = object({
  enabled: [bool, false], rate: [whole(0, 10000), 0], burst: [whole(0, 100000)], key: [oneOf('ip', 'header', 'cookie', 'arg', 'ip+arg', 'auth', 'jwt_sub'), 'ip'], name: [partName, ''],
}, (o, field, c) => {
  if (o.enabled && o.rate < 1) c.bad(field + '.rate', 'Enter a whole number from {min} to {max}.', { min: 1, max: 10000 });
  if (o.enabled && ['header', 'cookie', 'arg', 'ip+arg'].includes(o.key)) needName(o.key, o.name, field + '.name', c);
  return { ...o, burst: o.burst === undefined ? o.rate : o.burst };
});
// "header:X-Api-Key" is the short form of older API clients.
const rateLimit = (v, field, c, old) => {
  const m = isObject(v) && typeof v.key === 'string' ? /^([\w+]+):(.+)$/.exec(v.key.trim()) : null;
  return rateLimitShape(m ? { ...v, key: m[1], name: m[2] } : v, field, c, old);
};
const rateRule = object({
  id: [text(64, (s, field, c) => (/^[A-Za-z0-9][A-Za-z0-9_-]*$/.test(s) ? s : c.bad(field, 'Use letters, digits, dashes and underscores only.'))), () => 'r' + crypto.randomBytes(5).toString('hex')],
  name: [text(100), ''], enabled: [bool, true], path: [path, ''], path_match: [oneOf('exact', 'prefix'), 'exact'], methods: [methods, () => []],
  key: [oneOf('ip', 'header', 'cookie', 'arg', 'auth'), 'ip'], key_name: [partName, ''], requests: [whole(1, 1000000)], period: [whole(1, 86400), 60], action: [oneOf('block', 'monitor'), 'monitor'],
}, (o, field, c) => {
  if (!o.path) c.bad(field + '.path', 'Enter a path.');
  if (o.requests === undefined) c.bad(field + '.requests', 'Enter how many requests are allowed.');
  if (['header', 'cookie', 'arg'].includes(o.key)) needName(o.key, o.key_name, field + '.key_name', c);
});
const rateRules = (v, field, c, old) => {
  const all = list(rateRule, 100)(v, field, c, old);
  const seen = new Set();
  (all || []).forEach((r, i) => {
    if (r && seen.has(r.id)) c.bad(field + '[' + i + '].id', 'Two rules have the same id. Leave it out to get a new one.');
    if (r) seen.add(r.id);
  });
  return all;
};

// Numbers alone are how the first versions stored an exception: off for the whole site.
const viaException = (check) => (v, field, c) => { try { return check(v); } catch (e) { return c.bad(field, (e.extra && e.extra.key) || e.message, e.extra && e.extra.params); } };
const exceptionShape = object({
  rule_id: [viaException(exceptions.checkRuleId)], path: [viaException(exceptions.checkPath)], path_match: [oneOf('exact', 'prefix')], param: [viaException(exceptions.checkParam)],
  method: [method], source_ip: [(v, field, c) => (v === '' ? '' : (ips(1)([v], field, c) || [])[0])], scoped: [bool], enabled: [bool], expires_at: [moment],
  reason: [text(500)], owner: [text(128)], ticket: [text(128)], created_at: [moment], created_by: [text(128)],
}, (e, field, c) => {
  if (!e.rule_id) return c.bad(field + '.rule_id', 'Enter the number of the rule.');
  return Object.fromEntries(Object.entries(e).filter(([, x]) => x !== undefined && x !== '' && x !== null));
});
const ruleExceptions = (v, field, c, old) => {
  const all = list((x, f) => exceptionShape(isObject(x) ? x : { rule_id: x }, f, c), 500)(typeof v === 'string' ? v.split(/[\s,]+/).filter(Boolean) : v, field, c, old);
  return all && [...new Map(all.filter((e) => e !== undefined).map((e) => [exceptions.keyOf(e), e])).values()];
};

// ---- Response headers -------------------------------------------------------------
const headerText = (max) => text(max, (s, field, c) => (/[^\x20-\x7e]/.test(s) ? c.bad(field, 'Use only plain letters, digits and signs in a header.') : s));
const REFERRER = ['', 'no-referrer', 'no-referrer-when-downgrade', 'origin', 'origin-when-cross-origin', 'same-origin', 'strict-origin', 'strict-origin-when-cross-origin', 'unsafe-url'];
// geolocation=(self "https://maps.example"), camera=(): browsers ignore the whole header
// when one part is written differently.
const permissions = (v, field, c) => {
  const s = headerText(4000)(v, field, c);
  for (const part of s ? s.match(/(?:[^,"(]|"[^"]*"|\([^)]*\))+/g) || [s] : []) {
    if (!/^\s*[a-z][a-z0-9-]*=(\*|self|\((?:\s*(?:\*|self|src|"[^"\s]+")\s*)*\))\s*$/.test(part)) {
      return c.bad(field, 'This part is not written correctly: {part}. Example: geolocation=(self "https://maps.example.com"), camera=()', { part: part.trim().slice(0, 80) });
    }
  }
  return s;
};
const HSTS = () => ({ enabled: false, max_age: 15552000, include_subdomains: false, preload: false });
const securityHeaders = object({
  hsts: [object({ enabled: [bool, false], max_age: [whole(0, 63072000), 15552000], include_subdomains: [bool, false], preload: [bool, false] }), HSTS],
  csp: [headerText(8000), ''], x_frame_options: [(v, f, c) => oneOf('', 'DENY', 'SAMEORIGIN')(typeof v === 'string' ? v.toUpperCase() : v, f, c), ''],
  referrer_policy: [oneOf(...REFERRER), ''], permissions_policy: [permissions, ''],
  coop: [oneOf('', 'unsafe-none', 'same-origin-allow-popups', 'same-origin', 'noopener-allow-popups'), ''], corp: [oneOf('', 'same-site', 'same-origin', 'cross-origin'), ''],
});

// ---- The rest ---------------------------------------------------------------------
const country = (v, field, c) => {
  const cc = String(v).trim().toUpperCase(); const known = geoip.knownCountries();
  return /^[A-Z]{2}$/.test(cc) && (!known.size || known.has(cc)) ? cc : c.bad(field, '"{value}" is not a country code. Use two letters such as ID.', { value: String(v).slice(0, 20) });
};
const geoBlock = object({
  mode: [oneOf('off', 'block', 'allow'), 'off'], countries: [list(country, 300, { split: true, unique: true }), () => []], unknown: [oneOf('allow', 'block')],
}, (o, field, c) => {
  if (o.mode !== 'off' && !o.countries.length) c.bad(field + '.countries', 'Choose at least one country.');
});
const detector = object({ name: [text(64), ''], pattern: [text(400), ''], ci: [bool, false] }, (o, field, c) => {
  if (!o.name) c.bad(field + '.name', 'Give this pattern a name.');
  if (!o.pattern) return void c.bad(field + '.pattern', 'Enter the text or expression the rule looks for.');
  const ok = expression(400, o.ci)(o.pattern, field + '.pattern', c);
  if (ok && WAF_ENGINE === 'coraza' && re2.matches(ok, '')) c.bad(field + '.pattern', 'This expression also fits an empty text, so it would be found on every page.');
});
const NO_DETECTORS = () => ({ credit_card: false, nik: false, email: false, phone_id: false, custom: [] });
const dlp = object({
  enabled: [bool, false], mode: [(v, f, c) => oneOf('monitor', 'block', 'redact')(v === 'mask' ? 'redact' : v, f, c), 'monitor'], max_kb: [whole(1, 10240)],
  detectors: [object({ credit_card: [bool, false], nik: [bool, false], email: [bool, false], phone_id: [bool, false], custom: [list(detector, 25), () => []] }), NO_DETECTORS],
}, (o, field, c) => { if (o.mode === 'redact' && WAF_ENGINE !== 'coraza') c.bad(field + '.mode', 'Hiding data needs the Coraza engine. This installation runs nginx.'); });
const mtls = object({ enabled: [bool, false], mode: [oneOf('require', 'optional'), 'require'], ca_pem: [certificates, ''] }, (o, field, c) => {
  if (o.enabled && !o.ca_pem) c.bad(field + '.ca_pem', 'Paste the certificate of the authority that issues the client certificates.');
});
// allow_ips: only these may open the site. trusted_ips: known visitors, still inspected for attacks.
const accessRules = object({ allow_ips: [ips(), () => []], block_ips: [ips(), () => []], trusted_ips: [ips(), () => []] }, (o, field, c) => {
  if (o.trusted_ips.length && WAF_ENGINE !== 'coraza') c.bad(field + '.trusted_ips', 'Trusted addresses need the Coraza engine. This installation runs nginx.');
  const huge = o.trusted_ips.findIndex((x) => Number(x.split('/')[1] || 128) < (x.includes(':') ? 32 : 8));
  if (huge >= 0) c.bad(field + '.trusted_ips[' + huge + ']', 'This range is too large to be trusted.');
  const allowed = new Set([...o.allow_ips, ...o.trusted_ips]); const both = o.block_ips.findIndex((x) => allowed.has(x));
  if (both >= 0) c.bad(field + '.block_ips[' + both + ']', '{ip} is on both lists. Remove it from one of them.', { ip: o.block_ips[both] });
});
const bodyLimit = object({
  max_body_size: [(v, field, c) => (v === '' || /^\d{1,12}\s*[kmg]?$/i.test(String(v).trim()) ? String(v).trim() : c.bad(field, 'Enter a size such as 500k, 50m or 1g. 0 means no limit.')), ''],
});
// Does an uploaded file contain what its name says?
const fileType = text(20, (s, field, c) => { const x = s.toLowerCase().replace(/^\*?\./, ''); return /^[a-z0-9]{1,10}$/.test(x) ? x : c.bad(field, 'Enter file types like jpg or pdf: letters and digits, 10 at most.'); });
const uploadCheck = object({ mode: [oneOf('off', 'monitor', 'block'), 'off'], allow: [list(fileType, 50, { split: true, unique: true })], block_archives: [bool] });
const sw = (on) => object({ enabled: [bool, on] });
const allOn = () => Object.fromEntries(PROTECTION_KEYS.map((k) => [k, true]));

// name: [check, default]. Without a default a missing field stays away, which the engine
// reads as "as before".
const FIELDS = {
  domain: [domain], aliases: [list(alias, 100, { split: true })], origins: [origins],
  origin_options: [object({ host_header: [oneOf('site', 'origin')], response_timeout: [whole(0, 3600)], connect_timeout: [whole(1, 60)], tls_verify: [bool], ca_pem: [certificates], server_name: [serverName] })],
  health_check: [object({ path: [path], interval: [whole(5, 3600)] })],
  policy: [oneOf('basic', 'standard', 'strict'), 'standard'], mode: [oneOf('off', 'monitor', 'block'), 'block'],
  tls: [oneOf('automatic', 'custom', 'off'), 'automatic'], tls_min: [oneOf('1.1', '1.2', '1.3'), '1.2'], redirect: [bool, false],
  protection: [object(Object.fromEntries(PROTECTION_KEYS.map((k) => [k, [bool, true]]))), allOn],
  rate_limit: [rateLimit, () => ({ enabled: false, rate: 0, burst: 0, key: 'ip', name: '' })], rate_rules: [rateRules],
  access_rules: [accessRules, () => ({ allow_ips: [], block_ips: [], trusted_ips: [] })], path_rules: [list(pathRule, 200), () => []], bypass_rules: [list(bypassRule, 200), () => []],
  custom_rules: [list(customRule, 100), () => []], rule_exceptions: [ruleExceptions, () => []],
  vpn_block: [object({ enabled: [bool, false], level: [oneOf('standard', 'strict'), 'standard'], extra_cidrs: [ips(), () => []] }), () => ({ enabled: false, level: 'standard', extra_cidrs: [] })],
  geo_block: [geoBlock, () => ({ mode: 'off', countries: [] })], bot_block: [object({ enabled: [bool, false], block_empty_ua: [bool, false] }), () => ({ enabled: false, block_empty_ua: false })],
  challenge: [sw(false), () => ({ enabled: false })], dynamic_protection: [sw(false), () => ({ enabled: false })], semantic: [sw(true), () => ({ enabled: true })],
  security_headers: [securityHeaders, () => ({ hsts: HSTS(), csp: '', x_frame_options: '', referrer_policy: '', permissions_policy: '', coop: '', corp: '' })],
  conn_limit: [whole(0, 10000), 0], mtls: [mtls, () => ({ enabled: false, mode: 'require', ca_pem: '' })],
  api_security: [openapi.apiSecurity({ header, methods, pathRegex: expression(2000) }), openapi.EMPTY],
  dlp: [dlp, () => ({ enabled: false, mode: 'monitor', detectors: NO_DETECTORS() })], body_limit: [bodyLimit], crs_allowed_methods: [methods], upload_check: [uploadCheck],
};
// Settings only the Coraza engine knows.
const CORAZA_ONLY = ['aliases', 'rate_rules', 'origin_options', 'health_check', 'body_limit', 'crs_allowed_methods', 'upload_check'];

module.exports = { CORAZA_ONLY, DOMAIN, FIELDS };
