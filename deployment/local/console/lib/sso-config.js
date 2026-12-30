'use strict';
// ---------------------------------------------------------------------------
// Settings for signing in with an office account (sso-config.json, secret):
//   oidc  OpenID Connect: Microsoft Entra ID, Google Workspace, Keycloak ...
//   ldap  directory: Active Directory, OpenLDAP
// Values missing in the file come from the environment.
//
// default_role: what people get whose groups are not in role_map. 'none' = they stay
// outside, which is what a sign-in that is set up now starts with. Before that existed
// everybody became a viewer, and a sign-in that is on without a stored choice still
// works like that.
//
// given: { oidc|ldap: { field: { by: [names], at } } } says who set what decides who gets in, while
// changes need a second administrator (lib/approval.js). It is never shown and never taken from a backup.
// ---------------------------------------------------------------------------
const path = require('path');
const { URL } = require('url');
const { isDeepStrictEqual } = require('util');
const { roleValid } = require('./accounts');
const { refusal } = require('./cloud-addresses');
const { STORE } = require('./config');
const { fail } = require('./fail');
const { jsonStore } = require('./json-store');
const { sameServer } = require('./net');

const isObject = (v) => !!v && typeof v === 'object' && !Array.isArray(v);
const store = jsonStore(process.env.SSO_STORE || path.join(path.dirname(STORE), 'sso-config.json'), {}, { secret: true, check: isObject });

const env = (name, fallback = '') => String(process.env[name] || fallback).trim();
const on = (name) => /^(1|true|yes|on)$/i.test(env(name));
const NO_ROLE = 'none';
const roleOrNone = (v) => v === NO_ROLE || roleValid(v);
const words = (v) => v.split(/[\s,]+/).filter(Boolean);
const fromEnv = () => ({
  oidc: {
    enabled: on('OIDC_ENABLED'), issuer: env('OIDC_ISSUER'), client_id: env('OIDC_CLIENT_ID'), client_secret: env('OIDC_CLIENT_SECRET'),
    redirect_uri: env('OIDC_REDIRECT_URI'), scopes: env('OIDC_SCOPES', 'openid email profile'), role_claim: env('OIDC_ROLE_CLAIM', 'groups'), role_map: {}, default_role: env('OIDC_DEFAULT_ROLE'),
    allowed_domains: words(env('OIDC_ALLOWED_DOMAINS').toLowerCase()),
  },
  ldap: {
    enabled: on('LDAP_ENABLED'), url: env('LDAP_URL'), bind_dn_template: env('LDAP_BIND_DN_TEMPLATE'), base_dn: env('LDAP_BASE_DN'), start_tls: on('LDAP_START_TLS'),
    tls_reject_unauthorized: !/^(0|false|no|off)$/i.test(env('LDAP_TLS_REJECT_UNAUTHORIZED', 'true')), role_attribute: env('LDAP_ROLE_ATTRIBUTE', 'memberOf'), role_map: {}, default_role: env('LDAP_DEFAULT_ROLE'),
  },
});
function getSso(saved = store.read()) {
  const base = fromEnv();
  for (const [part, address] of [['oidc', 'issuer'], ['ldap', 'url']]) {
    const b = base[part]; const s = isObject(saved[part]) ? saved[part] : {};
    for (const k of Object.keys(b)) if (typeof s[k] === typeof b[k] && Array.isArray(s[k]) === Array.isArray(b[k])) b[k] = s[k];
    // Older versions stored 'viewer' for the part nobody had set up as well.
    if (!roleOrNone(b.default_role) || (!saved.version && !b.enabled && !b[address])) b.default_role = b.enabled ? 'viewer' : NO_ROLE;
  }
  return base;
}
// For answers: the secret never leaves, only whether there is one.
function publicSso() {
  const c = getSso();
  return { oidc: { ...c.oidc, client_secret: '', client_secret_set: !!c.oidc.client_secret }, ldap: c.ldap };
}

const text = (max, wanted) => (v, field) => {
  if (typeof v !== 'string' || v.length > max || /[\u0000-\u001f\u007f]/.test(v)) throw fail(400, 'Enter a text of at most {max} characters.', { max }, { field });
  const s = v.trim();
  if (s && wanted) wanted(s, field);
  return s;
};
function notCloud(u, field) { if (refusal(u.hostname)) throw fail(400, 'This address belongs to this server or to its cloud provider and cannot be used here.', null, { field }); }
function webAddress(s, field) {
  let u; try { u = new URL(s); } catch (_) { u = null; }
  if (!u || !['https:', 'http:'].includes(u.protocol) || !u.hostname || u.username) throw fail(400, 'Enter a full web address that starts with https:// or http://.', null, { field });
  notCloud(u, field);
}
function directoryAddress(s, field) {
  let u; try { u = new URL(s); } catch (_) { u = null; }
  if (!u || !['ldap:', 'ldaps:'].includes(u.protocol) || !u.hostname) throw fail(400, 'Enter the address of the directory server, for example ldaps://dc1.example.local.', null, { field });
  notCloud(u, field);
}
const flag = (v, field) => { if (typeof v !== 'boolean') throw fail(400, 'Choose on or off.', null, { field }); return v; };
const defaultRole = (v, field) => { if (!roleOrNone(v)) throw fail(400, 'Choose a role: admin, operator or viewer, or none for no access.', null, { field }); return v; };
const DOMAIN = /^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/;
const domains = (v, field) => {
  const all = typeof v === 'string' ? words(v) : v;
  if (!Array.isArray(all) || all.length > 100 || all.some((x) => typeof x !== 'string' || !DOMAIN.test(x.trim().toLowerCase().replace(/^@/, '')))) throw fail(400, 'Enter the part of the e-mail address after the @ sign, for example example.com. At most 100.', null, { field });
  return [...new Set(all.map((x) => x.trim().toLowerCase().replace(/^@/, '')))];
};
const aRole = (v, field) => { if (!roleValid(v)) throw fail(400, 'Choose a role: admin, operator or viewer.', null, { field }); return v; };
const roleMap = (v, field) => {
  if (!isObject(v) || Object.keys(v).length > 200) throw fail(400, 'Send the groups with the role of each, at most 200.', null, { field });
  return Object.fromEntries(Object.entries(v).map(([group, r]) => [group.trim().slice(0, 500), aRole(r, field)]).filter(([g]) => g));
};
const CHECKS = {
  oidc: { enabled: flag, issuer: text(500, webAddress), client_id: text(500), client_secret: text(2000), redirect_uri: text(500, webAddress), scopes: text(500), role_claim: text(200), role_map: roleMap, default_role: defaultRole, allowed_domains: domains },
  ldap: {
    enabled: flag, url: text(500, directoryAddress), base_dn: text(1000), start_tls: flag, tls_reject_unauthorized: flag, role_attribute: text(200), role_map: roleMap, default_role: defaultRole,
    bind_dn_template: text(1000, (s, field) => { if (!s.includes('%s')) throw fail(400, 'Write %s where the user name belongs, for example uid=%s,ou=people,dc=example,dc=com.', null, { field }); }),
  },
};

// What decides who gets in, and as whom. Turning a sign-in off lets nobody in.
const TRUSTED = {
  oidc: ['enabled', 'issuer', 'client_id', 'role_claim', 'role_map', 'default_role', 'allowed_domains'],
  ldap: ['enabled', 'url', 'bind_dn_template', 'base_dn', 'start_tls', 'tls_reject_unauthorized', 'role_attribute', 'role_map', 'default_role'],
};
// by: everybody who may be behind this change, or null while one person may do everything. sent(part, field):
// was it entered? Whoever saves a value that somebody else had set answers for it from then on.
// Returns { given, changes }.
function noteGiven(before, next, old, { by, sent }) {
  const given = {}; const changes = []; const at = new Date().toISOString();
  for (const [part, fields] of Object.entries(TRUSTED)) {
    const marks = { ...(isObject(old) && isObject(old[part]) ? old[part] : {}) };
    for (const field of fields) {
      const [a, b] = [before[part][field], next[part][field]]; const changed = !isDeepStrictEqual(a, b) && !(field === 'enabled' && !b);
      if (changed) changes.push({ part, field, before: a, after: b });
      if (!by) { if (changed || sent(part, field)) delete marks[field]; } else if (changed) marks[field] = { by, at }; else if (marks[field] && sent(part, field)) marks[field] = { ...marks[field], by };
    }
    if (Object.keys(marks).length) given[part] = marks;
  }
  return { given, changes };
}
// Who could sign in as anybody from there, and since when: { by: [names], at }.
function givenOf(part) {
  const { given } = store.read(); const marks = Object.values((isObject(given) && isObject(given[part]) && given[part]) || {}).filter(isObject);
  return { by: [...new Set(marks.flatMap((m) => (Array.isArray(m.by) ? m.by : [])))], at: marks.map((m) => String(m.at || '')).sort().at(-1) || null };
}
// The same for the file of a restore: saved is there now, next comes from the backup, whose own marks say nothing.
function noteRestored(saved, next, by) {
  const { given: _, ...file } = next; const { given, changes } = noteGiven(getSso(saved || {}), getSso(file), (saved || {}).given, { by, sent: () => false });
  return { next: Object.keys(given).length ? { ...file, given } : file, changes };
}

// Only the fields sent change. An empty or masked secret keeps the stored one. Refused as
// a whole when one field is wrong.
async function saveSso(patch, by = null) {
  let changes; let next;
  // All of it on the file as it is once it is our turn: what somebody else has just put right must not come back.
  await store.update((v) => {
    const before = getSso(v); next = changed(getSso(v), patch);
    const noted = noteGiven(before, next, v.given, { by, sent: (part, field) => isObject(patch[part]) && Object.hasOwn(patch[part], field) }); changes = noted.changes;
    Object.assign(v, next, { version: 2 }); if (Object.keys(noted.given).length) v.given = noted.given; else delete v.given;
  });
  return { warnings: warningsOf(next), changes };
}
function changed(next, patch) {
  const { issuer, client_secret: secret } = next.oidc;
  for (const [part, values] of Object.entries(patch)) {
    if (!Object.hasOwn(CHECKS, part) || !isObject(values)) throw fail(400, 'This setting does not exist.', null, { field: part });
    for (const [k, v] of Object.entries(values)) {
      if (k === 'client_secret_set') continue;
      if (!Object.prototype.hasOwnProperty.call(CHECKS[part], k)) throw fail(400, 'This setting does not exist.', null, { field: part + '.' + k });
      if (k === 'client_secret' && (v === '' || v === '********')) continue;
      next[part][k] = CHECKS[part][k](v, part + '.' + k);
    }
  }
  // The secret must not follow to another server: whoever may change this page could point it
  // at a server of their own and read it there. Without an address it is of no use.
  if (secret && next.oidc.client_secret === secret && issuer && !sameServer(issuer, next.oidc.issuer) && (patch.oidc.client_secret || '') !== secret) {
    if (next.oidc.issuer) throw fail(400, 'The address of the sign-in service has changed. Enter the client secret again.', null, { field: 'oidc.client_secret' });
    next.oidc.client_secret = '';
  }
  const needed = { oidc: ['issuer', 'client_id', 'redirect_uri'], ldap: ['url', 'bind_dn_template'] };
  for (const part of ['oidc', 'ldap']) for (const k of needed[part]) if (next[part].enabled && !next[part][k]) throw fail(400, 'Fill in this field before you turn the sign-in on.', null, { field: part + '.' + k });
  return next;
}
function warningsOf({ oidc, ldap }) {
  const out = [];
  if (oidc.enabled && /^http:/i.test(oidc.issuer)) out.push({ code: 'oidc_plain', field: 'oidc.issuer', message: 'The connection to the office sign-in service is not encrypted. Use https:// outside a test.' });
  if (ldap.enabled && /^ldap:/i.test(ldap.url) && !ldap.start_tls) out.push({ code: 'ldap_plain', field: 'ldap.url', message: 'Passwords travel to the directory without encryption. Use ldaps:// or turn on StartTLS.' });
  if (ldap.enabled && !ldap.tls_reject_unauthorized) out.push({ code: 'ldap_unchecked', field: 'ldap.tls_reject_unauthorized', message: 'The certificate of the directory server is not checked. Somebody in between could read passwords.' });
  for (const [part, c] of [['oidc', oidc], ['ldap', ldap]]) {
    const field = part + '.default_role';
    if (!c.enabled) continue;
    if (c.default_role === NO_ROLE) { if (!Object.keys(c.role_map).length) out.push({ code: part + '_nobody', field, message: 'Nobody can sign in this way yet. Add a group and its role.' }); } else if (part === 'ldap' || !c.allowed_domains.length) out.push({ code: part + '_everybody', field, message: 'Everybody who has an account there can sign in here and see all sites and events. Add the groups that may, and choose "No access" for everybody else.' });
  }
  return out;
}

// { role, mapped } from group names. The strongest matching role counts. Nothing matches:
// the default role, which can be 'none'.
function roleFrom(groups, { role_map: map, default_role: fallback }, same = (a, b) => a === b) {
  const rank = { viewer: 1, operator: 2, admin: 3 };
  const hits = [].concat(groups === undefined || groups === null ? [] : groups).flatMap((g) => Object.entries(map).filter(([k]) => same(k, String(g))).map(([, r]) => r)).filter(roleValid);
  if (!hits.length) return { role: fallback, mapped: false };
  return { role: hits.sort((a, b) => rank[b] - rank[a])[0], mapped: true };
}

module.exports = { NO_ROLE, TRUSTED, getSso, givenOf, noteRestored, publicSso, roleFrom, saveSso, warningsOf };
