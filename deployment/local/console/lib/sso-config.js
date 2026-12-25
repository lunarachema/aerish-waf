'use strict';
// ---------------------------------------------------------------------------
// Settings for signing in with an office account (sso-config.json, secret):
//   oidc  OpenID Connect: Microsoft Entra ID, Google Workspace, Keycloak ...
//   ldap  directory: Active Directory, OpenLDAP
// Values missing in the file come from the environment.
// ---------------------------------------------------------------------------
const path = require('path');
const { URL } = require('url');
const { roleValid } = require('./accounts');
const { STORE } = require('./config');
const { fail } = require('./fail');
const { jsonStore } = require('./json-store');

const isObject = (v) => !!v && typeof v === 'object' && !Array.isArray(v);
const store = jsonStore(process.env.SSO_STORE || path.join(path.dirname(STORE), 'sso-config.json'), {}, { secret: true, check: isObject });

const env = (name, fallback = '') => String(process.env[name] || fallback).trim();
const on = (name) => /^(1|true|yes|on)$/i.test(env(name));
const role = (v) => (roleValid(v) ? v : 'viewer');
const fromEnv = () => ({
  oidc: {
    enabled: on('OIDC_ENABLED'), issuer: env('OIDC_ISSUER'), client_id: env('OIDC_CLIENT_ID'), client_secret: env('OIDC_CLIENT_SECRET'),
    redirect_uri: env('OIDC_REDIRECT_URI'), scopes: env('OIDC_SCOPES', 'openid email profile'), role_claim: env('OIDC_ROLE_CLAIM', 'groups'), role_map: {}, default_role: role(env('OIDC_DEFAULT_ROLE')),
  },
  ldap: {
    enabled: on('LDAP_ENABLED'), url: env('LDAP_URL'), bind_dn_template: env('LDAP_BIND_DN_TEMPLATE'), base_dn: env('LDAP_BASE_DN'), start_tls: on('LDAP_START_TLS'),
    tls_reject_unauthorized: !/^(0|false|no|off)$/i.test(env('LDAP_TLS_REJECT_UNAUTHORIZED', 'true')), role_attribute: env('LDAP_ROLE_ATTRIBUTE', 'memberOf'), role_map: {}, default_role: role(env('LDAP_DEFAULT_ROLE')),
  },
});
function getSso() {
  const base = fromEnv(); const saved = store.read();
  for (const part of ['oidc', 'ldap']) for (const k of Object.keys(base[part])) if (isObject(saved[part]) && typeof saved[part][k] === typeof base[part][k]) base[part][k] = saved[part][k];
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
function webAddress(s, field) {
  let u; try { u = new URL(s); } catch (_) { u = null; }
  if (!u || !['https:', 'http:'].includes(u.protocol) || !u.hostname || u.username) throw fail(400, 'Enter a full web address that starts with https:// or http://.', null, { field });
}
function directoryAddress(s, field) {
  let u; try { u = new URL(s); } catch (_) { u = null; }
  if (!u || !['ldap:', 'ldaps:'].includes(u.protocol) || !u.hostname) throw fail(400, 'Enter the address of the directory server, for example ldaps://dc1.example.local.', null, { field });
}
const flag = (v, field) => { if (typeof v !== 'boolean') throw fail(400, 'Choose on or off.', null, { field }); return v; };
const aRole = (v, field) => { if (!roleValid(v)) throw fail(400, 'Choose a role: admin, operator or viewer.', null, { field }); return v; };
const roleMap = (v, field) => {
  if (!isObject(v) || Object.keys(v).length > 200) throw fail(400, 'Send the groups with the role of each, at most 200.', null, { field });
  return Object.fromEntries(Object.entries(v).map(([group, r]) => [group.trim().slice(0, 500), aRole(r, field)]).filter(([g]) => g));
};
const CHECKS = {
  oidc: { enabled: flag, issuer: text(500, webAddress), client_id: text(500), client_secret: text(2000), redirect_uri: text(500, webAddress), scopes: text(500), role_claim: text(200), role_map: roleMap, default_role: aRole },
  ldap: {
    enabled: flag, url: text(500, directoryAddress), base_dn: text(1000), start_tls: flag, tls_reject_unauthorized: flag, role_attribute: text(200), role_map: roleMap, default_role: aRole,
    bind_dn_template: text(1000, (s, field) => { if (!s.includes('%s')) throw fail(400, 'Write %s where the user name belongs, for example uid=%s,ou=people,dc=example,dc=com.', null, { field }); }),
  },
};

// Only the fields sent change. An empty or masked secret keeps the stored one. Refused as
// a whole when one field is wrong.
async function saveSso(patch) {
  const next = getSso();
  for (const [part, values] of Object.entries(patch)) {
    if (!CHECKS[part] || !isObject(values)) throw fail(400, 'This setting does not exist.', null, { field: part });
    for (const [k, v] of Object.entries(values)) {
      if (k === 'client_secret_set') continue;
      if (!Object.prototype.hasOwnProperty.call(CHECKS[part], k)) throw fail(400, 'This setting does not exist.', null, { field: part + '.' + k });
      if (k === 'client_secret' && (v === '' || v === '********')) continue;
      next[part][k] = CHECKS[part][k](v, part + '.' + k);
    }
  }
  const needed = { oidc: ['issuer', 'client_id', 'redirect_uri'], ldap: ['url', 'bind_dn_template'] };
  for (const part of ['oidc', 'ldap']) for (const k of needed[part]) if (next[part].enabled && !next[part][k]) throw fail(400, 'Fill in this field before you turn the sign-in on.', null, { field: part + '.' + k });
  await store.update((v) => { Object.assign(v, next); });
  return warningsOf(next);
}
function warningsOf({ oidc, ldap }) {
  const out = [];
  if (oidc.enabled && /^http:/i.test(oidc.issuer)) out.push({ code: 'oidc_plain', field: 'oidc.issuer', message: 'The connection to the office sign-in service is not encrypted. Use https:// outside a test.' });
  if (ldap.enabled && /^ldap:/i.test(ldap.url) && !ldap.start_tls) out.push({ code: 'ldap_plain', field: 'ldap.url', message: 'Passwords travel to the directory without encryption. Use ldaps:// or turn on StartTLS.' });
  if (ldap.enabled && !ldap.tls_reject_unauthorized) out.push({ code: 'ldap_unchecked', field: 'ldap.tls_reject_unauthorized', message: 'The certificate of the directory server is not checked. Somebody in between could read passwords.' });
  return out;
}

// { role, mapped } from group names. The strongest matching role counts. Nothing matches:
// the default role, which is viewer unless an administrator chose another.
function roleFrom(groups, { role_map: map, default_role: fallback }, same = (a, b) => a === b) {
  const rank = { viewer: 1, operator: 2, admin: 3 };
  const hits = [].concat(groups === undefined || groups === null ? [] : groups).flatMap((g) => Object.entries(map).filter(([k]) => same(k, String(g))).map(([, r]) => r)).filter(roleValid);
  if (!hits.length) return { role: role(fallback), mapped: false };
  return { role: hits.sort((a, b) => rank[b] - rank[a])[0], mapped: true };
}

module.exports = { getSso, publicSso, roleFrom, saveSso, warningsOf };
