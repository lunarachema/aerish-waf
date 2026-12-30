'use strict';
// ---------------------------------------------------------------------------
// Accounts and roles (console-auth.json).
//
//   { version: 2, users: { "<name>": {
//       role, disabled, source: undefined (local) | 'ldap' | 'oidc', external_id, role_by,
//       pass_algo, pass_cost, pass_salt, pass_hash, must_change, env_bootstrap,
//       mfa: {...} (lib/mfa.js), created_at, updated_at, last_login_at, last_login_ip,
//       sign_in_given: { by, at } } } }
//
// Reading and writing are synchronous on purpose: one updateUsers() call is one step
// that nothing can interleave with. Hash passwords before the call, never inside.
// A damaged file stops sign-in with a clear error; it is never read as "no accounts",
// because that would bring back the first administrator without its second factor.
// ---------------------------------------------------------------------------
const { AUTH_STORE, CONSOLE_USER } = require('./config');
const { HttpError } = require('./http');
const { readJson, writeJson } = require('./json-store');
const mfa = require('./mfa');

const ROLES = ['admin', 'operator', 'viewer'];
const RANK = { viewer: 1, operator: 2, admin: 3 };
const NEEDS = { read: 1, write: 2, admin: 3 };
const roleValid = (r) => ROLES.includes(r);
const can = (role, perm) => (RANK[role] || 0) >= (NEEDS[perm] || 9);

const nowIso = () => new Date().toISOString();
const own = (o, k) => Object.prototype.hasOwnProperty.call(o, k);
const isObject = (v) => !!v && typeof v === 'object' && !Array.isArray(v);

function firstAdmin() {
  return { role: 'admin', env_bootstrap: true, disabled: false, mfa: { enabled: false, secret: null }, created_at: nowIso(), updated_at: nowIso() };
}
// Also converts the first file format (one administrator, { mfa, pending_secret }).
function loadAuthConfig() {
  const cfg = readJson(AUTH_STORE, {}, { check: isObject });
  const before = isObject(cfg.users) && own(cfg.users, CONSOLE_USER);
  if (!isObject(cfg.users)) {
    const admin = firstAdmin();
    if (isObject(cfg.mfa)) admin.mfa = cfg.mfa;
    delete cfg.mfa; delete cfg.pending_secret;
    cfg.users = { [CONSOLE_USER]: admin }; cfg.version = 2;
  }
  // The name in CONSOLE_USER always exists, so an installation can be recovered by
  // choosing a new name there. That is also why this account cannot be deleted.
  if (!own(cfg.users, CONSOLE_USER)) cfg.users[CONSOLE_USER] = firstAdmin();
  if (!before) saveAuthConfig(cfg);
  return cfg;
}
function saveAuthConfig(cfg) { return writeJson(AUTH_STORE, cfg, { secret: true }); }

// fn(users, cfg) changes the records in place; an exception saves nothing.
function updateUsers(fn) {
  const cfg = loadAuthConfig();
  const out = fn(cfg.users, cfg);
  saveAuthConfig(cfg);
  return out;
}
// Change one account. Returns what fn returns, or null when the account is gone.
function updateUser(name, fn) {
  const cfg = loadAuthConfig();
  if (!own(cfg.users, name)) return null;
  const out = fn(cfg.users[name]);
  cfg.users[name].updated_at = nowIso();
  saveAuthConfig(cfg);
  return out === undefined ? cfg.users[name] : out;
}
function getUser(name) {
  const { users } = loadAuthConfig();
  return own(users, String(name)) ? users[String(name)] : null;
}
// "Siti" and "siti" would look like one person in every list and log.
function similarName(users, name) {
  const key = String(name).normalize('NFKC').toLowerCase();
  return Object.keys(users).find((n) => n.normalize('NFKC').toLowerCase() === key) || '';
}

// Administrators who can still sign in when the directory or office sign-in is down.
const isLocalAdmin = (u) => u.role === 'admin' && !u.disabled && !u.source;
const localAdmins = (users) => Object.values(users).filter(isLocalAdmin).length;
const adminCount = () => localAdmins(loadAuthConfig().users);
// Call inside updateUsers() after the change was made to the records.
function keepAnAdmin(users) {
  if (localAdmins(users) < 1) throw new HttpError(409, 'This is the last administrator with a local password. Make another one first.', { code: 'last_admin' });
}

// Since when the person is an administrator. admin_since is only there when the role was given
// later than the account was made.
function giveRole(u, role) {
  if (role === 'admin' && u.role !== 'admin') u.admin_since = nowIso();
  if (role !== 'admin') delete u.admin_since;
  u.role = role;
}
const adminSince = (name) => { const u = getUser(name); return (u && Date.parse(u.admin_since || u.created_at)) || 0; };

// Whoever gives somebody a password, or takes the second step away, could sign in as that person.
// That counts until the person has chosen a password of their own; when it was stays known.
function giveSignIn(u, by) { u.sign_in_given = { by, at: nowIso() }; }
function ownSignIn(u) { if (u.sign_in_given) delete u.sign_in_given.by; }

function publicUser(name, u) {
  return {
    username: name, role: roleValid(u.role) ? u.role : 'viewer', source: u.source || 'local', disabled: !!u.disabled,
    mfa_enabled: mfa.isOn(u), must_change: !!u.must_change, env_managed: !!u.env_bootstrap && !u.pass_hash, protected: name === CONSOLE_USER,
    created_at: u.created_at || null, last_login_at: u.last_login_at || null, last_login_ip: u.last_login_ip || null,
  };
}
function listUsers() {
  const { users } = loadAuthConfig();
  return Object.keys(users).sort().map((name) => publicUser(name, users[name]));
}

// ---- People from a directory or an identity provider ---------------------------
// person: { via: 'ldap'|'oidc', id (stable, from the provider), name, role, mapped }.
// role 'none': no group of this person opens the Console. Only a role that an administrator
// gave by hand still does; without one nothing is stored about the person.
// The provider's id decides who it is. A name alone never does: names can be changed
// or chosen at the provider, and must not open somebody else's account here.
// Returns { user } or { error, reason }.
function externalAccount(person) {
  const name = String(person.name || '').normalize('NFKC').trim().toLowerCase();
  if (!/^[a-z0-9][a-z0-9._@+-]{0,127}$/.test(name)) return { error: 'Your office account has a name that cannot be used here. Ask an administrator.', reason: 'unusable name' };
  const cfg = loadAuthConfig();
  const id = String(person.id || '');
  const byId = id && Object.keys(cfg.users).find((n) => cfg.users[n].source === person.via && cfg.users[n].external_id === id);
  const key = byId || similarName(cfg.users, name) || name;
  const known = own(cfg.users, key) ? cfg.users[key] : null;
  if (known && (known.source !== person.via || (known.external_id && known.external_id !== id))) {
    return { error: 'This name already belongs to another account. Ask an administrator to rename one of them.', reason: 'name belongs to another account' };
  }
  if (person.role === 'none' && !(known && known.role_by === 'admin' && roleValid(known.role))) return { error: 'Your account has no access here. Ask an administrator.', reason: 'no role' };
  if (known && known.disabled) return { error: 'This account is disabled. Ask an administrator.', reason: 'account disabled' };
  const u = known || { mfa: { enabled: false, secret: null }, created_at: nowIso(), disabled: false, source: person.via };
  if (id) u.external_id = id;
  // A group decides the role when one matches. Otherwise a role an administrator gave
  // by hand stays, and a role that came from a group the person has left is gone.
  if (person.mapped || u.role_by !== 'admin' || !roleValid(u.role)) { giveRole(u, roleValid(person.role) ? person.role : 'viewer'); u.role_by = person.mapped ? 'group' : 'default'; }
  u.updated_at = nowIso();
  cfg.users[key] = u;
  saveAuthConfig(cfg);
  return { user: key };
}

module.exports = {
  ROLES, adminCount, adminSince, can, externalAccount, getUser, giveRole, giveSignIn, isObject, keepAnAdmin, listUsers, loadAuthConfig, nowIso, own, ownSignIn,
  publicUser, roleValid, saveAuthConfig, similarName, updateUser, updateUsers,
};
