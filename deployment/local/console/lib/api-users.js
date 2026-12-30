'use strict';
// Accounts (administrators only).
//   GET /api/users          POST /api/users { username, password, role, must_change? }
//   PUT /api/users/:name { role?, disabled?, password?, must_change?, reset_mfa?, unlock? }
//   DELETE /api/users/:name
const accounts = require('./accounts');
const approval = require('./approval');
const mfa = require('./mfa');
const limits = require('./login-limits');
const passwords = require('./passwords');
const sessions = require('./sessions');
const { auditLog } = require('./audit');
const { CONSOLE_USER } = require('./config');
const { fail } = require('./fail');
const { readJson, sendJson } = require('./http');

const NAME = /^[a-z0-9][a-z0-9._-]{1,31}$/i;
const flag = (v, field) => { if (typeof v !== 'boolean') throw fail(400, 'Choose on or off.', null, { field }); return v; };
const checkRole = (v) => { if (!accounts.roleValid(v)) throw fail(400, 'Choose a role: admin, operator or viewer.', null, { field: 'role' }); return v; };

function answer(res, status = 200, extra) {
  const users = accounts.listUsers().map((u) => ({ ...u, locked_minutes: Math.ceil(limits.accountWait(u.username) / 60000) }));
  return sendJson(res, status, { ok: true, users, ...extra });
}

async function create(req, res, ctx) {
  const b = await readJson(req);
  const name = String(b.username || '').trim();
  if (!NAME.test(name)) throw fail(400, 'Use 2 to 32 letters, digits, dots, dashes or underscores, and start with a letter or digit.', null, { field: 'username' });
  const role = checkRole(b.role === undefined ? 'viewer' : b.role);
  const must = b.must_change === undefined ? false : flag(b.must_change, 'must_change');
  passwords.checkNewPassword(b.password, { username: name });
  const hash = await passwords.hashPassword(b.password);
  accounts.updateUsers((users) => {
    if (accounts.similarName(users, name)) throw fail(409, 'There is already an account named {name}.', { name: accounts.similarName(users, name) }, { code: 'duplicate', field: 'username' });
    users[name] = { role, disabled: false, mfa: { enabled: false, secret: null }, ...hash, ...(must ? { must_change: true } : {}), created_at: accounts.nowIso(), updated_at: accounts.nowIso() };
    accounts.giveSignIn(users[name], approval.personOf(ctx));
  });
  auditLog(req, 'user.create', { actor: ctx.user, target: name, detail: 'role=' + role });
  if (role === 'admin') approval.administratorGiven(name, ctx.user);
  return answer(res, 201);
}

async function update(req, res, ctx, name) {
  const b = await readJson(req);
  const self = name === ctx.user; const done = [];
  const u = accounts.getUser(name);
  if (b.role !== undefined) checkRole(b.role);
  for (const f of ['disabled', 'must_change', 'reset_mfa', 'unlock']) if (b[f] !== undefined) flag(b[f], f);
  if (b.disabled && self) throw fail(409, 'You cannot turn off your own account.', null, { code: 'own_account', field: 'disabled' });
  if (b.password !== undefined && self) throw fail(409, 'Change your own password on the page Account security.', null, { code: 'own_account', field: 'password' });
  let hash = null;
  if (b.password !== undefined) {
    if (u.source) throw fail(409, 'This person signs in with an office account. The password is changed there.', null, { code: 'external_account', field: 'password' });
    passwords.checkNewPassword(b.password, { username: name });
    hash = await passwords.hashPassword(b.password);
  }
  let administrator = false; // of whom somebody else decided the role or the sign-in just now
  accounts.updateUsers((users) => {
    const r = users[name]; const before = r && r.role;
    if (!r) throw fail(404, 'This account does not exist.', null, { code: 'not_found' });
    if (b.role !== undefined && b.role !== r.role) { done.push('role ' + r.role + ' -> ' + b.role); accounts.giveRole(r, b.role); r.role_by = 'admin'; }
    if (b.disabled !== undefined && b.disabled !== !!r.disabled) { r.disabled = b.disabled; done.push(b.disabled ? 'turned off' : 'turned on'); }
    if (hash) { Object.assign(r, hash); delete r.env_bootstrap; done.push('new password'); }
    if (b.must_change !== undefined && !r.source) { if (b.must_change) r.must_change = true; else delete r.must_change; if (b.must_change) done.push('must choose a new password'); }
    if (b.reset_mfa) { mfa.turnOff(r); done.push('second step removed'); }
    if (hash || (b.reset_mfa && !self)) accounts.giveSignIn(r, approval.personOf(ctx));
    administrator = r.role === 'admin' && !self && (r.role !== before || !!hash || !!b.reset_mfa);
    accounts.keepAnAdmin(users);
    r.updated_at = accounts.nowIso();
  });
  if (b.unlock) { limits.unlock(name); done.push('may sign in again'); }
  if (hash || b.disabled || b.reset_mfa) sessions.endAll(name, self ? ctx.jti : undefined);
  if (!done.length) return answer(res);
  auditLog(req, 'user.update', { actor: ctx.user, target: name, detail: done.join(', ') });
  if (administrator) approval.administratorGiven(name, ctx.user);
  return answer(res);
}

function remove(req, res, ctx, name) {
  if (name === ctx.user) throw fail(409, 'You cannot delete your own account.', null, { code: 'own_account' });
  if (name === CONSOLE_USER) throw fail(409, 'This is the account from CONSOLE_USER, the way back in after an emergency. You can turn it off instead.', null, { code: 'protected' });
  accounts.updateUsers((users) => { delete users[name]; accounts.keepAnAdmin(users); });
  sessions.endAll(name);
  auditLog(req, 'user.delete', { actor: ctx.user, target: name });
  return answer(res);
}

async function handleUsersApi(req, res, pathname, method, ctx) {
  if (pathname === '/api/users') {
    if (method === 'GET') return answer(res, 200, { roles: accounts.ROLES, me: ctx.user, password_policy: passwords.getPolicy() });
    if (method === 'POST') return create(req, res, ctx);
  }
  const m = pathname.match(/^\/api\/users\/([^/]+)$/);
  if (!m) throw fail(404, 'Unknown address.', null, { code: 'not_found' });
  let name = m[1]; try { name = decodeURIComponent(name); } catch (_) { /* no such account */ }
  if (!accounts.getUser(name)) throw fail(404, 'This account does not exist.', null, { code: 'not_found' });
  if (method === 'PUT' || method === 'PATCH') return update(req, res, ctx, name);
  if (method === 'DELETE') return remove(req, res, ctx, name);
  throw fail(405, 'This address does not support that method.', null, { code: 'method' });
}

module.exports = { handleUsersApi };
