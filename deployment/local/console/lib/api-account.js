'use strict';
// ---------------------------------------------------------------------------
// The signed-in person's own account. Never for API tokens (lib/api.js).
//   GET    /api/account                      POST /api/account/password { current, new }
//   GET    /api/account/sessions             DELETE /api/account/sessions/:jti
//   POST   /api/account/sessions/revoke-others
//   GET    /api/mfa/status                   POST /api/mfa/setup | enable { code }
//   POST   /api/mfa/disable { code } | recovery-codes { code }
// ---------------------------------------------------------------------------
const accounts = require('./accounts');
const limits = require('./login-limits');
const mfa = require('./mfa');
const passwords = require('./passwords');
const sessions = require('./sessions');
const { auditLog } = require('./audit');
const { clientIp } = require('./client-address');
const { CONSOLE_PASSWORD, LOGIN_LOCKOUT_MS, LOGIN_MAX_FAILS, SESSION_TTL_HOURS } = require('./config');
const { fail } = require('./fail');
const { readJson, sendJson } = require('./http');
const { getSettings } = require('./settings');

// Guessing from an open session is limited too, but never locks the person's sign-in.
function attempt(req, ctx) {
  const a = limits.begin({ ip: clientIp(req), user: ctx.user, device: 'session-' + ctx.jti });
  if (!a.ok) throw fail(429, 'Too many failed attempts. Try again in {minutes} minutes.', { minutes: Math.max(1, Math.ceil(a.wait / 60000)) }, { code: 'locked' });
  return a;
}

async function changePassword(req, res, ctx) {
  const b = await readJson(req);
  const u = accounts.getUser(ctx.user);
  if (u.source) throw fail(409, 'You sign in with an office account. Change the password there.', null, { code: 'external_account' });
  const a = attempt(req, ctx);
  if (!(await passwords.verifyPassword(u, b.current, u.env_bootstrap ? CONSOLE_PASSWORD : ''))) {
    a.failed();
    auditLog(req, 'account.password', { actor: ctx.user, result: 'fail', detail: 'current password was wrong' });
    throw fail(403, 'The current password is not correct.', null, { code: 'wrong_password', field: 'current' });
  }
  a.success();
  passwords.checkNewPassword(b.new, { username: ctx.user, field: 'new' });
  if (b.new === b.current) throw fail(400, 'Choose a password you do not use yet.', null, { field: 'new' });
  const hash = await passwords.hashPassword(b.new);
  accounts.updateUser(ctx.user, (r) => { Object.assign(r, hash); delete r.env_bootstrap; delete r.must_change; accounts.ownSignIn(r); });
  const ended = sessions.endAll(ctx.user, ctx.jti);
  auditLog(req, 'account.password', { actor: ctx.user, detail: 'other sessions ended: ' + ended });
  return sendJson(res, 200, { ok: true, sessions_ended: ended });
}

function handleSessions(req, res, pathname, method, ctx) {
  if (method === 'GET' && pathname === '/api/account/sessions') return sendJson(res, 200, { ok: true, sessions: sessions.list(ctx.user).map((s) => ({ ...s, current: s.jti === ctx.jti })), current_jti: ctx.jti });
  if (method === 'POST' && pathname === '/api/account/sessions/revoke-others') {
    const n = sessions.endAll(ctx.user, ctx.jti);
    auditLog(req, 'session.revoke_others', { actor: ctx.user, detail: 'ended ' + n });
    return sendJson(res, 200, { ok: true, revoked: n });
  }
  const m = pathname.match(/^\/api\/account\/sessions\/([\w-]+)$/);
  if (method !== 'DELETE' || !m || sessions.owner(m[1]) !== ctx.user) throw fail(404, 'This session has already ended.', null, { code: 'not_found' });
  sessions.end(m[1]);
  auditLog(req, 'session.revoke', { actor: ctx.user, target: ctx.user });
  return sendJson(res, 200, { ok: true });
}

// Uses up the code in the body, or throws.
async function needCode(req, ctx, action) {
  const { code } = await readJson(req);
  if (!mfa.isOn(accounts.getUser(ctx.user))) throw fail(409, 'The second sign-in step is not turned on yet.', null, { code: 'mfa_off' });
  const a = attempt(req, ctx);
  const r = accounts.updateUser(ctx.user, (u) => mfa.useCode(u, code));
  if (r.ok) return a.success();
  a.failed();
  auditLog(req, action, { actor: ctx.user, result: 'fail', detail: 'wrong code' });
  throw fail(400, r.reason === 'used' ? 'That code was already used. Wait for the next one in your app, or use another recovery code.' : 'That code is not correct. Try the newest code, or use a recovery code.', null, { field: 'code', code: 'wrong_code' });
}

async function handleMfa(req, res, action, method, ctx) {
  const u = accounts.getUser(ctx.user);
  if (method === 'GET' && action === 'status') {
    return sendJson(res, 200, {
      ok: true, enabled: mfa.isOn(u), user: ctx.user, role: ctx.role, required: getSettings().require_mfa, recovery_codes_remaining: mfa.recoveryLeft(u),
      session_ttl_hours: SESSION_TTL_HOURS, idle_minutes: getSettings().session.idle_minutes, login_lockout: { max_fails: LOGIN_MAX_FAILS, lockout_minutes: Math.round(LOGIN_LOCKOUT_MS / 60000) },
    });
  }
  if (method !== 'POST') throw fail(404, 'Unknown address.', null, { code: 'not_found' });
  if (action === 'setup') {
    if (mfa.isOn(u)) throw fail(409, 'The second sign-in step is already on. Turn it off first to use another app.', null, { code: 'mfa_on' });
    const secret = accounts.updateUser(ctx.user, (r) => mfa.begin(r));
    return sendJson(res, 200, { ok: true, secret, otpauth: mfa.otpauthUri(secret, ctx.user) });
  }
  if (action === 'enable') {
    const { code } = await readJson(req);
    if (mfa.isOn(accounts.getUser(ctx.user))) throw fail(409, 'The second sign-in step is already on. Turn it off first to use another app.', null, { code: 'mfa_on' });
    if (!mfa.pending(accounts.getUser(ctx.user))) throw fail(409, 'This took too long. Start again and scan the new picture.', null, { code: 'mfa_expired' });
    const a = attempt(req, ctx);
    const codes = accounts.updateUser(ctx.user, (r) => {
      const fresh = mfa.confirm(r, code) || false; if (fresh && r.source) accounts.ownSignIn(r); // there is no password of their own to choose
      return fresh;
    });
    if (!codes) { a.failed(); throw fail(400, 'That code does not fit. Check that the time on your phone is right, then type the newest code.', null, { field: 'code', code: 'wrong_code' }); }
    a.success();
    auditLog(req, 'mfa.enable', { actor: ctx.user });
    return sendJson(res, 200, { ok: true, enabled: true, recovery_codes: codes });
  }
  if (action === 'disable') {
    if (!mfa.isOn(u)) return sendJson(res, 200, { ok: true, enabled: false });
    if (getSettings().require_mfa) throw fail(409, 'Your organisation requires the second sign-in step. An administrator can reset it when you have a new phone.', null, { code: 'mfa_required' });
    await needCode(req, ctx, 'mfa.disable');
    accounts.updateUser(ctx.user, (r) => { mfa.turnOff(r); });
    auditLog(req, 'mfa.disable', { actor: ctx.user });
    return sendJson(res, 200, { ok: true, enabled: false });
  }
  if (action === 'recovery-codes') {
    await needCode(req, ctx, 'mfa.recovery_codes');
    const codes = accounts.updateUser(ctx.user, (r) => mfa.newRecoveryCodes(r.mfa));
    auditLog(req, 'mfa.recovery_codes', { actor: ctx.user });
    return sendJson(res, 200, { ok: true, recovery_codes: codes });
  }
  throw fail(404, 'Unknown address.', null, { code: 'not_found' });
}

async function handleAccountApi(req, res, pathname, method, ctx) {
  if (pathname.startsWith('/api/mfa/')) return handleMfa(req, res, pathname.slice('/api/mfa/'.length), method, ctx);
  if (pathname.startsWith('/api/account/sessions')) return handleSessions(req, res, pathname, method, ctx);
  if (method === 'POST' && pathname === '/api/account/password') return changePassword(req, res, ctx);
  if (method === 'GET' && pathname === '/api/account') {
    return sendJson(res, 200, { ok: true, must: ctx.must, password_policy: passwords.getPolicy(), account: accounts.publicUser(ctx.user, accounts.getUser(ctx.user)) });
  }
  throw fail(404, 'Unknown address.', null, { code: 'not_found' });
}

module.exports = { handleAccountApi };
