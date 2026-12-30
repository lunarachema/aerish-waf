'use strict';
// ---------------------------------------------------------------------------
// Signing in and out (everything reachable without a session).
//
//   POST /login          user + password            -> session, or the code step
//   POST /login          totp (+ signed cookie)     -> session
//   GET  /auth/sso/...   OpenID Connect             -> session, or the code step
//   POST /logout
//
// Every way in ends in finish(), so the second step, the limits and the audit entry
// cannot be avoided by choosing another way in. What a person still has to do (new
// password, turn on the second step) is decided with every request, see auth.sessionCtx.
// ---------------------------------------------------------------------------
const crypto = require('crypto');
const accounts = require('./accounts');
const auth = require('./auth');
const ldap = require('./ldap');
const limits = require('./login-limits');
const mfa = require('./mfa');
const oidc = require('./oidc');
const pages = require('./pages');
const passwords = require('./passwords');
const { auditLog } = require('./audit');
const { clientIp } = require('./client-address');
const { CONSOLE_PASSWORD } = require('./config');
const { parseCookies, parseForm, readBody, redirect, safeEq, sendHtml } = require('./http');

const MFA_COOKIE = 'aerish_mfa';
const SSO_COOKIE = 'aerish_sso';
const DEVICE_COOKIE = 'aerish_device';
const MFA_STEP_MS = 5 * 60 * 1000;
const SSO_STEP_MS = 10 * 60 * 1000;
const NO_ACCESS = 'Your account has no access here. Ask an administrator.';
const DEVICE_MS = 180 * 24 * 60 * 60 * 1000;

function showLogin(req, res, status, opts = {}) {
  return sendHtml(res, status, pages.renderLogin(req, { sso: oidc.enabled(), ...opts }), pages.PAGE_HEADERS);
}
// Only same-origin paths are followed after sign-in.
function safeNext(next) {
  const v = String(next || '');
  return /^\/(?![/\\])[A-Za-z0-9/_%.?=&:+~-]*$/.test(v) ? v : '/';
}

// A browser that signed in to this account before is counted on its own (login-limits.js).
function deviceOf(req, user) {
  const c = auth.unseal('device', parseCookies(req)[DEVICE_COOKIE]);
  return c && c.u === String(user || '').trim().toLowerCase() ? c.d : null;
}
const attemptOf = (req, user) => limits.begin({ ip: clientIp(req), user, device: deviceOf(req, user) });
// The typed name goes into the trail only when it is an account. People sometimes type
// their password into the name field.
const nameFor = (user) => (accounts.getUser(user) ? String(user) : 'unknown name');
const failure = (req, user, result, detail) => auditLog(req, 'auth.login', { actor: nameFor(user), result, detail, anonymous: true });

function locked(req, res, ms, opts) {
  res.setHeader('Retry-After', String(Math.ceil(ms / 1000)));
  return showLogin(req, res, 429, { ...opts, error: 'Too many failed attempts. Try again in {minutes} minutes.', params: { minutes: Math.max(1, Math.ceil(ms / 60000)) } });
}

// What is only noted beside a sign-in must not stop it: with a full disk somebody has to be
// able to sign in and see what is wrong.
function note(user, fn) {
  try { accounts.updateUser(user, fn); } catch (e) { console.error('[aerish-console] The sign-in could not be noted in the account: ' + e.message); }
}

function finish(req, res, { user, via, next, method }) {
  const u = accounts.getUser(user);
  if (!u || u.disabled) return showLogin(req, res, 403, { next, error: 'This account is disabled. Ask an administrator.' });
  note(user, (r) => { r.last_login_at = accounts.nowIso(); r.last_login_ip = clientIp(req); });
  auth.startSession(req, res, user, via);
  const known = deviceOf(req, user) || crypto.randomUUID();
  auth.addCookies(res, auth.cookie(req, MFA_COOKIE, '', 0), auth.cookie(req, SSO_COOKIE, '', 0),
    auth.cookie(req, DEVICE_COOKIE, auth.seal('device', { d: known, u: user.toLowerCase() }, DEVICE_MS), DEVICE_MS));
  auditLog(req, 'auth.login', { actor: user, detail: 'via=' + via + ' role=' + u.role + (method ? ' second_step=' + method : '') });
  res.writeHead(303, { Location: safeNext(next) });
  return res.end();
}
function askCode(req, res, { user, via, next, status, error }) {
  auth.addCookies(res, auth.cookie(req, MFA_COOKIE, auth.seal('mfa', { u: user, v: via, x: next || '' }, MFA_STEP_MS), MFA_STEP_MS));
  return showLogin(req, res, status || 200, { step: 'code', user, next, error });
}
// First step done (password, directory or identity provider).
function firstStepDone(req, res, { user, via, next, totp }) {
  if (!mfa.isOn(accounts.getUser(user))) return finish(req, res, { user, via, next });
  return totp ? checkCode(req, res, { user, via, next, totp }) : askCode(req, res, { user, via, next });
}
function checkCode(req, res, { user, via, next, totp }) {
  const attempt = attemptOf(req, user);
  if (!attempt.ok) { failure(req, user, 'locked', 'second step'); return locked(req, res, attempt.wait, { user, next }); }
  let r = { ok: false };
  try { accounts.updateUser(user, (u) => { r = mfa.useCode(u, totp); }); } catch (e) {
    if (r.method === 'recovery') throw e; // it would work again after a restart
    console.error('[aerish-console] The use of a code could not be saved: ' + e.message);
  }
  if (r.ok) { attempt.success(); return finish(req, res, { user, via, next, method: r.method }); }
  const wait = attempt.failed();
  failure(req, user, 'mfa_fail', r.reason === 'used' ? 'code was used before' : null);
  if (wait) return locked(req, res, wait, { user, next });
  const error = r.reason === 'used' ? 'That code was already used. Wait for the next one in your app, or use another recovery code.' : 'That code is not correct. Try the newest code, or use a recovery code.';
  return askCode(req, res, { user, via, next, status: 401, error });
}

// Local account first, so the emergency administrator still works while the directory is
// down. Returns { user, via }, { error } or null.
async function checkPassword(req, name, password) {
  const u = accounts.getUser(name);
  const local = u && !u.source && !u.disabled ? u : null;
  const right = await passwords.verifyPassword(local, password, local && local.env_bootstrap ? CONSOLE_PASSWORD : '');
  if (right) {
    if (passwords.needsRehash(local)) {
      const fresh = await passwords.hashPassword(password);
      note(name, (r) => { if (r.pass_hash === local.pass_hash) Object.assign(r, fresh); });
    }
    return { user: name, via: 'password' };
  }
  if (!ldap.enabled()) return null;
  const r = await ldap.authenticate(name, password);
  if (!r.ok) { if (r.problem) console.warn('[aerish-console] directory sign-in: ' + r.problem); return null; }
  return external(req, { ...r, via: 'ldap' });
}
function external(req, person) {
  const acc = accounts.externalAccount(person);
  if (!acc.error) return { user: acc.user, via: person.via };
  auditLog(req, 'auth.login', { actor: 'unknown name', result: 'fail', detail: 'via=' + person.via + ' ' + acc.reason, anonymous: true });
  return acc;
}

async function postLogin(req, res) {
  const form = parseForm(await readBody(req, 64 * 1024));
  const next = form.next || '';
  // Second step: only the code is posted; who it is for comes from the signed cookie.
  if (form.password === undefined && form.totp !== undefined) {
    const p = auth.unseal('mfa', parseCookies(req)[MFA_COOKIE]);
    if (!p) return showLogin(req, res, 401, { next, error: 'The sign-in took too long. Start again.' });
    return checkCode(req, res, { user: p.u, via: p.v, next: p.x || next, totp: form.totp });
  }
  const name = String(form.user || '').trim().slice(0, 128);
  const opts = { user: name, next };
  const attempt = attemptOf(req, name);
  if (!attempt.ok) { failure(req, name, 'locked'); return locked(req, res, attempt.wait, opts); }
  let r;
  try { r = await checkPassword(req, name, String(form.password || '').slice(0, 1024)); } catch (e) { attempt.partial(); throw e; }
  if (!r) {
    const wait = attempt.failed();
    failure(req, name, 'fail');
    return wait ? locked(req, res, wait, opts) : showLogin(req, res, 401, { ...opts, error: 'The username or password is not correct.' });
  }
  if (r.error) { attempt.partial(); return showLogin(req, res, 403, { ...opts, error: r.error }); }
  // Knowing the password must not reset the count of wrong codes.
  if (mfa.isOn(accounts.getUser(r.user))) attempt.partial(); else attempt.success();
  return firstStepDone(req, res, { ...r, next, totp: form.totp });
}

async function startSso(req, res, next) {
  if (!oidc.enabled()) return showLogin(req, res, 404, { error: 'Signing in with an office account is not set up.' });
  const b = await oidc.begin();
  if (!b.ok) {
    console.warn('[aerish-console] office sign-in: ' + b.problem);
    return showLogin(req, res, 502, { error: 'The office sign-in service does not answer. Try again later or use a local account.' });
  }
  auth.addCookies(res, auth.cookie(req, SSO_COOKIE, auth.seal('sso', { st: b.state, no: b.nonce, cv: b.verifier, x: safeNext(next) }, SSO_STEP_MS), SSO_STEP_MS));
  return redirect(res, b.url);
}
async function finishSso(req, res, query) {
  const saved = auth.unseal('sso', parseCookies(req)[SSO_COOKIE]);
  if (!saved || !safeEq(String(query.get('state') || ''), saved.st)) return showLogin(req, res, 400, { error: 'The sign-in took too long. Start again.' });
  auth.addCookies(res, auth.cookie(req, SSO_COOKIE, '', 0));
  const r = await oidc.finish({ code: query.get('code'), error: query.get('error'), nonce: saved.no, verifier: saved.cv });
  if (!r.ok) {
    console.warn('[aerish-console] office sign-in refused: ' + r.problem);
    auditLog(req, 'auth.login', { actor: 'unknown name', result: 'fail', detail: 'via=oidc ' + r.problem, anonymous: true });
    if (r.outside) return showLogin(req, res, 403, { error: NO_ACCESS });
    return showLogin(req, res, 401, { error: 'The office sign-in was refused. Ask your administrator to check the settings.' });
  }
  const acc = external(req, { ...r, via: 'oidc' });
  if (acc.error) return showLogin(req, res, 403, { error: acc.error });
  return firstStepDone(req, res, { ...acc, next: saved.x });
}

function signOut(req, res) {
  const user = auth.endSession(req, res);
  if (user) auditLog(req, 'auth.logout', { actor: user });
  res.writeHead(303, { Location: '/login' });
  return res.end();
}

// Returns true when the request was one of ours.
async function handleAuthRoutes(req, res, url) {
  const get = req.method === 'GET' || req.method === 'HEAD';
  switch (url.pathname) {
    case '/login':
      if (req.method === 'POST') await postLogin(req, res);
      else if (get) showLogin(req, res, 200, { next: url.searchParams.get('next') || '' });
      else return false;
      return true;
    // Only by POST: a link or picture on another page must not sign anybody out.
    case '/logout': if (req.method === 'POST') signOut(req, res); else if (get) redirect(res, '/'); else return false; return true;
    case '/auth/sso/login': if (!get) return false; await startSso(req, res, url.searchParams.get('next')); return true;
    case '/auth/sso/callback': if (!get) return false; await finishSso(req, res, url.searchParams); return true;
    default: return false;
  }
}

module.exports = { handleAuthRoutes, safeNext };
