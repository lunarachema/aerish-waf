'use strict';
// ---------------------------------------------------------------------------
// The way back in for somebody who can open a shell on the server:
//
//   node server.js --reset-password <username> [--reset-mfa]
//
// The command does not touch the accounts. A running Console keeps sessions, sign-in
// limits and the end of the audit trail in memory, and two writers would overwrite each
// other. It leaves a request in <data>/account-resets/, and the Console carries it out
// before its next request, or when it starts. So the printed password works at once.
//
// A request holds the hash of the password, never the password. Whoever can write to this
// folder can also write console-auth.json, so it gives nobody new rights.
// ---------------------------------------------------------------------------
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const accounts = require('./accounts');
const limits = require('./login-limits');
const mfa = require('./mfa');
const passwords = require('./passwords');
const sessions = require('./sessions');
const { auditLog } = require('./audit');
const { AUTH_STORE, CONSOLE_USER, STORE } = require('./config');
const { readJson, writeJson } = require('./json-store');

const DIR = path.join(path.dirname(STORE), 'account-resets');

// ---- The command: runs in a process of its own and only reads the accounts -------
function problemWith(name) {
  if (!name || name.startsWith('--')) return 'Write the account after the option: node server.js --reset-password <username>';
  const { users } = readJson(AUTH_STORE, {}, { check: accounts.isObject });
  const known = accounts.isObject(users) && accounts.own(users, name) ? users[name] : null;
  // Before the very first start there is no file yet, but this account will exist.
  if (!known) return name === CONSOLE_USER ? '' : 'There is no account named "' + name + '".';
  if (known.source) return 'This person signs in with an office account. The password is changed there.';
  if (known.disabled) return 'This account is turned off. Reset the password of another administrator and turn it on in the Console.'; // log-only: shown in the terminal
  return '';
}
// Prints the new password on stdout and nothing else. Returns the exit code.
function resetCommand(args) {
  try {
    const name = args[args.indexOf('--reset-password') + 1];
    const problem = problemWith(name);
    if (problem) { console.error(problem); return 1; }
    const password = passwords.randomPassword();
    const request = { user: name, hash: passwords.hashPasswordSync(password), reset_mfa: args.includes('--reset-mfa'), requested_at: new Date().toISOString() };
    fs.mkdirSync(DIR, { recursive: true, mode: 0o700 });
    writeJson(path.join(DIR, Date.now() + '-' + crypto.randomBytes(4).toString('hex') + '.json'), request, { secret: true });
    console.log(password);
    return 0;
  } catch (e) { console.error('The password was not changed: ' + e.message); return 1; }
}

// ---- The Console carries it out ---------------------------------------------------
function carryOut(r) {
  const u = accounts.getUser(r.user);
  if (!u || u.source || !r.hash || !r.hash.pass_hash) return auditLog(null, 'user.reset_password', { actor: 'server', target: r.user, result: 'error', detail: 'the account changed in the meantime' });
  accounts.updateUser(r.user, (user) => {
    Object.assign(user, r.hash, { must_change: true });
    delete user.env_bootstrap;
    if (r.reset_mfa) mfa.turnOff(user);
  });
  sessions.endAll(r.user);
  limits.unlock(r.user);
  return auditLog(null, 'user.reset_password', { actor: 'server', target: r.user, detail: 'on the server at ' + r.requested_at + (r.reset_mfa ? ', second step removed' : '') });
}
// Called before every request, so it must cost almost nothing when there is no reset.
function applyResets() {
  let names;
  try { names = fs.readdirSync(DIR).filter((f) => f.endsWith('.json')).sort(); } catch (_) { return; }
  for (const f of names) {
    const file = path.join(DIR, f);
    try { carryOut(JSON.parse(fs.readFileSync(file, 'utf8'))); fs.unlinkSync(file); } catch (e) {
      console.error('[aerish-console] a password reset from the server could not be carried out: ' + e.message);
      try { fs.renameSync(file, file + '.failed'); } catch (_) { /* reported above; tried again with the next request */ }
    }
  }
}

module.exports = { applyResets, resetCommand };
