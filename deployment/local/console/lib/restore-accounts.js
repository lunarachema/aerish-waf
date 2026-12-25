'use strict';
// Accounts from a backup. The rules that keep people in and strangers out:
//   - the administrator who restores keeps their own account exactly as it is;
//   - 2-step sign-in is never switched off, and a password never disappears;
//   - an account that arrives without a password (or without its 2-step secret) is
//     created disabled, so nobody can sign in with less than before. A lost 2-step
//     secret stays marked (enabled without a secret), so the person has to set it up again;
//   - the emergency account from the server's environment is never removed: removing it
//     would bring back the password in the .env file;
//   - at least one administrator with a password must remain.
const { CONSOLE_PASSWORD, CONSOLE_USER } = require('./config');
const { fail } = require('./fail');
const { isOn } = require('./mfa');

const NAME = /^[^\s/\\\u0000-\u001f\u007f]{1,128}$/;
const RESERVED = ['__proto__', 'constructor', 'prototype'];
const ROLES = ['admin', 'operator', 'viewer'];
const has = (o, k) => Object.prototype.hasOwnProperty.call(o, k);
const canSignIn = (name, u) => !!(u.pass_hash && u.pass_salt) || (!!u.env_bootstrap && name === CONSOLE_USER && !!CONSOLE_PASSWORD);
const administrators = (users) => Object.keys(users).filter((n) => users[n].role === 'admin' && !users[n].disabled && !users[n].source && canSignIn(n, users[n]));

function merged(mine, theirs, name, report) {
  const settings = { role: theirs.role, disabled: !!theirs.disabled };
  // Without a password in the backup only the role and the on/off switch are taken over.
  const next = theirs.pass_hash ? { ...theirs, ...settings } : { ...mine, ...settings };
  if (isOn(mine) && !isOn(next)) next.mfa = mine.mfa;
  else if (next.mfa && next.mfa.enabled && !next.mfa.secret) report.need_mfa.push(name);
  return next;
}
function created(theirs, name, report, now) {
  const mfaLost = !!(theirs.mfa && theirs.mfa.enabled && !theirs.mfa.secret);
  const external = !!theirs.source && !theirs.pass_hash; // signs in through LDAP or OIDC
  if (!mfaLost && (external || canSignIn(name, theirs))) return theirs;
  if (!external && !canSignIn(name, theirs)) report.need_password.push(name);
  if (mfaLost) report.need_mfa.push(name);
  return { ...theirs, disabled: true, updated_at: now };
}

// current, incoming: { users: { name: record } }. actor: name of the signed-in administrator,
// or null for an API token. Returns { next, report }; throws when nobody could sign in afterwards.
function planAccounts(current, incoming, { mode, actor }) {
  const report = { added: [], changed: [], unchanged: 0, removed: [], kept: [], need_password: [], need_mfa: [] };
  const now = new Date().toISOString();
  const users = {};
  for (const [name, raw] of Object.entries(incoming.users)) {
    if (!NAME.test(name) || RESERVED.includes(name) || !ROLES.includes(raw.role)) {
      throw fail(400, 'This backup contains an account that cannot be used here.', null, { field: 'bundle', code: 'bad_backup', errors: [{ field: 'accounts', error: String(name).slice(0, 60) }] });
    }
    const mine = has(current.users, name) ? current.users[name] : null;
    if (mine && name === actor) continue; // added below, unchanged
    const theirs = JSON.parse(JSON.stringify(raw));
    delete theirs.secrets_redacted; // marker of version 1 files
    // This flag means "the password in this server's .env"; only our own emergency account may have it.
    if (name !== CONSOLE_USER) delete theirs.env_bootstrap;
    users[name] = mine ? merged(mine, theirs, name, report) : created(theirs, name, report, now);
    if (!mine) report.added.push(name);
    else if (JSON.stringify(users[name]) === JSON.stringify(mine)) report.unchanged += 1;
    else report.changed.push(name);
  }
  for (const [name, mine] of Object.entries(current.users)) {
    if (has(users, name)) continue;
    if (mode === 'merge' && name !== actor) { users[name] = mine; report.unchanged += 1; continue; }
    if (name === actor || name === CONSOLE_USER) { users[name] = mine; report.kept.push(name); } else report.removed.push(name);
  }
  if (!administrators(users).length && administrators(current.users).length) {
    throw fail(409, 'After this restore no administrator could sign in, so nothing was changed. Sign in with your own account and try again.', null, { code: 'would_lock_out' });
  }
  return { next: { ...current, users }, report };
}

module.exports = { administrators, planAccounts };
