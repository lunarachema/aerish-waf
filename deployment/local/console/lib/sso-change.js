'use strict';
// ---------------------------------------------------------------------------
// After the settings of the office sign-in have changed, on their page or by a restore. Whoever
// points them at a directory of their own can sign in there as anybody, so while changes need a
// second administrator this counts like a new password for everybody who comes from there: the
// alert goes out and their sessions end (who may still approve what: lib/approval.js).
// The audit log names the old and the new address, whether approval is on or not.
// ---------------------------------------------------------------------------
const accounts = require('./accounts');
const approval = require('./approval');
const sessions = require('./sessions');
const { auditLog } = require('./audit');

// Without a password or a key in the address.
const plain = (v) => String(v).replace(/\/\/[^/?#]*@/, '//').replace(/\?.*$/, '?...').slice(0, 200) || '-';
const words = (v) => (typeof v === 'string' ? plain(v) : JSON.stringify(v).slice(0, 200));

// changes: [{ part: 'oidc'|'ldap', field, before, after }] of what decides who gets in; config: as it is now.
function ssoChanged(changes, config, { req, ctx, noted }) {
  auditLog(req, 'sso.config.update', { actor: ctx.user, detail: ['oidc=' + config.oidc.enabled + ' ldap=' + config.ldap.enabled].concat(changes.filter((c) => c.field !== 'enabled').map((c) => c.part + '.' + c.field + ' ' + words(c.before) + ' -> ' + words(c.after))).join(', ') });
  if (!noted) return;
  for (const part of new Set(changes.map((c) => c.part))) {
    for (const u of accounts.listUsers()) if (u.source === part) sessions.endAll(u.username, ctx.jti);
    if (config[part].enabled) approval.officeSignInGiven(part, plain(part === 'oidc' ? config.oidc.issuer : config.ldap.url), ctx.user);
  }
}

module.exports = { ssoChanged };
