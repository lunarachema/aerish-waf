'use strict';
// ---------------------------------------------------------------------------
// What a backup contains. One row per file on the data volume.
//
// ADDING A STORE to the Console? Add a row here (or its name to NOT_NEEDED). Until then
// every backup lists the file under `not_included`, and test/backup.test.js fails.
//
//   id        name of the section in the backup file
//   plain     what a backup without a passphrase holds:
//             'all'      nothing in it is secret
//             'redacted' the settings, with every secret emptied (lib/redact.js)
//             'none'     left out completely
//   also      more field names that are secret in this store
//   secret    file mode 0600
//   check     is this what the store looks like? (false = the backup is refused)
//   keep      'server': an absent section never removes what the server has
// Sites, history, accounts and certificates have rules of their own: lib/restore.js.
// ---------------------------------------------------------------------------
const fs = require('fs');
const path = require('path');
const { BAN_STORE } = require('./bans');
const { AUTH_STORE, GLOBAL_BLOCKLIST_FILE, REVISIONS_STORE, STORE } = require('./config');
const { normalizeIpOrCidr } = require('./net');

const DATA = path.dirname(STORE);
const at = (name) => path.join(DATA, name);
const isObject = (v) => !!v && typeof v === 'object' && !Array.isArray(v);
const isAddressList = (v) => Array.isArray(v) && v.every((x) => typeof x === 'string' && normalizeIpOrCidr(x));

const STORES = [
  { id: 'sites', title: 'Sites and their protection settings', file: STORE, plain: 'all', check: Array.isArray },
  { id: 'revisions', title: 'History of every site', file: REVISIONS_STORE, plain: 'all', secret: true, check: (v) => isObject(v) && Object.values(v).every(Array.isArray) },
  { id: 'accounts', title: 'Accounts', file: AUTH_STORE, plain: 'redacted', secret: true, check: (v) => isObject(v) && isObject(v.users) && Object.values(v.users).every(isObject) },
  { id: 'blocklist', title: 'Blocked addresses', file: GLOBAL_BLOCKLIST_FILE, plain: 'all', check: isAddressList },
  { id: 'blocklist_meta', title: 'Notes on blocked addresses', file: at('blocklist-meta.json'), plain: 'all', check: isObject },
  { id: 'bans', title: 'Temporary bans', file: BAN_STORE, plain: 'all', check: (v) => isObject(v) && isObject(v.bans) },
  { id: 'settings', title: 'General settings', file: at('settings.json'), plain: 'all', check: isObject },
  { id: 'alerts', title: 'Notification settings', file: process.env.ALERT_STORE || at('alert-config.json'), plain: 'redacted', secret: true, also: ['webhook_url', 'url', 'headers'], check: isObject },
  { id: 'sso', title: 'Office sign-in settings', file: process.env.SSO_STORE || at('sso-config.json'), plain: 'redacted', secret: true, check: isObject },
  { id: 'forwarding', title: 'Log forwarding settings', file: at('forwarding.json'), plain: 'redacted', secret: true, also: ['key'], check: isObject },
  { id: 'tokens', title: 'API tokens', file: at('api-tokens.json'), plain: 'none', secret: true, check: (v) => isObject(v) && Object.values(v).every(isObject) },
  { id: 'tv_links', title: 'Wall screen links', file: at('tv-links.json'), plain: 'none', secret: true, check: (v) => isObject(v) && Object.values(v).every(isObject) },
  { id: 'password_policy', title: 'Password rules', file: at('password-policy.json'), plain: 'all', keep: 'server', check: isObject },
  { id: 'console_access', title: 'Addresses that may open the Console', file: at('console-access.json'), plain: 'all', keep: 'server', check: (v) => isObject(v) && isAddressList(v.ip_allowlist || []) },
  { id: 'license', title: 'Licence', file: at('license.json'), plain: 'none', secret: true, keep: 'server', check: isObject },
];

// Not in a backup: made again, fetched again, or true for this server only.
const NOT_NEEDED = new Set([
  'sessions.json', 'engine-settings.json', 'sites.candidate.json', 'console-secret',
  'tor-exit-nodes.json', 'datacenter-cidrs.json', 'threat-intel-cache.json', 'geo',
  'certificates.json', 'lego', 'renew-now', 'removed-certs', // the state of requests, not the certificates
  'login-limits.json', 'account-resets', 'forwarding-position.json', 'alert-state.json', 'event-summary', 'selftests.json',
  'changes.json', 'audit.log', 'audit.log.1', 'audit-anchor.json', // a trail belongs to the server it was written on
  'backups', 'gateway-logs-dropped.json', 'console.lock',
]);
const ARCHIVE = /^audit-.*\.log$/;
const LEFTOVER = /\.(bak|tmp|failed)$/;

// Files on the data volume that nobody has classified above.
function unknownFiles() {
  const known = new Set(STORES.map((s) => path.resolve(s.file)));
  let names;
  try { names = fs.readdirSync(DATA); } catch (_) { return []; }
  return names.filter((n) => !LEFTOVER.test(n) && !NOT_NEEDED.has(n) && !ARCHIVE.test(n) && !known.has(path.resolve(at(n)))).sort();
}

const store = (id) => STORES.find((s) => s.id === id);

module.exports = { DATA, STORES, store, unknownFiles };
