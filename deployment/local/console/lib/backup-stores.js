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
//   hide      instead of lib/redact.js: (value) => { value, removed }
//   secret    file mode 0600
//   check     is this what the store looks like? (false = the backup is refused)
//   keep      'server': an absent section never removes what the server has
// Sites, history (a folder, lib/revisions.js), accounts and certificates have rules of their own: lib/restore.js.
// ---------------------------------------------------------------------------
const fs = require('fs');
const path = require('path');
const { emptiedAddresses } = require('./address-keys');
const { BAN_STORE } = require('./bans');
const { AUTH_STORE, GLOBAL_BLOCKLIST_FILE, STORE } = require('./config');
const { normalizeIpOrCidr } = require('./net');
const history = require('./revisions');
const { emptied } = require('./routes');

const DATA = path.dirname(STORE);
const at = (name) => path.join(DATA, name);
const isObject = (v) => !!v && typeof v === 'object' && !Array.isArray(v);
const isAddressList = (v) => Array.isArray(v) && v.every((x) => typeof x === 'string' && normalizeIpOrCidr(x));

// The settings of a site hold two kinds of secrets: the password hashes of its paths and keys in
// addresses. Emptying by name would also hit the description of an API that has a field "password".
function hideSites(sites, at = (i) => '[' + i + ']') {
  const { value, removed } = emptied(sites, at);
  return { value: value.map((s, i) => { const r = emptiedAddresses(s); removed.push(...r.removed.map((p) => at(i) + '.' + p)); return r.value; }), removed };
}
function hideHistory(all) {
  const removed = [];
  const value = Object.fromEntries(Object.entries(all).map(([id, list]) => {
    const r = hideSites(list.map((x) => x && x.snapshot), (i) => id + '[' + i + '].snapshot'); removed.push(...r.removed);
    return [id, r.removed.length ? list.map((x, i) => (x ? { ...x, snapshot: r.value[i] } : x)) : list];
  }));
  return { value, removed };
}

const STORES = [
  { id: 'sites', title: 'Sites and their protection settings', file: STORE, plain: 'redacted', hide: hideSites, engine: true, check: Array.isArray },
  { id: 'revisions', title: 'History of every site', file: history.DIR, plain: 'redacted', hide: hideHistory, secret: true, check: (v) => isObject(v) && Object.values(v).every(Array.isArray) },
  { id: 'accounts', title: 'Accounts', file: AUTH_STORE, plain: 'redacted', secret: true, check: (v) => isObject(v) && isObject(v.users) && Object.values(v.users).every(isObject) },
  { id: 'blocklist', title: 'Blocked addresses', file: GLOBAL_BLOCKLIST_FILE, plain: 'all', check: isAddressList },
  { id: 'blocklist_meta', title: 'Notes on blocked addresses', file: at('blocklist-meta.json'), plain: 'all', check: isObject },
  { id: 'bans', title: 'Temporary bans', file: BAN_STORE, plain: 'all', check: (v) => isObject(v) && isObject(v.bans) },
  { id: 'settings', title: 'General settings', file: at('settings.json'), plain: 'all', check: isObject },
  { id: 'alerts', title: 'Notification settings', file: process.env.ALERT_STORE || at('alert-config.json'), plain: 'redacted', secret: true, also: ['webhook_url', 'url', 'headers'], check: isObject },
  { id: 'sso', title: 'Office sign-in settings', file: process.env.SSO_STORE || at('sso-config.json'), plain: 'redacted', secret: true, check: isObject },
  { id: 'forwarding', title: 'Log forwarding settings', file: at('forwarding.json'), plain: 'redacted', secret: true, also: ['key'], check: isObject },
  { id: 'backup_target', title: 'Storage for backups outside this server', file: at('backup-target.json'), plain: 'redacted', secret: true, keep: 'server', check: isObject },
  { id: 'acme_dns', title: 'DNS provider for certificates', file: at('acme-dns.json'), plain: 'redacted', secret: true, keep: 'server', also: ['values'], check: isObject },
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
  'backups', 'backup-target-state.json', 'gateway-logs-dropped.json', 'console.lock',
]);
const ARCHIVE = /^audit-.*\.log$/;
const LEFTOVER = /\.(bak|tmp|failed|migrated)$/;

// Files on the data volume that nobody has classified above.
function unknownFiles() {
  const known = new Set(STORES.map((s) => path.resolve(s.file)));
  let names;
  try { names = fs.readdirSync(DATA); } catch (_) { return []; }
  return names.filter((n) => !LEFTOVER.test(n) && !NOT_NEEDED.has(n) && !ARCHIVE.test(n) && !known.has(path.resolve(at(n)))).sort();
}

const store = (id) => STORES.find((s) => s.id === id);

module.exports = { DATA, STORES, store, unknownFiles };
