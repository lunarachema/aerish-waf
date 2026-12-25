'use strict';
// ---------------------------------------------------------------------------
// The support file: one JSON text with what somebody needs to help, and nothing that
// opens anything. Two nets keep secrets out:
//   1. settings pass through redact(), which empties fields by their name;
//   2. every secret this installation knows is searched in the finished text and
//      replaced, wherever it got to (an error message, a rule).
// No visitor addresses, no account names, no audit entries, no request contents.
// With maskNames, host names and server addresses become site-1.example, server-1.example.
// ---------------------------------------------------------------------------
const os = require('os');
const { collect } = require('./backup-file');
const { store } = require('./backup-stores');
const backups = require('./backups');
const { listCertificates } = require('./certs');
const { WAF_ENGINE } = require('./config');
const { engineStatus } = require('./engine-client');
const { feedState } = require('./feeds');
const forwarding = require('./forwarding');
const { licenseStatus } = require('./license');
const { recentErrors } = require('./recent-errors');
const { redact } = require('./redact');
const { VERSION } = require('./version');

const PARTS = [
  { id: 'versions', title: 'Versions of the Console, the server and the WAF engine' },
  { id: 'engines', title: 'State of every WAF engine and its last error' },
  { id: 'sites', title: 'Sites and their protection settings' },
  { id: 'settings', title: 'General, notification, sign-in and log forwarding settings, without passwords and keys' },
  { id: 'accounts', title: 'Number of accounts per role, without names' },
  { id: 'certificates', title: 'Certificates: names, issuer and expiry date, without private keys' },
  { id: 'jobs', title: 'State of backups, address lists, log forwarding and the licence' },
  { id: 'errors', title: 'The last warnings and errors of the Console' },
];
const LEFT_OUT = ['Passwords, keys and access tokens', 'Private keys of certificates', 'Names of accounts and the audit log', 'Addresses and requests of visitors'];
// Settings from the environment whose values are harmless and often the cause.
const ENV = ['WAF_ENGINE', 'WAF_REPLICAS', 'ACME_ENABLED', 'ACME_DIRECTORY', 'THREAT_INTEL_ENFORCE', 'COOKIE_SECURE', 'ALLOW_PRIVATE_ORIGINS', 'SESSION_TTL_HOURS', 'CONSOLE_LANG', 'TZ'];
const SECRET_ENV = /SECRET|PASS|TOKEN|KEY|CREDENTIAL/i;

// The value of a rule about a header or cookie can be a shared password.
const withoutRuleValues = (site) => (Array.isArray(site.custom_rules)
  ? { ...site, custom_rules: site.custom_rules.map((r) => (/header|cookie/i.test(String(r && r.field)) ? { ...r, value: '[removed]' } : r)) } : site);
function countAccounts(users) {
  const all = Object.values(users || {}); const count = (f) => all.filter(f).length;
  return {
    total: all.length, admin: count((u) => u.role === 'admin'), operator: count((u) => u.role === 'operator'), viewer: count((u) => u.role === 'viewer'),
    disabled: count((u) => u.disabled), second_step: count((u) => u.mfa && u.mfa.enabled), office_sign_in: count((u) => u.source),
  };
}

// What counts as secret in this store besides the usual names (lib/backup-stores.js).
const namesIn = (id) => ({ also: (store(id) || {}).also });
function knownSecrets(data) {
  const found = Object.entries(process.env).filter(([k, v]) => SECRET_ENV.test(k) && v).map(([, v]) => v);
  for (const [id, v] of Object.entries(data)) found.push(...redact(v, namesIn(id)).secrets);
  // Shorter texts would tear holes into ordinary words.
  return [...new Set(found)].filter((s) => s.length >= 6).sort((a, b) => b.length - a.length);
}
const inJson = (s) => JSON.stringify(s).slice(1, -1);
function replaceAll(text, pairs) {
  if (!pairs.length) return text;
  const to = new Map(pairs);
  const any = new RegExp(pairs.map(([from]) => from.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')).join('|'), 'g');
  return text.replace(any, (hit) => to.get(hit));
}
function masks(sites) {
  const out = new Map(); const add = (name, alias) => { if (name && !out.has(name)) out.set(name, alias); };
  sites.forEach((s, i) => {
    add(s.domain, 'site-' + (i + 1) + '.example');
    (s.aliases || []).forEach((a, k) => add(a, 'site-' + (i + 1) + '-' + (k + 1) + '.example'));
    (s.origins || []).forEach((o, k) => add(String(o.host || ''), 'server-' + (i + 1) + '-' + (k + 1) + '.example'));
  });
  return [...out].sort((a, b) => b[0].length - a[0].length); // the longest name first: www.a.test before a.test
}

const attempt = async (fn) => { try { return await fn(); } catch (e) { return { error: e.message }; } };

async function supportFile({ maskNames = false } = {}) {
  const { data } = collect({ damaged: [] });
  const settings = (id) => redact(data[id] === undefined ? null : data[id], namesIn(id)).value;
  const engines = await attempt(() => engineStatus({ maxAge: 0 }));
  const sites = data.sites || [];
  const content = {
    kind: 'aerish-support', created_at: new Date().toISOString(), names_masked: maskNames, contents: PARTS,
    versions: {
      console: VERSION, node: process.version, system: os.type() + ' ' + os.release() + ' ' + os.arch(), engine: WAF_ENGINE,
      uptime_seconds: Math.round(process.uptime()), memory_mb: Math.round(process.memoryUsage().rss / 1048576), server_memory_mb: Math.round(os.totalmem() / 1048576),
      environment: Object.fromEntries(ENV.filter((k) => process.env[k] !== undefined).map((k) => [k, process.env[k]])),
    },
    engines,
    sites: redact(sites.map(withoutRuleValues)).value,
    settings: { general: settings('settings'), notifications: settings('alerts'), office_sign_in: settings('sso'), log_forwarding: settings('forwarding'), password_rules: settings('password_policy') },
    accounts: countAccounts((data.accounts || {}).users),
    certificates: await attempt(listCertificates),
    jobs: {
      backup: { ...backups.result(), copies: backups.list().length }, address_lists: await attempt(feedState), log_forwarding: await attempt(() => forwarding.getState()),
      licence: await attempt(() => { const l = licenseStatus(); return { enabled: l.enabled, state: l.state, days_left: l.days_left }; }),
    },
    errors: recentErrors(),
  };
  const text = replaceAll(JSON.stringify(content, null, 2), knownSecrets(data).map((s) => [inJson(s), '[removed]']));
  return maskNames ? replaceAll(text, masks(sites)) : text;
}

module.exports = { LEFT_OUT, PARTS, supportFile };
