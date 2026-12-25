'use strict';
// ---------------------------------------------------------------------------
// The stored sites, their history, and the global blocklist.
//
// A site is one JSON object in sites.json. Its keys are either SETTINGS (what a person
// chose, and what the engine enforces) or FACTS (what the Console found out). Settings
// are never cleaned on load: unknown keys, wrong values and odd spellings stay exactly
// as they were written, because a load followed by a save must not change anything.
// To change sites use changeSites() in change-sites.js.
// ---------------------------------------------------------------------------
const { CATEGORY_KEYS, GLOBAL_BLOCKLIST_FILE, REVISIONS_MAX, REVISIONS_STORE, STORE } = require('./config');
const { readJson, writeJson } = require('./json-store');
const { normalizeIpList } = require('./net');

const isObject = (v) => !!v && typeof v === 'object' && !Array.isArray(v);
const clone = (v) => JSON.parse(JSON.stringify(v));

// ---- Settings and facts ---------------------------------------------------
const FACTS = new Set(['id', 'status', 'error', 'created_at', 'created_by', 'updated_at', 'updated_by', 'key_pem']);
// Everything that starts with dns_, cert_ or acme_ is a fact too.
const isFact = (key) => FACTS.has(key) || /^(dns|cert|acme)_/.test(key);

// What an absent setting means. Settings that are not listed here have no default:
// absent then means "as the engine did before the setting existed".
const DEFAULTS = {
  origins: [],
  protection: Object.fromEntries(CATEGORY_KEYS.map((k) => [k, true])),
  rate_limit: { enabled: false, rate: 0, burst: 0, key: 'ip', name: '' },
  access_rules: { allow_ips: [], block_ips: [], trusted_ips: [] },
  path_rules: [],
  bypass_rules: [],
  vpn_block: { enabled: false, level: 'standard', extra_cidrs: [] },
  geo_block: { mode: 'off', countries: [] },
  bot_block: { enabled: false, block_empty_ua: false },
  challenge: { enabled: false },
  dynamic_protection: { enabled: false },
  semantic: { enabled: true },
  security_headers: {
    hsts: { enabled: false, max_age: 15552000, include_subdomains: false, preload: false },
    csp: '', x_frame_options: '', referrer_policy: '', permissions_policy: '', coop: '', corp: '',
  },
  conn_limit: 0,
  custom_rules: [],
  mtls: { enabled: false, mode: 'require', ca_pem: '' },
  tls_min: '1.2',
  api_security: {
    enabled: false, require_auth: { enabled: false, header: 'Authorization' }, allowed_methods: [], json_only: false,
    openapi: { enabled: false, rules: [], spec_name: '', check: 'off', only_listed: false },
  },
  dlp: { enabled: false, mode: 'monitor', detectors: { credit_card: false, nik: false, email: false, phone_id: false, custom: [] } },
  rule_exceptions: [],
};
const FACT_DEFAULTS = { cert_subject: null, dns_status: 'pending', dns_checked_at: null, dns_detected: [], dns_proxy: null };

// Add what is missing, also inside objects; touch nothing that is there.
function fill(target, defaults) {
  for (const [key, value] of Object.entries(defaults)) {
    if (target[key] === undefined || target[key] === null) target[key] = clone(value);
    else if (isObject(value) && isObject(target[key])) fill(target[key], value);
  }
  return target;
}

// The first version stored one `origin`, as an object or as "host:port".
function originFromText(text) {
  const m = String(text).trim().match(/^(?:(https?):\/\/)?([^/:]+)(?::(\d+))?/i);
  if (!m) return null;
  const scheme = (m[1] || 'http').toLowerCase();
  const port = m[3] || (scheme === 'https' ? '443' : '8080');
  return { scheme, host: m[2], port, addr: m[2] + ':' + port };
}
function migrateSite(s) {
  if (!isObject(s)) return s;
  if (!Array.isArray(s.origins) && s.origin) {
    const o = isObject(s.origin) ? { ...s.origin, scheme: s.origin.scheme || 'http', port: String(s.origin.port), addr: s.origin.addr || s.origin.host + ':' + s.origin.port } : originFromText(s.origin);
    if (o) { s.origins = [o]; delete s.origin; }
  }
  // Exceptions were plain rule numbers once.
  if (Array.isArray(s.rule_exceptions)) s.rule_exceptions = s.rule_exceptions.map((e) => (/^\d+$/.test(String(e)) ? { rule_id: Number(e) } : e));
  return fill(fill(s, DEFAULTS), FACT_DEFAULTS);
}

// All sites. Throws StoreError when the file is damaged and has no good copy: a damaged
// file must never look like "no sites", because the next save would delete them all.
function loadStore() { return readJson(STORE, [], { check: Array.isArray }).map(migrateSite); }
function saveStore(sites) { writeJson(STORE, sites); }

// ---- History --------------------------------------------------------------
// site-revisions.json: { "<site id>": [{ rev, ts, actor, approved_by?, note, full, snapshot }] },
// oldest first; rev only ever grows. `full: true`: the snapshot holds every setting, so
// one that is missing there was really absent (older entries know only some settings).
const KEEP_ENTRIES = Math.max(50, REVISIONS_MAX);
const KEEP_MS = 366 * 24 * 60 * 60 * 1000;

function loadRevisions() { return readJson(REVISIONS_STORE, {}, { check: isObject }); }
function saveRevisions(all) { writeJson(REVISIONS_STORE, all, { secret: true }); }

// Private keys never enter the history, not even one pasted into the wrong field.
const PRIVATE_KEY = /-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z ]*PRIVATE KEY-----|$)/g;
function snapshotPolicy(site) {
  const settings = Object.fromEntries(Object.entries(site).filter(([key]) => !isFact(key)));
  return JSON.parse(JSON.stringify(settings, (key, v) => (typeof v === 'string' && v.includes('PRIVATE KEY') ? v.replace(PRIVATE_KEY, '[private key removed]') : v)));
}

// Keep the newest KEEP_ENTRIES and everything younger than a year; also for deleted sites.
function prune(all, now = Date.now()) {
  const young = (r) => now - Date.parse(r.ts) < KEEP_MS;
  let sites; try { sites = new Set(loadStore().map((s) => s.id)); } catch (_) { return; }
  for (const [id, list] of Object.entries(all)) {
    if (!Array.isArray(list)) continue;
    if (!sites.has(id) && !list.some(young)) delete all[id];
    else all[id] = list.filter((r, i) => i >= list.length - KEEP_ENTRIES || young(r));
  }
}

// Returns the new entry, or null when it could not be written (the change itself is live).
function recordRevision(siteId, site, { actor = null, approved_by = null, note = null } = {}) {
  try {
    const all = loadRevisions();
    const list = Array.isArray(all[siteId]) ? all[siteId] : [];
    const entry = {
      rev: (list.length ? list[list.length - 1].rev || 0 : 0) + 1, ts: new Date().toISOString(),
      actor: actor || 'system', ...(approved_by ? { approved_by } : {}), note: note || null, full: true, snapshot: snapshotPolicy(site),
    };
    all[siteId] = list.concat([entry]);
    prune(all);
    saveRevisions(all);
    return entry;
  } catch (e) {
    console.error('[aerish-console] the history of ' + siteId + ' could not be written: ' + e.message);
    return null;
  }
}

function revisionsOf(siteId) {
  const all = loadRevisions();
  return Object.prototype.hasOwnProperty.call(all, siteId) && Array.isArray(all[siteId]) ? all[siteId] : [];
}
// Newest first, with the names of the changed settings but without the snapshots.
function listRevisions(siteId) {
  return revisionsOf(siteId).map((r, i, list) => ({
    rev: r.rev, ts: r.ts, actor: r.actor, approved_by: r.approved_by || null, note: r.note || null, is_initial: i === 0,
    changed: i ? diffPolicy(list[i - 1].snapshot, r.snapshot).map((d) => d.field) : [],
  })).reverse();
}
// { entry, prev } or null. prev is the version before it, if it is still stored.
function getRevision(siteId, rev) {
  const list = revisionsOf(siteId);
  const i = list.findIndex((r) => r.rev === rev);
  return i === -1 ? null : { entry: list[i], prev: list[i - 1] || null };
}

// ---- Differences ----------------------------------------------------------
// JSON text that does not depend on the order of keys.
function stable(v) {
  return JSON.stringify(v, (key, x) => (isObject(x) ? Object.fromEntries(Object.keys(x).sort().map((k) => [k, x[k]])) : x));
}
const sameValue = (a, b) => stable(a === undefined ? null : a) === stable(b === undefined ? null : b);

// What changed inside one setting: [{ path, before, after }], or { path, added, removed } for lists.
function details(path, a, b) {
  if (sameValue(a, b)) return [];
  if (Array.isArray(a) && Array.isArray(b)) {
    const missingIn = (from, list) => { const seen = new Set(list.map(stable)); return from.filter((x) => !seen.has(stable(x))); };
    return [{ path, added: missingIn(b, a), removed: missingIn(a, b) }];
  }
  if (isObject(a) && isObject(b)) return [...new Set([...Object.keys(a), ...Object.keys(b)])].flatMap((k) => details(path ? path + '.' + k : k, a[k], b[k]));
  return [{ path, before: a === undefined ? null : a, after: b === undefined ? null : b }];
}

// Every setting that differs: [{ field, before, after, details }].
function diffPolicy(a, b) {
  const [x, y] = [a, b].map((s) => fill(clone(s || {}), DEFAULTS));
  return [...new Set([...Object.keys(x), ...Object.keys(y)])].filter((k) => !isFact(k) && !sameValue(x[k], y[k]))
    .map((field) => ({ field, before: x[field] === undefined ? null : x[field], after: y[field] === undefined ? null : y[field], details: details('', x[field], y[field]) }));
}

// ---- Global IP blocklist (all sites) --------------------------------------
// Entries are checked on load, so a file edited by hand cannot put other text into the
// generated nginx configuration.
function loadGlobalBlocklist() {
  return normalizeIpList(readJson(GLOBAL_BLOCKLIST_FILE, [], { check: Array.isArray }), 'global_blocklist', { strict: false });
}
function saveGlobalBlocklist(list) {
  return writeJson(GLOBAL_BLOCKLIST_FILE, normalizeIpList(list || [], 'global_blocklist', { strict: false }));
}

module.exports = {
  DEFAULTS, diffPolicy, getRevision, isFact, listRevisions, loadGlobalBlocklist, loadRevisions, loadStore, migrateSite,
  recordRevision, sameValue, saveGlobalBlocklist, saveRevisions, saveStore, snapshotPolicy, stable,
};
