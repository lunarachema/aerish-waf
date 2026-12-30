'use strict';
// ---------------------------------------------------------------------------
// Settings for the whole installation, and the part of them the WAF engine needs.
//
//   settings.json         what the administrator chose (Console only); only chosen
//                         values are stored, everything else follows DEFAULTS
//   engine-settings.json  derived copy the engine polls; next to sites.json, so no
//                         extra mount is needed. Contains the key for the engine's
//                         control port, never a password. Rebuilt when damaged.
//
// To change settings: saveSettings(checkSettings(input)).
// ---------------------------------------------------------------------------
const crypto = require('crypto');
const path = require('path');
const { URL } = require('url');
const { STORE } = require('./config');
const { HttpError } = require('./http');
const { DEFAULT_LANG } = require('./i18n');
const { jsonStore, withLock } = require('./json-store');
const { normalizeIpOrCidr } = require('./net');

const DIR = path.dirname(STORE);
const isObject = (v) => !!v && typeof v === 'object' && !Array.isArray(v);
const settingsStore = jsonStore(path.join(DIR, 'settings.json'), {}, { check: isObject });
const engineStore = jsonStore(path.join(DIR, 'engine-settings.json'), {}, { engine: true, check: isObject });

const DEFAULTS = {
  org_name: '', contact: '', support_url: '',
  alert_language: DEFAULT_LANG,
  require_mfa: false,
  block_page: { language: 'auto', note: '' },
  threat: { enforce_feeds: null, enforce_bans: null }, // null = follow THREAT_INTEL_ENFORCE
  auto_ban: { enabled: false, blocks: 10, window_minutes: 10, ban_minutes: 60, exempt: [] },
  session: { idle_minutes: 60 },
  approval: { required: false },
};

function merge(base, over) {
  const out = { ...base };
  for (const [k, v] of Object.entries(over || {})) out[k] = isObject(base[k]) && isObject(v) ? merge(base[k], v) : v;
  return out;
}
function getSettings() { return merge(DEFAULTS, settingsStore.read()); }

// --- Checks -----------------------------------------------------------------
// Each returns the value to store or throws a sentence for the person who typed it.
const CONTROL_CHARS = /[\u0000-\u001f\u007f\u2028\u2029]/;
const bad = (message) => { throw new Error(message); };

const text = (max, message, multiline) => (v) => {
  if (typeof v !== 'string') bad('Enter a text here.');
  const s = v.replace(/\r\n?/g, '\n').trim();
  if (s.length > max) bad(message);
  if (CONTROL_CHARS.test(multiline ? s.replace(/\n/g, '') : s)) bad(multiline ? 'This text contains characters that cannot be shown.' : 'Write this text on one line.');
  return s;
};
// Shown as a link on the block page, so anything but a web address could run code there.
const webLink = (v) => {
  if (typeof v !== 'string') bad('Enter a text here.');
  const s = v.trim();
  if (!s) return '';
  let u;
  try { u = new URL(s); } catch (_) { u = null; }
  if (!u || !['http:', 'https:'].includes(u.protocol) || !u.hostname || CONTROL_CHARS.test(s)) bad('Enter a full web address that starts with https:// or http://.');
  if (u.username || u.password) bad('Remove the user name and password from this web address. Visitors will see it.');
  if (u.href.length > 500) bad('This web address is too long (at most 500 characters).');
  return u.href;
};
const flag = (v) => (typeof v === 'boolean' ? v : bad('Choose on or off.'));
const flagOrDefault = (v) => (v === null ? null : flag(v));
const oneOf = (values, message) => (v) => (values.includes(v) ? v : bad(message));
const whole = (min, max, message) => (v) => (Number.isInteger(v) && v >= min && v <= max ? v : bad(message));
const addresses = (v) => {
  if (!Array.isArray(v)) bad('Send a list of IP addresses.');
  if (v.length > 500) bad('This list is too long (at most 500 addresses).');
  return [...new Set(v.map((x) => normalizeIpOrCidr(x) || bad('One of these is not an IP address or a range such as 203.0.113.0/24.')))];
};

const CHECKS = {
  org_name: text(80, 'This name is too long (at most 80 characters).'),
  contact: text(200, 'This contact is too long (at most 200 characters).'),
  support_url: webLink,
  alert_language: oneOf(['id', 'en'], 'Choose Indonesian (id) or English (en).'),
  require_mfa: flag,
  block_page: {
    language: oneOf(['auto', 'id', 'en'], 'Choose automatic (auto), Indonesian (id) or English (en).'),
    note: text(500, 'This note is too long (at most 500 characters).', true),
  },
  threat: { enforce_feeds: flagOrDefault, enforce_bans: flagOrDefault },
  auto_ban: {
    enabled: flag,
    blocks: whole(3, 10000, 'Enter a whole number from 3 to 10000.'),
    window_minutes: whole(1, 1440, 'Enter a whole number of minutes from 1 to 1440.'),
    ban_minutes: whole(1, 43200, 'Enter a whole number of minutes from 1 to 43200 (30 days).'),
    exempt: addresses,
  },
  session: { idle_minutes: whole(5, 1440, 'Enter a whole number of minutes from 5 to 1440 (24 hours).') },
  approval: { required: flag },
};

function walk(input, checks, prefix, errors) {
  const out = {};
  for (const [k, v] of Object.entries(input)) {
    const field = prefix + k;
    const check = Object.prototype.hasOwnProperty.call(checks, k) ? checks[k] : null;
    if (!check) errors.push({ field, error: 'This setting does not exist.' });
    else if (typeof check === 'function') { try { out[k] = check(v); } catch (e) { errors.push({ field, error: e.message }); } }
    else if (!isObject(v)) errors.push({ field, error: 'Send a group of settings here.' });
    else out[k] = walk(v, check, field + '.', errors);
  }
  return out;
}

// input: any part of the settings. Returns the checked part, ready for saveSettings().
// Throws HttpError(400) naming every wrong field; nothing is silently corrected or dropped.
function checkSettings(input) {
  if (!isObject(input)) throw new HttpError(400, 'Send a group of settings here.', { field: 'settings' });
  const errors = [];
  const { updated_at: _, ...rest } = input; // read-only; a page may send back what it got
  const out = walk(rest, CHECKS, '', errors);
  if (errors.length) throw new HttpError(400, errors[0].error, { field: errors[0].field, errors });
  return out;
}

// --- The engine's copy --------------------------------------------------------
function readEngineFile() {
  // Everything in it can be made again, so damage is no reason to stop.
  try { return engineStore.read(); } catch (e) { console.error('[aerish-console] ' + e.message + ' It is written again.'); return {}; }
}

// Secret shared with the engine for its control port (POST /validate). Created once. In
// Kubernetes it comes from a Secret that the gateway pods use too.
const GIVEN_KEY = String(process.env.WAF_CONTROL_KEY || '').trim();
if (GIVEN_KEY && !/^[0-9a-f]{48}$/.test(GIVEN_KEY)) throw new Error('WAF_CONTROL_KEY must be 48 characters 0-9 a-f'); // log-only
let controlKeyCache = GIVEN_KEY;
function controlKey() {
  if (controlKeyCache) return controlKeyCache;
  const cur = readEngineFile();
  if (/^[0-9a-f]{48}$/.test(cur.control_key || '')) controlKeyCache = cur.control_key;
  else { controlKeyCache = crypto.randomBytes(24).toString('hex'); engineStore.write({ version: 1, ...cur, control_key: controlKeyCache }); }
  return controlKeyCache;
}

// Rewrite the engine's copy. extra: temporary keys, for example { selftest: { key, expires_at } }.
async function publishEngineSettings(extra) {
  const s = getSettings();
  const key = controlKey();
  return withLock(engineStore.file, () => {
    const e = Object.assign(readEngineFile(), {
      version: 1, control_key: key,
      block_page: { org_name: s.org_name, contact: s.contact, support_url: s.support_url, language: s.block_page.language, note: s.block_page.note },
      threat: { enforce_feeds: s.threat.enforce_feeds, enforce_bans: s.threat.enforce_bans },
      auto_ban: s.auto_ban,
      ...(extra || {}), updated_at: new Date().toISOString(),
    });
    for (const k of Object.keys(e)) if (e[k] === undefined || e[k] === null) delete e[k];
    return engineStore.write(e);
  });
}

// Tell the engines to read their copy now; without an answer they notice it at their next poll.
// Loaded late because the engine client needs controlKey() from here.
function wakeEngines() { require('./engine-client').reloadEngines().catch(() => {}); }

// patch: already checked partial settings.
async function saveSettings(patch) {
  await settingsStore.update((cur) => {
    for (const [k, v] of Object.entries(patch)) cur[k] = isObject(cur[k]) && isObject(v) ? merge(cur[k], v) : v;
    cur.updated_at = new Date().toISOString();
  });
  await publishEngineSettings();
  wakeEngines();
  return getSettings();
}

// What differs between two settings: [{ field, before, after }].
function settingsDiff(before, after, prefix = '') {
  return Object.keys(merge(before, after)).filter((k) => k !== 'updated_at').flatMap((k) => {
    if (isObject(before[k]) && isObject(after[k])) return settingsDiff(before[k], after[k], prefix + k + '.');
    return JSON.stringify(before[k]) === JSON.stringify(after[k]) ? [] : [{ field: prefix + k, before: before[k], after: after[k] }];
  });
}

module.exports = { DEFAULTS, checkSettings, controlKey, getSettings, publishEngineSettings, saveSettings, settingsDiff };
