'use strict';
// ---------------------------------------------------------------------------
// Alert settings: <data>/alert-config.json (0600, it holds channel passwords).
//
//   loadAlertConfig()     complete settings; a damaged value falls back to its default
//   mergeConfig(body)     stored settings plus only what `body` names; bad input throws
//                         HttpError 400 with the field. Secrets: '' keeps, null removes.
//   redactConfig(cfg)     what the browser may see: '' and <name>_set for every secret
//
// Environment variables (SMTP_HOST, SLACK_WEBHOOK_URL...) only fill settings that were
// never saved.
// ---------------------------------------------------------------------------
const crypto = require('crypto');
const path = require('path');
const { URL } = require('url');
const { refusal } = require('../cloud-addresses');
const { STORE } = require('../config');
const { fail } = require('../fail');
const { HttpError } = require('../http');
const { jsonStore } = require('../json-store');
const { sameServer } = require('../net');
const { pemBlocks } = require('../pem');
const { EVENTS, EVENT_KEYS } = require('./events');

const ALERT_STORE = process.env.ALERT_STORE || path.join(path.dirname(STORE), 'alert-config.json');
const isObject = (v) => !!v && typeof v === 'object' && !Array.isArray(v);
const store = jsonStore(ALERT_STORE, {}, { secret: true, check: isObject });
const env = (name, fallback = '') => String(process.env[name] === undefined ? fallback : process.env[name]).trim();
const envBool = (name, fallback) => (env(name) ? /^(1|true|yes|on)$/i.test(env(name)) : fallback);

// ---- Kinds of values: read(input) returns the stored value or throws a sentence ----
const bad = (sentence, params) => { throw fail(400, sentence, params); };
const bool = (def) => ({ def, read: (v) => (typeof v === 'boolean' ? v : bad('Use true or false.')) });
const text = (def = '', max = 256) => ({ def, read: (v) => {
  const s = String(v === null || v === undefined ? '' : v).trim();
  if (s.length > max) bad('This text is too long.');
  return /[\0-\x1f\x7f]/.test(s) ? bad('Remove line breaks and control characters.') : s;
} });
const server = (def) => ({ def, read: (v) => { const s = text().read(v); return refusal(s) ? bad('This address belongs to this server or to its cloud provider and cannot be used here.') : s; } });
const int = (def, min, max) => ({ def, read: (v) => {
  const n = typeof v === 'number' ? v : Number(String(v).trim() || NaN);
  return Number.isInteger(n) && n >= min && n <= max ? n : bad('Enter a whole number from {min} to {max}.', { min, max });
} });
const choice = (def, options) => ({ def, read: (v) => (options.includes(v) ? v : bad('Choose one of: {options}.', { options: options.join(', ') })) });
const secret = (def = '') => ({ secret: true, def, read: (v) => {
  if (typeof v !== 'string' || v.length > 4096) bad('This text is too long.');
  return /[\0\r\n]/.test(v) ? bad('Remove line breaks and control characters.') : v;
} });
function httpUrl(v) {
  let u;
  try { u = new URL(String(v).trim()); } catch (_) { return bad('Enter a complete web address that starts with https://.'); }
  if (u.protocol !== 'https:' && u.protocol !== 'http:') bad('Enter a complete web address that starts with https://.');
  if (refusal(u.hostname)) bad('This address belongs to this server or to its cloud provider and cannot be used here.');
  if (u.username || u.password) bad('Do not put a user name or password in the web address. Use a header instead.');
  return u.toString();
}
const link = (def = '') => ({ def, read: (v) => (String(v || '').trim() ? httpUrl(v).replace(/\/+$/, '') : '') });
const secretLink = (def = '') => ({ secret: true, hint: true, def, read: (v) => (v === '' ? '' : httpUrl(v)) });
// One mailbox. Plain ASCII only: the SMTP client does not offer SMTPUTF8.
const MAILBOX = /^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]{1,64}@[A-Za-z0-9](?:[A-Za-z0-9.-]{0,252}[A-Za-z0-9])?$/;
const mailbox = (def = '') => ({ def, read: (v) => {
  const s = String(v || '').trim();
  return !s || MAILBOX.test(s) ? s : bad('This is not an e-mail address: {value}.', { value: s.slice(0, 80) });
} });
const mailboxes = (def = []) => ({ def, read: (v) => {
  const list = [...new Set((Array.isArray(v) ? v : String(v || '').split(/[\s,;]+/)).map((s) => String(s || '').trim()).filter(Boolean))];
  if (list.length > 50) bad('Enter at most 50 recipients.');
  const wrong = list.find((s) => !MAILBOX.test(s));
  return wrong ? bad('This is not an e-mail address: {value}.', { value: wrong.slice(0, 80) }) : list;
} });
const caPem = () => ({ def: '', read: (v) => {
  const s = String(v || '').trim();
  if (!s) return '';
  const blocks = s.length > 256 * 1024 ? [] : pemBlocks(s);
  try { if (!blocks.length) throw new Error(); blocks.forEach((b) => new crypto.X509Certificate(b)); } catch (_) { bad('This is not a certificate in PEM format.'); }
  return blocks.join('\n') + '\n';
} });
const clock = (def) => ({ def, read: (v) => (/^([01]\d|2[0-3]):[0-5]\d$/.test(String(v)) ? String(v) : bad('Enter a time such as 22:00.')) });
const zone = () => ({ def: '', read: (v) => {
  const s = String(v || '').trim();
  try { if (s) new Intl.DateTimeFormat('en', { timeZone: s }); } catch (_) { bad('Unknown time zone. Use a name such as Asia/Jakarta.'); }
  return s;
} });
// Header names are visible, header values are secrets.
const headers = () => ({ def: {}, headers: true });

// ---- The shape of the settings -------------------------------------------------
function shape() {
  const events = {};
  for (const k of EVENT_KEYS) events[k] = bool(EVENTS[k].on);
  return {
    enabled: bool(envBool('ALERT_ENABLED', false)),
    language: choice('', ['', 'id', 'en']),
    timezone: zone(),
    console_url: link(env('CONSOLE_URL')),
    send_solved: bool(true),
    repeat_hours: int(6, 0, 168),
    quiet_hours: { enabled: bool(false), from: clock('22:00'), to: clock('06:00') },
    events,
    thresholds: {
      block_rate_per_min: int(Number(env('ALERT_BLOCK_RATE_PER_MIN')) || 100, 1, 1e7),
      attack_spike_per_min: int(Number(env('ALERT_ATTACK_SPIKE_PER_MIN')) || 200, 1, 1e7),
      cert_expiry_days: int(Number(env('ALERT_CERT_EXPIRY_DAYS')) || 30, 1, 365),
      failed_logins: int(10, 3, 10000),
      disk_percent: int(90, 50, 99),
    },
    channels: {
      smtp: {
        enabled: bool(envBool('SMTP_ENABLED', false)), host: server(env('SMTP_HOST')), port: int(Number(env('SMTP_PORT')) || 587, 1, 65535),
        secure: choice(['tls', 'none'].includes(env('SMTP_SECURE').toLowerCase()) ? env('SMTP_SECURE').toLowerCase() : 'starttls', ['starttls', 'tls', 'none']),
        tls_verify: bool(true), ca_pem: caPem(), user: text(env('SMTP_USER')), pass: secret(process.env.SMTP_PASS || ''),
        from: mailbox(env('SMTP_FROM') || env('SMTP_USER')), to: mailboxes(env('SMTP_TO').split(/[\s,;]+/).filter(Boolean)),
      },
      slack: { enabled: bool(envBool('SLACK_ENABLED', !!env('SLACK_WEBHOOK_URL'))), webhook_url: secretLink(env('SLACK_WEBHOOK_URL')) },
      webhook: {
        enabled: bool(envBool('WEBHOOK_ENABLED', !!env('ALERT_WEBHOOK_URL'))), url: secretLink(env('ALERT_WEBHOOK_URL')), headers: headers(),
        secret: secret(), tls_verify: bool(true), ca_pem: caPem(),
      },
      telegram: { enabled: bool(envBool('TELEGRAM_ENABLED', !!env('TELEGRAM_BOT_TOKEN'))), bot_token: secret(env('TELEGRAM_BOT_TOKEN')), chat_id: text(env('TELEGRAM_CHAT_ID'), 64) },
      discord: { enabled: bool(envBool('DISCORD_ENABLED', !!env('DISCORD_WEBHOOK_URL'))), webhook_url: secretLink(env('DISCORD_WEBHOOK_URL')) },
      teams: { enabled: bool(envBool('TEAMS_ENABLED', !!env('TEAMS_WEBHOOK_URL'))), webhook_url: secretLink(env('TEAMS_WEBHOOK_URL')) },
      whatsapp: { enabled: bool(envBool('WHATSAPP_ENABLED', false)), target: text(env('WHATSAPP_TARGET'), 128), target_label: text(env('WHATSAPP_TARGET_LABEL'), 128) },
    },
  };
}
const SHAPE = shape();
const CHANNEL_KEYS = Object.keys(SHAPE.channels);
const isLeaf = (s) => Object.prototype.hasOwnProperty.call(s, 'def');
const clone = (v) => JSON.parse(JSON.stringify(v));

const HEADER_NAME = /^[A-Za-z0-9!#$%&'*+.^_`|~-]{1,100}$/;
const RESERVED = /^(host|content-length|content-type|transfer-encoding|connection|x-aerish-.*)$/i;
function readHeaders(input, stored) {
  if (!isObject(input)) bad('Enter the headers as name and value pairs.');
  if (Object.keys(input).length > 20) bad('Enter at most 20 headers.');
  const out = {};
  for (const [name, value] of Object.entries(input)) {
    if (!HEADER_NAME.test(name) || RESERVED.test(name)) bad('This header name cannot be used: {name}.', { name: name.slice(0, 80) });
    const v = value === '' && stored[name] ? stored[name] : value;
    if (typeof v !== 'string' || !v || v.length > 2048 || !/^[\x20-\x7e]+$/.test(v)) bad('Enter a value for the header {name}.', { name: name.slice(0, 80) });
    out[name] = v;
  }
  return out;
}

// Stored file -> complete settings. A value that no longer fits becomes its default.
function complete(raw, spec) {
  const src = isObject(raw) ? raw : {};
  const out = {};
  for (const [k, s] of Object.entries(spec)) {
    if (!isLeaf(s)) { out[k] = complete(src[k], s); continue; }
    if (src[k] === undefined || src[k] === null) { out[k] = clone(s.def); continue; }
    try { out[k] = s.headers ? readHeaders(src[k], {}) : s.read(src[k]); } catch (_) { out[k] = clone(s.def); }
  }
  return out;
}
const normalizeConfig = (raw) => ({ ...complete(raw, SHAPE), updated_at: isObject(raw) && typeof raw.updated_at === 'string' ? raw.updated_at : null });

let complained = false;
function loadAlertConfig() {
  try { const c = normalizeConfig(store.read()); complained = false; return c; } catch (e) {
    if (!complained) console.error('[aerish-alert] ' + e.message);
    complained = true;
    return { ...normalizeConfig({}), enabled: false };
  }
}

// Input laid over the stored settings, only where the input says something.
function overlay(stored, input, spec, at) {
  if (!isObject(input)) throw new HttpError(400, 'Send this setting as an object.', { field: at || 'config' });
  const out = { ...stored };
  for (const [k, v] of Object.entries(input)) {
    const field = at ? at + '.' + k : k;
    const s = Object.prototype.hasOwnProperty.call(spec, k) ? spec[k] : null;
    if (!s) {
      if (/_(set|hint)$/.test(k) || k === 'updated_at') continue; // read-only parts of our own answer
      throw fail(400, 'This setting does not exist: {name}.', { name: field }, { field });
    }
    if (!isLeaf(s)) { out[k] = overlay(stored[k], v, s, field); continue; }
    if (v === undefined || (s.secret && (v === '' || v === '__unchanged__'))) continue;
    if (s.secret && v === null) { out[k] = ''; continue; }
    try { out[k] = s.headers ? readHeaders(v, stored[k]) : s.read(v); } catch (e) { throw new HttpError(400, e.message, { ...e.extra, field }); }
  }
  return out;
}

const REQUIRED = {
  smtp: [['host', 'Enter the address of the mail server.'], ['from', 'Enter the sender address.'], ['to', 'Enter at least one recipient.']],
  slack: [['webhook_url', 'Enter the webhook address from Slack.']], webhook: [['url', 'Enter the address that receives the alerts.']],
  telegram: [['bot_token', 'Enter the bot token from Telegram.'], ['chat_id', 'Enter the chat ID from Telegram.']],
  discord: [['webhook_url', 'Enter the webhook address from Discord.']], teams: [['webhook_url', 'Enter the webhook address from Teams.']],
  whatsapp: [['target', 'Choose a WhatsApp group or number.']],
};
const hostOf = (u) => { try { return new URL(u).host; } catch (_) { return ''; } };

// A stored password must not follow the setting to another server: whoever can edit this
// page could otherwise read it by pointing it at a server of their own.
function protectSecrets(cur, next, input) {
  const smtp = isObject(input.smtp) ? input.smtp : {};
  if (cur.smtp.pass && next.smtp.pass === cur.smtp.pass && !smtp.pass && cur.smtp.host && next.smtp.host !== cur.smtp.host) {
    throw new HttpError(400, 'The mail server changed. Enter the password again.', { field: 'channels.smtp.pass' });
  }
  const names = Object.keys(next.webhook.headers).filter((n) => cur.webhook.headers[n] === next.webhook.headers[n]);
  const typed = isObject(input.webhook) && isObject(input.webhook.headers) ? input.webhook.headers : {};
  if (cur.webhook.url && !sameServer(cur.webhook.url, next.webhook.url) && names.some((n) => !typed[n])) {
    throw new HttpError(400, 'The webhook address changed. Enter the header values again.', { field: 'channels.webhook.headers' });
  }
}

function mergeConfig(input, base) {
  const cur = base || normalizeConfig(store.read());
  const next = overlay(cur, input === undefined ? {} : input, SHAPE, '');
  const touched = isObject(input && input.channels) ? input.channels : {};
  protectSecrets(cur.channels, next.channels, touched);
  for (const name of Object.keys(touched)) {
    const ch = next.channels[name];
    if (!ch.enabled) continue;
    const missing = REQUIRED[name].find(([f]) => !ch[f] || !ch[f].length);
    if (missing) throw new HttpError(400, missing[1], { field: 'channels.' + name + '.' + missing[0] });
  }
  return next;
}

// Merge and save in one step, so two administrators cannot undo each other's change.
async function saveAlertConfig(input) {
  return store.update((raw) => {
    const next = { ...mergeConfig(input, normalizeConfig(raw)), updated_at: new Date().toISOString() };
    for (const k of Object.keys(raw)) delete raw[k];
    return Object.assign(raw, next);
  });
}

// How many channels really send something now.
function channelsOn() { const c = loadAlertConfig(); return c.enabled ? CHANNEL_KEYS.filter((k) => c.channels[k].enabled).length : 0; }

function redact(value, spec) {
  const out = {};
  for (const [k, s] of Object.entries(spec)) {
    if (!isLeaf(s)) out[k] = redact(value[k], s);
    else if (s.headers) { out[k] = Object.fromEntries(Object.keys(value[k]).map((n) => [n, ''])); out[k + '_set'] = Object.keys(value[k]); }
    else if (s.secret) { out[k] = ''; out[k + '_set'] = !!value[k]; if (s.hint) out[k + '_hint'] = hostOf(value[k]); } else out[k] = clone(value[k]);
  }
  return out;
}
const redactConfig = (cfg) => { const c = normalizeConfig(cfg); return { ...redact(c, SHAPE), updated_at: c.updated_at }; };

// Every secret of one channel, to be cut out of error texts before they are shown or logged.
function secretsOf(name, channel) {
  return Object.entries(SHAPE.channels[name]).flatMap(([k, s]) => {
    if (s.headers) return Object.values(channel[k]);
    return s.secret && channel[k] ? [channel[k]] : [];
  }).filter((v) => v.length > 3);
}

module.exports = {
  CHANNEL_KEYS, channelsOn, SMTP_SECURE_MODES: ['starttls', 'tls', 'none'], isObject, loadAlertConfig, mergeConfig, normalizeConfig, redactConfig, saveAlertConfig, secretsOf,
};
