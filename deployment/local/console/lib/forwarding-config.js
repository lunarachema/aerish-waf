'use strict';
// Settings for forwarding to a log collector (forwarding.json). Before the first save the
// SYSLOG_* environment variables count, which forwarded the audit trail only.
const crypto = require('crypto');
const net = require('net');
const path = require('path');
const tls = require('tls');
const { refusal } = require('./cloud-addresses');
const { STORE, SYSLOG_APP, SYSLOG_ENABLED, SYSLOG_FACILITY, SYSLOG_HOST, SYSLOG_PORT, SYSLOG_PROTO } = require('./config');
const { fail } = require('./fail');
const { jsonStore } = require('./json-store');
const { pemBlocks } = require('./pem');

const PROTOCOLS = ['udp', 'tcp', 'tls']; const FORMATS = ['rfc5424', 'cef', 'json']; const KINDS = ['blocked', 'detected', 'audit'];
const NO_TLS = { verify: true, servername: '', ca: '', cert: '', key: '' };
const fromEnv = () => ({
  enabled: SYSLOG_ENABLED && !!SYSLOG_HOST, host: SYSLOG_HOST, port: SYSLOG_PORT, protocol: SYSLOG_PROTO, format: 'rfc5424', framing: SYSLOG_PROTO === 'tcp' ? 'octet' : 'newline',
  kinds: ['audit'], facility: SYSLOG_FACILITY, app_name: SYSLOG_APP, tls: { ...NO_TLS },
});
const store = jsonStore(path.join(path.dirname(STORE), 'forwarding.json'), null, { secret: true, check: (v) => v === null || (!!v && typeof v === 'object' && !Array.isArray(v)) });
function getConfig() {
  const saved = store.read(); const base = fromEnv();
  return saved ? { ...base, ...saved, tls: { ...NO_TLS, ...saved.tls } } : base;
}
// The private key is never shown again.
function publicConfig(c = getConfig()) {
  const { key, ...shown } = c.tls;
  return { ...c, tls: { ...shown, key_set: !!key }, from_env: !store.read() && c.enabled };
}

const choice = (list, message) => (v, field) => { if (!list.includes(v)) throw fail(400, message, null, { field }); return v; };
const onOff = (v, field) => { if (typeof v !== 'boolean') throw fail(400, 'Choose on or off.', null, { field }); return v; };
function hostName(v, field) {
  const h = String(v || '').trim();
  if (h && !net.isIP(h) && !/^(?=.{1,253}$)[a-z0-9_]([a-z0-9_-]*[a-z0-9])?(\.[a-z0-9_]([a-z0-9_-]*[a-z0-9])?)*$/i.test(h)) throw fail(400, 'Enter a host name or an IP address, without https:// and without a port.', null, { field });
  return h;
}
const whole = (min, max) => (v, field) => { if (!Number.isInteger(v) || v < min || v > max) throw fail(400, 'Enter a whole number from {min} to {max}.', { min, max }, { field }); return v; };
const collector = (v, field) => { const h = hostName(v, field); if (refusal(h)) throw fail(400, 'This address belongs to this server or to its cloud provider and cannot be used here.', null, { field }); return h; };
const CHECKS = {
  enabled: onOff, host: collector, port: whole(1, 65535), facility: whole(0, 23),
  protocol: choice(PROTOCOLS, 'Choose UDP, TCP or TLS.'), format: choice(FORMATS, 'Choose RFC 5424, CEF or JSON.'), framing: choice(['newline', 'octet'], 'Choose newline or octet.'),
  kinds: (v, field) => { if (!Array.isArray(v) || !v.length || v.some((k) => !KINDS.includes(k))) throw fail(400, 'Choose at least one kind of entry: blocked, detected or audit.', null, { field }); return KINDS.filter((k) => v.includes(k)); },
  app_name: (v, field) => { if (!/^[\x21-\x7e]{1,48}$/.test(String(v))) throw fail(400, 'Use 1 to 48 letters, digits and signs, without spaces.', null, { field }); return String(v); },
};
function pem(v, field) {
  if (typeof v !== 'string' || v.length > 200000) throw fail(400, 'Paste the text from -----BEGIN to -----END.', null, { field });
  if (!v.trim()) return '';
  const parts = field === 'tls.key' ? [] : pemBlocks(v);
  try { if (field === 'tls.key') crypto.createPrivateKey(v); else for (const part of parts.length ? parts : ['none']) new crypto.X509Certificate(part); } catch (_) {
    throw fail(400, 'Paste the text from -----BEGIN to -----END.', null, { field });
  }
  return v.trim() + '\n';
}

// Only the given fields change. An absent tls.key keeps the stored one; '' removes it.
function checkConfig(patch) {
  if (!patch || typeof patch !== 'object' || Array.isArray(patch)) throw fail(400, 'Nothing to save: send at least one field.');
  const next = getConfig(); const before = next.protocol;
  for (const [k, check] of Object.entries(CHECKS)) if (patch[k] !== undefined) next[k] = check(patch[k], k);
  // RFC 5425 asks for a length in front of every message on TLS; plain TCP collectors expect lines.
  if (patch.protocol && patch.framing === undefined && next.protocol !== before) next.framing = next.protocol === 'tls' ? 'octet' : 'newline';
  const t = patch.tls || {};
  next.tls = { ...next.tls };
  if (t.verify !== undefined) next.tls.verify = onOff(t.verify, 'tls.verify');
  if (t.servername !== undefined) next.tls.servername = hostName(t.servername, 'tls.servername');
  for (const k of ['ca', 'cert', 'key']) if (t[k] !== undefined) next.tls[k] = pem(t[k], 'tls.' + k);
  if (!!next.tls.cert !== !!next.tls.key) throw fail(400, 'A client certificate needs both the certificate and its private key.', null, { field: next.tls.cert ? 'tls.key' : 'tls.cert' });
  try { tls.createSecureContext({ cert: next.tls.cert || undefined, key: next.tls.key || undefined }); } catch (_) { throw fail(400, 'The private key does not belong to this certificate.', null, { field: 'tls.key' }); }
  if (next.enabled && !next.host) throw fail(400, 'Enter the address of the log collector first.', null, { field: 'host' });
  return next;
}
const saveConfig = (c) => { store.write({ ...c, updated_at: new Date().toISOString() }); };

module.exports = { FORMATS, KINDS, PROTOCOLS, checkConfig, getConfig, publicConfig, saveConfig };
