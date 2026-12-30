'use strict';
// ---------------------------------------------------------------------------
// Sends blocked and detected requests and the audit trail to a log collector (SIEM).
//
// Everything is read from the files on disk and the position is remembered, so nothing is
// lost while the collector is away or the Console restarts, as long as the logs are kept.
// Entries stay in order. After an interruption the last batch may arrive twice.
//
// Limits: UDP gives no answer at all, and plain syslog over TCP or TLS confirms only that
// the network took the data, so a collector that crashes can lose its last moments.
// ---------------------------------------------------------------------------
const dgram = require('dgram');
const net = require('net');
const path = require('path');
const tls = require('tls');
const { isDeepStrictEqual } = require('util');
const { eachEntry, onAudit } = require('./audit');
const { lookup, refusal } = require('./cloud-addresses');
const { STORE } = require('./config');
const { KINDS, checkConfig, getConfig, saveConfig } = require('./forwarding-config');
const { format } = require('./forwarding-format');
const { jsonStore, withLock } = require('./json-store');
const { createTail, parseName } = require('./log-tail');

const TICK_MS = 1000; const TIMEOUT_MS = 10000; const MAX_PAUSE_MS = 60000; const AUDIT_BATCH = 500; const UDP_MAX = 8000;
const LOG_DIR = String(process.env.SECURITY_LOG_DIR || '').trim();
const positions = jsonStore(path.join(path.dirname(STORE), 'forwarding-position.json'), { audit: null, files: null }, { check: (v) => !!v && typeof v === 'object' });

const state = { last_sent_at: null, last_error: '', since: null, sent: 0 };
let tail = null; let connection = null; let busy = false; let pause = 0; let nextTry = 0;
let epoch = 0;          // counts changes of the settings: a round that began before one may not save its position
let changing = false;   // new settings are being saved: no round may begin
let newAudit = true;    // something was written to the audit trail since the last look
onAudit(() => { newAudit = true; });

// ---- Connection -----------------------------------------------------------------
const identity = (c) => JSON.stringify([c.protocol, c.host, c.port, c.framing, c.tls]);
function tlsOptions(c) {
  const name = c.tls.servername || c.host;
  return { rejectUnauthorized: c.tls.verify, ca: c.tls.ca || undefined, cert: c.tls.cert || undefined, key: c.tls.key || undefined, ...(net.isIP(name) ? {} : { servername: name }), minVersion: 'TLSv1.2',
    checkServerIdentity: (host, cert) => (c.tls.verify ? tls.checkServerIdentity(name, cert) : undefined) };
}
// A connection has send(messages) and close(); send resolves when the network took them.
function openUdp(c) {
  if (refusal(c.host)) throw refusal(c.host);
  // The socket also asks for its own address, which is "all of this machine".
  const find = (host, options, done) => (host === '0.0.0.0' || host === '::' ? done(null, host, options) : lookup(host, options, done));
  const socket = dgram.createSocket({ type: net.isIPv6(c.host) ? 'udp6' : 'udp4', lookup: find });
  socket.on('error', () => { /* reported by send */ }); socket.unref();
  const one = (m) => new Promise((ok, no) => { socket.send(Buffer.from(m).subarray(0, UDP_MAX), c.port, c.host, (e) => (e ? no(e) : ok())); });
  return { key: identity(c), send: async (list) => { for (const m of list) await one(m); }, close: () => { try { socket.close(); } catch (_) { /* closed */ } }, alive: () => true };
}
function openStream(c) {
  return new Promise((resolve, reject) => {
    if (refusal(c.host)) { reject(refusal(c.host)); return; }
    const place = { host: c.host, port: c.port, lookup };
    const socket = c.protocol === 'tls' ? tls.connect({ ...place, ...tlsOptions(c) }) : net.connect(place);
    let problem = null; const waiting = new Set();
    const stop = (e) => { problem = problem || e; for (const no of waiting) no(problem); waiting.clear(); reject(problem); socket.destroy(); };
    const timer = setTimeout(() => stop(new Error('no answer within ' + TIMEOUT_MS / 1000 + ' seconds')), TIMEOUT_MS);
    socket.on('error', stop);
    socket.on('close', () => { clearTimeout(timer); stop(new Error('the collector closed the connection')); });
    socket.on('data', () => { /* syslog has no answers */ });
    socket.once(c.protocol === 'tls' ? 'secureConnect' : 'connect', () => {
      clearTimeout(timer); socket.setKeepAlive(true, 30000); socket.setNoDelay(true); socket.unref();
      resolve({
        key: identity(c), close: () => socket.end(), alive: () => !problem,
        send: (list) => new Promise((ok, no) => {
          if (problem) return no(problem);
          waiting.add(no);
          const late = setTimeout(() => stop(new Error('the collector accepts no data')), TIMEOUT_MS);
          const text = list.map((m) => (c.framing === 'octet' ? Buffer.byteLength(m) + ' ' + m : m + '\n')).join('');
          return socket.write(text, () => { clearTimeout(late); waiting.delete(no); if (problem) no(problem); else ok(); });
        }),
      });
    });
  });
}
const open = (c) => (c.protocol === 'udp' ? openUdp(c) : openStream(c));
function disconnect() { if (connection) connection.close(); connection = null; }
async function send(c, messages) {
  if (connection && (connection.key !== identity(c) || !connection.alive())) disconnect();
  if (!connection) connection = await open(c);
  await connection.send(messages);
}

// ---- What has to be sent ------------------------------------------------------------
// Audit entries after number `after`, oldest first, at most one batch.
async function newestAudit() { let n = 0; await eachEntry((e) => { n = e.seq; return false; }); return n; }
async function auditAfter(after) {
  let batch = []; let newest = null;
  await eachEntry((e) => {
    if (newest === null) { newest = e.seq; if (newest < after) after = 0; } // a new audit trail was started
    if (e.seq <= after) return false;
    batch.push(e); if (batch.length > AUDIT_BATCH) batch.shift();
    return true;
  });
  batch = batch.reverse();
  return { batch, waiting: Math.max(0, (newest || 0) - after) };
}
const logKinds = (c) => c.kinds.filter((k) => k !== 'audit');
function follow(c) {
  const kinds = logKinds(c);
  if (!LOG_DIR || !kinds.length) return null;
  if (!tail) { tail = createTail({ dir: LOG_DIR, kinds }); tail.position = positions.read().files || {}; }
  return tail;
}
// Whatever is switched on starts with what happens from now on, not with a month of old
// entries. `before`: the settings until now, or null when nothing was forwarded.
async function startFromNow(c, before) {
  const had = before && before.enabled ? before.kinds : [];
  const at = positions.read();
  if (!had.includes('audit') || at.audit === null) at.audit = await newestAudit();
  if (LOG_DIR && logKinds(c).length) {
    const t = createTail({ dir: LOG_DIR, kinds: logKinds(c) });
    t.toEnd();
    const known = at.files || {};
    at.files = Object.fromEntries(Object.entries(t.position).map(([name, end]) => [name, at.files && had.includes(parseName(name).kind) ? known[name] || 0 : end]));
  }
  positions.write(at);
}

// One round. Returns true when more is waiting.
async function round(c) {
  const mine = epoch;
  const current = () => { if (mine !== epoch) throw new Error('the settings changed'); };
  const save = (at) => { current(); positions.write(at); };
  const at = positions.read(); let more = false;
  if (c.kinds.includes('audit') && newAudit) {
    newAudit = false;
    if (at.audit === null) { at.audit = await newestAudit(); save(at); }
    const { batch } = await auditAfter(at.audit);
    if (batch.length) { await send(c, batch.map((e) => format('audit', e, c))); at.audit = batch[batch.length - 1].seq; save(at); sent(batch.length); }
    if (batch.length === AUDIT_BATCH) { newAudit = true; more = true; }
  }
  current(); // or the log would be followed with the old kinds from now on
  const t = follow(c);
  if (t) {
    if (!at.files) { t.toEnd(); at.files = t.position; save(at); }
    const { entries, next, bytes } = await t.read();
    if (entries.length) await send(c, entries.map((e) => format(e.action === 'detected' ? 'detected' : 'blocked', e, c)));
    if (bytes) { at.files = next; save(at); t.position = next; more = true; }
    if (entries.length) sent(entries.length);
  }
  return more;
}
function sent(n) { state.last_sent_at = new Date().toISOString(); state.sent += n; state.last_error = ''; state.since = null; pause = 0; }

async function tick() {
  if (busy || changing || Date.now() < nextTry) return;
  const c = getConfig();
  if (!c.enabled) { disconnect(); return; }
  busy = true; const mine = epoch;
  try { while (await round(c) && mine === epoch); if (state.last_error) { state.last_error = ''; state.since = null; } } catch (e) {
    disconnect(); newAudit = true;
    if (mine !== epoch) return;
    if (!state.last_error) { state.since = new Date().toISOString(); console.warn('[aerish-console] forwarding waits, nothing is lost: ' + e.message); }
    state.last_error = e.message;
    pause = Math.min(MAX_PAUSE_MS, pause * 2 || 2000); nextTry = Date.now() + pause;
  } finally { busy = false; }
}
// After a change of settings: try at once with the new ones.
function restart() { epoch += 1; newAudit = true; disconnect(); tail = null; pause = 0; nextTry = 0; state.last_error = ''; state.since = null; }
// For whoever writes the settings (a save, a restore): no round runs while fn does. With new
// settings and the old position it would send old entries, or pass over new ones. When the
// settings are final fn calls begin(): it notes where forwarding begins, and they count.
// When fn puts the old ones back instead, forwarding goes on as if nothing had happened.
const paused = (fn) => withLock('forwarding', async () => {
  let before;
  try { before = getConfig(); } catch (_) { before = { enabled: true, kinds: KINDS }; } // damaged: go on from the noted position
  const begin = async () => {
    const next = getConfig();
    if (isDeepStrictEqual(next, before)) return;
    restart();
    if (next.enabled) await startFromNow(next, before);
  };
  changing = true;
  try { return await fn(begin); } finally { changing = false; }
});
// Saves the given fields.
const change = (patch) => paused(async (begin) => { const next = checkConfig(patch); saveConfig(next); await begin(); return next; });

async function getState() {
  const c = getConfig();
  if (!c.enabled) return { state: 'off', ...state, waiting: { audit: 0, bytes: 0 }, damaged_lines: 0, lost_bytes: 0, reason: null };
  const at = positions.read(); let bytes = 0; let reason = null;
  const wantsLog = c.kinds.some((k) => k !== 'audit');
  if (wantsLog && !LOG_DIR) reason = 'log_unavailable';
  else if (wantsLog && !changing) { try { const t = follow(c); if (at.files) bytes = t.pending(); } catch (_) { reason = 'log_unavailable'; } }
  const audit = c.kinds.includes('audit') && at.audit !== null ? (await auditAfter(at.audit)).waiting : 0;
  return { state: state.last_error ? 'waiting' : reason ? 'limited' : 'ok', ...state, waiting: { audit, bytes }, damaged_lines: tail ? tail.skipped : 0, lost_bytes: tail ? tail.lostBytes : 0, reason };
}
// Sends one test line over a connection of its own.
async function sendTest(c) {
  const link = await open(c);
  try { await link.send([format('test', { timestamp: new Date().toISOString(), action: 'test', severity: 'low', threat: 'test' }, c)]); await new Promise((r) => setTimeout(r, 200)); if (!link.alive()) throw new Error('the collector closed the connection'); } finally { link.close(); }
}

module.exports = { TICK_MS, change, getState, paused, sendTest, tick };
