'use strict';
// ---------------------------------------------------------------------------
// Decides which alerts go out, when, and makes sure they arrive.
//
//   notify(event, payload)   report a problem. Callers may repeat it at every check: the
//                            same problem (same key) is told once, then again only when it
//                            gets worse or after the reminder time.
//   solved(event, payload)   the problem is gone. Says so if the problem was told.
//
// Alerts of a few seconds are put into one message. After a message the next waits:
// one minute when something critical is in it, otherwise five. In quiet hours only
// critical alerts go out; the rest follows as one message in the morning.
// Every channel has its own queue on disk, so a mail server that is down for hours, or a
// restart of the Console, loses nothing.
//
// <data>/alert-state.json: { open, waiting, queue, channels, recent, last_sent }
// ---------------------------------------------------------------------------
const crypto = require('crypto');
const path = require('path');
const { STORE } = require('../config');
const { jsonStore } = require('../json-store');
const channels = require('./channels');
const { CHANNEL_KEYS, isObject, loadAlertConfig } = require('./config');
const { EVENTS } = require('./events');
const { compose, timeZone } = require('./message');

const SECOND = 1000; const MINUTE = 60 * SECOND; const HOUR = 60 * MINUTE;
const seconds = (name, fallback) => (process.env[name] === undefined ? fallback : String(process.env[name]).split(',').map((s) => Math.max(0, Number(s) || 0) * SECOND));
const [GROUP] = seconds('ALERT_GROUP_SECONDS', [15 * SECOND]);
const [GAP_CRITICAL, GAP] = seconds('ALERT_GAP_SECONDS', [MINUTE, 5 * MINUTE]);
const RETRY = seconds('ALERT_RETRY_SECONDS', [10 * SECOND, 30 * SECOND, 2 * MINUTE, 10 * MINUTE, 30 * MINUTE, HOUR, 3 * HOUR, 6 * HOUR]);
const MAX_QUEUE = 100; const MAX_RECENT = 50; const MAX_OPEN = 1000;
const FORGET = 7 * 24 * HOUR; // an open problem nobody has reported any more
const RANK = { info: 1, warning: 2, critical: 3 };

const store = jsonStore(path.join(path.dirname(STORE), 'alert-state.json'), {}, { secret: true, check: isObject });
let state = null;
function load() {
  if (state) return state;
  let s = {};
  try { s = store.read(); } catch (e) { console.error('[aerish-alert] ' + e.message + ' Starting with an empty alert history.'); }
  const list = (v) => (Array.isArray(v) ? v : []);
  state = { open: isObject(s.open) ? s.open : {}, waiting: list(s.waiting), queue: list(s.queue), channels: isObject(s.channels) ? s.channels : {}, recent: list(s.recent), last_sent: Number(s.last_sent) || 0 };
  return state;
}
function save() { try { store.write(state); } catch (e) { console.error('[aerish-alert] the alert state could not be saved: ' + e.message); } }

const iso = (ms) => new Date(ms).toISOString();
const idOf = (event, key) => event + '|' + key;

function repeatDue(def, open, cfg, now) {
  if (def.stage) return false; // told again at the next stage only
  const pause = open.severity === 'critical' ? cfg.repeat_hours * HOUR : 24 * HOUR;
  return pause > 0 && now - open.told_at >= pause;
}

// Returns what happened: { sent: 'waiting' } or { skipped: reason }.
function notify(event, payload = {}, { now = Date.now() } = {}) {
  const def = EVENTS[event];
  if (!def) throw new Error('unknown alert: ' + event);
  const cfg = loadAlertConfig();
  if (!cfg.enabled) return { skipped: 'alerts_off' };
  if (!cfg.events[event]) return { skipped: 'event_off' };
  const s = load(); const key = String(def.key(payload)); const id = idOf(event, key); const severity = def.severity(payload);
  const stage = def.stage ? def.stage(payload, cfg) : undefined;
  if (stage === null) return { skipped: 'not_yet' };
  const open = s.open[id];
  if (open) {
    open.seen_at = now;
    const worse = RANK[severity] > RANK[open.severity] || (stage !== undefined && stage < open.stage);
    const again = def.kind === 'notice' ? now - open.told_at >= (def.again || 0) * MINUTE && !!def.again : repeatDue(def, open, cfg, now);
    if (!worse && !again) return { skipped: 'already_told' };
  } else if (Object.keys(s.open).length >= MAX_OPEN) return { skipped: 'too_many' };
  s.open[id] = { event, key, severity, stage, payload, since: open ? open.since : iso(now), seen_at: now, told_at: now };
  s.waiting = s.waiting.filter((w) => idOf(w.event, w.key) !== id);
  s.waiting.push({ event, key, severity, state: def.kind, payload, at: iso(now) });
  save();
  return { sent: 'waiting' };
}

function solved(event, payload = {}, { now = Date.now() } = {}) {
  const def = EVENTS[event];
  if (!def || !def.done) throw new Error('unknown alert: ' + event);
  const s = load(); const key = String(def.key(payload)); const id = idOf(event, key); const open = s.open[id];
  if (!open) return { skipped: 'not_open' };
  delete s.open[id];
  const unsaid = s.waiting.some((w) => idOf(w.event, w.key) === id && w.state !== 'solved');
  s.waiting = s.waiting.filter((w) => idOf(w.event, w.key) !== id);
  const cfg = loadAlertConfig();
  if (!unsaid && cfg.enabled && cfg.send_solved && cfg.events[event]) s.waiting.push({ event, key, severity: open.severity, state: 'solved', payload: { ...open.payload, ...payload }, at: iso(now) });
  save();
  return { sent: 'waiting' };
}
// The subject no longer exists (a deleted site): nothing to report any more.
function forget(event, key) {
  const s = load(); const id = idOf(event, String(key));
  if (!s.open[id]) return;
  delete s.open[id]; s.waiting = s.waiting.filter((w) => idOf(w.event, w.key) !== id);
  save();
}
// Open problems of one event, so that a watcher can report the ones that are gone.
const openOf = (event) => Object.values(load().open).filter((o) => o.event === event);

// ---- Quiet hours ------------------------------------------------------------
function isQuiet(cfg, now) {
  if (!cfg.quiet_hours.enabled) return false;
  const { from, to } = cfg.quiet_hours;
  const clock = new Intl.DateTimeFormat('en-GB', { timeZone: timeZone(cfg), hour: '2-digit', minute: '2-digit', hourCycle: 'h23' }).format(new Date(now));
  return from <= to ? clock >= from && clock < to : clock >= from || clock < to;
}

// ---- Waiting alerts -> one message -> one queue entry per channel -------------
function flush(now = Date.now()) {
  const s = load();
  if (!s.waiting.length) return false;
  const cfg = loadAlertConfig();
  if (!cfg.enabled) { s.waiting = []; save(); return false; }
  const ready = s.waiting.filter((w) => w.severity === 'critical' || !isQuiet(cfg, now));
  if (!ready.length) return false;
  const oldest = Math.min(...ready.map((w) => Date.parse(w.at)));
  const gap = ready.some((w) => w.severity === 'critical') ? GAP_CRITICAL : GAP;
  if (now - oldest < GROUP || now - s.last_sent < gap) return false;
  s.waiting = s.waiting.filter((w) => !ready.includes(w));
  s.last_sent = now;
  const on = CHANNEL_KEYS.filter((c) => cfg.channels[c].enabled);
  const message = compose(ready, cfg);
  const id = crypto.randomUUID();
  for (const channel of on) s.queue.push({ id, channel, message, attempts: 0, next_at: now, created_at: iso(now) });
  for (const channel of on) {
    const mine = s.queue.filter((q) => q.channel === channel);
    if (mine.length > MAX_QUEUE) s.queue = s.queue.filter((q) => !mine.slice(0, mine.length - MAX_QUEUE).includes(q));
  }
  s.recent.unshift({ id, at: iso(now), subject: message.subject, count: ready.length, severity: message.severity, channels: Object.fromEntries(on.map((c) => [c, 'waiting'])) });
  s.recent.length = Math.min(s.recent.length, MAX_RECENT);
  save();
  return true;
}

// ---- Delivery ----------------------------------------------------------------
function note(channel, r, now) {
  const c = load().channels[channel] || (load().channels[channel] = {});
  c.last_try_at = iso(now);
  if (r.ok) c.last_ok_at = iso(now);
  if (r.error) Object.assign(c, { last_error: r.error, last_error_at: iso(now) }); else Object.assign(c, { last_error: '', last_error_at: null });
  if (r.recipients) c.recipients = r.recipients.map(({ address, ok, error }) => ({ address, ok, error }));
}
const busy = new Set();
async function deliver(entry, cfg, now) {
  const s = load();
  const r = await channels.send(entry.channel, cfg.channels[entry.channel], entry.message, { id: entry.id, to: entry.to });
  note(entry.channel, r, now);
  const seen = s.recent.find((x) => x.id === entry.id);
  // Mail: only the people who have not received it yet, and only if trying again can help.
  const again = r.recipients ? r.recipients.filter((x) => !x.ok && !x.permanent).map((x) => x.address) : [];
  const finished = r.recipients ? !again.length : r.ok || r.permanent;
  entry.attempts += 1;
  const giveUp = entry.attempts > RETRY.length;
  if (finished || giveUp) {
    s.queue = s.queue.filter((q) => q !== entry);
    if (seen) seen.channels[entry.channel] = r.ok ? (r.error ? 'partly' : 'sent') : 'failed';
  } else {
    if (r.recipients) entry.to = again;
    entry.next_at = now + Math.max(RETRY[entry.attempts - 1], (r.retryAfter || 0) * SECOND);
  }
  save();
  if (r.ok) console.log('[aerish-alert] sent through ' + entry.channel);
  else console.warn('[aerish-alert] ' + entry.channel + ' failed' + (finished || giveUp ? ', giving up' : ', trying again later') + ': ' + r.error);
}

// One pass: build due messages, then one delivery per channel. Resolves when they ended.
async function tick(now = Date.now()) {
  const s = load();
  flush(now);
  for (const [id, o] of Object.entries(s.open)) if (now - o.seen_at > FORGET) { delete s.open[id]; }
  if (!s.queue.length) return;
  const cfg = loadAlertConfig();
  const stale = s.queue.filter((q) => !cfg.channels[q.channel] || !cfg.channels[q.channel].enabled || !cfg.enabled);
  if (stale.length) { s.queue = s.queue.filter((q) => !stale.includes(q)); save(); }
  await Promise.all(CHANNEL_KEYS.map(async (channel) => {
    if (busy.has(channel)) return;
    // A message that has to wait for its next attempt does not hold up newer ones.
    const next = s.queue.find((q) => q.channel === channel && q.next_at <= now);
    if (!next) return;
    busy.add(channel);
    try { await deliver(next, cfg, now); } finally { busy.delete(channel); }
  }));
}

async function testChannel(name, cfg) {
  const message = compose([{ event: 'test', key: 'test', state: 'test', severity: 'info', payload: { channel: name }, at: iso(Date.now()) }], cfg);
  const r = await channels.send(name, cfg.channels[name], message);
  note(name, r, Date.now()); save();
  return r;
}

function status() {
  const s = load();
  const mine = (c) => s.queue.filter((q) => q.channel === c);
  return {
    channels: Object.fromEntries(CHANNEL_KEYS.map((c) => {
      const x = s.channels[c] || {}; const q = mine(c);
      return [c, {
        last_try_at: x.last_try_at || null, last_ok_at: x.last_ok_at || null, last_error: x.last_error || '', last_error_at: x.last_error_at || null,
        recipients: x.recipients || [], waiting: q.length, next_try_at: q.length ? iso(Math.min(...q.map((e) => e.next_at))) : null,
      }];
    })),
    open: Object.values(s.open).filter((o) => EVENTS[o.event] && EVENTS[o.event].kind === 'problem').map(({ event, key, severity, since, payload }) => ({ event, key, severity, since, payload })),
    recent: s.recent, waiting: s.waiting.length,
  };
}

module.exports = { forget, isQuiet, notify, openOf, solved, status, testChannel, tick };
