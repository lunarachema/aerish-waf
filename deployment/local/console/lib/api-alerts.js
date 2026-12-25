'use strict';
// ---------------------------------------------------------------------------
// Alert settings, test messages and the WhatsApp bridge (administrators only).
//   GET, PUT /api/alerts/config   { config, events, secure_modes, status }
//     status: { channels: { <id>: { ok: true|false|null, error, at, last_ok_at, waiting, next_try_at, recipients } },
//               unavailable: { <event>: reason }, open: [..], recent: [..], waiting }
//   POST /api/alerts/test { channel, config }   sends now; 502 with the reason when it fails
//   /api/alerts/whatsapp/...                    handed on to the bridge container
// ---------------------------------------------------------------------------
const { unavailable } = require('./alerts/availability');
const center = require('./alerts/center');
const { waBridge } = require('./alerts/channels');
const { CHANNEL_KEYS, SMTP_SECURE_MODES, loadAlertConfig, mergeConfig, redactConfig, saveAlertConfig } = require('./alerts/config');
const { EVENT_KEYS } = require('./alerts/events');
const { auditLog } = require('./audit');
const { fail } = require('./fail');
const { readJson, sendJson } = require('./http');

function status() {
  const s = center.status();
  const channels = Object.fromEntries(Object.entries(s.channels).map(([id, c]) => [id, {
    ok: c.last_try_at ? !c.last_error : null, error: c.last_error, at: c.last_try_at, last_ok_at: c.last_ok_at, waiting: c.waiting, next_try_at: c.next_try_at, recipients: c.recipients,
  }]));
  return { ...s, channels, unavailable: unavailable() };
}
const answer = (config) => ({ ok: true, config: redactConfig(config), events: EVENT_KEYS, secure_modes: SMTP_SECURE_MODES, status: status() });

// Names of the settings that changed, never their values: some are secrets.
function changedNames(a, b, at = '') {
  return Object.keys(b).flatMap((k) => {
    const [x, y] = [a[k], b[k]]; const name = at ? at + '.' + k : k;
    if (k === 'updated_at' || JSON.stringify(x) === JSON.stringify(y)) return [];
    return y && typeof y === 'object' && !Array.isArray(y) && k !== 'headers' ? changedNames(x || {}, y, name) : [name];
  });
}
async function putConfig(req, res, ctx) {
  const body = await readJson(req); const before = loadAlertConfig();
  const saved = await saveAlertConfig(body);
  const changed = changedNames(before, saved);
  if (changed.length) auditLog(req, 'alerts.config.update', { actor: ctx.user, detail: changed.join(', ').slice(0, 500) });
  return sendJson(res, 200, answer(saved));
}
async function test(req, res, ctx) {
  const body = await readJson(req); const channel = String(body.channel || '').toLowerCase();
  if (!CHANNEL_KEYS.includes(channel)) throw fail(400, 'Choose a channel to test.', null, { field: 'channel' });
  // Only this channel counts: a half finished other one must not stop the test.
  const given = body.config && body.config.channels ? body.config.channels[channel] : undefined;
  const config = mergeConfig(given ? { ...pick(body.config, ['language', 'timezone', 'console_url']), channels: { [channel]: given } } : {});
  const r = await center.testChannel(channel, config);
  auditLog(req, 'alerts.test', { actor: ctx.user, target: channel, result: r.ok ? 'ok' : 'fail', detail: r.ok ? r.detail : r.error });
  const result = { ok: r.ok, detail: r.detail || '', error: r.error || '', recipients: r.recipients };
  if (!r.ok) throw fail(502, 'The test message could not be sent. {reason}', { reason: r.error }, { code: 'not_sent', result });
  return sendJson(res, 200, { ok: true, result });
}
const pick = (o, names) => Object.fromEntries(names.filter((n) => o[n] !== undefined).map((n) => [n, o[n]]));

const BRIDGE = {
  'GET status': () => waBridge('GET', '/status'), 'GET qr': () => waBridge('GET', '/qr'), 'GET groups': () => waBridge('GET', '/groups'),
  'POST login/qr': () => waBridge('POST', '/login/qr'), 'POST logout': () => waBridge('POST', '/logout'),
  'POST pair': (body) => waBridge('POST', '/login/pair', { phone: String(body.phone || '').replace(/[^\d+]/g, '').slice(0, 20) }),
};
// What the bridge says when a login ends (endedText in wa-bridge/main.go), for the translations.
const BRIDGE_SAYS = [
  'The code was not used in time. Ask for a new one.', 'WhatsApp no longer accepts this version of the bridge. Update Aerish WAF.',
  'Update WhatsApp on the phone first, then scan again.', 'WhatsApp ended the connection. Try again in a moment.',
  'The bridge cannot reach WhatsApp. Check whether the server may open connections to web.whatsapp.com.',
];
async function whatsapp(req, res, what, ctx) {
  const handler = Object.hasOwn(BRIDGE, what) ? BRIDGE[what] : null;
  if (!handler) throw fail(404, 'Unknown address.', null, { code: 'not_found' });
  const r = await handler(what === 'POST pair' ? await readJson(req) : {});
  if (what === 'POST logout' || what === 'POST pair') auditLog(req, 'alerts.whatsapp.' + what.slice(5), { actor: ctx.user, result: r.ok ? 'ok' : 'fail' });
  if (r.ok) return sendJson(res, 200, r.data || { ok: true });
  if (r.own || BRIDGE_SAYS.includes(r.error)) throw fail(502, r.error, null, { code: 'whatsapp' });
  throw fail(r.status >= 400 && r.status < 500 && r.status !== 401 ? r.status : 502, 'WhatsApp: {reason}', { reason: r.error }, { code: 'whatsapp' });
}

async function handleAlertsApi(req, res, pathname, method, ctx) {
  switch (method + ' ' + pathname) {
    case 'GET /api/alerts/config': return sendJson(res, 200, answer(loadAlertConfig()));
    case 'PUT /api/alerts/config': return putConfig(req, res, ctx);
    case 'POST /api/alerts/test': return test(req, res, ctx);
    default:
  }
  const sub = '/api/alerts/whatsapp/';
  if (pathname.startsWith(sub)) return whatsapp(req, res, method + ' ' + pathname.slice(sub.length), ctx);
  throw fail(404, 'Unknown address.', null, { code: 'not_found' });
}

module.exports = { handleAlertsApi };
