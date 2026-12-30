'use strict';
// ---------------------------------------------------------------------------
// Delivers one finished message to one channel.
//
//   send(name, channel, message, { id, to }) -> { ok, detail | error, permanent, recipients? }
//
// message: { subject, title, text (complete plain text), html, link, severity, facts, payload }
// Never throws, never follows redirects, never puts a secret into an error text.
// ---------------------------------------------------------------------------
const crypto = require('crypto');
const http = require('http');
const https = require('https');
const tls = require('tls');
const { URL } = require('url');
const { ipMatcher } = require('../client-address');
const { lookup, refusal } = require('../cloud-addresses');
const { secretsOf } = require('./config');
const { sendMail } = require('./smtp');

const TIMEOUT = Math.max(200, Number(process.env.ALERT_TIMEOUT_MS) || 8000);
const FROM_NAME = String(process.env.ALERT_FROM_NAME || 'Aerish WAF').trim() || 'Aerish WAF';
const TELEGRAM = String(process.env.TELEGRAM_API_URL || 'https://api.telegram.org').replace(/\/+$/, '');
// Optional WhatsApp bridge (a separate container that keeps the WhatsApp session).
const WA_URL = String(process.env.WA_BRIDGE_URL || '').replace(/\/+$/, '');
const WA_TOKEN = String(process.env.WA_BRIDGE_TOKEN || '');

// Services of the own network answer a Console as they answer nobody outside, and what they say
// may be worth keeping: the page shows only the status, the log of the Console the rest.
const inside = ipMatcher(['10.0.0.0/8', '100.64.0.0/10', '127.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '::1', 'fc00::/7']);

// One HTTP request with a limit on the total time. Never rejects.
function request(method, url, { headers = {}, body, ca, verify = true, limit = 64 * 1024, timeout = TIMEOUT } = {}) {
  return new Promise((resolve) => {
    let u;
    try { u = new URL(url); } catch (_) { resolve({ status: 0, error: 'Enter a complete web address that starts with https://.', permanent: true }); return; }
    if (refusal(u.hostname)) { resolve({ status: 0, error: refusal(u.hostname).message, permanent: true }); return; }
    const secure = u.protocol === 'https:';
    const data = body === undefined ? null : Buffer.from(body);
    const options = {
      method, agent: false, lookup, headers: { 'User-Agent': 'aerish-waf-console', ...headers, ...(data ? { 'Content-Length': data.length } : {}) },
      ...(secure ? { rejectUnauthorized: verify, ...(ca ? { ca: [...tls.rootCertificates, ca] } : {}) } : {}),
    };
    let req;
    const timer = setTimeout(() => req.destroy(Object.assign(new Error('no answer in time'), { code: 'ETIMEDOUT' })), timeout);
    const done = (r) => { clearTimeout(timer); resolve(r); };
    try {
      req = (secure ? https : http).request(u, options, (res) => {
        const chunks = []; let size = 0; const own = inside(res.socket.remoteAddress);
        res.on('data', (c) => { size += c.length; if (size <= limit) chunks.push(c); else res.destroy(); });
        res.on('close', () => done({ status: res.statusCode, own, text: Buffer.concat(chunks).toString('utf8'), retryAfter: Number(res.headers['retry-after']) || 0 }));
        res.on('error', () => {});
      });
    } catch (e) { done({ status: 0, error: e.message, permanent: true }); return; }
    req.on('error', (e) => done({ status: 0, error: e.message, permanent: /CERT|SELF_SIGNED|UNABLE_TO_/.test(String(e.code)) }));
    req.end(data || undefined);
  });
}

// Network trouble, 408, 429 and 5xx pass by themselves; other answers need a person.
function verdict(r, extra) {
  if (r.status >= 200 && r.status < 300) return { ok: true, detail: 'Accepted (HTTP ' + r.status + ').' };
  if (!r.status) return { ok: false, permanent: !!r.permanent, error: 'The service cannot be reached: ' + r.error };
  const passing = r.status === 408 || r.status === 429 || r.status >= 500;
  return { ok: false, permanent: !passing, retryAfter: r.retryAfter, ...answered(r, extra && extra(r)) };
}
function answered(r, reason) {
  const said = String(reason || r.text || '').replace(/\s+/g, ' ').trim().slice(0, 200); const status = 'The service answered HTTP ' + r.status;
  return r.own && said && !reason ? { error: status + '. The log of the Console has its words.', said } : { error: status + (said ? ': ' + said : '') };
}
const postJson = (url, value, options = {}) => request('POST', url, { ...options, body: JSON.stringify(value), headers: { 'Content-Type': 'application/json; charset=utf-8', ...(options.headers || {}) } });
const cut = (s, max) => (s.length > max ? s.slice(0, max - 3) + '...' : s);
const slackEscape = (s) => s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');

// Teams: an adaptive card works with Workflows and with the older connector addresses.
// Card texts understand Markdown, so its signs in values coming from outside are defused.
function teamsCard(m) {
  const plain = (s) => String(s).replace(/([\\`*_[\]()#])/g, '\\$1');
  const color = { critical: 'Attention', warning: 'Warning' }[m.severity] || 'Default';
  const body = [{ type: 'TextBlock', text: plain(m.subject), weight: 'Bolder', size: 'Medium', color, wrap: true },
    ...m.text.split('\n').slice(1).filter(Boolean).map((line) => ({ type: 'TextBlock', text: line === m.link ? line : plain(line), wrap: true, spacing: 'Small' }))];
  return { type: 'message', attachments: [{ contentType: 'application/vnd.microsoft.card.adaptive', contentUrl: null, content: {
    $schema: 'http://adaptivecards.io/schemas/adaptive-card.json', type: 'AdaptiveCard', version: '1.4', body,
    ...(m.link ? { actions: [{ type: 'Action.OpenUrl', title: m.linkText, url: m.link }] } : {}),
  } }] };
}

// Receivers check: hex(HMAC-SHA256(secret, timestamp + "." + body)). The id stays the
// same when a delivery is repeated, so a receiver can drop doubles.
function signature(secret, timestamp, body) { return 'sha256=' + crypto.createHmac('sha256', secret).update(timestamp + '.' + body).digest('hex'); }

const SENDERS = {
  smtp: async (c, m, { to }) => sendMail({ ...c, to: to || c.to }, m, { timeout: TIMEOUT, name: FROM_NAME }),
  slack: async (c, m) => verdict(await postJson(c.webhook_url, { text: slackEscape(cut(m.text, 3500)) })),
  discord: async (c, m) => verdict(await postJson(c.webhook_url, { content: cut(m.text, 2000), allowed_mentions: { parse: [] } })),
  teams: async (c, m) => {
    const r = await postJson(c.webhook_url, teamsCard(m));
    // The older connectors report failures with status 200 and a sentence.
    if (r.status === 200 && /failed|error/i.test(r.text)) return { ok: false, permanent: false, ...answered(r) };
    return verdict(r);
  },
  telegram: async (c, m) => verdict(
    await postJson(TELEGRAM + '/bot' + encodeURIComponent(c.bot_token).replace(/%3A/gi, ':') + '/sendMessage', { chat_id: c.chat_id, text: cut(m.text, 4096), disable_web_page_preview: true }),
    (r) => { try { return JSON.parse(r.text).description; } catch (_) { return ''; } },
  ),
  webhook: async (c, m, { id }) => {
    const body = JSON.stringify(m.payload); const timestamp = String(Math.floor(Date.now() / 1000));
    const headers = { ...c.headers, 'X-Aerish-Delivery': id, 'X-Aerish-Timestamp': timestamp, ...(c.secret ? { 'X-Aerish-Signature': signature(c.secret, timestamp, body) } : {}) };
    return verdict(await request('POST', c.url, { body, ca: c.ca_pem, verify: c.tls_verify, headers: { 'Content-Type': 'application/json; charset=utf-8', ...headers } }));
  },
  whatsapp: async (c, m) => {
    const r = await waBridge('POST', '/send', { to: c.target, text: m.text });
    return r.ok ? { ok: true, detail: 'Accepted (HTTP ' + r.status + ').' } : { ok: false, permanent: !waBridgeConfigured(), error: r.error };
  },
};

function waBridgeConfigured() { return !!(WA_URL && WA_TOKEN); }
// { ok, status, data } or { ok: false, status, error, own }; own = our sentence, which has a translation
async function waBridge(method, path, body) {
  if (!waBridgeConfigured()) return { ok: false, status: 0, own: true, error: 'The WhatsApp bridge is not installed. Start the WhatsApp service and set WA_BRIDGE_URL and WA_BRIDGE_TOKEN.' };
  const r = await request(method, WA_URL + path, {
    headers: { Authorization: 'Bearer ' + WA_TOKEN, Accept: 'application/json', ...(body ? { 'Content-Type': 'application/json' } : {}) },
    body: body ? JSON.stringify(body) : undefined, limit: 512 * 1024,
    ...(path.startsWith('/login/') ? { timeout: 35000 } : {}), // the bridge first waits for a code from WhatsApp
  });
  let data = null; try { data = JSON.parse(r.text); } catch (_) { /* not JSON */ }
  if (r.status >= 200 && r.status < 300) return { ok: true, status: r.status, data };
  if (data && data.error) return { ok: false, status: r.status, error: data.error };
  return { ok: false, status: r.status, own: true, error: (r.status ? 'The WhatsApp bridge answered HTTP ' + r.status + '.' : 'The WhatsApp bridge cannot be reached: ' + r.error) };
}

async function send(name, channel, message, options = {}) {
  let r;
  try { r = await SENDERS[name](channel, message, { id: options.id || crypto.randomUUID(), to: options.to }); } catch (e) { r = { ok: false, permanent: false, error: String(e && e.message) }; }
  const secrets = secretsOf(name, channel);
  const clean = (s) => secrets.reduce((t, v) => t.split(v).join('***'), String(s));
  if (r.error) r.error = clean(r.error);
  if (r.said) console.warn('[aerish-console] alerts: ' + name + ' answered: ' + clean(r.said).replace(/[^\x20-\x7e]/g, ' '));
  delete r.said;
  for (const x of r.recipients || []) if (x.error) x.error = clean(x.error);
  return r;
}

module.exports = { send, waBridge };
