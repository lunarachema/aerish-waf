'use strict';
// ---------------------------------------------------------------------------
// Sends one message to several people over SMTP (Node standard library only).
//
//   secure 'starttls'  plain connection that must become encrypted (port 587)
//          'tls'       encrypted from the start (port 465)
//          'none'      no encryption (a relay on the same trusted network)
//
// The server certificate is checked before the password is sent, unless tls_verify is
// false. Each person gets their own message, so one refused address stops nobody else.
//
//   sendMail(cfg, { subject, text, html }, { timeout }) ->
//     { ok, detail | error, permanent, recipients: [{ address, ok, error, permanent }] }
//   permanent: trying again will not help until somebody changes the settings.
// ---------------------------------------------------------------------------
const crypto = require('crypto');
const net = require('net');
const os = require('os');
const tls = require('tls');
const { lookup, refusal } = require('../cloud-addresses');

class MailError extends Error {
  constructor(message, permanent = false) { super(message); this.permanent = permanent; }
}
const isPermanent = (code) => code >= 500;

// Reads replies and writes commands. A reply may have several lines ("250-", "250 ").
class Conversation {
  constructor(socket, timeout) { this.timeout = timeout; this.attach(socket); }
  attach(socket) {
    this.socket = socket; this.buffer = ''; this.lines = []; this.replies = []; this.waiting = null; this.failure = null;
    this.onData = (d) => this.receive(d);
    this.onError = (e) => this.fail(new MailError('The connection to the mail server broke: ' + e.message));
    this.onClose = () => this.fail(new MailError('The mail server closed the connection.'));
    socket.on('data', this.onData); socket.on('error', this.onError); socket.on('close', this.onClose);
  }
  // Bytes that arrived before encryption started must not be read as replies afterwards.
  detach() {
    this.socket.off('data', this.onData); this.socket.off('error', this.onError); this.socket.off('close', this.onClose);
    return this.socket;
  }
  receive(data) {
    this.buffer += data.toString('latin1');
    if (this.buffer.length > 64 * 1024) { this.fail(new MailError('The mail server sent an answer that is too long.')); return; }
    for (let i = this.buffer.indexOf('\n'); i !== -1; i = this.buffer.indexOf('\n')) {
      const line = this.buffer.slice(0, i).replace(/\r$/, ''); this.buffer = this.buffer.slice(i + 1);
      this.lines.push(line.slice(4));
      if (/^\d{3}-/.test(line)) continue;
      const reply = { code: parseInt(line, 10) || 0, lines: this.lines, text: line.slice(0, 200) };
      this.lines = [];
      if (this.waiting) { const w = this.waiting; this.waiting = null; w.resolve(reply); } else this.replies.push(reply);
    }
  }
  fail(e) { this.failure = this.failure || e; if (this.waiting) { const w = this.waiting; this.waiting = null; w.reject(this.failure); } }
  reply() {
    if (this.replies.length) return Promise.resolve(this.replies.shift());
    if (this.failure) return Promise.reject(this.failure);
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => this.fail(new MailError('The mail server did not answer in time.')), this.timeout);
      this.waiting = { resolve: (v) => { clearTimeout(timer); resolve(v); }, reject: (e) => { clearTimeout(timer); reject(e); } };
    });
  }
  // Send one command and insist on the expected answer. `failed` starts the error sentence.
  async command(line, expected, failed) {
    if (line !== null) this.socket.write(line + '\r\n');
    const r = await this.reply();
    if (!expected.includes(r.code)) throw new MailError(failed + ': ' + r.text, isPermanent(r.code));
    return r;
  }
}

function connect(options, secure, timeout) {
  return new Promise((resolve, reject) => {
    if (!options.socket && refusal(options.host)) { reject(new MailError('The mail server cannot be reached: ' + refusal(options.host).message, true)); return; }
    const socket = secure ? tls.connect({ ...options, lookup }) : net.connect({ ...options, lookup });
    const timer = setTimeout(() => { socket.destroy(); reject(new MailError('The mail server cannot be reached: no answer in time.')); }, timeout);
    socket.once(secure ? 'secureConnect' : 'connect', () => { clearTimeout(timer); socket.off('error', failed); resolve(socket); });
    function failed(e) { clearTimeout(timer); socket.destroy(); reject(connectError(e)); }
    socket.on('error', failed);
  });
}
function connectError(e) {
  const certificate = /^(ERR_TLS_CERT|CERT_|DEPTH_ZERO|SELF_SIGNED|UNABLE_TO|ERR_SSL|EPROTO)/.test(String(e.code || ''));
  return certificate
    ? new MailError('The certificate of the mail server is not trusted: ' + e.message, true)
    : new MailError('The mail server cannot be reached: ' + e.message);
}
function tlsOptions(cfg) {
  const own = cfg.ca_pem ? { ca: [...tls.rootCertificates, cfg.ca_pem] } : {};
  return { servername: net.isIP(cfg.host) ? '' : cfg.host, host: cfg.host, rejectUnauthorized: cfg.tls_verify !== false, minVersion: 'TLSv1.2', ...own };
}

const ehloName = () => { const h = os.hostname(); return /^[A-Za-z0-9.-]{1,200}$/.test(h) ? h : 'aerish-console'; };
async function hello(c) {
  c.socket.write('EHLO ' + ehloName() + '\r\n');
  const r = await c.reply();
  if (r.code === 250) return r.lines.map((l) => l.toUpperCase());
  await c.command('HELO ' + ehloName(), [250], 'The mail server refused the connection');
  return [];
}
async function signIn(c, features, user, pass) {
  const refused = 'The mail server refused the user name or password';
  const offer = (features.find((l) => /^AUTH[ =]/.test(l)) || '').split(/[ =]/).slice(1);
  if (!offer.length) throw new MailError('The mail server does not offer sign-in. Remove the user name, or use encryption.', true);
  const b64 = (s) => Buffer.from(s, 'utf8').toString('base64');
  if (offer.includes('PLAIN')) { await c.command('AUTH PLAIN ' + b64('\0' + user + '\0' + pass), [235], refused); return; }
  if (!offer.includes('LOGIN')) throw new MailError('The mail server offers no sign-in method that the Console knows (PLAIN or LOGIN).', true);
  await c.command('AUTH LOGIN', [334], refused);
  await c.command(b64(user), [334], refused);
  await c.command(b64(pass), [235], refused);
}

// ---- The message --------------------------------------------------------------
const oneLine = (s) => String(s === undefined || s === null ? '' : s).replace(/[\0-\x1f\x7f]+/g, ' ').trim();
// RFC 2047: encoded words of at most 75 characters, never cutting a UTF-8 character.
function headerText(value) {
  const s = oneLine(value);
  if (/^[\x20-\x7e]*$/.test(s) && s.length < 900) return s;
  const words = []; let part = '';
  for (const ch of s) {
    if (Buffer.byteLength(part + ch) > 45) { words.push(part); part = ''; }
    part += ch;
  }
  if (part) words.push(part);
  return words.map((w) => '=?UTF-8?B?' + Buffer.from(w).toString('base64') + '?=').join('\r\n ');
}
const base64Lines = (s) => Buffer.from(String(s).replace(/\r?\n/g, '\r\n'), 'utf8').toString('base64').replace(/.{76}/g, '$&\r\n');

function buildMessage({ from, to, name, subject, text, html }) {
  const boundary = 'aerish-' + crypto.randomBytes(12).toString('hex');
  const head = [
    'From: ' + (/^[A-Za-z0-9 ]+$/.test(oneLine(name)) ? oneLine(name) : headerText(name)) + ' <' + from + '>', 'To: ' + to, 'Subject: ' + headerText(subject),
    'Date: ' + new Date().toUTCString().replace('GMT', '+0000'), 'Message-ID: <' + crypto.randomUUID() + '@' + (from.split('@')[1] || ehloName()) + '>',
    'MIME-Version: 1.0', 'Auto-Submitted: auto-generated', 'Content-Type: multipart/alternative; boundary="' + boundary + '"',
  ];
  const part = (type, body) => ['--' + boundary, 'Content-Type: ' + type + '; charset=utf-8', 'Content-Transfer-Encoding: base64', '', base64Lines(body)];
  return [...head, '', ...part('text/plain', text), ...(html ? part('text/html', html) : []), '--' + boundary + '--', ''].join('\r\n');
}

async function open(cfg, timeout) {
  const secure = cfg.secure === 'tls';
  const c = new Conversation(await connect({ ...(secure ? tlsOptions(cfg) : { host: cfg.host }), port: cfg.port }, secure, timeout), timeout);
  try {
    await c.command(null, [220], 'The mail server refused the connection');
    let features = await hello(c);
    if (cfg.secure === 'starttls') {
      if (!features.some((l) => l.startsWith('STARTTLS'))) throw new MailError('The mail server does not offer encryption (STARTTLS), so nothing was sent. Check the port, or choose another security setting.', true);
      await c.command('STARTTLS', [220], 'The mail server refused to start encryption');
      const plain = c.detach();
      plain.on('error', () => {}); // reported by the encrypted socket on top of it
      c.attach(await connect({ ...tlsOptions(cfg), socket: plain }, true, timeout));
      features = await hello(c); // no new greeting after STARTTLS; the client speaks first
    }
    if (cfg.user && cfg.pass) await signIn(c, features, cfg.user, cfg.pass);
    return c;
  } catch (e) { c.socket.destroy(); throw e; }
}

async function deliver(c, cfg, address, message) {
  await c.command('MAIL FROM:<' + cfg.from + '>', [250], 'The mail server refused the sender');
  await c.command('RCPT TO:<' + address + '>', [250, 251], 'The mail server refused this recipient');
  await c.command('DATA', [354], 'The mail server refused the message');
  // A line that starts with a dot would end the message early. Base64 never does, but
  // headers might.
  const data = buildMessage({ ...message, from: cfg.from, to: address }).replace(/^\./gm, '..');
  await c.command(data + '.', [250], 'The mail server refused the message');
}

async function sendMail(cfg, message, { timeout = 10000, name = 'Aerish WAF' } = {}) {
  const safe = (a) => a && !/[\s<>\0-\x1f\x7f]/.test(a);
  if (!cfg.host) return { ok: false, permanent: true, error: 'Enter the address of the mail server.', recipients: [] };
  if (!safe(cfg.from)) return { ok: false, permanent: true, error: 'Enter the sender address.', recipients: [] };
  if (!cfg.to.length || !cfg.to.every(safe)) return { ok: false, permanent: true, error: 'Enter at least one recipient.', recipients: [] };
  let c;
  try { c = await open(cfg, timeout); } catch (e) { return { ok: false, permanent: !!e.permanent, error: e.message, recipients: cfg.to.map((address) => ({ address, ok: false, permanent: !!e.permanent, error: e.message })) }; }
  const recipients = [];
  for (const address of cfg.to) {
    try {
      if (recipients.some((r) => !r.ok)) await c.command('RSET', [250], 'The mail server refused the message');
      await deliver(c, cfg, address, { name, ...message });
      recipients.push({ address, ok: true, error: null, permanent: false });
    } catch (e) { recipients.push({ address, ok: false, error: e.message, permanent: !!e.permanent }); }
  }
  try { c.socket.write('QUIT\r\n'); c.socket.end(); } catch (_) { /* already closed */ }
  c.detach().on('error', () => {}); setTimeout(() => c.socket.destroy(), 1000).unref();
  const failed = recipients.filter((r) => !r.ok);
  return {
    ok: failed.length < recipients.length, recipients, permanent: failed.length > 0 && failed.every((r) => r.permanent),
    ...(failed.length ? { error: failed[0].address + ': ' + failed[0].error } : {}),
    detail: 'Sent to ' + (recipients.length - failed.length) + ' of ' + recipients.length + ' recipients.',
  };
}

module.exports = { sendMail };
