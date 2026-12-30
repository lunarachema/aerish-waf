'use strict';

const crypto = require('crypto');

// ---------------------------------------------------------------------------
// HTTP plumbing
// ---------------------------------------------------------------------------
// Throw this anywhere in a request handler; the router turns it into an answer.
// `extra` (field, code, errors...) is copied into the JSON body.
class HttpError extends Error {
  constructor(status, message, extra) { super(message); this.status = status; this.extra = extra || null; }
}

// A body that says ok:false never leaves with a 2xx status, so scripts, monitors
// and the WAF can rely on the status code alone.
function sendJson(res, status, obj) {
  if (status < 300 && obj && obj.ok === false) status = 400;
  const body = JSON.stringify(obj);
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': Buffer.byteLength(body),
    'Cache-Control': 'no-store',
    'X-Content-Type-Options': 'nosniff',
  });
  res.end(body);
}
const BODY_LIMIT = 1024 * 1024;
function readBody(req, limit = BODY_LIMIT) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let size = 0;
    req.on('data', (c) => {
      if (size > limit) return; // already refused; ignore the rest
      size += c.length;
      if (size > limit) { chunks.length = 0; reject(new HttpError(413, 'The request is too large.', { code: 'too_large' })); return; }
      chunks.push(c);
    });
    // Joined as bytes first: a UTF-8 character may be split across two chunks.
    req.on('end', () => { if (size <= limit) resolve(Buffer.concat(chunks).toString('utf8')); });
    req.on('error', reject);
  });
}
// JSON may have a key "__proto__". Code that copies such a body key by key would change the
// prototype of every object in this process.
function hasProtoKey(v) {
  const todo = [v];
  while (todo.length) {
    const o = todo.pop();
    if (!o || typeof o !== 'object') continue;
    if (Object.hasOwn(o, '__proto__')) return true;
    for (const x of Object.values(o)) if (x && typeof x === 'object') todo.push(x);
  }
  return false;
}
// Body as a JSON object. An empty body is {}; anything that is not an object is a 400.
async function readJson(req, limit) {
  const raw = await readBody(req, limit);
  if (!raw.trim()) return {};
  let v;
  try { v = JSON.parse(raw); } catch (_) { throw new HttpError(400, 'The request body is not valid JSON.', { code: 'bad_json' }); }
  if (!v || typeof v !== 'object' || Array.isArray(v)) throw new HttpError(400, 'The request body must be a JSON object.', { code: 'bad_json' });
  // The name can only be there as it is or with escaped characters.
  if (/__proto__|\\u00/.test(raw) && hasProtoKey(v)) throw new HttpError(400, 'A setting cannot be called __proto__.', { code: 'bad_name', field: '__proto__' });
  return v;
}
function sendHtml(res, status, html, headers) {
  res.writeHead(status, {
    ...(headers || {}),
    'Content-Type': 'text/html; charset=utf-8',
    'Content-Length': Buffer.byteLength(html),
    'Cache-Control': 'no-store',
  });
  res.end(html);
}
function redirect(res, location) {
  res.writeHead(302, { Location: location });
  res.end();
}
// ---------------------------------------------------------------------------
// Authentication: HMAC-signed session cookie (zero-dependency, stdlib crypto)
// ---------------------------------------------------------------------------
function b64url(buf) {
  return Buffer.from(buf).toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}
function b64urlDecode(s) {
  s = String(s).replace(/-/g, '+').replace(/_/g, '/');
  while (s.length % 4) s += '=';
  return Buffer.from(s, 'base64');
}
// Percent-decoding that never throws. Visitors and scanners send values such as
// "50%" that are not valid percent-encoding; those are kept as they were sent.
function safeDecode(v) {
  try { return decodeURIComponent(v); } catch (_) { return v; }
}
function parseCookies(req) {
  const out = {};
  const h = req.headers.cookie;
  if (!h) return out;
  for (const part of h.split(';')) {
    const i = part.indexOf('=');
    if (i === -1) continue;
    out[part.slice(0, i).trim()] = safeDecode(part.slice(i + 1).trim());
  }
  return out;
}
function safeEq(a, b) {
  const ba = Buffer.from(String(a)), bb = Buffer.from(String(b));
  if (ba.length !== bb.length) { crypto.timingSafeEqual(bb, bb); return false; }
  return crypto.timingSafeEqual(ba, bb);
}
function parseForm(body) {
  const out = {};
  for (const pair of String(body || '').split('&')) {
    const i = pair.indexOf('=');
    if (i === -1) continue;
    const k = safeDecode(pair.slice(0, i).replace(/\+/g, ' '));
    const v = safeDecode(pair.slice(i + 1).replace(/\+/g, ' '));
    out[k] = v;
  }
  return out;
}

module.exports = {
  HttpError, b64url, b64urlDecode, parseCookies, parseForm, readBody, readJson, redirect,
  safeDecode, safeEq, sendHtml, sendJson,
};
