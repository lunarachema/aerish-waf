'use strict';

const net = require('net');
const { ipMatcher } = require('./client-address');


function ipv4ToInt(ip) {
  const parts = String(ip || '').split('.').map((p) => parseInt(p, 10));
  if (parts.length !== 4 || parts.some((p) => !(p >= 0 && p <= 255))) return null;
  return (((parts[0] << 24) >>> 0) + (parts[1] << 16) + (parts[2] << 8) + parts[3]) >>> 0;
}

function parseIpv6(ip) {
  let s = String(ip || '').toLowerCase().split('%')[0];
  if (!s) return null;
  if (s.includes('.')) {
    const i = s.lastIndexOf(':');
    const v4 = s.slice(i + 1);
    const n = ipv4ToInt(v4);
    if (n == null) return null;
    s = s.slice(0, i) + ':' + ((n >>> 16) & 0xffff).toString(16) + ':' + (n & 0xffff).toString(16);
  }
  const halves = s.split('::');
  if (halves.length > 2) return null;
  const left = halves[0] ? halves[0].split(':') : [];
  const right = halves.length === 2 && halves[1] ? halves[1].split(':') : [];
  const fill = 8 - left.length - right.length;
  if (fill < 0 || (halves.length === 1 && fill !== 0)) return null;
  const parts = left.concat(Array(fill).fill('0'), right);
  if (parts.length !== 8) return null;
  let out = 0n;
  for (const part of parts) {
    if (!/^[0-9a-f]{1,4}$/.test(part)) return null;
    out = (out << 16n) + BigInt(parseInt(part, 16));
  }
  return out;
}

// Same scheme, name and port? A stored secret may only go where it went before. What is no web
// address (a name without https://) is only the same when nothing changed.
function sameServer(a, b) {
  const origin = (v) => { try { const u = new URL(v); return u.protocol + '//' + u.host; } catch (_) { return ''; } };
  return a === b || (origin(a) !== '' && origin(a) === origin(b));
}

function splitListInput(value) {
  if (Array.isArray(value)) {
    return value.flatMap((item) => String(item || '').split(/[\s,]+/));
  }
  return String(value || '').split(/[\s,]+/);
}

function normalizeIpOrCidr(value) {
  const raw = String(value || '').trim();
  if (!raw) return '';
  const parts = raw.split('/');
  if (parts.length > 2) return '';
  const ip = parts[0].trim();
  const family = net.isIP(ip);
  if (!family) return '';
  if (parts.length === 1) return family === 6 ? ip.toLowerCase() : ip;
  if (!/^\d+$/.test(parts[1])) return '';
  const prefix = parseInt(parts[1], 10);
  const maxPrefix = family === 4 ? 32 : 128;
  if (prefix < 0 || prefix > maxPrefix) return '';
  return (family === 6 ? ip.toLowerCase() : ip) + '/' + prefix;
}

function normalizeIpList(value, label, opts = {}) {
  const strict = opts.strict !== false;
  const out = [];
  const seen = new Set();
  for (const item of splitListInput(value)) {
    const raw = String(item || '').trim();
    if (!raw) continue;
    const normalized = normalizeIpOrCidr(raw);
    if (!normalized) {
      if (strict) throw new Error(label + ' contains an invalid IP/CIDR: ' + raw);
      continue;
    }
    const key = normalized.toLowerCase();
    if (!seen.has(key)) {
      seen.add(key);
      out.push(normalized);
    }
  }
  return out;
}
// Is the address one of these addresses, or in one of these ranges? IPv4 and IPv6.
const ipAllowed = (ip, list) => ipMatcher(list)(ip);

module.exports = {
  ipAllowed, normalizeIpList, normalizeIpOrCidr, sameServer,
};
