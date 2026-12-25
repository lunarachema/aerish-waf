'use strict';
// ---------------------------------------------------------------------------
// Who is talking to the Console?
//
// The address of the connection itself is the only thing a stranger cannot choose.
// X-Forwarded-For is therefore ignored unless the connection comes from an address
// listed in CONSOLE_TRUSTED_PROXIES. The shipped compose files publish the Console
// port directly (loopback, VPN or SSH tunnel) with no proxy in front, so the list is
// empty by default. Private addresses are deliberately not trusted on their own:
// Docker can show an outside visitor with the private address of its gateway.
//
// Used for the sign-in limits, the address allowlist, sessions and the audit trail.
// ---------------------------------------------------------------------------
const net = require('net');
const { CONSOLE_TRUSTED_PROXIES } = require('./config');

// Plain text form of an address: no port, no brackets, IPv4 not wrapped in IPv6. '' = not an address.
function cleanIp(value) {
  let s = String(value || '').trim();
  const bracket = s.match(/^\[([^\]]+)\](?::\d+)?$/);
  if (bracket) s = bracket[1];
  else if (/^\d+\.\d+\.\d+\.\d+:\d+$/.test(s)) s = s.slice(0, s.indexOf(':'));
  s = s.split('%')[0].toLowerCase().replace(/^::ffff:(?=\d+\.\d+\.\d+\.\d+$)/, '');
  return net.isIP(s) ? s : '';
}

// Compile a list of addresses and ranges ("10.0.0.0/8", "2001:db8::/32", "192.0.2.7").
function ipMatcher(list) {
  const set = new net.BlockList();
  const family = (ip) => (net.isIP(ip) === 6 ? 'ipv6' : 'ipv4');
  for (const entry of list || []) {
    const [ip, bits] = String(entry).trim().split('/');
    const base = cleanIp(ip);
    if (!base) continue;
    if (bits === undefined) set.addAddress(base, family(base));
    else if (/^\d{1,3}$/.test(bits) && Number(bits) <= (net.isIP(base) === 6 ? 128 : 32)) set.addSubnet(base, Number(bits), family(base));
  }
  return (ip) => { const c = cleanIp(ip); return !!c && set.check(c, family(c)); };
}

const NAMED = { loopback: ['127.0.0.0/8', '::1'], private: ['10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', 'fc00::/7'] };
function readTrusted(text) {
  const out = [];
  for (const word of String(text || '').split(/[\s,]+/).filter(Boolean)) {
    if (NAMED[word.toLowerCase()]) out.push(...NAMED[word.toLowerCase()]);
    else if (cleanIp(word.split('/')[0])) out.push(word);
    else console.warn('[aerish-console] CONSOLE_TRUSTED_PROXIES: "' + word + '" is not an address or range and is ignored');
  }
  return out;
}
const trusted = ipMatcher(readTrusted(CONSOLE_TRUSTED_PROXIES));

let warned = false;
function warnOnce(peer) {
  if (warned) return;
  warned = true;
  console.warn('[aerish-console] ' + peer + ' sent an X-Forwarded-For header, which is ignored. If that is your own proxy, set CONSOLE_TRUSTED_PROXIES=' + peer);
}

// Remembered per request: the socket forgets its address once the visitor hangs up.
const known = new WeakMap();
function clientIp(req) {
  if (known.has(req)) return known.get(req);
  let ip = cleanIp(req.socket && req.socket.remoteAddress) || 'unknown';
  const hops = String((req.headers && req.headers['x-forwarded-for']) || '').split(',').map(cleanIp);
  if (!trusted(ip)) { if (hops.some(Boolean)) warnOnce(ip); } else {
    // Each trusted proxy vouches for exactly the one address it added at the end.
    while (hops.length && trusted(ip)) { const hop = hops.pop(); if (!hop) break; ip = hop; }
  }
  known.set(req, ip);
  return ip;
}

module.exports = { cleanIp, clientIp, ipMatcher };
