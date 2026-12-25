'use strict';
// ---------------------------------------------------------------------------
// Fetch a public list of addresses and read it. The source is on the internet and could
// be slow, broken or taken over, so: a time limit for everything together, a size limit,
// at most five redirects, never from https to http, and only complete answers count.
// Entries that would match a large part of the internet or a private network are left out:
// one line 0.0.0.0/0 would otherwise refuse every visitor.
// ---------------------------------------------------------------------------
const http = require('http');
const https = require('https');
const net = require('net');
const { URL } = require('url');
const { ipMatcher } = require('./client-address');
const { normalizeIpOrCidr } = require('./net');

const MAX_BYTES = 16 * 1024 * 1024;
const MAX_REDIRECTS = 5;

// Resolves with the text or rejects with a short reason.
function fetchText(address, { timeout = 30000, headers = {} } = {}) {
  return new Promise((resolve, reject) => {
    let req; let done = false;
    const finish = (error, body) => {
      if (done) return;
      done = true; clearTimeout(timer);
      if (error) { if (req) req.destroy(); reject(error); } else resolve(body);
    };
    const timer = setTimeout(() => finish(new Error('no complete answer within ' + Math.round(timeout / 1000) + ' seconds')), timeout);
    const get = (url, left, secure) => {
      if (url.protocol !== 'https:' && (secure || url.protocol !== 'http:')) return finish(new Error('redirect to an address without HTTPS'));
      req = (url.protocol === 'https:' ? https : http).get(url, { headers, agent: false }, (res) => {
        if (res.statusCode >= 300 && res.statusCode < 400 && res.headers.location) {
          res.resume();
          if (!left) return finish(new Error('too many redirects'));
          let next; try { next = new URL(res.headers.location, url); } catch (_) { return finish(new Error('redirect to an unusable address')); }
          return get(next, left - 1, secure || url.protocol === 'https:');
        }
        if (res.statusCode !== 200) return finish(new Error('answer ' + res.statusCode));
        const chunks = []; let size = 0;
        res.on('data', (c) => { size += c.length; if (size > MAX_BYTES) finish(new Error('larger than ' + MAX_BYTES / 1048576 + ' MB')); else chunks.push(c); });
        res.on('end', () => (res.complete ? finish(null, Buffer.concat(chunks).toString('utf8')) : finish(new Error('the answer was cut off'))));
        res.on('error', finish); res.on('aborted', () => finish(new Error('the answer was cut off')));
        return undefined;
      });
      req.on('error', finish);
      return undefined;
    };
    let first; try { first = new URL(address); } catch (_) { return finish(new Error('not a usable address')); }
    return get(first, MAX_REDIRECTS, false);
  });
}

const isPrivate = ipMatcher(['0.0.0.0/8', '10.0.0.0/8', '100.64.0.0/10', '127.0.0.0/8', '169.254.0.0/16', '172.16.0.0/12', '192.168.0.0/16', '::1', 'fc00::/7', 'fe80::/10']);
// One address or range per line; "#" and ";" start a comment. Returns ranges, without doubles.
function parseList(body) {
  const out = new Set();
  for (const line of String(body).split(/\r?\n/)) {
    const range = normalizeIpOrCidr(line.replace(/[#;].*$/, '').trim());
    if (!range) continue;
    const [ip, bits] = range.split('/'); const v6 = net.isIP(ip) === 6;
    if ((bits !== undefined && Number(bits) < (v6 ? 16 : 8)) || isPrivate(ip)) continue;
    out.add(bits === undefined ? ip + (v6 ? '/128' : '/32') : range);
  }
  return [...out];
}

module.exports = { fetchText, parseList };
