'use strict';
// ---------------------------------------------------------------------------
// Does a request for this name really arrive here? Behind a CDN the DNS shows the
// addresses of the CDN, so comparing addresses proves nothing. Instead a random text is
// put where the WAF answers certificate challenges and then fetched through the name.
// Only that text is compared; nothing of the answer is shown or stored.
// ---------------------------------------------------------------------------
const crypto = require('crypto');
const fs = require('fs').promises;
const http = require('http');
const https = require('https');
const net = require('net');
const path = require('path');
const { URL } = require('url');
const { ACME_DIR } = require('./config');
const { ipMatcher } = require('./client-address');

const FOLDER = '/.well-known/acme-challenge/';
const TIMEOUT_MS = 6000;
// This machine, cloud metadata, and addresses reserved for documentation: never asked.
const never = ipMatcher(['0.0.0.0/8', '127.0.0.0/8', '169.254.0.0/16', '192.0.0.0/24', '192.0.2.0/24', '198.51.100.0/24', '203.0.113.0/24', '224.0.0.0/4', '240.0.0.0/4',
  '100.100.100.200', '::', '::1', 'fe80::/10', 'ff00::/8', '2001:db8::/32', 'fd00:ec2::254']);

function get(url, address, port) {
  return new Promise((resolve, reject) => {
    const secure = url.protocol === 'https:'; const family = net.isIP(address);
    const req = (secure ? https : http).get(url, {
      port, agent: false, headers: { Host: url.hostname, 'User-Agent': 'Aerish-WAF-Check' },
      // The certificate does not matter here: nothing secret is sent.
      rejectUnauthorized: false, servername: url.hostname,
      lookup: (_h, o, cb) => (o && o.all ? cb(null, [{ address, family }]) : cb(null, address, family)),
    }, (res) => {
      let text = ''; res.setEncoding('latin1');
      res.on('data', (d) => { text += d; if (text.length > 4096) res.destroy(); });
      res.on('close', () => resolve({ status: res.statusCode, location: res.headers.location, text }));
    });
    const timer = setTimeout(() => req.destroy(new Error('late')), TIMEOUT_MS);
    req.on('error', reject); req.on('close', () => clearTimeout(timer));
  });
}

// { reached, status }: status is the last HTTP answer, 0 when there was none.
async function reach(domain, address, { scheme = 'http', ports = {}, test = never } = {}) {
  if (!address || test(address)) return { reached: false, status: 0 };
  const name = 'aerish-check-' + crypto.randomBytes(12).toString('hex'); const secret = crypto.randomBytes(24).toString('hex');
  const file = path.join(ACME_DIR, FOLDER, name);
  try {
    await fs.mkdir(path.dirname(file), { recursive: true });
    await fs.writeFile(file, secret, { mode: 0o644 });
    let url = new URL(scheme + '://' + domain + FOLDER + name); let status = 0;
    for (let i = 0; i < 3; i++) {
      const r = await get(url, address, ports[url.protocol]); status = r.status;
      if (r.text.trim() === secret) return { reached: true, status };
      if (![301, 302, 307, 308].includes(status) || !r.location) break;
      const next = new URL(r.location, url);
      if (next.hostname !== domain || next.pathname !== url.pathname || !/^https?:$/.test(next.protocol) || next.port) break;
      url = next;
    }
    return { reached: false, status };
  } catch (_) { return { reached: false, status: 0 }; } finally { await fs.rm(file, { force: true }).catch(() => {}); }
}

module.exports = { reach };
