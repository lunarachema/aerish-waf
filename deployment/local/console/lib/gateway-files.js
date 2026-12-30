'use strict';
// ---------------------------------------------------------------------------
// In Kubernetes the WAF engines cannot see the Console's volume. The controller in every
// gateway pod fetches the files from here:
//
//   GET /internal/gateway/files?wait=25     X-Aerish-Key: <control key>   If-None-Match
//   200 { files: { "sites.json": base64, "certs/<folder>/fullchain.pem": base64, ... } }
//   304 nothing changed within `wait` seconds
//   503 a file is there and cannot be read: the gateways keep what they have
//   X-Aerish-New: 1   there is no sites.json yet, so this volume is new
//
// The answer holds private keys. It exists only with GATEWAY_FILES=true, and only for
// those who know the control key.
// ---------------------------------------------------------------------------
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const zlib = require('zlib');
const { CERTS_DIR, GLOBAL_BLOCKLIST_FILE, MODSEC_DIR, STORE, VPN_DC_CACHE, VPN_FEED_CACHE } = require('./config');
const { safeEq } = require('./http');
const { controlKey } = require('./settings');

const ENABLED = process.env.GATEWAY_FILES === 'true';
const PATHNAME = '/internal/gateway/files';
// How often a waiting request looks for changes. All of them share one look: three times the
// number of certificates in system calls, for every pod, would keep the Console busy.
const LOOK_MS = 300;
const LOOK_MS_MANY = 1000; // with more than MANY certificates
const MANY = 200;
const MAX_WAIT = 55;

// name for the engine -> file here. sites.json goes byte for byte: its hash tells the
// Console whether an engine has the newest one.
const FILES = {
  'sites.json': STORE,
  'engine-settings.json': path.join(path.dirname(STORE), 'engine-settings.json'),
  'global-blocklist.json': GLOBAL_BLOCKLIST_FILE,
  'tor-exit-nodes.json': VPN_FEED_CACHE,
  'datacenter-cidrs.json': VPN_DC_CACHE,
  'threat-intel-blocklist.conf': process.env.THREAT_INTEL_FILE || path.join(MODSEC_DIR, 'threat-intel-blocklist.conf'),
  'auto-ban-blocklist.conf': process.env.AUTO_BAN_FILE || path.join(MODSEC_DIR, 'auto-ban-blocklist.conf'),
  'geo/ip-country-ipv4.csv.gz': path.join(path.dirname(STORE), 'geo', 'ip-country-ipv4.csv.gz'),
  'geo/ip-country-ipv6.csv.gz': path.join(path.dirname(STORE), 'geo', 'ip-country-ipv6.csv.gz'),
};
const gone = (e) => { if (e.code !== 'ENOENT' && e.code !== 'ENOTDIR') throw e; }; // a broken disk is not an empty one
const CERT_FILES = ['fullchain.pem', 'privkey.pem', 'client-ca.pem'];

function present() {
  const out = [];
  const add = (name, file) => { try { const s = fs.statSync(file); if (s.isFile()) out.push({ name, file, mark: name + '|' + s.mtimeMs + '|' + s.size + '|' + s.ino }); } catch (e) { gone(e); } };
  for (const [name, file] of Object.entries(FILES)) add(name, file);
  let folders = [];
  try { folders = fs.readdirSync(CERTS_DIR).filter((f) => /^(_\.)?[a-z0-9_-]+(\.[a-z0-9_-]+)*$/.test(f)).sort(); } catch (e) { gone(e); }
  for (const folder of folders) for (const f of CERT_FILES) add('certs/' + folder + '/' + f, path.join(CERTS_DIR, folder, f));
  return out;
}

// The last answer; made again only when a file has changed.
let kept = { marks: '', etag: '', body: null, gzip: null, at: 0, every: LOOK_MS };
function current(maxAge = 0) {
  if (kept.body && Date.now() - kept.at < maxAge) return kept;
  const list = present(); const marks = list.map((f) => f.mark).join('\n');
  if (kept.body && kept.marks === marks) { kept.at = Date.now(); return kept; }
  const files = {};
  for (const f of list) { try { files[f.name] = fs.readFileSync(f.file).toString('base64'); } catch (e) { gone(e); /* replaced just now; the next look finds it */ } }
  const fresh = !list.some((f) => f.name === 'sites.json');
  if (fresh && fs.existsSync(STORE + '.bak')) throw new Error('sites.json is gone, but its copy is there');
  if (!fresh && !files['sites.json']) throw new Error('sites.json is being replaced');
  if (fresh) files['sites.json'] = Buffer.from('[]').toString('base64'); // nobody has added a site yet
  const body = Buffer.from(JSON.stringify({ files }));
  kept = { marks, etag: '"' + crypto.createHash('sha256').update(body).digest('hex') + '"', body, gzip: null, fresh, at: Date.now(), every: list.filter((f) => f.name.endsWith('/fullchain.pem')).length > MANY ? LOOK_MS_MANY : LOOK_MS };
  return kept;
}

const pause = (ms) => new Promise((r) => setTimeout(r, ms));

async function serveGatewayFiles(req, res, url) {
  const end = (status, body, headers) => { res.writeHead(status, { 'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff', ...headers }); res.end(body); };
  if (!safeEq(req.headers['x-aerish-key'] || '', controlKey())) return end(403, 'wrong or missing X-Aerish-Key', { 'Content-Type': 'text/plain' });
  if (req.method !== 'GET') return end(405, 'GET only', { 'Content-Type': 'text/plain' });
  const known = String(req.headers['if-none-match'] || '');
  const until = Date.now() + Math.min(MAX_WAIT, Math.max(0, parseInt(url.searchParams.get('wait') || '0', 10) || 0)) * 1000;
  const look = (maxAge) => { try { return current(maxAge); } catch (e) { console.error('[gateway-files] ' + e.message); return null; } };
  const broken = () => end(503, 'the files of the Console cannot be read', { 'Content-Type': 'text/plain' });
  let now = look(); if (!now) return broken();
  while (now.etag === known && Date.now() < until) {
    await pause(now.every);
    if (res.destroyed) return undefined; // the gateway pod is gone
    now = look(now.every); if (!now) return broken();
  }
  if (now.etag === known) return end(304, undefined, { ETag: now.etag });
  const headers = { 'Content-Type': 'application/json', ETag: now.etag, ...(now.fresh ? { 'X-Aerish-New': '1' } : {}) };
  if (/\bgzip\b/.test(req.headers['accept-encoding'] || '')) {
    now.gzip = now.gzip || zlib.gzipSync(now.body, { level: 1 });
    return end(200, now.gzip, { ...headers, 'Content-Encoding': 'gzip', 'Content-Length': now.gzip.length });
  }
  return end(200, now.body, { ...headers, 'Content-Length': now.body.length });
}

module.exports = { ENABLED, PATHNAME, serveGatewayFiles };
