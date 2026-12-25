'use strict';
// ---------------------------------------------------------------------------
// Helpers for adding a site (operators and administrators).
//   POST /api/tools/test-origin  { scheme, host, port, domain }   does the server answer?
//   POST /api/tools/check-domain { domain }                       where does the name lead?
// Both could be misused to look around in the network. So: the same addresses are refused
// as when saving a site, 20 tries a minute per person, and every try is in the audit log.
// ---------------------------------------------------------------------------
const http = require('http');
const https = require('https');
const net = require('net');
const { auditLog } = require('./audit');
const { WAF_PUBLIC_HOSTNAME } = require('./config');
const { configured, expected, verifyDns } = require('./dns-check');
const { siteIndex } = require('./events/sites');
const { fail } = require('./fail');
const { readJson, sendJson } = require('./http');
const { checkOriginAddress } = require('./origin-check');

const LIMIT = 20;
const WAIT_MS = 8000;
const tries = new Map(); // user -> times within the last minute
function countTry(user) {
  const now = Date.now(); const recent = (tries.get(user) || []).filter((t) => now - t < 60000);
  if (recent.length >= LIMIT) throw fail(429, 'Too many tests in a short time. Wait a minute and try again.', null, { code: 'rate_limited' });
  recent.push(now); tries.set(user, recent);
}

const NAME = /^(?=.{1,253}$)[a-z0-9_]([a-z0-9_-]{0,62})?(\.[a-z0-9_]([a-z0-9_-]{0,62})?)*$/;
function domainOf(value, needed) {
  const name = String(value || '').trim().toLowerCase().replace(/^\*\./, '').replace(/\.$/, '');
  if (!name && !needed) return '';
  if (!NAME.test(name) || net.isIP(name) || (needed && !name.includes('.'))) throw fail(400, 'Enter a domain name such as shop.example.com.', null, { field: 'domain' });
  return name;
}
function originOf(body) {
  const scheme = body.scheme === undefined ? 'http' : body.scheme;
  if (!['http', 'https'].includes(scheme)) throw fail(400, 'Choose http or https.', null, { field: 'scheme' });
  const host = String(body.host || '').trim().toLowerCase().replace(/^\[|\]$/g, '');
  if (!net.isIP(host) && !NAME.test(host)) throw fail(400, 'Enter the address of the server, for example 10.0.0.5 or app.example.com.', null, { field: 'host' });
  const port = Number(body.port || (scheme === 'https' ? 443 : 80));
  if (!Number.isInteger(port) || port < 1 || port > 65535) throw fail(400, 'Enter a port from 1 to 65535.', null, { field: 'port' });
  return { scheme, host, port, domain: domainOf(body.domain) };
}

function certificateOf(socket) {
  const c = socket.getPeerCertificate();
  if (!c || !c.subject) return null;
  const names = c.subjectaltname ? c.subjectaltname.split(', ').map((n) => n.replace(/^(DNS|IP Address):/, '')) : [c.subject.CN].filter(Boolean);
  return { valid: socket.authorized, issuer: (c.issuer && (c.issuer.O || c.issuer.CN)) || '', names: names.slice(0, 50), error: socket.authorized ? '' : String((socket.authorizationError && (socket.authorizationError.code || socket.authorizationError)) || '') };
}

// One GET / to an address that was checked before; the name is not looked up again.
function ask({ scheme, host, port, domain }, address) {
  const started = Date.now(); const name = domain || host; let tls = null;
  return new Promise((resolve) => {
    const done = (v) => resolve({ time_ms: Date.now() - started, tls, ...v });
    const req = (scheme === 'https' ? https : http).request({
      host: address, port, method: 'GET', path: '/', agent: false, rejectUnauthorized: false, ...(scheme === 'https' && !net.isIP(name) ? { servername: name } : {}),
      headers: { Host: name, 'User-Agent': 'AerishWAF-Check', Accept: 'text/html,*/*' },
    }, (res) => {
      done({ reachable: true, status: res.statusCode, server: String(res.headers.server || '').slice(0, 100), redirect: res.headers.location ? String(res.headers.location).slice(0, 500) : null });
      req.destroy();
    });
    req.on('socket', (s) => s.on('secureConnect', () => { tls = certificateOf(s); }));
    const timer = setTimeout(() => req.destroy(Object.assign(new Error('timeout'), { code: 'ETIMEDOUT' })), WAIT_MS);
    req.on('close', () => clearTimeout(timer));
    req.on('error', (e) => done({ reachable: false, status: null, server: '', redirect: null, code: e.code || '' }));
    req.end();
  });
}

function originHint(o, r) {
  if (!r.reachable) {
    if (r.code === 'ECONNREFUSED') return 'The server was found, but nothing listens on this port. Check the port number and that the application runs.';
    if (r.code === 'ETIMEDOUT') return 'No answer within 8 seconds. A firewall may block the WAF. Allow the address of the WAF on that server.';
    if (/^HPE_/.test(r.code)) return o.scheme === 'http' ? 'Something answers, but not in plain HTTP. Try https.' : 'Something answers, but not as a web server.';
    if (/EPROTO|SSL|TLS/.test(r.code)) return 'The server does not speak HTTPS on this port. Try http.';
    if (r.code === 'ECONNRESET') return 'The server closed the connection. It may expect the other protocol: try http instead of https, or the other way round.';
    return 'The server cannot be reached. Check the address, the port and the firewall of that server.';
  }
  if (r.tls && !r.tls.valid) return 'The certificate of this server is not trusted. Upload its CA certificate, or switch off the check in the settings of the servers.';
  if (r.status === 400 && o.scheme === 'http' && o.port === 443) return 'This port usually needs https.';
  if (r.status >= 500) return 'The server answers with an error. Check the application before visitors come through the WAF.';
  if (r.status === 404) return 'The server answers, but does not know this page or domain. Check that the domain is set up on that server.';
  if (o.scheme === 'http' && r.redirect && /^https:/i.test(r.redirect)) return 'The server sends visitors to HTTPS by itself. Choose https here, otherwise visitors go round in circles.';
  return null;
}

async function testOrigin(req, res, ctx) {
  const o = originOf(await readJson(req));
  countTry(ctx.user);
  const place = await checkOriginAddress(o);
  auditLog(req, 'tools.test_origin', { actor: ctx.user, result: place.ok ? 'ok' : 'blocked', target: o.scheme + '://' + o.host + ':' + o.port });
  if (!place.ok) throw fail(400, place.sentence, place.params, { field: 'host', code: place.code });
  if (!place.addresses.length) throw fail(400, 'The name {host} cannot be found in the DNS from here. Check the spelling, or enter the IP address.', { host: o.host }, { field: 'host', code: 'unresolved' });
  const { code, ...r } = await ask(o, place.addresses[0]);
  return sendJson(res, 200, { ok: true, ...r, hint: originHint(o, { ...r, code: code || '' }) });
}

async function checkDomain(req, res, ctx) {
  const domain = domainOf((await readJson(req)).domain, true);
  countTry(ctx.user);
  const found = await verifyDns(domain);
  const { cname, detected: a, detected6: aaaa } = found; const points = found.ok; const site = siteIndex().siteOf(domain);
  let hint = null;
  if (site) hint = 'This name is already in use by another site here.';
  else if (!configured) hint = 'This WAF does not know its own public address, so it cannot compare. Set WAF_PUBLIC_IP or WAF_PUBLIC_HOSTNAME.';
  else if (!a.length && !aaaa.length && !cname) hint = 'This name does not lead anywhere yet. Create the DNS record after adding the site.';
  else if (!points) hint = 'This name still leads to another server. Add and test the site first, then change the DNS record.';
  return sendJson(res, 200, { ok: true, records: { a, aaaa, cname }, points_here: configured ? points : null, expected: WAF_PUBLIC_HOSTNAME || expected[0] || null, existing_site: site ? { id: site.id, domain: site.domain } : null, hint });
}

async function handleToolsApi(req, res, pathname, method, ctx) {
  if (method !== 'POST') throw fail(405, 'This address does not support that method.', null, { code: 'method' });
  if (pathname === '/api/tools/test-origin') return testOrigin(req, res, ctx);
  if (pathname === '/api/tools/check-domain') return checkDomain(req, res, ctx);
  throw fail(404, 'Unknown address.', null, { code: 'not_found' });
}

module.exports = { handleToolsApi };
