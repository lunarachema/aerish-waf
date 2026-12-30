'use strict';
// ---------------------------------------------------------------------------
// One request in, one answer out. Order matters:
//   health, assets, ACME, visitor endpoints  (no session needed)
//   IP allowlist, cross-site guard
//   sign-in routes
//   session, API token or wall-screen link -> monitoring data, pages, JSON API
// ---------------------------------------------------------------------------
const fs = require('fs');
const path = require('path');
const { URL } = require('url');
const accounts = require('./accounts');
const mfa = require('./mfa');
const pages = require('./pages');
const auth = require('./auth');
const { auditLog } = require('./audit');
const { handleApi, refuseUntilDone } = require('./api');
const { handleAuthRoutes } = require('./auth-routes');
const { handleAerishEndpoints } = require('./challenge');
const { ACME_DIR, DASHBOARD_MOUNT } = require('./config');
const gatewayFiles = require('./gateway-files');
const { proxyToDashboard } = require('./dashboard-proxy');
const { HttpError, redirect, sendHtml, sendJson } = require('./http');
const { applyResets } = require('./server-reset');
const { verifyToken } = require('./tokens');
const tv = require('./tv-links');
const { VERSION } = require('./version');

const DASHBOARD_API = DASHBOARD_MOUNT + '/api/';
const wantsJson = (pathname) => pathname.startsWith('/api/') || pathname.startsWith(DASHBOARD_API);

function plain(res, status, text) {
  res.writeHead(status, { 'Content-Type': 'text/plain; charset=utf-8', 'X-Content-Type-Options': 'nosniff', 'Cache-Control': 'no-store' });
  return res.end(text);
}

// Let's Encrypt HTTP-01 tokens. The WAF normally serves them from the same folder.
function serveAcme(res, pathname) {
  const root = path.resolve(ACME_DIR) + path.sep;
  const file = path.resolve(path.join(ACME_DIR, pathname));
  let token = null;
  // Read before answering: a directory or a missing file must become a clean 404.
  try { if (file.startsWith(root)) token = fs.readFileSync(file); } catch (_) { /* 404 below */ }
  if (token === null) return plain(res, 404, 'not found');
  res.writeHead(200, { 'Content-Type': 'text/plain', 'X-Content-Type-Options': 'nosniff' });
  return res.end(token);
}

// Browsers attach the session cookie by themselves, so a request that changes
// something must come from the Console's own pages. Other clients (curl, API tokens)
// send neither header and are not affected.
function crossSite(req) {
  if (['GET', 'HEAD', 'OPTIONS'].includes(req.method)) return false;
  const site = String(req.headers['sec-fetch-site'] || '');
  if (site) return site === 'cross-site' || site === 'same-site';
  const origin = String(req.headers.origin || '');
  if (!origin) return false;
  try { return new URL(origin).host !== String(req.headers.host || ''); } catch (_) { return true; }
}

function tokenCtx(req) {
  const m = String(req.headers.authorization || '').match(/^Bearer\s+(aer_\S+)$/i);
  if (!m) return null;
  const t = verifyToken(m[1]);
  return t && { user: 'token:' + t.name, role: t.role, token: true, by: t.by, must: null };
}

function servePage(req, res, url, ctx) {
  if (url.pathname === '/block') return redirect(res, '/blocklist?add=' + encodeURIComponent(url.searchParams.get('ip') || ''));
  const hit = pages.match(url.pathname);
  if (!hit || (req.method !== 'GET' && req.method !== 'HEAD')) throw new HttpError(404, 'This page does not exist.');
  if (!pages.atLeast(ctx.role, hit.page.need)) throw new HttpError(403, 'Your role does not allow this page. Ask an administrator.');
  return sendHtml(res, 200, pages.renderPage(req, hit.page, {
    user: ctx.user, role: ctx.role, siteId: hit.id, version: VERSION, mfaNudge: !ctx.tv && !mfa.isOn(accounts.getUser(ctx.user)),
  }), pages.PAGE_HEADERS);
}

async function route(req, res, url) {
  const p = url.pathname;
  if (p === '/healthz') return plain(res, 200, 'ok');
  if (gatewayFiles.ENABLED && p === gatewayFiles.PATHNAME) return gatewayFiles.serveGatewayFiles(req, res, url);
  applyResets();
  if (p.startsWith('/assets/')) return pages.serveStatic(req, res, p);
  if (p.startsWith('/.well-known/acme-challenge/')) return serveAcme(res, p);
  if (p.startsWith('/__aerish/')) return (await handleAerishEndpoints(req, res, p, req.method)) || plain(res, 404, 'not found');

  if (!auth.addressAllowed(req)) {
    auditLog(req, 'console.access_denied', { result: 'blocked', anonymous: true });
    return plain(res, 403, 'Forbidden: this console is restricted to allowlisted IP addresses.');
  }
  if (crossSite(req)) {
    auditLog(req, 'console.csrf_blocked', { result: 'blocked', detail: req.method + ' ' + p, anonymous: true });
    throw new HttpError(403, 'This request came from another site and was refused.', { code: 'cross_site' });
  }
  if (await handleAuthRoutes(req, res, url)) return undefined;

  if (tv.openLink(req, res, url)) return undefined;

  const api = wantsJson(p);
  const ctx = auth.sessionCtx(req) || (api ? tokenCtx(req) : null) || tv.tvCtx(req, p);
  if (!ctx) {
    if (api) throw new HttpError(401, 'Please sign in again.', { code: 'signed_out' });
    return redirect(res, req.url === '/' ? '/login' : '/login?next=' + encodeURIComponent(req.url));
  }
  req.ctx = ctx;
  if (p.startsWith(DASHBOARD_API)) {
    if (req.method !== 'GET') throw new HttpError(405, 'This address does not support that method.', { code: 'method' });
    refuseUntilDone(ctx);
    return proxyToDashboard(req, res, p);
  }
  if (api) return handleApi(req, res, p, req.method, ctx);
  if (ctx.must && p !== '/security') return redirect(res, '/security');
  return servePage(req, res, url, ctx);
}

const FULL = new HttpError(507, 'The disk of this server is full, so nothing can be saved. Free some space and try again.', { code: 'disk_full' });
const isFull = (e) => !!e && (e.code === 'ENOSPC' || e.code === 'EDQUOT' || isFull(e.cause));

function answerError(req, res, pathname, e) {
  if (isFull(e)) { console.error('[aerish-console] ' + req.method + ' ' + pathname + ' failed: ' + e.message); e = FULL; }
  const status = e instanceof HttpError ? e.status : 500;
  if (status >= 500) console.error('[aerish-console] ' + req.method + ' ' + pathname + ' failed: ' + ((e && e.stack) || e));
  // The answer already started: a second one would throw outside every handler and
  // stop the process. Close the connection instead.
  if (res.headersSent) return res.destroy();
  if (status === 413) res.setHeader('Connection', 'close');
  const text = status >= 500 && !(e instanceof HttpError) ? 'Something went wrong on the server. The details are in the Console log.' : e.message;
  if (pathname.startsWith('/__aerish/')) return plain(res, status, 'error');
  if (wantsJson(pathname)) return sendJson(res, status, { ok: false, error: text, ...((e && e.extra) || {}) });
  const title = { 403: 'Not allowed', 404: 'Page not found' }[status] || 'Something went wrong';
  return sendHtml(res, status, pages.renderMessage(req, { title, text }), pages.PAGE_HEADERS);
}

async function handle(req, res) {
  let url;
  try { url = new URL(req.url, 'http://localhost'); } catch (_) { return plain(res, 400, 'bad request'); }
  try { return await route(req, res, url); } catch (e) { return answerError(req, res, url.pathname, e); }
}

module.exports = { handle };
