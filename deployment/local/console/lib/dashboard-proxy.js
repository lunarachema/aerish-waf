'use strict';
// The traffic page asks for its numbers under /monitoring/api/*. They come from the small
// data service next to ClickHouse, which has no sign-in of its own: only this Console may
// reach it, after it checked the session. Nothing about the person is passed on.
const http = require('http');
const https = require('https');
const { URL } = require('url');
const { AERISH_CLI, DASHBOARD_MOUNT, DASHBOARD_UPSTREAM } = require('./config');

const PATHS = ['/api/stats', '/api/events'];
const TIMEOUT_MS = 12000;

function proxyToDashboard(req, res, pathname) {
  const fail = (code, error, extra) => {
    if (res.headersSent) { res.destroy(); return; } // half an answer must look broken, not complete
    const body = JSON.stringify({ ok: false, error, ...extra });
    res.writeHead(code, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store', 'Content-Length': Buffer.byteLength(body) }); res.end(body);
  };
  const rest = pathname.slice(DASHBOARD_MOUNT.length);
  if (!PATHS.includes(rest)) return fail(404, 'There is nothing at this address.');
  if (req.method !== 'GET' && req.method !== 'HEAD') return fail(405, 'Only reading is possible here.');
  let target;
  try { target = new URL(rest, DASHBOARD_UPSTREAM); } catch (_) { return fail(502, 'The traffic charts are not running on this server.'); }
  const at = req.url.indexOf('?'); if (at >= 0) target.search = req.url.slice(at);

  const up = (target.protocol === 'https:' ? https : http).get(target, { headers: { Accept: 'application/json' } }, (answer) => {
    const headers = { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff' };
    if (answer.headers['content-length']) headers['Content-Length'] = answer.headers['content-length'];
    res.writeHead(answer.statusCode || 502, headers);
    answer.on('error', () => res.destroy());
    answer.on('aborted', () => res.destroy());
    answer.pipe(res);
  });
  const timer = setTimeout(() => up.destroy(new Error('late')), TIMEOUT_MS);
  // The service is optional: tell a server without it apart from one that has trouble.
  up.on('error', (e) => fail(502, 'The traffic charts are not running on this server.', ['ENOTFOUND', 'EAI_AGAIN', 'ECONNREFUSED'].includes(e.code) ? { code: 'traffic_off', command: AERISH_CLI ? AERISH_CLI + ' enable traffic' : null } : {}));
  up.on('close', () => clearTimeout(timer));
  res.on('close', () => { if (!res.writableFinished) up.destroy(); }); // the person left
  return undefined;
}

module.exports = { proxyToDashboard };
