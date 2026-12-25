'use strict';
// GET /api/status     for the top bar of every page
// GET /api/overview   ?range=24h|7d|30d
// GET /api/system     details and checks
const { URL } = require('url');
const { fail } = require('./fail');
const { sendJson } = require('./http');
const { overview, status } = require('./overview');
const { system } = require('./system');

async function handleStatusApi(req, res, pathname, method, ctx) {
  if (method !== 'GET') throw fail(405, 'This address does not support that method.', null, { code: 'method' });
  if (pathname === '/api/status') return sendJson(res, 200, { ok: true, ...await status() });
  if (pathname === '/api/system') return sendJson(res, 200, { ok: true, ...await system() });
  if (pathname !== '/api/overview') throw fail(404, 'Unknown address.', null, { code: 'not_found' });
  const range = new URL(req.url, 'http://localhost').searchParams.get('range') || '24h';
  if (!['24h', '7d', '30d'].includes(range)) throw fail(400, 'Choose a period from the list.', null, { field: 'range' });
  return sendJson(res, 200, { ok: true, ...await overview(range, ctx) });
}

module.exports = { handleStatusApi };
