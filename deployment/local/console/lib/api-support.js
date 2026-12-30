'use strict';
// GET /api/support                  { ok, contents: [{id,title}], left_out: [text] }, to show before the download
// GET /api/support/bundle?mask=1    the file (.json.gz); mask=1 replaces host names
const { URL } = require('url');
const zlib = require('zlib');
const { auditLog } = require('./audit');
const { fail } = require('./fail');
const { sendJson } = require('./http');
const { LEFT_OUT, PARTS, supportFile } = require('./support');

async function handleSupportApi(req, res, pathname, method, ctx) {
  if (method !== 'GET' || !['/api/support', '/api/support/bundle'].includes(pathname)) throw fail(404, 'Unknown address.', null, { code: 'not_found' });
  if (pathname === '/api/support') return sendJson(res, 200, { ok: true, contents: PARTS, left_out: LEFT_OUT });
  const maskNames = /^(1|true)$/.test(new URL(req.url, 'http://localhost').searchParams.get('mask') || '');
  const packed = zlib.gzipSync(await supportFile({ maskNames }));
  auditLog(req, 'support.export', { actor: ctx.user, detail: maskNames ? 'host names replaced' : 'with host names' });
  res.writeHead(200, {
    'Content-Type': 'application/gzip', 'Content-Length': packed.length, 'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff',
    'Content-Disposition': 'attachment; filename="aerish-support-' + new Date().toISOString().slice(0, 16).replace(/[-:]/g, '') + '.json.gz"',
  });
  return res.end(packed);
}

module.exports = { handleSupportApi };
