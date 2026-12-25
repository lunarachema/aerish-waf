'use strict';
// Changes that wait for a second administrator (lib/approval.js).
const approval = require('./approval');
const { auditLog } = require('./audit');
const { fail } = require('./fail');
const { readJson, sendJson } = require('./http');
const { runOp } = require('./site-ops');

async function handleChangesApi(req, res, pathname, method, ctx) {
  if (pathname === '/api/changes' && method === 'GET') {
    const changes = approval.listChanges().map((c) => ({ ...c, can_decide: c.state === 'pending' && ctx.role === 'admin' && !ctx.token && c.requested_by !== ctx.user }));
    return sendJson(res, 200, { ok: true, required: approval.required(), waiting: changes.filter((c) => c.state === 'pending').length, changes });
  }
  const m = pathname.match(/^\/api\/changes\/([\w-]+)\/(approve|reject)$/);
  if (!m || method !== 'POST') throw fail(404, 'Unknown address.', null, { code: 'not_found' });
  const reason = String((await readJson(req)).reason || '').trim();
  if (reason.length > 500) throw fail(400, 'Keep the reason under {max} characters.', { max: 500 }, { field: 'reason' });
  if (m[2] === 'reject') {
    const change = await approval.reject(m[1], ctx, reason);
    auditLog(req, 'change.reject', { actor: ctx.user, target: change.domains.join(', '), detail: 'requested_by=' + change.requested_by + (reason ? ' reason=' + reason : '') });
    return sendJson(res, 200, { ok: true, change });
  }
  const { change, result } = await approval.approve(m[1], ctx, reason, (op, request) => runOp(op, { req, ctx, request }));
  auditLog(req, 'change.approve', { actor: ctx.user, target: change.domains.join(', '), detail: 'requested_by=' + change.requested_by + (reason ? ' reason=' + reason : '') });
  return sendJson(res, 200, { ok: true, change, engine: result.engine, site: result.site });
}

module.exports = { handleChangesApi };
