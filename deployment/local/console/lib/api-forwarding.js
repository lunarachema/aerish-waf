'use strict';
// Forwarding to a log collector (administrators only).
//   GET /api/forwarding    PUT /api/forwarding {fields to change}    POST /api/forwarding/test {same}
const { auditLog } = require('./audit');
const { fail } = require('./fail');
const forwarding = require('./forwarding');
const { FORMATS, KINDS, PROTOCOLS, checkConfig, publicConfig } = require('./forwarding-config');
const { readJson, sendJson } = require('./http');

const answer = async (res) => sendJson(res, 200, { ok: true, config: publicConfig(), state: await forwarding.getState(), choices: { protocols: PROTOCOLS, formats: FORMATS, kinds: KINDS } });
const describe = (c) => (c.enabled ? 'on' : 'off') + ' ' + c.protocol + ' ' + (c.host || '-') + ':' + c.port + ' ' + c.format + ' ' + c.kinds.join('+') + (c.protocol === 'tls' && !c.tls.verify ? ' certificate not checked' : '');

async function handleForwardingApi(req, res, pathname, method, ctx) {
  if (pathname === '/api/forwarding' && method === 'GET') return answer(res);
  if (pathname === '/api/forwarding' && method === 'PUT') {
    const next = await forwarding.change(await readJson(req));
    auditLog(req, 'forwarding.update', { actor: ctx.user, detail: describe(next) });
    return answer(res);
  }
  if (pathname === '/api/forwarding/test' && method === 'POST') {
    const c = checkConfig(await readJson(req));
    if (!c.host) throw fail(400, 'Enter the address of the log collector first.', null, { field: 'host' });
    let error = '';
    try { await forwarding.sendTest(c); } catch (e) { error = e.message; }
    auditLog(req, 'forwarding.test', { actor: ctx.user, result: error ? 'fail' : 'ok', detail: describe(c) });
    if (error) throw fail(502, 'The log collector cannot be reached: {reason}', { reason: error }, { code: 'collector_failed' });
    return sendJson(res, 200, { ok: true, confirmed: c.protocol !== 'udp' });
  }
  throw fail(404, 'Unknown address.', null, { code: 'not_found' });
}

module.exports = { handleForwardingApi };
