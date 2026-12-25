'use strict';
// GET /api/license (everybody signed in), PUT {key}, DELETE (administrators): {ok, ...licenseStatus()}.
// The stored text itself is never sent back; key_set says whether there is one.
const { auditLog } = require('./audit');
const { fail } = require('./fail');
const { readJson, sendJson } = require('./http');
const license = require('./license');

const answer = (res) => sendJson(res, 200, { ok: true, ...license.licenseStatus() });

async function handleLicenseApi(req, res, pathname, method, ctx) {
  if (pathname !== '/api/license' || !['GET', 'PUT', 'DELETE'].includes(method)) throw fail(404, 'Unknown address.', null, { code: 'not_found' });
  if (method === 'GET') return answer(res);
  if (!license.enabled()) throw fail(409, 'This installation needs no licence.', null, { code: 'license_off' });
  if (method === 'DELETE') {
    await license.remove(); auditLog(req, 'license.remove', { actor: ctx.user });
    return answer(res);
  }
  const l = await license.install((await readJson(req)).key);
  await license.note();
  auditLog(req, 'license.install', { actor: ctx.user, target: l.id, detail: l.customer + ', ' + (l.sites || 'any number of') + ' sites, until ' + l.valid_until });
  return answer(res);
}

module.exports = { handleLicenseApi };
