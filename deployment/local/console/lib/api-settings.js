'use strict';
// Settings of the whole installation.
const { adminCount } = require('./accounts');
const approval = require('./approval');
const { auditLog } = require('./audit');
const { THREAT_INTEL_ENFORCE } = require('./config');
const { HttpError, readJson, sendJson } = require('./http');
const { checkSettings, getSettings, saveSettings, settingsDiff } = require('./settings');

const short = (v) => { const s = JSON.stringify(v === undefined ? null : v); return s.length > 60 ? s.slice(0, 57) + '...' : s; };
const describe = (changes) => changes.map((c) => c.field + ': ' + short(c.before) + ' -> ' + short(c.after)).join('; ');

function answer(extra) {
  // threat_default: what enforce_feeds / enforce_bans = null means on this server.
  return { ok: true, settings: getSettings(), threat_default: THREAT_INTEL_ENFORCE, ...extra };
}

async function putSettings(req, res, ctx) {
  const patch = checkSettings(await readJson(req));
  const before = getSettings();
  // The person who asks may never approve, so with one administrator every change would wait for ever.
  if (patch.approval && patch.approval.required && !before.approval.required && adminCount() < 2) {
    throw new HttpError(409, 'Add a second administrator first. Nobody can approve their own change.', { code: 'needs_second_admin', field: 'approval.required' });
  }
  const after = await saveSettings(patch);
  const changes = settingsDiff(before, after);
  if (changes.length) auditLog(req, 'settings.update', { actor: ctx.user, detail: describe(changes) });
  if (before.approval.required && !after.approval.required) approval.switchedOff(ctx.user);
  return sendJson(res, 200, answer({ changed: changes.map((c) => c.field) }));
}

async function handleSettingsApi(req, res, pathname, method, ctx) {
  if (pathname === '/api/settings') {
    if (method === 'GET') return sendJson(res, 200, answer());
    if (method === 'PUT') return putSettings(req, res, ctx);
    throw new HttpError(405, 'This address does not support that method.', { code: 'method' });
  }
  throw new HttpError(404, 'Unknown address.', { code: 'not_found' });
}

module.exports = { handleSettingsApi };
