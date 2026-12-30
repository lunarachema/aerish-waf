'use strict';
// JSON API: permission check, then one handler per resource (first path segment).
//
// ROLES: resource -> [role for GET, role for everything else].
// 'self' = every signed-in person, for their own account; API tokens are refused.
const { HttpError, sendJson } = require('./http');
const { auditLog } = require('./audit');
const { getUser } = require('./accounts');
const { isOn } = require('./mfa');
const { handleAccountApi } = require('./api-account');
const { handleAdminApi } = require('./api-admin');
const { handleAlertsApi } = require('./api-alerts');
const { handleBackupApi } = require('./api-backup');
const { handleBlockingApi } = require('./api-blocking');
const { handleChangesApi } = require('./api-changes');
const { handleCertificatesApi } = require('./api-certificates');
const { handleEventsApi } = require('./api-events');
const { handleForwardingApi } = require('./api-forwarding');
const { handleKubernetesApi } = require('./api-kubernetes');
const { handleLicenseApi } = require('./api-license');
const { handleReportsApi } = require('./api-reports');
const { handleSelftestApi } = require('./api-selftest');
const { handleSettingsApi } = require('./api-settings');
const { handleSitesApi } = require('./api-sites');
const { handleStatusApi } = require('./api-status');
const { handleSupportApi } = require('./api-support');
const { handleToolsApi } = require('./api-tools');
const { handleTvLinksApi } = require('./tv-links');
const { handleUsersApi } = require('./api-users');

const ROUTES = {
  me: ['viewer', 'viewer', null],
  account: ['self', 'self', handleAccountApi],
  mfa: ['self', 'self', handleAccountApi],
  status: ['viewer', 'operator', handleStatusApi],
  overview: ['viewer', 'operator', handleStatusApi],
  system: ['viewer', 'admin', handleStatusApi],
  events: ['viewer', 'operator', handleEventsApi],
  reports: ['viewer', 'operator', handleReportsApi],
  sites: ['viewer', 'operator', handleSitesApi],
  changes: ['viewer', 'admin', handleChangesApi],
  tools: ['operator', 'operator', handleToolsApi],
  kubernetes: ['viewer', 'operator', handleKubernetesApi],
  certificates: ['viewer', 'operator', handleCertificatesApi],
  blocklist: ['viewer', 'operator', handleBlockingApi],
  threat: ['viewer', 'operator', handleBlockingApi],
  'vpn-feed': ['viewer', 'operator', handleBlockingApi],
  audit: ['viewer', 'admin', handleAdminApi],
  users: ['admin', 'admin', handleUsersApi],
  'console-access': ['admin', 'admin', handleAdminApi],
  'password-policy': ['admin', 'admin', handleAdminApi],
  sessions: ['admin', 'admin', handleAdminApi],
  tokens: ['admin', 'admin', handleAdminApi],
  'tv-links': ['admin', 'admin', handleTvLinksApi],
  sso: ['admin', 'admin', handleAdminApi],
  alerts: ['admin', 'admin', handleAlertsApi],
  backup: ['admin', 'admin', handleBackupApi],
  settings: ['viewer', 'admin', handleSettingsApi],
  license: ['viewer', 'admin', handleLicenseApi],
  forwarding: ['admin', 'admin', handleForwardingApi],
  support: ['admin', 'admin', handleSupportApi],
};
// Parts of a resource that hold keys to something outside of the WAF.
const ADMIN_ONLY = new Set(['/api/certificates/dns']);
const RANK = { viewer: 1, operator: 2, admin: 3 };

function allowed(need, ctx) {
  return need === 'self' ? !ctx.token : (RANK[ctx.role] || 0) >= RANK[need];
}

// A new password or the second step comes first; the pages send people to /security.
function refuseUntilDone({ must }) {
  if (must) throw new HttpError(403, must === 'password' ? 'Choose a new password first.' : 'Turn on the second sign-in step first.', { code: 'must_' + must });
}

async function handleApi(req, res, pathname, method, ctx) {
  const resource = pathname.split('/')[2] || '';
  const route = Object.prototype.hasOwnProperty.call(ROUTES, resource) ? ROUTES[resource] : null;
  if (!route) throw new HttpError(404, 'Unknown address.', { code: 'not_found' });
  if (!allowed(ADMIN_ONLY.has(pathname) ? 'admin' : route[method === 'GET' || method === 'HEAD' ? 0 : 1], ctx)) {
    auditLog(req, 'rbac.deny', { actor: ctx.user, result: 'blocked', target: method + ' ' + pathname, detail: 'role=' + ctx.role });
    throw new HttpError(403, 'Your role does not allow this.', { code: 'forbidden' });
  }
  if (resource === 'me') return sendJson(res, 200, { ok: true, user: ctx.user, role: ctx.role, mfa_enabled: isOn(getUser(ctx.user)), must: ctx.must || null });
  if (route[0] !== 'self') refuseUntilDone(ctx);
  if (/^\/api\/sites\/[^/]+\/selftest(\/report)?$/.test(pathname)) return handleSelftestApi(req, res, pathname, method, ctx);
  return route[2](req, res, pathname, method, ctx);
}

module.exports = { handleApi, refuseUntilDone };
