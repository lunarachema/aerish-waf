'use strict';
// ---------------------------------------------------------------------------
// Audit trail, access to the Console, password rules, sessions, API tokens, office
// sign-in. Roles are checked in lib/api.js.
// ---------------------------------------------------------------------------
const { URL } = require('url');
const accounts = require('./accounts');
const approval = require('./approval');
const auth = require('./auth');
const passwords = require('./passwords');
const sessions = require('./sessions');
const sso = require('./sso-config');
const { ssoChanged } = require('./sso-change');
const tokens = require('./tokens');
const { auditLog, readAudit, verifyAudit } = require('./audit');
const { clientIp, ipMatcher } = require('./client-address');
const csv = require('./csv');
const { fail } = require('./fail');
const { readJson, sendJson } = require('./http');
const { normalizeIpOrCidr } = require('./net');

const { dateStart } = require('./events/time');

const EXPORT_MAX = 50000;
const unknown = () => fail(404, 'Unknown address.', null, { code: 'not_found' });

// ---- Audit trail --------------------------------------------------------------
function moment(v, field, endOfDay) {
  if (!v) return null;
  const day = /^\d{4}-\d{2}-\d{2}$/.test(v);
  const t = !day || !Number.isFinite(Date.parse(v)) ? Date.parse(v) : endOfDay ? dateStart(v, 1) - 1 : dateStart(v);
  if (!Number.isFinite(t)) throw fail(400, 'Write the date as 2026-12-31.', null, { field });
  return new Date(t).toISOString();
}
async function audit(req, res, ctx) {
  const q = new URL(req.url, 'http://localhost').searchParams;
  const get = (k) => (q.get(k) || '').trim().slice(0, 200);
  const format = get('format') || 'json';
  if (!['json', 'csv', 'jsonl'].includes(format)) throw fail(400, 'Choose json, csv or jsonl.', null, { field: 'format' });
  const whole = (k, fallback, max) => { const v = get(k); if (!v) return fallback; if (!/^\d{1,12}$/.test(v) || Number(v) < 1) throw fail(400, 'Enter a whole number from 1.', null, { field: k }); return Math.min(Number(v), max); };
  const want = { action: get('action'), actor: get('actor'), result: get('result'), q: get('q'), from: moment(get('from'), 'from'), to: moment(get('to'), 'to', true), cursor: whole('cursor', null, Number.MAX_SAFE_INTEGER) };
  if (format === 'json') {
    const r = await readAudit({ ...want, limit: whole('limit', 200, 5000) });
    return sendJson(res, 200, { ok: true, count: r.entries.length, ...r });
  }
  const { entries, next_cursor: more } = await readAudit({ ...want, limit: whole('limit', EXPORT_MAX, EXPORT_MAX) });
  const columns = ['seq', 'ts', 'actor', 'action', 'result', 'ip', 'target', 'detail', 'hash'];
  const body = format === 'csv' ? csv.BOM + csv.row(columns) + entries.map((e) => csv.row(columns.map((c) => e[c]))).join('') : entries.map((e) => JSON.stringify(e) + '\n').join('');
  auditLog(req, 'audit.export', { actor: ctx.user, detail: format + ', ' + entries.length + ' entries' + (more ? ', cut off' : '') });
  res.writeHead(200, {
    'Content-Type': format === 'csv' ? 'text/csv; charset=utf-8' : 'application/x-ndjson; charset=utf-8', 'Content-Disposition': 'attachment; filename="aerish-audit-' + new Date().toISOString().slice(0, 10) + '.' + format + '"',
    'Content-Length': Buffer.byteLength(body), 'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff',
  });
  return res.end(body);
}

// ---- Who may open the Console ---------------------------------------------------
async function consoleAccess(req, res, method, ctx) {
  const mine = clientIp(req);
  if (method === 'GET') return sendJson(res, 200, { ok: true, ip_allowlist: auth.getAllowlist(), your_ip: mine });
  if (method !== 'PUT') throw unknown();
  const body = await readJson(req);
  const field = 'ip_allowlist';
  if (!Array.isArray(body.ip_allowlist)) throw fail(400, 'Send the list of allowed addresses. Nothing was changed.', null, { field });
  if (body.ip_allowlist.length > 500) throw fail(400, 'This list is too long (at most 500 addresses).', null, { field });
  const list = [...new Set(body.ip_allowlist.map((v) => {
    const ip = typeof v === 'string' ? normalizeIpOrCidr(v.trim()) : null;
    if (!ip) throw fail(400, '"{value}" is not an IP address or a range such as 203.0.113.0/24.', { value: String(v).slice(0, 60) }, { field });
    return ip;
  }))];
  if (!list.length && auth.getAllowlist().length && body.confirm !== true) throw fail(409, 'An empty list lets every address open the Console. Confirm that you want this.', null, { code: 'confirm_needed', field });
  if (list.length && !ipMatcher(list)(mine)) throw fail(409, 'Your own address {ip} is not in the list, so you would lock yourself out. Add it first.', { ip: mine }, { code: 'locks_you_out', field });
  auth.saveAllowlist(list);
  auditLog(req, 'console.access.update', { actor: ctx.user, detail: list.length ? list.join(', ') : 'open to every address' });
  return sendJson(res, 200, { ok: true, ip_allowlist: list, your_ip: mine });
}

async function passwordPolicy(req, res, method, ctx) {
  if (method === 'GET') return sendJson(res, 200, { ok: true, policy: passwords.getPolicy() });
  if (method !== 'PUT') throw unknown();
  const body = await readJson(req);
  const policy = passwords.savePolicy(body.policy && typeof body.policy === 'object' ? body.policy : body);
  auditLog(req, 'password_policy.update', { actor: ctx.user, detail: Object.entries(policy).map(([k, v]) => k + '=' + v).join(' ') });
  return sendJson(res, 200, { ok: true, policy });
}

// ---- Sessions and tokens ----------------------------------------------------------
function allSessions(req, res, pathname, method, ctx) {
  if (method === 'GET' && pathname === '/api/sessions') return sendJson(res, 200, { ok: true, sessions: sessions.list().map((s) => ({ ...s, current: s.jti === ctx.jti })), current_jti: ctx.jti || null });
  if (method === 'POST' && pathname === '/api/sessions/revoke-others') {
    const n = sessions.endAll(ctx.user, ctx.jti);
    auditLog(req, 'session.revoke_others', { actor: ctx.user, detail: 'ended ' + n });
    return sendJson(res, 200, { ok: true, revoked: n });
  }
  const m = pathname.match(/^\/api\/sessions\/([\w-]+)$/);
  const owner = m && sessions.owner(m[1]);
  if (method !== 'DELETE' || !owner) throw fail(404, 'This session has already ended.', null, { code: 'not_found' });
  sessions.end(m[1]);
  auditLog(req, 'session.revoke', { actor: ctx.user, target: owner });
  return sendJson(res, 200, { ok: true });
}
async function apiTokens(req, res, pathname, method, ctx) {
  if (method === 'GET' && pathname === '/api/tokens') return sendJson(res, 200, { ok: true, tokens: tokens.listTokens(), roles: accounts.ROLES, default_days: tokens.DEFAULT_DAYS, max_days: tokens.MAX_DAYS });
  if (method === 'POST' && pathname === '/api/tokens') {
    const { token, record } = await tokens.createToken(await readJson(req), ctx.user, approval.personOf(ctx));
    auditLog(req, 'token.create', { actor: ctx.user, target: record.name, detail: 'role=' + record.role + ' until=' + (record.expires_at || 'no end') });
    return sendJson(res, 201, { ok: true, token, ...record });
  }
  const m = pathname.match(/^\/api\/tokens\/([0-9a-f]{16})$/);
  const gone = method === 'DELETE' && m && await tokens.removeToken(m[1]);
  if (!gone) throw fail(404, 'This token does not exist or was removed.', null, { code: 'not_found' });
  auditLog(req, 'token.revoke', { actor: ctx.user, target: gone.name });
  return sendJson(res, 200, { ok: true });
}

async function ssoConfig(req, res, method, ctx) {
  if (method === 'GET') return sendJson(res, 200, { ok: true, config: sso.publicSso(), roles: accounts.ROLES, warnings: sso.warningsOf(sso.getSso()) });
  if (method !== 'PUT') throw unknown();
  const patch = await readJson(req); const noted = approval.required(); // not before the body: it can take its time
  const { warnings, changes } = await sso.saveSso(patch, noted ? approval.behind(ctx) : null);
  const config = sso.publicSso();
  ssoChanged(changes, config, { req, ctx, noted });
  return sendJson(res, 200, { ok: true, config, warnings });
}

async function handleAdminApi(req, res, pathname, method, ctx) {
  if (pathname === '/api/audit/verify' && method === 'GET') return sendJson(res, 200, { ok: true, integrity: await verifyAudit() });
  if (pathname === '/api/audit' && method === 'GET') return audit(req, res, ctx);
  if (pathname === '/api/console-access') return consoleAccess(req, res, method, ctx);
  if (pathname === '/api/password-policy') return passwordPolicy(req, res, method, ctx);
  if (/^\/api\/sessions(\/|$)/.test(pathname)) return allSessions(req, res, pathname, method, ctx);
  if (/^\/api\/tokens(\/|$)/.test(pathname)) return apiTokens(req, res, pathname, method, ctx);
  if (pathname === '/api/sso/config') return ssoConfig(req, res, method, ctx);
  throw unknown();
}

module.exports = { handleAdminApi };
