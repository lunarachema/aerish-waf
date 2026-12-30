'use strict';
// ---------------------------------------------------------------------------
// Who is refused on every site, or on one.
//   GET  /api/blocklist
//   POST /api/blocklist { ip | ips: [..] or text, scope: "global"|domain, note, expires_at, confirm }
//   DELETE /api/blocklist/<ip>?scope=            202 { pending } when a second person has to agree
//   GET, POST /api/threat/bans { ip, reason, ttl_minutes }   DELETE /api/threat/bans/<ip>
//   GET, PUT /api/threat/settings { enforce_feeds, enforce_bans, auto_ban }   POST /api/threat/refresh
//   GET  /api/vpn-feed   POST /api/vpn-feed/refresh
// ---------------------------------------------------------------------------
const { URL } = require('url');
const { can } = require('./accounts');
const approval = require('./approval');
const { auditLog } = require('./audit');
const bans = require('./bans');
const { block, danger, entries, overlap, unblock } = require('./blocklist');
const { regenerate } = require('./change-sites');
const { clientIp } = require('./client-address');
const { CONSOLE_TRUSTED_PROXIES, THREAT_INTEL_ENFORCE, WAF_ENGINE } = require('./config');
const { engineBans, liftEngineBan, reloadEngines } = require('./engine-client');
const { fail } = require('./fail');
const { refreshVpnFeeds, vpnFeedStatus } = require('./feeds');
const { readJson, safeDecode, sendJson } = require('./http');
const { normalizeIpOrCidr } = require('./net');
const { checkSettings, getSettings, saveSettings, settingsDiff } = require('./settings');
const { runOp } = require('./site-ops');
const { loadStore } = require('./store');
const { refreshFeeds, threatState } = require('./threat-feeds');

const MAX_LINES = 1000;
const NOT_AN_ADDRESS = 'This is not an IP address or a range such as 203.0.113.0/24.';
const DAY = 24 * 60 * 60 * 1000;

const text = (v, max, field) => {
  const s = String(v === undefined || v === null ? '' : v).replace(/[\0-\x1f\x7f]+/g, ' ').trim();
  if (s.length > max) throw fail(400, 'This text is too long (at most {n} characters).', { n: max }, { field });
  return s;
};
function scopeOf(value) {
  const v = String(value || 'global').trim();
  if (v === 'global') return v;
  const site = loadStore().find((s) => s.domain === v.toLowerCase() || s.id === v);
  if (!site) throw fail(404, 'This site does not exist.', null, { field: 'scope', code: 'not_found' });
  return site.domain;
}
// undefined = not given, null = without end.
function endOf(value) {
  if (value === undefined || value === null || value === '') return value === undefined ? undefined : null;
  const ts = Date.parse(value);
  if (!Number.isFinite(ts) || ts <= Date.now()) throw fail(400, 'Choose an end in the future.', null, { field: 'expires_at' });
  return new Date(ts).toISOString();
}

// ---- Blocked addresses -----------------------------------------------------------
function listAnswer(extra) {
  const all = entries(); const global = all.filter((e) => e.scope === 'global').map((e) => e.ip);
  return { ok: true, ...extra, count: all.length, global_count: global.length, blocklist: global, entries: all, domains: loadStore().map((s) => s.domain) };
}
// One address, a list, or a pasted text with one address per line ("#" starts a comment).
function linesOf(body) {
  const given = body.ips === undefined ? [body.ip] : Array.isArray(body.ips) ? body.ips : String(body.ips).split(/[\n,;]+/);
  const lines = given.map((l) => String(l === undefined || l === null ? '' : l).replace(/#.*$/, '').trim()).filter(Boolean);
  if (!lines.length) throw fail(400, 'Enter an IP address or a range such as 203.0.113.0/24.', null, { field: 'ip' });
  if (lines.length > MAX_LINES) throw fail(400, 'Enter at most {n} addresses at a time.', { n: MAX_LINES }, { field: 'ips' });
  return lines;
}
async function addBlocks(req, res, ctx) {
  const body = await readJson(req);
  const scope = scopeOf(body.scope); const note = text(body.note, 300, 'note'); const expires_at = endOf(body.expires_at);
  const read = linesOf(body).map((input) => ({ input, ip: normalizeIpOrCidr(input) }));
  if (read.length === 1 && !read[0].ip) throw fail(400, NOT_AN_ADDRESS, null, { field: 'ip' });
  const good = [...new Set(read.map((l) => l.ip).filter(Boolean))];
  // An earlier end lets the address in like a removal does, but there is no change that could wait.
  const sooner = expires_at && scope !== 'global' && approval.required() && entries().find((e) => e.scope === scope && good.includes(e.ip) && !(Date.parse(e.expires_at) <= Date.parse(expires_at)));
  if (sooner) throw fail(409, '{ip} is already blocked here for longer, and an earlier end needs a second administrator. Remove the address instead: the removal then waits for approval.', { ip: sooner.ip }, { code: 'approval', field: 'expires_at' });
  const dangers = good.map((ip) => ({ ip, why: danger(ip, scope, clientIp(req)) })).filter((d) => d.why);
  if (dangers.length && body.confirm !== true) {
    const list = dangers.map(({ ip, why }) => { const e = fail(409, why[0], why[1]); return { ip, error: e.message, key: why[0], params: why[1] }; });
    throw fail(409, dangers[0].why[0], dangers[0].why[1], { code: 'confirm_needed', field: 'ip', dangers: list });
  }
  const added = good.length ? await block(scope, good, { note, expires_at, req, ctx }) : [];
  const results = read.map(({ input, ip }) => (ip ? { input, ip, status: added.includes(ip) ? 'added' : 'already' } : { input, ip: null, status: 'invalid', error: NOT_AN_ADDRESS }));
  return sendJson(res, 200, listAnswer({ added: added.length > 0, already: !added.length && good.length > 0, ip: good[0] || null, scope, results }));
}
async function removeBlock(req, res, raw, ctx) {
  const scope = scopeOf(new URL(req.url, 'http://localhost').searchParams.get('scope'));
  const ip = normalizeIpOrCidr(raw) || raw;
  const site = scope !== 'global' && approval.required() && loadStore().find((s) => s.domain === scope);
  const mine = (site && site.access_rules && site.access_rules.block_ips) || []; const left = mine.filter((x) => x.toLowerCase() !== ip.toLowerCase());
  // On one site this is a setting like any other, so this page must not be a way around the approval.
  if (left.length < mine.length) {
    const r = await runOp({ type: 'patch', id: site.id, body: { access_rules: { ...site.access_rules, block_ips: left } } }, { req, ctx });
    return r.pending ? sendJson(res, 202, { ok: true, pending: r.pending }) : sendJson(res, 200, listAnswer({ removed: ip, scope }));
  }
  const removed = await unblock(scope, [ip], { req, ctx });
  if (!removed.length) throw fail(404, 'This address is not blocked.', null, { code: 'not_found' });
  return sendJson(res, 200, listAnswer({ removed: ip, scope }));
}

// ---- Temporary bans ----------------------------------------------------------------
// What is really enforced. The nginx engine only follows the environment variable.
function enforced() {
  const { threat, auto_ban } = getSettings(); const own = (v) => (WAF_ENGINE !== 'coraza' || v === null || v === undefined ? THREAT_INTEL_ENFORCE : v);
  return { feeds: own(threat.enforce_feeds), bans: own(threat.enforce_bans), auto_ban: WAF_ENGINE === 'coraza' && auto_ban.enabled };
}
async function banList() {
  const auto = (await engineBans()).map((b) => ({ ip: b.ip, source: 'auto', reason: b.reason || '', since: b.since || null, until: b.until || null, blocks: b.blocks || 0, by: null }));
  return bans.listBans().map((b) => ({ ...b, source: 'manual', blocks: 0 })).concat(auto);
}
const bansAnswer = async (res, extra) => sendJson(res, 200, { ok: true, ...extra, bans: await banList(), enforced: enforced() });
const PROTECTED = ['10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '127.0.0.0/8', '169.254.0.0/16', '100.64.0.0/10', '::1', 'fc00::/7', 'fe80::/10'];

async function publishBans() { await regenerate(); reloadEngines().catch(() => {}); }
async function addBan(req, res, ctx) {
  const body = await readJson(req); const ip = normalizeIpOrCidr(body.ip);
  if (!ip) throw fail(400, NOT_AN_ADDRESS, null, { field: 'ip' });
  const minutes = body.ttl_minutes === undefined || body.ttl_minutes === null || body.ttl_minutes === '' ? 60 : Number(body.ttl_minutes);
  if (!Number.isInteger(minutes) || minutes < 1 || minutes > 43200) throw fail(400, 'Enter a whole number of minutes from 1 to 43200 (30 days). To refuse an address for good, add it to the blocked addresses.', null, { field: 'ttl_minutes' });
  const mine = [clientIp(req), ...String(CONSOLE_TRUSTED_PROXIES || '').split(/[\s,]+/)].filter((x) => normalizeIpOrCidr(x));
  const bits = Number(ip.split('/')[1]);
  if (PROTECTED.concat(mine).some((p) => overlap(ip, p)) || (ip.includes('/') && bits < (ip.includes(':') ? 32 : 16))) {
    throw fail(400, 'This address cannot be banned: it is your own, belongs to a private network or a proxy, or the range is too large.', null, { field: 'ip', code: 'protected_address' });
  }
  await bans.addBan(ip, { reason: text(body.reason, 200, 'reason'), until: Date.now() + minutes * 60000, by: ctx.user });
  // Nobody ever decided whether bans count, and somebody now sets one: then they do.
  const decide = WAF_ENGINE === 'coraza' && !enforced().bans && getSettings().threat.enforce_bans === null;
  if (decide) await saveSettings({ threat: { enforce_bans: true } });
  await publishBans();
  auditLog(req, 'threat.ban', { actor: ctx.user, target: ip, detail: minutes + ' minutes' + (decide ? ', bans switched on' : '') });
  return bansAnswer(res, { warning: enforced().bans ? null : 'Bans are switched off, so this address is not refused yet. Switch them on in the threat settings.' });
}
async function removeBan(req, res, raw, ctx) {
  const ip = normalizeIpOrCidr(raw);
  const [own, engines] = await Promise.all([ip ? bans.removeBan(ip) : false, ip ? liftEngineBan(ip) : 0]);
  if (!own && !engines) throw fail(404, 'This address is not banned.', null, { code: 'not_found' });
  if (own) await publishBans();
  auditLog(req, 'threat.unban', { actor: ctx.user, target: ip });
  return bansAnswer(res);
}

// ---- Settings and lists of attackers -------------------------------------------------
function threatAnswer(extra) {
  const now = enforced(); const feeds = threatState(); const { threat } = getSettings(); const unset = (v) => v === null || v === undefined;
  // follows_env: nobody chose yet, so THREAT_INTEL_ENFORCE decides.
  return { ok: true, ...extra, enforce_feeds: now.feeds, enforce_bans: now.bans, auto_ban: getSettings().auto_ban, follows_env: { feeds: unset(threat.enforce_feeds), bans: unset(threat.enforce_bans) }, enforced: now, feeds: { ...feeds, age_days: feeds.fetched_at ? Math.floor((Date.now() - Date.parse(feeds.fetched_at)) / DAY) : null } };
}
async function putThreat(req, res, ctx) {
  const { auto_ban, enforce_feeds, enforce_bans } = await readJson(req);
  const threat = { ...(enforce_feeds === undefined ? {} : { enforce_feeds }), ...(enforce_bans === undefined ? {} : { enforce_bans }) };
  const before = getSettings();
  const after = await saveSettings(checkSettings({ threat, ...(auto_ban === undefined ? {} : { auto_ban }) }));
  const changes = settingsDiff(before, after);
  if (changes.length) auditLog(req, 'settings.update', { actor: ctx.user, detail: changes.map((c) => c.field + ': ' + JSON.stringify(c.before) + ' -> ' + JSON.stringify(c.after)).join('; ') });
  if (WAF_ENGINE !== 'coraza') await regenerate();
  return sendJson(res, 200, threatAnswer({ changed: changes.map((c) => c.field) }));
}
async function refreshThreat(req, res, ctx) {
  const r = await refreshFeeds(); await publishBans();
  auditLog(req, 'threat.refresh', { actor: ctx.user, result: r.error ? 'fail' : 'ok', detail: r.count + ' networks' });
  return sendJson(res, 200, { ...threatAnswer(), count: r.count, error: r.error });
}
async function refreshVpn(req, res) {
  const r = await refreshVpnFeeds(); await regenerate();
  const status = vpnFeedStatus(loadStore());
  auditLog(req, 'vpn.refresh', { detail: 'standard=' + status.standard_cidrs + ' strict=' + status.strict_cidrs, result: r.tor.error || r.datacenter.error ? 'error' : 'ok' });
  return sendJson(res, 200, { ok: true, ...r, ...status });
}

const admin = (ctx) => { if (!can(ctx.role, 'admin')) throw fail(403, 'Your role does not allow this.', null, { code: 'forbidden' }); };
async function handleBlockingApi(req, res, pathname, method, ctx) {
  const tail = (prefix) => (pathname.startsWith(prefix) ? safeDecode(pathname.slice(prefix.length)).trim() : '');
  switch (method + ' ' + pathname) {
    case 'GET /api/blocklist': return sendJson(res, 200, listAnswer());
    case 'POST /api/blocklist': return addBlocks(req, res, ctx);
    case 'GET /api/threat/bans': return bansAnswer(res);
    case 'POST /api/threat/bans': return addBan(req, res, ctx);
    case 'GET /api/threat/settings': return sendJson(res, 200, threatAnswer());
    case 'PUT /api/threat/settings': admin(ctx); return putThreat(req, res, ctx);
    case 'POST /api/threat/refresh': admin(ctx); return refreshThreat(req, res, ctx);
    case 'GET /api/vpn-feed': return sendJson(res, 200, { ok: true, ...vpnFeedStatus(loadStore()) });
    case 'POST /api/vpn-feed/refresh': return refreshVpn(req, res);
    default:
  }
  if (method === 'DELETE' && tail('/api/threat/bans/')) return removeBan(req, res, tail('/api/threat/bans/'), ctx);
  if (method === 'DELETE' && tail('/api/blocklist/')) return removeBlock(req, res, tail('/api/blocklist/'), ctx);
  throw fail(404, 'Unknown address.', null, { code: 'not_found' });
}

module.exports = { handleBlockingApi };
