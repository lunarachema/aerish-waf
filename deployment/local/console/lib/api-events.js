'use strict';
// Events, read from whatever this installation has (lib/events/source.js).
//   GET /api/events          list with filters, totals per kind, stable pages
//   GET /api/events/kinds    what the rules look for; with ?site= also which of them fired there
//   GET /api/events/:id      one event, explained
//   GET /api/events/export   CSV with the same filters
const { once } = require('events');
const { URL } = require('url');
const { auditLog } = require('./audit');
const { listBans } = require('./bans');
const { BOM, row } = require('./csv');
const { fail } = require('./fail');
const { parseFilter } = require('./events/filter');
const { KINDS, companionsOf, explain } = require('./events/rules');
const { siteIndex } = require('./events/sites');
const { pick } = require('./events/source');
const { ATTACKS } = require('./events/threats');
const { DAY, HOUR, floorHour } = require('./events/time');
const { engineBans } = require('./engine-client');
const { safeDecode, sendJson } = require('./http');
const { ipAllowed } = require('./net');
const { checkParam, checkPath, checkRuleId } = require('./site-exceptions');
const { loadGlobalBlocklist } = require('./store');

const MAX_ROWS = 50000;
const TOP = 25;
const REASONS = {
  not_configured: 'The Console cannot see the log of the WAF. Set SECURITY_LOG_DIR to the log folder.',
  folder_missing: 'The log folder of the WAF does not exist yet. It appears as soon as the WAF runs.',
  folder_unreadable: 'The Console may not read the log folder of the WAF. Check the permissions of the folder.',
  database_unreachable: 'The event database does not answer. Check the ClickHouse service.',
};
const top = (map, n = TOP) => [...map].filter(([key]) => key !== '').sort((a, b) => b[1] - a[1] || String(a[0]).localeCompare(String(b[0]))).slice(0, n).map(([key, count]) => ({ key, count }));
const facetsOf = (t) => ({ total: t.total, blocked: t.blocked, detected: t.detected, partial: t.partial, threats: top(t.threats, 60), sites: top(t.sites), ips: top(t.ips), rules: top(t.rules), countries: top(t.countries) });

// Work stops when the person closes the page.
function signalOf(res) {
  const c = new AbortController();
  res.on('close', () => { if (!res.writableEnded) c.abort(); });
  return c.signal;
}

async function list(req, res, params) {
  const filter = parseFilter(params);
  const limit = params.get('limit') === null ? 50 : Number(params.get('limit'));
  if (!Number.isInteger(limit) || limit < 1 || limit > 200) throw fail(400, 'Ask for 1 to 200 events at a time.', null, { field: 'limit' });
  const { source, reason } = await pick();
  if (!source) return sendJson(res, 200, { ok: true, available: false, source: 'none', reason, message: REASONS[reason], events: [], next_cursor: null, truncated: false, facets: null });
  const cursor = params.get('cursor'); const signal = signalOf(res);
  // The totals are the same on every page, so only the first one carries them.
  const [page, totals] = await Promise.all([source.list(filter, { limit, cursor, signal }), cursor ? null : source.totals(filter, { signal, wait: 300 })]);
  if (signal.aborted) return undefined;
  return sendJson(res, 200, { ok: true, available: true, source: source.name, ...page, facets: totals && facetsOf(totals) });
}

// The engine writes at most this much of the name of a field.
const LONGEST_NAME = 64;
// The exception for what stopped exactly this request, or null. A rule without a place, or
// with one that cannot be named, is switched off on this page as a whole.
function exceptionFor(event) {
  const usable = (fn, v) => { try { return fn(v) || undefined; } catch (_) { return undefined; } };
  const rules = [];
  for (const m of event.matched.length ? event.matched : [{ rule_id: event.rule_id, variable: '' }]) {
    const rule_id = usable(checkRuleId, m.rule_id);
    if (!rule_id) continue;
    const name = m.variable.replace(/^MATCHED_VARS?:/, ''); // the second half of a rule looks at what the first half found
    const cut = Buffer.byteLength(name.slice(name.indexOf(':') + 1)) >= LONGEST_NAME;
    const param = cut ? undefined : usable(checkParam, name);
    if (!rules.some((r) => r.rule_id === rule_id && r.param === param)) rules.push({ rule_id, ...(param ? { param } : {}) });
  }
  const path = usable(checkPath, event.path);
  if (!rules.length || !path) return null;
  return { rules: rules.slice(0, 50), path, path_match: 'exact', method: event.method, event_id: event.id };
}

// The engine bans the whole /64 of an IPv6 visitor and names one address of it.
const banCovers = (banned, ip) => ipAllowed(ip, [banned + (banned.includes(':') && !banned.includes('/') ? '/64' : '')]);

async function ipState(ip) {
  const active = listBans().some((b) => ipAllowed(ip, [b.ip]));
  const engine = active ? [] : await Promise.race([engineBans().catch(() => []), new Promise((r) => setTimeout(() => r([]), 1500).unref())]);
  const allows = (s) => { const r = s.access_rules || {}; const known = [...(r.allow_ips || []), ...(r.trusted_ips || [])]; return known.length > 0 && ipAllowed(ip, known); };
  return { blocked: ipAllowed(ip, loadGlobalBlocklist()), banned: active || engine.some((b) => banCovers(b.ip, ip)), allowed_on: siteIndex().sites.filter(allows).map((s) => s.domain) };
}

async function one(res, id) {
  const { source } = await pick();
  const event = source && await source.get(id);
  if (!event) throw fail(404, 'This event is no longer stored.', null, { code: 'not_found' });
  // The 24 hours up to the event, in whole hours.
  const to = floorHour(Date.parse(event.ts)) + HOUR; const span = { from: to - DAY, to, action: '', threat: null, rule: '', ip: '', country: '', method: '', q: '', site: null };
  const domain = siteIndex().siteOf(event.host);
  const name = domain ? domain.domain : event.host;
  const empty = { total: 0, threats: new Map() };
  const [same, rule, path, state] = await Promise.all([
    event.ip ? source.totals({ ...span, ip: event.ip }) : empty, event.rule_id ? source.totals({ ...span, rule: event.rule_id }) : empty,
    source.countPath(span.from, span.to, name, event.path), event.ip ? ipState(event.ip) : { blocked: false, banned: false, allowed_on: [] },
  ]);
  const errors = same.threats.get('app_error') || 0; // of the application, so they say nothing about the visitor
  const exception = domain && ATTACKS.has(event.threat) ? exceptionFor(event) : null;
  return sendJson(res, 200, {
    ok: true, event, related: { same_ip_24h: same.total, same_rule_24h: rule.total, same_path_24h: path, partial: !!(same.partial || rule.partial) },
    explain: explain(event, { kinds: same.threats.size - (errors ? 1 : 0), hits: same.total - errors }), can_except: !!exception, exception, companions: exception ? companionsOf(exception.rules, event).slice(0, 50 - exception.rules.length) : [],
    site: domain ? { id: domain.id, domain: domain.domain, mode: domain.mode } : null, ip_state: state,
  });
}

// ---- CSV --------------------------------------------------------------------
const COLUMNS = ['ts', 'host', 'action', 'threat', 'rule_id', 'rule_title', 'severity', 'status', 'method', 'path', 'ip', 'country', 'node', 'request_id', 'repeat'];

async function exportCsv(req, res, params, ctx) {
  const filter = parseFilter(params);
  const { source, reason } = await pick();
  if (!source) throw fail(503, REASONS[reason], null, { code: 'events_unavailable' });
  const signal = signalOf(res);
  auditLog(req, 'events.export', { actor: ctx.user, detail: new Date(filter.from).toISOString() + ' to ' + new Date(filter.to).toISOString() });
  let rows = 0; let buf = BOM + row(COLUMNS);
  const head = () => { if (!res.headersSent) res.writeHead(200, { 'Content-Type': 'text/csv; charset=utf-8', 'X-Content-Type-Options': 'nosniff', 'Cache-Control': 'no-store', 'Content-Disposition': 'attachment; filename="aerish-events-' + new Date().toISOString().slice(0, 10) + '.csv"' }); };
  for await (const e of source.each(filter, { signal })) {
    buf += row(COLUMNS.map((c) => e[c]));
    if (buf.length > 65536) { head(); if (!res.write(buf) && !signal.aborted) await Promise.race([once(res, 'drain'), once(res, 'close')]); buf = ''; }
    if ((rows += 1) >= MAX_ROWS || signal.aborted) break;
  }
  if (signal.aborted) return;
  head(); res.end(buf);
}

async function kinds(res, params) {
  let rules = [];
  if (params.get('site')) {
    const { source } = await pick();
    if (source) rules = facetsOf(await source.totals(parseFilter(params, '7d'))).rules;
  }
  const seen = (k) => rules.filter((r) => k.rule_ids.includes(Number(r.key))).reduce((n, r) => n + r.count, 0);
  return sendJson(res, 200, { ok: true, kinds: KINDS.map((k) => ({ ...k, recent: seen(k) })) });
}

async function handleEventsApi(req, res, pathname, method, ctx) {
  if (method !== 'GET') throw fail(405, 'This address does not support that method.', null, { code: 'method' });
  const params = new URL(req.url, 'http://localhost').searchParams;
  if (pathname === '/api/events') return list(req, res, params);
  if (pathname === '/api/events/export') return exportCsv(req, res, params, ctx);
  if (pathname === '/api/events/kinds') return kinds(res, params);
  return one(res, safeDecode(pathname.slice('/api/events/'.length)));
}

module.exports = { facetsOf, handleEventsApi, top };
