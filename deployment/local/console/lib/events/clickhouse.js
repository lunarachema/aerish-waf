'use strict';
// ---------------------------------------------------------------------------
// Events from ClickHouse (table waf_events), for installations where the Console cannot
// read the engine's log files. Same functions as log-source.js. Values travel as query
// parameters ({name:Type} + param_name), never inside the SQL text.
// ClickHouse has no list of all contributing rules, so `matched` holds only the main one.
// ---------------------------------------------------------------------------
const http = require('http');
const https = require('https');
const { URL } = require('url');
const { isPrivate } = require('../../geoip');
const { fail } = require('../fail');
const { toEvent } = require('./event');
const { groupName, siteIndex } = require('./sites');
const { ATTACKS, ERROR_PAGE, OLD_NAMES, threatKey } = require('./threats');

const LIMIT_MS = 8000;
const MAX_ANSWER = 64 * 1024 * 1024;
const DB = /^\w{1,64}$/.test(process.env.CLICKHOUSE_DB || '') ? process.env.CLICKHOUSE_DB : 'aerish';
let base = null; let login = '';
try {
  if (process.env.CLICKHOUSE_URL) {
    base = new URL(process.env.CLICKHOUSE_URL);
    if (base.username) login = 'Basic ' + Buffer.from(decodeURIComponent(base.username) + ':' + decodeURIComponent(base.password)).toString('base64');
  }
} catch (_) { console.error('[aerish-console] CLICKHOUSE_URL is not a valid address, so events are not read from there.'); }
const configured = () => !!base;

function query(sql, params = {}, signal) {
  const u = new URL(base.pathname, base.origin);
  u.searchParams.set('database', DB); u.searchParams.set('max_execution_time', String(Math.ceil(LIMIT_MS / 1000)));
  for (const [k, v] of Object.entries(params)) u.searchParams.set('param_' + k, String(v));
  return new Promise((resolve, reject) => {
    const body = Buffer.from(sql + ' FORMAT JSONEachRow');
    const req = (u.protocol === 'https:' ? https : http).request(u, { method: 'POST', signal, headers: { 'Content-Type': 'text/plain', 'Content-Length': body.length, ...(login ? { Authorization: login } : {}) } }, (res) => {
      const chunks = []; let size = 0;
      res.on('data', (c) => { size += c.length; if (size > MAX_ANSWER) req.destroy(new Error('answer too large')); else chunks.push(c); });
      res.on('end', () => {
        const text = Buffer.concat(chunks).toString('utf8');
        if (res.statusCode !== 200) return reject(new Error('answer ' + res.statusCode + ': ' + text.slice(0, 200)));
        try { return resolve(text.split('\n').filter(Boolean).map((l) => JSON.parse(l))); } catch (e) { return reject(e); }
      });
      res.on('error', reject);
    });
    const timer = setTimeout(() => req.destroy(new Error('no answer within ' + LIMIT_MS / 1000 + ' s')), LIMIT_MS);
    req.on('close', () => clearTimeout(timer)); req.on('error', reject);
    req.end(body);
  });
}
// The database being away is no fault of this Console: 502 with a sentence, the reason in our log.
async function ask(sql, params, signal) {
  try { return await query(sql, params, signal); } catch (e) {
    if (signal && signal.aborted) throw e;
    console.warn('[aerish-console] ClickHouse: ' + e.message);
    throw fail(502, 'The event database does not answer. Check the ClickHouse service.', null, { code: 'events_unavailable' });
  }
}

const list = (values) => '[' + values.map((v) => "'" + String(v).replace(/\\/g, '\\\\').replace(/'/g, "\\'") + "'").join(',') + ']';
const rawNames = (keys) => [...new Set(keys.concat(Object.keys(OLD_NAMES).filter((k) => k && k !== 'none' && keys.includes(OLD_NAMES[k])), keys.includes('waf') ? ['none', ''] : []))];
// { sql, params } for WHERE.
function where(f) {
  const and = ['event_time >= fromUnixTimestamp64Milli({from:Int64})', 'event_time < fromUnixTimestamp64Milli({to:Int64})'];
  const params = { from: f.from, to: f.to };
  const add = (sql, name, value) => { and.push(sql); if (name) params[name] = value; };
  if (f.action) add('action = {action:String}', 'action', f.action); else add("action IN ('blocked', 'detected')");
  const attack = "rule_id != '" + ERROR_PAGE + "'"; // an error page is stored with another kind, see threats.js
  if (f.attacks) add(attack);
  if (f.threat) add('(threat IN {threats:Array(String)} AND ' + attack + (f.threat.includes('app_error') ? " OR rule_id = '" + ERROR_PAGE + "'" : '') + ')', 'threats', list(rawNames(f.threat)));
  if (f.rule) add('rule_id = {rule:String}', 'rule', f.rule);
  if (f.method) add('method = {method:String}', 'method', f.method);
  if (f.country) add('client_country = {country:String}', 'country', f.country);
  if (f.ip) add(f.ip.includes('/') ? "match(client_ip, '^[0-9a-fA-F.:]+$') AND isIPAddressInRange(client_ip, {ip:String})" : 'client_ip = {ip:String}', 'ip', f.ip);
  if (f.site) {
    const s = f.site.site; const names = [f.site.name].concat(s && Array.isArray(s.aliases) ? s.aliases : []);
    const wild = names.filter((n) => n.startsWith('*.')).map((n) => n.slice(2));
    add('(lower(host) IN {hosts:Array(String)}' + (wild.length ? " OR substring(lower(host), position(host, '.') + 1) IN {wild:Array(String)}" : '') + ')', 'hosts', list(names.filter((n) => !n.startsWith('*.'))));
    if (wild.length) params.wild = list(wild);
  }
  if (f.q) add('(positionCaseInsensitive(path, {q:String}) > 0 OR position(client_ip, {q:String}) > 0 OR positionCaseInsensitive(request_id, {q:String}) > 0)', 'q', f.q);
  return { sql: and.join(' AND '), params };
}
const COLUMNS = 'toUnixTimestamp64Milli(event_time) AS ts, request_id, host, method, path, client_ip, client_country, action, threat, rule_id, severity, status_code, waf_node';
const TABLE = 'waf_events';

function rowToEvent(r, siteOf) {
  const ts = Number(r.ts); const rule = String(r.rule_id || '');
  const id = 'ch-' + ts + '-' + Buffer.from(String(r.request_id)).toString('base64url');
  const raw = { severity: r.severity, status_code: r.status_code, waf_node: r.waf_node, country: r.client_country || undefined, matched_vars: /^\d+$/.test(rule) ? rule : '' };
  return toEvent(id, { raw, ts, action: r.action, host: String(r.host).toLowerCase(), threat: threatKey(r.threat, rule), rule, ip: r.client_ip, path: r.path, method: r.method, request_id: r.request_id, repeat: 1 }, siteOf);
}

function decodeCursor(text) {
  const m = /^(\d{1,15})\.([\w-]{0,200})$/.exec(String(text));
  if (!m) throw fail(400, 'This page of the list is no longer valid. Start the search again.', null, { field: 'cursor', code: 'bad_cursor' });
  return { ts: Number(m[1]), request_id: Buffer.from(m[2], 'base64url').toString() };
}
async function page(f, limit, cursor, signal) {
  const w = where(f);
  if (cursor) { w.sql += ' AND (event_time, request_id) < (fromUnixTimestamp64Milli({cts:Int64}), {crid:String})'; w.params.cts = cursor.ts; w.params.crid = cursor.request_id; }
  return ask('SELECT ' + COLUMNS + ' FROM ' + TABLE + ' WHERE ' + w.sql + ' ORDER BY event_time DESC, request_id DESC LIMIT ' + Number(limit), w.params, signal);
}
async function listEvents(f, { limit, cursor, signal }) {
  const rows = await page(f, limit, cursor ? decodeCursor(cursor) : null, signal);
  const { siteOf } = siteIndex(); const last = rows[rows.length - 1];
  return { events: rows.map((r) => rowToEvent(r, siteOf)), next_cursor: rows.length === limit ? Number(last.ts) + '.' + Buffer.from(String(last.request_id)).toString('base64url') : null, truncated: false };
}
async function* each(f, { signal } = {}) {
  const { siteOf } = siteIndex(); let cursor = null;
  for (;;) {
    const rows = await page(f, 5000, cursor, signal);
    for (const r of rows) yield rowToEvent(r, siteOf);
    if (rows.length < 5000) return;
    const last = rows[rows.length - 1]; cursor = { ts: Number(last.ts), request_id: String(last.request_id) };
  }
}
async function get(id) {
  const m = /^ch-(\d{1,15})-([\w-]{0,200})$/.exec(String(id));
  if (!m) return null;
  const rows = await ask('SELECT ' + COLUMNS + ' FROM ' + TABLE + ' WHERE event_time = fromUnixTimestamp64Milli({ts:Int64}) AND request_id = {rid:String} LIMIT 1', { ts: m[1], rid: Buffer.from(m[2], 'base64url').toString() });
  return rows[0] ? rowToEvent(rows[0], siteIndex().siteOf) : null;
}

const plus = (map, key, n) => map.set(key, (map.get(key) || 0) + n);
async function totals(f, { signal } = {}) {
  const w = where(f);
  const from = ' FROM ' + TABLE + ' WHERE ' + w.sql;
  const [main, ips, count] = await Promise.all([
    ask('SELECT toUnixTimestamp(toStartOfHour(event_time)) * 1000 AS hour, action, threat, lower(host) AS host, rule_id, count() AS n' + from + ' GROUP BY hour, action, threat, host, rule_id LIMIT 200000', w.params, signal),
    ask('SELECT client_ip, any(client_country) AS country, count() AS n' + from + ' GROUP BY client_ip ORDER BY n DESC LIMIT 1000', w.params, signal),
    ask('SELECT uniq(client_ip) AS n' + from, w.params, signal),
  ]);
  const t = { total: 0, blocked: 0, detected: 0, hours: new Map(), threats: new Map(), sites: new Map(), rules: new Map(), ips: new Map(), countries: new Map(), ip_count: Number((count[0] || {}).n) || 0, partial: false };
  for (const r of main) {
    const n = Number(r.n); const hour = Number(r.hour);
    t.total += n;
    if (!t.hours.has(hour)) t.hours.set(hour, { blocked: 0, detected: 0 });
    if (r.action === 'blocked' || r.action === 'detected') { t[r.action] += n; t.hours.get(hour)[r.action] += n; }
    plus(t.threats, threatKey(r.threat, r.rule_id), n); plus(t.sites, groupName(r.host), n); if (r.rule_id) plus(t.rules, r.rule_id, n);
  }
  for (const r of ips) { plus(t.ips, r.client_ip, Number(r.n)); if (r.country && !isPrivate(r.client_ip)) plus(t.countries, r.country, Number(r.n)); }
  return t;
}
async function countPath(from, to, site, path) {
  const { findSite } = require('./sites');
  const w = where({ from, to, action: '', threat: null, site: findSite(site) });
  const rows = await ask('SELECT count() AS n FROM ' + TABLE + ' WHERE ' + w.sql + ' AND path = {path:String}', { ...w.params, path });
  return Number((rows[0] || {}).n) || 0;
}
// Requests per hour and site; null when this installation only stores attacks.
async function traffic(from, to, site) {
  const rows = await ask("SELECT toUnixTimestamp(toStartOfHour(event_time)) * 1000 AS hour, lower(host) AS host, count() AS n, countIf(action = 'allowed') AS allowed FROM " + TABLE +
    ' WHERE event_time >= fromUnixTimestamp64Milli({from:Int64}) AND event_time < fromUnixTimestamp64Milli({to:Int64}) GROUP BY hour, host LIMIT 200000', { from, to });
  if (!rows.some((r) => Number(r.allowed) > 0)) return null;
  const out = { hours: new Map(), sites: new Map(), requests: 0, since: Infinity };
  for (const r of rows) {
    const host = groupName(r.host); if (site && host !== site) continue;
    const n = Number(r.n); out.requests += n; plus(out.hours, Number(r.hour), n); plus(out.sites, host, n); out.since = Math.min(out.since, Number(r.hour));
  }
  return out.requests ? out : null;
}
// Per host name, for alerts: the rows of lastMinute() in lib/alerts/traffic-watch.js.
async function lastMinute() {
  const attack = 'threat IN {attacks:Array(String)}';
  const names = (kind, when) => 'topKIf(1)(threat, ' + when + ')[1] AS ' + kind + '_threat, topKIf(1)(rule_id, ' + when + " AND rule_id != '')[1] AS " + kind + '_rule, topKIf(1)(toString(client_ip), ' + when + ')[1] AS ' + kind + '_ip';
  const rows = await query("SELECT lower(host) AS host, countIf(action = 'blocked') AS blocked, countIf(" + attack + ") AS attacks, countIf(action = 'blocked' AND " + attack + ') AS attacks_blocked, ' +
    names('attack', attack) + ', ' + names('block', "action = 'blocked'") + ' FROM ' + TABLE +
    " WHERE event_time > now() - INTERVAL 1 MINUTE AND action IN ('blocked', 'detected') AND rule_id != '" + ERROR_PAGE + "' GROUP BY host LIMIT 1000", { attacks: list(rawNames([...ATTACKS])) });
  const named = (r, kind) => ({ threat: threatKey(r[kind + '_threat']), rule: r[kind + '_rule'], ip: r[kind + '_ip'] });
  return rows.map((r) => ({ host: r.host, blocked: Number(r.blocked) || 0, attacks: Number(r.attacks) || 0, attacks_blocked: Number(r.attacks_blocked) || 0, attack: named(r, 'attack'), block: named(r, 'block') }));
}
async function state() {
  try {
    const [r] = await query('SELECT toUnixTimestamp64Milli(max(event_time)) AS last, count() AS n FROM ' + TABLE + ' WHERE event_time > now() - INTERVAL 90 DAY');
    return { ok: true, reason: null, empty: !Number(r.n), last_event_at: Number(r.n) ? new Date(Number(r.last)).toISOString() : null };
  } catch (e) { return { ok: false, reason: 'database_unreachable', empty: true, last_event_at: null, error: e.message }; }
}

module.exports = { configured, countPath, each, get, lastMinute, list: listEvents, name: 'clickhouse', state, totals, traffic };
