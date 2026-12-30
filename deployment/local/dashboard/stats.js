'use strict';
// What the traffic page and the wall display show, computed from ClickHouse.
const geoip = require('./geoip');
const { parseUA } = require('./ua');

const RANGES = {
  '15m': { minutes: 15, bucket: 60, keep: 4 }, '1h': { minutes: 60, bucket: 60, keep: 4 },
  '24h': { minutes: 1440, bucket: 1800, keep: 10 }, '7d': { minutes: 10080, bucket: 21600, keep: 30 }, '30d': { minutes: 43200, bucket: 86400, keep: 60 },
};
const pickRange = (raw) => (Object.prototype.hasOwnProperty.call(RANGES, raw) ? raw : '1h');
const num = (v) => Number(v) || 0;
// CRS 950100: the application answered with an error, or not at all. The engine writes that down for
// ordinary visitors too, and nobody attacked: such a request counts as one that was let through.
const ERROR_PAGE = "rule_id = '950100'";
const DETECTED = `(action = 'detected' AND NOT ${ERROR_PAGE})`;
const ALLOWED = `(action = 'allowed' OR (action = 'detected' AND ${ERROR_PAGE}))`;
const ATTACKS = `(action = 'blocked' OR ${DETECTED})`;
const COUNTS = `count() AS requests, countIf(action = 'blocked') AS blocked, countIf(${DETECTED}) AS detected`;

// The window starts at the beginning of a bucket, so the first column of the chart is
// whole and the totals are exactly the sum of the columns.
function windowOf(range, now = Date.now()) {
  const r = RANGES[range]; const step = r.bucket * 1000;
  const from = Math.floor((now - r.minutes * 60000) / step) * step + step;
  return { from, to: now, before: from - (now - from), bucket: r.bucket };
}

const country = (ip, stored) => { const s = String(stored || '').trim().toUpperCase(); return /^[A-Z]{2}$/.test(s) ? s : geoip.countryForIp(String(ip || '')); };
const counts = (r) => ({ requests: num(r.requests), blocked: num(r.blocked), detected: num(r.detected) });
const add = (map, key, r) => { if (!key) return; const c = map.get(key) || { requests: 0, blocked: 0, detected: 0 }; for (const k of Object.keys(c)) c[k] += num(r[k]); map.set(key, c); };
const top = (map, name, n) => [...map].map(([k, c]) => ({ [name]: k, ...c })).sort((a, b) => b.requests - a.requests).slice(0, n);

// Limits a question to some sites. "*.contoh.id" stands for every name directly or deeper
// below it. The names were checked by the server (letters, digits, dots, dashes).
function only(hosts, params) {
  if (!hosts.length) return '';
  const list = (a) => '[' + a.map((x) => "'" + x + "'").join(',') + ']';
  params.hosts = list(hosts.filter((x) => !x.startsWith('*.'))); params.tails = list(hosts.filter((x) => x.startsWith('*.')).map((x) => x.slice(1)));
  return ' AND (host IN {hosts:Array(String)} OR arrayExists(x -> endsWith(host, x), {tails:Array(String)}))';
}

function createStats({ query, db = 'aerish', now = Date.now, log = console.error }) {
  if (!/^\w{1,64}$/.test(db)) throw new Error('CLICKHOUSE_DB may contain only letters, digits and underscores.');
  const EVENTS = db + '.waf_events'; const LATENCY = db + '.waf_latency';
  const at = (name) => 'fromUnixTimestamp64Milli({' + name + ':Int64})';
  const cache = new Map();

  // The same question within a few seconds gets the same answer, however many people look.
  function cached(key, seconds, make) {
    const hit = cache.get(key);
    if (hit && hit.until > now()) return hit.value;
    const entry = { until: now() + seconds * 1000 + 15000, value: null };
    entry.value = make().then((v) => { entry.until = now() + (v.failed && v.failed.length ? 2 : seconds) * 1000; return v; }, (e) => { cache.delete(key); throw e; });
    cache.set(key, entry);
    if (cache.size > 200) for (const [k, e] of cache) if (e.until <= now()) cache.delete(k);
    while (cache.size > 200) cache.delete(cache.keys().next().value);
    return entry.value;
  }

  // Response times are in the events. The nginx data plane has them in a table of its own, and
  // so do engines before 0.1.0-rc.2 for the same requests: where events have no time, that one
  // is asked as well. For each window the table that measured more requests counts.
  async function times(both, cur, p) {
    const sums = (name, when) => `countIf(${when}) AS ${name}measured, avgIf(request_time_ms, ${when}) AS ${name}avg`;
    const now = `${cur} AND request_time_ms > 0`; const before = `NOT (${cur}) AND request_time_ms > 0`;
    const from = (table) => query(`SELECT count() AS rows, ${sums('', now)}, ${sums('prev_', before)}, quantileIf(0.95)(request_time_ms, ${now}) AS p95, avgIf(waf_time_ms, ${now} AND waf_time_ms > 0) AS waf FROM ${table} WHERE ${both}`, p).then((rows) => rows[0] || {});
    const a = await from(EVENTS); const found = num(a.measured) + num(a.prev_measured);
    if (found && found === num(a.rows)) return [a];
    const b = await from(LATENCY).catch((e) => { if (found) return {}; throw e; });
    return [{ ...(num(b.measured) > num(a.measured) ? b : a), prev_avg: num(b.prev_measured) > num(a.prev_measured) ? b.prev_avg : a.prev_avg }];
  }

  async function compute(range, hosts) {
    const w = windowOf(range, now());
    const p = { from: w.from, to: w.to, before: w.before, bucket: w.bucket };
    const site = only(hosts, p);
    const W = `event_time >= ${at('from')} AND event_time <= ${at('to')}${site}`;
    const both = `event_time >= ${at('before')} AND event_time <= ${at('to')}${site}`;
    const cur = `event_time >= ${at('from')}`;
    const ask = {
      totals: `SELECT ${['', "action = 'blocked'", DETECTED, "action = 'challenged'", ALLOWED].map((c, i) => { const n = ['requests', 'blocked', 'detected', 'challenged', 'allowed'][i]; const and = c ? ' AND ' + c : ''; return `countIf(${cur}${and}) AS ${n}, countIf(NOT (${cur})${and}) AS prev_${n}`; }).join(', ')}, uniqIf(client_ip, ${cur}) AS addresses FROM ${EVENTS} WHERE ${both}`,
      trend: `SELECT intDiv(toUnixTimestamp64Milli(event_time) - {from:Int64}, {bucket:UInt32} * 1000) AS i, ${COUNTS} FROM ${EVENTS} WHERE ${W} GROUP BY i ORDER BY i`,
      threats: `SELECT threat, ${COUNTS} FROM ${EVENTS} WHERE ${W} AND ${ATTACKS} GROUP BY threat ORDER BY requests DESC LIMIT 10`,
      clients: `SELECT client_ip AS ip, anyIf(client_country, client_country != '') AS cc, ${COUNTS} FROM ${EVENTS} WHERE ${W} GROUP BY client_ip ORDER BY blocked + detected DESC, requests DESC LIMIT 10`,
      visitors: `SELECT client_ip AS ip, anyIf(client_country, client_country != '') AS cc, ${COUNTS} FROM ${EVENTS} WHERE ${W} GROUP BY client_ip ORDER BY requests DESC LIMIT 10`,
      // rows without a country are looked up here, one address per /24 network
      places: `SELECT client_country AS cc, if(client_country = '', replaceRegexpOne(client_ip, '[.][0-9]+$', '.1'), '') AS ip, ${COUNTS} FROM ${EVENTS} WHERE ${W} GROUP BY cc, ip ORDER BY requests DESC LIMIT 20000`,
      paths: `SELECT host AS site, path, ${COUNTS}, uniq(client_ip) AS ips, topKIf(1)(threat, threat NOT IN ('none', ''))[1] AS threat FROM ${EVENTS} WHERE ${W} AND ${ATTACKS} GROUP BY site, path ORDER BY requests DESC LIMIT 10`,
      // Millions of paths with a number in them do not fit into memory as text: numbers stand
      // for them until the ten are known.
      busiest: `SELECT host AS site, path, ${COUNTS} FROM ${EVENTS} WHERE ${W} AND cityHash64(host, path) IN (SELECT cityHash64(host, path) AS id FROM ${EVENTS} WHERE ${W} GROUP BY id ORDER BY count() DESC LIMIT 10) GROUP BY site, path ORDER BY requests DESC LIMIT 10`,
      sites: `SELECT host AS site, ${COUNTS} FROM ${EVENTS} WHERE ${W} GROUP BY site ORDER BY requests DESC LIMIT 20`,
      answers: `SELECT method, status_code AS code, ${COUNTS} FROM ${EVENTS} WHERE ${W} GROUP BY method, code ORDER BY requests DESC LIMIT 200`,
      agents: `SELECT user_agent AS ua, ${COUNTS} FROM ${EVENTS} WHERE ${W} GROUP BY ua ORDER BY requests DESC LIMIT 300`,
      last: `SELECT count() AS n, toUnixTimestamp64Milli(max(event_time)) AS last FROM ${EVENTS} WHERE event_time > now() - INTERVAL 30 DAY${site}`,
    };
    // One failed question empties its own panel, not the page.
    const got = {}; const failed = []; ask.latency = () => times(both, cur, p);
    await Promise.all(Object.entries(ask).map(async ([k, sql]) => { try { got[k] = await (typeof sql === 'function' ? sql() : query(sql, p)); } catch (e) { got[k] = []; failed.push(k); log('traffic data "' + k + '": ' + e.message); } }));
    if (failed.length === Object.keys(ask).length) throw Object.assign(new Error('The traffic database does not answer.'), { code: 'no_database' });

    const t = got.totals[0] || {}; const l = got.latency[0] || {};
    const trend = Array.from({ length: Math.max(1, Math.ceil((w.to - w.from + 1) / (w.bucket * 1000))) }, (_, i) => ({ t: new Date(w.from + i * w.bucket * 1000).toISOString(), requests: 0, blocked: 0, detected: 0 }));
    for (const r of got.trend) if (trend[num(r.i)]) Object.assign(trend[num(r.i)], counts(r));
    const peak = trend.reduce((a, b) => (b.requests > a.requests ? b : a)); const worst = trend.reduce((a, b) => (b.blocked + b.detected > a.blocked + a.detected ? b : a));
    const people = (rows) => rows.map((r) => ({ ip: r.ip, country: country(r.ip, r.cc), ...counts(r) }));
    const countries = new Map(); for (const r of got.places) add(countries, country(r.ip, r.cc), r);
    const codes = new Map(); const methods = new Map(); for (const r of got.answers) { add(codes, String(r.code), r); add(methods, r.method || '?', r); }
    const kinds = new Map(); const browsers = new Map(); const systems = new Map(); const agents = [];
    for (const r of got.agents) { const u = parseUA(r.ua); add(kinds, u.clientClass, r); if (u.clientClass === 'browser') { add(browsers, u.browser, r); add(systems, u.os, r); } else agents.push({ name: u.family || '', ua: String(r.ua || '').slice(0, 160), kind: u.clientClass, ...counts(r) }); }
    const seen = got.last[0] || {};
    return {
      ok: true, range, from: new Date(w.from).toISOString(), to: new Date(w.to).toISOString(), bucket_seconds: w.bucket, hosts, failed,
      totals: { requests: num(t.requests), allowed: num(t.allowed), blocked: num(t.blocked), detected: num(t.detected), challenged: num(t.challenged), addresses: num(t.addresses) },
      previous: { requests: num(t.prev_requests), allowed: num(t.prev_allowed), blocked: num(t.prev_blocked), detected: num(t.prev_detected), challenged: num(t.prev_challenged) },
      latency: { measured: num(l.measured), avg_ms: num(l.avg), previous_avg_ms: num(l.prev_avg), p95_ms: num(l.p95), waf_ms: num(l.waf) },
      last_event_at: num(seen.n) ? new Date(num(seen.last)).toISOString() : null,
      trend, peak: { t: peak.t, requests: peak.requests }, peak_attacks: { t: worst.t, count: worst.blocked + worst.detected },
      threats: got.threats.map((r) => ({ threat: r.threat || 'none', ...counts(r) })), attackers: people(got.clients).filter((c) => c.blocked + c.detected > 0), clients: people(got.visitors),
      attacked_paths: got.paths.map((r) => ({ host: r.site, path: r.path || '/', ...counts(r), addresses: num(r.ips), threat: r.threat || 'none' })), busiest_paths: got.busiest.map((r) => ({ host: r.site, path: r.path || '/', ...counts(r) })), sites: got.sites.map((r) => ({ host: r.site, ...counts(r) })),
      countries: top(countries, 'country', 20), status_codes: top(codes, 'code', 12), methods: top(methods, 'method', 10),
      client_kinds: top(kinds, 'kind', 6), browsers: top(browsers, 'name', 8), systems: top(systems, 'name', 8), programs: agents.sort((a, b) => b.blocked + b.detected - a.blocked - a.detected || b.requests - a.requests).slice(0, 10),
    };
  }
  const stats = (range, hosts) => cached(range + '|' + hosts.join(','), RANGES[range].keep, () => compute(range, hosts));

  async function events({ range, hosts, action, q, limit }) {
    const w = windowOf(range, now()); const p = { from: w.from, limit };
    let where = `event_time >= ${at('from')}`;
    where += only(hosts, p);
    if (action === 'attacks') where += ' AND ' + ATTACKS; else if (action) { p.action = action; where += ' AND action = {action:String}'; }
    if (q) { p.q = q; where += ' AND (' + ['path', 'client_ip', 'host', 'rule_id', 'request_id'].map((c) => `positionCaseInsensitive(${c}, {q:String}) > 0`).join(' OR ') + ')'; }
    const rows = await query(`SELECT toUnixTimestamp64Milli(event_time) AS ts, request_id, host, client_ip, client_country, method, path, threat, rule_id, severity, status_code, action, request_time_ms, user_agent FROM ${EVENTS} WHERE ${where} ORDER BY event_time DESC LIMIT {limit:UInt32}`, p);
    return rows.map((r) => { const u = parseUA(r.user_agent); return { id: r.request_id, ts: new Date(num(r.ts)).toISOString(), host: r.host, ip: r.client_ip, country: country(r.client_ip, r.client_country), method: r.method, path: r.path, action: r.action, threat: r.rule_id === '950100' ? 'app_error' : r.threat || 'none', rule_id: r.rule_id, severity: r.severity, status: num(r.status_code), ms: num(r.request_time_ms) || null, client: [u.family, u.os].filter(Boolean).join(', '), client_kind: u.clientClass }; });
  }
  return { stats, events };
}

module.exports = { createStats, pickRange, windowOf, RANGES };
