'use strict';
// GET /api/reports/summary?from&to&site (or ?range=7d|30d|90d; 30 days without anything).
// Days are days of the time zone of this installation (lib/events/time.js).
const { URL } = require('url');
const { eachEntry, verifyAudit } = require('./audit');
const { facetsOf, top } = require('./api-events');
const { certInfo } = require('./certs');
const { parseFilter } = require('./events/filter');
const { ruleTitle } = require('./events/rules');
const { siteIndex } = require('./events/sites');
const { pick } = require('./events/source');
const { ZONE, buckets, localDate } = require('./events/time');
const { fail } = require('./fail');
const { sendJson } = require('./http');
const { controls } = require('./report-controls');
const { getSettings } = require('./settings');
const { engineView, modeNow } = require('./site-view');
const { isActive } = require('./site-exceptions');

// Reading, signing in and out are no changes.
const NOT_A_CHANGE = /^(auth\.|rbac\.|console\.(access_denied|csrf)|events\.|audit\.|tools\.|support\.|backup\.export|site\.(verify_dns|selftest)|alerts\.test|forwarding\.test|threat\.refresh|vpn\.refresh)/;
async function adminChanges(from, to) {
  const byAction = new Map(); let total = 0;
  await eachEntry((e) => {
    const ts = Date.parse(e.ts);
    if (ts < from) return false;
    if (ts < to && e.result === 'ok' && !NOT_A_CHANGE.test(e.action)) { total += 1; byAction.set(e.action, (byAction.get(e.action) || 0) + 1); }
    return true;
  });
  return { total, by_action: top(byAction, 30).map(({ key, count }) => ({ action: key, count })) };
}

function coverageOf(s, engine) {
  const tls = s.tls !== 'off'; const c = tls ? certInfo(s) : null; const active = (list) => (Array.isArray(list) ? list.filter(isActive).length : 0);
  return {
    site_id: s.id, domain: s.domain, mode: modeNow(s, engine), policy: s.policy || null, tls, tls_min: tls ? s.tls_min || '1.2' : null, redirect: !!s.redirect,
    cert_source: c ? c.source : null, cert_trusted: !!(c && c.trusted), cert_days_left: c ? c.days_left : null, dns: s.dns_status || 'unknown',
    exceptions: active(s.rule_exceptions), bypass_rules: active(s.bypass_rules), rate_limit: !!(s.rate_limit && s.rate_limit.enabled), data_protection: !!(s.dlp && s.dlp.enabled),
  };
}

async function events(source, f) {
  const [now, before, traffic] = await Promise.all([source.totals(f), source.totals({ ...f, ...f.previous }), source.traffic(f.from, f.to, f.site && f.site.name)]);
  const days = buckets(f.from, f.to, 'day');
  const rows = days.map((t) => ({ date: localDate(t), requests: traffic ? 0 : null, blocked: 0, detected: 0 }));
  const rowOf = (hour) => { let i = days.length - 1; while (i > 0 && days[i] > hour) i -= 1; return rows[i]; };
  for (const [hour, n] of now.hours) { const r = rowOf(hour); r.blocked += n.blocked; r.detected += n.detected; }
  if (traffic) for (const [hour, n] of traffic.hours) rowOf(hour).requests += n;
  const t = facetsOf(now); const { siteOf } = siteIndex();
  return {
    traffic: { requests: traffic ? traffic.requests : null, blocked: now.blocked, blocked_prev: before.blocked, detected: now.detected, detected_prev: before.detected, source_ips: now.ip_count },
    by_day: rows, by_site: t.sites.map((s) => ({ host: s.key, site_id: (siteOf(s.key) || {}).id || null, count: s.count, requests: traffic ? traffic.sites.get(s.key) || 0 : null })),
    top_threats: t.threats.slice(0, 10).map((x) => ({ threat: x.key, count: x.count })), top_rules: t.rules.slice(0, 10).map((x) => ({ rule_id: x.key, rule_title: ruleTitle(x.key), count: x.count })),
    top_ips: t.ips.slice(0, 10).map((x) => ({ ip: x.key, count: x.count })), top_countries: t.countries.slice(0, 10).map((x) => ({ country: x.key, count: x.count })), partial: now.partial,
  };
}
const NOTHING = { traffic: { requests: null, blocked: 0, blocked_prev: null, detected: 0, detected_prev: null, source_ips: 0 }, by_day: [], by_site: [], top_threats: [], top_rules: [], top_ips: [], top_countries: [], partial: false };

async function handleReportsApi(req, res, pathname, method) {
  if (method !== 'GET') throw fail(405, 'This address does not support that method.', null, { code: 'method' });
  if (pathname !== '/api/reports/summary') throw fail(404, 'Unknown address.', null, { code: 'not_found' });
  const f = parseFilter(new URL(req.url, 'http://localhost').searchParams, '30d');
  // Everything else in the filter belongs to the page Events.
  Object.assign(f, { attacks: true, action: '', threat: null, rule: '', ip: '', country: '', method: '', q: '' });
  const [{ source, reason }, engine] = await Promise.all([pick(), engineView()]); const { sites } = siteIndex();
  const chosen = f.site ? sites.filter((s) => s.domain === f.site.name) : sites; const coverage = chosen.map((s) => coverageOf(s, engine));
  const [figures, changes, audit] = await Promise.all([source ? events(source, f) : NOTHING, adminChanges(f.from, f.to), verifyAudit()]);
  const days = parseInt(process.env.SECURITY_LOG_RETENTION_DAYS || '30', 10) || 30;
  return sendJson(res, 200, {
    ok: true, org_name: getSettings().org_name || '', source: source ? source.name : 'none', reason,
    period: { from: new Date(f.from).toISOString(), to: new Date(f.to).toISOString(), previous_from: new Date(f.previous.from).toISOString(), time_zone: ZONE },
    site: f.site ? f.site.name : null, sites: chosen.length, ...figures, coverage, admin_changes: changes,
    controls: controls({ coverage, audit, logs: { available: !!source, days } }),
    note: 'This report shows what was switched on and recorded. It supports an audit, but it is no certificate.',
  });
}

module.exports = { handleReportsApi };
