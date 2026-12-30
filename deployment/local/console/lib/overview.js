'use strict';
// ---------------------------------------------------------------------------
// The state of the whole installation in a few numbers, and what needs doing next.
// Asked for every few seconds by every open page, so the answers are kept for 5 seconds
// and shared; only what belongs to one person (setup step "mfa") is added per request.
// ---------------------------------------------------------------------------
const target = require('./backup-target');
const backups = require('./backups');
const { getUser } = require('./accounts');
const { channelsOn } = require('./alerts/config');
const { certInfo } = require('./certs');
const { CONSOLE_USER, WAF_ENGINE } = require('./config');
const { engineStatus } = require('./engine-client');
const { engineWarnings } = require('./engine-warnings');
const { siteIndex } = require('./events/sites');
const { pick } = require('./events/source');
const { buckets, rangeOf } = require('./events/time');
const { isOn } = require('./mfa');
const history = require('./revisions');
const { engineView, modeNow, originStatus } = require('./site-view');
const { anyResult } = require('./selftest-store');
const { loadStore } = require('./store');
const { VERSION } = require('./version');
const waf = require('./waf');

const DAY = 24 * 60 * 60 * 1000;
const WATCH_DAYS = 3; // a site that just started to watch needs no reminder
const daysSince = (iso) => (iso ? Math.max(0, Math.floor((Date.now() - Date.parse(iso)) / DAY)) : null);
const EXPECTED = Math.max(1, parseInt(process.env.WAF_REPLICAS || '1', 10) || 1);

function shared(ms, fn) {
  const kept = new Map();
  return (key = '') => {
    const hit = kept.get(key);
    if (hit && Date.now() - hit.at < ms) return hit.value;
    const value = Promise.resolve().then(() => fn(key));
    kept.set(key, { at: Date.now(), value });
    value.catch(() => kept.delete(key));
    return value;
  };
}

// { state: ok|degraded|down|unknown, replicas, expected, in_sync, version, view }
async function readEngine() {
  if (WAF_ENGINE !== 'coraza') {
    const n = (await waf.wafReplicas()).length;
    return { state: n ? 'ok' : 'down', replicas: n, expected: EXPECTED, in_sync: null, version: null, view: { state: 'unknown', errors: new Map(), origins: [], countries: null, override: null }, said: engineWarnings([]) };
  }
  const [all, view] = await Promise.all([engineStatus({ maxAge: 5000 }), engineView()]);
  const up = all.filter((r) => r.ok); const known = up.map((r) => r.status).filter(Boolean);
  const broken = view.errors.size > 0 || view.state === 'behind' || up.length < all.length || up.length < EXPECTED;
  return {
    state: !up.length ? 'down' : broken ? 'degraded' : 'ok', replicas: up.length, expected: EXPECTED,
    in_sync: !known.length ? null : view.state !== 'behind', version: known.length ? known[0].version || null : null, view, said: engineWarnings(all),
  };
}
const engine = shared(5000, readEngine);

// Since when does each site that only watches do so? site id -> { mode, since }
const modeSince = shared(60000, async () => {
  const out = new Map();
  for (const s of loadStore()) {
    if (s.mode !== 'monitor') continue;
    const m = history.modeSince(s.id); if (m) out.set(s.id, m);
    await new Promise((r) => { setImmediate(r); });
  }
  return out;
});

const alertsOn = () => channelsOn() > 0;

function siteAttention(sites, view, since) {
  const out = [];
  const add = (kind, tone, params, href) => out.push({ kind, tone, params, href });
  for (const s of sites) {
    const href = '/sites/' + s.id; const p = { domain: s.domain };
    const problem = view.errors.get(s.domain);
    if (problem) add('engine_error', 'danger', { ...p, error: String(problem.error || '').slice(0, 300) }, href);
    if (originStatus(s, view).some((o) => o.state === 'down')) add('origin_down', 'danger', p, href);
    if (s.mode === 'off') add('site_off', 'danger', p, href);
    if (s.mode === 'monitor') { const h = since.get(s.id); const days = daysSince((h && h.mode === 'monitor' && h.since) || s.updated_at || s.created_at) || 0; if (days >= WATCH_DAYS) add('site_monitoring', 'warn', { ...p, days }, href); }
    if (s.dns_status === 'mismatch') add('dns_mismatch', 'warn', p, href);
    if (s.tls === 'off') continue;
    const c = certInfo(s);
    if (c.source === 'none') continue; // shown on the site itself; it gets one with the next save
    if (c.days_left < 0) add('cert_expired', 'danger', p, '/certificates');
    else if (!c.covers_domain) add('cert_mismatch', 'danger', p, '/certificates');
    else if (c.days_left <= 14) add('cert_expiring', 'warn', { ...p, days: c.days_left }, '/certificates');
  }
  return out;
}

const attention = shared(5000, async () => {
  const [e, since, events] = await Promise.all([engine(), modeSince(), pick()]);
  const sites = loadStore(); const out = [];
  if (e.state === 'down') out.push({ kind: 'engine_down', tone: 'danger', params: {}, href: '/system' });
  out.push(...siteAttention(sites, e.view, since));
  if (e.view.state === 'behind') out.push({ kind: 'engine_out_of_sync', tone: 'warn', params: {}, href: '/system' });
  // One is told with its place; several stand together on the page System.
  const w = e.said.list;
  if (w.length === 1) out.push({ kind: 'setting_warning', tone: 'warn', params: w[0], href: w[0].site_id ? '/sites/' + w[0].site_id : w[0].ingress ? '/kubernetes' : '/system' });
  else if (w.length) { const names = [...new Set(w.map((x) => x.domain))]; out.push({ kind: 'settings_warnings', tone: 'warn', params: { n: e.said.total, sites: names.slice(0, 3).join(', '), more: Math.max(0, names.length - 3) }, href: '/system' }); }
  if (e.said.patches && e.said.patches.error) out.push({ kind: 'virtual_patches', tone: 'warn', params: { error: e.said.patches.error }, href: '/system' });
  const admin = getUser(CONSOLE_USER);
  if (admin && admin.env_bootstrap && !admin.pass_hash) out.push({ kind: 'default_password', tone: 'danger', params: {}, href: '/security' });
  if (sites.length && !alertsOn()) out.push({ kind: 'alerts_off', tone: 'warn', params: {}, href: '/alerts' });
  const b = backups.result(); const away = target.result();
  // A copy that reached another place counts like a download.
  const saved = [b.last_download_at, away.last_ok_at].filter(Boolean).map(daysSince).sort((x, y) => x - y)[0] ?? null;
  if (away.last_error && (away.enabled || !away.set_up)) out.push({ kind: 'backup_target', tone: 'warn', params: { error: away.last_error }, href: '/backup' });
  if (sites.length && (saved === null || saved > 90 || b.last_error)) out.push({ kind: 'backup_old', tone: b.last_error ? 'warn' : 'info', params: { days: saved, error: b.last_error }, href: '/backup' });
  if (!events.source) out.push({ kind: 'log_unavailable', tone: 'warn', params: { reason: events.reason }, href: '/system' });
  const order = { danger: 0, warn: 1, info: 2 };
  return out.sort((x, y) => order[x.tone] - order[y.tone]);
});

async function status() {
  const [{ view, said: _, ...e }, list] = await Promise.all([engine(), attention()]);
  return { engine: e, override: view.override, attention: list.filter((a) => a.tone !== 'info').length, monitoring: !!(process.env.CLICKHOUSE_URL || process.env.DASHBOARD_UPSTREAM), version: VERSION };
}

function setup(ctx) {
  const sites = loadStore(); const me = getUser(ctx.user);
  const steps = [
    ['site', sites.length > 0], ['dns', sites.some((s) => s.dns_status === 'ok')], ['selftest', anyResult()], ['alerts', alertsOn()],
    ['mfa', isOn(me) || !!(me && me.source)], ['backup', !!(backups.result().last_download_at || target.result().last_ok_at)],
  ].map(([id, done]) => ({ id, done }));
  return { done: steps.every((s) => s.done), steps };
}

const top = (map, n) => [...map].filter(([k]) => k !== '').sort((a, b) => b[1] - a[1]).slice(0, n);

const figures = shared(5000, async (range) => {
  const span = rangeOf(range); const { source, reason } = await pick();
  const nothing = { attacks: true, action: '', threat: null, rule: '', ip: '', country: '', method: '', q: '', site: null };
  const times = buckets(span.from, span.to, span.step);
  const none = { source: 'none', reason, traffic: { requests: null, blocked: 0, blocked_prev: null, detected: 0, detected_prev: null, source_ips: 0 }, series: times.map((t) => ({ t: new Date(t).toISOString(), requests: null, blocked: 0, detected: 0 })), top_threats: [], top_sites: [], recent: [], partial: false };
  if (!source) return none;
  let now; let before; let traffic; let recent;
  try {
    [now, before, traffic, recent] = await Promise.all([
      source.totals({ ...nothing, from: span.from, to: span.to }), source.totals({ ...nothing, ...span.previous }), source.traffic(span.from, span.to),
      source.list({ ...nothing, from: span.from, to: span.to }, { limit: 8 }),
    ]);
  } catch (e) { if (e.status !== 502) throw e; return { ...none, reason: 'database_unreachable' }; }
  const slot = (hour) => { let i = times.length - 1; while (i > 0 && times[i] > hour) i -= 1; return i; };
  const series = times.map((t) => ({ t: new Date(t).toISOString(), requests: traffic ? 0 : null, blocked: 0, detected: 0 }));
  for (const [hour, n] of now.hours) { const s = series[slot(hour)]; s.blocked += n.blocked; s.detected += n.detected; }
  if (traffic) for (const [hour, n] of traffic.hours) series[slot(hour)].requests += n;
  const { siteOf } = siteIndex();
  return {
    source: source.name, series, partial: now.partial,
    traffic: { requests: traffic ? traffic.requests : null, blocked: now.blocked, blocked_prev: before.blocked, detected: now.detected, detected_prev: before.detected, source_ips: now.ip_count },
    top_threats: top(now.threats, 6).map(([threat, count]) => ({ threat, count })), top_sites: top(now.sites, 6).map(([host, count]) => ({ host, site_id: (siteOf(host) || {}).id || null, count })),
    recent: recent.events,
  };
});

async function overview(range, ctx) {
  const [e, f, list] = await Promise.all([engine(), figures(range), attention()]);
  const count = (mode) => loadStore().filter((s) => modeNow(s, e.view) === mode).length;
  const first = setup(ctx);
  // The setup card already asks for these.
  const open = new Set(first.steps.filter((s) => !s.done).map((s) => ({ alerts: 'alerts_off', backup: 'backup_old' })[s.id]));
  return {
    range, ...f, posture: { sites: loadStore().length, blocking: count('block'), monitoring: count('monitor'), off: count('off'), engine: e.state, override: e.view.override },
    attention: list.filter((a) => !open.has(a.kind) || (a.params && a.params.error)), setup: first,
  };
}

module.exports = { attention, engine, overview, status };
