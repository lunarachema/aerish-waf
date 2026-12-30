'use strict';
// ---------------------------------------------------------------------------
// How the API shows a site: every stored setting as it is, plus what the Console knows
// about it (certificate, DNS, what the engine really does). Added keys are listed in
// DERIVED; toInput() takes them out again, so an answer can be sent back as it came.
// ---------------------------------------------------------------------------
const crypto = require('crypto');
const fs = require('fs');
const { POLICY_THRESHOLD, PROTECTION_KEYS, STORE, VPN_SEED_CIDRS, WAF_ENGINE } = require('./config');
const { certInfo } = require('./certs');
const { dnsRecord, expected, proxyView } = require('./dns-check');
const { engineStatus } = require('./engine-client');
const { engineOverride } = require('./engine-warnings');
const { dcCacheCidrs, feedState, torCacheCidrs } = require('./feeds');
const { normalizeIpOrCidr } = require('./net');
const { serversOf, shown } = require('./routes');
const { isActive, keyOf } = require('./site-exceptions');
const { isFact } = require('./store');

const list = (v) => (Array.isArray(v) ? v : []);
const obj = (v) => (v && typeof v === 'object' && !Array.isArray(v) ? v : {});

const DERIVED = new Set(['mode_now', 'origin_summary', 'policy_threshold', 'protection_off', 'cert', 'dns', 'origin_status', 'summary', 'certificate', 'certificates', 'urls']);
const VPN_COUNTS = ['active_cidr_count', 'tor_cached', 'datacenter_cached', 'tor_updated_at', 'datacenter_updated_at'];
const without = (o, keys) => Object.fromEntries(Object.entries(o).filter(([k]) => !keys.includes(k)));

// A request body without the things only the API adds. cert_pem and key_pem stay.
function toInput(body) {
  const out = Object.fromEntries(Object.entries(body).filter(([k]) => k === 'cert_pem' || k === 'key_pem' || (!DERIVED.has(k) && !isFact(k))));
  if (Array.isArray(out.bypass_rules)) out.bypass_rules = out.bypass_rules.map((r) => (obj(r) === r ? without(r, ['active']) : r));
  if (Array.isArray(out.rule_exceptions)) out.rule_exceptions = out.rule_exceptions.map((r) => (obj(r) === r ? without(r, ['active', 'key']) : r));
  if (obj(out.vpn_block) === out.vpn_block) out.vpn_block = without(out.vpn_block, VPN_COUNTS);
  return out;
}

// ---- What the engine says -------------------------------------------------
let stored = { version: '', sha256: '', since: 0 };
function storedHash() {
  let st; try { st = fs.statSync(STORE); } catch (_) { return { sha256: '', since: 0 }; }
  const version = st.mtimeMs + '/' + st.size + '/' + st.ino;
  if (stored.version !== version) stored = { version, sha256: crypto.createHash('sha256').update(fs.readFileSync(STORE)).digest('hex'), since: st.mtimeMs };
  return stored;
}
// { state: 'ok'|'behind'|'down'|'unknown', errors: Map(domain -> { error, serving }),
//   countries: true|false|null, origins: [origin health as the engines report it],
//   override: what ENGINE_OVERRIDE forces on every site, or null (lib/engine-warnings.js) }
async function engineView() {
  const none = { state: 'unknown', errors: new Map(), countries: null, origins: [], override: null };
  if (WAF_ENGINE !== 'coraza') return none;
  let timer;
  const late = new Promise((r) => { timer = setTimeout(() => r(null), 1500); });
  const all = await Promise.race([engineStatus({ maxAge: 5000 }).catch(() => null), late]);
  clearTimeout(timer);
  if (!all) return none;
  if (!all.some((r) => r.ok)) return { ...none, state: 'down' };
  const known = all.map((r) => r.status).filter((s) => s && s.config);
  if (!known.length) return none; // an engine from before /status existed
  const file = storedHash();
  // Engines look at the file every few seconds; only a longer delay is worth a word.
  const behind = Date.now() - file.since > 20000 && known.some((s) => s.config.sha256 !== file.sha256);
  const errors = new Map(known.flatMap((s) => list(s.config.site_errors)).filter((e) => !e.ingress).map((e) => [e.domain, e]));
  const countries = known.some((s) => s.geoip) ? known.every((s) => !!obj(s.geoip).enabled) : null;
  return { state: behind ? 'behind' : 'ok', errors, countries, origins: known.flatMap((s) => list(s.origins)), override: engineOverride(all) };
}

// Health of each origin, in the order of `origins`, then the servers of `routes` in their
// order. Down as soon as one engine says so.
function originStatus(s, engine) {
  if (!engine.origins.length) return [];
  return list(s.origins).concat(serversOf(s.routes)).map((o) => {
    const seen = engine.origins.filter((x) => x.domain === s.domain && String(x.origin).replace(/^https?:\/\//, '') === o.host + ':' + o.port);
    const down = seen.find((x) => !x.healthy);
    const x = down || seen[0];
    return x ? { state: down ? 'down' : 'up', since: x.since || null, last_error: x.last_error || '' } : { state: 'unknown', since: null, last_error: '' };
  });
}

// The mode that really counts for a site.
const modeNow = (s, engine) => (engine.override && engine.override.mode) || s.mode;

// Do visitors get the maintenance page? After its end the site opens by itself.
const closedNow = (s) => obj(s.maintenance).enabled === true && !(Date.parse(s.maintenance.until) <= Date.now());

// What is really enforced: { state: 'blocking'|'monitoring'|'off'|'error', notes: [{ code, params }] }.
function summaryOf(s, cert, engine) {
  const notes = [];
  const note = (code, params = {}) => notes.push({ code, params });
  const problem = engine.errors.get(s.domain); const mode = modeNow(s, engine);
  if (engine.override && engine.override.mode) note('engine_override', { word: engine.override.word });
  if (engine.state === 'down') note('engine_down');
  if (problem) note('engine_error', { error: String(problem.error || ''), serving: problem.serving || 'none' });
  else if (engine.state === 'behind') note('engine_behind');
  if (!list(s.origins).length) note('no_origin');
  if (s.tls !== 'off') {
    if (cert.source === 'none') note('cert_missing');
    else {
      if (cert.days_left < 0) note('cert_expired', { not_after: cert.not_after });
      else if (cert.days_left <= 14) note('cert_expiring', { days: cert.days_left });
      if (!cert.covers_domain) note('cert_wrong_name', { names: cert.names.join(', ') });
      if (cert.source === 'self_signed') note('cert_self_signed');
    }
  }
  if (s.dns_status === 'mismatch') note('dns_mismatch', { records: list(s.dns_detected).join(', ') });
  const geo = obj(s.geo_block);
  if (geo.mode && geo.mode !== 'off' && engine.countries === false) note('country_no_data');
  if (obj(s.vpn_block).enabled && !torCacheCidrs().length) note('vpn_no_data');
  if (closedNow(s)) note('maintenance', { until: s.maintenance.until || null });
  const off = PROTECTION_KEYS.filter((k) => obj(s.protection)[k] === false);
  if (off.length && mode !== 'off') note('protection_reduced', { categories: off });
  const wide = list(s.rule_exceptions).filter((e) => isActive(e) && obj(e).scoped !== true).length;
  if (wide) note('rules_off_whole_site', { count: wide });
  const bypass = list(s.bypass_rules).filter((r) => isActive(r)).length;
  if (bypass) note('bypass_active', { count: bypass });
  const state = (problem && problem.serving !== 'last_good') || s.status === 'error' || !list(s.origins).length ? 'error'
    : { block: 'blocking', monitor: 'monitoring', off: 'off' }[mode] || 'error';
  return { state, notes };
}

// ---- The public object ----------------------------------------------------
let vpn = { at: 0 };
function vpnBase() {
  if (Date.now() - vpn.at < 30000) return vpn;
  const set = (values) => new Set(values.map(normalizeIpOrCidr).filter(Boolean));
  const tor = torCacheCidrs(); const dc = dcCacheCidrs();
  const state = feedState();
  vpn = { at: Date.now(), tor: tor.length, dc: dc.length, torAt: state.tor.fetched_at, dcAt: state.datacenter.fetched_at, standard: set(VPN_SEED_CIDRS.concat(tor)), strict: set(VPN_SEED_CIDRS.concat(tor, dc)) };
  return vpn;
}
function vpnView(v) {
  const base = vpnBase();
  const set = v.level === 'strict' ? base.strict : base.standard;
  const extra = new Set(list(v.extra_cidrs).map(normalizeIpOrCidr).filter((c) => c && !set.has(c)));
  return { ...v, active_cidr_count: set.size + extra.size, tor_cached: base.tor, datacenter_cached: base.dc, tor_updated_at: base.torAt, datacenter_updated_at: base.dcAt };
}

// The certificate in the shape the current pages read; new pages use `cert`.
function certificateView(s, cert) {
  const status = s.tls === 'off' ? 'disabled' : cert.source === 'none' ? 'missing' : cert.days_left < 0 ? 'expired' : cert.days_left <= 30 ? 'expiring' : 'active';
  return { domain: s.domain, tls: s.tls, status, source: cert.source, issuer: cert.issuer, subject: cert.subject || null, sans: cert.names.map((n) => 'DNS:' + n),
    expires_at: cert.not_after, days_remaining: cert.days_left, installed: cert.source !== 'none', key_present: cert.source !== 'none', acme_error: cert.renewal ? cert.renewal.last_error : null };
}

function publicSite(s, engine) {
  const cert = s.tls === 'off' ? { source: 'none', issuer: null, names: [], not_after: null, days_left: null, covers_domain: false, trusted: false, error: null, acme: null } : certInfo(s);
  // PEM texts are never stored; left out in case somebody wrote them by hand.
  const { key_pem: _k, cert_pem: _c, dns_status, dns_detected, dns_checked_at, dns_proxy, ...rest } = s;
  const certificate = certificateView(s, cert);
  return {
    ...rest, ...(rest.routes ? { routes: shown(rest.routes) } : {}),
    rule_exceptions: list(s.rule_exceptions).map((e) => ({ ...e, key: keyOf(e), active: isActive(e) })),
    bypass_rules: list(s.bypass_rules).map((r) => ({ ...r, active: isActive(r) })),
    vpn_block: vpnView(obj(s.vpn_block)),
    mode_now: modeNow(s, engine), error: s.error || null, updated_by: s.updated_by || null,
    cert,
    dns: {
      state: { ok: 'ok', mismatch: 'mismatch' }[dns_status] || 'unknown', checked_at: dns_checked_at || null, records: list(dns_detected), expected, proxy: proxyView(dns_proxy, list(dns_detected)),
      record: dnsRecord(s.domain),
    },
    origin_status: originStatus(s, engine),
    summary: summaryOf(s, cert, engine),
    origin_summary: list(s.origins).map((o) => o.scheme + '://' + (o.addr || o.host + ':' + o.port)).join(', '),
    policy_threshold: POLICY_THRESHOLD[s.policy] || POLICY_THRESHOLD.standard,
    protection_off: PROTECTION_KEYS.filter((k) => obj(s.protection)[k] === false),
    certificate, certificates: certificate.status === 'disabled' ? [] : [certificate],
    urls: { http: 'http://' + s.domain + '/', https: s.tls === 'off' ? null : 'https://' + s.domain + '/' },
  };
}
async function publicSites(sites) {
  const engine = await engineView();
  return sites.map((s) => publicSite(s, engine));
}

module.exports = { engineView, modeNow, originStatus, publicSites, toInput };
