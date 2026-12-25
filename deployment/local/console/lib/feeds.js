'use strict';

const fs = require('fs');
const geoip = require('../geoip');
const { URL } = require('url');
const { fetchText, parseList } = require('./fetch-list');
const { readJson, writeJson } = require('./json-store');
const { normalizeIpOrCidr } = require('./net');
const {
  GEO_BLOCKLIST_FILE, TOR_EXIT_LIST_URL, VPN_BLOCKLIST_FILE, VPN_DC_CACHE, VPN_DC_FEED_URLS,
  VPN_FEED_CACHE, VPN_SEED_CIDRS, WAF_ENGINE,
} = require('./config');
const { loadStore } = require('./store');

// De-dup + normalize a CIDR list.
function normCidrSet(cidrs) {
  const seen = new Set();
  const clean = [];
  for (const c of (cidrs || [])) {
    const n = normalizeIpOrCidr(c);
    if (n && !seen.has(n.toLowerCase())) { seen.add(n.toLowerCase()); clean.push(n); }
  }
  return clean;
}

// Render ONE geo map named `varName` from `cidrs`.
function renderGeoMap(varName, cidrs) {
  const clean = normCidrSet(cidrs);
  const lines = [
    'geo ' + varName + ' {',
    '    default 0;',
  ];
  for (const c of clean) lines.push('    ' + c + ' 1;');
  lines.push('}');
  return { text: lines.join('\n'), count: clean.length };
}

// Render the shared http-context VPN blocklist file with TWO geo maps:
//   $aerish_vpn_std    = Tor exits + seed + per-site extras (Standard level)
//   $aerish_vpn_strict = std + datacenter/hosting/VPN feed  (Strict level)
// `$aerish_vpn` is kept as an alias of the standard map for backward-compat with
// any older generated site conf still referencing it.
function buildVpnBlocklist(stdCidrs, strictExtraCidrs) {
  const std = renderGeoMap('$aerish_vpn_std', stdCidrs);
  // Strict = std ∪ datacenter feed (dedup handled in renderGeoMap).
  const strict = renderGeoMap('$aerish_vpn_strict', (stdCidrs || []).concat(strictExtraCidrs || []));
  const stdAlias = renderGeoMap('$aerish_vpn', stdCidrs); // legacy alias
  const header = [
    '# Aerish WAF - VPN/Proxy/Tor blocklist (managed by aerish-console). DO NOT EDIT.',
    '# Two http-context geo maps consumed per-site by detection level:',
    '#   $aerish_vpn_std    (Standard) count: ' + std.count,
    '#   $aerish_vpn_strict (Strict)   count: ' + strict.count,
    '# $aerish_vpn is a legacy alias of the standard map.',
  ].join('\n');
  return header + '\n' + std.text + '\n' + strict.text + '\n' + stdAlias.text + '\n';
}

// ---- The two lists from the internet --------------------------------------------
// tor-exit-nodes.json and datacenter-cidrs.json: { fetched_at, count, cidrs }. The engine
// reads them too. When a source fails, the list from the last time stays in use.
const FEEDS = {
  tor: { file: VPN_FEED_CACHE, urls: [TOR_EXIT_LIST_URL] },
  datacenter: { file: VPN_DC_CACHE, urls: VPN_DC_FEED_URLS },
};
const lastError = { tor: null, datacenter: null };
const isList = (v) => !!v && Array.isArray(v.cidrs);
function cached(name) { try { return readJson(FEEDS[name].file, { cidrs: [], fetched_at: null }, { check: isList }); } catch (_) { return { cidrs: [], fetched_at: null }; } }
const torCacheCidrs = () => cached('tor').cidrs;
const dcCacheCidrs = () => cached('datacenter').cidrs;

async function refresh(name) {
  const { file, urls } = FEEDS[name]; const fresh = new Set(); const errors = [];
  for (const url of urls) {
    try {
      const cidrs = parseList(await fetchText(url));
      if (!cidrs.length) throw new Error('no addresses in the answer');
      for (const c of cidrs) fresh.add(c);
    } catch (e) { errors.push(new URL(url).hostname + ': ' + e.message); }
  }
  lastError[name] = errors.join('; ') || null;
  if (fresh.size) {
    // One of several sources failed: its addresses from the last time must not disappear.
    if (errors.length) for (const c of cached(name).cidrs) fresh.add(c);
    writeJson(file, { fetched_at: new Date().toISOString(), count: fresh.size, cidrs: [...fresh] });
  }
  return feedState()[name];
}
// { tor: { count, fetched_at, error }, datacenter: { ... } }
function feedState() {
  return Object.fromEntries(Object.keys(FEEDS).map((name) => { const c = cached(name); return [name, { count: c.cidrs.length, fetched_at: c.fetched_at || null, error: lastError[name] }]; }));
}
async function refreshVpnFeeds() {
  const out = { tor: await refresh('tor'), datacenter: await refresh('datacenter') };
  if (WAF_ENGINE !== 'coraza') writeVpnBlocklist(loadStore());
  return out;
}

// Standard-level CIDR union: seed + cached Tor + every site's operator extras.
function collectVpnCidrs(sites) {
  const set = new Set();
  const push = (arr) => { for (const c of (arr || [])) { const n = normalizeIpOrCidr(c); if (n) set.add(n); } };
  push(VPN_SEED_CIDRS);
  push(torCacheCidrs());
  for (const s of (sites || [])) {
    if (s && s.vpn_block && Array.isArray(s.vpn_block.extra_cidrs)) push(s.vpn_block.extra_cidrs);
  }
  return Array.from(set);
}

// Strict-only add-on CIDRs (datacenter/hosting/VPN feed).
function collectStrictOnlyCidrs() {
  return normCidrSet(dcCacheCidrs());
}

// What the API says about the lists. The levels overlap, so a sum would be too high.
function vpnFeedStatus(sites) {
  const { tor, datacenter } = feedState(); const standard = collectVpnCidrs(sites);
  const strict = new Set(standard.concat(collectStrictOnlyCidrs())).size;
  return {
    seed_cidrs: VPN_SEED_CIDRS.length, tor_cached: tor.count, tor_fetched_at: tor.fetched_at, tor_error: tor.error,
    datacenter_cached: datacenter.count, datacenter_fetched_at: datacenter.fetched_at, datacenter_error: datacenter.error,
    standard_cidrs: standard.length, strict_cidrs: strict, active_cidrs: standard.length, source: TOR_EXIT_LIST_URL, datacenter_sources: VPN_DC_FEED_URLS,
  };
}

// Rebuild vpn-blocklist.conf: standard map (seed+Tor+extras) + strict map (+DC feed).
function writeVpnBlocklist(sites) {
  const body = buildVpnBlocklist(collectVpnCidrs(sites), collectStrictOnlyCidrs());
  fs.writeFileSync(VPN_BLOCKLIST_FILE, body);
  return body;
}
// Every country referenced by any site's geo policy (both block + allow lists).
function collectGeoCountries(sites) {
  const set = new Set();
  for (const s of (sites || [])) {
    const g = s && s.geo_block;
    if (g && g.mode && g.mode !== 'off' && Array.isArray(g.countries)) {
      for (const cc of g.countries) set.add(String(cc).toUpperCase());
    }
  }
  return set;
}
// Build geo-blocklist.conf: the single geo map with ranges for referenced
// countries only (bounded - most deployments list a handful).
function buildGeoBlocklist(sites) {
  const set = collectGeoCountries(sites);
  const header = [
    '# Aerish WAF - geo (per-country) map. GENERATED - DO NOT EDIT BY HAND.',
    '# Resolves $aerish_geo_cc = ISO alpha-2 country (ZZ = unknown/private).',
    '# Ranges are emitted only for countries referenced by a site policy.',
  ];
  if (!set.size) {
    return header.concat(['geo $aerish_geo_cc {', '    ranges;', '    default ZZ;', '}', '']).join('\n');
  }
  const r = geoip.rangeLinesForCountries(set);
  const lines = header.concat([
    '# countries: ' + Array.from(set).sort().join(', ') + '  (' + r.matched + ' ranges' +
      (r.error ? '; DATASET ERROR: ' + r.error : '') + ')',
    'geo $aerish_geo_cc {',
    '    ranges;',
    '    default ZZ;',
  ]);
  for (const line of r.lines) lines.push('    ' + line);
  lines.push('}', '');
  return lines.join('\n');
}
function writeGeoBlocklist(sites) {
  const body = buildGeoBlocklist(sites);
  fs.writeFileSync(GEO_BLOCKLIST_FILE, body);
  return body;
}

module.exports = {
  buildGeoBlocklist, buildVpnBlocklist, dcCacheCidrs, feedState, refreshVpnFeeds, torCacheCidrs, vpnFeedStatus, writeGeoBlocklist, writeVpnBlocklist,
};
