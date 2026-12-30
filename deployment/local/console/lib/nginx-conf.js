'use strict';

const fs = require('fs');
const path = require('path');
const { apiSecurityLines } = require('./nginx-api');
const { writeDlpRules } = require('./nginx-dlp');
const { comment, dollarLine, q } = require('./nginx-text');
const { bypassRuleActive, normalizeTlsMin, sanToken } = require('./policy');
const { guarded } = require('./routes');
const waf = require('./waf');
const { SEMANTIC_RULE_IDS_FALLBACK, loadCategoryIdsSync } = require('./waf');
const {
  AERISH_CP_UPSTREAM, BLOCK_PAGE_FILE, CATEGORIES, CATEGORY_KEYS, CLIENT_MAX_BODY_SIZE,
  EXCLUSIONS_FILE, MODES, MODSEC_DIR, POLICY_THRESHOLD, RATELIMIT_PAGE_FILE, SITES_DIR,
  THREAT_INTEL_ENFORCE, WAF_HTTPS_LISTEN, WAF_HTTP_LISTEN,
} = require('./config');
const { certPaths } = require('./certs');
const { loadGlobalBlocklist } = require('./store');

// nginx names the variable of a header, cookie or argument in small letters with "_".
const varName = (name) => String(name || '').toLowerCase().replace(/[^a-z0-9]/g, '_');

// The key that limit_req_zone counts by: only variables from this list.
function rateLimitKeyExpr(rl) {
  const name = varName(rl && rl.name);
  switch (rl && rl.key) {
    case 'header':  return name ? '$http_' + name : '$binary_remote_addr';
    case 'cookie':  return name ? '$cookie_' + name : '$binary_remote_addr';
    case 'arg':     return name ? '$arg_' + name : '$binary_remote_addr';
    // Credential stuffing wants IP+username together: same IP hammering many
    // usernames, or many IPs hammering one username, both trip the zone.
    case 'ip+arg':  return name ? '$binary_remote_addr$arg_' + name : '$binary_remote_addr';
    // The whole Authorization header: one stolen token is one counter.
    case 'auth':
    case 'jwt_sub': return '$http_authorization';
    case 'ip':
    default:        return '$binary_remote_addr';
  }
}

// ---------------------------------------------------------------------------
// Per-site CRS category exclusions (shared exclusions.conf, WAF includes it)
// ---------------------------------------------------------------------------
// Rebuild exclusions.conf from ALL sites' disabled categories. Idempotent.
function writeExclusions(sites) {
  // DLP rules (RESPONSE_BODY SecRules) are (re)generated from the same site list -
  // co-located here so every apply/delete/startup path refreshes both. Best-effort.
  try { writeDlpRules(sites); } catch (e) { console.warn('[aerish-console] rules for sensitive data not written: ' + e.message); }
  // If startup enumeration fell back (e.g. WAF wasn't up yet), try once more now
  // so this write uses the COMPLETE per-category id lists.
  if (waf.CATEGORY_ID_SOURCE !== 'crs-live-enumeration') loadCategoryIdsSync();
  const lines = [
    '# Aerish WAF per-site CRS exclusions + protection level (managed by aerish-console). DO NOT EDIT.',
    '# Loaded LAST in the CRS rules chain (zzz-aerish-exclusions.conf) so these',
    '# phase:1 rules run in the same ruleset as CRS and can retune it per Host.',
  ];
  let id = 9500000; // unique rule ids for our Host-matched rules
  // Stored domains are already lowercased; `t:lowercase` on the Host operand makes
  // the @streq match CASE-INSENSITIVE (HTTP Host headers are case-insensitive, so
  // a client sending `API.Example.com` must still match `api.example.com`).
  for (const s of sites) {
    const esc = jsonEsc(s.domain); // already lowercased at validation time

    // 1) Protection LEVEL: override the CRS anomaly-score threshold for this host.
    //    Standard=5 == global default (no behavior change). Basic=10 / Strict=3.
    const policy = POLICY_THRESHOLD[s.policy] ? s.policy : 'standard';
    const T = POLICY_THRESHOLD[policy];
    lines.push(
      '# ' + s.domain + ' - level: ' + policy + ' (anomaly threshold ' + T + ')\n' +
      'SecRule REQUEST_HEADERS:Host "@streq ' + esc + '" ' +
      '"id:' + (id++) + ',phase:1,pass,nolog,t:none,t:lowercase,' +
      'setvar:tx.inbound_anomaly_score_threshold=' + T + ',' +
      'setvar:tx.outbound_anomaly_score_threshold=' + T + '"'
    );

    // 2) Disabled CATEGORIES: remove every rule id of each off category for this host.
    const disabled = CATEGORY_KEYS.filter((k) => s.protection && s.protection[k] === false);
    if (disabled.length) {
      const ctls = [];
      for (const k of disabled) {
        const ids = (waf.CATEGORY_IDS[k] && waf.CATEGORY_IDS[k].length) ? waf.CATEGORY_IDS[k] : CATEGORIES[k].fallback;
        for (const rid of ids) ctls.push('ctl:ruleRemoveById=' + rid);
      }
      lines.push(
        '# ' + s.domain + ' - disabled: ' + disabled.join(', ') + '\n' +
        'SecRule REQUEST_HEADERS:Host "@streq ' + esc + '" ' +
        '"id:' + (id++) + ',phase:1,pass,nolog,t:none,t:lowercase,' + ctls.join(',') + '"'
      );
    }

    // 3) Per-site RULE EXCEPTIONS: drop specific CRS rule IDs for this host only.
    //    Same mechanism as category toggles (per-Host ctl:ruleRemoveById), but
    //    targeting individual rules - fixes false positives (e.g. 942440 on
    //    NextAuth cookies with `--`) WITHOUT disabling the whole SQLi category.
    //
    //    ENFORCEMENT CONTRACT (must match normalizeOneRuleException's doc): each
    //    exception is a scoped object { rule_id, path?, param?, method?,
    //    source_ip?, expires_at?, reason?, owner?, ticket? } but ONLY rule_id +
    //    host are actually enforced here, and expires_at is honored (an expired
    //    exception is retained in the store/API for audit but NOT emitted). The
    //    path/param/method/source_ip fields are METADATA ONLY - the per-Host
    //    ctl:ruleRemoveById mechanism (proven to reach CRS in this build) cannot
    //    cheaply scope a removal by request path/param/method/source IP, so they
    //    are recorded (and shown in the comment for auditability) but do NOT
    //    narrow the removal. Do not read them as enforced scoping.
    const now = Date.now();
    const rawExc = Array.isArray(s.rule_exceptions) ? s.rule_exceptions : [];
    // Tolerate a store still holding bare numbers (defensive; migrateSite upgrades
    // them on load, but writeExclusions can be called with an injected list).
    const exceptions = rawExc.map((e) => (e && typeof e === 'object') ? e : { rule_id: e });
    // Expiry honored via the shared bypassRuleActive() (expired => not emitted).
    const active = exceptions.filter((e) => bypassRuleActive(e, now));
    if (active.length) {
      const ctls = active.map((e) => 'ctl:ruleRemoveById=' + e.rule_id);
      // Per-exception audit comment (rule_id + any scoping metadata + expiry).
      const describe = (e) => {
        const bits = [String(e.rule_id)];
        if (e.path) bits.push('path=' + e.path);
        if (e.param) bits.push('param=' + e.param);
        if (e.method) bits.push('method=' + e.method);
        if (e.source_ip) bits.push('src=' + e.source_ip);
        if (e.expires_at) bits.push('expires=' + e.expires_at);
        if (e.ticket) bits.push('ticket=' + e.ticket);
        if (e.owner) bits.push('owner=' + e.owner);
        // NOTE: path/param/method/src shown for audit only - NOT enforced (host+id scoping).
        return bits.join(' ');
      };
      const commentLines = active.map((e) => '#   - ' + comment(describe(e))).join('\n');
      lines.push(
        '# ' + s.domain + ' - rule exceptions (host+id enforced; path/param/method/src metadata-only):\n' +
        commentLines + '\n' +
        'SecRule REQUEST_HEADERS:Host "@streq ' + esc + '" ' +
        '"id:' + (id++) + ',phase:1,pass,nolog,t:none,t:lowercase,' + ctls.join(',') + '"'
      );
    }

    // 4) Semantic detection layer: ON by default. If a site opts OUT, remove every
    //    aerish-semantic BLOCKING rule id for THIS host only (exact-id removal -
    //    ruleRemoveByTag does not reliably reach these rules from the exclusions
    //    file in this build; see the CATEGORIES note). waf.SEMANTIC_RULE_IDS is
    //    enumerated live from the mounted semantic conf (fallback list otherwise).
    if (s.semantic && s.semantic.enabled === false) {
      const ids = (waf.SEMANTIC_RULE_IDS && waf.SEMANTIC_RULE_IDS.length) ? waf.SEMANTIC_RULE_IDS : SEMANTIC_RULE_IDS_FALLBACK;
      const ctls = ids.map((rid) => 'ctl:ruleRemoveById=' + rid);
      lines.push(
        '# ' + s.domain + ' - semantic detection layer DISABLED (removes ids ' + ids.join(',') + ')\n' +
        'SecRule REQUEST_HEADERS:Host "@streq ' + esc + '" ' +
        '"id:' + (id++) + ',phase:1,pass,nolog,t:none,t:lowercase,' + ctls.join(',') + '"'
      );
    }
  }
  const body = lines.join('\n') + '\n';
  fs.writeFileSync(EXCLUSIONS_FILE, body);
  return body;
}

// Escape a domain for safe embedding in a SecRule string (defensive; domains are
// already validated to [a-z0-9.-], so this is belt-and-suspenders).
function jsonEsc(s) { return String(s).replace(/["\\]/g, '\\$&'); }

// ---------------------------------------------------------------------------
// nginx conf generation
// ---------------------------------------------------------------------------
function confPath(domain) { return path.join(SITES_DIR, domain + '.conf'); }

function proxyHeaders(indent) {
  return [
    indent + 'client_max_body_size ' + CLIENT_MAX_BODY_SIZE + ';',
    indent + 'proxy_set_header Host $host;',
    indent + 'proxy_set_header X-Real-IP $remote_addr;',
    indent + 'proxy_set_header X-Forwarded-For $remote_addr;',
    indent + 'proxy_set_header X-Forwarded-Port $server_port;',
    indent + 'proxy_set_header X-Forwarded-Proto $scheme;',
    indent + 'proxy_set_header Proxy "";',
    indent + 'proxy_http_version 1.1;',
  ].join('\n');
}

function accessControlLines(site, indent, globalBlock) {
  const rules = site.access_rules || {};
  const allowIps = Array.isArray(rules.allow_ips) ? rules.allow_ips : [];
  const blockIps = Array.isArray(rules.block_ips) ? rules.block_ips : [];
  const global = Array.isArray(globalBlock) ? globalBlock : [];
  const lines = [];
  // Global blocklist FIRST so it wins even inside a per-site IP whitelist location
  // (nginx access module: first matching rule wins; a location with its own
  // allow/deny does NOT inherit the server-level deny, so we repeat it here).
  for (const ip of global) lines.push(indent + 'deny ' + ip + ';');
  for (const ip of blockIps) lines.push(indent + 'deny ' + ip + ';');
  for (const ip of allowIps) lines.push(indent + 'allow ' + ip + ';');
  if (allowIps.length) lines.push(indent + 'deny all;');
  return lines.join('\n');
}

// Server-level `deny <ip>;` lines for the GLOBAL blocklist (applies to every site).
// Emitted at the TOP of the server block so they cover `location /`, path-rule
// locations, and everything else. The ACME challenge location adds its own
// `allow all;` so certificate validation is never blocked for a listed IP. The
// list is re-validated on load, so only well-formed IP/CIDR tokens ever land here.
function globalBlocklistLines(blocklist, indent) {
  const list = Array.isArray(blocklist) ? blocklist : [];
  if (!list.length) return null;
  const i = indent || '    ';
  const out = [i + '# Global IP blocklist (all sites) - managed by aerish-console.'];
  for (const ip of list) out.push(i + 'deny ' + ip + ';');
  return out.join('\n');
}

// Map a path rule's match type to its nginx location operator.
//   exact  -> `= /path`      prefix -> `^~ /path`      regex -> `~ ^/path`
// regex is anchored with ^ (the UI/preset paths are start-anchored patterns).
function pathLocationSpec(rule) {
  if (rule.match === 'exact') return '= ' + q(rule.path);
  if (rule.match === 'regex') return '~ ' + q(rule.path.startsWith('^') ? rule.path : '^' + rule.path);
  return '^~ ' + q(rule.path); // prefix
}

function activeBypassRules(site, nowMs) {
  const rules = Array.isArray(site.bypass_rules) ? site.bypass_rules : [];
  return rules.filter((rule) => bypassRuleActive(rule, nowMs));
}

// Build location blocks for active bypass_rules. These are emitted AFTER ACME
// and BEFORE path_rules, so a deliberate bypass wins over normal path policy but
// certificate validation stays untouched.
function bypassRuleLocations(site, proxyBody) {
  const rules = activeBypassRules(site);
  if (!rules.length) return '';
  const out = [''];
  for (const rule of rules) {
    const spec = pathLocationSpec(rule);
    out.push('    # bypass rule: ' + rule.match + ' ' + comment(rule.path) +
      (rule.expires_at ? ' expires=' + rule.expires_at : ' no-expiry') +
      (rule.reason ? ' reason=' + comment(rule.reason) : ''));
    out.push('    location ' + spec + ' {');
    out.push('        modsecurity off;');
    out.push("        modsecurity_rules 'SecRuleEngine Off';");
    out.push('        add_header X-Aerish-Bypass "modsecurity-off" always;');
    out.push(proxyBody);
    if (rule.source_ips && rule.source_ips.length) {
      out.push('        # Bypass source scope; shared deny/allow policy above still wins first.');
      for (const ip of rule.source_ips) out.push('        allow ' + ip + ';');
      out.push('        deny all;');
    }
    out.push('    }');
  }
  return out.join('\n');
}

// Build the location blocks for a site's path_rules. These are emitted BEFORE
// `location /` (their more-specific matches win in nginx). `proxyBody` is the
// same proxy body used by `location /` so allow_only_ips paths reach the origin
// with the same headers/CRS/rate-limit context. `/.well-known/acme-challenge/`
// is never affected: its `^~` location is emitted separately and a `^~` prefix
// match wins over regex, while operators here never target that prefix.
function pathRuleLocations(site, proxyBody) {
  const rules = Array.isArray(site.path_rules) ? site.path_rules : [];
  if (!rules.length) return '';
  const bypassSpecs = new Set(activeBypassRules(site).map(pathLocationSpec));
  const out = [''];
  for (const rule of rules) {
    const spec = pathLocationSpec(rule);
    if (bypassSpecs.has(spec)) continue;
    out.push('    # path rule: ' + rule.action + ' ' + rule.match + ' ' + comment(rule.path) +
      (rule.methods && rule.methods.length ? ' methods=' + rule.methods.join('|') : ''));
    out.push('    location ' + spec + ' {');
    if (rule.action === 'block') {
      if (rule.methods && rule.methods.length) {
        // Only block the named methods; everything else falls through to origin.
        out.push('        if ($request_method ~ ^(' + rule.methods.join('|') + ')$) { return 403; }');
        // Non-matched methods still need to be served - reuse the proxy body.
        out.push(proxyBody);
      } else {
        out.push('        return 403;');
      }
    } else { // allow_only_ips
      for (const ip of rule.ips) out.push('        allow ' + ip + ';');
      out.push('        deny all;');
      // Optionally scope the allowlist to specific methods: other methods 403.
      if (rule.methods && rule.methods.length) {
        out.push('        limit_except ' + rule.methods.join(' ') + ' { deny all; }');
      }
      out.push(proxyBody);
    }
    out.push('    }');
  }
  return out.join('\n');
}

// nginx knows no sign-in and no servers per path (site.routes, lib/routes.js), and the Console
// refuses them here. A site that was written for the Coraza engine keeps its protected paths
// shut. At server level, so that no location below can open one; $uri is decoded already.
function closedRoutes(site) {
  const start = (r) => {
    if (r.match === 'regex') return '^(?:' + String(r.path).replace(/^\^/, '') + ')';
    if (r.path === '/' && r.match !== 'exact') return '^/(?!\\.well-known/acme-challenge/)';
    return '^' + String(r.path).replace(/\/$/, '').replace(/[.*+?^${}()|[\]\\]/g, '\\$&') + (r.match === 'exact' ? '/?$' : '(/|$)');
  };
  return (Array.isArray(site.routes) ? site.routes : []).filter((r) => r && r.path && guarded(r)).map((r) => '    if ($uri ~* ' + q(start(r)) + ') { return 403; }').join('\n');
}

// Per-site VPN/Proxy/Tor gate. `geo $aerish_vpn` is defined once at http context
// (vpn-blocklist.conf, included before the site blocks); here we just consume it.
// Emitted at the TOP of the server block, BEFORE `location /`, but AFTER the ACME
// location is declared - an `if` at server scope does not affect location matching
// for /.well-known/acme-challenge/ because that request is served by its own `^~`
// location. To be certain the challenge is never 403'd we also guard the `if` with
// the request path (belt-and-suspenders): skip when it targets acme-challenge.
// The VPN gate is emitted INSIDE each content location (not at server level).
// A `return 403` from a server-context `if` runs in the rewrite phase before a
// location is chosen, and `error_page 403` does NOT re-brand it - so a server-level
// gate produced a plain (unbranded) 403. Emitting it at the TOP of `location /`
// (and the path-rule proxy locations, which reuse the same proxy body) makes the
// 403 come from location context, which error_page intercepts → branded page.
// The ACME challenge has its own location (never gets this gate) and the guard `if`
// is a belt-and-suspenders exemption.
function vpnBlockLines(site, indent) {
  if (!site.vpn_block || !site.vpn_block.enabled) return null;
  const i = indent || '        ';
  // Pick the geo variable for this site's detection level. Strict uses the map
  // that additionally includes the datacenter/hosting/VPN feed.
  const strict = site.vpn_block.level === 'strict';
  const gvar = strict ? '$aerish_vpn_strict' : '$aerish_vpn_std';
  return [
    i + '# Block VPN / Proxy / Tor (level: ' + (strict ? 'strict' : 'standard') + '; skips ACME challenge).',
    i + 'set $aerish_deny_vpn 0;',
    i + 'if (' + gvar + ') { set $aerish_deny_vpn 1; }',
    i + 'if ($request_uri ~ ^/\\.well-known/acme-challenge/) { set $aerish_deny_vpn 0; }',
    i + 'if ($aerish_deny_vpn) { return 403; }',
  ].join('\n');
}
// Per-site decision map name (unique per domain token).
function geoMapVar(token) { return '$aerish_geo_block_' + token; }
// The http-context `map` that turns $aerish_geo_cc into a 0/1 block decision for
// one site. block mode: default 0, listed = 1. allow mode: default 1, listed = 0.
function geoMapBlock(site, token) {
  const g = site.geo_block;
  if (!g || g.mode === 'off' || !Array.isArray(g.countries) || !g.countries.length) return null;
  const def = g.mode === 'allow' ? 1 : 0;
  const val = g.mode === 'allow' ? 0 : 1;
  const lines = ['map $aerish_geo_cc ' + geoMapVar(token) + ' {', '    default ' + def + ';'];
  for (const cc of g.countries) lines.push('    ' + cc + ' ' + val + ';');
  lines.push('}');
  return lines.join('\n');
}
// Per-site gate (mirrors vpnBlockLines): branded 403 from location context, ACME
// challenge always exempt. Emitted at the top of each content location.
function geoBlockLines(site, token, indent) {
  const g = site.geo_block;
  if (!g || g.mode === 'off' || !Array.isArray(g.countries) || !g.countries.length) return null;
  const i = indent || '        ';
  const label = g.mode === 'allow' ? 'allow only ' : 'block ';
  return [
    i + '# Geo policy: ' + label + g.countries.join(', ') + ' (skips ACME challenge).',
    i + 'set $aerish_deny_geo 0;',
    i + 'if (' + geoMapVar(token) + ') { set $aerish_deny_geo 1; }',
    i + 'if ($request_uri ~ ^/\\.well-known/acme-challenge/) { set $aerish_deny_geo 0; }',
    i + 'if ($aerish_deny_geo) { return 403; }',
  ].join('\n');
}
// Per-site gate (mirrors geoBlockLines): branded 403 from location context, ACME
// challenge always exempt. Blocks known scanner UAs and (optionally) empty UAs.
function botBlockLines(site, indent) {
  const b = site.bot_block;
  if (!b || !b.enabled) return null;
  const i = indent || '        ';
  const lines = [
    i + '# Bot / scanner block' + (b.block_empty_ua ? ' (+ empty User-Agent)' : '') + ' (skips ACME challenge).',
    i + 'set $aerish_deny_bot 0;',
    i + 'if ($aerish_bad_ua) { set $aerish_deny_bot 1; }',
  ];
  if (b.block_empty_ua) lines.push(i + 'if ($http_user_agent = "") { set $aerish_deny_bot 1; }');
  lines.push(
    i + 'if ($request_uri ~ ^/\\.well-known/acme-challenge/) { set $aerish_deny_bot 0; }',
    i + 'if ($aerish_deny_bot) { return 403; }',
  );
  return lines.join('\n');
}

// ---------------------------------------------------------------------------
// Refuses known attackers ($aerish_threat, lib/threat-feeds.js) and banned addresses
// ($aerish_auto_ban, lib/bans.js), except for certificate checks. Only written when
// THREAT_INTEL_ENFORCE is on: without the two mounted files nginx would not start.
// ---------------------------------------------------------------------------
function threatBlockLines(indent) {
  if (!THREAT_INTEL_ENFORCE) return null;
  const i = indent || '        ';
  return [
    i + '# Threat-intel + auto-ban reputation block (ACME challenge exempt).',
    i + 'set $aerish_deny_ti 0;',
    i + 'if ($aerish_threat) { set $aerish_deny_ti 1; }',
    i + 'if ($aerish_auto_ban) { set $aerish_deny_ti 1; }',
    i + 'if ($request_uri ~ ^/\\.well-known/acme-challenge/) { set $aerish_deny_ti 0; }',
    i + 'if ($aerish_deny_ti) { return 403; }',
  ].join('\n');
}

// Emit server-level security headers. nginx add_header at the server context
// REPLACES the http-level defaults (nosniff / Referrer-Policy / X-Aerish-Node),
// so when a site opts in we re-emit that baseline too - otherwise enabling one
// header would silently drop the others. Returns null when nothing is configured
// (the site then inherits the http-level defaults unchanged). HSTS only on https.
function securityHeaderLines(site, indent, opts = {}) {
  const https = !!opts.https;
  const sh = site.security_headers;
  if (!sh || typeof sh !== 'object') return null;
  const hstsOn = https && sh.hsts && sh.hsts.enabled;
  const hasCustom = hstsOn || sh.csp || sh.x_frame_options || sh.referrer_policy ||
    sh.permissions_policy || sh.coop || sh.corp;
  if (!hasCustom) return null;
  const i = indent || '    ';
  const dollar = dollarVar(site);
  const refPol = sh.referrer_policy || 'strict-origin-when-cross-origin';
  const L = [
    i + '# Per-site security headers. add_header here overrides the http-level',
    i + '# defaults, so the baseline (nosniff / Referrer-Policy / node id) is repeated.',
    i + 'add_header X-Content-Type-Options "nosniff" always;',
    i + 'add_header Referrer-Policy ' + q(refPol, dollar) + ' always;',
    i + 'add_header X-Aerish-Node $hostname always;',
  ];
  if (hstsOn) {
    let v = 'max-age=' + Number(sh.hsts.max_age);
    if (sh.hsts.include_subdomains) v += '; includeSubDomains';
    if (sh.hsts.preload) v += '; preload';
    L.push(i + 'add_header Strict-Transport-Security "' + v + '" always;');
  }
  if (sh.x_frame_options) L.push(i + 'add_header X-Frame-Options ' + q(sh.x_frame_options, dollar) + ' always;');
  if (sh.csp) L.push(i + 'add_header Content-Security-Policy ' + q(sh.csp, dollar) + ' always;');
  if (sh.permissions_policy) L.push(i + 'add_header Permissions-Policy ' + q(sh.permissions_policy, dollar) + ' always;');
  if (sh.coop) L.push(i + 'add_header Cross-Origin-Opener-Policy ' + q(sh.coop, dollar) + ' always;');
  if (sh.corp) L.push(i + 'add_header Cross-Origin-Resource-Policy ' + q(sh.corp, dollar) + ' always;');
  return L.join('\n');
}
function connLimitLines(site, indent) {
  const n = site.conn_limit;
  if (!n || n <= 0) return null;
  const i = indent || '        ';
  return [
    i + '# Max concurrent connections per client IP (anti connection-flood).',
    i + 'limit_conn aerish_conn ' + n + ';',
    i + 'limit_conn_status 429;',
  ].join('\n');
}
// nginx variable for a rule's field. Names are sanitized to nginx's var charset.
function customRuleVar(rule) {
  const nm = varName(rule.name);
  switch (rule.field) {
    case 'uri': return '$request_uri';
    case 'method': return '$request_method';
    case 'ip': return '$remote_addr';
    case 'arg': return '$arg_' + nm;
    case 'header': return '$http_' + nm;
    case 'cookie': return '$cookie_' + nm;
    default: return null;
  }
}

// ssl_protocols (+ compatible ciphers for 1.1) lines for a generated server block.
function tlsProtocolLines(tlsMin, indent) {
  const i = indent || '    ';
  const min = normalizeTlsMin(tlsMin);
  if (min === '1.3') return [i + 'ssl_protocols TLSv1.3;'];
  if (min === '1.1') return [
    i + '# TLS 1.1 enabled for legacy clients (DEPRECATED - avoid unless required).',
    i + 'ssl_protocols TLSv1.1 TLSv1.2 TLSv1.3;',
    // TLS 1.1 has no AEAD ciphers; add CBC suites so 1.1 clients can negotiate.
    i + 'ssl_ciphers ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-RSA-AES128-SHA:ECDHE-RSA-AES256-SHA:AES128-SHA:AES256-SHA;',
  ];
  return [i + 'ssl_protocols TLSv1.2 TLSv1.3;'];
}

const dollarVar = (site) => 'aerish_dollar_' + sanToken(site.domain);
function customRuleLines(site, indent) {
  const rules = Array.isArray(site.custom_rules) ? site.custom_rules : [];
  if (!rules.length) return null;
  const i = indent || '        ';
  const lines = [i + '# Custom rules (virtual patching).', i + 'set $aerish_deny_custom 0;'];
  for (const r of rules) {
    const v = customRuleVar(r);
    // Several conditions, other comparisons and rules that only record exist in the Coraza engine.
    if (!v || r.enabled === false || (r.action || 'block') !== 'block' || !['equals', 'regex', 'regex_i'].includes(r.op || 'equals')) continue;
    const opTok = r.op === 'regex' ? '~' : (r.op === 'regex_i' ? '~*' : '=');
    // Expressions are taken as they are; in a text nginx would look for variables.
    const value = (r.op || 'equals') === 'equals' ? q(r.value, dollarVar(site)) : q(r.value);
    lines.push(i + 'if (' + v + ' ' + opTok + ' ' + value + ') { set $aerish_deny_custom 1; }' + (r.description ? '  # ' + comment(r.description) : ''));
  }
  lines.push(
    i + 'if ($request_uri ~ ^/\\.well-known/acme-challenge/) { set $aerish_deny_custom 0; }',
    i + 'if ($aerish_deny_custom) { return 403; }',
  );
  return lines.join('\n');
}

// ---------------------------------------------------------------------------
// Branded WAF block / rate-limit pages (Feature A)
// ---------------------------------------------------------------------------
// A self-contained dark HTML page (no external assets). Served via nginx
// `error_page` from an `internal` location, ONLY for WAF-generated 4xx (origin
// errors are not intercepted). The Reference ID points at the X-Aerish-Request-Id
// response header so support can correlate without leaking rule internals.
function blockPageHtml(kind) {
  const rateLimited = kind === 'ratelimit';
  const title = rateLimited ? 'Too many requests' : 'Request blocked';
  const status = rateLimited ? '429' : '403';
  const message = rateLimited
    ? 'You have sent too many requests in a short time. Please slow down and try again shortly.'
    : 'This request was blocked by the Aerish Web Application Firewall.';
  const accent = rateLimited ? '#e1ad2f' : '#ff6572';
  // Inline, minimal, brand-consistent with the console (dark). No rule details.
  return [
    '<!doctype html>',
    '<html lang="en"><head><meta charset="utf-8" />',
    '<meta name="viewport" content="width=device-width, initial-scale=1" />',
    '<title>Aerish WAF - ' + title + '</title>',
    '<style>',
    'html,body{height:100%;margin:0}',
    "body{font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Helvetica,Arial,sans-serif;",
    'background:#0a0f16;color:#edf3fb;display:flex;align-items:center;justify-content:center;padding:24px}',
    '.card{max-width:520px;width:100%;background:#111827;border:1px solid #253247;border-radius:16px;',
    'padding:40px 36px;box-shadow:0 18px 44px rgba(0,0,0,.35);text-align:center}',
    '.logo{font-size:44px;line-height:1;margin-bottom:8px}',
    '.brand{font-size:14px;letter-spacing:.14em;text-transform:uppercase;color:#9aa7ba;margin-bottom:22px}',
    '.brand b{color:#edf3fb}',
    '.code{font-size:56px;font-weight:800;color:' + accent + ';margin:0 0 6px;letter-spacing:.02em}',
    'h1{font-size:22px;margin:0 0 12px}',
    'p{color:#9aa7ba;font-size:14px;line-height:1.6;margin:0 0 22px}',
    '.ref{font-size:12px;color:#64748b;border-top:1px solid #253247;padding-top:16px}',
    '.ref code{color:#9aa7ba;font-family:ui-monospace,SFMono-Regular,Menlo,monospace}',
    '</style></head><body>',
    '<div class="card">',
    '<div class="logo">&#128737;&#65039;</div>',
    '<div class="brand"><b>Aerish</b> WAF</div>',
    '<div class="code">' + status + '</div>',
    '<h1>' + title + '</h1>',
    '<p>' + message + '</p>',
    '<div class="ref">Reference ID: <code>see the <b>X-Aerish-Request-Id</b> response header</code></div>',
    '</div></body></html>',
  ].join('\n') + '\n';
}

// Write both branded pages into the shared aerish-modsec volume (idempotent).
function writeBlockPages() {
  try { fs.writeFileSync(BLOCK_PAGE_FILE, blockPageHtml('block')); } catch (_) {}
  try { fs.writeFileSync(RATELIMIT_PAGE_FILE, blockPageHtml('ratelimit')); } catch (_) {}
}

// The per-site error_page + internal locations that serve the branded pages.
// `proxy_intercept_errors` is intentionally NOT set, so ONLY errors GENERATED by
// this WAF (ModSecurity 403, path-rule `return 403`, IP/VPN deny, 429 rate limit)
// hit these handlers - origin 4xx passes through untouched. The internal
// locations are excluded from ModSecurity so serving the page never re-triggers a
// block, and they carry X-Aerish-WAF/X-Aerish-Request-Id so callers can tell a WAF
// block apart from an origin error.
function blockPageLocations(indent) {
  const i = indent || '    ';
  return [
    '',
    i + '# Branded WAF responses (only for WAF-generated errors; origin 4xx pass through).',
    i + 'error_page 403 /__aerish_blocked;',
    i + 'error_page 429 /__aerish_ratelimited;',
    i + 'location = /__aerish_blocked {',
    i + '    internal;',
    i + '    allow all;',            // exempt from the global blocklist deny (internal-only)
    i + '    modsecurity off;',
    i + '    root ' + MODSEC_DIR + ';',
    i + '    try_files /aerish-blocked.html =403;',
    i + '    add_header X-Aerish-WAF "blocked" always;',
    i + '    add_header X-Aerish-Request-Id $request_id always;',
    i + '    default_type text/html;',
    i + '}',
    i + 'location = /__aerish_ratelimited {',
    i + '    internal;',
    i + '    allow all;',            // exempt from the global blocklist deny (internal-only)
    i + '    modsecurity off;',
    i + '    root ' + MODSEC_DIR + ';',
    i + '    try_files /aerish-ratelimited.html =429;',
    i + '    add_header X-Aerish-WAF "rate-limited" always;',
    i + '    add_header X-Aerish-Request-Id $request_id always;',
    i + '    default_type text/html;',
    i + '}',
  ].join('\n');
}

// Client Dynamic Protection: inject /__aerish/cdp.js before </head> of proxied
// HTML via nginx sub_filter. `sub_filter` cannot rewrite a compressed body, so we
// also clear Accept-Encoding to the origin (it then replies uncompressed). Emitted
// inside the proxy location body.
function cdpSubFilterLines(indent) {
  const i = indent || '        ';
  return [
    i + '# Client Dynamic Protection: inject anti-automation script into HTML.',
    i + 'proxy_set_header Accept-Encoding "";',
    i + "sub_filter '</head>' '<script src=\"/__aerish/cdp.js\" defer></script></head>';",
    i + 'sub_filter_once on;',
    // sub_filter_types defaults to text/html; setting it explicitly makes nginx
    // warn "duplicate MIME type text/html" on reload, so we omit it.
  ].join('\n');
}

// Server-level locations for the Browser-Challenge + Dynamic-Protection data
// plane. All proxy to THIS console over the internal network (AERISH_CP_UPSTREAM).
//   opts.challenge - emit the auth_request infra (authz subrequest target,
//                    @aerish_challenge interstitial, error_page 401).
//   opts.endpoints - emit the public /__aerish/ prefix (cdp.js, cdp/report,
//                    challenge/solve). Needed by challenge AND dynamic protection.
// All locations disable ModSecurity + are blocklist-exempt (`allow all`): they are
// Aerish infrastructure, not customer traffic.
function aerishDataplaneLocations(opts) {
  if (!opts || (!opts.challenge && !opts.endpoints)) return null;
  const up = 'http://' + AERISH_CP_UPSTREAM;
  const out = ['', '    # Aerish data-plane endpoints (challenge + client dynamic protection).'];
  if (opts.endpoints) {
    out.push(
      '    location ^~ /__aerish/ {',
      '        allow all;',
      '        modsecurity off;',
      '        proxy_set_header Host $host;',
      '        proxy_set_header X-Real-IP $remote_addr;',
      '        proxy_set_header X-Aerish-CIP $remote_addr;',
      '        proxy_set_header X-Forwarded-For $remote_addr;',
      '        proxy_set_header X-Forwarded-Proto $scheme;',
      '        proxy_pass ' + up + ';',
      '    }');
  }
  if (opts.challenge) {
    out.push(
      '    # Browser challenge: gate content behind an auth_request to the console.',
      '    error_page 401 = /__aerish_challenge_page;',
      '    location = /__aerish_authz {',
      '        internal;',
      '        allow all;',
      '        modsecurity off;',
      '        proxy_pass ' + up + '/__aerish/verify;',
      '        proxy_pass_request_body off;',
      '        proxy_set_header Content-Length "";',
      '        proxy_set_header Host $host;',
      '        proxy_set_header X-Aerish-CIP $remote_addr;',
      '        proxy_set_header Cookie $http_cookie;',
      '        proxy_set_header X-Forwarded-Proto $scheme;',
      '    }',
      // An EXACT (= /path) internal location - unlike a named (@name) location, a
      // proxy_pass here MAY carry a URI part. error_page 401 rewrites to it.
      '    location = /__aerish_challenge_page {',
      '        internal;',
      '        allow all;',
      '        modsecurity off;',
      '        proxy_set_header Host $host;',
      '        proxy_set_header X-Aerish-CIP $remote_addr;',
      '        proxy_set_header X-Forwarded-Proto $scheme;',
      '        proxy_pass ' + up + '/__aerish/challenge;',
      '    }');
  }
  return out.join('\n');
}

function buildConf(site) {
  const domain = site.domain;
  const token = sanToken(domain);
  const engine = MODES[site.mode]; // Off | DetectionOnly | On
  const origins = site.origins;
  const scheme = origins[0].scheme;
  const cp = certPaths(domain);
  const multi = origins.length > 1;
  // GLOBAL IP blocklist (applies to EVERY site). Read fresh from disk unless the
  // caller injected it on the site object (avoids re-reading per site in a batch).
  const globalBlock = Array.isArray(site.__global_blocklist) ? site.__global_blocklist : loadGlobalBlocklist();

  // http-context directives (this file is included at http level via zzz-aerish-sites.conf).
  const httpCtx = [dollarLine(dollarVar(site))];
  if (multi) {
    httpCtx.push('upstream aerish_up_' + token + ' {');
    for (const o of origins) httpCtx.push('    server ' + o.addr + (o.weight > 1 ? ' weight=' + o.weight : '') + (o.is_backup ? ' backup' : '') + ';');
    httpCtx.push('}');
  }
  if (site.rate_limit && site.rate_limit.enabled) {
    // Zone NAME stays derived from the (sanitized) domain, so it's unique per site
    // and changing the key never collides. The KEY expression comes only from the
    // whitelist + sanitized name (see rateLimitKeyExpr) - never raw user input.
    httpCtx.push('limit_req_zone ' + rateLimitKeyExpr(site.rate_limit) +
      ' zone=aerish_' + token + ':10m rate=' + site.rate_limit.rate + 'r/s;');
  }
  // Per-site geo decision map (consumes $aerish_geo_cc from geo-blocklist.conf).
  const geoMap = geoMapBlock(site, token);
  if (geoMap) httpCtx.push(geoMap);

  const proxyTarget = multi
    ? scheme + '://aerish_up_' + token
    : scheme + '://' + origins[0].addr;
  const accessLines = accessControlLines(site, '        ', globalBlock);

  const rlLines = (site.rate_limit && site.rate_limit.enabled)
    ? [
        '        limit_req zone=aerish_' + token + ' burst=' + site.rate_limit.burst + ' nodelay;',
        '        limit_req_status 429;',
      ].join('\n')
    : null;
  // Per-site concurrent-connection cap (limit_conn) - anti connection-flood.
  const connLines = connLimitLines(site, '        ');

  // HTTPS origins: nginx sends NO SNI upstream by default (proxy_ssl_server_name
  // off), and when proxy_pass targets an IP there is no name to derive one from.
  // An origin that does SNI-based vhost routing then rejects the TLS handshake
  // (alert 112 "unrecognized name") and every request 502s. Send SNI = the request
  // Host so the origin selects the right vhost/cert. No-op for http origins.
  const proxySslLines = scheme === 'https'
    ? [
        '        proxy_ssl_server_name on;',
        '        proxy_ssl_name $host;',
      ].join('\n')
    : null;

  // VPN + Geo gates emitted INSIDE the content locations (so their 403 is branded
  // - see vpnBlockLines/geoBlockLines). Prepended to location / and path rules.
  const vpnLoc = vpnBlockLines(site, '        ');
  const geoLoc = geoBlockLines(site, token, '        ');
  const botLoc = botBlockLines(site, '        ');
  const threatLoc = threatBlockLines('        ');   // global reputation gate (env-gated)
  const customLoc = customRuleLines(site, '        ');   // per-site virtual patching
  const apiSecLoc = apiSecurityLines(site, '        ');   // per-site API positive security

  // Mutual TLS: write the client CA bundle (idempotent) then require/verify client
  // certs in the HTTPS server block. Emitted ONLY when enabled AND the CA is valid
  // + on disk, so a misconfig can never break nginx -t. Client cert status is
  // forwarded to the origin so the app can authorize on it.
  let mtlsServerLines = null, mtlsHdr = null;
  if (site.mtls && site.mtls.enabled && /-----BEGIN CERTIFICATE-----/.test(site.mtls.ca_pem || '')) {
    try {
      fs.mkdirSync(cp.dir, { recursive: true });
      const caData = site.mtls.ca_pem.endsWith('\n') ? site.mtls.ca_pem : site.mtls.ca_pem + '\n';
      let cur = ''; try { cur = fs.readFileSync(cp.clientCa, 'utf8'); } catch (_) {}
      if (cur !== caData) fs.writeFileSync(cp.clientCa, caData);
      if (fs.existsSync(cp.clientCa)) {
        mtlsServerLines = [
          '    # Mutual TLS: verify client certs against the uploaded CA bundle.',
          '    ssl_client_certificate ' + cp.clientCa + ';',
          '    ssl_verify_client ' + (site.mtls.mode === 'optional' ? 'optional' : 'on') + ';',
          '    ssl_verify_depth 2;',
        ].join('\n');
        mtlsHdr = [
          '        proxy_set_header X-Client-Cert-Verify $ssl_client_verify;',
          '        proxy_set_header X-Client-Cert-DN $ssl_client_s_dn;',
        ].join('\n');
      }
    } catch (_) { mtlsServerLines = null; mtlsHdr = null; }
  }

  // SafeLine-parity toggles: browser challenge (auth_request gate) + client
  // dynamic protection (sub_filter cdp.js injection).
  const chOn = !!(site.challenge && site.challenge.enabled);
  const dpOn = !!(site.dynamic_protection && site.dynamic_protection.enabled);
  const cdpLoc = dpOn ? cdpSubFilterLines('        ') : null;

  const proxyLocationBody = [
    (threatLoc || null),
    (customLoc || null),
    (apiSecLoc || null),
    (botLoc || null),
    (geoLoc || null),
    (vpnLoc || null),
    accessLines,
    rlLines,
    connLines,
    proxyHeaders('        '),
    (mtlsHdr || null),
    proxySslLines,
    (cdpLoc || null),
    '        proxy_pass ' + proxyTarget + ';',
  ].filter(Boolean).join('\n');

  const httpLocationBody = site.redirect
    ? [
        '        # Redirect all HTTP to HTTPS (ACME challenge above is served first).',
        (threatLoc || null),
        (customLoc || null),
        (apiSecLoc || null),
        (botLoc || null),
        (geoLoc || null),
        (vpnLoc || null),
        (accessLines || null),
        (rlLines || null),
        (connLines || null),
        '        return 301 https://$host$request_uri;',
      ].filter(Boolean).join('\n')
    : proxyLocationBody;

  // Bypass/path rules reuse proxyLocationBody (which now carries the VPN gate).
  const bypassLocations = bypassRuleLocations(site, proxyLocationBody);
  const pathLocations = pathRuleLocations(site, proxyLocationBody);
  const shutPaths = closedRoutes(site);
  // Branded WAF block/rate-limit pages (error_page + internal locations).
  const brandLines = blockPageLocations('    ');
  // GLOBAL IP blocklist: server-level `deny` lines applied to EVERY site (covers
  // path-rule/default locations). `globalBlock` was read once at the top.
  const globalDenyLines = globalBlocklistLines(globalBlock, '    ');

  // ACME HTTP-01 challenge: ALWAYS served over plain HTTP and NEVER redirected,
  // so Let's Encrypt can validate the domain even when redirect=true. `^~` makes
  // this prefix win over `location /`. Webroot is the shared aerish-acme volume.
  // `allow all;` here overrides the server-level global blocklist deny so ACME
  // validation is never blocked for a listed IP.
  const acmeLocation = [
    '',
    '    # ACME HTTP-01 challenge (served even when redirect is on; blocklist-exempt).',
    '    location ^~ /.well-known/acme-challenge/ {',
    (globalDenyLines ? '        allow all;' : null),
    '        root /etc/aerish/acme;',
    '        default_type "text/plain";',
    '        try_files $uri =404;',
    '    }',
  ].filter((x) => x !== null).join('\n');

  // Per-site security response headers (server context). null unless configured.
  const secHdrHttp = securityHeaderLines(site, '    ', { https: false });
  const secHdrHttps = securityHeaderLines(site, '    ', { https: true });

  // Aerish data-plane (challenge + dynamic protection) server-level locations. On
  // the HTTP block they are only needed when the block actually serves content
  // (not a bare HTTP->HTTPS redirect). auth_request is emitted in `location /`
  // only where the matching /__aerish_authz location also exists.
  const httpDpChallenge = chOn && !site.redirect;
  const httpDpEndpoints = (chOn || dpOn) && !site.redirect;
  const httpDataplane = aerishDataplaneLocations({ challenge: httpDpChallenge, endpoints: httpDpEndpoints });
  const httpsDataplane = aerishDataplaneLocations({ challenge: chOn, endpoints: chOn || dpOn });
  const httpAuthLine = httpDpChallenge ? '        auth_request /__aerish_authz;' : null;
  const httpsAuthLine = chOn ? '        auth_request /__aerish_authz;' : null;

  const httpBlock = [
    'server {',
    '    listen ' + WAF_HTTP_LISTEN + ' proxy_protocol;',
    '    server_name ' + domain + ';',
    "    modsecurity_rules 'SecRuleEngine " + engine + "';",
    (secHdrHttp || null),
    (globalDenyLines || null),
    brandLines,
    acmeLocation,
    (httpDataplane || null),
    (shutPaths || null),
    (bypassLocations || null),
    (pathLocations || null),
    '',
    '    location / {',
    [(httpAuthLine || null), httpLocationBody].filter((x) => x !== null).join('\n'),
    '    }',
    '}',
  ].filter((x) => x !== null).join('\n');

  const httpsBlock = [
    'server {',
    '    listen ' + WAF_HTTPS_LISTEN + ' ssl proxy_protocol;',
    '    server_name ' + domain + ';',
    '',
    '    ssl_certificate     ' + cp.cert + ';',
    '    ssl_certificate_key ' + cp.key + ';',
    tlsProtocolLines(site.tls_min, '    ').join('\n'),
    (mtlsServerLines || null),
    '',
    "    modsecurity_rules 'SecRuleEngine " + engine + "';",
    (secHdrHttps || null),
    (globalDenyLines || null),
    brandLines,
    acmeLocation,
    (httpsDataplane || null),
    (shutPaths || null),
    (bypassLocations || null),
    (pathLocations || null),
    '',
    '    location / {',
    [(httpsAuthLine || null), proxyLocationBody].filter((x) => x !== null).join('\n'),
    '    }',
    '}',
  ].filter((x) => x !== null).join('\n');

  const disabled = CATEGORY_KEYS.filter((k) => site.protection && site.protection[k] === false);
  const accessRules = site.access_rules || { allow_ips: [], block_ips: [] };
  const bypassRules = Array.isArray(site.bypass_rules) ? site.bypass_rules : [];
  const activeBypassCount = activeBypassRules(site).length;
  const header = [
    '# Aerish WAF - generated site config. DO NOT EDIT BY HAND.',
    '# Domain   : ' + domain,
    '# Origins  : ' + origins.map((o) => o.scheme + '://' + o.addr).join(', ') + (multi ? '  (round-robin LB)' : ''),
    '# Policy   : ' + site.policy + '   Mode: ' + site.mode + '   TLS: ' + site.tls + '   Redirect: ' + site.redirect,
    '# Protection off: ' + (disabled.length ? disabled.join(', ') : '(none)'),
    '# Rate limit: ' + (site.rate_limit && site.rate_limit.enabled
      ? site.rate_limit.rate + 'r/s burst=' + site.rate_limit.burst +
        ' key=' + rateLimitKeyExpr(site.rate_limit) : 'off'),
    '# IP whitelist: ' + (accessRules.allow_ips && accessRules.allow_ips.length ? accessRules.allow_ips.join(', ') : 'off'),
    '# IP blocklist: ' + (accessRules.block_ips && accessRules.block_ips.length ? accessRules.block_ips.join(', ') : 'off'),
    '# Path rules: ' + (Array.isArray(site.path_rules) && site.path_rules.length
      ? comment(site.path_rules.map((r) => r.action + ':' + r.match + ':' + r.path).join(', ')) : 'off'),
    '# Bypass rules: ' + (bypassRules.length ? activeBypassCount + ' active / ' + bypassRules.length + ' total' : 'off'),
    '# VPN/Proxy/Tor block: ' + (site.vpn_block && site.vpn_block.enabled
      ? 'on (' + (site.vpn_block.level === 'strict' ? 'strict' : 'standard') + ')' : 'off'),
    '# Browser challenge: ' + (chOn ? 'on (JS proof-of-work interstitial)' : 'off'),
    '# Dynamic protection: ' + (dpOn ? 'on (inject /__aerish/cdp.js)' : 'off'),
    '# Semantic layer: ' + (site.semantic && site.semantic.enabled === false ? 'off (opt-out)' : 'on (libinjection)'),
    '# Rule exceptions: ' + (Array.isArray(site.rule_exceptions) && site.rule_exceptions.length
      ? site.rule_exceptions.map((e) => {
          const rid = (e && typeof e === 'object') ? e.rule_id : e;
          const exp = (e && typeof e === 'object' && e.expires_at) ? ' (expires ' + e.expires_at + ')' : '';
          return rid + exp;
        }).join(', ')
      : '(none)'),
    '# Global blocklist: ' + (globalBlock.length ? globalBlock.length + ' entr' + (globalBlock.length === 1 ? 'y' : 'ies') : 'off'),
    '# Conn limit: ' + (site.conn_limit > 0 ? site.conn_limit + '/IP' : 'off'),
    '# Security headers: ' + (securityHeaderLines(site, '', { https: true }) ? 'custom (HSTS/CSP/…)' : 'baseline'),
    '# Managed by aerish-console.',
    '',
  ].join('\n');

  const parts = [];
  if (httpCtx.length) parts.push(httpCtx.join('\n'), '');
  parts.push(httpBlock);
  // HTTPS only when we actually have TLS material.
  if (site.tls === 'automatic' || site.tls === 'custom') parts.push('', httpsBlock);

  return header + parts.join('\n') + '\n';
}

module.exports = {
  buildConf, confPath, writeBlockPages, writeExclusions,
};
