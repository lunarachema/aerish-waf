'use strict';

const path = require('path');
const { storedKey } = require('./signing-key');

const PORT = parseInt(process.env.PORT || '4000', 10);
const HOST = process.env.CONSOLE_BIND || '0.0.0.0';
// WAF replicas are discovered dynamically by the compose service label (so the
// console works with `--scale waf=N`). WAF_CONTAINER is an optional fallback for
// setups where the label filter finds nothing (e.g. a hand-named container).
const WAF_SERVICE = process.env.WAF_SERVICE || 'waf';
const WAF_CONTAINER = process.env.WAF_CONTAINER || ''; // optional fallback (empty by default)
const SITES_DIR = process.env.SITES_DIR || '/etc/aerish/sites';
const CERTS_DIR = process.env.CERTS_DIR || '/etc/aerish/certs';
const MODSEC_DIR = process.env.MODSEC_DIR || '/etc/aerish/modsec';
const ACME_DIR = process.env.ACME_DIR || '/etc/aerish/acme'; // ACME HTTP-01 webroot (shared with WAF)
const STORE = process.env.STORE || '/data/sites.json';
// Data-plane engine. 'nginx' (default) drives the classic apply pipeline (generate
// per-site .conf -> `docker exec waf nginx -t` -> `nginx -s reload`). 'coraza' switches
// apply to the Go data plane, which reads sites.json DIRECTLY and hot-reloads it: there
// is no nginx to test or signal, so validation runs the binary's `--validate` and the
// "reload" is the store write itself (picked up within RELOAD_SECONDS). Set
// WAF_ENGINE=coraza in the data-plane deployment's env.
const WAF_ENGINE = String(process.env.WAF_ENGINE || 'nginx').trim().toLowerCase();
// Policy version history. A parallel JSON store keyed by site id -> [revisions].
// Each successful apply snapshots the site's policy-relevant fields as a new
// immutable revision (monotonic rev number, ISO timestamp, actor, snapshot).
// Capped to the last REVISIONS_MAX per site to bound growth. Lives next to the
// site store on the console data volume. Backward compatible: a missing file just
// means no history yet (the first apply after upgrade starts it).
const REVISIONS_STORE = process.env.REVISIONS_STORE || path.join(path.dirname(STORE), 'site-revisions.json');
const REVISIONS_MAX = Math.max(1, parseInt(process.env.REVISIONS_MAX || '20', 10) || 20);
// Global IP blocklist (applies to EVERY site). Persisted next to the site store
// in the console data volume. Applied at config-gen time as `deny <ip>;` lines at
// the TOP of each site's server block (before the proxy; ACME challenge exempt),
// so no WAF recreate is needed - a change re-applies every site + reloads.
const GLOBAL_BLOCKLIST_FILE = process.env.GLOBAL_BLOCKLIST || path.join(path.dirname(STORE), 'global-blocklist.json');
const EXCLUSIONS_FILE = path.join(MODSEC_DIR, 'exclusions.conf');
// VPN/Proxy/Tor blocklist. Written into the shared aerish-modsec volume (console
// rw, WAF ro) and pulled in at http context by waf/aerish-vpn-include.conf, which
// is included BEFORE the site blocks so `geo $aerish_vpn` is defined before use.
// nginx `include <file>;` hard-errors on a MISSING file, so (like exclusions.conf)
// the console always seeds this file on startup.
const VPN_BLOCKLIST_FILE = path.join(MODSEC_DIR, 'vpn-blocklist.conf');
// Geo (per-country) blocklist. A single `geo $aerish_geo_cc { ranges; ... }` map at
// http context resolves each client IP to an ISO country; per-site `map`s + gates
// then allow/deny by country. Written to the shared aerish-modsec volume (console
// rw, WAF ro), included BEFORE the site blocks (so $aerish_geo_cc is defined first),
// and always seeded on startup so the include never errors on a missing file.
const GEO_BLOCKLIST_FILE = path.join(MODSEC_DIR, 'geo-blocklist.conf');
// Branded WAF block page (served on WAF-generated 403 via error_page). Written to
// the shared aerish-modsec volume (console rw, WAF ro) and referenced by an
// `internal` location in each site block. Origin 403s are NOT intercepted, so only
// WAF-generated 403s get this page. Also a 429 page for rate-limit responses.
const BLOCK_PAGE_FILE = path.join(MODSEC_DIR, 'aerish-blocked.html');
const RATELIMIT_PAGE_FILE = path.join(MODSEC_DIR, 'aerish-ratelimited.html');
// ---- Browser Challenge + Client Dynamic Protection (SafeLine-parity features) --
// The WAF gates challenge-enabled sites behind an nginx `auth_request` subrequest
// to the console's `/__aerish/verify`; a visitor without a valid clearance cookie
// is served an interstitial page that runs a small proof-of-work in the browser,
// then POSTs the solution to `/__aerish/challenge/solve` to earn a short-lived,
// HMAC-signed, IP-bound clearance cookie. All data-plane endpoints live under the
// `/__aerish/` path (served by THIS console, reached by the WAF over the internal
// docker network) so they never collide with customer routes.
const AERISH_CP_UPSTREAM = process.env.AERISH_CP_UPSTREAM || 'console:4000';
const CLG_COOKIE = '__aerish_clg';            // clearance cookie (challenge passed)
const JS_COOKIE = '__aerish_js';              // proof-of-JS cookie (set by cdp.js)
const CLG_TTL_MS = 30 * 60 * 1000;            // clearance validity window (30 min)
const POW_TTL_MS = 3 * 60 * 1000;             // a challenge ticket must be solved within 3 min
const POW_DIFFICULTY = 4;                     // leading zero hex chars in sha256(seed:nonce) (~65k hashes)
// Dynamic-protection challenge token: a short-lived, HMAC-signed, single-use
// {nonce, honeypot-name, exp} that cdp.js carries and echoes back on form submit.
// This HARDENS the dynamic-protection layer (signed + expiring + anti-replay +
// rotating honeypot) but is honestly still deterrence / defense-in-depth, NOT
// SafeLine-grade frontend encryption. See makeDpToken / verifyDpToken.
const DP_TOKEN_TTL_MS = 3 * 60 * 1000;        // a dynamic-protection token is valid for 3 min
// Rotating honeypot field-name pool. The issued name is randomized per token
// (seeded server-side, carried in the signed token) so bots can't hardcode it.
const DP_HP_PREFIXES = ['contact', 'user', 'account', 'email', 'address', 'phone', 'company'];
const DP_HP_SUFFIXES = ['_confirm', '_extra', '_url', '_alt', '_2', '_note', '_field'];
// Cached Tor exit-node list (persisted in the console data volume so it survives
// restarts and is reused when the refresh fetch is offline / times out).
const VPN_FEED_CACHE = path.join(path.dirname(STORE), 'tor-exit-nodes.json');
const TOR_EXIT_LIST_URL = process.env.TOR_EXIT_LIST_URL ||
  'https://check.torproject.org/torbulkexitlist';
// Datacenter / hosting / VPN CIDR feed (Strict level). Comprehensive, no API key
// required - X4BNet/lists_vpn publishes datacenter.txt (hosting/cloud ranges where
// most commercial VPN exits live) and vpn.txt (known VPN provider ranges). Cached
// to the console data volume, offline-safe, refreshed on the same schedule as Tor.
const VPN_DC_CACHE = path.join(path.dirname(STORE), 'datacenter-cidrs.json');
const VPN_DC_FEED_URLS = (process.env.VPN_DC_FEED_URLS ||
  'https://raw.githubusercontent.com/X4BNet/lists_vpn/main/output/datacenter/ipv4.txt,' +
  'https://raw.githubusercontent.com/X4BNet/lists_vpn/main/output/vpn/ipv4.txt'
).split(',').map((s) => s.trim()).filter(Boolean);
// A few seed datacenter/VPN CIDRs so the feature is demonstrably non-empty even
// before any live fetch. These are well-known cloud ranges (best-effort, NOT an
// exhaustive VPN list - see UI note about false positives).
const VPN_SEED_CIDRS = [
  '185.220.100.0/22', // Tor-heavy hosting (well-known relays)
  '185.220.101.0/24',
  '193.218.118.0/24', // common VPN/anon hosting
];
// Monitoring dashboard (read-only) runs as a SEPARATE internal service. The
// console is the single authenticated front door: it reverse-proxies the
// dashboard under /monitoring AFTER the session + RBAC gate (see
// proxyToDashboard), so the dashboard is never exposed unauthenticated. The
// dashboard is given BASE_PATH=/monitoring so it emits URLs that route back here.
// The command that manages this installation (./aerish). Only the installer sets it, so
// that pages never name a command that is not there.
const AERISH_CLI = (process.env.AERISH_CLI || '').trim();
const DASHBOARD_UPSTREAM = (process.env.DASHBOARD_UPSTREAM || 'http://dashboard:3000').replace(/\/+$/, '');
const DASHBOARD_MOUNT = '/monitoring';

// ---- WAF public identity (for DNS onboarding). Empty locally. -------------
const WAF_PUBLIC_IP = (process.env.WAF_PUBLIC_IP || '').trim();
const WAF_PUBLIC_HOSTNAME = (process.env.WAF_PUBLIC_HOSTNAME || '').trim();

// ---- ACME / Let's Encrypt (deploy-ready, gated OFF by default) ------------
// Real issuance only runs when ACME_ENABLED=true AND the domain's DNS resolves
// to this WAF (dns_status=ok). Locally this stays false → self-signed is used.
const ACME_ENABLED = /^(1|true|yes|on)$/i.test(process.env.ACME_ENABLED || '');
// Threat-intel + auto-ban enforcement in generated site configs. Default OFF so a
// deploy that hasn't mounted the aerish-threat/auto-ban includes (which define the
// $aerish_threat / $aerish_auto_ban maps) never fails `nginx -t`. Turn ON only
// where those includes are mounted (see docker-compose + docs).
const THREAT_INTEL_ENFORCE = /^(1|true|yes|on)$/i.test(process.env.THREAT_INTEL_ENFORCE || '');
const ACME_EMAIL = (process.env.ACME_EMAIL || '').trim();
// Default to the Let's Encrypt STAGING directory (safe: no rate-limit burn).
const ACME_DIRECTORY = (process.env.ACME_DIRECTORY ||
  'https://acme-staging-v02.api.letsencrypt.org/directory').trim();
// Explicit LE endpoints for on-demand issuance from the UI (independent of the
// ACME_DIRECTORY default). Staging validates the flow without burning LE prod
// rate limits; production issues a browser-trusted certificate.
const ACME_DIRECTORY_STAGING = 'https://acme-staging-v02.api.letsencrypt.org/directory';
const ACME_DIRECTORY_PRODUCTION = 'https://acme-v02.api.letsencrypt.org/directory';
const LEGO_BIN = process.env.LEGO_BIN || 'lego';
const LEGO_DATA = process.env.LEGO_DATA || '/data/lego';

// ---- Signing in ------------------------------------------------------------
// The first administrator. Without CONSOLE_PASSWORD the first start prints a random
// one-time password (lib/boot.js). The default values are only for the local demo and
// are refused at start unless ALLOW_DEFAULT_SECRET=true.
const DEFAULT_CONSOLE_PASSWORD = 'aerish-admin';
const DEFAULT_CONSOLE_SECRET = 'aerish-console-dev-secret-change-me';
const ALLOW_DEFAULT_SECRET = process.env.ALLOW_DEFAULT_SECRET === 'true';
const CONSOLE_USER = process.env.CONSOLE_USER || 'admin';
const CONSOLE_PASSWORD = process.env.CONSOLE_PASSWORD || '';
const CONSOLE_SECRET = process.env.CONSOLE_SECRET || storedKey(path.dirname(STORE));
// Proxies whose X-Forwarded-For is believed: addresses, ranges, or the words
// "loopback" and "private". Empty (default) = the header is ignored.
const CONSOLE_TRUSTED_PROXIES = process.env.CONSOLE_TRUSTED_PROXIES || '';
const SESSION_COOKIE = 'aerish_session';
// Longest life of a session, however active it is. The idle limit is a setting
// (settings.session.idle_minutes).
const SESSION_TTL_HOURS = Math.max(0.25, parseFloat(process.env.SESSION_TTL_HOURS || '12') || 12);
const SESSION_TTL_MS = Math.round(SESSION_TTL_HOURS * 60 * 60 * 1000);
// Mark the session cookie `Secure` when the console is served over HTTPS. Set
// COOKIE_SECURE=true when behind an HTTPS reverse proxy; requests carrying
// X-Forwarded-Proto: https are auto-detected as secure too. Left off locally
// (console reached over http / SSH tunnel) so the cookie is not silently dropped.
const COOKIE_SECURE = /^(1|true|yes|on)$/i.test(process.env.COOKIE_SECURE || '');
// Failed sign-ins allowed per address before a pause, and the length of the first
// pause. See lib/login-limits.js.
const LOGIN_MAX_FAILS = Math.max(1, parseInt(process.env.LOGIN_MAX_FAILS || '5', 10) || 5);
const LOGIN_LOCKOUT_MS = Math.max(5000, (parseInt(process.env.LOGIN_LOCKOUT_MINUTES || '15', 10) || 15) * 60 * 1000);
const LOGIN_FAIL_WINDOW_MS = Math.max(LOGIN_LOCKOUT_MS, (parseInt(process.env.LOGIN_FAIL_WINDOW_MINUTES || '15', 10) || 15) * 60 * 1000);
// Accounts: password hashes, second factors, roles. See lib/accounts.js.
const AUTH_STORE = process.env.AUTH_STORE || path.join(path.dirname(STORE), 'console-auth.json');
// Audit trail (lib/audit.js). A file that reaches AUDIT_MAX_BYTES, and every new month,
// starts a new file; archives are kept AUDIT_RETENTION_DAYS (0 = for ever).
const AUDIT_LOG = process.env.AUDIT_LOG || path.join(path.dirname(STORE), 'audit.log');
const AUDIT_MAX_BYTES = Math.max(1 << 16, parseInt(process.env.AUDIT_MAX_BYTES || '', 10) || (20 << 20));
const retention = parseInt(process.env.AUDIT_RETENTION_DAYS || '', 10);
const AUDIT_RETENTION_DAYS = Number.isFinite(retention) && retention >= 0 ? retention : 365;
// SIEM forwarding: mirror each audit event to a remote syslog collector (RFC 5424)
// for a SOC. Off by default; enable by pointing SYSLOG_HOST at the collector.
// Fire-and-forget (UDP default) so it never blocks or breaks a console request.
const SYSLOG_ENABLED = /^(1|true|yes|on)$/i.test(process.env.SYSLOG_ENABLED || '') || !!process.env.SYSLOG_HOST;
const SYSLOG_HOST = (process.env.SYSLOG_HOST || '').trim();
const SYSLOG_PORT = Math.max(1, parseInt(process.env.SYSLOG_PORT || '514', 10) || 514);
const SYSLOG_PROTO = /^tcp$/i.test(process.env.SYSLOG_PROTO || 'udp') ? 'tcp' : 'udp';
const SYSLOG_FACILITY = Math.min(23, Math.max(0, parseInt(process.env.SYSLOG_FACILITY || '13', 10))); // 13 = log audit
const SYSLOG_APP = (process.env.SYSLOG_APP || 'aerish-console').replace(/[^\x21-\x7e]/g, '').slice(0, 48) || 'aerish-console';

// WAF listen ports INSIDE the container (image listens 8080 http, 8443 ssl).
const WAF_HTTP_LISTEN = '8080';
const WAF_HTTPS_LISTEN = '8443';
const CLIENT_MAX_BODY_SIZE_RAW = (process.env.CLIENT_MAX_BODY_SIZE || '50m').trim();
const CLIENT_MAX_BODY_SIZE = /^\d+[kKmMgG]?$/.test(CLIENT_MAX_BODY_SIZE_RAW) ? CLIENT_MAX_BODY_SIZE_RAW : '50m';

// Origin SSRF guard. Production default: origins must be public, resolvable
// hosts/IPs. The local compose file allowlists Docker service names used by the
// demo origin. Set ALLOW_PRIVATE_ORIGINS=true only for an intentional private
// origin network with a separate trust boundary.
const ALLOW_PRIVATE_ORIGINS = /^(1|true|yes|on)$/i.test(process.env.ALLOW_PRIVATE_ORIGINS || '');
const ORIGIN_DNS_TIMEOUT_MS = Math.max(500, parseInt(process.env.ORIGIN_DNS_TIMEOUT_MS || '2500', 10) || 2500);
const ORIGIN_HOST_ALLOWLIST = String(process.env.ORIGIN_HOST_ALLOWLIST || '')
  .split(/[\s,]+/)
  .map((item) => item.trim().toLowerCase().replace(/\.$/, ''))
  .filter(Boolean);

// Per-site protection LEVEL -> CRS anomaly-score threshold override.
// Lower threshold = stricter (blocks on weaker signals). Standard=5 equals the
// global default (so Standard sites and the default demo site behave identically).
// Basic=10 (more permissive), Strict=3 (blocks lower-scoring/borderline attacks).
// Applied per-Host from the exclusions chain (proven to actually reach CRS's
// blocking evaluation, unlike a setvar inside the per-server block).
const POLICY_THRESHOLD = { basic: 10, standard: 5, strict: 3 };
// Protection MODE -> per-server SecRuleEngine state (proven reliable per-server).
const MODES = { off: 'Off', monitor: 'DetectionOnly', block: 'On' };

// Attack categories -> UI label + the CRS request-rule file numbers that make up
// the category. The complete rule-id list per category is ENUMERATED AT STARTUP
// from the live CRS files inside the WAF container (see loadCategoryIds), so the
// toggle removes the WHOLE category and survives CRS upgrades. Hardcoding a
// partial list is unsafe: because CRS uses anomaly scoring, a single un-removed
// rule of the category still adds score and 949110 blocks. The FALLBACK ids
// below are only used if enumeration fails (docker exec unavailable).
//
// Mechanism (verified against owasp/modsecurity-crs:nginx, libmodsecurity 3.0.16):
//   * Per-server `SecRuleRemoveByTag` / `ctl:ruleRemoveByTag` DO NOT affect the
//     http-context-loaded CRS rules in this build.
//   * `ctl:ruleRemoveById=<exact id>` DOES work when issued from a rule that runs
//     AFTER the CRS rules are registered (our exclusions file loads last) and
//     matches the target Host. Ranges (`A-B`) do NOT work - exact ids only.
// Note: one payload can trip more than one category (e.g. `<script>alert(1)</script>`
// matches XSS rules AND the SQLi "tautology" rule 942130 because `alert(1)` looks
// like a SQL function/tautology). Disabling a category removes only THAT category's
// rules; overlap from another still-enabled category can keep a request blocked.
const CATEGORIES = {
  sqli:          { label: 'SQL Injection',                        files: ['942'],       fallback: [942011,942012,942013,942014,942015,942016,942017,942018,942100,942101,942110,942120,942130,942140,942150,942160,942170,942180,942190,942200,942210,942220,942230,942240,942250,942251,942260,942270,942280,942290,942300,942310,942320,942330,942340,942350,942360,942361,942370,942380,942390,942400,942410,942420,942421,942430,942431,942432,942440,942450,942460,942470,942480,942490,942500,942510,942511] },
  xss:           { label: 'Cross-Site Scripting',                 files: ['941'],       fallback: [941011,941012,941013,941014,941015,941016,941017,941018,941100,941101,941110,941120,941130,941140,941150,941160,941170,941180,941190,941200,941210,941220,941230,941240,941250,941260,941270,941280,941290,941300,941310,941320,941330,941340,941350,941360,941370,941380] },
  rce:           { label: 'Command Injection / RCE',              files: ['932','933'], fallback: [932011,932012,932013,932014,932015,932016,932017,932018,932100,932105,932106,932110,932115,932120,932130,932140,932150,932160,932170,932171,932180,932190,932200] },
  fileinclusion: { label: 'File Inclusion (LFI/RFI/Path Traversal)', files: ['930','931'], fallback: [930011,930012,930013,930014,930015,930016,930017,930018,930100,930110,930120,930130,931011,931012,931013,931014,931015,931016,931017,931018,931100,931110,931120,931130] },
  protocol:      { label: 'Protocol Attack',                      files: ['920','921'], fallback: [920011,920012,920013,920014,920015,920016,920017,920018,921011,921012,921013,921014,921015,921016,921017,921018,921110,921120,921130,921140,921150,921151,921160,921170,921180,921190,921200,921230,921421,921422] },
  scanner:       { label: 'Scanner / Bot',                        files: ['913'],       fallback: [913011,913012,913013,913014,913015,913016,913017,913018,913100,913101,913102,913110,913120] },
};
const CATEGORY_KEYS = Object.keys(CATEGORIES);
// The switches of site.protection. The Coraza engine knows four more (dev/coraza/protection.go).
const PROTECTION_KEYS = WAF_ENGINE === 'nginx' ? CATEGORY_KEYS : [...CATEGORY_KEYS, 'injection', 'ssrf', 'session', 'disclosure'];

const PUBLIC_DIR = path.join(__dirname, '..', 'public');

module.exports = {
  AERISH_CLI,
  PUBLIC_DIR, ACME_DIR, ACME_DIRECTORY, ACME_DIRECTORY_PRODUCTION, ACME_DIRECTORY_STAGING, ACME_EMAIL,
  ACME_ENABLED, AERISH_CP_UPSTREAM, ALLOW_DEFAULT_SECRET, ALLOW_PRIVATE_ORIGINS,
  AUDIT_LOG, AUDIT_MAX_BYTES, AUDIT_RETENTION_DAYS, CONSOLE_TRUSTED_PROXIES, AUTH_STORE,
  BLOCK_PAGE_FILE, CATEGORIES, CATEGORY_KEYS, PROTECTION_KEYS, CERTS_DIR, CLG_COOKIE, CLG_TTL_MS,
  CLIENT_MAX_BODY_SIZE, CONSOLE_PASSWORD, CONSOLE_SECRET, CONSOLE_USER, COOKIE_SECURE,
  DASHBOARD_MOUNT, DASHBOARD_UPSTREAM, DEFAULT_CONSOLE_PASSWORD, DEFAULT_CONSOLE_SECRET,
  DP_HP_PREFIXES, DP_HP_SUFFIXES, DP_TOKEN_TTL_MS, EXCLUSIONS_FILE, GEO_BLOCKLIST_FILE,
  GLOBAL_BLOCKLIST_FILE, HOST, LEGO_BIN, LEGO_DATA, LOGIN_FAIL_WINDOW_MS, LOGIN_LOCKOUT_MS,
  LOGIN_MAX_FAILS, MODES, MODSEC_DIR, ORIGIN_DNS_TIMEOUT_MS, ORIGIN_HOST_ALLOWLIST,   POLICY_THRESHOLD, PORT, POW_DIFFICULTY, POW_TTL_MS, RATELIMIT_PAGE_FILE,
  REVISIONS_MAX, REVISIONS_STORE, SESSION_COOKIE, SESSION_TTL_HOURS, SESSION_TTL_MS, SITES_DIR,
  STORE, SYSLOG_APP, SYSLOG_ENABLED, SYSLOG_FACILITY, SYSLOG_HOST, SYSLOG_PORT, SYSLOG_PROTO,
  THREAT_INTEL_ENFORCE, TOR_EXIT_LIST_URL, VPN_BLOCKLIST_FILE, VPN_DC_CACHE,
  VPN_DC_FEED_URLS, VPN_FEED_CACHE, VPN_SEED_CIDRS, WAF_CONTAINER, WAF_ENGINE, WAF_HTTPS_LISTEN,
  WAF_HTTP_LISTEN, WAF_PUBLIC_HOSTNAME, WAF_PUBLIC_IP, WAF_SERVICE,
};
