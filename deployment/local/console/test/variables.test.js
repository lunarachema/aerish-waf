'use strict';
// Every variable that the engine or the Console reads can be set in every way to install it, or
// stands in the lists below with the reason. A new one that is forgotten fails here.
const assert = require('node:assert/strict');
const { spawnSync } = require('node:child_process');
const fs = require('node:fs');
const path = require('node:path');
const { test } = require('node:test');

const ROOT = path.join(__dirname, '..'); const DEPLOY = path.join(ROOT, '../..');
const read = (f) => fs.readFileSync(path.join(DEPLOY, f), 'utf8');
const files = (dir, wanted) => fs.readdirSync(dir, { withFileTypes: true }).flatMap((e) => (e.isDirectory() ? files(path.join(dir, e.name), wanted) : wanted.test(e.name) && !/_test\.go$/.test(e.name) ? [path.join(dir, e.name)] : []));

// Any name in capitals with an underscore counts, however it is read, and the short ones by the way they are read.
const NOT_ENV = /^(ARGS_\w+|EAI_AGAIN|REQUEST_(?:URI|HEADERS|COOKIES|BODY|FILENAME|BASENAME)(?:_NAMES|_RAW)?|DOCKER_HOST|REDIS_URL)$/; // of rules, of Node, and of other programs
const names = (list, short) => {
  const out = new Set();
  for (const f of list) {
    const text = fs.readFileSync(f, 'utf8');
    for (const m of text.matchAll(/["'`]([A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+)["'`]|process\.env\.([A-Z][A-Z0-9_]+)/g)) out.add(m[1] || m[2]);
    for (const m of text.matchAll(short)) out.add(m[1]);
  }
  return [...out].filter((n) => !NOT_ENV.test(n)).sort();
};
const ENGINE = names(fs.readdirSync(path.join(DEPLOY, 'dev/coraza')).filter((f) => /^[^_].*\.go$/.test(f) && !/_test\.go$/.test(f)).map((f) => path.join(DEPLOY, 'dev/coraza', f)), /\b(?:os\.Getenv|os\.LookupEnv|env\w*)\("([A-Z][A-Z0-9]+)"/g);
const CONSOLE = names([path.join(ROOT, 'server.js'), path.join(ROOT, 'geoip.js'), path.join(ROOT, 'geo6.js'), ...files(path.join(ROOT, 'lib'), /\.js$/)], /\b(?:env\w*|on)\('([A-Z][A-Z0-9]+)'/g)
  .filter((n) => !require('../lib/acme-dns').PROVIDERS.some((p) => p.values.some((v) => v.name === n))); // keys of DNS providers, for lego, from the page of the Console

const PATHS = 'a place inside the container; the compose file or the chart decides it';
const TESTS = 'pauses that only our tests change';
const PAGE = 'has a page of its own in the Console, which also tests it and keeps secrets out of sight';
const NGINX = 'only for the older engine with nginx';
const CLUSTER = 'only in a cluster; the chart sets it';
const reasons = (list) => Object.fromEntries(Object.entries(list).flatMap(([why, all]) => all.split(/\s+/).map((n) => [n, why])));
const LEFT_OUT = {
  engine: {
    ...reasons({
      [PATHS]: 'PORT TLS_PORT HEALTH_PORT SITES_JSON CERTS_DIR MODSEC_DIR ACME_WEBROOT AERISH_RULES_DIR ENGINE_SETTINGS GLOBAL_BLOCKLIST_FILE AUTOBAN_FEED_FILE THREAT_FEED_DIR THREAT_FEED_FILE VPN_FEED_DIR VPN_DC_FEED VPN_TOR_FEED',
      [CLUSTER]: 'INGRESS_SITES_JSON ACME_UPSTREAM',
      'for one run of a command': 'HEALTHCHECK_URL VALIDATE',
    }),
    GEOIP_DB: 'a list of countries of your own has to be mounted first; without one ours is used', GEOIP_CIDR_FILE: 'as GEOIP_DB',
    AERISH_RULES_OPTIONAL: 'a start without our rules is for work on the engine',
    TENANT_ID: 'labels in a ClickHouse that several installations share', APPLICATION_ID: 'as TENANT_ID', WAF_NODE: 'the name of the container is used',
    RELOAD_SECONDS: 'the Console tells the engine about a change at once',
    CLICKHOUSE_DB: 'belongs to the tables of the traffic charts',
  },
  console: {
    ...reasons({
      [PATHS]: 'PORT CONSOLE_BIND STORE SITES_DIR CERTS_DIR MODSEC_DIR ACME_DIR SSO_STORE ALERT_STORE AUTH_STORE AUDIT_LOG AUTO_BAN_STORE AUTO_BAN_FILE REVISIONS_STORE GLOBAL_BLOCKLIST THREAT_INTEL_CACHE THREAT_INTEL_FILE GEO_DATA_FILE LEGO_BIN LEGO_DATA CERT_GID PATH AERISH_CP_UPSTREAM DASHBOARD_UPSTREAM AERISH_CLI WAF_DATA_URL NODE_ENV',
      [CLUSTER]: 'SECURITY_LOG_TOTAL_MB GATEWAY_FILES GATEWAY_LOGS SHARED_DATA WAF_CONTROLLER_PORT KUBERNETES_ACCOUNT_DIR KUBERNETES_API KUBERNETES_CLASS KUBERNETES_NAMESPACES KUBERNETES_SERVICE_HOST KUBERNETES_SERVICE_PORT KUBERNETES_UI',
      [TESTS]: 'ALERT_CARE_MS ALERT_ENGINE_MS ALERT_SEND_MS ALERT_TRAFFIC_MS ALERT_TIMEOUT_MS ALERT_GAP_SECONDS ALERT_GROUP_SECONDS ALERT_RETRY_SECONDS BACKUP_DELAY_MS BLOCK_END_CHECK_MS CERT_SCAN_DELAY_MS CERT_SCAN_INTERVAL_MS GATEWAY_LOGS_MS LOG_SUMMARY_DELAY_MS TELEGRAM_API_URL',
      [NGINX]: 'WAF_SERVICE WAF_CONTAINER DLP_BLOCK_STATUS DLP_RULE_ID_BASE DLP_RULE_ID_MAX',
      [PAGE]: `CONSOLE_URL CONSOLE_IP_ALLOWLIST PASSWORD_MIN_LENGTH PASSWORD_REQUIRE_UPPER PASSWORD_REQUIRE_LOWER PASSWORD_REQUIRE_DIGIT PASSWORD_REQUIRE_SYMBOL
        SYSLOG_ENABLED SYSLOG_HOST SYSLOG_PORT SYSLOG_PROTO SYSLOG_FACILITY SYSLOG_APP ALERT_ENABLED ALERT_FROM_NAME ALERT_BLOCK_RATE_PER_MIN ALERT_ATTACK_SPIKE_PER_MIN ALERT_CERT_EXPIRY_DAYS
        ALERT_WEBHOOK_URL WEBHOOK_ENABLED SMTP_ENABLED SMTP_HOST SMTP_PORT SMTP_SECURE SMTP_USER SMTP_PASS SMTP_FROM SMTP_TO SLACK_ENABLED SLACK_WEBHOOK_URL TEAMS_ENABLED TEAMS_WEBHOOK_URL
        DISCORD_ENABLED DISCORD_WEBHOOK_URL TELEGRAM_ENABLED TELEGRAM_BOT_TOKEN TELEGRAM_CHAT_ID WHATSAPP_ENABLED WHATSAPP_TARGET WHATSAPP_TARGET_LABEL`,
      'a limit that protects the Console itself': 'AUDIT_MAX_BYTES BACKUP_TARGET_TIMEOUT_MS ORIGIN_DNS_TIMEOUT_MS SSO_LDAP_TIMEOUT_MS SSO_OIDC_TIMEOUT_MS THREAT_INTEL_FETCH_TIMEOUT_MS THREAT_INTEL_MAX_ENTRIES',
    }),
    ALLOW_DEFAULT_SECRET: 'for the demo on your own computer', WAF_CONTROL_KEY: 'is made by the Console and handed to the engine', CONSOLE_TZ: 'TZ does the same',
    NODE_EXTRA_CA_CERTS: 'a file with authorities of your own has to be mounted first', RELOAD_SECONDS: 'as for the engine',
    CLICKHOUSE_URL: 'the charts are read through the dashboard', CLICKHOUSE_DB: 'as CLICKHOUSE_URL', CERT_RENEW_DOMAINS: 'which sites get certificates is chosen for each site on its page',
  },
};
const ENABLE = 'is filled in by ./aerish enable'; const DEPLOYED = 'is given by the script that deploys';
// One way to install may have less, and says why.
const PLACES = [
  { name: 'one server (./aerish)', compose: ['server/docker-compose.yml'], example: 'server/.env.example', without: {
    CONSOLE_PASSWORD: 'the first password is made at the installation and works once', WAF_REPLICAS: 'there is one engine', WAF_CLICKHOUSE_URL: ENABLE, WA_BRIDGE_URL: ENABLE, WA_BRIDGE_TOKEN: ENABLE } },
  { name: 'one server for several applications', compose: ['single-vm-edge/docker-compose.yml'], example: 'single-vm-edge/.env.example', without: { AERISH_VERSION: DEPLOYED } },
  { name: 'two servers', compose: ['prod/core/docker-compose.yml', 'prod/core/docker-compose.coraza.yml'], example: 'prod/.env.prod.example', without: {
    AERISH_VERSION: DEPLOYED, ORIGIN_HOST_ALLOWLIST: 'applications have addresses there', ALLOW_PRIVATE_ORIGINS: 'as ORIGIN_HOST_ALLOWLIST' } },
];

function service(text, name) {
  const lines = text.split('\n'); const from = lines.findIndex((l) => l === '  ' + name + ':'); if (from < 0) return '';
  const rest = lines.slice(from + 1); const end = rest.findIndex((l) => /^( {2})?[^\s#]/.test(l));
  return rest.slice(0, end < 0 ? undefined : end).join('\n');
}
const env = (block) => Object.fromEntries([...block.matchAll(/^ {6}([A-Z][A-Z0-9_]+): (.*?)(?: +#.*)?$/gm)].map((m) => [m[1], m[2].replace(/^["']|["']$/g, '')]));

test('the lists are about variables that exist', () => {
  assert.ok(ENGINE.length > 50 && CONSOLE.length > 150, 'found ' + ENGINE.length + ' and ' + CONSOLE.length);
  for (const [who, all] of [['engine', ENGINE], ['console', CONSOLE]]) for (const n of Object.keys(LEFT_OUT[who])) assert.ok(all.includes(n), who + ' does not read ' + n);
});

for (const p of PLACES) {
  // The public package has only some of them.
  test(p.name + ': every variable can be set and is explained', { skip: !p.compose.every((f) => fs.existsSync(path.join(DEPLOY, f))) }, () => {
    const example = read(p.example); const missing = [];
    for (const [who, wanted, svc] of [['engine', ENGINE, 'waf'], ['console', CONSOLE, 'console']]) {
      const set = Object.assign({}, ...p.compose.map((f) => env(service(read(f), svc))));
      for (const n of wanted) {
        if (LEFT_OUT[who][n]) continue;
        if (set[n] === undefined) { if (!p.without[n]) missing.push(who + ' does not get ' + n); continue; }
        // Only names of ours: a value such as redis://:${REDIS_PASSWORD} is made of others.
        for (const v of (/^\$\{(\w+)/.exec(set[n]) || []).slice(1)) if (!new RegExp('^(# ?)?' + v + '=', 'm').test(example) && !p.without[v]) missing.push(p.example + ' does not name ' + v);
      }
    }
    assert.deepEqual([...new Set(missing)], []);
  });
}

test('pages for visitors who name no language speak that of the Console', () => {
  for (const p of PLACES.filter((x) => x.compose.every((f) => fs.existsSync(path.join(DEPLOY, f))))) {
    const of = (svc) => Object.assign({}, ...p.compose.map((f) => env(service(read(f), svc))));
    assert.equal(of('waf').DEFAULT_LANG, '${DEFAULT_LANG:-' + of('console').CONSOLE_LANG + '}', p.name);
  }
});

// Compose passes an empty value when nothing is set, so that has to mean the default.
test('an empty value means the default, for the Console', () => {
  const ask = (more) => {
    const r = spawnSync(process.execPath, ['-e', `
      const { join } = require('path'); const lib = (f) => require(join(${JSON.stringify(ROOT)}, 'lib', f));
      const acme = lib('acme'); const feeds = lib('threat-feeds'); const tokens = lib('tokens');
      console.log(JSON.stringify({ config: lib('config'), sso: lib('sso-config').getSso(), lang: lib('i18n').DEFAULT_LANG, days: acme.THRESHOLD_DAYS, only: [...acme.ONLY],
        feeds: feeds.threatState(), tokens: [tokens.DEFAULT_DAYS, tokens.MAX_DAYS], zone: lib('events/time').ZONE, wrong: lib('env-check').wrongValues() }));`],
    { encoding: 'utf8', env: { PATH: process.env.PATH, STORE: '/nonexistent/sites.json', CONSOLE_SECRET: 'k'.repeat(40), ...more } });
    assert.equal(r.status, 0, r.stderr); return JSON.parse(r.stdout);
  };
  const empty = {};
  for (const p of PLACES) for (const f of p.compose.filter((x) => fs.existsSync(path.join(DEPLOY, x)))) for (const [n, v] of Object.entries(env(service(read(f), 'console')))) if (/^\$\{\w+:?-\}$/.test(v)) empty[n] = '';
  assert.ok(Object.keys(empty).length > 40); delete empty.CONSOLE_SECRET;
  // Quotes in .env keep blanks. A value with some counts, because nobody is told that it does not.
  const { SWITCHES, WORDS } = require('../lib/env-check'); const plain = {}; const blanks = {};
  for (const [n, v] of [...SWITCHES.map((n) => [n, n === 'LDAP_TLS_REJECT_UNAUTHORIZED' ? 'false' : 'true']), ...Object.entries(WORDS).map(([n, words]) => [n, words[1]])]) { plain[n] = v; blanks[n] = ' ' + v + ' '; }
  const set = ask(plain); assert.deepEqual(ask(blanks), set); assert.deepEqual([set.lang, set.config.COOKIE_SECURE, set.config.SYSLOG_PROTO], ['en', true, 'tcp']);
  const without = ask({}); assert.deepEqual(ask(empty), without); assert.deepEqual(without.wrong, []); assert.deepEqual(without.tokens, [90, 3650]); assert.equal(without.days, 30);
});

test('a value that is none is named when the Console starts, and the engine names its own', () => {
  const { NUMBERS, SWITCHES, WORDS, wrongValues } = require('../lib/env-check');
  for (const n of [...NUMBERS, ...SWITCHES, ...Object.keys(WORDS)]) { assert.ok(CONSOLE.includes(n), n); assert.match(wrongValues({ [n]: 'salah' })[0], new RegExp('^' + n + ' is "salah", not ')); assert.deepEqual(wrongValues({ [n]: ' ' }), []); }
  assert.deepEqual(wrongValues({ REVISIONS_SITE_MB: '20', SESSION_TTL_HOURS: '0.5', OIDC_ENABLED: 'True', LDAP_TLS_REJECT_UNAUTHORIZED: 'off', CONSOLE_LANG: 'EN' }), []);
  assert.match(wrongValues({ OIDC_DEFAULT_ROLE: 'Operator' })[0], /^OIDC_DEFAULT_ROLE is "Operator", not none or viewer/, 'a role is taken only as it is written');
  assert.match(fs.readFileSync(path.join(ROOT, 'lib/boot.js'), 'utf8'), /wrongValues\(\)/);
  // ./aerish names the numbers in .env before anything is started, with the same list and that of the engine.
  const list = /^NUMBERS="([^"]+)"/m.exec(read('server/aerish'))[1].split(/\s+/); const compose = read('server/docker-compose.yml');
  for (const n of list) assert.ok(new RegExp('\\$\\{' + n + '\\b').test(compose + read('server/docker-compose.metrics.yml')), n + ' is no setting');
  for (const n of NUMBERS) if (compose.includes('${' + n)) assert.ok(list.includes(n), './aerish does not check ' + n);
});

test('the guide explains every variable of the Console', () => {
  const guide = read('../docs/19-console-api.md');
  assert.deepEqual(CONSOLE.filter((n) => !LEFT_OUT.console[n] && !new RegExp('`' + n + '`').test(guide)), [], 'missing in docs/19-console-api.md');
  for (const [, n] of guide.matchAll(/`([A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+)`/g)) assert.ok(NOT_ENV.test(n) || [...CONSOLE, ...ENGINE, 'AERISH_LANG'].includes(n), 'docs/19-console-api.md names ' + n + ', which nobody reads');
});

// In a cluster the values of the chart set some, and extraEnv takes all others. Which there are stands next to it.
const CHART = 'kubernetes/chart/aerish-waf/';
const WITHOUT = { WA_BRIDGE_URL: 'the WhatsApp program is no part of the chart', WA_BRIDGE_TOKEN: 'as WA_BRIDGE_URL' };
test('the chart sets a variable or names it beside extraEnv', { skip: !fs.existsSync(path.join(DEPLOY, CHART)) }, () => {
  const values = read(CHART + 'values.yaml'); const missing = [];
  const beside = (after) => values.slice(values.indexOf('\n' + after + ':')).split(/\n {2}extraEnv: /)[0].split('\n').filter((l) => /^ +#/.test(l)).join('\n');
  for (const [who, wanted, part, template] of [['engine', ENGINE, 'gateway', 'gateway.yaml'], ['console', CONSOLE, 'console', 'console.yaml']]) {
    const set = read(CHART + 'templates/' + template); const text = beside(part);
    for (const n of wanted) if (!LEFT_OUT[who][n] && !WITHOUT[n] && !new RegExp('\\b' + n + '\\b').test(set + text)) missing.push(who + ': ' + n);
    for (const [, n] of text.matchAll(/^ +# {3}([A-Z][A-Z0-9_]+)\b/gm)) assert.ok(wanted.includes(n) || n === 'GOMEMLIMIT', part + '.extraEnv names ' + n + ', which nobody reads');
  }
  assert.deepEqual(missing, []);
});
