'use strict';
// ---------------------------------------------------------------------------
// Values in the environment that are none. The Console starts with its defaults instead, and says
// here which ones it did not take, or their owner would believe that they count.
// ---------------------------------------------------------------------------
const NUMBERS = [
  'ABUSEIPDB_CONFIDENCE', 'API_TOKEN_MAX_TTL_DAYS', 'API_TOKEN_TTL_DAYS', 'AUDIT_MAX_BYTES', 'AUDIT_RETENTION_DAYS', 'BACKUP_MAX_MB', 'CERT_RENEW_THRESHOLD_DAYS',
  'LOGIN_FAIL_WINDOW_MINUTES', 'LOGIN_LOCKOUT_MINUTES', 'LOGIN_MAX_FAILS', 'REVISIONS_MAX', 'REVISIONS_SITE_MB', 'SECURITY_LOG_RETENTION_DAYS', 'SECURITY_LOG_TOTAL_MB',
  'SESSION_TTL_HOURS', 'SYSLOG_PORT', 'THREAT_INTEL_REFRESH_HOURS', 'WAF_REPLICAS',
];
const SWITCHES = ['ACME_ENABLED', 'ALLOW_PRIVATE_ORIGINS', 'COOKIE_SECURE', 'LDAP_ENABLED', 'LDAP_START_TLS', 'LDAP_TLS_REJECT_UNAUTHORIZED', 'OIDC_ENABLED', 'SYSLOG_ENABLED', 'THREAT_INTEL_ENFORCE'];
const WORDS = {
  CONSOLE_LANG: ['id', 'en'], SYSLOG_PROTO: ['udp', 'tcp'], WAF_ENGINE: ['coraza', 'nginx'],
  OIDC_DEFAULT_ROLE: ['none', 'viewer', 'operator', 'admin'], LDAP_DEFAULT_ROLE: ['none', 'viewer', 'operator', 'admin'],
};
// The time zone is checked where it is read (lib/events/time.js).

// One sentence for each value that is not used.
function wrongValues(env = process.env) {
  const out = []; const value = (name) => String(env[name] || '').trim();
  const say = (name, wanted) => out.push(name + ' is ' + JSON.stringify(value(name).slice(0, 60)) + ', not ' + wanted + '. '
    + (name.endsWith('_DEFAULT_ROLE') ? 'People whose groups have no role become viewers.' : 'The default is used.')); // log-only
  for (const n of NUMBERS) if (value(n) && !/^\d+(\.\d+)?$/.test(value(n))) say(n, 'a number');
  for (const n of SWITCHES) if (value(n) && !/^(1|true|yes|on|0|false|no|off)$/i.test(value(n))) say(n, 'true or false');
  for (const [n, words] of Object.entries(WORDS)) if (value(n) && !words.includes(/_ROLE$/.test(n) ? value(n) : value(n).toLowerCase())) say(n, words.join(' or '));
  return out;
}

module.exports = { NUMBERS, SWITCHES, WORDS, wrongValues };
