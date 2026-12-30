// Plain-language names for what the engine reports (contract: docs/19). Used by every
// page that shows events, so nobody has to know a rule number to understand a block.
import { lang, t, tx } from './i18n.js';

const region = new Intl.DisplayNames([lang || 'id'], { type: 'region' });
export const countryName = (code) => { try { return code ? region.of(code) : ''; } catch (_) { return code; } };

export const ACTION = { blocked: t('Blocked'), detected: t('Recorded only'), allowed: t('Allowed'), challenged: t('Browser check'), redirect: t('Redirected'), maintenance: t('Maintenance page') };
export const ACTION_TONE = { blocked: 'danger', detected: 'warn', challenged: 'accent' };
export const MODE = { block: t('Blocking'), monitor: t('Watching only'), off: t('Off') };
export const MODE_TONE = { block: 'ok', monitor: 'warn', off: 'danger' };
// What counts for a site now: an emergency setting of the engine goes before its own mode.
export const modeNow = (site) => site.mode_now || site.mode;
export const POLICY = { basic: t('Basic'), standard: t('Standard'), strict: t('Strict') };

const THREATS = {
  sql_injection: tx('SQL injection'), xss: tx('Script injection (XSS)'), rce: tx('Command execution'), lfi: tx('File theft (path traversal)'),
  rfi: tx('Remote file inclusion'), php: tx('PHP code injection'), java: tx('Java code injection'), nodejs: tx('Node.js code injection'),
  protocol: tx('Malformed request'), injection: tx('Code injection'), ssrf: tx('Internal server access (SSRF)'), session_fixation: tx('Session hijack attempt'),
  disclosure: tx('Server details leaking'), reputation: tx('Known attacker'), scanner: tx('Vulnerability scanner'), data_leak: tx('Personal data in a response'),
  semantic: tx('Injection (deep analysis)'), waf: tx('Suspicious request'),
  geo_block: tx('Blocked country'), vpn_block: tx('VPN or proxy'), tor: tx('Tor network'), ip_block: tx('Blocked address'), global_blocklist: tx('Blocked address'),
  bot: tx('Bad bot'), rate_limit: tx('Too many requests'), conn_limit: tx('Too many connections'), body_limit: tx('Upload too large'), upload: tx('Dangerous or disguised file'),
  custom_rule: tx('Your own rule'), path_rule: tx('Closed path'), api_security: tx('API rule broken'), mtls_required: tx('Client certificate missing'),
  threat_feed: tx('Known attacker'), temp_ban: tx('Repeat attacker'), browser_challenge: tx('Browser check'), client_protection: tx('Browser check'),
  https_redirect: tx('Moved to HTTPS'), bypass: tx('Inspection skipped by your rule'),
  overload: tx('WAF at its limit'), maintenance: tx('Maintenance page'), graphql: tx('GraphQL query refused'), jwt: tx('Sign-in token not valid'), ai_crawler: tx('AI crawler'),
  websocket: tx('WebSocket message refused'), app_error: tx('Error page of your application'),
};
// No attacks and never in the list of events, so they are no choice there.
const NO_ATTACK = ['overload', 'maintenance'];
export const THREAT_KEYS = Object.keys(THREATS);
export function threatName(key) {
  const k = String(key || '');
  return THREATS[k] ? t(THREATS[k]) : k && k !== 'none' ? k.replace(/_/g, ' ').replace(/^./, (c) => c.toUpperCase()) : t('Suspicious request');
}
// { value, label } for a filter list: one entry per name, several keys joined by comma.
export function threatOptions(keys = THREAT_KEYS.filter((k) => !NO_ATTACK.includes(k))) {
  const by = new Map();
  for (const k of keys) { const n = threatName(k); by.set(n, (by.get(n) || []).concat(k)); }
  return [...by].map(([label, ks]) => ({ value: ks.join(','), label })).sort((a, b) => a.label.localeCompare(b.label));
}
