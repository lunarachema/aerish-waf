'use strict';
// The names of things the WAF reports (contract §5) and the older names that still
// occur in stored logs. Everything the Console shows uses the names on the right.
const THREATS = [
  'sql_injection', 'xss', 'rce', 'lfi', 'rfi', 'php', 'java', 'nodejs', 'protocol', 'injection', 'ssrf', 'session_fixation',
  'disclosure', 'reputation', 'scanner', 'data_leak', 'semantic', 'waf', 'geo_block', 'vpn_block', 'tor', 'ip_block', 'bot', 'rate_limit',
  'custom_rule', 'api_security', 'path_rule', 'conn_limit', 'body_limit', 'global_blocklist', 'threat_feed', 'temp_ban', 'browser_challenge',
  'mtls_required', 'upload', 'https_redirect', 'client_protection', 'bypass',
  'overload', 'maintenance', 'graphql', 'jwt', 'ai_crawler', 'websocket', 'app_error',
];
const OLD_NAMES = {
  geo: 'geo_block', vpn: 'vpn_block', auto_ban: 'temp_ban', threat_intel: 'threat_feed', blocklist: 'global_blocklist', ip_blocked: 'ip_block',
  path_traversal: 'lfi', 'injection-php': 'php', 'injection-java': 'java', 'injection-nodejs': 'nodejs', 'injection-generic': 'injection', generic: 'protocol',
  'multipart-header': 'protocol', 'deprecated-header': 'protocol', 'reputation-scanner': 'scanner', 'reputation-crawler': 'bot', bruteforce: 'bot',
  xxe: 'injection', 'file-upload': 'upload', 'data-leakage': 'data_leak', dlp: 'data_leak', rate_limited: 'rate_limit', body_too_large: 'body_limit',
  challenge: 'browser_challenge', bad_bot: 'bot', access_denied: 'ip_block', none: 'waf', '': 'waf',
};
// Found in what a visitor sent, by the inspection. All others are the owner's own
// rules and limits, where a rule exception would change nothing.
const ATTACKS = new Set(['sql_injection', 'xss', 'rce', 'lfi', 'rfi', 'php', 'java', 'nodejs', 'protocol', 'injection', 'ssrf', 'session_fixation',
  'disclosure', 'scanner', 'reputation', 'semantic', 'upload', 'waf']);
// What the site itself did, whoever asked: such a request is never counted as an attack.
const NO_ATTACK = new Set(['overload', 'maintenance']);
// CRS 950100, an answer with an error. The engine names an event so only when nothing else was
// found. A server that is down gives one for every ordinary visit, and nobody attacked: here such
// an event has a kind of its own, and nothing that counts attacks counts it.
const ERROR_PAGE = '950100';

const threatKey = (raw, rule) => { if (rule === ERROR_PAGE) return 'app_error'; const v = String(raw || '').toLowerCase(); return Object.hasOwn(OLD_NAMES, v) ? OLD_NAMES[v] : v; };

module.exports = { ATTACKS, ERROR_PAGE, NO_ATTACK, OLD_NAMES, THREATS, threatKey };
