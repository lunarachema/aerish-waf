'use strict';
// One log line -> one event in the shape of the HTTP API (contract §7). Older lines miss
// fields; a missing country is looked up here.
const geoip = require('../../geoip');
const { threatKey } = require('./threats');
const { ruleTitle } = require('./rules');

const text = (v, max = 300) => (v === undefined || v === null ? '' : String(v)).slice(0, max);
const DLP_NAMES = { nik: 'ID card numbers (NIK)', credit_card: 'Card numbers', email: 'E-mail addresses', phone_id: 'Phone numbers' };

// "942100 ARGS:q; 942133; 942190 ARGS:q" or "dlp:nik x3; dlp:email x1". A rule that counted
// something, instead of finding it in one place, stands there without a place.
function matchedList(vars) {
  const out = [];
  for (const part of text(vars, 8000).split(/; (?=\d{3,9}(?: |;|$)|dlp:)/)) {
    const m = /^(\d{3,9}|dlp:\S+)(?: ([\s\S]+))?$/.exec(part.trim());
    if (!m) continue;
    const dlp = m[1].startsWith('dlp:');
    out.push({ rule_id: m[1], rule_title: dlp ? DLP_NAMES[m[1].slice(4)] || m[1].slice(4) : ruleTitle(m[1]), variable: dlp ? '' : text(m[2], 200), ...(dlp && /^x\d+$/.test(m[2] || '') ? { count: Number(m[2].slice(1)) } : {}) });
    if (out.length === 60) break;
  }
  return out;
}

function parseLine(line) {
  try { return JSON.parse(line); } catch (_) { /* below */ }
  // A write that was cut off (power loss, full disk) leaves half a line, and the next
  // event is appended to it. That second event is still good.
  const again = line.lastIndexOf('{"timestamp":');
  if (again <= 0) return null;
  try { return JSON.parse(line.slice(again)); } catch (_) { return null; }
}

// Only what filters, order and totals need. null = the line cannot be used.
// repeat: how many identical requests the line stands for (floods are summarised).
function readLine(line, kind) {
  const o = parseLine(line);
  const ts = o && typeof o === 'object' ? Date.parse(o.timestamp) : NaN;
  if (!Number.isFinite(ts)) return null;
  return {
    raw: o, ts, action: text(o.action, 20) || kind, host: text(o.host, 253).toLowerCase(), threat: threatKey(o.threat, text(o.rule_id, 80)), rule: text(o.rule_id, 80),
    ip: text(o.client_ip, 64), path: text(o.path, 2048), method: text(o.method, 20).toUpperCase(), request_id: text(o.request_id, 64), repeat: Math.max(1, Math.floor(Number(o.repeat)) || 1),
  };
}
// Engines before 24 December 2026 also wrote a country for private addresses.
const countryOf = (e) => (geoip.isPrivate(e.ip) ? '' : /^[A-Z]{2}$/.test(e.raw.country || '') ? e.raw.country : e.raw.country === undefined ? geoip.countryOf(e.ip) : '');

function toEvent(id, e, siteOf) {
  const site = siteOf(e.host);
  const o = e.raw;
  return {
    id, ts: new Date(e.ts).toISOString(), host: e.host, site_id: site ? site.id : null, method: e.method, path: e.path, ip: e.ip, country: countryOf(e),
    action: e.action, threat: e.threat, rule_id: e.rule, rule_title: ruleTitle(e.rule), severity: text(o.severity, 20).toLowerCase(), status: Number(o.status_code) || 0,
    node: text(o.waf_node, 100), request_id: e.request_id, matched: matchedList(o.matched_vars), repeat: e.repeat, detail: text(o.detail, 300),
  };
}

module.exports = { countryOf, matchedList, readLine, toEvent };
