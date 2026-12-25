'use strict';
// ---------------------------------------------------------------------------
// One entry (security event or audit entry) as the text a log collector expects:
// syslog RFC 5424, CEF inside a syslog line, or JSON.
//
// Visitors choose paths and names, so every value is escaped and no control character
// gets through: otherwise one request could write a second, invented log line.
// ---------------------------------------------------------------------------
const os = require('os');
const { VERSION } = require('./version');

const LEVEL = { critical: 2, high: 3, medium: 4, low: 5 };          // syslog severity
const CEF_LEVEL = { critical: 10, high: 8, medium: 5, low: 3 };
const clean = (v) => String(v === undefined || v === null ? '' : v).replace(/[\u0000-\u001f\u007f\u0085\u2028\u2029]/g, ' ');
const word = (v, max) => String(v || '').replace(/[^\x21-\x7e]/g, '').slice(0, max) || '-';
const HOST = word(os.hostname(), 255);

// The fields of an entry by name, the same for every format. Empty ones are left out.
function fields(kind, e) {
  const f = kind === 'audit'
    ? { kind, time: e.ts, actor: e.actor, action: e.action, result: e.result, ip: e.ip, target: e.target, detail: e.detail, seq: e.seq }
    : { kind, time: e.timestamp, host: e.host, method: e.method, path: e.path, ip: e.client_ip, country: e.country, action: e.action, threat: e.threat,
      rule_id: e.rule_id, severity: e.severity, status: e.status_code, request_id: e.request_id, node: e.waf_node, repeat: e.repeat, matched_vars: e.matched_vars };
  return Object.fromEntries(Object.entries(f).filter(([, v]) => v !== undefined && v !== null && v !== ''));
}
const failed = (f) => f.kind === 'audit' && f.result !== 'ok';
function timeOf(f) { const t = Date.parse(f.time); return Number.isFinite(t) ? new Date(t).toISOString() : '-'; }
function header(f, { facility, app_name: app }) {
  const level = f.kind === 'audit' ? (failed(f) ? 4 : 5) : f.kind === 'test' ? 6 : LEVEL[String(f.severity).toLowerCase()] || 4;
  return '<' + (facility * 8 + level) + '>1 ' + timeOf(f) + ' ' + HOST + ' ' + word(app, 48) + ' ' + process.pid + ' ' + word(f.kind === 'audit' ? f.action : f.kind, 32) + ' ';
}

function rfc5424(f, conf, entry) {
  const param = (v) => clean(v).replace(/[\\\]"]/g, (c) => '\\' + c);
  return header(f, conf) + '[aerish@47111 ' + Object.entries(f).map(([k, v]) => k + '="' + param(v) + '"').join(' ') + '] ' + JSON.stringify(entry);
}

const CEF_NAMES = { host: 'dhost', method: 'requestMethod', path: 'request', ip: 'src', action: 'act', result: 'outcome', actor: 'suser', target: 'duser', detail: 'msg', request_id: 'externalId', node: 'dvchost', repeat: 'cnt' };
const CEF_LABELS = { threat: 'cs1', rule_id: 'cs2', matched_vars: 'cs3', country: 'cs4' };
function cef(f, conf) {
  const head = (v) => clean(v).replace(/[\\|]/g, (c) => '\\' + c);
  const value = (v) => clean(v).replace(/[\\=]/g, (c) => '\\' + c);
  const ext = ['rt=' + (Date.parse(f.time) || Date.now()), 'cat=' + f.kind];
  for (const [k, v] of Object.entries(f)) {
    if (CEF_NAMES[k]) ext.push(CEF_NAMES[k] + '=' + value(v));
    if (CEF_LABELS[k]) ext.push(CEF_LABELS[k] + 'Label=' + k, CEF_LABELS[k] + '=' + value(v));
    if (k === 'status') ext.push('cn1Label=status', 'cn1=' + (Number(v) || 0));
  }
  const id = f.kind === 'audit' ? f.action : f.rule_id || f.threat || f.kind;
  const name = f.kind === 'audit' ? 'Console: ' + f.action : (f.threat || f.kind) + ' ' + (f.action || '');
  const level = f.kind === 'audit' ? (failed(f) ? 5 : 2) : CEF_LEVEL[String(f.severity).toLowerCase()] || 3;
  return header(f, conf) + '- CEF:0|Aerish|WAF|' + head(VERSION) + '|' + head(id) + '|' + head(name.trim()) + '|' + level + '|' + ext.join(' ');
}

function format(kind, entry, conf) {
  const f = fields(kind, entry);
  if (conf.format === 'json') return JSON.stringify({ kind, ...entry });
  return conf.format === 'cef' ? cef(f, conf) : rfc5424(f, conf, entry);
}

module.exports = { format };
