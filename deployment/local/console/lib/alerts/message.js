'use strict';
// Turns one or several alerts into a finished message: subject, plain text, HTML and the
// JSON for webhooks. Language and time zone come from the alert settings.
const os = require('os');
const i18n = require('../i18n');
const { getSettings } = require('../settings');
const { VERSION } = require('../version');
const { EVENTS, TEST } = require('./events');

const SEVERITY = { critical: 'Critical', warning: 'Warning', info: 'Information', solved: 'Solved', test: 'Test' };
const MAX_PARTS = 20; // alerts written out in one message
const RANK = { critical: 3, warning: 2, info: 1 };
const COLOR = { Critical: '#b3261e', Warning: '#9a5b00', Information: '#2f5fd0', Solved: '#1a7f4b', Test: '#2f5fd0' };

function orgName() { try { return String(getSettings().org_name || '').trim(); } catch (_) { return ''; } }
// Containers usually run in UTC, which nobody reads at night: then use Jakarta time.
function timeZone(cfg) {
  const own = Intl.DateTimeFormat().resolvedOptions().timeZone;
  return cfg.timezone || (own && !/^(Etc\/)?(UTC|GMT|UCT|Zulu)$/.test(own) ? own : 'Asia/Jakarta');
}
const language = (cfg) => (i18n.LANGS.includes(cfg.language) ? cfg.language : i18n.DEFAULT_LANG);
function formatTime(at, cfg) {
  return new Intl.DateTimeFormat(language(cfg) === 'id' ? 'id-ID' : 'en-GB', { timeZone: timeZone(cfg), day: 'numeric', month: 'short', year: 'numeric', hour: '2-digit', minute: '2-digit', timeZoneName: 'short' }).format(new Date(at));
}
const ISO = /^\d{4}-\d\d-\d\dT[\d:.]+(Z|[+-]\d\d:\d\d)$/;

// { event, state, severity, title, text, facts: [[name, value]], link } in the chosen language.
function describe(item, cfg) {
  const lang = language(cfg);
  const def = EVENTS[item.event] || TEST;
  const p = item.payload || {};
  const say = (pair) => (pair ? i18n.t(lang, pair[0], pair[1]) : '');
  const solved = item.state === 'solved';
  const path = def.link(p);
  return {
    event: item.event, state: item.state, severity: item.severity, key: item.key, at: item.at,
    label: SEVERITY[solved ? 'solved' : item.event === 'test' ? 'test' : item.severity],
    title: say(solved ? def.done(p) : def.title(p)), text: solved ? '' : say(def.text(p)),
    facts: solved ? [] : def.facts(p).map(([name, value]) => [i18n.t(lang, name), typeof value === 'string' && ISO.test(value) ? formatTime(value, cfg) : i18n.t(lang, String(value))]),
    path, link: cfg.console_url ? cfg.console_url + path : '',
  };
}

function htmlOf(parts, m, lang) {
  const e = i18n.esc;
  const block = (d) => '<tr><td style="padding:16px 20px;border-top:1px solid #e3e6eb">'
    + '<div style="font-size:12px;font-weight:600;color:' + COLOR[d.label] + '">' + e(i18n.t(lang, d.label)) + '</div>'
    + '<div style="font-size:17px;font-weight:600;margin:4px 0">' + e(d.title) + '</div>'
    + (d.text ? '<div style="margin:6px 0 10px">' + e(d.text) + '</div>' : '')
    + (d.facts.length ? '<table style="font-size:13px;border-collapse:collapse">' + d.facts.map(([k, v]) => '<tr><td style="color:#5b6472;padding:2px 14px 2px 0;vertical-align:top">' + e(k) + '</td><td style="padding:2px 0">' + e(v) + '</td></tr>').join('') + '</table>' : '')
    + (d.link ? '<div style="margin-top:12px"><a href="' + e(d.link) + '" style="color:#2f5fd0">' + e(m.linkText) + '</a></div>' : '') + '</td></tr>';
  return '<!DOCTYPE html><html lang="' + lang + '"><body style="margin:0;background:#f4f5f7;padding:24px 12px;font-family:Arial,Helvetica,sans-serif;font-size:14px;line-height:1.5;color:#1c2330">'
    + '<table role="presentation" align="center" style="max-width:600px;width:100%;background:#ffffff;border:1px solid #e3e6eb;border-radius:8px;border-collapse:separate">'
    + '<tr><td style="padding:14px 20px;font-weight:600">' + e(m.sender) + '</td></tr>' + parts.map(block).join('')
    + (m.hidden ? '<tr><td style="padding:14px 20px">' + e(m.hidden) + '</td></tr>' : '')
    + '<tr><td style="padding:14px 20px;border-top:1px solid #e3e6eb;font-size:12px;color:#5b6472">' + e(m.footer) + '</td></tr></table></body></html>';
}

// items: [{ event, key, state, severity, payload, at }], at least one.
function compose(items, cfg) {
  const lang = language(cfg);
  const parts = items.map((i) => describe(i, cfg)).sort((a, b) => (a.state === 'solved') - (b.state === 'solved') || (RANK[b.severity] || 0) - (RANK[a.severity] || 0));
  const first = parts[0];
  const org = orgName();
  const sender = 'Aerish WAF' + (org ? ', ' + org : '');
  const one = parts.length === 1;
  const subject = '[Aerish WAF] ' + i18n.t(lang, first.label) + ': ' + (one ? first.title : i18n.t(lang, '{title} and {count} more', { title: first.title, count: parts.length - 1 }));
  const at = Math.max(...items.map((i) => Date.parse(i.at) || 0)) || Date.now();
  const footer = i18n.t(lang, 'Sent by {sender} ({host}) on {time}', { sender, host: os.hostname(), time: formatTime(at, cfg) });
  const link = one ? first.link : (cfg.console_url ? cfg.console_url + '/' : '');
  const linkText = i18n.t(lang, 'Open in the Console');
  const facts = (d) => d.facts.map(([k, v]) => k + ': ' + v);
  const shown = parts.slice(0, MAX_PARTS);
  const more = parts.length - shown.length;
  const hidden = more ? i18n.t(lang, '{count} more alerts are listed in the Console.', { count: more }) : '';
  const body = one ? [first.text, ...facts(first), '', link]
    : [...shown.flatMap((d) => ['', i18n.t(lang, d.label) + ': ' + d.title, d.text, ...facts(d), d.link].filter((l, i) => l || i === 0)), '', hidden];
  const text = [subject, ...body, footer].filter((l, i, all) => l || (i > 0 && all[i - 1])).join('\n');
  const data = (d, i) => ({ event: d.event, state: d.state, severity: d.severity, key: d.key, title: d.title, text: d.text, link: d.link, at: d.at, data: i.payload || {} });
  const source = (d) => items.find((i) => i.event === d.event && i.key === d.key && i.state === d.state);
  const list = shown.map((d) => data(d, source(d)));
  const m = { subject, title: first.title, text, link, linkText, severity: first.state === 'solved' ? 'info' : first.severity, sender, footer, hidden };
  m.html = htmlOf(shown, m, lang);
  // The top level describes the most important alert and keeps the names used before
  // version 2 (event, subject, text, host, ts and the event's own values).
  m.payload = {
    ...source(first).payload, event: first.event, state: first.state, severity: first.severity, key: first.key, title: first.title, subject, text,
    link, host: os.hostname(), ts: new Date(at).toISOString(), product: 'Aerish WAF', version: VERSION, organization: org, items: list,
  };
  return m;
}

module.exports = { compose, timeZone };
