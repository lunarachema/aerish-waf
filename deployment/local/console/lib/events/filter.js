'use strict';
// What a person asked to see, checked and in one form for every place that searches.
const net = require('net');
const { fail } = require('../fail');
const { ipMatcher } = require('../client-address');
const { normalizeIpOrCidr } = require('../net');
const { countryOf } = require('./event');
const { findSite, groupName } = require('./sites');
const { threatKey } = require('./threats');
const { DAY, HOUR, RANGES, dateStart, rangeOf } = require('./time');

const ACTIONS = ['blocked', 'detected', 'challenged', 'allowed', 'redirect', 'maintenance'];
const MAX_SPAN = 366 * DAY;
const bad = (field, sentence) => { throw fail(400, sentence, null, { field }); };

// A date alone means the whole day of the people here: from its start, to its end.
function timeOf(value, field) {
  const v = String(value);
  if (/^\d{4}-\d{2}-\d{2}$/.test(v) && Number.isFinite(Date.parse(v))) return dateStart(v, field === 'to' ? 1 : 0);
  const ts = /^\d{12,14}$/.test(v) ? Number(v) : /^\d{4}-\d{2}-\d{2}/.test(v) ? Date.parse(v) : NaN;
  if (!Number.isFinite(ts)) bad(field, 'Enter a date and time, for example 2026-12-31T08:00:00Z.');
  return ts;
}
// { from, to, step, previous } from ?range= or ?from=&to=.
function parseSpan(params, fallback) {
  const from = params.get('from'); const to = params.get('to');
  if (!from && !to) {
    const range = params.get('range') || fallback;
    if (!Object.hasOwn(RANGES, range)) bad('range', 'Choose a period from the list.');
    return { range, ...rangeOf(range) };
  }
  const end = to ? timeOf(to, 'to') : Date.now();
  const start = from ? timeOf(from, 'from') : end - DAY;
  if (start >= end) bad('from', 'The start must be before the end.');
  if (end - start > MAX_SPAN) bad('from', 'Choose a period of at most one year.');
  return { range: null, from: start, to: end, step: end - start <= 2 * DAY ? 'hour' : 'day', previous: { from: start - (end - start), to: start } };
}

function parseFilter(params, fallback = '24h') {
  const get = (k) => String(params.get(k) || '').trim();
  const f = { ...parseSpan(params, fallback), site: null, action: '', threat: null, rule: '', ip: '', country: '', method: '', q: '' };
  if (get('site')) f.site = findSite(get('site'));
  if (get('action')) { f.action = get('action'); if (!ACTIONS.includes(f.action)) bad('action', 'Choose a result from the list.'); }
  // Several kinds that share one name on the page come together: threat=ip_block,global_blocklist
  if (get('threat')) { f.threat = [...new Set(get('threat').split(',').map(threatKey))]; if (f.threat.length > 40 || f.threat.some((t) => !/^[a-z0-9_-]{1,40}$/.test(t))) bad('threat', 'Choose a kind of event from the list.'); }
  if (get('rule')) { f.rule = get('rule'); if (!/^[\w:.-]{1,80}$/.test(f.rule)) bad('rule', 'Enter a rule number, for example 942100.'); }
  if (get('ip')) { f.ip = shortIp(normalizeIpOrCidr(get('ip'))); if (!f.ip) bad('ip', 'Enter an IP address or a range such as 203.0.113.0/24.'); }
  if (get('country')) { f.country = get('country').toUpperCase(); if (!/^[A-Z]{2}$/.test(f.country)) bad('country', 'Choose a country from the list.'); }
  if (get('method')) { f.method = get('method').toUpperCase(); if (!/^[A-Z]{1,20}$/.test(f.method)) bad('method', 'Choose a request method such as GET or POST.'); }
  if (get('q')) { f.q = get('q'); if (f.q.length > 200) bad('q', 'Search for at most 200 characters.'); }
  // An address typed into the search box is a search for that address.
  if (net.isIP(f.q) && !f.ip) { f.ip = shortIp(f.q); f.q = ''; }
  return f;
}

// The short form of an IPv6 address, as the engine writes it.
const shortIp = (ip) => { if (net.isIP(ip.split('/')[0]) !== 6) return ip; const [a, bits] = ip.split('/'); return new URL('http://[' + a.split('%')[0] + ']').hostname.slice(1, -1) + (bits ? '/' + bits : ''); };
// Made once per search: a range is compared with thousands of addresses.
const sameIp = (filter) => { const inRange = filter.includes('/') ? ipMatcher([filter]) : () => false; return (ip) => ip === filter || inRange(ip); };

// (event as read by readLine) -> does it belong to the answer?
function matcher(f) {
  const q = f.q.toLowerCase(); const ipFits = f.ip ? sameIp(f.ip) : null;
  const hosts = new Map(); // host -> yes or no; the same few names come thousands of times
  const siteFits = (host) => {
    if (!hosts.has(host)) { if (hosts.size > 10000) hosts.clear(); hosts.set(host, groupName(host) === f.site.name); }
    return hosts.get(host);
  };
  return (e) => e.ts >= f.from && e.ts < f.to
    && (!f.attacks || e.threat !== 'app_error') && (!f.action || e.action === f.action) && (!f.threat || f.threat.includes(e.threat)) && (!f.rule || e.rule === f.rule)
    && (!f.method || e.method === f.method) && (!ipFits || ipFits(e.ip)) && (!f.site || siteFits(e.host))
    && (!q || e.path.toLowerCase().includes(q) || e.ip.includes(q) || e.request_id.toLowerCase().includes(q))
    && (!f.country || countryOf(e) === f.country);
}
// Can hourly totals answer this, or do the lines have to be read?
const inWholeHours = (f) => f.from % HOUR === 0 && f.to % HOUR === 0;
const needsLines = (f) => !!(f.q || f.method) || !inWholeHours(f);

// Bytes that every matching line contains, to skip all others without looking inside.
// null when nothing that certain can be said.
function needle(f) {
  const q = f.q.toLowerCase();
  if (/^[0-9a-f]{16}$/.test(q)) return Buffer.from(q); // a reference number; always lower case in the log
  if (f.ip && !f.ip.includes('/')) return Buffer.from('"' + f.ip + '"');
  if (f.rule) return Buffer.from('"' + f.rule + '"');
  if (/^[0-9.:]{2,}$/.test(q)) return Buffer.from(q);
  if (f.method) return Buffer.from('"' + f.method + '"');
  return null;
}

module.exports = { inWholeHours, matcher, needle, needsLines, parseFilter, parseSpan, sameIp };
