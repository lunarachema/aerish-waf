// What the traffic page and the wall screen share: asking for the numbers, and turning a
// point in time into a label that fits the period.
import { api, fmtDateTime, lang, t } from './ui.js';
import { countryName, threatName } from './labels.js';

export const BASE = '/monitoring/api/';
const locale = lang === 'id' ? 'id-ID' : 'en-GB';
const clock = new Intl.DateTimeFormat(locale, { hour: '2-digit', minute: '2-digit', hourCycle: 'h23' });
const day = new Intl.DateTimeFormat(locale, { day: 'numeric', month: 'short' });

export const points = (d) => d.trend.map((p) => ({ ...p, label: (d.bucket_seconds < 21600 ? clock : day).format(new Date(p.t)), title: d.bucket_seconds < 86400 ? fmtDateTime(p.t) : day.format(new Date(p.t)) }));
export const attacks = (r) => (r.blocked || 0) + (r.detected || 0);
export const place = (code) => countryName(code) || t('Unknown place');
// One line per attack, although the WAF may use two keys for the same thing.
export function byName(rows) {
  const m = new Map();
  for (const r of rows) { const n = threatName(r.threat); const x = m.get(n) || { name: n, keys: [], value: 0 }; x.keys.push(r.threat); x.value += r.requests; m.set(n, x); }
  return [...m.values()].sort((a, b) => b.value - a.value);
}
// Slow answers must not pile up or overwrite newer ones: a new question cancels the old one.
export function latest() {
  let ctl = null;
  return async (path, options = {}) => {
    if (ctl) ctl.abort();
    const mine = ctl = new AbortController(); const timer = setTimeout(() => mine.abort(new DOMException('late', 'TimeoutError')), 15000);
    try { return await api(BASE + path, { ...options, signal: mine.signal }); } finally { clearTimeout(timer); }
  };
}
