'use strict';
// Days as people in the installation's time zone see them. CONSOLE_TZ, else TZ, else
// Western Indonesia Time (containers run in UTC, where a "day" would start at 07:00).
const HOUR = 3600000;
const DAY = 24 * HOUR;

function pickZone() {
  for (const z of [process.env.CONSOLE_TZ, process.env.TZ, 'Asia/Jakarta']) {
    if (!z) continue;
    try { return new Intl.DateTimeFormat('en-GB', { timeZone: z }).resolvedOptions().timeZone; } catch (_) { console.warn('[aerish-console] unknown time zone "' + z + '" ignored'); }
  }
  return 'UTC';
}
const ZONE = pickZone();
const parts = new Intl.DateTimeFormat('en-GB', { timeZone: ZONE, year: 'numeric', month: 'numeric', day: 'numeric', hour: 'numeric', minute: 'numeric', second: 'numeric', hourCycle: 'h23' });

function offset(ts) {
  const p = Object.fromEntries(parts.formatToParts(ts).map((x) => [x.type, Number(x.value)]));
  return Date.UTC(p.year, p.month - 1, p.day, p.hour, p.minute, p.second) - Math.floor(ts / 1000) * 1000;
}
// Midnight of the local day `days` after the day of ts (days may be negative).
function dayStart(ts, days = 0) {
  const local = Math.floor((ts + offset(ts)) / DAY) * DAY + days * DAY;
  const guess = local - offset(local);
  return local - offset(guess); // once more: the offset may differ at midnight itself
}
// Midnight at the start of a date such as 2026-12-31, or of the day `days` later.
function dateStart(date, days = 0) {
  const local = Date.parse(date + 'T00:00:00Z') + days * DAY;
  return local - offset(local - offset(local));
}
const localDate = (ts) => new Date(ts + offset(ts)).toISOString().slice(0, 10);
const utcDay = (ts) => new Date(ts).toISOString().slice(0, 10);
const floorHour = (ts) => Math.floor(ts / HOUR) * HOUR;

// Whole hours or local days, so that totals, charts and lists speak of the same span.
// { from, to, step } with previous = the span of the same length just before.
const RANGES = { '1h': 1, '24h': 24, '7d': 7, '30d': 30, '90d': 90 };
function rangeOf(name, now = Date.now()) {
  const n = RANGES[name];
  const to = floorHour(now) + HOUR;
  if (name.endsWith('h')) { const from = to - n * HOUR; return { from, to, step: 'hour', previous: { from: from - n * HOUR, to: from } }; }
  const from = dayStart(now, 1 - n);
  const before = dayStart(now, 1 - 2 * n);
  return { from, to, step: 'day', previous: { from: before, to: before + (to - from) } };
}
// Start of every bar of a chart over [from, to).
function buckets(from, to, step) {
  const out = [];
  if (step === 'hour') for (let t = floorHour(from); t < to; t += HOUR) out.push(t);
  else for (let i = 0, t = dayStart(from); t < to; i += 1, t = dayStart(from, i)) out.push(t);
  return out;
}

module.exports = { DAY, HOUR, RANGES, ZONE, buckets, dateStart, dayStart, floorHour, localDate, rangeOf, utcDay };
