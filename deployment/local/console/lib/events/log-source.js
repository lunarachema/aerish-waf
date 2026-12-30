'use strict';
// ---------------------------------------------------------------------------
// Events from the engine's log files.
//
// The list is read backwards from the newest line, merging one stream per kind and node,
// and stops as soon as the page is full. The cursor is the position in every stream, so
// the next page continues exactly there while new events keep arriving at the top.
// Totals come from the day summaries unless the filter needs the lines themselves.
// ---------------------------------------------------------------------------
const { blocksBackward, listLogs, openLog, parseName } = require('./files');
const { countryOf, readLine, toEvent } = require('./event');
const { matcher, needle, needsLines, sameIp } = require('./filter');
const { groupName, siteIndex } = require('./sites');
const { EVENT, HIST, PAGE, TRAFFIC, daySummary } = require('./summary');
const { ERROR_PAGE } = require('./threats');
const { DAY, HOUR, utcDay } = require('./time');
const { fail } = require('../fail');

const SLACK = 120000; // lines of several engines, or summaries of a flood, can be this much out of order
const LIST_MS = 1500; // a page that needs longer is returned as far as it got
const COUNT_MS = 1500;
const pause = () => new Promise((r) => setImmediate(r));

// ---- Reading lines, newest first ---------------------------------------------
const TIME = Buffer.from('"timestamp":"');
function timeOfLine(buf, start) {
  const i = buf.indexOf(TIME, start);
  if (i === -1 || i - start > 200) return NaN;
  const from = i + TIME.length;
  return Date.parse(buf.toString('latin1', from, buf.indexOf(34, from)));
}
// First line of the file with a time after `ts` (the lines are in order, give or take SLACK).
async function positionOf(fh, size, ts) {
  let lo = 0; let hi = size;
  const buf = Buffer.allocUnsafe(64 * 1024);
  while (hi - lo > buf.length) {
    const mid = Math.floor((lo + hi) / 2);
    const { bytesRead } = await fh.read(buf, 0, buf.length, mid);
    const start = buf.subarray(0, bytesRead).indexOf(10) + 1;
    const t = start > 0 ? timeOfLine(buf.subarray(0, bytesRead), start) : NaN;
    if (!Number.isFinite(t)) return size; // cannot tell: read from the end
    if (t > ts) hi = mid; else lo = mid;
  }
  return hi;
}

// One stream (kind and node) as events in the order of the file, newest first.
class Stream {
  constructor(key, files, f, state) {
    this.key = key; this.files = files; this.f = f; this.state = state; // files: newest first
    this.items = []; this.at = 0; this.done = false; this.resume = null; this.blocks = null; this.fh = null;
  }
  // from = { name, end } to continue a page, else the newest line in the period
  start(from) {
    this.queue = this.files.filter((x) => x.day <= utcDay(this.f.to - 1 + SLACK) && x.day >= utcDay(this.f.from - SLACK));
    if (from) {
      const i = this.queue.findIndex((x) => x.name === from.name);
      if (i === -1) { // that file was deleted meanwhile: go on with the ones before it
        const gone = parseName(from.name);
        this.queue = this.queue.filter((x) => x.day < gone.day || (x.day === gone.day && x.segment < gone.segment));
      } else { this.queue = this.queue.slice(i); this.queue[0] = { ...this.queue[0], end: Math.min(from.end, this.queue[0].size) }; }
    }
    this.resume = this.queue[0] ? { name: this.queue[0].name, end: this.queue[0].end ?? this.queue[0].size } : null;
    if (!this.queue.length) this.done = true;
  }
  head() { return this.items[this.at] || null; }
  take() { const e = this.items[this.at]; this.at += 1; this.resume = { name: e.name, end: e.start }; return e; }

  // Load the next block of matching lines; false when the stream has ended.
  async fill() {
    while (!this.done) {
      if (!this.blocks) {
        const file = this.queue.shift();
        if (!file) { this.done = true; break; }
        this.file = file; this.fh = await openLog(file.name);
        if (!this.fh) continue;
        let end = file.end ?? file.size;
        if (file.end === undefined && this.f.to + SLACK < Date.now()) end = await positionOf(this.fh, file.size, this.f.to + SLACK);
        this.blocks = blocksBackward(this.fh, end);
      }
      const { value, done } = await this.blocks.next();
      if (done) { await this.close(); this.resume = this.queue[0] ? { name: this.queue[0].name, end: this.queue[0].size } : null; continue; }
      this.read(value.buf, value.base);
      const first = timeOfLine(value.buf, 0);
      if (Number.isFinite(first) && first < this.f.from - SLACK) { await this.close(); this.queue = []; this.resume = null; }
      else if (!this.items.length) this.resume = { name: this.file.name, end: value.base };
      return true;
    }
    return false;
  }
  // Matching lines of one block, newest first.
  read(buf, base) {
    const { match } = this.state;
    this.items = []; this.at = 0;
    let pos = buf.length - 1; // position of a line end
    while (pos > 0) {
      let start;
      if (this.state.needle) {
        const hit = buf.lastIndexOf(this.state.needle, pos);
        if (hit === -1) break;
        start = buf.lastIndexOf(10, hit) + 1;
        pos = buf.indexOf(10, hit);
      } else start = buf.lastIndexOf(10, pos - 1) + 1;
      if (pos > start) {
        const e = readLine(buf.toString('utf8', start, pos), this.file.kind);
        if (!e) this.state.damaged += 1;
        else if (match(e)) this.items.push({ ...e, name: this.file.name, start: base + start, end: base + pos + 1 });
      }
      pos = start - 1;
    }
  }
  async close() { this.blocks = null; if (this.fh) { const fh = this.fh; this.fh = null; await fh.close(); } }
}

// Yields matching lines, newest first. state: { deadline, signal, cursor } in,
// { damaged, stopped, next() } out; next() = where to continue after the last yielded one.
async function* walk(f, state) {
  Object.assign(state, { match: matcher(f), needle: needle(f), damaged: 0, stopped: false });
  const kinds = f.action ? [f.action] : ['blocked', 'detected'];
  const groups = new Map();
  for (const file of listLogs().files.slice().reverse()) {
    if (!kinds.includes(file.kind)) continue;
    const key = file.kind + '/' + file.node;
    if (!groups.has(key)) groups.set(key, []);
    groups.get(key).push(file);
  }
  const streams = [...groups].sort((a, b) => (a[0] < b[0] ? -1 : 1)).map(([key, files]) => new Stream(key, files, f, state));
  for (const s of streams) {
    const from = state.cursor ? state.cursor[s.key] : undefined;
    if (state.cursor && !from) s.done = true; else s.start(from);
  }
  state.next = () => {
    const out = {};
    for (const s of streams) {
      const at = s.head() ? { name: s.head().name, end: s.head().end } : s.done ? null : s.resume;
      if (at) out[s.key] = at;
    }
    return Object.keys(out).length ? out : null;
  };
  try {
    for (;;) {
      let best = null;
      for (const s of streams) {
        while (!s.head() && await s.fill()) {
          if (state.signal && state.signal.aborted) { state.stopped = true; return; }
          if (state.deadline && Date.now() > state.deadline && !s.head()) { state.stopped = true; return; }
        }
        if (s.head() && (!best || s.head().ts > best.head().ts)) best = s;
      }
      if (!best) return;
      yield best.take();
    }
  } finally { for (const s of streams) await s.close(); }
}

// ---- Cursor -------------------------------------------------------------------
const encodeCursor = (c) => (c ? Buffer.from(JSON.stringify(Object.entries(c).map(([k, v]) => [k, v.name, v.end]))).toString('base64url') : null);
function decodeCursor(text) {
  try {
    const out = {};
    for (const [key, name, end] of JSON.parse(Buffer.from(String(text), 'base64url').toString('utf8'))) {
      const p = parseName(name);
      if (!p || key !== p.kind + '/' + p.node || !Number.isSafeInteger(end) || end < 0) throw new Error('bad');
      out[key] = { name, end };
    }
    return out;
  } catch (_) { throw fail(400, 'This page of the list is no longer valid. Start the search again.', null, { field: 'cursor', code: 'bad_cursor' }); }
}
const idOf = (e) => e.name.replace(/\.jsonl$/, '') + '~' + e.start;

// ---- What the API needs ---------------------------------------------------------
async function list(f, { limit, cursor, signal }) {
  const state = { deadline: Date.now() + LIST_MS, signal, cursor: cursor ? decodeCursor(cursor) : null };
  const { siteOf } = siteIndex();
  const events = [];
  for await (const e of walk(f, state)) {
    events.push(toEvent(idOf(e), e, siteOf));
    if (events.length === limit) break;
  }
  const next = events.length === limit || state.stopped ? state.next() : null;
  return { events, next_cursor: encodeCursor(next), truncated: state.stopped };
}

async function* each(f, { signal } = {}) {
  const { siteOf } = siteIndex();
  let n = 0;
  for await (const e of walk(f, { signal })) {
    yield toEvent(idOf(e), e, siteOf);
    if ((n += 1) % 500 === 0) await pause();
  }
}

async function get(id) {
  const m = /^([\w.-]{1,200})~(\d{1,15})$/.exec(String(id));
  const file = m && parseName(m[1] + '.jsonl');
  if (!file || file.kind === 'stats') return null;
  const fh = await openLog(file.name);
  if (!fh) return null;
  try {
    const start = Number(m[2]);
    const from = Math.max(0, start - 1); // the byte before must end a line
    for (let size = 16384; size <= 1024 * 1024 + 1; size *= 8) {
      const buf = Buffer.alloc(size);
      const { bytesRead } = await fh.read(buf, 0, size, from);
      if (start > 0 && buf[0] !== 10) return null;
      const end = buf.indexOf(10, start - from);
      if (end !== -1 && end < bytesRead) {
        const e = readLine(buf.toString('utf8', start - from, end), file.kind);
        return e && toEvent(id, e, siteIndex().siteOf);
      }
      if (bytesRead < size) return null;
    }
    return null;
  } finally { await fh.close(); }
}

const plus = (map, key, n) => map.set(key, (map.get(key) || 0) + n);
const emptyTotals = () => ({ total: 0, blocked: 0, detected: 0, hours: new Map(), threats: new Map(), sites: new Map(), rules: new Map(), ips: new Map(), countries: new Map(), ip_count: 0, partial: false });
function addTo(t, { hour, action, site, threat, rule, ip, country }, n) {
  t.total += n;
  if (action === 'blocked') t.blocked += n; else if (action === 'detected') t.detected += n;
  let h = t.hours.get(hour);
  if (!h) t.hours.set(hour, h = { blocked: 0, detected: 0 });
  if (h[action] !== undefined) h[action] += n;
  plus(t.threats, threat, n); plus(t.sites, site, n);
  if (rule) plus(t.rules, rule, n);
  if (ip) plus(t.ips, ip, n);
  if (country) plus(t.countries, country, n);
}

// Totals from the lines themselves, for filters the summaries cannot answer.
async function countLines(f, signal) {
  const t = emptyTotals();
  const state = { deadline: Date.now() + COUNT_MS, signal };
  let n = 0;
  for await (const e of walk(f, state)) {
    addTo(t, { hour: Math.floor(e.ts / HOUR) * HOUR, action: e.action, site: groupName(e.host), threat: e.threat, rule: e.rule, ip: e.ip, country: countryOf(e) }, e.repeat);
    if ((n += 1) % 1000 === 0) { await pause(); if (Date.now() > state.deadline) { t.partial = true; break; } }
  }
  if (state.stopped) t.partial = true;
  t.ip_count = t.ips.size;
  return t;
}

// Runs fn for every day summary of a period, newest day first. Days still being read for
// the first time are left out once `wait` milliseconds have passed (they are ready later).
async function eachDay(from, to, fn, wait = 3000) {
  const end = Date.now() + wait;
  let complete = true;
  for (let day = Math.floor((to - 1) / DAY) * DAY; day >= Math.floor(from / DAY) * DAY; day -= DAY) {
    const left = Math.max(1, end - Date.now());
    let timer;
    const late = new Promise((r) => { timer = setTimeout(() => r(undefined), left); });
    const s = await Promise.race([daySummary(utcDay(day)), late]);
    clearTimeout(timer);
    if (s === undefined) complete = false; else if (s) fn(s, day);
  }
  return complete;
}

// Totals of a filter: numbers, per hour, and per threat, site, rule, address and country.
// f.attacks: without the error pages of the applications (ERROR_PAGE in threats.js), for everything that counts attacks.
async function totals(f, { signal, wait } = {}) {
  if (needsLines(f)) return countLines(f, signal);
  const t = emptyTotals(); const ipFits = f.ip ? sameIp(f.ip) : null;
  const complete = await eachDay(f.from, f.to, (s, day) => {
    const { dict, cols, n } = s.events;
    const names = dict[EVENT.host].map(groupName);
    const ok = {
      hour: dict[EVENT.hour].map((h) => day + h * HOUR >= f.from && day + h * HOUR < f.to),
      action: dict[EVENT.action].map((v) => !f.action || v === f.action),
      host: names.map((v) => !f.site || v === f.site.name),
      rule: dict[EVENT.rule].map((v) => (!f.rule || v === f.rule) && !(f.attacks && v === ERROR_PAGE)),
      ip: dict[EVENT.ip].map((v) => (!ipFits || ipFits(v)) && (!f.country || s.countries[v] === f.country)),
    };
    if ((f.ip || f.country) && dict[EVENT.ip].includes('')) t.partial = true; // small senders are counted together
    const [hour, action, host, threat, rule, ip] = cols;
    for (let r = 0; r < n.length; r += 1) {
      if (!ok.hour[hour[r]] || !ok.action[action[r]] || !ok.host[host[r]] || !ok.rule[rule[r]] || !ok.ip[ip[r]]) continue;
      // Summaries of an older Console know error pages by their rule only.
      const kind = dict[EVENT.rule][rule[r]] === ERROR_PAGE ? 'app_error' : dict[EVENT.threat][threat[r]];
      if (f.threat && !f.threat.includes(kind)) continue;
      const address = dict[EVENT.ip][ip[r]];
      addTo(t, { hour: day + dict[EVENT.hour][hour[r]] * HOUR, action: dict[EVENT.action][action[r]], site: names[host[r]], threat: kind, rule: dict[EVENT.rule][rule[r]], ip: address, country: s.countries[address] }, n[r]);
    }
  }, wait);
  if (!complete) t.partial = true;
  t.ip_count = t.ips.size; // small senders of very busy days are missing here
  return t;
}

// Requests to one path of a site in a period of whole hours.
async function countPath(from, to, site, path) {
  let total = 0;
  await eachDay(from, to, (s, day) => {
    const { dict, cols, n } = s.pages;
    const p = dict[PAGE.path].indexOf(path.slice(0, 200));
    if (p === -1) return;
    for (let r = 0; r < n.length; r += 1) {
      const t = day + dict[PAGE.hour][cols[PAGE.hour][r]] * HOUR;
      if (cols[PAGE.path][r] === p && t >= from && t < to && groupName(dict[PAGE.host][cols[PAGE.host][r]]) === site) total += n[r];
    }
  });
  return total;
}

// Requests, answers and times per site and hour from the engine's own counters.
// null when the engine has written none in this period.
async function traffic(from, to, site) {
  const out = { hours: new Map(), sites: new Map(), since: null, latency: new Array(HIST).fill(0) };
  for (const k of TRAFFIC) out[k] = 0;
  await eachDay(from, to, (s, day) => {
    for (const [key, row] of Object.entries(s.traffic)) {
      const i = key.indexOf(' ');
      const hour = day + Number(key.slice(0, i)) * HOUR;
      const host = groupName(key.slice(i + 1));
      if (hour < from || hour >= to || (site && host !== site)) continue;
      TRAFFIC.forEach((k, c) => { out[k] = k === 'lat_ms_max' ? Math.max(out[k], row[c]) : out[k] + row[c]; });
      for (let c = 0; c < HIST; c += 1) out.latency[c] += row[TRAFFIC.length + c];
      plus(out.hours, hour, row[0]); plus(out.sites, host, row[0]);
      out.since = Math.min(out.since ?? Infinity, Math.max(hour, s.first_traffic || 0));
    }
  });
  return out.since === null ? null : out;
}

// { ok, reason, last_event_at }: is the log there, and when was the last event written?
function state() {
  const l = listLogs();
  const files = l.files.filter((f) => f.kind !== 'stats' && f.size > 0);
  return { ok: l.ok, reason: l.reason, empty: !l.files.length, last_event_at: files.length ? new Date(Math.max(...files.map((f) => f.mtime))).toISOString() : null };
}

module.exports = { name: 'log', countPath, each, get, list, state, totals, traffic };
