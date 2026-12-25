'use strict';
// ---------------------------------------------------------------------------
// Per-day summaries of the engine's log files, so that totals over a month never read a
// month of logs. One file per UTC day in <data>/event-summary/. Each remembers how far
// every log file was read; only what was added since is read again.
//
// A summary holds client addresses only as long as the log itself exists. When the
// engine has deleted a day (retention), addresses and paths are removed here too and
// only the numbers stay, for reports about earlier periods.
// ---------------------------------------------------------------------------
const fs = require('fs');
const path = require('path');
const { STORE } = require('../config');
const { blocksForward, listLogs, openLog } = require('./files');
const { countryOf, readLine } = require('./event');
const { Table } = require('./table');
const { utcDay } = require('./time');

const DIR = path.join(path.dirname(STORE), 'event-summary');
const VERSION = 1;
const KEEP_DAYS = 400;
const LIVE_ROWS = 10000;  // rows per day while it is being filled (shrunk at twice this)
const DAY_ROWS = 5000;    // rows of a finished day
const DAYS_IN_MEMORY = 62; // a 30-day view compares with the 30 days before
const EVENT = { hour: 0, action: 1, host: 2, threat: 3, rule: 4, ip: 5 };
const PAGE = { hour: 0, action: 1, host: 2, path: 3 };
// Counters of one site in one hour, in the order they are stored.
const TRAFFIC = ['requests', 'blocked', 'detected', 'challenged', 's2xx', 's3xx', 's4xx', 's5xx', 'bytes_in', 'bytes_out', 'lat_ms_sum', 'up_ms_sum', 'lat_ms_max'];
const HIST = 10;

const memory = new Map(); // day -> summary; the oldest day is dropped first
const busy = new Map();   // day -> running update
let saveError = '';

function emptyDay(day) { return { day, files: {}, damaged: 0, last: 0, first_traffic: null, events: new Table(6), pages: new Table(4), countries: {}, traffic: {} }; }
const fileOf = (day) => path.join(DIR, day + '.json');

async function load(day) {
  try {
    const o = JSON.parse(await fs.promises.readFile(fileOf(day), 'utf8'));
    if (o.version !== VERSION || o.day !== day) return null;
    return { ...o, events: Table.from(o.events, 6), pages: Table.from(o.pages, 4) };
  } catch (_) { return null; } // missing or damaged: built again from the log
}
async function save(s) {
  const tmp = fileOf(s.day) + '.' + process.pid + '.tmp';
  try {
    await fs.promises.mkdir(DIR, { recursive: true, mode: 0o700 });
    await fs.promises.writeFile(tmp, JSON.stringify({ version: VERSION, ...s, saved: undefined }), { mode: 0o600 });
    await fs.promises.rename(tmp, fileOf(s.day));
    s.saved = Date.now(); saveError = '';
  } catch (e) {
    fs.promises.rm(tmp, { force: true }).catch(() => {});
    if (saveError !== e.message) console.warn('[aerish-console] event summaries are kept in memory only: ' + e.message);
    saveError = e.message;
  }
}
function remember(s) {
  memory.set(s.day, s);
  while (memory.size > DAYS_IN_MEMORY) memory.delete([...memory.keys()].sort()[0]);
  return s;
}

function addEvent(s, line, kind) {
  const e = readLine(line, kind);
  if (!e) { s.damaged += 1; return; }
  const hour = new Date(e.ts).getUTCHours();
  s.last = Math.max(s.last, e.ts);
  s.events.add([hour, e.action, e.host, e.threat, e.rule, e.ip], e.repeat);
  s.pages.add([hour, e.action, e.host, e.path.slice(0, 200)], e.repeat);
  if (e.ip && s.countries[e.ip] === undefined) s.countries[e.ip] = countryOf(e);
}
function addTraffic(s, line) {
  let o; try { o = JSON.parse(line); } catch (_) { s.damaged += 1; return; }
  const ts = Date.parse(o && o.t);
  if (!Number.isFinite(ts)) { s.damaged += 1; return; }
  const hour = new Date(ts).getUTCHours();
  if (s.first_traffic === null || ts < s.first_traffic) s.first_traffic = ts;
  const row = s.traffic[hour + ' ' + (o.host || '')] || (s.traffic[hour + ' ' + (o.host || '')] = new Array(TRAFFIC.length + HIST).fill(0));
  TRAFFIC.forEach((k, i) => { const v = Number(o[k]) || 0; row[i] = k === 'lat_ms_max' ? Math.max(row[i], v) : row[i] + v; });
  for (let i = 0; i < HIST; i += 1) row[TRAFFIC.length + i] += Number(o.lat_hist && o.lat_hist[i]) || 0;
}

async function readNew(s, f) {
  const fh = await openLog(f.name);
  if (!fh) return;
  try {
    const start = s.files[f.name] ? s.files[f.name][0] : 0;
    for await (const { buf, next } of blocksForward(fh, start)) {
      let from = 0;
      for (let i = buf.indexOf(10); i !== -1; i = buf.indexOf(10, from)) {
        if (i > from) { const line = buf.toString('utf8', from, i); if (f.kind === 'stats') addTraffic(s, line); else addEvent(s, line, f.kind); }
        from = i + 1;
      }
      s.files[f.name] = [next, f.ino];
      if (s.events.size > 2 * LIVE_ROWS) s.events.shrink(EVENT.ip, LIVE_ROWS);
      if (s.pages.size > 2 * LIVE_ROWS) s.pages.shrink(PAGE.path, LIVE_ROWS);
    }
  } finally { await fh.close(); }
}

// Forget addresses that no longer appear in any row.
function tidy(s) {
  const used = new Set(s.events.dict[EVENT.ip]);
  for (const ip of Object.keys(s.countries)) if (!used.has(ip)) delete s.countries[ip];
}

async function update(day, files) {
  let s = memory.get(day) || await load(day);
  // A file that became shorter or was replaced: count the day again.
  if (s && files.some((f) => s.files[f.name] && (s.files[f.name][0] > f.size || s.files[f.name][1] !== f.ino))) s = null;
  if (!s) { if (!files.length) return null; s = emptyDay(day); }
  const more = files.filter((f) => !s.files[f.name] || s.files[f.name][0] < f.size);
  if (more.length) {
    const before = JSON.stringify(s.files);
    for (const f of more) await readNew(s, f);
    if (JSON.stringify(s.files) !== before) {
      const past = day < utcDay(Date.now());
      if (past) { s.events.shrink(EVENT.ip, DAY_ROWS).finish(); s.pages.shrink(PAGE.path, DAY_ROWS).finish(); }
      tidy(s);
      if (past || !s.saved || Date.now() - s.saved > 60000) await save(s);
    }
  } else if (!files.length && !s.archived && listLogs().files.length) { // not when the whole folder is away
    s.events.merge(EVENT.ip, Infinity).finish(); s.pages.merge(PAGE.path, Infinity).finish(); s.countries = {}; s.archived = true;
    await save(s);
  }
  return remember(s);
}

// The summary of one UTC day, brought up to date; null when nothing is known about it.
function daySummary(day) {
  if (!busy.has(day)) {
    const files = listLogs().files.filter((f) => f.day === day);
    busy.set(day, update(day, files).finally(() => busy.delete(day)));
  }
  return busy.get(day);
}

// Days that can have a summary, oldest first.
function knownDays() {
  const days = new Set(listLogs().files.map((f) => f.day));
  try { for (const f of fs.readdirSync(DIR)) if (/^\d{4}-\d{2}-\d{2}\.json$/.test(f)) days.add(f.slice(0, 10)); } catch (_) { /* none yet */ }
  return [...days].sort();
}
// Background work: bring every day up to date, newest first, and delete very old ones.
const settled = new Map(); // past day -> its files and sizes when it was last checked
async function refreshAll() {
  if (!listLogs().ok) return;
  const oldest = utcDay(Date.now() - KEEP_DAYS * 86400000);
  for (const day of knownDays().reverse()) {
    if (day < oldest) { memory.delete(day); await fs.promises.rm(fileOf(day), { force: true }); continue; }
    const state = listLogs().files.filter((f) => f.day === day).map((f) => f.name + ':' + f.size).join();
    if (settled.get(day) === state) continue;
    await daySummary(day);
    if (day < utcDay(Date.now())) settled.set(day, state);
  }
}

module.exports = { DIR, EVENT, HIST, PAGE, TRAFFIC, daySummary, knownDays, refreshAll };
