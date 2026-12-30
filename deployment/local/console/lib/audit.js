'use strict';
// ---------------------------------------------------------------------------
// Audit trail: who did what, when and from where.
//
//   audit.log                    current file, one JSON object per line
//   audit-<date>-<seq>.log       older files; a new one starts at AUDIT_MAX_BYTES and
//                                every month, and is kept AUDIT_RETENTION_DAYS
//   audit-anchor.json            number and hash of the newest and the oldest entry, signed
//
// Every entry holds the hash of the one before it, so a changed or missing entry shows.
// The anchor shows that the newest or the oldest entries were cut off. Its signature uses
// CONSOLE_SECRET, which is not in the data folder. Limit: somebody who has the data
// folder AND that secret can write a new history. Forward the trail to another server
// (forwarding settings) when that matters.
//
// People without a session can cause entries too. Those are limited: after a few of the
// same kind only a count is kept, so nobody can fill the disk or bury other entries.
// ---------------------------------------------------------------------------
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const { AUDIT_LOG, AUDIT_MAX_BYTES, AUDIT_RETENTION_DAYS, CONSOLE_SECRET } = require('./config');
const { clientIp } = require('./client-address');
const { safeEq } = require('./http');
const { readJson, writeJson } = require('./json-store');

const DIR = path.dirname(AUDIT_LOG);
const ANCHOR = path.join(DIR, 'audit-anchor.json');
const DAY = 24 * 60 * 60 * 1000;
const cut = (v, max) => (v === null || v === undefined ? null : String(v).slice(0, max));

// The order of the fields is part of the hash: never change it.
const hashOf = (e) => crypto.createHash('sha256').update(JSON.stringify({ seq: e.seq, ts: e.ts, actor: e.actor, action: e.action, result: e.result, ip: e.ip, target: e.target, detail: e.detail, prev: e.prev })).digest('hex');
const sign = (a) => crypto.createHmac('sha256', CONSOLE_SECRET).update('audit-anchor|' + JSON.stringify([a.first_seq, a.first_prev, a.seq, a.hash])).digest('hex');

// ---- Files ------------------------------------------------------------------
// Oldest first. "audit.log.1" was the only archive of earlier versions.
function files() {
  const archives = fs.readdirSync(DIR).filter((f) => /^audit-\d{8}T\d{6}-\d+\.log$/.test(f)).sort((a, b) => Number(a.match(/-(\d+)\.log$/)[1]) - Number(b.match(/-(\d+)\.log$/)[1]));
  return [AUDIT_LOG + '.1', ...archives.map((f) => path.join(DIR, f)), AUDIT_LOG].filter((f) => fs.existsSync(f));
}
const parse = (line) => { try { return JSON.parse(line); } catch (_) { return null; } };
const linesOf = (text) => text.split('\n').filter(Boolean);
function lastEntry() {
  for (const f of files().reverse()) {
    const list = linesOf(fs.readFileSync(f, 'utf8'));
    for (let i = list.length - 1; i >= 0; i -= 1) { const e = parse(list[i]); if (e && e.hash) return e; }
  }
  return null;
}
function firstEntry() {
  for (const f of files()) for (const line of linesOf(fs.readFileSync(f, 'utf8'))) { const e = parse(line); if (e && e.hash) return e; }
  return null;
}

// The entries after number seq when they continue the chain from there, or null.
function continuing(seq, hash) {
  let list = [];
  for (const f of files().reverse()) {
    const all = linesOf(fs.readFileSync(f, 'utf8')).map(parse).filter((e) => e && e.hash);
    list = all.filter((e) => !(e.seq <= seq)).concat(list);
    if (all.length && all[0].seq <= seq) break;
  }
  for (const e of list) {
    if (e.seq !== seq + 1 || e.prev !== hash || hashOf(e) !== e.hash) return null;
    seq = e.seq; hash = e.hash;
  }
  return list;
}

// ---- Writing ----------------------------------------------------------------
let head = null; // the anchor: { first_seq, first_prev, seq, hash, mac }
let month = '';
function start() {
  cutHalfLine();
  const saved = readJson(ANCHOR, null);
  const last = lastEntry(); const first = firstEntry();
  const found = { first_seq: first ? first.seq : 1, first_prev: first ? first.prev : 'GENESIS', seq: last ? Number(last.seq) || 0 : 0, hash: last ? last.hash : 'GENESIS' };
  head = saved || found;
  // The process may have stopped between writing an entry and the anchor, or the disk was so full
  // that only the entries found room.
  const from = saved ? saved.seq + 1 : 0;
  const more = saved && found.seq >= from ? continuing(saved.seq, saved.hash) : null;
  if (more && more.length) Object.assign(head, { seq: found.seq, hash: found.hash });
  // Entries are missing: go on after the anchor, so the gap stays visible for ever.
  else if (saved && found.seq !== saved.seq) console.error('[aerish-console] The newest audit entries are missing. Check the audit trail.');
  try { month = fs.statSync(AUDIT_LOG).mtime.toISOString().slice(0, 7); } catch (_) { month = ''; }
  // Normal once, after an update from a version without the control record. Any later
  // entry like this means that somebody removed the record.
  if (!saved && last) write({ actor: 'system', action: 'audit.anchor_new', result: 'ok', ip: null, target: null, detail: 'the control record was missing and starts again here' });
  // Somebody without the signing key could have added them while the Console did not run.
  if (more && more.length > 1) write({ actor: 'system', action: 'audit.anchor_behind', result: 'ok', ip: null, target: null, detail: 'the control record could not be saved for entries ' + from + ' to ' + found.seq });
}
// A line whose end is missing was being written when the disk was full or the power went. The
// next entry would go on in the same line, and both would be lost.
function cutHalfLine() {
  let text; try { text = fs.readFileSync(AUDIT_LOG); } catch (_) { return; }
  const end = text.lastIndexOf(10) + 1;
  if (end < text.length && !parse(text.toString('utf8', end))) fs.truncateSync(AUDIT_LOG, end);
}
function saveAnchor() { head.mac = sign(head); writeJson(ANCHOR, head, { secret: true }); }

function rotate(now) {
  let st; try { st = fs.statSync(AUDIT_LOG); } catch (_) { month = now.slice(0, 7); return; }
  if (st.size < AUDIT_MAX_BYTES && month === now.slice(0, 7)) return;
  if (st.size) fs.renameSync(AUDIT_LOG, path.join(DIR, 'audit-' + now.replace(/[-:]/g, '').slice(0, 15) + '-' + head.seq + '.log'));
  month = now.slice(0, 7);
  removeOld();
}
// Deleting by age moves the start of the chain, and the anchor records the new start.
function removeOld() {
  if (!AUDIT_RETENTION_DAYS) return;
  let removed = 0;
  for (const f of files()) {
    if (f === AUDIT_LOG || Date.now() - fs.statSync(f).mtimeMs < AUDIT_RETENTION_DAYS * DAY) break;
    fs.unlinkSync(f); removed += 1;
  }
  if (!removed) return;
  const first = firstEntry();
  Object.assign(head, first ? { first_seq: first.seq, first_prev: first.prev } : { first_seq: head.seq + 1, first_prev: head.hash });
}

// On disk before the anchor is: after a power cut the anchor must never be ahead.
function append(line) {
  const fd = fs.openSync(AUDIT_LOG, 'a', 0o600); const before = fs.fstatSync(fd).size; const data = Buffer.from(line);
  try {
    if (fs.writeSync(fd, data) !== data.length) throw new Error('no space left for the whole entry');
    fs.fsyncSync(fd);
  } catch (e) {
    try { fs.ftruncateSync(fd, before); } catch (_) { /* start() cuts it */ }
    throw e;
  } finally { fs.closeSync(fd); }
}

const listeners = [];
// fn(entry) after every entry, for forwarding. Must not throw or wait.
const onAudit = (fn) => { listeners.push(fn); };

function write(fields) {
  try {
    if (!head) start();
    const ts = new Date().toISOString();
    rotate(ts);
    const e = { seq: head.seq + 1, ts, ...fields, prev: head.hash };
    e.hash = hashOf(e);
    append(JSON.stringify(e) + '\n');
    head.seq = e.seq; head.hash = e.hash;
    saveAnchor();
    for (const fn of listeners) { try { fn(e); } catch (_) { /* forwarding reports its own problems */ } }
  } catch (err) { console.error('[aerish-console] The audit trail cannot be written: ' + err.message); }
}

// ---- Entries by people without a session ------------------------------------
const WINDOW = 10 * 60 * 1000;
const SAME = 5;        // of one kind from one address in one window
const TOGETHER = 60;   // of all kinds and addresses in one window
let calm = { since: 0, total: 0, kinds: new Map() };
let calmTimer = null;
function summarise() {
  clearTimeout(calmTimer); calmTimer = null;
  const left = [...calm.kinds.values()].filter((k) => k.more);
  calm = { since: 0, total: 0, kinds: new Map() };
  for (const k of left) write({ actor: 'anonymous', action: k.action, result: k.result, ip: k.ip, target: null, detail: 'and ' + k.more + ' more within 10 minutes' });
}
function tooMany(f) {
  const now = Date.now();
  if (calm.kinds.size && now - calm.since > WINDOW) summarise();
  if (!calm.kinds.size) { calm.since = now; calmTimer = setTimeout(summarise, WINDOW); calmTimer.unref(); }
  // Past the common limit addresses are no longer kept apart: a crowd is one line.
  const crowd = calm.total >= TOGETHER;
  const key = f.action + ' ' + f.result + ' ' + (crowd ? '' : f.ip);
  const k = calm.kinds.get(key) || { action: f.action, result: f.result, ip: crowd ? null : f.ip, n: 0, more: 0 };
  calm.kinds.set(key, k);
  if (crowd || k.n >= SAME) { k.more += 1; return true; }
  k.n += 1; calm.total += 1;
  return false;
}
process.on('exit', () => { if (calm.kinds.size) summarise(); });

// opts: { actor, target, result, detail, ip, anonymous }. The actor defaults to the person
// the router recognised, never to what a cookie claims. anonymous: anybody can cause this.
function auditLog(req, action, opts = {}) {
  const ctx = req && req.ctx;
  const f = {
    actor: cut(opts.actor || (ctx && ctx.user) || 'anonymous', 128), action: String(action), result: opts.result || 'ok',
    ip: req ? clientIp(req) : opts.ip || null, target: cut(opts.target, 300), detail: cut(opts.detail, 500),
  };
  if (opts.anonymous && tooMany(f)) return;
  write(f);
}

// ---- Reading ----------------------------------------------------------------
// Newest first. visit(entry) returns false to stop. One file in memory at a time.
async function eachEntry(visit) {
  for (const f of files().reverse()) {
    let text; try { text = await fs.promises.readFile(f, 'utf8'); } catch (_) { continue; } // rotated just now
    const list = linesOf(text);
    for (let i = list.length - 1; i >= 0; i -= 1) { const e = parse(list[i]); if (e && visit(e) === false) return; }
  }
}
// { action, actor, result, q, from, to (ISO), cursor (number of the last entry seen), limit }
// "fail" = everything that did not succeed, refused requests included.
const resultFits = (want, got) => (want === 'fail' ? got !== 'ok' : got === want);
async function readAudit(want) {
  const entries = []; const actions = new Set(); const actors = new Set();
  const q = String(want.q || '').toLowerCase(); let more = false; let last = null;
  await eachEntry((e) => {
    if (want.cursor && !(e.seq < want.cursor)) return true;
    if (want.from && e.ts < want.from) return false;
    actions.add(e.action); actors.add(e.actor);
    if ((want.to && e.ts > want.to) || (want.action && e.action !== want.action && !e.action.startsWith(want.action + '.')) || (want.actor && e.actor !== want.actor) || (want.result && !resultFits(want.result, e.result))) return true;
    if (q && ![e.actor, e.action, e.target, e.detail, e.ip].some((v) => String(v || '').toLowerCase().includes(q))) return true;
    if (entries.length >= want.limit) { more = true; return false; }
    entries.push(e); last = e;
    return true;
  });
  return { entries, next_cursor: more && last ? last.seq : null, actions: [...actions].sort(), actors: [...actors].sort() };
}

// { ok, total, verified, files, first, last, problem?: { code, message, seq, ts, file } }
async function verifyAudit() {
  if (!head) start();
  const end = { ...head }; const list = files();
  const out = { ok: true, total: 0, verified: 0, files: list.length, first: null, last: null };
  const stop = (code, message, e, file) => ({ ...out, ok: false, problem: { code, message, seq: e ? e.seq : null, ts: e ? e.ts : null, file: file ? path.basename(file) : null } });
  if (!safeEq(sign(end), String(end.mac || ''))) return end.seq === 0 && !end.mac ? out : stop('anchor', 'The control record does not fit. The signing key was changed, or somebody replaced the record.');
  let prev = null;
  for (const f of list) {
    for (const line of linesOf(await fs.promises.readFile(f, 'utf8'))) {
      const e = parse(line);
      if (!e) return stop('damaged', 'A line in the audit trail is damaged.', prev, f);
      if (!e.hash) continue; // written before entries were chained
      if (e.seq > end.seq) break; // written while this check runs
      out.total += 1;
      if (!safeEq(hashOf(e), String(e.hash))) return stop('changed', 'This entry was changed after it was written.', e, f);
      if (!prev && (e.seq !== end.first_seq || e.prev !== end.first_prev)) return stop('start_missing', 'The oldest entries are missing.', e, f);
      if (prev && (e.prev !== prev.hash || e.seq !== prev.seq + 1)) return stop('gap', 'Entries before this one are missing.', e, f);
      out.verified += 1; prev = e;
      if (!out.first) out.first = { seq: e.seq, ts: e.ts };
      out.last = { seq: e.seq, ts: e.ts };
    }
  }
  if ((prev ? prev.seq : end.first_seq - 1) !== end.seq || (prev && prev.hash !== end.hash)) return stop('end_missing', 'The newest entries are missing.', prev);
  return out;
}

module.exports = { auditLog, eachEntry, onAudit, readAudit, verifyAudit };
