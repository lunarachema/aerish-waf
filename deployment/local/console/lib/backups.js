'use strict';
// ---------------------------------------------------------------------------
// Copies of the whole configuration on the data volume: <data>/backups/<id>.json.gz.
// They hold secrets and private keys, so only the Console's user may read them, and a
// download leaves them out unless it is encrypted.
//
//   id    2026-12-23T04-05-06-789Z-daily | -manual | -before-restore
//
// Kept: the last 14 daily copies, the first one of each of the last 12 months, and the
// last 10 of the other kinds. When all together exceed BACKUP_MAX_MB (200) the oldest go
// first; the newest always stays. They do not protect against the loss of the server:
// for that, download an encrypted backup and keep it elsewhere.
//
//   onBackupResult(fn)    fn({ ok, kind, error, last_ok_at }) after every attempt
// ---------------------------------------------------------------------------
const fs = require('fs');
const path = require('path');
const { promisify } = require('util');
const zlib = require('zlib');
const { MAX_CONTENT, collect, openFile } = require('./backup-file');
const { DATA } = require('./backup-stores');
const { fail } = require('./fail');
const { jsonStore, withLock } = require('./json-store');

const DIR = path.join(DATA, 'backups');
const NAME = /^(\d{4}-\d{2}-\d{2})T(\d{2})-(\d{2})-(\d{2})-(\d{3})Z-(daily|manual|before-restore)$/;
const DAILY = 14; const MONTHLY = 12; const OTHERS = 10;
const MAX_BYTES = Math.max(1, Number(process.env.BACKUP_MAX_MB) || 200) * 1024 * 1024;
const gzip = promisify(zlib.gzip);
const gunzip = promisify(zlib.gunzip);
const status = jsonStore(path.join(DIR, 'status.json'), {}, { secret: true });
const listeners = [];
const onBackupResult = (fn) => { listeners.push(fn); };

function describe(id) {
  const m = NAME.exec(id);
  return m && { id, kind: m[6], created_at: m[1] + 'T' + m[2] + ':' + m[3] + ':' + m[4] + '.' + m[5] + 'Z' };
}
const fileOf = (id) => path.join(DIR, id + '.json.gz');
// Newest first: [{ id, kind, created_at, size }].
function list() {
  let names; try { names = fs.readdirSync(DIR); } catch (_) { return []; }
  return names.filter((n) => n.endsWith('.json.gz')).map((n) => describe(n.slice(0, -8))).filter(Boolean)
    .map((c) => { try { return { ...c, size: fs.statSync(fileOf(c.id)).size }; } catch (_) { return null; } }).filter(Boolean)
    .sort((a, b) => b.id.localeCompare(a.id));
}

// all: newest first. Returns the ids that may go.
function outdated(all, maxBytes = MAX_BYTES) {
  const daily = all.filter((c) => c.kind === 'daily');
  const firstOfMonth = new Map(daily.map((c) => [c.created_at.slice(0, 7), c.id])); // the last one set is the oldest
  const keep = new Set([
    ...daily.slice(0, DAILY).map((c) => c.id), ...[...firstOfMonth.values()].slice(0, MONTHLY),
    ...['manual', 'before-restore'].flatMap((k) => all.filter((c) => c.kind === k).slice(0, OTHERS).map((c) => c.id)),
  ]);
  let total = 0;
  return all.filter((c, i) => { if (!keep.has(c.id)) return true; total += c.size; return i > 0 && total > maxBytes; }).map((c) => c.id);
}

async function write(kind, damaged) {
  const b = collect({ damaged });
  const id = b.created_at.replace(/[:.]/g, '-') + '-' + kind;
  const packed = await gzip(JSON.stringify(b));
  const tmp = fileOf(id) + '.tmp';
  try {
    const fd = fs.openSync(tmp, 'w', 0o600);
    try { fs.writeFileSync(fd, packed); fs.fsyncSync(fd); } finally { fs.closeSync(fd); }
    // Read back: a copy that cannot be opened is found today, not on the day it is needed.
    await openFile((await gunzip(fs.readFileSync(tmp), { maxOutputLength: MAX_CONTENT })).toString('utf8'));
    fs.renameSync(tmp, fileOf(id));
  } catch (e) { fs.rmSync(tmp, { force: true }); throw e; }
  for (const old of outdated(list())) fs.rmSync(fileOf(old), { force: true });
  return list().find((c) => c.id === id);
}

// Makes a copy now. kind: daily | manual | before-restore. The result is remembered.
async function create(kind, { damaged } = {}) {
  return withLock(DIR, async () => {
    let copy; let error = null;
    try { fs.mkdirSync(DIR, { recursive: true, mode: 0o700 }); copy = await write(kind, damaged); } catch (e) { error = e; }
    const now = new Date().toISOString();
    let last = {};
    // With a full disk this cannot be written either; the listeners still hear of it.
    try { last = await status.update((v) => { Object.assign(v, error ? { last_error: String(error.message), last_error_at: now } : { last_ok_at: now, last_error: null, last_error_at: null }); }); } catch (_) { /* told below */ }
    for (const fn of listeners) { try { await fn({ ok: !error, kind, error: error ? String(error.message) : null, last_ok_at: last.last_ok_at || null }); } catch (e) { console.error('[aerish-console] backup notice: ' + e.message); } }
    if (error) throw error;
    return copy;
  });
}

// A backup left this server: only then does it help when the server is lost.
const noteDownload = () => { fs.mkdirSync(DIR, { recursive: true, mode: 0o700 }); return status.update((v) => { v.last_download_at = new Date().toISOString(); }); };

function result() {
  let v = {}; try { v = status.read(); } catch (_) { /* written again with the next copy */ }
  return { last_ok_at: v.last_ok_at || null, last_error: v.last_error || null, last_error_at: v.last_error_at || null, last_download_at: v.last_download_at || null };
}

// The checked content of a stored copy, as openFile() returns it.
async function read(id) {
  const missing = () => fail(404, 'This copy no longer exists.', null, { code: 'not_found' });
  if (!describe(id)) throw missing();
  let packed; try { packed = fs.readFileSync(fileOf(id)); } catch (_) { throw missing(); }
  let text; try { text = (await gunzip(packed, { maxOutputLength: MAX_CONTENT })).toString('utf8'); } catch (_) { text = ''; }
  return openFile(text);
}

module.exports = { DAILY, MONTHLY, create, list, noteDownload, onBackupResult, outdated, read, result };
