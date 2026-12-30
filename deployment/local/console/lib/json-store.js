'use strict';
// ---------------------------------------------------------------------------
// JSON files on the data volume, handled so that a crash, a full disk or two
// changes at the same time cannot lose data.
//
//   readJson    missing file -> fallback; damaged file -> last good copy (<file>.bak);
//               damaged with no good copy -> StoreError. A damaged file is never
//               mistaken for an empty one, because the next save would make that true.
//   writeJson   temporary file, fsync, rename; the previous good version becomes .bak
//   writeJsonText   the same for a value that is JSON text already
//   withLock    one change at a time per key, also across awaits (not re-entrant)
// ---------------------------------------------------------------------------
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const { forEngine } = require('./engine-access');

class StoreError extends Error {
  constructor(file, cause) {
    super('The file ' + path.basename(file) + ' is damaged and there is no good copy. Restore a backup before changing anything.');
    this.status = 500; this.file = file; this.cause = cause;
  }
}

function parseFile(file) { return JSON.parse(fs.readFileSync(file, 'utf8')); }

// opts.check(value): return false when the value has the wrong shape.
function readJson(file, fallback, opts = {}) {
  const valid = (v) => !opts.check || opts.check(v);
  let problem;
  try {
    const v = parseFile(file);
    if (valid(v)) return v;
    problem = new Error('unexpected content');
  } catch (e) { problem = e; }
  let copy;
  try { copy = parseFile(file + '.bak'); } catch (_) { copy = undefined; }
  if (copy !== undefined && valid(copy)) {
    console.error('[aerish-console] ' + path.basename(file) + ' cannot be read (' + problem.message + '); using the last good copy');
    return copy;
  }
  if (problem.code === 'ENOENT') return typeof fallback === 'function' ? fallback() : fallback;
  throw new StoreError(file, problem);
}

// opts.secret: only the Console may read the file. opts.engine: and the WAF engine (lib/engine-access.js).
function writeJson(file, value, opts = {}) { writeJsonText(file, JSON.stringify(value, null, 2), opts); return value; }
function writeJsonText(file, text, opts = {}) {
  const mode = opts.secret || opts.engine ? 0o600 : 0o644;
  const access = (f) => { if (opts.engine) forEngine(f); else fs.chmodSync(f, mode); };
  const tmp = file + '.' + process.pid + '-' + crypto.randomBytes(4).toString('hex') + '.tmp';
  try {
    const fd = fs.openSync(tmp, 'w', mode);
    try { fs.writeFileSync(fd, text); fs.fsyncSync(fd); } finally { fs.closeSync(fd); }
    access(tmp);
    // Only a version that can still be read is worth keeping as the good copy.
    try { parseFile(file); fs.copyFileSync(file, file + '.bak'); access(file + '.bak'); } catch (_) { /* first write, or damaged */ }
    fs.renameSync(tmp, file);
  } catch (e) {
    try { fs.unlinkSync(tmp); } catch (_) { /* never created */ }
    throw e;
  }
}

const tails = new Map();
function withLock(key, fn) {
  const run = (tails.get(key) || Promise.resolve()).then(() => fn());
  const tail = run.then(() => {}, () => {});
  tails.set(key, tail);
  tail.then(() => { if (tails.get(key) === tail) tails.delete(key); });
  return run;
}

// A named store: const s = jsonStore(file, {}, { secret: true }); s.read(); await s.update((v) => { v.x = 1; });
function jsonStore(file, fallback, opts = {}) {
  const fresh = () => (typeof fallback === 'function' ? fallback() : JSON.parse(JSON.stringify(fallback === undefined ? {} : fallback)));
  const read = () => readJson(file, fresh, opts);
  return {
    file, read,
    write: (v) => writeJson(file, v, opts),
    update: (fn) => withLock(file, async () => {
      const v = read();
      const out = await fn(v);
      writeJson(file, v, opts);
      return out === undefined ? v : out;
    }),
  };
}

module.exports = { StoreError, readJson, writeJson, writeJsonText, withLock, jsonStore };
