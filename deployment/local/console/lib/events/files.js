'use strict';
// ---------------------------------------------------------------------------
// The engine's log files: which ones exist, and reading them in blocks from the end or
// from a position, without ever holding a whole file in memory.
//
//   blocked-2026-12-23.jsonl, blocked-2026-12-23.2.jsonl, .3 ...   segments of one day
// A node name before or after the day is accepted too (several engines, one folder);
// each node is then a stream of its own.
// ---------------------------------------------------------------------------
const fs = require('fs');
const path = require('path');

const DIR = String(process.env.SECURITY_LOG_DIR || '').trim();
const NAME = /^(blocked|detected|stats)-(?:(.+?)-)?(\d{4}-\d{2}-\d{2})(?:[.-]([A-Za-z0-9_-]*[A-Za-z][A-Za-z0-9_-]*))?(?:\.(\d{1,5}))?\.jsonl$/;
const BLOCK = 256 * 1024;
const MAX_LINE = 1024 * 1024; // longer than this without a line end is damage, not an event

function parseName(name) {
  const m = NAME.exec(name);
  return m && { name, kind: m[1], node: m[2] || m[4] || '', day: m[3], segment: Number(m[5]) || 1 };
}

// { ok, reason, files }. The folder is listed at most every two seconds.
let listing = { at: 0, value: null };
function listLogs() {
  if (listing.value && Date.now() - listing.at < 2000) return listing.value;
  let value;
  if (!DIR) value = { ok: false, reason: 'not_configured', files: [] };
  else {
    try {
      const files = [];
      for (const name of fs.readdirSync(DIR)) {
        const f = parseName(name);
        if (!f) continue;
        try { const st = fs.statSync(path.join(DIR, name)); files.push({ ...f, size: st.size, ino: st.ino, mtime: st.mtimeMs }); } catch (_) { /* deleted just now */ }
      }
      files.sort((a, b) => (a.day < b.day ? -1 : a.day > b.day ? 1 : a.segment - b.segment));
      value = { ok: true, reason: null, files };
    } catch (e) { value = { ok: false, reason: e.code === 'ENOENT' ? 'folder_missing' : 'folder_unreadable', files: [] }; }
  }
  listing = { at: Date.now(), value };
  return value;
}

// Name -> open file. The name must be one the engine could have written, so a cursor or
// an event id can never point anywhere else.
async function openLog(name) {
  if (!DIR || !parseName(name)) return null;
  try { return await fs.promises.open(path.join(DIR, name), 'r'); } catch (_) { return null; }
}

// Yields { buf, base } blocks of whole lines from the end of the file to its start: buf
// starts at a line start and ends after a line end, base is its position in the file. A
// last line without a line end is still being written and is left out.
async function* blocksBackward(fh, end) {
  let pos = end; let rest = Buffer.alloc(0); let damaged = true; // until the first line end is seen
  while (pos > 0) {
    const n = Math.min(BLOCK, pos);
    const head = Buffer.allocUnsafe(n);
    const { bytesRead } = await fh.read(head, 0, n, pos - n);
    if (bytesRead !== n) return; // the file became shorter
    pos -= n;
    let stop = n;
    if (damaged) {
      const last = head.lastIndexOf(10);
      if (last === -1) continue;
      stop = last + 1; damaged = false;
    }
    const data = rest.length ? Buffer.concat([head.subarray(0, stop), rest]) : head.subarray(0, stop);
    const first = pos === 0 ? 0 : data.indexOf(10) + 1;
    if (pos > 0 && first === data.length) { // one unfinished line fills everything read so far
      rest = data;
      if (rest.length > MAX_LINE) { rest = Buffer.alloc(0); damaged = true; }
      continue;
    }
    rest = data.subarray(0, first);
    if (first < data.length) yield { buf: data.subarray(first), base: pos + first };
  }
}

// Yields { buf, next } blocks of whole lines from `start` on; next = position after them.
async function* blocksForward(fh, start) {
  let pos = start; let rest = Buffer.alloc(0); let damaged = false;
  for (;;) {
    const chunk = Buffer.allocUnsafe(BLOCK * 2);
    const { bytesRead } = await fh.read(chunk, 0, chunk.length, pos);
    if (!bytesRead) return;
    pos += bytesRead;
    let data = chunk.subarray(0, bytesRead);
    if (damaged) { const i = data.indexOf(10); if (i === -1) continue; data = data.subarray(i + 1); damaged = false; }
    if (rest.length) data = Buffer.concat([rest, data]);
    const last = data.lastIndexOf(10);
    rest = Buffer.from(data.subarray(last + 1));
    if (rest.length > MAX_LINE) { rest = Buffer.alloc(0); damaged = true; }
    if (last >= 0) yield { buf: data.subarray(0, last + 1), next: pos - rest.length };
  }
}

module.exports = { DIR, blocksBackward, blocksForward, listLogs, openLog, parseName };
