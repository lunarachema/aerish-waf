'use strict';
// ---------------------------------------------------------------------------
// Follows the security log the WAF engine writes (contract section 5):
//   <kind>-YYYY-MM-DD.jsonl, then .2.jsonl, .3.jsonl; several engines may add their
//   name: <kind>-YYYY-MM-DD.<node>.jsonl, <kind>-YYYY-MM-DD.<node>.2.jsonl.
//
//   const tail = createTail({ dir, kinds: ['blocked', 'detected'] });
//   tail.toEnd();                      // skip what is there; or tail.position = saved
//   const batch = await tail.read();   // { entries: [object], next, bytes }
//   tail.position = batch.next;        // only once the entries are safely handled
//
// Reading changes nothing, so a consumer that fails reads the same entries again. The
// position is plain JSON ({ file: bytes read }) and can be stored for a restart. Entries
// come in order of time across files as far as the files themselves are in order. One
// read takes a limited number of bytes. A line still being written waits for its end;
// damaged and oversized lines are counted in `skipped` and passed over.
// ---------------------------------------------------------------------------
const fs = require('fs');
const path = require('path');

const NAME = /^([a-z]+)-(\d{4}-\d{2}-\d{2})((?:\.[^./\\][^/\\]*?)?)\.jsonl$/;
const MAX_LINE = 256 * 1024;

function parseName(name) {
  const m = NAME.exec(name);
  if (!m) return null;
  const parts = m[3].split('.').slice(1);
  const segment = parts.length && /^\d{1,6}$/.test(parts[parts.length - 1]) ? Number(parts.pop()) : 1;
  return { name, kind: m[1], day: m[2], node: parts.join('.'), segment };
}

function createTail({ dir, kinds = ['blocked', 'detected'], chunk = 512 * 1024, maxEntries = 2000 }) {
  const tail = { dir, position: {}, skipped: 0, lostBytes: 0 };
  let seen = new Map();

  // Existing files as streams (same kind and node), each in the order it was written.
  function streams() {
    let names;
    try { names = fs.readdirSync(dir); } catch (e) { throw Object.assign(new Error('The security log folder cannot be read: ' + (e.code || e.message)), { code: e.code }); }
    const groups = new Map();
    for (const f of names.map(parseName)) {
      if (!f || !kinds.includes(f.kind)) continue;
      try { f.size = fs.statSync(path.join(dir, f.name)).size; } catch (_) { continue; } // just deleted
      const key = f.kind + '|' + f.node;
      if (!groups.has(key)) groups.set(key, []);
      groups.get(key).push(f);
    }
    for (const list of groups.values()) list.sort((a, b) => (a.day < b.day ? -1 : a.day > b.day ? 1 : a.segment - b.segment));
    return [...groups.values()];
  }
  const offset = (f) => { const at = tail.position[f.name] || 0; return at > f.size ? 0 : at; }; // shorter than before: replaced

  tail.toEnd = () => { tail.position = Object.fromEntries(streams().flat().map((f) => [f.name, f.size])); };
  // Bytes not handled yet.
  tail.pending = () => streams().flat().reduce((n, f) => n + f.size - offset(f), 0);

  async function readChunk(f, from) {
    const length = Math.min(chunk, f.size - from);
    const buffer = Buffer.alloc(length);
    const handle = await fs.promises.open(path.join(dir, f.name), 'r');
    try { const r = await handle.read(buffer, 0, length, from); return buffer.subarray(0, r.bytesRead); } finally { await handle.close(); }
  }

  // Complete lines of one file from its position: [{ entry | null, end }].
  // `last`: no newer file follows, so an unfinished line may still be completed.
  async function readLines(f, last) {
    const from = offset(f); const data = await readChunk(f, from); const out = [];
    let start = 0;
    for (let i = data.indexOf(10); i !== -1; i = data.indexOf(10, start)) {
      let entry = null;
      if (i > start) { try { entry = JSON.parse(data.toString('utf8', start, i)); } catch (_) { /* damaged */ } }
      if (!entry || typeof entry !== 'object') { entry = null; if (i > start) tail.skipped += 1; }
      out.push({ entry, end: from + i + 1 });
      start = i + 1;
    }
    // A line longer than any real one never ends well: step over it.
    if (!out.length && data.length && (!last || data.length >= Math.min(chunk, MAX_LINE))) { tail.skipped += 1; out.push({ entry: null, end: from + data.length }); }
    return { lines: out, complete: from + start >= f.size };
  }

  tail.read = async () => {
    const all = streams();
    const files = new Set(all.flat().map((f) => f.name));
    // Retention deleted a file before it was read completely.
    for (const [name, size] of seen) if (!files.has(name)) tail.lostBytes += Math.max(0, size - (tail.position[name] || 0));
    seen = new Map(all.flat().map((f) => [f.name, f.size]));
    const next = {};
    for (const [name, at] of Object.entries(tail.position)) if (files.has(name)) next[name] = at;
    const sources = [];
    for (const list of all) {
      const i = list.findIndex((f) => offset(f) < f.size);
      if (i === -1) continue;
      const f = list[i];
      let r;
      try { r = await readLines(f, i === list.length - 1); } catch (_) { continue; } // deleted meanwhile
      if (r.lines.length) sources.push({ file: f.name, lines: r.lines, at: 0, more: !r.complete || list.slice(i + 1).some((g) => offset(g) < g.size) });
    }
    const entries = []; let bytes = 0;
    const time = (s) => { const e = s.lines[s.at].entry; return (e && String(e.timestamp || e.ts || '')) || ''; };
    while (entries.length < maxEntries) {
      const open = sources.filter((s) => s.at < s.lines.length);
      if (!open.length) break;
      // Another file may still hold older entries beyond the part read now: then stop here.
      if (sources.some((s) => s.at === s.lines.length && s.more)) break;
      const s = open.reduce((a, b) => (time(b) < time(a) ? b : a));
      const line = s.lines[s.at]; s.at += 1;
      bytes += line.end - (next[s.file] || 0); next[s.file] = line.end;
      if (line.entry) entries.push(line.entry);
    }
    return { entries, next, bytes };
  };
  return tail;
}

module.exports = { createTail, parseName };
