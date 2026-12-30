'use strict';
// ---------------------------------------------------------------------------
// The history of the sites: every saved version of the settings, who saved it and why.
//
//   revisions/<site id>.json   { id, revisions: [{ rev, ts, actor, approved_by?, note, full, snapshot }] }
//
// One file per site, so that a save never touches the history of the others. Oldest first;
// rev only ever grows. `full: true`: the snapshot holds every setting, so one that is
// missing there was really absent (older entries know only some settings).
//
// Kept: everything younger than a year, and older versions while there are fewer than
// KEEP_ENTRIES. When the versions of a site need more than MAX_BYTES the oldest go first,
// but the newest two always stay: the one in use and the way back.
//
// Before 30 December 2026 all sites shared one file, site-revisions.json. See moveOldFile().
// ---------------------------------------------------------------------------
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const { REVISIONS_MAX, REVISIONS_SITE_MB, REVISIONS_STORE } = require('./config');
const { StoreError, readJson, writeJsonText } = require('./json-store');
const { diffPolicy, loadStore, snapshotPolicy } = require('./store');

const DIR = path.join(path.dirname(REVISIONS_STORE), 'revisions');
const KEEP_ENTRIES = Math.max(50, REVISIONS_MAX);
const DAY = 24 * 60 * 60 * 1000;
const KEEP_MS = 366 * DAY;
const MAX_BYTES = REVISIONS_SITE_MB * 1024 * 1024;
const MOVED_DAYS = 30; // how long the old file stays, for a return to the version before

const isObject = (v) => !!v && typeof v === 'object' && !Array.isArray(v);
const nextTurn = () => new Promise((r) => { setImmediate(r); });

// ---- Files ------------------------------------------------------------------
// Ids are made here, but a sites.json written by hand can hold any text.
const nameOf = (id) => (/^[\w-]{1,64}$/.test(id) ? id : 'id-' + crypto.createHash('sha256').update(String(id)).digest('hex').slice(0, 40)) + '.json';
const fileOf = (id) => path.join(DIR, nameOf(id));
const validFile = (v) => isObject(v) && typeof v.id === 'string' && Array.isArray(v.revisions);

// { id, revisions } or null. A damaged file without a good copy is set aside, not deleted: the
// history is no reason to stop the changes that protect a site, or the backups.
function readFile(file) {
  try { return readJson(file, null, { check: validFile }); } catch (e) {
    if (!(e instanceof StoreError) || (e.cause && e.cause.code)) throw e; // the disk, not the content
    for (const f of [file, file + '.bak']) { try { fs.renameSync(f, f + '.failed'); } catch (_) { /* there was none */ } }
    console.error('[aerish-console] the history in ' + path.basename(file) + ' is damaged. It was kept as ' + path.basename(file) + '.failed; the history of this site starts again.');
    return null;
  }
}
const files = () => { try { return [...new Set(fs.readdirSync(DIR).map((n) => n.replace(/\.bak$/, '')).filter((n) => n.endsWith('.json')))].sort().map((n) => path.join(DIR, n)); } catch (_) { return []; } };

// parts: the entries as JSON text, oldest first; shortened here to what a site may use.
const bytes = (parts) => parts.reduce((n, p) => n + Buffer.byteLength(p), 0);
function fit(parts, max = MAX_BYTES, least = 2) {
  let size = bytes(parts); let from = 0;
  while (size > max && parts.length - from > least) { size -= Buffer.byteLength(parts[from]); from += 1; }
  return from ? parts.slice(from) : parts;
}
function save(id, parts) {
  fs.mkdirSync(DIR, { recursive: true, mode: 0o700 });
  writeJsonText(fileOf(id), '{"id":' + JSON.stringify(String(id)) + ',"revisions":[\n' + fit(parts).join(',\n') + '\n]}\n', { secret: true });
}

// ---- Reading ----------------------------------------------------------------
function revisionsOf(siteId) {
  open();
  const v = readFile(fileOf(siteId));
  return v ? v.revisions.filter(isObject) : [];
}
// What the pages say about a version. note is the word that stays in the file and in the API.
const NOTES = {
  create: 'Site added', update: 'Settings changed', exception: 'Exception added', 'exception removed': 'Exception removed', certificate: 'Certificate uploaded',
  bulk: 'Changed together with other sites', restore: 'Brought back from a backup', delete: 'Site removed',
};
function noteText(note) {
  const back = /^rollback to v(\d+)$/.exec(note || '');
  return back ? { key: 'Back to version {n}', params: { n: back[1] } } : note ? { key: NOTES[note] || note, params: {} } : null;
}
// Newest first, with the names of the changed settings but without the snapshots.
function listRevisions(siteId) {
  return revisionsOf(siteId).map((r, i, list) => ({
    rev: r.rev, ts: r.ts, actor: r.actor, approved_by: r.approved_by || null, note: r.note || null, note_text: noteText(r.note), is_initial: i === 0,
    changed: i ? diffPolicy(list[i - 1].snapshot, r.snapshot).map((d) => d.field) : [],
  })).reverse();
}
// { entry, prev } or null. prev is the version before it, if it is still stored.
function getRevision(siteId, rev) {
  const list = revisionsOf(siteId);
  const i = list.findIndex((r) => r.rev === rev);
  return i === -1 ? null : { entry: list[i], prev: list[i - 1] || null };
}

// { mode, since } of a site: since when does it have its present mode? null = not known.
// Asked again and again by the overview, so the answer is kept until the file changes.
const modes = new Map();
function modeSince(siteId) {
  open();
  let mark; try { const st = fs.statSync(fileOf(siteId)); mark = st.mtimeMs + '|' + st.size + '|' + st.ino; } catch (_) { return null; }
  const kept = modes.get(siteId);
  if (kept && kept.mark === mark) return kept.value;
  const list = revisionsOf(siteId); let value = null;
  if (list.length) {
    const mode = (list[list.length - 1].snapshot || {}).mode; let since = null;
    for (let i = list.length - 1; i >= 0 && (list[i].snapshot || {}).mode === mode; i -= 1) since = list[i].ts;
    value = { mode, since };
  }
  modes.set(siteId, { mark, value });
  return value;
}

// ---- Writing ----------------------------------------------------------------
function kept(list, now = Date.now()) {
  return list.filter((r, i) => i >= list.length - KEEP_ENTRIES || now - Date.parse(r.ts) < KEEP_MS);
}
// items: [{ id, site, note }], the sites of one change. Never throws: the change itself is live.
// Others get their answers between two files; 500 sites take a few seconds.
async function recordRevisions(items, { actor = null, approved_by = null } = {}) {
  for (const { id, site, note } of items) {
    try {
      const list = revisionsOf(id);
      list.push({
        rev: (list.length ? list[list.length - 1].rev || 0 : 0) + 1, ts: new Date().toISOString(),
        actor: actor || 'system', ...(approved_by ? { approved_by } : {}), note: note || null, full: true, snapshot: snapshotPolicy(site),
      });
      save(id, kept(list).map((r) => JSON.stringify(r)));
    } catch (e) { console.error('[aerish-console] the history of ' + id + ' could not be written: ' + e.message); }
    await nextTurn();
  }
  if (items.some((x) => x.note === 'delete')) removeOld();
}

// Deleted sites keep their history for a year after the last entry.
function removeOld(now = Date.now()) {
  let used; try { used = new Set(loadStore().map((s) => nameOf(s.id))); } catch (_) { return; }
  for (const f of files()) {
    try { if (!used.has(path.basename(f)) && now - fs.statSync(f).mtimeMs > KEEP_MS) for (const x of [f, f + '.bak']) fs.rmSync(x, { force: true }); } catch (_) { /* only its copy is left */ }
  }
}

// Two histories of one site as one: nobody's trail disappears. What b shares with a is known by
// its time and not by its number, because joining gives new numbers: a second try after a crash
// or a second restore would add the same versions again.
function merge(a, b) {
  const key = (r) => (r.ts ? r.ts + ' ' + r.actor : 'v' + r.rev);
  const known = new Set(a.filter(isObject).map(key)); let rev = 0;
  return a.filter(isObject).concat(b.filter((r) => isObject(r) && !known.has(key(r))))
    .sort((x, y) => String(x.ts).localeCompare(String(y.ts)))
    .map((r) => { rev = Math.max(rev + 1, Number(r.rev) || 0); return r.rev === rev ? r : { ...r, rev }; });
}
// Entries of a backup join those that are there. Returns undo(), or null when all of them are known.
function add(siteId, entries, { dryRun = false } = {}) {
  const list = revisionsOf(siteId); const next = merge(list, entries);
  if (next.length === list.length) return null;
  if (dryRun) return () => {};
  const f = fileOf(siteId); const was = [f, f + '.bak'].map((x) => { try { return [x, fs.readFileSync(x)]; } catch (_) { return [x, null]; } });
  save(siteId, next.map((r) => JSON.stringify(r)));
  return () => { for (const [x, data] of was) if (data === null) fs.rmSync(x, { force: true }); else { fs.writeFileSync(x + '.undo', data, { mode: 0o600 }); fs.renameSync(x + '.undo', x); } };
}

// For a backup: { revisions: { <site id>: [...] } or null, shortened }. When all of it needs more
// than max bytes, the sites with the longest history give up their oldest versions.
function loadAll(max) {
  open();
  const all = files(); const size = (f) => { try { return fs.statSync(f).size; } catch (_) { return 0; } };
  let share = Infinity; let left = max; let sites = all.length;
  for (const n of all.map(size).sort((a, b) => a - b)) { if (n * sites > left) { share = Math.floor(left / sites); break; } left -= n; sites -= 1; }
  const revisions = {}; let shortened = false;
  for (const f of all) {
    const v = readFile(f); if (!v) continue;
    let list = v.revisions;
    if (size(f) > share) { const parts = fit(list.map((r) => JSON.stringify(r)), share, 1); shortened = shortened || parts.length < list.length; list = list.slice(-parts.length); }
    Object.defineProperty(revisions, v.id, { value: list, enumerable: true, configurable: true, writable: true });
  }
  return { revisions: Object.keys(revisions).length ? revisions : null, shortened };
}

// ---- The one file of before ---------------------------------------------------
function* linesOf(file) {
  const fd = fs.openSync(file, 'r'); const buf = Buffer.allocUnsafe(1024 * 1024); let open = [];
  try {
    for (let n; (n = fs.readSync(fd, buf, 0, buf.length, null)) > 0;) {
      const data = buf.subarray(0, n); let from = 0;
      for (let i; (i = data.indexOf(10, from)) !== -1; from = i + 1) { yield open.length ? Buffer.concat([...open, data.subarray(from, i)]).toString() : data.toString('utf8', from, i); open = []; }
      if (from < n) open.push(Buffer.from(data.subarray(from)));
    }
    if (open.length) yield Buffer.concat(open).toString();
  } finally { fs.closeSync(fd); }
}
// [site id, entries as JSON text], one site after the other. The file can be larger than the
// memory of the Console, so it is never read as a whole. It was always written with two
// spaces of indentation: an entry stands between a line "    {" and a line "    }", and a
// text never holds a line break. Anything else counts as damaged.
function* sitesOf(file) {
  let id = null; let parts = []; let size = 0; let entry = null; let end = false;
  for (const line of linesOf(file)) {
    if (entry) {
      if (line !== '    }' && line !== '    },') { entry.push(line); continue; }
      const text = JSON.stringify(JSON.parse('{' + entry.join('\n') + '}')); entry = null;
      parts.push(text); size += Buffer.byteLength(text);
      while (size > MAX_BYTES && parts.length > 2) size -= Buffer.byteLength(parts.shift());
    } else if (id !== null) {
      if (line === '    {') entry = [];
      else if (line === '  ]' || line === '  ],') { yield [id, parts]; id = null; parts = []; size = 0; } else throw new Error('unexpected content');
    } else if (line === '}' || line === '{}') end = true;
    else if (line !== '{') {
      const m = /^ {2}("(?:[^"\\]|\\.)*"): \[(\],?)?$/.exec(line);
      if (!m) throw new Error('unexpected content');
      if (!m[2]) id = JSON.parse(m[1]);
    }
  }
  if (!end) throw new Error('the end is missing');
}

// Somebody may have written the file by hand, in another form.
function* anySitesOf(file) {
  try { yield* sitesOf(file); } catch (e) {
    if (e.code || fs.statSync(file).size > 32 * 1024 * 1024) throw e;
    const all = JSON.parse(fs.readFileSync(file, 'utf8')); if (!isObject(all)) throw e;
    for (const [id, list] of Object.entries(all)) if (Array.isArray(list)) yield [id, list.filter(isObject).map((r) => JSON.stringify(r))];
  }
}

// Puts every site of the old file into its own file, and only then renames the old one. A
// crash in between does no harm: the next start does it again, and what is already there
// is recognised. The same way a file that an older version wrote after a return joins in.
function moveOldFile() {
  const old = REVISIONS_STORE; const copy = old + '.bak'; let from = null; const sites = new Set();
  const found = [old, copy].filter((f) => fs.existsSync(f));
  if (!found.length) return;
  for (const f of found) {
    try {
      for (const [id, parts] of anySitesOf(f)) {
        const have = readFile(fileOf(id));
        save(id, have ? merge(have.revisions, parts.map((p) => JSON.parse(p))).map((r) => JSON.stringify(r)) : parts);
        sites.add(id);
      }
      from = f; break;
    } catch (e) {
      if (e.code) throw e; // the disk: try again at the next start
      console.error('[aerish-console] ' + path.basename(f) + ' is damaged (' + e.message + '); what could be read is kept');
    }
  }
  // The names of the new files must be on the disk before the old one goes.
  if (sites.size) { const fd = fs.openSync(DIR, 'r'); try { fs.fsyncSync(fd); } finally { fs.closeSync(fd); } }
  // The copy first: alone it would look like a history that has not been moved yet.
  if (from === old) fs.rmSync(copy, { force: true }); else if (fs.existsSync(copy)) fs.renameSync(copy, old + (from ? '.migrated' : '.bak.failed'));
  if (fs.existsSync(old)) fs.renameSync(old, old + (from === old ? '.migrated' : '.failed'));
  console.log('[aerish-console] the history of ' + sites.size + ' sites now has one file per site, in the folder ' + path.basename(DIR));
}

let opened = false;
// Once per start, before the first use.
function open() {
  if (opened) return;
  opened = true;
  try { moveOldFile(); } catch (e) { console.error('[aerish-console] the history could not be put into one file per site (' + e.message + '). ' + path.basename(REVISIONS_STORE) + ' stays, and the next start tries again.'); }
  try { const f = REVISIONS_STORE + '.migrated'; if (Date.now() - fs.statSync(f).ctimeMs > MOVED_DAYS * DAY) fs.rmSync(f); } catch (_) { /* there is none */ }
  removeOld();
}

const LIMITS = { entries: KEEP_ENTRIES, days: KEEP_MS / DAY, max_mb: REVISIONS_SITE_MB };
module.exports = { DIR, LIMITS, add, getRevision, listRevisions, loadAll, modeSince, noteText, open, recordRevisions };
