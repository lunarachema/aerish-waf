'use strict';
// ---------------------------------------------------------------------------
// Copies outside this server: every daily copy also goes to S3-compatible storage. Off
// until somebody sets it up. The file is always encrypted (the format of a download with a
// password), because it holds private keys and passwords.
//
//   backup-target.json         the settings (0600): endpoint, region, bucket, prefix,
//                              access_key, secret_key, passphrase, keep, enabled
//   backup-target-state.json   the last result, and the list of what this Console sent.
//                              checked: false = not read back in full, so it never counts as a copy;
//                              where = the storage that the last result is about
//
// Removed are only files from that list, below the prefix that is set now: other files in
// the bucket, also those of another Console, are never touched. That is why the access key
// needs no permission to list the bucket.
//
//   onTargetResult(fn)    fn({ ok, error }) after every attempt; { ok: true } also when switched off
// ---------------------------------------------------------------------------
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const { URL } = require('url');
const { MAX_FILE, checkPassphrase, collect, exportFile } = require('./backup-file');
const { DATA } = require('./backup-stores');
const backups = require('./backups');
const { fail } = require('./fail');
const { jsonStore, withLock } = require('./json-store');
const { sameServer } = require('./net');
const s3 = require('./s3');

const isObject = (v) => !!v && typeof v === 'object' && !Array.isArray(v);
const DEFAULTS = { enabled: false, endpoint: '', region: 'us-east-1', bucket: '', prefix: 'aerish', access_key: '', secret_key: '', passphrase: '', keep: 30 };
const SECRETS = ['secret_key', 'passphrase'];
const KEEP_MAX = 365; const KEEP_BY_HAND = 10; const LIST_MAX = 1000;
const store = jsonStore(path.join(DATA, 'backup-target.json'), {}, { secret: true, check: isObject });
const state = jsonStore(path.join(DATA, 'backup-target-state.json'), {}, { secret: true, check: isObject });
const listeners = [];
const onTargetResult = (fn) => { listeners.push(fn); };
async function tell(result) { for (const fn of listeners) { try { await fn(result); } catch (e) { console.error('[aerish-console] backup notice: ' + e.message); } } }

const settings = () => { const s = store.read(); return { ...DEFAULTS, ...Object.fromEntries(Object.keys(DEFAULTS).filter((k) => s[k] !== undefined).map((k) => [k, s[k]])) }; };
// The secrets are never shown again.
function publicSettings(c = settings()) {
  return { ...c, ...Object.fromEntries(SECRETS.flatMap((k) => [[k, ''], [k + '_set', !!c[k]]])) };
}

// ---- Checking what somebody enters -------------------------------------------------------
const bad = (field, sentence, params) => { throw fail(400, sentence, params, { field }); };
const words = (v, field) => { if (typeof v !== 'string' || /[\0-\x1f\x7f]/.test(v)) bad(field, 'Enter a text without line breaks.'); return v.trim(); };
const CHECKS = {
  enabled: (v, f) => (typeof v === 'boolean' ? v : bad(f, 'Choose on or off.')),
  endpoint: (v, f) => {
    const s = words(v, f); if (!s) return '';
    let u; try { u = new URL(s); } catch (_) { return bad(f, 'Enter a complete web address that starts with https://.'); }
    if (!/^https?:$/.test(u.protocol) || s.length > 500) bad(f, 'Enter a complete web address that starts with https://.');
    if (u.username || u.password || u.search || u.hash) bad(f, 'Enter only the address of the storage, without a user name, ? or #.');
    try { decodeURIComponent(u.pathname); } catch (_) { bad(f, 'Enter a complete web address that starts with https://.'); }
    if (s3.never(u.hostname.replace(/^\[|\]$/g, ''))) bad(f, 'This address belongs to this server or to its cloud provider and is never used for backups. Enter the address of the storage.');
    return u.origin + u.pathname.replace(/\/+$/, '');
  },
  region: (v, f) => { const s = words(v, f) || DEFAULTS.region; return /^[A-Za-z0-9-]{1,64}$/.test(s) ? s : bad(f, 'A region has only letters, digits and hyphens, for example eu-central-1.'); },
  bucket: (v, f) => { const s = words(v, f); return !s || (/^[A-Za-z0-9][A-Za-z0-9._-]{1,61}[A-Za-z0-9]$/.test(s) && !s.includes('..')) ? s : bad(f, 'A bucket name has 3 to 63 letters, digits, dots and hyphens.'); },
  prefix: (v, f) => {
    const s = words(v, f).replace(/^\/+|\/+$/g, '');
    return s.length <= 200 && s.split('/').every((x) => (x === '' ? s === '' : /^[A-Za-z0-9!_.*'()-]+$/.test(x) && !/^\.+$/.test(x))) ? s : bad(f, 'Use letters, digits, hyphens and / for the folder.');
  },
  access_key: (v, f) => { const s = words(v, f); return !s || /^[\x21-\x2b\x2d\x2e\x30-\x7e]{1,256}$/.test(s) ? s : bad(f, 'This is not an access key.'); },
  secret_key: (v, f) => { const s = words(v, f); return s.length <= 1024 ? s : bad(f, 'This text is too long.'); },
  passphrase: (v) => checkPassphrase(v),
  keep: (v, f) => (Number.isInteger(v) && v >= 1 && v <= KEEP_MAX ? v : bad(f, 'Enter a whole number from {min} to {max}.', { min: 1, max: KEEP_MAX })),
};
const NEEDED = [['endpoint', 'Enter the address of the storage.'], ['bucket', 'Enter the name of the bucket.'], ['access_key', 'Enter the access key.'], ['secret_key', 'Enter the secret key.'], ['passphrase', 'Choose a password for the copies.']];
const missing = (c) => NEEDED.find(([k]) => !c[k]);

// Stored settings plus only what `input` names. Secrets: '' keeps, null removes.
function merge(input) {
  if (!isObject(input)) throw fail(400, 'Nothing to save: send at least one field.');
  const before = settings(); const next = { ...before };
  for (const [k, v] of Object.entries(input)) {
    if (/_set$/.test(k) || k === 'updated_at') continue; // read-only parts of our own answer
    if (!Object.hasOwn(CHECKS, k)) throw fail(400, 'This setting does not exist: {name}.', { name: k.slice(0, 60) }, { field: k.slice(0, 60) });
    if (SECRETS.includes(k) && v === '') continue;
    next[k] = SECRETS.includes(k) && v === null ? '' : CHECKS[k](v, k);
  }
  // A stored key must not follow the setting to a server of somebody else.
  if (before.secret_key && next.secret_key === before.secret_key && !input.secret_key && before.endpoint && !sameServer(before.endpoint, next.endpoint)) bad('secret_key', 'The address changed. Enter the secret key again.');
  const gap = missing(next); if (next.enabled && gap) bad(gap[0], gap[1]);
  return next;
}
async function change(input) {
  const next = merge(input);
  await store.update((v) => { for (const k of Object.keys(v)) delete v[k]; Object.assign(v, next, { updated_at: new Date().toISOString() }); });
  if (!next.enabled) await quiet();
  return next;
}
// Settings from a backup file: checked like those that somebody types. Emptied secrets are fine.
function checkStored(v) {
  for (const k of Object.keys(DEFAULTS)) if (v[k] !== undefined && !(SECRETS.includes(k) && v[k] === '')) CHECKS[k](v[k], k);
  const gap = missing({ ...DEFAULTS, ...v }); if (v.enabled && gap) bad(gap[0], gap[1]);
  return v;
}
async function forget() {
  await store.update((v) => { for (const k of Object.keys(v)) delete v[k]; });
  fs.rmSync(store.file + '.bak', { force: true }); // the keys were in it
  await quiet();
}
// Nothing is sent any more, so there is nothing to complain about.
async function quiet() { await state.update((v) => { v.last_error = null; v.last_error_at = null; v.cleanup_error = null; }); await tell({ ok: true }); }

// ---- Sending -----------------------------------------------------------------------------
const place = (c) => c.endpoint + ' ' + c.bucket;
const folder = (c) => (c.prefix ? c.prefix + '/' : '');

const mine = (sent, c) => sent.filter((x) => x.where === place(c) && x.key.startsWith(folder(c))).sort((a, b) => b.at.localeCompare(a.at));
// What the storage before this one has says nothing about the one that is set now.
const NOTHING = { last_ok_at: null, last_key: null, last_size: null, last_sha256: null, daily_id: null, last_error: null, last_error_at: null, cleanup_error: null };
const last = (c) => { const v = state.read(); return v.where === place(c) ? v : { ...NOTHING, sent: v.sent }; };

// Entries of the list that may go now. Copies made by hand never push out the daily ones, and what
// arrived damaged never pushes out a good copy.
function outdated(sent, c) {
  const good = mine(sent, c).filter((x) => x.checked !== false);
  return [...mine(sent, c).filter((x) => x.checked === false), ...good.filter((x) => x.kind === 'daily').slice(c.keep), ...good.filter((x) => x.kind !== 'daily').slice(KEEP_BY_HAND)];
}
// Removes these files; returns why it stopped, or null.
async function drop(c, list) {
  const gone = new Set(); let error = null;
  for (const x of list.slice(0, 50)) {
    try { await s3.remove(c, x.key); gone.add(x.key); } catch (e) { error = e.message; break; }
  }
  if (gone.size) await state.update((v) => { v.sent = (v.sent || []).filter((x) => !(x.where === place(c) && gone.has(x.key))); });
  return error;
}
async function clean(c) { const error = await drop(c, outdated(state.read().sent || [], c)); await state.update((v) => { v.cleanup_error = error; }); }
// After a failure no good copy goes, only what arrived damaged before. The newest of these stays:
// perhaps it just cannot be read, and then it is the last thing that left this server.
const cleanBroken = (c) => drop(c, mine(state.read().sent || [], c).filter((x) => x.checked === false).slice(1));
// A long list loses what is no good first.
function add(list, entry) {
  const all = [entry, ...list];
  if (all.length > LIST_MAX) { const i = all.findLastIndex((x) => x.checked === false); all.splice(i > 0 ? i : all.length - 1, 1); }
  return all;
}

async function deliver(c, content, kind) {
  const f = await exportFile(content, { passphrase: c.passphrase, include_secrets: true });
  const body = Buffer.from(f.text); const hash = crypto.createHash('sha256').update(body).digest('hex');
  // The random part keeps two Consoles that share a folder from overwriting each other.
  const key = folder(c) + f.filename.replace(/-encrypted\.json$/, '-' + crypto.randomBytes(3).toString('hex') + '-encrypted.json');
  const entry = { where: place(c), key, at: new Date().toISOString(), size: body.length, sha256: hash, kind };
  // Listed before it is sent: also a file whose answer got lost is removed one day.
  await state.update((v) => { v.sent = add(v.sent || [], { ...entry, checked: false }); });
  try { await s3.put(c, key, body); } catch (e) { if (!e.unsure) await state.update((v) => { v.sent = v.sent.filter((x) => x.key !== key); }); throw e; }
  let back; try { back = await s3.check(c, key, MAX_FILE + 1024); } catch (e) { throw fail(502, 'The copy was sent, but it could not be read again to check it: {reason}', { reason: e.message }, { code: 'not_checked' }); }
  if (back.size !== body.length || back.sha256 !== hash) throw fail(502, 'The copy arrived damaged: {got} of {size} bytes, or with another content.', { got: back.size, size: body.length }, { code: 'arrived_damaged' });
  await state.update((v) => { v.sent = (v.sent || []).map((x) => (x.key === key ? entry : x)); });
  return entry;
}

// content: from collect() or backups.read(). Every attempt is remembered.
async function send(content, kind, copyId) {
  return withLock('backup-target', async () => {
    const c = settings(); const gap = missing(c);
    if (gap) throw fail(409, 'Set up the storage first.', null, { code: 'not_set_up' });
    let entry; let error = null;
    try { entry = await deliver(c, content, kind); } catch (e) { error = e; }
    const now = new Date().toISOString();
    await state.update((v) => {
      if (v.where !== place(c)) Object.assign(v, NOTHING, { where: place(c) });
      if (error) Object.assign(v, { last_error: String(error.message).slice(0, 1000), last_error_at: now });
      else Object.assign(v, { last_ok_at: now, last_key: entry.key, last_size: entry.size, last_sha256: entry.sha256, last_error: null, last_error_at: null, ...(copyId ? { daily_id: copyId } : {}) });
    });
    // Somebody who tries it before switching it on sees the answer on the page.
    if (!error || c.enabled) await tell({ ok: !error, error: error ? String(error.message) : null });
    if (error) { await cleanBroken(c); throw error; }
    await clean(c);
    return entry;
  });
}
const sendNow = () => send(collect(), 'manual');
// The newest daily copy, once. Asked every hour, so a failed attempt is repeated.
async function sendDaily() {
  if (!settings().enabled) return null;
  const newest = backups.list().find((x) => x.kind === 'daily');
  if (!newest || last(settings()).daily_id === newest.id) return null;
  return send(await backups.read(newest.id), 'daily', newest.id);
}

// For the pages: never throws, a damaged file is said in `error`.
function result() {
  let c; let v = {};
  try { c = settings(); } catch (e) { return { enabled: false, set_up: false, last_ok_at: null, last_error: e.message, last_error_at: null, cleanup_error: null, stored: 0 }; }
  try { v = last(c); } catch (_) { /* written again with the next copy */ }
  return {
    enabled: c.enabled, set_up: !missing(c), last_ok_at: v.last_ok_at || null, last_error: v.last_error || null, last_error_at: v.last_error_at || null, cleanup_error: v.cleanup_error || null,
    last_key: v.last_key || null, last_size: v.last_size || null, last_sha256: v.last_sha256 || null, stored: mine(v.sent || [], c).filter((x) => x.checked !== false).length,
  };
}

module.exports = { KEEP_BY_HAND, KEEP_MAX, change, checkStored, forget, onTargetResult, outdated, publicSettings, result, sendDaily, sendNow, settings };
