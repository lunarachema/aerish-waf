'use strict';
// ---------------------------------------------------------------------------
// The backup file: making it, reading it, and nothing else. No change to the
// installation happens here (that is lib/restore.js).
//
// Version 2, without a passphrase (readable JSON, holds no secrets):
//   { kind, version: 2, encrypted: false, secrets_included: false, created_at, console_version,
//     sections: { <id>: { state, count, removed? } }, not_included: [file], sha256, data: { <id>: ... } }
//   state: full | redacted (secrets emptied, `removed` names them) | omitted | empty (nothing stored)
//
// With a passphrase the same object, compressed and encrypted:
//   { kind, version: 2, encrypted: true, secrets_included, created_at, console_version,
//     kdf: { name: 'scrypt', N, r, p, salt }, cipher: 'aes-256-gcm', iv, tag, sha256, data: base64 }
//   Everything outside `data` is authenticated too, so it cannot be edited unnoticed.
//
// Version 1 (older Consoles) can still be read: sites, history, blocklist, accounts.
// The checksum finds damage, not forgery: only the encrypted form proves who made it.
// ---------------------------------------------------------------------------
const crypto = require('crypto');
const path = require('path');
const { promisify } = require('util');
const zlib = require('zlib');
const { STORES, unknownFiles } = require('./backup-stores');
const { readCertificates } = require('./backup-certs');
const { fail } = require('./fail');
const { readJson } = require('./json-store');
const { redact } = require('./redact');
const history = require('./revisions');
const { VERSION } = require('./version');

const KIND = 'aerish-console-backup';
const FORMAT = 2;
const MAX_FILE = 32 * 1024 * 1024;       // what a restore accepts, so also the most an export produces
const MAX_CONTENT = 64 * 1024 * 1024;    // after decompression
const MAX_HISTORY = 24 * 1024 * 1024;    // of all sites together; the rest of the room is for the settings
const KDF = { N: 1 << 16, r: 8, p: 2 };  // 64 MB and about 0.3 s per guess
const MIN_PASSPHRASE = 12;

const scrypt = promisify(crypto.scrypt);
const gzip = promisify(zlib.gzip);
const gunzip = promisify(zlib.gunzip);
const isObject = (v) => !!v && typeof v === 'object' && !Array.isArray(v);
const sha256 = (v) => crypto.createHash('sha256').update(v).digest('hex');
const refuse = (sentence, extra) => { throw fail(400, sentence, null, { field: 'bundle', code: 'bad_backup', ...extra }); };
const DAMAGED = 'This backup is damaged or was changed. Use another copy.';

function countOf(id, v) {
  if (id === 'accounts') return Object.keys(v.users || {}).length;
  if (id === 'bans') return Object.keys(v.bans || {}).length;
  if (id === 'console_access') return (v.ip_allowlist || []).length;
  if (id === 'revisions') return Object.values(v).reduce((n, list) => n + list.length, 0);
  if (Array.isArray(v)) return v.length;
  return ['tokens', 'tv_links', 'blocklist_meta'].includes(id) ? Object.keys(v).length : 1;
}
const checksum = (b) => sha256(JSON.stringify([b.sections, b.data]));

const signed = (b) => ({ ...b, sha256: checksum(b) });
// Everything this installation needs, secrets included: for a copy that stays on the data
// volume or gets encrypted. A damaged file stops it: a backup that silently lacks the
// sites is worse than none. `damaged` (a list) collects them instead, for the copy that
// is made before a restore repairs them.
function collect({ damaged } = {}) {
  const sections = {}; const data = {};
  for (const s of STORES) {
    let value; let shortened = false;
    try { if (s.id === 'revisions') ({ revisions: value, shortened } = history.loadAll(MAX_HISTORY)); else value = readJson(s.file, null, { check: s.check }); } catch (e) {
      if (!damaged) throw fail(500, 'A backup cannot be made because a file of this Console is damaged: {file}. Restore an earlier copy first.', { file: path.basename(s.file) }, { code: 'damaged_store' });
      damaged.push(s.id); sections[s.id] = { state: 'omitted', count: 0 }; continue;
    }
    sections[s.id] = { state: value === null ? 'empty' : 'full', count: value === null ? 0 : countOf(s.id, value), ...(shortened ? { shortened } : {}) };
    if (value !== null) data[s.id] = value;
  }
  data.certificates = readCertificates(data.sites || []);
  sections.certificates = { state: 'full', count: data.certificates.length };
  return signed({
    kind: KIND, version: FORMAT, encrypted: false, secrets_included: true, created_at: new Date().toISOString(), console_version: VERSION,
    sections, not_included: unknownFiles(), sha256: '', data,
  });
}

// The same backup without anything secret, for a readable file.
function withoutSecrets(b) {
  const sections = { ...b.sections }; const data = { ...b.data };
  for (const s of [...STORES, { id: 'certificates', plain: 'none' }]) {
    if (data[s.id] === undefined || s.plain === 'all') continue;
    const { count } = sections[s.id];
    if (s.plain === 'none') { delete data[s.id]; sections[s.id] = { state: 'omitted', count }; continue; }
    const r = s.hide ? s.hide(data[s.id]) : redact(data[s.id], { also: s.also });
    data[s.id] = r.value;
    if (r.removed.length) sections[s.id] = { state: 'redacted', count, removed: r.removed };
  }
  return signed({ ...b, secrets_included: false, sections, data });
}

const header = (e) => Buffer.from(JSON.stringify([e.kind, e.version, e.secrets_included, e.created_at, e.console_version, e.kdf, e.cipher, e.iv]));
async function keyFrom(passphrase, kdf) {
  return scrypt(String(passphrase).normalize('NFC'), Buffer.from(kdf.salt, 'base64'), 32, { N: kdf.N, r: kdf.r, p: kdf.p, maxmem: 130 * kdf.N * kdf.r * kdf.p + (1 << 20) });
}

async function seal(b, passphrase) {
  const e = {
    kind: KIND, version: FORMAT, encrypted: true, secrets_included: b.secrets_included, created_at: b.created_at, console_version: b.console_version,
    kdf: { name: 'scrypt', ...KDF, salt: crypto.randomBytes(16).toString('base64') }, cipher: 'aes-256-gcm', iv: crypto.randomBytes(12).toString('base64'),
  };
  const c = crypto.createCipheriv('aes-256-gcm', await keyFrom(passphrase, e.kdf), Buffer.from(e.iv, 'base64'));
  c.setAAD(header(e));
  const body = Buffer.concat([c.update(await gzip(JSON.stringify(b))), c.final()]);
  return { ...e, tag: c.getAuthTag().toString('base64'), sha256: sha256(body), data: body.toString('base64') };
}

async function unseal(e, passphrase) {
  const k = isObject(e.kdf) ? e.kdf : {};
  // The numbers come from the file: without limits it could ask for all memory.
  const sane = k.name === 'scrypt' && [14, 15, 16, 17].some((n) => k.N === 2 ** n) && k.r === 8 && [1, 2, 3, 4].includes(k.p) &&
    e.cipher === 'aes-256-gcm' && [k.salt, e.iv, e.tag, e.data].every((v) => typeof v === 'string');
  if (!sane) refuse(DAMAGED);
  const body = Buffer.from(e.data, 'base64');
  if (sha256(body) !== e.sha256) refuse(DAMAGED);
  if (!passphrase) throw fail(400, 'This backup is protected. Enter the passphrase you chose when you made it.', null, { field: 'passphrase', code: 'passphrase_needed' });
  let packed;
  try {
    const d = crypto.createDecipheriv('aes-256-gcm', await keyFrom(passphrase, k), Buffer.from(e.iv, 'base64'), { authTagLength: 16 });
    d.setAAD(header(e)); d.setAuthTag(Buffer.from(e.tag, 'base64'));
    packed = Buffer.concat([d.update(body), d.final()]);
  } catch (_) { throw fail(400, 'This passphrase does not open the backup. Check capital letters and spaces.', null, { field: 'passphrase', code: 'passphrase_wrong' }); }
  try { return JSON.parse((await gunzip(packed, { maxOutputLength: MAX_CONTENT })).toString('utf8')); } catch (_) { return refuse(DAMAGED); }
}

// The oldest history goes first when the file would be too large to restore.
function keepHistory(b, perSite) {
  if (!b.data.revisions) return b;
  const revisions = Object.fromEntries(Object.entries(b.data.revisions).map(([id, list]) => [id, list.slice(-perSite)]));
  const out = { ...b, data: { ...b.data, revisions }, sections: { ...b.sections, revisions: { ...b.sections.revisions, count: countOf('revisions', revisions), shortened: true } } };
  return signed(out);
}

// The file to download: { filename, text, secrets_included }. b: from collect() or openFile().
async function exportFile(b, { passphrase, include_secrets: wanted } = {}) {
  const whole = passphrase && wanted !== false && b.secrets_included ? b : withoutSecrets(b);
  for (const perSite of [Infinity, 20, 5, 1]) {
    const part = perSite === Infinity ? whole : keepHistory(whole, perSite);
    const plain = JSON.stringify(part, null, passphrase ? 0 : 2);
    if (Buffer.byteLength(plain) > MAX_CONTENT) continue;
    const text = passphrase ? JSON.stringify(await seal(part, passphrase)) : plain;
    if (Buffer.byteLength(text) <= MAX_FILE) return { filename: filename(b.created_at, !!passphrase), text, secrets_included: whole.secrets_included };
  }
  throw fail(500, 'The configuration is too large for one backup file. Copy the data folder of the Console instead.', null, { code: 'too_large' });
}
const filename = (createdAt, encrypted) => 'aerish-backup-' + createdAt.replace(/[-:]/g, '').replace(/\.\d+/, '') + (encrypted ? '-encrypted' : '') + '.json';

function checkPassphrase(v) {
  if (typeof v !== 'string') throw fail(400, 'Enter a passphrase.', null, { field: 'passphrase' });
  if ([...v].length < MIN_PASSPHRASE) throw fail(400, 'Use a longer passphrase: at least 12 characters. A few unrelated words work well.', null, { field: 'passphrase' });
  if (v.length > 1024) throw fail(400, 'This passphrase is too long.', null, { field: 'passphrase' });
  return v;
}

// --- Reading ------------------------------------------------------------------
function upgradeV1(v) {
  const data = { sites: v.sites, revisions: v.revisions, blocklist: v.global_blocklist, accounts: v.users };
  const sections = Object.fromEntries(Object.keys(data).map((id) => [id, { state: id === 'accounts' && v.secrets_included !== true ? 'redacted' : 'full', count: 0 }]));
  return { kind: KIND, version: 1, secrets_included: v.secrets_included === true, created_at: typeof v.created_at === 'string' ? v.created_at : new Date(0).toISOString(), console_version: null, sections, data };
}

// input: the parsed file, or its text. Returns the checked content
// { version, encrypted, secrets_included, created_at, console_version, sections, data }.
async function openFile(input, passphrase) {
  let b = input;
  if (typeof b === 'string') { try { b = JSON.parse(b); } catch (_) { refuse('This file is damaged or incomplete, or it is not a backup.'); } }
  if (!isObject(b) || b.kind !== KIND) refuse('This file is not a backup of this Console.');
  if (Number.isInteger(b.version) && b.version > FORMAT) refuse('This backup was made by a newer version of the Console. Update this one first.');
  if (b.version !== 1 && b.version !== FORMAT) refuse('This file is not a backup of this Console.');
  const encrypted = b.version === FORMAT && b.encrypted === true;
  if (encrypted) b = await unseal(b, passphrase);
  if (b.version === 1) b = upgradeV1(b);
  else if (!isObject(b.sections) || !isObject(b.data) || b.sha256 !== checksum(b)) refuse(DAMAGED);
  for (const s of STORES) {
    const missing = b.data[s.id] === undefined;
    const state = isObject(b.sections[s.id]) ? b.sections[s.id].state : undefined;
    const contradiction = missing === (state === 'full' || state === 'redacted');
    if (contradiction || (!missing && !s.check(b.data[s.id]))) refuse(DAMAGED, { errors: [{ field: s.id, error: 'This part cannot be read.' }] });
  }
  return { ...b, encrypted };
}

module.exports = { MAX_CONTENT, MAX_FILE, checkPassphrase, collect, exportFile, openFile };
