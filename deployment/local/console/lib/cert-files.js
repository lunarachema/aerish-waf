'use strict';
// ---------------------------------------------------------------------------
// The certificate folder, shared with the WAF engine (which only reads it):
//
//   <CERTS_DIR>/<domain>/fullchain.pem, privkey.pem    one site
//   <CERTS_DIR>/_.a.test/...                           *.a.test: every name directly below
//                                                      a.test without a folder of its own
//   <folder>/source.json                               where the pair came from (no secret)
//
// ACCESS TO THE KEYS. The engine is another user (uid and gid 65532 in the shipped image),
// so keys belong to group CERT_GID with mode 0640, in folders with mode 0750. That needs
// the right to change the group: the Console container runs as root and has it. Where it
// does not work, keys stay readable for every account (0644), because a key the engine
// cannot read means no HTTPS at all; accessProblems() says so and the page shows it.
// ---------------------------------------------------------------------------
const fs = require('fs');
const path = require('path');
const { CERTS_DIR, LEGO_DATA } = require('./config');
const { HttpError } = require('./http');

const ENGINE_GID = 65532;
const CERT_GID = /^\d+$/.test(process.env.CERT_GID || '') ? Number(process.env.CERT_GID) : ENGINE_GID;

// Names come from requests: nothing but host name characters may become a path.
function folderOf(name) {
  const n = String(name || '').toLowerCase().replace(/^\*\./, '_.');
  if (!/^(_\.)?[a-z0-9_-]+(\.[a-z0-9_-]+)*$/.test(n)) throw new HttpError(400, 'Enter a host name such as app.example.com.', { field: 'domain', code: 'bad_domain' });
  return n;
}
// The folder of exactly this name ("a.test" or "*.a.test"): where its pair is written.
function certPaths(name) {
  const dir = path.join(CERTS_DIR, folderOf(name));
  return { dir, cert: path.join(dir, 'fullchain.pem'), key: path.join(dir, 'privkey.pem'), clientCa: path.join(dir, 'client-ca.pem'), source: path.join(dir, 'source.json') };
}
const complete = (p) => fs.existsSync(p.cert) && fs.existsSync(p.key);
const wildcardOf = (domain) => (/^[^.*_]+\.[^.]+\./.test(domain + '.') ? '*' + domain.slice(domain.indexOf('.')) : null);

// The files the engine uses for this name: its own folder, else the wildcard above it.
function servingPaths(domain) {
  const own = certPaths(domain); const wild = wildcardOf(domain);
  if (complete(own) || !wild) return own;
  const shared = certPaths(wild);
  return complete(shared) ? shared : own;
}
const hasCert = (domain) => complete(servingPaths(domain));

// ---- Access ---------------------------------------------------------------
const problems = new Map(); // path -> why other accounts can read it
function setAccess(file, { dir = false, secret = false } = {}) {
  let grouped = true;
  try { fs.chownSync(file, fs.statSync(file).uid, CERT_GID); } catch (_) { grouped = false; }
  const open = dir ? 0o755 : 0o644; const closed = dir ? 0o750 : 0o640;
  try { fs.chmodSync(file, grouped && (dir || secret) ? closed : open); } catch (e) {
    // Another owner. Only a problem when the key is open to everybody now.
    if (secret && (fs.statSync(file).mode & 0o004)) problems.set(file, e.code || 'error');
    return;
  }
  if (secret && !grouped) problems.set(file, 'group'); else problems.delete(file);
}
function secureFolder(p) {
  for (const [file, opts] of [[p.key, { secret: true }], [p.cert, {}], [p.source, {}], [p.clientCa, {}], [p.dir, { dir: true }]]) if (fs.existsSync(file)) setAccess(file, opts);
}
// At start: the folders of our own sites. Folders of others may have other readers.
function secureAll(domains) {
  for (const d of domains) { try { secureFolder(servingPaths(d)); } catch (e) { console.warn('[certificates] ' + d + ': ' + e.message); } }
  try { fs.chmodSync(LEGO_DATA, 0o700); } catch (_) { /* not used yet */ }
  if (accessProblems().length) {
    console.warn('[certificates] WARNING: every account on this server can read ' + accessProblems().length + ' private key(s). Run the Console as root, or give it a group it shares with the WAF engine (CERT_GID, now ' + CERT_GID + ').');
  }
}
// [{ folder, reason }] of keys every account on this machine can read.
function accessProblems() {
  for (const f of problems.keys()) if (!fs.existsSync(f)) problems.delete(f);
  return [...problems].map(([f, reason]) => ({ folder: path.basename(path.dirname(f)), reason }));
}

// ---- Writing --------------------------------------------------------------
// Replace the pair of a name (null = remove it). Returns undo(), which puts the previous
// files back. Each file is replaced in one step and with its final access rights, so the
// engine never sees half a file; the key goes first, because the engine reloads when the
// certificate changes and keeps the old pair while the two do not match.
function replaceCert(name, pair) {
  const p = certPaths(name);
  const files = [p.key, p.source, p.cert];
  const before = files.map((f) => { try { return fs.readFileSync(f); } catch (_) { return null; } });
  const write = (contents) => {
    const empty = contents.every((c) => c === null);
    if (!empty) { fs.mkdirSync(p.dir, { recursive: true }); setAccess(p.dir, { dir: true }); }
    files.forEach((file, i) => {
      if (contents[i] === null) { fs.rmSync(file, { force: true }); return; }
      const tmp = file + '.new';
      fs.rmSync(tmp, { force: true });
      fs.writeFileSync(tmp, contents[i], { mode: 0o600 });
      setAccess(tmp, { secret: file === p.key });
      if (problems.delete(tmp)) problems.set(file, 'group'); else problems.delete(file);
      fs.renameSync(tmp, file);
    });
    if (empty) { try { fs.rmdirSync(p.dir); } catch (_) { /* other files remain, or it never existed */ } }
  };
  const note = pair && JSON.stringify({ fingerprint: pair.fingerprint, source: pair.source || 'custom', directory: pair.directory || null, installed_at: new Date().toISOString() }) + '\n';
  write(pair ? [pair.keyPem, note, pair.certPem] : [null, null, null]);
  return () => write(before);
}

module.exports = { CERT_GID, accessProblems, certPaths, folderOf, hasCert, replaceCert, secureAll, servingPaths, wildcardOf };
