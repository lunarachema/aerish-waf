'use strict';
// Certificates of deleted or renamed sites, and uploaded ones that an automatic one replaced. An
// uploaded private key exists nowhere else, so the files are kept for 30 days in
// <data>/removed-certs/<name>-<time>/ (readable by the Console's user only) before they are
// really gone.
const fs = require('fs');
const path = require('path');
const { certPaths, folderOf } = require('./cert-files');
const { STORE } = require('./config');

const DIR = path.join(path.dirname(STORE), 'removed-certs');
const KEEP_MS = 30 * 24 * 60 * 60 * 1000;

function purge(now = Date.now()) {
  let names = []; try { names = fs.readdirSync(DIR); } catch (_) { return; }
  for (const n of names) {
    const time = Number((n.match(/-(\d{13})$/) || [])[1]);
    if (time && now - time > KEEP_MS) fs.rmSync(path.join(DIR, n), { recursive: true, force: true });
  }
}

// Copy the certificate folder of a name. Returns { from, to, kept }, or null when there is none.
function keepCopy(domain) {
  const from = certPaths(domain).dir;
  let files = [];
  try { files = fs.readdirSync(from, { withFileTypes: true }).filter((e) => !e.isDirectory()).map((e) => e.name); } catch (_) { return null; }
  const to = path.join(DIR, folderOf(domain) + '-' + Date.now());
  fs.mkdirSync(to, { recursive: true, mode: 0o700 });
  const kept = files.map((name) => {
    const data = fs.readFileSync(path.join(from, name));
    fs.writeFileSync(path.join(to, name), data, { mode: 0o600 });
    return { name, data, mode: fs.statSync(path.join(from, name)).mode & 0o777 };
  });
  return { from, to, kept };
}

// Move the certificate folder of a name away. Returns undo().
function retire(domain) {
  const copy = keepCopy(domain);
  if (!copy) return () => {};
  const { from, to, kept } = copy;
  const undo = () => {
    fs.mkdirSync(from, { recursive: true });
    for (const f of kept) { fs.writeFileSync(path.join(from, f.name), f.data); fs.chmodSync(path.join(from, f.name), f.mode); }
    fs.rmSync(to, { recursive: true, force: true });
  };
  try { for (const f of kept) fs.rmSync(path.join(from, f.name), { force: true }); } catch (e) { undo(); throw e; }
  try { fs.rmdirSync(from); } catch (_) { /* something else is in there */ }
  purge();
  return undo;
}

module.exports = { DIR, keepCopy, purge, retire };
