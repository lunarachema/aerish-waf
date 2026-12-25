'use strict';
// The key that signs session cookies and the audit anchor. CONSOLE_SECRET normally
// supplies it; without one, a random key is created once in the data folder.
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

function storedKey(dir) {
  const file = path.join(dir, 'console-secret');
  const read = () => { const k = fs.readFileSync(file, 'utf8').trim(); if (!/^[0-9a-f]{64}$/.test(k)) throw new Error(file + ' is damaged'); return k; };
  let damaged = false;
  try { return read(); } catch (e) { damaged = /is damaged$/.test(e.message); if (damaged) console.error('[aerish-console] ' + e.message + '; using a temporary key until it is removed or repaired'); }
  const key = crypto.randomBytes(32).toString('hex');
  // On the first start of a new installation the data folder does not exist yet.
  // 'wx' never replaces a key another process just wrote.
  let failed;
  try { fs.mkdirSync(dir, { recursive: true }); fs.writeFileSync(file, key + '\n', { mode: 0o600, flag: 'wx' }); return key; } catch (e) { failed = e; }
  try { return read(); } catch (_) { /* said below, or above when it is damaged */ }
  if (!damaged) console.error('[aerish-console] the signing key cannot be stored (' + failed.message + '); after a restart everybody has to sign in again');
  return key;
}

module.exports = { storedKey };
