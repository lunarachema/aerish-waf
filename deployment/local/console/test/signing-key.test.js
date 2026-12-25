'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { storedKey } = require('../lib/signing-key');

test('the signing key is kept from the very first start, when the data folder does not exist yet', (t) => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'aerish-key-')); t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const dir = path.join(root, 'data', 'console');
  const key = storedKey(dir);
  assert.match(key, /^[0-9a-f]{64}$/);
  assert.equal(storedKey(dir), key, 'a restart finds the same key');
  assert.equal(fs.statSync(path.join(dir, 'console-secret')).mode & 0o777, 0o600);
});

test('a signing key that cannot be stored is reported', (t) => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'aerish-key-')); t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  fs.writeFileSync(path.join(root, 'file'), '');
  const said = []; t.mock.method(console, 'error', (m) => said.push(m));
  assert.match(storedKey(path.join(root, 'file')), /^[0-9a-f]{64}$/);
  assert.match(said.join('\n'), /cannot be stored/);
});
