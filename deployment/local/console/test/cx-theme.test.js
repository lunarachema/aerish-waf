'use strict';
// The shared console theme: its files stay as delivered, and app.css uses its values.
const assert = require('node:assert/strict');
const { spawnSync } = require('node:child_process');
const fs = require('node:fs');
const path = require('node:path');
const { test } = require('node:test');

const CSS = path.join(__dirname, '../public/css/app.css'); const CX = path.join(__dirname, '../public/cx');
const tokens = (file, selector) => { const css = fs.readFileSync(file, 'utf8'); return Object.fromEntries([...css.slice(css.indexOf('\n' + selector + ' {')).split('\n}')[0].matchAll(/--([\w-]+):\s*([^;]+);/g)].map((m) => [m[1], m[2]])); };

test('the theme files are unchanged; change them in the theme package and sync again', () => {
  const r = spawnSync(process.execPath, [path.join(CX, 'cx-verify.mjs')], { encoding: 'utf8' });
  assert.equal(r.status, 0, r.stdout + r.stderr);
});
for (const selector of [':root', ':root[data-theme="dark"]']) test('app.css has the values of the theme, ' + selector, () => {
  const want = tokens(path.join(CX, 'waf.tokens.css'), selector); const have = tokens(CSS, selector);
  assert.ok(Object.keys(want).length > 25);
  assert.deepEqual(Object.fromEntries(Object.keys(want).map((k) => [k, have[k]])), want);
});
