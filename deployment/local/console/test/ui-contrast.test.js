'use strict';
// Text stays readable: every text/background pair of the design system, both themes.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { test } = require('node:test');

const css = fs.readFileSync(path.join(__dirname, '..', 'public/css/app.css'), 'utf8');
const tokens = (selector) => Object.fromEntries([...css.slice(css.indexOf(selector + ' {')).split('\n}')[0].matchAll(/--([\w-]+):\s*(#[0-9a-f]{6});/g)].map((m) => [m[1], m[2]]));
const light = tokens(':root'); const dark = { ...light, ...tokens(':root[data-theme="dark"]') };
const lum = (hex) => { const [r, g, b] = [1, 3, 5].map((i) => parseInt(hex.slice(i, i + 2), 16) / 255).map((v) => (v <= 0.03928 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4)); return 0.2126 * r + 0.7152 * g + 0.0722 * b; };
const ratio = (a, b) => { const [x, y] = [lum(a), lum(b)].sort((p, q) => q - p); return (x + 0.05) / (y + 0.05); };
const GROUNDS = ['bg', 'surface', 'surface-2', 'surface-3'];
const PAIRS = [
  ...GROUNDS.flatMap((g) => [['ink', g, 7], ['ink-2', g, 4.5], ['ink-3', g, 4.5]]),
  ...['brand', 'accent', 'ok', 'warn', 'danger'].flatMap((c) => [[c, 'surface', 4.5], [c, c + '-soft', 4.5]]),
  ['on-brand', 'brand-btn', 4.5], ['on-brand', 'brand-btn-hover', 4.5], ['on-danger', 'danger-btn', 4.5], ['on-danger', 'danger-btn-hover', 4.5],
  ['side-ink', 'side', 7], ['side-ink', 'side-active', 4.5], ['side-ink-2', 'side', 4.5], ['ink', 'field', 7], ['ink', 'brand-soft', 7],
  ['c-blocked', 'surface', 3], ['c-detected', 'surface', 3], ['c-traffic', 'surface', 3], ['focus', 'surface', 3], ['focus', 'bg', 3], ['focus', 'side', 3], ['line-strong', 'surface', 3],
];
for (const [name, theme] of [['light', light], ['dark', dark]]) {
  test('contrast, ' + name + ' theme', () => {
    const low = PAIRS.map(([a, b, min]) => [a, b, min, ratio(theme[a], theme[b])]).filter(([, , min, r]) => r < min).map(([a, b, min, r]) => a + ' on ' + b + ': ' + r.toFixed(2) + ' < ' + min);
    assert.deepEqual(low, []);
  });
}
