'use strict';
const assert = require('node:assert/strict');
const { test } = require('node:test');
const { DICT } = require('../lib/i18n');
const re2 = require('../lib/re2');
const cases = require('./re2-cases.json');

test('expressions are judged and matched exactly like the engine does', () => {
  for (const c of cases) {
    const p = re2.problem((c.ci ? '(?i)' : '') + c.pattern);
    assert.equal(p === null, c.valid, JSON.stringify(c) + ' ' + (p && p.text));
    if (c.valid) assert.equal(re2.matches(c.pattern, c.sample, { ci: c.ci }), c.match, JSON.stringify(c));
  }
});

test('the message names the part that is not supported', () => {
  for (const [pattern, part] of [['^/admin(?!/public)', '(?!'], ['(?<=a)b', '(?<='], ['(a)\\1', '\\1'], ['(?>a)', '(?>'], ['a++', '++'], ['x{2000}', '{2000}'], ['[z-a]', 'z-a'], ['\\Z', '\\Z']]) {
    assert.equal(re2.problem(pattern).params.part, part, pattern);
  }
});

test('large expressions are refused and slow ones cannot hang the Console', () => {
  assert.match(re2.problem('(?:[a-z]{1,30}[0-9]{1,30}){1,300}').text, /too large/);
  const start = process.cpuUsage(); // not the clock: other programs may keep the computer busy
  assert.equal(re2.matches('(a+)+$', 'a'.repeat(3000) + 'b'), false); // minutes with RegExp
  assert.ok(process.cpuUsage(start).user < 2e6);
});

test('every message about an expression is translated', () => {
  const source = require('node:fs').readFileSync(require.resolve('../lib/re2'), 'utf8');
  const texts = [...source.matchAll(/fail\(('(?:[^'\\\n]|\\.)*')/g)].map((m) => Function('return ' + m[1])());
  assert.ok(texts.length > 15);
  assert.deepEqual(texts.filter((s) => !DICT.id[s]), []);
});
