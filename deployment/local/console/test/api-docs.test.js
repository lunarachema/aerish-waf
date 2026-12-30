'use strict';
// Every address of the API stands in docs/19-console-api.md, or scripts of others never find it.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { test } = require('node:test');

const LIB = path.join(__dirname, '../lib');
const read = (f) => fs.readFileSync(path.join(LIB, f), 'utf8');
const guide = fs.readFileSync(path.join(__dirname, '../../../../docs/19-console-api.md'), 'utf8').split('\n### Alamat\n')[1].split('\n### ')[0].replaceAll('\\|', '|');
// `POST …/<id>/restore {mode}` continues the address before it in the same row.
const rows = guide.split('\n').filter((l) => l.startsWith('| `')).map((l) => l.replace(/^\| (.*?) \| .*$/, '$1'));
const NOT_OURS = ['/api/v1', '/api/stats', '/api/events/']; // of Kubernetes; of the charts, under /monitoring

test('every resource of the API is in the guide', () => {
  const table = read('api.js').split('const ROUTES = {')[1].split('\n};')[0];
  const all = [...table.matchAll(/^ {2}'?([a-z-]+)'?: \[/gm)].map((m) => m[1]);
  assert.ok(all.length > 25, 'found ' + all.length);
  assert.deepEqual(all.filter((r) => !new RegExp('/api/' + r + '(?![a-z-])').test(rows.join('\n'))), [], 'missing in docs/19-console-api.md');
});

test('every address that the code compares with is in the guide, with its method', () => {
  const files = fs.readdirSync(LIB).filter((f) => /^api-.*\.js$|^tv-links\.js$/.test(f)); const found = new Set();
  for (const f of files) for (const [, a] of read(f).matchAll(/'((?:[A-Z]+ )?\/api\/[a-z0-9/-]+)'/g)) found.add(a);
  for (const [, a] of read('api-sites.js').matchAll(/case '([A-Z]+ [a-z][a-z-]+)'/g)) found.add(a.replace(' ', ' …/'));
  assert.ok(found.size > 40, 'found ' + found.size);
  const missing = [...found].filter((a) => {
    const [method, address] = a.includes(' ') ? a.split(' ') : ['', a];
    if (NOT_OURS.includes(address)) return false;
    const part = address.replace('…', '').replace(/\/$/, '');
    return !rows.some((r) => new RegExp(part + '(?![a-z-])').test(r) && (!method || new RegExp('\\b' + method + '\\b').test(r)));
  });
  assert.deepEqual(missing, [], 'missing in docs/19-console-api.md');
});

test('the self-test has as many requests as the guide says', () => {
  const { ATTACKS, NORMAL } = require('../lib/selftest-corpus');
  assert.ok(guide.includes(ATTACKS.length + ' varian serangan dan ' + NORMAL.length + ' permintaan wajar'), ATTACKS.length + ' and ' + NORMAL.length);
});
