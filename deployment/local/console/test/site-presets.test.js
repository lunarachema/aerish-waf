'use strict';
// ---------------------------------------------------------------------------
// The presets. deployment/dev/coraza/testdata/app_presets.json holds what a site has after it
// was made with one of them; the engine test TestPresets sends the requests of the same
// applications (testdata/apps) through the real rules with it. After a change of a preset:
//   UPDATE_CONTRACT=1 node --test test/site-presets.test.js
// ---------------------------------------------------------------------------
process.env.WAF_ENGINE = 'coraza';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { PRESETS, presetSettings } = require('../lib/site-presets');
const { FIELDS } = require('../lib/site-fields');
const { Problems } = require('../lib/check');

const DATA = path.join(__dirname, '../../../dev/coraza/testdata'); const FILE = path.join(DATA, 'app_presets.json');
const APPS = fs.readdirSync(path.join(DATA, 'apps')).map((f) => f.replace('.jsonl', '')).sort();
// As the Console stores it: with the defaults of every entry.
const checked = (id) => { const c = new Problems(); const settings = Object.fromEntries(Object.entries(presetSettings(id)).map(([k, v]) => [k, FIELDS[k][0](v, k, c)])); assert.deepEqual(c.errors, [], id); return settings; };

test('the file for the engine is the presets as they are now', () => {
  assert.deepEqual(APPS.filter((a) => !PRESETS.some((p) => p.id === a)), [], 'every application with test data has a preset');
  const now = JSON.stringify(Object.fromEntries(APPS.map((a) => [a, checked(a)])), null, 1) + '\n';
  if (process.env.UPDATE_CONTRACT) fs.writeFileSync(FILE, now);
  assert.ok(fs.readFileSync(FILE, 'utf8') === now, 'the presets changed: UPDATE_CONTRACT=1 node --test test/site-presets.test.js');
});

test('exceptions of a preset are narrow, have a reason, and the person reads how many there are', () => {
  for (const p of PRESETS) {
    const list = p.settings.rule_exceptions || []; const said = p.changes.join(' ').match(/(\d+) narrow exceptions/);
    assert.equal(said ? Number(said[1]) : 0, list.length, p.id);
    for (const e of list) assert.ok(e.scoped === true && e.path && e.param && (e.method || e.param === 'REQUEST_BASENAME') && e.reason && !e.expires_at && !(e.path === '/' && e.path_match === 'prefix'), p.id + ' ' + JSON.stringify(e));
    assert.deepEqual((p.settings.bypass_rules || []), [], p.id + ': nothing is left without inspection');
  }
});
