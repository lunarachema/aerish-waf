'use strict';
// ---------------------------------------------------------------------------
// A setting of a site lives in many places, and one that is forgotten fails silently: the
// page does not save it, or the second-person approval does not see it switched off.
//
// The way of a new setting, in order. Places marked with * are checked here.
//   Engine      deployment/dev/coraza: a field in `type site` (config.go), its own file that
//               compiles it and reports wrong values, a line in gatewarnings.go, router.go
//   Kubernetes  ingress_schema_test.go, then UPDATE_SCHEMA=1 go test -run TestWafPolicySchema .
//               writes site-settings.schema.json *; deployment/kubernetes/build-manifest.sh
//   Console     lib/site-fields.js FIELDS * (and CORAZA_ONLY), lib/weaker.js *,
//               lib/policy.js for a surprising combination
//   Page        public/js/page-site.js DEFAULTS, `fields`, form and risks() of a topic in
//               public/js/site/ *, name and text in public/js/site/fields.js *
//   Texts       i18n/id/site.json, server-sites.json (ui-text.test.js finds missing ones)
//   Docs, test  the table in docs/19-console-api.md *, a test like upload-check.test.js
//   Same values for Console and engine: limits() in site-settings.test.js, and wrong values in
//               deployment/dev/coraza/testdata/console_refused.json, which both sides read
// ---------------------------------------------------------------------------
process.env.WAF_ENGINE = 'coraza';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { FIELDS } = require('../lib/site-fields');
const { NEVER_WEAKER, WEAKER } = require('../lib/weaker');

const ROOT = path.join(__dirname, '..', '..', '..', '..');
const PAGE = path.join(__dirname, '..', 'public', 'js', 'site');
const read = (...parts) => fs.readFileSync(path.join(...parts), 'utf8');

// Not in the schema of the cluster on purpose: an Ingress or a route says these itself.
const CONSOLE_ONLY = {
  domain: 'the host of the Ingress', aliases: 'more hosts of the Ingress', origins: 'the Service', origin_options: 'annotations and the Service', tls: 'the TLS part of the Ingress',
  routes: 'the paths of the Ingress with their Services, and its annotations for a sign-in',
};
// The engine knows these already, the Console does not yet. Whoever adds one to the Console
// has to take it off this list; the test says so.
const WAITING = [];

const schema = Object.keys(JSON.parse(read(ROOT, 'deployment', 'kubernetes', 'chart', 'aerish-waf', 'files', 'site-settings.schema.json')).properties);
// The pages are modules for a browser, so their lists are read as text.
const names = (text) => [...text.matchAll(/'([a-z_]+)'/g)].map((m) => m[1]);
const topics = fs.readdirSync(PAGE).flatMap((f) => [...read(PAGE, f).matchAll(/^ {2}(?:id: .*)?fields: \[([^\]]*)\]/gm)].flatMap((m) => names(m[1])));
const block = /\nconst FIELDS = \{\n([\s\S]*?)\n\};/.exec(read(PAGE, 'fields.js'));
const texts = [...block[1].matchAll(/(?:^ {2}|\], )([a-z_]+): \[tx\(/gm)].map((m) => m[1]);
const table = read(ROOT, 'docs', '19-console-api.md').split('### Pengaturan situs')[1].split('\n### ')[0];
const documented = table.split('\n').filter((l) => l.startsWith('| `')).flatMap((l) => [...l.split(' | ')[0].matchAll(/`([a-z_]+)(?:\[\])?`/g)].map((m) => m[1]));

const PLACES = {
  'FIELDS in lib/site-fields.js': Object.keys(FIELDS), 'WEAKER or NEVER_WEAKER in lib/weaker.js': Object.keys({ ...WEAKER, ...NEVER_WEAKER }),
  'FIELDS in public/js/site/fields.js': texts, '`fields` of a topic in public/js/site/': topics, 'the table in docs/19-console-api.md': documented,
};

test('every site setting is in all of its places', () => {
  const all = new Set([...schema, ...Object.keys(FIELDS)]);
  for (const name of all) {
    if (WAITING.includes(name) && !Object.hasOwn(FIELDS, name)) continue;
    for (const [place, list] of Object.entries(PLACES)) assert.ok(list.includes(name), name + ' is missing in ' + place);
    assert.ok(schema.includes(name) || CONSOLE_ONLY[name], name + ' is missing in site-settings.schema.json');
  }
});

test('the places have nothing that does not exist, and the lists of exceptions are up to date', () => {
  const allowed = new Set([...Object.keys(FIELDS), 'cert_pem', 'key_pem']); // sent together with `tls`, never stored
  for (const [place, list] of Object.entries(PLACES)) {
    assert.deepEqual(list.filter((name) => !allowed.has(name)), [], place);
    assert.deepEqual(list.filter((name, i) => list.indexOf(name) !== i), [], 'twice in ' + place);
  }
  assert.deepEqual(Object.keys(WEAKER).filter((name) => NEVER_WEAKER[name]), [], 'a setting is either in WEAKER or in NEVER_WEAKER');
  assert.deepEqual(WAITING.filter((name) => Object.hasOwn(FIELDS, name)), [], 'the Console knows these now: take them off WAITING');
  assert.deepEqual(Object.keys(CONSOLE_ONLY).filter((name) => schema.includes(name)), [], 'the cluster knows these now: take them off CONSOLE_ONLY');
});
