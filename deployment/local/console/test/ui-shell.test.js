'use strict';
const assert = require('node:assert');
const test = require('node:test');

test('explanations sit behind a (?) that works without a script; pages arrive with a skeleton', () => {
  const pages = require('../lib/pages');
  const req = { headers: { cookie: 'aerish_lang=id' } };
  for (const p of ['/', '/sites', '/sites/new', '/sites/abc', '/events', '/alerts', '/users', '/system', '/security', '/backup', '/blocklist', '/certificates', '/audit', '/reports', '/monitoring']) {
    const html = pages.renderPage(req, pages.match(p).page, { user: 'a', role: 'admin' });
    assert.ok(!/%%|\{\{/.test(html), p + ' has a placeholder left');
    assert.match(html, /class="skeleton/, p + ' has no skeleton');
    for (const [, id] of html.matchAll(/popovertarget="([^"]+)"/g)) assert.ok(html.includes('id="' + id + '" popover="auto"'), p + ': hint without text');
    assert.ok(!/<div class="page-head[^>]*>[\s\S]*?<p[ >]/.test(html), p + ' shows its explanation in the open');
  }
  assert.equal(pages.match('/sites/new').page.id, 'sites');
});

test('the frame: bar, menu and page side by side; the folded menu is known before first paint', () => {
  const fs = require('node:fs'); const path = require('node:path'); const vm = require('node:vm'); const pages = require('../lib/pages');
  const html = pages.renderPage({ headers: { cookie: 'aerish_lang=id' } }, pages.match('/sites').page, { user: 'a', role: 'viewer', org: '<b>Yayasan</b>' });
  assert.match(html, /<div class="shell">\s*<header class="topbar">[\s\S]*<\/header>\s*<aside class="side" id="side">[\s\S]*<\/aside>\s*<main class="content" id="main"/);
  assert.match(html, /id="nav-close"[^>]*aria-label="Tutup menu"/); assert.match(html, /id="side-fold"[^>]*aria-controls="side"/);
  assert.equal(html.match(/aria-current="page"/g).length, 1); assert.ok(!html.includes('<b>Yayasan</b>'));
  const boot = fs.readFileSync(path.join(__dirname, '../public/js/boot.js'), 'utf8');
  const side = (localStorage) => { const got = {}; vm.runInNewContext(boot, { localStorage, window: {}, document: { documentElement: { setAttribute: (k, v) => { got[k] = v; } } } }); return got['data-side']; };
  assert.equal(side({ getItem: (k) => (k === 'aerish-side' ? 'rail' : null) }), 'rail'); assert.equal(side({ getItem: () => null }), 'open');
  assert.equal(side({ getItem: () => { throw new Error('blocked'); } }), 'open');
});

test('every action in the audit trail has a plain name', () => {
  const fs = require('node:fs'); const path = require('node:path'); const root = path.join(__dirname, '..');
  const names = fs.readFileSync(path.join(root, 'public/js/audit-names.js'), 'utf8');
  const files = (d) => fs.readdirSync(d, { withFileTypes: true }).flatMap((e) => (e.isDirectory() ? files(path.join(d, e.name)) : e.name.endsWith('.js') ? [path.join(d, e.name)] : []));
  const missing = new Set();
  for (const f of [...files(path.join(root, 'lib')), path.join(root, 'server.js')]) {
    for (const [, a] of fs.readFileSync(f, 'utf8').matchAll(/(?:auditLog\([^,()]+, |\baction: )'([a-z_]+(?:\.[a-z_]+)+)'/g)) if (!names.includes("'" + a + "': tx(")) missing.add(a);
  }
  assert.deepEqual([...missing], []);
});
