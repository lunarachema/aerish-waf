'use strict';
const assert = require('node:assert/strict');
const { after, before, test } = require('node:test');
const { startConsole } = require('./helper');
const { until } = require('./stubs');

let c; let admin;
before(async () => { c = await startConsole(); admin = await c.login(); });
after(() => c.stop());

test('settings: defaults, a partial save, and what the engine reads', async () => {
  const d = (await admin.get('/api/settings')).body;
  assert.equal(d.ok, true);
  assert.deepEqual(d.settings, {
    org_name: '', contact: '', support_url: '', alert_language: 'en', require_mfa: false, block_page: { language: 'auto', note: '' },
    threat: { enforce_feeds: null, enforce_bans: null }, auto_ban: { enabled: false, blocks: 10, window_minutes: 10, ban_minutes: 60, exempt: [] },
    session: { idle_minutes: 60 }, approval: { required: false },
  });
  c.engine.calls.length = 0;
  const r = await admin.put('/api/settings', { org_name: ' Klinik Sehat ', support_url: 'https://bantuan.klinik.test/waf', block_page: { note: 'Baris 1\r\nBaris 2' }, threat: { enforce_bans: false } });
  assert.equal(r.status, 200, r.text);
  assert.deepEqual(r.body.changed.sort(), ['block_page.note', 'org_name', 'support_url', 'threat.enforce_bans']);
  assert.equal((await admin.put('/api/settings', { contact: 'it@klinik.test' })).status, 200);
  const e = c.read('engine-settings.json');
  assert.deepEqual(e.block_page, { org_name: 'Klinik Sehat', contact: 'it@klinik.test', support_url: 'https://bantuan.klinik.test/waf', language: 'auto', note: 'Baris 1\nBaris 2' });
  assert.deepEqual(e.threat, { enforce_feeds: null, enforce_bans: false });
  assert.deepEqual(e.auto_ban, { enabled: false, blocks: 10, window_minutes: 10, ban_minutes: 60, exempt: [] });
  assert.match(e.control_key, /^[0-9a-f]{48}$/);
  assert.ok(await until(() => c.engine.calls.some((x) => x.path === '/reload' && x.key === e.control_key)), 'the engine is told at once');
  // Only chosen values are stored, so a later version may improve a default.
  assert.deepEqual(Object.keys(c.read('settings.json')).sort(), ['block_page', 'contact', 'org_name', 'support_url', 'threat', 'updated_at']);
});

test('settings: wrong input is refused with every field named and changes nothing', async () => {
  const stored = JSON.stringify(c.read('settings.json'));
  for (const [body, field] of [
    [{ support_url: 'javascript:alert(1)' }, 'support_url'], [{ support_url: 'data:text/html,x' }, 'support_url'], [{ support_url: 'bantuan.test' }, 'support_url'],
    [{ support_url: 'https://a:b@x.test/' }, 'support_url'], [{ org_name: 'x'.repeat(81) }, 'org_name'], [{ org_name: 'a\nb' }, 'org_name'], [{ org_name: 5 }, 'org_name'],
    [{ block_page: { language: 'fr' } }, 'block_page.language'], [{ block_page: 'x' }, 'block_page'], [{ session: { idle_minutes: 4 } }, 'session.idle_minutes'], [{ session: { idle_minutes: '60' } }, 'session.idle_minutes'],
    [{ threat: { enforce_feeds: 'yes' } }, 'threat.enforce_feeds'], [{ auto_ban: { exempt: ['10.0.0.0/8', 'abc'] } }, 'auto_ban.exempt'], [{ auto_ban: { blocks: 1 } }, 'auto_ban.blocks'],
    [{ colour: 'red' }, 'colour'], [{ require_mfa: 1 }, 'require_mfa'], [JSON.parse('{"__proto__":{"x":1}}'), '__proto__'],
  ]) {
    const r = await admin.put('/api/settings', body);
    assert.equal(r.status, 400, JSON.stringify(body)); assert.equal(r.body.field, field); assert.ok(r.body.error);
  }
  const two = await admin.put('/api/settings', { org_name: 'Baru', contact: 7, session: { idle_minutes: 0 } });
  assert.deepEqual(two.body.errors.map((e) => e.field), ['contact', 'session.idle_minutes']);
  assert.equal(JSON.stringify(c.read('settings.json')), stored);
});

test('settings: second-person approval needs a second person', async () => {
  const r = await admin.put('/api/settings', { approval: { required: true } });
  assert.equal(r.status, 409); assert.equal(r.body.code, 'needs_second_admin');
  await admin.post('/api/users', { username: 'budi', password: 'Kebun-Melati-2026', role: 'admin' });
  assert.equal((await admin.put('/api/settings', { approval: { required: true } })).body.settings.approval.required, true);
  assert.equal((await admin.put('/api/settings', { approval: { required: false } })).body.settings.approval.required, false);
});

test('settings: audited with before and after; a viewer may read but not change', async () => {
  await admin.put('/api/settings', { session: { idle_minutes: 30 } });
  const e = (await admin.get('/api/audit?action=settings.update')).body;
  assert.match(JSON.stringify(e), /session\.idle_minutes: 60 -> 30/);
  await admin.post('/api/users', { username: 'lihat', password: 'Kebun-Teratai-2026', role: 'viewer' });
  const v = await c.login('lihat', 'Kebun-Teratai-2026');
  assert.equal((await v.get('/api/settings')).status, 200);
  assert.equal((await v.put('/api/settings', { org_name: 'x' })).status, 403);
  assert.equal((await admin.del('/api/settings')).status, 405);
});

test('settings: a damaged engine copy is made again', async () => {
  const d = await startConsole({ files: { 'engine-settings.json': '{"control_', 'settings.json': { org_name: 'Sekolah' } } });
  try {
    const a = await d.login();
    assert.equal((await a.put('/api/settings', { contact: 'tu@sekolah.test' })).status, 200);
    assert.equal(d.read('engine-settings.json').block_page.org_name, 'Sekolah');
    const key = d.read('engine-settings.json').control_key;
    for (const f of ['engine-settings.json', 'engine-settings.json.bak']) require('node:fs').writeFileSync(d.file(f), '{');
    assert.equal((await a.put('/api/settings', { contact: 'admin@sekolah.test' })).status, 200);
    assert.equal(d.read('engine-settings.json').control_key, key);
  } finally { await d.stop(); }
});
