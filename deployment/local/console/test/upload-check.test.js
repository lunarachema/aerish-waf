'use strict';
const assert = require('node:assert/strict');
const { before, test } = require('node:test');
const { startConsole } = require('./helper');

let c; let admin;
before(async () => { c = await startConsole(); admin = await c.login(); });
const stored = (id) => c.read('sites.json').find((s) => s.id === id);

test('checking uploaded files is off until someone turns it on, survives other changes, and rolls back', async () => {
  const made = await admin.post('/api/sites', { domain: 'unggah.test', origins: [{ scheme: 'http', host: '10.0.0.1', port: '80' }], tls: 'off' });
  assert.equal(made.status, 201, made.text);
  const { id } = made.body.site;
  assert.equal((stored(id).upload_check || {}).mode || 'off', 'off');

  const on = await admin.patch('/api/sites/' + id, { upload_check: { mode: 'block', allow: ['.JPG', 'pdf', 'jpg'], block_archives: true } });
  assert.equal(on.status, 200, on.text);
  const want = { mode: 'block', allow: ['jpg', 'pdf'], block_archives: true };
  assert.deepEqual(stored(id).upload_check, want);
  assert.equal((await admin.patch('/api/sites/' + id, { conn_limit: 40 })).status, 200);
  assert.deepEqual(stored(id).upload_check, want);

  const back = await admin.post('/api/sites/' + id + '/rollback', { version: 1 });
  assert.equal(back.status, 200, back.text);
  assert.equal((stored(id).upload_check || {}).mode || 'off', 'off');

  for (const [value, field] of [[{ mode: 'ya' }, 'upload_check.mode'], [{ mode: 'block', allow: ['pdf', 'tar.gz'] }, 'upload_check.allow[1]'], [{ mode: 'block', allow: 7 }, 'upload_check.allow'], [{ mode: 'block', extra: 1 }, 'upload_check.extra'], ['block', 'upload_check']]) {
    const r = await admin.patch('/api/sites/' + id, { upload_check: value });
    assert.equal(r.status, 400, JSON.stringify(value));
    assert.equal(r.body.field, field, r.text);
  }
});
