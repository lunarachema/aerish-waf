'use strict';
// The Coraza containers have no Docker client and no access to the Docker socket.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { test } = require('node:test');
const { startConsole } = require('./helper');

const site = (domain) => ({ domain, tls: 'off', origins: [{ scheme: 'http', host: '10.0.0.1', port: '80' }] });
async function useEverything(c) {
  const admin = await c.login();
  const r = await admin.post('/api/sites', site('a.test'));
  assert.equal(r.status, 201, r.text);
  assert.equal((await admin.patch('/api/sites/' + r.body.site.id, { mode: 'block' })).status, 200);
  await admin.post('/api/blocklist', { ip: '203.0.113.9' });
  await admin.del('/api/sites/' + r.body.site.id);
  return r;
}

test('coraza: no docker process while the control port answers, also from an engine without /validate', async () => {
  const c = await startConsole();
  await useEverything(c);
  c.engine.old = true;
  await useEverything(c);
  assert.deepEqual(c.dockerCalls(), []);
  await c.stop();
});

test('coraza: engine away and no docker program: sites can be saved, nothing is started', async () => {
  const bin = fs.mkdtempSync(path.join(process.env.TMPDIR || '/tmp', 'aerish-empty-path-'));
  const c = await startConsole({ env: { PATH: bin, WAF_CONTROL_URL: 'http://127.0.0.1:9' } });
  const r = await useEverything(c);
  assert.equal(r.body.engine.checked, false, r.text);
  assert.doesNotMatch(c.output, /docker/i);
  await c.stop(); fs.rmdirSync(bin);
});
