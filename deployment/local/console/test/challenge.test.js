'use strict';
// The browser check of the nginx engine must also work on a site without HTTPS, where
// browsers have no crypto.subtle.
const assert = require('node:assert');
const crypto = require('node:crypto');
const test = require('node:test');
const vm = require('node:vm');
const { startConsole } = require('./helper');

test('the page solves its puzzle in a browser without crypto.subtle', async () => {
  const c = await startConsole(); const page = await (await fetch('http://127.0.0.1:' + c.port + '/__aerish/challenge', { headers: { 'X-Aerish-CIP': '203.0.113.5' } })).text();
  const script = page.match(/<script>([\s\S]*)<\/script>/)[1]; const shown = { textContent: '', style: {} };
  const answer = await new Promise((done, failed) => {
    vm.runInNewContext(script, {
      window: {}, document: { getElementById: () => shown }, setTimeout, Uint8Array, TextEncoder,
      location: { reload() {} }, JSON, Math, Promise,
      fetch: async (url, o) => { const r = await fetch('http://127.0.0.1:' + c.port + url, { ...o, headers: { ...o.headers, 'X-Aerish-CIP': '203.0.113.5' } }); done(r); return r; },
    });
    setTimeout(() => failed(new Error('no answer: ' + shown.textContent)), 90000).unref() // a busy computer needs a while;
  });
  assert.equal(answer.status, 200); assert.match(answer.headers.get('set-cookie'), /HttpOnly/);
  await c.stop();
});
test('its SHA-256 equals the real one for every length', () => {
  const { sha256Hex } = require('../lib/challenge');
  for (let n = 0; n < 140; n += 1) { const s = crypto.randomBytes(100).toString('hex').slice(0, n); assert.equal(sha256Hex(s), crypto.createHash('sha256').update(s).digest('hex'), String(n)); }
});
