'use strict';
// The commands of the last step of "Add a site": how to open the site before its domain moves.
const { test } = require('node:test');
const assert = require('node:assert/strict');
const { pageModule } = require('./helper');

test('the command and the line for the hosts file fit the address of the WAF and the site', async () => {
  const { tryOut } = await pageModule('site/try-out.js'); const site = { domain: 'www.toko.test', aliases: ['toko.test'], tls: 'automatic' };
  assert.deepEqual(tryOut(site, ['203.0.113.10']), { command: 'curl -i -k --resolve www.toko.test:443:203.0.113.10 https://www.toko.test/', hosts: '203.0.113.10 www.toko.test toko.test' });
  assert.equal(tryOut({ ...site, tls: 'off' }, ['203.0.113.10']).command, 'curl -i --resolve www.toko.test:80:203.0.113.10 http://www.toko.test/', 'no certificate, nothing to skip');
  assert.deepEqual(tryOut(site, ['2001:db8::1']), { command: 'curl -i -k --resolve www.toko.test:443:[2001:db8::1] https://www.toko.test/', hosts: '2001:db8::1 www.toko.test toko.test' });
  // Only a name is known: --resolve and the hosts file take addresses alone.
  assert.deepEqual(tryOut(site, ['waf.kantor.test']), { command: 'curl -i -k --connect-to www.toko.test:443:waf.kantor.test:443 https://www.toko.test/', hosts: '' });
  assert.equal(tryOut({ domain: '*.toko.test', tls: 'automatic' }, ['203.0.113.10']).hosts, '203.0.113.10 www.toko.test', 'a name that a browser can open');
  assert.match(tryOut(site, []).command, /--resolve www\.toko\.test:443:WAF-ADDRESS /, 'nobody entered the address yet');
});
