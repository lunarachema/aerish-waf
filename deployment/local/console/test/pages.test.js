'use strict';
// What the pages of the Console send and show, with their real controls (page-dom.js).
const assert = require('node:assert/strict');
const { test } = require('node:test');
const { openPage, openTopic } = require('./page-dom');

const DAY = 86400000;
const sentTo = (p, path) => p.sent.filter((x) => x.method !== 'GET' && x.path === path).map((x) => x.body);
// null, and not a missing value: without one the server takes 90 days.
const forGood = (body) => assert.ok(body && 'expires_at' in body && body.expires_at === null, JSON.stringify(body));
const inDays = (body, n) => assert.ok(Math.abs(Date.parse(body.expires_at) - Date.now() - n * DAY) < 60000, JSON.stringify(body));

const EVENT = { id: 'e1', ts: new Date().toISOString(), host: 'a.test', path: '/cari', method: 'GET', ip: '198.51.100.7', action: 'blocked', threat: 'sqli', rule_id: 942100, matched: [{ rule_id: 942100, rule_title: 'x', variable: 'ARGS:q' }] };
const eventPage = () => openPage('page-events.js', { role: 'operator', roots: ['events', 'export', 'toasts'], address: '/events?id=e1', answer: (path) => {
  if (path.startsWith('/api/events/e1')) return { ok: true, event: EVENT, can_except: true, exception: { rules: [{ rule_id: 942100, param: 'ARGS:q' }], path: '/cari' }, companions: [], site: { id: 's1', domain: 'a.test' }, ip_state: {}, related: {}, explain: {} };
  if (path.startsWith('/api/events')) return { ok: true, events: [EVENT], facets: null };
  return path === '/api/sites' ? { ok: true, sites: [] } : { ok: true };
} });

test('"For good" has no end: an exception made from an event, and an address blocked from there', async () => {
  for (const [days, check] of [['', forGood], ['7', (b) => inDays(b, 7)]]) {
    let p = await eventPage();
    try {
      await p.press('This was a mistake'); if (days) p.control('How long?').set(days); // "For good" is what is chosen first
      await p.press('Let it through'); check(sentTo(p, '/api/sites/s1/exceptions')[0]);
    } finally { p.close(); }
    p = await eventPage();
    try {
      await p.press('Block this address'); p.control('How long?').set(days);
      await p.press('Block'); check(sentTo(p, '/api/blocklist')[0]);
    } finally { p.close(); }
  }
});

const LIST = { '/api/blocklist': { ok: true, entries: [], total: 0 }, '/api/threat/bans': { ok: true, bans: [{ ip: '203.0.113.8', source: 'auto', blocks: 12, until: new Date(Date.now() + DAY).toISOString() }] } };
const blockPage = (role) => openPage('page-blocklist.js', { role, roots: ['blocklist', 'toasts'], address: '/blocklist', answer: (path) => LIST[path.split('?')[0]] || { ok: true, sites: [], feeds: [], enforced: {}, auto_ban: {} } });

test('the page of blocked addresses: "For good" has no end, and whoever may lift a ban sees the button', async () => {
  const p = await blockPage('operator');
  try {
    assert.equal(p.buttons('Let in').length, 1, p.body.textContent);
    await p.press('Block addresses'); const field = p.body.querySelectorAll('input').find((x) => x.getAttribute('placeholder') && /\d\.\d/.test(x.getAttribute('placeholder')));
    field.value = '203.0.113.9'; field.fire('keydown', { key: 'Enter' }); p.control('How long?').set(''); await p.press('Block');
    forGood(sentTo(p, '/api/blocklist')[0]);
  } finally { p.close(); }
  const v = await blockPage('viewer');
  try { assert.match(v.body.textContent, /203\.0\.113\.8/); assert.equal(v.buttons('Let in').length, 0); } finally { v.close(); }
});

// ---- The page of a site -------------------------------------------------------------------
const boxes = (el) => el.querySelectorAll('input').filter((x) => x.type === 'checkbox');
const ticked = (el) => boxes(el).filter((x) => x.checked).map((x) => x.value);
const API = { api_security: { allowed_methods: ['GET', 'REPORT'] }, crs_allowed_methods: ['GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS', 'PROPFIND', 'MKCALENDAR', 'ACL'] };

test('request methods the page has no box for stay, and are shown', async () => {
  const p = await openTopic('site/api.js', API);
  try {
    const crs = p.body.querySelector('[data-field="crs_allowed_methods"]'); assert.deepEqual(ticked(crs), ['PROPFIND', 'MKCALENDAR', 'ACL']);
    boxes(crs).find((x) => x.value === 'LOCK').click();
    assert.deepEqual([...p.draft.crs_allowed_methods].sort(), [...API.crs_allowed_methods, 'LOCK'].sort());
    boxes(crs).find((x) => x.value === 'ACL').click(); assert.ok(!p.draft.crs_allowed_methods.includes('ACL'), 'and can be taken away');
    const own = p.body.querySelector('[data-field="api_security.allowed_methods"]'); assert.deepEqual(ticked(own), ['GET', 'REPORT']);
    boxes(own).find((x) => x.value === 'POST').click(); assert.deepEqual([...p.draft.api_security.allowed_methods].sort(), ['GET', 'POST', 'REPORT']);
  } finally { p.close(); }
  // None chosen means the standard ones: nothing appears that nobody set.
  const q = await openTopic('site/api.js', { api_security: {}, crs_allowed_methods: [] });
  try {
    const crs = q.body.querySelector('[data-field="crs_allowed_methods"]'); assert.deepEqual(ticked(crs), []); assert.ok(boxes(crs).some((x) => x.value === 'MKCALENDAR')); assert.ok(!boxes(crs).some((x) => x.value === 'GET'));
    boxes(crs).find((x) => x.value === 'LOCK').click(); boxes(crs).find((x) => x.value === 'LOCK').click(); assert.deepEqual(q.draft.crs_allowed_methods, []);
  } finally { q.close(); }
});

// Without the method the exception would be for all of them.
test('an exception for an unusual method keeps it when somebody edits something else', async () => {
  const p = await openPage('site/exceptions.js');
  try {
    const x = { rule_ids: [920440], scoped: true, enabled: true, path: '/dav/', path_match: 'prefix', param: 'REQUEST_BASENAME', method: 'PROPFIND' };
    const f = p.module.exceptionForm(x); p.body.append(...f.body); assert.deepEqual(f.read(), x); assert.match(p.body.textContent, /name of the file/);
  } finally { p.close(); }
});

const cert = (renewal, more) => ({ source: 'custom', issuer: 'Penerbit', names: ['a.test'], not_after: '2027-03-01T00:00:00.000Z', days_left: 60, trusted: true, covers_domain: true, renewal, ...more });
const https = (site, options) => openTopic('site/https.js', { id: 's1', domain: 'a.test', tls: 'automatic', tls_min: '1.2', mtls: { enabled: false }, ...site }, { roots: ['topic', 'toasts'], ...options });

test('an uploaded certificate on "automatic": the page says until when it stays, or that nobody renews it', async () => {
  let p = await https({ cert: cert({ auto: true, state: 'ok', next_attempt: '2027-01-30T00:00:00.000Z' }) });
  try {
    assert.match(p.body.textContent, /stays in use until .*2027.*then an automatic one takes its place/);
    await p.press('Request a certificate now'); assert.deepEqual(sentTo(p, '/api/sites/s1/issue-cert'), [], 'asks first'); assert.match(p.body.textContent, /takes the place of yours/);
    await p.press('Request a certificate now'); assert.equal(sentTo(p, '/api/sites/s1/issue-cert').length, 1);
  } finally { p.close(); }
  p = await https({ cert: cert({ auto: false, state: 'manual', reason: 'Automatic certificates are switched off (ACME_ENABLED). Request one here, or upload your own.' }) });
  try { assert.match(p.body.textContent, /switched off \(ACME_ENABLED\)/); assert.doesNotMatch(p.body.textContent, /takes its place/); } finally { p.close(); }
  p = await https({ tls: 'custom', cert: cert({ auto: false, state: 'manual', reason: 'x' }) });
  try {
    assert.doesNotMatch(p.body.textContent, /stays in use/); p.body.querySelectorAll('input').find((x) => x.type === 'radio' && x.value === 'automatic').set(true);
    assert.equal(p.draft.tls, 'automatic'); assert.match(p.body.textContent, /stays in use at first/);
  } finally { p.close(); }
});
