'use strict';
// What the pages say in moments that a finished installation no longer has, and to people who may not do everything.
const assert = require('node:assert/strict');
const { test } = require('node:test');
const { startConsole } = require('./helper');
const { openPage, openTopic } = require('./page-dom');
const { DICT } = require('../lib/i18n');

const FRAME = ['main', 'engine', 'engine-dot', 'engine-text'];
const frame = (answer) => openPage('shell.js', { roots: FRAME, answer: (p) => (p === '/api/status' ? answer() : {}) });
const said = (p) => [p.body.querySelector('#engine-dot').className, p.body.querySelector('#engine-text').textContent];

test('before the first password is changed the top bar does not say that the Console is broken', async () => {
  let p = await frame(() => ({ status: 403, ok: false, error: 'Choose your own password first.' })); assert.deepEqual(said(p), ['dot ', 'WAF status unknown']); p.close();
  p = await frame(() => ({ status: 500, ok: false })); assert.deepEqual(said(p), ['dot danger', 'Console not responding']); p.close();
});

test('every page says that an emergency setting is in use, and only then', async () => {
  const bar = (p) => p.body.querySelector('#engine-override');
  let p = await frame(() => ({ ok: true, engine: { state: 'ok' }, override: null })); assert.equal(bar(p).hidden, true); assert.equal(bar(p).textContent, ''); p.close();
  for (const [mode, tone] of [['off', 'danger'], ['monitor', 'danger'], ['block', 'warn'], [null, 'warn']]) {
    p = await frame(() => ({ ok: true, engine: { state: 'ok' }, override: { mode, word: 'X', title: 'No site blocks attacks right now', text: { key: 'It is {word}. Known are On, DetectionOnly and Off. Every site keeps its own mode.', params: { word: 'X' } } } }));
    assert.equal(bar(p).hidden, false); assert.match(bar(p).textContent, /^No site blocks attacks right nowIt is X\./); assert.ok(bar(p).querySelector('.notice').className.includes(tone), mode + ': ' + bar(p).querySelector('.notice').className); p.close();
  }
});

const SITE = { id: 's1', domain: 'toko.test', aliases: [], origins: [{ scheme: 'http', host: '10.0.0.5', port: 80 }], mode: 'block', policy: 'standard', tls: 'custom', routes: [], rule_exceptions: [], protection: {}, dns: {}, origin_status: [], cert: { source: 'custom', trusted: false, covers_domain: true, days_left: 89 } };
test('a certificate of a company or of Cloudflare is not called temporary', async () => {
  const p = await openPage('page-sites.js', { roots: ['sites', 'add-site'], answer: () => ({ ok: true, sites: [] }) }); const word = (s) => (p.module.problem(s) || [])[1];
  assert.equal(word(SITE), 'Browsers do not know the certificate');
  assert.equal(word({ ...SITE, cert: { ...SITE.cert, source: 'self_signed' } }), 'Certificate is only temporary');
  assert.equal(word({ ...SITE, dns: { state: 'ok', proxy: { name: 'Cloudflare', reached: true, visitor_known: true } } }), undefined, 'only Cloudflare sees it');
  assert.equal(word({ ...SITE, cert: { ...SITE.cert, trusted: true } }), undefined); p.close();
});

const STEPS = ['site', 'dns', 'selftest', 'alerts', 'mfa', 'backup'].map((id) => ({ id, done: id === 'site' }));
const overview = { ok: true, range: '24h', posture: { sites: 1, blocking: 1, engine: 'ok', override: null }, traffic: { requests: 1, blocked: 0, detected: 0, source_ips: 0 }, series: [], top_threats: [], top_sites: [], recent: [], setup: { done: false, steps: STEPS },
  attention: [{ kind: 'virtual_patches', tone: 'warn', params: { error: 'x' }, href: '/system' }, { kind: 'backup_target', tone: 'warn', params: { error: 'x' }, href: '/backup' }] };
test('the overview offers only what the role of a person allows', async () => {
  const links = async (role, o = overview) => { const p = await openPage('page-overview.js', { role, roots: ['overview'], answer: () => o }); const out = p.body.querySelectorAll('.tasks a').map((a) => a.getAttribute('href') || a.href); const text = p.body.textContent; p.close(); return { out, text }; };
  assert.deepEqual((await links('admin')).out, ['/system', '/backup', '/sites', '/sites', '/alerts', '/security', '/backup']);
  assert.deepEqual((await links('operator')).out, ['/system', '/sites', '/sites', '/security']);
  const v = await links('viewer'); assert.deepEqual(v.out, ['/system', '/sites', '/security']); assert.match(v.text, /The last copy did not reach/, 'the news itself stays');
  const done = await links('viewer', { ...overview, setup: { done: false, steps: STEPS.map((s) => ({ ...s, done: !['alerts', 'backup'].includes(s.id) })) } }); assert.doesNotMatch(done.text, /Finish setting up/);
});

test('the overview does not say that sites are protected while an emergency setting is in use', async () => {
  const o = { ...overview, posture: { ...overview.posture, override: { mode: 'monitor', title: 'No site blocks attacks right now' } } };
  const p = await openPage('page-overview.js', { roots: ['overview'], answer: () => o }); assert.match(p.body.querySelector('.posture').textContent, /^No site blocks attacks right now/); assert.ok(p.body.querySelector('.posture').className.includes('danger')); p.close();
});

test('the open topic is moved into view on a narrow screen', async () => {
  const p = await openPage('ui.js'); const row = { scrollWidth: 1800, clientWidth: 390, scrollLeft: 0, getBoundingClientRect: () => ({ left: 0 }) };
  const at = (left) => ({ parentElement: row, offsetWidth: 100, setAttribute() {}, getBoundingClientRect: () => ({ left: left - row.scrollLeft }) });
  p.module.markTab(at(20), false); assert.equal(row.scrollLeft, 0); p.module.markTab(at(1334), true); assert.equal(row.scrollLeft, 1334 - 145);
  row.scrollWidth = 390; row.scrollLeft = 0; p.module.markTab(at(1334), true); assert.equal(row.scrollLeft, 0, 'a list beside the page does not move'); p.close();
});

test('a server installation is told a command and a file, not a variable', async () => {
  const c = await startConsole({ env: { AERISH_CLI: './aerish', LEGO_BIN: process.execPath }, files: { 'sites.json': [{ ...SITE, cert: undefined, tls: 'automatic', protection: undefined, dns: undefined, origin_status: undefined }] } }); const a = await c.login();
  const checks = (await a.get('/api/system')).body.checks; const detail = (id) => { const d = checks.find((x) => x.id === id).detail; return d.key || d; };
  assert.match(detail('certificates'), /\.\/aerish enable https/); assert.match(detail('public_address'), /\.env, for example WAF_PUBLIC_IP=[\s\S]*\.\/aerish start/);
  const s = (await a.get('/api/sites')).body.sites[0]; assert.equal(s.dns.record.text, detail('public_address'));
  const r = (await a.get('/api/certificates/dns')).body; assert.equal(r.problem, 'no_email'); assert.match(r.problem_text, /\.\/aerish enable https/);
  for (const text of [detail('certificates'), detail('public_address'), r.problem_text]) assert.ok(DICT.id[text], text);
  await c.stop();
});

test('the summary of a site says that visitors are still on http, and how the Console gets to know its address', async () => {
  const good = { ...SITE, cert: { ...SITE.cert, trusted: true }, redirect: false, summary: { state: 'blocking' }, dns: { state: 'unknown', record: { configured: false, text: 'Write it into .env.' } } };
  const text = async (site) => { const p = await openTopic('site/summary.js', site, { roots: ['topic', 'toasts'], answer: () => ({ ok: true, events: [], reports: [] }) }); const v = p.body.textContent; await new Promise((done) => setTimeout(done, 20)); p.close(); return v; };
  assert.match(await text(good), /Visitors can still use http:/); assert.match(await text(good), /Write it into \.env\./);
  for (const other of [{ redirect: true }, { tls: 'off' }, { cert: { ...good.cert, trusted: false } }, { dns: { state: 'ok', proxy: { name: 'Cloudflare', reached: true, visitor_known: true } } }]) assert.doesNotMatch(await text({ ...good, ...other }), /still use http:/, JSON.stringify(other));
});
