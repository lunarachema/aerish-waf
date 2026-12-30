'use strict';
// The history of the sites: one file per site, the way there from the one file of before,
// and what happens when something breaks in the middle (console-2).
const assert = require('node:assert/strict');
const { execFile, spawnSync } = require('node:child_process');
const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { test } = require('node:test');
const { startConsole } = require('./helper');

const DAY = 24 * 60 * 60 * 1000;
const ago = (days) => new Date(Date.now() - days * DAY).toISOString();
const site = (id, extra) => ({ id, domain: id + '.test', origins: [{ scheme: 'http', host: '10.0.0.1', port: '80', addr: '10.0.0.1:80' }], policy: 'standard', mode: 'monitor', tls: 'off', ...extra });
const version = (s, rev, days, extra = {}) => ({ rev, ts: ago(days), actor: 'siti', note: 'update', full: true, snapshot: { ...s, id: undefined, mode: rev % 2 ? 'monitor' : 'block', ...extra } });
const SITES = [site('aaaa'), site('bbbb'), site('cccc')];
// Texts that look like the lines the reader goes by, a site without entries, and one that was deleted.
const TRICKY = { description: 'x\n    {\n    },\n  ]\n}', value: '"]: [\\', unit: 'müßig 日本' };
const OLD = { aaaa: [version(SITES[0], 1, 40), version(SITES[0], 2, 30), version(SITES[0], 3, 20, { custom_rules: [TRICKY] })], bbbb: [version(SITES[1], 7, 10)], cccc: [], gone1: [version(site('gone1'), 1, 100)] };
const text = (v) => JSON.stringify(v, null, 2); // as the versions before wrote it

function folder(files) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'aerish-history-'));
  for (const [name, v] of Object.entries(files)) fs.writeFileSync(path.join(dir, name), typeof v === 'string' ? v : text(v));
  return dir;
}
// Runs code with the history of this folder in a process of its own; `h` is the module.
function inside(dir, code, { env = {}, args = [] } = {}) {
  const r = spawnSync(process.execPath, [...args, '-e', 'const fs = require("fs"); const h = require("./lib/revisions"); (async () => {' + code + '})();'], { cwd: path.join(__dirname, '..'), encoding: 'utf8', maxBuffer: 1 << 28, env: { ...process.env, WAF_ENGINE: 'coraza', STORE: path.join(dir, 'sites.json'), REVISIONS_STORE: '', ...env } });
  return { ...r, value: () => { assert.equal(r.status, 0, r.stderr); return JSON.parse(r.stdout.split('\n').filter((l) => l.startsWith('=')).pop().slice(1)); } };
}
const say = (js) => 'console.log("=" + JSON.stringify(' + js + '));';
const all = 'h.open(); ' + say('Object.fromEntries(Object.entries(h.loadAll(1e9).revisions || {}).map(([k, l]) => [k, l]))');
const plain = (v) => JSON.parse(JSON.stringify(v));

test('the history moves from one file to one file per site and is the same as before', async () => {
  const c = await startConsole({ files: { 'sites.json': SITES, 'site-revisions.json': text(OLD) } }); const a = await c.login();
  const list = async (id) => (await a.get('/api/sites/' + id + '/revisions')).body;
  assert.deepEqual((await list('aaaa')).revisions.map((r) => [r.rev, r.actor, r.changed.join()]), [[3, 'siti', 'mode,custom_rules'], [2, 'siti', 'mode'], [1, 'siti', '']]);
  assert.deepEqual((await list('aaaa')).kept, { entries: 50, days: 366, max_mb: 20 });
  assert.deepEqual((await a.get('/api/sites/aaaa/revisions/3')).body.revision, plain(OLD.aaaa[2]));
  assert.ok(!c.exists('site-revisions.json')); assert.equal(fs.readFileSync(c.file('site-revisions.json.migrated'), 'utf8'), text(OLD), 'the old file stays for a while');
  assert.equal((await a.patch('/api/sites/bbbb', { mode: 'off' })).status, 200);
  const other = fs.statSync(c.file('revisions') + '/aaaa.json').mtimeMs;
  assert.deepEqual((await list('bbbb')).revisions.map((r) => r.rev), [8, 7]); assert.equal(fs.statSync(c.file('revisions') + '/aaaa.json').mtimeMs, other, 'a save touches only its own site');
  assert.equal((await a.post('/api/sites/bbbb/rollback', { version: 7 })).body.site.mode, 'monitor');
  // The deleted site is still in the backup, and new files are known there.
  const b = (await a.get('/api/backup/export')).body; assert.deepEqual(Object.keys(b.data.revisions), ['aaaa', 'bbbb', 'cccc', 'gone1'].filter((id) => id in b.data.revisions)); assert.deepEqual(b.data.revisions.gone1, plain(OLD.gone1)); assert.deepEqual(b.not_included, []);
  await c.restart(); assert.deepEqual((await (await c.login()).get('/api/sites/bbbb/revisions')).body.revisions.map((r) => r.rev), [9, 8, 7]);
  await c.stop();
});

test('a crash at any step of the move loses nothing and doubles nothing', () => {
  const want = plain({ aaaa: OLD.aaaa, bbbb: OLD.bbbb, gone1: OLD.gone1 }); let steps = 0;
  for (let stop = 1; stop < 40; stop += 1) {
    const dir = folder({ 'sites.json': SITES, 'site-revisions.json': OLD, 'site-revisions.json.bak': { aaaa: OLD.aaaa.slice(0, 1) } });
    // Every change of a name and every removal is one step; the process dies in front of step `stop`.
    const r = inside(dir, 'let n = 0; for (const k of ["renameSync", "rmSync", "fsyncSync"]) { const f = fs[k]; fs[k] = (...x) => { n += 1; if (n === ' + stop + ') process.exit(77); return f(...x); }; } h.open();');
    if (r.status === 0) { fs.rmSync(dir, { recursive: true }); break; }
    assert.equal(r.status, 77, r.stderr); steps += 1;
    const got = inside(dir, all).value(); for (const id of Object.keys(got)) if (!got[id].length) delete got[id];
    assert.deepEqual(got, want, 'after a crash in step ' + stop); assert.ok(fs.existsSync(path.join(dir, 'site-revisions.json.migrated')) && !fs.existsSync(path.join(dir, 'site-revisions.json')));
    fs.rmSync(dir, { recursive: true });
  }
  assert.ok(steps >= 7, String(steps));
});

test('back to the version before and forward again: both parts of the history join', () => {
  const dir = folder({ 'sites.json': SITES, 'site-revisions.json': OLD }); inside(dir, all).value();
  // The older version found no file, so it began to count again.
  fs.writeFileSync(path.join(dir, 'site-revisions.json'), text({ aaaa: [version(SITES[0], 1, 2), version(SITES[0], 2, 1)] }));
  const got = inside(dir, all).value(); assert.deepEqual(got.aaaa.map((r) => r.rev), [1, 2, 3, 4, 5]); assert.deepEqual(got.bbbb, plain(OLD.bbbb));
  fs.rmSync(dir, { recursive: true });
});

test('a join that is interrupted and begins again adds nothing twice, and neither does a second restore', () => {
  const dir = folder({ 'sites.json': SITES, 'site-revisions.json': OLD }); inside(dir, 'h.open(); await h.recordRevisions([{ id: "aaaa", site: { mode: "off" }, note: "update" }], {});');
  const made = inside(dir, all).value().aaaa; assert.equal(made.length, 4);
  // The older version went on from its own copy, so number 4 is there twice, for two versions.
  const old = { ...OLD, aaaa: [...OLD.aaaa, version(SITES[0], 4, -1), version(SITES[0], 5, -2)] }; fs.writeFileSync(path.join(dir, 'site-revisions.json'), text(old));
  const crash = 'const f = fs.renameSync; fs.renameSync = (a, b) => { if (String(b).endsWith(".migrated")) process.exit(77); f(a, b); }; h.open();';
  for (let i = 0; i < 2; i += 1) assert.equal(inside(dir, crash).status, 77);
  const got = inside(dir, all).value().aaaa; assert.deepEqual(got.map((r) => r.rev), [1, 2, 3, 4, 5, 6]); assert.deepEqual(got.map((r) => r.ts), [...made, ...old.aaaa.slice(3)].map((r) => r.ts));
  const backup = JSON.stringify([version(SITES[0], 1, 35), version(SITES[0], 2, 25)]);
  assert.deepEqual(inside(dir, 'const once = !!h.add("aaaa", ' + backup + '); const again = !!h.add("aaaa", ' + backup + ');' + say('[once, again, h.listRevisions("aaaa").length]')).value(), [true, false, 8]);
  // An id written by hand can be a number.
  assert.equal(inside(dir, 'for (const mode of ["off", "block"]) await h.recordRevisions([{ id: 7, site: { mode }, note: "update" }], {});' + say('h.listRevisions(7).length')).value(), 2);
  fs.rmSync(dir, { recursive: true });
});

test('a damaged history: what can be read is kept, nothing is deleted, and changes go on', () => {
  const whole = text(OLD); const damaged = whole.slice(0, whole.indexOf('"bbbb"') + 60);
  let dir = folder({ 'sites.json': SITES, 'site-revisions.json': damaged, 'site-revisions.json.bak': text({ aaaa: OLD.aaaa.slice(0, 2), bbbb: OLD.bbbb }) });
  let got = inside(dir, all).value(); assert.deepEqual([got.aaaa, got.bbbb], plain([OLD.aaaa, OLD.bbbb]), 'the file and its copy complete each other');
  assert.equal(fs.readFileSync(path.join(dir, 'site-revisions.json.failed'), 'utf8'), damaged); fs.rmSync(dir, { recursive: true });
  dir = folder({ 'sites.json': SITES, 'site-revisions.json': damaged }); got = inside(dir, all).value(); assert.deepEqual(got, plain({ aaaa: OLD.aaaa }));
  // One damaged file of a site: set aside, and the next save starts again.
  fs.writeFileSync(path.join(dir, 'revisions/aaaa.json'), '{"id":"aaaa","revi'); fs.rmSync(path.join(dir, 'revisions/aaaa.json.bak'), { force: true });
  got = inside(dir, 'await h.recordRevisions([{ id: "aaaa", site: ' + JSON.stringify(SITES[0]) + ', note: "update" }], { actor: "siti" });' + all).value();
  assert.deepEqual(got.aaaa.map((r) => r.rev), [1]); assert.equal(fs.readFileSync(path.join(dir, 'revisions/aaaa.json.failed'), 'utf8'), '{"id":"aaaa","revi'); fs.rmSync(dir, { recursive: true });
  // Written by hand without line breaks.
  dir = folder({ 'sites.json': SITES, 'site-revisions.json': JSON.stringify(OLD) }); got = inside(dir, all).value(); assert.deepEqual(got.aaaa, plain(OLD.aaaa)); fs.rmSync(dir, { recursive: true });
});

test('a history larger than the memory moves, saves and is limited per site', () => {
  const dir = folder({ 'sites.json': SITES }); const file = path.join(dir, 'site-revisions.json'); const fd = fs.openSync(file, 'w');
  const big = { api_security: { openapi: { rules: Array.from({ length: 3000 }, (_, i) => ({ path: '/items/' + i + '/' + 'x'.repeat(60), methods: ['GET', 'POST'] })) } } };
  const one = text([version(SITES[0], 1, 1, big)]).split('\n').slice(1, -1).map((l) => '  ' + l).join('\n'); let n = 0;
  fs.writeSync(fd, '{\n  "aaaa": [\n'); for (; n * one.length < 130e6; n += 1) fs.writeSync(fd, (n ? ',\n' : '') + one.replace('"rev": 1', '"rev": ' + (n + 1)));
  fs.writeSync(fd, '\n  ],\n  "bbbb": ' + text(OLD.bbbb).replace(/\n/g, '\n  ') + '\n}'); fs.closeSync(fd);
  const small = { args: ['--max-old-space-size=150'] };
  const save = 'await h.recordRevisions([{ id: "aaaa", site: { mode: "off" }, note: "update" }], {});';
  const r = inside(dir, save + say('[h.listRevisions("aaaa").map((x) => x.rev), h.listRevisions("bbbb").length, h.loadAll(8e6).shortened]'), small).value();
  assert.deepEqual([r[0][0], r[1], r[2]], [n + 1, 1, true]); assert.ok(r[0].length > 20 && r[0].length < n / 2, r[0].length + ' of ' + n + ' versions are left');
  assert.ok(fs.statSync(path.join(dir, 'revisions/aaaa.json')).size < 21 * 1024 * 1024);
  // The limit can be set; the newest two stay whatever they need.
  assert.deepEqual(inside(dir, save + save + say('h.listRevisions("aaaa").map((x) => x.rev)'), { env: { REVISIONS_SITE_MB: '1' } }).value().slice(0, 2), [n + 3, n + 2]);
  // In a backup the site with the longest history gives way, not the others.
  const share = inside(dir, say('Object.entries(h.loadAll(1000).revisions).map(([k, l]) => [k, l.length, l[l.length - 1].rev])')).value(); assert.deepEqual(share, [['aaaa', 3, n + 3], ['bbbb', 1, 7]], 'only the short versions of the first are left');
  fs.rmSync(dir, { recursive: true });
});

test('versions older than a year go, but never below fifty; deleted sites keep theirs for a year', () => {
  const list = (n, days) => Array.from({ length: n }, (_, i) => version(SITES[0], i + 1, days + n - i));
  const dir = folder({ 'sites.json': SITES, 'site-revisions.json': { aaaa: list(70, 500), bbbb: list(70, 10), gone1: list(1, 500), gone2: list(1, 10) } }); inside(dir, 'h.open();');
  const old = path.join(dir, 'revisions/gone1.json'); fs.utimesSync(old, new Date(Date.now() - 400 * DAY), new Date(Date.now() - 400 * DAY));
  const one = (id) => ({ id, site: { mode: 'off' }, note: 'update' });
  const got = inside(dir, 'await h.recordRevisions(' + JSON.stringify([one('aaaa'), one('bbbb')]) + ');' + say('Object.fromEntries(Object.entries(h.loadAll(1e9).revisions).map(([k, l]) => [k, l.length]))')).value();
  assert.deepEqual(got, { aaaa: 50, bbbb: 71, gone2: 1 }); fs.rmSync(dir, { recursive: true });
});

test('a change to hundreds of sites leaves the Console free for others', async (t) => {
  const many = Array.from({ length: 300 }, (_, i) => site('site-' + i)); const history = Object.fromEntries(many.map((s) => [s.id, Array.from({ length: 10 }, (_, i) => version(s, i + 1, 20 - i))]));
  const c = await startConsole({ files: { 'sites.json': many, 'site-revisions.json': text(history) } }); const a = await c.login();
  let on = true; let longest = 0; let answers = 0; const look = (async () => { while (on) { const at = Date.now(); await c.client().get('/healthz'); longest = Math.max(longest, Date.now() - at); answers += 1; await new Promise((r) => { setTimeout(r, 20); }); } })();
  const began = Date.now(); const r = await a.post('/api/sites/bulk', { ids: many.map((s) => s.id), change: { mode: 'off' } }); const took = Date.now() - began; on = false; await look;
  assert.equal(r.status, 200, r.text); assert.ok(r.body.results.every((x) => x.ok));
  assert.deepEqual((await a.get('/api/sites/site-299/revisions')).body.revisions.map((x) => x.rev).slice(0, 2), [11, 10]);
  const times = '300 sites: ' + took + ' ms, ' + answers + ' answers for somebody else, the longest wait ' + longest + ' ms'; t.diagnostic(times);
  // Before: 32 seconds, and nobody got an answer during that time. No limit in seconds: a busy machine is slow in all of it.
  assert.ok(answers > 5 && longest < took / 2, times);
  await c.stop();
});

test('whatever happens to the history, the change is in the audit trail', async () => {
  const c = await startConsole({ files: { 'sites.json': SITES } }); const a = await c.login();
  fs.rmSync(c.file('revisions'), { recursive: true, force: true }); fs.writeFileSync(c.file('revisions'), 'not a folder');
  assert.equal((await a.patch('/api/sites/aaaa', { mode: 'off' })).status, 200, 'the change is live');
  const last = async (s) => (await s.get('/api/audit?limit=20')).body.entries.find((e) => e.action === 'site.update');
  const e = await last(a); assert.deepEqual([e.target, e.result, e.detail, e.actor], ['aaaa.test', 'ok', 'mode', 'admin']); assert.match(c.output, /the history of aaaa could not be written/);
  // The process dies while it writes the history. The first one has ended: its DNS check could save the sites too.
  const code = `require('./lib/revisions').recordRevisions = () => process.exit(77);
    require('./lib/change-sites').changeSites((s) => { s[1].mode = 'off'; }, { req: { ctx: {}, headers: {}, socket: {} }, ctx: { user: 'budi' }, action: 'site.update', target: 'bbbb.test', detail: 'mode' });`;
  let status; await c.restart(async () => { status = await new Promise((r) => { execFile(process.execPath, ['-e', code], { cwd: path.join(__dirname, '..'), env: c.env }, (e) => r(e && e.code)); }); });
  assert.equal(status, 77); const lines = fs.readFileSync(c.file('audit.log'), 'utf8').trim().split('\n').map((l) => JSON.parse(l)).filter((x) => x.action === 'site.update');
  assert.equal(c.read('sites.json')[1].mode, 'off'); assert.deepEqual(lines.map((x) => [x.target, x.actor]), [['aaaa.test', 'admin'], ['bbbb.test', 'budi']]);
  await c.stop();
});

test('backups made before the change bring their history along', async () => {
  const c = await startConsole(); const a = await c.login();
  const kind = 'aerish-console-backup'; const created_at = ago(1); const old = [site('aaaa1111'), site('bbbb2222')];
  const v1 = { kind, version: 1, created_at, secrets_included: false, sites: [old[0]], revisions: { aaaa1111: [version(old[0], 1, 9), version(old[0], 2, 8)] }, global_blocklist: [], users: { users: {} } };
  const data = { sites: [old[1]], revisions: { bbbb2222: [version(old[1], 4, 7)], zzzz: [null] }, certificates: [] };
  const state = (id) => (data[id] === undefined ? { state: 'empty', count: 0 } : { state: 'full', count: 1 });
  const sections = Object.fromEntries(['sites', 'revisions', 'accounts', 'blocklist', 'blocklist_meta', 'bans', 'settings', 'alerts', 'sso', 'forwarding', 'tokens', 'tv_links', 'password_policy', 'console_access', 'license', 'certificates'].map((id) => [id, state(id)]));
  const v2 = plain({ kind, version: 2, encrypted: false, secrets_included: false, created_at, console_version: '0', sections, not_included: [], data }); v2.sha256 = crypto.createHash('sha256').update(JSON.stringify([v2.sections, v2.data])).digest('hex');
  for (const [bundle, id, revs] of [[v1, 'aaaa1111', [3, 2, 1]], [v2, 'bbbb2222', [5, 4]]]) {
    const r = await a.post('/api/backup/import', { bundle, mode: 'merge' }); assert.equal(r.status, 200, r.text);
    assert.deepEqual((await a.get('/api/sites/' + id + '/revisions')).body.revisions.map((x) => x.rev), revs, 'the versions of the backup and the restore itself');
    const again = await a.post('/api/backup/import', { bundle, mode: 'merge' }); assert.equal(again.body.sections.find((x) => x.id === 'revisions').action, 'unchanged');
  }
  await c.stop();
});
