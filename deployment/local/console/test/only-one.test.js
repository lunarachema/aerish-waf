'use strict';
// Two Consoles on one shared folder (lib/only-one.js).
const { test } = require('node:test'); const assert = require('node:assert/strict'); const { spawn } = require('node:child_process');
const fs = require('node:fs'); const os = require('node:os'); const path = require('node:path');

test('only one Console works on a shared folder, and a dead one is replaced', async (t) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'only-')); const running = []; t.after(() => { for (const r of running) r.p.kill('SIGKILL'); fs.rmSync(dir, { recursive: true }); });
  const lock = path.join(dir, 'console.lock'); const lib = path.join(__dirname, '../lib/only-one');
  const start = (shared = 'true') => {
    const p = spawn(process.execPath, ['-e', `process.on('SIGTERM', () => process.exit(0)); require(${JSON.stringify(lib)}).onlyOne(150); console.log('works'); setInterval(() => {}, 1000)`], { env: { PATH: process.env.PATH, STORE: path.join(dir, 'sites.json'), SHARED_DATA: shared } });
    const r = { p, out: '', ended: new Promise((done) => p.on('exit', done)) }; for (const s of [p.stdout, p.stderr]) s.on('data', (d) => { r.out += d; }); running.push(r);
    r.works = async () => { for (let i = 0; i < 200 && !r.out.includes('works'); i += 1) await new Promise((done) => setTimeout(done, 50)); return r.out.includes('works'); }; return r;
  };
  const alone = start(''); assert.ok(await alone.works()); assert.ok(!fs.existsSync(lock), 'nothing of it on an ordinary disk');
  const first = start(); assert.ok(await first.works());
  const second = start(); assert.equal(await second.ended, 1); assert.match(second.out, /another Console uses this data folder/); assert.ok(!second.out.includes('works'));
  first.p.kill('SIGKILL'); await first.ended; assert.ok(fs.existsSync(lock)); const third = start(); assert.ok(await third.works(), 'after a crash the next one starts');
  third.p.kill('SIGTERM'); assert.equal(await third.ended, 0); assert.ok(!fs.existsSync(lock)); const fourth = start(); assert.ok(await fourth.works()); assert.doesNotMatch(fourth.out, /looking/);
  fs.writeFileSync(lock, 'node-b 1 2\n3'); assert.equal(await fourth.ended, 1); assert.match(fourth.out, /has taken over/); assert.match(fs.readFileSync(lock, 'utf8'), /^node-b/);
});
