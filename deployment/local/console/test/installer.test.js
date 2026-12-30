'use strict';
// ./aerish with a stand-in for docker: which version the pages show, which images are used, and what
// happens to commands whose program is not in the package.
const assert = require('node:assert/strict');
const { spawnSync } = require('node:child_process');
const fs = require('node:fs');
const path = require('node:path');
const { test } = require('node:test');
const { SERVER, passed, setup } = require('./installer-stub');

test('an installation built from source shows the version of the package', () => {
  const s = setup({ version: '1.2.0\n' });
  passed(s.run(['install']));
  assert.equal(s.env('AERISH_RELEASE'), '1.2.0'); assert.equal(s.env('AERISH_VERSION'), 'local', 'the images keep their name'); assert.match(s.calls(), /^compose build$/m);
  s.release('1.3.0');
  passed(s.run(['upgrade']));
  assert.equal(s.env('AERISH_RELEASE'), '1.3.0'); assert.equal(s.env('AERISH_VERSION'), 'local'); assert.match(s.calls(), /^tag sha256:old aerish\/coraza-waf:previous$/m);
});

test('a failed upgrade shows the old version again, and the next one starts clean', () => {
  const s = setup({ version: '1.2.0' });
  passed(s.run(['install'])); s.release('1.3.0');
  const r = s.run(['upgrade'], { BROKEN: '1' });
  assert.equal(r.status, 1); assert.match(r.stdout, /dulu 1\.2\.0/);
  assert.equal(s.env('AERISH_VERSION'), 'previous'); assert.equal(s.env('AERISH_RELEASE'), '1.2.0');
  passed(s.run(['upgrade']));
  assert.equal(s.env('AERISH_VERSION'), 'local'); assert.equal(s.env('AERISH_RELEASE'), '1.3.0');
});

test('without VERSION the name of the images is shown, and nonsense is refused', () => {
  const s = setup();
  passed(s.run(['install'])); assert.equal(s.env('AERISH_RELEASE'), ''); assert.equal(s.env('AERISH_VERSION'), 'local');
  s.release('<b>1</b>'); const r = s.run(['upgrade']);
  assert.equal(r.status, 1); assert.match(r.stderr, /VERSION/);
});

test('finished images are used under their version', () => {
  const s = setup({ version: '2.0.0' }); fs.writeFileSync(path.join(s.dir, 'images.tar.gz'), 'x');
  passed(s.run(['install']));
  assert.equal(s.env('AERISH_VERSION'), '2.0.0'); assert.equal(s.env('AERISH_RELEASE'), '2.0.0'); assert.doesNotMatch(s.calls(), /compose build/);
});

test('finished images for another processor are refused, and an upgrade keeps the version that runs', () => {
  const s = setup({ version: '2.0.0' }); fs.writeFileSync(path.join(s.dir, 'images.tar.gz'), 'x');
  let r = s.run(['install'], { ARCH: 'arm64' });
  assert.equal(r.status, 1); assert.match(r.stderr, /untuk prosesor arm64, sedangkan server ini amd64/); assert.doesNotMatch(s.calls(), / up -d/); assert.equal(s.env('AERISH_VERSION'), 'local');
  passed(s.run(['install'])); s.release('2.1.0');
  r = s.run(['upgrade'], { ARCH: 'arm64' });
  assert.equal(r.status, 1); assert.match(r.stderr, /prosesor arm64[^]*Versi lama tetap berjalan/); assert.equal(s.env('AERISH_VERSION'), 'previous'); assert.equal(s.env('AERISH_RELEASE'), '2.0.0'); assert.equal(s.site(), 'up');
  // The package has the number of the version that runs: its images get their names back.
  assert.match(s.calls(), /^tag sha256:dulu1 aerish\/console:2\.0\.0$/m); assert.match(s.calls(), /^tag sha256:dulu2 aerish\/coraza-waf:2\.0\.0$/m); assert.doesNotMatch(s.calls(), /^tag sha256:lain/m);
});

test('two installations: finished images get the names of this one, and a backup of the other does not bring its name', () => {
  const s = setup({ version: '2.0.0' }); fs.writeFileSync(path.join(s.dir, 'images.tar.gz'), 'x');
  fs.copyFileSync(path.join(s.dir, '.env.example'), path.join(s.dir, '.env')); s.append('.env', 'COMPOSE_PROJECT_NAME=aerish-uji\nAERISH_REGISTRY=aerish-uji\nWAF_HTTP_PORT=8081\nCONSOLE_PORT=4001\nDATA_DIR=./data-uji\n');
  passed(s.run(['install'])); assert.match(s.calls(), /^tag aerish\/console:2\.0\.0 aerish-uji\/console:2\.0\.0$/m);
  s.file('isi/console/sites.json', '[]'); assert.equal(spawnSync('tar', ['-czf', s.file('server/backups/lain/data.tar.gz', ''), '-C', s.file('isi'), 'console']).status, 0);
  s.file('server/backups/lain/env', "CONSOLE_USER='dari-cadangan'\nWAF_HTTP_PORT=80\nDATA_DIR=/srv/pertama\nCONSOLE_SECRET=" + 'k'.repeat(40) + '\n');
  passed(s.run(['restore', 'backups/lain', '--yes']));
  assert.deepEqual(['COMPOSE_PROJECT_NAME', 'AERISH_REGISTRY', 'WAF_HTTP_PORT', 'CONSOLE_PORT', 'DATA_DIR', 'CONSOLE_USER'].map(s.env), ['aerish-uji', 'aerish-uji', '8081', '4001', './data-uji', 'dari-cadangan']);
  // Its own backup brings back everything, the port too.
  s.file('server/backups/sendiri/env', "COMPOSE_PROJECT_NAME='aerish-uji'\nWAF_HTTP_PORT=8099\nCONSOLE_SECRET=" + 'k'.repeat(40) + '\n'); fs.copyFileSync(s.file('server/backups/lain/data.tar.gz'), s.file('server/backups/sendiri/data.tar.gz'));
  passed(s.run(['restore', 'backups/sendiri', '--yes'])); assert.deepEqual([s.env('WAF_HTTP_PORT'), s.env('AERISH_REGISTRY')], ['8099', 'aerish-uji']);
});

// Every folder uses the project name "aerish": install in a second copy found no busy port, because
// the containers of the first one were "its own", and replaced them with an empty WAF.
test('a second copy on the same server leaves the first one alone', () => {
  const s = setup(); const first = path.dirname(s.file('pertama/.env', 'x')); s.answer('elsewhere', first + '\n');
  for (const args of [['install'], ['upgrade'], ['start'], ['stop'], ['restart'], ['status'], ['backup'], ['enable', 'traffic'], ['uninstall']]) {
    const r = s.run(args); assert.equal(r.status, 1, args[0]); assert.ok(r.stderr.includes('sudah terpasang di ' + first), args[0] + r.stderr);
  }
  assert.ok(!fs.existsSync(path.join(s.dir, '.env'))); assert.doesNotMatch(s.calls(), /compose (?!version)|^(run|tag|rm|stop)/m, 'nothing was asked of the containers');
  assert.equal(s.run(['help']).status, 0);
  assert.match(s.calls(), /label=com\.docker\.compose\.project=aerish /);
  // An installation with a name of its own asks for that one.
  s.append('.env', "COMPOSE_PROJECT_NAME='aerish-uji'\n"); s.run(['status']); assert.match(s.calls(), /project=aerish-uji /);
});

test('the same folder, a folder that was moved, and one whose settings were moved are no second copy', () => {
  const s = setup(); passed(s.run(['install']));
  fs.symlinkSync(s.dir, s.file('tautan')); const empty = path.dirname(s.file('kosong/README.md', ''));
  for (const where of [s.dir, s.file('tautan'), s.file('sudah/pindah/server'), empty, '']) { s.answer('elsewhere', where + '\n'); passed(s.run(['start'])); }
  // Inside a folder of another account nothing can be seen: rather ask than take over.
  if (process.getuid && process.getuid() === 0) return;
  const closed = path.dirname(s.file('root/server/.env', 'x')); fs.chmodSync(path.dirname(closed), 0o600);
  try { s.answer('elsewhere', closed + '\n'); const r = s.run(['start']); assert.equal(r.status, 1); assert.match(r.stderr, /sudah terpasang[^]*jalankan sekali dengan sudo/); } finally { fs.chmodSync(path.dirname(closed), 0o700); }
});

test('WhatsApp is offered only when its program is there', () => {
  const without = setup({ whatsapp: false });
  assert.doesNotMatch(without.run(['help']).stdout, /whatsapp/i); assert.match(without.run(['help']).stdout, /enable traffic[\s\S]*password/);
  passed(without.run(['install'])); const before = fs.readFileSync(path.join(without.dir, '.env'), 'utf8');
  const r = without.run(['enable', 'whatsapp']);
  assert.equal(r.status, 1); assert.match(r.stderr, /tidak ikut paket ini/); assert.equal(fs.readFileSync(path.join(without.dir, '.env'), 'utf8'), before, 'no setting changed');
  assert.match(without.run(['help'], { WA_IMAGE: '1' }).stdout, /enable whatsapp/, 'the image alone is enough');
  const s = setup(); assert.match(s.run(['help']).stdout, /enable whatsapp/);
  passed(s.run(['install'])); passed(s.run(['enable', 'whatsapp'])); assert.equal(s.env('COMPOSE_PROFILES'), 'whatsapp');
});

test('broken rules of a new version: the old rules come back with the old program and stay in use', () => {
  const s = setup({ version: '1.2.0' }); passed(s.run(['install'])); assert.match(s.kept('running'), /aturan 1/);
  s.release('1.3.0'); s.rules('RUSAK\n');
  const r = s.run(['upgrade']);
  assert.equal(r.status, 1); assert.match(r.stdout, /Versi sebelumnya berjalan lagi/, r.stdout + r.stderr); assert.match(s.kept('previous'), /aturan 1/);
  passed(s.run(['start'])); passed(s.run(['restart'])); assert.equal(s.env('AERISH_VERSION'), 'previous');
  // Nothing but "upgrade" builds from the files of the version that failed.
  const builds = () => s.calls().split('\n').filter((l) => / build$/.test(l)).length; const n1 = builds();
  passed(s.run(['enable', 'https', 'a@b.id'])); assert.equal(s.run(['enable', 'traffic']).status, 1); passed(s.run(['install'])); assert.equal(builds(), n1); assert.equal(s.env('AERISH_VERSION'), 'previous');
  s.rules('# aturan 2\n'); passed(s.run(['upgrade']));
  assert.equal(s.env('AERISH_VERSION'), 'local'); assert.match(s.kept('running'), /aturan 2/);
});

// Compose makes a new container only when a setting changes, not when a mounted file does. Without one
// the traffic database would keep the tables and the limits of the old version until the next restart.
test('new files of the traffic database: a new container', () => {
  const s = setup({ version: '1.2.0' }); s.file('single-vm-edge/clickhouse/init.sql', '-- 1\n'); passed(s.run(['install'])); passed(s.run(['start']));
  s.release('1.3.0'); s.file('single-vm-edge/clickhouse/init.sql', '-- 2\n'); passed(s.run(['upgrade']));
  const seen = s.calls().split('\n').filter((l) => l.startsWith('clickhouse files ')).map((l) => l.slice(17));
  assert.equal(seen.length, 3); assert.match(seen[0], /^\d+$/); assert.equal(seen[1], seen[0]); assert.notEqual(seen[2], seen[0]);
  assert.match(fs.readFileSync(path.join(SERVER, 'docker-compose.yml'), 'utf8'), /ALWAYS_RUN_INITDB_SCRIPTS: "1"\n +AERISH_CLICKHOUSE_HASH: "\$\{AERISH_CLICKHOUSE_HASH:-\}"/);
});

// The Console of before kept the history of all sites in one file. The new one takes it apart and gives it
// another name, so after a return the pages would show sites without a history.
test('back on a version that keeps the history in one file: it finds that file again', () => {
  const s = setup({ version: '1.2.0' }); passed(s.run(['install'])); s.release('1.3.0');
  const data = path.join(s.dir, 'data/console'); const file = (name) => s.file('server/data/console/' + name); const there = (name) => fs.existsSync(file(name));
  const old = path.dirname(s.file('lama/lib/x', '')); const env = { DATA: data, OLD_CONSOLE: path.dirname(old) };
  s.file('server/data/console/site-revisions.json.migrated', '{"a":[1]}'); fs.chmodSync(file('site-revisions.json.migrated'), 0o600);
  assert.equal(s.run(['upgrade'], { ...env, BROKEN: '1' }).status, 1); assert.equal(s.site(), 'up');
  assert.equal(fs.readFileSync(file('site-revisions.json'), 'utf8'), '{"a":[1]}'); assert.equal(fs.statSync(file('site-revisions.json')).mode & 0o777, 0o600); assert.ok(there('site-revisions.json.migrated'));
  assert.match(s.calls(), /^history previous\n(?:(?!^run).*\n)*?.* up -d/m, 'before the old Console starts');
  // What it wrote since then stays.
  s.file('server/data/console/site-revisions.json', '{"a":[1,2]}'); passed(s.run(['start'], env)); assert.equal(fs.readFileSync(file('site-revisions.json'), 'utf8'), '{"a":[1,2]}');
  // Also when the upgrade was killed, and never for a Console that has the new files.
  fs.rmSync(file('site-revisions.json')); s.file('lama/lib/revisions.js', ''); passed(s.run(['start'], env)); assert.ok(!there('site-revisions.json'));
  fs.rmSync(path.join(old, 'revisions.js')); passed(s.run(['start'], env)); assert.ok(there('site-revisions.json'));
  // The new version merges the file itself. That it could not be given back is said and stops nothing.
  fs.rmSync(file('site-revisions.json')); const r = s.run(['start'], { HISTORY_FAILS: '1' }); passed(r); assert.match(r.stderr, /Riwayat perubahan situs belum tampil/);
  const n0 = s.calls().length; passed(s.run(['upgrade'], env)); assert.ok(!there('site-revisions.json')); assert.doesNotMatch(s.calls().slice(n0), /^history/m);
});

test('what the new engine refuses never replaces the old one', () => {
  const s = setup({ version: '1.2.0' }); passed(s.run(['install'])); s.file('server/data/console/sites.json', '[]'); s.release('1.3.0'); s.rules('RUSAK\n');
  const n0 = s.calls().length; const r = s.run(['upgrade']);
  assert.equal(r.status, 1); assert.match(r.stderr, /FAIL {2}toko\.example: rule RUSAK[\s\S]*menolak aturan atau situs[\s\S]*Versi lama tetap berjalan/);
  assert.doesNotMatch(s.calls().slice(n0), / up -d| down | rm /, 'the sites were not touched'); assert.equal(s.env('AERISH_VERSION'), 'previous');
  passed(s.run(['start'])); assert.match(s.kept('previous'), /aturan 1/);
  s.rules('# aturan 2\n'); passed(s.run(['upgrade'])); assert.equal(s.env('AERISH_VERSION'), 'local'); assert.equal(s.env('AERISH_RELEASE'), '1.3.0');
  assert.doesNotMatch(s.calls(), /attestations off: $/m);
});

test('a broken compose file does not take the old version with it', () => {
  const s = setup({ version: '1.2.0' }); passed(s.run(['install'])); s.run(['upgrade'], { BROKEN: '1' });
  s.append('docker-compose.yml', '# RUSAK\n');
  const r = s.run(['upgrade']); assert.equal(r.status, 1); assert.match(r.stderr, /docker-compose\.yml versi baru/); assert.match(r.stderr, /Versi lama tetap berjalan/);
  assert.equal(s.env('AERISH_VERSION'), 'previous'); passed(s.run(['start'])); assert.doesNotMatch(s.kept('previous', 'docker-compose.yml'), /RUSAK/);
});

test('two failed upgrades, the second in the build: start still uses the version that worked', () => {
  const s = setup({ version: '1.2.0' }); passed(s.run(['install'])); s.release('1.3.0');
  assert.equal(s.run(['upgrade'], { BROKEN: '1' }).status, 1);
  s.release('1.4.0'); const r = s.run(['upgrade'], { NO_BUILD: '1' });
  assert.equal(r.status, 1); assert.match(r.stderr, /tidak bisa disiapkan[\s\S]*Versi lama tetap berjalan/);
  assert.equal(s.env('AERISH_VERSION'), 'previous'); assert.equal(s.env('AERISH_RELEASE'), '1.2.0');
  // The first upgrade failing in the build: "local" may already be half new.
  const t = setup({ version: '1.2.0' }); passed(t.run(['install'])); assert.equal(t.run(['upgrade'], { NO_BUILD: '1' }).status, 1);
  assert.equal(t.env('AERISH_VERSION'), 'previous'); passed(t.run(['upgrade'])); assert.equal(t.env('AERISH_VERSION'), 'local');
});

test('an installation without kept files says when the old rules are gone', () => {
  const s = setup({ version: '1.2.0' }); passed(s.run(['install'])); const program = path.join(s.dir, 'backups/.program');
  fs.rmSync(program, { recursive: true }); assert.equal(s.run(['upgrade'], { BROKEN: '1' }).status, 1); assert.match(s.kept('previous'), /aturan 1/, 'the rules had not changed');
  const t = setup({ version: '1.2.0' }); passed(t.run(['install'])); fs.rmSync(path.join(t.dir, 'backups/.program'), { recursive: true }); t.rules('# aturan 2\n');
  assert.match(t.run(['upgrade'], { BROKEN: '1' }).stderr, /Aturan versi lama tidak tersimpan/);
});

test('switching a part off, and uninstall, stop its containers', () => {
  const s = setup(); passed(s.run(['install'])); passed(s.run(['enable', 'traffic'])); passed(s.run(['disable', 'traffic']));
  assert.equal(s.env('COMPOSE_PROFILES'), ''); assert.match(s.calls(), /^compose --profile traffic rm --stop --force clickhouse dashboard$/m);
  passed(s.run(['uninstall'])); assert.match(s.calls(), /^compose --profile traffic --profile whatsapp down --remove-orphans$/m);
});

test('an upgrade that is cut off during the switch: start waits for the old containers and brings the old version back', async () => {
  for (const [signal, alone] of [['SIGTERM', false], ['SIGHUP', false], ['SIGKILL', true]]) {
    const s = setup({ version: '1.2.0' }); passed(s.run(['install'])); s.release('1.3.0');
    await s.cutOff(signal, alone);
    assert.match(s.run(['status']).stderr, /Pembaruan terputus/, signal); assert.equal(s.site(), 'down');
    passed(s.run(['start']));
    assert.equal(s.site(), 'up', signal); assert.equal(s.env('AERISH_VERSION'), 'previous', signal); assert.equal(s.env('AERISH_RELEASE'), '1.2.0', signal);
    assert.doesNotMatch(s.run(['status']).stderr, /terputus/);
  }
});

test('an upgrade right after one that was cut off does not call the new images "previous"', async () => {
  const s = setup({ version: '1.2.0' }); passed(s.run(['install'])); s.release('1.3.0'); await s.cutOff('SIGKILL', true);
  const tags = () => s.calls().split('\n').filter((l) => l.startsWith('tag ')).length; const before = tags();
  assert.equal(s.run(['upgrade'], { BROKEN: '1' }).status, 1); assert.equal(tags(), before); assert.equal(s.env('AERISH_RELEASE'), '1.2.0'); assert.equal(s.site(), 'up');
  passed(s.run(['upgrade'])); assert.equal(s.env('AERISH_VERSION'), 'local'); assert.equal(s.env('AERISH_RELEASE'), '1.3.0'); assert.ok(!fs.existsSync(path.join(s.dir, 'backups/.program/upgrade')));
});

test('two versions stay on the disk, and the same version once more keeps the way back', () => {
  const s = setup(); const tags = () => Object.fromEntries(s.has('tags').trim().split('\n').map((l) => l.split(' '))); const at = (v) => { s.rules('# aturan ' + v + '\n'); return { SOURCE: v }; };
  passed(s.run(['install'], at('satu'))); passed(s.run(['upgrade'], at('dua')));
  // Under the number of a version: what this installation brought itself (noted), what somebody else has made or named, and what no longer is what it was.
  const others = { 'aerish/coraza-waf:built-here': 'sha256:lain', 'aerish/console:built-here': 'sha256:lain', 'mysql:0.9.0': 'sha256:lain', 'other/console:0.9.0': 'sha256:lain', 'aerish/coraza-waf:simpanan': 'sha256:satu', 'aerish/console:0.8.0': 'sha256:satu-c', 'aerish/coraza-waf:0.8.0': 'sha256:satu', 'aerish/wa-bridge:0.9.0': 'sha256:dibuat-lagi' };
  const first = { 'aerish/coraza-waf:0.9.0': 'sha256:satu', 'aerish/console:0.9.0': 'sha256:satu-c', 'aerish/dashboard:0.9.0': 'sha256:satu-d' };
  s.answer('tags', s.has('tags') + Object.entries({ ...others, ...first }).map((x) => x.join(' ') + '\n').join(''));
  s.append('backups/.program/images', Object.entries({ ...first, 'aerish/wa-bridge:0.9.0': 'sha256:asli' }).map((x) => x.join(' ') + '\n').join(''));
  passed(s.run(['upgrade'], at('dua')));
  assert.deepEqual(tags(), { 'aerish/coraza-waf:local': 'sha256:dua', 'aerish/coraza-waf:previous': 'sha256:satu', ...others, ...first });
  assert.equal(s.kept('previous'), '# aturan satu\n'); assert.equal(s.kept('running'), '# aturan dua\n');
  // Another installation that has a container of that version, running or not, keeps all of it.
  s.answer('used', 'sha256:satu-c\n'); passed(s.run(['upgrade'], at('tiga'))); assert.deepEqual(tags(), { 'aerish/coraza-waf:local': 'sha256:tiga', 'aerish/coraza-waf:previous': 'sha256:dua', ...others, ...first });
  s.answer('used', ''); passed(s.run(['upgrade'], at('tiga'))); assert.deepEqual(tags(), { 'aerish/coraza-waf:local': 'sha256:tiga', 'aerish/coraza-waf:previous': 'sha256:dua', ...others }); assert.equal(s.kept('previous'), '# aturan dua\n');
  assert.deepEqual(s.kept('.', 'images').trim().split('\n'), ['aerish/coraza-waf:local sha256:tiga'], 'what is gone is no longer noted');
  // The same program with other rules is another version.
  s.rules('# aturan empat\n'); passed(s.run(['upgrade'], { SOURCE: 'tiga' })); assert.deepEqual([tags()['aerish/coraza-waf:previous'], s.kept('previous')], ['sha256:tiga', '# aturan tiga\n']);
  assert.ok(!fs.existsSync(path.join(s.dir, 'backups/.program/older'))); assert.doesNotMatch(s.has('tags'), /older/);
  // While the new version fails, the one that ran is what it goes back to.
  assert.equal(s.run(['upgrade'], { SOURCE: 'tiga', BROKEN: '1' }).status, 1); assert.equal(tags()['aerish/coraza-waf:previous'], 'sha256:tiga'); assert.equal(s.kept('previous'), '# aturan empat\n');
});

test('Docker Hub is silent: the traffic charts stay off, the sites do not', () => {
  const s = setup(); passed(s.run(['install']));
  s.file('isi/console/sites.json', '[]'); assert.equal(spawnSync('tar', ['-czf', s.file('server/backups/a/data.tar.gz', ''), '-C', s.file('isi'), 'console']).status, 0);
  s.file('server/backups/a/env', "COMPOSE_PROFILES='traffic'\nCLICKHOUSE_WAF_PASSWORD=" + 'w'.repeat(20) + '\nCLICKHOUSE_DASHBOARD_PASSWORD=' + 'd'.repeat(20) + '\nCONSOLE_SECRET=' + 'k'.repeat(40) + '\n');
  let r = s.run(['restore', 'backups/a', '--yes'], { NO_HUB: '1' }); passed(r); assert.equal(s.site(), 'up'); assert.match(r.stderr, /traffic tetap mati[^\n]*\.\/aerish start[^\n]*\.\/aerish disable traffic/); assert.match(r.stdout, /Cadangan dipulihkan/);
  const calls = s.calls().split('\n'); assert.ok(calls.findIndex((l) => l.startsWith('pull ')) < calls.findIndex((l) => l.endsWith('down --remove-orphans')), 'asked while the sites still run'); assert.equal(calls.filter((l) => l.startsWith('pull ')).length, 1, 'and only once');
  passed(s.run(['start'], { NO_HUB: '1' })); passed(s.run(['upgrade'], { NO_HUB: '1' })); assert.equal(s.env('COMPOSE_PROFILES'), 'traffic', 'it is not forgotten');
  r = s.run(['enable', 'traffic'], { NO_HUB: '1' }); assert.equal(r.status, 1); assert.doesNotMatch(r.stdout, /Menyala/); assert.equal(s.site(), 'up');
  r = s.run(['start']); passed(r); assert.equal(r.stderr, ''); passed(s.run(['enable', 'traffic']));
});

test('no new part while the version from before is in use', () => {
  const s = setup({ version: '1.2.0' }); passed(s.run(['install'])); s.release('1.3.0'); assert.equal(s.run(['upgrade'], { BROKEN: '1' }).status, 1);
  for (const part of ['traffic', 'whatsapp', 'metrics', 'ipv6']) { const r = s.run(['enable', part]); assert.equal(r.status, 1, part); assert.match(r.stderr, /versi sebelumnya sedang dipakai/, part); }
  assert.ok(!s.env('COMPOSE_PROFILES')); assert.ok(!s.env('CLICKHOUSE_WAF_PASSWORD'));
});

test('IPv6: the network is made anew, and applications in it come back under their names', () => {
  const s = setup({ version: '1.2.0' }); passed(s.run(['install']));
  assert.doesNotMatch(s.calls(), /ipv6\.yml/, 'not without being asked');
  const from = s.calls().length; const r = s.run(['enable', 'ipv6']); passed(r);
  assert.match(r.stdout, /AAAA/); assert.equal(s.env('AERISH_IPV6'), 'true');
  const calls = s.calls().slice(from); const at = (re) => { const i = calls.search(re); assert.ok(i >= 0, re + ' in ' + calls); return i; };
  const steps = [at(/^network disconnect aerish_edge toko$/m), at(/ down --remove-orphans$/m), at(/^compose .*-f \.\/docker-compose\.yml -f \.\/docker-compose\.ipv6\.yml up -d/m), at(/^network connect --alias toko --alias web aerish_edge toko$/m)];
  assert.deepEqual(steps, [...steps].sort((a, b) => a - b)); at(/^network connect aerish_edge lama$/m);
  assert.doesNotMatch(calls, /network (dis)?connect.*waf1/, 'our own containers are left to compose');
  const again = s.calls().length; passed(s.run(['enable', 'ipv6'])); assert.doesNotMatch(s.calls().slice(again), / down /, 'the network can stay the second time'); assert.match(s.calls().slice(again), / up -d/, 'a changed WAF_BIND6 is used');
  s.release('1.3.0'); assert.equal(s.run(['upgrade'], { BROKEN: '1' }).status, 1);
  assert.match(s.calls(), /previous\/docker-compose\.yml -f \S*previous\/docker-compose\.ipv6\.yml up -d/, 'the version before keeps IPv6');
  assert.equal(s.run(['enable', 'ipv6']).status, 1, 'not on the version before');
  passed(s.run(['upgrade'])); const off = s.calls().length;
  passed(s.run(['disable', 'ipv6'])); assert.equal(s.env('AERISH_IPV6'), 'false'); assert.match(s.calls().slice(off), /^compose up -d/m); assert.match(s.calls().slice(off), /^network connect .*toko$/m);
});

test('IPv6 that does not work leaves everything as it was', () => {
  const s = setup({ version: '1.2.0' }); passed(s.run(['install']));
  const r = s.run(['enable', 'ipv6'], { NO_IPV6: '1' });
  assert.equal(r.status, 1); assert.equal(s.env('AERISH_IPV6'), 'false'); assert.equal(s.site(), 'up');
  assert.match(s.calls().split(' down ').pop(), /^compose up -d[\s\S]*^network connect --alias toko --alias web aerish_edge toko$/m);
  const old = s.run(['enable', 'ipv6'], { DOCKER_VERSION: '24.0.7' }); assert.equal(old.status, 1); assert.match(old.stderr, /Docker 27/);
  // Who opened one address only must not find all addresses open.
  s.append('.env', "WAF_BIND='127.0.0.1'\n"); const env = fs.readFileSync(path.join(s.dir, '.env'), 'utf8').replace(/^WAF_BIND=0.*\n/m, ''); fs.writeFileSync(path.join(s.dir, '.env'), env);
  const n0 = s.calls().length; const one = s.run(['enable', 'ipv6']); assert.equal(one.status, 1); assert.match(one.stderr, /WAF_BIND6/); assert.doesNotMatch(s.calls().slice(n0), / down /);
});

test('files that only their owner can read are opened for the containers', () => {
  const s = setup(); const mode = (f) => fs.statSync(s.file(f)).mode & 0o777;
  // A clone with umask 077.
  const files = ['local/waf/aerish.conf', 'local/dashboard/server.js', 'local/console/server.js', 'single-vm-edge/clickhouse/init.sql'];
  for (const f of files) { fs.chmodSync(s.file(f, 'x'), 0o600); fs.chmodSync(path.dirname(s.file(f)), 0o700); }
  passed(s.run(['install']));
  for (const f of files) { assert.equal(mode(f), 0o644, f); assert.equal(mode(path.dirname(f)), 0o755, f); }
  assert.equal(mode('server/.env'), 0o600);
  // A rule file that came later.
  fs.chmodSync(s.file('local/waf/own.conf', '# x'), 0o600); passed(s.run(['restart'])); assert.equal(mode('local/waf/own.conf'), 0o644);
});

test('Compose 5 without Buildx cannot build: said before anything is changed', () => {
  const s = setup(); const no = { NO_BUILDX: '1', COMPOSE_VERSION: '5.1.3' };
  const r = s.run(['install'], no); assert.equal(r.status, 1); assert.match(r.stderr, /docker-buildx-plugin/);
  assert.ok(!fs.existsSync(path.join(s.dir, '.env'))); assert.doesNotMatch(s.calls(), / build| up /);
  passed(s.run(['install'], { ...no, COMPOSE_VERSION: 'v2.38.2' }));
  s.file('server/images.tar.gz', 'x'); passed(s.run(['upgrade'], no));  // finished images need no Buildx
});

test('our images are never fetched: their name on Docker Hub is not ours', () => {
  const s = setup(); passed(s.run(['install'])); passed(s.run(['backup']));
  const runs = s.calls().split('\n').filter((l) => l.startsWith('run ')); assert.ok(runs.length >= 2);
  for (const l of runs) assert.match(l, /^run --rm --pull never /);
  const images = fs.readFileSync(path.join(SERVER, 'docker-compose.yml'), 'utf8').split('\n').map((l) => l.trim());
  images.forEach((l, i) => { if (l.startsWith('image: ${AERISH_REGISTRY')) assert.equal(images[i + 1], 'pull_policy: never', l); });
});

test('a backup tries again when the Console replaced a file meanwhile', () => {
  const s = setup(); passed(s.run(['install'])); s.answer('vanishing', '2'); passed(s.run(['backup']));
  const made = fs.readdirSync(path.join(s.dir, 'backups')).filter((f) => /^\d{8}-/.test(f)); assert.equal(made.length, 1);
  assert.equal(String(spawnSync('gzip', ['-dc', path.join(s.dir, 'backups', made[0], 'data.tar.gz')]).stdout), 'x');
  s.answer('vanishing', '99'); const r = s.run(['backup']); assert.equal(r.status, 1); assert.match(r.stderr, /x\.tmp: No such file[^]*cadangan tidak bisa dibuat/);
});

const CONSOLE = path.join(__dirname, '..');
test('status tells about a part that stands still and about attacks that are no longer written down', () => {
  const s = setup(); passed(s.run(['install']));
  const engine = (answer) => ({ REAL: CONSOLE, NODE_OPTIONS: '--require ' + s.file('fetch.js', 'globalThis.fetch = async () => ({ json: async () => (' + JSON.stringify(answer) + ') });') });
  const good = { version: '1.2.0', config: { sites: 2, site_errors: [], last_error: '' }, security_log: { enabled: true, queued: 0, dropped: 0, last_error: '' } };
  const status = (answer) => { const r = s.run(['status'], engine(answer)); return { code: r.status, text: r.stdout + r.stderr }; };
  let r = status(good); assert.equal(r.code, 0, r.text); assert.match(r.text, /versi 1\.2\.0, 2 situs$/m);
  r = status({ ...good, security_log: { enabled: true, queued: 9, dropped: 3, last_error: 'no space left on device' } });
  assert.equal(r.code, 1); assert.match(r.text, /CATATAN KEAMANAN TIDAK BISA DITULIS: no space left on device/);
  r = status({ ...good, config: { sites: 1, site_errors: [{ domain: 'a.test' }] } }); assert.equal(r.code, 1); assert.match(r.text, /1 situs bermasalah/);
  // An emergency setting is no trouble of the program, but nobody is protected.
  r = status({ ...good, config: { ...good.config, engine_override: 'DetectionOnly' } }); assert.equal(r.code, 1); assert.match(r.text, /2 situs, TIDAK ADA SITUS YANG MEMBLOKIR SERANGAN: ENGINE_OVERRIDE=DetectionOnly$/m);
  assert.equal(status({ ...good, config: { ...good.config, engine_override: 'On' } }).code, 0); passed(s.run(['upgrade'], engine({ ...good, config: { ...good.config, engine_override: 'Off' } })));
  // An upgrade is not undone because of a full disk: the old version could not write either.
  passed(s.run(['upgrade'], engine({ ...good, security_log: { last_error: 'no space left on device' } })));

  s.answer('parts', 'waf running unhealthy\n'); r = status(good); assert.equal(r.code, 1); assert.match(r.text, /waf tidak sehat/); assert.match(r.text, /console tidak berjalan/);
  s.answer('parts', 'console running healthy\nwaf running starting\n'); assert.equal(status(good).code, 0);
  passed(s.run(['enable', 'traffic'])); r = status(good); assert.equal(r.code, 1); assert.match(r.text, /clickhouse tidak berjalan[\s\S]*dashboard tidak berjalan/);
  s.answer('parts', 'clickhouse running healthy\nconsole running healthy\ndashboard running healthy\nwaf running healthy\n'); assert.equal(status(good).code, 0);
});

test('the one-time password is shown as long as it opens the Console', () => {
  const s = setup(); const env = { REAL: CONSOLE, STORE: s.file('data/sites.json') };
  process.env.STORE = env.STORE; const { hashPasswordSync } = require('../lib/passwords');
  const account = (password) => s.file('data/console-auth.json', JSON.stringify({ version: 2, users: { admin: { role: 'admin', ...hashPasswordSync(password) } } }));
  s.answer('console', '[aerish-console] First sign-in: user "admin", one-time password abcd-efgh-2345 (shown only now)\n');
  account('abcd-efgh-2345'); let r = s.run(['install'], env); passed(r); assert.match(r.stdout, /pengguna admin, kata sandi sekali pakai abcd-efgh-2345$/m);
  account('pilihan sendiri'); r = s.run(['install'], env); passed(r); assert.doesNotMatch(r.stdout, /abcd/); assert.match(r.stdout, /dengan kata sandi Anda.*\.\/aerish password/);
});

test('restore: a backup that cannot be used changes nothing', () => {
  const tar = (name, content) => { // a backup with one file, console/sites.json
    const from = s.file(name + '/console/sites.json', content); spawnSync('tar', ['-czf', s.file('server/backups/' + name + '/data.tar.gz', ''), '-C', path.join(path.dirname(from), '..'), 'console']);
    s.file('server/backups/' + name + '/env', "CONSOLE_SECRET='" + 'b'.repeat(40) + "'\nCONSOLE_USER='dari-cadangan'\n"); return 'backups/' + name;
  };
  const s = setup(); const good = tar('baik', '["cadangan"]'); const data = path.join(s.dir, 'data');
  let r = s.run(['restore', good, '--yes']); assert.equal(r.status, 1); assert.match(r.stderr, /aerish install dulu/); assert.ok(!fs.existsSync(path.join(s.dir, '.env')));

  passed(s.run(['install'])); s.file('server/data/console/sites.json', '["sekarang"]'); s.file('server/data/certs/a.key', 'kunci');
  const now = () => fs.readFileSync(path.join(data, 'console/sites.json'), 'utf8'); const env = { REAL: CONSOLE, DATA: data };
  // A whole gzip file with something else inside, an archive of something else, a file cut short.
  const file = (name) => s.file('server/backups/' + name + '/data.tar.gz', ''); const before = s.calls().length;
  fs.writeFileSync(file('bukan-arsip'), require('node:zlib').gzipSync('bukan arsip'.repeat(200)));
  spawnSync('tar', ['-czf', file('arsip-lain'), '-C', s.dir, 'docker-compose.yml']);
  fs.writeFileSync(file('terpotong'), fs.readFileSync(s.file('server/' + good + '/data.tar.gz')).subarray(0, 90));
  for (const name of ['bukan-arsip', 'arsip-lain', 'terpotong']) {
    s.file('server/backups/' + name + '/env', 'x=1\n'); r = s.run(['restore', 'backups/' + name, '--yes'], env);
    assert.equal(r.status, 1, name); assert.match(r.stderr, /cadangan rusak/, name); assert.equal(now(), '["sekarang"]');
  }
  assert.doesNotMatch(s.calls().slice(before), / down /);
  // The disk is full while it is unpacked: everything is put back, and the sites run again.
  r = s.run(['restore', good, '--yes'], { ...env, NO_SPACE: 'tar() { mkdir console; echo setengah > console/sites.json; return 1; }; ' });
  assert.equal(r.status, 1); assert.match(r.stderr, /Pengaturan semula tetap dipakai/); assert.equal(now(), '["sekarang"]'); assert.equal(fs.readFileSync(path.join(data, 'certs/a.key'), 'utf8'), 'kunci');
  assert.equal(s.env('CONSOLE_USER'), 'admin'); assert.equal(s.site(), 'up'); assert.ok(!fs.readdirSync(data).some((f) => f.startsWith('before-restore')));

  passed(s.run(['restore', good, '--yes'], env)); assert.equal(now(), '["cadangan"]'); assert.equal(s.env('CONSOLE_USER'), 'dari-cadangan');
  const kept = fs.readdirSync(data).find((f) => f.startsWith('before-restore')); assert.equal(fs.readFileSync(path.join(data, kept, 'console/sites.json'), 'utf8'), '["sekarang"]');
});

test('restore on another server: its own addresses stay, and what the backup says is told', () => {
  const s = setup(); passed(s.run(['install'])); s.append('.env', 'CONSOLE_PORT=4001\nWAF_PUBLIC_IP=203.0.113.20\n');
  s.file('isi/console/sites.json', '[]'); const backup = (env) => {
    assert.equal(spawnSync('tar', ['-czf', s.file('server/backups/lama/data.tar.gz', ''), '-C', s.file('isi'), 'console']).status, 0);
    s.file('server/backups/lama/env', "CONSOLE_USER='dari-cadangan'\nCONSOLE_SECRET=" + 'k'.repeat(40) + '\n' + env);
  };
  const values = () => ['CONSOLE_BIND', 'WAF_BIND', 'WAF_PUBLIC_IP', 'WAF_HTTP_PORT', 'CONSOLE_PORT', 'CONSOLE_USER'].map(s.env);
  backup('CONSOLE_BIND=10.8.0.1\nWAF_BIND=203.0.113.9\nWAF_PUBLIC_IP=203.0.113.9\nWAF_HTTP_PORT=8080\nCONSOLE_PORT=4000\n'); s.answer('ports', '4000\n');
  let r = s.run(['restore', 'backups/lama', '--yes']); passed(r);
  // A free port comes back. One that another program has here would keep everything from starting, like an address of another server.
  assert.deepEqual(values(), ['127.0.0.1', '', '203.0.113.20', '8080', '4001', 'dari-cadangan']);
  for (const line of ['CONSOLE_BIND tetap 127.0.0.1. Di cadangan: 10.8.0.1', 'WAF_BIND tetap kosong. Di cadangan: 203.0.113.9', 'WAF_PUBLIC_IP tetap 203.0.113.20. Di cadangan: 203.0.113.9', 'CONSOLE_PORT tetap 4001. Di cadangan: 4000']) assert.ok(r.stdout.includes(line + '\n'), line + r.stdout);
  assert.match(r.stdout, /Cadangan dipulihkan[^]*Tulis di \.env, lalu \.\/aerish start\.\n {2}WAF_BIND tetap/); assert.doesNotMatch(r.stdout, /WAF_HTTP_PORT/);
  // The same server: nothing to tell.
  backup('CONSOLE_BIND=127.0.0.1\nWAF_PUBLIC_IP=203.0.113.20\nWAF_HTTP_PORT=8080\nCONSOLE_PORT=4001\n'); r = s.run(['restore', 'backups/lama', '--yes']); passed(r); assert.doesNotMatch(r.stdout, /tetap/);
});

test('status names the newest backup, whatever it is called', () => {
  const s = setup(); passed(s.run(['install'])); const last = () => /^Cadangan *: (.*)$/m.exec(s.run(['status']).stdout)[1];
  assert.match(last(), /belum ada/);
  for (const [name, day] of [['malam', 3], ['20261201-020000', 1], ['20261202-020000', 2]]) { passed(s.run(['backup', name])); fs.utimesSync(s.file('server/backups/' + name + '/data.tar.gz'), day * 86400, day * 86400); }
  assert.equal(last(), 'backups/malam');
  passed(s.run(['backup'])); assert.match(last(), /^backups\/\d{8}-\d{6}$/);
  // "malam" is written again: the folder itself does not change with that.
  fs.utimesSync(s.file('server/backups/malam/data.tar.gz'), new Date(Date.now() + 5000), new Date(Date.now() + 5000)); assert.equal(last(), 'backups/malam');
});

test('trouble with .env and Docker is told in plain words', () => {
  const s = setup(); passed(s.run(['install']));
  s.append('.env', 'DATA_DIR=./data\r\n'); passed(s.run(['backup'])); assert.ok(!fs.existsSync(path.join(s.dir, 'data\r')));
  const t = setup(); assert.match(t.run(['install'], { COMPOSE_VERSION: '5.0.0', BUILDX_VERSION: '0.12.1' }).stderr, /Buildx 0\.17/); passed(t.run(['install'], { COMPOSE_VERSION: '2.26.1', BUILDX_VERSION: '0.12.1' }));
  const u = setup(); assert.match(u.run(['install'], { NO_BUILD: '1' }).stderr, /tidak bisa dibuat/);
  if (process.getuid && process.getuid() !== 0) { fs.chmodSync(path.join(s.dir, '.env'), 0); assert.match(s.run(['status']).stderr, /tidak boleh membaca/); assert.equal(s.run(['help']).status, 0); fs.chmodSync(path.join(s.dir, '.env'), 0o600); }
});

test('metrics: a port on 127.0.0.1 that survives start and upgrade, and goes away again', () => {
  const yaml = fs.readFileSync(path.join(SERVER, 'docker-compose.metrics.yml'), 'utf8').replace(/#.*/g, '').replace(/\n+/g, '\n');
  assert.equal(yaml, '\nservices:\n  waf:\n    ports:\n      - "127.0.0.1:${METRICS_PORT:-18081}:18081"\n', 'the address is no setting');
  assert.ok(!/18081:|:18081"/.test(fs.readFileSync(path.join(SERVER, 'docker-compose.yml'), 'utf8')), 'closed without being asked');

  const s = setup({ version: '1.2.0' }); passed(s.run(['install'])); assert.doesNotMatch(s.calls(), /metrics\.yml/); assert.doesNotMatch(s.run(['status']).stdout, /Metrik/);
  const free = { PATH: s.file('bin') + ':' + process.env.PATH }; const quiet = '#!/bin/sh\n'; for (const f of ['ss', 'lsof']) { s.file('bin/' + f, quiet); fs.chmodSync(s.file('bin/' + f), 0o755); }
  let r = s.run(['enable', 'metrics'], free); passed(r); assert.equal(s.env('AERISH_METRICS'), 'true');
  assert.match(r.stdout, /http:\/\/127\.0\.0\.1:18081\/metrics[^]*targets: \["127\.0\.0\.1:18081"\][^]*Jangan membukanya ke jaringan lain/);
  assert.match(s.calls(), /^compose .*-f \.\/docker-compose\.yml -f \.\/docker-compose\.metrics\.yml up -d/m);
  const last = () => s.calls().split('\n').filter((l) => / up -d/.test(l)).pop();
  for (const args of [['start'], ['restart'], ['install'], ['enable', 'traffic'], ['enable', 'metrics']]) { passed(s.run(args)); assert.match(last(), /metrics\.yml/, args.join(' ')); }
  s.answer('parts', 'clickhouse running healthy\nconsole running healthy\ndashboard running healthy\nwaf running healthy\n');
  r = s.run(['status']); passed(r); assert.match(r.stdout, /^Metrik {4}: http:\/\/127\.0\.0\.1:18081\/metrics$/m);
  passed(s.run(['enable', 'ipv6'])); assert.match(last(), /ipv6\.yml -f \.\/docker-compose\.metrics\.yml/);
  s.release('1.3.0'); passed(s.run(['upgrade'])); assert.match(last(), /metrics\.yml/);
  s.release('1.4.0'); assert.equal(s.run(['upgrade'], { BROKEN: '1' }).status, 1); assert.match(last(), /previous\/docker-compose\.metrics\.yml/, 'the version before keeps it');
  r = s.run(['enable', 'metrics']); assert.equal(r.status, 1); assert.match(r.stderr, /aerish upgrade dulu/); passed(s.run(['upgrade']));
  // Containers that somebody started without this command do not have the port.
  fs.rmSync(s.file('docker.log.metrics')); r = s.run(['status']); assert.equal(r.status, 1); assert.match(r.stderr, /Metrik diminta di \.env/);
  passed(s.run(['disable', 'metrics'])); assert.equal(s.env('AERISH_METRICS'), 'false'); assert.doesNotMatch(last(), /metrics\.yml/); passed(s.run(['status']));
});

test('metrics that cannot be opened leave everything as it was', () => {
  const s = setup({ version: '1.2.0' }); passed(s.run(['install'])); const lsof = s.file('bin/lsof', '#!/bin/sh\necho LISTEN\n'); fs.chmodSync(lsof, 0o755); fs.copyFileSync(lsof, s.file('bin/ss'));
  let n0 = s.calls().length; let r = s.run(['enable', 'metrics']); assert.equal(r.status, 1); assert.match(r.stderr, /port 18081 sudah dipakai/); assert.doesNotMatch(s.calls().slice(n0), / up -d/); assert.notEqual(s.env('AERISH_METRICS'), 'true');
  for (const f of ['ss', 'lsof']) fs.writeFileSync(s.file('bin/' + f), '#!/bin/sh\n');
  // Docker refuses, or opens it somewhere else because of a file of the owner.
  for (const env of [{ NO_METRICS: '1' }, { METRICS_AT: '0.0.0.0' }]) {
    r = s.run(['enable', 'metrics'], env); assert.equal(r.status, 1); assert.match(r.stderr, /Pengaturan sebelumnya dipakai lagi/); assert.notEqual(s.env('AERISH_METRICS'), 'true'); assert.equal(s.site(), 'up'); assert.doesNotMatch(s.calls().split('\n').filter((l) => / up -d/.test(l)).pop(), /metrics/);
  }
  for (const port of ['0.0.0.0:18081', '70000', '0', 'x']) { s.append('.env', 'METRICS_PORT=' + port + '\n'); n0 = s.calls().length; r = s.run(['enable', 'metrics']); assert.equal(r.status, 1, port); assert.match(r.stderr, /METRICS_PORT/); assert.doesNotMatch(s.calls().slice(n0), / up -d/); }
  s.append('.env', 'METRICS_PORT=19090\n'); r = s.run(['enable', 'metrics'], { DOCKER_VERSION: '26.1.5' }); passed(r); assert.match(r.stdout, /127\.0\.0\.1:19090\/metrics/); assert.match(r.stderr, /Docker 26\.1\.5: komputer di jaringan lokal/);
});
