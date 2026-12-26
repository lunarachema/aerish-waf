'use strict';
// ./aerish with a stand-in for docker: which version the pages show, which images are used, and what
// happens to commands whose program is not in the package.
const assert = require('node:assert/strict');
const { spawn, spawnSync } = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { after, before, test } = require('node:test');

const SERVER = path.join(__dirname, '../../../server');
let root; let n = 0;
before(() => { root = fs.mkdtempSync(path.join(os.tmpdir(), 'aerish-installer-')); });
after(() => fs.rmSync(root, { recursive: true, force: true }));

// Answers like docker does. BROKEN: the new version does not start, only "previous" does.
const DOCKER = `#!/bin/sh
echo "$*" >> "$LOG"
COMPOSE_USED=docker-compose.yml; case "$*" in *" -f "*) COMPOSE_USED="$(printf '%s' "$*" | sed 's/.* -f \\([^ ]*previous[^ ]*\\).*/\\1/')" ;; esac
case "$*" in
  "info --format"*) echo 4000000000 ;;
  "version --format {{.Server.Arch}}") echo amd64 ;;
  "version --format"*) echo "\${DOCKER_VERSION:-29.2.1}" ;;
  "compose version --short") echo "\${COMPOSE_VERSION:-2.40.3}" ;;
  "buildx version") [ -z "$NO_BUILDX" ] && echo "github.com/docker/buildx v\${BUILDX_VERSION:-0.30.1} abc" ;;
  *" config" | "compose config") echo "name: aerish" ;;
  "network ls"*) echo aerish_edge ;;
  "network inspect -f {{.EnableIPv6}}"*) cat "$LOG.net" 2>/dev/null || echo false ;;
  "ps -aq --no-trunc --filter network=aerish_edge") echo waf1; echo app1; echo app2 ;;
  *"ps -aq --no-trunc") echo waf1 ;;
  "inspect -f {{.Name}} "*app1) echo "/toko toko,web," ;;
  "inspect -f {{.Name}} "*app2) echo "/lama " ;;
  *"config --images") [ -f .env ] || exit 1; echo "aerish/console:local" ;;
  *"ps -q waf" | *"ps -aq waf") echo waf1 ;;
  "inspect -f {{range"*) echo "AERISH_RULES_HASH=$(cat "$LOG.hash" 2>/dev/null)" ;;
  *" config -q") ! grep -q RUSAK "$COMPOSE_USED" ;;
  *" build") echo "attestations off: $BUILDX_NO_DEFAULT_ATTESTATIONS" >> "$LOG"; [ -z "$NO_BUILD" ] ;;
  *" run --rm --no-deps -T waf --validate")
    ! grep -qs RUSAK "$AERISH_RULES_PATH"/*.conf || { echo "FAIL  toko.example: rule RUSAK"; exit 1; }; echo "OK: 1 site(s) valid" ;;
  "inspect -f {{.Config.Image}}"*) echo "aerish/coraza-waf:local" ;;
  "inspect -f {{.Image}}"*) echo sha256:old ;;
  "ps -a --filter label=com.docker.compose.project="*) cat "$LOG.elsewhere" 2>/dev/null ;;
  "image ls --no-trunc"*) printf 'aerish/console:2.0.0 sha256:dulu1\\naerish/coraza-waf:2.0.0 sha256:dulu2\\nmysql:8 sha256:lain\\n' ;;
  "load -i"*) echo "Loaded image: aerish/console:2.0.0"; echo "Loaded image: aerish/coraza-waf:2.0.0" ;;
  "image inspect -f {{.Architecture}} aerish/coraza-waf:2.0.0") echo "\${ARCH:-amd64}" ;;
  "image inspect -f {{.Architecture}}"*) echo amd64 ;;
  "image inspect"*wa-bridge*) [ -n "$WA_IMAGE" ] ;;
  "image inspect"*) [ -f "$LOG.hash" ] ;;
  *" ps -a --format {{.Service}} {{.State}}"*) cat "$LOG.parts" 2>/dev/null || printf 'waf running healthy\\nconsole running healthy\\n' ;;
  *" logs --no-log-prefix console") cat "$LOG.console" 2>/dev/null ;;
  *" rm --stop --force") rm -f "$LOG.stopping" ;;
  *" up -d"*)
    # An old container that is still being stopped looks healthy and goes away a moment later.
    [ ! -f "$LOG.stopping" ] || { echo "aerish-waf-1 Healthy"; echo down > "$LOG.site"; exit 0; }
    echo up > "$LOG.site"
    if [ -n "$HANG" ]; then echo down > "$LOG.site"; touch "$LOG.stopping"; exec sleep 30; fi
    ! grep -qs RUSAK "$AERISH_RULES_PATH"/*.conf "$COMPOSE_USED" || exit 1
    case "$*" in *ipv6.yml*) [ -z "$NO_IPV6" ] || exit 1; echo true > "$LOG.net" ;; *) echo false > "$LOG.net" ;; esac
    [ -z "$BROKEN" ] || grep -q "^AERISH_VERSION='previous'" .env || exit 1
    echo "$AERISH_RULES_HASH" > "$LOG.hash" ;;
  *" exec -T console node -e "*)
    [ -n "$REAL" ] || { echo "versi x, 0 situs"; exit 0; }
    shift 5; cd "$REAL" && exec node "$@" ;;
  *" exec "*) echo "versi x, 0 situs" ;;
  run*" -tzf -") exec tar -tzf - ;;
  run*before-restore*)
    [ -n "$REAL" ] || exit 0
    T="$(printf '%s\\n' "$@" | sed -n 's/^T=//p')"; for script; do :; done; export T
    exec sh -c "$NO_SPACE$(printf '%s' "$script" | sed "s|cd /d;|cd $DATA;|")" ;;
  run*tar*) # $LOG.vanishing: that many times a file goes away while it is read.
    v="$(cat "$LOG.vanishing" 2>/dev/null || echo 0)"; [ "$v" -eq 0 ] || { echo $((v - 1)) > "$LOG.vanishing"; printf rusak; echo "tar: x.tmp: No such file or directory" >&2; exit 1; }
    printf x | gzip ;;
esac
`;
function setup({ whatsapp = true, version } = {}) {
  const base = path.join(root, String(n += 1)); const dir = path.join(base, 'server'); const bin = path.join(base, 'bin');
  fs.mkdirSync(dir, { recursive: true }); fs.mkdirSync(bin); fs.mkdirSync(path.join(base, 'local/waf'), { recursive: true });
  for (const f of ['aerish', '.env.example', 'docker-compose.yml', 'docker-compose.ipv6.yml']) fs.copyFileSync(path.join(SERVER, f), path.join(dir, f));
  if (whatsapp) { fs.mkdirSync(path.join(base, 'local/wa-bridge')); fs.writeFileSync(path.join(base, 'local/wa-bridge/Dockerfile'), 'FROM scratch\n'); }
  fs.writeFileSync(path.join(base, 'local/waf/aerish.conf'), '# aturan 1\n');
  fs.writeFileSync(path.join(bin, 'docker'), DOCKER, { mode: 0o755 });
  const release = (v) => fs.writeFileSync(path.join(dir, 'VERSION'), v);
  if (version !== undefined) release(version);
  const log = path.join(base, 'docker.log'); fs.writeFileSync(log, '');
  return {
    dir, release,
    rules: (text) => fs.writeFileSync(path.join(base, 'local/waf/aerish.conf'), text),
    kept: (name, file = 'waf/aerish.conf') => fs.readFileSync(path.join(dir, 'backups/.program', name, file), 'utf8'),
    append: (file, text) => fs.appendFileSync(path.join(dir, file), text),
    run: (args, env) => spawnSync('bash', [path.join(dir, 'aerish'), ...args], { encoding: 'utf8', input: (env || {}).INPUT || '', env: { PATH: bin + ':' + process.env.PATH, HOME: base, LOG: log, ...env } }),
    site: () => fs.readFileSync(log + '.site', 'utf8').trim(),
    // Starts an upgrade and ends it with a signal while the new containers are being started.
    async cutOff(signal, alone) {
      const c = spawn('bash', [path.join(dir, 'aerish'), 'upgrade'], { detached: true, stdio: 'ignore', env: { PATH: bin + ':' + process.env.PATH, HOME: base, LOG: log, HANG: '1' } });
      const gone = new Promise((done) => c.on('exit', done));
      for (let i = 0; i < 400 && !fs.existsSync(log + '.stopping'); i += 1) await new Promise((done) => setTimeout(done, 50));
      assert.ok(fs.existsSync(log + '.stopping'), 'the switch began');
      process.kill(alone ? c.pid : -c.pid, signal);
      if (alone) { await gone; try { process.kill(-c.pid, 'SIGKILL'); } catch (_) { /* all gone */ } } else await gone;
    },
    env: (k) => { const m = new RegExp('^' + k + "='?([^'\\n]*)'?$", 'm').exec(fs.readFileSync(path.join(dir, '.env'), 'utf8')); return m ? m[1] : undefined; },
    calls: () => fs.readFileSync(log, 'utf8'),
    // What docker answers from now on: the lines of "ps", the log of the Console.
    answer: (what, text) => fs.writeFileSync(log + '.' + what, text),
    file: (name, text) => { const f = path.join(base, name); fs.mkdirSync(path.dirname(f), { recursive: true }); if (text !== undefined) fs.writeFileSync(f, text); return f; },
  };
}
const passed = (r) => assert.equal(r.status, 0, r.stdout + r.stderr);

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
  passed(s.run(['enable', 'https', 'a@b.id'])); passed(s.run(['enable', 'traffic'])); passed(s.run(['install'])); assert.equal(builds(), n1); assert.equal(s.env('AERISH_VERSION'), 'previous');
  s.rules('# aturan 2\n'); passed(s.run(['upgrade']));
  assert.equal(s.env('AERISH_VERSION'), 'local'); assert.match(s.kept('running'), /aturan 2/);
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

test('trouble with .env and Docker is told in plain words', () => {
  const s = setup(); passed(s.run(['install']));
  s.append('.env', 'DATA_DIR=./data\r\n'); passed(s.run(['backup'])); assert.ok(!fs.existsSync(path.join(s.dir, 'data\r')));
  const t = setup(); assert.match(t.run(['install'], { COMPOSE_VERSION: '5.0.0', BUILDX_VERSION: '0.12.1' }).stderr, /Buildx 0\.17/); passed(t.run(['install'], { COMPOSE_VERSION: '2.26.1', BUILDX_VERSION: '0.12.1' }));
  const u = setup(); assert.match(u.run(['install'], { NO_BUILD: '1' }).stderr, /tidak bisa dibuat/);
  if (process.getuid && process.getuid() !== 0) { fs.chmodSync(path.join(s.dir, '.env'), 0); assert.match(s.run(['status']).stderr, /tidak boleh membaca/); assert.equal(s.run(['help']).status, 0); fs.chmodSync(path.join(s.dir, '.env'), 0o600); }
});
