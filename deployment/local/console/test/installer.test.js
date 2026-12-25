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
  "version --format"*) echo "\${DOCKER_VERSION:-29.2.1}" ;;
  *" config" | "compose config") echo "name: aerish" ;;
  "network ls"*) echo aerish_edge ;;
  "network inspect -f {{.EnableIPv6}}"*) cat "$LOG.net" 2>/dev/null || echo false ;;
  "ps -aq --no-trunc --filter network=aerish_edge") echo waf1; echo app1; echo app2 ;;
  *"ps -aq --no-trunc") echo waf1 ;;
  "inspect -f {{.Name}} "*app1) echo "/toko toko,web," ;;
  "inspect -f {{.Name}} "*app2) echo "/lama " ;;
  *"config --images") echo "aerish/console:local" ;;
  *"ps -q waf" | *"ps -aq waf") echo waf1 ;;
  "inspect -f {{range"*) echo "AERISH_RULES_HASH=$(cat "$LOG.hash" 2>/dev/null)" ;;
  *" config -q") ! grep -q RUSAK "$COMPOSE_USED" ;;
  *" build") [ -z "$NO_BUILD" ] ;;
  "inspect -f {{.Config.Image}}"*) echo "aerish/coraza-waf:local" ;;
  "inspect -f {{.Image}}"*) echo sha256:old ;;
  "image inspect"*) [ -n "$WA_IMAGE" ] ;;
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
  *" exec "*) echo "versi x, 0 situs" ;;
  run*tar*) printf x | gzip ;;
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
    run: (args, env) => spawnSync('bash', [path.join(dir, 'aerish'), ...args], { encoding: 'utf8', env: { PATH: bin + ':' + process.env.PATH, HOME: base, LOG: log, ...env } }),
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
