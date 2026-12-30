'use strict';
// ./aerish in Indonesian and English, and which of the two somebody gets.
const assert = require('node:assert/strict');
const { spawnSync } = require('node:child_process');
const fs = require('node:fs');
const path = require('node:path');
const { test } = require('node:test');
const { SERVER, passed, setup } = require('./installer-stub');

const CONSOLE = path.join(__dirname, '..');
const read = (f) => fs.readFileSync(path.join(SERVER, f), 'utf8');
// { key: text } as bash understands the file.
function texts(lang) {
  const r = spawnSync('bash', ['-uc', '. "$1"; for k in ${!M_*} HELP; do printf "%s\\0%s\\0" "$k" "${!k}"; done', '-', path.join(SERVER, 'pesan', lang + '.sh')], { encoding: 'utf8' });
  passed(r); assert.equal(r.stderr, '');
  const all = r.stdout.split('\0'); const out = {};
  for (let i = 0; i + 1 < all.length; i += 2) out[all[i]] = all[i + 1];
  return out;
}
const INDONESIAN = /\b(yang|dan|tidak|belum|sudah|untuk|dengan|dari|kalau|sebelumnya|jalankan|cadangan|sandi)\b/i;
// The one line that tells the others where to switch.
const withoutHint = (text) => text.replace(/^.*Dalam bahasa Indonesia:.*$/m, '').replace(/^Bahasa Indonesia:.*$/m, '');

test('both languages have the same texts with the same values, and all of them are used', () => {
  const id = texts('id'); const en = texts('en');
  assert.deepEqual(Object.keys(id), Object.keys(en));
  const values = (s) => s.match(/%[^%]|%%/g) || [];
  const script = read('aerish'); const used = new Set([...script.matchAll(/\bM_([a-z0-9_]+)/g), ...script.matchAll(/(?:^|[^\w-])(?:tell|ok|warn|die|m) ([a-z][a-z0-9_]+)/gm)].map((m) => 'M_' + m[1]));
  for (const k of Object.keys(id)) {
    if (k === 'HELP') continue;
    assert.deepEqual(values(id[k]), values(en[k]), k); assert.ok(values(id[k]).every((v) => v === '%s' || v === '%%'), k);
    assert.ok(used.delete(k), k + ' is not used'); assert.doesNotMatch(withoutHint(en[k]), INDONESIAN, k);
  }
  assert.deepEqual([...used], [], 'texts that do not exist');
  const commands = (s) => s.match(/\.\/aerish [a-z]+( [a-z0-9]+)?/g).filter((c) => !/help/.test(c)); assert.deepEqual(commands(id.HELP), commands(en.HELP));
  // Every command that exists is explained.
  for (const c of ['install', 'upgrade', 'backup', 'restore', 'status', 'enable metrics', 'disable metrics', 'password', 'uninstall', 'logs']) assert.ok(id.HELP.includes('./aerish ' + c), c);
});

test('the first installation takes the language of the shell and writes it down', () => {
  for (const [env, want] of [
    [{ LANG: 'id_ID.UTF-8' }, 'id'], [{ LANG: 'id' }, 'id'], [{ LANG: 'en_US.UTF-8' }, 'en'], [{ LANG: 'C' }, 'en'], [{ LANG: '' }, 'en'], [{ LANG: 'de_DE.UTF-8' }, 'en'], [{ LANG: 'idx' }, 'en'],
    [{ LANG: 'id_ID.UTF-8', LC_ALL: 'C.UTF-8' }, 'en'], [{ LANG: 'en_US.UTF-8', LC_MESSAGES: 'id_ID.UTF-8' }, 'id'], [{ LANG: 'en_US.UTF-8', AERISH_LANG: 'ID' }, 'id'],
  ]) {
    const s = setup(); const r = s.run(['install'], env); passed(r);
    assert.equal(s.env('AERISH_LANG'), want, JSON.stringify(env)); assert.match(r.stdout, want === 'id' ? /Aerish WAF berjalan\./ : /Aerish WAF is running\./);
    assert.match(s.calls(), new RegExp('^lang ' + want + '$', 'm'), 'compose gets the same for the Console');
  }
});

test('the language does not change by itself, and changes when .env does', () => {
  const s = setup(); passed(s.run(['install'], { LANG: 'en_US.UTF-8' }));
  // Another person, sudo or cron: another language in the shell, or none.
  for (const env of [{ LANG: 'id_ID.UTF-8' }, { LANG: '' }, { AERISH_LANG: 'id' }]) { const r = s.run(['status'], env); passed(r); assert.match(r.stdout, /WAF engine: /); }
  passed(s.run(['install'], { LANG: 'id_ID.UTF-8' })); assert.equal(s.env('AERISH_LANG'), 'en');
  s.append('.env', 'AERISH_LANG=id\n'); const r = s.run(['start'], { LANG: 'en_US.UTF-8' }); passed(r); assert.match(s.calls(), /^lang id\n$|^lang id$/m); assert.match(s.run(['status']).stdout, /Mesin WAF : /);
  // Nonsense is named, and is no reason to stop.
  s.append('.env', "AERISH_LANG='100% de'\n"); const odd = s.run(['status']); passed(odd); assert.match(odd.stderr, /AERISH_LANG is 100% de\. Known are id and en/); assert.match(odd.stdout, /WAF engine: /);
});

test('a line without a value, as in .env.example, is filled in at the first start', () => {
  for (const command of ['start', 'upgrade', 'restart']) {
    const s = setup({ version: '1.2.0' }); passed(s.run(['install'], { LANG: 'en_US.UTF-8' })); const f = path.join(s.dir, '.env');
    fs.writeFileSync(f, fs.readFileSync(f, 'utf8').replace(/^AERISH_LANG=.*$/m, 'AERISH_LANG='));
    passed(s.run(['status'], { LANG: 'C' })); assert.equal(s.env('AERISH_LANG'), '', 'looking changes nothing');
    passed(s.run([command], { LANG: 'en_US.UTF-8' })); assert.equal(s.env('AERISH_LANG'), 'en', command);
    passed(s.run(['start'], { LANG: 'id_ID.UTF-8' })); assert.doesNotMatch(s.calls(), /^lang id$/m, command);
  }
});

test('an installation from before there was a choice stays Indonesian, also when it is upgraded', () => {
  const s = setup({ version: '1.2.0' }); passed(s.run(['install']));
  // What it had: no lines for the language, no texts among the files that are kept.
  const old = () => { fs.writeFileSync(path.join(s.dir, '.env'), fs.readFileSync(path.join(s.dir, '.env'), 'utf8').replace(/^(AERISH_LANG|CONSOLE_LANG|AERISH_METRICS|METRICS_PORT)=.*\n/gm, '')); };
  old(); for (const f of ['aerish', 'pesan', 'docker-compose.metrics.yml']) fs.rmSync(path.join(s.dir, 'backups/.program/running', f), { recursive: true });
  const english = { LANG: 'en_US.UTF-8', AERISH_LANG: 'en' };
  for (const args of [['status'], ['start'], ['install'], ['backup', 'x']]) { const r = s.run(args, english); passed(r); assert.match(r.stdout + r.stderr, /Mesin WAF|^$|Aerish WAF berjalan|Cadangan dibuat/); assert.equal(s.env('AERISH_LANG'), undefined, args[0]); }
  s.release('1.3.0'); const failed = s.run(['upgrade'], { ...english, BROKEN: '1' }); assert.equal(failed.status, 1); assert.match(failed.stdout, /Versi sebelumnya berjalan lagi/); assert.equal(s.site(), 'up');
  assert.match(s.run(['status'], english).stdout, /Mesin WAF/);
  passed(s.run(['upgrade'], english)); assert.equal(s.env('AERISH_LANG'), 'id'); assert.match(s.calls(), /^lang id$/m); assert.doesNotMatch(s.calls().replace(/lang id/g, ''), /^lang en$/m);
  // From now on the texts are among the kept files.
  assert.match(s.kept('running', 'pesan/en.sh'), /^M_runs=/m); assert.match(s.kept('running', 'aerish'), /^load_texts/m);
});

test('a backup without the choice does not change the language, one with it brings it back', () => {
  const s = setup(); passed(s.run(['install'], { LANG: 'en_US.UTF-8' }));
  s.file('isi/console/sites.json', '[]');
  for (const [name, line] of [['lama', ''], ['baru', "AERISH_LANG='id'\n"]]) {
    assert.equal(spawnSync('tar', ['-czf', s.file('server/backups/' + name + '/data.tar.gz', ''), '-C', s.file('isi'), 'console']).status, 0);
    s.file('server/backups/' + name + '/env', "CONSOLE_SECRET='" + 'b'.repeat(40) + "'\n" + line);
  }
  // The question takes the word of either language.
  assert.match(s.run(['restore', 'backups/lama'], { INPUT: 'y\n' }).stderr, /cancelled, nothing was changed/);
  let r = s.run(['restore', 'backups/lama'], { INPUT: 'yes\n' }); passed(r); assert.match(r.stdout, /Go on\? \[type yes\] [^]*The backup is restored/); assert.equal(s.env('AERISH_LANG'), 'en');
  r = s.run(['restore', 'backups/baru'], { INPUT: 'ya\n' }); passed(r); assert.equal(s.env('AERISH_LANG'), 'id'); assert.match(s.run(['status']).stdout, /Mesin WAF/);
});

test('the usual commands in both languages', () => {
  const answer = { version: '1.2.0', config: { sites: 2, site_errors: [{ domain: 'a.test' }], last_error: 'rule 100% %s "x"' }, security_log: { last_error: 'no space left' } };
  for (const lang of ['id', 'en']) {
    const s = setup({ version: '1.2.0' }); const all = []; const env = { LANG: lang === 'id' ? 'id_ID.UTF-8' : 'en_GB.UTF-8' };
    const run = (args, more, code = 0) => { const r = s.run(args, { ...env, ...more }); assert.equal(r.status, code, args + r.stdout + r.stderr); all.push(r.stdout, r.stderr); return r.stdout + r.stderr; };
    run([]); run(['help']); run(['nonsense'], {}, 2); run(['status'], {}, 1); run(['install']); run(['status']); run(['start']); run(['restart']); run(['stop']); run(['backup', 'satu']);
    run(['restore', 'backups/none', '--yes'], {}, 1);
    run(['enable', 'https'], {}, 1); run(['enable', 'https', 'a@b.id']); run(['enable'], {}, 1); run(['disable', 'x'], {}, 1);
    run(['enable', 'traffic']); run(['disable', 'traffic']); run(['enable', 'metrics']); run(['disable', 'metrics']); run(['enable', 'ipv6']); run(['status']); run(['disable', 'ipv6']);
    run(['enable', 'ipv6'], { DOCKER_VERSION: '24.0.7' }, 1);
    s.release('1.3.0'); run(['upgrade'], { BROKEN: '1' }, 1); run(['install']); run(['upgrade']); run(['upgrade'], { NO_BUILD: '1' }, 1); run(['upgrade']);
    // Values with characters that printf and the shell know are shown as they are.
    const status = run(['status'], { REAL: CONSOLE, NODE_OPTIONS: '--require ' + s.file('fetch.js', 'globalThis.fetch = async () => ({ json: async () => (' + JSON.stringify(answer) + ') });') }, 1);
    assert.ok(status.includes('rule 100% %s "x"'), status); assert.match(status, lang === 'id' ? /versi 1\.2\.0, 2 situs, 1 situs bermasalah, pengaturan/ : /version 1\.2\.0, sites: 2, sites with a problem: 1, the last settings were refused/);
    assert.ok(run(['password', 'ani%s"$HOME']).includes('ani%s"$HOME'));
    s.append('.env', "CONSOLE_BIND='10.0.0.1%n'\n"); assert.ok(run(['status']).includes('http://10.0.0.1%n:4000'));
    run(['uninstall']);
    const text = all.join('\n').replace(/rule 100% %s "x"/g, ''); assert.doesNotMatch(text, /M_[a-z]|unbound|command not found|syntax/); assert.doesNotMatch(text, /(^|\s)%s/m);
    if (lang === 'en') assert.doesNotMatch(all.map(withoutHint).join('\n').replace(/rule 100%.*/g, ''), INDONESIAN); else assert.doesNotMatch(text, /\b(is not|the sites|Failed)\b/i);
  }
  // Somebody who wants to read the other one once.
  const s = setup(); assert.match(s.run(['help', 'en']).stdout, /install and start/); assert.match(s.run(['help', 'id'], { LANG: 'C' }).stdout, /pasang dan jalankan/);
});

test('a package without its texts says so instead of stopping in the middle', () => {
  const s = setup(); fs.rmSync(path.join(s.dir, 'pesan'), { recursive: true });
  const r = s.run(['install']); assert.equal(r.status, 1); assert.match(r.stderr, /pesan\/ tidak ada[^]*pesan\/ is missing/); assert.ok(!fs.existsSync(path.join(s.dir, '.env')));
  // The kept copy of the version that runs helps out.
  const t = setup(); passed(t.run(['install'])); fs.rmSync(path.join(t.dir, 'pesan'), { recursive: true }); assert.match(t.run(['status']).stdout, /Mesin WAF/);
});

test('the time zone comes from the server at the first installation only', () => {
  const zone = (link, timedatectl, before, { file = '', lang = 'id_ID.UTF-8' } = {}) => {
    const s = setup(); s.file('bin/readlink', '#!/bin/sh\n' + (link ? "echo '" + link + "'" : 'exit 1') + '\n'); s.file('bin/timedatectl', '#!/bin/sh\n' + (timedatectl === undefined ? 'exit 1' : "echo '" + timedatectl + "'") + '\n');
    s.file('bin/head', '#!/bin/sh\ncase "$*" in *"/etc/timezone") [ -n "' + file + '" ] && echo "' + file + '" ;; *) exec /usr/bin/head "$@" ;; esac\n');
    for (const f of ['readlink', 'timedatectl', 'head']) fs.chmodSync(s.file('bin/' + f), 0o755);
    if (before) s.file('server/.env', before); passed(s.run(['install'], { LANG: lang })); return s;
  };
  let s = zone('/usr/share/zoneinfo/Europe/Berlin'); assert.equal(s.env('TZ'), 'Europe/Berlin');
  s.file('bin/readlink', '#!/bin/sh\necho /usr/share/zoneinfo/Asia/Tokyo\n'); passed(s.run(['install'])); passed(s.run(['start'])); assert.equal(s.env('TZ'), 'Europe/Berlin');
  assert.equal(zone('../usr/share/zoneinfo/posix/America/Argentina/Buenos_Aires').env('TZ'), 'America/Argentina/Buenos_Aires');
  assert.equal(zone('', 'Asia/Makassar').env('TZ'), 'Asia/Makassar');
  assert.ok(!/[$;]/.test(zone('', '$(id);x').env('TZ')), 'nothing but a name');
  // timedatectl can end well and say nothing.
  for (const said of [undefined, '']) assert.equal(zone('', said, undefined, { file: 'Asia/Jayapura' }).env('TZ'), 'Asia/Jayapura');
  // A server without a time zone runs in UTC. In Indonesian the default stays that of the Console, WIB.
  assert.equal(zone('', '', undefined, { lang: 'C' }).env('TZ'), 'UTC'); assert.equal(zone('', '').env('TZ'), '');
  // Settings from before keep theirs, also one that nobody wrote down.
  const old = "CONSOLE_SECRET='" + 'k'.repeat(40) + "'\n"; s = zone('/usr/share/zoneinfo/Europe/Berlin', '', old + 'TZ=Asia/Jakarta\n'); assert.equal(s.env('TZ'), 'Asia/Jakarta');
  assert.equal(zone('/usr/share/zoneinfo/Europe/Berlin', '', old).env('TZ'), undefined); assert.equal(zone('', '', old, { lang: 'C' }).env('TZ'), undefined);
});

test('values in .env that are none are named', () => {
  const s = setup(); passed(s.run(['install'], { LANG: 'C' })); assert.equal(s.run(['start']).stderr, '');
  s.append('.env', "MAX_CONNECTIONS='many'\nCLIENT_IDLE_SECONDS=60 # a minute\nREVISIONS_SITE_MB=1.5\nLOGIN_MAX_FAILS=\nAERISH_METRICS=yes\nCONSOLE_LANG=fr\nDEFAULT_LANG=de\n");
  const r = s.run(['start']); passed(r);
  assert.match(r.stderr, /MAX_CONNECTIONS in \.env is not a number/); assert.match(r.stderr, /AERISH_METRICS in \.env is yes\. Known are: true, false/); assert.match(r.stderr, /CONSOLE_LANG in \.env is fr\. Known are: id, en/); assert.match(r.stderr, /DEFAULT_LANG in \.env is de\./);
  assert.equal(r.stderr.trim().split('\n').length, 4, r.stderr);
  const word = (w) => { s.append('.env', 'ENGINE_OVERRIDE=' + w + '\n'); return s.run(['start']).stderr; };
  assert.match(word('DetectOnly'), /ENGINE_OVERRIDE in \.env is DetectOnly\. Known are: DetectionOnly, Off, On\./); for (const w of ['detectiononly', 'Off']) assert.match(word(w), new RegExp('ENGINE_OVERRIDE=' + w + ' in \\.env: no site blocks attacks'));
  for (const w of ['on', '']) assert.doesNotMatch(word(w), /ENGINE_OVERRIDE/);
});
