#!/usr/bin/env node
'use strict';
// Installs Aerish WAF the way the README says, then uses it like its owner and its visitors
// do: real Docker, real images, real requests. Needs Node 20 or newer and no packages.
//
//   node tests/server/run.js [part ...]    without a part: all of them, in the order below,
//                                          except "reboot" and "firewall"
//
//   SERVER="ssh -F vm/ssh vm"    the server is another machine (default: this one)
//   HTTP_PORT, HTTPS_PORT        where visitors reach ports 80 and 443 of the server
//   VISITOR                      address the server sees when a request comes from here
//   SOURCE                       what to clone (default: the public repository)
//   UMASK                        umask for the clone; hardened servers use 077
//   TITLE                        heading of the report
//
// ONLY FOR A MACHINE THAT IS THROWN AWAY AFTERWARDS. It uses ports 80 and 443, starts and
// stops containers, restarts Docker or the whole server, and leaves files behind.
const { execFileSync, spawn } = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { Console, HTTP_PORT, SSH, check, need, number, report, same, say, secret, setPart, sh, sleep, status, until, value, visit } = require('./lib');

if (!process.env.CI && !process.env.THROWAWAY) { console.error('This changes the whole server. Set THROWAWAY=1 if that is what you want.'); process.exit(2); }

const SOURCE = process.env.SOURCE || 'https://github.com/lunarachema/aerish-waf.git';
const SITE = 'toko.example'; const QUERY = '?id=' + encodeURIComponent('1 UNION SELECT username,password FROM users--'); const ATTACK = '/products' + QUERY;
const SUDO = 'S=; [ "$(id -u)" = 0 ] || S="sudo -n"; ';
const OURS = 'label=com.docker.compose.project=aerish';
let folder = 'aerish-waf'; let admin; let password; let once; let site; let tunnel; let settings; let root; let mark = 0;

const here = () => `cd "$HOME/${folder}/deployment/server"`;
// The texts below are looked for in Indonesian. The first installation writes the language down.
const aerish = (args, opts) => sh(here() + ' && AERISH_LANG=id ./aerish ' + args, { seconds: 400, ...opts });
const seen = async () => JSON.parse(await value('curl -s http://127.0.0.1:3000/__seen'));
// Port 80 and, once the site has its certificate (root), port 443 too.
const guarded = async () => (await status(SITE, '/')) === 200 && (await status(SITE, ATTACK)) === 403 && (!root || await visit(SITE, '/', { secure: true, ca: root }).then((v) => v.status === 200 && v.trusted));
const containers = () => value(`docker ps -q --no-trunc --filter ${OURS} | sort`);

// The Console listens on the server itself only. From elsewhere: "ssh -L", as the guide says.
async function openConsole() {
  const connect = () => { if (tunnel) tunnel.kill(); tunnel = spawn(SSH[0], [...SSH.slice(1, -1), '-N', '-o', 'ExitOnForwardFailure=yes', '-L', '4000:127.0.0.1:4000', SSH.at(-1)], { stdio: 'ignore' }); };
  if (SSH.length) connect();
  return until(async () => {
    if (SSH.length && tunnel.exitCode !== null) connect();
    return (await new Console(4000).get('/healthz')).status === 200;
  }, 40);
}
async function signIn() {
  admin = new Console(4000);
  const r = await admin.signIn('admin', password);
  if (r.status !== 303) throw new Error('sign-in answered ' + r.status);
}
async function enter() { need('the Console answers', await openConsole()); await signIn(); }
async function firstSignIn(first) {
  admin = new Console(4000); password = secret();
  need('the one-time password is accepted', (await admin.signIn('admin', first)).status === 303);
  same('nothing can be done before it is changed', (await admin.get('/api/sites')).status, 403);
  const r = await admin.post('/api/account/password', { current: first, new: password });
  need('it can be changed', r.status === 200, r.text);
}
const oneTime = (text) => (/kata sandi sekali pakai (\S+)/.exec(text) || [])[1];
async function addSite(domain, host, port, more = {}) {
  const r = await admin.post('/api/sites', { domain, origins: [{ scheme: 'http', host, port }], ...more });
  need('a site can be added', r.status === 201, r.text);
  check('the engine has taken it over', r.body.engine && r.body.engine.in_sync === true, JSON.stringify(r.body.engine));
  return r.body.site;
}
const sites = async () => (await admin.get('/api/sites')).body.sites;
const picture = async () => JSON.stringify((await sites()).map((s) => [s.domain, s.mode, s.tls, s.origins.map((o) => o.host + ':' + o.port)]).sort());

// The Console asks the engine every few seconds; just after a switch it may not know yet.
const versions = async () => (await until(async () => { const v = (await admin.get('/api/system')).body.versions; return v.engine && v; }, 20)) || {};

// Time and least free memory while something runs.
async function measured(title, work) {
  await sh(`nohup sh -c 'echo $$ > /tmp/sampler; while :; do awk "/^MemAvailable/ { print int(\\$2 / 1024) }" /proc/meminfo; sleep 1; done' > /tmp/memory 2>/dev/null < /dev/null &`);
  const killed = () => value(SUDO + '$S dmesg | grep -oE "Killed process [0-9]+ \\([^)]*\\)" | sed "s/.*(//; s/)//"'); const before = await killed();
  same('the kernel log can be read', (await sh(SUDO + '$S dmesg > /dev/null', { quiet: true })).code, 0);
  const t = Date.now(); const r = await work(); const seconds = Math.round((Date.now() - t) / 1000);
  number(title, seconds + ' s, least free memory ' + await value('kill $(cat /tmp/sampler) 2>/dev/null; sort -n /tmp/memory | head -1') + ' MB');
  same('nothing was killed for lack of memory', (await killed()).slice(before.length).trim(), '');
  return r;
}
// What visitors notice while something runs: seconds without the normal page, and attacks
// that reached the application, which must never happen.
async function watch(work) {
  const t = { down: 0, refused: 0, leaks: 0 }; let on = true; const slow = () => sleep(3000).then(() => 'slow');
  const eyes = (async () => {
    let last = Date.now();
    while (on) {
      const [normal, attack] = await Promise.all([Promise.race([status(SITE, '/'), slow()]), Promise.race([status(SITE, ATTACK), slow()])]);
      if (attack === 200) t.leaks += 1;
      await sleep(150);
      const now = Date.now(); if (normal !== 200) { t.down += now - last; if (normal !== 'slow') t.refused += now - last; } last = now;
    }
  })();
  const r = await work(); on = false; await eyes;
  return { ...r, down: t.down / 1000, refused: t.refused / 1000, leaks: t.leaks };
}
function noticed(title, r) { number('Pause for visitors: ' + title, r.down.toFixed(1) + ' s'); same('no attack came through meanwhile', r.leaks, 0); }

// An attack by a visitor on another machine, which part "address" makes. Tells what the log
// of the WAF says about it.
async function neighbour(address) {
  const page = 'tamu-' + (mark += 1);
  await sh(SUDO + `$S ip netns exec tamu curl -s -g -m 10 -o /dev/null -w 'answer %{http_code}\\n' -A Mozilla/5.0 -H 'Host: ${SITE}' 'http://${address}/${page}${QUERY}'`);
  const e = await until(async () => (await admin.get('/api/events?range=24h&q=' + page)).body.events[0], 10);
  return e ? e.action + ' ' + e.ip : 'not in the log';
}

const clone = (where = '') => sh(`cd && rm -rf ${folder} && ${process.env.UMASK ? 'umask ' + process.env.UMASK + ' && ' : ''}git clone -q ${SOURCE} ${where}`);

const PARTS = {
  // Compose 5 builds only with Buildx, which is a package of its own. Compose 2 needs none.
  async buildx() {
    if (parseInt(await value('docker compose version --short | tr -d v'), 10) < 5) return say('  this Compose does not need it');
    const plugin = `docker info -f '{{range .ClientInfo.Plugins}}{{if eq .Name "buildx"}}{{.Path}}{{end}}{{end}}'`;
    await sh(SUDO + `rm -f /tmp/plugins; while p="$(${plugin})"; [ -n "$p" ]; do echo "$p" | tee -a /tmp/plugins; $S mv "$p" "$p.uji" || break; done`);
    try {
      need('git clone', (await clone()).code === 0); const r = await aerish('install');
      check('without Buildx the installer says what is missing', r.code !== 0 && /Gagal: .*docker-buildx/.test(r.out), r.out.slice(-300));
      same('and changes nothing', await value(here() + ' && git status --porcelain --ignored'), '');
    } finally { await sh(SUDO + 'while read -r p; do $S mv "$p.uji" "$p"; done < /tmp/plugins'); }
    same('Buildx is back', (await sh('docker buildx version')).code, 0);
  },

  async install() {
    number('Server', await value(`. /etc/os-release; mem() { awk "/^$1/ { print int(\\$2 / 1024) }" /proc/meminfo; }; echo "$PRETTY_NAME, $(uname -m), $(nproc) CPU, $(mem MemTotal) MB RAM, $(mem SwapTotal) MB swap, $(df -Pm / | awk 'NR == 2 { print $4 }') MB free disk"`));
    number('Programs', await value(`echo "Docker $(docker version --format '{{.Server.Version}}'), Compose $(docker compose version --short), Buildx $(docker buildx version 2>/dev/null | awk '{ print $2 }' | grep . || echo none), SELinux $(getenforce 2>/dev/null || echo none), firewalld $(systemctl is-active firewalld 2>/dev/null), user $(id -un)"`));
    const disk = async () => Number(await value("df -Pm / | awk 'NR == 2 { print $3 }'"));
    need('git clone', (await clone()).code === 0);
    number('Commit', await value(here() + ' && git log -1 --format="%h %s"'));
    const before = await disk(); const r = await measured('Installation from the source', () => aerish('install', { seconds: 1800 }));
    need('./aerish install ends well', r.code === 0, r.out.slice(-600));
    number('Disk used by it', (await disk()) - before + ' MB');
    once = oneTime(r.out);
    need('it shows the address of the Console and a one-time password', once && r.out.includes('http://127.0.0.1:4000'), r.out.slice(-300));
    same('the images are made for this processor', await value(here() + ' && docker image inspect -f "{{.Architecture}}" $(docker compose config --images) | sort -u'), { x86_64: 'amd64', aarch64: 'arm64' }[await value('uname -m')]);
    same('both programs are healthy', await value(`docker ps --filter ${OURS} --format "{{.State}} {{.Status}}" | grep -c "^running .*(healthy)"`), '2');
    same('the Console listens on this server only', await value('ss -Hltn "sport = :4000" | awk \'{ print $4 }\' | sort -u'), '127.0.0.1:4000');
    same('.env can be read by its owner only', await value(here() + ' && stat -c %a .env'), '600');
    same('the clone stays clean, so "git pull" works later', await value(here() + ' && git status --porcelain'), '');
    const state = async () => (await value(here() + ' && cksum .env')) + ' ' + (await containers()); const now = await state();
    same('a second install ends well', (await aerish('install', { quiet: true })).code, 0); same('and changes nothing', await state(), now);
    const s = await aerish('status');
    check('./aerish status is content', s.code === 0 && /Mesin WAF : versi \S+, 0 situs/.test(s.out), s.out);
  },

  async console() {
    need('the Console answers', await openConsole());
    same('a wrong password is refused', (await new Console(4000).signIn('admin', 'salah-sekali')).status, 401);
    await firstSignIn(once);
    same('the one-time password works only once', (await new Console(4000).signIn('admin', once)).status, 401);
    await signIn();
    await versions(); const s = (await admin.get('/api/system')).body; const version = await value(here() + ' && cat VERSION');
    same('Console and engine show the version of the package', [s.versions.console, s.versions.engine].join(), [version, version].join());
    number('Rules', s.versions.rules);
    check('the page System reports no failure', s.checks.every((c) => c.state !== 'fail'), JSON.stringify(s.checks.filter((c) => c.state === 'fail')));
    const again = await aerish('install', { quiet: true });
    check('a later install does not show a password that no longer works', again.code === 0 && !oneTime(again.out), 'it shows the first one-time password again');
  },

  // An ordinary application on the same server, started by systemd like any other.
  async protect() {
    const app = fs.readFileSync(path.join(__dirname, 'app.py')).toString('base64');
    await sh(SUDO + `$S mkdir -p /opt/toko && echo ${app} | base64 -d | $S tee /opt/toko/app.py > /dev/null
      printf '[Unit]\\nDescription=Test application\\n[Service]\\nExecStart=/usr/bin/python3 /opt/toko/app.py 3000\\nRestart=always\\n[Install]\\nWantedBy=multi-user.target\\n' | $S tee /etc/systemd/system/toko.service > /dev/null
      $S systemctl daemon-reload; $S systemctl enable --now toko`);
    need('the application runs', await until(async () => (await value('curl -s http://127.0.0.1:3000/')).startsWith('the shop answers')));
    const t = await admin.post('/api/tools/test-origin', { scheme: 'http', host: 'host.docker.internal', port: 3000, domain: SITE });
    check('the Console reaches it at host.docker.internal', t.body && t.body.reachable, t.text);
    const self = await admin.post('/api/sites', { domain: SITE, origins: [{ scheme: 'http', host: '127.0.0.1', port: 3000 }] });
    check('127.0.0.1 is refused as its address, and the answer names the right one', self.status >= 400 && self.status < 500 && self.text.includes('host.docker.internal'), self.status + ' ' + self.text);
    site = await addSite(SITE, 'host.docker.internal', 3000);
    same('a new site only watches', site.mode, 'monitor');
    need('visitors get the application', await until(async () => (await visit(SITE, '/')).text.startsWith('the shop answers')), await status(SITE, '/'));
    same('an attack goes through in Monitor mode', await status(SITE, ATTACK), 200);
    const noted = await until(async () => (await admin.get('/api/events?range=24h&action=detected&q=products')).body.events[0]);
    check('and is recorded', noted && noted.threat && noted.path === '/products', JSON.stringify(noted));
    if (process.env.VISITOR) same('with the address of the visitor', noted && noted.ip, process.env.VISITOR);
    same('the site can be switched to Block', (await admin.patch('/api/sites/' + site.id, { mode: 'block' })).status, 200);
    need('the same attack is refused now', await until(guarded));
    const count = (await seen()).length; const page = await visit(SITE, ATTACK, { headers: { Accept: 'application/json' } });
    same('it does not reach the application', (await seen()).length, count);
    const ref = (JSON.parse(page.text) || {}).reference;
    check('its reference number is found in the Console', ref && await until(async () => (await admin.get('/api/events?range=24h&q=' + ref)).body.events.some((e) => e.request_id === ref && e.action === 'blocked')), page.text);
    const own = await admin.post('/api/sites/' + site.id + '/selftest');
    same('the protection test of the Console', own.body && own.body.passed + ' of ' + own.body.total, '18 of 18');
    await admin.patch('/api/sites/' + site.id, { dlp: { enabled: true, mode: 'redact', detectors: { nik: true } } });
    check('an ID number in a page is masked', await until(async () => (await visit(SITE, '/pelanggan')).text === 'NIK 317405********03\n', 10), (await visit(SITE, '/pelanggan')).text);
    same('an unknown name gets no page of a site', await status('lain.example', '/'), 404);
  },

  // The attack suites of tests/waf, as they are. They take any answer but 403 for a passed
  // request, so the application has to confirm that it was reached.
  async suites() {
    for (const [file, ...args] of [['effectiveness.sh'], ['run.sh', '--fail-on-falsepos'], ['semantic.sh']]) {
      const before = (await seen()).length; let out; let code = 0;
      try { out = execFileSync('bash', [path.join(__dirname, '../waf', file), '--target', 'http://127.0.0.1:' + HTTP_PORT, '--host', SITE, '--no-color', ...args], { encoding: 'utf8' }); } catch (e) { out = String(e.stdout); code = e.status; }
      say(out.split('\n').map((l) => '    | ' + l).join('\n'));
      const reached = (await seen()).length - before;
      // They count every answer but 403 as passed. So more must have reached the application than that.
      const passed = Number((/(?:Legit|Benign) passed\s*: (\d+)/.exec(out) || [])[1]);
      check('tests/waf/' + file, code === 0 && reached > passed, reached + ' requests reached the application, the suite counts ' + passed + ' as passed; ' + out.slice(-300));
      number('tests/waf/' + file, 'exit code ' + code + ', ' + (/RESULT: (.*)/.exec(out) || ['', 'no result'])[1] + ' ' + reached + ' requests reached the application');
    }
    same('no program had to start again', await value('docker inspect -f "{{.RestartCount}}" $(docker ps -aq --filter ' + OURS + ') | sort -u'), '0');
    number('Memory of the programs', (await value(`docker stats --no-stream --format '{{.Name}} {{.MemUsage}}' $(docker ps -q --filter ${OURS})`)).split('\n').map((l) => l.replace(/ \/.*/, '')).join(', '));
  },

  // Limits, bans and rules per country need the real address of a visitor in the log, not one
  // that Docker uses inside. The other machine is a network namespace.
  async address() {
    await sh(SUDO + `$S ip netns add tamu && $S ip link add uji0 type veth peer name uji1 netns tamu
      $S ip addr add 10.77.0.1/24 dev uji0; $S ip addr add fd77::1/64 dev uji0 nodad; $S ip link set uji0 up
      for c in 'link set lo up' 'link set uji1 up' 'addr add 10.77.0.2/24 dev uji1' 'addr add fd77::2/64 dev uji1 nodad'; do $S ip -n tamu $c; done`);
    same('the log shows the address of a visitor on another machine', await neighbour('10.77.0.1'), 'blocked 10.77.0.2');
    await sh(SUDO + `$S ip netns exec tamu curl -s -m 10 -o /dev/null -A Mozilla/5.0 -H 'Host: ${SITE}' http://10.77.0.1/dari-tamu`);
    same('the application gets that address too', ((await seen()).find((s) => s.path === '/dari-tamu') || {}).from, '10.77.0.2');
  },

  // An application in a container of its own, as the guide describes it.
  async container() {
    need('its container joins aerish_edge', (await sh('docker run -d --name kedai --restart unless-stopped --network aerish_edge traefik/whoami')).code === 0);
    await sh(here() + " && sed -i 's/^APP_CONTAINERS=.*/APP_CONTAINERS=kedai/' .env");
    same('./aerish start takes over APP_CONTAINERS', (await aerish('start')).code, 0);
    await enter(); await addSite('kedai.example', 'kedai', 80, { mode: 'block' });
    check('visitors get it', await until(async () => (await visit('kedai.example', '/')).text.includes('Hostname:')));
    same('attacks do not', await status('kedai.example', ATTACK), 403);
  },

  async https() {
    const d = fs.mkdtempSync(path.join(os.tmpdir(), 'cert-')); const run = (...a) => execFileSync('openssl', a, { cwd: d, stdio: 'ignore' });
    run('req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', 'ca.key', '-out', 'ca.pem', '-days', '30', '-subj', '/CN=Test CA');
    run('req', '-newkey', 'rsa:2048', '-nodes', '-keyout', 'site.key', '-out', 'site.csr', '-subj', '/CN=' + SITE);
    fs.writeFileSync(path.join(d, 'ext'), 'subjectAltName=DNS:' + SITE + '\n');
    run('x509', '-req', '-in', 'site.csr', '-CA', 'ca.pem', '-CAkey', 'ca.key', '-CAcreateserial', '-out', 'site.pem', '-days', '30', '-extfile', 'ext');
    const pem = (f) => fs.readFileSync(path.join(d, f), 'utf8'); const ca = pem('ca.pem');
    const r = await admin.post('/api/certificates/upload', { domain: SITE, cert_pem: pem('site.pem'), key_pem: pem('site.key') });
    need('an own certificate can be uploaded', r.status === 200, r.text);
    same('HTTPS can be switched on', (await admin.patch('/api/sites/' + site.id, { tls: 'custom' })).status, 200);
    const asked = () => visit(SITE, '/', { secure: true, ca }).then((v) => v.status + ' ' + (v.trusted ? 'trusted' : 'not trusted'), String);
    if (check('port 443 answers with it', await until(async () => (await asked()) === '200 trusted'), await asked())) root = ca;
    same('attacks are refused there too', await status(SITE, ATTACK, { secure: true, ca }), 403);
  },

  // ./aerish enable https, with Pebble in the place of Let's Encrypt: the same protocol and
  // the same program for certificates, but for a name that is in no public DNS.
  async acme() {
    const name = 'aman.example';
    need('Pebble runs', (await sh(here() + ` && mkdir -p uji && docker create --name pebble --network host --add-host ${name}:127.0.0.1 -e PEBBLE_VA_NOSLEEP=1 ghcr.io/letsencrypt/pebble:2.10.3 -config /config.json &&
      docker cp pebble:/test/certs/pebble.minica.pem uji/ca.pem && docker cp pebble:/test/config/pebble-config.json - | tar -xOf - | sed 's/"httpPort": [0-9]*/"httpPort": 80/' > uji/config.json &&
      chmod 755 uji && chmod 644 uji/* && docker cp uji/config.json pebble:/config.json && docker start pebble &&
      printf 'services:\\n  console:\\n    environment: { LEGO_CA_CERTIFICATES: /uji/ca.pem }\\n    volumes: ["./uji:/uji:ro"]\\n    extra_hosts: ["pebble:host-gateway", "${name}:198.51.100.7"]\\n' > docker-compose.override.yml &&
      cp .env /tmp/env && sed -i 's/^WAF_PUBLIC_IP=.*/WAF_PUBLIC_IP=198.51.100.7/' .env && echo ACME_DIRECTORY=https://pebble:14000/dir >> .env`)).code === 0);
    same('./aerish enable https', (await aerish('enable https uji@contoh.test')).code, 0);
    await enter(); const s = await addSite(name, 'host.docker.internal', 3000, { mode: 'block', tls: 'automatic' });
    const issuer = () => visit(name, '/', { secure: true }).then((v) => v.status + ' ' + v.cert.issuer.CN, String);
    check('the site gets its certificate by itself', await until(async () => /^200 Pebble/.test(await issuer()), 120, 2000), await issuer());
    same('attacks are refused there too', await status(name, ATTACK, { secure: true }), 403);
    await admin.remove('/api/sites/' + s.id);
    await sh(here() + ' && docker logs --tail 15 pebble; docker rm -f pebble; rm -rf uji docker-compose.override.yml; cat /tmp/env > .env; rm -f /tmp/env');
    same('./aerish start without it', (await aerish('start')).code, 0); await enter();
  },

  async care() {
    const before = await picture();
    const b = await watch(() => aerish('backup uji'));
    same('./aerish backup', b.code, 0); noticed('./aerish backup', b); same('visitors notice nothing of it', b.refused, 0);
    await admin.patch('/api/sites/' + site.id, { mode: 'off' });
    for (const s of await sites()) if (s.id !== site.id) await admin.remove('/api/sites/' + s.id);
    need('the settings are damaged now', await until(async () => (await status(SITE, ATTACK)) === 200) && (await picture()) !== before);
    const now = await containers();
    for (const [name, make] of [['cut short', 'head -c 2000 backups/uji/data.tar.gz'], ['with rubbish inside', 'head -c 100000 /dev/urandom | gzip']]) {
      const r = await sh(here() + ` && mkdir -p backups/rusak && { ${make}; } > backups/rusak/data.tar.gz && cp backups/uji/env backups/rusak/env && ./aerish restore backups/rusak --yes`);
      check('a backup ' + name + ' is refused', r.code !== 0); same('and the site stays as it was', (await status(SITE, '/')) + ' ' + ((await containers()) === now), '200 true');
    }
    same('./aerish restore', (await aerish('restore backups/uji --yes')).code, 0);
    need('the site is protected again', await until(guarded));
    await enter(); same('sites, modes and addresses are as before', await picture(), before);
    const p = await aerish('password admin'); const fresh = (/untuk admin: (\S+)/.exec(p.out) || [])[1];
    need('./aerish password gives a new one-time password', p.code === 0 && fresh);
    await firstSignIn(fresh); await signIn();
    await aerish('stop', { quiet: true });
    check('./aerish stop: nobody is served, and status says so', (await status(SITE, '/')) !== 200 && (await aerish('status', { quiet: true })).code === 1);
    // While it stands still: a log folder that the engine cannot write to, as after a copy by root.
    await sh(here() + ' && ' + SUDO + '$S chown 0:0 data/security-logs');
    same('./aerish start', (await aerish('start', { quiet: true })).code, 0);
    need('the site is protected again', await until(guarded)); await sleep(2000);
    const s = await aerish('status'); check('status tells that attacks are no longer written down', s.code === 1 && /CATATAN/.test(s.out), s.out);
    same('./aerish install repairs that', (await aerish('install', { quiet: true })).code, 0); await aerish('restart', { quiet: true });
    need('the site is protected again', await until(guarded)); await sleep(2000); same('status is content again', (await aerish('status')).code, 0);
    await enter();
  },

  // A second copy on the same server leaves the first installation alone. With a name of its own it
  // runs next to it, even with a backup of the first one. That backup is made in part "care".
  async second() {
    const first = folder; const backup = `"$HOME/${first}/deployment/server/backups/uji"`; const now = await containers(); folder = 'kedua';
    const alone = async (title) => same('the first installation goes on: ' + title, (await containers()) === now && await guarded(), true);
    const there = (p) => value(`curl -s -g -o /dev/null -w '%{http_code}' -m 10 -A Mozilla/5.0 -H 'Host: ${SITE}' 'http://127.0.0.1:18081${p}'`);
    const project = () => value(here() + ' && docker compose config | sed -n "s/^name: //p"');
    try {
      need('git clone', (await clone(folder)).code === 0);
      for (const c of ['install', 'upgrade', 'stop', 'uninstall', 'restore ' + backup + ' --yes']) {
        const r = await aerish(c); check('./aerish ' + c.split(' ')[0] + ' in a second copy is refused', r.code !== 0 && r.out.includes(`sudah terpasang di`) && r.out.includes(`/${first}/deployment/server.`), 'exit code ' + r.code + ', it says: ' + r.out.slice(-300));
      }
      same('and leaves nothing behind', await value(here() + ' && git status --porcelain --ignored'), ''); await alone('after the refusals');
      need('the second one gets a name and ports of its own', (await sh(here() + ` && cp .env.example .env && sed -i 's/^WAF_HTTP_PORT=.*/WAF_HTTP_PORT=18081/; s/^WAF_HTTPS_PORT=.*/WAF_HTTPS_PORT=18444/; s/^CONSOLE_PORT=.*/CONSOLE_PORT=14000/' .env && printf 'COMPOSE_PROJECT_NAME=aerish-uji\nAERISH_REGISTRY=aerish-uji\n' >> .env`)).code === 0);
      const r = await measured('A second installation next to the first', () => aerish('install', { seconds: 1800 }));
      need('./aerish install ends well', r.code === 0, r.out.slice(-600)); same('it has the name of its own', await project(), 'aerish-uji'); await alone('after the second installation');
      same('a backup of the first one can be restored in it', (await aerish('restore ' + backup + ' --yes')).code, 0);
      same('it keeps its own name', await project(), 'aerish-uji'); await alone('after the restore');
      check('both protect the site, each on its own port', await until(async () => (await there('/')) === '200' && (await there(ATTACK)) === '403', 60), (await there('/')) + ' ' + (await there(ATTACK)));
      same('./aerish uninstall removes the second one', (await aerish('uninstall')).code + ' ' + await value('docker ps -aq --filter label=com.docker.compose.project=aerish-uji | wc -l'), '0 0'); await alone('after the removal');
    } finally {
      await sh(`docker ps -aq --filter label=com.docker.compose.project=aerish-uji | xargs -r docker rm -f; docker image ls --format '{{.Repository}}:{{.Tag}}' 'aerish-uji/*' | xargs -r docker image rm`, { quiet: true });
      folder = first;
    }
  },

  async docker() {
    const t = Date.now();
    need('Docker is restarted', (await sh(SUDO + '$S systemctl restart docker', { seconds: 200 })).code === 0);
    need('after a restart of Docker the site is protected again by itself', await until(guarded, 120));
    number('Protected again after a restart of Docker', Math.round((Date.now() - t) / 1000) + ' s'); await enter();
  },

  async reboot() {
    const boot = 'cat /proc/sys/kernel/random/boot_id'; const before = await value(boot); const t = Date.now();
    await sh(SUDO + '$S systemctl reboot', { seconds: 15 });
    need('the server starts again', await until(async () => { const id = await value(boot, { seconds: 10 }); return /^[0-9a-f-]{36}$/.test(id) && id !== before; }, 240, 2000));
    need('the site is protected again by itself', await until(guarded, 240));
    number('Protected again after a reboot', Math.round((Date.now() - t) / 1000) + ' s, counted from the command');
    same('./aerish status is content', (await aerish('status')).code, 0); await enter();
  },

  async upgrade() {
    need('there is a new version', (await sh(here() + ` && echo 0.1.0-uji.1 > VERSION && sed -i 's/"X-Aerish-WAF-Engine", "coraza"/"X-Aerish-WAF-Engine", "uji"/' ../dev/coraza/handler.go && grep -q '"uji"' ../dev/coraza/handler.go`)).code === 0);
    const r = await measured('Upgrade from the source', () => watch(() => aerish('upgrade', { seconds: 1800 })));
    need('./aerish upgrade', r.code === 0, r.out.slice(-600)); noticed('an upgrade', r); check('only a short pause', r.refused <= 60, r.refused + ' s');
    check('the site is protected', await until(guarded)); await enter();
    const v = await versions(); same('the new number is shown', v.console + ' ' + v.engine, '0.1.0-uji.1 0.1.0-uji.1');
    same('and the new engine answers', (await visit(SITE, '/')).headers['x-aerish-waf-engine'], 'uji');
  },

  // Four broken versions. Each has to give way to the one that worked, and what can be known before
  // the switch must not cost the visitors anything.
  async broken() {
    const rules = '../local/waf/aerish-auth-exclusions.conf'; const engine = '../dev/coraza/main.go'; const files = ['VERSION', rules, engine];
    const cases = [
      ['with a broken rule', rules, `echo 'SecRule RUSAK "@tidakada' >> ${rules} && chmod 600 ${rules}`, 1, /menolak aturan atau situs/],
      ['whose engine does not start at all', engine, `sed -i 's/^func main() {/func main() { panic("uji")/' ${engine}`, 1, /menolak aturan atau situs/],
      ['whose engine stops before it serves', engine, `sed -i 's/^\tdefer e.close()/\tpanic("uji")/' ${engine}`, 60, /Versi baru tidak sehat/],
      ['that cannot be built', engine, `echo 'bukan Go' >> ${engine}`, 1, /syntax error/],
    ];
    await sh(here() + ' && rm -rf /tmp/good && mkdir /tmp/good && cp ' + files.join(' ') + ' /tmp/good/');
    const repair = () => sh(here() + ' && ' + files.map((f) => `cp /tmp/good/${path.basename(f)} ${f}`).join(' && '));
    const shown = async () => (await versions()).engine; const good = await shown(); need('the engine tells its version', good);
    try {
      for (const [name, file, damage, longest, reason] of cases) {
        need('there is a version ' + name, (await sh(here() + ' && ' + damage + ` && echo 0.1.0-rusak > VERSION && ! cmp /tmp/good/${path.basename(file)} ${file}`)).code === 0);
        const r = await measured('Upgrade to a version ' + name, () => watch(() => aerish('upgrade', { seconds: 1800 })));
        check('./aerish upgrade reports it, for the right reason', r.code !== 0 && reason.test(r.out), 'exit code ' + r.code + ', it says: ' + r.out.slice(-300));
        need('the site stays protected', await until(guarded, 60)); noticed('an upgrade to a version ' + name, r);
        check('without a longer pause than needed', r.refused <= longest && r.down <= Math.max(longest, 10), 'refused ' + r.refused + ' s, with slow answers ' + r.down + ' s, expected at most ' + longest);
        await enter(); same('the old number is shown', await shown(), good);
        await repair();
      }
    } finally { await repair(); }
    same('a good version can be installed afterwards', (await aerish('upgrade', { seconds: 1800 })).code, 0);
    check('the site is protected', await until(guarded)); await enter();
  },

  async charts() {
    const r = await measured('Traffic charts switched on', () => watch(() => aerish('enable traffic', { seconds: 900 })));
    need('./aerish enable traffic', r.code === 0, r.out.slice(-600)); noticed('./aerish enable traffic', r);
    await enter(); need('the site is protected', await until(guarded));
    const totals = async () => { const v = (await admin.get('/monitoring/api/stats?range=24h')).body; return v && v.totals; };
    // Rows of the requests above still arrive, and an answer is kept for 10 seconds. Begin when the
    // number stands still.
    let a = await until(totals, 90, 1000); need('the charts have data', a);
    for (let i = 0; i < 12; i += 1) { await sleep(14000); const b = await totals(); const still = b && b.requests === a.requests; a = b || a; if (still) break; }
    for (let i = 0; i < 40; i += 1) await visit(SITE, '/?halaman=' + i);
    for (let i = 0; i < 6; i += 1) await visit(SITE, ATTACK);
    await until(async () => (await totals()).requests - a.requests >= 46, 90, 1000); await sleep(14000); const b = await totals();
    same('they show exactly what was sent: 46 requests, 40 passed, 6 blocked', ['requests', 'allowed', 'blocked'].map((k) => b[k] - a[k]).join(), '46,40,6');
    same('./aerish status is content', (await aerish('status', { quiet: true })).code, 0);
    await sh('docker stop aerish-clickhouse-1', { quiet: true }); const s = await aerish('status', { quiet: true });
    check('status tells that the program for the charts stands still', s.code === 1 && /clickhouse tidak berjalan/.test(s.out), s.out);
    same('./aerish disable traffic', (await aerish('disable traffic')).code, 0);
    same('their programs are gone', await value(`docker ps -a --format '{{.Names}}' --filter ${OURS} | grep -cE 'clickhouse|dashboard'`), '0');
    check('the site is protected', await until(guarded)); await enter();
  },

  async ipv6() {
    const six = (p) => value(`curl -s -g -o /dev/null -w '%{http_code}' -m 5 -A Mozilla/5.0 -H 'Host: ${SITE}' 'http://[::1]${p}'`);
    const r = await aerish('enable ipv6'); need('./aerish enable ipv6', r.code === 0, r.out.slice(-600)); await enter();
    check('a visitor over IPv6 gets the site', await until(async () => (await six('/')) === '200'), await six('/'));
    same('an attack over IPv6 is refused', await six(ATTACK), '403');
    await PARTS.address(); // a reboot takes the other machine away
    same('the log shows the IPv6 address of a visitor on another machine', await neighbour('[fd77::1]'), 'blocked fd77::2');
    check('IPv4 still works', await until(guarded)); same('./aerish status is content', (await aerish('status')).code, 0);
    if ((await sites()).some((s) => s.domain === 'kedai.example')) check('the application in a container is still reached', await until(async () => (await visit('kedai.example', '/')).text.includes('Hostname:')));
    same('./aerish disable ipv6', (await aerish('disable ipv6')).code, 0);
    check('IPv4 still works', await until(guarded)); await enter();
  },

  async metrics() {
    const numbers = (host) => value(`curl -s -m 5 http://${host}:18081/metrics | grep -c '^aerish_build_info'`); const open = () => value('ss -Hltn "sport = :18081" | awk \'{ print $4 }\' | sort -u');
    same('the port for the numbers is closed at first', await open(), '');
    const r = await aerish('enable metrics'); need('./aerish enable metrics', r.code === 0, r.out.slice(-600)); await enter();
    same('it listens on this server only', await open(), '127.0.0.1:18081'); same('Prometheus on this server can read it', await numbers('127.0.0.1'), '1');
    same('the address of the server in its network does not answer', await numbers("$(hostname -I | awk '{ print $1 }')"), '0');
    check('the site is protected', await until(guarded)); same('./aerish status is content', (await aerish('status')).code, 0);
    same('./aerish restart keeps it', (await aerish('restart', { quiet: true })).code + ' ' + await open(), '0 127.0.0.1:18081');
    same('./aerish disable metrics', (await aerish('disable metrics')).code, 0); same('the port is closed', await open(), ''); check('the site is protected', await until(guarded)); await enter();
  },

  // ufw, the firewall of Ubuntu. Docker opens 80 and 443 past it, but a container that calls an
  // application on the server itself is a visitor like any other for ufw.
  async firewall() {
    if (!(await value('command -v ufw'))) return say('  no ufw on this server');
    await sh(SUDO + 'for p in 22 80 443; do $S ufw allow $p/tcp; done; $S ufw --force enable; $S ufw status verbose');
    need('ufw is on', /^Status: active/m.test(await value(SUDO + '$S env LC_ALL=C ufw status')));
    number('ufw on, application on the server itself: a visitor gets', String(await status(SITE, '/')));
    await sh(SUDO + '$S ufw allow from 172.16.0.0/12 to any port 3000 proto tcp');
    check('with a rule for the addresses of Docker the site works', await until(guarded, 60), await status(SITE, '/'));
    await sh(SUDO + '$S ufw --force disable');
  },

  async remove() {
    await enter(); settings = await picture();
    same('./aerish backup', (await aerish('backup pindah')).code, 0);
    same('./aerish uninstall', (await aerish('uninstall')).code, 0);
    same('no container is left', await value(`docker ps -aq --filter ${OURS} | wc -l`), '0');
    check('ports 80, 443 and 4000 are free again', !(await value('ss -Hltn "sport = :80 or sport = :443 or sport = :4000"')));
    same('the data is kept', (await sh(here() + ' && [ -f data/console/sites.json ] && [ -f .env ]')).code, 0);
    same('./aerish install on the old data', (await aerish('install')).code, 0);
    need('the site is protected again', await until(guarded, 60)); await enter(); same('everything is as before', await picture(), settings);
    await sh('docker rm -f kedai', { quiet: true });
    same('./aerish uninstall', (await aerish('uninstall', { quiet: true })).code, 0);
    same('no network is left', await value(`docker network ls -q --filter ${OURS} | wc -l`), '0');
  },

  // To another server: a new clone in another folder, and the backup of the old one.
  async move() {
    const from = '"$HOME/aerish-waf/deployment/server/backups/pindah"'; const old = password; folder = 'pindah';
    need('git clone', (await clone(folder)).code === 0);
    const early = await aerish('restore ' + from + ' --yes'); check('restore before install says what to do', early.code !== 0 && early.out.includes('install'), 'exit code ' + early.code + ', it says: ' + (early.out || 'nothing'));
    same('./aerish install', (await aerish('install', { seconds: 1800 })).code, 0);
    same('./aerish restore', (await aerish('restore ' + from + ' --yes')).code, 0);
    need('the site is protected', await until(guarded, 60)); password = old; await enter();
    same('with the old password, everything is as before', await picture(), settings);
    same('./aerish uninstall', (await aerish('uninstall', { quiet: true })).code, 0);
  },

  // A release: finished images, no compiler and no internet.
  async package() {
    folder = 'paket'; root = null; const version = await value('cat "$HOME/pindah/deployment/server/VERSION"');
    need('the package can be made', (await sh(`cd && git clone -q ${SOURCE} ${folder} && ${here()} && export CONSOLE_SECRET=${secret()} AERISH_VERSION=${version} && docker compose build -q &&
      docker save $(docker compose config --images) | gzip > images.tar.gz && sha256sum images.tar.gz > images.tar.gz.sha256 && ls -l images.tar.gz && docker image ls -q 'aerish/*' | sort -u | xargs docker image rm -f > /dev/null`, { seconds: 1800 })).code === 0);
    // The same release for the other kind of processor. Its images hold no program, only the names.
    const other = { amd64: 'arm64', arm64: 'amd64' }[await value('docker version --format "{{.Server.Arch}}"')]; const names = `aerish/console:${version} aerish/coraza-waf:${version}`;
    need('and one for ' + other, (await sh(here() + ` && mv images.tar.gz benar.tar.gz && mkdir -p /tmp/lain && echo uji > /tmp/lain/uji && printf 'FROM scratch\nCOPY uji /\n' > /tmp/lain/Dockerfile &&
      for i in ${names}; do docker build -q --platform linux/${other} -t $i /tmp/lain || exit 1; done && docker save ${names} | gzip > lain.tar.gz && [ "$(docker image inspect -f '{{.Architecture}}' ${names} | sort -u)" = ${other} ] && docker image rm ${names}`)).code === 0);
    const take = (name) => sh(here() + ` && ln -sf ${name}.tar.gz images.tar.gz && sha256sum images.tar.gz > images.tar.gz.sha256`);
    const refused = async (title) => { await take('lain'); const x = await aerish('install'); check('a package for ' + other + ' is refused ' + title, x.code !== 0 && x.out.includes('untuk prosesor ' + other), 'exit code ' + x.code + ', it says: ' + x.out.slice(-300)); await take('benar'); };
    await sh(SUDO + 'for h in registry-1.docker.io auth.docker.io proxy.golang.org dl-cdn.alpinelinux.org github.com; do echo "127.0.0.1 $h" | $S tee -a /etc/hosts > /dev/null; done');
    await refused('on a new server'); same('and nothing was started', await containers(), '');
    const r = await measured('Installation from finished images', () => aerish('install')); need('./aerish install ends well', r.code === 0, r.out.slice(-600));
    need('the Console answers', await openConsole()); await firstSignIn(oneTime(r.out)); await signIn();
    const v = await versions(); same('the number of the release is shown', v.console + ' ' + v.engine, version + ' ' + version);
    await addSite(SITE, 'host.docker.internal', 3000, { mode: 'block' }); check('the site is protected', await until(guarded));
    const now = await containers(); await refused('while the same release runs'); same('and changes nothing', await containers(), now);
    await aerish('stop', { quiet: true }); same('./aerish start still finds the right images', (await aerish('start')).code, 0); check('the site is protected', await until(guarded, 60));
    same('./aerish uninstall', (await aerish('uninstall', { quiet: true })).code, 0);
  },
};

// After a part that could not be finished: does the installation still work?
async function usable() {
  try { await aerish('start', { quiet: true }); await openConsole(); await signIn(); return !!(await until(guarded, 60)); } catch (_) { return false; }
}

(async () => {
  const wanted = process.argv.slice(2); const names = wanted.length ? wanted : Object.keys(PARTS).filter((p) => !['reboot', 'firewall'].includes(p));
  const unknown = names.find((n) => !PARTS[n]); if (unknown) { console.error('No such part: ' + unknown + '. There are: ' + Object.keys(PARTS).join(' ')); process.exit(2); }
  for (const [i, n] of names.entries()) {
    setPart(n);
    try { await PARTS[n](); } catch (e) {
      check('this part could be finished', false, e.message);
      say('\n--- what the server says');
      await sh(here() + ' && { ./aerish status; docker ps -a; docker compose logs --tail 60; } 2>&1; df -h /; free -m; ' + SUDO + '$S dmesg | tail -15', { seconds: 60 });
      if (n !== 'buildx' && (['install', 'console', 'protect', 'remove', 'move', 'package'].includes(n) || !(await usable()))) { number('Not tested', names.slice(i + 1).join(' ') || 'nothing'); break; }
    }
  }
  if (tunnel) tunnel.kill();
  process.exit(report(process.env.TITLE || 'Installation on ' + os.arch()) ? 1 : 0);
})();
