'use strict';
// ./aerish in a folder of its own with a stand-in for docker. The shell speaks Indonesian unless
// a test says otherwise (LANG).
const assert = require('node:assert/strict');
const { spawn, spawnSync } = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { after, before } = require('node:test');

const SERVER = path.join(__dirname, '../../../server');
let root; let n = 0;
before(() => { root = fs.mkdtempSync(path.join(os.tmpdir(), 'aerish-installer-')); });
after(() => fs.rmSync(root, { recursive: true, force: true }));

// Answers like docker does. BROKEN: the new version does not start, only "previous" does.
const DOCKER = `#!/bin/sh
echo "$*" >> "$LOG"
named() { sed "\\|^$1 |d" "$LOG.tags" > "$LOG.t" 2>/dev/null; [ -z "$2" ] || echo "$1 $2" >> "$LOG.t"; mv "$LOG.t" "$LOG.tags"; } # named NAME [ID]
id_of() { sed -n "s|^$1 ||p" "$LOG.tags" 2>/dev/null; }
from_env() { sed -n "s/^$1='*\\([^']*\\)'*$/\\1/p" .env | tail -1; }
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
  *"config --images") [ -f .env ] || exit 1; echo "aerish/console:local"
    case "$*" in *"--profile traffic"*) echo "clickhouse/clickhouse-server:25.8@sha256:00"; echo "aerish/dashboard:local" ;; esac ;;
  "image inspect clickhouse/"*) [ -f "$LOG.clickhouse" ] ;;
  "pull clickhouse/"*) [ -z "$NO_HUB" ] || { echo "context deadline exceeded" >&2; exit 1; }; touch "$LOG.clickhouse" ;;
  "tag "*) id="$(id_of "$2")"; named "$3" "\${id:-$2}" ;;
  "ps -aq --filter ancestor="*) grep -qsxF "\${4#ancestor=}" "$LOG.used" && echo toko1; true ;; # images that containers of others have
  "image rm "*) named "$3" ;;
  "image inspect -f {{.Id}} "*) id_of "$5" | grep . ;;
  *" port waf 18081") cat "$LOG.metrics" 2>/dev/null || exit 1 ;;
  *"ps -q waf" | *"ps -aq waf") echo waf1 ;;
  "inspect -f {{range"*) echo "AERISH_RULES_HASH=$(cat "$LOG.hash" 2>/dev/null)" ;;
  *" config -q") ! grep -q RUSAK "$COMPOSE_USED" ;;
  *" build") echo "attestations off: $BUILDX_NO_DEFAULT_ATTESTATIONS" >> "$LOG"; [ -z "$NO_BUILD" ] || exit 1
    named aerish/coraza-waf:local "sha256:\${SOURCE:-old}" ;;
  *" run --rm --no-deps -T waf --validate")
    ! grep -qs RUSAK "$AERISH_RULES_PATH"/*.conf || { echo "FAIL  toko.example: rule RUSAK"; exit 1; }; echo "OK: 1 site(s) valid" ;;
  "inspect -f {{.Config.Image}}"*) echo "aerish/coraza-waf:local" ;;
  "inspect -f {{.Image}}"*) cat "$LOG.runs" 2>/dev/null || echo sha256:old ;;
  "ps -a --filter label=com.docker.compose.project="*) cat "$LOG.elsewhere" 2>/dev/null ;;
  "image ls --no-trunc"*) printf 'aerish/console:2.0.0 sha256:dulu1\\naerish/coraza-waf:2.0.0 sha256:dulu2\\nmysql:8 sha256:lain\\n' ;;
  "load -i"*) echo "Loaded image: aerish/console:2.0.0"; echo "Loaded image: aerish/coraza-waf:2.0.0" ;;
  "image inspect -f {{.Architecture}} aerish/coraza-waf:2.0.0") echo "\${ARCH:-amd64}" ;;
  "image inspect -f {{.Architecture}}"*) echo amd64 ;;
  "image inspect"*wa-bridge*) [ -n "$WA_IMAGE" ] ;;
  "image inspect"*) [ -f "$LOG.hash" ] ;;
  *" ps -a --format {{.Service}} {{.State}}"*) cat "$LOG.parts" 2>/dev/null || printf 'waf running healthy\\nconsole running healthy\\n' ;;
  *" logs --no-log-prefix console") cat "$LOG.console" 2>/dev/null ;;
  *" down --remove-orphans") echo down > "$LOG.site" ;;
  *" rm --stop --force") rm -f "$LOG.stopping" ;;
  *" up -d"*)
    # An old container that is still being stopped looks healthy and goes away a moment later.
    [ ! -f "$LOG.stopping" ] || { echo "aerish-waf-1 Healthy"; echo down > "$LOG.site"; exit 0; }
    # One image that is missing, and Compose starts nothing at all.
    case ",\${COMPOSE_PROFILES-$(from_env COMPOSE_PROFILES)}," in *,traffic,*) [ -f "$LOG.clickhouse" ] || exit 1 ;; esac
    echo up > "$LOG.site"
    if [ -n "$HANG" ]; then echo down > "$LOG.site"; touch "$LOG.stopping"; exec sleep 30; fi
    ! grep -qs RUSAK "$AERISH_RULES_PATH"/*.conf "$COMPOSE_USED" || exit 1
    case "$*" in *ipv6.yml*) [ -z "$NO_IPV6" ] || exit 1; echo true > "$LOG.net" ;; *) echo false > "$LOG.net" ;; esac
    rm -f "$LOG.metrics"
    case "$*" in *metrics.yml*)
      [ -z "$NO_METRICS" ] || exit 1
      port="$(sed -n "s/^METRICS_PORT='*\\([0-9]*\\)'*$/\\1/p" .env | tail -1)"; echo "\${METRICS_AT:-127.0.0.1}:\${port:-18081}" > "$LOG.metrics" ;;
    esac
    echo "lang $AERISH_LANG" >> "$LOG"; echo "clickhouse files $AERISH_CLICKHOUSE_HASH" >> "$LOG"
    [ -z "$BROKEN" ] || grep -q "^AERISH_VERSION='previous'" .env || exit 1
    id="$(id_of "aerish/coraza-waf:$(from_env AERISH_VERSION)")"; [ -z "$id" ] || echo "$id" > "$LOG.runs"
    echo "$AERISH_RULES_HASH" > "$LOG.hash" ;;
  *" exec -T console node -e "*)
    [ -n "$REAL" ] || { echo "versi x, 0 situs"; exit 0; }
    shift 5; cd "$REAL" && exec node "$@" ;;
  *" exec "*) echo "versi x, 0 situs" ;;
  run*" -tzf -") exec tar -tzf - ;;
  run*site-revisions.json*) # In the folder of the program (OLD_CONSOLE), with the data in DATA.
    [ -n "$OLD_CONSOLE" ] || exit "\${HISTORY_FAILS:-0}"
    echo "history $(sed -n "s/^AERISH_VERSION='\\(.*\\)'/\\1/p" .env)" >> "$LOG"
    for script; do :; done; cd "$OLD_CONSOLE" && exec sh -c "$(printf '%s' "$script" | sed "s|/d/|$DATA/|g")" ;;
  run*before-restore*)
    [ -n "$REAL" ] || exit 0
    T="$(printf '%s\\n' "$@" | sed -n 's/^T=//p')"; for script; do :; done; export T
    exec sh -c "$NO_SPACE$(printf '%s' "$script" | sed "s|cd /d;|cd $DATA;|")" ;;
  run*tar*) # $LOG.vanishing: that many times a file goes away while it is read.
    v="$(cat "$LOG.vanishing" 2>/dev/null || echo 0)"; [ "$v" -eq 0 ] || { echo $((v - 1)) > "$LOG.vanishing"; printf rusak; echo "tar: x.tmp: No such file or directory" >&2; exit 1; }
    printf x | gzip ;;
esac
`;
// ss and lsof: ports of other programs are the lines of $LOG.ports, whatever runs on this computer.
const PORTS = `#!/bin/sh
for p in $(cat "$LOG.ports" 2>/dev/null); do case "$* " in *":$p "*) echo LISTEN ;; esac; done
`;
function setup({ whatsapp = true, version } = {}) {
  const base = path.join(root, String(n += 1)); const dir = path.join(base, 'server'); const bin = path.join(base, 'bin');
  fs.mkdirSync(dir, { recursive: true }); fs.mkdirSync(bin); fs.mkdirSync(path.join(base, 'local/waf'), { recursive: true });
  for (const f of ['aerish', '.env.example', 'pesan', ...fs.readdirSync(SERVER).filter((x) => /^docker-compose.*\.yml$/.test(x))]) fs.cpSync(path.join(SERVER, f), path.join(dir, f), { recursive: true });
  if (whatsapp) { fs.mkdirSync(path.join(base, 'local/wa-bridge')); fs.writeFileSync(path.join(base, 'local/wa-bridge/Dockerfile'), 'FROM scratch\n'); }
  fs.writeFileSync(path.join(base, 'local/waf/aerish.conf'), '# aturan 1\n');
  for (const [f, text] of [['docker', DOCKER], ['ss', PORTS], ['lsof', PORTS]]) fs.writeFileSync(path.join(bin, f), text, { mode: 0o755 });
  const release = (v) => fs.writeFileSync(path.join(dir, 'VERSION'), v);
  if (version !== undefined) release(version);
  const log = path.join(base, 'docker.log'); fs.writeFileSync(log, '');
  return {
    dir, release,
    rules: (text) => fs.writeFileSync(path.join(base, 'local/waf/aerish.conf'), text),
    kept: (name, file = 'waf/aerish.conf') => fs.readFileSync(path.join(dir, 'backups/.program', name, file), 'utf8'),
    append: (file, text) => fs.appendFileSync(path.join(dir, file), text),
    run: (args, env) => spawnSync('bash', [path.join(dir, 'aerish'), ...args], { encoding: 'utf8', input: (env || {}).INPUT || '', env: { PATH: bin + ':' + process.env.PATH, HOME: base, LOG: log, LANG: 'id_ID.UTF-8', ...env } }),
    site: () => fs.readFileSync(log + '.site', 'utf8').trim(),
    // Starts an upgrade and ends it with a signal while the new containers are being started.
    async cutOff(signal, alone) {
      const c = spawn('bash', [path.join(dir, 'aerish'), 'upgrade'], { detached: true, stdio: 'ignore', env: { PATH: bin + ':' + process.env.PATH, HOME: base, LOG: log, LANG: 'id_ID.UTF-8', HANG: '1' } });
      const gone = new Promise((done) => c.on('exit', done));
      for (let i = 0; i < 400 && !fs.existsSync(log + '.stopping'); i += 1) await new Promise((done) => setTimeout(done, 50));
      assert.ok(fs.existsSync(log + '.stopping'), 'the switch began');
      process.kill(alone ? c.pid : -c.pid, signal);
      if (alone) { await gone; try { process.kill(-c.pid, 'SIGKILL'); } catch (_) { /* all gone */ } } else await gone;
    },
    env: (k) => { const m = new RegExp('^' + k + "='?([^'\\n]*)'?$", 'm').exec(fs.readFileSync(path.join(dir, '.env'), 'utf8')); return m ? m[1] : undefined; },
    calls: () => fs.readFileSync(log, 'utf8'),
    // What docker answers from now on: the lines of "ps", the log of the Console. "ports": those that are taken.
    answer: (what, text) => fs.writeFileSync(log + '.' + what, text),
    has: (what) => fs.readFileSync(log + '.' + what, 'utf8'),
    file: (name, text) => { const f = path.join(base, name); fs.mkdirSync(path.dirname(f), { recursive: true }); if (text !== undefined) fs.writeFileSync(f, text); return f; },
  };
}
const passed = (r) => assert.equal(r.status, 0, r.stdout + r.stderr);

module.exports = { SERVER, passed, setup };
