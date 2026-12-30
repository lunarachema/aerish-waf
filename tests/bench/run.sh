#!/usr/bin/env bash
# How much the engine costs: requests per second and core, added delay and memory, for a
# page, a form, JSON and an upload, without inspection (mode off) and with it (block).
#
#   tests/bench/run.sh                                 about 80 seconds
#   GOMAXPROCS=1 DURATION=5s tests/bench/run.sh        cores of the engine, length of each measurement
#   POLICY=strict REPORT=file.md tests/bench/run.sh    another policy; also write the table to a file
#   ONLY=JSON tests/bench/run.sh                       only the requests whose name begins so
#   SITES="1 500 5000" tests/bench/run.sh              start, memory and changes with many sites instead
#   tests/bench/run.sh --against URL [--host NAME] [--pid PID,PID] [--name nginx]
#
# --against measures another proxy with the same requests. Let it forward to
# 127.0.0.1:18799, where this script starts the application, and accept bodies of 2 MB. With
# --pid (all its processes) the processor time and the memory are measured, too.
#
# The numbers depend on the machine and are worth something only when nothing else runs on
# it. LOAD_PROCS limits the cores of the application and of the program that sends.
# Ports 18790 to 18799 (change with BASE_PORT). WAF_BIN uses a finished engine.
set -euo pipefail
cd "$(dirname "$0")/../.."
ROOT="$PWD"; P="${BASE_PORT:-18790}"; T="$(mktemp -d)"
before="$(cat /proc/loadavg 2>/dev/null || sysctl -n vm.loadavg)" # building changes it
against=""; host=bench.test; pid=""; name=other
while [ $# -gt 0 ]; do
  case "$1" in
    --against) against="$2"; shift 2 ;;
    --host) host="$2"; shift 2 ;;
    --pid) pid="$2"; shift 2 ;;
    --name) name="$2"; shift 2 ;;
    -h|--help) sed -n '2,18p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
done
pids=()
cleanup() { for p in ${pids[@]+"${pids[@]}"}; do kill "$p" 2>/dev/null || true; done; wait 2>/dev/null || true; rm -rf -- "${T:?}"; }
trap cleanup EXIT

first="$P"; [ -z "$against" ] || first="$((P + 9))"
for port in $(seq "$first" "$((P + 9))"); do
  if (exec 3<> "/dev/tcp/127.0.0.1/$port") 2>/dev/null; then echo "port $port is in use, choose others with BASE_PORT" >&2; exit 2; fi
done
# GOMAXPROCS is meant for the engine only.
procs="${GOMAXPROCS:-2}"; unset GOMAXPROCS

go build -o "$T/load" tests/bench/load.go tests/bench/capacity.go
go build -o "$T/origin" tests/engine/origin.go
limit=(); [ -z "${LOAD_PROCS:-}" ] || limit=("GOMAXPROCS=$LOAD_PROCS")
env ${limit[@]+"${limit[@]}"} "$T/origin" "127.0.0.1:$((P + 9))" /dev/null & pids+=($!)
for _ in $(seq 1 40); do curl -fsS -o /dev/null "http://127.0.0.1:$((P + 9))/" 2>/dev/null && break; sleep 0.25; done

changed=""; [ -z "$(git status --porcelain -- deployment/dev/coraza deployment/local/waf 2>/dev/null)" ] || changed=" with changes that are not committed"
about="- $(date -u +%Y-%m-%d), commit $(git rev-parse --short HEAD 2>/dev/null || echo unknown)$changed, $(go version | cut -d' ' -f3)"
args=()
if [ -n "$against" ]; then
  about="$about"$'\n'"- Measured: $name at $against"
  args+=(-target "$name=$against${pid:+,$pid}")
else
  policy="${POLICY:-standard}"
  if [ -n "${WAF_BIN:-}" ]; then cp "$WAF_BIN" "$T/waf"; else (cd deployment/dev/coraza && go build -o "$T/waf" .); fi
  about="$about"$'\n'"- Aerish WAF, policy $policy, GOMAXPROCS=$procs, OWASP CRS $(sed -n 's/^# OWASP CRS ver\.//p' deployment/dev/coraza/crs/rules/@owasp_crs/REQUEST-901-INITIALIZATION.conf | head -1)"
  export AERISH_RULES_DIR="$ROOT/deployment/local/waf"
fi
if [ -z "$against" ] && [ -n "${SITES:-}" ]; then
  mkdir "$T/sites"
  args+=(-sites "$SITES" -engine "$T/waf" -folder "$T/sites" -policy "$policy" -port "$P" -procs "$procs")
elif [ -z "$against" ]; then
  # One process for each mode, so that their memory can be told apart. The other one is idle.
  port="$P"
  for mode in off block; do
    d="$T/$mode"; mkdir -p "$d"/{data,certs,modsec,acme,logs}
    cat > "$d/data/sites.json" <<JSON
[{"id":"s1","domain":"$host","mode":"$mode","policy":"$policy",
  "origins":[{"scheme":"http","host":"127.0.0.1","port":"$((P + 9))","addr":"127.0.0.1:$((P + 9))"}]}]
JSON
    env GOMAXPROCS="$procs" SITES_JSON="$d/data/sites.json" CERTS_DIR="$d/certs" MODSEC_DIR="$d/modsec" ACME_WEBROOT="$d/acme" \
      SECURITY_LOG_DIR="$d/logs" DRAIN_SECONDS=0 PORT="$port" TLS_PORT="$((port + 1))" HEALTH_PORT="$((port + 2))" "$T/waf" > "$d/waf.log" 2>&1 & pids+=($!)
    args+=(-target "$mode=http://127.0.0.1:$port,$!")
    for _ in $(seq 1 240); do curl -fsS -o /dev/null "http://127.0.0.1:$((port + 2))/healthz" 2>/dev/null && break; sleep 0.25; done
    curl -fsS -o /dev/null "http://127.0.0.1:$((port + 2))/healthz" || { tail -30 "$d/waf.log"; exit 1; }
    port="$((port + 3))"
  done
fi
[ -z "${ONLY:-}" ] || args+=(-only "$ONLY")
[ -z "${REPORT:-}" ] || args+=(-report "$REPORT")
rc=0
env ${limit[@]+"${limit[@]}"} "$T/load" -direct "http://127.0.0.1:$((P + 9))" -host "$host" -time "${DURATION:-3s}" \
  -before "$before" -about "$about"$'\n' "${args[@]}" || rc=$?
exit "$rc"
