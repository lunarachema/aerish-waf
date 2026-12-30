#!/usr/bin/env bash
# The official regression tests of OWASP CRS against the real engine, with the policies
# strict and standard. Needs only Go; nothing is fetched (the tests are in cases.jsonl.gz).
#
#   tests/crs/run.sh                     compare; fails when a result is new (known.txt)
#   ONLY=942100-3 tests/crs/run.sh       show one test, or all of one rule (ONLY=942100)
#   UNCHANGED=1 tests/crs/run.sh         also compare with CRS without the changes of Aerish
#   PROPOSE=1 tests/crs/run.sh           also print the lines for known.txt (best with UNCHANGED=1)
#   REPORT=file.md tests/crs/run.sh      also write the tables to a file
#
# Ports 18690 to 18699 (change with BASE_PORT). WAF_BIN uses a finished engine.
# Exit code: 0 as expected, 1 other results, 2 it could not run.
set -euo pipefail
cd "$(dirname "$0")/../.."
ROOT="$PWD"; P="${BASE_PORT:-18690}"; T="$(mktemp -d)"
pids=()
cleanup() { for p in ${pids[@]+"${pids[@]}"}; do kill "$p" 2>/dev/null || true; done; wait 2>/dev/null || true; rm -rf -- "${T:?}"; }
trap cleanup EXIT

for port in $(seq "$P" "$((P + 9))"); do
  if (exec 3<> "/dev/tcp/127.0.0.1/$port") 2>/dev/null; then echo "port $port is in use, choose others with BASE_PORT" >&2; exit 2; fi
done
if [ -n "${WAF_BIN:-}" ]; then cp "$WAF_BIN" "$T/waf"; else (cd deployment/dev/coraza && go build -o "$T/waf" .) || exit 2; fi
go build -o "$T/send" tests/crs/send.go || exit 2

# One engine for each policy, with one site for every name: many tests have a Host of their
# own, and some have none that is valid.
engine() { # engine <policy> <first port>
  local d="$T/$1"
  mkdir -p "$d"/{data,certs,modsec,acme,logs}
  echo '[]' > "$d/data/sites.json"
  cat > "$d/data/ingress.json" <<JSON
[{"domain":"*","mode":"block","policy":"$1",
  "origins":[{"scheme":"http","host":"127.0.0.1","port":"$((P + 9))","addr":"127.0.0.1:$((P + 9))"}]}]
JSON
  env SITES_JSON="$d/data/sites.json" INGRESS_SITES_JSON="$d/data/ingress.json" CERTS_DIR="$d/certs" MODSEC_DIR="$d/modsec" \
    ACME_WEBROOT="$d/acme" AERISH_RULES_DIR="$ROOT/deployment/local/waf" SECURITY_LOG_DIR="$d/logs" DRAIN_SECONDS=0 \
    HTTP2_CLEARTEXT=off PORT="$2" TLS_PORT="$(($2 + 1))" HEALTH_PORT="$(($2 + 2))" "$T/waf" > "$d/waf.log" 2>&1 & pids+=($!)
}
engine strict "$P"
engine standard "$((P + 3))"
for port in "$((P + 2))" "$((P + 5))"; do
  for _ in $(seq 1 240); do curl -fsS -o /dev/null "http://127.0.0.1:$port/healthz" 2>/dev/null && break; sleep 0.25; done
  curl -fsS -o /dev/null "http://127.0.0.1:$port/healthz" || { tail -30 "$T"/*/waf.log; exit 2; }
done

args=()
if [ -n "${UNCHANGED:-}" ]; then
  # Built as a package of the engine, without a file there: the same Coraza, the same rules.
  echo "{\"Replace\":{\"$ROOT/deployment/dev/coraza/unchanged/main.go\":\"$ROOT/tests/crs/unchanged.go\"}}" > "$T/overlay.json"
  (cd deployment/dev/coraza && go build -overlay "$T/overlay.json" -o "$T/unchanged" ./unchanged) || exit 2
  "$T/unchanged" "127.0.0.1:$((P + 6)),3,3" "127.0.0.1:$((P + 7)),2,5" > "$T/unchanged.log" 2>&1 & pids+=($!)
  for port in "$((P + 6))" "$((P + 7))"; do
    for _ in $(seq 1 240); do curl -fsS -o /dev/null -A test -H 'Accept: */*' "http://localhost:$port/" 2>/dev/null && break; sleep 0.25; done
  done
  args+=(-unchanged "strict,127.0.0.1:$((P + 6))" -unchanged "standard,127.0.0.1:$((P + 7))")
fi
args+=(-origin "127.0.0.1:$((P + 9))" -site "strict,3,127.0.0.1:$P,$T/strict/logs" -site "standard,2,127.0.0.1:$((P + 3)),$T/standard/logs")
[ -z "${ONLY:-}" ] || args+=(-only "$ONLY")
[ -z "${PROPOSE:-}" ] || args+=(-propose)
[ -z "${REPORT:-}" ] || args+=(-report "$REPORT")
rc=0
"$T/send" "${args[@]}" || rc=$?
if [ "$rc" != 0 ]; then echo "--- engine log"; tail -5 "$T"/*/waf.log; fi
exit "$rc"
