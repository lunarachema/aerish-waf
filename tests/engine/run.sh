#!/usr/bin/env bash
# Builds the real WAF engine, puts it in front of a small application and sends the
# attacks and the ordinary requests of tests/waf/run.sh through it. No Docker needed.
# Every attack must be blocked and every ordinary request must pass.
#
#   tests/engine/run.sh            uses ports 18590-18594 (change with BASE_PORT)
set -euo pipefail
cd "$(dirname "$0")/../.."
ROOT="$PWD"; P="${BASE_PORT:-18590}"; T="$(mktemp -d)"
pids=()
cleanup() { for p in ${pids[@]+"${pids[@]}"}; do kill "$p" 2>/dev/null || true; done; wait 2>/dev/null || true; rm -rf -- "${T:?}"; }
trap cleanup EXIT

if [ -n "${WAF_BIN:-}" ]; then cp "$WAF_BIN" "$T/waf"; else (cd deployment/dev/coraza && go build -o "$T/waf" .); fi
go build -o "$T/origin" tests/engine/origin.go
mkdir -p "$T"/{data,certs,modsec,acme,logs}
cat > "$T/data/sites.json" <<JSON
[{"id":"s1","domain":"test.example","mode":"block","policy":"standard",
  "origins":[{"scheme":"http","host":"127.0.0.1","port":"$((P + 4))","addr":"127.0.0.1:$((P + 4))"}]}]
JSON

mkdir "$T/certs/test.example"; openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj /CN=test.example -addext subjectAltName=DNS:test.example \
  -keyout "$T/certs/test.example/privkey.pem" -out "$T/certs/test.example/fullchain.pem" 2>/dev/null
"$T/origin" "127.0.0.1:$((P + 4))" "$T/received" & pids+=($!)
env SITES_JSON="$T/data/sites.json" CERTS_DIR="$T/certs" MODSEC_DIR="$T/modsec" ACME_WEBROOT="$T/acme" \
  AERISH_RULES_DIR="$ROOT/deployment/local/waf" SECURITY_LOG_DIR="$T/logs" DRAIN_SECONDS=0 \
  PORT="$P" TLS_PORT="$((P + 1))" HEALTH_PORT="$((P + 3))" "$T/waf" > "$T/waf.log" 2>&1 & pids+=($!)
for _ in $(seq 1 120); do curl -fsS -o /dev/null "http://127.0.0.1:$((P + 3))/healthz" 2>/dev/null && break; sleep 0.25; done
curl -fsS "http://127.0.0.1:$((P + 3))/healthz" || { tail -30 "$T/waf.log"; exit 1; }

# The application must answer through the WAF, or "blocked" below would mean nothing.
grep -q 'origin answered GET /hello' <<<"$(curl -fsS -H 'Host: test.example' "http://127.0.0.1:$P/hello")" || { echo "FAIL: the application is not reached"; tail -30 "$T/waf.log"; exit 1; }

# Contradicting lengths (request smuggling). The engine may refuse the request, or send it
# on with ONE length, but never both. What follows on the connection is a request of its own
# and must be checked like any other.
: > "$T/received"
exec 3<>"/dev/tcp/127.0.0.1/$P"
printf 'POST /smuggle HTTP/1.1\r\nHost: test.example\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\nGET /hidden?q=%%27%%20UNION%%20SELECT%%201--%%20 HTTP/1.1\r\nHost: test.example\r\nConnection: close\r\n\r\n' >&3
# The guard starts while no trap is set: a subshell killed right after its start still has the
# trap of this script, ran `cleanup` itself, and took the engine and the folder away.
trap - EXIT; (sleep 5; kill $$ 2>/dev/null) & guard=$!; trap cleanup EXIT
cat <&3 > "$T/smuggle" || true
exec 3>&-; kill "$guard" 2>/dev/null || true
if grep -qi '^content-length: 4' "$T/received" && grep -qi '^transfer-encoding' "$T/received"; then echo "FAIL: both lengths reached the application"; exit 1; fi
if grep -q '/hidden' "$T/received"; then echo "FAIL: the hidden request reached the application"; exit 1; fi
grep -qE '^HTTP/1.1 (400|403)' "$T/smuggle" || { echo "FAIL: the hidden request was not blocked"; cat "$T/smuggle"; exit 1; }

rc=0
bash tests/waf/run.sh --target "http://127.0.0.1:$P" --host test.example --fail-on-falsepos --no-color || rc=$?
if [ "$rc" != 0 ]; then echo "--- engine log"; tail -30 "$T/waf.log"; exit "$rc"; fi

# The same over https, with the address and the name apart: a short suite is enough here.
bash tests/waf/semantic.sh --target "https://127.0.0.1:$((P + 1))" --host test.example --no-color > "$T/https" || { echo "FAIL: over https"; tail -20 "$T/https"; exit 1; }

# The blocked requests must be in the security log, without the attack itself.
cat "$T"/logs/blocked-*.jsonl > "$T/blocked" 2>/dev/null || { echo "FAIL: no security log"; exit 1; }
[ "$(wc -l < "$T/blocked")" -ge 10 ] || { echo "FAIL: blocked requests are missing in the security log"; exit 1; }
if grep -qiE 'union.{0,3}select|<script' "$T/blocked"; then echo "FAIL: the security log contains request contents"; exit 1; fi
echo "engine test ok: $(wc -l < "$T/blocked" | tr -d ' ') blocked requests in the security log"
