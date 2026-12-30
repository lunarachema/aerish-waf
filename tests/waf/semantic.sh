#!/usr/bin/env bash
# ============================================================================
# Aerish WAF - Semantic Detection Layer test suite
# ----------------------------------------------------------------------------
# Verifies the libinjection-backed semantic layer
# (deployment/local/waf/aerish-semantic-include.conf, rule ids 10100–10199):
#
#   * POSITIVE cases - unambiguous SQLi / XSS that @detectSQLi / @detectXSS
#     recognize by STRUCTURE. These MUST be BLOCKED (HTTP 403), including an
#     obfuscated SQLi that a naive regex might miss but libinjection catches,
#     plus one POST-body SQLi and one POST-body XSS.
#   * NEGATIVE cases - benign traffic that merely *looks* spicy (prose that
#     contains the word "select", normal names, a plain JSON POST). These MUST
#     PASS (any non-403) - they guard against false positives.
#
# Zero-dependency (bash + curl only). Sends requests ONLY; never mutates stack
# state. Exits non-zero if any assertion fails.
#
# Usage:
#   tests/waf/semantic.sh
#   TARGET=http://localhost:8080 tests/waf/semantic.sh
#   tests/waf/semantic.sh --target http://localhost:18080 --host api.aerish.test
#
# Env / flags:
#   TARGET        (env)  base URL of the WAF   (default http://localhost:8080)
#   HOST_HEADER   (env)  optional Host: header (e.g. api.aerish.test)
#   TIMEOUT       (env)  per-request curl timeout seconds (default 10)
#   --target URL         same as TARGET
#   --host  HOST         same as HOST_HEADER
#   --timeout SECONDS    same as TIMEOUT
#   --no-color           disable ANSI colors (also auto-off when not a TTY)
#   -h | --help          show help
#
# Exit codes:
#   0  all assertions held (attacks blocked, benign passed)
#   1  at least one assertion failed (a semantic attack leaked, or a benign
#      request was blocked as a false positive)
#   3  usage / preflight error (WAF unreachable, bad args)
# ============================================================================
set -u

# ---------------------------------------------------------------------------
# Defaults & argument parsing
# ---------------------------------------------------------------------------
TARGET="${TARGET:-http://localhost:8080}"
HOST_HEADER="${HOST_HEADER:-}"
TIMEOUT="${TIMEOUT:-10}"
USE_COLOR="auto"

usage() {
  sed -n '2,40p' "$0" | sed 's/^# \{0,1\}//'
  exit "${1:-0}"
}

while [ $# -gt 0 ]; do
  case "$1" in
    --target)     TARGET="$2"; shift 2 ;;
    --target=*)   TARGET="${1#*=}"; shift ;;
    --host)       HOST_HEADER="$2"; shift 2 ;;
    --host=*)     HOST_HEADER="${1#*=}"; shift ;;
    --timeout)    TIMEOUT="$2"; shift 2 ;;
    --timeout=*)  TIMEOUT="${1#*=}"; shift ;;
    --no-color)   USE_COLOR="off"; shift ;;
    -h|--help)    usage 0 ;;
    *) echo "unknown argument: $1" >&2; usage 3 ;;
  esac
done

# strip a trailing slash so we build clean URLs
TARGET="${TARGET%/}"

# ---------------------------------------------------------------------------
# Colors (auto-off when not a TTY or --no-color)
# ---------------------------------------------------------------------------
if [ "$USE_COLOR" = "off" ] || { [ "$USE_COLOR" = "auto" ] && [ ! -t 1 ]; }; then
  RED=""; GRN=""; YEL=""; CYN=""; BLD=""; DIM=""; RST=""
else
  RED=$'\033[31m'; GRN=$'\033[32m'; YEL=$'\033[33m'; CYN=$'\033[36m'
  BLD=$'\033[1m'; DIM=$'\033[2m'; RST=$'\033[0m'
fi

hr()  { printf '%s\n' "${CYN}------------------------------------------------------------------${RST}"; }
bar() { printf '%s\n' "${BLD}${CYN}==================================================================${RST}"; }

# ---------------------------------------------------------------------------
# Shared curl invocation -> echoes the HTTP status code.
# Common flags: silent, discard body, follow-no-redirect, host header (opt).
# ---------------------------------------------------------------------------
COMMON_CURL=(-s -o /dev/null -w '%{http_code}' --max-time "$TIMEOUT")
[ -n "$HOST_HEADER" ] && COMMON_CURL+=(-H "Host: ${HOST_HEADER}")
# Over https the WAF needs the name in the handshake already, a header comes too late. -k: a test
# site may have a certificate of its own.
SENT_TO="$TARGET"
case "$HOST_HEADER $TARGET" in " "*) ;; *" https://"*)
  at="${TARGET#https://}"; at="${at%%/*}"; case "$at" in *"]") at="$at:443" ;; *:*) ;; *) at="$at:443" ;; esac
  COMMON_CURL+=(-k --connect-to "::$at"); TARGET="https://$HOST_HEADER" ;;
esac

http_raw() { curl "${COMMON_CURL[@]}" "$@" 2>/dev/null; }

# ---------------------------------------------------------------------------
# Preflight: is the WAF reachable at all?
# ---------------------------------------------------------------------------
bar
printf '%s\n' "${BLD}${CYN}  Aerish WAF - semantic detection layer tests${RST}"
bar
printf '  %-14s %s\n' "Target:"   "$SENT_TO"
printf '  %-14s %s\n' "Host hdr:" "${HOST_HEADER:-<none>}"
echo ""

preflight="$(http_raw "${TARGET}/")"
if [ "$preflight" = "000" ]; then
  echo "${RED}  x Cannot reach the WAF at ${SENT_TO}${RST}"
  echo "    Is the stack up? (deployment/local: docker compose up -d; wait for healthy)"
  echo "    Override the target with:  TARGET=http://host:port tests/waf/semantic.sh"
  exit 3
fi
echo "${DIM}  preflight GET / -> HTTP ${preflight}${RST}"
echo ""

# ---------------------------------------------------------------------------
# Counters
# ---------------------------------------------------------------------------
att_total=0; att_blocked=0; att_leaked=0
leg_total=0; leg_passed=0; leg_blocked=0
FP_LIST=""

# ---------------------------------------------------------------------------
# Result helpers
#
# attack <label> <curl-args...>  - PASS iff HTTP 403 (blocked). Else LEAK.
# legit  <label> <curl-args...>  - PASS iff NOT 403. A 403 is a FALSE POSITIVE.
# ---------------------------------------------------------------------------
attack() {
  local label="$1"; shift
  local code; code="$(http_raw "$@")"
  att_total=$((att_total + 1))
  if [ "$code" = "403" ]; then
    att_blocked=$((att_blocked + 1))
    printf "  ${GRN}%-9s${RST} %-34s -> ${GRN}%s${RST}\n" "BLOCKED" "$label" "$code"
  else
    att_leaked=$((att_leaked + 1))
    printf "  ${RED}%-9s${RST} %-34s -> ${RED}%s${RST}  ${YEL}(LEAK: expected 403)${RST}\n" "LEAK" "$label" "$code"
  fi
}

legit() {
  local label="$1"; shift
  local code; code="$(http_raw "$@")"
  leg_total=$((leg_total + 1))
  if [ "$code" = "403" ]; then
    leg_blocked=$((leg_blocked + 1))
    FP_LIST="${FP_LIST}    - ${label} (HTTP 403)"$'\n'
    printf "  ${RED}%-9s${RST} %-34s -> ${RED}%s${RST}  ${YEL}(FALSE POSITIVE)${RST}\n" "BLOCKED" "$label" "$code"
  elif [ "$code" = "000" ]; then
    leg_blocked=$((leg_blocked + 1))
    FP_LIST="${FP_LIST}    - ${label} (transport error 000)"$'\n'
    printf "  ${RED}%-9s${RST} %-34s -> ${RED}%s${RST}  ${YEL}(no response)${RST}\n" "ERROR" "$label" "$code"
  else
    leg_passed=$((leg_passed + 1))
    local note=""
    case "$code" in
      200) note="" ;;
      404) note=" ${DIM}(origin 404, not WAF)${RST}" ;;
      *)   note=" ${DIM}(passed WAF, origin ${code})${RST}" ;;
    esac
    printf "  ${GRN}%-9s${RST} %-34s -> ${GRN}%s${RST}%b\n" "PASS" "$label" "$code" "$note"
  fi
}

# ===========================================================================
# PART A - SEMANTIC ATTACKS  (expect 403 / BLOCKED)
# libinjection recognizes these as real SQL / HTML-JS structures.
# All values are URL-encoded so curl sends them verbatim.
# ===========================================================================
echo "${BLD}A) Semantic attacks${RST} ${DIM}(libinjection should block; expect 403)${RST}"
hr

# ---- SQL injection (@detectSQLi) ------------------------------------------
# Classic tautology:  ?id=1' OR '1'='1
attack "SQLi: 1' OR '1'='1"        "${TARGET}/item?id=1%27%20OR%20%271%27%3D%271"
# UNION SELECT exfiltration
attack "SQLi: UNION SELECT"        "${TARGET}/products?id=1%20UNION%20SELECT%20username%2Cpassword%20FROM%20users"
# Boolean-based blind
attack "SQLi: boolean 1=1--"       "${TARGET}/login?user=admin%27%20OR%201%3D1--%20-"
# Obfuscated: inline /**/ comments + mixed case that libinjection normalizes
# but a naive keyword regex ("UNION SELECT" with a space) can miss.
attack "SQLi: /**/ obfuscated"     "${TARGET}/p?id=1%2F%2A%2A%2FuNiOn%2F%2A%2A%2FsElEcT%2F%2A%2A%2F1%2C2%2C3"

# ---- Cross-site scripting (@detectXSS) ------------------------------------
# Reflected <script>
attack "XSS: <script>alert(1)</script>" "${TARGET}/search?q=%3Cscript%3Ealert%281%29%3C%2Fscript%3E"
# Attribute breakout out of a value
attack "XSS: attribute breakout"   "${TARGET}/c?x=%22%3E%3Cscript%3Ealert%281%29%3C%2Fscript%3E"
# Event-handler on an <img>
attack "XSS: <img onerror>"        "${TARGET}/c?x=%3Cimg%20src%3Dx%20onerror%3Dalert%281%29%3E"

# ---- POST body cases (require phase:2 body inspection) --------------------
# POST body SQLi (form-urlencoded so it parses into ARGS)
attack "SQLi: POST body form"      -X POST \
                                   -H "Content-Type: application/x-www-form-urlencoded" \
                                   --data "id=1' OR '1'='1" \
                                   "${TARGET}/login"
# POST body XSS (JSON so it parses into ARGS leaves)
attack "XSS: POST body JSON"       -X POST \
                                   -H "Content-Type: application/json" \
                                   --data '{"comment":"<script>alert(document.cookie)</script>"}' \
                                   "${TARGET}/api/comments"

echo ""

# ===========================================================================
# PART B - BENIGN TRAFFIC  (expect NOT 403 / PASS)
# These look spicy but do NOT parse as injectable code. Guards false positives.
# ===========================================================================
echo "${BLD}B) Benign traffic${RST} ${DIM}(should reach origin; PASS = not 403)${RST}"
hr

# Clearly benign multi-arg query (no quotes/keywords/tags)
legit "Benign: name & city"        "${TARGET}/users?name=John&city=Bandung"
# Ordinary search string
legit "Benign: search phrase"      "${TARGET}/search?q=best%20coffee%20in%20town"
# Prose that contains the literal word "select" (NOT SQL structure)
legit "Benign: prose 'select'"     "${TARGET}/search?q=please%20select%20your%20city"
# NOTE: "join the union and order by friday" is DELIBERATELY NOT asserted here.
# The Aerish semantic layer (libinjection) correctly PASSES it (no SQL structure),
# but on a CRS-enabled site OWASP CRS's regex rule 942380 independently flags the
# "union … order by" keywords and returns 403 (a classic CRS false positive that
# the semantic layer is designed to avoid). Asserting it would test CRS, not this
# layer. To see the semantic layer's low-FP behavior in isolation, disable the
# SQLi CRS category for the test host (Console → rule exceptions / category
# toggle) and re-run.
# Normal JSON POST (no injectable structure)
legit "Benign: JSON order body"    -X POST \
                                   -H "Content-Type: application/json" \
                                   --data '{"order":{"items":[{"sku":"AB-12","qty":3}],"note":"leave at door"}}' \
                                   "${TARGET}/api/orders"
# Normal JSON login POST
legit "Benign: JSON login body"    -X POST \
                                   -H "Content-Type: application/json" \
                                   --data '{"user":"alice","pass":"s3cret-P@ss"}' \
                                   "${TARGET}/api/login"
# Prose containing "drop" and "insert" as ordinary English (not SQL structure)
legit "Benign: prose drop/insert"  "${TARGET}/search?q=drop%20by%20to%20insert%20a%20coin"

echo ""

# ===========================================================================
# SUMMARY & EXIT CODE
# ===========================================================================
bar
printf '%s\n' "${BLD}Summary${RST}"
hr

printf "  Attacks blocked : ${GRN}%d${RST}/%d" "$att_blocked" "$att_total"
if [ "$att_leaked" -gt 0 ]; then
  printf "    ${RED}LEAKED: %d${RST}\n" "$att_leaked"
else
  printf "    ${GRN}(none leaked)${RST}\n"
fi

printf "  Benign passed   : ${GRN}%d${RST}/%d" "$leg_passed" "$leg_total"
if [ "$leg_blocked" -gt 0 ]; then
  printf "    ${RED}FALSE POSITIVES: %d${RST}\n" "$leg_blocked"
else
  printf "    ${GRN}(no false positives)${RST}\n"
fi

if [ -n "$FP_LIST" ]; then
  echo ""
  echo "  ${YEL}Benign requests blocked by the WAF (false positives):${RST}"
  printf '%s' "$FP_LIST"
fi
echo ""

# --- decide exit code -------------------------------------------------------
rc=0
if [ "$att_leaked" -gt 0 ] || [ "$leg_blocked" -gt 0 ]; then
  if [ "$att_leaked" -gt 0 ]; then
    echo "${RED}${BLD}RESULT: FAIL - ${att_leaked} semantic attack(s) leaked past the WAF.${RST}"
  fi
  if [ "$leg_blocked" -gt 0 ]; then
    echo "${RED}${BLD}RESULT: FAIL - ${leg_blocked} benign request(s) blocked (false positive).${RST}"
  fi
  rc=1
else
  echo "${GRN}${BLD}RESULT: PASS - semantic attacks blocked, benign traffic clean.${RST}"
  rc=0
fi
bar
exit "$rc"
