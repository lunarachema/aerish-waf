#!/usr/bin/env bash
# say-why.sh COMMAND...   runs a command, and when it fails puts what matters of its output on the page of the
# pull request. There everybody sees it; the whole log can be thousands of lines long.
set -uo pipefail
log="$(mktemp)"; trap 'rm -f "$log"' EXIT
"$@" 2>&1 | tee "$log"
code="${PIPESTATUS[0]}"
if [ "$code" != 0 ] && [ "${GITHUB_ACTIONS:-}" = true ]; then
  # Go and Node name what failed; anything else says it at the end.
  why="$(grep -aE '^ *--- FAIL|_test\.go:[0-9]+: |^panic:|^ *✖|AssertionError|^FAIL' "$log" | head -40)"
  # Two at the same memory: the places, because the test that is named may only have come next.
  race="$(awk '/WARNING: DATA RACE/ { on = 1 } on && (/DATA RACE|^(Read|Write|Previous|Goroutine)/ || /deployment\/.*\.go:[0-9]+/) { sub(/^ *[^ ]*\/deployment\//, "      deployment/"); print } on && /^=+$/ { exit }' "$log" | head -40)"
  why="$why${race:+$'\n'$race}"
  # GitHub takes %0A for a new line. It keeps ten of these for each step.
  printf '%s\n' "${why:-$(tail -12 "$log")}" | cut -c1-400 | sed 's/%/%25/g' | awk '{ s = s $0 "%0A" } END { print "::error::" s }'
fi
exit "$code"
