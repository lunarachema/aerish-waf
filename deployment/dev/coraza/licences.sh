#!/bin/sh
# Copies the licence texts of everything inside Go programs, for the folder /licenses of an image.
#   licences.sh OUT PROGRAM...
# Run it in the folder with the go.mod of the programs, while their modules are still in the cache.
# MORE=FOLDER   FOLDER/<module>/LICENSE for modules that were published without their text
set -eu
out="$1"; shift
root="$(go env GOROOT)"
mkdir -p "$out/go"
own="$root/LICENSE"; [ -f "$own" ] || own="$root/../LICENSE"  # Homebrew keeps it one folder up
cp "$own" "$out/go/LICENSE"
[ ! -f "$root/PATENTS" ] || cp "$root/PATENTS" "$out/go/PATENTS"
self="$(go list -m)"
for program; do
  # "mod" is the program itself. It counts when somebody else wrote it.
  parts="$(go version -m "$program" | awk -v self="$self" '($1 == "dep" || $1 == "mod" && $3 ~ /^v/) && $2 != self { print $2 "@" $3 }')"
  [ -n "$parts" ] || { echo "$program does not say what is inside" >&2; exit 1; }
  for part in $parts; do
    dir="$(go list -m -f '{{.Dir}}' "${part%@*}")"
    [ ! -f "${MORE:-}/${part%@*}/LICENSE" ] || dir="$MORE/${part%@*}"
    # Also in subfolders: some modules contain code of others, with a licence of its own.
    texts="$(cd "$dir" && find . -type f \( -iname 'licen[sc]e*' -o -iname 'copying*' -o -iname 'notice*' -o -iname 'patents*' \) \
      ! -name '*.go' ! -path '*/testdata/*')"
    [ -n "$texts" ] || { echo "$part has no licence text" >&2; exit 1; }
    echo "$texts" | while IFS= read -r text; do
      mkdir -p "$out/$part/$(dirname "$text")"
      cp "$dir/$text" "$out/$part/$text"
    done
  done
done
chmod -R a+rX,u+w "$out"  # the module cache is read-only
