#!/usr/bin/env bash
# Replaces the rules with those of another release of OWASP CRS, after checking its signature.
#   deployment/dev/coraza/crs/update.sh 4.25.3
# Then run the tests of the engine: they name every rule of crs_tuned.go that has changed.
set -euo pipefail
version="${1:?usage: $0 VERSION, for example 4.25.3}"
[[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "Not a version: $version" >&2; exit 2; }
# security@coreruleset.org, as published in SECURITY.md of the project and on coreruleset.org
key=36006F0E0BA167832158821138EEACA1AB8A6E72
rules="$(cd "$(dirname "$0")" && pwd)/rules"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

name="coreruleset-$version-minimal.tar.gz"
from="https://github.com/coreruleset/coreruleset/releases/download/v$version"
curl -fsSL -o "$tmp/$name" "$from/$name"
curl -fsSL -o "$tmp/$name.asc" "$from/$name.asc"
curl -fsSL -o "$tmp/key.asc" https://coreruleset.org/security.asc
mkdir -m 700 "$tmp/gnupg"
gpg --homedir "$tmp/gnupg" --batch --quiet --import "$tmp/key.asc"
gpg --homedir "$tmp/gnupg" --batch --status-fd 1 --verify "$tmp/$name.asc" "$tmp/$name" 2>/dev/null |
  grep "^\[GNUPG:\] VALIDSIG .*$key\$" >/dev/null || { echo "The signature of $name is not valid. Nothing was changed." >&2; exit 1; }

tar -xzf "$tmp/$name" -C "$tmp"
new="$tmp/coreruleset-$version"
rm -f "$rules"/@owasp_crs/*.conf "$rules"/@owasp_crs/*.data
cp "$new"/rules/*.conf "$new"/rules/*.data "$rules/@owasp_crs/"
cp "$new/crs-setup.conf.example" "$rules/@crs-setup.conf.example"
cp "$new/LICENSE" "$rules/LICENSE"
echo "OWASP CRS $version is in $rules"
