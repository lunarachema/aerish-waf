#!/usr/bin/env bash
# What tools/release.sh refuses and writes, without Docker and without a network. Needs only helm.
set -euo pipefail
cd "$(dirname "$0")/.."
work="$(mktemp -d)"; trap 'rm -rf "${work:?}"' EXIT
failed=0
bad() { echo "FAIL  $*"; failed=1; }

mkdir -p "$work/tools" "$work/deployment/server" "$work/deployment/kubernetes"
cp tools/release.sh "$work/tools/"; cp LICENSE "$work/"
cp -R deployment/kubernetes/chart deployment/kubernetes/build-manifest.sh "$work/deployment/kubernetes/"
version() { echo "$1" > "$work/deployment/server/VERSION"; }
changelog() { # changelog HEAD EXTRA
  printf '# Changelog\n\n%s\n\n### Added\n\n- one\n- two\n- three\n%s\n## [1.2.2] - 2026-01-01\n\n- ancient\n' "$1" "${2:-}" > "$work/CHANGELOG.md"
}
release() { "$work/tools/release.sh" "$@" > "$work/said" 2>&1; }
takes() { local why="$1"; shift; release "$@" || bad "$why: refused with \"$(tail -1 "$work/said")\""; }
refuses() { local why="$1" word="$2"; shift 2; if release "$@"; then bad "$why: taken"; elif ! grep -qF -- "$word" "$work/said"; then bad "$why: $(tail -1 "$work/said")"; fi; }

# ---- Tag, VERSION and CHANGELOG.md belong together ------------------------------
export RELEASE=1
version 1.2.3; changelog '## [1.2.3] - 2026-02-01'
takes "the right tag" check v1.2.3
refuses "another tag" "the tag is v1.2.4" check v1.2.4
refuses "a tag without v" "the tag is 1.2.3" check 1.2.3
changelog '## [1.2.3]'; refuses "no date" "has no line" check v1.2.3
changelog '## [1x2.3] - 2026-02-01'; refuses "another version with a similar name" "has no line" check v1.2.3
printf '## [1.2.3] - 2026-02-01\n\n### Added\n\n## [1.2.2] - 2026-01-01\n\n- ancient\n- ancient\n- ancient\n' > "$work/CHANGELOG.md"
refuses "only headlines" "says nothing" check v1.2.3
changelog '## [1.2.3] - 2026-02-01' '<!-- more to come -->
'
refuses "an open place" "place to fill in" check v1.2.3
RELEASE='' takes "an open place in a try" check v1.2.3
for v in 1.2 v1.2.3 1.2.3-rc_1 '1.2.3 x' 01.2.3 '1.2.3;id' latest; do version "$v"; refuses "the version $v" "not a version" check; done

# ---- A candidate is never the latest version --------------------------------------
version 1.2.3; changelog '## [1.2.3] - 2026-02-01'
takes "kind" kind; [ "$(cat "$work/said")" = release ] || bad "1.2.3 is no release"
version 1.2.3-rc.1; takes "kind" kind; [ "$(cat "$work/said")" = pre-release ] || bad "1.2.3-rc.1 is no pre-release"

# ---- The page holds this version only -----------------------------------------------
version 1.2.3; changelog '## [1.2.3] - 2026-02-01' '- see [the rules](docs/19-console-api.md#two) and [elsewhere](https://example.org/x)
'
SOURCE_URL=https://github.com/example/waf takes "notes" notes
grep -qF '[the rules](https://github.com/example/waf/blob/v1.2.3/docs/19-console-api.md#two) and [elsewhere](https://example.org/x)' "$work/said" || bad "a link of the changelog leads nowhere on the page"
grep -qx -- '- three' "$work/said" || bad "the page does not say what changed"
! grep -qF ancient "$work/said" || bad "the page holds an older version"
grep -qF 'https://github.com/example/waf/releases/download/v1.2.3/aerish-waf-1.2.3.tgz' "$work/said" || bad "the address of the chart is wrong"

# ---- Chart and manifest name the images by digest -------------------------------------
refuses "a chart without the images" "images.txt is missing" kubernetes out
digest() { printf 'sha256:%064d' "$1"; }
mkdir -p "$work/out"
printf '%s\n' "coraza-waf ghcr.io/example/coraza-waf $(digest 1)" "console ghcr.io/example/waf-console $(digest 2)" \
  "waf-gateway ghcr.io/example/waf-gateway $(digest 3)" > "$work/out/images.txt"
takes "chart and manifest" kubernetes out
helm template t "$work/out/aerish-waf-1.2.3.tgz" > "$work/chart"
for f in "$work/out/aerish-waf.yaml" "$work/chart"; do
  for want in "ghcr.io/example/waf-console:1.2.3@$(digest 2)" "ghcr.io/example/waf-gateway:1.2.3@$(digest 3)"; do
    grep -qF "image: $want" "$f" || bad "$(basename "$f") does not name $want"
  done
  ! grep -E '^ *image: ' "$f" | grep -v '@sha256:' || bad "$(basename "$f") has an image without a digest"
done
cmp -s deployment/kubernetes/chart/aerish-waf/values.yaml "$work/deployment/kubernetes/chart/aerish-waf/values.yaml" || bad "the chart in the folder was changed"
printf '%s\n' "console ghcr.io/example/waf-console " "waf-gateway ghcr.io/example/waf-gateway $(digest 3)" > "$work/out/images.txt"
refuses "an image without a digest" "" kubernetes out

# ---- What the pages of a package link to is in it, or on the web --------------------------
# This one is made from the files here, with a stand-in for docker: the images are of no matter.
mkdir "$work/bin"; cat > "$work/bin/docker" <<'STUB'; chmod +x "$work/bin/docker"
#!/bin/sh
case "$1" in version) echo amd64 ;; create) echo container ;; save) echo images ;; esac
STUB
links() { # links PAGE: where its links lead
  grep -oE '(\]\(|(src|href)=")[^)"[:space:]]+' "$1" | sed -E 's/^(\]\(|(src|href)=")//; s/#.*//' | grep . | sort -u || true
}
if PATH="$work/bin:$PATH" SOURCE_URL=https://github.com/example/waf tools/release.sh package "$work/package" > "$work/said" 2>&1; then
  real="$(tr -d '[:space:]' < deployment/server/VERSION)"; tar -xzf "$work/package/aerish-waf-$real-linux-amd64.tar.gz" -C "$work/package"
  root="$work/package/aerish-waf-$real" pages=0 web="https://github.com/example/waf"
  for f in deployment/server/README.md deployment/server/README.en.md docs/naik-versi.md docs/en/upgrade.md deployment/kubernetes/README.en.md; do [ -s "$root/$f" ] || bad "the package has no $f"; done
  while IFS= read -r page; do
    pages=$((pages + 1))
    while IFS= read -r link; do
      case "$link" in
        "$web"/blob/* | "$web"/tree/*)
          link="${link#"$web"/}"; kind="${link%%/*}"; link="${link#*/}"
          [ "${link%%/*}" = "v$real" ] && [ -e "${link#*/}" ] || bad "${page#"$root"/} names $link on the web, which is not there"
          [ "$kind" = blob ] || [ -d "${link#*/}" ] || bad "${page#"$root"/}: $link is no folder" ;;
        [a-z]*:*) ;;
        *) [ -e "$(dirname "$page")/$link" ] || bad "${page#"$root"/} links to $link, which is not in the package" ;;
      esac
    done < <(links "$page")
  done < <(find "$root" -name '*.md')
  [ "$pages" -ge 20 ] || bad "only $pages pages in the package"
  ! grep -rqF "$web" "$root/deployment/server" || bad "the guide for one server sends its reader to the web for a page that belongs into the package"
else bad "no package: $(tail -3 "$work/said")"; fi

# ---- Sums ------------------------------------------------------------------------------
echo x > "$work/out/aerish-waf-1.2.3-linux-amd64.tar.gz"
refuses "a release without the list of what is inside" "sbom is empty" sums out
mkdir "$work/out/sbom"; echo '{}' > "$work/out/sbom/console-amd64.json"; takes "sums" sums out
grep -q '  aerish-waf-1.2.3-sbom.tar.gz$' "$work/out/SHA256SUMS" || bad "SHA256SUMS does not name the list of what is inside"
grep -q '  aerish-waf-1.2.3-linux-amd64.tar.gz$' "$work/out/SHA256SUMS" && grep -q '  aerish-waf.yaml$' "$work/out/SHA256SUMS" || bad "SHA256SUMS is not complete"
! grep -qF images.txt "$work/out/SHA256SUMS" || bad "SHA256SUMS names a file that nobody gets"

[ "$failed" = 0 ] && echo "release.sh: all right"
exit "$failed"
