#!/usr/bin/env bash
# Makes a release of Aerish WAF. The workflow .github/workflows/rilis.yml calls these steps one by one.
#
#   tools/release.sh local DIR            everything that needs no registry, for this computer: check, build,
#                                         package, try, kubernetes, sums. A draft, not for others.
#   tools/release.sh check [TAG]          VERSION is a version, equal to the tag, and explained in CHANGELOG.md
#   tools/release.sh notes                the text of the release page
#   tools/release.sh notices DIR          licence texts that cannot be made inside the images (internet)
#   tools/release.sh build                the images for this processor, as aerish/NAME:VERSION in Docker
#   tools/release.sh push REGISTRY DIR    the same images to a registry, without a name: DIR/NAME-ARCH.digest
#   tools/release.sh join REGISTRY DIR    names for both processors together: DIR/images.txt, DIR/sbom/
#   tools/release.sh package DIR          DIR/aerish-waf-VERSION-linux-ARCH.tar.gz with the images of "build"
#   tools/release.sh try PACKAGE          installs a package, sends an attack, removes everything again
#   tools/release.sh kubernetes DIR       chart and manifest, with the images in DIR/images.txt when it is there
#   tools/release.sh sums DIR             DIR/SHA256SUMS of the files for the release page
#
# DIR is seen from the main folder.
# NOTICES=DIR    the folder that "notices" made. Without it the images are only good for a try.
# RELEASE=1      refuse what is only good for a try.
# TRY_NAME, TRY_PORT   names of the containers and the first of three ports of "try" (aerish-try, 18880).
# SOURCE_URL     where the source is, for the label of the images; needed for "push".
set -euo pipefail
cd "$(dirname "$0")/.."

SERVER=deployment/server
VERSION="$(tr -d '[:space:]' < $SERVER/VERSION)"
IMAGES="coraza-waf console dashboard waf-gateway"
SCANNER=docker/buildkit-syft-scanner:1.13.0@sha256:a190379321cf51fba8c284a1834555b55e7bf58d577d574db23370461defc430
SPDX=https://raw.githubusercontent.com/spdx/license-list-data/31ba1a50e5397e00a304dbadc76531740e89ee48/text  # v3.29.0

die() { echo "release.sh: $*" >&2; exit 1; }
unfinished() { [ "${RELEASE:-}" != 1 ] || die "$*"; echo "   only for a try: $*"; }
arch() { docker version --format '{{.Server.Arch}}'; }
revision() { git rev-parse HEAD 2>/dev/null || echo unknown; }
absolute() { mkdir -p "$1" && (cd "$1" && pwd); }
sha256() { if command -v sha256sum >/dev/null; then sha256sum "$@"; else shasum -a 256 "$@"; fi; }
# The names in a registry have to say what they are, because they stand there without the word "aerish".
# Those for Kubernetes are the names of publish-images.sh and build-manifest.sh.
remote() { case "$1" in console | dashboard) echo "waf-$1" ;; *) echo "$1" ;; esac; }
fetch() { curl -fsSL --retry 4 --retry-all-errors --max-time 120 -o "$2" "$1" || die "$1 does not answer"; }

check() {
  local tag="${1:-v$VERSION}"
  [[ "$VERSION" =~ ^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?$ ]] ||
    die "$SERVER/VERSION holds \"$VERSION\", not a version such as 1.2.3 or 1.2.3-rc.1"
  [ "$tag" = "v$VERSION" ] || die "the tag is $tag and $SERVER/VERSION says $VERSION"
  grep -qE "^## \[${VERSION//./\\.}\] - [0-9]{4}-[0-9]{2}-[0-9]{2}\$" CHANGELOG.md ||
    die "CHANGELOG.md has no line \"## [$VERSION] - YYYY-MM-DD\""
  [ "$(changes | grep -cvE '^(#.*|<!--.*|[[:space:]]*)$')" -ge 3 ] || die "CHANGELOG.md says nothing about $VERSION"
  [[ "$(changes)" != *'<!--'* ]] || unfinished "CHANGELOG.md still has a <!-- place to fill in --> for $VERSION"
  echo "version $VERSION"
}
# "1.2.3-rc.1" is offered for a try and is never the newest version.
kind() { case "$VERSION" in *-*) echo pre-release ;; *) echo release ;; esac; }

changes() { awk -v head="## [$VERSION]" 'index($0, "## [") == 1 { on = index($0, head) == 1; next } on' CHANGELOG.md; }

notes() {
  local at="${SOURCE_URL:-https://github.com/OWNER/REPO}"
  # On the release page a link such as [SECURITY.md](SECURITY.md) leads nowhere.
  changes | sed -E "s#\\]\\(([A-Za-z0-9_.][^():]*)\\)#](${at}/blob/v${VERSION}/\\1)#g"
  cat <<TEXT

---

**One server:** \`aerish-waf-$VERSION-linux-amd64.tar.gz\` or \`-arm64.tar.gz\` holds finished images, so nothing is
compiled. Unpack it, then \`cd aerish-waf-$VERSION/$SERVER && ./aerish install\`. To upgrade, copy what is in
\`aerish-waf-$VERSION\` over the folder of the old version and run \`./aerish upgrade\` there.
**Kubernetes:** \`helm install aerish-waf $at/releases/download/v$VERSION/aerish-waf-$VERSION.tgz -n aerish-waf --create-namespace\`,
or \`kubectl apply -f\` with \`aerish-waf.yaml\`. Both name the images by their digest.

**Is it really from here?** \`sha256sum -c SHA256SUMS --ignore-missing\` finds a damaged file. \`gh attestation verify FILE --repo ${at#https://github.com/}\`
proves that this repository built it. The list of everything inside is in \`aerish-waf-$VERSION-sbom.tar.gz\` (SPDX).
TEXT
}

# ---- Images ------------------------------------------------------------------------
folder() { # what "docker build" needs to find the image
  case "$1" in
    coraza-waf) echo deployment/dev/coraza ;;
    waf-gateway) echo -f deployment/kubernetes/Dockerfile deployment ;;
    *) echo "deployment/local/$1" ;;
  esac
}
build_image() { # NAME, then more arguments for buildx
  local name="$1" with=(); shift
  [ -z "${NOTICES:-}" ] || with+=(--build-context "notices=$NOTICES/$name")
  [ -z "${SOURCE_URL:-}" ] || with+=(--label "org.opencontainers.image.source=$SOURCE_URL")
  # shellcheck disable=SC2046  # several words on purpose
  docker buildx build --platform "linux/$(arch)" --build-arg "VERSION=$VERSION" --build-arg "REVISION=$(revision)" \
    ${with[@]+"${with[@]}"} "$@" $(folder "$name")
}
build() {
  local name
  for name in $IMAGES; do
    echo "== $name"
    # Without notes about the build: these images are saved in the package, see load_or_build in ./aerish.
    build_image "$name" --provenance=false --load -t "aerish/$name:$VERSION"
    complete "$name"
  done
}
# Whoever passes on an image has to pass on the licence texts of what is inside.
complete() {
  local id missing="" text want="LICENSE THIRD_PARTY.md"
  case "$1" in console) want="$want node/LICENSE lego spdx" ;; dashboard) want="$want node/LICENSE spdx" ;; *) want="$want go/LICENSE" ;; esac
  id="$(docker create "aerish/$1:$VERSION")"
  for text in $want; do docker cp "$id:/licenses/$text" - >/dev/null 2>&1 || missing="$missing $text"; done
  docker rm "$id" >/dev/null
  [ -z "$missing" ] || unfinished "aerish/$1:$VERSION has no$missing in /licenses. Run \"notices\" and set NOTICES"
}

notices() {
  local out work id name node names spdx
  out="$(absolute "$1")"; work="$(mktemp -d)"
  # The packages of Alpine and the program lego are read from the image itself, so nothing is forgotten.
  docker buildx build -q --load -t aerish-notices:local "$(folder console)" >/dev/null
  id="$(docker create aerish-notices:local)"
  docker cp "$id:/licenses/alpine-packages.txt" "$work/" >/dev/null
  docker cp "$id:/usr/local/bin/lego" "$work/" >/dev/null
  docker rm "$id" >/dev/null
  node="$(docker run --rm --entrypoint node aerish-notices:local --version)"
  docker image rm aerish-notices:local >/dev/null
  fetch "https://raw.githubusercontent.com/nodejs/node/$node/LICENSE" "$work/node.txt"
  mkdir "$work/spdx"; names="$(spdx_names "$work/alpine-packages.txt")"
  for spdx in $names; do fetch "$SPDX/$spdx.txt" "$work/spdx/$spdx.txt"; done
  modules "$work/lego" "$work/texts"
  for name in $IMAGES; do
    mkdir -p "$out/$name"; cp LICENSE THIRD_PARTY.md "$out/$name/"
    case "$name" in console | dashboard) mkdir -p "$out/$name/node"; cp "$work/node.txt" "$out/$name/node/LICENSE"; cp -R "$work/spdx" "$out/$name/" ;; esac
  done
  cp -R "$work/texts" "$out/console/lego"
  rm -rf "${work:?}"
  echo "licence texts: $(find "$out" -type f | wc -l | tr -d ' ') files in $out"
}
spdx_names() { cut -d'|' -f2 "$1" | tr '() ' '\n\n\n' | grep -vE '^(AND|OR|WITH|Public-Domain)?$' | sort -u; }
# modules PROGRAM OUT: the texts of a program that was built elsewhere, from its own list of modules.
modules() {
  local list dir out program part name at script="$PWD/deployment/dev/coraza/licences.sh"
  program="$(cd "$(dirname "$1")" && pwd)/$(basename "$1")"; out="$(absolute "$2")"
  dir="$(mktemp -d)"
  list="$(go version -m "$program" | awk '($1 == "dep" || $1 == "mod") && $3 ~ /^v/ { print $2 "@" $3 }')"
  [ -n "$list" ] || die "$1 does not say what is inside"
  { printf 'module notices\n\ngo 1.24\n\nrequire (\n'; echo "$list" | sed 's/^/\t/; s/@/ /'; echo ')'; } > "$dir/go.mod"
  # shellcheck disable=SC2086  # several words on purpose
  (cd "$dir" && export GOFLAGS=-mod=mod && go mod download $list)
  # Published without its text, but the place it comes from has one now.
  for part in $list; do
    name="${part%@*}"; at="$(cd "$dir" && go list -mod=mod -m -f '{{.Dir}}' "$name")"
    [ -z "$(find "$at" \( -iname 'licen[sc]e*' -o -iname 'copying*' \) -print -quit)" ] || continue
    case "$name" in github.com/*/*) ;; *) die "$part has no licence text" ;; esac
    mkdir -p "$dir/more/$name"
    fetch "https://raw.githubusercontent.com/$(cut -d/ -f2,3 <<< "$name")/HEAD/LICENSE" "$dir/more/$name/LICENSE"
  done
  (cd "$dir" && export GOFLAGS=-mod=mod MORE="$dir/more" && sh "$script" "$out" "$program")
  rm -rf "${dir:?}"
}

push() {
  local registry="${1%/}" out name digest list=(--sbom=false); out="$(absolute "$2")"
  [ -n "${SOURCE_URL:-}" ] || die "SOURCE_URL is missing: the registry shows it, and people look for the source there"
  if [ "${RELEASE:-}" = 1 ]; then
    [ -n "${NOTICES:-}" ] || die "NOTICES is missing"
    list=("--sbom=generator=$SCANNER")
  fi
  for name in $IMAGES; do
    echo "== $registry/$(remote "$name")"
    build_image "$name" --provenance=mode=max "${list[@]}" --metadata-file "$out/$name.json" \
      --output "type=image,name=$registry/$(remote "$name"),push-by-digest=true,name-canonical=true,push=true"
    digest="$(sed -n 's/.*"containerimage\.digest": *"\(sha256:[0-9a-f]*\)".*/\1/p' "$out/$name.json")"; rm "${out:?}/${name:?}.json"
    [[ "$digest" == sha256:* ]] || die "no digest for $name"
    echo "$digest" > "$out/$name-$(arch).digest"
  done
}

# "{{.Manifest.Digest}}" prints a whole page for some kinds of images, "json" always the same.
digest_of() { docker buildx imagetools inspect "$1" --format '{{json .Manifest}}' | awk -F'"' '$2 == "digest" && !d { d = $4 } END { print d }'; }
join() {
  local registry="${1%/}" out name image said files parts f platform list digest; out="$(absolute "$2")"
  # First all questions, then all names: a version is there as a whole or not at all.
  for name in $IMAGES; do
    image="$registry/$(remote "$name")"
    # Only "not found" means free. No answer or no permission must not look like it.
    if said="$(docker buildx imagetools inspect "$image:$VERSION" 2>&1)"; then die "$image:$VERSION is already there. A version is never replaced"; fi
    case "$said" in *"not found"* | *"manifest unknown"* | *"name unknown"* | *NAME_UNKNOWN* | *MANIFEST_UNKNOWN*) ;; *) die "$registry does not answer as expected: $said" ;; esac
    for platform in amd64 arm64; do
      [ -s "$out/$name-$platform.digest" ] || unfinished "no $name for $platform"
    done
    ls "$out/$name"-*.digest >/dev/null 2>&1 || die "no $name at all: run \"push\" first"
  done
  mkdir -p "$out/sbom"; : > "$out/images.txt"
  for name in $IMAGES; do
    image="$registry/$(remote "$name")"; parts=(); files=("$out/$name"-*.digest)
    for f in "${files[@]}"; do parts+=("$image@$(cat "$f")"); done
    docker buildx imagetools create -t "$image:$VERSION" "${parts[@]}"
    digest="$(digest_of "$image:$VERSION")"
    [[ "$digest" =~ ^sha256:[0-9a-f]{64}$ ]] || die "$image:$VERSION has no digest"
    echo "$name $image $digest" >> "$out/images.txt"
    [ "${RELEASE:-}" = 1 ] || continue
    for platform in amd64 arm64; do
      list="$out/sbom/$name-linux-$platform.spdx.json"
      docker buildx imagetools inspect "$image:$VERSION" --format "{{ json (index .SBOM \"linux/$platform\").SPDX }}" > "$list"
      grep -q SPDXRef-Package "$list" || die "no list of contents for $name, $platform"
    done
  done
  cat "$out/images.txt"
}

# ---- Files for the release page ------------------------------------------------------
pack() { # pack FOLDER NAME FILE: owned by root, and without the notes of macOS
  if [[ "$(tar --version)" == *GNU* ]]; then tar --owner=0 --group=0 --numeric-owner --sort=name -C "$1" -czf "$3" "$2"
  else COPYFILE_DISABLE=1 tar --uid 0 --gid 0 --uname '' --gname '' --no-xattrs -C "$1" -czf "$3" "$2"; fi
}
# A page may also lead to a part of the source that is not in the package, such as the chart. That is read on the web.
links() { # links FOLDER: with an absolute path
  # shellcheck disable=SC2016  # $ of perl
  # No {} in the program: find on Linux takes that for the place of the files.
  ROOT="$1" AT="${SOURCE_URL:-https://github.com/OWNER/REPO}" REF="v$VERSION" find "$1" -name '*.md' -exec perl -i -pe '
    s{(\]\(|(?:src|href)=")(?![a-z]+:|\#)([^)\s"\#]+)}{
      my ($head, $to) = ($1, $2); my $from = $ARGV =~ s|[^/]*$||r;
      if (-e "$from$to") { "$head$to" } else {
        my $path = substr("$from$to", length("$ENV{ROOT}/")); 1 while $path =~ s,(?!\.\./)[^/]+/\.\./,,;
        -e $path or die "$ARGV links to $to, which is nowhere\n";
        "$head$ENV{AT}/" . (-d $path ? "tree" : "blob") . "/$ENV{REF}/$path" }
    }ge' {} +
}
package() {
  local out work root names=() name d file; out="$(absolute "$1")"
  work="$(mktemp -d)"; root="$work/aerish-waf-$VERSION"
  for name in coraza-waf console dashboard; do
    docker image inspect "aerish/$name:$VERSION" >/dev/null 2>&1 || die "aerish/$name:$VERSION is missing: run \"build\" first"
    complete "$name"; names+=("aerish/$name:$VERSION")
  done
  # What ./aerish and docker-compose.yml read. Never the settings and data of an installation in this folder.
  mkdir -p "$root/$SERVER" "$root/deployment/local" "$root/deployment/single-vm-edge"
  (cd $SERVER && tar --exclude ./.env --exclude './.env.before-*' --exclude ./data --exclude ./backups --exclude ./docker-compose.override.yml \
    --exclude './images.tar.gz*' -cf - .) | tar -xf - -C "$root/$SERVER"
  cp -R deployment/local/waf "$root/deployment/local/"
  cp -R deployment/single-vm-edge/clickhouse "$root/deployment/single-vm-edge/"
  for d in monitoring integrations; do [ ! -d "deployment/$d" ] || cp -R "deployment/$d" "$root/deployment/"; done
  find "$root/deployment" -name '*.env' -exec rm {} +  # keys of a CrowdSec bridge that runs here
  # The guides, and the pages they lead to: a server may have no internet.
  cp LICENSE THIRD_PARTY.md CHANGELOG.md SECURITY.md "$root/"
  cp -R docs "$root/"
  mkdir "$root/deployment/kubernetes"; cp deployment/kubernetes/README*.md "$root/deployment/kubernetes/"
  links "$root"
  docker save "${names[@]}" | gzip > "$root/$SERVER/images.tar.gz"
  (cd "$root/$SERVER" && sha256 images.tar.gz > images.tar.gz.sha256)
  chmod -R u+w,a+rX "$root"
  file="$out/aerish-waf-$VERSION-linux-$(arch).tar.gz"
  pack "$work" "aerish-waf-$VERSION" "$file"
  rm -rf "${work:?}"
  echo "$file ($(du -h "$file" | cut -f1 | tr -d ' '))"
}

try() {
  local file work code seconds=0 name port=${TRY_PORT:-18880} own="${TRY_NAME:-aerish-try}"
  file="$(cd "$(dirname "$1")" && pwd)/$(basename "$1")"
  work="$(mktemp -d)"
  # The images of "build" must not help: what is inside the package counts.
  for name in $IMAGES; do docker image rm "aerish/$name:$VERSION" >/dev/null 2>&1 || true; done
  tar -xzf "$file" -C "$work"
  cd "$work/aerish-waf-$VERSION/$SERVER"
  cp .env.example .env
  # Names and ports of its own, so that an installation on this computer is not touched.
  cat >> .env <<ENV
COMPOSE_PROJECT_NAME=$own
AERISH_REGISTRY=$own
WAF_BIND=127.0.0.1
WAF_HTTP_PORT=$port
WAF_HTTPS_PORT=$((port + 1))
CONSOLE_PORT=$((port + 2))
ENV
  mkdir -p data/console
  # The Console itself plays the application.
  echo '[{"id":"try","domain":"try.test","mode":"block","policy":"standard","tls":"off","origins":[{"scheme":"http","host":"console","port":"4000","addr":"console:4000"}]}]' > data/console/sites.json
  # shellcheck disable=SC2064  # the folder of now
  trap "try_clean '$work' '$own'" EXIT
  ./aerish install > "$work/install.log" 2>&1 || {
    tail -40 "$work/install.log" >&2
    [ "$(uname)" = Linux ] || echo "Docker has to see $work. Else set TMPDIR to a folder below your home." >&2
    die "./aerish install failed"
  }
  answer() { curl -s -o /dev/null -w '%{http_code}' --max-time 5 -H 'Host: try.test' "http://127.0.0.1:$port$1" || true; }
  until [ "$(answer /healthz)" = 200 ]; do sleep 1; seconds=$((seconds + 1)); [ $seconds -lt 60 ] || die "the site does not answer (HTTP $(answer /healthz))"; done
  code="$(answer "/healthz?id=1%27%20OR%20%271%27=%271")"; [ "$code" = 403 ] || die "an SQL injection was answered with $code"
  ./aerish status | tee "$work/status.log"
  grep -qF "$VERSION" "$work/status.log" || die "the engine does not say $VERSION"
  [ "$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$((port + 2))/healthz")" = 200 ] || die "the Console does not answer"
  ./aerish uninstall >/dev/null 2>&1 || die "./aerish uninstall failed"
  echo "the package works: installed, attack refused, removed"
}
try_clean() {
  local work="${1:?}" own="${2:?}" name
  ./aerish uninstall >/dev/null 2>&1 || true
  # Some files belong to the users of the containers, so they are given back first.
  docker run --rm --pull never --network none --user 0 --entrypoint chown -v "$work:/work" "$own/console:$VERSION" -R "$(id -u):$(id -g)" /work >/dev/null 2>&1 || true
  cd /
  rm -rf "${work:?}"
  for name in $IMAGES; do docker image rm "$own/$name:$VERSION" "aerish/$name:$VERSION" >/dev/null 2>&1 || true; done
}

kubernetes() {
  local out work name image digest section values; out="$(absolute "$1")"; work="$(mktemp -d)"
  mkdir -p "$work/manifests"
  cp -R deployment/kubernetes/chart deployment/kubernetes/build-manifest.sh "$work/"
  values="$work/chart/aerish-waf/values.yaml"
  if [ -s "$out/images.txt" ]; then
    while read -r name image digest; do
      case "$name" in waf-gateway) section=gateway ;; console) section=console ;; *) continue ;; esac
      # Only the first "repository:" and "tag:" below the line "gateway:" or "console:". The digest decides what
      # is fetched; the number in front of it is for people.
      awk -v section="$section:" -v image="$image" -v tag="$VERSION@$digest" '
        /^[a-z]/ { on = $1 == section }
        on && $1 == "repository:" && !a { sub(/repository: .*/, "repository: " image); a = 1 }
        on && $1 == "tag:" && a && !b { sub(/tag: .*/, "tag: \"" tag "\""); b = 1 }
        { print } END { exit !(a && b) }' "$values" > "$values.new" || die "values.yaml has no image for $section"
      mv "$values.new" "$values"
    done < "$out/images.txt"
  elif [ "${RELEASE:-}" = 1 ]; then die "$out/images.txt is missing: run \"join\" first"; fi
  sed -e "s/^version: .*/version: $VERSION/" -e "s/^appVersion: .*/appVersion: \"$VERSION\"/" deployment/kubernetes/chart/aerish-waf/Chart.yaml > "$work/chart/aerish-waf/Chart.yaml"
  (cd "$work" && env -u VERSION -u REGISTRY -u PULL_SECRET bash build-manifest.sh)
  if [ -s "$out/images.txt" ] && grep -E '^ *image: ' "$work/manifests/aerish-waf.yaml" | grep -vE '@sha256:[0-9a-f]{64}$'; then die "the images above have no digest"; fi
  cp LICENSE "$work/chart/aerish-waf/"
  helm lint "$work/chart/aerish-waf" >/dev/null
  helm package "$work/chart/aerish-waf" -d "$out" >/dev/null
  cp "$work/manifests/aerish-waf.yaml" "$out/aerish-waf.yaml"
  rm -rf "${work:?}"
  echo "$out/aerish-waf-$VERSION.tgz and $out/aerish-waf.yaml:"
  grep -E '^ *image: ' "$out/aerish-waf.yaml" | sort -u
}

sums() {
  local work; cd "$1"
  if [ -n "$(ls sbom 2>/dev/null)" ]; then
    work="$(mktemp -d)"; cp -R sbom "$work/aerish-waf-$VERSION-sbom"
    pack "$work" "aerish-waf-$VERSION-sbom" "$PWD/aerish-waf-$VERSION-sbom.tar.gz"; rm -rf "${work:?}"
  elif [ -n "${RELEASE:-}" ]; then die "$1/sbom is empty, and the page promises the list of everything inside"
  fi
  sha256 aerish-waf* > SHA256SUMS
  cat SHA256SUMS
}

locally() {
  local out; out="$(absolute "$1")"
  check; build; package "$out"; kubernetes "$out"; (sums "$out")
  try "$out/aerish-waf-$VERSION-linux-$(arch).tar.gz"
}

step="${1:-}"; [ -z "$step" ] || shift
case "$step" in
  check | notes | kind | build) "$step" "$@" ;;
  notices | package | try | kubernetes | sums) [ $# = 1 ] || die "$step needs one argument"; "$step" "$@" ;;
  push | join | modules) [ $# = 2 ] || die "$step needs two arguments"; "$step" "$@" ;;
  local) [ $# = 1 ] || die "local needs one argument"; locally "$@" ;;
  *) sed -n '2,/^set -/{/^set -/d; s/^# \{0,1\}//; p;}' "$0"; [ -z "$step" ] || exit 2 ;;
esac
