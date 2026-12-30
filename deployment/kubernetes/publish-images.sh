#!/bin/sh
# Builds the two images for Kubernetes and sends them to a registry. Needs "docker login" first.
#   VERSION=0.1.0 REGISTRY=registry.example.com/team deployment/kubernetes/publish-images.sh
#   PLATFORMS=...    default: linux/amd64,linux/arm64
#   NOTICES=DIR      more licence texts, DIR/waf-gateway and DIR/console, as "tools/release.sh notices DIR" makes
#                    them. Whoever gives the images to others has to give these texts along.
# A version that is already in the registry is never replaced: choose a new one.
set -eu
[ -z "${NOTICES:-}" ] || NOTICES="$(cd "$NOTICES" && pwd)"
cd "$(dirname "$0")/.."
REGISTRY="${REGISTRY:-}"; REGISTRY="${REGISTRY%/}"
PLATFORMS="${PLATFORMS:-linux/amd64,linux/arm64}"
case "${VERSION:-}" in
  '' | *[!A-Za-z0-9._-]* | [.-]*) echo "VERSION is missing or not a valid tag, for example VERSION=0.1.0" >&2; exit 2 ;;
  latest | local) echo "VERSION=$VERSION says nothing about what is inside. Choose a number." >&2; exit 2 ;;
esac
# Without a host in it, Docker would send the images to Docker Hub.
case "$REGISTRY" in
  *[.:]*/*) ;;
  *) echo "REGISTRY is missing or has no host, for example REGISTRY=registry.example.com/team" >&2; exit 2 ;;
esac
revision="$(git rev-parse HEAD 2>/dev/null || echo unknown)"
[ -z "$(git status --porcelain -- . 2>/dev/null)" ] || revision="$revision-changed"

for image in waf-gateway waf-console; do
  # Only "not found" means free. No answer or no permission must not look like it.
  if said="$(docker buildx imagetools inspect "$REGISTRY/$image:$VERSION" 2>&1)"; then
    echo "$REGISTRY/$image:$VERSION is already there. Choose a new VERSION." >&2; exit 1
  fi
  case "$said" in
    *"not found"* | *"manifest unknown"* | *"name unknown"* | *NAME_UNKNOWN* | *MANIFEST_UNKNOWN*) ;;
    *) echo "$REGISTRY does not answer as expected. Signed in with docker login? It said:" >&2; echo "$said" >&2; exit 1 ;;
  esac
done

texts="$(mktemp -d)"; trap 'rm -rf "${texts:?}"' EXIT
for f in LICENSE THIRD_PARTY.md; do [ ! -f "../$f" ] || cp "../$f" "$texts/"; done

send() { # name, folder in NOTICES, then the arguments of the build
  name="$1"; from="${NOTICES:+$NOTICES/$2}"; shift 2
  docker buildx build --platform "$PLATFORMS" --provenance=false --push \
    --build-arg "VERSION=$VERSION" --build-arg "REVISION=$revision" --build-context "notices=${from:-$texts}" \
    -t "$REGISTRY/$name:$VERSION" "$@"
}
send waf-gateway waf-gateway -f kubernetes/Dockerfile .
send waf-console console local/console
echo "Sent: $REGISTRY/waf-gateway:$VERSION and $REGISTRY/waf-console:$VERSION ($PLATFORMS)"
