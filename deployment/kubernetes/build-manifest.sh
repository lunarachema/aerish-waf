#!/usr/bin/env bash
# Makes manifests/aerish-waf.yaml from the Helm chart, for clusters without Helm.
#   build-manifest.sh           write the file
#   build-manifest.sh --check   fail when it is not up to date (CI)
#   VERSION=1.2.3 REGISTRY=registry.example.com/aerish build-manifest.sh   for a release
#   PULL_SECRET=name   the Secret with the login of a private registry
set -euo pipefail
cd "$(dirname "$0")"
args=()
if [ -n "${VERSION:-}" ]; then args+=(--set "gateway.image.tag=$VERSION" --set "console.image.tag=$VERSION"); fi
if [ -n "${REGISTRY:-}" ]; then args+=(--set "gateway.image.repository=$REGISTRY/waf-gateway" --set "console.image.repository=$REGISTRY/waf-console"); fi
if [ -n "${PULL_SECRET:-}" ]; then args+=(--set "imagePullSecrets[0].name=$PULL_SECRET"); fi
out="$(mktemp)"
trap 'rm -f "$out"' EXIT
{
  cat <<'HEAD'
# Aerish WAF for Kubernetes, without Helm. Made by build-manifest.sh from the chart: change the
# chart, not this file.
#   kubectl apply -f aerish-waf.yaml
# Images named aerish/... are never fetched, because that name on Docker Hub is not ours. For images in
# your registry: VERSION=0.1.0 REGISTRY=registry.example.com/team build-manifest.sh
apiVersion: v1
kind: Namespace
metadata:
  name: aerish-waf
HEAD
  # Nothing in here is managed by Helm, so nothing should say so. The chart leaves the
  # namespace to Helm, and "kubectl apply" needs it in every object.
  helm template aerish-waf chart/aerish-waf --namespace aerish-waf ${args[@]+"${args[@]}"} \
    | grep -v -e '^ *helm.sh/' -e '^ *app.kubernetes.io/managed-by: Helm$' \
    | awk '
        /^kind: /     { cluster = ($2 ~ /^(ClusterRole|ClusterRoleBinding|IngressClass|GatewayClass|CustomResourceDefinition)$/) }
        { print }
        /^metadata:$/ && !cluster { print "  namespace: aerish-waf" }'
} | awk '
    # An "annotations:" whose only lines were removed above goes too.
    held != "" { match(held, /^ */); depth = RLENGTH; match($0, /^ */); if (RLENGTH > depth) print held; held = "" }
    /^ *annotations:$/ { held = $0; next }
    { print }' > "$out"
if [ "${1:-}" = --check ]; then
  diff -u manifests/aerish-waf.yaml "$out" || { echo "manifests/aerish-waf.yaml is not up to date: run deployment/kubernetes/build-manifest.sh" >&2; exit 1; }
  echo "manifests/aerish-waf.yaml is up to date"
else
  cp "$out" manifests/aerish-waf.yaml
fi
