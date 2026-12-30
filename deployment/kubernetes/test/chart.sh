#!/usr/bin/env bash
# What the Helm chart makes of its values, for several versions of Kubernetes. Needs only helm.
#   deployment/kubernetes/test/chart.sh
set -euo pipefail
cd "$(dirname "$0")/.."
chart=chart/aerish-waf failed=0
work="$(mktemp -d)"; trap 'rm -rf "$work"' EXIT

bad() { echo "FAIL  $*"; failed=1; }
render() { helm template t "$chart" "$@" > "$work/out"; }
has() { grep -qF -- "$2" "$work/out" || bad "$1: \"$2\" is missing"; }
hasnot() { ! grep -qF -- "$2" "$work/out" || bad "$1: \"$2\" is there"; }
# The lines from the first one that contains $1 up to the first one that contains $2.
part() { awk -v a="$1" -v b="$2" 'index($0, a) { on = 1 } on { print } on && index($0, b) { exit }' "$work/out"; }

# ---- Images -------------------------------------------------------------------
# A name without a host means Docker Hub, and "aerish" there is not ours. The gateway may read Secrets, so
# a forgotten setting must end in an error and never in the program of somebody else.
images() { awk '/^ *image: /{ i = $2 } /^ *imagePullPolicy: /{ print i, $2 }' "$work/out"; }
nothing_foreign() { # nothing_foreign TITLE
  local n=0 image policy host
  while read -r image policy; do
    n=$((n + 1)); host="${image%%/*}"
    case "$host" in
      *.* | *:* | localhost) [ "$host" != docker.io ] || [ "$policy" = Never ] || bad "$1: $image has the policy $policy" ;;
      *) [ "$policy" = Never ] || bad "$1: $image has the policy $policy" ;;
    esac
  done < <(images)
  [ "$n" = "$(grep -c '^ *image: ' "$work/out")" ] && [ "$n" -ge 2 ] || bad "$1: $n policies for the images"
}
render; nothing_foreign defaults
for v in examples/values-*.yaml; do render -f "$v"; nothing_foreign "$v"; done
render --set gateway.image.repository=docker.io/aerish/waf-gateway; nothing_foreign "with docker.io"
cp manifests/aerish-waf.yaml "$work/out"; nothing_foreign "the manifest"
render -f examples/values-registry.yaml; has "own registry" "imagePullPolicy: IfNotPresent"; hasnot "own registry" "imagePullPolicy: Never"
render --set gateway.image.pullPolicy=Always; [ "$(images | grep -c Always)" = 2 ] || bad "a policy that was set does not count"

# ---- Starting and being ready ---------------------------------------------------
render; cp "$work/out" "$work/all"
[ "$(awk '/^ *limits:/ { l = 1; next } l { l = 0; if ($1 == "memory:") n++ } END { print n + 0 }' "$work/all")" = "$(grep -c '^ *image: ' "$work/all")" ] || bad "a container has no memory limit, and the engine reads its own"
part '- name: waf' '- name: controller' > "$work/engine"; cp "$work/engine" "$work/out"
part 'startupProbe:' 'readinessProbe:' > "$work/start"; part 'readinessProbe:' 'livenessProbe:' > "$work/ready"
number() { awk -v k="$2:" '$1 == k { n = $2 } END { print n + 0 }' "$work/$1"; }
grep -qF 'tcpSocket: { port: control }' "$work/start" || bad "the startup probe does not ask the control port"
[ $(($(number start periodSeconds) * $(number start failureThreshold))) -ge 600 ] || bad "a start may not take ten minutes"
[ "$(number ready timeoutSeconds)" -ge 5 ] && [ "$(number ready failureThreshold)" -ge 3 ] || bad "the readiness probe is too strict for a crowd of visitors"

# ---- The key of the API ------------------------------------------------------------
# It can read every Secret. A hole in the engine, which visitors reach, must not give it away.
for f in "$work/all" manifests/aerish-waf.yaml; do
  cp "$f" "$work/out"; part 'default-container: waf' '- name: waf' > "$work/pod"; part '- name: waf' '- name: controller' > "$work/engine"; part '- name: controller' 'volumes:' > "$work/controller"
  grep -qF 'automountServiceAccountToken: false' "$work/pod" || bad "$f: every container of the gateway gets the key of the API"
  ! grep -qF 'account' "$work/engine" || bad "$f: the engine gets the key of the API"
  grep -qF 'name: account, mountPath: /var/run/secrets/kubernetes.io/serviceaccount' "$work/controller" || bad "$f: the controller has no key of the API"
  has "$f" 'serviceAccountToken: { path: token'
done

# ---- Autoscaling ------------------------------------------------------------------
for k in 1.25.0 1.29.9 1.30.0 1.31.2; do
  render --kube-version "$k" -f examples/values-autoscaling.yaml
  part 'kind: HorizontalPodAutoscaler' '---' > "$work/hpa"; mv "$work/out" "$work/all"; mv "$work/hpa" "$work/out"
  has "$k" "averageUtilization: 70"; has "$k" "stabilizationWindowSeconds: 300"
  case "$k" in
    1.2*) has "$k" "type: Resource"; hasnot "$k" "ContainerResource" ;;
    *) has "$k" "type: ContainerResource"; has "$k" "container: waf" ;;
  esac
  mv "$work/all" "$work/out"; has "$k" "cpu: 500m"
done

# ---- Values of older charts --------------------------------------------------------
# "helm upgrade --reuse-values" brings the values of the old chart, without the newer ones.
render --set gateway.sharedLimits=null,gateway.drainSeconds=null,gateway.minReadySeconds=null,gateway.minNodes=null
has "older values" '--wait, "30"'
render --set gateway.autoscaling.enabled=true,gateway.autoscaling.behavior=null,gateway.image.pullPolicy=IfNotPresent,console.image.pullPolicy=IfNotPresent
hasnot "older values" "behavior:"; [ "$(images | grep -c IfNotPresent)" = 3 ] || bad "the policy of the older values does not count"

# A null takes a key out, as if the old chart had never had it.
render --set console.language=null,networkPolicy.egress=null,metrics.prometheusRule=null,metrics.dashboard=null
hasnot "older values" "kind: PrometheusRule"; hasnot "older values" "Egress"

# ---- A GatewayClass that somebody else made ----------------------------------------------
# Only a cluster can say whether there is one, so the question is asked here with made-up objects.
api="--api-versions gateway.networking.k8s.io/v1"
render; hasnot "no definitions" "kind: GatewayClass"
render $api; has "definitions" "kind: GatewayClass"
render $api --set gatewayApi.createClass=false; hasnot "createClass false" "kind: GatewayClass"
mkdir -p "$work/q/templates"; cp "$chart/templates/_helpers.tpl" "$work/q/templates/"
printf 'apiVersion: v2\nname: q\nversion: 0.0.1\n' > "$work/q/Chart.yaml"
echo 'foreign: {{ include "aerish.foreign" (list . .Values.object) | quote }}' > "$work/q/templates/q.yaml"
foreign() { helm template t "$work/q" --namespace n --set-json "object=$2" > "$work/out"; has "GatewayClass $2" "foreign: \"$1\""; }
mine='"meta.helm.sh/release-name":"t"'
foreign "" null; foreign "" '{}'; foreign "" "{\"metadata\":{\"annotations\":{$mine,\"meta.helm.sh/release-namespace\":\"n\"}}}"
foreign true '{"metadata":{"name":"aerish"}}'; foreign true "{\"metadata\":{\"annotations\":{$mine,\"meta.helm.sh/release-namespace\":\"other\"}}}"

# ---- Alerts and dashboard -----------------------------------------------------------
# Helm only reads files inside the chart, so they are there twice.
for f in alerts.yaml grafana-aerish.json; do cmp "../monitoring/$f" "$chart/files/$f" || bad "files/$f is not the one in deployment/monitoring: copy it, then run build-manifest.sh"; done
render; for w in "kind: PrometheusRule" "kind: ServiceMonitor" grafana "policyTypes: [Egress]" CONSOLE_LANG; do hasnot "without the settings" "$w"; done
render --set metrics.prometheusRule.enabled=true,metrics.prometheusRule.labels.release=kps,metrics.dashboard.enabled=true,metrics.dashboard.annotations.grafana_folder=Aerish,console.language=en
has "metrics" "release: kps"; has "metrics" 'grafana_dashboard: "1"'; has "metrics" "grafana_folder: Aerish"; has "language" '{ name: CONSOLE_LANG, value: "en" }'
awk '/^kind: PrometheusRule/ { on = 1 } on && /^  groups:/ { copy = 1 } copy && $0 == "---" { exit } copy { sub(/^  /, ""); if (NF) print }' "$work/out" > "$work/rules"
awk '!/^#/ && NF' ../monitoring/alerts.yaml | cmp - "$work/rules" || bad "the chart changes the alerts"
awk '/^  aerish-waf.json: \|$/ { on = 1; next } on && !/^    / && NF { exit } on { sub(/^    /, ""); print }' "$work/out" | awk 'NF' | cmp - ../monitoring/grafana-aerish.json || bad "the chart changes the dashboard"

# ---- Language of the pages for visitors -------------------------------------------------
languages() { sed -nE 's/.*name: (CONSOLE|DEFAULT)_LANG, value: "(.*)" }/\1 \2/p' "$work/out" | sort | paste -sd, -; }
language() { local want="$1"; shift; render "$@"; [ "$(languages)" = "$want" ] || bad "language with \"$*\": $(languages)"; }
language ""; language "" --set console.language=null,gateway.language=null
language "CONSOLE en,DEFAULT en" --set console.language=en
language "CONSOLE en,DEFAULT en" --set console.language=en,gateway.language=null
language "CONSOLE en,DEFAULT id" --set console.language=en,gateway.language=id
language "DEFAULT en" --set gateway.language=en

# ---- What the pods may reach ----------------------------------------------------------
render --set networkPolicy.egress.enabled=true --set-json 'networkPolicy.egress.to=[{"to":[{"ipBlock":{"cidr":"10.20.0.0/16"}}],"ports":[{"port":6379}]}]'
part 'policyTypes: [Egress]' '---' > "$work/egress"; mv "$work/egress" "$work/out"
for w in "port: 53, protocol: UDP" "namespaceSelector: {}" "port: 443, protocol: TCP" "except: [169.254.0.0/16]" "cidr: 10.20.0.0/16"; do has "egress" "$w"; done
render --set networkPolicy.egress.enabled=true,networkPolicy.enabled=false; hasnot "no policies" "kind: NetworkPolicy"

[ "$failed" = 0 ] && echo "chart OK"
exit "$failed"
