{{- define "aerish.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 40 | trimSuffix "-" }}
{{- end }}
{{- define "aerish.fullname" -}}
{{- if .Values.fullnameOverride }}{{ .Values.fullnameOverride | trunc 40 | trimSuffix "-" }}
{{- else if contains (include "aerish.name" .) .Release.Name }}{{ .Release.Name | trunc 40 | trimSuffix "-" }}
{{- else }}{{ printf "%s-%s" .Release.Name (include "aerish.name" .) | trunc 40 | trimSuffix "-" }}{{ end }}
{{- end }}
{{/* Labels that never change. Call with (list . "gateway"). */}}
{{- define "aerish.selector" -}}
app.kubernetes.io/name: {{ include "aerish.name" (index . 0) }}
app.kubernetes.io/instance: {{ (index . 0).Release.Name }}
app.kubernetes.io/component: {{ index . 1 }}
{{- end }}
{{- define "aerish.labels" -}}
{{ include "aerish.selector" . }}
app.kubernetes.io/version: {{ (index . 0).Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ (index . 0).Release.Service }}
helm.sh/chart: {{ printf "%s-%s" (index . 0).Chart.Name (index . 0).Chart.Version }}
{{- end }}
{{- define "aerish.podSecurity" -}}
runAsNonRoot: true
runAsUser: 65532
runAsGroup: 65532
fsGroup: 65532
seccompProfile: { type: RuntimeDefault }
{{- end }}
{{- define "aerish.containerSecurity" -}}
allowPrivilegeEscalation: false
readOnlyRootFilesystem: true
capabilities: { drop: [ALL] }
{{- end }}
{{/* The name "aerish" on Docker Hub is not ours, so images with only that name are never fetched. Call
     with .Values.gateway.image or .Values.console.image. */}}
{{- define "aerish.pullPolicy" -}}
{{- if .pullPolicy }}{{ .pullPolicy }}
{{- else if regexMatch "^((index\\.)?docker\\.io/)?aerish/" .repository }}Never
{{- else }}IfNotPresent{{ end }}
{{- end }}
{{/* Namespaces that need a Role of their own; empty = the whole cluster. */}}
{{- define "aerish.gatewayRules" -}}
- apiGroups: [networking.k8s.io]
  resources: [ingresses]
  verbs: [get, list, watch]
- apiGroups: [networking.k8s.io]
  resources: [ingresses/status]
  verbs: [update]
- apiGroups: [""]
  resources: [services]
  verbs: [get, list, watch]
# The API cannot limit this to some Secrets. The controller keeps only those of the type
# kubernetes.io/tls, and reads one with passwords when an Ingress, a route or a WafPolicy
# of its own namespace names it for a sign-in.
- apiGroups: [""]
  resources: [secrets]
  verbs: [get, list, watch]
- apiGroups: [discovery.k8s.io]
  resources: [endpointslices]
  verbs: [get, list, watch]
- apiGroups: [waf.aerish.com]
  resources: [wafpolicies]
  verbs: [get, list, watch]
- apiGroups: [waf.aerish.com]
  resources: [wafpolicies/status]
  verbs: [update]
- apiGroups: [events.k8s.io, ""]
  resources: [events]
  verbs: [create, patch]
{{- if .Values.gatewayApi.enabled }}
- apiGroups: [gateway.networking.k8s.io]
  resources: [gateways, httproutes, grpcroutes, referencegrants, backendtlspolicies]
  verbs: [get, list, watch]
- apiGroups: [gateway.networking.k8s.io]
  resources: [gateways/status, httproutes/status, grpcroutes/status, backendtlspolicies/status]
  verbs: [update]
# The certificates of authorities that a BackendTLSPolicy names.
- apiGroups: [""]
  resources: [configmaps]
  verbs: [get]
{{- end }}
{{- end }}
{{/* The ports of Gateway listeners, as visitors see them. Call with (list . "http"). */}}
{{- define "aerish.listenerPort" -}}
{{- $v := (index . 0).Values }}{{ $which := index . 1 }}
{{- if index $v.gatewayApi.ports $which }}{{ index $v.gatewayApi.ports $which }}
{{- else if $v.gateway.hostPorts.enabled }}{{ index $v.gateway.hostPorts $which }}
{{- else if $v.gateway.service.enabled }}{{ index $v.gateway.service (printf "%sPort" $which) }}
{{- else }}{{ ternary 443 80 (eq $which "https") }}{{ end }}
{{- end }}
{{- define "aerish.consoleRules" -}}
- apiGroups: [""]
  resources: [services]
  verbs: [list]
- apiGroups: [networking.k8s.io]
  resources: [ingresses]
  verbs: [get, list{{ if eq .Values.console.kubernetesAccess "write" }}, create, update, delete{{ end }}]
- apiGroups: [waf.aerish.com]
  resources: [wafpolicies]
  verbs: [get, list{{ if eq .Values.console.kubernetesAccess "write" }}, create, update, delete{{ end }}]
# Only shown. Also without gatewayApi.enabled, or the page would ask for a newer chart.
- apiGroups: [gateway.networking.k8s.io]
  resources: [gateways, httproutes, grpcroutes]
  verbs: [list]
{{- end }}
{{/* Refuses values that would only fail later, in a way that is hard to understand. */}}
{{- define "aerish.check" -}}
{{- if not (has .Values.gateway.kind (list "Deployment" "DaemonSet")) }}{{ fail "gateway.kind must be Deployment or DaemonSet" }}{{ end }}
{{- if not (has .Values.console.kubernetesAccess (list "write" "read" "none")) }}{{ fail "console.kubernetesAccess must be write, read or none" }}{{ end }}
{{- if not (has (default "monitor" .Values.controller.siteDefaults.mode) (list "off" "monitor" "block")) }}{{ fail "controller.siteDefaults.mode must be off, monitor or block" }}{{ end }}
{{- if not (has (toString .Values.gatewayApi.createClass) (list "auto" "true" "false")) }}{{ fail "gatewayApi.createClass must be auto, true or false" }}{{ end }}
{{- if and .Values.gatewayApi.enabled (eq (include "aerish.listenerPort" (list . "http")) (include "aerish.listenerPort" (list . "https"))) }}{{ fail "the ports for HTTP and HTTPS must be different (gatewayApi.ports, gateway.service, gateway.hostPorts)" }}{{ end }}
{{- $ns := .Values.controller.watchNamespaces }}
{{- if and .Values.gatewayApi.enabled .Values.gatewayApi.gateway.create $ns (not (has .Release.Namespace $ns)) }}{{ fail (printf "gatewayApi.gateway.create makes a Gateway in the namespace %s, which is not in controller.watchNamespaces, so nothing would serve it" .Release.Namespace) }}{{ end }}
{{- if and .Values.console.acme.enabled (not .Values.console.acme.email) }}{{ fail "console.acme.email is needed with console.acme.enabled" }}{{ end }}
{{- end }}

{{- /* Somebody else made the GatewayClass. Helm would refuse the whole upgrade because of it. Without a
cluster (helm template) nothing is known about that. */}}
{{- define "aerish.foreignClass" -}}
{{- include "aerish.foreign" (list . (lookup "gateway.networking.k8s.io/v1" "GatewayClass" "" .Values.gatewayApi.className)) }}
{{- end }}

{{- /* aerish.foreign (list $ object): "true" when the object exists and belongs to no or another release. */}}
{{- define "aerish.foreign" -}}
{{- $root := index . 0 }}{{ $object := index . 1 }}
{{- if $object }}
{{- $notes := default dict $object.metadata.annotations }}
{{- if or (ne (toString (get $notes "meta.helm.sh/release-name")) $root.Release.Name) (ne (toString (get $notes "meta.helm.sh/release-namespace")) $root.Release.Namespace) }}true{{ end }}
{{- end }}
{{- end }}
