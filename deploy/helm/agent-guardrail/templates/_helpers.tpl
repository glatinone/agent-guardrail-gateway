{{- define "ag.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "ag.fullname" -}}
{{- if .Values.fullnameOverride -}}
{{- .Values.fullnameOverride | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- $name := default .Chart.Name .Values.nameOverride -}}
{{- if contains $name .Release.Name -}}
{{- .Release.Name | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- printf "%s-%s" .Release.Name $name | trunc 63 | trimSuffix "-" -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{- define "ag.gateway.fullname" -}}
{{- printf "%s-gateway" (include "ag.fullname" .) | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "ag.detector.fullname" -}}
{{- printf "%s-detector" (include "ag.fullname" .) | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "ag.labels" -}}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" }}
app.kubernetes.io/name: {{ include "ag.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
app.kubernetes.io/part-of: agent-guardrail
{{- with .Values.commonLabels }}
{{ toYaml . }}
{{- end }}
{{- end -}}

{{/* selectorLabels: pass (dict "ctx" $ "component" "gateway") */}}
{{- define "ag.selectorLabels" -}}
app.kubernetes.io/name: {{ include "ag.name" .ctx }}
app.kubernetes.io/instance: {{ .ctx.Release.Name }}
app.kubernetes.io/component: {{ .component }}
{{- end -}}

{{- define "ag.gateway.serviceAccountName" -}}
{{- if .Values.gateway.serviceAccount.create -}}
{{- default (include "ag.gateway.fullname" .) .Values.gateway.serviceAccount.name -}}
{{- else -}}
{{- default "default" .Values.gateway.serviceAccount.name -}}
{{- end -}}
{{- end -}}

{{- define "ag.detector.serviceAccountName" -}}
{{- if .Values.detector.serviceAccount.create -}}
{{- default (include "ag.detector.fullname" .) .Values.detector.serviceAccount.name -}}
{{- else -}}
{{- default "default" .Values.detector.serviceAccount.name -}}
{{- end -}}
{{- end -}}

{{- define "ag.gateway.image" -}}
{{- $repo := default (printf "%s/gateway" .Values.imageRegistry) .Values.gateway.image.repository -}}
{{- printf "%s:%s" $repo (default .Chart.AppVersion .Values.gateway.image.tag) -}}
{{- end -}}

{{- define "ag.detector.image" -}}
{{- $d := .Values.detector -}}
{{- $repo := default (printf "%s/detector" .Values.imageRegistry) $d.image.repository -}}
{{- $tag := default .Chart.AppVersion $d.image.tag -}}
{{- if and $d.gpu.enabled $d.gpu.image.repository -}}
{{- $repo = $d.gpu.image.repository -}}
{{- $tag = default $tag $d.gpu.image.tag -}}
{{- end -}}
{{- printf "%s:%s" $repo $tag -}}
{{- end -}}

{{- define "ag.gateway.secretName" -}}
{{- default (include "ag.gateway.fullname" .) .Values.gateway.existingSecret -}}
{{- end -}}

{{- define "ag.policyConfigMapName" -}}
{{- default (printf "%s-policy" (include "ag.fullname" .)) .Values.existingPolicyConfigMap -}}
{{- end -}}

{{/* The rendered policy, with the detector URL pointing at this release's detector Service by default. */}}
{{- define "ag.policy" -}}
{{- $p := deepCopy .Values.policy -}}
{{- $det := default (dict) $p.detector -}}
{{- if not $det.url -}}
{{- $_ := set $det "url" (printf "http://%s:%v" (include "ag.detector.fullname" .) .Values.detector.port) -}}
{{- end -}}
{{- $_ := set $p "detector" $det -}}
{{- toYaml $p -}}
{{- end -}}

{{/* Topology spread + anti-affinity for one component: (dict "ctx" $ "component" "gateway") */}}
{{- define "ag.spread" -}}
{{- $ts := .ctx.Values.topologySpread -}}
topologySpreadConstraints:
  - maxSkew: {{ $ts.maxSkew }}
    topologyKey: {{ $ts.zoneKey }}
    whenUnsatisfiable: DoNotSchedule
    labelSelector:
      matchLabels:
        {{- include "ag.selectorLabels" . | nindent 8 }}
    matchLabelKeys: ["pod-template-hash"]
  - maxSkew: {{ $ts.maxSkew }}
    topologyKey: {{ $ts.hostKey }}
    whenUnsatisfiable: ScheduleAnyway
    labelSelector:
      matchLabels:
        {{- include "ag.selectorLabels" . | nindent 8 }}
    matchLabelKeys: ["pod-template-hash"]
{{- end -}}

{{- define "ag.antiAffinity" -}}
podAntiAffinity:
  preferredDuringSchedulingIgnoredDuringExecution:
    - weight: 100
      podAffinityTerm:
        topologyKey: {{ .ctx.Values.topologySpread.hostKey }}
        labelSelector:
          matchLabels:
            {{- include "ag.selectorLabels" . | nindent 12 }}
{{- end -}}
