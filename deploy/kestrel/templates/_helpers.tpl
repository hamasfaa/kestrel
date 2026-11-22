{{/* The app name; the responder Deployment, Service and SA all use it. */}}
{{- define "kestrel.name" -}}
kestrel-responder
{{- end -}}

{{/* The responder namespace. */}}
{{- define "kestrel.namespace" -}}
{{- .Values.namespace.name -}}
{{- end -}}

{{/* Common labels on every object. */}}
{{- define "kestrel.labels" -}}
app.kubernetes.io/name: {{ include "kestrel.name" . }}
app.kubernetes.io/part-of: kestrel
app.kubernetes.io/managed-by: {{ .Release.Service }}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" }}
{{- end -}}

{{/* Selector labels: the stable subset used by the Deployment selector and the Service. */}}
{{- define "kestrel.selectorLabels" -}}
app.kubernetes.io/name: {{ include "kestrel.name" . }}
{{- end -}}

{{/* The full image reference: digest wins over tag when set. */}}
{{- define "kestrel.image" -}}
{{- if .Values.image.digest -}}
{{ .Values.image.repository }}@{{ .Values.image.digest }}
{{- else -}}
{{ .Values.image.repository }}:{{ .Values.image.tag }}
{{- end -}}
{{- end -}}
