{{- define "patchscape.image" -}}
{{ .Values.image.repository }}:{{ .Values.image.tag | default .Chart.AppVersion }}
{{- end }}
{{- define "patchscape.name" -}}
{{ .Release.Name | trunc 40 | trimSuffix "-" }}
{{- end }}
{{- define "patchscape.labels" -}}
app.kubernetes.io/name: patchscape
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end }}
{{- define "patchscape.container" -}}
image: {{ include "patchscape.image" . }}
imagePullPolicy: {{ .Values.image.pullPolicy }}
securityContext:
  allowPrivilegeEscalation: false
  readOnlyRootFilesystem: true
  capabilities: { drop: [ALL] }
{{- end }}
{{- define "patchscape.pod" -}}
securityContext:
  runAsNonRoot: true
  runAsUser: 65532
  seccompProfile: { type: RuntimeDefault }
{{- with .Values.imagePullSecrets }}
imagePullSecrets: {{- toYaml . | nindent 2 }}
{{- end }}
{{- with .Values.nodeSelector }}
nodeSelector: {{- toYaml . | nindent 2 }}
{{- end }}
{{- with .Values.tolerations }}
tolerations: {{- toYaml . | nindent 2 }}
{{- end }}
{{- with .Values.affinity }}
affinity: {{- toYaml . | nindent 2 }}
{{- end }}
{{- end }}

{{/* The secret the chart makes: database password and trial token, kept
across upgrades. */}}
{{- define "patchscape.generated" -}}
{{ include "patchscape.name" . }}-generated
{{- end }}

{{/* Ingress classes as "class=exposure,…", sorted. */}}
{{- define "patchscape.classes" -}}
{{- $out := list }}
{{- range $k, $v := . }}{{- $out = append $out (printf "%s=%s" $k $v) }}{{- end }}
{{- join "," $out }}
{{- end }}

{{/* Role mapping as "role=group,…". */}}
{{- define "patchscape.roles" -}}
{{- $out := list }}
{{- range $role, $groups := . }}{{- range $groups }}{{- $out = append $out (printf "%s=%s" $role .) }}{{- end }}{{- end }}
{{- join "," $out }}
{{- end }}
