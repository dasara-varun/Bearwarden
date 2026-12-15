{{/*
SPDX-License-Identifier: AGPL-3.0-only
Copyright (c) Bearwarden Contributors
*/}}
{{- define "bearwarden.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" }}
{{- end }}

{{- define "bearwarden.fullname" -}}
{{- if .Values.fullnameOverride }}
{{- .Values.fullnameOverride | trunc 63 | trimSuffix "-" }}
{{- else }}
{{- $name := default .Chart.Name .Values.nameOverride }}
{{- if contains $name .Release.Name }}
{{- .Release.Name | trunc 63 | trimSuffix "-" }}
{{- else }}
{{- printf "%s-%s" .Release.Name $name | trunc 63 | trimSuffix "-" }}
{{- end }}
{{- end }}
{{- end }}

{{- define "bearwarden.chart" -}}
{{- printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" }}
{{- end }}

{{- define "bearwarden.labels" -}}
helm.sh/chart: {{ include "bearwarden.chart" . }}
{{ include "bearwarden.selectorLabels" . }}
{{- if .Chart.AppVersion }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
{{- end }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
app.kubernetes.io/part-of: bearwarden
{{- end }}

{{- define "bearwarden.selectorLabels" -}}
app.kubernetes.io/name: {{ include "bearwarden.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end }}

{{- define "bearwarden.serviceAccountName" -}}
{{- if .Values.serviceAccount.create }}
{{- default (include "bearwarden.fullname" .) .Values.serviceAccount.name }}
{{- else }}
{{- default "default" .Values.serviceAccount.name }}
{{- end }}
{{- end }}

{{- define "bearwarden.secretName" -}}
{{- if .Values.existingSecret }}
{{- .Values.existingSecret }}
{{- else }}
{{- include "bearwarden.fullname" . }}
{{- end }}
{{- end }}

{{- define "bearwarden.dataClaimName" -}}
{{- if .Values.persistence.existingClaim }}
{{- .Values.persistence.existingClaim }}
{{- else }}
{{- printf "%s-data" (include "bearwarden.fullname" .) }}
{{- end }}
{{- end }}

{{- define "bearwarden.backupClaimName" -}}
{{- if .Values.backup.storage.existingClaim }}
{{- .Values.backup.storage.existingClaim }}
{{- else }}
{{- printf "%s-backup" (include "bearwarden.fullname" .) }}
{{- end }}
{{- end }}

{{/*
Admin token. Uses .Values.adminToken when set, otherwise preserves an existing
generated value across upgrades via lookup, otherwise generates a new one.
*/}}
{{- define "bearwarden.adminToken" -}}
{{- $name := include "bearwarden.secretName" . -}}
{{- $existing := lookup "v1" "Secret" .Release.Namespace $name -}}
{{- if .Values.adminToken -}}
{{- .Values.adminToken -}}
{{- else if and $existing (hasKey ($existing.data | default dict) "ADMIN_TOKEN") -}}
{{- index $existing.data "ADMIN_TOKEN" | b64dec -}}
{{- else -}}
{{- randAlphaNum 64 -}}
{{- end -}}
{{- end }}

{{- define "bearwarden.backupEnabled" -}}
{{- if and .Values.backup.enabled .Values.persistence.enabled (not .Values.config.databaseUrl) -}}
true
{{- end -}}
{{- end }}
