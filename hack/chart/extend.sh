#!/usr/bin/env bash
# Adds to the chart helmify generated in $1 what it can't express: the values
# in hack/chart/values.yaml, and the templates that use them. Run by make
# helm-gen, from the top of the repository.
set -euo pipefail

chart=$1
here=$(dirname "$0")
templates=$chart/templates

# must FILE PATTERN fails when helmify's output no longer has what is edited.
must() {
	grep -q "$2" "$1" || { echo "extend.sh: no $2 in $1" >&2; exit 1; }
}

grep -q '^watchNamespaces:' "$chart/values.yaml" || cat "$here/values.yaml" >> "$chart/values.yaml"

# Either the ClusterRole, or a Role in each namespace.
must "$templates/manager-rbac.yaml" '^kind: ClusterRole$'
if ! grep -q watchNamespaces "$templates/manager-rbac.yaml"; then
	{
		echo '{{- if not .Values.watchNamespaces }}'
		cat "$templates/manager-rbac.yaml"
		echo
		echo '{{- end }}'
	} > "$templates/manager-rbac.yaml.tmp"
	mv "$templates/manager-rbac.yaml.tmp" "$templates/manager-rbac.yaml"
fi
awk -v role=config/namespaced/rbac/role.yaml '
	$0 == "@RULES@" { while ((getline line < role) > 0) { if (line == "rules:") on = 1; if (on) print line }; next }
	{ print }' "$here/manager-namespaced-rbac.yaml" > "$templates/manager-namespaced-rbac.yaml"
must "$templates/manager-namespaced-rbac.yaml" '^rules:$'

# The ConfigMap is named after the release and the chart; the operator would
# look for one named after the release.
must "$templates/deployment.yaml" '^        env:$'
must "$templates/config.yaml" '^  name: {{ include "valkey-operator.fullname" . }}-config$'
if ! grep -q WATCH_NAMESPACE "$templates/deployment.yaml"; then
	awk '{ print } $0 == "        env:" {
		print "        - name: CONFIG_NAME"
		print "          value: {{ include \"valkey-operator.fullname\" . }}-config"
		print "        - name: WATCH_NAMESPACE"
		print "          value: {{ join \",\" .Values.watchNamespaces | quote }}"
	}' "$templates/deployment.yaml" > "$templates/deployment.yaml.tmp"
	mv "$templates/deployment.yaml.tmp" "$templates/deployment.yaml"
fi

# monitoring FILE KIND NAME turns a manifest of config/prometheus into a
# template. Prometheus templates of its own are quoted from Helm.
monitoring() {
	echo '{{- if .Values.monitoring.enabled }}'
	cat <<-HEAD
		apiVersion: monitoring.coreos.com/v1
		kind: $2
		metadata:
		  name: {{ include "valkey-operator.fullname" . }}-$3
		  labels:
		    control-plane: controller-manager
		  {{- include "valkey-operator.labels" . | nindent 4 }}
		  {{- with .Values.monitoring.labels }}
		  {{- toYaml . | nindent 4 }}
		  {{- end }}
	HEAD
	sed -n '/^spec:/,$p' "$1" | sed -E 's/\{\{([^}]*)\}\}/{{ "{{" }}\1{{ "}}" }}/g'
	echo '{{- end }}'
}
monitoring config/prometheus/monitor.yaml ServiceMonitor controller-manager-metrics-monitor > "$templates/metrics-monitor.yaml"
monitoring config/prometheus/rules.yaml PrometheusRule controller-manager-rules > "$templates/prometheus-rules.yaml"
