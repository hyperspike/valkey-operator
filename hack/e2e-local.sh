#!/usr/bin/env bash
# The e2e suite on a local minikube profile, vk-validate by default.
#
#   hack/e2e-local.sh up     # start the profile, if it isn't running
#   hack/e2e-local.sh run    # up, then the suite on that profile
#   hack/e2e-local.sh down   # delete the profile
#
# The suite runs on the profile's context, through a kubeconfig of its own:
# the current context is neither used nor changed. Each run deploys into
# valkey-operator-system and deletes it at the end, so two runs on the same
# profile break each other: `run` refuses to start while another is running.
#
#   PROFILE           the minikube profile (vk-validate)
#   MEMORY, CPUS      its size (6g, 6)
#   K8S_VERSION       its Kubernetes version (the Makefile's)
#   E2E_LABEL_FILTER  the suites to run, e.g. pr (all)
#   E2E_FOCUS         a regexp of test names to run (all)
#
# Other E2E_* variables (E2E_KEEP, E2E_SKIP_BUILD, ...) pass through to the
# suite: see the Makefile's test-e2e.
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)
PROFILE=${PROFILE:-vk-validate}
MEMORY=${MEMORY:-6g}
CPUS=${CPUS:-6}
K8S_VERSION=${K8S_VERSION:-$(sed -n 's/^K8S_VERSION ?= //p' "$ROOT/Makefile")}

up() {
	if minikube status -p "$PROFILE" >/dev/null 2>&1; then
		return
	fi
	# containerd: the chaos suite's Chaos Mesh needs it.
	minikube start -p "$PROFILE" --driver=docker --container-runtime=containerd \
		--kubernetes-version="v$K8S_VERSION" --memory="$MEMORY" --cpus="$CPUS" --keep-context
}

run() {
	if pgrep -f 'e2e\.test' >/dev/null; then
		echo "an e2e run is already in progress: wait for it to finish" >&2
		exit 1
	fi
	up
	kubeconfig=$(mktemp)
	trap 'rm -f "$kubeconfig"' EXIT
	kubectl config view --minify --flatten --context "$PROFILE" >"$kubeconfig"
	args=(-v -ginkgo.v -timeout 80m)
	[ -z "${E2E_LABEL_FILTER:-}" ] || args+=("-ginkgo.label-filter=$E2E_LABEL_FILTER")
	[ -z "${E2E_FOCUS:-}" ] || args+=("-ginkgo.focus=$E2E_FOCUS")
	cd "$ROOT"
	KUBECONFIG=$kubeconfig E2E_CLUSTER_TYPE=minikube MINIKUBE_PROFILE=$PROFILE \
		E2E_GOARCH=${E2E_GOARCH:-$(go env GOARCH)} \
		go test ./test/e2e/ "${args[@]}"
}

down() {
	minikube delete -p "$PROFILE"
}

case "${1:-}" in
up | run | down) "$1" ;;
*)
	echo "usage: $0 up|run|down" >&2
	exit 2
	;;
esac
