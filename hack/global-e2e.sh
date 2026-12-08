#!/usr/bin/env bash
# End-to-end test of a global Valkey: two minikube clusters joined by Cilium
# ClusterMesh with the MCS API, the operator in each, and one ValkeyGlobal
# with east as the home and west as a satellite.
#
#   hack/global-e2e.sh up       # create and mesh the clusters
#   hack/global-e2e.sh deploy   # build the images, load and deploy the operator
#   hack/global-e2e.sh test     # create the global Valkey and check it
#   hack/global-e2e.sh promote  # kill the home, promote west, bring east back
#   hack/global-e2e.sh down     # delete the clusters
#   hack/global-e2e.sh all      # up, deploy, test, promote, then down unless KEEP=1
#
# The clusters come from `hack/minikube.sh mesh`: kube-proxy-less Cilium in
# native routing on the north-south docker network, ClusterMesh and the MCS
# API. Every kubectl call names its context, and the current context is put
# back after the clusters start. `make e2e-global` runs `all`.
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)
EAST=${EAST:-vk-east}
WEST=${WEST:-vk-west}
MEMORY=${MEMORY:-2500m}
K8S_VERSION=${K8S_VERSION:-$(sed -n 's/^K8S_VERSION ?= //p' "$ROOT/Makefile")}
CILIUM_VERSION=${CILIUM_VERSION:-$(sed -n 's/^CILIUM_VERSION ?= //p' "$ROOT/Makefile")}
GOARCH=${GOARCH:-$(go env GOARCH)}
NS=cache
NAME=cache
OPERATOR_NS=valkey-operator-system
OPERATOR_IMAGE=valkey-operator-e2e/valkey-operator:global
SIDECAR_IMAGE=valkey-operator-e2e/valkey-sidecar:global
VALKEY_IMAGE=valkey-operator-e2e/valkey:global
# cri-o (the mesh clusters' runtime) keeps images loaded with `minikube
# image load` as localhost/<name>; an unqualified name would be pulled from
# docker.io instead.
IMAGE_PREFIX=${IMAGE_PREFIX:-localhost/}

log() { printf '\n==> %s\n' "$*"; }
k() { local ctx=$1; shift; kubectl --context "$ctx" "$@"; }

# member <profile> prints the ClusterMesh cluster name, which is also the
# ValkeyGlobal member name: the MCS per-pod DNS name carries it.
member() { case $1 in "$EAST") echo east ;; "$WEST") echo west ;; esac; }

up() {
	log "starting $EAST and $WEST and joining them with ClusterMesh"
	EAST="$EAST" WEST="$WEST" MEMORY="$MEMORY" K8S_VERSION="$K8S_VERSION" CILIUM_VERSION="$CILIUM_VERSION" \
		sh "$ROOT/hack/minikube.sh" mesh
	for p in "$EAST" "$WEST"; do
		k "$p" wait --for condition=established --timeout=180s \
			crd/serviceexports.multicluster.x-k8s.io crd/serviceimports.multicluster.x-k8s.io
	done
}

deploy() {
	if [ -z "${SKIP_BUILD:-}" ]; then
		log "building images ($GOARCH)"
		(cd "$ROOT" && make docker-build-manager docker-build-sidecar GOARCH="$GOARCH" \
			IMG_CONTROLLER="$OPERATOR_IMAGE" IMG_SIDECAR="$SIDECAR_IMAGE" IMG_VALKEY="$VALKEY_IMAGE" &&
			make docker-build-valkey IMG_VALKEY="$VALKEY_IMAGE")
	fi
	(cd "$ROOT" && make kustomize >/dev/null)
	local kustomize
	kustomize=$(find "$ROOT/bin" -name 'kustomize-*' | head -n 1)
	# Point the manifests at the images under test without touching the tree.
	local rendered
	rendered=$("$kustomize" build "$ROOT/config/default" |
		OP="$IMAGE_PREFIX$OPERATOR_IMAGE" VK="$IMAGE_PREFIX$VALKEY_IMAGE" SC="$IMAGE_PREFIX$SIDECAR_IMAGE" perl -pe '
			s#image: localhost:5000/valkey-operator:1#image: $ENV{OP}\n        imagePullPolicy: IfNotPresent#;
			s#valkeyImage: ghcr.io/hyperspike/valkey:.*#valkeyImage: $ENV{VK}#;
			s#exporterImage: ghcr.io/hyperspike/valkey-sidecar:.*#exporterImage: $ENV{SC}#;')
	grep -q "$OPERATOR_IMAGE" <<<"$rendered" || { echo "operator image not substituted" >&2; exit 1; }
	for p in "$EAST" "$WEST"; do
		log "loading images and deploying the operator in $p"
		for img in "$OPERATOR_IMAGE" "$SIDECAR_IMAGE" "$VALKEY_IMAGE"; do
			minikube -p "$p" image load "$img"
		done
		k "$p" apply --server-side --force-conflicts -f - <<<"$rendered"
		k "$p" -n "$OPERATOR_NS" rollout restart deploy/valkey-operator-controller-manager
		k "$p" -n "$OPERATOR_NS" rollout status deploy/valkey-operator-controller-manager --timeout=180s
	done
}

global_manifest() {
	cat <<EOF
apiVersion: hyperspike.io/v1
kind: ValkeyGlobal
metadata:
  name: $NAME
  namespace: $NS
spec:
  members:
  - name: east
  - name: west
  home: east
  shards: 3
  servicePassword: {name: $NAME-auth, key: password}
EOF
}

valkey_manifest() {
	cat <<EOF
apiVersion: hyperspike.io/v1
kind: Valkey
metadata:
  name: $NAME
  namespace: $NS
spec:
  nodes: 3
  replicas: 0
  servicePassword: {name: $NAME-auth, key: password}
  global:
    member: $1
EOF
}

# cli <profile> <pod> <args...> runs valkey-cli in a Valkey pod.
cli() {
	local p=$1 pod=$2
	shift 2
	k "$p" -n "$NS" exec "$pod" -c valkey -- sh -c 'REDISCLI_AUTH="$VALKEY_PASSWORD" valkey-cli "$@"' _ "$@"
}

# wait_for <seconds> <description> <command...> retries a command until it
# succeeds.
wait_for() {
	local deadline=$(($(date +%s) + $1)) what=$2
	shift 2
	until "$@" >/dev/null 2>&1; do
		if [ "$(date +%s)" -ge "$deadline" ]; then
			echo "timed out waiting for $what" >&2
			return 1
		fi
		sleep 5
	done
	echo "ok: $what"
}

ready() { [ "$(k "$1" -n "$NS" get valkey "$NAME" -o jsonpath='{.status.ready}')" = true ]; }
global_ready() {
	[ "$(k "$1" -n "$NS" get valkeyglobal "$NAME" -o jsonpath='{.status.conditions[?(@.type=="Ready")].status}')" = True ]
}
known_nodes() {
	local info
	info=$(cli "$1" "$NAME-0" CLUSTER INFO | tr -d '\r')
	grep -q "^cluster_known_nodes:$2$" <<<"$info"
}

fail() {
	echo "FAIL: $*" >&2
	# The promotion test pauses east; its API server can't answer until it
	# runs again.
	docker unpause "$EAST" >/dev/null 2>&1 || true
	for p in "$EAST" "$WEST"; do
		echo "--- $p" >&2
		k "$p" -n "$NS" get valkey,valkeyglobal,pods,serviceexport -o wide >&2 || true
		k "$p" -n "$NS" get valkeyglobal "$NAME" -o yaml >&2 || true
		k "$p" -n "$OPERATOR_NS" logs deploy/valkey-operator-controller-manager --tail=60 >&2 || true
	done
	exit 1
}

test_global() {
	local password
	password=$(head -c 24 /dev/urandom | base64 | tr -dc 'a-zA-Z0-9')
	for p in "$EAST" "$WEST"; do
		log "creating the global Valkey in $p (member $(member "$p"))"
		k "$p" create namespace "$NS" --dry-run=client -o yaml | k "$p" apply -f -
		k "$p" -n "$NS" create secret generic "$NAME-auth" --from-literal=password="$password" \
			--dry-run=client -o yaml | k "$p" apply -f -
		global_manifest | k "$p" apply -f -
		valkey_manifest "$(member "$p")" | k "$p" apply -f -
	done

	log "waiting for the home to form its cluster"
	wait_for 300 "east Ready" ready "$EAST" || fail "east never became Ready"
	log "waiting for west to join"
	wait_for 420 "west Ready" ready "$WEST" || fail "west never became Ready"
	wait_for 120 "east sees 6 nodes" known_nodes "$EAST" 6 || fail "east does not know west's nodes"
	wait_for 120 "west sees 6 nodes" known_nodes "$WEST" 6 || fail "west does not know east's nodes"
	wait_for 120 "ValkeyGlobal Ready in east" global_ready "$EAST" || fail "east's ValkeyGlobal not Ready"
	wait_for 120 "ValkeyGlobal Ready in west" global_ready "$WEST" || fail "west's ValkeyGlobal not Ready"

	log "checking roles and hostnames"
	local nodes
	nodes=$(cli "$WEST" "$NAME-0" CLUSTER NODES | tr -d '\r')
	echo "$nodes"
	[ "$(grep -c 'master' <<<"$nodes")" -eq 3 ] || fail "expected 3 primaries"
	local primaries mine
	primaries=$(grep 'master' <<<"$nodes")
	if grep -qv "\.east\.$NAME-headless" <<<"$primaries"; then
		fail "a primary is not in east"
	fi
	mine=$(grep myself <<<"$nodes")
	if ! grep -q "\.west\.$NAME-headless.* myself,slave " <<<"$mine"; then
		fail "west's node is not a replica"
	fi
	local exported
	exported=$(k "$WEST" -n "$NS" get valkeyglobal "$NAME" \
		-o jsonpath='{.status.conditions[?(@.type=="ServiceExported")].status}')
	[ "$exported" = True ] || fail "ServiceExported is $exported in west"

	log "writing in east, reading the replica in west"
	cli "$EAST" "$NAME-0" -c SET global-e2e hello >/dev/null
	# Pod i of west replicates shard i % 3, so some west pod holds the key's
	# shard; with READONLY a replica answers instead of redirecting.
	local got="" i
	for _ in $(seq 1 24); do
		for i in 0 1 2; do
			got=$(k "$WEST" -n "$NS" exec "$NAME-$i" -c valkey -- sh -c \
				'printf "READONLY\nGET global-e2e\n" | REDISCLI_AUTH="$VALKEY_PASSWORD" valkey-cli' 2>/dev/null |
				tr -d '\r' | tail -n 1 || true)
			[ "$got" = hello ] && break 2
		done
		sleep 5
	done
	[ "$got" = hello ] || fail "the key never reached a west replica (last read: '$got')"
	echo "ok: west replica serves the key"

	log "PASS"
}

# read_replica <profile> <key> prints the key as one of the member's
# replicas serves it (READONLY), or nothing.
read_replica() {
	local i got
	for i in 0 1 2; do
		got=$(k "$1" -n "$NS" exec "$NAME-$i" -c valkey -- sh -c \
			'printf "READONLY\nGET %s\n" "$1" | REDISCLI_AUTH="$VALKEY_PASSWORD" valkey-cli' _ "$2" 2>/dev/null |
			tr -d '\r' | tail -n 1 || true)
		if [ -n "$got" ] && [ "$got" != "(nil)" ] && ! grep -q MOVED <<<"$got"; then
			echo "$got"
			return
		fi
	done
}
replica_has() { [ "$(read_replica "$1" "$2")" = "$3" ]; }

# owns_every_shard <profile> holds when each of the member's three pods is a
# primary owning slots.
owns_every_shard() {
	local i mine
	for i in 0 1 2; do
		mine=$(cli "$1" "$NAME-$i" CLUSTER NODES | tr -d '\r' | grep myself) || return 1
		# id addr flags primary ping pong epoch state slot...
		[ "$(awk '{print $3}' <<<"$mine")" = myself,master ] || return 1
		[ "$(awk '{print NF}' <<<"$mine")" -ge 9 ] || return 1
	done
}

# all_replicas <profile> holds when every pod of the member is a replica.
all_replicas() {
	local i nodes
	for i in 0 1 2; do
		nodes=$(cli "$1" "$NAME-$i" CLUSTER NODES | tr -d '\r') || return 1
		grep -q 'myself,slave ' <<<"$nodes" || return 1
	done
}

# east_failing_in_west holds once west's nodes flag every east primary.
east_failing_in_west() {
	[ "$(cli "$WEST" "$NAME-0" CLUSTER NODES | tr -d '\r' | grep "\.east\.$NAME-headless" |
		grep master | grep -c 'fail')" -eq 3 ]
}

condition() {
	k "$1" -n "$NS" get valkeyglobal "$NAME" -o jsonpath="{.status.conditions[?(@.type==\"$2\")].$3}"
}
condition_is() { [ "$(condition "$1" "$2" status)" = "$3" ]; }
promoted_epoch() { [ "$(k "$1" -n "$NS" get valkeyglobal "$NAME" -o jsonpath='{.status.promotedEpoch}')" = "$2" ]; }

# test_promotion kills the home cluster outright (its node container is
# paused, so no preStop hook runs and its primaries keep their data), moves
# the home to west in west's copy of the ValkeyGlobal, then brings east back
# with its stale copy. East must be fenced: its nodes rejoin as replicas and
# its operator does not take the shards back.
test_promotion() {
	log "writing a key in east and waiting for west to replicate it"
	cli "$EAST" "$NAME-0" -c SET before-promotion kept >/dev/null
	wait_for 120 "west replicates the key" replica_has "$WEST" before-promotion kept ||
		fail "the key never reached west"

	log "killing the home cluster: pausing $EAST"
	docker pause "$EAST" >/dev/null
	wait_for 180 "west flags east's primaries" east_failing_in_west || fail "west never flagged east's primaries"

	log "promoting west in west's copy of the ValkeyGlobal (home west, homeEpoch 2)"
	k "$WEST" -n "$NS" patch valkeyglobal "$NAME" --type merge -p '{"spec":{"home":"west","homeEpoch":2}}'
	wait_for 300 "west owns every shard" owns_every_shard "$WEST" || fail "west did not take over the shards"
	wait_for 120 "west records promotedEpoch 2" promoted_epoch "$WEST" 2 || fail "promotion not recorded"
	condition_is "$WEST" SplitHome False || fail "west reports SplitHome"
	local got
	got=$(cli "$WEST" "$NAME-0" -c GET before-promotion | tr -d '\r')
	[ "$got" = kept ] || fail "west lost the key written before the promotion (got '$got')"
	echo "ok: west serves the key written in east"
	cli "$WEST" "$NAME-0" -c SET after-promotion written-in-west >/dev/null
	echo "ok: west takes writes"

	log "bringing $EAST back with its stale copy (home east, homeEpoch 1)"
	docker unpause "$EAST" >/dev/null
	wait_for 300 "east is fenced (SplitHome)" condition_is "$EAST" SplitHome True || fail "east was not fenced"
	condition "$EAST" SplitHome message
	echo
	wait_for 300 "east's nodes rejoin as replicas" all_replicas "$EAST" || fail "east's nodes did not become replicas"
	# Give east's operator a few reconciles to (wrongly) fail the shards back.
	sleep 60
	owns_every_shard "$WEST" || fail "east took a shard back from west"
	echo "ok: west still owns every shard"

	log "updating east's copy of the ValkeyGlobal"
	k "$EAST" -n "$NS" patch valkeyglobal "$NAME" --type merge -p '{"spec":{"home":"west","homeEpoch":2}}'
	wait_for 180 "east no longer fenced" condition_is "$EAST" SplitHome False || fail "east still fenced"
	wait_for 420 "east Ready" ready "$EAST" || fail "east never became Ready as a satellite"
	wait_for 120 "east replicates the key written in west" replica_has "$EAST" after-promotion written-in-west ||
		fail "the key written in west never reached east"
	owns_every_shard "$WEST" || fail "west lost a shard after east caught up"

	log "PASS (promotion)"
}

down() {
	for p in "$EAST" "$WEST"; do
		log "deleting minikube profile $p"
		minikube delete -p "$p" || true
	done
}

case ${1:-all} in
up) up ;;
deploy) deploy ;;
test) test_global ;;
promote) test_promotion ;;
down) down ;;
all)
	up
	deploy
	test_global
	test_promotion
	[ -n "${KEEP:-}" ] || down
	;;
*)
	echo "usage: $0 up|deploy|test|promote|down|all" >&2
	exit 2
	;;
esac
