#!/bin/sh


export CILIUM_CLI_MODE=classic
# $0, not BASH_SOURCE, and no &>: /bin/sh may be dash, where neither works.
export SCRIPT_DIR=$( cd -- "$( dirname -- "$0" )" >/dev/null 2>&1 && pwd )


# kpr_start starts a minikube profile with no kube-proxy and a blank CNI,
# for Cilium to take over (kpr_cilium).
#
#   kpr_start <profile> <cluster name> <pod CIDR> <service CIDR> [static IP]
#
# The DNS domain is cluster.<cluster name>. A static IP on the north-south
# network keeps several profiles from being handed the same address.
kpr_start() {
	profile=$1
	name=$2
	podcidr=$3
	servicecidr=$4
	staticip=${5:-}

	echo "---
kind: ConfigMap
apiVersion: v1
metadata:
  name: blank-cni
  namespace: kube-system
data:
  description: This CM intentionally left blank to fake out minikube/kubeadm
" > blank.yaml
	minikube start --memory "${MEMORY:-4g}" --container-runtime=cri-o \
		--kubernetes-version=v${K8S_VERSION} \
		--extra-config kubeadm.pod-network-cidr=$podcidr \
		--service-cluster-ip-range $servicecidr \
		--extra-config kubeadm.skip-phases=addon/kube-proxy \
		--network north-south \
		--subnet 10.59.0.0/16 \
		--host-only-cidr 10.59.0.0/16 \
		${staticip:+--static-ip $staticip} \
		--dns-domain cluster.$name --cni=blank.yaml --profile=$profile
}

# kpr_cilium installs Cilium in a profile started by kpr_start, as its CNI
# and kube-proxy replacement, in native routing mode.
#
#   kpr_cilium <profile> <cluster name> <cluster id> <pod CIDR> [extra helm args...]
#
# The cluster name is Cilium's cluster.name, the ClusterMesh name.
kpr_cilium() {
	profile=$1
	name=$2
	clusterid=$3
	podcidr=$4
	shift 4

	helm repo add cilium https://helm.cilium.io/ || true
	helm repo update cilium
	chartdir=$(mktemp -d)
	helm pull cilium/cilium --version "${CILIUM_VERSION}" --untar --untardir "$chartdir"

	echo "---
apiVersion: v1
kind: ConfigMap
metadata:
  name: bgp-config
  namespace: kube-system
data:
  config.yaml: |
    peers: []
    #- peer-address: 10.0.0.1
    #  peer-asn: 64512
    #  my-asn: 64512
    address-pools: []
    #- name: default
    #  protocol: bgp
    #  addresses:
    #  - 192.168.39.0/24
---
" > .cni-$profile.yaml
	helm template cilium "$chartdir/cilium" --validate --version ${CILIUM_VERSION} --namespace kube-system \
		--set cluster.name=$name \
		--set cluster.id=$clusterid \
		--set externalIPs.enabled=true \
		--set ipam.operator.clusterPoolIPv4PodCIDRList=$podcidr  \
		--set ipv4NativeRoutingCIDR=10.0.0.0/8 \
		--set routingMode="native" \
		--set autoDirectNodeRoutes=true \
		--set operator.replicas=1 \
		--set socketLB.enabled=true \
		--set kubeProxyReplacement=true \
		--set k8sServiceHost=$(minikube ip -p $profile) \
		--set hubble.relay.enabled=true \
		--set hubble.peerService.clusterDomain=cluster.$name \
		--set hubble.ui.enabled=true \
		--set hubble.metrics.enableOpenMetrics=true \
		--set hubble.metrics.enabled="{dns,drop,tcp,flow,port-distribution,icmp,httpV2:exemplars=true;labelsContext=source_ip\,source_namespace\,source_workload\,destination_ip\,destination_namespace\,destination_workload\,traffic_direction}" \
		--set ingressController.enabled=true \
		--set ingressController.loadbalancerMode=dedicated \
		--set ingressController.secretsNamespace.name=kube-system \
		--set ingressController.secretsNamespace.create=false \
		--set localRedirectPolicy=true \
		--set l2announcements.enabled=true \
		--set l2podAnnouncements.enabled=true \
		--set 'l2podAnnouncements.interfacePattern=^eth0$' \
		--set loadBalancer.l7.backend=envoy \
		--set-string extraConfig.enable-envoy-config=true \
		--set socketLB.hostNamespaceOnly=true \
		--set hostPort.enabled=true \
		--set externalIPs.enabled=true \
		--set bgpControlPlane.enabled=true \
		--set endpointRoutes.enabled=true \
		--set nodePort.enabled=true \
		--set k8sServicePort=8443 "$@" >> .cni-$profile.yaml
		#--set authentication.enabled=true \
		#--set authentication.mutual.spire.enabled=true \
		#--set authentication.mutual.spire.install.enabled=true \
		#--set authentication.mutual.spire.serverAddress=spire-server.cilium-spire.svc.cluster.$name:8081 \
		#--set tunnel=disabled \
		#--set tunnelProtocol="" \
		#--set endpointStatus.enabled=true \
		#--set endpointStatus.status=policy \
		#--set clustermesh.useAPIServer=true \
		#--set clustermesh.config.enabled=true \
		#--set encryption.enabled=true \
		#--set encryption.type=wireguard \
		#--set encryption.nodeEncryption=true \
		#--set encryption.wireguard.userspaceFallback=true \
		#--set clustermesh.config.domain=$name.mesh.cilium.io \
		#--set clustermesh.apiserver.kvstoremesh.enabled=true \
		#--set clustermesh.apiserver.replicas=3 \
	minikube kubectl -p $profile -- apply -f .cni-$profile.yaml
	rm -rf "$chartdir"
}

# bootcluster_kpr starts a kube-proxy-less profile with Cilium and adds
# worker nodes.
#
#   bootcluster_kpr <profile> <cluster name> <cluster id> <pod CIDR> \
#     <service CIDR> <extra nodes> [extra helm args...]
bootcluster_kpr() {
	profile=$1
	name=$2
	clusterid=$3
	podcidr=$4
	servicecidr=$5
	extranodes=$6
	shift 6
	kpr_start "$profile" "$name" "$podcidr" "$servicecidr"
	kpr_cilium "$profile" "$name" "$clusterid" "$podcidr" "$@"
	i=0
	while [ $i -lt "$extranodes" ]; do
		minikube node add -p $profile
		i=$((i+1))
	done
	# sleep 15 #@TODO build a watch loop
}

bootcluster_linux() {
	bootcluster_kpr "$1" "$1" "$2" "$3" "$4" 2
}

# mesh starts two kube-proxy-less clusters, east and west, on the same
# docker network and joins them with Cilium ClusterMesh and the MCS API, for
# a global Valkey (docs/design/multi-cluster.md). With NORTH set it starts a
# third, north, and meshes all three. The Cilium cluster names are the
# ValkeyGlobal member names: MCS serves each pod as
# <pod>.<cluster name>.<service>.<namespace>.svc.clusterset.local.
#
#   EAST=vk-east WEST=vk-west [NORTH=vk-north] MEMORY=2500m hack/minikube.sh mesh
#
# The mesh is configured statically in the Helm values (no cilium
# clustermesh enable/connect, which need a Helm release): each cluster's
# clustermesh-apiserver listens on NodePort 32379 of its static node IP,
# each lists the other in clustermesh.config, and one shared CA signs the
# Helm-generated certificates on both sides. It works on macOS too (docker
# driver). The current kube context is put back afterwards: minikube start
# switches it.
mesh() {
	set -e
	east=${EAST:-vk-east}
	west=${WEST:-vk-west}
	north=${NORTH:-}
	east_ip=${EAST_IP:-10.59.0.10}
	west_ip=${WEST_IP:-10.59.0.20}
	north_ip=${NORTH_IP:-10.59.0.30}
	port=32379
	# <profile> <name> <id> <pod CIDR> <node IP>, one line per cluster.
	clusters="$east east 1 10.101.0.0/16 $east_ip
$west west 2 10.102.0.0/16 $west_ip"
	if [ -n "$north" ]; then
		clusters="$clusters
$north north 3 10.103.0.0/16 $north_ip"
	fi
	profiles=$(echo "$clusters" | awk '{print $1}')
	prev=$(kubectl config current-context 2>/dev/null || true)
	restore() { [ -n "$prev" ] && kubectl config use-context "$prev" >/dev/null; }
	trap restore EXIT

	cadir=$(mktemp -d)
	openssl req -x509 -newkey rsa:2048 -nodes -days 30 -subj "/CN=Cilium CA" \
		-keyout "$cadir/ca.key" -out "$cadir/ca.crt" 2>/dev/null
	ca_cert=$(base64 < "$cadir/ca.crt" | tr -d '\n')
	ca_key=$(base64 < "$cadir/ca.key" | tr -d '\n')
	rm -rf "$cadir"

	# The loops read the cluster list on fd 3: the commands inside read
	# stdin themselves.
	while read -r p name _ cidr ip <&3; do
		kpr_start "$p" "$name" "$cidr" 10.96.0.0/16 "$ip"
	done 3<<EOF
$clusters
EOF

	while read -r p name id cidr _ <&3; do
		# Every other cluster, as clustermesh.config entries.
		peers=""
		i=0
		for peer in $(echo "$clusters" | awk -v me="$name" '$2 != me {print $2 "=" $5}'); do
			peers="$peers --set clustermesh.config.clusters[$i].name=${peer%%=*}"
			peers="$peers --set clustermesh.config.clusters[$i].ips[0]=${peer#*=}"
			peers="$peers --set clustermesh.config.clusters[$i].port=$port"
			i=$((i + 1))
		done
		# Only the pod CIDRs are routed natively: with the node subnet in
		# it too, pods reach the other cluster's nodes (its clustermesh
		# apiserver) unmasqueraded, from addresses that cluster can't
		# route back to until the mesh is up.
		# shellcheck disable=SC2086 # word-split the peer flags on purpose
		kpr_cilium "$p" "$name" "$id" "$cidr" \
			--set ipv4NativeRoutingCIDR=10.100.0.0/14 \
			--set tls.ca.cert="$ca_cert" \
			--set tls.ca.key="$ca_key" \
			--set clustermesh.useAPIServer=true \
			--set clustermesh.apiserver.service.type=NodePort \
			--set clustermesh.apiserver.service.nodePort=$port \
			--set clustermesh.apiserver.tls.auto.enabled=true \
			--set clustermesh.apiserver.tls.auto.method=helm \
			--set clustermesh.config.enabled=true \
			$peers \
			--set clustermesh.enableEndpointSliceSynchronization=true \
			--set clustermesh.mcsapi.enabled=true \
			--set clustermesh.mcsapi.corednsAutoConfigure.enabled=true \
			--set clustermesh.mcsapi.corednsAutoConfigure.coredns.clusterDomain=cluster.$name
	done 3<<EOF
$clusters
EOF
	for p in $profiles; do
		cilium status --context "$p" --wait --wait-duration 10m
	done
	# The CoreDNS MCS autoconfig job is a Helm hook; applied with the rest
	# of the chart it starts before the CNI and gives up. Run it again now
	# Cilium is up, so CoreDNS serves clusterset.local.
	for p in $profiles; do
		kubectl --context "$p" -n kube-system delete job cilium-coredns-mcsapi-autoconfig --ignore-not-found
		kubectl --context "$p" apply -f ".cni-$p.yaml" -l k8s-app=cilium-coredns-mcsapi-autoconfig
		kubectl --context "$p" -n kube-system wait --for=condition=complete --timeout=300s \
			job/cilium-coredns-mcsapi-autoconfig
	done
	for p in $profiles; do
		cilium clustermesh status --context "$p" --wait --wait-duration 5m
	done
}

bootcluster_macos() {
	name=$1
	clusterid=$2
	podcidr=$3
	servicecidr=$4

	minikube start --memory 4g --container-runtime=cri-o \
		--kubernetes-version=v${K8S_VERSION} \
		--extra-config kubeadm.pod-network-cidr=$podcidr \
		--service-cluster-ip-range $servicecidr \
		--network north-south \
		--subnet 10.59.0.0/16 \
		--host-only-cidr 10.59.0.0/16 \
		--dns-domain cluster.$name --cni=cilium --profile=$name
}

addons() {
	kubectl delete pod -l k8s-app=kube-dns -n kube-system
	minikube addons enable registry -p north --images='Registry=docker.io/registry:2.8.3,KubeRegistryProxy=gcr.io/k8s-minikube/kube-registry-proxy:0.0.9'
	# use the addon, but through a tunnel
	#minikube addons enable ingress  -p north
	#kubectl get svc -n ingress-nginx ingress-nginx-controller  -o yaml > .ingress.yaml
	#sed -i'' -e 's/NodePort/LoadBalancer/' -e '/allocateNode/d' .ingress.yaml
	#kubectl apply -f .ingress.yaml
	#kubectl apply -f scripts/ingress.yaml
	#kubectl delete po -n ingress-nginx -l app.kubernetes.io/component=controller
	kubectl delete pod -l k8s-app=kube-dns -n kube-system
	kubectl get deployment -n kube-system coredns -o yaml > .coredns.yaml
	sed -i'' -e 's/\(replicas:\).*/\1\ 2/' .coredns.yaml
	kubectl apply -f .coredns.yaml
	#kubectl apply -f $SCRIPT_DIR/postgres-operator.yaml
	#kubectl apply -f $SCRIPT_DIR/minikube-pvc-hack.yaml
	if [ ! -z ${TLS} ]; then
		if [ -z "${CERTMANAGER_VERSION}" ]; then
			CERTMANAGER_VERSION=$(curl -s https://api.github.com/repos/cert-manager/cert-manager/releases/latest | jq -cr .tag_name)
		fi
		kubectl apply -f https://github.com/cert-manager/cert-manager/releases/download/${CERTMANAGER_VERSION}/cert-manager.yaml
		rc=1
		tries=0
		while [ $rc -ne 0 ] && [ $tries -ne 25 ]; do
			sleep 1
			kubectl apply -f $SCRIPT_DIR/issuer.yaml
			rc=$?
			tries=$((tries+1))
		done
		if [ $rc -ne 0 ]; then
			echo "Failed to create cert-manager issuer"
			exit 1
		fi
	fi
	if [ ! -z ${PROMETHEUS} ]; then
		LATEST=$(curl -s https://api.github.com/repos/prometheus-operator/prometheus-operator/releases/latest | jq -cr .tag_name)
		curl -sL https://github.com/prometheus-operator/prometheus-operator/releases/download/${LATEST}/bundle.yaml | kubectl create -f -
		kubectl apply -f $SCRIPT_DIR/prometheus.yaml
	fi
}

if [ "${1:-}" = mesh ]; then
	mesh
	exit 0
fi

OS=$(uname)

if [ "$OS" = "Darwin" ]; then
	bootcluster_macos north 1 10.60.0.0/16 10.96.0.0/16
elif [ "$OS" = "Linux" ]; then
	bootcluster_linux north 1 10.60.0.0/16 10.96.0.0/16
else
	echo "Unsupported OS"
	exit 1
fi

addons
