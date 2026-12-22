/*
Copyright 2024.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package resources

import (
	"fmt"
	"maps"
	"os"
	"strings"

	hyperv1 "hyperspike.io/valkey-operator/api/v1"
)

const (
	DefaultVolumeSize = "8Gi"
	Metrics           = "metrics"
	LoadBalancer      = "LoadBalancer"
	ValkeyProxy       = "valkey-proxy"
	Valkey            = "valkey"
	ValkeyPort        = 6379
	// DefaultProxyImage is the default image for the proxy
	DefaultProxyImage = "envoyproxy/envoy:v1.40.2"
)

// Names and paths shared between the objects.
const (
	// LabelName is the app.kubernetes.io/name label every child carries.
	LabelName          = "app.kubernetes.io/name"
	PortName           = "tcp-valkey"
	BusPortName        = "tcp-valkey-bus"
	metricsPortName    = "valkey-metrics"
	metricsPort        = 9121
	tlsVolumeName      = "valkey-tls"
	tlsCertsMountPath  = "/etc/valkey/certs"
	DataVolumeName     = "valkey-data"
	dataMountPath      = "/data"
	emptyDirVolumeName = "empty-dir"
	ValkeyConfPath     = "/valkey/etc/valkey.conf"
	// envYes is the truthy value the valkey container scripts expect in env vars.
	envYes = "yes"
	// envTLSEnabled tells the scripts whether to speak TLS.
	envTLSEnabled = "VALKEY_TLS_ENABLED"
	// envExporterAddr is the address the metrics exporter reads.
	envExporterAddr = "REDIS_ADDR"
	// ACL rules more than one internal user has.
	aclNoCommands     = "-@all"
	aclInfo           = "+info"
	scriptsVolumeName = "scripts"
	tmpMountPath      = "/tmp"
)

// ShardCount is the number of primaries the Valkey runs. A standalone server
// always has exactly one, whatever spec.nodes says (which defaults to 3).
func ShardCount(valkey *hyperv1.Valkey) int32 {
	if valkey.Spec.Standalone {
		return 1
	}
	return valkey.Spec.Shards
}

// ReplicaCount is the number of replicas per shard; 0 for standalone, but
// with sentinel, whose primary has replicas.
func ReplicaCount(valkey *hyperv1.Valkey) int32 {
	if valkey.Spec.Standalone && valkey.Spec.Sentinel == nil {
		return 0
	}
	return valkey.Spec.Replicas
}

// PodCount is the number of pods the Valkey runs.
func PodCount(valkey *hyperv1.Valkey) int32 {
	return ShardCount(valkey) * (ReplicaCount(valkey) + 1)
}

// SelectorLabels are the stable labels used to select a cluster's pods. They
// never include the CR's own labels: selectors on StatefulSets and Deployments
// are immutable, so a label added to the CR would otherwise block every update.
func SelectorLabels(valkey *hyperv1.Valkey) map[string]string {
	return map[string]string{
		LabelName:                     Valkey,
		"app.kubernetes.io/instance":  valkey.Name,
		"app.kubernetes.io/component": Valkey,
	}
}

// ComponentSelector is SelectorLabels with a different component.
func ComponentSelector(valkey *hyperv1.Valkey, component string) map[string]string {
	l := SelectorLabels(valkey)
	l["app.kubernetes.io/component"] = component
	return l
}

// Labels are the labels of the Valkey's objects: the Valkey's own, and the
// ones the operator selects them by.
func Labels(valkey *hyperv1.Valkey) map[string]string {
	l := make(map[string]string)
	for k, v := range valkey.Labels {
		// Skip applyset ownership labels — these are injected by tools like
		// KRO, ArgoCD, or kubectl apply --prune. Propagating them to child
		// resources (Services, StatefulSets) causes the tool to treat those
		// children as managed, leading to unintended pruning.
		if strings.HasPrefix(k, "applyset.kubernetes.io/") {
			continue
		}
		l[k] = v
	}
	l[LabelName] = Valkey
	l["app.kubernetes.io/instance"] = valkey.Name
	l["app.kubernetes.io/component"] = Valkey
	return l
}

// The annotations the operator keeps its upgrade state in (see
// internal/controller/upgrade.go): on the StatefulSet in the shared model,
// and on the Valkey itself in the PerNode one.
const (
	OperatorAnnotation          = "hyperspike.io/operator"
	PendingUpgradeAnnotation    = "hyperspike.io/pending-upgrade"
	UpgradingAnnotation         = "hyperspike.io/upgrading"
	AppliedGenerationAnnotation = "hyperspike.io/applied-generation"
)

// upgradeState reports whether k is one of the operator's upgrade
// annotations, which describe the workload and not the pods.
func upgradeState(k string) bool {
	switch k {
	case OperatorAnnotation, PendingUpgradeAnnotation, UpgradingAnnotation, AppliedGenerationAnnotation:
		return true
	}
	return false
}

// annotations returns the Valkey CR's annotations, filtering out
// applyset.kubernetes.io/* entries for the same reason as Labels, and the
// upgrade state a PerNode Valkey carries: copied into the pod templates, it
// would make the templates of nodes created at different times differ.
func annotations(valkey *hyperv1.Valkey) map[string]string {
	if len(valkey.Annotations) == 0 {
		return nil
	}
	a := make(map[string]string, len(valkey.Annotations))
	for k, v := range valkey.Annotations {
		if strings.HasPrefix(k, "applyset.kubernetes.io/") || upgradeState(k) {
			continue
		}
		a[k] = v
	}
	if len(a) == 0 {
		return nil
	}
	return a
}

// MergeLabels returns a new map with desired laid over existing. It never
// modifies existing, which is often shared with other objects' metadata.
func MergeLabels(existing, desired map[string]string) map[string]string {
	out := make(map[string]string, len(existing)+len(desired))
	maps.Copy(out, existing)
	maps.Copy(out, desired)
	return out
}

// clusterDomain is the DNS domain of the Kubernetes cluster: spec.clusterDomain
// (which the CRD defaults to cluster.local), else the operator's
// CLUSTER_DOMAIN, else cluster.local. It is never written back to the spec:
// the spec belongs to whoever applies it, and a controller that rewrites it
// fights GitOps tools over the field.
func ClusterDomain(valkey *hyperv1.Valkey) string {
	if valkey.Spec.ClusterDomain != "" {
		return valkey.Spec.ClusterDomain
	}
	if d := os.Getenv("CLUSTER_DOMAIN"); d != "" {
		return d
	}
	return "cluster.local"
}

// HeadlessDomain is the clusterset name of a member's headless Service.
func HeadlessDomain(valkey *hyperv1.Valkey, member, domain string) string {
	return fmt.Sprintf("%s.%s-headless.%s.svc.%s", member, valkey.Name, valkey.Namespace, domain)
}

// GlobalLBConfigMapName is the ConfigMap that lists each pod's LoadBalancer
// IP, mounted into the pods at globalLBMountPath.
func GlobalLBConfigMapName(valkey *hyperv1.Valkey) string {
	return valkey.Name + "-global-lb"
}

// GlobalLBMountPath is where a pod finds its LoadBalancer IP, in the file
// named after the pod.
const GlobalLBMountPath = "/valkey/global-lb"

// Global is what a member of a global Valkey adds to its pods.
type Global struct {
	// LocalDomain is the clusterset domain the member's pods announce
	// themselves under: a pod's hostname is <pod>.<LocalDomain>.
	LocalDomain string
	// LoadBalancer is set when the members reach each other through a
	// LoadBalancer per pod (network LoadBalancer).
	LoadBalancer bool
}
