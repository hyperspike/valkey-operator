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
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/intstr"
	"k8s.io/utils/ptr"

	hyperv1 "hyperspike.io/valkey-operator/api/v1"
)

// A standalone Valkey with replicas runs one primary and replicas replicas
// of it, with cluster mode off. With sentinel the Sentinels fail it over
// (see sentinel.go); without, the operator does (OperatorFailover): it
// labels the primary's pod RoleLabel=primary, which the Valkey's Service
// selects, and the replicas' RoleLabel=replica, which <name>-replicas
// selects. Both kinds start their servers through replication.sh, as the
// replica of the primary there is, and announce their stable hostnames.

// Replicated reports whether the Valkey is a standalone primary with
// replicas, failed over by the Sentinels or by the operator.
func Replicated(valkey *hyperv1.Valkey) bool {
	return Sentinel(valkey) || OperatorFailover(valkey)
}

// OperatorFailover reports whether the operator fails the Valkey's primary
// over: it is standalone, with replicas and without sentinel.
func OperatorFailover(valkey *hyperv1.Valkey) bool {
	return valkey.Spec.Standalone && valkey.Spec.Sentinel == nil && valkey.Spec.Replicas > 0
}

const (
	// RoleLabel is the label the operator puts on the servers of an
	// OperatorFailover Valkey: RolePrimary on the primary's pod, which the
	// Valkey's Service selects, and RoleReplica on the others, which
	// <name>-replicas selects. A pod has none until the operator has seen
	// what its server is.
	RoleLabel   = "hyperspike.io/role"
	RolePrimary = "primary"
	RoleReplica = "replica"

	// FailoverAfter is how long the primary of an OperatorFailover Valkey
	// may be missing (no server reports itself the primary) before the
	// operator promotes a replica. A primary whose container restarts is
	// held back that long at least (see replication.sh), so that it
	// doesn't come back with its last snapshot and the replicas resync
	// from it.
	FailoverAfter = 10 * time.Second
)

// ReplicationEnv is the scripts ConfigMap's sentinel.env (the name
// replication.sh reads it by) for an OperatorFailover Valkey: the servers
// and the primary to start from. It names no Sentinel, which is how
// replication.sh and the preStop hook tell the operator's failover from
// the Sentinels'.
func ReplicationEnv(valkey *hyperv1.Valkey) string {
	servers := make([]string, PodCount(valkey))
	for i := range servers {
		servers[i] = ServerHost(valkey, i)
	}
	var b strings.Builder
	fmt.Fprintf(&b, "VALKEY_FAILOVER_AFTER=%d\n", FailoverAfter.Milliseconds())
	fmt.Fprintf(&b, "VALKEY_SERVER_PORT=%d\n", ValkeyPort)
	fmt.Fprintf(&b, "VALKEY_SERVER_SUFFIX=%s\n", valkey.Name+"-headless"+svcSuffix(valkey))
	fmt.Fprintf(&b, "VALKEY_PRIMARY_DEFAULT=%s\n", ServerHost(valkey, 0))
	fmt.Fprintf(&b, "VALKEY_SERVER_HOSTS=\"%s\"\n", strings.Join(servers, " "))
	return b.String()
}

// ReplicationScripts are the scripts ConfigMap's keys a Replicated Valkey
// has beyond the ones every Valkey has.
func ReplicationScripts(valkey *hyperv1.Valkey) []string {
	if Sentinel(valkey) {
		return sentinelScripts
	}
	return []string{ReplicationScript}
}

// PrimarySelector selects the server the operator labelled the primary.
func PrimarySelector(valkey *hyperv1.Valkey) map[string]string {
	sel := SelectorLabels(valkey)
	sel[RoleLabel] = RolePrimary
	return sel
}

// replicaSelector selects the servers the operator labelled replicas.
func replicaSelector(valkey *hyperv1.Valkey) map[string]string {
	sel := SelectorLabels(valkey)
	sel[RoleLabel] = RoleReplica
	return sel
}

// ServerReplicasService is <name>-replicas of an OperatorFailover Valkey,
// for read-only clients: it reaches the servers labelled replicas. A replica
// out of sync still serves reads, from its last data, as Valkey replicas do
// (replica-serve-stale-data).
func ServerReplicasService(valkey *hyperv1.Valkey) *corev1.Service {
	return &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{
			Name:      ReplicasServiceName(valkey),
			Namespace: valkey.Namespace,
			Labels:    Labels(valkey),
		},
		Spec: corev1.ServiceSpec{
			Type: corev1.ServiceTypeClusterIP,
			Ports: []corev1.ServicePort{{
				Name:        PortName,
				Port:        ValkeyPort,
				TargetPort:  intstr.FromString(PortName),
				Protocol:    corev1.ProtocolTCP,
				AppProtocol: ptr.To(appProtocolTCP),
			}},
			Selector: replicaSelector(valkey),
		},
	}
}

// RoleLabels returns labels with RoleLabel set to role, or removed for "".
func RoleLabels(labels map[string]string, role string) map[string]string {
	out := maps.Clone(labels)
	if out == nil {
		out = map[string]string{}
	}
	if role == "" {
		delete(out, RoleLabel)
	} else {
		out[RoleLabel] = role
	}
	return out
}
