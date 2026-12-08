package controller

import (
	"context"
	"net"
	"sort"
	"strconv"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/log"

	hyperv1 "hyperspike.io/valkey-operator/api/v1"
)

const (
	nodeRolePrimary = "primary"
	nodeRoleReplica = "replica"

	// infoRoleReplica is how INFO replication names a replica.
	infoRoleReplica = "slave"

	// nodeStatusRefresh is how often a healthy Valkey is reconciled again so
	// status.nodes picks up changes that raise no Kubernetes event.
	nodeStatusRefresh = time.Minute
)

// observeNodes asks every pod about itself for status.nodes. It only reports:
// a pod that can't be read is listed as unreachable, and if the pods can't be
// listed the previous status is kept.
func (r *ValkeyReconciler) observeNodes(ctx context.Context, valkey *hyperv1.Valkey) []hyperv1.NodeStatus {
	logger := log.FromContext(ctx)
	if valkey.Spec.Standalone {
		nodes, err := r.standaloneNodes(ctx, valkey)
		if err != nil {
			logger.Error(err, "failed to observe nodes")
			return valkey.Status.Nodes
		}
		return nodeStatuses(nodes, true)
	}
	nodes, closeNodes, err := r.getClusterNodes(ctx, valkey, selectorLabels(valkey))
	if err != nil {
		logger.Error(err, "failed to observe nodes")
		return valkey.Status.Nodes
	}
	defer closeNodes()
	return nodeStatuses(nodes, false)
}

// setNodeStatus stores nodes in status.nodes and reports whether they changed.
func setNodeStatus(valkey *hyperv1.Valkey, nodes []hyperv1.NodeStatus) bool {
	if equality.Semantic.DeepEqual(valkey.Status.Nodes, nodes) {
		return false
	}
	valkey.Status.Nodes = nodes
	return true
}

// standaloneNodes reads INFO from each pod of a standalone Valkey. Its servers
// run with cluster mode off, so getClusterNodes' CLUSTER NODES would fail.
func (r *ValkeyReconciler) standaloneNodes(ctx context.Context, valkey *hyperv1.Valkey) (map[string]*valkeyNode, error) {
	pods := &corev1.PodList{}
	if err := r.List(ctx, pods, client.InNamespace(valkey.Namespace), client.MatchingLabels(selectorLabels(valkey))); err != nil {
		return nil, err
	}
	nodes := make(map[string]*valkeyNode, len(pods.Items))
	for i := range pods.Items {
		pod := &pods.Items[i]
		idx, _ := stsPodIndex(pod.Name)
		n := &valkeyNode{name: pod.Name, index: idx, ip: pod.Status.PodIP, host: pod.Spec.NodeName}
		nodes[pod.Name] = n
		if n.ip == "" {
			continue
		}
		vc, err := r.getClient(ctx, valkey, net.JoinHostPort(n.ip, strconv.Itoa(ValkeyPort)))
		if err != nil || vc == nil {
			continue
		}
		info, err := vc.Do(ctx, vc.B().Info().Section("replication").Build()).ToString()
		vc.Close()
		if err != nil {
			continue
		}
		_ = n.readInfo(info)
		n.connected = n.role != ""
	}
	zones := r.hostZones(ctx, nodes)
	for _, n := range nodes {
		n.zone = zones[n.host]
	}
	return nodes, nil
}

// nodeStatuses turns the operator's view of the nodes into status.nodes,
// ordered by pod ordinal. It leaves out the replication offset and anything
// else that changes on every read, so status is only written when the
// cluster's shape changes.
func nodeStatuses(nodes map[string]*valkeyNode, standalone bool) []hyperv1.NodeStatus {
	if len(nodes) == 0 {
		return nil
	}
	podByID := make(map[string]string, len(nodes))
	for _, n := range nodes {
		if n.id != "" {
			podByID[n.id] = n.name
		}
	}
	ordered := make([]*valkeyNode, 0, len(nodes))
	for _, n := range nodes {
		ordered = append(ordered, n)
	}
	sort.Slice(ordered, func(i, j int) bool {
		if ordered[i].index != ordered[j].index {
			return ordered[i].index < ordered[j].index
		}
		return ordered[i].name < ordered[j].name
	})

	out := make([]hyperv1.NodeStatus, 0, len(ordered))
	for _, n := range ordered {
		s := hyperv1.NodeStatus{
			Name:      n.name,
			ID:        n.id,
			Reachable: n.connected,
			Host:      n.host,
			Zone:      n.zone,
		}
		if n.connected {
			replica := n.role == infoRoleReplica
			if !standalone {
				replica = !n.isPrimary()
			}
			if replica {
				s.Role = nodeRoleReplica
				s.Synced = n.synced
				if p, ok := podByID[n.primary]; ok {
					s.Primary = p
				} else {
					s.Primary = n.primary
				}
			} else {
				s.Role = nodeRolePrimary
				s.Slots = formatSlots(n.slots)
			}
		}
		out = append(out, s)
	}
	return out
}

// formatSlots renders slot ranges the way CLUSTER NODES does, comma-separated.
func formatSlots(ranges []slotRange) string {
	parts := make([]string, 0, len(ranges))
	for _, r := range ranges {
		if r.start == r.end {
			parts = append(parts, strconv.Itoa(r.start))
			continue
		}
		parts = append(parts, strconv.Itoa(r.start)+"-"+strconv.Itoa(r.end))
	}
	return strings.Join(parts, ",")
}
