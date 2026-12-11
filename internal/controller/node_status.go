package controller

import (
	"context"
	"net"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/log"

	hyperv1 "hyperspike.io/valkey-operator/api/v1"
	globalcfg "hyperspike.io/valkey-operator/cfg"
	"hyperspike.io/valkey-operator/internal/resources"
)

const (
	nodeRolePrimary = "primary"
	nodeRoleReplica = "replica"

	// infoRoleReplica is how INFO replication names a replica.
	infoRoleReplica = "slave"

	// infoRolePrimary is how INFO replication and ROLE name a primary.
	infoRolePrimary = "master"

	// nodeProbeInterval is the least time between two node probes of the
	// same Valkey on the not-ready and surge paths. Those requeue every few
	// seconds, and a probe dials every pod, waiting out the dial timeout for
	// each one that is down.
	nodeProbeInterval = 30 * time.Second
)

// nodeProbeTracker remembers when each Valkey's nodes were last probed for
// status.nodes, so the fast requeue paths don't probe on every pass.
type nodeProbeTracker struct {
	mu   sync.Mutex
	last map[types.NamespacedName]time.Time
}

// due reports whether the Valkey's nodes may be probed now, and if so
// records that they are being probed.
func (t *nodeProbeTracker) due(valkey *hyperv1.Valkey, now time.Time) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	key := client.ObjectKeyFromObject(valkey)
	if last, ok := t.last[key]; ok && now.Sub(last) < nodeProbeInterval {
		return false
	}
	if t.last == nil {
		t.last = map[types.NamespacedName]time.Time{}
	}
	t.last[key] = now
	return true
}

// probed records that the Valkey's nodes were just probed.
func (t *nodeProbeTracker) probed(valkey *hyperv1.Valkey, now time.Time) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.last == nil {
		t.last = map[types.NamespacedName]time.Time{}
	}
	t.last[client.ObjectKeyFromObject(valkey)] = now
}

// refreshNodeStatus probes the nodes into valkey.Status.Nodes; the status is
// written with the rest when the reconcile ends, and only if it changed. With
// throttle set it skips the probe if one ran less than nodeProbeInterval ago;
// the caller is a path that requeues quickly.
func (r *ValkeyReconciler) refreshNodeStatus(ctx context.Context, valkey *hyperv1.Valkey, throttle bool) {
	now := time.Now()
	if throttle {
		if !r.nodeProbes.due(valkey, now) {
			return
		}
	} else {
		// The throttled paths count from this probe too.
		r.nodeProbes.probed(valkey, now)
	}
	setNodeStatus(valkey, r.observeNodes(ctx, valkey))
}

// nodeStatusRefresh is how often a healthy Valkey is reconciled again so
// status.nodes picks up changes that raise no Kubernetes event, such as a
// failover where every pod stays ready. 0 turns it off.
func (r *ValkeyReconciler) nodeStatusRefresh() time.Duration {
	if r.GlobalConfig == nil {
		return globalcfg.DefaultNodeStatusRefresh
	}
	return r.GlobalConfig.NodeStatusRefresh
}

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
	nodes, closeNodes, err := r.getClusterNodes(ctx, valkey, resources.SelectorLabels(valkey))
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
	if err := r.List(ctx, pods, client.InNamespace(valkey.Namespace), client.MatchingLabels(resources.SelectorLabels(valkey))); err != nil {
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
		vc, err := r.getClient(ctx, valkey, net.JoinHostPort(n.ip, strconv.Itoa(resources.ValkeyPort)))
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
