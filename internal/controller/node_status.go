package controller

import (
	"context"
	"strings"
	"sync"
	"time"

	"k8s.io/apimachinery/pkg/api/equality"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/log"

	hyperv1 "hyperspike.io/valkey-operator/api/v1"
	globalcfg "hyperspike.io/valkey-operator/cfg"
	"hyperspike.io/valkey-operator/internal/cluster"
	"hyperspike.io/valkey-operator/internal/resources"
)

const (
	nodeRolePrimary = "primary"
	nodeRoleReplica = "replica"

	// nodeProbeInterval is the least time between two node probes of the
	// same Valkey on the not-ready and surge paths. Those requeue every few
	// seconds, and a probe dials every pod, waiting out the dial timeout for
	// each one that is down.
	nodeProbeInterval = 30 * time.Second

	// nodeProbeChangedInterval is that least time for a reconcile that
	// changed the cluster: what the last probe said no longer holds, but a
	// reshard changes it and requeues every second.
	nodeProbeChangedInterval = 5 * time.Second
)

// nodeProbeTracker remembers when each Valkey's nodes were last probed for
// status.nodes, so the fast requeue paths don't probe on every pass.
type nodeProbeTracker struct {
	mu   sync.Mutex
	last map[types.NamespacedName]time.Time
}

// due reports whether the Valkey's nodes were last probed at least every ago,
// and if so records that they are being probed now.
func (t *nodeProbeTracker) due(valkey *hyperv1.Valkey, now time.Time, every time.Duration) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	key := client.ObjectKeyFromObject(valkey)
	if last, ok := t.last[key]; ok && now.Sub(last) < every {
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
// every set it skips the probe if one ran less than every ago, unless this
// reconcile already knows what the nodes report; the caller is a path that
// requeues quickly.
func (r *ValkeyReconciler) refreshNodeStatus(ctx context.Context, valkey *hyperv1.Valkey, every time.Duration) {
	now := time.Now()
	if every > 0 && sessionFrom(ctx).snapshot(resources.Valkey) == nil {
		if !r.nodeProbes.due(valkey, now, every) {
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
// failover where every pod stays ready, and status.configDrift a CONFIG SET
// made by hand. 0 turns it off.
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
	snap, err := r.observe(ctx, valkey)
	if err != nil {
		log.FromContext(ctx).Error(err, "failed to observe nodes")
		return valkey.Status.Nodes
	}
	return nodeStatuses(snap)
}

// setNodeStatus stores nodes in status.nodes and reports whether they changed.
func setNodeStatus(valkey *hyperv1.Valkey, nodes []hyperv1.NodeStatus) bool {
	if equality.Semantic.DeepEqual(valkey.Status.Nodes, nodes) {
		return false
	}
	valkey.Status.Nodes = nodes
	return true
}

// nodeStatuses turns the operator's view of the nodes into status.nodes,
// ordered by pod ordinal. It leaves out the replication offset and anything
// else that changes on every read, so status is only written when the
// cluster's shape changes.
func nodeStatuses(snap *cluster.Snapshot) []hyperv1.NodeStatus {
	if len(snap.Nodes) == 0 {
		return nil
	}
	podByID := make(map[string]string, len(snap.Nodes))
	// A standalone replica names its primary by address: a Valkey with
	// sentinel's by its pod's DNS name, <pod>.<name>-headless...
	podByHost := make(map[string]string, len(snap.Nodes))
	for _, n := range snap.Nodes {
		if n.ID != "" {
			podByID[n.ID] = n.Name
		}
		podByHost[n.Name] = n.Name
		if n.IP != "" {
			podByHost[n.IP] = n.Name
		}
	}

	out := make([]hyperv1.NodeStatus, 0, len(snap.Nodes))
	for _, n := range snap.Nodes {
		s := hyperv1.NodeStatus{
			Name:      n.Name,
			ID:        n.ID,
			Reachable: n.Connected,
			Host:      n.Host,
			Zone:      n.Zone,
		}
		if n.Connected {
			replica := n.Role == cluster.RoleReplica
			if !snap.Standalone {
				replica = !n.IsPrimary()
			}
			if replica {
				s.Role = nodeRoleReplica
				s.Synced = n.Synced
				if p, ok := podByID[n.Primary]; ok {
					s.Primary = p
				} else {
					s.Primary = n.Primary
				}
				if snap.Standalone && n.PrimaryHost != "" {
					pod, _, _ := strings.Cut(n.PrimaryHost, ".")
					if p, ok := podByHost[pod]; ok {
						s.Primary = p
					} else if p, ok := podByHost[n.PrimaryHost]; ok {
						s.Primary = p
					} else {
						s.Primary = n.PrimaryHost
					}
				}
			} else {
				s.Role = nodeRolePrimary
				s.Slots = cluster.FormatSlots(n.Slots)
			}
		}
		out = append(out, s)
	}
	return out
}
