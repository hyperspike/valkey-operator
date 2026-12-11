package controller

import (
	"context"
	"fmt"
	"net"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/log"

	hyperv1 "hyperspike.io/valkey-operator/api/v1"
	"hyperspike.io/valkey-operator/internal/resources"
)

// The StatefulSet controller replaces the next pod as soon as the previous
// one is Ready. That is long before a replacement has resynced (with an
// emptyDir it comes back empty, and the only copy of its data is on the other
// nodes of its shard), and it deletes primaries without handing their slots
// over, so each costs its shard a cluster-node-timeout of failed writes.
// Instead the operator holds every template change behind a RollingUpdate
// partition and lowers it one pod at a time, only while the cluster is
// healthy and every replica is in sync. Before a primary is replaced it is
// failed over gracefully to a synced replica, so the pod that goes away is
// always a replica.
//
// A standalone server on a volume is left to the StatefulSet: it has no
// replica to wait for or hand over to.

// nonTemplateReasons are StatefulSet update reasons that do not change the
// pod template and so start no rollout.
var nonTemplateReasons = map[string]bool{
	"replicas":           true,
	"pvcRetentionPolicy": true,
}

// templateChanged reports whether any of the update reasons changes the pod
// template.
func templateChanged(reasons []string) bool {
	return slices.ContainsFunc(reasons, func(r string) bool { return !nonTemplateReasons[r] })
}

// gatedRollout reports whether the operator paces template rollouts itself:
// for every cluster, and for a standalone server whose data is on an emptyDir.
func gatedRollout(valkey *hyperv1.Valkey) bool {
	return !valkey.Spec.Standalone || valkey.Spec.EmptyDir != nil
}

// holdRollout prepares the update strategy of the desired StatefulSet. For a
// gated rollout it keeps the live partition and, when the pod template
// changes, raises it to the current pod count so no pod is replaced until
// advanceRollout steps it down.
func holdRollout(valkey *hyperv1.Valkey, existing, desired *appsv1.StatefulSet, reasons []string) {
	if !gatedRollout(valkey) {
		return
	}
	desired.Spec.UpdateStrategy = *existing.Spec.UpdateStrategy.DeepCopy()
	if !templateChanged(reasons) {
		return
	}
	partition := int32(0)
	if existing.Spec.Replicas != nil {
		partition = *existing.Spec.Replicas
	}
	desired.Spec.UpdateStrategy = appsv1.StatefulSetUpdateStrategy{
		Type:          appsv1.RollingUpdateStatefulSetStrategyType,
		RollingUpdate: &appsv1.RollingUpdateStatefulSetStrategy{Partition: &partition},
	}
}

// statefulSetRolling reports whether the StatefulSet still has pods to move
// to its latest template, whoever paces the rollout: the StatefulSet
// controller (a standalone server on a PVC) or the partition, once
// advanceRollout has stepped it down to 0 and the last pod is still being
// replaced.
func statefulSetRolling(sts *appsv1.StatefulSet) bool {
	if sts.Status.ObservedGeneration < sts.Generation {
		return true
	}
	if sts.Status.UpdateRevision != "" && sts.Status.UpdateRevision != sts.Status.CurrentRevision {
		return true
	}
	replicas := int32(1)
	if sts.Spec.Replicas != nil {
		replicas = *sts.Spec.Replicas
	}
	return sts.Status.UpdateRevision != "" && sts.Status.UpdatedReplicas < replicas
}

// advanceRollout lowers the partition of a held rollout by one pod once
// every pod already rolled is updated and Ready, the cluster has the expected
// primaries, every replica is in sync, and the next pod is not a primary
// (handOffPrimary fails it over first). It reports whether a rollout is still
// in progress, including one the StatefulSet controller paces itself.
func (r *ValkeyReconciler) advanceRollout(ctx context.Context, valkey *hyperv1.Valkey) (bool, error) {
	logger := log.FromContext(ctx)
	sts := &appsv1.StatefulSet{}
	if err := r.Get(ctx, types.NamespacedName{Namespace: valkey.Namespace, Name: valkey.Name}, sts); err != nil {
		return false, client.IgnoreNotFound(err)
	}
	ru := sts.Spec.UpdateStrategy.RollingUpdate
	if !gatedRollout(valkey) || ru == nil || ru.Partition == nil || *ru.Partition == 0 {
		return statefulSetRolling(sts), nil
	}
	if sts.Status.ObservedGeneration < sts.Generation {
		return true, nil
	}
	if sts.Status.UpdateRevision != "" && sts.Status.UpdateRevision == sts.Status.CurrentRevision {
		// Every pod already runs the latest template.
		r.failovers.clear(valkey)
		return false, r.setPartition(ctx, sts, 0)
	}
	replicas := int32(0)
	if sts.Spec.Replicas != nil {
		replicas = *sts.Spec.Replicas
	}
	partition := min(*ru.Partition, replicas)

	if reason, err := r.rolloutBlocked(ctx, valkey, sts, partition); err != nil || reason != "" {
		if reason != "" {
			logger.Info("holding rollout", "partition", partition, "reason", reason)
		}
		return true, err
	}
	if surgeEligible(valkey) {
		// Start temporary copies first. Reconcile hands the rollout to
		// reconcileSurge from here on.
		return true, r.startSurge(ctx, valkey, sts)
	}
	if reason, err := r.stepRollout(ctx, valkey, sts, partition); err != nil || reason != "" {
		if reason != "" {
			logger.Info("holding rollout", "partition", partition, "reason", reason)
		}
		return true, err
	}
	return true, nil
}

// stepRollout replaces the next pod of a held rollout, whose gate
// (rolloutBlocked) is open: a primary is handed over first, then the
// partition is lowered by one. It returns why it may not do so yet, or "".
func (r *ValkeyReconciler) stepRollout(ctx context.Context, valkey *hyperv1.Valkey, sts *appsv1.StatefulSet, partition int32) (string, error) {
	next := partition - 1
	if next < 0 {
		next = 0
	}
	if !valkey.Spec.Standalone {
		if reason, err := r.handOffPrimary(ctx, valkey, sts, int(next)); err != nil || reason != "" {
			return reason, err
		}
	}
	if err := r.setPartition(ctx, sts, next); err != nil {
		return "", err
	}
	pod := fmt.Sprintf("%s-%d", valkey.Name, next)
	switch {
	case valkey.Spec.Standalone:
		// There is no replica to resync from: the new pod starts empty.
		r.Recorder.Eventf(valkey, nil, corev1.EventTypeWarning, "Rolling", "Rollout", "%s",
			fmt.Sprintf("Replacing pod %s; standalone with emptyDir has no replica, so its data is lost", pod))
	case resources.ReplicaCount(valkey) == 0:
		msg := fmt.Sprintf("Replacing pod %s; with no replicas its shard is unavailable until the pod is back", pod)
		if valkey.Spec.EmptyDir != nil {
			msg += ", and on emptyDir its data is lost"
		}
		r.Recorder.Eventf(valkey, nil, corev1.EventTypeWarning, "Rolling", "Rollout", "%s", msg)
	case valkey.Spec.EmptyDir != nil:
		r.Recorder.Eventf(valkey, nil, corev1.EventTypeNormal, "Rolling", "Rollout", "%s",
			fmt.Sprintf("Replacing pod %s; its data is resynced from its shard", pod))
	default:
		r.Recorder.Eventf(valkey, nil, corev1.EventTypeNormal, "Rolling", "Rollout", "%s",
			fmt.Sprintf("Replacing replica pod %s", pod))
	}
	return "", nil
}

// failoverTimeout is how long a planned failover may take before it is
// reported and sent again.
const failoverTimeout = 30 * time.Second

// handOffPrimary makes sure the pod with the given ordinal is not a primary
// before it is replaced. A slot-owning primary is failed over gracefully
// (CLUSTER FAILOVER, which waits for the replica to catch up, so no write is
// lost) to its best synced replica. It returns why the pod may not be
// replaced yet, or "": the failover is never escalated to a TAKEOVER or a
// plain delete.
func (r *ValkeyReconciler) handOffPrimary(ctx context.Context, valkey *hyperv1.Valkey, sts *appsv1.StatefulSet, idx int) (string, error) {
	nodes, closeNodes, err := r.getClusterNodes(ctx, valkey, resources.SelectorLabels(valkey))
	defer closeNodes()
	if err != nil {
		return "", err
	}
	all := make([]*valkeyNode, 0, len(nodes))
	var target *valkeyNode
	for _, n := range nodes {
		all = append(all, n)
		if n.index == idx {
			target = n
		}
	}
	if target == nil || !target.connected {
		return fmt.Sprintf("%s-%d is not reachable", valkey.Name, idx), nil
	}
	if !target.isPrimary() || len(target.slots) == 0 {
		r.failovers.clear(valkey)
		return "", nil
	}
	updated, err := r.updatedPods(ctx, valkey, sts)
	if err != nil {
		return "", err
	}
	to := failoverCandidate(target, all, updated)
	if to == nil {
		if resources.ReplicaCount(valkey) == 0 {
			// Nothing to hand over to; advanceRollout warns about the outage.
			return "", nil
		}
		return fmt.Sprintf("primary %s has no synced replica to hand over to", target.name), nil
	}
	if started, ok := r.failovers.get(valkey, target.name); ok {
		if time.Since(started) < failoverTimeout {
			return fmt.Sprintf("waiting for %s to take over from %s", to.name, target.name), nil
		}
		r.Recorder.Eventf(valkey, nil, corev1.EventTypeWarning, "FailoverTimeout", "Rollout", "%s",
			fmt.Sprintf("Planned failover of %s did not complete within %s; retrying", target.name, failoverTimeout))
	}
	if err := to.client.Do(ctx, to.client.B().ClusterFailover().Build()).Error(); err != nil {
		return "", fmt.Errorf("failing over %s to %s: %w", target.name, to.name, err)
	}
	r.failovers.set(valkey, target.name)
	r.Recorder.Eventf(valkey, nil, corev1.EventTypeNormal, "Failover", "Rollout", "%s",
		fmt.Sprintf("Handing primary %s over to %s before replacing it", target.name, to.name))
	return fmt.Sprintf("waiting for %s to take over from %s", to.name, target.name), nil
}

// failoverCandidate picks the replica a primary hands over to: a connected,
// fully synced replica of it, preferring one already on the new template (it
// won't be replaced later in the rollout, so the shard isn't failed over
// twice), then the most data processed, then the lowest ordinal.
func failoverCandidate(primary *valkeyNode, nodes []*valkeyNode, updated map[string]bool) *valkeyNode {
	var best *valkeyNode
	for _, n := range nodes {
		if n == primary || !n.connected || n.isPrimary() || n.primary != primary.id || !n.synced {
			continue
		}
		if best == nil || betterCandidate(n, best, updated) {
			best = n
		}
	}
	return best
}

func betterCandidate(a, b *valkeyNode, updated map[string]bool) bool {
	if updated[a.name] != updated[b.name] {
		return updated[a.name]
	}
	if a.replOffset != b.replOffset {
		return a.replOffset > b.replOffset
	}
	return a.index < b.index
}

// updatedPods returns the names of the pods already on the StatefulSet's
// update revision.
func (r *ValkeyReconciler) updatedPods(ctx context.Context, valkey *hyperv1.Valkey, sts *appsv1.StatefulSet) (map[string]bool, error) {
	pods := &corev1.PodList{}
	if err := r.List(ctx, pods, client.InNamespace(valkey.Namespace), client.MatchingLabels(resources.SelectorLabels(valkey))); err != nil {
		return nil, err
	}
	out := map[string]bool{}
	for i := range pods.Items {
		if sts.Status.UpdateRevision != "" && pods.Items[i].Labels[appsv1.ControllerRevisionHashLabelKey] == sts.Status.UpdateRevision {
			out[pods.Items[i].Name] = true
		}
	}
	return out, nil
}

// failoverTracker remembers when a planned failover was sent, per Valkey, so
// a slow one is waited for rather than sent on every reconcile. It is only a
// timer: after an operator restart the failover is simply sent again, which
// is harmless.
type failoverTracker struct {
	mu      sync.Mutex
	pending map[types.NamespacedName]pendingFailover
}

type pendingFailover struct {
	pod string
	at  time.Time
}

func (t *failoverTracker) get(valkey *hyperv1.Valkey, pod string) (time.Time, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	p, ok := t.pending[client.ObjectKeyFromObject(valkey)]
	if !ok || p.pod != pod {
		return time.Time{}, false
	}
	return p.at, true
}

func (t *failoverTracker) set(valkey *hyperv1.Valkey, pod string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.pending == nil {
		t.pending = map[types.NamespacedName]pendingFailover{}
	}
	t.pending[client.ObjectKeyFromObject(valkey)] = pendingFailover{pod: pod, at: time.Now()}
}

func (t *failoverTracker) clear(valkey *hyperv1.Valkey) {
	t.mu.Lock()
	defer t.mu.Unlock()
	delete(t.pending, client.ObjectKeyFromObject(valkey))
}

// rolloutBlocked returns why the next pod may not be replaced yet, or "".
func (r *ValkeyReconciler) rolloutBlocked(ctx context.Context, valkey *hyperv1.Valkey, sts *appsv1.StatefulSet, partition int32) (string, error) {
	pods := &corev1.PodList{}
	if err := r.List(ctx, pods, client.InNamespace(valkey.Namespace), client.MatchingLabels(resources.SelectorLabels(valkey))); err != nil {
		return "", err
	}
	replicas := 0
	if sts.Spec.Replicas != nil {
		replicas = int(*sts.Spec.Replicas)
	}
	seen := 0
	for i := range pods.Items {
		pod := &pods.Items[i]
		idx, err := stsPodIndex(pod.Name)
		if err != nil || idx >= replicas {
			continue
		}
		seen++
		if pod.DeletionTimestamp != nil || !podReady(pod) {
			return pod.Name + " is not Ready", nil
		}
		if idx >= int(partition) && pod.Labels[appsv1.ControllerRevisionHashLabelKey] != sts.Status.UpdateRevision {
			return pod.Name + " has not been updated yet", nil
		}
	}
	if seen != replicas {
		return fmt.Sprintf("%d of %d pods exist", seen, replicas), nil
	}
	return r.replicationBlocked(ctx, valkey)
}

// replicationBlocked checks that the cluster has one primary per shard and
// that every replica has a live, fully synced link: only then does each
// shard's data survive the loss of any one pod.
func (r *ValkeyReconciler) replicationBlocked(ctx context.Context, valkey *hyperv1.Valkey) (string, error) {
	pods, err := r.getPodIPs(ctx, valkey)
	if err != nil {
		return "", err
	}
	primaries := 0
	for ip, pod := range pods {
		vc, err := r.getClient(ctx, valkey, net.JoinHostPort(ip, strconv.Itoa(resources.ValkeyPort)))
		if err != nil {
			return fmt.Sprintf("%s unreachable: %v", pod, err), nil
		}
		info, err := vc.Do(ctx, vc.B().Info().Section("replication").Build()).ToString()
		vc.Close()
		if err != nil {
			return fmt.Sprintf("%s: info replication: %v", pod, err), nil
		}
		f := infoFields(info)
		switch f["role"] {
		case infoRolePrimary:
			primaries++
		case infoRoleReplica:
			if f["master_link_status"] != "up" {
				return pod + " has no link to its primary", nil
			}
			if f["master_sync_in_progress"] != "0" {
				return pod + " is still syncing from its primary", nil
			}
		default:
			return fmt.Sprintf("%s reports role %q", pod, f["role"]), nil
		}
	}
	if primaries != int(resources.ShardCount(valkey)) {
		return fmt.Sprintf("%d primaries, want %d", primaries, resources.ShardCount(valkey)), nil
	}
	return "", nil
}

// setPartition sets the StatefulSet's RollingUpdate partition.
func (r *ValkeyReconciler) setPartition(ctx context.Context, sts *appsv1.StatefulSet, partition int32) error {
	patch := client.MergeFrom(sts.DeepCopy())
	sts.Spec.UpdateStrategy.Type = appsv1.RollingUpdateStatefulSetStrategyType
	sts.Spec.UpdateStrategy.RollingUpdate = &appsv1.RollingUpdateStatefulSetStrategy{Partition: &partition}
	return r.Patch(ctx, sts, patch)
}

// infoFields parses INFO output into its key/value pairs.
func infoFields(info string) map[string]string {
	out := map[string]string{}
	for _, line := range strings.Split(info, "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(strings.TrimPrefix(line, "txt:")), ":")
		if ok {
			out[k] = v
		}
	}
	return out
}

// podReady reports whether the pod's Ready condition is True.
func podReady(pod *corev1.Pod) bool {
	for _, c := range pod.Status.Conditions {
		if c.Type == corev1.PodReady {
			return c.Status == corev1.ConditionTrue
		}
	}
	return false
}
