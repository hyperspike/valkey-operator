package controller

import (
	"context"
	"fmt"
	"sync"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/log"

	hyperv1 "hyperspike.io/valkey-operator/api/v1"
	"hyperspike.io/valkey-operator/internal/cluster"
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

// gatedRollout reports whether the operator paces template rollouts itself:
// for every cluster, and for a standalone server whose data is on an emptyDir.
func gatedRollout(valkey *hyperv1.Valkey) bool {
	return !valkey.Spec.Standalone || valkey.Spec.EmptyDir != nil
}

// liveStrategy is the update strategy to apply while the pod template stays
// the same: for a gated rollout the live one, with the partition a rollout in
// progress has reached. It is always spelled out: a partition left behind by
// setPartition would otherwise outlive the gate.
func liveStrategy(valkey *hyperv1.Valkey, existing *appsv1.StatefulSet) appsv1.StatefulSetUpdateStrategy {
	partition := int32(0)
	if ru := existing.Spec.UpdateStrategy.RollingUpdate; gatedRollout(valkey) && ru != nil && ru.Partition != nil {
		partition = *ru.Partition
	}
	return partitioned(partition)
}

// holdAll is the update strategy to apply with a new pod template: it raises
// the partition to the current pod count, so no pod is replaced until
// advanceRollout steps it down.
func holdAll(existing *appsv1.StatefulSet) appsv1.StatefulSetUpdateStrategy {
	return partitioned(ptr.Deref(existing.Spec.Replicas, 0))
}

func partitioned(partition int32) appsv1.StatefulSetUpdateStrategy {
	return appsv1.StatefulSetUpdateStrategy{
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

// podsToRoll is how many pods of the StatefulSet don't run its latest
// template yet.
func podsToRoll(sts *appsv1.StatefulSet) int32 {
	if sts.Status.UpdateRevision == sts.Status.CurrentRevision {
		return 0
	}
	return max(podsToReplace(sts)-sts.Status.UpdatedReplicas, 0)
}

// podsToReplace is how many of the StatefulSet's pods a new template
// replaces: those it has and keeps. The pods a scale up adds start on the
// new template.
func podsToReplace(sts *appsv1.StatefulSet) int32 {
	return min(ptr.Deref(sts.Spec.Replicas, 1), sts.Status.Replicas)
}

// rolloutUnfinished reports whether a rollout the operator paces still has
// pods to replace. The partition reaching 0 doesn't end it: that is what has
// the last pod replaced.
func (r *ValkeyReconciler) rolloutUnfinished(ctx context.Context, valkey *hyperv1.Valkey) (bool, error) {
	sts := &appsv1.StatefulSet{}
	if err := r.Get(ctx, client.ObjectKeyFromObject(valkey), sts); err != nil {
		return false, client.IgnoreNotFound(err)
	}
	return gatedRollout(valkey) && (rolloutHeld(sts) || statefulSetRolling(sts)), nil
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
			logger.V(1).Info("holding rollout", "partition", partition, "reason", reason)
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
			logger.V(1).Info("holding rollout", "partition", partition, "reason", reason)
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
	snap, err := r.observe(ctx, valkey)
	if err != nil {
		return "", err
	}
	var target *cluster.Node
	for _, n := range snap.Nodes {
		if n.Index == idx {
			target = n
		}
	}
	if target == nil || !target.Connected {
		return fmt.Sprintf("%s-%d is not reachable", valkey.Name, idx), nil
	}
	if !target.OwnsSlots() {
		r.failovers.clear(valkey)
		return "", nil
	}
	updated, err := r.updatedPods(ctx, valkey, sts)
	if err != nil {
		return "", err
	}
	to := failoverCandidate(target, snap.Nodes, updated)
	if to == nil {
		if resources.ReplicaCount(valkey) == 0 {
			// Nothing to hand over to; advanceRollout warns about the outage.
			return "", nil
		}
		return fmt.Sprintf("primary %s has no synced replica to hand over to", target.Name), nil
	}
	if started, ok := r.failovers.get(valkey, target.Name); ok {
		if time.Since(started) < failoverTimeout {
			return fmt.Sprintf("waiting for %s to take over from %s", to.Name, target.Name), nil
		}
		r.Recorder.Eventf(valkey, nil, corev1.EventTypeWarning, "FailoverTimeout", "Rollout", "%s",
			fmt.Sprintf("Planned failover of %s did not complete within %s; retrying", target.Name, failoverTimeout))
	}
	if err := to.Failover(ctx); err != nil {
		return "", fmt.Errorf("failing over %s to %s: %w", target.Name, to.Name, err)
	}
	r.failovers.set(valkey, target.Name)
	countFailover(valkey, failoverRollout)
	r.Recorder.Eventf(valkey, nil, corev1.EventTypeNormal, "Failover", "Rollout", "%s",
		fmt.Sprintf("Handing primary %s over to %s before replacing it", target.Name, to.Name))
	return fmt.Sprintf("waiting for %s to take over from %s", to.Name, target.Name), nil
}

// failoverCandidate picks the replica a primary hands over to: a connected,
// fully synced replica of it, preferring one already on the new template (it
// won't be replaced later in the rollout, so the shard isn't failed over
// twice), then the most data processed, then the lowest ordinal.
func failoverCandidate(primary *cluster.Node, nodes []*cluster.Node, updated map[string]bool) *cluster.Node {
	var best *cluster.Node
	for _, n := range nodes {
		if n == primary || !n.Connected || n.IsPrimary() || n.Primary != primary.ID || !n.Synced {
			continue
		}
		if best == nil || betterCandidate(n, best, updated) {
			best = n
		}
	}
	return best
}

func betterCandidate(a, b *cluster.Node, updated map[string]bool) bool {
	if updated[a.Name] != updated[b.Name] {
		return updated[a.Name]
	}
	if a.ReplOffset != b.ReplOffset {
		return a.ReplOffset > b.ReplOffset
	}
	return a.Index < b.Index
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
		idx, err := cluster.PodIndex(pod.Name)
		if err != nil || idx >= replicas {
			continue
		}
		seen++
		if pod.DeletionTimestamp != nil || !podReady(pod) && !surgeTakesOver(valkey, sts, pod) {
			return pod.Name + " is not Ready", nil
		}
		if idx >= int(partition) && pod.Labels[appsv1.ControllerRevisionHashLabelKey] != sts.Status.UpdateRevision {
			return pod.Name + " has not been updated yet", nil
		}
	}
	if seen != replicas {
		return fmt.Sprintf("%d of %d pods exist", seen, replicas), nil
	}

	// Only if the cluster has one primary per shard, and every replica has a
	// live, fully synced link, does each shard's data survive the loss of any
	// one pod. Asked again here rather than taken from earlier in the
	// reconcile: this is what allows a pod to be deleted.
	snap, err := r.observeAfresh(ctx, valkey, resources.Valkey)
	if err != nil {
		return "", err
	}
	shards := int(resources.ShardCount(valkey))
	if valkey.Spec.Global != nil {
		// The shards' primaries may all be in other members.
		shards = -1
	}
	return snap.Unreplicated(shards), nil
}

// surgeTakesOver reports whether a pod that isn't Ready may still let a surge
// rollout start: its server runs, another container can't start on the
// template the rollout replaces, and there are no replicas. Its shard is
// handed to a surge pod before it is replaced, as for any other pod.
// Waiting until it is Ready would be for good, and replacing it without the
// surge pod would take its shard down (see mayStop).
func surgeTakesOver(valkey *hyperv1.Valkey, sts *appsv1.StatefulSet, pod *corev1.Pod) bool {
	if !surgeEligible(valkey) || resources.ReplicaCount(valkey) > 0 ||
		podRevision(pod) == sts.Status.UpdateRevision || !podStuck(pod) {
		return false
	}
	running, _ := serverState(pod)
	return running
}

// setPartition sets the StatefulSet's RollingUpdate partition.
func (r *ValkeyReconciler) setPartition(ctx context.Context, sts *appsv1.StatefulSet, partition int32) error {
	patch := client.MergeFrom(sts.DeepCopy())
	sts.Spec.UpdateStrategy.Type = appsv1.RollingUpdateStatefulSetStrategyType
	sts.Spec.UpdateStrategy.RollingUpdate = &appsv1.RollingUpdateStatefulSetStrategy{Partition: &partition}
	return r.Patch(ctx, sts, patch)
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
