package controller

import (
	"context"
	"fmt"
	"slices"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/log"

	hyperv1 "hyperspike.io/valkey-operator/api/v1"
	"hyperspike.io/valkey-operator/internal/cluster"
	"hyperspike.io/valkey-operator/internal/resources"
)

// repairRollout replaces the pods that can't start on a pod template that has
// since been changed. A rollout only goes on while every pod is Ready, and
// the StatefulSet controller leaves the pods below the partition alone, so
// the correction of a broken template would otherwise never reach the pods
// that template broke.
//
// Such a pod goes back to the template the rollout started from, and is then
// rolled in its turn. One that is next in turn, or that the first template
// broke already, gets the new template at once: the partition is lowered past
// it first. That takes every pod above it to be on the new template or
// broken too, so no pod that works is replaced here.
func (r *ValkeyReconciler) repairRollout(ctx context.Context, valkey *hyperv1.Valkey) error {
	w := r.workload(valkey)
	st, err := w.load(ctx)
	if err != nil || st == nil {
		return err
	}
	if !gatedRollout(valkey) || st.settling || st.revision == "" || !st.held() && !st.rolling {
		return nil
	}
	partition := st.partition
	broken, err := r.brokenPods(ctx, valkey, st)
	if err != nil {
		return err
	}
	if !slices.Contains(broken, true) {
		return nil
	}

	next := partition
	for next > 0 && letsPass(st.nodes[next-1], broken[next-1]) {
		next--
	}
	if next < partition {
		// The pods are deleted once the StatefulSet controller has seen it,
		// or they would come back as they were.
		log.FromContext(ctx).Info("letting broken pods take the new pod template", "partition", next)
		return w.release(ctx, st, next)
	}
	for idx, node := range st.nodes {
		pod := node.pod
		if !broken[idx] || !node.released && node.current {
			// The latter would come back the same.
			continue
		}
		if err := r.Delete(ctx, pod, client.Preconditions{UID: &pod.UID}); client.IgnoreNotFound(err) != nil {
			return fmt.Errorf("replacing pod %s, which can't start: %w", pod.Name, err)
		}
		sessionFrom(ctx).changed()
		r.Recorder.Eventf(valkey, nil, corev1.EventTypeNormal, "Rolling", "Rollout", "%s",
			fmt.Sprintf("Replacing pod %s, which can't start on a pod template that has been changed since", pod.Name))
	}
	return nil
}

// brokenPods reports which of the workload's nodes, by index, have a pod
// that can't start on a template that isn't the latest and can be deleted.
// One whose server runs only counts if repairRollout may replace it: asking
// for that hands its shard over.
func (r *ValkeyReconciler) brokenPods(ctx context.Context, valkey *hyperv1.Valkey, st *workloadState) (broken []bool, err error) {
	broken = make([]bool, len(st.nodes))
	whole := true
	for _, node := range st.nodes {
		whole = whole && node.pod != nil && node.pod.DeletionTimestamp == nil
	}
	// From the top, as a rollout goes. Only one pod whose server runs is
	// replaced at a time, and only while no other is missing.
	for idx := len(st.nodes) - 1; idx >= 0; idx-- {
		node := st.nodes[idx]
		pod := node.pod
		if pod == nil || node.updated || pod.DeletionTimestamp != nil || podReady(pod) || !podStuck(pod) {
			continue
		}
		running, ran := serverState(pod)
		var err error
		if !running || valkey.Spec.Standalone {
			broken[idx], err = r.losesNothing(ctx, valkey, ran)
		} else if whole && replaceable(st, broken, idx) {
			whole = false
			broken[idx], err = r.mayStop(ctx, valkey, st, idx)
		}
		if err != nil {
			return nil, err
		}
	}
	return broken, nil
}

// letsPass reports whether the node may be released for a node below it to
// be: no pod that works is replaced by it.
func letsPass(node workloadNode, broken bool) bool {
	return node.pod != nil && (broken || node.updated)
}

// replaceable reports whether repairRollout would replace the pod at idx if it
// is broken, given which of those above it are: it would come back on another
// template, or the node can be released.
func replaceable(st *workloadState, broken []bool, idx int) bool {
	if st.nodes[idx].released || !st.nodes[idx].current {
		return true
	}
	for above := idx + 1; above < st.partition; above++ {
		if !letsPass(st.nodes[above], broken[above]) {
			return false
		}
	}
	return true
}

func podRevision(pod *corev1.Pod) string {
	return pod.Labels[appsv1.ControllerRevisionHashLabelKey]
}

// stuckReasons are the reasons a container waits for that don't pass by
// themselves, or not soon.
var stuckReasons = []string{"ErrImagePull", "ImagePullBackOff", "InvalidImageName", "ErrImageNeverPull",
	"CreateContainerConfigError", "CreateContainerError", "RunContainerError", "CrashLoopBackOff"}

// podStuck reports whether the pod can't be scheduled, or one of its
// containers can't start. A pod that isn't Ready for another reason (it is
// starting, or syncing) isn't.
func podStuck(pod *corev1.Pod) bool {
	for _, c := range pod.Status.Conditions {
		if c.Type == corev1.PodScheduled && c.Status == corev1.ConditionFalse && c.Reason == corev1.PodReasonUnschedulable {
			return true
		}
	}
	return slices.ContainsFunc(slices.Concat(pod.Status.InitContainerStatuses, pod.Status.ContainerStatuses),
		func(c corev1.ContainerStatus) bool {
			return c.State.Waiting != nil && slices.Contains(stuckReasons, c.State.Waiting.Reason)
		})
}

// serverState reports whether the pod's server runs, and whether it ever did.
func serverState(pod *corev1.Pod) (running, ran bool) {
	for _, c := range pod.Status.ContainerStatuses {
		if c.Name == resources.Valkey {
			running = c.State.Running != nil
			ran = running || c.State.Terminated != nil || c.LastTerminationState.Terminated != nil || c.RestartCount > 0
		}
	}
	return running, ran
}

// losesNothing reports whether a pod whose server is down can be deleted. On
// emptyDir its data goes with it, so the others must serve all of it. (Any
// rollout of a standalone server on emptyDir loses the data.)
func (r *ValkeyReconciler) losesNothing(ctx context.Context, valkey *hyperv1.Valkey, ran bool) (bool, error) {
	if !ran || valkey.Spec.EmptyDir == nil || valkey.Spec.Standalone {
		return true, nil
	}
	snap, err := r.observe(ctx, valkey)
	if err != nil {
		return false, err
	}
	return cluster.CoversAllSlots(snap.Connected()), nil
}

// mayStop reports whether a pod can be deleted whose server runs: it is
// another container that can't start. That takes what a rollout asks for (see
// rolloutBlocked), other than that every pod is Ready; a primary is handed
// over first, or, without replicas, taken over by a surge pod.
func (r *ValkeyReconciler) mayStop(ctx context.Context, valkey *hyperv1.Valkey, st *workloadState, idx int) (bool, error) {
	snap, err := r.observe(ctx, valkey)
	if err != nil {
		return false, err
	}
	i := slices.IndexFunc(snap.Nodes, func(n *cluster.Node) bool { return n.Index == idx })
	if i < 0 || !snap.Nodes[i].Connected {
		return false, nil
	}
	if resources.ReplicaCount(valkey) == 0 && snap.Nodes[i].OwnsSlots() {
		// There is nothing to hand over to but a surge pod, which is
		// reconcileSurge's to do: it starts one although this pod isn't
		// Ready (see surgeTakesOver). Without surge pods the shard is down
		// while the pod restarts, as in any rollout of such a Valkey (see
		// stepRollout); on emptyDir its data would be lost too.
		if surgeEligible(valkey) || valkey.Spec.EmptyDir != nil {
			return false, nil
		}
		surging, err := r.surgeInProgress(ctx, valkey)
		return err == nil && !surging, err
	}
	shards := int(resources.ShardCount(valkey))
	if valkey.Spec.Global != nil || resources.ReplicaCount(valkey) == 0 {
		// The primaries may be in another member, or surge pods.
		shards = -1
	}
	if reason := snap.Unreplicated(shards); reason != "" {
		log.FromContext(ctx).V(1).Info("not replacing a broken pod yet", "ordinal", idx, "reason", reason)
		return false, nil
	}
	reason, err := r.handOffPrimary(ctx, valkey, st, idx)
	return err == nil && reason == "", err
}
