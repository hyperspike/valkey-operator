package controller

import (
	"context"
	"fmt"
	"net"
	"strconv"
	"strings"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/log"

	hyperv1 "hyperspike.io/valkey-operator/api/v1"
)

// With an emptyDir data volume a pod that is replaced comes back empty, and
// the only copy of its data is on the other nodes of its shard. The
// StatefulSet controller replaces the next pod as soon as the previous one is
// Ready, long before the operator has re-attached the empty node and it has
// resynced, so a plain rolling update can take out the last copy of a shard.
// Instead the operator holds every template change behind a RollingUpdate
// partition and lowers it one pod at a time, only while the cluster is
// healthy and every replica is in sync.

// nonTemplateReasons are StatefulSet update reasons that do not change the
// pod template and so start no rollout.
var nonTemplateReasons = map[string]bool{
	"replicas":           true,
	"pvcRetentionPolicy": true,
}

// holdRollout prepares the update strategy of the desired StatefulSet. For an
// emptyDir Valkey it keeps the live partition and, when the pod template
// changes, raises it to the current pod count so no pod is replaced until
// advanceRollout steps it down.
func holdRollout(valkey *hyperv1.Valkey, existing, desired *appsv1.StatefulSet, reasons []string) {
	if valkey.Spec.EmptyDir == nil {
		return
	}
	desired.Spec.UpdateStrategy = *existing.Spec.UpdateStrategy.DeepCopy()
	templateChanged := false
	for _, r := range reasons {
		if !nonTemplateReasons[r] {
			templateChanged = true
			break
		}
	}
	if !templateChanged {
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

// advanceRollout lowers the partition of a held emptyDir rollout by one pod
// once every pod already rolled is updated and Ready, the cluster has the
// expected primaries, and every replica is in sync. It reports whether a
// rollout is still in progress.
func (r *ValkeyReconciler) advanceRollout(ctx context.Context, valkey *hyperv1.Valkey) (bool, error) {
	if valkey.Spec.EmptyDir == nil {
		return false, nil
	}
	logger := log.FromContext(ctx)
	sts := &appsv1.StatefulSet{}
	if err := r.Get(ctx, types.NamespacedName{Namespace: valkey.Namespace, Name: valkey.Name}, sts); err != nil {
		return false, client.IgnoreNotFound(err)
	}
	ru := sts.Spec.UpdateStrategy.RollingUpdate
	if ru == nil || ru.Partition == nil || *ru.Partition == 0 {
		return false, nil
	}
	if sts.Status.ObservedGeneration < sts.Generation {
		return true, nil
	}
	if sts.Status.UpdateRevision != "" && sts.Status.UpdateRevision == sts.Status.CurrentRevision {
		// Every pod already runs the latest template.
		return false, r.setPartition(ctx, sts, 0)
	}
	replicas := int32(0)
	if sts.Spec.Replicas != nil {
		replicas = *sts.Spec.Replicas
	}
	partition := min(*ru.Partition, replicas)

	if reason, err := r.rolloutBlocked(ctx, valkey, sts, partition); err != nil || reason != "" {
		if reason != "" {
			logger.Info("holding emptyDir rollout", "partition", partition, "reason", reason)
		}
		return true, err
	}
	next := partition - 1
	if next < 0 {
		next = 0
	}
	if err := r.setPartition(ctx, sts, next); err != nil {
		return true, err
	}
	if valkey.Spec.Standalone {
		// There is no replica to resync from: the new pod starts empty.
		r.Recorder.Eventf(valkey, nil, corev1.EventTypeWarning, "Rolling", "Rollout", "%s",
			fmt.Sprintf("Replacing pod %s-%d; standalone with emptyDir has no replica, so its data is lost", valkey.Name, next))
		return true, nil
	}
	r.Recorder.Eventf(valkey, nil, corev1.EventTypeNormal, "Rolling", "Rollout", "%s",
		fmt.Sprintf("Replacing pod %s-%d; its data is resynced from its shard", valkey.Name, next))
	return true, nil
}

// rolloutBlocked returns why the next pod may not be replaced yet, or "".
func (r *ValkeyReconciler) rolloutBlocked(ctx context.Context, valkey *hyperv1.Valkey, sts *appsv1.StatefulSet, partition int32) (string, error) {
	pods := &corev1.PodList{}
	if err := r.List(ctx, pods, client.InNamespace(valkey.Namespace), client.MatchingLabels(selectorLabels(valkey))); err != nil {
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
		vc, err := r.getClient(ctx, valkey, net.JoinHostPort(ip, strconv.Itoa(ValkeyPort)))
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
		case "master":
			primaries++
		case "slave":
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
	if primaries != int(shardCount(valkey)) {
		return fmt.Sprintf("%d primaries, want %d", primaries, shardCount(valkey)), nil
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
