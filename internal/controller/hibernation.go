package controller

import (
	"context"
	"fmt"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/log"

	hyperv1 "hyperspike.io/valkey-operator/api/v1"
	"hyperspike.io/valkey-operator/internal/resources"
)

// HibernationAnnotation, set to "on", stops every Valkey pod while keeping
// the data volumes and every other object, so a cluster that isn't needed
// for a while costs only its storage. Removing it (or setting it to "off")
// starts the pods again on the same volumes: each node comes back with its
// data and its cluster identity.
const HibernationAnnotation = "hyperspike.io/hibernation"

// ConditionHibernated reports whether the Valkey's pods are stopped.
const ConditionHibernated = "Hibernated"

// hibernationRequested reports whether the Valkey is annotated to hibernate.
func hibernationRequested(valkey *hyperv1.Valkey) bool {
	return valkey.Annotations[HibernationAnnotation] == "on"
}

// hibernationBlocked returns why stopping every pod would lose data, or "".
func hibernationBlocked(valkey *hyperv1.Valkey) string {
	if valkey.Spec.EmptyDir != nil {
		return "the data is on emptyDir volumes, which are deleted with the pods"
	}
	if p := resources.RetentionPolicy(valkey); p != nil && p.WhenScaled == appsv1.DeletePersistentVolumeClaimRetentionPolicyType {
		return "persistentVolumeClaimRetentionPolicy.whenScaled is Delete, so the volumes would be deleted with the pods"
	}
	// status.persistence is what the nodes run; a switch away from none
	// only counts once it is done.
	if p := valkey.Status.Persistence; p != nil && p.Mode == hyperv1.PersistenceNone {
		return "persistence is none, so nothing is on disk to come back to"
	}
	return ""
}

// reconcileHibernation handles the hibernation annotation. It reports
// whether the Valkey is (or is going into) hibernation, in which case the
// rest of the reconcile must not run: it would start the pods again.
func (r *ValkeyReconciler) reconcileHibernation(ctx context.Context, valkey *hyperv1.Valkey) (bool, error) {
	if !hibernationRequested(valkey) {
		r.wake(valkey)
		return false, nil
	}
	if reason := hibernationBlocked(valkey); reason != "" {
		cond := metav1.Condition{
			Type:               ConditionHibernated,
			Status:             metav1.ConditionFalse,
			Reason:             "Refused",
			Message:            "not hibernating: " + reason,
			ObservedGeneration: valkey.Generation,
		}
		if changed := meta.SetStatusCondition(&valkey.Status.Conditions, cond); changed {
			r.Recorder.Eventf(valkey, nil, corev1.EventTypeWarning, "HibernationRefused", "Hibernate", "%s", cond.Message)
		}
		// Keep serving: the reconcile goes on as if not annotated.
		return false, nil
	}
	if !valkey.Spec.Standalone {
		// Mid-surge some shards are served by the surge pods, whose data is
		// on emptyDir: stopping them would lose it. Let the rollout finish
		// (the shards fail back to their own pods) and hibernate after.
		surging, err := r.surgeInProgress(ctx, valkey)
		if err != nil {
			return true, err
		}
		if surging {
			cond := metav1.Condition{
				Type:               ConditionHibernated,
				Status:             metav1.ConditionFalse,
				Reason:             "WaitingForRollout",
				Message:            "hibernating once the surge rollout finishes",
				ObservedGeneration: valkey.Generation,
			}
			meta.SetStatusCondition(&valkey.Status.Conditions, cond)
			return false, nil
		}
	}

	sts := &appsv1.StatefulSet{}
	if err := r.Get(ctx, types.NamespacedName{Namespace: valkey.Namespace, Name: valkey.Name}, sts); err != nil {
		if client.IgnoreNotFound(err) != nil {
			return true, err
		}
		// Never created: there is nothing to stop, and nothing is created
		// until the Valkey wakes.
		r.setHibernated(valkey, metav1.ConditionTrue, "Hibernated", "no pods are running")
		return true, nil
	}
	if sts.Spec.Replicas == nil || *sts.Spec.Replicas != 0 {
		running := int32(0)
		if sts.Spec.Replicas != nil {
			running = *sts.Spec.Replicas
		}
		log.FromContext(ctx).Info("hibernating", "pods", running)
		// Valkey saves its dataset on SIGTERM; the pods get their whole
		// grace period to do it. All of them stop at once: there is no
		// redundancy to keep.
		patch := client.MergeFrom(sts.DeepCopy())
		zero := int32(0)
		sts.Spec.Replicas = &zero
		// Its place in an operator upgrade goes too: with no pods it is
		// done, and on waking its pods start on the template it has.
		// Holding on to it, it would come back to a place that another
		// may have taken meanwhile.
		delete(sts.Annotations, upgradingAnnotation)
		if err := r.Patch(ctx, sts, patch); err != nil {
			return true, err
		}
		r.Recorder.Eventf(valkey, nil, corev1.EventTypeNormal, "Hibernating", "Hibernate", "%s",
			fmt.Sprintf("Stopping %d pods; their volumes are kept", running))
	} else if _, ok := sts.Annotations[upgradingAnnotation]; ok {
		// Hibernated by an operator that kept it.
		patch := client.MergeFrom(sts.DeepCopy())
		delete(sts.Annotations, upgradingAnnotation)
		if err := r.Patch(ctx, sts, patch); err != nil {
			return true, err
		}
	}
	if sts.Status.Replicas > 0 {
		r.setHibernated(valkey, metav1.ConditionFalse, "Hibernating",
			fmt.Sprintf("waiting for %d pods to stop", sts.Status.Replicas))
		return true, nil
	}
	r.setHibernated(valkey, metav1.ConditionTrue, "Hibernated",
		"every pod is stopped; the data volumes are kept")
	return true, nil
}

// wake clears the hibernation condition once the annotation is gone. The
// reconcile that follows scales the StatefulSet back up, and the cluster
// re-forms from the nodes' saved state.
func (r *ValkeyReconciler) wake(valkey *hyperv1.Valkey) {
	c := meta.FindStatusCondition(valkey.Status.Conditions, ConditionHibernated)
	if c == nil {
		return
	}
	if c.Status == metav1.ConditionTrue || c.Reason == "Hibernating" {
		r.Recorder.Eventf(valkey, nil, corev1.EventTypeNormal, "Waking", "Hibernate", "%s",
			"Starting the pods again on their volumes")
	}
	meta.RemoveStatusCondition(&valkey.Status.Conditions, ConditionHibernated)
}

// setHibernated records the hibernation condition, and clears Ready: no pod
// serves while the Valkey hibernates.
func (r *ValkeyReconciler) setHibernated(valkey *hyperv1.Valkey, status metav1.ConditionStatus, reason, msg string) {
	changed := meta.SetStatusCondition(&valkey.Status.Conditions, metav1.Condition{
		Type:               ConditionHibernated,
		Status:             status,
		Reason:             reason,
		Message:            msg,
		ObservedGeneration: valkey.Generation,
	})
	if valkey.Status.Ready {
		valkey.Status.Ready = false
		changed = true
	}
	// Stopping pods no longer serve, and no probe runs while the Valkey
	// hibernates, so the last report would only go stale.
	if valkey.Status.Nodes != nil {
		valkey.Status.Nodes = nil
		changed = true
	}
	// It takes no turn in an operator upgrade either. Waking, it asks again.
	meta.RemoveStatusCondition(&valkey.Status.Conditions, ConditionUpgradePending)
	if changed && status == metav1.ConditionTrue {
		r.Recorder.Eventf(valkey, nil, corev1.EventTypeNormal, "Hibernated", "Hibernate", "%s", msg)
	}
}
