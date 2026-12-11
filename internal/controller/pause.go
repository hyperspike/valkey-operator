package controller

import (
	"context"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	hyperv1 "hyperspike.io/valkey-operator/api/v1"
)

// PausedAnnotation, set to "true", makes the operator leave a Valkey alone:
// nothing it owns is created, changed or repaired, and no server is sent a
// command, until the annotation is removed. It is for maintenance by hand,
// such as restoring a backup, that the operator would otherwise undo.
//
// Pausing stops the operator, not the cluster: the pods keep running, and
// Valkey's own failover still works. Whatever was under way (a rollout, a
// slot migration, hibernation) stays where it is and resumes from there.
//
// It pauses only this Valkey's operator. For a member of a ValkeyGlobal, the
// other members' operators can't see the annotation (they run in other
// clusters) and still act on its nodes: they meet them, forget removed IDs on
// them and take over their shards. Pause every member to stop all of it.
const PausedAnnotation = "hyperspike.io/paused"

// annotationTrue turns an annotation that is a switch on.
const annotationTrue = "true"

// ConditionPaused is True while the Valkey is paused. It is absent otherwise.
const ConditionPaused = "Paused"

// paused reports whether the Valkey is annotated to be left alone.
func paused(valkey *hyperv1.Valkey) bool {
	return valkey.Annotations[PausedAnnotation] == annotationTrue
}

// reconcilePause reports whether the Valkey is paused, and keeps the Paused
// condition up to date. The rest of a paused Valkey's status is left as the
// last reconcile wrote it, observedGeneration included: a spec edited while
// paused reads as one the operator has not acted on.
func (r *ValkeyReconciler) reconcilePause(ctx context.Context, valkey *hyperv1.Valkey) (bool, error) {
	if !paused(valkey) {
		if !meta.RemoveStatusCondition(&valkey.Status.Conditions, ConditionPaused) {
			return false, nil
		}
		if err := r.patchStatus(ctx, valkey); err != nil {
			return false, err
		}
		r.Recorder.Eventf(valkey, nil, corev1.EventTypeNormal, "Resumed", "Pause", "%s",
			"Reconciling again: the "+PausedAnnotation+" annotation is gone")
		return false, nil
	}
	changed := meta.SetStatusCondition(&valkey.Status.Conditions, metav1.Condition{
		Type:    ConditionPaused,
		Status:  metav1.ConditionTrue,
		Reason:  "Annotated",
		Message: "the operator leaves this Valkey alone until the " + PausedAnnotation + " annotation is removed",
	})
	// The event comes after the condition that says it was sent: a write that
	// fails is retried, and would send it again.
	if err := r.patchStatus(ctx, valkey); err != nil {
		return true, err
	}
	if changed {
		r.Recorder.Eventf(valkey, nil, corev1.EventTypeNormal, "Paused", "Pause", "%s",
			"Not reconciling until the "+PausedAnnotation+" annotation is removed")
	}
	return true, nil
}
