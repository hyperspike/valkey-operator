package controller

import (
	"errors"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	hyperv1 "hyperspike.io/valkey-operator/api/v1"
	"hyperspike.io/valkey-operator/internal/resources"
)

// ConditionModuleImagesSupported reports whether the API server serves the
// image volumes spec.modules[].image needs. It is False when the server does
// not; it is only written once that has happened.
const ConditionModuleImagesSupported = "ModuleImagesSupported"

// checkModuleVolumes refuses to write a StatefulSet whose module image
// volumes the API server dropped: stored is the pod spec a dry run of the
// write returned. It records that on the Valkey as a False
// ModuleImagesSupported condition and a Warning event.
func (r *ValkeyReconciler) checkModuleVolumes(valkey *hyperv1.Valkey, stored *corev1.PodSpec) error {
	if !resources.ModuleVolumesDropped(valkey, stored) {
		return nil
	}
	r.setModuleImageCondition(valkey, false)
	return errors.New(resources.ModuleImageUnsupportedMessage)
}

// setModuleImageCondition records whether the server serves the module
// image volumes; the status is written when the reconcile finishes, also
// when it fails. A True condition is only set to clear an earlier False one,
// so Valkeys that never hit the problem don't gain a condition, and once no
// module has an image the condition is removed: there is nothing left to
// accept. The Warning event is only sent when the condition turns False, not
// on every retry.
func (r *ValkeyReconciler) setModuleImageCondition(valkey *hyperv1.Valkey, supported bool) {
	if supported && !resources.HasModuleImage(valkey) {
		meta.RemoveStatusCondition(&valkey.Status.Conditions, ConditionModuleImagesSupported)
		return
	}
	existing := meta.FindStatusCondition(valkey.Status.Conditions, ConditionModuleImagesSupported)
	if supported && (existing == nil || existing.Status == metav1.ConditionTrue) {
		return
	}
	cond := metav1.Condition{
		Type:               ConditionModuleImagesSupported,
		Status:             metav1.ConditionTrue,
		Reason:             "Supported",
		Message:            "the API server serves the module image volumes",
		ObservedGeneration: valkey.Generation,
	}
	if !supported {
		cond.Status = metav1.ConditionFalse
		cond.Reason = "NotSupported"
		cond.Message = resources.ModuleImageUnsupportedMessage
	}
	wasFalse := existing != nil && existing.Status == metav1.ConditionFalse
	if meta.SetStatusCondition(&valkey.Status.Conditions, cond) && !supported && !wasFalse {
		r.Recorder.Eventf(valkey, nil, corev1.EventTypeWarning, "ModuleImageUnsupported", "Apply", "%s", cond.Message)
	}
}
