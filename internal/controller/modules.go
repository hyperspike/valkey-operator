package controller

import (
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	hyperv1 "hyperspike.io/valkey-operator/api/v1"
	"hyperspike.io/valkey-operator/internal/resources"
)

// ConditionModuleImagesSupported reports whether the API server accepts the
// image volumes spec.modules[].image needs. It is False when the server does
// not serve image volumes; it is only written once that has happened.
const ConditionModuleImagesSupported = "ModuleImagesSupported"

// moduleImageError returns err, or when resources.ModuleImageVolumeError
// explains it, that explanation, recorded on the Valkey as a False
// ModuleImagesSupported condition and a Warning event.
func (r *ValkeyReconciler) moduleImageError(valkey *hyperv1.Valkey, err error) error {
	why := resources.ModuleImageVolumeError(valkey, err)
	if why == nil {
		return err
	}
	r.setModuleImageCondition(valkey, false)
	return why
}

// setModuleImageCondition records whether the server accepted the module
// image volumes; the status is written when the reconcile finishes, also
// when it fails. A True condition is only set to clear an earlier False one,
// so Valkeys that never hit the problem don't gain a condition. The Warning
// event is only sent when the condition turns False, not on every retry.
func (r *ValkeyReconciler) setModuleImageCondition(valkey *hyperv1.Valkey, supported bool) {
	existing := meta.FindStatusCondition(valkey.Status.Conditions, ConditionModuleImagesSupported)
	if supported && (existing == nil || existing.Status == metav1.ConditionTrue) {
		return
	}
	cond := metav1.Condition{
		Type:               ConditionModuleImagesSupported,
		Status:             metav1.ConditionTrue,
		Reason:             "Supported",
		Message:            "the API server accepted the module image volumes",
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
