package controller

import (
	corev1 "k8s.io/api/core/v1"

	hyperv1 "hyperspike.io/valkey-operator/api/v1"
	"hyperspike.io/valkey-operator/internal/resources"
)

// moduleImageError returns err, or when resources.ModuleImageVolumeError
// explains it, that explanation, recorded as a Warning event on the Valkey too.
func (r *ValkeyReconciler) moduleImageError(valkey *hyperv1.Valkey, err error) error {
	why := resources.ModuleImageVolumeError(valkey, err)
	if why == nil {
		return err
	}
	r.Recorder.Eventf(valkey, nil, corev1.EventTypeWarning, "ModuleImageUnsupported", "Apply", "%s",
		"spec.modules[].image needs image volumes, which this cluster does not serve "+
			"(Kubernetes 1.35 or later, or 1.33 with the ImageVolume feature gate)")
	return why
}
