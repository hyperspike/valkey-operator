package resources

import (
	"fmt"
	"path"

	corev1 "k8s.io/api/core/v1"

	hyperv1 "hyperspike.io/valkey-operator/api/v1"
)

// moduleMountRoot is where module images are mounted in the Valkey
// container, one directory per module.
const moduleMountRoot = "/valkey/modules"

// moduleVolumeName names the image volume of spec.modules[i]. Volumes are
// keyed by index, not by image, so two modules may share an image.
func moduleVolumeName(i int) string {
	return fmt.Sprintf("module-%d", i)
}

func moduleMountPath(i int) string {
	return fmt.Sprintf("%s/%d", moduleMountRoot, i)
}

// modulePath is the path loadmodule is given for spec.modules[i]: the path
// as written without an image, or the path inside the mounted image.
func modulePath(i int, m hyperv1.ModuleConfig) string {
	if m.Image == nil {
		return m.Path
	}
	// Cleaning the path as an absolute one resolves any ".." against the
	// image root, so the module cannot point outside its own mount.
	return path.Join(moduleMountPath(i), path.Clean("/"+m.Path))
}

// addModuleVolumes mounts each module image read-only into the Valkey
// container. Modules without an image add nothing.
func addModuleVolumes(spec *corev1.PodSpec, valkey *hyperv1.Valkey) {
	for i, m := range valkey.Spec.Modules {
		if m.Image == nil {
			continue
		}
		name := moduleVolumeName(i)
		spec.Volumes = append(spec.Volumes, corev1.Volume{
			Name: name,
			VolumeSource: corev1.VolumeSource{Image: &corev1.ImageVolumeSource{
				Reference:  m.Image.Reference,
				PullPolicy: m.Image.PullPolicy,
			}},
		})
		for j := range spec.Containers {
			if c := &spec.Containers[j]; c.Name == Valkey {
				c.VolumeMounts = append(c.VolumeMounts, corev1.VolumeMount{
					Name:      name,
					MountPath: moduleMountPath(i),
					ReadOnly:  true,
				})
			}
		}
	}
}
