package resources

import (
	"encoding/json"
	"errors"
	"fmt"
	"path"
	"strings"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"

	hyperv1 "hyperspike.io/valkey-operator/api/v1"
)

// moduleMountRoot is where module images are mounted in the Valkey
// container, one directory per module.
const moduleMountRoot = "/valkey/modules"

// moduleVolumeName names the image volume of spec.modules[i]. Volumes are
// keyed by index, not by image, so two modules may share an image. Adding or
// removing an earlier module renames the volume and moves the mount; that is
// harmless, since any change to spec.modules changes the config hash and
// rolls the pods anyway.
func moduleVolumeName(i int) string {
	return fmt.Sprintf("module-%d", i)
}

func moduleMountPath(i int) string {
	return fmt.Sprintf("%s/%d", moduleMountRoot, i)
}

// modulePath is the path loadmodule is given for spec.modules[i]: the path
// as written without an image, or the path inside the mounted image. A path
// that resolves to the image root names the mount directory, not a module,
// and is refused rather than rendered into a config Valkey cannot start with.
// The CRD rejects such paths too; this guards objects admitted before it did.
func modulePath(i int, m hyperv1.ModuleConfig) (string, error) {
	if m.Image == nil {
		return m.Path, nil
	}
	// Cleaning the path as an absolute one resolves any ".." against the
	// image root, so the module cannot point outside its own mount.
	clean := path.Clean("/" + m.Path)
	if clean == "/" {
		return "", fmt.Errorf("spec.modules[%d].path %q resolves to the root of image %s, not to a module file", i, m.Path, m.Image.Reference)
	}
	return path.Join(moduleMountPath(i), clean), nil
}

// modulePullPolicy is the pull policy the API server defaults an image
// volume to when none is set: Always for a :latest (or untagged) reference
// without a digest, IfNotPresent otherwise.
func modulePullPolicy(img *hyperv1.ModuleImage) corev1.PullPolicy {
	if img.PullPolicy != "" {
		return img.PullPolicy
	}
	ref := img.Reference
	if strings.Contains(ref, "@") {
		return corev1.PullIfNotPresent
	}
	name := ref[strings.LastIndex(ref, "/")+1:]
	if i := strings.LastIndex(name, ":"); i >= 0 && name[i+1:] != "latest" {
		return corev1.PullIfNotPresent
	}
	return corev1.PullAlways
}

// moduleImageHashInput encodes spec.modules for the config hash once any
// module has an image. JSON keeps the fields apart, so no args can spell out
// an image. The leading "v2" keeps it from matching the encoding used for
// modules without images. The pull policy is the effective one, so writing
// out the default does not roll the pods.
func moduleImageHashInput(modules []hyperv1.ModuleConfig) string {
	type image struct {
		Reference  string            `json:"r"`
		PullPolicy corev1.PullPolicy `json:"p"`
	}
	type module struct {
		Path  string   `json:"p"`
		Args  []string `json:"a"`
		Image *image   `json:"i,omitempty"`
	}
	ms := make([]module, len(modules))
	for i, m := range modules {
		ms[i] = module{Path: m.Path, Args: m.Args}
		if m.Image != nil {
			ms[i].Image = &image{Reference: m.Image.Reference, PullPolicy: modulePullPolicy(m.Image)}
		}
	}
	b, _ := json.Marshal(ms) // cannot fail: only strings and slices
	return "v2\x00" + string(b) + "\x00"
}

func hasModuleImage(valkey *hyperv1.Valkey) bool {
	for _, m := range valkey.Spec.Modules {
		if m.Image != nil {
			return true
		}
	}
	return false
}

// ModuleImageVolumeError explains a StatefulSet the API server rejected for
// a volume with no source. A server that does not serve image volumes
// (before Kubernetes 1.35, or 1.33 and 1.34 without the ImageVolume feature
// gate) drops the image field and then finds no volume type. Without this,
// the cause hides in a validation message that never names spec.modules.
func ModuleImageVolumeError(valkey *hyperv1.Valkey, err error) error {
	if err == nil || !hasModuleImage(valkey) || !apierrors.IsInvalid(err) {
		return nil
	}
	var status apierrors.APIStatus
	if !errors.As(err, &status) || status.Status().Details == nil {
		return nil
	}
	for _, c := range status.Status().Details.Causes {
		if strings.Contains(c.Field, ".volumes[") && strings.Contains(c.Message, "must specify a volume type") {
			return fmt.Errorf("spec.modules[].image needs image volumes, which this cluster does not serve "+
				"(Kubernetes 1.35 or later, or 1.33 with the ImageVolume feature gate): %w", err)
		}
	}
	return nil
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
				Reference: m.Image.Reference,
				// Set the default the server would, so the stored
				// StatefulSet matches what the operator builds.
				PullPolicy: modulePullPolicy(m.Image),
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
