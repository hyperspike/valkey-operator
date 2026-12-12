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
// volume to when none is set. Like the server, it looks only at the tag:
// Always for a :latest tag (even when pinned by digest too) or for a
// reference with neither tag nor digest, IfNotPresent otherwise.
func modulePullPolicy(img *hyperv1.ModuleImage) corev1.PullPolicy {
	if img.PullPolicy != "" {
		return img.PullPolicy
	}
	ref, _, digested := strings.Cut(img.Reference, "@")
	name := ref[strings.LastIndex(ref, "/")+1:]
	tag := ""
	if i := strings.LastIndex(name, ":"); i >= 0 {
		tag = name[i+1:]
	}
	if tag == "latest" || (tag == "" && !digested) {
		return corev1.PullAlways
	}
	return corev1.PullIfNotPresent
}

// moduleImageHashInput encodes spec.modules for the config hash once any
// module has an image. JSON keeps the fields apart, so no args can spell out
// an image. The leading "v2" keeps it from matching the encoding used for
// modules without images. Each field is hashed as it takes effect, so edits
// that leave the pods unchanged do not roll them: the path is the resolved
// one ("bloom.so" and "/bloom.so" load the same file), no args and empty args
// are the same, and the pull policy is the effective one.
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
		p, err := modulePath(i, m)
		if err != nil {
			p = m.Path // rendering valkey.conf fails on it anyway
		}
		args := m.Args
		if args == nil {
			args = []string{}
		}
		ms[i] = module{Path: p, Args: args}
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

// ModuleImageUnsupportedMessage says why a cluster rejected module images.
const ModuleImageUnsupportedMessage = "spec.modules[].image needs image volumes, which this cluster does not serve " +
	"(on by default since Kubernetes 1.35, GA in 1.36)"

// ModuleImageVolumeError explains a StatefulSet the API server rejected for
// a volume with no source. A server that does not serve image volumes
// (one older than 1.35 without the ImageVolume feature gate) drops the image
// field and then finds no volume type. Every Kubernetes release still
// supported upstream serves them, so this only catches older clusters; then
// the cause would otherwise hide in a validation message that never names
// spec.modules.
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
			return fmt.Errorf("%s: %w", ModuleImageUnsupportedMessage, err)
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
