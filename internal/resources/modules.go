package resources

import (
	"fmt"
	"path"
	"slices"
	"strings"

	corev1 "k8s.io/api/core/v1"

	hyperv1 "hyperspike.io/valkey-operator/api/v1"
)

// moduleMountRoot is where module images are mounted in the Valkey
// container, one directory per module.
const moduleMountRoot = "/valkey/modules"

// moduleVolumeName names the image volume of spec.modules[i]. Volumes are
// keyed by index, not by image, so two modules may share an image. Adding or
// removing an earlier module renames the volume and moves the mount; the
// path loadmodule is given moves with it in the same pod template (see
// moduleOptions), so every pod's mounts and paths stay in step.
func moduleVolumeName(i int) string {
	return fmt.Sprintf("module-%d", i)
}

func moduleMountPath(i int) string {
	return fmt.Sprintf("%s/%d", moduleMountRoot, i)
}

// modulePath is the path loadmodule is given for spec.modules[i], which has
// an image: the path inside the mounted image. A path that resolves to the
// image root names the mount directory, not a module, and is refused rather
// than rendered into a command line Valkey cannot start with. The CRD rejects
// such paths too; this guards objects admitted before it did.
func modulePath(i int, m hyperv1.ModuleConfig) (string, error) {
	// Cleaning the path as an absolute one resolves any ".." against the
	// image root, so the module cannot point outside its own mount.
	clean := path.Clean("/" + m.Path)
	if clean == "/" {
		return "", fmt.Errorf("spec.modules[%d].path %q resolves to the root of image %s, not to a module file", i, m.Path, m.Image.Reference)
	}
	return path.Join(moduleMountPath(i), clean), nil
}

// checkModulePaths refuses a Valkey with a module image path that names no
// file. valkey.conf is rendered, in the ConfigMap, before the StatefulSet
// is built, so the reconcile stops here before any pod could get it.
func checkModulePaths(valkey *hyperv1.Valkey) error {
	for i, m := range valkey.Spec.Modules {
		if m.Image == nil {
			continue
		}
		if _, err := modulePath(i, m); err != nil {
			return err
		}
	}
	return nil
}

// moduleOptions are the valkey-server options that load the modules with an
// image, one argument per module. These modules are loaded from the command
// line, which is part of the pod template, and not from valkey.conf: the
// ConfigMap is shared, and a container that restarts reads its current
// version. Were the loadmodule lines in it, a pod made before a module image
// was added (or before an earlier module moved its mount) would fail to start
// after a restart, its mounts not matching the paths: while a rollout is held,
// or for good on a cluster whose API server refused the image volumes. On the
// command line, each pod loads what it mounts.
//
// valkey-server splits an argument that holds an option and its values as it
// splits a line of valkey.conf, so "--loadmodule path args..." loads the
// module just as the line "loadmodule path args..." would. Modules from
// images load after those in valkey.conf.
func moduleOptions(valkey *hyperv1.Valkey) []string {
	var opts []string
	for i, m := range valkey.Spec.Modules {
		if m.Image == nil {
			continue
		}
		p, err := modulePath(i, m)
		if err != nil {
			continue // checkModulePaths refused it already
		}
		opt := strings.Join(append([]string{"--loadmodule", p}, m.Args...), " ")
		// The kubelet expands $(VAR) in a container's command; $$ keeps a
		// literal $.
		opts = append(opts, strings.ReplaceAll(opt, "$", "$$"))
	}
	return opts
}

// shellQuote quotes s as one word for sh.
func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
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

// confModules reports whether valkey.conf loads any module: those without
// an image. Modules with an image are on the command line (moduleOptions).
func confModules(valkey *hyperv1.Valkey) bool {
	for _, m := range valkey.Spec.Modules {
		if m.Image == nil {
			return true
		}
	}
	return false
}

// HasModuleImage reports whether any module is loaded from its own image.
func HasModuleImage(valkey *hyperv1.Valkey) bool {
	for _, m := range valkey.Spec.Modules {
		if m.Image != nil {
			return true
		}
	}
	return false
}

// ModuleImageUnsupportedMessage says why a cluster refused module images.
const ModuleImageUnsupportedMessage = "spec.modules[].image needs image volumes, which this cluster does not serve " +
	"(on by default since Kubernetes 1.35, GA in 1.36; earlier, the ImageVolume feature gate turns them on)"

// ModuleVolumesDropped reports whether the API server left out of spec, the
// pod spec it stored or would store, a module image volume the operator
// sent. A server that does not serve image volumes (one before 1.35 without
// the ImageVolume feature gate) accepts the StatefulSet but silently drops
// the volumes and their mounts: the pods would start without their modules
// and fail.
func ModuleVolumesDropped(valkey *hyperv1.Valkey, spec *corev1.PodSpec) bool {
	for i, m := range valkey.Spec.Modules {
		if m.Image == nil {
			continue
		}
		if !slices.ContainsFunc(spec.Volumes, func(v corev1.Volume) bool {
			return v.Name == moduleVolumeName(i) && v.Image != nil
		}) {
			return true
		}
	}
	return false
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
