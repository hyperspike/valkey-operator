package controller

import (
	"context"
	"fmt"
	"slices"
	"strings"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	hyperv1 "hyperspike.io/valkey-operator/api/v1"
	"hyperspike.io/valkey-operator/internal/resources"
)

// upsertAuthConf writes the Secret holding auth.conf: the password, the one
// a rotation replaced (if it is still in use) and the rotation's revision
// (see passwordrotation.go), and users.acl with the ValkeyUsers (see acl.go). The pods read it when valkey-server starts, as
// they read the password from the environment before.
func (r *ValkeyReconciler) upsertAuthConf(ctx context.Context, valkey *hyperv1.Valkey, st authConfState) error {
	existing := &corev1.Secret{}
	err := r.Get(ctx, client.ObjectKey{Namespace: valkey.Namespace, Name: resources.AuthConfSecretName(valkey)}, existing)
	if client.IgnoreNotFound(err) != nil {
		return err
	}
	// A Secret of this name that this Valkey doesn't control is someone
	// else's: overwriting it, and making the Valkey its owner, would lose its
	// data and have it deleted with the Valkey.
	if err == nil && !metav1.IsControlledBy(existing, valkey) {
		return fmt.Errorf("secret %s exists and is not controlled by Valkey %s", existing.Name, valkey.Name)
	}
	if err != nil {
		existing = nil
	}
	var acl resources.ACL
	if resources.InternalUsers(valkey) && st.internal.Set() {
		if acl, err = r.desiredACL(ctx, valkey, existing); err != nil {
			return err
		}
	}
	_, err = r.applyChild(ctx, valkey, resources.AuthConfSecret(valkey, st.password, st.previous, st.revision, st.internal, acl))
	return err
}

// legacyAuthCommand is cmd as operators before auth.conf wrote it, with the
// password on the command line.
func legacyAuthCommand(cmd []string) []string {
	var out []string
	for i := 0; i < len(cmd); i++ {
		if cmd[i] == "--include" && i+1 < len(cmd) && cmd[i+1] == resources.AuthConfPath {
			out = append(out, "--requirepass", "$(VALKEY_PASSWORD)", "--primaryauth", "$(VALKEY_PASSWORD)")
			i++
			continue
		}
		out = append(out, strings.ReplaceAll(cmd[i], "--include "+resources.AuthConfPath,
			`--requirepass "$VALKEY_PASSWORD" --primaryauth "$VALKEY_PASSWORD"`))
	}
	return out
}

// usesAuthConf reports whether a pod template mounts the auth.conf Secret.
func usesAuthConf(t *corev1.PodTemplateSpec) bool {
	return slices.ContainsFunc(t.Spec.Volumes, func(v corev1.Volume) bool { return v.Name == resources.AuthConfVolumeName })
}

// legacyAuthTemplate is the desired pod template as operators before
// auth.conf wrote it: the password on valkey-server's command line, and the
// probes and exporter reading it from the Valkey's password Secret. A live
// template from such an operator is compared against this form, so moving to
// auth.conf alone is no reason to restart every pod of every
// password-protected Valkey on the operator's upgrade. It moves with the next
// rollout that has another reason.
func legacyAuthTemplate(valkey *hyperv1.Valkey, desired *corev1.PodTemplateSpec) *corev1.PodTemplateSpec {
	t := desired.DeepCopy()
	t.Spec.Volumes = slices.DeleteFunc(t.Spec.Volumes, func(v corev1.Volume) bool { return v.Name == resources.AuthConfVolumeName })
	for i := range t.Spec.Containers {
		c := &t.Spec.Containers[i]
		c.VolumeMounts = slices.DeleteFunc(c.VolumeMounts, func(m corev1.VolumeMount) bool { return m.Name == resources.AuthConfVolumeName })
		for j := range c.Env {
			ref := c.Env[j].ValueFrom
			if ref == nil || ref.SecretKeyRef == nil ||
				ref.SecretKeyRef.Name != resources.AuthConfSecretName(valkey) || ref.SecretKeyRef.Key != resources.AuthConfPasswordKey {
				continue
			}
			ref.SecretKeyRef.Name = resources.PasswordSecretName(valkey)
			ref.SecretKeyRef.Key = resources.PasswordSecretKey(valkey)
		}
	}
	if len(t.Spec.Containers) > 0 {
		t.Spec.Containers[0].Command = legacyAuthCommand(t.Spec.Containers[0].Command)
	}
	return t
}

// usesExporterUser reports whether a pod template's exporter reads as the
// _exporter user.
func usesExporterUser(t *corev1.PodTemplateSpec) bool {
	for _, c := range t.Spec.Containers {
		if c.Name == resources.Metrics && slices.ContainsFunc(c.Env, func(e corev1.EnvVar) bool { return e.Name == "REDIS_USER" }) {
			return true
		}
	}
	return false
}

// legacyExporterTemplate is the desired pod template with the exporter as
// operators before the internal users wrote it: reading with the Valkey's
// password. A live template from such an operator is compared against this
// form, so moving the exporter to _exporter alone restarts no pod; it moves
// with the next rollout that has another reason. Until then the exporter
// keeps reading as the default user, which works as before.
func legacyExporterTemplate(valkey *hyperv1.Valkey, desired *corev1.PodTemplateSpec) *corev1.PodTemplateSpec {
	t := desired.DeepCopy()
	for i := range t.Spec.Containers {
		c := &t.Spec.Containers[i]
		if c.Name != resources.Metrics {
			continue
		}
		var env []corev1.EnvVar
		for _, e := range c.Env {
			switch e.Name {
			case "REDIS_USER":
			case "REDIS_PASSWORD":
				env = append(env, resources.AuthPasswordEnv(valkey, "VALKEY_PASSWORD"), resources.AuthPasswordEnv(valkey, "REDIS_PASSWORD"))
			default:
				env = append(env, e)
			}
		}
		c.Env = env
	}
	return t
}

// usesStartScript reports whether the valkey container runs valkey-server
// through start.sh.
func usesStartScript(t *corev1.PodTemplateSpec) bool {
	for _, c := range t.Spec.Containers {
		if c.Name == resources.Valkey {
			return slices.ContainsFunc(c.Command, func(a string) bool { return strings.Contains(a, resources.StartScriptPath) })
		}
	}
	return false
}

// legacyStartTemplate is the desired pod template with the valkey container
// starting valkey-server directly, as operators before start.sh did. A live
// template from such an operator is compared against this form, so the move
// to start.sh alone restarts no pod; it comes with the next rollout that has
// another reason. Until then a crashed primary isn't held back, as before.
func legacyStartTemplate(desired *corev1.PodTemplateSpec) *corev1.PodTemplateSpec {
	t := desired.DeepCopy()
	for i := range t.Spec.Containers {
		if c := &t.Spec.Containers[i]; c.Name == resources.Valkey {
			c.Command = resources.WithoutStartScript(c.Command)
		}
	}
	return t
}

// announcesIP reports whether the valkey container announces its pod IP.
func announcesIP(t *corev1.PodTemplateSpec) bool {
	for _, c := range t.Spec.Containers {
		if c.Name == resources.Valkey {
			return slices.ContainsFunc(c.Env, func(e corev1.EnvVar) bool { return e.Name == resources.PodIPEnvName })
		}
	}
	return false
}

// legacyAnnounceTemplate is the desired pod template with the valkey
// container not announcing its pod IP, as operators before it did. A live
// template from such an operator is compared against this form, so the
// change alone restarts no pod; it comes with the next rollout that has
// another reason. Until then a node's address is the source of its
// connections, which is its pod IP outside a service mesh.
func legacyAnnounceTemplate(desired *corev1.PodTemplateSpec) *corev1.PodTemplateSpec {
	t := desired.DeepCopy()
	for i := range t.Spec.Containers {
		c := &t.Spec.Containers[i]
		if c.Name != resources.Valkey {
			continue
		}
		c.Command = resources.WithoutAnnounceIP(c.Command)
		c.Env = slices.DeleteFunc(c.Env, func(e corev1.EnvVar) bool { return e.Name == resources.PodIPEnvName })
	}
	return t
}
