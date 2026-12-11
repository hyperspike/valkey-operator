package controller

import (
	"context"
	"fmt"
	"slices"
	"strings"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"

	hyperv1 "hyperspike.io/valkey-operator/api/v1"
	"hyperspike.io/valkey-operator/internal/resources"
)

// upsertAuthConf writes the Secret holding auth.conf: the password, the one
// a rotation replaced (if it is still in use) and the rotation's revision
// (see passwordrotation.go). The pods read it when valkey-server starts, as
// they read the password from the environment before.
func (r *ValkeyReconciler) upsertAuthConf(ctx context.Context, valkey *hyperv1.Valkey, st authConfState) error {
	secret := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: resources.AuthConfSecretName(valkey), Namespace: valkey.Namespace}}
	op, err := controllerutil.CreateOrUpdate(ctx, r.Client, secret, func() error {
		// A Secret of this name that this Valkey doesn't control is someone
		// else's: overwriting it, and making the Valkey its owner, would
		// lose its data and have it deleted with the Valkey.
		if secret.ResourceVersion != "" && !metav1.IsControlledBy(secret, valkey) {
			return fmt.Errorf("secret %s exists and is not controlled by Valkey %s", secret.Name, valkey.Name)
		}
		secret.Labels = resources.MergeLabels(secret.Labels, resources.Labels(valkey))
		secret.Type = corev1.SecretTypeOpaque
		secret.Data = map[string][]byte{
			resources.AuthConfFile:        []byte(resources.RenderAuthConf(st.password)),
			resources.AuthConfPasswordKey: []byte(st.password),
		}
		if st.previous != "" {
			secret.Data[authConfPreviousKey] = []byte(st.previous)
		}
		if st.revision != "" {
			if secret.Annotations == nil {
				secret.Annotations = map[string]string{}
			}
			secret.Annotations[resources.PasswordRevisionAnnotation] = st.revision
		} else {
			delete(secret.Annotations, resources.PasswordRevisionAnnotation)
		}
		return controllerutil.SetControllerReference(valkey, secret, r.Scheme)
	})
	if err != nil {
		return fmt.Errorf("writing Secret %s: %w", secret.Name, err)
	}
	if op == controllerutil.OperationResultCreated {
		r.Recorder.Eventf(valkey, nil, corev1.EventTypeNormal, "Created", "Create", "%s",
			fmt.Sprintf("Secret %s/%s is created", valkey.Namespace, secret.Name))
	}
	return nil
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
