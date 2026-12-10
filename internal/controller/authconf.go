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
)

// The password reaches valkey-server through a config file it includes, not
// through its command line: every process on the node can read another's
// command line (ps, /proc/<pid>/cmdline), and the kubelet logs it too.
const (
	authConfVolumeName = "valkey-auth"
	authConfMountPath  = "/valkey/auth"
	authConfFile       = "auth.conf"
	authConfPath       = authConfMountPath + "/" + authConfFile
	// authConfPasswordKey holds the bare password next to auth.conf, for
	// the probes and the exporter. Reading it from the same Secret as
	// auth.conf keeps them on the password valkey-server started with: a
	// user's own password Secret carries no operator label, so the
	// operator is not told when it changes, and only a reconcile copies it
	// here.
	authConfPasswordKey = "password"
)

// authConfSecretName is the Secret holding auth.conf. The dot keeps it
// apart from every other Valkey's objects: a Valkey's own name is a DNS-1123
// label (validateValkeySpec), which has none. With a dash, the auth.conf of
// Valkey "cache" would be the password Secret of a Valkey "cache-auth-conf".
func authConfSecretName(valkey *hyperv1.Valkey) string {
	return valkey.Name + ".auth-conf"
}

// renderAuthConf is the config valkey-server includes for its password.
func renderAuthConf(password string) string {
	q := quoteConfValue(password)
	return "requirepass " + q + "\nprimaryauth " + q + "\n"
}

// quoteConfValue quotes s for a valkey config file. Valkey splits config
// lines like its command-line client does: inside double quotes it reads \\,
// \" and \xHH escapes, so any byte that could end the value or the line is
// written as one.
func quoteConfValue(s string) string {
	var b strings.Builder
	b.WriteByte('"')
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c == '\\' || c == '"':
			b.WriteByte('\\')
			b.WriteByte(c)
		case c < 0x20 || c >= 0x7f:
			fmt.Fprintf(&b, "\\x%02x", c)
		default:
			b.WriteByte(c)
		}
	}
	b.WriteByte('"')
	return b.String()
}

// upsertAuthConf writes the Secret holding auth.conf: the password, the one
// a rotation replaced (if it is still in use) and the rotation's revision
// (see passwordrotation.go). The pods read it when valkey-server starts, as
// they read the password from the environment before.
func (r *ValkeyReconciler) upsertAuthConf(ctx context.Context, valkey *hyperv1.Valkey, st authConfState) error {
	secret := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: authConfSecretName(valkey), Namespace: valkey.Namespace}}
	op, err := controllerutil.CreateOrUpdate(ctx, r.Client, secret, func() error {
		// A Secret of this name that this Valkey doesn't control is someone
		// else's: overwriting it, and making the Valkey its owner, would
		// lose its data and have it deleted with the Valkey.
		if secret.ResourceVersion != "" && !metav1.IsControlledBy(secret, valkey) {
			return fmt.Errorf("secret %s exists and is not controlled by Valkey %s", secret.Name, valkey.Name)
		}
		secret.Labels = mergeLabels(secret.Labels, labels(valkey))
		secret.Type = corev1.SecretTypeOpaque
		secret.Data = map[string][]byte{
			authConfFile:        []byte(renderAuthConf(st.password)),
			authConfPasswordKey: []byte(st.password),
		}
		if st.previous != "" {
			secret.Data[authConfPreviousKey] = []byte(st.previous)
		}
		if st.revision != "" {
			if secret.Annotations == nil {
				secret.Annotations = map[string]string{}
			}
			secret.Annotations[passwordRevisionAnnotation] = st.revision
		} else {
			delete(secret.Annotations, passwordRevisionAnnotation)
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

// authConfVolume is the pod volume of the auth.conf Secret.
func authConfVolume(valkey *hyperv1.Valkey) corev1.Volume {
	return corev1.Volume{
		Name: authConfVolumeName,
		VolumeSource: corev1.VolumeSource{Secret: &corev1.SecretVolumeSource{
			SecretName: authConfSecretName(valkey),
		}},
	}
}

// legacyAuthCommand is cmd as operators before auth.conf wrote it, with the
// password on the command line.
func legacyAuthCommand(cmd []string) []string {
	var out []string
	for i := 0; i < len(cmd); i++ {
		if cmd[i] == "--include" && i+1 < len(cmd) && cmd[i+1] == authConfPath {
			out = append(out, "--requirepass", "$(VALKEY_PASSWORD)", "--primaryauth", "$(VALKEY_PASSWORD)")
			i++
			continue
		}
		out = append(out, strings.ReplaceAll(cmd[i], "--include "+authConfPath,
			`--requirepass "$VALKEY_PASSWORD" --primaryauth "$VALKEY_PASSWORD"`))
	}
	return out
}

// authPasswordEnv is an environment variable holding the password, read from
// the auth.conf Secret so it always matches what valkey-server loaded.
func authPasswordEnv(valkey *hyperv1.Valkey, name string) corev1.EnvVar {
	return corev1.EnvVar{
		Name: name,
		ValueFrom: &corev1.EnvVarSource{SecretKeyRef: &corev1.SecretKeySelector{
			Key:                  authConfPasswordKey,
			LocalObjectReference: corev1.LocalObjectReference{Name: authConfSecretName(valkey)},
		}},
	}
}

// usesAuthConf reports whether a pod template mounts the auth.conf Secret.
func usesAuthConf(t *corev1.PodTemplateSpec) bool {
	return slices.ContainsFunc(t.Spec.Volumes, func(v corev1.Volume) bool { return v.Name == authConfVolumeName })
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
	t.Spec.Volumes = slices.DeleteFunc(t.Spec.Volumes, func(v corev1.Volume) bool { return v.Name == authConfVolumeName })
	for i := range t.Spec.Containers {
		c := &t.Spec.Containers[i]
		c.VolumeMounts = slices.DeleteFunc(c.VolumeMounts, func(m corev1.VolumeMount) bool { return m.Name == authConfVolumeName })
		for j := range c.Env {
			ref := c.Env[j].ValueFrom
			if ref == nil || ref.SecretKeyRef == nil ||
				ref.SecretKeyRef.Name != authConfSecretName(valkey) || ref.SecretKeyRef.Key != authConfPasswordKey {
				continue
			}
			ref.SecretKeyRef.Name = getServicePasswordName(valkey)
			ref.SecretKeyRef.Key = getServicePasswordKey(valkey)
		}
	}
	if len(t.Spec.Containers) > 0 {
		t.Spec.Containers[0].Command = legacyAuthCommand(t.Spec.Containers[0].Command)
	}
	return t
}
