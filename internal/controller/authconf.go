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
)

// authConfSecretName is the Secret holding auth.conf.
func authConfSecretName(valkey *hyperv1.Valkey) string {
	return valkey.Name + "-auth-conf"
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

// upsertAuthConf writes the Secret holding auth.conf, from the Valkey's
// password. The pods read it when valkey-server starts, as they read the
// password from the environment before.
func (r *ValkeyReconciler) upsertAuthConf(ctx context.Context, valkey *hyperv1.Valkey, password string) error {
	secret := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: authConfSecretName(valkey), Namespace: valkey.Namespace}}
	op, err := controllerutil.CreateOrUpdate(ctx, r.Client, secret, func() error {
		secret.Labels = mergeLabels(secret.Labels, labels(valkey))
		secret.Type = corev1.SecretTypeOpaque
		secret.Data = map[string][]byte{authConfFile: []byte(renderAuthConf(password))}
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

// commandChanged reports whether the live command differs from the desired
// one. A live command that differs only by taking the password on the
// command line does not count: switching to auth.conf alone would restart
// every pod of every password-protected Valkey on the operator's upgrade.
// It moves to auth.conf with the next rollout that has another reason.
func commandChanged(live, desired []string) bool {
	return !slices.Equal(live, desired) && !slices.Equal(live, legacyAuthCommand(desired))
}
