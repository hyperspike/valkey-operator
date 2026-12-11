/*
Copyright 2024.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package resources

import (
	"fmt"
	"strings"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	hyperv1 "hyperspike.io/valkey-operator/api/v1"
)

// PasswordSecret holds the password of a Valkey that names no Secret of its own.
func PasswordSecret(valkey *hyperv1.Valkey, password string) *corev1.Secret {
	return &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Name:      valkey.Name,
			Namespace: valkey.Namespace,
			Labels:    Labels(valkey),
		},
		Data: map[string][]byte{
			"password": []byte(password),
		},
	}
}

// PasswordSecretKey is the key of the password in PasswordSecretName.
func PasswordSecretKey(valkey *hyperv1.Valkey) string {
	if valkey.Spec.ServicePassword == nil {
		return "password"
	}
	return valkey.Spec.ServicePassword.Key
}

// PasswordSecretName is the Secret holding the Valkey's password: the user's
// own (spec.servicePassword), or the one the operator creates.
func PasswordSecretName(valkey *hyperv1.Valkey) string {
	if valkey.Spec.ServicePassword == nil {
		return valkey.Name
	}
	return valkey.Spec.ServicePassword.Name
}

// The password reaches valkey-server through a config file it includes, not
// through its command line: every process on the node can read another's
// command line (ps, /proc/<pid>/cmdline), and the kubelet logs it too.
const (
	AuthConfVolumeName = "valkey-auth"
	AuthConfMountPath  = "/valkey/auth"
	AuthConfFile       = "auth.conf"
	AuthConfPath       = AuthConfMountPath + "/" + AuthConfFile
	// AuthConfPasswordKey holds the bare password next to auth.conf, for
	// the probes and the exporter. Reading it from the same Secret as
	// auth.conf keeps them on the password valkey-server started with: a
	// user's own password Secret carries no operator label, so the
	// operator is not told when it changes, and only a reconcile copies it
	// here.
	AuthConfPasswordKey = "password"
	// AuthConfPreviousKey holds the password a rotation replaced, until
	// every pod has restarted with the new one.
	AuthConfPreviousKey = "previous-password"
)

// AuthConfSecretName is the Secret holding auth.conf. The dot keeps it
// apart from every other Valkey's objects: a Valkey's own name is a DNS-1123
// label (the controller validates it), which has none. With a dash, the auth.conf of
// Valkey "cache" would be the password Secret of a Valkey "cache-auth-conf".
func AuthConfSecretName(valkey *hyperv1.Valkey) string {
	return valkey.Name + ".auth-conf"
}

// AuthConfSecret holds auth.conf: the password, the one a rotation replaced
// and the rotation's revision, each "" when there is none.
func AuthConfSecret(valkey *hyperv1.Valkey, password, previous, revision string) *corev1.Secret {
	secret := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Name:      AuthConfSecretName(valkey),
			Namespace: valkey.Namespace,
			Labels:    Labels(valkey),
		},
		Type: corev1.SecretTypeOpaque,
		Data: map[string][]byte{
			AuthConfFile:        []byte(renderAuthConf(password)),
			AuthConfPasswordKey: []byte(password),
		},
	}
	if previous != "" {
		secret.Data[AuthConfPreviousKey] = []byte(previous)
	}
	if revision != "" {
		secret.Annotations = map[string]string{PasswordRevisionAnnotation: revision}
	}
	return secret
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

// authConfVolume is the pod volume of the auth.conf Secret.
func authConfVolume(valkey *hyperv1.Valkey) corev1.Volume {
	return corev1.Volume{
		Name: AuthConfVolumeName,
		VolumeSource: corev1.VolumeSource{Secret: &corev1.SecretVolumeSource{
			SecretName: AuthConfSecretName(valkey),
		}},
	}
}

// authPasswordEnv is an environment variable holding the password, read from
// the auth.conf Secret so it always matches what valkey-server loaded.
func authPasswordEnv(valkey *hyperv1.Valkey, name string) corev1.EnvVar {
	return corev1.EnvVar{
		Name: name,
		ValueFrom: &corev1.EnvVarSource{SecretKeyRef: &corev1.SecretKeySelector{
			Key:                  AuthConfPasswordKey,
			LocalObjectReference: corev1.LocalObjectReference{Name: AuthConfSecretName(valkey)},
		}},
	}
}

// PasswordRevisionAnnotation names the password rotation auth.conf is at, on
// its Secret and on the pod template. Absent until the first rotation, so an
// operator upgrade restarts nothing.
const PasswordRevisionAnnotation = "hyperspike.io/password-revision" // #nosec G101 -- an annotation name, not a credential
