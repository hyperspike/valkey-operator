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
	"crypto/sha256"
	"encoding/hex"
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

// The internal users, which leave the default user, and the password in the
// Valkey's password Secret, to the clients. auth.conf defines them by the
// SHA-256 of their passwords, which the auth.conf Secret holds under the
// keys below.
const (
	OperatorUser    = "_operator"
	ReplicationUser = "_replication"
	ExporterUser    = "_exporter"

	AuthConfOperatorKey    = "operator-password"    // #nosec G101 -- a Secret key name, not a credential
	AuthConfReplicationKey = "replication-password" // #nosec G101 -- a Secret key name, not a credential
	AuthConfExporterKey    = "exporter-password"    // #nosec G101 -- a Secret key name, not a credential

	// SentinelUser is the user the Sentinels and HAProxy log in to the
	// servers, and to the Sentinels, as. Only a Valkey with sentinel has it.
	SentinelUser        = "_sentinel"
	AuthConfSentinelKey = "sentinel-password" // #nosec G101 -- a Secret key name, not a credential
)

// InternalPasswords are the passwords of the internal users, all "" before
// they exist.
type InternalPasswords struct {
	Operator    string
	Replication string
	Exporter    string
	// Sentinel is _sentinel's, "" but for a Valkey with sentinel. Set
	// doesn't ask for it.
	Sentinel string
}

// Set reports whether every internal user has a password.
func (p InternalPasswords) Set() bool {
	return p.Operator != "" && p.Replication != "" && p.Exporter != ""
}

// InternalUser is one internal user: its name, password and ACL rules.
type InternalUser struct {
	Name     string
	Password string
	// Rules grant the user its commands, keys and channels. They neither
	// turn it on nor set its password.
	Rules []string
}

// Users lists the internal users with their rules.
func (p InternalPasswords) Users() []InternalUser {
	users := []InternalUser{
		// The operator runs the cluster: CLUSTER, CONFIG, MIGRATE and more.
		{OperatorUser, p.Operator, []string{"~*", "&*", "+@all"}},
		// Replicas sync from their primary as this user, and Valkey 9's
		// atomic slot migrations log in to the target with the same
		// credentials (primaryuser/primaryauth). The target then runs the
		// moved keys' data stream (SELECT, RESTORE and every write the slots
		// take meanwhile) as this user, so it needs every command on every
		// key. Its password is still apart from the clients'.
		{ReplicationUser, p.Replication, []string{"~*", "&*", "+@all"}},
		// What redis_exporter reads, as its documentation lists it.
		{ExporterUser, p.Exporter, []string{aclNoCommands, "+@connection", "+memory", "-readonly", "+strlen", "+config|get",
			"+xinfo", "+pfcount", "-quit", "+zcard", "+type", "+xlen", "-readwrite", "-command", "+client", "-wait",
			"+scard", "+llen", "+hlen", "+get", "+eval", "+slowlog", "+cluster|info", "-hello", "-echo", aclInfo,
			"+latency", "+scan", "-reset", "-auth", "-asking"}},
	}
	if p.Sentinel != "" {
		users = append(users, InternalUser{SentinelUser, p.Sentinel, SentinelRules})
	}
	return users
}

// SentinelRules are what a Sentinel runs on the servers, as Valkey's
// documentation lists it (REPLICAOF is SLAVEOF's new name), and what
// HAProxy's health checks run: PING, INFO and ROLE.
var SentinelRules = []string{aclNoCommands, "&*", "+multi", "+exec", "+slaveof", "+replicaof", "+ping", "+subscribe",
	"+config|rewrite", "+role", "+publish", aclInfo, "+client|setname", "+client|kill", "+script|kill"}

// InternalUsers reports whether the Valkey runs the internal users. The
// members of a global Valkey don't: their replicas replicate across members,
// whose auth.conf Secrets would each have other passwords.
func InternalUsers(valkey *hyperv1.Valkey) bool {
	return !valkey.Spec.AnonymousAuth && valkey.Spec.Global == nil
}

// PasswordHash is how an ACL rule names a password: #<sha256>.
func PasswordHash(password string) string {
	sum := sha256.Sum256([]byte(password))
	return "#" + hex.EncodeToString(sum[:])
}

// AuthConfSecretName is the Secret holding auth.conf. The dot keeps it
// apart from every other Valkey's objects: a Valkey's own name is a DNS-1123
// label (the controller validates it), which has none. With a dash, the auth.conf of
// Valkey "cache" would be the password Secret of a Valkey "cache-auth-conf".
func AuthConfSecretName(valkey *hyperv1.Valkey) string {
	return valkey.Name + ".auth-conf"
}

// AuthConfSecret holds auth.conf: the password, the one a rotation replaced,
// the rotation's revision, each "" when there is none, and the internal
// users' passwords, if they are set. With them, it holds users.acl too, which
// defines the users, acl's among them.
func AuthConfSecret(valkey *hyperv1.Valkey, password, previous, revision string, internal InternalPasswords, acl ACL) *corev1.Secret {
	secret := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Name:      AuthConfSecretName(valkey),
			Namespace: valkey.Namespace,
			Labels:    Labels(valkey),
		},
		Type: corev1.SecretTypeOpaque,
		Data: map[string][]byte{
			AuthConfFile:        []byte(renderAuthConf(password, internal)),
			AuthConfPasswordKey: []byte(password),
		},
	}
	annotations := map[string]string{}
	if internal.Set() {
		secret.Data[AuthConfOperatorKey] = []byte(internal.Operator)
		secret.Data[AuthConfReplicationKey] = []byte(internal.Replication)
		secret.Data[AuthConfExporterKey] = []byte(internal.Exporter)
		if internal.Sentinel != "" {
			secret.Data[AuthConfSentinelKey] = []byte(internal.Sentinel)
		}
		// The previous password works until every pod has restarted with
		// the new one, as on the pods that took it live.
		file, rev := RenderACLFile([]string{password, previous}, internal, acl.Users)
		secret.Data[ACLFileKey] = []byte(file)
		if r := MarshalRotations(acl.Rotations); r != nil {
			secret.Data[ACLRotationsKey] = r
		}
		if o := MarshalOwners(acl.Owners); o != nil {
			secret.Data[ACLOwnersKey] = o
		}
		annotations[ACLRevisionAnnotation] = rev
	}
	if previous != "" {
		secret.Data[AuthConfPreviousKey] = []byte(previous)
	}
	if revision != "" {
		annotations[PasswordRevisionAnnotation] = revision
	}
	if len(annotations) > 0 {
		secret.Annotations = annotations
	}
	return secret
}

// renderAuthConf is the config valkey-server includes for its password. With
// the internal users, it loads the users from users.acl, and replicas
// authenticate to their primary as _replication.
func renderAuthConf(password string, internal InternalPasswords) string {
	q := quoteConfValue(password)
	if !internal.Set() {
		return "requirepass " + q + "\nprimaryauth " + q + "\n"
	}
	var b strings.Builder
	b.WriteString("aclfile " + ACLFilePath + "\n")
	b.WriteString("primaryuser " + ReplicationUser + "\n")
	b.WriteString("primaryauth " + quoteConfValue(internal.Replication) + "\n")
	return b.String()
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

// AuthPasswordEnv is authPasswordEnv, for the controller's legacy templates.
func AuthPasswordEnv(valkey *hyperv1.Valkey, name string) corev1.EnvVar {
	return authPasswordEnv(valkey, name)
}

// authPasswordEnv is an environment variable holding the password, read from
// the auth.conf Secret so it always matches what valkey-server loaded.
func authPasswordEnv(valkey *hyperv1.Valkey, name string) corev1.EnvVar {
	return authSecretEnv(valkey, name, AuthConfPasswordKey)
}

// authSecretEnv is an environment variable holding a key of the auth.conf
// Secret.
func authSecretEnv(valkey *hyperv1.Valkey, name, key string) corev1.EnvVar {
	return corev1.EnvVar{
		Name: name,
		ValueFrom: &corev1.EnvVarSource{SecretKeyRef: &corev1.SecretKeySelector{
			Key:                  key,
			LocalObjectReference: corev1.LocalObjectReference{Name: AuthConfSecretName(valkey)},
		}},
	}
}

// PasswordRevisionAnnotation names the password rotation auth.conf is at, on
// its Secret and on the pod template. Absent until the first rotation, so an
// operator upgrade restarts nothing.
const PasswordRevisionAnnotation = "hyperspike.io/password-revision" // #nosec G101 -- an annotation name, not a credential
