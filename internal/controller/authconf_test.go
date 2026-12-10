package controller

import (
	"slices"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	hyperv1 "hyperspike.io/valkey-operator/api/v1"
	globalcfg "hyperspike.io/valkey-operator/cfg"
)

func TestQuoteConfValue(t *testing.T) {
	for in, want := range map[string]string{
		"hunter2":        `"hunter2"`,
		`a"b`:            `"a\"b"`,
		`a\b`:            `"a\\b"`,
		"a b":            `"a b"`,
		"line\nbreak":    `"line\x0abreak"`,
		"caf\xc3\xa9":    `"caf\xc3\xa9"`,
		"-Abc0123456789": `"-Abc0123456789"`,
	} {
		if got := quoteConfValue(in); got != want {
			t.Errorf("quoteConfValue(%q) = %s, want %s", in, got, want)
		}
	}
	if got, want := renderAuthConf(`p"w`), "requirepass \"p\\\"w\"\nprimaryauth \"p\\\"w\"\n"; got != want {
		t.Errorf("renderAuthConf = %q, want %q", got, want)
	}
}

// A StatefulSet written by an operator before auth.conf takes the password on
// its command line. That alone must not count as a change, or the upgrade
// restarts every pod of every password-protected Valkey.
func TestLegacyAuthCommand(t *testing.T) {
	plain := &hyperv1.Valkey{ObjectMeta: metav1.ObjectMeta{Name: "cache", Namespace: "apps"}}
	hostname := &hyperv1.Valkey{ObjectMeta: metav1.ObjectMeta{Name: "cache", Namespace: "apps"},
		Spec: hyperv1.ValkeySpec{ClusterPreferredEndpointType: "hostname"}}
	// The command lines as the operator wrote them before auth.conf.
	legacyPlain := []string{"valkey-server", valkeyConfPath,
		"--requirepass", "$(VALKEY_PASSWORD)", "--primaryauth", "$(VALKEY_PASSWORD)"}
	legacyHostname := append(append([]string{}, legacyPlain...),
		"--cluster-announce-hostname", "$(POD_NAME).cache-headless.apps.svc.cluster.local")

	if !slices.Equal(legacyPlain, legacyAuthCommand(valkeyCommand(plain))) {
		t.Errorf("legacy command counted as changed: %v", valkeyCommand(plain))
	}
	if !slices.Equal(legacyHostname, legacyAuthCommand(valkeyCommand(hostname))) {
		t.Errorf("legacy hostname command counted as changed: %v", valkeyCommand(hostname))
	}
	// Anything else still counts.
	if slices.Equal(legacyPlain, legacyAuthCommand(valkeyCommand(hostname))) {
		t.Error("legacy command without the announce flag not counted as changed")
	}
	anon := valkeyCommand(&hyperv1.Valkey{Spec: hyperv1.ValkeySpec{AnonymousAuth: true}})
	if slices.Equal(legacyPlain, legacyAuthCommand(anon)) {
		t.Error("switching to anonymous auth not counted as changed")
	}

	vk, _, global := testGlobal("east")
	global.spec.Network = hyperv1.GlobalNetworkLoadBalancer
	desired := valkeyCommandFor(vk, global)
	legacy := []string{desired[0], desired[1], strings.Replace(desired[2], "--include "+authConfPath,
		`--requirepass "$VALKEY_PASSWORD" --primaryauth "$VALKEY_PASSWORD"`, 1)}
	if legacy[2] == desired[2] {
		t.Fatalf("global LoadBalancer command has no auth.conf include: %v", desired)
	}
	if !slices.Equal(legacy, legacyAuthCommand(desired)) {
		t.Errorf("legacy global LoadBalancer command counted as changed: %v", desired)
	}
}

// The probes and the exporter read the password from the auth.conf Secret,
// so they can't drift from what valkey-server loaded when a user's own
// password Secret changes; the legacy form points them back at that Secret.
func TestLegacyAuthTemplate(t *testing.T) {
	vk := &hyperv1.Valkey{ObjectMeta: metav1.ObjectMeta{Name: "cache", Namespace: "apps"},
		Spec: hyperv1.ValkeySpec{ServicePassword: &corev1.SecretKeySelector{
			LocalObjectReference: corev1.LocalObjectReference{Name: "mine"}, Key: "pw"}}}
	desired := &corev1.PodTemplateSpec{Spec: corev1.PodSpec{
		Volumes: []corev1.Volume{authConfVolume(vk)},
		Containers: []corev1.Container{{
			Command:      valkeyCommand(vk),
			VolumeMounts: []corev1.VolumeMount{{Name: authConfVolumeName, MountPath: authConfMountPath}},
			Env:          []corev1.EnvVar{authPasswordEnv(vk, "REDISCLI_AUTH"), {Name: "OTHER", Value: "x"}},
		}, {Name: Metrics, Env: []corev1.EnvVar{authPasswordEnv(vk, "VALKEY_PASSWORD")}}},
	}}
	if ref := desired.Spec.Containers[0].Env[0].ValueFrom.SecretKeyRef; ref.Name != "cache.auth-conf" || ref.Key != authConfPasswordKey {
		t.Fatalf("REDISCLI_AUTH reads %s/%s, want the auth.conf Secret", ref.Name, ref.Key)
	}
	legacy := legacyAuthTemplate(vk, desired)
	if usesAuthConf(legacy) || !usesAuthConf(desired) {
		t.Error("legacy template still mounts auth.conf, or the desired one lost it")
	}
	for _, c := range legacy.Spec.Containers {
		if ref := c.Env[0].ValueFrom.SecretKeyRef; ref.Name != "mine" || ref.Key != "pw" {
			t.Errorf("legacy %s reads %s/%s, want mine/pw", c.Env[0].Name, ref.Name, ref.Key)
		}
		if len(c.VolumeMounts) != 0 {
			t.Errorf("legacy %q keeps mounts %v", c.Name, c.VolumeMounts)
		}
	}
	if !slices.Contains(legacy.Spec.Containers[0].Command, "--requirepass") {
		t.Errorf("legacy command %v has no --requirepass", legacy.Spec.Containers[0].Command)
	}
}

// A name that is not a DNS-1123 label is an invalid spec, caught before any
// child is created. A dotted name is one, which is what keeps
// authConfSecretName from naming another Valkey's password Secret. A leading
// digit is not: RelaxedServiceNameValidation lets a Service have one, and an
// existing Valkey named so must not stop being reconciled.
func TestValidateValkeySpecName(t *testing.T) {
	r := &ValkeyReconciler{GlobalConfig: &globalcfg.Config{Nodes: 3, ValkeyImage: "valkey:test"}}
	for name, ok := range map[string]bool{"cache": true, "cache-auth-conf": true, "cache.auth-conf": false, "1cache": true, "Cache": false} {
		vk := &hyperv1.Valkey{ObjectMeta: metav1.ObjectMeta{Name: name}}
		if err := r.validateValkeySpec(vk); (err == nil) != ok {
			t.Errorf("%q: err = %v, want ok %v", name, err, ok)
		}
	}
}
