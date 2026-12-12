package controller

import (
	"slices"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	hyperv1 "hyperspike.io/valkey-operator/api/v1"
	globalcfg "hyperspike.io/valkey-operator/cfg"
	"hyperspike.io/valkey-operator/internal/resources"
)

// A StatefulSet written by an operator before auth.conf takes the password on
// its command line. That alone must not count as a change, or the upgrade
// restarts every pod of every password-protected Valkey.
func TestLegacyAuthCommand(t *testing.T) {
	plain := &hyperv1.Valkey{ObjectMeta: metav1.ObjectMeta{Name: "cache", Namespace: "apps"}}
	hostname := &hyperv1.Valkey{ObjectMeta: metav1.ObjectMeta{Name: "cache", Namespace: "apps"},
		Spec: hyperv1.ValkeySpec{ClusterPreferredEndpointType: "hostname"}}
	// The command lines as the operator wrote them before auth.conf.
	legacyPlain := []string{"valkey-server", resources.ValkeyConfPath,
		"--requirepass", "$(VALKEY_PASSWORD)", "--primaryauth", "$(VALKEY_PASSWORD)"}
	legacyHostname := append(append([]string{}, legacyPlain...),
		"--cluster-announce-hostname", "$(POD_NAME).cache-headless.apps.svc.cluster.local")

	// Templates from then didn't announce the pod IP either (quietTemplate
	// undoes that with legacyAnnounceTemplate).
	if !slices.Equal(legacyPlain, legacyAuthCommand(resources.WithoutAnnounceIP(resources.LegacyCommand(plain, nil)))) {
		t.Errorf("legacy command counted as changed: %v", resources.LegacyCommand(plain, nil))
	}
	if !slices.Equal(legacyHostname, legacyAuthCommand(resources.WithoutAnnounceIP(resources.LegacyCommand(hostname, nil)))) {
		t.Errorf("legacy hostname command counted as changed: %v", resources.LegacyCommand(hostname, nil))
	}
	// Anything else still counts.
	if slices.Equal(legacyPlain, legacyAuthCommand(resources.LegacyCommand(hostname, nil))) {
		t.Error("legacy command without the announce flag not counted as changed")
	}
	anon := resources.LegacyCommand(&hyperv1.Valkey{Spec: hyperv1.ValkeySpec{AnonymousAuth: true}}, nil)
	if slices.Equal(legacyPlain, legacyAuthCommand(anon)) {
		t.Error("switching to anonymous auth not counted as changed")
	}

	vk, _, global := testGlobal("east")
	global.spec.Network = hyperv1.GlobalNetworkLoadBalancer
	desired := resources.LegacyCommand(vk, global.view(vk))
	legacy := []string{desired[0], desired[1], strings.Replace(desired[2], "--include "+resources.AuthConfPath,
		`--requirepass "$VALKEY_PASSWORD" --primaryauth "$VALKEY_PASSWORD"`, 1)}
	if legacy[2] == desired[2] {
		t.Fatalf("global LoadBalancer command has no auth.conf include: %v", desired)
	}
	if !slices.Equal(legacy, legacyAuthCommand(desired)) {
		t.Errorf("legacy global LoadBalancer command counted as changed: %v", desired)
	}
}

// Moving the valkey container to start.sh alone restarts no pod: the legacy
// form is the command without it, for every shape of command.
func TestLegacyStartTemplate(t *testing.T) {
	vk, _, global := testGlobal("east")
	global.spec.Network = hyperv1.GlobalNetworkLoadBalancer
	plain := &hyperv1.Valkey{ObjectMeta: metav1.ObjectMeta{Name: "cache", Namespace: "apps"}}
	for _, c := range []struct {
		vk *hyperv1.Valkey
		g  *resources.Global
	}{{plain, nil}, {vk, global.view(vk)}} {
		desired := resources.Command(c.vk, c.g)
		if slices.Equal(desired, resources.LegacyCommand(c.vk, c.g)) {
			t.Fatalf("no start.sh in %v", desired)
		}
		tmpl := &corev1.PodTemplateSpec{Spec: corev1.PodSpec{Containers: []corev1.Container{{Name: resources.Valkey, Command: desired}}}}
		if !usesStartScript(tmpl) {
			t.Errorf("start.sh not seen in %v", desired)
		}
		legacy := legacyStartTemplate(tmpl)
		if got := legacy.Spec.Containers[0].Command; !slices.Equal(got, resources.LegacyCommand(c.vk, c.g)) {
			t.Errorf("legacy command %v, want %v", got, resources.LegacyCommand(c.vk, c.g))
		}
		if usesStartScript(legacy) {
			t.Errorf("legacy template still uses start.sh: %v", legacy.Spec.Containers[0].Command)
		}
	}
}

// The probes and the exporter read the password from the auth.conf Secret,
// so they can't drift from what valkey-server loaded when a user's own
// password Secret changes; the legacy form points them back at that Secret.
func TestLegacyAuthTemplate(t *testing.T) {
	vk := &hyperv1.Valkey{ObjectMeta: metav1.ObjectMeta{Name: "cache", Namespace: "apps"},
		Spec: hyperv1.ValkeySpec{ServicePassword: &corev1.SecretKeySelector{
			LocalObjectReference: corev1.LocalObjectReference{Name: "mine"}, Key: "pw"}}}
	vk.Spec.Prometheus = true
	current := &resources.StatefulSet(vk, resources.StatefulSetOptions{Config: &globalcfg.Config{}}).Spec.Template
	if !usesExporterUser(current) {
		t.Fatal("the exporter doesn't read as _exporter")
	}
	// Before the internal users, as quietTemplate compares it.
	desired := legacyExporterTemplate(vk, current)
	if usesExporterUser(desired) {
		t.Fatal("the legacy exporter still reads as _exporter")
	}
	// The password variables of each container, as Secret/key.
	passwords := func(tmpl *corev1.PodTemplateSpec) map[string][]string {
		out := map[string][]string{}
		for _, c := range tmpl.Spec.Containers {
			for _, e := range c.Env {
				if e.ValueFrom != nil && e.ValueFrom.SecretKeyRef != nil {
					out[c.Name] = append(out[c.Name], e.ValueFrom.SecretKeyRef.Name+"/"+e.ValueFrom.SecretKeyRef.Key)
				}
			}
		}
		return out
	}
	check := func(tmpl *corev1.PodTemplateSpec, want string) {
		t.Helper()
		got := passwords(tmpl)
		for _, c := range []string{resources.Valkey, resources.Metrics} {
			if !slices.Equal(got[c], []string{want, want}) {
				t.Errorf("container %s reads its passwords from %v, want %s twice", c, got[c], want)
			}
		}
	}
	check(desired, "cache.auth-conf/password")
	legacy := legacyAuthTemplate(vk, desired)
	if usesAuthConf(legacy) || !usesAuthConf(desired) {
		t.Error("legacy template still mounts auth.conf, or the desired one lost it")
	}
	check(legacy, "mine/pw")
	for _, c := range legacy.Spec.Containers {
		if slices.ContainsFunc(c.VolumeMounts, func(m corev1.VolumeMount) bool { return m.Name == resources.AuthConfVolumeName }) {
			t.Errorf("legacy %q still mounts auth.conf", c.Name)
		}
	}
	if !slices.Contains(legacy.Spec.Containers[0].Command, "--requirepass") {
		t.Errorf("legacy command %v has no --requirepass", legacy.Spec.Containers[0].Command)
	}
}

// A name that is not a DNS-1123 label is an invalid spec, caught before any
// child is created. A dotted name is one, which is what keeps
// AuthConfSecretName from naming another Valkey's password Secret. A leading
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
