package controller

import (
	"strings"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	hyperv1 "hyperspike.io/valkey-operator/api/v1"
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
func TestCommandChangedIgnoresLegacyAuth(t *testing.T) {
	plain := &hyperv1.Valkey{ObjectMeta: metav1.ObjectMeta{Name: "cache", Namespace: "apps"}}
	hostname := &hyperv1.Valkey{ObjectMeta: metav1.ObjectMeta{Name: "cache", Namespace: "apps"},
		Spec: hyperv1.ValkeySpec{ClusterPreferredEndpointType: "hostname"}}
	// The command lines as the operator wrote them before auth.conf.
	legacyPlain := []string{"valkey-server", valkeyConfPath,
		"--requirepass", "$(VALKEY_PASSWORD)", "--primaryauth", "$(VALKEY_PASSWORD)"}
	legacyHostname := append(append([]string{}, legacyPlain...),
		"--cluster-announce-hostname", "$(POD_NAME).cache-headless.apps.svc.cluster.local")

	if commandChanged(legacyPlain, valkeyCommand(plain)) {
		t.Errorf("legacy command counted as changed: %v", valkeyCommand(plain))
	}
	if commandChanged(legacyHostname, valkeyCommand(hostname)) {
		t.Errorf("legacy hostname command counted as changed: %v", valkeyCommand(hostname))
	}
	if commandChanged(valkeyCommand(plain), valkeyCommand(plain)) {
		t.Error("identical command counted as changed")
	}
	// Anything else still counts.
	if !commandChanged(legacyPlain, valkeyCommand(hostname)) {
		t.Error("legacy command without the announce flag not counted as changed")
	}
	anon := valkeyCommand(&hyperv1.Valkey{Spec: hyperv1.ValkeySpec{AnonymousAuth: true}})
	if !commandChanged(legacyPlain, anon) {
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
	if commandChanged(legacy, desired) {
		t.Errorf("legacy global LoadBalancer command counted as changed: %v", desired)
	}
}
