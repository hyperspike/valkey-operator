package crds

import (
	"os"
	"path/filepath"
	"slices"
	"testing"

	rbacv1 "k8s.io/api/rbac/v1"
	"sigs.k8s.io/yaml"
)

func TestLoad(t *testing.T) {
	objs, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	names := map[string]bool{}
	for _, o := range objs {
		names[o.GetName()] = true
	}
	for _, want := range []string{"valkeys.hyperspike.io", "valkeystreamgroups.hyperspike.io", "valkeyglobals.hyperspike.io",
		"valkeybackups.hyperspike.io", "valkeyscheduledbackups.hyperspike.io"} {
		if !names[want] {
			t.Fatalf("embedded CRDs %v lack %s", names, want)
		}
	}
}

// The operator can only patch the CRDs its role names, so a new CRD needs
// its name added to the RBAC marker in install.go.
func TestRoleCoversEmbeddedCRDs(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "config", "rbac", "role.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	role := &rbacv1.ClusterRole{}
	if err := yaml.Unmarshal(raw, role); err != nil {
		t.Fatal(err)
	}
	var patchable []string
	for _, rule := range role.Rules {
		if slices.Contains(rule.APIGroups, "apiextensions.k8s.io") && slices.Contains(rule.Verbs, "patch") {
			patchable = append(patchable, rule.ResourceNames...)
		}
	}
	objs, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	for _, o := range objs {
		if !slices.Contains(patchable, o.GetName()) {
			t.Errorf("role.yaml can't patch the embedded CRD %s (patchable: %v)", o.GetName(), patchable)
		}
	}
}

func TestNewer(t *testing.T) {
	for _, c := range []struct {
		installed, ours string
		want            bool
	}{
		{"v0.0.71", "v0.0.70", true},  // rollback: keep the newer schema
		{"v0.0.70", "v0.0.71", false}, // upgrade
		{"v0.0.70", "v0.0.70", false}, // same version re-applies
		{"", "v0.0.70", false},        // never applied by the operator
		{"abc1234", "v0.0.70", false}, // a development build applied it
		{"v0.0.71", "abc1234", false}, // a development build applies its own
	} {
		if got := newer(c.installed, c.ours); got != c.want {
			t.Errorf("newer(%q, %q) = %v, want %v", c.installed, c.ours, got, c.want)
		}
	}
}
