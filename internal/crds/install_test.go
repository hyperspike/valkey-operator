package crds

import "testing"

func TestLoad(t *testing.T) {
	objs, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	names := map[string]bool{}
	for _, o := range objs {
		names[o.GetName()] = true
	}
	if !names["valkeys.hyperspike.io"] {
		t.Fatalf("embedded CRDs %v lack valkeys.hyperspike.io", names)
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
