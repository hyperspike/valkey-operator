package main

import (
	"bytes"
	"os"
	"testing"
)

// The checked-in Role follows the ClusterRole.
func TestRoleIsCurrent(t *testing.T) {
	in, err := os.ReadFile("../../config/rbac/role.yaml")
	if err != nil {
		t.Fatal(err)
	}
	want, err := convert(in)
	if err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile("../../config/namespaced/rbac/role.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Error("config/namespaced/rbac/role.yaml is out of date: run make manifests")
	}
	for _, r := range clusterScoped {
		if bytes.Contains(got, []byte("- "+r+"\n")) {
			t.Errorf("the Role names %s, which is cluster-scoped", r)
		}
	}
}
