package controller

import (
	"testing"

	hyperspikeiov1 "hyperspike.io/valkey-operator/api/v1"
	globalcfg "hyperspike.io/valkey-operator/cfg"
	"hyperspike.io/valkey-operator/internal/resources"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// The standalone pod count must not depend on the in-memory spec: every
// Status().Update decodes the stored spec (nodes defaults to 3) back into it.
func TestStandaloneRunsOnePodWhateverTheSpec(t *testing.T) {
	r := &ValkeyReconciler{GlobalConfig: &globalcfg.Config{ValkeyImage: "valkey", SidecarImage: "sidecar", Nodes: 3}}
	v := &hyperspikeiov1.Valkey{ObjectMeta: metav1.ObjectMeta{Name: "vk"}, Spec: hyperspikeiov1.ValkeySpec{Standalone: true, Shards: 3}}
	if err := r.validateValkeySpec(v); err != nil {
		t.Fatal(err)
	}
	// Simulate a status update restoring the stored spec.
	v.Spec.Shards = 5
	if got := resources.PodCount(v); got != 1 {
		t.Errorf("standalone podCount = %d, want 1", got)
	}
	if got := resources.ShardCount(v); got != 1 {
		t.Errorf("standalone shardCount = %d, want 1", got)
	}

	c := &hyperspikeiov1.Valkey{ObjectMeta: metav1.ObjectMeta{Name: "vk"}, Spec: hyperspikeiov1.ValkeySpec{Shards: 3, Replicas: 1}}
	if err := r.validateValkeySpec(c); err != nil {
		t.Fatal(err)
	}
	if got := resources.PodCount(c); got != 6 {
		t.Errorf("cluster podCount = %d, want 6", got)
	}
}
