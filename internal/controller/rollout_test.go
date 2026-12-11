package controller

import (
	"context"
	"testing"

	appsv1 "k8s.io/api/apps/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	hyperv1 "hyperspike.io/valkey-operator/api/v1"
	"hyperspike.io/valkey-operator/internal/cluster"
)

func stsWithPartition(replicas int32, partition *int32) *appsv1.StatefulSet {
	sts := &appsv1.StatefulSet{Spec: appsv1.StatefulSetSpec{Replicas: &replicas}}
	sts.Spec.UpdateStrategy = appsv1.StatefulSetUpdateStrategy{Type: appsv1.RollingUpdateStatefulSetStrategyType}
	if partition != nil {
		sts.Spec.UpdateStrategy.RollingUpdate = &appsv1.RollingUpdateStatefulSetStrategy{Partition: partition}
	}
	return sts
}

func TestFailoverCandidate(t *testing.T) {
	primary := &cluster.Node{ID: "p", Name: "v-0", Index: 0, Connected: true, Flags: []string{"master"}}
	replica := func(name string, index int, offset int64, synced bool) *cluster.Node {
		return &cluster.Node{ID: name, Name: name, Index: index, Connected: true, Flags: []string{"slave"},
			Primary: "p", ReplOffset: offset, Synced: synced}
	}

	// 0 replicas: nothing to hand over to.
	if got := failoverCandidate(primary, []*cluster.Node{primary}, nil); got != nil {
		t.Fatalf("no replicas: got %s", got.Name)
	}

	// 1 replica: it is chosen once synced, never before.
	r1 := replica("v-3", 3, 100, false)
	if got := failoverCandidate(primary, []*cluster.Node{primary, r1}, nil); got != nil {
		t.Fatalf("unsynced replica chosen")
	}
	r1.Synced = true
	if got := failoverCandidate(primary, []*cluster.Node{primary, r1}, nil); got != r1 {
		t.Fatalf("1 replica: got %v", got)
	}
	r1.Connected = false
	if got := failoverCandidate(primary, []*cluster.Node{primary, r1}, nil); got != nil {
		t.Fatalf("unreachable replica chosen")
	}
	r1.Connected = true

	// 2 replicas: an updated one wins over a further-ahead one, then the
	// offset decides, then the ordinal.
	r2 := replica("v-6", 6, 200, true)
	nodes := make([]*cluster.Node, 0, 4)
	nodes = append(nodes, primary, r1, r2)
	if got := failoverCandidate(primary, nodes, map[string]bool{"v-3": true}); got != r1 {
		t.Fatalf("updated replica: got %s", got.Name)
	}
	if got := failoverCandidate(primary, nodes, nil); got != r2 {
		t.Fatalf("highest offset: got %s", got.Name)
	}
	r2.ReplOffset = 100
	if got := failoverCandidate(primary, nodes, nil); got != r1 {
		t.Fatalf("lowest ordinal: got %s", got.Name)
	}

	// A replica of another primary is never chosen.
	other := replica("v-4", 4, 900, true)
	other.Primary = "q"
	if got := failoverCandidate(primary, append(nodes, other), nil); got == other {
		t.Fatalf("replica of another shard chosen")
	}
}

func TestFailoverTracker(t *testing.T) {
	var tr failoverTracker
	v := &hyperv1.Valkey{ObjectMeta: metav1.ObjectMeta{Name: "v", Namespace: "ns"}}
	if _, ok := tr.get(v, "v-0"); ok {
		t.Fatal("empty tracker reported a failover")
	}
	tr.set(v, "v-0")
	if _, ok := tr.get(v, "v-0"); !ok {
		t.Fatal("failover not recorded")
	}
	if _, ok := tr.get(v, "v-1"); ok {
		t.Fatal("failover reported for another pod")
	}
	tr.clear(v)
	if _, ok := tr.get(v, "v-0"); ok {
		t.Fatal("failover not cleared")
	}
}

func TestStatefulSetRolling(t *testing.T) {
	settled := func(replicas int32) *appsv1.StatefulSet {
		sts := stsWithPartition(replicas, nil)
		sts.Generation = 3
		sts.Status = appsv1.StatefulSetStatus{
			ObservedGeneration: 3, Replicas: replicas, UpdatedReplicas: replicas, ReadyReplicas: replicas,
			CurrentRevision: "r1", UpdateRevision: "r1",
		}
		return sts
	}
	cases := []struct {
		name   string
		mutate func(*appsv1.StatefulSet)
		want   bool
	}{
		{"settled", func(*appsv1.StatefulSet) {}, false},
		{"spec not observed yet", func(s *appsv1.StatefulSet) { s.Generation = 4 }, true},
		{"pods on the old revision", func(s *appsv1.StatefulSet) {
			s.Status.UpdateRevision, s.Status.UpdatedReplicas = "r2", 0
		}, true},
		{"last pod replaced but not ready (revisions not swapped)", func(s *appsv1.StatefulSet) {
			s.Status.UpdateRevision, s.Status.ReadyReplicas = "r2", 2
		}, true},
		{"scale-up pods not created yet", func(s *appsv1.StatefulSet) {
			n := int32(5)
			s.Spec.Replicas = &n
		}, true},
		{"no status at all (never observed)", func(s *appsv1.StatefulSet) {
			s.Status = appsv1.StatefulSetStatus{}
		}, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			sts := settled(3)
			tc.mutate(sts)
			if got := statefulSetRolling(sts); got != tc.want {
				t.Errorf("statefulSetRolling() = %v, want %v", got, tc.want)
			}
		})
	}
}

// What is applied to the StatefulSet is computed from the live one, so it
// must not come from a cache that may be behind.
func TestStatefulSetIsReadLive(t *testing.T) {
	for _, obj := range UncachedObjects() {
		if _, ok := obj.(*appsv1.StatefulSet); ok {
			return
		}
	}
	t.Error("StatefulSets are read from the cache")
}

func TestRolloutHeld(t *testing.T) {
	vk := &hyperv1.Valkey{ObjectMeta: metav1.ObjectMeta{Name: "vk", Namespace: "default"}}
	ctx := context.Background()
	r, _ := hibernationFixture(t, vk)
	if held, err := r.rolloutHeld(ctx, vk); err != nil || held {
		t.Errorf("without a StatefulSet: %v, %v", held, err)
	}
	for partition, want := range map[int32]bool{0: false, 3: true} {
		sts := &appsv1.StatefulSet{ObjectMeta: metav1.ObjectMeta{Name: "vk", Namespace: "default"}}
		sts.Spec.UpdateStrategy = partitioned(partition)
		r, _ := hibernationFixture(t, vk.DeepCopy(), sts)
		if held, err := r.rolloutHeld(ctx, vk); err != nil || held != want {
			t.Errorf("partition %d: held = %v, %v, want %v", partition, held, err, want)
		}
	}
}
