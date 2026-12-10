package controller

import (
	"testing"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	hyperv1 "hyperspike.io/valkey-operator/api/v1"
)

func stsWithPartition(replicas int32, partition *int32) *appsv1.StatefulSet {
	sts := &appsv1.StatefulSet{Spec: appsv1.StatefulSetSpec{Replicas: &replicas}}
	sts.Spec.UpdateStrategy = appsv1.StatefulSetUpdateStrategy{Type: appsv1.RollingUpdateStatefulSetStrategyType}
	if partition != nil {
		sts.Spec.UpdateStrategy.RollingUpdate = &appsv1.RollingUpdateStatefulSetStrategy{Partition: partition}
	}
	return sts
}

func TestHoldRollout(t *testing.T) {
	emptyDir := &hyperv1.Valkey{Spec: hyperv1.ValkeySpec{EmptyDir: &corev1.EmptyDirVolumeSource{}}}
	partition := func(s *appsv1.StatefulSet) int32 {
		if s.Spec.UpdateStrategy.RollingUpdate == nil || s.Spec.UpdateStrategy.RollingUpdate.Partition == nil {
			return 0
		}
		return *s.Spec.UpdateStrategy.RollingUpdate.Partition
	}

	// A template change holds every existing pod.
	desired := &appsv1.StatefulSet{}
	holdRollout(emptyDir, stsWithPartition(6, nil), desired, []string{"image"})
	if got := partition(desired); got != 6 {
		t.Fatalf("template change: partition = %d, want 6", got)
	}

	// A mid-rollout partition is kept when only the size changes.
	two := int32(2)
	desired = &appsv1.StatefulSet{}
	holdRollout(emptyDir, stsWithPartition(6, &two), desired, []string{"replicas", "pvcRetentionPolicy"})
	if got := partition(desired); got != 2 {
		t.Fatalf("non-template change: partition = %d, want 2", got)
	}

	// A PVC-backed cluster is gated too: primaries must be failed over first.
	desired = &appsv1.StatefulSet{}
	holdRollout(&hyperv1.Valkey{}, stsWithPartition(6, nil), desired, []string{"image"})
	if got := partition(desired); got != 6 {
		t.Fatalf("PVC cluster: partition = %d, want 6", got)
	}

	// A standalone server on a volume has nothing to wait for or hand over to.
	desired = &appsv1.StatefulSet{}
	holdRollout(&hyperv1.Valkey{Spec: hyperv1.ValkeySpec{Standalone: true}}, stsWithPartition(1, nil), desired, []string{"image"})
	if desired.Spec.UpdateStrategy.RollingUpdate != nil {
		t.Fatalf("PVC-backed standalone got a partition")
	}

	// A standalone server on an emptyDir is still paced.
	desired = &appsv1.StatefulSet{}
	holdRollout(&hyperv1.Valkey{Spec: hyperv1.ValkeySpec{Standalone: true, EmptyDir: &corev1.EmptyDirVolumeSource{}}},
		stsWithPartition(1, nil), desired, []string{"image"})
	if got := partition(desired); got != 1 {
		t.Fatalf("emptyDir standalone: partition = %d, want 1", got)
	}
}

func TestFailoverCandidate(t *testing.T) {
	primary := &valkeyNode{id: "p", name: "v-0", index: 0, connected: true, flags: []string{"master"}}
	replica := func(name string, index int, offset int64, synced bool) *valkeyNode {
		return &valkeyNode{id: name, name: name, index: index, connected: true, flags: []string{"slave"},
			primary: "p", replOffset: offset, synced: synced}
	}

	// 0 replicas: nothing to hand over to.
	if got := failoverCandidate(primary, []*valkeyNode{primary}, nil); got != nil {
		t.Fatalf("no replicas: got %s", got.name)
	}

	// 1 replica: it is chosen once synced, never before.
	r1 := replica("v-3", 3, 100, false)
	if got := failoverCandidate(primary, []*valkeyNode{primary, r1}, nil); got != nil {
		t.Fatalf("unsynced replica chosen")
	}
	r1.synced = true
	if got := failoverCandidate(primary, []*valkeyNode{primary, r1}, nil); got != r1 {
		t.Fatalf("1 replica: got %v", got)
	}
	r1.connected = false
	if got := failoverCandidate(primary, []*valkeyNode{primary, r1}, nil); got != nil {
		t.Fatalf("unreachable replica chosen")
	}
	r1.connected = true

	// 2 replicas: an updated one wins over a further-ahead one, then the
	// offset decides, then the ordinal.
	r2 := replica("v-6", 6, 200, true)
	nodes := make([]*valkeyNode, 0, 4)
	nodes = append(nodes, primary, r1, r2)
	if got := failoverCandidate(primary, nodes, map[string]bool{"v-3": true}); got != r1 {
		t.Fatalf("updated replica: got %s", got.name)
	}
	if got := failoverCandidate(primary, nodes, nil); got != r2 {
		t.Fatalf("highest offset: got %s", got.name)
	}
	r2.replOffset = 100
	if got := failoverCandidate(primary, nodes, nil); got != r1 {
		t.Fatalf("lowest ordinal: got %s", got.name)
	}

	// A replica of another primary is never chosen.
	other := replica("v-4", 4, 900, true)
	other.primary = "q"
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

func TestPreStopFailoverWait(t *testing.T) {
	grace := func(s int64) *hyperv1.Valkey {
		return &hyperv1.Valkey{Spec: hyperv1.ValkeySpec{TerminationGracePeriodSeconds: &s}}
	}
	if got := terminationGracePeriod(&hyperv1.Valkey{}); got != 60 {
		t.Fatalf("default grace = %d, want 60", got)
	}
	for _, c := range []struct{ grace, want int64 }{{60, 30}, {120, 30}, {20, 10}, {1, 1}} {
		if got := preStopFailoverWait(grace(c.grace)); got != c.want {
			t.Fatalf("grace %d: wait = %d, want %d", c.grace, got, c.want)
		}
	}
}

func TestExporterChange(t *testing.T) {
	base := corev1.Container{Name: Metrics, Image: "x", Env: []corev1.EnvVar{{Name: "A", Value: "1"}}}
	other := base
	other.Env = []corev1.EnvVar{{Name: "A", Value: "2"}}
	if got := exporterChange([]corev1.Container{base}, []corev1.Container{other}); got != "exporter env" {
		t.Fatalf("env change: got %q", got)
	}
	tls := base
	tls.VolumeMounts = []corev1.VolumeMount{{Name: "tls", MountPath: "/certs"}}
	if got := exporterChange([]corev1.Container{base}, []corev1.Container{tls}); got != "exporter volumeMounts" {
		t.Fatalf("volume mount change: got %q", got)
	}
	if got := exporterChange([]corev1.Container{base}, []corev1.Container{base}); got != "" {
		t.Fatalf("no change: got %q", got)
	}
}

func TestRetentionPolicyDropped(t *testing.T) {
	v := &hyperv1.Valkey{ObjectMeta: metav1.ObjectMeta{Generation: 3}}
	if retentionPolicyDropped(v) {
		t.Fatal("no condition: want false")
	}
	v.Status.Conditions = []metav1.Condition{{
		Type: ConditionPVCRetentionPolicyApplied, Status: metav1.ConditionFalse, ObservedGeneration: 3,
	}}
	if !retentionPolicyDropped(v) {
		t.Fatal("dropped for this generation: want true")
	}
	// A spec edit gets one more attempt.
	v.Generation = 4
	if retentionPolicyDropped(v) {
		t.Fatal("new generation: want false")
	}
}

func TestInfoFields(t *testing.T) {
	f := infoFields("# Replication\r\nrole:slave\r\nmaster_link_status:up\r\nmaster_sync_in_progress:0\r\n")
	if f["role"] != "slave" || f["master_link_status"] != "up" || f["master_sync_in_progress"] != "0" {
		t.Fatalf("got %v", f)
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
