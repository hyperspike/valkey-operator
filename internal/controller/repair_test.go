package controller

import (
	"context"
	"fmt"
	"slices"
	"testing"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"

	hyperv1 "hyperspike.io/valkey-operator/api/v1"
	"hyperspike.io/valkey-operator/internal/cluster"
	"hyperspike.io/valkey-operator/internal/resources"
)

// The template went from revision a to b, which broke pods, to c.
func TestRepairRollout(t *testing.T) {
	const working = ""
	type pod struct {
		revision, waiting string
		ran               bool
	}
	ok := pod{revision: "a"}
	for _, tc := range []struct {
		name            string
		update, current string
		emptyDir        bool
		pods            []pod
		partition       int32
		wantPartition   int32
		wantDeleted     []string
	}{
		{"the pod next in turn", "c", "a", false, []pod{ok, ok, {"b", "ImagePullBackOff", false}}, 3, 2, nil},
		{"it is gone once the partition is seen", "c", "a", false, []pod{ok, ok, {"b", "ImagePullBackOff", false}}, 2, 2, []string{"vk-2"}},
		{"a pod below some the bad template did not break", "c", "a", false,
			[]pod{ok, {"b", "CrashLoopBackOff", true}, {"b", working, true}}, 3, 3, []string{"vk-1"}},
		{"back to the first template", "a", "a", false, []pod{ok, {"b", "ErrImagePull", false}, {"b", working, true}}, 3, 3, []string{"vk-1"}},
		{"none ever started", "c", "b", false,
			[]pod{{"b", "ErrImagePull", false}, {"b", "ErrImagePull", false}, {"b", "ImagePullBackOff", false}}, 3, 0, nil},
		{"the first template broke a pod below working ones", "c", "a", false, []pod{{"a", "ErrImagePull", false}, ok, ok}, 3, 3, nil},
		{"broken on the latest template", "b", "a", false, []pod{ok, ok, {"b", "ImagePullBackOff", false}}, 2, 2, nil},
		{"starting", "c", "a", false, []pod{ok, ok, {"b", "ContainerCreating", false}}, 3, 3, nil},
		{"crashed with the only copy on emptyDir", "c", "a", true, []pod{ok, ok, {"b", "CrashLoopBackOff", true}}, 3, 3, nil},
		{"never started on emptyDir", "c", "a", true, []pod{ok, ok, {"b", "ImagePullBackOff", false}}, 3, 2, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			vk := &hyperv1.Valkey{ObjectMeta: metav1.ObjectMeta{Name: "vk", Namespace: "default"}, Spec: hyperv1.ValkeySpec{Shards: 3}}
			if tc.emptyDir {
				vk.Spec.EmptyDir = &corev1.EmptyDirVolumeSource{}
			}
			sts := &appsv1.StatefulSet{ObjectMeta: metav1.ObjectMeta{Name: "vk", Namespace: "default"},
				Status: appsv1.StatefulSetStatus{CurrentRevision: tc.current, UpdateRevision: tc.update}}
			sts.Spec.Replicas = ptr.To(int32(3))
			sts.Spec.UpdateStrategy = partitioned(tc.partition)
			objs := []client.Object{sts}
			for i, p := range tc.pods {
				o := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: fmt.Sprintf("vk-%d", i), Namespace: "default", UID: "u",
					Labels: resources.MergeLabels(resources.SelectorLabels(vk), map[string]string{appsv1.ControllerRevisionHashLabelKey: p.revision})}}
				c := corev1.ContainerStatus{Name: resources.Valkey}
				if p.waiting == working {
					c.State.Running = &corev1.ContainerStateRunning{}
					o.Status.Conditions = []corev1.PodCondition{{Type: corev1.PodReady, Status: corev1.ConditionTrue}}
				} else {
					c.State.Waiting = &corev1.ContainerStateWaiting{Reason: p.waiting}
				}
				if p.ran {
					c.RestartCount = 1
				}
				o.Status.ContainerStatuses = []corev1.ContainerStatus{c}
				objs = append(objs, o)
			}
			r, c := hibernationFixture(t, vk, objs...)
			ctx := context.Background()
			if err := r.repairRollout(ctx, vk); err != nil {
				t.Fatal(err)
			}
			if err := c.Get(ctx, client.ObjectKeyFromObject(sts), sts); err != nil {
				t.Fatal(err)
			}
			if got := *sts.Spec.UpdateStrategy.RollingUpdate.Partition; got != tc.wantPartition {
				t.Errorf("partition = %d, want %d", got, tc.wantPartition)
			}
			left := &corev1.PodList{}
			if err := c.List(ctx, left); err != nil {
				t.Fatal(err)
			}
			var deleted []string
			for i := range tc.pods {
				name := fmt.Sprintf("vk-%d", i)
				if !slices.ContainsFunc(left.Items, func(p corev1.Pod) bool { return p.Name == name }) {
					deleted = append(deleted, name)
				}
			}
			if !slices.Equal(deleted, tc.wantDeleted) {
				t.Errorf("deleted %v, want %v", deleted, tc.wantDeleted)
			}
		})
	}
}

// When another container can't start (the exporter, say) the servers run and
// hold data: they are replaced one at a time, replicas as they are, primaries
// after a handover.
func TestRepairRolloutOfRunningServers(t *testing.T) {
	f := newTopology(t, "9.0.1", 1, 1)
	f.settle()
	ctx := context.Background()
	sts := &appsv1.StatefulSet{ObjectMeta: metav1.ObjectMeta{Name: "vk", Namespace: "default"},
		// The controller has always seen the latest spec.
		Status: appsv1.StatefulSetStatus{CurrentRevision: "a", UpdateRevision: "b", ObservedGeneration: 100}}
	sts.Spec.Replicas = ptr.To(int32(2))
	sts.Spec.UpdateStrategy = partitioned(2)
	status := sts.Status
	if err := f.c.Create(ctx, sts); err != nil {
		t.Fatal(err)
	}
	sts.Status = status // Create drops it
	if err := f.c.Status().Update(ctx, sts); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"vk-0", "vk-1"} {
		pod := f.pod(name)
		pod.Labels[appsv1.ControllerRevisionHashLabelKey] = "a"
		if err := f.c.Update(ctx, pod); err != nil {
			t.Fatal(err)
		}
		pod.Status.ContainerStatuses = []corev1.ContainerStatus{
			{Name: resources.Valkey, State: corev1.ContainerState{Running: &corev1.ContainerStateRunning{}}},
			{Name: resources.Metrics, State: corev1.ContainerState{Waiting: &corev1.ContainerStateWaiting{Reason: "ImagePullBackOff"}}},
		}
		if err := f.c.Status().Update(ctx, pod); err != nil {
			t.Fatal(err)
		}
	}
	partition := func() int32 {
		t.Helper()
		if err := f.r.repairRollout(ctx, f.vk); err != nil {
			t.Fatal(err)
		}
		if err := f.c.Get(ctx, client.ObjectKeyFromObject(sts), sts); err != nil {
			t.Fatal(err)
		}
		return *sts.Spec.UpdateStrategy.RollingUpdate.Partition
	}
	if got := partition(); got != 1 {
		t.Fatalf("partition = %d, want only the replica let go", got)
	}
	partition()
	if f.pod("vk-1") != nil || f.pod("vk-0") == nil {
		t.Fatal("want the replica deleted, and nothing else")
	}
	// The primary waits until the replica is back.
	if got := partition(); got != 1 || f.pod("vk-0") == nil {
		t.Errorf("partition = %d: the primary was let go without a replica", got)
	}
}

func TestSurgeSuperseded(t *testing.T) {
	all := []cluster.SlotRange{{Start: 0, End: cluster.Slots - 1}}
	node := func(connected bool, slots []cluster.SlotRange) *cluster.Snapshot {
		return &cluster.Snapshot{Nodes: []*cluster.Node{{Connected: connected, Flags: []string{cluster.RolePrimary}, Slots: slots}}}
	}
	sts := &appsv1.StatefulSet{Status: appsv1.StatefulSetStatus{UpdateRevision: "new"}}
	for _, tc := range []struct {
		name, from  string
		main, surge *cluster.Snapshot
		want        bool
	}{
		{"can't start", "old", node(true, all), node(false, nil), true},
		{"on the latest template", "new", node(true, all), node(false, nil), false},
		{"from an operator that didn't say", "", node(true, all), node(false, nil), false},
		{"running", "old", node(true, all), node(true, nil), false},
		{"holds the shard", "old", node(true, nil), node(false, nil), false},
	} {
		surge := &appsv1.StatefulSet{Spec: appsv1.StatefulSetSpec{Replicas: ptr.To(int32(1))}}
		if tc.from != "" {
			surge.Annotations = map[string]string{surgeRevisionAnnotation: tc.from}
		}
		if got := surgeSuperseded(sts, surge, tc.main, tc.surge); got != tc.want {
			t.Errorf("%s: %v, want %v", tc.name, got, tc.want)
		}
	}
}
