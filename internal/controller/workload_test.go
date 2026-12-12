package controller

import (
	"context"
	"testing"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"

	hyperv1 "hyperspike.io/valkey-operator/api/v1"
)

func revPod(name, rev string) corev1.Pod {
	return corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: name,
		Labels: map[string]string{appsv1.ControllerRevisionHashLabelKey: rev}}}
}

func TestSharedState(t *testing.T) {
	sts := &appsv1.StatefulSet{ObjectMeta: metav1.ObjectMeta{Name: "vk", Generation: 3},
		Status: appsv1.StatefulSetStatus{ObservedGeneration: 3, CurrentRevision: "a", UpdateRevision: "b",
			Replicas: 4, ReadyReplicas: 3, UpdatedReplicas: 1}}
	sts.Spec.Replicas = ptr.To(int32(3))
	sts.Spec.UpdateStrategy = partitioned(2)
	// vk-1 is missing; vk-3 is above the size, being removed.
	st := sharedState(sts, []corev1.Pod{revPod("vk-0", "a"), revPod("vk-2", "b"), revPod("vk-3", "a"), revPod("other", "b")})

	if st.size != 3 || st.running != 4 || st.ready != 3 || st.settling || st.revision != "b" || st.upToDate {
		t.Errorf("state: %+v", st)
	}
	if !st.held() || st.partition != 2 || !st.rolling {
		t.Errorf("held %v, partition %d, rolling %v", st.held(), st.partition, st.rolling)
	}
	if st.pods() != 2 {
		t.Errorf("pods() = %d, want 2", st.pods())
	}
	want := []workloadNode{
		{index: 0, updated: false, current: true, released: false},
		{index: 1, released: false},
		{index: 2, updated: true, current: false, released: true},
	}
	for i, w := range want {
		n := st.nodes[i]
		if n.index != w.index || n.updated != w.updated || n.current != w.current || n.released != w.released {
			t.Errorf("node %d: %+v, want %+v", i, n, w)
		}
	}
	if st.nodes[1].pod != nil || st.nodes[0].pod == nil || st.nodes[0].pod.Name != "vk-0" {
		t.Errorf("pods by index: %v %v", st.nodes[0].pod, st.nodes[1].pod)
	}
	if len(st.removing) != 1 || st.removing[0].index != 3 || !st.removing[0].released {
		t.Errorf("removing: %+v", st.removing)
	}
	if got := st.updatedPods(); len(got) != 1 || !got["vk-2"] {
		t.Errorf("updatedPods() = %v", got)
	}
}

func TestSharedStatePartition(t *testing.T) {
	for _, tc := range []struct {
		name      string
		strategy  appsv1.StatefulSetUpdateStrategy
		replicas  int32
		partition int
	}{
		{"none", appsv1.StatefulSetUpdateStrategy{Type: appsv1.RollingUpdateStatefulSetStrategyType}, 3, 0},
		{"held", partitioned(3), 3, 3},
		// After a shrink, a partition above the size holds them all.
		{"above the size", partitioned(5), 3, 3},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sts := &appsv1.StatefulSet{}
			sts.Spec.Replicas = ptr.To(tc.replicas)
			sts.Spec.UpdateStrategy = tc.strategy
			st := sharedState(sts, nil)
			if st.partition != tc.partition {
				t.Errorf("partition %d, want %d", st.partition, tc.partition)
			}
			for _, n := range st.nodes {
				if n.released != (n.index >= tc.partition) {
					t.Errorf("node %d released %v", n.index, n.released)
				}
			}
		})
	}
}

// Before the controller has seen a template, no pod counts as updated.
func TestSharedStateWithoutRevision(t *testing.T) {
	sts := &appsv1.StatefulSet{}
	sts.Spec.Replicas = ptr.To(int32(1))
	st := sharedState(sts, []corev1.Pod{{ObjectMeta: metav1.ObjectMeta{Name: "vk-0"}}})
	if st.upToDate || len(st.updatedPods()) != 0 {
		t.Errorf("upToDate %v, updated %v", st.upToDate, st.updatedPods())
	}
}

func TestSharedWorkload(t *testing.T) {
	vk := &hyperv1.Valkey{ObjectMeta: metav1.ObjectMeta{Name: "vk", Namespace: "default"}}
	ctx := context.Background()
	r, _ := hibernationFixture(t, vk)
	if st, err := r.loadWorkload(ctx, vk); err != nil || st != nil {
		t.Fatalf("without a StatefulSet: %v, %v", st, err)
	}

	sts := &appsv1.StatefulSet{ObjectMeta: metav1.ObjectMeta{Name: "vk", Namespace: "default",
		Annotations: map[string]string{upgradingAnnotation: annotationTrue}}}
	sts.Spec.Replicas = ptr.To(int32(3))
	sts.Spec.UpdateStrategy = partitioned(3)
	r, c := hibernationFixture(t, vk.DeepCopy(), sts)
	w := r.workload(vk)
	st, err := w.load(ctx)
	if err != nil || st == nil {
		t.Fatalf("load: %v, %v", st, err)
	}
	if err := w.release(ctx, st, 1); err != nil {
		t.Fatal(err)
	}
	got := &appsv1.StatefulSet{}
	if err := c.Get(ctx, client.ObjectKeyFromObject(sts), got); err != nil {
		t.Fatal(err)
	}
	if p := *got.Spec.UpdateStrategy.RollingUpdate.Partition; p != 1 {
		t.Errorf("release(1): partition %d", p)
	}

	if st, err = w.load(ctx); err != nil {
		t.Fatal(err)
	}
	if err := w.hibernate(ctx, st); err != nil {
		t.Fatal(err)
	}
	if err := c.Get(ctx, client.ObjectKeyFromObject(sts), got); err != nil {
		t.Fatal(err)
	}
	if *got.Spec.Replicas != 0 {
		t.Errorf("hibernate: replicas %d", *got.Spec.Replicas)
	}
	if _, ok := got.Annotations[upgradingAnnotation]; ok {
		t.Error("hibernate kept the place in the upgrade")
	}
}
