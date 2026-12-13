package controller

import (
	"context"
	"fmt"
	"maps"
	"strconv"
	"testing"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	hyperv1 "hyperspike.io/valkey-operator/api/v1"
	globalcfg "hyperspike.io/valkey-operator/cfg"
	"hyperspike.io/valkey-operator/internal/resources"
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

func nodeSet(i int, partition int32, current, update string, ready int32) *appsv1.StatefulSet {
	sts := &appsv1.StatefulSet{ObjectMeta: metav1.ObjectMeta{Name: fmt.Sprintf("vk-%d", i), Generation: 1,
		Labels: map[string]string{resources.NodeLabel: strconv.Itoa(i)}},
		Status: appsv1.StatefulSetStatus{ObservedGeneration: 1, CurrentRevision: current, UpdateRevision: update,
			Replicas: 1, ReadyReplicas: ready}}
	sts.Spec.Replicas = ptr.To(int32(1))
	sts.Spec.UpdateStrategy = partitioned(partition)
	return sts
}

func nodePod(i int, rev string) corev1.Pod {
	p := revPod(fmt.Sprintf("vk-%d-0", i), rev)
	p.Labels[resources.NodeLabel] = strconv.Itoa(i)
	return p
}

func TestPerNodeState(t *testing.T) {
	// Node 2 is released and replaced; 0 and 1 are held. Node 3 is being
	// removed.
	gone := nodeSet(3, 0, "a3", "a3", 1)
	gone.DeletionTimestamp = &metav1.Time{}
	sets := []*appsv1.StatefulSet{nodeSet(0, 1, "a0", "b0", 1), nodeSet(1, 1, "a1", "b1", 1), nodeSet(2, 0, "b2", "b2", 1), gone}
	pods := []corev1.Pod{nodePod(0, "a0"), nodePod(1, "a1"), nodePod(2, "b2"), nodePod(3, "a3")}
	st := perNodeState(sets, pods, 0)
	if st.size != 3 || st.scale != 3 || st.running != 4 || st.ready != 3 || st.partition != 2 || st.upToDate || !st.replacing || st.stopped {
		t.Errorf("state: %+v", st)
	}
	if st.revision == "" {
		t.Error("no revision")
	}
	for i, want := range []struct{ updated, current, released bool }{{false, true, false}, {false, true, false}, {true, true, true}} {
		n := st.nodes[i]
		if n.updated != want.updated || n.current != want.current || n.released != want.released || n.pod == nil || n.set == nil {
			t.Errorf("node %d: %+v", i, n)
		}
	}
	if len(st.removing) != 1 || st.removing[0].index != 3 {
		t.Errorf("removing: %+v", st.removing)
	}
	if got := st.updatedPods(); len(got) != 1 || !got["vk-2-0"] {
		t.Errorf("updatedPods() = %v", got)
	}

	// Every node's template has the same revision, whatever node it names.
	a, b := nodeSet(0, 0, "x", "x", 1), nodeSet(1, 0, "y", "y", 1)
	a.Spec.Template.Labels = map[string]string{resources.NodeLabel: "0"}
	b.Spec.Template.Labels = map[string]string{resources.NodeLabel: "1"}
	if templateRevision(&a.Spec.Template) != templateRevision(&b.Spec.Template) {
		t.Error("the revision depends on the node")
	}

	// A missing node is no pod, and keeps the rollout from being done.
	st = perNodeState([]*appsv1.StatefulSet{nodeSet(1, 0, "a", "a", 1)}, nil, 0)
	if st.size != 2 || st.nodes[0].set != nil || st.upToDate || st.pods() != 0 {
		t.Errorf("with node 0 missing: %+v", st)
	}

	// Hibernated: every node scaled to 0, no pod left.
	h := nodeSet(0, 0, "a", "a", 0)
	h.Spec.Replicas = ptr.To(int32(0))
	if st := perNodeState([]*appsv1.StatefulSet{h}, nil, 0); !st.stopped || st.scale != 0 || st.size != 1 {
		t.Errorf("hibernated: %+v", st)
	}
}

func TestPerNodeStateSize(t *testing.T) {
	// A missing top node keeps the rollout from being done too: the size is
	// the spec's, not the highest
	// StatefulSet's.
	st := perNodeState([]*appsv1.StatefulSet{nodeSet(0, 0, "a", "a", 1)}, []corev1.Pod{nodePod(0, "a")}, 2)
	if st.size != 2 || len(st.nodes) != 2 || st.nodes[1].set != nil || st.upToDate || st.pods() != 1 {
		t.Errorf("with the top node missing: %+v", st)
	}
	// A shrink's nodes above the spec still count until they are removed.
	if st := perNodeState([]*appsv1.StatefulSet{nodeSet(0, 0, "a", "a", 1), nodeSet(1, 0, "a", "a", 1)}, nil, 1); st.size != 2 {
		t.Errorf("shrinking: size %d, want 2", st.size)
	}
}

func TestPerNodeStateGap(t *testing.T) {
	// Node 1 was remade during the rollout, released below the held node 2;
	// node 0's StatefulSet is missing. Each node is as its own StatefulSet
	// says, and one to be made below the partition is held.
	st := perNodeState([]*appsv1.StatefulSet{nodeSet(1, 0, "b1", "b1", 1), nodeSet(2, 1, "a2", "b2", 1), nodeSet(3, 0, "b3", "b3", 1)},
		[]corev1.Pod{nodePod(1, "b1"), nodePod(2, "a2"), nodePod(3, "b3")}, 0)
	if st.partition != 3 {
		t.Errorf("partition %d, want 3", st.partition)
	}
	for i, want := range []bool{false, true, false, true} {
		if st.nodes[i].released != want {
			t.Errorf("with a gap, node %d released %v, want %v", i, st.nodes[i].released, want)
		}
	}
}

func TestPerNodeAdmitKeepsPlaceWithoutNodes(t *testing.T) {
	// Its node StatefulSets are gone while it holds a place: they are remade
	// on the new template, still in that place.
	r := &ValkeyReconciler{GlobalConfig: &globalcfg.Config{OperatorVersion: "v2"}}
	vk := &hyperv1.Valkey{ObjectMeta: metav1.ObjectMeta{Name: "vk", Namespace: "default",
		Annotations: map[string]string{upgradingAnnotation: annotationTrue}}}
	w := &perNodeWorkload{r: r, valkey: vk}
	ann, wait, took, err := w.admit(context.Background(), &workloadState{}, nil)
	if err != nil || wait != "" || took {
		t.Fatalf("admit: wait %q, took %v, err %v", wait, took, err)
	}
	if ann[upgradingAnnotation] != annotationTrue {
		t.Errorf("the place is given back: %v", ann)
	}
	// A new one has none to keep.
	vk.Annotations = nil
	if ann, _, _, _ := w.admit(context.Background(), nil, nil); ann[upgradingAnnotation] != "" {
		t.Errorf("a new Valkey took a place: %v", ann)
	}
}

func TestPerNodeRefreshUpgradeAnnotations(t *testing.T) {
	// The cache hasn't seen the place the last reconcile took, nor that it
	// dropped the pending upgrade: what the API server has counts.
	s := runtime.NewScheme()
	if err := hyperv1.AddToScheme(s); err != nil {
		t.Fatal(err)
	}
	live := &hyperv1.Valkey{ObjectMeta: metav1.ObjectMeta{Name: "vk", Namespace: "default",
		Annotations: map[string]string{upgradingAnnotation: annotationTrue, "other": "x"}}}
	cached := &hyperv1.Valkey{ObjectMeta: metav1.ObjectMeta{Name: "vk", Namespace: "default",
		Annotations: map[string]string{pendingUpgradeAnnotation: "v1/abc", "mine": "y"}}}
	r := &ValkeyReconciler{APIReader: fake.NewClientBuilder().WithScheme(s).WithObjects(live).Build()}
	w := &perNodeWorkload{r: r, valkey: cached}
	if err := w.refreshUpgradeAnnotations(context.Background()); err != nil {
		t.Fatal(err)
	}
	want := map[string]string{upgradingAnnotation: annotationTrue, "mine": "y"}
	if !maps.Equal(cached.Annotations, want) {
		t.Errorf("annotations %v, want %v", cached.Annotations, want)
	}
}

// A shared Valkey named as a PerNode Valkey's node (cache-1, node 1 of
// cache) must not take that node's StatefulSet for its own.
func TestSharedWorkloadForeign(t *testing.T) {
	vk := &hyperv1.Valkey{ObjectMeta: metav1.ObjectMeta{Name: "cache-1", Namespace: "default", UID: "shared"}}
	ctx := context.Background()
	sts := &appsv1.StatefulSet{ObjectMeta: metav1.ObjectMeta{Name: "cache-1", Namespace: "default",
		OwnerReferences: []metav1.OwnerReference{{APIVersion: hyperv1.GroupVersion.String(), Kind: "Valkey",
			Name: "cache", UID: "pernode", Controller: ptr.To(true)}}}}
	sts.Spec.Replicas = ptr.To(int32(1))
	r, _ := hibernationFixture(t, vk.DeepCopy(), sts)
	if st, err := r.workload(vk).load(ctx); err == nil {
		t.Fatalf("load of another Valkey's StatefulSet: %v, no error", st)
	}

	// One without a controller is adopted, as before.
	sts.OwnerReferences = nil
	r, _ = hibernationFixture(t, vk.DeepCopy(), sts)
	if st, err := r.workload(vk).load(ctx); err != nil || st == nil {
		t.Fatalf("load of an unowned StatefulSet: %v, %v", st, err)
	}
}

func TestHeldNodes(t *testing.T) {
	vk := &hyperv1.Valkey{}
	plan := func(i int, changes bool, replicas int32) *nodePlan {
		sts := nodeSet(i, 0, "a", "a", 1)
		sts.Spec.Replicas = ptr.To(replicas)
		return &nodePlan{idx: i, existing: sts, changes: changes}
	}
	// Node 2 is missing: a new template held on 0, 1 and 3 holds it too.
	plans := []*nodePlan{plan(0, true, 1), plan(1, true, 1), plan(3, true, 1)}
	if got := heldNodes(vk, &workloadState{}, plans, ""); got != 4 {
		t.Errorf("new template: held %d, want 4", got)
	}
	if got := heldNodes(vk, &workloadState{}, plans, "waiting"); got != 0 {
		t.Errorf("waiting upgrade: held %d, want 0", got)
	}
	if got := heldNodes(vk, &workloadState{partition: 2}, []*nodePlan{plan(0, false, 1)}, ""); got != 2 {
		t.Errorf("no change: held %d, want the loaded 2", got)
	}
	if got := heldNodes(vk, nil, []*nodePlan{plan(0, true, 0)}, ""); got != 0 {
		t.Errorf("hibernated node: held %d, want 0", got)
	}
	standalone := &hyperv1.Valkey{Spec: hyperv1.ValkeySpec{Standalone: true}}
	if got := heldNodes(standalone, nil, plans, ""); got != 0 {
		t.Errorf("ungated: held %d, want 0", got)
	}
}

func TestValidatePerNodeNameLength(t *testing.T) {
	r := &ValkeyReconciler{GlobalConfig: &globalcfg.Config{ValkeyImage: "valkey:test"}}
	name := "a2345678901234567890123456789012345678901234567890" // 50
	vk := &hyperv1.Valkey{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "default"},
		Spec: hyperv1.ValkeySpec{Shards: 3, WorkloadModel: hyperv1.WorkloadPerNode}}
	if err := r.validateValkeySpec(vk.DeepCopy()); err != nil {
		t.Errorf("%s-2 fits: %v", name, err)
	}
	vk.Spec.Shards = 11
	if err := r.validateValkeySpec(vk.DeepCopy()); err == nil {
		t.Errorf("%s-10 is longer than 52 characters, but no error", name)
	}
	vk.Spec.WorkloadModel = ""
	if err := r.validateValkeySpec(vk.DeepCopy()); err != nil {
		t.Errorf("shared model: %v", err)
	}
}
