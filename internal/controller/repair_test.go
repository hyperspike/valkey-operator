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
	vk := &hyperv1.Valkey{ObjectMeta: metav1.ObjectMeta{Name: "vk", Namespace: "default"}, Spec: hyperv1.ValkeySpec{Shards: 1}}
	template := func(image string) *appsv1.StatefulSet {
		sts := &appsv1.StatefulSet{Status: appsv1.StatefulSetStatus{UpdateRevision: "new"}}
		sts.Spec.Template.Spec.Containers = []corev1.Container{{Name: resources.Valkey, Image: image,
			Command: []string{"sh", "-c", "announce $HOSTNAME.vk-headless.default"}}}
		return sts
	}
	sts := template("valkey:good")
	for _, tc := range []struct {
		name, from  string
		main, surge *cluster.Snapshot
		want        bool
	}{
		{"can't start", "old", node(true, all), node(false, nil), true},
		{"on the latest template", "new", node(true, all), node(false, nil), false},
		{"from an operator that didn't say, on the latest template", "", node(true, all), node(false, nil), false},
		{"running", "old", node(true, all), node(true, nil), false},
		{"holds the shard", "old", node(true, nil), node(false, nil), false},
	} {
		surge := resources.SurgeStatefulSet(vk, &sts.Spec.Template, 1)
		if tc.from != "" {
			surge.Annotations = map[string]string{surgeRevisionAnnotation: tc.from}
		}
		if got := surgeSuperseded(vk, sharedState(sts, nil), surge, tc.main, tc.surge, true); got != tc.want {
			t.Errorf("%s: %v, want %v", tc.name, got, tc.want)
		}
	}
	// A surge pod that only missed a probe (restarting, or syncing) is kept.
	notStuck := resources.SurgeStatefulSet(vk, &sts.Spec.Template, 1)
	notStuck.Annotations = map[string]string{surgeRevisionAnnotation: "old"}
	if surgeSuperseded(vk, sharedState(sts, nil), notStuck, node(true, all), node(false, nil), false) {
		t.Error("surge pods that aren't stuck are removed")
	}
	// v0.4.0 left no annotation.
	old := resources.SurgeStatefulSet(vk, &template("valkey:bad").Spec.Template, 1)
	if !surgeSuperseded(vk, sharedState(sts, nil), old, node(true, all), node(false, nil), true) {
		t.Error("surge pods on an older template without an annotation are kept")
	}
	if surgeSuperseded(vk, sharedState(sts, nil), old, node(true, nil), node(false, nil), true) {
		t.Error("surge pods are removed while the main pods don't own every slot")
	}
	// As the API server stores it, with its defaults.
	stored := resources.SurgeStatefulSet(vk, &sts.Spec.Template, 1)
	stored.Spec.Template.Spec.RestartPolicy = corev1.RestartPolicyAlways
	stored.Spec.Template.Spec.TerminationGracePeriodSeconds = ptr.To(int64(30))
	stored.Spec.Template.Spec.Containers[0].TerminationMessagePath = corev1.TerminationMessagePathDefault
	stored.Spec.Template.Spec.Containers[0].ImagePullPolicy = corev1.PullIfNotPresent
	if surgeSuperseded(vk, sharedState(sts, nil), stored, node(true, all), node(false, nil), true) {
		t.Error("surge pods without an annotation are removed for the API server's defaults")
	}
}

func TestSurgeServing(t *testing.T) {
	half := func(i int) []cluster.SlotRange {
		return []cluster.SlotRange{{Start: i * cluster.Slots / 2, End: (i+1)*cluster.Slots/2 - 1}}
	}
	primary := func(connected bool, state string, slots []cluster.SlotRange) *cluster.Node {
		return &cluster.Node{Connected: connected, State: state, Flags: []string{cluster.RolePrimary}, Slots: slots}
	}
	replica := func(connected bool) *cluster.Node { return &cluster.Node{Connected: connected, State: "ok"} }
	snap := func(nodes ...*cluster.Node) *cluster.Snapshot { return &cluster.Snapshot{Nodes: nodes} }
	for _, tc := range []struct {
		name        string
		main, surge *cluster.Snapshot
		want        bool
	}{
		{"before the failovers", snap(primary(true, "ok", half(0)), primary(true, "ok", half(1))), snap(replica(false), replica(false)), true},
		{"a main pod is replaced", snap(replica(true), replica(false)), snap(primary(true, "ok", half(0)), primary(true, "ok", half(1))), true},
		{"a surge pod with a shard is gone", snap(replica(true), replica(true)), snap(primary(true, "ok", half(0)), primary(false, "", half(1))), false},
		{"the cluster is down", snap(primary(true, "fail", half(0)), primary(true, "ok", half(1))), snap(), false},
	} {
		if got := surgeServing(tc.main, tc.surge); got != tc.want {
			t.Errorf("%s: %v, want %v", tc.name, got, tc.want)
		}
	}
}

// A shard that goes down during a surge rollout shows in Available.
func TestSurgeReportsAnOutage(t *testing.T) {
	f := newTopology(t, "9.0.1", 2, 0)
	f.settle()
	ctx := context.Background()
	sts := &appsv1.StatefulSet{ObjectMeta: metav1.ObjectMeta{Name: "vk", Namespace: "default"}}
	sts.Spec.Replicas = ptr.To(int32(2))
	sts.Spec.UpdateStrategy = partitioned(2)
	for _, o := range []*appsv1.StatefulSet{sts, resources.SurgeStatefulSet(f.vk, &sts.Spec.Template, 2)} {
		if err := f.c.Create(ctx, o); err != nil {
			t.Fatal(err)
		}
	}
	available := func() bool {
		t.Helper()
		vk := f.vk
		tctx, tr := withStatusTracker(ctx, vk)
		if _, err := f.r.reconcileSurge(tctx, vk); err != nil {
			t.Fatal(err)
		}
		markProgressing(tctx, "RollingOut", "rolling")
		setStandardConditions(vk, tr, nil)
		return condition(t, vk, hyperv1.ValkeyConditionAvailable).Status == metav1.ConditionTrue
	}
	f.vk.Status.Ready = false
	if !available() {
		t.Error("not Available while the main pods serve every slot")
	}
	if f.vk.Status.Ready {
		t.Error("Ready while the rollout runs: only the health check sets it")
	}
	f.sim.Stop(f.pod("vk-1").Status.PodIP)
	if available() {
		t.Error("Available with a shard down")
	}
}

// A primary is not handed over if its pod would not be replaced after it.
func TestRepairRolloutLeavesAPrimaryItCantReplace(t *testing.T) {
	f := newTopology(t, "9.0.1", 1, 2)
	f.settle()
	ctx := context.Background()
	sts := &appsv1.StatefulSet{ObjectMeta: metav1.ObjectMeta{Name: "vk", Namespace: "default"},
		Status: appsv1.StatefulSetStatus{CurrentRevision: "a", UpdateRevision: "b", ObservedGeneration: 100}}
	sts.Spec.Replicas = ptr.To(int32(3))
	sts.Spec.UpdateStrategy = partitioned(3)
	status := sts.Status
	if err := f.c.Create(ctx, sts); err != nil {
		t.Fatal(err)
	}
	sts.Status = status
	if err := f.c.Status().Update(ctx, sts); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"vk-0", "vk-1", "vk-2"} {
		pod := f.pod(name)
		pod.Labels[appsv1.ControllerRevisionHashLabelKey] = "a"
		if err := f.c.Update(ctx, pod); err != nil {
			t.Fatal(err)
		}
		pod.Status.ContainerStatuses = []corev1.ContainerStatus{
			{Name: resources.Valkey, State: corev1.ContainerState{Running: &corev1.ContainerStateRunning{}}}}
		if name == "vk-0" {
			pod.Status.ContainerStatuses = append(pod.Status.ContainerStatuses, corev1.ContainerStatus{Name: resources.Metrics,
				State: corev1.ContainerState{Waiting: &corev1.ContainerStateWaiting{Reason: "ImagePullBackOff"}}})
		} else {
			pod.Status.Conditions = []corev1.PodCondition{{Type: corev1.PodReady, Status: corev1.ConditionTrue}}
		}
		if err := f.c.Status().Update(ctx, pod); err != nil {
			t.Fatal(err)
		}
	}
	before := len(f.sim.Commands)
	if err := f.r.repairRollout(ctx, f.vk); err != nil {
		t.Fatal(err)
	}
	if got := f.sim.Commands[before:]; len(got) > 0 {
		t.Errorf("it ran %v for a pod it leaves alone", got)
	}
	if f.pod("vk-0") == nil {
		t.Error("the pod is deleted")
	}
}

// Without replicas, a primary whose exporter can't start is left to the surge
// rollout, which starts although the pod isn't Ready: deleting it would take
// its shard down. Without surge pods it is replaced as any rollout of such a
// Valkey replaces it.
func TestRepairRolloutLeavesAnUnreplicatedPrimaryToTheSurge(t *testing.T) {
	f := newTopology(t, "9.0.1", 2, 0)
	f.settle()
	ctx := context.Background()
	sts := &appsv1.StatefulSet{ObjectMeta: metav1.ObjectMeta{Name: "vk", Namespace: "default"},
		Status: appsv1.StatefulSetStatus{CurrentRevision: "a", UpdateRevision: "b", ObservedGeneration: 100}}
	sts.Spec.Replicas = ptr.To(int32(2))
	sts.Spec.UpdateStrategy = partitioned(2)
	status := sts.Status
	if err := f.c.Create(ctx, sts); err != nil {
		t.Fatal(err)
	}
	sts.Status = status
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
			{Name: resources.Valkey, State: corev1.ContainerState{Running: &corev1.ContainerStateRunning{}}}}
		if name == "vk-1" {
			pod.Status.ContainerStatuses = append(pod.Status.ContainerStatuses, corev1.ContainerStatus{Name: resources.Metrics,
				State: corev1.ContainerState{Waiting: &corev1.ContainerStateWaiting{Reason: "ImagePullBackOff"}}})
		} else {
			pod.Status.Conditions = []corev1.PodCondition{{Type: corev1.PodReady, Status: corev1.ConditionTrue}}
		}
		if err := f.c.Status().Update(ctx, pod); err != nil {
			t.Fatal(err)
		}
	}
	repair := func() {
		t.Helper()
		if err := f.r.repairRollout(ctx, f.vk); err != nil {
			t.Fatal(err)
		}
		if err := f.c.Get(ctx, client.ObjectKeyFromObject(sts), sts); err != nil {
			t.Fatal(err)
		}
	}
	blocked := func() string {
		t.Helper()
		st, err := f.r.loadWorkload(ctx, f.vk)
		if err != nil {
			t.Fatal(err)
		}
		reason, err := f.r.rolloutBlocked(ctx, f.vk, st)
		if err != nil {
			t.Fatal(err)
		}
		return reason
	}

	repair()
	repair()
	if f.pod("vk-1") == nil || *sts.Spec.UpdateStrategy.RollingUpdate.Partition != 2 {
		t.Fatal("the primary was let go with nothing to take its shard over")
	}
	if reason := blocked(); reason != "" {
		t.Errorf("the surge rollout can't start: %s", reason)
	}

	f.vk.Spec.Rollout = &hyperv1.RolloutSpec{Surge: ptr.To(false)}
	if blocked() == "" {
		t.Error("a rollout without surge pods would start with a pod that isn't Ready")
	}
	repair()
	repair()
	if f.pod("vk-1") != nil {
		t.Error("without surge pods the pod is never replaced")
	}
}
