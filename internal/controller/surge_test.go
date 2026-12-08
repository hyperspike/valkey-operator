package controller

import (
	"strings"
	"testing"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	hyperv1 "hyperspike.io/valkey-operator/api/v1"
)

// surgeCluster is a one-shard cluster: main pod m and surge pod s.
type surgeCluster struct {
	m, s *valkeyNode
}

func node(name, id, ip string) *valkeyNode {
	return &valkeyNode{name: name, id: id, ip: ip, port: 6379, connected: true, flags: []string{"master"},
		knownIDs: map[string]bool{id: true}, knownIPs: map[string]bool{}}
}

func newSurgeCluster() *surgeCluster {
	m := node("vk-0", "m", "10.0.0.1")
	m.slots = []slotRange{{0, 16383}}
	return &surgeCluster{m: m, s: node("vk-surge-0", "s", "10.0.0.2")}
}

func (c *surgeCluster) meet() {
	c.m.knownIDs[c.s.id], c.s.knownIDs[c.m.id] = true, true
}

// replicate makes r a synced replica of p.
func replicate(r, p *valkeyNode) {
	r.flags, r.primary, r.synced, r.slots = []string{"slave"}, p.id, true, nil
	p.flags, p.primary, p.synced = []string{"master"}, "", false
}

// failover swaps the roles of replica r and its primary p.
func failover(r, p *valkeyNode) {
	r.slots, p.slots = p.slots, nil
	replicate(p, r)
}

func (c *surgeCluster) plan(t *testing.T, updated bool, partition int) surgeStep {
	t.Helper()
	return planSurge([]*valkeyNode{c.m}, []*valkeyNode{c.s}, map[string]bool{c.m.name: updated}, partition)
}

func expectStep(t *testing.T, got surgeStep, action surgeAction, node *valkeyNode) {
	t.Helper()
	if got.action != action {
		t.Fatalf("step = %+v, want action %d", got, action)
	}
	if node != nil && got.node != node {
		t.Fatalf("step node = %v, want %s", got.node, node.name)
	}
}

func TestPlanSurgeWalksThroughARollout(t *testing.T) {
	c := newSurgeCluster()

	// The surge pod is still starting.
	c.s.connected = false
	expectStep(t, c.plan(t, false, 1), surgeWait, nil)
	c.s.connected = true

	// Attach: meet, then replicate the main pod, then wait for the sync.
	expectStep(t, c.plan(t, false, 1), surgeMeet, c.m)
	c.meet()
	expectStep(t, c.plan(t, false, 1), surgeReplicate, c.s)
	replicate(c.s, c.m)
	c.s.synced = false
	if got := c.plan(t, false, 1); got.action != surgeWait || !strings.Contains(got.reason, "syncing") {
		t.Fatalf("unsynced surge replica: %+v", got)
	}
	c.s.synced = true

	// Hand the shard to the surge pod.
	expectStep(t, c.plan(t, false, 1), surgeFailover, c.s)
	failover(c.s, c.m)

	// Roll the main pod.
	expectStep(t, c.plan(t, false, 1), surgeLower, nil)
	if got := c.plan(t, false, 0); got.action != surgeWait {
		t.Fatalf("partition 0, pod not updated yet: %+v", got)
	}

	// On emptyDir it comes back empty with a new ID: meet it, forget the old
	// ID, make it a replica again.
	old := c.m.id
	c.m = node("vk-0", "m2", "10.0.0.3")
	c.s.knownIDs[old] = true
	expectStep(t, c.plan(t, true, 0), surgeMeet, c.m)
	c.meet()
	if got := c.plan(t, true, 0); got.action != surgeForget || got.id != old {
		t.Fatalf("stale ID: %+v", got)
	}
	delete(c.s.knownIDs, old)
	expectStep(t, c.plan(t, true, 0), surgeReplicate, c.m)
	replicate(c.m, c.s)

	// Fail back, then remove the surge pods.
	expectStep(t, c.plan(t, true, 0), surgeFailover, c.m)
	failover(c.m, c.s)
	expectStep(t, c.plan(t, true, 0), surgeDelete, nil)
}

// A reverted template (nothing left to roll) tears the surge down at once.
func TestPlanSurgeNothingToRoll(t *testing.T) {
	c := newSurgeCluster()
	expectStep(t, c.plan(t, true, 0), surgeDelete, nil)
}

// A main pod that is unreachable stops everything.
func TestPlanSurgeWaitsForMainPods(t *testing.T) {
	c := newSurgeCluster()
	c.m.connected = false
	expectStep(t, c.plan(t, false, 1), surgeWait, nil)
}

func TestSurgeEligible(t *testing.T) {
	off, on := false, true
	for _, c := range []struct {
		name string
		spec hyperv1.ValkeySpec
		want bool
	}{
		{"no replicas", hyperv1.ValkeySpec{Shards: 3}, true},
		{"replicas", hyperv1.ValkeySpec{Shards: 3, Replicas: 1}, false},
		{"replicas opted in", hyperv1.ValkeySpec{Shards: 3, Replicas: 1, Rollout: &hyperv1.RolloutSpec{Surge: &on}}, true},
		{"standalone", hyperv1.ValkeySpec{Standalone: true}, false},
		{"opted out", hyperv1.ValkeySpec{Shards: 3, Rollout: &hyperv1.RolloutSpec{Surge: &off}}, false},
		{"external access", hyperv1.ValkeySpec{Shards: 3, ExternalAccess: &hyperv1.ExternalAccess{Enabled: true}}, false},
	} {
		if got := surgeEligible(&hyperv1.Valkey{Spec: c.spec}); got != c.want {
			t.Errorf("%s: surgeEligible = %v, want %v", c.name, got, c.want)
		}
	}
}

func TestSurgeStatefulSet(t *testing.T) {
	vk := &hyperv1.Valkey{ObjectMeta: metav1.ObjectMeta{Name: "vk", Namespace: "ns"}}
	three := int32(3)
	main := &appsv1.StatefulSet{Spec: appsv1.StatefulSetSpec{
		Replicas: &three,
		Template: corev1.PodTemplateSpec{
			ObjectMeta: metav1.ObjectMeta{Labels: mergeLabels(selectorLabels(vk),
				map[string]string{appsv1.ControllerRevisionHashLabelKey: "rev"})},
			Spec: corev1.PodSpec{
				Containers: []corev1.Container{{Command: []string{"valkey-server",
					"--cluster-announce-hostname", "$(POD_NAME).vk-headless.ns.svc.cluster.local"}}},
				Volumes: []corev1.Volume{{Name: "scripts"}},
			},
		},
	}}
	sts := surgeStatefulSet(vk, main, 3)
	if sts.Name != "vk-surge" || *sts.Spec.Replicas != 3 || sts.Spec.ServiceName != "vk-surge-headless" {
		t.Fatalf("name %s, replicas %d, service %s", sts.Name, *sts.Spec.Replicas, sts.Spec.ServiceName)
	}
	if sts.Spec.UpdateStrategy.Type != appsv1.OnDeleteStatefulSetStrategyType {
		t.Fatal("surge pods must never be rolled")
	}
	l := sts.Spec.Template.Labels
	if l["app.kubernetes.io/component"] != ValkeySurge || l[appsv1.ControllerRevisionHashLabelKey] != "" {
		t.Fatalf("labels %v", l)
	}
	// The main selector must not match the surge pods.
	matches := true
	for k, v := range selectorLabels(vk) {
		if l[k] != v {
			matches = false
		}
	}
	if matches {
		t.Fatal("main selector matches the surge pods")
	}
	if got := sts.Spec.Template.Spec.Containers[0].Command[2]; got != "$(POD_NAME).vk-surge-headless.ns.svc.cluster.local" {
		t.Fatalf("announce hostname %q", got)
	}
	var data *corev1.Volume
	for i := range sts.Spec.Template.Spec.Volumes {
		if sts.Spec.Template.Spec.Volumes[i].Name == dataVolumeName {
			data = &sts.Spec.Template.Spec.Volumes[i]
		}
	}
	if data == nil || data.EmptyDir == nil || len(sts.Spec.VolumeClaimTemplates) != 0 {
		t.Fatal("surge data must be on an emptyDir")
	}
	if main.Spec.Template.Spec.Containers[0].Command[2] != "$(POD_NAME).vk-headless.ns.svc.cluster.local" {
		t.Fatal("main template modified")
	}
}

// mesh makes every node know every other.
func mesh(nodes ...*valkeyNode) {
	for _, a := range nodes {
		for _, b := range nodes {
			a.knownIDs[b.id] = true
		}
	}
}

func TestPlanReplicaSurgeWalksThroughARollout(t *testing.T) {
	// One shard: primary p (vk-0) and replica r (vk-1), on emptyDir; one
	// surge pod s.
	p := node("vk-0", "p", "10.0.0.1")
	p.slots = []slotRange{{0, 16383}}
	r := node("vk-1", "r", "10.0.0.2")
	s := node("vk-surge-0", "s", "10.0.0.3")
	mesh(p, r)
	replicate(r, p)
	updated := map[string]bool{}
	plan := func(main []*valkeyNode, partition int) surgeStep {
		t.Helper()
		return planReplicaSurge(main, []*valkeyNode{s}, updated, partition)
	}

	s.connected = false
	expectStep(t, plan([]*valkeyNode{p, r}, 2), surgeWait, nil)
	s.connected = true

	// Attach the surge pod as an extra replica of the shard.
	expectStep(t, plan([]*valkeyNode{p, r}, 2), surgeMeet, p)
	mesh(p, r, s)
	expectStep(t, plan([]*valkeyNode{p, r}, 2), surgeReplicate, s)
	replicate(s, p)
	s.synced = false
	if got := plan([]*valkeyNode{p, r}, 2); got.action != surgeWait || !strings.Contains(got.reason, "syncing") {
		t.Fatalf("unsynced surge replica: %+v", got)
	}
	s.synced = true
	expectStep(t, plan([]*valkeyNode{p, r}, 2), surgeLower, nil)

	// vk-1 comes back empty with a new ID: meet it, forget its old ID, and
	// make it a replica again.
	r2 := node("vk-1", "r2", "10.0.0.4")
	updated["vk-1"] = true
	main := []*valkeyNode{p, r2}
	expectStep(t, plan(main, 1), surgeMeet, p)
	mesh(p, r2, s)
	if got := plan(main, 1); got.action != surgeForget || got.id != "r" {
		t.Fatalf("stale ID: %+v", got)
	}
	for _, n := range []*valkeyNode{p, r2, s} {
		delete(n.knownIDs, "r")
	}
	if got := plan(main, 1); got.action != surgeReplicate || got.node != r2 || got.peer != p {
		t.Fatalf("empty main pod: %+v", got)
	}
	replicate(r2, p)
	expectStep(t, plan(main, 1), surgeLower, nil)

	// stepRollout hands vk-0 over to vk-1; the surge replica follows.
	failover(r2, p)
	s.primary = r2.id
	p2 := node("vk-0", "p2", "10.0.0.5")
	updated["vk-0"] = true
	main = []*valkeyNode{p2, r2}
	expectStep(t, plan(main, 0), surgeMeet, r2)
	mesh(p2, r2, s)
	expectStep(t, plan(main, 0), surgeForget, nil)
	for _, n := range main {
		delete(n.knownIDs, "p")
	}
	delete(s.knownIDs, "p")
	// The surge pod stays until vk-0 is a synced replica again.
	expectStep(t, plan(main, 0), surgeReplicate, p2)
	replicate(p2, r2)
	p2.synced = false
	expectStep(t, plan(main, 0), surgeWait, nil)
	p2.synced = true
	expectStep(t, plan(main, 0), surgeDelete, nil)
	// Once every main pod is rolled and synced, a surge replica that is
	// re-syncing or has lost its link does not hold up its own deletion.
	s.synced = false
	expectStep(t, plan(main, 0), surgeDelete, nil)
}

func TestPlanReplicaSurgeFailsBackAPromotedSurgePod(t *testing.T) {
	p := node("vk-0", "p", "10.0.0.1")
	p.slots = []slotRange{{0, 16383}}
	r := node("vk-1", "r", "10.0.0.2")
	s := node("vk-surge-0", "s", "10.0.0.3")
	mesh(p, r, s)
	replicate(r, p)
	replicate(s, p)
	// p failed and the cluster promoted the surge pod; both main pods now
	// replicate it.
	failover(s, p)
	r.primary = s.id
	updated := map[string]bool{"vk-0": true, "vk-1": true}
	got := planReplicaSurge([]*valkeyNode{p, r}, []*valkeyNode{s}, updated, 0)
	if got.action != surgeFailover || got.node.name != "vk-0" && got.node.name != "vk-1" {
		t.Fatalf("promoted surge pod: %+v", got)
	}
	r.synced, p.synced = false, false
	expectStep(t, planReplicaSurge([]*valkeyNode{p, r}, []*valkeyNode{s}, updated, 0), surgeWait, nil)
}

func TestPlanReplicaSurgePairsSurgePodsWithShardsBySlot(t *testing.T) {
	// Two shards; vk-1 owns the low slots, so surge pod 0 replicates it.
	a := node("vk-0", "a", "10.0.0.1")
	a.slots = []slotRange{{8192, 16383}}
	b := node("vk-1", "b", "10.0.0.2")
	b.slots = []slotRange{{0, 8191}}
	ra := node("vk-2", "ra", "10.0.0.3")
	rb := node("vk-3", "rb", "10.0.0.4")
	s0 := node("vk-surge-0", "s0", "10.0.0.5")
	s1 := node("vk-surge-1", "s1", "10.0.0.6")
	mesh(a, b, ra, rb, s0, s1)
	replicate(ra, a)
	replicate(rb, b)
	main, surge := []*valkeyNode{a, b, ra, rb}, []*valkeyNode{s0, s1}
	got := planReplicaSurge(main, surge, map[string]bool{}, 4)
	if got.action != surgeReplicate || got.node != s0 || got.peer != b {
		t.Fatalf("surge pod 0: %+v", got)
	}
	replicate(s0, b)
	got = planReplicaSurge(main, surge, map[string]bool{}, 4)
	if got.action != surgeReplicate || got.node != s1 || got.peer != a {
		t.Fatalf("surge pod 1: %+v", got)
	}
}
