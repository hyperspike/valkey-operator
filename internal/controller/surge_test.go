package controller

import (
	"strings"
	"testing"

	hyperv1 "hyperspike.io/valkey-operator/api/v1"
	"hyperspike.io/valkey-operator/internal/cluster"
)

// surgeCluster is a one-shard cluster: main pod m and surge pod s.
type surgeCluster struct {
	m, s *cluster.Node
}

func node(name, id, ip string) *cluster.Node {
	return &cluster.Node{Name: name, ID: id, IP: ip, Port: 6379, Connected: true, Flags: []string{"master"},
		KnownIDs: map[string]bool{id: true}, KnownIPs: map[string]bool{}}
}

func newSurgeCluster() *surgeCluster {
	m := node("vk-0", "m", "10.0.0.1")
	m.Slots = []cluster.SlotRange{{Start: 0, End: 16383}}
	return &surgeCluster{m: m, s: node("vk-surge-0", "s", "10.0.0.2")}
}

func (c *surgeCluster) meet() {
	c.m.KnownIDs[c.s.ID], c.s.KnownIDs[c.m.ID] = true, true
}

// replicate makes r a synced replica of p.
func replicate(r, p *cluster.Node) {
	r.Flags, r.Primary, r.Synced, r.Slots = []string{"slave"}, p.ID, true, nil
	p.Flags, p.Primary, p.Synced = []string{"master"}, "", false
}

// failover swaps the roles of replica r and its primary p.
func failover(r, p *cluster.Node) {
	r.Slots, p.Slots = p.Slots, nil
	replicate(p, r)
}

func (c *surgeCluster) plan(t *testing.T, updated bool, partition int) surgeStep {
	t.Helper()
	return planSurge([]*cluster.Node{c.m}, []*cluster.Node{c.s}, map[string]bool{c.m.Name: updated}, partition)
}

func expectStep(t *testing.T, got surgeStep, action surgeAction, node *cluster.Node) {
	t.Helper()
	if got.action != action {
		t.Fatalf("step = %+v, want action %d", got, action)
	}
	if node != nil && got.node != node {
		t.Fatalf("step node = %v, want %s", got.node, node.Name)
	}
}

func TestPlanSurgeWalksThroughARollout(t *testing.T) {
	c := newSurgeCluster()

	// The surge pod is still starting.
	c.s.Connected = false
	expectStep(t, c.plan(t, false, 1), surgeWait, nil)
	c.s.Connected = true

	// Attach: meet, then replicate the main pod, then wait for the sync.
	expectStep(t, c.plan(t, false, 1), surgeMeet, c.m)
	c.meet()
	expectStep(t, c.plan(t, false, 1), surgeReplicate, c.s)
	replicate(c.s, c.m)
	c.s.Synced = false
	if got := c.plan(t, false, 1); got.action != surgeWait || !strings.Contains(got.reason, "syncing") {
		t.Fatalf("unsynced surge replica: %+v", got)
	}
	c.s.Synced = true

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
	old := c.m.ID
	c.m = node("vk-0", "m2", "10.0.0.3")
	c.s.KnownIDs[old] = true
	expectStep(t, c.plan(t, true, 0), surgeMeet, c.m)
	c.meet()
	if got := c.plan(t, true, 0); got.action != surgeForget || got.id != old {
		t.Fatalf("stale ID: %+v", got)
	}
	delete(c.s.KnownIDs, old)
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
	c.m.Connected = false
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

// mesh makes every node know every other.
func mesh(nodes ...*cluster.Node) {
	for _, a := range nodes {
		for _, b := range nodes {
			a.KnownIDs[b.ID] = true
		}
	}
}

func TestPlanReplicaSurgeWalksThroughARollout(t *testing.T) {
	// One shard: primary p (vk-0) and replica r (vk-1), on emptyDir; one
	// surge pod s.
	p := node("vk-0", "p", "10.0.0.1")
	p.Slots = []cluster.SlotRange{{Start: 0, End: 16383}}
	r := node("vk-1", "r", "10.0.0.2")
	s := node("vk-surge-0", "s", "10.0.0.3")
	mesh(p, r)
	replicate(r, p)
	updated := map[string]bool{}
	plan := func(main []*cluster.Node, partition int) surgeStep {
		t.Helper()
		return planReplicaSurge(main, []*cluster.Node{s}, updated, partition)
	}

	s.Connected = false
	expectStep(t, plan([]*cluster.Node{p, r}, 2), surgeWait, nil)
	s.Connected = true

	// Attach the surge pod as an extra replica of the shard.
	expectStep(t, plan([]*cluster.Node{p, r}, 2), surgeMeet, p)
	mesh(p, r, s)
	expectStep(t, plan([]*cluster.Node{p, r}, 2), surgeReplicate, s)
	replicate(s, p)
	s.Synced = false
	if got := plan([]*cluster.Node{p, r}, 2); got.action != surgeWait || !strings.Contains(got.reason, "syncing") {
		t.Fatalf("unsynced surge replica: %+v", got)
	}
	s.Synced = true
	expectStep(t, plan([]*cluster.Node{p, r}, 2), surgeLower, nil)

	// vk-1 comes back empty with a new ID: meet it, forget its old ID, and
	// make it a replica again.
	r2 := node("vk-1", "r2", "10.0.0.4")
	updated["vk-1"] = true
	main := []*cluster.Node{p, r2}
	expectStep(t, plan(main, 1), surgeMeet, p)
	mesh(p, r2, s)
	if got := plan(main, 1); got.action != surgeForget || got.id != "r" {
		t.Fatalf("stale ID: %+v", got)
	}
	for _, n := range []*cluster.Node{p, r2, s} {
		delete(n.KnownIDs, "r")
	}
	if got := plan(main, 1); got.action != surgeReplicate || got.node != r2 || got.peer != p {
		t.Fatalf("empty main pod: %+v", got)
	}
	replicate(r2, p)
	expectStep(t, plan(main, 1), surgeLower, nil)

	// stepRollout hands vk-0 over to vk-1; the surge replica follows.
	failover(r2, p)
	s.Primary = r2.ID
	p2 := node("vk-0", "p2", "10.0.0.5")
	updated["vk-0"] = true
	main = []*cluster.Node{p2, r2}
	expectStep(t, plan(main, 0), surgeMeet, r2)
	mesh(p2, r2, s)
	expectStep(t, plan(main, 0), surgeForget, nil)
	for _, n := range main {
		delete(n.KnownIDs, "p")
	}
	delete(s.KnownIDs, "p")
	// The surge pod stays until vk-0 is a synced replica again.
	expectStep(t, plan(main, 0), surgeReplicate, p2)
	replicate(p2, r2)
	p2.Synced = false
	expectStep(t, plan(main, 0), surgeWait, nil)
	p2.Synced = true
	expectStep(t, plan(main, 0), surgeDelete, nil)
	// Once every main pod is rolled and synced, a surge replica that is
	// re-syncing or has lost its link does not hold up its own deletion.
	s.Synced = false
	expectStep(t, plan(main, 0), surgeDelete, nil)
}

func TestPlanReplicaSurgeFailsBackAPromotedSurgePod(t *testing.T) {
	p := node("vk-0", "p", "10.0.0.1")
	p.Slots = []cluster.SlotRange{{Start: 0, End: 16383}}
	r := node("vk-1", "r", "10.0.0.2")
	s := node("vk-surge-0", "s", "10.0.0.3")
	mesh(p, r, s)
	replicate(r, p)
	replicate(s, p)
	// p failed and the cluster promoted the surge pod; both main pods now
	// replicate it.
	failover(s, p)
	r.Primary = s.ID
	updated := map[string]bool{"vk-0": true, "vk-1": true}
	got := planReplicaSurge([]*cluster.Node{p, r}, []*cluster.Node{s}, updated, 0)
	if got.action != surgeFailover || got.node.Name != "vk-0" && got.node.Name != "vk-1" {
		t.Fatalf("promoted surge pod: %+v", got)
	}
	r.Synced, p.Synced = false, false
	expectStep(t, planReplicaSurge([]*cluster.Node{p, r}, []*cluster.Node{s}, updated, 0), surgeWait, nil)
}

func TestPlanReplicaSurgePairsSurgePodsWithShardsBySlot(t *testing.T) {
	// Two shards; vk-1 owns the low slots, so surge pod 0 replicates it.
	a := node("vk-0", "a", "10.0.0.1")
	a.Slots = []cluster.SlotRange{{Start: 8192, End: 16383}}
	b := node("vk-1", "b", "10.0.0.2")
	b.Slots = []cluster.SlotRange{{Start: 0, End: 8191}}
	ra := node("vk-2", "ra", "10.0.0.3")
	rb := node("vk-3", "rb", "10.0.0.4")
	s0 := node("vk-surge-0", "s0", "10.0.0.5")
	s1 := node("vk-surge-1", "s1", "10.0.0.6")
	mesh(a, b, ra, rb, s0, s1)
	replicate(ra, a)
	replicate(rb, b)
	main, surge := []*cluster.Node{a, b, ra, rb}, []*cluster.Node{s0, s1}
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
