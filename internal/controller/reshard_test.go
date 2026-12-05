package controller

import (
	"testing"

	"github.com/google/go-cmp/cmp"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	hyperv1 "hyperspike.io/valkey-operator/api/v1"
)

func TestParseSlotFields(t *testing.T) {
	got := parseSlotFields([]string{"0-5460", "7000", "[93->-abc]", "[94-<-def]", "bogus", "16384", "10-5", ""})
	want := []slotRange{{0, 5460}, {7000, 7000}}
	if !cmp.Equal(got, want, cmp.AllowUnexported(slotRange{})) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

func TestShardSlotRangeCoversAllSlots(t *testing.T) {
	for n := 1; n <= 12; n++ {
		next := 0
		for i := 0; i < n; i++ {
			r := shardSlotRange(i, n)
			if r.start != next || r.end < r.start {
				t.Fatalf("n=%d shard %d: range %v not contiguous from %d", n, i, r, next)
			}
			next = r.end + 1
		}
		if next != clusterSlots {
			t.Fatalf("n=%d: ranges end at %d, want %d", n, next, clusterSlots)
		}
	}
}

func TestCompactSlots(t *testing.T) {
	got := compactSlots([]int{1, 2, 3, 7, 9, 10})
	want := []slotRange{{1, 3}, {7, 7}, {9, 10}}
	if !cmp.Equal(got, want, cmp.AllowUnexported(slotRange{})) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

func TestParseMajorVersion(t *testing.T) {
	for in, want := range map[string]int{"9.2.1": 9, "8.1.4\r": 8, "10.0.0": 10, "": 0, "x": 0} {
		if got := parseMajorVersion(in); got != want {
			t.Errorf("parseMajorVersion(%q) = %d, want %d", in, got, want)
		}
	}
}

// primariesOwning builds n primaries that own the equal split for `owned` shards
// (owned <= n; the rest own nothing, like freshly added pods).
func primariesOwning(n, owned int) []*valkeyNode {
	nodes := make([]*valkeyNode, n)
	for i := range nodes {
		nodes[i] = &valkeyNode{name: "vk-" + string(rune('0'+i)), id: "id" + string(rune('0'+i)), index: i,
			flags: []string{"master"}}
		if i < owned {
			nodes[i].slots = []slotRange{shardSlotRange(i, owned)}
		}
	}
	return nodes
}

// applyPlan simulates a plan and returns the resulting owner of each slot.
func applyPlan(t *testing.T, nodes []*valkeyNode, plan reshardPlan) [clusterSlots]*valkeyNode {
	t.Helper()
	var owner [clusterSlots]*valkeyNode
	for _, n := range nodes {
		for _, r := range n.slots {
			for s := r.start; s <= r.end; s++ {
				if owner[s] != nil {
					// Dual claim (interrupted migration); the plan must resolve it.
					continue
				}
				owner[s] = n
			}
		}
	}
	for n, ranges := range plan.adds {
		for _, r := range ranges {
			for s := r.start; s <= r.end; s++ {
				if owner[s] != nil {
					t.Fatalf("plan adds slot %d to %s but %s owns it", s, n.name, owner[s].name)
				}
				owner[s] = n
			}
		}
	}
	for _, mv := range plan.moves {
		for _, s := range mv.slots {
			owner[s] = mv.dst
		}
	}
	return owner
}

func assertOwnership(t *testing.T, owner [clusterSlots]*valkeyNode, primaries []*valkeyNode) {
	t.Helper()
	for i, p := range primaries {
		r := shardSlotRange(i, len(primaries))
		for s := r.start; s <= r.end; s++ {
			if owner[s] != p {
				name := "<none>"
				if owner[s] != nil {
					name = owner[s].name
				}
				t.Fatalf("slot %d owned by %s, want %s", s, name, p.name)
			}
		}
	}
}

func TestPlanReshardBootstrap(t *testing.T) {
	nodes := primariesOwning(3, 0)
	plan, err := planReshard(nodes, nodes)
	if err != nil {
		t.Fatal(err)
	}
	if len(plan.moves) != 0 {
		t.Fatalf("fresh cluster should only add slots, got %d moves", len(plan.moves))
	}
	assertOwnership(t, applyPlan(t, nodes, plan), nodes)
}

func TestPlanReshardNoop(t *testing.T) {
	nodes := primariesOwning(3, 3)
	plan, err := planReshard(nodes, nodes)
	if err != nil {
		t.Fatal(err)
	}
	if !plan.empty() {
		t.Fatalf("balanced cluster should need no work, got %+v", plan)
	}
}

func TestPlanReshardScaleUp(t *testing.T) {
	nodes := primariesOwning(4, 3) // 3 shards owning slots, a new empty 4th
	plan, err := planReshard(nodes, nodes)
	if err != nil {
		t.Fatal(err)
	}
	if len(plan.adds) != 0 {
		t.Fatalf("scale-up must move owned slots, never re-add them: %v", plan.adds)
	}
	moved := 0
	for _, mv := range plan.moves {
		if mv.src == mv.dst {
			t.Fatalf("self move %s", mv.src.name)
		}
		moved += len(mv.slots)
	}
	if moved == 0 {
		t.Fatal("expected slots to move to the new shard")
	}
	assertOwnership(t, applyPlan(t, nodes, plan), nodes)
}

func TestPlanReshardScaleDown(t *testing.T) {
	nodes := primariesOwning(4, 4)
	keep := nodes[:3]
	plan, err := planReshard(nodes, keep)
	if err != nil {
		t.Fatal(err)
	}
	owner := applyPlan(t, nodes, plan)
	assertOwnership(t, owner, keep)
	for s, o := range owner {
		if o == nodes[3] {
			t.Fatalf("slot %d left on the node being removed", s)
		}
	}
}

func TestPlanReshardResumesInterruptedMigration(t *testing.T) {
	nodes := primariesOwning(2, 2)
	// Slot 0 should be on node 0; pretend node 1 also claims it (a migration
	// that was interrupted after SETSLOT NODE reached only one side).
	nodes[1].slots = append(nodes[1].slots, slotRange{0, 0})
	plan, err := planReshard(nodes, nodes)
	if err != nil {
		t.Fatal(err)
	}
	if len(plan.moves) != 1 || plan.moves[0].src != nodes[1] || plan.moves[0].dst != nodes[0] ||
		!cmp.Equal(plan.moves[0].slots, []int{0}) {
		t.Fatalf("expected slot 0 to be moved back from node 1, got %+v", plan.moves)
	}
}

func TestSelectShardPrimary(t *testing.T) {
	primary := &valkeyNode{name: "p", id: "p", index: 0, flags: []string{"master"}, slots: []slotRange{{0, 10}}}
	replica := &valkeyNode{name: "r", id: "r", index: 3, flags: []string{"slave"}, primary: "p"}
	got, failover := selectShardPrimary(&valkeyShard{nodes: []*valkeyNode{replica, primary}}, 6)
	if got != primary || failover {
		t.Fatalf("want slot-owning primary, got %s failover=%v", got.name, failover)
	}

	// After a failover the higher-index node owns the slots: respect it.
	promoted := &valkeyNode{name: "r", id: "r", index: 3, flags: []string{"master"}, slots: []slotRange{{0, 10}}}
	demoted := &valkeyNode{name: "p", id: "p", index: 0, flags: []string{"slave"}, primary: "r"}
	got, failover = selectShardPrimary(&valkeyShard{nodes: []*valkeyNode{demoted, promoted}}, 6)
	if got != promoted || failover {
		t.Fatalf("want promoted primary kept, got %s failover=%v", got.name, failover)
	}

	// Scaling down removes the promoted node: fail back to the survivor.
	got, failover = selectShardPrimary(&valkeyShard{nodes: []*valkeyNode{demoted, promoted}}, 3)
	if got != demoted || !failover {
		t.Fatalf("want failover to surviving replica, got %s failover=%v", got.name, failover)
	}

	// New shard with only an empty primary.
	fresh := &valkeyNode{name: "f", id: "f", index: 4, flags: []string{"master"}}
	got, _ = selectShardPrimary(&valkeyShard{nodes: []*valkeyNode{fresh}}, 6)
	if got != fresh {
		t.Fatalf("want fresh primary, got %v", got)
	}

	if got, _ := selectShardPrimary(&valkeyShard{nodes: []*valkeyNode{fresh}}, 3); got != nil {
		t.Fatalf("no node survives, want nil, got %s", got.name)
	}
}

func TestClusterConverged(t *testing.T) {
	a := &valkeyNode{name: "a", id: "a", knownIDs: map[string]bool{"a": true, "b": true}}
	b := &valkeyNode{name: "b", id: "b", knownIDs: map[string]bool{"b": true}}
	if err := clusterConverged([]*valkeyNode{a, b}); err == nil {
		t.Fatal("b does not know a yet; want not ready")
	}
	b.knownIDs["a"] = true
	if err := clusterConverged([]*valkeyNode{a, b}); err != nil {
		t.Fatal(err)
	}
}

func TestClusterHealthy(t *testing.T) {
	ok := "cluster_state:ok\r\ncluster_slots_assigned:16384\r\ncluster_known_nodes:3\r\n"
	if healthy, why := clusterHealthy(ok, 3); !healthy {
		t.Fatalf("want healthy, got %s", why)
	}
	for _, tc := range []struct {
		info  string
		nodes int
	}{
		{"cluster_state:fail\ncluster_slots_assigned:16384\ncluster_known_nodes:3\n", 3},
		{"cluster_state:ok\ncluster_slots_assigned:12288\ncluster_known_nodes:3\n", 3},
		{ok, 4},
	} {
		if healthy, _ := clusterHealthy(tc.info, tc.nodes); healthy {
			t.Errorf("want unhealthy for %q nodes=%d", tc.info, tc.nodes)
		}
	}
}

func TestPreserveNodesEnv(t *testing.T) {
	existing := []corev1.EnvVar{{Name: "X"}, {Name: "VALKEY_NODES", Value: "a b c"}}
	desired := []corev1.EnvVar{{Name: "X"}, {Name: "VALKEY_NODES", Value: "a b c d"}}
	preserveNodesEnv(existing, desired)
	if desired[1].Value != "a b c" {
		t.Fatalf("multi-node to multi-node should keep the old value, got %q", desired[1].Value)
	}
	single := []corev1.EnvVar{{Name: "VALKEY_NODES", Value: "a"}}
	desired = []corev1.EnvVar{{Name: "VALKEY_NODES", Value: "a b"}}
	preserveNodesEnv(single, desired)
	if desired[0].Value != "a b" {
		t.Fatalf("leaving single-node mode must update the value, got %q", desired[0].Value)
	}
}

func TestLabelsNilSafe(t *testing.T) {
	l := labels(&hyperv1.Valkey{ObjectMeta: metav1.ObjectMeta{Name: "vk"}})
	if l["app.kubernetes.io/instance"] != "vk" {
		t.Fatalf("got %v", l)
	}
}

// TestPlanReshardNeverEmptiesASurvivingPrimary replays each plan move by move:
// a primary that keeps a range must never reach zero slots in between, or
// Valkey demotes it to a replica and the following moves into it fail.
func TestPlanReshardNeverEmptiesASurvivingPrimary(t *testing.T) {
	for from := 1; from <= 8; from++ {
		for to := 1; to <= 8; to++ {
			n := max(from, to)
			nodes := primariesOwning(n, from)
			primaries := nodes[:to]
			plan, err := planReshard(nodes, primaries)
			if err != nil {
				t.Fatal(err)
			}
			count := map[*valkeyNode]int{}
			for _, nd := range nodes {
				for _, r := range nd.slots {
					count[nd] += r.end - r.start + 1
				}
			}
			for nd, ranges := range plan.adds {
				for _, r := range ranges {
					count[nd] += r.end - r.start + 1
				}
			}
			for _, mv := range plan.moves {
				count[mv.dst] += len(mv.slots)
				count[mv.src] -= len(mv.slots)
				if count[mv.src] == 0 && containsNode(primaries, mv.src) {
					t.Fatalf("%d->%d shards: %s emptied by move to %s before receiving its new range",
						from, to, mv.src.name, mv.dst.name)
				}
			}
			assertOwnership(t, applyPlan(t, nodes, plan), primaries)
		}
	}
}

func containsNode(nodes []*valkeyNode, n *valkeyNode) bool {
	for _, x := range nodes {
		if x == n {
			return true
		}
	}
	return false
}
