package controller

import (
	"errors"
	"fmt"
	"testing"

	"github.com/google/go-cmp/cmp"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	hyperv1 "hyperspike.io/valkey-operator/api/v1"
	"hyperspike.io/valkey-operator/internal/resources"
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

func TestSelectPrimaries(t *testing.T) {
	all := []slotRange{{0, clusterSlots - 1}}
	primary := &valkeyNode{name: "p", id: "p", index: 0, flags: []string{"master"}, slots: all}
	replica := &valkeyNode{name: "r", id: "r", index: 3, flags: []string{"slave"}, primary: "p"}
	got, failover := selectPrimaries([]*valkeyNode{replica, primary}, 1, 6)
	if got[0] != primary || len(failover) != 0 {
		t.Fatalf("want slot-owning primary, got %s failover=%v", got[0].name, failover)
	}

	// After a failover the higher-index node owns the slots: respect it.
	promoted := &valkeyNode{name: "r", id: "r", index: 3, flags: []string{"master"}, slots: all}
	demoted := &valkeyNode{name: "p", id: "p", index: 0, flags: []string{"slave"}, primary: "r"}
	got, failover = selectPrimaries([]*valkeyNode{demoted, promoted}, 1, 6)
	if got[0] != promoted || len(failover) != 0 {
		t.Fatalf("want promoted primary kept, got %s failover=%v", got[0].name, failover)
	}

	// Scaling down removes the promoted node: fail back to the survivor.
	got, failover = selectPrimaries([]*valkeyNode{demoted, promoted}, 1, 3)
	if got[0] != demoted || !failover[demoted] {
		t.Fatalf("want failover to surviving replica, got %s failover=%v", got[0].name, failover)
	}

	// New shard with only an empty primary.
	fresh := &valkeyNode{name: "f", id: "f", index: 4, flags: []string{"master"}}
	if got, _ = selectPrimaries([]*valkeyNode{fresh}, 1, 6); got[0] != fresh {
		t.Fatalf("want fresh primary, got %v", got[0])
	}
	if got, _ := selectPrimaries([]*valkeyNode{fresh}, 1, 3); got[0] != nil {
		t.Fatalf("no node survives, want nil, got %s", got[0].name)
	}
}

// threeToFour is a 3-shard, 1-replica cluster with two new empty pods, about
// to become 4 shards.
func threeToFour() []*valkeyNode {
	nodes := make([]*valkeyNode, 8)
	for i := range nodes {
		nodes[i] = &valkeyNode{name: fmt.Sprintf("n%d", i), id: fmt.Sprintf("n%d", i), index: i, flags: []string{"master"}}
	}
	for i := 0; i < 3; i++ {
		nodes[i].slots = []slotRange{shardSlotRange(i, 3)}
		nodes[i+3].flags = []string{"slave"}
		nodes[i+3].primary = nodes[i].id
	}
	return nodes
}

func TestSelectPrimariesKeepsOwners(t *testing.T) {
	nodes := threeToFour()
	got, failover := selectPrimaries(nodes, 4, 8)
	if len(failover) != 0 {
		t.Fatalf("no failover expected, got %v", failover)
	}
	want := []string{"n0", "n1", "n6", "n2"}
	for i, p := range got {
		if p == nil || p.name != want[i] {
			t.Fatalf("shard %d: want %s, got %v", i, want[i], p)
		}
	}
}

func TestAssignReplicasKeepsPairs(t *testing.T) {
	nodes := threeToFour()
	primaries, _ := selectPrimaries(nodes, 4, 8)
	got := assignReplicas(nodes, primaries, 8, 1)
	// n3, n4 and n5 keep replicating n0, n1 and n2; only the new n7 is
	// pointed at the new shard's primary.
	if len(got) != 1 || got[nodes[7]] != nodes[6] {
		names := map[string]string{}
		for n, p := range got {
			names[n.name] = p.name
		}
		t.Fatalf("want only n7 -> n6, got %v", names)
	}
}

func TestAssignReplicasRebalances(t *testing.T) {
	// Two replicas of p0, none of p1: one of them moves.
	p0 := &valkeyNode{name: "p0", id: "p0", index: 0, flags: []string{"master"}, slots: []slotRange{shardSlotRange(0, 2)}}
	p1 := &valkeyNode{name: "p1", id: "p1", index: 1, flags: []string{"master"}, slots: []slotRange{shardSlotRange(1, 2)}}
	r2 := &valkeyNode{name: "r2", id: "r2", index: 2, flags: []string{"slave"}, primary: "p0"}
	r3 := &valkeyNode{name: "r3", id: "r3", index: 3, flags: []string{"slave"}, primary: "p0"}
	got := assignReplicas([]*valkeyNode{p0, p1, r2, r3}, []*valkeyNode{p0, p1}, 4, 1)
	if len(got) != 1 || got[r3] != p1 {
		t.Fatalf("want r3 -> p1, got %v", got)
	}
}

func TestCoversAllSlots(t *testing.T) {
	a := &valkeyNode{slots: []slotRange{{0, 8191}}}
	b := &valkeyNode{slots: []slotRange{{8192, clusterSlots - 1}}}
	if !coversAllSlots([]*valkeyNode{a, b}) {
		t.Fatal("a and b cover every slot")
	}
	if coversAllSlots([]*valkeyNode{a}) {
		t.Fatal("a alone does not cover every slot")
	}
}

func TestClusterConverged(t *testing.T) {
	a := &valkeyNode{name: "a", id: "a", knownIDs: map[string]bool{"a": true, "b": true}}
	b := &valkeyNode{name: "b", id: "b", knownIDs: map[string]bool{"b": true}}
	if err := clusterConverged([]*valkeyNode{a, b}, true); err == nil {
		t.Fatal("b does not know a yet; want not ready")
	}
	b.knownIDs["a"] = true
	if err := clusterConverged([]*valkeyNode{a, b}, true); err != nil {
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
	l := resources.Labels(&hyperv1.Valkey{ObjectMeta: metav1.ObjectMeta{Name: "vk"}})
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

func TestPlanReshardWaitsOnSplitView(t *testing.T) {
	nodes := primariesOwning(3, 2)
	// Slot 0 belongs on node 0 (3-way split) but nodes 1 and 2 both claim it,
	// as after a failover the old primary has not learned about yet. Copying
	// from either could overwrite newer values, so the plan must wait.
	nodes[0].slots = nil
	nodes[1].slots = append(nodes[1].slots, slotRange{0, 0})
	nodes[2].slots = []slotRange{{0, 0}}
	_, err := planReshard(nodes, nodes)
	if !errors.Is(err, errClusterNotReady) {
		t.Fatalf("expected not-ready on a split view, got %v", err)
	}
}

func TestSplitOwned(t *testing.T) {
	dst := &valkeyNode{slots: []slotRange{{5, 7}}}
	owned, rest := splitOwned(dst, []int{4, 5, 7, 8})
	if !cmp.Equal(owned, []int{5, 7}) || !cmp.Equal(rest, []int{4, 8}) {
		t.Fatalf("got owned=%v rest=%v", owned, rest)
	}
}

func TestRemovePort(t *testing.T) {
	for in, want := range map[string]string{
		"10.0.0.1:6379@16379":         "10.0.0.1",
		"10.0.0.1:6379@16379,vk-0":    "10.0.0.1",
		"fd00::1:6379@16379":          "fd00::1",
		"2001:db8::a:6379@16379,host": "2001:db8::a",
		"10.0.0.1":                    "10.0.0.1",
		":0@0":                        "",
	} {
		if got := removePort(in); got != want {
			t.Errorf("removePort(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestMergeLabelsDoesNotMutate(t *testing.T) {
	shared := map[string]string{"team": "b"}
	got := resources.MergeLabels(shared, map[string]string{"team": "a", "x": "y"})
	if shared["team"] != "b" || len(shared) != 1 {
		t.Fatalf("input was modified: %v", shared)
	}
	if got["team"] != "a" || got["x"] != "y" {
		t.Fatalf("got %v", got)
	}
}

func TestReplicasToPromote(t *testing.T) {
	half := []slotRange{{0, 8191}}
	p0 := &valkeyNode{name: "vk-0", id: "p0", index: 0, flags: []string{"master"}, slots: half}
	// vk-1 restarted without its data: a new, empty primary under a new ID.
	fresh := &valkeyNode{name: "vk-1", id: "new1", index: 1, flags: []string{"master"}}
	r0 := &valkeyNode{name: "vk-2", id: "r0", index: 2, flags: []string{"slave"}, primary: "p0"}
	r1 := &valkeyNode{name: "vk-3", id: "r1", index: 3, flags: []string{"slave"}, primary: "old1"}
	r1b := &valkeyNode{name: "vk-5", id: "r1b", index: 5, flags: []string{"slave"}, primary: "old1"}
	stale := map[string]bool{"old1": true}

	got := replicasToPromote([]*valkeyNode{r1b, fresh, r0, p0, r1}, stale)
	if len(got) != 1 || got[0] != r1 {
		t.Fatalf("with equal offsets want the lowest-ordinal replica, got %v", got)
	}

	// The replica that has processed the most of the stream wins over a
	// lower ordinal that lags behind.
	lagging := &valkeyNode{name: "vk-3", id: "r1", index: 3, flags: []string{"slave"}, primary: "old1", replOffset: 100}
	current := &valkeyNode{name: "vk-5", id: "r1b", index: 5, flags: []string{"slave"}, primary: "old1", replOffset: 5000}
	if got := replicasToPromote([]*valkeyNode{lagging, fresh, r0, p0, current}, stale); len(got) != 1 || got[0] != current {
		t.Fatalf("want the most up-to-date replica, got %v", got)
	}

	// Once the promoted replica owns the slots nothing else is promoted,
	// even while the other replica still points at the old ID.
	promoted := &valkeyNode{name: "vk-3", id: "r1", index: 3, flags: []string{"master"}, slots: []slotRange{{8192, clusterSlots - 1}}}
	if got := replicasToPromote([]*valkeyNode{r1b, fresh, r0, p0, promoted}, stale); len(got) != 0 {
		t.Fatalf("slots are covered, want no promotion, got %v", got)
	}

	// A vanished primary without replicas has nothing to promote.
	if got := replicasToPromote([]*valkeyNode{fresh, r0, p0}, stale); len(got) != 0 {
		t.Fatalf("want no promotion, got %v", got)
	}

	// Nothing is stale on a cluster that is still being built.
	if got := replicasToPromote([]*valkeyNode{fresh, r1}, nil); len(got) != 0 {
		t.Fatalf("want no promotion without stale IDs, got %v", got)
	}
}

func names(m map[*valkeyNode]*valkeyNode) map[string]string {
	out := map[string]string{}
	for n, p := range m {
		out[n.name] = p.name
	}
	return out
}

func TestAssignReplicasSwapsOffSharedHost(t *testing.T) {
	// r2 replicates p0 on p0's host; r3 sits safely with p1. Swapping them
	// separates both pairs.
	p0 := &valkeyNode{name: "p0", id: "p0", index: 0, host: "a", flags: []string{"master"}}
	p1 := &valkeyNode{name: "p1", id: "p1", index: 1, host: "b", flags: []string{"master"}}
	r2 := &valkeyNode{name: "r2", id: "r2", index: 2, host: "a", flags: []string{"slave"}, primary: "p0"}
	r3 := &valkeyNode{name: "r3", id: "r3", index: 3, host: "c", flags: []string{"slave"}, primary: "p1"}
	got := names(assignReplicas([]*valkeyNode{p0, p1, r2, r3}, []*valkeyNode{p0, p1}, 4, 1))
	want := map[string]string{"r2": "p1", "r3": "p0"}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Fatalf("assignments (-want +got):\n%s", diff)
	}
}

func TestAssignReplicasNoSwapThatCoLocatesAnother(t *testing.T) {
	// Swapping r2 and r3 would put r3 on p0's host instead: leave them.
	p0 := &valkeyNode{name: "p0", id: "p0", index: 0, host: "a", flags: []string{"master"}}
	p1 := &valkeyNode{name: "p1", id: "p1", index: 1, host: "b", flags: []string{"master"}}
	r2 := &valkeyNode{name: "r2", id: "r2", index: 2, host: "a", flags: []string{"slave"}, primary: "p0"}
	r3 := &valkeyNode{name: "r3", id: "r3", index: 3, host: "a", flags: []string{"slave"}, primary: "p1"}
	if got := assignReplicas([]*valkeyNode{p0, p1, r2, r3}, []*valkeyNode{p0, p1}, 4, 1); len(got) != 0 {
		t.Fatalf("want no changes, got %v", names(got))
	}
}

func TestAssignReplicasMovesToFreeShard(t *testing.T) {
	// p1 has room: r2 leaves p0's host for it instead of swapping.
	p0 := &valkeyNode{name: "p0", id: "p0", index: 0, host: "a", flags: []string{"master"}}
	p1 := &valkeyNode{name: "p1", id: "p1", index: 1, host: "b", flags: []string{"master"}}
	r2 := &valkeyNode{name: "r2", id: "r2", index: 2, host: "a", flags: []string{"slave"}, primary: "p0"}
	r3 := &valkeyNode{name: "r3", id: "r3", index: 3, host: "c"}
	got := names(assignReplicas([]*valkeyNode{p0, p1, r2, r3}, []*valkeyNode{p0, p1}, 4, 1))
	want := map[string]string{"r2": "p1", "r3": "p0"}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Fatalf("assignments (-want +got):\n%s", diff)
	}
}

func TestAssignReplicasPrefersAnotherZone(t *testing.T) {
	// n2's ordinal maps to p0, but p0 is in n2's zone and p1 is not.
	p0 := &valkeyNode{name: "p0", id: "p0", index: 0, host: "a", zone: "z1", flags: []string{"master"}}
	p1 := &valkeyNode{name: "p1", id: "p1", index: 1, host: "b", zone: "z2", flags: []string{"master"}}
	n2 := &valkeyNode{name: "n2", id: "n2", index: 2, host: "c", zone: "z1"}
	n3 := &valkeyNode{name: "n3", id: "n3", index: 3, host: "d", zone: "z2"}
	got := names(assignReplicas([]*valkeyNode{p0, p1, n2, n3}, []*valkeyNode{p0, p1}, 4, 1))
	want := map[string]string{"n2": "p1", "n3": "p0"}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Fatalf("assignments (-want +got):\n%s", diff)
	}
}

func TestSeparation(t *testing.T) {
	a := &valkeyNode{host: "a", zone: "z1"}
	for _, tc := range []struct {
		b    *valkeyNode
		want int
	}{
		{&valkeyNode{host: "a", zone: "z1"}, 0},
		{&valkeyNode{host: "b", zone: "z1"}, 1},
		{&valkeyNode{host: "b"}, 1},
		{&valkeyNode{}, 1},
		{&valkeyNode{host: "b", zone: "z2"}, 2},
	} {
		if got := separation(a, tc.b); got != tc.want {
			t.Errorf("separation(%+v, %+v) = %d, want %d", a, tc.b, got, tc.want)
		}
	}
}

func TestAssignReplicasSwapsSyncedReplicasOneAtATime(t *testing.T) {
	// Both replicas are synced: only the co-located one moves first, so p1
	// keeps r3 in sync while r2 catches up.
	p0 := &valkeyNode{name: "p0", id: "p0", index: 0, host: "a", flags: []string{"master"}}
	p1 := &valkeyNode{name: "p1", id: "p1", index: 1, host: "b", flags: []string{"master"}}
	r2 := &valkeyNode{name: "r2", id: "r2", index: 2, host: "a", flags: []string{"slave"}, primary: "p0", synced: true}
	r3 := &valkeyNode{name: "r3", id: "r3", index: 3, host: "c", flags: []string{"slave"}, primary: "p1", synced: true}
	nodes := []*valkeyNode{p0, p1, r2, r3}
	primaries := []*valkeyNode{p0, p1}
	got := names(assignReplicas(nodes, primaries, 4, 1))
	if diff := cmp.Diff(map[string]string{"r2": "p1"}, got); diff != "" {
		t.Fatalf("step 1 (-want +got):\n%s", diff)
	}

	// r2 now replicates p1 but is still syncing: nothing else moves.
	r2.primary, r2.synced = "p1", false
	if got := assignReplicas(nodes, primaries, 4, 1); len(got) != 0 {
		t.Fatalf("want no moves while r2 syncs, got %v", names(got))
	}

	// Once r2 is synced, r3 leaves the over-full shard for p0.
	r2.synced = true
	got = names(assignReplicas(nodes, primaries, 4, 1))
	if diff := cmp.Diff(map[string]string{"r3": "p0"}, got); diff != "" {
		t.Fatalf("step 2 (-want +got):\n%s", diff)
	}
}

func TestAssignReplicasSyncedMoveWaitsForOtherChanges(t *testing.T) {
	// n4 is a fresh node that must be attached; r2's placement move waits.
	p0 := &valkeyNode{name: "p0", id: "p0", index: 0, host: "a", flags: []string{"master"}}
	p1 := &valkeyNode{name: "p1", id: "p1", index: 1, host: "b", flags: []string{"master"}}
	r2 := &valkeyNode{name: "r2", id: "r2", index: 2, host: "a", flags: []string{"slave"}, primary: "p0", synced: true}
	r3 := &valkeyNode{name: "r3", id: "r3", index: 3, host: "c", flags: []string{"slave"}, primary: "p1", synced: true}
	n4 := &valkeyNode{name: "n4", id: "n4", index: 4, host: "d", flags: []string{"master"}}
	got := names(assignReplicas([]*valkeyNode{p0, p1, r2, r3, n4}, []*valkeyNode{p0, p1}, 6, 2))
	if diff := cmp.Diff(map[string]string{"n4": "p0"}, got); diff != "" {
		t.Fatalf("assignments (-want +got):\n%s", diff)
	}
}

func TestAssignReplicasSyncedMoveNeedsBetterSeparation(t *testing.T) {
	// r2 is synced and shares p0's host; p1 has room but is on that host
	// too. Moving would cost a resync for nothing.
	p0 := &valkeyNode{name: "p0", id: "p0", index: 0, host: "a", flags: []string{"master"}}
	p1 := &valkeyNode{name: "p1", id: "p1", index: 1, host: "a", flags: []string{"master"}}
	r2 := &valkeyNode{name: "r2", id: "r2", index: 2, host: "a", flags: []string{"slave"}, primary: "p0", synced: true}
	if got := assignReplicas([]*valkeyNode{p0, p1, r2}, []*valkeyNode{p0, p1}, 3, 1); len(got) != 0 {
		t.Fatalf("want no moves, got %v", names(got))
	}
}

func TestReadInfo(t *testing.T) {
	info := "txt:# Server\r\nvalkey_version:8.1.2\r\ntcp_port:6379\r\n# Replication\r\nrole:slave\r\nmaster_link_status:up\r\nmaster_sync_in_progress:0\r\nslave_repl_offset:42\r\n"
	n := &valkeyNode{}
	if err := n.readInfo(info); err != nil {
		t.Fatal(err)
	}
	if n.majorVersion != 8 || n.port != 6379 || n.replOffset != 42 || !n.synced {
		t.Fatalf("got version %d port %d offset %d synced %v", n.majorVersion, n.port, n.replOffset, n.synced)
	}
	syncing := &valkeyNode{}
	if err := syncing.readInfo("role:slave\r\nmaster_link_status:up\r\nmaster_sync_in_progress:1\r\n"); err != nil || syncing.synced {
		t.Fatalf("syncing replica: synced=%v err=%v", syncing.synced, err)
	}
}

// After every pod restarts at once the nodes know each other's IDs at their
// old addresses: the cluster is not converged until they are told the new ones.
func TestClusterConvergedStaleAddress(t *testing.T) {
	a := &valkeyNode{name: "a", id: "a", ip: "10.0.0.20", knownIDs: map[string]bool{"a": true, "b": true},
		peerAddrs: map[string]string{"b": "10.0.0.11"}}
	b := &valkeyNode{name: "b", id: "b", ip: "10.0.0.21", knownIDs: map[string]bool{"a": true, "b": true},
		peerAddrs: map[string]string{"a": "10.0.0.20"}}
	if !staleAddress(a, b) || staleAddress(b, a) {
		t.Fatalf("staleAddress: a→b %v, b→a %v", staleAddress(a, b), staleAddress(b, a))
	}
	if err := clusterConverged([]*valkeyNode{a, b}, true); err == nil {
		t.Fatal("converged with a stale address")
	}
	// LoadBalancer access announces other addresses: not compared.
	if err := clusterConverged([]*valkeyNode{a, b}, false); err != nil {
		t.Fatalf("LoadBalancer addresses compared: %v", err)
	}
	a.peerAddrs["b"] = "10.0.0.21"
	if err := clusterConverged([]*valkeyNode{a, b}, true); err != nil {
		t.Fatal(err)
	}
}
