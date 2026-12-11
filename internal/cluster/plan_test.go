package cluster

import (
	"errors"
	"fmt"
	"testing"

	"github.com/google/go-cmp/cmp"
)

func TestParseSlotFields(t *testing.T) {
	got := parseSlotFields([]string{"0-5460", "7000", "[93->-abc]", "[94-<-def]", "bogus", "16384", "10-5", ""})
	want := []SlotRange{{0, 5460}, {7000, 7000}}
	if !cmp.Equal(got, want, cmp.AllowUnexported(SlotRange{})) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

func TestShardSlotRangeCoversAllSlots(t *testing.T) {
	for n := 1; n <= 12; n++ {
		next := 0
		for i := 0; i < n; i++ {
			r := ShardSlotRange(i, n)
			if r.Start != next || r.End < r.Start {
				t.Fatalf("n=%d shard %d: range %v not contiguous from %d", n, i, r, next)
			}
			next = r.End + 1
		}
		if next != Slots {
			t.Fatalf("n=%d: ranges end at %d, want %d", n, next, Slots)
		}
	}
}

func TestCompactSlots(t *testing.T) {
	got := CompactSlots([]int{1, 2, 3, 7, 9, 10})
	want := []SlotRange{{1, 3}, {7, 7}, {9, 10}}
	if !cmp.Equal(got, want, cmp.AllowUnexported(SlotRange{})) {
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
func primariesOwning(n, owned int) []*Node {
	nodes := make([]*Node, n)
	for i := range nodes {
		nodes[i] = &Node{Name: "vk-" + string(rune('0'+i)), ID: "id" + string(rune('0'+i)), Index: i,
			Flags: []string{"master"}}
		if i < owned {
			nodes[i].Slots = []SlotRange{ShardSlotRange(i, owned)}
		}
	}
	return nodes
}

// applyPlan simulates a plan and returns the resulting owner of each slot.
func applyPlan(t *testing.T, nodes []*Node, plan ReshardPlan) [Slots]*Node {
	t.Helper()
	var owner [Slots]*Node
	for _, n := range nodes {
		for _, r := range n.Slots {
			for s := r.Start; s <= r.End; s++ {
				if owner[s] != nil {
					// Dual claim (interrupted migration); the plan must resolve it.
					continue
				}
				owner[s] = n
			}
		}
	}
	for n, ranges := range plan.Adds {
		for _, r := range ranges {
			for s := r.Start; s <= r.End; s++ {
				if owner[s] != nil {
					t.Fatalf("plan adds slot %d to %s but %s owns it", s, n.Name, owner[s].Name)
				}
				owner[s] = n
			}
		}
	}
	for _, mv := range plan.Moves {
		for _, s := range mv.Slots {
			owner[s] = mv.Dst
		}
	}
	return owner
}

func assertOwnership(t *testing.T, owner [Slots]*Node, primaries []*Node) {
	t.Helper()
	for i, p := range primaries {
		r := ShardSlotRange(i, len(primaries))
		for s := r.Start; s <= r.End; s++ {
			if owner[s] != p {
				name := "<none>"
				if owner[s] != nil {
					name = owner[s].Name
				}
				t.Fatalf("slot %d owned by %s, want %s", s, name, p.Name)
			}
		}
	}
}

func TestPlanReshardBootstrap(t *testing.T) {
	nodes := primariesOwning(3, 0)
	plan, err := PlanReshard(nodes, nodes)
	if err != nil {
		t.Fatal(err)
	}
	if len(plan.Moves) != 0 {
		t.Fatalf("fresh cluster should only add slots, got %d moves", len(plan.Moves))
	}
	assertOwnership(t, applyPlan(t, nodes, plan), nodes)
}

func TestPlanReshardNoop(t *testing.T) {
	nodes := primariesOwning(3, 3)
	plan, err := PlanReshard(nodes, nodes)
	if err != nil {
		t.Fatal(err)
	}
	if !plan.Empty() {
		t.Fatalf("balanced cluster should need no work, got %+v", plan)
	}
}

func TestPlanReshardScaleUp(t *testing.T) {
	nodes := primariesOwning(4, 3) // 3 shards owning slots, a new empty 4th
	plan, err := PlanReshard(nodes, nodes)
	if err != nil {
		t.Fatal(err)
	}
	if len(plan.Adds) != 0 {
		t.Fatalf("scale-up must move owned slots, never re-add them: %v", plan.Adds)
	}
	moved := 0
	for _, mv := range plan.Moves {
		if mv.Src == mv.Dst {
			t.Fatalf("self move %s", mv.Src.Name)
		}
		moved += len(mv.Slots)
	}
	if moved == 0 {
		t.Fatal("expected slots to move to the new shard")
	}
	assertOwnership(t, applyPlan(t, nodes, plan), nodes)
}

func TestPlanReshardScaleDown(t *testing.T) {
	nodes := primariesOwning(4, 4)
	keep := nodes[:3]
	plan, err := PlanReshard(nodes, keep)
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
	nodes[1].Slots = append(nodes[1].Slots, SlotRange{0, 0})
	plan, err := PlanReshard(nodes, nodes)
	if err != nil {
		t.Fatal(err)
	}
	if len(plan.Moves) != 1 || plan.Moves[0].Src != nodes[1] || plan.Moves[0].Dst != nodes[0] ||
		!cmp.Equal(plan.Moves[0].Slots, []int{0}) {
		t.Fatalf("expected slot 0 to be moved back from node 1, got %+v", plan.Moves)
	}
}

func TestSelectPrimaries(t *testing.T) {
	all := []SlotRange{{0, Slots - 1}}
	primary := &Node{Name: "p", ID: "p", Index: 0, Flags: []string{"master"}, Slots: all}
	replica := &Node{Name: "r", ID: "r", Index: 3, Flags: []string{"slave"}, Primary: "p"}
	got, failover := SelectPrimaries([]*Node{replica, primary}, 1, 6)
	if got[0] != primary || len(failover) != 0 {
		t.Fatalf("want slot-owning primary, got %s failover=%v", got[0].Name, failover)
	}

	// After a failover the higher-index node owns the slots: respect it.
	promoted := &Node{Name: "r", ID: "r", Index: 3, Flags: []string{"master"}, Slots: all}
	demoted := &Node{Name: "p", ID: "p", Index: 0, Flags: []string{"slave"}, Primary: "r"}
	got, failover = SelectPrimaries([]*Node{demoted, promoted}, 1, 6)
	if got[0] != promoted || len(failover) != 0 {
		t.Fatalf("want promoted primary kept, got %s failover=%v", got[0].Name, failover)
	}

	// Scaling down removes the promoted node: fail back to the survivor.
	got, failover = SelectPrimaries([]*Node{demoted, promoted}, 1, 3)
	if got[0] != demoted || !failover[demoted] {
		t.Fatalf("want failover to surviving replica, got %s failover=%v", got[0].Name, failover)
	}

	// New shard with only an empty primary.
	fresh := &Node{Name: "f", ID: "f", Index: 4, Flags: []string{"master"}}
	if got, _ = SelectPrimaries([]*Node{fresh}, 1, 6); got[0] != fresh {
		t.Fatalf("want fresh primary, got %v", got[0])
	}
	if got, _ := SelectPrimaries([]*Node{fresh}, 1, 3); got[0] != nil {
		t.Fatalf("no node survives, want nil, got %s", got[0].Name)
	}
}

// threeToFour is a 3-shard, 1-replica cluster with two new empty pods, about
// to become 4 shards.
func threeToFour() []*Node {
	nodes := make([]*Node, 8)
	for i := range nodes {
		nodes[i] = &Node{Name: fmt.Sprintf("n%d", i), ID: fmt.Sprintf("n%d", i), Index: i, Flags: []string{"master"}}
	}
	for i := 0; i < 3; i++ {
		nodes[i].Slots = []SlotRange{ShardSlotRange(i, 3)}
		nodes[i+3].Flags = []string{"slave"}
		nodes[i+3].Primary = nodes[i].ID
	}
	return nodes
}

func TestSelectPrimariesKeepsOwners(t *testing.T) {
	nodes := threeToFour()
	got, failover := SelectPrimaries(nodes, 4, 8)
	if len(failover) != 0 {
		t.Fatalf("no failover expected, got %v", failover)
	}
	want := []string{"n0", "n1", "n6", "n2"}
	for i, p := range got {
		if p == nil || p.Name != want[i] {
			t.Fatalf("shard %d: want %s, got %v", i, want[i], p)
		}
	}
}

func TestAssignReplicasKeepsPairs(t *testing.T) {
	nodes := threeToFour()
	primaries, _ := SelectPrimaries(nodes, 4, 8)
	got := AssignReplicas(nodes, primaries, 8, 1)
	// n3, n4 and n5 keep replicating n0, n1 and n2; only the new n7 is
	// pointed at the new shard's primary.
	if len(got) != 1 || got[nodes[7]] != nodes[6] {
		names := map[string]string{}
		for n, p := range got {
			names[n.Name] = p.Name
		}
		t.Fatalf("want only n7 -> n6, got %v", names)
	}
}

func TestAssignReplicasRebalances(t *testing.T) {
	// Two replicas of p0, none of p1: one of them moves.
	p0 := &Node{Name: "p0", ID: "p0", Index: 0, Flags: []string{"master"}, Slots: []SlotRange{ShardSlotRange(0, 2)}}
	p1 := &Node{Name: "p1", ID: "p1", Index: 1, Flags: []string{"master"}, Slots: []SlotRange{ShardSlotRange(1, 2)}}
	r2 := &Node{Name: "r2", ID: "r2", Index: 2, Flags: []string{"slave"}, Primary: "p0"}
	r3 := &Node{Name: "r3", ID: "r3", Index: 3, Flags: []string{"slave"}, Primary: "p0"}
	got := AssignReplicas([]*Node{p0, p1, r2, r3}, []*Node{p0, p1}, 4, 1)
	if len(got) != 1 || got[r3] != p1 {
		t.Fatalf("want r3 -> p1, got %v", got)
	}
}

func TestCoversAllSlots(t *testing.T) {
	a := &Node{Slots: []SlotRange{{0, 8191}}}
	b := &Node{Slots: []SlotRange{{8192, Slots - 1}}}
	if !CoversAllSlots([]*Node{a, b}) {
		t.Fatal("a and b cover every slot")
	}
	if CoversAllSlots([]*Node{a}) {
		t.Fatal("a alone does not cover every slot")
	}
}

func TestClusterConverged(t *testing.T) {
	a := &Node{Name: "a", ID: "a", KnownIDs: map[string]bool{"a": true, "b": true}}
	b := &Node{Name: "b", ID: "b", KnownIDs: map[string]bool{"b": true}}
	if err := Converged([]*Node{a, b}, true); err == nil {
		t.Fatal("b does not know a yet; want not ready")
	}
	b.KnownIDs["a"] = true
	if err := Converged([]*Node{a, b}, true); err != nil {
		t.Fatal(err)
	}
}

func TestUnhealthy(t *testing.T) {
	ok := "cluster_state:ok\r\ncluster_slots_assigned:16384\r\ncluster_known_nodes:2\r\n"
	for _, tc := range []struct {
		name  string
		info  string
		known int
		edit  func(*Snapshot)
		want  string
	}{
		{"healthy", ok, 2, nil, ""},
		{"failed", "cluster_state:fail\ncluster_slots_assigned:16384\ncluster_known_nodes:2\n", 2, nil, "vk-1: cluster_state is fail"},
		{"slots", "cluster_state:ok\ncluster_slots_assigned:12288\ncluster_known_nodes:2\n", 2, nil, "vk-1: only 12288 slots assigned"},
		{"known", ok, 4, nil, "vk-0: cluster knows 2 nodes, expected 4"},
		{"known left to the caller", ok, -1, nil, ""},
		{"a pod going away", ok, 2, func(s *Snapshot) { s.Nodes[0].Terminating = true }, "1 of 2 pods have an IP"},
		{"a pod not answering", ok, 2, func(s *Snapshot) { s.Nodes[1].Connected, s.Nodes[1].Err = false, errors.New("refused") }, "vk-1 unreachable: refused"},
		{"standalone", "", 2, func(s *Snapshot) { s.Standalone = true }, ""},
		{"standalone loading", "", 2, func(s *Snapshot) { s.Standalone, s.Nodes[0].Loading = true, true }, "vk-0: still loading its data"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := &Snapshot{Nodes: []*Node{{Name: "vk-0", IP: "a", Connected: true}, {Name: "vk-1", IP: "b", Connected: true}}}
			s.Nodes[0].readClusterInfo(ok)
			s.Nodes[1].readClusterInfo(tc.info)
			if tc.edit != nil {
				tc.edit(s)
			}
			if got := s.Unhealthy(2, tc.known); got != tc.want {
				t.Errorf("got %q, want %q", got, tc.want)
			}
		})
	}
}

func TestUnreplicated(t *testing.T) {
	primary := func(name string) *Node {
		return &Node{Name: name, IP: name, Connected: true, Flags: []string{"master"}, Slots: []SlotRange{{0, 1}}, Role: "master"}
	}
	replica := func(name string, synced bool) *Node {
		return &Node{Name: name, IP: name, Connected: true, Flags: []string{"slave"}, Role: "slave", Synced: synced}
	}
	fresh := primary("vk-9")
	fresh.Slots = nil
	for _, tc := range []struct {
		name   string
		nodes  []*Node
		shards int
		alone  bool
		want   string
	}{
		{"settled", []*Node{primary("vk-0"), replica("vk-1", true)}, 1, false, ""},
		{"resyncing", []*Node{primary("vk-0"), replica("vk-1", false)}, 1, false, "vk-1 is not in sync with its primary"},
		// INFO calls it a master like any other; it serves nothing.
		{"fresh node", []*Node{primary("vk-0"), fresh}, 2, false, "vk-9 is a primary without slots"},
		{"shard missing", []*Node{primary("vk-0"), replica("vk-1", true)}, 2, false, "1 primaries, want 2"},
		{"satellite member", []*Node{replica("vk-0", true), replica("vk-1", true)}, -1, false, ""},
		{"standalone", []*Node{fresh}, 1, true, ""},
		{"unreachable", []*Node{{Name: "vk-0", IP: "a", Err: errors.New("refused")}}, 1, false, "vk-0 unreachable: refused"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := &Snapshot{Nodes: tc.nodes, Standalone: tc.alone}
			if got := s.Unreplicated(tc.shards); got != tc.want {
				t.Errorf("got %q, want %q", got, tc.want)
			}
		})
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
			plan, err := PlanReshard(nodes, primaries)
			if err != nil {
				t.Fatal(err)
			}
			count := map[*Node]int{}
			for _, nd := range nodes {
				for _, r := range nd.Slots {
					count[nd] += r.End - r.Start + 1
				}
			}
			for nd, ranges := range plan.Adds {
				for _, r := range ranges {
					count[nd] += r.End - r.Start + 1
				}
			}
			for _, mv := range plan.Moves {
				count[mv.Dst] += len(mv.Slots)
				count[mv.Src] -= len(mv.Slots)
				if count[mv.Src] == 0 && containsNode(primaries, mv.Src) {
					t.Fatalf("%d->%d shards: %s emptied by move to %s before receiving its new range",
						from, to, mv.Src.Name, mv.Dst.Name)
				}
			}
			assertOwnership(t, applyPlan(t, nodes, plan), primaries)
		}
	}
}

func containsNode(nodes []*Node, n *Node) bool {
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
	nodes[0].Slots = nil
	nodes[1].Slots = append(nodes[1].Slots, SlotRange{0, 0})
	nodes[2].Slots = []SlotRange{{0, 0}}
	_, err := PlanReshard(nodes, nodes)
	if !errors.Is(err, ErrNotReady) {
		t.Fatalf("expected not-ready on a split view, got %v", err)
	}
}

func TestSplitOwned(t *testing.T) {
	dst := &Node{Slots: []SlotRange{{5, 7}}}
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

func TestReplicasToPromote(t *testing.T) {
	half := []SlotRange{{0, 8191}}
	p0 := &Node{Name: "vk-0", ID: "p0", Index: 0, Flags: []string{"master"}, Slots: half}
	// vk-1 restarted without its data: a new, empty primary under a new ID.
	fresh := &Node{Name: "vk-1", ID: "new1", Index: 1, Flags: []string{"master"}}
	r0 := &Node{Name: "vk-2", ID: "r0", Index: 2, Flags: []string{"slave"}, Primary: "p0"}
	r1 := &Node{Name: "vk-3", ID: "r1", Index: 3, Flags: []string{"slave"}, Primary: "old1"}
	r1b := &Node{Name: "vk-5", ID: "r1b", Index: 5, Flags: []string{"slave"}, Primary: "old1"}
	stale := map[string]bool{"old1": true}

	got := ReplicasToPromote([]*Node{r1b, fresh, r0, p0, r1}, stale)
	if len(got) != 1 || got[0] != r1 {
		t.Fatalf("with equal offsets want the lowest-ordinal replica, got %v", got)
	}

	// The replica that has processed the most of the stream wins over a
	// lower ordinal that lags behind.
	lagging := &Node{Name: "vk-3", ID: "r1", Index: 3, Flags: []string{"slave"}, Primary: "old1", ReplOffset: 100}
	current := &Node{Name: "vk-5", ID: "r1b", Index: 5, Flags: []string{"slave"}, Primary: "old1", ReplOffset: 5000}
	if got := ReplicasToPromote([]*Node{lagging, fresh, r0, p0, current}, stale); len(got) != 1 || got[0] != current {
		t.Fatalf("want the most up-to-date replica, got %v", got)
	}

	// Once the promoted replica owns the slots nothing else is promoted,
	// even while the other replica still points at the old ID.
	promoted := &Node{Name: "vk-3", ID: "r1", Index: 3, Flags: []string{"master"}, Slots: []SlotRange{{8192, Slots - 1}}}
	if got := ReplicasToPromote([]*Node{r1b, fresh, r0, p0, promoted}, stale); len(got) != 0 {
		t.Fatalf("slots are covered, want no promotion, got %v", got)
	}

	// A vanished primary without replicas has nothing to promote.
	if got := ReplicasToPromote([]*Node{fresh, r0, p0}, stale); len(got) != 0 {
		t.Fatalf("want no promotion, got %v", got)
	}

	// Nothing is stale on a cluster that is still being built.
	if got := ReplicasToPromote([]*Node{fresh, r1}, nil); len(got) != 0 {
		t.Fatalf("want no promotion without stale IDs, got %v", got)
	}
}

func names(m map[*Node]*Node) map[string]string {
	out := map[string]string{}
	for n, p := range m {
		out[n.Name] = p.Name
	}
	return out
}

func TestAssignReplicasSwapsOffSharedHost(t *testing.T) {
	// r2 replicates p0 on p0's host; r3 sits safely with p1. Swapping them
	// separates both pairs.
	p0 := &Node{Name: "p0", ID: "p0", Index: 0, Host: "a", Flags: []string{"master"}}
	p1 := &Node{Name: "p1", ID: "p1", Index: 1, Host: "b", Flags: []string{"master"}}
	r2 := &Node{Name: "r2", ID: "r2", Index: 2, Host: "a", Flags: []string{"slave"}, Primary: "p0"}
	r3 := &Node{Name: "r3", ID: "r3", Index: 3, Host: "c", Flags: []string{"slave"}, Primary: "p1"}
	got := names(AssignReplicas([]*Node{p0, p1, r2, r3}, []*Node{p0, p1}, 4, 1))
	want := map[string]string{"r2": "p1", "r3": "p0"}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Fatalf("assignments (-want +got):\n%s", diff)
	}
}

func TestAssignReplicasNoSwapThatCoLocatesAnother(t *testing.T) {
	// Swapping r2 and r3 would put r3 on p0's host instead: leave them.
	p0 := &Node{Name: "p0", ID: "p0", Index: 0, Host: "a", Flags: []string{"master"}}
	p1 := &Node{Name: "p1", ID: "p1", Index: 1, Host: "b", Flags: []string{"master"}}
	r2 := &Node{Name: "r2", ID: "r2", Index: 2, Host: "a", Flags: []string{"slave"}, Primary: "p0"}
	r3 := &Node{Name: "r3", ID: "r3", Index: 3, Host: "a", Flags: []string{"slave"}, Primary: "p1"}
	if got := AssignReplicas([]*Node{p0, p1, r2, r3}, []*Node{p0, p1}, 4, 1); len(got) != 0 {
		t.Fatalf("want no changes, got %v", names(got))
	}
}

func TestAssignReplicasMovesToFreeShard(t *testing.T) {
	// p1 has room: r2 leaves p0's host for it instead of swapping.
	p0 := &Node{Name: "p0", ID: "p0", Index: 0, Host: "a", Flags: []string{"master"}}
	p1 := &Node{Name: "p1", ID: "p1", Index: 1, Host: "b", Flags: []string{"master"}}
	r2 := &Node{Name: "r2", ID: "r2", Index: 2, Host: "a", Flags: []string{"slave"}, Primary: "p0"}
	r3 := &Node{Name: "r3", ID: "r3", Index: 3, Host: "c"}
	got := names(AssignReplicas([]*Node{p0, p1, r2, r3}, []*Node{p0, p1}, 4, 1))
	want := map[string]string{"r2": "p1", "r3": "p0"}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Fatalf("assignments (-want +got):\n%s", diff)
	}
}

func TestAssignReplicasPrefersAnotherZone(t *testing.T) {
	// n2's ordinal maps to p0, but p0 is in n2's zone and p1 is not.
	p0 := &Node{Name: "p0", ID: "p0", Index: 0, Host: "a", Zone: "z1", Flags: []string{"master"}}
	p1 := &Node{Name: "p1", ID: "p1", Index: 1, Host: "b", Zone: "z2", Flags: []string{"master"}}
	n2 := &Node{Name: "n2", ID: "n2", Index: 2, Host: "c", Zone: "z1"}
	n3 := &Node{Name: "n3", ID: "n3", Index: 3, Host: "d", Zone: "z2"}
	got := names(AssignReplicas([]*Node{p0, p1, n2, n3}, []*Node{p0, p1}, 4, 1))
	want := map[string]string{"n2": "p1", "n3": "p0"}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Fatalf("assignments (-want +got):\n%s", diff)
	}
}

func TestSeparation(t *testing.T) {
	a := &Node{Host: "a", Zone: "z1"}
	for _, tc := range []struct {
		b    *Node
		want int
	}{
		{&Node{Host: "a", Zone: "z1"}, 0},
		{&Node{Host: "b", Zone: "z1"}, 1},
		{&Node{Host: "b"}, 1},
		{&Node{}, 1},
		{&Node{Host: "b", Zone: "z2"}, 2},
	} {
		if got := separation(a, tc.b); got != tc.want {
			t.Errorf("separation(%+v, %+v) = %d, want %d", a, tc.b, got, tc.want)
		}
	}
}

func TestAssignReplicasSwapsSyncedReplicasOneAtATime(t *testing.T) {
	// Both replicas are synced: only the co-located one moves first, so p1
	// keeps r3 in sync while r2 catches up.
	p0 := &Node{Name: "p0", ID: "p0", Index: 0, Host: "a", Flags: []string{"master"}}
	p1 := &Node{Name: "p1", ID: "p1", Index: 1, Host: "b", Flags: []string{"master"}}
	r2 := &Node{Name: "r2", ID: "r2", Index: 2, Host: "a", Flags: []string{"slave"}, Primary: "p0", Synced: true}
	r3 := &Node{Name: "r3", ID: "r3", Index: 3, Host: "c", Flags: []string{"slave"}, Primary: "p1", Synced: true}
	nodes := []*Node{p0, p1, r2, r3}
	primaries := []*Node{p0, p1}
	got := names(AssignReplicas(nodes, primaries, 4, 1))
	if diff := cmp.Diff(map[string]string{"r2": "p1"}, got); diff != "" {
		t.Fatalf("step 1 (-want +got):\n%s", diff)
	}

	// r2 now replicates p1 but is still syncing: nothing else moves.
	r2.Primary, r2.Synced = "p1", false
	if got := AssignReplicas(nodes, primaries, 4, 1); len(got) != 0 {
		t.Fatalf("want no moves while r2 syncs, got %v", names(got))
	}

	// Once r2 is synced, r3 leaves the over-full shard for p0.
	r2.Synced = true
	got = names(AssignReplicas(nodes, primaries, 4, 1))
	if diff := cmp.Diff(map[string]string{"r3": "p0"}, got); diff != "" {
		t.Fatalf("step 2 (-want +got):\n%s", diff)
	}
}

func TestAssignReplicasSyncedMoveWaitsForOtherChanges(t *testing.T) {
	// n4 is a fresh node that must be attached; r2's placement move waits.
	p0 := &Node{Name: "p0", ID: "p0", Index: 0, Host: "a", Flags: []string{"master"}}
	p1 := &Node{Name: "p1", ID: "p1", Index: 1, Host: "b", Flags: []string{"master"}}
	r2 := &Node{Name: "r2", ID: "r2", Index: 2, Host: "a", Flags: []string{"slave"}, Primary: "p0", Synced: true}
	r3 := &Node{Name: "r3", ID: "r3", Index: 3, Host: "c", Flags: []string{"slave"}, Primary: "p1", Synced: true}
	n4 := &Node{Name: "n4", ID: "n4", Index: 4, Host: "d", Flags: []string{"master"}}
	got := names(AssignReplicas([]*Node{p0, p1, r2, r3, n4}, []*Node{p0, p1}, 6, 2))
	if diff := cmp.Diff(map[string]string{"n4": "p0"}, got); diff != "" {
		t.Fatalf("assignments (-want +got):\n%s", diff)
	}
}

func TestAssignReplicasSyncedMoveNeedsBetterSeparation(t *testing.T) {
	// r2 is synced and shares p0's host; p1 has room but is on that host
	// too. Moving would cost a resync for nothing.
	p0 := &Node{Name: "p0", ID: "p0", Index: 0, Host: "a", Flags: []string{"master"}}
	p1 := &Node{Name: "p1", ID: "p1", Index: 1, Host: "a", Flags: []string{"master"}}
	r2 := &Node{Name: "r2", ID: "r2", Index: 2, Host: "a", Flags: []string{"slave"}, Primary: "p0", Synced: true}
	if got := AssignReplicas([]*Node{p0, p1, r2}, []*Node{p0, p1}, 3, 1); len(got) != 0 {
		t.Fatalf("want no moves, got %v", names(got))
	}
}

func TestReadInfo(t *testing.T) {
	info := "txt:# Server\r\nvalkey_version:8.1.2\r\ntcp_port:6379\r\n# Replication\r\nrole:slave\r\nmaster_link_status:up\r\nmaster_sync_in_progress:0\r\nslave_repl_offset:42\r\n"
	n := &Node{}
	n.readInfo(info)
	if n.MajorVersion != 8 || n.ReplOffset != 42 || !n.Synced {
		t.Fatalf("got version %d offset %d synced %v", n.MajorVersion, n.ReplOffset, n.Synced)
	}
	syncing := &Node{}
	syncing.readInfo("role:slave\r\nmaster_link_status:up\r\nmaster_sync_in_progress:1\r\n")
	if syncing.Synced {
		t.Fatal("a replica that is still syncing reads as synced")
	}
}

// After every pod restarts at once the nodes know each other's IDs at their
// old addresses: the cluster is not converged until they are told the new ones.
func TestClusterConvergedStaleAddress(t *testing.T) {
	a := &Node{Name: "a", ID: "a", IP: "10.0.0.20", KnownIDs: map[string]bool{"a": true, "b": true},
		PeerAddrs: map[string]string{"b": "10.0.0.11"}}
	b := &Node{Name: "b", ID: "b", IP: "10.0.0.21", KnownIDs: map[string]bool{"a": true, "b": true},
		PeerAddrs: map[string]string{"a": "10.0.0.20"}}
	if !StaleAddress(a, b) || StaleAddress(b, a) {
		t.Fatalf("staleAddress: a→b %v, b→a %v", StaleAddress(a, b), StaleAddress(b, a))
	}
	if err := Converged([]*Node{a, b}, true); err == nil {
		t.Fatal("converged with a stale address")
	}
	// LoadBalancer access announces other addresses: not compared.
	if err := Converged([]*Node{a, b}, false); err != nil {
		t.Fatalf("LoadBalancer addresses compared: %v", err)
	}
	a.PeerAddrs["b"] = "10.0.0.21"
	if err := Converged([]*Node{a, b}, true); err != nil {
		t.Fatal(err)
	}
}

func TestFormatSlots(t *testing.T) {
	tests := []struct {
		in   []SlotRange
		want string
	}{
		{nil, ""},
		{[]SlotRange{{0, 5460}}, "0-5460"},
		{[]SlotRange{{7, 7}}, "7"},
		{[]SlotRange{{0, 100}, {200, 200}, {300, 400}}, "0-100,200,300-400"},
	}
	for _, tt := range tests {
		if got := FormatSlots(tt.in); got != tt.want {
			t.Errorf("FormatSlots(%v) = %q, want %q", tt.in, got, tt.want)
		}
	}
}

func TestParseInfo(t *testing.T) {
	f := ParseInfo("# Replication\r\nrole:slave\r\nmaster_link_status:up\r\nmaster_sync_in_progress:0\r\n")
	if f["role"] != "slave" || f["master_link_status"] != "up" || f["master_sync_in_progress"] != "0" {
		t.Fatalf("got %v", f)
	}
}

func TestHostOf(t *testing.T) {
	for addr, want := range map[string]string{
		"10.0.0.1:6379@16379":                     "",
		"10.0.0.1:6379@16379,cache-0.east.x":      "cache-0.east.x",
		"10.0.0.1:6379@16379,cache-0.east.x,a=b":  "cache-0.east.x",
		"10.0.0.1:6379@16379,,shard-id=abc":       "",
		"10.0.0.1:6379@16379,shard-id=abc":        "",
		"fd00::1:6379@16379,cache-1.west.x":       "cache-1.west.x",
		":0@0":                                    "",
		"10.0.0.1:6379@16379,cache-0.east.x,b=c,": "cache-0.east.x",
	} {
		if got := hostOf(addr); got != want {
			t.Errorf("hostOf(%q) = %q, want %q", addr, got, want)
		}
	}
}
