package cluster

import "testing"

// spreadCluster builds three shards with one replica each. hosts and zones
// give each node's, primaries first (p0, p1, p2), then their replicas (r0 of
// p0, ...).
func spreadCluster(hosts, zones []string) (nodes, primaries []*Node) {
	for i := range 3 {
		p := &Node{Name: "p" + string(rune('0'+i)), ID: "p" + string(rune('0'+i)), Index: i,
			Flags: []string{"master"}, Slots: []SlotRange{ShardSlotRange(i, 3)}, Connected: true}
		nodes = append(nodes, p)
		primaries = append(primaries, p)
	}
	for i := range 3 {
		nodes = append(nodes, &Node{Name: "r" + string(rune('0'+i)), ID: "r" + string(rune('0'+i)), Index: 3 + i,
			Flags: []string{"slave"}, Primary: primaries[i].ID, Connected: true, Synced: true})
	}
	for i, n := range nodes {
		n.Host = hosts[i]
		if zones != nil {
			n.Zone = zones[i]
		}
	}
	return nodes, primaries
}

func name(n *Node) string {
	if n == nil {
		return "<nil>"
	}
	return n.Name
}

func TestSpreadPrimaries(t *testing.T) {
	cases := []struct {
		name         string
		hosts, zones []string
		prepare      func(nodes []*Node)
		held         map[string]bool
		want         string
	}{
		{
			name:  "already one primary per host",
			hosts: []string{"a", "b", "c", "b", "c", "a"},
			want:  "<nil>",
		},
		{
			name: "two primaries on one host: the first shard's replica takes over",
			// p0 and p1 on a; r0 on b, r1 on c.
			hosts: []string{"a", "a", "c", "b", "c", "a"},
			want:  "r0",
		},
		{
			name:  "every primary on one host: one at a time",
			hosts: []string{"a", "a", "a", "b", "c", "b"},
			want:  "r0",
		},
		{
			name:    "a replica that isn't synced isn't promoted",
			hosts:   []string{"a", "a", "c", "b", "c", "a"},
			prepare: func(n []*Node) { n[3].Synced = false },
			// r1 would only move p1 to c, next to p2: no better.
			want: "<nil>",
		},
		{
			name:    "a primary that doesn't answer isn't failed over",
			hosts:   []string{"a", "a", "c", "b", "c", "a"},
			prepare: func(n []*Node) { n[0].Connected = false },
			// r1 would only move p1 to c, next to p2: no better.
			want: "<nil>",
		},
		{
			name:    "a primary whose pod is going away isn't failed over",
			hosts:   []string{"a", "a", "c", "b", "c", "a"},
			prepare: func(n []*Node) { n[0].Terminating = true },
			want:    "<nil>",
		},
		{
			name:    "a replica beyond the desired size isn't promoted",
			hosts:   []string{"a", "a", "c", "b", "c", "a"},
			prepare: func(n []*Node) { n[3].Index = 9 },
			want:    "<nil>",
		},
		{
			name:  "a move that gains nothing is not made",
			hosts: []string{"a", "a", "b", "b", "a", "a"},
			// r0 on b: a 2→1, b 1→2. Same crowding.
			want: "<nil>",
		},
		{
			name:  "unknown hosts: nothing",
			hosts: []string{"a", "a", "c", "", "c", "a"},
			want:  "<nil>",
		},
		{
			name: "zones before hosts",
			// Every primary on its own host, but p0 and p1 in zone x. r1 is in
			// zone y; r0 is in zone x on its own host.
			hosts: []string{"a", "b", "c", "d", "e", "f"},
			zones: []string{"x", "x", "y", "x", "z", "y"},
			want:  "r1",
		},
		{
			name: "some zones unknown: nothing, not hosts alone",
			// As "zones before hosts", but r1's node has no zone yet.
			hosts: []string{"a", "a", "c", "d", "e", "f"},
			zones: []string{"x", "x", "y", "x", "", "y"},
			want:  "<nil>",
		},
		{
			name:  "a held replica isn't promoted; another is",
			hosts: []string{"a", "a", "a", "b", "c", "b"},
			held:  map[string]bool{"r0": true},
			want:  "r1",
		},
		{
			name:  "a replica that would share its host with another of the shard's replicas",
			hosts: []string{"a", "a", "c", "b", "c", "a"},
			// A second replica of p0 on b, next to r0.
			prepare: func(n []*Node) {
				n[5].Primary, n[5].Host = "p0", "b"
			},
			want: "<nil>",
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			nodes, primaries := spreadCluster(c.hosts, c.zones)
			if c.prepare != nil {
				c.prepare(nodes)
			}
			if got := name(SpreadPrimaries(nodes, primaries, len(nodes), c.held)); got != c.want {
				t.Errorf("SpreadPrimaries = %s, want %s", got, c.want)
			}
		})
	}
}

// TestSpreadPrimariesSettles promotes until nothing is picked, as the
// controller does one failover at a time, and checks the primaries end up
// spread and it took no more than it had to.
func TestSpreadPrimariesSettles(t *testing.T) {
	nodes, primaries := spreadCluster([]string{"a", "a", "a", "b", "c", "b"}, nil)
	for step := 0; ; step++ {
		if step > 3 {
			t.Fatal("did not settle")
		}
		r := SpreadPrimaries(nodes, primaries, len(nodes), nil)
		if r == nil {
			break
		}
		// CLUSTER FAILOVER: r becomes its shard's primary, the old one its
		// replica.
		for i, p := range primaries {
			if p.ID == r.Primary {
				p.Flags, p.Primary, p.Synced = []string{"slave"}, r.ID, true
				r.Flags, r.Primary = []string{"master"}, ""
				primaries[i] = r
			}
		}
	}
	hosts := map[string]int{}
	for _, p := range primaries {
		hosts[p.Host]++
	}
	if len(hosts) != 3 {
		t.Errorf("primaries by host = %v, want one on each of a, b and c", hosts)
	}
}
