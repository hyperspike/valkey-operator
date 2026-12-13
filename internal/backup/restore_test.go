package backup

import "testing"

func TestShardOf(t *testing.T) {
	for _, c := range []struct {
		pod, node string
		shard     int
		ok        bool
	}{
		{"cache-2", "", 2, true},
		{"cache-3", "", 0, false},
		{"cache", "", 0, false},
		// PerNode: the pod's ordinal is always 0, its node index comes apart.
		{"cache-2-0", "2", 2, true},
		{"cache-1-0", "1", 1, true},
		{"cache-4-0", "4", 0, false},
		{"cache-1-0", "x", 0, false},
	} {
		shard, ok := ShardOf(c.pod, c.node, 3)
		if shard != c.shard || ok != c.ok {
			t.Errorf("ShardOf(%q, %q, 3) = %d, %v; want %d, %v", c.pod, c.node, shard, ok, c.shard, c.ok)
		}
	}
}
