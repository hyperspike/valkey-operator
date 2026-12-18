/*
Copyright 2024 Dan Molik.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package cluster

import (
	"slices"
	"sort"
)

// ReplicasToPromote picks, for each vanished primary, the live replica to
// take over its slots before its ID is forgotten. A pod whose data directory
// did not survive (an emptyDir, a lost volume) comes back with a new node ID;
// forgetting the old one first leaves its slots unowned, they are handed to
// the empty node, and the replica holding the data resyncs from it. Nothing
// is promoted once the live nodes own every slot: Valkey moves the other
// replicas of a taken-over primary to the new one itself.
func ReplicasToPromote(nodes []*Node, stale map[string]bool) []*Node {
	if len(stale) == 0 || CoversAllSlots(nodes) {
		return nil
	}
	// The replica that has processed the most of the old primary's stream
	// holds the most data; the ordinal only breaks ties. This is the order
	// Valkey's own replica election ranks replicas in.
	sorted := make([]*Node, len(nodes))
	copy(sorted, nodes)
	sort.Slice(sorted, func(i, j int) bool {
		if sorted[i].ReplOffset != sorted[j].ReplOffset {
			return sorted[i].ReplOffset > sorted[j].ReplOffset
		}
		return sorted[i].Index < sorted[j].Index
	})
	promoted := map[string]bool{}
	out := make([]*Node, 0)
	for _, n := range sorted {
		if n.IsPrimary() || !stale[n.Primary] || promoted[n.Primary] {
			continue
		}
		promoted[n.Primary] = true
		out = append(out, n)
	}
	return out
}

// survivorsOf returns the nodes that survive the desired StatefulSet size
// (index < keep), ordered by index.
func survivorsOf(nodes []*Node, keep int) []*Node {
	out := make([]*Node, 0, len(nodes))
	for _, n := range nodes {
		if n.Index < keep {
			out = append(out, n)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Index < out[j].Index })
	return out
}

// matchByOwnership gives each shard the free slot-owning primary that already
// owns most of its range.
func matchByOwnership(survivors, primaries []*Node, taken map[*Node]bool) {
	type candidate struct {
		n              *Node
		shard, overlap int
	}
	cands := make([]candidate, 0)
	for _, n := range survivors {
		if !n.IsPrimary() || len(n.Slots) == 0 {
			continue
		}
		for i := 0; i < len(primaries); i++ {
			if ov := overlap(n.Slots, ShardSlotRange(i, len(primaries))); ov > 0 {
				cands = append(cands, candidate{n, i, ov})
			}
		}
	}
	sort.SliceStable(cands, func(a, b int) bool {
		ca, cb := cands[a], cands[b]
		if ca.overlap != cb.overlap {
			return ca.overlap > cb.overlap
		}
		if ma, mb := ca.n.Index%len(primaries) == ca.shard, cb.n.Index%len(primaries) == cb.shard; ma != mb {
			return ma
		}
		if ca.n.Index != cb.n.Index {
			return ca.n.Index < cb.n.Index
		}
		return ca.shard < cb.shard
	})
	for _, c := range cands {
		if primaries[c.shard] == nil && !taken[c.n] {
			primaries[c.shard] = c.n
			taken[c.n] = true
		}
	}
}

// SelectPrimaries picks the primary of each of the desired shards among the
// nodes that survive the desired size (index < keep). Shards are matched to
// nodes by what they already own, not by pod ordinal, so a past failover or a
// shard-count change moves as little data as possible:
//
//  1. a slot-owning primary, by the most overlap with the shard's range;
//  2. a replica of a slot-owning primary that is about to be removed (in
//     failover): promoting it moves no data at all;
//  3. any other primary (a fresh node);
//  4. any other node, which the caller detaches from its primary.
//
// Ties prefer the node whose ordinal maps to the shard, then the lowest index.
func SelectPrimaries(nodes []*Node, shards, keep int) (primaries []*Node, failover map[*Node]bool) {
	primaries = make([]*Node, shards)
	failover = map[*Node]bool{}
	byID := map[string]*Node{}
	for _, n := range nodes {
		if n.ID != "" {
			byID[n.ID] = n
		}
	}
	survivors := survivorsOf(nodes, keep)
	taken := map[*Node]bool{}

	matchByOwnership(survivors, primaries, taken)

	// pick fills shard i with the first eligible free survivor, preferring
	// the node whose ordinal maps to the shard.
	pick := func(i int, ok func(*Node) bool) *Node {
		for _, pass := range []bool{true, false} {
			for _, n := range survivors {
				if taken[n] || (pass && n.Index%shards != i) || !ok(n) {
					continue
				}
				primaries[i] = n
				taken[n] = true
				return n
			}
		}
		return nil
	}

	replaced := map[*Node]bool{}
	for i := range primaries {
		if primaries[i] != nil {
			continue
		}
		if n := pick(i, func(n *Node) bool {
			p := byID[n.Primary]
			return !n.IsPrimary() && p != nil && p.Index >= keep && len(p.Slots) > 0 && !replaced[p]
		}); n != nil {
			replaced[byID[n.Primary]] = true
			failover[n] = true
		}
	}
	for i := range primaries {
		if primaries[i] == nil {
			pick(i, (*Node).IsPrimary)
		}
	}
	chosen := func(id string) bool {
		for _, p := range primaries {
			if p != nil && p.ID == id {
				return true
			}
		}
		return false
	}
	for i := range primaries {
		if primaries[i] == nil {
			// Prefer a node that is not the replica of a chosen primary.
			if pick(i, func(n *Node) bool { return !chosen(n.Primary) }) == nil {
				pick(i, func(*Node) bool { return true })
			}
		}
	}
	return primaries, failover
}

// AssignReplicas decides which primary each remaining surviving node should
// replicate. An existing replica keeps its primary while the shard has room
// and the two don't share a host: losing that host would lose the shard.
// Every other node goes to a shard with room, preferring the primary it is
// furthest from (another zone, then another host), then the one it already
// replicates, then the shard its ordinal maps to. When the only shard with
// room has its primary on the node's own host, the node swaps places with a
// replica of another shard if that separates both pairs. It returns only the
// nodes that must be told to replicate a new primary.
//
// Re-pointing a synced replica of a chosen primary drops it into a full
// resync, leaving its shard one replica short until it catches up, so such
// moves are throttled by limitRelocations.
func AssignReplicas(nodes, primaries []*Node, keep, replicas int) map[*Node]*Node {
	shardOf := map[string]int{}
	isChosen := map[*Node]bool{}
	for i, p := range primaries {
		shardOf[p.ID] = i
		isChosen[p] = true
	}
	count := make([]int, len(primaries))
	shard := map[*Node]int{}
	placed := make([]*Node, 0)
	rest := make([]*Node, 0)
	for _, n := range survivorsOf(nodes, keep) {
		if isChosen[n] {
			continue
		}
		if j, ok := shardOf[n.Primary]; ok && !n.IsPrimary() && count[j] < replicas && separation(n, primaries[j]) > 0 {
			count[j]++
			shard[n] = j
			placed = append(placed, n)
			continue
		}
		rest = append(rest, n)
	}
	for _, n := range rest {
		j := pickShard(n, primaries, count, replicas)
		if j < 0 {
			continue
		}
		count[j]++
		if separation(n, primaries[j]) == 0 {
			if m := swapPartner(n, j, primaries, shard, placed); m != nil {
				shard[n], shard[m] = shard[m], j
				placed = append(placed, n)
				continue
			}
		}
		shard[n] = j
		placed = append(placed, n)
	}
	out := map[*Node]*Node{}
	for n, j := range shard {
		if n.IsPrimary() || n.Primary != primaries[j].ID {
			out[n] = primaries[j]
		}
	}
	return limitRelocations(out, survivorsOf(nodes, keep), primaries, shardOf, replicas)
}

// limitRelocations throttles moves of synced replicas between chosen
// primaries. Each such move costs a full resync, so:
//
//   - a move must separate the replica from its primary strictly better than
//     today, unless it leaves a shard with more replicas than wanted;
//   - it waits until every other change is done and every replica is synced;
//   - only one happens per reconcile, preferring one whose shard keeps another
//     synced replica, then one whose replica shares its primary's host.
//
// A swap of two shards' replicas therefore happens in two steps, and at no
// point do two shards lose their synced replica at once.
func limitRelocations(out map[*Node]*Node, survivors, primaries []*Node, shardOf map[string]int, replicas int) map[*Node]*Node {
	attached := make([]int, len(primaries))
	for _, n := range survivors {
		if j, ok := shardOf[n.Primary]; ok && !n.IsPrimary() {
			attached[j]++
		}
	}
	relocations := make([]*Node, 0)
	targets := map[*Node]*Node{}
	for n, p := range out {
		j, ok := shardOf[n.Primary]
		if n.IsPrimary() || !n.Synced || !ok {
			continue
		}
		delete(out, n)
		if separation(n, p) > separation(n, primaries[j]) || attached[j] > replicas {
			relocations = append(relocations, n)
			targets[n] = p
		}
	}
	if len(relocations) == 0 || len(out) > 0 {
		return out
	}
	for _, n := range survivors {
		if _, ok := shardOf[n.Primary]; ok && !n.IsPrimary() && !n.Synced {
			return out
		}
	}
	keepsPeer := func(n *Node) bool {
		for _, m := range survivors {
			if m != n && m.Synced && m.Primary == n.Primary && !slices.Contains(relocations, m) {
				return true
			}
		}
		return false
	}
	coLocated := func(n *Node) bool {
		return separation(n, primaries[shardOf[n.Primary]]) == 0
	}
	sort.Slice(relocations, func(a, b int) bool {
		ra, rb := relocations[a], relocations[b]
		if ka, kb := keepsPeer(ra), keepsPeer(rb); ka != kb {
			return ka
		}
		if ca, cb := coLocated(ra), coLocated(rb); ca != cb {
			return ca
		}
		return ra.Index < rb.Index
	})
	n := relocations[0]
	return map[*Node]*Node{n: targets[n]}
}

// swapPartner finds a placed replica of another shard that could take n's
// place in shard j while n takes its place, with neither ending up on its
// primary's host. It prefers the swap that separates the pairs the most.
func swapPartner(n *Node, j int, primaries []*Node, shard map[*Node]int, placed []*Node) *Node {
	var best *Node
	bestScore := 0
	for _, m := range placed {
		k := shard[m]
		if k == j {
			continue
		}
		a, b := separation(n, primaries[k]), separation(m, primaries[j])
		if a == 0 || b == 0 {
			continue
		}
		if a+b > bestScore {
			best, bestScore = m, a+b
		}
	}
	return best
}

// pickShard returns the shard with room that n should replicate, or -1.
func pickShard(n *Node, primaries []*Node, count []int, replicas int) int {
	best, bestScore := -1, -1
	for k, p := range primaries {
		if count[k] >= replicas {
			continue
		}
		score := separation(n, p) * 4
		if !n.IsPrimary() && n.Primary == p.ID {
			score += 2
		}
		if k == n.Index%len(primaries) {
			score++
		}
		if score > bestScore {
			best, bestScore = k, score
		}
	}
	return best
}

// Converged reports whether every node knows every other node. Slot
// migration commands reference node IDs, which fail until gossip has spread.
func Converged(nodes []*Node, checkAddrs bool) error {
	for _, n := range nodes {
		for _, peer := range nodes {
			if n == peer || peer.ID == "" {
				continue
			}
			if !n.KnownIDs[peer.ID] {
				return NotReadyf("node %s does not know %s yet", n.Name, peer.Name)
			}
			if checkAddrs && StaleAddress(n, peer) {
				return NotReadyf("node %s still lists %s at its old address %s", n.Name, peer.Name, n.PeerAddrs[peer.ID])
			}
		}
	}
	return nil
}

// SpreadPrimaries picks a replica to promote so that the shards' primaries
// are spread more evenly over the Kubernetes nodes (hosts) and zones, or nil
// when no promotion would. Losing a host or a zone then fails over as few
// shards at once as it can, and the write load is shared.
//
// How crowded the primaries are is the sum, over the zones and over the
// hosts, of the square of how many primaries each has: zones first, when
// every node's zone is known, then hosts. A promotion moves one primary from
// its host to its replica's; only one that makes that strictly smaller is
// picked, the one that makes it smallest, so the primaries settle and never
// swap back and forth. The replica must be fully synced, and survive the
// desired size (index < keep), not be held back (held, by name: a promotion
// of it that failed lately), and no other replica of the shard may run on its
// host, which would then share it with its primary. The primary must answer,
// and not be loading or going away: a plain CLUSTER FAILOVER needs its help.
//
// Nothing is picked while some nodes' zones are known and others' are not (a
// Kubernetes node not labelled yet, or one whose labels could not be read):
// ranking by hosts alone then could undo a move made on zones, and the next
// pass, zones known again, undo that.
func SpreadPrimaries(nodes, primaries []*Node, keep int, held map[string]bool) *Node {
	survivors := survivorsOf(nodes, keep)
	known := 0
	for _, n := range survivors {
		if n.Host == "" {
			return nil
		}
		if n.Zone != "" {
			known++
		}
	}
	if known != 0 && known != len(survivors) {
		return nil
	}
	zones := known != 0
	hostCount := map[string]int{}
	zoneCount := map[string]int{}
	for _, p := range primaries {
		if p == nil {
			return nil
		}
		hostCount[p.Host]++
		if zones {
			zoneCount[p.Zone]++
		}
	}
	// The change in a sum of squares when one moves from a to b.
	delta := func(count map[string]int, a, b string) int {
		if a == b {
			return 0
		}
		return 2*(count[b]-count[a]) + 2
	}
	var best *Node
	bestZone, bestHost := 0, 0
	for _, p := range primaries {
		// A plain CLUSTER FAILOVER needs the primary's help: one that
		// doesn't answer, loads or is going away would leave it hanging,
		// and hold a healthy replica back for nothing.
		if !p.Connected || p.Terminating || p.Loading {
			continue
		}
		for _, r := range survivors {
			if !promotable(p, r, survivors, held) {
				continue
			}
			dz, dh := 0, delta(hostCount, p.Host, r.Host)
			if zones {
				dz = delta(zoneCount, p.Zone, r.Zone)
			}
			if dz > 0 || dz == 0 && dh >= 0 {
				continue
			}
			if best == nil || dz < bestZone || dz == bestZone && dh < bestHost {
				best, bestZone, bestHost = r, dz, dh
			}
		}
	}
	return best
}

// promotable reports whether SpreadPrimaries may promote r in place of p: a
// fully synced replica of p, not held back, and with no other replica of the
// shard on its host, which would then share it with its new primary.
func promotable(p, r *Node, survivors []*Node, held map[string]bool) bool {
	if p.ID == "" || r.Primary != p.ID || !r.Connected || r.Terminating || r.Loading || !r.Synced || held[r.Name] {
		return false
	}
	return !slices.ContainsFunc(survivors, func(o *Node) bool {
		return o != r && o.Primary == p.ID && o.Host == r.Host
	})
}
