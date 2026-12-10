package controller

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	valkeyClient "github.com/valkey-io/valkey-go"
	corev1 "k8s.io/api/core/v1"
	"sigs.k8s.io/controller-runtime/pkg/log"

	hyperv1 "hyperspike.io/valkey-operator/api/v1"
)

const (
	// clusterSlots is the number of hash slots in a Valkey cluster.
	clusterSlots = 16384
	// atomicMigrationMajor is the first Valkey major version with
	// CLUSTER MIGRATESLOTS (atomic slot migration).
	atomicMigrationMajor = 9
	// atomicMigrationWait bounds how long one reconcile waits for an atomic
	// migration. The job keeps running server side; the next reconcile picks it up.
	atomicMigrationWait = 15 * time.Second
	// legacyMigrationBudget bounds how long one reconcile spends moving keys
	// with the classic protocol, so a large reshard does not hold a worker.
	// The slots stay MIGRATING/IMPORTING and the next reconcile resumes them.
	legacyMigrationBudget = 30 * time.Second
	// legacyBatchSize is how many slots the classic protocol moves per pipelined round.
	legacyBatchSize = 256
	// migrateKeysPerCall bounds the number of keys fetched and moved per MIGRATE.
	migrateKeysPerCall = 100
	// migrateTimeoutMs is the per-MIGRATE IO timeout handed to the source node.
	migrateTimeoutMs = 10000
)

// errClusterNotReady signals a transient state (pods starting, gossip not yet
// converged, a migration or failover in flight). Callers requeue rather than fail.
var errClusterNotReady = errors.New("valkey cluster not ready")

func notReadyf(format string, args ...any) error {
	return fmt.Errorf("%w: %s", errClusterNotReady, fmt.Sprintf(format, args...))
}

// slotRange is an inclusive range of hash slots.
type slotRange struct {
	start, end int
}

// shardSlotRange returns the slots owned by shard i out of n shards. Shards
// own equal, contiguous ranges.
func shardSlotRange(i, n int) slotRange {
	return slotRange{start: i * clusterSlots / n, end: (i+1)*clusterSlots/n - 1}
}

// parseSlotFields parses the slot fields of a CLUSTER NODES line (fields 8 and
// onward), e.g. "0-5460", "5461", or "[93->-<id>]". Migration markers in
// brackets are not ownership and are skipped.
func parseSlotFields(fields []string) []slotRange {
	ranges := make([]slotRange, 0, len(fields))
	for _, f := range fields {
		f = strings.TrimSpace(f)
		if f == "" || strings.HasPrefix(f, "[") {
			continue
		}
		start, end, found := strings.Cut(f, "-")
		s, err := strconv.Atoi(start)
		if err != nil {
			continue
		}
		e := s
		if found {
			if e, err = strconv.Atoi(end); err != nil {
				continue
			}
		}
		if s < 0 || e >= clusterSlots || e < s {
			continue
		}
		ranges = append(ranges, slotRange{start: s, end: e})
	}
	return ranges
}

// parseMajorVersion extracts the major version from "valkey_version:9.2.1".
func parseMajorVersion(v string) int {
	major, _, _ := strings.Cut(strings.TrimSpace(v), ".")
	n, err := strconv.Atoi(major)
	if err != nil {
		return 0
	}
	return n
}

// compactSlots turns a sorted list of slots into contiguous ranges.
func compactSlots(slots []int) []slotRange {
	ranges := make([]slotRange, 0)
	for _, s := range slots {
		if n := len(ranges); n > 0 && ranges[n-1].end == s-1 {
			ranges[n-1].end = s
			continue
		}
		ranges = append(ranges, slotRange{start: s, end: s})
	}
	return ranges
}

// ownsAll reports whether ranges are fully covered by owned.
func ownsAll(owned, ranges []slotRange) bool {
	var have [clusterSlots]bool
	for _, r := range owned {
		for s := r.start; s <= r.end; s++ {
			have[s] = true
		}
	}
	for _, r := range ranges {
		for s := r.start; s <= r.end; s++ {
			if !have[s] {
				return false
			}
		}
	}
	return true
}

// overlap counts the slots of ranges that fall inside r.
func overlap(ranges []slotRange, r slotRange) int {
	n := 0
	for _, x := range ranges {
		if lo, hi := max(x.start, r.start), min(x.end, r.end); hi >= lo {
			n += hi - lo + 1
		}
	}
	return n
}

// coversAllSlots reports whether every hash slot is claimed by one of nodes
// in its own view.
func coversAllSlots(nodes []*valkeyNode) bool {
	owned := make([]slotRange, 0)
	for _, n := range nodes {
		owned = append(owned, n.slots...)
	}
	return ownsAll(owned, []slotRange{{0, clusterSlots - 1}})
}

// replicasToPromote picks, for each vanished primary, the live replica to
// take over its slots before its ID is forgotten. A pod whose data directory
// did not survive (an emptyDir, a lost volume) comes back with a new node ID;
// forgetting the old one first leaves its slots unowned, they are handed to
// the empty node, and the replica holding the data resyncs from it. Nothing
// is promoted once the live nodes own every slot: Valkey moves the other
// replicas of a taken-over primary to the new one itself.
func replicasToPromote(nodes []*valkeyNode, stale map[string]bool) []*valkeyNode {
	if len(stale) == 0 || coversAllSlots(nodes) {
		return nil
	}
	// The replica that has processed the most of the old primary's stream
	// holds the most data; the ordinal only breaks ties. This is the order
	// Valkey's own replica election ranks replicas in.
	sorted := make([]*valkeyNode, len(nodes))
	copy(sorted, nodes)
	sort.Slice(sorted, func(i, j int) bool {
		if sorted[i].replOffset != sorted[j].replOffset {
			return sorted[i].replOffset > sorted[j].replOffset
		}
		return sorted[i].index < sorted[j].index
	})
	promoted := map[string]bool{}
	out := make([]*valkeyNode, 0)
	for _, n := range sorted {
		if n.isPrimary() || !stale[n.primary] || promoted[n.primary] {
			continue
		}
		promoted[n.primary] = true
		out = append(out, n)
	}
	return out
}

// nodeRole returns the replication role a node reports for itself
// ("master" or "slave"), which is current even while gossip is not.
func nodeRole(ctx context.Context, n *valkeyNode) (string, error) {
	vals, err := n.client.Do(ctx, n.client.B().Role().Build()).ToArray()
	if err != nil {
		return "", err
	}
	if len(vals) == 0 {
		return "", fmt.Errorf("empty ROLE reply from %s", n.name)
	}
	return vals[0].ToString()
}

// survivorsOf returns the nodes that survive the desired StatefulSet size
// (index < keep), ordered by index.
func survivorsOf(nodes []*valkeyNode, keep int) []*valkeyNode {
	out := make([]*valkeyNode, 0, len(nodes))
	for _, n := range nodes {
		if n.index < keep {
			out = append(out, n)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].index < out[j].index })
	return out
}

// matchByOwnership gives each shard the free slot-owning primary that already
// owns most of its range.
func matchByOwnership(survivors, primaries []*valkeyNode, taken map[*valkeyNode]bool) {
	type candidate struct {
		n              *valkeyNode
		shard, overlap int
	}
	cands := make([]candidate, 0)
	for _, n := range survivors {
		if !n.isPrimary() || len(n.slots) == 0 {
			continue
		}
		for i := 0; i < len(primaries); i++ {
			if ov := overlap(n.slots, shardSlotRange(i, len(primaries))); ov > 0 {
				cands = append(cands, candidate{n, i, ov})
			}
		}
	}
	sort.SliceStable(cands, func(a, b int) bool {
		ca, cb := cands[a], cands[b]
		if ca.overlap != cb.overlap {
			return ca.overlap > cb.overlap
		}
		if ma, mb := ca.n.index%len(primaries) == ca.shard, cb.n.index%len(primaries) == cb.shard; ma != mb {
			return ma
		}
		if ca.n.index != cb.n.index {
			return ca.n.index < cb.n.index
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

// selectPrimaries picks the primary of each of the desired shards among the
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
func selectPrimaries(nodes []*valkeyNode, shards, keep int) (primaries []*valkeyNode, failover map[*valkeyNode]bool) {
	primaries = make([]*valkeyNode, shards)
	failover = map[*valkeyNode]bool{}
	byID := map[string]*valkeyNode{}
	for _, n := range nodes {
		if n.id != "" {
			byID[n.id] = n
		}
	}
	survivors := survivorsOf(nodes, keep)
	taken := map[*valkeyNode]bool{}

	matchByOwnership(survivors, primaries, taken)

	// pick fills shard i with the first eligible free survivor, preferring
	// the node whose ordinal maps to the shard.
	pick := func(i int, ok func(*valkeyNode) bool) *valkeyNode {
		for _, pass := range []bool{true, false} {
			for _, n := range survivors {
				if taken[n] || (pass && n.index%shards != i) || !ok(n) {
					continue
				}
				primaries[i] = n
				taken[n] = true
				return n
			}
		}
		return nil
	}

	replaced := map[*valkeyNode]bool{}
	for i := range primaries {
		if primaries[i] != nil {
			continue
		}
		if n := pick(i, func(n *valkeyNode) bool {
			p := byID[n.primary]
			return !n.isPrimary() && p != nil && p.index >= keep && len(p.slots) > 0 && !replaced[p]
		}); n != nil {
			replaced[byID[n.primary]] = true
			failover[n] = true
		}
	}
	for i := range primaries {
		if primaries[i] == nil {
			pick(i, (*valkeyNode).isPrimary)
		}
	}
	chosen := func(id string) bool {
		for _, p := range primaries {
			if p != nil && p.id == id {
				return true
			}
		}
		return false
	}
	for i := range primaries {
		if primaries[i] == nil {
			// Prefer a node that is not the replica of a chosen primary.
			if pick(i, func(n *valkeyNode) bool { return !chosen(n.primary) }) == nil {
				pick(i, func(*valkeyNode) bool { return true })
			}
		}
	}
	return primaries, failover
}

// assignReplicas decides which primary each remaining surviving node should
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
func assignReplicas(nodes, primaries []*valkeyNode, keep, replicas int) map[*valkeyNode]*valkeyNode {
	shardOf := map[string]int{}
	isChosen := map[*valkeyNode]bool{}
	for i, p := range primaries {
		shardOf[p.id] = i
		isChosen[p] = true
	}
	count := make([]int, len(primaries))
	shard := map[*valkeyNode]int{}
	placed := make([]*valkeyNode, 0)
	rest := make([]*valkeyNode, 0)
	for _, n := range survivorsOf(nodes, keep) {
		if isChosen[n] {
			continue
		}
		if j, ok := shardOf[n.primary]; ok && !n.isPrimary() && count[j] < replicas && separation(n, primaries[j]) > 0 {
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
	out := map[*valkeyNode]*valkeyNode{}
	for n, j := range shard {
		if n.isPrimary() || n.primary != primaries[j].id {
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
func limitRelocations(out map[*valkeyNode]*valkeyNode, survivors, primaries []*valkeyNode, shardOf map[string]int, replicas int) map[*valkeyNode]*valkeyNode {
	attached := make([]int, len(primaries))
	for _, n := range survivors {
		if j, ok := shardOf[n.primary]; ok && !n.isPrimary() {
			attached[j]++
		}
	}
	relocations := make([]*valkeyNode, 0)
	targets := map[*valkeyNode]*valkeyNode{}
	for n, p := range out {
		j, ok := shardOf[n.primary]
		if n.isPrimary() || !n.synced || !ok {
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
		if _, ok := shardOf[n.primary]; ok && !n.isPrimary() && !n.synced {
			return out
		}
	}
	keepsPeer := func(n *valkeyNode) bool {
		for _, m := range survivors {
			if m != n && m.synced && m.primary == n.primary && !slices.Contains(relocations, m) {
				return true
			}
		}
		return false
	}
	coLocated := func(n *valkeyNode) bool {
		return separation(n, primaries[shardOf[n.primary]]) == 0
	}
	sort.Slice(relocations, func(a, b int) bool {
		ra, rb := relocations[a], relocations[b]
		if ka, kb := keepsPeer(ra), keepsPeer(rb); ka != kb {
			return ka
		}
		if ca, cb := coLocated(ra), coLocated(rb); ca != cb {
			return ca
		}
		return ra.index < rb.index
	})
	n := relocations[0]
	return map[*valkeyNode]*valkeyNode{n: targets[n]}
}

// swapPartner finds a placed replica of another shard that could take n's
// place in shard j while n takes its place, with neither ending up on its
// primary's host. It prefers the swap that separates the pairs the most.
func swapPartner(n *valkeyNode, j int, primaries []*valkeyNode, shard map[*valkeyNode]int, placed []*valkeyNode) *valkeyNode {
	var best *valkeyNode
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
func pickShard(n *valkeyNode, primaries []*valkeyNode, count []int, replicas int) int {
	best, bestScore := -1, -1
	for k, p := range primaries {
		if count[k] >= replicas {
			continue
		}
		score := separation(n, p) * 4
		if !n.isPrimary() && n.primary == p.id {
			score += 2
		}
		if k == n.index%len(primaries) {
			score++
		}
		if score > bestScore {
			best, bestScore = k, score
		}
	}
	return best
}

// slotMove is a set of slots to migrate from src to dst.
type slotMove struct {
	src, dst *valkeyNode
	slots    []int
}

// reshardPlan describes how to get from the current slot ownership to the
// desired one: unowned slots are added, owned slots are migrated with their keys.
type reshardPlan struct {
	adds  map[*valkeyNode][]slotRange
	moves []slotMove
}

func (p reshardPlan) empty() bool {
	return len(p.adds) == 0 && len(p.moves) == 0
}

// planReshard computes the work needed so that primaries[i] owns exactly
// shardSlotRange(i, len(primaries)). nodes is every reachable node; only the
// slots a node claims in its own view ("myself") count as ownership.
func planReshard(nodes []*valkeyNode, primaries []*valkeyNode) (reshardPlan, error) {
	plan := reshardPlan{adds: map[*valkeyNode][]slotRange{}}
	if len(primaries) == 0 {
		return plan, fmt.Errorf("no primaries to plan for")
	}

	var claims [clusterSlots][]*valkeyNode
	for _, n := range nodes {
		for _, r := range n.slots {
			for s := r.start; s <= r.end; s++ {
				claims[s] = append(claims[s], n)
			}
		}
	}

	desired := make([]*valkeyNode, clusterSlots)
	for i, p := range primaries {
		if p == nil {
			return plan, fmt.Errorf("shard %d has no primary", i)
		}
		r := shardSlotRange(i, len(primaries))
		for s := r.start; s <= r.end; s++ {
			desired[s] = p
		}
	}

	adds := map[*valkeyNode][]int{}
	type pair struct{ src, dst *valkeyNode }
	moves := map[pair][]int{}
	order := make([]pair, 0)
	for s := 0; s < clusterSlots; s++ {
		want := desired[s]
		if len(claims[s]) == 0 {
			adds[want] = append(adds[want], s)
			continue
		}
		// Several nodes claiming a slot is either an interrupted handoff to
		// want (finished below without copying keys, since want claims it) or
		// a split view, e.g. a former primary that has not yet learned it lost
		// a failover. Copying from a stale claimant would overwrite newer
		// values, so wait for gossip unless want is one of the claimants.
		if len(claims[s]) > 1 && !slices.Contains(claims[s], want) {
			names := make([]string, 0, len(claims[s]))
			for _, n := range claims[s] {
				names = append(names, n.name)
			}
			return plan, notReadyf("slot %d is claimed by %v", s, names)
		}
		for _, owner := range claims[s] {
			if owner == want {
				continue
			}
			k := pair{owner, want}
			if _, ok := moves[k]; !ok {
				order = append(order, k)
			}
			moves[k] = append(moves[k], s)
		}
	}
	for n, slots := range adds {
		plan.adds[n] = compactSlots(slots)
	}
	for _, k := range order {
		plan.moves = append(plan.moves, slotMove{src: k.src, dst: k.dst, slots: moves[k]})
	}
	plan.moves = orderMoves(plan.moves)
	return plan, nil
}

// orderMoves sorts moves so that every move into a node runs before any move
// out of it. Valkey demotes a primary to a replica as soon as it gives away
// its last slot; receiving first means a node that keeps a range never hits
// zero slots mid-reshard. Moves in a cycle keep their original order.
func orderMoves(moves []slotMove) []slotMove {
	done := make([]bool, len(moves))
	out := make([]slotMove, 0, len(moves))
	for len(out) < len(moves) {
		progressed := false
		for i, m := range moves {
			if done[i] {
				continue
			}
			ready := true
			for j, in := range moves {
				if !done[j] && j != i && in.dst == m.src {
					ready = false
					break
				}
			}
			if ready {
				done[i] = true
				out = append(out, m)
				progressed = true
			}
		}
		if !progressed {
			// Cycle: take the first remaining move to break it.
			for i, m := range moves {
				if !done[i] {
					done[i] = true
					out = append(out, m)
					break
				}
			}
		}
	}
	return out
}

// clusterConverged reports whether every node knows every other node. Slot
// migration commands reference node IDs, which fail until gossip has spread.
func clusterConverged(nodes []*valkeyNode, checkAddrs bool) error {
	for _, n := range nodes {
		for _, peer := range nodes {
			if n == peer || peer.id == "" {
				continue
			}
			if !n.knownIDs[peer.id] {
				return notReadyf("node %s does not know %s yet", n.name, peer.name)
			}
			if checkAddrs && staleAddress(n, peer) {
				return notReadyf("node %s still lists %s at its old address %s", n.name, peer.name, n.peerAddrs[peer.id])
			}
		}
	}
	return nil
}

// applyReshard executes a plan. Both migration paths are safe to re-run after
// an interruption: the next plan is computed from what each node actually owns.
func (r *ValkeyReconciler) applyReshard(ctx context.Context, valkey *hyperv1.Valkey, plan reshardPlan, primaries []*valkeyNode) error {
	logger := log.FromContext(ctx)

	for n, ranges := range plan.adds {
		for _, rg := range ranges {
			if err := n.client.Do(ctx, n.client.B().ClusterAddslotsrange().StartSlotEndSlot().
				StartSlotEndSlot(int64(rg.start), int64(rg.end)).Build()).Error(); err != nil {
				// Another node still maps the slot to a peer no pod claims;
				// the stale peer is forgotten before planning, so wait for that.
				if strings.Contains(err.Error(), "busy") {
					return notReadyf("slots %d-%d on %s are still mapped to another node: %v", rg.start, rg.end, n.name, err)
				}
				return fmt.Errorf("adding slots %d-%d to %s: %w", rg.start, rg.end, n.name, err)
			}
		}
		logger.Info("assigned unowned slots", "node", n.name, "ranges", len(ranges))
	}
	if len(plan.moves) == 0 {
		return nil
	}

	password := ""
	if !valkey.Spec.AnonymousAuth {
		var err error
		if password, err = r.clusterPassword(ctx, valkey); err != nil {
			return err
		}
	}

	deadline := time.Now().Add(legacyMigrationBudget)
	for _, mv := range plan.moves {
		// A slot dst already claims was handed over by an interrupted earlier
		// run: its keys are on dst, and both IMPORTING and MIGRATESLOTS refuse
		// a slot the target owns, so only finish the handoff for those.
		finish, todo := splitOwned(mv.dst, mv.slots)
		if len(finish) > 0 {
			logger.Info("finishing slot handoff", "from", mv.src.name, "to", mv.dst.name, "slots", len(finish))
			if err := setSlotOwner(ctx, mv.src, mv.dst, finish, primaries); err != nil {
				return fmt.Errorf("finishing handoff from %s to %s: %w", mv.src.name, mv.dst.name, err)
			}
		}
		if len(todo) == 0 {
			continue
		}
		atomic := mv.src.majorVersion >= atomicMigrationMajor && mv.dst.majorVersion >= atomicMigrationMajor
		logger.Info("migrating slots", "from", mv.src.name, "to", mv.dst.name, "slots", len(todo), "atomic", atomic)
		var err error
		if atomic {
			err = migrateSlotsAtomic(ctx, mv.src, mv.dst, compactSlots(todo))
		} else {
			err = migrateSlotsLegacy(ctx, mv.src, mv.dst, todo, password, primaries, deadline)
		}
		if err != nil {
			return fmt.Errorf("migrating slots from %s to %s: %w", mv.src.name, mv.dst.name, err)
		}
		r.Recorder.Eventf(valkey, nil, corev1.EventTypeNormal, "Resharding", "Reshard", "%s",
			fmt.Sprintf("Migrated %d slots from %s to %s", len(mv.slots), mv.src.name, mv.dst.name))
	}
	return nil
}

// slotMigration is one entry of CLUSTER GETSLOTMIGRATIONS.
type slotMigration struct {
	name, operation, state, message, target string
}

func (m slotMigration) terminal() bool {
	switch strings.ToLower(m.state) {
	case "success", "failed", "cancelled", "canceled":
		return true
	}
	return false
}

func getSlotMigrations(ctx context.Context, n *valkeyNode) ([]slotMigration, error) {
	entries, err := n.client.Do(ctx, n.client.B().ClusterGetslotmigrations().Build()).ToArray()
	if err != nil {
		return nil, fmt.Errorf("%s: getslotmigrations: %w", n.name, err)
	}
	out := make([]slotMigration, 0, len(entries))
	for _, e := range entries {
		m, err := e.AsStrMap()
		if err != nil {
			return nil, fmt.Errorf("%s: parsing getslotmigrations: %w", n.name, err)
		}
		out = append(out, slotMigration{
			name: m["name"], operation: m["operation"], state: m["state"],
			message: m["message"], target: m["target_node"],
		})
	}
	return out, nil
}

// migrationsInFlight returns a not-ready error when any 9.x primary is still
// running a slot migration, so a new plan is never started on top of one.
func migrationsInFlight(ctx context.Context, primaries []*valkeyNode) error {
	for _, p := range primaries {
		if p.majorVersion < atomicMigrationMajor {
			continue
		}
		jobs, err := getSlotMigrations(ctx, p)
		if err != nil {
			return err
		}
		for _, j := range jobs {
			if !j.terminal() {
				return notReadyf("slot migration %s on %s is %s", j.name, p.name, j.state)
			}
		}
	}
	return nil
}

// migrateSlotsAtomic uses CLUSTER MIGRATESLOTS (Valkey 9+): the source streams
// the slots to the target and ownership flips atomically once it has caught up.
func migrateSlotsAtomic(ctx context.Context, src, dst *valkeyNode, ranges []slotRange) error {
	before, err := getSlotMigrations(ctx, src)
	if err != nil {
		return err
	}
	seen := map[string]bool{}
	for _, j := range before {
		seen[j.name] = true
	}

	// One job per source/target pair: every SLOTSRANGE, then the NODE.
	b := src.client.B().ClusterMigrateslots().Slotsrange().Slotsrange(int64(ranges[0].start), int64(ranges[0].end))
	for _, rg := range ranges[1:] {
		b = b.Slotsrange(int64(rg.start), int64(rg.end))
	}
	if err := src.client.Do(ctx, b.Node(dst.id).Build()).Error(); err != nil {
		return fmt.Errorf("%s: migrateslots: %w", src.name, err)
	}

	deadline := time.Now().Add(atomicMigrationWait)
	for {
		owned, err := ownSlots(ctx, dst)
		if err != nil {
			return err
		}
		if ownsAll(owned, ranges) {
			return nil
		}
		jobs, err := getSlotMigrations(ctx, src)
		if err != nil {
			return err
		}
		for _, j := range jobs {
			if seen[j.name] || j.target != dst.id || !strings.EqualFold(j.operation, "EXPORT") {
				continue
			}
			if j.terminal() && !strings.EqualFold(j.state, "success") {
				return fmt.Errorf("slot migration %s %s: %s", j.name, j.state, j.message)
			}
		}
		if time.Now().After(deadline) {
			return notReadyf("slot migration from %s to %s still running", src.name, dst.name)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(500 * time.Millisecond):
		}
	}
}

// ownSlots returns the slots n claims in its own CLUSTER NODES view.
func ownSlots(ctx context.Context, n *valkeyNode) ([]slotRange, error) {
	info, err := n.client.Do(ctx, n.client.B().ClusterNodes().Build()).ToString()
	if err != nil {
		return nil, fmt.Errorf("%s: cluster nodes: %w", n.name, err)
	}
	for _, line := range strings.Split(info, "\n") {
		parts := strings.Split(strings.TrimSpace(strings.TrimPrefix(line, "txt:")), " ")
		if len(parts) < 8 {
			continue
		}
		if slices.Contains(strings.Split(parts[2], ","), "myself") {
			return parseSlotFields(parts[8:]), nil
		}
	}
	return nil, nil
}

// migrateSlotsLegacy is the pre-9.0 live-migration protocol: IMPORTING on the
// target, MIGRATING on the source, MIGRATE every key, then SETSLOT NODE.
// Clients are ASK-redirected while a slot is in flight, so no keys are dropped,
// and MIGRATE ... REPLACE makes it safe to resume after an interruption.
func migrateSlotsLegacy(ctx context.Context, src, dst *valkeyNode, slots []int, password string, primaries []*valkeyNode, deadline time.Time) error {
	for i := 0; i < len(slots); i += legacyBatchSize {
		if time.Now().After(deadline) {
			return notReadyf("migration from %s to %s paused after %s, %d slots left", src.name, dst.name,
				legacyMigrationBudget, len(slots)-i)
		}
		batch := slots[i:min(i+legacyBatchSize, len(slots))]

		importing := make(valkeyClient.Commands, 0, len(batch))
		migrating := make(valkeyClient.Commands, 0, len(batch))
		for _, s := range batch {
			importing = append(importing, dst.client.B().ClusterSetslot().Slot(int64(s)).Importing().NodeId(src.id).Build())
			migrating = append(migrating, src.client.B().ClusterSetslot().Slot(int64(s)).Migrating().NodeId(dst.id).Build())
		}
		// The target must accept ASK-redirected clients before the source
		// starts redirecting them.
		if err := runAll(ctx, dst, importing); err != nil {
			return err
		}
		if err := runAll(ctx, src, migrating); err != nil {
			return err
		}

		// A slot leaves the pending list only once GETKEYSINSLOT returns nothing.
		pending := batch
		for len(pending) > 0 {
			if time.Now().After(deadline) {
				// MIGRATE ... REPLACE makes resuming these slots safe.
				return notReadyf("migration from %s to %s paused after %s, %d slots left", src.name, dst.name,
					legacyMigrationBudget, len(slots)-i)
			}
			get := make(valkeyClient.Commands, 0, len(pending))
			for _, s := range pending {
				get = append(get, src.client.B().ClusterGetkeysinslot().Slot(int64(s)).Count(migrateKeysPerCall).Build())
			}
			next := make([]int, 0, len(pending))
			for j, resp := range src.client.DoMulti(ctx, get...) {
				keys, err := resp.AsStrSlice()
				if err != nil {
					return fmt.Errorf("%s: getkeysinslot %d: %w", src.name, pending[j], err)
				}
				if len(keys) == 0 {
					continue
				}
				mig := src.client.B().Migrate().Host(dst.ip).Port(int64(dst.port)).Key("").DestinationDb(0).
					Timeout(migrateTimeoutMs).Replace()
				var cmd valkeyClient.Completed
				if password != "" {
					cmd = mig.Auth(password).Keys(keys...).Build()
				} else {
					cmd = mig.Keys(keys...).Build()
				}
				// NOKEY means every key expired or moved in the meantime.
				if err := src.client.Do(ctx, cmd).Error(); err != nil && !strings.Contains(err.Error(), "NOKEY") {
					return fmt.Errorf("%s: migrate slot %d: %w", src.name, pending[j], err)
				}
				next = append(next, pending[j])
			}
			pending = next
		}

		if err := setSlotOwner(ctx, src, dst, batch, primaries); err != nil {
			return err
		}
	}
	return nil
}

// runAll sends cmds to n in one round trip and returns the first error.
func runAll(ctx context.Context, n *valkeyNode, cmds valkeyClient.Commands) error {
	for _, resp := range n.client.DoMulti(ctx, cmds...) {
		if err := resp.Error(); err != nil {
			return fmt.Errorf("%s: %w", n.name, err)
		}
	}
	return nil
}

// splitOwned splits slots into those dst already claims and the rest.
func splitOwned(dst *valkeyNode, slots []int) (owned, rest []int) {
	var dstOwns [clusterSlots]bool
	for _, r := range dst.slots {
		for s := r.start; s <= r.end; s++ {
			dstOwns[s] = true
		}
	}
	for _, s := range slots {
		if dstOwns[s] {
			owned = append(owned, s)
		} else {
			rest = append(rest, s)
		}
	}
	return owned, rest
}

// setSlotOwner hands ownership of slots to dst with SETSLOT NODE: target
// first, then source (which refuses while it still holds keys), then the
// other primaries so the new owner is known without waiting for gossip.
func setSlotOwner(ctx context.Context, src, dst *valkeyNode, slots []int, primaries []*valkeyNode) error {
	for _, n := range append([]*valkeyNode{dst, src}, primaries...) {
		cmds := make(valkeyClient.Commands, 0, len(slots))
		for _, s := range slots {
			cmds = append(cmds, n.client.B().ClusterSetslot().Slot(int64(s)).Node().NodeId(dst.id).Build())
		}
		if err := runAll(ctx, n, cmds); err != nil && (n == dst || n == src) {
			return err
		}
	}
	return nil
}
