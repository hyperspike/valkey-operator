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
	atomicMigrationWait = 2 * time.Minute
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

// selectShardPrimary picks the node that should be primary for a shard. Only
// nodes that survive the desired StatefulSet size (index < keep) are eligible.
// It prefers the current primary that already owns slots (so a past failover is
// respected and nothing moves), then any primary, then the lowest index.
// failover is true when the chosen node is a replica of a slot-owning primary
// that is about to be removed: promoting it moves no data at all.
func selectShardPrimary(shard *valkeyShard, keep int) (primary *valkeyNode, failover bool) {
	candidates := make([]*valkeyNode, 0, len(shard.nodes))
	for _, n := range shard.nodes {
		if n.index < keep {
			candidates = append(candidates, n)
		}
	}
	if len(candidates) == 0 {
		return nil, false
	}
	sort.Slice(candidates, func(i, j int) bool { return candidates[i].index < candidates[j].index })
	for _, n := range candidates {
		if n.isPrimary() && len(n.slots) > 0 {
			return n, false
		}
	}
	for _, n := range candidates {
		if n.isPrimary() {
			continue
		}
		for _, p := range shard.nodes {
			if p.id == n.primary && p.index >= keep && len(p.slots) > 0 {
				return n, true
			}
		}
	}
	for _, n := range candidates {
		if n.isPrimary() {
			return n, false
		}
	}
	return candidates[0], false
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
func clusterConverged(nodes []*valkeyNode) error {
	for _, n := range nodes {
		for _, peer := range nodes {
			if n == peer || peer.id == "" {
				continue
			}
			if !n.knownIDs[peer.id] {
				return notReadyf("node %s does not know %s yet", n.name, peer.name)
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
		if password, err = r.GetPassword(ctx, valkey); err != nil {
			return err
		}
	}

	for _, mv := range plan.moves {
		ranges := compactSlots(mv.slots)
		atomic := mv.src.majorVersion >= atomicMigrationMajor && mv.dst.majorVersion >= atomicMigrationMajor
		logger.Info("migrating slots", "from", mv.src.name, "to", mv.dst.name, "slots", len(mv.slots), "atomic", atomic)
		var err error
		if atomic {
			err = migrateSlotsAtomic(ctx, mv.src, mv.dst, ranges)
		} else {
			err = migrateSlotsLegacy(ctx, mv.src, mv.dst, mv.slots, password, primaries)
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
func migrateSlotsLegacy(ctx context.Context, src, dst *valkeyNode, slots []int, password string, primaries []*valkeyNode) error {
	run := func(n *valkeyNode, cmds valkeyClient.Commands) error {
		for _, resp := range n.client.DoMulti(ctx, cmds...) {
			if err := resp.Error(); err != nil {
				return fmt.Errorf("%s: %w", n.name, err)
			}
		}
		return nil
	}

	for i := 0; i < len(slots); i += legacyBatchSize {
		batch := slots[i:min(i+legacyBatchSize, len(slots))]

		importing := make(valkeyClient.Commands, 0, len(batch))
		migrating := make(valkeyClient.Commands, 0, len(batch))
		for _, s := range batch {
			importing = append(importing, dst.client.B().ClusterSetslot().Slot(int64(s)).Importing().NodeId(src.id).Build())
			migrating = append(migrating, src.client.B().ClusterSetslot().Slot(int64(s)).Migrating().NodeId(dst.id).Build())
		}
		// The target must accept ASK-redirected clients before the source
		// starts redirecting them.
		if err := run(dst, importing); err != nil {
			return err
		}
		if err := run(src, migrating); err != nil {
			return err
		}

		// A slot leaves the pending list only once GETKEYSINSLOT returns nothing.
		pending := batch
		for len(pending) > 0 {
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

		// Hand ownership to dst: target first, then source (which refuses
		// while it still holds keys), then the other primaries so the new
		// owner is known without waiting for gossip.
		for _, n := range append([]*valkeyNode{dst, src}, primaries...) {
			cmds := make(valkeyClient.Commands, 0, len(batch))
			for _, s := range batch {
				cmds = append(cmds, n.client.B().ClusterSetslot().Slot(int64(s)).Node().NodeId(dst.id).Build())
			}
			if err := run(n, cmds); err != nil && (n == dst || n == src) {
				return err
			}
		}
	}
	return nil
}
