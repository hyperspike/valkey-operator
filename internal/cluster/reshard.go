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
	"fmt"
	"slices"
)

// Move is a set of slots to migrate from src to dst.
type Move struct {
	Src, Dst *Node
	Slots    []int
}

// ReshardPlan describes how to get from the current slot ownership to the
// desired one: unowned slots are added, owned slots are migrated with their keys.
type ReshardPlan struct {
	Adds  map[*Node][]SlotRange
	Moves []Move
}

func (p ReshardPlan) Empty() bool {
	return len(p.Adds) == 0 && len(p.Moves) == 0
}

// PlanReshard computes the work needed so that primaries[i] owns exactly
// shardSlotRange(i, len(primaries)). nodes is every reachable node; only the
// slots a node claims in its own view ("myself") count as ownership.
func PlanReshard(nodes []*Node, primaries []*Node) (ReshardPlan, error) {
	plan := ReshardPlan{Adds: map[*Node][]SlotRange{}}
	if len(primaries) == 0 {
		return plan, fmt.Errorf("no primaries to plan for")
	}

	var claims [Slots][]*Node
	for _, n := range nodes {
		for _, r := range n.Slots {
			for s := r.Start; s <= r.End; s++ {
				claims[s] = append(claims[s], n)
			}
		}
	}

	desired := make([]*Node, Slots)
	for i, p := range primaries {
		if p == nil {
			return plan, fmt.Errorf("shard %d has no primary", i)
		}
		r := ShardSlotRange(i, len(primaries))
		for s := r.Start; s <= r.End; s++ {
			desired[s] = p
		}
	}

	adds := map[*Node][]int{}
	type pair struct{ src, dst *Node }
	moves := map[pair][]int{}
	order := make([]pair, 0)
	for s := 0; s < Slots; s++ {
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
				names = append(names, n.Name)
			}
			return plan, NotReadyf("slot %d is claimed by %v", s, names)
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
		plan.Adds[n] = CompactSlots(slots)
	}
	for _, k := range order {
		plan.Moves = append(plan.Moves, Move{Src: k.src, Dst: k.dst, Slots: moves[k]})
	}
	plan.Moves = orderMoves(plan.Moves)
	return plan, nil
}

// orderMoves sorts moves so that every move into a node runs before any move
// out of it. Valkey demotes a primary to a replica as soon as it gives away
// its last slot; receiving first means a node that keeps a range never hits
// zero slots mid-reshard. Moves in a cycle keep their original order.
func orderMoves(moves []Move) []Move {
	done := make([]bool, len(moves))
	out := make([]Move, 0, len(moves))
	for len(out) < len(moves) {
		progressed := false
		for i, m := range moves {
			if done[i] {
				continue
			}
			ready := true
			for j, in := range moves {
				if !done[j] && j != i && in.Dst == m.Src {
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
