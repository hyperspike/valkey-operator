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
	"strconv"
	"strings"
)

// Slots is the number of hash slots in a Valkey cluster.
const Slots = 16384

// SlotRange is an inclusive range of hash slots.
type SlotRange struct {
	Start, End int
}

// ShardSlotRange returns the slots owned by shard i out of n shards. Shards
// own equal, contiguous ranges.
func ShardSlotRange(i, n int) SlotRange {
	return SlotRange{Start: i * Slots / n, End: (i+1)*Slots/n - 1}
}

// parseSlotFields parses the slot fields of a CLUSTER NODES line (fields 8 and
// onward), e.g. "0-5460", "5461", or "[93->-<id>]". Migration markers in
// brackets are not ownership and are skipped.
func parseSlotFields(fields []string) []SlotRange {
	ranges := make([]SlotRange, 0, len(fields))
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
		if s < 0 || e >= Slots || e < s {
			continue
		}
		ranges = append(ranges, SlotRange{Start: s, End: e})
	}
	return ranges
}

// CompactSlots turns a sorted list of slots into contiguous ranges.
func CompactSlots(slots []int) []SlotRange {
	ranges := make([]SlotRange, 0)
	for _, s := range slots {
		if n := len(ranges); n > 0 && ranges[n-1].End == s-1 {
			ranges[n-1].End = s
			continue
		}
		ranges = append(ranges, SlotRange{Start: s, End: s})
	}
	return ranges
}

// OwnsAll reports whether ranges are fully covered by owned.
func OwnsAll(owned, ranges []SlotRange) bool {
	var have [Slots]bool
	for _, r := range owned {
		for s := r.Start; s <= r.End; s++ {
			have[s] = true
		}
	}
	for _, r := range ranges {
		for s := r.Start; s <= r.End; s++ {
			if !have[s] {
				return false
			}
		}
	}
	return true
}

// overlap counts the slots of ranges that fall inside r.
func overlap(ranges []SlotRange, r SlotRange) int {
	n := 0
	for _, x := range ranges {
		if lo, hi := max(x.Start, r.Start), min(x.End, r.End); hi >= lo {
			n += hi - lo + 1
		}
	}
	return n
}

// CoversAllSlots reports whether every hash slot is claimed by one of nodes
// in its own view.
func CoversAllSlots(nodes []*Node) bool {
	owned := make([]SlotRange, 0)
	for _, n := range nodes {
		owned = append(owned, n.Slots...)
	}
	return OwnsAll(owned, []SlotRange{{0, Slots - 1}})
}

// splitOwned splits slots into those dst already claims and the rest.
func splitOwned(dst *Node, slots []int) (owned, rest []int) {
	var dstOwns [Slots]bool
	for _, r := range dst.Slots {
		for s := r.Start; s <= r.End; s++ {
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

// FormatSlots renders slot ranges the way CLUSTER NODES does, comma-separated.
func FormatSlots(ranges []SlotRange) string {
	parts := make([]string, 0, len(ranges))
	for _, r := range ranges {
		if r.Start == r.End {
			parts = append(parts, strconv.Itoa(r.Start))
			continue
		}
		parts = append(parts, strconv.Itoa(r.Start)+"-"+strconv.Itoa(r.End))
	}
	return strings.Join(parts, ",")
}
