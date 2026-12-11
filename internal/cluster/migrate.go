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
	"context"
	"fmt"
	"strings"
	"time"
)

const (
	// atomicMigrationMajor is the first Valkey major version with
	// CLUSTER MIGRATESLOTS (atomic slot migration).
	atomicMigrationMajor = 9
	// LegacyMigrationBudget bounds how long one reconcile spends moving keys
	// with the classic protocol, which the operator drives itself, so a large
	// reshard does not hold a worker. The slots stay MIGRATING/IMPORTING and
	// the next reconcile, right after, resumes them.
	LegacyMigrationBudget = 10 * time.Second
	// MigrationPoll is how soon a migration is worth looking at again.
	MigrationPoll = 2 * time.Second
	// legacyBatchSize is how many slots the classic protocol moves per pipelined round.
	legacyBatchSize = 256
	// migrateKeysPerCall bounds the number of keys fetched and moved per MIGRATE.
	migrateKeysPerCall = 100
	// migrateTimeoutMs is the per-MIGRATE IO timeout handed to the source node.
	migrateTimeoutMs = 10000
)

// Migration is one entry of CLUSTER GETSLOTMIGRATIONS.
type Migration struct {
	Name, Operation, State, Message, Target string
}

// Terminal reports whether the migration has ended, one way or another.
func (m Migration) Terminal() bool {
	switch strings.ToLower(m.State) {
	case "success", "failed", "cancelled", "canceled":
		return true
	}
	return false
}

// Succeeded reports whether the migration moved its slots.
func (m Migration) Succeeded() bool { return strings.EqualFold(m.State, "success") }

// MigrationsInFlight returns a not-ready error when any 9.x primary is still
// running a slot migration, so a new plan is never started on top of one,
// whoever started it.
func MigrationsInFlight(ctx context.Context, nodes []*Node) error {
	for _, p := range nodes {
		if !p.IsPrimary() || p.MajorVersion < atomicMigrationMajor {
			continue
		}
		jobs, err := p.Migrations(ctx)
		if err != nil {
			return fmt.Errorf("%s: %w", p.Name, err)
		}
		for _, j := range jobs {
			if !j.Terminal() {
				return NotReadyIn(MigrationPoll, "slot migration %s on %s is %s", j.Name, p.Name, j.State)
			}
		}
	}
	return nil
}

// Atomic reports whether both ends of the move support CLUSTER MIGRATESLOTS.
func (m Move) Atomic() bool {
	return m.Src.MajorVersion >= atomicMigrationMajor && m.Dst.MajorVersion >= atomicMigrationMajor
}

// FindMigration returns the migration called name that n is the source of.
func FindMigration(ctx context.Context, n *Node, name string) (Migration, bool, error) {
	jobs, err := n.Migrations(ctx)
	if err != nil {
		return Migration{}, false, fmt.Errorf("%s: %w", n.Name, err)
	}
	for _, j := range jobs {
		if j.Name == name {
			return j, true, nil
		}
	}
	return Migration{}, false, nil
}

// Finish completes the part of the move an interrupted classic migration
// left behind, and returns the move still to do. A slot Dst already claims
// was handed over by that run: its keys are on Dst, and both IMPORTING and
// MIGRATESLOTS refuse a slot the target owns.
func (m Move) Finish(ctx context.Context, primaries []*Node) (Move, error) {
	owned, rest := splitOwned(m.Dst, m.Slots)
	if len(owned) > 0 {
		if err := setSlotOwner(ctx, m.Src, m.Dst, owned, primaries); err != nil {
			return m, fmt.Errorf("finishing handoff from %s to %s: %w", m.Src.Name, m.Dst.Name, err)
		}
	}
	m.Slots = rest
	return m, nil
}

// Start starts an atomic move with CLUSTER MIGRATESLOTS (Valkey 9+) and
// returns the job's name: the source streams the slots to the target, in the
// background, and ownership flips atomically once it has caught up. The name
// is "" if the source doesn't list the job.
func (m Move) Start(ctx context.Context) (string, error) {
	before, err := m.Src.Migrations(ctx)
	if err != nil {
		return "", fmt.Errorf("%s: %w", m.Src.Name, err)
	}
	seen := map[string]bool{}
	for _, j := range before {
		seen[j.Name] = true
	}
	if err := m.Src.MigrateSlots(ctx, CompactSlots(m.Slots), m.Dst.ID); err != nil {
		return "", fmt.Errorf("%s: migrateslots to %s: %w", m.Src.Name, m.Dst.Name, err)
	}
	jobs, err := m.Src.Migrations(ctx)
	if err != nil {
		return "", fmt.Errorf("%s: %w", m.Src.Name, err)
	}
	for _, j := range jobs {
		if !seen[j.Name] && j.Target == m.Dst.ID && strings.EqualFold(j.Operation, "EXPORT") {
			return j.Name, nil
		}
	}
	return "", nil
}

// Drive moves the slots with the classic protocol until it is done or
// deadline passes, which is a not-ready error. It is safe to run again after
// an interruption.
func (m Move) Drive(ctx context.Context, password string, primaries []*Node, deadline time.Time) error {
	if err := migrateSlotsLegacy(ctx, m.Src, m.Dst, m.Slots, password, primaries, deadline); err != nil {
		return fmt.Errorf("migrating slots from %s to %s: %w", m.Src.Name, m.Dst.Name, err)
	}
	return nil
}

// migrateSlotsLegacy is the pre-9.0 live-migration protocol: IMPORTING on the
// target, MIGRATING on the source, MIGRATE every key, then SETSLOT NODE.
// Clients are ASK-redirected while a slot is in flight, so no keys are dropped,
// and MIGRATE ... REPLACE makes it safe to resume after an interruption.
func migrateSlotsLegacy(ctx context.Context, src, dst *Node, slots []int, password string, primaries []*Node, deadline time.Time) error {
	for i := 0; i < len(slots); i += legacyBatchSize {
		batch := slots[i:min(i+legacyBatchSize, len(slots))]
		paused := func() error {
			if time.Now().After(deadline) {
				return NotReadyIn(0, "migration paused, %d slots left", len(slots)-i)
			}
			return nil
		}
		if err := paused(); err != nil {
			return err
		}
		// The target must accept ASK-redirected clients before the source
		// starts redirecting them.
		if err := dst.SetSlots(ctx, batch, SlotImporting, src.ID); err != nil {
			return fmt.Errorf("%s: %w", dst.Name, err)
		}
		if err := src.SetSlots(ctx, batch, SlotMigrating, dst.ID); err != nil {
			return fmt.Errorf("%s: %w", src.Name, err)
		}
		// A slot leaves the pending list only once it holds no more keys.
		for pending := batch; len(pending) > 0; {
			if err := paused(); err != nil {
				return err
			}
			var err error
			if pending, err = src.MigrateKeys(ctx, pending, dst.IP, dst.Port, password); err != nil {
				return fmt.Errorf("%s: %w", src.Name, err)
			}
		}
		if err := setSlotOwner(ctx, src, dst, batch, primaries); err != nil {
			return err
		}
	}
	return nil
}

// setSlotOwner hands ownership of slots to dst with SETSLOT NODE: target
// first, then source (which refuses while it still holds keys), then the
// other primaries so the new owner is known without waiting for gossip.
func setSlotOwner(ctx context.Context, src, dst *Node, slots []int, primaries []*Node) error {
	for _, n := range append([]*Node{dst, src}, primaries...) {
		if err := n.SetSlots(ctx, slots, SlotNode, dst.ID); err != nil && (n == dst || n == src) {
			return fmt.Errorf("%s: %w", n.Name, err)
		}
	}
	return nil
}
