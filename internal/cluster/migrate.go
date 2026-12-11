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
	// atomicMigrationWait bounds how long one reconcile waits for an atomic
	// migration. The job keeps running server side; the next reconcile picks it up.
	atomicMigrationWait = 15 * time.Second
	// LegacyMigrationBudget bounds how long one reconcile spends moving keys
	// with the classic protocol, so a large reshard does not hold a worker.
	// The slots stay MIGRATING/IMPORTING and the next reconcile resumes them.
	LegacyMigrationBudget = 30 * time.Second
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

// MigrationsInFlight returns a not-ready error when any 9.x primary is still
// running a slot migration, so a new plan is never started on top of one.
func MigrationsInFlight(ctx context.Context, primaries []*Node) error {
	for _, p := range primaries {
		if p.MajorVersion < atomicMigrationMajor {
			continue
		}
		jobs, err := p.Migrations(ctx)
		if err != nil {
			return fmt.Errorf("%s: %w", p.Name, err)
		}
		for _, j := range jobs {
			if !j.Terminal() {
				return NotReadyf("slot migration %s on %s is %s", j.Name, p.Name, j.State)
			}
		}
	}
	return nil
}

// Atomic reports whether both ends of the move support CLUSTER MIGRATESLOTS.
func (m Move) Atomic() bool {
	return m.Src.MajorVersion >= atomicMigrationMajor && m.Dst.MajorVersion >= atomicMigrationMajor
}

// Run carries out the move. It is safe to run again after an interruption.
func (m Move) Run(ctx context.Context, password string, primaries []*Node, deadline time.Time) error {
	// A slot Dst already claims was handed over by an interrupted earlier
	// run: its keys are on Dst, and both IMPORTING and MIGRATESLOTS refuse a
	// slot the target owns, so only finish the handoff for those.
	finish, todo := splitOwned(m.Dst, m.Slots)
	if len(finish) > 0 {
		if err := setSlotOwner(ctx, m.Src, m.Dst, finish, primaries); err != nil {
			return fmt.Errorf("finishing handoff from %s to %s: %w", m.Src.Name, m.Dst.Name, err)
		}
	}
	if len(todo) == 0 {
		return nil
	}
	var err error
	if m.Atomic() {
		err = migrateSlotsAtomic(ctx, m.Src, m.Dst, CompactSlots(todo))
	} else {
		err = migrateSlotsLegacy(ctx, m.Src, m.Dst, todo, password, primaries, deadline)
	}
	if err != nil {
		return fmt.Errorf("migrating slots from %s to %s: %w", m.Src.Name, m.Dst.Name, err)
	}
	return nil
}

// migrateSlotsAtomic uses CLUSTER MIGRATESLOTS (Valkey 9+): the source streams
// the slots to the target and ownership flips atomically once it has caught up.
func migrateSlotsAtomic(ctx context.Context, src, dst *Node, ranges []SlotRange) error {
	before, err := src.Migrations(ctx)
	if err != nil {
		return fmt.Errorf("%s: %w", src.Name, err)
	}
	seen := map[string]bool{}
	for _, j := range before {
		seen[j.Name] = true
	}
	if err := src.MigrateSlots(ctx, ranges, dst.ID); err != nil {
		return fmt.Errorf("%s: migrateslots: %w", src.Name, err)
	}

	deadline := time.Now().Add(atomicMigrationWait)
	for {
		owned, err := dst.AskSlots(ctx)
		if err != nil {
			return fmt.Errorf("%s: %w", dst.Name, err)
		}
		if OwnsAll(owned, ranges) {
			return nil
		}
		jobs, err := src.Migrations(ctx)
		if err != nil {
			return fmt.Errorf("%s: %w", src.Name, err)
		}
		for _, j := range jobs {
			if seen[j.Name] || j.Target != dst.ID || !strings.EqualFold(j.Operation, "EXPORT") {
				continue
			}
			if j.Terminal() && !strings.EqualFold(j.State, "success") {
				return fmt.Errorf("slot migration %s %s: %s", j.Name, j.State, j.Message)
			}
		}
		if time.Now().After(deadline) {
			return NotReadyf("slot migration from %s to %s still running", src.Name, dst.Name)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(500 * time.Millisecond):
		}
	}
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
				return NotReadyf("migration paused, %d slots left", len(slots)-i)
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
