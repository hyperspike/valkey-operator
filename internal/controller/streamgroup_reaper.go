/*
Copyright 2024.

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

package controller

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	valkeyClient "github.com/valkey-io/valkey-go"
)

// The stream commands below are built with Arbitrary(...).Keys(stream), so
// a cluster client routes each one to the primary that owns the stream's
// slot (and follows MOVED during a reshard).

// errNoGroup means the stream or the consumer group does not exist.
var errNoGroup = errors.New("consumer group does not exist")

// errClaimStalled means a consumer's pending entries could not be claimed:
// XCLAIM skipped them all, and they are still pending for the consumer.
var errClaimStalled = errors.New("pending entries could not be claimed")

const (
	// claimBatch is how many pending entries are claimed per XCLAIM.
	claimBatch = 100
	// maxClaimBatches bounds the claims for one consumer per reconcile, so a
	// consumer with a huge PEL can't hold up the rest; the next reconcile
	// carries on.
	maxClaimBatches = 100
)

// streamConsumer is one entry of XINFO CONSUMERS.
type streamConsumer struct {
	name    string
	pending int64
	// idle is the time since the consumer's last attempted interaction
	// (read, claim, ...), successful or not.
	idle time.Duration
}

// isNoGroup reports whether err is the reply Valkey gives when the stream
// (ERR no such key) or the group (NOGROUP) is missing.
func isNoGroup(err error) bool {
	ve, ok := valkeyClient.IsValkeyErr(err)
	if !ok {
		return false
	}
	msg := ve.Error()
	return strings.HasPrefix(msg, "NOGROUP") || strings.Contains(strings.ToLower(msg), "no such key")
}

// streamConsumers runs XINFO CONSUMERS.
func streamConsumers(ctx context.Context, vc valkeyClient.Client, stream, group string) ([]streamConsumer, error) {
	resp := vc.Do(ctx, vc.B().Arbitrary("XINFO", "CONSUMERS").Keys(stream).Args(group).Build())
	if err := resp.Error(); err != nil {
		if isNoGroup(err) {
			return nil, errNoGroup
		}
		return nil, err
	}
	entries, err := resp.ToArray()
	if err != nil {
		return nil, err
	}
	out := make([]streamConsumer, 0, len(entries))
	for _, e := range entries {
		m, err := e.AsMap()
		if err != nil {
			return nil, fmt.Errorf("parsing XINFO CONSUMERS: %w", err)
		}
		name, ok := m["name"]
		if !ok {
			return nil, fmt.Errorf("parsing XINFO CONSUMERS: no name in %v", m)
		}
		c := streamConsumer{}
		if c.name, err = name.ToString(); err != nil {
			return nil, fmt.Errorf("parsing XINFO CONSUMERS name: %w", err)
		}
		if v, ok := m["pending"]; ok {
			if c.pending, err = v.AsInt64(); err != nil {
				return nil, fmt.Errorf("parsing XINFO CONSUMERS pending: %w", err)
			}
		}
		if v, ok := m["idle"]; ok {
			ms, err := v.AsInt64()
			if err != nil {
				return nil, fmt.Errorf("parsing XINFO CONSUMERS idle: %w", err)
			}
			c.idle = time.Duration(ms) * time.Millisecond
		}
		out = append(out, c)
	}
	return out, nil
}

// createStreamGroup runs XGROUP CREATE ... MKSTREAM. A group created in the
// meantime (BUSYGROUP) is not an error.
func createStreamGroup(ctx context.Context, vc valkeyClient.Client, stream, group, startID string) error {
	err := vc.Do(ctx, vc.B().Arbitrary("XGROUP", "CREATE").Keys(stream).Args(group, startID, "MKSTREAM").Build()).Error()
	if ve, ok := valkeyClient.IsValkeyErr(err); ok && strings.HasPrefix(ve.Error(), "BUSYGROUP") {
		return nil
	}
	return err
}

// livePeers is the set of names, hostnames and IPs of the pods a consumer
// may be named after. nil means no podSelector: only idle time counts.
type livePeers map[string]bool

// staleConsumers returns the consumers to reap: those idle for longer than
// idleAfter (when it is not 0), and, when live is set, those matching no
// live pod that have been idle for at least podGrace. claimTo is never
// stale: it is ours, and it is idle by design.
func staleConsumers(consumers []streamConsumer, idleAfter time.Duration, live livePeers, podGrace time.Duration, claimTo string) []streamConsumer {
	var out []streamConsumer
	for _, c := range consumers {
		if c.name == claimTo {
			continue
		}
		if (idleAfter > 0 && c.idle > idleAfter) || (live != nil && !live[c.name] && c.idle >= podGrace) {
			out = append(out, c)
		}
	}
	return out
}

// pendingEntry is one entry of the extended form of XPENDING.
type pendingEntry struct {
	id   string
	idle time.Duration
}

// consumerPending runs XPENDING <stream> <group> - + <count> <consumer>.
func consumerPending(ctx context.Context, vc valkeyClient.Client, stream, group, consumer string, count int) ([]pendingEntry, error) {
	resp := vc.Do(ctx, vc.B().Arbitrary("XPENDING").Keys(stream).
		Args(group, "-", "+", strconv.Itoa(count), consumer).Build())
	entries, err := resp.ToArray()
	if err != nil {
		return nil, err
	}
	out := make([]pendingEntry, 0, len(entries))
	for _, e := range entries {
		fields, err := e.ToArray()
		if err != nil {
			return nil, fmt.Errorf("parsing XPENDING entry: %w", err)
		}
		if len(fields) < 3 {
			return nil, fmt.Errorf("parsing XPENDING entry: got %d fields, want at least 3", len(fields))
		}
		id, err := fields[0].ToString()
		if err != nil {
			return nil, fmt.Errorf("parsing XPENDING id: %w", err)
		}
		ms, err := fields[2].AsInt64()
		if err != nil {
			return nil, fmt.Errorf("parsing XPENDING idle: %w", err)
		}
		out = append(out, pendingEntry{id: id, idle: time.Duration(ms) * time.Millisecond})
	}
	return out, nil
}

// claimPending moves a consumer's pending entries to claimTo, batch by
// batch, and returns how many were claimed. done is false when the entries
// were not all moved in this call (there are more than maxClaimBatches
// batches); the consumer must not be deleted yet.
//
// Each XCLAIM uses the smallest idle time of its batch as min-idle-time: a
// worker that took an entry over in the meantime (XAUTOCLAIM, XCLAIM) reset
// its idle time, so the entry is left with that worker instead of being
// taken away from it. Entries deleted from the stream are dropped from the
// PEL by XCLAIM and not counted.
func claimPending(ctx context.Context, vc valkeyClient.Client, stream, group, consumer, claimTo string) (claimed int64, done bool, err error) {
	var last []pendingEntry
	for range maxClaimBatches {
		batch, err := consumerPending(ctx, vc, stream, group, consumer, claimBatch)
		if err != nil {
			return claimed, false, err
		}
		if len(batch) == 0 {
			return claimed, true, nil
		}
		// Compare the IDs only: the idle times grow between calls.
		if slices.EqualFunc(batch, last, func(a, b pendingEntry) bool { return a.id == b.id }) {
			return claimed, false, errClaimStalled
		}
		minIdle := batch[0].idle
		args := []string{group, claimTo, ""}
		for _, e := range batch {
			minIdle = min(minIdle, e.idle)
			args = append(args, e.id)
		}
		args[2] = strconv.FormatInt(minIdle.Milliseconds(), 10)
		args = append(args, "JUSTID")
		ids, err := vc.Do(ctx, vc.B().Arbitrary("XCLAIM").Keys(stream).Args(args...).Build()).AsStrSlice()
		if err != nil {
			return claimed, false, err
		}
		claimed += int64(len(ids))
		last = batch
	}
	return claimed, false, nil
}

// Reasons deleteConsumer keeps a consumer.
const (
	keptGone    = "already deleted"
	keptActive  = "active again"
	keptPending = "received pending entries after the claim"
)

// deleteConsumer runs XGROUP DELCONSUMER after checking, once more, that the
// consumer has stayed idle since it was judged stale (its idle time did not
// go down) and, when requireEmpty, that it holds no pending entries. It
// returns why the consumer was not deleted ("" when it was), and the number
// of pending entries Valkey dropped with it.
func deleteConsumer(ctx context.Context, vc valkeyClient.Client, stream, group string, stale streamConsumer, requireEmpty bool) (kept string, dropped int64, err error) {
	consumers, err := streamConsumers(ctx, vc, stream, group)
	if err != nil {
		return "", 0, err
	}
	i := slices.IndexFunc(consumers, func(c streamConsumer) bool { return c.name == stale.name })
	switch {
	case i < 0:
		return keptGone, 0, nil
	case consumers[i].idle < stale.idle:
		return keptActive, 0, nil
	case requireEmpty && consumers[i].pending > 0:
		return keptPending, 0, nil
	}
	dropped, err = vc.Do(ctx, vc.B().Arbitrary("XGROUP", "DELCONSUMER").Keys(stream).Args(group, stale.name).Build()).AsInt64()
	if err != nil {
		return "", 0, err
	}
	return "", dropped, nil
}
