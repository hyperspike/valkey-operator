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
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	valkeyClient "github.com/valkey-io/valkey-go"
)

// Conn is what the operator asks of, and tells, one node. NewConn implements
// it on a client; the tests implement it on a simulated cluster.
// Auth is how a node authenticates to another, for MIGRATE: as User, or as
// the default user when User is "". A Password of "" sends no credentials.
type Auth struct {
	User     string
	Password string
}

type Conn interface {
	// Scrape reads INFO and, with cluster, CLUSTER INFO and CLUSTER NODES,
	// in one round trip. On an error it returns what it could read.
	Scrape(ctx context.Context, cluster bool) (Scrape, error)
	// AskRole returns the replication role the node reports for itself,
	// which is current even while gossip is not.
	AskRole(ctx context.Context) (string, error)
	// AskSlots returns the slots the node claims right now.
	AskSlots(ctx context.Context) ([]SlotRange, error)
	// Migrations returns the node's CLUSTER GETSLOTMIGRATIONS.
	Migrations(ctx context.Context) ([]Migration, error)
	// GetConfig returns the settings that match pattern.
	GetConfig(ctx context.Context, pattern string) (map[string]string, error)
	// SetConfig sets name to value, and the further pairs in rest, at once.
	SetConfig(ctx context.Context, name, value string, rest ...string) error

	Meet(ctx context.Context, ip string, port int) error
	Forget(ctx context.Context, id string) error
	Replicate(ctx context.Context, id string) error
	// Failover promotes the node with its primary's agreement; no write is
	// lost. Takeover promotes it without asking anyone.
	Failover(ctx context.Context) error
	Takeover(ctx context.Context) error
	// Reset detaches a replica from its primary (CLUSTER RESET).
	Reset(ctx context.Context) error

	// The commands of a standalone server with replicas:
	//
	// ReplicaOf makes the server a replica of host:port (REPLICAOF), or a
	// primary when host is "" (REPLICAOF NO ONE).
	ReplicaOf(ctx context.Context, host string, port int) error
	// FailoverTo hands a primary over to its replica at host:port
	// (FAILOVER TO): it pauses writes until the replica has them all, then
	// promotes it and becomes its replica, or gives up after timeout.
	FailoverTo(ctx context.Context, host string, port int, timeout time.Duration) error
	// KillClients disconnects the server's clients, normal and pub/sub,
	// but the operator's own connection: after a failover, so that they
	// reconnect through the Service to the new primary.
	KillClients(ctx context.Context) error

	// AddSlots gives the node slots no one owns. ErrNotReady means the node
	// still maps them to another.
	AddSlots(ctx context.Context, ranges []SlotRange) error
	// MigrateSlots starts moving slots to the node with ID to (Valkey 9+).
	MigrateSlots(ctx context.Context, ranges []SlotRange, to string) error
	// SetSlots puts slots in a state of the migration protocol before
	// Valkey 9, with id as the other node.
	SetSlots(ctx context.Context, slots []int, state SlotState, id string) error
	// MigrateKeys moves up to a batch of keys from each of the slots to the
	// node at ip:port, and returns the slots that may have more.
	MigrateKeys(ctx context.Context, slots []int, ip string, port int, auth Auth) ([]int, error)
}

// SlotState is a CLUSTER SETSLOT state.
type SlotState int

const (
	SlotImporting SlotState = iota
	SlotMigrating
	SlotNode
)

// Scrape is the raw output of Conn.Scrape.
type Scrape struct {
	Info, ClusterInfo, ClusterNodes string
}

type clientConn struct {
	valkeyClient.Client
	changed func()
}

// NewConn returns a Conn on a client that talks to one node only. changed is
// called before every command that changes the cluster: what was observed
// earlier no longer holds. The caller keeps ownership of the client.
func NewConn(c valkeyClient.Client, changed func()) Conn {
	return &clientConn{Client: c, changed: changed}
}

func (c *clientConn) write(ctx context.Context, cmd valkeyClient.Completed) error {
	c.changed()
	return c.Do(ctx, cmd).Error()
}

func (c *clientConn) Scrape(ctx context.Context, cluster bool) (Scrape, error) {
	cmds := valkeyClient.Commands{c.B().Info().Build()}
	if cluster {
		cmds = append(cmds, c.B().ClusterInfo().Build(), c.B().ClusterNodes().Build())
	}
	var out Scrape
	var failed error
	for i, resp := range c.DoMulti(ctx, cmds...) {
		s, err := resp.ToString()
		if err != nil {
			if failed == nil {
				failed = fmt.Errorf("%s: %w", []string{"info", "cluster info", "cluster nodes"}[i], err)
			}
			continue
		}
		*[]*string{&out.Info, &out.ClusterInfo, &out.ClusterNodes}[i] = s
	}
	return out, failed
}

func (c *clientConn) AskRole(ctx context.Context) (string, error) {
	vals, err := c.Do(ctx, c.B().Role().Build()).ToArray()
	if err != nil {
		return "", err
	}
	if len(vals) == 0 {
		return "", fmt.Errorf("empty ROLE reply")
	}
	return vals[0].ToString()
}

func (c *clientConn) AskSlots(ctx context.Context) ([]SlotRange, error) {
	out, err := c.Do(ctx, c.B().ClusterNodes().Build()).ToString()
	if err != nil {
		return nil, fmt.Errorf("cluster nodes: %w", err)
	}
	n := &Node{}
	n.readClusterNodes(out)
	return n.Slots, nil
}

func (c *clientConn) Migrations(ctx context.Context) ([]Migration, error) {
	entries, err := c.Do(ctx, c.B().ClusterGetslotmigrations().Build()).ToArray()
	if err != nil {
		return nil, fmt.Errorf("getslotmigrations: %w", err)
	}
	out := make([]Migration, 0, len(entries))
	for _, e := range entries {
		m, err := e.AsStrMap()
		if err != nil {
			return nil, fmt.Errorf("parsing getslotmigrations: %w", err)
		}
		out = append(out, Migration{
			Name: m["name"], Operation: m["operation"], State: m["state"],
			Message: m["message"], Target: m["target_node"],
		})
	}
	return out, nil
}

func (c *clientConn) GetConfig(ctx context.Context, pattern string) (map[string]string, error) {
	return c.Do(ctx, c.B().ConfigGet().Parameter(pattern).Build()).AsStrMap()
}

// SetConfig doesn't count as a change: no setting the operator makes here
// moves a slot or a role.
func (c *clientConn) SetConfig(ctx context.Context, name, value string, rest ...string) error {
	cmd := c.B().ConfigSet().ParameterValue().ParameterValue(name, value)
	for i := 0; i+1 < len(rest); i += 2 {
		cmd = cmd.ParameterValue(rest[i], rest[i+1])
	}
	return c.Do(ctx, cmd.Build()).Error()
}

func (c *clientConn) Meet(ctx context.Context, ip string, port int) error {
	return c.write(ctx, c.B().ClusterMeet().Ip(ip).Port(int64(port)).Build())
}

func (c *clientConn) Forget(ctx context.Context, id string) error {
	return c.write(ctx, c.B().ClusterForget().NodeId(id).Build())
}

func (c *clientConn) Replicate(ctx context.Context, id string) error {
	return c.write(ctx, c.B().ClusterReplicate().NodeId(id).Build())
}

// Refusal is a node's answer refusing a command, for a Conn that is not a
// client (the tests' simulated cluster); a client's is a valkey-go
// ValkeyError.
type Refusal string

func (r Refusal) Error() string { return string(r) }

// Refused reports whether err is the node's answer to a command: the node
// read the command and refused it (an ERR reply), so it did nothing. Any
// other error, a timeout or a dropped connection, may have come after the
// command ran.
func Refused(err error) bool {
	if r := Refusal(""); errors.As(err, &r) {
		return true
	}
	var answer *valkeyClient.ValkeyError
	return errors.As(err, &answer) && !answer.IsNil()
}

func (c *clientConn) Failover(ctx context.Context) error {
	return c.write(ctx, c.B().ClusterFailover().Build())
}

func (c *clientConn) Takeover(ctx context.Context) error {
	return c.write(ctx, c.B().ClusterFailover().Takeover().Build())
}

func (c *clientConn) ReplicaOf(ctx context.Context, host string, port int) error {
	if host == "" {
		return c.write(ctx, c.B().Arbitrary("REPLICAOF").Args("NO", "ONE").Build())
	}
	return c.write(ctx, c.B().Arbitrary("REPLICAOF").Args(host, strconv.Itoa(port)).Build())
}

func (c *clientConn) FailoverTo(ctx context.Context, host string, port int, timeout time.Duration) error {
	return c.write(ctx, c.B().Arbitrary("FAILOVER").Args("TO", host, strconv.Itoa(port),
		"TIMEOUT", strconv.FormatInt(timeout.Milliseconds(), 10)).Build())
}

// KillClients doesn't count as a change: no role moves.
func (c *clientConn) KillClients(ctx context.Context) error {
	for _, typ := range []string{"normal", "pubsub"} {
		if err := c.Do(ctx, c.B().Arbitrary("CLIENT", "KILL").Args("TYPE", typ, "SKIPME", "yes").Build()).Error(); err != nil {
			return err
		}
	}
	return nil
}

func (c *clientConn) Reset(ctx context.Context) error {
	return c.write(ctx, c.B().ClusterReset().Build())
}

func (c *clientConn) AddSlots(ctx context.Context, ranges []SlotRange) error {
	for _, r := range ranges {
		err := c.write(ctx, c.B().ClusterAddslotsrange().StartSlotEndSlot().
			StartSlotEndSlot(int64(r.Start), int64(r.End)).Build())
		if err != nil {
			// The node still maps the slot to a peer no pod claims; the
			// stale peer is forgotten before planning, so wait for that.
			if strings.Contains(err.Error(), "busy") {
				return NotReadyf("slots %d-%d are still mapped to another node: %v", r.Start, r.End, err)
			}
			return fmt.Errorf("adding slots %d-%d: %w", r.Start, r.End, err)
		}
	}
	return nil
}

func (c *clientConn) MigrateSlots(ctx context.Context, ranges []SlotRange, to string) error {
	// One job per source/target pair: every SLOTSRANGE, then the NODE.
	b := c.B().ClusterMigrateslots().Slotsrange().Slotsrange(int64(ranges[0].Start), int64(ranges[0].End))
	for _, r := range ranges[1:] {
		b = b.Slotsrange(int64(r.Start), int64(r.End))
	}
	return c.write(ctx, b.Node(to).Build())
}

func (c *clientConn) SetSlots(ctx context.Context, slots []int, state SlotState, id string) error {
	c.changed()
	cmds := make(valkeyClient.Commands, 0, len(slots))
	for _, s := range slots {
		b := c.B().ClusterSetslot().Slot(int64(s))
		switch state {
		case SlotImporting:
			cmds = append(cmds, b.Importing().NodeId(id).Build())
		case SlotMigrating:
			cmds = append(cmds, b.Migrating().NodeId(id).Build())
		case SlotNode:
			cmds = append(cmds, b.Node().NodeId(id).Build())
		}
	}
	for _, resp := range c.DoMulti(ctx, cmds...) {
		if err := resp.Error(); err != nil {
			return err
		}
	}
	return nil
}

func (c *clientConn) MigrateKeys(ctx context.Context, slots []int, ip string, port int, auth Auth) ([]int, error) {
	c.changed()
	get := make(valkeyClient.Commands, 0, len(slots))
	for _, s := range slots {
		get = append(get, c.B().ClusterGetkeysinslot().Slot(int64(s)).Count(migrateKeysPerCall).Build())
	}
	left := make([]int, 0, len(slots))
	for i, resp := range c.DoMulti(ctx, get...) {
		keys, err := resp.AsStrSlice()
		if err != nil {
			return nil, fmt.Errorf("getkeysinslot %d: %w", slots[i], err)
		}
		if len(keys) == 0 {
			continue
		}
		mig := c.B().Migrate().Host(ip).Port(int64(port)).Key("").DestinationDb(0).
			Timeout(migrateTimeoutMs).Replace()
		var cmd valkeyClient.Completed
		switch {
		case auth.User != "":
			cmd = mig.Auth2(auth.User, auth.Password).Keys(keys...).Build()
		case auth.Password != "":
			cmd = mig.Auth(auth.Password).Keys(keys...).Build()
		default:
			cmd = mig.Keys(keys...).Build()
		}
		// NOKEY means every key expired or moved in the meantime.
		if err := c.Do(ctx, cmd).Error(); err != nil && !strings.Contains(err.Error(), "NOKEY") {
			return nil, fmt.Errorf("migrate slot %d: %w", slots[i], err)
		}
		left = append(left, slots[i])
	}
	return left, nil
}
