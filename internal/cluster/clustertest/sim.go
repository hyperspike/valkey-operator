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

// Package clustertest simulates a Valkey cluster, so that what the operator
// does to one can be tested without servers.
package clustertest

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net"
	"slices"
	"strings"
	"sync"
	"time"

	"hyperspike.io/valkey-operator/internal/cluster"
)

// Sim is a simulated cluster. Gossip is immediate: nodes that have met, and
// everyone they know, agree at once. Everything else follows the rules the
// operator depends on: a node with slots can't become a replica, slots a node
// maps to another can't be added to it, an atomic migration runs in the
// background, and keys travel only by migration or replication.
type Sim struct {
	mu      sync.Mutex
	servers map[string]*Server // by IP
	ids     int

	// Version is the valkey_version every node reports.
	Version string
	// MigrationPolls is how many times the operator can look at an atomic
	// migration before it is done.
	MigrationPolls int
	// FailMigrations is how many atomic migrations fail before one succeeds.
	FailMigrations int
	// KeysPerCall is how many keys MigrateKeys takes from a slot at once.
	KeysPerCall int
	// Commands are the commands that changed something, in order.
	Commands []string
	// HoldFailovers leaves a CLUSTER FAILOVER started but not done, as a
	// replica still catching up does, until LandFailovers.
	HoldFailovers bool
	held          []*conn
	// RefuseFailovers, when set, is what CLUSTER FAILOVER returns: a
	// cluster.Refusal for one the node refused, any other error for one
	// whose answer was lost.
	RefuseFailovers error
	// LoseFailoverAnswers, when set, is what CLUSTER FAILOVER returns after
	// it started all the same: an answer lost on the way back.
	LoseFailoverAnswers error
}

// Server is one simulated node.
type Server struct {
	Name, IP, ID string
	// PrimaryID is the node it replicates, "" for a primary.
	PrimaryID string
	// Slots are the slots it owns, and Keys how many keys each holds.
	Slots map[int]bool
	Keys  map[int]int
	// known maps the IDs it knows, its own included, to their addresses.
	known  map[string]string
	config map[string]string
	jobs   []*job
	down   bool
}

type job struct {
	cluster.Migration
	slots []int
	polls int
	fail  bool
}

// New returns a cluster without nodes, of servers that run version.
func New(version string) *Sim {
	return &Sim{servers: map[string]*Server{}, Version: version, KeysPerCall: 100}
}

// Start starts an empty server, which knows nobody, at ip.
func (s *Sim) Start(name, ip string) *Server {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ids++
	id := fmt.Sprintf("%040x", s.ids)
	srv := &Server{Name: name, IP: ip, ID: id, Slots: map[int]bool{}, Keys: map[int]int{},
		known: map[string]string{id: ip}, config: map[string]string{}}
	s.servers[ip] = srv
	return srv
}

// Stop takes the server at ip away for good.
func (s *Sim) Stop(ip string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.servers[ip].down = true
	delete(s.servers, ip)
}

// Move gives the server at ip a new address, as a restarted pod gets. It
// keeps its data and its ID; the others still list it at the old address.
func (s *Sim) Move(ip, to string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	srv := s.servers[ip]
	delete(s.servers, ip)
	srv.IP, srv.known[srv.ID] = to, to
	s.servers[to] = srv
}

// Keys returns how many keys the cluster's primaries hold.
func (s *Sim) Keys() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for _, srv := range s.servers {
		if srv.PrimaryID == "" {
			for _, k := range srv.Keys {
				n += k
			}
		}
	}
	return n
}

// Fill puts one key in every slot.
func (s *Sim) Fill() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, srv := range s.servers {
		for slot := range srv.Slots {
			srv.Keys[slot] = 1
		}
	}
	s.replicate()
}

func (s *Sim) byID(id string) *Server {
	for _, srv := range s.servers {
		if srv.ID == id {
			return srv
		}
	}
	return nil
}

// replicate copies the primaries' keys to their replicas.
func (s *Sim) replicate() {
	for _, srv := range s.servers {
		if p := s.byID(srv.PrimaryID); srv.PrimaryID != "" && p != nil {
			srv.Keys = maps.Clone(p.Keys)
		}
	}
}

// Dial is a cluster.Dialer.
func (s *Sim) Dial(_ context.Context, addr string) (cluster.Conn, error) {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	srv := s.servers[host]
	if srv == nil {
		return nil, fmt.Errorf("dial %s: connection refused", addr)
	}
	return &conn{sim: s, srv: srv}, nil
}

type conn struct {
	sim *Sim
	srv *Server
}

var errDown = errors.New("connection refused")

// do runs f, and records command if it succeeds and isn't "".
func (c *conn) do(command string, f func() error) error {
	c.sim.mu.Lock()
	defer c.sim.mu.Unlock()
	if c.srv.down {
		return errDown
	}
	if err := f(); err != nil {
		return err
	}
	if command != "" {
		c.sim.Commands = append(c.sim.Commands, c.srv.Name+" "+command)
	}
	c.sim.replicate()
	return nil
}

func (s *Server) nodeLine(id, addr string, peer *Server) string {
	flags, primary, slots := "master", "-", ""
	if peer == nil {
		return fmt.Sprintf("%s %s:6379@16379 master,fail - 0 0 1 disconnected", id, addr)
	}
	if peer.PrimaryID != "" {
		flags, primary = "slave", peer.PrimaryID
	}
	if peer == s {
		flags = "myself," + flags
	}
	for _, r := range cluster.CompactSlots(slices.Sorted(maps.Keys(peer.Slots))) {
		slots += fmt.Sprintf(" %d-%d", r.Start, r.End)
	}
	return fmt.Sprintf("%s %s:6379@16379,%s %s %s 0 0 1 connected%s", id, addr, peer.Name, flags, primary, slots)
}

func (c *conn) Scrape(_ context.Context, withCluster bool) (cluster.Scrape, error) {
	var out cluster.Scrape
	err := c.do("", func() error {
		role := "role:master\r\n"
		if c.srv.PrimaryID != "" {
			role = "role:slave\r\nmaster_link_status:up\r\nmaster_sync_in_progress:0\r\nslave_repl_offset:1\r\n"
			if c.sim.byID(c.srv.PrimaryID) == nil {
				role = strings.Replace(role, "status:up", "status:down", 1)
			}
		}
		out.Info = "# Server\r\nvalkey_version:" + c.sim.Version + "\r\nloading:0\r\n" + role
		if !withCluster {
			return nil
		}
		assigned := map[int]bool{}
		var nodes strings.Builder
		for _, id := range slices.Sorted(maps.Keys(c.srv.known)) {
			peer := c.sim.byID(id)
			nodes.WriteString(c.srv.nodeLine(id, c.srv.known[id], peer) + "\n")
			if peer != nil {
				maps.Copy(assigned, peer.Slots)
			}
		}
		state := "ok"
		if len(assigned) < cluster.Slots {
			state = "fail"
		}
		out.ClusterNodes = nodes.String()
		out.ClusterInfo = fmt.Sprintf("cluster_state:%s\r\ncluster_slots_assigned:%d\r\ncluster_known_nodes:%d\r\n",
			state, len(assigned), len(c.srv.known))
		return nil
	})
	return out, err
}

func (c *conn) AskRole(context.Context) (string, error) {
	role := cluster.RolePrimary
	err := c.do("", func() error {
		if c.srv.PrimaryID != "" {
			role = cluster.RoleReplica
		}
		return nil
	})
	return role, err
}

func (c *conn) AskSlots(context.Context) ([]cluster.SlotRange, error) {
	var out []cluster.SlotRange
	err := c.do("", func() error {
		out = cluster.CompactSlots(slices.Sorted(maps.Keys(c.srv.Slots)))
		return nil
	})
	return out, err
}

// Migrations also moves the migrations along: each look at one takes it a
// step closer to its end.
func (c *conn) Migrations(context.Context) ([]cluster.Migration, error) {
	var out []cluster.Migration
	err := c.do("", func() error {
		for _, j := range c.srv.jobs {
			if !j.Terminal() {
				if j.polls--; j.polls < 0 {
					c.finish(j)
				}
			}
			out = append(out, j.Migration)
		}
		return nil
	})
	return out, err
}

func (c *conn) finish(j *job) {
	dst := c.sim.byID(j.Target)
	if j.fail || dst == nil {
		j.State, j.Message = "failed", "the target went away"
		return
	}
	for _, slot := range j.slots {
		c.move(slot, dst)
	}
	j.State = "success"
}

// move hands a slot and its keys to dst. A primary left without slots
// becomes a replica of the one that took its last.
func (c *conn) move(slot int, dst *Server) {
	delete(c.srv.Slots, slot)
	dst.Slots[slot] = true
	dst.Keys[slot] += c.srv.Keys[slot]
	delete(c.srv.Keys, slot)
	if len(c.srv.Slots) == 0 && c.srv != dst {
		for _, srv := range c.sim.servers {
			if srv.PrimaryID == c.srv.ID {
				srv.PrimaryID = dst.ID
			}
		}
		c.srv.PrimaryID = dst.ID
	}
}

func (c *conn) GetConfig(_ context.Context, pattern string) (map[string]string, error) {
	out := map[string]string{}
	err := c.do("", func() error {
		for k, v := range c.srv.config {
			if k == pattern || strings.HasSuffix(k, strings.TrimPrefix(pattern, "*")) {
				out[k] = v
			}
		}
		return nil
	})
	return out, err
}

func (c *conn) SetConfig(_ context.Context, name, value string, rest ...string) error {
	return c.do("", func() error {
		for _, kv := range slices.Collect(slices.Chunk(append([]string{name, value}, rest...), 2)) {
			c.srv.config[kv[0]] = kv[1]
		}
		return nil
	})
}

func (c *conn) Meet(_ context.Context, ip string, _ int) error {
	return c.do("meet "+ip, func() error {
		peer := c.sim.servers[ip]
		if peer == nil {
			return nil // the handshake just never completes
		}
		known := maps.Clone(c.srv.known)
		maps.Copy(known, peer.known)
		known[c.srv.ID], known[peer.ID] = c.srv.IP, peer.IP
		for id := range known {
			if srv := c.sim.byID(id); srv != nil && srv != c.srv && srv != peer {
				for k, addr := range srv.known {
					if _, ok := known[k]; !ok {
						known[k] = addr
					}
				}
			}
		}
		for id := range known {
			if srv := c.sim.byID(id); srv != nil {
				srv.known = maps.Clone(known)
				srv.known[srv.ID] = srv.IP
			}
		}
		return nil
	})
}

func (c *conn) Forget(_ context.Context, id string) error {
	return c.do("forget "+id, func() error {
		if _, ok := c.srv.known[id]; !ok {
			return cluster.Refusal("ERR Unknown node " + id)
		}
		if id == c.srv.PrimaryID {
			return cluster.Refusal("ERR Can't forget my master")
		}
		delete(c.srv.known, id)
		return nil
	})
}

func (c *conn) Replicate(_ context.Context, id string) error {
	return c.do("replicate "+id, func() error {
		if _, ok := c.srv.known[id]; !ok {
			return cluster.Refusal("ERR Unknown node " + id)
		}
		if c.srv.PrimaryID == "" && (len(c.srv.Slots) > 0 || len(c.srv.Keys) > 0) {
			return cluster.Refusal("ERR To set a master the node must be empty and without assigned slots")
		}
		c.srv.PrimaryID = id
		return nil
	})
}

// promote makes the node the primary of its shard, in place of the one it
// replicates.
func (c *conn) promote() {
	old := c.srv.PrimaryID
	c.srv.PrimaryID = ""
	if p := c.sim.byID(old); p != nil {
		c.srv.Slots, p.Slots = p.Slots, map[int]bool{}
		p.PrimaryID = c.srv.ID
	} else {
		for slot := range c.srv.Keys {
			c.srv.Slots[slot] = true
		}
	}
	for _, srv := range c.sim.servers {
		if srv.PrimaryID == old {
			srv.PrimaryID = c.srv.ID
		}
	}
}

func (c *conn) Failover(context.Context) error {
	return c.do("failover", func() error {
		if c.srv.PrimaryID == "" {
			return cluster.Refusal("ERR You should send CLUSTER FAILOVER to a replica")
		}
		if c.sim.byID(c.srv.PrimaryID) == nil {
			return cluster.Refusal("ERR Master is down or failed, please use CLUSTER FAILOVER FORCE")
		}
		if c.sim.RefuseFailovers != nil {
			return c.sim.RefuseFailovers
		}
		if c.sim.HoldFailovers {
			c.sim.held = append(c.sim.held, c)
		} else {
			c.promote()
		}
		return c.sim.LoseFailoverAnswers
	})
}

// LandFailovers completes the failovers HoldFailovers held back.
func (s *Sim) LandFailovers() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, c := range s.held {
		if c.srv.PrimaryID != "" {
			c.promote()
		}
	}
	s.held = nil
	s.replicate()
}

func (c *conn) Takeover(context.Context) error {
	return c.do("takeover", func() error {
		if c.srv.PrimaryID == "" {
			return cluster.Refusal("ERR You should send CLUSTER FAILOVER to a replica")
		}
		c.promote()
		return nil
	})
}

// errStandalone is what the simulated cluster's nodes answer the commands
// of a standalone server: they run cluster mode.
var errStandalone = cluster.Refusal("ERR the simulated nodes run cluster mode")

func (c *conn) ReplicaOf(context.Context, string, int) error { return errStandalone }

func (c *conn) FailoverTo(context.Context, string, int, time.Duration) error { return errStandalone }

func (c *conn) KillClients(context.Context) error { return errStandalone }

func (c *conn) Reset(context.Context) error {
	return c.do("reset", func() error {
		c.srv.PrimaryID, c.srv.Keys = "", map[int]int{}
		c.srv.known = map[string]string{c.srv.ID: c.srv.IP}
		return nil
	})
}

func (c *conn) AddSlots(_ context.Context, ranges []cluster.SlotRange) error {
	return c.do(fmt.Sprintf("addslots %v", ranges), func() error {
		for id := range c.srv.known {
			for _, r := range ranges {
				for slot := r.Start; slot <= r.End; slot++ {
					if p := c.sim.byID(id); p != nil && p.Slots[slot] {
						return cluster.NotReadyf("ERR Slot %d is already busy", slot)
					}
				}
			}
		}
		for _, r := range ranges {
			for slot := r.Start; slot <= r.End; slot++ {
				c.srv.Slots[slot] = true
			}
		}
		return nil
	})
}

func (c *conn) MigrateSlots(_ context.Context, ranges []cluster.SlotRange, to string) error {
	return c.do("migrateslots "+to, func() error {
		c.sim.ids++
		j := &job{polls: c.sim.MigrationPolls, Migration: cluster.Migration{
			Name: fmt.Sprintf("job-%d", c.sim.ids), Operation: "EXPORT", State: "snapshotting", Target: to}}
		for _, r := range ranges {
			for slot := r.Start; slot <= r.End; slot++ {
				if !c.srv.Slots[slot] {
					return fmt.Errorf("ERR Slot %d is not served by this node", slot)
				}
				j.slots = append(j.slots, slot)
			}
		}
		if c.sim.FailMigrations > 0 {
			c.sim.FailMigrations--
			j.fail = true
		}
		c.srv.jobs = append(c.srv.jobs, j)
		return nil
	})
}

func (c *conn) SetSlots(_ context.Context, slots []int, state cluster.SlotState, id string) error {
	return c.do("", func() error {
		if state != cluster.SlotNode {
			return nil
		}
		for _, slot := range slots {
			switch {
			case c.srv.ID == id:
				c.srv.Slots[slot] = true
			case c.srv.Slots[slot] && c.srv.Keys[slot] > 0:
				return fmt.Errorf("ERR Can't assign hashslot %d to a different node while I still hold keys for this hash slot", slot)
			case c.srv.Slots[slot]:
				c.move(slot, c.sim.byID(id))
			}
		}
		return nil
	})
}

func (c *conn) MigrateKeys(_ context.Context, slots []int, ip string, _ int, _ cluster.Auth) ([]int, error) {
	var left []int
	err := c.do("", func() error {
		dst := c.sim.servers[ip]
		if dst == nil {
			return errors.New("IOERR error or timeout connecting to the client")
		}
		for _, slot := range slots {
			if c.srv.Keys[slot] == 0 {
				continue
			}
			n := min(c.sim.KeysPerCall, c.srv.Keys[slot])
			dst.Keys[slot] += n
			if c.srv.Keys[slot] -= n; c.srv.Keys[slot] == 0 {
				delete(c.srv.Keys, slot)
			}
			left = append(left, slot)
		}
		return nil
	})
	return left, err
}
