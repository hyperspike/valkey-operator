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
	"cmp"
	"context"
	"fmt"
	"net"
	"slices"
	"strconv"
	"sync"
)

// Pod is a pod to observe.
type Pod struct {
	Name, IP, Host, Zone string
	// Index is the node's index in its Valkey: the StatefulSet ordinal, or
	// the node label of a PerNode pod.
	Index       int
	Terminating bool
}

// Dialer returns a connection to the server at addr.
type Dialer func(ctx context.Context, addr string) (Conn, error)

// Snapshot is what the pods reported when they were asked: observed state
// only, nothing that is desired or planned.
type Snapshot struct {
	// Nodes has every pod, the unreachable ones included, by ordinal.
	Nodes []*Node
	// Standalone is true for servers that run with cluster mode off.
	Standalone bool
	// IncompleteScrape is true when a pod did not answer.
	IncompleteScrape bool
}

// Observe asks every pod, all at once, what it knows. A pod that has no
// address yet or doesn't answer is in the snapshot unconnected.
func Observe(ctx context.Context, pods []Pod, port int, standalone bool, dial Dialer) (*Snapshot, error) {
	s := &Snapshot{Standalone: standalone, Nodes: make([]*Node, 0, len(pods))}
	for _, p := range pods {
		s.Nodes = append(s.Nodes, &Node{Name: p.Name, Index: p.Index, IP: p.IP, Port: port,
			Host: p.Host, Zone: p.Zone, Terminating: p.Terminating})
	}
	slices.SortFunc(s.Nodes, func(a, b *Node) int { return cmp.Compare(a.Index, b.Index) })

	var wg sync.WaitGroup
	for _, n := range s.Nodes {
		wg.Go(func() {
			n.Err = n.observe(ctx, standalone, dial)
			n.Connected = n.Err == nil
		})
	}
	wg.Wait()
	s.IncompleteScrape = slices.ContainsFunc(s.Nodes, func(n *Node) bool { return !n.Connected })
	return s, nil
}

func (n *Node) observe(ctx context.Context, standalone bool, dial Dialer) error {
	if n.IP == "" {
		return fmt.Errorf("the pod has no IP yet")
	}
	conn, err := dial(ctx, net.JoinHostPort(n.IP, strconv.Itoa(n.Port)))
	if err != nil {
		return err
	}
	n.Conn = conn
	out, err := conn.Scrape(ctx, !standalone)
	n.readInfo(out.Info)
	if err != nil {
		return err
	}
	if standalone {
		return nil
	}
	n.readClusterInfo(out.ClusterInfo)
	if !n.readClusterNodes(out.ClusterNodes) {
		return fmt.Errorf("the node does not list itself in CLUSTER NODES")
	}
	return nil
}

// Connected returns the nodes that answered.
func (s *Snapshot) Connected() []*Node {
	out := make([]*Node, 0, len(s.Nodes))
	for _, n := range s.Nodes {
		if n.Connected {
			out = append(out, n)
		}
	}
	return out
}

// running returns the nodes whose pod has an address and isn't going away.
func (s *Snapshot) running() []*Node {
	out := make([]*Node, 0, len(s.Nodes))
	for _, n := range s.Nodes {
		if n.IP != "" && !n.Terminating {
			out = append(out, n)
		}
	}
	return out
}

// Unhealthy returns why the cluster isn't healthy, or "": there must be pods
// running pods, each sees the cluster ok with every slot owned, and each
// knows exactly known nodes. Every node must agree: right after a scale down
// a removed node can linger in some nodes' views while others have already
// forgotten it. A negative known leaves that count to the caller (see
// KnownNodes): the nodes of a global Valkey's other members are part of it.
func (s *Snapshot) Unhealthy(pods, known int) string {
	running := s.running()
	if len(running) != pods {
		return fmt.Sprintf("%d of %d pods have an IP", len(running), pods)
	}
	for _, n := range running {
		switch {
		case !n.Connected:
			return fmt.Sprintf("%s unreachable: %v", n.Name, n.Err)
		case s.Standalone:
			if n.Loading {
				return n.Name + ": still loading its data"
			}
		case n.State != "ok":
			return n.Name + ": cluster_state is " + n.State
		case n.SlotsAssigned != Slots:
			return fmt.Sprintf("%s: only %d slots assigned", n.Name, n.SlotsAssigned)
		case known >= 0 && n.KnownNodes != known:
			return fmt.Sprintf("%s: cluster knows %d nodes, expected %d", n.Name, n.KnownNodes, known)
		}
	}
	return ""
}

// Serving reports whether the cluster serves every key although it may not
// have the shape it should: pods pods or more run, each of them answers, and
// those that are part of the cluster see it ok with every slot owned. A node
// that has yet to join has no say.
func (s *Snapshot) Serving(pods int) bool {
	running := s.running()
	if s.Standalone || len(running) < pods {
		return false
	}
	members := 0
	for _, n := range running {
		if !n.Connected {
			return false
		}
		if n.IsPrimary() && !n.OwnsSlots() {
			continue
		}
		if n.State != "ok" || n.SlotsAssigned != Slots {
			return false
		}
		members++
	}
	return members > 0
}

// KnownNodes returns how many nodes each running pod knows.
func (s *Snapshot) KnownNodes() []int {
	running := s.running()
	out := make([]int, 0, len(running))
	for _, n := range running {
		out = append(out, n.KnownNodes)
	}
	return out
}

// Unreplicated returns why a pod can't be taken away without risk to a
// shard's data, or "": the pods must hold the primaries of exactly shards
// shards, and every other pod must be a fully synced replica. A node is a
// primary if it owns slots, whatever role INFO gives it: a fresh node calls
// itself one too. A negative shards skips the count, for a member of a global
// Valkey, whose primaries may all be elsewhere.
func (s *Snapshot) Unreplicated(shards int) string {
	primaries := 0
	for _, n := range s.running() {
		switch {
		case !n.Connected:
			return fmt.Sprintf("%s unreachable: %v", n.Name, n.Err)
		case s.Standalone:
			// The replicas of a Valkey with sentinel.
			switch {
			case n.Role == RolePrimary:
				primaries++
			case n.Role != RoleReplica:
				return fmt.Sprintf("%s reports role %q", n.Name, n.Role)
			case !n.Synced:
				return n.Name + " is not in sync with its primary"
			}
		case n.OwnsSlots():
			primaries++
		case n.IsPrimary():
			return n.Name + " is a primary without slots"
		case !n.Synced:
			return n.Name + " is not in sync with its primary"
		}
	}
	if shards >= 0 && primaries != shards {
		return fmt.Sprintf("%d primaries, want %d", primaries, shards)
	}
	return ""
}
