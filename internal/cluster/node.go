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
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// The roles as INFO replication, ROLE and CLUSTER NODES name them.
const (
	RolePrimary = "master"
	RoleReplica = "slave"
)

// Node is one of the operator's own pods and what its server reports about
// itself and the cluster.
type Node struct {
	// Conn sends commands to the node. It is nil when the node could not be
	// dialled.
	Conn

	// Name, IP, Host (the Kubernetes node, "" if unscheduled) and Zone (the
	// host's, "" if unknown) are the pod's. Index is its StatefulSet ordinal.
	Name  string
	Index int
	IP    string
	Port  int
	Host  string
	Zone  string
	// Terminating is true when the pod is being deleted.
	Terminating bool

	// Connected is true when the node answered every command of the scrape;
	// Err says why it didn't.
	Connected bool
	Err       error

	// ID is the node's cluster ID, Flags its CLUSTER NODES flags, Primary the
	// ID of its primary when it is a replica, and Slots the hash slots it
	// claims, all in its own view.
	ID      string
	Flags   []string
	Primary string
	Slots   []SlotRange

	// KnownIDs are the node IDs the node's CLUSTER NODES lists, its own
	// included, and KnownIPs the addresses.
	KnownIDs map[string]bool
	KnownIPs map[string]bool
	// PeerAddrs maps each ID the node knows (handshakes aside) to the
	// address it lists it under.
	PeerAddrs map[string]string
	// HandshakeIPs are the addresses the node is in a MEET handshake with.
	HandshakeIPs map[string]bool
	// Peers are the other nodes the node's CLUSTER NODES lists (handshakes
	// aside), by ID.
	Peers map[string]*Peer

	// MajorVersion is the Valkey major version (0 if unknown).
	MajorVersion int
	// Role is the INFO replication role ("" if unknown).
	Role string
	// ReplOffset is the replication offset a replica has processed, 0 for a
	// primary or when unknown.
	ReplOffset int64
	// Synced is true for a replica with a live, fully synced link to its
	// primary (master_link_status up, no sync in progress), and LinkUp for
	// one with a live link at all.
	Synced bool
	LinkUp bool
	// LinkDownFor is how many seconds a replica's link to its primary has
	// been down (master_link_down_since_seconds), -1 when it has had no
	// link since the server started, or when the link is up.
	LinkDownFor int64
	// PrimaryOffset is the replication offset a primary has reached
	// (master_repl_offset), 0 for a replica or when unknown.
	PrimaryOffset int64
	// Loading is true while the server loads its data.
	Loading bool
	// PrimaryHost is the address a replica replicates from, as INFO
	// replication's master_host gives it: for a server of a Valkey with
	// sentinel, its primary's DNS name.
	PrimaryHost string

	// State, SlotsAssigned and KnownNodes are from the node's CLUSTER INFO.
	State         string
	SlotsAssigned int
	KnownNodes    int
}

// OwnsSlots reports whether the node is the primary of a shard. A node
// without slots can call itself a primary too: a fresh one does, until it is
// told whom to replicate.
func (n *Node) OwnsSlots() bool { return n.IsPrimary() && len(n.Slots) > 0 }

// separation ranks how far apart two nodes run: 0 on the same host, 1 on
// different hosts (or when the hosts aren't known), 2 in different zones.
func separation(a, b *Node) int {
	if a.Host == "" || b.Host == "" {
		return 1
	}
	if a.Host == b.Host {
		return 0
	}
	if a.Zone != "" && b.Zone != "" && a.Zone != b.Zone {
		return 2
	}
	return 1
}

// StaleAddress reports whether n lists peer under an address other than the
// peer's pod IP. That happens when every pod restarts at once (hibernation, a
// node reboot): each node comes back knowing the others' IDs at their old
// addresses, and none of them can reach the others until it is told the new
// ones. Only meaningful when nodes announce their pod IPs.
func StaleAddress(n, peer *Node) bool {
	addr, ok := n.PeerAddrs[peer.ID]
	return ok && addr != "" && peer.IP != "" && addr != peer.IP
}

// readInfo fills in what the node's INFO reports.
func (n *Node) readInfo(info string) {
	f := ParseInfo(info)
	n.MajorVersion = parseMajorVersion(f["valkey_version"])
	n.ReplOffset, _ = strconv.ParseInt(f["slave_repl_offset"], 10, 64)
	n.Role = f["role"]
	n.LinkUp = f["role"] == RoleReplica && f["master_link_status"] == "up"
	n.Synced = n.LinkUp && f["master_sync_in_progress"] == "0"
	n.LinkDownFor = -1
	if v, err := strconv.ParseInt(f["master_link_down_since_seconds"], 10, 64); err == nil && !n.LinkUp {
		n.LinkDownFor = v
	}
	if n.Role == RolePrimary {
		n.PrimaryOffset, _ = strconv.ParseInt(f["master_repl_offset"], 10, 64)
	}
	n.Loading = f["loading"] == "1"
	n.PrimaryHost = f["master_host"]
}

// readClusterInfo fills in what the node's CLUSTER INFO reports.
func (n *Node) readClusterInfo(info string) {
	f := ParseInfo(info)
	n.State = f["cluster_state"]
	n.SlotsAssigned, _ = strconv.Atoi(f["cluster_slots_assigned"])
	n.KnownNodes, _ = strconv.Atoi(f["cluster_known_nodes"])
}

// readClusterNodes fills in the node's view of the cluster from its CLUSTER
// NODES. It reports whether the node listed itself, without which the rest
// can't be used.
func (n *Node) readClusterNodes(nodes string) bool {
	n.KnownIDs, n.KnownIPs = map[string]bool{}, map[string]bool{}
	n.PeerAddrs, n.HandshakeIPs = map[string]string{}, map[string]bool{}
	n.Peers = map[string]*Peer{}
	myself := false
	for _, p := range parseClusterNodes(nodes) {
		if p.IP != "" {
			n.KnownIPs[p.IP] = true
		}
		// A handshake entry carries a random placeholder ID that is replaced
		// once the MEET completes; it is not a cluster member.
		if slices.Contains(p.Flags, "handshake") {
			n.HandshakeIPs[p.IP] = true
			continue
		}
		n.KnownIDs[p.ID] = true
		n.PeerAddrs[p.ID] = p.IP
		if !slices.Contains(p.Flags, "myself") {
			n.Peers[p.ID] = p
			continue
		}
		myself = true
		n.ID, n.Flags, n.Primary, n.Slots = p.ID, p.Flags, p.Primary, p.Slots
	}
	return myself
}

// parseClusterNodes parses CLUSTER NODES output. Lines it can't read are
// left out.
func parseClusterNodes(out string) []*Peer {
	var peers []*Peer
	for _, line := range strings.Split(out, "\n") {
		parts := strings.Split(strings.TrimSuffix(strings.TrimPrefix(line, "txt:"), "\r"), " ")
		if len(parts) < 4 {
			continue
		}
		p := &Peer{ID: parts[0], IP: removePort(parts[1]), Host: hostOf(parts[1]), Flags: strings.Split(parts[2], ",")}
		if !p.IsPrimary() {
			p.Primary = parts[3]
		}
		if len(parts) > 8 {
			p.Slots = parseSlotFields(parts[8:])
		}
		peers = append(peers, p)
	}
	return peers
}

// IsPrimary reports whether the node calls itself a primary.
func (n *Node) IsPrimary() bool {
	return slices.Contains(n.Flags, RolePrimary)
}

var podOrdinal = regexp.MustCompile(`-(\d+)$`)

// PodIndex returns the StatefulSet ordinal of a pod, the number its name
// ends in.
func PodIndex(podName string) (int, error) {
	m := podOrdinal.FindStringSubmatch(podName)
	if m == nil {
		return 0, fmt.Errorf("no number found in pod name: %s", podName)
	}
	return strconv.Atoi(m[1])
}

// Peer is one entry of a node's CLUSTER NODES.
type Peer struct {
	ID      string
	IP      string
	Host    string
	Flags   []string
	Primary string
	Slots   []SlotRange
}

func (p *Peer) IsPrimary() bool { return slices.Contains(p.Flags, RolePrimary) }

func (p *Peer) Failing() bool {
	return p.Failed() || slices.Contains(p.Flags, "fail?")
}

// Failed reports a failure the cluster agreed on (fail), not one node's
// suspicion (fail?, PFAIL), which a brief network delay can raise.
func (p *Peer) Failed() bool { return slices.Contains(p.Flags, "fail") }

// hostOf returns the hostname of a CLUSTER NODES address,
// ip:port@cport[,hostname[,aux=value...]], or "".
func hostOf(addr string) string {
	_, rest, ok := strings.Cut(addr, ",")
	if !ok {
		return ""
	}
	host, _, _ := strings.Cut(rest, ",")
	if strings.Contains(host, "=") {
		return ""
	}
	return host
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

// ParseInfo parses INFO output into its key/value pairs.
func ParseInfo(info string) map[string]string {
	out := map[string]string{}
	for _, line := range strings.Split(info, "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(strings.TrimPrefix(line, "txt:")), ":")
		if ok {
			out[k] = v
		}
	}
	return out
}

// removePort returns the IP of a CLUSTER NODES address, ip:port@cport with an
// optional ,hostname. IPv6 addresses are not bracketed, so the port is
// whatever follows the last colon.
func removePort(addr string) string {
	addr, _, _ = strings.Cut(addr, ",")
	addr, _, _ = strings.Cut(addr, "@")
	if i := strings.LastIndex(addr, ":"); i >= 0 {
		addr = addr[:i]
	}
	return strings.Trim(addr, "[]")
}

// SlotsAssigned returns the number of assigned slots in CLUSTER INFO output.
func SlotsAssigned(info string) int {
	n := &Node{}
	n.readClusterInfo(info)
	return n.SlotsAssigned
}
