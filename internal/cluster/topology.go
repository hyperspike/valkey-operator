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

import "sort"

// Meet is a CLUSTER MEET to send.
type Meet struct {
	Node, Peer *Node
	// Moved is true when Node knows Peer, at an address it no longer has.
	Moved bool
}

// PlanMeets returns the introductions that make every node know every other.
// MEET on an address that is already known still starts a new handshake (a
// transient extra node), so only strangers are met. They are matched on the
// node ID: the address a peer is listed under is the one it announces (a
// LoadBalancer IP with external access), not necessarily its pod IP.
// KnownIPs still catches a handshake that an earlier MEET to the pod IP
// started and has not finished.
//
// With podAddrs (the nodes announce their pod IPs) a known peer listed at an
// old pod IP is met again at its new one: Valkey updates the address of a
// node it already knows when the handshake reaches it there.
func PlanMeets(nodes []*Node, podAddrs bool) []Meet {
	var meets []Meet
	for _, n := range nodes {
		for _, peer := range nodes {
			switch {
			case n == peer:
			case n.KnownIDs[peer.ID]:
				if podAddrs && StaleAddress(n, peer) && !n.HandshakeIPs[peer.IP] {
					meets = append(meets, Meet{Node: n, Peer: peer, Moved: true})
				}
			case !n.KnownIPs[peer.IP]:
				meets = append(meets, Meet{Node: n, Peer: peer})
			}
		}
	}
	return meets
}

// StaleIDs returns the IDs the nodes list that are not in live.
// Matching on IDs rather than addresses means a pod that restarted with a
// new IP is never among them.
func StaleIDs(nodes []*Node, live map[string]bool) map[string]bool {
	stale := map[string]bool{}
	for _, n := range nodes {
		for id := range n.KnownIDs {
			if !live[id] {
				stale[id] = true
			}
		}
	}
	return stale
}

// SortedIDs returns the keys of ids in order.
func SortedIDs[V any](ids map[string]V) []string {
	out := make([]string, 0, len(ids))
	for id := range ids {
		out = append(out, id)
	}
	sort.Strings(out)
	return out
}
