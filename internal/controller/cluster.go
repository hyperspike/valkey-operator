package controller

import (
	"fmt"
	"regexp"
	"slices"
	"strconv"

	valkeyClient "github.com/valkey-io/valkey-go"
)

// valkeyCluster represents a Valkey cluster. It contains a list of shards, each with its own nodes.
type valkeyCluster struct {
	shards []*valkeyShard
}

// valkeyShard represents a shard in the Valkey cluster. It contains slot information and a list of nodes.
type valkeyShard struct {
	id      int
	slotMin int
	slotMax int
	nodes   []*valkeyNode
}

// valkeyNode represents a node in the Valkey cluster.
type valkeyNode struct {
	// id is the node id in the Valkey cluster
	id string
	// name is the pod name in Kubernetes
	name string
	// ip is the pod ip in Kubernetes
	ip string
	// port is the port of the Valkey service
	port int
	// flags are the Valkey flags for this pod
	flags []string
	// primary is the id of the primary node when this node is a replica
	primary string
	// connected is true when the pod is reachable from the operator
	connected bool
	// shard is the id of the shard this node belongs to
	shard int
	// client is the Valkey client for this node, if connected.
	client valkeyClient.Client
	// index is the StatefulSet ordinal of the pod.
	index int
	// slots are the hash slots this node claims in its own view.
	slots []slotRange
	// knownIDs are the node IDs this node's CLUSTER NODES lists, itself included.
	knownIDs map[string]bool
	// knownIPs are the peer addresses this node's CLUSTER NODES lists.
	knownIPs map[string]bool
	// peerAddrs maps each peer ID this node knows (handshakes aside) to the
	// address it lists it under.
	peerAddrs map[string]string
	// handshakeIPs are the addresses this node is in a MEET handshake with.
	handshakeIPs map[string]bool
	// majorVersion is the Valkey major version the node runs (0 if unknown).
	majorVersion int
	// replOffset is the replication offset a replica has processed
	// (slave_repl_offset), 0 for a primary or when unknown.
	replOffset int64
	// synced is true for a replica with a live, fully synced link to its
	// primary (master_link_status up, no sync in progress).
	synced bool
	// role is the INFO replication role, master or slave ("" if unknown).
	role string
	// host is the Kubernetes node the pod runs on ("" if unscheduled).
	host string
	// zone is the host's topology.kubernetes.io/zone ("" if unknown).
	zone string
	// peers are the other nodes this node's CLUSTER NODES lists (handshakes
	// aside), by ID, with the hostname they announce and the slots they own.
	peers map[string]*peerInfo
}

// separation ranks how far apart two nodes run: 0 on the same host, 1 on
// different hosts (or when the hosts aren't known), 2 in different zones.
func separation(a, b *valkeyNode) int {
	if a.host == "" || b.host == "" {
		return 1
	}
	if a.host == b.host {
		return 0
	}
	if a.zone != "" && b.zone != "" && a.zone != b.zone {
		return 2
	}
	return 1
}

// staleAddress reports whether n lists peer under an address other than the
// peer's pod IP. That happens when every pod restarts at once (hibernation, a
// node reboot): each node comes back knowing the others' IDs at their old
// addresses, and none of them can reach the others until it is told the new
// ones. Only meaningful when nodes announce their pod IPs.
func staleAddress(n, peer *valkeyNode) bool {
	addr, ok := n.peerAddrs[peer.id]
	return ok && addr != "" && peer.ip != "" && addr != peer.ip
}

// readInfo fills in what the node's INFO output reports: its version,
// replication offset and sync state, and port.
func (vn *valkeyNode) readInfo(info string) error {
	f := infoFields(info)
	if v, ok := f["valkey_version"]; ok {
		vn.majorVersion = parseMajorVersion(v)
	}
	if v, ok := f["slave_repl_offset"]; ok {
		if off, err := strconv.ParseInt(v, 10, 64); err == nil {
			vn.replOffset = off
		}
	}
	vn.role = f["role"]
	vn.synced = f["role"] == infoRoleReplica && f["master_link_status"] == "up" && f["master_sync_in_progress"] == "0"
	if v, ok := f["tcp_port"]; ok {
		port, err := strconv.Atoi(v)
		if err != nil {
			return fmt.Errorf("parsing tcp_port %q: %w", v, err)
		}
		vn.port = port
	}
	return nil
}

// isPrimary checks if this node is a primary node for the shard in the Valkey cluster.
func (vn *valkeyNode) isPrimary() bool {
	return slices.Contains(vn.flags, "master")
}

// stsPodIndex extracts the pod index number from the pod name. The pod name is expected to be in
// the format <name>-<number>. The pod index is the pod number from a StatefulSet.
func stsPodIndex(podName string) (int, error) {
	pattern := `.*-(\d+)$`
	re := regexp.MustCompile(pattern)

	matches := re.FindStringSubmatch(podName)
	if len(matches) < 2 {
		return 0, fmt.Errorf("no number found in pod name: %s", podName)
	}

	// Convert the captured group to an integer
	var number int
	_, err := fmt.Sscanf(matches[1], "%d", &number)
	if err != nil {
		return 0, fmt.Errorf("failed to parse number: %w", err)
	}

	return number, nil
}
