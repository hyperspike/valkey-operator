package controller

import (
	"testing"
	"time"

	"k8s.io/apimachinery/pkg/api/equality"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	hyperv1 "hyperspike.io/valkey-operator/api/v1"
	globalcfg "hyperspike.io/valkey-operator/cfg"
	"hyperspike.io/valkey-operator/internal/cluster"
)

func TestNodeStatusesCluster(t *testing.T) {
	nodes := []*cluster.Node{
		{Name: "vk-0", Index: 0, ID: "a", Connected: true, Flags: []string{"myself", "master"},
			Slots: []cluster.SlotRange{{Start: 0, End: 16383}}, Host: "h1", Zone: "z1"},
		{Name: "vk-1", Index: 1, ID: "b", Connected: true, Flags: []string{"myself", "slave"},
			Primary: "a", Synced: true, Host: "h2", Zone: "z2", ReplOffset: 99},
		{Name: "vk-2", Index: 2, ID: "c", Connected: true, Flags: []string{"myself", "slave"},
			Primary: "gone"},
		{Name: "vk-10", Index: 10, Connected: false, Host: "h3"},
	}
	want := []hyperv1.NodeStatus{
		{Name: "vk-0", ID: "a", Role: "primary", Slots: "0-16383", Reachable: true, Host: "h1", Zone: "z1"},
		{Name: "vk-1", ID: "b", Role: "replica", Primary: "vk-0", Synced: true, Reachable: true, Host: "h2", Zone: "z2"},
		{Name: "vk-2", ID: "c", Role: "replica", Primary: "gone", Reachable: true},
		{Name: "vk-10", Host: "h3"},
	}
	got := nodeStatuses(&cluster.Snapshot{Nodes: nodes})
	if !equality.Semantic.DeepEqual(got, want) {
		t.Errorf("nodeStatuses:\n got %+v\nwant %+v", got, want)
	}

	// The replication offset moves on every read; it must not cause a write.
	v := &hyperv1.Valkey{Status: hyperv1.ValkeyStatus{Nodes: got}}
	nodes[1].ReplOffset = 12345
	if setNodeStatus(v, nodeStatuses(&cluster.Snapshot{Nodes: nodes})) {
		t.Error("a replication offset change must not change status.nodes")
	}
	nodes[1].Synced = false
	if !setNodeStatus(v, nodeStatuses(&cluster.Snapshot{Nodes: nodes})) || v.Status.Nodes[1].Synced {
		t.Error("a replica losing sync must change status.nodes")
	}
}

func TestNodeStatusesStandalone(t *testing.T) {
	nodes := []*cluster.Node{
		{Name: "vk-0", Connected: true, Role: "master"},
	}
	got := nodeStatuses(&cluster.Snapshot{Nodes: nodes, Standalone: true})
	want := []hyperv1.NodeStatus{{Name: "vk-0", Role: "primary", Reachable: true}}
	if !equality.Semantic.DeepEqual(got, want) {
		t.Errorf("nodeStatuses standalone = %+v, want %+v", got, want)
	}
	if nodeStatuses(&cluster.Snapshot{Standalone: true}) != nil {
		t.Error("no pods must give no nodes")
	}
}

func TestNodeProbeTracker(t *testing.T) {
	var tr nodeProbeTracker
	a := &hyperv1.Valkey{ObjectMeta: metav1.ObjectMeta{Namespace: "ns", Name: "a"}}
	b := &hyperv1.Valkey{ObjectMeta: metav1.ObjectMeta{Namespace: "ns", Name: "b"}}
	now := time.Now()
	if !tr.due(a, now, nodeProbeInterval) {
		t.Fatal("first probe of a should be due")
	}
	if tr.due(a, now.Add(nodeProbeInterval/2), nodeProbeInterval) {
		t.Error("probe of a within the interval should not be due")
	}
	if !tr.due(b, now.Add(time.Second), nodeProbeInterval) {
		t.Error("b is throttled separately from a")
	}
	if !tr.due(a, now.Add(nodeProbeInterval), nodeProbeInterval) {
		t.Error("probe of a after the interval should be due")
	}
	tr.probed(a, now.Add(2*nodeProbeInterval))
	if tr.due(a, now.Add(2*nodeProbeInterval+time.Second), nodeProbeInterval) {
		t.Error("an unthrottled probe should restart the interval")
	}
}

func TestNodeStatusRefreshConfig(t *testing.T) {
	r := &ValkeyReconciler{}
	if got := r.nodeStatusRefresh(); got != globalcfg.DefaultNodeStatusRefresh {
		t.Errorf("no config: got %v, want %v", got, globalcfg.DefaultNodeStatusRefresh)
	}
	r.GlobalConfig = &globalcfg.Config{NodeStatusRefresh: 0}
	if got := r.nodeStatusRefresh(); got != 0 {
		t.Errorf("disabled: got %v, want 0", got)
	}
}
