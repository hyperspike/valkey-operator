package controller

import (
	"testing"
	"time"

	"k8s.io/apimachinery/pkg/api/equality"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	hyperv1 "hyperspike.io/valkey-operator/api/v1"
	globalcfg "hyperspike.io/valkey-operator/cfg"
)

func TestFormatSlots(t *testing.T) {
	tests := []struct {
		in   []slotRange
		want string
	}{
		{nil, ""},
		{[]slotRange{{0, 5460}}, "0-5460"},
		{[]slotRange{{7, 7}}, "7"},
		{[]slotRange{{0, 100}, {200, 200}, {300, 400}}, "0-100,200,300-400"},
	}
	for _, tt := range tests {
		if got := formatSlots(tt.in); got != tt.want {
			t.Errorf("formatSlots(%v) = %q, want %q", tt.in, got, tt.want)
		}
	}
}

func TestNodeStatusesCluster(t *testing.T) {
	nodes := map[string]*valkeyNode{
		"vk-10": {name: "vk-10", index: 10, connected: false, host: "h3"},
		"vk-1": {name: "vk-1", index: 1, id: "b", connected: true, flags: []string{"myself", "slave"},
			primary: "a", synced: true, host: "h2", zone: "z2", replOffset: 99},
		"vk-0": {name: "vk-0", index: 0, id: "a", connected: true, flags: []string{"myself", "master"},
			slots: []slotRange{{0, 16383}}, host: "h1", zone: "z1"},
		"vk-2": {name: "vk-2", index: 2, id: "c", connected: true, flags: []string{"myself", "slave"},
			primary: "gone"},
	}
	want := []hyperv1.NodeStatus{
		{Name: "vk-0", ID: "a", Role: "primary", Slots: "0-16383", Reachable: true, Host: "h1", Zone: "z1"},
		{Name: "vk-1", ID: "b", Role: "replica", Primary: "vk-0", Synced: true, Reachable: true, Host: "h2", Zone: "z2"},
		{Name: "vk-2", ID: "c", Role: "replica", Primary: "gone", Reachable: true},
		{Name: "vk-10", Host: "h3"},
	}
	got := nodeStatuses(nodes, false)
	if !equality.Semantic.DeepEqual(got, want) {
		t.Errorf("nodeStatuses:\n got %+v\nwant %+v", got, want)
	}

	// The replication offset moves on every read; it must not cause a write.
	v := &hyperv1.Valkey{Status: hyperv1.ValkeyStatus{Nodes: got}}
	nodes["vk-1"].replOffset = 12345
	if setNodeStatus(v, nodeStatuses(nodes, false)) {
		t.Error("a replication offset change must not change status.nodes")
	}
	nodes["vk-1"].synced = false
	if !setNodeStatus(v, nodeStatuses(nodes, false)) || v.Status.Nodes[1].Synced {
		t.Error("a replica losing sync must change status.nodes")
	}
}

func TestNodeStatusesStandalone(t *testing.T) {
	nodes := map[string]*valkeyNode{
		"vk-0": {name: "vk-0", connected: true, role: "master"},
	}
	got := nodeStatuses(nodes, true)
	want := []hyperv1.NodeStatus{{Name: "vk-0", Role: "primary", Reachable: true}}
	if !equality.Semantic.DeepEqual(got, want) {
		t.Errorf("nodeStatuses standalone = %+v, want %+v", got, want)
	}
	if nodeStatuses(nil, true) != nil {
		t.Error("no pods must give no nodes")
	}
}

func TestNodeProbeTracker(t *testing.T) {
	var tr nodeProbeTracker
	a := &hyperv1.Valkey{ObjectMeta: metav1.ObjectMeta{Namespace: "ns", Name: "a"}}
	b := &hyperv1.Valkey{ObjectMeta: metav1.ObjectMeta{Namespace: "ns", Name: "b"}}
	now := time.Now()
	if !tr.due(a, now) {
		t.Fatal("first probe of a should be due")
	}
	if tr.due(a, now.Add(nodeProbeInterval/2)) {
		t.Error("probe of a within the interval should not be due")
	}
	if !tr.due(b, now.Add(time.Second)) {
		t.Error("b is throttled separately from a")
	}
	if !tr.due(a, now.Add(nodeProbeInterval)) {
		t.Error("probe of a after the interval should be due")
	}
	tr.probed(a, now.Add(2*nodeProbeInterval))
	if tr.due(a, now.Add(2*nodeProbeInterval+time.Second)) {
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
