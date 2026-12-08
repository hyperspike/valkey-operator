package controller

import (
	"testing"

	"k8s.io/apimachinery/pkg/api/equality"

	hyperv1 "hyperspike.io/valkey-operator/api/v1"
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
