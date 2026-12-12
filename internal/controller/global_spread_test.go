package controller

import (
	"context"
	"errors"
	"os/exec"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/tools/events"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	hyperv1 "hyperspike.io/valkey-operator/api/v1"
	"hyperspike.io/valkey-operator/internal/cluster"
	"hyperspike.io/valkey-operator/internal/resources"
)

// spreadGlobal is a placement Spread context over east, north and west,
// whose shards 0, 1 and 2 belong to east, north and west.
func spreadGlobal(member string) *globalContext {
	_, g, gc := testGlobal(member)
	gc.spec.Members = append(g.Spec.Members, hyperv1.GlobalMember{Name: "north"})
	gc.spec.Placement = hyperv1.GlobalPlacementSpread
	return gc
}

func TestShardMember(t *testing.T) {
	g := spreadGlobal("east")
	// Name order, not spec order (east, west, north).
	for i, want := range []string{"east", "north", "west", "east"} {
		if got := g.shardMember(i); got != want {
			t.Errorf("shardMember(%d) = %s, want %s", i, got, want)
		}
	}
	if !g.spread() || g.promotes() {
		t.Errorf("spread %t promotes %t, want a spread member that never promotes", g.spread(), g.promotes())
	}
	g.spec.Placement = hyperv1.GlobalPlacementHome
	if !g.promotes() {
		t.Error("the home of placement Home promotes")
	}
}

func TestPlanSpread(t *testing.T) {
	// West's view: shard 2 belongs to west, but an election left it on
	// east's e2, which west's cache-2 replicates and has caught up with.
	g := spreadGlobal("west")
	foreign := map[string]*cluster.Peer{
		"e0": primaryPeer("e0", 0),
		"n1": primaryPeer("n1", 1),
		"e2": primaryPeer("e2", 2),
	}
	nodes := []*cluster.Node{
		{ID: "w0", Name: "cache-0", Index: 0, Primary: "e0", Synced: true}, // right
		{ID: "w1", Name: "cache-1", Index: 1},                              // fresh
		{ID: "w2", Name: "cache-2", Index: 2, Primary: "e2", Synced: true}, // belongs here
		{ID: "w3", Name: "cache-3", Index: 3, Primary: "n1"},               // wrong shard
	}
	claims := map[string]homeClaim{"e2": {"east", 1, "east"}}
	plan := planSpread(g, nodes, clusterPeers(nodes, foreign), claims, 3, false)
	if len(plan.failover) != 1 || plan.failover[0].Name != "cache-2" {
		t.Errorf("failover = %v, want cache-2", plan.failover)
	}
	want := map[string]string{"cache-1": "n1", "cache-3": "e0"}
	if len(plan.replicate) != len(want) {
		t.Errorf("replicate = %v, want %v", plan.replicate, want)
	}
	for n, p := range plan.replicate {
		if want[n.Name] != p.ID {
			t.Errorf("%s -> %s, want %s", n.Name, p.ID, want[n.Name])
		}
	}
	if len(plan.waiting) != 0 {
		t.Errorf("waiting = %v", plan.waiting)
	}

	// The primary's claim can't be read: its member may be newer.
	plan = planSpread(g, nodes, clusterPeers(nodes, foreign), nil, 3, false)
	if len(plan.failover) != 0 || len(plan.waiting) != 1 || !strings.Contains(plan.waiting[0], "can't be read") {
		t.Errorf("unknown claim: plan = %+v", plan)
	}

	// Not synced yet: wait for it.
	nodes[2].Synced = false
	plan = planSpread(g, nodes, clusterPeers(nodes, foreign), claims, 3, false)
	if len(plan.failover) != 0 || len(plan.waiting) != 1 || !strings.Contains(plan.waiting[0], "not a synced replica") {
		t.Errorf("unsynced: plan = %+v", plan)
	}
	nodes[2].Synced = true

	// Fenced: no shard moves, replicas are still pointed right.
	g.fenced = true
	plan = planSpread(g, nodes, clusterPeers(nodes, foreign), claims, 3, false)
	if len(plan.failover) != 0 || len(plan.replicate) != 2 {
		t.Errorf("fenced: plan = %+v, want only replicas", plan)
	}
	g.fenced = false

	// A failing primary is left to Valkey's election.
	foreign["e2"].Flags = []string{"master", "fail"}
	plan = planSpread(g, nodes, clusterPeers(nodes, foreign), claims, 3, false)
	if len(plan.failover) != 0 || len(plan.waiting) != 1 || !strings.Contains(plan.waiting[0], "shard 2 has no healthy primary") {
		t.Errorf("failing: plan = %+v", plan)
	}
	foreign["e2"].Flags = []string{"master"}

	// A local node that owns slots (west's own shard) is left alone, and
	// a shard that is already home needs nothing.
	foreign["e2"].Slots = nil
	foreign["e2"].Flags = []string{"slave"}
	nodes[2].Slots, nodes[2].Flags, nodes[2].Primary = []cluster.SlotRange{cluster.ShardSlotRange(2, 3)}, []string{"master"}, ""
	plan = planSpread(g, nodes, clusterPeers(nodes, foreign), claims, 3, false)
	if len(plan.failover) != 0 || len(plan.waiting) != 0 {
		t.Errorf("settled: plan = %+v", plan)
	}
	if _, ok := plan.replicate[nodes[2]]; ok {
		t.Error("a slot-owning node is told to replicate")
	}
}

func TestPlanSpreadLocalPrimary(t *testing.T) {
	// East's shard 0 is on its own cache-3 (a preStop failover): it moves
	// to cache-0, the pod it belongs on, with no claim needed.
	g := spreadGlobal("east")
	nodes := []*cluster.Node{
		{ID: "e0", Name: "cache-0", Index: 0, Primary: "e3", Synced: true},
		{ID: "e3", Name: "cache-3", Index: 3, Flags: []string{"master"}, Slots: []cluster.SlotRange{cluster.ShardSlotRange(0, 3)}},
	}
	foreign := map[string]*cluster.Peer{"n1": primaryPeer("n1", 1), "w2": primaryPeer("w2", 2)}
	plan := planSpread(g, nodes, clusterPeers(nodes, foreign), nil, 3, false)
	if len(plan.failover) != 1 || plan.failover[0].Name != "cache-0" {
		t.Errorf("failover = %v, want cache-0", plan.failover)
	}

	// Not while cache-0 is being deleted, though it still answers.
	nodes[0].Terminating = true
	plan = planSpread(g, nodes, clusterPeers(nodes, foreign), nil, 3, false)
	if len(plan.failover) != 0 || len(plan.waiting) != 1 || !strings.Contains(plan.waiting[0], "being deleted") {
		t.Errorf("terminating: plan = %+v", plan)
	}
	nodes[0].Terminating = false

	// While the pods are rolled it stays where the rollout handed it, synced
	// or not; a shard in another member still comes back.
	for _, synced := range []bool{true, false} {
		nodes[0].Synced = synced
		plan = planSpread(g, nodes, clusterPeers(nodes, foreign), nil, 3, true)
		if len(plan.failover) != 0 || len(plan.waiting) != 0 {
			t.Errorf("rolling (synced %v): plan = %+v, want the shard left alone", synced, plan)
		}
	}
	nodes[0].Primary, nodes[0].Synced = "w0", true
	nodes[1].Slots, nodes[1].Flags, nodes[1].Primary = nil, []string{"slave"}, "w0"
	foreign["w0"] = primaryPeer("w0", 0)
	plan = planSpread(g, nodes, clusterPeers(nodes, foreign), map[string]homeClaim{"w0": {"west", 1, "east"}}, 3, true)
	if len(plan.failover) != 1 || plan.failover[0].Name != "cache-0" {
		t.Errorf("rolling, shard in another member: failover = %v, want cache-0", plan.failover)
	}
}

func TestSlotsAssigned(t *testing.T) {
	if slotsAssigned([]*cluster.Node{{Name: "cache-0"}}, map[string]*cluster.Peer{"x": {ID: "x", Flags: []string{"master"}}}) {
		t.Error("no node owns slots")
	}
	if !slotsAssigned(nil, map[string]*cluster.Peer{"x": primaryPeer("x", 0)}) {
		t.Error("a foreign primary owns slots")
	}
	if !slotsAssigned([]*cluster.Node{{Name: "cache-0", Slots: []cluster.SlotRange{{Start: 0, End: 1}}}}, nil) {
		t.Error("a local node owns slots")
	}
}

func TestForeignOwnsSlots(t *testing.T) {
	if foreignOwnsSlots(map[string]*cluster.Peer{"x": {ID: "x", Flags: []string{"master"}}}) {
		t.Error("no foreign primary owns slots")
	}
	if !foreignOwnsSlots(map[string]*cluster.Peer{"x": primaryPeer("x", 0)}) {
		t.Error("a foreign primary owns slots")
	}
}

func TestClusterSlotsAssigned(t *testing.T) {
	info := "cluster_state:fail\r\ncluster_slots_assigned:5461\r\ncluster_slots_ok:5461\r\n"
	if n := cluster.SlotsAssigned(info); n != 5461 {
		t.Errorf("slots assigned = %d, want 5461", n)
	}
	if n := cluster.SlotsAssigned("cluster_state:fail\r\n"); n != 0 {
		t.Errorf("slots assigned = %d, want 0", n)
	}
}

func lbFixture(t *testing.T, objs ...client.Object) (*ValkeyReconciler, client.Client, *globalContext, *hyperv1.Valkey) {
	t.Helper()
	vk, g, gc := testGlobal("east")
	vk.Spec.Replicas = 1
	gc.spec.Network = hyperv1.GlobalNetworkLoadBalancer
	gc.spec.LoadBalancer = &hyperv1.GlobalLoadBalancer{Annotations: map[string]string{"lb.example/internal": "true"}}
	gc.obj = g
	s := runtime.NewScheme()
	if err := clientgoscheme.AddToScheme(s); err != nil {
		t.Fatal(err)
	}
	if err := hyperv1.AddToScheme(s); err != nil {
		t.Fatal(err)
	}
	c := fake.NewClientBuilder().WithScheme(s).WithObjects(append(objs, vk, g)...).Build()
	return &ValkeyReconciler{Client: c, Scheme: s, Recorder: events.NewFakeRecorder(50)}, c, gc, vk
}

func TestUpsertGlobalLBServices(t *testing.T) {
	ctx := context.Background()
	stale := &corev1.Service{ObjectMeta: metav1.ObjectMeta{Name: "cache-global-9", Namespace: "cache",
		Labels: resources.ComponentSelector(&hyperv1.Valkey{ObjectMeta: metav1.ObjectMeta{Name: "cache"}}, resources.GlobalLBComponent)}}
	r, c, g, vk := lbFixture(t, stale)
	if err := r.upsertGlobalLBServices(ctx, vk, g); err != nil {
		t.Fatal(err)
	}
	list := &corev1.ServiceList{}
	if err := c.List(ctx, list, client.InNamespace("cache")); err != nil {
		t.Fatal(err)
	}
	// 3 shards with 1 replica each: a Service for every one of the 6 pods.
	if len(list.Items) != 6 {
		t.Fatalf("%d Services, want 6 (the one of pod 9 deleted)", len(list.Items))
	}
	svc := &corev1.Service{}
	if err := c.Get(ctx, client.ObjectKey{Name: "cache-global-4", Namespace: "cache"}, svc); err != nil {
		t.Fatal(err)
	}
	if svc.Spec.Type != corev1.ServiceTypeLoadBalancer || !svc.Spec.PublishNotReadyAddresses ||
		svc.Spec.Selector["statefulset.kubernetes.io/pod-name"] != "cache-4" ||
		svc.Annotations["lb.example/internal"] != "true" || len(svc.Spec.Ports) != 2 || svc.Spec.Ports[1].Port != 16379 {
		t.Errorf("service = %+v", svc)
	}

	// An allocated node port survives the next reconcile.
	svc.Spec.Ports[0].NodePort = 31000
	if err := c.Update(ctx, svc); err != nil {
		t.Fatal(err)
	}
	if err := r.upsertGlobalLBServices(ctx, vk, g); err != nil {
		t.Fatal(err)
	}
	if err := c.Get(ctx, client.ObjectKey{Name: "cache-global-4", Namespace: "cache"}, svc); err != nil {
		t.Fatal(err)
	}
	if svc.Spec.Ports[0].NodePort != 31000 {
		t.Errorf("node port = %d, want 31000 kept", svc.Spec.Ports[0].NodePort)
	}
}

func TestUpsertGlobalLBServicesKeepsDrainingPods(t *testing.T) {
	ctx := context.Background()
	sel := resources.ComponentSelector(&hyperv1.Valkey{ObjectMeta: metav1.ObjectMeta{Name: "cache"}}, resources.GlobalLBComponent)
	draining := &corev1.Service{ObjectMeta: metav1.ObjectMeta{Name: "cache-global-6", Namespace: "cache", Labels: sel},
		Spec:   corev1.ServiceSpec{Selector: map[string]string{"statefulset.kubernetes.io/pod-name": "cache-6"}},
		Status: corev1.ServiceStatus{LoadBalancer: corev1.LoadBalancerStatus{Ingress: []corev1.LoadBalancerIngress{{IP: "10.59.1.6"}}}}}
	gone := &corev1.Service{ObjectMeta: metav1.ObjectMeta{Name: "cache-global-7", Namespace: "cache", Labels: sel}}
	pod := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "cache-6", Namespace: "cache"}}
	r, c, g, vk := lbFixture(t, draining, gone, pod)
	if err := r.upsertGlobalLBServices(ctx, vk, g); err != nil {
		t.Fatal(err)
	}
	if err := c.Get(ctx, client.ObjectKeyFromObject(draining), &corev1.Service{}); err != nil {
		t.Errorf("the Service of pod 6, still running, is gone: %v", err)
	}
	if err := c.Get(ctx, client.ObjectKeyFromObject(gone), &corev1.Service{}); !apierrors.IsNotFound(err) {
		t.Errorf("the Service of pod 7, gone, is kept: %v", err)
	}
	cm := &corev1.ConfigMap{}
	if err := c.Get(ctx, client.ObjectKey{Name: "cache-global-lb", Namespace: "cache"}, cm); err != nil {
		t.Fatal(err)
	}
	if cm.Data["cache-6"] != "10.59.1.6" {
		t.Errorf("addresses = %v, want cache-6's", cm.Data)
	}
	// Pod 6 is past the size and announces what it has; it isn't waited for.
	if err := c.Delete(ctx, draining); err != nil {
		t.Fatal(err)
	}
	if err := r.announceLoadBalancer(ctx, vk, []*cluster.Node{{Name: "cache-6", Index: 6}}); err != nil {
		t.Errorf("announce = %v, want no wait for a removed pod", err)
	}
}

func TestAnnounceLoadBalancerWaitsForAddresses(t *testing.T) {
	ctx := context.Background()
	lb := func(i int, ip string) *corev1.Service {
		svc := &corev1.Service{
			ObjectMeta: metav1.ObjectMeta{Name: resources.GlobalLBServiceName(&hyperv1.Valkey{ObjectMeta: metav1.ObjectMeta{Name: "cache"}}, i),
				Namespace: "cache",
				Labels:    resources.ComponentSelector(&hyperv1.Valkey{ObjectMeta: metav1.ObjectMeta{Name: "cache"}}, resources.GlobalLBComponent)},
			Spec: corev1.ServiceSpec{Selector: map[string]string{"statefulset.kubernetes.io/pod-name": "cache-" + string(rune('0'+i))}},
		}
		if ip != "" {
			svc.Status.LoadBalancer.Ingress = []corev1.LoadBalancerIngress{{IP: ip}}
		}
		return svc
	}
	r, _, _, vk := lbFixture(t, lb(0, "10.59.1.1"), lb(1, ""))
	ips, err := r.loadBalancerIPs(ctx, vk)
	if err != nil {
		t.Fatal(err)
	}
	if ips["cache-0"] != "10.59.1.1" || ips["cache-1"] != "" {
		t.Errorf("ips = %v", ips)
	}
	// cache-1's LoadBalancer has no address yet: nothing is announced.
	err = r.announceLoadBalancer(ctx, vk, []*cluster.Node{{Name: "cache-0"}, {Name: "cache-1"}})
	if !errors.Is(err, errClusterNotReady) || !strings.Contains(err.Error(), "cache-1") {
		t.Errorf("err = %v, want a wait for cache-1's address", err)
	}
}

func TestGlobalLBCommand(t *testing.T) {
	vk, _, g := testGlobal("east")
	g.spec.Network = hyperv1.GlobalNetworkLoadBalancer
	cmd := resources.Command(vk, g.view(vk))
	if len(cmd) != 3 || cmd[0] != "sh" || cmd[1] != "-c" {
		t.Fatalf("command = %q, want a shell", cmd)
	}
	script := cmd[2]
	for _, want := range []string{
		resources.GlobalLBMountPath + `/$POD_NAME`,
		`--cluster-announce-ip "$ip" --replica-announce-ip "$ip"`,
		`--include ` + resources.AuthConfPath,
		`--cluster-announce-hostname "$POD_NAME.east.cache-headless.cache.svc.clusterset.local"`,
		`then exec sh ` + resources.StartScriptPath + ` valkey-server "$@"; fi; exec valkey-server "$@"`,
	} {
		if !strings.Contains(script, want) {
			t.Errorf("script %q lacks %q", script, want)
		}
	}
	if strings.Contains(script, "PASSWORD") {
		t.Errorf("script %q puts the password on the command line", script)
	}
	// kubelet expands $(VAR) in a command.
	if strings.Contains(script, "$(") {
		t.Errorf("script %q uses $(...), which kubelet would expand", script)
	}
	if out, err := exec.Command("sh", "-n", "-c", script).CombinedOutput(); err != nil {
		t.Errorf("script does not parse: %v: %s", err, out)
	}
}
