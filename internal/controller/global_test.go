package controller

import (
	"context"
	"errors"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/tools/events"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	hyperv1 "hyperspike.io/valkey-operator/api/v1"
)

func testGlobal(member string) (*hyperv1.Valkey, *hyperv1.ValkeyGlobal, *globalContext) {
	pw := &corev1.SecretKeySelector{LocalObjectReference: corev1.LocalObjectReference{Name: "auth"}, Key: "password"}
	vk := &hyperv1.Valkey{
		ObjectMeta: metav1.ObjectMeta{Name: "cache", Namespace: "cache"},
		Spec: hyperv1.ValkeySpec{
			Shards:          3,
			ServicePassword: pw.DeepCopy(),
			Global:          &hyperv1.GlobalMembership{Member: member},
		},
	}
	g := &hyperv1.ValkeyGlobal{
		ObjectMeta: metav1.ObjectMeta{Name: "cache", Namespace: "cache"},
		Spec: hyperv1.ValkeyGlobalSpec{
			Members:          []hyperv1.GlobalMember{{Name: "east"}, {Name: "west"}},
			Home:             "east",
			HomeEpoch:        1,
			Shards:           3,
			Network:          hyperv1.GlobalNetworkClusterMesh,
			ClusterSetDomain: "clusterset.local",
			ServicePassword:  pw,
		},
	}
	return vk, g, &globalContext{spec: g.Spec, member: member}
}

func TestMemberOfHost(t *testing.T) {
	vk, _, g := testGlobal("east")
	for host, want := range map[string]string{
		"cache-0.east.cache-headless.cache.svc.clusterset.local":  "east",
		"cache-12.west.cache-headless.cache.svc.clusterset.local": "west",
		"cache-0.west.cache-headless.cache.svc.clusterset.local.": "west",
		"cache-0.north.cache-headless.cache.svc.clusterset.local": "", // not a member
		"other-0.west.cache-headless.cache.svc.clusterset.local":  "", // not this Valkey's pod
		"cache-0.cache-headless.cache.svc.cluster.local":          "", // single-cluster name
		"cache-0.a.b.cache-headless.cache.svc.clusterset.local":   "",
		"": "",
	} {
		got, ok := g.memberOfHost(vk, host)
		if got != want || ok != (want != "") {
			t.Errorf("memberOfHost(%q) = %q, %t; want %q", host, got, ok, want)
		}
	}
}

func TestHostOf(t *testing.T) {
	for addr, want := range map[string]string{
		"10.0.0.1:6379@16379":                     "",
		"10.0.0.1:6379@16379,cache-0.east.x":      "cache-0.east.x",
		"10.0.0.1:6379@16379,cache-0.east.x,a=b":  "cache-0.east.x",
		"10.0.0.1:6379@16379,,shard-id=abc":       "",
		"10.0.0.1:6379@16379,shard-id=abc":        "",
		"fd00::1:6379@16379,cache-1.west.x":       "cache-1.west.x",
		":0@0":                                    "",
		"10.0.0.1:6379@16379,cache-0.east.x,b=c,": "cache-0.east.x",
	} {
		if got := hostOf(addr); got != want {
			t.Errorf("hostOf(%q) = %q, want %q", addr, got, want)
		}
	}
}

func TestSeeds(t *testing.T) {
	vk, g, gc := testGlobal("west")
	if got := gc.seeds(vk); len(got) != 1 || got[0] != "cache-0.east.cache-headless.cache.svc.clusterset.local:6379" {
		t.Errorf("default seeds = %v", got)
	}
	g.Spec.Members[0].Seeds = []string{"10.1.0.5:6379"}
	gc = &globalContext{spec: g.Spec, member: "west"}
	if got := gc.seeds(vk); len(got) != 1 || got[0] != "10.1.0.5:6379" {
		t.Errorf("explicit seeds = %v", got)
	}
}

func TestGlobalMismatch(t *testing.T) {
	vk, g, _ := testGlobal("east")
	if why := globalMismatch(vk, g); why != "" {
		t.Fatalf("matching member reported %q", why)
	}
	for name, tc := range map[string]struct {
		mutate func(*hyperv1.Valkey)
		want   string
	}{
		"member":   {func(v *hyperv1.Valkey) { v.Spec.Global.Member = "north" }, "not in"},
		"nodes":    {func(v *hyperv1.Valkey) { v.Spec.Shards = 4 }, "spec.nodes"},
		"tls":      {func(v *hyperv1.Valkey) { v.Spec.TLS = true }, "spec.tls"},
		"anon":     {func(v *hyperv1.Valkey) { v.Spec.AnonymousAuth = true }, "anonymousAuth"},
		"password": {func(v *hyperv1.Valkey) { v.Spec.ServicePassword.Name = "other" }, "servicePassword"},
		"nopass":   {func(v *hyperv1.Valkey) { v.Spec.ServicePassword = nil }, "servicePassword"},
		"external": {func(v *hyperv1.Valkey) {
			v.Spec.ExternalAccess = &hyperv1.ExternalAccess{Enabled: true}
		}, "externalAccess"},
	} {
		v := vk.DeepCopy()
		tc.mutate(v)
		if why := globalMismatch(v, g); !strings.Contains(why, tc.want) {
			t.Errorf("%s: got %q, want it to mention %q", name, why, tc.want)
		}
	}
}

func TestValkeyCommandForGlobal(t *testing.T) {
	vk, _, g := testGlobal("west")
	vk.Spec.TLS = true // would otherwise announce the cluster-local name
	cmd := strings.Join(valkeyCommandFor(vk, g), " ")
	want := "--cluster-announce-hostname $(POD_NAME).west.cache-headless.cache.svc.clusterset.local"
	if !strings.Contains(cmd, want) || strings.Count(cmd, "--cluster-announce-hostname") != 1 {
		t.Errorf("command %q, want one %q", cmd, want)
	}
	if strings.Join(valkeyCommandFor(vk, nil), " ") != strings.Join(valkeyCommand(vk), " ") {
		t.Error("valkeyCommand differs from valkeyCommandFor without a global")
	}
}

func TestForeignPeers(t *testing.T) {
	vk, _, g := testGlobal("east")
	local := &valkeyNode{name: "cache-0", peers: map[string]*peerInfo{
		"east1": {id: "east1", host: "cache-1.east.cache-headless.cache.svc.clusterset.local"},
		"west0": {id: "west0", host: "cache-0.west.cache-headless.cache.svc.clusterset.local"},
		"odd":   {id: "odd", host: "elsewhere.example"},
		"bare":  {id: "bare"},
	}}
	peers, members := g.foreignPeers(vk, []*valkeyNode{local})
	if _, ok := peers["east1"]; ok {
		t.Error("a local node was reported as foreign")
	}
	if members["west0"] != "west" {
		t.Errorf("west0 member = %q", members["west0"])
	}
	for _, id := range []string{"odd", "bare"} {
		if m, ok := members[id]; !ok || m != "" {
			t.Errorf("%s: member %q, %t; want an unknown member", id, m, ok)
		}
	}

	// A local node listed without its hostname (just restarted) is still
	// local: it is known by its ID.
	restarted := &valkeyNode{name: "cache-1", id: "east1r"}
	local.peers["east1r"] = &peerInfo{id: "east1r", flags: []string{"master"}, slots: []slotRange{{0, 10}}}
	peers, members = g.foreignPeers(vk, []*valkeyNode{local, restarted})
	if _, ok := peers["east1r"]; ok {
		t.Errorf("a local node listed without a hostname was reported as foreign (member %q)", members["east1r"])
	}
}

func TestCheckGlobalVersions(t *testing.T) {
	if err := checkGlobalVersions([]*valkeyNode{{name: "a", majorVersion: 9}, {name: "b"}}); err != nil {
		t.Errorf("Valkey 9 and unknown refused: %v", err)
	}
	if err := checkGlobalVersions([]*valkeyNode{{name: "a", majorVersion: 9}, {name: "b", majorVersion: 8}}); err == nil {
		t.Error("Valkey 8 accepted")
	}
}

// primaryPeer is a primary of another member owning shard of 3.
func primaryPeer(id string, shard int) *peerInfo {
	return &peerInfo{id: id, host: id + ".east", flags: []string{"master"},
		slots: []slotRange{shardSlotRange(shard, 3)}}
}

func TestPlanSatellite(t *testing.T) {
	peers := map[string]*peerInfo{
		"p0": primaryPeer("p0", 0),
		"p1": primaryPeer("p1", 1),
		"p2": primaryPeer("p2", 2),
	}
	nodes := []*valkeyNode{
		{name: "cache-0", index: 0, primary: "p0"}, // already right
		{name: "cache-1", index: 1},                // fresh
		{name: "cache-2", index: 2, primary: "p0"}, // wrong shard
		{name: "cache-3", index: 3},                // second copy of shard 0
	}
	plan, err := planSatellite(nodes, peers, 3)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{"cache-1": "p1", "cache-2": "p2", "cache-3": "p0"}
	if len(plan) != len(want) {
		t.Fatalf("plan has %d moves, want %d", len(plan), len(want))
	}
	for n, p := range plan {
		if want[n.name] != p.id {
			t.Errorf("%s -> %s, want %s", n.name, p.id, want[n.name])
		}
	}

	peers["p1"].flags = []string{"master", "fail"}
	if _, err := planSatellite(nodes, peers, 3); err == nil || !strings.Contains(err.Error(), "shard 1") {
		t.Errorf("failed primary: err = %v", err)
	}
	peers["p1"].flags = []string{"master"}

	owner := []*valkeyNode{{name: "cache-0", slots: []slotRange{{0, 10}}}}
	if _, err := planSatellite(owner, peers, 3); !errors.Is(err, errClusterNotReady) || !strings.Contains(err.Error(), "owns slots") {
		t.Errorf("slot-owning satellite node: err = %v, want a not-ready wait for the fail-back", err)
	}
}

func TestPlanHomeForeign(t *testing.T) {
	peers := map[string]*peerInfo{
		"w0":  primaryPeer("w0", 0),
		"w1":  primaryPeer("w1", 1),
		"rep": {id: "rep", flags: []string{"slave"}, primary: "x"},
	}
	claims := map[string]homeClaim{"w0": {"west", 1, "east"}, "w1": {"west", 1, "east"}}
	nodes := []*valkeyNode{
		{name: "cache-0", index: 0, primary: "w0", synced: true, replOffset: 10},
		{name: "cache-3", index: 3, primary: "w0", synced: true, replOffset: 20},
		{name: "cache-1", index: 1, primary: "w1", synced: false},
	}
	plan := planHomeForeign(nodes, peers, claims, false)
	if len(plan.back) != 1 || plan.back[0].name != "cache-3" {
		t.Errorf("back = %v, want the most up-to-date replica cache-3", plan.back)
	}
	if len(plan.missing) != 1 || plan.missing[0] != "w1.east" {
		t.Errorf("missing = %v, want w1 (its local replica is not synced)", plan.missing)
	}
	if len(plan.failing)+len(plan.takeover)+len(plan.unknown) != 0 {
		t.Errorf("plan = %+v, want only back and missing", plan)
	}

	// A healthy primary whose member's epoch can't be read is not touched:
	// that member may hold a newer copy of the spec.
	plan = planHomeForeign(nodes, peers, map[string]homeClaim{"w1": claims["w1"]}, false)
	if len(plan.back) != 0 || len(plan.unknown) != 1 || plan.unknown[0] != peers["w0"].host {
		t.Errorf("unknown epoch: plan = %+v, want w0 held", plan)
	}

	// Outside a promotion a failing foreign primary is left to Valkey's
	// election: a plain FAILOVER would be refused, and TAKEOVER is only for
	// a promotion.
	peers["w0"].flags = []string{"master", "fail?"}
	plan = planHomeForeign(nodes, peers, claims, false)
	if len(plan.back)+len(plan.takeover) != 0 {
		t.Errorf("plan = %+v, want nothing sent to a failing primary's replicas", plan)
	}
	if len(plan.failing) != 1 || plan.failing[0] != peers["w0"].host {
		t.Errorf("failing = %v, want w0", plan.failing)
	}

	// During a promotion a primary only suspected down (fail?) that the
	// operator still reads is a brief delay: a plain FAILOVER keeps its
	// writes.
	plan = planHomeForeign(nodes, peers, claims, true)
	if len(plan.takeover) != 0 || len(plan.back) != 1 || plan.back[0].name != "cache-3" {
		t.Errorf("reachable fail?: plan = %+v, want a plain FAILOVER to cache-3", plan)
	}

	// One the operator can't read either is gone: the most up-to-date local
	// replica takes it over, link down or not, and no epoch is needed from a
	// member that is gone. With every primary in the home, a dead home never
	// gets past fail?.
	nodes[0].synced, nodes[1].synced = false, false
	plan = planHomeForeign(nodes, peers, map[string]homeClaim{}, true)
	if len(plan.takeover) != 1 || plan.takeover[0].name != "cache-3" {
		t.Errorf("unreachable fail?: takeover = %v, want cache-3", plan.takeover)
	}

	// The same once the cluster agrees it failed.
	peers["w0"].flags = []string{"master", "fail"}
	plan = planHomeForeign(nodes, peers, map[string]homeClaim{}, true)
	if len(plan.takeover) != 1 || plan.takeover[0].name != "cache-3" {
		t.Errorf("takeover = %v, want cache-3", plan.takeover)
	}
	if len(plan.failing) != 0 {
		t.Errorf("failing = %v, want none during a promotion", plan.failing)
	}

	// A member that answers with no claim (an operator without home epochs)
	// can't announce a newer home: its shard fails back.
	peers["w0"].flags = []string{"master"}
	nodes[0].synced, nodes[1].synced = true, true
	plan = planHomeForeign(nodes, peers, map[string]homeClaim{"w0": {}, "w1": claims["w1"]}, false)
	if len(plan.back) != 1 || plan.back[0].name != "cache-3" || len(plan.unknown) != 0 {
		t.Errorf("empty claim: plan = %+v, want w0 failed back", plan)
	}
}

func TestParseHomeClaim(t *testing.T) {
	c, ok := parseHomeClaim("west/2/west")
	if !ok || c != (homeClaim{"west", 2, "west"}) {
		t.Errorf("parse = %+v, %t", c, ok)
	}
	if c.String() != "west/2/west" {
		t.Errorf("String() = %q", c.String())
	}
	for _, bad := range []string{"", "west", "west/2", "west/x/east", "west/0/east", "/1/east", "west/1/", "a/1/b/c"} {
		if _, ok := parseHomeClaim(bad); ok {
			t.Errorf("parsed %q", bad)
		}
	}
}

func TestDecideHome(t *testing.T) {
	_, _, east := testGlobal("east")

	v := decideHome(east, []homeClaim{{"west", 1, "east"}})
	if v.split || v.home != "east" || v.epoch != 1 || v.reason != "Agreed" {
		t.Errorf("agreed: %+v", v)
	}
	// Nothing announced (the others are gone): the spec stands.
	if v = decideHome(east, nil); v.split || v.home != "east" {
		t.Errorf("no claims: %+v", v)
	}

	// The home came back after west was promoted: its copy is stale.
	v = decideHome(east, []homeClaim{{"west", 2, "west"}})
	if !v.split || v.reason != "StaleSpec" || v.home != "west" || v.epoch != 2 {
		t.Errorf("stale: %+v", v)
	}
	if !strings.Contains(v.message, "[west] announce home west") {
		t.Errorf("stale message: %s", v.message)
	}
	// An older claim is outranked by this copy.
	_, _, west := testGlobal("west")
	west.spec.Home, west.spec.HomeEpoch = "west", 2
	if v = decideHome(west, []homeClaim{{"east", 1, "east"}}); v.split || v.home != "west" || v.epoch != 2 {
		t.Errorf("newer copy: %+v", v)
	}

	// Same epoch, two homes: neither acts as the home.
	east.spec.HomeEpoch = 2
	v = decideHome(east, []homeClaim{{"west", 2, "west"}})
	if !v.split || v.reason != "ConflictingHome" || v.home != "" {
		t.Errorf("conflict: %+v", v)
	}
	v = decideHome(west, []homeClaim{{"east", 2, "east"}})
	if !v.split || v.reason != "ConflictingHome" {
		t.Errorf("conflict seen from west: %+v", v)
	}

	// A newer epoch on which the others disagree: stale, with no home to
	// follow.
	east.spec.HomeEpoch = 1
	v = decideHome(east, []homeClaim{{"west", 3, "west"}, {"north", 3, "north"}})
	if !v.split || v.reason != "StaleSpec" || v.home != "" || v.epoch != 3 {
		t.Errorf("stale and conflicting: %+v", v)
	}
}

func TestFencedHome(t *testing.T) {
	vk, _, g := testGlobal("east")
	if !g.home() || g.effectiveHome() != "east" {
		t.Fatal("east should be the home")
	}
	g.fenced, g.announcedHome = true, "west"
	if g.home() {
		t.Error("a fenced member acts as the home")
	}
	if g.effectiveHome() != "west" {
		t.Errorf("effectiveHome = %s, want west", g.effectiveHome())
	}
	want := "cache-0.west.cache-headless.cache.svc.clusterset.local:6379"
	if got := g.seeds(vk); len(got) != 1 || got[0] != want {
		t.Errorf("fenced seeds = %v, want the announced home's %s", got, want)
	}
	// Fenced with no agreed home: none, never the spec's (this member).
	g.announcedHome = ""
	if g.effectiveHome() != "" {
		t.Errorf("effectiveHome = %s, want none", g.effectiveHome())
	}
	r := &ValkeyReconciler{}
	err := r.meetHome(context.Background(), vk, g, []*valkeyNode{{name: "cache-0"}})
	if !errors.Is(err, errClusterNotReady) || !strings.Contains(err.Error(), "disagree") {
		t.Errorf("meetHome = %v, want a wait for the members to agree", err)
	}
	// Fenced, and the newest epoch names this member: it meets no one.
	g.announcedHome = "east"
	err = r.meetHome(context.Background(), vk, g, []*valkeyNode{{name: "cache-0"}})
	if !errors.Is(err, errClusterNotReady) || !strings.Contains(err.Error(), "stale") {
		t.Errorf("meetHome = %v, want a wait for the spec to catch up", err)
	}
}

func TestPromoting(t *testing.T) {
	_, obj, g := testGlobal("west")
	g.obj = obj
	g.spec.Home, g.spec.HomeEpoch = "west", 2
	obj.Status.PromotedEpoch = 0
	if !g.promoting() {
		t.Error("not promoting at epoch 2 with nothing recorded")
	}
	obj.Status.PromotedEpoch = 2
	if g.promoting() {
		t.Error("promoting after the epoch was recorded")
	}
	g.spec.HomeEpoch = 0 // defaults to 1
	obj.Status.PromotedEpoch = 1
	if g.promoting() {
		t.Error("an unset homeEpoch is 1")
	}
	// Epoch 1 is the first home, not a promotion, even with nothing
	// recorded (a new home, or an upgraded operator).
	obj.Status.PromotedEpoch = 0
	if g.promoting() {
		t.Error("promoting at epoch 1 with nothing recorded")
	}
}

func TestCoversAllSlotsWithForeign(t *testing.T) {
	local := []*valkeyNode{{name: "cache-0", slots: []slotRange{{0, 8191}}}}
	foreign := map[string]*peerInfo{
		"w0": {id: "w0", flags: []string{"master"}, slots: []slotRange{{8192, clusterSlots - 1}}},
	}
	if !coversAllSlotsWithForeign(local, foreign) {
		t.Error("local and foreign primaries own every slot, want covered")
	}
	foreign["w0"].slots = []slotRange{{8192, 10000}}
	if coversAllSlotsWithForeign(local, foreign) {
		t.Error("slots 10001+ are owned by no reachable node, want not covered")
	}
}

func TestOwnsSlotsInView(t *testing.T) {
	nodes := []*valkeyNode{
		{name: "cache-0", peers: map[string]*peerInfo{"old": {id: "old", slots: []slotRange{{0, 10}}}}},
		{name: "cache-1", peers: map[string]*peerInfo{"gone": {id: "gone"}}},
	}
	if !ownsSlotsInView(nodes, "old") {
		t.Error("old owns slots in cache-0's view")
	}
	if ownsSlotsInView(nodes, "gone") || ownsSlotsInView(nodes, "nobody") {
		t.Error("a node with no slots, or unknown, owns none")
	}
}

func TestClaimTargets(t *testing.T) {
	vk, g, _ := testGlobal("east")
	g.Spec.Members = append(g.Spec.Members, hyperv1.GlobalMember{Name: "north", Seeds: []string{"10.3.0.1:6379"}},
		hyperv1.GlobalMember{Name: "south"})
	gc := &globalContext{spec: g.Spec, member: "east"}
	foreign := map[string]*peerInfo{
		"w0": {id: "w0", ip: "10.2.0.1", flags: []string{"slave"}},
		"w1": {id: "w1", ip: "10.2.0.2", flags: []string{"slave", "fail?"}},
		"x":  {id: "x", ip: "10.9.0.1", flags: []string{"master"}},
		"s0": {id: "s0", ip: "10.4.0.1", flags: []string{"master", "fail"}},
	}
	members := map[string]string{"w0": "west", "w1": "west", "x": "", "s0": "south"}
	got := gc.claimTargets(vk, foreign, members)
	want := []claimTarget{
		{id: "w0", addr: "10.2.0.1:6379"},
		{id: "w1", addr: "10.2.0.2:6379"},
		{addr: "10.3.0.1:6379"},
		{addr: "cache-0.south.cache-headless.cache.svc.clusterset.local:6379"},
	}
	if len(got) != len(want) {
		t.Fatalf("targets = %+v, want %+v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("target %d = %+v, want %+v", i, got[i], want[i])
		}
	}
}

func globalStatus(t *testing.T, c client.Client) hyperv1.ValkeyGlobalStatus {
	t.Helper()
	got := &hyperv1.ValkeyGlobal{}
	if err := c.Get(context.Background(), client.ObjectKey{Name: "cache", Namespace: "cache"}, got); err != nil {
		t.Fatal(err)
	}
	return got.Status
}

func TestReconcileHomeForeignPromotion(t *testing.T) {
	ctx := context.Background()
	local := []*valkeyNode{{name: "cache-0", index: 0, primary: "e0"}}

	// A promotion with a shard that has no local replica does nothing.
	r, c, g, vk := serviceExportFixture(t, false)
	g.spec.Home, g.spec.HomeEpoch, g.member = "west", 2, "west"
	peers := map[string]*peerInfo{
		"e0": {id: "e0", host: "cache-0.east", flags: []string{"master", "fail"}, slots: []slotRange{{0, 5460}}},
		"e1": {id: "e1", host: "cache-1.east", flags: []string{"master", "fail"}, slots: []slotRange{{5461, 10922}}},
	}
	err := r.reconcileHomeForeign(ctx, vk, g, local, peers, nil)
	if !errors.Is(err, errClusterNotReady) || !strings.Contains(err.Error(), "cache-1.east") {
		t.Errorf("missing replica: err = %v", err)
	}
	st := globalStatus(t, c)
	if cond := meta.FindStatusCondition(st.Conditions, hyperv1.GlobalConditionPromotion); cond == nil ||
		cond.Reason != "ShardWithoutLocalReplica" {
		t.Errorf("missing replica: condition %+v", cond)
	}
	if st.PromotedEpoch != 0 {
		t.Errorf("promotedEpoch = %d, want nothing recorded", st.PromotedEpoch)
	}

	// Once no other member owns slots, the epoch is recorded.
	err = r.reconcileHomeForeign(ctx, vk, g, local, map[string]*peerInfo{}, nil)
	if err != nil {
		t.Fatalf("no foreign owners: %v", err)
	}
	st = globalStatus(t, c)
	if st.PromotedEpoch != 2 {
		t.Errorf("promotedEpoch = %d, want 2", st.PromotedEpoch)
	}
	if cond := meta.FindStatusCondition(st.Conditions, hyperv1.GlobalConditionPromotion); cond == nil ||
		cond.Status != metav1.ConditionFalse || cond.Reason != "Complete" {
		t.Errorf("complete: condition %+v", cond)
	}

	// After that, a failing foreign primary is left to an election.
	delete(peers, "e1")
	err = r.reconcileHomeForeign(ctx, vk, g, local, peers, nil)
	if !errors.Is(err, errClusterNotReady) || !strings.Contains(err.Error(), "election") {
		t.Errorf("after the promotion: err = %v, want a wait for an election", err)
	}

	// A healthy foreign primary with no readable epoch is held.
	peers["e0"].flags = []string{"master"}
	err = r.reconcileHomeForeign(ctx, vk, g, local, peers, nil)
	if !errors.Is(err, errClusterNotReady) || !strings.Contains(err.Error(), "can't be read") {
		t.Errorf("unknown epoch: err = %v", err)
	}
}

func TestUnreachableMembers(t *testing.T) {
	_, obj, g := testGlobal("east")
	g.obj = obj
	if got := g.unreachableMembers(); len(got) != 2 {
		t.Errorf("no status: unreachable = %v, want every member", got)
	}
	obj.Status.Members = []hyperv1.GlobalMemberStatus{{Name: "east", Reachable: true}, {Name: "west"}}
	if got := g.unreachableMembers(); len(got) != 1 || got[0] != "west" {
		t.Errorf("unreachable = %v, want [west]", got)
	}
	obj.Status.Members[1].Reachable = true
	if got := g.unreachableMembers(); len(got) != 0 {
		t.Errorf("unreachable = %v, want none", got)
	}
}

func TestGlobalKnownNodesOK(t *testing.T) {
	for _, tc := range []struct {
		known []int
		local int
		home  bool
		ok    bool
	}{
		{[]int{3, 3, 3}, 3, true, true},   // home alone
		{[]int{6, 6, 6}, 3, true, true},   // home with a satellite
		{[]int{3, 3, 3}, 3, false, false}, // satellite not joined
		{[]int{6, 6, 6}, 3, false, true},
		{[]int{6, 5, 6}, 3, true, false}, // disagreement
		{[]int{2, 2, 2}, 3, true, false},
		{nil, 3, true, false},
	} {
		if ok, why := globalKnownNodesOK(tc.known, tc.local, tc.home); ok != tc.ok {
			t.Errorf("%v local=%d home=%t: ok=%t (%s), want %t", tc.known, tc.local, tc.home, ok, why, tc.ok)
		}
	}
}

func TestClusterKnownNodes(t *testing.T) {
	if n := clusterKnownNodes("cluster_state:ok\r\ncluster_known_nodes:6\r\n"); n != 6 {
		t.Errorf("got %d", n)
	}
	if n := clusterKnownNodes("cluster_state:ok\r\n"); n != -1 {
		t.Errorf("got %d", n)
	}
	if ok, _ := clusterHealthy("cluster_state:ok\ncluster_slots_assigned:16384\ncluster_known_nodes:9\n", -1); !ok {
		t.Error("negative expected count still checked")
	}
}

func TestMemberStatuses(t *testing.T) {
	_, _, g := testGlobal("east")
	local := []*valkeyNode{
		{name: "cache-0", flags: []string{"myself", "master"}, slots: []slotRange{{0, 5460}}},
		{name: "cache-1", flags: []string{"myself", "slave"}},
	}
	foreign := map[string]*peerInfo{
		"w0":  {id: "w0", flags: []string{"slave"}},
		"w1":  {id: "w1", flags: []string{"slave", "fail"}},
		"odd": {id: "odd", flags: []string{"master"}},
	}
	members := map[string]string{"w0": "west", "w1": "west", "odd": ""}
	got := g.memberStatuses(local, foreign, members)
	want := []hyperv1.GlobalMemberStatus{
		{Name: "east", Nodes: 2, Primaries: 1, Reachable: true},
		{Name: "west", Nodes: 2, Primaries: 0, Reachable: true},
	}
	if len(got) != len(want) {
		t.Fatalf("got %+v", got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("member %d = %+v, want %+v", i, got[i], want[i])
		}
	}
	foreign["w0"].flags = []string{"slave", "fail?"}
	if got := g.memberStatuses(local, foreign, members); got[1].Reachable {
		t.Error("west reachable with every node failing")
	}
}

func serviceExportFixture(t *testing.T, mcs bool) (*ValkeyReconciler, client.Client, *globalContext, *hyperv1.Valkey) {
	t.Helper()
	vk, g, _ := testGlobal("east")
	s := runtime.NewScheme()
	if err := hyperv1.AddToScheme(s); err != nil {
		t.Fatal(err)
	}
	// Like discovery, the mapper knows which version of each group is
	// preferred.
	mapper := meta.NewDefaultRESTMapper([]schema.GroupVersion{hyperv1.GroupVersion,
		{Group: serviceExportGK.Group, Version: "v1beta1"}})
	mapper.Add(hyperv1.GroupVersion.WithKind("ValkeyGlobal"), meta.RESTScopeNamespace)
	if mcs {
		mapper.Add(serviceExportGK.WithVersion("v1beta1"), meta.RESTScopeNamespace)
	}
	c := fake.NewClientBuilder().WithScheme(s).WithRESTMapper(mapper).WithObjects(vk, g).
		WithStatusSubresource(&hyperv1.ValkeyGlobal{}).Build()
	r := &ValkeyReconciler{Client: c, Scheme: s, Recorder: events.NewFakeRecorder(20)}
	return r, c, &globalContext{spec: g.Spec, member: "east", obj: g}, vk
}

func exportedCondition(t *testing.T, c client.Client) *metav1.Condition {
	t.Helper()
	got := &hyperv1.ValkeyGlobal{}
	if err := c.Get(context.Background(), client.ObjectKey{Name: "cache", Namespace: "cache"}, got); err != nil {
		t.Fatal(err)
	}
	return meta.FindStatusCondition(got.Status.Conditions, hyperv1.GlobalConditionServiceExported)
}

func TestUpsertServiceExport(t *testing.T) {
	ctx := context.Background()

	r, c, g, vk := serviceExportFixture(t, false)
	if err := r.upsertServiceExport(ctx, vk, g); err != nil {
		t.Fatalf("without MCS: %v", err)
	}
	if cond := exportedCondition(t, c); cond == nil || cond.Status != metav1.ConditionFalse || cond.Reason != "MCSNotInstalled" {
		t.Errorf("without MCS: condition %+v", cond)
	}

	r, c, g, vk = serviceExportFixture(t, true)
	if err := r.upsertServiceExport(ctx, vk, g); err != nil {
		t.Fatalf("with MCS: %v", err)
	}
	export := &unstructured.Unstructured{}
	export.SetGroupVersionKind(serviceExportGK.WithVersion("v1beta1"))
	if err := c.Get(ctx, client.ObjectKey{Name: "cache-headless", Namespace: "cache"}, export); err != nil {
		t.Fatalf("ServiceExport not created: %v", err)
	}
	if refs := export.GetOwnerReferences(); len(refs) != 1 || refs[0].Name != "cache" {
		t.Errorf("owner references %+v", refs)
	}
	if cond := exportedCondition(t, c); cond == nil || cond.Status != metav1.ConditionTrue {
		t.Errorf("with MCS: condition %+v", cond)
	}
	// Idempotent.
	if err := r.upsertServiceExport(ctx, vk, g); err != nil {
		t.Fatalf("second upsert: %v", err)
	}
}
