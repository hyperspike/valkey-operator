/*
Copyright 2024.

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

package controller

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/tools/events"
	"sigs.k8s.io/controller-runtime/pkg/client"

	hyperv1 "hyperspike.io/valkey-operator/api/v1"
	"hyperspike.io/valkey-operator/internal/cluster"
	"hyperspike.io/valkey-operator/internal/resources"
)

// standaloneServer is one simulated standalone Valkey server.
type standaloneServer struct {
	name string
	// primary is the host it replicates from, "" for a primary.
	primary string
	offset  int64
	down    bool
	loading bool
	killed  int
}

// standaloneSim simulates the servers of a standalone Valkey with replicas:
// enough of INFO replication, REPLICAOF, FAILOVER TO and CLIENT KILL for
// superviseFailover.
type standaloneSim struct {
	mu       sync.Mutex
	vk       *hyperv1.Valkey
	byIP     map[string]*standaloneServer
	byHost   map[string]*standaloneServer
	commands []string
}

func (s *standaloneSim) dial(_ context.Context, addr string) (cluster.Conn, error) {
	ip, _, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	srv := s.byIP[ip]
	if srv == nil || srv.down {
		return nil, fmt.Errorf("dial %s: connection refused", addr)
	}
	return &standaloneConn{sim: s, srv: srv}, nil
}

// standaloneConn panics on the cluster commands, which a standalone server
// is never sent.
type standaloneConn struct {
	cluster.Conn
	sim *standaloneSim
	srv *standaloneServer
}

func (c *standaloneConn) Scrape(context.Context, bool) (cluster.Scrape, error) {
	s := c.sim
	s.mu.Lock()
	defer s.mu.Unlock()
	if c.srv.down {
		return cluster.Scrape{}, errors.New("connection refused")
	}
	loading := "0"
	if c.srv.loading {
		loading = "1"
	}
	info := "# Server\r\nvalkey_version:9.0.0\r\nloading:" + loading + "\r\n# Replication\r\n"
	if c.srv.primary == "" {
		info += fmt.Sprintf("role:master\r\nmaster_repl_offset:%d\r\n", c.srv.offset)
	} else {
		link := "down\r\nmaster_link_down_since_seconds:5"
		if p := s.byHost[c.srv.primary]; p != nil && !p.down && p.primary == "" {
			link = "up"
		}
		info += fmt.Sprintf("role:slave\r\nmaster_host:%s\r\nmaster_port:6379\r\nmaster_link_status:%s\r\nmaster_sync_in_progress:0\r\nslave_repl_offset:%d\r\n",
			c.srv.primary, link, c.srv.offset)
	}
	return cluster.Scrape{Info: info}, nil
}

func (c *standaloneConn) ReplicaOf(_ context.Context, host string, _ int) error {
	s := c.sim
	s.mu.Lock()
	defer s.mu.Unlock()
	if c.srv.loading {
		return cluster.Refusal("LOADING Valkey is loading the dataset in memory")
	}
	c.srv.primary = host
	if host == "" {
		host = "NO ONE"
	}
	s.commands = append(s.commands, c.srv.name+" REPLICAOF "+host)
	return nil
}

func (c *standaloneConn) FailoverTo(_ context.Context, host string, _ int, _ time.Duration) error {
	s := c.sim
	s.mu.Lock()
	defer s.mu.Unlock()
	target := s.byHost[host]
	me := resources.ServerHost(s.vk, indexOf(c.srv.name))
	if c.srv.primary != "" || target == nil || target.primary != me {
		return cluster.Refusal("ERR FAILOVER target HOST and PORT is not a replica.")
	}
	// It lands at once: the target is promoted and the old primary follows
	// it. The other replicas keep following the old primary.
	target.primary, c.srv.primary = "", host
	target.offset = c.srv.offset
	s.commands = append(s.commands, c.srv.name+" FAILOVER TO "+target.name)
	return nil
}

func (c *standaloneConn) KillClients(context.Context) error {
	s := c.sim
	s.mu.Lock()
	defer s.mu.Unlock()
	c.srv.killed++
	s.commands = append(s.commands, c.srv.name+" CLIENT KILL")
	return nil
}

func indexOf(pod string) int {
	i, err := cluster.PodIndex(pod)
	if err != nil {
		panic(err)
	}
	return i
}

// failoverFixture runs superviseFailover and checkHealth against simulated
// servers that are the pods of a fake API server.
type failoverFixture struct {
	t   *testing.T
	r   *ValkeyReconciler
	c   client.Client
	vk  *hyperv1.Valkey
	sim *standaloneSim
	rec *events.FakeRecorder
}

// newFailover starts replicas+1 servers: vk-0 the primary, with offset 100,
// and replicas of it, each 10 behind the one before.
func newFailover(t *testing.T, replicas int32) *failoverFixture {
	t.Helper()
	vk := &hyperv1.Valkey{ObjectMeta: metav1.ObjectMeta{Name: "vk", Namespace: "default"}}
	vk.Spec.Standalone, vk.Spec.Replicas, vk.Spec.AnonymousAuth = true, replicas, true
	r, c := hibernationFixture(t, vk)
	// The failovers it counts would show in TestValkeyMetrics.
	t.Cleanup(func() { deleteValkeyMetrics(client.ObjectKeyFromObject(vk)) })
	rec := events.NewFakeRecorder(1000)
	r.Recorder = rec
	sim := &standaloneSim{vk: vk, byIP: map[string]*standaloneServer{}, byHost: map[string]*standaloneServer{}}
	r.dial = sim.dial
	f := &failoverFixture{t: t, r: r, c: c, vk: vk, sim: sim, rec: rec}
	for i := range int(resources.PodCount(vk)) {
		name := resources.PodName(vk, i)
		srv := &standaloneServer{name: name, offset: int64(100 - 10*i)}
		if i > 0 {
			srv.primary = resources.ServerHost(vk, 0)
		}
		ip := fmt.Sprintf("10.0.0.%d", i+1)
		sim.byIP[ip], sim.byHost[resources.ServerHost(vk, i)] = srv, srv
		pod := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "default",
			Labels: resources.SelectorLabels(vk), Finalizers: []string{"test/keep"}}, Status: corev1.PodStatus{PodIP: ip}}
		if err := c.Create(context.Background(), pod); err != nil {
			t.Fatal(err)
		}
	}
	return f
}

func (f *failoverFixture) srv(i int) *standaloneServer {
	return f.sim.byHost[resources.ServerHost(f.vk, i)]
}

// pass runs one reconcile's worth: the failover, then the health check.
func (f *failoverFixture) pass() error {
	ctx, done := withSession(context.Background())
	defer done()
	if err := f.r.superviseFailover(ctx, f.vk); err != nil {
		return err
	}
	return f.r.checkHealth(ctx, f.vk)
}

// healthy runs passes until one finds the Valkey healthy.
func (f *failoverFixture) healthy() {
	f.t.Helper()
	var err error
	for range 5 {
		if err = f.pass(); err == nil {
			return
		}
	}
	f.t.Fatalf("not healthy: %v", err)
}

func (f *failoverFixture) recorded() string {
	f.t.Helper()
	cm := &corev1.ConfigMap{}
	if err := f.c.Get(context.Background(), types.NamespacedName{Namespace: "default", Name: resources.SentinelStateName(f.vk)}, cm); err != nil {
		return ""
	}
	pod, _, _ := strings.Cut(cm.Data[resources.SentinelStateKey], ".")
	return pod
}

func (f *failoverFixture) role(pod string) string {
	f.t.Helper()
	p := &corev1.Pod{}
	if err := f.c.Get(context.Background(), types.NamespacedName{Namespace: "default", Name: pod}, p); err != nil {
		f.t.Fatal(err)
	}
	return p.Labels[resources.RoleLabel]
}

// expectPrimary checks that pod is the only server that is a primary, the
// recorded one and the one labelled so, and every other server its replica.
func (f *failoverFixture) expectPrimary(pod string) {
	f.t.Helper()
	host := resources.ServerHost(f.vk, indexOf(pod))
	for i := range int(resources.PodCount(f.vk)) {
		s, name := f.srv(i), resources.PodName(f.vk, i)
		want, role := host, resources.RoleReplica
		if name == pod {
			want, role = "", resources.RolePrimary
		}
		if s.primary != want {
			f.t.Errorf("%s replicates %q, want %q", name, s.primary, want)
		}
		if got := f.role(name); got != role {
			f.t.Errorf("%s labelled %q, want %q", name, got, role)
		}
	}
	if got := f.recorded(); got != pod {
		f.t.Errorf("recorded primary %q, want %q", got, pod)
	}
}

// expire makes the primary look missing for longer than FailoverAfter.
func (f *failoverFixture) expire() {
	f.r.lostPrimaries.mu.Lock()
	defer f.r.lostPrimaries.mu.Unlock()
	for k := range f.r.lostPrimaries.since {
		f.r.lostPrimaries.since[k] = time.Now().Add(-resources.FailoverAfter - time.Second)
	}
}

func (f *failoverFixture) events() string {
	var out []string
	for {
		select {
		case e := <-f.rec.Events:
			out = append(out, e)
		default:
			return strings.Join(out, "\n")
		}
	}
}

func TestFailoverLabelsAHealthyValkey(t *testing.T) {
	f := newFailover(t, 2)
	f.healthy()
	f.expectPrimary("vk-0")
	if !f.vk.Status.Ready {
		t.Error("not Ready")
	}
	if len(f.sim.commands) != 0 {
		t.Errorf("commands sent to a healthy Valkey: %v", f.sim.commands)
	}
}

func TestFailoverPromotesTheReplicaWithTheMostData(t *testing.T) {
	f := newFailover(t, 2)
	f.healthy()
	f.srv(0).down = true
	f.srv(2).offset = 95 // ahead of vk-1's 90
	err := f.pass()
	if !errors.Is(err, cluster.ErrNotReady) || !strings.Contains(err.Error(), "missing") {
		t.Fatalf("first pass without the primary: %v", err)
	}
	if len(f.sim.commands) != 0 {
		t.Fatalf("promoted at once: %v", f.sim.commands)
	}
	f.expire()
	if err := f.pass(); err == nil {
		t.Fatal("healthy with vk-0 down")
	}
	if got := f.recorded(); got != "vk-2" {
		t.Fatalf("recorded %q, want vk-2", got)
	}
	if f.srv(2).primary != "" || f.srv(1).primary != resources.ServerHost(f.vk, 2) {
		t.Fatalf("vk-2 replicates %q, vk-1 %q", f.srv(2).primary, f.srv(1).primary)
	}
	if f.role("vk-2") != resources.RolePrimary || f.role("vk-0") != resources.RoleReplica {
		t.Fatalf("labels: vk-0 %q, vk-2 %q", f.role("vk-0"), f.role("vk-2"))
	}
	if ev := f.events(); !strings.Contains(ev, "Promoting vk-2") {
		t.Errorf("events: %s", ev)
	}

	// The old primary comes back as one, with its last snapshot: it is
	// made a replica of the new one, and its clients disconnected.
	f.srv(0).down = false
	f.healthy()
	f.expectPrimary("vk-2")
	if f.srv(0).killed == 0 {
		t.Error("the clients of the returned primary were not disconnected")
	}
}

func TestFailoverWaitsWhileAReplicaStillReachesThePrimary(t *testing.T) {
	f := newFailover(t, 2)
	f.healthy()
	// The operator can't reach vk-0, but its replicas still can.
	for ip, s := range f.sim.byIP {
		if s.name == "vk-0" {
			delete(f.sim.byIP, ip)
		}
	}
	_ = f.pass()
	f.expire()
	err := f.pass()
	if err == nil || !strings.Contains(err.Error(), "still reaches it") {
		t.Fatalf("pass: %v", err)
	}
	if len(f.sim.commands) != 0 {
		t.Fatalf("promoted a replica of a primary that serves: %v", f.sim.commands)
	}
}

func TestFailoverHandsAStoppingPrimaryOver(t *testing.T) {
	f := newFailover(t, 2)
	f.healthy()
	pod := &corev1.Pod{}
	if err := f.c.Get(context.Background(), types.NamespacedName{Namespace: "default", Name: "vk-0"}, pod); err != nil {
		t.Fatal(err)
	}
	// The finalizer keeps it, terminating.
	if err := f.c.Delete(context.Background(), pod); err != nil {
		t.Fatal(err)
	}
	err := f.pass()
	if err == nil || !strings.Contains(err.Error(), "hand the primary over to vk-1") {
		t.Fatalf("pass: %v", err)
	}
	if got := strings.Join(f.sim.commands, "; "); got != "vk-0 FAILOVER TO vk-1" {
		t.Fatalf("commands: %s", got)
	}
	// The next pass follows the handover: vk-2 replicates vk-1 now, and
	// the old primary's clients are disconnected. The Valkey is healthy once
	// the pod is back, a replica of vk-1 (see replication.sh).
	if err := f.pass(); err == nil || !strings.Contains(err.Error(), "2 of 3 pods") {
		t.Fatalf("pass with vk-0 stopping: %v", err)
	}
	if err := f.c.Get(context.Background(), client.ObjectKeyFromObject(pod), pod); err != nil {
		t.Fatal(err)
	}
	pod.Finalizers = nil
	if err := f.c.Update(context.Background(), pod); err != nil {
		t.Fatal(err)
	}
	pod = &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "vk-0", Namespace: "default",
		Labels: resources.SelectorLabels(f.vk)}, Status: corev1.PodStatus{PodIP: "10.0.0.1"}}
	if err := f.c.Create(context.Background(), pod); err != nil {
		t.Fatal(err)
	}
	f.healthy()
	if got := f.recorded(); got != "vk-1" {
		t.Fatalf("recorded %q, want vk-1", got)
	}
	if f.srv(2).primary != resources.ServerHost(f.vk, 1) || f.srv(0).primary != resources.ServerHost(f.vk, 1) {
		t.Fatalf("vk-0 replicates %q, vk-2 %q", f.srv(0).primary, f.srv(2).primary)
	}
	if f.srv(0).killed == 0 {
		t.Error("the old primary's clients were not disconnected")
	}
	if f.role("vk-1") != resources.RolePrimary || f.role("vk-0") != resources.RoleReplica {
		t.Fatalf("labels: vk-0 %q, vk-1 %q", f.role("vk-0"), f.role("vk-1"))
	}
}

func TestFailoverRollsThePrimaryLast(t *testing.T) {
	f := newFailover(t, 1)
	f.healthy()
	ctx, done := withSession(context.Background())
	reason, err := f.r.handOffForRollout(ctx, f.vk, 0)
	done()
	if err != nil || !strings.Contains(reason, "hand the primary over to vk-1") {
		t.Fatalf("hand off: %q, %v", reason, err)
	}
	ctx, done = withSession(context.Background())
	reason, err = f.r.handOffForRollout(ctx, f.vk, 0)
	done()
	if err != nil || reason != "" {
		t.Fatalf("vk-0 is a replica now, but: %q, %v", reason, err)
	}
	f.healthy()
	f.expectPrimary("vk-1")
}

func TestDecidePrimary(t *testing.T) {
	vk := &hyperv1.Valkey{ObjectMeta: metav1.ObjectMeta{Name: "vk", Namespace: "default"},
		Spec: hyperv1.ValkeySpec{Standalone: true, Replicas: 2}}
	host := func(i int) string { return resources.ServerHost(vk, i) }
	primary := func(i int, offset int64) *cluster.Node {
		return &cluster.Node{Name: resources.PodName(vk, i), Index: i, Connected: true, Role: cluster.RolePrimary, PrimaryOffset: offset}
	}
	replica := func(i int, of int, offset int64, up bool) *cluster.Node {
		return &cluster.Node{Name: resources.PodName(vk, i), Index: i, Connected: true, Role: cluster.RoleReplica,
			PrimaryHost: host(of), ReplOffset: offset, LinkUp: up, Synced: up}
	}
	// unseen is a replica that had no link to its primary since it started.
	unseen := func(n *cluster.Node) *cluster.Node { n.LinkDownFor = -1; return n }
	down := func(i int) *cluster.Node {
		return &cluster.Node{Name: resources.PodName(vk, i), Index: i, Err: errors.New("refused")}
	}
	snap := func(nodes ...*cluster.Node) *cluster.Snapshot {
		return &cluster.Snapshot{Standalone: true, Nodes: nodes}
	}
	late := resources.FailoverAfter + time.Second
	for _, c := range []struct {
		name     string
		snap     *cluster.Snapshot
		recorded int
		lostFor  time.Duration
		want     string // the pod to be the primary, "" to wait
		promote  bool
		wait     string
	}{
		{name: "recorded primary", snap: snap(primary(0, 9), replica(1, 0, 9, true), primary(2, 1)), want: "vk-0"},
		{name: "landed handover", snap: snap(replica(0, 1, 9, true), primary(1, 9), replica(2, 0, 9, true)), want: "vk-1"},
		{name: "followed primary", snap: snap(down(0), primary(1, 9), replica(2, 1, 9, true)), want: "vk-1"},
		{name: "unfollowed primary", snap: snap(down(0), primary(1, 9), replica(2, 0, 9, false)), wait: "missing"},
		{name: "too soon", snap: snap(down(0), replica(1, 0, 9, false), replica(2, 0, 8, false)), lostFor: time.Second, wait: "missing"},
		{name: "most data", snap: snap(down(0), replica(1, 0, 8, false), replica(2, 0, 9, false)), lostFor: late, want: "vk-2", promote: true},
		{name: "unfollowed primary with the most data", snap: snap(down(0), primary(1, 9), replica(2, 0, 8, false)), lostFor: late, want: "vk-1"},
		{name: "no replica saw it go", snap: snap(down(0), unseen(replica(1, 0, 8, false)), unseen(replica(2, 0, 9, false))), lostFor: late, wait: "after 1m0s"},
		{name: "no replica saw it go, for long", snap: snap(down(0), unseen(replica(1, 0, 8, false)), unseen(replica(2, 0, 9, false))),
			lostFor: unseenFailoverAfter + time.Second, want: "vk-2", promote: true},
		{name: "replica reaches it", snap: snap(down(0), replica(1, 0, 9, true), replica(2, 0, 9, false)), lostFor: late, wait: "still reaches"},
		{name: "no data", snap: snap(down(0), replica(1, 0, 0, false), replica(2, 0, 0, false)), lostFor: late, wait: "no reachable server holds any data"},
		{name: "terminating and loading are skipped", snap: snap(down(0),
			func() *cluster.Node { n := replica(1, 0, 9, false); n.Terminating = true; return n }(),
			func() *cluster.Node { n := replica(2, 0, 9, false); n.Loading = true; return n }()), lostFor: late, wait: "no reachable server"},
		{name: "recorded replica elsewhere", snap: snap(replica(0, 2, 9, false), replica(1, 0, 9, false), down(2)), recorded: 2, lostFor: late, want: "vk-0", promote: true},
	} {
		t.Run(c.name, func(t *testing.T) {
			d := decidePrimary(vk, c.snap, host(c.recorded), c.lostFor)
			got := ""
			if d.primary != nil {
				got = d.primary.Name
			}
			if got != c.want || d.promote != c.promote {
				t.Fatalf("primary %q (promote %v), want %q (%v); wait %q", got, d.promote, c.want, c.promote, d.wait)
			}
			if c.wait != "" && !strings.Contains(d.wait, c.wait) {
				t.Fatalf("wait %q, want %q", d.wait, c.wait)
			}
		})
	}
}
