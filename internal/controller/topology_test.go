package controller

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/tools/events"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"

	hyperv1 "hyperspike.io/valkey-operator/api/v1"
	"hyperspike.io/valkey-operator/internal/cluster"
	"hyperspike.io/valkey-operator/internal/cluster/clustertest"
	"hyperspike.io/valkey-operator/internal/resources"
)

// topologyFixture runs reconcileTopology against a simulated cluster whose
// servers are the pods of a fake API server.
type topologyFixture struct {
	t   *testing.T
	r   *ValkeyReconciler
	c   client.Client
	vk  *hyperv1.Valkey
	sim *clustertest.Sim
	ips int
}

func newTopology(t *testing.T, version string, shards, replicas int32) *topologyFixture {
	t.Helper()
	vk := &hyperv1.Valkey{ObjectMeta: metav1.ObjectMeta{Name: "vk", Namespace: "default"}}
	vk.Spec.Shards, vk.Spec.Replicas, vk.Spec.AnonymousAuth = shards, replicas, true
	r, c := hibernationFixture(t, vk)
	r.Recorder = events.NewFakeRecorder(1000)
	f := &topologyFixture{t: t, r: r, c: c, vk: vk, sim: clustertest.New(version)}
	r.dial = f.sim.Dial
	f.scale(shards)
	return f
}

// scale starts the pods the size needs. Those beyond it stay.
func (f *topologyFixture) scale(shards int32) {
	f.t.Helper()
	f.vk.Spec.Shards = shards
	for i := range int(resources.PodCount(f.vk)) {
		name := fmt.Sprintf("vk-%d", i)
		if f.pod(name) == nil {
			f.start(name)
		}
	}
}

func (f *topologyFixture) pod(name string) *corev1.Pod {
	pod := &corev1.Pod{}
	if err := f.c.Get(context.Background(), client.ObjectKey{Namespace: "default", Name: name}, pod); err != nil {
		return nil
	}
	return pod
}

func (f *topologyFixture) start(name string) {
	f.t.Helper()
	f.ips++
	ip := fmt.Sprintf("10.0.0.%d", f.ips)
	f.sim.Start(name, ip)
	pod := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "default",
		Labels: resources.SelectorLabels(f.vk)}, Status: corev1.PodStatus{PodIP: ip}}
	if err := f.c.Create(context.Background(), pod); err != nil {
		f.t.Fatal(err)
	}
}

// stop removes a pod and its data.
func (f *topologyFixture) stop(name string) {
	f.t.Helper()
	pod := f.pod(name)
	f.sim.Stop(pod.Status.PodIP)
	if err := f.c.Delete(context.Background(), pod); err != nil {
		f.t.Fatal(err)
	}
}

// pass runs one reconcile's worth.
func (f *topologyFixture) pass() error {
	ctx, done := withSession(context.Background())
	defer done()
	if err := f.r.reconcileTopology(ctx, f.vk); err != nil {
		return err
	}
	return f.r.checkHealth(ctx, f.vk)
}

// serving reports whether a pass that ended in err leaves the Valkey
// Available.
func (f *topologyFixture) serving(err error) bool {
	f.t.Helper()
	vk := f.vk.DeepCopy()
	ctx, done := withSession(context.Background())
	defer done()
	ctx, tr := withStatusTracker(ctx, vk)
	// The throttled probe is due.
	f.r.nodeProbes = nodeProbeTracker{}
	if _, werr := f.r.waitUnready(ctx, vk, err); !errors.Is(werr, errHalt) {
		f.t.Fatal(werr)
	}
	if vk.Status.Ready {
		f.t.Error("status.ready is kept")
	}
	setStandardConditions(vk, tr, nil)
	if condition(f.t, vk, hyperv1.ValkeyConditionReady).Status != metav1.ConditionFalse {
		f.t.Error("Ready while the cluster changes shape")
	}
	return condition(f.t, vk, hyperv1.ValkeyConditionAvailable).Status == metav1.ConditionTrue
}

// settle reconciles until the cluster is healthy, and once more to see that
// nothing is left to do.
func (f *topologyFixture) settle() {
	f.t.Helper()
	var err error
	for range 60 {
		if err = f.pass(); err == nil {
			break
		}
		if !errors.Is(err, errClusterNotReady) && !errors.Is(err, errSpreadWait) {
			f.t.Fatalf("reconcileTopology: %v\ncommands: %s", err, strings.Join(f.sim.Commands, "\n"))
		}
	}
	if err != nil {
		f.t.Fatalf("not settled: %v\ncommands: %s", err, strings.Join(f.sim.Commands, "\n"))
	}
	before := len(f.sim.Commands)
	if err := f.pass(); err != nil || len(f.sim.Commands) != before {
		f.t.Fatalf("a settled cluster changed: %v, commands %v", err, f.sim.Commands[before:])
	}
}

// shape returns each shard's slots and its replica count, by primary, in
// pod order.
func (f *topologyFixture) shape() []string {
	f.t.Helper()
	snap, err := f.r.observeAfresh(context.Background(), f.vk, resources.Valkey)
	if err != nil {
		f.t.Fatal(err)
	}
	var out []string
	for _, n := range nodeStatuses(snap) {
		if n.Slots != "" {
			replicas := 0
			for _, r := range nodeStatuses(snap) {
				if r.Primary == n.Name {
					replicas++
				}
			}
			out = append(out, fmt.Sprintf("%s %s +%d", n.Name, n.Slots, replicas))
		}
	}
	return out
}

// nodeID is the cluster node ID of a pod.
func (f *topologyFixture) nodeID(pod string) string {
	f.t.Helper()
	snap, err := f.r.observeAfresh(context.Background(), f.vk, resources.Valkey)
	if err != nil {
		f.t.Fatal(err)
	}
	for _, n := range nodeStatuses(snap) {
		if n.Name == pod {
			return n.ID
		}
	}
	f.t.Fatalf("no node %s", pod)
	return ""
}

func (f *topologyFixture) want(shape ...string) {
	f.t.Helper()
	if got := f.shape(); !slices.Equal(got, shape) {
		f.t.Errorf("shape:\n got %q\nwant %q", got, shape)
	}
}

func TestTopologyBootstrap(t *testing.T) {
	f := newTopology(t, "9.0.1", 3, 1)
	f.settle()
	f.want("vk-0 0-5460 +1", "vk-1 5461-10921 +1", "vk-2 10922-16383 +1")
}

func TestTopologyScales(t *testing.T) {
	for _, version := range []string{"8.1.4", "9.0.1"} {
		t.Run(version, func(t *testing.T) {
			f := newTopology(t, version, 2, 1)
			f.sim.MigrationPolls = 2
			f.settle()
			f.sim.Fill()

			f.scale(3)
			f.settle()
			f.want("vk-0 0-5460 +1", "vk-1 10922-16383 +1", "vk-4 5461-10921 +1")
			if n := f.sim.Keys(); n != 16384 {
				t.Errorf("%d keys after growing, want 16384", n)
			}

			// Shrinking drains the pods first; they are removed afterwards.
			f.vk.Spec.Shards = 2
			for range 60 {
				ctx, done := withSession(context.Background())
				err := f.r.reconcileTopology(ctx, f.vk)
				done()
				if err == nil {
					break
				}
			}
			f.stop("vk-4")
			f.stop("vk-5")
			f.settle()
			if n := f.sim.Keys(); n != 16384 {
				t.Errorf("%d keys after shrinking, want 16384", n)
			}
			if got := f.shape(); len(got) != 2 {
				t.Errorf("shape after shrinking = %q", got)
			}
		})
	}
}

// A primary whose pod comes back without its data is replaced by its
// replica before its old ID is forgotten.
func TestTopologyReplacesALostPrimary(t *testing.T) {
	f := newTopology(t, "9.0.1", 3, 1)
	f.vk.Spec.TakeoverPolicy = hyperv1.TakeoverAutomatic
	f.settle()
	f.sim.Fill()
	f.stop("vk-0")
	if err := f.pass(); !errors.Is(err, errClusterNotReady) {
		t.Fatalf("with a pod missing: %v, want not ready", err)
	}
	f.start("vk-0")
	f.settle()
	if n := f.sim.Keys(); n != 16384 {
		t.Errorf("%d keys, want 16384", n)
	}
	if got := f.shape(); len(got) != 3 || !strings.HasPrefix(got[2], "vk-3 0-5460") {
		t.Errorf("shape = %q, want vk-3 to have taken the first shard", got)
	}
}

// Under takeoverPolicy Manual the replica of a vanished primary waits for
// the annotation to name the primary, and the Valkey is Degraded meanwhile.
func TestTopologyWaitsToTakeOver(t *testing.T) {
	f := newTopology(t, "9.0.1", 3, 1)
	if got := takeoverPolicy(f.vk); got != hyperv1.TakeoverManual {
		t.Fatalf("default policy with volumes = %s, want Manual", got)
	}
	f.settle()
	f.sim.Fill()
	old := f.nodeID("vk-0")
	f.stop("vk-0")
	f.start("vk-0")

	waiting := func() metav1.Condition {
		t.Helper()
		ctx, done := withSession(context.Background())
		defer done()
		vk := f.vk.DeepCopy()
		ctx, tr := withStatusTracker(ctx, vk)
		err := f.r.reconcileTopology(ctx, vk)
		if !errors.Is(err, errClusterNotReady) {
			t.Fatalf("waiting for approval: %v, want not ready", err)
		}
		setStandardConditions(vk, tr, err)
		return condition(t, vk, hyperv1.ValkeyConditionDegraded)
	}
	for range 10 {
		_ = f.pass()
	}
	for _, c := range f.sim.Commands {
		if strings.Contains(c, "takeover") {
			t.Fatalf("took over without approval: %v", f.sim.Commands)
		}
	}
	c := waiting()
	if c.Status != metav1.ConditionTrue || c.Reason != ReasonAwaitingManualTakeover || !strings.Contains(c.Message, old) {
		t.Fatalf("Degraded = %s %s %q, want True AwaitingManualTakeover naming %s", c.Status, c.Reason, c.Message, old)
	}

	// Another ID approves nothing.
	f.vk.Annotations = map[string]string{ApproveTakeoverAnnotation: "0000000000000000000000000000000000000000"}
	if c := waiting(); c.Reason != ReasonAwaitingManualTakeover {
		t.Fatalf("Degraded reason = %s after approving another ID", c.Reason)
	}

	f.vk.Annotations[ApproveTakeoverAnnotation] = "0000000000000000000000000000000000000000, " + old
	f.settle()
	if n := f.sim.Keys(); n != 16384 {
		t.Errorf("%d keys, want 16384", n)
	}
	if got := f.shape(); len(got) != 3 || !strings.HasPrefix(got[2], "vk-3 0-5460") {
		t.Errorf("shape = %q, want vk-3 to have taken the first shard", got)
	}
}

func TestTakeoverPolicyDefault(t *testing.T) {
	for _, tc := range []struct {
		name string
		spec hyperv1.ValkeySpec
		want hyperv1.TakeoverPolicy
	}{
		{"volumes", hyperv1.ValkeySpec{}, hyperv1.TakeoverManual},
		{"rdb", hyperv1.ValkeySpec{Persistence: &hyperv1.PersistenceSpec{Mode: hyperv1.PersistenceRDB}}, hyperv1.TakeoverManual},
		{"none", hyperv1.ValkeySpec{Persistence: &hyperv1.PersistenceSpec{Mode: hyperv1.PersistenceNone}}, hyperv1.TakeoverAutomatic},
		{"emptyDir", hyperv1.ValkeySpec{EmptyDir: &corev1.EmptyDirVolumeSource{}}, hyperv1.TakeoverAutomatic},
		{"explicit", hyperv1.ValkeySpec{EmptyDir: &corev1.EmptyDirVolumeSource{}, TakeoverPolicy: hyperv1.TakeoverManual}, hyperv1.TakeoverManual},
	} {
		if got := takeoverPolicy(&hyperv1.Valkey{Spec: tc.spec}); got != tc.want {
			t.Errorf("%s: %s, want %s", tc.name, got, tc.want)
		}
	}
}

// Pods that all restart know each other at addresses nobody has any more.
func TestTopologyMeetsMovedPods(t *testing.T) {
	f := newTopology(t, "9.0.1", 3, 0)
	f.settle()
	for i := range 3 {
		pod := f.pod(fmt.Sprintf("vk-%d", i))
		to := fmt.Sprintf("10.1.0.%d", i)
		f.sim.Move(pod.Status.PodIP, to)
		pod.Status.PodIP = to
		if err := f.c.Status().Update(context.Background(), pod); err != nil {
			t.Fatal(err)
		}
	}
	f.settle()
	f.want("vk-0 0-5460 +0", "vk-1 5461-10921 +0", "vk-2 10922-16383 +0")
}

// A migration is started by one reconcile and looked at by later ones: none
// waits for it, and an operator that restarts in between finds it in status.
func TestReshardDoesNotWait(t *testing.T) {
	f := newTopology(t, "9.0.1", 1, 0)
	f.settle()
	f.sim.Fill()
	f.sim.MigrationPolls = 3
	f.scale(2)
	var migration *hyperv1.SlotMigrationStatus
	for range 20 {
		err := f.pass()
		if m := f.vk.Status.SlotMigration; m != nil {
			if !f.serving(err) {
				t.Errorf("not Available while slots migrate (%v)", err)
			}
			migration = m.DeepCopy()
			if d := requeueFor(err).RequeueAfter; d > 2*time.Second {
				t.Errorf("comes back in %s while migrating (%v)", d, err)
			}
		}
		if err == nil {
			break
		}
	}
	if migration == nil || migration.Source != "vk-0" || migration.Target != "vk-1" || migration.Slots != 8192 {
		t.Errorf("status.slotMigration = %+v", migration)
	}
	if f.vk.Status.SlotMigration != nil {
		t.Errorf("status.slotMigration stays after the migration: %+v", f.vk.Status.SlotMigration)
	}
	f.want("vk-0 0-8191 +0", "vk-1 8192-16383 +0")
	started := 0
	for _, c := range f.sim.Commands {
		if strings.Contains(c, "migrateslots") {
			started++
		}
	}
	if started != 1 {
		t.Errorf("%d migrations started, want 1: %v", started, f.sim.Commands)
	}
}

// A cluster with a pod down, or that was never formed, isn't Available.
func TestUnreadyClusterIsNotServing(t *testing.T) {
	f := newTopology(t, "9.0.1", 3, 0)
	if f.serving(notReadyf("not formed")) {
		t.Error("Available before it has slots")
	}
	f.settle()
	f.sim.Stop(f.pod("vk-1").Status.PodIP)
	if f.serving(notReadyf("node vk-1 is not reachable yet")) {
		t.Error("Available with a primary down")
	}
}

// A reconcile that changed the cluster doesn't vouch for it from what an
// earlier one said, though the throttled probe isn't due. Nor does the first
// that isn't Ready: it probes, as what later ones keep has to have been seen.
func TestChangedClusterIsNotServingFromStaleStatus(t *testing.T) {
	f := newTopology(t, "9.0.1", 3, 0)
	f.settle()
	f.sim.Stop(f.pod("vk-1").Status.PodIP)

	run := func(change, wasReady bool) bool {
		vk := f.vk.DeepCopy()
		vk.Status.Ready = wasReady
		meta.SetStatusCondition(&vk.Status.Conditions, metav1.Condition{Type: hyperv1.ValkeyConditionAvailable,
			Status: metav1.ConditionTrue, Reason: "ClusterServing"})
		ctx, done := withSession(context.Background())
		defer done()
		ctx, tr := withStatusTracker(ctx, vk)
		f.r.nodeProbes = nodeProbeTracker{}
		f.r.nodeProbes.probed(vk, time.Now())
		if change {
			sessionFrom(ctx).changed()
		}
		if _, err := f.r.waitUnready(ctx, vk, notReadyf("node vk-1 is not reachable yet")); !errors.Is(err, errHalt) {
			t.Fatal(err)
		}
		setStandardConditions(vk, tr, nil)
		return condition(t, vk, hyperv1.ValkeyConditionAvailable).Status == metav1.ConditionTrue
	}
	if !run(false, false) {
		t.Error("an unchanged cluster between probes lost the Available it had")
	}
	if run(true, false) {
		t.Error("Available with a primary down, after the reconcile changed the cluster")
	}
	if run(false, true) {
		t.Error("Available with a primary down, on the first pass that isn't Ready")
	}
}

// A not-Ready Valkey whose reconcile fails before it looks at the cluster
// doesn't keep the Available it had: it may fail like that for good.
func TestFailedReconcileIsNotServingFromStaleStatus(t *testing.T) {
	f := newTopology(t, "9.0.1", 3, 0)
	f.settle()
	vk := f.vk.DeepCopy()
	vk.Status.Ready = false
	meta.SetStatusCondition(&vk.Status.Conditions, metav1.Condition{Type: hyperv1.ValkeyConditionAvailable,
		Status: metav1.ConditionTrue, Reason: "ClusterServing"})
	ctx, done := withSession(context.Background())
	defer done()
	ctx, tr := withStatusTracker(ctx, vk)
	failure := errors.New("the password Secret can't be read")
	if _, err := f.r.waitUnready(ctx, vk, failure); !errors.Is(err, failure) {
		t.Fatalf("got %v, want the failure", err)
	}
	setStandardConditions(vk, tr, failure)
	if c := condition(t, vk, hyperv1.ValkeyConditionAvailable); c.Status == metav1.ConditionTrue {
		t.Errorf("Available %s (%s) while every reconcile fails", c.Status, c.Reason)
	}
}

// A failed migration is an error, so the Valkey is Degraded and the retry
// backs off, and it is tried again.
func TestReshardReportsAFailedMigration(t *testing.T) {
	f := newTopology(t, "9.0.1", 1, 0)
	f.settle()
	f.sim.Fill()
	f.sim.FailMigrations = 1
	f.scale(2)
	var failed error
	for range 20 {
		if err := f.pass(); err != nil && !errors.Is(err, errClusterNotReady) {
			failed = err
			break
		}
	}
	if failed == nil || !strings.Contains(failed.Error(), "the target went away") {
		t.Fatalf("got %v, want the migration's failure", failed)
	}
	if f.vk.Status.SlotMigration != nil {
		t.Error("the failed migration stays in status")
	}
	f.settle()
	f.want("vk-0 0-8191 +0", "vk-1 8192-16383 +0")
	if n := f.sim.Keys(); n != 16384 {
		t.Errorf("%d keys, want 16384", n)
	}
}

// A home that stops being one while it migrates slots never gets to the
// reshard step again, and still reports the migration until it ends, not for
// good.
func TestMigrationOfAFormerHomeEnds(t *testing.T) {
	_, _, satellite := testGlobal("west")
	for name, g := range map[string]*globalContext{"satellite": satellite, "spread": spreadGlobal("west")} {
		t.Run(name, func(t *testing.T) {
			f := newTopology(t, "9.0.1", 1, 0)
			f.settle()
			f.sim.Fill()
			f.sim.MigrationPolls = 3
			f.scale(2)
			for range 20 {
				if _ = f.pass(); f.vk.Status.SlotMigration != nil {
					break
				}
			}
			if f.vk.Status.SlotMigration == nil {
				t.Fatal("no migration started")
			}

			place := func() error {
				ctx, done := withSession(context.Background())
				defer done()
				snap, err := f.r.observe(ctx, f.vk)
				if err != nil {
					t.Fatal(err)
				}
				return f.r.placeMembers(ctx, &topology{valkey: f.vk, global: g, snap: snap, nodes: snap.Connected(),
					foreign: map[string]*cluster.Peer{"e0": primaryPeer("e0", 0)}})
			}
			if err := place(); !errors.Is(err, errClusterNotReady) || f.vk.Status.SlotMigration == nil {
				t.Errorf("while it runs: %v, status.slotMigration = %+v", err, f.vk.Status.SlotMigration)
			}
			for range 10 {
				if err := place(); err != nil && !errors.Is(err, errClusterNotReady) {
					t.Fatal(err)
				}
			}
			if m := f.vk.Status.SlotMigration; m != nil {
				t.Errorf("status.slotMigration stays after the migration: %+v", m)
			}
		})
	}
}

// placeOn puts each pod on a Kubernetes node, by pod name.
func (f *topologyFixture) placeOn(hosts map[string]string) {
	f.t.Helper()
	for name, host := range hosts {
		pod := f.pod(name)
		pod.Spec.NodeName = host
		if err := f.c.Update(context.Background(), pod); err != nil {
			f.t.Fatal(err)
		}
	}
}

// primaryHosts is the Kubernetes node of each shard's primary, in pod order.
func (f *topologyFixture) primaryHosts() []string {
	f.t.Helper()
	snap, err := f.r.observeAfresh(context.Background(), f.vk, resources.Valkey)
	if err != nil {
		f.t.Fatal(err)
	}
	var out []string
	for _, n := range snap.Nodes {
		if n.OwnsSlots() {
			out = append(out, n.Host)
		}
	}
	return out
}

func TestTopologySpreadsPrimaries(t *testing.T) {
	// Every primary on a, as failovers can leave them; the replicas on b
	// and c.
	crowded := map[string]string{"vk-0": "a", "vk-1": "a", "vk-2": "a", "vk-3": "b", "vk-4": "c", "vk-5": "b"}
	for _, placement := range []hyperv1.PrimaryPlacement{"", hyperv1.PrimarySpread, hyperv1.PrimaryAny} {
		t.Run(string(placement), func(t *testing.T) {
			f := newTopology(t, "9.0.1", 3, 1)
			f.vk.Spec.PrimaryPlacement = placement
			f.settle()
			f.placeOn(crowded)
			f.settle()
			got := f.primaryHosts()
			slices.Sort(got)
			want := []string{"a", "b", "c"}
			if placement == hyperv1.PrimaryAny {
				want = []string{"a", "a", "a"}
			}
			if !slices.Equal(got, want) {
				t.Fatalf("primaries on %v, want %v\ncommands: %s", got, want, strings.Join(f.sim.Commands, "\n"))
			}
			failovers := 0
			for _, c := range f.sim.Commands {
				if strings.Contains(c, "failover") {
					failovers++
				}
			}
			if placement != hyperv1.PrimaryAny && failovers != 2 {
				t.Errorf("%d failovers, want 2: one per primary moved", failovers)
			}
		})
	}
}

func TestSpreadPrimariesWaitsForAQuietCluster(t *testing.T) {
	crowded := map[string]string{"vk-0": "a", "vk-1": "a", "vk-2": "a", "vk-3": "b", "vk-4": "c", "vk-5": "b"}
	reattached := false
	for name, busy := range map[string]func(*topologyFixture, context.Context) context.Context{
		"replicas pointed elsewhere in this pass": func(f *topologyFixture, ctx context.Context) context.Context {
			reattached = true
			return ctx
		},
		"a slot migration": func(f *topologyFixture, ctx context.Context) context.Context {
			f.vk.Status.SlotMigration = &hyperv1.SlotMigrationStatus{Name: "m"}
			return ctx
		},
		"a rollout": func(f *topologyFixture, ctx context.Context) context.Context {
			ctx, tr := withStatusTracker(ctx, f.vk)
			tr.rolloutPods = ptr.To(int32(2))
			return ctx
		},
		"a change earlier in the reconcile": func(f *topologyFixture, ctx context.Context) context.Context {
			sessionFrom(ctx).changed()
			return ctx
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := newTopology(t, "9.0.1", 3, 1)
			f.settle()
			f.placeOn(crowded)
			ctx, done := withSession(context.Background())
			defer done()
			ctx = busy(f, ctx)
			snap, err := f.r.observeAfresh(ctx, f.vk, resources.Valkey)
			if err != nil {
				t.Fatal(err)
			}
			tp := &topology{valkey: f.vk, snap: snap, nodes: snap.Connected(), pods: 6, reattached: reattached}
			reattached = false
			for _, n := range tp.nodes {
				if n.OwnsSlots() {
					tp.primaries = append(tp.primaries, n)
				}
			}
			before := len(f.sim.Commands)
			if err := f.r.spreadPrimaries(ctx, tp); err != nil {
				t.Fatal(err)
			}
			if got := f.sim.Commands[before:]; len(got) > 0 {
				t.Errorf("spread during %s: %v", name, got)
			}
		})
	}
}

// TestSpreadPrimariesWaitsForTheFailover: CLUSTER FAILOVER only starts a
// failover. Passes that run before it lands still see the old primaries, and
// must not start another shard's failover (or restart this one) meanwhile.
func TestSpreadPrimariesWaitsForTheFailover(t *testing.T) {
	crowded := map[string]string{"vk-0": "a", "vk-1": "a", "vk-2": "a", "vk-3": "b", "vk-4": "c", "vk-5": "b"}
	failovers := func(f *topologyFixture) int {
		n := 0
		for _, c := range f.sim.Commands {
			if strings.Contains(c, "failover") {
				n++
			}
		}
		return n
	}
	f := newTopology(t, "9.0.1", 3, 1)
	f.settle()
	f.placeOn(crowded)
	f.sim.HoldFailovers = true
	for range 3 {
		_ = f.pass()
	}
	if got := failovers(f); got != 1 {
		t.Fatalf("%d failovers before the first landed, want 1\ncommands: %s", got, strings.Join(f.sim.Commands, "\n"))
	}
	f.sim.HoldFailovers = false
	f.sim.LandFailovers()
	f.settle()
	got := f.primaryHosts()
	slices.Sort(got)
	if want := []string{"a", "b", "c"}; !slices.Equal(got, want) {
		t.Fatalf("primaries on %v, want %v", got, want)
	}
	if got := failovers(f); got != 2 {
		t.Errorf("%d failovers, want 2: one per primary moved", got)
	}
}

func TestSpreadPrimariesRetriesAFailoverThatTimedOut(t *testing.T) {
	crowded := map[string]string{"vk-0": "a", "vk-1": "a", "vk-2": "a", "vk-3": "b", "vk-4": "c", "vk-5": "b"}
	f := newTopology(t, "9.0.1", 3, 1)
	f.settle()
	f.placeOn(crowded)
	f.sim.HoldFailovers = true
	_ = f.pass()
	pod, _, ok := f.r.spreads.inFlight(f.vk)
	if !ok {
		t.Fatal("no spread failover in flight")
	}
	// The failover never landed: once failoverTimeout has passed the
	// next pass may send one again.
	f.r.spreads.pending[client.ObjectKeyFromObject(f.vk)] = pendingFailover{pod: pod, at: time.Now().Add(-failoverTimeout)}
	before := len(f.sim.Commands)
	_ = f.pass()
	got := f.sim.Commands[before:]
	if len(got) != 1 || !strings.Contains(got[0], "failover") {
		t.Fatalf("after the timeout: %v, want one failover", got)
	}
	// The replica whose promotion never landed is held back: another
	// shard's is tried instead of the same one again.
	if strings.HasPrefix(got[0], pod+" ") {
		t.Errorf("after the timeout: %v, want a replica other than %s", got, pod)
	}
	if !f.r.spreads.held(f.vk)[pod] {
		t.Errorf("%s not held back after its failover timed out", pod)
	}
}

// TestSpreadPrimariesHoldBacksDouble: each further miss of the same replica
// holds it back twice as long, up to spreadHoldMax; one that lands is
// forgotten.
func TestSpreadPrimariesHoldBacksDouble(t *testing.T) {
	vk := &hyperv1.Valkey{ObjectMeta: metav1.ObjectMeta{Name: "vk", Namespace: "default"}}
	var tr spreadTracker
	want := []time.Duration{spreadHold, 2 * spreadHold, 4 * spreadHold, 8 * spreadHold, spreadHoldMax, spreadHoldMax}
	for i, w := range want {
		if got := tr.missed(vk, "vk-3"); got != w {
			t.Errorf("miss %d: held for %s, want %s", i+1, got, w)
		}
	}
	tr.landed(vk, "vk-3")
	if tr.held(vk)["vk-3"] {
		t.Error("still held after its promotion landed")
	}
	if got := tr.missed(vk, "vk-3"); got != spreadHold {
		t.Errorf("after landing: held for %s, want %s", got, spreadHold)
	}
}

// TestSpreadTrackerForget: a Valkey created again under a deleted one's name
// neither waits for the old one's failover nor inherits its holds.
func TestSpreadTrackerForget(t *testing.T) {
	vk := &hyperv1.Valkey{ObjectMeta: metav1.ObjectMeta{Name: "vk", Namespace: "default"}}
	var tr spreadTracker
	tr.set(vk, "vk-3")
	tr.missed(vk, "vk-4")
	tr.forget(client.ObjectKeyFromObject(vk))
	if pod, _, ok := tr.inFlight(vk); ok {
		t.Errorf("still waiting for the failover to %s", pod)
	}
	if tr.held(vk)["vk-4"] {
		t.Error("vk-4 still held back")
	}
}

// TestSpreadPrimariesKeepsReady: a spread failover is planned and loses no
// writes, so the topology phase waits for it without touching Ready or
// Progressing.
func TestSpreadPrimariesKeepsReady(t *testing.T) {
	crowded := map[string]string{"vk-0": "a", "vk-1": "a", "vk-2": "a", "vk-3": "b", "vk-4": "c", "vk-5": "b"}
	f := newTopology(t, "9.0.1", 3, 1)
	f.settle()
	f.placeOn(crowded)
	f.sim.HoldFailovers = true
	f.vk.Status.Ready = true
	for range 2 {
		ctx, done := withSession(context.Background())
		ctx, tr := withStatusTracker(ctx, f.vk)
		res, err := f.r.topologyPhase(ctx, &scope{valkey: f.vk, status: tr})
		done()
		if !errors.Is(err, errHalt) || res.RequeueAfter == 0 {
			t.Fatalf("topologyPhase = %v, %v; want a requeue and errHalt", res, err)
		}
		if !f.vk.Status.Ready {
			t.Fatal("Ready cleared while a spread failover lands")
		}
		if tr.progressing != nil {
			t.Fatalf("Progressing set while a spread failover lands: %v", tr.progressing)
		}
	}
}

// TestSpreadPrimariesWaitsThroughOtherWork: a failover already sent is
// waited for even when a rollout, a spec change or primaryPlacement Any
// arrives meanwhile, so the rollout phase never acts on a shard whose
// primary is changing hands.
func TestSpreadPrimariesWaitsThroughOtherWork(t *testing.T) {
	crowded := map[string]string{"vk-0": "a", "vk-1": "a", "vk-2": "a", "vk-3": "b", "vk-4": "c", "vk-5": "b"}
	f := newTopology(t, "9.0.1", 3, 1)
	f.settle()
	f.placeOn(crowded)
	f.sim.HoldFailovers = true
	if err := f.pass(); !errors.Is(err, errSpreadWait) {
		t.Fatalf("first pass: %v, want errSpreadWait", err)
	}
	f.vk.Spec.PrimaryPlacement = hyperv1.PrimaryAny
	ctx, done := withSession(context.Background())
	defer done()
	sessionFrom(ctx).changed()
	ctx, tr := withStatusTracker(ctx, f.vk)
	tr.rolloutPods = ptr.To(int32(2))
	before := len(f.sim.Commands)
	if err := f.r.reconcileTopology(ctx, f.vk); !errors.Is(err, errSpreadWait) {
		t.Fatalf("with a rollout starting: %v, want errSpreadWait", err)
	}
	if got := f.sim.Commands[before:]; len(got) > 0 {
		t.Errorf("commands while waiting: %v", got)
	}
}

// TestSpreadPrimariesWaitsThroughAScale: a scale arriving while a spread
// failover lands no longer matches the snapshot, which spreadPrimaries
// skips; the wait for the failover in flight must not be skipped with it.
func TestSpreadPrimariesWaitsThroughAScale(t *testing.T) {
	crowded := map[string]string{"vk-0": "a", "vk-1": "a", "vk-2": "a", "vk-3": "b", "vk-4": "c", "vk-5": "b"}
	f := newTopology(t, "9.0.1", 3, 1)
	f.settle()
	f.placeOn(crowded)
	f.sim.HoldFailovers = true
	if err := f.pass(); !errors.Is(err, errSpreadWait) {
		t.Fatalf("first pass: %v, want errSpreadWait", err)
	}
	f.scale(4)
	before := len(f.sim.Commands)
	if err := f.pass(); !errors.Is(err, errSpreadWait) {
		t.Fatalf("with a scale arriving: %v, want errSpreadWait", err)
	}
	if got := f.sim.Commands[before:]; len(got) > 0 {
		t.Errorf("commands while waiting: %v", got)
	}
}

// TestSpreadPrimariesRefused: a spread failover Valkey refuses changes
// nothing, so it neither fails the reconcile nor is sent again on the next.
func TestSpreadPrimariesRefused(t *testing.T) {
	crowded := map[string]string{"vk-0": "a", "vk-1": "a", "vk-2": "a", "vk-3": "b", "vk-4": "c", "vk-5": "b"}
	f := newTopology(t, "9.0.1", 3, 1)
	f.settle()
	f.placeOn(crowded)
	f.sim.RefuseFailovers = cluster.Refusal("ERR Master is down or failed, please use CLUSTER FAILOVER FORCE")
	if err := f.pass(); err != nil {
		t.Fatalf("pass with the failover refused: %v, want nil", err)
	}
	if _, _, ok := f.r.spreads.inFlight(f.vk); ok {
		t.Error("a refused failover is waited for")
	}
	held := f.r.spreads.held(f.vk)
	if len(held) != 1 {
		t.Fatalf("held back %v, want the one replica refused", held)
	}
	for pod := range held {
		if err := f.pass(); err != nil {
			t.Fatalf("second pass: %v", err)
		}
		// Another replica may be tried; the held one is not.
		if !f.r.spreads.held(f.vk)[pod] {
			t.Errorf("%s no longer held back", pod)
		}
	}
}

// TestSpreadPrimariesNoAnswer: a spread failover whose answer was lost may
// have started, so it is waited for like one that was sent, and the replica
// is held back if it never lands.
func TestSpreadPrimariesNoAnswer(t *testing.T) {
	crowded := map[string]string{"vk-0": "a", "vk-1": "a", "vk-2": "a", "vk-3": "b", "vk-4": "c", "vk-5": "b"}
	f := newTopology(t, "9.0.1", 3, 1)
	f.settle()
	f.placeOn(crowded)
	f.sim.RefuseFailovers = errors.New("i/o timeout")
	if err := f.pass(); !errors.Is(err, errSpreadWait) {
		t.Fatalf("pass with no answer: %v, want errSpreadWait", err)
	}
	pod, _, ok := f.r.spreads.inFlight(f.vk)
	if !ok {
		t.Fatal("a failover with no answer is not waited for")
	}
	before := len(f.sim.Commands)
	if err := f.pass(); !errors.Is(err, errSpreadWait) {
		t.Fatalf("next pass: %v, want errSpreadWait", err)
	}
	if got := f.sim.Commands[before:]; len(got) > 0 {
		t.Errorf("commands while waiting: %v", got)
	}
	f.r.spreads.pending[client.ObjectKeyFromObject(f.vk)] = pendingFailover{pod: pod, at: time.Now().Add(-failoverTimeout)}
	_ = f.pass()
	if !f.r.spreads.held(f.vk)[pod] {
		t.Errorf("%s not held back after its failover never landed", pod)
	}
}

// TestSpreadPrimariesNoAnswerLands: a spread failover whose answer was lost
// but which went through raises its Failover event once it lands, as one
// that was answered does.
func TestSpreadPrimariesNoAnswerLands(t *testing.T) {
	crowded := map[string]string{"vk-0": "a", "vk-1": "a", "vk-2": "a", "vk-3": "b", "vk-4": "c", "vk-5": "b"}
	f := newTopology(t, "9.0.1", 3, 1)
	f.settle()
	f.placeOn(crowded)
	f.sim.HoldFailovers = true
	f.sim.LoseFailoverAnswers = errors.New("i/o timeout")
	if err := f.pass(); !errors.Is(err, errSpreadWait) {
		t.Fatalf("pass with no answer: %v, want errSpreadWait", err)
	}
	pod, _, _ := f.r.spreads.inFlight(f.vk)
	rec := f.r.Recorder.(*events.FakeRecorder)
	drain := func() (out []string) {
		for {
			select {
			case e := <-rec.Events:
				out = append(out, e)
			default:
				return out
			}
		}
	}
	for _, e := range drain() {
		if strings.Contains(e, "spread the primaries") {
			t.Errorf("event before the failover landed: %s", e)
		}
	}
	f.sim.HoldFailovers, f.sim.LoseFailoverAnswers = false, nil
	f.sim.LandFailovers()
	if err := f.pass(); err != nil && !errors.Is(err, errSpreadWait) {
		t.Fatalf("pass after landing: %v", err)
	}
	if f.r.spreads.held(f.vk)[pod] {
		t.Errorf("%s held back though its failover landed", pod)
	}
	found := 0
	for _, e := range drain() {
		if strings.Contains(e, "Promoted "+pod+" to spread the primaries") {
			found++
		}
	}
	if found != 1 {
		t.Errorf("%d Failover events for %s once it landed, want 1", found, pod)
	}
}

func TestSpreadLanded(t *testing.T) {
	primary := func(name string, connected bool, slots ...cluster.SlotRange) *cluster.Node {
		return &cluster.Node{Name: name, Connected: connected, Flags: []string{cluster.RolePrimary}, Slots: slots}
	}
	replica := &cluster.Node{Name: "vk-3", Connected: true, Flags: []string{"slave"}}
	shard := cluster.SlotRange{Start: 0, End: 5460}
	for _, tc := range []struct {
		name  string
		nodes []*cluster.Node
		want  bool
	}{
		{"still a replica", []*cluster.Node{primary("vk-0", true, shard), replica}, false},
		{"promoted", []*cluster.Node{{Name: "vk-0", Connected: true, Flags: []string{"slave"}}, primary("vk-3", true, shard)}, true},
		{"old primary still claims the slots", []*cluster.Node{primary("vk-0", true, shard), primary("vk-3", true, shard)}, false},
		{"not answering", []*cluster.Node{primary("vk-0", true, shard), {Name: "vk-3"}}, false},
		{"gone", []*cluster.Node{primary("vk-0", true, shard)}, true},
		{"terminating", []*cluster.Node{primary("vk-0", true, shard), {Name: "vk-3", Terminating: true}}, true},
	} {
		if got := spreadLanded(&cluster.Snapshot{Nodes: tc.nodes}, "vk-3"); got != tc.want {
			t.Errorf("%s: landed %v, want %v", tc.name, got, tc.want)
		}
	}
}
