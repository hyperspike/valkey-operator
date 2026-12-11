package controller

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"
	appsv1 "k8s.io/api/apps/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	"sigs.k8s.io/controller-runtime/pkg/metrics"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	hyperv1 "hyperspike.io/valkey-operator/api/v1"
	"hyperspike.io/valkey-operator/internal/cluster"
)

// A migration whose end the status write didn't record is found ended again
// by the next reconcile: it is counted once.
func TestMigrationEndedOnce(t *testing.T) {
	key := types.NamespacedName{Namespace: "metrics", Name: "once"}
	vk := &hyperv1.Valkey{ObjectMeta: metav1.ObjectMeta{Name: key.Name, Namespace: key.Namespace}}
	t.Cleanup(func() { deleteValkeyMetrics(key) })
	m1 := &hyperv1.SlotMigrationStatus{Name: "m1"}
	if !migrationEnded(vk, m1) {
		t.Error("the first end of m1 isn't counted")
	}
	if migrationEnded(vk, m1) {
		t.Error("m1 is counted twice")
	}
	if !migrationEnded(vk, &hyperv1.SlotMigrationStatus{Name: "m2"}) {
		t.Error("the next migration isn't counted")
	}
	deleteValkeyMetrics(key)
	if !migrationEnded(vk, &hyperv1.SlotMigrationStatus{Name: "m2"}) {
		t.Error("a Valkey made again under the same name inherits what was counted")
	}
}

func TestValkeyMetrics(t *testing.T) {
	key := types.NamespacedName{Namespace: "metrics", Name: "vk"}
	vk := &hyperv1.Valkey{ObjectMeta: metav1.ObjectMeta{Name: key.Name, Namespace: key.Namespace}}
	vk.Status.Ready = true
	// Rolling: available, not ready.
	setStandardConditions(vk, &statusTracker{progressing: &metav1.Condition{Reason: "RollingOut"}}, nil)
	vk.Status.SlotMigration = &hyperv1.SlotMigrationStatus{StartedAt: ptr.To(metav1.NewTime(time.Now().Add(-time.Minute)))}
	recordValkeyMetrics(vk)
	recordSlotsAssigned(vk, &cluster.Snapshot{Nodes: []*cluster.Node{
		{Connected: true, SlotsAssigned: 16384}, {Connected: true, SlotsAssigned: 100}, {SlotsAssigned: 0}}})
	countFailover(vk, failoverRollout)
	observeMigration(vk, vk.Status.SlotMigration)
	observeMigration(vk, &hyperv1.SlotMigrationStatus{})

	gauge := func(m interface {
		valkeyVec
	}) float64 {
		t.Helper()
		return testutil.ToFloat64(m)
	}
	for name, tc := range map[string]struct {
		got, want float64
	}{
		"ready":     {gauge(valkeyReady), 0},
		"available": {gauge(valkeyAvailable), 1},
		"in flight": {gauge(valkeyReshardInFlight), 1},
		"slots":     {gauge(valkeySlotsAssigned), 100},
		"failures":  {gauge(valkeyReshardFailures), 0},
		"failovers": {gauge(valkeyFailovers), 1},
		"durations": {float64(testutil.CollectAndCount(valkeyReshardDuration)), 1},
	} {
		if tc.got != tc.want {
			t.Errorf("%s = %v, want %v", name, tc.got, tc.want)
		}
	}

	// A node that has yet to join knows of no slots.
	recordSlotsAssigned(vk, &cluster.Snapshot{Nodes: []*cluster.Node{
		{Connected: true, SlotsAssigned: 100, Flags: []string{cluster.RolePrimary}, Slots: []cluster.SlotRange{{Start: 0, End: 99}}},
		{Connected: true, Flags: []string{cluster.RolePrimary}}}})
	if got := gauge(valkeySlotsAssigned); got != 100 {
		t.Errorf("slots = %v with a node that has yet to join", got)
	}

	// No node to ask is no news about the slots.
	recordSlotsAssigned(vk, &cluster.Snapshot{Nodes: []*cluster.Node{{}}})
	if got := gauge(valkeySlotsAssigned); got != 100 {
		t.Errorf("slots = %v after no node answered", got)
	}

	// With an invalid spec nobody knows whether it is available.
	setStandardConditions(vk, &statusTracker{invalid: "bad"}, nil)
	recordValkeyMetrics(vk)
	if n := testutil.CollectAndCount(valkeyAvailable); n != 0 {
		t.Errorf("valkey_cluster_available has %d series for an invalid spec", n)
	}

	deleteValkeyMetrics(key)
	for _, m := range valkeyMetrics() {
		if n := testutil.CollectAndCount(m); n != 0 {
			t.Errorf("%d series of a deleted Valkey are left", n)
		}
	}
}

func TestPodsToRoll(t *testing.T) {
	sts := &appsv1.StatefulSet{Spec: appsv1.StatefulSetSpec{Replicas: ptr.To(int32(6))}}
	sts.Status = appsv1.StatefulSetStatus{Replicas: 6, CurrentRevision: "a", UpdateRevision: "b", UpdatedReplicas: 2}
	if got := podsToRoll(sts); got != 4 {
		t.Errorf("rolling: %d", got)
	}
	// Scaled up while it rolls: the new pods start on the new template.
	sts.Spec.Replicas = ptr.To(int32(9))
	if got := podsToRoll(sts); got != 4 {
		t.Errorf("rolling and scaled up: %d", got)
	}
	// A scale up is no rollout.
	sts.Status = appsv1.StatefulSetStatus{CurrentRevision: "a", UpdateRevision: "a", UpdatedReplicas: 2}
	if got := podsToRoll(sts); got != 0 {
		t.Errorf("settled: %d", got)
	}
}

// The rollout gauge is what the reconcile last found with its StatefulSet,
// and 0 while hibernating. It is kept by a reconcile that didn't get there.
func TestRecordRolloutPods(t *testing.T) {
	vk := &hyperv1.Valkey{ObjectMeta: metav1.ObjectMeta{Name: "gauge", Namespace: "default"}}
	gauge := func(tr *statusTracker) float64 {
		t.Helper()
		recordRolloutPods(vk, tr)
		return testutil.ToFloat64(valkeyRolloutPods.WithLabelValues(vk.Namespace, vk.Name))
	}
	if got := gauge(&statusTracker{rolloutPods: ptr.To(int32(2))}); got != 2 {
		t.Errorf("rolling: %v", got)
	}
	if got := gauge(&statusTracker{invalid: "bad"}); got != 2 {
		t.Errorf("not as far as the StatefulSet: %v", got)
	}
	if got := gauge(nil); got != 2 {
		t.Errorf("untracked: %v", got)
	}
	vk.Status.Conditions = []metav1.Condition{{Type: ConditionHibernated, Status: metav1.ConditionTrue, Reason: "Hibernated"}}
	if got := gauge(&statusTracker{}); got != 0 {
		t.Errorf("hibernated: %v", got)
	}
	vk.Status.Conditions = nil
	if got := gauge(&statusTracker{rolloutPods: ptr.To(int32(0))}); got != 0 {
		t.Errorf("settled: %v", got)
	}
}

// The shipped alerts only use metrics the operator exports.
func TestAlertMetricsExist(t *testing.T) {
	rules, err := os.ReadFile(filepath.Join("..", "..", "config", "prometheus", "rules.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	var src []byte
	for _, file := range []string{"metrics.go", "streamgroup.go"} {
		b, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		src = append(src, b...)
	}
	found := regexp.MustCompile(`\bvalkey_[a-z_]+`).FindAllString(string(rules), -1)
	if len(found) == 0 {
		t.Fatal("no metric in the rules")
	}
	for _, name := range found {
		if !strings.Contains(string(src), `"`+name+`"`) {
			t.Errorf("rules.yaml uses %s, which the operator doesn't define", name)
		}
	}
	problems, err := testutil.GatherAndLint(metrics.Registry, "valkey_cluster_ready", "valkey_failovers_total", "valkey_reshard_duration_seconds")
	if err != nil || len(problems) > 0 {
		t.Errorf("%v, %v", problems, err)
	}
}

// The gauges show the status as stored: not one a failed write left only in
// memory, and nothing for a Valkey that is gone.
func TestFinishStatusRecordsWhatIsStored(t *testing.T) {
	ctx := context.Background()
	s := reviewScheme(t)
	key := types.NamespacedName{Namespace: "metrics-stored", Name: "vk"}
	vk := &hyperv1.Valkey{ObjectMeta: metav1.ObjectMeta{Name: key.Name, Namespace: key.Namespace}}
	vk.Status.Ready = true
	setStandardConditions(vk, &statusTracker{}, nil)
	patchFails := errors.New("the API server timed out")
	c := interceptor.NewClient(fake.NewClientBuilder().WithScheme(s).WithObjects(vk).WithStatusSubresource(vk).Build(),
		interceptor.Funcs{SubResourcePatch: func(context.Context, client.Client, string, client.Object, client.Patch, ...client.SubResourcePatchOption) error {
			return patchFails
		}})
	r := &ValkeyReconciler{Client: c, Scheme: s}
	defer deleteValkeyMetrics(key)

	stored := vk.DeepCopy()
	sctx, _ := withStatusTracker(ctx, stored)
	stored.Status.Ready = false
	if _, err := r.finishStatus(sctx, stored, reconcile.Result{}, nil); !errors.Is(err, patchFails) {
		t.Fatalf("finishStatus = %v", err)
	}
	if got := testutil.ToFloat64(valkeyAvailable.WithLabelValues(key.Namespace, key.Name)); got != 1 {
		t.Errorf("valkey_cluster_available = %v, but the status that says 0 wasn't written", got)
	}

	gone := &ValkeyReconciler{Client: fake.NewClientBuilder().WithScheme(s).WithStatusSubresource(vk).Build(), Scheme: s}
	deleted := vk.DeepCopy()
	dctx, _ := withStatusTracker(ctx, deleted)
	deleted.Status.Ready = false
	if _, err := gone.finishStatus(dctx, deleted, reconcile.Result{}, nil); err != nil {
		t.Fatalf("finishStatus of a deleted Valkey = %v", err)
	}
	if valkeyReady.DeleteLabelValues(key.Namespace, key.Name) {
		t.Error("valkey_cluster_ready has a series for a Valkey that is gone")
	}
}
