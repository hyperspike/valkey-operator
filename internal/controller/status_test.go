package controller

import (
	"context"
	"errors"
	"testing"

	"github.com/prometheus/client_golang/prometheus/testutil"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	hyperv1 "hyperspike.io/valkey-operator/api/v1"
	globalcfg "hyperspike.io/valkey-operator/cfg"
)

func condition(t *testing.T, v *hyperv1.Valkey, typ string) metav1.Condition {
	t.Helper()
	c := meta.FindStatusCondition(v.Status.Conditions, typ)
	if c == nil {
		t.Fatalf("no %s condition in %+v", typ, v.Status.Conditions)
	}
	return *c
}

func TestSetStandardConditions(t *testing.T) {
	newValkey := func() *hyperv1.Valkey {
		return &hyperv1.Valkey{ObjectMeta: metav1.ObjectMeta{Name: "vk", Generation: 4}}
	}

	// Healthy and settled.
	v := newValkey()
	v.Status.Ready = true
	setStandardConditions(v, &statusTracker{}, nil)
	if v.Status.ObservedGeneration != 4 {
		t.Fatalf("observedGeneration = %d", v.Status.ObservedGeneration)
	}
	for typ, want := range map[string]metav1.ConditionStatus{
		hyperv1.ValkeyConditionReady:       metav1.ConditionTrue,
		hyperv1.ValkeyConditionAvailable:   metav1.ConditionTrue,
		hyperv1.ValkeyConditionProgressing: metav1.ConditionFalse,
		hyperv1.ValkeyConditionDegraded:    metav1.ConditionFalse,
	} {
		if c := condition(t, v, typ); c.Status != want || c.ObservedGeneration != 4 {
			t.Errorf("%s = %s (generation %d), want %s", typ, c.Status, c.ObservedGeneration, want)
		}
	}

	// Rolling out a healthy cluster: Available, but not Ready until the
	// rollout is done, so observedGeneration never pairs with Ready=True
	// while the old spec still runs.
	v = newValkey()
	v.Status.Ready = true
	tr := &statusTracker{}
	ctx := context.WithValue(context.Background(), statusTrackerKey{}, tr)
	markProgressing(ctx, "RollingOut", "replacing the pods")
	markProgressing(ctx, "Later", "ignored: the first reason wins")
	setStandardConditions(v, tr, nil)
	if c := condition(t, v, hyperv1.ValkeyConditionProgressing); c.Status != metav1.ConditionTrue || c.Reason != "RollingOut" {
		t.Errorf("Progressing = %+v", c)
	}
	if c := condition(t, v, hyperv1.ValkeyConditionReady); c.Status != metav1.ConditionFalse || c.Reason != "RollingOut" {
		t.Errorf("Ready = %+v", c)
	}
	if c := condition(t, v, hyperv1.ValkeyConditionAvailable); c.Status != metav1.ConditionTrue {
		t.Errorf("Available = %+v", c)
	}

	// An error in the middle of the rollout keeps Progressing, and so
	// keeps Ready False.
	setStandardConditions(v, &statusTracker{}, errors.New("dial timeout"))
	if c := condition(t, v, hyperv1.ValkeyConditionReady); c.Status != metav1.ConditionFalse || c.Reason != "RollingOut" {
		t.Errorf("Ready after an error = %+v", c)
	}

	// Once the rollout is done, Ready.
	setStandardConditions(v, &statusTracker{}, nil)
	if c := condition(t, v, hyperv1.ValkeyConditionReady); c.Status != metav1.ConditionTrue {
		t.Errorf("Ready after the rollout = %+v", c)
	}

	// A transient not-ready state is Progressing, not Degraded.
	v = newValkey()
	tr = &statusTracker{}
	ctx = context.WithValue(context.Background(), statusTrackerKey{}, tr)
	markProgressing(ctx, "ClusterChanging", "expected 3 nodes, found 1")
	setStandardConditions(v, tr, nil)
	if c := condition(t, v, hyperv1.ValkeyConditionReady); c.Status != metav1.ConditionFalse || c.Message != "expected 3 nodes, found 1" {
		t.Errorf("Ready = %+v", c)
	}
	if c := condition(t, v, hyperv1.ValkeyConditionDegraded); c.Status != metav1.ConditionFalse {
		t.Errorf("Degraded = %+v", c)
	}

	// An error is Degraded and leaves Progressing as it was.
	v = newValkey()
	v.Status.Ready = true
	meta.SetStatusCondition(&v.Status.Conditions, metav1.Condition{Type: hyperv1.ValkeyConditionProgressing,
		Status: metav1.ConditionTrue, Reason: "RollingOut", Message: "x"})
	setStandardConditions(v, &statusTracker{}, errors.New("services is forbidden"))
	if c := condition(t, v, hyperv1.ValkeyConditionDegraded); c.Status != metav1.ConditionTrue || c.Reason != "ReconcileError" {
		t.Errorf("Degraded = %+v", c)
	}
	if c := condition(t, v, hyperv1.ValkeyConditionProgressing); c.Reason != "RollingOut" {
		t.Errorf("Progressing = %+v", c)
	}

	// An invalid spec, after a healthy reconcile: none of the healthy
	// conditions may remain.
	v = newValkey()
	v.Status.Ready = true
	setStandardConditions(v, &statusTracker{}, nil)
	v.Generation++
	setStandardConditions(v, &statusTracker{invalid: "shards must be at least 1"}, nil)
	if c := condition(t, v, hyperv1.ValkeyConditionAvailable); c.Status != metav1.ConditionUnknown || c.Reason != "InvalidSpec" {
		t.Errorf("Available = %+v", c)
	}
	if c := condition(t, v, hyperv1.ValkeyConditionProgressing); c.Status != metav1.ConditionFalse || c.Reason != "InvalidSpec" {
		t.Errorf("Progressing = %+v", c)
	}
	if v.Status.Ready {
		t.Error("status.ready kept with an invalid spec")
	}
	if c := condition(t, v, hyperv1.ValkeyConditionReady); c.Status != metav1.ConditionFalse || c.Reason != "InvalidSpec" {
		t.Errorf("Ready = %+v", c)
	}

	// Hibernated: not Ready, not Progressing.
	v = newValkey()
	meta.SetStatusCondition(&v.Status.Conditions, metav1.Condition{Type: ConditionHibernated,
		Status: metav1.ConditionTrue, Reason: "Hibernated", Message: "every pod is stopped"})
	setStandardConditions(v, &statusTracker{}, nil)
	if c := condition(t, v, hyperv1.ValkeyConditionReady); c.Status != metav1.ConditionFalse || c.Reason != "Hibernated" {
		t.Errorf("Ready = %+v", c)
	}
	if c := condition(t, v, hyperv1.ValkeyConditionProgressing); c.Status != metav1.ConditionFalse {
		t.Errorf("Progressing = %+v", c)
	}
}

// The status is patched only when it changed, and a patch computed from a
// stale read fails instead of overwriting a newer status.
func TestPatchStatus(t *testing.T) {
	ctx := context.Background()
	vk := &hyperv1.Valkey{ObjectMeta: metav1.ObjectMeta{Name: "vk", Namespace: "default"}}
	patches := 0
	r, c := hibernationFixture(t, vk)
	r.Client = interceptor.NewClient(c.(client.WithWatch), interceptor.Funcs{
		SubResourcePatch: func(ctx context.Context, cl client.Client, sub string, obj client.Object, p client.Patch, o ...client.SubResourcePatchOption) error {
			patches++
			return cl.SubResource(sub).Patch(ctx, obj, p, o...)
		},
	})

	got := &hyperv1.Valkey{}
	if err := c.Get(ctx, client.ObjectKeyFromObject(vk), got); err != nil {
		t.Fatal(err)
	}
	tctx, _ := withStatusTracker(ctx, got)
	if err := r.patchStatus(tctx, got); err != nil || patches != 0 {
		t.Fatalf("unchanged status: err = %v, %d patches", err, patches)
	}
	got.Status.Ready = true
	got.Spec.Shards = 9 // in-memory defaulting, never written
	if err := r.patchStatus(tctx, got); err != nil || patches != 1 {
		t.Fatalf("changed status: err = %v, %d patches", err, patches)
	}
	if got.Spec.Shards != 9 {
		t.Fatal("the patch response overwrote the in-memory spec")
	}
	// A second change in the same reconcile diffs against the first.
	got.Status.NetworkPolicy = hyperv1.NetworkPolicyKubernetes
	if err := r.patchStatus(tctx, got); err != nil || patches != 2 {
		t.Fatalf("second change: err = %v, %d patches", err, patches)
	}
	stored := &hyperv1.Valkey{}
	if err := c.Get(ctx, client.ObjectKeyFromObject(vk), stored); err != nil {
		t.Fatal(err)
	}
	if !stored.Status.Ready || stored.Status.NetworkPolicy != hyperv1.NetworkPolicyKubernetes || stored.Spec.Shards == 9 {
		t.Fatalf("stored %+v / %+v", stored.Status, stored.Spec)
	}

	// Someone else writes the object; a status computed before that conflicts.
	stale := stored.DeepCopy()
	sctx, _ := withStatusTracker(ctx, stale)
	stored.Status.Ready = false
	if err := c.Status().Update(ctx, stored); err != nil {
		t.Fatal(err)
	}
	stale.Status.Nodes = []hyperv1.NodeStatus{{Name: "vk-0"}}
	if err := r.patchStatus(sctx, stale); !apierrors.IsConflict(err) {
		t.Fatalf("stale patch: err = %v, want a conflict", err)
	}
}

// A spec that cannot be acted on is a terminal error, with InvalidSpec
// conditions and a Warning event, and not retried.
func TestReconcileInvalidSpec(t *testing.T) {
	ctx := context.Background()
	vk := &hyperv1.Valkey{ObjectMeta: metav1.ObjectMeta{Name: "vk", Namespace: "default", Generation: 2},
		Spec: hyperv1.ValkeySpec{Shards: 3}}
	r, c := hibernationFixture(t, vk)
	r.GlobalConfig = &globalcfg.Config{Nodes: 3} // no default image anywhere

	_, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(vk)})
	if !errors.Is(err, reconcile.TerminalError(nil)) {
		t.Fatalf("err = %v, want a terminal error", err)
	}
	stored := &hyperv1.Valkey{}
	if err := c.Get(ctx, client.ObjectKeyFromObject(vk), stored); err != nil {
		t.Fatal(err)
	}
	if c := condition(t, stored, hyperv1.ValkeyConditionReady); c.Reason != "InvalidSpec" {
		t.Fatalf("Ready = %+v", c)
	}
	if stored.Status.ObservedGeneration != stored.Generation {
		t.Fatalf("observedGeneration = %d, generation %d", stored.Status.ObservedGeneration, stored.Generation)
	}
}

// A terminal error is never retried, so a status patch that fails with it
// must be retried on its own, or the InvalidSpec status is never stored.
func TestFinishStatusRetriesAFailedPatchAfterATerminalError(t *testing.T) {
	ctx := context.Background()
	vk := &hyperv1.Valkey{ObjectMeta: metav1.ObjectMeta{Name: "vk", Namespace: "default", Generation: 2},
		Spec: hyperv1.ValkeySpec{Shards: 3}}
	r, c := hibernationFixture(t, vk)
	r.GlobalConfig = &globalcfg.Config{Nodes: 3} // no default image anywhere
	conflict := apierrors.NewConflict(hyperv1.GroupVersion.WithResource("valkeys").GroupResource(), "vk", errors.New("stale"))
	r.Client = interceptor.NewClient(c.(client.WithWatch), interceptor.Funcs{
		SubResourcePatch: func(context.Context, client.Client, string, client.Object, client.Patch, ...client.SubResourcePatchOption) error {
			return conflict
		},
	})

	_, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(vk)})
	if err == nil || errors.Is(err, reconcile.TerminalError(nil)) {
		t.Fatalf("err = %v, want a retried (non-terminal) error", err)
	}
	if !apierrors.IsConflict(err) {
		t.Fatalf("err = %v, want it to wrap the conflict", err)
	}
}

// A reconcile whose status isn't stored has failed, and is no success.
func TestLastSuccessNeedsAStoredStatus(t *testing.T) {
	vk := &hyperv1.Valkey{ObjectMeta: metav1.ObjectMeta{Name: "vk", Namespace: "last-success", Generation: 1}}
	r, c := hibernationFixture(t, vk)
	defer deleteValkeyMetrics(client.ObjectKeyFromObject(vk))
	refuse := true
	r.Client = interceptor.NewClient(c.(client.WithWatch), interceptor.Funcs{
		SubResourcePatch: func(ctx context.Context, cl client.Client, sub string, obj client.Object, p client.Patch, o ...client.SubResourcePatchOption) error {
			if refuse {
				return errors.New("refused")
			}
			return cl.SubResource(sub).Patch(ctx, obj, p, o...)
		},
	})
	finish := func() error {
		live := &hyperv1.Valkey{}
		if err := c.Get(context.Background(), client.ObjectKeyFromObject(vk), live); err != nil {
			t.Fatal(err)
		}
		ctx, _ := withStatusTracker(context.Background(), live)
		_, err := r.finishStatus(ctx, live, reconcile.Result{}, nil)
		return err
	}
	last := valkeyLastSuccess.WithLabelValues(vk.Namespace, vk.Name)
	if err := finish(); err == nil || testutil.ToFloat64(last) != 0 {
		t.Errorf("err = %v, last success %v after a refused patch", err, testutil.ToFloat64(last))
	}
	refuse = false
	if err := finish(); err != nil || testutil.ToFloat64(last) == 0 {
		t.Errorf("err = %v, last success %v", err, testutil.ToFloat64(last))
	}
}

// A reconcile that fails before acting on a new generation must not mark it
// observed, nor leave Ready=True standing for it.
func TestFailedReconcileDoesNotObserveANewGeneration(t *testing.T) {
	v := &hyperv1.Valkey{ObjectMeta: metav1.ObjectMeta{Name: "vk", Generation: 4}}
	v.Status.Ready = true
	setStandardConditions(v, &statusTracker{}, nil)
	if c := condition(t, v, hyperv1.ValkeyConditionReady); c.Status != metav1.ConditionTrue || v.Status.ObservedGeneration != 4 {
		t.Fatalf("settled: Ready = %+v, observedGeneration %d", c, v.Status.ObservedGeneration)
	}

	// The spec is edited, and its first reconcile fails.
	v.Generation = 5
	setStandardConditions(v, &statusTracker{}, errors.New("services is forbidden"))
	if v.Status.ObservedGeneration != 4 {
		t.Errorf("observedGeneration = %d, want 4: nothing of generation 5 was applied", v.Status.ObservedGeneration)
	}
	if c := condition(t, v, hyperv1.ValkeyConditionReady); c.Status != metav1.ConditionFalse || c.Reason != "ReconcileError" {
		t.Errorf("Ready = %+v", c)
	}
	if c := condition(t, v, hyperv1.ValkeyConditionAvailable); c.Status != metav1.ConditionTrue {
		t.Errorf("Available = %+v: the old spec still serves", c)
	}

	// The next one succeeds: generation 5 is observed, and Ready again.
	setStandardConditions(v, &statusTracker{}, nil)
	if c := condition(t, v, hyperv1.ValkeyConditionReady); c.Status != metav1.ConditionTrue || v.Status.ObservedGeneration != 5 {
		t.Errorf("after success: Ready = %+v, observedGeneration %d", c, v.Status.ObservedGeneration)
	}

	// Once generation 5 was acted on, a later error doesn't take it back.
	setStandardConditions(v, &statusTracker{}, errors.New("dial timeout"))
	if v.Status.ObservedGeneration != 5 {
		t.Errorf("observedGeneration = %d after a later error, want 5", v.Status.ObservedGeneration)
	}
}

// A write that changed neither the spec nor the status, such as a GitOps
// tool's annotation, doesn't make the reconcile's status stale: the patch is
// applied to the fresh object. A spec edit still conflicts.
func TestPatchStatusRetriesAMetadataOnlyConflict(t *testing.T) {
	ctx := context.Background()
	vk := &hyperv1.Valkey{ObjectMeta: metav1.ObjectMeta{Name: "vk", Namespace: "default", Generation: 1}}
	r, c := hibernationFixture(t, vk)
	read := func() *hyperv1.Valkey {
		got := &hyperv1.Valkey{}
		if err := c.Get(ctx, client.ObjectKeyFromObject(vk), got); err != nil {
			t.Fatal(err)
		}
		return got
	}

	v := read()
	tctx, _ := withStatusTracker(ctx, v)
	edited := read()
	edited.Annotations = map[string]string{"argocd.argoproj.io/tracking-id": "x"}
	if err := c.Update(ctx, edited); err != nil {
		t.Fatal(err)
	}
	v.Status.NetworkPolicy = hyperv1.NetworkPolicyKubernetes
	if err := r.patchStatus(tctx, v); err != nil {
		t.Fatalf("after an annotation edit: %v", err)
	}
	stored := read()
	if stored.Status.NetworkPolicy != hyperv1.NetworkPolicyKubernetes || stored.Annotations["argocd.argoproj.io/tracking-id"] != "x" {
		t.Fatalf("stored status %+v, annotations %v", stored.Status, stored.Annotations)
	}
	if v.ResourceVersion != stored.ResourceVersion {
		t.Fatalf("in-memory resourceVersion %s, stored %s", v.ResourceVersion, stored.ResourceVersion)
	}

	// The fake client doesn't bump the generation, so stand in for a spec
	// edit by writing one.
	v = read()
	tctx, _ = withStatusTracker(ctx, v)
	edited = read()
	edited.Generation = 2
	edited.Spec.Shards = 5
	if err := c.Update(ctx, edited); err != nil {
		t.Fatal(err)
	}
	v.Status.Ready = true
	if err := r.patchStatus(tctx, v); !apierrors.IsConflict(err) {
		t.Fatalf("after a spec edit: err = %v, want a conflict", err)
	}
}
