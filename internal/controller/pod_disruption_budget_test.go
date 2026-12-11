package controller

import (
	"context"
	"testing"

	corev1 "k8s.io/api/core/v1"
	policyv1 "k8s.io/api/policy/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/util/intstr"
	"k8s.io/client-go/tools/events"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	hyperv1 "hyperspike.io/valkey-operator/api/v1"
	globalcfg "hyperspike.io/valkey-operator/cfg"
	"hyperspike.io/valkey-operator/internal/resources"
)

func pdbFixture(t *testing.T, vk *hyperv1.Valkey, existing ...client.Object) (*ValkeyReconciler, client.Client, *int) {
	t.Helper()
	s := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{hyperv1.AddToScheme, corev1.AddToScheme, policyv1.AddToScheme} {
		if err := add(s); err != nil {
			t.Fatal(err)
		}
	}
	updates := 0
	funcs := interceptor.Funcs{
		Update: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.UpdateOption) error {
			if _, ok := obj.(*policyv1.PodDisruptionBudget); ok {
				updates++
			}
			return c.Update(ctx, obj, opts...)
		},
	}
	objs := append([]client.Object{vk}, existing...)
	c := fake.NewClientBuilder().WithScheme(s).WithObjects(objs...).WithInterceptorFuncs(funcs).Build()
	cfg := globalcfg.Defaults()
	cfg.OperatorNamespace = "ops"
	return &ValkeyReconciler{Client: c, Scheme: s, Recorder: events.NewFakeRecorder(20), GlobalConfig: cfg}, c, &updates
}

func pdbValkey() *hyperv1.Valkey {
	return &hyperv1.Valkey{ObjectMeta: metav1.ObjectMeta{Name: "vk", Namespace: "apps"}}
}

func pdbObject() *policyv1.PodDisruptionBudget {
	return &policyv1.PodDisruptionBudget{ObjectMeta: metav1.ObjectMeta{Name: "vk", Namespace: "apps"}}
}

// pdbOwned makes an existing budget look like one the operator wrote: its
// labels and the controller reference. The upsert puts both back after the Get,
// so a budget built without them is a takeover, not a match.
func pdbOwned(t *testing.T, vk *hyperv1.Valkey, existing *policyv1.PodDisruptionBudget) *policyv1.PodDisruptionBudget {
	t.Helper()
	existing.Labels = resources.MergeLabels(existing.Labels, resources.Labels(vk))
	existing.OwnerReferences = []metav1.OwnerReference{
		*metav1.NewControllerRef(vk, hyperv1.GroupVersion.WithKind("Valkey")),
	}
	return existing
}

func pdbInt(i int32) *intstr.IntOrString {
	v := intstr.FromInt32(i)
	return &v
}

func fetchPDB(t *testing.T, c client.Client) *policyv1.PodDisruptionBudget {
	t.Helper()
	got := pdbObject()
	if err := c.Get(context.Background(), client.ObjectKeyFromObject(got), got); err != nil {
		t.Fatalf("reading the pod disruption budget: %v", err)
	}
	return got
}

// A budget the operator did not write, or one a person switched to minAvailable,
// has no MaxUnavailable to read. Comparing the whole desired spec is what makes
// the update path work without dereferencing a nil field.
func TestUpsertPodDisruptionBudgetTakesOverFromMinAvailable(t *testing.T) {
	vk := pdbValkey()
	existing := pdbObject()
	existing.Spec.MinAvailable = pdbInt(1)
	r, c, updates := pdbFixture(t, vk, existing)

	if err := r.upsertPodDisruptionBudget(context.Background(), vk); err != nil {
		t.Fatalf("upsertPodDisruptionBudget: %v", err)
	}
	got := fetchPDB(t, c)
	if got.Spec.MaxUnavailable == nil || got.Spec.MaxUnavailable.IntVal != 1 {
		t.Fatalf("maxUnavailable = %v, want 1", got.Spec.MaxUnavailable)
	}
	if got.Spec.MinAvailable != nil {
		t.Errorf("minAvailable = %v, want it cleared: the operator owns this budget", got.Spec.MinAvailable)
	}
	if !metav1.IsControlledBy(got, vk) {
		t.Errorf("ownerReferences = %v, want the Valkey as the controller: an adopted budget with no owner is orphaned",
			got.OwnerReferences)
	}
	if *updates != 1 {
		t.Errorf("updates = %d, want 1", *updates)
	}
}

func TestUpsertPodDisruptionBudgetCorrectsADriftedMaxUnavailable(t *testing.T) {
	vk := pdbValkey()
	existing := pdbObject()
	existing.Spec.MaxUnavailable = pdbInt(2)
	r, c, updates := pdbFixture(t, vk, existing)

	if err := r.upsertPodDisruptionBudget(context.Background(), vk); err != nil {
		t.Fatalf("upsertPodDisruptionBudget: %v", err)
	}
	if got := fetchPDB(t, c).Spec.MaxUnavailable; got == nil || got.IntVal != 1 {
		t.Fatalf("maxUnavailable = %v, want 1", got)
	}
	if *updates != 1 {
		t.Errorf("updates = %d, want 1", *updates)
	}
}

func TestUpsertPodDisruptionBudgetLeavesAMatchingBudgetAlone(t *testing.T) {
	vk := pdbValkey()
	existing := pdbOwned(t, vk, pdbObject())
	existing.Spec.MaxUnavailable = pdbInt(1)
	existing.Spec.Selector = &metav1.LabelSelector{MatchLabels: resources.SelectorLabels(vk)}
	r, c, updates := pdbFixture(t, vk, existing)

	if err := r.upsertPodDisruptionBudget(context.Background(), vk); err != nil {
		t.Fatalf("upsertPodDisruptionBudget: %v", err)
	}
	if *updates != 0 {
		t.Errorf("updates = %d, want 0: the budget already matches", *updates)
	}
	if got := fetchPDB(t, c).Spec.MaxUnavailable; got == nil || got.IntVal != 1 {
		t.Fatalf("maxUnavailable = %v, want 1", got)
	}
}

func TestUpsertPodDisruptionBudgetCreatesWhenAbsent(t *testing.T) {
	vk := pdbValkey()
	r, c, _ := pdbFixture(t, vk)

	if err := r.upsertPodDisruptionBudget(context.Background(), vk); err != nil {
		t.Fatalf("upsertPodDisruptionBudget: %v", err)
	}
	got := fetchPDB(t, c)
	if got.Spec.MaxUnavailable == nil || got.Spec.MaxUnavailable.IntVal != 1 {
		t.Fatalf("maxUnavailable = %v, want 1", got.Spec.MaxUnavailable)
	}
	if got.Spec.Selector == nil {
		t.Error("selector is nil, want the valkey selector")
	}
}

// The operator owns maxUnavailable and the selector, not the rest of the spec:
// an unhealthy pod eviction policy is the usual way to unblock node drains when
// pods are stuck not ready, and a whole-spec comparison wipes it every
// reconcile.
func TestUpsertPodDisruptionBudgetKeepsAPersonsUnhealthyPodEvictionPolicy(t *testing.T) {
	vk := pdbValkey()
	existing := pdbOwned(t, vk, pdbObject())
	existing.Spec.MaxUnavailable = pdbInt(2)
	existing.Spec.Selector = &metav1.LabelSelector{MatchLabels: resources.SelectorLabels(vk)}
	alwaysAllow := policyv1.AlwaysAllow
	existing.Spec.UnhealthyPodEvictionPolicy = &alwaysAllow
	r, c, updates := pdbFixture(t, vk, existing)

	if err := r.upsertPodDisruptionBudget(context.Background(), vk); err != nil {
		t.Fatalf("upsertPodDisruptionBudget: %v", err)
	}
	got := fetchPDB(t, c)
	if got.Spec.MaxUnavailable == nil || got.Spec.MaxUnavailable.IntVal != 1 {
		t.Errorf("maxUnavailable = %v, want 1: the operator owns this field", got.Spec.MaxUnavailable)
	}
	if got.Spec.UnhealthyPodEvictionPolicy == nil || *got.Spec.UnhealthyPodEvictionPolicy != policyv1.AlwaysAllow {
		t.Errorf("unhealthyPodEvictionPolicy = %v, want AlwaysAllow kept: a person set it, not the operator",
			got.Spec.UnhealthyPodEvictionPolicy)
	}
	if *updates != 1 {
		t.Errorf("updates = %d, want 1", *updates)
	}
}

// A label added to the Valkey has to reach a budget that already exists, and a
// label someone else put there has to stay.
func TestUpsertPodDisruptionBudgetMergesItsLabelsAndKeepsForeignOnes(t *testing.T) {
	vk := pdbValkey()
	vk.Labels = map[string]string{"team": "cache"}
	// Owned, but carrying a label the Valkey does not have and missing the one
	// it just gained.
	existing := pdbObject()
	existing.OwnerReferences = []metav1.OwnerReference{
		*metav1.NewControllerRef(vk, hyperv1.GroupVersion.WithKind("Valkey")),
	}
	existing.Labels = map[string]string{"foreign": "kept"}
	existing.Spec.MaxUnavailable = pdbInt(1)
	existing.Spec.Selector = &metav1.LabelSelector{MatchLabels: resources.SelectorLabels(vk)}
	r, c, updates := pdbFixture(t, vk, existing)

	if err := r.upsertPodDisruptionBudget(context.Background(), vk); err != nil {
		t.Fatalf("upsertPodDisruptionBudget: %v", err)
	}
	got := fetchPDB(t, c)
	if got.Labels["team"] != "cache" {
		t.Errorf("labels = %v, want the Valkey's team label on the budget", got.Labels)
	}
	if got.Labels["foreign"] != "kept" {
		t.Errorf("labels = %v, want the foreign label kept", got.Labels)
	}
	if *updates != 1 {
		t.Errorf("updates = %d, want 1: a label change is a change", *updates)
	}
}

// Another object controlling a budget with this name used to fail the whole
// reconcile on AlreadyOwnedError, which stopped the StatefulSet, the bootstrap
// and the balance behind it. The operator leaves such a budget alone.
func TestUpsertPodDisruptionBudgetLeavesABudgetAnotherObjectControls(t *testing.T) {
	vk := pdbValkey()
	// UIDs decide who controls what: without them every object looks like every
	// other one, which is not how the API server hands them out.
	vk.UID = "valkey-uid"
	other := &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: "gitops", Namespace: "apps", UID: "gitops-uid"}}
	existing := pdbObject()
	existing.Spec.MinAvailable = pdbInt(1)
	existing.OwnerReferences = []metav1.OwnerReference{
		*metav1.NewControllerRef(other, corev1.SchemeGroupVersion.WithKind("ConfigMap")),
	}
	r, c, updates := pdbFixture(t, vk, other, existing)

	if err := r.upsertPodDisruptionBudget(context.Background(), vk); err != nil {
		t.Fatalf("upsertPodDisruptionBudget: %v, want the budget left alone and no error", err)
	}
	got := fetchPDB(t, c)
	if got.Spec.MinAvailable == nil {
		t.Errorf("minAvailable = nil, want it kept: another object controls this budget")
	}
	if *updates != 0 {
		t.Errorf("updates = %d, want 0", *updates)
	}
}
