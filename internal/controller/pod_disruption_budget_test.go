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
	existing := pdbObject()
	existing.Spec.MaxUnavailable = pdbInt(1)
	existing.Spec.Selector = &metav1.LabelSelector{MatchLabels: selectorLabels(vk)}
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
