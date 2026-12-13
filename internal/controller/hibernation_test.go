package controller

import (
	"context"
	"testing"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/tools/events"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	hyperv1 "hyperspike.io/valkey-operator/api/v1"
)

func hibernationFixture(t *testing.T, vk *hyperv1.Valkey, objs ...client.Object) (*ValkeyReconciler, client.Client) {
	t.Helper()
	s := runtime.NewScheme()
	if err := hyperv1.AddToScheme(s); err != nil {
		t.Fatal(err)
	}
	if err := appsv1.AddToScheme(s); err != nil {
		t.Fatal(err)
	}
	if err := corev1.AddToScheme(s); err != nil {
		t.Fatal(err)
	}
	c := fake.NewClientBuilder().WithScheme(s).WithObjects(append(objs, vk)...).
		WithStatusSubresource(&hyperv1.Valkey{}, &appsv1.StatefulSet{}).Build()
	return &ValkeyReconciler{Client: c, Scheme: s, Recorder: events.NewFakeRecorder(20)}, c
}

func hibernatingValkey() *hyperv1.Valkey {
	return &hyperv1.Valkey{ObjectMeta: metav1.ObjectMeta{Name: "vk", Namespace: "default",
		Annotations: map[string]string{HibernationAnnotation: "on"}}}
}

func TestHibernationBlocked(t *testing.T) {
	if got := hibernationBlocked(hibernatingValkey()); got != "" {
		t.Fatalf("PVC Valkey refused: %s", got)
	}
	vk := hibernatingValkey()
	vk.Spec.EmptyDir = &corev1.EmptyDirVolumeSource{}
	if hibernationBlocked(vk) == "" {
		t.Fatal("emptyDir Valkey allowed to hibernate")
	}
	vk = hibernatingValkey()
	vk.Spec.PersistentVolumeClaimRetentionPolicy = &hyperv1.PVCRetentionPolicy{WhenScaled: appsv1.DeletePersistentVolumeClaimRetentionPolicyType}
	if hibernationBlocked(vk) == "" {
		t.Fatal("whenScaled: Delete allowed to hibernate")
	}
	vk.Spec.WorkloadModel = hyperv1.WorkloadPerNode
	if got := hibernationBlocked(vk); got != "" {
		t.Fatalf("PerNode with whenScaled: Delete refused: %s", got)
	}
	vk = hibernatingValkey()
	vk.Status.Persistence = &hyperv1.PersistenceSpec{Mode: hyperv1.PersistenceNone}
	if hibernationBlocked(vk) == "" {
		t.Fatal("persistence none allowed to hibernate")
	}
}

func TestReconcileHibernation(t *testing.T) {
	ctx := context.Background()
	six := int32(6)
	sts := &appsv1.StatefulSet{
		ObjectMeta: metav1.ObjectMeta{Name: "vk", Namespace: "default",
			Annotations: map[string]string{upgradingAnnotation: annotationTrue}},
		Spec:   appsv1.StatefulSetSpec{Replicas: &six},
		Status: appsv1.StatefulSetStatus{Replicas: 6},
	}
	vk := hibernatingValkey()
	vk.Status.Ready = true
	vk.Status.Nodes = []hyperv1.NodeStatus{{Name: "vk-0", Role: "primary", Reachable: true}}
	meta.SetStatusCondition(&vk.Status.Conditions, metav1.Condition{Type: ConditionUpgradePending,
		Status: metav1.ConditionTrue, Reason: "Waiting"})
	r, c := hibernationFixture(t, vk, sts)

	// The StatefulSet is scaled to zero; Hibernated waits for the pods.
	hibernating, err := r.reconcileHibernation(ctx, vk)
	if err != nil || !hibernating {
		t.Fatalf("hibernating = %v, err = %v", hibernating, err)
	}
	got := &appsv1.StatefulSet{}
	if err := c.Get(ctx, client.ObjectKeyFromObject(sts), got); err != nil {
		t.Fatal(err)
	}
	if *got.Spec.Replicas != 0 {
		t.Fatalf("replicas = %d, want 0", *got.Spec.Replicas)
	}
	if _, ok := got.Annotations[upgradingAnnotation]; ok {
		t.Fatal("keeps its place in an operator upgrade while hibernating")
	}
	if n := got.Annotations[hibernatedReplicasAnnotation]; n != "6" {
		t.Fatalf("hibernated size = %q, want 6", n)
	}
	if vk.Status.Ready {
		t.Fatal("Ready still set while hibernating")
	}
	if vk.Status.Nodes != nil {
		t.Fatalf("status.nodes = %+v while the pods stop, want none", vk.Status.Nodes)
	}
	if meta.FindStatusCondition(vk.Status.Conditions, ConditionUpgradePending) != nil {
		t.Fatal("still waits for an upgrade while hibernating")
	}
	cond := meta.FindStatusCondition(vk.Status.Conditions, ConditionHibernated)
	if cond == nil || cond.Status != metav1.ConditionFalse || cond.Reason != "Hibernating" {
		t.Fatalf("condition = %+v, want Hibernating", cond)
	}

	// Once the pods are gone it is Hibernated.
	got.Status.Replicas = 0
	if err := c.Status().Update(ctx, got); err != nil {
		t.Fatal(err)
	}
	if _, err := r.reconcileHibernation(ctx, vk); err != nil {
		t.Fatal(err)
	}
	cond = meta.FindStatusCondition(vk.Status.Conditions, ConditionHibernated)
	if cond == nil || cond.Status != metav1.ConditionTrue {
		t.Fatalf("condition = %+v, want True", cond)
	}
	// A shrink of the spec while it sleeps is still one: its pods wake at
	// the size they had, so that their slots can move first.
	vk.Spec.Shards = 2
	if shrinking, err := r.isShrinking(ctx, vk); err != nil || !shrinking {
		t.Fatalf("isShrinking while hibernated = %v, %v; want true", shrinking, err)
	}
	vk.Spec.Shards = 6
	if shrinking, err := r.isShrinking(ctx, vk); err != nil || shrinking {
		t.Fatalf("isShrinking while hibernated at its size = %v, %v; want false", shrinking, err)
	}

	// Removing the annotation lets the reconcile run, which scales back up.
	delete(vk.Annotations, HibernationAnnotation)
	hibernating, err = r.reconcileHibernation(ctx, vk)
	if err != nil || hibernating {
		t.Fatalf("after wake: hibernating = %v, err = %v", hibernating, err)
	}
	if meta.FindStatusCondition(vk.Status.Conditions, ConditionHibernated) != nil {
		t.Fatal("Hibernated condition not cleared on wake")
	}
}

func TestReconcileHibernationRefused(t *testing.T) {
	ctx := context.Background()
	six := int32(6)
	sts := &appsv1.StatefulSet{
		ObjectMeta: metav1.ObjectMeta{Name: "vk", Namespace: "default"},
		Spec:       appsv1.StatefulSetSpec{Replicas: &six},
	}
	vk := hibernatingValkey()
	vk.Spec.EmptyDir = &corev1.EmptyDirVolumeSource{}
	r, c := hibernationFixture(t, vk, sts)

	hibernating, err := r.reconcileHibernation(ctx, vk)
	if err != nil || hibernating {
		t.Fatalf("hibernating = %v, err = %v", hibernating, err)
	}
	got := &appsv1.StatefulSet{}
	if err := c.Get(ctx, client.ObjectKeyFromObject(sts), got); err != nil {
		t.Fatal(err)
	}
	if *got.Spec.Replicas != 6 {
		t.Fatalf("refused hibernation scaled to %d", *got.Spec.Replicas)
	}
	cond := meta.FindStatusCondition(vk.Status.Conditions, ConditionHibernated)
	if cond == nil || cond.Reason != "Refused" {
		t.Fatalf("condition = %+v, want Refused", cond)
	}
}

// A Valkey annotated before it was ever created starts no pods.
func TestReconcileHibernationBeforeCreate(t *testing.T) {
	vk := hibernatingValkey()
	r, _ := hibernationFixture(t, vk)
	hibernating, err := r.reconcileHibernation(context.Background(), vk)
	if err != nil || !hibernating {
		t.Fatalf("hibernating = %v, err = %v", hibernating, err)
	}
}

// A surge rollout finishes before hibernation stops anything: the surge pods
// serve shards from emptyDir.
func TestReconcileHibernationWaitsForSurge(t *testing.T) {
	ctx := context.Background()
	three := int32(3)
	sts := &appsv1.StatefulSet{
		ObjectMeta: metav1.ObjectMeta{Name: "vk", Namespace: "default"},
		Spec:       appsv1.StatefulSetSpec{Replicas: &three},
	}
	surge := &appsv1.StatefulSet{
		ObjectMeta: metav1.ObjectMeta{Name: "vk-surge", Namespace: "default"},
		Spec:       appsv1.StatefulSetSpec{Replicas: &three},
	}
	vk := hibernatingValkey()
	r, c := hibernationFixture(t, vk, sts, surge)

	hibernating, err := r.reconcileHibernation(ctx, vk)
	if err != nil || hibernating {
		t.Fatalf("hibernating = %v, err = %v", hibernating, err)
	}
	got := &appsv1.StatefulSet{}
	if err := c.Get(ctx, client.ObjectKeyFromObject(sts), got); err != nil {
		t.Fatal(err)
	}
	if *got.Spec.Replicas != 3 {
		t.Fatalf("scaled to %d mid-surge", *got.Spec.Replicas)
	}
	cond := meta.FindStatusCondition(vk.Status.Conditions, ConditionHibernated)
	if cond == nil || cond.Reason != "WaitingForRollout" {
		t.Fatalf("condition = %+v, want WaitingForRollout", cond)
	}

	// With the surge gone it hibernates.
	if err := c.Delete(ctx, surge); err != nil {
		t.Fatal(err)
	}
	hibernating, err = r.reconcileHibernation(ctx, vk)
	if err != nil || !hibernating {
		t.Fatalf("after surge: hibernating = %v, err = %v", hibernating, err)
	}
	if err := c.Get(ctx, client.ObjectKeyFromObject(sts), got); err != nil {
		t.Fatal(err)
	}
	if *got.Spec.Replicas != 0 {
		t.Fatalf("replicas = %d, want 0", *got.Spec.Replicas)
	}
}
