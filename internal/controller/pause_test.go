package controller

import (
	"context"
	"errors"
	"testing"

	appsv1 "k8s.io/api/apps/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/tools/events"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	hyperv1 "hyperspike.io/valkey-operator/api/v1"
	globalcfg "hyperspike.io/valkey-operator/cfg"
)

// A paused Valkey is left alone entirely: here it is also annotated to
// hibernate and has a spec the operator has not seen.
func TestPause(t *testing.T) {
	ctx := context.Background()
	vk := hibernatingValkey()
	vk.Name, vk.Generation = "vk-paused", 2
	vk.Annotations[PausedAnnotation] = "true"
	vk.Status.ObservedGeneration, vk.Status.Ready = 1, true
	six := int32(6)
	r, c := hibernationFixture(t, vk, &appsv1.StatefulSet{
		ObjectMeta: metav1.ObjectMeta{Name: vk.Name, Namespace: vk.Namespace},
		Spec:       appsv1.StatefulSetSpec{Replicas: &six},
	})
	r.GlobalConfig = &globalcfg.Config{ValkeyImage: "valkey:test", Nodes: 3}
	recorder := events.NewFakeRecorder(20)
	r.Recorder = recorder
	writes := 0
	r.Client = interceptor.NewClient(c.(client.WithWatch), interceptor.Funcs{
		Create: func(context.Context, client.WithWatch, client.Object, ...client.CreateOption) error {
			writes++
			return nil
		},
		Patch: func(context.Context, client.WithWatch, client.Object, client.Patch, ...client.PatchOption) error {
			writes++
			return nil
		},
	})
	req := reconcile.Request{NamespacedName: client.ObjectKeyFromObject(vk)}
	got := &hyperv1.Valkey{}
	for range 2 {
		res, err := r.Reconcile(ctx, req)
		if err != nil || !res.IsZero() {
			t.Fatalf("res = %+v, err = %v", res, err)
		}
		if err := c.Get(ctx, req.NamespacedName, got); err != nil {
			t.Fatal(err)
		}
		if !meta.IsStatusConditionTrue(got.Status.Conditions, ConditionPaused) {
			t.Fatalf("conditions = %+v", got.Status.Conditions)
		}
		if got.Status.ObservedGeneration != 1 || !got.Status.Ready {
			t.Errorf("the rest of the status moved: %+v", got.Status)
		}
	}
	if writes != 0 {
		t.Errorf("%d writes to a paused Valkey's objects", writes)
	}
	if n := len(recorder.Events); n != 1 {
		t.Errorf("%d events, want the pause reported once", n)
	}

	// A status that can't be written is retried, and the event sent once.
	fresh := got.DeepCopy()
	fresh.Status.Conditions = nil
	if err := c.Status().Update(ctx, fresh); err != nil {
		t.Fatal(err)
	}
	fail := true
	working := r.Client
	r.Client = interceptor.NewClient(c.(client.WithWatch), interceptor.Funcs{
		SubResourcePatch: func(ctx context.Context, cl client.Client, sub string, obj client.Object, p client.Patch, o ...client.SubResourcePatchOption) error {
			if fail {
				return errors.New("no API server")
			}
			return cl.SubResource(sub).Patch(ctx, obj, p, o...)
		},
	})
	sent := len(recorder.Events)
	if _, err := r.reconcilePause(ctx, fresh.DeepCopy()); err == nil || len(recorder.Events) != sent {
		t.Errorf("err = %v, %d events for a pause that wasn't recorded", err, len(recorder.Events)-sent)
	}
	fail = false
	if _, err := r.reconcilePause(ctx, fresh); err != nil || len(recorder.Events) != sent+1 {
		t.Errorf("err = %v, %d events, want 1", err, len(recorder.Events)-sent)
	}
	r.Client = working
	if err := c.Get(ctx, req.NamespacedName, got); err != nil {
		t.Fatal(err)
	}

	// Only "true" pauses; without it the condition goes.
	got.Annotations[PausedAnnotation] = "false"
	if is, err := r.reconcilePause(ctx, got); err != nil || is {
		t.Fatalf("paused = %v, err = %v", is, err)
	}
	if meta.FindStatusCondition(got.Status.Conditions, ConditionPaused) != nil {
		t.Error("the Paused condition outlived the annotation")
	}
}
