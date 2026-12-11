package controller

import (
	"context"
	"testing"

	monitoringv1 "github.com/prometheus-operator/prometheus-operator/pkg/apis/monitoring/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/tools/events"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	hyperv1 "hyperspike.io/valkey-operator/api/v1"
)

// What people set on the endpoints is applied back as the API server has it,
// fields the operator's Go type doesn't know included.
func TestServiceMonitorKeepsUnknownEndpointFields(t *testing.T) {
	ctx := context.Background()
	s := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{hyperv1.AddToScheme, monitoringv1.AddToScheme} {
		if err := add(s); err != nil {
			t.Fatal(err)
		}
	}
	vk := &hyperv1.Valkey{ObjectMeta: metav1.ObjectMeta{Name: "vk", Namespace: "default", UID: "u1"}}
	isController := true
	live := &unstructured.Unstructured{Object: map[string]any{"spec": map[string]any{
		"selector":  map[string]any{},
		"endpoints": []any{map[string]any{"port": "valkey-metrics", "interval": "15s", "fromANewerCRD": "x"}},
	}}}
	live.SetGroupVersionKind(monitoringv1.SchemeGroupVersion.WithKind("ServiceMonitor"))
	live.SetName("vk")
	live.SetNamespace("default")
	live.SetOwnerReferences([]metav1.OwnerReference{{APIVersion: "hyperspike.io/v1", Kind: "Valkey", Name: "vk", UID: "u1", Controller: &isController}})

	// The fake client stores the Go type, so it stands in only for the parts
	// around the read and the apply.
	var applied map[string]any
	c := interceptor.NewClient(fake.NewClientBuilder().WithScheme(s).Build(), interceptor.Funcs{
		Get: func(_ context.Context, _ client.WithWatch, _ client.ObjectKey, obj client.Object, _ ...client.GetOption) error {
			switch o := obj.(type) {
			case *unstructured.Unstructured:
				live.DeepCopyInto(o)
			case *monitoringv1.ServiceMonitor:
				return runtime.DefaultUnstructuredConverter.FromUnstructured(live.Object, o)
			case *metav1.PartialObjectMetadata:
				o.SetManagedFields([]metav1.ManagedFieldsEntry{{Manager: fieldManager, Operation: metav1.ManagedFieldsOperationApply}})
			}
			return nil
		},
		Apply: func(_ context.Context, _ client.WithWatch, obj runtime.ApplyConfiguration, _ ...client.ApplyOption) error {
			var err error
			applied, err = runtime.DefaultUnstructuredConverter.ToUnstructured(obj)
			return err
		},
	})
	r := &ValkeyReconciler{Client: c, Scheme: s, Recorder: events.NewFakeRecorder(10)}
	if err := r.upsertServiceMonitor(ctx, vk); err != nil {
		t.Fatal(err)
	}
	endpoints, _, err := unstructured.NestedSlice(applied, "spec", "endpoints")
	if err != nil || len(endpoints) != 1 {
		t.Fatalf("applied endpoints = %v (%v)", endpoints, err)
	}
	e := endpoints[0].(map[string]any)
	if e["interval"] != "15s" || e["fromANewerCRD"] != "x" {
		t.Errorf("applied endpoint = %v, want it as it was", e)
	}
}
