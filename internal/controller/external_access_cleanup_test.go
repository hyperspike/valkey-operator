package controller

import (
	"context"
	"testing"

	certv1 "github.com/cert-manager/cert-manager/pkg/apis/certmanager/v1"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/tools/events"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	hyperv1 "hyperspike.io/valkey-operator/api/v1"
	"hyperspike.io/valkey-operator/internal/resources"
)

// Turning external access off, or switching its kind, takes away what the
// operator made for it, and only that (GHSA-pmfq-qwwp-r9p7).
func TestExternalAccessCleanup(t *testing.T) {
	s := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{
		hyperv1.AddToScheme, corev1.AddToScheme, appsv1.AddToScheme, certv1.AddToScheme,
	} {
		if err := add(s); err != nil {
			t.Fatal(err)
		}
	}
	vk := &hyperv1.Valkey{
		ObjectMeta: metav1.ObjectMeta{Name: "vk", Namespace: "default", UID: "u1"},
		Spec:       hyperv1.ValkeySpec{Shards: 3, ExternalAccess: &hyperv1.ExternalAccess{Enabled: true, Type: resources.LoadBalancer}},
	}
	owner := []metav1.OwnerReference{{APIVersion: "hyperspike.io/v1", Kind: "Valkey", Name: "vk", UID: "u1", Controller: ptr.To(true)}}
	meta := func(name, component string, owned bool) metav1.ObjectMeta {
		m := metav1.ObjectMeta{Name: name, Namespace: "default", Labels: resources.ComponentSelector(vk, component)}
		if owned {
			m.OwnerReferences = owner
		}
		return m
	}
	ext := func(name string, owned bool) client.Object {
		return &corev1.Service{ObjectMeta: meta(name, resources.ValkeyExternal, owned)}
	}
	proxy := func() []client.Object {
		return []client.Object{
			&appsv1.Deployment{ObjectMeta: meta("vk-proxy", resources.ValkeyProxy, true)},
			&corev1.Service{ObjectMeta: meta("vk-proxy", resources.ValkeyProxy, true)},
			&corev1.Secret{ObjectMeta: meta("vk-proxy", resources.ValkeyProxy, true)},
			&certv1.Certificate{ObjectMeta: meta("vk-proxy", resources.ValkeyProxy, true)},
		}
	}
	build := func(objs ...client.Object) (*ValkeyReconciler, client.Client) {
		c := fake.NewClientBuilder().WithScheme(s).WithObjects(objs...).Build()
		return &ValkeyReconciler{Client: c, Scheme: s, Recorder: events.NewFakeRecorder(20)}, c
	}
	exists := func(t *testing.T, c client.Client, obj client.Object, name string) bool {
		t.Helper()
		err := c.Get(context.Background(), client.ObjectKey{Namespace: "default", Name: name}, obj)
		if err != nil && !apierrors.IsNotFound(err) {
			t.Fatal(err)
		}
		return err == nil
	}

	t.Run("disabled prunes owned LoadBalancer Services", func(t *testing.T) {
		r, c := build(ext("vk-external-0", true), ext("vk-external-1", true), ext("vk-external-9", false))
		if err := r.pruneExternalAccessLBSvcs(context.Background(), vk, nil); err != nil {
			t.Fatal(err)
		}
		for _, n := range []string{"vk-external-0", "vk-external-1"} {
			if exists(t, c, &corev1.Service{}, n) {
				t.Errorf("%s is still there", n)
			}
		}
		if !exists(t, c, &corev1.Service{}, "vk-external-9") {
			t.Error("an unowned Service was deleted")
		}
	})

	t.Run("scale-down prunes the Services past the last shard", func(t *testing.T) {
		r, c := build(ext("vk-external-0", true), ext("vk-external-1", true), ext("vk-external-2", true))
		keep := map[string]bool{"vk-external-0": true, "vk-external-1": true}
		if err := r.pruneExternalAccessLBSvcs(context.Background(), vk, keep); err != nil {
			t.Fatal(err)
		}
		if !exists(t, c, &corev1.Service{}, "vk-external-0") || !exists(t, c, &corev1.Service{}, "vk-external-1") {
			t.Error("a kept Service was deleted")
		}
		if exists(t, c, &corev1.Service{}, "vk-external-2") {
			t.Error("vk-external-2 is still there")
		}
	})

	t.Run("proxy objects are deleted when owned", func(t *testing.T) {
		r, c := build(proxy()...)
		if err := r.deleteExternalAccessProxy(context.Background(), vk); err != nil {
			t.Fatal(err)
		}
		for _, obj := range []client.Object{&appsv1.Deployment{}, &corev1.Service{}, &corev1.Secret{}, &certv1.Certificate{}} {
			if exists(t, c, obj, "vk-proxy") {
				t.Errorf("%T vk-proxy is still there", obj)
			}
		}
	})

	t.Run("unowned proxy objects are kept", func(t *testing.T) {
		r, c := build(&corev1.Service{ObjectMeta: meta("vk-proxy", resources.ValkeyProxy, false)})
		if err := r.deleteExternalAccessProxy(context.Background(), vk); err != nil {
			t.Fatal(err)
		}
		if !exists(t, c, &corev1.Service{}, "vk-proxy") {
			t.Error("an unowned Service was deleted")
		}
	})
}
