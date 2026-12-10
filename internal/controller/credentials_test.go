package controller

import (
	"context"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	hyperv1 "hyperspike.io/valkey-operator/api/v1"
)

// The password Secret is read once per reconcile, however many pods are
// dialed, and a failed read is not kept.
func TestCachedClientOption(t *testing.T) {
	vk := &hyperv1.Valkey{ObjectMeta: metav1.ObjectMeta{Name: "vk", Namespace: "default"}}
	r, c := hibernationFixture(t, vk)
	reads := 0
	r.Client = interceptor.NewClient(c.(client.WithWatch), interceptor.Funcs{
		Get: func(ctx context.Context, cl client.WithWatch, key client.ObjectKey, obj client.Object, o ...client.GetOption) error {
			if _, ok := obj.(*corev1.Secret); ok {
				reads++
			}
			return cl.Get(ctx, key, obj, o...)
		},
	})
	ctx := withCredentialCache(context.Background())

	if _, err := r.cachedClientOption(ctx, vk); err == nil {
		t.Fatal("no Secret yet: expected an error")
	}
	secret := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "vk", Namespace: "default"},
		Data: map[string][]byte{"password": []byte("hunter2")}}
	if err := c.Create(ctx, secret); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		opt, err := r.cachedClientOption(ctx, vk)
		if err != nil || opt.Password != "hunter2" {
			t.Fatalf("opt = %+v, err = %v", opt, err)
		}
		opt.InitAddress = []string{"10.0.0.1:6379"}
	}
	if reads != 2 {
		t.Fatalf("%d Secret reads, want 2 (the failed one and one more)", reads)
	}
	if opt, _ := r.cachedClientOption(ctx, vk); opt.InitAddress != nil {
		t.Fatal("a caller's address leaked into the cache")
	}
}
