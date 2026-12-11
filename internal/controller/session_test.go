package controller

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	hyperv1 "hyperspike.io/valkey-operator/api/v1"
)

// The password Secret (counted here; auth.conf is read with it) is read once
// per reconcile, however many pods are
// dialed, and a failed read is not kept.
func TestCachedClientOption(t *testing.T) {
	vk := &hyperv1.Valkey{ObjectMeta: metav1.ObjectMeta{Name: "vk", Namespace: "default"}}
	r, c := hibernationFixture(t, vk)
	reads := 0
	r.Client = interceptor.NewClient(c.(client.WithWatch), interceptor.Funcs{
		Get: func(ctx context.Context, cl client.WithWatch, key client.ObjectKey, obj client.Object, o ...client.GetOption) error {
			if _, ok := obj.(*corev1.Secret); ok && key.Name == vk.Name {
				reads++
			}
			return cl.Get(ctx, key, obj, o...)
		},
	})
	ctx, done := withSession(context.Background())
	defer done()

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

// A global Valkey reads its home claims from several goroutines at once;
// they share the cache safely and still read the Secret once.
func TestCachedClientOptionConcurrent(t *testing.T) {
	vk := &hyperv1.Valkey{ObjectMeta: metav1.ObjectMeta{Name: "vk", Namespace: "default"}}
	r, c := hibernationFixture(t, vk)
	if err := c.Create(context.Background(), &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "vk", Namespace: "default"},
		Data: map[string][]byte{"password": []byte("hunter2")}}); err != nil {
		t.Fatal(err)
	}
	var reads atomic.Int32
	r.Client = interceptor.NewClient(c.(client.WithWatch), interceptor.Funcs{
		Get: func(ctx context.Context, cl client.WithWatch, key client.ObjectKey, obj client.Object, o ...client.GetOption) error {
			if _, ok := obj.(*corev1.Secret); ok && key.Name == vk.Name {
				reads.Add(1)
			}
			return cl.Get(ctx, key, obj, o...)
		},
	})
	ctx, done := withSession(context.Background())
	defer done()
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if opt, err := r.cachedClientOption(ctx, vk); err != nil || opt.Password != "hunter2" {
				t.Errorf("opt = %+v, err = %v", opt, err)
			}
		}()
	}
	wg.Wait()
	if n := reads.Load(); n != 1 {
		t.Fatalf("%d Secret reads, want 1", n)
	}
}

// A caller waiting for another's read of the credentials gives up when its
// own context ends, as each home-claim read's short timeout expects.
func TestCachedClientOptionWaitHonorsContext(t *testing.T) {
	vk := &hyperv1.Valkey{ObjectMeta: metav1.ObjectMeta{Name: "vk", Namespace: "default"}}
	r, _ := hibernationFixture(t, vk)
	ctx, done := withSession(context.Background())
	defer done()
	c := &sessionFrom(ctx).credentials
	c.lock <- struct{}{} // a slow first reader holds the lock
	defer func() { <-c.lock }()

	wctx, cancel := context.WithTimeout(ctx, 20*time.Millisecond)
	defer cancel()
	if _, err := r.cachedClientOption(wctx, vk); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err = %v, want the waiter's deadline", err)
	}
}
