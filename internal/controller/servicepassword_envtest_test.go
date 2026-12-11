//go:build integration
// +build integration

package controller

import (
	"context"
	"sync/atomic"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/utils/ptr"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	hyperspikeiov1 "hyperspike.io/valkey-operator/api/v1"
)

// The user's own password Secret carries no operator label, so the
// manager's label-scoped Secret informer never sees it.
var _ = Describe("The user's password Secret", func() {
	It("reconciles the Valkey that names it when it changes", func() {
		ctx, cancel := context.WithCancel(context.Background())
		DeferCleanup(cancel)

		mgr, err := ctrl.NewManager(cfg, ctrl.Options{
			Scheme:  k8sClient.Scheme(),
			Metrics: metricsserver.Options{BindAddress: "0"},
			Cache:   cache.Options{ByObject: CacheByObject()},
		})
		Expect(err).NotTo(HaveOccurred())

		var seen atomic.Int32
		b := ctrl.NewControllerManagedBy(mgr).Named("password-watch-test").
			For(&hyperspikeiov1.Valkey{}).
			WithOptions(controller.Options{SkipNameValidation: ptr.To(true)})
		b, err = watchServicePasswords(b, mgr, nil)
		Expect(err).NotTo(HaveOccurred())
		Expect(b.Complete(reconcile.Func(func(_ context.Context, req reconcile.Request) (reconcile.Result, error) {
			if req.Name == "vk-user-password" {
				seen.Add(1)
			}
			return reconcile.Result{}, nil
		}))).To(Succeed())
		go func() {
			defer GinkgoRecover()
			Expect(mgr.Start(ctx)).To(Succeed())
		}()

		secret := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "user-password", Namespace: "default"},
			Data: map[string][]byte{"pw": []byte("one")}}
		Expect(k8sClient.Create(ctx, secret)).To(Succeed())
		DeferCleanup(func() { Expect(client.IgnoreNotFound(k8sClient.Delete(context.Background(), secret))).To(Succeed()) })
		valkey := &hyperspikeiov1.Valkey{
			ObjectMeta: metav1.ObjectMeta{Name: "vk-user-password", Namespace: "default"},
			Spec: hyperspikeiov1.ValkeySpec{ServicePassword: &corev1.SecretKeySelector{
				LocalObjectReference: corev1.LocalObjectReference{Name: secret.Name}, Key: "pw"}},
		}
		Expect(k8sClient.Create(ctx, valkey)).To(Succeed())
		DeferCleanup(func() { Expect(client.IgnoreNotFound(k8sClient.Delete(context.Background(), valkey))).To(Succeed()) })

		// The Valkey's own create event.
		Eventually(seen.Load, 10*time.Second).Should(BeNumerically(">=", 1))
		Consistently(seen.Load, time.Second).Should(BeNumerically("==", seen.Load()))
		before := seen.Load()

		secret.Data["pw"] = []byte("two")
		Expect(k8sClient.Update(ctx, secret)).To(Succeed())
		Eventually(seen.Load, 10*time.Second).Should(BeNumerically(">", before))
	})
})
