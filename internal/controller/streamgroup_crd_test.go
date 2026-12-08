//go:build integration
// +build integration

package controller

import (
	"context"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	hyperv1 "hyperspike.io/valkey-operator/api/v1"
)

var _ = Describe("ValkeyStreamGroup CRD", func() {
	ctx := context.Background()
	newGroup := func(name string) *hyperv1.ValkeyStreamGroup {
		return &hyperv1.ValkeyStreamGroup{
			ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "default"},
			Spec: hyperv1.ValkeyStreamGroupSpec{
				ValkeyRef: hyperv1.ValkeyRef{Name: "vk"},
				Stream:    "orders",
				Group:     "workers",
			},
		}
	}

	It("applies the defaults", func() {
		sg := newGroup("defaults")
		Expect(k8sClient.Create(ctx, sg)).To(Succeed())
		DeferCleanup(func() { _ = k8sClient.Delete(ctx, sg) })

		got := &hyperv1.ValkeyStreamGroup{}
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(sg), got)).To(Succeed())
		Expect(got.Spec.StartID).To(Equal("$"))
		Expect(got.Spec.Interval).To(Equal(&metav1.Duration{Duration: time.Minute}))
		Expect(got.Spec.Reap.IdleAfter).To(Equal(&metav1.Duration{Duration: 10 * time.Minute}))
		Expect(got.Spec.Reap.Pending).To(Equal(hyperv1.PendingClaim))
		Expect(got.Spec.Reap.ClaimTo).To(Equal("reaper"))
	})

	It("keeps the stream, group and Valkey fixed", func() {
		sg := newGroup("immutable")
		Expect(k8sClient.Create(ctx, sg)).To(Succeed())
		DeferCleanup(func() { _ = k8sClient.Delete(ctx, sg) })

		for _, mutate := range []func(*hyperv1.ValkeyStreamGroup){
			func(s *hyperv1.ValkeyStreamGroup) { s.Spec.Stream = "other" },
			func(s *hyperv1.ValkeyStreamGroup) { s.Spec.Group = "other" },
			func(s *hyperv1.ValkeyStreamGroup) { s.Spec.ValkeyRef.Name = "other" },
		} {
			got := &hyperv1.ValkeyStreamGroup{}
			Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(sg), got)).To(Succeed())
			mutate(got)
			Expect(k8sClient.Update(ctx, got)).NotTo(Succeed())
		}
	})

	It("rejects a short interval and a bad pending policy", func() {
		sg := newGroup("short-interval")
		sg.Spec.Interval = &metav1.Duration{Duration: time.Second}
		Expect(k8sClient.Create(ctx, sg)).NotTo(Succeed())

		sg = newGroup("bad-pending")
		sg.Spec.Reap.Pending = "keep"
		Expect(k8sClient.Create(ctx, sg)).NotTo(Succeed())

		sg = newGroup("idle-off")
		sg.Spec.Reap.IdleAfter = &metav1.Duration{}
		Expect(k8sClient.Create(ctx, sg)).To(Succeed())
		DeferCleanup(func() { _ = k8sClient.Delete(ctx, sg) })
	})
})
