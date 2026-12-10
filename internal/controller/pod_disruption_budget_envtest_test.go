//go:build integration
// +build integration

package controller

import (
	"context"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	policyv1 "k8s.io/api/policy/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/intstr"
	"k8s.io/client-go/tools/events"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	hyperspikeiov1 "hyperspike.io/valkey-operator/api/v1"
	globalcfg "hyperspike.io/valkey-operator/cfg"
)

// #461, against a real API server: a budget that carries minAvailable is
// adopted rather than dereferenced, the Valkey ends up owning it, and the
// fields the operator does not set are left as they are.
var _ = Describe("PodDisruptionBudget against a real API server", func() {
	const name = "pdb-envtest"

	ctx := context.Background()
	nn := types.NamespacedName{Name: name, Namespace: "default"}

	newReconciler := func() *ValkeyReconciler {
		return &ValkeyReconciler{
			Client:       k8sClient,
			Scheme:       k8sClient.Scheme(),
			Recorder:     events.NewFakeRecorder(100),
			GlobalConfig: &globalcfg.Config{ValkeyImage: "valkey:test", SidecarImage: "sidecar:test", Nodes: 3},
		}
	}

	It("adopts a budget that carries minAvailable, owns it and keeps a person's eviction policy", func() {
		vk := &hyperspikeiov1.Valkey{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "default"}}
		Expect(k8sClient.Create(ctx, vk)).To(Succeed())
		DeferCleanup(func() { _ = k8sClient.Delete(ctx, vk) })

		alwaysAllow := policyv1.AlwaysAllow
		minAvailable := intstr.FromInt32(1)
		existing := &policyv1.PodDisruptionBudget{
			ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "default"},
			Spec: policyv1.PodDisruptionBudgetSpec{
				MinAvailable:               &minAvailable,
				UnhealthyPodEvictionPolicy: &alwaysAllow,
			},
		}
		Expect(k8sClient.Create(ctx, existing)).To(Succeed())
		DeferCleanup(func() {
			_ = k8sClient.Delete(ctx, &policyv1.PodDisruptionBudget{
				ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "default"},
			})
		})

		_, err := newReconciler().Reconcile(ctx, reconcile.Request{NamespacedName: nn})
		Expect(err).NotTo(HaveOccurred())

		got := &policyv1.PodDisruptionBudget{}
		Expect(k8sClient.Get(ctx, nn, got)).To(Succeed())

		By("taking minAvailable out and setting the operator's maxUnavailable")
		Expect(got.Spec.MinAvailable).To(BeNil())
		Expect(got.Spec.MaxUnavailable).NotTo(BeNil())
		Expect(got.Spec.MaxUnavailable.IntValue()).To(Equal(1))

		By("owning the budget, so deleting the Valkey does not leave it behind")
		Expect(metav1.IsControlledBy(got, vk)).To(BeTrue(),
			"ownerReferences = %v, want the Valkey as the controller", got.OwnerReferences)

		By("leaving the unhealthy pod eviction policy a person set")
		Expect(got.Spec.UnhealthyPodEvictionPolicy).NotTo(BeNil())
		Expect(*got.Spec.UnhealthyPodEvictionPolicy).To(Equal(policyv1.AlwaysAllow))
	})
})
