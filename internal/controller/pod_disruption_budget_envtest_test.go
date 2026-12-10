//go:build integration
// +build integration

package controller

import (
	"context"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	policyv1 "k8s.io/api/policy/v1"
	"k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/intstr"
	"k8s.io/client-go/tools/events"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	hyperspikeiov1 "hyperspike.io/valkey-operator/api/v1"
	globalcfg "hyperspike.io/valkey-operator/cfg"
)

// #461, against a real API server: a budget that carries minAvailable is
// adopted rather than dereferenced, the Valkey ends up owning it, and the
// fields the operator does not set are left as they are.
var _ = Describe("PodDisruptionBudget against a real API server", func() {
	const name = "pdb-envtest"

	// Its own namespace, and every child Reconcile creates is removed at the
	// end: envtest runs no garbage collector, so anything left behind is left
	// for the rest of the suite and for a re-run in the same process.
	const namespace = "pdb-envtest"

	ctx := context.Background()
	nn := types.NamespacedName{Name: name, Namespace: namespace}

	newReconciler := func() *ValkeyReconciler {
		return &ValkeyReconciler{
			Client:       k8sClient,
			Scheme:       k8sClient.Scheme(),
			Recorder:     events.NewFakeRecorder(100),
			GlobalConfig: &globalcfg.Config{ValkeyImage: "valkey:test", SidecarImage: "sidecar:test", Nodes: 3},
		}
	}

	BeforeEach(func() {
		ns := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: namespace}}
		if err := k8sClient.Create(ctx, ns); err != nil && !errors.IsAlreadyExists(err) {
			Expect(err).NotTo(HaveOccurred())
		}
		DeferCleanup(func() {
			for _, obj := range []client.Object{
				&appsv1.StatefulSet{}, &corev1.Service{}, &corev1.ConfigMap{},
				&corev1.ServiceAccount{}, &corev1.Secret{}, &policyv1.PodDisruptionBudget{},
				&hyperspikeiov1.Valkey{},
			} {
				_ = k8sClient.DeleteAllOf(ctx, obj, client.InNamespace(namespace))
			}
		})
	})

	It("adopts a budget that carries minAvailable, owns it and keeps a person's eviction policy", func() {
		vk := &hyperspikeiov1.Valkey{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: namespace}}
		Expect(k8sClient.Create(ctx, vk)).To(Succeed())

		alwaysAllow := policyv1.AlwaysAllow
		minAvailable := intstr.FromInt32(1)
		existing := &policyv1.PodDisruptionBudget{
			ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: namespace},
			Spec: policyv1.PodDisruptionBudgetSpec{
				MinAvailable:               &minAvailable,
				UnhealthyPodEvictionPolicy: &alwaysAllow,
			},
		}
		Expect(k8sClient.Create(ctx, existing)).To(Succeed())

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
