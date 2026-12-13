//go:build integration
// +build integration

package controller

import (
	"context"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	appsv1 "k8s.io/api/apps/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/tools/events"
	"sigs.k8s.io/controller-runtime/pkg/client"

	hyperspikeiov1 "hyperspike.io/valkey-operator/api/v1"
	globalcfg "hyperspike.io/valkey-operator/cfg"
)

// A shrink of the spec while the shared StatefulSet hibernates can only move
// the removed pods' slots once those pods run again.
var _ = Describe("Waking a shared Valkey shrunk while it hibernated", func() {
	ctx := context.Background()

	It("wakes at the size it had, then shrinks", func() {
		r := &ValkeyReconciler{
			Client:       k8sClient,
			Scheme:       k8sClient.Scheme(),
			Recorder:     events.NewFakeRecorder(100),
			GlobalConfig: &globalcfg.Config{ValkeyImage: "valkey:test", SidecarImage: "sidecar:test", Nodes: 3},
		}
		valkey := &hyperspikeiov1.Valkey{ObjectMeta: metav1.ObjectMeta{Name: "vk-hibernate-shrink", Namespace: "default"},
			Spec: hyperspikeiov1.ValkeySpec{Shards: 3}}
		Expect(k8sClient.Create(ctx, valkey)).To(Succeed())
		DeferCleanup(func() {
			Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, valkey))).To(Succeed())
		})
		Expect(r.reconcileStatefulSet(ctx, valkey, false)).To(Succeed())
		sts := &appsv1.StatefulSet{}
		key := client.ObjectKeyFromObject(valkey)
		Expect(k8sClient.Get(ctx, key, sts)).To(Succeed())

		w := r.workload(valkey)
		st, err := w.load(ctx)
		Expect(err).NotTo(HaveOccurred())
		Expect(w.hibernate(ctx, st)).To(Succeed())
		Expect(k8sClient.Get(ctx, key, sts)).To(Succeed())
		Expect(*sts.Spec.Replicas).To(BeZero())
		Expect(sts.Annotations).To(HaveKeyWithValue(hibernatedReplicasAnnotation, "3"))

		// Woken with fewer shards: still a shrink, and the drain's apply
		// starts the pods it had.
		valkey.Spec.Shards = 2
		shrinking, err := r.isShrinking(ctx, valkey)
		Expect(err).NotTo(HaveOccurred())
		Expect(shrinking).To(BeTrue())
		Expect(r.reconcileStatefulSet(ctx, valkey, true)).To(Succeed())
		Expect(k8sClient.Get(ctx, key, sts)).To(Succeed())
		Expect(*sts.Spec.Replicas).To(Equal(int32(3)))
		Expect(sts.Annotations).NotTo(HaveKey(hibernatedReplicasAnnotation))
		shrinking, err = r.isShrinking(ctx, valkey)
		Expect(err).NotTo(HaveOccurred())
		Expect(shrinking).To(BeTrue())

		// Once drained, the shrink goes through.
		Expect(r.reconcileStatefulSet(ctx, valkey, false)).To(Succeed())
		Expect(k8sClient.Get(ctx, key, sts)).To(Succeed())
		Expect(*sts.Spec.Replicas).To(Equal(int32(2)))
	})
})
