//go:build integration
// +build integration

package controller

import (
	"context"
	"fmt"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/tools/events"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"

	hyperspikeiov1 "hyperspike.io/valkey-operator/api/v1"
	globalcfg "hyperspike.io/valkey-operator/cfg"
	"hyperspike.io/valkey-operator/internal/resources"
)

var _ = Describe("The PerNode workload", func() {
	ctx := context.Background()

	r := func() *ValkeyReconciler {
		return &ValkeyReconciler{
			Client:       k8sClient,
			Scheme:       k8sClient.Scheme(),
			Recorder:     events.NewFakeRecorder(100),
			GlobalConfig: &globalcfg.Config{ValkeyImage: "valkey:test", SidecarImage: "sidecar:test", Nodes: 3},
		}
	}

	create := func(name string, spec hyperspikeiov1.ValkeySpec) *hyperspikeiov1.Valkey {
		valkey := &hyperspikeiov1.Valkey{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "default"}, Spec: spec}
		Expect(k8sClient.Create(ctx, valkey)).To(Succeed())
		DeferCleanup(func() {
			Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, valkey))).To(Succeed())
		})
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(valkey), valkey)).To(Succeed())
		return valkey
	}

	node := func(valkey *hyperspikeiov1.Valkey, i int) *appsv1.StatefulSet {
		sts := &appsv1.StatefulSet{}
		Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: valkey.Namespace, Name: resources.NodeName(valkey, i)}, sts)).To(Succeed())
		return sts
	}

	partition := func(sts *appsv1.StatefulSet) int32 {
		return ptr.Deref(sts.Spec.UpdateStrategy.RollingUpdate.Partition, 0)
	}

	It("runs each node in its own StatefulSet, on a claim of its own", func() {
		valkey := create("vk-pernode", hyperspikeiov1.ValkeySpec{Shards: 2, Replicas: 1,
			WorkloadModel: hyperspikeiov1.WorkloadPerNode,
			PersistentVolumeClaimRetentionPolicy: &hyperspikeiov1.PVCRetentionPolicy{
				WhenScaled: appsv1.DeletePersistentVolumeClaimRetentionPolicyType}})
		w := r().workload(valkey)
		Expect(w).To(BeAssignableToTypeOf(&perNodeWorkload{}))
		Expect(w.apply(ctx, false)).To(Succeed())

		for i := range 4 {
			sts := node(valkey, i)
			Expect(*sts.Spec.Replicas).To(Equal(int32(1)))
			Expect(sts.Spec.Selector.MatchLabels).To(HaveKeyWithValue(resources.NodeLabel, fmt.Sprint(i)))
			Expect(sts.Spec.Template.Labels).To(HaveKeyWithValue(resources.NodeLabel, fmt.Sprint(i)))
			Expect(sts.Spec.ServiceName).To(Equal("vk-pernode-headless"))
			Expect(sts.Spec.VolumeClaimTemplates).To(BeEmpty())
			Expect(sts.Spec.Template.Spec.Volumes).To(ContainElement(corev1.Volume{Name: resources.DataVolumeName,
				VolumeSource: corev1.VolumeSource{PersistentVolumeClaim: &corev1.PersistentVolumeClaimVolumeSource{
					ClaimName: fmt.Sprintf("valkey-data-vk-pernode-%d", i)}}}))
			Expect(partition(sts)).To(BeZero())
			Expect(sts.Annotations).NotTo(HaveKey(upgradingAnnotation))
			Expect(metav1.IsControlledBy(sts, valkey)).To(BeTrue())

			pvc := &corev1.PersistentVolumeClaim{}
			Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: "default", Name: fmt.Sprintf("valkey-data-vk-pernode-%d", i)}, pvc)).To(Succeed())
			Expect(pvc.Labels).To(HaveKeyWithValue(resources.NodeLabel, fmt.Sprint(i)))
			Expect(pvc.OwnerReferences).To(BeEmpty(), "whenDeleted Retain keeps the claims")
		}
		// No shared StatefulSet.
		Expect(apierrors.IsNotFound(k8sClient.Get(ctx, client.ObjectKeyFromObject(valkey), &appsv1.StatefulSet{}))).To(BeTrue())
		// The upgrade annotations are on the Valkey.
		live := &hyperspikeiov1.Valkey{}
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(valkey), live)).To(Succeed())
		Expect(live.Annotations).To(HaveKeyWithValue(operatorAnnotation, r().operatorID()))
		Expect(live.Annotations).To(HaveKey(appliedGenerationAnnotation))

		// Applying it again changes nothing.
		version := node(valkey, 0).ResourceVersion
		Expect(w.apply(ctx, false)).To(Succeed())
		Expect(node(valkey, 0).ResourceVersion).To(Equal(version))

		// A new template is held on every node.
		valkey.Spec.Image = "valkey:next"
		Expect(w.apply(ctx, false)).To(Succeed())
		for i := range 4 {
			sts := node(valkey, i)
			Expect(sts.Spec.Template.Spec.Containers[0].Image).To(Equal("valkey:next"))
			Expect(partition(sts)).To(Equal(int32(1)), "node %d", i)
		}
		st, err := w.load(ctx)
		Expect(err).NotTo(HaveOccurred())
		Expect(st.size).To(Equal(int32(4)))
		Expect(st.partition).To(Equal(4))
		Expect(st.held()).To(BeTrue())

		// Releasing the top node releases it alone.
		Expect(w.release(ctx, st, 3)).To(Succeed())
		Expect(partition(node(valkey, 3))).To(BeZero())
		Expect(partition(node(valkey, 2))).To(Equal(int32(1)))
		st, err = w.load(ctx)
		Expect(err).NotTo(HaveOccurred())
		Expect(st.partition).To(Equal(3))
		Expect(st.nodes[3].released).To(BeTrue())
		Expect(st.nodes[2].released).To(BeFalse())
		// A reapply keeps where the rollout is.
		Expect(w.apply(ctx, false)).To(Succeed())
		Expect(partition(node(valkey, 3))).To(BeZero())
		Expect(partition(node(valkey, 2))).To(Equal(int32(1)))

		// A shrink keeps the nodes until their slots have moved.
		valkey.Spec.Shards = 1
		Expect(w.apply(ctx, true)).To(Succeed())
		st, err = w.load(ctx)
		Expect(err).NotTo(HaveOccurred())
		Expect(st.size).To(Equal(int32(4)))
		shrinking, err := r().isShrinking(ctx, valkey)
		Expect(err).NotTo(HaveOccurred())
		Expect(shrinking).To(BeTrue())
		// Then removes them, and with whenScaled Delete their claims.
		Expect(w.apply(ctx, false)).To(Succeed())
		for i := 2; i < 4; i++ {
			sts := &appsv1.StatefulSet{}
			err := k8sClient.Get(ctx, client.ObjectKey{Namespace: "default", Name: resources.NodeName(valkey, i)}, sts)
			Expect(apierrors.IsNotFound(err) || sts.DeletionTimestamp != nil).To(BeTrue(), "node %d", i)
			pvc := &corev1.PersistentVolumeClaim{}
			err = k8sClient.Get(ctx, client.ObjectKey{Namespace: "default", Name: fmt.Sprintf("valkey-data-vk-pernode-%d", i)}, pvc)
			Expect(apierrors.IsNotFound(err) || pvc.DeletionTimestamp != nil).To(BeTrue(), "claim %d", i)
		}
		st, err = w.load(ctx)
		Expect(err).NotTo(HaveOccurred())
		Expect(st.size).To(Equal(int32(2)))

		// Hibernating stops every node and keeps the claims.
		Expect(w.hibernate(ctx, st)).To(Succeed())
		for i := range 2 {
			Expect(*node(valkey, i).Spec.Replicas).To(BeZero())
		}
		st, err = w.load(ctx)
		Expect(err).NotTo(HaveOccurred())
		Expect(st.scale).To(BeZero())
		Expect(st.stopped).To(BeTrue())
		Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: "default", Name: "valkey-data-vk-pernode-0"}, &corev1.PersistentVolumeClaim{})).To(Succeed())
		// Waking starts them again.
		Expect(w.apply(ctx, false)).To(Succeed())
		for i := range 2 {
			Expect(*node(valkey, i).Spec.Replicas).To(Equal(int32(1)))
		}
	})

	It("lets the Valkey own the claims with whenDeleted Delete", func() {
		valkey := create("vk-pernode-owned", hyperspikeiov1.ValkeySpec{Shards: 1,
			WorkloadModel: hyperspikeiov1.WorkloadPerNode,
			PersistentVolumeClaimRetentionPolicy: &hyperspikeiov1.PVCRetentionPolicy{
				WhenDeleted: appsv1.DeletePersistentVolumeClaimRetentionPolicyType}})
		Expect(r().workload(valkey).apply(ctx, false)).To(Succeed())
		pvc := &corev1.PersistentVolumeClaim{}
		Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: "default", Name: "valkey-data-vk-pernode-owned-0"}, pvc)).To(Succeed())
		Expect(metav1.IsControlledBy(pvc, valkey)).To(BeTrue())
	})

	It("makes no claims on emptyDir", func() {
		valkey := create("vk-pernode-empty", hyperspikeiov1.ValkeySpec{Shards: 1,
			WorkloadModel: hyperspikeiov1.WorkloadPerNode, EmptyDir: &corev1.EmptyDirVolumeSource{}})
		Expect(r().workload(valkey).apply(ctx, false)).To(Succeed())
		sts := node(valkey, 0)
		Expect(sts.Spec.Template.Spec.Volumes).To(ContainElement(HaveField("Name", resources.DataVolumeName)))
		for _, v := range sts.Spec.Template.Spec.Volumes {
			if v.Name == resources.DataVolumeName {
				Expect(v.EmptyDir).NotTo(BeNil())
			}
		}
		err := k8sClient.Get(ctx, client.ObjectKey{Namespace: "default", Name: "valkey-data-vk-pernode-empty-0"}, &corev1.PersistentVolumeClaim{})
		Expect(apierrors.IsNotFound(err)).To(BeTrue())
	})

	It("can't change the model after creation, or be global", func() {
		valkey := create("vk-model", hyperspikeiov1.ValkeySpec{Shards: 1})
		valkey.Spec.WorkloadModel = hyperspikeiov1.WorkloadPerNode
		Expect(k8sClient.Update(ctx, valkey)).To(MatchError(ContainSubstring("workloadModel cannot be changed")))

		// Spelling out the default is no change.
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(valkey), valkey)).To(Succeed())
		valkey.Spec.WorkloadModel = hyperspikeiov1.WorkloadStatefulSet
		Expect(k8sClient.Update(ctx, valkey)).To(Succeed())

		global := &hyperspikeiov1.Valkey{ObjectMeta: metav1.ObjectMeta{Name: "vk-model-global", Namespace: "default"},
			Spec: hyperspikeiov1.ValkeySpec{Shards: 1, WorkloadModel: hyperspikeiov1.WorkloadPerNode,
				Global: &hyperspikeiov1.GlobalMembership{Member: "a"}}}
		Expect(k8sClient.Create(ctx, global)).To(MatchError(ContainSubstring("PerNode does not apply to a member of a global Valkey")))
	})
})
