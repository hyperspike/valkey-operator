//go:build integration
// +build integration

package controller

import (
	"context"
	"fmt"
	"strconv"
	"strings"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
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

		// Applying it again changes nothing, and says so: no Updated event,
		// though the live StatefulSets have the API server's defaults.
		version := node(valkey, 0).ResourceVersion
		recorder := w.(*perNodeWorkload).r.Recorder.(*events.FakeRecorder)
		for len(recorder.Events) > 0 {
			<-recorder.Events
		}
		Expect(w.apply(ctx, false)).To(Succeed())
		Expect(node(valkey, 0).ResourceVersion).To(Equal(version))
		Expect(recorder.Events).To(BeEmpty())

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

		// A node below the partition whose StatefulSet went is made held: the
		// rollout still hands its shard over before releasing it.
		Expect(k8sClient.Delete(ctx, node(valkey, 1))).To(Succeed())
		Expect(w.apply(ctx, false)).To(Succeed())
		Expect(partition(node(valkey, 1))).To(Equal(int32(1)))
		st, err = w.load(ctx)
		Expect(err).NotTo(HaveOccurred())
		Expect(st.partition).To(Equal(3))
		Expect(st.nodes[1].released).To(BeFalse())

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

		// A claim left by a scale down whose delete failed after its
		// StatefulSet's goes on the next apply: a scale up would mount it.
		Expect(k8sClient.Create(ctx, resources.NodeClaim(valkey, 5))).To(Succeed())
		Expect(w.apply(ctx, false)).To(Succeed())
		pvc := &corev1.PersistentVolumeClaim{}
		err = k8sClient.Get(ctx, client.ObjectKey{Namespace: "default", Name: "valkey-data-vk-pernode-5"}, pvc)
		Expect(apierrors.IsNotFound(err) || pvc.DeletionTimestamp != nil).To(BeTrue(), "leftover claim")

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

		// Switched to Retain, the claims are no longer the Valkey's: deleting
		// it keeps them.
		valkey.Spec.PersistentVolumeClaimRetentionPolicy.WhenDeleted = appsv1.RetainPersistentVolumeClaimRetentionPolicyType
		Expect(r().workload(valkey).apply(ctx, false)).To(Succeed())
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(pvc), pvc)).To(Succeed())
		Expect(pvc.OwnerReferences).To(BeEmpty())

		// And back to Delete, they are again, as is a claim made for it
		// beforehand (by a restore, say).
		restored := resources.NodeClaim(valkey, 1)
		Expect(k8sClient.Create(ctx, restored)).To(Succeed())
		valkey.Spec.Shards = 2
		valkey.Spec.PersistentVolumeClaimRetentionPolicy.WhenDeleted = appsv1.DeletePersistentVolumeClaimRetentionPolicyType
		Expect(r().workload(valkey).apply(ctx, false)).To(Succeed())
		for _, name := range []string{"valkey-data-vk-pernode-owned-0", "valkey-data-vk-pernode-owned-1"} {
			Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: "default", Name: name}, pvc)).To(Succeed())
			Expect(metav1.IsControlledBy(pvc, valkey)).To(BeTrue(), name)
		}
	})

	It("labels a claim left by an earlier Valkey of its name, so the retention policy applies to it", func() {
		// As the shared model leaves them: no node label.
		for i := range 2 {
			left := resources.NodeClaim(&hyperspikeiov1.Valkey{ObjectMeta: metav1.ObjectMeta{Name: "vk-pernode-left", Namespace: "default"}}, i)
			delete(left.Labels, resources.NodeLabel)
			Expect(k8sClient.Create(ctx, left)).To(Succeed())
		}
		valkey := create("vk-pernode-left", hyperspikeiov1.ValkeySpec{Shards: 2,
			WorkloadModel: hyperspikeiov1.WorkloadPerNode,
			PersistentVolumeClaimRetentionPolicy: &hyperspikeiov1.PVCRetentionPolicy{
				WhenDeleted: appsv1.DeletePersistentVolumeClaimRetentionPolicyType,
				WhenScaled:  appsv1.DeletePersistentVolumeClaimRetentionPolicyType}})
		Expect(r().workload(valkey).apply(ctx, false)).To(Succeed())
		pvc := &corev1.PersistentVolumeClaim{}
		for i, name := range []string{"valkey-data-vk-pernode-left-0", "valkey-data-vk-pernode-left-1"} {
			Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: "default", Name: name}, pvc)).To(Succeed())
			Expect(pvc.Labels).To(HaveKeyWithValue(resources.NodeLabel, strconv.Itoa(i)), name)
			Expect(metav1.IsControlledBy(pvc, valkey)).To(BeTrue(), name)
		}

		// Scaled down, node 1's claim goes with it.
		valkey.Spec.Shards = 1
		Expect(r().workload(valkey).apply(ctx, false)).To(Succeed())
		Eventually(func() bool {
			err := k8sClient.Get(ctx, client.ObjectKey{Namespace: "default", Name: "valkey-data-vk-pernode-left-1"}, pvc)
			return apierrors.IsNotFound(err) || err == nil && pvc.DeletionTimestamp != nil
		}).Should(BeTrue())
	})

	It("keeps its place in an operator upgrade when a node's write fails", func() {
		operator := func(version, image string, c client.Client) *ValkeyReconciler {
			rec := r()
			rec.Client = c
			rec.GlobalConfig = &globalcfg.Config{OperatorVersion: version, ValkeyImage: image, SidecarImage: "sidecar:test",
				Nodes: 3, MaxConcurrentUpgrades: 1}
			return rec
		}
		valkey := create("vk-pernode-place", hyperspikeiov1.ValkeySpec{Shards: 2, AnonymousAuth: true,
			WorkloadModel: hyperspikeiov1.WorkloadPerNode})
		Expect(operator("v1", "valkey:1", k8sClient).workload(valkey).apply(ctx, false)).To(Succeed())
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(valkey), valkey)).To(Succeed())
		valkey.Status.Ready = true

		// The new operator takes a place, and the write of node 1 fails after
		// node 0 has its template.
		v2 := operator("v2", "valkey:2", &failingApply{Client: k8sClient, name: resources.NodeName(valkey, 1)})
		Expect(v2.workload(valkey).apply(ctx, false)).To(MatchError(ContainSubstring("node write refused")))
		Expect(node(valkey, 0).Spec.Template.Spec.Containers[0].Image).To(Equal("valkey:2"))
		Expect(node(valkey, 1).Spec.Template.Spec.Containers[0].Image).To(Equal("valkey:1"))
		// The place is the Valkey's: another one counts it.
		live := &hyperspikeiov1.Valkey{}
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(valkey), live)).To(Succeed())
		Expect(live.Annotations).To(HaveKeyWithValue(upgradingAnnotation, annotationTrue))

		// The next reconcile applies the rest, in the place it has.
		Expect(operator("v2", "valkey:2", k8sClient).workload(live).apply(ctx, false)).To(Succeed())
		Expect(node(valkey, 1).Spec.Template.Spec.Containers[0].Image).To(Equal("valkey:2"))
		Expect(meta.IsStatusConditionTrue(live.Status.Conditions, ConditionUpgradePending)).To(BeFalse())
	})

	It("makes a node added while an upgrade waits from the live template, and records its shape", func() {
		operator := func(version, image string) *ValkeyReconciler {
			rec := r()
			rec.GlobalConfig = &globalcfg.Config{OperatorVersion: version, ValkeyImage: image, SidecarImage: "sidecar:test",
				Nodes: 3, MaxConcurrentUpgrades: 1}
			return rec
		}
		valkey := create("vk-pernode-wait", hyperspikeiov1.ValkeySpec{Shards: 1, AnonymousAuth: true,
			WorkloadModel: hyperspikeiov1.WorkloadPerNode})
		Expect(operator("v1", "valkey:1").workload(valkey).apply(ctx, false)).To(Succeed())
		Expect(node(valkey, 0).Annotations).NotTo(HaveKey(resources.UserConfigShapeAnnotation))
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(valkey), valkey)).To(Succeed())

		// A new operator, whose template waits as the cluster isn't healthy,
		// and meanwhile a scale up and a config of another shape.
		valkey.Spec.Shards = 2
		valkey.Spec.ExtraConfig = "io-threads 2"
		Expect(operator("v2", "valkey:2").workload(valkey).apply(ctx, false)).To(Succeed())
		Expect(meta.FindStatusCondition(valkey.Status.Conditions, ConditionUpgradePending)).NotTo(BeNil())
		Expect(meta.IsStatusConditionTrue(valkey.Status.Conditions, ConditionUpgradePending)).To(BeTrue())

		added := node(valkey, 1)
		Expect(added.Spec.Template.Spec.Containers[0].Image).To(Equal("valkey:1"))
		Expect(added.Spec.Template.Labels).To(HaveKeyWithValue(resources.NodeLabel, "1"))
		Expect(added.Annotations).NotTo(HaveKey(resources.UserConfigShapeAnnotation),
			"the shape of the live template, not of the spec")
		Expect(node(valkey, 0).Annotations).NotTo(HaveKey(resources.UserConfigShapeAnnotation),
			"the node that waits keeps the shape of its live template")
	})

	for _, model := range []hyperspikeiov1.WorkloadModel{hyperspikeiov1.WorkloadStatefulSet, hyperspikeiov1.WorkloadPerNode} {
		It("adds live directives without a rollout, and rolls when one is removed: "+string(model), func() {
			valkey := create("vk-live-add-"+strings.ToLower(string(model)), hyperspikeiov1.ValkeySpec{Shards: 1,
				AnonymousAuth: true, WorkloadModel: model})
			w := r().workload(valkey)
			template := func() *corev1.PodTemplateSpec {
				sts := &appsv1.StatefulSet{}
				key := client.ObjectKeyFromObject(valkey)
				if model == hyperspikeiov1.WorkloadPerNode {
					key.Name = resources.NodeName(valkey, 0)
				}
				Expect(k8sClient.Get(ctx, key, sts)).To(Succeed())
				return &sts.Spec.Template
			}
			// Applied twice: what the first one recorded must hold the second.
			apply := func(extra string) *corev1.PodTemplateSpec {
				valkey.Spec.ExtraConfig = extra
				Expect(w.apply(ctx, false)).To(Succeed())
				once := template()
				Expect(w.apply(ctx, false)).To(Succeed())
				Expect(template()).To(Equal(once), "a second reconcile changed the template")
				return once
			}
			first := apply("")
			Expect(apply("maxmemory 100mb\n")).To(Equal(first), "the first extraConfig rolled")
			Expect(apply("maxmemory 200mb\ntimeout 30\n")).To(Equal(first), "a second live directive rolled")

			removed := apply("maxmemory 200mb\n")
			Expect(removed).NotTo(Equal(first), "a removed directive didn't roll")
			none := apply("")
			Expect(none).NotTo(Equal(removed), "removing the last directive didn't roll")

			// Back to a spec the pods were once made from.
			threads := apply("io-threads 2")
			Expect(threads).NotTo(Equal(none), "a directive that needs a restart didn't roll")
			Expect(apply("io-threads 2\nhz 20")).To(Equal(threads), "an added live directive rolled")
			Expect(apply("io-threads 2")).NotTo(Equal(threads), "the added directive was removed without a roll")

			// Reverted in the middle of a rollout: the pods it hasn't reached
			// still run hz 20, so they mustn't count as up to date.
			before := apply("io-threads 3")
			Expect(apply("io-threads 3\nhz 20")).To(Equal(before), "an added live directive rolled")
			Expect(apply("io-threads 4")).NotTo(Equal(before), "a directive that needs a restart didn't roll")
			Expect(apply("io-threads 3")).NotTo(Equal(before), "went back to a template pods with hz 20 have")
		})

		It("rolls the pods onto a new placement: "+string(model), func() {
			valkey := create("vk-placement-"+strings.ToLower(string(model)), hyperspikeiov1.ValkeySpec{Shards: 1,
				AnonymousAuth: true, WorkloadModel: model})
			w := r().workload(valkey)
			template := func() *corev1.PodTemplateSpec {
				sts := &appsv1.StatefulSet{}
				key := client.ObjectKeyFromObject(valkey)
				if model == hyperspikeiov1.WorkloadPerNode {
					key.Name = resources.NodeName(valkey, 0)
				}
				Expect(k8sClient.Get(ctx, key, sts)).To(Succeed())
				return &sts.Spec.Template
			}
			// Applied twice: the second reconcile must leave the template be.
			apply := func(change func(*hyperspikeiov1.ValkeySpec)) *corev1.PodTemplateSpec {
				change(&valkey.Spec)
				Expect(w.apply(ctx, false)).To(Succeed())
				once := template()
				Expect(w.apply(ctx, false)).To(Succeed())
				Expect(template()).To(Equal(once), "a second reconcile changed the template")
				return once
			}
			last := apply(func(*hyperspikeiov1.ValkeySpec) {})
			step := func(what string, change func(*hyperspikeiov1.ValkeySpec), check func(*corev1.PodSpec)) {
				t := apply(change)
				Expect(t).NotTo(Equal(last), "%s didn't change the template", what)
				check(&t.Spec)
				last = t
			}

			step("a nodeSelector", func(s *hyperspikeiov1.ValkeySpec) { s.NodeSelector = map[string]string{"pool": "db"} },
				func(p *corev1.PodSpec) { Expect(p.NodeSelector).To(Equal(map[string]string{"pool": "db"})) })
			step("another nodeSelector", func(s *hyperspikeiov1.ValkeySpec) { s.NodeSelector = map[string]string{"pool": "cache"} },
				func(p *corev1.PodSpec) { Expect(p.NodeSelector).To(Equal(map[string]string{"pool": "cache"})) })
			step("removing the nodeSelector", func(s *hyperspikeiov1.ValkeySpec) { s.NodeSelector = nil },
				func(p *corev1.PodSpec) { Expect(p.NodeSelector).To(BeEmpty()) })

			db := corev1.Toleration{Key: "db", Operator: corev1.TolerationOpExists, Effect: corev1.TaintEffectNoSchedule}
			step("a toleration", func(s *hyperspikeiov1.ValkeySpec) { s.Tolerations = []corev1.Toleration{db} },
				func(p *corev1.PodSpec) { Expect(p.Tolerations).To(ConsistOf(db)) })
			step("removing the toleration", func(s *hyperspikeiov1.ValkeySpec) { s.Tolerations = nil },
				func(p *corev1.PodSpec) { Expect(p.Tolerations).To(BeEmpty()) })

			ssd := &corev1.Affinity{NodeAffinity: &corev1.NodeAffinity{
				RequiredDuringSchedulingIgnoredDuringExecution: &corev1.NodeSelector{NodeSelectorTerms: []corev1.NodeSelectorTerm{{
					MatchExpressions: []corev1.NodeSelectorRequirement{{Key: "disk", Operator: corev1.NodeSelectorOpIn, Values: []string{"ssd"}}},
				}}},
			}}
			step("an affinity", func(s *hyperspikeiov1.ValkeySpec) { s.Affinity = ssd },
				func(p *corev1.PodSpec) { Expect(p.Affinity).To(Equal(ssd)) })
			step("removing the affinity, back to the default", func(s *hyperspikeiov1.ValkeySpec) { s.Affinity = nil },
				func(p *corev1.PodSpec) { Expect(p.Affinity.PodAntiAffinity).NotTo(BeNil()) })

			spread := corev1.TopologySpreadConstraint{MaxSkew: 1, TopologyKey: "topology.kubernetes.io/zone",
				WhenUnsatisfiable: corev1.ScheduleAnyway,
				LabelSelector:     &metav1.LabelSelector{MatchLabels: map[string]string{"app": "x"}}}
			step("a topology spread", func(s *hyperspikeiov1.ValkeySpec) {
				s.TopologySpreadConstraints = []corev1.TopologySpreadConstraint{spread}
			}, func(p *corev1.PodSpec) { Expect(p.TopologySpreadConstraints).To(HaveLen(1)) })
			step("removing the topology spread", func(s *hyperspikeiov1.ValkeySpec) { s.TopologySpreadConstraints = nil },
				func(p *corev1.PodSpec) { Expect(p.TopologySpreadConstraints).To(BeEmpty()) })
		})

		It("rolls when a live directive added while an upgrade waits is removed: "+string(model), func() {
			operator := func(version, image string) workload {
				rec := r()
				rec.GlobalConfig = &globalcfg.Config{OperatorVersion: version, ValkeyImage: image, SidecarImage: "sidecar:test",
					Nodes: 3, MaxConcurrentUpgrades: 1}
				valkey := &hyperspikeiov1.Valkey{}
				key := client.ObjectKey{Namespace: "default", Name: "vk-live-wait-" + strings.ToLower(string(model))}
				Expect(k8sClient.Get(ctx, key, valkey)).To(Succeed())
				return rec.workload(valkey)
			}
			valkey := create("vk-live-wait-"+strings.ToLower(string(model)), hyperspikeiov1.ValkeySpec{Shards: 1,
				AnonymousAuth: true, WorkloadModel: model})
			template := func() *corev1.PodTemplateSpec {
				sts := &appsv1.StatefulSet{}
				key := client.ObjectKeyFromObject(valkey)
				if model == hyperspikeiov1.WorkloadPerNode {
					key.Name = resources.NodeName(valkey, 0)
				}
				Expect(k8sClient.Get(ctx, key, sts)).To(Succeed())
				return &sts.Spec.Template
			}
			edit := func(extra string) {
				Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(valkey), valkey)).To(Succeed())
				valkey.Spec.ExtraConfig = extra
				Expect(k8sClient.Update(ctx, valkey)).To(Succeed())
			}
			Expect(operator("v1", "valkey:1").apply(ctx, false)).To(Succeed())
			first := template()

			// The cluster isn't healthy, so the new operator's template waits.
			Expect(operator("v2", "valkey:2").apply(ctx, false)).To(Succeed())
			Expect(template()).To(Equal(first))
			edit("maxmemory 100mb")
			Expect(operator("v2", "valkey:2").apply(ctx, false)).To(Succeed())
			Expect(template()).To(Equal(first), "the added directive ended the wait")

			edit("")
			Expect(operator("v2", "valkey:2").apply(ctx, false)).To(Succeed())
			Expect(template()).NotTo(Equal(first), "the nodes keep the removed directive")
		})
	}

	It("rolls podMetadata onto the nodes, and keeps its upgrade state off them", func() {
		valkey := create("vk-pernode-meta", hyperspikeiov1.ValkeySpec{Shards: 1, AnonymousAuth: true,
			WorkloadModel: hyperspikeiov1.WorkloadPerNode})
		w := r().workload(valkey)
		Expect(w.apply(ctx, false)).To(Succeed())
		// The upgrade state is on the Valkey, and so in what its pod
		// templates are made from.
		Expect(valkey.Annotations).To(HaveKey(operatorAnnotation))

		// The new labels and annotations are applied with the rollout they
		// cause: a mesh reads them when the pod is made.
		valkey.Spec.PodMetadata = &hyperspikeiov1.PodMetadata{
			Labels:      map[string]string{"mesh": "on"},
			Annotations: map[string]string{"sidecar.istio.io/inject": "true"}}
		Expect(w.apply(ctx, false)).To(Succeed())
		sts := node(valkey, 0)
		Expect(sts.Spec.Template.Labels).To(HaveKeyWithValue("mesh", "on"))
		Expect(sts.Spec.Template.Annotations).To(HaveKeyWithValue("sidecar.istio.io/inject", "true"))
		Expect(sts.Spec.Template.Annotations).To(HaveKey(resources.PodMetadataHashAnnotation))
		for _, k := range upgradeAnnotations {
			Expect(sts.Spec.Template.Annotations).NotTo(HaveKey(k))
		}

		// A label of the Valkey's own is no reason to restart the pod: it
		// goes on the StatefulSet, and waits for a rollout to reach the pod.
		valkey.Labels = map[string]string{"team": "a"}
		Expect(w.apply(ctx, false)).To(Succeed())
		after := node(valkey, 0)
		Expect(after.Labels).To(HaveKeyWithValue("team", "a"))
		Expect(after.Spec.Template).To(Equal(sts.Spec.Template))
	})

	It("records on the claims it makes the persistence their pods start in", func() {
		valkey := create("vk-pernode-record", hyperspikeiov1.ValkeySpec{Shards: 1,
			WorkloadModel: hyperspikeiov1.WorkloadPerNode})
		Expect(r().workload(valkey).apply(ctx, false)).To(Succeed())
		pvc := &corev1.PersistentVolumeClaim{}
		Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: "default", Name: "valkey-data-vk-pernode-record-0"}, pvc)).To(Succeed())
		Expect(pvc.Annotations).To(HaveKey(persistenceAnnotation))

		// With no StatefulSet left (a create that failed after the claims),
		// spec.persistence finds the mode they were made in, the default.
		Expect(k8sClient.Delete(ctx, node(valkey, 0))).To(Succeed())
		Eventually(func() *workloadState {
			st, err := r().loadWorkload(ctx, valkey)
			Expect(err).NotTo(HaveOccurred())
			return st
		}).Should(BeNil())
		valkey.Spec.Persistence = &hyperspikeiov1.PersistenceSpec{Mode: hyperspikeiov1.PersistenceAOF}
		Expect(r().initPersistenceStatus(ctx, valkey)).To(Succeed())
		Expect(valkey.Status.Persistence).To(Equal(normalizePersistence(&hyperspikeiov1.PersistenceSpec{Mode: hyperspikeiov1.PersistenceRDB})))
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

		long := &hyperspikeiov1.Valkey{ObjectMeta: metav1.ObjectMeta{Name: strings.Repeat("a", 48), Namespace: "default"},
			Spec: hyperspikeiov1.ValkeySpec{Shards: 1, WorkloadModel: hyperspikeiov1.WorkloadPerNode}}
		Expect(k8sClient.Create(ctx, long)).To(MatchError(ContainSubstring("at most 47 characters")))
		long.Spec.WorkloadModel = ""
		Expect(k8sClient.Create(ctx, long)).To(Succeed())
		Expect(k8sClient.Delete(ctx, long)).To(Succeed())
	})
})

// failingApply refuses the (not dry-run) apply of the object called name.
type failingApply struct {
	client.Client
	name string
}

func (f *failingApply) Apply(ctx context.Context, obj runtime.ApplyConfiguration, opts ...client.ApplyOption) error {
	o := &client.ApplyOptions{}
	o.ApplyOptions(opts)
	if named, ok := obj.(interface{ GetName() string }); ok && named.GetName() == f.name && len(o.DryRun) == 0 {
		return fmt.Errorf("node write refused")
	}
	return f.Client.Apply(ctx, obj, opts...)
}
