//go:build integration
// +build integration

package controller

import (
	"context"
	"fmt"
	"strconv"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/tools/events"
	"sigs.k8s.io/controller-runtime/pkg/client"

	hyperv1 "hyperspike.io/valkey-operator/api/v1"
	globalcfg "hyperspike.io/valkey-operator/cfg"
	"hyperspike.io/valkey-operator/internal/resources"
)

// The audit's item 3.10: what a new operator changes about the pods reaches
// the Valkeys one after the other, not all at once.
var _ = Describe("An operator upgrade that changes the pod template", func() {
	ctx := context.Background()

	operator := func(version, image string) *ValkeyReconciler {
		return &ValkeyReconciler{
			Client: client.WithFieldOwner(k8sClient, fieldManager), Scheme: k8sClient.Scheme(),
			Recorder: events.NewFakeRecorder(100),
			GlobalConfig: &globalcfg.Config{OperatorVersion: version, ValkeyImage: image, SidecarImage: "sidecar:1",
				Nodes: 3, MaxConcurrentUpgrades: 1},
		}
	}
	get := func(name string) *appsv1.StatefulSet {
		GinkgoHelper()
		sts := &appsv1.StatefulSet{}
		Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: "default", Name: name}, sts)).To(Succeed())
		return sts
	}
	image := func(name string) string {
		GinkgoHelper()
		return get(name).Spec.Template.Spec.Containers[0].Image
	}
	// settle plays the StatefulSet controller (and advanceRollout) to the end
	// of a rollout.
	settle := func(name string) {
		GinkgoHelper()
		sts := get(name)
		Expect(operator("", "").setPartition(ctx, sts, 0)).To(Succeed())
		sts = get(name)
		n := *sts.Spec.Replicas
		sts.Status = appsv1.StatefulSetStatus{ObservedGeneration: sts.Generation, Replicas: n, ReadyReplicas: n,
			UpdatedReplicas: n, CurrentReplicas: n, CurrentRevision: "r", UpdateRevision: "r"}
		Expect(k8sClient.Status().Update(ctx, sts)).To(Succeed())
	}
	// reconcile applies the StatefulSet as a reconcile of v would.
	reconcile := func(r *ValkeyReconciler, v *hyperv1.Valkey) *metav1.Condition {
		GinkgoHelper()
		Expect(r.reconcileStatefulSet(ctx, v, false)).To(Succeed())
		return meta.FindStatusCondition(v.Status.Conditions, ConditionUpgradePending)
	}
	// running creates a healthy Valkey that the old operator manages.
	running := func(name string, spec hyperv1.ValkeySpec) *hyperv1.Valkey {
		GinkgoHelper()
		v := &hyperv1.Valkey{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "default"}, Spec: spec}
		Expect(k8sClient.Create(ctx, v)).To(Succeed())
		DeferCleanup(func() {
			Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, v))).To(Succeed())
			Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, &appsv1.StatefulSet{ObjectMeta: v.ObjectMeta}))).To(Succeed())
		})
		v.Spec.AnonymousAuth = true
		Expect(reconcile(operator("v1", "valkey:1"), v)).To(BeNil())
		settle(name)
		v.Status.Ready, v.Status.ObservedGeneration = true, v.Generation
		return v
	}

	It("is admitted to one Valkey at a time", func() {
		a, b := running("vk-up-a", hyperv1.ValkeySpec{Shards: 3}), running("vk-up-b", hyperv1.ValkeySpec{Shards: 3})
		Expect(b.Status.Workload).To(Equal(&hyperv1.WorkloadStatus{OperatorVersion: "v1", ValkeyImage: "valkey:1"}))
		next := operator("v2", "valkey:2")

		Expect(reconcile(next, a)).To(BeNil())
		Expect(image(a.Name)).To(Equal("valkey:2"))
		Expect(*get(a.Name).Spec.UpdateStrategy.RollingUpdate.Partition).To(Equal(int32(3)))
		Expect(a.Status.Workload.OperatorVersion).To(Equal("v2"))

		// b keeps its pods, and says why. Looking again changes nothing.
		before := get(b.Name)
		cond := reconcile(next, b)
		Expect(cond).NotTo(BeNil())
		Expect(cond.Message).To(ContainSubstring("default/vk-up-a"))
		Expect(get(b.Name).Generation).To(Equal(before.Generation))
		Expect(b.Status.Workload).To(Equal(&hyperv1.WorkloadStatus{OperatorVersion: "v1", ValkeyImage: "valkey:1"}))
		waiting := get(b.Name).ResourceVersion
		Expect(reconcile(next, b)).NotTo(BeNil())
		Expect(get(b.Name).ResourceVersion).To(Equal(waiting))

		// A scale isn't a reason to take the new template early.
		b.Spec.Shards = 4
		Expect(reconcile(next, b)).NotTo(BeNil())
		Expect(*get(b.Name).Spec.Replicas).To(Equal(int32(4)))
		Expect(image(b.Name)).To(Equal("valkey:1"))

		// a is rolled but not healthy: the upgrade stops there.
		settle(a.Name)
		a.Status.Ready = false
		Expect(reconcile(next, a)).To(BeNil())
		Expect(reconcile(next, b)).NotTo(BeNil())

		// Healthy again, it makes way.
		a.Status.Ready = true
		Expect(reconcile(next, a)).To(BeNil())
		Expect(get(a.Name).Annotations).NotTo(HaveKey(upgradingAnnotation))
		Expect(reconcile(next, b)).To(BeNil())
		Expect(image(b.Name)).To(Equal("valkey:2"))
		Expect(get(b.Name).Annotations).NotTo(HaveKey(pendingUpgradeAnnotation))
	})

	It("doesn't take a scale made while it waits for an edit of the user's", func() {
		a, b := running("vk-rescale-a", hyperv1.ValkeySpec{Shards: 3}), running("vk-rescale-b", hyperv1.ValkeySpec{Shards: 3})
		next := operator("v2", "valkey:2")
		Expect(reconcile(next, a)).To(BeNil())
		Expect(reconcile(next, b)).NotTo(BeNil())

		b.Generation++
		b.Spec.Shards = 4
		Expect(reconcile(next, b)).NotTo(BeNil())
		Expect(get(b.Name).Annotations).To(HaveKeyWithValue(appliedGenerationAnnotation, strconv.FormatInt(b.Generation, 10)))

		// Another operator, whose pending prefix doesn't match: a still
		// holds the place, and b goes on waiting.
		cond := reconcile(operator("v3", "valkey:3"), b)
		Expect(cond).NotTo(BeNil())
		Expect(cond.Message).To(ContainSubstring("default/vk-rescale-a"))
		Expect(image(b.Name)).To(Equal("valkey:1"))
	})

	It("stops waiting when its StatefulSet is created anew", func() {
		a, b := running("vk-recreate-a", hyperv1.ValkeySpec{Shards: 3}), running("vk-recreate-b", hyperv1.ValkeySpec{Shards: 3})
		next := operator("v2", "valkey:2")
		Expect(reconcile(next, a)).To(BeNil())
		Expect(reconcile(next, b)).NotTo(BeNil())

		// Deleted to change what can't be changed, say.
		Expect(k8sClient.Delete(ctx, get(b.Name))).To(Succeed())
		Eventually(func() error {
			return k8sClient.Get(ctx, client.ObjectKey{Namespace: "default", Name: b.Name}, &appsv1.StatefulSet{})
		}).Should(Satisfy(apierrors.IsNotFound))
		Expect(reconcile(next, b)).To(BeNil())
		Expect(image(b.Name)).To(Equal("valkey:2"))
	})

	It("never holds back a change of the user's", func() {
		a, b := running("vk-user-a", hyperv1.ValkeySpec{Shards: 3}), running("vk-user-b", hyperv1.ValkeySpec{Shards: 3})
		c := running("vk-user-c", hyperv1.ValkeySpec{Shards: 3})
		next := operator("v2", "valkey:2")
		Expect(reconcile(next, a)).To(BeNil())
		Expect(reconcile(next, b)).NotTo(BeNil())

		// While it waits, and behind a Valkey that never finishes.
		b.Spec.NodeSelector = map[string]string{"pool": "db"}
		Expect(reconcile(next, b)).To(BeNil())
		Expect(image(b.Name)).To(Equal("valkey:2"))
		Expect(get(b.Name).Annotations).NotTo(HaveKey(upgradingAnnotation), "it took no place")

		// Edited while no operator ran.
		c.Generation = c.Status.ObservedGeneration + 1
		c.Spec.Image = "valkey:mine"
		Expect(reconcile(next, c)).To(BeNil())
		Expect(image(c.Name)).To(Equal("valkey:mine"))

		// Nor is the repair of the one the upgrade broke, which keeps its
		// place until it turns out to be one.
		a.Status.Ready = false
		a.Spec.Image = "valkey:fixed"
		Expect(reconcile(next, a)).To(BeNil())
		Expect(image(a.Name)).To(Equal("valkey:fixed"))
		Expect(get(a.Name).Annotations).To(HaveKey(upgradingAnnotation))
		settle(a.Name)
		Expect(reconcile(next, a)).To(BeNil())
		Expect(get(a.Name).Annotations).To(HaveKey(upgradingAnnotation))
		a.Status.Ready = true
		Expect(reconcile(next, a)).To(BeNil())
		Expect(get(a.Name).Annotations).NotTo(HaveKey(upgradingAnnotation))
	})

	It("counts a change of the user's that takes the upgrade along", func() {
		a, b := running("vk-count-a", hyperv1.ValkeySpec{Shards: 3}), running("vk-count-b", hyperv1.ValkeySpec{Shards: 3})
		next := operator("v2", "valkey:2")
		// Edited while no operator ran, and a place is free: it takes it.
		a.Generation = a.Status.ObservedGeneration + 1
		a.Spec.NodeSelector = map[string]string{"pool": "db"}
		Expect(reconcile(next, a)).To(BeNil())
		Expect(image(a.Name)).To(Equal("valkey:2"))
		Expect(get(a.Name).Annotations).To(HaveKey(upgradingAnnotation))
		Expect(reconcile(next, b).Message).To(ContainSubstring("default/vk-count-a"))
	})

	It("holds back a Valkey whose last reconcile failed after its apply", func() {
		a, b := running("vk-lag-a", hyperv1.ValkeySpec{Shards: 3}), running("vk-lag-b", hyperv1.ValkeySpec{Shards: 3})
		// The old operator applied b's next generation, but the reconcile
		// failed after, so it was never observed.
		b.Generation++
		b.Spec.NodeSelector = map[string]string{"pool": "db"}
		Expect(reconcile(operator("v1", "valkey:1"), b)).To(BeNil())
		settle(b.Name)
		b.Status.ObservedGeneration = b.Generation - 1

		next := operator("v2", "valkey:2")
		Expect(reconcile(next, a)).To(BeNil())
		Expect(reconcile(next, b).Message).To(ContainSubstring("default/vk-lag-a"))
		Expect(image(b.Name)).To(Equal("valkey:1"))
	})

	It("passes over a Valkey whose spec is invalid", func() {
		a, b := running("vk-invalid-a", hyperv1.ValkeySpec{Shards: 3}), running("vk-invalid-b", hyperv1.ValkeySpec{Shards: 3})
		next := operator("v2", "valkey:2")
		Expect(reconcile(next, a)).To(BeNil())
		Expect(reconcile(next, b)).NotTo(BeNil())

		live := &hyperv1.Valkey{}
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(a), live)).To(Succeed())
		meta.SetStatusCondition(&live.Status.Conditions, metav1.Condition{Type: hyperv1.ValkeyConditionDegraded,
			Status: metav1.ConditionTrue, Reason: "InvalidSpec", Message: "bad", ObservedGeneration: live.Generation})
		Expect(k8sClient.Status().Update(ctx, live)).To(Succeed())
		Expect(next.placesHeld(ctx, b)).To(BeEmpty())
		Expect(reconcile(next, b)).To(BeNil())
		Expect(image(b.Name)).To(Equal("valkey:2"))
	})

	It("comes back for the place a Valkey holds", func() {
		a := running("vk-place", hyperv1.ValkeySpec{Shards: 1, Standalone: true})
		next := operator("v2", "valkey:2")
		phase := func() time.Duration {
			GinkgoHelper()
			phaseCtx, s := newScope(ctx, a)
			defer s.close()
			res, err := next.workloadPhase(phaseCtx, s)
			Expect(err).NotTo(HaveOccurred())
			return res.RequeueAfter
		}
		Expect(phase()).To(Equal(placePoll))
		settle(a.Name)
		// The workload phase goes by the health the last reconcile saw.
		a.Status.Ready = false
		Expect(phase()).To(Equal(placePoll))
		a.Status.Ready = true
		Expect(phase()).To(BeZero())
		Expect(get(a.Name).Annotations).NotTo(HaveKey(upgradingAnnotation))
	})

	It("passes over a Valkey that pins what changed, but not one that is paused halfway", func() {
		a, b := running("vk-pass-a", hyperv1.ValkeySpec{Shards: 3}), running("vk-pass-b", hyperv1.ValkeySpec{Shards: 3})
		pinned := running("vk-pass-pinned", hyperv1.ValkeySpec{Shards: 3, Image: "valkey:mine"})
		next := operator("v2", "valkey:2")
		Expect(reconcile(next, a)).To(BeNil())
		generation := get(pinned.Name).Generation
		Expect(reconcile(next, pinned)).To(BeNil())
		Expect(get(pinned.Name).Generation).To(Equal(generation))

		Expect(reconcile(next, b)).NotTo(BeNil())
		busy, err := next.placesHeld(ctx, b)
		Expect(err).NotTo(HaveOccurred())
		Expect(busy).To(Equal([]string{"default/vk-pass-a"}))
		live := &hyperv1.Valkey{}
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(a), live)).To(Succeed())
		live.Annotations = map[string]string{PausedAnnotation: "true"}
		Expect(k8sClient.Update(ctx, live)).To(Succeed())

		// Paused while the upgrade has it broken, it still stops the upgrade:
		// until it was healthy on its new pods, or someone takes its place.
		Expect(next.placesHeld(ctx, b)).To(Equal([]string{"default/vk-pass-a (paused)"}))
		Expect(reconcile(next, b).Message).To(ContainSubstring("(paused)"))
		settle(a.Name)
		Expect(next.placesHeld(ctx, b)).To(HaveLen(1))
		live.Status.Ready = true
		Expect(k8sClient.Status().Update(ctx, live)).To(Succeed())
		Expect(next.placesHeld(ctx, b)).To(BeEmpty())
		live.Status.Ready = false
		Expect(k8sClient.Status().Update(ctx, live)).To(Succeed())
		Expect(next.placesHeld(ctx, b)).To(HaveLen(1))
		sts := get(a.Name)
		delete(sts.Annotations, upgradingAnnotation)
		Expect(k8sClient.Update(ctx, sts)).To(Succeed())
		Expect(reconcile(next, b)).To(BeNil())
	})

	It("stays at the Valkey it broke when the operator changes again", func() {
		a, b := running("vk-again-a", hyperv1.ValkeySpec{Shards: 3}), running("vk-again-b", hyperv1.ValkeySpec{Shards: 3})
		Expect(reconcile(operator("v2", "valkey:2"), a)).To(BeNil())
		settle(a.Name)
		a.Status.Ready = false

		// It doesn't wait to be healthy on the template that broke it: the
		// next one may be what it needs.
		next := operator("v3", "valkey:3")
		Expect(reconcile(next, a)).To(BeNil())
		Expect(image(a.Name)).To(Equal("valkey:3"))
		Expect(get(a.Name).Annotations).To(HaveKey(upgradingAnnotation))
		Expect(reconcile(next, b).Message).To(ContainSubstring("default/vk-again-a"))
		Expect(image(b.Name)).To(Equal("valkey:1"))

		// It goes on with the place it has, also if another has one too.
		settle(a.Name)
		sts := get(b.Name)
		sts.Annotations[upgradingAnnotation] = annotationTrue
		Expect(k8sClient.Update(ctx, sts)).To(Succeed())
		Expect(reconcile(operator("v4", "valkey:4"), a)).To(BeNil())
		Expect(image(a.Name)).To(Equal("valkey:4"))
	})

	It("wakes a hibernating Valkey on the new template", func() {
		a, b := running("vk-wake-a", hyperv1.ValkeySpec{Shards: 3}), running("vk-wake-b", hyperv1.ValkeySpec{Shards: 3})
		next := operator("v2", "valkey:2")
		Expect(reconcile(next, b)).To(BeNil())
		sts := get(a.Name)
		none := int32(0)
		sts.Spec.Replicas = &none
		Expect(k8sClient.Update(ctx, sts)).To(Succeed())
		sts.Status.Replicas, sts.Status.ReadyReplicas, sts.Status.UpdatedReplicas, sts.Status.CurrentReplicas = 0, 0, 0, 0
		Expect(k8sClient.Status().Update(ctx, sts)).To(Succeed())
		a.Status.Ready = false

		Expect(reconcile(next, a)).To(BeNil())
		sts = get(a.Name)
		Expect(image(a.Name)).To(Equal("valkey:2"))
		Expect(*sts.Spec.Replicas).To(Equal(int32(3)))
		Expect(*sts.Spec.UpdateStrategy.RollingUpdate.Partition).To(BeZero(), "the pods would start on the old template")
		Expect(sts.Annotations).NotTo(HaveKey(upgradingAnnotation), "it replaces no pod")
	})

	It("waits for an unhealthy cluster, but not for a lone server", func() {
		a := running("vk-sick", hyperv1.ValkeySpec{Shards: 3})
		lone := running("vk-sick-lone", hyperv1.ValkeySpec{Shards: 1, Standalone: true})
		a.Status.Ready, lone.Status.Ready = false, false
		next := operator("v2", "valkey:2")
		Expect(reconcile(next, a).Message).To(ContainSubstring("healthy"))
		Expect(reconcile(next, lone)).To(BeNil())
		Expect(image(lone.Name)).To(Equal("valkey:2"))
	})

	It("lets an unhealthy lone server through without a place when none is free", func() {
		busy := running("vk-full-busy", hyperv1.ValkeySpec{Shards: 3})
		lone := running("vk-full-lone", hyperv1.ValkeySpec{Shards: 1, Standalone: true})
		lone.Status.Ready = false
		next := operator("v2", "valkey:2")
		Expect(reconcile(next, busy)).To(BeNil())
		Expect(get(busy.Name).Annotations).To(HaveKey(upgradingAnnotation))
		Expect(reconcile(next, lone)).To(BeNil())
		Expect(image(lone.Name)).To(Equal("valkey:2"))
		Expect(get(lone.Name).Annotations).NotTo(HaveKey(upgradingAnnotation), "the limit is 1")
	})

	// Only the new template can make it healthy, so waiting for that would be
	// for good.
	It("doesn't hold back what may start pods that can't", func() {
		busy, a := running("vk-stuck-busy", hyperv1.ValkeySpec{Shards: 3}), running("vk-stuck", hyperv1.ValkeySpec{Shards: 3})
		a.Status.Ready = false
		pods := make([]*corev1.Pod, 3)
		for i := range pods {
			pods[i] = &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: fmt.Sprintf("%s-%d", a.Name, i), Namespace: "default",
				Labels: resources.SelectorLabels(a)},
				Spec: corev1.PodSpec{Containers: []corev1.Container{{Name: resources.Valkey, Image: "valkey:1"}}}}
			Expect(k8sClient.Create(ctx, pods[i])).To(Succeed())
			DeferCleanup(func() {
				Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, pods[i], client.GracePeriodSeconds(0)))).To(Succeed())
			})
		}
		// Not Ready since unready.
		unready := metav1.NewTime(time.Now().Add(-10 * time.Minute))
		state := func(i int, s corev1.ContainerState) {
			GinkgoHelper()
			pods[i].Status.ContainerStatuses = []corev1.ContainerStatus{{Name: resources.Valkey, Image: "valkey:1", ImageID: "", State: s}}
			pods[i].Status.Conditions = []corev1.PodCondition{{Type: corev1.PodReady, Status: corev1.ConditionFalse, LastTransitionTime: unready}}
			Expect(k8sClient.Status().Update(ctx, pods[i])).To(Succeed())
		}
		stuck := corev1.ContainerState{Waiting: &corev1.ContainerStateWaiting{Reason: "ImagePullBackOff"}}
		next := operator("v2", "valkey:2")
		Expect(reconcile(next, busy)).To(BeNil())

		// A pull that only just failed may well work the next time: it is
		// not a reason to go past the limit.
		unready = metav1.Now()
		state(0, stuck)
		state(1, corev1.ContainerState{Running: &corev1.ContainerStateRunning{}})
		state(2, corev1.ContainerState{Running: &corev1.ContainerStateRunning{}})
		Expect(reconcile(next, a)).NotTo(BeNil(), "a pod has been stuck for a moment only")
		Expect(image(a.Name)).To(Equal("valkey:1"))
		// Nor is one that failed on every pod at once.
		state(1, stuck)
		state(2, stuck)
		Expect(reconcile(next, a)).NotTo(BeNil(), "every pod has been stuck for a moment only")
		Expect(image(a.Name)).To(Equal("valkey:1"))

		unready = metav1.NewTime(time.Now().Add(-10 * time.Minute))
		state(0, stuck)
		state(1, stuck)
		state(2, corev1.ContainerState{Running: &corev1.ContainerStateRunning{}})
		// Some pods can't start: the cluster won't be healthy before they
		// get the new template. busy holds the only place.
		Expect(reconcile(next, a)).To(BeNil(), "two pods can't start")
		Expect(image(a.Name)).To(Equal("valkey:2"))
		Expect(get(a.Name).Annotations).NotTo(HaveKey(upgradingAnnotation), "the limit is 1")

		settle(a.Name)
		state(2, stuck)
		Expect(reconcile(operator("v3", "valkey:3"), a)).To(BeNil())
		Expect(image(a.Name)).To(Equal("valkey:3"))
		// It was broken before the upgrade, and must not stop it.
		Expect(get(a.Name).Annotations).NotTo(HaveKey(upgradingAnnotation))

		// One that the upgrade broke keeps its place.
		settle(a.Name)
		sts := get(a.Name)
		sts.Annotations[upgradingAnnotation] = annotationTrue
		Expect(k8sClient.Update(ctx, sts)).To(Succeed())
		Expect(reconcile(operator("v4", "valkey:4"), a)).To(BeNil())
		Expect(image(a.Name)).To(Equal("valkey:4"))
		Expect(get(a.Name).Annotations).To(HaveKey(upgradingAnnotation))
	})

	// An older operator recorded nothing: neither on the StatefulSet nor, up
	// to v0.3.1, in observedGeneration.
	It("holds back what an operator that recorded nothing left", func() {
		a, b := running("vk-old-a", hyperv1.ValkeySpec{Shards: 3}), running("vk-old-b", hyperv1.ValkeySpec{Shards: 3})
		for _, v := range []*hyperv1.Valkey{a, b} {
			v.Status.ObservedGeneration = 0
			sts := get(v.Name)
			sts.Annotations, sts.ManagedFields = nil, nil
			Expect(k8sClient.Update(ctx, sts, client.FieldOwner("manager"))).To(Succeed())
		}
		next := operator("v2", "valkey:2")
		Expect(reconcile(next, a)).To(BeNil())
		Expect(reconcile(next, b)).NotTo(BeNil())
		Expect(b.Status.Workload.OperatorVersion).To(BeEmpty())
	})

	It("rolls a template that can't be applied again as it is", func() {
		v := running("vk-up-twice", hyperv1.ValkeySpec{Shards: 3})
		t := &corev1.PodTemplateSpec{Spec: corev1.PodSpec{ImagePullSecrets: []corev1.LocalObjectReference{{Name: "a"}, {Name: "a"}}}}
		Expect(pullSecretTwice(t)).To(BeTrue())
		Expect(pullSecretTwice(&get(v.Name).Spec.Template)).To(BeFalse())
	})
})
