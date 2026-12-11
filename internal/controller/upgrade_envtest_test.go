//go:build integration
// +build integration

package controller

import (
	"context"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/tools/events"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"

	hyperspikeiov1 "hyperspike.io/valkey-operator/api/v1"
	globalcfg "hyperspike.io/valkey-operator/cfg"
	"hyperspike.io/valkey-operator/internal/resources"
)

// What an operator before this one wrote must keep working after the
// upgrade, without a restart the user did not ask for.
var _ = Describe("Children written by an older operator", func() {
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

	// A StatefulSet from before auth.conf takes the password on the command
	// line. Scaling it must not slip the new pod template in: the replica
	// change starts no paced rollout, so the StatefulSet controller would
	// replace every pod at once.
	It("keeps a pre-auth.conf pod template through a scale", func() {
		valkey := create("vk-legacy-scale", hyperspikeiov1.ValkeySpec{Shards: 3})
		Expect(r().reconcileStatefulSet(ctx, valkey, false)).To(Succeed())
		sts := &appsv1.StatefulSet{}
		key := types.NamespacedName{Name: valkey.Name, Namespace: valkey.Namespace}
		Expect(k8sClient.Get(ctx, key, sts)).To(Succeed())
		Expect(usesAuthConf(&sts.Spec.Template)).To(BeTrue())

		// Turn it into what the older operator wrote.
		sts.Spec.Template = *legacyAuthTemplate(valkey, &sts.Spec.Template)
		Expect(k8sClient.Update(ctx, sts)).To(Succeed())
		Expect(k8sClient.Get(ctx, key, sts)).To(Succeed())
		legacy := sts.Spec.Template.DeepCopy()
		Expect(legacy.Spec.Containers[0].Command).To(ContainElement("--requirepass"))

		// Nothing to change: no update at all.
		before := sts.ResourceVersion
		Expect(r().reconcileStatefulSet(ctx, valkey, false)).To(Succeed())
		Expect(k8sClient.Get(ctx, key, sts)).To(Succeed())
		Expect(sts.ResourceVersion).To(Equal(before), "the legacy template alone was a reason to update")

		// A scale changes the replicas and nothing else.
		valkey.Spec.Shards = 4
		Expect(r().reconcileStatefulSet(ctx, valkey, false)).To(Succeed())
		Expect(k8sClient.Get(ctx, key, sts)).To(Succeed())
		Expect(*sts.Spec.Replicas).To(Equal(resources.PodCount(valkey)))
		Expect(equality.Semantic.DeepEqual(sts.Spec.Template, *legacy)).To(BeTrue(),
			"the scale carried the new pod template: %v", sts.Spec.Template.Spec.Containers[0].Command)

		// A real template change moves it to auth.conf, behind the gate.
		valkey.Spec.Image = "valkey:next"
		Expect(r().reconcileStatefulSet(ctx, valkey, false)).To(Succeed())
		Expect(k8sClient.Get(ctx, key, sts)).To(Succeed())
		Expect(usesAuthConf(&sts.Spec.Template)).To(BeTrue())
		Expect(sts.Spec.Template.Spec.Containers[0].Command).NotTo(ContainElement("--requirepass"))
		Expect(sts.Spec.UpdateStrategy.RollingUpdate).NotTo(BeNil())
		Expect(*sts.Spec.UpdateStrategy.RollingUpdate.Partition).To(Equal(resources.PodCount(valkey)))
	})

	// The older operator wrote its children with Create and Update, as the
	// field manager "manager". Its fields must pass to the apply manager, or
	// a field the operator stops setting is never removed.
	It("removes a field an older operator set on a LoadBalancer Service", func() {
		valkey := create("vk-legacy-lb", hyperspikeiov1.ValkeySpec{Shards: 1,
			ExternalAccess: &hyperspikeiov1.ExternalAccess{Enabled: true, Type: resources.LoadBalancer,
				LoadBalancer: &hyperspikeiov1.LoadBalancerSettings{Annotations: map[string]string{"example.com/lb": "internal"}}}})
		upsert := func() error { return r().upsertExternalAccessLBSvc(ctx, valkey) }

		// Take the Service the operator wants, and write it again the way
		// the older operator did.
		Expect(upsert()).To(Succeed())
		svc := &corev1.Service{}
		key := types.NamespacedName{Name: "vk-legacy-lb-external-0", Namespace: "default"}
		Expect(k8sClient.Get(ctx, key, svc)).To(Succeed())
		Expect(k8sClient.Delete(ctx, svc)).To(Succeed())
		Eventually(func() error { return k8sClient.Get(ctx, key, &corev1.Service{}) }).ShouldNot(Succeed())
		legacy := &corev1.Service{
			ObjectMeta: metav1.ObjectMeta{Name: svc.Name, Namespace: svc.Namespace, Labels: svc.Labels,
				Annotations: svc.Annotations, OwnerReferences: svc.OwnerReferences},
			Spec: corev1.ServiceSpec{Type: svc.Spec.Type, Selector: svc.Spec.Selector, Ports: svc.Spec.Ports},
		}
		for i := range legacy.Spec.Ports {
			legacy.Spec.Ports[i].NodePort = 0
		}
		Expect(k8sClient.Create(ctx, legacy, client.FieldOwner("manager"))).To(Succeed())
		DeferCleanup(func() { Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, legacy))).To(Succeed()) })

		// Dropping the annotation from the spec drops it from the Service.
		valkey.Spec.ExternalAccess.LoadBalancer.Annotations = map[string]string{"example.com/other": "x"}
		Expect(upsert()).To(Succeed())
		Expect(k8sClient.Get(ctx, key, svc)).To(Succeed())
		Expect(svc.Annotations).NotTo(HaveKey("example.com/lb"))
		Expect(svc.Annotations).To(HaveKeyWithValue("example.com/other", "x"))
		for _, f := range svc.ManagedFields {
			Expect(f.Manager).NotTo(Equal("manager"), "the older operator's manager kept fields")
		}
	})

	// Before server-side apply the global LoadBalancer Services recorded
	// which annotations the spec set in an annotation of their own, and were
	// updated with the node ports they already had.
	It("takes over a global LoadBalancer Service with its node ports", func() {
		valkey := create("vk-legacy-global", hyperspikeiov1.ValkeySpec{Shards: 1})
		g := &globalContext{member: "east", spec: hyperspikeiov1.ValkeyGlobalSpec{
			Network:      hyperspikeiov1.GlobalNetworkLoadBalancer,
			LoadBalancer: &hyperspikeiov1.GlobalLoadBalancer{Annotations: map[string]string{"example.com/lb": "internal"}}}}
		svc := resources.GlobalLBService(valkey, 0, map[string]string{"example.com/gone": "x",
			"hyperspike.io/global-lb-annotations": "example.com/gone"})
		Expect(controllerutil.SetControllerReference(valkey, svc, k8sClient.Scheme())).To(Succeed())
		Expect(k8sClient.Create(ctx, svc, client.FieldOwner("manager"))).To(Succeed())
		DeferCleanup(func() { Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, svc))).To(Succeed()) })
		ports := svc.DeepCopy().Spec.Ports
		Expect(ports[0].NodePort).NotTo(BeZero())
		svc.Labels["touched"] = "x"
		Expect(k8sClient.Update(ctx, svc, client.FieldOwner("manager"))).To(Succeed())

		for range 2 {
			Expect(r().upsertGlobalLBServices(ctx, valkey, g)).To(Succeed())
			Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(svc), svc)).To(Succeed())
			Expect(svc.Spec.Ports).To(Equal(ports))
			Expect(svc.Annotations).To(Equal(map[string]string{"example.com/lb": "internal"}))
		}
	})
})
