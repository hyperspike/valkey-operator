//go:build integration
// +build integration

package controller

import (
	"context"
	"os"
	"path/filepath"
	"strings"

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
	"sigs.k8s.io/yaml"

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
		// What the older operator wrote, as it wrote it: with Create, and
		// with a label the Valkey has since lost.
		sts, err := r().desiredStatefulSet(ctx, valkey)
		Expect(err).NotTo(HaveOccurred())
		Expect(usesAuthConf(&sts.Spec.Template)).To(BeTrue())
		sts.Spec.Template = *legacyAuthTemplate(valkey, &sts.Spec.Template)
		sts.Labels["gone"], sts.Spec.Template.Labels["gone"] = "x", "x"
		Expect(k8sClient.Create(ctx, sts, client.FieldOwner("manager"))).To(Succeed())
		key := client.ObjectKeyFromObject(sts)
		legacy := sts.Spec.Template.DeepCopy()
		Expect(legacy.Spec.Containers[0].Command).To(ContainElement("--requirepass"))

		// Taking it over changes no spec, so nothing restarts, and the
		// second time it changes nothing at all.
		before := sts.Generation
		Expect(r().reconcileStatefulSet(ctx, valkey, false)).To(Succeed())
		Expect(k8sClient.Get(ctx, key, sts)).To(Succeed())
		Expect(sts.Generation).To(Equal(before), "the legacy template alone was a reason to update")
		Expect(sts.Labels).NotTo(HaveKey("gone"), "the old operator's fields were not taken over")
		version := sts.ResourceVersion
		Expect(r().reconcileStatefulSet(ctx, valkey, false)).To(Succeed())
		Expect(k8sClient.Get(ctx, key, sts)).To(Succeed())
		Expect(sts.ResourceVersion).To(Equal(version))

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
		Expect(sts.Spec.Template.Labels).NotTo(HaveKey("gone"), "labels follow with the rollout")
		Expect(sts.Spec.UpdateStrategy.RollingUpdate).NotTo(BeNil())
		Expect(*sts.Spec.UpdateStrategy.RollingUpdate.Partition).To(Equal(resources.PodCount(valkey)))
	})

	// testdata/v0.3.1 holds Valkeys and the StatefulSets that release wrote
	// for them. None of their pods may restart because the operator was
	// upgraded. A release that means to change the pod template has to say so
	// in its release notes, and here.
	Describe("in v0.3.1", func() {
		files, err := filepath.Glob(filepath.Join("testdata", "v0.3.1", "*.yaml"))
		Expect(err).NotTo(HaveOccurred())
		Expect(files).NotTo(BeEmpty())
		for _, file := range files {
			It("keeps the pods of "+filepath.Base(file), func() {
				data, err := os.ReadFile(file)
				Expect(err).NotTo(HaveOccurred())
				docs := strings.SplitN(string(data), "\n---\n", 2)
				valkey, sts := &hyperspikeiov1.Valkey{}, &appsv1.StatefulSet{}
				Expect(yaml.UnmarshalStrict([]byte(docs[0]), valkey)).To(Succeed())
				Expect(yaml.UnmarshalStrict([]byte(docs[1]), sts)).To(Succeed())
				Expect(k8sClient.Create(ctx, valkey)).To(Succeed())
				Expect(controllerutil.SetControllerReference(valkey, sts, k8sClient.Scheme())).To(Succeed())
				Expect(k8sClient.Create(ctx, sts, client.FieldOwner("manager"))).To(Succeed())
				DeferCleanup(func() {
					Expect(k8sClient.Delete(ctx, valkey)).To(Succeed())
					Expect(k8sClient.Delete(ctx, sts)).To(Succeed())
				})
				old := sts.DeepCopy()
				for range 3 {
					Expect(r().reconcileStatefulSet(ctx, valkey, false)).To(Succeed())
				}
				Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(sts), sts)).To(Succeed())
				changed, err := changedFields(&old.Spec, &sts.Spec)
				Expect(err).NotTo(HaveOccurred())
				Expect(changed).To(BeEmpty())
				Expect(sts.Generation).To(Equal(old.Generation))
			})
		}
	})

	// v0.3.1 hashed extraConfig whole. Its pods keep that hash until
	// extraConfig changes in more than the value of a live directive.
	It("applies a live setting to v0.3.1's pods without restarting them", func() {
		data, err := os.ReadFile(filepath.Join("testdata", "v0.3.1", "extras.yaml"))
		Expect(err).NotTo(HaveOccurred())
		// Under another name, apart from the spec that keeps those pods.
		docs := strings.SplitN(strings.ReplaceAll(string(data), "up-extras", "up-live-extras"), "\n---\n", 2)
		valkey, sts := &hyperspikeiov1.Valkey{}, &appsv1.StatefulSet{}
		Expect(yaml.UnmarshalStrict([]byte(docs[0]), valkey)).To(Succeed())
		Expect(yaml.UnmarshalStrict([]byte(docs[1]), sts)).To(Succeed())
		Expect(valkey.Name).To(Equal("up-live-extras"))
		Expect(valkey.Spec.ExtraConfig).To(Equal("maxmemory 100mb"))
		Expect(k8sClient.Create(ctx, valkey)).To(Succeed())
		Expect(controllerutil.SetControllerReference(valkey, sts, k8sClient.Scheme())).To(Succeed())
		Expect(k8sClient.Create(ctx, sts, client.FieldOwner("manager"))).To(Succeed())
		DeferCleanup(func() {
			Expect(k8sClient.Delete(ctx, valkey)).To(Succeed())
			Expect(k8sClient.Delete(ctx, sts)).To(Succeed())
		})
		key := client.ObjectKeyFromObject(sts)
		Expect(r().reconcileStatefulSet(ctx, valkey, false)).To(Succeed())
		Expect(k8sClient.Get(ctx, key, sts)).To(Succeed())
		Expect(sts.Annotations).To(HaveKeyWithValue(resources.UserConfigShapeAnnotation, resources.UserConfigShape(valkey)))
		template := sts.Spec.Template.DeepCopy()

		valkey.Spec.ExtraConfig = "maxmemory 200mb"
		Expect(r().reconcileStatefulSet(ctx, valkey, false)).To(Succeed())
		Expect(k8sClient.Get(ctx, key, sts)).To(Succeed())
		Expect(equality.Semantic.DeepEqual(sts.Spec.Template, *template)).To(BeTrue(), "a live value changed the pod template")

		valkey.Spec.ExtraConfig = "maxmemory 200mb\nio-threads 4"
		Expect(r().reconcileStatefulSet(ctx, valkey, false)).To(Succeed())
		Expect(k8sClient.Get(ctx, key, sts)).To(Succeed())
		Expect(sts.Spec.Template.Annotations[resources.UserConfigHashAnnotation]).NotTo(
			Equal(template.Annotations[resources.UserConfigHashAnnotation]), "a directive that needs a restart didn't roll")
	})

	// Create and Update took a pull secret listed twice; apply refuses it.
	It("takes over a StatefulSet that lists a pull secret twice", func() {
		twice := []corev1.LocalObjectReference{{Name: "a"}, {Name: "b"}, {Name: "a"}}
		valkey := create("vk-pull-twice", hyperspikeiov1.ValkeySpec{Shards: 3, ImagePullSecrets: twice})
		sts, err := r().desiredStatefulSet(ctx, valkey)
		Expect(err).NotTo(HaveOccurred())
		sts.Spec.Template.Spec.ImagePullSecrets = twice
		Expect(k8sClient.Create(ctx, sts, client.FieldOwner("manager"))).To(Succeed())
		for range 2 {
			Expect(r().reconcileStatefulSet(ctx, valkey, false)).To(Succeed())
		}
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(sts), sts)).To(Succeed())
		Expect(sts.Spec.Template.Spec.ImagePullSecrets).To(Equal([]corev1.LocalObjectReference{{Name: "a"}, {Name: "b"}}))
		Expect(*sts.Spec.UpdateStrategy.RollingUpdate.Partition).To(Equal(int32(3)), "the template change is held")
	})

	// Every write of the StatefulSet that changes the pod template raises the
	// partition with it, and lowering the partition is never undone by the
	// next apply.
	It("never applies a pod template without the partition that holds it", func() {
		valkey := create("vk-sts-partition", hyperspikeiov1.ValkeySpec{Shards: 3})
		rec := r()
		upsert := func() *appsv1.StatefulSet {
			GinkgoHelper()
			Expect(rec.reconcileStatefulSet(ctx, valkey, false)).To(Succeed())
			sts := &appsv1.StatefulSet{}
			Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(valkey), sts)).To(Succeed())
			return sts
		}
		partition := func(sts *appsv1.StatefulSet) int32 { return *sts.Spec.UpdateStrategy.RollingUpdate.Partition }
		Expect(partition(upsert())).To(BeZero())

		w, err := client.NewWithWatch(cfg, client.Options{Scheme: k8sClient.Scheme()})
		Expect(err).NotTo(HaveOccurred())
		watch, err := w.Watch(ctx, &appsv1.StatefulSetList{}, client.InNamespace("default"),
			client.MatchingFields{"metadata.name": valkey.Name})
		Expect(err).NotTo(HaveOccurred())
		defer watch.Stop()

		valkey.Spec.Image = "valkey:next"
		sts := upsert()
		Expect(partition(sts)).To(Equal(int32(3)))
		Expect(sts.Spec.Template.Spec.Containers[0].Image).To(Equal("valkey:next"))

		// The rollout steps on; scaling or an unrelated pass keeps its place.
		Expect(rec.setPartition(ctx, sts, 2)).To(Succeed())
		Expect(partition(upsert())).To(Equal(int32(2)))
		valkey.Spec.Shards = 4
		sts = upsert()
		Expect(partition(sts)).To(Equal(int32(2)))
		Expect(*sts.Spec.Replicas).To(Equal(int32(4)))
		// Another change starts over.
		valkey.Spec.NodeSelector = map[string]string{"pool": "db"}
		last := upsert()
		Expect(partition(last)).To(Equal(int32(4)))

		image, selector := "valkey:test", ""
		for {
			var ev = <-watch.ResultChan()
			got := ev.Object.(*appsv1.StatefulSet)
			nowImage, nowSelector := got.Spec.Template.Spec.Containers[0].Image, got.Spec.Template.Spec.NodeSelector["pool"]
			if nowImage != image || nowSelector != selector {
				Expect(partition(got)).To(Equal(*got.Spec.Replicas), "a template change at partition %d", partition(got))
			}
			image, selector = nowImage, nowSelector
			if got.ResourceVersion == last.ResourceVersion {
				break
			}
		}

		// Once the gate is off, so is any partition the rollout left.
		valkey.Spec.Standalone = true
		Expect(partition(upsert())).To(BeZero())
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
