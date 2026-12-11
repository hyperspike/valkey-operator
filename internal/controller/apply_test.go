//go:build integration
// +build integration

package controller

import (
	"context"

	certv1 "github.com/cert-manager/cert-manager/pkg/apis/certmanager/v1"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	policyv1 "k8s.io/api/policy/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/tools/events"
	"sigs.k8s.io/controller-runtime/pkg/client"

	hyperspikeiov1 "hyperspike.io/valkey-operator/api/v1"
	globalcfg "hyperspike.io/valkey-operator/cfg"
	"hyperspike.io/valkey-operator/internal/resources"
)

// The children are watched, so an upsert that strips what another controller
// added to one starts a loop: that controller puts it back, the watch fires,
// the upsert strips it again. Each upsert must leave foreign fields alone and
// write nothing when its own already match.
var _ = Describe("Upserting watched children", func() {
	ctx := context.Background()

	r := func() *ValkeyReconciler {
		return &ValkeyReconciler{
			Client:       k8sClient,
			Scheme:       k8sClient.Scheme(),
			Recorder:     events.NewFakeRecorder(100),
			GlobalConfig: &globalcfg.Config{ValkeyImage: "valkey:test", SidecarImage: "sidecar:test", Nodes: 3},
		}
	}

	create := func(name string, ea *hyperspikeiov1.ExternalAccess) *hyperspikeiov1.Valkey {
		valkey := &hyperspikeiov1.Valkey{
			ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "default"},
			Spec:       hyperspikeiov1.ValkeySpec{Shards: 1, ExternalAccess: ea},
		}
		Expect(k8sClient.Create(ctx, valkey)).To(Succeed())
		DeferCleanup(func() {
			Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, valkey))).To(Succeed())
		})
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(valkey), valkey)).To(Succeed())
		return valkey
	}

	var foreignAs func(obj client.Object, upsert func() error, opts ...client.UpdateOption)

	// foreign adds what another controller would, then runs the upsert again
	// and checks it kept that and wrote nothing.
	foreign := func(obj client.Object, upsert func() error) {
		foreignAs(obj, upsert)
	}
	foreignAs = func(obj client.Object, upsert func() error, opts ...client.UpdateOption) {
		key := client.ObjectKeyFromObject(obj)
		Expect(k8sClient.Get(ctx, key, obj)).To(Succeed())
		ann := obj.GetAnnotations()
		if ann == nil {
			ann = map[string]string{}
		}
		ann["example.com/someone-else"] = "set"
		obj.SetAnnotations(ann)
		obj.SetFinalizers(append(obj.GetFinalizers(), "example.com/cleanup"))
		Expect(k8sClient.Update(ctx, obj, opts...)).To(Succeed())
		DeferCleanup(func() {
			if err := k8sClient.Get(ctx, key, obj); err == nil {
				obj.SetFinalizers(nil)
				Expect(k8sClient.Update(ctx, obj)).To(Succeed())
			}
		})
		Expect(k8sClient.Get(ctx, key, obj)).To(Succeed())
		before := obj.GetResourceVersion()

		Expect(upsert()).To(Succeed())

		Expect(k8sClient.Get(ctx, key, obj)).To(Succeed())
		Expect(obj.GetAnnotations()).To(HaveKeyWithValue("example.com/someone-else", "set"))
		Expect(obj.GetFinalizers()).To(ContainElement("example.com/cleanup"))
		Expect(obj.GetResourceVersion()).To(Equal(before), "a second upsert with nothing to change wrote")
	}

	It("the proxy Deployment", func() {
		valkey := create("vk-apply-proxy", &hyperspikeiov1.ExternalAccess{Enabled: true, Type: "Proxy"})
		upsert := func() error { return r().upsertExternalAccessProxyDeployment(ctx, valkey) }
		Expect(upsert()).To(Succeed())
		foreign(&appsv1.Deployment{ObjectMeta: metav1.ObjectMeta{Name: "vk-apply-proxy-proxy", Namespace: "default"}}, upsert)
	})

	It("the proxy Service", func() {
		valkey := create("vk-apply-proxysvc", &hyperspikeiov1.ExternalAccess{Enabled: true, Type: "Proxy",
			Proxy: &hyperspikeiov1.ProxySettings{Annotations: map[string]string{"example.com/lb": "internal"}}})
		upsert := func() error { return r().upsertExternalAccessProxySvc(ctx, valkey) }
		Expect(upsert()).To(Succeed())
		svc := &corev1.Service{ObjectMeta: metav1.ObjectMeta{Name: "vk-apply-proxysvc-proxy", Namespace: "default"}}
		foreign(svc, upsert)
		Expect(svc.Annotations).To(HaveKeyWithValue("example.com/lb", "internal"))
	})

	It("the LoadBalancer Services", func() {
		valkey := create("vk-apply-lb", &hyperspikeiov1.ExternalAccess{Enabled: true, Type: resources.LoadBalancer,
			LoadBalancer: &hyperspikeiov1.LoadBalancerSettings{Annotations: map[string]string{"example.com/lb": "internal"}}})
		upsert := func() error { return r().upsertExternalAccessLBSvc(ctx, valkey) }
		Expect(upsert()).To(Succeed())
		svc := &corev1.Service{}
		Expect(k8sClient.Get(ctx, types.NamespacedName{Name: "vk-apply-lb-external-0", Namespace: "default"}, svc)).To(Succeed())
		Expect(svc.Spec.Ports[0].NodePort).NotTo(BeZero())
		nodePort := svc.Spec.Ports[0].NodePort
		foreign(svc, upsert)
		Expect(svc.Annotations).To(HaveKeyWithValue("example.com/lb", "internal"))
		Expect(svc.Spec.Ports[0].NodePort).To(Equal(nodePort))

		// Dropping an annotation from the spec drops it from the Service.
		valkey.Spec.ExternalAccess.LoadBalancer.Annotations = map[string]string{"example.com/other": "x"}
		Expect(upsert()).To(Succeed())
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(svc), svc)).To(Succeed())
		Expect(svc.Annotations).NotTo(HaveKey("example.com/lb"))
		Expect(svc.Annotations).To(HaveKeyWithValue("example.com/other", "x"))
		Expect(svc.Annotations).To(HaveKeyWithValue("example.com/someone-else", "set"))
	})

	It("the Service", func() {
		valkey := create("vk-apply-svc", nil)
		upsert := func() error { return r().upsertService(ctx, valkey) }
		Expect(upsert()).To(Succeed())
		foreign(&corev1.Service{ObjectMeta: metav1.ObjectMeta{Name: "vk-apply-svc", Namespace: "default"}}, upsert)
	})

	It("the headless Service", func() {
		valkey := create("vk-apply-headless", nil)
		upsert := func() error { return r().upsertServiceHeadless(ctx, valkey) }
		Expect(upsert()).To(Succeed())
		foreign(&corev1.Service{ObjectMeta: metav1.ObjectMeta{Name: "vk-apply-headless-headless", Namespace: "default"}}, upsert)
	})

	It("the metrics Service", func() {
		valkey := create("vk-apply-metrics", nil)
		upsert := func() error { return r().upsertMetricsService(ctx, valkey) }
		Expect(upsert()).To(Succeed())
		foreign(&corev1.Service{ObjectMeta: metav1.ObjectMeta{Name: "vk-apply-metrics-metrics", Namespace: "default"}}, upsert)
	})

	It("the ConfigMap", func() {
		valkey := create("vk-apply-cm", nil)
		valkey.Spec.Image = "valkey:test"
		upsert := func() error { return r().upsertConfigMap(ctx, valkey) }
		Expect(upsert()).To(Succeed())
		cm := &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: "vk-apply-cm", Namespace: "default"}}
		foreign(cm, upsert)
		Expect(cm.Data).To(HaveKey("valkey.conf"))
	})

	It("the proxy Secret", func() {
		valkey := create("vk-apply-proxysecret", &hyperspikeiov1.ExternalAccess{Enabled: true, Type: "Proxy"})
		valkey.Spec.AnonymousAuth = true // no password Secret to read
		upsert := func() error { return r().upsertExternalAccessProxySecret(ctx, valkey) }
		Expect(upsert()).To(Succeed())
		secret := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "vk-apply-proxysecret-proxy", Namespace: "default"}}
		foreign(secret, upsert)
		Expect(secret.Data).To(HaveKey("envoy.yaml"))
	})

	It("the ServiceAccount", func() {
		valkey := create("vk-apply-sa", nil)
		upsert := func() error { return r().upsertServiceAccount(ctx, valkey) }
		Expect(upsert()).To(Succeed())
		foreign(&corev1.ServiceAccount{ObjectMeta: metav1.ObjectMeta{Name: "vk-apply-sa", Namespace: "default"}}, upsert)
	})

	It("the PodDisruptionBudget", func() {
		valkey := create("vk-apply-pdb", nil)
		upsert := func() error { return r().upsertPodDisruptionBudget(ctx, valkey) }
		Expect(upsert()).To(Succeed())
		foreign(&policyv1.PodDisruptionBudget{ObjectMeta: metav1.ObjectMeta{Name: "vk-apply-pdb", Namespace: "default"}}, upsert)
	})

	It("the Certificate", func() {
		valkey := create("vk-apply-cert", nil)
		valkey.Spec.IssuerRef = &hyperspikeiov1.IssuerRef{Name: "ca", Kind: "ClusterIssuer"}
		upsert := func() error { return r().upsertCertificate(ctx, valkey) }
		Expect(upsert()).To(Succeed())
		cert := &certv1.Certificate{ObjectMeta: metav1.ObjectMeta{Name: "vk-apply-cert", Namespace: "default"}}
		foreign(cert, upsert)

		// A field the spec no longer sets is removed.
		valkey.Spec.IssuerRef.Kind = ""
		Expect(upsert()).To(Succeed())
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(cert), cert)).To(Succeed())
		Expect(cert.Spec.IssuerRef.Name).To(Equal("ca"))
		Expect(cert.Spec.IssuerRef.Kind).NotTo(Equal("ClusterIssuer"))
	})

	// The end of a rotation drops the old password and keeps the revision.
	It("the auth.conf Secret", func() {
		valkey := create("vk-apply-auth", nil)
		st := authConfState{password: "new", previous: "old", revision: "r1"}
		upsert := func() error { return r().upsertAuthConf(ctx, valkey, st) }
		Expect(upsert()).To(Succeed())
		secret := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: resources.AuthConfSecretName(valkey), Namespace: "default"}}
		foreign(secret, upsert)
		Expect(secret.Data).To(HaveKeyWithValue(resources.AuthConfPreviousKey, []byte("old")))

		st.previous = ""
		Expect(upsert()).To(Succeed())
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(secret), secret)).To(Succeed())
		Expect(secret.Data).NotTo(HaveKey(resources.AuthConfPreviousKey))
		Expect(secret.Annotations).To(HaveKeyWithValue(resources.PasswordRevisionAnnotation, "r1"))
	})

	// "manager" is also the name every kubebuilder controller writes as.
	// Once the operator has applied an object, what such a controller adds
	// to it is not the old operator's, and must not be taken over and
	// removed.
	It("another controller named manager", func() {
		valkey := create("vk-apply-othermgr", nil)
		upsert := func() error { return r().upsertServiceHeadless(ctx, valkey) }
		Expect(upsert()).To(Succeed())
		foreignAs(&corev1.Service{ObjectMeta: metav1.ObjectMeta{Name: "vk-apply-othermgr-headless", Namespace: "default"}},
			upsert, client.FieldOwner("manager"))
	})
})
