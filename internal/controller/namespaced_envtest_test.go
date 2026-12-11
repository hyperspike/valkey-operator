//go:build integration
// +build integration

package controller

import (
	"context"
	"os"
	"path/filepath"
	"time"

	certv1 "github.com/cert-manager/cert-manager/pkg/apis/certmanager/v1"
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	monitoringv1 "github.com/prometheus-operator/prometheus-operator/pkg/apis/monitoring/v1"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"k8s.io/utils/ptr"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/config"
	"sigs.k8s.io/controller-runtime/pkg/envtest"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"
	"sigs.k8s.io/yaml"

	hyperv1 "hyperspike.io/valkey-operator/api/v1"
	globalcfg "hyperspike.io/valkey-operator/cfg"
)

// The audit's item 3.8: the whole operator runs as a user that has nothing
// but the shipped Role, in two namespaces. A watch or a read it isn't allowed
// keeps its caches from syncing or fails the reconcile.
var _ = Describe("A namespace-scoped operator", func() {
	It("works with a Role in each namespace, and leaves the others alone", func() {
		ctx, cancel := context.WithCancel(context.Background())
		DeferCleanup(cancel)

		data, err := os.ReadFile(filepath.Join("..", "..", "config", "namespaced", "rbac", "role.yaml"))
		Expect(err).NotTo(HaveOccurred())
		shipped := &rbacv1.Role{}
		Expect(yaml.UnmarshalStrict(data, shipped)).To(Succeed())

		user, err := testEnv.AddUser(envtest.User{Name: "namespaced-operator"}, nil)
		Expect(err).NotTo(HaveOccurred())
		watched := []string{"tenant-a", "tenant-b"}
		for _, ns := range append([]string{"tenant-other"}, watched...) {
			Expect(k8sClient.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: ns}})).To(Succeed())
		}
		for _, ns := range watched {
			om := metav1.ObjectMeta{Name: "operator", Namespace: ns}
			Expect(k8sClient.Create(ctx, &rbacv1.Role{ObjectMeta: om, Rules: shipped.Rules})).To(Succeed())
			Expect(k8sClient.Create(ctx, &rbacv1.RoleBinding{ObjectMeta: om,
				RoleRef:  rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "Role", Name: om.Name},
				Subjects: []rbacv1.Subject{{APIGroup: rbacv1.GroupName, Kind: "User", Name: "namespaced-operator"}}})).To(Succeed())
		}

		// As main sets it up.
		scheme := runtime.NewScheme()
		for _, add := range []func(*runtime.Scheme) error{clientgoscheme.AddToScheme, hyperv1.AddToScheme,
			monitoringv1.AddToScheme, certv1.AddToScheme} {
			Expect(add(scheme)).To(Succeed())
		}
		mgr, err := ctrl.NewManager(user.Config(), ctrl.Options{
			Scheme:     scheme,
			Metrics:    metricsserver.Options{BindAddress: "0"},
			Client:     client.Options{Cache: &client.CacheOptions{DisableFor: UncachedObjects()}},
			Cache:      cache.Options{ByObject: CacheByObject(), DefaultNamespaces: CacheNamespaces(watched)},
			Controller: config.Controller{SkipNameValidation: ptr.To(true)},
		})
		Expect(err).NotTo(HaveOccurred())
		Expect((&ValkeyReconciler{
			Client: mgr.GetClient(), Scheme: mgr.GetScheme(), APIReader: mgr.GetAPIReader(),
			Recorder: mgr.GetEventRecorder("valkey-controller"),
			GlobalConfig: &globalcfg.Config{ValkeyImage: "valkey:test", SidecarImage: "sidecar:test", Nodes: 3,
				MaxConcurrentUpgrades: 1, OperatorVersion: "v1", WatchNamespaces: watched},
		}).SetupWithManager(mgr)).To(Succeed())
		Expect((&ValkeyStreamGroupReconciler{
			Client: mgr.GetClient(), Scheme: mgr.GetScheme(), APIReader: mgr.GetAPIReader(),
			Recorder: mgr.GetEventRecorder("valkeystreamgroup-controller"),
		}).SetupWithManager(mgr)).To(Succeed())
		stopped := make(chan struct{})
		go func() {
			defer GinkgoRecover()
			defer close(stopped)
			Expect(mgr.Start(ctx)).To(Succeed())
		}()
		DeferCleanup(func() { cancel(); <-stopped })
		sync, done := context.WithTimeout(ctx, 20*time.Second)
		defer done()
		Expect(mgr.GetCache().WaitForCacheSync(sync)).To(BeTrue(), "a watch the Role doesn't allow")

		valkey := func(ns string) *hyperv1.Valkey {
			v := &hyperv1.Valkey{ObjectMeta: metav1.ObjectMeta{Name: "vk", Namespace: ns}, Spec: hyperv1.ValkeySpec{Shards: 3,
				NetworkPolicy: &hyperv1.NetworkPolicySpec{Enabled: true}}}
			Expect(k8sClient.Create(ctx, v)).To(Succeed())
			DeferCleanup(func() {
				Expect(client.IgnoreNotFound(k8sClient.Delete(context.Background(), v))).To(Succeed())
			})
			return v
		}
		for _, ns := range append([]string{"tenant-other"}, watched...) {
			valkey(ns)
		}
		for _, ns := range watched {
			key := client.ObjectKey{Namespace: ns, Name: "vk"}
			Eventually(func(g Gomega) {
				v := &hyperv1.Valkey{}
				g.Expect(k8sClient.Get(ctx, key, v)).To(Succeed())
				for _, c := range v.Status.Conditions {
					if c.Type == hyperv1.ValkeyConditionDegraded {
						g.Expect(c.Status).To(Equal(metav1.ConditionFalse), c.Message)
					}
				}
				g.Expect(k8sClient.Get(ctx, key, &appsv1.StatefulSet{})).To(Succeed())
			}, 20*time.Second, 200*time.Millisecond).Should(Succeed())

			// The watch on its children works too.
			svc := &corev1.Service{ObjectMeta: metav1.ObjectMeta{Name: "vk", Namespace: ns}}
			Expect(k8sClient.Delete(ctx, svc)).To(Succeed())
			Eventually(func() error { return k8sClient.Get(ctx, key, &corev1.Service{}) }, 4*time.Second, 100*time.Millisecond).Should(Succeed())
		}
		other := &hyperv1.Valkey{}
		Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: "tenant-other", Name: "vk"}, other)).To(Succeed())
		Expect(other.Status.Conditions).To(BeEmpty())
	})
})
