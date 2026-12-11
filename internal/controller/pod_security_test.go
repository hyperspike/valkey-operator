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
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/tools/events"
	psapi "k8s.io/pod-security-admission/api"
	"k8s.io/pod-security-admission/policy"
	"sigs.k8s.io/controller-runtime/pkg/client"

	hyperspikeiov1 "hyperspike.io/valkey-operator/api/v1"
	globalcfg "hyperspike.io/valkey-operator/cfg"
	"hyperspike.io/valkey-operator/internal/resources"
)

// restrictedViolations evaluates a pod template against the Pod Security
// Standards "restricted" level, the same checks the PodSecurity admission
// controller runs (issue #260).
func restrictedViolations(tmpl *corev1.PodTemplateSpec) []string {
	evaluator, err := policy.NewEvaluator(policy.DefaultChecks(), nil)
	Expect(err).NotTo(HaveOccurred())
	lv := psapi.LevelVersion{Level: psapi.LevelRestricted, Version: psapi.LatestVersion()}
	var out []string
	for _, res := range evaluator.EvaluatePod(lv, &tmpl.ObjectMeta, &tmpl.Spec) {
		if !res.Allowed {
			out = append(out, fmt.Sprintf("%s (%s)", res.ForbiddenReason, res.ForbiddenDetail))
		}
	}
	return out
}

var _ = Describe("Pod Security Standards", func() {
	ctx := context.Background()

	newReconciler := func() *ValkeyReconciler {
		return &ValkeyReconciler{
			Client:       k8sClient,
			Scheme:       k8sClient.Scheme(),
			Recorder:     events.NewFakeRecorder(100),
			GlobalConfig: &globalcfg.Config{ValkeyImage: "valkey:test", SidecarImage: "sidecar:test", Nodes: 3},
		}
	}

	create := func(name string, spec hyperspikeiov1.ValkeySpec) *hyperspikeiov1.Valkey {
		nn := types.NamespacedName{Name: name, Namespace: "default"}
		Expect(k8sClient.Create(ctx, &hyperspikeiov1.Valkey{
			ObjectMeta: metav1.ObjectMeta{Name: nn.Name, Namespace: nn.Namespace},
			Spec:       spec,
		})).To(Succeed())
		DeferCleanup(func() {
			Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, &hyperspikeiov1.Valkey{
				ObjectMeta: metav1.ObjectMeta{Name: nn.Name, Namespace: nn.Namespace},
			}))).To(Succeed())
		})
		valkey := &hyperspikeiov1.Valkey{}
		Expect(k8sClient.Get(ctx, nn, valkey)).To(Succeed())
		return valkey
	}

	DescribeTable("the StatefulSet pods meet restricted",
		func(name string, spec hyperspikeiov1.ValkeySpec) {
			valkey := create(name, spec)
			r := newReconciler()
			Expect(r.validateValkeySpec(valkey)).To(Succeed())
			Expect(r.upsertStatefulSet(ctx, valkey)).To(Succeed())

			sts := &appsv1.StatefulSet{}
			Expect(k8sClient.Get(ctx, types.NamespacedName{Name: name, Namespace: "default"}, sts)).To(Succeed())
			Expect(restrictedViolations(&sts.Spec.Template)).To(BeEmpty())
		},
		Entry("defaults", "vk-psa-default", hyperspikeiov1.ValkeySpec{}),
		Entry("with the metrics exporter", "vk-psa-metrics", hyperspikeiov1.ValkeySpec{Prometheus: true}),
		Entry("with TLS", "vk-psa-tls", hyperspikeiov1.ValkeySpec{TLS: true}),
	)

	// The password path used to replace the container command wholesale and
	// drop the announce flag, so check the StatefulSet as built, not just
	// resources.Command.
	It("announces pod hostnames with password auth", func() {
		valkey := create("vk-announce-auth", hyperspikeiov1.ValkeySpec{ClusterPreferredEndpointType: "hostname"})
		r := newReconciler()
		Expect(r.validateValkeySpec(valkey)).To(Succeed())
		Expect(r.upsertStatefulSet(ctx, valkey)).To(Succeed())

		sts := &appsv1.StatefulSet{}
		Expect(k8sClient.Get(ctx, types.NamespacedName{Name: "vk-announce-auth", Namespace: "default"}, sts)).To(Succeed())
		cmd := sts.Spec.Template.Spec.Containers[0].Command
		Expect(cmd).To(ContainElements("--include", resources.AuthConfPath))
		Expect(sts.Spec.Template.Spec.Containers[0].VolumeMounts).To(ContainElement(
			corev1.VolumeMount{Name: resources.AuthConfVolumeName, MountPath: resources.AuthConfMountPath, ReadOnly: true}))
		Expect(cmd).To(ContainElements("--cluster-announce-hostname",
			"$(POD_NAME).vk-announce-auth-headless.default.svc.cluster.local"))
	})

	It("the proxy pods meet restricted", func() {
		valkey := create("vk-psa-proxy", hyperspikeiov1.ValkeySpec{
			ExternalAccess: &hyperspikeiov1.ExternalAccess{Enabled: true, Type: "Proxy"},
		})
		Expect(newReconciler().upsertExternalAccessProxyDeployment(ctx, valkey)).To(Succeed())

		deploy := &appsv1.Deployment{}
		Expect(k8sClient.Get(ctx, types.NamespacedName{Name: "vk-psa-proxy-proxy", Namespace: "default"}, deploy)).To(Succeed())
		Expect(restrictedViolations(&deploy.Spec.Template)).To(BeEmpty())
	})

	It("volumePermissions is the only thing that breaks restricted", func() {
		valkey := create("vk-psa-volperm", hyperspikeiov1.ValkeySpec{VolumePermissions: true})
		r := newReconciler()
		Expect(r.validateValkeySpec(valkey)).To(Succeed())
		Expect(r.upsertStatefulSet(ctx, valkey)).To(Succeed())

		sts := &appsv1.StatefulSet{}
		Expect(k8sClient.Get(ctx, types.NamespacedName{Name: "vk-psa-volperm", Namespace: "default"}, sts)).To(Succeed())
		sts.Spec.Template.Spec.InitContainers = nil
		Expect(restrictedViolations(&sts.Spec.Template)).To(BeEmpty())
	})
})
