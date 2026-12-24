//go:build integration
// +build integration

/*
Copyright 2024.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package controller

import (
	"context"
	"encoding/json"
	"strconv"
	"strings"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	"k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/api/resource"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/discovery"
	"k8s.io/client-go/tools/events"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	hyperspikeiov1 "hyperspike.io/valkey-operator/api/v1"
	globalcfg "hyperspike.io/valkey-operator/cfg"
	"hyperspike.io/valkey-operator/internal/resources"
)

var _ = Describe("Valkey Controller", func() {
	Context("When reconciling a resource", func() {
		const resourceName = "test-resource"

		ctx := context.Background()

		typeNamespacedName := types.NamespacedName{
			Name:      resourceName,
			Namespace: "default",
		}
		valkey := &hyperspikeiov1.Valkey{}

		BeforeEach(func() {
			By("creating the custom resource for the Kind Valkey")
			err := k8sClient.Get(ctx, typeNamespacedName, valkey)
			if err != nil && errors.IsNotFound(err) {
				resource := &hyperspikeiov1.Valkey{
					ObjectMeta: metav1.ObjectMeta{
						Name:      resourceName,
						Namespace: "default",
					},
				}
				Expect(k8sClient.Create(ctx, resource)).To(Succeed())
			}
		})

		AfterEach(func() {
			resource := &hyperspikeiov1.Valkey{}
			err := k8sClient.Get(ctx, typeNamespacedName, resource)
			Expect(err).NotTo(HaveOccurred())

			By("Cleanup the specific resource instance Valkey")
			Expect(k8sClient.Delete(ctx, resource)).To(Succeed())
		})
		It("should successfully reconcile the resource", func() {
			By("Reconciling the created resource")
			controllerReconciler := &ValkeyReconciler{
				Client:       k8sClient,
				Scheme:       k8sClient.Scheme(),
				Recorder:     events.NewFakeRecorder(100),
				GlobalConfig: &globalcfg.Config{ValkeyImage: "valkey:test", SidecarImage: "sidecar:test", Nodes: 3},
			}

			_, err := controllerReconciler.Reconcile(ctx, reconcile.Request{
				NamespacedName: typeNamespacedName,
			})
			Expect(err).NotTo(HaveOccurred())

			sts := &appsv1.StatefulSet{}
			Expect(k8sClient.Get(ctx, typeNamespacedName, sts)).To(Succeed())
			Expect(sts.Spec.VolumeClaimTemplates).To(HaveLen(1))
			Expect(sts.Spec.Template.Spec.Containers).NotTo(BeEmpty())
			Expect(sts.Spec.Template.Spec.Containers[0].Image).To(Equal("valkey:test"))
		})
	})

	Context("When upserting the StatefulSet repeatedly", func() {
		ctx := context.Background()

		newReconciler := func() *ValkeyReconciler {
			return &ValkeyReconciler{
				Client:       k8sClient,
				Scheme:       k8sClient.Scheme(),
				Recorder:     events.NewFakeRecorder(100),
				GlobalConfig: &globalcfg.Config{ValkeyImage: "valkey:test", SidecarImage: "sidecar:test", Nodes: 3},
			}
		}

		DescribeTable("should be idempotent",
			func(name string, storage *corev1.PersistentVolumeClaim) {
				nn := types.NamespacedName{Name: name, Namespace: "default"}
				Expect(k8sClient.Create(ctx, &hyperspikeiov1.Valkey{
					ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "default"},
					Spec:       hyperspikeiov1.ValkeySpec{Storage: storage},
				})).To(Succeed())
				DeferCleanup(func() {
					Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, &hyperspikeiov1.Valkey{
						ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "default"},
					}))).To(Succeed())
				})

				r := newReconciler()
				for i := 0; i < 2; i++ {
					valkey := &hyperspikeiov1.Valkey{}
					Expect(k8sClient.Get(ctx, nn, valkey)).To(Succeed())
					Expect(r.validateValkeySpec(valkey)).To(Succeed())
					Expect(r.upsertStatefulSet(ctx, valkey)).To(Succeed(), "upsert pass %d", i+1)
				}
			},
			Entry("without spec.storage", "vk-no-storage", nil),
			Entry("with spec.storage lacking resources", "vk-storage", &corev1.PersistentVolumeClaim{
				Spec: corev1.PersistentVolumeClaimSpec{},
			}),
		)

		// relabelAndUpsert changes the CR's labels and upserts again, which must
		// succeed: selectors and claim templates are immutable.
		relabelAndUpsert := func(r *ValkeyReconciler, nn types.NamespacedName, newLabels map[string]string) {
			valkey := &hyperspikeiov1.Valkey{}
			Expect(k8sClient.Get(ctx, nn, valkey)).To(Succeed())
			valkey.Labels = newLabels
			Expect(k8sClient.Update(ctx, valkey)).To(Succeed())
			Expect(k8sClient.Get(ctx, nn, valkey)).To(Succeed())
			Expect(r.validateValkeySpec(valkey)).To(Succeed())
			Expect(r.upsertStatefulSet(ctx, valkey)).To(Succeed())
			// Force an actual StatefulSet update (image change) on top of the relabel.
			valkey.Spec.Image = "valkey:test-2"
			Expect(r.upsertStatefulSet(ctx, valkey)).To(Succeed())
		}

		It("tolerates CR label changes", func() {
			nn := types.NamespacedName{Name: "vk-relabel", Namespace: "default"}
			Expect(k8sClient.Create(ctx, &hyperspikeiov1.Valkey{
				ObjectMeta: metav1.ObjectMeta{Name: nn.Name, Namespace: nn.Namespace, Labels: map[string]string{"team": "a"}},
			})).To(Succeed())
			DeferCleanup(func() {
				Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, &hyperspikeiov1.Valkey{
					ObjectMeta: metav1.ObjectMeta{Name: nn.Name, Namespace: nn.Namespace},
				}))).To(Succeed())
			})
			r := newReconciler()
			valkey := &hyperspikeiov1.Valkey{}
			Expect(k8sClient.Get(ctx, nn, valkey)).To(Succeed())
			Expect(r.validateValkeySpec(valkey)).To(Succeed())
			Expect(r.upsertStatefulSet(ctx, valkey)).To(Succeed())

			sts := &appsv1.StatefulSet{}
			Expect(k8sClient.Get(ctx, nn, sts)).To(Succeed())
			Expect(sts.Spec.Selector.MatchLabels).To(Equal(resources.SelectorLabels(valkey)))
			Expect(sts.Spec.Template.Labels).To(HaveKeyWithValue("team", "a"))

			relabelAndUpsert(r, nn, map[string]string{"team": "b", "tier": "cache"})
			Expect(k8sClient.Get(ctx, nn, sts)).To(Succeed())
			Expect(sts.Spec.Template.Labels).To(HaveKeyWithValue("team", "b"))
			Expect(sts.Spec.Template.Spec.Containers[0].Image).To(Equal("valkey:test-2"))
		})

		createValkey := func(name string, spec hyperspikeiov1.ValkeySpec) types.NamespacedName {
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
			return nn
		}

		It("applies container resource changes", func() {
			nn := createValkey("vk-resources", hyperspikeiov1.ValkeySpec{
				Resources: &corev1.ResourceRequirements{
					Limits: corev1.ResourceList{corev1.ResourceCPU: resource.MustParse("200m")},
				},
			})
			r := newReconciler()
			valkey := &hyperspikeiov1.Valkey{}
			Expect(k8sClient.Get(ctx, nn, valkey)).To(Succeed())
			Expect(r.validateValkeySpec(valkey)).To(Succeed())
			Expect(r.upsertStatefulSet(ctx, valkey)).To(Succeed())

			valkey.Spec.Resources.Limits[corev1.ResourceCPU] = resource.MustParse("400m")
			Expect(r.upsertStatefulSet(ctx, valkey)).To(Succeed())

			sts := &appsv1.StatefulSet{}
			Expect(k8sClient.Get(ctx, nn, sts)).To(Succeed())
			cpu := sts.Spec.Template.Spec.Containers[0].Resources.Limits[corev1.ResourceCPU]
			Expect(cpu.String()).To(Equal("400m"))
		})

		It("keeps reconciling when spec.storage no longer matches the claim template", func() {
			nn := createValkey("vk-storage-change", hyperspikeiov1.ValkeySpec{})
			r := newReconciler()
			valkey := &hyperspikeiov1.Valkey{}
			Expect(k8sClient.Get(ctx, nn, valkey)).To(Succeed())
			Expect(r.validateValkeySpec(valkey)).To(Succeed())
			Expect(r.upsertStatefulSet(ctx, valkey)).To(Succeed())
			sts := &appsv1.StatefulSet{}
			Expect(k8sClient.Get(ctx, nn, sts)).To(Succeed())
			original := sts.Spec.VolumeClaimTemplates[0].Spec.Resources.Requests[corev1.ResourceStorage]

			valkey.Spec.Storage = &corev1.PersistentVolumeClaim{Spec: corev1.PersistentVolumeClaimSpec{
				Resources: corev1.VolumeResourceRequirements{
					Requests: corev1.ResourceList{corev1.ResourceStorage: resource.MustParse("42Gi")},
				},
			}}
			valkey.Spec.Image = "valkey:test-2"
			Expect(r.upsertStatefulSet(ctx, valkey)).To(Succeed())

			Expect(k8sClient.Get(ctx, nn, sts)).To(Succeed())
			Expect(sts.Spec.Template.Spec.Containers[0].Image).To(Equal("valkey:test-2"), "other changes still roll out")
			got := sts.Spec.VolumeClaimTemplates[0].Spec.Resources.Requests[corev1.ResourceStorage]
			Expect(got.Cmp(original)).To(BeZero(), "claim templates are immutable")

			// The steps only change the status in memory; Reconcile writes it.
			Expect(r.patchStatus(ctx, valkey)).To(Succeed())
			stored := &hyperspikeiov1.Valkey{}
			Expect(k8sClient.Get(ctx, nn, stored)).To(Succeed())
			cond := meta.FindStatusCondition(stored.Status.Conditions, ConditionStorageSynced)
			Expect(cond).NotTo(BeNil())
			Expect(cond.Status).To(Equal(metav1.ConditionFalse))

			// The warning is raised when the mismatch appears, not on every
			// later reconcile.
			recorder := r.Recorder.(*events.FakeRecorder)
			countWarnings := func() int {
				n := 0
				for {
					select {
					case e := <-recorder.Events:
						if strings.Contains(e, "StorageSpecChanged") {
							n++
						}
					default:
						return n
					}
				}
			}
			Expect(countWarnings()).To(Equal(1))
			Expect(r.upsertStatefulSet(ctx, valkey)).To(Succeed())
			Expect(countWarnings()).To(BeZero())
		})

		It("keeps updating a legacy StatefulSet whose selector holds CR labels", func() {
			nn := types.NamespacedName{Name: "vk-legacy", Namespace: "default"}
			Expect(k8sClient.Create(ctx, &hyperspikeiov1.Valkey{
				ObjectMeta: metav1.ObjectMeta{Name: nn.Name, Namespace: nn.Namespace, Labels: map[string]string{"team": "a"}},
			})).To(Succeed())
			DeferCleanup(func() {
				Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, &hyperspikeiov1.Valkey{
					ObjectMeta: metav1.ObjectMeta{Name: nn.Name, Namespace: nn.Namespace},
				}))).To(Succeed())
			})
			r := newReconciler()
			valkey := &hyperspikeiov1.Valkey{}
			Expect(k8sClient.Get(ctx, nn, valkey)).To(Succeed())
			Expect(r.validateValkeySpec(valkey)).To(Succeed())
			Expect(r.upsertStatefulSet(ctx, valkey)).To(Succeed())

			// Recreate it the way older operator versions did: CR labels in the selector.
			sts := &appsv1.StatefulSet{}
			Expect(k8sClient.Get(ctx, nn, sts)).To(Succeed())
			Expect(k8sClient.Delete(ctx, sts)).To(Succeed())
			legacy := sts.DeepCopy()
			legacy.ResourceVersion = ""
			legacy.UID = ""
			legacy.Spec.Selector.MatchLabels = resources.Labels(valkey)
			legacy.Spec.Template.Labels = resources.Labels(valkey)
			Eventually(func() error { return k8sClient.Create(ctx, legacy) }).Should(Succeed())

			relabelAndUpsert(r, nn, map[string]string{"team": "b"})
			Expect(k8sClient.Get(ctx, nn, sts)).To(Succeed())
			Expect(sts.Spec.Selector.MatchLabels).To(HaveKeyWithValue("team", "a"), "selector is immutable")
			Expect(sts.Spec.Template.Labels).To(HaveKeyWithValue("team", "a"), "template must keep matching the selector")
			Expect(sts.Spec.Template.Spec.Containers[0].Image).To(Equal("valkey:test-2"))
		})

		upsert := func(r *ValkeyReconciler, valkey *hyperspikeiov1.Valkey) *appsv1.StatefulSet {
			Expect(r.validateValkeySpec(valkey)).To(Succeed())
			Expect(r.upsertStatefulSet(ctx, valkey)).To(Succeed())
			sts := &appsv1.StatefulSet{}
			Expect(k8sClient.Get(ctx, types.NamespacedName{Name: valkey.Name, Namespace: valkey.Namespace}, sts)).To(Succeed())
			return sts
		}
		// edit changes the stored spec: upsertStatefulSet may update the
		// status, which reloads the CR and drops edits made only in memory.
		edit := func(valkey *hyperspikeiov1.Valkey, change func(*hyperspikeiov1.ValkeySpec)) {
			Expect(k8sClient.Get(ctx, types.NamespacedName{Name: valkey.Name, Namespace: valkey.Namespace}, valkey)).To(Succeed())
			change(&valkey.Spec)
			Expect(k8sClient.Update(ctx, valkey)).To(Succeed())
		}
		metricsContainer := func(sts *appsv1.StatefulSet) *corev1.Container {
			for i := range sts.Spec.Template.Spec.Containers {
				if sts.Spec.Template.Spec.Containers[i].Name == resources.Metrics {
					return &sts.Spec.Template.Spec.Containers[i]
				}
			}
			return nil
		}

		It("adds, resizes and removes the exporter", func() {
			nn := createValkey("vk-exporter", hyperspikeiov1.ValkeySpec{})
			r := newReconciler()
			valkey := &hyperspikeiov1.Valkey{}
			Expect(k8sClient.Get(ctx, nn, valkey)).To(Succeed())
			Expect(metricsContainer(upsert(r, valkey))).To(BeNil())

			edit(valkey, func(s *hyperspikeiov1.ValkeySpec) { s.Prometheus = true })
			exporter := metricsContainer(upsert(r, valkey))
			Expect(exporter).NotTo(BeNil(), "turning on prometheus adds the exporter")
			Expect(exporter.Resources.Limits.Memory().String()).To(Equal("128Mi"), "default resources")

			edit(valkey, func(s *hyperspikeiov1.ValkeySpec) {
				s.ExporterResources = &corev1.ResourceRequirements{
					Requests: corev1.ResourceList{corev1.ResourceMemory: resource.MustParse("32Mi")},
					Limits:   corev1.ResourceList{corev1.ResourceMemory: resource.MustParse("256Mi")},
				}
			})
			sts := upsert(r, valkey)
			Expect(sts.Spec.Template.Spec.Containers).To(HaveLen(2))
			exporter = metricsContainer(sts)
			Expect(exporter.Resources.Limits.Memory().String()).To(Equal("256Mi"))
			Expect(exporter.Resources.Requests.Memory().String()).To(Equal("32Mi"))
			Expect(exporter.Resources.Limits.Cpu().IsZero()).To(BeTrue(), "the field replaces the defaults")

			edit(valkey, func(s *hyperspikeiov1.ValkeySpec) { s.Prometheus = false })
			Expect(metricsContainer(upsert(r, valkey))).To(BeNil(), "turning off prometheus removes the exporter")
		})

		It("applies affinity and topology spread constraints", func() {
			nn := createValkey("vk-topology", hyperspikeiov1.ValkeySpec{})
			r := newReconciler()
			valkey := &hyperspikeiov1.Valkey{}
			Expect(k8sClient.Get(ctx, nn, valkey)).To(Succeed())
			sts := upsert(r, valkey)
			Expect(sts.Spec.Template.Spec.Affinity.PodAntiAffinity).NotTo(BeNil(), "default anti-affinity")
			Expect(sts.Spec.Template.Spec.TopologySpreadConstraints).To(BeEmpty())
			generation := sts.Generation
			Expect(upsert(r, valkey).Generation).To(Equal(generation), "defaults are not rewritten")

			edit(valkey, func(s *hyperspikeiov1.ValkeySpec) {
				s.TopologySpreadConstraints = []corev1.TopologySpreadConstraint{{
					MaxSkew:           1,
					TopologyKey:       corev1.LabelTopologyZone,
					WhenUnsatisfiable: corev1.ScheduleAnyway,
				}}
			})
			sts = upsert(r, valkey)
			Expect(sts.Generation).To(BeNumerically(">", generation), "a new constraint rolls the pods")
			tsc := sts.Spec.Template.Spec.TopologySpreadConstraints
			Expect(tsc).To(HaveLen(1))
			Expect(tsc[0].LabelSelector.MatchLabels).To(Equal(resources.SelectorLabels(valkey)), "defaults to the cluster's pods")
			generation = sts.Generation
			Expect(upsert(r, valkey).Generation).To(Equal(generation), "an unchanged constraint is not rewritten")

			edit(valkey, func(s *hyperspikeiov1.ValkeySpec) { s.Affinity = &corev1.Affinity{} })
			sts = upsert(r, valkey)
			Expect(sts.Generation).To(BeNumerically(">", generation))
			Expect(ptr.Deref(sts.Spec.Template.Spec.Affinity, corev1.Affinity{}).PodAntiAffinity).
				To(BeNil(), "affinity replaces the default")
			generation = sts.Generation
			Expect(upsert(r, valkey).Generation).To(Equal(generation), "an empty affinity is not rewritten")
		})

		It("sets and updates the PVC retention policy", func() {
			nn := createValkey("vk-retention", hyperspikeiov1.ValkeySpec{})
			r := newReconciler()
			valkey := &hyperspikeiov1.Valkey{}
			Expect(k8sClient.Get(ctx, nn, valkey)).To(Succeed())
			sts := upsert(r, valkey)
			Expect(resources.NormalizeRetentionPolicy(sts.Spec.PersistentVolumeClaimRetentionPolicy).WhenDeleted).
				To(Equal(appsv1.RetainPersistentVolumeClaimRetentionPolicyType))

			edit(valkey, func(s *hyperspikeiov1.ValkeySpec) {
				s.PersistentVolumeClaimRetentionPolicy = &hyperspikeiov1.PVCRetentionPolicy{
					WhenDeleted: appsv1.DeletePersistentVolumeClaimRetentionPolicyType,
				}
			})
			sts = upsert(r, valkey)
			Expect(sts.Spec.PersistentVolumeClaimRetentionPolicy).NotTo(BeNil())
			Expect(sts.Spec.PersistentVolumeClaimRetentionPolicy.WhenDeleted).To(Equal(appsv1.DeletePersistentVolumeClaimRetentionPolicyType))
			Expect(sts.Spec.PersistentVolumeClaimRetentionPolicy.WhenScaled).To(Equal(appsv1.RetainPersistentVolumeClaimRetentionPolicyType))
			generation := sts.Generation

			Expect(upsert(r, valkey).Generation).To(Equal(generation), "an unchanged policy is not rewritten")
		})

		It("keeps the data in an emptyDir without a claim template", func() {
			limit := resource.MustParse("1Gi")
			nn := createValkey("vk-emptydir", hyperspikeiov1.ValkeySpec{
				EmptyDir: &corev1.EmptyDirVolumeSource{SizeLimit: &limit},
			})
			r := newReconciler()
			valkey := &hyperspikeiov1.Valkey{}
			Expect(k8sClient.Get(ctx, nn, valkey)).To(Succeed())
			sts := upsert(r, valkey)
			Expect(sts.Spec.VolumeClaimTemplates).To(BeEmpty())
			data := dataEmptyDir(sts)
			Expect(data).NotTo(BeNil())
			Expect(data.SizeLimit.String()).To(Equal("1Gi"))
			generation := sts.Generation

			Expect(upsert(r, valkey).Generation).To(Equal(generation), "idempotent")

			bigger := resource.MustParse("2Gi")
			edit(valkey, func(s *hyperspikeiov1.ValkeySpec) { s.EmptyDir.SizeLimit = &bigger })
			Expect(dataEmptyDir(upsert(r, valkey)).SizeLimit.String()).To(Equal("2Gi"))
		})

		DescribeTable("validates the storage fields",
			func(name string, spec hyperspikeiov1.ValkeySpec, wantErr string) {
				err := k8sClient.Create(ctx, &hyperspikeiov1.Valkey{
					ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "default"},
					Spec:       spec,
				})
				if err == nil {
					DeferCleanup(func() {
						Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, &hyperspikeiov1.Valkey{
							ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "default"},
						}))).To(Succeed())
					})
				}
				if wantErr == "" {
					Expect(err).NotTo(HaveOccurred())
					return
				}
				Expect(err).To(HaveOccurred())
				Expect(err.Error()).To(ContainSubstring(wantErr))
			},
			Entry("emptyDir and storage", "vk-val-1", hyperspikeiov1.ValkeySpec{
				EmptyDir: &corev1.EmptyDirVolumeSource{}, Storage: &corev1.PersistentVolumeClaim{},
			}, "mutually exclusive"),
			Entry("emptyDir and retention policy", "vk-val-2", hyperspikeiov1.ValkeySpec{
				EmptyDir:                             &corev1.EmptyDirVolumeSource{},
				PersistentVolumeClaimRetentionPolicy: &hyperspikeiov1.PVCRetentionPolicy{WhenDeleted: "Delete"},
			}, "does not apply with emptyDir"),
			Entry("unknown retention policy", "vk-val-3", hyperspikeiov1.ValkeySpec{
				PersistentVolumeClaimRetentionPolicy: &hyperspikeiov1.PVCRetentionPolicy{WhenScaled: "Keep"},
			}, "Unsupported value"),
			Entry("retention policy", "vk-val-4", hyperspikeiov1.ValkeySpec{
				PersistentVolumeClaimRetentionPolicy: &hyperspikeiov1.PVCRetentionPolicy{WhenScaled: "Delete"},
			}, ""),
			Entry("standalone", "vk-val-5", hyperspikeiov1.ValkeySpec{Standalone: true}, ""),
			Entry("standalone with replicas", "vk-val-6", hyperspikeiov1.ValkeySpec{
				Standalone: true, Replicas: 1,
			}, ""),
			Entry("standalone with replicas and external access", "vk-val-6b", hyperspikeiov1.ValkeySpec{
				Standalone: true, Replicas: 1, ExternalAccess: &hyperspikeiov1.ExternalAccess{Enabled: true},
			}, "externalAccess does not apply to a standalone Valkey with replicas yet"),
			Entry("standalone with replicas, PerNode", "vk-val-6c", hyperspikeiov1.ValkeySpec{
				Standalone: true, Replicas: 1, WorkloadModel: hyperspikeiov1.WorkloadPerNode,
			}, "workloadModel PerNode does not apply to a standalone Valkey with replicas yet"),
			Entry("sentinel with replicas", "vk-val-s1", hyperspikeiov1.ValkeySpec{
				Standalone: true, Replicas: 2, Sentinel: &hyperspikeiov1.SentinelSpec{},
			}, ""),
			Entry("sentinel without standalone", "vk-val-s2", hyperspikeiov1.ValkeySpec{
				Replicas: 2, Sentinel: &hyperspikeiov1.SentinelSpec{},
			}, "sentinel needs standalone: true"),
			Entry("sentinel quorum over its replicas", "vk-val-s3", hyperspikeiov1.ValkeySpec{
				Standalone: true, Sentinel: &hyperspikeiov1.SentinelSpec{Replicas: ptr.To[int32](3), Quorum: ptr.To[int32](4)},
			}, "quorum cannot be more than the Sentinels' replicas"),
			Entry("sentinel with external access", "vk-val-s4", hyperspikeiov1.ValkeySpec{
				Standalone: true, Sentinel: &hyperspikeiov1.SentinelSpec{},
				ExternalAccess: &hyperspikeiov1.ExternalAccess{Enabled: true, Type: "Proxy"},
			}, "externalAccess does not apply with sentinel"),
			Entry("sentinel with PerNode", "vk-val-s5", hyperspikeiov1.ValkeySpec{
				Standalone: true, Sentinel: &hyperspikeiov1.SentinelSpec{}, WorkloadModel: hyperspikeiov1.WorkloadPerNode,
			}, "workloadModel PerNode does not apply with sentinel"),
			Entry("sentinel with tlsClientAuth Required", "vk-val-s6", hyperspikeiov1.ValkeySpec{
				Standalone: true, Sentinel: &hyperspikeiov1.SentinelSpec{},
				TLS: true, TLSClientAuth: &hyperspikeiov1.TLSClientAuthSpec{Mode: "Required"},
			}, "tlsClientAuth mode Required does not work with sentinel"),
			Entry("sentinel with a bad master name", "vk-val-s7", hyperspikeiov1.ValkeySpec{
				Standalone: true, Sentinel: &hyperspikeiov1.SentinelSpec{MasterName: "my master"},
			}, "spec.sentinel.masterName"),
			Entry("sentinel with a long name", "vk-val-s8-a-name-that-is-longer-than-forty-three", hyperspikeiov1.ValkeySpec{
				Standalone: true, Sentinel: &hyperspikeiov1.SentinelSpec{},
			}, "at most 43 characters"),
			Entry("issuerRef", "vk-val-7", hyperspikeiov1.ValkeySpec{
				IssuerRef: &hyperspikeiov1.IssuerRef{Name: "ca", Kind: "Issuer"},
			}, ""),
			Entry("issuerRef and certIssuer", "vk-val-8", hyperspikeiov1.ValkeySpec{
				IssuerRef: &hyperspikeiov1.IssuerRef{Name: "ca"}, CertIssuer: "ca", //nolint:staticcheck // SA1019: checks the deprecated field is refused alongside issuerRef.
			}, "issuerRef replaces certIssuer"),
			Entry("external issuerRef and certIssuer", "vk-val-9", hyperspikeiov1.ValkeySpec{
				ExternalAccess: &hyperspikeiov1.ExternalAccess{
					IssuerRef: &hyperspikeiov1.IssuerRef{Name: "ca"}, CertIssuer: "ca", //nolint:staticcheck // SA1019: checks the deprecated field is refused alongside issuerRef.
				},
			}, "issuerRef replaces certIssuer"),
			Entry("issuerRef without a name", "vk-val-10", hyperspikeiov1.ValkeySpec{
				IssuerRef: &hyperspikeiov1.IssuerRef{},
			}, "spec.issuerRef.name"),
			Entry("tlsClientAuth", "vk-val-11", hyperspikeiov1.ValkeySpec{
				TLS: true, TLSClientAuth: &hyperspikeiov1.TLSClientAuthSpec{Mode: "Required", UserFrom: "CN"},
			}, ""),
			Entry("tlsClientAuth without tls", "vk-val-12", hyperspikeiov1.ValkeySpec{
				TLSClientAuth: &hyperspikeiov1.TLSClientAuthSpec{Mode: "Required"},
			}, "tlsClientAuth needs tls: true"),
			Entry("tlsClientAuth Required behind the proxy", "vk-val-13", hyperspikeiov1.ValkeySpec{
				TLS: true, TLSClientAuth: &hyperspikeiov1.TLSClientAuthSpec{Mode: "Required"},
				ExternalAccess: &hyperspikeiov1.ExternalAccess{Enabled: true, Type: "Proxy"},
			}, "does not work behind the external access proxy"),
			Entry("tlsClientAuth Optional behind the proxy", "vk-val-14", hyperspikeiov1.ValkeySpec{
				TLS: true, TLSClientAuth: &hyperspikeiov1.TLSClientAuthSpec{Mode: "Optional"},
				ExternalAccess: &hyperspikeiov1.ExternalAccess{Enabled: true, Type: "Proxy"},
			}, ""),
			Entry("tlsClientAuth with an unknown field", "vk-val-15", hyperspikeiov1.ValkeySpec{
				TLS: true, TLSClientAuth: &hyperspikeiov1.TLSClientAuthSpec{Mode: "Required", UserFrom: "SAN"},
			}, "Unsupported value"),
			Entry("module image", "vk-val-16", hyperspikeiov1.ValkeySpec{
				Modules: []hyperspikeiov1.ModuleConfig{{
					Path:  "/lib/bloom.so",
					Image: &hyperspikeiov1.ModuleImage{Reference: "example.com/bloom:1", PullPolicy: corev1.PullIfNotPresent},
				}},
			}, ""),
			Entry("module image without a reference", "vk-val-17", hyperspikeiov1.ValkeySpec{
				Modules: []hyperspikeiov1.ModuleConfig{{Path: "bloom.so", Image: &hyperspikeiov1.ModuleImage{}}},
			}, "spec.modules[0].image.reference"),
			Entry("unknown module pull policy", "vk-val-18", hyperspikeiov1.ValkeySpec{
				Modules: []hyperspikeiov1.ModuleConfig{{
					Path:  "bloom.so",
					Image: &hyperspikeiov1.ModuleImage{Reference: "example.com/bloom:1", PullPolicy: "Sometimes"},
				}},
			}, "Unsupported value"),
			Entry("module image path naming the image root", "vk-val-14", hyperspikeiov1.ValkeySpec{
				Modules: []hyperspikeiov1.ModuleConfig{{
					Path:  "lib/..",
					Image: &hyperspikeiov1.ModuleImage{Reference: "example.com/bloom:1"},
				}},
			}, "path must name a file in the image"),
			Entry("module image path of /", "vk-val-15", hyperspikeiov1.ValkeySpec{
				Modules: []hyperspikeiov1.ModuleConfig{{
					Path:  "/",
					Image: &hyperspikeiov1.ModuleImage{Reference: "example.com/bloom:1"},
				}},
			}, "path must name a file in the image"),
			Entry("directory-like path without an image", "vk-val-16", hyperspikeiov1.ValkeySpec{
				Modules: []hyperspikeiov1.ModuleConfig{{Path: "/usr/lib/valkey/.."}},
			}, ""),
		)

		It("mounts module images and rolls the pods when one changes", func() {
			nn := createValkey("vk-module-image", hyperspikeiov1.ValkeySpec{
				Modules: []hyperspikeiov1.ModuleConfig{
					{Path: "/usr/lib/valkey/libjson.so"},
					{Path: "lib/bloom.so", Image: &hyperspikeiov1.ModuleImage{Reference: "example.com/bloom:1"}},
				},
			})
			r := newReconciler()
			valkey := &hyperspikeiov1.Valkey{}
			Expect(k8sClient.Get(ctx, nn, valkey)).To(Succeed())
			if !serverServesImageVolumes() {
				// The server would store the StatefulSet without the
				// volumes: refused, before anything is written.
				Expect(r.validateValkeySpec(valkey)).To(Succeed())
				Expect(r.upsertStatefulSet(ctx, valkey)).To(MatchError(resources.ModuleImageUnsupportedMessage))
				Expect(k8sClient.Get(ctx, nn, &appsv1.StatefulSet{})).To(Satisfy(errors.IsNotFound))
				cond := meta.FindStatusCondition(valkey.Status.Conditions, ConditionModuleImagesSupported)
				Expect(cond).NotTo(BeNil())
				Expect(cond.Status).To(Equal(metav1.ConditionFalse))
				return
			}
			sts := upsert(r, valkey)

			var vol *corev1.Volume
			for i := range sts.Spec.Template.Spec.Volumes {
				if sts.Spec.Template.Spec.Volumes[i].Name == "module-1" {
					vol = &sts.Spec.Template.Spec.Volumes[i]
				}
			}
			Expect(vol).NotTo(BeNil(), "image volume for the module with an image")
			Expect(vol.Image).NotTo(BeNil())
			Expect(vol.Image.Reference).To(Equal("example.com/bloom:1"))
			Expect(sts.Spec.Template.Spec.Containers[0].VolumeMounts).To(ContainElement(corev1.VolumeMount{
				Name: "module-1", MountPath: "/valkey/modules/1", ReadOnly: true,
			}))
			// Loaded from the pod's own command line, not the shared valkey.conf.
			Expect(sts.Spec.Template.Spec.Containers[0].Command).To(ContainElement("--loadmodule /valkey/modules/1/lib/bloom.so"))
			generation := sts.Generation
			Expect(upsert(r, valkey).Generation).To(Equal(generation), "idempotent")

			template := sts.Spec.Template.DeepCopy()
			edit(valkey, func(s *hyperspikeiov1.ValkeySpec) { s.Modules[1].Image.Reference = "example.com/bloom:2" })
			sts = upsert(r, valkey)
			Expect(equality.Semantic.DeepEqual(&sts.Spec.Template, template)).To(BeFalse(), "a new image changes the pod template")
			Expect(sts.Spec.Template.Spec.Volumes).To(ContainElement(HaveField("VolumeSource.Image.Reference", "example.com/bloom:2")))
		})

		It("refuses to change standalone after creation", func() {
			nn := createValkey("vk-standalone-switch", hyperspikeiov1.ValkeySpec{})
			valkey := &hyperspikeiov1.Valkey{}
			Expect(k8sClient.Get(ctx, nn, valkey)).To(Succeed())
			valkey.Spec.Standalone = true
			err := k8sClient.Update(ctx, valkey)
			Expect(err).To(HaveOccurred())
			Expect(err.Error()).To(ContainSubstring("standalone cannot be changed"))

			nn = createValkey("vk-standalone-switch-2", hyperspikeiov1.ValkeySpec{Standalone: true})
			Expect(k8sClient.Get(ctx, nn, valkey)).To(Succeed())
			valkey.Spec.Standalone = false
			err = k8sClient.Update(ctx, valkey)
			Expect(err).To(HaveOccurred())
			Expect(err.Error()).To(ContainSubstring("standalone cannot be changed"))
		})

		It("refuses to add or remove emptyDir after creation", func() {
			nn := createValkey("vk-emptydir-switch", hyperspikeiov1.ValkeySpec{})
			valkey := &hyperspikeiov1.Valkey{}
			Expect(k8sClient.Get(ctx, nn, valkey)).To(Succeed())
			valkey.Spec.EmptyDir = &corev1.EmptyDirVolumeSource{}
			err := k8sClient.Update(ctx, valkey)
			Expect(err).To(HaveOccurred())
			Expect(err.Error()).To(ContainSubstring("emptyDir cannot be added or removed"))

			nn = createValkey("vk-emptydir-switch-2", hyperspikeiov1.ValkeySpec{EmptyDir: &corev1.EmptyDirVolumeSource{}})
			Expect(k8sClient.Get(ctx, nn, valkey)).To(Succeed())
			valkey.Spec.EmptyDir = nil
			err = k8sClient.Update(ctx, valkey)
			Expect(err).To(HaveOccurred())
			Expect(err.Error()).To(ContainSubstring("emptyDir cannot be added or removed"))
		})

		It("refuses to give a standalone Valkey replicas, or take them all away, after creation", func() {
			nn := createValkey("vk-standalone-replicas", hyperspikeiov1.ValkeySpec{Standalone: true})
			valkey := &hyperspikeiov1.Valkey{}
			Expect(k8sClient.Get(ctx, nn, valkey)).To(Succeed())
			valkey.Spec.Replicas = 1
			err := k8sClient.Update(ctx, valkey)
			Expect(err).To(HaveOccurred())
			Expect(err.Error()).To(ContainSubstring("cannot go between 0 replicas and some"))

			nn = createValkey("vk-standalone-replicas-2", hyperspikeiov1.ValkeySpec{Standalone: true, Replicas: 1})
			Expect(k8sClient.Get(ctx, nn, valkey)).To(Succeed())
			valkey.Spec.Replicas = 2
			Expect(k8sClient.Update(ctx, valkey)).To(Succeed())
			Expect(k8sClient.Get(ctx, nn, valkey)).To(Succeed())
			valkey.Spec.Replicas = 0
			err = k8sClient.Update(ctx, valkey)
			Expect(err).To(HaveOccurred())
			Expect(err.Error()).To(ContainSubstring("cannot go between 0 replicas and some"))
		})

		It("refuses to add or remove sentinel, or rename its master, after creation", func() {
			nn := createValkey("vk-sentinel-switch", hyperspikeiov1.ValkeySpec{Standalone: true})
			valkey := &hyperspikeiov1.Valkey{}
			Expect(k8sClient.Get(ctx, nn, valkey)).To(Succeed())
			valkey.Spec.Sentinel = &hyperspikeiov1.SentinelSpec{}
			err := k8sClient.Update(ctx, valkey)
			Expect(err).To(HaveOccurred())
			Expect(err.Error()).To(ContainSubstring("sentinel cannot be added or removed"))

			nn = createValkey("vk-sentinel-switch-2", hyperspikeiov1.ValkeySpec{
				Standalone: true, Replicas: 1, Sentinel: &hyperspikeiov1.SentinelSpec{},
			})
			Expect(k8sClient.Get(ctx, nn, valkey)).To(Succeed())
			Expect(valkey.Spec.Sentinel.MasterName).To(Equal("mymaster"))
			Expect(ptr.Deref(valkey.Spec.Sentinel.Replicas, 0)).To(Equal(int32(3)))
			valkey.Spec.Sentinel.MasterName = "other"
			err = k8sClient.Update(ctx, valkey)
			Expect(err).To(HaveOccurred())
			Expect(err.Error()).To(ContainSubstring("masterName cannot be changed"))

			Expect(k8sClient.Get(ctx, nn, valkey)).To(Succeed())
			valkey.Spec.Sentinel = nil
			valkey.Spec.Replicas = 0
			err = k8sClient.Update(ctx, valkey)
			Expect(err).To(HaveOccurred())
			Expect(err.Error()).To(ContainSubstring("sentinel cannot be added or removed"))
		})
	})

	Context("Persistence", func() {
		ctx := context.Background()

		create := func(name string, spec hyperspikeiov1.ValkeySpec) error {
			err := k8sClient.Create(ctx, &hyperspikeiov1.Valkey{
				ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "default"},
				Spec:       spec,
			})
			if err == nil {
				DeferCleanup(func() {
					Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, &hyperspikeiov1.Valkey{
						ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "default"},
					}))).To(Succeed())
				})
			}
			return err
		}
		aof := &hyperspikeiov1.PersistenceSpec{Mode: hyperspikeiov1.PersistenceAOF}
		validated := 0

		DescribeTable("validates the spec",
			func(spec hyperspikeiov1.ValkeySpec, wantErr string) {
				validated++
				err := create("vk-persist-"+strconv.Itoa(validated), spec)
				if wantErr == "" {
					Expect(err).NotTo(HaveOccurred())
					return
				}
				Expect(err).To(HaveOccurred())
				Expect(err.Error()).To(ContainSubstring(wantErr))
			},
			Entry("aof mode", hyperspikeiov1.ValkeySpec{Persistence: aof}, ""),
			Entry("rdb rules", hyperspikeiov1.ValkeySpec{Persistence: &hyperspikeiov1.PersistenceSpec{
				Mode: hyperspikeiov1.PersistenceRDBAndAOF, RDB: &hyperspikeiov1.RDBSpec{SaveRules: []string{"60 1"}},
				AOF: &hyperspikeiov1.AOFSpec{Fsync: "always"}}}, ""),
			Entry("unknown mode", hyperspikeiov1.ValkeySpec{Persistence: &hyperspikeiov1.PersistenceSpec{Mode: "both"}}, "Unsupported value"),
			Entry("rdb settings with aof mode", hyperspikeiov1.ValkeySpec{Persistence: &hyperspikeiov1.PersistenceSpec{
				Mode: hyperspikeiov1.PersistenceAOF, RDB: &hyperspikeiov1.RDBSpec{SaveRules: []string{"60 1"}}}}, "rdb settings require"),
			Entry("aof settings with rdb mode", hyperspikeiov1.ValkeySpec{Persistence: &hyperspikeiov1.PersistenceSpec{
				AOF: &hyperspikeiov1.AOFSpec{Fsync: "always"}}}, "aof settings require"),
			Entry("malformed save rule", hyperspikeiov1.ValkeySpec{Persistence: &hyperspikeiov1.PersistenceSpec{
				RDB: &hyperspikeiov1.RDBSpec{SaveRules: []string{"60 1\nappendonly yes"}}}}, "should match"),
			Entry("extraConfig overriding persistence", hyperspikeiov1.ValkeySpec{Persistence: aof,
				ExtraConfig: "maxmemory 1gb\n  APPENDONLY no"}, "extraConfig must not set"),
			Entry("unrelated extraConfig", hyperspikeiov1.ValkeySpec{Persistence: aof, ExtraConfig: "maxmemory 1gb"}, ""),
			Entry("extraConfig persistence without spec.persistence", hyperspikeiov1.ValkeySpec{ExtraConfig: "appendonly yes"}, ""),
		)

		reconciler := func() *ValkeyReconciler {
			return &ValkeyReconciler{
				Client:       k8sClient,
				Scheme:       k8sClient.Scheme(),
				Recorder:     events.NewFakeRecorder(100),
				GlobalConfig: &globalcfg.Config{ValkeyImage: "valkey:test", SidecarImage: "sidecar:test", Nodes: 3},
			}
		}
		conf := func(name string) string {
			cm := &corev1.ConfigMap{}
			Expect(k8sClient.Get(ctx, types.NamespacedName{Name: name, Namespace: "default"}, cm)).To(Succeed())
			return cm.Data["valkey.conf"]
		}

		It("starts a new cluster in the requested mode", func() {
			const name = "vk-persist-new"
			Expect(create(name, hyperspikeiov1.ValkeySpec{Persistence: aof})).To(Succeed())
			_, err := reconciler().Reconcile(ctx, reconcile.Request{NamespacedName: types.NamespacedName{Name: name, Namespace: "default"}})
			Expect(err).NotTo(HaveOccurred())

			valkey := &hyperspikeiov1.Valkey{}
			Expect(k8sClient.Get(ctx, types.NamespacedName{Name: name, Namespace: "default"}, valkey)).To(Succeed())
			Expect(valkey.Status.Persistence).NotTo(BeNil())
			Expect(valkey.Status.Persistence.Mode).To(Equal(hyperspikeiov1.PersistenceAOF))
			Expect(meta.IsStatusConditionTrue(valkey.Status.Conditions, PersistenceAppliedCondition)).To(BeTrue())
			Expect(conf(name)).To(ContainSubstring("\nappendonly yes\n"))
			Expect(conf(name)).To(ContainSubstring("\nsave \"\"\n"))
		})

		It("does not restart an existing cluster into a new mode", func() {
			const name = "vk-persist-existing"
			nn := types.NamespacedName{Name: name, Namespace: "default"}
			Expect(create(name, hyperspikeiov1.ValkeySpec{})).To(Succeed())
			r := reconciler()
			_, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: nn})
			Expect(err).NotTo(HaveOccurred())
			Expect(conf(name)).To(ContainSubstring("\nappendonly no\n"))

			valkey := &hyperspikeiov1.Valkey{}
			Expect(k8sClient.Get(ctx, nn, valkey)).To(Succeed())
			Expect(valkey.Status.Persistence).To(BeNil())
			valkey.Spec.Persistence = aof
			Expect(k8sClient.Update(ctx, valkey)).To(Succeed())

			// No pods run in envtest, so the switch cannot start: valkey.conf
			// must keep the mode the nodes' files are in.
			_, err = r.Reconcile(ctx, reconcile.Request{NamespacedName: nn})
			Expect(err).NotTo(HaveOccurred())
			Expect(k8sClient.Get(ctx, nn, valkey)).To(Succeed())
			Expect(valkey.Status.Persistence).To(BeNil())
			Expect(conf(name)).To(ContainSubstring("\nappendonly no\n"))
			cond := meta.FindStatusCondition(valkey.Status.Conditions, PersistenceAppliedCondition)
			Expect(cond).NotTo(BeNil())
			Expect(cond.Reason).To(Equal("WaitingForNodes"))
		})

		volume := func(name string, recorded *hyperspikeiov1.PersistenceSpec) {
			pvc := &corev1.PersistentVolumeClaim{
				ObjectMeta: metav1.ObjectMeta{Name: resources.DataVolumeName + "-" + name + "-0", Namespace: "default"},
				Spec: corev1.PersistentVolumeClaimSpec{
					AccessModes: []corev1.PersistentVolumeAccessMode{corev1.ReadWriteOnce},
					Resources: corev1.VolumeResourceRequirements{Requests: corev1.ResourceList{
						corev1.ResourceStorage: resource.MustParse("1Gi"),
					}},
				},
			}
			if recorded != nil {
				b, err := json.Marshal(recorded)
				Expect(err).NotTo(HaveOccurred())
				pvc.Annotations = map[string]string{persistenceAnnotation: string(b)}
			}
			Expect(k8sClient.Create(ctx, pvc)).To(Succeed())
			DeferCleanup(func() { Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, pvc))).To(Succeed()) })
		}

		It("starts over retained volumes in the mode they were written in", func() {
			const name = "vk-persist-retained"
			nn := types.NamespacedName{Name: name, Namespace: "default"}
			volume(name, normalizePersistence(&hyperspikeiov1.PersistenceSpec{Mode: hyperspikeiov1.PersistenceAOF}))
			Expect(create(name, hyperspikeiov1.ValkeySpec{Persistence: &hyperspikeiov1.PersistenceSpec{
				Mode: hyperspikeiov1.PersistenceRDB}})).To(Succeed())
			_, err := reconciler().Reconcile(ctx, reconcile.Request{NamespacedName: nn})
			Expect(err).NotTo(HaveOccurred())

			valkey := &hyperspikeiov1.Valkey{}
			Expect(k8sClient.Get(ctx, nn, valkey)).To(Succeed())
			Expect(valkey.Status.Persistence).NotTo(BeNil())
			Expect(valkey.Status.Persistence.Mode).To(Equal(hyperspikeiov1.PersistenceAOF))
			Expect(meta.IsStatusConditionTrue(valkey.Status.Conditions, PersistenceAppliedCondition)).To(BeFalse())
			Expect(conf(name)).To(ContainSubstring("\nappendonly yes\n"))
		})

		It("starts over unrecorded retained volumes in the default mode", func() {
			const name = "vk-persist-unrecorded"
			nn := types.NamespacedName{Name: name, Namespace: "default"}
			volume(name, nil)
			Expect(create(name, hyperspikeiov1.ValkeySpec{Persistence: aof})).To(Succeed())
			_, err := reconciler().Reconcile(ctx, reconcile.Request{NamespacedName: nn})
			Expect(err).NotTo(HaveOccurred())

			valkey := &hyperspikeiov1.Valkey{}
			Expect(k8sClient.Get(ctx, nn, valkey)).To(Succeed())
			Expect(valkey.Status.Persistence).To(BeNil())
			Expect(conf(name)).To(ContainSubstring("\nappendonly no\n"))
		})

		It("records the persistence mode on the data volumes", func() {
			const name = "vk-persist-record"
			nn := types.NamespacedName{Name: name, Namespace: "default"}
			Expect(create(name, hyperspikeiov1.ValkeySpec{Persistence: aof})).To(Succeed())
			r := reconciler()
			_, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: nn})
			Expect(err).NotTo(HaveOccurred())
			volume(name, nil)

			valkey := &hyperspikeiov1.Valkey{}
			Expect(k8sClient.Get(ctx, nn, valkey)).To(Succeed())
			Expect(r.recordPersistenceOnVolumes(ctx, valkey)).To(Succeed())
			recorded, found, err := r.persistenceFromVolumes(ctx, valkey)
			Expect(err).NotTo(HaveOccurred())
			Expect(found).To(BeTrue())
			Expect(recorded).To(Equal(valkey.Status.Persistence))
		})
	})
})

// serverServesImageVolumes reports whether the test API server serves image
// volumes: on by default from Kubernetes 1.35.
func serverServesImageVolumes() bool {
	dc, err := discovery.NewDiscoveryClientForConfig(cfg)
	Expect(err).NotTo(HaveOccurred())
	v, err := dc.ServerVersion()
	Expect(err).NotTo(HaveOccurred())
	minor, err := strconv.Atoi(strings.TrimRight(v.Minor, "+"))
	Expect(err).NotTo(HaveOccurred())
	return v.Major != "1" || minor >= 35
}
