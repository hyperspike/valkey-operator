package controller

import (
	"context"
	"errors"
	"strings"
	"testing"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	policyv1 "k8s.io/api/policy/v1"
	storagev1 "k8s.io/api/storage/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/tools/events"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	hyperv1 "hyperspike.io/valkey-operator/api/v1"
	globalcfg "hyperspike.io/valkey-operator/cfg"
	"hyperspike.io/valkey-operator/internal/resources"
)

// What a reconcile does when the API server refuses it. Whole reconciles run
// here, against a fake API server that fails one call; no pod ever exists, so
// one that nothing refuses ends waiting for them.

// errorFixture returns a reconciler for a new Valkey, and the client behind
// the one it fails through.
func errorFixture(t *testing.T, funcs interceptor.Funcs) (*ValkeyReconciler, client.Client, reconcile.Request) {
	t.Helper()
	s := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{hyperv1.AddToScheme, appsv1.AddToScheme, corev1.AddToScheme,
		policyv1.AddToScheme, storagev1.AddToScheme} {
		if err := add(s); err != nil {
			t.Fatal(err)
		}
	}
	vk := &hyperv1.Valkey{ObjectMeta: metav1.ObjectMeta{Name: "vk", Namespace: "errors", Generation: 1, UID: "u1"},
		Spec: hyperv1.ValkeySpec{Shards: 3}}
	c := fake.NewClientBuilder().WithScheme(s).WithObjects(vk).
		WithStatusSubresource(&hyperv1.Valkey{}, &appsv1.StatefulSet{}).Build()
	r := &ValkeyReconciler{Client: interceptor.NewClient(c, funcs), APIReader: c, Scheme: s,
		Recorder:     events.NewFakeRecorder(100),
		GlobalConfig: &globalcfg.Config{ValkeyImage: "valkey:test", SidecarImage: "sidecar:test", Nodes: 3}}
	t.Cleanup(func() { deleteValkeyMetrics(client.ObjectKeyFromObject(vk)) })
	return r, c, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(vk)}
}

func storedValkey(t *testing.T, c client.Client, req reconcile.Request) *hyperv1.Valkey {
	t.Helper()
	v := &hyperv1.Valkey{}
	if err := c.Get(context.Background(), req.NamespacedName, v); err != nil {
		t.Fatal(err)
	}
	return v
}

func forbidden(kind, name string) error {
	return apierrors.NewForbidden(schema.GroupResource{Resource: strings.ToLower(kind) + "s"}, name, errors.New("no RBAC rule"))
}

// applyKind is the kind and name of what an Apply writes.
func applyKind(obj runtime.ApplyConfiguration) (kind, name string) {
	content, err := runtime.DefaultUnstructuredConverter.ToUnstructured(obj)
	if err != nil {
		return "", ""
	}
	u := &unstructured.Unstructured{Object: content}
	return u.GetKind(), u.GetName()
}

// A child the operator may not write fails the reconcile, which retries with
// backoff, says so in the conditions, and starts no pod that would miss it.
func TestReconcileForbiddenChild(t *testing.T) {
	for _, kind := range []string{"ConfigMap", "ServiceAccount", "Service", "PodDisruptionBudget", "StatefulSet"} {
		t.Run(kind, func(t *testing.T) {
			refuse := true
			r, c, req := errorFixture(t, interceptor.Funcs{
				Apply: func(ctx context.Context, cl client.WithWatch, obj runtime.ApplyConfiguration, o ...client.ApplyOption) error {
					if k, name := applyKind(obj); refuse && k == kind {
						return forbidden(k, name)
					}
					return cl.Apply(ctx, obj, o...)
				},
			})
			ctx := context.Background()
			_, err := r.Reconcile(ctx, req)
			if !apierrors.IsForbidden(err) || errors.Is(err, reconcile.TerminalError(nil)) {
				t.Fatalf("err = %v, want a Forbidden that is retried", err)
			}
			v := storedValkey(t, c, req)
			if d := condition(t, v, hyperv1.ValkeyConditionDegraded); d.Status != metav1.ConditionTrue ||
				d.Reason != "ReconcileError" || !strings.Contains(d.Message, kind) {
				t.Errorf("Degraded = %+v, want it to name the %s", d, kind)
			}
			if d := condition(t, v, hyperv1.ValkeyConditionReady); d.Status != metav1.ConditionFalse {
				t.Errorf("Ready = %+v", d)
			}
			if v.Status.ObservedGeneration != 0 {
				t.Error("a generation that was not acted on was observed")
			}
			if v.Status.Workload != nil {
				t.Errorf("status.workload = %+v without a StatefulSet", v.Status.Workload)
			}
			if err := c.Get(ctx, req.NamespacedName, &appsv1.StatefulSet{}); !apierrors.IsNotFound(err) {
				t.Errorf("the StatefulSet was created anyway (%v)", err)
			}

			// Once allowed, the next reconcile gets past it.
			refuse = false
			if _, err := r.Reconcile(ctx, req); err != nil {
				t.Fatalf("after the RBAC fix: %v", err)
			}
			v = storedValkey(t, c, req)
			if d := condition(t, v, hyperv1.ValkeyConditionDegraded); d.Status != metav1.ConditionFalse {
				t.Errorf("Degraded = %+v after the RBAC fix", d)
			}
			if err := c.Get(ctx, req.NamespacedName, &appsv1.StatefulSet{}); err != nil {
				t.Error(err)
			}
		})
	}
}

// A read that is refused is an error too, never "it doesn't exist": taking a
// Secret that can't be read for a missing one would give the cluster a new
// password.
func TestReconcileForbiddenSecret(t *testing.T) {
	created := false
	r, c, req := errorFixture(t, interceptor.Funcs{
		Get: func(ctx context.Context, cl client.WithWatch, key client.ObjectKey, obj client.Object, o ...client.GetOption) error {
			if _, ok := obj.(*corev1.Secret); ok {
				return forbidden("Secret", key.Name)
			}
			return cl.Get(ctx, key, obj, o...)
		},
		Create: func(ctx context.Context, cl client.WithWatch, obj client.Object, o ...client.CreateOption) error {
			if _, ok := obj.(*corev1.Secret); ok {
				created = true
			}
			return cl.Create(ctx, obj, o...)
		},
	})
	if _, err := r.Reconcile(context.Background(), req); !apierrors.IsForbidden(err) {
		t.Fatalf("err = %v, want Forbidden", err)
	}
	if created {
		t.Error("a Secret that couldn't be read was created")
	}
	if d := condition(t, storedValkey(t, c, req), hyperv1.ValkeyConditionDegraded); d.Status != metav1.ConditionTrue {
		t.Errorf("Degraded = %+v", d)
	}
}

// Optional reads that a restricted operator may lack (nodes for zones,
// storage classes) cost their feature, not the reconcile.
func TestReconcileWithoutClusterScopedReads(t *testing.T) {
	r, c, req := errorFixture(t, interceptor.Funcs{
		Get: func(ctx context.Context, cl client.WithWatch, key client.ObjectKey, obj client.Object, o ...client.GetOption) error {
			if _, ok := obj.(*corev1.Node); ok {
				return forbidden("Node", key.Name)
			}
			return cl.Get(ctx, key, obj, o...)
		},
		List: func(ctx context.Context, cl client.WithWatch, list client.ObjectList, o ...client.ListOption) error {
			if _, ok := list.(*storagev1.StorageClassList); ok {
				return forbidden("StorageClass", "")
			}
			return cl.List(ctx, list, o...)
		},
	})
	ctx := context.Background()
	if err := c.Create(ctx, &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "vk-0", Namespace: req.Namespace, Labels: map[string]string{
		"app.kubernetes.io/name": "valkey", "app.kubernetes.io/instance": "vk", "app.kubernetes.io/component": "valkey"}},
		Spec: corev1.PodSpec{NodeName: "n1"}}); err != nil {
		t.Fatal(err)
	}
	for range 2 { // the second compares the storage of the StatefulSet the first created
		if _, err := r.Reconcile(ctx, req); err != nil {
			t.Fatal(err)
		}
	}
	if d := condition(t, storedValkey(t, c, req), hyperv1.ValkeyConditionDegraded); d.Status != metav1.ConditionFalse {
		t.Errorf("Degraded = %+v", d)
	}
}

// An operator that may not read StorageClasses still notices a change of
// spec.storage, other than from or to a class that is left unset.
func TestStorageCheckWithoutStorageClasses(t *testing.T) {
	r, _, _ := errorFixture(t, interceptor.Funcs{
		List: func(context.Context, client.WithWatch, client.ObjectList, ...client.ListOption) error {
			return forbidden("StorageClass", "")
		},
	})
	storage := func(size, class string) *corev1.PersistentVolumeClaim {
		c := &corev1.PersistentVolumeClaim{Spec: corev1.PersistentVolumeClaimSpec{Resources: corev1.VolumeResourceRequirements{
			Requests: corev1.ResourceList{corev1.ResourceStorage: resource.MustParse(size)}}}}
		if class != "" {
			c.Spec.StorageClassName = &class
		}
		return c
	}
	for _, tc := range []struct {
		name     string
		old, new *corev1.PersistentVolumeClaim
		want     metav1.ConditionStatus
	}{
		{"same", storage("10Gi", ""), storage("10Gi", ""), metav1.ConditionTrue},
		{"larger", storage("10Gi", ""), storage("50Gi", ""), metav1.ConditionFalse},
		{"larger, and a class", storage("10Gi", ""), storage("50Gi", "fast"), metav1.ConditionFalse},
		{"maybe the default class", storage("10Gi", ""), storage("10Gi", "fast"), metav1.ConditionTrue},
		{"another class", storage("10Gi", "slow"), storage("10Gi", "fast"), metav1.ConditionFalse},
	} {
		t.Run(tc.name, func(t *testing.T) {
			vk := &hyperv1.Valkey{Spec: hyperv1.ValkeySpec{Shards: 3, Storage: tc.old}}
			sts := &appsv1.StatefulSet{}
			sts.Spec.VolumeClaimTemplates = resources.VolumeClaimTemplates(vk)
			fs := corev1.PersistentVolumeFilesystem // as the API server defaults it
			sts.Spec.VolumeClaimTemplates[0].Spec.VolumeMode = &fs
			vk.Spec.Storage = tc.new
			if err := r.checkStorageSpec(context.Background(), vk, sts); err != nil {
				t.Fatal(err)
			}
			if c := condition(t, vk, ConditionStorageSynced); c.Status != tc.want {
				t.Errorf("StorageSynced = %+v, want %s", c, tc.want)
			}
		})
	}
}

// A Valkey deleted while it is reconciled leaves nothing to report: not an
// error, which would retry and log one for every deletion.
func TestReconcileDeletedMeanwhile(t *testing.T) {
	var c client.Client
	r, c, req := errorFixture(t, interceptor.Funcs{
		SubResourcePatch: func(ctx context.Context, cl client.Client, sub string, obj client.Object, p client.Patch, o ...client.SubResourcePatchOption) error {
			if err := c.Delete(ctx, &hyperv1.Valkey{ObjectMeta: metav1.ObjectMeta{Name: obj.GetName(), Namespace: obj.GetNamespace()}}); client.IgnoreNotFound(err) != nil {
				return err
			}
			return cl.SubResource(sub).Patch(ctx, obj, p, o...)
		},
	})
	ctx := context.Background()
	if _, err := r.Reconcile(ctx, req); err != nil {
		t.Fatalf("deleted before the status was written: %v", err)
	}
	if res, err := r.Reconcile(ctx, req); err != nil || !res.IsZero() {
		t.Fatalf("gone: %+v, %v", res, err)
	}
}

// The StatefulSet goes away between two reads of one reconcile: the reconcile
// ends without one, and the next creates it again.
func TestReconcileStatefulSetDeletedMeanwhile(t *testing.T) {
	gets := 0
	r, c, req := errorFixture(t, interceptor.Funcs{
		Get: func(ctx context.Context, cl client.WithWatch, key client.ObjectKey, obj client.Object, o ...client.GetOption) error {
			if _, ok := obj.(*appsv1.StatefulSet); ok && key.Name == "vk" {
				if gets++; gets > 1 {
					return apierrors.NewNotFound(schema.GroupResource{Group: "apps", Resource: "statefulsets"}, key.Name)
				}
			}
			return cl.Get(ctx, key, obj, o...)
		},
	})
	ctx := context.Background()
	for range 2 {
		if _, err := r.Reconcile(ctx, req); err != nil {
			t.Fatal(err)
		}
	}
	if err := c.Get(ctx, req.NamespacedName, &appsv1.StatefulSet{}); err != nil {
		t.Fatal(err)
	}
}

// A conflict on the status means the reconcile worked from a stale read. It
// is returned, so that the reconcile runs again, and the next one stores its
// status.
func TestReconcileStatusConflict(t *testing.T) {
	var c client.Client
	conflicts := 0
	r, c, req := errorFixture(t, interceptor.Funcs{
		SubResourcePatch: func(ctx context.Context, cl client.Client, sub string, obj client.Object, p client.Patch, o ...client.SubResourcePatchOption) error {
			if conflicts == 0 {
				conflicts++
				// Someone edits the spec first.
				v := &hyperv1.Valkey{}
				if err := c.Get(ctx, client.ObjectKeyFromObject(obj), v); err != nil {
					return err
				}
				v.Spec.Shards, v.Generation = 5, 2
				if err := c.Update(ctx, v); err != nil {
					return err
				}
			}
			return cl.SubResource(sub).Patch(ctx, obj, p, o...)
		},
	})
	ctx := context.Background()
	if _, err := r.Reconcile(ctx, req); !apierrors.IsConflict(err) {
		t.Fatalf("err = %v, want the conflict", err)
	}
	if v := storedValkey(t, c, req); len(v.Status.Conditions) != 0 {
		t.Fatalf("a stale status was stored: %+v", v.Status.Conditions)
	}
	if _, err := r.Reconcile(ctx, req); err != nil {
		t.Fatal(err)
	}
	if v := storedValkey(t, c, req); v.Status.ObservedGeneration != 2 {
		t.Errorf("observedGeneration = %d, want 2", v.Status.ObservedGeneration)
	}
}

// Places of an operator upgrade are only given out on what the API server
// says: if it can't say who holds one, nobody gets one.
func TestUpgradeForbiddenList(t *testing.T) {
	r, c, req := errorFixture(t, interceptor.Funcs{})
	ctx := context.Background()
	if _, err := r.Reconcile(ctx, req); err != nil {
		t.Fatal(err)
	}
	v := storedValkey(t, c, req)
	v.Status.Ready = true
	sts := &appsv1.StatefulSet{}
	if err := c.Get(ctx, req.NamespacedName, sts); err != nil {
		t.Fatal(err)
	}
	r.GlobalConfig.MaxConcurrentUpgrades, r.GlobalConfig.OperatorVersion = 1, "v2"
	r.Client = interceptor.NewClient(c.(client.WithWatch), interceptor.Funcs{
		List: func(context.Context, client.WithWatch, client.ObjectList, ...client.ListOption) error {
			return forbidden("StatefulSet", "")
		},
	})
	if _, _, err := r.admitTemplate(ctx, v, liveStatefulSet(sts), &sts.Spec.Template); !apierrors.IsForbidden(err) {
		t.Errorf("err = %v, want Forbidden", err)
	}
}
