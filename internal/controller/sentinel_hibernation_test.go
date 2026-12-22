package controller

import (
	"context"
	"strings"
	"testing"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"

	hyperv1 "hyperspike.io/valkey-operator/api/v1"
	"hyperspike.io/valkey-operator/internal/resources"
)

// namingSentinel is a Sentinel that names primary.
type namingSentinel struct{ primary string }

func (s namingSentinel) Primary(context.Context, string) (string, error) { return s.primary, nil }
func (s namingSentinel) Master(context.Context, string) (map[string]string, error) {
	return map[string]string{"flags": "master"}, nil
}
func (namingSentinel) Failover(context.Context, string) error { return nil }
func (namingSentinel) Reset(context.Context, string) error    { return nil }
func (namingSentinel) Close()                                 {}

// TestHibernateSentinelFirst: a hibernating Valkey with sentinel records
// the primary the Sentinels name, and stops them before the servers, so
// that none fails the primary over as the servers stop.
func TestHibernateSentinelFirst(t *testing.T) {
	ctx := context.Background()
	vk := hibernatingValkey()
	vk.Spec.Standalone = true
	vk.Spec.Replicas = 2
	vk.Spec.AnonymousAuth = true
	vk.Spec.Sentinel = &hyperv1.SentinelSpec{}
	servers := &appsv1.StatefulSet{
		ObjectMeta: metav1.ObjectMeta{Name: "vk", Namespace: "default"},
		Spec:       appsv1.StatefulSetSpec{Replicas: ptr.To[int32](3)},
		Status:     appsv1.StatefulSetStatus{Replicas: 3},
	}
	sentinels := &appsv1.StatefulSet{
		ObjectMeta: metav1.ObjectMeta{Name: "vk-sentinel", Namespace: "default"},
		Spec:       appsv1.StatefulSetSpec{Replicas: ptr.To[int32](3)},
	}
	objs := make([]client.Object, 0, 5)
	objs = append(objs, servers, sentinels)
	for i := range 3 {
		objs = append(objs, &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{Name: resources.SentinelPodName(vk, i), Namespace: "default",
				Labels: resources.ComponentSelector(vk, resources.ValkeySentinel)},
			Status: corev1.PodStatus{PodIP: "10.0.0.1"},
		})
	}
	r, c := hibernationFixture(t, vk, objs...)
	named := resources.ServerHost(vk, 2)
	r.sentinelDial = func(context.Context, string) (sentinelConn, error) { return namingSentinel{named}, nil }

	hibernating, err := r.reconcileHibernation(ctx, vk)
	if err != nil || !hibernating {
		t.Fatalf("hibernating = %v, err = %v", hibernating, err)
	}
	cm := &corev1.ConfigMap{}
	if err := c.Get(ctx, types.NamespacedName{Namespace: "default", Name: "vk-sentinel-state"}, cm); err != nil {
		t.Fatalf("no record of the primary: %v", err)
	}
	if got := cm.Data[resources.SentinelStateKey]; got != named {
		t.Fatalf("recorded %q, want %q", got, named)
	}
	got := &appsv1.StatefulSet{}
	if err := c.Get(ctx, client.ObjectKeyFromObject(sentinels), got); err != nil || *got.Spec.Replicas != 0 {
		t.Fatalf("Sentinels not stopped: %v, %v", got.Spec.Replicas, err)
	}
	if err := c.Get(ctx, client.ObjectKeyFromObject(servers), got); err != nil || *got.Spec.Replicas != 3 {
		t.Fatalf("servers stopped before the Sentinels: %v, %v", got.Spec.Replicas, err)
	}
	cond := meta.FindStatusCondition(vk.Status.Conditions, ConditionHibernated)
	if cond == nil || !strings.Contains(cond.Message, "3 Sentinels") {
		t.Fatalf("condition = %+v", cond)
	}

	// Once the Sentinels are gone, the servers stop; the record stays.
	for i := range 3 {
		if err := c.Delete(ctx, &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: resources.SentinelPodName(vk, i), Namespace: "default"}}); err != nil {
			t.Fatal(err)
		}
	}
	r.sentinelDial = func(context.Context, string) (sentinelConn, error) {
		t.Fatal("asked a stopped Sentinel")
		return nil, nil
	}
	if _, err := r.reconcileHibernation(ctx, vk); err != nil {
		t.Fatal(err)
	}
	if err := c.Get(ctx, client.ObjectKeyFromObject(servers), got); err != nil || *got.Spec.Replicas != 0 {
		t.Fatalf("servers not stopped: %v, %v", got.Spec.Replicas, err)
	}
	if err := c.Get(ctx, client.ObjectKeyFromObject(cm), cm); err != nil || cm.Data[resources.SentinelStateKey] != named {
		t.Fatalf("record lost: %v, %v", cm.Data, err)
	}
}

// TestRecordNamedPrimaryNeedsQuorum: a primary fewer than a quorum of the
// Sentinels name, or one that isn't a server, isn't recorded.
func TestRecordNamedPrimaryNeedsQuorum(t *testing.T) {
	ctx := context.Background()
	vk := hibernatingValkey()
	vk.Spec.Standalone = true
	vk.Spec.Replicas = 2
	vk.Spec.AnonymousAuth = true
	vk.Spec.Sentinel = &hyperv1.SentinelSpec{}
	objs := make([]client.Object, 0, 3)
	for i := range 3 {
		objs = append(objs, &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{Name: resources.SentinelPodName(vk, i), Namespace: "default",
				Labels: resources.ComponentSelector(vk, resources.ValkeySentinel)},
			Status: corev1.PodStatus{PodIP: "10.0.0." + string(rune('1'+i))},
		})
	}
	for name, answers := range map[string]map[string]string{
		"split":      {"10.0.0.1:26379": resources.ServerHost(vk, 1), "10.0.0.2:26379": resources.ServerHost(vk, 2), "10.0.0.3:26379": ""},
		"not-server": {"10.0.0.1:26379": "elsewhere", "10.0.0.2:26379": "elsewhere", "10.0.0.3:26379": "elsewhere"},
	} {
		t.Run(name, func(t *testing.T) {
			r, c := hibernationFixture(t, vk.DeepCopy(), objs...)
			r.sentinelDial = func(_ context.Context, addr string) (sentinelConn, error) {
				return namingSentinel{answers[addr]}, nil
			}
			if err := r.recordNamedPrimary(ctx, vk); err != nil {
				t.Fatal(err)
			}
			cm := &corev1.ConfigMap{}
			if err := c.Get(ctx, types.NamespacedName{Namespace: "default", Name: "vk-sentinel-state"}, cm); err == nil {
				t.Fatalf("recorded %v", cm.Data)
			}
		})
	}
}
