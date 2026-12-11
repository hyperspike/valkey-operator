package controller

import (
	"context"
	"slices"
	"testing"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	hyperv1 "hyperspike.io/valkey-operator/api/v1"
	globalcfg "hyperspike.io/valkey-operator/cfg"

	"hyperspike.io/valkey-operator/internal/resources"
)

// A password rotation or a change of the Global that came while no operator
// ran is no change of the operator's, and must not wait for a place.
func TestInputsChanged(t *testing.T) {
	tmpl := func(revision, suffix string, lb bool) *corev1.PodTemplateSpec {
		t := &corev1.PodTemplateSpec{}
		if revision != "" {
			t.Annotations = map[string]string{resources.PasswordRevisionAnnotation: revision}
		}
		c := corev1.Container{Name: resources.Valkey, Image: "old"}
		if suffix != "" {
			c.Env = []corev1.EnvVar{{Name: resources.LocalHostSuffixEnv, Value: suffix}}
		}
		t.Spec.Containers = []corev1.Container{c}
		if lb {
			t.Spec.Volumes = []corev1.Volume{{Name: resources.GlobalLBVolume}}
		}
		return t
	}
	cases := []struct {
		name       string
		live, want *corev1.PodTemplateSpec
		changed    bool
	}{
		{"the operator's change alone", tmpl("1", ".a", true), func() *corev1.PodTemplateSpec {
			d := tmpl("1", ".a", true)
			d.Spec.Containers[0].Image = "new"
			return d
		}(), false},
		{"password rotated", tmpl("1", "", false), tmpl("2", "", false), true},
		{"no revision before auth.conf", tmpl("", "", false), tmpl("1", "", false), false},
		{"joined a Global", tmpl("1", "", false), tmpl("1", ".a", false), true},
		{"Global's domain changed", tmpl("1", ".a", false), tmpl("1", ".b", false), true},
		{"Global's load balancer turned on", tmpl("1", ".a", false), tmpl("1", ".a", true), true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := inputsChanged(tc.live, tc.want); got != tc.changed {
				t.Errorf("inputsChanged() = %v, want %v", got, tc.changed)
			}
		})
	}
}

// The cache may not show a place taken an instant ago: the claim counts it
// until it does, and then only the cache does.
func TestUpgradingCountsClaims(t *testing.T) {
	ctx := context.Background()
	s := reviewScheme(t)
	if err := appsv1.AddToScheme(s); err != nil {
		t.Fatal(err)
	}
	a := &hyperv1.Valkey{ObjectMeta: metav1.ObjectMeta{Name: "a", Namespace: "ns"}}
	b := &hyperv1.Valkey{ObjectMeta: metav1.ObjectMeta{Name: "b", Namespace: "ns"}}
	sts := &appsv1.StatefulSet{ObjectMeta: metav1.ObjectMeta{Name: "a", Namespace: "ns",
		Labels: map[string]string{resources.LabelName: resources.Valkey}}}
	c := fake.NewClientBuilder().WithScheme(s).WithObjects(a, b, sts).Build()
	r := &ValkeyReconciler{Client: c, Scheme: s, GlobalConfig: &globalcfg.Config{}}
	if err := c.Get(ctx, client.ObjectKeyFromObject(sts), sts); err != nil {
		t.Fatal(err)
	}
	keyA := client.ObjectKeyFromObject(a)
	upgrading := func() []string {
		t.Helper()
		r.places.mu.Lock()
		defer r.places.mu.Unlock()
		out, err := r.upgrading(ctx, b)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}

	r.places.taken = map[types.NamespacedName]placeClaim{keyA: {from: sts.ResourceVersion, at: time.Now()}}
	if got := upgrading(); !slices.Equal(got, []string{"ns/a"}) {
		t.Errorf("before the cache shows the apply: %v", got)
	}
	sts.Annotations = map[string]string{upgradingAnnotation: annotationTrue}
	if err := c.Update(ctx, sts); err != nil {
		t.Fatal(err)
	}
	if got := upgrading(); !slices.Equal(got, []string{"ns/a"}) {
		t.Errorf("once it does: %v", got)
	}
	if _, ok := r.places.taken[keyA]; ok {
		t.Error("the claim outlives what the cache shows")
	}
	// The place is given back, and the claim is gone: nothing counts it.
	sts.Annotations = nil
	if err := c.Update(ctx, sts); err != nil {
		t.Fatal(err)
	}
	if got := upgrading(); len(got) != 0 {
		t.Errorf("a place given back: %v", got)
	}

	// A claim the cache never shows, as its StatefulSet is gone, lapses.
	gone := types.NamespacedName{Namespace: "ns", Name: "gone"}
	r.places.taken[gone] = placeClaim{from: "1", at: time.Now().Add(-placeClaimTTL)}
	if got := upgrading(); len(got) != 0 {
		t.Errorf("a lapsed claim: %v", got)
	}
	// Its own claim is no place another holds.
	r.places.taken[client.ObjectKeyFromObject(b)] = placeClaim{from: "1", at: time.Now()}
	if got := upgrading(); len(got) != 0 {
		t.Errorf("its own claim: %v", got)
	}
	r.places.release(client.ObjectKeyFromObject(b))
	if len(r.places.taken) != 0 {
		t.Errorf("claims left: %v", r.places.taken)
	}
}

// A pod is stuck since it became unschedulable, or else since it was last
// Ready.
func TestStuckSince(t *testing.T) {
	created, unready, unscheduled := time.Unix(100, 0), time.Unix(200, 0), time.Unix(300, 0)
	pod := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{CreationTimestamp: metav1.NewTime(created)}}
	if got := stuckSince(pod); !got.Equal(created) {
		t.Errorf("never Ready: %v", got)
	}
	pod.Status.Conditions = []corev1.PodCondition{{Type: corev1.PodReady, Status: corev1.ConditionFalse, LastTransitionTime: metav1.NewTime(unready)}}
	if got := stuckSince(pod); !got.Equal(unready) {
		t.Errorf("not Ready: %v", got)
	}
	pod.Status.Conditions = append(pod.Status.Conditions, corev1.PodCondition{Type: corev1.PodScheduled,
		Status: corev1.ConditionFalse, Reason: corev1.PodReasonUnschedulable, LastTransitionTime: metav1.NewTime(unscheduled)})
	if got := stuckSince(pod); !got.Equal(unscheduled) {
		t.Errorf("unschedulable: %v", got)
	}
}
