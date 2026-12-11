package controller

import (
	"context"
	"slices"
	"testing"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/utils/ptr"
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

// A list may not show a place taken an instant ago: the claim counts it
// until a list shows the apply that took it, and then only the list does.
// Other writes to the StatefulSet don't end the claim.
func TestUpgradingCountsClaims(t *testing.T) {
	ctx := context.Background()
	s := reviewScheme(t)
	if err := appsv1.AddToScheme(s); err != nil {
		t.Fatal(err)
	}
	a := &hyperv1.Valkey{ObjectMeta: metav1.ObjectMeta{Name: "a", Namespace: "ns"}}
	b := &hyperv1.Valkey{ObjectMeta: metav1.ObjectMeta{Name: "b", Namespace: "ns"}}
	sts := &appsv1.StatefulSet{ObjectMeta: metav1.ObjectMeta{Name: "a", Namespace: "ns",
		Labels:      map[string]string{resources.LabelName: resources.Valkey},
		Annotations: map[string]string{operatorAnnotation: "v0.4.0/old"}}}
	c := fake.NewClientBuilder().WithScheme(s).WithObjects(a, b, sts).WithStatusSubresource(sts).Build()
	r := &ValkeyReconciler{Client: c, Scheme: s, GlobalConfig: &globalcfg.Config{OperatorVersion: "v0.5.0"}}
	if err := c.Get(ctx, client.ObjectKeyFromObject(sts), sts); err != nil {
		t.Fatal(err)
	}
	keyA := client.ObjectKeyFromObject(a)
	upgrading := func() []string {
		t.Helper()
		out, err := r.placesHeld(ctx, b)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}

	r.places.taken = map[types.NamespacedName]time.Time{keyA: time.Now()}
	if got := upgrading(); !slices.Equal(got, []string{"ns/a"}) {
		t.Errorf("before the apply: %v", got)
	}
	// The StatefulSet controller writes its status before the apply.
	sts.Status.ObservedGeneration++
	if err := c.Status().Update(ctx, sts); err != nil {
		t.Fatal(err)
	}
	if got := upgrading(); !slices.Equal(got, []string{"ns/a"}) {
		t.Errorf("after a status update: %v", got)
	}
	if _, ok := r.places.taken[keyA]; !ok {
		t.Error("a status update ended the claim")
	}
	// A list made before the claim, and so without it, still counts it.
	listed, err := r.upgrading(ctx, b)
	if err != nil {
		t.Fatal(err)
	}
	r.places.mu.Lock()
	got := r.places.count(client.ObjectKeyFromObject(b), listed)
	r.places.mu.Unlock()
	if !slices.Equal(got, []string{"ns/a"}) {
		t.Errorf("with an earlier list: %v", got)
	}

	sts.Annotations = map[string]string{operatorAnnotation: r.operatorID(), upgradingAnnotation: annotationTrue}
	if err := c.Update(ctx, sts); err != nil {
		t.Fatal(err)
	}
	if got := upgrading(); !slices.Equal(got, []string{"ns/a"}) {
		t.Errorf("once the apply shows: %v", got)
	}
	if _, ok := r.places.taken[keyA]; ok {
		t.Error("the claim outlives the apply")
	}
	// The place is given back, and the claim is gone: nothing counts it.
	sts.Annotations = map[string]string{operatorAnnotation: r.operatorID()}
	if err := c.Update(ctx, sts); err != nil {
		t.Fatal(err)
	}
	if got := upgrading(); len(got) != 0 {
		t.Errorf("a place given back: %v", got)
	}

	// A claim no list shows applied, as its StatefulSet is gone, lapses.
	gone := types.NamespacedName{Namespace: "ns", Name: "gone"}
	r.places.taken[gone] = time.Now().Add(-placeClaimTTL)
	if got := upgrading(); len(got) != 0 {
		t.Errorf("a lapsed claim: %v", got)
	}
	// Its own claim is no place another holds.
	r.places.taken[client.ObjectKeyFromObject(b)] = time.Now()
	if got := upgrading(); len(got) != 0 {
		t.Errorf("its own claim: %v", got)
	}
	r.places.release(client.ObjectKeyFromObject(b))
	if len(r.places.taken) != 0 {
		t.Errorf("claims left: %v", r.places.taken)
	}
}

// A Valkey whose rollout is done and that serves doesn't hold its place,
// though its reconcile halts before the workload phase gives it back.
func TestUpgradingSkipsAFinishedHolder(t *testing.T) {
	ctx := context.Background()
	s := reviewScheme(t)
	if err := appsv1.AddToScheme(s); err != nil {
		t.Fatal(err)
	}
	if err := corev1.AddToScheme(s); err != nil {
		t.Fatal(err)
	}
	a := &hyperv1.Valkey{ObjectMeta: metav1.ObjectMeta{Name: "a", Namespace: "ns"}}
	b := &hyperv1.Valkey{ObjectMeta: metav1.ObjectMeta{Name: "b", Namespace: "ns"}}
	sts := &appsv1.StatefulSet{
		ObjectMeta: metav1.ObjectMeta{Name: "a", Namespace: "ns",
			Labels:      map[string]string{resources.LabelName: resources.Valkey},
			Annotations: map[string]string{upgradingAnnotation: annotationTrue}},
		Spec: appsv1.StatefulSetSpec{Replicas: ptr.To(int32(3))},
	}
	c := fake.NewClientBuilder().WithScheme(s).WithObjects(a, b, sts).WithStatusSubresource(a, sts).Build()
	r := &ValkeyReconciler{Client: c, Scheme: s, GlobalConfig: &globalcfg.Config{OperatorVersion: "v0.5.0"}}
	held := func() []string {
		t.Helper()
		out, err := r.placesHeld(ctx, b)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	if got := held(); !slices.Equal(got, []string{"ns/a"}) {
		t.Errorf("while it rolls: %v", got)
	}
	// Every pod runs the new template and is Ready.
	sts.Status = appsv1.StatefulSetStatus{Replicas: 3, ReadyReplicas: 3, UpdatedReplicas: 3,
		CurrentRevision: "r2", UpdateRevision: "r2"}
	if err := c.Status().Update(ctx, sts); err != nil {
		t.Fatal(err)
	}
	if got := held(); !slices.Equal(got, []string{"ns/a"}) {
		t.Errorf("rolled, but not serving: %v", got)
	}
	// Not Ready, as membership waits for its ValkeyGlobal, but serving.
	meta.SetStatusCondition(&a.Status.Conditions, metav1.Condition{Type: hyperv1.ValkeyConditionAvailable,
		Status: metav1.ConditionTrue, Reason: "ClusterServing"})
	if err := c.Status().Update(ctx, a); err != nil {
		t.Fatal(err)
	}
	if got := held(); len(got) != 0 {
		t.Errorf("done and serving: %v", got)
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

// placesHeld is what admitTemplate counts against the limit for self.
func (r *ValkeyReconciler) placesHeld(ctx context.Context, self *hyperv1.Valkey) ([]string, error) {
	listed, err := r.upgrading(ctx, self)
	if err != nil {
		return nil, err
	}
	r.places.mu.Lock()
	defer r.places.mu.Unlock()
	return r.places.count(client.ObjectKeyFromObject(self), listed), nil
}
