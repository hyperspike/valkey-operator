package controller

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"
	valkeyClient "github.com/valkey-io/valkey-go"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/tools/events"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	hyperv1 "hyperspike.io/valkey-operator/api/v1"
)

func TestStaleConsumers(t *testing.T) {
	consumers := []streamConsumer{
		{name: "reaper", idle: time.Hour, pending: 10},
		{name: "old", idle: 11 * time.Minute},
		{name: "fresh", idle: time.Second},
		{name: "10.0.0.7", idle: time.Second},
		{name: "gone", idle: time.Second},
	}
	names := func(cs []streamConsumer) []string {
		out := make([]string, 0, len(cs))
		for _, c := range cs {
			out = append(out, c.name)
		}
		return out
	}
	tests := []struct {
		name      string
		idleAfter time.Duration
		live      livePeers
		want      []string
	}{
		{"idle only", 10 * time.Minute, nil, []string{"old"}},
		{"idle and pods", 10 * time.Minute, livePeers{"fresh": true, "10.0.0.7": true}, []string{"old", "gone"}},
		{"pods only", 0, livePeers{"fresh": true, "old": true}, []string{"10.0.0.7", "gone"}},
		{"nothing stale with idle off and no selector", 0, nil, []string{}},
		{"empty selector match reaps all but claimTo", 0, livePeers{}, []string{"old", "fresh", "10.0.0.7", "gone"}},
	}
	t.Run("pod grace keeps recently active consumers", func(t *testing.T) {
		got := names(staleConsumers(consumers, 0, livePeers{}, time.Minute, "reaper"))
		if want := []string{"old"}; !slices.Equal(got, want) {
			t.Errorf("stale = %v, want %v", got, want)
		}
	})
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := names(staleConsumers(consumers, tt.idleAfter, tt.live, 0, "reaper")); !slices.Equal(got, tt.want) {
				t.Errorf("stale = %v, want %v", got, tt.want)
			}
		})
	}
}

func streamGroupFixture(t *testing.T, objs ...client.Object) (*ValkeyStreamGroupReconciler, client.Client) {
	t.Helper()
	s := runtime.NewScheme()
	if err := hyperv1.AddToScheme(s); err != nil {
		t.Fatal(err)
	}
	if err := corev1.AddToScheme(s); err != nil {
		t.Fatal(err)
	}
	c := fake.NewClientBuilder().WithScheme(s).WithObjects(objs...).
		WithStatusSubresource(&hyperv1.Valkey{}, &hyperv1.ValkeyStreamGroup{}).Build()
	noGrace := time.Duration(0)
	return &ValkeyStreamGroupReconciler{Client: c, Scheme: s, Recorder: events.NewFakeRecorder(100), podGrace: &noGrace}, c
}

func testStreamGroup(spec hyperv1.ValkeyStreamGroupSpec) *hyperv1.ValkeyStreamGroup {
	if spec.ValkeyRef.Name == "" {
		spec.ValkeyRef.Name = "vk"
	}
	return &hyperv1.ValkeyStreamGroup{
		ObjectMeta: metav1.ObjectMeta{Name: "sg", Namespace: "default", Generation: 1},
		Spec:       spec,
	}
}

// reconcileStreamGroup runs one reconcile and returns the stored object.
func reconcileStreamGroup(t *testing.T, r *ValkeyStreamGroupReconciler, c client.Client) (*hyperv1.ValkeyStreamGroup, reconcile.Result) {
	t.Helper()
	ctx := context.Background()
	key := client.ObjectKey{Namespace: "default", Name: "sg"}
	res, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: key})
	if err != nil {
		t.Fatal(err)
	}
	sg := &hyperv1.ValkeyStreamGroup{}
	if err := c.Get(ctx, key, sg); err != nil {
		t.Fatal(err)
	}
	return sg, res
}

func readyReason(sg *hyperv1.ValkeyStreamGroup) string {
	cond := meta.FindStatusCondition(sg.Status.Conditions, streamGroupReady)
	if cond == nil {
		return ""
	}
	return cond.Reason
}

// Reconcile swallows the errors, so they have a metric of their own.
func TestStreamGroupErrorsAreCounted(t *testing.T) {
	sg := testStreamGroup(hyperv1.ValkeyStreamGroupSpec{Stream: "s", Group: "g"})
	r, c := streamGroupFixture(t, sg)
	r.dial = func(context.Context, *hyperv1.Valkey) (valkeyClient.Client, error) {
		return nil, errors.New("refused")
	}
	deleteStreamGroupMetrics("default", "sg")
	t.Cleanup(func() { deleteStreamGroupMetrics("default", "sg") })
	count := func() float64 { return testutil.ToFloat64(streamGroupErrors.WithLabelValues("default", "sg")) }

	// Waiting for the Valkey is no error.
	reconcileStreamGroup(t, r, c)
	if got := count(); got != 0 {
		t.Errorf("%v errors while there is no Valkey", got)
	}
	vk := &hyperv1.Valkey{ObjectMeta: metav1.ObjectMeta{Name: "vk", Namespace: "default"}}
	vk.Status.Ready = true
	if err := c.Create(context.Background(), vk); err != nil {
		t.Fatal(err)
	}
	vk.Status.Ready = true
	if err := c.Status().Update(context.Background(), vk); err != nil {
		t.Fatal(err)
	}
	got, _ := reconcileStreamGroup(t, r, c)
	if reason := readyReason(got); reason != reasonConnectFailed {
		t.Fatalf("reason = %q", reason)
	}
	if got := count(); got != 1 {
		t.Errorf("%v errors, want 1", got)
	}
}

func TestStreamGroupWaitsForValkey(t *testing.T) {
	sg := testStreamGroup(hyperv1.ValkeyStreamGroupSpec{Stream: "s", Group: "g", Interval: &metav1.Duration{Duration: time.Minute}})
	r, c := streamGroupFixture(t, sg)
	r.dial = func(context.Context, *hyperv1.Valkey) (valkeyClient.Client, error) {
		t.Fatal("dialed a Valkey that does not exist")
		return nil, nil
	}

	got, res := reconcileStreamGroup(t, r, c)
	if reason := readyReason(got); reason != reasonValkeyNotFound {
		t.Errorf("reason = %q, want %q", reason, reasonValkeyNotFound)
	}
	if res.RequeueAfter != streamGroupNotReadyRetry {
		t.Errorf("requeue = %v, want %v", res.RequeueAfter, streamGroupNotReadyRetry)
	}

	vk := &hyperv1.Valkey{ObjectMeta: metav1.ObjectMeta{Name: "vk", Namespace: "default"}}
	if err := c.Create(context.Background(), vk); err != nil {
		t.Fatal(err)
	}
	got, _ = reconcileStreamGroup(t, r, c)
	if reason := readyReason(got); reason != reasonValkeyNotReady {
		t.Errorf("reason = %q, want %q", reason, reasonValkeyNotReady)
	}
	if got.Status.ObservedGeneration != 1 {
		t.Errorf("observedGeneration = %d, want 1", got.Status.ObservedGeneration)
	}
}
