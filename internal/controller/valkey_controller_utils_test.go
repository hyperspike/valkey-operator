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
	"errors"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	hyperv1 "hyperspike.io/valkey-operator/api/v1"
	"hyperspike.io/valkey-operator/internal/resources"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
)

func TestHostZonesCaches(t *testing.T) {
	s := runtime.NewScheme()
	if err := corev1.AddToScheme(s); err != nil {
		t.Fatal(err)
	}
	gets := 0
	c := fake.NewClientBuilder().WithScheme(s).WithObjects(&corev1.Node{
		ObjectMeta: metav1.ObjectMeta{Name: "h1", Labels: map[string]string{corev1.LabelTopologyZone: "z1"}},
	}).WithInterceptorFuncs(interceptor.Funcs{
		Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
			gets++
			return c.Get(ctx, key, obj, opts...)
		},
	}).Build()
	r := &ValkeyReconciler{Client: c, Scheme: s}
	pods := make([]corev1.Pod, 4)
	for i, host := range []string{"h1", "h1", "h2", ""} {
		pods[i].Spec.NodeName = host
	}
	for range 3 {
		if diff := cmp.Diff(map[string]string{"h1": "z1", "h2": ""}, r.hostZones(context.Background(), pods)); diff != "" {
			t.Fatalf("zones (-want +got):\n%s", diff)
		}
	}
	if gets != 2 {
		t.Fatalf("want 2 node reads (one per host, missing one cached too), got %d", gets)
	}
}

// TestHostZonesKeepsAZoneOnAFailedRead: a node whose read fails once its
// cache entry has expired keeps the zone read before, rather than an unknown
// one for zoneTTL.
func TestHostZonesKeepsAZoneOnAFailedRead(t *testing.T) {
	s := runtime.NewScheme()
	if err := corev1.AddToScheme(s); err != nil {
		t.Fatal(err)
	}
	fail := false
	c := fake.NewClientBuilder().WithScheme(s).WithObjects(&corev1.Node{
		ObjectMeta: metav1.ObjectMeta{Name: "h1", Labels: map[string]string{corev1.LabelTopologyZone: "z1"}},
	}).WithInterceptorFuncs(interceptor.Funcs{
		Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
			if fail {
				return errors.New("apiserver unavailable")
			}
			return c.Get(ctx, key, obj, opts...)
		},
	}).Build()
	r := &ValkeyReconciler{Client: c, Scheme: s}
	pods := []corev1.Pod{{Spec: corev1.PodSpec{NodeName: "h1"}}}
	if got := r.hostZones(context.Background(), pods)["h1"]; got != "z1" {
		t.Fatalf("zone %q, want z1", got)
	}
	e := r.zones.entries["h1"]
	e.expires = time.Now().Add(-time.Second)
	r.zones.entries["h1"] = e
	fail = true
	if got := r.hostZones(context.Background(), pods)["h1"]; got != "z1" {
		t.Fatalf("zone after a failed read %q, want z1 kept", got)
	}
}

func TestPreserveNodesEnv(t *testing.T) {
	existing := []corev1.EnvVar{{Name: "X"}, {Name: "VALKEY_NODES", Value: "a b c"}}
	desired := []corev1.EnvVar{{Name: "X"}, {Name: "VALKEY_NODES", Value: "a b c d"}}
	preserveNodesEnv(existing, desired)
	if desired[1].Value != "a b c" {
		t.Fatalf("multi-node to multi-node should keep the old value, got %q", desired[1].Value)
	}
	single := []corev1.EnvVar{{Name: "VALKEY_NODES", Value: "a"}}
	desired = []corev1.EnvVar{{Name: "VALKEY_NODES", Value: "a b"}}
	preserveNodesEnv(single, desired)
	if desired[0].Value != "a b" {
		t.Fatalf("leaving single-node mode must update the value, got %q", desired[0].Value)
	}
}

func TestLabelsNilSafe(t *testing.T) {
	l := resources.Labels(&hyperv1.Valkey{ObjectMeta: metav1.ObjectMeta{Name: "vk"}})
	if l["app.kubernetes.io/instance"] != "vk" {
		t.Fatalf("got %v", l)
	}
}

func TestMergeLabelsDoesNotMutate(t *testing.T) {
	shared := map[string]string{"team": "b"}
	got := resources.MergeLabels(shared, map[string]string{"team": "a", "x": "y"})
	if shared["team"] != "b" || len(shared) != 1 {
		t.Fatalf("input was modified: %v", shared)
	}
	if got["team"] != "a" || got["x"] != "y" {
		t.Fatalf("got %v", got)
	}
}

// TestHostZonesForgetsAZone: a node that is gone has no zone, and one whose
// reads keep failing loses the zone read before after zoneStale.
func TestHostZonesForgetsAZone(t *testing.T) {
	s := runtime.NewScheme()
	if err := corev1.AddToScheme(s); err != nil {
		t.Fatal(err)
	}
	var fail error
	c := fake.NewClientBuilder().WithScheme(s).WithObjects(&corev1.Node{
		ObjectMeta: metav1.ObjectMeta{Name: "h1", Labels: map[string]string{corev1.LabelTopologyZone: "z1"}},
	}).WithInterceptorFuncs(interceptor.Funcs{
		Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
			if fail != nil {
				return fail
			}
			return c.Get(ctx, key, obj, opts...)
		},
	}).Build()
	pods := []corev1.Pod{{Spec: corev1.PodSpec{NodeName: "h1"}}}
	for _, tc := range []struct {
		name string
		err  error
		age  time.Duration
		want string
	}{
		{"read fails", errors.New("apiserver unavailable"), zoneTTL, "z1"},
		{"read fails past zoneStale", errors.New("apiserver unavailable"), zoneStale, ""},
		{"node gone", apierrors.NewNotFound(corev1.Resource("nodes"), "h1"), zoneTTL, ""},
	} {
		r := &ValkeyReconciler{Client: c, Scheme: s}
		fail = nil
		if got := r.hostZones(context.Background(), pods)["h1"]; got != "z1" {
			t.Fatalf("%s: zone %q, want z1", tc.name, got)
		}
		e := r.zones.entries["h1"]
		e.expires, e.read = time.Now().Add(-time.Second), time.Now().Add(-tc.age)
		r.zones.entries["h1"] = e
		fail = tc.err
		if got := r.hostZones(context.Background(), pods)["h1"]; got != tc.want {
			t.Errorf("%s: zone %q, want %q", tc.name, got, tc.want)
		}
	}
}
