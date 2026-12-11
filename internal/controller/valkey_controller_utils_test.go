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
	"testing"

	"github.com/google/go-cmp/cmp"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
)

func TestSchedulingChanged(t *testing.T) {
	base := corev1.PodSpec{}
	for _, tc := range []struct {
		name    string
		desired corev1.PodSpec
		want    bool
	}{
		{"unchanged", corev1.PodSpec{}, false},
		{"empty node selector", corev1.PodSpec{NodeSelector: map[string]string{}}, false},
		{"node selector", corev1.PodSpec{NodeSelector: map[string]string{"pool": "db"}}, true},
		{"tolerations", corev1.PodSpec{Tolerations: []corev1.Toleration{{Key: "db", Operator: corev1.TolerationOpExists}}}, true},
		{"topology spread", corev1.PodSpec{TopologySpreadConstraints: []corev1.TopologySpreadConstraint{{MaxSkew: 1}}}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := schedulingChanged(&base, &tc.desired); got != tc.want {
				t.Fatalf("schedulingChanged = %v, want %v", got, tc.want)
			}
		})
	}
}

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
	nodes := map[string]*valkeyNode{
		"a": {host: "h1"}, "b": {host: "h1"}, "c": {host: "h2"}, "d": {},
	}
	for range 3 {
		if diff := cmp.Diff(map[string]string{"h1": "z1", "h2": ""}, r.hostZones(context.Background(), nodes)); diff != "" {
			t.Fatalf("zones (-want +got):\n%s", diff)
		}
	}
	if gets != 2 {
		t.Fatalf("want 2 node reads (one per host, missing one cached too), got %d", gets)
	}
}
