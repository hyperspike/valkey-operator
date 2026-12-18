package controller

import (
	"slices"
	"testing"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/utils/ptr"

	hyperv1 "hyperspike.io/valkey-operator/api/v1"
	"hyperspike.io/valkey-operator/internal/resources"
)

func TestRolloutStrategy(t *testing.T) {
	emptyDir := &corev1.EmptyDirVolumeSource{}
	for _, tc := range []struct {
		name  string
		spec  hyperv1.ValkeySpec
		gated bool
	}{
		// A PVC-backed cluster is gated too: primaries must be failed over first.
		{"cluster", hyperv1.ValkeySpec{}, true},
		{"cluster on emptyDir", hyperv1.ValkeySpec{EmptyDir: emptyDir}, true},
		// A standalone server on a volume has nothing to wait for or hand over to.
		{"standalone", hyperv1.ValkeySpec{Standalone: true}, false},
		{"standalone on emptyDir", hyperv1.ValkeySpec{Standalone: true, EmptyDir: emptyDir}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			vk := &hyperv1.Valkey{Spec: tc.spec}
			if got := gatedRollout(vk); got != tc.gated {
				t.Fatalf("gated = %t", got)
			}
			// A partition in the middle of a rollout is kept; without a gate
			// none may stay, or the pods below it would never be updated.
			want := int32(2)
			if !tc.gated {
				want = 0
			}
			if got := *liveStrategy(vk, stsWithPartition(6, ptr.To(int32(2)))).RollingUpdate.Partition; got != want {
				t.Errorf("live partition = %d, want %d", got, want)
			}
			if got := *liveStrategy(vk, stsWithPartition(6, nil)).RollingUpdate.Partition; got != 0 {
				t.Errorf("without a partition = %d, want 0", got)
			}
		})
	}
	if got := *holdAll(stsWithPartition(6, ptr.To(int32(2)))).RollingUpdate.Partition; got != 6 {
		t.Errorf("holdAll partition = %d, want every pod", got)
	}
}

func TestQuietTemplate(t *testing.T) {
	vk := &hyperv1.Valkey{ObjectMeta: metav1.ObjectMeta{Name: "vk"}}
	live := &corev1.PodTemplateSpec{ObjectMeta: metav1.ObjectMeta{
		Labels:      map[string]string{"team": "a"},
		Annotations: map[string]string{"note": "old", resources.PasswordRevisionAnnotation: "r1"},
	}}
	desired := &corev1.PodTemplateSpec{
		ObjectMeta: metav1.ObjectMeta{
			Labels:      map[string]string{"team": "b"},
			Annotations: map[string]string{"note": "new", resources.UserConfigHashAnnotation: "h"},
		},
		Spec: corev1.PodSpec{NodeSelector: map[string]string{"pool": "db"}},
	}
	got := quietTemplate(vk, live, desired, false)
	if got.Labels["team"] != "a" || got.Annotations["note"] != "old" {
		t.Errorf("copied metadata changed: %v %v", got.Labels, got.Annotations)
	}
	if _, ok := got.Annotations[resources.PasswordRevisionAnnotation]; ok || got.Annotations[resources.UserConfigHashAnnotation] != "h" {
		t.Errorf("rolling annotations kept: %v", got.Annotations)
	}
	if got.Spec.NodeSelector["pool"] != "db" {
		t.Error("a spec change is held back")
	}
	if live.Annotations[resources.PasswordRevisionAnnotation] != "r1" {
		t.Error("the live template was modified")
	}
}

func TestChangedFields(t *testing.T) {
	spec := func(edit func(*appsv1.StatefulSetSpec)) *appsv1.StatefulSetSpec {
		s := &appsv1.StatefulSetSpec{Replicas: ptr.To(int32(3)), Template: corev1.PodTemplateSpec{Spec: corev1.PodSpec{
			Containers: []corev1.Container{{Name: "valkey", Image: "a"}},
		}}}
		if edit != nil {
			edit(s)
		}
		return s
	}
	for _, tc := range []struct {
		edit func(*appsv1.StatefulSetSpec)
		want []string
	}{
		{nil, nil},
		{func(s *appsv1.StatefulSetSpec) { s.Template.Spec.NodeSelector = map[string]string{} }, nil},
		{func(s *appsv1.StatefulSetSpec) { s.Replicas = ptr.To(int32(4)) }, []string{"replicas"}},
		{func(s *appsv1.StatefulSetSpec) {
			s.Template.Spec.Containers[0].Image = "b"
			s.Template.Spec.Containers = append(s.Template.Spec.Containers, corev1.Container{Name: "metrics"})
			s.Template.Spec.Tolerations = []corev1.Toleration{{Key: "db"}}
		}, []string{"containers[metrics] added", "containers[valkey].image", "tolerations"}},
	} {
		got, err := changedFields(spec(nil), spec(tc.edit))
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(got, tc.want) {
			t.Errorf("got %q, want %q", got, tc.want)
		}
	}

	// A dry run's answer has kind and apiVersion on the claim templates,
	// the cache doesn't: no change.
	claim := corev1.PersistentVolumeClaim{ObjectMeta: metav1.ObjectMeta{Name: "valkey-data"}}
	cached, answered := spec(nil), spec(nil)
	cached.VolumeClaimTemplates = []corev1.PersistentVolumeClaim{claim}
	claim.TypeMeta = metav1.TypeMeta{Kind: "PersistentVolumeClaim", APIVersion: "v1"}
	answered.VolumeClaimTemplates = []corev1.PersistentVolumeClaim{claim}
	if got, err := changedFields(cached, answered); err != nil || got != nil {
		t.Errorf("claim templates differing in type meta only: got %q, %v", got, err)
	}
	if cached.VolumeClaimTemplates[0].Kind != "" || answered.VolumeClaimTemplates[0].Kind == "" {
		t.Error("changedFields changed its arguments")
	}
}
