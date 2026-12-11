package controller

import (
	"testing"

	corev1 "k8s.io/api/core/v1"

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
