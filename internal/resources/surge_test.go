package resources

import (
	"testing"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	hyperv1 "hyperspike.io/valkey-operator/api/v1"
)

func TestSurgeStatefulSet(t *testing.T) {
	vk := &hyperv1.Valkey{ObjectMeta: metav1.ObjectMeta{Name: "vk", Namespace: "ns"}}
	three := int32(3)
	main := &appsv1.StatefulSet{Spec: appsv1.StatefulSetSpec{
		Replicas: &three,
		Template: corev1.PodTemplateSpec{
			ObjectMeta: metav1.ObjectMeta{Labels: MergeLabels(SelectorLabels(vk),
				map[string]string{appsv1.ControllerRevisionHashLabelKey: "rev"})},
			Spec: corev1.PodSpec{
				Containers: []corev1.Container{{Command: []string{"valkey-server",
					"--cluster-announce-hostname", "$(POD_NAME).vk-headless.ns.svc.cluster.local"}}},
				Volumes: []corev1.Volume{{Name: "scripts"}},
			},
		},
	}}
	sts := SurgeStatefulSet(vk, &main.Spec.Template, 3)
	if sts.Name != "vk-surge" || *sts.Spec.Replicas != 3 || sts.Spec.ServiceName != "vk-surge-headless" {
		t.Fatalf("name %s, replicas %d, service %s", sts.Name, *sts.Spec.Replicas, sts.Spec.ServiceName)
	}
	if sts.Spec.UpdateStrategy.Type != appsv1.OnDeleteStatefulSetStrategyType {
		t.Fatal("surge pods must never be rolled")
	}
	l := sts.Spec.Template.Labels
	if l["app.kubernetes.io/component"] != ValkeySurge || l[appsv1.ControllerRevisionHashLabelKey] != "" {
		t.Fatalf("labels %v", l)
	}
	// The main selector must not match the surge pods.
	matches := true
	for k, v := range SelectorLabels(vk) {
		if l[k] != v {
			matches = false
		}
	}
	if matches {
		t.Fatal("main selector matches the surge pods")
	}
	if got := sts.Spec.Template.Spec.Containers[0].Command[2]; got != "$(POD_NAME).vk-surge-headless.ns.svc.cluster.local" {
		t.Fatalf("announce hostname %q", got)
	}
	var data *corev1.Volume
	for i := range sts.Spec.Template.Spec.Volumes {
		if sts.Spec.Template.Spec.Volumes[i].Name == DataVolumeName {
			data = &sts.Spec.Template.Spec.Volumes[i]
		}
	}
	if data == nil || data.EmptyDir == nil || len(sts.Spec.VolumeClaimTemplates) != 0 {
		t.Fatal("surge data must be on an emptyDir")
	}
	if main.Spec.Template.Spec.Containers[0].Command[2] != "$(POD_NAME).vk-headless.ns.svc.cluster.local" {
		t.Fatal("main template modified")
	}
}
