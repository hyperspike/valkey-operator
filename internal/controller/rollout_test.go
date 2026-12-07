package controller

import (
	"testing"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	hyperv1 "hyperspike.io/valkey-operator/api/v1"
)

func stsWithPartition(replicas int32, partition *int32) *appsv1.StatefulSet {
	sts := &appsv1.StatefulSet{Spec: appsv1.StatefulSetSpec{Replicas: &replicas}}
	sts.Spec.UpdateStrategy = appsv1.StatefulSetUpdateStrategy{Type: appsv1.RollingUpdateStatefulSetStrategyType}
	if partition != nil {
		sts.Spec.UpdateStrategy.RollingUpdate = &appsv1.RollingUpdateStatefulSetStrategy{Partition: partition}
	}
	return sts
}

func TestHoldRollout(t *testing.T) {
	emptyDir := &hyperv1.Valkey{Spec: hyperv1.ValkeySpec{EmptyDir: &corev1.EmptyDirVolumeSource{}}}
	partition := func(s *appsv1.StatefulSet) int32 {
		if s.Spec.UpdateStrategy.RollingUpdate == nil || s.Spec.UpdateStrategy.RollingUpdate.Partition == nil {
			return 0
		}
		return *s.Spec.UpdateStrategy.RollingUpdate.Partition
	}

	// A template change holds every existing pod.
	desired := &appsv1.StatefulSet{}
	holdRollout(emptyDir, stsWithPartition(6, nil), desired, []string{"image"})
	if got := partition(desired); got != 6 {
		t.Fatalf("template change: partition = %d, want 6", got)
	}

	// A mid-rollout partition is kept when only the size changes.
	two := int32(2)
	desired = &appsv1.StatefulSet{}
	holdRollout(emptyDir, stsWithPartition(6, &two), desired, []string{"replicas", "pvcRetentionPolicy"})
	if got := partition(desired); got != 2 {
		t.Fatalf("non-template change: partition = %d, want 2", got)
	}

	// Claims survive a restart: the default rolling update is left alone.
	desired = &appsv1.StatefulSet{}
	holdRollout(&hyperv1.Valkey{}, stsWithPartition(6, nil), desired, []string{"image"})
	if desired.Spec.UpdateStrategy.RollingUpdate != nil {
		t.Fatalf("PVC-backed Valkey got a partition")
	}
}

func TestExporterChange(t *testing.T) {
	base := corev1.Container{Name: Metrics, Image: "x", Env: []corev1.EnvVar{{Name: "A", Value: "1"}}}
	other := base
	other.Env = []corev1.EnvVar{{Name: "A", Value: "2"}}
	if got := exporterChange([]corev1.Container{base}, []corev1.Container{other}); got != "exporter env" {
		t.Fatalf("env change: got %q", got)
	}
	tls := base
	tls.VolumeMounts = []corev1.VolumeMount{{Name: "tls", MountPath: "/certs"}}
	if got := exporterChange([]corev1.Container{base}, []corev1.Container{tls}); got != "exporter volumeMounts" {
		t.Fatalf("volume mount change: got %q", got)
	}
	if got := exporterChange([]corev1.Container{base}, []corev1.Container{base}); got != "" {
		t.Fatalf("no change: got %q", got)
	}
}

func TestRetentionPolicyDropped(t *testing.T) {
	v := &hyperv1.Valkey{ObjectMeta: metav1.ObjectMeta{Generation: 3}}
	if retentionPolicyDropped(v) {
		t.Fatal("no condition: want false")
	}
	v.Status.Conditions = []metav1.Condition{{
		Type: ConditionPVCRetentionPolicyApplied, Status: metav1.ConditionFalse, ObservedGeneration: 3,
	}}
	if !retentionPolicyDropped(v) {
		t.Fatal("dropped for this generation: want true")
	}
	// A spec edit gets one more attempt.
	v.Generation = 4
	if retentionPolicyDropped(v) {
		t.Fatal("new generation: want false")
	}
}

func TestInfoFields(t *testing.T) {
	f := infoFields("# Replication\r\nrole:slave\r\nmaster_link_status:up\r\nmaster_sync_in_progress:0\r\n")
	if f["role"] != "slave" || f["master_link_status"] != "up" || f["master_sync_in_progress"] != "0" {
		t.Fatalf("got %v", f)
	}
}
