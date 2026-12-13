package resources

import (
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	hyperv1 "hyperspike.io/valkey-operator/api/v1"
	globalcfg "hyperspike.io/valkey-operator/cfg"
)

func perNodeValkey() *hyperv1.Valkey {
	return &hyperv1.Valkey{ObjectMeta: metav1.ObjectMeta{Name: "cache", Namespace: "ns"},
		Spec: hyperv1.ValkeySpec{Shards: 2, Replicas: 1, WorkloadModel: hyperv1.WorkloadPerNode}}
}

func TestPerNodeNames(t *testing.T) {
	vk := perNodeValkey()
	if got := PodName(vk, 3); got != "cache-3-0" {
		t.Errorf("PodName = %s", got)
	}
	if got := DataClaimName(vk, 3); got != "valkey-data-cache-3" {
		t.Errorf("DataClaimName = %s", got)
	}
	shared := vk.DeepCopy()
	shared.Spec.WorkloadModel = ""
	if got := PodName(shared, 3); got != "cache-3" {
		t.Errorf("shared PodName = %s", got)
	}
	// The shared StatefulSet's claim template names the same claim.
	if got := DataClaimName(shared, 3); got != DataVolumeName+"-cache-3" {
		t.Errorf("shared DataClaimName = %s", got)
	}
}

func TestNodeStatefulSet(t *testing.T) {
	vk := perNodeValkey()
	shared := StatefulSet(vk, StatefulSetOptions{Config: &globalcfg.Config{ValkeyImage: "valkey:test"}})
	sts := NodeStatefulSet(vk, shared, 2)
	if sts.Name != "cache-2" || *sts.Spec.Replicas != 1 || sts.Spec.ServiceName != "cache-headless" {
		t.Fatalf("name %s, replicas %d, service %s", sts.Name, *sts.Spec.Replicas, sts.Spec.ServiceName)
	}
	if sts.Spec.Selector.MatchLabels[NodeLabel] != "2" || sts.Spec.Template.Labels[NodeLabel] != "2" || sts.Labels[NodeLabel] != "2" {
		t.Errorf("node label: selector %v, template %v, object %v", sts.Spec.Selector.MatchLabels, sts.Spec.Template.Labels, sts.Labels)
	}
	if len(sts.Spec.VolumeClaimTemplates) != 0 || sts.Spec.PersistentVolumeClaimRetentionPolicy != nil {
		t.Error("the operator makes the claims, not the StatefulSet")
	}
	var data *corev1.Volume
	for i, v := range sts.Spec.Template.Spec.Volumes {
		if v.Name == DataVolumeName {
			data = &sts.Spec.Template.Spec.Volumes[i]
		}
	}
	if data == nil || data.PersistentVolumeClaim == nil || data.PersistentVolumeClaim.ClaimName != "valkey-data-cache-2" {
		t.Errorf("data volume: %+v", data)
	}
	// The shared one is left as it was.
	if shared.Spec.Template.Labels[NodeLabel] != "" || len(shared.Spec.VolumeClaimTemplates) != 1 {
		t.Error("NodeStatefulSet changed the shared StatefulSet")
	}
	// The probes see the pods' real names.
	for _, e := range sts.Spec.Template.Spec.Containers[0].Env {
		if e.Name == "VALKEY_NODES" && !strings.HasPrefix(e.Value, "cache-0-0.cache-headless ") {
			t.Errorf("VALKEY_NODES = %s", e.Value)
		}
	}
	// A surge pod is no node.
	surge := SurgeStatefulSet(vk, &sts.Spec.Template, 2)
	if _, ok := surge.Spec.Template.Labels[NodeLabel]; ok {
		t.Error("the surge pods carry a node label")
	}
	for _, v := range surge.Spec.Template.Spec.Volumes {
		if v.Name == DataVolumeName && v.EmptyDir == nil {
			t.Error("the surge pods mount a node's claim")
		}
	}
}

func TestNodeClaim(t *testing.T) {
	vk := perNodeValkey()
	c := NodeClaim(vk, 1)
	if c.Name != "valkey-data-cache-1" || c.Namespace != "ns" || c.Labels[NodeLabel] != "1" || c.Labels["app.kubernetes.io/instance"] != "cache" {
		t.Errorf("claim %s/%s labels %v", c.Namespace, c.Name, c.Labels)
	}
	if _, ok := c.Spec.Resources.Requests[corev1.ResourceStorage]; !ok {
		t.Error("no storage request")
	}
}

func TestExternalServicePerNode(t *testing.T) {
	vk := perNodeValkey()
	vk.Spec.ExternalAccess = &hyperv1.ExternalAccess{Enabled: true, Type: "LoadBalancer"}
	svc := ExternalService(vk, 1)
	if svc.Spec.Selector[NodeLabel] != "1" {
		t.Errorf("selector %v", svc.Spec.Selector)
	}
	if _, ok := svc.Spec.Selector["apps.kubernetes.io/pod-index"]; ok {
		t.Error("every PerNode pod has pod-index 0")
	}
}
