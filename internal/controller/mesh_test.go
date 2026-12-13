package controller

import (
	"slices"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	hyperv1 "hyperspike.io/valkey-operator/api/v1"
	globalcfg "hyperspike.io/valkey-operator/cfg"
	"hyperspike.io/valkey-operator/internal/resources"
)

// Announcing the pod IP alone restarts no pod: a live template without it
// is compared against the desired one less the flags and POD_IP.
func TestLegacyAnnounceTemplate(t *testing.T) {
	vk := &hyperv1.Valkey{ObjectMeta: metav1.ObjectMeta{Name: "cache", Namespace: "apps"}}
	desired := &resources.StatefulSet(vk, resources.StatefulSetOptions{Config: &globalcfg.Config{}}).Spec.Template
	if !announcesIP(desired) {
		t.Fatal("the desired template doesn't announce the pod IP")
	}
	legacy := legacyAnnounceTemplate(desired)
	if announcesIP(legacy) {
		t.Fatal("the legacy template still announces the pod IP")
	}
	c := legacy.Spec.Containers[0]
	if slices.Contains(c.Command, "--cluster-announce-ip") || slices.Contains(c.Command, "--replica-announce-ip") {
		t.Errorf("legacy command %v", c.Command)
	}

	// quietTemplate takes a live template from before for unchanged.
	if got := quietTemplate(vk, legacy, desired, false); !slices.Equal(got.Spec.Containers[0].Command, c.Command) ||
		len(got.Spec.Containers[0].Env) != len(c.Env) {
		t.Errorf("quiet template %v", got.Spec.Containers[0])
	}
	// And one that announces it already as it is.
	if got := quietTemplate(vk, desired, desired, false); !announcesIP(got) {
		t.Error("quiet template dropped the announce flags of a live template that has them")
	}
}

// A podMetadata change rolls the pods, unlike a change to the Valkey's
// own labels: the hash annotation survives quietTemplate.
func TestQuietTemplatePodMetadata(t *testing.T) {
	vk := &hyperv1.Valkey{ObjectMeta: metav1.ObjectMeta{Name: "cache", Namespace: "apps"}}
	live := &resources.StatefulSet(vk, resources.StatefulSetOptions{Config: &globalcfg.Config{}}).Spec.Template
	vk.Spec.PodMetadata = &hyperv1.PodMetadata{Labels: map[string]string{"sidecar.istio.io/inject": "true"}}
	desired := &resources.StatefulSet(vk, resources.StatefulSetOptions{Config: &globalcfg.Config{}}).Spec.Template
	got := quietTemplate(vk, live, desired, false)
	if got.Annotations[resources.PodMetadataHashAnnotation] == "" {
		t.Error("podMetadata hash dropped: the change wouldn't roll the pods")
	}
	vk.Spec.PodMetadata = nil
	if got := quietTemplate(vk, desired, live, false); got.Annotations[resources.PodMetadataHashAnnotation] != "" {
		t.Error("removing podMetadata doesn't drop the hash")
	}
}

func hasPort(ports []int32, p int32) bool { return slices.Contains(ports, p) }

// With serviceMesh IstioAmbient every rule of every policy type also opens
// HBONE, which ambient delivers all in-mesh traffic to; without it none do.
func TestNetworkPolicyIstioAmbient(t *testing.T) {
	for _, mesh := range []hyperv1.ServiceMeshType{"", hyperv1.ServiceMeshNone, hyperv1.ServiceMeshIstioAmbient} {
		want := mesh == hyperv1.ServiceMeshIstioAmbient
		vk := netpolValkey(hyperv1.NetworkPolicyKubernetes)
		vk.Spec.Prometheus = true
		vk.Spec.NetworkPolicy.ServiceMesh = mesh
		vk.Spec.ExternalAccess = &hyperv1.ExternalAccess{Enabled: true, Type: resources.LoadBalancer}
		rules := desiredPolicyRules(vk, nil, "valkey-operator-system")

		k8s := kubernetesPolicySpec(vk, rules)
		for i, r := range k8s.Ingress {
			var ports []int32
			for _, p := range r.Ports {
				ports = append(ports, p.Port.IntVal)
			}
			if hasPort(ports, hbonePort) != want {
				t.Errorf("mesh %q: Kubernetes rule %d ports %v", mesh, i, ports)
			}
		}
		calico := calicoPolicySpecFor(vk, rules)
		for i, r := range calico.Ingress {
			if slices.Contains(r.Destination.Ports, int64(hbonePort)) != want {
				t.Errorf("mesh %q: Calico rule %d ports %v", mesh, i, r.Destination.Ports)
			}
		}
		cilium := ciliumPolicySpecFor(vk, rules)
		for i, r := range cilium.Ingress {
			found := slices.ContainsFunc(r.ToPorts[0].Ports, func(p ciliumPort) bool { return p.Port == "15008" })
			if found != want {
				t.Errorf("mesh %q: Cilium rule %d ports %v", mesh, i, r.ToPorts)
			}
		}
		if len(k8s.Ingress) < 4 {
			t.Fatalf("expected peer, operator, client, metrics and open rules, got %d", len(k8s.Ingress))
		}
	}
}
