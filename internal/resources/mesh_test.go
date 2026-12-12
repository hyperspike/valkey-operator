package resources

import (
	"slices"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	hyperv1 "hyperspike.io/valkey-operator/api/v1"
	globalcfg "hyperspike.io/valkey-operator/cfg"
)

// Every node announces its pod IP, so a service mesh sidecar, which
// connects from 127.0.0.6, can't change the address its peers and its
// primary list it at. A global member announces its own addresses instead.
func TestAnnounceIP(t *testing.T) {
	ip := "$(" + PodIPEnvName + ")"
	pair := func(cmd []string, flag string) bool {
		i := slices.Index(cmd, flag)
		return i >= 0 && i+1 < len(cmd) && cmd[i+1] == ip
	}
	vk := &hyperv1.Valkey{ObjectMeta: metav1.ObjectMeta{Name: "vk", Namespace: "ns"}}
	for name, spec := range map[string]hyperv1.ValkeySpec{
		"cluster":  {},
		"hostname": {ClusterPreferredEndpointType: "hostname"},
		"tls":      {TLS: true},
	} {
		v := vk.DeepCopy()
		v.Spec = spec
		cmd := Command(v, nil)
		if !pair(cmd, "--cluster-announce-ip") || !pair(cmd, "--replica-announce-ip") {
			t.Errorf("%s: no pod IP announced: %v", name, cmd)
		}
		if got := WithoutAnnounceIP(cmd); pair(got, "--cluster-announce-ip") || pair(got, "--replica-announce-ip") ||
			len(got) != len(cmd)-4 {
			t.Errorf("%s: WithoutAnnounceIP(%v) = %v", name, cmd, got)
		}
	}

	alone := vk.DeepCopy()
	alone.Spec.Standalone = true
	if cmd := Command(alone, nil); slices.Contains(cmd, "--cluster-announce-ip") || !pair(cmd, "--replica-announce-ip") {
		t.Errorf("standalone: %v", cmd)
	}

	if cmd := Command(vk, &Global{LocalDomain: "east.example"}); slices.Contains(cmd, ip) {
		t.Errorf("global member announces its pod IP: %v", cmd)
	}

	// The variable the flags expand is set.
	sts := StatefulSet(vk, StatefulSetOptions{Config: &globalcfg.Config{}})
	c := sts.Spec.Template.Spec.Containers[0]
	i := slices.IndexFunc(c.Env, func(e corev1.EnvVar) bool { return e.Name == PodIPEnvName })
	if i < 0 || c.Env[i].ValueFrom == nil || c.Env[i].ValueFrom.FieldRef.FieldPath != "status.podIP" {
		t.Errorf("no %s from status.podIP in %v", PodIPEnvName, c.Env)
	}
}

// podMetadata goes on the Valkey pods only, can't take over the labels the
// StatefulSet selects its pods by, and rolls the pods when it changes.
func TestPodMetadata(t *testing.T) {
	vk := &hyperv1.Valkey{ObjectMeta: metav1.ObjectMeta{Name: "vk", Namespace: "ns", Labels: map[string]string{"team": "a"}}}
	plain := StatefulSet(vk, StatefulSetOptions{Config: &globalcfg.Config{}})
	if _, ok := plain.Spec.Template.Annotations[PodMetadataHashAnnotation]; ok {
		t.Error("hash annotation without podMetadata")
	}

	vk.Spec.PodMetadata = &hyperv1.PodMetadata{
		Labels: map[string]string{
			"sidecar.istio.io/inject":     "true",
			"app.kubernetes.io/instance":  "other",
			"app.kubernetes.io/component": "other",
		},
		Annotations: map[string]string{
			"proxy.istio.io/config":    "{}",
			PasswordRevisionAnnotation: "x",
			PodMetadataHashAnnotation:  "bogus",
		},
	}
	sts := StatefulSet(vk, StatefulSetOptions{Config: &globalcfg.Config{}})
	tmpl := sts.Spec.Template
	if tmpl.Labels["sidecar.istio.io/inject"] != "true" || tmpl.Labels["team"] != "a" {
		t.Errorf("pod labels %v", tmpl.Labels)
	}
	for k, v := range sts.Spec.Selector.MatchLabels {
		if tmpl.Labels[k] != v {
			t.Errorf("podMetadata overrode selector label %s: %q", k, tmpl.Labels[k])
		}
	}
	if tmpl.Annotations["proxy.istio.io/config"] != "{}" || tmpl.Annotations[PodMetadataHashAnnotation] == "" {
		t.Errorf("pod annotations %v", tmpl.Annotations)
	}
	if tmpl.Annotations[PasswordRevisionAnnotation] == "x" || tmpl.Annotations[PodMetadataHashAnnotation] == "bogus" {
		t.Errorf("podMetadata set an operator annotation: %v", tmpl.Annotations)
	}
	if _, ok := sts.Labels["sidecar.istio.io/inject"]; ok {
		t.Error("podMetadata labels on the StatefulSet itself")
	}
	if _, ok := ClientService(vk).Labels["sidecar.istio.io/inject"]; ok {
		t.Error("podMetadata labels on the Service")
	}

	changed := vk.DeepCopy()
	changed.Spec.PodMetadata.Labels["sidecar.istio.io/inject"] = "false"
	if podAnnotations(changed)[PodMetadataHashAnnotation] == tmpl.Annotations[PodMetadataHashAnnotation] {
		t.Error("hash unchanged by a new label value")
	}
	moved := vk.DeepCopy()
	moved.Spec.PodMetadata.Annotations = map[string]string{"sidecar.istio.io/inject": "true"}
	moved.Spec.PodMetadata.Labels = map[string]string{"proxy.istio.io/config": "{}"}
	if podAnnotations(moved)[PodMetadataHashAnnotation] == podMetadataHash(&hyperv1.PodMetadata{
		Labels: map[string]string{"sidecar.istio.io/inject": "true"}, Annotations: map[string]string{"proxy.istio.io/config": "{}"}}) {
		t.Error("hash doesn't tell labels from annotations")
	}
}

func TestProxyPodMetadata(t *testing.T) {
	vk := &hyperv1.Valkey{ObjectMeta: metav1.ObjectMeta{Name: "vk", Namespace: "ns"},
		Spec: hyperv1.ValkeySpec{ExternalAccess: &hyperv1.ExternalAccess{Enabled: true, Type: "Proxy",
			Proxy: &hyperv1.ProxySettings{PodMetadata: &hyperv1.PodMetadata{
				Labels:      map[string]string{"sidecar.istio.io/inject": "false", "app.kubernetes.io/component": "x"},
				Annotations: map[string]string{"a": "b", PasswordRevisionAnnotation: "x"},
			}}}}}
	d := ProxyDeployment(vk)
	tmpl := d.Spec.Template
	if tmpl.Labels["sidecar.istio.io/inject"] != "false" || tmpl.Annotations["a"] != "b" {
		t.Errorf("proxy pod metadata %v %v", tmpl.Labels, tmpl.Annotations)
	}
	for k, v := range d.Spec.Selector.MatchLabels {
		if tmpl.Labels[k] != v {
			t.Errorf("podMetadata overrode proxy selector label %s: %q", k, tmpl.Labels[k])
		}
	}
	if _, ok := tmpl.Annotations[PasswordRevisionAnnotation]; ok {
		t.Error("proxy podMetadata set an operator annotation")
	}
	if _, ok := d.Labels["sidecar.istio.io/inject"]; ok {
		t.Error("podMetadata labels on the Deployment itself")
	}
}

// Every Service port says its protocol, so a mesh doesn't sniff it.
func TestAppProtocol(t *testing.T) {
	vk := &hyperv1.Valkey{ObjectMeta: metav1.ObjectMeta{Name: "vk", Namespace: "ns"},
		Spec: hyperv1.ValkeySpec{ExternalAccess: &hyperv1.ExternalAccess{Enabled: true, Type: "LoadBalancer"}}}
	for _, svc := range []*corev1.Service{ClientService(vk), HeadlessService(vk), MetricsService(vk), ExternalService(vk, 0), ProxyService(vk), SurgeService(vk)} {
		for _, p := range svc.Spec.Ports {
			want := "tcp"
			if p.Port == 9121 {
				want = "http"
			}
			if p.AppProtocol == nil || *p.AppProtocol != want {
				t.Errorf("%s port %s: appProtocol %v, want %s", svc.Name, p.Name, p.AppProtocol, want)
			}
		}
	}
}
