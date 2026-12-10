package controller

import (
	"slices"
	"strings"
	"testing"

	hyperspikeiov1 "hyperspike.io/valkey-operator/api/v1"
	globalcfg "hyperspike.io/valkey-operator/cfg"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// confDirectives returns the conf's non-comment lines that start with name.
func confDirectives(conf, name string) []string {
	var out []string
	for _, line := range strings.Split(conf, "\n") {
		if strings.HasPrefix(line, name+" ") {
			out = append(out, line)
		}
	}
	return out
}

func TestRenderValkeyConfStandalone(t *testing.T) {
	for _, tls := range []bool{false, true} {
		render := func(standalone bool) string {
			conf, err := renderValkeyConf(&hyperspikeiov1.Valkey{
				ObjectMeta: metav1.ObjectMeta{Name: "test"},
				Spec:       hyperspikeiov1.ValkeySpec{Standalone: standalone, TLS: tls, ClusterPreferredEndpointType: "ip"},
			})
			if err != nil {
				t.Fatal(err)
			}
			return conf
		}

		standalone := render(true)
		if got := confDirectives(standalone, "cluster-enabled"); !slices.Equal(got, []string{"cluster-enabled no"}) {
			t.Errorf("tls=%v standalone cluster-enabled = %q", tls, got)
		}
		for _, d := range []string{"cluster-config-file", "cluster-preferred-endpoint-type", "tls-cluster"} {
			if got := confDirectives(standalone, d); len(got) != 0 {
				t.Errorf("tls=%v standalone conf sets %q", tls, got)
			}
		}

		cluster := render(false)
		want := map[string]string{
			"cluster-enabled":                 "cluster-enabled yes",
			"cluster-config-file":             "cluster-config-file /data/nodes.conf",
			"cluster-preferred-endpoint-type": "cluster-preferred-endpoint-type hostname",
		}
		if !tls {
			want["cluster-preferred-endpoint-type"] = "cluster-preferred-endpoint-type ip"
		} else {
			want["tls-cluster"] = "tls-cluster yes"
		}
		for d, line := range want {
			if got := confDirectives(cluster, d); !slices.Equal(got, []string{line}) {
				t.Errorf("tls=%v cluster %s = %q, want %q", tls, d, got, line)
			}
		}
	}
}

// The standalone pod count must not depend on the in-memory spec: every
// Status().Update decodes the stored spec (nodes defaults to 3) back into it.
func TestStandaloneRunsOnePodWhateverTheSpec(t *testing.T) {
	r := &ValkeyReconciler{GlobalConfig: &globalcfg.Config{ValkeyImage: "valkey", SidecarImage: "sidecar", Nodes: 3}}
	v := &hyperspikeiov1.Valkey{ObjectMeta: metav1.ObjectMeta{Name: "vk"}, Spec: hyperspikeiov1.ValkeySpec{Standalone: true, Shards: 3}}
	if err := r.validateValkeySpec(v); err != nil {
		t.Fatal(err)
	}
	// Simulate a status update restoring the stored spec.
	v.Spec.Shards = 5
	if got := podCount(v); got != 1 {
		t.Errorf("standalone podCount = %d, want 1", got)
	}
	if got := shardCount(v); got != 1 {
		t.Errorf("standalone shardCount = %d, want 1", got)
	}
	if got := getNodeNames(v); len(strings.Fields(got)) != 1 {
		t.Errorf("standalone VALKEY_NODES = %q, want one node", got)
	}

	c := &hyperspikeiov1.Valkey{ObjectMeta: metav1.ObjectMeta{Name: "vk"}, Spec: hyperspikeiov1.ValkeySpec{Shards: 3, Replicas: 1}}
	if err := r.validateValkeySpec(c); err != nil {
		t.Fatal(err)
	}
	if got := podCount(c); got != 6 {
		t.Errorf("cluster podCount = %d, want 6", got)
	}
}

func TestValkeyCommandStandaloneNoAnnounce(t *testing.T) {
	cmd := valkeyCommand(&hyperspikeiov1.Valkey{
		ObjectMeta: metav1.ObjectMeta{Name: "cache", Namespace: "apps"},
		Spec:       hyperspikeiov1.ValkeySpec{Standalone: true, TLS: true, ClusterDomain: "cluster.local"},
	})
	if slices.Contains(cmd, "--cluster-announce-hostname") {
		t.Errorf("standalone command announces a cluster hostname: %v", cmd)
	}
}
