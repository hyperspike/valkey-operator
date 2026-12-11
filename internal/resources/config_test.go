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

package resources

import (
	"slices"
	"strings"
	"testing"

	hyperspikeiov1 "hyperspike.io/valkey-operator/api/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func TestResolveEndpointType(t *testing.T) {
	tests := []struct {
		name     string
		spec     hyperspikeiov1.ValkeySpec
		expected string
	}{
		{
			name:     "defaults to ip when nothing is set",
			spec:     hyperspikeiov1.ValkeySpec{},
			expected: "ip",
		},
		{
			name:     "respects ClusterPreferredEndpointType=hostname",
			spec:     hyperspikeiov1.ValkeySpec{ClusterPreferredEndpointType: "hostname"},
			expected: "hostname",
		},
		{
			name:     "respects ClusterPreferredEndpointType=ip explicitly",
			spec:     hyperspikeiov1.ValkeySpec{ClusterPreferredEndpointType: "ip"},
			expected: "ip",
		},
		{
			name:     "TLS overrides ClusterPreferredEndpointType to hostname",
			spec:     hyperspikeiov1.ValkeySpec{TLS: true, ClusterPreferredEndpointType: "ip"},
			expected: "hostname",
		},
		{
			name:     "TLS implies hostname even when ClusterPreferredEndpointType is unset",
			spec:     hyperspikeiov1.ValkeySpec{TLS: true},
			expected: "hostname",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			valkey := &hyperspikeiov1.Valkey{
				ObjectMeta: metav1.ObjectMeta{Name: "test", Namespace: "default"},
				Spec:       tt.spec,
			}
			result := resolveEndpointType(valkey)
			if result != tt.expected {
				t.Errorf("resolveEndpointType() = %q, want %q", result, tt.expected)
			}
		})
	}
}

func TestRenderValkeyConfModulesAndExtraConfig(t *testing.T) {
	valkey := &hyperspikeiov1.Valkey{
		ObjectMeta: metav1.ObjectMeta{Name: "test", Namespace: "default"},
		Spec: hyperspikeiov1.ValkeySpec{
			Modules: []hyperspikeiov1.ModuleConfig{
				{Path: "/usr/lib/valkey/libsearch.so", Args: []string{"--use-coordinator"}},
				{Path: "/usr/lib/valkey/libjson.so"},
			},
			ExtraConfig: "maxmemory 2gb\nmaxmemory-policy allkeys-lru",
		},
	}
	conf, err := ValkeyConf(valkey, PersistenceConf{})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"\nloadmodule /usr/lib/valkey/libsearch.so --use-coordinator\n",
		"\nloadmodule /usr/lib/valkey/libjson.so\n",
		"\nmaxmemory 2gb\nmaxmemory-policy allkeys-lru\n",
	} {
		if !strings.Contains(conf, want) {
			t.Errorf("rendered valkey.conf is missing %q", want)
		}
	}
	// extraConfig must come last so its directives win over the defaults.
	if strings.LastIndex(conf, "maxmemory-policy") < strings.LastIndex(conf, "cluster-preferred-endpoint-type") {
		t.Error("extraConfig is not rendered after the operator's own directives")
	}

	plain, err := ValkeyConf(&hyperspikeiov1.Valkey{ObjectMeta: metav1.ObjectMeta{Name: "test"}}, PersistenceConf{})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(plain, "\nloadmodule ") {
		t.Error("loadmodule rendered without any modules")
	}
}

// Renewed certificates are only picked up without a restart when Valkey is
// told to watch them.
func TestRenderValkeyConfTLSAutoReload(t *testing.T) {
	for _, tls := range []bool{false, true} {
		conf, err := ValkeyConf(&hyperspikeiov1.Valkey{ObjectMeta: metav1.ObjectMeta{Name: "test"}, Spec: hyperspikeiov1.ValkeySpec{TLS: tls}}, PersistenceConf{})
		if err != nil {
			t.Fatal(err)
		}
		if got := strings.Contains(conf, "\ntls-auto-reload-interval 60\n"); got != tls {
			t.Errorf("tls=%v: tls-auto-reload-interval present=%v", tls, got)
		}
	}
}

func TestRenderValkeyConfEndpointType(t *testing.T) {
	tests := []struct {
		spec hyperspikeiov1.ValkeySpec
		want string
	}{
		{hyperspikeiov1.ValkeySpec{ClusterPreferredEndpointType: "ip"}, "ip"},
		{hyperspikeiov1.ValkeySpec{ClusterPreferredEndpointType: "hostname"}, "hostname"},
		{hyperspikeiov1.ValkeySpec{TLS: true, ClusterPreferredEndpointType: "ip"}, "hostname"},
	}
	for _, tt := range tests {
		conf, err := ValkeyConf(&hyperspikeiov1.Valkey{ObjectMeta: metav1.ObjectMeta{Name: "test"}, Spec: tt.spec}, PersistenceConf{})
		if err != nil {
			t.Fatal(err)
		}
		if line := "\ncluster-preferred-endpoint-type " + tt.want + "\n"; !strings.Contains(conf, line) {
			t.Errorf("spec %+v: conf missing %q", tt.spec, strings.TrimSpace(line))
		}
	}
}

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
			conf, err := ValkeyConf(&hyperspikeiov1.Valkey{
				ObjectMeta: metav1.ObjectMeta{Name: "test"},
				Spec:       hyperspikeiov1.ValkeySpec{Standalone: standalone, TLS: tls, ClusterPreferredEndpointType: "ip"},
			}, PersistenceConf{})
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
