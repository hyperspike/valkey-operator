package controller

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/tools/events"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/yaml"

	hyperv1 "hyperspike.io/valkey-operator/api/v1"
)

// TestProxyEnvoyConfig renders the Envoy proxy config the operator generates.
// Set ENVOY_DUMP_DIR to also write it out, then validate it with
// `envoy --mode validate -c <file>` when bumping DefaultProxyImage.
func TestProxyEnvoyConfig(t *testing.T) {
	for _, tls := range []bool{false, true} {
		s := runtime.NewScheme()
		if err := corev1.AddToScheme(s); err != nil {
			t.Fatal(err)
		}
		if err := hyperv1.AddToScheme(s); err != nil {
			t.Fatal(err)
		}
		vk := &hyperv1.Valkey{ObjectMeta: metav1.ObjectMeta{Name: "vk", Namespace: "default", UID: "u"},
			Spec: hyperv1.ValkeySpec{Shards: 3, TLS: tls}}
		c := fake.NewClientBuilder().WithScheme(s).WithObjects(vk, &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Name: "vk", Namespace: "default"},
			Data:       map[string][]byte{"password": []byte("pw")},
		}).Build()
		r := &ValkeyReconciler{Client: c, Scheme: s, Recorder: events.NewFakeRecorder(10)}
		if err := r.upsertExternalAccessProxySecret(context.Background(), vk); err != nil {
			t.Fatal(err)
		}
		sec := &corev1.Secret{}
		if err := c.Get(context.Background(), types.NamespacedName{Namespace: "default", Name: "vk-proxy"}, sec); err != nil {
			t.Fatal(err)
		}
		cfg := string(sec.Data["envoy.yaml"])

		var parsed map[string]any
		if err := yaml.Unmarshal([]byte(cfg), &parsed); err != nil {
			t.Fatalf("tls=%v: generated envoy config is not valid YAML: %v", tls, err)
		}
		if strings.Contains(cfg, "downstream_auth_password:") {
			t.Errorf("tls=%v: uses deprecated downstream_auth_password", tls)
		}
		if !strings.Contains(cfg, "downstream_auth_passwords:") {
			t.Errorf("tls=%v: missing downstream_auth_passwords", tls)
		}
		if tls && !strings.Contains(cfg, "require_client_certificate: false") {
			t.Errorf("TLS listener must set require_client_certificate explicitly")
		}
		checkProxyTLS(t, tls, cfg, parsed, sec.Data)
		sds := proxySDSSecrets()

		if dir := os.Getenv("ENVOY_DUMP_DIR"); dir != "" {
			name := map[bool]string{false: "envoy-plain.yaml", true: "envoy-tls.yaml"}[tls]
			if err := os.WriteFile(filepath.Join(dir, name), sec.Data["envoy.yaml"], 0o600); err != nil {
				t.Fatal(err)
			}
			if tls {
				for name := range sds {
					if err := os.WriteFile(filepath.Join(dir, name+".yaml"), sec.Data[name+".yaml"], 0o600); err != nil {
						t.Fatal(err)
					}
				}
			}
		}
	}
}

// checkProxyTLS checks the proxy's certificates are loaded so Envoy can both
// start and pick up renewals.
func checkProxyTLS(t *testing.T, tls bool, cfg string, parsed map[string]any, data map[string][]byte) {
	t.Helper()
	// Envoy only reloads renewed certificates delivered via SDS, so the
	// listener's may not be inline. The upstream CA must be: SDS secrets
	// load only after the clusters initialize, which the redis cluster
	// can't do without its CA.
	listener, upstream, _ := strings.Cut(cfg, "  clusters:")
	if strings.Contains(listener, "tls_certificates:") || strings.Contains(listener, "trusted_ca:") {
		t.Errorf("tls=%v: listener certificates configured inline are never reloaded", tls)
	}
	if tls && (strings.Contains(upstream, "sds_config") || !strings.Contains(upstream, "trusted_ca:")) {
		t.Errorf("upstream CA must be inline, or the proxy never finishes starting")
	}
	// Envoy refuses to start an SDS config without a node id and cluster.
	if node, _ := parsed["node"].(map[string]any); node["id"] == nil || node["cluster"] == nil {
		t.Errorf("tls=%v: envoy.yaml must set node.id and node.cluster", tls)
	}
	sds := proxySDSSecrets()
	for name := range sds {
		file := name + ".yaml"
		body, ok := data[file]
		if ok != tls {
			t.Errorf("tls=%v: SDS file %s present=%v", tls, file, ok)
			continue
		}
		if !tls {
			continue
		}
		if !strings.Contains(cfg, "path: "+proxySDSMountPath+"/"+file) {
			t.Errorf("envoy.yaml does not load %s", file)
		}
		var res struct {
			Resources []map[string]any `json:"resources"`
		}
		if err := yaml.Unmarshal(body, &res); err != nil {
			t.Fatalf("%s is not valid YAML: %v", file, err)
		}
		if len(res.Resources) != 1 || res.Resources[0]["name"] != name {
			t.Errorf("%s: want one Secret named %q, got %v", file, name, res.Resources)
			continue
		}
		if !strings.Contains(string(body), "watched_directory:") {
			t.Errorf("%s does not watch its certificate directory", file)
		}
	}
}
