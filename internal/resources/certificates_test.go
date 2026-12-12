package resources

import (
	"slices"
	"strings"
	"testing"

	certv1 "github.com/cert-manager/cert-manager/pkg/apis/certmanager/v1"
	cmetav1 "github.com/cert-manager/cert-manager/pkg/apis/meta/v1"
	"github.com/google/go-cmp/cmp"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	hyperv1 "hyperspike.io/valkey-operator/api/v1"
	globalcfg "hyperspike.io/valkey-operator/cfg"
)

//nolint:staticcheck // SA1019: covers the deprecated issuer fields.
func TestIssuerRefs(t *testing.T) {
	ref := &hyperv1.IssuerRef{Name: "pca", Kind: "AWSPCAClusterIssuer", Group: "awspca.cert-manager.io"}
	want := cmetav1.IssuerReference{Name: "pca", Kind: "AWSPCAClusterIssuer", Group: "awspca.cert-manager.io"}
	cases := []struct {
		name          string
		spec          hyperv1.ValkeySpec
		server, proxy cmetav1.IssuerReference
	}{
		{
			name:   "deprecated fields",
			spec:   hyperv1.ValkeySpec{CertIssuer: "ca", CertIssuerType: "ClusterIssuer"},
			server: cmetav1.IssuerReference{Name: "ca", Kind: "ClusterIssuer"},
			proxy:  cmetav1.IssuerReference{Name: "ca", Kind: "ClusterIssuer"},
		},
		{
			name: "deprecated external access fields",
			spec: hyperv1.ValkeySpec{CertIssuer: "ca", CertIssuerType: "ClusterIssuer",
				ExternalAccess: &hyperv1.ExternalAccess{CertIssuer: "public", CertIssuerType: "Issuer"}},
			server: cmetav1.IssuerReference{Name: "ca", Kind: "ClusterIssuer"},
			proxy:  cmetav1.IssuerReference{Name: "public", Kind: "Issuer"},
		},
		{
			name:   "issuerRef",
			spec:   hyperv1.ValkeySpec{IssuerRef: ref, CertIssuerType: "ClusterIssuer"},
			server: want,
			proxy:  want,
		},
		{
			name: "issuerRef with external access defaults",
			spec: hyperv1.ValkeySpec{IssuerRef: ref, CertIssuerType: "ClusterIssuer",
				ExternalAccess: &hyperv1.ExternalAccess{CertIssuerType: "ClusterIssuer"}},
			server: want,
			proxy:  want,
		},
		{
			name: "external access issuerRef",
			spec: hyperv1.ValkeySpec{CertIssuer: "ca", CertIssuerType: "ClusterIssuer",
				ExternalAccess: &hyperv1.ExternalAccess{IssuerRef: &hyperv1.IssuerRef{Name: "public"}}},
			server: cmetav1.IssuerReference{Name: "ca", Kind: "ClusterIssuer"},
			proxy:  cmetav1.IssuerReference{Name: "public"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			vk := &hyperv1.Valkey{Spec: tc.spec}
			if diff := cmp.Diff(tc.server, ServerIssuerRef(vk)); diff != "" {
				t.Errorf("server issuer (-want +got):\n%s", diff)
			}
			if diff := cmp.Diff(tc.proxy, proxyIssuerRef(vk)); diff != "" {
				t.Errorf("proxy issuer (-want +got):\n%s", diff)
			}
		})
	}
}

func TestTLSClientAuth(t *testing.T) {
	vk := &hyperv1.Valkey{ObjectMeta: metav1.ObjectMeta{Name: "vk", Namespace: "ns"}, Spec: hyperv1.ValkeySpec{TLS: true, Prometheus: true}}
	conf := func(v *hyperv1.Valkey) string {
		t.Helper()
		c, err := ValkeyConf(v, PersistenceConf{})
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	tlsEnv := func(v *hyperv1.Valkey) map[string]string {
		out := map[string]string{}
		for _, c := range StatefulSet(v, StatefulSetOptions{Config: &globalcfg.Config{}}).Spec.Template.Spec.Containers {
			for _, e := range c.Env {
				if strings.Contains(e.Name, "TLS") {
					out[c.Name+"/"+e.Name] = e.Value
				}
			}
		}
		return out
	}
	off := tlsEnv(vk)
	if !strings.Contains(conf(vk), "\ntls-auth-clients no\n") || strings.Contains(conf(vk), "tls-auth-clients-user") {
		t.Error("tls-auth-clients is not no without tlsClientAuth")
	}
	if _, ok := off[Metrics+"/REDIS_EXPORTER_TLS_CLIENT_CERT_FILE"]; ok {
		t.Error("the exporter presents a certificate without tlsClientAuth")
	}

	req := vk.DeepCopy()
	req.Spec.TLSClientAuth = &hyperv1.TLSClientAuthSpec{Mode: hyperv1.TLSClientAuthRequired, UserFrom: "CN"}
	if c := conf(req); !strings.Contains(c, "\ntls-auth-clients yes\ntls-auth-clients-user CN\n") {
		t.Errorf("valkey.conf for Required with CN:\n%s", c)
	}
	on := tlsEnv(req)
	if on[Valkey+"/VALKEY_TLS_AUTH_CLIENTS"] != "yes" {
		t.Errorf("VALKEY_TLS_AUTH_CLIENTS = %q, which must change to roll the pods", on[Valkey+"/VALKEY_TLS_AUTH_CLIENTS"])
	}
	if on[Metrics+"/REDIS_EXPORTER_TLS_CLIENT_CERT_FILE"] == "" || on[Metrics+"/REDIS_EXPORTER_TLS_CLIENT_KEY_FILE"] == "" {
		t.Error("the exporter presents no certificate")
	}

	opt := vk.DeepCopy()
	opt.Spec.TLSClientAuth = &hyperv1.TLSClientAuthSpec{Mode: hyperv1.TLSClientAuthOptional}
	if c := conf(opt); !strings.Contains(c, "\ntls-auth-clients optional\n") || strings.Contains(c, "tls-auth-clients-user") {
		t.Errorf("valkey.conf for Optional:\n%s", c)
	}

	cert := OperatorClientCertificate(req)
	if cert.Spec.CommonName != OperatorUser || cert.Spec.SecretName != "vk-operator-client" ||
		!slices.Contains(cert.Spec.Usages, certv1.UsageClientAuth) || cert.Spec.IssuerRef != ServerIssuerRef(req) {
		t.Errorf("operator client certificate: %+v", cert.Spec)
	}
}
