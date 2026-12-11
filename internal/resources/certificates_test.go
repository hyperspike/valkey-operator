package resources

import (
	"testing"

	cmetav1 "github.com/cert-manager/cert-manager/pkg/apis/meta/v1"
	"github.com/google/go-cmp/cmp"

	hyperv1 "hyperspike.io/valkey-operator/api/v1"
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
