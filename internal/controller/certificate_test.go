package controller

import (
	"context"
	"testing"

	certv1 "github.com/cert-manager/cert-manager/pkg/apis/certmanager/v1"
	cmetav1 "github.com/cert-manager/cert-manager/pkg/apis/meta/v1"
	"github.com/google/go-cmp/cmp"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/tools/events"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	hyperv1 "hyperspike.io/valkey-operator/api/v1"
)

// A label removed from the Valkey must be removed from its Certificate too.
func TestApplyCertificateSyncsLabels(t *testing.T) {
	s := runtime.NewScheme()
	if err := hyperv1.AddToScheme(s); err != nil {
		t.Fatal(err)
	}
	if err := certv1.AddToScheme(s); err != nil {
		t.Fatal(err)
	}
	vk := &hyperv1.Valkey{ObjectMeta: metav1.ObjectMeta{Name: "vk", Namespace: "default", UID: "u"}}
	c := fake.NewClientBuilder().WithScheme(s).WithObjects(vk).Build()
	r := &ValkeyReconciler{Client: c, Scheme: s, Recorder: events.NewFakeRecorder(10)}
	ctx := context.Background()

	desired := func(labels map[string]string) *certv1.Certificate {
		return &certv1.Certificate{
			ObjectMeta: metav1.ObjectMeta{Name: "vk", Namespace: "default", Labels: labels},
			Spec:       certv1.CertificateSpec{SecretName: "vk-tls", CommonName: "vk"},
		}
	}
	if _, err := r.applyCertificate(ctx, vk, desired(map[string]string{"app": "vk", "team": "a"})); err != nil {
		t.Fatal(err)
	}
	if _, err := r.applyCertificate(ctx, vk, desired(map[string]string{"app": "vk"})); err != nil {
		t.Fatal(err)
	}

	cert := &certv1.Certificate{}
	if err := c.Get(ctx, types.NamespacedName{Namespace: "default", Name: "vk"}, cert); err != nil {
		t.Fatal(err)
	}
	if diff := cmp.Diff(map[string]string{"app": "vk"}, cert.Labels); diff != "" {
		t.Fatalf("certificate labels (-want +got):\n%s", diff)
	}
}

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
			if diff := cmp.Diff(tc.server, serverIssuerRef(vk)); diff != "" {
				t.Errorf("server issuer (-want +got):\n%s", diff)
			}
			if diff := cmp.Diff(tc.proxy, proxyIssuerRef(vk)); diff != "" {
				t.Errorf("proxy issuer (-want +got):\n%s", diff)
			}
		})
	}
}

func TestWarnIssuerKind(t *testing.T) {
	s := runtime.NewScheme()
	if err := hyperv1.AddToScheme(s); err != nil {
		t.Fatal(err)
	}
	if err := certv1.AddToScheme(s); err != nil {
		t.Fatal(err)
	}
	vk := &hyperv1.Valkey{ObjectMeta: metav1.ObjectMeta{Name: "vk", Namespace: "default"}}
	c := fake.NewClientBuilder().WithScheme(s).WithObjects(
		&certv1.ClusterIssuer{ObjectMeta: metav1.ObjectMeta{Name: "cluster-only"}},
		&certv1.ClusterIssuer{ObjectMeta: metav1.ObjectMeta{Name: "both"}},
		&certv1.Issuer{ObjectMeta: metav1.ObjectMeta{Name: "both", Namespace: "default"}},
	).Build()
	for _, tc := range []struct {
		name string
		ref  cmetav1.IssuerReference
		warn bool
	}{
		{"no kind, only a ClusterIssuer", cmetav1.IssuerReference{Name: "cluster-only"}, true},
		{"no kind, Issuer exists", cmetav1.IssuerReference{Name: "both"}, false},
		{"kind set", cmetav1.IssuerReference{Name: "cluster-only", Kind: "Issuer"}, false},
		{"external group", cmetav1.IssuerReference{Name: "cluster-only", Group: "awspca.cert-manager.io"}, false},
		{"nothing exists", cmetav1.IssuerReference{Name: "missing"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := events.NewFakeRecorder(10)
			r := &ValkeyReconciler{Client: c, Scheme: s, Recorder: rec}
			r.warnIssuerKind(context.Background(), vk, "spec.issuerRef", tc.ref)
			if got := len(rec.Events) > 0; got != tc.warn {
				t.Fatalf("warned = %v, want %v", got, tc.warn)
			}
		})
	}
}
