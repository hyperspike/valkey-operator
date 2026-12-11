package controller

import (
	"context"
	"testing"

	certv1 "github.com/cert-manager/cert-manager/pkg/apis/certmanager/v1"
	cmetav1 "github.com/cert-manager/cert-manager/pkg/apis/meta/v1"
	"github.com/google/go-cmp/cmp"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/tools/events"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	hyperv1 "hyperspike.io/valkey-operator/api/v1"
)

// A label removed from the Valkey must be removed from its Certificate too.
func TestApplyChildSyncsLabels(t *testing.T) {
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
	if _, err := r.applyChild(ctx, vk, desired(map[string]string{"app": "vk", "team": "a"})); err != nil {
		t.Fatal(err)
	}
	if _, err := r.applyChild(ctx, vk, desired(map[string]string{"app": "vk"})); err != nil {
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

	// An operator limited to some namespaces can't read ClusterIssuers: it
	// warns when there is no Issuer, as there may be a ClusterIssuer.
	forbidden := fake.NewClientBuilder().WithScheme(s).WithInterceptorFuncs(interceptor.Funcs{
		Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
			if _, ok := obj.(*certv1.ClusterIssuer); ok {
				return apierrors.NewForbidden(certv1.Resource("clusterissuers"), key.Name, nil)
			}
			return c.Get(ctx, key, obj, opts...)
		},
	}).Build()
	rec := events.NewFakeRecorder(10)
	r := &ValkeyReconciler{Client: forbidden, Scheme: s, Recorder: rec}
	r.warnIssuerKind(context.Background(), vk, "spec.issuerRef", cmetav1.IssuerReference{Name: "maybe"})
	if len(rec.Events) != 1 {
		t.Fatalf("%d warnings when ClusterIssuers can't be read, want 1", len(rec.Events))
	}
}
