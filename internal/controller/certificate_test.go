package controller

import (
	"context"
	"testing"

	certv1 "github.com/cert-manager/cert-manager/pkg/apis/certmanager/v1"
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
