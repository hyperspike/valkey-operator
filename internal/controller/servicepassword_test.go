package controller

import (
	"context"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	hyperv1 "hyperspike.io/valkey-operator/api/v1"
)

func reviewScheme(t *testing.T) *runtime.Scheme {
	t.Helper()
	s := runtime.NewScheme()
	if err := hyperv1.AddToScheme(s); err != nil {
		t.Fatal(err)
	}
	if err := corev1.AddToScheme(s); err != nil {
		t.Fatal(err)
	}
	return s
}

func TestValkeysUsingPassword(t *testing.T) {
	pw := func(name, ns, secret string) *hyperv1.Valkey {
		v := &hyperv1.Valkey{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: ns}}
		if secret != "" {
			v.Spec.ServicePassword = &corev1.SecretKeySelector{
				LocalObjectReference: corev1.LocalObjectReference{Name: secret}, Key: "password"}
		}
		return v
	}
	c := fake.NewClientBuilder().WithScheme(reviewScheme(t)).
		WithObjects(pw("a", "ns", "shared"), pw("b", "ns", "shared"), pw("c", "ns", "other"),
			pw("d", "elsewhere", "shared"), pw("e", "ns", "")).
		WithIndex(&hyperv1.Valkey{}, servicePasswordIndex, func(o client.Object) []string {
			v := o.(*hyperv1.Valkey)
			if v.Spec.ServicePassword == nil {
				return nil
			}
			return []string{v.Spec.ServicePassword.Name}
		}).Build()
	secret := &metav1.PartialObjectMetadata{ObjectMeta: metav1.ObjectMeta{Name: "shared", Namespace: "ns"}}
	reqs := valkeysUsingPassword(context.Background(), c, secret)
	got := make([]string, 0, len(reqs))
	for _, r := range reqs {
		got = append(got, r.Namespace+"/"+r.Name)
	}
	if strings.Join(got, ",") != "ns/a,ns/b" {
		t.Fatalf("requests = %v, want ns/a and ns/b", got)
	}
}

func TestStripSecretMetadata(t *testing.T) {
	s := &metav1.PartialObjectMetadata{ObjectMeta: metav1.ObjectMeta{
		Name: "pw", Namespace: "ns", ResourceVersion: "7",
		Annotations:   map[string]string{"kubectl.kubernetes.io/last-applied-configuration": `{"data":{"pw":"aHVudGVyMg=="}}`},
		Labels:        map[string]string{"a": "b"},
		ManagedFields: []metav1.ManagedFieldsEntry{{Manager: "kubectl"}},
		Finalizers:    []string{"f"},
	}}
	out, err := stripSecretMetadata(s)
	if err != nil {
		t.Fatal(err)
	}
	got := out.(*metav1.PartialObjectMetadata)
	if got.Name != "pw" || got.Namespace != "ns" || got.ResourceVersion != "7" {
		t.Fatalf("lost what the watch reads: %+v", got.ObjectMeta)
	}
	if got.Annotations != nil || got.Labels != nil || got.ManagedFields != nil || got.Finalizers != nil {
		t.Fatalf("kept more than the watch reads: %+v", got.ObjectMeta)
	}
}
