package controller

import (
	"context"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/tools/events"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	hyperv1 "hyperspike.io/valkey-operator/api/v1"
	"hyperspike.io/valkey-operator/internal/resources"
)

func TestUpsertAuthConfLeavesSomeoneElsesSecret(t *testing.T) {
	s := reviewScheme(t)
	vk := &hyperv1.Valkey{ObjectMeta: metav1.ObjectMeta{Name: "cache", Namespace: "ns", UID: "vk-uid"}}
	theirs := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: resources.AuthConfSecretName(vk), Namespace: "ns"},
		Data: map[string][]byte{"theirs": []byte("keep")}}
	c := fake.NewClientBuilder().WithScheme(s).WithObjects(vk, theirs).Build()
	r := &ValkeyReconciler{Client: c, Scheme: s, Recorder: events.NewFakeRecorder(5)}

	if err := r.upsertAuthConf(context.Background(), vk, authConfState{password: "hunter2"}); err == nil {
		t.Fatal("upsertAuthConf overwrote a Secret the Valkey doesn't control")
	}
	got := &corev1.Secret{}
	if err := c.Get(context.Background(), client.ObjectKeyFromObject(theirs), got); err != nil {
		t.Fatal(err)
	}
	if string(got.Data["theirs"]) != "keep" || len(got.OwnerReferences) != 0 {
		t.Fatalf("Secret changed: data %v, owners %v", got.Data, got.OwnerReferences)
	}

	// Its own Secret is still updated.
	if err := c.Delete(context.Background(), got); err != nil {
		t.Fatal(err)
	}
	for _, pw := range []string{"one", "two"} {
		if err := r.upsertAuthConf(context.Background(), vk, authConfState{password: pw}); err != nil {
			t.Fatalf("upsertAuthConf(%s): %v", pw, err)
		}
	}
	if err := c.Get(context.Background(), client.ObjectKeyFromObject(theirs), got); err != nil {
		t.Fatal(err)
	}
	if string(got.Data[resources.AuthConfPasswordKey]) != "two" {
		t.Fatalf("password = %q, want two", got.Data[resources.AuthConfPasswordKey])
	}
}
