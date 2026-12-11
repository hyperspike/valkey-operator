package controller

import (
	"context"
	"testing"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"

	hyperv1 "hyperspike.io/valkey-operator/api/v1"
	globalcfg "hyperspike.io/valkey-operator/cfg"
	"hyperspike.io/valkey-operator/internal/resources"
)

func rotationFixture(t *testing.T, objs ...client.Object) (*ValkeyReconciler, client.Client, *hyperv1.Valkey) {
	t.Helper()
	vk := &hyperv1.Valkey{ObjectMeta: metav1.ObjectMeta{Name: "vk", Namespace: "default", UID: "vk-uid"}}
	r, c := hibernationFixture(t, vk, objs...)
	return r, c, vk
}

func authConfSecret(t *testing.T, r *ValkeyReconciler, vk *hyperv1.Valkey, st authConfState) *corev1.Secret {
	t.Helper()
	s := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: resources.AuthConfSecretName(vk), Namespace: vk.Namespace},
		Data: map[string][]byte{resources.AuthConfPasswordKey: []byte(st.password)}}
	if st.previous != "" {
		s.Data[resources.AuthConfPreviousKey] = []byte(st.previous)
	}
	if st.revision != "" {
		s.Annotations = map[string]string{resources.PasswordRevisionAnnotation: st.revision}
	}
	if err := controllerutil.SetControllerReference(vk, s, r.Scheme); err != nil {
		t.Fatal(err)
	}
	return s
}

func valkeyPod(name, ip, revision string) *corev1.Pod {
	p := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "default", Labels: map[string]string{
		resources.LabelName: resources.Valkey, "app.kubernetes.io/instance": "vk", "app.kubernetes.io/component": resources.Valkey,
	}}}
	if revision != "" {
		p.Annotations = map[string]string{resources.PasswordRevisionAnnotation: revision}
	}
	p.Status.PodIP = ip
	return p
}

// The first auth.conf carries no revision, so an operator upgrade restarts
// no pod.
func TestReconcileAuthFirstWrite(t *testing.T) {
	r, _, vk := rotationFixture(t)
	ctx := context.Background()
	if waiting, err := r.reconcileAuth(ctx, vk, "one"); err != nil || waiting {
		t.Fatalf("waiting = %v, err = %v", waiting, err)
	}
	st, err := r.readAuthConf(ctx, vk)
	if err != nil {
		t.Fatal(err)
	}
	if st.password != "one" || st.previous != "" || st.revision != "" {
		t.Fatalf("auth.conf = %+v", st)
	}
}

// A new password with no pod to give it to (a hibernated Valkey, say) is
// written at once, with the old one kept and a new revision.
func TestReconcileAuthRotatesWithoutPods(t *testing.T) {
	r, c, vk := rotationFixture(t)
	ctx := context.Background()
	if err := c.Create(ctx, authConfSecret(t, r, vk, authConfState{password: "old"})); err != nil {
		t.Fatal(err)
	}
	if _, err := r.reconcileAuth(ctx, vk, "new"); err != nil {
		t.Fatal(err)
	}
	st, _ := r.readAuthConf(ctx, vk)
	if st.password != "new" || st.previous != "old" || st.revision == "" {
		t.Fatalf("auth.conf = %+v", st)
	}
	// No pod left on an older revision: the old password is dropped.
	if _, err := r.reconcileAuth(ctx, vk, "new"); err != nil {
		t.Fatal(err)
	}
	after, _ := r.readAuthConf(ctx, vk)
	if after.previous != "" || after.revision != st.revision {
		t.Fatalf("auth.conf = %+v, want no previous password and revision %s", after, st.revision)
	}
}

// A pod the new password can't reach yet holds the rotation back: auth.conf
// keeps the password the pods run with, and the reconcile is Progressing.
func TestReconcileAuthWaitsForPods(t *testing.T) {
	r, c, vk := rotationFixture(t, valkeyPod("vk-0", "", ""))
	ctx, tracker := withStatusTracker(context.Background(), vk)
	if err := c.Create(ctx, authConfSecret(t, r, vk, authConfState{password: "old"})); err != nil {
		t.Fatal(err)
	}
	waiting, err := r.reconcileAuth(ctx, vk, "new")
	if err != nil || !waiting {
		t.Fatalf("waiting = %v, err = %v", waiting, err)
	}
	st, _ := r.readAuthConf(ctx, vk)
	if st.password != "old" || st.revision != "" {
		t.Fatalf("auth.conf = %+v, want it untouched", st)
	}
	if tracker.progressing == nil || tracker.progressing.Reason != "RotatingPassword" {
		t.Fatalf("progressing = %+v", tracker.progressing)
	}
	// The operator still dials with the password the pods run with.
	if pw, err := r.clusterPassword(ctx, vk); err != nil || pw != "old" {
		t.Fatalf("clusterPassword = %q, %v", pw, err)
	}
}

// The old password stays in auth.conf until every pod has started from the
// rotated template.
func TestReconcileAuthKeepsPreviousUntilRolled(t *testing.T) {
	r, c, vk := rotationFixture(t)
	ctx := context.Background()
	if err := c.Create(ctx, authConfSecret(t, r, vk, authConfState{password: "new", previous: "old", revision: "r1"})); err != nil {
		t.Fatal(err)
	}
	done, err := r.podsOnPasswordRevision(ctx, vk, "r1")
	if err != nil || !done {
		t.Fatalf("no pods: done = %v, err = %v", done, err)
	}
	for _, p := range []*corev1.Pod{valkeyPod("vk-0", "", "r1"), valkeyPod("vk-1", "", "")} {
		if err := c.Create(ctx, p); err != nil {
			t.Fatal(err)
		}
	}
	if done, _ := r.podsOnPasswordRevision(ctx, vk, "r1"); done {
		t.Fatal("vk-1 is still on the old template")
	}
}

// The pod template carries the rotation's revision, and a new one rolls the
// pods.
func TestStatefulSetCarriesPasswordRevision(t *testing.T) {
	r, c, vk := rotationFixture(t)
	r.GlobalConfig = &globalcfg.Config{ValkeyImage: "valkey:test", SidecarImage: "sidecar:test", Nodes: 3}
	ctx := context.Background()
	if err := r.validateValkeySpec(vk); err != nil {
		t.Fatal(err)
	}
	getSts := func() *appsv1.StatefulSet {
		sts := &appsv1.StatefulSet{}
		if err := c.Get(ctx, client.ObjectKeyFromObject(vk), sts); err != nil {
			t.Fatal(err)
		}
		return sts
	}
	if err := c.Create(ctx, authConfSecret(t, r, vk, authConfState{password: "pw"})); err != nil {
		t.Fatal(err)
	}
	if err := r.upsertStatefulSet(ctx, vk); err != nil {
		t.Fatal(err)
	}
	sts := getSts()
	if _, ok := sts.Spec.Template.Annotations[resources.PasswordRevisionAnnotation]; ok {
		t.Fatal("a revision before any rotation")
	}

	secret := &corev1.Secret{}
	if err := c.Get(ctx, client.ObjectKey{Namespace: vk.Namespace, Name: resources.AuthConfSecretName(vk)}, secret); err != nil {
		t.Fatal(err)
	}
	secret.Annotations = map[string]string{resources.PasswordRevisionAnnotation: "r1"}
	if err := c.Update(ctx, secret); err != nil {
		t.Fatal(err)
	}
	if err := r.upsertStatefulSet(ctx, vk); err != nil {
		t.Fatal(err)
	}
	sts = getSts()
	if sts.Spec.Template.Annotations[resources.PasswordRevisionAnnotation] != "r1" {
		t.Fatalf("template annotations = %v", sts.Spec.Template.Annotations)
	}
	if sts.Spec.UpdateStrategy.RollingUpdate == nil || sts.Spec.UpdateStrategy.RollingUpdate.Partition == nil {
		t.Fatal("the rotation's rollout is not held behind the partition")
	}
}
