package controller

import (
	"testing"

	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/tools/events"

	hyperv1 "hyperspike.io/valkey-operator/api/v1"
)

func TestSetModuleImageCondition(t *testing.T) {
	vk := &hyperv1.Valkey{
		ObjectMeta: metav1.ObjectMeta{Name: "vk", Namespace: "default"},
		Spec: hyperv1.ValkeySpec{Modules: []hyperv1.ModuleConfig{
			{Path: "bloom.so", Image: &hyperv1.ModuleImage{Reference: "example.com/bloom:1"}},
		}},
	}
	r, _ := hibernationFixture(t, vk)
	rec := r.Recorder.(*events.FakeRecorder)
	get := func() *metav1.Condition {
		return meta.FindStatusCondition(vk.Status.Conditions, ConditionModuleImagesSupported)
	}

	r.setModuleImageCondition(vk, true)
	if cond := get(); cond != nil {
		t.Errorf("a Valkey that never hit the problem gained %+v", cond)
	}

	for range 3 { // retries must not repeat the event
		r.setModuleImageCondition(vk, false)
	}
	if cond := get(); cond == nil || cond.Status != metav1.ConditionFalse || cond.Reason != "NotSupported" {
		t.Errorf("condition after a rejected image volume = %+v, want False/NotSupported", cond)
	}
	if n := len(rec.Events); n != 1 {
		t.Errorf("got %d events over three failures, want 1", n)
	}
	<-rec.Events

	r.setModuleImageCondition(vk, true)
	if cond := get(); cond == nil || cond.Status != metav1.ConditionTrue {
		t.Errorf("condition after the server accepted the volumes = %+v, want True", cond)
	}
	if n := len(rec.Events); n != 0 {
		t.Errorf("clearing the condition sent %d events, want none", n)
	}

	r.setModuleImageCondition(vk, false)
	<-rec.Events
	vk.Spec.Modules[0].Image = nil
	r.setModuleImageCondition(vk, true)
	if cond := get(); cond != nil {
		t.Errorf("the condition outlived the last module image: %+v", cond)
	}
}
