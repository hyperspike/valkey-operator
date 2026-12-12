package controller

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	ctrl "sigs.k8s.io/controller-runtime"

	hyperv1 "hyperspike.io/valkey-operator/api/v1"
)

func TestRunPhases(t *testing.T) {
	boom := errors.New("boom")
	type outcome struct {
		after time.Duration
		err   error
	}
	for _, tc := range []struct {
		name   string
		phases []outcome
		ran    int
		after  time.Duration
		err    error
	}{
		{"nothing to come back for", []outcome{{}, {}}, 2, 0, nil},
		{"the soonest wins", []outcome{{after: 30 * time.Second}, {}, {after: 5 * time.Second}, {after: time.Minute}}, 4, 5 * time.Second, nil},
		{"a halt keeps the result so far", []outcome{{after: 5 * time.Second}, {after: 9 * time.Second, err: errHalt}, {after: 1}}, 2, 5 * time.Second, nil},
		{"a halt without a result", []outcome{{err: errHalt}, {after: 1}}, 1, 0, nil},
		{"an error backs off instead", []outcome{{after: 5 * time.Second}, {after: 1, err: boom}, {after: 1}}, 2, 0, boom},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ran := 0
			var phases []phase
			for _, o := range tc.phases {
				phases = append(phases, phase{"test", func(context.Context, *scope) (ctrl.Result, error) {
					ran++
					return ctrl.Result{RequeueAfter: o.after}, o.err
				}})
			}
			res, err := runPhases(context.Background(), &scope{}, phases)
			if !errors.Is(err, tc.err) || res.RequeueAfter != tc.after || ran != tc.ran {
				t.Errorf("ran %d, %v, %v; want %d, %v, %v", ran, res.RequeueAfter, err, tc.ran, tc.after, tc.err)
			}
		})
	}
}

// The order is a safety property: see the comments on the phases.
func TestPhaseOrder(t *testing.T) {
	phases := (&ValkeyReconciler{}).phases()
	names := make([]string, len(phases))
	for i, p := range phases {
		names[i] = p.name
	}
	for _, before := range [][2]string{
		{"hibernation", "config"},   // a hibernating Valkey's nodes must not be dialled or started
		{"membership", "config"},    // a mismatched member creates nothing
		{"config", "workload"},      // pods start from a ConfigMap and Secret that exist
		{"security", "services"},    // nothing is exposed before its policy
		{"workload", "topology"},    //
		{"topology", "rollout"},     // only a healthy cluster gives up another pod
		{"topology", "persistence"}, //
		{"topology", "liveConfig"},  // a cluster that is changing shape is left alone
	} {
		if slices.Index(names, before[0]) >= slices.Index(names, before[1]) || !slices.Contains(names, before[0]) {
			t.Errorf("%s must run before %s: %v", before[0], before[1], names)
		}
	}
}

func TestWaitServing(t *testing.T) {
	vk := &hyperv1.Valkey{ObjectMeta: metav1.ObjectMeta{Name: "vk"}, Status: hyperv1.ValkeyStatus{Ready: true}}
	ctx, s := newScope(context.Background(), vk)
	defer s.close()
	boom := errors.New("boom")
	if _, err := waitServing(ctx, "Switching", boom); !errors.Is(err, boom) || s.status.progressing != nil {
		t.Errorf("an error became a wait: %v, %v", err, s.status.progressing)
	}
	res, err := waitServing(ctx, "Switching", notReadyf("saving"))
	if !errors.Is(err, errHalt) || res.RequeueAfter != 5*time.Second {
		t.Errorf("got %v, %v", res, err)
	}
	if s.status.progressing == nil || s.status.progressing.Reason != "Switching" {
		t.Errorf("progressing = %v", s.status.progressing)
	}
	if !vk.Status.Ready {
		t.Error("cleared Ready on a serving cluster")
	}
}
