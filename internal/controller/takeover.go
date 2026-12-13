package controller

import (
	"context"
	"fmt"
	"slices"
	"strings"

	corev1 "k8s.io/api/core/v1"

	hyperv1 "hyperspike.io/valkey-operator/api/v1"
	"hyperspike.io/valkey-operator/internal/cluster"
)

// ApproveTakeoverAnnotation approves, under takeoverPolicy Manual, the
// TAKEOVER of the vanished primaries whose node IDs it lists,
// comma-separated. The IDs are those the AwaitingManualTakeover condition
// names. A node ID is never reused, so an approval left behind can't approve
// a later takeover.
const ApproveTakeoverAnnotation = "hyperspike.io/approve-takeover"

// ReasonAwaitingManualTakeover is the Degraded reason while a TAKEOVER waits
// for approval.
const ReasonAwaitingManualTakeover = "AwaitingManualTakeover"

// takeoverPolicy is the spec's, or its default: Automatic for a cache, whose
// pods lose their data on every restart anyway, Manual otherwise.
func takeoverPolicy(valkey *hyperv1.Valkey) hyperv1.TakeoverPolicy {
	if p := valkey.Spec.TakeoverPolicy; p != "" {
		return p
	}
	if valkey.Spec.EmptyDir != nil ||
		(valkey.Spec.Persistence != nil && valkey.Spec.Persistence.Mode == hyperv1.PersistenceNone) {
		return hyperv1.TakeoverAutomatic
	}
	return hyperv1.TakeoverManual
}

// approvedTakeovers is the set of node IDs the annotation approves.
func approvedTakeovers(valkey *hyperv1.Valkey) map[string]bool {
	out := map[string]bool{}
	for id := range strings.SplitSeq(valkey.Annotations[ApproveTakeoverAnnotation], ",") {
		if id = strings.TrimSpace(id); id != "" {
			out[id] = true
		}
	}
	return out
}

// gateTakeovers keeps, under takeoverPolicy Manual, the replicas whose
// vanished primary is not approved yet. It reports them on the status (as
// Degraded, AwaitingManualTakeover) and in an event, and returns the ones
// that may go ahead.
func (r *ValkeyReconciler) gateTakeovers(ctx context.Context, valkey *hyperv1.Valkey, promote []*cluster.Node) []*cluster.Node {
	if takeoverPolicy(valkey) != hyperv1.TakeoverManual {
		return promote
	}
	approved := approvedTakeovers(valkey)
	var allowed []*cluster.Node
	var waiting []string
	for _, n := range promote {
		if approved[n.Primary] {
			allowed = append(allowed, n)
			continue
		}
		waiting = append(waiting, fmt.Sprintf("%s (replica %s, offset %d)", n.Primary, n.Name, n.ReplOffset))
	}
	if len(waiting) == 0 {
		return allowed
	}
	slices.Sort(waiting)
	msg := fmt.Sprintf("primaries %s vanished with their data and Valkey did not replace them; "+
		"their slots are unserved until a replica takes over. Promoting one bypasses the cluster vote: "+
		"check that the old primary is gone for good, then annotate the Valkey %s=<id>[,<id>]",
		strings.Join(waiting, ", "), ApproveTakeoverAnnotation)
	if t := trackerFrom(ctx); t != nil && t.awaitingTakeover == "" {
		t.awaitingTakeover = msg
	}
	r.Recorder.Eventf(valkey, nil, corev1.EventTypeWarning, ReasonAwaitingManualTakeover, "Failover", "%s", msg)
	return allowed
}
