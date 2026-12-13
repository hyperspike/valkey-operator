package controller

import (
	"context"
	"errors"
	"fmt"
	"time"

	"k8s.io/apimachinery/pkg/api/equality"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	hyperv1 "hyperspike.io/valkey-operator/api/v1"
)

// A Valkey's status is written once per reconcile, by a deferred patch, and
// only when it changed. The steps of the reconcile only change it in memory.
// The exceptions are checkpoints: a step that must have the status stored
// before it acts (persistence, which renders valkey.conf from it) calls
// patchStatus itself.
//
// Every patch carries the resourceVersion it was computed from, so a status
// built from a stale read fails with a conflict (and the reconcile is
// retried) instead of overwriting a newer one. A conflict with a write that
// changed neither the spec nor the status, such as a GitOps tool's
// annotation, is not stale: the patch is applied again to the fresh object. It patches a copy: the
// response never overwrites the in-memory spec, which the reconcile defaults.

type statusTrackerKey struct{}

// statusTracker holds what the API server last stored, and how the
// reconcile went, for the deferred patch.
type statusTracker struct {
	base *hyperv1.Valkey

	// progressing is set by a step that requeues because it is still
	// changing the cluster.
	progressing *metav1.Condition
	// invalid is set when the spec cannot be acted on.
	invalid string
	// upgrading is set while the StatefulSet holds a place in an operator
	// upgrade (see upgrade.go).
	upgrading bool
	// rolloutPods is how many pods the StatefulSet's rollout has left to
	// replace, once the reconcile got as far as applying it.
	rolloutPods *int32
	// serving is set when the cluster serves every key although it doesn't
	// have its shape yet.
	serving bool
	// awaitingTakeover is set while a TAKEOVER waits for a person to
	// approve it (takeoverPolicy Manual).
	awaitingTakeover string
}

// withStatusTracker starts tracking valkey's status for this reconcile.
func withStatusTracker(ctx context.Context, valkey *hyperv1.Valkey) (context.Context, *statusTracker) {
	t := &statusTracker{base: valkey.DeepCopy()}
	return context.WithValue(ctx, statusTrackerKey{}, t), t
}

func trackerFrom(ctx context.Context) *statusTracker {
	t, _ := ctx.Value(statusTrackerKey{}).(*statusTracker)
	return t
}

// markProgressing records that the reconcile is requeueing because the
// cluster is still changing. The first reason recorded wins.
func markProgressing(ctx context.Context, reason, message string) {
	t := trackerFrom(ctx)
	if t == nil || t.progressing != nil {
		return
	}
	t.progressing = &metav1.Condition{
		Type:    hyperv1.ValkeyConditionProgressing,
		Status:  metav1.ConditionTrue,
		Reason:  reason,
		Message: message,
	}
}

// patchStatus writes valkey.Status if it differs from what was last stored.
// Without a tracker (a step called on its own, as in tests) it diffs against
// the stored object.
func (r *ValkeyReconciler) patchStatus(ctx context.Context, valkey *hyperv1.Valkey) error {
	t := trackerFrom(ctx)
	if t == nil {
		live := &hyperv1.Valkey{}
		if err := r.Get(ctx, client.ObjectKeyFromObject(valkey), live); err != nil {
			return err
		}
		t = &statusTracker{base: live}
	}
	for attempt := 0; ; attempt++ {
		if equality.Semantic.DeepEqual(t.base.Status, valkey.Status) {
			return nil
		}
		obj := t.base.DeepCopy()
		obj.Status = *valkey.Status.DeepCopy()
		err := r.Status().Patch(ctx, obj, client.MergeFromWithOptions(t.base, client.MergeFromWithOptimisticLock{}))
		if err == nil {
			t.base = obj
			valkey.ResourceVersion = obj.ResourceVersion
			return nil
		}
		if !apierrors.IsConflict(err) || attempt >= maxStatusConflictRetries {
			return err
		}
		// Read past the cache: it may not have seen the write that
		// conflicted yet, and would hand back the same resourceVersion.
		live := &hyperv1.Valkey{}
		if gerr := r.apiReader().Get(ctx, client.ObjectKeyFromObject(valkey), live); gerr != nil {
			return err
		}
		// Only a write that left the spec and the status alone (an
		// annotation or label edit, say) is retried here. After any other,
		// this status was computed from a stale read: the conflict stands
		// and the next reconcile starts over.
		if live.Generation != t.base.Generation || !equality.Semantic.DeepEqual(live.Status, t.base.Status) {
			return err
		}
		t.base = live
	}
}

// apiReader reads straight from the API server, or through the Client when
// no APIReader is set.
func (r *ValkeyReconciler) apiReader() client.Reader {
	if r.APIReader != nil {
		return r.APIReader
	}
	return r.Client
}

// maxStatusConflictRetries bounds how often patchStatus re-reads the Valkey
// after a metadata-only write conflicts with its patch.
const maxStatusConflictRetries = 3

// ReconciliationTimeout bounds one reconcile. Nothing in one waits for the
// cluster: an operation that takes time is started, and the reconcile comes
// back for it. This is the backstop for a server or an API server that keeps a
// call hanging, which would otherwise hold a worker for good.
const ReconciliationTimeout = 2 * time.Minute

// statusTimeout bounds writing the status at the end of a reconcile, on top
// of ReconciliationTimeout.
const statusTimeout = 10 * time.Second

// finishStatus sets observedGeneration and the standard conditions from how
// the reconcile went, then writes the status. It returns the reconcile's
// error, or the patch's when the reconcile had none or a terminal one.
func (r *ValkeyReconciler) finishStatus(ctx context.Context, valkey *hyperv1.Valkey, result reconcile.Result, rerr error) (reconcile.Result, error) {
	// A reconcile that ran out of time (ReconciliationTimeout) has that to
	// report too.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), statusTimeout)
	defer cancel()
	t := trackerFrom(ctx)
	if t != nil {
		setStandardConditions(valkey, t, rerr)
	}
	err := r.patchStatus(ctx, valkey)
	if apierrors.IsNotFound(err) {
		// Gone: recording now would bring back the series the deletion's
		// reconcile drops, for good if none comes after this one.
		deleteValkeyMetrics(client.ObjectKeyFromObject(valkey))
		return result, rerr
	}
	// The gauges show what was stored, so that an alert and kubectl agree.
	switch {
	case err == nil:
		recordValkeyMetrics(valkey)
	case t != nil:
		stored := valkey.DeepCopy()
		stored.Status = *t.base.Status.DeepCopy()
		recordValkeyMetrics(stored)
	}
	recordRolloutPods(valkey, t)
	if err != nil {
		if rerr == nil {
			// A conflict means the status was computed from a stale read:
			// the next reconcile reads it again.
			return result, fmt.Errorf("updating status: %w", err)
		}
		log.FromContext(ctx).Error(err, "failed to update the status", "reconcileError", rerr.Error())
		if errors.Is(rerr, reconcile.TerminalError(nil)) {
			// A terminal error is never retried, and the Valkey's own status
			// writes don't trigger a reconcile: returned as it is, it would
			// leave the old status in place until some unrelated event. The
			// patch's error is retried; rerr is only reported, not wrapped,
			// so the retry isn't terminal too.
			return result, fmt.Errorf("updating status after %v: %w", rerr, err)
		}
	}
	if rerr == nil {
		valkeyLastSuccess.WithLabelValues(valkey.Namespace, valkey.Name).SetToCurrentTime()
	}
	return result, rerr
}

// setStandardConditions derives Ready, Available, Progressing and Degraded,
// and observedGeneration, from the reconcile's outcome and status.ready
// (which the health check sets).
func setStandardConditions(valkey *hyperv1.Valkey, t *statusTracker, rerr error) {
	gen := valkey.Generation
	set := func(typ string, status metav1.ConditionStatus, reason, msg string) {
		meta.SetStatusCondition(&valkey.Status.Conditions, metav1.Condition{
			Type: typ, Status: status, Reason: reason, Message: msg, ObservedGeneration: gen,
		})
	}
	failed := rerr != nil && !errors.Is(rerr, errClusterNotReady)
	// A failed reconcile of a generation the operator has not acted on yet
	// changed nothing for it: observedGeneration stays on the last one it
	// did act on, and Ready says the new spec is not served yet (below).
	// Otherwise a healthy cluster would read Ready=True with the new
	// generation observed, which is how a GitOps tool recognises a spec
	// that is live.
	unobserved := failed && t.invalid == "" && valkey.Status.ObservedGeneration < gen
	if !unobserved {
		valkey.Status.ObservedGeneration = gen
	}

	if t.invalid != "" {
		valkey.Status.Ready = false
		set(hyperv1.ValkeyConditionDegraded, metav1.ConditionTrue, "InvalidSpec", t.invalid)
		set(hyperv1.ValkeyConditionReady, metav1.ConditionFalse, "InvalidSpec", t.invalid)
		// Nothing was checked or changed for this generation, so no older
		// Available or Progressing may pass for its outcome. The pods may
		// still serve the last valid spec: Available is unknown, not False.
		set(hyperv1.ValkeyConditionAvailable, metav1.ConditionUnknown, "InvalidSpec", t.invalid)
		set(hyperv1.ValkeyConditionProgressing, metav1.ConditionFalse, "InvalidSpec", t.invalid)
		return
	}

	// Degraded: the reconcile failed, or a TAKEOVER waits for a person.
	// Transient states requeue without an error and are Progressing instead.
	switch {
	case t.awaitingTakeover != "":
		set(hyperv1.ValkeyConditionDegraded, metav1.ConditionTrue, ReasonAwaitingManualTakeover, t.awaitingTakeover)
	case failed:
		set(hyperv1.ValkeyConditionDegraded, metav1.ConditionTrue, "ReconcileError", rerr.Error())
	default:
		set(hyperv1.ValkeyConditionDegraded, metav1.ConditionFalse, "AsExpected", "the last reconcile succeeded")
	}

	hib := meta.FindStatusCondition(valkey.Status.Conditions, ConditionHibernated)
	hibernating := hibernating(hib)

	switch {
	case hibernating && hib.Status == metav1.ConditionTrue:
		set(hyperv1.ValkeyConditionProgressing, metav1.ConditionFalse, "Hibernated", hib.Message)
	case hibernating:
		set(hyperv1.ValkeyConditionProgressing, metav1.ConditionTrue, "Hibernating", hib.Message)
	case t.progressing != nil:
		set(hyperv1.ValkeyConditionProgressing, metav1.ConditionTrue, t.progressing.Reason, t.progressing.Message)
	case rerr == nil:
		set(hyperv1.ValkeyConditionProgressing, metav1.ConditionFalse, "Complete", "the cluster matches the spec")
	}
	// After an error Progressing keeps its last value: the error says
	// nothing about whether the cluster is still changing.

	// Ready means the cluster matches this generation, so it waits for
	// Progressing: during a rollout the cluster is healthy (Available) but
	// still on the old spec, and a GitOps tool or `kubectl wait` reading
	// Ready=True with observedGeneration current would call it done. After
	// an error Progressing keeps its last value, and so does this.
	progressing := meta.FindStatusCondition(valkey.Status.Conditions, hyperv1.ValkeyConditionProgressing)
	stillProgressing := progressing != nil && progressing.Status == metav1.ConditionTrue

	switch {
	case hibernating:
		set(hyperv1.ValkeyConditionAvailable, metav1.ConditionFalse, "Hibernated", hib.Message)
		set(hyperv1.ValkeyConditionReady, metav1.ConditionFalse, "Hibernated", hib.Message)
	case valkey.Status.Ready && unobserved:
		set(hyperv1.ValkeyConditionAvailable, metav1.ConditionTrue, "ClusterHealthy",
			"every node is reachable and the cluster owns every slot")
		set(hyperv1.ValkeyConditionReady, metav1.ConditionFalse, "ReconcileError",
			"the spec could not be applied yet: "+rerr.Error())
	case valkey.Status.Ready && stillProgressing:
		set(hyperv1.ValkeyConditionAvailable, metav1.ConditionTrue, "ClusterHealthy",
			"every node is reachable and the cluster owns every slot")
		set(hyperv1.ValkeyConditionReady, metav1.ConditionFalse, progressing.Reason, progressing.Message)
	case valkey.Status.Ready:
		set(hyperv1.ValkeyConditionAvailable, metav1.ConditionTrue, "ClusterHealthy",
			"every node is reachable and the cluster owns every slot")
		set(hyperv1.ValkeyConditionReady, metav1.ConditionTrue, "Ready", "the cluster is serving")
	default:
		msg := "the cluster is not healthy yet"
		if t.progressing != nil {
			msg = t.progressing.Message
		} else if rerr != nil {
			msg = rerr.Error()
		}
		if t.serving {
			// Every pod runs and answers, but the cluster doesn't have its
			// shape yet: a new node may have yet to join, say (see
			// Snapshot.Serving).
			set(hyperv1.ValkeyConditionAvailable, metav1.ConditionTrue, "ClusterServing",
				"every pod answers and the cluster owns every slot, but it does not have its shape yet")
		} else {
			set(hyperv1.ValkeyConditionAvailable, metav1.ConditionFalse, "ClusterUnhealthy", msg)
		}
		set(hyperv1.ValkeyConditionReady, metav1.ConditionFalse, "NotReady", msg)
	}
}
