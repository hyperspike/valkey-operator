/*
Copyright 2024.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package controller

import (
	"context"
	"errors"
	"fmt"
	"math"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	valkeyClient "github.com/valkey-io/valkey-go"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/tools/events"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/metrics"
	"sigs.k8s.io/controller-runtime/pkg/predicate"

	hyperv1 "hyperspike.io/valkey-operator/api/v1"
	"hyperspike.io/valkey-operator/internal/resources"
)

// Reasons of the ValkeyStreamGroup Ready condition.
const (
	streamGroupReady          = "Ready"
	reasonStreamGroupReady    = "Reconciled"
	reasonValkeyNotFound      = "ValkeyNotFound"
	reasonValkeyNotReady      = "ValkeyNotReady"
	reasonValkeyPaused        = "ValkeyPaused"
	reasonConnectFailed       = "ConnectFailed"
	reasonGroupNotFound       = "GroupNotFound"
	reasonReapFailed          = "ReapFailed"
	defaultStreamInterval     = time.Minute
	defaultStreamIdleAfter    = 10 * time.Minute
	defaultStreamClaimTo      = "reaper"
	streamGroupNotReadyRetry  = 30 * time.Second
	streamGroupPartialRequeue = time.Second
	// defaultStreamPodGrace is how long a consumer must have been idle
	// before it can be reaped for matching no pod. It covers a pod whose IP
	// or hostname reaches the API server after the pod has started reading.
	defaultStreamPodGrace = 30 * time.Second
)

// streamGroupLabels are the labels of the stream metrics: the
// ValkeyStreamGroup's namespace and name.
var streamGroupLabels = []string{labelNamespace, labelName}

var (
	streamConsumersReaped = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "valkey_stream_consumers_reaped_total",
		Help: "Stream consumers deleted by a ValkeyStreamGroup.",
	}, streamGroupLabels)
	streamPendingReclaimed = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "valkey_stream_pending_reclaimed_total",
		Help: "Pending entries of reaped stream consumers moved to the claimTo consumer.",
	}, streamGroupLabels)
	streamPendingDropped = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "valkey_stream_pending_dropped_total",
		Help: "Pending entries discarded with a reaped stream consumer.",
	}, streamGroupLabels)
	// Reconcile returns no error for these, so controller-runtime's metrics
	// don't count them.
	streamGroupErrors = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "valkey_stream_group_errors_total",
		Help: "Checks of a ValkeyStreamGroup that failed.",
	}, streamGroupLabels)
)

func init() {
	metrics.Registry.MustRegister(streamConsumersReaped, streamPendingReclaimed, streamPendingDropped, streamGroupErrors)
}

// ValkeyStreamGroupReconciler reconciles a ValkeyStreamGroup object: it
// creates the consumer group if asked to, and deletes stale consumers.
type ValkeyStreamGroupReconciler struct {
	client.Client
	Scheme   *runtime.Scheme
	Recorder events.EventRecorder
	// APIReader reads pods straight from the API server: the cache can lag,
	// and a just-started pod missing from it would have its consumer reaped.
	// When nil, the Client is used.
	APIReader client.Reader

	// podGrace replaces defaultStreamPodGrace in tests.
	podGrace *time.Duration
	// dial replaces connect in tests.
	dial func(ctx context.Context, valkey *hyperv1.Valkey) (valkeyClient.Client, error)
}

// +kubebuilder:rbac:groups=hyperspike.io,resources=valkeystreamgroups,verbs=get;list;watch;update;patch
// +kubebuilder:rbac:groups=hyperspike.io,resources=valkeystreamgroups/status,verbs=get;update;patch

// Reconcile checks the group's consumers every spec.interval.
func (r *ValkeyStreamGroupReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	logger := log.FromContext(ctx)

	sg := &hyperv1.ValkeyStreamGroup{}
	if err := r.Get(ctx, req.NamespacedName, sg); err != nil {
		if apierrors.IsNotFound(err) {
			deleteStreamGroupMetrics(req.Namespace, req.Name)
		}
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}
	orig := sg.DeepCopy()
	interval := durationOr(sg.Spec.Interval, defaultStreamInterval)

	result, cond, err := r.reconcileGroup(ctx, sg, interval)
	// increase() doesn't see the first failure of a series that starts at 1.
	failures := streamGroupErrors.WithLabelValues(sg.Namespace, sg.Name)
	failures.Add(0)
	if err != nil {
		failures.Inc()
	}
	cond.Type = streamGroupReady
	cond.ObservedGeneration = sg.Generation
	meta.SetStatusCondition(&sg.Status.Conditions, cond)
	sg.Status.ObservedGeneration = sg.Generation
	if !equality.Semantic.DeepEqual(orig.Status, sg.Status) {
		if perr := r.Status().Patch(ctx, sg, client.MergeFrom(orig)); perr != nil {
			return ctrl.Result{}, errors.Join(err, fmt.Errorf("updating the status: %w", perr))
		}
	}
	if err != nil {
		logger.Error(err, "failed to reconcile stream group", "stream", sg.Spec.Stream, "group", sg.Spec.Group)
	}
	return result, nil
}

// deleteStreamGroupMetrics drops the metric series of a deleted
// ValkeyStreamGroup.
func deleteStreamGroupMetrics(namespace, name string) {
	for _, c := range []*prometheus.CounterVec{streamConsumersReaped, streamPendingReclaimed, streamPendingDropped, streamGroupErrors} {
		c.DeleteLabelValues(namespace, name)
	}
}

func durationOr(d *metav1.Duration, def time.Duration) time.Duration {
	if d == nil {
		return def
	}
	return d.Duration
}

func notReady(reason, format string, args ...any) metav1.Condition {
	return metav1.Condition{Status: metav1.ConditionFalse, Reason: reason, Message: fmt.Sprintf(format, args...)}
}

// reconcileGroup does the work; the returned condition is the Ready
// condition. Errors are reported through the condition and a requeue rather
// than returned, so a Valkey that is down doesn't back off to many minutes.
func (r *ValkeyStreamGroupReconciler) reconcileGroup(ctx context.Context, sg *hyperv1.ValkeyStreamGroup, interval time.Duration) (ctrl.Result, metav1.Condition, error) {
	retry := ctrl.Result{RequeueAfter: min(interval, streamGroupNotReadyRetry)}
	every := ctrl.Result{RequeueAfter: interval}

	valkey := &hyperv1.Valkey{}
	if err := r.Get(ctx, types.NamespacedName{Namespace: sg.Namespace, Name: sg.Spec.ValkeyRef.Name}, valkey); err != nil {
		if apierrors.IsNotFound(err) {
			return retry, notReady(reasonValkeyNotFound, "Valkey %s not found", sg.Spec.ValkeyRef.Name), nil
		}
		return retry, notReady(reasonValkeyNotFound, "getting Valkey %s: %v", sg.Spec.ValkeyRef.Name, err), err
	}
	if paused(valkey) {
		return retry, notReady(reasonValkeyPaused, "Valkey %s is paused", valkey.Name), nil
	}
	if !valkey.Status.Ready {
		return retry, notReady(reasonValkeyNotReady, "Valkey %s is not ready", valkey.Name), nil
	}

	vc, err := r.connect(ctx, valkey)
	if err != nil {
		return retry, notReady(reasonConnectFailed, "connecting to Valkey %s: %v", valkey.Name, err), err
	}
	defer vc.Close()

	stream, group := sg.Spec.Stream, sg.Spec.Group
	consumers, err := streamConsumers(ctx, vc, stream, group)
	if errors.Is(err, errNoGroup) && sg.Spec.Create {
		startID := sg.Spec.StartID
		if startID == "" {
			startID = "$"
		}
		if err := createStreamGroup(ctx, vc, stream, group, startID); err != nil {
			return retry, notReady(reasonGroupNotFound, "creating group %s on stream %s: %v", group, stream, err), err
		}
		r.Recorder.Eventf(sg, nil, corev1.EventTypeNormal, "GroupCreated", "Create", "created group %s on stream %s", group, stream)
		consumers, err = streamConsumers(ctx, vc, stream, group)
	}
	if errors.Is(err, errNoGroup) {
		return every, notReady(reasonGroupNotFound, "group %s does not exist on stream %s", group, stream), nil
	}
	if err != nil {
		return retry, notReady(reasonReapFailed, "listing consumers: %v", err), err
	}

	// The pods are listed after the consumers, never before, and from the
	// API server rather than the cache: a pod that starts in between has a
	// consumer we haven't seen, rather than a consumer we'd reap for lack of
	// its pod. A consumer must also have been idle for podGrace, in case its
	// pod's IP or hostname is not reported yet.
	var live livePeers
	if sel := sg.Spec.Reap.PodSelector; sel != nil {
		if live, err = r.livePeers(ctx, sg.Namespace, sel); err != nil {
			return retry, notReady(reasonReapFailed, "listing pods: %v", err), err
		}
	}

	claimTo := sg.Spec.Reap.ClaimTo
	if claimTo == "" {
		claimTo = defaultStreamClaimTo
	}
	claim := sg.Spec.Reap.Pending != hyperv1.PendingDrop
	podGrace := defaultStreamPodGrace
	if r.podGrace != nil {
		podGrace = *r.podGrace
	}
	stale := staleConsumers(consumers, durationOr(sg.Spec.Reap.IdleAfter, defaultStreamIdleAfter), live, podGrace, claimTo)

	var errs []error
	partial := false
	for _, c := range stale {
		done, err := r.reap(ctx, sg, vc, c, claim, claimTo)
		if err != nil {
			errs = append(errs, fmt.Errorf("consumer %s: %w", c.name, err))
		}
		partial = partial || !done
	}

	if consumers, err = streamConsumers(ctx, vc, stream, group); err == nil {
		sg.Status.Consumers = int32(min(len(consumers), math.MaxInt32))
		sg.Status.Pending = 0
		for _, c := range consumers {
			sg.Status.Pending += c.pending
		}
	} else {
		errs = append(errs, fmt.Errorf("listing consumers: %w", err))
	}

	if err := errors.Join(errs...); err != nil {
		return retry, notReady(reasonReapFailed, "%v", err), err
	}
	if partial {
		// More pending entries to claim; carry on right away.
		every = ctrl.Result{RequeueAfter: streamGroupPartialRequeue}
	}
	return every, metav1.Condition{
		Status:  metav1.ConditionTrue,
		Reason:  reasonStreamGroupReady,
		Message: fmt.Sprintf("%d consumers", sg.Status.Consumers),
	}, nil
}

// reap claims a stale consumer's pending entries (when claim is set) and
// deletes it. done is false when there are pending entries left to claim
// in a later reconcile.
func (r *ValkeyStreamGroupReconciler) reap(ctx context.Context, sg *hyperv1.ValkeyStreamGroup, vc valkeyClient.Client, c streamConsumer, claim bool, claimTo string) (done bool, err error) {
	logger := log.FromContext(ctx)
	stream, group := sg.Spec.Stream, sg.Spec.Group
	labels := prometheus.Labels{streamGroupLabels[0]: sg.Namespace, streamGroupLabels[1]: sg.Name}

	var claimed int64
	if claim && c.pending > 0 {
		var done bool
		claimed, done, err = claimPending(ctx, vc, stream, group, c.name, claimTo)
		sg.Status.PendingReclaimed += claimed
		streamPendingReclaimed.With(labels).Add(float64(claimed))
		if err != nil || !done {
			return done, err
		}
	}

	kept, dropped, err := deleteConsumer(ctx, vc, stream, group, c, claim)
	if err != nil {
		return true, err
	}
	if kept != "" {
		logger.V(1).Info("not deleting stale consumer", "consumer", c.name, "reason", kept)
		return true, nil
	}
	now := metav1.Now()
	sg.Status.Reaped++
	sg.Status.PendingDropped += dropped
	sg.Status.LastReapTime = &now
	streamConsumersReaped.With(labels).Inc()
	streamPendingDropped.With(labels).Add(float64(dropped))

	r.Recorder.Eventf(sg, nil, corev1.EventTypeNormal, "ConsumerReaped", "Reap",
		"deleted consumer %s (idle %s): %d pending entries claimed to %s, %d dropped",
		c.name, c.idle.Round(time.Second), claimed, claimTo, dropped)
	if claim && dropped > 0 {
		r.Recorder.Eventf(sg, nil, corev1.EventTypeWarning, "PendingDropped", "Reap",
			"consumer %s received %d entries after its pending entries were claimed; they were dropped with it", c.name, dropped)
	}
	logger.Info("reaped stream consumer", "consumer", c.name, "idle", c.idle, "claimed", claimed, "dropped", dropped)
	return true, nil
}

// livePeers lists the names, hostnames and IPs of the pods the selector
// selects. Terminating pods count: they may still be draining.
func (r *ValkeyStreamGroupReconciler) livePeers(ctx context.Context, namespace string, sel *metav1.LabelSelector) (livePeers, error) {
	selector, err := metav1.LabelSelectorAsSelector(sel)
	if err != nil {
		return nil, err
	}
	pods := &corev1.PodList{}
	reader := r.APIReader
	if reader == nil {
		reader = r.Client
	}
	if err := reader.List(ctx, pods, client.InNamespace(namespace), client.MatchingLabelsSelector{Selector: selector}); err != nil {
		return nil, err
	}
	live := livePeers{}
	for _, pod := range pods.Items {
		if pod.Status.Phase == corev1.PodSucceeded || pod.Status.Phase == corev1.PodFailed {
			continue
		}
		live[pod.Name] = true
		if pod.Spec.Hostname != "" {
			live[pod.Spec.Hostname] = true
		}
		for _, ip := range pod.Status.PodIPs {
			live[ip.IP] = true
		}
		if pod.Status.PodIP != "" {
			live[pod.Status.PodIP] = true
		}
	}
	return live, nil
}

// connect returns a client for the Valkey. It dials the client Service; in
// cluster mode valkey-go discovers the nodes from there and routes each
// stream command to the primary owning the stream's slot.
func (r *ValkeyStreamGroupReconciler) connect(ctx context.Context, valkey *hyperv1.Valkey) (valkeyClient.Client, error) {
	if r.dial != nil {
		return r.dial(ctx, valkey)
	}
	opt, err := (&ValkeyReconciler{Client: r.Client}).clientOption(ctx, valkey)
	if err != nil {
		return nil, err
	}
	opt.InitAddress = []string{fmt.Sprintf("%s.%s.svc:%d", valkey.Name, valkey.Namespace, resources.ValkeyPort)}
	opt.ForceSingleClient = valkey.Spec.Standalone
	opt.DisableCache = true
	return valkeyClient.NewClient(opt)
}

// SetupWithManager sets up the controller with the Manager. Status updates
// don't trigger a reconcile; the interval does.
func (r *ValkeyStreamGroupReconciler) SetupWithManager(mgr ctrl.Manager) error {
	return ctrl.NewControllerManagedBy(mgr).
		For(&hyperv1.ValkeyStreamGroup{}, builder.WithPredicates(predicate.GenerationChangedPredicate{})).
		Complete(r)
}
