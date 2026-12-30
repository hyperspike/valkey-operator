package controller

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"k8s.io/apimachinery/pkg/api/meta"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/log"

	hyperv1 "hyperspike.io/valkey-operator/api/v1"
	"hyperspike.io/valkey-operator/internal/cluster"
	"hyperspike.io/valkey-operator/internal/resources"
)

// A reconcile is a list of phases, run in order. Each brings one concern to
// where the spec wants it, and reports the conditions of that concern itself.
// The order is what keeps data safe: what a phase relies on is settled by the
// ones before it, and a phase that has to wait for the cluster ends the
// reconcile, so the ones after it never act on a cluster in between.
//
// The ValkeyGlobal of a member has no controller of its own. It is the other
// half of one Valkey's desired state, and its status is what that Valkey's
// reconcile saw and decided while it was connected to the nodes: the home
// verdict (SplitHome) and the promoted epoch decide what the next topology
// phase may do. A second controller would have to dial the same nodes to
// learn the same things, and the two could act on different verdicts.

// scope is what the phases of one reconcile share.
type scope struct {
	valkey *hyperv1.Valkey
	// status holds the Valkey as it was read, and how the reconcile goes.
	status *statusTracker
	// close ends the session, which holds the credentials, the clients and
	// what the nodes last reported (see session.go).
	close func()
	// global is nil unless the Valkey is a member of a global one. The
	// membership phase sets it.
	global *globalContext
}

// newScope starts a reconcile of valkey. The steps find the status tracker
// and the session in the context.
func newScope(ctx context.Context, valkey *hyperv1.Valkey) (context.Context, *scope) {
	s := &scope{valkey: valkey}
	ctx, s.status = withStatusTracker(ctx, valkey)
	ctx, s.close = withSession(ctx)
	return ctx, s
}

// externalAccess is the kind of external access the spec asks for, or "".
func (s *scope) externalAccess() string {
	if ea := s.valkey.Spec.ExternalAccess; ea != nil && ea.Enabled {
		return ea.Type
	}
	return ""
}

type phase struct {
	name string
	run  func(context.Context, *scope) (ctrl.Result, error)
}

// errHalt is returned by a phase after which no other may run in this
// reconcile. It is not a failure: the phase's result says when to come back.
var errHalt = errors.New("the remaining phases wait")

func (r *ValkeyReconciler) phases() []phase {
	return []phase{
		{"hibernation", r.hibernationPhase},
		{"membership", r.membershipPhase},
		{"config", r.configPhase},
		{"security", r.securityPhase},
		{"services", r.servicesPhase},
		{"workload", r.workloadPhase},
		{"sentinel", r.sentinelPhase},
		{"topology", r.topologyPhase},
		{"rollout", r.rolloutPhase},
		{"persistence", r.persistencePhase},
		{"liveConfig", r.liveConfigPhase},
		{"users", r.aclPhase},
		{"shutdown", r.shutdownPhase},
	}
}

// runPhases runs the phases until one fails or halts, and returns the
// soonest time any of them wants to come back.
func runPhases(ctx context.Context, s *scope, phases []phase) (ctrl.Result, error) {
	var result ctrl.Result
	for _, p := range phases {
		res, err := p.run(log.IntoContext(ctx, log.FromContext(ctx).WithValues("phase", p.name)), s)
		result = soonest(result, res)
		switch {
		case errors.Is(err, errHalt):
			return result, nil
		case err != nil:
			return ctrl.Result{}, err
		}
	}
	return result, nil
}

// soonest merges two results. A zero RequeueAfter asks for nothing.
func soonest(a, b ctrl.Result) ctrl.Result {
	if a.RequeueAfter == 0 || (b.RequeueAfter > 0 && b.RequeueAfter < a.RequeueAfter) {
		return b
	}
	return a
}

// reconcileValkey is the body of Reconcile, for a Valkey with a valid spec.
func (r *ValkeyReconciler) reconcileValkey(ctx context.Context, s *scope) (ctrl.Result, error) {
	return runPhases(ctx, s, r.phases())
}

// each runs the steps in order up to the first that fails.
func each(ctx context.Context, valkey *hyperv1.Valkey, steps ...func(context.Context, *hyperv1.Valkey) error) error {
	for _, step := range steps {
		if err := step(ctx, valkey); err != nil {
			return err
		}
	}
	return nil
}

// waitServing ends the reconcile for a step that waits for the cluster while it
// keeps serving: Progressing, with the given reason. Any other error stays
// one.
func waitServing(ctx context.Context, reason string, err error) (ctrl.Result, error) {
	if !errors.Is(err, errClusterNotReady) {
		return ctrl.Result{}, err
	}
	log.FromContext(ctx).V(1).Info("waiting, requeueing", "for", reason, "reason", err.Error())
	markProgressing(ctx, reason, err.Error())
	return requeueFor(err), errHalt
}

// waitSpread ends the reconcile while a failover that spreads the primaries
// lands (errSpreadWait). It is planned and the cluster keeps serving: Ready,
// Available and Progressing keep their values until it lands.
func waitSpread(ctx context.Context, err error) (ctrl.Result, error) {
	log.FromContext(ctx).V(1).Info("waiting, requeueing", "reason", err.Error())
	return ctrl.Result{RequeueAfter: time.Second}, errHalt
}

// waitUnready is waitServing for a cluster that may not be serving. It clears
// Ready, so it is never stale while the cluster changes shape, and looks
// whether the cluster serves all the same, as it does while slots migrate.
func (r *ValkeyReconciler) waitUnready(ctx context.Context, valkey *hyperv1.Valkey, err error) (ctrl.Result, error) {
	notReady := errors.Is(err, errClusterNotReady)
	changed := sessionFrom(ctx).wasChanged()
	if notReady {
		// A cluster that isn't ready is when status.nodes is most useful, so
		// it is refreshed here as well as on the healthy path, but throttled:
		// this path requeues every 5s and the probe dials every pod. Less
		// so after this reconcile changed the cluster, as what it said
		// before no longer holds, but still: a reshard changes it on every
		// pass and requeues every second.
		every := nodeProbeInterval
		switch {
		case valkey.Status.Ready:
			// The first pass that isn't Ready probes whatever the last
			// probe was: Available is kept from here on while the probes
			// are throttled, so what it keeps has to have been seen.
			every = 0
		case changed:
			every = nodeProbeChangedInterval
		}
		r.refreshNodeStatus(ctx, valkey, every)
	}
	// Whether it serves matters only to a Valkey that is or will be marked
	// not Ready (see setStandardConditions). It is read from what this
	// reconcile already saw, the probe above included, as asking would dial
	// every pod each time. Without that, Available keeps what it said last,
	// unless this reconcile changed the cluster since or failed: then it
	// can't be vouched for. What it said last was seen by a probe: the
	// first pass that isn't Ready always probes, and later ones at least
	// every nodeProbeInterval.
	if t := trackerFrom(ctx); t != nil && (notReady || !valkey.Status.Ready) {
		switch snap := sessionFrom(ctx).snapshot(resources.Valkey); {
		case snap != nil:
			t.serving = snap.Serving(int(resources.PodCount(valkey)))
		case changed, err != nil && !notReady:
			// A reconcile that fails looked at nothing, and may fail like
			// this for good: Available must not keep vouching for it.
			t.serving = false
		default:
			t.serving = meta.IsStatusConditionTrue(valkey.Status.Conditions, hyperv1.ValkeyConditionAvailable)
		}
	}
	if !notReady {
		return ctrl.Result{}, err
	}
	log.FromContext(ctx).V(1).Info("cluster not ready, requeueing", "reason", err.Error())
	valkey.Status.Ready = false
	markProgressing(ctx, "ClusterChanging", strings.TrimPrefix(err.Error(), errClusterNotReady.Error()+": "))
	return requeueFor(err), errHalt
}

// requeueFor returns when to come back for a transient state: when it says,
// or after 5 seconds.
func requeueFor(err error) ctrl.Result {
	// 0 would mean not to come back at all.
	return ctrl.Result{RequeueAfter: max(cluster.RetryAfter(err, 5*time.Second), time.Millisecond)}
}

// hibernationPhase stops the pods of a hibernating Valkey. It keeps its
// objects and volumes but runs no pods, so no later phase (which reads from
// or starts the nodes) may run.
func (r *ValkeyReconciler) hibernationPhase(ctx context.Context, s *scope) (ctrl.Result, error) {
	hibernating, err := r.reconcileHibernation(ctx, s.valkey)
	if err == nil && hibernating {
		err = errHalt
	}
	return ctrl.Result{}, err
}

// membershipPhase holds a global member until its ValkeyGlobal exists and its
// spec agrees with it, before it creates anything.
func (r *ValkeyReconciler) membershipPhase(ctx context.Context, s *scope) (ctrl.Result, error) {
	global, err := r.loadGlobal(ctx, s.valkey)
	if err != nil {
		return r.waitUnready(ctx, s.valkey, err)
	}
	s.global = global
	return ctrl.Result{}, nil
}

// configPhase settles what the servers are configured with: the password,
// the persistence mode, and the ConfigMap rendered from them.
func (r *ValkeyReconciler) configPhase(ctx context.Context, s *scope) (ctrl.Result, error) {
	var result ctrl.Result
	// The password, before anything dials the pods or the proxy config,
	// which embeds it, is written: a new CR whose Secret came after the
	// proxy never got past it. A rotation the pods can't all take yet waits
	// (see passwordrotation.go) while the rest of the reconcile goes on.
	if !s.valkey.Spec.AnonymousAuth {
		password, err := r.upsertSecret(ctx, s.valkey)
		if err != nil {
			return ctrl.Result{}, err
		}
		rotating, err := r.reconcileAuth(ctx, s.valkey, password)
		if err != nil {
			return ctrl.Result{}, err
		}
		if rotating {
			result.RequeueAfter = 5 * time.Second
		}
	}
	// status.persistence must hold the mode the nodes' files are in before
	// valkey.conf is rendered from it or the pods are rolled.
	if err := r.initPersistenceStatus(ctx, s.valkey); err != nil {
		return waitServing(ctx, "ReadingPersistence", err)
	}
	return result, r.upsertConfigMap(ctx, s.valkey)
}

// securityPhase writes who the pods are and who may talk to them, before
// anything exposes them.
func (r *ValkeyReconciler) securityPhase(ctx context.Context, s *scope) (ctrl.Result, error) {
	if err := r.upsertServiceAccount(ctx, s.valkey); err != nil {
		return ctrl.Result{}, err
	}
	if err := r.reconcileNetworkPolicy(ctx, s.valkey, s.global); err != nil {
		return ctrl.Result{}, err
	}
	if !s.valkey.Spec.TLS {
		return ctrl.Result{}, nil
	}
	if err := r.upsertCertificate(ctx, s.valkey); err != nil {
		return ctrl.Result{}, err
	}
	if s.valkey.Spec.TLSClientAuth == nil {
		return ctrl.Result{}, nil
	}
	// Before the pods ask for it: the operator dials them with it.
	_, err := r.applyChild(ctx, s.valkey, resources.OperatorClientCertificate(s.valkey))
	return ctrl.Result{}, err
}

// servicesPhase writes the ways in: the Services, what the other members of a
// global Valkey and Prometheus use, and external access.
func (r *ValkeyReconciler) servicesPhase(ctx context.Context, s *scope) (ctrl.Result, error) {
	if err := each(ctx, s.valkey, r.upsertService, r.upsertServiceHeadless); err != nil {
		return ctrl.Result{}, err
	}
	if s.global != nil {
		if err := r.upsertServiceExport(ctx, s.valkey, s.global); err != nil {
			return ctrl.Result{}, err
		}
	}
	if s.global.loadBalancer() {
		if err := r.upsertGlobalLBServices(ctx, s.valkey, s.global); err != nil {
			return ctrl.Result{}, err
		}
	}
	if s.valkey.Spec.ServiceMonitor {
		if err := each(ctx, s.valkey, r.upsertServiceMonitor, r.upsertMetricsService); err != nil {
			return ctrl.Result{}, err
		}
	}
	// What the spec no longer asks for is taken away: external access
	// turned off, or switched to the other kind, must stop exposing the pods.
	switch s.externalAccess() {
	case resources.LoadBalancer:
		if err := r.deleteExternalAccessProxy(ctx, s.valkey); err != nil {
			return ctrl.Result{}, err
		}
		return ctrl.Result{}, r.upsertExternalAccessLBSvc(ctx, s.valkey)
	case "Proxy":
		if err := r.pruneExternalAccessLBSvcs(ctx, s.valkey, nil); err != nil {
			return ctrl.Result{}, err
		}
		if s.valkey.Spec.TLS {
			if err := r.upsertProxyCertificate(ctx, s.valkey); err != nil {
				return ctrl.Result{}, err
			}
		}
		return ctrl.Result{}, each(ctx, s.valkey, r.upsertExternalAccessProxySecret,
			r.upsertExternalAccessProxySvc, r.upsertExternalAccessProxyDeployment)
	}
	if err := r.pruneExternalAccessLBSvcs(ctx, s.valkey, nil); err != nil {
		return ctrl.Result{}, err
	}
	return ctrl.Result{}, r.deleteExternalAccessProxy(ctx, s.valkey)
}

// workloadPhase writes the workload, and first moves the data off the pods
// that this takes away.
func (r *ValkeyReconciler) workloadPhase(ctx context.Context, s *scope) (ctrl.Result, error) {
	if err := r.upsertPodDisruptionBudget(ctx, s.valkey); err != nil {
		return ctrl.Result{}, err
	}
	// A standalone server has no cluster to surge or drain.
	if !s.valkey.Spec.Standalone {
		// While surge pods exist only the surge rollout runs: the topology
		// phase would forget the surge nodes, which it doesn't know.
		surging, err := r.surgeInProgress(ctx, s.valkey)
		if err != nil {
			return ctrl.Result{}, err
		}
		if surging {
			return r.surge(ctx, s.valkey)
		}
		if err := r.drainRemovedPods(ctx, s.valkey); errors.Is(err, errSpreadWait) {
			return waitSpread(ctx, err)
		} else if err != nil {
			return r.waitUnready(ctx, s.valkey, err)
		}
	}
	if wait, err := r.prepareRestore(ctx, s.valkey); err != nil {
		return ctrl.Result{}, err
	} else if wait != "" {
		log.FromContext(ctx).Info("waiting to restore", "reason", wait)
		return ctrl.Result{RequeueAfter: restoreWait}, nil
	}
	if err := r.workload(s.valkey).apply(ctx, false); err != nil {
		return ctrl.Result{}, err
	}
	if err := r.repairRollout(ctx, s.valkey); err != nil {
		return ctrl.Result{}, err
	}
	if meta.IsStatusConditionTrue(s.valkey.Status.Conditions, ConditionUpgradePending) {
		return ctrl.Result{RequeueAfter: upgradePoll}, nil
	}
	if s.status.upgrading {
		return ctrl.Result{RequeueAfter: placePoll}, nil
	}
	return ctrl.Result{}, nil
}

// surge moves a rollout through temporary surge pods one step further.
// Template changes still apply (the partition holds them); a shrink waits
// until the rollout is done.
func (r *ValkeyReconciler) surge(ctx context.Context, valkey *hyperv1.Valkey) (ctrl.Result, error) {
	if err := r.workload(valkey).apply(ctx, true); err != nil {
		return ctrl.Result{}, err
	}
	if err := r.repairRollout(ctx, valkey); err != nil {
		return ctrl.Result{}, err
	}
	res, err := r.reconcileSurge(ctx, valkey)
	if t := trackerFrom(ctx); t != nil && err != nil && !errors.Is(err, errClusterNotReady) {
		// It found the cluster serving before the step that failed, which
		// may fail like this for good: Available must not keep vouching
		// for it (as in waitUnready).
		t.serving = false
	}
	// Primaries move to the surge pods and back during the rollout.
	r.refreshNodeStatus(ctx, valkey, nodeProbeInterval)
	markProgressing(ctx, "RollingOut", "replacing the pods through temporary surge pods")
	if err == nil {
		err = errHalt
	}
	return res, err
}

// drainRemovedPods moves every slot (and its keys) off the pods that a
// smaller cluster no longer has, before the workload deletes them.
func (r *ValkeyReconciler) drainRemovedPods(ctx context.Context, valkey *hyperv1.Valkey) error {
	shrinking, err := r.isShrinking(ctx, valkey)
	if err != nil || !shrinking {
		return err
	}
	err = r.reconcileTopology(ctx, valkey)
	if err == nil {
		return nil
	}
	// Still roll out unrelated changes (an image fix, say) while the drain
	// waits, or a broken pod could block its own repair.
	if uerr := r.workload(valkey).apply(ctx, true); uerr != nil {
		return fmt.Errorf("updating the workload while its pods are drained: %w", uerr)
	}
	if rerr := r.repairRollout(ctx, valkey); rerr != nil {
		return fmt.Errorf("replacing broken pods while others are drained: %w", rerr)
	}
	return err
}

// topologyPhase forms the cluster, and ends the reconcile until it is
// healthy.
func (r *ValkeyReconciler) topologyPhase(ctx context.Context, s *scope) (ctrl.Result, error) {
	if !s.valkey.Spec.Standalone {
		err := r.reconcileTopology(ctx, s.valkey)
		if errors.Is(err, errSpreadWait) {
			return waitSpread(ctx, err)
		}
		if err != nil {
			return r.waitUnready(ctx, s.valkey, err)
		}
	}
	if resources.OperatorFailover(s.valkey) {
		if err := r.superviseFailover(ctx, s.valkey); err != nil {
			return r.waitUnready(ctx, s.valkey, err)
		}
	}
	if err := r.checkHealth(ctx, s.valkey); err != nil {
		return r.waitUnready(ctx, s.valkey, err)
	}
	r.refreshNodeStatus(ctx, s.valkey, 0)
	if !s.valkey.Status.Ready {
		markProgressing(ctx, "WaitingForHealthy", "waiting for the cluster to become healthy")
		return ctrl.Result{RequeueAfter: 5 * time.Second}, errHalt
	}
	// A failover where every pod stays ready raises no event, so a healthy
	// cluster is checked again periodically to keep status.nodes current.
	return ctrl.Result{RequeueAfter: r.nodeStatusRefresh()}, nil
}

// rolloutPhase moves a held rollout one pod further while the cluster is
// healthy; the rest of the reconcile still runs meanwhile.
func (r *ValkeyReconciler) rolloutPhase(ctx context.Context, s *scope) (ctrl.Result, error) {
	rolling, err := r.advanceRollout(ctx, s.valkey)
	if err != nil {
		return ctrl.Result{}, err
	}
	if !s.valkey.Spec.Standalone && s.externalAccess() == resources.LoadBalancer {
		// The cluster already serves on its pod addresses, so waiting for
		// the LoadBalancer IPs, or for a pod to announce them on, is
		// Progressing: Available, but not Ready.
		if err := r.setClusterAnnounceIp(ctx, s.valkey); err != nil {
			return waitServing(ctx, "AnnouncingLoadBalancerIPs", err)
		}
	}
	if !rolling {
		return ctrl.Result{}, nil
	}
	markProgressing(ctx, "RollingOut", "replacing the pods one at a time")
	return ctrl.Result{RequeueAfter: 5 * time.Second}, nil
}

// persistencePhase switches the persistence mode on a healthy cluster. It
// does not clear Ready: the cluster keeps serving while it happens.
func (r *ValkeyReconciler) persistencePhase(ctx context.Context, s *scope) (ctrl.Result, error) {
	if err := r.reconcilePersistence(ctx, s.valkey); err != nil {
		return waitServing(ctx, "SwitchingPersistence", err)
	}
	return ctrl.Result{}, nil
}
