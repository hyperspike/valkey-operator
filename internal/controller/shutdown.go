package controller

import (
	"context"
	"slices"
	"strings"

	corev1 "k8s.io/api/core/v1"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/log"

	"hyperspike.io/valkey-operator/internal/cluster"
)

// shutdownFailoverMajor is the first Valkey to accept the failover flag of
// shutdown-on-sigterm.
const shutdownFailoverMajor = 9

// shutdownDirective is the setting that decides what SIGTERM does.
const shutdownDirective = "shutdown-on-sigterm"

// shutdownPhase turns on shutdown-on-sigterm failover on every node that runs
// Valkey 9 or later: a primary that gets SIGTERM promotes a synced replica
// before it exits. The preStop hook does the same before SIGTERM, and also
// prefers a replica in the same member of a global Valkey, so this is the
// fallback for when the hook can't run or fails (behind a service mesh that
// stops the pod's network first, say) or times out.
//
// It is set at runtime, not in valkey.conf or the command line: an older
// Valkey refuses to start with the flag, and the pods' image may be any
// version. A node that restarts runs without it until the next reconcile,
// which its restart triggers; the preStop hook covers that window. A Valkey
// whose extraConfig sets shutdown-on-sigterm keeps its own setting.
func (r *ValkeyReconciler) shutdownPhase(ctx context.Context, s *scope) (ctrl.Result, error) {
	valkey := s.valkey
	if valkey.Spec.Standalone || setsDirective(valkey.Spec.ExtraConfig, shutdownDirective) {
		return ctrl.Result{}, nil
	}
	snap, err := r.observe(ctx, valkey)
	if err != nil {
		// Nothing here is urgent: the preStop hook does the same.
		log.FromContext(ctx).V(1).Info("not setting shutdown failover", "reason", err.Error())
		return ctrl.Result{}, nil
	}
	var set, failed []string
	for _, n := range snap.Connected() {
		done, err := enableShutdownFailover(ctx, n)
		if err != nil {
			failed = append(failed, n.Name+": "+err.Error())
		} else if done {
			set = append(set, n.Name)
		}
	}
	if len(set) > 0 {
		slices.Sort(set)
		log.FromContext(ctx).Info("turned on shutdown failover", "nodes", set)
	}
	if len(failed) > 0 {
		slices.Sort(failed)
		r.Recorder.Eventf(valkey, nil, corev1.EventTypeWarning, "ShutdownFailoverFailed", "Configure",
			"Setting %s failover: %s", shutdownDirective, strings.Join(failed, "; "))
		return ctrl.Result{RequeueAfter: liveConfigRetry}, nil
	}
	return ctrl.Result{}, nil
}

// enableShutdownFailover adds the failover flag to a node's
// shutdown-on-sigterm, keeping its other flags. It reports whether it changed
// anything.
func enableShutdownFailover(ctx context.Context, n *cluster.Node) (bool, error) {
	if n.MajorVersion < shutdownFailoverMajor || n.Conn == nil {
		return false, nil
	}
	cfg, err := n.GetConfig(ctx, shutdownDirective)
	if err != nil {
		return false, err
	}
	flags := strings.Fields(cfg[shutdownDirective])
	if slices.Contains(flags, "failover") {
		return false, nil
	}
	// "default" is the absence of flags; it can't be combined with another.
	flags = slices.DeleteFunc(flags, func(f string) bool { return f == "default" })
	return true, n.SetConfig(ctx, shutdownDirective, strings.Join(append(flags, "failover"), " "))
}

// setsDirective reports whether a valkey.conf fragment sets directive.
func setsDirective(conf, directive string) bool {
	for _, line := range strings.Split(conf, "\n") {
		if f := strings.Fields(line); len(f) > 0 && strings.EqualFold(f[0], directive) {
			return true
		}
	}
	return false
}
