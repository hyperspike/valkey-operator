package controller

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	valkeyClient "github.com/valkey-io/valkey-go"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/log"

	hyperv1 "hyperspike.io/valkey-operator/api/v1"
	"hyperspike.io/valkey-operator/internal/resources"
)

// ConfigAppliedCondition is True when every node runs the values extraConfig
// gives the live directives (resources.LiveDirectives). It is absent when
// extraConfig sets none.
const ConfigAppliedCondition = "ConfigApplied"

// liveConfigRetry is how soon a live setting that couldn't be applied is
// tried again.
const liveConfigRetry = 30 * time.Second

// liveConfigPhase applies the live directives of extraConfig to every node
// with CONFIG SET. Their values are left out of the pod template's config
// hash, so changing one doesn't roll the pods. valkey.conf has the new value
// too, for a node that restarts; one that restarts before the kubelet
// refreshes its copy comes back with the old value, and the next reconcile
// sets it again. A setting a node refuses is reported, but holds nothing
// else back.
func (r *ValkeyReconciler) liveConfigPhase(ctx context.Context, s *scope) (ctrl.Result, error) {
	valkey := s.valkey
	settings := resources.LiveSettings(valkey.Spec.ExtraConfig)
	if len(settings) == 0 {
		meta.RemoveStatusCondition(&valkey.Status.Conditions, ConfigAppliedCondition)
		return ctrl.Result{}, nil
	}
	clients, err := r.persistenceClients(ctx, valkey, -1)
	if err != nil {
		if !errors.Is(err, errClusterNotReady) {
			return ctrl.Result{}, err
		}
		setConfigCondition(valkey, metav1.ConditionFalse, "WaitingForNodes", err.Error())
		return ctrl.Result{RequeueAfter: 5 * time.Second}, nil
	}
	var failed []string
	nodes := map[string]int{}
	for name, vc := range clients {
		sets, err := applyLiveSettings(ctx, vc, settings)
		for _, d := range sets {
			nodes[d]++
		}
		if err != nil {
			failed = append(failed, fmt.Sprintf("%s: %v", name, err))
		}
	}
	var changed []string
	for _, st := range settings {
		if n := nodes[st.Directive]; n > 0 {
			changed = append(changed, fmt.Sprintf("%s %q on %d nodes", st.Directive, st.Value, n))
		}
	}
	slices.Sort(failed)
	if len(changed) > 0 {
		log.FromContext(ctx).Info("applied live config", "settings", changed)
		r.Recorder.Eventf(valkey, nil, corev1.EventTypeNormal, "ConfigApplied", "Configure",
			"Applied without a restart: %s", strings.Join(changed, ", "))
	}
	if len(failed) > 0 {
		msg := "applying extraConfig: " + strings.Join(failed, "; ")
		r.Recorder.Eventf(valkey, nil, corev1.EventTypeWarning, "ConfigFailed", "Configure", "%s", msg)
		setConfigCondition(valkey, metav1.ConditionFalse, "Failed", msg)
		return ctrl.Result{RequeueAfter: liveConfigRetry}, nil
	}
	setConfigCondition(valkey, metav1.ConditionTrue, "Applied",
		fmt.Sprintf("%d live settings applied on %d nodes", len(settings), len(clients)))
	return ctrl.Result{}, nil
}

// applyLiveSettings sets on one node each setting whose value differs from
// what it runs, and returns the directives it set.
func applyLiveSettings(ctx context.Context, vc valkeyClient.Client, settings []resources.LiveSetting) ([]string, error) {
	names := make([]string, len(settings))
	for i, s := range settings {
		names[i] = s.Directive
	}
	live, err := vc.Do(ctx, vc.B().ConfigGet().Parameter(names...).Build()).AsStrMap()
	if err != nil {
		return nil, fmt.Errorf("CONFIG GET: %w", err)
	}
	var sets [][2]string
	var set []string
	for _, s := range settings {
		if v, ok := live[s.Directive]; ok && resources.SameLiveValue(s.Directive, v, s.Value) {
			continue
		}
		sets = append(sets, [2]string{s.Directive, s.Value})
		set = append(set, s.Directive)
	}
	// One at a time, so the ones before a refused value stay applied and are
	// reported as such.
	for i, kv := range sets {
		if err := configSet(ctx, vc, [][2]string{kv}); err != nil {
			return set[:i], err
		}
	}
	return set, nil
}

func setConfigCondition(valkey *hyperv1.Valkey, status metav1.ConditionStatus, reason, message string) {
	meta.SetStatusCondition(&valkey.Status.Conditions, metav1.Condition{
		Type:               ConfigAppliedCondition,
		Status:             status,
		Reason:             reason,
		Message:            message,
		ObservedGeneration: valkey.Generation,
	})
}
