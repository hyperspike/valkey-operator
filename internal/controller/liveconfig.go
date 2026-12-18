package controller

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"

	valkeyClient "github.com/valkey-io/valkey-go"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/log"

	hyperv1 "hyperspike.io/valkey-operator/api/v1"
	"hyperspike.io/valkey-operator/internal/cluster"
	"hyperspike.io/valkey-operator/internal/resources"
)

// ConfigAppliedCondition is True when every node runs the values extraConfig
// gives the live directives (resources.LiveDirectives). It is absent when
// extraConfig sets none.
const ConfigAppliedCondition = "ConfigApplied"

// ConfigDriftCondition is True while a node runs a live directive with a
// value the operator did not give it and has not set back (see
// status.configDrift). It is False with reason Restored after the operator
// set a declared directive back, until the next drift.
const ConfigDriftCondition = "ConfigDrift"

// liveConfigRetry is how soon a live setting that couldn't be applied is
// tried again.
const liveConfigRetry = 30 * time.Second

// driftCheckInterval is how often the nodes' live directives are checked for
// changes made outside the operator while nothing else reconciles the Valkey.
const driftCheckInterval = 5 * time.Minute

// configMapLag is how long after the ConfigMap changes a node that starts may
// still read the old valkey.conf: the kubelet refreshes its copy of a
// mounted ConfigMap about once a minute, through a cache of its own.
const configMapLag = 3 * time.Minute

// liveConfigPhase applies the live directives of extraConfig to every node
// with CONFIG SET. Their values are left out of the pod template's config
// hash, so changing one doesn't roll the pods. valkey.conf has the new value
// too, for a node that restarts; one that restarts before the kubelet
// refreshes its copy comes back with the old value, and the next reconcile
// sets it again. A setting a node refuses is reported, but holds nothing
// else back.
//
// It also reports drift: a node running a live directive with a value the
// operator did not give it. A directive extraConfig sets is set back; one
// it doesn't set is only reported (see ConfigDriftCondition).
func (r *ValkeyReconciler) liveConfigPhase(ctx context.Context, s *scope) (ctrl.Result, error) {
	valkey := s.valkey
	settings := resources.LiveSettings(valkey.Spec.ExtraConfig)
	if len(settings) == 0 {
		meta.RemoveStatusCondition(&valkey.Status.Conditions, ConfigAppliedCondition)
	}
	clients, err := r.persistenceClients(ctx, valkey, -1)
	if err != nil {
		if !errors.Is(err, errClusterNotReady) {
			return ctrl.Result{}, err
		}
		if len(settings) == 0 {
			// Nothing to apply; drift is checked once the nodes are back.
			return ctrl.Result{}, nil
		}
		setConfigCondition(valkey, metav1.ConditionFalse, "WaitingForNodes", err.Error())
		return ctrl.Result{RequeueAfter: 5 * time.Second}, nil
	}
	now := time.Now()
	recorded := map[string]hyperv1.LiveConfigValue{}
	for _, v := range valkey.Status.LiveConfig {
		recorded[v.Directive] = v
	}
	var (
		failed   []string
		applied  = map[string]int{} // nodes each directive was set on
		restored []hyperv1.ConfigDrift
		drift    []hyperv1.ConfigDrift
		// unseen are the pods that couldn't be checked, whose drift stays
		// as last reported.
		unseen = map[string]bool{}
		// notRun are the directives extraConfig sets that a node may not run.
		notRun = map[string]bool{}
		// stillRun are the recorded directives extraConfig no longer sets
		// that a node may still run, until it restarts.
		stillRun = map[string]bool{}
	)
	for _, name := range slices.Sorted(maps.Keys(clients)) {
		vc := clients[name]
		n, err := readNodeLive(ctx, vc, now)
		if err != nil {
			failed = append(failed, fmt.Sprintf("%s: %v", name, err))
			unseen[name] = true
			for _, st := range settings {
				notRun[st.Directive] = true
			}
			for d := range recorded {
				stillRun[d] = true
			}
			continue
		}
		c := checkNode(name, n, valkey.Spec.ExtraConfig, settings, recorded)
		for _, d := range c.keep {
			stillRun[d] = true
		}
		drift = append(drift, c.drift...)
		sets := slices.Clone(c.set)
		for _, d := range c.restore {
			sets = append(sets, resources.LiveSetting{Directive: d.Directive, Value: d.Expected})
		}
		done, err := setLive(ctx, vc, sets)
		for _, st := range c.set {
			if slices.Contains(done, st.Directive) {
				applied[st.Directive]++
			} else {
				notRun[st.Directive] = true
			}
		}
		for _, d := range c.restore {
			if slices.Contains(done, d.Directive) {
				restored = append(restored, d)
			} else {
				notRun[d.Directive] = true
				drift = append(drift, d)
			}
		}
		if err != nil {
			failed = append(failed, fmt.Sprintf("%s: %v", name, err))
		}
	}
	valkey.Status.LiveConfig = nextLiveConfig(settings, recorded, notRun, stillRun, now)
	r.reportDrift(ctx, valkey, drift, restored, unseen)

	var changed []string
	for _, st := range settings {
		if n := applied[st.Directive]; n > 0 {
			changed = append(changed, fmt.Sprintf("%s %q on %d nodes", st.Directive, st.Value, n))
		}
	}
	if len(changed) > 0 {
		log.FromContext(ctx).Info("applied live config", "settings", changed)
		r.Recorder.Eventf(valkey, nil, corev1.EventTypeNormal, "ConfigApplied", "Configure",
			"Applied without a restart: %s", strings.Join(changed, ", "))
	}
	if len(failed) > 0 {
		slices.Sort(failed)
		msg := "applying extraConfig: " + strings.Join(failed, "; ")
		if len(settings) == 0 {
			// Only the drift check failed: there is nothing to apply.
			log.FromContext(ctx).Info("could not check live config", "nodes", failed)
			return ctrl.Result{RequeueAfter: liveConfigRetry}, nil
		}
		r.Recorder.Eventf(valkey, nil, corev1.EventTypeWarning, "ConfigFailed", "Configure", "%s", eventNote(msg))
		setConfigCondition(valkey, metav1.ConditionFalse, "Failed", msg)
		return ctrl.Result{RequeueAfter: liveConfigRetry}, nil
	}
	if len(settings) > 0 {
		setConfigCondition(valkey, metav1.ConditionTrue, "Applied",
			fmt.Sprintf("%d live settings applied on %d nodes", len(settings), len(clients)))
	}
	return ctrl.Result{RequeueAfter: driftCheckInterval}, nil
}

// eventNote cuts a message to what an event holds, 1024 characters; the
// condition has it all.
func eventNote(msg string) string {
	if len(msg) <= 1000 {
		return msg
	}
	return strings.ToValidUTF8(msg[:1000], "") + "..."
}

// nodeLive is what a node runs.
type nodeLive struct {
	// values are the live directives, as CONFIG GET reports them.
	values map[string]string
	// major is the node's Valkey major version, 0 if unknown.
	major int
	// started is when the node's server started.
	started time.Time
}

// readNodeLive reads a node's live directives and when it started.
func readNodeLive(ctx context.Context, vc valkeyClient.Client, now time.Time) (nodeLive, error) {
	values, err := vc.Do(ctx, vc.B().ConfigGet().Parameter(resources.LiveDirectives...).Build()).AsStrMap()
	if err != nil {
		return nodeLive{}, fmt.Errorf("CONFIG GET: %w", err)
	}
	s, err := vc.Do(ctx, vc.B().Info().Section("server").Build()).ToString()
	if err != nil {
		return nodeLive{}, fmt.Errorf("INFO server: %w", err)
	}
	info := cluster.ParseInfo(s)
	n := nodeLive{values: values, major: majorVersion(info["valkey_version"])}
	if up, err := strconv.ParseInt(strings.TrimSpace(info["uptime_in_seconds"]), 10, 64); err == nil {
		n.started = now.Add(-time.Duration(up) * time.Second)
	}
	return n, nil
}

// majorVersion parses the major version of "9.2.1"; 0 if it can't.
func majorVersion(v string) int {
	major, _, _ := strings.Cut(strings.TrimSpace(v), ".")
	n, err := strconv.Atoi(major)
	if err != nil {
		return 0
	}
	return n
}

// liveCheck is what one node needs.
type liveCheck struct {
	// set are the values extraConfig gives that the node doesn't run yet.
	set []resources.LiveSetting
	// restore are the directives extraConfig sets that were changed on the
	// node outside the operator, to be set back.
	restore []hyperv1.ConfigDrift
	// drift are the directives extraConfig doesn't set that were changed on
	// the node outside the operator, only reported.
	drift []hyperv1.ConfigDrift
	// keep are the recorded directives extraConfig no longer sets that the
	// node still runs: it hasn't restarted since they were taken out.
	keep []string
}

// checkNode compares what a node runs with what it should. A value of a
// directive extraConfig sets is drift when it is neither that value nor the
// one the operator last set (recorded), which a node can still run while a
// change rolls out. A node that started within configMapLag of the last set
// may have read the valkey.conf from before it: its value is a change to
// apply, not drift. A directive extraConfig doesn't set should have the value
// the node started with (resources.StartValue).
func checkNode(pod string, n nodeLive, extraConfig string, settings []resources.LiveSetting, recorded map[string]hyperv1.LiveConfigValue) liveCheck {
	var c liveCheck
	for _, d := range resources.LiveDirectives {
		live, ok := n.values[d]
		if !ok {
			continue
		}
		rec, hasRec := recorded[d]
		if i := slices.IndexFunc(settings, func(s resources.LiveSetting) bool { return s.Directive == d }); i >= 0 {
			want := settings[i]
			switch {
			case resources.SameLiveValue(d, live, want.Value):
			case !hasRec, resources.SameLiveValue(d, live, rec.Value), staleConf(n.started, rec.AppliedAt.Time):
				c.set = append(c.set, want)
			default:
				c.restore = append(c.restore, hyperv1.ConfigDrift{Pod: pod, Directive: d, Expected: want.Value, Live: live, Declared: true})
			}
			continue
		}
		if resources.SetsDirective(extraConfig, d) {
			// Set in a form that isn't applied live: whatever valkey.conf
			// makes of it.
			continue
		}
		if hasRec && resources.SameLiveValue(d, live, rec.Value) {
			c.keep = append(c.keep, d)
			continue
		}
		want, ok := resources.StartValue(d, n.major)
		if !ok || resources.SameLiveValue(d, live, want) {
			continue
		}
		c.drift = append(c.drift, hyperv1.ConfigDrift{Pod: pod, Directive: d, Expected: want, Live: live})
	}
	return c
}

// staleConf reports whether a node that started at started may have read a
// valkey.conf from before a change applied at applied.
func staleConf(started, applied time.Time) bool {
	return !started.IsZero() && !started.Before(applied) && started.Before(applied.Add(configMapLag))
}

// setLive sets each setting on a node, and returns the directives it set.
// The error names every setting the node refused.
func setLive(ctx context.Context, vc valkeyClient.Client, settings []resources.LiveSetting) ([]string, error) {
	// One at a time, so that a refused value holds back none of the others.
	var set, refused []string
	for _, s := range settings {
		err := configSet(ctx, vc, [][2]string{{s.Directive, s.Value}})
		if err == nil {
			set = append(set, s.Directive)
			continue
		}
		refused = append(refused, err.Error())
		if answer := (*valkeyClient.ValkeyError)(nil); !errors.As(err, &answer) {
			// The node is gone: the others would fail too.
			break
		}
	}
	if len(refused) > 0 {
		return set, errors.New(strings.Join(refused, "; "))
	}
	return set, nil
}

// nextLiveConfig returns status.liveConfig after a pass: a value extraConfig
// gives is recorded once every node runs it, and a directive it no longer
// sets is forgotten once no node runs the recorded value.
func nextLiveConfig(settings []resources.LiveSetting, recorded map[string]hyperv1.LiveConfigValue, notRun, stillRun map[string]bool, now time.Time) []hyperv1.LiveConfigValue {
	var out []hyperv1.LiveConfigValue
	for _, st := range settings {
		rec, ok := recorded[st.Directive]
		switch {
		case ok && rec.Value == st.Value:
			out = append(out, rec)
		case !notRun[st.Directive]:
			out = append(out, hyperv1.LiveConfigValue{Directive: st.Directive, Value: st.Value, AppliedAt: metav1.NewTime(now)})
		case ok:
			out = append(out, rec)
		}
	}
	for d, rec := range recorded {
		if !slices.ContainsFunc(settings, func(s resources.LiveSetting) bool { return s.Directive == d }) && stillRun[d] {
			out = append(out, rec)
		}
	}
	slices.SortFunc(out, func(a, b hyperv1.LiveConfigValue) int { return cmp.Compare(a.Directive, b.Directive) })
	return out
}

// reportDrift records the drift found in status.configDrift and the
// ConfigDrift condition, and raises an event for each change: drift that
// appeared, drift set back, and drift gone. The entries of pods that couldn't
// be checked stay as they were.
func (r *ValkeyReconciler) reportDrift(ctx context.Context, valkey *hyperv1.Valkey, drift, restored []hyperv1.ConfigDrift, unseen map[string]bool) {
	prev := valkey.Status.ConfigDrift
	for _, p := range prev {
		if unseen[p.Pod] {
			drift = append(drift, p)
		}
	}
	slices.SortFunc(drift, compareDrift)
	slices.SortFunc(restored, compareDrift)

	var appeared, gone []hyperv1.ConfigDrift
	for _, d := range drift {
		if !slices.Contains(prev, d) {
			appeared = append(appeared, d)
		}
	}
	for _, p := range prev {
		if !slices.ContainsFunc(drift, func(d hyperv1.ConfigDrift) bool { return sameDrift(d, p) }) &&
			!slices.ContainsFunc(restored, func(d hyperv1.ConfigDrift) bool { return sameDrift(d, p) }) {
			gone = append(gone, p)
		}
	}
	slices.SortFunc(gone, compareDrift)
	logger := log.FromContext(ctx)
	for _, d := range appeared {
		logger.Info("config drift", "pod", d.Pod, "directive", d.Directive, "expected", d.Expected, "live", d.Live, "declared", d.Declared)
	}
	for _, d := range restored {
		logger.Info("config drift set back", "pod", d.Pod, "directive", d.Directive, "expected", d.Expected, "live", d.Live)
	}
	// One event per pod and kind, about the pod. The events API folds
	// events with the same reason, action and objects into one for a few
	// minutes, keeping the first note: drift on another pod, or of another
	// kind, must not be lost in it.
	r.driftEvents(valkey, corev1.EventTypeWarning, "ConfigDrift", "Report", appeared, func(d hyperv1.ConfigDrift) string {
		how := "not in extraConfig, so the start value; left as it is"
		if d.Declared {
			how = "from extraConfig; the node refused to have it set back"
		}
		return fmt.Sprintf("%s is %q, not %q (%s)", d.Directive, d.Live, d.Expected, how)
	})
	r.driftEvents(valkey, corev1.EventTypeWarning, "ConfigDrift", "Restore", restored, func(d hyperv1.ConfigDrift) string {
		return fmt.Sprintf("%s was %q, not %q (from extraConfig); set it back", d.Directive, d.Live, d.Expected)
	})
	r.driftEvents(valkey, corev1.EventTypeNormal, "ConfigDriftResolved", "Report", gone, func(d hyperv1.ConfigDrift) string {
		return fmt.Sprintf("%s is no longer %q", d.Directive, d.Live)
	})

	valkey.Status.ConfigDrift = drift
	cond := metav1.Condition{Type: ConfigDriftCondition, ObservedGeneration: valkey.Generation}
	switch old := meta.FindStatusCondition(valkey.Status.Conditions, ConfigDriftCondition); {
	case len(drift) > 0:
		cond.Status, cond.Reason, cond.Message = metav1.ConditionTrue, "Drifted", driftMessage(drift)
	case len(restored) > 0:
		cond.Status, cond.Reason, cond.Message = metav1.ConditionFalse, "Restored", "Set back: "+driftMessage(restored)
	case old != nil && old.Status == metav1.ConditionFalse && old.Reason == "Restored":
		// Keep saying what was set back last, after the event expires.
		cond.Status, cond.Reason, cond.Message = old.Status, old.Reason, old.Message
	default:
		cond.Status, cond.Reason, cond.Message = metav1.ConditionFalse, "NoDrift",
			"Every node runs the expected value of each live directive"
	}
	meta.SetStatusCondition(&valkey.Status.Conditions, cond)
}

// driftEvents raises one event per pod for drift, sorted by pod, regarding
// the Valkey and related to the pod, with a note made of each drift's line.
func (r *ValkeyReconciler) driftEvents(valkey *hyperv1.Valkey, eventType, reason, action string, drift []hyperv1.ConfigDrift, line func(hyperv1.ConfigDrift) string) {
	for i := 0; i < len(drift); {
		pod := drift[i].Pod
		var lines []string
		for ; i < len(drift) && drift[i].Pod == pod; i++ {
			lines = append(lines, line(drift[i]))
		}
		related := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: pod, Namespace: valkey.Namespace}}
		r.Recorder.Eventf(valkey, related, eventType, reason, action, "%s", eventNote(pod+": "+strings.Join(lines, "; ")))
	}
}

func compareDrift(a, b hyperv1.ConfigDrift) int {
	return cmp.Or(cmp.Compare(a.Pod, b.Pod), cmp.Compare(a.Directive, b.Directive))
}

func sameDrift(a, b hyperv1.ConfigDrift) bool {
	return a.Pod == b.Pod && a.Directive == b.Directive
}

// driftGroup is the same drift on several pods.
type driftGroup struct {
	hyperv1.ConfigDrift
	pods []string
}

// groupDrift groups drift by directive and values, in order of directive.
func groupDrift(drift []hyperv1.ConfigDrift) []driftGroup {
	var out []driftGroup
	for _, d := range drift {
		key := d
		key.Pod = ""
		if i := slices.IndexFunc(out, func(g driftGroup) bool { return g.ConfigDrift == key }); i >= 0 {
			out[i].pods = append(out[i].pods, d.Pod)
			continue
		}
		out = append(out, driftGroup{ConfigDrift: key, pods: []string{d.Pod}})
	}
	slices.SortStableFunc(out, func(a, b driftGroup) int { return cmp.Compare(a.Directive, b.Directive) })
	return out
}

// maxDriftMessage bounds the ConfigDrift condition's message.
const maxDriftMessage = 2000

// driftMessage sums drift up for a condition.
func driftMessage(drift []hyperv1.ConfigDrift) string {
	parts := make([]string, 0, len(drift))
	for _, g := range groupDrift(drift) {
		parts = append(parts, fmt.Sprintf("%s %q on %s, expected %q", g.Directive, g.Live, strings.Join(g.pods, ", "), g.Expected))
	}
	msg := strings.Join(parts, "; ")
	if len(msg) > maxDriftMessage {
		// status.configDrift has it all.
		msg = strings.ToValidUTF8(msg[:maxDriftMessage], "") + "... (see status.configDrift)"
	}
	return msg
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
