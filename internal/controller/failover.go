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
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/log"

	hyperv1 "hyperspike.io/valkey-operator/api/v1"
	"hyperspike.io/valkey-operator/internal/cluster"
	"hyperspike.io/valkey-operator/internal/resources"
)

// A standalone Valkey with replicas and without sentinel
// (resources.OperatorFailover) is failed over by the operator, which plays
// the Sentinels' part: on every reconcile it works out which server is the
// primary, makes every other server its replica, and labels the pods for
// the Services to find the primary (the Valkey's Service) and the replicas
// (<name>-replicas).
//
// The primary the operator intends is the one it recorded in the state
// ConfigMap (resources.SentinelStateConfigMap), which the servers also start
// from (see replication.sh). It changes the record in three cases:
//
//   - The recorded server became a replica of another, which is a primary:
//     a FAILOVER the operator sent landed. It then follows that server.
//   - The recorded server is gone and a server that says it is the primary
//     has every other server as its replica: they already resynced from it.
//   - No server has been the recorded primary for resources.FailoverAfter
//     (it crashed, its node went away, or its container is held back after
//     a crash, see replication.sh) and no replica still has a live link to
//     it: the operator alone may have lost sight of it, and a primary that
//     still serves must not be replaced. It promotes the server with the
//     most data, by replication offset, among those that hold any.
//
// A primary whose pod is stopping (deleted, evicted, scaled away; its
// preStop hook waits for this) or that a rollout is about to replace is
// handed over to a replica in sync with FAILOVER TO, which pauses writes
// until the replica has them all, so none is lost. Valkey's FAILOVER only
// hands over to a direct replica and leaves the others following the old
// primary, and the clients of the old primary connected: the next reconcile
// makes the others replicas of the new primary and disconnects those
// clients, so that they come back through the Service.
//
// Only the operator fails the primary over: while it is down, a lost
// primary stays lost. A primary that is cut off from the operator and its
// replicas, but not from its clients, takes writes that are lost when it
// comes back as a replica of the one promoted meanwhile (as with Sentinel).

// failoverPoll is how soon the operator looks again while the primary is
// missing or a handover is under way.
const failoverPoll = 2 * time.Second

// unseenFailoverAfter is how long the primary may be missing before the
// operator promotes a replica, when no replica had a link to it since it
// started.
const unseenFailoverAfter = 6 * resources.FailoverAfter

// handOffTimeout is how long FAILOVER TO may wait for the replica to catch
// up, with writes paused, before it gives up and the primary takes writes
// again. Well within the preStop hook's wait for it.
const handOffTimeout = 5 * time.Second

// failoverDecision is what superviseFailover is to do.
type failoverDecision struct {
	// primary is the server to be the primary, nil while there is none to
	// settle on yet (wait says why).
	primary *cluster.Node
	// promote is true when primary is a replica to promote.
	promote bool
	// lost is true while the recorded primary is missing: the time it has
	// been counts towards resources.FailoverAfter.
	lost bool
	// why says why the primary changes, for the event, when it does.
	why  string
	wait string
}

// decidePrimary works out the primary of an OperatorFailover Valkey from what
// its servers report, the recorded primary (a ServerHost) and how long the
// primary has been lost already.
func decidePrimary(valkey *hyperv1.Valkey, snap *cluster.Snapshot, recorded string, lostFor time.Duration) failoverDecision {
	if d, ok := settledPrimary(valkey, snap, recorded); ok {
		return d
	}
	name, _, _ := strings.Cut(recorded, ".")
	d := failoverDecision{lost: true}
	for _, n := range snap.Nodes {
		if n.Connected && n.Role == cluster.RoleReplica && n.PrimaryHost == recorded && n.LinkUp {
			d.wait = fmt.Sprintf("the primary %s does not answer, but its replica %s still reaches it", name, n.Name)
			return d
		}
	}
	// A replica that had a link to the primary since it started saw it go.
	// When none did, they all started without it (on waking from
	// hibernation, say), and it may be slow to start: it has the writes
	// they missed as they stopped, so it gets longer.
	after := unseenFailoverAfter
	for _, n := range snap.Nodes {
		if n.Connected && n.Role == cluster.RoleReplica && n.PrimaryHost == recorded && n.LinkDownFor >= 0 {
			after = resources.FailoverAfter
		}
	}
	if lostFor < after {
		d.wait = fmt.Sprintf("the primary %s is missing (for %s); promoting a replica after %s", name,
			lostFor.Round(time.Second), after)
		return d
	}
	best := promotionCandidate(valkey, snap)
	if best == nil {
		d.wait = fmt.Sprintf("the primary %s is missing, and no reachable server holds any data to promote", name)
		return d
	}
	d.primary, d.promote = best, best.Role != cluster.RolePrimary
	d.why = fmt.Sprintf("the primary %s was missing for %s; %s has the most data", name, lostFor.Round(time.Second), best.Name)
	return d
}

// settledPrimary returns the primary there is without promoting anyone: the
// recorded one, a server it handed the primary over to, or, with the recorded
// one gone, a primary every reachable server replicates from already.
func settledPrimary(valkey *hyperv1.Valkey, snap *cluster.Snapshot, recorded string) (failoverDecision, bool) {
	host := func(n *cluster.Node) string { return resources.ServerHost(valkey, n.Index) }
	var rec *cluster.Node
	var primaries []*cluster.Node
	for _, n := range snap.Nodes {
		if !n.Connected {
			continue
		}
		if host(n) == recorded {
			rec = n
		}
		if n.Role == cluster.RolePrimary {
			primaries = append(primaries, n)
		}
	}
	switch {
	case rec != nil && rec.Role == cluster.RolePrimary:
		return failoverDecision{primary: rec}, true
	case rec != nil:
		for _, p := range primaries {
			if rec.Role == cluster.RoleReplica && rec.PrimaryHost == host(p) {
				return failoverDecision{primary: p, why: fmt.Sprintf("%s handed the primary over to %s", rec.Name, p.Name)}, true
			}
		}
	case len(primaries) == 1:
		p := primaries[0]
		for _, n := range snap.Nodes {
			if n != p && n.Connected && n.PrimaryHost != host(p) {
				return failoverDecision{}, false
			}
		}
		return failoverDecision{primary: p, why: fmt.Sprintf("%s, which every reachable server replicates from, is the primary", p.Name)}, true
	}
	return failoverDecision{}, false
}

// promotionCandidate returns the server with the most data, by replication
// offset, that may be promoted: reachable, not stopping or loading, one the
// Valkey keeps, and holding any data at all (a replica that never synced
// holds none, and must not become the primary of the ones that did).
func promotionCandidate(valkey *hyperv1.Valkey, snap *cluster.Snapshot) *cluster.Node {
	offset := func(n *cluster.Node) int64 {
		if n.Role == cluster.RolePrimary {
			return n.PrimaryOffset
		}
		return n.ReplOffset
	}
	var best *cluster.Node
	for _, n := range snap.Nodes {
		if !n.Connected || n.Terminating || n.Loading || n.Index >= int(resources.PodCount(valkey)) || offset(n) <= 0 {
			continue
		}
		if best == nil || offset(n) > offset(best) {
			best = n
		}
	}
	return best
}

// lostPrimaries remembers, per Valkey, since when its primary is missing.
type lostPrimaries struct {
	mu    sync.Mutex
	since map[types.NamespacedName]time.Time
}

// lost records that the Valkey's primary is missing and returns for how
// long it has been.
func (l *lostPrimaries) lost(valkey *hyperv1.Valkey) time.Duration {
	l.mu.Lock()
	defer l.mu.Unlock()
	key := client.ObjectKeyFromObject(valkey)
	if l.since == nil {
		l.since = map[types.NamespacedName]time.Time{}
	}
	t, ok := l.since[key]
	if !ok {
		l.since[key] = time.Now()
		return 0
	}
	return time.Since(t)
}

// lostFor returns for how long the Valkey's primary has been missing.
func (l *lostPrimaries) lostFor(valkey *hyperv1.Valkey) time.Duration {
	l.mu.Lock()
	defer l.mu.Unlock()
	if t, ok := l.since[client.ObjectKeyFromObject(valkey)]; ok {
		return time.Since(t)
	}
	return 0
}

func (l *lostPrimaries) found(valkey *hyperv1.Valkey) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.since, client.ObjectKeyFromObject(valkey))
}

// recordedPrimary returns the primary in the state ConfigMap, or the first
// server's host before there is one, as replication.sh reads it.
func (r *ValkeyReconciler) recordedPrimary(ctx context.Context, valkey *hyperv1.Valkey) (string, error) {
	cm := &corev1.ConfigMap{}
	err := r.Get(ctx, types.NamespacedName{Namespace: valkey.Namespace, Name: resources.SentinelStateName(valkey)}, cm)
	if client.IgnoreNotFound(err) != nil {
		return "", err
	}
	if h := cm.Data[resources.SentinelStateKey]; err == nil && slices.Contains(serverHosts(valkey), h) {
		return h, nil
	}
	return resources.ServerHost(valkey, 0), nil
}

// superviseFailover settles the primary of an OperatorFailover Valkey (see
// decidePrimary), makes every other server its replica and labels the
// pods. It returns an ErrNotReady to look again soon while there is no
// primary, or one is being handed over.
func (r *ValkeyReconciler) superviseFailover(ctx context.Context, valkey *hyperv1.Valkey) error {
	snap, err := r.observe(ctx, valkey)
	if err != nil {
		return err
	}
	recorded, err := r.recordedPrimary(ctx, valkey)
	if err != nil {
		return err
	}
	d := decidePrimary(valkey, snap, recorded, r.lostPrimaries.lostFor(valkey))
	if d.lost {
		r.lostPrimaries.lost(valkey)
	} else {
		r.lostPrimaries.found(valkey)
	}
	if d.primary == nil {
		return cluster.NotReadyIn(failoverPoll, "%s", d.wait)
	}
	primary := d.primary
	host := resources.ServerHost(valkey, primary.Index)
	logger := log.FromContext(ctx)
	if host != recorded {
		// The record goes first: a promotion that fails halfway is
		// finished by the next reconcile, which finds the record a replica
		// and the primary missing.
		if err := r.recordSentinelPrimary(ctx, valkey, host); err != nil {
			return err
		}
		r.failovers.clear(valkey)
		if d.promote {
			r.Recorder.Eventf(valkey, nil, corev1.EventTypeWarning, "Failover", "Promote", "%s",
				fmt.Sprintf("Promoting %s: %s", primary.Name, d.why))
			countFailover(valkey, failoverLost)
		} else {
			r.Recorder.Eventf(valkey, nil, corev1.EventTypeNormal, "PrimaryChanged", "Failover", "%s", d.why)
		}
	}
	if d.promote {
		if err := primary.ReplicaOf(ctx, "", 0); err != nil {
			return fmt.Errorf("promoting %s: %w", primary.Name, err)
		}
	}
	for _, n := range snap.Nodes {
		if n == primary || !n.Connected {
			continue
		}
		wasPrimary := n.Role == cluster.RolePrimary
		if wasPrimary || n.PrimaryHost != host {
			if err := n.ReplicaOf(ctx, host, resources.ValkeyPort); err != nil {
				// A server still loading its data refuses; the next
				// reconcile tries again.
				logger.Info("could not make a server a replica of the primary", "server", n.Name, "primary", primary.Name, "error", err.Error())
				continue
			}
			logger.Info("made a server a replica of the primary", "server", n.Name, "primary", primary.Name)
		}
		// Clients of a server that was the primary would get READONLY on
		// every write: they reconnect through the Service instead.
		if wasPrimary || (host != recorded && resources.ServerHost(valkey, n.Index) == recorded) {
			if err := n.KillClients(ctx); err != nil {
				logger.Info("could not disconnect the clients of the former primary", "server", n.Name, "error", err.Error())
			}
		}
	}
	if err := r.labelRoles(ctx, valkey, primary.Name); err != nil {
		return err
	}
	if primary.Terminating && !d.promote {
		if reason := r.handOffStandalonePrimary(ctx, valkey, snap, primary, failoverStopping); reason != "" {
			return cluster.NotReadyIn(failoverPoll, "%s", reason)
		}
	}
	return nil
}

// labelRoles labels the pod named primary the primary and the others
// replicas. A pod that loses the label goes first, so that no two pods are
// labelled the primary at once.
func (r *ValkeyReconciler) labelRoles(ctx context.Context, valkey *hyperv1.Valkey, primary string) error {
	list := &corev1.PodList{}
	if err := r.List(ctx, list, client.InNamespace(valkey.Namespace),
		client.MatchingLabels(resources.ComponentSelector(valkey, resources.Valkey))); err != nil {
		return fmt.Errorf("listing the pods: %w", err)
	}
	// Demotions first, then the promotion.
	slices.SortStableFunc(list.Items, func(a, b corev1.Pod) int {
		switch {
		case a.Name == primary:
			return 1
		case b.Name == primary:
			return -1
		}
		return 0
	})
	for i := range list.Items {
		pod := &list.Items[i]
		role := resources.RoleReplica
		if pod.Name == primary {
			role = resources.RolePrimary
		}
		if pod.Labels[resources.RoleLabel] == role {
			continue
		}
		patch := client.MergeFrom(pod.DeepCopy())
		pod.Labels = resources.RoleLabels(pod.Labels, role)
		if err := r.Patch(ctx, pod, patch); client.IgnoreNotFound(err) != nil {
			return fmt.Errorf("labelling %s the %s: %w", pod.Name, role, err)
		}
	}
	return nil
}

// handOffStandalonePrimary hands primary over to its most up-to-date replica
// in sync, with FAILOVER TO, unless it is under way already. It returns why
// to wait, or "" when there is no replica to hand over to.
func (r *ValkeyReconciler) handOffStandalonePrimary(ctx context.Context, valkey *hyperv1.Valkey, snap *cluster.Snapshot, primary *cluster.Node, reason string) string {
	host := resources.ServerHost(valkey, primary.Index)
	var target *cluster.Node
	for _, n := range snap.Nodes {
		if n == primary || !n.Connected || !n.Synced || n.Terminating || n.PrimaryHost != host || n.Index >= int(resources.PodCount(valkey)) {
			continue
		}
		if target == nil || n.ReplOffset > target.ReplOffset {
			target = n
		}
	}
	if target == nil {
		return ""
	}
	if started, ok := r.failovers.get(valkey, primary.Name); ok {
		if time.Since(started) < failoverTimeout {
			return fmt.Sprintf("waiting for %s to hand the primary over", primary.Name)
		}
		r.Recorder.Eventf(valkey, nil, corev1.EventTypeWarning, "FailoverTimeout", "Failover", "%s",
			fmt.Sprintf("%s did not hand the primary over within %s; retrying", primary.Name, failoverTimeout))
	}
	err := primary.FailoverTo(ctx, resources.ServerHost(valkey, target.Index), resources.ValkeyPort, handOffTimeout)
	if err != nil && !strings.Contains(err.Error(), "already in progress") {
		return fmt.Sprintf("%s could not hand the primary over to %s: %v", primary.Name, target.Name, err)
	}
	r.failovers.set(valkey, primary.Name)
	countFailover(valkey, reason)
	why := "before its pod stops"
	if reason == failoverRollout {
		why = "before its pod is replaced"
	}
	r.Recorder.Eventf(valkey, nil, corev1.EventTypeNormal, "Failover", "Failover", "%s",
		fmt.Sprintf("Handing primary %s over to %s %s", primary.Name, target.Name, why))
	return fmt.Sprintf("waiting for %s to hand the primary over to %s", primary.Name, target.Name)
}

// handOffForRollout makes sure the server with the given ordinal is not the
// primary before a rollout replaces it. It returns why the pod may not be
// replaced yet, or "".
func (r *ValkeyReconciler) handOffForRollout(ctx context.Context, valkey *hyperv1.Valkey, idx int) (string, error) {
	snap, err := r.observe(ctx, valkey)
	if err != nil {
		return "", err
	}
	var target *cluster.Node
	for _, n := range snap.Nodes {
		if n.Index == idx {
			target = n
		}
	}
	if target == nil || !target.Connected {
		return resources.PodName(valkey, idx) + " is not reachable", nil
	}
	if target.Role != cluster.RolePrimary {
		r.failovers.clear(valkey)
		return "", nil
	}
	if reason := r.handOffStandalonePrimary(ctx, valkey, snap, target, failoverRollout); reason != "" {
		return reason, nil
	}
	return fmt.Sprintf("primary %s has no synced replica to hand over to", target.Name), nil
}

// replicationUnhealthy returns why the servers of a Replicated Valkey don't
// form one primary with every other server its replica in sync, or "", with
// the primary.
func replicationUnhealthy(valkey *hyperv1.Valkey, snap *cluster.Snapshot) (*cluster.Node, string) {
	primary, reason := sentinelPrimary(snap)
	if reason != "" {
		return nil, reason
	}
	host := resources.ServerHost(valkey, primary.Index)
	for _, n := range snap.Nodes {
		switch {
		case n == primary:
		case n.PrimaryHost != host:
			return nil, fmt.Sprintf("%s replicates from %q, not from the primary %s", n.Name, n.PrimaryHost, primary.Name)
		case !n.Synced:
			return nil, n.Name + " is not in sync with the primary " + primary.Name
		}
	}
	return primary, ""
}

// failoverUnhealthy returns why an OperatorFailover Valkey isn't healthy, or
// "": one primary, the recorded one, labelled as such, and every other server
// its replica in sync. A healthy one is recorded again in case the record
// was lost.
func (r *ValkeyReconciler) failoverUnhealthy(ctx context.Context, valkey *hyperv1.Valkey, snap *cluster.Snapshot) (string, error) {
	primary, reason := replicationUnhealthy(valkey, snap)
	if reason != "" {
		return reason, nil
	}
	pod := &corev1.Pod{}
	if err := r.Get(ctx, types.NamespacedName{Namespace: valkey.Namespace, Name: primary.Name}, pod); err != nil {
		return "", err
	}
	if pod.Labels[resources.RoleLabel] != resources.RolePrimary {
		return fmt.Sprintf("the primary %s is not labelled %s=%s yet", primary.Name, resources.RoleLabel, resources.RolePrimary), nil
	}
	if primary.Terminating {
		return fmt.Sprintf("the primary %s is stopping", primary.Name), nil
	}
	return "", r.recordSentinelPrimary(ctx, valkey, resources.ServerHost(valkey, primary.Index))
}
