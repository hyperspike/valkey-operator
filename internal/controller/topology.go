/*
Copyright 2024 Dan Molik.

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
	"slices"
	"strings"
	"sync"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/log"

	hyperv1 "hyperspike.io/valkey-operator/api/v1"
	"hyperspike.io/valkey-operator/internal/cluster"
	"hyperspike.io/valkey-operator/internal/resources"
)

// topology is one pass over the cluster's shape: which nodes know each other,
// who is a primary, who owns which slots and who replicates whom.
type topology struct {
	valkey *hyperv1.Valkey
	global *globalContext
	snap   *cluster.Snapshot
	// nodes are the pods that answered, by ordinal.
	nodes []*cluster.Node
	// pods is how many there should be.
	pods int
	// podAddrs is true when the nodes announce their pod IPs. With
	// LoadBalancer external access they announce the LoadBalancer IPs, so the
	// address a peer is listed under is not its pod IP.
	podAddrs bool

	// left are the pods about to be removed that don't answer.
	left []string
	// foreign are the other members' nodes of a global Valkey by ID, members
	// the member each belongs to, and claims the home claims read from them.
	foreign map[string]*cluster.Peer
	members map[string]string
	claims  map[string]homeClaim
	// primaries are the shards' primaries, chosen among nodes.
	primaries []*cluster.Node
	// reattached is set when attachReplicas pointed a node at a new primary:
	// what the nodes said no longer holds.
	reattached bool

	// done ends the pass early: the member of a global Valkey leaves the
	// rest to the others.
	done bool
}

// reconcileTopology brings the cluster to its desired shape, one safe step
// at a time. Each step either finds nothing to do, acts, or returns
// errClusterNotReady when the next one must wait for what it, or the cluster
// itself, is doing: the next reconcile observes the result and goes on from
// there. Nothing is remembered between passes; every step is computed from
// what the nodes report.
func (r *ValkeyReconciler) reconcileTopology(ctx context.Context, valkey *hyperv1.Valkey) error {
	global, err := r.loadGlobal(ctx, valkey)
	if err != nil {
		return err
	}
	snap, err := r.observe(ctx, valkey)
	if err != nil {
		return err
	}
	t := &topology{
		valkey:   valkey,
		global:   global,
		snap:     snap,
		nodes:    snap.Connected(),
		pods:     int(resources.PodCount(valkey)),
		podAddrs: !externalLoadBalancer(valkey) && !global.loadBalancer(),
	}
	for _, step := range []func(context.Context, *topology) error{
		r.awaitSpread,
		r.announceAddresses,
		r.meetNodes,
		r.requireEveryPod,
		r.reconcileMembers,
		r.replaceVanished,
		r.requireConverged,
		r.placeMembers,
		r.choosePrimaries,
		r.reshard,
		r.attachReplicas,
		r.spreadPrimaries,
	} {
		if err := step(ctx, t); err != nil || t.done {
			return err
		}
	}
	return nil
}

// externalLoadBalancer reports whether the shards are exposed through
// LoadBalancer Services, whose IPs the nodes announce.
func externalLoadBalancer(valkey *hyperv1.Valkey) bool {
	ea := valkey.Spec.ExternalAccess
	return ea != nil && ea.Enabled && ea.Type == resources.LoadBalancer
}

// announceAddresses makes every node of a global Valkey on network
// LoadBalancer announce its LoadBalancer IP before anything meets another
// member.
func (r *ValkeyReconciler) announceAddresses(ctx context.Context, t *topology) error {
	if !t.global.loadBalancer() {
		return nil
	}
	return r.announceLoadBalancer(ctx, t.valkey, t.nodes)
}

// meetNodes introduces the nodes to each other.
func (r *ValkeyReconciler) meetNodes(ctx context.Context, t *topology) error {
	logger := log.FromContext(ctx)
	for _, m := range cluster.PlanMeets(t.nodes, t.podAddrs) {
		if m.Moved {
			logger.Info("peer moved, meeting it at its new address", "node", m.Node.Name,
				"peer", m.Peer.Name, "old", m.Node.PeerAddrs[m.Peer.ID], "new", m.Peer.IP)
		}
		if err := m.Node.Meet(ctx, m.Peer.IP, m.Peer.Port); err != nil {
			return fmt.Errorf("%s meeting %s: %w", m.Node.Name, m.Peer.Name, err)
		}
	}
	return nil
}

// requireEveryPod stops a pass that doesn't see every pod. Roles and slot
// ownership are only changed with a complete view of the cluster: acting on
// a partial one (a pod still starting) is how slots used to be reassigned to
// the wrong nodes and left unowned.
func (r *ValkeyReconciler) requireEveryPod(_ context.Context, t *topology) error {
	survivors := 0
	for _, n := range t.snap.Nodes {
		if n.Index < t.pods {
			survivors++
			if !n.Connected {
				return notReadyf("node %s is not reachable yet", n.Name)
			}
		} else if !n.Connected {
			t.left = append(t.left, n.Name)
		}
	}
	if survivors < t.pods {
		return notReadyf("expected %d nodes, found %d", t.pods, survivors)
	}
	// A pod that is about to be removed may be left out while it is
	// unreachable (crash-looping, say), but only when the reachable nodes own
	// every slot between them: otherwise it may hold data that must move first.
	// In a global Valkey the other members' primaries count too
	// (reconcileMembers): a satellite's nodes own no slots, but a fenced old
	// home's still may.
	if len(t.left) > 0 && t.global == nil && !cluster.CoversAllSlots(t.nodes) {
		return notReadyf("nodes %v are unreachable and the others do not own every slot", t.left)
	}
	return nil
}

// reconcileMembers sorts out which nodes of a global Valkey belong to other
// members, reports on them, and settles which member is the home.
func (r *ValkeyReconciler) reconcileMembers(ctx context.Context, t *topology) error {
	if t.global == nil {
		return nil
	}
	versionErr := checkGlobalVersions(t.nodes)
	cond := metav1.Condition{Type: hyperv1.GlobalConditionUnsupportedVersion, Status: metav1.ConditionFalse,
		Reason: "Supported", Message: fmt.Sprintf("every node runs Valkey %d or later", hyperv1.GlobalMinMajorVersion)}
	if versionErr != nil {
		cond.Status, cond.Reason, cond.Message = metav1.ConditionTrue, "TooOld", versionErr.Error()
	}
	r.globalCondition(ctx, t.global, cond)
	if versionErr != nil {
		return versionErr
	}
	t.foreign, t.members = t.global.foreignPeers(t.valkey, t.nodes)
	if len(t.left) > 0 && !coversAllSlotsWithForeign(t.nodes, t.foreign) {
		return notReadyf("nodes %v are unreachable and the others do not own every slot", t.left)
	}
	statuses := t.global.memberStatuses(t.nodes, t.foreign, t.members)
	r.patchGlobalStatus(ctx, t.global, func(st *hyperv1.ValkeyGlobalStatus) { st.Members = statuses })
	for id, m := range t.members {
		if m == "" {
			log.FromContext(ctx).V(1).Info("leaving a node that names no member alone", "id", id, "host", t.foreign[id].Host)
		}
	}
	// Before anything that moves a primary: a member whose copy of the
	// spec is older than another's is fenced and acts as a satellite.
	t.claims = r.reconcileHomeEpoch(ctx, t.valkey, t.global, t.nodes, t.foreign, t.members)
	return nil
}

// replaceVanished deals with the node IDs no pod has any more: a replica of
// a vanished primary is promoted, and once none is needed the IDs are
// forgotten.
func (r *ValkeyReconciler) replaceVanished(ctx context.Context, t *topology) error {
	logger := log.FromContext(ctx)
	// In a global Valkey the other members' nodes are not ours to forget,
	// and neither is a node whose hostname names no member.
	live := map[string]bool{}
	for _, n := range t.nodes {
		live[n.ID] = true
	}
	for id := range t.members {
		live[id] = true
	}
	stale := cluster.StaleIDs(t.nodes, live)

	// A primary whose pod came back with a new ID still has its data on its
	// replicas: promote one before the old ID is forgotten.
	// Only the home of placement Home promotes: a fenced member's primaries
	// belong to the home that replaced it, and with placement Spread
	// Valkey's election always has a majority. Otherwise a vanished primary
	// that still owns slots is not forgotten either: its shard is left to
	// Valkey's election (or the new home's promotion), and forgetting it
	// would leave the slots unowned with the data on an orphaned replica.
	promote := cluster.ReplicasToPromote(t.nodes, stale)
	if len(promote) > 0 && t.global != nil && !t.global.promotes() {
		for _, n := range promote {
			if ownsSlotsInView(t.nodes, n.Primary) {
				delete(stale, n.Primary)
				logger.V(1).Info("keeping a vanished primary that owns slots for an election", "id", n.Primary, "replica", n.Name)
			}
		}
		promote = nil
	}
	if len(promote) > 0 {
		// Under takeoverPolicy Manual a person decides that the old primary
		// is gone for good.
		if promote = r.gateTakeovers(ctx, t.valkey, promote); len(promote) == 0 {
			return notReadyf("waiting for %s to approve taking over from vanished primaries", ApproveTakeoverAnnotation)
		}
		return r.promoteReplicas(ctx, t.valkey, promote)
	}

	// FORGET only applies to the node it is sent to, so it goes to every
	// node, or the others gossip the removed one straight back.
	for _, id := range cluster.SortedIDs(stale) {
		for _, n := range t.nodes {
			if !n.KnownIDs[id] {
				continue
			}
			if err := n.Forget(ctx, id); err != nil {
				logger.Info("cluster forget failed", "node", n.Name, "forget", id, "error", err.Error())
			}
			delete(n.KnownIDs, id)
		}
		logger.Info("forgot removed node", "id", id)
		r.Recorder.Eventf(t.valkey, nil, corev1.EventTypeNormal, "Updated", "Forget", "%s",
			fmt.Sprintf("Node %s removed from %s/%s", id, t.valkey.Namespace, t.valkey.Name))
	}
	// The other members' nodes know the removed IDs too and would gossip
	// them straight back.
	if t.global != nil && len(stale) > 0 {
		r.forgetOnForeign(ctx, t.valkey, t.foreign, t.members, stale)
	}
	return nil
}

// promoteReplicas promotes the replicas of vanished primaries. It always
// returns an error, not-ready unless a command failed.
//
// TAKEOVER needs no agreement, so it must never reach a shard whose primary
// may still be alive. By now every desired pod has answered, and the old
// primary's ID is one no pod has: its process is gone. See
// docs/design/takeover-and-forget.md before changing any of this.
func (r *ValkeyReconciler) promoteReplicas(ctx context.Context, valkey *hyperv1.Valkey, promote []*cluster.Node) error {
	names := make([]string, 0, len(promote))
	for _, n := range promote {
		names = append(names, n.Name)
		// A TAKEOVER sent by an earlier reconcile may already have promoted
		// the node before gossip shows it: ask the node itself rather than
		// send it (and report it) again.
		if role, err := n.AskRole(ctx); err == nil && role == cluster.RolePrimary {
			continue
		}
		if err := n.Takeover(ctx); err != nil {
			return fmt.Errorf("promoting %s to replace vanished primary %s: %w", n.Name, n.Primary, err)
		}
		countFailover(valkey, failoverVanished)
		r.Recorder.Eventf(valkey, nil, corev1.EventTypeNormal, "Failover", "Failover", "%s",
			fmt.Sprintf("Promoted %s to replace primary %s, whose pod restarted without its data", n.Name, n.Primary))
	}
	return notReadyf("waiting for %v to take over from vanished primaries", names)
}

// requireConverged stops a pass whose nodes don't all know each other yet:
// the commands below name nodes by ID.
func (r *ValkeyReconciler) requireConverged(_ context.Context, t *topology) error {
	return cluster.Converged(t.nodes, t.podAddrs)
}

// placeMembers does a global Valkey member's part that differs from a single
// cluster's. Only a home that (still) has slots to create or reshard goes on
// to the steps below.
//
// With placement Spread the home only creates the slots; once they exist,
// every member places its own shards. The home keeps creating until every
// slot is owned (an interrupted creation is finished), unless another
// member's primary already owns some: the cluster exists. A home that knows
// of no slot at all first asks the other members, so that one that lost its
// nodes.conf joins them instead of creating a second cluster.
//
// A member that doesn't go on may have started a slot migration while it was
// the home. It is seen to its end here, or status would report it for good.
func (r *ValkeyReconciler) placeMembers(ctx context.Context, t *topology) error {
	g := t.global
	if g == nil {
		return nil
	}
	if g.spread() && g.home() && len(t.nodes) > 0 && !slotsAssigned(t.nodes, t.foreign) {
		if member := r.memberWithSlots(ctx, t.valkey, g); member != "" {
			return r.meetMember(ctx, t.valkey, g, t.nodes, member)
		}
	}
	promotion := metav1.Condition{Type: hyperv1.GlobalConditionPromotion, Status: metav1.ConditionFalse}
	switch {
	case g.spread() && (!g.home() || foreignOwnsSlots(t.foreign) || coversAllSlotsWithForeign(t.nodes, t.foreign)):
		promotion.Reason = "Spread"
		promotion.Message = "primaries are spread over the members: Valkey's own election replaces a lost member's"
		r.globalCondition(ctx, g, promotion)
		t.done = true
		if err := r.checkMigration(ctx, t); err != nil {
			return err
		}
		return r.reconcileSpread(ctx, t.valkey, g, t.nodes, t.foreign, t.claims)
	case !g.home():
		promotion.Reason = "NotHome"
		promotion.Message = fmt.Sprintf("member %s is a satellite of home %s", g.member, g.effectiveHome())
		if g.fenced {
			promotion.Reason, promotion.Message = "SplitHome", fmt.Sprintf("member %s is fenced: see SplitHome", g.member)
		}
		r.globalCondition(ctx, g, promotion)
		t.done = true
		if err := r.checkMigration(ctx, t); err != nil {
			return err
		}
		return r.reconcileSatellite(ctx, t.valkey, g, t.nodes, t.foreign)
	case !g.spread():
		return r.reconcileHomeForeign(ctx, t.valkey, g, t.nodes, t.foreign, t.claims)
	}
	return nil
}

// choosePrimaries picks each shard's primary among the pods that survive the
// desired size, and makes it one.
func (r *ValkeyReconciler) choosePrimaries(ctx context.Context, t *topology) error {
	primaries, failover := cluster.SelectPrimaries(t.nodes, int(resources.ShardCount(t.valkey)), t.pods)
	for i, p := range primaries {
		if p == nil {
			return notReadyf("shard %d has no eligible node", i)
		}
		if failover[p] {
			// Promote the replica instead of copying the data elsewhere.
			if err := p.Failover(ctx); err != nil {
				return fmt.Errorf("failing over shard %d to %s: %w", i, p.Name, err)
			}
			countFailover(t.valkey, failoverPlacement)
			r.Recorder.Eventf(t.valkey, nil, corev1.EventTypeNormal, "Failover", "Failover", "%s",
				fmt.Sprintf("Promoted %s to primary of shard %d", p.Name, i))
			return notReadyf("waiting for failover to %s", p.Name)
		}
		if !p.IsPrimary() {
			// A replica with no better candidate (e.g. a brand new shard):
			// detach it so it can own slots.
			if err := p.Reset(ctx); err != nil {
				return fmt.Errorf("detaching %s to become primary of shard %d: %w", p.Name, i, err)
			}
			return notReadyf("waiting for %s to rejoin as a primary", p.Name)
		}
	}
	t.primaries = primaries
	return nil
}

// reshard gives every shard its slots: unowned ones are assigned, owned ones
// migrated with their keys, one move at a time. It is safe to re-run after an
// interruption: the next plan is computed from what each node actually owns.
func (r *ValkeyReconciler) reshard(ctx context.Context, t *topology) error {
	logger := log.FromContext(ctx)
	if err := r.checkMigration(ctx, t); err != nil {
		return err
	}
	if err := cluster.MigrationsInFlight(ctx, t.nodes); err != nil {
		return err
	}
	plan, err := cluster.PlanReshard(t.nodes, t.primaries)
	if err != nil {
		return err
	}
	for n, ranges := range plan.Adds {
		if err := n.AddSlots(ctx, ranges); err != nil {
			return fmt.Errorf("%s: %w", n.Name, err)
		}
		logger.Info("assigned unowned slots", "node", n.Name, "ranges", len(ranges))
	}
	if len(plan.Moves) == 0 {
		return nil
	}
	var auth cluster.Auth
	if !t.valkey.Spec.AnonymousAuth {
		if auth.User, auth.Password, err = r.operatorCredentials(ctx, t.valkey); err != nil {
			return err
		}
	}
	deadline := time.Now().Add(cluster.LegacyMigrationBudget)
	for _, mv := range plan.Moves {
		slots := len(mv.Slots)
		if mv, err = mv.Finish(ctx, t.primaries); err != nil {
			return err
		}
		if len(mv.Slots) > 0 {
			logger.Info("migrating slots", "from", mv.Src.Name, "to", mv.Dst.Name, "slots", len(mv.Slots), "atomic", mv.Atomic())
			if mv.Atomic() {
				return r.startMigration(ctx, t.valkey, mv)
			}
			if err := mv.Drive(ctx, auth, t.primaries, deadline); err != nil {
				return err
			}
		}
		r.migrated(t.valkey, slots, mv.Src.Name, mv.Dst.Name)
	}
	return nil
}

func (r *ValkeyReconciler) migrated(valkey *hyperv1.Valkey, slots int, from, to string) {
	valkeySlotsMigrated.WithLabelValues(valkey.Namespace, valkey.Name).Add(float64(slots))
	r.Recorder.Eventf(valkey, nil, corev1.EventTypeNormal, "Resharding", "Reshard", "%s",
		fmt.Sprintf("Migrated %d slots from %s to %s", slots, from, to))
}

// startMigration starts a migration that the servers run on their own, and
// records it in status for checkMigration. It always returns an error,
// not-ready unless the command failed.
func (r *ValkeyReconciler) startMigration(ctx context.Context, valkey *hyperv1.Valkey, mv cluster.Move) error {
	name, err := mv.Start(ctx)
	if err != nil {
		return err
	}
	if name != "" {
		// Should this not reach the API server, MigrationsInFlight still
		// finds the job on its source; only its outcome goes unreported.
		valkey.Status.SlotMigration = &hyperv1.SlotMigrationStatus{
			Name: name, Source: mv.Src.Name, Target: mv.Dst.Name, Slots: int32(len(mv.Slots)), // #nosec G115 -- at most 16384
			StartedAt: ptr.To(metav1.Now()),
		}
	}
	return cluster.NotReadyIn(migrationStarted, "migrating %d slots from %s to %s", len(mv.Slots), mv.Src.Name, mv.Dst.Name)
}

// migrationStarted is how soon a migration is looked at after it started, or
// the cluster after one ended: slots without keys move in milliseconds.
const migrationStarted = time.Second

// checkMigration looks at the migration an earlier reconcile started. The
// source is asked, not the clock: it survives an operator restart, and a slow
// migration of a big shard is left to run for as long as it takes.
func (r *ValkeyReconciler) checkMigration(ctx context.Context, t *topology) error {
	m := t.valkey.Status.SlotMigration
	if m == nil {
		return nil
	}
	for _, n := range t.nodes {
		if n.Name != m.Source {
			continue
		}
		job, found, err := cluster.FindMigration(ctx, n, m.Name)
		switch {
		case err != nil:
			return err
		case !found:
			// The source restarted and its list with it.
		case !job.Terminal():
			// Not left to MigrationsInFlight: it could end before that looks,
			// and the plan would then be made from nodes asked before it did.
			return cluster.NotReadyIn(cluster.MigrationPoll, "migrating %d slots from %s to %s (%s)",
				m.Slots, m.Source, m.Target, job.State)
		case job.Succeeded():
			t.valkey.Status.SlotMigration = nil
			if migrationEnded(t.valkey, m) {
				observeMigration(t.valkey, m)
				r.migrated(t.valkey, int(m.Slots), m.Source, m.Target)
			}
			// The nodes were asked before it ended, maybe: plan the rest
			// from a fresh look.
			sessionFrom(ctx).changed()
			return cluster.NotReadyIn(migrationStarted, "migrated %d slots from %s to %s", m.Slots, m.Source, m.Target)
		default:
			t.valkey.Status.SlotMigration = nil
			err := fmt.Errorf("migrating %d slots from %s to %s: %s: %s", m.Slots, m.Source, m.Target, job.State, job.Message)
			if migrationEnded(t.valkey, m) {
				observeMigration(t.valkey, m)
				valkeyReshardFailures.WithLabelValues(t.valkey.Namespace, t.valkey.Name).Inc()
				r.Recorder.Eventf(t.valkey, nil, corev1.EventTypeWarning, "ReshardFailed", "Reshard", "%s", err.Error())
			}
			return err
		}
	}
	t.valkey.Status.SlotMigration = nil
	return nil
}

// attachReplicas gives every shard its replicas, keeping existing pairs
// where the shard has room.
func (r *ValkeyReconciler) attachReplicas(ctx context.Context, t *topology) error {
	for n, primary := range cluster.AssignReplicas(t.nodes, t.primaries, t.pods, int(resources.ReplicaCount(t.valkey))) {
		if err := n.Replicate(ctx, primary.ID); err != nil {
			return replicateError(ctx, n, primary, err)
		}
		t.reattached = true
		log.FromContext(ctx).Info("configured replica", "primary", primary.Name, "node", n.Name)
		r.Recorder.Eventf(t.valkey, nil, corev1.EventTypeNormal, "Setting", "Configure", "%s",
			fmt.Sprintf("Configured %s as a replica of %s for %s/%s", n.Name, primary.Name,
				t.valkey.Namespace, t.valkey.Name))
	}
	return nil
}

// awaitSpread waits for the failover spreadPrimaries sent last to land,
// before any other step runs: until then the nodes may disagree on who the
// shard's primary is, and choosePrimaries would read that as a shard to fail
// over again. A rollout, scale or spec change arriving meanwhile waits too,
// so nothing acts on a shard whose primary is changing hands. The wait ends
// when the promoted replica is the only primary of its slots, when its pod is
// gone, or after failoverTimeout; a promotion that did not land holds that
// replica back (spreadTracker.missed), so the same failover is not sent again
// every failoverTimeout.
func (r *ValkeyReconciler) awaitSpread(_ context.Context, t *topology) error {
	v := t.valkey
	pod, at, ok := r.spreads.inFlight(v)
	if !ok {
		return nil
	}
	landed := spreadLanded(t.snap, pod)
	if !landed && time.Since(at) < failoverTimeout {
		return fmt.Errorf("%w to %s", errSpreadWait, pod)
	}
	if landed {
		r.spreads.landed(v, pod)
		// One sent without an answer is recorded once it is known to
		// have gone through: the pod is a primary now, not just gone.
		if r.spreads.takeUnanswered(v) && slices.ContainsFunc(t.snap.Nodes, func(n *cluster.Node) bool {
			return n.Name == pod && n.Connected && n.IsPrimary()
		}) {
			countFailover(v, failoverSpread)
			r.Recorder.Eventf(v, nil, corev1.EventTypeNormal, "Failover", "Failover", "%s",
				fmt.Sprintf("Promoted %s to spread the primaries over the nodes and zones (its CLUSTER FAILOVER had no answer, but went through)", pod))
		}
	} else {
		hold := r.spreads.missed(v, pod)
		r.Recorder.Eventf(v, nil, corev1.EventTypeWarning, "FailoverTimeout", "Failover", "%s",
			fmt.Sprintf("Failover to %s to spread the primaries did not complete within %s; not trying it again for %s",
				pod, failoverTimeout, hold))
	}
	r.spreads.clear(v)
	r.spreads.takeUnanswered(v)
	return nil
}

// spreadPrimaries promotes a replica when that spreads the primaries over
// the Kubernetes nodes and zones better (cluster.SpreadPrimaries), unless
// spec.primaryPlacement is Any. Only a cluster with nothing else going on is
// rebalanced: every slot owned, no slot migration, rollout, persistence
// switch or shrink in progress, and nothing changed earlier in this
// reconcile. One shard at a time: CLUSTER FAILOVER only starts a failover,
// so the next passes wait for it in awaitSpread, and errSpreadWait says so.
//
// The cluster serves throughout, and its shape matches the spec, so neither
// Ready nor Progressing changes for it. A failover Valkey refuses changes
// nothing either: that replica is held back, and the reconcile goes on. One
// whose answer was lost may have started, so it is waited for.
func (r *ValkeyReconciler) spreadPrimaries(ctx context.Context, t *topology) error {
	v := t.valkey
	if t.global != nil || len(t.snap.Nodes) != t.pods || !cluster.CoversAllSlots(t.primaries) {
		return nil
	}
	if v.Spec.PrimaryPlacement == hyperv1.PrimaryAny || t.reattached || sessionFrom(ctx).wasChanged() ||
		v.Status.SlotMigration != nil || v.Status.PersistenceSwitch != nil {
		return nil
	}
	if tr := trackerFrom(ctx); tr != nil && ptr.Deref(tr.rolloutPods, 0) > 0 {
		return nil
	}
	n := cluster.SpreadPrimaries(t.nodes, t.primaries, t.pods, r.spreads.held(v))
	if n == nil {
		return nil
	}
	var from *cluster.Node
	for _, p := range t.primaries {
		if p.ID == n.Primary {
			from = p
		}
	}
	if from == nil {
		return nil
	}
	if err := n.Failover(ctx); cluster.Refused(err) {
		// Optional, and nothing changed: hold the replica back rather
		// than fail the reconcile and send it again on the next one.
		hold := r.spreads.missed(v, n.Name)
		log.FromContext(ctx).Info("spreading primaries refused", "from", from.Name, "to", n.Name, "error", err.Error())
		r.Recorder.Eventf(v, nil, corev1.EventTypeWarning, "FailoverFailed", "Failover", "%s",
			fmt.Sprintf("Failover to %s to spread the primaries was refused: %v; not trying it again for %s",
				n.Name, err, hold))
		return nil
	} else if err != nil {
		// The answer was lost, but the failover may have started all the
		// same: wait for it as for one that did (awaitSpread), which holds
		// the replica back if it never lands.
		log.FromContext(ctx).Info("spreading primaries: no answer to the failover, waiting for it",
			"from", from.Name, "to", n.Name, "error", err.Error())
		r.spreads.set(v, n.Name)
		r.spreads.setUnanswered(v)
		sessionFrom(ctx).changed()
		return fmt.Errorf("%w to %s (%v)", errSpreadWait, n.Name, err)
	}
	r.spreads.set(v, n.Name)
	sessionFrom(ctx).changed()
	countFailover(v, failoverSpread)
	where := func(x *cluster.Node) string {
		if x.Zone != "" {
			return x.Host + " (" + x.Zone + ")"
		}
		return x.Host
	}
	msg := fmt.Sprintf("Promoted %s on %s in place of %s on %s, which shares its node or zone with another primary",
		n.Name, where(n), from.Name, where(from))
	log.FromContext(ctx).Info("spreading primaries", "from", from.Name, "to", n.Name)
	r.Recorder.Eventf(v, nil, corev1.EventTypeNormal, "Failover", "Failover", "%s", msg)
	return fmt.Errorf("%w to %s", errSpreadWait, n.Name)
}

// errSpreadWait: a failover spreadPrimaries sent has not landed yet. The
// cluster serves meanwhile, but its nodes may briefly disagree on who the
// shard's primary is, so its health is not judged until it lands.
var errSpreadWait = errors.New("waiting for the failover that spreads the primaries")

// spreadHold is how long a replica whose spread promotion did not land is
// passed over at first; it doubles with each further miss, up to
// spreadHoldMax.
const (
	spreadHold    = 5 * time.Minute
	spreadHoldMax = time.Hour
)

// spreadTracker times the failover spreadPrimaries sent last, per Valkey
// (failoverTracker), and remembers the replicas whose promotion did not land,
// to hold them back for a while. Like failoverTracker it is only kept in
// memory: an operator restart forgets the holds, which costs at most one
// more failover each.
type spreadTracker struct {
	failoverTracker
	missMu sync.Mutex
	misses map[types.NamespacedName]map[string]spreadMiss
	// unanswered marks a Valkey whose failover in flight was sent without
	// an answer: its event and count wait until it lands.
	unanswered map[types.NamespacedName]bool
}

func (t *spreadTracker) setUnanswered(valkey *hyperv1.Valkey) {
	t.missMu.Lock()
	defer t.missMu.Unlock()
	if t.unanswered == nil {
		t.unanswered = map[types.NamespacedName]bool{}
	}
	t.unanswered[client.ObjectKeyFromObject(valkey)] = true
}

// takeUnanswered reports whether the failover in flight was sent without an
// answer, and forgets it.
func (t *spreadTracker) takeUnanswered(valkey *hyperv1.Valkey) bool {
	t.missMu.Lock()
	defer t.missMu.Unlock()
	key := client.ObjectKeyFromObject(valkey)
	was := t.unanswered[key]
	delete(t.unanswered, key)
	return was
}

type spreadMiss struct {
	count int
	until time.Time
}

// missed holds the pod back after a promotion that did not land, and returns
// for how long.
func (t *spreadTracker) missed(valkey *hyperv1.Valkey, pod string) time.Duration {
	t.missMu.Lock()
	defer t.missMu.Unlock()
	key := client.ObjectKeyFromObject(valkey)
	if t.misses == nil {
		t.misses = map[types.NamespacedName]map[string]spreadMiss{}
	}
	if t.misses[key] == nil {
		t.misses[key] = map[string]spreadMiss{}
	}
	m := t.misses[key][pod]
	hold := spreadHold
	for range m.count {
		hold = min(2*hold, spreadHoldMax)
	}
	t.misses[key][pod] = spreadMiss{count: m.count + 1, until: time.Now().Add(hold)}
	return hold
}

// forget drops what is kept for a Valkey that was deleted, so one created
// again under its name doesn't wait for a failover sent to the old one's pod,
// or pass over replicas the old one's misses held back.
func (t *spreadTracker) forget(key types.NamespacedName) {
	t.mu.Lock()
	delete(t.pending, key)
	t.mu.Unlock()
	t.missMu.Lock()
	delete(t.misses, key)
	delete(t.unanswered, key)
	t.missMu.Unlock()
}

// landed forgets the pod's misses: its promotion went through.
func (t *spreadTracker) landed(valkey *hyperv1.Valkey, pod string) {
	t.missMu.Lock()
	defer t.missMu.Unlock()
	delete(t.misses[client.ObjectKeyFromObject(valkey)], pod)
}

// held returns the pods held back now, by name.
func (t *spreadTracker) held(valkey *hyperv1.Valkey) map[string]bool {
	t.missMu.Lock()
	defer t.missMu.Unlock()
	now := time.Now()
	held := map[string]bool{}
	for pod, m := range t.misses[client.ObjectKeyFromObject(valkey)] {
		if now.Before(m.until) {
			held[pod] = true
		}
	}
	return held
}

// spreadLanded reports whether the failover that promotes pod is over: the
// pod is the only node that claims its slots as a primary, or its pod is gone
// or going. A pod that does not answer has not landed: it may yet.
func spreadLanded(snap *cluster.Snapshot, pod string) bool {
	i := slices.IndexFunc(snap.Nodes, func(n *cluster.Node) bool { return n.Name == pod })
	if i < 0 || snap.Nodes[i].Terminating {
		return true
	}
	n := snap.Nodes[i]
	if !n.Connected || !n.IsPrimary() || len(n.Slots) == 0 {
		return false
	}
	for _, m := range snap.Nodes {
		if m != n && m.Connected && m.IsPrimary() && slotsOverlap(m.Slots, n.Slots) {
			return false
		}
	}
	return true
}

// slotsOverlap reports whether a and b share a slot.
func slotsOverlap(a, b []cluster.SlotRange) bool {
	for _, x := range a {
		for _, y := range b {
			if x.Start <= y.End && y.Start <= x.End {
				return true
			}
		}
	}
	return false
}

// replicateError explains a refused CLUSTER REPLICATE. A primary that was
// just drained may still be deleting the migrated keys; Valkey refuses until
// it is empty. That is only transient when the node owns no slots: one that
// still does was left behind by a migration and needs attention, not a
// requeue.
func replicateError(ctx context.Context, n, primary *cluster.Node, err error) error {
	if strings.Contains(strings.ToLower(err.Error()), "must be empty") {
		owned, ownErr := n.AskSlots(ctx)
		if ownErr == nil && len(owned) == 0 {
			return notReadyf("%s cannot replicate %s yet: %v", n.Name, primary.Name, err)
		}
		if ownErr == nil {
			err = fmt.Errorf("still owns %d slot ranges: %w", len(owned), err)
		}
	}
	return fmt.Errorf("making %s a replica of %s: %w", n.Name, primary.Name, err)
}

// checkHealth sets status.ready from what the nodes report, and returns
// errClusterNotReady while they don't report a healthy cluster.
func (r *ValkeyReconciler) checkHealth(ctx context.Context, valkey *hyperv1.Valkey) error {
	global, err := r.loadGlobal(ctx, valkey)
	if err != nil {
		return err
	}
	snap, err := r.observe(ctx, valkey)
	if err != nil {
		return err
	}
	// The other members' nodes count towards cluster_known_nodes, but this
	// member doesn't run them: the pods must agree on the total instead.
	pods := int(resources.PodCount(valkey))
	known := pods
	if global != nil {
		known = -1
	}
	reason := snap.Unhealthy(pods, known)
	switch {
	case reason != "":
	case resources.Sentinel(valkey):
		if reason, err = r.sentinelUnhealthy(ctx, valkey, snap); err != nil {
			return err
		}
	case resources.OperatorFailover(valkey):
		if reason, err = r.failoverUnhealthy(ctx, valkey, snap); err != nil {
			return err
		}
	}
	if reason == "" && global != nil && !valkey.Spec.Standalone {
		_, reason = globalKnownNodesOK(snap.KnownNodes(), pods, global.home())
	}
	if global != nil {
		cond := metav1.Condition{Type: hyperv1.GlobalConditionReady, Status: metav1.ConditionTrue,
			Reason: "ClusterOK", Message: "every member is reachable and this member's nodes see a healthy cluster"}
		if reason != "" {
			cond.Status, cond.Reason, cond.Message = metav1.ConditionFalse, "NotReady", reason
		} else if down := global.unreachableMembers(); len(down) > 0 {
			// The member's own Valkey stays Ready: its nodes serve. Only the
			// global view is degraded.
			cond.Status, cond.Reason = metav1.ConditionFalse, "MemberUnreachable"
			cond.Message = fmt.Sprintf("members %v are unreachable", down)
		}
		r.globalCondition(ctx, global, cond)
	}
	valkey.Status.Ready = reason == ""
	if reason != "" {
		return notReadyf("%s", reason)
	}
	return nil
}
