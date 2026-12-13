package controller

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"

	hyperv1 "hyperspike.io/valkey-operator/api/v1"
	"hyperspike.io/valkey-operator/internal/resources"
)

// A new operator, or new default images, can change the pod template of every
// Valkey at once. Each cluster's own rollout is safe, but all of them
// together are a lot of failovers, syncs and surge pods in one moment, and if
// the new template is broken it breaks everything.
//
// So such a change is admitted to a few Valkeys at a time
// (maxConcurrentUpgrades). The others keep the template they have, and serve
// their spec with it, until a place is free. A Valkey gives its place back
// once its rollout is done and it is healthy: one that the upgrade breaks
// keeps it, and the upgrade goes no further.
//
// A change the user made is never held back, also not one made while the
// upgrade waits: it may be the repair of a broken cluster. It takes the
// operator's change along.
//
// Everything this needs to know is in annotations, so it survives the
// restart that an upgrade is: on the StatefulSet of a Valkey that runs its
// nodes in one, and on the Valkey itself in the PerNode model, where there
// is a StatefulSet per node.
const (
	// operatorAnnotation is the operator (see operatorID) the pod template
	// is from.
	operatorAnnotation = resources.OperatorAnnotation
	// pendingUpgradeAnnotation is the operator and the hash of the pod
	// template that waits for a place. A template with another hash is one
	// the user changed since.
	pendingUpgradeAnnotation = resources.PendingUpgradeAnnotation
	// upgradingAnnotation marks a workload that holds a place: its
	// StatefulSet, or a PerNode Valkey.
	upgradingAnnotation = resources.UpgradingAnnotation
	// appliedGenerationAnnotation is the Valkey generation the pod template
	// was last applied for. A Valkey at another one was edited since.
	appliedGenerationAnnotation = resources.AppliedGenerationAnnotation
)

// ConditionUpgradePending is True while a change of the operator's own to the
// pods waits. It is absent otherwise.
const ConditionUpgradePending = "UpgradePending"

// upgradePoll is how soon a waiting Valkey looks for a free place again.
const upgradePoll = 30 * time.Second

// placePoll is how soon a Valkey that holds a place is looked at again, to
// give it back. Nothing else may bring it up: the reconcile that finds it
// healthy has been past its StatefulSet by then.
const placePoll = 5 * time.Second

// stuckFor is how long a pod has to have been unable to start before it
// counts as stuck here (see stuckPods). A node that the autoscaler is still
// adding, or a pull that failed once, is not what a new template fixes.
const stuckFor = 2 * time.Minute

// placeClaimTTL is how long a place this operator took counts at most, if
// no list shows the apply that took it: the StatefulSet may have been deleted
// meanwhile.
const placeClaimTTL = time.Minute

// placeClaims are the places this operator took whose apply a list of the
// StatefulSets may not show yet: between taking a place and applying it, a
// reconcile reads and writes other things, the list another reconcile made
// before the apply doesn't show it at all, and the cache the lists come from
// shows it only once its watch event is in. Until a list shows the
// StatefulSet with this operator's template, the claim counts the place. Only
// the leader takes places, so its own are all there is to make up for.
//
// The StatefulSets are listed before the lock is taken (see upgrading), and
// it is held only to add the claims to that list and take a place:
// reconciles of different Valkeys don't wait for each other's API calls. A
// place taken meanwhile is a claim that the list doesn't show, so it counts.
type placeClaims struct {
	mu    sync.Mutex
	taken map[types.NamespacedName]time.Time
}

// release gives back the place a Valkey took, when the apply that was to
// take it failed.
func (p *placeClaims) release(key types.NamespacedName) {
	p.mu.Lock()
	defer p.mu.Unlock()
	delete(p.taken, key)
}

// operatorID names this operator as far as the pod templates it writes go:
// its version, and a hash of that and the default images.
func (r *ValkeyReconciler) operatorID() string {
	c := r.GlobalConfig
	return c.OperatorVersion + "/" + shortHash([]byte(c.OperatorVersion+"\n"+c.ValkeyImage+"\n"+c.SidecarImage))
}

func shortHash(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:6])
}

// operatorVersion is the version in an operatorID.
func operatorVersion(id string) string {
	i := strings.LastIndex(id, "/")
	return id[:max(i, 0)]
}

// gatesTemplate reports whether a change to the live pod template goes
// through admitTemplate's count of places, given the upgrade annotations.
func (r *ValkeyReconciler) gatesTemplate(annotations map[string]string) bool {
	return r.GlobalConfig.MaxConcurrentUpgrades >= 1 && annotations[operatorAnnotation] != r.operatorID()
}

// liveWorkload is what admitTemplate and settledAnnotations read of the
// workload as it is.
type liveWorkload struct {
	// annotations hold the upgrade's state (see the top).
	annotations map[string]string
	// template is the live pod template.
	template *corev1.PodTemplateSpec
	// stopped: no pod runs, and none is to (hibernation).
	stopped bool
	// replacing: its pods are being replaced as it is.
	replacing bool
	rollout   rolloutState
}

// rolloutState is how far the workload's own rollout is.
type rolloutState struct {
	// held: a rollout holds nodes back; rolling: pods still have to move to
	// the latest template.
	held, rolling bool
	// ready of size pods are Ready.
	ready, size int32
}

// liveStatefulSet is the liveWorkload of a shared StatefulSet.
func liveStatefulSet(sts *appsv1.StatefulSet) liveWorkload {
	return liveWorkload{
		annotations: sts.Annotations,
		template:    &sts.Spec.Template,
		stopped:     ptr.Deref(sts.Spec.Replicas, 1) == 0 && sts.Status.Replicas == 0,
		// A scale replaces none, so statefulSetRolling would say too much.
		replacing: rolloutHeld(sts) || sts.Status.UpdateRevision != sts.Status.CurrentRevision,
		rollout:   statefulSetRollout(sts),
	}
}

// statefulSetRollout is the rolloutState of a shared StatefulSet.
func statefulSetRollout(sts *appsv1.StatefulSet) rolloutState {
	return rolloutState{held: rolloutHeld(sts), rolling: statefulSetRolling(sts),
		ready: sts.Status.ReadyReplicas, size: ptr.Deref(sts.Spec.Replicas, 1)}
}

// admitTemplate decides whether the new pod template may be applied now. It
// returns the annotations to apply with the workload either way, and, if
// the template has to wait, why.
//
// A place it gives is claimed in r.places (see placeClaims): the caller
// releases it if the workload isn't applied.
func (r *ValkeyReconciler) admitTemplate(ctx context.Context, valkey *hyperv1.Valkey, existing liveWorkload, desired *corev1.PodTemplateSpec) (annotations map[string]string, wait string, err error) {
	id := r.operatorID()
	now := r.appliedAnnotations(valkey)
	if place := existing.annotations[upgradingAnnotation]; place != "" {
		// A change of the user's doesn't give the place back: it may not
		// repair what the upgrade broke. settledAnnotations does, once the
		// cluster is healthy on it.
		now[upgradingAnnotation] = place
	}
	if !r.gatesTemplate(existing.annotations) {
		return now, "", nil
	}
	b, err := json.Marshal(desired)
	if err != nil {
		return nil, "", err
	}
	pending := id + "/" + shortHash(b)
	// Whether the template changed for another reason than this operator
	// since it began to wait: an edit of the user's, a password rotation, a
	// change of the Global it is in.
	var edited bool
	if last, ok := strings.CutPrefix(existing.annotations[pendingUpgradeAnnotation], id+"/"); ok {
		edited = last != shortHash(b)
	} else if applied := existing.annotations[appliedGenerationAnnotation]; applied != "" {
		// Edited while no operator ran, or the inputs changed (see below).
		edited = applied != strconv.FormatInt(valkey.Generation, 10) || inputsChanged(existing.template, desired)
	} else if seen := valkey.Status.ObservedGeneration; seen != 0 && seen != valkey.Generation {
		// Edited while no operator ran, as far as an operator that didn't
		// record the generation it applied tells. A generation it failed to
		// reconcile counts too, though it may have applied it.
		edited = true
	} else {
		// A password rotation or a change of the Global bumps no generation:
		// one that came while no operator ran shows only in the template.
		edited = inputsChanged(existing.template, desired)
	}
	if existing.stopped {
		// Waking from hibernation: no pod is replaced. On the old template
		// they would start only to be rolled, or not start at all if its
		// image is gone.
		return now, "", nil
	}

	stuck, all, err := r.stuckPods(ctx, valkey)
	if err != nil {
		return nil, "", err
	}
	if all {
		// Waiting until it is healthy would be for good, as the new template
		// may be what it needs (see repairRollout). No server is replaced, so
		// it takes no place: if the new template doesn't help, it was not the
		// upgrade that broke it, and the others needn't wait.
		return now, "", nil
	}

	place := existing.annotations[upgradingAnnotation]
	// It waits only if not edited, so what it applies is all this generation
	// asks for but the operator's change: a scale, say. Recording the
	// generation keeps an operator that comes next, whose pending prefix
	// doesn't match, from taking that for an edit of the user's.
	later := map[string]string{
		pendingUpgradeAnnotation:    pending,
		appliedGenerationAnnotation: now[appliedGenerationAnnotation],
	}
	if v, ok := existing.annotations[operatorAnnotation]; ok {
		later[operatorAnnotation] = v
	}
	if place != "" {
		// Yet another operator came before the cluster was healthy on the
		// last one's template: it is still the one the upgrade stops at.
		later[upgradingAnnotation] = place
	}

	// Whether it may go ahead without a free place, and why.
	var anyway bool
	switch {
	case edited:
		// Never held back (see the top), but it replaces the pods with the
		// operator's template too: it takes a place if one is free, so that
		// the others wait for it.
		anyway = true
	case existing.replacing:
		// Its pods are being replaced as it is.
		anyway = true
	case pullSecretTwice(existing.template):
		// The template it has can't be applied again as it is.
		anyway = true
	case place != "":
		// The upgrade before left it unhealthy: waiting until it is healthy
		// on that template could be for good, and every other Valkey waits
		// for it. It takes no other place, and advanceRollout still holds
		// its pods until it is safe to replace them.
		anyway = true
	case valkey.Status.Ready:
	case !gatedRollout(valkey):
		// Nothing to lose, and the new template may be what it needs.
		anyway = true
	case stuck:
		// A pod that can't start on the template it has keeps the cluster
		// from being healthy for good: the new one may be what it needs.
		anyway = true
	default:
		// Its rollout could not start before it is healthy.
		return later, "waiting until the cluster is healthy", nil
	}
	if place != "" {
		// It needs no other place than the one it has. Two that hold one
		// would wait for each other.
		return now, "", nil
	}
	listed, err := r.upgrading(ctx, valkey)
	if err != nil {
		return nil, "", err
	}
	r.places.mu.Lock()
	defer r.places.mu.Unlock()
	busy := r.places.count(client.ObjectKeyFromObject(valkey), listed)
	if len(busy) < r.GlobalConfig.MaxConcurrentUpgrades {
		if r.places.taken == nil {
			r.places.taken = map[types.NamespacedName]time.Time{}
		}
		r.places.taken[client.ObjectKeyFromObject(valkey)] = time.Now()
		now[upgradingAnnotation] = annotationTrue
		return now, "", nil
	}
	if anyway {
		// Without a place: holding it back would not help it, and it must
		// not take more places than the limit allows.
		return now, "", nil
	}
	return later, "waiting for " + strings.Join(busy, ", "), nil
}

// appliedAnnotations are the upgrade annotations of a workload whose pod
// template this operator applies for the Valkey as it is.
func (r *ValkeyReconciler) appliedAnnotations(valkey *hyperv1.Valkey) map[string]string {
	return map[string]string{
		operatorAnnotation:          r.operatorID(),
		appliedGenerationAnnotation: strconv.FormatInt(valkey.Generation, 10),
	}
}

// inputsChanged reports whether the parts of a pod template that come from
// other objects than the Valkey, and that every operator writes the same way,
// differ between two templates: the password rotation auth.conf is at, the
// ACL file a ValkeyUser needs, and what the Valkey's Global puts in. Such a
// difference is not the operator's.
func inputsChanged(live, desired *corev1.PodTemplateSpec) bool {
	if _, had := live.Annotations[resources.ACLFileAnnotation]; !had {
		if _, want := desired.Annotations[resources.ACLFileAnnotation]; want {
			return true
		}
	}
	if was := live.Annotations[resources.PasswordRevisionAnnotation]; was != "" &&
		was != desired.Annotations[resources.PasswordRevisionAnnotation] {
		return true
	}
	return globalInputs(live) != globalInputs(desired)
}

// globalInputs is what a ValkeyGlobal puts in a pod template.
func globalInputs(t *corev1.PodTemplateSpec) string {
	var out string
	for _, c := range t.Spec.Containers {
		if c.Name != resources.Valkey {
			continue
		}
		for _, e := range c.Env {
			if e.Name == resources.LocalHostSuffixEnv {
				out = e.Value
			}
		}
	}
	for _, v := range t.Spec.Volumes {
		if v.Name == resources.GlobalLBVolume {
			out += "\x00lb"
		}
	}
	return out
}

// stuckPods reports whether any pod of the Valkey has not been able to start
// its server for stuckFor (see podStuck), and whether it has pods and all of
// them have been stuck that long.
func (r *ValkeyReconciler) stuckPods(ctx context.Context, valkey *hyperv1.Valkey) (anyStuck, all bool, err error) {
	pods := &corev1.PodList{}
	if err := r.List(ctx, pods, client.InNamespace(valkey.Namespace), client.MatchingLabels(resources.SelectorLabels(valkey))); err != nil {
		return false, false, fmt.Errorf("listing the pods: %w", err)
	}
	all = len(pods.Items) > 0
	for i := range pods.Items {
		pod := &pods.Items[i]
		// A pod counts toward all only once stuck for stuckFor too: a pull
		// that failed once on every pod is no reason to skip the places.
		if !stuckLong(pod) {
			all = false
		} else {
			anyStuck = true
		}
	}
	return anyStuck, all, nil
}

// stuckLong reports whether the pod has not been able to start its server
// for stuckFor.
func stuckLong(pod *corev1.Pod) bool {
	running, _ := serverState(pod)
	return !running && podStuck(pod) && time.Since(stuckSince(pod)) >= stuckFor
}

// stuckSince is when a pod that podStuck reports was last fine, as far as can
// be told: when it could no longer be scheduled, or else when it stopped
// being Ready, or was created.
func stuckSince(pod *corev1.Pod) time.Time {
	for _, c := range pod.Status.Conditions {
		if c.Type == corev1.PodScheduled && c.Status == corev1.ConditionFalse && c.Reason == corev1.PodReasonUnschedulable {
			return c.LastTransitionTime.Time
		}
	}
	for _, c := range pod.Status.Conditions {
		if c.Type == corev1.PodReady && c.Status == corev1.ConditionFalse && !c.LastTransitionTime.IsZero() {
			return c.LastTransitionTime.Time
		}
	}
	return pod.CreationTimestamp.Time
}

// pullSecretTwice reports whether a template lists an image pull secret more
// than once: operators that wrote it with Create could, but the API server
// refuses to apply it.
func pullSecretTwice(t *corev1.PodTemplateSpec) bool {
	seen := map[string]bool{}
	for _, s := range t.Spec.ImagePullSecrets {
		if seen[s.Name] {
			return true
		}
		seen[s.Name] = true
	}
	return false
}

// upgrading lists the other Valkeys that hold a place. A hibernating one
// doesn't count, as it has no pods. Nor does one whose spec is invalid: the
// operator does nothing with it, so its rollout is held where it is, and it
// is the spec, not the upgrade, that keeps it from being healthy. A paused
// one does count, unless it was done: it may well be paused because the
// upgrade broke it. Nor does one that is done (see placeFreed).
//
// It reads the StatefulSets from the cache, not live as other reads of them
// are: every waiting Valkey does this every upgradePoll, and a list of all of
// them from the API server each time would be a lot. It needs no fresher
// view. A place taken that the cache doesn't show yet is a claim that
// placeClaims.count adds (only the leader takes places, so they are all
// claims of its own); a place given back that it still shows only makes one
// wait a little longer. It is read without r.places.mu for the same reason.
func (r *ValkeyReconciler) upgrading(ctx context.Context, self *hyperv1.Valkey) (*listedPlaces, error) {
	namespaces := r.GlobalConfig.WatchNamespaces
	if len(namespaces) == 0 {
		namespaces = []string{metav1.NamespaceAll}
	}
	out := &listedPlaces{held: map[types.NamespacedName]string{}, applied: map[types.NamespacedName]bool{}}
	id := r.operatorID()
	for _, ns := range namespaces {
		list := &appsv1.StatefulSetList{}
		if err := r.statefulSets().List(ctx, list, client.InNamespace(ns), client.MatchingLabelsSelector{Selector: managedByLabel}); err != nil {
			return nil, fmt.Errorf("listing the StatefulSets that are being upgraded: %w", err)
		}
		for i := range list.Items {
			sts := &list.Items[i]
			if sts.Annotations[operatorAnnotation] == id {
				// The apply that took a place, if it took one, is done: the
				// claim was taken only for a template of another operator.
				// Any other write (a status update of the StatefulSet
				// controller, say) doesn't tell.
				out.applied[client.ObjectKeyFromObject(sts)] = true
			}
			if sts.Annotations[upgradingAnnotation] == "" || metav1.IsControlledBy(sts, self) ||
				sts.DeletionTimestamp != nil || ptr.Deref(sts.Spec.Replicas, 1) == 0 {
				continue
			}
			key := client.ObjectKeyFromObject(sts)
			other := &hyperv1.Valkey{}
			if err := r.Get(ctx, key, other); client.IgnoreNotFound(err) != nil {
				return nil, err
			} else if err != nil {
				continue
			}
			if specInvalid(other) {
				continue
			}
			// One whose rollout is done and that serves doesn't hold it,
			// though it may not have given it back: only the workload
			// phase does that, and a reconcile that halts before it (a
			// member waiting for its ValkeyGlobal, a Service for its
			// address) or a paused one never gets there.
			if done, err := r.placeFreed(ctx, other, statefulSetRollout(sts)); err != nil {
				return nil, err
			} else if done {
				continue
			}
			name := key.String()
			if paused(other) {
				name += pausedSuffix
			}
			out.held[key] = name
		}
		if err := r.perNodeUpgrading(ctx, ns, self, out); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// perNodeUpgrading adds to out the PerNode Valkeys of the namespace that
// hold a place, as upgrading does for the others: their upgrade annotations
// are on the Valkey.
func (r *ValkeyReconciler) perNodeUpgrading(ctx context.Context, ns string, self *hyperv1.Valkey, out *listedPlaces) error {
	valkeys := &hyperv1.ValkeyList{}
	// Every waiting Valkey lists them every upgradePoll, mostly to find none
	// PerNode: the cache's own objects, not copies of them all. Nothing here
	// writes to them.
	if err := r.List(ctx, valkeys, client.InNamespace(ns), client.UnsafeDisableDeepCopy); err != nil {
		return fmt.Errorf("listing the Valkeys that are being upgraded: %w", err)
	}
	id := r.operatorID()
	for i := range valkeys.Items {
		other := &valkeys.Items[i]
		if !resources.PerNode(other) {
			continue
		}
		key := client.ObjectKeyFromObject(other)
		if other.Annotations[operatorAnnotation] == id {
			out.applied[key] = true
		}
		if other.Annotations[upgradingAnnotation] == "" || key == client.ObjectKeyFromObject(self) ||
			other.DeletionTimestamp != nil || specInvalid(other) {
			continue
		}
		list := &appsv1.StatefulSetList{}
		if err := r.statefulSets().List(ctx, list, client.InNamespace(ns),
			client.MatchingLabels(resources.SelectorLabels(other)), client.HasLabels{resources.NodeLabel}); err != nil {
			return fmt.Errorf("listing the StatefulSets that are being upgraded: %w", err)
		}
		sets := make([]*appsv1.StatefulSet, 0, len(list.Items))
		scaled := false
		for j := range list.Items {
			if metav1.IsControlledBy(&list.Items[j], other) {
				sets = append(sets, &list.Items[j])
				scaled = scaled || ptr.Deref(list.Items[j].Spec.Replicas, 1) > 0
			}
		}
		if !scaled {
			// Hibernating, or nothing made yet.
			continue
		}
		if done, err := r.placeFreed(ctx, other, perNodeState(sets, nil, resources.PodCount(other)).rollout()); err != nil {
			return err
		} else if done {
			continue
		}
		name := key.String()
		if paused(other) {
			name += pausedSuffix
		}
		out.held[key] = name
	}
	return nil
}

// statefulSets is where upgrading lists the StatefulSets.
func (r *ValkeyReconciler) statefulSets() client.Reader {
	if r.StatefulSets != nil {
		return r.StatefulSets
	}
	return r.Client
}

// listedPlaces is what upgrading found.
type listedPlaces struct {
	// held are the other Valkeys whose StatefulSets hold a place, with how
	// to name them.
	held map[types.NamespacedName]string
	// applied are the StatefulSets that have this operator's template.
	applied map[types.NamespacedName]bool
}

// count returns the Valkeys other than self that hold a place: those listed,
// and those that took one this operator's list doesn't show yet. It drops
// the claims the list shows applied, and those older than placeClaimTTL.
// The caller holds p.mu.
func (p *placeClaims) count(self types.NamespacedName, listed *listedPlaces) []string {
	out := make([]string, 0, len(listed.held))
	for _, name := range listed.held {
		out = append(out, name)
	}
	now := time.Now()
	for key, at := range p.taken {
		switch {
		case listed.applied[key] || now.Sub(at) >= placeClaimTTL:
			delete(p.taken, key)
		case key != self && listed.held[key] == "":
			out = append(out, key.String())
		}
	}
	slices.Sort(out)
	return out
}

// pausedSuffix marks a paused Valkey in what upgrading returns.
const pausedSuffix = " (paused)"

// specInvalid reports whether the last reconcile found the Valkey's spec
// invalid, and so stopped before its StatefulSet.
func specInvalid(valkey *hyperv1.Valkey) bool {
	c := meta.FindStatusCondition(valkey.Status.Conditions, hyperv1.ValkeyConditionDegraded)
	return c != nil && c.Status == metav1.ConditionTrue && c.Reason == "InvalidSpec" &&
		c.ObservedGeneration == valkey.Generation
}

// settledAnnotations are the upgrade annotations of a workload whose pod
// template needs no change. It keeps its place until its rollout is done.
func (r *ValkeyReconciler) settledAnnotations(ctx context.Context, valkey *hyperv1.Valkey, existing liveWorkload) (map[string]string, error) {
	out := r.appliedAnnotations(valkey)
	if existing.annotations[upgradingAnnotation] == "" {
		return out, nil
	}
	done, err := r.upgradeDone(ctx, valkey, existing.rollout)
	if err != nil {
		return nil, err
	}
	if !done {
		out[upgradingAnnotation] = existing.annotations[upgradingAnnotation]
	}
	return out, nil
}

// upgradeDone reports whether the Valkey runs on its workload's template
// alone, and is healthy on it.
func (r *ValkeyReconciler) upgradeDone(ctx context.Context, valkey *hyperv1.Valkey, roll rolloutState) (bool, error) {
	if !valkey.Status.Ready {
		return false, nil
	}
	return r.rolloutDone(ctx, valkey, roll)
}

// placeFreed is upgradeDone for another Valkey's place, as upgrading sees
// it: a Valkey whose reconcile halts before the workload phase is not Ready,
// but if it serves on its new pods the upgrade didn't break it.
func (r *ValkeyReconciler) placeFreed(ctx context.Context, valkey *hyperv1.Valkey, roll rolloutState) (bool, error) {
	if !valkey.Status.Ready && !meta.IsStatusConditionTrue(valkey.Status.Conditions, hyperv1.ValkeyConditionAvailable) {
		return false, nil
	}
	return r.rolloutDone(ctx, valkey, roll)
}

// rolloutDone reports whether the Valkey runs on its workload's template
// alone, with every pod Ready.
func (r *ValkeyReconciler) rolloutDone(ctx context.Context, valkey *hyperv1.Valkey, roll rolloutState) (bool, error) {
	if roll.held || roll.rolling || roll.ready < roll.size {
		return false, nil
	}
	if valkey.Spec.Standalone {
		return true, nil
	}
	surging, err := r.surgeInProgress(ctx, valkey)
	return !surging, err
}

// rolloutHeld reports whether the partition still holds a rollout back.
func rolloutHeld(sts *appsv1.StatefulSet) bool {
	ru := sts.Spec.UpdateStrategy.RollingUpdate
	return ru != nil && ptr.Deref(ru.Partition, 0) > 0
}

// setUpgradePending records why the operator's change waits, or that it
// doesn't.
func (r *ValkeyReconciler) setUpgradePending(valkey *hyperv1.Valkey, wait string) {
	if wait == "" {
		meta.RemoveStatusCondition(&valkey.Status.Conditions, ConditionUpgradePending)
		return
	}
	was := meta.IsStatusConditionTrue(valkey.Status.Conditions, ConditionUpgradePending)
	meta.SetStatusCondition(&valkey.Status.Conditions, metav1.Condition{
		Type:               ConditionUpgradePending,
		Status:             metav1.ConditionTrue,
		Reason:             "Waiting",
		Message:            "the pods will be replaced for the new operator version or default images: " + wait,
		ObservedGeneration: valkey.Generation,
	})
	if !was {
		r.Recorder.Eventf(valkey, nil, corev1.EventTypeNormal, "UpgradePending", "Upgrade", "%s",
			"Keeping the pods for now; the new operator's changes to them are rolled out a few Valkeys at a time")
	}
}

// recordWorkload puts what the pods are made from into the status.
func recordWorkload(valkey *hyperv1.Valkey, sts *appsv1.StatefulSet) {
	w := &hyperv1.WorkloadStatus{OperatorVersion: operatorVersion(sts.Annotations[operatorAnnotation])}
	for _, c := range sts.Spec.Template.Spec.Containers {
		switch c.Name {
		case resources.Valkey:
			w.ValkeyImage = c.Image
		case resources.Metrics:
			w.ExporterImage = c.Image
		}
	}
	valkey.Status.Workload = w
}
