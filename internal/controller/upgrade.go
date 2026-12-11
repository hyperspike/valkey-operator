package controller

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"slices"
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
// Everything this needs to know is in annotations on the StatefulSets, so it
// survives the restart that an upgrade is.
const (
	// operatorAnnotation is the operator (see operatorID) the pod template
	// is from.
	operatorAnnotation = "hyperspike.io/operator"
	// pendingUpgradeAnnotation is the operator and the hash of the pod
	// template that waits for a place. A template with another hash is one
	// the user changed since.
	pendingUpgradeAnnotation = "hyperspike.io/pending-upgrade"
	// upgradingAnnotation marks a StatefulSet that holds a place.
	upgradingAnnotation = "hyperspike.io/upgrading"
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
// the cache never shows the apply that took it: the StatefulSet may have been
// deleted meanwhile.
const placeClaimTTL = time.Minute

// placeClaims are the places this operator took that the cache may not show
// yet. upgrading counts places from the cache, which shows the apply that
// took one an instant later; until then, the claim counts it. Only the leader
// takes places, so its own are all there is to make up for.
//
// The lock is held while the places are counted, from the cache, and one is
// taken: reconciles of different Valkeys don't wait for each other's API
// calls.
type placeClaims struct {
	mu    sync.Mutex
	taken map[types.NamespacedName]placeClaim
}

type placeClaim struct {
	// from is the StatefulSet's resourceVersion before the apply that took
	// the place: once the cache has another, it shows that apply.
	from string
	at   time.Time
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

// gatesTemplate reports whether a change to the existing StatefulSet's pod
// template goes through admitTemplate's count of places.
func (r *ValkeyReconciler) gatesTemplate(existing *appsv1.StatefulSet) bool {
	return r.GlobalConfig.MaxConcurrentUpgrades >= 1 && existing.Annotations[operatorAnnotation] != r.operatorID()
}

// admitTemplate decides whether the new pod template may be applied now. It
// returns the annotations to apply with the StatefulSet either way, and, if
// the template has to wait, why.
//
// A place it gives is claimed in r.places (see placeClaims): the caller
// releases it if the StatefulSet isn't applied.
func (r *ValkeyReconciler) admitTemplate(ctx context.Context, valkey *hyperv1.Valkey, existing *appsv1.StatefulSet, desired *corev1.PodTemplateSpec) (annotations map[string]string, wait string, err error) {
	id := r.operatorID()
	now := map[string]string{operatorAnnotation: id}
	if place := existing.Annotations[upgradingAnnotation]; place != "" {
		// A change of the user's doesn't give the place back: it may not
		// repair what the upgrade broke. settledAnnotations does, once the
		// cluster is healthy on it.
		now[upgradingAnnotation] = place
	}
	if !r.gatesTemplate(existing) {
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
	if last, ok := strings.CutPrefix(existing.Annotations[pendingUpgradeAnnotation], id+"/"); ok {
		edited = last != shortHash(b)
	} else if seen := valkey.Status.ObservedGeneration; seen != 0 && seen != valkey.Generation {
		// Edited while no operator ran.
		edited = true
	} else {
		// A password rotation or a change of the Global bumps no generation:
		// one that came while no operator ran shows only in the template.
		edited = inputsChanged(&existing.Spec.Template, desired)
	}
	if ptr.Deref(existing.Spec.Replicas, 1) == 0 && existing.Status.Replicas == 0 {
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

	place := existing.Annotations[upgradingAnnotation]
	later := map[string]string{pendingUpgradeAnnotation: pending}
	if from, ok := existing.Annotations[operatorAnnotation]; ok {
		later[operatorAnnotation] = from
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
	case rolloutHeld(existing) || existing.Status.UpdateRevision != existing.Status.CurrentRevision:
		// Its pods are being replaced as it is. (A scale replaces none, so
		// statefulSetRolling would say too much here.)
		anyway = true
	case pullSecretTwice(&existing.Spec.Template):
		// The template it has can't be applied again as it is.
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
	r.places.mu.Lock()
	defer r.places.mu.Unlock()
	busy, err := r.upgrading(ctx, valkey)
	if err != nil {
		return nil, "", err
	}
	if len(busy) < r.GlobalConfig.MaxConcurrentUpgrades {
		if r.places.taken == nil {
			r.places.taken = map[types.NamespacedName]placeClaim{}
		}
		r.places.taken[client.ObjectKeyFromObject(valkey)] = placeClaim{from: existing.ResourceVersion, at: time.Now()}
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

// inputsChanged reports whether the parts of a pod template that come from
// other objects than the Valkey, and that every operator writes the same way,
// differ between two templates: the password rotation auth.conf is at, and
// what the Valkey's Global puts in. Such a difference is not the operator's.
func inputsChanged(live, desired *corev1.PodTemplateSpec) bool {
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
// its server for stuckFor (see podStuck), and whether it has pods and none of
// them can start it now.
func (r *ValkeyReconciler) stuckPods(ctx context.Context, valkey *hyperv1.Valkey) (anyStuck, all bool, err error) {
	pods := &corev1.PodList{}
	if err := r.List(ctx, pods, client.InNamespace(valkey.Namespace), client.MatchingLabels(resources.SelectorLabels(valkey))); err != nil {
		return false, false, fmt.Errorf("listing the pods: %w", err)
	}
	all = len(pods.Items) > 0
	for i := range pods.Items {
		pod := &pods.Items[i]
		if running, _ := serverState(pod); running || !podStuck(pod) {
			all = false
		} else if time.Since(stuckSince(pod)) >= stuckFor {
			anyStuck = true
		}
	}
	return anyStuck, all, nil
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
// upgrade broke it.
//
// It reads the cache, and adds the places r.places has that it doesn't show
// yet. The caller holds r.places.mu.
func (r *ValkeyReconciler) upgrading(ctx context.Context, self *hyperv1.Valkey) ([]string, error) {
	namespaces := r.GlobalConfig.WatchNamespaces
	if len(namespaces) == 0 {
		namespaces = []string{metav1.NamespaceAll}
	}
	var out []string
	listed := map[types.NamespacedName]bool{}
	for _, ns := range namespaces {
		list := &appsv1.StatefulSetList{}
		// From the cache: what it doesn't show yet of the places just taken
		// is in r.places.
		if err := r.List(ctx, list, client.InNamespace(ns), client.MatchingLabelsSelector{Selector: managedByLabel}); err != nil {
			return nil, fmt.Errorf("listing the StatefulSets that are being upgraded: %w", err)
		}
		for i := range list.Items {
			sts := &list.Items[i]
			if c, ok := r.places.taken[client.ObjectKeyFromObject(sts)]; ok && c.from != sts.ResourceVersion {
				// The cache shows the apply that took it.
				delete(r.places.taken, client.ObjectKeyFromObject(sts))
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
			name := key.String()
			if paused(other) {
				// Nothing takes its place away while it is paused.
				if done, err := r.upgradeDone(ctx, other, sts); err != nil {
					return nil, err
				} else if done {
					continue
				}
				name += pausedSuffix
			}
			out = append(out, name)
			listed[key] = true
		}
	}
	now := time.Now()
	for key, c := range r.places.taken {
		switch {
		case now.Sub(c.at) >= placeClaimTTL:
			delete(r.places.taken, key)
		case key != client.ObjectKeyFromObject(self) && !listed[key]:
			out = append(out, key.String())
		}
	}
	slices.Sort(out)
	return out, nil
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

// settledAnnotations are the annotations of a StatefulSet whose pod template
// needs no change. It keeps its place until its rollout is done.
func (r *ValkeyReconciler) settledAnnotations(ctx context.Context, valkey *hyperv1.Valkey, existing *appsv1.StatefulSet) (map[string]string, error) {
	out := map[string]string{operatorAnnotation: r.operatorID()}
	if existing.Annotations[upgradingAnnotation] == "" {
		return out, nil
	}
	done, err := r.upgradeDone(ctx, valkey, existing)
	if err != nil {
		return nil, err
	}
	if !done {
		out[upgradingAnnotation] = existing.Annotations[upgradingAnnotation]
	}
	return out, nil
}

// upgradeDone reports whether the Valkey runs on its StatefulSet's template
// alone, and is healthy on it.
func (r *ValkeyReconciler) upgradeDone(ctx context.Context, valkey *hyperv1.Valkey, sts *appsv1.StatefulSet) (bool, error) {
	if !valkey.Status.Ready || rolloutHeld(sts) || statefulSetRolling(sts) ||
		sts.Status.ReadyReplicas < ptr.Deref(sts.Spec.Replicas, 1) {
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
