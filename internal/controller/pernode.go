package controller

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	"sigs.k8s.io/controller-runtime/pkg/log"

	hyperv1 "hyperspike.io/valkey-operator/api/v1"
	"hyperspike.io/valkey-operator/internal/resources"
)

// perNodeWorkload runs each node of a Valkey in a StatefulSet of its own,
// with one replica (see resources.NodeStatefulSet). A rollout holds a new pod
// template back from a node with that StatefulSet's partition, and releases
// it by lowering the partition to 0: the same mechanism as the shared
// StatefulSet's, one node at a time. Nodes are held and released from the
// top, as in the shared model, so the held ones are nodes 0 to partition-1
// and the rollout code reads both models alike. Each node's released is still
// that of its own StatefulSet: one remade during a rollout (see createNodes)
// may be released below a held one.
//
// The operator makes each node's data claim, and deletes it on a scale-down
// when spec.persistentVolumeClaimRetentionPolicy.whenScaled is Delete. With
// whenDeleted Delete the claims are owned by the Valkey.
//
// An operator upgrade's annotations (see upgrade.go) are on the Valkey: there
// is no one StatefulSet to hold them.
type perNodeWorkload struct {
	r      *ValkeyReconciler
	valkey *hyperv1.Valkey
}

// upgradeAnnotations are the annotations admitTemplate keeps its state in.
var upgradeAnnotations = []string{operatorAnnotation, pendingUpgradeAnnotation, upgradingAnnotation, appliedGenerationAnnotation}

func (w *perNodeWorkload) load(ctx context.Context) (*workloadState, error) {
	return w.r.loadPerNode(ctx, w.r.Client, w.valkey)
}

// refreshUpgradeAnnotations reads the Valkey's upgrade annotations from the
// API server. The Valkey comes from the cache, which may not have seen the
// last reconcile's write of them yet: admitTemplate would then decide again
// from what was there before, take an edit of its own for the user's, or
// drop a place halfway through a rollout. The shared model keeps them on
// its StatefulSet, which is read live.
func (w *perNodeWorkload) refreshUpgradeAnnotations(ctx context.Context) error {
	live := &hyperv1.Valkey{}
	if err := w.r.apiReader().Get(ctx, client.ObjectKeyFromObject(w.valkey), live); err != nil {
		return fmt.Errorf("reading the upgrade annotations of the Valkey: %w", err)
	}
	for _, k := range upgradeAnnotations {
		v, ok := live.Annotations[k]
		if !ok {
			delete(w.valkey.Annotations, k)
			continue
		}
		if w.valkey.Annotations == nil {
			w.valkey.Annotations = map[string]string{}
		}
		w.valkey.Annotations[k] = v
	}
	return nil
}

// loadPerNode reads a PerNode Valkey's workload through reader.
func (r *ValkeyReconciler) loadPerNode(ctx context.Context, reader client.Reader, valkey *hyperv1.Valkey) (*workloadState, error) {
	list := &appsv1.StatefulSetList{}
	if err := reader.List(ctx, list, client.InNamespace(valkey.Namespace),
		client.MatchingLabels(resources.SelectorLabels(valkey)), client.HasLabels{resources.NodeLabel}); err != nil {
		return nil, err
	}
	var sets []*appsv1.StatefulSet
	for i := range list.Items {
		if metav1.IsControlledBy(&list.Items[i], valkey) {
			sets = append(sets, &list.Items[i])
		}
	}
	if len(sets) == 0 {
		return nil, nil
	}
	pods := &corev1.PodList{}
	if err := reader.List(ctx, pods, client.InNamespace(valkey.Namespace), client.MatchingLabels(resources.SelectorLabels(valkey))); err != nil {
		return nil, err
	}
	return perNodeState(sets, pods.Items, resources.PodCount(valkey)), nil
}

// perNodeState is the state of a PerNode workload: its node StatefulSets and
// the Valkey's pods. Its size is want, the node count the spec asks for, or
// more while a shrink still has nodes above it: a node below want whose
// StatefulSet is missing (deleted, or not made yet) counts, so that the
// rollout sees its pod is missing.
func perNodeState(sets []*appsv1.StatefulSet, pods []corev1.Pod, want int32) *workloadState {
	st := &workloadState{upToDate: true, size: want}
	live := map[int]*appsv1.StatefulSet{}
	for _, set := range sets {
		idx, err := strconv.Atoi(set.Labels[resources.NodeLabel])
		if err != nil || set.DeletionTimestamp != nil {
			// Being removed: its pod, if any, is in removing.
			continue
		}
		live[idx] = set
		st.size = max(st.size, int32(idx+1)) // #nosec G115 -- a node index
	}
	st.nodes = make([]workloadNode, st.size)
	top := -1
	for i := range st.nodes {
		set := live[i]
		st.nodes[i] = workloadNode{index: i, set: set}
		if set == nil {
			// Not made yet.
			st.upToDate = false
			continue
		}
		top = i
		if rolloutHeld(set) {
			st.partition = i + 1
		}
		st.settling = st.settling || set.Status.ObservedGeneration < set.Generation
		st.upToDate = st.upToDate && set.Status.UpdateRevision != "" && set.Status.UpdateRevision == set.Status.CurrentRevision
		st.rolling = st.rolling || statefulSetRolling(set)
		st.ready += set.Status.ReadyReplicas
		st.scale += ptr.Deref(set.Spec.Replicas, 1)
		st.replacing = st.replacing || set.Status.UpdateRevision != set.Status.CurrentRevision
	}
	if top >= 0 {
		// The latest template: every node's is, apart from what names the
		// node, as a rollout holds it back with the partition.
		set := live[top]
		st.template = &set.Spec.Template
		if !st.settling && !slices.ContainsFunc(sets, func(s *appsv1.StatefulSet) bool { return s.Status.UpdateRevision == "" }) {
			st.revision = templateRevision(&set.Spec.Template)
		}
	}
	for i := range st.nodes {
		// A node without a StatefulSet is made released (createNodes), unless
		// a rollout holds the nodes above it.
		st.nodes[i].released = nodeReleased(st.nodes[i].set, i, st.partition)
	}
	for i := range pods {
		pod := &pods[i]
		idx, err := nodeIndex(pod)
		if err != nil {
			continue
		}
		st.running++
		var set *appsv1.StatefulSet
		if idx < len(st.nodes) {
			set = st.nodes[idx].set
		}
		node := workloadNode{index: idx, pod: pod, set: set, released: nodeReleased(set, idx, st.partition)}
		if set != nil {
			node.updated = set.Status.UpdateRevision != "" && podRevision(pod) == set.Status.UpdateRevision
			node.current = podRevision(pod) == set.Status.CurrentRevision
		}
		if set != nil {
			st.nodes[idx] = node
		} else {
			st.removing = append(st.removing, node)
		}
	}
	st.stopped = st.scale == 0 && st.running == 0
	return st
}

// nodeReleased reports whether a pod made for node idx gets the latest
// template: as its StatefulSet's partition says, or, without one, as
// createNodes would make it.
func nodeReleased(set *appsv1.StatefulSet, idx, partition int) bool {
	if set == nil {
		return idx >= partition
	}
	return !rolloutHeld(set)
}

// templateRevision names a node's pod template without what names the node,
// so every node of a template has the same one.
func templateRevision(t *corev1.PodTemplateSpec) string {
	t = t.DeepCopy()
	delete(t.Labels, resources.NodeLabel)
	for i := range t.Spec.Volumes {
		if c := t.Spec.Volumes[i].PersistentVolumeClaim; c != nil && t.Spec.Volumes[i].Name == resources.DataVolumeName {
			c.ClaimName = ""
		}
	}
	b, _ := json.Marshal(t)
	return shortHash(b)
}

// retarget makes node from's pod template node to's.
func retarget(valkey *hyperv1.Valkey, t *corev1.PodTemplateSpec, to int) corev1.PodTemplateSpec {
	out := *t.DeepCopy()
	out.Labels = resources.MergeLabels(out.Labels, map[string]string{resources.NodeLabel: strconv.Itoa(to)})
	for i := range out.Spec.Volumes {
		if c := out.Spec.Volumes[i].PersistentVolumeClaim; c != nil && out.Spec.Volumes[i].Name == resources.DataVolumeName {
			c.ClaimName = resources.DataClaimName(valkey, to)
		}
	}
	return out
}

func (w *perNodeWorkload) release(ctx context.Context, st *workloadState, idx int) error {
	for i := max(idx, 0); i < len(st.nodes); i++ {
		set := st.nodes[i].set
		if set == nil || !rolloutHeld(set) {
			continue
		}
		if err := w.r.setPartition(ctx, set, 0); err != nil {
			return err
		}
	}
	return nil
}

func (w *perNodeWorkload) hibernate(ctx context.Context, st *workloadState) error {
	for _, node := range st.nodes {
		set := node.set
		if set == nil || ptr.Deref(set.Spec.Replicas, 1) == 0 {
			continue
		}
		patch := client.MergeFrom(set.DeepCopy())
		// Every node stops at once, saving its data on SIGTERM (see
		// sharedWorkload.hibernate).
		set.Spec.Replicas = ptr.To(int32(0))
		if err := w.r.Patch(ctx, set, patch); err != nil {
			return err
		}
	}
	// Its place in an operator upgrade goes too (see sharedWorkload).
	if err := w.refreshUpgradeAnnotations(ctx); err != nil {
		return err
	}
	ann := maps.Clone(w.valkey.Annotations)
	delete(ann, upgradingAnnotation)
	return w.r.setUpgradeAnnotations(ctx, w.valkey, ann)
}

// live is what admitTemplate reads of the workload.
func (w *perNodeWorkload) live(st *workloadState) liveWorkload {
	l := liveWorkload{annotations: w.valkey.Annotations, template: &corev1.PodTemplateSpec{}}
	if st == nil {
		return l
	}
	if st.template != nil {
		l.template = st.template
	}
	l.stopped = st.stopped
	l.replacing = st.held() || st.replacing
	l.rollout = st.rollout()
	return l
}

// nodePlan is what apply does with one node.
type nodePlan struct {
	idx      int
	existing *appsv1.StatefulSet
	desired  *appsv1.StatefulSet
	// quiet is the desired pod template without what restarts no pod (see
	// quietTemplate): what admitTemplate hashes, as for the shared
	// StatefulSet.
	quiet *corev1.PodTemplateSpec
	// stored is the quiet StatefulSet as the API server would store it, with
	// its defaults: what to compare existing with.
	stored *appsv1.StatefulSet
	// changes is true when the desired pod template restarts the pod.
	changes bool
}

// apply writes each node's claim and StatefulSet. A new pod template goes
// through the same gates as the shared StatefulSet's (admitTemplate), and is
// then held on every node until advanceRollout releases them one at a time.
func (w *perNodeWorkload) apply(ctx context.Context, holdReplicas bool) error {
	r, valkey := w.r, w.valkey
	shared, err := r.desiredStatefulSet(ctx, valkey)
	if err != nil {
		return err
	}
	if err := w.refreshUpgradeAnnotations(ctx); err != nil {
		return err
	}
	st, err := w.load(ctx)
	if err != nil {
		return err
	}
	want := int(resources.PodCount(valkey))
	if err := w.applyClaims(ctx, want); err != nil {
		return err
	}
	plans, err := w.plans(ctx, shared, st, want, holdReplicas)
	if err != nil {
		return err
	}
	ann, wait, took, err := w.admit(ctx, st, plans)
	if err != nil {
		return err
	}
	// The annotations go first: once on the Valkey they hold the place it
	// took, also if a node's write below fails and leaves some nodes on the
	// new template. The next reconcile, which finds the place there, applies
	// the rest. Written after the nodes, a failure in between would give the
	// place back to another Valkey while this one's rollout had begun.
	if err := r.setUpgradeAnnotations(ctx, valkey, ann); err != nil {
		if took {
			r.places.release(client.ObjectKeyFromObject(valkey))
		}
		return err
	}
	if err := w.updateNodes(ctx, plans, wait); err != nil {
		return err
	}
	created, err := w.createNodes(ctx, shared, heldNodes(valkey, st, plans, wait), plans, want)
	if err != nil {
		return err
	}
	if !holdReplicas && st != nil {
		if err := w.removeNodes(ctx, st, want); err != nil {
			return err
		}
	}
	r.setModuleImageCondition(valkey, true)
	r.setUpgradePending(valkey, wait)
	w.checkClaims(ctx, want)
	w.record(ctx, shared, st, plans, ann, wait, created > 0, want)
	return nil
}

// plans works out the nodes that exist and stay: with holdReplicas, those a
// shrink removes too, until their slots have moved. They still take
// unrelated changes meanwhile (an image fix, say), or a broken pod could
// block its own repair.
func (w *perNodeWorkload) plans(ctx context.Context, shared *appsv1.StatefulSet, st *workloadState, want int, holdReplicas bool) ([]*nodePlan, error) {
	if st == nil {
		return nil, nil
	}
	var plans []*nodePlan
	for _, node := range st.nodes {
		if node.set == nil || node.index >= want && !holdReplicas {
			continue
		}
		p, err := w.plan(ctx, shared, node.set, node.index)
		if err != nil {
			return nil, err
		}
		plans = append(plans, p)
	}
	return plans, nil
}

// admit returns the upgrade annotations to keep on the Valkey, why a new
// pod template has to wait (or ""), and whether this took a place in an
// operator upgrade.
func (w *perNodeWorkload) admit(ctx context.Context, st *workloadState, plans []*nodePlan) (map[string]string, string, bool, error) {
	r, valkey := w.r, w.valkey
	switch {
	case len(plans) == 0:
		// Nothing runs yet: every node is made on this operator's template.
		ann := r.appliedAnnotations(valkey)
		if place := valkey.Annotations[upgradingAnnotation]; place != "" {
			// Its nodes are gone (deleted by hand, say) and come back on the
			// new template, still in the place it holds: given back, another
			// Valkey would take it while these are remade. settledAnnotations
			// gives it back once the cluster is healthy.
			ann[upgradingAnnotation] = place
		}
		return ann, "", false, nil
	case slices.ContainsFunc(plans, func(p *nodePlan) bool { return p.changes }):
		// Node 0's template, whichever nodes have a StatefulSet: the pending
		// upgrade's hash must not change because one is missing for a while.
		desired := retarget(valkey, plans[0].quiet, 0)
		ann, wait, err := r.admitTemplate(ctx, valkey, w.live(st), &desired)
		took := err == nil && ann[upgradingAnnotation] != "" && valkey.Annotations[upgradingAnnotation] == ""
		return ann, wait, took, err
	default:
		ann, err := r.settledAnnotations(ctx, valkey, w.live(st))
		return ann, "", false, err
	}
}

// updateNodes applies the planned StatefulSets. A new template is held on
// each node (when the rollout is gated), or kept off while an upgrade waits.
func (w *perNodeWorkload) updateNodes(ctx context.Context, plans []*nodePlan, wait string) error {
	r, valkey := w.r, w.valkey
	var names []string
	fields := map[string]bool{}
	for _, p := range plans {
		sts := p.desired
		switch {
		case !p.changes:
			sts.Spec.UpdateStrategy = liveStrategy(valkey, p.existing)
		case wait != "":
			sts.Spec.Template = *p.existing.Spec.Template.DeepCopy()
			sts.Spec.UpdateStrategy = liveStrategy(valkey, p.existing)
		case gatedRollout(valkey):
			sts.Spec.UpdateStrategy = holdAll(p.existing)
		default:
			sts.Spec.UpdateStrategy = partitioned(0)
		}
		if wait != "" {
			// The template stays as it is, and with it what it was made from:
			// plan put the spec's shape on, which the live template may not
			// have been made with.
			delete(sts.Annotations, resources.UserConfigShapeAnnotation)
			setUserConfigShape(sts, p.existing.Annotations[resources.UserConfigShapeAnnotation])
		}
		// Compared with the dry run's result, which has the API server's
		// defaults as existing does: sts has none, so it would always differ.
		after := p.stored.DeepCopy()
		if p.changes && wait != "" {
			after.Spec.Template = p.existing.Spec.Template
		}
		setStoredPartition(after, sts.Spec.UpdateStrategy)
		diff, err := changedFields(&p.existing.Spec, &after.Spec)
		if err != nil {
			return err
		}
		if len(diff) > 0 {
			sessionFrom(ctx).changed()
			names = append(names, sts.Name)
			for _, f := range diff {
				fields[f] = true
			}
		}
		if _, err := r.applyChild(ctx, valkey, sts); err != nil {
			return err
		}
	}
	if len(names) > 0 {
		// One event for every node: an event's message holds 1024
		// characters at most.
		msg := fmt.Sprintf("%d StatefulSets of %s/%s are updated (%s)", len(names), valkey.Namespace, valkey.Name,
			strings.Join(slices.Sorted(maps.Keys(fields)), ", "))
		if len(msg) > 1000 {
			// Cut on a character's boundary; the ")" closes the field list.
			msg = strings.ToValidUTF8(msg[:1000], "") + "...)"
		}
		r.Recorder.Eventf(valkey, nil, corev1.EventTypeNormal, "Updated", "Update", "%s", msg)
	}
	return nil
}

// setStoredPartition puts the partition of the update strategy updateNodes
// applies into a dry run's result, made with another one. The rest of the
// strategy is as the dry run stored it, with the API server's defaults.
func setStoredPartition(stored *appsv1.StatefulSet, s appsv1.StatefulSetUpdateStrategy) {
	if s.RollingUpdate == nil {
		return
	}
	if stored.Spec.UpdateStrategy.RollingUpdate == nil {
		stored.Spec.UpdateStrategy.RollingUpdate = &appsv1.RollingUpdateStatefulSetStrategy{}
	}
	stored.Spec.UpdateStrategy.RollingUpdate.Partition = s.RollingUpdate.Partition
}

// createNodes makes the StatefulSets of the nodes below want that have
// none, on the pod template updateNodes applied to the others (plans): the
// latest, the live one while an upgrade waits, or the live labels and
// annotations where only those change. A new node on a template of its own
// would change the workload's revision (see perNodeState), taken from the
// top node. Without other nodes it is the latest template. One
// below a held rollout's partition is made held too, so the rollout still
// hands its shard over before it releases the node: a pod the StatefulSet
// adopts (one orphaned when its StatefulSet went) is kept as it is, and a new
// one starts on the latest template, as the old one isn't at hand. Others are
// made released. It returns how many it made.
func (w *perNodeWorkload) createNodes(ctx context.Context, shared *appsv1.StatefulSet, held int, plans []*nodePlan, want int) (int, error) {
	r, valkey := w.r, w.valkey
	exists := map[int]bool{}
	for _, p := range plans {
		exists[p.idx] = true
	}
	created := 0
	for i := 0; i < want; i++ {
		if exists[i] {
			continue
		}
		sts := resources.NodeStatefulSet(valkey, shared, i)
		if len(plans) > 0 {
			// With what it was made from: while an upgrade waits, the new
			// shape would keep its config hash (keepLiveConfigHash) when the
			// new template is applied, though it may need a restart.
			top := plans[len(plans)-1].desired
			sts.Spec.Template = retarget(valkey, &top.Spec.Template, i)
			setUserConfigShape(sts, top.Annotations[resources.UserConfigShapeAnnotation])
		} else {
			setUserConfigShape(sts, resources.UserConfigShape(valkey))
		}
		sts.Spec.UpdateStrategy = partitioned(0)
		if i < held && gatedRollout(valkey) {
			sts.Spec.UpdateStrategy = partitioned(1)
		}
		if resources.HasModuleImage(valkey) {
			// Ask first whether the server keeps the module image volumes:
			// once the StatefulSet is there, its pod is on its way.
			stored := sts.DeepCopy()
			if err := controllerutil.SetControllerReference(valkey, stored, r.Scheme); err != nil {
				return created, err
			}
			if err := r.Create(ctx, stored, client.DryRunAll); err != nil {
				return created, fmt.Errorf("checking StatefulSet %s: %w", client.ObjectKeyFromObject(sts), err)
			}
			if err := r.checkModuleVolumes(valkey, &stored.Spec.Template.Spec); err != nil {
				return created, err
			}
		}
		sessionFrom(ctx).changed()
		if _, err := r.applyChild(ctx, valkey, sts); err != nil {
			return created, err
		}
		created++
	}
	return created, nil
}

// heldNodes is the partition of the rollout once updateNodes has applied the
// plans: how many nodes, from index 0, it holds. Read before them, st's
// misses a rollout this apply starts, which holds every node it changes
// (holdAll): a node made in the same apply would be made released, and a pod
// it adopts replaced without its shard being handed over.
func heldNodes(valkey *hyperv1.Valkey, st *workloadState, plans []*nodePlan, wait string) int {
	held := 0
	if st != nil {
		held = st.partition
	}
	if wait != "" || !gatedRollout(valkey) {
		return held
	}
	for _, p := range plans {
		if p.changes && ptr.Deref(p.existing.Spec.Replicas, 0) > 0 {
			held = max(held, p.idx+1)
		}
	}
	return held
}

// record puts what the pods are made from into the status, and the rollout
// into the tracker.
func (w *perNodeWorkload) record(ctx context.Context, shared *appsv1.StatefulSet, st *workloadState, plans []*nodePlan,
	ann map[string]string, wait string, created bool, want int) {
	if len(plans) > 0 || created {
		rec := shared.DeepCopy()
		if len(plans) > 0 && wait != "" {
			rec.Spec.Template = plans[0].existing.Spec.Template
		}
		rec.Annotations = ann
		recordWorkload(w.valkey, rec)
	}
	t := trackerFrom(ctx)
	if t == nil {
		return
	}
	t.upgrading = ann[upgradingAnnotation] != ""
	roll := int32(0)
	for _, p := range plans {
		// As podsToRoll: the pods there are, not the nodes still without one.
		if p.idx < want && st.nodes[p.idx].pod != nil && (p.changes && wait == "" || !st.nodes[p.idx].updated) {
			roll++
		}
	}
	t.rolloutPods = ptr.To(roll)
}

// plan works out node idx's StatefulSet, and whether its pod template
// changes in a way that restarts the pod.
func (w *perNodeWorkload) plan(ctx context.Context, shared, existing *appsv1.StatefulSet, idx int) (*nodePlan, error) {
	r, valkey := w.r, w.valkey
	sts := resources.NodeStatefulSet(valkey, shared, idx)
	if err := controllerutil.SetControllerReference(valkey, sts, r.Scheme); err != nil {
		return nil, err
	}
	// As for the shared StatefulSet (see keepImmutable): VALKEY_NODES stays
	// while the cluster is multi-node, and the selector can't change.
	preserveNodesEnv(existing.Spec.Template.Spec.Containers[0].Env, sts.Spec.Template.Spec.Containers[0].Env)
	sts.Spec.Selector = existing.Spec.Selector
	keepLiveConfigHash(valkey, existing, sts)
	setUserConfigShape(sts, resources.UserConfigShape(valkey))
	sts.Spec.UpdateStrategy = liveStrategy(valkey, existing)
	// As reconcileStatefulSet: what is already there, as far as restarting
	// the pod goes. Anything left that the dry run changes in the template
	// is a reason to, and then the whole new template is applied, with the
	// labels and annotations that wait for a rollout.
	quiet := sts.DeepCopy()
	quiet.Spec.Template = *quietTemplate(valkey, &existing.Spec.Template, &sts.Spec.Template)
	stored, err := r.dryRunApply(ctx, existing, quiet)
	if err != nil {
		return nil, err
	}
	if err := r.checkModuleVolumes(valkey, &stored.Spec.Template.Spec); err != nil {
		return nil, err
	}
	p := &nodePlan{idx: idx, existing: existing, desired: quiet, quiet: &quiet.Spec.Template, stored: stored,
		changes: !equality.Semantic.DeepEqual(stored.Spec.Template, existing.Spec.Template)}
	if p.changes {
		p.desired = sts
	}
	return p, nil
}

// applyClaims makes the data claims of nodes 0 to want-1 that don't exist,
// and keeps the Valkey's ownership of every node claim in line with
// whenDeleted (see ownClaim). An existing claim is otherwise left as it is.
func (w *perNodeWorkload) applyClaims(ctx context.Context, want int) error {
	r, valkey := w.r, w.valkey
	if valkey.Spec.EmptyDir != nil {
		return nil
	}
	owned := w.claimsOwned()
	record, err := volumePersistence(valkey)
	if err != nil {
		return err
	}
	for i := 0; i < want; i++ {
		pvc := resources.NodeClaim(valkey, i)
		live := &corev1.PersistentVolumeClaim{}
		err := r.Get(ctx, client.ObjectKeyFromObject(pvc), live)
		if err == nil && live.DeletionTimestamp != nil {
			// A scale down's, whose pod is still going. The node's new pod
			// can't start on it: it is made anew once it is gone.
			log.FromContext(ctx).Info("data claim is still being deleted", "claim", pvc.Name)
			continue
		}
		if err == nil {
			if err := w.labelClaim(ctx, live, pvc.Labels); err != nil {
				return err
			}
			continue
		}
		if !apierrors.IsNotFound(err) {
			return err
		}
		if owned {
			if err := controllerutil.SetControllerReference(valkey, pvc, r.Scheme); err != nil {
				return err
			}
		}
		// The mode its pod starts in, as recordPersistenceOnVolumes would
		// write it: without one, initPersistenceStatus would take a claim
		// made before any StatefulSet (one whose create failed) for data an
		// operator without the record wrote.
		if pvc.Annotations == nil {
			pvc.Annotations = map[string]string{}
		}
		pvc.Annotations[persistenceAnnotation] = record
		if err := r.Create(ctx, pvc); err != nil && !apierrors.IsAlreadyExists(err) {
			return fmt.Errorf("creating claim %s: %w", pvc.Name, err)
		}
		log.FromContext(ctx).Info("created data claim", "claim", pvc.Name)
	}
	// Those that exist: made with another whenDeleted than the spec has now,
	// by a restore, or kept by a scale-down, as the StatefulSet controller
	// does with the claims of its templates.
	claims := &corev1.PersistentVolumeClaimList{}
	if err := r.List(ctx, claims, client.InNamespace(valkey.Namespace),
		client.MatchingLabels(resources.SelectorLabels(valkey)), client.HasLabels{resources.NodeLabel}); err != nil {
		return fmt.Errorf("listing the data claims: %w", err)
	}
	for i := range claims.Items {
		if err := w.ownClaim(ctx, &claims.Items[i], owned); err != nil {
			return err
		}
	}
	return nil
}

// labelClaim puts the node's labels on a claim of its name that lacks them:
// one left by an earlier Valkey of this name (the shared model names its
// claims alike, and keeps them by default), or made by hand. The node mounts
// it all the same, and ownClaim and removeClaims find the claims by these
// labels: without them, whenDeleted and whenScaled Delete would never apply
// to it, and a scale down would leave its data for a later scale up.
func (w *perNodeWorkload) labelClaim(ctx context.Context, pvc *corev1.PersistentVolumeClaim, labels map[string]string) error {
	missing := false
	for k, v := range labels {
		if pvc.Labels[k] != v {
			missing = true
			break
		}
	}
	if !missing {
		return nil
	}
	patch := client.MergeFromWithOptions(pvc.DeepCopy(), client.MergeFromWithOptimisticLock{})
	pvc.Labels = resources.MergeLabels(pvc.Labels, labels)
	if err := w.r.Patch(ctx, pvc, patch); client.IgnoreNotFound(err) != nil {
		return fmt.Errorf("labelling claim %s: %w", pvc.Name, err)
	}
	log.FromContext(ctx).Info("labelled data claim", "claim", pvc.Name)
	return nil
}

// claimsOwned reports whether the Valkey is to own its claims, so that they
// go with it: with whenDeleted Delete.
func (w *perNodeWorkload) claimsOwned() bool {
	p := resources.RetentionPolicy(w.valkey)
	return p != nil && p.WhenDeleted == appsv1.DeletePersistentVolumeClaimRetentionPolicyType
}

// ownClaim makes the Valkey the controller of one of its node claims, or
// takes its reference off, as owned says. A claim that isn't one of the
// Valkey's nodes', or that something else controls, is left as it is.
func (w *perNodeWorkload) ownClaim(ctx context.Context, pvc *corev1.PersistentVolumeClaim, owned bool) error {
	r, valkey := w.r, w.valkey
	idx, err := strconv.Atoi(pvc.Labels[resources.NodeLabel])
	if err != nil || pvc.Name != resources.DataClaimName(valkey, idx) || pvc.DeletionTimestamp != nil {
		return nil
	}
	if owned == metav1.IsControlledBy(pvc, valkey) {
		return nil
	}
	patch := client.MergeFromWithOptions(pvc.DeepCopy(), client.MergeFromWithOptimisticLock{})
	if owned {
		if err := controllerutil.SetControllerReference(valkey, pvc, r.Scheme); err != nil {
			var taken *controllerutil.AlreadyOwnedError
			if errors.As(err, &taken) {
				log.FromContext(ctx).Info("data claim has another controller: not owning it", "claim", pvc.Name, "owner", taken.Owner.Name)
				return nil
			}
			return err
		}
	} else {
		pvc.OwnerReferences = slices.DeleteFunc(pvc.OwnerReferences, func(o metav1.OwnerReference) bool {
			return o.UID == valkey.UID
		})
	}
	if err := r.Patch(ctx, pvc, patch); client.IgnoreNotFound(err) != nil {
		return fmt.Errorf("updating the owner of claim %s: %w", pvc.Name, err)
	}
	log.FromContext(ctx).Info("updated data claim owner", "claim", pvc.Name, "ownedByValkey", owned)
	return nil
}

// removeNodes deletes the StatefulSets of nodes want and above, whose slots
// have been moved off, and with whenScaled Delete their claims.
func (w *perNodeWorkload) removeNodes(ctx context.Context, st *workloadState, want int) error {
	r, valkey := w.r, w.valkey
	for _, node := range st.nodes[min(want, len(st.nodes)):] {
		if node.set == nil {
			continue
		}
		if err := r.Delete(ctx, node.set, client.PropagationPolicy(metav1.DeletePropagationBackground)); client.IgnoreNotFound(err) != nil {
			return fmt.Errorf("removing node %d: %w", node.index, err)
		}
		sessionFrom(ctx).changed()
		r.Recorder.Eventf(valkey, nil, corev1.EventTypeNormal, "Removed", "ScaleDown", "%s",
			fmt.Sprintf("StatefulSet %s/%s is removed", valkey.Namespace, node.set.Name))
	}
	return w.removeClaims(ctx, want)
}

// removeClaims deletes, with whenScaled Delete, the claims of nodes want and
// above. It looks for them all, not only for those of the StatefulSets
// removeNodes deleted this time: a claim whose delete failed after its
// StatefulSet's would otherwise stay, and a later scale up would mount its
// old data. The pod of one still running keeps it until it is gone.
func (w *perNodeWorkload) removeClaims(ctx context.Context, want int) error {
	r, valkey := w.r, w.valkey
	if p := resources.RetentionPolicy(valkey); valkey.Spec.EmptyDir != nil || p == nil ||
		p.WhenScaled != appsv1.DeletePersistentVolumeClaimRetentionPolicyType {
		return nil
	}
	claims := &corev1.PersistentVolumeClaimList{}
	if err := r.List(ctx, claims, client.InNamespace(valkey.Namespace),
		client.MatchingLabels(resources.SelectorLabels(valkey)), client.HasLabels{resources.NodeLabel}); err != nil {
		return fmt.Errorf("listing the data claims: %w", err)
	}
	for i := range claims.Items {
		pvc := &claims.Items[i]
		idx, err := strconv.Atoi(pvc.Labels[resources.NodeLabel])
		if err != nil || idx < want || pvc.Name != resources.DataClaimName(valkey, idx) || pvc.DeletionTimestamp != nil {
			continue
		}
		if err := r.Delete(ctx, pvc, client.Preconditions{UID: &pvc.UID}); client.IgnoreNotFound(err) != nil {
			return fmt.Errorf("removing claim %s: %w", pvc.Name, err)
		}
		log.FromContext(ctx).Info("removed data claim", "claim", pvc.Name)
	}
	return nil
}

// checkClaims reports in StorageSynced whether the claims of nodes 0 to
// want-1 are what spec.storage asks for: the first that isn't, if any. They
// can differ, as one made after spec.storage changed is made as it says. A
// claim is never changed yet: a resize comes later
// (docs/design/per-node-workloads.md).
func (w *perNodeWorkload) checkClaims(ctx context.Context, want int) {
	r, valkey := w.r, w.valkey
	if valkey.Spec.EmptyDir != nil {
		return
	}
	var cur, def corev1.PersistentVolumeClaimSpec
	var name string
	found := false
	for i := 0; i < want; i++ {
		live := &corev1.PersistentVolumeClaim{}
		desired := resources.NodeClaim(valkey, i)
		if err := r.Get(ctx, client.ObjectKeyFromObject(desired), live); err != nil {
			continue
		}
		c, d := claimShape(&live.Spec), claimShape(&desired.Spec)
		if d.StorageClassName == nil {
			// The API server fills in the default class.
			d.StorageClassName = c.StorageClassName
		}
		if !found || !equality.Semantic.DeepEqual(c, d) {
			cur, def, name, found = c, d, live.Name, true
		}
		if !equality.Semantic.DeepEqual(c, d) {
			break
		}
	}
	if found {
		r.setStorageCondition(ctx, valkey, cur, def, storageTarget{
			matches: "spec.storage matches the nodes' data claims",
			reason:  "ClaimNotResized",
			differs: fmt.Sprintf("spec.storage differs from data claim %s, which is not resized yet; the existing storage is kept", name),
			event: fmt.Sprintf("spec.storage differs from data claim %s/%s; node claims are not resized yet, so the existing storage is kept (see operator logs for the diff)",
				valkey.Namespace, name),
		})
	}
}

// claimShape is the part of a claim's spec that spec.storage sets.
func claimShape(s *corev1.PersistentVolumeClaimSpec) corev1.PersistentVolumeClaimSpec {
	return corev1.PersistentVolumeClaimSpec{
		AccessModes:      s.AccessModes,
		StorageClassName: s.StorageClassName,
		Resources:        corev1.VolumeResourceRequirements{Requests: corev1.ResourceList{corev1.ResourceStorage: s.Resources.Requests[corev1.ResourceStorage]}},
		VolumeMode:       ptr.To(ptr.Deref(s.VolumeMode, corev1.PersistentVolumeFilesystem)),
	}
}

// setUpgradeAnnotations writes the upgrade annotations of ann onto the
// Valkey, and removes those it doesn't have. Nothing else of the Valkey is
// written.
func (r *ValkeyReconciler) setUpgradeAnnotations(ctx context.Context, valkey *hyperv1.Valkey, ann map[string]string) error {
	patch := map[string]any{}
	for _, k := range upgradeAnnotations {
		v, want := ann[k]
		was, has := valkey.Annotations[k]
		switch {
		case want && (!has || was != v):
			patch[k] = v
		case !want && has:
			patch[k] = nil
		}
	}
	if len(patch) == 0 {
		return nil
	}
	b, err := json.Marshal(map[string]any{"metadata": map[string]any{"annotations": patch}})
	if err != nil {
		return err
	}
	obj := &hyperv1.Valkey{ObjectMeta: metav1.ObjectMeta{Name: valkey.Name, Namespace: valkey.Namespace}}
	if err := r.Patch(ctx, obj, client.RawPatch(types.MergePatchType, b)); err != nil {
		return fmt.Errorf("recording the upgrade on the Valkey: %w", err)
	}
	// The status patch at the end of the reconcile is locked to the
	// resourceVersion it read: this write would make it conflict, and read
	// again, every time. Where nothing else changed the spec or the status
	// since, it is locked to this write's instead, as patchStatus's retry
	// would.
	if t := trackerFrom(ctx); t != nil && obj.Generation == t.base.Generation &&
		equality.Semantic.DeepEqual(obj.Status, t.base.Status) {
		t.base.ResourceVersion = obj.ResourceVersion
		t.base.Annotations = maps.Clone(obj.Annotations)
		valkey.ResourceVersion = obj.ResourceVersion
	}
	if valkey.Annotations == nil {
		valkey.Annotations = map[string]string{}
	}
	for k, v := range patch {
		if v == nil {
			delete(valkey.Annotations, k)
		} else {
			valkey.Annotations[k] = v.(string)
		}
	}
	return nil
}
