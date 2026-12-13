package controller

import (
	"context"
	"fmt"
	"slices"
	"strconv"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"

	hyperv1 "hyperspike.io/valkey-operator/api/v1"
	"hyperspike.io/valkey-operator/internal/cluster"
	"hyperspike.io/valkey-operator/internal/resources"
)

// A Valkey's nodes run on a workload. Today that is one StatefulSet for all
// of them (sharedWorkload). One StatefulSet per node is to be the second
// model (docs/design/per-node-workloads.md, #437). The code that rolls,
// repairs, scales and hibernates the nodes reads and changes them through
// this interface, so that it doesn't depend on which model runs them.
//
// What a rollout needs from either model: which pods run the latest pod
// template, and a way to let one more node take it. The latest template is
// always applied to the workload, held back from the nodes the operator
// hasn't released yet (the shared StatefulSet holds it with its
// RollingUpdate partition), and a pod that is replaced while held comes back
// on the template it had.
type workload interface {
	// apply writes the workload objects for the spec. With holdReplicas a
	// shrink of the node count waits: the slots of the nodes it removes
	// have not been moved yet.
	apply(ctx context.Context, holdReplicas bool) error
	// load reads the workload and its pods as they are now: nil if it
	// doesn't exist yet.
	load(ctx context.Context) (*workloadState, error)
	// release lets node idx take the latest pod template: it is replaced
	// next. The shared model releases nodes from the top only, so this
	// releases every node above idx too.
	release(ctx context.Context, st *workloadState, idx int) error
	// hibernate stops every pod and keeps the volumes. A workload that
	// holds a place in an operator upgrade gives it back.
	hibernate(ctx context.Context, st *workloadState) error
}

// workloadState is what load read.
type workloadState struct {
	// size is how many nodes the workload is to run.
	size int32
	// scale is how many pods it asks for: size, or 0 while hibernating.
	scale int32
	// running is how many pods it has, and ready how many of those are
	// Ready.
	running, ready int32
	// settling is true until the controller that makes the pods has seen
	// the latest spec: what it reports may be from the one before.
	settling bool
	// revision names the latest pod template; "" until the controller
	// has seen one.
	revision string
	// upToDate is true when every node is released and runs the latest
	// template, as far as the controller tells.
	upToDate bool
	// rolling is true while pods still have to move to the latest
	// template, whoever paces it.
	rolling bool
	// partition is how many nodes, from index 0, are still held: node
	// partition-1 is the one a rollout releases next. 0 when none is.
	partition int
	// stopped: no pod runs, and none is to (hibernation).
	stopped bool
	// replacing: some pods are on another template than the latest, a
	// scale aside.
	replacing bool
	// nodes are the nodes by index, size of them.
	nodes []workloadNode
	// removing are the nodes at or above size that still have a pod: a
	// shrink is removing them.
	removing []workloadNode
	// template is the latest pod template.
	template *corev1.PodTemplateSpec

	// sts is the shared StatefulSet. Only sharedWorkload reads it.
	sts *appsv1.StatefulSet
}

// workloadNode is one node of a workload.
type workloadNode struct {
	index int
	// pod is nil while the node has none.
	pod *corev1.Pod
	// updated: the pod runs the latest template.
	updated bool
	// current: the pod runs the template the rollout started from.
	current bool
	// released: a pod made for the node now gets the latest template.
	released bool
	// set is the node's own StatefulSet in the PerNode model.
	set *appsv1.StatefulSet
}

// held reports whether a rollout holds nodes back.
func (st *workloadState) held() bool {
	return st.partition > 0
}

// pods is how many of the nodes have a pod.
func (st *workloadState) pods() int {
	n := 0
	for _, node := range st.nodes {
		if node.pod != nil {
			n++
		}
	}
	return n
}

// updatedPods returns the names of the pods that run the latest template.
func (st *workloadState) updatedPods() map[string]bool {
	out := map[string]bool{}
	if st.revision == "" {
		return out
	}
	for _, node := range slices.Concat(st.nodes, st.removing) {
		if node.pod != nil && node.updated {
			out[node.pod.Name] = true
		}
	}
	return out
}

// nodeIndex is the index of a pod's node: its node label (PerNode), else the
// ordinal its name ends in.
func nodeIndex(pod *corev1.Pod) (int, error) {
	if v, ok := pod.Labels[resources.NodeLabel]; ok {
		return strconv.Atoi(v)
	}
	return cluster.PodIndex(pod.Name)
}

// rollout is how far the workload's own rollout is.
func (st *workloadState) rollout() rolloutState {
	return rolloutState{held: st.held(), rolling: st.rolling, ready: st.ready, size: st.size}
}

// workload returns the workload that runs the Valkey's nodes.
func (r *ValkeyReconciler) workload(valkey *hyperv1.Valkey) workload {
	if resources.PerNode(valkey) {
		return &perNodeWorkload{r: r, valkey: valkey}
	}
	return &sharedWorkload{r: r, valkey: valkey}
}

// loadWorkload reads the Valkey's workload: nil if it doesn't exist yet.
func (r *ValkeyReconciler) loadWorkload(ctx context.Context, valkey *hyperv1.Valkey) (*workloadState, error) {
	return r.workload(valkey).load(ctx)
}

// sharedWorkload runs every node of a Valkey in one StatefulSet, named after
// the Valkey; node i is its pod i.
type sharedWorkload struct {
	r      *ValkeyReconciler
	valkey *hyperv1.Valkey
}

func (w *sharedWorkload) apply(ctx context.Context, holdReplicas bool) error {
	return w.r.reconcileStatefulSet(ctx, w.valkey, holdReplicas)
}

func (w *sharedWorkload) load(ctx context.Context) (*workloadState, error) {
	sts := &appsv1.StatefulSet{}
	if err := w.r.Get(ctx, client.ObjectKeyFromObject(w.valkey), sts); apierrors.IsNotFound(err) {
		return nil, nil
	} else if err != nil {
		return nil, err
	}
	if err := foreignStatefulSet(sts, w.valkey); err != nil {
		return nil, err
	}
	pods := &corev1.PodList{}
	if err := w.r.List(ctx, pods, client.InNamespace(w.valkey.Namespace), client.MatchingLabels(resources.SelectorLabels(w.valkey))); err != nil {
		return nil, err
	}
	return sharedState(sts, pods.Items), nil
}

// foreignStatefulSet returns an error for a StatefulSet named as the
// Valkey's shared one that another object controls: node i of a PerNode
// Valkey <name> is StatefulSet <name>-i, which a shared Valkey named
// <name>-i would otherwise take for its own, and roll, scale or hibernate.
// One without a controller is adopted, as before.
func foreignStatefulSet(sts *appsv1.StatefulSet, valkey *hyperv1.Valkey) error {
	if owner := metav1.GetControllerOf(sts); owner != nil && !metav1.IsControlledBy(sts, valkey) {
		return fmt.Errorf("StatefulSet %s/%s is controlled by %s %s, not by this Valkey", sts.Namespace, sts.Name, owner.Kind, owner.Name)
	}
	return nil
}

func (w *sharedWorkload) release(ctx context.Context, st *workloadState, idx int) error {
	return w.r.setPartition(ctx, st.sts, int32(max(idx, 0))) // #nosec G115 -- at most the replica count
}

func (w *sharedWorkload) hibernate(ctx context.Context, st *workloadState) error {
	sts := st.sts
	_, placed := sts.Annotations[upgradingAnnotation]
	if ptr.Deref(sts.Spec.Replicas, 1) == 0 && !placed {
		return nil
	}
	patch := client.MergeFrom(sts.DeepCopy())
	if n := ptr.Deref(sts.Spec.Replicas, 1); n > 0 {
		// Woken with fewer nodes, it starts at this size first, so that the
		// removed nodes' slots move before they go (see isShrinking).
		if sts.Annotations == nil {
			sts.Annotations = map[string]string{}
		}
		sts.Annotations[hibernatedReplicasAnnotation] = strconv.Itoa(int(n))
	}
	// Valkey saves its dataset on SIGTERM; the pods get their whole grace
	// period to do it. All of them stop at once: there is no redundancy to
	// keep.
	sts.Spec.Replicas = ptr.To(int32(0))
	// Its place in an operator upgrade goes too: with no pods it is done,
	// and on waking its pods start on the template it has. Holding on to
	// it, it would come back to a place that another may have taken
	// meanwhile.
	delete(sts.Annotations, upgradingAnnotation)
	return w.r.Patch(ctx, sts, patch)
}

// sharedState is the state of a shared StatefulSet with the given pods (the
// Valkey's, by its selector labels). Without pods, only what the
// StatefulSet tells is filled in.
func sharedState(sts *appsv1.StatefulSet, pods []corev1.Pod) *workloadState {
	size := ptr.Deref(sts.Spec.Replicas, 1)
	st := &workloadState{
		size:      size,
		running:   sts.Status.Replicas,
		ready:     sts.Status.ReadyReplicas,
		settling:  sts.Status.ObservedGeneration < sts.Generation,
		revision:  sts.Status.UpdateRevision,
		upToDate:  sts.Status.UpdateRevision != "" && sts.Status.UpdateRevision == sts.Status.CurrentRevision,
		rolling:   statefulSetRolling(sts),
		scale:     size,
		stopped:   size == 0 && sts.Status.Replicas == 0,
		replacing: sts.Status.UpdateRevision != sts.Status.CurrentRevision,
		template:  &sts.Spec.Template,
		sts:       sts,
	}
	if ru := sts.Spec.UpdateStrategy.RollingUpdate; ru != nil {
		st.partition = int(min(ptr.Deref(ru.Partition, 0), size))
	}
	st.nodes = make([]workloadNode, size)
	for i := range st.nodes {
		st.nodes[i] = workloadNode{index: i, released: i >= st.partition}
	}
	for i := range pods {
		pod := &pods[i]
		idx, err := cluster.PodIndex(pod.Name)
		if err != nil {
			continue
		}
		rev := podRevision(pod)
		node := workloadNode{index: idx, pod: pod, updated: rev == st.revision,
			current: rev == sts.Status.CurrentRevision, released: idx >= st.partition}
		if idx < int(size) {
			st.nodes[idx] = node
		} else {
			st.removing = append(st.removing, node)
		}
	}
	return st
}
