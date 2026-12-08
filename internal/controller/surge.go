package controller

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/intstr"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	"sigs.k8s.io/controller-runtime/pkg/log"

	hyperv1 "hyperspike.io/valkey-operator/api/v1"
)

// A cluster without replicas has nothing to fail over to: rolling a pod
// takes its shard down until the pod is back (and on emptyDir loses it). A
// surge rollout gives every primary a temporary copy first:
//
//  1. A separate <name>-surge StatefulSet runs the new pod template on
//     emptyDir, one pod per main pod. Its pods carry their own component
//     label, so nothing that selects the cluster's pods (and relies on their
//     ordinals) sees them.
//  2. Each surge pod is met and made a replica of the main pod with its
//     ordinal, and fully synced.
//  3. Each shard is failed over gracefully to its surge pod.
//  4. The main pods are rolled one at a time; each comes back as a replica of
//     its surge pod and resyncs.
//  5. Each shard fails back to its main pod.
//  6. The surge StatefulSet is deleted. Once its pods are gone the normal
//     reconcile forgets their node IDs, as for any removed pod.
//
// A cluster with replicas fails over to them directly, but rolling a pod
// still leaves its shard one copy short. With spec.rollout.surge set, it
// gets one surge pod per shard instead, an extra replica of the shard's
// primary (planReplicaSurge):
//
//  1. The <name>-surge StatefulSet runs one emptyDir pod per shard.
//  2. Surge pod j is met and made a replica of the primary of shard j (the
//     shards ordered by their first slot), and fully synced.
//  3. The main pods are rolled exactly as without surge pods (stepRollout):
//     one at a time, a primary handed over to a synced main replica first.
//     Surge pods are never handed a shard, so they are never failed back.
//     A main pod that comes back empty (emptyDir) is made a replica of the
//     shard with the fewest main replicas.
//  4. The surge StatefulSet is deleted. If an unplanned failover promoted a
//     surge pod, its shard is failed back to a main replica first.
//
// Every step is derived from the cluster's state (planSurge,
// planReplicaSurge), so an operator restart resumes where it left off. While
// surge pods exist the rest of the cluster reconcile is held: it would forget
// the surge nodes it doesn't know.

// ValkeySurge is the component label of the temporary surge pods.
const ValkeySurge = "valkey-surge"

func surgeName(valkey *hyperv1.Valkey) string {
	return valkey.Name + "-surge"
}

// surgeEligible reports whether a rollout of this Valkey uses surge pods: by
// default without replicas, and with them only when spec.rollout.surge is
// set.
func surgeEligible(valkey *hyperv1.Valkey) bool {
	if valkey.Spec.Standalone {
		return false
	}
	if valkey.Spec.Global != nil {
		// Surge pods would announce hostnames under the main headless
		// Service, which doesn't serve them.
		return false
	}
	if valkey.Spec.ExternalAccess != nil && valkey.Spec.ExternalAccess.Enabled {
		// External clients are redirected to the addresses nodes announce;
		// they can't reach temporary pods.
		return false
	}
	if r := valkey.Spec.Rollout; r != nil && r.Surge != nil {
		return *r.Surge
	}
	return replicaCount(valkey) == 0
}

// surgePodCount is how many surge pods a rollout starts: one per main pod
// without replicas (each takes its pod's shard over), one per shard with
// them (each is an extra replica).
func surgePodCount(valkey *hyperv1.Valkey, main *appsv1.StatefulSet) int32 {
	if replicaCount(valkey) > 0 {
		return shardCount(valkey)
	}
	if main.Spec.Replicas != nil {
		return *main.Spec.Replicas
	}
	return 0
}

// surgeInProgress reports whether a surge rollout is under way: the surge
// StatefulSet or any of its pods still exist.
func (r *ValkeyReconciler) surgeInProgress(ctx context.Context, valkey *hyperv1.Valkey) (bool, error) {
	sts := &appsv1.StatefulSet{}
	err := r.Get(ctx, types.NamespacedName{Namespace: valkey.Namespace, Name: surgeName(valkey)}, sts)
	if err == nil {
		return true, nil
	}
	if !apierrors.IsNotFound(err) {
		return false, err
	}
	pods := &corev1.PodList{}
	if err := r.List(ctx, pods, client.InNamespace(valkey.Namespace),
		client.MatchingLabels(componentSelector(valkey, ValkeySurge))); err != nil {
		return false, err
	}
	return len(pods.Items) > 0, nil
}

// startSurge creates the surge Service and StatefulSet from the main
// StatefulSet's (new) pod template.
func (r *ValkeyReconciler) startSurge(ctx context.Context, valkey *hyperv1.Valkey, main *appsv1.StatefulSet) error {
	svc := surgeService(valkey)
	if err := controllerutil.SetControllerReference(valkey, svc, r.Scheme); err != nil {
		return err
	}
	if err := r.Create(ctx, svc); err != nil && !apierrors.IsAlreadyExists(err) {
		return err
	}
	sts := surgeStatefulSet(valkey, main, surgePodCount(valkey, main))
	if err := controllerutil.SetControllerReference(valkey, sts, r.Scheme); err != nil {
		return err
	}
	if err := r.Create(ctx, sts); err != nil && !apierrors.IsAlreadyExists(err) {
		return err
	}
	why := "so every shard can fail over during the rollout"
	if replicaCount(valkey) > 0 {
		why = "so no shard is a copy short during the rollout"
	}
	r.Recorder.Eventf(valkey, nil, corev1.EventTypeNormal, "Surge", "Rollout", "%s",
		fmt.Sprintf("Starting %d temporary pods (%s) %s", *sts.Spec.Replicas, sts.Name, why))
	return nil
}

// surgeService is the headless Service the surge pods' DNS names live under.
func surgeService(valkey *hyperv1.Valkey) *corev1.Service {
	return &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{
			Name:      surgeName(valkey) + "-headless",
			Namespace: valkey.Namespace,
			Labels:    mergeLabels(labels(valkey), componentSelector(valkey, ValkeySurge)),
		},
		Spec: corev1.ServiceSpec{
			Type:                     corev1.ServiceTypeClusterIP,
			ClusterIP:                corev1.ClusterIPNone,
			PublishNotReadyAddresses: true,
			Ports: []corev1.ServicePort{
				{Name: valkeyPortName, Port: ValkeyPort, TargetPort: intstr.FromString(valkeyPortName)},
				{Name: valkeyBusPortName, Port: 16379, TargetPort: intstr.FromString(valkeyBusPortName)},
			},
			Selector: componentSelector(valkey, ValkeySurge),
		},
	}
}

// surgeStatefulSet builds the surge StatefulSet of `replicas` pods: the main
// pod template with the surge component label, data on an emptyDir and its
// hostname under the surge Service. It is never updated: OnDelete keeps its
// pods (which may hold every primary) from being rolled by a later template
// change.
func surgeStatefulSet(valkey *hyperv1.Valkey, main *appsv1.StatefulSet, replicas int32) *appsv1.StatefulSet {
	tmpl := main.Spec.Template.DeepCopy()
	sel := componentSelector(valkey, ValkeySurge)
	tmpl.Labels = mergeLabels(tmpl.Labels, sel)
	delete(tmpl.Labels, appsv1.ControllerRevisionHashLabelKey)

	vols := make([]corev1.Volume, 0, len(tmpl.Spec.Volumes)+1)
	for _, v := range tmpl.Spec.Volumes {
		if v.Name != dataVolumeName {
			vols = append(vols, v)
		}
	}
	tmpl.Spec.Volumes = append(vols, corev1.Volume{
		Name:         dataVolumeName,
		VolumeSource: corev1.VolumeSource{EmptyDir: &corev1.EmptyDirVolumeSource{}},
	})
	if len(tmpl.Spec.Containers) > 0 {
		c := &tmpl.Spec.Containers[0]
		for i, arg := range c.Command {
			c.Command[i] = strings.Replace(arg, "."+valkey.Name+"-headless.", "."+surgeName(valkey)+"-headless.", 1)
		}
	}
	return &appsv1.StatefulSet{
		ObjectMeta: metav1.ObjectMeta{
			Name:      surgeName(valkey),
			Namespace: valkey.Namespace,
			Labels:    mergeLabels(labels(valkey), sel),
		},
		Spec: appsv1.StatefulSetSpec{
			Replicas:            &replicas,
			Selector:            &metav1.LabelSelector{MatchLabels: sel},
			ServiceName:         surgeName(valkey) + "-headless",
			PodManagementPolicy: appsv1.ParallelPodManagement,
			UpdateStrategy:      appsv1.StatefulSetUpdateStrategy{Type: appsv1.OnDeleteStatefulSetStrategyType},
			Template:            *tmpl,
		},
	}
}

type surgeAction int

const (
	surgeWait surgeAction = iota
	// surgeMeet: node meets peer.
	surgeMeet
	// surgeReplicate: node replicates peer.
	surgeReplicate
	// surgeFailover: node, a synced replica, takes over from its primary.
	surgeFailover
	// surgeForget: every node that knows id forgets it.
	surgeForget
	// surgeLower: lower the main StatefulSet's partition by one (with
	// replicas: replace the next pod as a rollout without surge pods does).
	surgeLower
	// surgeDelete: delete the surge StatefulSet and Service.
	surgeDelete
)

type surgeStep struct {
	action surgeAction
	node   *valkeyNode
	peer   *valkeyNode
	id     string
	reason string
}

func waitFor(format string, args ...any) surgeStep {
	return surgeStep{action: surgeWait, reason: fmt.Sprintf(format, args...)}
}

// planSurge returns the next step of a surge rollout. main and surge are
// indexed by ordinal (nil for a missing pod); main pod j is paired with surge
// pod j. updated says which main pods run the new template, and partition is
// the main StatefulSet's.
func planSurge(main, surge []*valkeyNode, updated map[string]bool, partition int) surgeStep { // nolint:gocyclo
	n := len(surge)
	if len(main) < n {
		n = len(main)
	}
	ownsSlots := func(v *valkeyNode) bool { return v.isPrimary() && len(v.slots) > 0 }
	for j := 0; j < n; j++ {
		if main[j] == nil || !main[j].connected {
			return waitFor("main pod %d is not reachable", j)
		}
	}
	allUpdated := partition == 0
	for j := 0; j < n; j++ {
		if !updated[main[j].name] {
			allUpdated = false
		}
	}
	allMainOwn := true
	for j := 0; j < n; j++ {
		if !ownsSlots(main[j]) {
			allMainOwn = false
		}
	}
	if allUpdated && allMainOwn {
		// Rolled and failed back: the surge pods hold no slots.
		return surgeStep{action: surgeDelete}
	}

	for j := 0; j < n; j++ {
		if surge[j] == nil || !surge[j].connected {
			return waitFor("surge pod %d is not reachable", j)
		}
	}
	// Every main pod knows its partner; gossip spreads it to the rest.
	for j := 0; j < n; j++ {
		m, s := main[j], surge[j]
		if !m.knownIDs[s.id] && !m.knownIPs[s.ip] {
			return surgeStep{action: surgeMeet, node: m, peer: s}
		}
		if !s.knownIDs[m.id] && !s.knownIPs[m.ip] {
			return surgeStep{action: surgeMeet, node: s, peer: m}
		}
	}
	// Forget the IDs no current pod has: a main pod that came back empty on
	// emptyDir has a new ID, and its old one would linger as a failed node.
	live := map[string]bool{}
	for j := 0; j < len(main); j++ {
		if main[j] != nil {
			live[main[j].id] = true
		}
	}
	for j := 0; j < len(surge); j++ {
		if surge[j] != nil {
			live[surge[j].id] = true
		}
	}
	for j := 0; j < n; j++ {
		for _, v := range []*valkeyNode{main[j], surge[j]} {
			for id := range v.knownIDs {
				if !live[id] && id != v.primary {
					return surgeStep{action: surgeForget, id: id}
				}
			}
		}
	}

	// Attach: a surge pod replicates its main pod while that one owns slots,
	// and a main pod replicates its surge pod once that one does.
	for j := 0; j < n; j++ {
		m, s := main[j], surge[j]
		switch {
		case ownsSlots(m) && s.primary != m.id:
			return surgeStep{action: surgeReplicate, node: s, peer: m}
		case ownsSlots(s) && m.primary != s.id:
			return surgeStep{action: surgeReplicate, node: m, peer: s}
		case !ownsSlots(m) && !ownsSlots(s):
			return waitFor("neither %s nor %s owns slots", m.name, s.name)
		}
	}
	for j := 0; j < n; j++ {
		for _, v := range []*valkeyNode{main[j], surge[j]} {
			if !v.isPrimary() && !v.synced {
				return waitFor("%s is still syncing", v.name)
			}
		}
	}

	if !allUpdated {
		// Hand every shard to its surge pod, one at a time.
		for j := 0; j < n; j++ {
			if ownsSlots(main[j]) {
				return surgeStep{action: surgeFailover, node: surge[j]}
			}
		}
		// Every main pod is a synced replica: roll the next one.
		for j := partition; j < n; j++ {
			if !updated[main[j].name] {
				return waitFor("%s has not been updated yet", main[j].name)
			}
		}
		if partition > 0 {
			return surgeStep{action: surgeLower}
		}
		return waitFor("waiting for the StatefulSet to update its pods")
	}
	// Fail back, one shard at a time.
	for j := 0; j < n; j++ {
		if ownsSlots(surge[j]) {
			return surgeStep{action: surgeFailover, node: main[j]}
		}
	}
	return waitFor("waiting for the shards to fail back")
}

// reconcileSurge runs one step of a surge rollout.
func (r *ValkeyReconciler) reconcileSurge(ctx context.Context, valkey *hyperv1.Valkey) (ctrl.Result, error) {
	logger := log.FromContext(ctx)
	requeue := ctrl.Result{RequeueAfter: 3 * time.Second}

	sts := &appsv1.StatefulSet{}
	if err := r.Get(ctx, types.NamespacedName{Namespace: valkey.Namespace, Name: valkey.Name}, sts); err != nil {
		return ctrl.Result{}, err
	}
	surgeSts := &appsv1.StatefulSet{}
	err := r.Get(ctx, types.NamespacedName{Namespace: valkey.Namespace, Name: surgeName(valkey)}, surgeSts)
	if apierrors.IsNotFound(err) {
		// Deleted; its pods are still stopping.
		logger.Info("waiting for the surge pods to stop")
		return requeue, nil
	}
	if err != nil {
		return ctrl.Result{}, err
	}

	mainNodes, closeMain, err := r.getClusterNodes(ctx, valkey, selectorLabels(valkey))
	defer closeMain()
	if err != nil {
		return ctrl.Result{}, err
	}
	surgeNodes, closeSurge, err := r.getClusterNodes(ctx, valkey, componentSelector(valkey, ValkeySurge))
	defer closeSurge()
	if err != nil {
		return ctrl.Result{}, err
	}
	byOrdinal := func(nodes map[string]*valkeyNode, count int32) []*valkeyNode {
		out := make([]*valkeyNode, count)
		for _, n := range nodes {
			if n.index < int(count) {
				out[n.index] = n
			}
		}
		return out
	}
	mainCount, surgeCount := int32(0), int32(0)
	if sts.Spec.Replicas != nil {
		mainCount = *sts.Spec.Replicas
	}
	if surgeSts.Spec.Replicas != nil {
		surgeCount = *surgeSts.Spec.Replicas
	}
	updated, err := r.updatedPods(ctx, valkey, sts)
	if err != nil {
		return ctrl.Result{}, err
	}
	partition := int32(0)
	if ru := sts.Spec.UpdateStrategy.RollingUpdate; ru != nil && ru.Partition != nil {
		partition = min(*ru.Partition, mainCount)
	}
	if sts.Status.ObservedGeneration < sts.Generation {
		return requeue, nil
	}

	// The surge StatefulSet's size says which kind of surge this is: one pod
	// per main pod, or one per shard of a cluster with replicas.
	withReplicas := surgeCount < mainCount
	var step surgeStep
	if withReplicas {
		step = planReplicaSurge(byOrdinal(mainNodes, mainCount), byOrdinal(surgeNodes, surgeCount), updated, int(partition))
	} else {
		step = planSurge(byOrdinal(mainNodes, mainCount), byOrdinal(surgeNodes, surgeCount), updated, int(partition))
	}
	all := make([]*valkeyNode, 0, len(mainNodes)+len(surgeNodes))
	for _, n := range mainNodes {
		all = append(all, n)
	}
	for _, n := range surgeNodes {
		all = append(all, n)
	}
	if withReplicas && step.action == surgeLower {
		return r.stepReplicaSurge(ctx, valkey, sts, partition)
	}
	return r.runSurgeStep(ctx, valkey, step, all, sts, surgeSts, partition)
}

// stepReplicaSurge replaces the next main pod of a surge rollout with
// replicas, through the same gate and handover as a rollout without surge
// pods.
func (r *ValkeyReconciler) stepReplicaSurge(ctx context.Context, valkey *hyperv1.Valkey, sts *appsv1.StatefulSet, partition int32) (ctrl.Result, error) {
	logger := log.FromContext(ctx)
	requeue := ctrl.Result{RequeueAfter: 3 * time.Second}
	reason, err := r.rolloutBlocked(ctx, valkey, sts, partition)
	if err == nil && reason == "" {
		reason, err = r.stepRollout(ctx, valkey, sts, partition)
	}
	if err != nil {
		return ctrl.Result{}, err
	}
	if reason != "" {
		logger.Info("surge rollout waiting", "partition", partition, "reason", reason)
	}
	return requeue, nil
}

// runSurgeStep carries out one planned step and says when to come back.
func (r *ValkeyReconciler) runSurgeStep(ctx context.Context, valkey *hyperv1.Valkey, step surgeStep, all []*valkeyNode,
	sts, surgeSts *appsv1.StatefulSet, partition int32) (ctrl.Result, error) {
	logger := log.FromContext(ctx)
	requeue := ctrl.Result{RequeueAfter: 3 * time.Second}
	switch step.action {
	case surgeWait:
		logger.Info("surge rollout waiting", "reason", step.reason)
	case surgeMeet:
		if err := step.node.client.Do(ctx, step.node.client.B().ClusterMeet().Ip(step.peer.ip).
			Port(int64(step.peer.port)).Build()).Error(); err != nil {
			return ctrl.Result{}, fmt.Errorf("%s meeting %s: %w", step.node.name, step.peer.name, err)
		}
		logger.Info("surge: met", "node", step.node.name, "peer", step.peer.name)
	case surgeReplicate:
		if err := step.node.client.Do(ctx, step.node.client.B().ClusterReplicate().NodeId(step.peer.id).Build()).Error(); err != nil {
			// The peer may not have gossiped to the node yet.
			logger.Info("surge: replicate not accepted yet", "node", step.node.name, "primary", step.peer.name, "error", err.Error())
			return requeue, nil
		}
		r.Recorder.Eventf(valkey, nil, corev1.EventTypeNormal, "Surge", "Rollout", "%s",
			fmt.Sprintf("Configured %s as a replica of %s", step.node.name, step.peer.name))
	case surgeFailover:
		if started, ok := r.failovers.get(valkey, step.node.name); ok && time.Since(started) < failoverTimeout {
			logger.Info("surge: waiting for failover", "node", step.node.name)
			return requeue, nil
		} else if ok {
			r.Recorder.Eventf(valkey, nil, corev1.EventTypeWarning, "FailoverTimeout", "Rollout", "%s",
				fmt.Sprintf("Planned failover to %s did not complete within %s; retrying", step.node.name, failoverTimeout))
		}
		if err := step.node.client.Do(ctx, step.node.client.B().ClusterFailover().Build()).Error(); err != nil {
			return ctrl.Result{}, fmt.Errorf("failing over to %s: %w", step.node.name, err)
		}
		r.failovers.set(valkey, step.node.name)
		r.Recorder.Eventf(valkey, nil, corev1.EventTypeNormal, "Failover", "Rollout", "%s",
			fmt.Sprintf("Failing over to %s", step.node.name))
	case surgeForget:
		for _, n := range all {
			if !n.connected || !n.knownIDs[step.id] || n.primary == step.id || n.id == step.id {
				continue
			}
			if err := n.client.Do(ctx, n.client.B().ClusterForget().NodeId(step.id).Build()).Error(); err != nil {
				logger.Info("cluster forget failed", "node", n.name, "forget", step.id, "error", err.Error())
			}
		}
		logger.Info("surge: forgot removed node", "id", step.id)
	case surgeLower:
		next := partition - 1
		if err := r.setPartition(ctx, sts, next); err != nil {
			return ctrl.Result{}, err
		}
		r.Recorder.Eventf(valkey, nil, corev1.EventTypeNormal, "Rolling", "Rollout", "%s",
			fmt.Sprintf("Replacing pod %s-%d; its shard is served by its surge pod", valkey.Name, next))
	case surgeDelete:
		r.failovers.clear(valkey)
		if err := r.Delete(ctx, surgeSts); client.IgnoreNotFound(err) != nil {
			return ctrl.Result{}, err
		}
		if err := r.Delete(ctx, surgeService(valkey)); client.IgnoreNotFound(err) != nil {
			return ctrl.Result{}, err
		}
		r.Recorder.Eventf(valkey, nil, corev1.EventTypeNormal, "Surge", "Rollout", "%s",
			fmt.Sprintf("Rollout complete; removing the temporary pods (%s)", surgeSts.Name))
	}
	return requeue, nil
}

// planReplicaSurge returns the next step of a surge rollout of a cluster with
// replicas. main and surge are indexed by ordinal (nil for a missing pod);
// surge pod j is an extra replica of shard j, the shards ordered by their
// first slot. updated says which main pods run the new template, and
// partition is the main StatefulSet's.
func planReplicaSurge(main, surge []*valkeyNode, updated map[string]bool, partition int) surgeStep { // nolint:gocyclo
	ownsSlots := func(v *valkeyNode) bool { return v.isPrimary() && len(v.slots) > 0 }
	for j, m := range main {
		if m == nil || !m.connected {
			return waitFor("main pod %d is not reachable", j)
		}
	}
	allUpdated := partition == 0
	for _, m := range main {
		if !updated[m.name] {
			allUpdated = false
		}
	}
	for j, s := range surge {
		if s == nil || !s.connected {
			return waitFor("surge pod %d is not reachable", j)
		}
	}
	all := make([]*valkeyNode, 0, len(main)+len(surge))
	all = append(all, main...)
	all = append(all, surge...)

	// Every node and the first primary know each other; gossip spreads the
	// rest.
	var anchor *valkeyNode
	for _, v := range all {
		if ownsSlots(v) {
			anchor = v
			break
		}
	}
	if anchor == nil {
		return waitFor("no node owns slots")
	}
	knows := func(a, b *valkeyNode) bool { return a.knownIDs[b.id] || a.knownIPs[b.ip] }
	for _, v := range all {
		if v == anchor {
			continue
		}
		if !knows(anchor, v) {
			return surgeStep{action: surgeMeet, node: anchor, peer: v}
		}
		if !knows(v, anchor) {
			return surgeStep{action: surgeMeet, node: v, peer: anchor}
		}
	}
	// Forget the IDs no current pod has: a main pod that came back empty on
	// emptyDir has a new ID, and its old one would linger as a failed node.
	live := map[string]bool{}
	for _, v := range all {
		live[v.id] = true
	}
	for _, v := range all {
		for id := range v.knownIDs {
			if !live[id] && id != v.primary {
				return surgeStep{action: surgeForget, id: id}
			}
		}
	}

	primaries := make([]*valkeyNode, 0)
	for _, v := range all {
		if ownsSlots(v) {
			primaries = append(primaries, v)
		}
	}
	if len(primaries) != len(surge) {
		return waitFor("%d primaries, want %d", len(primaries), len(surge))
	}
	sort.Slice(primaries, func(a, b int) bool { return firstSlot(primaries[a]) < firstSlot(primaries[b]) })

	// A main pod that came back empty joins the shard with the fewest main
	// replicas.
	for _, m := range main {
		if !m.isPrimary() || ownsSlots(m) {
			continue
		}
		var to *valkeyNode
		least := 0
		for _, p := range primaries {
			n := 0
			for _, o := range main {
				if o.primary == p.id {
					n++
				}
			}
			if to == nil || n < least {
				to, least = p, n
			}
		}
		return surgeStep{action: surgeReplicate, node: m, peer: to}
	}
	// A surge pod an unplanned failover promoted hands its shard back to a
	// main replica; surgeDelete never removes a primary.
	for _, s := range surge {
		if !ownsSlots(s) {
			continue
		}
		if to := failoverCandidate(s, main, updated); to != nil {
			return surgeStep{action: surgeFailover, node: to}
		}
		return waitFor("%s owns slots and has no synced main replica to fail back to", s.name)
	}
	if !allUpdated {
		for j, s := range surge {
			if s.primary != primaries[j].id {
				return surgeStep{action: surgeReplicate, node: s, peer: primaries[j]}
			}
		}
	}
	// Once every main pod is rolled, the surge pods are about to go: only
	// the main replicas must hold a full copy, so a surge replica stuck
	// re-syncing (or with its link down) does not hold up surgeDelete.
	syncing := all
	if allUpdated {
		syncing = main
	}
	for _, v := range syncing {
		if !v.isPrimary() && !v.synced {
			return waitFor("%s is still syncing", v.name)
		}
	}
	if allUpdated {
		// Rolled, and every shard is served and fully copied by main pods.
		return surgeStep{action: surgeDelete}
	}
	return surgeStep{action: surgeLower}
}

// firstSlot is the lowest slot a node owns.
func firstSlot(v *valkeyNode) int {
	first := clusterSlots
	for _, r := range v.slots {
		first = min(first, r.start)
	}
	return first
}
