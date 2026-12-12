package resources

import (
	"fmt"
	"strconv"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/utils/ptr"

	hyperv1 "hyperspike.io/valkey-operator/api/v1"
)

// In the PerNode workload model (docs/design/per-node-workloads.md) each
// node of a Valkey runs in a StatefulSet of its own, with one replica: node i
// of Valkey cache is StatefulSet cache-i, its pod cache-i-0, and its data
// claim valkey-data-cache-i. That is the claim the shared StatefulSet's
// claim template makes for its pod cache-i, so the two models name a node's
// data alike. The operator creates the claims itself, and the StatefulSets
// mount them as plain volumes.

// NodeLabel is the label with a node's index, on its StatefulSet, pod and
// claim in the PerNode model.
const NodeLabel = "hyperspike.io/node"

// PerNode reports whether the Valkey runs each node in a StatefulSet of its
// own.
func PerNode(valkey *hyperv1.Valkey) bool {
	return valkey.Spec.WorkloadModel == hyperv1.WorkloadPerNode
}

// NodeName is the name of node i's StatefulSet in the PerNode model.
func NodeName(valkey *hyperv1.Valkey, i int) string {
	return fmt.Sprintf("%s-%d", valkey.Name, i)
}

// PodName is the name of node i's pod.
func PodName(valkey *hyperv1.Valkey, i int) string {
	if PerNode(valkey) {
		return NodeName(valkey, i) + "-0"
	}
	return fmt.Sprintf("%s-%d", valkey.Name, i)
}

// DataClaimName is the name of node i's data claim, in either model.
func DataClaimName(valkey *hyperv1.Valkey, i int) string {
	return DataVolumeName + "-" + NodeName(valkey, i)
}

// NodeSelectorLabels select node i's pod in the PerNode model.
func NodeSelectorLabels(valkey *hyperv1.Valkey, i int) map[string]string {
	l := SelectorLabels(valkey)
	l[NodeLabel] = strconv.Itoa(i)
	return l
}

// NodeStatefulSet is node i's StatefulSet in the PerNode model, made from
// the StatefulSet that would run every node: one replica, its own name and
// selector, and its data claim mounted as a volume.
func NodeStatefulSet(valkey *hyperv1.Valkey, shared *appsv1.StatefulSet, i int) *appsv1.StatefulSet {
	sts := shared.DeepCopy()
	node := map[string]string{NodeLabel: strconv.Itoa(i)}
	sts.Name = NodeName(valkey, i)
	sts.Labels = MergeLabels(sts.Labels, node)
	sts.Spec.Replicas = ptr.To(int32(1))
	sts.Spec.Selector = &metav1.LabelSelector{MatchLabels: NodeSelectorLabels(valkey, i)}
	sts.Spec.Template.Labels = MergeLabels(sts.Spec.Template.Labels, node)
	// The operator makes and deletes the claim (see NodeClaim).
	sts.Spec.VolumeClaimTemplates = nil
	sts.Spec.PersistentVolumeClaimRetentionPolicy = nil
	if valkey.Spec.EmptyDir == nil {
		sts.Spec.Template.Spec.Volumes = append(sts.Spec.Template.Spec.Volumes, corev1.Volume{
			Name: DataVolumeName,
			VolumeSource: corev1.VolumeSource{PersistentVolumeClaim: &corev1.PersistentVolumeClaimVolumeSource{
				ClaimName: DataClaimName(valkey, i),
			}},
		})
	}
	return sts
}

// NodeClaim is node i's data claim in the PerNode model, as spec.storage
// asks for it.
func NodeClaim(valkey *hyperv1.Valkey, i int) *corev1.PersistentVolumeClaim {
	c := DataClaim(valkey)
	c.Name = DataClaimName(valkey, i)
	c.Namespace = valkey.Namespace
	c.Labels = MergeLabels(c.Labels, map[string]string{NodeLabel: strconv.Itoa(i)})
	return &c
}
