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

package resources

import (
	"strings"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/intstr"
	"k8s.io/utils/ptr"

	hyperv1 "hyperspike.io/valkey-operator/api/v1"
)

// ValkeySurge is the component label of the temporary surge pods.
const ValkeySurge = "valkey-surge"

// SurgeName is the StatefulSet of a surge rollout's temporary pods.
func SurgeName(valkey *hyperv1.Valkey) string {
	return valkey.Name + "-surge"
}

// SurgeService is the headless Service the surge pods' DNS names live under.
func SurgeService(valkey *hyperv1.Valkey) *corev1.Service {
	return &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{
			Name:      SurgeName(valkey) + "-headless",
			Namespace: valkey.Namespace,
			Labels:    MergeLabels(Labels(valkey), ComponentSelector(valkey, ValkeySurge)),
		},
		Spec: corev1.ServiceSpec{
			Type:                     corev1.ServiceTypeClusterIP,
			ClusterIP:                corev1.ClusterIPNone,
			PublishNotReadyAddresses: true,
			Ports: []corev1.ServicePort{
				{Name: PortName, Port: ValkeyPort, TargetPort: intstr.FromString(PortName), AppProtocol: ptr.To(appProtocolTCP)},
				{Name: BusPortName, Port: 16379, TargetPort: intstr.FromString(BusPortName), AppProtocol: ptr.To(appProtocolTCP)},
			},
			Selector: ComponentSelector(valkey, ValkeySurge),
		},
	}
}

// SurgeStatefulSet builds the surge StatefulSet of `replicas` pods: the main
// pod template with the surge component label, data on an emptyDir and its
// hostname under the surge Service. It is never updated: OnDelete keeps its
// pods (which may hold every primary) from being rolled by a later template
// change.
func SurgeStatefulSet(valkey *hyperv1.Valkey, main *corev1.PodTemplateSpec, replicas int32) *appsv1.StatefulSet {
	tmpl := main.DeepCopy()
	sel := ComponentSelector(valkey, ValkeySurge)
	tmpl.Labels = MergeLabels(tmpl.Labels, sel)
	delete(tmpl.Labels, appsv1.ControllerRevisionHashLabelKey)
	// A PerNode template is node 0's: the surge pods are no node of it.
	delete(tmpl.Labels, NodeLabel)

	vols := make([]corev1.Volume, 0, len(tmpl.Spec.Volumes)+1)
	for _, v := range tmpl.Spec.Volumes {
		if v.Name != DataVolumeName {
			vols = append(vols, v)
		}
	}
	tmpl.Spec.Volumes = append(vols, corev1.Volume{
		Name:         DataVolumeName,
		VolumeSource: corev1.VolumeSource{EmptyDir: &corev1.EmptyDirVolumeSource{}},
	})
	if len(tmpl.Spec.Containers) > 0 {
		c := &tmpl.Spec.Containers[0]
		for i, arg := range c.Command {
			c.Command[i] = strings.Replace(arg, "."+valkey.Name+"-headless.", "."+SurgeName(valkey)+"-headless.", 1)
		}
	}
	return &appsv1.StatefulSet{
		ObjectMeta: metav1.ObjectMeta{
			Name:      SurgeName(valkey),
			Namespace: valkey.Namespace,
			Labels:    MergeLabels(Labels(valkey), sel),
		},
		Spec: appsv1.StatefulSetSpec{
			Replicas:            &replicas,
			Selector:            &metav1.LabelSelector{MatchLabels: sel},
			ServiceName:         SurgeName(valkey) + "-headless",
			PodManagementPolicy: appsv1.ParallelPodManagement,
			UpdateStrategy:      appsv1.StatefulSetUpdateStrategy{Type: appsv1.OnDeleteStatefulSetStrategyType},
			Template:            *tmpl,
		},
	}
}
