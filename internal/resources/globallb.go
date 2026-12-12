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

package resources

import (
	"fmt"
	"maps"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/intstr"
	"k8s.io/utils/ptr"

	hyperv1 "hyperspike.io/valkey-operator/api/v1"
)

// GlobalLBComponent labels the per-pod Services of network LoadBalancer.
const GlobalLBComponent = "valkey-global-lb"

// GlobalLBServiceName is the LoadBalancer Service of pod i.
func GlobalLBServiceName(valkey *hyperv1.Valkey, i int) string {
	return fmt.Sprintf("%s-global-%d", valkey.Name, i)
}

// GlobalLBService is the LoadBalancer Service of pod i of a member on network
// LoadBalancer. It publishes the pod before it is ready: a node is only Ready
// once the cluster is, which it can't be before the other members reach it.
func GlobalLBService(valkey *hyperv1.Valkey, i int, annotations map[string]string) *corev1.Service {
	return &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{
			Name:        GlobalLBServiceName(valkey, i),
			Namespace:   valkey.Namespace,
			Labels:      MergeLabels(Labels(valkey), ComponentSelector(valkey, GlobalLBComponent)),
			Annotations: maps.Clone(annotations),
		},
		Spec: corev1.ServiceSpec{
			Type:                     corev1.ServiceTypeLoadBalancer,
			PublishNotReadyAddresses: true,
			Selector:                 map[string]string{"statefulset.kubernetes.io/pod-name": fmt.Sprintf("%s-%d", valkey.Name, i)},
			Ports: []corev1.ServicePort{
				{Name: PortName, Port: ValkeyPort, TargetPort: intstr.FromString(PortName), Protocol: corev1.ProtocolTCP, AppProtocol: ptr.To(appProtocolTCP)},
				{Name: BusPortName, Port: ValkeyPort + 10000, TargetPort: intstr.FromString(BusPortName), Protocol: corev1.ProtocolTCP, AppProtocol: ptr.To(appProtocolTCP)},
			},
		},
	}
}

// GlobalLBAddresses lists each pod's LoadBalancer IP, by pod name, for the
// pods to read when they start.
func GlobalLBAddresses(valkey *hyperv1.Valkey, ips map[string]string) *corev1.ConfigMap {
	return &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{
			Name:      GlobalLBConfigMapName(valkey),
			Namespace: valkey.Namespace,
			Labels:    MergeLabels(Labels(valkey), ComponentSelector(valkey, GlobalLBComponent)),
		},
		Data: maps.Clone(ips),
	}
}
