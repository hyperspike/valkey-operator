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
	"fmt"
	"maps"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/intstr"
	"k8s.io/utils/ptr"

	hyperv1 "hyperspike.io/valkey-operator/api/v1"
)

// appProtocolTCP marks the Valkey ports as plain TCP, and appProtocolHTTP
// the exporter's as HTTP, for service meshes, which otherwise guess a port's
// protocol from its name or by sniffing the first bytes. The Valkey ports'
// names already start with tcp-; the exporter's doesn't name one. "redis" is
// not used: Istio would put a command-aware proxy in front of the port,
// which refuses the cluster admin commands.
const (
	appProtocolTCP  = "tcp"
	appProtocolHTTP = "http"
)

// ClientService is the Service clients connect to. With sentinel it reaches
// HAProxy, which sends each connection on to the primary; with the
// operator's failover, the server the operator labelled the primary.
func ClientService(valkey *hyperv1.Valkey) *corev1.Service {
	selector := SelectorLabels(valkey)
	switch {
	case Sentinel(valkey):
		selector = ComponentSelector(valkey, ValkeyHAProxy)
	case OperatorFailover(valkey):
		selector = PrimarySelector(valkey)
	}
	return &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{
			Name:      valkey.Name,
			Namespace: valkey.Namespace,
			Labels:    Labels(valkey),
		},
		Spec: corev1.ServiceSpec{
			Type: corev1.ServiceTypeClusterIP,
			Ports: []corev1.ServicePort{
				{
					Name:        PortName,
					Port:        ValkeyPort,
					TargetPort:  intstr.FromString(PortName),
					Protocol:    corev1.ProtocolTCP,
					AppProtocol: ptr.To(appProtocolTCP),
					NodePort:    0,
				},
			},
			Selector: selector,
		},
	}
}

// HeadlessService gives every pod its DNS name.
func HeadlessService(valkey *hyperv1.Valkey) *corev1.Service {
	return &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{
			Name:      valkey.Name + "-headless",
			Namespace: valkey.Namespace,
			Labels:    Labels(valkey),
		},
		Spec: corev1.ServiceSpec{
			Type:                     corev1.ServiceTypeClusterIP,
			ClusterIP:                "None",
			PublishNotReadyAddresses: true,
			Ports: []corev1.ServicePort{
				{
					Name:        PortName,
					Port:        ValkeyPort,
					TargetPort:  intstr.FromString(PortName),
					Protocol:    corev1.ProtocolTCP,
					AppProtocol: ptr.To(appProtocolTCP),
				},
				{
					Name:        BusPortName,
					Port:        16379,
					TargetPort:  intstr.FromString(BusPortName),
					Protocol:    corev1.ProtocolTCP,
					AppProtocol: ptr.To(appProtocolTCP),
				},
			},
			Selector: SelectorLabels(valkey),
		},
	}
}

// MetricsService is the headless Service Prometheus scrapes the pods through.
func MetricsService(valkey *hyperv1.Valkey) *corev1.Service {
	l := Labels(valkey)
	l["app.kubernetes.io/component"] = Metrics

	svc := &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{
			Name:      valkey.Name + "-metrics",
			Namespace: valkey.Namespace,
			Labels:    l,
		},
		Spec: corev1.ServiceSpec{
			Type:      corev1.ServiceTypeClusterIP,
			ClusterIP: "None",
			// Omit the publishNotReadyAddresses field as this is metrics!
			Ports: []corev1.ServicePort{
				{
					Name:        metricsPortName,
					Port:        metricsPort,
					TargetPort:  intstr.FromString(metricsPortName),
					Protocol:    corev1.ProtocolTCP,
					AppProtocol: ptr.To(appProtocolHTTP),
				},
			},
			Selector: SelectorLabels(valkey),
		},
	}
	return svc
}

// ExternalService exposes node i's pod outside the cluster.
func ExternalService(valkey *hyperv1.Valkey, i int) *corev1.Service {
	podSelector := SelectorLabels(valkey)
	if PerNode(valkey) {
		podSelector = NodeSelectorLabels(valkey, i)
	} else {
		podSelector["apps.kubernetes.io/pod-index"] = fmt.Sprintf("%d", i)
	}
	svcLabels := Labels(valkey)
	svcLabels["app.kubernetes.io/component"] = "valkey-external"
	svc := &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{
			Name:      fmt.Sprintf("%s-external-%d", valkey.Name, i),
			Namespace: valkey.Namespace,
			Labels:    svcLabels,
		},
		Spec: corev1.ServiceSpec{
			Type: corev1.ServiceType(valkey.Spec.ExternalAccess.Type),
			Ports: []corev1.ServicePort{
				{
					Name:        PortName,
					Port:        ValkeyPort,
					TargetPort:  intstr.FromString(PortName),
					Protocol:    corev1.ProtocolTCP,
					AppProtocol: ptr.To(appProtocolTCP),
				},
				{
					Name:        BusPortName,
					Port:        16379,
					TargetPort:  intstr.FromString(BusPortName),
					Protocol:    corev1.ProtocolTCP,
					AppProtocol: ptr.To(appProtocolTCP),
				},
			},
			Selector: podSelector,
		},
	}
	if valkey.Spec.ExternalAccess.LoadBalancer != nil && len(valkey.Spec.ExternalAccess.LoadBalancer.Annotations) > 0 {
		svc.Annotations = maps.Clone(valkey.Spec.ExternalAccess.LoadBalancer.Annotations)
	}
	return svc
}

// ProxyService is the LoadBalancer Service in front of the Envoy proxy.
func ProxyService(valkey *hyperv1.Valkey) *corev1.Service {
	proxyLabels := Labels(valkey)
	proxyLabels["app.kubernetes.io/component"] = ValkeyProxy
	svc := &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{
			Name:      valkey.Name + "-proxy",
			Namespace: valkey.Namespace,
			Labels:    proxyLabels,
		},
		Spec: corev1.ServiceSpec{
			Type: corev1.ServiceTypeLoadBalancer,
			Ports: []corev1.ServicePort{
				{
					Name:        PortName,
					Port:        ValkeyPort,
					TargetPort:  intstr.FromString(PortName),
					Protocol:    corev1.ProtocolTCP,
					AppProtocol: ptr.To(appProtocolTCP),
				},
			},
			Selector: ComponentSelector(valkey, ValkeyProxy),
		},
	}
	if valkey.Spec.ExternalAccess.Proxy != nil && valkey.Spec.ExternalAccess.Proxy.Annotations != nil && len(valkey.Spec.ExternalAccess.Proxy.Annotations) > 0 {
		svc.Annotations = maps.Clone(valkey.Spec.ExternalAccess.Proxy.Annotations)
	}
	return svc
}
