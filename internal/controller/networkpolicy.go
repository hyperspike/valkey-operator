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

package controller

import (
	"context"
	"fmt"
	"sort"
	"strconv"
	"strings"

	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/util/intstr"
	"sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	"sigs.k8s.io/controller-runtime/pkg/log"

	hyperv1 "hyperspike.io/valkey-operator/api/v1"
	"hyperspike.io/valkey-operator/internal/resources"
)

// +kubebuilder:rbac:groups=networking.k8s.io,resources=networkpolicies,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=projectcalico.org,resources=networkpolicies,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=cilium.io,resources=ciliumnetworkpolicies,verbs=get;list;watch;create;update;patch;delete

const (
	valkeyBusPort = 16379
	metricsPort   = 9121
	// hbonePort is where Istio's ambient mode delivers all traffic between
	// pods in the mesh.
	hbonePort = 15008

	componentLabel = "app.kubernetes.io/component"

	// namespaceNameLabel is the label the API server puts on every namespace.
	namespaceNameLabel = "kubernetes.io/metadata.name"
	// Cilium's labels for an endpoint's namespace, the labels of that
	// namespace, and the ClusterMesh cluster it runs in.
	ciliumNamespaceLabel       = "io.kubernetes.pod.namespace"
	ciliumNamespaceLabelPrefix = "io.cilium.k8s.namespace.labels."
	ciliumClusterLabel         = "io.cilium.k8s.policy.cluster"
)

var (
	calicoPolicyGVK = schema.GroupVersionKind{Group: "projectcalico.org", Version: "v3", Kind: "NetworkPolicy"}
	ciliumPolicyGVK = schema.GroupVersionKind{Group: "cilium.io", Version: "v2", Kind: "CiliumNetworkPolicy"}
)

// networkPolicyType is the policy type the spec asks for, or "" when the
// policy is off.
func networkPolicyType(valkey *hyperv1.Valkey) hyperv1.NetworkPolicyType {
	np := valkey.Spec.NetworkPolicy
	if np == nil || !np.Enabled {
		return ""
	}
	if np.Type == "" {
		return hyperv1.NetworkPolicyKubernetes
	}
	return np.Type
}

// policyRules is what the policy lets in, independent of how a CNI spells it.
type policyRules struct {
	namespace string
	// operatorNamespace is let in on the client port; empty when unknown.
	operatorNamespace string
	// open lets any source reach the client and bus ports: the traffic comes
	// through LoadBalancers or from pods in other clusters.
	open bool
	// multiCluster lets the Valkey's pods and the operator in other
	// ClusterMesh clusters in (Cilium only; the other types use open).
	multiCluster bool
	clients      []networkingv1.NetworkPolicyPeer
	// metrics is nil when the exporter port stays closed.
	metrics []networkingv1.NetworkPolicyPeer
	// hbone opens hbonePort to every source the policy lets in.
	hbone bool
	// sentinel adds the Sentinels' port, and HAProxy's port for the
	// replicas Service, which a Service reaches the pod on.
	sentinel bool
}

// peerPorts are the ports the Valkey's own pods reach each other on.
func (r policyRules) peerPorts() []int32 {
	if r.sentinel {
		return r.ports(resources.ValkeyPort, valkeyBusPort, resources.SentinelPort)
	}
	return r.ports(resources.ValkeyPort, valkeyBusPort)
}

// operatorPorts are the ports the operator reaches the pods on.
func (r policyRules) operatorPorts() []int32 {
	if r.sentinel {
		return r.ports(resources.ValkeyPort, resources.SentinelPort)
	}
	return r.ports(resources.ValkeyPort)
}

// clientPorts are the ports clients reach the pods on: with sentinel,
// HAProxy's (for the Valkey's Service and the replicas Service) and the
// Sentinels'.
func (r policyRules) clientPorts() []int32 {
	if r.sentinel {
		return r.ports(resources.ValkeyPort, resources.HAProxyReplicaPort, resources.SentinelPort)
	}
	return r.ports(resources.ValkeyPort)
}

// ports are the ports a rule opens: the given ones, and hbonePort with
// hbone, as the traffic a mesh tunnels to them comes in on it.
func (r policyRules) ports(ports ...int32) []int32 {
	if r.hbone {
		return append(ports, hbonePort)
	}
	return ports
}

func desiredPolicyRules(valkey *hyperv1.Valkey, global *globalContext, operatorNamespace string) policyRules {
	np := valkey.Spec.NetworkPolicy
	rules := policyRules{
		namespace:         valkey.Namespace,
		operatorNamespace: operatorNamespace,
		clients:           np.Clients,
		hbone:             np.ServiceMesh == hyperv1.ServiceMeshIstioAmbient,
		sentinel:          resources.Sentinel(valkey),
	}
	if len(rules.clients) == 0 {
		// Every pod in the Valkey's namespace.
		rules.clients = []networkingv1.NetworkPolicyPeer{{PodSelector: &metav1.LabelSelector{}}}
	}
	if valkey.Spec.Prometheus || valkey.Spec.ServiceMonitor {
		rules.metrics = np.Metrics
		if len(rules.metrics) == 0 {
			// Every pod in the cluster.
			rules.metrics = []networkingv1.NetworkPolicyPeer{{NamespaceSelector: &metav1.LabelSelector{}}}
		}
	}
	externalLB := valkey.Spec.ExternalAccess != nil && valkey.Spec.ExternalAccess.Enabled &&
		valkey.Spec.ExternalAccess.Type == resources.LoadBalancer
	switch {
	case externalLB || global.loadBalancer():
		rules.open = true
	case global != nil && networkPolicyType(valkey) == hyperv1.NetworkPolicyCilium:
		rules.multiCluster = true
	case global != nil:
		rules.open = true
	}
	return rules
}

// policyPodSelector selects the pods the policy protects: the StatefulSet's
// and the surge StatefulSet's, and with sentinel the Sentinels and HAProxy.
// The external access proxy's pods are left alone: their clients come
// through a LoadBalancer, from anywhere.
func policyPodSelector(valkey *hyperv1.Valkey) metav1.LabelSelector {
	components := []string{resources.Valkey, resources.ValkeySurge}
	if resources.Sentinel(valkey) {
		components = append(components, resources.ValkeySentinel, resources.ValkeyHAProxy)
	}
	return metav1.LabelSelector{
		MatchLabels: instanceLabels(valkey),
		MatchExpressions: []metav1.LabelSelectorRequirement{{
			Key:      componentLabel,
			Operator: metav1.LabelSelectorOpIn,
			Values:   components,
		}},
	}
}

// instanceLabels match every pod of the Valkey: nodes, surge nodes and the
// proxy.
func instanceLabels(valkey *hyperv1.Valkey) map[string]string {
	return map[string]string{
		resources.LabelName:          resources.Valkey,
		"app.kubernetes.io/instance": valkey.Name,
	}
}

func tcpPorts(ports ...int32) []networkingv1.NetworkPolicyPort {
	out := make([]networkingv1.NetworkPolicyPort, 0, len(ports))
	for _, p := range ports {
		proto := corev1.ProtocolTCP
		port := intstr.FromInt32(p)
		out = append(out, networkingv1.NetworkPolicyPort{Protocol: &proto, Port: &port})
	}
	return out
}

// kubernetesPolicySpec renders the rules as a networking.k8s.io/v1 policy.
func kubernetesPolicySpec(valkey *hyperv1.Valkey, rules policyRules) networkingv1.NetworkPolicySpec {
	ingress := []networkingv1.NetworkPolicyIngressRule{{
		From:  []networkingv1.NetworkPolicyPeer{{PodSelector: &metav1.LabelSelector{MatchLabels: instanceLabels(valkey)}}},
		Ports: tcpPorts(rules.peerPorts()...),
	}}
	if rules.operatorNamespace != "" {
		ingress = append(ingress, networkingv1.NetworkPolicyIngressRule{
			From: []networkingv1.NetworkPolicyPeer{{NamespaceSelector: &metav1.LabelSelector{
				MatchLabels: map[string]string{namespaceNameLabel: rules.operatorNamespace},
			}}},
			Ports: tcpPorts(rules.operatorPorts()...),
		})
	}
	ingress = append(ingress, networkingv1.NetworkPolicyIngressRule{From: rules.clients, Ports: tcpPorts(rules.clientPorts()...)})
	if rules.metrics != nil {
		ingress = append(ingress, networkingv1.NetworkPolicyIngressRule{From: rules.metrics, Ports: tcpPorts(rules.ports(metricsPort)...)})
	}
	if rules.open {
		// No from: any source.
		ingress = append(ingress, networkingv1.NetworkPolicyIngressRule{Ports: tcpPorts(rules.ports(resources.ValkeyPort, valkeyBusPort)...)})
	}
	return networkingv1.NetworkPolicySpec{
		PodSelector: policyPodSelector(valkey),
		PolicyTypes: []networkingv1.PolicyType{networkingv1.PolicyTypeIngress},
		Ingress:     ingress,
	}
}

// Calico's projectcalico.org/v3 NetworkPolicy, the fields the operator sets.
type calicoPolicySpec struct {
	Selector string       `json:"selector"`
	Types    []string     `json:"types"`
	Ingress  []calicoRule `json:"ingress"`
}

type calicoRule struct {
	Action      string            `json:"action"`
	Protocol    string            `json:"protocol"`
	Source      *calicoEntityRule `json:"source,omitempty"`
	Destination calicoEntityRule  `json:"destination"`
}

type calicoEntityRule struct {
	Nets              []string `json:"nets,omitempty"`
	NotNets           []string `json:"notNets,omitempty"`
	Selector          string   `json:"selector,omitempty"`
	NamespaceSelector string   `json:"namespaceSelector,omitempty"`
	Ports             []int64  `json:"ports,omitempty"`
}

// calicoSelector turns a label selector into Calico's selector syntax. An
// empty selector selects everything.
func calicoSelector(sel *metav1.LabelSelector) string {
	if sel == nil {
		return ""
	}
	var terms []string
	for _, k := range sortedKeys(sel.MatchLabels) {
		terms = append(terms, fmt.Sprintf("%s == '%s'", k, sel.MatchLabels[k]))
	}
	for _, req := range sel.MatchExpressions {
		values := make([]string, 0, len(req.Values))
		for _, v := range req.Values {
			values = append(values, "'"+v+"'")
		}
		set := "{" + strings.Join(values, ", ") + "}"
		switch req.Operator {
		case metav1.LabelSelectorOpIn:
			terms = append(terms, fmt.Sprintf("%s in %s", req.Key, set))
		case metav1.LabelSelectorOpNotIn:
			terms = append(terms, fmt.Sprintf("%s not in %s", req.Key, set))
		case metav1.LabelSelectorOpExists:
			terms = append(terms, fmt.Sprintf("has(%s)", req.Key))
		case metav1.LabelSelectorOpDoesNotExist:
			terms = append(terms, fmt.Sprintf("!has(%s)", req.Key))
		}
	}
	if len(terms) == 0 {
		return "all()"
	}
	return strings.Join(terms, " && ")
}

// calicoSource turns a NetworkPolicyPeer into a Calico source. A pod
// selector without a namespace selector stays in the policy's namespace,
// as with a Kubernetes policy.
func calicoSource(peer networkingv1.NetworkPolicyPeer) *calicoEntityRule {
	if peer.IPBlock != nil {
		return &calicoEntityRule{Nets: []string{peer.IPBlock.CIDR}, NotNets: peer.IPBlock.Except}
	}
	src := &calicoEntityRule{
		Selector:          calicoSelector(peer.PodSelector),
		NamespaceSelector: calicoSelector(peer.NamespaceSelector),
	}
	if src.Selector == "" && src.NamespaceSelector == "" {
		src.Selector = "all()"
	}
	return src
}

func calicoPolicySpecFor(valkey *hyperv1.Valkey, rules policyRules) calicoPolicySpec {
	// The ports come with hbonePort already, when it is open.
	rulePorts := func(src *calicoEntityRule, ports []int32) calicoRule {
		dst := calicoEntityRule{}
		for _, p := range ports {
			dst.Ports = append(dst.Ports, int64(p))
		}
		return calicoRule{Action: "Allow", Protocol: "TCP", Source: src, Destination: dst}
	}
	rule := func(src *calicoEntityRule, ports ...int32) calicoRule {
		return rulePorts(src, rules.ports(ports...))
	}
	ingress := []calicoRule{rulePorts(&calicoEntityRule{
		Selector: calicoSelector(&metav1.LabelSelector{MatchLabels: instanceLabels(valkey)}),
	}, rules.peerPorts())}
	if rules.operatorNamespace != "" {
		ingress = append(ingress, rulePorts(&calicoEntityRule{
			NamespaceSelector: fmt.Sprintf("projectcalico.org/name == '%s'", rules.operatorNamespace),
		}, rules.operatorPorts()))
	}
	for _, peer := range rules.clients {
		ingress = append(ingress, rulePorts(calicoSource(peer), rules.clientPorts()))
	}
	for _, peer := range rules.metrics {
		ingress = append(ingress, rule(calicoSource(peer), metricsPort))
	}
	if rules.open {
		ingress = append(ingress, rule(nil, resources.ValkeyPort, valkeyBusPort))
	}
	sel := policyPodSelector(valkey)
	return calicoPolicySpec{
		Selector: calicoSelector(&sel),
		Types:    []string{"Ingress"},
		Ingress:  ingress,
	}
}

// Cilium's cilium.io/v2 CiliumNetworkPolicy, the fields the operator sets.
type ciliumPolicySpec struct {
	EndpointSelector metav1.LabelSelector `json:"endpointSelector"`
	Ingress          []ciliumRule         `json:"ingress"`
}

type ciliumRule struct {
	FromEndpoints []metav1.LabelSelector `json:"fromEndpoints,omitempty"`
	FromCIDRSet   []ciliumCIDRRule       `json:"fromCIDRSet,omitempty"`
	FromEntities  []string               `json:"fromEntities,omitempty"`
	ToPorts       []ciliumPortRule       `json:"toPorts"`
}

type ciliumCIDRRule struct {
	CIDR   string   `json:"cidr"`
	Except []string `json:"except,omitempty"`
}

type ciliumPortRule struct {
	Ports []ciliumPort `json:"ports"`
}

type ciliumPort struct {
	Port     string `json:"port"`
	Protocol string `json:"protocol"`
}

func ciliumPorts(ports ...int32) []ciliumPortRule {
	out := ciliumPortRule{}
	for _, p := range ports {
		out.Ports = append(out.Ports, ciliumPort{Port: strconv.Itoa(int(p)), Protocol: "TCP"})
	}
	return []ciliumPortRule{out}
}

// ciliumEndpoint turns a NetworkPolicyPeer's selectors into one Cilium
// endpoint selector. Without a namespace selector Cilium keeps it to the
// policy's namespace, as a Kubernetes policy does; a namespace selector
// becomes selectors on the namespace's labels.
func ciliumEndpoint(peer networkingv1.NetworkPolicyPeer) metav1.LabelSelector {
	sel := metav1.LabelSelector{}
	if peer.PodSelector != nil {
		sel = *peer.PodSelector.DeepCopy()
	}
	if ns := peer.NamespaceSelector; ns != nil {
		if len(ns.MatchLabels) > 0 && sel.MatchLabels == nil {
			sel.MatchLabels = map[string]string{}
		}
		for k, v := range ns.MatchLabels {
			sel.MatchLabels[ciliumNamespaceLabelPrefix+k] = v
		}
		for _, req := range ns.MatchExpressions {
			req := *req.DeepCopy()
			req.Key = ciliumNamespaceLabelPrefix + req.Key
			sel.MatchExpressions = append(sel.MatchExpressions, req)
		}
		// Any namespace: without a namespace label the selector would be
		// kept to the policy's own.
		sel.MatchExpressions = append(sel.MatchExpressions, metav1.LabelSelectorRequirement{
			Key: ciliumNamespaceLabel, Operator: metav1.LabelSelectorOpExists,
		})
	}
	return sel
}

// ciliumPeerRules lets the peers in on the given ports: endpoints and CIDRs
// in rules of their own.
func ciliumPeerRules(peers []networkingv1.NetworkPolicyPeer, ports ...int32) []ciliumRule {
	var endpoints []metav1.LabelSelector
	var cidrs []ciliumCIDRRule
	for _, peer := range peers {
		if peer.IPBlock != nil {
			cidrs = append(cidrs, ciliumCIDRRule{CIDR: peer.IPBlock.CIDR, Except: peer.IPBlock.Except})
			continue
		}
		endpoints = append(endpoints, ciliumEndpoint(peer))
	}
	var out []ciliumRule
	if len(endpoints) > 0 {
		out = append(out, ciliumRule{FromEndpoints: endpoints, ToPorts: ciliumPorts(ports...)})
	}
	if len(cidrs) > 0 {
		out = append(out, ciliumRule{FromCIDRSet: cidrs, ToPorts: ciliumPorts(ports...)})
	}
	return out
}

// anyCluster widens a selector to every ClusterMesh cluster. Cilium keeps a
// selector without a cluster label to the local cluster.
func anyCluster(sel metav1.LabelSelector) metav1.LabelSelector {
	sel.MatchExpressions = append(sel.MatchExpressions, metav1.LabelSelectorRequirement{
		Key: ciliumClusterLabel, Operator: metav1.LabelSelectorOpExists,
	})
	return sel
}

func ciliumPolicySpecFor(valkey *hyperv1.Valkey, rules policyRules) ciliumPolicySpec {
	own := metav1.LabelSelector{MatchLabels: instanceLabels(valkey)}
	if rules.multiCluster {
		// The members share the namespace; their pods are in other clusters.
		own = anyCluster(own)
	}
	ingress := []ciliumRule{{FromEndpoints: []metav1.LabelSelector{own}, ToPorts: ciliumPorts(rules.peerPorts()...)}}
	if rules.operatorNamespace != "" {
		op := metav1.LabelSelector{MatchLabels: map[string]string{ciliumNamespaceLabel: rules.operatorNamespace}}
		if rules.multiCluster {
			op = anyCluster(op)
		}
		ingress = append(ingress, ciliumRule{FromEndpoints: []metav1.LabelSelector{op}, ToPorts: ciliumPorts(rules.operatorPorts()...)})
	}
	ingress = append(ingress, ciliumPeerRules(rules.clients, rules.clientPorts()...)...)
	ingress = append(ingress, ciliumPeerRules(rules.metrics, rules.ports(metricsPort)...)...)
	if rules.open {
		ingress = append(ingress, ciliumRule{FromEntities: []string{"all"}, ToPorts: ciliumPorts(rules.ports(resources.ValkeyPort, valkeyBusPort)...)})
	}
	return ciliumPolicySpec{EndpointSelector: policyPodSelector(valkey), Ingress: ingress}
}

func sortedKeys(m map[string]string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// ownNetworkPolicies watches the network policies the operator writes, so a
// policy that is edited or deleted by hand is put back. The watches are on
// metadata only. Calico and Cilium policies are watched only if their API is
// served when the operator starts: a watch on a kind the API server doesn't
// serve would stop the manager from starting.
func ownNetworkPolicies(b *builder.Builder, mapper meta.RESTMapper) *builder.Builder {
	logger := log.Log.WithName("networkpolicy")
	b = b.Owns(&networkingv1.NetworkPolicy{}, builder.OnlyMetadata)
	for _, gvk := range []schema.GroupVersionKind{calicoPolicyGVK, ciliumPolicyGVK} {
		if _, err := mapper.RESTMapping(gvk.GroupKind(), gvk.Version); err != nil {
			logger.Info("not watching network policies of this kind; changes to them are undone at the next reconcile",
				"kind", gvk.String(), "reason", err.Error())
			continue
		}
		u := &unstructured.Unstructured{}
		u.SetGroupVersionKind(gvk)
		b = b.Owns(u, builder.OnlyMetadata)
	}
	return b
}

// networkPolicyTypes is every type of policy the operator can create.
var networkPolicyTypes = []hyperv1.NetworkPolicyType{
	hyperv1.NetworkPolicyKubernetes, hyperv1.NetworkPolicyCalico, hyperv1.NetworkPolicyCilium,
}

// networkPolicyObject returns an empty object of the type's kind, named
// after the Valkey.
func networkPolicyObject(valkey *hyperv1.Valkey, t hyperv1.NetworkPolicyType) client.Object {
	om := metav1.ObjectMeta{Name: valkey.Name, Namespace: valkey.Namespace}
	switch t {
	case hyperv1.NetworkPolicyCalico, hyperv1.NetworkPolicyCilium:
		u := &unstructured.Unstructured{}
		if t == hyperv1.NetworkPolicyCalico {
			u.SetGroupVersionKind(calicoPolicyGVK)
		} else {
			u.SetGroupVersionKind(ciliumPolicyGVK)
		}
		u.SetName(om.Name)
		u.SetNamespace(om.Namespace)
		return u
	default:
		return &networkingv1.NetworkPolicy{ObjectMeta: om}
	}
}

// setNetworkPolicySpec writes the desired spec into obj.
func setNetworkPolicySpec(valkey *hyperv1.Valkey, t hyperv1.NetworkPolicyType, rules policyRules, obj client.Object) error {
	switch o := obj.(type) {
	case *networkingv1.NetworkPolicy:
		o.Spec = kubernetesPolicySpec(valkey, rules)
		return nil
	case *unstructured.Unstructured:
		var spec any
		if t == hyperv1.NetworkPolicyCalico {
			spec = calicoPolicySpecFor(valkey, rules)
		} else {
			spec = ciliumPolicySpecFor(valkey, rules)
		}
		// The converter yields the same types (int64, []any) a read from the
		// API server does, so an unchanged policy compares equal.
		content, err := runtime.DefaultUnstructuredConverter.ToUnstructured(&struct {
			Spec any `json:"spec"`
		}{spec})
		if err != nil {
			return err
		}
		o.Object["spec"] = content["spec"]
		return nil
	}
	return fmt.Errorf("unexpected network policy object %T", obj)
}

// reconcileNetworkPolicy applies the policy the spec asks for and deletes
// the policies of every other type that this Valkey controls. status.networkPolicy only says when to
// look: whenever it differs from the spec, or the wanted policy had to be
// created. It is written by the reconcile's last status patch, so it can be
// out of date, and a leftover policy would keep letting in traffic the new
// one blocks. A type whose CRD is missing is reported and skipped, and the
// previous policy is kept.
func (r *ValkeyReconciler) reconcileNetworkPolicy(ctx context.Context, valkey *hyperv1.Valkey, global *globalContext) error {
	want := networkPolicyType(valkey)
	applied := valkey.Status.NetworkPolicy
	created := false

	if want != "" {
		operatorNamespace := ""
		if r.GlobalConfig != nil {
			operatorNamespace = r.GlobalConfig.OperatorNamespace
		}
		rules := desiredPolicyRules(valkey, global, operatorNamespace)
		obj := networkPolicyObject(valkey, want)
		res, err := controllerutil.CreateOrUpdate(ctx, r.Client, obj, func() error {
			obj.SetLabels(resources.MergeLabels(obj.GetLabels(), resources.Labels(valkey)))
			if err := controllerutil.SetControllerReference(valkey, obj, r.Scheme); err != nil {
				return err
			}
			return setNetworkPolicySpec(valkey, want, rules, obj)
		})
		if meta.IsNoMatchError(err) {
			r.Recorder.Eventf(valkey, nil, corev1.EventTypeWarning, "NetworkPolicyUnsupported", "Apply", "%s",
				fmt.Sprintf("network policy type %s needs the %s API, which this cluster does not serve", want,
					obj.GetObjectKind().GroupVersionKind().GroupVersion()))
			return nil
		}
		if err != nil {
			return fmt.Errorf("applying the %s network policy: %w", want, err)
		}
		if res == controllerutil.OperationResultCreated {
			created = true
			r.Recorder.Eventf(valkey, nil, corev1.EventTypeNormal, "Created", "Create", "%s",
				fmt.Sprintf("%s network policy %s/%s is created", want, valkey.Namespace, valkey.Name))
		}
	}

	if applied != want || created {
		for _, other := range networkPolicyTypes {
			if other == want {
				continue
			}
			obj := networkPolicyObject(valkey, other)
			err := r.Get(ctx, client.ObjectKeyFromObject(obj), obj)
			if err == nil {
				if !metav1.IsControlledBy(obj, valkey) {
					continue // someone else's policy that happens to share the name
				}
				uid := obj.GetUID()
				err = r.Delete(ctx, obj, client.Preconditions{UID: &uid})
			}
			if err != nil && !apierrors.IsNotFound(err) && !meta.IsNoMatchError(err) {
				return fmt.Errorf("deleting the %s network policy: %w", other, err)
			}
			if err == nil {
				r.Recorder.Eventf(valkey, nil, corev1.EventTypeNormal, "Deleted", "Delete", "%s",
					fmt.Sprintf("%s network policy %s/%s is deleted", other, valkey.Namespace, valkey.Name))
			}
		}
	}

	valkey.Status.NetworkPolicy = want
	return nil
}
