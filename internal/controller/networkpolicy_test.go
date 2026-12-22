package controller

import (
	"context"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/tools/events"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	hyperv1 "hyperspike.io/valkey-operator/api/v1"
	globalcfg "hyperspike.io/valkey-operator/cfg"
	"hyperspike.io/valkey-operator/internal/resources"
)

func netpolValkey(t hyperv1.NetworkPolicyType) *hyperv1.Valkey {
	return &hyperv1.Valkey{
		ObjectMeta: metav1.ObjectMeta{Name: "vk", Namespace: "apps"},
		Spec: hyperv1.ValkeySpec{
			NetworkPolicy: &hyperv1.NetworkPolicySpec{Enabled: true, Type: t},
		},
	}
}

func TestNetworkPolicyType(t *testing.T) {
	vk := &hyperv1.Valkey{}
	if got := networkPolicyType(vk); got != "" {
		t.Fatalf("unset: got %q", got)
	}
	vk.Spec.NetworkPolicy = &hyperv1.NetworkPolicySpec{Type: hyperv1.NetworkPolicyCilium}
	if got := networkPolicyType(vk); got != "" {
		t.Fatalf("disabled: got %q", got)
	}
	vk.Spec.NetworkPolicy = &hyperv1.NetworkPolicySpec{Enabled: true}
	if got := networkPolicyType(vk); got != hyperv1.NetworkPolicyKubernetes {
		t.Fatalf("default: got %q", got)
	}
}

func TestDesiredPolicyRules(t *testing.T) {
	vk := netpolValkey(hyperv1.NetworkPolicyKubernetes)
	rules := desiredPolicyRules(vk, nil, "valkey-operator-system")
	if rules.open || rules.multiCluster || rules.metrics != nil {
		t.Fatalf("plain Valkey: %+v", rules)
	}
	if want := []networkingv1.NetworkPolicyPeer{{PodSelector: &metav1.LabelSelector{}}}; !cmp.Equal(rules.clients, want) {
		t.Fatalf("default clients: %s", cmp.Diff(want, rules.clients))
	}

	vk.Spec.ServiceMonitor = true
	if rules := desiredPolicyRules(vk, nil, ""); len(rules.metrics) != 1 || rules.metrics[0].NamespaceSelector == nil {
		t.Fatalf("default metrics: %+v", rules.metrics)
	}

	vk.Spec.ExternalAccess = &hyperv1.ExternalAccess{Enabled: true, Type: resources.LoadBalancer}
	if !desiredPolicyRules(vk, nil, "").open {
		t.Fatal("external LoadBalancer access left the ports closed")
	}

	vk.Spec.ExternalAccess = nil
	global := &globalContext{}
	if !desiredPolicyRules(vk, global, "").open {
		t.Fatal("global member on Kubernetes policy left the ports closed")
	}
	vk.Spec.NetworkPolicy.Type = hyperv1.NetworkPolicyCilium
	if rules := desiredPolicyRules(vk, global, ""); rules.open || !rules.multiCluster {
		t.Fatalf("global member on Cilium: %+v", rules)
	}
	global.spec.Network = hyperv1.GlobalNetworkLoadBalancer
	if !desiredPolicyRules(vk, global, "").open {
		t.Fatal("global LoadBalancer member on Cilium left the ports closed")
	}
}

func TestKubernetesPolicySpec(t *testing.T) {
	vk := netpolValkey(hyperv1.NetworkPolicyKubernetes)
	vk.Spec.Prometheus = true
	spec := kubernetesPolicySpec(vk, desiredPolicyRules(vk, nil, "ops"))
	if !cmp.Equal(spec.PolicyTypes, []networkingv1.PolicyType{networkingv1.PolicyTypeIngress}) {
		t.Fatalf("policy types: %v", spec.PolicyTypes)
	}
	// own pods, operator, clients, metrics
	if len(spec.Ingress) != 4 {
		t.Fatalf("got %d rules: %+v", len(spec.Ingress), spec.Ingress)
	}
	if got := spec.Ingress[1].From[0].NamespaceSelector.MatchLabels[namespaceNameLabel]; got != "ops" {
		t.Fatalf("operator namespace: %q", got)
	}
	if got := spec.Ingress[3].Ports[0].Port.IntValue(); got != metricsPort {
		t.Fatalf("metrics port: %d", got)
	}
	for _, r := range spec.Ingress {
		if len(r.From) == 0 {
			t.Fatalf("rule open to any source: %+v", r)
		}
	}
}

func TestCalicoSelector(t *testing.T) {
	cases := []struct {
		sel  *metav1.LabelSelector
		want string
	}{
		{nil, ""},
		{&metav1.LabelSelector{}, "all()"},
		{&metav1.LabelSelector{MatchLabels: map[string]string{"b": "2", "a": "1"}}, "a == '1' && b == '2'"},
		{&metav1.LabelSelector{MatchExpressions: []metav1.LabelSelectorRequirement{
			{Key: "tier", Operator: metav1.LabelSelectorOpIn, Values: []string{"web", "api"}},
			{Key: "env", Operator: metav1.LabelSelectorOpNotIn, Values: []string{"dev"}},
			{Key: "team", Operator: metav1.LabelSelectorOpExists},
			{Key: "legacy", Operator: metav1.LabelSelectorOpDoesNotExist},
		}}, "tier in {'web', 'api'} && env not in {'dev'} && has(team) && !has(legacy)"},
	}
	for _, c := range cases {
		if got := calicoSelector(c.sel); got != c.want {
			t.Errorf("calicoSelector(%v) = %q, want %q", c.sel, got, c.want)
		}
	}
}

func TestCalicoSource(t *testing.T) {
	src := calicoSource(networkingv1.NetworkPolicyPeer{IPBlock: &networkingv1.IPBlock{CIDR: "10.0.0.0/8", Except: []string{"10.1.0.0/16"}}})
	if !cmp.Equal(src, &calicoEntityRule{Nets: []string{"10.0.0.0/8"}, NotNets: []string{"10.1.0.0/16"}}) {
		t.Fatalf("ipBlock: %+v", src)
	}
	src = calicoSource(networkingv1.NetworkPolicyPeer{NamespaceSelector: &metav1.LabelSelector{}})
	if src.Selector != "" || src.NamespaceSelector != "all()" {
		t.Fatalf("all namespaces: %+v", src)
	}
	src = calicoSource(networkingv1.NetworkPolicyPeer{PodSelector: &metav1.LabelSelector{MatchLabels: map[string]string{"app": "web"}}})
	if src.Selector != "app == 'web'" || src.NamespaceSelector != "" {
		t.Fatalf("pods in the namespace: %+v", src)
	}
}

func TestCiliumEndpoint(t *testing.T) {
	// A pod selector alone stays in the policy's namespace.
	got := ciliumEndpoint(networkingv1.NetworkPolicyPeer{PodSelector: &metav1.LabelSelector{MatchLabels: map[string]string{"app": "web"}}})
	if !cmp.Equal(got, metav1.LabelSelector{MatchLabels: map[string]string{"app": "web"}}) {
		t.Fatalf("pod selector: %+v", got)
	}
	got = ciliumEndpoint(networkingv1.NetworkPolicyPeer{
		NamespaceSelector: &metav1.LabelSelector{
			MatchLabels: map[string]string{"team": "a"},
			MatchExpressions: []metav1.LabelSelectorRequirement{
				{Key: "env", Operator: metav1.LabelSelectorOpIn, Values: []string{"prod"}},
			},
		},
		PodSelector: &metav1.LabelSelector{MatchLabels: map[string]string{"app": "web"}},
	})
	want := metav1.LabelSelector{
		MatchLabels: map[string]string{"app": "web", ciliumNamespaceLabelPrefix + "team": "a"},
		MatchExpressions: []metav1.LabelSelectorRequirement{
			{Key: ciliumNamespaceLabelPrefix + "env", Operator: metav1.LabelSelectorOpIn, Values: []string{"prod"}},
			{Key: ciliumNamespaceLabel, Operator: metav1.LabelSelectorOpExists},
		},
	}
	if !cmp.Equal(got, want) {
		t.Fatalf("namespace selector: %s", cmp.Diff(want, got))
	}
}

func TestCiliumPolicySpecMultiCluster(t *testing.T) {
	vk := netpolValkey(hyperv1.NetworkPolicyCilium)
	spec := ciliumPolicySpecFor(vk, desiredPolicyRules(vk, &globalContext{}, "ops"))
	for _, i := range []int{0, 1} {
		exprs := spec.Ingress[i].FromEndpoints[0].MatchExpressions
		if len(exprs) != 1 || exprs[0].Key != ciliumClusterLabel {
			t.Fatalf("rule %d is not cluster-aware: %+v", i, spec.Ingress[i])
		}
	}
	for _, r := range spec.Ingress {
		if len(r.FromEntities) > 0 {
			t.Fatalf("ClusterMesh member opened to %v", r.FromEntities)
		}
	}
}

// unserved fails every call on the given kinds the way a client does when
// the cluster has no such CRD. The fake client takes any kind.
func unserved(gvks ...schema.GroupVersionKind) interceptor.Funcs {
	check := func(obj client.Object) error {
		gvk := obj.GetObjectKind().GroupVersionKind()
		for _, u := range gvks {
			if gvk == u {
				return &meta.NoKindMatchError{GroupKind: gvk.GroupKind(), SearchedVersions: []string{gvk.Version}}
			}
		}
		return nil
	}
	return interceptor.Funcs{
		Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
			if err := check(obj); err != nil {
				return err
			}
			return c.Get(ctx, key, obj, opts...)
		},
		Create: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.CreateOption) error {
			if err := check(obj); err != nil {
				return err
			}
			return c.Create(ctx, obj, opts...)
		},
		Delete: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.DeleteOption) error {
			if err := check(obj); err != nil {
				return err
			}
			return c.Delete(ctx, obj, opts...)
		},
	}
}

func netpolFixture(t *testing.T, vk *hyperv1.Valkey, missing ...schema.GroupVersionKind) (*ValkeyReconciler, client.Client, *events.FakeRecorder) {
	t.Helper()
	s := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{hyperv1.AddToScheme, corev1.AddToScheme, networkingv1.AddToScheme} {
		if err := add(s); err != nil {
			t.Fatal(err)
		}
	}
	c := fake.NewClientBuilder().WithScheme(s).WithObjects(vk).
		WithStatusSubresource(&hyperv1.Valkey{}).WithInterceptorFuncs(unserved(missing...)).Build()
	rec := events.NewFakeRecorder(20)
	cfg := globalcfg.Defaults()
	cfg.OperatorNamespace = "ops"
	return &ValkeyReconciler{Client: c, Scheme: s, Recorder: rec, GlobalConfig: cfg}, c, rec
}

func policyExists(t *testing.T, c client.Client, vk *hyperv1.Valkey, typ hyperv1.NetworkPolicyType) bool {
	t.Helper()
	obj := networkPolicyObject(vk, typ)
	err := c.Get(context.Background(), client.ObjectKeyFromObject(obj), obj)
	if err == nil {
		return true
	}
	if apierrors.IsNotFound(err) || meta.IsNoMatchError(err) {
		return false
	}
	t.Fatal(err)
	return false
}

func TestReconcileNetworkPolicy(t *testing.T) {
	ctx := context.Background()
	vk := netpolValkey(hyperv1.NetworkPolicyKubernetes)
	r, c, rec := netpolFixture(t, vk, calicoPolicyGVK)
	get := func() *hyperv1.Valkey {
		got := &hyperv1.Valkey{}
		if err := c.Get(ctx, client.ObjectKeyFromObject(vk), got); err != nil {
			t.Fatal(err)
		}
		return got
	}
	reconcile := func(mutate func(*hyperv1.Valkey)) *hyperv1.Valkey {
		t.Helper()
		v := get()
		mutate(v)
		if err := r.reconcileNetworkPolicy(ctx, v, nil); err != nil {
			t.Fatal(err)
		}
		// The step only changes the status in memory; Reconcile writes it.
		if err := r.patchStatus(ctx, v); err != nil {
			t.Fatal(err)
		}
		return get()
	}

	// Kubernetes: created, owned, recorded in status.
	v := reconcile(func(*hyperv1.Valkey) {})
	if v.Status.NetworkPolicy != hyperv1.NetworkPolicyKubernetes {
		t.Fatalf("status: %q", v.Status.NetworkPolicy)
	}
	np := &networkingv1.NetworkPolicy{}
	if err := c.Get(ctx, client.ObjectKeyFromObject(vk), np); err != nil {
		t.Fatal(err)
	}
	if len(np.OwnerReferences) != 1 || np.OwnerReferences[0].Name != "vk" {
		t.Fatalf("owner: %+v", np.OwnerReferences)
	}
	rv := np.ResourceVersion
	reconcile(func(*hyperv1.Valkey) {})
	if err := c.Get(ctx, client.ObjectKeyFromObject(vk), np); err != nil {
		t.Fatal(err)
	}
	if np.ResourceVersion != rv {
		t.Fatal("unchanged policy was rewritten")
	}

	// Cilium: the Kubernetes policy makes way.
	setType := func(typ hyperv1.NetworkPolicyType) func(*hyperv1.Valkey) {
		return func(v *hyperv1.Valkey) { v.Spec.NetworkPolicy.Type = typ }
	}
	v = reconcile(setType(hyperv1.NetworkPolicyCilium))
	if v.Status.NetworkPolicy != hyperv1.NetworkPolicyCilium ||
		!policyExists(t, c, vk, hyperv1.NetworkPolicyCilium) || policyExists(t, c, vk, hyperv1.NetworkPolicyKubernetes) {
		t.Fatalf("switch to Cilium: status %q", v.Status.NetworkPolicy)
	}
	cnp := networkPolicyObject(vk, hyperv1.NetworkPolicyCilium).(*unstructured.Unstructured)
	if err := c.Get(ctx, client.ObjectKeyFromObject(cnp), cnp); err != nil {
		t.Fatal(err)
	}
	rv = cnp.GetResourceVersion()
	if _, found, _ := unstructured.NestedSlice(cnp.Object, "spec", "ingress"); !found {
		t.Fatalf("CiliumNetworkPolicy without ingress: %v", cnp.Object)
	}
	reconcile(setType(hyperv1.NetworkPolicyCilium))
	if err := c.Get(ctx, client.ObjectKeyFromObject(cnp), cnp); err != nil {
		t.Fatal(err)
	}
	if cnp.GetResourceVersion() != rv {
		t.Fatal("unchanged CiliumNetworkPolicy was rewritten")
	}

	// Calico isn't served: warn, keep the Cilium policy.
	v = reconcile(setType(hyperv1.NetworkPolicyCalico))
	if v.Status.NetworkPolicy != hyperv1.NetworkPolicyCilium || !policyExists(t, c, vk, hyperv1.NetworkPolicyCilium) {
		t.Fatalf("unserved Calico dropped the Cilium policy: status %q", v.Status.NetworkPolicy)
	}
	warned := false
	for len(rec.Events) > 0 {
		if e := <-rec.Events; strings.Contains(e, "NetworkPolicyUnsupported") {
			warned = true
		}
	}
	if !warned {
		t.Fatal("no warning for the unserved Calico API")
	}

	// Off: the policy goes.
	v = reconcile(func(v *hyperv1.Valkey) { v.Spec.NetworkPolicy.Enabled = false })
	if v.Status.NetworkPolicy != "" || policyExists(t, c, vk, hyperv1.NetworkPolicyCilium) {
		t.Fatalf("turned off: status %q", v.Status.NetworkPolicy)
	}
}

// status.networkPolicy is written at the end of the reconcile and can be
// lost. A policy left behind by such a reconcile is still deleted when the
// type changes again, and a policy the Valkey doesn't control is left alone.
func TestReconcileNetworkPolicyStaleStatus(t *testing.T) {
	ctx := context.Background()
	vk := netpolValkey(hyperv1.NetworkPolicyKubernetes)
	r, c, _ := netpolFixture(t, vk)
	run := func(typ hyperv1.NetworkPolicyType, recorded hyperv1.NetworkPolicyType) {
		t.Helper()
		v := &hyperv1.Valkey{}
		if err := c.Get(ctx, client.ObjectKeyFromObject(vk), v); err != nil {
			t.Fatal(err)
		}
		v.Spec.NetworkPolicy.Type = typ
		v.Status.NetworkPolicy = recorded
		if err := r.reconcileNetworkPolicy(ctx, v, nil); err != nil {
			t.Fatal(err)
		}
	}

	run(hyperv1.NetworkPolicyKubernetes, "")
	// Switched to Cilium, but the status write is lost: it still says Kubernetes.
	run(hyperv1.NetworkPolicyCilium, hyperv1.NetworkPolicyKubernetes)
	// Now to Calico, with the stale status.
	run(hyperv1.NetworkPolicyCalico, hyperv1.NetworkPolicyKubernetes)
	if !policyExists(t, c, vk, hyperv1.NetworkPolicyCalico) ||
		policyExists(t, c, vk, hyperv1.NetworkPolicyCilium) || policyExists(t, c, vk, hyperv1.NetworkPolicyKubernetes) {
		t.Fatal("a policy of an earlier type was left behind")
	}

	// Somebody's own NetworkPolicy with the Valkey's name survives a switch.
	theirs := &networkingv1.NetworkPolicy{ObjectMeta: metav1.ObjectMeta{Name: vk.Name, Namespace: vk.Namespace}}
	if err := c.Create(ctx, theirs); err != nil {
		t.Fatal(err)
	}
	run(hyperv1.NetworkPolicyCilium, hyperv1.NetworkPolicyCalico)
	if !policyExists(t, c, vk, hyperv1.NetworkPolicyKubernetes) {
		t.Fatal("deleted a NetworkPolicy the Valkey doesn't control")
	}
}

// TestSentinelPolicies: with sentinel, every type of policy also protects
// the Sentinels and HAProxy, and opens their ports to who reaches them.
func TestSentinelPolicies(t *testing.T) {
	ports := func(ps []networkingv1.NetworkPolicyPort) []int32 {
		out := make([]int32, 0, len(ps))
		for _, p := range ps {
			out = append(out, p.Port.IntVal)
		}
		return out
	}
	vk := netpolValkey(hyperv1.NetworkPolicyKubernetes)
	plain := kubernetesPolicySpec(vk, desiredPolicyRules(vk, nil, "op"))
	vk.Spec.Standalone = true
	vk.Spec.Sentinel = &hyperv1.SentinelSpec{}
	vk.Spec.ServiceMonitor = true
	spec := kubernetesPolicySpec(vk, desiredPolicyRules(vk, nil, "op"))

	if got := plain.PodSelector.MatchExpressions[0].Values; !cmp.Equal(got, []string{resources.Valkey, resources.ValkeySurge}) {
		t.Fatalf("a Valkey without sentinel protects %v", got)
	}
	want := []string{resources.Valkey, resources.ValkeySurge, resources.ValkeySentinel, resources.ValkeyHAProxy}
	if got := spec.PodSelector.MatchExpressions[0].Values; !cmp.Equal(got, want) {
		t.Fatalf("protects %v, want %v", got, want)
	}
	for i, want := range [][]int32{
		{6379, 16379, 26379}, // own pods
		{6379, 26379},        // the operator
		{6379, 6380, 26379},  // clients
		{9121},               // metrics
	} {
		if got := ports(spec.Ingress[i].Ports); !cmp.Equal(got, want) {
			t.Errorf("rule %d opens %v, want %v", i, got, want)
		}
	}
	if got := ports(plain.Ingress[2].Ports); !cmp.Equal(got, []int32{6379}) {
		t.Errorf("a Valkey without sentinel opens %v to clients", got)
	}

	calico := calicoPolicySpecFor(vk, desiredPolicyRules(vk, nil, "op"))
	if !strings.Contains(calico.Selector, "'"+resources.ValkeyHAProxy+"'") {
		t.Errorf("Calico selector %q leaves HAProxy out", calico.Selector)
	}
	if got := calico.Ingress[2].Destination.Ports; !cmp.Equal(got, []int64{6379, 6380, 26379}) {
		t.Errorf("Calico opens %v to clients", got)
	}
	cilium := ciliumPolicySpecFor(vk, desiredPolicyRules(vk, nil, "op"))
	if got := cilium.EndpointSelector.MatchExpressions[0].Values; !cmp.Equal(got, want) {
		t.Errorf("Cilium protects %v", got)
	}
	if got := cilium.Ingress[0].ToPorts[0].Ports; len(got) != 3 || got[2].Port != "26379" {
		t.Errorf("Cilium opens %v to the Valkey's own pods", got)
	}
}
