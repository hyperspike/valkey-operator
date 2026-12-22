//go:build integration
// +build integration

package controller

import (
	"context"
	"slices"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"sigs.k8s.io/controller-runtime/pkg/client"

	hyperv1 "hyperspike.io/valkey-operator/api/v1"
)

var _ = Describe("ValkeyGlobal CRD", func() {
	ctx := context.Background()
	newGlobal := func(name string) *hyperv1.ValkeyGlobal {
		return &hyperv1.ValkeyGlobal{
			ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "default"},
			Spec: hyperv1.ValkeyGlobalSpec{
				Members: []hyperv1.GlobalMember{{Name: "east"}, {Name: "west"}},
				Home:    "east",
				ServicePassword: &corev1.SecretKeySelector{
					LocalObjectReference: corev1.LocalObjectReference{Name: "auth"},
					Key:                  "password",
				},
			},
		}
	}
	create := func(g *hyperv1.ValkeyGlobal) {
		Expect(k8sClient.Create(ctx, g)).To(Succeed())
		DeferCleanup(func() { _ = k8sClient.Delete(ctx, g) })
	}
	update := func(g *hyperv1.ValkeyGlobal, mutate func(*hyperv1.ValkeyGlobal)) error {
		got := &hyperv1.ValkeyGlobal{}
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(g), got)).To(Succeed())
		mutate(got)
		return k8sClient.Update(ctx, got)
	}

	It("applies the defaults", func() {
		g := newGlobal("defaults")
		create(g)

		got := &hyperv1.ValkeyGlobal{}
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(g), got)).To(Succeed())
		Expect(got.Spec.HomeEpoch).To(Equal(int64(1)))
		Expect(got.Spec.Shards).To(Equal(int32(3)))
		Expect(got.Spec.Network).To(Equal(hyperv1.GlobalNetworkClusterMesh))
		Expect(got.Spec.ClusterSetDomain).To(Equal("clusterset.local"))
		Expect(got.Spec.TLS).To(BeTrue())
	})

	// The plaintext cluster bus authenticates nothing. A typed client can't
	// send tls: false (omitempty drops it and the default fills in true), so
	// this sends it unstructured, as kubectl would.
	It("rejects tls false", func() {
		u := &unstructured.Unstructured{Object: map[string]any{
			"apiVersion": "hyperspike.io/v1",
			"kind":       "ValkeyGlobal",
			"metadata":   map[string]any{"name": "plaintext", "namespace": "default"},
			"spec": map[string]any{
				"members":         []any{map[string]any{"name": "east"}, map[string]any{"name": "west"}},
				"home":            "east",
				"servicePassword": map[string]any{"name": "auth", "key": "password"},
				"tls":             false,
			},
		}}
		err := k8sClient.Create(ctx, u)
		DeferCleanup(func() { _ = k8sClient.Delete(ctx, u) })
		Expect(err).To(MatchError(ContainSubstring("tls is required")))
	})

	It("rejects invalid members, home and auth", func() {
		for name, mutate := range map[string]func(*hyperv1.ValkeyGlobal){
			"home-unknown": func(g *hyperv1.ValkeyGlobal) { g.Spec.Home = "north" },
			"one-member":   func(g *hyperv1.ValkeyGlobal) { g.Spec.Members = g.Spec.Members[:1] },
			"dup-member": func(g *hyperv1.ValkeyGlobal) {
				g.Spec.Members = []hyperv1.GlobalMember{{Name: "east"}, {Name: "east"}}
			},
			"bad-name":  func(g *hyperv1.ValkeyGlobal) { g.Spec.Members[1].Name = "West_1" },
			"no-auth":   func(g *hyperv1.ValkeyGlobal) { g.Spec.ServicePassword = nil },
			"both-auth": func(g *hyperv1.ValkeyGlobal) { g.Spec.AnonymousAuth = true },
			"network":   func(g *hyperv1.ValkeyGlobal) { g.Spec.Network = "Overlay" },
			"lb-no-seeds": func(g *hyperv1.ValkeyGlobal) {
				g.Spec.Network = hyperv1.GlobalNetworkLoadBalancer
				g.Spec.Members[0].Seeds = []string{"10.0.0.1:6379"}
			},
			"lb-settings-on-mesh": func(g *hyperv1.ValkeyGlobal) {
				g.Spec.LoadBalancer = &hyperv1.GlobalLoadBalancer{}
			},
			"placement": func(g *hyperv1.ValkeyGlobal) { g.Spec.Placement = "Anywhere" },
			"spread-two-members": func(g *hyperv1.ValkeyGlobal) {
				g.Spec.Placement = hyperv1.GlobalPlacementSpread
			},
			// 4 shards over 3 members: the member with 2 takes half the
			// primaries with it.
			"spread-no-quorum": func(g *hyperv1.ValkeyGlobal) {
				g.Spec.Members = append(g.Spec.Members, hyperv1.GlobalMember{Name: "north"})
				g.Spec.Placement = hyperv1.GlobalPlacementSpread
				g.Spec.Shards = 4
			},
		} {
			g := newGlobal(name)
			mutate(g)
			Expect(k8sClient.Create(ctx, g)).NotTo(Succeed(), name)
		}

		g := newGlobal("anonymous")
		g.Spec.ServicePassword = nil
		g.Spec.AnonymousAuth = true
		create(g)
	})

	It("takes network LoadBalancer with seeds on every member", func() {
		g := newGlobal("lb")
		g.Spec.Network = hyperv1.GlobalNetworkLoadBalancer
		g.Spec.LoadBalancer = &hyperv1.GlobalLoadBalancer{Annotations: map[string]string{"a": "b"}}
		g.Spec.Members[0].Seeds = []string{"10.0.0.1:6379"}
		g.Spec.Members[1].Seeds = []string{"10.0.1.1:6379"}
		create(g)
		got := &hyperv1.ValkeyGlobal{}
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(g), got)).To(Succeed())
		Expect(got.Spec.Placement).To(Equal(hyperv1.GlobalPlacementHome))
	})

	It("fixes a Spread placement's shards, and its members without a higher epoch", func() {
		g := newGlobal("spread")
		g.Spec.Members = append(g.Spec.Members, hyperv1.GlobalMember{Name: "north"})
		g.Spec.Placement = hyperv1.GlobalPlacementSpread
		create(g)

		Expect(update(g, func(g *hyperv1.ValkeyGlobal) { g.Spec.Placement = hyperv1.GlobalPlacementHome })).NotTo(Succeed())
		Expect(update(g, func(g *hyperv1.ValkeyGlobal) { g.Spec.Shards = 6 })).NotTo(Succeed())
		addSouth := func(g *hyperv1.ValkeyGlobal) {
			g.Spec.Members = append(g.Spec.Members, hyperv1.GlobalMember{Name: "south"})
			g.Spec.Shards = 3
		}
		Expect(update(g, addSouth)).NotTo(Succeed())
		Expect(update(g, func(g *hyperv1.ValkeyGlobal) {
			addSouth(g)
			g.Spec.HomeEpoch = 2
		})).To(Succeed())
		// Seeds are not the member list: they change freely.
		Expect(update(g, func(g *hyperv1.ValkeyGlobal) { g.Spec.Members[0].Seeds = []string{"10.0.0.1:6379"} })).To(Succeed())
		// Nor is their order: shards follow name order.
		Expect(update(g, func(g *hyperv1.ValkeyGlobal) { slices.Reverse(g.Spec.Members) })).To(Succeed())
		// Swapping one member for another is a change.
		Expect(update(g, func(g *hyperv1.ValkeyGlobal) { g.Spec.Members[0].Name = "south2" })).NotTo(Succeed())

		home := newGlobal("home-placement")
		create(home)
		Expect(update(home, func(g *hyperv1.ValkeyGlobal) { g.Spec.Placement = hyperv1.GlobalPlacementSpread })).NotTo(Succeed())
	})

	It("moves the home only with a higher epoch", func() {
		g := newGlobal("promote")
		create(g)

		Expect(update(g, func(g *hyperv1.ValkeyGlobal) { g.Spec.Home = "west" })).NotTo(Succeed())
		Expect(update(g, func(g *hyperv1.ValkeyGlobal) {
			g.Spec.Home = "west"
			g.Spec.HomeEpoch = 2
		})).To(Succeed())
		Expect(update(g, func(g *hyperv1.ValkeyGlobal) { g.Spec.HomeEpoch = 1 })).NotTo(Succeed())
		// Bumping the epoch alone is allowed: it re-asserts the same home.
		Expect(update(g, func(g *hyperv1.ValkeyGlobal) { g.Spec.HomeEpoch = 3 })).To(Succeed())
	})

	It("keeps the clusterset domain fixed and allows new members", func() {
		g := newGlobal("fixed")
		create(g)

		Expect(update(g, func(g *hyperv1.ValkeyGlobal) { g.Spec.ClusterSetDomain = "other.local" })).NotTo(Succeed())
		Expect(update(g, func(g *hyperv1.ValkeyGlobal) {
			g.Spec.Members = append(g.Spec.Members, hyperv1.GlobalMember{Name: "south"})
		})).To(Succeed())
	})

	It("fixes a Valkey's membership at creation", func() {
		vk := &hyperv1.Valkey{
			ObjectMeta: metav1.ObjectMeta{Name: "member", Namespace: "default"},
			Spec:       hyperv1.ValkeySpec{Global: &hyperv1.GlobalMembership{Member: "east"}},
		}
		Expect(k8sClient.Create(ctx, vk)).To(Succeed())
		DeferCleanup(func() { _ = k8sClient.Delete(ctx, vk) })

		for name, mutate := range map[string]func(*hyperv1.Valkey){
			"rename": func(v *hyperv1.Valkey) { v.Spec.Global.Member = "west" },
			"remove": func(v *hyperv1.Valkey) { v.Spec.Global = nil },
		} {
			got := &hyperv1.Valkey{}
			Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(vk), got)).To(Succeed())
			mutate(got)
			Expect(k8sClient.Update(ctx, got)).NotTo(Succeed(), name)
		}

		plain := &hyperv1.Valkey{ObjectMeta: metav1.ObjectMeta{Name: "plain", Namespace: "default"}}
		Expect(k8sClient.Create(ctx, plain)).To(Succeed())
		DeferCleanup(func() { _ = k8sClient.Delete(ctx, plain) })
		got := &hyperv1.Valkey{}
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(plain), got)).To(Succeed())
		got.Spec.Global = &hyperv1.GlobalMembership{Member: "east"}
		Expect(k8sClient.Update(ctx, got)).NotTo(Succeed(), "add")

		bad := &hyperv1.Valkey{
			ObjectMeta: metav1.ObjectMeta{Name: "standalone-global", Namespace: "default"},
			Spec: hyperv1.ValkeySpec{Standalone: true,
				Global: &hyperv1.GlobalMembership{Member: "east"}},
		}
		Expect(k8sClient.Create(ctx, bad)).NotTo(Succeed(), "standalone")
	})
})
