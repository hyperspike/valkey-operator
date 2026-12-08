//go:build integration
// +build integration

package controller

import (
	"context"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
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
			"network":   func(g *hyperv1.ValkeyGlobal) { g.Spec.Network = "LoadBalancer" },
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
