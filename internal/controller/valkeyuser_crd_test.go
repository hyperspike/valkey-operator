//go:build integration
// +build integration

package controller

import (
	"context"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	hyperv1 "hyperspike.io/valkey-operator/api/v1"
)

var _ = Describe("ValkeyUser CRD", func() {
	ctx := context.Background()
	newUser := func(name string) *hyperv1.ValkeyUser {
		return &hyperv1.ValkeyUser{
			ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "default"},
			Spec:       hyperv1.ValkeyUserSpec{ValkeyRef: hyperv1.ValkeyRef{Name: "vk"}},
		}
	}

	It("applies the defaults", func() {
		u := newUser("user-defaults")
		u.Spec.PasswordSecret = &hyperv1.UserPasswordSecret{Name: "pw"}
		Expect(k8sClient.Create(ctx, u)).To(Succeed())
		DeferCleanup(func() { _ = k8sClient.Delete(ctx, u) })

		got := &hyperv1.ValkeyUser{}
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(u), got)).To(Succeed())
		Expect(got.Spec.Enabled).To(HaveValue(BeTrue()))
		Expect(got.Spec.RotationGracePeriod).To(Equal(&metav1.Duration{Duration: 5 * time.Minute}))
		Expect(got.Spec.PasswordSecret.Key).To(Equal("password"))
	})

	It("keeps the operator's users for itself", func() {
		Expect(k8sClient.Create(ctx, newUser("default"))).NotTo(Succeed())
		for _, name := range []string{"default", "_operator", "_replication", "_x", "with space", "a\nb", ""} {
			u := newUser("reserved")
			u.Spec.Username = name
			if name == "" {
				continue
			}
			Expect(k8sClient.Create(ctx, u)).NotTo(Succeed(), "username %q", name)
		}
		// A ValkeyUser named default may define another user.
		u := newUser("default")
		u.Spec.Username = "app"
		Expect(k8sClient.Create(ctx, u)).To(Succeed())
		DeferCleanup(func() { _ = k8sClient.Delete(ctx, u) })
	})

	It("refuses rules that set the password, or the user on or off", func() {
		for _, rule := range []string{"on", "OFF", "nopass", "resetpass", "reset", ">pw", "<pw", "#abc", "!abc", "~a ~b", "a\nuser x on nopass"} {
			u := newUser("bad-rule")
			u.Spec.Rules = []string{rule}
			Expect(k8sClient.Create(ctx, u)).NotTo(Succeed(), "rule %q", rule)
		}
		for _, cmd := range []string{"get", "@read", "+"} {
			u := newUser("bad-command")
			u.Spec.Commands = []string{cmd}
			Expect(k8sClient.Create(ctx, u)).NotTo(Succeed(), "command %q", cmd)
		}
		u := newUser("bad-key")
		u.Spec.Keys = []string{"a b"}
		Expect(k8sClient.Create(ctx, u)).NotTo(Succeed())

		u = newUser("good-rules")
		u.Spec.Keys = []string{"orders:*", "%R~logs:*"}
		u.Spec.Channels = []string{"orders.*"}
		u.Spec.Commands = []string{"+@read", "-@dangerous", "+config|get"}
		u.Spec.Rules = []string{"(~audit:* +get)", "sanitize-payload"}
		Expect(k8sClient.Create(ctx, u)).To(Succeed())
		DeferCleanup(func() { _ = k8sClient.Delete(ctx, u) })
	})

	It("keeps the Valkey and the username fixed", func() {
		u := newUser("user-immutable")
		u.Spec.Username = "app2"
		Expect(k8sClient.Create(ctx, u)).To(Succeed())
		DeferCleanup(func() { _ = k8sClient.Delete(ctx, u) })

		for _, mutate := range []func(*hyperv1.ValkeyUser){
			func(u *hyperv1.ValkeyUser) { u.Spec.ValkeyRef.Name = "other" },
			func(u *hyperv1.ValkeyUser) { u.Spec.Username = "other" },
			func(u *hyperv1.ValkeyUser) { u.Spec.Username = "" },
		} {
			got := &hyperv1.ValkeyUser{}
			Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(u), got)).To(Succeed())
			mutate(got)
			Expect(k8sClient.Update(ctx, got)).NotTo(Succeed())
		}
		got := &hyperv1.ValkeyUser{}
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(u), got)).To(Succeed())
		got.Spec.Keys = []string{"x:*"}
		Expect(k8sClient.Update(ctx, got)).To(Succeed())
	})
})
