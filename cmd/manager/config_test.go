package main

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	"hyperspike.io/valkey-operator/cfg"
)

func TestApplyConfigData(t *testing.T) {
	c := cfg.Defaults()
	err := applyConfigData(c, map[string]string{
		"nodes": "5", "nodeStatusRefresh": "1m", "valkeyImage": "v:1", "exporterImage": "e:1",
		"maxConcurrentUpgrades": "0",
	})
	if err != nil {
		t.Fatal(err)
	}
	if c.Nodes != 5 || c.NodeStatusRefresh != time.Minute || c.ValkeyImage != "v:1" || c.SidecarImage != "e:1" || c.MaxConcurrentUpgrades != 0 {
		t.Fatalf("unexpected config %+v", c)
	}
	for _, bad := range []map[string]string{
		{"nodes": "three"}, {"nodes": "0"}, {"nodes": "99999999999"},
		{"nodeStatusRefresh": "soon"}, {"nodeStatusRefresh": "-1s"},
		{"maxConcurrentUpgrades": "all"}, {"maxConcurrentUpgrades": "-1"},
	} {
		if err := applyConfigData(cfg.Defaults(), bad); err == nil {
			t.Errorf("%v: expected an error", bad)
		}
	}
}

func TestLoadConfig(t *testing.T) {
	s := runtime.NewScheme()
	_ = corev1.AddToScheme(s)
	ctx := context.Background()

	// No namespace (running outside the cluster): the defaults.
	c, err := loadConfig(ctx, fake.NewClientBuilder().WithScheme(s).Build(), "", "x")
	if err != nil || c.Nodes != cfg.DefaultNodes {
		t.Fatalf("got %+v, %v", c, err)
	}
	// A missing ConfigMap: the defaults, with the namespace.
	c, err = loadConfig(ctx, fake.NewClientBuilder().WithScheme(s).Build(), "ns", "x")
	if err != nil || c.OperatorNamespace != "ns" {
		t.Fatalf("got %+v, %v", c, err)
	}
	// A ConfigMap that is read.
	cm := &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: "ns", Name: "x"}, Data: map[string]string{"nodes": "7"}}
	c, err = loadConfig(ctx, fake.NewClientBuilder().WithScheme(s).WithObjects(cm).Build(), "ns", "x")
	if err != nil || c.Nodes != 7 {
		t.Fatalf("got %+v, %v", c, err)
	}
	// Any other read error stops the operator.
	broken := fake.NewClientBuilder().WithScheme(s).WithInterceptorFuncs(interceptor.Funcs{
		Get: func(context.Context, client.WithWatch, client.ObjectKey, client.Object, ...client.GetOption) error {
			return errors.New("forbidden")
		},
	}).Build()
	if _, err := loadConfig(ctx, broken, "ns", "x"); err == nil {
		t.Fatal("expected an error")
	}
}

func TestConfigMapName(t *testing.T) {
	t.Setenv("CONFIG_NAME", "")
	t.Setenv("INSTANCE_NAME", "")
	t.Setenv("APP_NAME", "")
	for _, step := range []struct{ env, value, want string }{
		{"", "", "valkey-operator-config"},
		{"APP_NAME", "app", "app-config"},
		{"INSTANCE_NAME", "release", "release-config"},
		{"CONFIG_NAME", "release-valkey-operator-config", "release-valkey-operator-config"},
	} {
		if step.env != "" {
			t.Setenv(step.env, step.value)
		}
		if got := configMapName(); got != step.want {
			t.Errorf("with %s: %q, want %q", step.env, got, step.want)
		}
	}
}

func TestParseNamespaces(t *testing.T) {
	for v, want := range map[string][]string{
		"": nil, " , ": nil, "a": {"a"}, "a, b,a,": {"a", "b"},
	} {
		got, err := parseNamespaces(v)
		if err != nil || !slices.Equal(got, want) {
			t.Errorf("%q = %v, %v; want %v", v, got, err, want)
		}
	}
	if _, err := parseNamespaces("a,Not_A_Namespace"); err == nil {
		t.Error("accepted a name that can't be a namespace's")
	}
}
