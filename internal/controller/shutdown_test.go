package controller

import (
	"context"
	"testing"

	"hyperspike.io/valkey-operator/internal/cluster"
	"hyperspike.io/valkey-operator/internal/cluster/clustertest"
)

func TestEnableShutdownFailover(t *testing.T) {
	ctx := context.Background()
	sim := clustertest.New("9.0.0")
	sim.Start("vk-0", "10.0.0.1")
	conn, err := sim.Dial(ctx, "10.0.0.1:6379")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name    string
		major   int
		live    string
		changed bool
		want    string
	}{
		{"older Valkey", 8, "default", false, "default"},
		{"default", 9, "default", true, "failover"},
		{"other flags kept", 9, "nosave now", true, "nosave now failover"},
		{"already on", 9, "save failover", false, "save failover"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := conn.SetConfig(ctx, shutdownDirective, tc.live); err != nil {
				t.Fatal(err)
			}
			n := &cluster.Node{Name: "vk-0", Conn: conn, MajorVersion: tc.major}
			changed, err := enableShutdownFailover(ctx, n)
			if err != nil || changed != tc.changed {
				t.Fatalf("changed = %v, %v; want %v", changed, err, tc.changed)
			}
			cfg, _ := conn.GetConfig(ctx, shutdownDirective)
			if cfg[shutdownDirective] != tc.want {
				t.Errorf("%s = %q, want %q", shutdownDirective, cfg[shutdownDirective], tc.want)
			}
		})
	}
}

func TestSetsDirective(t *testing.T) {
	if !setsDirective("maxmemory 1gb\n  SHUTDOWN-ON-SIGTERM nosave", shutdownDirective) {
		t.Error("missed the directive")
	}
	if setsDirective("# shutdown-on-sigterm nosave\nshutdown-on-sigint nosave", shutdownDirective) {
		t.Error("matched a comment or another directive")
	}
}
