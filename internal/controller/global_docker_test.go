package controller

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	valkeyClient "github.com/valkey-io/valkey-go"
	"k8s.io/client-go/tools/events"

	hyperv1 "hyperspike.io/valkey-operator/api/v1"
	"hyperspike.io/valkey-operator/internal/cluster"
)

// TestHomeEpochDocker runs the home epoch transport against two real Valkey
// nodes, one per member: each operator announces its copy of the spec with
// CONFIG SET and reads the other's through its seed. A member whose copy is
// older than the other's is fenced.
//
// It needs Docker: VALKEY_DOCKER_TEST=1 go test ./internal/controller -run Docker
func TestHomeEpochDocker(t *testing.T) {
	if os.Getenv("VALKEY_DOCKER_TEST") == "" {
		t.Skip("set VALKEY_DOCKER_TEST=1 to run against Valkey in Docker")
	}
	image := os.Getenv("VALKEY_TEST_IMAGE")
	if image == "" {
		image = "valkey/valkey:9"
	}
	ctx := context.Background()

	start := func(member string) (string, *cluster.Node) {
		t.Helper()
		name := fmt.Sprintf("vk-home-epoch-%s-%d", member, time.Now().UnixNano())
		t.Cleanup(func() { _ = exec.Command("docker", "rm", "-f", name).Run() })
		out, err := exec.Command("docker", "run", "-d", "--name", name, "-p", "127.0.0.1::6379", image,
			"valkey-server", "--cluster-enabled", "yes").CombinedOutput()
		if err != nil {
			t.Fatalf("docker run: %v: %s", err, out)
		}
		out, err = exec.Command("docker", "port", name, "6379/tcp").Output()
		if err != nil {
			t.Fatalf("docker port: %v", err)
		}
		addr := strings.TrimSpace(strings.Split(string(out), "\n")[0])
		deadline := time.Now().Add(30 * time.Second)
		for {
			vc, err := valkeyClient.NewClient(valkeyClient.ClientOption{InitAddress: []string{addr}, ForceSingleClient: true, DisableCache: true})
			if err == nil && vc.Do(ctx, vc.B().Ping().Build()).Error() == nil {
				t.Cleanup(vc.Close)
				return addr, &cluster.Node{Name: member + "-0", Conn: cluster.NewConn(vc, func() {}), Connected: true}
			}
			if vc != nil {
				vc.Close()
			}
			if time.Now().After(deadline) {
				t.Fatalf("valkey did not start: %v", err)
			}
			time.Sleep(200 * time.Millisecond)
		}
	}
	eastAddr, eastNode := start("east")
	westAddr, westNode := start("west")

	r := &ValkeyReconciler{Recorder: events.NewFakeRecorder(20)}
	member := func(name, home string, epoch int64) (*hyperv1.Valkey, *globalContext) {
		vk, _, g := testGlobal(name)
		vk.Spec.AnonymousAuth = true
		g.spec.Members = []hyperv1.GlobalMember{{Name: "east", Seeds: []string{eastAddr}}, {Name: "west", Seeds: []string{westAddr}}}
		g.spec.Home, g.spec.HomeEpoch = home, epoch
		return vk, g
	}

	// Both copies agree: east is the home.
	eastVK, east := member("east", "east", 1)
	westVK, west := member("west", "east", 1)
	r.reconcileHomeEpoch(ctx, westVK, west, []*cluster.Node{westNode}, nil, nil)
	r.reconcileHomeEpoch(ctx, eastVK, east, []*cluster.Node{eastNode}, nil, nil)
	if !east.home() || west.home() {
		t.Fatalf("agreed: east home %t, west home %t", east.home(), west.home())
	}
	if got, ok := r.readHomeClaim(ctx, eastVK, eastAddr); !ok || got != "east/1/east" {
		t.Errorf("east announces %q (read %t), want east/1/east", got, ok)
	}

	// West is promoted while east's copy stays behind: east is fenced and
	// follows west.
	westVK, west = member("west", "west", 2)
	r.reconcileHomeEpoch(ctx, westVK, west, []*cluster.Node{westNode}, nil, nil)
	r.reconcileHomeEpoch(ctx, eastVK, east, []*cluster.Node{eastNode}, nil, nil)
	if !west.home() {
		t.Error("west, promoted, is not the home")
	}
	if east.home() || !east.fenced || east.effectiveHome() != "west" {
		t.Errorf("stale east: home %t fenced %t effective %s", east.home(), east.fenced, east.effectiveHome())
	}

	// East's copy catches up: it is a satellite, no longer fenced.
	eastVK, east = member("east", "west", 2)
	r.reconcileHomeEpoch(ctx, eastVK, east, []*cluster.Node{eastNode}, nil, nil)
	if east.home() || east.fenced {
		t.Errorf("updated east: home %t fenced %t", east.home(), east.fenced)
	}
}
