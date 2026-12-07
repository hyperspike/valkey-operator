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

	hyperv1 "hyperspike.io/valkey-operator/api/v1"
)

// TestPersistenceSwitchKeepsData runs the persistence switch against a real
// Valkey and restarts it, both in the middle of a switch (with the old
// valkey.conf, as a pod that crashes then would) and after it (with the new
// one). Restarting a node straight into a new mode loses its data, which is
// what the two-phase switch exists to prevent.
//
// It needs Docker: VALKEY_DOCKER_TEST=1 go test ./internal/controller -run Docker
func TestPersistenceSwitchKeepsDataDocker(t *testing.T) { // nolint:gocyclo
	if os.Getenv("VALKEY_DOCKER_TEST") == "" {
		t.Skip("set VALKEY_DOCKER_TEST=1 to run against Valkey in Docker")
	}
	image := os.Getenv("VALKEY_TEST_IMAGE")
	if image == "" {
		image = "valkey/valkey:9"
	}
	ctx := context.Background()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o777); err != nil { // nolint:gosec // the container runs as another uid
		t.Fatal(err)
	}
	name := fmt.Sprintf("vk-persistence-test-%d", time.Now().UnixNano())
	t.Cleanup(func() { _ = exec.Command("docker", "rm", "-f", name).Run() })

	var vc valkeyClient.Client
	start := func(c persistenceConfig) {
		t.Helper()
		if vc != nil {
			vc.Close()
		}
		_ = exec.Command("docker", "rm", "-f", name).Run()
		out, err := exec.Command("docker", "run", "-d", "--name", name, "-p", "127.0.0.1::6379", "-v", dir+":/data", image,
			"valkey-server", "--dir", "/data", "--save", c.save, "--appendonly", yesNo(c.appendOnly), "--appendfsync", c.fsync).CombinedOutput()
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
			vc, err = valkeyClient.NewClient(valkeyClient.ClientOption{InitAddress: []string{addr}, ForceSingleClient: true, DisableCache: true})
			if err == nil && vc.Do(ctx, vc.B().Ping().Build()).Error() == nil {
				info, _ := persistenceInfo(ctx, vc)
				if info["loading"] == "0" {
					return
				}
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
	set := func(keys ...string) {
		t.Helper()
		for _, k := range keys {
			if err := vc.Do(ctx, vc.B().Set().Key(k).Value("v").Build()).Error(); err != nil {
				t.Fatal(err)
			}
		}
	}
	expectKeys := func(when string, keys ...string) {
		t.Helper()
		for _, k := range keys {
			if v, err := vc.Do(ctx, vc.B().Get().Key(k).Build()).ToString(); err != nil || v != "v" {
				t.Errorf("%s: key %s lost (%q, %v)", when, k, v, err)
			}
		}
	}
	// saveNow puts every key written so far in dump.rdb. The operator only
	// needs a snapshot newer than the switch; the test needs this one.
	saveNow := func() {
		t.Helper()
		deadline := time.Now().Add(30 * time.Second)
		for {
			info, err := persistenceInfo(ctx, vc)
			if err != nil {
				t.Fatal(err)
			}
			if info["rdb_bgsave_in_progress"] == "0" && info["aof_rewrite_in_progress"] == "0" {
				break
			}
			if time.Now().After(deadline) {
				t.Fatal("background save did not finish")
			}
			time.Sleep(50 * time.Millisecond)
		}
		if err := vc.Do(ctx, vc.B().Save().Build()).Error(); err != nil {
			t.Fatal(err)
		}
	}
	// sw is the switch progress reconcilePersistence keeps in status.
	var sw *hyperv1.PersistenceSwitchStatus
	prepare := func(to persistenceConfig) {
		t.Helper()
		deadline := time.Now().Add(30 * time.Second)
		for {
			waiting, err := prepareNodes(ctx, map[string]valkeyClient.Client{"node": vc}, to, sw)
			if err != nil {
				t.Fatal(err)
			}
			if waiting == "" {
				return
			}
			if time.Now().After(deadline) {
				t.Fatalf("still waiting for %s", waiting)
			}
			time.Sleep(100 * time.Millisecond)
		}
	}
	// phaseOne mirrors reconcilePersistence up to the status update.
	phaseOne := func(to persistenceConfig) {
		t.Helper()
		sw = &hyperv1.PersistenceSwitchStatus{}
		prepare(to)
	}
	// phaseTwo mirrors reconcilePersistence after valkey.conf changed: it
	// prepares the nodes again, then turns off the old settings.
	phaseTwo := func(to persistenceConfig) {
		t.Helper()
		prepare(to)
		live, err := getLivePersistence(ctx, vc)
		if err != nil {
			t.Fatal(err)
		}
		if err := configSet(ctx, vc, disableSettings(live, to)); err != nil {
			t.Fatal(err)
		}
		if live, err = getLivePersistence(ctx, vc); err != nil {
			t.Fatal(err)
		}
		if live != to {
			t.Fatalf("live config %+v, want %+v", live, to)
		}
	}
	cfg := func(mode hyperv1.PersistenceMode) persistenceConfig {
		return persistenceConfigFor(normalizePersistence(&hyperv1.PersistenceSpec{Mode: mode}))
	}
	rdb, aof, both, none := cfg(hyperv1.PersistenceRDB), cfg(hyperv1.PersistenceAOF), cfg(hyperv1.PersistenceRDBAndAOF),
		cfg(hyperv1.PersistenceNone)

	// A legacy node: RDB with the default rules, data already snapshotted.
	start(rdb)
	set("k1")
	saveNow()

	// rdb -> aof.
	phaseOne(aof)
	set("k2")
	// Crash mid-switch: valkey.conf still says rdb, and the RDB rules are
	// still live, so this restart behaves as an RDB node does. Take the
	// snapshot an RDB node would eventually take.
	saveNow()
	start(rdb)
	expectKeys("restart during rdb->aof", "k1", "k2")
	phaseOne(aof)
	// Crash after status changed but before the pod sees the new
	// valkey.conf: it comes back with the old one and without the AOF.
	// Phase two must turn the AOF back on before it turns snapshots off.
	saveNow()
	start(rdb)
	phaseTwo(aof)
	set("k3")
	start(aof)
	expectKeys("restart after rdb->aof", "k1", "k2", "k3")

	// aof -> rdb.
	phaseOne(rdb)
	set("k4")
	start(aof) // crash mid-switch: valkey.conf still says aof
	expectKeys("restart during aof->rdb", "k1", "k2", "k3", "k4")
	phaseOne(rdb)
	phaseTwo(rdb)
	set("k5")
	saveNow()
	start(rdb)
	expectKeys("restart after aof->rdb", "k1", "k2", "k3", "k4", "k5")

	// rdb -> rdb+aof.
	phaseOne(both)
	phaseTwo(both)
	set("k6")
	start(both)
	expectKeys("restart after rdb->rdb+aof", "k1", "k2", "k3", "k4", "k5", "k6")

	// rdb+aof -> none: the snapshot taken at the switch has every key, so a
	// node restarted later does not load an older dump.rdb.
	phaseOne(none)
	phaseTwo(none)
	start(none)
	expectKeys("restart after rdb+aof->none", "k1", "k2", "k3", "k4", "k5", "k6")

	// A snapshot slower than one call's timeout is waited for across calls,
	// not started again on each.
	if err := configSet(ctx, vc, [][2]string{{"rdb-key-save-delay", "500000"}}); err != nil {
		t.Fatal(err)
	}
	before, _, _, err := rdbSaves(ctx, vc)
	if err != nil {
		t.Fatal(err)
	}
	tracked := map[string]hyperv1.PersistenceSnapshotStatus{}
	clients := map[string]valkeyClient.Client{"node": vc}
	deadline := time.Now().Add(30 * time.Second)
	for {
		done, err := snapshot(ctx, clients, tracked, 50*time.Millisecond)
		if err != nil {
			t.Fatal(err)
		}
		if done {
			info, err := persistenceInfo(ctx, vc)
			if err != nil {
				t.Fatal(err)
			}
			if info["rdb_bgsave_in_progress"] != "0" {
				t.Fatal("snapshot reported done while the save is still running")
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("slow snapshot never counted")
		}
		// The gap between reconciles, long enough for a save to end in it.
		time.Sleep(time.Second)
	}
	after, _, _, err := rdbSaves(ctx, vc)
	if err != nil {
		t.Fatal(err)
	}
	if after != before+1 {
		t.Errorf("took %d snapshots, want 1", after-before)
	}
}
