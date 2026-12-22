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
	"hyperspike.io/valkey-operator/internal/resources"
)

// TestInternalUsersLiveDocker gives a primary and its replica, started from
// an auth.conf from before the internal users, the users live: replication
// must move to _replication without breaking, and _operator must work. A node
// without the users must refuse _operator with WRONGPASS, which is what
// getClient heals on.
//
// It needs Docker: VALKEY_DOCKER_TEST=1 go test ./internal/controller -run Docker
func TestInternalUsersLiveDocker(t *testing.T) { // nolint:gocyclo
	if os.Getenv("VALKEY_DOCKER_TEST") == "" {
		t.Skip("set VALKEY_DOCKER_TEST=1 to run against Valkey in Docker")
	}
	image := os.Getenv("VALKEY_TEST_IMAGE")
	if image == "" {
		image = "valkey/valkey:9"
	}
	ctx := context.Background()
	suffix := time.Now().UnixNano()
	network := fmt.Sprintf("vk-users-test-%d", suffix)
	primary, replica := network+"-p", network+"-r"
	t.Cleanup(func() {
		_ = exec.Command("docker", "rm", "-f", primary, replica).Run()
		_ = exec.Command("docker", "network", "rm", network).Run()
	})
	if out, err := exec.Command("docker", "network", "create", network).CombinedOutput(); err != nil {
		t.Fatalf("docker network: %v: %s", err, out)
	}
	const password = "client-pw"
	dial := func(name, user, pw string, args ...string) valkeyClient.Client {
		t.Helper()
		run := append([]string{"run", "-d", "--name", name, "--network", network, "-p", "127.0.0.1::6379", image,
			"valkey-server", "--requirepass", password, "--primaryauth", password}, args...)
		if out, err := exec.Command("docker", run...).CombinedOutput(); err != nil {
			t.Fatalf("docker run: %v: %s", err, out)
		}
		out, err := exec.Command("docker", "port", name, "6379/tcp").Output()
		if err != nil {
			t.Fatalf("docker port: %v", err)
		}
		addr := strings.TrimSpace(strings.Split(string(out), "\n")[0])
		deadline := time.Now().Add(30 * time.Second)
		for {
			vc, err := valkeyClient.NewClient(valkeyClient.ClientOption{InitAddress: []string{addr}, ForceSingleClient: true,
				DisableCache: true, Username: user, Password: pw})
			if err == nil {
				return vc
			}
			if time.Now().After(deadline) {
				t.Fatalf("valkey did not start: %v", err)
			}
			time.Sleep(200 * time.Millisecond)
		}
	}
	pc := dial(primary, "", password)
	defer pc.Close()
	rc := dial(replica, "", password, "--replicaof", primary, "6379")
	defer rc.Close()
	linkUp := func() bool {
		s, err := rc.Do(ctx, rc.B().Info().Section("replication").Build()).ToString()
		return err == nil && strings.Contains(s, "master_link_status:up")
	}
	waitLink := func(what string) {
		t.Helper()
		deadline := time.Now().Add(30 * time.Second)
		for !linkUp() {
			if time.Now().After(deadline) {
				t.Fatalf("replication is down %s", what)
			}
			time.Sleep(200 * time.Millisecond)
		}
	}
	waitLink("before the users")

	internal, err := newInternalPasswords(&hyperv1.Valkey{})
	if err != nil {
		t.Fatal(err)
	}
	for _, vc := range []valkeyClient.Client{pc, rc} {
		if err := setInternalUsers(ctx, vc, internal); err != nil {
			t.Fatal(err)
		}
	}
	for _, vc := range []valkeyClient.Client{pc, rc} {
		if err := replicateAsInternalUser(ctx, vc, internal); err != nil {
			t.Fatal(err)
		}
	}
	// A new link must authenticate as _replication.
	if err := rc.Do(ctx, rc.B().ClientKill().TypeMaster().Build()).Error(); err != nil {
		t.Logf("CLIENT KILL TYPE MASTER: %v", err)
	}
	if err := pc.Do(ctx, pc.B().ClientKill().TypeReplica().Build()).Error(); err != nil {
		t.Fatal(err)
	}
	time.Sleep(time.Second)
	waitLink("after the move to " + resources.ReplicationUser)
	s, err := pc.Do(ctx, pc.B().ClientList().TypeReplica().Build()).ToString()
	if err != nil || !strings.Contains(s, "user="+resources.ReplicationUser) {
		t.Errorf("the replica isn't authenticated as %s: %q, %v", resources.ReplicationUser, s, err)
	}
	// The default user's password no longer matters to replication.
	if err := pc.Do(ctx, pc.B().AclSetuser().Username("default").Rule("resetpass", ">other").Build()).Error(); err != nil {
		t.Fatal(err)
	}
	if err := pc.Do(ctx, pc.B().ClientKill().TypeReplica().Build()).Error(); err != nil {
		t.Fatal(err)
	}
	time.Sleep(time.Second)
	waitLink("after the default user's password changed")

	// _operator works; _exporter reads but can't write.
	out, err := exec.Command("docker", "port", primary, "6379/tcp").Output()
	if err != nil {
		t.Fatal(err)
	}
	addr := strings.TrimSpace(strings.Split(string(out), "\n")[0])
	op, err := valkeyClient.NewClient(valkeyClient.ClientOption{InitAddress: []string{addr}, ForceSingleClient: true,
		DisableCache: true, Username: resources.OperatorUser, Password: internal.Operator})
	if err != nil {
		t.Fatalf("dialling as %s: %v", resources.OperatorUser, err)
	}
	if err := op.Do(ctx, op.B().ConfigGet().Parameter("maxmemory").Build()).Error(); err != nil {
		t.Errorf("%s can't CONFIG GET: %v", resources.OperatorUser, err)
	}
	op.Close()
	ex, err := valkeyClient.NewClient(valkeyClient.ClientOption{InitAddress: []string{addr}, ForceSingleClient: true,
		DisableCache: true, Username: resources.ExporterUser, Password: internal.Exporter})
	if err != nil {
		t.Fatalf("dialling as %s: %v", resources.ExporterUser, err)
	}
	if err := ex.Do(ctx, ex.B().Info().Build()).Error(); err != nil {
		t.Errorf("%s can't INFO: %v", resources.ExporterUser, err)
	}
	if err := ex.Do(ctx, ex.B().Set().Key("k").Value("v").Build()).Error(); err == nil {
		t.Errorf("%s can write", resources.ExporterUser)
	}
	ex.Close()

	// A node from before the users refuses _operator as getClient expects.
	out, err = exec.Command("docker", "port", replica, "6379/tcp").Output()
	if err != nil {
		t.Fatal(err)
	}
	if err := rc.Do(ctx, rc.B().AclDeluser().Username(resources.OperatorUser).Build()).Error(); err != nil {
		t.Fatal(err)
	}
	raddr := strings.TrimSpace(strings.Split(string(out), "\n")[0])
	_, err = valkeyClient.NewClient(valkeyClient.ClientOption{InitAddress: []string{raddr}, ForceSingleClient: true,
		DisableCache: true, Username: resources.OperatorUser, Password: internal.Operator})
	if !wrongPassword(err) {
		t.Errorf("dialling a node without %s: %v, want WRONGPASS", resources.OperatorUser, err)
	}
}
