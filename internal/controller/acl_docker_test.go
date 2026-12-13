package controller

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	valkeyClient "github.com/valkey-io/valkey-go"

	"hyperspike.io/valkey-operator/internal/resources"
)

// TestACLFileDocker runs a node on the ACL file the operator renders: it
// must start from it, load each new revision, tell a stale copy apart, and
// check a user's rules without keeping the throwaway user. A node started
// without the ACL file must say so.
//
// It needs Docker: VALKEY_DOCKER_TEST=1 go test ./internal/controller -run Docker
func TestACLFileDocker(t *testing.T) { // nolint:gocyclo
	if os.Getenv("VALKEY_DOCKER_TEST") == "" {
		t.Skip("set VALKEY_DOCKER_TEST=1 to run against Valkey in Docker")
	}
	image := os.Getenv("VALKEY_TEST_IMAGE")
	if image == "" {
		image = "valkey/valkey:9"
	}
	ctx := context.Background()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o755); err != nil { // nolint:gosec // valkey-server reads it in the container
		t.Fatal(err)
	}
	internal := resources.InternalPasswords{Operator: "op-pw", Replication: "repl-pw", Exporter: "exp-pw"}
	app := resources.ACLUser{Name: "app", Enabled: true, Hashes: []string{resources.PasswordHash("app-pw")},
		Rules: []string{"~orders:*", "&orders.*", "+@read", "+@write", "-@dangerous", "(~logs:* +get)"}}
	// The files go into the container with docker cp, whole, as the
	// kubelet swaps them: a bind mount from the host can show a node half a
	// file, or none.
	var containers []string
	put := func(name, content string) {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil { // nolint:gosec // test fixture
			t.Fatal(err)
		}
		for _, c := range containers {
			if out, err := exec.Command("docker", "cp", path, c+":/auth/"+name).CombinedOutput(); err != nil {
				t.Fatalf("docker cp: %v: %s", err, out)
			}
		}
	}
	write := func(users ...resources.ACLUser) string {
		t.Helper()
		file, rev := resources.RenderACLFile([]string{"pw"}, internal, users)
		put(resources.ACLFileKey, file)
		return rev
	}
	conf := "aclfile /auth/" + resources.ACLFileKey + "\n"
	rev1 := write(app)

	suffix := time.Now().UnixNano()
	withFile, without := fmt.Sprintf("vk-acl-test-%d", suffix), fmt.Sprintf("vk-acl-test-%d-legacy", suffix)
	t.Cleanup(func() { _ = exec.Command("docker", "rm", "-f", withFile, without).Run() })
	start := func(name, user, pw string, args ...string) valkeyClient.Client {
		t.Helper()
		create := append([]string{"create", "--name", name, "-p", "127.0.0.1::6379", image, "valkey-server"}, args...)
		if out, err := exec.Command("docker", create...).CombinedOutput(); err != nil {
			t.Fatalf("docker create: %v: %s", err, out)
		}
		put("auth.conf", conf)
		write(app)
		if out, err := exec.Command("docker", "cp", dir, name+":/auth").CombinedOutput(); err != nil {
			t.Fatalf("docker cp: %v: %s", err, out)
		}
		containers = append(containers, name)
		if out, err := exec.Command("docker", "start", name).CombinedOutput(); err != nil {
			t.Fatalf("docker start: %v: %s", err, out)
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
				logs, _ := exec.Command("docker", "logs", name).CombinedOutput()
				t.Fatalf("valkey did not start: %v\n%s", err, logs)
			}
			time.Sleep(200 * time.Millisecond)
		}
	}
	vc := start(withFile, resources.OperatorUser, internal.Operator, "--include", "/auth/auth.conf")
	defer vc.Close()

	if state, err := syncACL(ctx, vc, rev1, ""); err != nil || state != aclLoaded {
		t.Fatalf("a node started from the file doesn't run it: %v, %v", state, err)
	}
	users := func() []string {
		t.Helper()
		u, err := vc.Do(ctx, vc.B().AclUsers().Build()).AsStrSlice()
		if err != nil {
			t.Fatal(err)
		}
		return u
	}

	// A new revision is loaded.
	ops := resources.ACLUser{Name: "ops", Enabled: true, Hashes: []string{resources.PasswordHash("ops-pw")}, Rules: []string{"+@all", "~*"}}
	rev2 := write(app, ops)
	if state, err := syncACL(ctx, vc, rev2, ""); err != nil || state != aclLoaded || !slices.Contains(users(), "ops") {
		t.Fatalf("a new revision wasn't loaded: %v, %v, %v", state, err, users())
	}
	if state, err := syncACL(ctx, vc, rev2, ""); err != nil || state != aclLoaded {
		t.Fatalf("a loaded revision isn't recognized: %v, %v", state, err)
	}

	// The users work as rendered.
	for name := range vc.Nodes() {
		ac, err := valkeyClient.NewClient(valkeyClient.ClientOption{InitAddress: []string{name}, ForceSingleClient: true,
			DisableCache: true, Username: "app", Password: "app-pw"})
		if err != nil {
			t.Fatalf("app can't log in: %v", err)
		}
		if err := ac.Do(ctx, ac.B().Set().Key("orders:1").Value("x").Build()).Error(); err != nil {
			t.Errorf("app can't write its keys: %v", err)
		}
		if err := ac.Do(ctx, ac.B().Set().Key("other").Value("x").Build()).Error(); err == nil {
			t.Error("app can write another's keys")
		}
		ac.Close()
	}

	// A copy that isn't the operator's latest: loaded, but told apart, and
	// the default user gets the password a rotation gave it back.
	// The file on disk stays at rev2.
	rev3 := "0000000000000000"
	if err := vc.Do(ctx, vc.B().AclSetuser().Username("default").Rule(">rotated").Build()).Error(); err != nil {
		t.Fatal(err)
	}
	if state, err := syncACL(ctx, vc, rev3, "rotated"); err != nil || state != aclStale {
		t.Fatalf("a stale copy isn't told apart: %v, %v", state, err)
	}
	got, err := vc.Do(ctx, vc.B().AclGetuser().Username("default").Build()).AsMap()
	if err != nil {
		t.Fatal(err)
	}
	pws := got["passwords"]
	hashes, _ := pws.AsStrSlice()
	if !slices.Contains(hashes, strings.TrimPrefix(resources.PasswordHash("rotated"), "#")) {
		t.Errorf("the default user lost the rotated password: %v", hashes)
	}

	// Rules are checked on a throwaway user that is gone afterwards.
	if err := tryUserRules(ctx, vc, app.Rules); err != nil {
		t.Errorf("valid rules refused: %v", err)
	}
	err = tryUserRules(ctx, vc, []string{"+nosuchcommand"})
	var refused *rulesRefusedError
	if !errors.As(err, &refused) {
		t.Errorf("unknown command not refused: %v", err)
	}
	for _, u := range users() {
		if strings.HasPrefix(u, "_check-") {
			t.Errorf("throwaway user %s left behind", u)
		}
	}

	// A node from before the ACL file.
	legacy := start(without, "", "pw", "--requirepass", "pw")
	defer legacy.Close()
	if state, err := syncACL(ctx, legacy, rev2, ""); err != nil || state != aclNoFile {
		t.Fatalf("a node without the ACL file: %v, %v", state, err)
	}
}
