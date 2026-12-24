/*
Copyright 2024.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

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

	"hyperspike.io/valkey-operator/internal/cluster"
)

// TestStandaloneCommandsDocker runs the commands of the operator's failover
// (REPLICAOF, FAILOVER TO, CLIENT KILL) against two Valkey servers.
func TestStandaloneCommandsDocker(t *testing.T) {
	if os.Getenv("VALKEY_DOCKER_TEST") == "" {
		t.Skip("set VALKEY_DOCKER_TEST=1 to run against Valkey in Docker")
	}
	image := os.Getenv("VALKEY_TEST_IMAGE")
	if image == "" {
		image = "valkey/valkey:9"
	}
	ctx := context.Background()
	suffix := time.Now().UnixNano()
	network := fmt.Sprintf("vk-failover-test-%d", suffix)
	if out, err := exec.Command("docker", "network", "create", network).CombinedOutput(); err != nil {
		t.Fatalf("docker network create: %v: %s", err, out)
	}
	t.Cleanup(func() { _ = exec.Command("docker", "network", "rm", network).Run() })

	conns := map[string]cluster.Conn{}
	for _, name := range []string{"a", "b"} {
		c := fmt.Sprintf("vk-failover-test-%s-%d", name, suffix)
		t.Cleanup(func() { _ = exec.Command("docker", "rm", "-f", c).Run() })
		out, err := exec.Command("docker", "run", "-d", "--name", c, "--network", network, "-p", "127.0.0.1::6379",
			image, "valkey-server", "--replica-announce-ip", c).CombinedOutput()
		if err != nil {
			t.Fatalf("docker run: %v: %s", err, out)
		}
		out, err = exec.Command("docker", "port", c, "6379/tcp").Output()
		if err != nil {
			t.Fatalf("docker port: %v", err)
		}
		addr := strings.TrimSpace(strings.Split(string(out), "\n")[0])
		var vc valkeyClient.Client
		deadline := time.Now().Add(20 * time.Second)
		for {
			vc, err = valkeyClient.NewClient(valkeyClient.ClientOption{InitAddress: []string{addr}, ForceSingleClient: true, DisableCache: true})
			if err == nil {
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("connecting to %s: %v", c, err)
			}
			time.Sleep(200 * time.Millisecond)
		}
		t.Cleanup(vc.Close)
		conns[c] = cluster.NewConn(vc, func() {})
		conns[name] = conns[c]
	}
	a, b := conns["a"], conns["b"]
	hostA, hostB := fmt.Sprintf("vk-failover-test-a-%d", suffix), fmt.Sprintf("vk-failover-test-b-%d", suffix)

	// role reads the server as the operator does (cluster.Observe).
	role := func(c cluster.Conn) *cluster.Node {
		t.Helper()
		snap, err := cluster.Observe(ctx, []cluster.Pod{{Name: "vk-0", IP: "127.0.0.1"}}, 6379, true,
			func(context.Context, string) (cluster.Conn, error) { return c, nil })
		if err != nil {
			t.Fatal(err)
		}
		n := snap.Nodes[0]
		if !n.Connected {
			t.Fatal(n.Err)
		}
		return n
	}
	waitFor := func(what string, ok func() bool) {
		t.Helper()
		deadline := time.Now().Add(20 * time.Second)
		for !ok() {
			if time.Now().After(deadline) {
				t.Fatalf("timed out waiting for %s", what)
			}
			time.Sleep(200 * time.Millisecond)
		}
	}

	if err := b.ReplicaOf(ctx, hostA, 6379); err != nil {
		t.Fatalf("REPLICAOF: %v", err)
	}
	waitFor("b to sync with a", func() bool { n := role(b); return n.Synced && n.PrimaryHost == hostA })
	if n := role(a); n.Role != cluster.RolePrimary || n.PrimaryOffset <= 0 {
		t.Fatalf("a: role %q, offset %d", n.Role, n.PrimaryOffset)
	}

	// A client of a, subscribed: CLIENT KILL drops it after the handover.
	sub := exec.Command("docker", "exec", hostA, "valkey-cli", "SUBSCRIBE", "ch") // #nosec G204
	if err := sub.Start(); err != nil {
		t.Fatal(err)
	}
	if err := a.FailoverTo(ctx, hostB, 6379, 5*time.Second); err != nil {
		t.Fatalf("FAILOVER TO: %v", err)
	}
	waitFor("b to be the primary", func() bool { return role(b).Role == cluster.RolePrimary })
	waitFor("a to replicate b", func() bool { n := role(a); return n.Role == cluster.RoleReplica && n.PrimaryHost == hostB })
	if err := a.KillClients(ctx); err != nil {
		t.Fatalf("CLIENT KILL: %v", err)
	}
	done := make(chan error, 1)
	go func() { done <- sub.Wait() }()
	select {
	case err := <-done:
		t.Logf("the subscriber was disconnected: %v", err)
	case <-time.After(10 * time.Second):
		_ = sub.Process.Kill()
		t.Fatal("the subscriber was not disconnected")
	}
	// The operator's own connection survives (SKIPME).
	if n := role(a); n.Role != cluster.RoleReplica {
		t.Fatalf("a: role %q", n.Role)
	}

	if err := a.ReplicaOf(ctx, "", 0); err != nil {
		t.Fatalf("REPLICAOF NO ONE: %v", err)
	}
	if n := role(a); n.Role != cluster.RolePrimary {
		t.Fatalf("a after REPLICAOF NO ONE: role %q", n.Role)
	}
}
