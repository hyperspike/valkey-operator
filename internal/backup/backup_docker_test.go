package backup

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/minio/minio-go/v7"
	"github.com/minio/minio-go/v7/pkg/credentials"
)

func dockerRun(t *testing.T, name string, args ...string) string {
	t.Helper()
	run := append([]string{"run", "-d", "--name", name}, args...)
	if out, err := exec.Command("docker", run...).CombinedOutput(); err != nil {
		t.Fatalf("docker run: %v: %s", err, out)
	}
	t.Cleanup(func() { _ = exec.Command("docker", "rm", "-f", name).Run() })
	var port string
	for i := 0; i < 50; i++ {
		out, err := exec.Command("docker", "port", name).Output()
		if err == nil && len(out) > 0 {
			port = strings.TrimSpace(strings.Split(strings.Split(string(out), "\n")[0], " -> ")[1])
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	return port
}

func valkeyCLI(t *testing.T, name string, args ...string) string {
	t.Helper()
	out, err := exec.Command("docker", append([]string{"exec", name, "valkey-cli", "--no-auth-warning", "-a", "client-pw"}, args...)...).CombinedOutput()
	if err != nil {
		t.Fatalf("valkey-cli %v: %v: %s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

// TestBackupRestoreDocker backs a cluster node up to an S3-compatible store as _replication,
// with disk-based and diskless sync, restores it into an empty directory,
// and starts a node from it with appendonly on and off: every key must come
// back, and the node must own the slots of its keys.
//
// It needs Docker: VALKEY_DOCKER_TEST=1 go test ./internal/backup -run Docker
func TestBackupRestoreDocker(t *testing.T) { // nolint:gocyclo
	if os.Getenv("VALKEY_DOCKER_TEST") == "" {
		t.Skip("set VALKEY_DOCKER_TEST=1 to run against Valkey in Docker")
	}
	image := os.Getenv("VALKEY_TEST_IMAGE")
	if image == "" {
		image = "valkey/valkey:9"
	}
	ctx := context.Background()
	suffix := time.Now().UnixNano()

	// RustFS, an S3-compatible store; MinIO no longer publishes images.
	s3 := dockerRun(t, fmt.Sprintf("vk-backup-s3-%d", suffix), "-p", "127.0.0.1::9000",
		"-e", "RUSTFS_ACCESS_KEY=backup", "-e", "RUSTFS_SECRET_KEY=backup-secret", "rustfs/rustfs")
	t.Setenv(EnvS3Endpoint, s3)
	t.Setenv(EnvS3Bucket, "backups")
	t.Setenv(EnvS3Insecure, "true")
	t.Setenv("AWS_ACCESS_KEY_ID", "backup")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "backup-secret")
	mc, err := minio.New(s3, &minio.Options{Creds: credentials.NewStaticV4("backup", "backup-secret", "")})
	if err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(30 * time.Second)
	for {
		if err = mc.MakeBucket(ctx, "backups", minio.MakeBucketOptions{}); err == nil || time.Now().After(deadline) {
			break
		}
		time.Sleep(500 * time.Millisecond)
	}
	if err != nil {
		t.Fatalf("making the bucket: %v", err)
	}
	store, err := StoreFromEnv()
	if err != nil {
		t.Fatal(err)
	}

	for _, diskless := range []string{"no", "yes"} {
		t.Run("diskless-"+diskless, func(t *testing.T) {
			src := fmt.Sprintf("vk-backup-src-%s-%d", diskless, suffix)
			addr := dockerRun(t, src, "-p", "127.0.0.1::6379", image, "valkey-server", "--cluster-enabled", "yes",
				"--requirepass", "client-pw", "--repl-diskless-sync", diskless, "--repl-diskless-sync-delay", "0")
			time.Sleep(time.Second)
			valkeyCLI(t, src, "acl", "setuser", "_replication", "on", ">repl-pw", "-@all", "+psync", "+sync", "+replconf", "+ping")
			valkeyCLI(t, src, "cluster", "addslotsrange", "0", "16383")
			for i := 0; !strings.Contains(valkeyCLI(t, src, "cluster", "info"), "cluster_state:ok"); i++ {
				if i > 100 {
					t.Fatal("the cluster never got to state ok")
				}
				time.Sleep(100 * time.Millisecond)
			}
			var load bytes.Buffer
			for i := range 2000 {
				fmt.Fprintf(&load, "SET k%d v%d\n", i, i)
			}
			cmd := exec.Command("docker", "exec", "-i", src, "valkey-cli", "--no-auth-warning", "-a", "client-pw")
			cmd.Stdin = &load
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("loading keys: %v: %s", err, out)
			}
			if n := valkeyCLI(t, src, "dbsize"); n != "2000" {
				t.Fatalf("loaded %s keys", n)
			}

			// The default user's password must not do: the Job only has
			// _replication's.
			key := fmt.Sprintf("test/%s/shard-0.rdb", diskless)
			if _, err := Run(ctx, store, []Target{{Index: 0, Addr: addr, Key: key}},
				Credentials{User: "_replication", Password: "wrong"}); err == nil {
				t.Fatal("a backup with a wrong password succeeded")
			}
			res, err := Run(ctx, store, []Target{{Index: 0, Addr: addr, Key: key}},
				Credentials{User: "_replication", Password: "repl-pw"})
			if err != nil {
				t.Fatal(err)
			}
			if len(res) != 1 || res[0].Bytes < 1000 {
				t.Fatalf("results %+v", res)
			}

			for _, aof := range []string{"no", "yes"} {
				dir := t.TempDir()
				if err := os.Chmod(dir, 0o777); err != nil {
					t.Fatal(err)
				}
				pod := "restored-0"
				msg, err := Restore(ctx, store, `["`+key+`"]`, pod, "", dir)
				if err != nil || !strings.HasPrefix(msg, "restored shard 0") {
					t.Fatalf("restore: %q, %v", msg, err)
				}
				if msg, _ := Restore(ctx, store, `["`+key+`"]`, pod, "", dir); !strings.Contains(msg, "already has") {
					t.Fatalf("restored over existing data: %q", msg)
				}
				if msg, _ := Restore(ctx, store, `["`+key+`"]`, "restored-1", "", t.TempDir()); !strings.Contains(msg, "starts empty") {
					t.Fatalf("pod 1 of 1 shard restored: %q", msg)
				}
				_ = exec.Command("chmod", "-R", "a+rwX", dir).Run()
				dst := fmt.Sprintf("vk-backup-dst-%s-%s-%d", diskless, aof, suffix)
				dockerRun(t, dst, "-p", "127.0.0.1::6379", "-v", dir+":/data", image, "valkey-server", "--dir", "/data",
					"--cluster-enabled", "yes", "--appendonly", aof, "--requirepass", "client-pw",
					// Alone, it owns only the slots of its keys.
					"--cluster-allow-reads-when-down", "yes")
				var dbsize string
				for range 50 {
					out, err := exec.Command("docker", "exec", dst, "valkey-cli", "--no-auth-warning", "-a", "client-pw", "dbsize").Output()
					if dbsize = strings.TrimSpace(string(out)); err == nil && dbsize == "2000" {
						break
					}
					time.Sleep(200 * time.Millisecond)
				}
				if dbsize != "2000" {
					t.Fatalf("appendonly %s: restored node has %q keys", aof, dbsize)
				}
				if got := valkeyCLI(t, dst, "get", "k1234"); got != "v1234" {
					t.Fatalf("appendonly %s: k1234 = %q", aof, got)
				}
				if info := valkeyCLI(t, dst, "cluster", "info"); !strings.Contains(info, "cluster_slots_assigned:") ||
					strings.Contains(info, "cluster_slots_assigned:0\r") {
					t.Fatalf("appendonly %s: the restored node owns no slots: %s", aof, info)
				}
			}
		})
	}
}
