package controller

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"slices"
	"strings"
	"testing"
	"time"

	valkeyClient "github.com/valkey-io/valkey-go"

	"hyperspike.io/valkey-operator/internal/resources"
)

// TestLiveDirectivesDocker checks against a real Valkey that every live
// directive can be set at runtime, and that a value once set reads back as
// the same, so a reconcile doesn't set it again each time.
//
// It needs Docker: VALKEY_DOCKER_TEST=1 go test ./internal/controller -run Docker
func TestLiveDirectivesDocker(t *testing.T) {
	if os.Getenv("VALKEY_DOCKER_TEST") == "" {
		t.Skip("set VALKEY_DOCKER_TEST=1 to run against Valkey in Docker")
	}
	image := os.Getenv("VALKEY_TEST_IMAGE")
	if image == "" {
		image = "valkey/valkey:9"
	}
	ctx := context.Background()
	name := fmt.Sprintf("vk-liveconfig-test-%d", time.Now().UnixNano())
	t.Cleanup(func() { _ = exec.Command("docker", "rm", "-f", name).Run() })
	out, err := exec.Command("docker", "run", "-d", "--name", name, "-p", "127.0.0.1::6379", image).CombinedOutput()
	if err != nil {
		t.Fatalf("docker run: %v: %s", err, out)
	}
	out, err = exec.Command("docker", "port", name, "6379/tcp").Output()
	if err != nil {
		t.Fatalf("docker port: %v", err)
	}
	addr := strings.TrimSpace(strings.Split(string(out), "\n")[0])
	var vc valkeyClient.Client
	deadline := time.Now().Add(30 * time.Second)
	for {
		vc, err = valkeyClient.NewClient(valkeyClient.ClientOption{InitAddress: []string{addr}, ForceSingleClient: true, DisableCache: true})
		if err == nil && vc.Do(ctx, vc.B().Ping().Build()).Error() == nil {
			break
		}
		if vc != nil {
			vc.Close()
		}
		if time.Now().After(deadline) {
			t.Fatalf("valkey did not start: %v", err)
		}
		time.Sleep(200 * time.Millisecond)
	}
	defer vc.Close()

	// A value other than the default for each, as a user would write it.
	values := map[string]string{
		"active-expire-effort":        "2",
		"activedefrag":                "no",
		"busy-reply-threshold":        "6000",
		"client-query-buffer-limit":   "2gb",
		"hash-max-listpack-entries":   "256",
		"hash-max-listpack-value":     "128",
		"hz":                          "20",
		"latency-monitor-threshold":   "100",
		"lazyfree-lazy-eviction":      "yes",
		"lazyfree-lazy-expire":        "yes",
		"lazyfree-lazy-server-del":    "yes",
		"lazyfree-lazy-user-del":      "yes",
		"lazyfree-lazy-user-flush":    "yes",
		"list-max-listpack-size":      "-3",
		"maxclients":                  "5000",
		"maxmemory":                   "256mb",
		"maxmemory-eviction-tenacity": "20",
		"maxmemory-policy":            "allkeys-lru",
		"maxmemory-samples":           "10",
		"notify-keyspace-events":      "Ex",
		"proto-max-bulk-len":          "256mb",
		"repl-backlog-size":           "16mb",
		"set-max-intset-entries":      "1024",
		"set-max-listpack-entries":    "256",
		"slowlog-log-slower-than":     "5000",
		"slowlog-max-len":             "256",
		"tcp-keepalive":               "60",
		"timeout":                     "300",
		"zset-max-listpack-entries":   "256",
		"zset-max-listpack-value":     "128",
	}
	var settings []resources.LiveSetting
	for _, d := range resources.LiveDirectives {
		v, ok := values[d]
		if !ok {
			t.Errorf("no test value for %s", d)
			continue
		}
		settings = append(settings, resources.LiveSetting{Directive: d, Value: v})
	}
	set, err := applyLiveSettings(ctx, vc, settings)
	if err != nil {
		t.Fatalf("applying %v: %v", settings, err)
	}
	if len(set) == 0 {
		t.Error("set nothing")
	}
	again, err := applyLiveSettings(ctx, vc, settings)
	if err != nil || len(again) > 0 {
		t.Errorf("a second pass set %v (%v): their values don't read back as written", again, err)
	}

	// A refused value holds back none of those after it.
	set, err = applyLiveSettings(ctx, vc, []resources.LiveSetting{
		{Directive: "maxmemory-policy", Value: "nonsense"},
		{Directive: "timeout", Value: "301"},
		{Directive: "hz", Value: "nonsense"},
		{Directive: "tcp-keepalive", Value: "61"},
	})
	if !slices.Equal(set, []string{"timeout", "tcp-keepalive"}) {
		t.Errorf("set %v next to refused values", set)
	}
	if err == nil || !strings.Contains(err.Error(), "maxmemory-policy") || !strings.Contains(err.Error(), "hz") {
		t.Errorf("error doesn't name both refused settings: %v", err)
	}
}
