package controller

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	valkeyClient "github.com/valkey-io/valkey-go"

	hyperv1 "hyperspike.io/valkey-operator/api/v1"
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
	vc := startDockerValkey(t, image, "")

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
	set, err := applyLive(ctx, vc, settings)
	if err != nil {
		t.Fatalf("applying %v: %v", settings, err)
	}
	if len(set) == 0 {
		t.Error("set nothing")
	}
	again, err := applyLive(ctx, vc, settings)
	if err != nil || len(again) > 0 {
		t.Errorf("a second pass set %v (%v): their values don't read back as written", again, err)
	}

	// A refused value holds back none of those after it.
	set, err = setLive(ctx, vc, []resources.LiveSetting{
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

// applyLive sets on one node each setting whose value differs from what it
// runs, as liveConfigPhase does for a first apply, and returns the
// directives it set.
func applyLive(ctx context.Context, vc valkeyClient.Client, settings []resources.LiveSetting) ([]string, error) {
	n, err := readNodeLive(ctx, vc, time.Now())
	if err != nil {
		return nil, err
	}
	return setLive(ctx, vc, checkNode("node", n, "", settings, nil).set)
}

// startDockerValkey runs Valkey in Docker, from conf if it isn't empty, and
// returns a client to it, closed when the test ends.
func startDockerValkey(t *testing.T, image, conf string) valkeyClient.Client {
	t.Helper()
	ctx := context.Background()
	name := fmt.Sprintf("vk-liveconfig-test-%d", time.Now().UnixNano())
	t.Cleanup(func() { _ = exec.Command("docker", "rm", "-f", name).Run() })
	args := []string{"run", "-d", "--name", name, "-p", "127.0.0.1::6379"}
	if conf != "" {
		path := filepath.Join(t.TempDir(), "valkey.conf")
		if err := os.WriteFile(path, []byte(conf), 0o644); err != nil {
			t.Fatal(err)
		}
		args = append(args, "-v", path+":/etc/valkey/valkey.conf:ro", image, "valkey-server", "/etc/valkey/valkey.conf")
	} else {
		args = append(args, image)
	}
	out, err := exec.Command("docker", args...).CombinedOutput()
	if err != nil {
		t.Fatalf("docker run: %v: %s", err, out)
	}
	out, err = exec.Command("docker", "port", name, "6379/tcp").Output()
	if err != nil {
		logs, _ := exec.Command("docker", "logs", name).CombinedOutput()
		t.Fatalf("docker port: %v: %s", err, logs)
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
			logs, _ := exec.Command("docker", "logs", name).CombinedOutput()
			t.Fatalf("valkey did not start: %v: %s", err, logs)
		}
		time.Sleep(200 * time.Millisecond)
	}
	t.Cleanup(vc.Close)
	return vc
}

// TestStartValuesDocker checks against real Valkeys, started from the
// operator's valkey.conf, that each runs the live directives at the value
// resources.StartValue expects, so a new node is not reported as drift; and
// that a CONFIG SET made by hand is.
//
// It needs Docker: VALKEY_DOCKER_TEST=1 go test ./internal/controller -run Docker
func TestStartValuesDocker(t *testing.T) {
	if os.Getenv("VALKEY_DOCKER_TEST") == "" {
		t.Skip("set VALKEY_DOCKER_TEST=1 to run against Valkey in Docker")
	}
	images := strings.Fields(os.Getenv("VALKEY_TEST_IMAGES"))
	if len(images) == 0 {
		images = []string{"valkey/valkey:7.2", "valkey/valkey:8.0", "valkey/valkey:8.1", "valkey/valkey:9"}
	}
	valkey := &hyperv1.Valkey{}
	valkey.Spec.Standalone = true
	conf, err := resources.ValkeyConf(valkey, resources.PersistenceConf{Save: `""`, AppendOnly: "no", AppendFsync: "everysec"})
	if err != nil {
		t.Fatal(err)
	}
	// Without a password, protected mode turns away the test's connection
	// through Docker's port forward.
	conf += "\nprotected-mode no\n"
	ctx := context.Background()
	for _, image := range images {
		t.Run(image, func(t *testing.T) {
			vc := startDockerValkey(t, image, conf)
			n, err := readNodeLive(ctx, vc, time.Now())
			if err != nil {
				t.Fatal(err)
			}
			if n.major == 0 || n.started.IsZero() {
				t.Errorf("read no version or start time: %+v", n)
			}
			if c := checkNode("node", n, "", nil, nil); len(c.drift) > 0 {
				t.Errorf("a new node drifted: %+v", c.drift)
			}
			if err := vc.Do(ctx, vc.B().ConfigSet().ParameterValue().ParameterValue("maxmemory-policy", "allkeys-lru").Build()).Error(); err != nil {
				t.Fatal(err)
			}
			if n, err = readNodeLive(ctx, vc, time.Now()); err != nil {
				t.Fatal(err)
			}
			want := []hyperv1.ConfigDrift{{Pod: "node", Directive: "maxmemory-policy", Expected: "noeviction", Live: "allkeys-lru"}}
			if c := checkNode("node", n, "", nil, nil); !slices.Equal(c.drift, want) {
				t.Errorf("drift = %+v, want %+v", c.drift, want)
			}
		})
	}
}
