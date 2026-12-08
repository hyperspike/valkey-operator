package controller

import (
	"context"
	"fmt"
	"maps"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	valkeyClient "github.com/valkey-io/valkey-go"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	hyperv1 "hyperspike.io/valkey-operator/api/v1"
)

// startValkeyDocker runs a throwaway Valkey and returns its address.
func startValkeyDocker(t *testing.T) string {
	t.Helper()
	if os.Getenv("VALKEY_DOCKER_TEST") == "" {
		t.Skip("set VALKEY_DOCKER_TEST=1 to run against Valkey in Docker")
	}
	image := os.Getenv("VALKEY_TEST_IMAGE")
	if image == "" {
		image = "valkey/valkey:9"
	}
	name := fmt.Sprintf("vk-stream-test-%d", time.Now().UnixNano())
	t.Cleanup(func() { _ = exec.Command("docker", "rm", "-f", name).Run() })
	if out, err := exec.Command("docker", "run", "-d", "--name", name, "-p", "127.0.0.1::6379", image).CombinedOutput(); err != nil {
		t.Fatalf("docker run: %v: %s", err, out)
	}
	out, err := exec.Command("docker", "port", name, "6379/tcp").Output()
	if err != nil {
		t.Fatalf("docker port: %v", err)
	}
	addr := strings.TrimSpace(strings.Split(string(out), "\n")[0])
	deadline := time.Now().Add(30 * time.Second)
	for {
		vc, err := dialTestValkey(addr)
		if err == nil {
			err = vc.Do(context.Background(), vc.B().Ping().Build()).Error()
			vc.Close()
			if err == nil {
				return addr
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("valkey did not start: %v", err)
		}
		time.Sleep(200 * time.Millisecond)
	}
}

func dialTestValkey(addr string) (valkeyClient.Client, error) {
	return valkeyClient.NewClient(valkeyClient.ClientOption{InitAddress: []string{addr}, ForceSingleClient: true, DisableCache: true})
}

// streamTest is a Valkey plus a reconciler wired to it, for one stream.
type streamTest struct {
	t      *testing.T
	vc     valkeyClient.Client
	stream string
	group  string
}

func newStreamTest(t *testing.T, addr string) *streamTest {
	t.Helper()
	vc, err := dialTestValkey(addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(vc.Close)
	return &streamTest{t: t, vc: vc, stream: "s-" + strings.ReplaceAll(t.Name(), "/", "-"), group: "g"}
}

func (s *streamTest) do(args ...string) valkeyClient.ValkeyResult {
	s.t.Helper()
	return s.vc.Do(context.Background(), s.vc.B().Arbitrary(args[0]).Args(args[1:]...).Build())
}

func (s *streamTest) createGroup() {
	s.t.Helper()
	if err := s.do("XGROUP", "CREATE", s.stream, s.group, "$", "MKSTREAM").Error(); err != nil {
		s.t.Fatal(err)
	}
}

func (s *streamTest) add(n int) {
	s.t.Helper()
	for range n {
		if err := s.do("XADD", s.stream, "*", "k", "v").Error(); err != nil {
			s.t.Fatal(err)
		}
	}
}

// read delivers up to count new entries to consumer (creating it), or just
// touches it on an empty stream.
func (s *streamTest) read(consumer string, count int) {
	s.t.Helper()
	err := s.do("XREADGROUP", "GROUP", s.group, consumer, "COUNT", fmt.Sprint(count), "STREAMS", s.stream, ">").Error()
	if err != nil && !valkeyClient.IsValkeyNil(err) {
		s.t.Fatal(err)
	}
}

func (s *streamTest) consumers() map[string]int64 {
	s.t.Helper()
	cs, err := streamConsumers(context.Background(), s.vc, s.stream, s.group)
	if err != nil {
		s.t.Fatal(err)
	}
	out := map[string]int64{}
	for _, c := range cs {
		out[c.name] = c.pending
	}
	return out
}

// reconcilerAt returns a function running one reconcile of a
// ValkeyStreamGroup for the stream, dialing addr.
func (s *streamTest) reconcilerAt(addr string, spec hyperv1.ValkeyStreamGroupSpec, objs ...client.Object) func() *hyperv1.ValkeyStreamGroup {
	s.t.Helper()
	spec.Stream, spec.Group = s.stream, s.group
	vk := &hyperv1.Valkey{ObjectMeta: metav1.ObjectMeta{Name: "vk", Namespace: "default"}, Status: hyperv1.ValkeyStatus{Ready: true}}
	r, c := streamGroupFixture(s.t, append(objs, vk, testStreamGroup(spec))...)
	r.dial = func(context.Context, *hyperv1.Valkey) (valkeyClient.Client, error) { return dialTestValkey(addr) }
	return func() *hyperv1.ValkeyStreamGroup {
		sg, _ := reconcileStreamGroup(s.t, r, c)
		return sg
	}
}

func TestStreamGroupReapDocker(t *testing.T) { // nolint:gocyclo
	addr := startValkeyDocker(t)
	ms := func(d time.Duration) *metav1.Duration { return &metav1.Duration{Duration: d} }

	t.Run("creates the group", func(t *testing.T) {
		s := newStreamTest(t, addr)
		run := s.reconcilerAt(addr, hyperv1.ValkeyStreamGroupSpec{})
		if sg := run(); readyReason(sg) != reasonGroupNotFound {
			t.Fatalf("without create: reason = %q, want %q", readyReason(sg), reasonGroupNotFound)
		}
		run = s.reconcilerAt(addr, hyperv1.ValkeyStreamGroupSpec{Create: true, StartID: "$"})
		if sg := run(); readyReason(sg) != reasonStreamGroupReady {
			t.Fatalf("with create: reason = %q: %v", readyReason(sg), sg.Status.Conditions)
		}
		if got := s.consumers(); len(got) != 0 {
			t.Errorf("new group has consumers %v", got)
		}
	})

	t.Run("claims pending entries then deletes idle consumers", func(t *testing.T) {
		s := newStreamTest(t, addr)
		s.createGroup()
		s.add(5)
		s.read("dead", 3)
		s.read("alive", 2)
		time.Sleep(700 * time.Millisecond)
		// A live consumer polling an empty stream: idle resets, inactive doesn't.
		s.read("alive", 1)

		run := s.reconcilerAt(addr, hyperv1.ValkeyStreamGroupSpec{Reap: hyperv1.StreamReapSpec{IdleAfter: ms(500 * time.Millisecond), ClaimTo: "reaper"}})
		sg := run()
		if readyReason(sg) != reasonStreamGroupReady {
			t.Fatalf("reason = %q: %v", readyReason(sg), sg.Status.Conditions)
		}
		if got, want := s.consumers(), map[string]int64{"alive": 2, "reaper": 3}; !maps.Equal(got, want) {
			t.Errorf("consumers = %v, want %v", got, want)
		}
		st := sg.Status
		if st.Reaped != 1 || st.PendingReclaimed != 3 || st.PendingDropped != 0 || st.Consumers != 2 || st.Pending != 5 || st.LastReapTime == nil {
			t.Errorf("status = %+v", st)
		}

		// The claimTo consumer is never reaped, however idle.
		time.Sleep(700 * time.Millisecond)
		sg = run()
		if got, want := s.consumers(), map[string]int64{"reaper": 5}; !maps.Equal(got, want) {
			t.Errorf("second pass: consumers = %v, want %v", got, want)
		}
		if sg.Status.Reaped != 2 || sg.Status.PendingReclaimed != 5 {
			t.Errorf("second pass: status = %+v", sg.Status)
		}
	})

	t.Run("claims more than one batch", func(t *testing.T) {
		s := newStreamTest(t, addr)
		s.createGroup()
		s.add(2*claimBatch + 7)
		s.read("dead", 2*claimBatch+7)
		claimed, done, err := claimPending(context.Background(), s.vc, s.stream, s.group, "dead", "reaper")
		if err != nil || !done || claimed != 2*claimBatch+7 {
			t.Fatalf("claimPending = %d, %v, %v", claimed, done, err)
		}
		if got, want := s.consumers(), map[string]int64{"dead": 0, "reaper": 2*claimBatch + 7}; !maps.Equal(got, want) {
			t.Errorf("consumers = %v, want %v", got, want)
		}
	})

	t.Run("entries deleted from the stream are not counted", func(t *testing.T) {
		s := newStreamTest(t, addr)
		s.createGroup()
		s.add(4)
		s.read("dead", 4)
		if err := s.do("XTRIM", s.stream, "MAXLEN", "1").Error(); err != nil {
			t.Fatal(err)
		}
		claimed, done, err := claimPending(context.Background(), s.vc, s.stream, s.group, "dead", "reaper")
		if err != nil || !done || claimed != 1 {
			t.Fatalf("claimPending = %d, %v, %v; want 1 claimed", claimed, done, err)
		}
		if got := s.consumers()["dead"]; got != 0 {
			t.Errorf("dead still has %d pending", got)
		}
	})

	t.Run("pod selector reaps consumers without a pod", func(t *testing.T) {
		s := newStreamTest(t, addr)
		s.createGroup()
		s.add(3)
		s.read("worker-0", 1)
		s.read("worker-1", 1)
		s.read("10.1.2.3", 1)
		pod := func(name, ip string, phase corev1.PodPhase) *corev1.Pod {
			return &corev1.Pod{
				ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "default", Labels: map[string]string{"app": "worker"}},
				Status:     corev1.PodStatus{Phase: phase, PodIP: ip},
			}
		}
		other := pod("worker-9", "", corev1.PodRunning)
		other.Labels = map[string]string{"app": "other"}
		run := s.reconcilerAt(addr, hyperv1.ValkeyStreamGroupSpec{Reap: hyperv1.StreamReapSpec{
			IdleAfter:   ms(0),
			PodSelector: &metav1.LabelSelector{MatchLabels: map[string]string{"app": "worker"}},
			ClaimTo:     "reaper",
		}}, pod("worker-0", "", corev1.PodRunning), pod("worker-1", "", corev1.PodFailed), pod("x", "10.1.2.3", corev1.PodRunning), other)
		sg := run()
		if got, want := s.consumers(), map[string]int64{"worker-0": 1, "10.1.2.3": 1, "reaper": 1}; !maps.Equal(got, want) {
			t.Errorf("consumers = %v, want %v", got, want)
		}
		if sg.Status.Reaped != 1 {
			t.Errorf("status = %+v", sg.Status)
		}
	})

	t.Run("drop discards pending entries", func(t *testing.T) {
		s := newStreamTest(t, addr)
		s.createGroup()
		s.add(3)
		s.read("dead", 3)
		time.Sleep(300 * time.Millisecond)
		run := s.reconcilerAt(addr, hyperv1.ValkeyStreamGroupSpec{Reap: hyperv1.StreamReapSpec{
			IdleAfter: ms(100 * time.Millisecond), Pending: hyperv1.PendingDrop, ClaimTo: "reaper",
		}})
		sg := run()
		if got := s.consumers(); len(got) != 0 {
			t.Errorf("consumers = %v, want none (no claimTo created)", got)
		}
		if sg.Status.PendingDropped != 3 || sg.Status.PendingReclaimed != 0 || sg.Status.Pending != 0 {
			t.Errorf("status = %+v", sg.Status)
		}
	})

	t.Run("a consumer that became active again is kept", func(t *testing.T) {
		s := newStreamTest(t, addr)
		s.createGroup()
		s.read("c", 1)
		kept, _, err := deleteConsumer(context.Background(), s.vc, s.stream, s.group,
			streamConsumer{name: "c", idle: time.Hour}, true)
		if err != nil || kept != keptActive {
			t.Fatalf("deleteConsumer = %q, %v; want kept as %q", kept, err, keptActive)
		}
		if _, ok := s.consumers()["c"]; !ok {
			t.Error("consumer c was deleted")
		}
	})
}
