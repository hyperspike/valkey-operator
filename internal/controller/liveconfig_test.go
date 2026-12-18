package controller

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/tools/events"

	hyperv1 "hyperspike.io/valkey-operator/api/v1"
	"hyperspike.io/valkey-operator/internal/resources"
)

// startValues is what a new Valkey 9 node runs for every live directive.
func startValues() map[string]string {
	m := map[string]string{}
	for _, d := range resources.LiveDirectives {
		m[d], _ = resources.StartValue(d, 9)
	}
	return m
}

func TestCheckNode(t *testing.T) {
	applied := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	longBefore := applied.Add(-time.Hour)
	recorded := map[string]hyperv1.LiveConfigValue{
		"maxmemory":       {Directive: "maxmemory", Value: "1gb", AppliedAt: metav1.NewTime(applied)},
		"hz":              {Directive: "hz", Value: "20", AppliedAt: metav1.NewTime(applied)},
		"slowlog-max-len": {Directive: "slowlog-max-len", Value: "512", AppliedAt: metav1.NewTime(applied)},
	}
	settings := []resources.LiveSetting{{Directive: "maxmemory", Value: "2gb"}, {Directive: "hz", Value: "20"}}
	extra := "maxmemory 2gb\nhz 20\nmaxclients \"a\\\"b\""

	cases := []struct {
		name    string
		live    map[string]string
		started time.Time
		want    liveCheck
	}{
		{
			name:    "a new value is applied, not drift",
			live:    map[string]string{"maxmemory": "1073741824", "hz": "20"},
			started: longBefore,
			want:    liveCheck{set: []resources.LiveSetting{{Directive: "maxmemory", Value: "2gb"}}},
		},
		{
			name:    "a declared value changed by hand is set back",
			live:    map[string]string{"maxmemory": "2147483648", "hz": "50"},
			started: longBefore,
			want: liveCheck{restore: []hyperv1.ConfigDrift{
				{Pod: "vk-0", Directive: "hz", Expected: "20", Live: "50", Declared: true},
			}},
		},
		{
			name:    "a node that started right after the change may have read the old file",
			live:    map[string]string{"maxmemory": "2147483648", "hz": "10"},
			started: applied.Add(time.Minute),
			want:    liveCheck{set: []resources.LiveSetting{{Directive: "hz", Value: "20"}}},
		},
		{
			name:    "an undeclared value changed by hand is reported",
			live:    map[string]string{"maxmemory": "2147483648", "hz": "20", "maxmemory-policy": "allkeys-lru", "timeout": "30"},
			started: longBefore,
			want: liveCheck{drift: []hyperv1.ConfigDrift{
				{Pod: "vk-0", Directive: "maxmemory-policy", Expected: "noeviction", Live: "allkeys-lru"},
				{Pod: "vk-0", Directive: "timeout", Expected: "0", Live: "30"},
			}},
		},
		{
			name:    "a directive taken out of extraConfig keeps its value until the node restarts",
			live:    map[string]string{"maxmemory": "2147483648", "hz": "20", "slowlog-max-len": "512"},
			started: longBefore,
			want:    liveCheck{keep: []string{"slowlog-max-len"}},
		},
		{
			name:    "a directive set in a form that isn't live is left alone",
			live:    map[string]string{"maxmemory": "2147483648", "hz": "20", "maxclients": "5"},
			started: longBefore,
			want:    liveCheck{},
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			live := startValues()
			for k, v := range c.live {
				live[k] = v
			}
			got := checkNode("vk-0", nodeLive{values: live, major: 9, started: c.started}, extra, settings, recorded)
			if !slices.Equal(got.set, c.want.set) || !slices.Equal(got.restore, c.want.restore) ||
				!slices.Equal(got.drift, c.want.drift) || !slices.Equal(got.keep, c.want.keep) {
				t.Errorf("checkNode = %+v, want %+v", got, c.want)
			}
		})
	}

	// Without a record (a first apply, or an operator upgrade) nothing is
	// drift: the operator can't tell.
	live := startValues()
	live["hz"] = "50"
	if got := checkNode("vk-0", nodeLive{values: live, major: 9}, "hz 20", []resources.LiveSetting{{Directive: "hz", Value: "20"}}, nil); len(got.restore) > 0 || len(got.set) != 1 {
		t.Errorf("checkNode without a record = %+v", got)
	}
}

func TestNextLiveConfig(t *testing.T) {
	then := metav1.NewTime(time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC))
	now := time.Date(2026, 12, 2, 0, 0, 0, 0, time.UTC)
	recorded := map[string]hyperv1.LiveConfigValue{
		"hz":              {Directive: "hz", Value: "20", AppliedAt: then},
		"maxmemory":       {Directive: "maxmemory", Value: "1gb", AppliedAt: then},
		"timeout":         {Directive: "timeout", Value: "30", AppliedAt: then},
		"slowlog-max-len": {Directive: "slowlog-max-len", Value: "512", AppliedAt: then},
		"tcp-keepalive":   {Directive: "tcp-keepalive", Value: "60", AppliedAt: then},
	}
	settings := []resources.LiveSetting{
		{Directive: "hz", Value: "20"},          // unchanged
		{Directive: "maxmemory", Value: "2gb"},  // changed, every node runs it
		{Directive: "timeout", Value: "60"},     // changed, a node refused it
		{Directive: "maxclients", Value: "500"}, // new, a node refused it
	}
	got := nextLiveConfig(settings, recorded, map[string]bool{"timeout": true, "maxclients": true},
		map[string]bool{"slowlog-max-len": true}, now)
	want := []hyperv1.LiveConfigValue{
		{Directive: "hz", Value: "20", AppliedAt: then},
		{Directive: "maxmemory", Value: "2gb", AppliedAt: metav1.NewTime(now)},
		{Directive: "slowlog-max-len", Value: "512", AppliedAt: then},
		{Directive: "timeout", Value: "30", AppliedAt: then},
	}
	if !slices.EqualFunc(got, want, func(a, b hyperv1.LiveConfigValue) bool {
		return a.Directive == b.Directive && a.Value == b.Value && a.AppliedAt.Equal(&b.AppliedAt)
	}) {
		t.Errorf("nextLiveConfig = %+v, want %+v", got, want)
	}
}

func drainEvents(rec *events.FakeRecorder) []string {
	var out []string
	for {
		select {
		case e := <-rec.Events:
			out = append(out, e)
		default:
			return out
		}
	}
}

func TestReportDrift(t *testing.T) {
	rec := events.NewFakeRecorder(100)
	r := &ValkeyReconciler{Recorder: rec}
	valkey := &hyperv1.Valkey{}
	ctx := context.Background()
	policy := func(pod string) hyperv1.ConfigDrift {
		return hyperv1.ConfigDrift{Pod: pod, Directive: "maxmemory-policy", Expected: "noeviction", Live: "allkeys-lru"}
	}
	condition := func() *metav1.Condition {
		return meta.FindStatusCondition(valkey.Status.Conditions, ConfigDriftCondition)
	}

	r.reportDrift(ctx, valkey, nil, nil, nil)
	if c := condition(); c == nil || c.Status != metav1.ConditionFalse || c.Reason != "NoDrift" {
		t.Fatalf("condition with no drift = %+v", c)
	}
	if ev := drainEvents(rec); len(ev) > 0 {
		t.Errorf("events with no drift: %q", ev)
	}

	// Two drifts on one pod, one on another: an event per pod.
	timeout := hyperv1.ConfigDrift{Pod: "vk-0", Directive: "timeout", Expected: "0", Live: "30"}
	r.reportDrift(ctx, valkey, []hyperv1.ConfigDrift{policy("vk-1"), timeout, policy("vk-0")}, nil, nil)
	ev := drainEvents(rec)
	want := []string{
		`Warning ConfigDrift vk-0: maxmemory-policy is "allkeys-lru", not "noeviction" (not in extraConfig, so the start value; left as it is); timeout is "30", not "0" (not in extraConfig, so the start value; left as it is)`,
		`Warning ConfigDrift vk-1: maxmemory-policy is "allkeys-lru", not "noeviction" (not in extraConfig, so the start value; left as it is)`,
	}
	if !slices.Equal(ev, want) {
		t.Errorf("events for new drift:\n%q\nwant\n%q", ev, want)
	}
	if c := condition(); !strings.Contains(c.Message, `maxmemory-policy "allkeys-lru" on vk-0, vk-1`) {
		t.Errorf("condition message = %q", c.Message)
	}
	if c := condition(); c.Status != metav1.ConditionTrue || c.Reason != "Drifted" {
		t.Errorf("condition with drift = %+v", c)
	}
	if !slices.Equal(valkey.Status.ConfigDrift, []hyperv1.ConfigDrift{policy("vk-0"), timeout, policy("vk-1")}) {
		t.Errorf("status.configDrift = %+v", valkey.Status.ConfigDrift)
	}

	// Seen again: no new event. vk-1 couldn't be checked: kept.
	r.reportDrift(ctx, valkey, []hyperv1.ConfigDrift{policy("vk-0"), timeout}, nil, map[string]bool{"vk-1": true})
	if ev := drainEvents(rec); len(ev) > 0 {
		t.Errorf("events for unchanged drift: %q", ev)
	}
	if len(valkey.Status.ConfigDrift) != 3 {
		t.Errorf("status.configDrift lost an unseen pod: %+v", valkey.Status.ConfigDrift)
	}

	// Gone from vk-0, and a declared value set back on vk-1.
	hz := hyperv1.ConfigDrift{Pod: "vk-2", Directive: "hz", Expected: "20", Live: "50", Declared: true}
	r.reportDrift(ctx, valkey, nil, []hyperv1.ConfigDrift{hz}, nil)
	ev = drainEvents(rec)
	want = []string{
		`Warning ConfigDrift vk-2: hz was "50", not "20" (from extraConfig); set it back`,
		`Normal ConfigDriftResolved vk-0: maxmemory-policy is no longer "allkeys-lru"; timeout is no longer "30"`,
		`Normal ConfigDriftResolved vk-1: maxmemory-policy is no longer "allkeys-lru"`,
	}
	if !slices.Equal(ev, want) {
		t.Errorf("events for resolved and restored drift: %q", ev)
	}
	if c := condition(); c.Status != metav1.ConditionFalse || c.Reason != "Restored" || !strings.Contains(c.Message, "hz") {
		t.Errorf("condition after a set back = %+v", c)
	}
	if len(valkey.Status.ConfigDrift) != 0 {
		t.Errorf("status.configDrift = %+v", valkey.Status.ConfigDrift)
	}

	// Nothing new: the condition still says what was set back.
	r.reportDrift(ctx, valkey, nil, nil, nil)
	if c := condition(); c.Reason != "Restored" {
		t.Errorf("condition forgot the set back: %+v", c)
	}
	if ev := drainEvents(rec); len(ev) > 0 {
		t.Errorf("events with nothing new: %q", ev)
	}
}
