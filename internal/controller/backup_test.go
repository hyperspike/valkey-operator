package controller

import (
	"strings"
	"testing"
	"time"

	"github.com/robfig/cron/v3"

	hyperv1 "hyperspike.io/valkey-operator/api/v1"
)

func backupValkey(nodes ...hyperv1.NodeStatus) *hyperv1.Valkey {
	v := &hyperv1.Valkey{}
	v.Name = "vk"
	v.Spec.Shards = 2
	v.Spec.Replicas = 1
	v.Status.Ready = true
	v.Status.Nodes = nodes
	return v
}

func TestPlanBackup(t *testing.T) {
	v := backupValkey(
		hyperv1.NodeStatus{Name: "vk-0", Role: "primary", Slots: "8192-16383", Reachable: true},
		hyperv1.NodeStatus{Name: "vk-1", Role: "primary", Slots: "0-8191", Reachable: true},
		hyperv1.NodeStatus{Name: "vk-2", Role: "replica", Primary: "vk-0", Synced: true, Reachable: true},
		hyperv1.NodeStatus{Name: "vk-3", Role: "replica", Primary: "vk-1", Synced: false, Reachable: true},
	)
	shards, sources, err := planBackup(v)
	if err != nil {
		t.Fatal(err)
	}
	// Slot order; a synced replica over its primary; the primary when its
	// replica is still syncing.
	if len(shards) != 2 || shards[0].Slots != "0-8191" || sources[0] != "vk-1" ||
		shards[1].Slots != "8192-16383" || sources[1] != "vk-2" || shards[1].Index != 1 {
		t.Fatalf("shards %+v sources %v", shards, sources)
	}

	v.Status.Ready = false
	if _, _, err := planBackup(v); err == nil {
		t.Fatal("planned a backup of a Valkey that isn't ready")
	}
	v.Status.Ready = true
	v.Status.Nodes[1].Slots = ""
	if _, _, err := planBackup(v); err == nil || !strings.Contains(err.Error(), "1 primaries") {
		t.Fatalf("planned with a shard missing: %v", err)
	}

	s := backupValkey(hyperv1.NodeStatus{Name: "vk-0", Role: "primary", Reachable: true})
	s.Spec.Standalone = true
	shards, sources, err = planBackup(s)
	if err != nil || len(shards) != 1 || sources[0] != "vk-0" || shards[0].Slots != "" {
		t.Fatalf("standalone: %+v %v %v", shards, sources, err)
	}
}

func TestLastDue(t *testing.T) {
	sched, err := cron.ParseStandard("0 3 * * *")
	if err != nil {
		t.Fatal(err)
	}
	day := time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)
	if due := lastDue(sched, day, day.Add(2*time.Hour)); !due.IsZero() {
		t.Fatalf("due before 03:00: %v", due)
	}
	if due := lastDue(sched, day, day.Add(3*time.Hour)); !due.Equal(day.Add(3 * time.Hour)) {
		t.Fatalf("not due at 03:00: %v", due)
	}
	// Three missed runs make one backup, at the latest.
	if due := lastDue(sched, day, day.Add(74*time.Hour)); !due.Equal(day.Add(72 * time.Hour).Add(3 * time.Hour).Add(-24 * time.Hour)) {
		t.Fatalf("missed runs: %v", due)
	}
	every, _ := cron.ParseStandard("@every 1s")
	if due := lastDue(every, day, day.Add(240*time.Hour)); due.IsZero() {
		t.Fatal("a long outage of a fast schedule never came due")
	}
}

func TestScheduledBackupName(t *testing.T) {
	at := time.Unix(1797000000, 0)
	if got := scheduledBackupName("nightly", at); got != "nightly-1797000000" {
		t.Fatal(got)
	}
	long := strings.Repeat("a", 80)
	if got := scheduledBackupName(long, at); len(got)+len("-backup") > 63 || !strings.HasSuffix(got, "-1797000000") {
		t.Fatalf("%q", got)
	}
}
