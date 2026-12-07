package controller

import (
	"strings"
	"testing"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	hyperv1 "hyperspike.io/valkey-operator/api/v1"
)

// surgeCluster is a one-shard cluster: main pod m and surge pod s.
type surgeCluster struct {
	m, s *valkeyNode
}

func node(name, id, ip string) *valkeyNode {
	return &valkeyNode{name: name, id: id, ip: ip, port: 6379, connected: true, flags: []string{"master"},
		knownIDs: map[string]bool{id: true}, knownIPs: map[string]bool{}}
}

func newSurgeCluster() *surgeCluster {
	m := node("vk-0", "m", "10.0.0.1")
	m.slots = []slotRange{{0, 16383}}
	return &surgeCluster{m: m, s: node("vk-surge-0", "s", "10.0.0.2")}
}

func (c *surgeCluster) meet() {
	c.m.knownIDs[c.s.id], c.s.knownIDs[c.m.id] = true, true
}

// replicate makes r a synced replica of p.
func replicate(r, p *valkeyNode) {
	r.flags, r.primary, r.synced, r.slots = []string{"slave"}, p.id, true, nil
	p.flags, p.primary, p.synced = []string{"master"}, "", false
}

// failover swaps the roles of replica r and its primary p.
func failover(r, p *valkeyNode) {
	r.slots, p.slots = p.slots, nil
	replicate(p, r)
}

func (c *surgeCluster) plan(t *testing.T, updated bool, partition int) surgeStep {
	t.Helper()
	return planSurge([]*valkeyNode{c.m}, []*valkeyNode{c.s}, map[string]bool{c.m.name: updated}, partition)
}

func expectStep(t *testing.T, got surgeStep, action surgeAction, node *valkeyNode) {
	t.Helper()
	if got.action != action {
		t.Fatalf("step = %+v, want action %d", got, action)
	}
	if node != nil && got.node != node {
		t.Fatalf("step node = %v, want %s", got.node, node.name)
	}
}

func TestPlanSurgeWalksThroughARollout(t *testing.T) {
	c := newSurgeCluster()

	// The surge pod is still starting.
	c.s.connected = false
	expectStep(t, c.plan(t, false, 1), surgeWait, nil)
	c.s.connected = true

	// Attach: meet, then replicate the main pod, then wait for the sync.
	expectStep(t, c.plan(t, false, 1), surgeMeet, c.m)
	c.meet()
	expectStep(t, c.plan(t, false, 1), surgeReplicate, c.s)
	replicate(c.s, c.m)
	c.s.synced = false
	if got := c.plan(t, false, 1); got.action != surgeWait || !strings.Contains(got.reason, "syncing") {
		t.Fatalf("unsynced surge replica: %+v", got)
	}
	c.s.synced = true

	// Hand the shard to the surge pod.
	expectStep(t, c.plan(t, false, 1), surgeFailover, c.s)
	failover(c.s, c.m)

	// Roll the main pod.
	expectStep(t, c.plan(t, false, 1), surgeLower, nil)
	if got := c.plan(t, false, 0); got.action != surgeWait {
		t.Fatalf("partition 0, pod not updated yet: %+v", got)
	}

	// On emptyDir it comes back empty with a new ID: meet it, forget the old
	// ID, make it a replica again.
	old := c.m.id
	c.m = node("vk-0", "m2", "10.0.0.3")
	c.s.knownIDs[old] = true
	expectStep(t, c.plan(t, true, 0), surgeMeet, c.m)
	c.meet()
	if got := c.plan(t, true, 0); got.action != surgeForget || got.id != old {
		t.Fatalf("stale ID: %+v", got)
	}
	delete(c.s.knownIDs, old)
	expectStep(t, c.plan(t, true, 0), surgeReplicate, c.m)
	replicate(c.m, c.s)

	// Fail back, then remove the surge pods.
	expectStep(t, c.plan(t, true, 0), surgeFailover, c.m)
	failover(c.m, c.s)
	expectStep(t, c.plan(t, true, 0), surgeDelete, nil)
}

// A reverted template (nothing left to roll) tears the surge down at once.
func TestPlanSurgeNothingToRoll(t *testing.T) {
	c := newSurgeCluster()
	expectStep(t, c.plan(t, true, 0), surgeDelete, nil)
}

// A main pod that is unreachable stops everything.
func TestPlanSurgeWaitsForMainPods(t *testing.T) {
	c := newSurgeCluster()
	c.m.connected = false
	expectStep(t, c.plan(t, false, 1), surgeWait, nil)
}

func TestSurgeEligible(t *testing.T) {
	off := false
	for _, c := range []struct {
		name string
		spec hyperv1.ValkeySpec
		want bool
	}{
		{"no replicas", hyperv1.ValkeySpec{Shards: 3}, true},
		{"replicas", hyperv1.ValkeySpec{Shards: 3, Replicas: 1}, false},
		{"standalone", hyperv1.ValkeySpec{Standalone: true}, false},
		{"opted out", hyperv1.ValkeySpec{Shards: 3, Rollout: &hyperv1.RolloutSpec{Surge: &off}}, false},
		{"external access", hyperv1.ValkeySpec{Shards: 3, ExternalAccess: &hyperv1.ExternalAccess{Enabled: true}}, false},
	} {
		if got := surgeEligible(&hyperv1.Valkey{Spec: c.spec}); got != c.want {
			t.Errorf("%s: surgeEligible = %v, want %v", c.name, got, c.want)
		}
	}
}

func TestSurgeStatefulSet(t *testing.T) {
	vk := &hyperv1.Valkey{ObjectMeta: metav1.ObjectMeta{Name: "vk", Namespace: "ns"}}
	three := int32(3)
	main := &appsv1.StatefulSet{Spec: appsv1.StatefulSetSpec{
		Replicas: &three,
		Template: corev1.PodTemplateSpec{
			ObjectMeta: metav1.ObjectMeta{Labels: mergeLabels(selectorLabels(vk),
				map[string]string{appsv1.ControllerRevisionHashLabelKey: "rev"})},
			Spec: corev1.PodSpec{
				Containers: []corev1.Container{{Command: []string{"valkey-server",
					"--cluster-announce-hostname", "$(POD_NAME).vk-headless.ns.svc.cluster.local"}}},
				Volumes: []corev1.Volume{{Name: "scripts"}},
			},
		},
	}}
	sts := surgeStatefulSet(vk, main)
	if sts.Name != "vk-surge" || *sts.Spec.Replicas != 3 || sts.Spec.ServiceName != "vk-surge-headless" {
		t.Fatalf("name %s, replicas %d, service %s", sts.Name, *sts.Spec.Replicas, sts.Spec.ServiceName)
	}
	if sts.Spec.UpdateStrategy.Type != appsv1.OnDeleteStatefulSetStrategyType {
		t.Fatal("surge pods must never be rolled")
	}
	l := sts.Spec.Template.Labels
	if l["app.kubernetes.io/component"] != ValkeySurge || l[appsv1.ControllerRevisionHashLabelKey] != "" {
		t.Fatalf("labels %v", l)
	}
	// The main selector must not match the surge pods.
	matches := true
	for k, v := range selectorLabels(vk) {
		if l[k] != v {
			matches = false
		}
	}
	if matches {
		t.Fatal("main selector matches the surge pods")
	}
	if got := sts.Spec.Template.Spec.Containers[0].Command[2]; got != "$(POD_NAME).vk-surge-headless.ns.svc.cluster.local" {
		t.Fatalf("announce hostname %q", got)
	}
	var data *corev1.Volume
	for i := range sts.Spec.Template.Spec.Volumes {
		if sts.Spec.Template.Spec.Volumes[i].Name == dataVolumeName {
			data = &sts.Spec.Template.Spec.Volumes[i]
		}
	}
	if data == nil || data.EmptyDir == nil || len(sts.Spec.VolumeClaimTemplates) != 0 {
		t.Fatal("surge data must be on an emptyDir")
	}
	if main.Spec.Template.Spec.Containers[0].Command[2] != "$(POD_NAME).vk-headless.ns.svc.cluster.local" {
		t.Fatal("main template modified")
	}
}
