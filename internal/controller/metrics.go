package controller

import (
	"slices"
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/metrics"

	hyperv1 "hyperspike.io/valkey-operator/api/v1"
	"hyperspike.io/valkey-operator/internal/cluster"
)

// The operator's view of each Valkey, on the manager's own /metrics endpoint.
// The labels are the Valkey's namespace and name, and nothing that grows with
// the cluster (no pod, node or slot). The gauges repeat what status says, so
// an alert and kubectl never disagree; what a server knows about itself comes
// from the exporter in its pod.
//
// config/prometheus/rules.yaml alerts on these: rename them together.

const (
	labelNamespace = "namespace"
	labelName      = "name"
)

var valkeyLabels = []string{labelNamespace, labelName}

// Why the operator moved a primary, the reason label of
// valkey_failovers_total. A failover that Valkey's own election or the
// preStop hook runs isn't the operator's, and isn't counted.
const (
	// failoverRollout: the primary's pod is about to be replaced.
	failoverRollout = "rollout"
	// failoverPlacement: the shard belongs on another pod, or, for a global
	// Valkey, in another member.
	failoverPlacement = "placement"
	// failoverVanished: the primary's pod came back without its data.
	failoverVanished = "vanished_primary"
	// failoverPromotion: a new home member takes over a global Valkey.
	failoverPromotion = "home_promotion"
	// failoverSpread: primaries shared a Kubernetes node or zone (see
	// spec.primaryPlacement).
	failoverSpread = "spread"
	// failoverLost: no server of a standalone Valkey with replicas was the
	// primary for resources.FailoverAfter, and the operator promoted one.
	failoverLost = "lost_primary"
	// failoverStopping: the primary's pod of a standalone Valkey with
	// replicas is stopping (deleted, evicted, or scaled away).
	failoverStopping = "stopping_primary"
)

var (
	valkeyReady = newValkeyGauge("valkey_cluster_ready",
		"1 if the Valkey's Ready condition is True: it serves the current spec.")
	valkeyAvailable = newValkeyGauge("valkey_cluster_available",
		"1 if the Valkey's Available condition is True: every node is reachable and every slot is owned.")
	valkeyHibernated = newValkeyGauge("valkey_cluster_hibernated",
		"1 if the Valkey is hibernating, or is stopping its pods to.")
	valkeyUpgradePending = newValkeyGauge("valkey_cluster_upgrade_pending",
		"1 while a change the operator itself makes to the pods waits for other Valkeys' rollouts.")
	valkeyPaused = newValkeyGauge("valkey_cluster_paused",
		"1 if the Valkey is annotated hyperspike.io/paused: its other metrics are frozen.")
	valkeySlotsAssigned = newValkeyGauge("valkey_cluster_slots_assigned",
		"Hash slots that have an owner, as the cluster member that knows of the fewest reports it. Absent for a standalone server.")
	valkeyRolloutPods = newValkeyGauge("valkey_rollout_pods_remaining",
		"Pods a rollout still has to replace; 0 when none is running.")
	valkeyReshardInFlight = newValkeyGauge("valkey_reshard_in_flight",
		"1 while the servers run a slot migration for the operator (Valkey 9 and later).")
	valkeyLastSuccess = newValkeyGauge("valkey_last_successful_reconcile_timestamp_seconds",
		"When a reconcile last ended without an error, in Unix time.")

	valkeyFailovers = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "valkey_failovers_total",
		Help: "Failovers the operator asked a replica for, by reason.",
	}, append(append([]string{}, valkeyLabels...), "reason"))
	valkeySlotsMigrated = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "valkey_reshard_slots_migrated_total",
		Help: "Hash slots the operator has moved between shards.",
	}, valkeyLabels)
	valkeyReshardFailures = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "valkey_reshard_failures_total",
		Help: "Slot migrations that the servers gave up on.",
	}, valkeyLabels)
	valkeyReshardDuration = prometheus.NewHistogramVec(prometheus.HistogramOpts{
		Name: "valkey_reshard_duration_seconds",
		Help: "How long each slot migration the servers ran took, failed ones included (Valkey 9 and later).",
		// Empty slots move in milliseconds, a big shard takes hours.
		Buckets: []float64{1, 5, 15, 60, 300, 900, 3600, 4 * 3600},
	}, valkeyLabels)
)

func newValkeyGauge(name, help string) *prometheus.GaugeVec {
	return prometheus.NewGaugeVec(prometheus.GaugeOpts{Name: name, Help: help}, valkeyLabels)
}

// valkeyVec is a metric with a series (or several) for each Valkey.
type valkeyVec interface {
	prometheus.Collector
	DeletePartialMatch(prometheus.Labels) int
}

func valkeyMetrics() []valkeyVec {
	return []valkeyVec{
		valkeyReady, valkeyAvailable, valkeyHibernated, valkeyPaused, valkeyUpgradePending, valkeySlotsAssigned, valkeyRolloutPods,
		valkeyReshardInFlight, valkeyLastSuccess,
		valkeyFailovers, valkeySlotsMigrated, valkeyReshardFailures, valkeyReshardDuration,
	}
}

func init() {
	for _, m := range valkeyMetrics() {
		metrics.Registry.MustRegister(m)
	}
}

// deleteValkeyMetrics drops the series of a Valkey that is gone, so it stops
// alerting.
func deleteValkeyMetrics(key types.NamespacedName) {
	countedMigrations.Delete(key)
	for _, m := range valkeyMetrics() {
		m.DeletePartialMatch(prometheus.Labels{labelNamespace: key.Namespace, labelName: key.Name})
	}
}

// recordValkeyMetrics sets the gauges from the status a reconcile ended with.
func recordValkeyMetrics(valkey *hyperv1.Valkey) {
	ns, name := valkey.Namespace, valkey.Name
	condition := func(typ string) float64 {
		return gaugeBool(meta.IsStatusConditionTrue(valkey.Status.Conditions, typ))
	}
	valkeyReady.WithLabelValues(ns, name).Set(condition(hyperv1.ValkeyConditionReady))
	if c := meta.FindStatusCondition(valkey.Status.Conditions, hyperv1.ValkeyConditionAvailable); c != nil && c.Status == metav1.ConditionUnknown {
		// Nobody looked (the spec is invalid): 0 would page for a cluster
		// that may well be serving, and 1 would hide one that isn't.
		valkeyAvailable.DeleteLabelValues(ns, name)
	} else {
		valkeyAvailable.WithLabelValues(ns, name).Set(gaugeBool(c != nil && c.Status == metav1.ConditionTrue))
	}
	// increase() doesn't see the first failure of a series that starts at 1.
	valkeyReshardFailures.WithLabelValues(ns, name).Add(0)
	hib := meta.FindStatusCondition(valkey.Status.Conditions, ConditionHibernated)
	valkeyHibernated.WithLabelValues(ns, name).Set(gaugeBool(hibernating(hib)))
	valkeyPaused.WithLabelValues(ns, name).Set(gaugeBool(paused(valkey)))
	valkeyUpgradePending.WithLabelValues(ns, name).Set(condition(ConditionUpgradePending))
	valkeyReshardInFlight.WithLabelValues(ns, name).Set(gaugeBool(valkey.Status.SlotMigration != nil))
	if hibernating(hib) {
		// No server is left to ask.
		valkeySlotsAssigned.DeleteLabelValues(ns, name)
	}
}

// recordRolloutPods sets the rollout gauge from the StatefulSet as the
// reconcile left it (see reconcileStatefulSet), or 0 while hibernating. A
// reconcile that didn't get that far keeps the last value.
func recordRolloutPods(valkey *hyperv1.Valkey, t *statusTracker) {
	g := valkeyRolloutPods.WithLabelValues(valkey.Namespace, valkey.Name)
	switch {
	case t != nil && t.rolloutPods != nil:
		g.Set(float64(*t.rolloutPods))
	case hibernating(meta.FindStatusCondition(valkey.Status.Conditions, ConditionHibernated)):
		// No pods, and the StatefulSet isn't applied.
		g.Set(0)
	}
}

// recordSlotsAssigned sets the slot gauge from what the nodes reported. With
// no node to ask, it keeps the last value: valkey_cluster_available says so.
// A primary without slots may have yet to join, and then knows of no others:
// it only has a say while no node owns any.
func recordSlotsAssigned(valkey *hyperv1.Valkey, snap *cluster.Snapshot) {
	if snap.Standalone {
		return
	}
	nodes := snap.Connected()
	formed := slices.ContainsFunc(nodes, (*cluster.Node).OwnsSlots)
	fewest := -1
	for _, n := range nodes {
		if formed && n.IsPrimary() && !n.OwnsSlots() {
			continue
		}
		if fewest < 0 || n.SlotsAssigned < fewest {
			fewest = n.SlotsAssigned
		}
	}
	if fewest >= 0 {
		valkeySlotsAssigned.WithLabelValues(valkey.Namespace, valkey.Name).Set(float64(fewest))
	}
}

// hibernating reports whether the Hibernated condition says the pods are
// stopped or stopping, rather than that the request waits or was refused.
func hibernating(hib *metav1.Condition) bool {
	return hib != nil && hib.Reason != "Refused" && hib.Reason != "WaitingForRollout"
}

func gaugeBool(b bool) float64 {
	if b {
		return 1
	}
	return 0
}

func countFailover(valkey *hyperv1.Valkey, reason string) {
	valkeyFailovers.WithLabelValues(valkey.Namespace, valkey.Name, reason).Inc()
}

// countedMigrations is, for each Valkey, the last slot migration whose end
// the metrics counted. checkMigration clears status.slotMigration only in
// memory: when the status write fails, the next reconcile finds the same
// migration ended again, and must not count it twice.
var countedMigrations sync.Map // types.NamespacedName -> string

// migrationEnded reports whether the end of the migration has yet to be
// counted, and from now on that it has been.
func migrationEnded(valkey *hyperv1.Valkey, m *hyperv1.SlotMigrationStatus) bool {
	last, seen := countedMigrations.Swap(client.ObjectKeyFromObject(valkey), m.Name)
	return !seen || last != m.Name
}

// observeMigration records how long a slot migration took. One started by an
// operator that didn't record when is left out.
func observeMigration(valkey *hyperv1.Valkey, m *hyperv1.SlotMigrationStatus) {
	if m.StartedAt != nil {
		valkeyReshardDuration.WithLabelValues(valkey.Namespace, valkey.Name).Observe(time.Since(m.StartedAt.Time).Seconds())
	}
}
