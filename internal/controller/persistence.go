package controller

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	valkeyClient "github.com/valkey-io/valkey-go"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/log"

	hyperv1 "hyperspike.io/valkey-operator/api/v1"
)

// Persistence changes are applied to running nodes with CONFIG SET, never by
// restarting them. Valkey ignores dump.rdb when it starts with appendonly yes
// and no AOF on disk, and it ignores the AOF when it starts with appendonly
// no, so a pod restarted into a new mode loads nothing or loads stale data.
// In a cluster the restarted primary keeps its role and its replicas resync
// from it, which spreads the loss to the whole shard.
//
// A change happens in two phases so that a node restarting at any point finds
// a valkey.conf that matches the files on its disk:
//
//  1. Turn on whatever the new mode adds (the AOF, save rules) and wait until
//     every node has written its data in that format.
//  2. Record the mode in status.persistence, which valkey.conf is rendered
//     from, and only then turn off whatever the new mode drops.

// PersistenceAppliedCondition is True when every node runs the persistence
// configuration in spec.persistence.
const PersistenceAppliedCondition = "PersistenceApplied"

// defaultSaveRules are the save rules valkey.conf has always shipped with.
var defaultSaveRules = []string{"900 1", "300 10", "60 10000"}

const defaultFsync = "everysec"

// snapshotTimeout bounds how long one reconcile waits for the snapshots that
// finish a mode change, so a large cluster does not hold the worker. A larger
// dataset finishes on a later reconcile.
const snapshotTimeout = 30 * time.Second

// persistenceConfig is the set of valkey.conf directives a persistence mode
// maps to.
type persistenceConfig struct {
	// save is the value of the save directive: space-separated
	// "<seconds> <changes>" pairs, or "" for no snapshots.
	save       string
	appendOnly bool
	fsync      string
}

// normalizePersistence fills in the defaults, so two specs that mean the same
// thing compare equal. A nil spec stays nil: it means the operator leaves
// persistence at the valkey.conf defaults.
func normalizePersistence(p *hyperv1.PersistenceSpec) *hyperv1.PersistenceSpec {
	if p == nil {
		return nil
	}
	n := &hyperv1.PersistenceSpec{Mode: p.Mode}
	if n.Mode == "" {
		n.Mode = hyperv1.PersistenceRDB
	}
	if hasRDB(n.Mode) {
		n.RDB = &hyperv1.RDBSpec{SaveRules: defaultSaveRules}
		if p.RDB != nil && len(p.RDB.SaveRules) > 0 {
			n.RDB.SaveRules = p.RDB.SaveRules
		}
		n.RDB.SaveRules = append([]string(nil), n.RDB.SaveRules...)
	}
	if hasAOF(n.Mode) {
		n.AOF = &hyperv1.AOFSpec{Fsync: defaultFsync}
		if p.AOF != nil && p.AOF.Fsync != "" {
			n.AOF.Fsync = p.AOF.Fsync
		}
	}
	return n
}

func hasRDB(m hyperv1.PersistenceMode) bool {
	return m == hyperv1.PersistenceRDB || m == hyperv1.PersistenceRDBAndAOF
}

func hasAOF(m hyperv1.PersistenceMode) bool {
	return m == hyperv1.PersistenceAOF || m == hyperv1.PersistenceRDBAndAOF
}

// persistenceConfigFor maps a normalized spec to directives. nil maps to the
// historical valkey.conf defaults.
func persistenceConfigFor(p *hyperv1.PersistenceSpec) persistenceConfig {
	c := persistenceConfig{fsync: defaultFsync}
	if p == nil {
		c.save = strings.Join(defaultSaveRules, " ")
		return c
	}
	if p.RDB != nil {
		c.save = strings.Join(p.RDB.SaveRules, " ")
	}
	if p.AOF != nil {
		c.appendOnly = true
		c.fsync = p.AOF.Fsync
	}
	return c
}

// Template helpers. valkey.conf follows status.persistence, the configuration
// every node has already switched to.

func confSave(valkey *hyperv1.Valkey) string {
	if s := persistenceConfigFor(valkey.Status.Persistence).save; s != "" {
		return s
	}
	return `""`
}

func confAppendOnly(valkey *hyperv1.Valkey) string {
	return yesNo(persistenceConfigFor(valkey.Status.Persistence).appendOnly)
}

func confAppendFsync(valkey *hyperv1.Valkey) string {
	return persistenceConfigFor(valkey.Status.Persistence).fsync
}

func yesNo(b bool) string {
	if b {
		return "yes"
	}
	return "no"
}

// enableSettings returns the CONFIG SET pairs for phase one: everything the
// desired configuration turns on or changes, but nothing it turns off.
func enableSettings(live, desired persistenceConfig) [][2]string {
	var sets [][2]string
	if desired.fsync != live.fsync {
		sets = append(sets, [2]string{"appendfsync", desired.fsync})
	}
	if desired.save != "" && desired.save != live.save {
		sets = append(sets, [2]string{"save", desired.save})
	}
	if desired.appendOnly && !live.appendOnly {
		sets = append(sets, [2]string{"appendonly", yesNo(true)})
	}
	return sets
}

// disableSettings returns the CONFIG SET pairs for phase two: what the desired
// configuration turns off.
func disableSettings(live, desired persistenceConfig) [][2]string {
	var sets [][2]string
	if desired.save == "" && live.save != "" {
		sets = append(sets, [2]string{"save", ""})
	}
	if !desired.appendOnly && live.appendOnly {
		sets = append(sets, [2]string{"appendonly", yesNo(false)})
	}
	return sets
}

func getLivePersistence(ctx context.Context, vc valkeyClient.Client) (persistenceConfig, error) {
	m, err := vc.Do(ctx, vc.B().ConfigGet().Parameter("save", "appendonly", "appendfsync").Build()).AsStrMap()
	if err != nil {
		return persistenceConfig{}, err
	}
	return persistenceConfig{
		save:       strings.Join(strings.Fields(m["save"]), " "),
		appendOnly: m["appendonly"] == yesNo(true),
		fsync:      m["appendfsync"],
	}, nil
}

func configSet(ctx context.Context, vc valkeyClient.Client, sets [][2]string) error {
	for _, kv := range sets {
		if err := vc.Do(ctx, vc.B().ConfigSet().ParameterValue().ParameterValue(kv[0], kv[1]).Build()).Error(); err != nil {
			return fmt.Errorf("CONFIG SET %s %q: %w", kv[0], kv[1], err)
		}
	}
	return nil
}

func persistenceInfo(ctx context.Context, vc valkeyClient.Client) (map[string]string, error) {
	s, err := vc.Do(ctx, vc.B().Info().Section("persistence").Build()).ToString()
	if err != nil {
		return nil, err
	}
	info := map[string]string{}
	for _, line := range strings.Split(s, "\n") {
		if k, v, ok := strings.Cut(strings.TrimSpace(line), ":"); ok {
			info[k] = v
		}
	}
	return info, nil
}

var errPersistenceFailed = errors.New("persistence failed")

// enablePersistence runs phase one on a node. It reports whether the node has
// finished writing its AOF; a snapshot is taken separately, once every node
// is ready for it.
func enablePersistence(ctx context.Context, vc valkeyClient.Client, desired persistenceConfig) (bool, error) {
	live, err := getLivePersistence(ctx, vc)
	if err != nil {
		return false, err
	}
	if err := configSet(ctx, vc, enableSettings(live, desired)); err != nil {
		return false, err
	}
	info, err := persistenceInfo(ctx, vc)
	if err != nil {
		return false, err
	}
	if info["aof_rewrite_in_progress"] == "1" || info["aof_rewrite_scheduled"] == "1" {
		return false, nil
	}
	if desired.appendOnly && info["aof_last_bgrewrite_status"] != "ok" {
		return false, fmt.Errorf("%w: AOF rewrite status %q", errPersistenceFailed, info["aof_last_bgrewrite_status"])
	}
	return true, nil
}

// rdbSaves returns the node's count of snapshots since it started. It only
// grows, unlike LASTSAVE, which has a resolution of one second and misses a
// snapshot that finishes in the second the previous one did.
func rdbSaves(ctx context.Context, vc valkeyClient.Client) (int64, map[string]string, error) {
	info, err := persistenceInfo(ctx, vc)
	if err != nil {
		return 0, nil, err
	}
	n, err := strconv.ParseInt(info["rdb_saves"], 10, 64)
	if err != nil {
		return 0, nil, fmt.Errorf("parsing rdb_saves %q: %w", info["rdb_saves"], err)
	}
	return n, info, nil
}

// snapshot makes sure every node completes an RDB snapshot after its save
// rules went live in phase one, so the dump.rdb it loads after the switch is
// not one from before it. A save already running counts: it started after
// phase one, since none runs while a node has no save rules. A node with no
// save running gets a new one. It reports false if the snapshots did not
// finish in time; the next call waits for the same saves instead of starting
// more, so a dataset slower to save than the timeout still converges.
func snapshot(ctx context.Context, clients map[string]valkeyClient.Client, timeout time.Duration) (bool, error) {
	before := make(map[string]int64, len(clients))
	// ran marks nodes where a save has been seen running, so a failure left
	// by an older save is not taken for one that is still queued.
	ran := make(map[string]bool, len(clients))
	for name, vc := range clients {
		n, info, err := rdbSaves(ctx, vc)
		if err != nil {
			return false, fmt.Errorf("%s: %w", name, err)
		}
		before[name] = n
		if info["rdb_bgsave_in_progress"] == "1" {
			ran[name] = true
			continue
		}
		// SCHEDULE queues the save behind a running AOF rewrite instead of
		// failing.
		reply, err := vc.Do(ctx, vc.B().Bgsave().Schedule().Build()).ToString()
		if err != nil {
			return false, fmt.Errorf("%s: BGSAVE: %w", name, err)
		}
		ran[name] = strings.Contains(reply, "started")
	}
	deadline := time.Now().Add(timeout)
	for {
		for name, n0 := range before {
			n, info, err := rdbSaves(ctx, clients[name])
			if err != nil {
				return false, fmt.Errorf("%s: %w", name, err)
			}
			switch {
			case n > n0:
				delete(before, name)
			case info["rdb_bgsave_in_progress"] == "1":
				ran[name] = true
			case ran[name] && info["rdb_last_bgsave_status"] == "err":
				return false, fmt.Errorf("%w: %s: background save failed", errPersistenceFailed, name)
			}
		}
		if len(before) == 0 {
			return true, nil
		}
		if time.Now().After(deadline) {
			return false, nil
		}
		select {
		case <-ctx.Done():
			return false, ctx.Err()
		case <-time.After(200 * time.Millisecond):
		}
	}
}

// adoptPersistenceForNewCluster records spec.persistence as applied when the
// cluster has no pods yet, so its first valkey.conf already has the requested
// mode and there is nothing to switch.
func (r *ValkeyReconciler) adoptPersistenceForNewCluster(ctx context.Context, valkey *hyperv1.Valkey) error {
	desired := normalizePersistence(valkey.Spec.Persistence)
	if equality.Semantic.DeepEqual(desired, valkey.Status.Persistence) {
		return nil
	}
	sts := &appsv1.StatefulSet{}
	err := r.Get(ctx, types.NamespacedName{Namespace: valkey.Namespace, Name: valkey.Name}, sts)
	if err == nil || !apierrors.IsNotFound(err) {
		return client.IgnoreNotFound(err)
	}
	valkey.Status.Persistence = desired
	setPersistenceCondition(valkey, metav1.ConditionTrue, "Applied", "persistence configured at creation")
	return r.Client.Status().Update(ctx, valkey)
}

func setPersistenceCondition(valkey *hyperv1.Valkey, status metav1.ConditionStatus, reason, message string) {
	meta.SetStatusCondition(&valkey.Status.Conditions, metav1.Condition{
		Type:               PersistenceAppliedCondition,
		Status:             status,
		Reason:             reason,
		Message:            message,
		ObservedGeneration: valkey.Generation,
	})
}

// reconcilePersistence switches running nodes to spec.persistence. It returns
// errClusterNotReady while a switch is still in progress.
func (r *ValkeyReconciler) reconcilePersistence(ctx context.Context, valkey *hyperv1.Valkey) error { // nolint:gocyclo
	desiredSpec := normalizePersistence(valkey.Spec.Persistence)
	if equality.Semantic.DeepEqual(desiredSpec, valkey.Status.Persistence) {
		return nil
	}
	logger := log.FromContext(ctx)
	desired := persistenceConfigFor(desiredSpec)

	if !meta.IsStatusConditionFalse(valkey.Status.Conditions, PersistenceAppliedCondition) {
		r.Recorder.Eventf(valkey, nil, corev1.EventTypeNormal, "Persistence", "Configure",
			"Switching persistence to %s", modeName(desiredSpec))
	}

	podList := &corev1.PodList{}
	if err := r.List(ctx, podList, client.InNamespace(valkey.Namespace), client.MatchingLabels(selectorLabels(valkey))); err != nil {
		return err
	}
	want := int(valkey.Spec.Shards * (valkey.Spec.Replicas + 1))
	if len(podList.Items) != want {
		return notReadyf("persistence: %d of %d pods exist", len(podList.Items), want)
	}
	clients := make(map[string]valkeyClient.Client, len(podList.Items))
	defer func() {
		for _, vc := range clients {
			vc.Close()
		}
	}()
	for _, pod := range podList.Items {
		if pod.Status.PodIP == "" || pod.DeletionTimestamp != nil {
			return notReadyf("persistence: pod %s is not running", pod.Name)
		}
		vc, err := r.getClient(ctx, valkey, fmt.Sprintf("%s:%d", pod.Status.PodIP, ValkeyPort))
		if err != nil {
			return notReadyf("persistence: connecting to %s: %v", pod.Name, err)
		}
		clients[pod.Name] = vc
	}

	// Phase one: turn on what the new mode adds and wait for the AOF.
	pending := []string{}
	for name, vc := range clients {
		done, err := enablePersistence(ctx, vc, desired)
		if errors.Is(err, errPersistenceFailed) {
			r.Recorder.Eventf(valkey, nil, corev1.EventTypeWarning, "PersistenceFailed", "Configure", "%s: %v", name, err)
			return err
		}
		if err != nil {
			return notReadyf("persistence: %s: %v", name, err)
		}
		if !done {
			pending = append(pending, name)
		}
	}
	setPersistenceCondition(valkey, metav1.ConditionFalse, "Applying", "switching persistence to "+modeName(desiredSpec))
	if len(pending) > 0 {
		r.updatePersistenceStatus(ctx, valkey)
		return notReadyf("persistence: waiting for AOF rewrite on %s", strings.Join(pending, ", "))
	}
	if desired.save != "" {
		done, err := snapshot(ctx, clients, snapshotTimeout)
		if errors.Is(err, errPersistenceFailed) {
			r.Recorder.Eventf(valkey, nil, corev1.EventTypeWarning, "PersistenceFailed", "Configure", "%v", err)
			return err
		}
		if err != nil {
			return notReadyf("persistence: %v", err)
		}
		if !done {
			r.updatePersistenceStatus(ctx, valkey)
			return notReadyf("persistence: waiting for snapshots")
		}
	}

	// Every node now persists its data in the new format: valkey.conf can
	// follow.
	valkey.Status.Persistence = desiredSpec
	setPersistenceCondition(valkey, metav1.ConditionTrue, "Applied", "persistence is "+modeName(desiredSpec))
	if err := r.Client.Status().Update(ctx, valkey); err != nil {
		return err
	}
	if err := r.upsertConfigMap(ctx, valkey); err != nil {
		return err
	}

	// Phase two: turn off what the new mode drops. A node that misses this
	// keeps both until it restarts with the new valkey.conf, which is safe.
	// It reads each node's live settings rather than trusting status, which
	// does not know about a mode an older extraConfig turned on.
	for name, vc := range clients {
		live, err := getLivePersistence(ctx, vc)
		if err == nil {
			err = configSet(ctx, vc, disableSettings(live, desired))
		}
		if err != nil {
			logger.Error(err, "failed to turn off old persistence settings", "pod", name)
		}
	}
	if !desired.appendOnly && desired.save == "" {
		r.Recorder.Eventf(valkey, nil, corev1.EventTypeWarning, "PersistenceDisabled", "Configure",
			"Persistence is off: a restarted node comes back empty")
	} else {
		r.Recorder.Eventf(valkey, nil, corev1.EventTypeNormal, "Persistence", "Configure",
			"Persistence is %s", modeName(desiredSpec))
	}
	return nil
}

func (r *ValkeyReconciler) updatePersistenceStatus(ctx context.Context, valkey *hyperv1.Valkey) {
	if err := r.Client.Status().Update(ctx, valkey); err != nil {
		log.FromContext(ctx).Error(err, "failed to update persistence condition")
	}
}

func modeName(p *hyperv1.PersistenceSpec) string {
	if p == nil {
		return "the default (" + string(hyperv1.PersistenceRDB) + ")"
	}
	s := string(p.Mode)
	if p.RDB != nil {
		s += " save " + strconv.Quote(strings.Join(p.RDB.SaveRules, " "))
	}
	if p.AOF != nil {
		s += " appendfsync " + p.AOF.Fsync
	}
	return s
}
