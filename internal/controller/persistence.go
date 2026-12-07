package controller

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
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
//     from, wait until pods can see the new valkey.conf, check again that
//     every node still runs the new settings (a node that restarted in
//     between came back with the old ones), and only then turn off whatever
//     the new mode drops.
//
// Progress is kept in status.persistenceSwitch, so a switch survives operator
// restarts and failed steps are retried until every node is done.

// PersistenceAppliedCondition is True when every node runs the persistence
// configuration in spec.persistence.
const PersistenceAppliedCondition = "PersistenceApplied"

// persistenceAnnotation on a data volume records the persistence
// configuration its files are written in, so a Valkey recreated over
// retained volumes starts in a mode that loads them.
const persistenceAnnotation = "hyperspike.io/persistence"

// defaultSaveRules are the save rules valkey.conf has always shipped with.
var defaultSaveRules = []string{"900 1", "300 10", "60 10000"}

const defaultFsync = "everysec"

// snapshotTimeout bounds how long one reconcile waits for the snapshots that
// finish a mode change, so a large cluster does not hold the worker. A larger
// dataset finishes on a later reconcile.
const snapshotTimeout = 30 * time.Second

// configPropagationDelay is how long phase two waits after valkey.conf
// changes. valkey.conf is mounted with subPath: a running container never
// sees a change, but a container that restarts is given the file the kubelet
// has at that moment, and the kubelet refreshes ConfigMap volumes only on its
// periodic pod sync (a minute by default, plus jitter and its cache's
// delay). Until then a restarting container can still get the old file, so
// the old settings must stay on.
const configPropagationDelay = 2 * time.Minute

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

// specFromLive maps the directives a node runs with to a normalized spec.
func specFromLive(c persistenceConfig) *hyperv1.PersistenceSpec {
	var rules []string
	f := strings.Fields(c.save)
	for i := 0; i+1 < len(f); i += 2 {
		rules = append(rules, f[i]+" "+f[i+1])
	}
	p := &hyperv1.PersistenceSpec{}
	switch {
	case len(rules) > 0 && c.appendOnly:
		p.Mode = hyperv1.PersistenceRDBAndAOF
	case len(rules) > 0:
		p.Mode = hyperv1.PersistenceRDB
	case c.appendOnly:
		p.Mode = hyperv1.PersistenceAOF
	default:
		p.Mode = hyperv1.PersistenceNone
	}
	if len(rules) > 0 {
		p.RDB = &hyperv1.RDBSpec{SaveRules: rules}
	}
	if c.appendOnly {
		p.AOF = &hyperv1.AOFSpec{Fsync: c.fsync}
	}
	return normalizePersistence(p)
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

// needsSnapshot reports whether a switch to desired must end with a fresh
// snapshot on every node. Without the AOF a node that restarts loads
// dump.rdb, which may be far older than the switch: from before the node ran
// with the AOF, or from before its save rules were turned off. With the AOF
// on, dump.rdb is ignored at startup.
func needsSnapshot(desired persistenceConfig) bool {
	return !desired.appendOnly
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

func runID(ctx context.Context, vc valkeyClient.Client) (string, error) {
	s, err := vc.Do(ctx, vc.B().Info().Section("server").Build()).ToString()
	if err != nil {
		return "", err
	}
	for _, line := range strings.Split(s, "\n") {
		if v, ok := strings.CutPrefix(strings.TrimSpace(line), "run_id:"); ok {
			return v, nil
		}
	}
	return "", errors.New("INFO server has no run_id")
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

// rdbSaves returns the node's count of snapshots since it started, with its
// run ID and INFO persistence. The count goes up when a background save
// starts, not when it ends. It only grows, unlike LASTSAVE, which has a
// resolution of one second and misses a snapshot that finishes in the second
// the previous one did.
func rdbSaves(ctx context.Context, vc valkeyClient.Client) (int64, string, map[string]string, error) {
	id, err := runID(ctx, vc)
	if err != nil {
		return 0, "", nil, err
	}
	info, err := persistenceInfo(ctx, vc)
	if err != nil {
		return 0, "", nil, err
	}
	n, err := strconv.ParseInt(info["rdb_saves"], 10, 64)
	if err != nil {
		return 0, "", nil, fmt.Errorf("parsing rdb_saves %q: %w", info["rdb_saves"], err)
	}
	return n, id, info, nil
}

// snapshot makes sure every node completes an RDB snapshot that started
// after the switch began waiting for it, so the dump.rdb it loads after the
// switch is not an old one. Progress is kept in tracked, which the caller
// stores in status: a save that outlasts one call, or ends between two,
// counts on the next call instead of a new save being started. A node whose
// run ID changed has restarted since and is waited for again. It reports
// false if the snapshots did not finish in time.
func snapshot(ctx context.Context, clients map[string]valkeyClient.Client, tracked map[string]hyperv1.PersistenceSnapshotStatus, timeout time.Duration) (bool, error) {
	for name := range tracked {
		if _, ok := clients[name]; !ok {
			delete(tracked, name)
		}
	}
	// step updates a node's progress and starts a save when it needs one. It
	// reports whether the node is done.
	step := func(name string) (bool, error) {
		vc := clients[name]
		n, id, info, err := rdbSaves(ctx, vc)
		if err != nil {
			return false, fmt.Errorf("%s: %w", name, err)
		}
		t, ok := tracked[name]
		if !ok || t.RunID != id {
			t = hyperv1.PersistenceSnapshotStatus{RunID: id, Saves: n}
		}
		defer func() { tracked[name] = t }()
		if t.Done {
			return true, nil
		}
		running := info["rdb_bgsave_in_progress"] == "1"
		switch {
		case n > t.Saves && !running:
			// Saves run one at a time, so the last one to finish started
			// after the baseline.
			if info["rdb_last_bgsave_status"] != "ok" {
				// Wait for a new save, on the next call.
				t.Saves = n
				return false, fmt.Errorf("%w: %s: background save failed", errPersistenceFailed, name)
			}
			t.Done = true
			return true, nil
		case running:
			// Either a save that started after the baseline, or one that
			// started before it; a new one is started once that ends.
			return false, nil
		}
		// SCHEDULE queues the save behind a running AOF rewrite instead of
		// failing.
		if err := vc.Do(ctx, vc.B().Bgsave().Schedule().Build()).Error(); err != nil &&
			!strings.Contains(err.Error(), "in progress") {
			return false, fmt.Errorf("%s: BGSAVE: %w", name, err)
		}
		return false, nil
	}
	deadline := time.Now().Add(timeout)
	for {
		pending := 0
		for name := range clients {
			done, err := step(name)
			if err != nil {
				return false, err
			}
			if !done {
				pending++
			}
		}
		if pending == 0 {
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

// prepareNodes runs phase one on every node: it turns on what desired adds,
// waits for the AOF, then for the snapshots the switch needs. It does nothing
// on a node that is already prepared, so phase two runs it again to catch a
// node that restarted with the old valkey.conf and lost the new settings. It
// returns what it is still waiting for, or "" once every node is prepared.
func prepareNodes(ctx context.Context, clients map[string]valkeyClient.Client, desired persistenceConfig, sw *hyperv1.PersistenceSwitchStatus) (string, error) {
	var pending []string
	for name, vc := range clients {
		done, err := enablePersistence(ctx, vc, desired)
		if err != nil {
			return "", fmt.Errorf("%s: %w", name, err)
		}
		if !done {
			pending = append(pending, name)
		}
	}
	if len(pending) > 0 {
		slices.Sort(pending)
		return "AOF rewrite on " + strings.Join(pending, ", "), nil
	}
	if !needsSnapshot(desired) {
		return "", nil
	}
	if sw.Snapshots == nil {
		sw.Snapshots = map[string]hyperv1.PersistenceSnapshotStatus{}
	}
	done, err := snapshot(ctx, clients, sw.Snapshots, snapshotTimeout)
	if err != nil {
		return "", err
	}
	if !done {
		return "snapshots", nil
	}
	return "", nil
}

// persistenceClients connects to every pod of the cluster. With want >= 0 it
// requires exactly that many pods. The caller closes the clients.
func (r *ValkeyReconciler) persistenceClients(ctx context.Context, valkey *hyperv1.Valkey, want int) (map[string]valkeyClient.Client, error) {
	podList := &corev1.PodList{}
	if err := r.List(ctx, podList, client.InNamespace(valkey.Namespace), client.MatchingLabels(selectorLabels(valkey))); err != nil {
		return nil, err
	}
	if want >= 0 && len(podList.Items) != want {
		return nil, notReadyf("persistence: %d of %d pods exist", len(podList.Items), want)
	}
	if len(podList.Items) == 0 {
		return nil, notReadyf("persistence: no pods exist")
	}
	clients := make(map[string]valkeyClient.Client, len(podList.Items))
	for _, pod := range podList.Items {
		if pod.Status.PodIP == "" || pod.DeletionTimestamp != nil {
			closeClients(clients)
			return nil, notReadyf("persistence: pod %s is not running", pod.Name)
		}
		vc, err := r.getClient(ctx, valkey, fmt.Sprintf("%s:%d", pod.Status.PodIP, ValkeyPort))
		if err != nil {
			closeClients(clients)
			return nil, notReadyf("persistence: connecting to %s: %v", pod.Name, err)
		}
		clients[pod.Name] = vc
	}
	return clients, nil
}

func closeClients(clients map[string]valkeyClient.Client) {
	for _, vc := range clients {
		vc.Close()
	}
}

// initPersistenceStatus fills in status.persistence the first time
// spec.persistence is set, before valkey.conf is rendered from it, with the
// configuration whose files are on the nodes' volumes:
//
//   - a new cluster, with no StatefulSet and no volumes, starts in the
//     requested mode directly;
//   - volumes retained from an earlier Valkey of the same name carry the
//     configuration they were written in;
//   - a running cluster reports what its nodes run. Its old extraConfig may
//     have set persistence directives, which the user removed in the same
//     edit that set spec.persistence: that edit restarts the pods, and they
//     must come back in the mode their files are in.
//
// It returns errClusterNotReady while the nodes cannot be asked, and holds
// back every other change until they can.
func (r *ValkeyReconciler) initPersistenceStatus(ctx context.Context, valkey *hyperv1.Valkey) error {
	if valkey.Spec.Persistence == nil || valkey.Status.Persistence != nil {
		return nil
	}
	desired := normalizePersistence(valkey.Spec.Persistence)
	sts := &appsv1.StatefulSet{}
	err := r.Get(ctx, types.NamespacedName{Namespace: valkey.Namespace, Name: valkey.Name}, sts)
	switch {
	case apierrors.IsNotFound(err):
		recorded, found, err := r.persistenceFromVolumes(ctx, valkey)
		if err != nil {
			return err
		}
		switch {
		case !found:
			valkey.Status.Persistence = desired
		case recorded != nil:
			valkey.Status.Persistence = recorded
		default:
			// Volumes without a record were written by an operator that did
			// not record one, so in its default mode: keep valkey.conf at
			// the defaults and switch the running nodes.
			r.Recorder.Eventf(valkey, nil, corev1.EventTypeNormal, "Persistence", "Configure",
				"Existing data volumes have no persistence record; starting with the default persistence and switching live")
			return nil
		}
	case err != nil:
		return err
	default:
		clients, err := r.persistenceClients(ctx, valkey, -1)
		if err != nil {
			setPersistenceCondition(valkey, metav1.ConditionFalse, "WaitingForNodes",
				"reading the nodes' current persistence settings: "+err.Error())
			r.updatePersistenceStatus(ctx, valkey)
			return err
		}
		defer closeClients(clients)
		var current *hyperv1.PersistenceSpec
		for name, vc := range clients {
			live, err := getLivePersistence(ctx, vc)
			if err != nil {
				return notReadyf("persistence: %s: %v", name, err)
			}
			spec := specFromLive(live)
			if current != nil && !equality.Semantic.DeepEqual(current, spec) {
				msg := fmt.Sprintf("nodes run different persistence settings (%s and %s on %s); make them agree with CONFIG SET or remove spec.persistence",
					modeName(current), modeName(spec), name)
				setPersistenceCondition(valkey, metav1.ConditionFalse, "Conflict", msg)
				r.updatePersistenceStatus(ctx, valkey)
				return notReadyf("persistence: %s", msg)
			}
			current = spec
		}
		valkey.Status.Persistence = current
	}
	if equality.Semantic.DeepEqual(valkey.Status.Persistence, desired) {
		setPersistenceCondition(valkey, metav1.ConditionTrue, "Applied", "persistence is "+modeName(desired))
	}
	return r.Client.Status().Update(ctx, valkey)
}

// dataVolumes returns the claims the StatefulSet creates for the data
// volume, which outlive it.
func (r *ValkeyReconciler) dataVolumes(ctx context.Context, valkey *hyperv1.Valkey) ([]corev1.PersistentVolumeClaim, error) {
	// An emptyDir Valkey has no claims of its own: any that match the name
	// were left behind by an earlier Valkey of the same name and say
	// nothing about this one's data.
	if valkey.Spec.EmptyDir != nil {
		return nil, nil
	}
	list := &corev1.PersistentVolumeClaimList{}
	if err := r.List(ctx, list, client.InNamespace(valkey.Namespace)); err != nil {
		return nil, err
	}
	prefix := dataVolumeName + "-" + valkey.Name + "-"
	var pvcs []corev1.PersistentVolumeClaim
	for _, pvc := range list.Items {
		ordinal, ok := strings.CutPrefix(pvc.Name, prefix)
		if _, err := strconv.ParseUint(ordinal, 10, 32); ok && err == nil {
			pvcs = append(pvcs, pvc)
		}
	}
	return pvcs, nil
}

// persistenceFromVolumes reports whether data volumes exist and, if they
// all record the same configuration, which.
func (r *ValkeyReconciler) persistenceFromVolumes(ctx context.Context, valkey *hyperv1.Valkey) (*hyperv1.PersistenceSpec, bool, error) {
	pvcs, err := r.dataVolumes(ctx, valkey)
	if err != nil || len(pvcs) == 0 {
		return nil, false, err
	}
	var recorded *hyperv1.PersistenceSpec
	for _, pvc := range pvcs {
		s, ok := pvc.Annotations[persistenceAnnotation]
		if !ok {
			return nil, true, nil
		}
		p := &hyperv1.PersistenceSpec{}
		if err := json.Unmarshal([]byte(s), p); err != nil {
			return nil, true, nil
		}
		p = normalizePersistence(p)
		if recorded != nil && !equality.Semantic.DeepEqual(recorded, p) {
			return nil, true, nil
		}
		recorded = p
	}
	return recorded, true, nil
}

// recordPersistenceOnVolumes records status.persistence on every data
// volume.
func (r *ValkeyReconciler) recordPersistenceOnVolumes(ctx context.Context, valkey *hyperv1.Valkey) error {
	if valkey.Status.Persistence == nil {
		return nil
	}
	b, err := json.Marshal(valkey.Status.Persistence)
	if err != nil {
		return err
	}
	pvcs, err := r.dataVolumes(ctx, valkey)
	if err != nil {
		return err
	}
	for i := range pvcs {
		pvc := &pvcs[i]
		if pvc.Annotations[persistenceAnnotation] == string(b) {
			continue
		}
		patch := client.MergeFrom(pvc.DeepCopy())
		if pvc.Annotations == nil {
			pvc.Annotations = map[string]string{}
		}
		pvc.Annotations[persistenceAnnotation] = string(b)
		if err := r.Patch(ctx, pvc, patch); err != nil {
			return fmt.Errorf("recording persistence on %s: %w", pvc.Name, err)
		}
	}
	return nil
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
func (r *ValkeyReconciler) reconcilePersistence(ctx context.Context, valkey *hyperv1.Valkey) error {
	desiredSpec := normalizePersistence(valkey.Spec.Persistence)
	sw := valkey.Status.PersistenceSwitch
	switching := !equality.Semantic.DeepEqual(desiredSpec, valkey.Status.Persistence)
	if !switching && sw == nil {
		return r.recordPersistenceOnVolumes(ctx, valkey)
	}
	desired := persistenceConfigFor(desiredSpec)

	if switching && (sw == nil || sw.ConfigUpdatedAt != nil || !equality.Semantic.DeepEqual(sw.Target, desiredSpec)) {
		r.Recorder.Eventf(valkey, nil, corev1.EventTypeNormal, "Persistence", "Configure",
			"Switching persistence to %s", modeName(desiredSpec))
		sw = &hyperv1.PersistenceSwitchStatus{Target: desiredSpec}
		valkey.Status.PersistenceSwitch = sw
	}
	// Phase two waits until a restarting container gets the new valkey.conf.
	// A switch abandoned in phase one never changed valkey.conf.
	if !switching && sw.ConfigUpdatedAt != nil {
		if wait := time.Until(sw.ConfigUpdatedAt.Add(configPropagationDelay)); wait > 0 {
			return notReadyf("persistence: waiting %s for pods to see the new valkey.conf", wait.Round(time.Second))
		}
	}

	clients, err := r.persistenceClients(ctx, valkey, int(valkey.Spec.Shards*(valkey.Spec.Replicas+1)))
	if err != nil {
		r.updatePersistenceStatus(ctx, valkey)
		return err
	}
	defer closeClients(clients)

	// Phase one, and again at the start of phase two.
	waiting, err := prepareNodes(ctx, clients, desired, sw)
	if errors.Is(err, errPersistenceFailed) {
		r.Recorder.Eventf(valkey, nil, corev1.EventTypeWarning, "PersistenceFailed", "Configure", "%v", err)
		setPersistenceCondition(valkey, metav1.ConditionFalse, "Failed",
			"switching persistence to "+modeName(desiredSpec)+": "+err.Error())
		r.updatePersistenceStatus(ctx, valkey)
		return err
	}
	if err != nil {
		r.updatePersistenceStatus(ctx, valkey)
		return notReadyf("persistence: %v", err)
	}
	if waiting != "" {
		setPersistenceCondition(valkey, metav1.ConditionFalse, "Applying",
			"switching persistence to "+modeName(desiredSpec)+": waiting for "+waiting)
		r.updatePersistenceStatus(ctx, valkey)
		return notReadyf("persistence: waiting for %s", waiting)
	}

	if switching {
		// Every node now persists its data in the new format: valkey.conf
		// can follow.
		valkey.Status.Persistence = desiredSpec
		now := metav1.Now()
		sw.ConfigUpdatedAt = &now
		setPersistenceCondition(valkey, metav1.ConditionFalse, "Applying",
			"switching persistence to "+modeName(desiredSpec)+": waiting for pods to see the new valkey.conf")
		if err := r.Client.Status().Update(ctx, valkey); err != nil {
			return err
		}
		if err := r.upsertConfigMap(ctx, valkey); err != nil {
			return err
		}
		if err := r.recordPersistenceOnVolumes(ctx, valkey); err != nil {
			return err
		}
		return notReadyf("persistence: waiting for pods to see the new valkey.conf")
	}

	// Phase two: turn off what the new mode drops. The volumes must say what
	// their files are in before the old format stops being written. It reads
	// each node's live settings rather than trusting status, which does not
	// know about a mode an older extraConfig turned on.
	if err := r.recordPersistenceOnVolumes(ctx, valkey); err != nil {
		return err
	}
	var failed []string
	for name, vc := range clients {
		live, err := getLivePersistence(ctx, vc)
		if err == nil {
			err = configSet(ctx, vc, disableSettings(live, desired))
		}
		if err != nil {
			failed = append(failed, fmt.Sprintf("%s: %v", name, err))
		}
	}
	if len(failed) > 0 {
		slices.Sort(failed)
		msg := "turning off old persistence settings: " + strings.Join(failed, "; ")
		setPersistenceCondition(valkey, metav1.ConditionFalse, "Applying", msg)
		r.updatePersistenceStatus(ctx, valkey)
		return notReadyf("persistence: %s", msg)
	}

	valkey.Status.PersistenceSwitch = nil
	setPersistenceCondition(valkey, metav1.ConditionTrue, "Applied", "persistence is "+modeName(desiredSpec))
	if err := r.Client.Status().Update(ctx, valkey); err != nil {
		return err
	}
	if !desired.appendOnly && desired.save == "" {
		r.Recorder.Eventf(valkey, nil, corev1.EventTypeWarning, "PersistenceDisabled", "Configure",
			"Persistence is off: a restarted node loads the snapshot taken at the switch, or comes back empty")
	} else {
		r.Recorder.Eventf(valkey, nil, corev1.EventTypeNormal, "Persistence", "Configure",
			"Persistence is %s", modeName(desiredSpec))
	}
	return nil
}

func (r *ValkeyReconciler) updatePersistenceStatus(ctx context.Context, valkey *hyperv1.Valkey) {
	if err := r.Client.Status().Update(ctx, valkey); err != nil {
		log.FromContext(ctx).Error(err, "failed to update persistence status")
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
