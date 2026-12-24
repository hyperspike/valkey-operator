package controller

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/tools/events"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	"sigs.k8s.io/controller-runtime/pkg/log"

	hyperv1 "hyperspike.io/valkey-operator/api/v1"
	globalcfg "hyperspike.io/valkey-operator/cfg"
	"hyperspike.io/valkey-operator/internal/backup"
	"hyperspike.io/valkey-operator/internal/resources"
)

// backupWait is how soon a backup waiting for its Valkey looks again.
const backupWait = 15 * time.Second

// ValkeyBackupReconciler runs a Job per ValkeyBackup that copies each
// shard's RDB file to an object store.
type ValkeyBackupReconciler struct {
	client.Client
	Scheme       *runtime.Scheme
	Recorder     events.EventRecorder
	GlobalConfig *globalcfg.Config
}

// +kubebuilder:rbac:groups=hyperspike.io,resources=valkeybackups,verbs=get;list;watch;update;patch
// +kubebuilder:rbac:groups=hyperspike.io,resources=valkeybackups/status,verbs=get;update;patch
// +kubebuilder:rbac:groups=batch,resources=jobs,verbs=get;list;watch;create;delete
// +kubebuilder:rbac:groups="",resources=pods,verbs=get;list;watch

func (r *ValkeyBackupReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	b := &hyperv1.ValkeyBackup{}
	if err := r.Get(ctx, req.NamespacedName, b); err != nil {
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}
	if b.Done() {
		return ctrl.Result{}, nil
	}
	orig := b.DeepCopy()
	res, err := r.reconcileBackup(ctx, b)
	b.Status.ObservedGeneration = b.Generation
	if !equalBackupStatus(orig.Status, b.Status) {
		if uerr := r.Status().Update(ctx, b); uerr != nil {
			return ctrl.Result{}, errors.Join(err, uerr)
		}
	}
	return res, err
}

func equalBackupStatus(a, b hyperv1.ValkeyBackupStatus) bool {
	ja, _ := json.Marshal(a)
	jb, _ := json.Marshal(b)
	return string(ja) == string(jb)
}

func (r *ValkeyBackupReconciler) reconcileBackup(ctx context.Context, b *hyperv1.ValkeyBackup) (ctrl.Result, error) {
	job := &batchv1.Job{}
	err := r.Get(ctx, client.ObjectKey{Namespace: b.Namespace, Name: resources.BackupJobName(b)}, job)
	switch {
	case apierrors.IsNotFound(err):
		if b.State() == hyperv1.BackupRunning {
			r.finish(b, hyperv1.BackupFailed, "the backup Job was deleted before it finished")
			return ctrl.Result{}, nil
		}
		return r.startBackup(ctx, b)
	case err != nil:
		return ctrl.Result{}, err
	}
	if len(b.Status.Shards) == 0 {
		// The status update after the Job's creation was lost.
		_ = json.Unmarshal([]byte(job.Annotations[resources.BackupShardsAnnotation]), &b.Status.Shards)
	}
	if b.State() != hyperv1.BackupRunning {
		setBackupState(b, hyperv1.BackupRunning, "the backup Job is running")
		b.Status.StartedAt = ptrTime(job.CreationTimestamp)
	}
	switch {
	case jobCondition(job, batchv1.JobComplete):
		msg, err := r.jobMessage(ctx, job, corev1.PodSucceeded)
		if err != nil {
			return ctrl.Result{}, err
		}
		var results []backup.Result
		if err := json.Unmarshal([]byte(msg), &results); err != nil {
			r.finish(b, hyperv1.BackupFailed, fmt.Sprintf("the backup Job's results can't be read: %v", err))
			return ctrl.Result{}, nil
		}
		for _, res := range results {
			for i := range b.Status.Shards {
				if int(b.Status.Shards[i].Index) == res.Index {
					b.Status.Shards[i].Bytes = res.Bytes
				}
			}
		}
		var total int64
		for _, s := range b.Status.Shards {
			total += s.Bytes
		}
		r.finish(b, hyperv1.BackupCompleted, fmt.Sprintf("%d shards stored", len(b.Status.Shards)))
		r.Recorder.Eventf(b, nil, corev1.EventTypeNormal, "Completed", "Backup",
			"Backed up %d shards (%d bytes) to %s", len(b.Status.Shards), total, b.Status.Location)
	case jobCondition(job, batchv1.JobFailed):
		msg, _ := r.jobMessage(ctx, job, corev1.PodFailed)
		if msg == "" {
			msg = "the backup Job failed"
		}
		r.finish(b, hyperv1.BackupFailed, msg)
		r.Recorder.Eventf(b, nil, corev1.EventTypeWarning, "Failed", "Backup", "%s", msg)
	}
	return ctrl.Result{}, nil
}

// setBackupState sets the backup's Succeeded condition for state.
func setBackupState(b *hyperv1.ValkeyBackup, state, msg string) {
	status := metav1.ConditionUnknown
	switch state {
	case hyperv1.BackupCompleted:
		status = metav1.ConditionTrue
	case hyperv1.BackupFailed:
		status = metav1.ConditionFalse
	}
	meta.SetStatusCondition(&b.Status.Conditions, metav1.Condition{
		Type: hyperv1.BackupSucceededCondition, Status: status, Reason: state, Message: msg,
		ObservedGeneration: b.Generation,
	})
}

func ptrTime(t metav1.Time) *metav1.Time { return &t }

func (r *ValkeyBackupReconciler) finish(b *hyperv1.ValkeyBackup, phase, msg string) {
	now := metav1.Now()
	setBackupState(b, phase, msg)
	b.Status.CompletedAt = &now
}

func jobCondition(job *batchv1.Job, t batchv1.JobConditionType) bool {
	for _, c := range job.Status.Conditions {
		if c.Type == t && c.Status == corev1.ConditionTrue {
			return true
		}
	}
	return false
}

// jobMessage is the termination message of the Job's latest pod in phase.
func (r *ValkeyBackupReconciler) jobMessage(ctx context.Context, job *batchv1.Job, phase corev1.PodPhase) (string, error) {
	pods := &corev1.PodList{}
	if err := r.List(ctx, pods, client.InNamespace(job.Namespace),
		client.MatchingLabels{"batch.kubernetes.io/job-name": job.Name}); err != nil {
		return "", err
	}
	var latest *corev1.Pod
	for i := range pods.Items {
		p := &pods.Items[i]
		if p.Status.Phase == phase && (latest == nil || latest.CreationTimestamp.Before(&p.CreationTimestamp)) {
			latest = p
		}
	}
	if latest == nil {
		return "", fmt.Errorf("no %s pod of Job %s", phase, job.Name)
	}
	for _, cs := range latest.Status.ContainerStatuses {
		if cs.Name == resources.BackupComponent && cs.State.Terminated != nil {
			return strings.TrimSpace(cs.State.Terminated.Message), nil
		}
	}
	return "", nil
}

// startBackup creates the Job once the Valkey is ready.
func (r *ValkeyBackupReconciler) startBackup(ctx context.Context, b *hyperv1.ValkeyBackup) (ctrl.Result, error) {
	valkey := &hyperv1.Valkey{}
	if err := r.Get(ctx, client.ObjectKey{Namespace: b.Namespace, Name: b.Spec.ValkeyName}, valkey); err != nil {
		if apierrors.IsNotFound(err) {
			setBackupState(b, hyperv1.BackupPending, fmt.Sprintf("Valkey %s not found", b.Spec.ValkeyName))
			return ctrl.Result{RequeueAfter: backupWait}, nil
		}
		return ctrl.Result{}, err
	}
	if valkey.Spec.Global != nil {
		r.finish(b, hyperv1.BackupFailed, "backing up a member of a global Valkey is not supported")
		return ctrl.Result{}, nil
	}
	shards, sources, err := planBackup(valkey)
	if err != nil {
		setBackupState(b, hyperv1.BackupPending, err.Error())
		return ctrl.Result{RequeueAfter: backupWait}, nil
	}
	cred, err := r.backupCredentials(ctx, valkey)
	if err != nil {
		return ctrl.Result{}, err
	}
	domain := resources.ClusterDomain(valkey)
	targets := make([]backup.Target, len(shards))
	for i := range shards {
		shards[i].Key = resources.BackupShardKey(b, i)
		targets[i] = backup.Target{
			Index: i,
			Addr:  fmt.Sprintf("%s.%s-headless.%s.svc.%s:%d", sources[i], valkey.Name, valkey.Namespace, domain, resources.ValkeyPort),
			Key:   shards[i].Key,
		}
	}
	now := metav1.Now()
	job, err := resources.BackupJob(b, valkey, r.GlobalConfig, shards, targets, cred, now)
	if err != nil {
		return ctrl.Result{}, err
	}
	if err := controllerutil.SetControllerReference(b, job, r.Scheme); err != nil {
		return ctrl.Result{}, err
	}
	if err := r.Create(ctx, job); err != nil && !apierrors.IsAlreadyExists(err) {
		return ctrl.Result{}, err
	}
	log.FromContext(ctx).Info("started backup", "job", job.Name, "shards", len(shards))
	setBackupState(b, hyperv1.BackupRunning, "the backup Job is running")
	b.Status.StartedAt = &now
	b.Status.Location = resources.BackupLocation(b)
	b.Status.Standalone = valkey.Spec.Standalone
	b.Status.Shards = shards
	r.Recorder.Eventf(b, nil, corev1.EventTypeNormal, "Started", "Backup",
		"Backing up %d shards of %s to %s", len(shards), valkey.Name, b.Status.Location)
	return ctrl.Result{}, nil
}

// backupCredentials picks the user the Job reads as: _replication, which
// may run SYNC and nothing else, when the Valkey has it, else the default
// user.
func (r *ValkeyBackupReconciler) backupCredentials(ctx context.Context, valkey *hyperv1.Valkey) (resources.BackupCredentials, error) {
	if valkey.Spec.AnonymousAuth {
		return resources.BackupCredentials{}, nil
	}
	secret := &corev1.Secret{}
	if err := r.Get(ctx, client.ObjectKey{Namespace: valkey.Namespace, Name: resources.AuthConfSecretName(valkey)}, secret); err != nil {
		return resources.BackupCredentials{}, fmt.Errorf("reading the auth.conf Secret: %w", err)
	}
	if len(secret.Data[resources.AuthConfReplicationKey]) > 0 {
		return resources.BackupCredentials{User: resources.ReplicationUser, PasswordKey: resources.AuthConfReplicationKey}, nil
	}
	return resources.BackupCredentials{PasswordKey: resources.AuthConfPasswordKey}, nil
}

// planBackup picks the node each shard is read from, from status.nodes: a
// reachable, fully synced replica if the shard has one, so the primary's
// clients don't pay for the snapshot, else the primary. Shards are in slot
// order. It returns an error, to wait on, while the Valkey isn't ready.
func planBackup(valkey *hyperv1.Valkey) ([]hyperv1.BackupShard, []string, error) {
	if !valkey.Status.Ready {
		return nil, nil, fmt.Errorf("waiting for Valkey %s to be ready", valkey.Name)
	}
	nodes := valkey.Status.Nodes
	if valkey.Spec.Standalone {
		// With replicas, a synced replica if there is one, as for a shard.
		for _, n := range nodes {
			if n.Reachable && n.Role == nodeRoleReplica && n.Synced {
				return []hyperv1.BackupShard{{Index: 0, Pod: n.Name}}, []string{n.Name}, nil
			}
		}
		for _, n := range nodes {
			if resources.Replicated(valkey) && n.Role != nodeRolePrimary {
				continue
			}
			if n.Reachable {
				return []hyperv1.BackupShard{{Index: 0, Pod: n.Name}}, []string{n.Name}, nil
			}
		}
		return nil, nil, fmt.Errorf("waiting for Valkey %s's server to be reachable", valkey.Name)
	}
	var primaries []hyperv1.NodeStatus
	for _, n := range nodes {
		if n.Role == "primary" && n.Slots != "" {
			if !n.Reachable {
				return nil, nil, fmt.Errorf("waiting for %s to be reachable", n.Name)
			}
			primaries = append(primaries, n)
		}
	}
	if len(primaries) != int(resources.ShardCount(valkey)) {
		return nil, nil, fmt.Errorf("waiting for Valkey %s's %d shards: %d primaries own slots",
			valkey.Name, resources.ShardCount(valkey), len(primaries))
	}
	slices.SortFunc(primaries, func(a, b hyperv1.NodeStatus) int { return cmp.Compare(firstSlotOf(a.Slots), firstSlotOf(b.Slots)) })
	shards := make([]hyperv1.BackupShard, len(primaries))
	sources := make([]string, len(primaries))
	for i, p := range primaries {
		src := p.Name
		for _, n := range nodes {
			if n.Role == "replica" && n.Primary == p.Name && n.Synced && n.Reachable {
				src = n.Name
				break
			}
		}
		shards[i] = hyperv1.BackupShard{Index: int32(i), Slots: p.Slots, Pod: src}
		sources[i] = src
	}
	return shards, sources, nil
}

func firstSlotOf(slots string) int {
	s := slots
	if i := strings.IndexAny(s, ",- "); i >= 0 {
		s = s[:i]
	}
	n, err := strconv.Atoi(s)
	if err != nil {
		return 1 << 20
	}
	return n
}

func (r *ValkeyBackupReconciler) SetupWithManager(mgr ctrl.Manager) error {
	return ctrl.NewControllerManagedBy(mgr).
		For(&hyperv1.ValkeyBackup{}).
		Owns(&batchv1.Job{}).
		Complete(r)
}
