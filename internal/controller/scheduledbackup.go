package controller

import (
	"context"
	"fmt"
	"slices"
	"time"

	"github.com/robfig/cron/v3"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/equality"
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
)

// ScheduledBackupLabel names the ValkeyScheduledBackup a backup was taken
// for.
const ScheduledBackupLabel = "hyperspike.io/scheduled-backup"

// failedBackupsKept is how many failed backups of a schedule are kept, for
// their messages.
const failedBackupsKept = 3

// ValkeyScheduledBackupReconciler creates ValkeyBackups on a schedule and
// deletes the oldest.
type ValkeyScheduledBackupReconciler struct {
	client.Client
	Scheme   *runtime.Scheme
	Recorder events.EventRecorder
	// Now replaces time.Now in tests.
	Now func() time.Time
}

// +kubebuilder:rbac:groups=hyperspike.io,resources=valkeyscheduledbackups,verbs=get;list;watch;update;patch
// +kubebuilder:rbac:groups=hyperspike.io,resources=valkeyscheduledbackups/status,verbs=get;update;patch
// +kubebuilder:rbac:groups=hyperspike.io,resources=valkeybackups,verbs=get;list;watch;create;delete

func (r *ValkeyScheduledBackupReconciler) now() time.Time {
	if r.Now != nil {
		return r.Now()
	}
	return time.Now()
}

func (r *ValkeyScheduledBackupReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	sb := &hyperv1.ValkeyScheduledBackup{}
	if err := r.Get(ctx, req.NamespacedName, sb); err != nil {
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}
	orig := sb.Status.DeepCopy()
	res, err := r.reconcileSchedule(ctx, sb)
	sb.Status.ObservedGeneration = sb.Generation
	if !equality.Semantic.DeepEqual(*orig, sb.Status) {
		if uerr := r.Status().Update(ctx, sb); uerr != nil && err == nil {
			err = uerr
		}
	}
	return res, err
}

func (r *ValkeyScheduledBackupReconciler) reconcileSchedule(ctx context.Context, sb *hyperv1.ValkeyScheduledBackup) (ctrl.Result, error) {
	sched, err := cron.ParseStandard(sb.Spec.Schedule)
	if err != nil {
		setScheduleCondition(sb, metav1.ConditionFalse, "InvalidSchedule", err.Error())
		sb.Status.NextScheduleTime = nil
		return ctrl.Result{}, nil
	}
	setScheduleCondition(sb, metav1.ConditionTrue, "Scheduled", "")

	list := &hyperv1.ValkeyBackupList{}
	if err := r.List(ctx, list, client.InNamespace(sb.Namespace), client.MatchingLabels{ScheduledBackupLabel: sb.Name}); err != nil {
		return ctrl.Result{}, err
	}
	if err := r.prune(ctx, sb, list.Items); err != nil {
		return ctrl.Result{}, err
	}

	now := r.now()
	due := lastDue(sched, scheduleStart(sb), now)
	if !due.IsZero() && !sb.Spec.Suspend {
		if running := runningBackup(list.Items); running != "" {
			// One at a time: try again soon, without skipping this run.
			sb.Status.NextScheduleTime = &metav1.Time{Time: due}
			return ctrl.Result{RequeueAfter: time.Minute}, nil
		}
		name, err := r.createBackup(ctx, sb, due)
		if err != nil {
			return ctrl.Result{}, err
		}
		sb.Status.LastScheduleTime = &metav1.Time{Time: due}
		sb.Status.LastBackup = name
	}
	next := sched.Next(maxTime(scheduleStart(sb), now))
	sb.Status.NextScheduleTime = &metav1.Time{Time: next}
	if sb.Spec.Suspend {
		return ctrl.Result{}, nil
	}
	return ctrl.Result{RequeueAfter: time.Until(next) + time.Second}, nil
}

// scheduleStart is when the schedule last fired, or was created.
func scheduleStart(sb *hyperv1.ValkeyScheduledBackup) time.Time {
	if sb.Status.LastScheduleTime != nil {
		return sb.Status.LastScheduleTime.Time
	}
	return sb.CreationTimestamp.Time
}

func maxTime(a, b time.Time) time.Time {
	if a.After(b) {
		return a
	}
	return b
}

// lastDue is the latest time the schedule fired after since, up to now, or
// zero if it hasn't. Runs missed while the operator was down make one
// backup, not one each.
func lastDue(sched cron.Schedule, since, now time.Time) time.Time {
	var due time.Time
	for t, i := sched.Next(since), 0; !t.After(now); t, i = sched.Next(t), i+1 {
		due = t
		if i > 10000 { // an @every 1s schedule after a long outage
			return now
		}
	}
	return due
}

func runningBackup(backups []hyperv1.ValkeyBackup) string {
	for _, b := range backups {
		if b.DeletionTimestamp == nil && !b.Done() {
			return b.Name
		}
	}
	return ""
}

func (r *ValkeyScheduledBackupReconciler) createBackup(ctx context.Context, sb *hyperv1.ValkeyScheduledBackup, at time.Time) (string, error) {
	b := &hyperv1.ValkeyBackup{
		ObjectMeta: metav1.ObjectMeta{
			Name:      scheduledBackupName(sb.Name, at),
			Namespace: sb.Namespace,
			Labels:    map[string]string{ScheduledBackupLabel: sb.Name},
		},
		Spec: *sb.Spec.Template.DeepCopy(),
	}
	if err := controllerutil.SetControllerReference(sb, b, r.Scheme); err != nil {
		return "", err
	}
	if err := r.Create(ctx, b); err != nil && !apierrors.IsAlreadyExists(err) {
		return "", err
	}
	log.FromContext(ctx).Info("created scheduled backup", "backup", b.Name)
	r.Recorder.Eventf(sb, nil, corev1.EventTypeNormal, "BackupCreated", "Schedule", "Created ValkeyBackup %s", b.Name)
	return b.Name, nil
}

// scheduledBackupName is <schedule>-<unix time>, kept short enough for the
// backup's Job name.
func scheduledBackupName(schedule string, at time.Time) string {
	suffix := fmt.Sprintf("-%d", at.Unix())
	const max = 63 - len("-backup")
	if len(schedule)+len(suffix) > max {
		schedule = schedule[:max-len(suffix)]
	}
	return schedule + suffix
}

// prune deletes the completed backups beyond spec.keep and the failed ones
// beyond failedBackupsKept, oldest first.
func (r *ValkeyScheduledBackupReconciler) prune(ctx context.Context, sb *hyperv1.ValkeyScheduledBackup, backups []hyperv1.ValkeyBackup) error {
	keep := int(sb.Spec.Keep)
	if keep < 1 {
		keep = 7
	}
	for _, phase := range []string{hyperv1.BackupCompleted, hyperv1.BackupFailed} {
		var done []hyperv1.ValkeyBackup
		for _, b := range backups {
			if b.State() == phase && b.DeletionTimestamp == nil {
				done = append(done, b)
			}
		}
		slices.SortFunc(done, func(a, b hyperv1.ValkeyBackup) int {
			return b.CreationTimestamp.Compare(a.CreationTimestamp.Time) // newest first
		})
		limit := keep
		if phase == hyperv1.BackupFailed {
			limit = failedBackupsKept
		}
		for i := limit; i < len(done); i++ {
			if err := r.Delete(ctx, &done[i]); client.IgnoreNotFound(err) != nil {
				return err
			}
			r.Recorder.Eventf(sb, nil, corev1.EventTypeNormal, "BackupDeleted", "Prune",
				"Deleted %s backup %s: more than %d kept", phase, done[i].Name, limit)
		}
	}
	return nil
}

func setScheduleCondition(sb *hyperv1.ValkeyScheduledBackup, status metav1.ConditionStatus, reason, msg string) {
	meta.SetStatusCondition(&sb.Status.Conditions, metav1.Condition{
		Type: "Ready", Status: status, Reason: reason, Message: msg, ObservedGeneration: sb.Generation,
	})
}

func (r *ValkeyScheduledBackupReconciler) SetupWithManager(mgr ctrl.Manager) error {
	return ctrl.NewControllerManagedBy(mgr).
		For(&hyperv1.ValkeyScheduledBackup{}).
		Owns(&hyperv1.ValkeyBackup{}).
		Complete(r)
}
